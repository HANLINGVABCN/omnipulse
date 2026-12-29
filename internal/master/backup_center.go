package master

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/diffalert"
	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
	"github.com/HANLINGVABCN/omnipulse/internal/security"
	"github.com/HANLINGVABCN/omnipulse/internal/storage"
)

var backupSafeNameRe = regexp.MustCompile(`[^a-zA-Z0-9_-]+`)

type BackupCenter struct {
	srv     *Server
	mu      sync.Mutex
	running map[string]bool
}

func NewBackupCenter(s *Server) *BackupCenter {
	return &BackupCenter{
		srv:     s,
		running: make(map[string]bool),
	}
}

func (b *BackupCenter) RunLoop(ctx context.Context) {
	ticker := time.NewTicker(1 * time.Minute)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			b.checkDueJobs(ctx)
		}
	}
}

func (b *BackupCenter) checkDueJobs(ctx context.Context) {
	jobs, err := b.srv.store.ListBackupJobs()
	if err != nil || len(jobs) == 0 {
		return
	}
	loc := b.srv.reportLocation()
	now := time.Now().In(loc)

	for _, job := range jobs {
		if !job.Enabled || job.ScheduleKind == "manual" {
			continue
		}
		if !isBackupJobDue(job, now, loc) {
			continue
		}
		j := job
		go func() {
			runCtx, cancel := context.WithTimeout(ctx, 10*time.Minute)
			defer cancel()
			_, _ = b.RunJobNow(runCtx, j.ID)
		}()
	}
}

func isBackupJobDue(job storage.BackupJobRecord, now time.Time, loc *time.Location) bool {
	switch job.ScheduleKind {
	case "interval":
		hrs := job.IntervalHours
		if hrs < 1 {
			hrs = 24
		}
		if job.LastRunAt == nil {
			return true
		}
		return now.Sub(job.LastRunAt.In(loc)) >= time.Duration(hrs)*time.Hour

	case "daily", "weekly":
		hh, mm := parseHHMM(job.ScheduleTime)
		if job.ScheduleKind == "weekly" && int(now.Weekday()) != job.ScheduleWeekday {
			return false
		}
		scheduledToday := time.Date(now.Year(), now.Month(), now.Day(), hh, mm, 0, 0, loc)
		if now.Before(scheduledToday) {
			return false
		}
		if job.LastRunAt != nil && !job.LastRunAt.In(loc).Before(scheduledToday) {
			return false
		}
		return true
	}
	return false
}

func parseHHMM(s string) (int, int) {
	parts := strings.Split(strings.TrimSpace(s), ":")
	if len(parts) != 2 {
		return 3, 0
	}
	h, err1 := strconv.Atoi(parts[0])
	m, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil || h < 0 || h > 23 || m < 0 || m > 59 {
		return 3, 0
	}
	return h, m
}

func (b *BackupCenter) RunJobNow(ctx context.Context, jobID string) (*storage.BackupRunRecord, error) {
	job, err := b.srv.store.GetBackupJob(jobID)
	if err != nil {
		return nil, err
	}
	if job == nil {
		return nil, fmt.Errorf("备份任务不存在")
	}

	b.mu.Lock()
	if b.running[job.ID] {
		b.mu.Unlock()
		return nil, fmt.Errorf("该备份任务正在执行中，请稍候")
	}
	b.running[job.ID] = true
	b.mu.Unlock()
	defer func() {
		b.mu.Lock()
		delete(b.running, job.ID)
		b.mu.Unlock()
	}()

	runHex, _ := security.GenerateSecretHex(6)
	startedAt := time.Now().UTC()
	run := storage.BackupRunRecord{
		ID:            "bkr_" + runHex,
		JobID:         job.ID,
		JobName:       job.Name,
		Status:        "running",
		TargetMountID: job.TargetMountID,
		StartedAt:     startedAt,
	}
	_ = b.srv.store.InsertBackupRun(run)

	finish := func(filePath string, sizeBytes int64, runErr error) (*storage.BackupRunRecord, error) {
		fin := time.Now().UTC()
		run.FinishedAt = &fin
		run.DurationMs = fin.Sub(startedAt).Milliseconds()
		run.FilePath = filePath
		run.SizeBytes = sizeBytes
		if runErr != nil {
			run.Status = "failed"
			run.ErrorMsg = runErr.Error()
		} else {
			run.Status = "ok"
			run.ErrorMsg = ""
		}
		_ = b.srv.store.UpdateBackupRun(run)
		_ = b.srv.store.UpdateBackupJobLastRun(job.ID, run.Status, run.ErrorMsg, fin)

		if runErr != nil && job.NotifyOnFail {
			a := diffalert.Alert{
				TenantID:  b.srv.cfg.TenantID,
				NodeID:    job.SourceNodeID,
				Severity:  "CRITICAL",
				Kind:      "BACKUP_FAILED",
				Title:     fmt.Sprintf("[备份失败] %s", job.Name),
				Message:   fmt.Sprintf("自动备份任务「%s」执行失败：%s", job.Name, runErr.Error()),
				CreatedAt: fin,
			}
			_ = b.srv.store.SaveAlert(a)
			b.srv.hub.dispatchAlerts([]diffalert.Alert{a})
		} else if runErr == nil && job.NotifyOnOK {
			a := diffalert.Alert{
				TenantID:  b.srv.cfg.TenantID,
				NodeID:    job.SourceNodeID,
				Severity:  "INFO",
				Kind:      "BACKUP_OK",
				Title:     fmt.Sprintf("[备份成功] %s", job.Name),
				Message:   fmt.Sprintf("备份任务「%s」已完成，归档大小 %s，已写入 %s（耗时 %.1fs）", job.Name, formatBytesShort(uint64(maxInt64(sizeBytes, 0))), filePath, float64(run.DurationMs)/1000.0),
				CreatedAt: fin,
			}
			_ = b.srv.store.SaveAlert(a)
			b.srv.hub.dispatchAlerts([]diffalert.Alert{a})
		}
		return &run, runErr
	}

	mount, err := b.srv.store.GetDriveMountByID(job.TargetMountID)
	if err != nil || mount == nil {
		return finish("", 0, fmt.Errorf("目标网盘/云存储挂载不存在 (%s)", job.TargetMountID))
	}
	fs, err := b.srv.openCrossDriveFS(mount)
	if err != nil {
		return finish("", 0, fmt.Errorf("连接目标存储失败: %v", err))
	}

	var tmpTar string
	switch job.SourceKind {
	case "master_full":
		tmpTar, err = b.buildMasterSnapshotTarGz()
	case "node_paths":
		tmpTar, err = b.fetchNodePathsTarGz(ctx, job.SourceNodeID, job.SourcePaths)
	default:
		err = fmt.Errorf("不支持的备份来源类型: %s", job.SourceKind)
	}
	if err != nil {
		return finish("", 0, err)
	}
	defer func() { _ = os.Remove(tmpTar) }()

	st, err := os.Stat(tmpTar)
	if err != nil {
		return finish("", 0, err)
	}

	targetDir := strings.TrimRight(strings.TrimSpace(job.TargetDir), "/")
	if targetDir == "" {
		targetDir = "/omnipulse-backups"
	}
	if !strings.HasPrefix(targetDir, "/") {
		targetDir = "/" + targetDir
	}
	_ = fs.Mkdir(ctx, targetDir)

	prefix := backupFilePrefix(job.ID, job.Name)
	stamp := time.Now().In(b.srv.reportLocation()).Format("20060102-150405")
	fileName := fmt.Sprintf("%s-%s.tar.gz", prefix, stamp)
	remotePath := path.Join(targetDir, fileName)

	f, err := os.Open(tmpTar)
	if err != nil {
		return finish("", 0, err)
	}
	uploadErr := fs.WriteFile(ctx, remotePath, f, st.Size())
	_ = f.Close()
	if uploadErr != nil {
		return finish("", 0, fmt.Errorf("上传备份至目标存储失败: %v", uploadErr))
	}

	// Best-effort retention pruning
	if job.RetentionCount > 0 {
		if entries, listErr := fs.List(ctx, targetDir); listErr == nil {
			matched := make([]string, 0)
			for _, ent := range entries {
				if !ent.IsDir && strings.HasPrefix(ent.Name, prefix+"-") && strings.HasSuffix(ent.Name, ".tar.gz") {
					matched = append(matched, ent.Name)
				}
			}
			sort.Sort(sort.Reverse(sort.StringSlice(matched)))
			for i := job.RetentionCount; i < len(matched); i++ {
				_ = fs.Delete(ctx, path.Join(targetDir, matched[i]))
			}
		}
	}

	return finish(remotePath, st.Size(), nil)
}

func backupFilePrefix(jobID, name string) string {
	slug := strings.Trim(backupSafeNameRe.ReplaceAllString(strings.ToLower(strings.TrimSpace(name)), "-"), "-")
	if len(slug) > 24 {
		slug = slug[:24]
	}
	if slug == "" {
		slug = "job"
	}
	shortID := jobID
	if len(shortID) > 10 {
		shortID = shortID[:10]
	}
	return "opbak-" + slug + "-" + shortID
}

func (b *BackupCenter) buildMasterSnapshotTarGz() (string, error) {
	tmpDir, err := os.MkdirTemp("", "omnipulse-master-bak-*")
	if err != nil {
		return "", err
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	snapDB := filepath.Join(tmpDir, "omnipulse.db")
	if err := b.srv.store.BackupToFile(snapDB); err != nil {
		return "", fmt.Errorf("SQLite 热快照失败: %v", err)
	}

	outTar, err := os.CreateTemp("", "omnipulse-master-snap-*.tar.gz")
	if err != nil {
		return "", err
	}
	outPath := outTar.Name()
	gz := gzip.NewWriter(outTar)
	tw := tar.NewWriter(gz)

	addFile := func(srcPath, arcName string) error {
		info, err := os.Stat(srcPath)
		if err != nil || info.IsDir() {
			return nil
		}
		hdr, err := tar.FileInfoHeader(info, "")
		if err != nil {
			return err
		}
		hdr.Name = arcName
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		f, err := os.Open(srcPath)
		if err != nil {
			return err
		}
		defer func() { _ = f.Close() }()
		_, err = io.Copy(tw, f)
		return err
	}

	if err := addFile(snapDB, "master/omnipulse.db"); err != nil {
		_ = tw.Close()
		_ = gz.Close()
		_ = outTar.Close()
		_ = os.Remove(outPath)
		return "", err
	}
	if b.srv.cfg.ConfigPath != "" {
		_ = addFile(b.srv.cfg.ConfigPath, "master/master.yaml")
	}
	if b.srv.cfg.SSH.KeyPath != "" {
		_ = addFile(b.srv.cfg.SSH.KeyPath, "master/id_ed25519")
		_ = addFile(b.srv.cfg.SSH.KeyPath+".pub", "master/id_ed25519.pub")
	}

	if err := tw.Close(); err != nil {
		_ = gz.Close()
		_ = outTar.Close()
		_ = os.Remove(outPath)
		return "", err
	}
	if err := gz.Close(); err != nil {
		_ = outTar.Close()
		_ = os.Remove(outPath)
		return "", err
	}
	if err := outTar.Close(); err != nil {
		_ = os.Remove(outPath)
		return "", err
	}
	return outPath, nil
}

func (b *BackupCenter) fetchNodePathsTarGz(ctx context.Context, nodeID string, paths []string) (string, error) {
	if !b.srv.hub.IsNodeOnline(nodeID) {
		return "", fmt.Errorf("源节点 (%s) 当前离线，无法拉取备份", nodeID)
	}
	pathsRaw, _ := json.Marshal(paths)
	resp, err := b.srv.hub.SendRPC(ctx, nodeID, protocol.RPCRequestPayload{
		Service: "backup",
		Method:  "create_archive",
		Params:  map[string]string{"paths_json": string(pathsRaw)},
	})
	if err != nil {
		return "", fmt.Errorf("通知子机打包失败: %v", err)
	}
	if !resp.OK {
		if strings.Contains(resp.Error, "unknown") {
			return "", fmt.Errorf("该子机 Agent 版本较旧，请先 OTA 更新子机以支持节点目录备份")
		}
		return "", fmt.Errorf("子机打包失败: %s", resp.Error)
	}
	rawMeta, _ := base64.StdEncoding.DecodeString(resp.BodyBase64)
	var meta struct {
		ArchiveID string `json:"archive_id"`
		SizeBytes int64  `json:"size_bytes"`
		FileCount int    `json:"file_count"`
	}
	if err := json.Unmarshal(rawMeta, &meta); err != nil || meta.ArchiveID == "" {
		return "", fmt.Errorf("解析子机归档响应失败")
	}

	defer func() {
		cleanCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, _ = b.srv.hub.SendRPC(cleanCtx, nodeID, protocol.RPCRequestPayload{
			Service: "backup",
			Method:  "cleanup_archive",
			Params:  map[string]string{"archive_id": meta.ArchiveID},
		})
	}()

	tmpFile, err := os.CreateTemp("", "omnipulse-node-bak-*.tar.gz")
	if err != nil {
		return "", err
	}
	tmpPath := tmpFile.Name()

	var offset int64
	for {
		cResp, err := b.srv.hub.SendRPC(ctx, nodeID, protocol.RPCRequestPayload{
			Service: "backup",
			Method:  "read_chunk",
			Params: map[string]string{
				"archive_id": meta.ArchiveID,
				"offset":     strconv.FormatInt(offset, 10),
				"length":     "524288",
			},
		})
		if err != nil || !cResp.OK {
			_ = tmpFile.Close()
			_ = os.Remove(tmpPath)
			if err != nil {
				return "", fmt.Errorf("拉取子机备份分片失败: %v", err)
			}
			return "", fmt.Errorf("拉取子机备份分片失败: %s", cResp.Error)
		}
		chunkRaw, _ := base64.StdEncoding.DecodeString(cResp.BodyBase64)
		var chunk struct {
			DataBase64 string `json:"data_base64"`
			ReadBytes  int    `json:"read_bytes"`
			EOF        bool   `json:"eof"`
		}
		if err := json.Unmarshal(chunkRaw, &chunk); err != nil {
			_ = tmpFile.Close()
			_ = os.Remove(tmpPath)
			return "", fmt.Errorf("解析备份分片失败")
		}
		if chunk.DataBase64 != "" {
			data, err := base64.StdEncoding.DecodeString(chunk.DataBase64)
			if err != nil {
				_ = tmpFile.Close()
				_ = os.Remove(tmpPath)
				return "", err
			}
			if _, err := tmpFile.Write(data); err != nil {
				_ = tmpFile.Close()
				_ = os.Remove(tmpPath)
				return "", err
			}
			offset += int64(len(data))
		}
		if chunk.EOF || chunk.ReadBytes == 0 {
			break
		}
	}
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return "", err
	}
	return tmpPath, nil
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}
