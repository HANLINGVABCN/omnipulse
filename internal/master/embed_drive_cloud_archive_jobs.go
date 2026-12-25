package master

import (
	"archive/zip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/drive"
	"github.com/HANLINGVABCN/omnipulse/internal/storage"
)

const (
	cloudArchiveMaxFiles       = 20000
	cloudArchiveFallbackBytes  = 2 << 30 // 2 GiB fallback when disk stat unavailable
	cloudArchiveMinReserve     = 256 << 20
	cloudArchiveMaxReserve     = 2 << 30
	cloudArchiveMinUsableBytes = 64 << 20
	cloudExtractInlineMaxBytes = 16 << 20 // <=16 MiB upload from RAM; larger entries stream via temp file
)

// ==================== 4. Online Compress (.zip) & Extract (.zip/.tar/.tar.gz/.tgz) ====================

type cloudArchiveJob struct {
	ID            string  `json:"id"`
	Kind          string  `json:"kind"` // "compress" | "extract"
	MountID       string  `json:"mount_id"`
	MountName     string  `json:"mount_name"`
	Name          string  `json:"name"`
	Dest          string  `json:"dest"`
	TargetPath    string  `json:"target_path,omitempty"`
	Status        string  `json:"status"` // "running" | "done" | "error" | "canceled"
	Phase         string  `json:"phase"`  // "scanning" | "packing" | "uploading" | "downloading" | "extracting" | "done" | "error" | "canceled"
	PhaseText     string  `json:"phase_text"`
	TotalFiles    int     `json:"total_files"`
	DoneFiles     int     `json:"done_files"`
	SkippedFiles  int     `json:"skipped_files,omitempty"`
	TotalBytes    int64   `json:"total_bytes"`
	DoneBytes     int64   `json:"done_bytes"`
	ArchiveBytes  int64   `json:"archive_bytes,omitempty"`
	UploadedBytes int64   `json:"uploaded_bytes,omitempty"`
	Percent       float64 `json:"percent"`
	CurrentItem   string  `json:"current_item,omitempty"`
	Message       string  `json:"message,omitempty"`
	Error         string  `json:"error,omitempty"`
	StartedAt     float64 `json:"started_at"`
	UpdatedAt     float64 `json:"updated_at"`
	FinishedAt    float64 `json:"finished_at,omitempty"`

	cancel context.CancelFunc `json:"-"`
}

type cloudPackItem struct {
	srcRel  string
	zipPath string
	size    int64
	modTime time.Time
}

type cloudProgressReader struct {
	r        io.Reader
	lastTick time.Time
	acc      int64
	onDelta  func(delta int64)
}

func (p *cloudProgressReader) Read(buf []byte) (int, error) {
	n, err := p.r.Read(buf)
	if n > 0 && p.onDelta != nil {
		p.acc += int64(n)
		now := time.Now()
		if err != nil || now.Sub(p.lastTick) >= 120*time.Millisecond {
			p.lastTick = now
			delta := p.acc
			p.acc = 0
			p.onDelta(delta)
		}
	} else if err != nil && p.acc > 0 && p.onDelta != nil {
		delta := p.acc
		p.acc = 0
		p.onDelta(delta)
	}
	return n, err
}

func cloudDynamicArchiveBudget(tempDir string) (maxBytes int64, maxFiles int, avail int64, err error) {
	maxFiles = cloudArchiveMaxFiles
	if strings.TrimSpace(tempDir) == "" {
		tempDir = os.TempDir()
	}
	avail = availableDiskBytes(tempDir)
	if avail <= 0 {
		return cloudArchiveFallbackBytes, maxFiles, 0, nil
	}
	reserve := avail * 15 / 100
	if reserve < cloudArchiveMinReserve {
		reserve = cloudArchiveMinReserve
	}
	if reserve > cloudArchiveMaxReserve {
		reserve = cloudArchiveMaxReserve
	}
	usable := avail - reserve
	if usable < cloudArchiveMinUsableBytes {
		return 0, maxFiles, avail, fmt.Errorf("中枢临时磁盘剩余空间不足（当前可用 %s，需预留安全空间）", formatCloudSize(avail))
	}
	return usable, maxFiles, avail, nil
}

func isGoogleNativeNonBinaryMime(mimeType string) bool {
	if mimeType == "" || mimeType == "application/vnd.google-apps.folder" {
		return false
	}
	return strings.HasPrefix(mimeType, "application/vnd.google-apps.")
}

func (s *Server) createCloudArchiveJob(kind, mountID, mountName, name, dest string, cancel context.CancelFunc) *cloudArchiveJob {
	now := float64(time.Now().UnixMilli()) / 1000.0
	j := &cloudArchiveJob{
		ID:        "arc_" + randomCloudTaskID()[4:],
		Kind:      kind,
		MountID:   mountID,
		MountName: mountName,
		Name:      name,
		Dest:      dest,
		Status:    "running",
		Phase:     "scanning",
		PhaseText: "正在准备任务...",
		StartedAt: now,
		UpdatedAt: now,
		cancel:    cancel,
	}
	s.cloudArchiveMu.Lock()
	if s.cloudArchiveJobs == nil {
		s.cloudArchiveJobs = make(map[string]*cloudArchiveJob)
	}
	s.cloudArchiveJobs[j.ID] = j
	s.pruneCloudArchiveJobsLocked()
	s.cloudArchiveMu.Unlock()
	return j
}

func (s *Server) pruneCloudArchiveJobsLocked() {
	if len(s.cloudArchiveJobs) <= 32 {
		return
	}
	var finished []*cloudArchiveJob
	for _, j := range s.cloudArchiveJobs {
		if j.Status != "running" {
			finished = append(finished, j)
		}
	}
	sort.Slice(finished, func(i, k int) bool {
		return finished[i].UpdatedAt < finished[k].UpdatedAt
	})
	for len(s.cloudArchiveJobs) > 32 && len(finished) > 0 {
		delete(s.cloudArchiveJobs, finished[0].ID)
		finished = finished[1:]
	}
}

func (s *Server) updateCloudArchiveJob(id string, fn func(j *cloudArchiveJob)) {
	s.cloudArchiveMu.Lock()
	if j, ok := s.cloudArchiveJobs[id]; ok {
		fn(j)
		j.UpdatedAt = float64(time.Now().UnixMilli()) / 1000.0
	}
	s.cloudArchiveMu.Unlock()
}

func (s *Server) snapshotCloudArchiveJob(id string) (cloudArchiveJob, bool) {
	s.cloudArchiveMu.Lock()
	defer s.cloudArchiveMu.Unlock()
	j, ok := s.cloudArchiveJobs[id]
	if !ok {
		return cloudArchiveJob{}, false
	}
	cp := *j
	cp.cancel = nil
	return cp, true
}

func (s *Server) listCloudArchiveJobs(mountID string) []cloudArchiveJob {
	s.cloudArchiveMu.Lock()
	out := make([]cloudArchiveJob, 0, len(s.cloudArchiveJobs))
	for _, j := range s.cloudArchiveJobs {
		if mountID != "" && j.MountID != mountID {
			continue
		}
		cp := *j
		cp.cancel = nil
		out = append(out, cp)
	}
	s.cloudArchiveMu.Unlock()
	sort.Slice(out, func(i, k int) bool {
		if (out[i].Status == "running") != (out[k].Status == "running") {
			return out[i].Status == "running"
		}
		return out[i].StartedAt > out[k].StartedAt
	})
	return out
}

func (s *Server) handleCloudFMArchiveJobs(w http.ResponseWriter, r *http.Request, mount *storage.DriveMountRecord) {
	writeJSON(w, http.StatusOK, map[string]any{
		"success": true,
		"jobs":    s.listCloudArchiveJobs(mount.ID),
	})
}

func (s *Server) handleCloudFMArchiveJobCancel(w http.ResponseWriter, r *http.Request, mount *storage.DriveMountRecord) {
	var req struct {
		ID     string `json:"id"`
		Action string `json:"action"` // "cancel" | "delete" | "clear_finished"
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&req)
	act := strings.TrimSpace(req.Action)
	if act == "" {
		act = "cancel"
	}
	s.applyCloudArchiveJobAction(mount.ID, strings.TrimSpace(req.ID), act)
	writeJSON(w, http.StatusOK, map[string]any{
		"success": true,
		"jobs":    s.listCloudArchiveJobs(mount.ID),
	})
}

func (s *Server) handleDriveArchiveJobs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	mountID := strings.TrimSpace(r.URL.Query().Get("mount_id"))
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":   true,
		"jobs": s.listCloudArchiveJobs(mountID),
	})
}

func (s *Server) handleDriveArchiveJobsAction(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		ID      string `json:"id"`
		MountID string `json:"mount_id"`
		Action  string `json:"action"` // "cancel" | "delete" | "clear_finished"
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "无效请求"})
		return
	}
	s.applyCloudArchiveJobAction(strings.TrimSpace(req.MountID), strings.TrimSpace(req.ID), strings.TrimSpace(req.Action))
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":   true,
		"jobs": s.listCloudArchiveJobs(""),
	})
}

func (s *Server) applyCloudArchiveJobAction(mountID, id, action string) {
	now := float64(time.Now().UnixMilli()) / 1000.0
	s.cloudArchiveMu.Lock()
	defer s.cloudArchiveMu.Unlock()
	if action == "clear_finished" {
		for jid, j := range s.cloudArchiveJobs {
			if mountID != "" && j.MountID != mountID {
				continue
			}
			if j.Status != "running" {
				delete(s.cloudArchiveJobs, jid)
			}
		}
		return
	}
	j, ok := s.cloudArchiveJobs[id]
	if !ok || (mountID != "" && j.MountID != mountID) {
		return
	}
	if action == "delete" {
		if j.cancel != nil {
			j.cancel()
		}
		delete(s.cloudArchiveJobs, id)
		return
	}
	if j.Status == "running" {
		if j.cancel != nil {
			j.cancel()
		}
		j.Status = "canceled"
		j.Phase = "canceled"
		j.PhaseText = "已取消"
		j.Error = "任务已取消"
		j.FinishedAt = now
		j.UpdatedAt = now
	}
}

func collectCloudPackItems(
	ctx context.Context,
	prov drive.CloudProvider,
	entry drive.CloudEntry,
	srcRel, zipPrefix string,
	depth int,
	maxFiles int,
	items *[]cloudPackItem,
	emptyDirs *[]string,
	skipped *int,
	totalBytes *int64,
	onScan func(files int, bytes int64, skipped int, current string),
) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if depth > 16 {
		return fmt.Errorf("目录层级过深")
	}
	if !entry.IsDir {
		if isGoogleNativeNonBinaryMime(entry.Mime) {
			*skipped++
			if onScan != nil {
				onScan(len(*items), *totalBytes, *skipped, srcRel)
			}
			return nil
		}
		if len(*items) >= maxFiles {
			return fmt.Errorf("单次云盘压缩文件数超过上限 (%d)", maxFiles)
		}
		*items = append(*items, cloudPackItem{
			srcRel:  srcRel,
			zipPath: zipPrefix,
			size:    entry.Size,
			modTime: entry.ModTime,
		})
		if entry.Size > 0 {
			*totalBytes += entry.Size
		}
		if onScan != nil {
			onScan(len(*items), *totalBytes, *skipped, srcRel)
		}
		return nil
	}
	if onScan != nil {
		onScan(len(*items), *totalBytes, *skipped, srcRel)
	}
	children, err := prov.List(ctx, srcRel)
	if err != nil {
		return err
	}
	if len(children) == 0 {
		*emptyDirs = append(*emptyDirs, strings.TrimRight(zipPrefix, "/")+"/")
		return nil
	}
	for _, ch := range children {
		childSrc := srcRel + "/" + ch.Name
		childZip := strings.TrimRight(zipPrefix, "/") + "/" + ch.Name
		if err := collectCloudPackItems(ctx, prov, ch, childSrc, childZip, depth+1, maxFiles, items, emptyDirs, skipped, totalBytes, onScan); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) runCloudArchiveCompressJob(
	ctx context.Context,
	jobID string,
	mount *storage.DriveMountRecord,
	prov drive.CloudProvider,
	sources []string,
	destRel, destPath, name string,
) (int, int, int64, string, int, error) {
	fail := func(code int, err error) (int, int, int64, string, int, error) {
		now := float64(time.Now().UnixMilli()) / 1000.0
		s.updateCloudArchiveJob(jobID, func(j *cloudArchiveJob) {
			if j.Status == "canceled" || ctx.Err() == context.Canceled {
				j.Status = "canceled"
				j.Phase = "canceled"
				j.PhaseText = "已取消"
				j.Error = "任务已取消"
			} else {
				j.Status = "error"
				j.Phase = "error"
				j.PhaseText = "压缩失败"
				j.Error = err.Error()
			}
			j.FinishedAt = now
		})
		return 0, 0, 0, "", code, err
	}

	maxBytes, maxFiles, _, budgetErr := cloudDynamicArchiveBudget(os.TempDir())
	if budgetErr != nil {
		return fail(http.StatusInsufficientStorage, budgetErr)
	}

	s.updateCloudArchiveJob(jobID, func(j *cloudArchiveJob) {
		j.Phase = "scanning"
		j.PhaseText = "正在扫描目录清单..."
		j.Percent = 1
	})

	var items []cloudPackItem
	var emptyDirs []string
	skipped := 0
	var plannedBytes int64

	for _, src := range sources {
		srcRel, srcOK := cleanCloudFMPath(src)
		if !srcOK || srcRel == "" {
			return fail(http.StatusBadRequest, fmt.Errorf("不能压缩根目录或非法路径"))
		}
		entry, found, err := lookupCloudEntry(ctx, prov, srcRel)
		if err != nil {
			return fail(http.StatusBadGateway, fmt.Errorf("读取源路径失败: %w", err))
		}
		if !found {
			return fail(http.StatusBadGateway, fmt.Errorf("文件不存在: %s", srcRel))
		}
		if err := collectCloudPackItems(ctx, prov, entry, srcRel, path.Base(srcRel), 0, maxFiles, &items, &emptyDirs, &skipped, &plannedBytes, func(fCnt int, bCnt int64, skipCnt int, cur string) {
			s.updateCloudArchiveJob(jobID, func(j *cloudArchiveJob) {
				j.TotalFiles = fCnt
				j.TotalBytes = bCnt
				j.SkippedFiles = skipCnt
				j.CurrentItem = cur
				j.PhaseText = fmt.Sprintf("正在扫描目录（已发现 %d 个文件）", fCnt)
				j.Percent = 3
			})
		}); err != nil {
			return fail(http.StatusBadGateway, fmt.Errorf("扫描目录失败: %w", err))
		}
	}

	if plannedBytes > maxBytes {
		return fail(http.StatusBadRequest, fmt.Errorf("待压缩文件总大小 (%s) 超过当前中枢临时盘可用额度 (%s)", formatCloudSize(plannedBytes), formatCloudSize(maxBytes)))
	}

	tmp, err := os.CreateTemp("", "op-cloud-zip-*")
	if err != nil {
		return fail(http.StatusInternalServerError, fmt.Errorf("创建临时压缩文件失败: %w", err))
	}
	tmpPath := tmp.Name()
	defer func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}()

	zw := zip.NewWriter(tmp)
	for _, d := range emptyDirs {
		_, _ = zw.Create(d)
	}

	totalFiles := len(items)
	var writtenBytes int64
	doneFiles := 0

	s.updateCloudArchiveJob(jobID, func(j *cloudArchiveJob) {
		j.Phase = "packing"
		j.TotalFiles = totalFiles
		j.TotalBytes = plannedBytes
		j.SkippedFiles = skipped
		if totalFiles == 0 {
			j.PhaseText = "正在生成空目录压缩包..."
			j.Percent = 75
		} else {
			j.PhaseText = fmt.Sprintf("正在下载并打包 0/%d 个文件", totalFiles)
			j.Percent = 5
		}
	})

	for _, it := range items {
		if ctx.Err() != nil {
			_ = zw.Close()
			return fail(http.StatusRequestTimeout, ctx.Err())
		}
		s.updateCloudArchiveJob(jobID, func(j *cloudArchiveJob) {
			j.CurrentItem = it.zipPath
			j.PhaseText = fmt.Sprintf("正在下载并打包 %d/%d", doneFiles+1, totalFiles)
		})

		rc, _, sz, err := prov.Download(ctx, it.srcRel)
		if err != nil {
			_ = zw.Close()
			return fail(http.StatusBadGateway, fmt.Errorf("下载文件「%s」失败: %w", it.zipPath, err))
		}
		if sz > 0 && writtenBytes+sz > maxBytes {
			_ = rc.Close()
			_ = zw.Close()
			return fail(http.StatusBadRequest, fmt.Errorf("压缩总大小超过中枢临时盘可用额度 (%s)", formatCloudSize(maxBytes)))
		}
		hdr := &zip.FileHeader{
			Name:     it.zipPath,
			Method:   zip.Deflate,
			Modified: it.modTime,
		}
		if hdr.Modified.IsZero() {
			hdr.Modified = time.Now()
		}
		wEntry, err := zw.CreateHeader(hdr)
		if err != nil {
			_ = rc.Close()
			_ = zw.Close()
			return fail(http.StatusInternalServerError, err)
		}
		remain := maxBytes - writtenBytes
		pr := &cloudProgressReader{
			r: io.LimitReader(rc, remain+1),
			onDelta: func(delta int64) {
				s.updateCloudArchiveJob(jobID, func(j *cloudArchiveJob) {
					j.DoneBytes += delta
					if j.TotalBytes > 0 {
						ratio := float64(j.DoneBytes) / float64(j.TotalBytes)
						if ratio > 1 {
							ratio = 1
						}
						j.Percent = 5 + ratio*75
					} else if totalFiles > 0 {
						j.Percent = 5 + (float64(doneFiles)/float64(totalFiles))*75
					}
				})
			},
		}
		n, copyErr := io.Copy(wEntry, pr)
		_ = rc.Close()
		if copyErr != nil {
			_ = zw.Close()
			return fail(http.StatusBadGateway, fmt.Errorf("打包文件「%s」失败: %w", it.zipPath, copyErr))
		}
		if n > remain {
			_ = zw.Close()
			return fail(http.StatusBadRequest, fmt.Errorf("压缩总大小超过中枢临时盘可用额度 (%s)", formatCloudSize(maxBytes)))
		}
		writtenBytes += n
		doneFiles++
		s.updateCloudArchiveJob(jobID, func(j *cloudArchiveJob) {
			j.DoneFiles = doneFiles
			j.DoneBytes = writtenBytes
			if j.TotalBytes > 0 {
				ratio := float64(writtenBytes) / float64(j.TotalBytes)
				if ratio > 1 {
					ratio = 1
				}
				j.Percent = 5 + ratio*75
			} else if totalFiles > 0 {
				j.Percent = 5 + (float64(doneFiles)/float64(totalFiles))*75
			}
		})
	}

	if err := zw.Close(); err != nil {
		return fail(http.StatusInternalServerError, fmt.Errorf("生成压缩包失败: %w", err))
	}
	fi, err := tmp.Stat()
	if err != nil {
		return fail(http.StatusInternalServerError, err)
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return fail(http.StatusInternalServerError, err)
	}
	archiveSize := fi.Size()

	targetRel := name
	if destRel != "" {
		targetRel = destRel + "/" + name
	}

	s.updateCloudArchiveJob(jobID, func(j *cloudArchiveJob) {
		j.Phase = "uploading"
		j.ArchiveBytes = archiveSize
		j.UploadedBytes = 0
		j.CurrentItem = name
		j.PhaseText = fmt.Sprintf("正在上传压缩包至云盘 (%s)...", formatCloudSize(archiveSize))
		j.Percent = 80
	})

	if err := ensureCloudParentDirs(ctx, prov, targetRel); err != nil {
		return fail(http.StatusBadGateway, fmt.Errorf("创建目标目录失败: %w", err))
	}
	upReader := &cloudProgressReader{
		r: tmp,
		onDelta: func(delta int64) {
			s.updateCloudArchiveJob(jobID, func(j *cloudArchiveJob) {
				j.UploadedBytes += delta
				if archiveSize > 0 {
					ratio := float64(j.UploadedBytes) / float64(archiveSize)
					if ratio > 1 {
						ratio = 1
					}
					j.Percent = 80 + ratio*19.5
				}
			})
		},
	}
	if err := prov.Upload(ctx, targetRel, upReader, archiveSize); err != nil {
		return fail(http.StatusBadGateway, fmt.Errorf("上传压缩包失败: %w", err))
	}

	s.invalidateCloudMountQuota(mount.ID)
	msg := fmt.Sprintf("压缩完成，共 %d 个文件（%s）", doneFiles, formatCloudSize(archiveSize))
	if skipped > 0 {
		msg += fmt.Sprintf("，已跳过 %d 个在线文档", skipped)
	}
	now := float64(time.Now().UnixMilli()) / 1000.0
	s.updateCloudArchiveJob(jobID, func(j *cloudArchiveJob) {
		j.Status = "done"
		j.Phase = "done"
		j.PhaseText = "压缩完成"
		j.TargetPath = "/" + targetRel
		j.UploadedBytes = archiveSize
		j.Percent = 100
		j.Message = msg
		j.FinishedAt = now
	})
	return doneFiles, skipped, archiveSize, "/" + targetRel, http.StatusOK, nil
}

func (s *Server) handleCloudFMArchive(w http.ResponseWriter, r *http.Request, mount *storage.DriveMountRecord, prov drive.CloudProvider) {
	var req struct {
		Sources []string `json:"sources"`
		Dest    string   `json:"dest"`
		Name    string   `json:"name"`
		Async   bool     `json:"async"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "无效的请求"})
		return
	}
	if len(req.Sources) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "请选择要压缩的文件"})
		return
	}
	destRel, ok := cleanCloudFMPath(req.Dest)
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "压缩位置非法"})
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = "archive.zip"
	}
	if !strings.HasSuffix(strings.ToLower(name), ".zip") {
		name += ".zip"
	}
	if !validCloudLeafName(name) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "压缩包名称无效"})
		return
	}
	destPath := "/"
	if destRel != "" {
		destPath = "/" + destRel
	}

	if req.Async {
		bgCtx, cancel := context.WithCancel(context.Background())
		job := s.createCloudArchiveJob("compress", mount.ID, mount.MountName, name, destPath, cancel)
		sourcesCopy := append([]string(nil), req.Sources...)
		mountCopy := *mount
		go func() {
			defer cancel()
			_, _, _, _, _, _ = s.runCloudArchiveCompressJob(bgCtx, job.ID, &mountCopy, prov, sourcesCopy, destRel, destPath, name)
		}()
		snap, _ := s.snapshotCloudArchiveJob(job.ID)
		writeJSON(w, http.StatusOK, map[string]any{
			"success": true,
			"async":   true,
			"job":     snap,
			"dest":    destPath,
			"name":    name,
		})
		return
	}

	syncCtx, cancel := context.WithCancel(r.Context())
	defer cancel()
	job := s.createCloudArchiveJob("compress", mount.ID, mount.MountName, name, destPath, cancel)
	count, skipped, archiveSize, targetPath, statusCode, err := s.runCloudArchiveCompressJob(syncCtx, job.ID, mount, prov, req.Sources, destRel, destPath, name)
	if err != nil {
		writeJSON(w, statusCode, map[string]any{"error": err.Error()})
		return
	}
	msg := fmt.Sprintf("压缩完成，共 %d 个文件（%s）", count, formatCloudSize(archiveSize))
	if skipped > 0 {
		msg += fmt.Sprintf("，已跳过 %d 个在线文档", skipped)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"success": true,
		"message": msg,
		"path":    targetPath,
		"dest":    destPath,
		"name":    name,
		"count":   count,
		"skipped": skipped,
	})
}
