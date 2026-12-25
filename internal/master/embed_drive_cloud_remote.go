package master

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/drive"
	"github.com/HANLINGVABCN/omnipulse/internal/security"
	"github.com/HANLINGVABCN/omnipulse/internal/storage"
)

const (
	cloudRemoteMaxBytes    = 512 << 20
	cloudRemoteDownloadDir = "Downloads"
)

// ==================== 3. Remote / Offline Download (URL -> Cloud Drive) ====================

type cloudRemoteTask struct {
	mu         sync.Mutex
	ID         string
	MountID    string
	URL        string
	DestDir    string // relative dir (e.g. "Downloads" or "Movies")
	Name       string
	Status     string // queued | downloading | paused | done | error | canceled
	Size       int64
	Loaded     int64
	CreatedAt  float64
	StartedAt  float64
	FinishedAt float64
	DeletedAt  float64
	Path       string
	Error      string
	LastBps    float64
	MaxBps     float64
	Samples    []float64
	cancelFn   context.CancelFunc
	pauseReq   bool
	runGen     uint64
}

func (t *cloudRemoteTask) snapshot() map[string]any {
	t.mu.Lock()
	defer t.mu.Unlock()
	samples := make([]float64, len(t.Samples))
	copy(samples, t.Samples)
	return map[string]any{
		"id":         t.ID,
		"kind":       "remote",
		"url":        t.URL,
		"name":       t.Name,
		"status":     t.Status,
		"size":       t.Size,
		"loaded":     t.Loaded,
		"createdAt":  t.CreatedAt,
		"startedAt":  t.StartedAt,
		"finishedAt": t.FinishedAt,
		"deletedAt":  t.DeletedAt,
		"path":       t.Path,
		"error":      t.Error,
		"lastBps":    t.LastBps,
		"maxBps":     t.MaxBps,
		"samples":    samples,
	}
}

func deriveRemoteFilename(rawURL string, contentDisp string) string {
	if contentDisp != "" {
		if _, params, err := mime.ParseMediaType(contentDisp); err == nil {
			if fn := strings.TrimSpace(params["filename"]); validCloudLeafName(fn) {
				return fn
			}
		}
	}
	if u, err := url.Parse(rawURL); err == nil {
		base := path.Base(strings.TrimRight(u.Path, "/"))
		if unesc, uErr := url.PathUnescape(base); uErr == nil && unesc != "" {
			base = unesc
		}
		if validCloudLeafName(base) {
			return base
		}
	}
	return fmt.Sprintf("download_%d.bin", time.Now().Unix())
}

func (s *Server) listCloudTasksForMount(mountID string, trash bool) []map[string]any {
	s.cloudTaskMu.Lock()
	src := s.cloudTasks
	if trash {
		src = s.cloudTaskTrash
	}
	list := make([]*cloudRemoteTask, 0)
	for _, t := range src {
		if t.MountID == mountID {
			list = append(list, t)
		}
	}
	s.cloudTaskMu.Unlock()

	items := make([]map[string]any, 0, len(list))
	for _, t := range list {
		items = append(items, t.snapshot())
	}
	sort.Slice(items, func(i, j int) bool {
		key := "createdAt"
		if trash {
			key = "deletedAt"
		}
		a, _ := items[i][key].(float64)
		b, _ := items[j][key].(float64)
		return a > b
	})
	return items
}

func (s *Server) startCloudRemoteWorker(task *cloudRemoteTask) {
	ctx, cancel := context.WithCancel(context.Background())
	task.mu.Lock()
	task.runGen++
	myGen := task.runGen
	task.cancelFn = cancel
	task.pauseReq = false
	task.Status = "downloading"
	if task.StartedAt == 0 {
		task.StartedAt = float64(time.Now().Unix())
	}
	task.Error = ""
	rawURL := task.URL
	mountID := task.MountID
	task.mu.Unlock()

	go func() {
		defer cancel()
		setFail := func(msg string) {
			task.mu.Lock()
			if task.runGen == myGen && task.Status != "canceled" && task.Status != "paused" {
				task.Status = "error"
				task.Error = msg
				task.FinishedAt = float64(time.Now().Unix())
			}
			if task.runGen == myGen {
				task.LastBps = 0
			}
			task.mu.Unlock()
		}

		client := &http.Client{
			Transport: &http.Transport{
				DialContext: security.SafeDialContext(15*time.Second, drive.AllowPrivateEndpointsForTest),
			},
			Timeout: 30 * time.Minute,
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
		if err != nil {
			setFail(err.Error())
			return
		}
		req.Header.Set("User-Agent", "OmniPulse-CloudDrive/1.0")
		resp, err := client.Do(req)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			setFail("下载请求失败: " + err.Error())
			return
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			setFail(fmt.Sprintf("远端返回 HTTP %d", resp.StatusCode))
			return
		}
		if resp.ContentLength > cloudRemoteMaxBytes {
			setFail(fmt.Sprintf("文件超过单次离线下载上限 (%s)", formatCloudSize(cloudRemoteMaxBytes)))
			return
		}

		fn := deriveRemoteFilename(rawURL, resp.Header.Get("Content-Disposition"))
		task.mu.Lock()
		task.Name = fn
		if resp.ContentLength > 0 {
			task.Size = resp.ContentLength
		}
		destDir := task.DestDir
		if destDir == "" {
			task.Path = "/" + fn
		} else {
			task.Path = "/" + destDir + "/" + fn
		}
		task.mu.Unlock()

		tmp, err := os.CreateTemp("", "op-cloud-rdl-*")
		if err != nil {
			setFail("创建临时文件失败: " + err.Error())
			return
		}
		tmpPath := tmp.Name()
		defer func() {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}()

		buf := make([]byte, 64*1024)
		var total int64
		lastTick := time.Now()
		var lastBytes int64
		for {
			n, rErr := resp.Body.Read(buf)
			if n > 0 {
				if total+int64(n) > cloudRemoteMaxBytes {
					setFail(fmt.Sprintf("文件超过单次离线下载上限 (%s)", formatCloudSize(cloudRemoteMaxBytes)))
					return
				}
				if _, wErr := tmp.Write(buf[:n]); wErr != nil {
					setFail("写入临时文件失败: " + wErr.Error())
					return
				}
				total += int64(n)
				now := time.Now()
				dt := now.Sub(lastTick).Seconds()
				if dt >= 0.4 {
					bps := float64(total-lastBytes) / dt
					task.mu.Lock()
					task.Loaded = total
					task.LastBps = bps
					if bps > task.MaxBps {
						task.MaxBps = bps
					}
					task.Samples = append(task.Samples, bps)
					if len(task.Samples) > 40 {
						task.Samples = task.Samples[len(task.Samples)-40:]
					}
					task.mu.Unlock()
					lastTick = now
					lastBytes = total
				}
			}
			if rErr == io.EOF {
				break
			}
			if rErr != nil {
				if ctx.Err() != nil {
					return
				}
				setFail("下载流中断: " + rErr.Error())
				return
			}
		}

		if _, err := tmp.Seek(0, io.SeekStart); err != nil {
			setFail("读取临时文件失败: " + err.Error())
			return
		}
		mount, err := s.store.GetDriveMountByID(mountID)
		if err != nil || mount == nil || !mount.Enabled {
			setFail("目标云盘已停用或不存在")
			return
		}
		prov, err := s.openCloudMountProvider(mount)
		if err != nil {
			setFail("连接云盘失败: " + err.Error())
			return
		}
		task.mu.Lock()
		destDir = task.DestDir
		task.mu.Unlock()
		fullRel := fn
		if destDir != "" {
			fullRel = destDir + "/" + fn
		}
		if err := ensureCloudParentDirs(ctx, prov, fullRel); err != nil {
			if ctx.Err() != nil {
				return
			}
			setFail("创建目标目录失败: " + err.Error())
			return
		}
		if err := prov.Upload(ctx, fullRel, tmp, total); err != nil {
			if ctx.Err() != nil {
				return
			}
			setFail("上传到云盘失败: " + err.Error())
			return
		}
		s.invalidateCloudMountQuota(mountID)

		task.mu.Lock()
		if task.runGen == myGen {
			task.Status = "done"
			task.Size = total
			task.Loaded = total
			task.LastBps = 0
			task.FinishedAt = float64(time.Now().Unix())
			task.Error = ""
		}
		task.mu.Unlock()
	}()
}

func (s *Server) handleCloudFMRemoteDownloads(w http.ResponseWriter, r *http.Request, mount *storage.DriveMountRecord) {
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "items": s.listCloudTasksForMount(mount.ID, false)})
}

func (s *Server) handleCloudFMTasks(w http.ResponseWriter, r *http.Request, mount *storage.DriveMountRecord) {
	items := s.listCloudTasksForMount(mount.ID, false)
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "items": items, "tasks": items})
}

func (s *Server) handleCloudFMTasksTrash(w http.ResponseWriter, r *http.Request, mount *storage.DriveMountRecord) {
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "items": s.listCloudTasksForMount(mount.ID, true)})
}

func (s *Server) handleCloudFMRemoteDownloadStart(w http.ResponseWriter, r *http.Request, mount *storage.DriveMountRecord) {
	var req struct {
		URL  string `json:"url"`
		Dest string `json:"dest"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "无效的请求"})
		return
	}
	rawURL := strings.TrimSpace(req.URL)
	if _, err := security.ValidateExternalURL(rawURL, drive.AllowPrivateEndpointsForTest); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "下载地址无效或被安全策略拦截: " + err.Error()})
		return
	}
	destDir := cloudRemoteDownloadDir
	if strings.TrimSpace(req.Dest) != "" {
		cleaned, ok := cleanCloudFMPath(req.Dest)
		if !ok {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "保存目录路径非法"})
			return
		}
		destDir = cleaned
	}
	pathDisplay := "/"
	if destDir != "" {
		pathDisplay = "/" + destDir
	}
	tid := "crd_" + randomCloudTaskID()[4:]
	now := float64(time.Now().Unix())
	task := &cloudRemoteTask{
		ID:        tid,
		MountID:   mount.ID,
		URL:       rawURL,
		DestDir:   destDir,
		Name:      deriveRemoteFilename(rawURL, ""),
		Status:    "queued",
		CreatedAt: now,
		Path:      pathDisplay,
		Samples:   []float64{},
	}
	s.cloudTaskMu.Lock()
	if s.cloudTasks == nil {
		s.cloudTasks = make(map[string]*cloudRemoteTask)
	}
	s.cloudTasks[tid] = task
	s.cloudTaskMu.Unlock()

	s.startCloudRemoteWorker(task)
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "task": task.snapshot()})
}

func (s *Server) handleCloudFMRemoteDownloadCancel(w http.ResponseWriter, r *http.Request, mount *storage.DriveMountRecord) {
	var req struct {
		ID     string `json:"id"`
		Action string `json:"action"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&req)
	id := strings.TrimSpace(req.ID)
	action := strings.ToLower(strings.TrimSpace(req.Action))
	if action == "" {
		action = "pause"
	}
	s.cloudTaskMu.Lock()
	task := s.cloudTasks[id]
	s.cloudTaskMu.Unlock()
	if task == nil || task.MountID != mount.ID {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "任务不存在"})
		return
	}
	task.mu.Lock()
	if task.Status == "done" || task.Status == "canceled" {
		task.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "message": "任务已结束"})
		return
	}
	if action == "cancel" {
		task.Status = "canceled"
		task.FinishedAt = float64(time.Now().Unix())
	} else {
		task.Status = "paused"
		task.pauseReq = true
	}
	cancel := task.cancelFn
	task.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	msg := "任务已暂停"
	if action == "cancel" {
		msg = "任务已取消"
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "message": msg})
}

func (s *Server) handleCloudFMRemoteDownloadResume(w http.ResponseWriter, r *http.Request, mount *storage.DriveMountRecord) {
	var req struct {
		ID string `json:"id"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&req)
	id := strings.TrimSpace(req.ID)
	s.cloudTaskMu.Lock()
	task := s.cloudTasks[id]
	s.cloudTaskMu.Unlock()
	if task == nil || task.MountID != mount.ID {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "任务不存在"})
		return
	}
	task.mu.Lock()
	st := task.Status
	task.mu.Unlock()
	if st == "done" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "任务已完成，无需继续"})
		return
	}
	if st == "canceled" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "任务已取消，无法继续"})
		return
	}
	if st == "downloading" {
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "task": task.snapshot(), "message": "任务正在下载"})
		return
	}
	s.startCloudRemoteWorker(task)
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "task": task.snapshot()})
}

func (s *Server) deleteCloudTasks(mountID string, ids []string, permanent bool) {
	now := float64(time.Now().Unix())
	s.cloudTaskMu.Lock()
	if s.cloudTaskTrash == nil {
		s.cloudTaskTrash = make(map[string]*cloudRemoteTask)
	}
	for _, id := range ids {
		if t := s.cloudTasks[id]; t != nil && t.MountID == mountID {
			t.mu.Lock()
			cancel := t.cancelFn
			if t.Status == "downloading" || t.Status == "queued" {
				t.Status = "canceled"
				t.FinishedAt = now
			}
			t.DeletedAt = now
			t.mu.Unlock()
			if cancel != nil {
				cancel()
			}
			delete(s.cloudTasks, id)
			if !permanent {
				s.cloudTaskTrash[id] = t
			}
		} else if permanent {
			if t := s.cloudTaskTrash[id]; t != nil && t.MountID == mountID {
				delete(s.cloudTaskTrash, id)
			}
		}
	}
	s.cloudTaskMu.Unlock()

	// Also clean up any paused/incomplete cloud chunked upload temp files for deleted upload records
	s.cloudUpMu.Lock()
	var staleTempPaths []string
	for _, id := range ids {
		if sess := s.cloudUploads[id]; sess != nil && sess.mountID == mountID {
			delete(s.cloudUploads, id)
			sess.mu.Lock()
			if sess.tempPath != "" {
				staleTempPaths = append(staleTempPaths, sess.tempPath)
			}
			sess.mu.Unlock()
		}
	}
	s.cloudUpMu.Unlock()
	for _, p := range staleTempPaths {
		_ = os.Remove(p)
	}
}

func (s *Server) handleCloudFMRemoteDownloadDelete(w http.ResponseWriter, r *http.Request, mount *storage.DriveMountRecord) {
	var req struct {
		ID string `json:"id"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&req)
	id := strings.TrimSpace(req.ID)
	if id == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "缺少任务 id"})
		return
	}
	s.deleteCloudTasks(mount.ID, []string{id}, false)
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "message": "已删除"})
}

func (s *Server) handleCloudFMTasksDelete(w http.ResponseWriter, r *http.Request, mount *storage.DriveMountRecord) {
	var req struct {
		Items []struct {
			ID string `json:"id"`
		} `json:"items"`
		IDs       []string `json:"ids"`
		Permanent bool     `json:"permanent"`
		Trash     *bool    `json:"trash"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req)
	ids := append([]string(nil), req.IDs...)
	for _, it := range req.Items {
		if strings.TrimSpace(it.ID) != "" {
			ids = append(ids, strings.TrimSpace(it.ID))
		}
	}
	permanent := req.Permanent || (req.Trash != nil && !*req.Trash)
	s.deleteCloudTasks(mount.ID, ids, permanent)
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "message": "已删除"})
}

func (s *Server) handleCloudFMTasksRestore(w http.ResponseWriter, r *http.Request, mount *storage.DriveMountRecord) {
	var req struct {
		Items []struct {
			ID string `json:"id"`
		} `json:"items"`
		IDs []string `json:"ids"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req)
	ids := append([]string(nil), req.IDs...)
	for _, it := range req.Items {
		if strings.TrimSpace(it.ID) != "" {
			ids = append(ids, strings.TrimSpace(it.ID))
		}
	}
	s.cloudTaskMu.Lock()
	if s.cloudTasks == nil {
		s.cloudTasks = make(map[string]*cloudRemoteTask)
	}
	for _, id := range ids {
		if t := s.cloudTaskTrash[id]; t != nil && t.MountID == mount.ID {
			t.mu.Lock()
			t.DeletedAt = 0
			t.mu.Unlock()
			s.cloudTasks[id] = t
			delete(s.cloudTaskTrash, id)
		}
	}
	s.cloudTaskMu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "message": "已还原"})
}
