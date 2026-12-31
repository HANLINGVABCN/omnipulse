package master

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/HANLINGVABCN/omnipulse/internal/drive"
	"github.com/HANLINGVABCN/omnipulse/internal/storage"
)

const (
	cloudMaxTextEditBytes = 2 << 20 // 2 MiB
	cloudMaxUploadBytes   = 2 << 30 // 2 GiB per chunked upload session
	cloudUploadIdleTTL    = 2 * time.Hour
)

type cloudUploadSession struct {
	mu        sync.Mutex
	id        string
	mountID   string
	relPath   string
	size      int64
	offset    int64
	tempPath  string
	createdAt time.Time
	updatedAt time.Time
	done      bool
}

func (s *Server) cleanupStaleCloudUploadsLocked(now time.Time) {
	if s.cloudUploads == nil {
		return
	}
	for id, u := range s.cloudUploads {
		u.mu.Lock()
		stale := now.Sub(u.updatedAt) > cloudUploadIdleTTL
		tp := u.tempPath
		u.mu.Unlock()
		if stale {
			if tp != "" {
				_ = os.Remove(tp)
			}
			delete(s.cloudUploads, id)
		}
	}
}

func randomCloudTaskID() string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return "cup_" + hex.EncodeToString(b[:])
}

func formatCloudSize(n int64) string {
	if n < 0 {
		n = 0
	}
	if n < 1024 {
		return fmt.Sprintf("%d B", n)
	}
	v := float64(n)
	units := []string{"B", "KB", "MB", "GB", "TB", "PB"}
	for i, u := range units {
		if v < 1024 || i == len(units)-1 {
			return fmt.Sprintf("%.1f %s", v, u)
		}
		v /= 1024
	}
	return fmt.Sprintf("%.1f PB", v)
}

func cleanCloudFMPath(raw string) (string, bool) {
	s := strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/")
	if s == "" || s == "/" {
		return "", true
	}
	for _, seg := range strings.Split(s, "/") {
		if seg == ".." {
			return "", false
		}
	}
	c := strings.TrimPrefix(path.Clean("/"+s), "/")
	if c == "." {
		c = ""
	}
	return c, true
}

func validCloudLeafName(name string) bool {
	name = strings.TrimSpace(name)
	if name == "" || name == "." || name == ".." {
		return false
	}
	if strings.ContainsAny(name, "/\\\x00") {
		return false
	}
	return true
}

func cloudEntryToFMItem(e drive.CloudEntry) map[string]any {
	rel := strings.TrimPrefix(strings.ReplaceAll(strings.TrimSpace(e.Path), "\\", "/"), "/")
	fmPath := "/" + rel
	if rel == "" {
		fmPath = "/"
	}
	modUnix := float64(0)
	modStr := ""
	if !e.ModTime.IsZero() {
		modUnix = float64(e.ModTime.Unix())
		modStr = e.ModTime.Local().Format("2006-01-02 15:04:05")
	}
	sz := e.Size
	if e.IsDir || sz < 0 {
		sz = 0
	}
	return map[string]any{
		"name":        e.Name,
		"path":        fmPath,
		"isDir":       e.IsDir,
		"size":        sz,
		"modified":    modUnix,
		"modifiedStr": modStr,
	}
}

func cloudDiskPayload(mount *storage.DriveMountRecord, q drive.CloudQuota) map[string]any {
	used := int64(q.Used)
	total := int64(q.Total)
	free := int64(0)
	pct := 0.0
	if total > 0 {
		if total > used {
			free = total - used
		}
		pct = float64(int64((float64(used)/float64(total))*1000+0.5)) / 10.0
	}

	rootSize := used
	other := int64(0)
	if q.HasDriveUsed {
		rootSize = int64(q.DriveUsed)
		if rootSize > used {
			rootSize = used
		}
		if used > rootSize {
			other = used - rootSize
		}
	}

	totalStr := formatCloudSize(total)
	usedStr := formatCloudSize(used)
	freeStr := formatCloudSize(free)
	rootSizeStr := formatCloudSize(rootSize)
	otherStr := formatCloudSize(other)

	kind := ""
	mountName := ""
	if mount != nil {
		kind = mount.Kind
		mountName = mount.MountName
	}

	storageMode := "cloud_quota"
	summaryText := ""
	summaryTitle := ""

	switch {
	case q.IsFreeTier && total > 0:
		storageMode = "free_tier"
		if used > total {
			summaryText = fmt.Sprintf("已存 %s / 超月免费额度 %s（按量）", usedStr, totalStr)
		} else {
			summaryText = fmt.Sprintf("已存 %s / 月免费额度 %s（剩 %s）", usedStr, totalStr, freeStr)
		}
		summaryTitle = fmt.Sprintf("对象存储无固定总容量上限；%s 为每月免费存储额度，超出部分按量计费（非硬盘容量）", totalStr)
	case total <= 0:
		storageMode = "elastic"
		if kind == "s3" {
			if used > 0 {
				summaryText = fmt.Sprintf("已存 %s · 按量计费（无固定容量）", usedStr)
			} else {
				summaryText = "对象存储 · 按量计费（无固定容量）"
			}
			summaryTitle = "S3 协议无固定总容量概念，存储空间按实际用量弹性计费"
		} else if used > 0 {
			summaryText = fmt.Sprintf("已用 %s · 云端动态容量", usedStr)
			summaryTitle = "当前云盘未设置固定总容量上限"
		} else {
			summaryText = "云端动态容量（无固定总容量）"
			summaryTitle = "当前云盘未上报固定总容量"
		}
	case kind == "node_dir":
		storageMode = "node_disk"
		if q.HasDriveUsed {
			if other > 0 {
				summaryText = fmt.Sprintf("网盘文件 %s / 其他 %s / 可用 %s / 总 %s", rootSizeStr, otherStr, freeStr, totalStr)
				summaryTitle = fmt.Sprintf("服务器分区：目录文件 %s，其他占用（含系统/分区预留等）%s，可用 %s，总容量 %s", rootSizeStr, otherStr, freeStr, totalStr)
			} else {
				summaryText = fmt.Sprintf("网盘文件 %s / 可用 %s / 总 %s", rootSizeStr, freeStr, totalStr)
				summaryTitle = fmt.Sprintf("服务器分区：目录文件 %s，可用 %s，总容量 %s", rootSizeStr, freeStr, totalStr)
			}
		} else {
			summaryText = fmt.Sprintf("已用 %s / 可用 %s / 总 %s", usedStr, freeStr, totalStr)
			summaryTitle = fmt.Sprintf("已用 %s，剩余可用 %s，总容量 %s", usedStr, freeStr, totalStr)
		}
	default:
		storageMode = "cloud_quota"
		summaryText = fmt.Sprintf("已用 %s / 可用 %s / 总 %s", usedStr, freeStr, totalStr)
		if q.HasDriveUsed && other > 0 {
			summaryTitle = fmt.Sprintf("已用 %s（含网盘 %s，邮箱/相册等 %s），剩余可用 %s，总配额 %s", usedStr, rootSizeStr, otherStr, freeStr, totalStr)
		} else {
			summaryTitle = fmt.Sprintf("已用 %s，剩余可用 %s，总容量 %s", usedStr, freeStr, totalStr)
		}
	}

	return map[string]any{
		"total":                total,
		"used":                 used,
		"free":                 free,
		"other":                other,
		"rootSize":             rootSize,
		"rootAllocatedSize":    rootSize,
		"rootSizeUpdatedAt":    float64(time.Now().Unix()),
		"rootPath":             "/" + mountName,
		"totalStr":             totalStr,
		"usedStr":              usedStr,
		"freeStr":              freeStr,
		"otherStr":             otherStr,
		"rootSizeStr":          rootSizeStr,
		"rootAllocatedSizeStr": rootSizeStr,
		"percent":              pct,
		"storageMode":          storageMode,
		"providerKind":         kind,
		"isFreeTier":           q.IsFreeTier,
		"hasDriveUsed":         q.HasDriveUsed,
		"summaryText":          summaryText,
		"summaryTitle":         summaryTitle,
	}
}

func (s *Server) cloudPinnedKey(mountID string) string {
	return "cloud_drive_pinned:" + mountID
}

func (s *Server) loadCloudPinned(mountID string) []string {
	raw, ok, _ := s.store.GetKV(s.cloudPinnedKey(mountID))
	if !ok || strings.TrimSpace(raw) == "" {
		return []string{}
	}
	var out []string
	if err := json.Unmarshal([]byte(raw), &out); err != nil || out == nil {
		return []string{}
	}
	return out
}

func (s *Server) saveCloudPinned(mountID string, pinned []string) {
	if pinned == nil {
		pinned = []string{}
	}
	b, _ := json.Marshal(pinned)
	_ = s.store.SetKV(s.cloudPinnedKey(mountID), string(b))
}

type cachedCloudProvider struct {
	fingerprint string
	prov        drive.CloudProvider
}

func (s *Server) openCloudMountProvider(mount *storage.DriveMountRecord) (drive.CloudProvider, error) {
	rawCfg := s.decryptSecret(mount.ConfigJSON)
	sum := sha256.Sum256([]byte(mount.Kind + "\x00" + rawCfg))
	fp := hex.EncodeToString(sum[:])

	s.cloudProvMu.Lock()
	if s.cloudProviders != nil {
		if hit, ok := s.cloudProviders[mount.ID]; ok && hit.fingerprint == fp && hit.prov != nil {
			s.cloudProvMu.Unlock()
			return hit.prov, nil
		}
	}
	s.cloudProvMu.Unlock()

	var cfg drive.CloudMountConfig
	_ = json.Unmarshal([]byte(rawCfg), &cfg)
	var (
		prov drive.CloudProvider
		err  error
	)
	if mount.Kind == "node_dir" {
		cleanDir, vErr := drive.ValidateNodeDirPath(cfg.RootPath)
		if vErr != nil {
			return nil, vErr
		}
		if strings.TrimSpace(cfg.NodeID) == "" {
			return nil, fmt.Errorf("未配置目标服务器节点")
		}
		prov = &nodeDirCloudProvider{
			srv:     s,
			nodeID:  strings.TrimSpace(cfg.NodeID),
			rootDir: cleanDir,
		}
	} else {
		prov, err = drive.NewCloudProvider(mount.Kind, cfg)
		if err != nil {
			return nil, err
		}
	}

	s.cloudProvMu.Lock()
	if s.cloudProviders == nil {
		s.cloudProviders = make(map[string]cachedCloudProvider)
	}
	s.cloudProviders[mount.ID] = cachedCloudProvider{fingerprint: fp, prov: prov}
	s.cloudProvMu.Unlock()
	return prov, nil
}

func (s *Server) serveEmbeddedCloudDriveFastShell(w http.ResponseWriter, r *http.Request, mount *storage.DriveMountRecord, prov drive.CloudProvider) bool {
	htmlBytes := drive.EmbeddedFileManagerHTML()
	if len(htmlBytes) == 0 {
		return false
	}

	preload := map[string]drivePreloadItem{
		"/api/auth/status": {
			Status: http.StatusOK,
			Body:   `{"authenticated":true,"authRequired":false,"auth_required":false,"username":"admin"}`,
		},
	}

	tasksBytes, _ := json.Marshal(map[string]any{"success": true, "items": s.listCloudTasksForMount(mount.ID, false)})
	preload["/api/tasks"] = drivePreloadItem{
		Status: http.StatusOK,
		Body:   string(tasksBytes),
	}

	pinnedBytes, _ := json.Marshal(map[string]any{"pinned": s.loadCloudPinned(mount.ID)})
	preload["/api/pinned"] = drivePreloadItem{
		Status: http.StatusOK,
		Body:   string(pinnedBytes),
	}

	rawInit := strings.TrimSpace(r.URL.Query().Get("initPath"))
	if rawInit == "" {
		rawInit = strings.TrimSpace(r.URL.Query().Get("path"))
	}
	initRel, initOK := cleanCloudFMPath(rawInit)
	initNorm := "/"
	if initOK && initRel != "" {
		initNorm = "/" + initRel
	} else {
		initRel = ""
	}

	var pmu sync.Mutex
	var wg sync.WaitGroup
	pctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	wg.Add(2)
	go func() {
		defer wg.Done()
		q, _ := s.getCloudMountQuotaCached(pctx, mount, false)
		b, _ := json.Marshal(cloudDiskPayload(mount, q))
		pmu.Lock()
		preload["/api/disk"] = drivePreloadItem{Status: http.StatusOK, Body: string(b)}
		pmu.Unlock()
	}()
	go func() {
		defer wg.Done()
		if entries, err := prov.List(pctx, initRel); err == nil {
			items := make([]map[string]any, 0, len(entries))
			for _, e := range entries {
				items = append(items, cloudEntryToFMItem(e))
			}
			b, _ := json.Marshal(map[string]any{"path": initNorm, "items": items})
			pmu.Lock()
			preload["/api/list?path="+initNorm] = drivePreloadItem{Status: http.StatusOK, Body: string(b)}
			pmu.Unlock()
		}
	}()
	wg.Wait()

	preloadJSON, _ := json.Marshal(preload)
	safePreload := strings.ReplaceAll(string(preloadJSON), "</", `<\/`)

	bridgeJS, _ := fs.ReadFile(webFS, "web/js/embed-drive-bridge.js")
	bridgeCSS, _ := fs.ReadFile(webFS, "web/css/embed-drive-bridge.css")
	safeJS := strings.ReplaceAll(string(bridgeJS), "</script", `<\/script`)
	safeCSS := strings.ReplaceAll(string(bridgeCSS), "</style", `<\/style`)

	basePrefix := "/embed/drive/mount/" + url.PathEscape(mount.ID)
	inject := fmt.Sprintf(
		`<script>window.__OP_DRIVE_BASE=%q;window.__OP_DRIVE_MOUNT_NAME=%q;window.__OP_DRIVE_MOUNT_ID=%q;window.__OP_DRIVE_KIND=%q;window.__OP_INIT_PATH=%q;window.__OP_PRELOAD=%s;</script><script>%s</script><style>%s</style>`,
		basePrefix, mount.MountName, mount.ID, mount.Kind, initNorm, safePreload, safeJS, safeCSS,
	)

	htmlStr := string(htmlBytes)
	if idx := strings.Index(strings.ToLower(htmlStr), "<head>"); idx >= 0 {
		pos := idx + len("<head>")
		htmlStr = htmlStr[:pos] + inject + htmlStr[pos:]
	} else {
		htmlStr = inject + htmlStr
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Add("Vary", "Accept-Encoding")
		w.WriteHeader(http.StatusOK)
		gz := gzip.NewWriter(w)
		_, _ = io.WriteString(gz, htmlStr)
		_ = gz.Close()
		return true
	}
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, htmlStr)
	return true
}

// handleEmbedCloudDrive serves the full webdav-filemanager UI & REST API over any external CloudProvider
// (Google Drive, OneDrive, S3/R2, External WebDAV) at /embed/drive/mount/<mountID>/*.
func (s *Server) handleEmbedCloudDrive(w http.ResponseWriter, r *http.Request, rest string) {
	if rest == "" {
		http.NotFound(w, r)
		return
	}
	slashIdx := strings.IndexByte(rest, '/')
	if slashIdx < 0 {
		target := "/embed/drive/mount/" + rest + "/"
		if r.URL.RawQuery != "" {
			target += "?" + r.URL.RawQuery
		}
		http.Redirect(w, r, target, http.StatusFound)
		return
	}
	mountID := strings.TrimSpace(rest[:slashIdx])
	subPath := rest[slashIdx:]
	if mountID == "" {
		http.NotFound(w, r)
		return
	}
	if subPath == "" {
		subPath = "/"
	}

	mount, err := s.store.GetDriveMountByID(mountID)
	if err != nil || mount == nil || mount.Kind == "node" {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "外部网盘挂载不存在"})
		return
	}
	if !mount.Enabled {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "该外部网盘当前已停用"})
		return
	}
	prov, err := s.openCloudMountProvider(mount)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}

	if r.Method == http.MethodGet && (subPath == "/" || subPath == "/index.html") {
		if s.serveEmbeddedCloudDriveFastShell(w, r, mount, prov) {
			return
		}
		http.Error(w, "filemanager asset missing", http.StatusInternalServerError)
		return
	}

	lp := strings.TrimRight(strings.ToLower(subPath), "/")
	if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
		if !isSameOriginDriveRequest(r) {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "跨站请求被拒绝"})
			return
		}
		if lp == "/api/auth/login" || lp == "/api/auth/logout" || lp == "/api/auth/change-account" || lp == "/api/auth/change-password" {
			writeJSON(w, http.StatusForbidden, map[string]any{
				"error": "网盘鉴权已由 OmniPulse 主控制台统一接管，无需独立账号或登出",
			})
			return
		}
	}

	switch {
	case (r.Method == http.MethodGet || r.Method == http.MethodHead) && lp == "/api/auth/status":
		writeJSON(w, http.StatusOK, map[string]any{
			"authenticated": true,
			"authRequired":  false,
			"auth_required": false,
			"username":      "admin",
		})
	case r.Method == http.MethodGet && lp == "/api/list":
		s.handleCloudFMList(w, r, prov)
	case r.Method == http.MethodGet && lp == "/api/disk":
		ref := r.URL.Query().Get("refresh")
		force := ref == "1" || strings.EqualFold(ref, "true") || strings.EqualFold(ref, "yes")
		q, _ := s.getCloudMountQuotaCached(r.Context(), mount, force)
		writeJSON(w, http.StatusOK, cloudDiskPayload(mount, q))
	case r.Method == http.MethodGet && lp == "/api/fileinfo":
		s.handleCloudFMFileInfo(w, r, mount, prov)
	case (r.Method == http.MethodGet || r.Method == http.MethodHead) && lp == "/api/download":
		s.handleCloudFMDownload(w, r, prov)
	case r.Method == http.MethodGet && lp == "/api/text":
		s.handleCloudFMTextGet(w, r, prov)
	case r.Method == http.MethodGet && lp == "/api/pinned":
		writeJSON(w, http.StatusOK, map[string]any{"pinned": s.loadCloudPinned(mount.ID)})
	case r.Method == http.MethodPost && lp == "/api/pinned":
		s.handleCloudFMPinnedPost(w, r, mount)
	case r.Method == http.MethodGet && lp == "/api/file-trash-list":
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "items": []any{}})
	case r.Method == http.MethodGet && lp == "/api/shares":
		s.handleCloudFMShares(w, r, mount)
	case r.Method == http.MethodGet && lp == "/api/share-detail":
		s.handleCloudFMShareDetail(w, r, mount)
	case r.Method == http.MethodPost && lp == "/api/share":
		s.handleCloudFMShareCreate(w, r, mount, prov)
	case r.Method == http.MethodPost && lp == "/api/share-delete":
		s.handleCloudFMShareDelete(w, r, mount)
	case r.Method == http.MethodPost && lp == "/api/share-restore":
		s.handleCloudFMShareRestore(w, r, mount)
	case r.Method == http.MethodPost && lp == "/api/share-purge":
		s.handleCloudFMSharePurge(w, r, mount)
	case r.Method == http.MethodPost && lp == "/api/share-trash-clear":
		s.handleCloudFMShareTrashClear(w, r, mount)
	case r.Method == http.MethodGet && lp == "/api/remote-downloads":
		s.handleCloudFMRemoteDownloads(w, r, mount)
	case r.Method == http.MethodGet && lp == "/api/tasks":
		s.handleCloudFMTasks(w, r, mount)
	case r.Method == http.MethodGet && lp == "/api/tasks-trash":
		s.handleCloudFMTasksTrash(w, r, mount)
	case r.Method == http.MethodPost && lp == "/api/remote-download":
		s.handleCloudFMRemoteDownloadStart(w, r, mount)
	case r.Method == http.MethodPost && lp == "/api/remote-download-cancel":
		s.handleCloudFMRemoteDownloadCancel(w, r, mount)
	case r.Method == http.MethodPost && lp == "/api/remote-download-resume":
		s.handleCloudFMRemoteDownloadResume(w, r, mount)
	case r.Method == http.MethodPost && lp == "/api/remote-download-delete":
		s.handleCloudFMRemoteDownloadDelete(w, r, mount)
	case r.Method == http.MethodPost && lp == "/api/tasks-delete":
		s.handleCloudFMTasksDelete(w, r, mount)
	case r.Method == http.MethodPost && lp == "/api/tasks-restore":
		s.handleCloudFMTasksRestore(w, r, mount)
	case r.Method == http.MethodPost && lp == "/api/archive":
		s.handleCloudFMArchive(w, r, mount, prov)
	case r.Method == http.MethodPost && lp == "/api/extract":
		s.handleCloudFMExtract(w, r, mount, prov)
	case r.Method == http.MethodGet && lp == "/api/archive-jobs":
		s.handleCloudFMArchiveJobs(w, r, mount)
	case r.Method == http.MethodPost && lp == "/api/archive-job-cancel":
		s.handleCloudFMArchiveJobCancel(w, r, mount)
	case r.Method == http.MethodGet && lp == "/api/archive-list":
		s.handleCloudFMArchiveList(w, r, prov)
	case (r.Method == http.MethodGet || r.Method == http.MethodHead) && lp == "/api/archive-entry":
		s.handleCloudFMArchiveEntry(w, r, prov)
	case r.Method == http.MethodPost && lp == "/api/mkdir":
		s.handleCloudFMMkdir(w, r, prov)
	case r.Method == http.MethodPost && lp == "/api/create-text":
		s.handleCloudFMCreateText(w, r, mount, prov)
	case r.Method == http.MethodPost && lp == "/api/save-text":
		s.handleCloudFMSaveText(w, r, mount, prov)
	case r.Method == http.MethodPost && lp == "/api/rename":
		s.handleCloudFMRename(w, r, prov)
	case r.Method == http.MethodPost && lp == "/api/move":
		s.handleCloudFMMove(w, r, prov)
	case r.Method == http.MethodPost && lp == "/api/copy":
		s.handleCloudFMCopy(w, r, mount, prov)
	case r.Method == http.MethodPost && lp == "/api/delete":
		s.handleCloudFMDelete(w, r, mount, prov)
	case r.Method == http.MethodPost && lp == "/api/upload":
		s.handleCloudFMUploadDirect(w, r, mount, prov)
	case r.Method == http.MethodPost && lp == "/api/upload-init":
		s.handleCloudFMUploadInit(w, r, mount)
	case r.Method == http.MethodPost && lp == "/api/upload-chunk":
		s.handleCloudFMUploadChunk(w, r, mount)
	case r.Method == http.MethodPost && lp == "/api/upload-complete":
		s.handleCloudFMUploadComplete(w, r, mount, prov)
	case r.Method == http.MethodPost && lp == "/api/upload-cancel":
		s.handleCloudFMUploadCancel(w, r, mount)
	case r.Method == http.MethodPost && lp == "/api/create-speed-file":
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "外部云盘暂不支持创建本地稀疏测速文件"})
	default:
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "API not found"})
	}
}

func (s *Server) handleCloudFMList(w http.ResponseWriter, r *http.Request, prov drive.CloudProvider) {
	reqPath := r.URL.Query().Get("path")
	if reqPath == "" {
		reqPath = "/"
	}
	rel, ok := cleanCloudFMPath(reqPath)
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "路径非法"})
		return
	}
	entries, err := prov.List(r.Context(), rel)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error()})
		return
	}
	items := make([]map[string]any, 0, len(entries))
	for _, e := range entries {
		items = append(items, cloudEntryToFMItem(e))
	}
	normPath := "/" + rel
	if rel == "" {
		normPath = "/"
	}
	writeJSON(w, http.StatusOK, map[string]any{"path": normPath, "items": items})
}

func lookupCloudEntry(ctx context.Context, prov drive.CloudProvider, rel string) (drive.CloudEntry, bool, error) {
	if rel == "" {
		return drive.CloudEntry{Name: "/", Path: "", IsDir: true}, true, nil
	}
	parent := path.Dir(rel)
	if parent == "." || parent == "/" {
		parent = ""
	}
	base := path.Base(rel)
	entries, err := prov.List(ctx, parent)
	if err != nil {
		return drive.CloudEntry{}, false, err
	}
	for _, e := range entries {
		if e.Name == base {
			return e, true, nil
		}
	}
	return drive.CloudEntry{}, false, nil
}

func (s *Server) handleCloudFMFileInfo(w http.ResponseWriter, r *http.Request, mount *storage.DriveMountRecord, prov drive.CloudProvider) {
	rel, ok := cleanCloudFMPath(r.URL.Query().Get("path"))
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "路径非法"})
		return
	}
	baseRealPath := "/" + driveKindLabel(mount.Kind)
	if mount.Kind == "node_dir" {
		var cfg drive.CloudMountConfig
		_ = json.Unmarshal([]byte(s.decryptSecret(mount.ConfigJSON)), &cfg)
		if rp := strings.TrimSpace(cfg.RootPath); rp != "" {
			baseRealPath = rp
		}
	}
	if rel == "" {
		writeJSON(w, http.StatusOK, map[string]any{
			"name":        mount.MountName,
			"path":        "/",
			"isDir":       true,
			"size":        0,
			"sizeStr":     "0.0 B",
			"modified":    float64(mount.UpdatedAt.Unix()),
			"modifiedStr": mount.UpdatedAt.Local().Format("2006-01-02 15:04:05"),
			"realPath":    baseRealPath,
		})
		return
	}
	entry, found, err := lookupCloudEntry(r.Context(), prov, rel)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error()})
		return
	}
	if !found {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "项目不存在"})
		return
	}
	info := cloudEntryToFMItem(entry)
	info["sizeStr"] = formatCloudSize(entry.Size)
	info["realPath"] = strings.TrimRight(baseRealPath, "/") + "/" + rel
	writeJSON(w, http.StatusOK, info)
}

func (s *Server) handleCloudFMDownload(w http.ResponseWriter, r *http.Request, prov drive.CloudProvider) {
	rel, ok := cleanCloudFMPath(r.URL.Query().Get("path"))
	if !ok || rel == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "无效的文件路径"})
		return
	}
	res, err := drive.DownloadCloud(r.Context(), prov, rel, r.Header.Get("Range"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer func() { _ = res.Body.Close() }()

	if res.AcceptRanges != "" {
		w.Header().Set("Accept-Ranges", res.AcceptRanges)
	} else {
		w.Header().Set("Accept-Ranges", "bytes")
	}
	if res.ContentRange != "" {
		w.Header().Set("Content-Range", res.ContentRange)
	}
	if res.StatusCode == http.StatusRequestedRangeNotSatisfiable {
		w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
		return
	}

	ct := res.ContentType
	base := path.Base(rel)
	if ct == "" || strings.HasPrefix(strings.ToLower(ct), "application/octet-stream") {
		ct = guessDriveMediaMIME(base, nil)
	}
	disp := "attachment"
	if r.URL.Query().Get("preview") == "1" || r.URL.Query().Get("inline") == "1" {
		disp = "inline"
	}
	safeFN := strings.NewReplacer(`"`, "", "\r", "", "\n", "", "\\", "").Replace(base)
	if safeFN == "" || safeFN == "." || safeFN == "/" {
		safeFN = "download.bin"
	}
	w.Header().Set("Content-Type", ct)
	applySafeDriveDownloadCSP(w, ct)
	w.Header().Set("Content-Disposition", fmt.Sprintf(`%s; filename="%s"; filename*=UTF-8''%s`, disp, safeFN, url.PathEscape(safeFN)))
	if res.Size >= 0 {
		w.Header().Set("Content-Length", strconv.FormatInt(res.Size, 10))
	}
	status := res.StatusCode
	if status == 0 {
		status = http.StatusOK
	}
	w.WriteHeader(status)
	if r.Method != http.MethodHead {
		_, _ = io.Copy(w, res.Body)
	}
}

func (s *Server) handleCloudFMTextGet(w http.ResponseWriter, r *http.Request, prov drive.CloudProvider) {
	rel, ok := cleanCloudFMPath(r.URL.Query().Get("path"))
	if !ok || rel == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "无效的文件路径"})
		return
	}
	rc, _, sz, err := prov.Download(r.Context(), rel)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error()})
		return
	}
	defer func() { _ = rc.Close() }()
	if sz > cloudMaxTextEditBytes {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": fmt.Sprintf("文本预览/编辑最大支持 %s", formatCloudSize(cloudMaxTextEditBytes))})
		return
	}
	raw, err := io.ReadAll(io.LimitReader(rc, cloudMaxTextEditBytes+1))
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": "读取失败: " + err.Error()})
		return
	}
	if len(raw) > cloudMaxTextEditBytes {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": fmt.Sprintf("文本预览/编辑最大支持 %s", formatCloudSize(cloudMaxTextEditBytes))})
		return
	}
	if bytes.IndexByte(raw, 0) >= 0 || !utf8.Valid(raw) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "文件不是 UTF-8 文本，不能在网页内编辑"})
		return
	}
	info := map[string]any{
		"name":        path.Base(rel),
		"path":        "/" + rel,
		"isDir":       false,
		"size":        len(raw),
		"modified":    float64(time.Now().Unix()),
		"modifiedStr": time.Now().Local().Format("2006-01-02 15:04:05"),
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"success": true,
		"file":    info,
		"content": string(raw),
	})
}

func (s *Server) handleCloudFMSaveText(w http.ResponseWriter, r *http.Request, mount *storage.DriveMountRecord, prov drive.CloudProvider) {
	var req struct {
		Path    string `json:"path"`
		Content string `json:"content"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, cloudMaxTextEditBytes+65536)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "无效的请求内容"})
		return
	}
	rel, ok := cleanCloudFMPath(req.Path)
	if !ok || rel == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "无效的文件路径"})
		return
	}
	data := []byte(req.Content)
	if len(data) > cloudMaxTextEditBytes {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": fmt.Sprintf("文本编辑最大支持 %s", formatCloudSize(cloudMaxTextEditBytes))})
		return
	}
	if err := prov.Upload(r.Context(), rel, bytes.NewReader(data), int64(len(data))); err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": "保存失败: " + err.Error()})
		return
	}
	info := map[string]any{
		"name":        path.Base(rel),
		"path":        "/" + rel,
		"isDir":       false,
		"size":        len(data),
		"modified":    float64(time.Now().Unix()),
		"modifiedStr": time.Now().Local().Format("2006-01-02 15:04:05"),
	}
	s.invalidateCloudMountQuota(mount.ID)
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "message": "文本已保存", "file": info})
}

func (s *Server) handleCloudFMCreateText(w http.ResponseWriter, r *http.Request, mount *storage.DriveMountRecord, prov drive.CloudProvider) {
	var req struct {
		Path    string `json:"path"`
		Name    string `json:"name"`
		Content string `json:"content"`
		Ext     string `json:"ext"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, cloudMaxTextEditBytes+65536)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "无效的请求内容"})
		return
	}
	parentRel, ok := cleanCloudFMPath(req.Path)
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "目标目录非法"})
		return
	}
	name := strings.TrimSpace(req.Name)
	ext := strings.TrimLeft(strings.TrimSpace(req.Ext), ".")
	if ext != "" && !strings.HasSuffix(strings.ToLower(name), "."+strings.ToLower(ext)) {
		name = name + "." + ext
	}
	if !validCloudLeafName(name) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "文件名无效"})
		return
	}
	fullRel := name
	if parentRel != "" {
		fullRel = parentRel + "/" + name
	}
	data := []byte(req.Content)
	if err := prov.Upload(r.Context(), fullRel, bytes.NewReader(data), int64(len(data))); err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": "创建失败: " + err.Error()})
		return
	}
	s.invalidateCloudMountQuota(mount.ID)
	writeJSON(w, http.StatusOK, map[string]any{
		"success": true,
		"message": "文本文件创建成功",
		"path":    "/" + fullRel,
	})
}

func (s *Server) handleCloudFMMkdir(w http.ResponseWriter, r *http.Request, prov drive.CloudProvider) {
	var req struct {
		Path string `json:"path"`
		Name string `json:"name"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "无效的请求内容"})
		return
	}
	parentRel, ok := cleanCloudFMPath(req.Path)
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "路径非法"})
		return
	}
	name := strings.TrimSpace(req.Name)
	if !validCloudLeafName(name) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "请输入有效的文件夹名称"})
		return
	}
	fullRel := name
	if parentRel != "" {
		fullRel = parentRel + "/" + name
	}
	if _, found, err := lookupCloudEntry(r.Context(), prov, fullRel); err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": "检查目录失败: " + err.Error()})
		return
	} else if found {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "已存在同名文件或文件夹"})
		return
	}
	if err := prov.Mkdir(r.Context(), fullRel); err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": "创建失败: " + err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "message": "创建成功"})
}

func (s *Server) handleCloudFMRename(w http.ResponseWriter, r *http.Request, prov drive.CloudProvider) {
	var req struct {
		Path    string `json:"path"`
		NewName string `json:"newName"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "无效的请求内容"})
		return
	}
	oldRel, ok := cleanCloudFMPath(req.Path)
	if !ok || oldRel == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "不能重命名根目录"})
		return
	}
	newName := strings.TrimSpace(req.NewName)
	if !validCloudLeafName(newName) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "名称不能包含路径分隔符"})
		return
	}
	parent := path.Dir(oldRel)
	newRel := newName
	if parent != "." && parent != "/" && parent != "" {
		newRel = parent + "/" + newName
	}
	if oldRel == newRel {
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "message": "重命名成功"})
		return
	}
	if _, found, err := lookupCloudEntry(r.Context(), prov, newRel); err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": "检查目标名称失败: " + err.Error()})
		return
	} else if found {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "已存在同名文件或文件夹"})
		return
	}
	if err := prov.Rename(r.Context(), oldRel, newRel); err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": "重命名失败: " + err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "message": "重命名成功"})
}

func (s *Server) handleCloudFMMove(w http.ResponseWriter, r *http.Request, prov drive.CloudProvider) {
	var req struct {
		Sources []string          `json:"sources"`
		Dest    string            `json:"dest"`
		Renames map[string]string `json:"renames"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "无效的请求内容"})
		return
	}
	if len(req.Sources) == 0 || strings.TrimSpace(req.Dest) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "缺少参数"})
		return
	}
	destRel, ok := cleanCloudFMPath(req.Dest)
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "目标目录非法"})
		return
	}
	existingDest := make(map[string]bool)
	if entries, lErr := prov.List(r.Context(), destRel); lErr == nil {
		for _, e := range entries {
			existingDest[e.Name] = true
		}
	}
	var errs []string
	for _, src := range req.Sources {
		srcRel, srcOK := cleanCloudFMPath(src)
		if !srcOK || srcRel == "" {
			errs = append(errs, fmt.Sprintf("%s: 路径非法", src))
			continue
		}
		targetName := path.Base(srcRel)
		if rn := strings.TrimSpace(req.Renames[src]); rn != "" && validCloudLeafName(rn) {
			targetName = rn
		}
		dstRel := targetName
		if destRel != "" {
			dstRel = destRel + "/" + targetName
		}
		if dstRel == srcRel || strings.HasPrefix(dstRel, srcRel+"/") {
			errs = append(errs, fmt.Sprintf("%s: 不能移动到自身或子目录中", src))
			continue
		}
		if existingDest[targetName] {
			errs = append(errs, fmt.Sprintf("%s: 目标目录已存在同名文件或文件夹", src))
			continue
		}
		if err := prov.Rename(r.Context(), srcRel, dstRel); err != nil {
			errs = append(errs, fmt.Sprintf("%s: %s", src, err.Error()))
			continue
		}
		existingDest[targetName] = true
	}
	if len(errs) > 0 {
		writeJSON(w, http.StatusMultiStatus, map[string]any{"success": false, "errors": errs})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "message": "移动成功"})
}

func copyCloudItemRecursive(ctx context.Context, prov drive.CloudProvider, srcRel, dstRel string, depth int, copied *int) error {
	if depth > 10 {
		return fmt.Errorf("目录层级过深，已中止复制")
	}
	if *copied >= 200 {
		return fmt.Errorf("单次云盘复制文件数超过上限 (200)")
	}
	entry, found, err := lookupCloudEntry(ctx, prov, srcRel)
	if err != nil {
		return err
	}
	if !found {
		return fmt.Errorf("文件不存在")
	}
	if !entry.IsDir {
		if cp, ok := prov.(drive.NativeCopyCloudProvider); ok {
			if err := cp.CopyFile(ctx, srcRel, dstRel); err != nil {
				return err
			}
			*copied++
			return nil
		}
		rc, _, sz, err := prov.Download(ctx, srcRel)
		if err != nil {
			return err
		}
		defer func() { _ = rc.Close() }()
		if err := prov.Upload(ctx, dstRel, rc, sz); err != nil {
			return err
		}
		*copied++
		return nil
	}
	if err := prov.Mkdir(ctx, dstRel); err != nil {
		return err
	}
	*copied++
	children, err := prov.List(ctx, srcRel)
	if err != nil {
		return err
	}
	for _, ch := range children {
		childSrc := srcRel + "/" + ch.Name
		childDst := dstRel + "/" + ch.Name
		if err := copyCloudItemRecursive(ctx, prov, childSrc, childDst, depth+1, copied); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) handleCloudFMCopy(w http.ResponseWriter, r *http.Request, mount *storage.DriveMountRecord, prov drive.CloudProvider) {
	var req struct {
		Sources []string          `json:"sources"`
		Dest    string            `json:"dest"`
		Renames map[string]string `json:"renames"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "无效的请求内容"})
		return
	}
	if len(req.Sources) == 0 || strings.TrimSpace(req.Dest) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "缺少参数"})
		return
	}
	destRel, ok := cleanCloudFMPath(req.Dest)
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "目标目录非法"})
		return
	}
	existingDest := make(map[string]bool)
	if entries, lErr := prov.List(r.Context(), destRel); lErr == nil {
		for _, e := range entries {
			existingDest[e.Name] = true
		}
	}
	var errs []string
	copied := 0
	for _, src := range req.Sources {
		srcRel, srcOK := cleanCloudFMPath(src)
		if !srcOK || srcRel == "" {
			errs = append(errs, fmt.Sprintf("%s: 路径非法", src))
			continue
		}
		targetName := path.Base(srcRel)
		if rn := strings.TrimSpace(req.Renames[src]); rn != "" && validCloudLeafName(rn) {
			targetName = rn
		}
		dstRel := targetName
		if destRel != "" {
			dstRel = destRel + "/" + targetName
		}
		if dstRel == srcRel || strings.HasPrefix(dstRel, srcRel+"/") {
			errs = append(errs, fmt.Sprintf("%s: 不能复制到自身或子目录中", src))
			continue
		}
		if existingDest[targetName] {
			errs = append(errs, fmt.Sprintf("%s: 目标目录已存在同名文件或文件夹", src))
			continue
		}
		if err := copyCloudItemRecursive(r.Context(), prov, srcRel, dstRel, 0, &copied); err != nil {
			errs = append(errs, fmt.Sprintf("%s: %s", src, err.Error()))
			continue
		}
		existingDest[targetName] = true
	}
	if len(errs) > 0 {
		writeJSON(w, http.StatusMultiStatus, map[string]any{"success": false, "errors": errs})
		return
	}
	s.invalidateCloudMountQuota(mount.ID)
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "message": "复制成功"})
}

func (s *Server) handleCloudFMDelete(w http.ResponseWriter, r *http.Request, mount *storage.DriveMountRecord, prov drive.CloudProvider) {
	var req struct {
		Paths []string `json:"paths"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "无效的请求内容"})
		return
	}
	if len(req.Paths) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "请选择要删除的文件"})
		return
	}
	var errs []string
	for _, p := range req.Paths {
		rel, ok := cleanCloudFMPath(p)
		if !ok || rel == "" {
			errs = append(errs, fmt.Sprintf("%s: 不能删除根目录或非法路径", p))
			continue
		}
		if err := prov.Delete(r.Context(), rel); err != nil {
			errs = append(errs, fmt.Sprintf("%s: %s", p, err.Error()))
		}
	}
	if len(errs) > 0 {
		writeJSON(w, http.StatusMultiStatus, map[string]any{"success": false, "errors": errs})
		return
	}
	s.invalidateCloudMountQuota(mount.ID)
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "message": "已删除"})
}

func (s *Server) handleCloudFMPinnedPost(w http.ResponseWriter, r *http.Request, mount *storage.DriveMountRecord) {
	var req struct {
		Path   string `json:"path"`
		Action string `json:"action"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "缺少参数"})
		return
	}
	rel, ok := cleanCloudFMPath(req.Path)
	if !ok || rel == "" || strings.Contains(rel, "/") {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "只能置顶根目录下的文件夹"})
		return
	}
	norm := "/" + rel
	action := strings.TrimSpace(req.Action)
	if action == "" {
		action = "add"
	}
	pinned := s.loadCloudPinned(mount.ID)
	next := make([]string, 0, len(pinned)+1)
	found := false
	for _, p := range pinned {
		if p == norm {
			found = true
			if action == "remove" {
				continue
			}
		}
		next = append(next, p)
	}
	if action == "add" && !found {
		next = append(next, norm)
	}
	s.saveCloudPinned(mount.ID, next)
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "pinned": next})
}

func ensureCloudDirPath(ctx context.Context, prov drive.CloudProvider, dirRel string, ensured map[string]bool) error {
	dir, ok := cleanCloudFMPath(dirRel)
	if !ok || dir == "" {
		return nil
	}
	if ensured != nil && ensured[dir] {
		return nil
	}
	parts := strings.Split(dir, "/")
	acc := ""
	for _, part := range parts {
		if part == "" {
			continue
		}
		if acc == "" {
			acc = part
		} else {
			acc += "/" + part
		}
		if ensured != nil && ensured[acc] {
			continue
		}
		if err := prov.Mkdir(ctx, acc); err != nil {
			return err
		}
		if ensured != nil {
			ensured[acc] = true
		}
	}
	return nil
}

func ensureCloudParentDirs(ctx context.Context, prov drive.CloudProvider, fullRel string) error {
	dir := path.Dir(fullRel)
	if dir == "." || dir == "/" || dir == "" {
		return nil
	}
	return ensureCloudDirPath(ctx, prov, dir, nil)
}

func resolveCloudUploadTarget(targetDir, rawName, rawRelPath string) (string, bool) {
	dirRel, ok := cleanCloudFMPath(targetDir)
	if !ok {
		return "", false
	}
	var sub string
	if strings.TrimSpace(rawRelPath) != "" {
		cleaned, relOK := cleanCloudFMPath(rawRelPath)
		if !relOK || cleaned == "" {
			return "", false
		}
		sub = cleaned
	} else {
		leaf := path.Base(strings.ReplaceAll(strings.TrimSpace(rawName), "\\", "/"))
		if !validCloudLeafName(leaf) {
			return "", false
		}
		sub = leaf
	}
	if dirRel == "" {
		return sub, true
	}
	return dirRel + "/" + sub, true
}

func (s *Server) handleCloudFMUploadDirect(w http.ResponseWriter, r *http.Request, mount *storage.DriveMountRecord, prov drive.CloudProvider) {
	q := r.URL.Query()
	fullRel, ok := resolveCloudUploadTarget(q.Get("path"), q.Get("name"), q.Get("relpath"))
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "文件名或路径无效"})
		return
	}
	if err := ensureCloudParentDirs(r.Context(), prov, fullRel); err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": "创建目标目录失败: " + err.Error()})
		return
	}
	if err := prov.Upload(r.Context(), fullRel, r.Body, r.ContentLength); err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": "上传失败: " + err.Error()})
		return
	}
	s.invalidateCloudMountQuota(mount.ID)
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "message": "上传成功"})
}

func (s *Server) handleCloudFMUploadInit(w http.ResponseWriter, r *http.Request, mount *storage.DriveMountRecord) {
	var req struct {
		Path    string `json:"path"`
		Name    string `json:"name"`
		RelPath string `json:"relpath"`
		Size    int64  `json:"size"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "无效的上传初始化参数"})
		return
	}
	if req.Size < 0 || req.Size > cloudMaxUploadBytes {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": fmt.Sprintf("云盘单文件网页上传最大支持 %s", formatCloudSize(cloudMaxUploadBytes))})
		return
	}
	fullRel, ok := resolveCloudUploadTarget(req.Path, req.Name, req.RelPath)
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "文件名或路径无效"})
		return
	}
	tmp, err := os.CreateTemp("", "op-cloud-up-*")
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "创建临时上传文件失败: " + err.Error()})
		return
	}
	tmpPath := tmp.Name()
	_ = tmp.Close()

	now := time.Now()
	sess := &cloudUploadSession{
		id:        randomCloudTaskID(),
		mountID:   mount.ID,
		relPath:   fullRel,
		size:      req.Size,
		offset:    0,
		tempPath:  tmpPath,
		createdAt: now,
		updatedAt: now,
	}
	s.cloudUpMu.Lock()
	if s.cloudUploads == nil {
		s.cloudUploads = make(map[string]*cloudUploadSession)
	}
	s.cleanupStaleCloudUploadsLocked(now)
	s.cloudUploads[sess.id] = sess
	s.cloudUpMu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{"success": true, "taskId": sess.id, "offset": 0})
}

func (s *Server) handleCloudFMUploadChunk(w http.ResponseWriter, r *http.Request, mount *storage.DriveMountRecord) {
	taskID := strings.TrimSpace(r.URL.Query().Get("taskId"))
	offset, err := strconv.ParseInt(strings.TrimSpace(r.URL.Query().Get("offset")), 10, 64)
	if taskID == "" || err != nil || offset < 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "分片参数无效"})
		return
	}
	s.cloudUpMu.Lock()
	sess := s.cloudUploads[taskID]
	s.cloudUpMu.Unlock()
	if sess == nil || sess.mountID != mount.ID {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "上传任务不存在"})
		return
	}
	sess.mu.Lock()
	defer sess.mu.Unlock()
	if sess.done {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "上传任务已完成"})
		return
	}
	if sess.offset != offset {
		writeJSON(w, http.StatusConflict, map[string]any{
			"error":  fmt.Sprintf("偏移不一致（请求 %d，实际 %d）", offset, sess.offset),
			"offset": sess.offset,
		})
		return
	}
	f, err := os.OpenFile(sess.tempPath, os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "写入临时分片失败: " + err.Error()})
		return
	}
	remaining := sess.size - sess.offset
	if remaining < 0 {
		remaining = 0
	}
	n, cpErr := io.Copy(f, io.LimitReader(r.Body, remaining+1))
	_ = f.Close()
	if cpErr != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "写入分片失败: " + cpErr.Error(), "offset": sess.offset})
		return
	}
	if sess.offset+n > sess.size {
		_ = os.Truncate(sess.tempPath, sess.offset)
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "分片超过声明的文件大小"})
		return
	}
	sess.offset += n
	sess.updatedAt = time.Now()
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "offset": sess.offset, "loaded": sess.offset})
}

func (s *Server) handleCloudFMUploadComplete(w http.ResponseWriter, r *http.Request, mount *storage.DriveMountRecord, prov drive.CloudProvider) {
	var req struct {
		TaskID string `json:"taskId"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "参数无效"})
		return
	}
	taskID := strings.TrimSpace(req.TaskID)
	s.cloudUpMu.Lock()
	sess := s.cloudUploads[taskID]
	s.cloudUpMu.Unlock()
	if sess == nil || sess.mountID != mount.ID {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "上传任务不存在"})
		return
	}
	sess.mu.Lock()
	defer sess.mu.Unlock()
	if sess.done {
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "message": "上传已完成"})
		return
	}
	if sess.offset != sess.size {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "文件尚未完整上传", "offset": sess.offset, "size": sess.size})
		return
	}
	f, err := os.Open(sess.tempPath)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "读取上传临时文件失败: " + err.Error()})
		return
	}
	if err := ensureCloudParentDirs(r.Context(), prov, sess.relPath); err != nil {
		_ = f.Close()
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": "创建目标目录失败: " + err.Error()})
		return
	}
	upErr := prov.Upload(r.Context(), sess.relPath, f, sess.size)
	_ = f.Close()
	if upErr != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": "上传到云盘失败: " + upErr.Error()})
		return
	}
	sess.done = true
	_ = os.Remove(sess.tempPath)
	s.cloudUpMu.Lock()
	delete(s.cloudUploads, taskID)
	s.cloudUpMu.Unlock()
	s.invalidateCloudMountQuota(mount.ID)
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "message": "上传完成"})
}

func (s *Server) handleCloudFMUploadCancel(w http.ResponseWriter, r *http.Request, mount *storage.DriveMountRecord) {
	var req struct {
		TaskID string `json:"taskId"`
		Action string `json:"action"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "参数无效"})
		return
	}
	taskID := strings.TrimSpace(req.TaskID)
	action := strings.ToLower(strings.TrimSpace(req.Action))
	if action == "" {
		action = "pause"
	}
	s.cloudUpMu.Lock()
	sess := s.cloudUploads[taskID]
	if sess != nil && sess.mountID == mount.ID && action == "cancel" {
		delete(s.cloudUploads, taskID)
	}
	s.cloudUpMu.Unlock()
	if sess != nil && sess.mountID == mount.ID && action == "cancel" {
		sess.mu.Lock()
		_ = os.Remove(sess.tempPath)
		sess.mu.Unlock()
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "message": "已取消"})
}
