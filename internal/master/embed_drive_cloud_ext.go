package master

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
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
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/drive"
	"github.com/HANLINGVABCN/omnipulse/internal/security"
	"github.com/HANLINGVABCN/omnipulse/internal/storage"
)

const (
	cloudQuotaCacheTTL         = 5 * time.Minute
	cloudShareSessionGap       = 30 * 60.0 // 30 minutes
	cloudArchiveMaxFiles       = 20000
	cloudArchiveFallbackBytes  = 2 << 30 // 2 GiB fallback when disk stat unavailable
	cloudArchiveMinReserve     = 256 << 20
	cloudArchiveMaxReserve     = 2 << 30
	cloudArchiveMinUsableBytes = 64 << 20
	cloudExtractInlineMaxBytes = 16 << 20 // <=16 MiB upload from RAM; larger entries stream via temp file
	cloudRemoteMaxBytes        = 512 << 20
	cloudRemoteDownloadDir     = "Downloads"
)

// ==================== 1. Cloud Mount Quota Cache ====================

type cloudQuotaEntry struct {
	Quota     drive.CloudQuota
	UpdatedAt time.Time
}

func (s *Server) storeCloudMountQuotaCache(mountID string, q drive.CloudQuota) {
	s.cloudQuotaMu.Lock()
	if s.cloudQuotaCache == nil {
		s.cloudQuotaCache = make(map[string]cloudQuotaEntry)
	}
	s.cloudQuotaCache[mountID] = cloudQuotaEntry{Quota: q, UpdatedAt: time.Now()}
	s.cloudQuotaMu.Unlock()
}

func (s *Server) invalidateCloudMountQuota(mountID string) {
	s.cloudQuotaMu.Lock()
	if s.cloudQuotaCache != nil {
		delete(s.cloudQuotaCache, mountID)
	}
	s.cloudQuotaMu.Unlock()
}

func (s *Server) getCloudMountQuotaCached(ctx context.Context, mount *storage.DriveMountRecord, forceRefresh bool) (drive.CloudQuota, bool) {
	if mount == nil || mount.Kind == "node" || !mount.Enabled {
		return drive.CloudQuota{}, false
	}
	ttl := cloudQuotaCacheTTL
	if mount.Kind == "node_dir" {
		ttl = 15 * time.Second
	}
	if !forceRefresh {
		s.cloudQuotaMu.RLock()
		ent, ok := s.cloudQuotaCache[mount.ID]
		s.cloudQuotaMu.RUnlock()
		if ok && time.Since(ent.UpdatedAt) < ttl {
			return ent.Quota, true
		}
	}
	prov, err := s.openCloudMountProvider(mount)
	if err != nil {
		return drive.CloudQuota{}, false
	}
	q, err := prov.Quota(ctx)
	if err != nil {
		// Fall back to stale cached value if available
		s.cloudQuotaMu.RLock()
		ent, ok := s.cloudQuotaCache[mount.ID]
		s.cloudQuotaMu.RUnlock()
		if ok {
			return ent.Quota, true
		}
		return drive.CloudQuota{}, false
	}
	s.storeCloudMountQuotaCache(mount.ID, q)
	return q, true
}

// ==================== 2. Cloud Public Share Links (/s/<token>[/<filename>]) ====================

type cloudShareIPStat struct {
	IP            string  `json:"ip"`
	Count         int64   `json:"count"`
	Bytes         int64   `json:"bytes"`
	FirstAt       float64 `json:"firstAt"`
	LastAt        float64 `json:"lastAt"`
	LastCountedAt float64 `json:"lastCountedAt"`
	SessionBytes  int64   `json:"sessionBytes"`
	UserAgent     string  `json:"userAgent"`
}

type cloudShareRecord struct {
	Token         string                       `json:"token"`
	MountID       string                       `json:"mountId"`
	Path          string                       `json:"path"`
	Name          string                       `json:"name"`
	Size          int64                        `json:"size"`
	CreatedAt     float64                      `json:"createdAt"`
	ExpiresAt     float64                      `json:"expiresAt"`
	DeletedAt     float64                      `json:"deletedAt,omitempty"`
	LastAccessAt  float64                      `json:"lastAccessAt,omitempty"`
	DownloadCount int64                        `json:"downloadCount"`
	DownloadBytes int64                        `json:"downloadBytes"`
	Trashed       bool                         `json:"trashed"`
	AccessStats   map[string]*cloudShareIPStat `json:"accessStats,omitempty"`
}

func cloudSharesKVKey(mountID string) string { return "cloud_drive_shares:" + mountID }
func cloudShareIdxKey(token string) string   { return "cloud_share_idx:" + token }

func (s *Server) loadCloudSharesLocked(mountID string) map[string]*cloudShareRecord {
	out := make(map[string]*cloudShareRecord)
	raw, ok, _ := s.store.GetKV(cloudSharesKVKey(mountID))
	if !ok || strings.TrimSpace(raw) == "" {
		return out
	}
	_ = json.Unmarshal([]byte(raw), &out)
	if out == nil {
		out = make(map[string]*cloudShareRecord)
	}
	return out
}

func (s *Server) saveCloudSharesLocked(mountID string, m map[string]*cloudShareRecord) {
	b, _ := json.Marshal(m)
	_ = s.store.SetKV(cloudSharesKVKey(mountID), string(b))
}

func clampCloudShareTTL(ttlSec float64) float64 {
	if ttlSec <= 0 {
		return 24 * 3600
	}
	if ttlSec < 60 {
		return 60
	}
	if ttlSec > 365*24*3600 {
		return 365 * 24 * 3600
	}
	return ttlSec
}

func (s *Server) cloudShareURL(r *http.Request, token, filename string) string {
	base := strings.TrimRight(s.resolvePublicBaseURL(r), "/")
	suffix := ""
	if strings.TrimSpace(filename) != "" {
		suffix = "/" + url.PathEscape(filename)
	}
	if base == "" {
		return "/s/" + token + suffix
	}
	return base + "/s/" + token + suffix
}

func (s *Server) cloudShareItemPayload(r *http.Request, rec *cloudShareRecord) map[string]any {
	now := float64(time.Now().Unix())
	rem := int64(0)
	if rec.ExpiresAt > now && !rec.Trashed {
		rem = int64(rec.ExpiresAt - now)
	}
	return map[string]any{
		"token":         rec.Token,
		"path":          rec.Path,
		"name":          rec.Name,
		"size":          rec.Size,
		"exists":        true,
		"createdAt":     rec.CreatedAt,
		"expiresAt":     rec.ExpiresAt,
		"remaining":     rem,
		"deletedAt":     rec.DeletedAt,
		"lastAccessAt":  rec.LastAccessAt,
		"downloadCount": rec.DownloadCount,
		"downloadBytes": rec.DownloadBytes,
		"uniqueIpCount": len(rec.AccessStats),
		"url":           s.cloudShareURL(r, rec.Token, rec.Name),
		"trashed":       rec.Trashed,
	}
}

func (s *Server) cloudShareDetailPayload(r *http.Request, rec *cloudShareRecord) map[string]any {
	item := s.cloudShareItemPayload(r, rec)
	var totalCount, totalBytes int64
	for _, st := range rec.AccessStats {
		totalCount += st.Count
		totalBytes += st.Bytes
	}
	ipStats := make([]map[string]any, 0, len(rec.AccessStats))
	for _, st := range rec.AccessStats {
		avg := int64(0)
		if st.Count > 0 {
			avg = st.Bytes / st.Count
		}
		cntPct := 0.0
		if totalCount > 0 {
			cntPct = float64(int64(float64(st.Count)/float64(totalCount)*1000+0.5)) / 10.0
		}
		bytePct := 0.0
		if totalBytes > 0 {
			bytePct = float64(int64(float64(st.Bytes)/float64(totalBytes)*1000+0.5)) / 10.0
		}
		ipStats = append(ipStats, map[string]any{
			"ip":           st.IP,
			"count":        st.Count,
			"bytes":        st.Bytes,
			"avgBytes":     avg,
			"countPercent": cntPct,
			"bytePercent":  bytePct,
			"firstAt":      st.FirstAt,
			"lastAt":       st.LastAt,
			"userAgent":    st.UserAgent,
		})
	}
	sort.Slice(ipStats, func(i, j int) bool {
		a, _ := ipStats[i]["lastAt"].(float64)
		b, _ := ipStats[j]["lastAt"].(float64)
		return a > b
	})
	item["ipStats"] = ipStats
	return item
}

func (s *Server) handleCloudFMShares(w http.ResponseWriter, r *http.Request, mount *storage.DriveMountRecord) {
	now := float64(time.Now().Unix())
	s.cloudShareMu.Lock()
	shares := s.loadCloudSharesLocked(mount.ID)
	changed := false
	items := make([]map[string]any, 0)
	trash := make([]map[string]any, 0)
	for tok, rec := range shares {
		if !rec.Trashed && rec.ExpiresAt > 0 && rec.ExpiresAt <= now {
			delete(shares, tok)
			_ = s.store.SetKV(cloudShareIdxKey(tok), "")
			changed = true
			continue
		}
		if rec.Trashed {
			trash = append(trash, s.cloudShareItemPayload(r, rec))
		} else {
			items = append(items, s.cloudShareItemPayload(r, rec))
		}
	}
	if changed {
		s.saveCloudSharesLocked(mount.ID, shares)
	}
	s.cloudShareMu.Unlock()

	sort.Slice(items, func(i, j int) bool {
		a, _ := items[i]["expiresAt"].(float64)
		b, _ := items[j]["expiresAt"].(float64)
		return a < b
	})
	sort.Slice(trash, func(i, j int) bool {
		a, _ := trash[i]["deletedAt"].(float64)
		b, _ := trash[j]["deletedAt"].(float64)
		return a > b
	})
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "items": items, "trash": trash})
}

func (s *Server) handleCloudFMShareDetail(w http.ResponseWriter, r *http.Request, mount *storage.DriveMountRecord) {
	tok := strings.TrimSpace(r.URL.Query().Get("token"))
	if tok == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "缺少链接 token"})
		return
	}
	s.cloudShareMu.Lock()
	shares := s.loadCloudSharesLocked(mount.ID)
	rec := shares[tok]
	var detail map[string]any
	if rec != nil {
		detail = s.cloudShareDetailPayload(r, rec)
	}
	s.cloudShareMu.Unlock()
	if detail == nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "链接不存在"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "item": detail})
}

func (s *Server) handleCloudFMShareCreate(w http.ResponseWriter, r *http.Request, mount *storage.DriveMountRecord, prov drive.CloudProvider) {
	var req struct {
		Path string  `json:"path"`
		TTL  float64 `json:"ttl"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 32<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "无效的请求参数"})
		return
	}
	rel, ok := cleanCloudFMPath(req.Path)
	if !ok || rel == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "请选择要分享的文件"})
		return
	}
	entry, found, err := lookupCloudEntry(r.Context(), prov, rel)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error()})
		return
	}
	if !found {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "文件不存在"})
		return
	}
	if entry.IsDir {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "暂只支持为单个文件生成下载链接"})
		return
	}
	tok, err := security.GenerateSecretHex(16)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "生成短码失败"})
		return
	}
	ttl := clampCloudShareTTL(req.TTL)
	now := float64(time.Now().Unix())
	exp := now + ttl
	rec := &cloudShareRecord{
		Token:       tok,
		MountID:     mount.ID,
		Path:        "/" + rel,
		Name:        entry.Name,
		Size:        entry.Size,
		CreatedAt:   now,
		ExpiresAt:   exp,
		AccessStats: make(map[string]*cloudShareIPStat),
	}

	s.cloudShareMu.Lock()
	shares := s.loadCloudSharesLocked(mount.ID)
	shares[tok] = rec
	s.saveCloudSharesLocked(mount.ID, shares)
	_ = s.store.SetKV(cloudShareIdxKey(tok), mount.ID)
	s.cloudShareMu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"success":   true,
		"url":       s.cloudShareURL(r, tok, entry.Name),
		"token":     tok,
		"path":      rec.Path,
		"name":      rec.Name,
		"size":      rec.Size,
		"expiresAt": rec.ExpiresAt,
		"remaining": int64(ttl),
	})
}

func (s *Server) handleCloudFMShareDelete(w http.ResponseWriter, r *http.Request, mount *storage.DriveMountRecord) {
	var req struct {
		Token string `json:"token"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&req)
	tok := strings.TrimSpace(req.Token)
	if tok == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "缺少链接 token"})
		return
	}
	s.cloudShareMu.Lock()
	shares := s.loadCloudSharesLocked(mount.ID)
	rec := shares[tok]
	if rec == nil || rec.Trashed {
		s.cloudShareMu.Unlock()
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "链接不存在或已过期"})
		return
	}
	rec.Trashed = true
	rec.DeletedAt = float64(time.Now().Unix())
	s.saveCloudSharesLocked(mount.ID, shares)
	s.cloudShareMu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "message": "链接已移动到回收站"})
}

func (s *Server) handleCloudFMShareRestore(w http.ResponseWriter, r *http.Request, mount *storage.DriveMountRecord) {
	var req struct {
		Token string `json:"token"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&req)
	tok := strings.TrimSpace(req.Token)
	if tok == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "缺少链接 token"})
		return
	}
	s.cloudShareMu.Lock()
	shares := s.loadCloudSharesLocked(mount.ID)
	rec := shares[tok]
	if rec == nil || !rec.Trashed {
		s.cloudShareMu.Unlock()
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "回收站里没有这个链接"})
		return
	}
	rec.Trashed = false
	rec.DeletedAt = 0
	s.saveCloudSharesLocked(mount.ID, shares)
	s.cloudShareMu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "message": "链接已还原"})
}

func (s *Server) handleCloudFMSharePurge(w http.ResponseWriter, r *http.Request, mount *storage.DriveMountRecord) {
	var req struct {
		Token string `json:"token"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&req)
	tok := strings.TrimSpace(req.Token)
	if tok == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "缺少链接 token"})
		return
	}
	s.cloudShareMu.Lock()
	shares := s.loadCloudSharesLocked(mount.ID)
	if _, ok := shares[tok]; !ok {
		s.cloudShareMu.Unlock()
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "回收站里没有这个链接"})
		return
	}
	delete(shares, tok)
	s.saveCloudSharesLocked(mount.ID, shares)
	_ = s.store.SetKV(cloudShareIdxKey(tok), "")
	s.cloudShareMu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "message": "链接已彻底删除"})
}

func (s *Server) handleCloudFMShareTrashClear(w http.ResponseWriter, r *http.Request, mount *storage.DriveMountRecord) {
	s.cloudShareMu.Lock()
	shares := s.loadCloudSharesLocked(mount.ID)
	for tok, rec := range shares {
		if rec.Trashed {
			delete(shares, tok)
			_ = s.store.SetKV(cloudShareIdxKey(tok), "")
		}
	}
	s.saveCloudSharesLocked(mount.ID, shares)
	s.cloudShareMu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "message": "回收站已清空"})
}

// tryServePublicCloudShare resolves /s/<token>[/<filename>] for external cloud drives
// and streams directly from the cloud provider without touching Master disk or exposing credentials.
func (s *Server) tryServePublicCloudShare(w http.ResponseWriter, r *http.Request, tok string) bool {
	mountID, ok, _ := s.store.GetKV(cloudShareIdxKey(tok))
	mountID = strings.TrimSpace(mountID)
	if !ok || mountID == "" {
		return false
	}

	now := float64(time.Now().Unix())
	s.cloudShareMu.Lock()
	shares := s.loadCloudSharesLocked(mountID)
	rec := shares[tok]
	if rec == nil || rec.Trashed {
		s.cloudShareMu.Unlock()
		return false
	}
	if rec.ExpiresAt > 0 && rec.ExpiresAt <= now {
		delete(shares, tok)
		s.saveCloudSharesLocked(mountID, shares)
		_ = s.store.SetKV(cloudShareIdxKey(tok), "")
		s.cloudShareMu.Unlock()
		http.Error(w, "410 Share expired", http.StatusGone)
		return true
	}
	rel, _ := cleanCloudFMPath(rec.Path)
	fileName := rec.Name
	s.cloudShareMu.Unlock()

	mount, err := s.store.GetDriveMountByID(mountID)
	if err != nil || mount == nil || !mount.Enabled {
		http.Error(w, "503 Drive unavailable", http.StatusServiceUnavailable)
		return true
	}
	prov, err := s.openCloudMountProvider(mount)
	if err != nil {
		http.Error(w, "502 Cloud provider error: "+err.Error(), http.StatusBadGateway)
		return true
	}
	res, err := drive.DownloadCloud(r.Context(), prov, rel, r.Header.Get("Range"))
	if err != nil {
		http.Error(w, "404 File not found: "+err.Error(), http.StatusNotFound)
		return true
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
		return true
	}

	ct := res.ContentType
	if fileName == "" {
		fileName = path.Base(rel)
	}
	if ct == "" || strings.HasPrefix(strings.ToLower(ct), "application/octet-stream") {
		if guessed := mime.TypeByExtension(strings.ToLower(path.Ext(fileName))); guessed != "" {
			ct = guessed
		} else if ct == "" {
			ct = "application/octet-stream"
		}
	}
	safeFN := strings.NewReplacer(`"`, "", "\r", "", "\n", "", "\\", "").Replace(fileName)
	if safeFN == "" || safeFN == "." || safeFN == "/" {
		safeFN = "download.bin"
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"; filename*=UTF-8''%s`, safeFN, url.PathEscape(safeFN)))
	if res.Size >= 0 {
		w.Header().Set("Content-Length", strconv.FormatInt(res.Size, 10))
	}
	status := res.StatusCode
	if status == 0 {
		status = http.StatusOK
	}
	w.WriteHeader(status)

	var written int64
	if r.Method != http.MethodHead {
		written, _ = io.Copy(w, res.Body)
		// Update access statistics
		ip := r.RemoteAddr
		if s.guard != nil {
			ip = s.guard.ExtractClient(r).IP
		}
		ua := r.UserAgent()
		if len(ua) > 240 {
			ua = ua[:240]
		}
		s.cloudShareMu.Lock()
		shares2 := s.loadCloudSharesLocked(mountID)
		if cur := shares2[tok]; cur != nil {
			if cur.AccessStats == nil {
				cur.AccessStats = make(map[string]*cloudShareIPStat)
			}
			st := cur.AccessStats[ip]
			if st == nil {
				st = &cloudShareIPStat{IP: ip, FirstAt: now}
				cur.AccessStats[ip] = st
			}
			newSess := (now - st.LastCountedAt) > cloudShareSessionGap
			if newSess {
				st.Count++
				st.SessionBytes = written
				cur.DownloadCount++
			} else {
				st.SessionBytes += written
			}
			st.Bytes += written
			st.LastAt = now
			st.LastCountedAt = now
			st.UserAgent = ua
			cur.DownloadBytes += written
			cur.LastAccessAt = now
			if res.StatusCode == http.StatusOK && res.Size > 0 && cur.Size == 0 {
				cur.Size = res.Size
			}
			s.saveCloudSharesLocked(mountID, shares2)
		}
		s.cloudShareMu.Unlock()
	}
	return true
}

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
			if task.Status != "canceled" && task.Status != "paused" {
				task.Status = "error"
				task.Error = msg
				task.FinishedAt = float64(time.Now().Unix())
			}
			task.LastBps = 0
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
		task.Status = "done"
		task.Size = total
		task.Loaded = total
		task.LastBps = 0
		task.FinishedAt = float64(time.Now().Unix())
		task.Error = ""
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

func uploadCloudArchiveEntry(ctx context.Context, prov drive.CloudProvider, fullRel string, src io.Reader, remain int64) (int64, bool, error) {
	if remain <= 0 {
		return 0, true, nil
	}
	// Fast path for small/medium entries (<= 16 MiB): read into memory and upload directly
	inlineLimit := int64(cloudExtractInlineMaxBytes)
	if remain < inlineLimit {
		inlineLimit = remain
	}
	buf, err := io.ReadAll(io.LimitReader(src, inlineLimit+1))
	if err != nil {
		return 0, false, err
	}
	if int64(len(buf)) <= inlineLimit {
		if err := prov.Upload(ctx, fullRel, bytes.NewReader(buf), int64(len(buf))); err != nil {
			return 0, false, err
		}
		return int64(len(buf)), false, nil
	}
	if int64(len(buf)) > remain {
		return 0, true, nil
	}
	// Large entry: spool to temp file so multi-hundred-MB files never exhaust RAM
	etmp, err := os.CreateTemp("", "op-cloud-ext-entry-*")
	if err != nil {
		return 0, false, err
	}
	etmpPath := etmp.Name()
	defer func() {
		_ = etmp.Close()
		_ = os.Remove(etmpPath)
	}()
	if _, err := etmp.Write(buf); err != nil {
		return 0, false, err
	}
	moreRemain := remain - int64(len(buf))
	nMore, err := io.Copy(etmp, io.LimitReader(src, moreRemain+1))
	if err != nil {
		return 0, false, err
	}
	total := int64(len(buf)) + nMore
	if total > remain {
		return 0, true, nil
	}
	if _, err := etmp.Seek(0, io.SeekStart); err != nil {
		return 0, false, err
	}
	if err := prov.Upload(ctx, fullRel, etmp, total); err != nil {
		return 0, false, err
	}
	return total, false, nil
}

func (s *Server) runCloudArchiveExtractJob(
	ctx context.Context,
	jobID string,
	mount *storage.DriveMountRecord,
	prov drive.CloudProvider,
	arcRel, destRel, destPath string,
	isZip, isTarGz bool,
) (int, int, error) {
	fail := func(code int, err error) (int, int, error) {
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
				j.PhaseText = "解压失败"
				j.Error = err.Error()
			}
			j.FinishedAt = now
		})
		return 0, code, err
	}

	maxBytes, maxFiles, _, budgetErr := cloudDynamicArchiveBudget(os.TempDir())
	if budgetErr != nil {
		return fail(http.StatusInsufficientStorage, budgetErr)
	}
	// Extraction streams individual entries without keeping all unpacked files on disk simultaneously,
	// so total extracted upload budget can safely exceed the single temp-file budget.
	maxExtractTotal := maxBytes * 2
	if maxExtractTotal < maxBytes {
		maxExtractTotal = maxBytes
	}

	s.updateCloudArchiveJob(jobID, func(j *cloudArchiveJob) {
		j.Phase = "downloading"
		j.PhaseText = "正在下载压缩包..."
		j.Percent = 2
	})

	rc, _, sz, err := prov.Download(ctx, arcRel)
	if err != nil {
		return fail(http.StatusBadGateway, fmt.Errorf("读取压缩包失败: %w", err))
	}
	defer func() { _ = rc.Close() }()
	if sz > maxBytes {
		return fail(http.StatusBadRequest, fmt.Errorf("压缩包大小 (%s) 超过中枢临时盘可用额度 (%s)", formatCloudSize(sz), formatCloudSize(maxBytes)))
	}

	tmp, err := os.CreateTemp("", "op-cloud-ext-*")
	if err != nil {
		return fail(http.StatusInternalServerError, err)
	}
	tmpPath := tmp.Name()
	defer func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}()

	s.updateCloudArchiveJob(jobID, func(j *cloudArchiveJob) {
		j.ArchiveBytes = sz
	})

	var dlBytes int64
	dlReader := &cloudProgressReader{
		r: io.LimitReader(rc, maxBytes+1),
		onDelta: func(delta int64) {
			dlBytes += delta
			s.updateCloudArchiveJob(jobID, func(j *cloudArchiveJob) {
				j.DoneBytes = dlBytes
				if sz > 0 {
					ratio := float64(dlBytes) / float64(sz)
					if ratio > 1 {
						ratio = 1
					}
					j.Percent = 2 + ratio*33
				}
			})
		},
	}
	n, err := io.Copy(tmp, dlReader)
	if err != nil {
		return fail(http.StatusBadGateway, fmt.Errorf("下载压缩包失败: %w", err))
	}
	if n > maxBytes {
		return fail(http.StatusBadRequest, fmt.Errorf("压缩包大小超过中枢临时盘可用额度 (%s)", formatCloudSize(maxBytes)))
	}

	count := 0
	var totalBytes int64
	createdDirs := make(map[string]bool)
	ensureDir := func(dir string) error {
		if dir == "" || createdDirs[dir] {
			return nil
		}
		return ensureCloudDirPath(ctx, prov, dir, createdDirs)
	}

	if isZip {
		zr, err := zip.NewReader(tmp, n)
		if err != nil {
			return fail(http.StatusBadRequest, fmt.Errorf("无效的 ZIP 文件: %w", err))
		}
		totalFiles := 0
		for _, f := range zr.File {
			if !f.FileInfo().IsDir() {
				totalFiles++
			}
		}
		s.updateCloudArchiveJob(jobID, func(j *cloudArchiveJob) {
			j.Phase = "extracting"
			j.TotalFiles = totalFiles
			j.DoneFiles = 0
			j.DoneBytes = 0
			j.PhaseText = fmt.Sprintf("正在解压 0/%d 个文件", totalFiles)
			j.Percent = 35
		})
		for _, f := range zr.File {
			if ctx.Err() != nil {
				return fail(http.StatusRequestTimeout, ctx.Err())
			}
			if count >= maxFiles {
				return fail(http.StatusBadRequest, fmt.Errorf("解压文件数超过上限 (%d)", maxFiles))
			}
			cleanEntry, valid := cleanCloudFMPath(f.Name)
			if !valid || cleanEntry == "" {
				continue
			}
			fullRel := cleanEntry
			if destRel != "" {
				fullRel = destRel + "/" + cleanEntry
			}
			if f.FileInfo().IsDir() {
				if err := ensureDir(fullRel); err != nil {
					return fail(http.StatusBadGateway, fmt.Errorf("创建解压目录失败: %w", err))
				}
				continue
			}
			s.updateCloudArchiveJob(jobID, func(j *cloudArchiveJob) {
				j.CurrentItem = cleanEntry
				j.PhaseText = fmt.Sprintf("正在解压 %d/%d", count+1, totalFiles)
			})
			frc, err := f.Open()
			if err != nil {
				return fail(http.StatusBadRequest, fmt.Errorf("解压条目失败: %w", err))
			}
			if pdir := path.Dir(fullRel); pdir != "." && pdir != "/" && pdir != "" {
				if err := ensureDir(pdir); err != nil {
					_ = frc.Close()
					return fail(http.StatusBadGateway, fmt.Errorf("创建解压目录失败: %w", err))
				}
			}
			written, exceeded, uErr := uploadCloudArchiveEntry(ctx, prov, fullRel, frc, maxExtractTotal-totalBytes)
			_ = frc.Close()
			if uErr != nil {
				return fail(http.StatusBadGateway, fmt.Errorf("上传解压文件失败: %w", uErr))
			}
			if exceeded {
				return fail(http.StatusBadRequest, fmt.Errorf("解压总大小超过上限 (%s)", formatCloudSize(maxExtractTotal)))
			}
			totalBytes += written
			count++
			s.updateCloudArchiveJob(jobID, func(j *cloudArchiveJob) {
				j.DoneFiles = count
				j.DoneBytes = totalBytes
				if totalFiles > 0 {
					j.Percent = 35 + (float64(count)/float64(totalFiles))*64.5
				}
			})
		}
	} else {
		if _, err := tmp.Seek(0, io.SeekStart); err != nil {
			return fail(http.StatusInternalServerError, err)
		}
		var trReader io.Reader = tmp
		if isTarGz {
			gzr, err := gzip.NewReader(tmp)
			if err != nil {
				return fail(http.StatusBadRequest, fmt.Errorf("无效的 gzip 压缩包: %w", err))
			}
			defer func() { _ = gzr.Close() }()
			trReader = gzr
		}
		s.updateCloudArchiveJob(jobID, func(j *cloudArchiveJob) {
			j.Phase = "extracting"
			j.DoneFiles = 0
			j.DoneBytes = 0
			j.PhaseText = "正在解压归档文件..."
			j.Percent = 40
		})
		tr := tar.NewReader(trReader)
		for {
			if ctx.Err() != nil {
				return fail(http.StatusRequestTimeout, ctx.Err())
			}
			hdr, err := tr.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				return fail(http.StatusBadRequest, fmt.Errorf("无效的 TAR 文件: %w", err))
			}
			if count >= maxFiles {
				return fail(http.StatusBadRequest, fmt.Errorf("解压文件数超过上限 (%d)", maxFiles))
			}
			cleanEntry, valid := cleanCloudFMPath(hdr.Name)
			if !valid || cleanEntry == "" {
				continue
			}
			fullRel := cleanEntry
			if destRel != "" {
				fullRel = destRel + "/" + cleanEntry
			}
			if hdr.Typeflag == tar.TypeDir {
				if err := ensureDir(fullRel); err != nil {
					return fail(http.StatusBadGateway, fmt.Errorf("创建解压目录失败: %w", err))
				}
				continue
			}
			if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
				continue
			}
			s.updateCloudArchiveJob(jobID, func(j *cloudArchiveJob) {
				j.CurrentItem = cleanEntry
				j.PhaseText = fmt.Sprintf("正在解压第 %d 个文件", count+1)
			})
			if pdir := path.Dir(fullRel); pdir != "." && pdir != "/" && pdir != "" {
				if err := ensureDir(pdir); err != nil {
					return fail(http.StatusBadGateway, fmt.Errorf("创建解压目录失败: %w", err))
				}
			}
			written, exceeded, uErr := uploadCloudArchiveEntry(ctx, prov, fullRel, tr, maxExtractTotal-totalBytes)
			if uErr != nil {
				return fail(http.StatusBadGateway, fmt.Errorf("上传解压文件失败: %w", uErr))
			}
			if exceeded {
				return fail(http.StatusBadRequest, fmt.Errorf("解压总大小超过上限 (%s)", formatCloudSize(maxExtractTotal)))
			}
			totalBytes += written
			count++
			s.updateCloudArchiveJob(jobID, func(j *cloudArchiveJob) {
				j.DoneFiles = count
				j.DoneBytes = totalBytes
				if j.Percent < 95 {
					j.Percent += 1.5
				}
			})
		}
	}

	s.invalidateCloudMountQuota(mount.ID)
	now := float64(time.Now().UnixMilli()) / 1000.0
	msg := fmt.Sprintf("解压完成，共 %d 个文件", count)
	s.updateCloudArchiveJob(jobID, func(j *cloudArchiveJob) {
		j.Status = "done"
		j.Phase = "done"
		j.PhaseText = "解压完成"
		j.Percent = 100
		j.Message = msg
		j.FinishedAt = now
	})
	return count, http.StatusOK, nil
}

func (s *Server) handleCloudFMExtract(w http.ResponseWriter, r *http.Request, mount *storage.DriveMountRecord, prov drive.CloudProvider) {
	var req struct {
		Path  string `json:"path"`
		Dest  string `json:"dest"`
		Async bool   `json:"async"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "无效的请求"})
		return
	}
	arcRel, ok := cleanCloudFMPath(req.Path)
	if !ok || arcRel == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "缺少压缩包路径"})
		return
	}
	destRel, ok := cleanCloudFMPath(req.Dest)
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "解压位置非法"})
		return
	}
	low := strings.ToLower(arcRel)
	isZip := strings.HasSuffix(low, ".zip")
	isTar := strings.HasSuffix(low, ".tar")
	isTarGz := strings.HasSuffix(low, ".tar.gz") || strings.HasSuffix(low, ".tgz")
	if !isZip && !isTar && !isTarGz {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "云盘在线解压目前支持 zip、tar、tar.gz、tgz"})
		return
	}
	destPath := "/"
	if destRel != "" {
		destPath = "/" + destRel
	}
	arcName := path.Base(arcRel)

	if req.Async {
		bgCtx, cancel := context.WithCancel(context.Background())
		job := s.createCloudArchiveJob("extract", mount.ID, mount.MountName, arcName, destPath, cancel)
		mountCopy := *mount
		go func() {
			defer cancel()
			_, _, _ = s.runCloudArchiveExtractJob(bgCtx, job.ID, &mountCopy, prov, arcRel, destRel, destPath, isZip, isTarGz)
		}()
		snap, _ := s.snapshotCloudArchiveJob(job.ID)
		writeJSON(w, http.StatusOK, map[string]any{
			"success": true,
			"async":   true,
			"job":     snap,
			"dest":    destPath,
		})
		return
	}

	syncCtx, cancel := context.WithCancel(r.Context())
	defer cancel()
	job := s.createCloudArchiveJob("extract", mount.ID, mount.MountName, arcName, destPath, cancel)
	count, statusCode, err := s.runCloudArchiveExtractJob(syncCtx, job.ID, mount, prov, arcRel, destRel, destPath, isZip, isTarGz)
	if err != nil {
		writeJSON(w, statusCode, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"success": true,
		"message": fmt.Sprintf("解压完成，共 %d 个文件", count),
		"dest":    destPath,
		"count":   count,
	})
}

func (s *Server) downloadCloudArchiveTemp(ctx context.Context, prov drive.CloudProvider, arcRel string) (*os.File, int64, error) {
	maxBytes, _, _, budgetErr := cloudDynamicArchiveBudget(os.TempDir())
	if budgetErr != nil {
		return nil, 0, budgetErr
	}
	rc, _, sz, err := prov.Download(ctx, arcRel)
	if err != nil {
		return nil, 0, fmt.Errorf("读取压缩包失败: %w", err)
	}
	defer func() { _ = rc.Close() }()
	if sz > maxBytes {
		return nil, 0, fmt.Errorf("压缩包超过中枢临时盘可用额度 (%s)", formatCloudSize(maxBytes))
	}
	tmp, err := os.CreateTemp("", "op-cloud-arc-*")
	if err != nil {
		return nil, 0, err
	}
	n, err := io.Copy(tmp, io.LimitReader(rc, maxBytes+1))
	if err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return nil, 0, fmt.Errorf("下载压缩包失败: %w", err)
	}
	if n > maxBytes {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return nil, 0, fmt.Errorf("压缩包超过中枢临时盘可用额度 (%s)", formatCloudSize(maxBytes))
	}
	return tmp, n, nil
}

func (s *Server) handleCloudFMArchiveList(w http.ResponseWriter, r *http.Request, prov drive.CloudProvider) {
	arcRel, ok := cleanCloudFMPath(r.URL.Query().Get("path"))
	if !ok || arcRel == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "缺少压缩包路径"})
		return
	}
	low := strings.ToLower(arcRel)
	isZip := strings.HasSuffix(low, ".zip")
	isTar := strings.HasSuffix(low, ".tar")
	isTarGz := strings.HasSuffix(low, ".tar.gz") || strings.HasSuffix(low, ".tgz")
	if !isZip && !isTar && !isTarGz {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "云盘在线查看压缩包支持 zip、tar、tar.gz、tgz"})
		return
	}
	tmp, n, err := s.downloadCloudArchiveTemp(r.Context(), prov, arcRel)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	tmpPath := tmp.Name()
	defer func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}()

	const maxListEntries = 2000
	type arcItem struct {
		Name           string  `json:"name"`
		Path           string  `json:"path"`
		IsDir          bool    `json:"isDir"`
		Size           int64   `json:"size"`
		CompressedSize int64   `json:"compressedSize"`
		Modified       float64 `json:"modified"`
		ModifiedStr    string  `json:"modifiedStr"`
	}
	items := make([]arcItem, 0)
	var totalFiles int
	var totalSize int64
	truncated := false

	if isZip {
		zr, err := zip.NewReader(tmp, n)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "无效的 ZIP 文件: " + err.Error()})
			return
		}
		for _, f := range zr.File {
			cleanEntry, valid := cleanCloudFMPath(f.Name)
			if !valid || cleanEntry == "" {
				continue
			}
			isDir := f.FileInfo().IsDir() || strings.HasSuffix(f.Name, "/")
			if !isDir {
				totalFiles++
				totalSize += int64(f.UncompressedSize64)
			}
			if len(items) >= maxListEntries {
				truncated = true
				continue
			}
			mt := f.Modified
			modStr := ""
			var modTs float64
			if !mt.IsZero() {
				modTs = float64(mt.Unix())
				modStr = mt.Local().Format("2006-01-02 15:04:05")
			}
			items = append(items, arcItem{
				Name:           path.Base(cleanEntry),
				Path:           cleanEntry,
				IsDir:          isDir,
				Size:           int64(f.UncompressedSize64),
				CompressedSize: int64(f.CompressedSize64),
				Modified:       modTs,
				ModifiedStr:    modStr,
			})
		}
	} else {
		if _, err := tmp.Seek(0, io.SeekStart); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		var trReader io.Reader = tmp
		if isTarGz {
			gzr, err := gzip.NewReader(tmp)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "无效的 gzip 压缩包: " + err.Error()})
				return
			}
			defer func() { _ = gzr.Close() }()
			trReader = gzr
		}
		tr := tar.NewReader(trReader)
		for {
			hdr, err := tr.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "无效的 TAR 文件: " + err.Error()})
				return
			}
			cleanEntry, valid := cleanCloudFMPath(hdr.Name)
			if !valid || cleanEntry == "" {
				continue
			}
			isDir := hdr.Typeflag == tar.TypeDir
			if !isDir && hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
				continue
			}
			if !isDir {
				totalFiles++
				totalSize += hdr.Size
			}
			if len(items) >= maxListEntries {
				truncated = true
				continue
			}
			modStr := ""
			var modTs float64
			if !hdr.ModTime.IsZero() {
				modTs = float64(hdr.ModTime.Unix())
				modStr = hdr.ModTime.Local().Format("2006-01-02 15:04:05")
			}
			items = append(items, arcItem{
				Name:           path.Base(cleanEntry),
				Path:           cleanEntry,
				IsDir:          isDir,
				Size:           hdr.Size,
				CompressedSize: hdr.Size,
				Modified:       modTs,
				ModifiedStr:    modStr,
			})
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"success":    true,
		"archive":    "/" + arcRel,
		"name":       path.Base(arcRel),
		"totalFiles": totalFiles,
		"totalSize":  totalSize,
		"truncated":  truncated,
		"items":      items,
	})
}

func (s *Server) handleCloudFMArchiveEntry(w http.ResponseWriter, r *http.Request, prov drive.CloudProvider) {
	arcRel, ok := cleanCloudFMPath(r.URL.Query().Get("path"))
	entryRel, eOK := cleanCloudFMPath(r.URL.Query().Get("entry"))
	if !ok || arcRel == "" || !eOK || entryRel == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "参数无效"})
		return
	}
	low := strings.ToLower(arcRel)
	isZip := strings.HasSuffix(low, ".zip")
	isTar := strings.HasSuffix(low, ".tar")
	isTarGz := strings.HasSuffix(low, ".tar.gz") || strings.HasSuffix(low, ".tgz")
	if !isZip && !isTar && !isTarGz {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "不支持的压缩格式"})
		return
	}
	tmp, n, err := s.downloadCloudArchiveTemp(r.Context(), prov, arcRel)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	tmpPath := tmp.Name()
	defer func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}()

	const maxEntryPreviewBytes = 32 << 20
	var data []byte
	found := false

	if isZip {
		zr, err := zip.NewReader(tmp, n)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "无效的 ZIP 文件"})
			return
		}
		for _, f := range zr.File {
			cleanEntry, valid := cleanCloudFMPath(f.Name)
			if !valid || cleanEntry != entryRel || f.FileInfo().IsDir() {
				continue
			}
			frc, oErr := f.Open()
			if oErr != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "读取条目失败: " + oErr.Error()})
				return
			}
			raw, rErr := io.ReadAll(io.LimitReader(frc, maxEntryPreviewBytes+1))
			_ = frc.Close()
			if rErr != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "读取条目失败: " + rErr.Error()})
				return
			}
			if len(raw) > maxEntryPreviewBytes {
				writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"error": "压缩包内单文件超过 32MB 在线预览限制，请先解压后再查看"})
				return
			}
			data = raw
			found = true
			break
		}
	} else {
		if _, err := tmp.Seek(0, io.SeekStart); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		var trReader io.Reader = tmp
		if isTarGz {
			gzr, err := gzip.NewReader(tmp)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "无效的 gzip 压缩包"})
				return
			}
			defer func() { _ = gzr.Close() }()
			trReader = gzr
		}
		tr := tar.NewReader(trReader)
		for {
			hdr, err := tr.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "无效的 TAR 文件"})
				return
			}
			cleanEntry, valid := cleanCloudFMPath(hdr.Name)
			if !valid || cleanEntry != entryRel || hdr.Typeflag == tar.TypeDir {
				continue
			}
			raw, rErr := io.ReadAll(io.LimitReader(tr, maxEntryPreviewBytes+1))
			if rErr != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "读取条目失败: " + rErr.Error()})
				return
			}
			if len(raw) > maxEntryPreviewBytes {
				writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"error": "压缩包内单文件超过 32MB 在线预览限制，请先解压后再查看"})
				return
			}
			data = raw
			found = true
			break
		}
	}

	if !found {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "压缩包内未找到该文件"})
		return
	}
	base := path.Base(entryRel)
	ct := guessDriveMediaMIME(base, data)
	disp := "attachment"
	if r.URL.Query().Get("preview") == "1" || r.URL.Query().Get("inline") == "1" {
		disp = "inline"
	}
	safeFN := strings.NewReplacer(`"`, "", "\r", "", "\n", "", "\\", "").Replace(base)
	if safeFN == "" {
		safeFN = "file.bin"
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.Header().Set("Content-Disposition", fmt.Sprintf(`%s; filename="%s"; filename*=UTF-8''%s`, disp, safeFN, url.PathEscape(safeFN)))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(data)
	}
}
