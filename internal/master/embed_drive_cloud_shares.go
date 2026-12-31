package master

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/drive"
	"github.com/HANLINGVABCN/omnipulse/internal/security"
	"github.com/HANLINGVABCN/omnipulse/internal/storage"
)

const (
	cloudQuotaCacheTTL   = 5 * time.Minute
	cloudShareSessionGap = 30 * 60.0 // 30 minutes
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
	var q drive.CloudQuota
	if forceRefresh {
		if rf, ok := prov.(interface {
			QuotaFresh(context.Context) (drive.CloudQuota, error)
		}); ok {
			q, err = rf.QuotaFresh(ctx)
		} else {
			q, err = prov.Quota(ctx)
		}
	} else {
		q, err = prov.Quota(ctx)
	}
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
	applySafeDriveDownloadCSP(w, ct)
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
