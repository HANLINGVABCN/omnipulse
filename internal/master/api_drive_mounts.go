package master

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/drive"
	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
	"github.com/HANLINGVABCN/omnipulse/internal/security"
	"github.com/HANLINGVABCN/omnipulse/internal/storage"
)

func (s *Server) registerDriveMountRoutes() {
	s.mux.HandleFunc("/api/drive/mounts", s.requireWebEnabled(s.requireAPIAuth(s.handleDriveMountsCollection)))
	s.mux.HandleFunc("/api/drive/mounts/", s.requireWebEnabled(s.requireAPIAuth(s.handleDriveMountItem)))
	s.mux.HandleFunc("/api/drive/transfer", s.requireWebEnabled(s.requireAPIAuth(s.handleDriveTransfer)))
	s.mux.HandleFunc("/api/drive/transfer/action", s.requireWebEnabled(s.requireAPIAuth(s.handleDriveTransferAction)))
	s.mux.HandleFunc("/api/drive/shelf", s.requireWebEnabled(s.requireAPIAuth(s.handleDriveShelf)))
	s.mux.HandleFunc("/api/drive/archive-jobs", s.requireWebEnabled(s.requireAPIAuth(s.handleDriveArchiveJobs)))
	s.mux.HandleFunc("/api/drive/archive-jobs/action", s.requireWebEnabled(s.requireAPIAuth(s.handleDriveArchiveJobsAction)))
}

func driveKindLabel(kind string) string {
	switch kind {
	case "node":
		return "服务器磁盘"
	case "node_dir":
		return "节点硬盘"
	case "webdav":
		return "外部 WebDAV"
	case "gdrive":
		return "Google Drive"
	case "onedrive":
		return "Microsoft OneDrive"
	case "s3":
		return "S3 / R2 存储"
	default:
		return kind
	}
}

func (s *Server) ensureAllNodeDriveMounts() {
	nodes, err := s.store.ListNodes(s.cfg.TenantID, "")
	if err != nil {
		return
	}
	for _, n := range nodes {
		if n.NodeType == "proxy" {
			continue
		}
		ip := strings.TrimSpace(n.PublicIPv4)
		if ip == "" {
			ip = strings.TrimSpace(n.PublicIPv6)
		}
		_, _ = s.store.EnsureNodeDriveMount(n.ID, n.Alias, ip)
	}
}

type driveMountDTO struct {
	ID                string               `json:"id"`
	MountName         string               `json:"mount_name"`
	Kind              string               `json:"kind"`
	KindLabel         string               `json:"kind_label"`
	NodeID            string               `json:"node_id,omitempty"`
	NodeAlias         string               `json:"node_alias,omitempty"`
	NodeStatus        string               `json:"node_status,omitempty"`
	PublicIP          string               `json:"public_ip,omitempty"`
	OriginName        string               `json:"origin_name"`
	OriginIP          string               `json:"origin_ip"`
	OriginFingerprint string               `json:"origin_fingerprint"`
	RelPath           string               `json:"rel_path"`
	WebDAVPath        string               `json:"webdav_path"`
	WebDAVURL         string               `json:"webdav_url"`
	Enabled           bool                 `json:"enabled"`
	WebDAVEnabled     bool                 `json:"webdav_enabled"`
	WebDAVAuthMode    string               `json:"webdav_auth_mode"`
	WebDAVUsername    string               `json:"webdav_username,omitempty"`
	WebDAVPasswordSet bool                 `json:"webdav_password_set"`
	SystemUsername    string               `json:"system_username"`
	RootDir           string               `json:"root_dir,omitempty"`
	EffectiveRootDir  string               `json:"effective_root_dir,omitempty"`
	FallbackUsed      bool                 `json:"fallback_used,omitempty"`
	DiskUsed          uint64               `json:"disk_used"`
	DiskTotal         uint64               `json:"disk_total"`
	QuotaIsFreeTier   bool                 `json:"quota_is_free_tier,omitempty"`
	FileCount         int                  `json:"file_count"`
	NodeLANWebDAV     bool                 `json:"node_lan_webdav"`
	WebDAVOn          bool                 `json:"webdav_on"`
	WebDAVAddr        string               `json:"webdav_addr,omitempty"`
	WebDAVWaitingMesh     bool                 `json:"webdav_waiting_mesh,omitempty"`
	MeshFallbackReachable bool                 `json:"mesh_fallback_reachable,omitempty"`
	LastErr           string               `json:"last_err,omitempty"`
	PrivilegeTier     string               `json:"privilege_tier,omitempty"`
	SysMetrics        *protocol.SysMetrics `json:"sys_metrics,omitempty"`
	Config            map[string]any       `json:"config,omitempty"`
	CreatedAt         time.Time            `json:"created_at"`
	UpdatedAt         time.Time            `json:"updated_at"`
}

func (s *Server) buildDriveMountDTOs(r *http.Request) ([]driveMountDTO, error) {
	s.ensureAllNodeDriveMounts()

	mounts, err := s.store.ListDriveMounts()
	if err != nil {
		return nil, err
	}
	nodes, _ := s.store.ListNodes(s.cfg.TenantID, "")
	nodeMap := make(map[string]storage.NodeRecord, len(nodes))
	for _, n := range nodes {
		nodeMap[n.ID] = n
	}
	insts, _ := s.store.ListDriveInstances()
	dMap := make(map[string]storage.DriveInstanceRecord, len(insts))
	for _, d := range insts {
		dMap[d.NodeID] = d
	}

	s.rtMu.RLock()
	sysUser := strings.TrimSpace(s.cfg.Web.Username)
	if sysUser == "" {
		sysUser = "admin"
	}
	s.rtMu.RUnlock()

	baseURL := ""
	if r != nil {
		baseURL = s.resolvePublicBaseURL(r)
	}

	out := make([]driveMountDTO, 0, len(mounts))
	for _, m := range mounts {
		davPath := "/" + url.PathEscape(m.MountName) + "/webdav/"
		dto := driveMountDTO{
			ID:                m.ID,
			MountName:         m.MountName,
			Kind:              m.Kind,
			KindLabel:         driveKindLabel(m.Kind),
			NodeID:            m.NodeID,
			OriginName:        m.OriginName,
			OriginIP:          m.OriginIP,
			OriginFingerprint: m.OriginFingerprint,
			RelPath:           "/" + m.MountName,
			WebDAVPath:        davPath,
			WebDAVURL:         baseURL + davPath,
			Enabled:           m.Enabled,
			WebDAVEnabled:     m.WebDAVEnabled,
			WebDAVAuthMode:    m.NormalizedWebDAVAuthMode(),
			WebDAVUsername:    m.WebDAVUsername,
			WebDAVPasswordSet: m.WebDAVPasswordHash != "",
			SystemUsername:    sysUser,
			CreatedAt:         m.CreatedAt,
			UpdatedAt:         m.UpdatedAt,
		}
		if m.Kind == "node" {
			n, ok := nodeMap[m.NodeID]
			if !ok {
				continue
			}
			dto.NodeAlias = n.Alias
			dto.NodeStatus = n.Status
			dto.PublicIP = n.PublicIPv4
			if dto.PublicIP == "" {
				dto.PublicIP = n.PublicIPv6
			}
			dto.PrivilegeTier = n.PrivilegeTier
			dto.SysMetrics = n.SysMetrics

			d, hasD := dMap[m.NodeID]
			root := d.RootDir
			if !hasD || root == "" {
				root = "/srv/omnipulse-drive"
			}
			dto.Enabled = d.Enabled
			dto.RootDir = root
			dto.EffectiveRootDir = root
			if d.Enabled && n.Status != "online" && s.hub.CanReachDriveViaMesh(m.NodeID) {
				dto.MeshFallbackReachable = true
			}
			dto.NodeLANWebDAV = d.WebDAVEnabled
			dto.DiskUsed = d.DiskUsed
			dto.DiskTotal = d.DiskTotal
			dto.FileCount = d.FileCount
			if rt := s.hub.NodeRuntime(m.NodeID); rt.Drive != nil {
				if rt.Drive.RootDir != "" {
					dto.EffectiveRootDir = rt.Drive.RootDir
				}
				dto.FallbackUsed = rt.Drive.FallbackUsed
				dto.WebDAVOn = rt.Drive.WebDAVOn
				dto.WebDAVAddr = rt.Drive.WebDAVAddr
				dto.WebDAVWaitingMesh = rt.Drive.WebDAVWaitingMesh
				dto.LastErr = rt.Drive.LastErr
				if rt.Drive.DiskTotal > 0 {
					dto.DiskUsed = rt.Drive.DiskUsed
					dto.DiskTotal = rt.Drive.DiskTotal
				}
				if rt.Drive.FileCount > 0 {
					dto.FileCount = rt.Drive.FileCount
				}
			}
			if dto.DiskTotal == 0 && n.SysMetrics != nil && n.SysMetrics.DiskTotal > 0 {
				dto.DiskUsed = n.SysMetrics.DiskUsed
				dto.DiskTotal = n.SysMetrics.DiskTotal
			}
		} else if m.Kind == "node_dir" {
			var cfg drive.CloudMountConfig
			_ = json.Unmarshal([]byte(s.decryptSecret(m.ConfigJSON)), &cfg)
			dto.Config = cfg.Redacted()
			dto.NodeID = strings.TrimSpace(cfg.NodeID)
			dto.RootDir = strings.TrimSpace(cfg.RootPath)
			dto.EffectiveRootDir = dto.RootDir
			if n, ok := nodeMap[dto.NodeID]; ok {
				dto.NodeAlias = n.Alias
				dto.NodeStatus = n.Status
				dto.PublicIP = n.PublicIPv4
				if dto.PublicIP == "" {
					dto.PublicIP = n.PublicIPv6
				}
				dto.PrivilegeTier = n.PrivilegeTier
				if m.Enabled && n.Status != "online" && s.hub.CanReachDriveViaMesh(dto.NodeID) {
					dto.MeshFallbackReachable = true
				}
			} else {
				dto.NodeStatus = "offline"
			}
			if !m.Enabled {
				dto.NodeStatus = "offline"
			}
			dto.WebDAVOn = m.Enabled && m.WebDAVEnabled && (dto.NodeStatus == "online" || dto.MeshFallbackReachable)
		} else {
			var cfg drive.CloudMountConfig
			_ = json.Unmarshal([]byte(s.decryptSecret(m.ConfigJSON)), &cfg)
			dto.Config = cfg.Redacted()
			dto.WebDAVOn = m.Enabled && m.WebDAVEnabled
			dto.NodeStatus = "online"
			if !m.Enabled {
				dto.NodeStatus = "offline"
			}
		}
		out = append(out, dto)
	}

	// Populate external cloud drive quotas in parallel (with 5-minute memory cache and 2.5s cap)
	// so Google Drive / OneDrive / WebDAV cards display real used/free/total capacity bars on Root.
	var qwg sync.WaitGroup
	qctx := context.Background()
	forceQuota := false
	if r != nil {
		qctx = r.Context()
		ref := strings.TrimSpace(r.URL.Query().Get("refresh"))
		forceQuota = ref == "1" || strings.EqualFold(ref, "true") || strings.EqualFold(ref, "yes")
	}
	qctx, cancelQ := context.WithTimeout(qctx, 2500*time.Millisecond)
	defer cancelQ()
	mountByID := make(map[string]storage.DriveMountRecord, len(mounts))
	for _, m := range mounts {
		mountByID[m.ID] = m
	}
	for i := range out {
		if out[i].Kind == "node" || !out[i].Enabled {
			continue
		}
		if out[i].Kind == "node_dir" && out[i].NodeStatus != "online" && !out[i].MeshFallbackReachable {
			continue
		}
		mRec := mountByID[out[i].ID]
		qwg.Add(1)
		go func(idx int, rec storage.DriveMountRecord) {
			defer qwg.Done()
			if q, ok := s.getCloudMountQuotaCached(qctx, &rec, forceQuota); ok {
				out[idx].DiskUsed = q.Used
				out[idx].DiskTotal = q.Total
				out[idx].QuotaIsFreeTier = q.IsFreeTier
			}
		}(i, mRec)
	}
	qwg.Wait()
	return out, nil
}

func (s *Server) handleDriveMountsCollection(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		list, err := s.buildDriveMountDTOs(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"mounts": list})
	case http.MethodPost:
		var req struct {
			Kind      string                 `json:"kind"`
			MountName string                 `json:"mount_name"`
			Config    drive.CloudMountConfig `json:"config"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid json"})
			return
		}
		ep, err := s.validateDriveMountConfig(req.Kind, &req.Config)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		cfgBytes, _ := json.Marshal(req.Config)
		rec, err := s.store.CreateExternalDriveMount(req.Kind, req.MountName, ep, s.encryptSecret(string(cfgBytes)))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		if list, lErr := s.buildDriveMountDTOs(r); lErr == nil {
			for _, it := range list {
				if it.ID == rec.ID {
					writeJSON(w, http.StatusOK, map[string]any{"ok": true, "mount": it})
					return
				}
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": rec.ID})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleDriveMountItem(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/drive/mounts/")
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		http.NotFound(w, r)
		return
	}
	id := parts[0]
	mount, err := s.store.GetDriveMountByID(id)
	if err != nil || mount == nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "驱动器不存在"})
		return
	}

	if len(parts) == 2 && parts[1] == "test" && r.Method == http.MethodPost {
		s.handleDriveMountTest(w, r, mount)
		return
	}
	if len(parts) == 2 && parts[1] == "reveal" {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		s.handleDriveMountReveal(w, r, mount)
		return
	}
	if len(parts) == 2 && parts[1] == "webdav" {
		s.handleDriveMountWebDAVConfig(w, r, mount)
		return
	}
	if len(parts) == 3 && parts[1] == "fs" {
		s.handleExternalDriveFS(w, r, mount, parts[2])
		return
	}
	if len(parts) > 1 {
		http.NotFound(w, r)
		return
	}

	switch r.Method {
	case http.MethodGet:
		list, _ := s.buildDriveMountDTOs(r)
		for _, it := range list {
			if it.ID == id {
				writeJSON(w, http.StatusOK, it)
				return
			}
		}
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "驱动器不存在"})

	case http.MethodPut, http.MethodPatch:
		var req struct {
			MountName string                  `json:"mount_name"`
			Enabled   *bool                   `json:"enabled,omitempty"`
			Config    *drive.CloudMountConfig `json:"config,omitempty"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid json"})
			return
		}
		nextName := strings.TrimSpace(req.MountName)
		if nextName == "" {
			nextName = mount.MountName
		}
		nextEnabled := mount.Enabled
		if req.Enabled != nil {
			nextEnabled = *req.Enabled
		}
		nextCfgJSON := mount.ConfigJSON
		if mount.Kind != "node" && req.Config != nil {
			var prev drive.CloudMountConfig
			_ = json.Unmarshal([]byte(s.decryptSecret(mount.ConfigJSON)), &prev)
			merged := req.Config.MergeSecrets(prev)
			if mount.Kind == "node_dir" && strings.TrimSpace(merged.NodeID) == "" {
				merged.NodeID = prev.NodeID
			}
			if _, vErr := s.validateDriveMountConfig(mount.Kind, &merged); vErr != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": vErr.Error()})
				return
			}
			b, _ := json.Marshal(merged)
			nextCfgJSON = s.encryptSecret(string(b))
		}
		if err := s.store.UpdateDriveMount(mount.ID, nextName, nextCfgJSON, nextEnabled); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		s.invalidateCloudMountQuota(mount.ID)
		if list, lErr := s.buildDriveMountDTOs(r); lErr == nil {
			for _, it := range list {
				if it.ID == mount.ID {
					writeJSON(w, http.StatusOK, map[string]any{"ok": true, "mount": it})
					return
				}
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})

	case http.MethodDelete:
		if mount.Kind == "node" {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "服务器磁盘随节点自动管理，请在「节点与探针」删除节点或在驱动器设置中关闭网盘"})
			return
		}
		if err := s.store.DeleteDriveMount(mount.ID); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		s.invalidateCloudMountQuota(mount.ID)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleDriveMountReveal(w http.ResponseWriter, r *http.Request, mount *storage.DriveMountRecord) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	if mount.Kind == "node" || mount.Kind == "node_dir" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "该类型驱动器没有可查看的外部密钥"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	var req struct {
		Field string `json:"field"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid json"})
		return
	}
	var cfg drive.CloudMountConfig
	if err := json.Unmarshal([]byte(s.decryptSecret(mount.ConfigJSON)), &cfg); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "读取挂载配置失败"})
		return
	}
	field := strings.TrimSpace(req.Field)
	var val string
	switch field {
	case "password":
		val = cfg.Password
	case "client_secret":
		val = cfg.ClientSecret
	case "refresh_token":
		val = cfg.RefreshToken
	case "access_token":
		val = cfg.AccessToken
	case "secret_key":
		val = cfg.SecretKey
	case "cf_api_token":
		val = cfg.CFApiToken
	default:
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "不支持查看该字段"})
		return
	}
	if val == "" {
		writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "该字段尚未配置"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "field": field, "value": val})
}

// handleDriveMountWebDAVConfig configures independent per-drive WebDAV switch & credentials
// (system credentials vs custom username/password dedicated to this single drive).
func (s *Server) handleDriveMountWebDAVConfig(w http.ResponseWriter, r *http.Request, mount *storage.DriveMountRecord) {
	if r.Method != http.MethodPut && r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Enabled  *bool   `json:"webdav_enabled"`
		AuthMode string  `json:"webdav_auth_mode"` // "system" | "custom"
		Username *string `json:"webdav_username"`
		Password *string `json:"webdav_password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid json"})
		return
	}

	nextEnabled := mount.WebDAVEnabled
	if req.Enabled != nil {
		nextEnabled = *req.Enabled
	}
	nextMode := mount.NormalizedWebDAVAuthMode()
	if strings.TrimSpace(req.AuthMode) != "" {
		m := strings.ToLower(strings.TrimSpace(req.AuthMode))
		if m != "system" && m != "custom" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "无效的 WebDAV 认证模式，仅支持 system 或 custom"})
			return
		}
		nextMode = m
	}
	nextUser := strings.TrimSpace(mount.WebDAVUsername)
	if req.Username != nil {
		nextUser = strings.TrimSpace(*req.Username)
	}
	nextHash := mount.WebDAVPasswordHash
	if req.Password != nil && *req.Password != "" {
		if len(*req.Password) < 4 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "自定义 WebDAV 密码长度不能少于 4 位"})
			return
		}
		h, err := security.HashPassword(*req.Password)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		nextHash = h
	}
	if nextMode == "custom" {
		if nextUser == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "使用自定义认证时，请为该盘设置 WebDAV 账号"})
			return
		}
		if nextHash == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "首次切换到自定义认证时，请为该盘设置 WebDAV 密码"})
			return
		}
	}

	if err := s.store.UpdateDriveMountWebDAV(mount.ID, nextEnabled, nextMode, nextUser, nextHash); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	list, _ := s.buildDriveMountDTOs(r)
	for _, it := range list {
		if it.ID == mount.ID {
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "mount": it})
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleDriveMountTest(w http.ResponseWriter, r *http.Request, mount *storage.DriveMountRecord) {
	if mount.Kind == "node" {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "kind": "node", "node_id": mount.NodeID})
		return
	}
	prov, err := s.openCloudMountProvider(mount)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	q, qErr := prov.Quota(r.Context())
	if qErr == nil {
		s.storeCloudMountQuotaCache(mount.ID, q)
	}
	entries, lErr := prov.List(r.Context(), "")
	if lErr != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": lErr.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                 true,
		"item_count":         len(entries),
		"disk_used":          q.Used,
		"disk_total":         q.Total,
		"quota_is_free_tier": q.IsFreeTier,
		"quota_error": func() string {
			if qErr != nil {
				return qErr.Error()
			}
			return ""
		}(),
	})
}

func (s *Server) handleExternalDriveFS(w http.ResponseWriter, r *http.Request, mount *storage.DriveMountRecord, action string) {
	if mount.Kind == "node" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "服务器磁盘请直接通过内置文件管理器访问"})
		return
	}
	prov, err := s.openCloudMountProvider(mount)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}

	switch action {
	case "list":
		rel, ok := cleanCloudFMPath(r.URL.Query().Get("path"))
		if !ok {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "路径非法"})
			return
		}
		entries, lErr := prov.List(r.Context(), rel)
		if lErr != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{"error": lErr.Error()})
			return
		}
		q, _ := prov.Quota(r.Context())
		writeJSON(w, http.StatusOK, map[string]any{"path": rel, "entries": entries, "quota": q})

	case "download":
		rel, ok := cleanCloudFMPath(r.URL.Query().Get("path"))
		if !ok || rel == "" {
			http.Error(w, "无效的文件路径", http.StatusBadRequest)
			return
		}
		rc, ct, sz, dErr := prov.Download(r.Context(), rel)
		if dErr != nil {
			http.Error(w, dErr.Error(), http.StatusBadGateway)
			return
		}
		defer func() { _ = rc.Close() }()
		if ct == "" {
			ct = "application/octet-stream"
		}
		safeFN := strings.NewReplacer(`"`, "", "\r", "", "\n", "", "\\", "").Replace(path.Base(rel))
		if safeFN == "" || safeFN == "." || safeFN == "/" {
			safeFN = "download.bin"
		}
		w.Header().Set("Content-Type", ct)
		applySafeDriveDownloadCSP(w, ct)
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, safeFN))
		if sz >= 0 {
			w.Header().Set("Content-Length", strconv.FormatInt(sz, 10))
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.Copy(w, rc)

	case "upload":
		rawRel := r.URL.Query().Get("path")
		var reader io.Reader = r.Body
		var sz int64 = r.ContentLength
		if strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data") {
			if err := r.ParseMultipartForm(40 << 20); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
				return
			}
			f, hdr, fErr := r.FormFile("file")
			if fErr != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "missing file"})
				return
			}
			defer func() { _ = f.Close() }()
			dir := strings.Trim(r.FormValue("dir"), "/")
			if rawRel == "" {
				if dir != "" {
					rawRel = dir + "/" + hdr.Filename
				} else {
					rawRel = hdr.Filename
				}
			}
			reader = f
			sz = hdr.Size
		}
		rel, ok := cleanCloudFMPath(rawRel)
		if !ok || rel == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "路径非法"})
			return
		}
		if err := prov.Upload(r.Context(), rel, reader, sz); err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "path": rel})

	case "mkdir":
		var req struct {
			Path string `json:"path"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid json"})
			return
		}
		rel, ok := cleanCloudFMPath(req.Path)
		if !ok || rel == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "路径非法"})
			return
		}
		if err := prov.Mkdir(r.Context(), rel); err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})

	case "rename":
		var req struct {
			From string `json:"from"`
			To   string `json:"to"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid json"})
			return
		}
		fromRel, ok1 := cleanCloudFMPath(req.From)
		toRel, ok2 := cleanCloudFMPath(req.To)
		if !ok1 || !ok2 || fromRel == "" || toRel == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "源路径或目标路径非法"})
			return
		}
		if err := prov.Rename(r.Context(), fromRel, toRel); err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})

	case "delete":
		var req struct {
			Path string `json:"path"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid json"})
			return
		}
		rel, ok := cleanCloudFMPath(req.Path)
		if !ok || rel == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "路径非法"})
			return
		}
		if err := prov.Delete(r.Context(), rel); err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})

	default:
		http.NotFound(w, r)
	}
}

// ==================== Per-Drive Independent WebDAV: /<mount_name>/webdav/ ====================

func (s *Server) isDriveWebDAVAuthenticated(r *http.Request, mount *storage.DriveMountRecord) bool {
	if s.isRequestAuthenticated(r) {
		return true
	}
	user, pass, ok := r.BasicAuth()
	if !ok {
		return false
	}

	if mount.NormalizedWebDAVAuthMode() == "custom" {
		wantUser := strings.TrimSpace(mount.WebDAVUsername)
		if wantUser == "" || mount.WebDAVPasswordHash == "" {
			return false
		}
		uh1, uh2 := sha256.Sum256([]byte(user)), sha256.Sum256([]byte(wantUser))
		userOK := subtle.ConstantTimeCompare(uh1[:], uh2[:]) == 1
		passOK := security.VerifyPassword(mount.WebDAVPasswordHash, pass)
		return userOK && passOK
	}

	// Default "system" mode: reuse Master Web credentials (or static web_token fallback)
	s.rtMu.RLock()
	webUser := strings.TrimSpace(s.cfg.Web.Username)
	webHash := s.cfg.Web.PasswordHash
	webTok := s.cfg.Auth.WebToken
	s.rtMu.RUnlock()

	if webHash != "" {
		if webUser == "" {
			webUser = "admin"
		}
		uh1, uh2 := sha256.Sum256([]byte(user)), sha256.Sum256([]byte(webUser))
		userOK := subtle.ConstantTimeCompare(uh1[:], uh2[:]) == 1
		passOK := security.VerifyPassword(webHash, pass)
		if userOK && passOK {
			return true
		}
	}
	if webTok != "" && subtle.ConstantTimeCompare([]byte(pass), []byte(webTok)) == 1 {
		return true
	}
	return false
}

// matchPerDriveWebDAVRoute checks if reqPath is /<mount_name>/webdav[/...] or /drive-id/<fixed_id>/webdav[/...].
func matchPerDriveWebDAVRoute(reqPath string) (byID bool, key string, prefix string, ok bool) {
	trimmed := strings.TrimPrefix(reqPath, "/")
	parts := strings.Split(trimmed, "/")
	if len(parts) >= 3 && parts[0] == "drive-id" && parts[1] != "" && parts[2] == "webdav" {
		return true, parts[1], "/drive-id/" + parts[1] + "/webdav", true
	}
	if len(parts) >= 2 && parts[0] != "" && parts[1] == "webdav" {
		if parts[0] == "api" || parts[0] == "embed" || parts[0] == "mcp" || parts[0] == "ws" || parts[0] == "dl" || parts[0] == "install" {
			return false, "", "", false
		}
		return false, parts[0], "/" + parts[0] + "/webdav", true
	}
	return false, "", "", false
}

// tryServeDriveWebDAV handles independent per-drive WebDAV at /<mount_name>/webdav/* (and /drive-id/<id>/webdav/*).
func (s *Server) tryServeDriveWebDAV(w http.ResponseWriter, r *http.Request) bool {
	byID, key, prefix, matched := matchPerDriveWebDAVRoute(r.URL.Path)
	if !matched {
		return false
	}

	var mount *storage.DriveMountRecord
	var err error
	if byID {
		mount, err = s.store.GetDriveMountByID(key)
	} else {
		mount, err = s.store.GetDriveMountByName(key)
		if err != nil || mount == nil {
			s.ensureAllNodeDriveMounts()
			mount, err = s.store.GetDriveMountByName(key)
		}
	}
	if err != nil || mount == nil {
		http.NotFound(w, r)
		return true
	}

	if !mount.WebDAVEnabled {
		http.Error(w, "该驱动器的 WebDAV 服务已关闭，请在云盘文件管理器设置中启用", http.StatusForbidden)
		return true
	}

	if !s.isDriveWebDAVAuthenticated(r, mount) {
		if s.guard != nil {
			// Only count as failure when credentials were actually attempted or non-OPTIONS probe hits 401 repeatedly
			if _, _, hasBasic := r.BasicAuth(); hasBasic || (r.Method != http.MethodOptions && r.Header.Get("Authorization") != "") {
				client := s.guard.ExtractClient(r)
				u, _, _ := r.BasicAuth()
				banned, reason := s.guard.RecordFailure(client, "webdav", r.Method, r.URL.Path, fmt.Sprintf("WebDAV 认证失败（盘: %s, 账号: %s）", mount.MountName, u))
				if banned {
					http.Error(w, "403 Forbidden: "+reason, http.StatusForbidden)
					return true
				}
			}
		}
		w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Basic realm="OmniPulse Drive - %s"`, strings.ReplaceAll(mount.MountName, `"`, "")))
		http.Error(w, "401 Unauthorized", http.StatusUnauthorized)
		return true
	}
	if s.guard != nil {
		s.guard.ClearIPFailures(s.guard.ExtractClient(r).IP, "webdav")
	}

	if mount.Kind == "node" {
		s.serveNodeWebDAVOverRPC(w, r, mount, prefix)
		return true
	}

	if !mount.Enabled {
		http.Error(w, "该网盘挂载当前已停用", http.StatusServiceUnavailable)
		return true
	}
	prov, pErr := s.openCloudMountProvider(mount)
	if pErr != nil {
		http.Error(w, "网盘配置错误: "+pErr.Error(), http.StatusBadGateway)
		return true
	}
	drive.ServeCloudWebDAV(w, r, prefix, prov)
	return true
}

func (s *Server) serveNodeWebDAVOverRPC(w http.ResponseWriter, r *http.Request, mount *storage.DriveMountRecord, prefix string) {
	inst, err := s.store.GetDriveInstance(mount.NodeID)
	if err != nil || inst == nil || !inst.Enabled {
		http.Error(w, "目标机器尚未开启网盘，请在 OmniPulse「多机网盘」中启用后再挂载 WebDAV", http.StatusServiceUnavailable)
		return
	}

	rawBody, err := io.ReadAll(io.LimitReader(r.Body, 44<<20))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	hdrCopy := make(map[string][]string, len(r.Header)+1)
	for k, v := range r.Header {
		kl := strings.ToLower(k)
		if kl == "cookie" || kl == "authorization" || kl == "proxy-authorization" ||
			kl == "x-omnipulse-secret" || kl == "x-omnipulse-sync" || strings.HasPrefix(kl, "x-forwarded-") {
			continue
		}
		hdrCopy[k] = append([]string(nil), v...)
	}
	if r.Host != "" {
		hdrCopy["Host"] = []string{r.Host}
	}

	preq := driveHTTPProxyReq{
		Method:   r.Method,
		Path:     r.URL.Path,
		RawQuery: r.URL.RawQuery,
		Headers:  hdrCopy,
		BodyB64:  base64.StdEncoding.EncodeToString(rawBody),
	}
	reqBytes, _ := json.Marshal(preq)

	rpcResp, err := s.hub.SendRPC(r.Context(), mount.NodeID, protocol.RPCRequestPayload{
		Service:    "drive",
		Method:     "webdav_proxy",
		Params:     map[string]string{"prefix": prefix},
		BodyBase64: base64.StdEncoding.EncodeToString(reqBytes),
	})
	if err != nil {
		http.Error(w, "目标机器离线或 WebDAV 隧道超时: "+err.Error(), http.StatusBadGateway)
		return
	}
	if !rpcResp.OK {
		http.Error(w, "目标机器 WebDAV 处理失败: "+rpcResp.Error, http.StatusBadGateway)
		return
	}
	decoded, err := base64.StdEncoding.DecodeString(rpcResp.BodyBase64)
	if err != nil {
		http.Error(w, "invalid agent webdav response", http.StatusBadGateway)
		return
	}
	var presp driveHTTPProxyResp
	if err := json.Unmarshal(decoded, &presp); err != nil {
		http.Error(w, "invalid agent webdav json", http.StatusBadGateway)
		return
	}
	body, err := base64.StdEncoding.DecodeString(presp.BodyB64)
	if err != nil {
		http.Error(w, "invalid agent webdav body", http.StatusBadGateway)
		return
	}
	for k, vals := range presp.Headers {
		kl := strings.ToLower(k)
		if kl == "content-length" || kl == "transfer-encoding" || kl == "connection" ||
			kl == "content-security-policy" || kl == "x-frame-options" || kl == "set-cookie" {
			continue
		}
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	status := presp.Status
	if status <= 0 {
		status = http.StatusOK
	}
	w.WriteHeader(status)
	_, _ = w.Write(body)
}
