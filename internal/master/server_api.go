package master

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/config"
	"github.com/HANLINGVABCN/omnipulse/internal/egress"
	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
	"github.com/HANLINGVABCN/omnipulse/internal/security"
	"github.com/HANLINGVABCN/omnipulse/internal/storage"
)

var safeNodeIDRegex = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{1,40}$`)

func (s *Server) handleSettings(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		s.rtMu.RLock()
		resp := map[string]any{
			"web_enabled":          s.cfg.Web.Enabled,
			"web_username":         s.cfg.Web.Username,
			"telegram_enabled":     s.cfg.Telegram.Enabled,
			"bot_token_set":        s.cfg.Telegram.BotToken != "",
			"admin_chat_ids":       s.cfg.Telegram.AdminChatIDs,
			"public_url":           s.cfg.PublicURL,
			"transport_priority":   s.hub.TransportPriority(),
			"auto_public_base":     s.autoPublicBase,
			"listen":               s.cfg.Listen,
			"daily_report_enabled": s.cfg.DailyReport.IsEnabled(),
			"daily_report_hour":    s.cfg.DailyReport.Hour,
		}
		s.rtMu.RUnlock()
		writeJSON(w, http.StatusOK, resp)

	case http.MethodPut, http.MethodPost:
		var upd SettingsUpdate
		if err := json.NewDecoder(r.Body).Decode(&upd); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		if err := s.UpdateSettings(upd); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		resp := map[string]any{"ok": true}
		if upd.WebPassword != "" {
			s.rtMu.RLock()
			user := s.cfg.Web.Username
			epoch := s.cfg.Web.SessionEpoch
			s.rtMu.RUnlock()
			tok := security.IssueSessionTokenEpoch(s.sessionSecret, user, sessionTTL, epoch)
			s.setSessionCookie(w, r, tok)
			w.Header().Set(sessionRenewHeader, tok)
			resp["token"] = tok
		}
		writeJSON(w, http.StatusOK, resp)

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleSettingsTelegramTokenReveal(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	s.rtMu.RLock()
	tok := strings.TrimSpace(s.cfg.Telegram.BotToken)
	s.rtMu.RUnlock()
	if tok == "" {
		writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "尚未配置 Telegram Bot Token"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "token": tok})
}

// ProvisionNode creates a centrally-managed node of type "agent" (机器节点) or "proxy" (代理节点).
// Supports state/city-level regionID (e.g. "US-CA-Los_Angeles") and independent multi-select feature toggles.
func (s *Server) ProvisionNode(nodeID, nodeType, alias string, tags []string, regionIDOrCode, maintMode, proxyURL string, features *config.FeatureToggles, profiles []config.ProfileConfig, baseURL string) (*ProvisionResult, error) {
	nodeType = strings.ToLower(strings.TrimSpace(nodeType))
	if nodeType == "" {
		nodeType = "agent"
	}
	if nodeType != "agent" && nodeType != "proxy" {
		return nil, errors.New("invalid node_type (must be 'proxy' or 'agent')")
	}

	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" {
		rnd, _ := security.GenerateSecretHex(16)
		if len(rnd) > 8 {
			rnd = rnd[:8]
		}
		if nodeType == "proxy" {
			nodeID = "proxy-" + rnd
		} else {
			nodeID = "node-" + rnd
		}
	}
	if !safeNodeIDRegex.MatchString(nodeID) {
		return nil, errors.New("invalid node_id (use 2-40 chars: a-z, 0-9, ., _, -)")
	}
	alias = strings.TrimSpace(alias)
	if alias == "" {
		alias = nodeID
	}

	if nodeType == "proxy" {
		proxyURL = strings.TrimSpace(proxyURL)
		if len(profiles) == 0 && (proxyURL != "" || strings.TrimSpace(regionIDOrCode) != "" || features != nil) {
			np := config.DefaultInitialProfile(regionIDOrCode, maintMode)
			np.ID = "proxy-1"
			np.Name = alias
			np.Egress.Mode = "proxy"
			np.Egress.ProxyURL = proxyURL
			if features != nil {
				np.ApplyFeatures(*features)
			}
			profiles = []config.ProfileConfig{np}
		}
		if len(profiles) > 0 {
			if err := config.ValidateProfiles(profiles); err != nil {
				return nil, err
			}
		}
		if err := s.store.ProvisionNode(s.cfg.TenantID, nodeID, "proxy", alias, tags, "", "", time.Time{}, profiles); err != nil {
			return nil, err
		}
		_ = s.hub.PushConfigSync(nodeID)
		return &ProvisionResult{
			NodeID:   nodeID,
			NodeType: "proxy",
			Alias:    alias,
		}, nil
	}

	// Agent node (机器节点)
	if len(profiles) == 0 && (strings.TrimSpace(regionIDOrCode) != "" || features != nil) {
		np := config.DefaultInitialProfile(regionIDOrCode, maintMode)
		if features != nil {
			np.ApplyFeatures(*features)
		}
		profiles = []config.ProfileConfig{np}
	}
	if len(profiles) > 0 {
		if err := config.ValidateProfiles(profiles); err != nil {
			return nil, err
		}
	}

	nodeSecret, err := security.GenerateSecretHex(32)
	if err != nil {
		return nil, err
	}
	rawToken, err := security.GenerateSecretHex(24)
	if err != nil {
		return nil, err
	}
	expiresAt := time.Now().UTC().Add(24 * time.Hour)
	if err := s.store.ProvisionNode(s.cfg.TenantID, nodeID, "agent", alias, tags, nodeSecret, hashInstallToken(rawToken), expiresAt, profiles); err != nil {
		return nil, err
	}
	if baseURL == "" {
		baseURL = s.DefaultInstallBaseURL()
	}
	installURL := fmt.Sprintf("%s/install/%s", strings.TrimRight(baseURL, "/"), rawToken)
	return &ProvisionResult{
		NodeID:         nodeID,
		NodeType:       "agent",
		Alias:          alias,
		InstallURL:     installURL,
		InstallCommand: s.formatCurlInstallCmd(installURL),
		ExpiresAt:      expiresAt,
	}, nil
}

// ReissueInstall generates a fresh one-time install command for an existing agent node (rejected for proxy nodes).
func (s *Server) ReissueInstall(nodeID, baseURL string) (*ProvisionResult, error) {
	nt, err := s.store.GetNodeType(s.cfg.TenantID, nodeID)
	if err != nil {
		return nil, err
	}
	if nt == "proxy" {
		return nil, errors.New("代理节点由中枢直接运行，无需安装命令")
	}
	rawToken, err := security.GenerateSecretHex(24)
	if err != nil {
		return nil, err
	}
	expiresAt := time.Now().UTC().Add(24 * time.Hour)
	if err := s.store.ReissueInstallToken(s.cfg.TenantID, nodeID, hashInstallToken(rawToken), expiresAt); err != nil {
		return nil, err
	}
	if baseURL == "" {
		baseURL = s.DefaultInstallBaseURL()
	}
	installURL := fmt.Sprintf("%s/install/%s", strings.TrimRight(baseURL, "/"), rawToken)
	return &ProvisionResult{
		NodeID:         nodeID,
		NodeType:       "agent",
		InstallURL:     installURL,
		InstallCommand: s.formatCurlInstallCmd(installURL),
		ExpiresAt:      expiresAt,
	}, nil
}

func (s *Server) handleProvisionNode(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		NodeID          string                     `json:"node_id"`
		NodeType        string                     `json:"node_type"`
		Alias           string                     `json:"alias"`
		Tags            []string                   `json:"tags"`
		RegionID        string                     `json:"region_id"`
		DefaultRegion   string                     `json:"default_region"`
		MaintenanceMode string                     `json:"maintenance_mode"`
		ProxyURL        string                     `json:"proxy_url"`
		Features        *config.FeatureToggles     `json:"features,omitempty"`
		Profiles        []config.ProfileConfig     `json:"profiles"`
		Capabilities    *protocol.NodeCapabilities `json:"capabilities,omitempty"`
		NodeRole        string                     `json:"node_role,omitempty"` // server | device | auto
		ProtectedLock   bool                       `json:"protected_lock"`
		StrictWhitelist bool                       `json:"strict_whitelist"`
		DriveRootDir    string                     `json:"drive_root_dir"`
		SSHPort         int                        `json:"ssh_port"`
		SSHUser         string                     `json:"ssh_user"`
		TrafficQuota    *struct {
			Enabled        bool    `json:"enabled"`
			LimitGB        float64 `json:"limit_gb"`
			LimitBytes     uint64  `json:"limit_bytes"`
			Direction      string  `json:"direction"`
			ResetDay       int     `json:"reset_day"`
			WarnPct        float64 `json:"warn_pct"`
			CritPct        float64 `json:"crit_pct"`
			AutoPauseProxy bool    `json:"auto_pause_proxy"`
			AutoPausePct   float64 `json:"auto_pause_pct"`
		} `json:"traffic_quota,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	reg := strings.TrimSpace(req.RegionID)
	if reg == "" {
		reg = strings.TrimSpace(req.DefaultRegion)
	}
	nodeTypeNorm := strings.ToLower(strings.TrimSpace(req.NodeType))
	reqRole := ""
	if strings.TrimSpace(req.NodeRole) != "" {
		reqRole = protocol.NormalizeRequestedNodeRole(req.NodeRole)
	}
	var caps protocol.NodeCapabilities
	if nodeTypeNorm != "proxy" {
		caps = protocol.NodeCapabilities{IPCare: true, SSH: true, Sites: true, Docker: true}
		if req.Capabilities != nil {
			caps = *req.Capabilities
		} else if reqRole == protocol.NodeRoleDevice {
			caps.Firewall = false
			caps.ProxyDeploy = false
			caps.Sites = false
			caps.Docker = false
		}
		if req.ProtectedLock {
			caps.Firewall = false
			caps.ProxyDeploy = false
			caps.Mesh = false
		}
	}
	provReg := reg
	provMode := req.MaintenanceMode
	provFeatures := req.Features
	provProfiles := req.Profiles
	if nodeTypeNorm != "proxy" && !caps.IPCare {
		// User explicitly disabled IP Care during deployment: do not create any default IP Care profile.
		provReg = ""
		provMode = ""
		provFeatures = nil
		provProfiles = nil
	}
	res, err := s.ProvisionNode(req.NodeID, req.NodeType, req.Alias, req.Tags, provReg, provMode, req.ProxyURL, provFeatures, provProfiles, s.resolvePublicBaseURL(r))
	if err != nil {
		http.Error(w, "provision failed: "+err.Error(), http.StatusBadRequest)
		return
	}
	if res.NodeType == "agent" {
		tier := caps.PrivilegeTier()
		_ = s.store.SetNodeCapabilities(s.cfg.TenantID, res.NodeID, caps, req.ProtectedLock, tier, req.SSHPort, req.SSHUser)
		if reqRole != "" {
			_ = s.store.SetNodeRole(s.cfg.TenantID, res.NodeID, reqRole)
		}
		res.PrivilegeTier = tier

		if caps.Mesh && s.ipam != nil {
			if meshIP, err := s.ipam.Allocate(res.NodeID); err == nil {
				_ = s.store.UpsertMeshNode(storage.MeshNodeRecord{
					NodeID: res.NodeID, Enabled: true, MeshIP: meshIP, Role: "peer", ListenPort: s.cfg.Mesh.DefaultListenPort, Status: "stopped",
				})
				res.MeshIP = meshIP
			}
		}
		if caps.Firewall {
			_ = s.store.SaveFirewallPolicy(storage.FirewallPolicyRecord{
				NodeID:          res.NodeID,
				TakeoverEnabled: true,
				StrictWhitelist: false, // Strict whitelist must only be turned on explicitly after verifying access & exemptions
				PublicPorts:     []protocol.FirewallPortRule{},
				Sensors:         protocol.FirewallSensorsConfig{SSH: true, PortScan: true},
				State:           "inactive",
			})
		}
		if caps.Drive {
			root := strings.TrimSpace(req.DriveRootDir)
			if root == "" {
				root = "/srv/omnipulse-drive"
			}
			_ = s.store.UpsertDriveInstance(storage.DriveInstanceRecord{
				NodeID: res.NodeID, Enabled: true, RootDir: root, WebDAVEnabled: true, Status: "stopped",
			})
		}
		if req.TrafficQuota != nil && req.TrafficQuota.Enabled {
			limitBytes := req.TrafficQuota.LimitBytes
			if limitBytes == 0 && req.TrafficQuota.LimitGB > 0 {
				limitBytes = uint64(req.TrafficQuota.LimitGB * 1024 * 1024 * 1024)
			}
			if limitBytes > 0 {
				resetDay := req.TrafficQuota.ResetDay
				if resetDay < 1 || resetDay > 28 {
					resetDay = 1
				}
				loc := s.reportLocation()
				cycleKey, _ := computeBillingCycle(time.Now().UTC(), loc, resetDay)
				pausePct := req.TrafficQuota.AutoPausePct
				if pausePct <= 0 || pausePct > 200 {
					pausePct = 100
				}
				_ = s.store.UpsertNodeTrafficQuota(storage.NodeTrafficQuotaRecord{
					NodeID:          res.NodeID,
					Enabled:         true,
					ResetDay:        resetDay,
					Direction:       req.TrafficQuota.Direction,
					LimitBytes:      limitBytes,
					WarnPct:         req.TrafficQuota.WarnPct,
					CritPct:         req.TrafficQuota.CritPct,
					AutoPauseProxy:  req.TrafficQuota.AutoPauseProxy,
					AutoPausePct:    pausePct,
					CycleKey:        cycleKey,
					PausedProtocols: []string{},
				})
			}
		}
	}
	writeJSON(w, http.StatusCreated, res)
}

func (s *Server) handleRegions(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(config.RawRegionCatalogJSON())
}

// handleProxyTest tests live proxy connectivity, latency, and exit IP/Geo right from the Add/Edit Node modal.
func (s *Server) handleProxyTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		ProxyURL string `json:"proxy_url"`
		TestURL  string `json:"test_url,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	proxyURL := strings.TrimSpace(req.ProxyURL)
	if proxyURL == "" || !strings.Contains(proxyURL, "://") {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": "请填写完整的代理地址（如 socks5h://user:pass@ip:port 或 http://...）"})
		return
	}
	if _, err := security.ValidateProxyURL(proxyURL, false); err != nil {
		if s.guard != nil {
			c := s.guard.ExtractClient(r)
			s.guard.RecordEvent(security.GuardEvent{IP: c.IP, DeviceID: c.DeviceID, DeviceLabel: c.DeviceLabel, Method: r.Method, Path: r.URL.Path, Category: "ssrf", Severity: "high", Action: "blocked", Detail: "拦截内网/保留代理地址测试: " + err.Error()})
		}
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "禁止探测回环/内网/云元数据代理地址: " + err.Error()})
		return
	}

	dialer := egress.NewDialer(config.EgressConfig{
		Mode:     "proxy",
		ProxyURL: proxyURL,
	}, 9*time.Second)
	client := dialer.HTTPClient(9 * time.Second)
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()

	endpoints := []string{
		"https://ipinfo.io/json",
		"https://api.ip.sb/geoip",
		"http://ip-api.com/json/?fields=status,countryCode,city,isp,query",
	}
	if tu := strings.TrimSpace(req.TestURL); tu != "" {
		if _, err := security.ValidateExternalURL(tu, false); err != nil {
			if s.guard != nil {
				c := s.guard.ExtractClient(r)
				s.guard.RecordEvent(security.GuardEvent{IP: c.IP, DeviceID: c.DeviceID, DeviceLabel: c.DeviceLabel, Method: r.Method, Path: r.URL.Path, Category: "ssrf", Severity: "high", Action: "blocked", Detail: "拦截内网测试目标 URL: " + err.Error()})
			}
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "禁止探测内网/保留目标 URL: " + err.Error()})
			return
		}
		endpoints = []string{tu}
	}

	var lastErr string
	for _, ep := range endpoints {
		t0 := time.Now()
		httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, ep, nil)
		if err != nil {
			lastErr = err.Error()
			continue
		}
		httpReq.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/135.0.0.0 Safari/537.36")
		resp, err := client.Do(httpReq)
		if err != nil {
			lastErr = err.Error()
			continue
		}
		var parsed map[string]any
		decErr := json.NewDecoder(io.LimitReader(resp.Body, 256<<10)).Decode(&parsed)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || decErr != nil {
			lastErr = fmt.Sprintf("HTTP %d", resp.StatusCode)
			continue
		}
		rtt := time.Since(t0).Milliseconds()
		str := func(keys ...string) string {
			for _, k := range keys {
				if v, ok := parsed[k].(string); ok && strings.TrimSpace(v) != "" {
					return strings.TrimSpace(v)
				}
			}
			return ""
		}
		ip := str("ip", "query")
		country := str("country", "country_code", "countryCode")
		city := str("city")
		org := str("org", "organization", "isp")
		if ip == "" {
			lastErr = "empty ip response"
			continue
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":         true,
			"latency_ms": rtt,
			"ip":         ip,
			"country":    country,
			"city":       city,
			"org":        org,
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":    false,
		"error": lastErr,
	})
}

// handleToggleFeature flips a single independent capability chip live from the outer Fleet table or Bot.
func (s *Server) handleToggleFeature(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		NodeID    string `json:"node_id"`
		ProfileID string `json:"profile_id"`
		Feature   string `json:"feature"`
		Enabled   bool   `json:"enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.NodeID) == "" {
		http.Error(w, "node_id and feature required", http.StatusBadRequest)
		return
	}
	alias, tags, _, profs, err := s.store.GetNodeConfig(s.cfg.TenantID, req.NodeID)
	if err != nil {
		http.Error(w, "node not found", http.StatusNotFound)
		return
	}
	if len(profs) == 0 {
		nt, _ := s.store.GetNodeType(s.cfg.TenantID, req.NodeID)
		np := config.DefaultInitialProfile("US-CA-Los_Angeles", "adaptive")
		if nt == "proxy" {
			np.ID = "proxy-1"
			np.Name = alias
			np.Egress.Mode = "proxy"
		}
		profs = []config.ProfileConfig{np}
	}
	applyFeat := func(p *config.ProfileConfig) bool {
		switch req.Feature {
		case "google_remediation":
			p.Maintenance.GoogleRemediation = config.BoolPtr(req.Enabled)
			if p.Maintenance.AnyActive() {
				p.Maintenance.Enabled = true
				p.Maintenance.Mode = "adaptive"
			} else {
				p.Maintenance.Enabled = false
				p.Maintenance.Mode = "monitor_only"
			}
		case "ip_maintenance":
			p.Maintenance.IPMaintenance = config.BoolPtr(req.Enabled)
			if p.Maintenance.AnyActive() {
				p.Maintenance.Enabled = true
				p.Maintenance.Mode = "adaptive"
			} else {
				p.Maintenance.Enabled = false
				p.Maintenance.Mode = "monitor_only"
			}
		case "scheduled_probe":
			p.Probe.Enabled = req.Enabled
		case "dns_check":
			p.Probe.EnableDNSCheck = req.Enabled
		case "watch_ip_change":
			p.Probe.WatchIPChange = req.Enabled
		default:
			return false
		}
		return true
	}

	if req.ProfileID == "" {
		for i := range profs {
			if !applyFeat(&profs[i]) {
				http.Error(w, "unknown feature: "+req.Feature, http.StatusBadRequest)
				return
			}
		}
	} else {
		targetIdx := 0
		for i := range profs {
			if profs[i].ID == req.ProfileID {
				targetIdx = i
				break
			}
		}
		if !applyFeat(&profs[targetIdx]) {
			http.Error(w, "unknown feature: "+req.Feature, http.StatusBadRequest)
			return
		}
	}
	rev, err := s.store.UpdateNodeConfig(s.cfg.TenantID, req.NodeID, alias, tags, profs)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	_ = s.hub.PushConfigSync(req.NodeID)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"revision": rev,
		"feature":  req.Feature,
		"enabled":  req.Enabled,
	})
}

func (s *Server) handleReissueInstall(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		NodeID string `json:"node_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.NodeID) == "" {
		http.Error(w, "node_id required", http.StatusBadRequest)
		return
	}
	res, err := s.ReissueInstall(req.NodeID, s.resolvePublicBaseURL(r))
	if err != nil {
		if strings.Contains(err.Error(), "无需安装命令") {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		http.Error(w, "node not found", http.StatusNotFound)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleNodeConfig(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		nodeID := strings.TrimSpace(r.URL.Query().Get("node_id"))
		if nodeID == "" {
			http.Error(w, "node_id required", http.StatusBadRequest)
			return
		}
		nodeType, err := s.store.GetNodeType(s.cfg.TenantID, nodeID)
		if err != nil {
			http.Error(w, "node not found", http.StatusNotFound)
			return
		}
		alias, tags, rev, profs, err := s.store.GetNodeConfig(s.cfg.TenantID, nodeID)
		if err != nil {
			http.Error(w, "node not found", http.StatusNotFound)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"node_id":   nodeID,
			"node_type": nodeType,
			"alias":     alias,
			"tags":      tags,
			"revision":  rev,
			"profiles":  profs,
		})

	case http.MethodPut, http.MethodPost:
		var req struct {
			NodeID   string                 `json:"node_id"`
			Alias    string                 `json:"alias"`
			Tags     []string               `json:"tags"`
			Profiles []config.ProfileConfig `json:"profiles"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		if strings.TrimSpace(req.NodeID) == "" {
			http.Error(w, "node_id required", http.StatusBadRequest)
			return
		}
		if len(req.Profiles) > 0 {
			if err := config.ValidateProfiles(req.Profiles); err != nil {
				http.Error(w, "invalid profiles: "+err.Error(), http.StatusBadRequest)
				return
			}
		}
		nodeType, _ := s.store.GetNodeType(s.cfg.TenantID, req.NodeID)
		newRev, err := s.store.UpdateNodeConfig(s.cfg.TenantID, req.NodeID, req.Alias, req.Tags, req.Profiles)
		if err != nil {
			http.Error(w, "update failed: "+err.Error(), http.StatusNotFound)
			return
		}
		pushed := true
		syncMsg := "pushed live via WSS"
		if nodeType == "proxy" {
			syncMsg = "proxy node synced locally"
		}
		if err := s.hub.PushConfigSync(req.NodeID); err != nil {
			pushed = false
			syncMsg = err.Error()
		}
		if nodeType != "proxy" {
			go s.hub.NotifySSHNodesChanged(req.NodeID)
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":           true,
			"revision":     newRev,
			"pushed_live":  pushed,
			"sync_message": syncMsg,
		})

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func filterIPCareNodes(nodes []storage.NodeRecord) []storage.NodeRecord {
	out := make([]storage.NodeRecord, 0, len(nodes))
	for _, n := range nodes {
		if n.IsIPCareEnabled() {
			out = append(out, n)
		}
	}
	return out
}

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	allNodes, err := s.store.ListNodes(s.cfg.TenantID, "")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	ipCareScope := strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("scope")), "ipcare")
	nodes := allNodes
	var excludedIDs []string
	if ipCareScope {
		nodes = make([]storage.NodeRecord, 0, len(allNodes))
		for _, n := range allNodes {
			if n.IsIPCareEnabled() {
				nodes = append(nodes, n)
			} else {
				excludedIDs = append(excludedIDs, n.ID)
			}
		}
	}
	online, profiles, cnLocked, highRisk := 0, 0, 0, 0
	for _, n := range nodes {
		if n.Status == "online" {
			online++
		}
		for _, p := range n.Profiles {
			profiles++
			if strings.EqualFold(p.LatestGoogleRegion, "CN") {
				cnLocked++
			}
			if p.LatestRiskScore >= s.cfg.AlertRules.RiskScoreHigh {
				highRisk++
			}
		}
	}
	alertsTotal, maintOK, maintBlocked := s.store.CountStats(s.cfg.TenantID)
	if ipCareScope && len(excludedIDs) > 0 {
		alertsTotal = s.store.CountAlertsExcludingNodes(s.cfg.TenantID, excludedIDs)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"master_version":      s.BuildVersion(),
		"nodes_total":         len(nodes),
		"nodes_online":        online,
		"profiles_total":      profiles,
		"cn_locked_profiles":  cnLocked,
		"high_risk_profiles":  highRisk,
		"alerts_total":        alertsTotal,
		"maintenance_ok":      maintOK,
		"maintenance_blocked": maintBlocked,
	})
}

// DeleteNodeWithUninstall removes a node from Master (preserving permanent daily_reports)
// and, for online agent nodes when uninstall=true, dispatches CmdSelfUninstall first.
func (s *Server) DeleteNodeWithUninstall(nodeID string, uninstall bool) (uninstallSent bool, err error) {
	if uninstall {
		if nt, gErr := s.store.GetNodeType(s.cfg.TenantID, nodeID); gErr == nil && nt != "proxy" {
			if sErr := s.hub.SendCommand(nodeID, protocol.CommandPayload{Action: protocol.CmdSelfUninstall}); sErr == nil {
				uninstallSent = true
				time.Sleep(400 * time.Millisecond)
			}
		}
	}
	s.localRunner.RemoveNode(nodeID)
	s.hub.CloseSSHTunnelBridge(nodeID)
	_ = s.store.DeleteDriveMountByNodeID(nodeID)
	if err := s.store.DeleteNode(s.cfg.TenantID, nodeID); err != nil {
		return uninstallSent, err
	}
	go s.hub.NotifySSHNodesChanged("")
	return uninstallSent, nil
}

func (s *Server) handleNodes(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodDelete {
		nodeID := strings.TrimSpace(r.URL.Query().Get("node_id"))
		if nodeID == "" {
			http.Error(w, "node_id required", http.StatusBadRequest)
			return
		}
		uninstall := r.URL.Query().Get("uninstall") != "0"
		sent, err := s.DeleteNodeWithUninstall(nodeID, uninstall)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"deleted": nodeID, "uninstall_sent": sent})
		return
	}
	tag := r.URL.Query().Get("tag")
	nodes, err := s.store.ListNodes(s.cfg.TenantID, tag)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("scope")), "ipcare") {
		nodes = filterIPCareNodes(nodes)
	}
	s.hub.EnrichNodesWithLiveTasks(nodes)
	writeJSON(w, http.StatusOK, nodes)
}

func (s *Server) handleTimeline(w http.ResponseWriter, r *http.Request) {
	nodeID := r.URL.Query().Get("node_id")
	profileID := r.URL.Query().Get("profile_id")
	if nodeID == "" || profileID == "" {
		http.Error(w, "node_id and profile_id required", http.StatusBadRequest)
		return
	}
	pts, err := s.store.GetAttributionTimeline(s.cfg.TenantID, nodeID, profileID, 50)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, pts)
}

func (s *Server) handleSnapshots(w http.ResponseWriter, r *http.Request) {
	nodeID := r.URL.Query().Get("node_id")
	profileID := r.URL.Query().Get("profile_id")
	if nodeID == "" || profileID == "" {
		http.Error(w, "node_id and profile_id required", http.StatusBadRequest)
		return
	}
	snaps, err := s.store.ListSnapshots(s.cfg.TenantID, nodeID, profileID, 30)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, snaps)
}

func (s *Server) handleAlerts(w http.ResponseWriter, r *http.Request) {
	alerts, err := s.store.ListAlerts(s.cfg.TenantID, 50)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("scope")), "ipcare") {
		if allNodes, nErr := s.store.ListNodes(s.cfg.TenantID, ""); nErr == nil {
			excluded := make(map[string]bool)
			for _, n := range allNodes {
				if !n.IsIPCareEnabled() {
					excluded[n.ID] = true
				}
			}
			if len(excluded) > 0 {
				filtered := alerts[:0]
				for _, a := range alerts {
					if !excluded[a.NodeID] {
						filtered = append(filtered, a)
					}
				}
				alerts = filtered
			}
		}
	}
	writeJSON(w, http.StatusOK, alerts)
}

func (s *Server) handleCommand(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		NodeID    string            `json:"node_id"`
		Tag       string            `json:"tag"`
		ProfileID string            `json:"profile_id"`
		Action    string            `json:"action"`
		Params    map[string]string `json:"params"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	if protocol.CommandAction(req.Action) == protocol.CmdSelfUpdate {
		sent, failed, uErr := s.TriggerAgentsSelfUpdate(req.NodeID)
		if uErr != nil {
			writeJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": uErr.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "sent": sent, "failed": failed, "target_version": s.BuildVersion()})
		return
	}
	cmd := protocol.CommandPayload{
		Action:    protocol.CommandAction(req.Action),
		ProfileID: req.ProfileID,
		Params:    req.Params,
	}
	if req.NodeID != "" {
		if err := s.hub.SendCommand(req.NodeID, cmd); err != nil {
			// Return 409 Conflict instead of 502 Bad Gateway so Cloudflare Tunnel does NOT hijack JSON into an HTML 502 error page!
			writeJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "sent": 1})
		return
	}
	sent, failed, err := s.hub.BatchCommand(req.Tag, cmd)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "sent": sent, "failed": failed})
}

func (s *Server) handleExport(w http.ResponseWriter, r *http.Request) {
	format := strings.ToLower(r.URL.Query().Get("format"))
	nodes, err := s.store.ListNodes(s.cfg.TenantID, r.URL.Query().Get("tag"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("scope")), "ipcare") {
		nodes = filterIPCareNodes(nodes)
	}
	if format == "csv" {
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="omnipulse-fleet.csv"`)
		cw := csv.NewWriter(w)
		_ = cw.Write([]string{"node_id", "node_type", "alias", "status", "profile_id", "egress_mode", "current_ip", "region", "state", "risk_score", "google_region", "captcha", "dns_aligned"})
		for _, n := range nodes {
			for _, p := range n.Profiles {
				_ = cw.Write([]string{
					n.ID, n.NodeType, n.Alias, n.Status, p.ID, p.EgressMode, p.CurrentIP, p.RegionCode,
					p.State, fmt.Sprintf("%d", p.LatestRiskScore), p.LatestGoogleRegion,
					fmt.Sprintf("%v", p.LatestCaptcha), fmt.Sprintf("%v", p.LatestDNSAligned),
				})
			}
		}
		cw.Flush()
		return
	}
	w.Header().Set("Content-Disposition", `attachment; filename="omnipulse-fleet.json"`)
	writeJSON(w, http.StatusOK, nodes)
}
