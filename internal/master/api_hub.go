package master

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/security"
	"github.com/HANLINGVABCN/omnipulse/internal/storage"
)

func (s *Server) registerHubRoutes() {
	// Node Lock & Capabilities & Delete
	s.mux.HandleFunc("/api/nodes/", s.requireWebEnabled(s.requireAPIAuth(s.handleNodeSubRoutes)))

	// Mesh
	s.mux.HandleFunc("/api/mesh/overview", s.requireWebEnabled(s.requireAPIAuth(s.handleMeshOverview)))
	s.mux.HandleFunc("/api/mesh/config", s.requireWebEnabled(s.requireAPIAuth(s.handleMeshConfig)))
	s.mux.HandleFunc("/api/mesh/config/preview", s.requireWebEnabled(s.requireAPIAuth(s.handleMeshConfigPreview)))
	s.mux.HandleFunc("/api/mesh/easytier/version", s.requireWebEnabled(s.requireAPIAuth(s.handleEasyTierVersion)))
	s.mux.HandleFunc("/api/mesh/easytier/upgrade", s.requireWebEnabled(s.requireAPIAuth(s.handleEasyTierUpgrade)))
	s.mux.HandleFunc("/api/mesh/nodes/", s.requireWebEnabled(s.requireAPIAuth(s.handleMeshNodeAction)))

	// Firewall & Global Defense
	s.mux.HandleFunc("/api/firewall/overview", s.requireWebEnabled(s.requireAPIAuth(s.handleFirewallOverview)))
	s.mux.HandleFunc("/api/firewall/nodes/", s.requireWebEnabled(s.requireAPIAuth(s.handleFirewallNodeAction)))
	s.mux.HandleFunc("/api/firewall/whitelist", s.requireWebEnabled(s.requireAPIAuth(s.handleFirewallWhitelist)))
	s.mux.HandleFunc("/api/firewall/whitelist/refresh-ddns", s.requireWebEnabled(s.requireAPIAuth(s.handleFirewallWhitelistRefreshDDNS)))
	s.mux.HandleFunc("/api/firewall/knock-config", s.requireWebEnabled(s.requireAPIAuth(s.handleFirewallKnockConfig)))
	s.mux.HandleFunc("/api/firewall/blacklist", s.requireWebEnabled(s.requireAPIAuth(s.handleFirewallBlacklist)))
	s.mux.HandleFunc("/api/firewall/events", s.requireWebEnabled(s.requireAPIAuth(s.handleFirewallEvents)))
	s.mux.HandleFunc("/api/firewall/events/batch", s.requireWebEnabled(s.requireAPIAuth(s.handleFirewallEventsBatch)))
	s.mux.HandleFunc("/api/firewall/ban-policy", s.requireWebEnabled(s.requireAPIAuth(s.handleFirewallBanPolicy)))
	s.mux.HandleFunc("/api/firewall/ban-policy/config", s.requireWebEnabled(s.requireAPIAuth(s.handleFirewallBanPolicyConfig)))
	s.mux.HandleFunc("/api/firewall/ban-policy/test-jail", s.requireWebEnabled(s.requireAPIAuth(s.handleFirewallBanPolicyTestJail)))
	s.mux.HandleFunc("/api/firewall/ip-check", s.requireWebEnabled(s.requireAPIAuth(s.handleFirewallIPCheck)))
	s.mux.HandleFunc("/api/firewall/blacklist/batch", s.requireWebEnabled(s.requireAPIAuth(s.handleFirewallBlacklistBatch)))
	s.mux.HandleFunc("/api/firewall/blacklist/export", s.requireWebEnabled(s.requireAPIAuth(s.handleFirewallBlacklistExport)))
	s.mux.HandleFunc("/api/firewall/blacklist/archive", s.requireWebEnabled(s.requireAPIAuth(s.handleFirewallBlacklistArchive)))
	s.mux.HandleFunc("/api/firewall/blacklist/archive/batch", s.requireWebEnabled(s.requireAPIAuth(s.handleFirewallBlacklistArchiveBatch)))
	s.mux.HandleFunc("/api/firewall/blacklist/archive/export", s.requireWebEnabled(s.requireAPIAuth(s.handleFirewallBlacklistArchiveExport)))
	s.mux.HandleFunc("/api/firewall/feeds", s.requireWebEnabled(s.requireAPIAuth(s.handleFirewallFeeds)))
	s.mux.HandleFunc("/api/firewall/feeds/sync", s.requireWebEnabled(s.requireAPIAuth(s.handleFirewallFeedsSync)))

	// One-Click Proxy Protocols & Subscription
	s.mux.HandleFunc("/api/proxy/overview", s.requireWebEnabled(s.requireAPIAuth(s.handleProxyOverview)))
	s.mux.HandleFunc("/api/proxy/catalog", s.requireWebEnabled(s.requireAPIAuth(s.handleProxyCatalog)))
	s.mux.HandleFunc("/api/proxy/singbox/version", s.requireWebEnabled(s.requireAPIAuth(s.handleSingBoxVersion)))
	s.mux.HandleFunc("/api/proxy/singbox/upgrade", s.requireWebEnabled(s.requireAPIAuth(s.handleSingBoxUpgrade)))
	s.mux.HandleFunc("/api/proxy/tsubasa/version", s.requireWebEnabled(s.requireAPIAuth(s.handleTsubasaVersion)))
	s.mux.HandleFunc("/api/proxy/tsubasa/upgrade", s.requireWebEnabled(s.requireAPIAuth(s.handleTsubasaUpgrade)))
	s.mux.HandleFunc("/api/proxy/nodes/", s.requireWebEnabled(s.requireAPIAuth(s.handleProxyNodeRoutes)))
	s.mux.HandleFunc("/api/proxy/subscription/", s.handleProxySubscription)
	s.registerCustomProxyRoutes()

	// Multi-Node Docker & Compose
	s.mux.HandleFunc("/api/docker/overview", s.requireWebEnabled(s.requireAPIAuth(s.handleDockerOverview)))
	s.mux.HandleFunc("/api/docker/nodes/", s.requireWebEnabled(s.requireAPIAuth(s.handleDockerNodeAction)))

	// Process Management & Systemd Services
	s.mux.HandleFunc("/api/processes/overview", s.requireWebEnabled(s.requireAPIAuth(s.handleProcessesOverview)))
	s.mux.HandleFunc("/api/processes/nodes/", s.requireWebEnabled(s.requireAPIAuth(s.handleProcessesNodeAction)))
	s.mux.HandleFunc("/api/systemd/nodes/", s.requireWebEnabled(s.requireAPIAuth(s.handleSystemdNodeAction)))

	// Monthly Traffic Quotas & Custom Alert Rules
	s.mux.HandleFunc("/api/quotas", s.requireWebEnabled(s.requireAPIAuth(s.handleQuotasOverview)))
	s.mux.HandleFunc("/api/alerts/overview", s.requireWebEnabled(s.requireAPIAuth(s.handleAlertsOverview)))
	s.mux.HandleFunc("/api/alerts/rules", s.requireWebEnabled(s.requireAPIAuth(s.handleAlertRules)))
	s.mux.HandleFunc("/api/alerts/rules/", s.requireWebEnabled(s.requireAPIAuth(s.handleAlertRuleByID)))

	// Lightweight Automatic Site & Proxy Availability Health Probing
	s.mux.HandleFunc("/api/sites/health", s.requireWebEnabled(s.requireAPIAuth(s.handleSitesHealth)))
	s.mux.HandleFunc("/api/sites/health/check", s.requireWebEnabled(s.requireAPIAuth(s.handleSitesHealthCheck)))
	s.mux.HandleFunc("/api/proxy/health", s.requireWebEnabled(s.requireAPIAuth(s.handleProxyHealth)))
	s.mux.HandleFunc("/api/proxy/health/check", s.requireWebEnabled(s.requireAPIAuth(s.handleProxyHealthCheck)))

	// Scheduled Backup Center (reusing Drive/Cloud mounts)
	s.mux.HandleFunc("/api/backups/overview", s.requireWebEnabled(s.requireAPIAuth(s.handleBackupsOverview)))
	s.mux.HandleFunc("/api/backups/jobs", s.requireWebEnabled(s.requireAPIAuth(s.handleBackupJobs)))
	s.mux.HandleFunc("/api/backups/jobs/", s.requireWebEnabled(s.requireAPIAuth(s.handleBackupJobByID)))
	s.mux.HandleFunc("/api/backups/runs", s.requireWebEnabled(s.requireAPIAuth(s.handleBackupRuns)))
	s.mux.HandleFunc("/api/backups/runs/", s.requireWebEnabled(s.requireAPIAuth(s.handleBackupRunByID)))

	// Lightweight Website Hosting (Caddy + Auto-HTTPS + Firewall/Fail2ban Integration)
	s.mux.HandleFunc("/api/sites/overview", s.requireWebEnabled(s.requireAPIAuth(s.handleSitesOverview)))
	s.mux.HandleFunc("/api/sites/caddy/version", s.requireWebEnabled(s.requireAPIAuth(s.handleCaddyVersion)))
	s.mux.HandleFunc("/api/sites/caddy/upgrade", s.requireWebEnabled(s.requireAPIAuth(s.handleCaddyUpgrade)))
	s.mux.HandleFunc("/api/sites/cf-token", s.requireWebEnabled(s.requireAPIAuth(s.handleSitesCFToken)))
	s.mux.HandleFunc("/api/sites/cf-token/test", s.requireWebEnabled(s.requireAPIAuth(s.handleSitesCFTokenTest)))
	s.mux.HandleFunc("/api/sites/cf-token/reveal", s.requireWebEnabled(s.requireAPIAuth(s.handleSitesCFTokenReveal)))
	s.mux.HandleFunc("/api/sites/certs", s.requireWebEnabled(s.requireAPIAuth(s.handleSitesCerts)))
	s.mux.HandleFunc("/api/sites/certs/renew", s.requireWebEnabled(s.requireAPIAuth(s.handleSitesCertRenew)))
	s.mux.HandleFunc("/api/sites/render-block", s.requireWebEnabled(s.requireAPIAuth(s.handleSitesRenderBlock)))
	s.mux.HandleFunc("/api/sites/parse-block", s.requireWebEnabled(s.requireAPIAuth(s.handleSitesParseBlock)))
	s.mux.HandleFunc("/api/sites/inspect-block", s.requireWebEnabled(s.requireAPIAuth(s.handleSitesInspectBlock)))
	s.mux.HandleFunc("/api/sites/patch-block", s.requireWebEnabled(s.requireAPIAuth(s.handleSitesPatchBlock)))
	s.mux.HandleFunc("/api/sites/nodes/", s.requireWebEnabled(s.requireAPIAuth(s.handleSitesNodeAction)))

	// Multi-Machine Drive & Public Share Download
	s.mux.HandleFunc("/api/drive/nodes", s.requireWebEnabled(s.requireAPIAuth(s.handleDriveNodes)))
	s.registerDriveMountRoutes()
	s.mux.HandleFunc("/api/drive/nodes/", s.requireWebEnabled(s.requireAPIAuth(s.handleDriveNodeToggle)))
	s.mux.HandleFunc("/api/drive/shares", s.requireWebEnabled(s.requireAPIAuth(s.handleDriveShares)))
	s.mux.HandleFunc("/api/drive/", s.requireWebEnabled(s.requireAPIAuth(s.handleDriveOps)))
	s.mux.HandleFunc("/s/", s.handlePublicDriveShare)

	// Native Pure-Go SSH Workbench, AI Assistant & MCP/OAuth/CLI
	s.mux.HandleFunc("/ws/ssh/", s.requireWebEnabled(s.requireAPIAuth(s.handleWebSSHTerminal)))
	s.mux.HandleFunc("/api/ssh/pubkey", s.requireWebEnabled(s.requireAPIAuth(s.handleSSHPubKey)))
	s.mux.HandleFunc("/api/ssh/summary", s.requireWebEnabled(s.requireAPIAuth(s.handleSSHSummary)))
	if s.sshEngine != nil {
		s.sshEngine.RegisterAdminRoutes(s.mux, func(h http.HandlerFunc) http.HandlerFunc {
			return s.requireWebEnabled(s.requireAPIAuth(h))
		})
	}

	// Embedded Drive proxy
	s.mux.HandleFunc("/embed/drive/", s.requireWebEnabled(s.requireAPIAuth(s.handleEmbedDriveProxy)))

	// UI Preferences & OTA
	s.mux.HandleFunc("/api/ui/prefs", s.requireWebEnabled(s.requireAPIAuth(s.handleUIPrefs)))
	s.mux.HandleFunc("/api/ota/update", s.requireWebEnabled(s.requireAPIAuth(s.handleOTAUpdate)))
	s.mux.HandleFunc("/api/ota/status", s.requireWebEnabled(s.requireAPIAuth(s.handleOTAStatus)))
	s.mux.HandleFunc("/api/ota/master-upgrade", s.requireWebEnabled(s.requireAPIAuth(s.handleOTAMasterUpgrade)))
}

// --- 2FA Handlers ---

func (s *Server) handle2FASetup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	sec, err := security.GenerateTOTPSecret()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.rtMu.Lock()
	s.pendingTOTP = sec
	user := s.cfg.Web.Username
	s.rtMu.Unlock()
	uri := security.BuildOTPAuthURI("OmniPulse", user, sec)
	writeJSON(w, http.StatusOK, map[string]any{"secret": sec, "otpauth_uri": uri})
}

func (s *Server) handle2FAConfirm(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	s.rtMu.Lock()
	sec := s.pendingTOTP
	if sec == "" {
		s.rtMu.Unlock()
		http.Error(w, "no pending 2FA setup", http.StatusBadRequest)
		return
	}
	if !security.VerifyTOTP(sec, req.Code, time.Now().UTC()) {
		s.rtMu.Unlock()
		http.Error(w, "验证码错误，请核对手机时间与密钥", http.StatusBadRequest)
		return
	}
	plain, hashes, err := security.GenerateRecoveryCodes(8)
	if err != nil {
		s.rtMu.Unlock()
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.cfg.Web.TOTPEnabled = true
	s.cfg.Web.TOTPSecret = sec
	s.cfg.Web.RecoveryHashes = hashes
	s.pendingTOTP = ""
	s.persistConfigLocked()
	s.rtMu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "recovery_codes": plain})
}

func (s *Server) handle2FADisable(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	var req struct {
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)

	s.rtMu.RLock()
	passHash := s.cfg.Web.PasswordHash
	totpOn := s.cfg.Web.TOTPEnabled
	totpSec := s.cfg.Web.TOTPSecret
	recHashes := append([]string(nil), s.cfg.Web.RecoveryHashes...)
	s.rtMu.RUnlock()

	if passHash != "" {
		if !security.VerifyPassword(passHash, req.Password) {
			if s.guard != nil {
				c := s.guard.ExtractClient(r)
				s.guard.RecordFailure(c, "2fa", r.Method, r.URL.Path, "尝试关闭 2FA 但管理员密码校验失败")
			}
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "关闭 2FA 需要验证当前管理员密码"})
			return
		}
	}
	if totpOn && totpSec != "" {
		code := strings.TrimSpace(req.Code)
		ok2fa := code != "" && security.VerifyTOTP(totpSec, code, time.Now().UTC()) && s.consumeTOTPCode(code)
		if !ok2fa && code != "" {
			for _, rh := range recHashes {
				if security.VerifyPassword(rh, code) {
					ok2fa = true
					break
				}
			}
		}
		if !ok2fa {
			if s.guard != nil {
				c := s.guard.ExtractClient(r)
				s.guard.RecordFailure(c, "2fa", r.Method, r.URL.Path, "尝试关闭 2FA 但验证码校验失败")
			}
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "请输入当前有效的 6 位 2FA 验证码或恢复码"})
			return
		}
	}

	s.rtMu.Lock()
	s.cfg.Web.TOTPEnabled = false
	s.cfg.Web.TOTPSecret = ""
	s.cfg.Web.RecoveryHashes = nil
	s.cfg.Web.SessionEpoch++
	newEpoch := s.cfg.Web.SessionEpoch
	user := s.cfg.Web.Username
	s.pendingTOTP = ""
	s.persistConfigLocked()
	s.rtMu.Unlock()

	tok := security.IssueSessionTokenEpoch(s.sessionSecret, user, sessionTTL, newEpoch)
	s.setSessionCookie(w, r, tok)
	if s.guard != nil {
		c := s.guard.ExtractClient(r)
		s.guard.RecordEvent(security.GuardEvent{
			IP: c.IP, DeviceID: c.DeviceID, DeviceLabel: c.DeviceLabel, UserAgent: c.UserAgent,
			Method: r.Method, Path: r.URL.Path, Category: "admin", Severity: "high", Action: "allowed",
			Detail: "管理员已通过二次验证关闭 2FA 并轮换会话纪元",
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "token": tok})
}

func (s *Server) checkProtectedLock(w http.ResponseWriter, nodeID string) (*storage.NodeRecord, bool) {
	node, err := s.store.GetNodeByID(s.cfg.TenantID, nodeID)
	if err != nil {
		http.Error(w, "node not found", http.StatusNotFound)
		return nil, false
	}
	if node.ProtectedLock {
		writeJSON(w, http.StatusForbidden, map[string]any{
			"ok":    false,
			"error": "该节点已开启高敏保护锁 (protected_lock)，禁止修改组网、防火墙或代理配置",
		})
		return node, false
	}
	return node, true
}

// --- UI Prefs & OTA ---

func (s *Server) handleUIPrefs(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		theme, _, _ := s.store.GetKV("ui_theme")
		mode, _, _ := s.store.GetKV("ui_mode")
		workMode, _, _ := s.store.GetKV("ui_work_mode")
		focusNode, _, _ := s.store.GetKV("ui_focus_node")
		if theme == "" {
			theme = s.cfg.Web.DefaultTheme
		}
		if mode == "" {
			mode = s.cfg.Web.DefaultMode
		}
		if workMode != "single" {
			workMode = "multi"
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"theme":      theme,
			"mode":       mode,
			"work_mode":  workMode,
			"focus_node": focusNode,
		})
	case http.MethodPut, http.MethodPost:
		var req struct {
			Theme     string  `json:"theme"`
			Mode      string  `json:"mode"`
			WorkMode  *string `json:"work_mode,omitempty"`
			FocusNode *string `json:"focus_node,omitempty"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.Theme != "" {
			_ = s.store.SetKV("ui_theme", req.Theme)
		}
		if req.Mode != "" {
			_ = s.store.SetKV("ui_mode", req.Mode)
		}
		if req.WorkMode != nil {
			wm := strings.TrimSpace(*req.WorkMode)
			if wm != "single" {
				wm = "multi"
			}
			_ = s.store.SetKV("ui_work_mode", wm)
		}
		if req.FocusNode != nil {
			_ = s.store.SetKV("ui_focus_node", strings.TrimSpace(*req.FocusNode))
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleOTAUpdate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		NodeID string `json:"node_id"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	sent, failed, err := s.TriggerAgentsSelfUpdate(req.NodeID)
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "sent": sent, "failed": failed, "target_version": s.BuildVersion()})
}

func fileSHA256Meta(path string) (sha string, size int64, modTime time.Time, ok bool) {
	st, err := os.Stat(path)
	if err != nil || st.IsDir() {
		return "", 0, time.Time{}, false
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", 0, time.Time{}, false
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), st.Size(), st.ModTime().UTC(), true
}

func (s *Server) handleOTAStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	masterVer := s.BuildVersion()
	releases := make(map[string]map[string]any, 5)
	relSHA := make(map[string]string, 5)
	for _, pair := range [][2]string{
		{"linux", "amd64"},
		{"linux", "arm64"},
		{"darwin", "amd64"},
		{"darwin", "arm64"},
		{"android", "arm64"},
	} {
		goos, arch := pair[0], pair[1]
		key := goos + "_" + arch
		fp := filepath.Join(s.cfg.ReleasesDir, fmt.Sprintf("omnipulse-%s-%s", goos, arch))
		if sha, sz, mt, ok := fileSHA256Meta(fp); ok {
			relSHA[key] = sha
			if goos == "linux" {
				relSHA[arch] = sha
			}
			entry := map[string]any{
				"available":  true,
				"sha256":     sha,
				"short_sha":  sha[:12],
				"size":       sz,
				"updated_at": mt,
			}
			releases[key] = entry
			if goos == "linux" {
				releases[arch] = entry
			}
		} else if goos == "linux" {
			releases[arch] = map[string]any{"available": false}
		}
	}

	masterSHA := ""
	if exe, err := os.Executable(); err == nil {
		if resolved, err := filepath.EvalSymlinks(exe); err == nil {
			exe = resolved
		}
		if sha, _, _, ok := fileSHA256Meta(exe); ok {
			masterSHA = sha
		}
	}

	nodes, _ := s.store.ListNodes(s.cfg.TenantID, "")
	s.hub.EnrichNodesWithLiveTasks(nodes)
	nodeMap := make(map[string]map[string]any, len(nodes))
	outdatedCount := 0
	onlineAgents := 0
	for _, n := range nodes {
		if n.NodeType == "proxy" {
			continue
		}
		liveVer, liveSHA, liveArch, updating := s.hub.AgentBuildInfo(n.ID)
		ver := liveVer
		if ver == "" {
			ver = n.AgentVersion
		}
		arch := liveArch
		if arch == "" && n.SysMetrics != nil && n.SysMetrics.Arch != "" {
			arch = n.SysMetrics.Arch
		}
		if arch == "" {
			arch = "amd64"
		}
		targetOS := "linux"
		if n.SysMetrics != nil {
			switch strings.ToLower(strings.TrimSpace(n.SysMetrics.PlatformEnv)) {
			case "darwin":
				targetOS = "darwin"
			case "termux":
				targetOS = "android"
			}
		}
		targetSHA := relSHA[targetOS+"_"+arch]
		if targetSHA == "" && targetOS == "linux" {
			targetSHA = relSHA[arch]
		}
		updateAvail := false
		if n.Status == "online" {
			onlineAgents++
			if targetSHA != "" {
				if liveSHA != "" && strings.EqualFold(liveSHA, targetSHA) {
					updateAvail = false
					updating = false
				} else {
					updateAvail = true
				}
			} else if ver != "" && ver != masterVer {
				updateAvail = true
			}
		} else if targetSHA != "" {
			if liveSHA == "" || !strings.EqualFold(liveSHA, targetSHA) {
				updateAvail = true
			}
		} else if ver != "" && ver != masterVer {
			updateAvail = true
		}
		if updateAvail && n.Status == "online" && !updating {
			outdatedCount++
		}
		shortAgentSHA := liveSHA
		if len(shortAgentSHA) > 12 {
			shortAgentSHA = shortAgentSHA[:12]
		}
		shortTargetSHA := targetSHA
		if len(shortTargetSHA) > 12 {
			shortTargetSHA = shortTargetSHA[:12]
		}
		nodeMap[n.ID] = map[string]any{
			"node_id":          n.ID,
			"alias":            n.Alias,
			"status":           n.Status,
			"arch":             arch,
			"agent_version":    ver,
			"binary_sha256":    shortAgentSHA,
			"target_version":   masterVer,
			"target_sha256":    shortTargetSHA,
			"update_available": updateAvail,
			"updating":         updating,
		}
	}

	shortMasterSHA := masterSHA
	if len(shortMasterSHA) > 12 {
		shortMasterSHA = shortMasterSHA[:12]
	}
	forceRemote := r.URL.Query().Get("check_remote") == "1"
	remoteInfo := s.checkMasterRemoteRelease(r.Context(), forceRemote)
	masterUpdateAvail := remoteInfo.LatestVersion != "" && compareSemver(masterVer, remoteInfo.LatestVersion) < 0

	writeJSON(w, http.StatusOK, map[string]any{
		"master_version":          masterVer,
		"master_arch":             runtime.GOARCH,
		"master_sha256":           shortMasterSHA,
		"master_latest_tag":       remoteInfo.LatestTag,
		"master_latest_version":   remoteInfo.LatestVersion,
		"master_release_url":      remoteInfo.ReleaseURL,
		"master_update_available": masterUpdateAvail,
		"master_check_error":      remoteInfo.Err,
		"master_upgrading":        s.isMasterUpgrading(),
		"releases":                releases,
		"online_agents":           onlineAgents,
		"outdated_count":          outdatedCount,
		"nodes":                   nodeMap,
	})
}
