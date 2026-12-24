package master

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/config"
	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
	"github.com/HANLINGVABCN/omnipulse/internal/proxydeploy"
	"github.com/HANLINGVABCN/omnipulse/internal/security"
	"github.com/HANLINGVABCN/omnipulse/internal/sshmgmt"
	"github.com/HANLINGVABCN/omnipulse/internal/storage"
)

func (s *Server) registerHubRoutes() {
	// Node Lock & Capabilities & Delete
	s.mux.HandleFunc("/api/nodes/", s.requireWebEnabled(s.requireAPIAuth(s.handleNodeSubRoutes)))

	// Mesh
	s.mux.HandleFunc("/api/mesh/overview", s.requireWebEnabled(s.requireAPIAuth(s.handleMeshOverview)))
	s.mux.HandleFunc("/api/mesh/config", s.requireWebEnabled(s.requireAPIAuth(s.handleMeshConfig)))
	s.mux.HandleFunc("/api/mesh/config/preview", s.requireWebEnabled(s.requireAPIAuth(s.handleMeshConfigPreview)))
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
	s.mux.HandleFunc("/api/proxy/nodes/", s.requireWebEnabled(s.requireAPIAuth(s.handleProxyNodeRoutes)))
	s.mux.HandleFunc("/api/proxy/subscription/", s.handleProxySubscription)
	s.registerCustomProxyRoutes()

	// Multi-Node Docker & Compose
	s.mux.HandleFunc("/api/docker/overview", s.requireWebEnabled(s.requireAPIAuth(s.handleDockerOverview)))
	s.mux.HandleFunc("/api/docker/nodes/", s.requireWebEnabled(s.requireAPIAuth(s.handleDockerNodeAction)))

	// Process Management
	s.mux.HandleFunc("/api/processes/overview", s.requireWebEnabled(s.requireAPIAuth(s.handleProcessesOverview)))
	s.mux.HandleFunc("/api/processes/nodes/", s.requireWebEnabled(s.requireAPIAuth(s.handleProcessesNodeAction)))

	// Lightweight Website Hosting (Caddy + Auto-HTTPS + Firewall/Fail2ban Integration)
	s.mux.HandleFunc("/api/sites/overview", s.requireWebEnabled(s.requireAPIAuth(s.handleSitesOverview)))
	s.mux.HandleFunc("/api/sites/cf-token", s.requireWebEnabled(s.requireAPIAuth(s.handleSitesCFToken)))
	s.mux.HandleFunc("/api/sites/cf-token/test", s.requireWebEnabled(s.requireAPIAuth(s.handleSitesCFTokenTest)))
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

	// SSH Terminal & ShellPilot Sync
	s.mux.HandleFunc("/ws/ssh/", s.requireWebEnabled(s.requireAPIAuth(s.handleWebSSHTerminal)))
	s.mux.HandleFunc("/api/ssh/pubkey", s.requireWebEnabled(s.requireAPIAuth(s.handleSSHPubKey)))
	s.mux.HandleFunc("/api/ssh/summary", s.requireWebEnabled(s.requireAPIAuth(s.handleSSHSummary)))
	s.mux.HandleFunc("/api/integrations/shellpilot", s.requireWebEnabled(s.requireAPIAuth(s.handleShellPilotSettings)))
	s.mux.HandleFunc("/api/integrations/shellpilot/sync", s.requireWebEnabled(s.requireAPIAuth(s.handleShellPilotSyncNow)))
	s.mux.HandleFunc("/api/integrations/shellpilot/managed-ids", s.requireWebEnabled(s.requireAPIAuth(s.handleShellPilotManagedIDs)))

	// Embedded full original modules
	s.mux.HandleFunc("/embed/drive/", s.requireWebEnabled(s.requireAPIAuth(s.handleEmbedDriveProxy)))
	s.mux.HandleFunc("/embed/shellpilot", s.requireWebEnabled(s.requireAPIAuth(s.handleEmbedShellPilot)))
	s.mux.HandleFunc("/embed/shellpilot/", s.requireWebEnabled(s.requireAPIAuth(s.handleEmbedShellPilot)))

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

// --- Node Lock, Capabilities & Delete ---

func (s *Server) handleNodeSubRoutes(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/nodes/")
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		http.NotFound(w, r)
		return
	}
	nodeID := parts[0]

	if len(parts) == 1 && r.Method == http.MethodDelete {
		uninstall := r.URL.Query().Get("uninstall") != "0"
		cleanedRefs := 0
		if r.URL.Query().Get("cleanup_refs") == "1" {
			cleanedRefs = s.CleanupCrossNodeSiteRefs(nodeID)
		}
		sent, err := s.DeleteNodeWithUninstall(nodeID, uninstall)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_ = s.store.DeleteExternalBinding(nodeID, "shellpilot")
		writeJSON(w, http.StatusOK, map[string]any{"deleted": nodeID, "uninstall_sent": sent, "cleaned_site_refs": cleanedRefs})
		return
	}

	if len(parts) == 2 && parts[1] == "delete-check" && r.Method == http.MethodGet {
		refs := s.FindCrossNodeSiteRefs(nodeID)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "node_id": nodeID, "cross_site_refs": refs})
		return
	}

	if len(parts) == 2 && parts[1] == "detail" && r.Method == http.MethodGet {
		s.handleNodeDetail(w, r, nodeID)
		return
	}

	if len(parts) == 2 && parts[1] == "status" && r.Method == http.MethodGet {
		s.handleNodeStatus(w, r, nodeID)
		return
	}

	if len(parts) == 2 && parts[1] == "lock" && (r.Method == http.MethodPut || r.Method == http.MethodPost) {
		var req struct {
			Locked bool `json:"locked"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		if err := s.store.SetNodeProtectedLock(s.cfg.TenantID, nodeID, req.Locked); err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		_ = s.hub.PushConfigSync(nodeID)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "protected_lock": req.Locked})
		return
	}

	if len(parts) == 2 && parts[1] == "capabilities" && (r.Method == http.MethodPut || r.Method == http.MethodPost) {
		node, err := s.store.GetNodeByID(s.cfg.TenantID, nodeID)
		if err != nil {
			http.Error(w, "node not found", http.StatusNotFound)
			return
		}
		var req struct {
			Capabilities   protocol.NodeCapabilities `json:"capabilities"`
			ProtectedLock  *bool                     `json:"protected_lock,omitempty"`
			SSHPort        *int                      `json:"ssh_port,omitempty"`
			SSHUser        *string                   `json:"ssh_user,omitempty"`
			IPCareRegionID string                    `json:"ip_care_region_id,omitempty"`
			IPCareFeatures *config.FeatureToggles    `json:"ip_care_features,omitempty"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		locked := node.ProtectedLock
		if req.ProtectedLock != nil {
			locked = *req.ProtectedLock
		}
		sshPort := node.SSHPort
		if req.SSHPort != nil {
			sshPort = *req.SSHPort
		}
		sshUser := node.SSHUser
		if req.SSHUser != nil {
			sshUser = *req.SSHUser
		}
		if err := s.store.SetNodeCapabilities(s.cfg.TenantID, nodeID, req.Capabilities, locked, "", sshPort, sshUser); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if err := s.applyIPCareCapabilityTransition(node, req.Capabilities.IPCare, req.IPCareRegionID, req.IPCareFeatures); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		_ = s.hub.PushConfigSync(nodeID)
		go s.hub.SyncNodeToShellPilot(nodeID)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "ip_care": req.Capabilities.IPCare})
		return
	}

	if len(parts) == 2 && parts[1] == "ipcare" && (r.Method == http.MethodPut || r.Method == http.MethodPost) {
		node, err := s.store.GetNodeByID(s.cfg.TenantID, nodeID)
		if err != nil {
			http.Error(w, "node not found", http.StatusNotFound)
			return
		}
		var req struct {
			Enabled  bool                   `json:"enabled"`
			RegionID string                 `json:"region_id,omitempty"`
			Features *config.FeatureToggles `json:"features,omitempty"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		if node.NodeType == "proxy" && !req.Enabled {
			http.Error(w, "纯代理节点属于 IP 养护专用节点，不支持移出；如需移除请直接删除该代理节点", http.StatusBadRequest)
			return
		}
		caps := node.Capabilities
		caps.IPCare = req.Enabled
		if err := s.store.SetNodeCapabilities(s.cfg.TenantID, nodeID, caps, node.ProtectedLock, "", node.SSHPort, node.SSHUser); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if err := s.applyIPCareCapabilityTransition(node, req.Enabled, req.RegionID, req.Features); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		pushed := true
		syncMsg := "pushed live via WSS"
		if err := s.hub.PushConfigSync(nodeID); err != nil {
			pushed = false
			syncMsg = err.Error()
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":           true,
			"node_id":      nodeID,
			"ip_care":      req.Enabled,
			"pushed_live":  pushed,
			"sync_message": syncMsg,
		})
		return
	}

	if len(parts) == 2 && parts[1] == "meta" && (r.Method == http.MethodPut || r.Method == http.MethodPost) {
		node, err := s.store.GetNodeByID(s.cfg.TenantID, nodeID)
		if err != nil {
			http.Error(w, "node not found", http.StatusNotFound)
			return
		}
		var req struct {
			Alias        string  `json:"alias"`
			SSHUser      *string `json:"ssh_user"`
			SSHPort      *int    `json:"ssh_port"`
			DriveRootDir string  `json:"drive_root_dir"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		alias := strings.TrimSpace(req.Alias)
		if alias == "" {
			alias = node.Alias
		}
		detPort, detUser := s.hub.DetectedSSHForNode(nodeID)
		sshUser := node.SSHUser
		if req.SSHUser != nil {
			u := strings.TrimSpace(*req.SSHUser)
			if u == "" {
				// Explicitly cleared: adopt live detected user immediately if online, or leave "" to auto-detect on next heartbeat.
				sshUser = detUser
			} else {
				sshUser = u
			}
		}
		sshPort := node.SSHPort
		if req.SSHPort != nil {
			p := *req.SSHPort
			if p <= 0 || p > 65535 {
				// Explicitly cleared (0): adopt live detected primary port immediately if online, or save 0 to auto-detect on next heartbeat.
				sshPort = detPort
			} else {
				sshPort = p
			}
		}
		if err := s.store.UpdateNodeMeta(s.cfg.TenantID, nodeID, alias, sshPort, sshUser); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if dRoot := strings.TrimSpace(req.DriveRootDir); dRoot != "" {
			var rec storage.DriveInstanceRecord
			if curDrive, gErr := s.store.GetDriveInstance(nodeID); gErr == nil && curDrive != nil {
				rec = *curDrive
			}
			rec.NodeID = nodeID
			rec.RootDir = dRoot
			_ = s.store.UpsertDriveInstance(rec)
		}
		if sshPort != node.SSHPort {
			if sshPort > 0 {
				s.hub.UpdateSSHTunnelBridgePort(nodeID, sshPort)
			}
			s.hub.clearMeshFailure(nodeID)
			go func(id string) {
				if fp, fErr := s.store.GetFirewallPolicy(id); fErr == nil && fp.TakeoverEnabled {
					_ = s.hub.PushFirewallNode(id, false)
				}
			}(nodeID)
		}
		_ = s.hub.PushConfigSync(nodeID)
		_ = s.hub.PushDriveNode(nodeID)
		go s.hub.SyncNodeToShellPilot(nodeID)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "ssh_port": sshPort, "ssh_user": sshUser})
		return
	}
	http.NotFound(w, r)
}

func (s *Server) applyIPCareCapabilityTransition(node *storage.NodeRecord, enabled bool, regionID string, features *config.FeatureToggles) error {
	if node == nil || node.NodeType == "proxy" {
		return nil
	}
	if !enabled {
		// Clear live reported runtime profiles immediately; desired_config_json is kept
		// as a saved draft and PushConfigSync will send an empty Profiles slice to stop agent loops.
		_ = s.store.ClearNodeRuntimeProfiles(s.cfg.TenantID, node.ID)
		return nil
	}
	alias, tags, _, profs, err := s.store.GetNodeConfig(s.cfg.TenantID, node.ID)
	if err != nil {
		return err
	}
	regionID = strings.TrimSpace(regionID)
	changed := false
	if len(profs) == 0 {
		np := config.DefaultInitialProfile(regionID, "adaptive")
		if features != nil {
			np.ApplyFeatures(*features)
		}
		profs = []config.ProfileConfig{np}
		changed = true
	} else if regionID != "" || features != nil {
		for i := range profs {
			if regionID != "" {
				rc := config.RegionConfig{}
				if strings.Contains(regionID, "-") {
					rc.ID = regionID
				} else {
					rc.Code = strings.ToUpper(regionID)
				}
				profs[i].Region = rc
			}
			if features != nil {
				profs[i].ApplyFeatures(*features)
			}
		}
		changed = true
	}
	if !changed {
		return nil
	}
	if err := config.ValidateProfiles(profs); err != nil {
		return fmt.Errorf("invalid ip_care profiles: %w", err)
	}
	_, err = s.store.UpdateNodeConfig(s.cfg.TenantID, node.ID, alias, tags, profs)
	return err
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

// --- Mesh Handlers ---

func (s *Server) handleMeshOverview(w http.ResponseWriter, r *http.Request) {
	nodes, err := s.store.ListNodes(s.cfg.TenantID, "")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	meshNodes, err := s.store.ListMeshNodes()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	meshMap := make(map[string]storage.MeshNodeRecord, len(meshNodes))
	for _, m := range meshNodes {
		meshMap[m.NodeID] = m
	}
	type item struct {
		NodeID          string                           `json:"node_id"`
		Alias           string                           `json:"alias"`
		NodeStatus      string                           `json:"node_status"`
		ProtectedLock   bool                             `json:"protected_lock"`
		PublicIPv4      string                           `json:"public_ipv4"`
		PublicIPv6      string                           `json:"public_ipv6,omitempty"`
		CustomEndpoint  string                           `json:"custom_endpoint,omitempty"`
		EntryHost       string                           `json:"entry_host,omitempty"`
		EntryPort       int                              `json:"entry_port,omitempty"`
		EntryEndpoint   string                           `json:"entry_endpoint,omitempty"`
		RelayURI        string                           `json:"relay_uri,omitempty"`
		EntrySource     string                           `json:"entry_source,omitempty"`
		EntryReachable  *bool                            `json:"entry_reachable,omitempty"`
		EntryDiffEgress bool                             `json:"entry_diff_egress"`
		Enabled         bool                             `json:"enabled"`
		IPMode          string                           `json:"ip_mode"`
		MeshIP          string                           `json:"mesh_ip"`
		Role            string                           `json:"role"`
		ListenPort      int                              `json:"listen_port"`
		Status          string                           `json:"status"`
		SelfPeer        *protocol.MeshPeerInfo           `json:"self_peer,omitempty"`
		Peers           []protocol.MeshPeerInfo          `json:"peers,omitempty"`
		PortForwards    []protocol.MeshPortForwardRule   `json:"port_forwards,omitempty"`
		ForwardStatuses []protocol.MeshPortForwardStatus `json:"forward_statuses,omitempty"`
		PrivilegeTier   string                           `json:"privilege_tier,omitempty"`
		SysMetrics      *protocol.SysMetrics             `json:"sys_metrics,omitempty"`
		LastErr         string                           `json:"last_err,omitempty"`
	}
	var agentNodes []storage.NodeRecord
	for _, n := range nodes {
		if n.NodeType != "proxy" {
			agentNodes = append(agentNodes, n)
		}
	}
	resolvedEPs := make([]ResolvedMeshEndpoint, len(agentNodes))
	var epWG sync.WaitGroup
	for i, n := range agentNodes {
		m := meshMap[n.ID]
		epWG.Add(1)
		go func(idx int, nr storage.NodeRecord, mr storage.MeshNodeRecord) {
			defer epWG.Done()
			// Only probe inbound TCP reachability for relay gateways or nodes with a custom manual entry endpoint;
			// ordinary peer nodes connect outbound / P2P and do not need public TCP 11010 open.
			allowProbe := mr.Enabled && nr.Status == "online" && (mr.Role == "relay" || strings.TrimSpace(mr.CustomEndpoint) != "")
			resolvedEPs[idx] = ResolveMeshNodeEndpoint(nr, mr, allowProbe)
		}(i, n, m)
	}
	epWG.Wait()

	items := make([]item, 0, len(agentNodes))
	for i, n := range agentNodes {
		m := meshMap[n.ID]
		ep := resolvedEPs[i]
		role := m.Role
		if role == "" {
			role = "peer"
		}
		ipMode := m.IPMode
		if ipMode == "" {
			ipMode = "ipam"
		}
		st := m.Status
		if st == "" {
			st = "stopped"
		}
		var selfPeer *protocol.MeshPeerInfo
		var fwdStatuses []protocol.MeshPortForwardStatus
		var lastErr string
		if rt := s.hub.NodeRuntime(n.ID); rt.Mesh != nil {
			lastErr = rt.Mesh.LastErr
			selfPeer = rt.Mesh.Self
			fwdStatuses = rt.Mesh.Forwards
		}
		items = append(items, item{
			NodeID: n.ID, Alias: n.Alias, NodeStatus: n.Status, ProtectedLock: n.ProtectedLock,
			PublicIPv4: n.PublicIPv4, PublicIPv6: n.PublicIPv6,
			CustomEndpoint: m.CustomEndpoint, EntryHost: ep.EntryHost, EntryPort: ep.EntryPort,
			EntryEndpoint: ep.EntryAddr, RelayURI: ep.RelayURI, EntrySource: ep.EntrySource,
			EntryReachable: ep.EntryReachable, EntryDiffEgress: ep.EntryDiffEgress,
			Enabled: m.Enabled, IPMode: ipMode, MeshIP: m.MeshIP, Role: role,
			ListenPort: m.ListenPort, Status: st, SelfPeer: selfPeer, Peers: m.Peers,
			PortForwards: m.PortForwards, ForwardStatuses: fwdStatuses,
			PrivilegeTier: n.PrivilegeTier, SysMetrics: n.SysMetrics,
			LastErr: lastErr,
		})
	}
	netName := s.cfg.Mesh.NetworkName
	if v, ok, _ := s.store.GetKV("mesh_network_name"); ok && v != "" {
		netName = v
	}
	subnet := s.cfg.Mesh.Subnet
	if v, ok, _ := s.store.GetKV("mesh_subnet"); ok && v != "" {
		subnet = v
	}
	defIPMode := "ipam"
	if v, ok, _ := s.store.GetKV("mesh_default_ip_mode"); ok && v != "" {
		defIPMode = v
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"subnet":          subnet,
		"default_ip_mode": defIPMode,
		"network_name":    netName,
		"network_secret":  s.hub.ensureMeshSecret(),
		"nodes":           items,
	})
}

func (s *Server) defaultMeshIPMode() string {
	if v, ok, _ := s.store.GetKV("mesh_default_ip_mode"); ok && (v == "ipam" || v == "dhcp") {
		return v
	}
	return "ipam"
}

func (s *Server) handleMeshConfigPreview(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Subnet        string `json:"subnet"`
		MigrateIPAM   *bool  `json:"migrate_ipam,omitempty"`
		MigrateManual bool   `json:"migrate_manual"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	migIPAM := true
	if req.MigrateIPAM != nil {
		migIPAM = *req.MigrateIPAM
	}
	plan, err := s.ipam.PlanMigration(strings.TrimSpace(req.Subnet), migIPAM, req.MigrateManual)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	nodes, _ := s.store.ListNodes(s.cfg.TenantID, "")
	aliasByID := make(map[string]string, len(nodes))
	for _, n := range nodes {
		aliasByID[n.ID] = n.Alias
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "plan": plan, "aliases": aliasByID})
}

func (s *Server) handleMeshConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut && r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		NetworkName   string `json:"network_name"`
		NetworkSecret string `json:"network_secret"`
		Subnet        string `json:"subnet"`
		DefaultIPMode string `json:"default_ip_mode"`
		MigrateIPAM   bool   `json:"migrate_ipam"`
		MigrateManual bool   `json:"migrate_manual"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	var migPlan any
	if sub := strings.TrimSpace(req.Subnet); sub != "" {
		if req.MigrateIPAM || req.MigrateManual {
			plan, err := s.ipam.ApplyMigration(sub, req.MigrateIPAM, req.MigrateManual)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			migPlan = plan
		} else if err := s.ipam.SetSubnet(sub); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		_ = s.store.SetKV("mesh_subnet", s.ipam.Subnet())
		s.cfg.Mesh.Subnet = s.ipam.Subnet()
	}
	if dm := strings.TrimSpace(req.DefaultIPMode); dm == "ipam" || dm == "dhcp" {
		_ = s.store.SetKV("mesh_default_ip_mode", dm)
	}
	if strings.TrimSpace(req.NetworkName) != "" {
		_ = s.store.SetKV("mesh_network_name", strings.TrimSpace(req.NetworkName))
		s.cfg.Mesh.NetworkName = strings.TrimSpace(req.NetworkName)
	}
	if strings.TrimSpace(req.NetworkSecret) != "" {
		_ = s.store.SetKV("mesh_network_secret", strings.TrimSpace(req.NetworkSecret))
		s.cfg.Mesh.NetworkSecret = strings.TrimSpace(req.NetworkSecret)
	}
	meshNodes, _ := s.store.ListMeshNodes()
	for _, m := range meshNodes {
		if m.Enabled {
			_ = s.hub.PushMeshNode(m.NodeID)
			_ = s.hub.PushDriveNode(m.NodeID)
			go s.hub.SyncNodeToShellPilot(m.NodeID)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "subnet": s.cfg.Mesh.Subnet, "migration": migPlan})
}

func (s *Server) handleMeshNodeAction(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost && r.Method != http.MethodPut {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/api/mesh/nodes/")
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	if len(parts) != 2 {
		http.NotFound(w, r)
		return
	}
	nodeID, action := parts[0], parts[1]
	node, ok := s.checkProtectedLock(w, nodeID)
	if !ok {
		return
	}

	switch action {
	case "uninstall":
		if mn, err := s.store.GetMeshNode(nodeID); err == nil && mn != nil {
			mn.Enabled = false
			mn.Status = "stopped"
			_ = s.store.UpsertMeshNode(*mn)
		}
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		defer cancel()
		if _, err := s.callNodeJSONRPC(ctx, nodeID, "mesh", "uninstall", nil); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		s.hub.PatchNodeMeshUninstalled(nodeID)
		if fp, err := s.store.GetFirewallPolicy(nodeID); err == nil && fp != nil && fp.TakeoverEnabled {
			go func() { _ = s.hub.PushFirewallNode(nodeID, false) }()
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		return

	case "toggle":
		var req struct {
			Enabled bool `json:"enabled"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		mn, err := s.store.GetMeshNode(nodeID)
		if err != nil {
			ip, aErr := s.ipam.Allocate(nodeID)
			if aErr != nil {
				http.Error(w, aErr.Error(), http.StatusInternalServerError)
				return
			}
			mn = &storage.MeshNodeRecord{
				NodeID: nodeID, IPMode: s.defaultMeshIPMode(), MeshIP: ip, Role: "peer", ListenPort: s.cfg.Mesh.DefaultListenPort, PublicEndpoint: node.PublicIPv4,
			}
		}
		mn.Enabled = req.Enabled
		if !req.Enabled {
			mn.Status = "stopped"
		}
		if err := s.store.UpsertMeshNode(*mn); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		caps := node.Capabilities
		caps.Mesh = req.Enabled
		_ = s.store.SetNodeCapabilities(s.cfg.TenantID, nodeID, caps, node.ProtectedLock, "", node.SSHPort, node.SSHUser)
		_ = s.hub.PushMeshNode(nodeID)
		if mn.Role == "relay" {
			go s.hub.PushAllEnabledMeshNodes()
		}
		go s.hub.BroadcastMeshWhitelist()
		writeJSON(w, http.StatusOK, mn)

	case "role":
		var req struct {
			Role string `json:"role"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || (req.Role != "peer" && req.Role != "relay") {
			http.Error(w, "role must be peer or relay", http.StatusBadRequest)
			return
		}
		mn, err := s.store.GetMeshNode(nodeID)
		if err != nil {
			ip, aErr := s.ipam.Allocate(nodeID)
			if aErr != nil {
				http.Error(w, aErr.Error(), http.StatusInternalServerError)
				return
			}
			mn = &storage.MeshNodeRecord{NodeID: nodeID, Enabled: true, MeshIP: ip, ListenPort: s.cfg.Mesh.DefaultListenPort, PublicEndpoint: node.PublicIPv4}
		}
		mn.Role = req.Role
		if err := s.store.UpsertMeshNode(*mn); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		// Push to all live enabled mesh nodes so relay list propagates
		s.hub.PushAllEnabledMeshNodes()
		go s.hub.BroadcastMeshWhitelist()
		writeJSON(w, http.StatusOK, mn)

	case "config":
		var req struct {
			IPMode         string  `json:"ip_mode"`
			MeshIP         string  `json:"mesh_ip"`
			ListenPort     int     `json:"listen_port"`
			Role           string  `json:"role"`
			CustomEndpoint *string `json:"custom_endpoint"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		mn, err := s.store.GetMeshNode(nodeID)
		if err != nil {
			ip, aErr := s.ipam.Allocate(nodeID)
			if aErr != nil {
				http.Error(w, aErr.Error(), http.StatusInternalServerError)
				return
			}
			mn = &storage.MeshNodeRecord{
				NodeID: nodeID, Enabled: false, IPMode: "ipam", MeshIP: ip, Role: "peer",
				ListenPort: s.cfg.Mesh.DefaultListenPort, PublicEndpoint: node.PublicIPv4,
			}
		}
		prevRole := mn.Role
		prevCustom := mn.CustomEndpoint
		mode := strings.TrimSpace(req.IPMode)
		if mode != "ipam" && mode != "dhcp" && mode != "manual" {
			mode = mn.IPMode
			if mode == "" {
				mode = "ipam"
			}
		}
		mn.IPMode = mode
		if mode == "manual" {
			validIP, vErr := s.ipam.ValidateManualIP(nodeID, req.MeshIP)
			if vErr != nil {
				http.Error(w, vErr.Error(), http.StatusBadRequest)
				return
			}
			mn.MeshIP = validIP
		} else if mode == "ipam" {
			if _, vErr := s.ipam.ValidateManualIP(nodeID, mn.MeshIP); vErr != nil {
				if freshIP, aErr := s.ipam.Allocate(nodeID); aErr == nil {
					mn.MeshIP = freshIP
				}
			}
		}
		if req.ListenPort > 0 && req.ListenPort <= 65535 {
			mn.ListenPort = req.ListenPort
		}
		if req.Role == "peer" || req.Role == "relay" {
			mn.Role = req.Role
		}
		if req.CustomEndpoint != nil {
			rawEP := strings.TrimSpace(*req.CustomEndpoint)
			if rawEP == "" {
				mn.CustomEndpoint = ""
			} else {
				_, _, norm, pErr := ParseMeshEndpoint(rawEP, mn.ListenPort)
				if pErr != nil {
					http.Error(w, pErr.Error(), http.StatusBadRequest)
					return
				}
				mn.CustomEndpoint = norm
			}
		}
		if err := s.store.UpsertMeshNode(*mn); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		InvalidateMeshEndpointProbe(nodeID)
		InvalidateMeshEndpointProbe(nodeID + ":manual")
		if mn.Enabled {
			_ = s.hub.PushMeshNode(nodeID)
			if mn.Role == "relay" || prevRole == "relay" || mn.CustomEndpoint != prevCustom {
				go s.hub.PushAllEnabledMeshNodes()
			}
		}
		go s.hub.BroadcastMeshWhitelist()
		go s.hub.SyncNodeToShellPilot(nodeID)
		writeJSON(w, http.StatusOK, mn)

	case "forwards":
		if r.Method != http.MethodPut && r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			Forwards []protocol.MeshPortForwardRule `json:"forwards"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		mn, err := s.store.GetMeshNode(nodeID)
		if err != nil {
			ip, aErr := s.ipam.Allocate(nodeID)
			if aErr != nil {
				http.Error(w, aErr.Error(), http.StatusInternalServerError)
				return
			}
			mn = &storage.MeshNodeRecord{
				NodeID: nodeID, Enabled: false, IPMode: s.defaultMeshIPMode(), MeshIP: ip, Role: "peer",
				ListenPort: s.cfg.Mesh.DefaultListenPort, PublicEndpoint: node.PublicIPv4,
			}
			_ = s.store.UpsertMeshNode(*mn)
		}
		seenPorts := make(map[string]bool)
		clean := make([]protocol.MeshPortForwardRule, 0, len(req.Forwards))
		for _, f := range req.Forwards {
			if f.ListenPort < 1 || f.ListenPort > 65535 {
				http.Error(w, fmt.Sprintf("组网监听端口 %d 不合法（需在 1~65535 之间）", f.ListenPort), http.StatusBadRequest)
				return
			}
			proto := strings.ToLower(strings.TrimSpace(f.Proto))
			if proto != "tcp" && proto != "udp" && proto != "both" {
				proto = "tcp"
			}
			tgt := strings.TrimSpace(f.TargetAddr)
			tgtCheck := strings.TrimPrefix(strings.TrimPrefix(tgt, "http://"), "https://")
			if idx := strings.IndexByte(tgtCheck, '/'); idx >= 0 {
				tgtCheck = tgtCheck[:idx]
			}
			if strings.HasPrefix(tgtCheck, ":") {
				tgtCheck = "127.0.0.1" + tgtCheck
			}
			if _, pStr, sErr := net.SplitHostPort(tgtCheck); sErr != nil {
				http.Error(w, fmt.Sprintf("本地目标地址 %q 格式错误（应为 IP:端口，如 127.0.0.1:3000）", f.TargetAddr), http.StatusBadRequest)
				return
			} else if pNum, pErr := strconv.Atoi(pStr); pErr != nil || pNum < 1 || pNum > 65535 {
				http.Error(w, fmt.Sprintf("本地目标端口 %q 不合法", pStr), http.StatusBadRequest)
				return
			}
			if f.Enabled {
				checkProtos := []string{proto}
				if proto == "both" {
					checkProtos = []string{"tcp", "udp"}
				}
				for _, cp := range checkProtos {
					k := fmt.Sprintf("%s:%d", cp, f.ListenPort)
					if seenPorts[k] {
						http.Error(w, fmt.Sprintf("组网监听端口 %d (%s) 重复冲突", f.ListenPort, strings.ToUpper(cp)), http.StatusBadRequest)
						return
					}
					seenPorts[k] = true
				}
			}
			id := strings.TrimSpace(f.ID)
			if id == "" {
				hx, _ := security.GenerateSecretHex(6)
				if len(hx) > 12 {
					hx = hx[:12]
				}
				id = "mf-" + hx
			}
			clean = append(clean, protocol.MeshPortForwardRule{
				ID:         id,
				ListenPort: f.ListenPort,
				Proto:      proto,
				TargetAddr: tgt,
				Enabled:    f.Enabled,
				Remark:     strings.TrimSpace(f.Remark),
			})
		}
		if err := s.store.UpdateMeshNodeForwards(nodeID, clean); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if mn.Enabled {
			_ = s.hub.PushMeshNode(nodeID)
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "forwards": clean})

	default:
		http.NotFound(w, r)
	}
}

// --- Firewall Handlers ---

func (s *Server) handleFirewallOverview(w http.ResponseWriter, r *http.Request) {
	nodes, err := s.store.ListNodes(s.cfg.TenantID, "")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	policies, _ := s.store.ListFirewallPolicies()
	pMap := make(map[string]storage.FirewallPolicyRecord, len(policies))
	for _, p := range policies {
		pMap[p.NodeID] = p
	}
	dynamicMeshIPs := make([]string, 0)
	type fwNode struct {
		NodeID          string                      `json:"node_id"`
		Alias           string                      `json:"alias"`
		Status          string                      `json:"status"`
		ProtectedLock   bool                        `json:"protected_lock"`
		PublicIPv4      string                      `json:"public_ipv4"`
		TakeoverEnabled bool                        `json:"takeover_enabled"`
		StrictWhitelist bool                        `json:"strict_whitelist"`
		State           string                      `json:"state"`
		PublicPorts     []protocol.FirewallPortRule `json:"public_ports"`
		PrivilegeTier   string                      `json:"privilege_tier,omitempty"`
		SysMetrics      *protocol.SysMetrics        `json:"sys_metrics,omitempty"`
		BlockedPackets  uint64                      `json:"blocked_packets"`
		ConfirmDeadline *time.Time                  `json:"confirm_deadline,omitempty"`
		PendingRevision int64                       `json:"pending_revision,omitempty"`
		LastErr         string                      `json:"last_err,omitempty"`
	}
	fwNodes := make([]fwNode, 0)
	for _, n := range nodes {
		if n.NodeType == "proxy" {
			continue
		}
		if n.PublicIPv4 != "" {
			dynamicMeshIPs = append(dynamicMeshIPs, n.PublicIPv4)
		}
		fp := pMap[n.ID]
		st := fp.State
		if st == "" {
			st = "inactive"
		}
		ports := s.hub.EffectiveFirewallPorts(n.ID, fp.PublicPorts)
		fwNodes = append(fwNodes, fwNode{
			NodeID: n.ID, Alias: n.Alias, Status: n.Status, ProtectedLock: n.ProtectedLock,
			PublicIPv4: n.PublicIPv4, TakeoverEnabled: fp.TakeoverEnabled, StrictWhitelist: fp.StrictWhitelist,
			State: st, PublicPorts: ports, PrivilegeTier: n.PrivilegeTier, SysMetrics: n.SysMetrics,
			BlockedPackets: func() uint64 { if rt := s.hub.NodeRuntime(n.ID); rt.Firewall != nil { return rt.Firewall.BlockedPackets }; return 0 }(),
			ConfirmDeadline: func() *time.Time { if rt := s.hub.NodeRuntime(n.ID); rt.Firewall != nil { return rt.Firewall.ConfirmDeadline }; return nil }(),
			PendingRevision: func() int64 { if rt := s.hub.NodeRuntime(n.ID); rt.Firewall != nil { return rt.Firewall.PendingRevision }; return 0 }(),
			LastErr: func() string { if rt := s.hub.NodeRuntime(n.ID); rt.Firewall != nil { return rt.Firewall.LastErr }; return "" }(),
		})
	}
	wl, _ := s.store.ListFirewallWhitelist("")
	if wl == nil {
		wl = make([]storage.FirewallWhitelistRecord, 0)
	}
	bl, blTotal, blVer, _ := s.store.QueryFirewallBlacklist("", "", 1, 50, true)
	if bl == nil {
		bl = make([]storage.FirewallBlacklistRecord, 0)
	}
	events, _ := s.store.ListFirewallEvents(60)
	if events == nil {
		events = make([]storage.FirewallEventRecord, 0)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"nodes":              fwNodes,
		"dynamic_mesh_ips":   dynamicMeshIPs,
		"dynamic_mesh_nodes": s.buildDynamicMeshNodes(),
		"whitelist":          wl,
		"blacklist":          bl,
		"blacklist_total":    blTotal,
		"blacklist_version":  blVer,
		"events":             events,
		"ban_policy":         s.hub.LoadBanPolicy(),
		"threat_feeds":       s.hub.LoadThreatFeeds(),
	})
}

func (s *Server) handleFirewallNodeAction(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/firewall/nodes/")
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	if len(parts) != 2 {
		http.NotFound(w, r)
		return
	}
	nodeID, action := parts[0], parts[1]
	if action == "detail" && r.Method == http.MethodGet {
		s.handleFirewallNodeDetail(w, r, nodeID)
		return
	}
	node, ok := s.checkProtectedLock(w, nodeID)
	if !ok {
		return
	}

	fp, err := s.store.GetFirewallPolicy(nodeID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	switch action {
	case "takeover":
		var req struct {
			Enabled bool `json:"enabled"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		autoImported := 0
		if req.Enabled && !fp.StrictWhitelist && len(fp.PublicPorts) == 0 && s.hub.IsNodeOnline(nodeID) {
			if added, updatedFP, scanErr := s.hub.AutoImportListeningPorts(r.Context(), nodeID); scanErr == nil && updatedFP != nil {
				fp = updatedFP
				autoImported = len(added)
			}
		}
		fp.TakeoverEnabled = req.Enabled
		if req.Enabled {
			fp.State = "pending_confirm"
			fp.AppliedRevision++
		} else {
			fp.StrictWhitelist = false
			fp.State = "inactive"
		}
		if err := s.store.SaveFirewallPolicy(*fp); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		caps := node.Capabilities
		caps.Firewall = req.Enabled
		_ = s.store.SetNodeCapabilities(s.cfg.TenantID, nodeID, caps, node.ProtectedLock, "", node.SSHPort, node.SSHUser)
		if req.Enabled {
			_ = s.hub.PushFirewallNode(nodeID, true)
		} else {
			_ = s.hub.SendCommand(nodeID, protocol.CommandPayload{Action: protocol.CmdFirewallDisable})
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":            true,
			"policy":        fp,
			"auto_imported": autoImported,
		})

	case "scan-import-ports":
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		added, updatedFP, scanErr := s.hub.AutoImportListeningPorts(r.Context(), nodeID)
		if scanErr != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": scanErr.Error()})
			return
		}
		if len(added) > 0 && updatedFP.TakeoverEnabled {
			updatedFP.AppliedRevision++
			_ = s.store.SaveFirewallPolicy(*updatedFP)
			_ = s.hub.PushFirewallNode(nodeID, false)
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":          true,
			"added_count": len(added),
			"added":       added,
		})

	case "strict":
		var req struct {
			Enabled bool  `json:"enabled"`
			SyncWeb *bool `json:"sync_web,omitempty"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		if req.Enabled {
			s.ensureClientWhitelisted(r, "开启严格白名单自动加白当前 IP")
		}
		if req.Enabled && !fp.TakeoverEnabled {
			fp.TakeoverEnabled = true
		}
		fp.StrictWhitelist = req.Enabled
		fp.State = "pending_confirm"
		fp.AppliedRevision++
		if err := s.store.SaveFirewallPolicy(*fp); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		webSynced := false
		shouldSyncWeb := s.isMasterHostNode(nodeID)
		if req.SyncWeb != nil {
			shouldSyncWeb = *req.SyncWeb
		}
		if s.guard != nil && shouldSyncWeb {
			pol := s.guard.Policy()
			pol.StrictWhitelist = req.Enabled
			if req.Enabled {
				pol.Enabled = true
			}
			if _, err := s.guard.UpdatePolicy(pol); err == nil {
				webSynced = true
				actor := s.guard.ExtractClient(r)
				s.guard.RecordEvent(security.GuardEvent{
					IP: actor.IP, DeviceID: actor.DeviceID, DeviceLabel: actor.DeviceLabel, UserAgent: actor.UserAgent,
					Method: r.Method, Path: r.URL.Path, Category: "admin", Severity: "warn", Action: "allowed",
					Detail: fmt.Sprintf("防火墙严格白名单联动%s网站/隧道严格白名单 (节点 %s)", map[bool]string{true: "开启", false: "关闭"}[req.Enabled], nodeID),
				})
			}
		}
		_ = s.hub.PushFirewallNode(nodeID, true)
		writeJSON(w, http.StatusOK, map[string]any{
			"node_id":              fp.NodeID,
			"takeover_enabled":     fp.TakeoverEnabled,
			"strict_whitelist":     fp.StrictWhitelist,
			"state":                fp.State,
			"applied_revision":     fp.AppliedRevision,
			"web_strict_synced":    webSynced,
			"web_strict_whitelist": s.guard != nil && s.guard.Policy().StrictWhitelist,
		})

	case "ports":
		var req struct {
			Ports []protocol.FirewallPortRule `json:"ports"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		var merged []protocol.FirewallPortRule
		for _, p := range fp.PublicPorts {
			if p.Source == "proxy" {
				merged = append(merged, p)
			}
		}
		for _, p := range req.Ports {
			if p.Source == "system" || p.Source == "proxy" {
				continue
			}
			if p.Port <= 0 || p.Port > 65535 {
				continue
			}
			pr := strings.ToLower(strings.TrimSpace(p.Proto))
			if pr != "udp" && pr != "both" {
				pr = "tcp"
			}
			p.Proto = pr
			p.IPFamily = protocol.NormalizeIPFamily(p.IPFamily)
			if p.PortEnd > 0 {
				if p.PortEnd < p.Port || p.PortEnd > 65535 {
					http.Error(w, fmt.Sprintf("端口段无效：%d-%d", p.Port, p.PortEnd), http.StatusBadRequest)
					return
				}
				if p.PortEnd == p.Port {
					p.PortEnd = 0
				}
			}
			act := strings.ToLower(strings.TrimSpace(p.Action))
			if act != "drop" {
				act = "accept"
			}
			p.Action = act
			if rawIPs := strings.TrimSpace(p.AllowIPs); rawIPs != "" {
				var norm []string
				hasV4, hasV6 := false, false
				for _, tok := range strings.FieldsFunc(rawIPs, func(r rune) bool {
					return r == ',' || r == ' ' || r == ';' || r == '\n' || r == '\r' || r == '\t'
				}) {
					tok = strings.TrimSpace(tok)
					if tok == "" {
						continue
					}
					if strings.Contains(tok, "/") {
						pref, err := netip.ParsePrefix(tok)
						if err != nil {
							http.Error(w, "无效的来源网段: "+tok, http.StatusBadRequest)
							return
						}
						m := pref.Masked()
						if m.Addr().Is6() {
							hasV6 = true
						} else {
							hasV4 = true
						}
						norm = append(norm, m.String())
					} else {
						addr, err := netip.ParseAddr(tok)
						if err != nil {
							http.Error(w, "无效的来源 IP: "+tok, http.StatusBadRequest)
							return
						}
						u := addr.Unmap()
						if u.Is6() {
							hasV6 = true
						} else {
							hasV4 = true
						}
						norm = append(norm, u.String())
					}
				}
				if p.IPFamily == "ipv4" && !hasV4 {
					http.Error(w, "协议栈选择了「仅 IPv4」，但限定来源 IP 中未包含任何 IPv4 地址", http.StatusBadRequest)
					return
				}
				if p.IPFamily == "ipv6" && !hasV6 {
					http.Error(w, "协议栈选择了「仅 IPv6」，但限定来源 IP 中未包含任何 IPv6 地址", http.StatusBadRequest)
					return
				}
				p.AllowIPs = strings.Join(norm, ",")
			}
			p.Remark = strings.TrimSpace(p.Remark)
			p.Source = "manual"
			merged = append(merged, p)
		}
		fp.PublicPorts = merged
		if err := s.store.SaveFirewallPolicy(*fp); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if fp.TakeoverEnabled {
			_ = s.hub.PushFirewallNode(nodeID, false)
		}
		resp := *fp
		resp.PublicPorts = s.hub.EffectiveFirewallPorts(nodeID, fp.PublicPorts)
		writeJSON(w, http.StatusOK, resp)

	case "strict-ports":
		var req struct {
			Ports []protocol.FirewallPortRule `json:"ports"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		var merged []protocol.FirewallPortRule
		for _, p := range req.Ports {
			if p.Source == "proxy" || p.Source == "system" {
				continue
			}
			if p.Port <= 0 || p.Port > 65535 {
				continue
			}
			pr := strings.ToLower(strings.TrimSpace(p.Proto))
			if pr != "udp" && pr != "both" {
				pr = "tcp"
			}
			p.Proto = pr
			p.IPFamily = protocol.NormalizeIPFamily(p.IPFamily)
			if p.PortEnd > 0 {
				if p.PortEnd < p.Port || p.PortEnd > 65535 {
					http.Error(w, fmt.Sprintf("端口段无效：%d-%d", p.Port, p.PortEnd), http.StatusBadRequest)
					return
				}
				if p.PortEnd == p.Port {
					p.PortEnd = 0
				}
			}
			p.Action = "accept"
			p.AllowIPs = ""
			p.Source = "manual"
			p.Remark = strings.TrimSpace(p.Remark)
			merged = append(merged, p)
		}
		fp.StrictExemptPorts = merged
		if err := s.store.SaveFirewallPolicy(*fp); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if fp.TakeoverEnabled && fp.StrictWhitelist {
			_ = s.hub.PushFirewallNode(nodeID, false)
		}
		resp := *fp
		resp.PublicPorts = s.hub.EffectiveFirewallPorts(nodeID, fp.PublicPorts)
		resp.StrictExemptPorts = s.hub.EffectiveStrictExemptPorts(nodeID, fp.StrictExemptPorts)
		writeJSON(w, http.StatusOK, resp)

	case "preflight":
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		spec := s.hub.buildFirewallAgentConfig(nodeID, false)
		if spec == nil {
			http.Error(w, "firewall policy not found", http.StatusNotFound)
			return
		}
		spec.TakeoverEnabled = true
		rawSpec, _ := json.Marshal(spec)
		rpcResp, rErr := s.hub.SendRPC(r.Context(), nodeID, protocol.RPCRequestPayload{
			Service: "firewall",
			Method:  "preflight",
			Params:  map[string]string{"config_json": string(rawSpec)},
		})
		if rErr != nil {
			writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": "节点离线或预检超时: " + rErr.Error()})
			return
		}
		if !rpcResp.OK {
			writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": rpcResp.Error})
			return
		}
		decoded, _ := base64.StdEncoding.DecodeString(rpcResp.BodyBase64)
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(decoded)

	case "commit":
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		rev := fp.AppliedRevision
		if rt := s.hub.NodeRuntime(nodeID); rt.Firewall != nil && rt.Firewall.AppliedRevision > 0 {
			rev = rt.Firewall.AppliedRevision
		}
		if err := s.hub.SendCommand(nodeID, protocol.CommandPayload{
			Action: protocol.CmdFirewallCommit,
			Params: map[string]string{"revision": strconv.FormatInt(rev, 10)},
		}); err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		fp.State = "active"
		_ = s.store.SaveFirewallPolicy(*fp)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "state": "active", "revision": rev})

	case "rollback":
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		_ = s.hub.SendCommand(nodeID, protocol.CommandPayload{Action: protocol.CmdFirewallRollback})
		fp.TakeoverEnabled = false
		fp.StrictWhitelist = false
		fp.State = "rolled_back"
		_ = s.store.SaveFirewallPolicy(*fp)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "state": "rolled_back"})

	default:
		http.NotFound(w, r)
	}
}

func (s *Server) handleFirewallWhitelist(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		wl, err := s.store.ListFirewallWhitelist("")
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, wl)
	case http.MethodPost:
		var req struct {
			Scope       string `json:"scope"`
			CIDR        string `json:"cidr"`
			Remark      string `json:"remark"`
			IsProtected bool   `json:"is_protected"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.CIDR) == "" {
			http.Error(w, "cidr required", http.StatusBadRequest)
			return
		}
		rawVal := strings.TrimSpace(req.CIDR)
		if domain, isDDNS := IsDDNSDomain(rawVal); isDDNS {
			remark := strings.TrimSpace(req.Remark)
			if remark == "" {
				remark = "DDNS 动态域名白名单"
			}
			if err := s.store.AddFirewallWhitelistEx(req.Scope, domain, remark, req.IsProtected, "ddns", nil); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			// Immediately resolve the newly added DDNS domain so it takes effect right away
			s.ResolveWhitelistDDNSNow(r.Context())
			wl, _ := s.store.ListFirewallWhitelist("")
			var resolvedIPs []string
			var lastErr string
			for _, item := range wl {
				if item.CIDR == domain && (item.Scope == req.Scope || (req.Scope == "" && item.Scope == "global")) {
					resolvedIPs = item.ResolvedIPs
					lastErr = item.LastError
					break
				}
			}
			if len(resolvedIPs) > 0 && (req.Scope == "" || req.Scope == "global") {
				s.purgeConflictingBlacklistForCIDRs(resolvedIPs)
			}
			s.refreshGuardDynamicWhitelist()
			s.hub.BroadcastMeshWhitelist()
			writeJSON(w, http.StatusOK, map[string]any{
				"ok":           true,
				"entry_type":   "ddns",
				"domain":       domain,
				"resolved_ips": resolvedIPs,
				"last_error":   lastErr,
			})
			return
		}
		norm, err := security.NormalizeIPOrCIDR(rawVal)
		if err != nil {
			http.Error(w, "请输入有效的 IP、CIDR 网段或 DDNS 域名（如 home.example.com）", http.StatusBadRequest)
			return
		}
		if err := s.store.AddFirewallWhitelistEx(req.Scope, norm, req.Remark, req.IsProtected, "static", nil); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if req.Scope == "" || req.Scope == "global" {
			s.purgeConflictingBlacklistForCIDRs([]string{norm})
			if s.guard != nil {
				s.guard.SyncWhitelistFromFirewall("add", norm, req.Remark)
			}
		}
		s.hub.BroadcastMeshWhitelist()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "entry_type": "static", "cidr": norm})
	case http.MethodPut, http.MethodPatch:
		var req struct {
			ID         int64   `json:"id"`
			Permanent  *bool   `json:"permanent"`
			TTLHours   *int    `json:"ttl_hours"`
			TTLMinutes *int    `json:"ttl_minutes"`
			Remark     *string `json:"remark"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		if req.ID <= 0 {
			req.ID, _ = strconv.ParseInt(r.URL.Query().Get("id"), 10, 64)
		}
		if req.ID <= 0 {
			http.Error(w, "id required", http.StatusBadRequest)
			return
		}
		updateExpiry := false
		var expiresAt *time.Time
		now := time.Now().UTC()
		switch {
		case req.Permanent != nil && *req.Permanent:
			updateExpiry = true
			expiresAt = nil
		case req.TTLMinutes != nil:
			updateExpiry = true
			if *req.TTLMinutes <= 0 {
				expiresAt = nil
			} else {
				mins := *req.TTLMinutes
				if mins > 525600 {
					mins = 525600
				}
				t := now.Add(time.Duration(mins) * time.Minute)
				expiresAt = &t
			}
		case req.TTLHours != nil:
			updateExpiry = true
			if *req.TTLHours <= 0 {
				expiresAt = nil
			} else {
				hrs := *req.TTLHours
				if hrs > 8760 {
					hrs = 8760
				}
				t := now.Add(time.Duration(hrs) * time.Hour)
				expiresAt = &t
			}
		}
		var remarkPtr *string
		if req.Remark != nil {
			trimmed := strings.TrimSpace(*req.Remark)
			if len([]rune(trimmed)) > 120 {
				trimmed = string([]rune(trimmed)[:120])
			}
			remarkPtr = &trimmed
		}
		if !updateExpiry && remarkPtr == nil {
			http.Error(w, "请指定要修改的剩余时长或备注", http.StatusBadRequest)
			return
		}
		rec, found, err := s.store.UpdateFirewallWhitelistMeta(req.ID, updateExpiry, expiresAt, remarkPtr)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if !found {
			http.Error(w, "白名单记录不存在", http.StatusNotFound)
			return
		}
		if remarkPtr != nil && (rec.Scope == "" || rec.Scope == "global") && (rec.EntryType == "" || rec.EntryType == "static") && s.guard != nil {
			s.guard.SyncWhitelistFromFirewall("add", rec.CIDR, rec.Remark)
		}
		s.refreshGuardDynamicWhitelist()
		if s.hub != nil {
			s.hub.BroadcastMeshWhitelist()
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "item": rec})
	case http.MethodDelete:
		id, _ := strconv.ParseInt(r.URL.Query().Get("id"), 10, 64)
		if id <= 0 {
			http.Error(w, "id required", http.StatusBadRequest)
			return
		}
		rec, recErr := s.store.GetFirewallWhitelistByID(id)
		_ = s.store.RemoveFirewallWhitelist(id)
		if recErr == nil && (rec.Scope == "" || rec.Scope == "global") && s.guard != nil {
			if rec.EntryType == "" || rec.EntryType == "static" {
				s.guard.SyncWhitelistFromFirewall("remove", rec.CIDR, "")
			} else {
				s.refreshGuardDynamicWhitelist()
			}
		}
		s.hub.BroadcastMeshWhitelist()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleFirewallBlacklist(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		q := strings.TrimSpace(r.URL.Query().Get("q"))
		group := strings.TrimSpace(r.URL.Query().Get("group"))
		reason := strings.TrimSpace(r.URL.Query().Get("reason"))
		page, _ := strconv.Atoi(r.URL.Query().Get("page"))
		pageSize, _ := strconv.Atoi(r.URL.Query().Get("page_size"))
		if page < 1 {
			page = 1
		}
		if pageSize <= 0 {
			pageSize = 50
		}
		bl, total, ver, err := s.store.QueryFirewallBlacklistGrouped(q, group, reason, page, pageSize, true)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		gst, _ := s.store.FirewallBlacklistGroupedStats(true)
		if gst == nil {
			gst = &storage.BlacklistGroupedStats{
				ByReason: map[string]int{},
				Auto:     storage.BlacklistGroupStats{ByReason: map[string]int{}},
				Manual:   storage.BlacklistGroupStats{ByReason: map[string]int{}},
			}
		}
		archTotal, _ := s.store.CountFirewallBlacklistArchive()
		writeJSON(w, http.StatusOK, map[string]any{
			"version": ver, "total": total, "page": page, "page_size": pageSize, "group": group, "items": bl,
			"stats": gst, "archive_total": archTotal,
		})
	case http.MethodPost:
		var req struct {
			CIDR     string `json:"cidr"`
			Reason   string `json:"reason"`
			TTLHours int    `json:"ttl_hours"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.CIDR) == "" {
			http.Error(w, "cidr required", http.StatusBadRequest)
			return
		}
		cidr := strings.TrimSpace(req.CIDR)
		if s.hub.correlator.IsProtected(cidr, s.cfg.Firewall.ProtectedCIDRs) {
			http.Error(w, "该 IP/网段属于保护池（内网/中枢/在线节点/受保护白名单），禁止封禁", http.StatusBadRequest)
			return
		}
		var exp *time.Time
		var ttlSec int64
		if req.TTLHours > 0 {
			t := time.Now().UTC().Add(time.Duration(req.TTLHours) * time.Hour)
			exp = &t
			ttlSec = int64(req.TTLHours) * 3600
		}
		reason := strings.TrimSpace(req.Reason)
		if reason == "" {
			reason = "manual"
		}
		var removed []string
		if strings.Contains(cidr, "/") {
			removed, _ = s.store.DeleteFirewallBlacklistCoveredBy(cidr)
		}
		ver, err := s.store.UpsertFirewallBlacklist(cidr, reason, "master", exp)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if s.guard != nil { s.guard.SyncBanFromFirewall(cidr, "防火墙手动拉黑："+reason, req.TTLHours*60, req.TTLHours <= 0) }
		s.refreshGuardFirewallMemory()
		s.hub.BroadcastBlacklistDiff(protocol.BlacklistDiffPayload{
			Version: ver,
			Add:     []protocol.BlacklistEntry{{CIDR: cidr, TTLSec: ttlSec, ExpiresAt: exp, Reason: reason}},
			Remove:  removed,
		})
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "version": ver})
	case http.MethodDelete:
		cidr := strings.TrimSpace(r.URL.Query().Get("cidr"))
		if cidr == "" {
			http.Error(w, "cidr required", http.StatusBadRequest)
			return
		}
		ver, err := s.store.RemoveFirewallBlacklist(cidr)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if s.guard != nil { s.guard.SyncUnbanFromFirewall(cidr) }
		s.hub.BroadcastBlacklistDiff(protocol.BlacklistDiffPayload{
			Version: ver,
			Remove:  []string{cidr},
		})
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "version": ver})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleFirewallEvents(w http.ResponseWriter, r *http.Request) {
	nodeID := strings.TrimSpace(r.URL.Query().Get("node_id"))
	cat := strings.TrimSpace(r.URL.Query().Get("category"))
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	pageSize, _ := strconv.Atoi(r.URL.Query().Get("page_size"))
	if pageSize <= 0 {
		pageSize, _ = strconv.Atoi(r.URL.Query().Get("limit"))
	}
	if page < 1 {
		page = 1
	}
	if pageSize <= 0 {
		pageSize = 50
	}
	events, total, stats, err := s.store.QueryFirewallEvents(nodeID, cat, q, page, pageSize)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"items":     events,
		"total":     total,
		"page":      page,
		"page_size": pageSize,
		"stats":     stats,
	})
}


func (s *Server) handleFirewallEventsBatch(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Action   string `json:"action"` // ban_7d | ban_perm | ban_24 | whitelist
		NodeID   string `json:"node_id"`
		Category string `json:"category"`
		Query    string `json:"q"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	ips, err := s.store.QueryFirewallEventUniqueIPs(req.NodeID, req.Category, req.Query)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if req.Action == "whitelist" {
		added := 0
		for _, ip := range ips {
			if err := s.store.AddFirewallWhitelist("global", ip, "威胁日志全选加白", true); err == nil {
				added++
				if s.guard != nil {
					s.guard.SyncWhitelistFromFirewall("add", ip, "威胁日志全选加白")
				}
			}
		}
		s.hub.BroadcastMeshWhitelist()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "count": added})
		return
	}
	targets := make([]string, 0, len(ips))
	for _, raw := range ips {
		if req.Action == "ban_24" {
			if a, err := netip.ParseAddr(strings.TrimSpace(raw)); err == nil && a.Unmap().Is4() {
				targets = append(targets, netip.PrefixFrom(a.Unmap(), 24).Masked().String())
			}
			continue
		}
		targets = append(targets, raw)
	}
	prot := s.hub.protectedCIDRs()
	valid, skippedProt, _ := parseBulkCIDRText(strings.Join(targets, "\n"), func(c string) bool {
		return s.hub.correlator.IsProtected(c, prot)
	})
	var exp *time.Time
	reason := "manual"
	if req.Action == "ban_7d" {
		t := time.Now().UTC().Add(168 * time.Hour)
		exp = &t
	} else if req.Action == "ban_24" {
		t := time.Now().UTC().Add(168 * time.Hour)
		exp = &t
		reason = "cblock_auto"
	}
	imported, ver, err := s.store.BatchUpsertFirewallBlacklist(valid, reason, "master", exp)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.hub.PushAllFirewallNodes()
	s.refreshGuardFirewallMemory()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "imported": imported, "skipped_protected": skippedProt, "version": ver})
}

// --- One-Click Proxy Protocols Handlers ---

func (s *Server) handleProxyCatalog(w http.ResponseWriter, r *http.Request) {
	base := s.resolvePublicBaseURL(r)
	subBase := fmt.Sprintf("%s/api/proxy/subscription/%s", strings.TrimRight(base, "/"), s.subToken)
	writeJSON(w, http.StatusOK, map[string]any{
		"protocols": proxydeploy.Catalog(),
		"sub_urls": map[string]string{
			"base64": subBase + "?format=base64",
			"clash":  subBase + "?format=clash",
			"raw":    subBase + "?format=raw",
		},
	})
}

func (s *Server) handleProxyNodeRoutes(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/proxy/nodes/")
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		http.NotFound(w, r)
		return
	}
	nodeID := parts[0]

	if len(parts) == 1 && r.Method == http.MethodGet {
		node, err := s.store.GetNodeByID(s.cfg.TenantID, nodeID)
		if err != nil {
			http.Error(w, "node not found", http.StatusNotFound)
			return
		}
		natCfg := s.loadNodeNATConfig(nodeID)
		inbs, _ := s.store.ListProxyInbounds(nodeID)
		byProto := make(map[string]storage.ProxyInboundRecord, len(inbs))
		parsedSpecs := make(map[string]map[string]any, len(inbs))
		effectiveEndpoints := make(map[string]ResolvedProxyEndpoint, len(inbs))
		for _, inb := range inbs {
			ep := s.resolveProxyInboundEndpoint(*node, inb.ListenPort, inb.Protocol)
			effectiveEndpoints[inb.Protocol] = ep
			if spec, pErr := proxydeploy.ParseInboundSpec(inb.ConfigJSON); pErr == nil {
				if inb.Enabled && inb.ListenPort > 0 {
					host := ep.Host
					if host == "" {
						host = "YOUR_SERVER_IP"
					}
					if liveURI := proxydeploy.BuildShareURIWithPort(spec, node.Alias, host, ep.Port); liveURI != "" {
						inb.ShareURI = liveURI
					}
				}
				parsedSpecs[inb.Protocol] = map[string]any{
					"sni":                     spec.SNI,
					"fingerprint":             spec.Fingerprint,
					"method":                  spec.Method,
					"ws_path":                 spec.WSPath,
					"ws_host":                 spec.WSHost,
					"tls_enabled":             spec.TLSEnabled,
					"ignore_client_bandwidth": spec.EffectiveIgnoreClientBandwidth(),
					"up_mbps":                 spec.UpMbps,
					"down_mbps":               spec.DownMbps,
					"masquerade":              spec.Masquerade,
					"obfs_password":           spec.ObfsPassword,
					"congestion_control":      spec.CongestionControl,
					"cert_id":                 spec.CertID,
					"cert_trusted":            spec.CertTrusted,
				}
			}
			byProto[inb.Protocol] = inb
		}
		type proxyCertSummary struct {
			ID      string `json:"id"`
			Name    string `json:"name"`
			Domains string `json:"domains"`
		}
		var siteCerts []proxyCertSummary
		if certs, cErr := s.store.ListSiteCerts(); cErr == nil {
			for _, c := range certs {
				if strings.TrimSpace(c.CertPEM) == "" || strings.TrimSpace(c.KeyPEM) == "" {
					continue
				}
				siteCerts = append(siteCerts, proxyCertSummary{
					ID:      c.ID,
					Name:    c.Name,
					Domains: c.Domains,
				})
			}
		}
		defaultEp := s.resolveProxyInboundEndpoint(*node, 0, "")
		fp, _ := s.store.GetFirewallPolicy(nodeID)
		fwTakeover := fp != nil && fp.TakeoverEnabled
		fwStrict := fp != nil && fp.StrictWhitelist
		var pubPorts, strictPorts []protocol.FirewallPortRule
		if fp != nil {
			pubPorts = s.hub.EffectiveFirewallPorts(nodeID, fp.PublicPorts)
			strictPorts = s.hub.EffectiveStrictExemptPorts(nodeID, fp.StrictExemptPorts)
		} else {
			pubPorts = s.hub.EffectiveFirewallPorts(nodeID, nil)
		}
		var warpCfg *proxydeploy.WARPConfig
		if wRaw, ok, _ := s.store.GetKV("node_proxy_warp:" + nodeID); ok && strings.TrimSpace(wRaw) != "" {
			if parsed, wErr := proxydeploy.ParseWARPConfig([]byte(wRaw)); wErr == nil {
				warpCfg = parsed
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"strict_exempt_ports": strictPorts,
			"node_id":             nodeID,
			"alias":               node.Alias,
			"status":              node.Status,
			"protected_lock":      node.ProtectedLock,
			"public_ipv4":         node.PublicIPv4,
			"public_ipv6":         node.PublicIPv6,
			"ssh_port":            node.SSHPort,
			"sys_metrics":         node.SysMetrics,
			"nat_port_range":      natCfg.Summary(),
			"nat_config":          natCfg,
			"effective_host":      defaultEp.Host,
			"effective_endpoints": effectiveEndpoints,
			"firewall_takeover":   fwTakeover,
			"firewall_strict":     fwStrict,
			"public_ports":        pubPorts,
			"inbounds":            byProto,
			"parsed_specs":        parsedSpecs,
			"site_certs":          siteCerts,
			"warp":                warpCfg.RedactedForAPI(),
			"ip_health":           buildIPHealthSummary(node.Profiles, s.cfg.AlertRules.RiskScoreHigh),
			"proxy_runtime":       s.hub.NodeRuntime(nodeID).Proxy,
		})
		return
	}

	if len(parts) == 2 && parts[1] == "check-port" && r.Method == http.MethodGet {
		s.handleProxyCheckPort(w, r, nodeID)
		return
	}

	if len(parts) == 2 && parts[1] == "uninstall" && r.Method == http.MethodPost {
		if _, ok := s.checkProtectedLock(w, nodeID); !ok {
			return
		}
		if inbs, err := s.store.ListProxyInbounds(nodeID); err == nil {
			for _, inb := range inbs {
				if inb.Enabled {
					inb.Enabled = false
					_ = s.store.UpsertProxyInbound(inb)
				}
			}
		}
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		defer cancel()
		if _, err := s.callNodeJSONRPC(ctx, nodeID, "proxy", "uninstall", nil); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		if fp, err := s.store.GetFirewallPolicy(nodeID); err == nil && fp != nil && fp.TakeoverEnabled {
			go func() { _ = s.hub.PushFirewallNode(nodeID, false) }()
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		return
	}

	if len(parts) == 2 && parts[1] == "warp" && (r.Method == http.MethodPost || r.Method == http.MethodPut) {
		if _, ok := s.checkProtectedLock(w, nodeID); !ok {
			return
		}
		var req struct {
			Action        string   `json:"action"` // register | save | clear
			Enabled       *bool    `json:"enabled"`
			Mode          string   `json:"mode"`
			Endpoint      string   `json:"endpoint"`
			CustomDomains []string `json:"custom_domains"`
			ImportJSON    string   `json:"import_json"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		kvKey := "node_proxy_warp:" + nodeID
		var cur *proxydeploy.WARPConfig
		if raw, ok, _ := s.store.GetKV(kvKey); ok && strings.TrimSpace(raw) != "" {
			cur, _ = proxydeploy.ParseWARPConfig([]byte(raw))
		}

		action := strings.ToLower(strings.TrimSpace(req.Action))
		if action == "" {
			action = "save"
		}

		switch action {
		case "clear":
			_ = s.store.SetKV(kvKey, "")
			_ = s.hub.PushProxyNode(nodeID)
			writeJSON(w, http.StatusOK, map[string]any{
				"ok":   true,
				"warp": (*proxydeploy.WARPConfig)(nil).RedactedForAPI(),
			})
			return

		case "register":
			rCtx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
			fresh, rErr := proxydeploy.RegisterWARPAccount(rCtx)
			cancel()
			if rErr != nil {
				http.Error(w, "申请 Cloudflare WARP 失败: "+rErr.Error(), http.StatusBadGateway)
				return
			}
			if strings.TrimSpace(req.Mode) != "" {
				fresh.Mode = proxydeploy.NormalizeWARPMode(req.Mode)
			} else if cur != nil && cur.Mode != "" && cur.Mode != proxydeploy.WARPModeOff {
				fresh.Mode = cur.Mode
			}
			if req.Enabled != nil {
				fresh.Enabled = *req.Enabled
			}
			if strings.TrimSpace(req.Endpoint) != "" {
				fresh.Endpoint = strings.TrimSpace(req.Endpoint)
			}
			if len(req.CustomDomains) > 0 {
				fresh.CustomDomains = req.CustomDomains
			} else if cur != nil && len(cur.CustomDomains) > 0 {
				fresh.CustomDomains = cur.CustomDomains
			}
			fresh.Normalize()
			rawBytes, _ := json.Marshal(fresh)
			if err := s.store.SetKV(kvKey, string(rawBytes)); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			_ = s.hub.PushProxyNode(nodeID)
			writeJSON(w, http.StatusOK, map[string]any{
				"ok":   true,
				"warp": fresh.RedactedForAPI(),
			})
			return

		default: // save (and optional JSON import)
			if cur == nil {
				cur = &proxydeploy.WARPConfig{Mode: proxydeploy.WARPModeAIMedia}
			}
			if strings.TrimSpace(req.ImportJSON) != "" {
				imp, iErr := proxydeploy.ParseWARPImportJSON(req.ImportJSON)
				if iErr != nil {
					http.Error(w, "导入 WARP 凭证失败: "+iErr.Error(), http.StatusBadRequest)
					return
				}
				cur.PrivateKey = imp.PrivateKey
				cur.PeerPublicKey = imp.PeerPublicKey
				cur.AddressV4 = imp.AddressV4
				cur.AddressV6 = imp.AddressV6
				cur.Reserved = imp.Reserved
				if imp.Endpoint != "" {
					cur.Endpoint = imp.Endpoint
				}
				cur.UpdatedAt = imp.UpdatedAt
			}
			if strings.TrimSpace(req.Mode) != "" {
				cur.Mode = proxydeploy.NormalizeWARPMode(req.Mode)
			}
			if req.Enabled != nil {
				cur.Enabled = *req.Enabled
			}
			if strings.TrimSpace(req.Endpoint) != "" {
				cur.Endpoint = strings.TrimSpace(req.Endpoint)
			}
			if req.CustomDomains != nil {
				cur.CustomDomains = req.CustomDomains
			}
			cur.Normalize()
			if cur.Enabled && !cur.IsConfigured() {
				http.Error(w, "尚未配置 WARP 凭证：请先点击「一键申请免费 WARP」或导入已有凭证", http.StatusBadRequest)
				return
			}
			rawBytes, _ := json.Marshal(cur)
			if err := s.store.SetKV(kvKey, string(rawBytes)); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			_ = s.hub.PushProxyNode(nodeID)
			writeJSON(w, http.StatusOK, map[string]any{
				"ok":   true,
				"warp": cur.RedactedForAPI(),
			})
			return
		}
	}

	if len(parts) == 2 && parts[1] == "env" && (r.Method == http.MethodPut || r.Method == http.MethodPost) {
		var req struct {
			NATConfig    *NATConfig `json:"nat_config"`
			NATPortRange *string    `json:"nat_port_range"`
			EntryMode    *string    `json:"entry_mode"`
			EntryHost    *string    `json:"entry_host"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		var targetCfg NATConfig
		if req.NATConfig != nil {
			targetCfg = *req.NATConfig
		} else {
			targetCfg = s.loadNodeNATConfig(nodeID)
			if req.EntryMode != nil {
				targetCfg.EntryMode = *req.EntryMode
			}
			if req.EntryHost != nil {
				targetCfg.EntryHost = *req.EntryHost
			}
			if req.NATPortRange != nil {
				rules, pErr := ParseNATPortExpr(*req.NATPortRange)
				if pErr != nil {
					http.Error(w, pErr.Error(), http.StatusBadRequest)
					return
				}
				targetCfg.Rules = rules
			}
		}
		saved, err := s.saveNodeNATConfig(nodeID, targetCfg)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		refreshed := s.refreshNodeProxyShareURIs(nodeID)
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":                 true,
			"nat_port_range":     saved.Summary(),
			"nat_config":         saved,
			"refreshed_inbounds": refreshed,
		})
		return
	}

	if len(parts) == 2 && parts[1] == "toggle" && (r.Method == http.MethodPost || r.Method == http.MethodPut) {
		node, ok := s.checkProtectedLock(w, nodeID)
		if !ok {
			return
		}
		var req struct {
			Protocol              string  `json:"protocol"`
			Enabled               bool    `json:"enabled"`
			Port                  int     `json:"port"`
			SNI                   string  `json:"sni"`
			Fingerprint           string  `json:"fingerprint"`
			Method                string  `json:"method"`
			WSPath                string  `json:"ws_path"`
			WSHost                *string `json:"ws_host"`
			TLSEnabled            *bool   `json:"tls_enabled"`
			IgnoreClientBandwidth *bool   `json:"ignore_client_bandwidth"`
			UpMbps                *int    `json:"up_mbps"`
			DownMbps              *int    `json:"down_mbps"`
			Masquerade            *string `json:"masquerade"`
			ObfsPassword          *string `json:"obfs_password"`
			CongestionControl     string  `json:"congestion_control"`
			CertID                *string `json:"cert_id"`
			Regenerate            bool    `json:"regenerate"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.Protocol) == "" {
			http.Error(w, "protocol required", http.StatusBadRequest)
			return
		}

		epPreview := s.resolveProxyInboundEndpoint(*node, req.Port, req.Protocol)
		host := epPreview.Host
		if host == "" {
			host = "YOUR_SERVER_IP"
		}

		opts := proxydeploy.InboundOptions{
			Port:                  req.Port,
			SNI:                   strings.TrimSpace(req.SNI),
			Fingerprint:           strings.TrimSpace(req.Fingerprint),
			Method:                strings.TrimSpace(req.Method),
			WSPath:                strings.TrimSpace(req.WSPath),
			TLSEnabled:            req.TLSEnabled,
			IgnoreClientBandwidth: req.IgnoreClientBandwidth,
			UpMbps:                req.UpMbps,
			DownMbps:              req.DownMbps,
			Masquerade:            req.Masquerade,
			ObfsPassword:          req.ObfsPassword,
			CongestionControl:     strings.TrimSpace(req.CongestionControl),
		}
		if req.WSHost != nil {
			opts.WSHost = strings.TrimSpace(*req.WSHost)
		}

		existing, err := s.store.GetProxyInbound(nodeID, req.Protocol)
		var prevSpec proxydeploy.InboundSpec
		hasPrevSpec := false
		if err == nil && existing != nil {
			if ps, pErr := proxydeploy.ParseInboundSpec(existing.ConfigJSON); pErr == nil {
				prevSpec = ps
				hasPrevSpec = true
			}
		}

		if req.Enabled {
			if hasPrevSpec && req.WSHost == nil {
				opts.WSHost = prevSpec.WSHost
			}
			// Resolve shared certificate selection (nil = keep previous, "" = self-signed, non-empty = load cert from library)
			effectiveCertID := ""
			if req.CertID != nil {
				effectiveCertID = strings.TrimSpace(*req.CertID)
			} else if hasPrevSpec {
				effectiveCertID = prevSpec.CertID
			}
			if effectiveCertID != "" {
				certRec, cErr := s.store.GetSiteCert(effectiveCertID)
				if cErr != nil || strings.TrimSpace(certRec.CertPEM) == "" || strings.TrimSpace(certRec.KeyPEM) == "" {
					http.Error(w, "所选证书不存在或缺少公钥/私钥内容", http.StatusBadRequest)
					return
				}
				opts.CertID = certRec.ID
				opts.CertPEM = certRec.CertPEM
				opts.KeyPEM = certRec.KeyPEM
				opts.CertTrusted = true
				if opts.SNI == "" && (!hasPrevSpec || prevSpec.SNI == "" || prevSpec.SNI == proxydeploy.DefaultTLSFakeSNI) {
					if derived := deriveSNIFromCertDomains(certRec.Domains, req.Protocol); derived != "" {
						opts.SNI = derived
					}
				}
			}
		}

		var rec storage.ProxyInboundRecord
		if req.Enabled {
			var spec proxydeploy.InboundSpec
			var uri string
			var gErr error
			if !hasPrevSpec || req.Regenerate {
				// Preserve port & non-secret settings when regenerating credentials unless overridden
				if hasPrevSpec && req.Regenerate {
					if opts.Port <= 0 {
						opts.Port = prevSpec.ListenPort
					}
					if opts.SNI == "" {
						opts.SNI = prevSpec.SNI
					}
					if opts.Fingerprint == "" {
						opts.Fingerprint = prevSpec.Fingerprint
					}
					if opts.Method == "" {
						opts.Method = prevSpec.Method
					}
					if opts.WSPath == "" {
						opts.WSPath = prevSpec.WSPath
					}
					if opts.TLSEnabled == nil {
						v := prevSpec.TLSEnabled
						opts.TLSEnabled = &v
					}
					if opts.IgnoreClientBandwidth == nil && prevSpec.IgnoreClientBandwidth != nil {
						v := *prevSpec.IgnoreClientBandwidth
						opts.IgnoreClientBandwidth = &v
					}
					if opts.UpMbps == nil && prevSpec.UpMbps > 0 {
						v := prevSpec.UpMbps
						opts.UpMbps = &v
					}
					if opts.DownMbps == nil && prevSpec.DownMbps > 0 {
						v := prevSpec.DownMbps
						opts.DownMbps = &v
					}
					if opts.Masquerade == nil && prevSpec.Masquerade != "" {
						v := prevSpec.Masquerade
						opts.Masquerade = &v
					}
					if opts.ObfsPassword == nil && prevSpec.ObfsPassword != "" {
						v := prevSpec.ObfsPassword
						opts.ObfsPassword = &v
					}
					if opts.CongestionControl == "" {
						opts.CongestionControl = prevSpec.CongestionControl
					}
				}
				spec, uri, gErr = proxydeploy.GenerateInboundWithOptions(nodeID, node.Alias, host, req.Protocol, opts)
			} else {
				// Preserve existing UUID/Password/Reality keys while applying updated port/protocol options
				spec, uri, gErr = proxydeploy.ApplyInboundOptions(prevSpec, node.Alias, host, opts)
			}
			if gErr != nil {
				http.Error(w, gErr.Error(), http.StatusBadRequest)
				return
			}
			epFinal := s.resolveProxyInboundEndpoint(*node, spec.ListenPort, req.Protocol)
			finalHost := epFinal.Host
			if finalHost == "" {
				finalHost = "YOUR_SERVER_IP"
			}
			uri = proxydeploy.BuildShareURIWithPort(spec, node.Alias, finalHost, epFinal.Port)
			rec = storage.ProxyInboundRecord{
				ID:         fmt.Sprintf("%s:%s", nodeID, req.Protocol),
				NodeID:     nodeID,
				Protocol:   req.Protocol,
				Tag:        spec.Tag,
				ListenPort: spec.ListenPort,
				ConfigJSON: proxydeploy.MarshalSpecJSON(spec),
				ShareURI:   uri,
				Enabled:    true,
			}
		} else {
			if err == nil {
				rec = *existing
			} else {
				rec = storage.ProxyInboundRecord{
					ID:       fmt.Sprintf("%s:%s", nodeID, req.Protocol),
					NodeID:   nodeID,
					Protocol: req.Protocol,
					Tag:      fmt.Sprintf("%s-%s", nodeID, req.Protocol),
				}
			}
			rec.Enabled = false
		}

		if err := s.store.UpsertProxyInbound(rec); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		// Sync public_ports on firewall_policies automatically!
		s.syncProxyFirewallPorts(nodeID)
		_ = s.hub.PushProxyNode(nodeID)
		writeJSON(w, http.StatusOK, rec)
		return
	}
	http.NotFound(w, r)
}

func deriveSNIFromCertDomains(domainsRaw, proto string) string {
	parts := strings.FieldsFunc(domainsRaw, func(r rune) bool {
		return r == ',' || r == ';' || r == ' ' || r == '\n' || r == '\r'
	})
	var wildcardBase string
	for _, p := range parts {
		d := strings.TrimSpace(strings.ToLower(p))
		if d == "" {
			continue
		}
		if !strings.HasPrefix(d, "*.") {
			return d
		}
		if wildcardBase == "" {
			wildcardBase = strings.TrimPrefix(d, "*.")
		}
	}
	if wildcardBase != "" {
		sub := "proxy"
		switch proto {
		case "hysteria2":
			sub = "hy2"
		case "tuic":
			sub = "tuic"
		case "trojan":
			sub = "tr"
		case "vmess_ws":
			sub = "ws"
		}
		return sub + "." + wildcardBase
	}
	return ""
}

func (s *Server) syncProxyFirewallPorts(nodeID string) {
	fp, err := s.store.GetFirewallPolicy(nodeID)
	if err != nil {
		return
	}
	var kept []protocol.FirewallPortRule
	for _, p := range fp.PublicPorts {
		if p.Source != "proxy" {
			kept = append(kept, p)
		}
	}
	inbs, _ := s.store.ListProxyInbounds(nodeID)
	for _, inb := range inbs {
		if !inb.Enabled || inb.ListenPort <= 0 {
			continue
		}
		kept = append(kept, protocol.FirewallPortRule{
			Proto:  proxydeploy.TransportForProtocol(inb.Protocol),
			Port:   inb.ListenPort,
			Action: "accept",
			Source: "proxy",
			Remark: inb.Protocol,
		})
	}
	fp.PublicPorts = kept
	_ = s.store.SaveFirewallPolicy(*fp)
	if fp.TakeoverEnabled {
		_ = s.hub.PushFirewallNode(nodeID, false)
	}
}

func (s *Server) handleProxySubscription(w http.ResponseWriter, r *http.Request) {
	tok := strings.TrimPrefix(r.URL.Path, "/api/proxy/subscription/")
	tok = strings.TrimSpace(strings.Split(tok, "/")[0])
	if tok == "" || subtle.ConstantTimeCompare([]byte(tok), []byte(s.subToken)) != 1 {
		if s.guard != nil {
			c := s.guard.ExtractClient(r)
			s.guard.RecordFailure(c, "api", r.Method, r.URL.Path, "订阅 Token 探测失败")
		}
		http.Error(w, "401 Invalid Subscription Token", http.StatusUnauthorized)
		return
	}
	nodes, _ := s.store.ListNodes(s.cfg.TenantID, "")
	nodeMap := make(map[string]storage.NodeRecord, len(nodes))
	for _, n := range nodes {
		nodeMap[n.ID] = n
	}
	inbs, _ := s.store.ListProxyInbounds("")
	excludeCN := r.URL.Query().Get("exclude_cn_locked") == "1" || strings.EqualFold(r.URL.Query().Get("exclude_cn_locked"), "true")
	maxRisk, _ := strconv.Atoi(strings.TrimSpace(r.URL.Query().Get("max_risk")))
	var items []proxydeploy.SubItem
	for _, inb := range inbs {
		if !inb.Enabled {
			continue
		}
		n := nodeMap[inb.NodeID]
		if excludeCN || maxRisk > 0 {
			if ih := buildIPHealthSummary(n.Profiles, s.cfg.AlertRules.RiskScoreHigh); ih != nil {
				if excludeCN && ih.CNLocked {
					continue
				}
				if maxRisk > 0 && ih.RiskScore > maxRisk {
					continue
				}
			}
		}
		ep := s.resolveProxyInboundEndpoint(n, inb.ListenPort, inb.Protocol)
		host := ep.Host
		if host == "" {
			continue
		}
		spec, err := proxydeploy.ParseInboundSpec(inb.ConfigJSON)
		if err != nil {
			continue
		}
		uri := proxydeploy.BuildShareURIWithPort(spec, n.Alias, host, ep.Port)
		items = append(items, proxydeploy.SubItem{
			NodeAlias:  n.Alias,
			ServerHost: host,
			ServerPort: ep.Port,
			Spec:       spec,
			ShareURI:   uri,
		})
	}
	format := r.URL.Query().Get("format")
	out := proxydeploy.RenderSubscription(items, format)
	if strings.EqualFold(format, "clash") || strings.EqualFold(format, "yaml") {
		w.Header().Set("Content-Type", "text/yaml; charset=utf-8")
	} else {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	}
	_, _ = w.Write([]byte(out))
}

// --- Multi-Machine Drive Handlers (WSS RPC) ---

func (s *Server) handleDriveNodes(w http.ResponseWriter, r *http.Request) {
	nodes, err := s.store.ListNodes(s.cfg.TenantID, "")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	insts, _ := s.store.ListDriveInstances()
	dMap := make(map[string]storage.DriveInstanceRecord, len(insts))
	for _, d := range insts {
		dMap[d.NodeID] = d
	}
	type item struct {
		NodeID        string `json:"node_id"`
		Alias         string `json:"alias"`
		NodeStatus    string `json:"node_status"`
		Enabled       bool   `json:"enabled"`
		RootDir       string `json:"root_dir"`
		WebDAVEnabled bool   `json:"webdav_enabled"`
		Status        string `json:"status"`
		DiskUsed      uint64 `json:"disk_used"`
		DiskTotal         uint64               `json:"disk_total"`
		FileCount         int                  `json:"file_count"`
		EffectiveRootDir  string               `json:"effective_root_dir,omitempty"`
		FallbackUsed      bool                 `json:"fallback_used,omitempty"`
		WebDAVOn          bool                 `json:"webdav_on"`
		WebDAVAddr        string               `json:"webdav_addr,omitempty"`
		WebDAVWaitingMesh bool                 `json:"webdav_waiting_mesh,omitempty"`
		LastErr           string               `json:"last_err,omitempty"`
		PrivilegeTier     string               `json:"privilege_tier,omitempty"`
		SysMetrics        *protocol.SysMetrics `json:"sys_metrics,omitempty"`
	}
	out := make([]item, 0)
	for _, n := range nodes {
		if n.NodeType == "proxy" {
			continue
		}
		d, ok := dMap[n.ID]
		root := d.RootDir
		if !ok || root == "" {
			root = "/srv/omnipulse-drive"
		}
		st := d.Status
		if st == "" {
			st = "stopped"
		}
		out = append(out, item{
			NodeID: n.ID, Alias: n.Alias, NodeStatus: n.Status,
			Enabled: d.Enabled, RootDir: root, WebDAVEnabled: d.WebDAVEnabled,
			Status: st, DiskUsed: d.DiskUsed, DiskTotal: d.DiskTotal, FileCount: d.FileCount,
			EffectiveRootDir: func() string { if rt := s.hub.NodeRuntime(n.ID); rt.Drive != nil && rt.Drive.RootDir != "" { return rt.Drive.RootDir }; return root }(),
			FallbackUsed: func() bool { if rt := s.hub.NodeRuntime(n.ID); rt.Drive != nil { return rt.Drive.FallbackUsed }; return false }(),
			WebDAVOn: func() bool { if rt := s.hub.NodeRuntime(n.ID); rt.Drive != nil { return rt.Drive.WebDAVOn }; return false }(),
			WebDAVAddr: func() string { if rt := s.hub.NodeRuntime(n.ID); rt.Drive != nil { return rt.Drive.WebDAVAddr }; return "" }(),
			WebDAVWaitingMesh: func() bool { if rt := s.hub.NodeRuntime(n.ID); rt.Drive != nil { return rt.Drive.WebDAVWaitingMesh }; return false }(),
			LastErr: func() string { if rt := s.hub.NodeRuntime(n.ID); rt.Drive != nil { return rt.Drive.LastErr }; return "" }(),
			PrivilegeTier: n.PrivilegeTier, SysMetrics: n.SysMetrics,
		})
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleDriveNodeToggle(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost && r.Method != http.MethodPut {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/api/drive/nodes/")
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	if len(parts) != 2 || (parts[1] != "toggle" && parts[1] != "config") {
		http.NotFound(w, r)
		return
	}
	nodeID := parts[0]
	node, err := s.store.GetNodeByID(s.cfg.TenantID, nodeID)
	if err != nil {
		http.Error(w, "node not found", http.StatusNotFound)
		return
	}
	var req struct {
		Enabled       bool   `json:"enabled"`
		RootDir       string `json:"root_dir"`
		WebDAVEnabled bool   `json:"webdav_enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	if strings.TrimSpace(req.RootDir) == "" {
		req.RootDir = "/srv/omnipulse-drive"
	}
	rec := storage.DriveInstanceRecord{
		NodeID: nodeID, Enabled: req.Enabled, RootDir: strings.TrimSpace(req.RootDir), WebDAVEnabled: req.WebDAVEnabled, Status: "stopped",
	}
	if req.Enabled {
		rec.Status = "running"
	}
	if err := s.store.UpsertDriveInstance(rec); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	caps := node.Capabilities
	caps.Drive = req.Enabled
	_ = s.store.SetNodeCapabilities(s.cfg.TenantID, nodeID, caps, node.ProtectedLock, "", node.SSHPort, node.SSHUser)
	_ = s.hub.PushDriveNode(nodeID)
	writeJSON(w, http.StatusOK, rec)
}

func (s *Server) handleDriveOps(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/drive/")
	parts := strings.SplitN(strings.Trim(rest, "/"), "/", 3)
	if len(parts) < 2 {
		http.NotFound(w, r)
		return
	}
	nodeID := parts[0]
	op := parts[1]
	if len(parts) == 3 {
		op = parts[1] + "/" + parts[2]
	}

	callRPC := func(method string, params map[string]string, body []byte) (protocol.RPCResponsePayload, bool) {
		var b64 string
		if len(body) > 0 {
			b64 = base64.StdEncoding.EncodeToString(body)
		}
		resp, err := s.hub.SendRPC(r.Context(), nodeID, protocol.RPCRequestPayload{
			Service: "drive", Method: method, Params: params, BodyBase64: b64,
		})
		if err != nil {
			writeJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": err.Error()})
			return resp, false
		}
		if !resp.OK {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": resp.Error})
			return resp, false
		}
		return resp, true
	}

	replyRPCJSON := func(resp protocol.RPCResponsePayload) {
		raw, err := base64.StdEncoding.DecodeString(resp.BodyBase64)
		if err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"ok": true})
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(raw)
	}

	switch op {
	case "list":
		if resp, ok := callRPC("list", map[string]string{"path": r.URL.Query().Get("path")}, nil); ok {
			replyRPCJSON(resp)
		}
	case "mkdir":
		var req struct{ Path string `json:"path"` }
		_ = json.NewDecoder(r.Body).Decode(&req)
		if resp, ok := callRPC("mkdir", map[string]string{"path": req.Path}, nil); ok {
			replyRPCJSON(resp)
		}
	case "text":
		if resp, ok := callRPC("read_text", map[string]string{"path": r.URL.Query().Get("path")}, nil); ok {
			replyRPCJSON(resp)
		}
	case "save-text":
		var req struct {
			Path    string `json:"path"`
			Content string `json:"content"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if resp, ok := callRPC("save_text", map[string]string{"path": req.Path}, []byte(req.Content)); ok {
			replyRPCJSON(resp)
		}
	case "create-speed":
		var req struct {
			Path       string `json:"path"`
			SizeMB     int    `json:"size_mb"`
			TTLMinutes int    `json:"ttl_minutes"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if resp, ok := callRPC("create_speed", map[string]string{
			"path":        req.Path,
			"size_mb":     strconv.Itoa(req.SizeMB),
			"ttl_minutes": strconv.Itoa(req.TTLMinutes),
		}, nil); ok {
			replyRPCJSON(resp)
		}
	case "upload":
		relPath := r.URL.Query().Get("path")
		overwrite := r.URL.Query().Get("overwrite")
		raw, err := io.ReadAll(io.LimitReader(r.Body, 20*1024*1024))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		const chunkSize = 512 * 1024
		var finalResp protocol.RPCResponsePayload
		if len(raw) == 0 {
			resp, ok := callRPC("upload_chunk", map[string]string{"path": relPath, "offset": "0", "overwrite": overwrite}, nil)
			if !ok {
				return
			}
			finalResp = resp
		} else {
			for off := 0; off < len(raw); off += chunkSize {
				end := off + chunkSize
				if end > len(raw) {
					end = len(raw)
				}
				resp, ok := callRPC("upload_chunk", map[string]string{
					"path":      relPath,
					"offset":    strconv.Itoa(off),
					"overwrite": overwrite,
				}, raw[off:end])
				if !ok {
					return
				}
				finalResp = resp
				// Use returned unique rel_path for subsequent chunks so we keep writing the same auto-renamed file!
				if body, dErr := base64.StdEncoding.DecodeString(resp.BodyBase64); dErr == nil {
					var obj map[string]string
					if json.Unmarshal(body, &obj) == nil && obj["rel_path"] != "" {
						relPath = obj["rel_path"]
					}
				}
			}
		}
		replyRPCJSON(finalResp)

	case "download":
		s.streamDriveFile(w, r, nodeID, r.URL.Query().Get("path"))
	case "rename":
		var req struct{ Src, Dst string }
		_ = json.NewDecoder(r.Body).Decode(&req)
		if resp, ok := callRPC("rename", map[string]string{"src": req.Src, "dst": req.Dst}, nil); ok {
			replyRPCJSON(resp)
		}
	case "copy":
		var req struct{ Src, Dst string }
		_ = json.NewDecoder(r.Body).Decode(&req)
		if resp, ok := callRPC("copy", map[string]string{"src": req.Src, "dst": req.Dst}, nil); ok {
			replyRPCJSON(resp)
		}
	case "move":
		var req struct{ Src, Dst string }
		_ = json.NewDecoder(r.Body).Decode(&req)
		if resp, ok := callRPC("move", map[string]string{"src": req.Src, "dst": req.Dst}, nil); ok {
			replyRPCJSON(resp)
		}
	case "delete":
		var req struct{ Path string `json:"path"` }
		_ = json.NewDecoder(r.Body).Decode(&req)
		if resp, ok := callRPC("delete", map[string]string{"path": req.Path}, nil); ok {
			replyRPCJSON(resp)
		}
	case "trash":
		if resp, ok := callRPC("trash_list", nil, nil); ok {
			replyRPCJSON(resp)
		}
	case "trash/restore":
		var req struct{ ID string `json:"id"` }
		_ = json.NewDecoder(r.Body).Decode(&req)
		if resp, ok := callRPC("trash_restore", map[string]string{"id": req.ID}, nil); ok {
			replyRPCJSON(resp)
		}
	case "trash/purge":
		var req struct{ ID string `json:"id"` }
		_ = json.NewDecoder(r.Body).Decode(&req)
		if resp, ok := callRPC("trash_purge", map[string]string{"id": req.ID}, nil); ok {
			replyRPCJSON(resp)
		}
	case "trash/empty":
		if resp, ok := callRPC("trash_empty", nil, nil); ok {
			replyRPCJSON(resp)
		}
	case "compress":
		var req struct {
			Paths []string `json:"paths"`
			Out   string   `json:"out"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		rawPaths, _ := json.Marshal(req.Paths)
		if resp, ok := callRPC("compress", map[string]string{"paths_json": string(rawPaths), "out": req.Out}, nil); ok {
			replyRPCJSON(resp)
		}
	case "extract":
		var req struct{ Src, Dst string }
		_ = json.NewDecoder(r.Body).Decode(&req)
		if resp, ok := callRPC("extract", map[string]string{"src": req.Src, "dst": req.Dst}, nil); ok {
			replyRPCJSON(resp)
		}
	default:
		http.NotFound(w, r)
	}
}

func (s *Server) streamDriveFile(w http.ResponseWriter, r *http.Request, nodeID, relPath string) {
	filename := filepath.Base(relPath)
	if filename == "" || filename == "." {
		filename = "download.bin"
	}
	var offset int64
	const chunkSize = 1024 * 1024
	wroteHeader := false
	for {
		resp, err := s.hub.SendRPC(r.Context(), nodeID, protocol.RPCRequestPayload{
			Service: "drive",
			Method:  "download_chunk",
			Params: map[string]string{
				"path":   relPath,
				"offset": strconv.FormatInt(offset, 10),
				"length": strconv.Itoa(chunkSize),
			},
		})
		if err != nil {
			if !wroteHeader {
				http.Error(w, err.Error(), http.StatusBadGateway)
			}
			return
		}
		if !resp.OK {
			if !wroteHeader {
				http.Error(w, resp.Error, http.StatusNotFound)
			}
			return
		}
		chunk, err := base64.StdEncoding.DecodeString(resp.BodyBase64)
		if err != nil {
			return
		}
		if !wroteHeader {
			safeFN := strings.NewReplacer(`"`, "", "\r", "", "\n", "", "\\", "").Replace(filename)
			if safeFN == "" || safeFN == "." {
				safeFN = "download.bin"
			}
			w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, safeFN))
			w.Header().Set("Content-Type", "application/octet-stream")
			if ts := resp.Meta["total_size"]; ts != "" {
				w.Header().Set("Content-Length", ts)
			}
			w.WriteHeader(http.StatusOK)
			wroteHeader = true
		}
		if len(chunk) > 0 {
			if _, wErr := w.Write(chunk); wErr != nil {
				return
			}
			offset += int64(len(chunk))
		}
		total, _ := strconv.ParseInt(resp.Meta["total_size"], 10, 64)
		if len(chunk) == 0 || (total > 0 && offset >= total) || len(chunk) < chunkSize {
			return
		}
	}
}

func (s *Server) handleDriveShares(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		incDel := r.URL.Query().Get("deleted") == "1"
		items, err := s.store.ListDriveShares(incDel)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, items)
	case http.MethodPost:
		var req struct {
			NodeID     string `json:"node_id"`
			RelPath    string `json:"rel_path"`
			TTLMinutes int    `json:"ttl_minutes"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.NodeID == "" || req.RelPath == "" {
			http.Error(w, "node_id and rel_path required", http.StatusBadRequest)
			return
		}
		tok, _ := security.GenerateSecretHex(12)
		var exp *time.Time
		if req.TTLMinutes > 0 {
			t := time.Now().UTC().Add(time.Duration(req.TTLMinutes) * time.Minute)
			exp = &t
		}
		rec := storage.DriveShareRecord{Token: tok, NodeID: req.NodeID, RelPath: req.RelPath, ExpiresAt: exp}
		if err := s.store.CreateDriveShare(rec); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		base := s.resolvePublicBaseURL(r)
		writeJSON(w, http.StatusCreated, map[string]any{
			"token": tok,
			"url":   strings.TrimRight(base, "/") + "/s/" + tok,
		})
	case http.MethodDelete:
		tok := r.URL.Query().Get("token")
		if tok == "" {
			http.Error(w, "token required", http.StatusBadRequest)
			return
		}
		if r.URL.Query().Get("purge") == "1" {
			_ = s.store.PurgeDriveShare(tok)
		} else if r.URL.Query().Get("restore") == "1" {
			_ = s.store.RestoreDriveShare(tok)
		} else {
			_ = s.store.SoftDeleteDriveShare(tok)
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handlePublicDriveShare(w http.ResponseWriter, r *http.Request) {
	rawTail := strings.TrimPrefix(r.URL.Path, "/s/")
	tok := strings.TrimSpace(strings.SplitN(rawTail, "/", 2)[0])
	if tok == "" {
		http.Error(w, "404 Share not found", http.StatusNotFound)
		return
	}
	sh, err := s.store.GetDriveShare(tok)
	if err == nil && sh != nil {
		if sh.DeletedAt != nil {
			if s.guard != nil {
				c := s.guard.ExtractClient(r)
				s.guard.RecordFailure(c, "api", r.Method, r.URL.Path, "外链分享短码探测失败")
			}
			http.Error(w, "404 Share not found", http.StatusNotFound)
			return
		}
		if sh.ExpiresAt != nil && time.Now().UTC().After(*sh.ExpiresAt) {
			http.Error(w, "410 Share expired", http.StatusGone)
			return
		}
		ip := r.RemoteAddr
		if s.guard != nil {
			ip = s.guard.ExtractClient(r).IP
		}
		_ = s.store.RecordDriveShareAccess(tok, ip, r.UserAgent())
		s.streamDriveFile(w, r, sh.NodeID, sh.RelPath)
		return
	}
	if s.tryServePublicCloudShare(w, r, tok) {
		return
	}
	if s.guard != nil {
		c := s.guard.ExtractClient(r)
		s.guard.RecordFailure(c, "api", r.Method, r.URL.Path, "外链分享短码探测失败")
	}
	http.Error(w, "404 Share not found", http.StatusNotFound)
}

// --- SSH Terminal & ShellPilot Sync ---

func (s *Server) handleWebSSHTerminal(w http.ResponseWriter, r *http.Request) {
	if !s.checkSameOriginWS(r) {
		http.Error(w, "403 Forbidden: origin mismatch", http.StatusForbidden)
		return
	}
	nodeID := strings.TrimSpace(strings.TrimPrefix(r.URL.Path, "/ws/ssh/"))
	node, err := s.store.GetNodeByID(s.cfg.TenantID, nodeID)
	if err != nil {
		http.Error(w, "node not found", http.StatusNotFound)
		return
	}
	targetHost := node.PublicIPv4
	if mn, err := s.store.GetMeshNode(nodeID); err == nil && mn.Enabled && mn.Status == "running" && mn.MeshIP != "" {
		targetHost = mn.MeshIP
	}
	if targetHost == "" {
		targetHost = node.PublicIPv6
	}
	privPEM := ""
	if kp := s.hub.SSHKeyPair(); kp != nil {
		privPEM = kp.PrivatePEM
	}
	port := node.SSHPort
	if port <= 0 {
		port = 22
	}
	usr := strings.TrimSpace(node.SSHUser)
	if usr == "" {
		usr = "root"
	}
	knownHostsPath := filepath.Join(filepath.Dir(s.cfg.DatabasePath), "known_hosts")
	// Unified 3-tier SSH dialer: Agent WSS Tunnel -> EasyTier Mesh IP -> Public IP fallback.
	usedAgentTunnel := false
	dialFn := func(ctx context.Context) (net.Conn, string, error) {
		c, route, dErr := s.hub.DialNodeSSHWithFallback(ctx, nodeID, port)
		usedAgentTunnel = (route == "agent-tunnel")
		label := route
		switch {
		case route == "agent-tunnel":
			label = "Agent 加密专线"
		case strings.HasPrefix(route, "mesh:"):
			if s.hub.ShouldPreferMeshForSSH(nodeID) {
				label = "EasyTier 组网直连 " + strings.TrimPrefix(route, "mesh:")
			} else {
				label = "组网内网兜底 " + strings.TrimPrefix(route, "mesh:")
			}
		case strings.HasPrefix(route, "public:"):
			label = "公网兜底 " + strings.TrimPrefix(route, "public:")
		}
		return c, label, dErr
	}
	sshmgmt.ServeWSTerminalWithTunnelDialer(w, r, targetHost, port, usr, privPEM, "", knownHostsPath, "node:"+nodeID, dialFn, func() bool { return usedAgentTunnel }, s.checkSameOriginWS, s.logger)
}

func (s *Server) handleSSHPubKey(w http.ResponseWriter, r *http.Request) {
	pub := ""
	if kp := s.hub.SSHKeyPair(); kp != nil {
		pub = kp.PublicAuth
	}
	writeJSON(w, http.StatusOK, map[string]any{"public_key": pub})
}

func (s *Server) handleShellPilotSettings(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		cfg := s.currentShellPilotConfig()
		cfg.Password = "" // redact password
		mode := strings.ToLower(strings.TrimSpace(cfg.Mode))
		if mode == "" {
			if s.shellPilotEngine != nil && s.shellPilotEngine.HasBinary() {
				mode = "embedded"
			} else if strings.TrimSpace(cfg.BaseURL) != "" {
				mode = "external"
			} else {
				mode = "embedded"
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"enabled":        cfg.Enabled || (mode == "embedded" && s.shellPilotEngine != nil && s.shellPilotEngine.HasBinary()),
			"mode":           mode,
			"base_url":       cfg.BaseURL,
			"username":       cfg.Username,
			"prefer_mesh_ip": cfg.PreferMeshIP,
			"engine":         s.shellPilotEngine.Status(),
		})
	case http.MethodPut, http.MethodPost:
		r.Body = http.MaxBytesReader(w, r.Body, 32<<10)
		var req config.ShellPilotSyncConfig
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		if req.Password == "" {
			prev := s.currentShellPilotConfig()
			req.Password = prev.Password
		}
		raw, _ := json.Marshal(req)
		_ = s.store.SetKV("shellpilot_sync_config", s.encryptSecret(string(raw)))
		s.spCookieMu.Lock()
		s.spCookie = ""
		s.spCookieMu.Unlock()
		if s.shouldStartEmbeddedShellPilot() {
			s.rtMu.RLock()
			rctx := s.runCtx
			s.rtMu.RUnlock()
			if rctx != nil {
				s.shellPilotEngine.Start(rctx)
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleShellPilotSyncNow(w http.ResponseWriter, r *http.Request) {
	nodes, _ := s.store.ListNodes(s.cfg.TenantID, "")
	count := 0
	for _, n := range nodes {
		if n.NodeType != "proxy" && n.Capabilities.ShellPilot {
			go s.hub.SyncNodeToShellPilot(n.ID)
			count++
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "queued": count})
}

func (s *Server) handleShellPilotManagedIDs(w http.ResponseWriter, r *http.Request) {
	bindings, _ := s.store.ListExternalBindings("shellpilot")
	nodes, _ := s.store.ListNodes(s.cfg.TenantID, "")
	aliasByID := make(map[string]string, len(nodes))
	for _, n := range nodes {
		aliasByID[n.ID] = n.Alias
	}
	hostIDs := make([]string, 0, len(bindings))
	byExt := make(map[string]map[string]string, len(bindings))
	for _, b := range bindings {
		if strings.TrimSpace(b.ExternalID) == "" {
			continue
		}
		hostIDs = append(hostIDs, b.ExternalID)
		byExt[b.ExternalID] = map[string]string{
			"node_id":     b.NodeID,
			"alias":       aliasByID[b.NodeID],
			"synced_addr": b.SyncedAddr,
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"host_ids": hostIDs,
		"managed":  byExt,
	})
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
	releases := make(map[string]map[string]any, 2)
	relSHA := make(map[string]string, 2)
	for _, arch := range []string{"amd64", "arm64"} {
		fp := filepath.Join(s.cfg.ReleasesDir, "omnipulse-linux-"+arch)
		if sha, sz, mt, ok := fileSHA256Meta(fp); ok {
			relSHA[arch] = sha
			releases[arch] = map[string]any{
				"available":  true,
				"sha256":     sha,
				"short_sha":  sha[:12],
				"size":       sz,
				"updated_at": mt,
			}
		} else {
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
		targetSHA := relSHA[arch]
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
