package master

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"path/filepath"
	"strings"

	"github.com/HANLINGVABCN/omnipulse/internal/config"
	"github.com/HANLINGVABCN/omnipulse/internal/sshmgmt"
)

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
