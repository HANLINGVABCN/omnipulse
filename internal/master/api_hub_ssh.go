package master

import (
	"context"
	"net"
	"net/http"
	"path/filepath"
	"strings"

	"github.com/HANLINGVABCN/omnipulse/internal/sshengine"
	"github.com/HANLINGVABCN/omnipulse/internal/sshmgmt"
)

// --- Native Embedded Pure-Go SSH, AI Workbench & MCP/OAuth/CLI Integration ---

type sshNodeSummary struct {
	HostID            string  `json:"host_id,omitempty"`
	SyncedAddr        string  `json:"synced_addr,omitempty"`
	SSHUser           string  `json:"ssh_user,omitempty"`
	SSHPort           int     `json:"ssh_port,omitempty"`
	AutoPending       bool    `json:"auto_pending,omitempty"`
	ViaMesh           bool    `json:"via_mesh,omitempty"`
	ViaTunnel         bool    `json:"via_tunnel,omitempty"`
	State             string  `json:"state"`
	Error             string  `json:"error,omitempty"`
	ErrorZh           string  `json:"error_zh,omitempty"`
	TransportPriority string  `json:"transport_priority,omitempty"`
	ActiveRoute       string  `json:"active_route,omitempty"`
	WSSRTTMs          float64 `json:"wss_rtt_ms,omitempty"`
	MeshRTTMs         float64 `json:"mesh_rtt_ms,omitempty"`
	MeshConnType      string  `json:"mesh_conn_type,omitempty"`
}

func (s *Server) newNativeSSHEngine() *sshengine.Engine {
	dataDir := filepath.Join(filepath.Dir(s.cfg.DatabasePath), "ssh")
	hooks := sshengine.ManagedHostHooks{
		ListNodes: func() []sshengine.ManagedNodeInfo {
			nodes, err := s.store.ListNodes(s.cfg.TenantID, "")
			if err != nil {
				return nil
			}
			meshNodes, _ := s.store.ListMeshNodes()
			meshIPByID := make(map[string]string, len(meshNodes))
			for _, mn := range meshNodes {
				if mn.Enabled && mn.Status == "running" && strings.TrimSpace(mn.MeshIP) != "" {
					meshIPByID[mn.NodeID] = strings.TrimSpace(mn.MeshIP)
				}
			}
			out := make([]sshengine.ManagedNodeInfo, 0, len(nodes))
			for _, n := range nodes {
				if n.NodeType == "proxy" || !n.Capabilities.SSH {
					continue
				}
				grp := "OmniPulse"
				if len(n.Tags) > 0 && strings.TrimSpace(n.Tags[0]) != "" {
					grp = strings.TrimSpace(n.Tags[0])
				}
				online := s.hub.IsNodeOnline(n.ID)
				meshIP := meshIPByID[n.ID]
				activeRoute := s.hub.LastSSHRoute(n.ID)
				if activeRoute == "" && online {
					if s.hub.ShouldPreferMeshForSSH(n.ID) && meshIP != "" {
						activeRoute = "mesh:" + meshIP
					} else {
						activeRoute = "agent-tunnel"
					}
				}
				info := sshengine.ManagedNodeInfo{
					NodeID:        n.ID,
					Alias:         n.Alias,
					Group:         grp,
					Tags:          n.Tags,
					Status:        n.Status,
					SSHPort:       n.SSHPort,
					SSHUser:       n.SSHUser,
					PublicIPv4:    n.PublicIPv4,
					PublicIPv6:    n.PublicIPv6,
					MeshIP:        meshIP,
					ActiveRoute:   activeRoute,
					SysMetrics:    n.SysMetrics,
					AgentOnline:   online,
					LastHeartbeat: n.LastHeartbeatAt,
				}
				if tm := s.hub.NodeTransportMetricsSnapshot(n.ID); tm != nil {
					info.WSSRTTMs = tm.WSSRTTMs
					info.MeshRTTMs = tm.MeshRTTMs
					info.MeshConnType = tm.MeshConnType
					if tm.MeshConnType == "local" {
						info.IsSelf = true
					}
				}
				out = append(out, info)
			}
			return out
		},
		DialManagedSSH: func(ctx context.Context, nodeID string, sshPort int) (net.Conn, error) {
			conn, _, err := s.hub.DialNodeSSHWithFallback(ctx, nodeID, sshPort)
			return conn, err
		},
		MasterPrivateKey: func() string {
			if kp := s.hub.SSHKeyPair(); kp != nil {
				return kp.PrivatePEM
			}
			return ""
		},
		MasterPublicKey: func() string {
			if kp := s.hub.SSHKeyPair(); kp != nil {
				return kp.PublicAuth
			}
			return ""
		},
		LocalBaseURL: func() string {
			scheme := "http"
			if s.cfg.TLS.Enabled {
				scheme = "https"
			}
			host, port, err := net.SplitHostPort(strings.TrimSpace(s.cfg.Listen))
			if err != nil || port == "" {
				return scheme + "://127.0.0.1:8443"
			}
			if host == "" || host == "0.0.0.0" || host == "::" {
				host = "127.0.0.1"
			}
			return scheme + "://" + net.JoinHostPort(host, port)
		},
		PublicBaseURL: func() string {
			return s.DefaultInstallBaseURL()
		},
		AuthenticateAdmin: func(raw any) (string, bool) {
			req, ok := raw.(*http.Request)
			if !ok {
				return "", false
			}
			auth := s.authenticateAdmin(req)
			return auth.user, auth.authenticated
		},
	}
	eng, err := sshengine.New(dataDir, s.sessionSecret, hooks, s.logger)
	if err != nil && s.logger != nil {
		s.logger.Warn("failed to initialize native ssh engine", "error", err)
	}
	return eng
}

func isValidPublicMCPPrefixSeg(seg string) bool {
	if len(seg) < 24 || len(seg) > 64 {
		return false
	}
	switch seg {
	case "api", "ws", "mcp", "oauth", "cli", "assets":
		return false
	}
	return !strings.Contains(seg, "..") && !strings.ContainsAny(seg, " \t\r\n")
}

func isPublicMCPPath(p string) bool {
	if strings.HasPrefix(p, "/.well-known/oauth-protected-resource/omnipulsessh/") {
		rest := strings.Trim(strings.TrimPrefix(p, "/.well-known/oauth-protected-resource/omnipulsessh/"), "/")
		parts := strings.Split(rest, "/")
		return (len(parts) == 1 || (len(parts) == 2 && (parts[1] == "mcp" || parts[1] == "sse"))) && isValidPublicMCPPrefixSeg(parts[0])
	}
	for _, wk := range []string{"/.well-known/oauth-authorization-server/omnipulsessh/", "/.well-known/openid-configuration/omnipulsessh/"} {
		if strings.HasPrefix(p, wk) {
			rest := strings.Trim(strings.TrimPrefix(p, wk), "/")
			parts := strings.Split(rest, "/")
			return (len(parts) == 1 || (len(parts) == 2 && parts[1] == "oauth")) && isValidPublicMCPPrefixSeg(parts[0])
		}
	}
	if !strings.HasPrefix(p, "/omnipulsessh/") {
		return false
	}
	rest := strings.Trim(strings.TrimPrefix(p, "/omnipulsessh/"), "/")
	parts := strings.Split(rest, "/")
	if len(parts) < 2 || !isValidPublicMCPPrefixSeg(parts[0]) {
		return false
	}
	switch parts[1] {
	case "mcp", "sse", "messages":
		return len(parts) == 2
	case ".well-known":
		return len(parts) == 3
	case "oauth":
		return (len(parts) == 3 && (parts[2] == "authorize" || parts[2] == "token" || parts[2] == "register" || parts[2] == "revoke")) ||
			(len(parts) == 4 && parts[2] == ".well-known")
	case "cli":
		return len(parts) == 3
	}
	return false
}

func isMCPOAuthAuthorizePath(p string) bool {
	if !strings.HasPrefix(p, "/omnipulsessh/") {
		return false
	}
	rest := strings.Trim(strings.TrimPrefix(p, "/omnipulsessh/"), "/")
	parts := strings.Split(rest, "/")
	return len(parts) == 3 && isValidPublicMCPPrefixSeg(parts[0]) && parts[1] == "oauth" && parts[2] == "authorize"
}

func (s *Server) handlePublicMCP(w http.ResponseWriter, r *http.Request) {
	if s.sshEngine == nil {
		http.NotFound(w, r)
		return
	}
	if !s.sshEngine.ServePublicRoute(w, r) {
		http.NotFound(w, r)
	}
}

func translateSSHErrorZh(raw string) string {
	low := strings.ToLower(strings.TrimSpace(raw))
	switch {
	case low == "":
		return ""
	case strings.Contains(low, "timeout") || strings.Contains(low, "timed out"):
		return "连接超时（检查节点在线状态或 SSH 端口）"
	case strings.Contains(low, "refused"):
		return "SSH 端口拒绝连接（检查 sshd 是否监听）"
	case strings.Contains(low, "auth") || strings.Contains(low, "permission denied"):
		return "SSH 密钥认证失败（请检查节点公钥注入）"
	case strings.Contains(low, "unreachable") || strings.Contains(low, "no route"):
		return "目标网络不可达（检查私网或公网 IP）"
	default:
		return raw
	}
}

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

func (s *Server) handleSSHSummary(w http.ResponseWriter, r *http.Request) {
	nodes, _ := s.store.ListNodes(s.cfg.TenantID, "")
	meshNodes, _ := s.store.ListMeshNodes()
	meshByID := make(map[string]bool, len(meshNodes))
	for _, mn := range meshNodes {
		if mn.Enabled && mn.Status == "running" && mn.MeshIP != "" {
			meshByID[mn.NodeID] = true
		}
	}

	out := make(map[string]sshNodeSummary, len(nodes))
	for _, n := range nodes {
		if n.NodeType == "proxy" {
			continue
		}
		item := sshNodeSummary{
			SSHUser:           n.SSHUser,
			SSHPort:           n.SSHPort,
			AutoPending:       n.SSHPort <= 0 || strings.TrimSpace(n.SSHUser) == "",
			TransportPriority: s.hub.TransportPriority(),
			ActiveRoute:       s.hub.LastSSHRoute(n.ID),
			State:             "pending",
		}
		if tm := s.hub.NodeTransportMetricsSnapshot(n.ID); tm != nil {
			item.WSSRTTMs = tm.WSSRTTMs
			item.MeshRTTMs = tm.MeshRTTMs
			item.MeshConnType = tm.MeshConnType
		}
		if !n.Capabilities.SSH {
			item.State = "disabled"
			out[n.ID] = item
			continue
		}
		item.HostID = n.ID
		item.SyncedAddr = "agent-tunnel"
		item.ViaTunnel = true
		if strings.HasPrefix(item.ActiveRoute, "mesh:") || (item.ActiveRoute == "" && s.hub.ShouldPreferMeshForSSH(n.ID) && meshByID[n.ID]) {
			item.ViaMesh = true
		}
		if s.hub.IsNodeOnline(n.ID) || n.Status == "online" {
			item.State = "online"
		} else {
			item.State = "offline"
			item.Error = "node offline"
			item.ErrorZh = "节点离线"
		}
		out[n.ID] = item
	}
	writeJSON(w, http.StatusOK, out)
}
