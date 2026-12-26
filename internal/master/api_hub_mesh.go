package master

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
	"github.com/HANLINGVABCN/omnipulse/internal/security"
	"github.com/HANLINGVABCN/omnipulse/internal/storage"
)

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
		Enabled         bool                              `json:"enabled"`
		IPMode          string                            `json:"ip_mode"`
		MeshIP          string                            `json:"mesh_ip"`
		Role            string                            `json:"role"`
		ListenPort           int                               `json:"listen_port"`
		StealthRelay         bool                              `json:"stealth_relay"`
		StealthBlockedReason string                            `json:"stealth_blocked_reason,omitempty"`
		Status               string                            `json:"status"`
		AgentVersion    string                            `json:"agent_version,omitempty"`
		SelfPeer        *protocol.MeshPeerInfo            `json:"self_peer,omitempty"`
		Peers           []protocol.MeshPeerInfo          `json:"peers,omitempty"`
		PortForwards    []protocol.MeshPortForwardRule   `json:"port_forwards,omitempty"`
		ForwardStatuses []protocol.MeshPortForwardStatus `json:"forward_statuses,omitempty"`
		PrivilegeTier   string                            `json:"privilege_tier,omitempty"`
		Capabilities    protocol.NodeCapabilities         `json:"capabilities"`
		NodeRole        string                            `json:"node_role,omitempty"`
		PlatformEnv     string                            `json:"platform_env,omitempty"`
		ModuleSupport   map[string]protocol.ModuleSupport `json:"module_support,omitempty"`
		SysMetrics      *protocol.SysMetrics              `json:"sys_metrics,omitempty"`
		LastErr         string                            `json:"last_err,omitempty"`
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
		// Auto-reconcile stale mesh_nodes.enabled=true on platforms where mesh is unsupported (e.g. Termux)
		if sup, ok := n.ModuleSupport["mesh"]; ok && !sup.Supported && m.Enabled && st != "running" {
			m.Enabled = false
			m.Status = "stopped"
			m.Peers = nil
			st = "stopped"
			_ = s.store.UpsertMeshNode(m)
		}
		stealthBlocked := s.hub.MeshStealthDisallowedReason(&n, &m, role)
		items = append(items, item{
			NodeID: n.ID, Alias: n.Alias, NodeStatus: n.Status, ProtectedLock: n.ProtectedLock,
			PublicIPv4: n.PublicIPv4, PublicIPv6: n.PublicIPv6,
			CustomEndpoint: m.CustomEndpoint, EntryHost: ep.EntryHost, EntryPort: ep.EntryPort,
			EntryEndpoint: ep.EntryAddr, RelayURI: ep.RelayURI, EntrySource: ep.EntrySource,
			EntryReachable: ep.EntryReachable, EntryDiffEgress: ep.EntryDiffEgress,
			Enabled: m.Enabled, IPMode: ipMode, MeshIP: m.MeshIP, Role: role,
			ListenPort: m.ListenPort, StealthRelay: m.StealthRelay, StealthBlockedReason: stealthBlocked, Status: st, AgentVersion: n.AgentVersion,
			SelfPeer: selfPeer, Peers: m.Peers,
			PortForwards: m.PortForwards, ForwardStatuses: fwdStatuses,
			PrivilegeTier: n.PrivilegeTier, Capabilities: n.Capabilities, NodeRole: n.NodeRole,
			PlatformEnv: protocol.EffectivePlatformEnv(n.SysMetrics), ModuleSupport: n.ModuleSupport,
			SysMetrics: n.SysMetrics,
			LastErr:    lastErr,
		})
	}
	subnet, netName := s.hub.meshConfigSnapshot()
	if v, ok, _ := s.store.GetKV("mesh_network_name"); ok && v != "" {
		netName = v
	}
	if v, ok, _ := s.store.GetKV("mesh_subnet"); ok && v != "" {
		subnet = v
	}
	defIPMode := "ipam"
	if v, ok, _ := s.store.GetKV("mesh_default_ip_mode"); ok && v != "" {
		defIPMode = v
	}
	wssCands, wssRelayNames := s.activeMeshWSSRelayCandidates()
	writeJSON(w, http.StatusOK, map[string]any{
		"subnet":          subnet,
		"default_ip_mode": defIPMode,
		"network_name":    netName,
		"network_secret":  s.hub.ensureMeshSecret(),
		"wss_relay_url":   s.hub.MeshWSSPublicURL(),
		"wss_custom_url":  s.hub.MeshWSSCustomURL(),
		"wss_relay_ready": len(wssCands) > 0,
		"wss_relay_nodes": wssRelayNames,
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
		NetworkName   string  `json:"network_name"`
		NetworkSecret string  `json:"network_secret"`
		Subnet        string  `json:"subnet"`
		DefaultIPMode string  `json:"default_ip_mode"`
		WSSCustomURL  *string `json:"wss_custom_url,omitempty"`
		MigrateIPAM   bool    `json:"migrate_ipam"`
		MigrateManual bool    `json:"migrate_manual"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	if req.WSSCustomURL != nil {
		cleanWSS, wErr := validateMeshWSSCustomURL(*req.WSSCustomURL)
		if wErr != nil {
			http.Error(w, wErr.Error(), http.StatusBadRequest)
			return
		}
		_ = s.store.SetKV(kvMeshWSSCustomURL, cleanWSS)
	}
	var migPlan any
	var newSubnet, newNetName, newNetSecret string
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
		newSubnet = s.ipam.Subnet()
		_ = s.store.SetKV("mesh_subnet", newSubnet)
	}
	if dm := strings.TrimSpace(req.DefaultIPMode); dm == "ipam" || dm == "dhcp" {
		_ = s.store.SetKV("mesh_default_ip_mode", dm)
	}
	if strings.TrimSpace(req.NetworkName) != "" {
		newNetName = strings.TrimSpace(req.NetworkName)
		_ = s.store.SetKV("mesh_network_name", newNetName)
	}
	if strings.TrimSpace(req.NetworkSecret) != "" {
		newNetSecret = strings.TrimSpace(req.NetworkSecret)
		_ = s.store.SetKV("mesh_network_secret", newNetSecret)
	}
	s.hub.updateMeshConfigFields(newSubnet, newNetName, newNetSecret)
	meshNodes, _ := s.store.ListMeshNodes()
	for _, m := range meshNodes {
		if m.Enabled {
			_ = s.hub.PushMeshNode(m.NodeID)
			_ = s.hub.PushDriveNode(m.NodeID)
			go s.hub.NotifySSHNodesChanged(m.NodeID)
		}
	}
	curSub, _ := s.hub.meshConfigSnapshot()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "subnet": curSub, "migration": migPlan})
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
		if req.Enabled {
			if sup, ok := node.ModuleSupport["mesh"]; ok && !sup.Supported {
				msg := strings.TrimSpace(sup.Reason)
				if msg == "" {
					msg = "当前节点环境不支持私有组网"
				}
				http.Error(w, msg, http.StatusBadRequest)
				return
			}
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
			mn.Peers = nil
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
			StealthRelay   *bool   `json:"stealth_relay,omitempty"`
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
		if req.StealthRelay != nil && *req.StealthRelay {
			if reason := s.hub.MeshStealthDisallowedReason(node, mn, req.Role); reason != "" {
				http.Error(w, reason, http.StatusBadRequest)
				return
			}
			if s.hub.MeshWSSCustomURL() == "" {
				wssCands, _ := s.activeMeshWSSRelayCandidates()
				hasOtherRelay := false
				for _, c := range wssCands {
					if c.nodeID != nodeID {
						hasOtherRelay = true
						break
					}
				}
				if !hasOtherRelay {
					http.Error(w, "当前没有可用的在线中继网关（且未配置自定义 WSS 入口），开启客户端伪装接入将无法连网，已阻止保存。", http.StatusBadRequest)
					return
				}
			}
		}
		if req.ListenPort > 0 && req.ListenPort <= 65535 {
			mn.ListenPort = req.ListenPort
		}
		if req.Role == "peer" || req.Role == "relay" {
			mn.Role = req.Role
		}
		if req.StealthRelay != nil {
			mn.StealthRelay = *req.StealthRelay
		}
		if mn.Role == "relay" {
			mn.StealthRelay = false
		}
		if mn.StealthRelay {
			mn.Role = "peer"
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
		go s.hub.NotifySSHNodesChanged(nodeID)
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
