package master

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
	"github.com/HANLINGVABCN/omnipulse/internal/security"
	"github.com/HANLINGVABCN/omnipulse/internal/storage"
)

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
		PrivilegeTier   string                            `json:"privilege_tier,omitempty"`
		Capabilities    protocol.NodeCapabilities         `json:"capabilities"`
		NodeRole        string                            `json:"node_role,omitempty"`
		PlatformEnv     string                            `json:"platform_env,omitempty"`
		ModuleSupport   map[string]protocol.ModuleSupport `json:"module_support,omitempty"`
		SysMetrics      *protocol.SysMetrics              `json:"sys_metrics,omitempty"`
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
			State: st, PublicPorts: ports, PrivilegeTier: n.PrivilegeTier, Capabilities: n.Capabilities, NodeRole: n.NodeRole,
			PlatformEnv: protocol.EffectivePlatformEnv(n.SysMetrics), ModuleSupport: n.ModuleSupport, SysMetrics: n.SysMetrics,
			BlockedPackets: func() uint64 {
				if rt := s.hub.NodeRuntime(n.ID); rt.Firewall != nil {
					return rt.Firewall.BlockedPackets
				}
				return 0
			}(),
			ConfirmDeadline: func() *time.Time {
				if rt := s.hub.NodeRuntime(n.ID); rt.Firewall != nil {
					return rt.Firewall.ConfirmDeadline
				}
				return nil
			}(),
			PendingRevision: func() int64 {
				if rt := s.hub.NodeRuntime(n.ID); rt.Firewall != nil {
					return rt.Firewall.PendingRevision
				}
				return 0
			}(),
			LastErr: func() string {
				if rt := s.hub.NodeRuntime(n.ID); rt.Firewall != nil {
					return rt.Firewall.LastErr
				}
				return ""
			}(),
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
		cidr, normErr := security.NormalizeIPOrCIDR(req.CIDR)
		if normErr != nil {
			http.Error(w, "无效的 IP 或 CIDR 网段: "+strings.TrimSpace(req.CIDR), http.StatusBadRequest)
			return
		}
		if s.hub.correlator.IsProtected(cidr, s.allProtectedCIDRs()) {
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
		if s.guard != nil {
			s.guard.SyncBanFromFirewall(cidr, "防火墙手动拉黑："+reason, req.TTLHours*60, req.TTLHours <= 0)
		}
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
		if s.guard != nil {
			s.guard.SyncUnbanFromFirewall(cidr)
		}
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
