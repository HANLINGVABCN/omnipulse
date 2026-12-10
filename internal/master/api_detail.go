package master

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/firewall"
	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
	"github.com/HANLINGVABCN/omnipulse/internal/proxydeploy"
	"github.com/HANLINGVABCN/omnipulse/internal/storage"
)


type IPHealthSummary struct {
	ProfileCount int    `json:"profile_count"`
	State        string `json:"state"`
	CNLocked     bool   `json:"cn_locked"`
	HighRisk     bool   `json:"high_risk"`
	RiskScore    int    `json:"risk_score"`
	GoogleRegion string `json:"google_region,omitempty"`
	DNSAligned   bool   `json:"dns_aligned"`
	Captcha      bool   `json:"captcha"`
	CurrentIP    string `json:"current_ip,omitempty"`
	RegionCode   string `json:"region_code,omitempty"`
}

func buildIPHealthSummary(profiles []storage.ProfileRecord, highRiskThreshold int) *IPHealthSummary {
	if len(profiles) == 0 {
		return nil
	}
	if highRiskThreshold <= 0 {
		highRiskThreshold = 60
	}
	sum := &IPHealthSummary{
		ProfileCount: len(profiles),
		State:        "HEALTHY",
		DNSAligned:   true,
	}
	rank := func(st string) int {
		switch st {
		case "CN_LOCKED":
			return 4
		case "DRIFTED":
			return 3
		case "BACKOFF":
			return 2
		case "MONITOR_ONLY":
			return 1
		default:
			return 0
		}
	}
	worst := -1
	for _, pr := range profiles {
		if pr.LatestRiskScore > sum.RiskScore {
			sum.RiskScore = pr.LatestRiskScore
		}
		if pr.State == "CN_LOCKED" || strings.EqualFold(pr.LatestGoogleRegion, "CN") {
			sum.CNLocked = true
		}
		if pr.LatestCaptcha {
			sum.Captcha = true
		}
		if !pr.LatestDNSAligned {
			sum.DNSAligned = false
		}
		r := rank(pr.State)
		if r > worst {
			worst = r
			sum.State = pr.State
			sum.GoogleRegion = pr.LatestGoogleRegion
			sum.CurrentIP = pr.CurrentIP
			sum.RegionCode = pr.RegionCode
		}
	}
	if sum.CNLocked {
		sum.State = "CN_LOCKED"
	}
	if sum.RiskScore >= highRiskThreshold {
		sum.HighRisk = true
	}
	return sum
}

type dynamicMeshNodeInfo struct {
	NodeID      string `json:"node_id"`
	Alias       string `json:"alias"`
	Status      string `json:"status"`
	PublicIPv4  string `json:"public_ipv4"`
	PublicIPv6  string `json:"public_ipv6"`
	MeshIP      string `json:"mesh_ip"`
	MeshRunning bool   `json:"mesh_running"`
}

func (s *Server) buildDynamicMeshNodes() []dynamicMeshNodeInfo {
	nodes, _ := s.store.ListNodes(s.cfg.TenantID, "")
	meshList, _ := s.store.ListMeshNodes()
	mMap := make(map[string]storage.MeshNodeRecord, len(meshList))
	for _, m := range meshList {
		mMap[m.NodeID] = m
	}
	out := make([]dynamicMeshNodeInfo, 0, len(nodes))
	for _, n := range nodes {
		if n.NodeType == "proxy" {
			continue
		}
		m := mMap[n.ID]
		out = append(out, dynamicMeshNodeInfo{
			NodeID:      n.ID,
			Alias:       n.Alias,
			Status:      n.Status,
			PublicIPv4:  n.PublicIPv4,
			PublicIPv6:  n.PublicIPv6,
			MeshIP:      m.MeshIP,
			MeshRunning: m.Enabled && m.Status == "running",
		})
	}
	return out
}

func (s *Server) queryAgentListeningPorts(ctx context.Context, nodeID string) []map[string]any {
	out := make([]map[string]any, 0)
	if !s.hub.IsNodeOnline(nodeID) {
		return out
	}
	c, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	resp, err := s.hub.SendRPC(c, nodeID, protocol.RPCRequestPayload{
		Service: "sys",
		Method:  "listening_ports",
	})
	if err != nil || !resp.OK {
		return out
	}
	raw, err := base64.StdEncoding.DecodeString(resp.BodyBase64)
	if err != nil {
		return out
	}
	var parsed struct {
		Ports []map[string]any `json:"ports"`
	}
	if json.Unmarshal(raw, &parsed) == nil && parsed.Ports != nil {
		return parsed.Ports
	}
	return out
}

func parsePortRange(raw string) (int, int, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, 0, false
	}
	parts := strings.Split(s, "-")
	if len(parts) != 2 {
		return 0, 0, false
	}
	lo, err1 := strconv.Atoi(strings.TrimSpace(parts[0]))
	hi, err2 := strconv.Atoi(strings.TrimSpace(parts[1]))
	if err1 != nil || err2 != nil || lo <= 0 || hi > 65535 || lo > hi {
		return 0, 0, false
	}
	return lo, hi, true
}

func (s *Server) handleNodeDetail(w http.ResponseWriter, r *http.Request, nodeID string) {
	node, err := s.store.GetNodeByID(s.cfg.TenantID, nodeID)
	if err != nil {
		http.Error(w, "node not found", http.StatusNotFound)
		return
	}
	mn, _ := s.store.GetMeshNode(nodeID)
	fp, _ := s.store.GetFirewallPolicy(nodeID)
	if fp != nil {
		fp.PublicPorts = s.hub.EffectiveFirewallPorts(nodeID, fp.PublicPorts)
		fp.StrictExemptPorts = s.hub.EffectiveStrictExemptPorts(nodeID, fp.StrictExemptPorts)
	}
	di, _ := s.store.GetDriveInstance(nodeID)
	inbs, _ := s.store.ListProxyInbounds(nodeID)
	if inbs == nil {
		inbs = make([]storage.ProxyInboundRecord, 0)
	}
	natRange, _, _ := s.store.GetKV("node_nat_ports:" + nodeID)
	listening := s.queryAgentListeningPorts(r.Context(), nodeID)
	rt := s.hub.NodeRuntime(nodeID)
	writeJSON(w, http.StatusOK, map[string]any{
		"node":            node,
		"mesh":            mn,
		"firewall":        fp,
		"drive":           di,
		"proxy_inbounds":  inbs,
		"nat_port_range":  natRange,
		"listening_ports": listening,
		"ip_health":       buildIPHealthSummary(node.Profiles, s.cfg.AlertRules.RiskScoreHigh),
		"runtime": map[string]any{
			"mesh":     rt.Mesh,
			"firewall": rt.Firewall,
			"drive":    rt.Drive,
			"proxy":    rt.Proxy,
		},
	})
}

func (s *Server) handleFirewallNodeDetail(w http.ResponseWriter, r *http.Request, nodeID string) {
	node, err := s.store.GetNodeByID(s.cfg.TenantID, nodeID)
	if err != nil {
		http.Error(w, "node not found", http.StatusNotFound)
		return
	}
	fp, err := s.store.GetFirewallPolicy(nodeID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	fp.PublicPorts = s.hub.EffectiveFirewallPorts(nodeID, fp.PublicPorts)
	fp.StrictExemptPorts = s.hub.EffectiveStrictExemptPorts(nodeID, fp.StrictExemptPorts)
	allWL, _ := s.store.ListFirewallWhitelist("")
	globalWL := make([]storage.FirewallWhitelistRecord, 0)
	nodeWL := make([]storage.FirewallWhitelistRecord, 0)
	for _, item := range allWL {
		if item.Scope == "global" || item.Scope == "" {
			globalWL = append(globalWL, item)
		} else if item.Scope == nodeID {
			nodeWL = append(nodeWL, item)
		}
	}
	allEvents, _ := s.store.ListFirewallEvents(100)
	nodeEvents := make([]storage.FirewallEventRecord, 0)
	for _, ev := range allEvents {
		if ev.NodeID == nodeID {
			nodeEvents = append(nodeEvents, ev)
		}
	}
	ruleset := ""
	if spec := s.hub.buildFirewallAgentConfig(nodeID, false); spec != nil {
		ruleset = firewall.RenderNftRulesetPreview(*spec)
	}
	listening := s.queryAgentListeningPorts(r.Context(), nodeID)

	curIP := ""
	curWL := false
	if s.guard != nil {
		ci := s.guard.ExtractClient(r)
		curIP = ci.IP
		curWL = s.guard.IsWhitelisted(curIP)
	}
	if !curWL && curIP != "" {
		for _, wItem := range append(append([]storage.FirewallWhitelistRecord(nil), globalWL...), nodeWL...) {
			if wItem.CIDR == curIP || wItem.CIDR == curIP+"/32" {
				curWL = true
				break
			}
		}
	}

	rt := s.hub.NodeRuntime(nodeID)
	writeJSON(w, http.StatusOK, map[string]any{
		"current_client_ip":    curIP,
		"current_is_wl":        curWL,
		"is_master_host":       s.isMasterHostNode(nodeID),
		"web_strict_whitelist": s.guard != nil && s.guard.Policy().StrictWhitelist,
		"node":               node,
		"policy":             fp,
		"firewall_runtime":   rt.Firewall,
		"global_whitelist":   globalWL,
		"node_whitelist":     nodeWL,
		"dynamic_mesh_nodes": s.buildDynamicMeshNodes(),
		"events":             nodeEvents,
		"rendered_ruleset":   ruleset,
		"listening_ports":    listening,
	})
}

func (s *Server) handleProxyOverview(w http.ResponseWriter, r *http.Request) {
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
	type proxyNodeSummary struct {
		NodeID           string                `json:"node_id"`
		Alias            string                `json:"alias"`
		Status           string                `json:"status"`
		ProtectedLock    bool                  `json:"protected_lock"`
		PublicIPv4       string                `json:"public_ipv4"`
		PublicIPv6       string                `json:"public_ipv6"`
		SysMetrics       *protocol.SysMetrics  `json:"sys_metrics,omitempty"`
		NATPortRange     string                `json:"nat_port_range"`
		FirewallTakeover bool                  `json:"firewall_takeover"`
		FirewallStrict   bool                  `json:"firewall_strict"`
		ActiveCount      int                          `json:"active_count"`
		ActiveProtocols  []string                     `json:"active_protocols"`
		ActivePorts      []int                        `json:"active_ports"`
		IPHealth         *IPHealthSummary             `json:"ip_health,omitempty"`
		ProxyRuntime     *protocol.ProxyRuntimeStatus `json:"proxy_runtime,omitempty"`
	}
	list := make([]proxyNodeSummary, 0)
	for _, n := range nodes {
		if n.NodeType == "proxy" {
			continue
		}
		inbs, _ := s.store.ListProxyInbounds(n.ID)
		protos := make([]string, 0)
		ports := make([]int, 0)
		for _, inb := range inbs {
			if inb.Enabled {
				protos = append(protos, inb.Protocol)
				ports = append(ports, inb.ListenPort)
			}
		}
		natRange, _, _ := s.store.GetKV("node_nat_ports:" + n.ID)
		fp := pMap[n.ID]
		list = append(list, proxyNodeSummary{
			NodeID:           n.ID,
			Alias:            n.Alias,
			Status:           n.Status,
			ProtectedLock:    n.ProtectedLock,
			PublicIPv4:       n.PublicIPv4,
			PublicIPv6:       n.PublicIPv6,
			SysMetrics:       n.SysMetrics,
			NATPortRange:     natRange,
			FirewallTakeover: fp.TakeoverEnabled,
			FirewallStrict:   fp.StrictWhitelist,
			ActiveCount:      len(protos),
			ActiveProtocols:  protos,
			ActivePorts:      ports,
			IPHealth:         buildIPHealthSummary(n.Profiles, s.cfg.AlertRules.RiskScoreHigh),
			ProxyRuntime:     s.hub.NodeRuntime(n.ID).Proxy,
		})
	}
	base := s.resolvePublicBaseURL(r)
	subBase := strings.TrimRight(base, "/") + "/api/proxy/subscription/" + s.subToken
	writeJSON(w, http.StatusOK, map[string]any{
		"nodes":     list,
		"protocols": proxydeploy.Catalog(),
		"sub_urls": map[string]string{
			"base64":       subBase + "?format=base64",
			"clash":        subBase + "?format=clash",
			"raw":          subBase + "?format=raw",
			"clean_base64": subBase + "?format=base64&exclude_cn_locked=1",
			"clean_clash":  subBase + "?format=clash&exclude_cn_locked=1",
		},
	})
}

func (s *Server) handleProxyCheckPort(w http.ResponseWriter, r *http.Request, nodeID string) {
	node, err := s.store.GetNodeByID(s.cfg.TenantID, nodeID)
	if err != nil {
		http.Error(w, "node not found", http.StatusNotFound)
		return
	}
	port, _ := strconv.Atoi(strings.TrimSpace(r.URL.Query().Get("port")))
	proto := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("proto")))
	excludeProto := strings.TrimSpace(r.URL.Query().Get("exclude_proto"))
	if proto == "" {
		proto = "tcp"
	}
	if port <= 0 || port > 65535 {
		http.Error(w, "invalid port", http.StatusBadRequest)
		return
	}

	transportsOverlap := func(a, b string) bool {
		a = strings.ToLower(strings.TrimSpace(a))
		b = strings.ToLower(strings.TrimSpace(b))
		if a == "" {
			a = "tcp"
		}
		if b == "" {
			b = "tcp"
		}
		if a == "both" || b == "both" {
			return true
		}
		return a == b
	}

	occupiedByProxy := false
	occupiedProto := ""
	occupiedProtoName := ""
	occupiedTransport := ""
	occupiedPort := 0
	if inbs, ibErr := s.store.ListProxyInbounds(nodeID); ibErr == nil {
		catByID := make(map[string]proxydeploy.ProtocolMeta)
		for _, m := range proxydeploy.Catalog() {
			catByID[m.ID] = m
		}
		for _, ib := range inbs {
			if !ib.Enabled || ib.ListenPort != port {
				continue
			}
			if excludeProto != "" && ib.Protocol == excludeProto {
				continue
			}
			m := catByID[ib.Protocol]
			ibTrans := m.Transport
			if ibTrans == "" {
				ibTrans = "tcp"
			}
			if transportsOverlap(proto, ibTrans) {
				occupiedByProxy = true
				occupiedProto = ib.Protocol
				occupiedProtoName = m.Name
				if occupiedProtoName == "" {
					occupiedProtoName = ib.Protocol
				}
				occupiedTransport = ibTrans
				occupiedPort = ib.ListenPort
				break
			}
		}
	}

	inUse := occupiedByProxy
	detail := ""
	if occupiedByProxy {
		detail = fmt.Sprintf("OmniPulse 代理协议「%s」正在使用端口 %d", occupiedProtoName, occupiedPort)
	}
	agentChecked := false
	if s.hub.IsNodeOnline(nodeID) {
		checkProtos := []string{proto}
		if proto == "both" {
			checkProtos = []string{"tcp", "udp"}
		}
		var details []string
		for _, cp := range checkProtos {
			c, cancel := context.WithTimeout(r.Context(), 5*time.Second)
			resp, rErr := s.hub.SendRPC(c, nodeID, protocol.RPCRequestPayload{
				Service: "sys",
				Method:  "check_port",
				Params: map[string]string{
					"proto": cp,
					"port":  strconv.Itoa(port),
				},
			})
			cancel()
			if rErr == nil && resp.OK {
				if raw, dErr := base64.StdEncoding.DecodeString(resp.BodyBase64); dErr == nil {
					var parsed struct {
						InUse  bool   `json:"in_use"`
						Detail string `json:"detail"`
					}
					if json.Unmarshal(raw, &parsed) == nil {
						agentChecked = true
						if parsed.InUse {
							inUse = true
							if parsed.Detail != "" {
								details = append(details, strings.ToUpper(cp)+": "+parsed.Detail)
							}
						}
					}
				}
			}
		}
		detail = strings.Join(details, "; ")
	}

	fp, _ := s.store.GetFirewallPolicy(nodeID)
	fwTakeover := fp != nil && fp.TakeoverEnabled
	fwStrict := fp != nil && fp.StrictWhitelist
	fwOpen := false
	if fp != nil {
		hasTCP, hasUDP := false, false
		for _, pr := range fp.PublicPorts {
			if pr.Port != port {
				continue
			}
			switch strings.ToLower(pr.Proto) {
			case "both":
				hasTCP, hasUDP = true, true
			case "tcp":
				hasTCP = true
			case "udp":
				hasUDP = true
			}
		}
		switch proto {
		case "both":
			fwOpen = hasTCP && hasUDP
		case "udp":
			fwOpen = hasUDP
		default:
			fwOpen = hasTCP
		}
	}
	willAutoOpen := fwTakeover && fwStrict && !fwOpen
	isNAT := node.SysMetrics != nil && node.SysMetrics.IsNAT
	lowMem := node.SysMetrics != nil && node.SysMetrics.LowMemory
	isRoot := node.SysMetrics == nil || node.SysMetrics.IsRoot
	natRange, _, _ := s.store.GetKV("node_nat_ports:" + nodeID)
	inNATRange := true
	if isNAT && natRange != "" {
		if lo, hi, ok := parsePortRange(natRange); ok {
			inNATRange = port >= lo && port <= hi
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"port":                   port,
		"proto":                  proto,
		"agent_checked":          agentChecked,
		"in_use":                 inUse,
		"detail":                 detail,
		"occupied_by_proxy":      occupiedByProxy,
		"occupied_protocol":      occupiedProto,
		"occupied_protocol_name": occupiedProtoName,
		"occupied_transport":     occupiedTransport,
		"occupied_port":          occupiedPort,
		"firewall_takeover":      fwTakeover,
		"firewall_strict":   fwStrict,
		"firewall_open":     fwOpen,
		"will_auto_open":    willAutoOpen,
		"is_nat":            isNAT,
		"nat_port_range":    natRange,
		"in_nat_range":      inNATRange,
		"low_memory":        lowMem,
		"needs_root_port":   port <= 1024 && !isRoot,
	})
}
