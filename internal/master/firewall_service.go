package master

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
	"github.com/HANLINGVABCN/omnipulse/internal/storage"
)

// ResolveManagedNodeID resolves either an exact node ID or a unique case-insensitive alias.
func (s *Server) ResolveManagedNodeID(query string) (*storage.NodeRecord, error) {
	q := strings.TrimSpace(query)
	if q == "" {
		return nil, errors.New("节点标识不能为空")
	}
	if n, err := s.store.GetNodeByID(s.cfg.TenantID, q); err == nil && n != nil {
		return n, nil
	}
	nodes, err := s.store.ListNodes(s.cfg.TenantID, "")
	if err != nil {
		return nil, err
	}
	var matches []storage.NodeRecord
	for _, n := range nodes {
		if n.NodeType == "proxy" {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(n.Alias), q) || strings.EqualFold(strings.TrimSpace(n.ID), q) {
			matches = append(matches, n)
		}
	}
	switch len(matches) {
	case 1:
		cp := matches[0]
		return &cp, nil
	case 0:
		return nil, fmt.Errorf("未找到节点 %q", q)
	default:
		return nil, fmt.Errorf("节点名 %q 匹配到多个节点，请改用唯一 node_id", q)
	}
}

// ValidateAndNormalizeManualPorts sanitizes user-supplied manual firewall port rules,
// rejecting invalid port ranges or malformed allow_ips entries.
func ValidateAndNormalizeManualPorts(in []protocol.FirewallPortRule) ([]protocol.FirewallPortRule, error) {
	out := make([]protocol.FirewallPortRule, 0, len(in))
	for _, p := range in {
		if p.Source == "system" || p.Source == "proxy" || p.Source == "site" {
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
				return nil, fmt.Errorf("端口段无效：%d-%d", p.Port, p.PortEnd)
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
						return nil, fmt.Errorf("无效的来源网段: %s", tok)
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
						return nil, fmt.Errorf("无效的来源 IP: %s", tok)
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
				return nil, errors.New("协议栈选择了「仅 IPv4」，但限定来源 IP 中未包含任何 IPv4 地址")
			}
			if p.IPFamily == "ipv6" && !hasV6 {
				return nil, errors.New("协议栈选择了「仅 IPv6」，但限定来源 IP 中未包含任何 IPv6 地址")
			}
			p.AllowIPs = strings.Join(norm, ",")
		}
		p.Remark = strings.TrimSpace(p.Remark)
		p.Source = "manual"
		out = append(out, p)
	}
	return out, nil
}

// SetNodeManualFirewallPorts replaces a node's manual public port rules while preserving
// proxy/system/site managed rules, enforces ProtectedLock, persists to SQLite, and pushes nftables.
func (s *Server) SetNodeManualFirewallPorts(nodeID string, ports []protocol.FirewallPortRule) (*storage.FirewallPolicyRecord, error) {
	node, err := s.store.GetNodeByID(s.cfg.TenantID, nodeID)
	if err != nil || node == nil {
		return nil, fmt.Errorf("节点 %s 不存在", nodeID)
	}
	if node.ProtectedLock {
		return nil, fmt.Errorf("节点 %s 已开启高敏保护锁，禁止修改防火墙规则", node.Alias)
	}
	fp, err := s.store.GetFirewallPolicy(nodeID)
	if err != nil {
		return nil, err
	}
	cleanManual, err := ValidateAndNormalizeManualPorts(ports)
	if err != nil {
		return nil, err
	}
	var merged []protocol.FirewallPortRule
	for _, p := range fp.PublicPorts {
		if p.Source == "proxy" {
			merged = append(merged, p)
		}
	}
	merged = append(merged, cleanManual...)
	fp.PublicPorts = merged
	if err := s.store.SaveFirewallPolicy(*fp); err != nil {
		return nil, err
	}
	if fp.TakeoverEnabled {
		_ = s.hub.PushFirewallNode(nodeID, false)
	}
	resp := *fp
	resp.PublicPorts = s.hub.EffectiveFirewallPorts(nodeID, fp.PublicPorts)
	return &resp, nil
}

// CommitNodeFirewall confirms a node's pending 60s anti-lockout watchdog revision.
func (s *Server) CommitNodeFirewall(nodeID string) (int64, error) {
	node, err := s.store.GetNodeByID(s.cfg.TenantID, nodeID)
	if err != nil || node == nil {
		return 0, fmt.Errorf("节点 %s 不存在", nodeID)
	}
	if node.ProtectedLock {
		return 0, fmt.Errorf("节点 %s 已开启高敏保护锁，禁止修改防火墙规则", node.Alias)
	}
	fp, err := s.store.GetFirewallPolicy(nodeID)
	if err != nil {
		return 0, err
	}
	rev := fp.AppliedRevision
	if rt := s.hub.NodeRuntime(nodeID); rt.Firewall != nil && rt.Firewall.AppliedRevision > 0 {
		rev = rt.Firewall.AppliedRevision
	}
	if err := s.hub.SendCommand(nodeID, protocol.CommandPayload{
		Action: protocol.CmdFirewallCommit,
		Params: map[string]string{"revision": strconv.FormatInt(rev, 10)},
	}); err != nil {
		return rev, err
	}
	fp.State = "active"
	_ = s.store.SaveFirewallPolicy(*fp)
	return rev, nil
}

// BuildFirewallNodeSummary returns a structured firewall snapshot for MCP / CLI consumers.
func (s *Server) BuildFirewallNodeSummary(ctx context.Context, nodeID string, includeLive bool) (map[string]any, error) {
	node, err := s.store.GetNodeByID(s.cfg.TenantID, nodeID)
	if err != nil || node == nil {
		return nil, fmt.Errorf("节点 %s 不存在", nodeID)
	}
	fp, err := s.store.GetFirewallPolicy(nodeID)
	if err != nil {
		return nil, err
	}
	effPorts := s.hub.EffectiveFirewallPorts(nodeID, fp.PublicPorts)
	st := fp.State
	if st == "" {
		st = "inactive"
	}
	rt := s.hub.NodeRuntime(nodeID)
	if rt.Firewall != nil && rt.Firewall.State != "" {
		st = rt.Firewall.State
	}
	manualPorts := make([]protocol.FirewallPortRule, 0)
	proxyPorts := make([]protocol.FirewallPortRule, 0)
	systemPorts := make([]protocol.FirewallPortRule, 0)
	sitePorts := make([]protocol.FirewallPortRule, 0)
	for _, p := range effPorts {
		switch p.Source {
		case "proxy":
			proxyPorts = append(proxyPorts, p)
		case "system":
			systemPorts = append(systemPorts, p)
		case "site":
			sitePorts = append(sitePorts, p)
		default:
			manualPorts = append(manualPorts, p)
		}
	}
	out := map[string]any{
		"node_id":          node.ID,
		"alias":            node.Alias,
		"status":           node.Status,
		"protected_lock":   node.ProtectedLock,
		"takeover_enabled": fp.TakeoverEnabled,
		"strict_whitelist": fp.StrictWhitelist,
		"state":            st,
		"applied_revision": fp.AppliedRevision,
		"public_ports":     effPorts,
		"manual_ports":     manualPorts,
		"proxy_ports":      proxyPorts,
		"system_ports":     systemPorts,
		"site_ports":       sitePorts,
	}
	if rt.Firewall != nil {
		out["blocked_packets"] = rt.Firewall.BlockedPackets
		if rt.Firewall.ConfirmDeadline != nil {
			out["confirm_deadline"] = rt.Firewall.ConfirmDeadline
		}
		if rt.Firewall.LastErr != "" {
			out["last_err"] = rt.Firewall.LastErr
		}
	}
	if includeLive {
		out["listening_ports"] = s.queryAgentListeningPorts(ctx, nodeID)
		if bl := s.queryAgentSecurityBaseline(ctx, nodeID); bl != nil {
			out["security_baseline"] = bl
		}
	}
	return out, nil
}
