package master

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/HANLINGVABCN/omnipulse/internal/proxydeploy"
	"github.com/HANLINGVABCN/omnipulse/internal/storage"
)

const (
	NATEntryModeAuto   = "auto"
	NATEntryModeCustom = "custom"
	NATEntryModeIPv6   = "ipv6"

	maxNATPortRules = 200
)

// NATPortRule represents a single port, port range, or asymmetric external->internal mapping
// allocated by a NAT VPS provider.
type NATPortRule struct {
	ExternalStart int    `json:"external_start"`
	ExternalEnd   int    `json:"external_end,omitempty"`
	InternalStart int    `json:"internal_start,omitempty"`
	Proto         string `json:"proto,omitempty"`  // both | tcp | udp
	Remark        string `json:"remark,omitempty"` // optional user note
}

// NATConfig stores a node's unified NAT entry address and port mapping pool.
type NATConfig struct {
	EntryMode string        `json:"entry_mode,omitempty"` // auto | custom | ipv6
	EntryHost string        `json:"entry_host,omitempty"` // custom public ingress IP or DDNS domain
	Rules     []NATPortRule `json:"rules,omitempty"`
}

// NATPortMatch describes how a local listen port + transport matches a node's NAT rules.
type NATPortMatch struct {
	HasRules          bool   `json:"has_rules"`
	Covered           bool   `json:"covered"`
	PortMatched       bool   `json:"port_matched"`
	ProtoMismatch     bool   `json:"proto_mismatch"`
	AllowedProto      string `json:"allowed_proto,omitempty"`
	AmbiguousExternal bool   `json:"ambiguous_external"`
	ExternalPort      int    `json:"external_port"`
	TCPExternalPort   int    `json:"tcp_external_port,omitempty"`
	UDPExternalPort   int    `json:"udp_external_port,omitempty"`
}

// ResolvedProxyEndpoint describes the effective public connection endpoint for a proxy inbound.
type ResolvedProxyEndpoint struct {
	Host             string `json:"connect_host"`
	Port             int    `json:"connect_port"`
	ListenPort       int    `json:"listen_port"`
	IsMapped         bool   `json:"is_mapped"`
	EntrySource      string `json:"entry_source"` // nat_custom | nat_ipv6 | auto
	IPv6Direct       bool   `json:"ipv6_direct,omitempty"`
	HasRules         bool   `json:"has_rules"`
	NATCovered       bool   `json:"nat_covered"`
	NATProtoMismatch bool   `json:"nat_proto_mismatch,omitempty"`
	NATAllowedProto  string `json:"nat_allowed_proto,omitempty"`
	NATConflict      bool   `json:"nat_conflict,omitempty"`
}

func (r NATPortRule) EffectiveExternalEnd() int {
	if r.ExternalEnd > 0 {
		return r.ExternalEnd
	}
	return r.ExternalStart
}

func (r NATPortRule) EffectiveInternalStart() int {
	if r.InternalStart > 0 {
		return r.InternalStart
	}
	return r.ExternalStart
}

func (r NATPortRule) EffectiveInternalEnd() int {
	return r.EffectiveInternalStart() + (r.EffectiveExternalEnd() - r.ExternalStart)
}

func (r NATPortRule) IsMapped() bool {
	return r.EffectiveInternalStart() != r.ExternalStart
}

func (r NATPortRule) EffectiveProto() string {
	switch strings.ToLower(strings.TrimSpace(r.Proto)) {
	case "tcp":
		return "tcp"
	case "udp":
		return "udp"
	default:
		return "both"
	}
}

func (r NATPortRule) CoversTCP() bool {
	p := r.EffectiveProto()
	return p == "both" || p == "tcp"
}

func (r NATPortRule) CoversUDP() bool {
	p := r.EffectiveProto()
	return p == "both" || p == "udp"
}

// Format renders the rule in canonical compact expression form, e.g.
// "20000-20050", "20001/tcp", "35000->8443/udp", "30000-30009->10000-10009".
func (r NATPortRule) Format() string {
	extEnd := r.EffectiveExternalEnd()
	intStart := r.EffectiveInternalStart()
	intEnd := r.EffectiveInternalEnd()

	extStr := strconv.Itoa(r.ExternalStart)
	if extEnd > r.ExternalStart {
		extStr = fmt.Sprintf("%d-%d", r.ExternalStart, extEnd)
	}
	out := extStr
	if intStart != r.ExternalStart {
		intStr := strconv.Itoa(intStart)
		if intEnd > intStart {
			intStr = fmt.Sprintf("%d-%d", intStart, intEnd)
		}
		out = extStr + "->" + intStr
	}
	if p := r.EffectiveProto(); p != "both" {
		out += "/" + p
	}
	return out
}

// Summary returns a comma-separated canonical summary of all port rules.
func (c NATConfig) Summary() string {
	if len(c.Rules) == 0 {
		return ""
	}
	parts := make([]string, 0, len(c.Rules))
	for _, r := range c.Rules {
		parts = append(parts, r.Format())
	}
	return strings.Join(parts, ", ")
}

func (c NATConfig) IsEmpty() bool {
	mode := strings.ToLower(strings.TrimSpace(c.EntryMode))
	return (mode == "" || mode == NATEntryModeAuto) && strings.TrimSpace(c.EntryHost) == "" && len(c.Rules) == 0
}

func normalizeNATProto(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "both", "all", "tcp+udp", "tcp/udp", "udp+tcp":
		return "both", nil
	case "tcp":
		return "tcp", nil
	case "udp":
		return "udp", nil
	default:
		return "", fmt.Errorf("不支持的传输协议 %q（仅支持 tcp / udp / both）", raw)
	}
}

func normalizeNATEntryHost(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil
	}
	low := strings.ToLower(s)
	for _, pfx := range []string{"https://", "http://", "tcp://", "udp://"} {
		if strings.HasPrefix(low, pfx) {
			s = strings.TrimSpace(s[len(pfx):])
			break
		}
	}
	s = strings.TrimRight(s, "/")
	if strings.ContainsAny(s, " \t\r\n/@?#\\") {
		return "", errors.New("公网入口地址包含非法字符，请仅填写 IPv4、IPv6 或域名")
	}

	// Bare IP (IPv4 or IPv6)
	if addr, err := netip.ParseAddr(s); err == nil {
		return addr.Unmap().String(), nil
	}
	// Bracketed bare IPv6 "[2400:...]"
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		inner := s[1 : len(s)-1]
		if addr, err := netip.ParseAddr(inner); err == nil {
			return addr.Unmap().String(), nil
		}
		return "", errors.New("公网入口 IPv6 地址格式无效")
	}
	// Reject host:port explicitly with a helpful message
	if _, _, err := net.SplitHostPort(s); err == nil {
		return "", errors.New("入口地址仅需填 IP 或域名（无需附带端口，端口映射请在下方规则中配置）")
	}
	// Valid domain name (DDNS / custom domain)
	if dom, ok := IsDDNSDomain(s); ok {
		return dom, nil
	}
	return "", errors.New("公网入口地址格式无效（支持 IPv4、IPv6 或合法域名）")
}

func truncateRunes(s string, max int) string {
	s = strings.TrimSpace(s)
	if max <= 0 {
		return ""
	}
	runes := []rune(s)
	if len(runes) <= max {
		return s
	}
	return string(runes[:max])
}

// NormalizeAndValidateNATConfig validates and normalizes a NATConfig struct.
func NormalizeAndValidateNATConfig(in NATConfig) (NATConfig, error) {
	mode := strings.ToLower(strings.TrimSpace(in.EntryMode))
	rawHost := strings.TrimSpace(in.EntryHost)
	if mode == "" {
		if rawHost != "" {
			mode = NATEntryModeCustom
		} else {
			mode = NATEntryModeAuto
		}
	}
	switch mode {
	case NATEntryModeAuto, NATEntryModeCustom, NATEntryModeIPv6:
	default:
		return NATConfig{}, fmt.Errorf("无效的入口模式 %q（仅支持 auto / custom / ipv6）", in.EntryMode)
	}

	var host string
	if mode == NATEntryModeCustom {
		if rawHost == "" {
			return NATConfig{}, errors.New("选择「自定义入口」时，请填写公网入口 IP 或 DDNS 域名")
		}
		normHost, err := normalizeNATEntryHost(rawHost)
		if err != nil {
			return NATConfig{}, err
		}
		host = normHost
	}

	if len(in.Rules) > maxNATPortRules {
		return NATConfig{}, fmt.Errorf("端口规则过多（最多支持 %d 条）", maxNATPortRules)
	}

	type dedupKey struct {
		extStart int
		extEnd   int
		intStart int
		proto    string
	}
	seen := make(map[dedupKey]int, len(in.Rules))
	rules := make([]NATPortRule, 0, len(in.Rules))

	for i, r := range in.Rules {
		if r.ExternalStart < 1 || r.ExternalStart > 65535 {
			return NATConfig{}, fmt.Errorf("第 %d 条规则外网起始端口 %d 超出 1～65535 范围", i+1, r.ExternalStart)
		}
		extEnd := r.ExternalEnd
		if extEnd == 0 {
			extEnd = r.ExternalStart
		}
		if extEnd < r.ExternalStart || extEnd > 65535 {
			return NATConfig{}, fmt.Errorf("第 %d 条规则外网端口段 %d-%d 无效（起始须 ≤ 结束且在 1～65535 内）", i+1, r.ExternalStart, extEnd)
		}
		intStart := r.InternalStart
		if intStart == 0 {
			intStart = r.ExternalStart
		}
		if intStart < 1 || intStart > 65535 {
			return NATConfig{}, fmt.Errorf("第 %d 条规则内网起始端口 %d 超出 1～65535 范围", i+1, intStart)
		}
		span := extEnd - r.ExternalStart
		if intStart+span > 65535 {
			return NATConfig{}, fmt.Errorf("第 %d 条规则内网端口段 %d-%d 超出 65535 上限", i+1, intStart, intStart+span)
		}
		proto, err := normalizeNATProto(r.Proto)
		if err != nil {
			return NATConfig{}, fmt.Errorf("第 %d 条规则：%w", i+1, err)
		}
		remark := truncateRunes(r.Remark, 64)
		nr := NATPortRule{
			ExternalStart: r.ExternalStart,
			ExternalEnd:   extEnd,
			InternalStart: intStart,
			Proto:         proto,
			Remark:        remark,
		}
		dk := dedupKey{extStart: nr.ExternalStart, extEnd: nr.ExternalEnd, intStart: nr.InternalStart, proto: nr.Proto}
		if idx, dup := seen[dk]; dup {
			if rules[idx].Remark == "" && nr.Remark != "" {
				rules[idx].Remark = nr.Remark
			}
			continue
		}
		seen[dk] = len(rules)
		rules = append(rules, nr)
	}

	// Verify no conflicting external port mappings for the same internal port + protocol
	for i := 0; i < len(rules); i++ {
		a := rules[i]
		aIntStart := a.EffectiveInternalStart()
		aIntEnd := a.EffectiveInternalEnd()
		aOffset := a.ExternalStart - aIntStart
		for j := i + 1; j < len(rules); j++ {
			b := rules[j]
			bIntStart := b.EffectiveInternalStart()
			bIntEnd := b.EffectiveInternalEnd()
			lo := aIntStart
			if bIntStart > lo {
				lo = bIntStart
			}
			hi := aIntEnd
			if bIntEnd < hi {
				hi = bIntEnd
			}
			if lo > hi {
				continue
			}
			bOffset := b.ExternalStart - bIntStart
			if aOffset == bOffset {
				continue
			}
			var conflictProto string
			if a.CoversTCP() && b.CoversTCP() {
				conflictProto = "TCP"
			} else if a.CoversUDP() && b.CoversUDP() {
				conflictProto = "UDP"
			}
			if conflictProto != "" {
				return NATConfig{}, fmt.Errorf("端口映射冲突：内网端口 %d (%s) 同时被映射到外网端口 %d 与 %d", lo, conflictProto, lo+aOffset, lo+bOffset)
			}
		}
	}

	return NATConfig{
		EntryMode: mode,
		EntryHost: host,
		Rules:     rules,
	}, nil
}

func parseSingleOrRange(raw string) (int, int, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, 0, errors.New("端口不能为空")
	}
	if strings.Contains(s, "-") {
		parts := strings.Split(s, "-")
		if len(parts) != 2 {
			return 0, 0, fmt.Errorf("端口段 %q 格式错误", raw)
		}
		lo, err1 := strconv.Atoi(strings.TrimSpace(parts[0]))
		hi, err2 := strconv.Atoi(strings.TrimSpace(parts[1]))
		if err1 != nil || err2 != nil || lo < 1 || hi > 65535 || lo > hi {
			return 0, 0, fmt.Errorf("端口段 %q 无效（需满足 1 ≤ 起始 ≤ 结束 ≤ 65535）", raw)
		}
		return lo, hi, nil
	}
	p, err := strconv.Atoi(s)
	if err != nil || p < 1 || p > 65535 {
		return 0, 0, fmt.Errorf("端口 %q 无效（需在 1～65535 之间）", raw)
	}
	return p, p, nil
}

// ParseNATPortExpr parses flexible NAT port rules expressions.
// Supported examples (comma, semicolon, newline, or space separated):
//   - "20000-20050"
//   - "20001"
//   - "20001/tcp, 20002/udp, 30000-30010"
//   - "35000->8443", "35000:8443/tcp"
//   - "30000-30009->10000-10009", "30000-30009:10000"
func ParseNATPortExpr(raw string) ([]NATPortRule, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, nil
	}
	replacer := strings.NewReplacer(
		"，", ",",
		"；", ";",
		"：", ":",
		"→", "->",
		"=>", "->",
		"～", "-",
		"~", "-",
		"—", "-",
		"–", "-",
	)
	s = replacer.Replace(s)

	// Collapse spaces around structural operators so "35000 -> 8443 / tcp" stays a single token
	for _, op := range []string{"->", ":", "-", "/"} {
		for strings.Contains(s, " "+op) {
			s = strings.ReplaceAll(s, " "+op, op)
		}
		for strings.Contains(s, op+" ") {
			s = strings.ReplaceAll(s, op+" ", op)
		}
	}

	tokens := strings.FieldsFunc(s, func(r rune) bool {
		return r == ',' || r == ';' || r == '\n' || r == '\r' || r == '\t' || r == ' '
	})
	if len(tokens) == 0 {
		return nil, nil
	}

	rules := make([]NATPortRule, 0, len(tokens))
	for _, tok := range tokens {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		proto := "both"
		body := tok
		if idx := strings.LastIndex(tok, "/"); idx >= 0 {
			pNorm, err := normalizeNATProto(tok[idx+1:])
			if err != nil {
				return nil, fmt.Errorf("规则 %q：%w", tok, err)
			}
			proto = pNorm
			body = strings.TrimSpace(tok[:idx])
		}

		var extPart, intPart string
		hasMapping := false
		if strings.Contains(body, "->") {
			sp := strings.Split(body, "->")
			if len(sp) != 2 {
				return nil, fmt.Errorf("映射规则 %q 格式错误，请使用 外网端口->内网端口", tok)
			}
			extPart, intPart, hasMapping = sp[0], sp[1], true
		} else if strings.Contains(body, ":") {
			sp := strings.Split(body, ":")
			if len(sp) != 2 {
				return nil, fmt.Errorf("映射规则 %q 格式错误，请使用 外网端口:内网端口", tok)
			}
			extPart, intPart, hasMapping = sp[0], sp[1], true
		} else {
			extPart = body
		}

		extLo, extHi, err := parseSingleOrRange(extPart)
		if err != nil {
			return nil, fmt.Errorf("规则 %q：%w", tok, err)
		}
		intLo := extLo
		if hasMapping {
			iLo, iHi, iErr := parseSingleOrRange(intPart)
			if iErr != nil {
				return nil, fmt.Errorf("规则 %q 内网部分：%w", tok, iErr)
			}
			extSpan := extHi - extLo
			intSpan := iHi - iLo
			if intSpan > 0 && intSpan != extSpan {
				return nil, fmt.Errorf("规则 %q 外网端口段长度(%d)与内网端口段长度(%d)不一致", tok, extSpan+1, intSpan+1)
			}
			if iLo+extSpan > 65535 {
				return nil, fmt.Errorf("规则 %q 内网映射端口超出 65535 上限", tok)
			}
			intLo = iLo
		}

		rules = append(rules, NATPortRule{
			ExternalStart: extLo,
			ExternalEnd:   extHi,
			InternalStart: intLo,
			Proto:         proto,
		})
	}

	normCfg, err := NormalizeAndValidateNATConfig(NATConfig{Rules: rules})
	if err != nil {
		return nil, err
	}
	return normCfg.Rules, nil
}

// MatchInternalPort checks whether internalPort + transport ("tcp" | "udp" | "both") is covered
// by the NAT rules and resolves the corresponding public external port.
func (c NATConfig) MatchInternalPort(internalPort int, transport string) NATPortMatch {
	if len(c.Rules) == 0 {
		return NATPortMatch{
			HasRules:     false,
			Covered:      true,
			ExternalPort: internalPort,
		}
	}
	tr := strings.ToLower(strings.TrimSpace(transport))
	if tr == "" {
		tr = "tcp"
	}

	var tcpMatched, udpMatched bool
	var tcpExt, udpExt int
	for _, r := range c.Rules {
		intStart := r.EffectiveInternalStart()
		intEnd := r.EffectiveInternalEnd()
		if internalPort < intStart || internalPort > intEnd {
			continue
		}
		ext := r.ExternalStart + (internalPort - intStart)
		if r.CoversTCP() && !tcpMatched {
			tcpMatched = true
			tcpExt = ext
		}
		if r.CoversUDP() && !udpMatched {
			udpMatched = true
			udpExt = ext
		}
	}

	if !tcpMatched && !udpMatched {
		return NATPortMatch{
			HasRules:     true,
			Covered:      false,
			PortMatched:  false,
			ExternalPort: internalPort,
		}
	}

	allowed := "both"
	if tcpMatched && !udpMatched {
		allowed = "tcp"
	} else if !tcpMatched && udpMatched {
		allowed = "udp"
	}

	res := NATPortMatch{
		HasRules:        true,
		PortMatched:     true,
		AllowedProto:    allowed,
		TCPExternalPort: tcpExt,
		UDPExternalPort: udpExt,
		ExternalPort:    internalPort,
	}

	switch tr {
	case "tcp":
		if tcpMatched {
			res.Covered = true
			res.ExternalPort = tcpExt
		} else {
			res.ProtoMismatch = true
			res.ExternalPort = udpExt
		}
	case "udp":
		if udpMatched {
			res.Covered = true
			res.ExternalPort = udpExt
		} else {
			res.ProtoMismatch = true
			res.ExternalPort = tcpExt
		}
	case "both":
		if tcpMatched && udpMatched {
			if tcpExt == udpExt {
				res.Covered = true
				res.ExternalPort = tcpExt
			} else {
				res.AmbiguousExternal = true
				res.ExternalPort = tcpExt
			}
		} else {
			res.ProtoMismatch = true
			if tcpMatched {
				res.ExternalPort = tcpExt
			} else {
				res.ExternalPort = udpExt
			}
		}
	default:
		if tcpMatched {
			res.Covered = true
			res.ExternalPort = tcpExt
		} else {
			res.Covered = true
			res.ExternalPort = udpExt
		}
	}
	return res
}

func (s *Server) loadNodeNATConfig(nodeID string) NATConfig {
	if s == nil || s.store == nil || strings.TrimSpace(nodeID) == "" {
		return NATConfig{EntryMode: NATEntryModeAuto}
	}
	if raw, ok, _ := s.store.GetKV("node_nat_config:" + nodeID); ok && strings.TrimSpace(raw) != "" {
		var cfg NATConfig
		if err := json.Unmarshal([]byte(raw), &cfg); err == nil {
			if norm, nErr := NormalizeAndValidateNATConfig(cfg); nErr == nil {
				return norm
			}
		}
	}
	// Transparent legacy migration from "node_nat_ports:<nodeID>"
	if legacy, ok, _ := s.store.GetKV("node_nat_ports:" + nodeID); ok && strings.TrimSpace(legacy) != "" {
		if rules, err := ParseNATPortExpr(legacy); err == nil {
			return NATConfig{
				EntryMode: NATEntryModeAuto,
				Rules:     rules,
			}
		}
	}
	return NATConfig{EntryMode: NATEntryModeAuto}
}

func (s *Server) saveNodeNATConfig(nodeID string, in NATConfig) (NATConfig, error) {
	norm, err := NormalizeAndValidateNATConfig(in)
	if err != nil {
		return NATConfig{}, err
	}
	if norm.IsEmpty() {
		_ = s.store.SetKV("node_nat_config:"+nodeID, "")
		_ = s.store.SetKV("node_nat_ports:"+nodeID, "")
		return norm, nil
	}
	raw, err := json.Marshal(norm)
	if err != nil {
		return NATConfig{}, err
	}
	if err := s.store.SetKV("node_nat_config:"+nodeID, string(raw)); err != nil {
		return NATConfig{}, err
	}
	_ = s.store.SetKV("node_nat_ports:"+nodeID, norm.Summary())
	return norm, nil
}

// resolveProxyInboundEndpoint computes the effective client-facing host & external port
// for a proxy inbound on a node, taking NAT entry overrides and port mappings into account.
func (s *Server) resolveProxyInboundEndpoint(node storage.NodeRecord, listenPort int, proto string) ResolvedProxyEndpoint {
	natCfg := s.loadNodeNATConfig(node.ID)
	transport := strings.ToLower(strings.TrimSpace(proto))
	if transport != "tcp" && transport != "udp" && transport != "both" {
		if transport != "" {
			transport = proxydeploy.TransportForProtocol(transport)
		} else {
			transport = "tcp"
		}
	}

	ep := ResolvedProxyEndpoint{
		ListenPort:  listenPort,
		Port:        listenPort,
		EntrySource: "auto",
		HasRules:    len(natCfg.Rules) > 0,
		NATCovered:  true,
	}

	// IPv6 direct mode: bypass IPv4 NAT port rewrite/restriction when node has a public IPv6
	if natCfg.EntryMode == NATEntryModeIPv6 && strings.TrimSpace(node.PublicIPv6) != "" {
		ep.Host = strings.TrimSpace(node.PublicIPv6)
		ep.EntrySource = "nat_ipv6"
		ep.IPv6Direct = true
		ep.NATCovered = true
		return ep
	}

	match := natCfg.MatchInternalPort(listenPort, transport)
	ep.HasRules = match.HasRules
	ep.NATCovered = match.Covered
	ep.NATProtoMismatch = match.ProtoMismatch
	ep.NATAllowedProto = match.AllowedProto
	ep.NATConflict = match.AmbiguousExternal
	if match.ExternalPort > 0 {
		ep.Port = match.ExternalPort
	}
	ep.IsMapped = ep.Port > 0 && listenPort > 0 && ep.Port != listenPort

	if natCfg.EntryMode == NATEntryModeCustom && natCfg.EntryHost != "" {
		ep.Host = natCfg.EntryHost
		ep.EntrySource = "nat_custom"
		return ep
	}

	probePort := ep.Port
	if probePort <= 0 {
		probePort = listenPort
	}
	ep.Host = s.resolveProxyInboundHost(node, probePort, proto)
	return ep
}

// refreshNodeProxyShareURIs rebuilds stored share URIs for a node's proxy inbounds
// after its NAT entry host or port mappings change.
func (s *Server) refreshNodeProxyShareURIs(nodeID string) int {
	if s == nil || s.store == nil {
		return 0
	}
	node, err := s.store.GetNodeByID(s.cfg.TenantID, nodeID)
	if err != nil || node == nil {
		return 0
	}
	inbs, err := s.store.ListProxyInbounds(nodeID)
	if err != nil {
		return 0
	}
	updated := 0
	for _, inb := range inbs {
		if len(inb.ConfigJSON) == 0 || inb.ListenPort <= 0 {
			continue
		}
		spec, pErr := proxydeploy.ParseInboundSpec(inb.ConfigJSON)
		if pErr != nil {
			continue
		}
		ep := s.resolveProxyInboundEndpoint(*node, inb.ListenPort, inb.Protocol)
		host := ep.Host
		if host == "" {
			host = "YOUR_SERVER_IP"
		}
		uri := proxydeploy.BuildShareURIWithPort(spec, node.Alias, host, ep.Port)
		if uri != "" && uri != inb.ShareURI {
			inb.ShareURI = uri
			if s.store.UpsertProxyInbound(inb) == nil {
				updated++
			}
		}
	}
	return updated
}
