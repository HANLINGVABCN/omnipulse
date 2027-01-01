package proxydeploy

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// CustomHop represents one atomic proxy node (either OmniPulse project-built or user-imported).
type CustomHop struct {
	RefID       string         `json:"ref_id,omitempty"` // e.g. "op:<nodeID>:<proto>" or "ext:<id>"
	Source      string         `json:"source,omitempty"` // "project" | "custom"
	Name        string         `json:"name"`
	Protocol    string         `json:"protocol"`
	Server       string         `json:"server"`
	ServerPinned bool           `json:"server_pinned,omitempty"`
	Port         int            `json:"port"`
	Fingerprint string         `json:"fingerprint"`
	ClashProxy  map[string]any `json:"clash_proxy,omitempty"`
	ShareURI    string         `json:"share_uri,omitempty"`
}

// CustomEntry represents one node row (either a single node or a multi-hop chain A -> B -> C).
type CustomEntry struct {
	ID           string      `json:"id,omitempty"`
	Name         string      `json:"name"`
	Kind         string      `json:"kind"` // "single" | "chain"
	Hops         []CustomHop `json:"hops"`
	Fingerprint  string      `json:"fingerprint"`
	Duplicate    bool        `json:"duplicate,omitempty"`
	DupSource    string      `json:"dup_source,omitempty"` // "project" | "existing" | "batch"
	DupMatchName string      `json:"dup_match_name,omitempty"`
}

// NormalizeProxyProtocol maps protocol aliases from Clash/sing-box/URI/OmniPulse to one canonical token.
func NormalizeProxyProtocol(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "vless", "vless_reality":
		return "vless"
	case "vmess", "vmess_ws":
		return "vmess"
	case "trojan":
		return "trojan"
	case "ss", "ss2022", "shadowsocks":
		return "ss"
	case "hysteria2", "hy2":
		return "hysteria2"
	case "tuic":
		return "tuic"
	case "socks", "socks5", "socks5h":
		return "socks5"
	case "http", "https":
		return "http"
	case "wireguard", "wg":
		return "wireguard"
	case "anytls":
		return "anytls"
	default:
		return strings.ToLower(strings.TrimSpace(raw))
	}
}

func normalizeServerHost(h string) string {
	h = strings.TrimSpace(strings.ToLower(h))
	h = strings.TrimPrefix(h, "[")
	h = strings.TrimSuffix(h, "]")
	return h
}

func mapStr(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			switch t := v.(type) {
			case string:
				if s := strings.TrimSpace(t); s != "" {
					return s
				}
			case fmt.Stringer:
				if s := strings.TrimSpace(t.String()); s != "" {
					return s
				}
			case int:
				return strconv.Itoa(t)
			case int64:
				return strconv.FormatInt(t, 10)
			case float64:
				return strconv.FormatInt(int64(t), 10)
			}
		}
	}
	return ""
}

func mapInt(m map[string]any, keys ...string) int {
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			switch t := v.(type) {
			case int:
				return t
			case int64:
				return int(t)
			case float64:
				return int(t)
			case string:
				if n, err := strconv.Atoi(strings.TrimSpace(t)); err == nil {
					return n
				}
			}
		}
	}
	return 0
}

func mapBool(m map[string]any, keys ...string) (bool, bool) {
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			switch t := v.(type) {
			case bool:
				return t, true
			case string:
				low := strings.ToLower(strings.TrimSpace(t))
				if low == "true" || low == "1" || low == "yes" {
					return true, true
				}
				if low == "false" || low == "0" || low == "no" {
					return false, true
				}
			case int:
				return t != 0, true
			case float64:
				return t != 0, true
			}
		}
	}
	return false, false
}

func cloneAnyMap(src map[string]any) map[string]any {
	if src == nil {
		return nil
	}
	raw, err := json.Marshal(src)
	if err != nil {
		out := make(map[string]any, len(src))
		for k, v := range src {
			out[k] = v
		}
		return out
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil
	}
	return out
}

// ComputeHopFingerprint produces a deterministic dedup key across project nodes, Clash YAML, sing-box JSON, and share URIs.
func ComputeHopFingerprint(protocol, server string, port int, clashProxy map[string]any) string {
	p := NormalizeProxyProtocol(protocol)
	h := normalizeServerHost(server)
	credParts := []string{
		mapStr(clashProxy, "uuid"),
		mapStr(clashProxy, "password"),
		mapStr(clashProxy, "username"),
		mapStr(clashProxy, "cipher", "method"),
		mapStr(clashProxy, "private-key"),
	}
	credRaw := strings.Join(credParts, "|")
	sum := sha256.Sum256([]byte(credRaw))
	credHash := hex.EncodeToString(sum[:6])
	return fmt.Sprintf("%s|%s|%d|%s", p, h, port, credHash)
}

// ComputeEntryFingerprint builds a canonical fingerprint for either a single node or a chain.
func ComputeEntryFingerprint(hops []CustomHop) string {
	if len(hops) == 0 {
		return ""
	}
	if len(hops) == 1 {
		fp := hops[0].Fingerprint
		if fp == "" {
			fp = ComputeHopFingerprint(hops[0].Protocol, hops[0].Server, hops[0].Port, hops[0].ClashProxy)
		}
		return fp
	}
	fps := make([]string, 0, len(hops))
	for _, h := range hops {
		fp := h.Fingerprint
		if fp == "" {
			fp = ComputeHopFingerprint(h.Protocol, h.Server, h.Port, h.ClashProxy)
		}
		fps = append(fps, fp)
	}
	return "chain|" + strings.Join(fps, "->")
}

// BuildHopFromProjectInbound converts an OmniPulse project SubItem into a CustomHop for unified dedup & chaining.
func BuildHopFromProjectInbound(nodeID string, it SubItem) CustomHop {
	cp := toClashProxy(it)
	if cp != nil {
		delete(cp, "name")
	}
	proto := NormalizeProxyProtocol(it.Spec.Protocol)
	name := it.NodeAlias + "-" + it.Spec.Protocol
	port := it.ServerPort
	if port <= 0 {
		port = it.Spec.ListenPort
	}
	fp := ComputeHopFingerprint(proto, it.ServerHost, port, cp)
	return CustomHop{
		RefID:       "op:" + nodeID + ":" + it.Spec.Protocol,
		Source:      "project",
		Name:        name,
		Protocol:    proto,
		Server:      it.ServerHost,
		Port:        port,
		Fingerprint: fp,
		ClashProxy:  cp,
		ShareURI:    it.ShareURI,
	}
}

// ParseArbitraryProxyConfig automatically detects Clash YAML, sing-box JSON, Base64 subscriptions,
// or plain share URI lists, returning all discovered single nodes and chains.
func ParseArbitraryProxyConfig(rawText string) ([]CustomEntry, string, error) {
	trimmed := strings.TrimSpace(rawText)
	if trimmed == "" {
		return nil, "", fmt.Errorf("请粘贴代理配置或节点链接")
	}

	// 1. Try sing-box JSON first when input starts with '{' or '['
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		if entries, ok := tryParseSingBoxJSON(trimmed); ok && len(entries) > 0 {
			return entries, "singbox_json", nil
		}
	}

	// 2. Try Clash / Mihomo YAML (full config with proxies: or bare proxy list)
	if entries, ok := tryParseClashYAML(trimmed); ok && len(entries) > 0 {
		return entries, "clash_yaml", nil
	}

	// 3. Try Base64 subscription decoding
	if decoded, ok := tryDecodeBase64Sub(trimmed); ok {
		if entries := parseShareURILines(decoded); len(entries) > 0 {
			return entries, "base64", nil
		}
	}

	// 4. Plain text share URIs (possibly mixed with comments/blank lines)
	if entries := parseShareURILines(trimmed); len(entries) > 0 {
		return entries, "raw_uri", nil
	}

	return nil, "", fmt.Errorf("未识别到有效的代理节点（支持 Clash/Mihomo YAML、sing-box JSON、Base64 订阅或 vless/vmess/trojan/ss/hy2/tuic/socks5/http 链接）")
}

func tryParseClashYAML(raw string) ([]CustomEntry, bool) {
	// Quick heuristic to avoid YAML-parsing plain URIs
	if strings.HasPrefix(raw, "vless://") || strings.HasPrefix(raw, "vmess://") ||
		strings.HasPrefix(raw, "trojan://") || strings.HasPrefix(raw, "ss://") ||
		strings.HasPrefix(raw, "hy2://") || strings.HasPrefix(raw, "hysteria2://") ||
		strings.HasPrefix(raw, "tuic://") || strings.HasPrefix(raw, "socks5://") ||
		strings.HasPrefix(raw, "anytls://") {
		return nil, false
	}

	var rawProxies []map[string]any
	var doc struct {
		Proxies []map[string]any `yaml:"proxies"`
	}
	if err := yaml.Unmarshal([]byte(raw), &doc); err == nil && len(doc.Proxies) > 0 {
		rawProxies = doc.Proxies
	} else {
		var bare []map[string]any
		if err2 := yaml.Unmarshal([]byte(raw), &bare); err2 == nil && len(bare) > 0 {
			rawProxies = bare
		}
	}
	if len(rawProxies) == 0 {
		return nil, false
	}

	// Convert raw proxy maps to JSON-friendly maps & index by name
	type parsedRaw struct {
		name        string
		dialerProxy string
		hop         CustomHop
	}
	byName := make(map[string]parsedRaw, len(rawProxies))
	ordered := make([]parsedRaw, 0, len(rawProxies))

	for _, rm := range rawProxies {
		m := normalizeYAMLMap(rm)
		typ := NormalizeProxyProtocol(mapStr(m, "type"))
		server := mapStr(m, "server")
		port := mapInt(m, "port")
		if typ == "" || server == "" || port <= 0 {
			continue
		}
		name := mapStr(m, "name")
		if name == "" {
			name = fmt.Sprintf("%s-%s:%d", typ, server, port)
		}
		dialer := strings.TrimSpace(mapStr(m, "dialer-proxy"))
		if strings.EqualFold(dialer, "DIRECT") || strings.EqualFold(dialer, "REJECT") {
			dialer = ""
		}

		cleanMap := cloneAnyMap(m)
		delete(cleanMap, "name")
		delete(cleanMap, "dialer-proxy")
		cleanMap["type"] = typ
		cleanMap["server"] = server
		cleanMap["port"] = port

		hop := CustomHop{
			Source:      "custom",
			Name:        name,
			Protocol:    typ,
			Server:      server,
			Port:        port,
			Fingerprint: ComputeHopFingerprint(typ, server, port, cleanMap),
			ClashProxy:  cleanMap,
			ShareURI:    BuildShareURIFromClashProxy(name, cleanMap),
		}
		pr := parsedRaw{name: name, dialerProxy: dialer, hop: hop}
		if _, dup := byName[name]; !dup {
			byName[name] = pr
		}
		ordered = append(ordered, pr)
	}
	if len(ordered) == 0 {
		return nil, false
	}

	entries := make([]CustomEntry, 0, len(ordered))
	for _, pr := range ordered {
		if pr.dialerProxy != "" {
			// Walk dialer-proxy chain (root entry -> ... -> pr)
			chainHops := []CustomHop{pr.hop}
			visited := map[string]bool{pr.name: true}
			cur := pr.dialerProxy
			resolved := true
			for cur != "" {
				if visited[cur] || len(chainHops) >= 8 {
					resolved = false
					break
				}
				visited[cur] = true
				parent, ok := byName[cur]
				if !ok {
					resolved = false
					break
				}
				chainHops = append([]CustomHop{parent.hop}, chainHops...)
				cur = parent.dialerProxy
			}
			if resolved && len(chainHops) >= 2 {
				entries = append(entries, CustomEntry{
					Name:        pr.name,
					Kind:        "chain",
					Hops:        chainHops,
					Fingerprint: ComputeEntryFingerprint(chainHops),
				})
				continue
			}
		}
		entries = append(entries, CustomEntry{
			Name:        pr.name,
			Kind:        "single",
			Hops:        []CustomHop{pr.hop},
			Fingerprint: pr.hop.Fingerprint,
		})
	}
	return entries, true
}

func normalizeYAMLValue(v any) any {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, val := range t {
			out[k] = normalizeYAMLValue(val)
		}
		return out
	case map[any]any:
		out := make(map[string]any, len(t))
		for k, val := range t {
			out[fmt.Sprint(k)] = normalizeYAMLValue(val)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, val := range t {
			out[i] = normalizeYAMLValue(val)
		}
		return out
	default:
		return v
	}
}

func normalizeYAMLMap(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = normalizeYAMLValue(v)
	}
	return out
}

func tryParseSingBoxJSON(raw string) ([]CustomEntry, bool) {
	var outbounds []map[string]any
	var doc struct {
		Outbounds []map[string]any `json:"outbounds"`
	}
	if err := json.Unmarshal([]byte(raw), &doc); err == nil && len(doc.Outbounds) > 0 {
		outbounds = doc.Outbounds
	} else {
		var arr []map[string]any
		if err2 := json.Unmarshal([]byte(raw), &arr); err2 == nil && len(arr) > 0 {
			outbounds = arr
		}
	}
	if len(outbounds) == 0 {
		return nil, false
	}

	type sbItem struct {
		tag    string
		detour string
		hop    CustomHop
	}
	byTag := make(map[string]sbItem)
	ordered := make([]sbItem, 0, len(outbounds))
	for _, ob := range outbounds {
		typ := strings.ToLower(mapStr(ob, "type"))
		if typ == "" || typ == "direct" || typ == "block" || typ == "dns" || typ == "selector" || typ == "urltest" {
			continue
		}
		cp := convertSingBoxOutboundToClashProxy(ob)
		if cp == nil {
			continue
		}
		tag := mapStr(ob, "tag")
		server := mapStr(cp, "server")
		port := mapInt(cp, "port")
		if tag == "" {
			tag = fmt.Sprintf("%s-%s:%d", mapStr(cp, "type"), server, port)
		}
		detour := mapStr(ob, "detour")
		if strings.EqualFold(detour, "direct") || strings.EqualFold(detour, "block") {
			detour = ""
		}
		hop := CustomHop{
			Source:      "custom",
			Name:        tag,
			Protocol:    NormalizeProxyProtocol(mapStr(cp, "type")),
			Server:      server,
			Port:        port,
			Fingerprint: ComputeHopFingerprint(mapStr(cp, "type"), server, port, cp),
			ClashProxy:  cp,
			ShareURI:    BuildShareURIFromClashProxy(tag, cp),
		}
		it := sbItem{tag: tag, detour: detour, hop: hop}
		byTag[tag] = it
		ordered = append(ordered, it)
	}
	if len(ordered) == 0 {
		return nil, false
	}
	entries := make([]CustomEntry, 0, len(ordered))
	for _, it := range ordered {
		if it.detour != "" {
			hops := []CustomHop{it.hop}
			visited := map[string]bool{it.tag: true}
			cur := it.detour
			okChain := true
			for cur != "" {
				if visited[cur] || len(hops) >= 8 {
					okChain = false
					break
				}
				visited[cur] = true
				parent, exists := byTag[cur]
				if !exists {
					okChain = false
					break
				}
				hops = append([]CustomHop{parent.hop}, hops...)
				cur = parent.detour
			}
			if okChain && len(hops) >= 2 {
				entries = append(entries, CustomEntry{
					Name:        it.tag,
					Kind:        "chain",
					Hops:        hops,
					Fingerprint: ComputeEntryFingerprint(hops),
				})
				continue
			}
		}
		entries = append(entries, CustomEntry{
			Name:        it.tag,
			Kind:        "single",
			Hops:        []CustomHop{it.hop},
			Fingerprint: it.hop.Fingerprint,
		})
	}
	return entries, true
}

func convertSingBoxOutboundToClashProxy(ob map[string]any) map[string]any {
	typ := NormalizeProxyProtocol(mapStr(ob, "type"))
	server := mapStr(ob, "server")
	port := mapInt(ob, "server_port", "port")
	if typ == "" || server == "" || port <= 0 {
		return nil
	}
	cp := map[string]any{
		"type":   typ,
		"server": server,
		"port":   port,
		"udp":    true,
	}
	tlsMap, _ := ob["tls"].(map[string]any)
	transMap, _ := ob["transport"].(map[string]any)

	applyTLS := func() {
		if tlsMap == nil {
			return
		}
		if en, ok := mapBool(tlsMap, "enabled"); ok && en {
			cp["tls"] = true
			if sni := mapStr(tlsMap, "server_name"); sni != "" {
				if typ == "hysteria2" || typ == "tuic" || typ == "trojan" || typ == "anytls" {
					cp["sni"] = sni
				} else {
					cp["servername"] = sni
				}
			}
			if ins, ok := mapBool(tlsMap, "insecure"); ok && ins {
				cp["skip-cert-verify"] = true
			}
			if utls, ok := tlsMap["utls"].(map[string]any); ok {
				if fp := mapStr(utls, "fingerprint"); fp != "" {
					cp["client-fingerprint"] = fp
				}
			}
			if realMap, ok := tlsMap["reality"].(map[string]any); ok {
				if ren, _ := mapBool(realMap, "enabled"); ren {
					ro := map[string]any{}
					if pbk := mapStr(realMap, "public_key"); pbk != "" {
						ro["public-key"] = pbk
					}
					if sid := mapStr(realMap, "short_id"); sid != "" {
						ro["short-id"] = sid
					}
					cp["reality-opts"] = ro
				}
			}
			if alpn, ok := tlsMap["alpn"].([]any); ok && len(alpn) > 0 {
				var as []string
				for _, a := range alpn {
					if s, ok := a.(string); ok && s != "" {
						as = append(as, s)
					}
				}
				if len(as) > 0 {
					cp["alpn"] = as
				}
			}
		}
	}

	applyTransport := func() {
		if transMap == nil {
			return
		}
		tt := strings.ToLower(mapStr(transMap, "type"))
		if tt == "ws" {
			cp["network"] = "ws"
			wsOpts := map[string]any{"path": mapStr(transMap, "path")}
			if hdr, ok := transMap["headers"].(map[string]any); ok && len(hdr) > 0 {
				wsOpts["headers"] = hdr
			}
			cp["ws-opts"] = wsOpts
		} else if tt == "grpc" {
			cp["network"] = "grpc"
			cp["grpc-opts"] = map[string]any{"grpc-service-name": mapStr(transMap, "service_name")}
		}
	}

	switch typ {
	case "vless":
		cp["uuid"] = mapStr(ob, "uuid")
		if flow := mapStr(ob, "flow"); flow != "" {
			cp["flow"] = flow
		}
		cp["network"] = "tcp"
		applyTLS()
		applyTransport()
	case "vmess":
		cp["uuid"] = mapStr(ob, "uuid")
		cp["alterId"] = mapInt(ob, "alter_id")
		sec := mapStr(ob, "security")
		if sec == "" {
			sec = "auto"
		}
		cp["cipher"] = sec
		applyTLS()
		applyTransport()
	case "trojan":
		cp["password"] = mapStr(ob, "password")
		applyTLS()
		applyTransport()
	case "ss":
		cp["cipher"] = mapStr(ob, "method")
		cp["password"] = mapStr(ob, "password")
	case "hysteria2":
		cp["password"] = mapStr(ob, "password")
		if obfs, ok := ob["obfs"].(map[string]any); ok {
			if ot := mapStr(obfs, "type"); ot != "" {
				cp["obfs"] = ot
			}
			if op := mapStr(obfs, "password"); op != "" {
				cp["obfs-password"] = op
			}
		}
		applyTLS()
	case "tuic":
		cp["uuid"] = mapStr(ob, "uuid")
		cp["password"] = mapStr(ob, "password")
		if cc := mapStr(ob, "congestion_control"); cc != "" {
			cp["congestion-controller"] = cc
		}
		if urm := mapStr(ob, "udp_relay_mode"); urm != "" {
			cp["udp-relay-mode"] = urm
		}
		applyTLS()
	case "socks5", "http":
		if u := mapStr(ob, "username"); u != "" {
			cp["username"] = u
		}
		if p := mapStr(ob, "password"); p != "" {
			cp["password"] = p
		}
		applyTLS()
	case "anytls":
		cp["password"] = mapStr(ob, "password")
		applyTLS()
	default:
		return nil
	}
	return cp
}

func tryDecodeBase64Sub(raw string) (string, bool) {
	compact := strings.Join(strings.Fields(raw), "")
	if len(compact) < 16 || strings.Contains(compact, "://") {
		return "", false
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		if b, err := enc.DecodeString(compact); err == nil && len(b) > 0 {
			s := string(b)
			if strings.Contains(s, "://") {
				return s, true
			}
		}
	}
	return "", false
}

func decodeBase64Flexible(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	for _, enc := range []*base64.Encoding{
		base64.RawURLEncoding,
		base64.URLEncoding,
		base64.RawStdEncoding,
		base64.StdEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil {
			return b, nil
		}
	}
	return nil, fmt.Errorf("invalid base64")
}

func parseShareURILines(raw string) []CustomEntry {
	lines := strings.FieldsFunc(raw, func(r rune) bool {
		return r == '\n' || r == '\r'
	})
	entries := make([]CustomEntry, 0)
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
			continue
		}
		if hop, ok := parseSingleShareURI(line); ok {
			entries = append(entries, CustomEntry{
				Name:        hop.Name,
				Kind:        "single",
				Hops:        []CustomHop{hop},
				Fingerprint: hop.Fingerprint,
			})
		}
	}
	return entries
}

func parseSingleShareURI(raw string) (CustomHop, bool) {
	low := strings.ToLower(raw)
	switch {
	case strings.HasPrefix(low, "vmess://"):
		return parseVMessURI(raw)
	case strings.HasPrefix(low, "vless://"):
		return parseVLESSURI(raw)
	case strings.HasPrefix(low, "trojan://"):
		return parseTrojanURI(raw)
	case strings.HasPrefix(low, "ss://"):
		return parseSSURI(raw)
	case strings.HasPrefix(low, "hysteria2://"), strings.HasPrefix(low, "hy2://"):
		return parseHysteria2URI(raw)
	case strings.HasPrefix(low, "tuic://"):
		return parseTUICURI(raw)
	case strings.HasPrefix(low, "anytls://"):
		return parseAnyTLSURI(raw)
	case strings.HasPrefix(low, "socks5://"), strings.HasPrefix(low, "socks://"):
		return parseSocksOrHTTPURI(raw, "socks5")
	case strings.HasPrefix(low, "http://"), strings.HasPrefix(low, "https://"):
		return parseSocksOrHTTPURI(raw, "http")
	default:
		return CustomHop{}, false
	}
}

func parseVLESSURI(raw string) (CustomHop, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return CustomHop{}, false
	}
	port, _ := strconv.Atoi(u.Port())
	if port <= 0 {
		port = 443
	}
	uuid := u.User.Username()
	q := u.Query()
	name, _ := url.QueryUnescape(u.Fragment)
	if name == "" {
		name = fmt.Sprintf("vless-%s:%d", u.Hostname(), port)
	}
	netType := strings.ToLower(q.Get("type"))
	if netType == "" {
		netType = "tcp"
	}
	cp := map[string]any{
		"type":    "vless",
		"server":  u.Hostname(),
		"port":    port,
		"uuid":    uuid,
		"network": netType,
		"udp":     true,
	}
	if flow := q.Get("flow"); flow != "" {
		cp["flow"] = flow
	}
	sec := strings.ToLower(q.Get("security"))
	if sec == "tls" || sec == "reality" {
		cp["tls"] = true
	}
	if sni := q.Get("sni"); sni != "" {
		cp["servername"] = sni
	}
	if fp := q.Get("fp"); fp != "" {
		cp["client-fingerprint"] = fp
	}
	if q.Get("allowInsecure") == "1" || q.Get("insecure") == "1" {
		cp["skip-cert-verify"] = true
	}
	if sec == "reality" {
		ro := map[string]any{}
		if pbk := q.Get("pbk"); pbk != "" {
			ro["public-key"] = pbk
		}
		if sid := q.Get("sid"); sid != "" {
			ro["short-id"] = sid
		}
		cp["reality-opts"] = ro
	}
	if netType == "ws" {
		wsOpts := map[string]any{"path": q.Get("path")}
		if h := q.Get("host"); h != "" {
			wsOpts["headers"] = map[string]any{"Host": h}
		}
		cp["ws-opts"] = wsOpts
	} else if netType == "grpc" {
		cp["grpc-opts"] = map[string]any{"grpc-service-name": q.Get("serviceName")}
	}
	return CustomHop{
		Source:      "custom",
		Name:        name,
		Protocol:    "vless",
		Server:      u.Hostname(),
		Port:        port,
		Fingerprint: ComputeHopFingerprint("vless", u.Hostname(), port, cp),
		ClashProxy:  cp,
		ShareURI:    raw,
	}, true
}

func parseVMessURI(raw string) (CustomHop, bool) {
	b64 := strings.TrimPrefix(raw, "vmess://")
	b64 = strings.TrimPrefix(b64, "VMESS://")
	dec, err := decodeBase64Flexible(b64)
	if err != nil {
		return CustomHop{}, false
	}
	var m map[string]any
	if err := json.Unmarshal(dec, &m); err != nil {
		return CustomHop{}, false
	}
	server := mapStr(m, "add")
	port := mapInt(m, "port")
	uuid := mapStr(m, "id")
	if server == "" || port <= 0 || uuid == "" {
		return CustomHop{}, false
	}
	name := mapStr(m, "ps")
	if name == "" {
		name = fmt.Sprintf("vmess-%s:%d", server, port)
	}
	netType := strings.ToLower(mapStr(m, "net"))
	if netType == "" {
		netType = "tcp"
	}
	cp := map[string]any{
		"type":    "vmess",
		"server":  server,
		"port":    port,
		"uuid":    uuid,
		"alterId": mapInt(m, "aid"),
		"cipher":  "auto",
		"network": netType,
		"udp":     true,
	}
	if scy := mapStr(m, "scy"); scy != "" {
		cp["cipher"] = scy
	}
	if strings.EqualFold(mapStr(m, "tls"), "tls") {
		cp["tls"] = true
		if sni := mapStr(m, "sni", "host"); sni != "" {
			cp["servername"] = sni
		}
	}
	if netType == "ws" {
		wsOpts := map[string]any{"path": mapStr(m, "path")}
		if h := mapStr(m, "host"); h != "" {
			wsOpts["headers"] = map[string]any{"Host": h}
		}
		cp["ws-opts"] = wsOpts
	} else if netType == "grpc" {
		cp["grpc-opts"] = map[string]any{"grpc-service-name": mapStr(m, "path")}
	}
	return CustomHop{
		Source:      "custom",
		Name:        name,
		Protocol:    "vmess",
		Server:      server,
		Port:        port,
		Fingerprint: ComputeHopFingerprint("vmess", server, port, cp),
		ClashProxy:  cp,
		ShareURI:    raw,
	}, true
}

func parseTrojanURI(raw string) (CustomHop, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return CustomHop{}, false
	}
	port, _ := strconv.Atoi(u.Port())
	if port <= 0 {
		port = 443
	}
	pw := u.User.Username()
	q := u.Query()
	name, _ := url.QueryUnescape(u.Fragment)
	if name == "" {
		name = fmt.Sprintf("trojan-%s:%d", u.Hostname(), port)
	}
	cp := map[string]any{
		"type":     "trojan",
		"server":   u.Hostname(),
		"port":     port,
		"password": pw,
		"udp":      true,
	}
	if sni := q.Get("sni"); sni != "" {
		cp["sni"] = sni
	}
	if q.Get("allowInsecure") == "1" || q.Get("insecure") == "1" {
		cp["skip-cert-verify"] = true
	}
	if strings.EqualFold(q.Get("type"), "ws") {
		cp["network"] = "ws"
		wsOpts := map[string]any{"path": q.Get("path")}
		if h := q.Get("host"); h != "" {
			wsOpts["headers"] = map[string]any{"Host": h}
		}
		cp["ws-opts"] = wsOpts
	}
	return CustomHop{
		Source:      "custom",
		Name:        name,
		Protocol:    "trojan",
		Server:      u.Hostname(),
		Port:        port,
		Fingerprint: ComputeHopFingerprint("trojan", u.Hostname(), port, cp),
		ClashProxy:  cp,
		ShareURI:    raw,
	}, true
}

func parseAnyTLSURI(raw string) (CustomHop, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return CustomHop{}, false
	}
	port, _ := strconv.Atoi(u.Port())
	if port <= 0 {
		port = 443
	}
	pw := u.User.Username()
	if p2, ok := u.User.Password(); ok && p2 != "" {
		pw = pw + ":" + p2
	}
	q := u.Query()
	name, _ := url.QueryUnescape(u.Fragment)
	if name == "" {
		name = fmt.Sprintf("anytls-%s:%d", u.Hostname(), port)
	}
	cp := map[string]any{
		"type":     "anytls",
		"server":   u.Hostname(),
		"port":     port,
		"password": pw,
		"udp":      true,
	}
	if sni := q.Get("sni"); sni != "" {
		cp["sni"] = sni
	}
	if fp := q.Get("fp"); fp != "" {
		cp["client-fingerprint"] = fp
	}
	if q.Get("insecure") == "1" || q.Get("allowInsecure") == "1" {
		cp["skip-cert-verify"] = true
	}
	return CustomHop{
		Source:      "custom",
		Name:        name,
		Protocol:    "anytls",
		Server:      u.Hostname(),
		Port:        port,
		Fingerprint: ComputeHopFingerprint("anytls", u.Hostname(), port, cp),
		ClashProxy:  cp,
		ShareURI:    raw,
	}, true
}

func parseSSURI(raw string) (CustomHop, bool) {
	rest := raw[5:] // strip "ss://"
	name := ""
	if idx := strings.Index(rest, "#"); idx >= 0 {
		name, _ = url.QueryUnescape(rest[idx+1:])
		rest = rest[:idx]
	}
	if idx := strings.Index(rest, "?"); idx >= 0 {
		rest = rest[:idx]
	}
	var method, password, server string
	var port int
	if at := strings.LastIndex(rest, "@"); at >= 0 {
		userPart := rest[:at]
		hostPart := rest[at+1:]
		if dec, err := decodeBase64Flexible(userPart); err == nil && strings.Contains(string(dec), ":") {
			userPart = string(dec)
		} else if unesc, err := url.QueryUnescape(userPart); err == nil {
			userPart = unesc
		}
		colon := strings.Index(userPart, ":")
		if colon < 0 {
			return CustomHop{}, false
		}
		method = userPart[:colon]
		password = userPart[colon+1:]
		h, pStr, err := net.SplitHostPort(hostPart)
		if err != nil {
			return CustomHop{}, false
		}
		server = h
		port, _ = strconv.Atoi(pStr)
	} else {
		dec, err := decodeBase64Flexible(rest)
		if err != nil {
			return CustomHop{}, false
		}
		full := string(dec)
		at2 := strings.LastIndex(full, "@")
		if at2 < 0 {
			return CustomHop{}, false
		}
		userPart := full[:at2]
		hostPart := full[at2+1:]
		colon := strings.Index(userPart, ":")
		if colon < 0 {
			return CustomHop{}, false
		}
		method = userPart[:colon]
		password = userPart[colon+1:]
		h, pStr, err := net.SplitHostPort(hostPart)
		if err != nil {
			return CustomHop{}, false
		}
		server = h
		port, _ = strconv.Atoi(pStr)
	}
	if server == "" || port <= 0 || method == "" {
		return CustomHop{}, false
	}
	if name == "" {
		name = fmt.Sprintf("ss-%s:%d", server, port)
	}
	cp := map[string]any{
		"type":     "ss",
		"server":   server,
		"port":     port,
		"cipher":   method,
		"password": password,
		"udp":      true,
	}
	return CustomHop{
		Source:      "custom",
		Name:        name,
		Protocol:    "ss",
		Server:      server,
		Port:        port,
		Fingerprint: ComputeHopFingerprint("ss", server, port, cp),
		ClashProxy:  cp,
		ShareURI:    raw,
	}, true
}

func parseHysteria2URI(raw string) (CustomHop, bool) {
	normRaw := raw
	if strings.HasPrefix(strings.ToLower(normRaw), "hy2://") {
		normRaw = "hysteria2://" + normRaw[6:]
	}
	u, err := url.Parse(normRaw)
	if err != nil || u.Hostname() == "" {
		return CustomHop{}, false
	}
	port, _ := strconv.Atoi(u.Port())
	if port <= 0 {
		port = 443
	}
	pw := u.User.Username()
	if p2, ok := u.User.Password(); ok && p2 != "" {
		pw = pw + ":" + p2
	}
	q := u.Query()
	name, _ := url.QueryUnescape(u.Fragment)
	if name == "" {
		name = fmt.Sprintf("hy2-%s:%d", u.Hostname(), port)
	}
	cp := map[string]any{
		"type":     "hysteria2",
		"server":   u.Hostname(),
		"port":     port,
		"password": pw,
	}
	if sni := q.Get("sni"); sni != "" {
		cp["sni"] = sni
	}
	if q.Get("insecure") == "1" || q.Get("allowInsecure") == "1" {
		cp["skip-cert-verify"] = true
	}
	if obfs := q.Get("obfs"); obfs != "" {
		cp["obfs"] = obfs
		if op := q.Get("obfs-password"); op != "" {
			cp["obfs-password"] = op
		}
	}
	return CustomHop{
		Source:      "custom",
		Name:        name,
		Protocol:    "hysteria2",
		Server:      u.Hostname(),
		Port:        port,
		Fingerprint: ComputeHopFingerprint("hysteria2", u.Hostname(), port, cp),
		ClashProxy:  cp,
		ShareURI:    raw,
	}, true
}

func parseTUICURI(raw string) (CustomHop, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return CustomHop{}, false
	}
	port, _ := strconv.Atoi(u.Port())
	if port <= 0 {
		port = 443
	}
	uuid := u.User.Username()
	pw, _ := u.User.Password()
	q := u.Query()
	name, _ := url.QueryUnescape(u.Fragment)
	if name == "" {
		name = fmt.Sprintf("tuic-%s:%d", u.Hostname(), port)
	}
	cp := map[string]any{
		"type":                  "tuic",
		"server":                u.Hostname(),
		"port":                  port,
		"uuid":                  uuid,
		"password":              pw,
		"congestion-controller": q.Get("congestion_control"),
		"udp-relay-mode":        q.Get("udp_relay_mode"),
	}
	if cp["congestion-controller"] == "" {
		cp["congestion-controller"] = "bbr"
	}
	if cp["udp-relay-mode"] == "" {
		cp["udp-relay-mode"] = "native"
	}
	if sni := q.Get("sni"); sni != "" {
		cp["sni"] = sni
	}
	if alpn := q.Get("alpn"); alpn != "" {
		cp["alpn"] = strings.Split(alpn, ",")
	}
	if q.Get("allow_insecure") == "1" || q.Get("insecure") == "1" {
		cp["skip-cert-verify"] = true
	}
	return CustomHop{
		Source:      "custom",
		Name:        name,
		Protocol:    "tuic",
		Server:      u.Hostname(),
		Port:        port,
		Fingerprint: ComputeHopFingerprint("tuic", u.Hostname(), port, cp),
		ClashProxy:  cp,
		ShareURI:    raw,
	}, true
}

func parseSocksOrHTTPURI(raw string, proto string) (CustomHop, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return CustomHop{}, false
	}
	port, _ := strconv.Atoi(u.Port())
	if port <= 0 {
		if strings.HasPrefix(strings.ToLower(raw), "https://") {
			port = 443
		} else if proto == "http" {
			port = 8080
		} else {
			port = 1080
		}
	}
	user := ""
	pass := ""
	if u.User != nil {
		user = u.User.Username()
		p, hasP := u.User.Password()
		if hasP {
			pass = p
		} else if user != "" {
			if dec, dErr := decodeBase64Flexible(user); dErr == nil && strings.Contains(string(dec), ":") {
				parts := strings.SplitN(string(dec), ":", 2)
				user, pass = parts[0], parts[1]
			}
		}
	}
	name, _ := url.QueryUnescape(u.Fragment)
	if name == "" {
		name = fmt.Sprintf("%s-%s:%d", proto, u.Hostname(), port)
	}
	cp := map[string]any{
		"type":   proto,
		"server": u.Hostname(),
		"port":   port,
		"udp":    true,
	}
	if user != "" {
		cp["username"] = user
	}
	if pass != "" {
		cp["password"] = pass
	}
	if strings.HasPrefix(strings.ToLower(raw), "https://") {
		cp["tls"] = true
	}
	return CustomHop{
		Source:      "custom",
		Name:        name,
		Protocol:    proto,
		Server:      u.Hostname(),
		Port:        port,
		Fingerprint: ComputeHopFingerprint(proto, u.Hostname(), port, cp),
		ClashProxy:  cp,
		ShareURI:    raw,
	}, true
}

// BuildShareURIFromClashProxy constructs a best-effort share URI for Base64/Raw export when exporting Clash-imported single nodes.
func BuildShareURIFromClashProxy(name string, cp map[string]any) string {
	if cp == nil {
		return ""
	}
	typ := NormalizeProxyProtocol(mapStr(cp, "type"))
	server := mapStr(cp, "server")
	port := mapInt(cp, "port")
	if server == "" || port <= 0 {
		return ""
	}
	hostPort := net.JoinHostPort(server, strconv.Itoa(port))
	frag := url.QueryEscape(name)
	switch typ {
	case "vless":
		q := url.Values{}
		if n := mapStr(cp, "network"); n != "" {
			q.Set("type", n)
		} else {
			q.Set("type", "tcp")
		}
		if ro, ok := cp["reality-opts"].(map[string]any); ok && len(ro) > 0 {
			q.Set("security", "reality")
			if pbk := mapStr(ro, "public-key"); pbk != "" {
				q.Set("pbk", pbk)
			}
			if sid := mapStr(ro, "short-id"); sid != "" {
				q.Set("sid", sid)
			}
		} else if tlsOn, _ := mapBool(cp, "tls"); tlsOn {
			q.Set("security", "tls")
		}
		if sni := mapStr(cp, "servername", "sni"); sni != "" {
			q.Set("sni", sni)
		}
		if fp := mapStr(cp, "client-fingerprint"); fp != "" {
			q.Set("fp", fp)
		}
		if flow := mapStr(cp, "flow"); flow != "" {
			q.Set("flow", flow)
		}
		if ins, _ := mapBool(cp, "skip-cert-verify"); ins {
			q.Set("allowInsecure", "1")
		}
		return fmt.Sprintf("vless://%s@%s?%s#%s", url.PathEscape(mapStr(cp, "uuid")), hostPort, q.Encode(), frag)
	case "vmess":
		obj := map[string]any{
			"v":    "2",
			"ps":   name,
			"add":  server,
			"port": strconv.Itoa(port),
			"id":   mapStr(cp, "uuid"),
			"aid":  strconv.Itoa(mapInt(cp, "alterId")),
			"scy":  mapStr(cp, "cipher"),
			"net":  mapStr(cp, "network"),
			"type": "none",
		}
		if obj["net"] == "" {
			obj["net"] = "tcp"
		}
		if tlsOn, _ := mapBool(cp, "tls"); tlsOn {
			obj["tls"] = "tls"
			obj["sni"] = mapStr(cp, "servername", "sni")
		}
		if ws, ok := cp["ws-opts"].(map[string]any); ok {
			obj["path"] = mapStr(ws, "path")
			if hdr, ok2 := ws["headers"].(map[string]any); ok2 {
				obj["host"] = mapStr(hdr, "Host", "host")
			}
		}
		raw, _ := json.Marshal(obj)
		return "vmess://" + base64.StdEncoding.EncodeToString(raw)
	case "trojan":
		q := url.Values{}
		if sni := mapStr(cp, "sni", "servername"); sni != "" {
			q.Set("sni", sni)
		}
		if ins, _ := mapBool(cp, "skip-cert-verify"); ins {
			q.Set("allowInsecure", "1")
		}
		return fmt.Sprintf("trojan://%s@%s?%s#%s", url.PathEscape(mapStr(cp, "password")), hostPort, q.Encode(), frag)
	case "anytls":
		q := url.Values{}
		if sni := mapStr(cp, "sni", "servername"); sni != "" {
			q.Set("sni", sni)
		}
		if fp := mapStr(cp, "client-fingerprint"); fp != "" {
			q.Set("fp", fp)
		}
		if ins, _ := mapBool(cp, "skip-cert-verify"); ins {
			q.Set("insecure", "1")
		}
		return fmt.Sprintf("anytls://%s@%s/?%s#%s", url.PathEscape(mapStr(cp, "password")), hostPort, q.Encode(), frag)
	case "ss":
		cred := base64.RawURLEncoding.EncodeToString([]byte(mapStr(cp, "cipher") + ":" + mapStr(cp, "password")))
		return fmt.Sprintf("ss://%s@%s#%s", cred, hostPort, frag)
	case "hysteria2":
		q := url.Values{}
		if sni := mapStr(cp, "sni", "servername"); sni != "" {
			q.Set("sni", sni)
		}
		if ins, _ := mapBool(cp, "skip-cert-verify"); ins {
			q.Set("insecure", "1")
		}
		if ob := mapStr(cp, "obfs"); ob != "" {
			q.Set("obfs", ob)
			if op := mapStr(cp, "obfs-password"); op != "" {
				q.Set("obfs-password", op)
			}
		}
		return fmt.Sprintf("hysteria2://%s@%s?%s#%s", url.PathEscape(mapStr(cp, "password")), hostPort, q.Encode(), frag)
	case "tuic":
		q := url.Values{}
		if sni := mapStr(cp, "sni", "servername"); sni != "" {
			q.Set("sni", sni)
		}
		if cc := mapStr(cp, "congestion-controller"); cc != "" {
			q.Set("congestion_control", cc)
		}
		if urm := mapStr(cp, "udp-relay-mode"); urm != "" {
			q.Set("udp_relay_mode", urm)
		}
		if ins, _ := mapBool(cp, "skip-cert-verify"); ins {
			q.Set("allow_insecure", "1")
		}
		return fmt.Sprintf("tuic://%s:%s@%s?%s#%s", url.PathEscape(mapStr(cp, "uuid")), url.PathEscape(mapStr(cp, "password")), hostPort, q.Encode(), frag)
	case "socks5", "http":
		scheme := typ
		if typ == "http" {
			if tlsOn, _ := mapBool(cp, "tls"); tlsOn {
				scheme = "https"
			}
		}
		u := mapStr(cp, "username")
		p := mapStr(cp, "password")
		auth := ""
		if u != "" || p != "" {
			auth = url.PathEscape(u) + ":" + url.PathEscape(p) + "@"
		}
		return fmt.Sprintf("%s://%s%s#%s", scheme, auth, hostPort, frag)
	default:
		return ""
	}
}

// MarkScannedDuplicates compares scanned entries against project nodes, existing external nodes, and intra-batch entries.
func MarkScannedDuplicates(entries []CustomEntry, projectFPToName map[string]string, existingFPToName map[string]string) []CustomEntry {
	seenBatch := make(map[string]string, len(entries))
	out := make([]CustomEntry, len(entries))
	for i, e := range entries {
		if e.Fingerprint == "" {
			e.Fingerprint = ComputeEntryFingerprint(e.Hops)
		}
		if name, ok := projectFPToName[e.Fingerprint]; ok {
			e.Duplicate = true
			e.DupSource = "project"
			e.DupMatchName = name
		} else if name, ok := existingFPToName[e.Fingerprint]; ok {
			e.Duplicate = true
			e.DupSource = "existing"
			e.DupMatchName = name
		} else if name, ok := seenBatch[e.Fingerprint]; ok {
			e.Duplicate = true
			e.DupSource = "batch"
			e.DupMatchName = name
		} else {
			seenBatch[e.Fingerprint] = e.Name
		}
		out[i] = e
	}
	return out
}

// RenderCustomSubscription renders a saved custom subscription (with both single nodes and multi-hop chains)
// into Clash/Mihomo YAML (with automatic dialer-proxy chaining & collision-free naming), Base64, or Raw URIs.
func RenderCustomSubscription(entries []CustomEntry, groupName string, format string) string {
	groupName = strings.TrimSpace(groupName)
	if groupName == "" {
		groupName = "OmniPulse"
	}
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "clash", "yaml":
		proxies := make([]map[string]any, 0, len(entries)*2)
		groupMembers := make([]string, 0, len(entries))
		usedNames := make(map[string]bool)
		// Reuse identical intermediate relay hops: key = prevName + "|" + hopFP
		emittedRelays := make(map[string]string)

		allocUniqueName := func(base string) string {
			base = strings.TrimSpace(base)
			if base == "" {
				base = "node"
			}
			if !usedNames[base] {
				usedNames[base] = true
				return base
			}
			for n := 2; ; n++ {
				cand := fmt.Sprintf("%s #%d", base, n)
				if !usedNames[cand] {
					usedNames[cand] = true
					return cand
				}
			}
		}

		for _, e := range entries {
			if len(e.Hops) == 0 {
				continue
			}
			if len(e.Hops) == 1 {
				h := e.Hops[0]
				cp := cloneAnyMap(h.ClashProxy)
				if cp == nil {
					continue
				}
				delete(cp, "dialer-proxy")
				nm := allocUniqueName(e.Name)
				cp["name"] = nm
				proxies = append(proxies, cp)
				groupMembers = append(groupMembers, nm)
				// Also index as reusable hop-0 relay
				fp := h.Fingerprint
				if fp == "" {
					fp = ComputeHopFingerprint(h.Protocol, h.Server, h.Port, cp)
				}
				if _, exists := emittedRelays["|"+fp]; !exists {
					emittedRelays["|"+fp] = nm
				}
				continue
			}

			// Multi-hop chain: hops[0] -> hops[1] -> ... -> hops[N-1]
			prevName := ""
			valid := true
			for idx, h := range e.Hops {
				cp := cloneAnyMap(h.ClashProxy)
				if cp == nil {
					valid = false
					break
				}
				isLast := idx == len(e.Hops)-1
				fp := h.Fingerprint
				if fp == "" {
					fp = ComputeHopFingerprint(h.Protocol, h.Server, h.Port, cp)
				}
				if !isLast {
					rk := prevName + "|" + fp
					if existingName, ok := emittedRelays[rk]; ok {
						prevName = existingName
						continue
					}
					relayBase := h.Name
					if prevName != "" {
						relayBase = prevName + " → " + h.Name
					}
					nm := allocUniqueName(relayBase)
					cp["name"] = nm
					if prevName != "" {
						cp["dialer-proxy"] = prevName
					} else {
						delete(cp, "dialer-proxy")
					}
					proxies = append(proxies, cp)
					emittedRelays[rk] = nm
					prevName = nm
				} else {
					finalLabel := strings.TrimSpace(e.Name)
					if finalLabel == "" {
						names := make([]string, len(e.Hops))
						for j, x := range e.Hops {
							names[j] = x.Name
						}
						finalLabel = strings.Join(names, " → ")
					}
					nm := allocUniqueName(finalLabel)
					cp["name"] = nm
					if prevName != "" {
						cp["dialer-proxy"] = prevName
					}
					proxies = append(proxies, cp)
					groupMembers = append(groupMembers, nm)
				}
			}
			if !valid {
				continue
			}
		}

		doc := map[string]any{
			"proxies": proxies,
			"proxy-groups": []map[string]any{
				{
					"name":    groupName,
					"type":    "select",
					"proxies": append([]string{"DIRECT"}, groupMembers...),
				},
			},
		}
		raw, _ := yaml.Marshal(doc)
		return string(raw)

	case "raw":
		var lines []string
		for _, e := range entries {
			if len(e.Hops) != 1 {
				continue // Raw URI format does not natively represent dialer-proxy chains
			}
			h := e.Hops[0]
			uri := strings.TrimSpace(h.ShareURI)
			if uri == "" {
				uri = BuildShareURIFromClashProxy(e.Name, h.ClashProxy)
			}
			if uri != "" {
				lines = append(lines, uri)
			}
		}
		return strings.Join(lines, "\n")

	default: // base64
		rawLines := RenderCustomSubscription(entries, groupName, "raw")
		return base64.StdEncoding.EncodeToString([]byte(rawLines))
	}
}

// ConvertClashProxyToSingBoxOutbound converts one Clash/Mihomo proxy map into a sing-box 1.11+ outbound JSON object.
func ConvertClashProxyToSingBoxOutbound(tag string, cp map[string]any, detour string) (map[string]any, error) {
	if cp == nil {
		return nil, fmt.Errorf("empty proxy config")
	}
	typ := NormalizeProxyProtocol(mapStr(cp, "type"))
	server := mapStr(cp, "server")
	port := mapInt(cp, "port")
	if typ == "" || server == "" || port <= 0 {
		return nil, fmt.Errorf("invalid proxy host/port/type")
	}

	ob := map[string]any{
		"tag":         tag,
		"server":      server,
		"server_port": port,
	}
	if detour != "" {
		ob["detour"] = detour
	}

	buildTLS := func(forceEnabled bool) map[string]any {
		tlsOn, _ := mapBool(cp, "tls")
		ro, hasRO := cp["reality-opts"].(map[string]any)
		if !forceEnabled && !tlsOn && !hasRO {
			return nil
		}
		t := map[string]any{"enabled": true}
		if sni := mapStr(cp, "servername", "sni"); sni != "" {
			t["server_name"] = sni
		}
		if ins, _ := mapBool(cp, "skip-cert-verify"); ins {
			t["insecure"] = true
		}
		if fp := mapStr(cp, "client-fingerprint"); fp != "" {
			t["utls"] = map[string]any{"enabled": true, "fingerprint": fp}
		}
		if hasRO && len(ro) > 0 {
			r := map[string]any{"enabled": true}
			if pbk := mapStr(ro, "public-key"); pbk != "" {
				r["public_key"] = pbk
			}
			if sid := mapStr(ro, "short-id"); sid != "" {
				r["short_id"] = sid
			}
			t["reality"] = r
			if _, hasUTLS := t["utls"]; !hasUTLS {
				t["utls"] = map[string]any{"enabled": true, "fingerprint": "chrome"}
			}
		}
		if alpnRaw, ok := cp["alpn"].([]any); ok && len(alpnRaw) > 0 {
			var alpn []string
			for _, v := range alpnRaw {
				if s, ok := v.(string); ok && s != "" {
					alpn = append(alpn, s)
				}
			}
			if len(alpn) > 0 {
				t["alpn"] = alpn
			}
		} else if alpnStrs, ok := cp["alpn"].([]string); ok && len(alpnStrs) > 0 {
			t["alpn"] = alpnStrs
		}
		return t
	}

	buildTransport := func() map[string]any {
		netType := strings.ToLower(mapStr(cp, "network"))
		if netType == "ws" {
			tr := map[string]any{"type": "ws"}
			if ws, ok := cp["ws-opts"].(map[string]any); ok {
				if p := mapStr(ws, "path"); p != "" {
					tr["path"] = p
				}
				if hdr, ok2 := ws["headers"].(map[string]any); ok2 && len(hdr) > 0 {
					tr["headers"] = hdr
				}
			}
			return tr
		}
		if netType == "grpc" {
			tr := map[string]any{"type": "grpc"}
			if gr, ok := cp["grpc-opts"].(map[string]any); ok {
				if sn := mapStr(gr, "grpc-service-name"); sn != "" {
					tr["service_name"] = sn
				}
			}
			return tr
		}
		return nil
	}

	switch typ {
	case "vless":
		ob["type"] = "vless"
		ob["uuid"] = mapStr(cp, "uuid")
		if flow := mapStr(cp, "flow"); flow != "" {
			ob["flow"] = flow
		}
		if t := buildTLS(false); t != nil {
			ob["tls"] = t
		}
		if tr := buildTransport(); tr != nil {
			ob["transport"] = tr
		}
	case "vmess":
		ob["type"] = "vmess"
		ob["uuid"] = mapStr(cp, "uuid")
		sec := mapStr(cp, "cipher")
		if sec == "" {
			sec = "auto"
		}
		ob["security"] = sec
		ob["alter_id"] = mapInt(cp, "alterId")
		if t := buildTLS(false); t != nil {
			ob["tls"] = t
		}
		if tr := buildTransport(); tr != nil {
			ob["transport"] = tr
		}
	case "trojan":
		ob["type"] = "trojan"
		ob["password"] = mapStr(cp, "password")
		ob["tls"] = buildTLS(true)
		if tr := buildTransport(); tr != nil {
			ob["transport"] = tr
		}
	case "ss":
		ob["type"] = "shadowsocks"
		ob["method"] = mapStr(cp, "cipher", "method")
		ob["password"] = mapStr(cp, "password")
	case "hysteria2":
		ob["type"] = "hysteria2"
		ob["password"] = mapStr(cp, "password")
		if obfs := mapStr(cp, "obfs"); obfs != "" {
			ob["obfs"] = map[string]any{
				"type":     obfs,
				"password": mapStr(cp, "obfs-password"),
			}
		}
		t := buildTLS(true)
		if _, hasALPN := t["alpn"]; !hasALPN {
			t["alpn"] = []string{"h3"}
		}
		ob["tls"] = t
	case "tuic":
		ob["type"] = "tuic"
		ob["uuid"] = mapStr(cp, "uuid")
		ob["password"] = mapStr(cp, "password")
		cc := mapStr(cp, "congestion-controller")
		if cc == "" {
			cc = "bbr"
		}
		ob["congestion_control"] = cc
		urm := mapStr(cp, "udp-relay-mode")
		if urm == "" {
			urm = "native"
		}
		ob["udp_relay_mode"] = urm
		t := buildTLS(true)
		if _, hasALPN := t["alpn"]; !hasALPN {
			t["alpn"] = []string{"h3"}
		}
		ob["tls"] = t
	case "socks5":
		ob["type"] = "socks"
		ob["version"] = "5"
		if u := mapStr(cp, "username"); u != "" {
			ob["username"] = u
		}
		if p := mapStr(cp, "password"); p != "" {
			ob["password"] = p
		}
	case "http":
		ob["type"] = "http"
		if u := mapStr(cp, "username"); u != "" {
			ob["username"] = u
		}
		if p := mapStr(cp, "password"); p != "" {
			ob["password"] = p
		}
		if t := buildTLS(false); t != nil {
			ob["tls"] = t
		}
	case "anytls":
		ob["type"] = "anytls"
		ob["password"] = mapStr(cp, "password")
		ob["tls"] = buildTLS(true)
	default:
		return nil, fmt.Errorf("sing-box 测速暂不支持协议: %s", typ)
	}
	return ob, nil
}

// BuildSingBoxTestConfig generates an ephemeral sing-box 1.11+ client config listening on 127.0.0.1:<localPort>
// that forwards traffic through hops[0] -> hops[1] -> ... -> hops[N-1].
func BuildSingBoxTestConfig(hops []CustomHop, localPort int) ([]byte, error) {
	if len(hops) == 0 {
		return nil, fmt.Errorf("no hops to test")
	}
	outbounds := make([]map[string]any, 0, len(hops)+1)
	prevTag := ""
	for i, h := range hops {
		tag := fmt.Sprintf("hop-%d", i)
		ob, err := ConvertClashProxyToSingBoxOutbound(tag, h.ClashProxy, prevTag)
		if err != nil {
			return nil, fmt.Errorf("第 %d 跳 (%s): %w", i+1, h.Name, err)
		}
		outbounds = append(outbounds, ob)
		prevTag = tag
	}
	outbounds = append(outbounds, map[string]any{"type": "direct", "tag": "direct"})

	doc := map[string]any{
		"log": map[string]any{
			"level":     "warn",
			"timestamp": false,
		},
		"dns": map[string]any{
			"servers": []map[string]any{
				{"type": "local", "tag": "dns-local"},
			},
			"final": "dns-local",
		},
		"inbounds": []map[string]any{
			{
				"type":        "socks",
				"tag":         "test-in",
				"listen":      "127.0.0.1",
				"listen_port": localPort,
			},
		},
		"outbounds": outbounds,
		"route": map[string]any{
			"default_domain_resolver": "dns-local",
			"final":                   prevTag,
		},
	}
	return json.MarshalIndent(doc, "", "  ")
}
