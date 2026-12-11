package sites

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
)

// GlobalSyncResult represents the decomposed engine settings and per-site records parsed from
// a full machine-level Caddyfile so the Global Caddyfile tab stays bidirectionally synced with
// Engine Settings and the Site List (with no split "takeover" mode).
type GlobalSyncResult struct {
	Settings       protocol.SiteNodeSettings
	Sites          []protocol.SiteRecord
	KeptDisabled   []protocol.SiteRecord
	DeletedSiteIDs []string
	Warnings       []string
}

type rawTopBlock struct {
	isGlobal bool
	header   string
	lines    []string // includes immediately preceding comments (for site blocks)
	startLn  int
}

var singleSiteCertFileRe = regexp.MustCompile(`/caddy/certs/([a-zA-Z0-9_-]+)\.crt\b`)

// ParseGlobalCaddyfile parses a full node Caddyfile into synced SiteNodeSettings and SiteRecord entries.
// Existing enabled sites are matched by single-site cert ID or domain to preserve IDs, timestamps, and
// stored PEM keys; existing disabled sites (not rendered in the Caddyfile) are preserved untouched unless
// re-introduced by domain.
func ParseGlobalCaddyfile(raw string, curSettings protocol.SiteNodeSettings, existingSites []protocol.SiteRecord) (GlobalSyncResult, error) {
	var res GlobalSyncResult
	text := strings.ReplaceAll(raw, "\r\n", "\n")
	lines := strings.Split(text, "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}

	blocks, err := splitTopLevelCaddyBlocks(lines)
	if err != nil {
		return res, err
	}

	newSt := curSettings
	newSt.CustomCaddyfileMode = false
	newSt.CustomCaddyfile = ""

	sawGlobal := false
	var rawSiteBlocks []rawTopBlock
	for _, b := range blocks {
		if b.isGlobal {
			if sawGlobal {
				return res, fmt.Errorf("第 %d 行检测到重复的全局配置块 `{ ... }`，请合并为一个全局块", b.startLn)
			}
			sawGlobal = true
			if err := parseGlobalOptionsBlock(b.lines, &newSt); err != nil {
				return res, err
			}
			continue
		}
		trHdr := strings.TrimSpace(b.header)
		if strings.HasPrefix(trHdr, "(") {
			return res, fmt.Errorf("第 %d 行检测到顶层片段块 `%s`，暂不支持在全局总配置中使用顶层 snippet，请将共享指令写入对应站点块或引擎设置", b.startLn, trHdr)
		}
		rawSiteBlocks = append(rawSiteBlocks, b)
	}
	if !sawGlobal {
		// Global block omitted -> normalize defaults while keeping non-Caddyfile settings (AutoOpenFirewall/AutoFail2ban/PassRealIP)
		newSt.HTTPPort = 80
		newSt.HTTPSPort = 443
		newSt.ACMEEmail = ""
		newSt.DisableHTTP3 = false
		newSt.GlobalDirectives = ""
	}
	newSt = newSt.Normalized()
	if err := CheckGlobalEngineSettings(newSt.DisableHTTP3, newSt.GlobalDirectives); err != nil {
		return res, err
	}

	// Analyze PassRealIP consistency across all reverse-proxy site blocks before stripping boilerplate
	proxyCount := 0
	anyRealIPCount := 0
	for _, sb := range rawSiteBlocks {
		hasProxy, _, hasAnyRealIP := inspectBlockRealIP(sb.lines)
		if hasProxy {
			proxyCount++
			if hasAnyRealIP {
				anyRealIPCount++
			}
		}
	}
	stripAutoRealIP := false
	if proxyCount > 0 && curSettings.PassRealIP {
		if anyRealIPCount == proxyCount {
			newSt.PassRealIP = true
			stripAutoRealIP = true
		} else {
			// User removed X-Real-IP from some or all proxy blocks -> respect exact per-site edits
			newSt.PassRealIP = false
		}
	}

	// Build lookup maps for existing sites so we preserve IDs, CreatedAt, and private PEM keys
	byID := make(map[string]protocol.SiteRecord, len(existingSites))
	byDomainKeyEnabled := make(map[string][]protocol.SiteRecord)
	byDomainKeyDisabled := make(map[string][]protocol.SiteRecord)
	byFirstDomEnabled := make(map[string][]protocol.SiteRecord)
	for _, s := range existingSites {
		byID[s.ID] = s
		dk := canonicalDomainKey(s.Domain)
		if s.Enabled {
			byDomainKeyEnabled[dk] = append(byDomainKeyEnabled[dk], s)
			if fd := firstNormalizedDomain(s.Domain); fd != "" {
				byFirstDomEnabled[fd] = append(byFirstDomEnabled[fd], s)
			}
		} else {
			byDomainKeyDisabled[dk] = append(byDomainKeyDisabled[dk], s)
		}
	}

	claimed := make(map[string]bool)
	seenAddr := make(map[string]bool)
	parsedSites := make([]protocol.SiteRecord, 0, len(rawSiteBlocks))

	for _, sb := range rawSiteBlocks {
		blkLines := sb.lines
		if stripAutoRealIP {
			blkLines = stripExactAutoRealIPLine(blkLines)
		}
		if newSt.DisableHTTP3 || curSettings.DisableHTTP3 {
			blkLines = stripExactClearAltSvcLine(blkLines)
		}
		blkText := strings.TrimRight(strings.Join(blkLines, "\n"), "\n") + "\n"

		probe, _, _, err := InspectSingleSiteBlock(blkText, protocol.SiteRecord{NodeID: newSt.NodeID})
		if err != nil {
			return res, fmt.Errorf("第 %d 行站点块解析失败: %w", sb.startLn, err)
		}
		for _, dom := range protocol.SplitSiteDomains(probe.Domain) {
			key := strings.ToLower(strings.TrimSpace(dom))
			if probe.EffectiveTLSMode() == "off" {
				key = "http://" + key
			}
			if seenAddr[key] {
				return res, fmt.Errorf("第 %d 行存在重复的站点域名 `%s`，请合并后再保存", sb.startLn, dom)
			}
			seenAddr[key] = true
		}

		// Match against an existing unclaimed site
		var matched *protocol.SiteRecord
		if cid := extractSingleSiteCertID(blkText); cid != "" {
			if prev, ok := byID[cid]; ok && !claimed[prev.ID] {
				cp := prev
				matched = &cp
			}
		}
		if matched == nil {
			dk := canonicalDomainKey(probe.Domain)
			for _, cand := range byDomainKeyEnabled[dk] {
				if !claimed[cand.ID] {
					cp := cand
					matched = &cp
					break
				}
			}
		}
		if matched == nil {
			dk := canonicalDomainKey(probe.Domain)
			for _, cand := range byDomainKeyDisabled[dk] {
				if !claimed[cand.ID] {
					cp := cand
					matched = &cp
					break
				}
			}
		}
		if matched == nil {
			if fd := firstNormalizedDomain(probe.Domain); fd != "" {
				if cands := byFirstDomEnabled[fd]; len(cands) == 1 && !claimed[cands[0].ID] {
					cp := cands[0]
					matched = &cp
				}
			}
		}

		base := protocol.SiteRecord{NodeID: newSt.NodeID}
		if matched != nil {
			claimed[matched.ID] = true
			base = *matched
			// Allow leading comment inside Global Caddyfile to update Remark when present
			if hasLeadingComment(blkText) {
				base.Remark = ""
			}
		}

		rec, _, _, err := InspectSingleSiteBlock(blkText, base)
		if err != nil {
			return res, fmt.Errorf("第 %d 行站点块同步失败: %w", sb.startLn, err)
		}
		rec.NodeID = newSt.NodeID
		rec.Enabled = true
		rec.CustomBlockMode = true
		rec.CustomBlock = blkText
		rec.TLSMode = rec.EffectiveTLSMode()
		rec.AutoHTTPS = rec.TLSMode == "auto"
		if rec.TLSMode != "custom" && rec.TLSMode != "cf_dns" {
			rec.CustomCertPEM = ""
			rec.CustomKeyPEM = ""
		}
		if err := protocol.ValidateSiteRecord(rec); err != nil {
			return res, fmt.Errorf("站点 `%s` 校验失败: %w", rec.Domain, err)
		}
		parsedSites = append(parsedSites, rec)
	}

	for _, prev := range existingSites {
		if claimed[prev.ID] {
			continue
		}
		if !prev.Enabled {
			res.KeptDisabled = append(res.KeptDisabled, prev)
		} else {
			res.DeletedSiteIDs = append(res.DeletedSiteIDs, prev.ID)
		}
	}

	res.Settings = newSt
	res.Sites = parsedSites
	return res, nil
}

func splitTopLevelCaddyBlocks(lines []string) ([]rawTopBlock, error) {
	var blocks []rawTopBlock
	var pendingComments []string
	i := 0
	for i < len(lines) {
		raw := lines[i]
		tr := strings.TrimSpace(raw)
		if tr == "" {
			pendingComments = nil
			i++
			continue
		}
		if strings.HasPrefix(tr, "#") {
			if tr != "# Managed by OmniPulse Sites (Caddy)" {
				pendingComments = append(pendingComments, raw)
			}
			i++
			continue
		}
		code, _ := splitCodeAndComment(raw)
		trCode := strings.TrimSpace(code)
		if !strings.HasSuffix(trCode, "{") {
			return nil, fmt.Errorf("第 %d 行 `%s` 缺少块起始 `{`（顶层只能包含全局 `{ ... }` 块或站点块）", i+1, trCode)
		}
		startIdx := i
		depth := countBlockBraces(raw)
		if depth <= 0 {
			return nil, fmt.Errorf("第 %d 行大括号嵌套不合法", i+1)
		}
		for depth > 0 && i+1 < len(lines) {
			i++
			depth += countBlockBraces(lines[i])
			if depth < 0 {
				return nil, fmt.Errorf("第 %d 行多出了 `}`，大括号不配对", i+1)
			}
		}
		if depth != 0 {
			return nil, fmt.Errorf("第 %d 行开始的配置块大括号 `{}` 未闭合", startIdx+1)
		}
		endIdx := i
		i++

		isGlobal := trCode == "{"
		var blkLines []string
		if !isGlobal && len(pendingComments) > 0 {
			blkLines = append(blkLines, pendingComments...)
		}
		blkLines = append(blkLines, lines[startIdx:endIdx+1]...)
		pendingComments = nil

		blocks = append(blocks, rawTopBlock{
			isGlobal: isGlobal,
			header:   strings.TrimSpace(strings.TrimSuffix(trCode, "{")),
			lines:    blkLines,
			startLn:  startIdx + 1,
		})
	}
	return blocks, nil
}

func parseGlobalOptionsBlock(lines []string, st *protocol.SiteNodeSettings) error {
	// Reset Caddyfile-derived global fields before extracting
	st.HTTPPort = 80
	st.HTTPSPort = 443
	st.ACMEEmail = ""
	st.DisableHTTP3 = false
	st.GlobalDirectives = ""

	if len(lines) <= 2 {
		return nil
	}
	inner := lines[1 : len(lines)-1]
	indent := "\t"
	for _, ln := range inner {
		if strings.TrimSpace(ln) != "" {
			if ind := leadingIndent(ln); ind != "" {
				indent = ind
			}
			break
		}
	}

	// Collect top-level statements inside the `{ ... }` global block
	type gStmt struct {
		dir      string
		rawLines []string
	}
	var stmts []gStmt
	i := 0
	for i < len(inner) {
		raw := inner[i]
		tr := strings.TrimSpace(raw)
		if tr == "" {
			i++
			continue
		}
		if strings.HasPrefix(tr, "#") {
			stmts = append(stmts, gStmt{dir: "#", rawLines: []string{raw}})
			i++
			continue
		}
		stmtLines := []string{raw}
		depth := countBlockBraces(raw)
		for depth > 0 && i+1 < len(inner) {
			i++
			stmtLines = append(stmtLines, inner[i])
			depth += countBlockBraces(inner[i])
		}
		i++
		code, _ := splitCodeAndComment(stmtLines[0])
		fields := strings.Fields(strings.TrimSuffix(strings.TrimSpace(code), "{"))
		dir := ""
		if len(fields) > 0 {
			dir = fields[0]
		}
		stmts = append(stmts, gStmt{dir: dir, rawLines: stmtLines})
	}

	// First pass: check whether servers blocks enforce h1+h2 only (DisableHTTP3) vs explicit h3
	sawH1H2Only := false
	sawExplicitH3 := false
	for _, sm := range stmts {
		if sm.dir != "servers" {
			continue
		}
		for _, ln := range sm.rawLines[1:] {
			c, _ := splitCodeAndComment(ln)
			f := strings.Fields(c)
			if len(f) >= 2 && f[0] == "protocols" {
				hasH3 := false
				for _, p := range f[1:] {
					if strings.EqualFold(p, "h3") {
						hasH3 = true
					}
				}
				if hasH3 {
					sawExplicitH3 = true
				} else {
					sawH1H2Only = true
				}
			}
		}
	}
	disableH3 := sawH1H2Only && !sawExplicitH3
	st.DisableHTTP3 = disableH3

	var extraGlobal []string
	for _, sm := range stmts {
		switch sm.dir {
		case "admin":
			// OmniPulse manages admin unix socket / localhost automatically
			continue
		case "storage":
			joined := strings.Join(sm.rawLines, "\n")
			if strings.Contains(joined, "file_system") && strings.Contains(joined, "/caddy/data") {
				continue
			}
			extraGlobal = append(extraGlobal, strings.Join(dedentBlockLines(sm.rawLines, indent), "\n"))
		case "http_port":
			c, _ := splitCodeAndComment(sm.rawLines[0])
			f := strings.Fields(c)
			if len(f) != 2 {
				return fmt.Errorf("全局块 `http_port` 格式无效: %s", strings.TrimSpace(c))
			}
			p, err := strconv.Atoi(f[1])
			if err != nil || p < 1 || p > 65535 {
				return fmt.Errorf("全局块 `http_port` 端口无效（需为 1~65535）: %s", f[1])
			}
			st.HTTPPort = p
		case "https_port":
			c, _ := splitCodeAndComment(sm.rawLines[0])
			f := strings.Fields(c)
			if len(f) != 2 {
				return fmt.Errorf("全局块 `https_port` 格式无效: %s", strings.TrimSpace(c))
			}
			p, err := strconv.Atoi(f[1])
			if err != nil || p < 1 || p > 65535 {
				return fmt.Errorf("全局块 `https_port` 端口无效（需为 1~65535）: %s", f[1])
			}
			st.HTTPSPort = p
		case "email":
			c, _ := splitCodeAndComment(sm.rawLines[0])
			f := strings.Fields(c)
			if len(f) >= 2 {
				st.ACMEEmail = strings.TrimSpace(f[1])
			}
		case "servers":
			if disableH3 {
				if trimmed, keep := stripAutoH1H2ProtocolsFromServers(sm.rawLines); keep {
					extraGlobal = append(extraGlobal, strings.Join(dedentBlockLines(trimmed, indent), "\n"))
				}
			} else {
				extraGlobal = append(extraGlobal, strings.Join(dedentBlockLines(sm.rawLines, indent), "\n"))
			}
		default:
			extraGlobal = append(extraGlobal, strings.Join(dedentBlockLines(sm.rawLines, indent), "\n"))
		}
	}

	st.GlobalDirectives = strings.TrimSpace(strings.Join(extraGlobal, "\n"))
	return nil
}

// stripAutoH1H2ProtocolsFromServers removes exact `protocols h1 h2` lines inside a `servers` block
// when DisableHTTP3=true so RenderCaddyfile can re-inject them cleanly without duplication.
// If the resulting unnamed `servers { }` block is empty, returns keep=false.
func stripAutoH1H2ProtocolsFromServers(rawLines []string) ([]string, bool) {
	if len(rawLines) <= 2 {
		return rawLines, true
	}
	hdrCode, _ := splitCodeAndComment(rawLines[0])
	hdrFields := strings.Fields(strings.TrimSuffix(strings.TrimSpace(hdrCode), "{"))
	isUnnamed := len(hdrFields) == 1 && hdrFields[0] == "servers"

	kept := make([]string, 0, len(rawLines))
	kept = append(kept, rawLines[0])
	innerCodeLines := 0
	for _, ln := range rawLines[1 : len(rawLines)-1] {
		c, _ := splitCodeAndComment(ln)
		f := strings.Fields(c)
		if len(f) == 3 && f[0] == "protocols" && strings.EqualFold(f[1], "h1") && strings.EqualFold(f[2], "h2") {
			continue
		}
		kept = append(kept, ln)
		if strings.TrimSpace(c) != "" {
			innerCodeLines++
		}
	}
	kept = append(kept, rawLines[len(rawLines)-1])
	if isUnnamed && innerCodeLines == 0 {
		return nil, false
	}
	return kept, true
}

func inspectBlockRealIP(lines []string) (hasProxy, hasExactAuto, hasAnyRealIP bool) {
	for _, ln := range lines {
		c, _ := splitCodeAndComment(ln)
		tc := strings.TrimSpace(c)
		if tc == "" {
			continue
		}
		f := strings.Fields(tc)
		if len(f) > 0 && f[0] == "reverse_proxy" {
			hasProxy = true
		}
		if tc == RealIPHeaderDirective {
			hasExactAuto = true
			hasAnyRealIP = true
		} else if strings.Contains(strings.ToLower(tc), "x-real-ip") {
			hasAnyRealIP = true
		}
	}
	return hasProxy, hasExactAuto, hasAnyRealIP
}

func stripExactAutoRealIPLine(lines []string) []string {
	out := make([]string, 0, len(lines))
	for _, ln := range lines {
		c, _ := splitCodeAndComment(ln)
		if strings.TrimSpace(c) == RealIPHeaderDirective {
			continue
		}
		out = append(out, ln)
	}
	return out
}

func stripExactClearAltSvcLine(lines []string) []string {
	out := make([]string, 0, len(lines))
	for _, ln := range lines {
		c, _ := splitCodeAndComment(ln)
		if strings.TrimSpace(c) == ClearAltSvcHeaderDirective {
			continue
		}
		out = append(out, ln)
	}
	return out
}

func canonicalDomainKey(domains string) string {
	parts := protocol.SplitSiteDomains(domains)
	norm := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.ToLower(strings.TrimSpace(p))
		p = strings.TrimPrefix(p, "https://")
		p = strings.TrimPrefix(p, "http://")
		if p != "" {
			norm = append(norm, p)
		}
	}
	sort.Strings(norm)
	return strings.Join(norm, ",")
}

func firstNormalizedDomain(domains string) string {
	parts := protocol.SplitSiteDomains(domains)
	if len(parts) == 0 {
		return ""
	}
	p := strings.ToLower(strings.TrimSpace(parts[0]))
	p = strings.TrimPrefix(p, "https://")
	p = strings.TrimPrefix(p, "http://")
	return p
}

func extractSingleSiteCertID(blkText string) string {
	for _, ln := range strings.Split(blkText, "\n") {
		c, _ := splitCodeAndComment(ln)
		f := strings.Fields(c)
		if len(f) >= 3 && f[0] == "tls" {
			if m := singleSiteCertFileRe.FindStringSubmatch(f[1]); len(m) >= 2 {
				if !strings.HasPrefix(m[1], "cert_") {
					return m[1]
				}
			}
		}
	}
	return ""
}

func hasLeadingComment(blkText string) bool {
	for _, ln := range strings.Split(blkText, "\n") {
		tr := strings.TrimSpace(ln)
		if tr == "" {
			continue
		}
		return strings.HasPrefix(tr, "#")
	}
	return false
}
