package sites

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
)

// CertFileBaseForSite returns the deterministic filename stem under <dataDir>/caddy/certs/
// for a site using file-based TLS (cert_ref shares cert_<certID> across multiple sites!).
func CertFileBaseForSite(site protocol.SiteRecord) string {
	if site.EffectiveTLSMode() == "cert_ref" && strings.TrimSpace(site.CertID) != "" {
		return "cert_" + SafeCertFileBase(site.CertID)
	}
	return SafeCertFileBase(site.ID)
}

// RenderSingleSiteFormBlock renders a single site's Caddyfile block strictly from its structured form fields.
func RenderSingleSiteFormBlock(site protocol.SiteRecord, globalAutoFail2ban bool, dataDir, accessLogPath string) string {
	doms := protocol.SplitSiteDomains(site.Domain)
	if len(doms) == 0 {
		return ""
	}
	if dataDir == "" {
		dataDir = "/var/lib/omnipulse"
	}
	certsDir := filepath.Join(dataDir, "caddy", "certs")
	tlsMode := site.EffectiveTLSMode()
	addrs := buildSiteAddressTokens(doms, tlsMode == "off")

	var sb strings.Builder
	if remark := strings.TrimSpace(site.Remark); remark != "" {
		cleanRemark := strings.NewReplacer("\r\n", " ", "\n", " ", "\r", " ").Replace(remark)
		sb.WriteString("# " + cleanRemark + "\n")
	}
	sb.WriteString(strings.Join(addrs, ", ") + " {\n")

	if site.UsesFileCert() {
		hasPEM := strings.TrimSpace(site.CustomCertPEM) != "" && strings.TrimSpace(site.CustomKeyPEM) != ""
		if hasPEM || (tlsMode == "cert_ref" && strings.TrimSpace(site.CertID) != "") {
			base := CertFileBaseForSite(site)
			certPath := filepath.ToSlash(filepath.Join(certsDir, base+".crt"))
			keyPath := filepath.ToSlash(filepath.Join(certsDir, base+".key"))
			sb.WriteString(fmt.Sprintf("\ttls %s %s\n", certPath, keyPath))
		}
	}
	if site.EncodeGzip {
		sb.WriteString("\tencode zstd gzip\n")
	}
	if site.MaxBodyMB > 0 {
		sb.WriteString("\trequest_body {\n")
		sb.WriteString(fmt.Sprintf("\t\tmax_size %dMB\n", site.MaxBodyMB))
		sb.WriteString("\t}\n")
	}
	if u := strings.TrimSpace(site.BasicAuthUser); u != "" {
		if h := strings.TrimSpace(site.BasicAuthHash); h != "" && !strings.ContainsAny(u, " \t\r\n{}") && !strings.ContainsAny(h, " \t\r\n{}") {
			sb.WriteString("\tbasic_auth {\n")
			sb.WriteString(fmt.Sprintf("\t\t%s %s\n", u, h))
			sb.WriteString("\t}\n")
		}
	}
	_ = globalAutoFail2ban
	if site.AutoFail2ban && strings.TrimSpace(accessLogPath) != "" {
		sb.WriteString(strings.Join(buildFail2banLogLines("\t", accessLogPath), "\n") + "\n")
	}
	for _, ln := range buildRoutingLines(site, "\t") {
		sb.WriteString(ln + "\n")
	}
	if extra := strings.TrimSpace(site.ExtraDirectives); extra != "" {
		for _, ln := range strings.Split(strings.ReplaceAll(extra, "\r\n", "\n"), "\n") {
			if strings.TrimSpace(ln) != "" {
				sb.WriteString("\t" + ln + "\n")
			}
		}
	}
	sb.WriteString("}\n")
	return sb.String()
}

// RenderSingleSiteBlock renders the effective block for one site (either custom/canonical block if present,
// or the structured form block).
func RenderSingleSiteBlock(site protocol.SiteRecord, globalAutoFail2ban bool, dataDir, accessLogPath string) string {
	if site.CustomBlockMode && strings.TrimSpace(site.CustomBlock) != "" {
		return strings.TrimRight(strings.ReplaceAll(site.CustomBlock, "\r\n", "\n"), "\n") + "\n"
	}
	return RenderSingleSiteFormBlock(site, globalAutoFail2ban, dataDir, accessLogPath)
}

func buildSiteAddressTokens(doms []string, httpOnly bool) []string {
	addrs := make([]string, 0, len(doms))
	for _, d := range doms {
		d = strings.TrimSpace(d)
		if d == "" {
			continue
		}
		low := strings.ToLower(d)
		if httpOnly {
			if strings.HasPrefix(low, "https://") {
				d = "http://" + d[8:]
			} else if !strings.HasPrefix(low, "http://") && !strings.HasPrefix(d, ":") {
				d = "http://" + d
			}
		} else {
			if strings.HasPrefix(low, "http://") {
				d = d[7:]
			}
		}
		addrs = append(addrs, d)
	}
	return addrs
}

func buildFail2banLogLines(indent, accessLogPath string) []string {
	return []string{
		indent + "log {",
		indent + indent + fmt.Sprintf("output file %s {", accessLogPath),
		indent + indent + indent + "roll_size 20mb",
		indent + indent + indent + "roll_keep 3",
		indent + indent + "}",
		indent + indent + "format json",
		indent + "}",
	}
}

func buildRoutingLines(site protocol.SiteRecord, indent string) []string {
	switch site.Type {
	case "static":
		out := []string{fmt.Sprintf("%sroot * %s", indent, strings.TrimSpace(site.RootDir))}
		if site.SPAFallback {
			out = append(out, indent+"try_files {path} /index.html")
		}
		if site.DirBrowse {
			out = append(out, indent+"file_server browse")
		} else {
			out = append(out, indent+"file_server")
		}
		return out
	case "redirect":
		return []string{fmt.Sprintf("%sredir %s{uri} permanent", indent, strings.TrimRight(strings.TrimSpace(site.Upstream), "/"))}
	default: // "proxy"
		up := strings.TrimSpace(site.Upstream)
		if site.UpstreamInsecure {
			out := []string{
				fmt.Sprintf("%sreverse_proxy %s {", indent, up),
				indent + indent + "transport http {",
				indent + indent + indent + "tls_insecure_skip_verify",
			}
			if strings.HasPrefix(strings.ToLower(up), "https://") {
				out = append(out, indent+indent+indent+"tls_server_name {http.request.host}")
			}
			out = append(out, indent+indent+"}", indent+"}")
			return out
		}
		return []string{fmt.Sprintf("%sreverse_proxy %s", indent, up)}
	}
}

var (
	certRefFileRe = regexp.MustCompile(`/caddy/certs/cert_([a-zA-Z0-9_-]+)\.crt\b`)
	maxSizeMBRe   = regexp.MustCompile(`(?i)max_size\s+(\d+)\s*(MB|GB|M|G)?`)
)

type blockItem struct {
	kind      string // "blank" | "comment" | "stmt"
	directive string
	rawLines  []string
	indent    string
}

type parsedBlockDoc struct {
	leadingLines   []string
	headerLine     string
	headerComment  string
	items          []blockItem
	closeLine      string
	trailingLines  []string
	hasExtraBlocks bool
}

func parseSingleSiteDoc(block string) (*parsedBlockDoc, error) {
	text := strings.ReplaceAll(block, "\r\n", "\n")
	rawLines := strings.Split(text, "\n")
	// Drop a single trailing empty element produced by terminating "\n"
	if len(rawLines) > 0 && rawLines[len(rawLines)-1] == "" {
		rawLines = rawLines[:len(rawLines)-1]
	}

	headerIdx := -1
	for i, raw := range rawLines {
		code, _ := splitCodeAndComment(raw)
		tr := strings.TrimSpace(code)
		if tr == "" {
			continue
		}
		if strings.HasSuffix(tr, "{") {
			headerIdx = i
			break
		}
		return nil, fmt.Errorf("未找到合法的站点块开头（例如 `example.com {`）")
	}
	if headerIdx < 0 {
		return nil, fmt.Errorf("配置文件为空或缺少站点块 `{ ... }`")
	}

	depth := 0
	endIdx := -1
	for i := headerIdx; i < len(rawLines); i++ {
		depth += countBlockBraces(rawLines[i])
		if depth == 0 {
			endIdx = i
			break
		}
		if depth < 0 {
			return nil, fmt.Errorf("站点块大括号 `{}` 嵌套不合法")
		}
	}
	if endIdx < 0 {
		return nil, fmt.Errorf("站点块大括号 `{}` 未闭合")
	}

	doc := &parsedBlockDoc{
		leadingLines: append([]string(nil), rawLines[:headerIdx]...),
		headerLine:   rawLines[headerIdx],
		closeLine:    rawLines[endIdx],
	}
	_, doc.headerComment = splitCodeAndComment(rawLines[headerIdx])
	if endIdx+1 < len(rawLines) {
		doc.trailingLines = append([]string(nil), rawLines[endIdx+1:]...)
		for _, tl := range doc.trailingLines {
			code, _ := splitCodeAndComment(tl)
			if strings.TrimSpace(code) != "" {
				doc.hasExtraBlocks = true
				break
			}
		}
	}

	i := headerIdx + 1
	for i < endIdx {
		raw := rawLines[i]
		tr := strings.TrimSpace(raw)
		if tr == "" {
			doc.items = append(doc.items, blockItem{kind: "blank", rawLines: []string{raw}})
			i++
			continue
		}
		if strings.HasPrefix(tr, "#") {
			doc.items = append(doc.items, blockItem{kind: "comment", rawLines: []string{raw}, indent: leadingIndent(raw)})
			i++
			continue
		}
		stmtLines := []string{raw}
		subDepth := countBlockBraces(raw)
		for subDepth > 0 && i+1 < endIdx {
			i++
			stmtLines = append(stmtLines, rawLines[i])
			subDepth += countBlockBraces(rawLines[i])
		}
		i++
		code, _ := splitCodeAndComment(stmtLines[0])
		fields := strings.Fields(code)
		dir := ""
		if len(fields) > 0 {
			dir = fields[0]
		}
		doc.items = append(doc.items, blockItem{
			kind:      "stmt",
			directive: dir,
			rawLines:  stmtLines,
			indent:    leadingIndent(stmtLines[0]),
		})
	}
	return doc, nil
}

func (doc *parsedBlockDoc) render() string {
	var out []string
	out = append(out, doc.leadingLines...)
	out = append(out, doc.headerLine)
	for _, it := range doc.items {
		out = append(out, it.rawLines...)
	}
	out = append(out, doc.closeLine)
	out = append(out, doc.trailingLines...)
	return strings.TrimRight(strings.Join(out, "\n"), "\n") + "\n"
}

func (doc *parsedBlockDoc) detectIndent() string {
	for _, it := range doc.items {
		if it.kind == "stmt" && it.indent != "" {
			return it.indent
		}
	}
	return "\t"
}

func leadingIndent(line string) string {
	i := 0
	for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
		i++
	}
	return line[:i]
}

// splitCodeAndComment separates Caddyfile code from an unquoted trailing `# comment`.
func splitCodeAndComment(line string) (string, string) {
	inDouble := false
	inBacktick := false
	escaped := false
	for i := 0; i < len(line); i++ {
		ch := line[i]
		if escaped {
			escaped = false
			continue
		}
		if inDouble {
			if ch == '\\' {
				escaped = true
			} else if ch == '"' {
				inDouble = false
			}
			continue
		}
		if inBacktick {
			if ch == '`' {
				inBacktick = false
			}
			continue
		}
		switch ch {
		case '"':
			inDouble = true
		case '`':
			inBacktick = true
		case '#':
			// In Caddyfile, `#` starts a comment at start-of-line or after whitespace
			if i == 0 || line[i-1] == ' ' || line[i-1] == '\t' {
				return line[:i], line[i:]
			}
		}
	}
	return line, ""
}

// countBlockBraces counts net `{` / `}` block delimiters on a Caddyfile line, ignoring quotes, comments,
// and placeholder tokens like `{remote_host}` or `{uri}`.
func countBlockBraces(line string) int {
	code, _ := splitCodeAndComment(line)
	delta := 0
	inDouble := false
	inBacktick := false
	escaped := false
	for i := 0; i < len(code); i++ {
		ch := code[i]
		if escaped {
			escaped = false
			continue
		}
		if inDouble {
			if ch == '\\' {
				escaped = true
			} else if ch == '"' {
				inDouble = false
			}
			continue
		}
		if inBacktick {
			if ch == '`' {
				inBacktick = false
			}
			continue
		}
		switch ch {
		case '"':
			inDouble = true
		case '`':
			inBacktick = true
		case '{':
			delta++
		case '}':
			delta--
		}
	}
	return delta
}

func stripInlineComment(s string) string {
	code, _ := splitCodeAndComment(s)
	return code
}

func isMatcherToken(tok string) bool {
	if tok == "" {
		return false
	}
	return strings.HasPrefix(tok, "@") || strings.HasPrefix(tok, "/")
}

func stmtFields(it blockItem) []string {
	if len(it.rawLines) == 0 {
		return nil
	}
	code, _ := splitCodeAndComment(it.rawLines[0])
	return strings.Fields(code)
}

func isManagedTLSItem(it blockItem) (mode string, certID string, managed bool) {
	if it.kind != "stmt" || it.directive != "tls" {
		return "", "", false
	}
	joined := strings.Join(it.rawLines, "\n")
	if len(it.rawLines) > 1 || strings.Contains(joined, "{") {
		return "custom_raw", "", false
	}
	fields := stmtFields(it)
	if m := certRefFileRe.FindStringSubmatch(it.rawLines[0]); len(m) >= 2 {
		return "cert_ref", m[1], true
	}
	if len(fields) == 3 && strings.Contains(fields[1], "/caddy/certs/") {
		return "custom", "", true
	}
	return "custom_raw", "", false
}

func isManagedEncodeItem(it blockItem) bool {
	if it.kind != "stmt" || it.directive != "encode" {
		return false
	}
	fields := stmtFields(it)
	if len(fields) >= 2 && isMatcherToken(fields[1]) {
		return false
	}
	low := strings.ToLower(strings.Join(it.rawLines, " "))
	return strings.Contains(low, "gzip") || strings.Contains(low, "zstd")
}

func isManagedLogItem(it blockItem) bool {
	if it.kind != "stmt" || it.directive != "log" {
		return false
	}
	joined := strings.Join(it.rawLines, "\n")
	return strings.Contains(joined, "omnipulse-sites") || strings.Contains(joined, "access.log")
}

func isManagedRequestBodyItem(it blockItem) bool {
	if it.kind != "stmt" || it.directive != "request_body" {
		return false
	}
	fields := stmtFields(it)
	if len(fields) >= 2 && isMatcherToken(fields[1]) {
		return false
	}
	return true
}

func isManagedBasicAuthItem(it blockItem) (user, hash string, managed bool) {
	if it.kind != "stmt" || (it.directive != "basic_auth" && it.directive != "basicauth") {
		return "", "", false
	}
	fields := stmtFields(it)
	if len(fields) >= 2 && fields[1] != "{" && fields[1] != "*" {
		// Path or named matcher e.g. `basic_auth /admin/* {`
		return "", "", false
	}
	var users [][2]string
	for _, raw := range it.rawLines[1:] {
		code, _ := splitCodeAndComment(raw)
		sf := strings.Fields(code)
		if len(sf) == 0 || sf[0] == "}" {
			continue
		}
		if len(sf) >= 2 && strings.HasPrefix(sf[1], "$2") {
			users = append(users, [2]string{sf[0], sf[1]})
		} else {
			// Other subdirectives like `realm` or non-bcrypt entry
			return "", "", false
		}
	}
	if len(users) == 1 {
		return users[0][0], users[0][1], true
	}
	return "", "", false
}

// isSimpleReverseProxy checks whether a top-level reverse_proxy statement targets a single upstream
// without path/named matchers (it MAY still contain custom subdirectives like header_up / lb_policy!).
func isSimpleReverseProxy(it blockItem) (upstream string, hasExtraSub bool, ok bool) {
	if it.kind != "stmt" || it.directive != "reverse_proxy" {
		return "", false, false
	}
	fields := stmtFields(it)
	// Strip trailing "{" token if separated by space
	clean := make([]string, 0, len(fields))
	for _, f := range fields {
		if f == "{" {
			break
		}
		clean = append(clean, strings.TrimSuffix(f, "{"))
	}
	if len(clean) < 2 {
		return "", false, false
	}
	idx := 1
	if clean[idx] == "*" {
		idx++
	} else if isMatcherToken(clean[idx]) {
		return "", false, false
	}
	// Must have exactly one upstream token on the directive line (multi-upstream LB stays in source)
	if idx >= len(clean) || len(clean) != idx+1 {
		return "", false, false
	}
	upstream = strings.TrimSpace(clean[idx])
	if upstream == "" {
		return "", false, false
	}
	if len(it.rawLines) > 1 {
		joined := strings.Join(it.rawLines, "\n")
		stripped := strings.NewReplacer(
			"reverse_proxy", "",
			upstream, "",
			"transport", "",
			"http", "",
			"tls_insecure_skip_verify", "",
			"tls_server_name", "",
			"{http.request.host}", "",
			"{", "",
			"}", "",
			"*", "",
		).Replace(stripAllComments(joined))
		if strings.TrimSpace(stripped) != "" {
			hasExtraSub = true
		}
	}
	return upstream, hasExtraSub, true
}

func stripAllComments(s string) string {
	lines := strings.Split(s, "\n")
	for i, ln := range lines {
		lines[i], _ = splitCodeAndComment(ln)
	}
	return strings.Join(lines, "\n")
}

func isFullSiteRedir(it blockItem) (target string, ok bool) {
	if it.kind != "stmt" || it.directive != "redir" {
		return "", false
	}
	fields := stmtFields(it)
	if len(fields) < 2 {
		return "", false
	}
	// Path-scoped redirect like `redir / /management.html permanent` is NOT a full-site redirect
	if isMatcherToken(fields[1]) {
		return "", false
	}
	low := strings.ToLower(fields[1])
	if !strings.HasPrefix(low, "http://") && !strings.HasPrefix(low, "https://") {
		return "", false
	}
	return strings.TrimSuffix(fields[1], "{uri}"), true
}

func isSimpleRootItem(it blockItem) (dir string, ok bool) {
	if it.kind != "stmt" || it.directive != "root" {
		return "", false
	}
	fields := stmtFields(it)
	if len(fields) == 3 && fields[1] == "*" {
		return fields[2], true
	}
	if len(fields) == 2 && !isMatcherToken(fields[1]) {
		return fields[1], true
	}
	return "", false
}

func isSimpleFileServerItem(it blockItem) (browse bool, ok bool) {
	if it.kind != "stmt" || it.directive != "file_server" {
		return false, false
	}
	fields := stmtFields(it)
	if len(fields) >= 2 && isMatcherToken(fields[1]) {
		return false, false
	}
	joined := strings.Join(it.rawLines, " ")
	return strings.Contains(joined, "browse"), true
}

func isSPAFallbackTryFiles(it blockItem) bool {
	if it.kind != "stmt" || it.directive != "try_files" {
		return false
	}
	code, _ := splitCodeAndComment(it.rawLines[0])
	return strings.Contains(code, "/index.html")
}

// isExtraDirectiveItem reports whether a top-level statement inside a site block belongs to the
// standalone extra-directives bucket (editable in the form's "附加 Caddyfile 指令" box and synced
// bidirectionally with the single-site Caddyfile, distinct from managed fields & locked routing/tls/auth).
func isExtraDirectiveItem(it blockItem) bool {
	if it.kind != "stmt" {
		return false
	}
	switch it.directive {
	case "tls", "basic_auth", "basicauth":
		return false
	case "encode":
		return !isManagedEncodeItem(it)
	case "log":
		return !isManagedLogItem(it)
	case "request_body":
		if !isManagedRequestBodyItem(it) {
			return true
		}
		return !maxSizeMBRe.MatchString(strings.Join(it.rawLines, "\n"))
	case "reverse_proxy", "root", "file_server", "handle", "handle_path", "route", "respond", "php_fastcgi":
		return false
	case "try_files":
		return !isSPAFallbackTryFiles(it)
	case "redir":
		_, full := isFullSiteRedir(it)
		return !full
	default:
		return true
	}
}

func dedentBlockLines(lines []string, indent string) []string {
	out := make([]string, 0, len(lines))
	for _, ln := range lines {
		switch {
		case indent != "" && strings.HasPrefix(ln, indent):
			out = append(out, strings.TrimPrefix(ln, indent))
		case strings.HasPrefix(ln, "\t"):
			out = append(out, strings.TrimPrefix(ln, "\t"))
		case strings.HasPrefix(ln, "    "):
			out = append(out, strings.TrimPrefix(ln, "    "))
		case strings.HasPrefix(ln, "  "):
			out = append(out, strings.TrimPrefix(ln, "  "))
		default:
			out = append(out, ln)
		}
	}
	return out
}

func extractExtraDirectives(items []blockItem, indent string) string {
	var parts []string
	for _, it := range items {
		if !isExtraDirectiveItem(it) {
			continue
		}
		parts = append(parts, strings.Join(dedentBlockLines(it.rawLines, indent), "\n"))
	}
	return strings.Join(parts, "\n")
}

func normalizeExtraBlock(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	lines := strings.Split(s, "\n")
	start := 0
	for start < len(lines) && strings.TrimSpace(lines[start]) == "" {
		start++
	}
	end := len(lines)
	for end > start && strings.TrimSpace(lines[end-1]) == "" {
		end--
	}
	if start >= end {
		return ""
	}
	out := make([]string, 0, end-start)
	for _, ln := range lines[start:end] {
		out = append(out, strings.TrimRight(ln, " \t"))
	}
	return strings.Join(out, "\n")
}

func buildExtraDirectiveItems(extraText, indent string) []blockItem {
	norm := normalizeExtraBlock(extraText)
	if norm == "" {
		return nil
	}
	lines := strings.Split(norm, "\n")
	indented := make([]string, 0, len(lines))
	for _, ln := range lines {
		if strings.TrimSpace(ln) == "" {
			indented = append(indented, "")
		} else {
			indented = append(indented, indent+ln)
		}
	}
	return []blockItem{{
		kind:      "stmt",
		directive: "_extra",
		rawLines:  indented,
		indent:    indent,
	}}
}

// InspectSingleSiteBlock parses a single-site Caddyfile block into structured basic form fields
// plus capability metadata describing which fields are safe to edit in the form without conflicting
// with complex hand-written rules.
func InspectSingleSiteBlock(block string, base protocol.SiteRecord) (parsed protocol.SiteRecord, caps protocol.SiteFormCapabilities, warnings []string, err error) {
	parsed = base
	doc, err := parseSingleSiteDoc(block)
	if err != nil {
		return parsed, caps, nil, err
	}

	// Leading comment -> remark (only if base remark is blank)
	if strings.TrimSpace(parsed.Remark) == "" {
		for _, ln := range doc.leadingLines {
			tr := strings.TrimSpace(ln)
			if strings.HasPrefix(tr, "#") {
				parsed.Remark = strings.TrimSpace(strings.TrimPrefix(tr, "#"))
				break
			}
		}
	}

	// Parse header domains & scheme
	hdrCode, _ := splitCodeAndComment(doc.headerLine)
	hdr := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(hdrCode), "{"))
	rawAddrs := protocol.SplitSiteDomains(hdr)
	if len(rawAddrs) == 0 {
		return parsed, caps, nil, fmt.Errorf("站点块头部未解析到域名")
	}
	allHTTP := true
	cleanDoms := make([]string, 0, len(rawAddrs))
	for _, a := range rawAddrs {
		low := strings.ToLower(a)
		if strings.HasPrefix(low, "http://") {
			cleanDoms = append(cleanDoms, a[7:])
		} else if strings.HasPrefix(low, "https://") {
			allHTTP = false
			cleanDoms = append(cleanDoms, a[8:])
		} else if strings.HasPrefix(a, ":") {
			cleanDoms = append(cleanDoms, a)
		} else {
			allHTTP = false
			cleanDoms = append(cleanDoms, a)
		}
	}
	parsed.Domain = strings.Join(cleanDoms, ", ")

	// Reset form-controlled flags before inspecting statements
	parsed.EncodeGzip = false
	parsed.AutoFail2ban = false
	parsed.MaxBodyMB = 0
	parsed.UpstreamInsecure = false
	parsed.SPAFallback = false
	parsed.DirBrowse = false
	if allHTTP {
		parsed.TLSMode = "off"
		parsed.AutoHTTPS = false
		parsed.CertID = ""
	} else {
		parsed.TLSMode = "auto"
		parsed.AutoHTTPS = true
		parsed.CertID = ""
	}

	var extras []string
	var advItems []string
	advSeen := map[string]bool{}
	addAdv := func(label string) {
		if label != "" && !advSeen[label] {
			advSeen[label] = true
			advItems = append(advItems, label)
		}
	}

	simpleProxyCount := 0
	simpleStaticRootCount := 0
	simpleFileServerCount := 0
	fullRedirCount := 0
	complexRouteCount := 0
	sawManagedBasicAuth := false
	firstDetectedUpstream := ""

	for _, it := range doc.items {
		if it.kind != "stmt" {
			continue
		}
		joined := strings.Join(it.rawLines, "\n")
		switch it.directive {
		case "encode":
			if isManagedEncodeItem(it) {
				parsed.EncodeGzip = true
			} else {
				extras = append(extras, joined)
				addAdv("encode 自定义规则")
			}
		case "log":
			if isManagedLogItem(it) {
				parsed.AutoFail2ban = true
			} else {
				extras = append(extras, joined)
				addAdv("log 自定义日志")
			}
		case "request_body":
			if isManagedRequestBodyItem(it) {
				if m := maxSizeMBRe.FindStringSubmatch(joined); len(m) >= 2 {
					n, _ := strconv.Atoi(m[1])
					unit := strings.ToUpper(m[2])
					if unit == "GB" || unit == "G" {
						n *= 1024
					}
					parsed.MaxBodyMB = n
				} else {
					extras = append(extras, joined)
					addAdv("request_body 自定义配置")
				}
			} else {
				extras = append(extras, joined)
				addAdv("request_body 路径规则")
			}
		case "basic_auth", "basicauth":
			if u, h, ok := isManagedBasicAuthItem(it); ok {
				sawManagedBasicAuth = true
				parsed.BasicAuthUser = u
				parsed.BasicAuthHash = h
			} else {
				caps.BasicAuthLocked = true
				extras = append(extras, joined)
				addAdv("basic_auth 高级规则")
			}
		case "tls":
			mode, cid, managed := isManagedTLSItem(it)
			if managed {
				if mode == "cert_ref" {
					parsed.TLSMode = "cert_ref"
					parsed.CertID = cid
					parsed.AutoHTTPS = false
				} else {
					if base.EffectiveTLSMode() == "cf_dns" {
						parsed.TLSMode = "cf_dns"
					} else {
						parsed.TLSMode = "custom"
					}
					parsed.CertID = ""
					parsed.AutoHTTPS = false
				}
			} else {
				parsed.TLSMode = "custom_raw"
				parsed.CertID = ""
				parsed.AutoHTTPS = false
				caps.TLSLocked = true
				caps.TLSReason = "检测到自定义 tls 配置，表单默认保留原文；如需改为证书库/自动证书，直接切换下方选项即可覆盖。"
				extras = append(extras, joined)
				addAdv("tls 自定义配置")
				warnings = append(warnings, "检测到自定义 `tls` 指令，已保留原配置。")
			}
		case "reverse_proxy":
			if up, hasExtraSub, ok := isSimpleReverseProxy(it); ok {
				simpleProxyCount++
				if firstDetectedUpstream == "" {
					firstDetectedUpstream = up
				}
				parsed.Type = "proxy"
				parsed.Upstream = up
				if strings.Contains(joined, "tls_insecure_skip_verify") {
					parsed.UpstreamInsecure = true
				}
				if hasExtraSub {
					addAdv("reverse_proxy 高级子指令")
					warnings = append(warnings, "reverse_proxy 包含自定义子指令（如 header_up/lb_policy 等），表单修改上游地址时将完整保留这些子指令。")
				}
			} else {
				complexRouteCount++
				fields := stmtFields(it)
				if firstDetectedUpstream == "" {
					for _, f := range fields[1:] {
						f = strings.TrimSuffix(f, "{")
						if f != "" && f != "*" && !isMatcherToken(f) {
							firstDetectedUpstream = f
							break
						}
					}
				}
				extras = append(extras, joined)
				addAdv("reverse_proxy 多路由/负载均衡")
			}
		case "root":
			if dir, ok := isSimpleRootItem(it); ok {
				simpleStaticRootCount++
				parsed.RootDir = dir
				if simpleProxyCount == 0 {
					parsed.Type = "static"
				}
			} else {
				complexRouteCount++
				extras = append(extras, joined)
				addAdv("root 路径规则")
			}
		case "try_files":
			if isSPAFallbackTryFiles(it) {
				parsed.SPAFallback = true
			} else {
				extras = append(extras, joined)
				addAdv("try_files 自定义规则")
			}
		case "file_server":
			if browse, ok := isSimpleFileServerItem(it); ok {
				simpleFileServerCount++
				parsed.DirBrowse = browse
				if simpleProxyCount == 0 {
					parsed.Type = "static"
				}
			} else {
				complexRouteCount++
				extras = append(extras, joined)
				addAdv("file_server 路径规则")
			}
		case "redir":
			if tgt, ok := isFullSiteRedir(it); ok {
				fullRedirCount++
				if simpleProxyCount == 0 && simpleStaticRootCount == 0 && simpleFileServerCount == 0 {
					parsed.Type = "redirect"
					parsed.Upstream = tgt
				}
			} else {
				// Path-specific redirect (e.g. `redir / /management.html permanent`): preserve cleanly without locking routing!
				extras = append(extras, joined)
				addAdv("redir 路径跳转")
			}
		case "handle", "handle_path", "route", "respond", "php_fastcgi":
			complexRouteCount++
			// Try to peek first reverse_proxy inside handle block so table display isn't empty
			if firstDetectedUpstream == "" {
				for _, sl := range it.rawLines {
					sc, _ := splitCodeAndComment(sl)
					sf := strings.Fields(sc)
					if len(sf) >= 2 && sf[0] == "reverse_proxy" {
						for _, f := range sf[1:] {
							f = strings.TrimSuffix(f, "{")
							if f != "" && f != "*" && !isMatcherToken(f) {
								firstDetectedUpstream = f
								break
							}
						}
					}
					if firstDetectedUpstream != "" {
						break
					}
				}
			}
			extras = append(extras, joined)
			addAdv(it.directive + " 自定义路由")
		default:
			extras = append(extras, joined)
			if strings.HasPrefix(it.directive, "@") {
				addAdv(it.directive + " 匹配器")
			} else {
				addAdv(it.directive)
			}
		}
	}

	if !sawManagedBasicAuth && !caps.BasicAuthLocked {
		parsed.BasicAuthUser = ""
		parsed.BasicAuthHash = ""
	}

	if doc.hasExtraBlocks {
		addAdv("多站点顶层块")
		warnings = append(warnings, "检测到多个顶层配置块，表单仅操作第一个站点块的基础项，其余块将原样保留。")
	}

	// Decide whether routing fields (type / upstream / root_dir) are unambiguous enough to edit via form
	hasSimpleProxy := simpleProxyCount == 1
	hasSimpleStatic := simpleStaticRootCount <= 1 && simpleFileServerCount <= 1 && (simpleStaticRootCount > 0 || simpleFileServerCount > 0)
	hasSimpleRedir := fullRedirCount == 1
	routeKinds := 0
	if simpleProxyCount > 0 {
		routeKinds++
	}
	if simpleStaticRootCount > 0 || simpleFileServerCount > 0 {
		routeKinds++
	}
	if fullRedirCount > 0 {
		routeKinds++
	}

	if complexRouteCount > 0 || simpleProxyCount > 1 || simpleStaticRootCount > 1 || simpleFileServerCount > 1 || fullRedirCount > 1 || routeKinds != 1 {
		caps.RoutingLocked = true
		if complexRouteCount > 0 || simpleProxyCount > 1 || routeKinds > 1 {
			caps.RoutingReason = "配置文件包含多路径分流、负载均衡或自定义路由（如 handle / route），转发路由由源码保留，其余基础项（域名、证书、压缩、防扫日志、上传限制、密码）仍可在表单安全修改。"
		} else {
			caps.RoutingReason = "配置文件中未包含标准单一反代/静态/跳转指令，路由部分由源码保留，其余基础项仍可在表单安全修改。"
		}
		if parsed.Upstream == "" && firstDetectedUpstream != "" {
			parsed.Type = "proxy"
			parsed.Upstream = firstDetectedUpstream
		}
	} else {
		if hasSimpleProxy {
			parsed.Type = "proxy"
		} else if hasSimpleStatic {
			parsed.Type = "static"
		} else if hasSimpleRedir {
			parsed.Type = "redirect"
		}
	}

	caps.AdvancedItems = advItems
	caps.HasAdvanced = len(advItems) > 0
	parsed.ExtraDirectives = extractExtraDirectives(doc.items, doc.detectIndent())
	if len(extras) > 0 {
		warnings = append(warnings, fmt.Sprintf("有 %d 段表单未涵盖的高级指令将在配置文件中原样保留，修改表单不会覆盖它们。", len(extras)))
	}
	return parsed, caps, warnings, nil
}

// ParseSingleSiteBlockToForm preserves backwards compatibility with callers expecting (SiteRecord, warnings, error).
func ParseSingleSiteBlockToForm(block string, base protocol.SiteRecord) (parsed protocol.SiteRecord, warnings []string, err error) {
	parsed, _, warnings, err = InspectSingleSiteBlock(block, base)
	return parsed, warnings, err
}

// PatchSingleSiteBlockFromForm applies structured form fields onto an existing Caddyfile block surgically:
// only the form-managed directives are updated/inserted/removed, while all unknown directives, nested
// subdirectives (e.g. header_up/lb_policy inside reverse_proxy), complex routing blocks (handle/route),
// comments, and extra top-level blocks remain 100% intact.
func PatchSingleSiteBlockFromForm(existingBlock string, form protocol.SiteRecord, globalAutoFail2ban bool, dataDir, accessLogPath string) (string, error) {
	if strings.TrimSpace(existingBlock) == "" {
		return RenderSingleSiteFormBlock(form, globalAutoFail2ban, dataDir, accessLogPath), nil
	}
	if dataDir == "" {
		dataDir = "/var/lib/omnipulse"
	}
	doc, err := parseSingleSiteDoc(existingBlock)
	if err != nil {
		return "", err
	}
	existingParsed, caps, _, err := InspectSingleSiteBlock(existingBlock, form)
	if err != nil {
		return "", err
	}
	indent := doc.detectIndent()

	// 1. Update leading remark comment cleanly
	remark := strings.ReplaceAll(strings.TrimSpace(form.Remark), "\n", " ")
	if remark != "" {
		updated := false
		for i, ln := range doc.leadingLines {
			tr := strings.TrimSpace(ln)
			if tr == "" {
				continue
			}
			if strings.HasPrefix(tr, "#") {
				doc.leadingLines[i] = "# " + remark
				updated = true
			}
			break
		}
		if !updated {
			doc.leadingLines = append([]string{"# " + remark}, doc.leadingLines...)
		}
	}

	// 2. Patch header line (domains + http:// scheme when TLS is off)
	doms := protocol.SplitSiteDomains(form.Domain)
	if len(doms) > 0 {
		addrs := buildSiteAddressTokens(doms, form.EffectiveTLSMode() == "off")
		hdr := strings.Join(addrs, ", ") + " {"
		if doc.headerComment != "" {
			hdr += " " + doc.headerComment
		}
		doc.headerLine = hdr
	}

	// Helper: find first stmt index matching predicate
	findIdx := func(pred func(blockItem) bool) int {
		for i, it := range doc.items {
			if pred(it) {
				return i
			}
		}
		return -1
	}
	removeAt := func(idx int) {
		doc.items = append(doc.items[:idx], doc.items[idx+1:]...)
	}
	insertAt := func(idx int, item blockItem) {
		if idx < 0 {
			idx = 0
		}
		if idx > len(doc.items) {
			idx = len(doc.items)
		}
		doc.items = append(doc.items, blockItem{})
		copy(doc.items[idx+1:], doc.items[idx:])
		doc.items[idx] = item
	}
	// Best insertion point for top-level site options (after tls / encode / request_body / basic_auth / log)
	insertAfterDirs := func(dirs ...string) int {
		pos := 0
		dirSet := make(map[string]bool, len(dirs))
		for _, d := range dirs {
			dirSet[d] = true
		}
		for i, it := range doc.items {
			if it.kind == "stmt" && dirSet[it.directive] {
				pos = i + 1
			}
		}
		return pos
	}

	// 3. Patch TLS
	tlsMode := form.EffectiveTLSMode()
	tlsIdx := findIdx(func(it blockItem) bool { return it.kind == "stmt" && it.directive == "tls" })
	if tlsMode == "custom_raw" {
		// Preserve custom tls directive untouched
	} else if form.UsesFileCert() {
		certsDir := filepath.Join(dataDir, "caddy", "certs")
		hasPEM := strings.TrimSpace(form.CustomCertPEM) != "" && strings.TrimSpace(form.CustomKeyPEM) != ""
		if hasPEM || (tlsMode == "cert_ref" && strings.TrimSpace(form.CertID) != "") {
			base := CertFileBaseForSite(form)
			certPath := filepath.ToSlash(filepath.Join(certsDir, base+".crt"))
			keyPath := filepath.ToSlash(filepath.Join(certsDir, base+".key"))
			newItem := blockItem{
				kind:      "stmt",
				directive: "tls",
				rawLines:  []string{fmt.Sprintf("%stls %s %s", indent, certPath, keyPath)},
				indent:    indent,
			}
			if tlsIdx >= 0 {
				doc.items[tlsIdx] = newItem
			} else {
				insertAt(0, newItem)
			}
		}
	} else { // "auto" or "off"
		if tlsIdx >= 0 {
			removeAt(tlsIdx)
		}
	}

	// 4. Patch encode (Zstd / Gzip)
	encIdx := findIdx(isManagedEncodeItem)
	if form.EncodeGzip {
		if encIdx < 0 {
			insertAt(insertAfterDirs("tls"), blockItem{
				kind:      "stmt",
				directive: "encode",
				rawLines:  []string{indent + "encode zstd gzip"},
				indent:    indent,
			})
		}
	} else if encIdx >= 0 {
		removeAt(encIdx)
	}

	// 5. Patch request_body (MaxBodyMB)
	rbIdx := findIdx(isManagedRequestBodyItem)
	if form.MaxBodyMB > 0 {
		if rbIdx >= 0 {
			doc.items[rbIdx] = patchRequestBodyMaxSize(doc.items[rbIdx], form.MaxBodyMB, indent)
		} else {
			insertAt(insertAfterDirs("tls", "encode"), blockItem{
				kind:      "stmt",
				directive: "request_body",
				rawLines: []string{
					indent + "request_body {",
					indent + indent + fmt.Sprintf("max_size %dMB", form.MaxBodyMB),
					indent + "}",
				},
				indent: indent,
			})
		}
	} else if rbIdx >= 0 {
		if updated, keep := removeRequestBodyMaxSize(doc.items[rbIdx]); keep {
			doc.items[rbIdx] = updated
		} else {
			removeAt(rbIdx)
		}
	}

	// 6. Patch basic_auth (only when not locked by matcher/multi-user rules)
	if !caps.BasicAuthLocked {
		baIdx := findIdx(func(it blockItem) bool {
			_, _, ok := isManagedBasicAuthItem(it)
			return ok
		})
		u := strings.TrimSpace(form.BasicAuthUser)
		h := strings.TrimSpace(form.BasicAuthHash)
		if u != "" && h == "" && existingParsed.BasicAuthHash != "" {
			h = existingParsed.BasicAuthHash
		}
		if u != "" && h != "" {
			newBA := blockItem{
				kind:      "stmt",
				directive: "basic_auth",
				rawLines: []string{
					indent + "basic_auth {",
					indent + indent + u + " " + h,
					indent + "}",
				},
				indent: indent,
			}
			if baIdx >= 0 {
				doc.items[baIdx] = newBA
			} else {
				insertAt(insertAfterDirs("tls", "encode", "request_body"), newBA)
			}
		} else if u == "" && baIdx >= 0 {
			removeAt(baIdx)
		}
	}

	// 7. Patch Fail2ban access log
	logIdx := findIdx(isManagedLogItem)
	if form.AutoFail2ban && strings.TrimSpace(accessLogPath) != "" {
		if logIdx < 0 {
			insertAt(insertAfterDirs("tls", "encode", "request_body", "basic_auth", "basicauth"), blockItem{
				kind:      "stmt",
				directive: "log",
				rawLines:  buildFail2banLogLines(indent, accessLogPath),
				indent:    indent,
			})
		}
	} else if !form.AutoFail2ban && logIdx >= 0 {
		removeAt(logIdx)
	}

	// 8. Patch routing (ONLY when RoutingLocked is false — complex routing stays 100% untouched!)
	if !caps.RoutingLocked {
		oldType := existingParsed.Type
		newType := strings.TrimSpace(form.Type)
		if newType == "" {
			newType = "proxy"
		}
		if oldType == newType {
			switch newType {
			case "proxy":
				pIdx := findIdx(func(it blockItem) bool {
					_, _, ok := isSimpleReverseProxy(it)
					return ok
				})
				if pIdx >= 0 {
					doc.items[pIdx] = patchSimpleReverseProxy(doc.items[pIdx], strings.TrimSpace(form.Upstream), form.UpstreamInsecure, indent)
				} else {
					insertAt(insertAfterDirs("tls", "encode", "request_body", "basic_auth", "basicauth", "log"), blockItem{
						kind:      "stmt",
						directive: "reverse_proxy",
						rawLines:  buildRoutingLines(form, indent),
						indent:    indent,
					})
				}
			case "static":
				rIdx := findIdx(func(it blockItem) bool { _, ok := isSimpleRootItem(it); return ok })
				if rIdx >= 0 {
					doc.items[rIdx].rawLines[0] = fmt.Sprintf("%sroot * %s", indent, strings.TrimSpace(form.RootDir))
				} else {
					insertAt(insertAfterDirs("tls", "encode", "request_body", "basic_auth", "basicauth", "log"), blockItem{
						kind:      "stmt",
						directive: "root",
						rawLines:  []string{fmt.Sprintf("%sroot * %s", indent, strings.TrimSpace(form.RootDir))},
						indent:    indent,
					})
				}
				tfIdx := findIdx(isSPAFallbackTryFiles)
				if form.SPAFallback {
					if tfIdx < 0 {
						afterRoot := findIdx(func(it blockItem) bool { _, ok := isSimpleRootItem(it); return ok })
						insertAt(afterRoot+1, blockItem{
							kind:      "stmt",
							directive: "try_files",
							rawLines:  []string{indent + "try_files {path} /index.html"},
							indent:    indent,
						})
					}
				} else if tfIdx >= 0 {
					removeAt(tfIdx)
				}
				fsIdx := findIdx(func(it blockItem) bool { _, ok := isSimpleFileServerItem(it); return ok })
				if fsIdx >= 0 {
					doc.items[fsIdx] = patchFileServerBrowse(doc.items[fsIdx], form.DirBrowse, indent)
				} else {
					afterPos := findIdx(isSPAFallbackTryFiles)
					if afterPos < 0 {
						afterPos = findIdx(func(it blockItem) bool { _, ok := isSimpleRootItem(it); return ok })
					}
					line := indent + "file_server"
					if form.DirBrowse {
						line += " browse"
					}
					insertAt(afterPos+1, blockItem{kind: "stmt", directive: "file_server", rawLines: []string{line}, indent: indent})
				}
			case "redirect":
				rdIdx := findIdx(func(it blockItem) bool { _, ok := isFullSiteRedir(it); return ok })
				newLine := fmt.Sprintf("%sredir %s{uri} permanent", indent, strings.TrimRight(strings.TrimSpace(form.Upstream), "/"))
				if rdIdx >= 0 {
					doc.items[rdIdx].rawLines = []string{newLine}
				} else {
					insertAt(insertAfterDirs("tls", "encode", "request_body", "basic_auth", "basicauth", "log"), blockItem{
						kind:      "stmt",
						directive: "redir",
						rawLines:  []string{newLine},
						indent:    indent,
					})
				}
			}
		} else {
			// Switching routing type: remove old simple routing items, insert new routing at the first removed slot
			firstPos := -1
			var kept []blockItem
			for i, it := range doc.items {
				_, _, isP := isSimpleReverseProxy(it)
				_, isR := isSimpleRootItem(it)
				_, isFS := isSimpleFileServerItem(it)
				isTF := isSPAFallbackTryFiles(it)
				_, isRD := isFullSiteRedir(it)
				if isP || isR || isFS || isTF || isRD {
					if firstPos < 0 {
						firstPos = len(kept)
					}
					continue
				}
				_ = i
				kept = append(kept, it)
			}
			doc.items = kept
			if firstPos < 0 {
				firstPos = insertAfterDirs("tls", "encode", "request_body", "basic_auth", "basicauth", "log")
			}
			newLines := buildRoutingLines(form, indent)
			dirName := "reverse_proxy"
			if newType == "static" {
				dirName = "root"
			} else if newType == "redirect" {
				dirName = "redir"
			}
			insertAt(firstPos, blockItem{
				kind:      "stmt",
				directive: dirName,
				rawLines:  newLines,
				indent:    indent,
			})
		}
	}

	// 9. Patch standalone extra directives (e.g. header / request_header / path redir) ONLY if changed
	existingExtra := normalizeExtraBlock(extractExtraDirectives(doc.items, indent))
	desiredExtra := normalizeExtraBlock(form.ExtraDirectives)
	if desiredExtra != existingExtra {
		if desiredExtra != "" {
			ed := 0
			for i, ln := range strings.Split(desiredExtra, "\n") {
				ed += countBlockBraces(ln)
				if ed < 0 {
					return "", fmt.Errorf("附加 Caddyfile 指令第 %d 行多出了 `}`，大括号不配对", i+1)
				}
			}
			if ed != 0 {
				return "", fmt.Errorf("附加 Caddyfile 指令的大括号 `{}` 未闭合")
			}
		}
		firstPos := -1
		var kept []blockItem
		for _, it := range doc.items {
			if isExtraDirectiveItem(it) {
				if firstPos < 0 {
					firstPos = len(kept)
				}
				continue
			}
			kept = append(kept, it)
		}
		doc.items = kept
		if desiredExtra != "" {
			extraItems := buildExtraDirectiveItems(desiredExtra, indent)
			if firstPos < 0 || firstPos > len(doc.items) {
				doc.items = append(doc.items, extraItems...)
			} else {
				next := make([]blockItem, 0, len(doc.items)+len(extraItems))
				next = append(next, doc.items[:firstPos]...)
				next = append(next, extraItems...)
				next = append(next, doc.items[firstPos:]...)
				doc.items = next
			}
		}
	}

	return doc.render(), nil
}

func patchRequestBodyMaxSize(it blockItem, mb int, indent string) blockItem {
	newLine := fmt.Sprintf("%s%smax_size %dMB", indent, indent, mb)
	out := make([]string, len(it.rawLines))
	copy(out, it.rawLines)
	replaced := false
	for i, ln := range out {
		if maxSizeMBRe.MatchString(ln) {
			out[i] = leadingIndent(ln) + fmt.Sprintf("max_size %dMB", mb)
			replaced = true
			break
		}
	}
	if !replaced && len(out) >= 2 {
		out = append(out[:len(out)-1], newLine, out[len(out)-1])
	} else if !replaced {
		out = []string{indent + "request_body {", newLine, indent + "}"}
	}
	it.rawLines = out
	return it
}

func removeRequestBodyMaxSize(it blockItem) (blockItem, bool) {
	if len(it.rawLines) <= 1 {
		return it, false
	}
	var kept []string
	innerCount := 0
	for i, ln := range it.rawLines {
		if i > 0 && i < len(it.rawLines)-1 {
			if maxSizeMBRe.MatchString(ln) {
				continue
			}
			code, _ := splitCodeAndComment(ln)
			if strings.TrimSpace(code) != "" {
				innerCount++
			}
		}
		kept = append(kept, ln)
	}
	if innerCount == 0 {
		return it, false
	}
	it.rawLines = kept
	return it, true
}

func patchFileServerBrowse(it blockItem, browse bool, indent string) blockItem {
	out := make([]string, len(it.rawLines))
	copy(out, it.rawLines)
	code, cmt := splitCodeAndComment(out[0])
	hasBrace := strings.HasSuffix(strings.TrimSpace(code), "{")
	line := indent + "file_server"
	if browse {
		line += " browse"
	}
	if hasBrace {
		line += " {"
	}
	if cmt != "" {
		line += " " + cmt
	}
	out[0] = line
	it.rawLines = out
	return it
}

// patchSimpleReverseProxy updates ONLY the upstream address and tls_insecure_skip_verify while
// preserving all other custom subdirectives (header_up, flush_interval, lb_policy, etc.) inside reverse_proxy.
func patchSimpleReverseProxy(it blockItem, newUpstream string, insecure bool, indent string) blockItem {
	out := make([]string, len(it.rawLines))
	copy(out, it.rawLines)

	// 1. Update upstream address token on first line
	code0, cmt0 := splitCodeAndComment(out[0])
	trimmed0 := strings.TrimSpace(code0)
	hasOpenBrace := strings.HasSuffix(trimmed0, "{")
	ind0 := leadingIndent(out[0])
	if ind0 == "" {
		ind0 = indent
	}
	fields := strings.Fields(strings.TrimSuffix(trimmed0, "{"))
	prefix := "reverse_proxy"
	if len(fields) >= 2 && fields[1] == "*" {
		prefix = "reverse_proxy *"
	}
	firstLine := ind0 + prefix + " " + newUpstream
	if hasOpenBrace {
		firstLine += " {"
	}
	if cmt0 != "" {
		firstLine += " " + cmt0
	}
	out[0] = firstLine

	// 2. Patch tls_insecure_skip_verify
	joined := strings.Join(out, "\n")
	hasInsecure := strings.Contains(joined, "tls_insecure_skip_verify")
	isHTTPS := strings.HasPrefix(strings.ToLower(newUpstream), "https://")

	if insecure && !hasInsecure {
		subInd := ind0 + indent
		innerInd := subInd + indent
		trLines := []string{
			subInd + "transport http {",
			innerInd + "tls_insecure_skip_verify",
		}
		if isHTTPS {
			trLines = append(trLines, innerInd+"tls_server_name {http.request.host}")
		}
		trLines = append(trLines, subInd+"}")

		if len(out) == 1 {
			if !hasOpenBrace {
				out[0] = ind0 + prefix + " " + newUpstream + " {"
				if cmt0 != "" {
					out[0] += " " + cmt0
				}
			}
			out = append(out, trLines...)
			out = append(out, ind0+"}")
		} else {
			// Check if an existing `transport http {` block exists
			insertedIntoTransport := false
			for i := 1; i < len(out)-1; i++ {
				c, _ := splitCodeAndComment(out[i])
				sf := strings.Fields(strings.TrimSuffix(strings.TrimSpace(c), "{"))
				if len(sf) >= 2 && sf[0] == "transport" && sf[1] == "http" && strings.HasSuffix(strings.TrimSpace(c), "{") {
					tInd := leadingIndent(out[i]) + indent
					add := []string{tInd + "tls_insecure_skip_verify"}
					if isHTTPS && !strings.Contains(joined, "tls_server_name") {
						add = append(add, tInd+"tls_server_name {http.request.host}")
					}
					next := make([]string, 0, len(out)+len(add))
					next = append(next, out[:i+1]...)
					next = append(next, add...)
					next = append(next, out[i+1:]...)
					out = next
					insertedIntoTransport = true
					break
				}
			}
			if !insertedIntoTransport {
				next := make([]string, 0, len(out)+len(trLines))
				next = append(next, out[:len(out)-1]...)
				next = append(next, trLines...)
				next = append(next, out[len(out)-1])
				out = next
			}
		}
	} else if !insecure && hasInsecure && len(out) > 1 {
		// Remove tls_insecure_skip_verify (and auto-generated tls_server_name {http.request.host}); collapse empty blocks
		var filtered []string
		for _, ln := range out {
			c, _ := splitCodeAndComment(ln)
			tr := strings.TrimSpace(c)
			if tr == "tls_insecure_skip_verify" || tr == "tls_server_name {http.request.host}" {
				continue
			}
			filtered = append(filtered, ln)
		}
		// Remove now-empty `transport http { ... }` block if empty
		out = stripEmptySubBlock(filtered, "transport", "http")
		// If outer reverse_proxy { } is now empty, collapse back to single line
		if len(out) >= 2 {
			hasInner := false
			for _, ln := range out[1 : len(out)-1] {
				if strings.TrimSpace(ln) != "" {
					hasInner = true
					break
				}
			}
			if !hasInner {
				single := ind0 + prefix + " " + newUpstream
				if cmt0 != "" {
					single += " " + cmt0
				}
				out = []string{single}
			}
		}
	}

	it.rawLines = out
	return it
}

func stripEmptySubBlock(lines []string, kw0, kw1 string) []string {
	out := make([]string, 0, len(lines))
	for i := 0; i < len(lines); i++ {
		c, _ := splitCodeAndComment(lines[i])
		tr := strings.TrimSpace(c)
		sf := strings.Fields(strings.TrimSuffix(tr, "{"))
		if len(sf) >= 2 && sf[0] == kw0 && sf[1] == kw1 && strings.HasSuffix(tr, "{") {
			// Find matching closing brace
			depth := countBlockBraces(lines[i])
			j := i
			hasInner := false
			for depth > 0 && j+1 < len(lines) {
				j++
				depth += countBlockBraces(lines[j])
				if depth > 0 && strings.TrimSpace(lines[j]) != "" {
					hasInner = true
				}
			}
			if !hasInner && depth == 0 {
				i = j
				continue
			}
		}
		out = append(out, lines[i])
	}
	return out
}

// RealIPHeaderDirective is auto-injected into reverse-proxy site blocks when "pass real IP" is enabled.
// `{client_ip}` equals the TCP peer by default, and automatically honours global `trusted_proxies`
// (e.g. Cloudflare / upstream CDN ranges) when the user configures them.
const RealIPHeaderDirective = "request_header X-Real-IP {client_ip}"

// ClearAltSvcHeaderDirective is auto-injected into HTTPS site blocks when "disable HTTP/3" is enabled
// so browsers with a persisted `Alt-Svc: h3=":443"` entry immediately clear their H3 cache (RFC 7838).
const ClearAltSvcHeaderDirective = `header Alt-Svc "clear"`

// InjectRealIPHeaderIfNeeded ensures every top-level site block in blk that contains a reverse_proxy
// directive sets RealIPHeaderDirective unless the block already configures X-Real-IP.
func InjectRealIPHeaderIfNeeded(blk string) string {
	text := strings.ReplaceAll(blk, "\r\n", "\n")
	lines := strings.Split(text, "\n")
	hadTrailingNL := strings.HasSuffix(text, "\n")
	if hadTrailingNL && len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}

	var out []string
	i := 0
	for i < len(lines) {
		code, _ := splitCodeAndComment(lines[i])
		tr := strings.TrimSpace(code)
		if !strings.HasSuffix(tr, "{") || tr == "{" {
			out = append(out, lines[i])
			i++
			continue
		}
		// Collect one top-level site block
		start := i
		depth := countBlockBraces(lines[i])
		for depth > 0 && i+1 < len(lines) {
			i++
			depth += countBlockBraces(lines[i])
		}
		end := i
		i++

		blockLines := lines[start : end+1]
		hasProxy := false
		hasRealIP := false
		indent := "\t"
		indentDetected := false
		for k := 1; k < len(blockLines)-1; k++ {
			c, _ := splitCodeAndComment(blockLines[k])
			tc := strings.TrimSpace(c)
			if tc == "" {
				continue
			}
			if !indentDetected {
				if ind := leadingIndent(blockLines[k]); ind != "" {
					indent = ind
				}
				indentDetected = true
			}
			sf := strings.Fields(tc)
			if len(sf) > 0 && sf[0] == "reverse_proxy" {
				hasProxy = true
			}
			if strings.Contains(strings.ToLower(c), "x-real-ip") {
				hasRealIP = true
			}
		}
		if hasProxy && !hasRealIP && len(blockLines) >= 2 {
			out = append(out, blockLines[:len(blockLines)-1]...)
			out = append(out, indent+RealIPHeaderDirective)
			out = append(out, blockLines[len(blockLines)-1])
		} else {
			out = append(out, blockLines...)
		}
	}

	res := strings.Join(out, "\n")
	if hadTrailingNL {
		res += "\n"
	}
	return res
}

// InjectClearAltSvcIfNeeded injects `header Alt-Svc "clear"` into every top-level HTTPS site block
// unless the block already sets an Alt-Svc header, prompting browsers to flush cached HTTP/3 entries.
func InjectClearAltSvcIfNeeded(blk string) string {
	text := strings.ReplaceAll(blk, "\r\n", "\n")
	lines := strings.Split(text, "\n")
	hadTrailingNL := strings.HasSuffix(text, "\n")
	if hadTrailingNL && len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}

	var out []string
	i := 0
	for i < len(lines) {
		code, _ := splitCodeAndComment(lines[i])
		tr := strings.TrimSpace(code)
		if !strings.HasSuffix(tr, "{") || tr == "{" || strings.HasPrefix(tr, "(") {
			out = append(out, lines[i])
			i++
			continue
		}
		start := i
		depth := countBlockBraces(lines[i])
		for depth > 0 && i+1 < len(lines) {
			i++
			depth += countBlockBraces(lines[i])
		}
		end := i
		i++

		blockLines := lines[start : end+1]
		hdr := strings.TrimSpace(strings.TrimSuffix(tr, "{"))
		addrs := protocol.SplitSiteDomains(hdr)
		isHTTPS := false
		for _, a := range addrs {
			low := strings.ToLower(strings.TrimSpace(a))
			if low != "" && !strings.HasPrefix(low, "http://") && !strings.HasPrefix(low, ":") {
				isHTTPS = true
				break
			}
		}
		if !isHTTPS || len(blockLines) < 2 {
			out = append(out, blockLines...)
			continue
		}
		hasAltSvc := false
		indent := "\t"
		indentDetected := false
		for k := 1; k < len(blockLines)-1; k++ {
			c, _ := splitCodeAndComment(blockLines[k])
			tc := strings.TrimSpace(c)
			if tc == "" {
				continue
			}
			if !indentDetected {
				if ind := leadingIndent(blockLines[k]); ind != "" {
					indent = ind
				}
				indentDetected = true
			}
			if strings.Contains(strings.ToLower(tc), "alt-svc") {
				hasAltSvc = true
			}
		}
		if !hasAltSvc {
			out = append(out, blockLines[:len(blockLines)-1]...)
			out = append(out, indent+ClearAltSvcHeaderDirective)
			out = append(out, blockLines[len(blockLines)-1])
		} else {
			out = append(out, blockLines...)
		}
	}

	res := strings.Join(out, "\n")
	if hadTrailingNL {
		res += "\n"
	}
	return res
}
