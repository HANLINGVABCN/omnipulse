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
	addrs := make([]string, 0, len(doms))
	for _, d := range doms {
		if tlsMode == "off" && !strings.HasPrefix(d, "http://") && !strings.HasPrefix(d, "https://") && !strings.HasPrefix(d, ":") {
			addrs = append(addrs, "http://"+d)
		} else {
			addrs = append(addrs, d)
		}
	}

	var sb strings.Builder
	if strings.TrimSpace(site.Remark) != "" {
		sb.WriteString("# " + strings.ReplaceAll(strings.TrimSpace(site.Remark), "\n", " ") + "\n")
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
	if u := strings.TrimSpace(site.BasicAuthUser); u != "" && strings.TrimSpace(site.BasicAuthHash) != "" {
		sb.WriteString("\tbasic_auth {\n")
		sb.WriteString(fmt.Sprintf("\t\t%s %s\n", u, strings.TrimSpace(site.BasicAuthHash)))
		sb.WriteString("\t}\n")
	}
	_ = globalAutoFail2ban
	if site.AutoFail2ban && strings.TrimSpace(accessLogPath) != "" {
		sb.WriteString("\tlog {\n")
		sb.WriteString(fmt.Sprintf("\t\toutput file %s {\n", accessLogPath))
		sb.WriteString("\t\t\troll_size 20mb\n")
		sb.WriteString("\t\t\troll_keep 3\n")
		sb.WriteString("\t\t}\n")
		sb.WriteString("\t\tformat json\n")
		sb.WriteString("\t}\n")
	}
	switch site.Type {
	case "static":
		sb.WriteString(fmt.Sprintf("\troot * %s\n", strings.TrimSpace(site.RootDir)))
		if site.SPAFallback {
			sb.WriteString("\ttry_files {path} /index.html\n")
		}
		if site.DirBrowse {
			sb.WriteString("\tfile_server browse\n")
		} else {
			sb.WriteString("\tfile_server\n")
		}
	case "redirect":
		sb.WriteString(fmt.Sprintf("\tredir %s{uri} permanent\n", strings.TrimRight(strings.TrimSpace(site.Upstream), "/")))
	default: // "proxy"
		up := strings.TrimSpace(site.Upstream)
		if site.UpstreamInsecure {
			sb.WriteString(fmt.Sprintf("\treverse_proxy %s {\n", up))
			sb.WriteString("\t\ttransport http {\n")
			sb.WriteString("\t\t\ttls_insecure_skip_verify\n")
			if strings.HasPrefix(strings.ToLower(up), "https://") {
				sb.WriteString("\t\t\ttls_server_name {http.request.host}\n")
			}
			sb.WriteString("\t\t}\n")
			sb.WriteString("\t}\n")
		} else {
			sb.WriteString(fmt.Sprintf("\treverse_proxy %s\n", up))
		}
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

// RenderSingleSiteBlock renders the effective block for one site (either custom block if CustomBlockMode is on,
// or the structured form block).
func RenderSingleSiteBlock(site protocol.SiteRecord, globalAutoFail2ban bool, dataDir, accessLogPath string) string {
	if site.CustomBlockMode && strings.TrimSpace(site.CustomBlock) != "" {
		return strings.TrimRight(strings.ReplaceAll(site.CustomBlock, "\r\n", "\n"), "\n") + "\n"
	}
	return RenderSingleSiteFormBlock(site, globalAutoFail2ban, dataDir, accessLogPath)
}

var (
	certRefFileRe  = regexp.MustCompile(`/caddy/certs/cert_([a-zA-Z0-9_-]+)\.crt\b`)
	maxSizeMBRe    = regexp.MustCompile(`(?i)max_size\s+(\d+)\s*(MB|GB|M|G)?`)
)

// ParseSingleSiteBlockToForm parses a single-site Caddyfile block back into structured SiteRecord fields
// so the user can sync manual edits back to the form without losing unknown directives.
func ParseSingleSiteBlockToForm(block string, base protocol.SiteRecord) (parsed protocol.SiteRecord, warnings []string, err error) {
	parsed = base
	text := strings.ReplaceAll(block, "\r\n", "\n")
	lines := strings.Split(text, "\n")

	// 1. Find the site header line ending with "{" (skip leading comments & blanks)
	headerIdx := -1
	for i, raw := range lines {
		tr := strings.TrimSpace(raw)
		if tr == "" {
			continue
		}
		if strings.HasPrefix(tr, "#") {
			if parsed.Remark == "" {
				parsed.Remark = strings.TrimSpace(strings.TrimPrefix(tr, "#"))
			}
			continue
		}
		if strings.HasSuffix(tr, "{") {
			headerIdx = i
			break
		}
		return parsed, nil, fmt.Errorf("未找到合法的站点块开头（例如 `example.com {`）")
	}
	if headerIdx < 0 {
		return parsed, nil, fmt.Errorf("配置文件为空或缺少站点块 `{ ... }`")
	}

	// Find matching closing "}" for this top-level site block
	depth := 0
	endIdx := -1
	for i := headerIdx; i < len(lines); i++ {
		ln := stripInlineComment(lines[i])
		depth += strings.Count(ln, "{") - strings.Count(ln, "}")
		if depth == 0 {
			endIdx = i
			break
		}
	}
	if endIdx < 0 {
		return parsed, nil, fmt.Errorf("站点块大括号 `{}` 未闭合")
	}
	// Check if there are multiple site blocks in the file
	for i := endIdx + 1; i < len(lines); i++ {
		tr := strings.TrimSpace(lines[i])
		if tr != "" && !strings.HasPrefix(tr, "#") {
			warnings = append(warnings, "检测到多个顶层配置块，仅同步了第一个站点块到表单；如需多块并行建议保持「以独立配置文件为准」。")
			break
		}
	}

	// Parse domains & scheme from header
	hdr := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(lines[headerIdx]), "{"))
	rawAddrs := protocol.SplitSiteDomains(hdr)
	if len(rawAddrs) == 0 {
		return parsed, nil, fmt.Errorf("站点块头部未解析到域名")
	}
	allHTTP := true
	cleanDoms := make([]string, 0, len(rawAddrs))
	for _, a := range rawAddrs {
		if strings.HasPrefix(strings.ToLower(a), "http://") {
			cleanDoms = append(cleanDoms, a[7:])
		} else if strings.HasPrefix(strings.ToLower(a), "https://") {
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

	// Reset form-controlled fields before scanning inner directives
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
	hasProxy, hasStatic, hasRedir := false, false, false
	sawBasicAuth := false

	i := headerIdx + 1
	for i < endIdx {
		raw := lines[i]
		tr := strings.TrimSpace(raw)
		if tr == "" || strings.HasPrefix(tr, "#") {
			i++
			continue
		}
		// Collect full sub-block if this line opens a brace
		subLines := []string{tr}
		if strings.Contains(tr, "{") {
			subDepth := strings.Count(tr, "{") - strings.Count(tr, "}")
			for subDepth > 0 && i+1 < endIdx {
				i++
				nextTr := strings.TrimSpace(lines[i])
				subLines = append(subLines, nextTr)
				subDepth += strings.Count(nextTr, "{") - strings.Count(nextTr, "}")
			}
		}
		i++
		joinedSub := strings.Join(subLines, "\n")
		fields := strings.Fields(tr)
		if len(fields) == 0 {
			continue
		}
		dir := fields[0]

		switch dir {
		case "encode":
			if strings.Contains(tr, "gzip") || strings.Contains(tr, "zstd") {
				parsed.EncodeGzip = true
			} else {
				extras = append(extras, joinedSub)
			}
		case "log":
			if strings.Contains(joinedSub, "omnipulse-sites") || strings.Contains(joinedSub, "access.log") {
				parsed.AutoFail2ban = true
			} else {
				extras = append(extras, joinedSub)
			}
		case "request_body":
			if m := maxSizeMBRe.FindStringSubmatch(joinedSub); len(m) >= 2 {
				n, _ := strconv.Atoi(m[1])
				unit := strings.ToUpper(m[2])
				if unit == "GB" || unit == "G" {
					n *= 1024
				}
				parsed.MaxBodyMB = n
			} else {
				extras = append(extras, joinedSub)
			}
		case "basic_auth", "basicauth":
			sawBasicAuth = true
			// Parse username + bcrypt hash from inner line if present
			for _, sl := range subLines[1:] {
				sf := strings.Fields(sl)
				if len(sf) >= 2 && sf[0] != "}" && strings.HasPrefix(sf[1], "$2") {
					parsed.BasicAuthUser = sf[0]
					parsed.BasicAuthHash = sf[1]
					break
				}
			}
		case "tls":
			if m := certRefFileRe.FindStringSubmatch(tr); len(m) >= 2 {
				parsed.TLSMode = "cert_ref"
				parsed.AutoHTTPS = false
				parsed.CertID = m[1]
			} else if len(fields) >= 3 && strings.Contains(fields[1], "/caddy/certs/") {
				// Preserve existing single-site cert mode (cf_dns or custom)
				if base.EffectiveTLSMode() == "cf_dns" {
					parsed.TLSMode = "cf_dns"
				} else {
					parsed.TLSMode = "custom"
				}
				parsed.AutoHTTPS = false
			} else {
				extras = append(extras, joinedSub)
				warnings = append(warnings, "检测到自定义 `tls` 指令，已保留到「附加指令」中。")
			}
		case "reverse_proxy":
			hasProxy = true
			parsed.Type = "proxy"
			if len(fields) >= 2 {
				up := strings.TrimSuffix(fields[1], "{")
				parsed.Upstream = strings.TrimSpace(up)
			}
			if strings.Contains(joinedSub, "tls_insecure_skip_verify") {
				parsed.UpstreamInsecure = true
			}
			// Check if reverse_proxy has complex extra options beyond tls_insecure_skip_verify / tls_server_name
			if len(subLines) > 1 {
				stripped := strings.NewReplacer("reverse_proxy", "", parsed.Upstream, "", "transport", "", "http", "", "tls_insecure_skip_verify", "", "tls_server_name", "", "{http.request.host}", "", "{", "", "}", "").Replace(joinedSub)
				if strings.TrimSpace(stripped) != "" {
					warnings = append(warnings, "reverse_proxy 包含高级自定义子指令（如 header_up/lb_policy 等），表单无法完整表达，建议保持「以独立配置文件为准」。")
				}
			}
		case "root":
			hasStatic = true
			parsed.Type = "static"
			if len(fields) >= 3 && fields[1] == "*" {
				parsed.RootDir = fields[2]
			} else if len(fields) >= 2 {
				parsed.RootDir = fields[len(fields)-1]
			}
		case "try_files":
			if strings.Contains(tr, "/index.html") {
				parsed.SPAFallback = true
			} else {
				extras = append(extras, joinedSub)
			}
		case "file_server":
			hasStatic = true
			if parsed.Type != "proxy" {
				parsed.Type = "static"
			}
			if strings.Contains(tr, "browse") {
				parsed.DirBrowse = true
			}
		case "redir":
			hasRedir = true
			if !hasProxy && !hasStatic {
				parsed.Type = "redirect"
				if len(fields) >= 2 {
					tgt := strings.TrimSuffix(fields[1], "{uri}")
					parsed.Upstream = tgt
				}
			} else {
				extras = append(extras, joinedSub)
			}
		default:
			extras = append(extras, joinedSub)
		}
	}

	if !sawBasicAuth {
		parsed.BasicAuthUser = ""
		parsed.BasicAuthHash = ""
	}
	parsed.ExtraDirectives = strings.Join(extras, "\n")
	if len(extras) > 0 {
		warnings = append(warnings, fmt.Sprintf("有 %d 段表单未涵盖的高级指令已自动保留至「附加 Caddyfile 指令」中，未丢失任何配置。", len(extras)))
	}
	if !hasProxy && !hasStatic && !hasRedir {
		warnings = append(warnings, "未在配置中识别到标准 reverse_proxy / root / redir 指令，请核对表单或继续以独立配置文件为准。")
	}
	return parsed, warnings, nil
}

func stripInlineComment(s string) string {
	if idx := strings.IndexByte(s, '#'); idx >= 0 {
		return s[:idx]
	}
	return s
}
