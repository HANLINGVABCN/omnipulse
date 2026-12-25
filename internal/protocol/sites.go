package protocol

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type SitePortOccupant struct {
	Port    int    `json:"port"`
	Process string `json:"process"`
	PID     int    `json:"pid,omitempty"`
	IsSelf  bool   `json:"is_self,omitempty"`
}

type SiteRuntimeHealth struct {
	SiteID    string    `json:"site_id"`
	Status    string    `json:"status"`               // "ok" | "error"
	Reason    string    `json:"reason,omitempty"`     // human-readable error reason when Status == "error"
	LatencyMs float64   `json:"latency_ms,omitempty"` // TCP dial latency for proxy sites
	CheckedAt time.Time `json:"checked_at,omitempty"`
}

type SiteRuntimeStatus struct {
	Running           bool                         `json:"running"`
	CaddyInstalled    bool                         `json:"caddy_installed"`
	CaddyVersion      string                       `json:"caddy_version,omitempty"`
	SiteCount         int                          `json:"site_count"`
	HTTPPort          int                          `json:"http_port"`
	HTTPSPort         int                          `json:"https_port"`
	PortConflict      string                       `json:"port_conflict,omitempty"`
	PortOccupancy     []SitePortOccupant           `json:"port_occupancy,omitempty"`
	LastErr           string                       `json:"last_err,omitempty"`
	AccessLogPath     string                       `json:"access_log_path,omitempty"`
	RenderedCaddyfile string                       `json:"rendered_caddyfile,omitempty"`
	SiteHealth        map[string]SiteRuntimeHealth `json:"site_health,omitempty"`
}

type DockerRuntimeStatus struct {
	Installed        bool   `json:"installed"`
	DaemonRunning    bool   `json:"daemon_running"`
	ComposeAvailable bool   `json:"compose_available"`
	Version          string `json:"version,omitempty"`
	RunningCount     int    `json:"running_count"`
	TotalCount       int    `json:"total_count"`
}

// SiteCertRecord represents a reusable TLS certificate in the shared cluster certificate library
// (either auto-issued & auto-renewed via Cloudflare DNS-01, or manually imported PEM).
type SiteCertRecord struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Domains   string    `json:"domains"`            // e.g. "*.example.com, example.com"
	Source    string    `json:"source"`             // "cf_dns" | "manual"
	CertPEM   string    `json:"cert_pem,omitempty"` // omitted/kept as needed; KeyPEM always stripped in API
	KeyPEM    string    `json:"key_pem,omitempty"`
	Issuer    string    `json:"issuer,omitempty"`
	NotAfter  time.Time `json:"not_after,omitempty"`
	DaysLeft  int       `json:"days_left"`
	Info      string    `json:"info,omitempty"`
	UsedBy    int       `json:"used_by,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

func ParseCertPEMMeta(certPEM string) (issuer string, notAfter time.Time, daysLeft int, summary string) {
	block, _ := pem.Decode([]byte(strings.TrimSpace(certPEM)))
	if block == nil {
		return "", time.Time{}, 0, ""
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", time.Time{}, 0, ""
	}
	issuer = strings.TrimSpace(cert.Issuer.CommonName)
	if issuer == "" && len(cert.Issuer.Organization) > 0 {
		issuer = strings.Join(cert.Issuer.Organization, " ")
	}
	notAfter = cert.NotAfter.UTC()
	daysLeft = int(time.Until(cert.NotAfter).Hours() / 24)
	subj := cert.Subject.CommonName
	if subj == "" && len(cert.DNSNames) > 0 {
		subj = cert.DNSNames[0]
	}
	if daysLeft < 0 {
		summary = fmt.Sprintf("%s（已过期 %d 天 · %s）", subj, -daysLeft, cert.NotAfter.Format("2006-01-02"))
	} else {
		summary = fmt.Sprintf("%s（剩余 %d 天 · 到期 %s）", subj, daysLeft, cert.NotAfter.Format("2006-01-02"))
	}
	return issuer, notAfter, daysLeft, summary
}

func (c SiteCertRecord) RedactedForAPI(usedBy int) SiteCertRecord {
	cp := c
	issuer, notAfter, daysLeft, summary := ParseCertPEMMeta(c.CertPEM)
	cp.Issuer = issuer
	cp.NotAfter = notAfter
	cp.DaysLeft = daysLeft
	cp.Info = summary
	cp.UsedBy = usedBy
	cp.KeyPEM = ""
	cp.CertPEM = ""
	return cp
}

// SiteFormCapabilities describes which sections of a site's Caddyfile block can be edited
// directly in the visual form without conflicting with complex hand-written directives.
type SiteFormCapabilities struct {
	RoutingLocked   bool     `json:"routing_locked,omitempty"`
	RoutingReason   string   `json:"routing_reason,omitempty"`
	TLSLocked       bool     `json:"tls_locked,omitempty"`
	TLSReason       string   `json:"tls_reason,omitempty"`
	BasicAuthLocked bool     `json:"basic_auth_locked,omitempty"`
	HasAdvanced     bool     `json:"has_advanced,omitempty"`
	AdvancedItems   []string `json:"advanced_items,omitempty"`
}

// SiteRecord represents one hosted website / reverse-proxy rule on an edge node (backed by Caddy).
type SiteRecord struct {
	ID               string                `json:"id"`
	NodeID           string                `json:"node_id"`
	Domain           string                `json:"domain"`             // e.g. "blog.example.com" or "a.com, www.a.com"
	Type             string                `json:"type"`               // "proxy" | "static" | "redirect"
	Upstream         string                `json:"upstream,omitempty"` // e.g. "127.0.0.1:3000" or "https://target.com"
	RootDir          string                `json:"root_dir,omitempty"` // e.g. "/var/www/site"
	Enabled          bool                  `json:"enabled"`
	AutoHTTPS        bool                  `json:"auto_https"`
	TLSMode          string                `json:"tls_mode,omitempty"`  // "auto" | "cert_ref" | "cf_dns" | "custom" | "off" | "custom_raw"
	CertID           string                `json:"cert_id,omitempty"`   // references site_certs.id when tls_mode == "cert_ref"
	CertName         string                `json:"cert_name,omitempty"` // transient display label
	CustomCertPEM    string                `json:"custom_cert_pem,omitempty"`
	CustomKeyPEM     string                `json:"custom_key_pem,omitempty"`
	HasCustomCert    bool                  `json:"has_custom_cert,omitempty"`
	CustomCertInfo   string                `json:"custom_cert_info,omitempty"`
	EncodeGzip       bool                  `json:"encode_gzip"`
	AutoFail2ban     bool                  `json:"auto_fail2ban"`
	UpstreamInsecure bool                  `json:"upstream_insecure,omitempty"`
	MaxBodyMB        int                   `json:"max_body_mb,omitempty"`
	SPAFallback      bool                  `json:"spa_fallback,omitempty"`
	DirBrowse        bool                  `json:"dir_browse,omitempty"`
	BasicAuthUser    string                `json:"basic_auth_user,omitempty"`
	BasicAuthHash    string                `json:"basic_auth_hash,omitempty"`
	BasicAuthPass    string                `json:"basic_auth_pass,omitempty"` // transient write-only field
	HasBasicAuth     bool                  `json:"has_basic_auth,omitempty"`
	ExtraDirectives  string                `json:"extra_directives,omitempty"` // optional Caddyfile lines inside site block
	CustomBlockMode  bool                  `json:"custom_block_mode,omitempty"`
	CustomBlock      string                `json:"custom_block,omitempty"`
	RenderedBlock    string                `json:"rendered_block,omitempty"` // transient canonical Caddyfile block for this site
	FormMeta         *SiteFormCapabilities `json:"form_meta,omitempty"`      // transient sync capabilities extracted from block
	Remark           string                `json:"remark,omitempty"`
	CreatedAt        time.Time             `json:"created_at"`
	UpdatedAt        time.Time             `json:"updated_at"`
}

func (s SiteRecord) EffectiveTLSMode() string {
	switch strings.ToLower(strings.TrimSpace(s.TLSMode)) {
	case "cert_ref":
		return "cert_ref"
	case "cf_dns":
		return "cf_dns"
	case "custom":
		return "custom"
	case "custom_raw":
		return "custom_raw"
	case "off", "http":
		return "off"
	case "auto":
		return "auto"
	default:
		if strings.TrimSpace(s.CertID) != "" {
			return "cert_ref"
		}
		if s.AutoHTTPS {
			return "auto"
		}
		return "off"
	}
}

func (s SiteRecord) UsesFileCert() bool {
	m := s.EffectiveTLSMode()
	return m == "cert_ref" || m == "cf_dns" || m == "custom"
}

// SummarizeCertPEM parses the leaf certificate in certPEM and returns a short human summary.
func SummarizeCertPEM(certPEM string) string {
	_, _, _, summary := ParseCertPEMMeta(certPEM)
	return summary
}

// RedactedForAPI returns a UI-safe copy without exposing private keys or password hashes.
func (s SiteRecord) RedactedForAPI() SiteRecord {
	cp := s
	cp.TLSMode = s.EffectiveTLSMode()
	cp.AutoHTTPS = cp.TLSMode == "auto"
	cp.HasCustomCert = strings.TrimSpace(s.CustomCertPEM) != "" && strings.TrimSpace(s.CustomKeyPEM) != ""
	if cp.HasCustomCert && cp.CustomCertInfo == "" {
		cp.CustomCertInfo = SummarizeCertPEM(s.CustomCertPEM)
	}
	cp.CustomKeyPEM = ""
	cp.HasBasicAuth = strings.TrimSpace(s.BasicAuthUser) != "" && strings.TrimSpace(s.BasicAuthHash) != ""
	cp.BasicAuthHash = ""
	cp.BasicAuthPass = ""
	return cp
}

// SiteNodeSettings holds per-node Caddy & Firewall/Fail2ban integration preferences.
type SiteNodeSettings struct {
	NodeID              string    `json:"node_id"`
	Enabled             bool      `json:"enabled"`
	HTTPPort            int       `json:"http_port"`
	HTTPSPort           int       `json:"https_port"`
	ACMEEmail           string    `json:"acme_email,omitempty"`
	AutoOpenFirewall    bool      `json:"auto_open_firewall"`
	AutoFail2ban        bool      `json:"auto_fail2ban"`
	DisableHTTP3        bool      `json:"disable_http3"`
	PassRealIP          bool      `json:"pass_real_ip"`
	GlobalDirectives    string    `json:"global_directives,omitempty"`
	CustomCaddyfileMode bool      `json:"custom_caddyfile_mode"`
	CustomCaddyfile     string    `json:"custom_caddyfile,omitempty"`
	UpdatedAt           time.Time `json:"updated_at"`
}

func DefaultSiteNodeSettings(nodeID string) SiteNodeSettings {
	return SiteNodeSettings{
		NodeID:           nodeID,
		Enabled:          false,
		HTTPPort:         80,
		HTTPSPort:        443,
		AutoOpenFirewall: true,
		AutoFail2ban:     true,
		DisableHTTP3:     false,
		PassRealIP:       true,
	}
}

func (s SiteNodeSettings) Normalized() SiteNodeSettings {
	if s.HTTPPort <= 0 || s.HTTPPort > 65535 {
		s.HTTPPort = 80
	}
	if s.HTTPSPort <= 0 || s.HTTPSPort > 65535 {
		s.HTTPSPort = 443
	}
	s.ACMEEmail = strings.TrimSpace(s.ACMEEmail)
	s.GlobalDirectives = strings.TrimSpace(strings.ReplaceAll(s.GlobalDirectives, "\r\n", "\n"))
	return s
}

type SiteAgentConfig struct {
	Enabled             bool         `json:"enabled"`
	HTTPPort            int          `json:"http_port"`
	HTTPSPort           int          `json:"https_port"`
	ACMEEmail           string       `json:"acme_email,omitempty"`
	AutoFail2ban        bool         `json:"auto_fail2ban"`
	DisableHTTP3        bool         `json:"disable_http3,omitempty"`
	PassRealIP          bool         `json:"pass_real_ip,omitempty"`
	GlobalDirectives    string       `json:"global_directives,omitempty"`
	CustomCaddyfileMode bool         `json:"custom_caddyfile_mode"`
	CustomCaddyfile     string       `json:"custom_caddyfile,omitempty"`
	Sites               []SiteRecord `json:"sites,omitempty"`
}

var (
	siteHostTokenRe = regexp.MustCompile(`^(?:https?://)?(?:\*\.)?[a-zA-Z0-9][a-zA-Z0-9._:-]{0,250}$`)
	siteUpstreamRe  = regexp.MustCompile(`^(?:https?://)?[a-zA-Z0-9._:\[\]-]+(?::\d{1,5})?(?:/[a-zA-Z0-9._~:/?#\[\]@!$&'()*+,;=%-]*)?$`)
	siteAuthUserRe  = regexp.MustCompile(`^[a-zA-Z0-9._@+-]{1,64}$`)
)

func ValidateSiteRecord(s SiteRecord) error {
	doms := SplitSiteDomains(s.Domain)
	if len(doms) == 0 {
		return fmt.Errorf("域名不能为空（例如 blog.example.com 或 :8080）")
	}
	for _, d := range doms {
		if strings.ContainsAny(d, "{}; \t\r\n\"'`\\") {
			return fmt.Errorf("域名 %q 包含非法字符", d)
		}
		if strings.HasPrefix(d, ":") {
			p, pErr := strconv.Atoi(d[1:])
			if pErr != nil || p < 1 || p > 65535 {
				return fmt.Errorf("端口地址 %q 不合法（需为 :1 ~ :65535）", d)
			}
			continue
		}
		if !siteHostTokenRe.MatchString(d) {
			return fmt.Errorf("域名 %q 格式不合法", d)
		}
	}

	if s.CustomBlockMode {
		if strings.TrimSpace(s.CustomBlock) == "" {
			return fmt.Errorf("以该站独立配置文件为准时，配置内容不能为空")
		}
		return nil
	}

	switch s.Type {
	case "", "proxy":
		up := strings.TrimSpace(s.Upstream)
		if up == "" {
			return fmt.Errorf("反向代理必须填写上游目标地址（如 127.0.0.1:3000）")
		}
		if strings.ContainsAny(up, "{}; \t\r\n\"'`\\") || !siteUpstreamRe.MatchString(up) {
			return fmt.Errorf("上游目标地址 %q 格式不合法", up)
		}
	case "static":
		dir := strings.TrimSpace(s.RootDir)
		if dir == "" || !strings.HasPrefix(dir, "/") || strings.Contains(dir, "..") || strings.ContainsAny(dir, "{};\r\n\"'`") {
			return fmt.Errorf("静态网站目录 %q 必须是合法的绝对路径（如 /var/www/site）", dir)
		}
	case "redirect":
		up := strings.TrimSpace(s.Upstream)
		if !(strings.HasPrefix(up, "http://") || strings.HasPrefix(up, "https://")) || strings.ContainsAny(up, "{}; \t\r\n\"'`\\") {
			return fmt.Errorf("重定向目标 %q 必须是以 http:// 或 https:// 开头的合法 URL", up)
		}
	default:
		return fmt.Errorf("不支持的站点类型: %s", s.Type)
	}

	tlsMode := strings.ToLower(strings.TrimSpace(s.TLSMode))
	if tlsMode != "" && tlsMode != "auto" && tlsMode != "cert_ref" && tlsMode != "custom" && tlsMode != "custom_raw" && tlsMode != "cf_dns" && tlsMode != "off" {
		return fmt.Errorf("不支持的 HTTPS 模式: %s", s.TLSMode)
	}
	switch s.EffectiveTLSMode() {
	case "cert_ref":
		if strings.TrimSpace(s.CertID) == "" {
			return fmt.Errorf("请从证书库下拉选择一张证书（或先去「🔐 证书管理」申请/导入证书）")
		}
	case "custom":
		cert := strings.TrimSpace(s.CustomCertPEM)
		key := strings.TrimSpace(s.CustomKeyPEM)
		if cert == "" || key == "" {
			return fmt.Errorf("自备证书模式下，必须同时提供 PEM 证书公钥和私钥")
		}
		if _, err := tls.X509KeyPair([]byte(cert), []byte(key)); err != nil {
			return fmt.Errorf("自备证书与私钥格式错误或不匹配: %v", err)
		}
	}
	if s.MaxBodyMB < 0 || s.MaxBodyMB > 102400 {
		return fmt.Errorf("上传大小限制需在 0 ~ 102400 MB 之间")
	}
	if u := strings.TrimSpace(s.BasicAuthUser); u != "" {
		if !siteAuthUserRe.MatchString(u) {
			return fmt.Errorf("访问保护用户名 %q 仅支持字母/数字/._@+-（最长 64 字符）", u)
		}
		if strings.TrimSpace(s.BasicAuthHash) == "" && strings.TrimSpace(s.BasicAuthPass) == "" {
			return fmt.Errorf("开启基础密码保护时必须设置访问密码")
		}
	}
	if h := strings.TrimSpace(s.BasicAuthHash); h != "" && strings.ContainsAny(h, " \t\r\n{}") {
		return fmt.Errorf("访问保护密码哈希包含非法字符")
	}
	return nil
}

func SplitSiteDomains(raw string) []string {
	parts := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == '\n' || r == ';'
	})
	out := make([]string, 0, len(parts))
	seen := make(map[string]bool)
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		low := strings.ToLower(p)
		if seen[low] {
			continue
		}
		seen[low] = true
		out = append(out, p)
	}
	return out
}
