package security

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// GuardPolicy defines user-customizable rate limiting, auto-banning, and access protection rules.
// For all *BanMinutes fields, 0 means permanent ban (永久封禁).
type GuardPolicy struct {
	Enabled         bool `json:"enabled"`
	StrictWhitelist bool `json:"strict_whitelist"`

	// 1. 控制台登录防爆破
	LoginMaxFails   int `json:"login_max_fails"`
	LoginWindowSec  int `json:"login_window_sec"`
	LoginBanMinutes int `json:"login_ban_minutes"` // 0 = 永久封禁

	// 2. 2FA 独立防爆破
	TOTPMaxFails   int `json:"totp_max_fails"`
	TOTPWindowSec  int `json:"totp_window_sec"`
	TOTPBanMinutes int `json:"totp_ban_minutes"` // 0 = 永久封禁

	// 3. WebDAV 严格 IP / 设备防爆破（保持 WebDAV 原有认证方式不变）
	WebDAVMaxFails   int `json:"webdav_max_fails"`
	WebDAVWindowSec  int `json:"webdav_window_sec"`
	WebDAVBanMinutes int `json:"webdav_ban_minutes"` // 0 = 永久封禁

	// 4. 未授权 API / MCP / 订阅 / 外链分享防探测
	APIUnauthMaxFails int `json:"api_unauth_max_fails"`
	APIWindowSec      int `json:"api_window_sec"`
	APIBanMinutes     int `json:"api_ban_minutes"` // 0 = 永久封禁

	// 5. 恶意路径扫描器 & 自定义诱饵路径（蜜罐）
	ScannerAutoBan    bool     `json:"scanner_auto_ban"`
	ScannerMaxHits    int      `json:"scanner_max_hits"`
	ScannerWindowSec  int      `json:"scanner_window_sec"`
	ScannerBanMinutes int      `json:"scanner_ban_minutes"` // 0 = 永久封禁
	CustomTrapPaths   []string `json:"custom_trap_paths"`

	// 6. 高频 CC / 洪泛请求限速封禁（未认证流量）
	FloodAutoBan    bool `json:"flood_auto_ban"`
	FloodMaxReqs    int  `json:"flood_max_reqs"`
	FloodWindowSec  int  `json:"flood_window_sec"`
	FloodBanMinutes int  `json:"flood_ban_minutes"` // 0 = 永久封禁

	// 7. 批量 404 路径枚举 / 目录爆破封禁（未认证流量）
	NotFoundAutoBan    bool `json:"notfound_auto_ban"`
	NotFoundMaxHits    int  `json:"notfound_max_hits"`
	NotFoundWindowSec  int  `json:"notfound_window_sec"`
	NotFoundBanMinutes int  `json:"notfound_ban_minutes"` // 0 = 永久封禁

	// 8. 恶意 User-Agent / 攻击扫描工具拦截
	BadUAAutoBan    bool     `json:"bad_ua_auto_ban"`
	BadUABanMinutes int      `json:"bad_ua_ban_minutes"` // 0 = 永久封禁
	BlockEmptyUA    bool     `json:"block_empty_ua"`
	CustomBadUAs    []string `json:"custom_bad_uas"`

	// 9. 同网段 C段 (/24 或 IPv6 /64) 自动联动封禁
	SubnetAutoBan        bool `json:"subnet_auto_ban"`
	SubnetBanIPThreshold int  `json:"subnet_ban_ip_threshold"`
	SubnetBanMinutes     int  `json:"subnet_ban_minutes"` // 0 = 永久封禁

	// 10. 设备指纹联动、累犯升级、防火墙联防、受信任反代
	DeviceBanEnabled      bool     `json:"device_ban_enabled"`
	DeviceBanWithIP       bool     `json:"device_ban_with_ip"`
	AutoEscalate          bool     `json:"auto_escalate"`
	RepeatPermThreshold   int      `json:"repeat_perm_threshold"` // 0 = 不按累犯转永久；1 = 首次即永久
	SyncToClusterFirewall bool     `json:"sync_to_cluster_firewall"`
	TrustedProxies        []string `json:"trusted_proxies"`
}

func DefaultGuardPolicy() GuardPolicy {
	return GuardPolicy{
		Enabled:               true,
		LoginMaxFails:         5,
		LoginWindowSec:        300,
		LoginBanMinutes:       60,
		TOTPMaxFails:          3,
		TOTPWindowSec:         300,
		TOTPBanMinutes:        1440,
		WebDAVMaxFails:        5,
		WebDAVWindowSec:       300,
		WebDAVBanMinutes:      120,
		APIUnauthMaxFails:     15,
		APIWindowSec:          300,
		APIBanMinutes:         60,
		ScannerAutoBan:        true,
		ScannerMaxHits:        3,
		ScannerWindowSec:      300,
		ScannerBanMinutes:     1440,
		CustomTrapPaths:       []string{},
		FloodAutoBan:          true,
		FloodMaxReqs:          120,
		FloodWindowSec:        10,
		FloodBanMinutes:       60,
		NotFoundAutoBan:       true,
		NotFoundMaxHits:       20,
		NotFoundWindowSec:     60,
		NotFoundBanMinutes:    180,
		BadUAAutoBan:          true,
		BadUABanMinutes:       0, // 攻击扫描工具默认直接永久封禁
		BlockEmptyUA:          false,
		CustomBadUAs:          []string{},
		SubnetAutoBan:         true,
		SubnetBanIPThreshold:  3,
		SubnetBanMinutes:      1440,
		DeviceBanEnabled:      true,
		DeviceBanWithIP:       false,
		AutoEscalate:          true,
		RepeatPermThreshold:   3,
		SyncToClusterFirewall: true,
		TrustedProxies:        []string{"127.0.0.1/32", "::1/128"},
	}
}

func (p GuardPolicy) Normalized() GuardPolicy {
	d := DefaultGuardPolicy()
	clampPos := func(v, def, min, max int) int {
		if v <= 0 {
			return def
		}
		if v < min {
			return min
		}
		if v > max {
			return max
		}
		return v
	}
	// clampBan keeps 0 as 0 (permanent ban) and clamps positive values to [1, max].
	clampBan := func(v, max int) int {
		if v <= 0 {
			return 0
		}
		if v > max {
			return max
		}
		return v
	}

	p.LoginMaxFails = clampPos(p.LoginMaxFails, d.LoginMaxFails, 1, 100)
	p.LoginWindowSec = clampPos(p.LoginWindowSec, d.LoginWindowSec, 10, 86400)
	p.LoginBanMinutes = clampBan(p.LoginBanMinutes, 525600)

	p.TOTPMaxFails = clampPos(p.TOTPMaxFails, d.TOTPMaxFails, 1, 50)
	p.TOTPWindowSec = clampPos(p.TOTPWindowSec, d.TOTPWindowSec, 10, 86400)
	p.TOTPBanMinutes = clampBan(p.TOTPBanMinutes, 525600)

	p.WebDAVMaxFails = clampPos(p.WebDAVMaxFails, d.WebDAVMaxFails, 1, 100)
	p.WebDAVWindowSec = clampPos(p.WebDAVWindowSec, d.WebDAVWindowSec, 10, 86400)
	p.WebDAVBanMinutes = clampBan(p.WebDAVBanMinutes, 525600)

	p.APIUnauthMaxFails = clampPos(p.APIUnauthMaxFails, d.APIUnauthMaxFails, 1, 500)
	p.APIWindowSec = clampPos(p.APIWindowSec, d.APIWindowSec, 10, 86400)
	p.APIBanMinutes = clampBan(p.APIBanMinutes, 525600)

	p.ScannerMaxHits = clampPos(p.ScannerMaxHits, d.ScannerMaxHits, 1, 50)
	p.ScannerWindowSec = clampPos(p.ScannerWindowSec, d.ScannerWindowSec, 10, 86400)
	p.ScannerBanMinutes = clampBan(p.ScannerBanMinutes, 525600)

	p.FloodMaxReqs = clampPos(p.FloodMaxReqs, d.FloodMaxReqs, 10, 10000)
	p.FloodWindowSec = clampPos(p.FloodWindowSec, d.FloodWindowSec, 5, 3600)
	p.FloodBanMinutes = clampBan(p.FloodBanMinutes, 525600)

	p.NotFoundMaxHits = clampPos(p.NotFoundMaxHits, d.NotFoundMaxHits, 3, 500)
	p.NotFoundWindowSec = clampPos(p.NotFoundWindowSec, d.NotFoundWindowSec, 10, 86400)
	p.NotFoundBanMinutes = clampBan(p.NotFoundBanMinutes, 525600)

	p.BadUABanMinutes = clampBan(p.BadUABanMinutes, 525600)

	p.SubnetBanIPThreshold = clampPos(p.SubnetBanIPThreshold, d.SubnetBanIPThreshold, 2, 50)
	p.SubnetBanMinutes = clampBan(p.SubnetBanMinutes, 525600)

	if p.RepeatPermThreshold < 0 {
		p.RepeatPermThreshold = 0
	} else if p.RepeatPermThreshold > 20 {
		p.RepeatPermThreshold = 20
	}

	cleanList := func(in []string, maxLen int, prefixSlash bool) []string {
		out := make([]string, 0, len(in))
		seen := make(map[string]struct{}, len(in))
		for _, raw := range in {
			s := strings.TrimSpace(raw)
			if s == "" || len(s) > 128 {
				continue
			}
			if prefixSlash && !strings.HasPrefix(s, "/") {
				s = "/" + s
			}
			low := strings.ToLower(s)
			if _, ok := seen[low]; ok {
				continue
			}
			seen[low] = struct{}{}
			out = append(out, s)
			if len(out) >= maxLen {
				break
			}
		}
		return out
	}
	p.CustomTrapPaths = cleanList(p.CustomTrapPaths, 64, true)
	p.CustomBadUAs = cleanList(p.CustomBadUAs, 64, false)

	cleanProxies := make([]string, 0, len(p.TrustedProxies))
	for _, raw := range p.TrustedProxies {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if strings.Contains(s, "/") {
			if pref, err := netip.ParsePrefix(s); err == nil {
				cleanProxies = append(cleanProxies, pref.Masked().String())
			}
		} else if a, err := netip.ParseAddr(s); err == nil {
			a = a.Unmap()
			cleanProxies = append(cleanProxies, netip.PrefixFrom(a, a.BitLen()).String())
		}
	}
	if len(cleanProxies) == 0 {
		cleanProxies = d.TrustedProxies
	}
	p.TrustedProxies = cleanProxies
	return p
}

// ClientInfo describes the authenticated or unauthenticated requester IP and device fingerprint.
type ClientInfo struct {
	IP          string `json:"ip"`
	DeviceID    string `json:"device_id"`
	DeviceLabel string `json:"device_label"`
	UserAgent   string `json:"user_agent"`
}

// GuardBan represents an active or expired IP/CIDR or Device ban entry.
type GuardBan struct {
	ID          int64      `json:"id"`
	Kind        string     `json:"kind"` // "ip" | "device"
	Value       string     `json:"value"`
	DeviceLabel string     `json:"device_label,omitempty"`
	Reason      string     `json:"reason"`
	Source      string     `json:"source"` // "auto" | "manual"
	Category    string     `json:"category"`
	HitCount    int        `json:"hit_count"`
	BanCount    int        `json:"ban_count"`
	Permanent   bool       `json:"permanent"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
}

// GuardWhitelist represents an IP or CIDR exempt from auto-banning and blocking.
type GuardWhitelist struct {
	ID        int64     `json:"id"`
	CIDR      string    `json:"cidr"`
	Remark    string    `json:"remark"`
	CreatedAt time.Time `json:"created_at"`
}

// GuardEvent represents a persisted security audit log entry.
type GuardEvent struct {
	ID          int64     `json:"id"`
	IP          string    `json:"ip"`
	DeviceID    string    `json:"device_id"`
	DeviceLabel string    `json:"device_label"`
	UserAgent   string    `json:"user_agent"`
	Method      string    `json:"method"`
	Path        string    `json:"path"`
	Category    string    `json:"category"` // login, 2fa, webdav, api, scanner, flood, notfound, bad_ua, subnet, ban, admin, ssrf, agent
	Severity    string    `json:"severity"` // info, warn, high, critical
	Action      string    `json:"action"`   // allowed, failed, blocked, banned, unbanned
	Detail      string    `json:"detail"`
	CreatedAt   time.Time `json:"created_at"`
}

// GuardStats summarizes current shield posture for the dashboard.
type GuardStats struct {
	Enabled          bool `json:"enabled"`
	StrictWhitelist  bool `json:"strict_whitelist"`
	ActiveIPBans     int  `json:"active_ip_bans"`
	ActiveDeviceBans int  `json:"active_device_bans"`
	WhitelistCount   int  `json:"whitelist_count"`
	Blocked24h       int  `json:"blocked_24h"`
	AuthFails24h     int  `json:"auth_fails_24h"`
	ScannerHits24h   int  `json:"scanner_hits_24h"`
	TotalEvents      int  `json:"total_events"`
}

// GuardStore abstracts SQLite persistence for the access guard.
type GuardStore interface {
	LoadGuardPolicy() (GuardPolicy, bool, error)
	SaveGuardPolicy(p GuardPolicy) error
	ListGuardBans(includeExpired bool) ([]GuardBan, error)
	UpsertGuardBan(b GuardBan) (GuardBan, error)
	IncrementGuardBanHit(id int64) error
	DeleteGuardBan(id int64) error
	DeleteGuardBanByValue(kind, value string) error
	SetGuardBanPermanent(id int64, permanent bool) error
	ListGuardWhitelist() ([]GuardWhitelist, error)
	AddGuardWhitelist(cidr, remark string) (GuardWhitelist, error)
	DeleteGuardWhitelist(id int64) error
	DeleteGuardWhitelistByCIDR(cidr string) error
	InsertGuardEvent(ev GuardEvent) error
	QueryGuardEvents(category, severity, q string, limit int) ([]GuardEvent, error)
	ClearGuardEvents() error
	GuardEventStats24h(since time.Time) (blocked, authFails, scannerHits, total int, err error)
}

type failBucket struct {
	times    []time.Time
	lastSeen time.Time
}

const maxTrackedKeys = 8192

// AccessGuard enforces Master-level IP/CIDR and Device-fingerprint rate limiting,
// scanner/bad-UA/flood/404 detection, subnet auto-banning, whitelist exemption, and audit logging.
type AccessGuard struct {
	store GuardStore

	mu          sync.RWMutex
	policy      GuardPolicy
	trustedNets []netip.Prefix
	whitelist   []GuardWhitelist
	wlPrefixes  []netip.Prefix
	bans        []GuardBan
	ipBanMap    map[string]*GuardBan
	cidrBans    []cidrBanItem
	devBanMap   map[string]*GuardBan
	fwMemIPs    map[string]bool
	fwMemCIDRs  []netip.Prefix
	dynNodeIPs  map[string]bool
	dynWLIPs    map[string]bool
	dynWLCIDRs  []netip.Prefix
	failBuckets map[string]*failBucket
	adminIPs    map[string]time.Time
	lastHitLog  map[string]time.Time
	onAutoBanIP func(ip, reason string, ttlMin int, permanent bool)
	onUnbanIP          func(ip string)
	onWhitelistChanged func(action, cidr, remark string)
	strictBypassFn     func(r *http.Request, ip string) bool
}

type cidrBanItem struct {
	pref netip.Prefix
	ban  *GuardBan
}

func NewAccessGuard(store GuardStore) *AccessGuard {
	g := &AccessGuard{
		store:       store,
		policy:      DefaultGuardPolicy(),
		ipBanMap:    make(map[string]*GuardBan),
		devBanMap:   make(map[string]*GuardBan),
		dynNodeIPs:  make(map[string]bool),
		dynWLIPs:    make(map[string]bool),
		fwMemIPs:    make(map[string]bool),
		failBuckets: make(map[string]*failBucket),
		adminIPs:    make(map[string]time.Time),
		lastHitLog:  make(map[string]time.Time),
	}
	if store != nil {
		if pol, ok, err := store.LoadGuardPolicy(); err == nil && ok {
			g.policy = pol.Normalized()
		}
		_ = g.Reload()
	} else {
		g.rebuildTrustedLocked()
	}
	return g
}

func (g *AccessGuard) SetOnAutoBanIP(fn func(ip, reason string, ttlMin int, permanent bool)) {
	g.mu.Lock()
	g.onAutoBanIP = fn
	g.mu.Unlock()
}

func (g *AccessGuard) SetOnUnbanIP(fn func(ip string)) {
	g.mu.Lock()
	g.onUnbanIP = fn
	g.mu.Unlock()
}

func (g *AccessGuard) SetOnWhitelistChanged(fn func(action, cidr, remark string)) {
	g.mu.Lock()
	g.onWhitelistChanged = fn
	g.mu.Unlock()
}

func (g *AccessGuard) SetStrictWhitelistBypass(fn func(r *http.Request, ip string) bool) {
	g.mu.Lock()
	g.strictBypassFn = fn
	g.mu.Unlock()
}

func (g *AccessGuard) Policy() GuardPolicy {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.policy
}

func (g *AccessGuard) UpdatePolicy(p GuardPolicy) (GuardPolicy, error) {
	norm := p.Normalized()
	if g.store != nil {
		if err := g.store.SaveGuardPolicy(norm); err != nil {
			return norm, err
		}
	}
	g.mu.Lock()
	g.policy = norm
	g.rebuildTrustedLocked()
	g.mu.Unlock()
	return norm, nil
}

func (g *AccessGuard) Reload() error {
	if g.store == nil {
		return nil
	}
	wl, err := g.store.ListGuardWhitelist()
	if err != nil {
		return err
	}
	bans, err := g.store.ListGuardBans(false)
	if err != nil {
		return err
	}

	g.mu.Lock()
	defer g.mu.Unlock()
	g.rebuildTrustedLocked()
	g.whitelist = wl
	g.wlPrefixes = g.wlPrefixes[:0]
	for _, w := range wl {
		if pref, ok := parseIPOrPrefix(w.CIDR); ok {
			g.wlPrefixes = append(g.wlPrefixes, pref)
		}
	}
	g.rebuildBanIndexLocked(bans)
	return nil
}

func (g *AccessGuard) rebuildTrustedLocked() {
	g.trustedNets = g.trustedNets[:0]
	for _, raw := range g.policy.TrustedProxies {
		if pref, ok := parseIPOrPrefix(raw); ok {
			g.trustedNets = append(g.trustedNets, pref)
		}
	}
}

func (g *AccessGuard) rebuildBanIndexLocked(bans []GuardBan) {
	now := time.Now().UTC()
	g.bans = make([]GuardBan, 0, len(bans))
	g.ipBanMap = make(map[string]*GuardBan)
	g.cidrBans = g.cidrBans[:0]
	g.devBanMap = make(map[string]*GuardBan)
	for i := range bans {
		b := bans[i]
		if !b.Permanent && b.ExpiresAt != nil && now.After(*b.ExpiresAt) {
			continue
		}
		g.bans = append(g.bans, b)
		ptr := &g.bans[len(g.bans)-1]
		if b.Kind == "device" {
			g.devBanMap[b.Value] = ptr
			continue
		}
		if strings.Contains(b.Value, "/") {
			if pref, ok := parseIPOrPrefix(b.Value); ok {
				g.cidrBans = append(g.cidrBans, cidrBanItem{pref: pref, ban: ptr})
			}
		} else if a, err := netip.ParseAddr(strings.TrimSpace(b.Value)); err == nil {
			g.ipBanMap[a.Unmap().String()] = ptr
		}
	}
}

func parseIPOrPrefix(raw string) (netip.Prefix, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return netip.Prefix{}, false
	}
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, false
		}
		return p.Masked(), true
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, false
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), true
}

func NormalizeIPOrCIDR(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", ErrInvalidAddress
	}
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return "", ErrInvalidAddress
		}
		return p.Masked().String(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return "", ErrInvalidAddress
	}
	return a.Unmap().String(), nil
}

func (g *AccessGuard) isTrustedAddr(a netip.Addr) bool {
	a = a.Unmap()
	g.mu.RLock()
	defer g.mu.RUnlock()
	for _, pref := range g.trustedNets {
		if pref.Contains(a) {
			return true
		}
	}
	return false
}

func (g *AccessGuard) IsTrustedRemote(remoteAddr string) bool {
	ipStr := extractRemoteHost(remoteAddr)
	a, err := netip.ParseAddr(ipStr)
	if err != nil {
		return false
	}
	return g.isTrustedAddr(a)
}

func extractRemoteHost(remoteAddr string) string {
	host := strings.TrimSpace(remoteAddr)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if a, err := netip.ParseAddr(host); err == nil {
		return a.Unmap().String()
	}
	return host
}

// ExtractClient determines the authentic client IP (only honoring proxy headers when RemoteAddr is trusted)
// and computes a stable device/client fingerprint from User-Agent & client headers.
func (g *AccessGuard) ExtractClient(r *http.Request) ClientInfo {
	remoteIP := extractRemoteHost(r.RemoteAddr)
	clientIP := remoteIP

	if g.IsTrustedRemote(r.RemoteAddr) {
		for _, cand := range []string{
			strings.TrimSpace(r.Header.Get("CF-Connecting-IP")),
			strings.TrimSpace(r.Header.Get("X-Real-IP")),
		} {
			if a, err := netip.ParseAddr(strings.Trim(cand, "[]")); err == nil {
				clientIP = a.Unmap().String()
				break
			}
		}
		if clientIP == remoteIP {
			if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
				// Walk right-to-left skipping trusted proxies so clients cannot spoof leftmost XFF entries.
				parts := strings.Split(xff, ",")
				var fallback string
				for i := len(parts) - 1; i >= 0; i-- {
					if a, err := netip.ParseAddr(strings.Trim(strings.TrimSpace(parts[i]), "[]")); err == nil {
						a = a.Unmap()
						fallback = a.String()
						if !g.isTrustedAddr(a) {
							clientIP = a.String()
							break
						}
					}
				}
				if clientIP == remoteIP && fallback != "" {
					clientIP = fallback
				}
			}
		}
	}

	ua := strings.TrimSpace(r.Header.Get("User-Agent"))
	if len(ua) > 256 {
		ua = ua[:256]
	}
	label := summarizeDeviceUA(ua)
	fpBasis := strings.ToLower(strings.TrimSpace(ua)) + "|" +
		strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-CH-UA-Platform"))) + "|" +
		strings.ToLower(strings.TrimSpace(r.Header.Get("Accept-Language")))
	sum := sha256.Sum256([]byte(fpBasis))
	devID := "dev_" + hex.EncodeToString(sum[:8])

	return ClientInfo{
		IP:          clientIP,
		DeviceID:    devID,
		DeviceLabel: label,
		UserAgent:   ua,
	}
}

func summarizeDeviceUA(ua string) string {
	low := strings.ToLower(ua)
	if low == "" {
		return "Unknown / Empty-UA"
	}
	client := "Client"
	switch {
	case strings.Contains(low, "raidrive"):
		client = "RaiDrive"
	case strings.Contains(low, "cyberduck"):
		client = "Cyberduck"
	case strings.Contains(low, "rclone"):
		client = "rclone"
	case strings.Contains(low, "microsoft-webdav-miniredir"):
		client = "Windows WebDAV"
	case strings.Contains(low, "webdavfs") || strings.Contains(low, "darwin"):
		client = "macOS WebDAV"
	case strings.Contains(low, "edg/"):
		client = "Edge"
	case strings.Contains(low, "chrome/") && !strings.Contains(low, "chromium"):
		client = "Chrome"
	case strings.Contains(low, "firefox/"):
		client = "Firefox"
	case strings.Contains(low, "safari/") && !strings.Contains(low, "chrome"):
		client = "Safari"
	case strings.Contains(low, "curl/"):
		client = "curl"
	case strings.Contains(low, "python"):
		client = "Python"
	case strings.Contains(low, "go-http-client"):
		client = "Go HTTP"
	case strings.Contains(low, "nmap") || strings.Contains(low, "sqlmap") || strings.Contains(low, "nikto") ||
		strings.Contains(low, "zgrab") || strings.Contains(low, "masscan") || strings.Contains(low, "nuclei") ||
		strings.Contains(low, "hydra") || strings.Contains(low, "gobuster") || strings.Contains(low, "ffuf"):
		client = "Scanner"
	}
	osName := ""
	switch {
	case strings.Contains(low, "windows"):
		osName = "Windows"
	case strings.Contains(low, "iphone") || strings.Contains(low, "ipad"):
		osName = "iOS"
	case strings.Contains(low, "android"):
		osName = "Android"
	case strings.Contains(low, "mac os x") || strings.Contains(low, "macintosh"):
		osName = "macOS"
	case strings.Contains(low, "linux"):
		osName = "Linux"
	}
	if osName != "" {
		return client + " / " + osName
	}
	return client
}

// OverlapsWhitelist reports whether an IP or CIDR overlaps any static, dynamic, or node whitelist entry.
func (g *AccessGuard) OverlapsWhitelist(ipOrCIDR string) bool {
	pref, ok := parseIPOrPrefix(ipOrCIDR)
	if !ok {
		return false
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	for ip := range g.dynNodeIPs {
		if a, err := netip.ParseAddr(ip); err == nil && pref.Contains(a.Unmap()) {
			return true
		}
	}
	for ip := range g.dynWLIPs {
		if a, err := netip.ParseAddr(ip); err == nil && pref.Contains(a.Unmap()) {
			return true
		}
	}
	for _, wp := range g.dynWLCIDRs {
		if pref.Overlaps(wp) {
			return true
		}
	}
	for _, wp := range g.wlPrefixes {
		if pref.Overlaps(wp) {
			return true
		}
	}
	return false
}

func (g *AccessGuard) IsWhitelisted(ip string) bool {
	a, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return false
	}
	a = a.Unmap()
	g.mu.RLock()
	defer g.mu.RUnlock()
	if g.dynNodeIPs[a.String()] || g.dynWLIPs[a.String()] {
		return true
	}
	for _, pref := range g.dynWLCIDRs {
		if pref.Contains(a) {
			return true
		}
	}
	for _, pref := range g.wlPrefixes {
		if pref.Contains(a) {
			return true
		}
	}
	return false
}

func (g *AccessGuard) ProtectAdminIP(ip string) {
	a, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return
	}
	norm := a.Unmap().String()
	now := time.Now().UTC()
	g.mu.Lock()
	g.adminIPs[norm] = now
	if len(g.adminIPs) > 128 {
		cutoff := now.Add(-24 * time.Hour)
		for k, t := range g.adminIPs {
			if t.Before(cutoff) {
				delete(g.adminIPs, k)
			}
		}
	}
	g.mu.Unlock()
}

func (g *AccessGuard) ProtectedCIDRs() []string {
	now := time.Now().UTC()
	cutoff := now.Add(-24 * time.Hour)
	g.mu.RLock()
	defer g.mu.RUnlock()
	out := make([]string, 0, len(g.whitelist)+len(g.dynWLIPs)+len(g.dynWLCIDRs)+len(g.adminIPs))
	for _, w := range g.whitelist {
		out = append(out, w.CIDR)
	}
	for ip := range g.dynWLIPs {
		out = append(out, ip)
	}
	for _, pref := range g.dynWLCIDRs {
		out = append(out, pref.String())
	}
	for ip, t := range g.adminIPs {
		if t.After(cutoff) {
			out = append(out, ip)
		}
	}
	return out
}

func (g *AccessGuard) CheckRequest(r *http.Request) (allowed bool, reason string, client ClientInfo) {
	client = g.ExtractClient(r)
	g.mu.RLock()
	enabled := g.policy.Enabled
	strictWL := g.policy.StrictWhitelist
	hasWL := len(g.wlPrefixes) > 0 || len(g.dynWLIPs) > 0 || len(g.dynWLCIDRs) > 0
	devEnabled := g.policy.DeviceBanEnabled
	g.mu.RUnlock()
	if !enabled {
		return true, "", client
	}
	if g.IsWhitelisted(client.IP) {
		return true, "", client
	}
	g.mu.RLock()
	earlyBypassFn := g.strictBypassFn
	g.mu.RUnlock()
	if earlyBypassFn != nil && earlyBypassFn(r, client.IP) {
		return true, "", client
	}

	now := time.Now().UTC()
	var matched *GuardBan

	g.mu.RLock()
	if b, ok := g.ipBanMap[client.IP]; ok && (b.Permanent || b.ExpiresAt == nil || now.Before(*b.ExpiresAt)) {
		cp := *b
		matched = &cp
	}
	if matched == nil {
		if a, err := netip.ParseAddr(client.IP); err == nil {
			a = a.Unmap()
			for _, cb := range g.cidrBans {
				if cb.pref.Contains(a) && (cb.ban.Permanent || cb.ban.ExpiresAt == nil || now.Before(*cb.ban.ExpiresAt)) {
					cp := *cb.ban
					matched = &cp
					break
				}
			}
		}
	}
	if matched == nil {
		if g.fwMemIPs[client.IP] {
			matched = &GuardBan{Kind: "ip", Value: client.IP, Reason: "防火墙黑名单池拦截", Source: "firewall", Category: "firewall", Permanent: true}
		} else if len(g.fwMemCIDRs) > 0 {
			if a, err := netip.ParseAddr(client.IP); err == nil {
				a = a.Unmap()
				for _, pref := range g.fwMemCIDRs {
					if pref.Contains(a) {
						matched = &GuardBan{Kind: "ip", Value: pref.String(), Reason: "防火墙黑名单池网段拦截", Source: "firewall", Category: "firewall", Permanent: true}
						break
					}
				}
			}
		}
	}
	if matched == nil && devEnabled && client.DeviceID != "" {
		if b, ok := g.devBanMap[client.DeviceID]; ok && (b.Permanent || b.ExpiresAt == nil || now.Before(*b.ExpiresAt)) {
			cp := *b
			matched = &cp
		}
	}
	g.mu.RUnlock()

	if matched != nil {
		if g.store != nil && matched.ID > 0 {
			_ = g.store.IncrementGuardBanHit(matched.ID)
		}
		g.recordBlockedHitThrottled(client, r.Method, r.URL.Path, matched)
		return false, fmt.Sprintf("访问已被安全防护拦截（%s）", matched.Reason), client
	}
	if strictWL && hasWL {
		isLoopback := false
		if a, err := netip.ParseAddr(strings.TrimSpace(client.IP)); err == nil && a.Unmap().IsLoopback() {
			isLoopback = true
		}
		g.mu.RLock()
		bypassFn := g.strictBypassFn
		g.mu.RUnlock()
		if !isLoopback && (bypassFn == nil || !bypassFn(r, client.IP)) {
			g.recordStrictWhitelistDropThrottled(client, r.Method, r.URL.Path)
			return false, fmt.Sprintf("严格白名单模式已启用：当前 IP (%s) 不在白名单中，访问已拦截", client.IP), client
		}
	}
	return true, "", client
}

func (g *AccessGuard) recordStrictWhitelistDropThrottled(client ClientInfo, method, reqPath string) {
	key := "strict_wl|" + client.IP + "|" + client.DeviceID
	now := time.Now().UTC()
	g.mu.Lock()
	last, ok := g.lastHitLog[key]
	if ok && now.Sub(last) < 15*time.Second {
		g.mu.Unlock()
		return
	}
	g.lastHitLog[key] = now
	if len(g.lastHitLog) > 2048 {
		cutoff := now.Add(-2 * time.Minute)
		for k, t := range g.lastHitLog {
			if t.Before(cutoff) {
				delete(g.lastHitLog, k)
			}
		}
	}
	g.mu.Unlock()

	g.RecordEvent(GuardEvent{
		IP:          client.IP,
		DeviceID:    client.DeviceID,
		DeviceLabel: client.DeviceLabel,
		UserAgent:   client.UserAgent,
		Method:      method,
		Path:        truncateStr(reqPath, 240),
		Category:    "strict_whitelist",
		Severity:    "warn",
		Action:      "blocked",
		Detail:      "严格白名单模式拦截非白名单 IP 访问 (" + client.IP + ")",
		CreatedAt:   now,
	})
}

func (g *AccessGuard) recordBlockedHitThrottled(client ClientInfo, method, reqPath string, b *GuardBan) {
	key := fmt.Sprintf("%s|%s|%d", client.IP, client.DeviceID, b.ID)
	now := time.Now().UTC()
	g.mu.Lock()
	last, ok := g.lastHitLog[key]
	if ok && now.Sub(last) < 15*time.Second {
		g.mu.Unlock()
		return
	}
	g.lastHitLog[key] = now
	if len(g.lastHitLog) > 2048 {
		cutoff := now.Add(-2 * time.Minute)
		for k, t := range g.lastHitLog {
			if t.Before(cutoff) {
				delete(g.lastHitLog, k)
			}
		}
	}
	g.mu.Unlock()

	g.RecordEvent(GuardEvent{
		IP:          client.IP,
		DeviceID:    client.DeviceID,
		DeviceLabel: client.DeviceLabel,
		UserAgent:   client.UserAgent,
		Method:      method,
		Path:        truncateStr(reqPath, 240),
		Category:    "ban",
		Severity:    "warn",
		Action:      "blocked",
		Detail:      fmt.Sprintf("命中%s黑名单：%s", map[string]string{"ip": "IP", "device": "设备"}[b.Kind], b.Reason),
		CreatedAt:   now,
	})
}

var maliciousPathSignatures = []string{
	"/.env", "/.git", "/.svn", "/.hg", "/wp-login.php", "/wp-admin", "/xmlrpc.php",
	"/phpmyadmin", "/pma/", "/adminer", "/actuator", "/cgi-bin/", "/vendor/phpunit",
	"/boaform", "/solr/", "/manager/html", "/config.php", "/shell.php", "/eval-stdin.php",
	"/autodiscover/autodiscover.xml", "/owa/auth", "/.aws/credentials", "/etc/passwd",
}

var maliciousUASignatures = []string{
	"sqlmap", "nikto", "nmap", "masscan", "zgrab", "nuclei", "dirbuster", "gobuster",
	"ffuf", "hydra", "medusa", "acunetix", "nessus", "wpscan", "burpsuite", "xray",
	"goby", "awvs", "openvas", "havij", "feroxbuster", "dirsearch", "wfuzz", "jndi:",
}

// IsMaliciousScannerPath checks common vulnerability scanner probes and path traversal attempts.
func IsMaliciousScannerPath(rawPath, rawQuery string) (bool, string) {
	lowPath := strings.ToLower(strings.TrimSpace(rawPath))
	if strings.Contains(lowPath, "..") || strings.Contains(lowPath, "%2e%2e") || strings.Contains(lowPath, "\\") {
		return true, "目录穿越探测"
	}
	for _, sig := range maliciousPathSignatures {
		if strings.Contains(lowPath, sig) {
			return true, "敏感路径扫描 (" + sig + ")"
		}
	}
	lowQ := strings.ToLower(rawQuery)
	if lowQ != "" {
		for _, sq := range []string{"union%20select", "union+select", "union select", "sleep(", "benchmark(", "<script", "jndi:ldap"} {
			if strings.Contains(lowQ, sq) {
				return true, "注入/漏洞探测参数"
			}
		}
	}
	return false, ""
}

// CheckScannerPath checks built-in scanner signatures plus custom trap/honeypot paths from policy.
func (g *AccessGuard) CheckScannerPath(rawPath, rawQuery string) (bool, string) {
	g.mu.RLock()
	enabled := g.policy.Enabled && g.policy.ScannerAutoBan
	traps := g.policy.CustomTrapPaths
	g.mu.RUnlock()
	if !enabled {
		return false, ""
	}
	if ok, reason := IsMaliciousScannerPath(rawPath, rawQuery); ok {
		return true, reason
	}
	lowPath := strings.ToLower(strings.TrimSpace(rawPath))
	for _, tp := range traps {
		ltp := strings.ToLower(tp)
		if ltp != "" && (lowPath == ltp || strings.HasPrefix(lowPath, ltp+"/") || strings.Contains(lowPath, ltp)) {
			return true, "命中自定义诱饵路径 (" + tp + ")"
		}
	}
	return false, ""
}

// CheckBadUserAgent checks known attack scanners, custom blocked UA keywords, and optional empty-UA blocking.
func (g *AccessGuard) CheckBadUserAgent(ua string, allowEmpty bool) (bool, string) {
	g.mu.RLock()
	pol := g.policy
	g.mu.RUnlock()
	if !pol.Enabled || !pol.BadUAAutoBan {
		return false, ""
	}
	trimmed := strings.TrimSpace(ua)
	if trimmed == "" {
		if pol.BlockEmptyUA && !allowEmpty {
			return true, "拦截空 User-Agent 请求"
		}
		return false, ""
	}
	low := strings.ToLower(trimmed)
	for _, sig := range maliciousUASignatures {
		if strings.Contains(low, sig) {
			return true, "恶意扫描/攻击工具 UA (" + sig + ")"
		}
	}
	for _, custom := range pol.CustomBadUAs {
		lc := strings.ToLower(custom)
		if lc != "" && strings.Contains(low, lc) {
			return true, "命中自定义黑名单 UA (" + custom + ")"
		}
	}
	return false, ""
}

// CheckFlood enforces unauthenticated request burst rate limiting and auto-bans CC/flood sources.
func (g *AccessGuard) CheckFlood(client ClientInfo, method, reqPath string) (bool, string) {
	g.mu.RLock()
	pol := g.policy
	g.mu.RUnlock()
	if !pol.Enabled || !pol.FloodAutoBan || g.IsWhitelisted(client.IP) {
		return false, ""
	}
	if a, err := netip.ParseAddr(client.IP); err == nil && a.Unmap().IsLoopback() {
		return false, ""
	}
	now := time.Now().UTC()
	cnt := g.bumpFailBucket("flood:ip:"+client.IP, now, time.Duration(pol.FloodWindowSec)*time.Second)
	if cnt > pol.FloodMaxReqs {
		reason := fmt.Sprintf("高频 CC/洪泛请求（%ds 内 %d 次，阈值 %d）", pol.FloodWindowSec, cnt, pol.FloodMaxReqs)
		g.RecordEvent(GuardEvent{
			IP: client.IP, DeviceID: client.DeviceID, DeviceLabel: client.DeviceLabel, UserAgent: client.UserAgent,
			Method: method, Path: truncateStr(reqPath, 240), Category: "flood", Severity: "critical", Action: "failed",
			Detail: reason, CreatedAt: now,
		})
		g.autoBan("ip", client.IP, client.DeviceLabel, "flood", reason, pol.FloodBanMinutes, pol, client, method, reqPath)
		if pol.DeviceBanEnabled && pol.DeviceBanWithIP && client.DeviceID != "" && client.UserAgent != "" {
			g.autoBan("device", client.DeviceID, client.DeviceLabel, "flood", "设备联动封禁："+reason, pol.FloodBanMinutes, pol, client, method, reqPath)
		}
		return true, reason
	}
	return false, ""
}

// RecordFailure records an authentication or probe failure and auto-bans the IP (and optionally Device)
// when configured policy thresholds are exceeded.
func (g *AccessGuard) RecordFailure(client ClientInfo, category, method, reqPath, detail string) (bannedNow bool, banReason string) {
	now := time.Now().UTC()
	g.mu.RLock()
	pol := g.policy
	g.mu.RUnlock()

	sev := "warn"
	if category == "scanner" || category == "2fa" || category == "bad_ua" || category == "flood" {
		sev = "high"
	}
	g.RecordEvent(GuardEvent{
		IP:          client.IP,
		DeviceID:    client.DeviceID,
		DeviceLabel: client.DeviceLabel,
		UserAgent:   client.UserAgent,
		Method:      method,
		Path:        truncateStr(reqPath, 240),
		Category:    category,
		Severity:    sev,
		Action:      "failed",
		Detail:      detail,
		CreatedAt:   now,
	})

	if !pol.Enabled || g.IsWhitelisted(client.IP) {
		return false, ""
	}
	if a, err := netip.ParseAddr(client.IP); err == nil && a.Unmap().IsLoopback() {
		return false, ""
	}

	var maxFails, winSec, banMin int
	switch category {
	case "login":
		maxFails, winSec, banMin = pol.LoginMaxFails, pol.LoginWindowSec, pol.LoginBanMinutes
	case "2fa":
		maxFails, winSec, banMin = pol.TOTPMaxFails, pol.TOTPWindowSec, pol.TOTPBanMinutes
	case "webdav":
		maxFails, winSec, banMin = pol.WebDAVMaxFails, pol.WebDAVWindowSec, pol.WebDAVBanMinutes
	case "scanner":
		if !pol.ScannerAutoBan {
			return false, ""
		}
		maxFails, winSec, banMin = pol.ScannerMaxHits, pol.ScannerWindowSec, pol.ScannerBanMinutes
	case "bad_ua":
		if !pol.BadUAAutoBan {
			return false, ""
		}
		maxFails, winSec, banMin = 1, 60, pol.BadUABanMinutes
	case "notfound":
		if !pol.NotFoundAutoBan {
			return false, ""
		}
		maxFails, winSec, banMin = pol.NotFoundMaxHits, pol.NotFoundWindowSec, pol.NotFoundBanMinutes
	case "flood":
		if !pol.FloodAutoBan {
			return false, ""
		}
		maxFails, winSec, banMin = 1, pol.FloodWindowSec, pol.FloodBanMinutes
	default:
		maxFails, winSec, banMin = pol.APIUnauthMaxFails, pol.APIWindowSec, pol.APIBanMinutes
	}

	ipCount := g.bumpFailBucket("ip:"+category+":"+client.IP, now, time.Duration(winSec)*time.Second)
	devCount := 0
	if pol.DeviceBanEnabled && client.DeviceID != "" && client.UserAgent != "" {
		devCount = g.bumpFailBucket("dev:"+category+":"+client.DeviceID, now, time.Duration(winSec)*time.Second)
	}

	if ipCount >= maxFails {
		reason := fmt.Sprintf("%s 连续触发 %d 次（%ds 内阈值 %d）", categoryLabel(category), ipCount, winSec, maxFails)
		if maxFails == 1 && detail != "" {
			reason = detail
		}
		g.autoBan("ip", client.IP, client.DeviceLabel, category, reason, banMin, pol, client, method, reqPath)
		bannedNow = true
		banReason = reason
		if pol.DeviceBanEnabled && pol.DeviceBanWithIP && client.DeviceID != "" && client.UserAgent != "" {
			g.autoBan("device", client.DeviceID, client.DeviceLabel, category, "设备联动封禁："+reason, banMin, pol, client, method, reqPath)
		}
	} else if pol.DeviceBanEnabled && client.DeviceID != "" && client.UserAgent != "" && devCount >= maxFails+2 {
		reason := fmt.Sprintf("设备 [%s] 跨 IP %s 连续异常 %d 次", client.DeviceLabel, categoryLabel(category), devCount)
		g.autoBan("device", client.DeviceID, client.DeviceLabel, category, reason, banMin, pol, client, method, reqPath)
		bannedNow = true
		banReason = reason
	}
	return bannedNow, banReason
}

func categoryLabel(cat string) string {
	switch cat {
	case "login":
		return "控制台登录"
	case "2fa":
		return "2FA 验证"
	case "webdav":
		return "WebDAV 认证"
	case "scanner":
		return "恶意扫描探测"
	case "bad_ua":
		return "恶意工具 UA"
	case "flood":
		return "高频 CC 洪泛"
	case "notfound":
		return "批量 404 路径枚举"
	case "subnet":
		return "同网段 C段联动"
	case "api":
		return "未授权 API/Token 探测"
	default:
		return cat
	}
}

func (g *AccessGuard) bumpFailBucket(key string, now time.Time, window time.Duration) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.failBuckets) >= maxTrackedKeys {
		cutoff := now.Add(-window)
		for k, b := range g.failBuckets {
			if b.lastSeen.Before(cutoff) {
				delete(g.failBuckets, k)
			}
		}
		if len(g.failBuckets) >= maxTrackedKeys {
			for k := range g.failBuckets {
				delete(g.failBuckets, k)
				if len(g.failBuckets) < maxTrackedKeys*3/4 {
					break
				}
			}
		}
	}
	b, ok := g.failBuckets[key]
	if !ok {
		b = &failBucket{}
		g.failBuckets[key] = b
	}
	cutoff := now.Add(-window)
	kept := b.times[:0]
	for _, t := range b.times {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	kept = append(kept, now)
	b.times = kept
	b.lastSeen = now
	return len(kept)
}

func (g *AccessGuard) ClearIPFailures(ip, category string) {
	g.mu.Lock()
	if category == "" {
		suffix := ":" + ip
		for k := range g.failBuckets {
			if strings.HasPrefix(k, "ip:") && strings.HasSuffix(k, suffix) {
				delete(g.failBuckets, k)
			}
		}
	} else {
		delete(g.failBuckets, "ip:"+category+":"+ip)
	}
	g.mu.Unlock()
}

func (g *AccessGuard) autoBan(kind, value, devLabel, category, reason string, baseBanMin int, pol GuardPolicy, client ClientInfo, method, reqPath string) {
	now := time.Now().UTC()
	prevBanCount := 0
	if g.store != nil {
		if existing, err := g.store.ListGuardBans(true); err == nil {
			for _, eb := range existing {
				if eb.Kind == kind && eb.Value == value {
					prevBanCount = eb.BanCount
					break
				}
			}
		}
	} else {
		g.mu.RLock()
		for _, eb := range g.bans {
			if eb.Kind == kind && eb.Value == value {
				prevBanCount = eb.BanCount
				break
			}
		}
		g.mu.RUnlock()
	}

	nextBanCount := prevBanCount + 1
	permanent := baseBanMin <= 0
	permReason := "策略设为 0"
	durMin := baseBanMin
	if !permanent && pol.AutoEscalate {
		if pol.RepeatPermThreshold > 0 && nextBanCount >= pol.RepeatPermThreshold {
			permanent = true
			permReason = "累犯升级"
		} else if nextBanCount > 1 {
			mult := 1 << (nextBanCount - 1)
			if mult > 16 {
				mult = 16
			}
			durMin = baseBanMin * mult
		}
	}
	var exp *time.Time
	if !permanent {
		t := now.Add(time.Duration(durMin) * time.Minute)
		exp = &t
	}

	ban := GuardBan{
		Kind:        kind,
		Value:       value,
		DeviceLabel: devLabel,
		Reason:      reason,
		Source:      "auto",
		Category:    category,
		BanCount:    nextBanCount,
		Permanent:   permanent,
		ExpiresAt:   exp,
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	if g.store != nil {
		_, _ = g.store.UpsertGuardBan(ban)
		_ = g.Reload()
	} else {
		g.mu.Lock()
		updated := false
		for i := range g.bans {
			if g.bans[i].Kind == kind && g.bans[i].Value == value {
				g.bans[i] = ban
				updated = true
				break
			}
		}
		if !updated {
			g.bans = append(g.bans, ban)
		}
		g.rebuildBanIndexLocked(g.bans)
		g.mu.Unlock()
	}

	durDesc := fmt.Sprintf("%d 分钟", durMin)
	if permanent {
		durDesc = fmt.Sprintf("永久封禁（%s）", permReason)
	}
	g.RecordEvent(GuardEvent{
		IP:          client.IP,
		DeviceID:    client.DeviceID,
		DeviceLabel: client.DeviceLabel,
		UserAgent:   client.UserAgent,
		Method:      method,
		Path:        truncateStr(reqPath, 240),
		Category:    "ban",
		Severity:    "critical",
		Action:      "banned",
		Detail:      fmt.Sprintf("自动封禁%s [%s] · 时长：%s · 原因：%s", map[string]string{"ip": "IP", "device": "设备"}[kind], value, durDesc, reason),
		CreatedAt:   now,
	})

	if kind == "ip" && pol.SyncToClusterFirewall {
		g.mu.RLock()
		cb := g.onAutoBanIP
		g.mu.RUnlock()
		if cb != nil {
			go cb(value, "master_guard:"+category, durMin, permanent)
		}
	}

	// 同网段 C段 (/24 或 IPv6 /64) 自动联动封禁
	if kind == "ip" && category != "subnet" && !strings.Contains(value, "/") && pol.SubnetAutoBan {
		g.maybeAutoBanSubnet(value, pol, client, method, reqPath)
	}
}

func (g *AccessGuard) maybeAutoBanSubnet(ipStr string, pol GuardPolicy, client ClientInfo, method, reqPath string) {
	a, err := netip.ParseAddr(strings.TrimSpace(ipStr))
	if err != nil {
		return
	}
	a = a.Unmap()
	if a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() {
		return
	}
	bits := 24
	if a.Is6() {
		bits = 64
	}
	sub := netip.PrefixFrom(a, bits).Masked()
	subStr := sub.String()

	now := time.Now().UTC()
	g.mu.RLock()
	// Already banned as CIDR?
	for _, cb := range g.cidrBans {
		if cb.pref == sub && (cb.ban.Permanent || cb.ban.ExpiresAt == nil || now.Before(*cb.ban.ExpiresAt)) {
			g.mu.RUnlock()
			return
		}
	}
	// Never auto-ban a subnet that contains any static/dynamic/node whitelisted IP/CIDR or recently active admin IP.
	for _, wl := range g.wlPrefixes {
		if sub.Overlaps(wl) {
			g.mu.RUnlock()
			return
		}
	}
	for _, dwl := range g.dynWLCIDRs {
		if sub.Overlaps(dwl) {
			g.mu.RUnlock()
			return
		}
	}
	for nip := range g.dynNodeIPs {
		if na, err := netip.ParseAddr(nip); err == nil && sub.Contains(na.Unmap()) {
			g.mu.RUnlock()
			return
		}
	}
	for wip := range g.dynWLIPs {
		if wa, err := netip.ParseAddr(wip); err == nil && sub.Contains(wa.Unmap()) {
			g.mu.RUnlock()
			return
		}
	}
	cutoff := now.Add(-24 * time.Hour)
	for admIP, ts := range g.adminIPs {
		if ts.After(cutoff) {
			if aa, err := netip.ParseAddr(admIP); err == nil && sub.Contains(aa.Unmap()) {
				g.mu.RUnlock()
				return
			}
		}
	}
	count := 0
	for bip, b := range g.ipBanMap {
		if !b.Permanent && b.ExpiresAt != nil && now.After(*b.ExpiresAt) {
			continue
		}
		if ba, err := netip.ParseAddr(bip); err == nil && sub.Contains(ba.Unmap()) {
			count++
		}
	}
	g.mu.RUnlock()

	if count >= pol.SubnetBanIPThreshold {
		reason := fmt.Sprintf("同网段 %s 内已有 %d 个恶意 IP 触发封禁（阈值 %d）", subStr, count, pol.SubnetBanIPThreshold)
		g.autoBan("ip", subStr, "", "subnet", reason, pol.SubnetBanMinutes, pol, client, method, reqPath)
	}
}

// ActiveBans returns a snapshot of currently active in-memory ban entries.
func (g *AccessGuard) ActiveBans() []GuardBan {
	g.mu.RLock()
	defer g.mu.RUnlock()
	out := make([]GuardBan, len(g.bans))
	copy(out, g.bans)
	return out
}

// BanManual manually bans an IP/CIDR or Device ID (durationMin <= 0 means permanent).
func (g *AccessGuard) BanManual(kind, value, label, reason string, durationMin int, actor ClientInfo) (GuardBan, error) {
	kind = strings.ToLower(strings.TrimSpace(kind))
	if kind != "ip" && kind != "device" {
		return GuardBan{}, fmt.Errorf("无效封禁类型: %s（仅支持 ip 或 device）", kind)
	}
	val := strings.TrimSpace(value)
	if kind == "ip" {
		norm, err := NormalizeIPOrCIDR(val)
		if err != nil {
			return GuardBan{}, fmt.Errorf("无效 IP 或 CIDR: %s", val)
		}
		if g.OverlapsWhitelist(norm) {
			return GuardBan{}, fmt.Errorf("目标 %s 在白名单中，请先移出白名单再封禁", norm)
		}
		val = norm
	} else if val == "" || len(val) > 80 {
		return GuardBan{}, fmt.Errorf("无效设备指纹 ID")
	}
	reason = strings.TrimSpace(reason)
	if reason == "" {
		reason = "管理员手动封禁"
	}
	now := time.Now().UTC()
	perm := durationMin <= 0
	var exp *time.Time
	if !perm {
		t := now.Add(time.Duration(durationMin) * time.Minute)
		exp = &t
	}
	b := GuardBan{
		Kind:        kind,
		Value:       val,
		DeviceLabel: strings.TrimSpace(label),
		Reason:      reason,
		Source:      "manual",
		Category:    "manual",
		BanCount:    1,
		Permanent:   perm,
		ExpiresAt:   exp,
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	var saved GuardBan
	var err error
	if g.store != nil {
		saved, err = g.store.UpsertGuardBan(b)
		if err != nil {
			return GuardBan{}, err
		}
		_ = g.Reload()
	} else {
		saved = b
		g.mu.Lock()
		g.bans = append(g.bans, saved)
		g.rebuildBanIndexLocked(g.bans)
		g.mu.Unlock()
	}

	durDesc := fmt.Sprintf("%d 分钟", durationMin)
	if perm {
		durDesc = "永久封禁"
	}
	g.RecordEvent(GuardEvent{
		IP:          actor.IP,
		DeviceID:    actor.DeviceID,
		DeviceLabel: actor.DeviceLabel,
		UserAgent:   actor.UserAgent,
		Method:      "POST",
		Path:        "/api/security/bans",
		Category:    "admin",
		Severity:    "high",
		Action:      "banned",
		Detail:      fmt.Sprintf("手动封禁%s [%s] · 时长：%s · 原因：%s", map[string]string{"ip": "IP", "device": "设备"}[kind], val, durDesc, reason),
		CreatedAt:   now,
	})

	if kind == "ip" {
		// Evict explicitly banned IP from recent-admin protection pool so manual ban always syncs to firewall.
		g.mu.Lock()
		delete(g.adminIPs, val)
		cb := g.onAutoBanIP
		g.mu.Unlock()
		if cb != nil {
			cb(val, "manual", durationMin, perm)
		}
	}
	return saved, nil
}

func normalizeFirewallSyncReason(reason string) string {
	r := strings.TrimSpace(reason)
	for _, pfx := range []string{"防火墙联防联动：", "防火墙手动拉黑：", "防火墙联动：", "master_guard:"} {
		if strings.HasPrefix(r, pfx) {
			r = strings.TrimSpace(strings.TrimPrefix(r, pfx))
		}
	}
	switch r {
	case "", "管理员手动封禁", "master_manual_ban", "manual":
		return "manual"
	default:
		return r
	}
}

func (g *AccessGuard) Unban(id int64, actor ClientInfo) error {
	var removedKind, removedVal string
	if g.store != nil {
		if bans, err := g.store.ListGuardBans(true); err == nil {
			for _, b := range bans {
				if b.ID == id { removedKind, removedVal = b.Kind, b.Value; break }
			}
		}
		if err := g.store.DeleteGuardBan(id); err != nil { return err }
		_ = g.Reload()
	}
	if removedKind == "ip" && removedVal != "" {
		g.mu.RLock(); cb := g.onUnbanIP; g.mu.RUnlock()
		if cb != nil { cb(removedVal) }
	}
	g.RecordEvent(GuardEvent{
		IP:          actor.IP,
		DeviceID:    actor.DeviceID,
		DeviceLabel: actor.DeviceLabel,
		Method:      "DELETE",
		Path:        fmt.Sprintf("/api/security/bans/%d", id),
		Category:    "admin",
		Severity:    "info",
		Action:      "unbanned",
		Detail:      fmt.Sprintf("管理员解封黑名单条目 #%d", id),
		CreatedAt:   time.Now().UTC(),
	})
	return nil
}

func (g *AccessGuard) SetBanPermanent(id int64, permanent bool, actor ClientInfo) error {
	var target *GuardBan
	if g.store != nil {
		if err := g.store.SetGuardBanPermanent(id, permanent); err != nil { return err }
		if bans, err := g.store.ListGuardBans(true); err == nil {
			for i := range bans { if bans[i].ID == id { cp := bans[i]; target = &cp; break } }
		}
		_ = g.Reload()
	}
	if target != nil && target.Kind == "ip" {
		g.mu.RLock(); cb := g.onAutoBanIP; g.mu.RUnlock()
		if cb != nil {
			ttlMin := 1440
			if permanent { ttlMin = 0 }
			cb(target.Value, normalizeFirewallSyncReason(target.Reason), ttlMin, permanent)
		}
	}
	label := "改为 24 小时临时封禁"
	if permanent {
		label = "升级为永久封禁"
	}
	g.RecordEvent(GuardEvent{
		IP:          actor.IP,
		DeviceID:    actor.DeviceID,
		DeviceLabel: actor.DeviceLabel,
		Method:      "POST",
		Path:        fmt.Sprintf("/api/security/bans/%d/permanent", id),
		Category:    "admin",
		Severity:    "info",
		Action:      "allowed",
		Detail:      fmt.Sprintf("黑名单条目 #%d %s", id, label),
		CreatedAt:   time.Now().UTC(),
	})
	return nil
}

func (g *AccessGuard) AddWhitelist(cidr, remark string, actor ClientInfo) (GuardWhitelist, error) {
	norm, err := NormalizeIPOrCIDR(cidr)
	if err != nil {
		return GuardWhitelist{}, fmt.Errorf("无效 IP 或 CIDR: %s", cidr)
	}
	var rec GuardWhitelist
	if g.store != nil {
		rec, err = g.store.AddGuardWhitelist(norm, strings.TrimSpace(remark))
		if err != nil {
			return GuardWhitelist{}, err
		}
		if bans, bErr := g.store.ListGuardBans(false); bErr == nil {
			for _, b := range bans {
				if b.Kind == "ip" && b.Value == norm {
					_ = g.store.DeleteGuardBan(b.ID)
				}
			}
		}
		_ = g.Reload()
		g.mu.RLock(); wlCb := g.onWhitelistChanged; unbanCb := g.onUnbanIP; g.mu.RUnlock()
		if wlCb != nil { wlCb("add", norm, strings.TrimSpace(remark)) }
		if unbanCb != nil { unbanCb(norm) }
	} else {
		rec = GuardWhitelist{CIDR: norm, Remark: strings.TrimSpace(remark), CreatedAt: time.Now().UTC()}
		g.mu.Lock()
		g.whitelist = append(g.whitelist, rec)
		if pref, ok := parseIPOrPrefix(norm); ok {
			g.wlPrefixes = append(g.wlPrefixes, pref)
		}
		g.mu.Unlock()
	}
	g.RecordEvent(GuardEvent{
		IP:          actor.IP,
		DeviceID:    actor.DeviceID,
		DeviceLabel: actor.DeviceLabel,
		Method:      "POST",
		Path:        "/api/security/whitelist",
		Category:    "admin",
		Severity:    "info",
		Action:      "allowed",
		Detail:      fmt.Sprintf("添加白名单 %s（%s）", norm, strings.TrimSpace(remark)),
		CreatedAt:   time.Now().UTC(),
	})
	return rec, nil
}

func (g *AccessGuard) RemoveWhitelist(id int64, actor ClientInfo) error {
	var removedCIDR string
	if g.store != nil {
		if wls, err := g.store.ListGuardWhitelist(); err == nil {
			for _, w := range wls { if w.ID == id { removedCIDR = w.CIDR; break } }
		}
		if err := g.store.DeleteGuardWhitelist(id); err != nil { return err }
		_ = g.Reload()
		if removedCIDR != "" {
			g.mu.RLock(); wlCb := g.onWhitelistChanged; g.mu.RUnlock()
			if wlCb != nil { wlCb("remove", removedCIDR, "") }
		}
	}
	g.RecordEvent(GuardEvent{
		IP:          actor.IP,
		DeviceID:    actor.DeviceID,
		DeviceLabel: actor.DeviceLabel,
		Method:      "DELETE",
		Path:        fmt.Sprintf("/api/security/whitelist/%d", id),
		Category:    "admin",
		Severity:    "info",
		Action:      "allowed",
		Detail:      fmt.Sprintf("移出白名单条目 #%d", id),
		CreatedAt:   time.Now().UTC(),
	})
	return nil
}

func (g *AccessGuard) RecordEvent(ev GuardEvent) {
	if g.store == nil {
		return
	}
	if ev.CreatedAt.IsZero() {
		ev.CreatedAt = time.Now().UTC()
	}
	_ = g.store.InsertGuardEvent(ev)
}

func (g *AccessGuard) Stats() GuardStats {
	g.mu.RLock()
	st := GuardStats{
		Enabled:         g.policy.Enabled,
		StrictWhitelist: g.policy.StrictWhitelist,
		WhitelistCount:  len(g.whitelist),
	}
	now := time.Now().UTC()
	for _, b := range g.bans {
		if !b.Permanent && b.ExpiresAt != nil && now.After(*b.ExpiresAt) {
			continue
		}
		if b.Kind == "device" {
			st.ActiveDeviceBans++
		} else {
			st.ActiveIPBans++
		}
	}
	g.mu.RUnlock()
	if g.store != nil {
		bl, af, sc, tot, err := g.store.GuardEventStats24h(now.Add(-24 * time.Hour))
		if err == nil {
			st.Blocked24h = bl
			st.AuthFails24h = af
			st.ScannerHits24h = sc
			st.TotalEvents = tot
		}
	}
	return st
}

func truncateStr(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "…"
}

func (g *AccessGuard) SetFirewallMemoryBlacklist(cidrs []string) {
	ips := make(map[string]bool, len(cidrs))
	var prefs []netip.Prefix
	for _, raw := range cidrs {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if strings.Contains(s, "/") {
			if p, err := netip.ParsePrefix(s); err == nil {
				p = p.Masked()
				if p.Bits() == p.Addr().BitLen() {
					ips[p.Addr().Unmap().String()] = true
				} else {
					prefs = append(prefs, p)
				}
			}
		} else if a, err := netip.ParseAddr(s); err == nil {
			ips[a.Unmap().String()] = true
		}
	}
	g.mu.Lock()
	g.fwMemIPs = ips
	g.fwMemCIDRs = prefs
	g.mu.Unlock()
}

// FirewallMemoryCount returns the total number of firewall blacklist entries enforced in memory.
func (g *AccessGuard) FirewallMemoryCount() int {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return len(g.fwMemIPs) + len(g.fwMemCIDRs)
}

// SetDynamicNodeIPs sets the in-memory set of managed cluster node IPs that are
// always treated as whitelisted by Web Access Guard (matching nftables @mesh_nodes).
func (g *AccessGuard) SetDynamicNodeIPs(ips []string) {
	next := make(map[string]bool, len(ips))
	for _, raw := range ips {
		s := strings.TrimSpace(raw)
		if idx := strings.IndexByte(s, '/'); idx >= 0 {
			s = s[:idx]
		}
		if a, err := netip.ParseAddr(s); err == nil {
			a = a.Unmap()
			if !a.IsUnspecified() {
				next[a.String()] = true
			}
		}
	}
	g.mu.Lock()
	g.dynNodeIPs = next
	g.mu.Unlock()
}

// SetDynamicWhitelistIPs sets the in-memory set of dynamically resolved DDNS and temporary 2FA-knock IPs/CIDRs
// treated as whitelisted by Web Access Guard without polluting permanent static security_whitelist rows.
func (g *AccessGuard) SetDynamicWhitelistIPs(ips []string) {
	nextIPs := make(map[string]bool, len(ips))
	var nextCIDRs []netip.Prefix
	for _, raw := range ips {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if strings.Contains(s, "/") {
			if p, err := netip.ParsePrefix(s); err == nil {
				p = p.Masked()
				if p.Bits() == p.Addr().BitLen() {
					a := p.Addr().Unmap()
					if !a.IsUnspecified() {
						nextIPs[a.String()] = true
					}
				} else {
					nextCIDRs = append(nextCIDRs, p)
				}
			}
			continue
		}
		if a, err := netip.ParseAddr(s); err == nil {
			a = a.Unmap()
			if !a.IsUnspecified() {
				nextIPs[a.String()] = true
			}
		}
	}
	g.mu.Lock()
	g.dynWLIPs = nextIPs
	g.dynWLCIDRs = nextCIDRs
	g.mu.Unlock()
}

// InspectIPBan reports whether the given IP is currently present in AccessGuard or firewall memory blacklists,
// even if it has also been whitelisted, along with the matched ban reason if available.
func (g *AccessGuard) InspectIPBan(ip string) (bool, string) {
	a, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return false, ""
	}
	a = a.Unmap()
	norm := a.String()
	now := time.Now().UTC()
	g.mu.RLock()
	defer g.mu.RUnlock()
	if b, ok := g.ipBanMap[norm]; ok && (b.Permanent || b.ExpiresAt == nil || now.Before(*b.ExpiresAt)) {
		return true, b.Reason
	}
	for _, cb := range g.cidrBans {
		if cb.pref.Contains(a) && (cb.ban.Permanent || cb.ban.ExpiresAt == nil || now.Before(*cb.ban.ExpiresAt)) {
			return true, cb.ban.Reason
		}
	}
	if g.fwMemIPs[norm] {
		return true, "防火墙全局黑名单"
	}
	for _, pref := range g.fwMemCIDRs {
		if pref.Contains(a) {
			return true, fmt.Sprintf("防火墙黑名单网段 (%s)", pref.String())
		}
	}
	return false, ""
}

// IsBanned reports whether the given client IP or device is currently blocked by any ban rule
// (used by stealth 2FA knock to ensure banned attackers can never knock).
func (g *AccessGuard) IsBanned(client ClientInfo) bool {
	if g.IsWhitelisted(client.IP) {
		return false
	}
	now := time.Now().UTC()
	g.mu.RLock()
	defer g.mu.RUnlock()
	if !g.policy.Enabled {
		return false
	}
	if b, ok := g.ipBanMap[client.IP]; ok && (b.Permanent || b.ExpiresAt == nil || now.Before(*b.ExpiresAt)) {
		return true
	}
	if a, err := netip.ParseAddr(client.IP); err == nil {
		a = a.Unmap()
		for _, cb := range g.cidrBans {
			if cb.pref.Contains(a) && (cb.ban.Permanent || cb.ban.ExpiresAt == nil || now.Before(*cb.ban.ExpiresAt)) {
				return true
			}
		}
	}
	if g.fwMemIPs[client.IP] {
		return true
	}
	if len(g.fwMemCIDRs) > 0 {
		if a, err := netip.ParseAddr(client.IP); err == nil {
			a = a.Unmap()
			for _, pref := range g.fwMemCIDRs {
				if pref.Contains(a) {
					return true
				}
			}
		}
	}
	if g.policy.DeviceBanEnabled && client.DeviceID != "" {
		if b, ok := g.devBanMap[client.DeviceID]; ok && (b.Permanent || b.ExpiresAt == nil || now.Before(*b.ExpiresAt)) {
			return true
		}
	}
	return false
}

// DynamicNodeIPCount returns the number of managed cluster node IPs currently auto-whitelisted.
func (g *AccessGuard) DynamicNodeIPCount() int {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return len(g.dynNodeIPs)
}

func (g *AccessGuard) SyncBanFromFirewallNoReload(cidr, reason string, ttlMin int, permanent bool) {
	norm, err := NormalizeIPOrCIDR(cidr)
	if err != nil || g.OverlapsWhitelist(norm) { return }
	now := time.Now().UTC()
	var exp *time.Time
	if !permanent && ttlMin > 0 { t := now.Add(time.Duration(ttlMin) * time.Minute); exp = &t } else { permanent = true }
	if strings.TrimSpace(reason) == "" { reason = "防火墙联防同步封禁" }
	b := GuardBan{Kind: "ip", Value: norm, Reason: reason, Source: "firewall", Category: "firewall", BanCount: 1, Permanent: permanent, ExpiresAt: exp, CreatedAt: now, UpdatedAt: now}
	if g.store != nil { _, _ = g.store.UpsertGuardBan(b) }
}

func (g *AccessGuard) SyncWhitelistFromFirewallNoReload(action, cidr, remark string) {
	norm, err := NormalizeIPOrCIDR(cidr)
	if err != nil || g.store == nil { return }
	if action == "remove" {
		_ = g.store.DeleteGuardWhitelistByCIDR(norm)
	} else {
		if strings.TrimSpace(remark) == "" { remark = "防火墙全局白名单同步" }
		_, _ = g.store.AddGuardWhitelist(norm, strings.TrimSpace(remark))
		_ = g.store.DeleteGuardBanByValue("ip", norm)
	}
}

func (g *AccessGuard) SyncBanFromFirewall(cidr, reason string, ttlMin int, permanent bool) {
	norm, err := NormalizeIPOrCIDR(cidr)
	if err != nil || g.OverlapsWhitelist(norm) { return }
	now := time.Now().UTC()
	var exp *time.Time
	if !permanent && ttlMin > 0 { t := now.Add(time.Duration(ttlMin) * time.Minute); exp = &t } else { permanent = true }
	if strings.TrimSpace(reason) == "" { reason = "防火墙联防同步封禁" }
	b := GuardBan{Kind: "ip", Value: norm, Reason: reason, Source: "firewall", Category: "firewall", BanCount: 1, Permanent: permanent, ExpiresAt: exp, CreatedAt: now, UpdatedAt: now}
	if g.store != nil { _, _ = g.store.UpsertGuardBan(b); _ = g.Reload() }
}

func (g *AccessGuard) SyncUnbanFromFirewall(cidr string) {
	norm, err := NormalizeIPOrCIDR(cidr)
	if err != nil { norm = strings.TrimSpace(cidr) }
	if norm == "" { return }
	g.mu.Lock()
	delete(g.fwMemIPs, norm)
	if len(g.fwMemCIDRs) > 0 {
		kept := g.fwMemCIDRs[:0]
		for _, pref := range g.fwMemCIDRs {
			if pref.String() != norm {
				kept = append(kept, pref)
			}
		}
		g.fwMemCIDRs = kept
	}
	g.mu.Unlock()
	if g.store == nil { return }
	_ = g.store.DeleteGuardBanByValue("ip", norm)
	_ = g.Reload()
}

func (g *AccessGuard) SyncBatchUnbanFromFirewall(cidrs []string) {
	if len(cidrs) == 0 { return }
	norms := make([]string, 0, len(cidrs))
	for _, raw := range cidrs {
		norm, err := NormalizeIPOrCIDR(raw)
		if err != nil { norm = strings.TrimSpace(raw) }
		if norm != "" { norms = append(norms, norm) }
	}
	if len(norms) == 0 { return }
	normSet := make(map[string]bool, len(norms))
	g.mu.Lock()
	for _, n := range norms {
		normSet[n] = true
		delete(g.fwMemIPs, n)
	}
	if len(g.fwMemCIDRs) > 0 {
		kept := g.fwMemCIDRs[:0]
		for _, pref := range g.fwMemCIDRs {
			if !normSet[pref.String()] { kept = append(kept, pref) }
		}
		g.fwMemCIDRs = kept
	}
	g.mu.Unlock()
	if g.store == nil { return }
	for _, n := range norms {
		_ = g.store.DeleteGuardBanByValue("ip", n)
	}
	_ = g.Reload()
}

func (g *AccessGuard) SyncWhitelistFromFirewall(action, cidr, remark string) {
	norm, err := NormalizeIPOrCIDR(cidr)
	if err != nil || g.store == nil { return }
	if action == "remove" {
		_ = g.store.DeleteGuardWhitelistByCIDR(norm)
	} else {
		if strings.TrimSpace(remark) == "" { remark = "防火墙全局白名单同步" }
		_, _ = g.store.AddGuardWhitelist(norm, strings.TrimSpace(remark))
		_ = g.store.DeleteGuardBanByValue("ip", norm)
	}
	_ = g.Reload()
}
