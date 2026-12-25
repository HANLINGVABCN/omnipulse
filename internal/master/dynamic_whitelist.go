package master

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
	"github.com/HANLINGVABCN/omnipulse/internal/security"
)

const (
	kvStealthKnockConfig  = "stealth_knock_config"
	ddnsResolveInterval   = 2 * time.Minute
	knockPurgeInterval    = 30 * time.Second
	knockGlobalFailWindow = 60 * time.Second
	knockGlobalFailLimit  = 10
	knockGlobalCooldown   = 5 * time.Minute
	knockReplayWindow     = 65 * time.Second

	knockDefaultMaxKeepIPs = 10
	knockMaxKeepIPsLimit   = 100
	knockMaxBatchItems     = 20

	knockBannedFailWindow = 10 * time.Minute
	knockBannedMaxFails   = 2
	knockBannedCooldown   = 30 * time.Minute

	knockSessionTTL      = 10 * time.Minute
	knockSessionMaxOps   = 40
	knockSessionMaxCount = 32
)

// StealthKnockConfig controls the zero-oracle 2FA dynamic whitelist knock endpoint.
type StealthKnockConfig struct {
	Enabled     bool   `json:"enabled"`
	PathSlug    string `json:"path_slug"`    // /api/<path_slug>/<6-digit-totp>
	TTLHours    int    `json:"ttl_hours"`    // 0 = permanent, default 24
	MaxKeepIPs  int    `json:"max_keep_ips"` // default 10 (1..100)
	AllowBanned bool   `json:"allow_banned"` // allow blacklisted IPs to rescue via valid 2FA (default true)
}

type knockSession struct {
	Token     string
	CreatedIP string
	UserAgent string
	WasBanned bool
	CreatedAt time.Time
	ExpiresAt time.Time
	OpsCount  int
}

type knockBannedFailState struct {
	Fails         []time.Time
	CooldownUntil time.Time
}

func defaultStealthKnockConfig() StealthKnockConfig {
	return StealthKnockConfig{
		Enabled:     false,
		PathSlug:    "knock",
		TTLHours:    24,
		MaxKeepIPs:  knockDefaultMaxKeepIPs,
		AllowBanned: true,
	}
}

var reservedKnockSlugs = map[string]bool{
	"auth": true, "login": true, "logout": true, "nodes": true,
	"firewall": true, "security": true, "sites": true, "drive": true,
	"mesh": true, "proxy": true, "settings": true, "events": true,
	"health": true, "status": true, "summary": true, "reports": true,
	"alerts": true, "totp": true, "mcp": true, "shellpilot": true,
	"ws": true, "dl": true, "install": true, "embed": true,
	"overview": true, "system": true, "ota": true, "version": true,
}

// ValidateKnockSlug validates and normalizes the custom path slug for /api/<slug>/<6-digit-totp>.
func ValidateKnockSlug(raw string) (string, error) {
	s := strings.Trim(strings.TrimSpace(raw), "/")
	if len(s) < 2 || len(s) > 32 {
		return "", errors.New("自定义路径暗号长度需在 2～32 个字符之间")
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_'
		if !ok {
			return "", errors.New("自定义路径暗号仅支持字母、数字、下划线和短横线")
		}
	}
	if reservedKnockSlugs[strings.ToLower(s)] {
		return "", fmt.Errorf("路径名称 %q 为系统保留前缀，请换一个自定义名称", s)
	}
	return s, nil
}

// IsDDNSDomain reports whether raw is a valid DNS hostname suitable for DDNS whitelisting
// (and not an IP address or CIDR prefix).
func IsDDNSDomain(raw string) (string, bool) {
	s := strings.TrimSpace(strings.ToLower(raw))
	s = strings.TrimSuffix(s, ".")
	if s == "" || len(s) > 253 {
		return "", false
	}
	if strings.ContainsAny(s, "/: \t\r\n@?#\\") {
		return "", false
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return "", false
	}
	if _, err := netip.ParsePrefix(s); err == nil {
		return "", false
	}
	if !strings.Contains(s, ".") {
		return "", false
	}
	labels := strings.Split(s, ".")
	if len(labels) < 2 {
		return "", false
	}
	for _, lb := range labels {
		if len(lb) < 1 || len(lb) > 63 {
			return "", false
		}
		if lb[0] == '-' || lb[len(lb)-1] == '-' {
			return "", false
		}
		for i := 0; i < len(lb); i++ {
			c := lb[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return "", false
			}
		}
	}
	tld := labels[len(labels)-1]
	allDigits := true
	for i := 0; i < len(tld); i++ {
		if tld[i] < '0' || tld[i] > '9' {
			allDigits = false
			break
		}
	}
	if allDigits {
		return "", false
	}
	return s, true
}

func (s *Server) loadStealthKnockConfig() StealthKnockConfig {
	cfg := defaultStealthKnockConfig()
	if s.store == nil {
		return cfg
	}
	raw, ok, err := s.store.GetKV(kvStealthKnockConfig)
	if err != nil || !ok || strings.TrimSpace(raw) == "" {
		return cfg
	}
	_ = json.Unmarshal([]byte(raw), &cfg)
	if slug, err := ValidateKnockSlug(cfg.PathSlug); err == nil {
		cfg.PathSlug = slug
	} else {
		cfg.PathSlug = "knock"
	}
	if cfg.TTLHours < 0 {
		cfg.TTLHours = 24
	}
	if cfg.TTLHours > 8760 {
		cfg.TTLHours = 8760
	}
	if cfg.MaxKeepIPs < 1 {
		cfg.MaxKeepIPs = knockDefaultMaxKeepIPs
	}
	if cfg.MaxKeepIPs > knockMaxKeepIPsLimit {
		cfg.MaxKeepIPs = knockMaxKeepIPsLimit
	}
	return cfg
}

func (s *Server) saveStealthKnockConfig(cfg StealthKnockConfig) error {
	if s.store == nil {
		return errors.New("storage unavailable")
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	return s.store.SetKV(kvStealthKnockConfig, string(raw))
}

func (s *Server) lookupHostIPs(ctx context.Context, domain string) ([]string, error) {
	lctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()

	var rawIPs []net.IP
	var err error
	if s.ddnsLookupIP != nil {
		rawIPs, err = s.ddnsLookupIP(lctx, domain)
	} else {
		rawIPs, err = net.DefaultResolver.LookupIP(lctx, "ip", domain)
	}
	if err != nil {
		return nil, err
	}
	seen := make(map[string]bool, len(rawIPs))
	out := make([]string, 0, len(rawIPs))
	for _, ip := range rawIPs {
		a, ok := netip.AddrFromSlice(ip)
		if !ok {
			continue
		}
		a = a.Unmap()
		if a.IsUnspecified() || a.IsMulticast() {
			continue
		}
		str := a.String()
		if !seen[str] {
			seen[str] = true
			out = append(out, str)
		}
	}
	sort.Strings(out)
	if len(out) == 0 {
		return nil, fmt.Errorf("域名 %s 未解析到有效 IPv4/IPv6 记录", domain)
	}
	return out, nil
}

func sameStringSlice(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// refreshGuardDynamicWhitelist syncs all active DDNS-resolved IPs and non-expired 2FA knock IPs/CIDRs
// into AccessGuard's in-memory dynamic whitelist so Web Access Guard matches nftables immediately.
func (s *Server) refreshGuardDynamicWhitelist() {
	if s.guard == nil || s.store == nil {
		return
	}
	wl, err := s.store.ListFirewallWhitelist("")
	if err != nil {
		return
	}
	now := time.Now().UTC()
	var dynIPs []string
	for _, w := range wl {
		if w.Scope != "" && w.Scope != "global" {
			continue
		}
		if w.ExpiresAt != nil && !now.Before(*w.ExpiresAt) {
			continue
		}
		switch w.EntryType {
		case "ddns":
			dynIPs = append(dynIPs, w.ResolvedIPs...)
		case "knock":
			dynIPs = append(dynIPs, w.CIDR)
		}
	}
	s.guard.SetDynamicWhitelistIPs(dynIPs)
}

// ResolveWhitelistDDNSNow resolves all DDNS whitelist entries and broadcasts updated rules if any IP changed.
func (s *Server) ResolveWhitelistDDNSNow(ctx context.Context) (resolvedCount int, changedCount int) {
	if s.store == nil {
		return 0, 0
	}
	wl, err := s.store.ListFirewallWhitelist("")
	if err != nil {
		return 0, 0
	}
	now := time.Now().UTC()
	for _, w := range wl {
		if w.EntryType != "ddns" {
			continue
		}
		resolvedCount++
		ips, err := s.lookupHostIPs(ctx, w.CIDR)
		if err != nil {
			// Keep previously resolved IPs intact during transient DNS errors; only update last_error
			_ = s.store.UpdateFirewallWhitelistDDNS(w.ID, w.ResolvedIPs, w.ResolvedAt, err.Error())
			continue
		}
		if !sameStringSlice(w.ResolvedIPs, ips) {
			changedCount++
		}
		_ = s.store.UpdateFirewallWhitelistDDNS(w.ID, ips, &now, "")
	}
	if changedCount > 0 {
		s.refreshGuardDynamicWhitelist()
		if s.hub != nil {
			s.hub.BroadcastMeshWhitelist()
		}
	}
	return resolvedCount, changedCount
}

// PurgeExpiredWhitelistNow removes expired temporary (2FA knock) whitelist entries and syncs cluster firewalls.
func (s *Server) PurgeExpiredWhitelistNow() int {
	if s.store == nil {
		return 0
	}
	removed, err := s.store.PurgeExpiredFirewallWhitelist(time.Now().UTC())
	if err != nil || len(removed) == 0 {
		return 0
	}
	if s.guard != nil {
		for _, cidr := range removed {
			s.guard.SyncWhitelistFromFirewall("remove", cidr, "")
		}
	}
	s.refreshGuardDynamicWhitelist()
	if s.hub != nil {
		s.hub.BroadcastMeshWhitelist()
	}
	return len(removed)
}

// RunDynamicWhitelistLoop periodically resolves DDNS whitelist domains and purges expired knock entries.
func (s *Server) RunDynamicWhitelistLoop(ctx context.Context) {
	// Initial quick pass on startup so DDNS entries are warm immediately
	s.PurgeExpiredWhitelistNow()
	s.ResolveWhitelistDDNSNow(ctx)

	purgeTicker := time.NewTicker(knockPurgeInterval)
	ddnsTicker := time.NewTicker(ddnsResolveInterval)
	defer purgeTicker.Stop()
	defer ddnsTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-purgeTicker.C:
			s.PurgeExpiredWhitelistNow()
		case <-ddnsTicker.C:
			s.ResolveWhitelistDDNSNow(ctx)
		}
	}
}

func (s *Server) handleFirewallWhitelistRefreshDDNS(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	resolved, changed := s.ResolveWhitelistDDNSNow(r.Context())
	s.refreshGuardDynamicWhitelist()
	if s.hub != nil && changed > 0 {
		s.hub.BroadcastMeshWhitelist()
	}
	wl, _ := s.store.ListFirewallWhitelist("")
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"resolved":  resolved,
		"changed":   changed,
		"whitelist": wl,
	})
}

func (s *Server) handleFirewallKnockConfig(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		cfg := s.loadStealthKnockConfig()
		s.rtMu.RLock()
		totpOn := s.cfg.Web.TOTPEnabled && strings.TrimSpace(s.cfg.Web.TOTPSecret) != ""
		s.rtMu.RUnlock()
		base := strings.TrimRight(s.resolvePublicBaseURL(r), "/")
		writeJSON(w, http.StatusOK, map[string]any{
			"config":       cfg,
			"totp_enabled": totpOn,
			"example_url":  fmt.Sprintf("%s/api/%s/<6位2FA验证码>", base, cfg.PathSlug),
		})

	case http.MethodPost:
		var req struct {
			Enabled     *bool  `json:"enabled"`
			PathSlug    string `json:"path_slug"`
			TTLHours    *int   `json:"ttl_hours"`
			MaxKeepIPs  *int   `json:"max_keep_ips"`
			AllowBanned *bool  `json:"allow_banned"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "请求参数格式错误"})
			return
		}
		cfg := s.loadStealthKnockConfig()
		if req.Enabled != nil {
			cfg.Enabled = *req.Enabled
		}
		if strings.TrimSpace(req.PathSlug) != "" {
			slug, err := ValidateKnockSlug(req.PathSlug)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
				return
			}
			cfg.PathSlug = slug
		}
		if req.TTLHours != nil {
			ttl := *req.TTLHours
			if ttl < 0 || ttl > 8760 {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "有效期范围需在 0（永久）到 8760 小时之间"})
				return
			}
			cfg.TTLHours = ttl
		}
		if req.MaxKeepIPs != nil {
			mk := *req.MaxKeepIPs
			if mk < 1 || mk > knockMaxKeepIPsLimit {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": fmt.Sprintf("同时保留的动态 IP 上限需在 1～%d 之间", knockMaxKeepIPsLimit)})
				return
			}
			cfg.MaxKeepIPs = mk
		}
		if req.AllowBanned != nil {
			cfg.AllowBanned = *req.AllowBanned
		}

		s.rtMu.RLock()
		totpOn := s.cfg.Web.TOTPEnabled && strings.TrimSpace(s.cfg.Web.TOTPSecret) != ""
		s.rtMu.RUnlock()
		if cfg.Enabled && !totpOn {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "请先在「系统设置 → 安全」中开启 2FA 双因素认证，再启用 2FA 隐身敲门加白"})
			return
		}
		if err := s.saveStealthKnockConfig(cfg); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		// Immediately enforce MaxKeepIPs if user lowered it
		if removed, _ := s.store.PruneKnockWhitelist(cfg.MaxKeepIPs); len(removed) > 0 {
			s.refreshGuardDynamicWhitelist()
			if s.hub != nil {
				s.hub.BroadcastMeshWhitelist()
			}
		}
		base := strings.TrimRight(s.resolvePublicBaseURL(r), "/")
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":           true,
			"config":       cfg,
			"totp_enabled": totpOn,
			"example_url":  fmt.Sprintf("%s/api/%s/<6位2FA验证码>", base, cfg.PathSlug),
		})

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func isSixDigits(s string) bool {
	if len(s) != 6 {
		return false
	}
	for i := 0; i < 6; i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// isLinkPreviewBot identifies chat/social link preview crawlers (e.g. TelegramBot, Slackbot)
// so pasting a knock link in a chat app never lets the preview bot steal the one-time 2FA code
// or whitelist the chat provider's server IP.
func isLinkPreviewBot(ua string) bool {
	low := strings.ToLower(strings.TrimSpace(ua))
	if low == "" {
		return false
	}
	for _, sig := range []string{
		"telegrambot", "twitterbot", "slackbot", "discordbot",
		"whatsapp", "facebookexternalhit", "facebot", "linkedinbot",
		"bingpreview", "skypeuripreview", "kakaotalk-scrap", "line-poker", "viber",
	} {
		if strings.Contains(low, sig) {
			return true
		}
	}
	return false
}

func (s *Server) recordKnockGlobalFailLocked(now time.Time) {
	cutoff := now.Add(-knockGlobalFailWindow)
	kept := s.knockGlobalFails[:0]
	for _, ts := range s.knockGlobalFails {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	kept = append(kept, now)
	s.knockGlobalFails = kept
	if len(kept) >= knockGlobalFailLimit {
		s.knockCooldownUntil = now.Add(knockGlobalCooldown)
	}
}

func (s *Server) isBannedIPKnockLockedLocked(ip string, now time.Time) bool {
	if s.knockBannedFails == nil {
		return false
	}
	st, ok := s.knockBannedFails[ip]
	if !ok {
		return false
	}
	if now.Before(st.CooldownUntil) {
		return true
	}
	return false
}

func (s *Server) recordBannedIPKnockFailLocked(ip string, now time.Time) bool {
	if s.knockBannedFails == nil {
		s.knockBannedFails = make(map[string]*knockBannedFailState)
	}
	// Prune stale entries to bound memory
	if len(s.knockBannedFails) > 512 {
		cutoff := now.Add(-knockBannedFailWindow)
		for k, st := range s.knockBannedFails {
			if now.After(st.CooldownUntil) && (len(st.Fails) == 0 || st.Fails[len(st.Fails)-1].Before(cutoff)) {
				delete(s.knockBannedFails, k)
			}
		}
	}
	st := s.knockBannedFails[ip]
	if st == nil {
		st = &knockBannedFailState{}
		s.knockBannedFails[ip] = st
	}
	cutoff := now.Add(-knockBannedFailWindow)
	kept := st.Fails[:0]
	for _, ts := range st.Fails {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	kept = append(kept, now)
	st.Fails = kept
	if len(kept) >= knockBannedMaxFails {
		st.CooldownUntil = now.Add(knockBannedCooldown)
		return true
	}
	return false
}

func (s *Server) clearBannedIPKnockFailLocked(ip string) {
	if s.knockBannedFails != nil {
		delete(s.knockBannedFails, ip)
	}
}

func (s *Server) createKnockSessionLocked(client security.ClientInfo, wasBanned bool, now time.Time) (*knockSession, error) {
	tok, err := security.GenerateSecretHex(32)
	if err != nil {
		return nil, err
	}
	if s.knockSessions == nil {
		s.knockSessions = make(map[string]*knockSession)
	}
	// Purge expired sessions
	for k, sess := range s.knockSessions {
		if now.After(sess.ExpiresAt) || sess.OpsCount >= knockSessionMaxOps {
			delete(s.knockSessions, k)
		}
	}
	// Evict oldest session if cap reached
	if len(s.knockSessions) >= knockSessionMaxCount {
		var oldestKey string
		var oldestAt time.Time
		for k, sess := range s.knockSessions {
			if oldestKey == "" || sess.CreatedAt.Before(oldestAt) {
				oldestKey = k
				oldestAt = sess.CreatedAt
			}
		}
		if oldestKey != "" {
			delete(s.knockSessions, oldestKey)
		}
	}
	sess := &knockSession{
		Token:     tok,
		CreatedIP: client.IP,
		UserAgent: client.UserAgent,
		WasBanned: wasBanned,
		CreatedAt: now,
		ExpiresAt: now.Add(knockSessionTTL),
	}
	s.knockSessions[tok] = sess
	return sess, nil
}

func (s *Server) validateAndTouchKnockSession(token string) (*knockSession, bool) {
	tok := strings.TrimSpace(token)
	if len(tok) < 32 {
		return nil, false
	}
	now := time.Now().UTC()
	s.knockMu.Lock()
	defer s.knockMu.Unlock()
	if s.knockSessions == nil {
		return nil, false
	}
	sess, ok := s.knockSessions[tok]
	if !ok {
		return nil, false
	}
	if now.After(sess.ExpiresAt) || sess.OpsCount >= knockSessionMaxOps {
		delete(s.knockSessions, tok)
		return nil, false
	}
	sess.OpsCount++
	cp := *sess
	return &cp, true
}

func (s *Server) revokeKnockSession(token string) bool {
	tok := strings.TrimSpace(token)
	if len(tok) < 32 {
		return false
	}
	s.knockMu.Lock()
	defer s.knockMu.Unlock()
	if s.knockSessions == nil {
		return false
	}
	if _, ok := s.knockSessions[tok]; ok {
		delete(s.knockSessions, tok)
		return true
	}
	return false
}

func formatKnockTTLText(ttlHours int) string {
	if ttlHours <= 0 {
		return "永久有效"
	}
	if ttlHours%24 == 0 {
		return fmt.Sprintf("%d 天（%d 小时）", ttlHours/24, ttlHours)
	}
	return fmt.Sprintf("%d 小时", ttlHours)
}

// validateKnockTargetCIDR validates and normalizes an IP or CIDR submitted through knock
// (either workbench or automation script), rejecting unspecified/loopback/multicast or overly broad ranges.
func validateKnockTargetCIDR(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("IP/CIDR 不能为空")
	}
	if strings.Contains(s, "/") {
		pref, err := netip.ParsePrefix(s)
		if err != nil {
			return "", fmt.Errorf("无效的 CIDR 网段：%s", s)
		}
		pref = pref.Masked()
		addr := pref.Addr().Unmap()
		if addr.IsUnspecified() || addr.IsLoopback() || addr.IsMulticast() || addr.IsLinkLocalUnicast() {
			return "", fmt.Errorf("不允许添加本地/组播/未指定地址：%s", s)
		}
		if addr.Is4() {
			if pref.Bits() < 16 {
				return "", fmt.Errorf("IPv4 网段范围过宽（掩码需 >= /16）：%s", pref.String())
			}
			if pref.Bits() == 32 {
				return addr.String(), nil
			}
			return netip.PrefixFrom(addr, pref.Bits()).Masked().String(), nil
		}
		if pref.Bits() < 32 {
			return "", fmt.Errorf("IPv6 网段范围过宽（掩码需 >= /32）：%s", pref.String())
		}
		if pref.Bits() == 128 {
			return addr.String(), nil
		}
		return pref.String(), nil
	}
	addr, err := netip.ParseAddr(strings.Trim(s, "[]"))
	if err != nil {
		return "", fmt.Errorf("无效的 IP 地址：%s", s)
	}
	addr = addr.Unmap()
	if addr.IsUnspecified() || addr.IsLoopback() || addr.IsMulticast() || addr.IsLinkLocalUnicast() {
		return "", fmt.Errorf("不允许添加本地/组播/未指定地址：%s", s)
	}
	return addr.String(), nil
}

type knockApplyItem struct {
	CIDR   string `json:"cidr"`
	Remark string `json:"remark,omitempty"`
}

type knockApplyRequest struct {
	Items    []knockApplyItem `json:"items,omitempty"`
	IPs      []string         `json:"ips,omitempty"`
	Mode     string           `json:"mode,omitempty"`      // "knock" (default) | "static"
	TTLHours *int             `json:"ttl_hours,omitempty"` // nil = use config default
	Remark   string           `json:"remark,omitempty"`
	Unban    *bool            `json:"unban,omitempty"` // nil = default true
}

type knockApplyItemResult struct {
	Input           string   `json:"input"`
	CIDR            string   `json:"cidr,omitempty"`
	Mode            string   `json:"mode,omitempty"`
	OK              bool     `json:"ok"`
	PreservedStatic bool     `json:"preserved_static,omitempty"`
	Unbanned        []string `json:"unbanned,omitempty"`
	Error           string   `json:"error,omitempty"`
}

type knockApplySummary struct {
	OK             bool                   `json:"ok"`
	Mode           string                 `json:"mode"`
	TTLHours       int                    `json:"ttl_hours"`
	ExpiresAt      *time.Time             `json:"expires_at,omitempty"`
	AddedCount     int                    `json:"added_count"`
	PreservedCount int                    `json:"preserved_count"`
	UnbannedCIDRs  []string               `json:"unbanned_cidrs,omitempty"`
	PrunedCIDRs    []string               `json:"pruned_cidrs,omitempty"`
	Results        []knockApplyItemResult `json:"results"`
}

func (s *Server) applyKnockWhitelistBatch(cfg StealthKnockConfig, client security.ClientInfo, req knockApplyRequest, sourceLabel string) knockApplySummary {
	now := time.Now().UTC()
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode != "static" {
		mode = "knock"
	}
	ttlHours := cfg.TTLHours
	if req.TTLHours != nil {
		ttlHours = *req.TTLHours
		if ttlHours < 0 {
			ttlHours = 0
		}
		if ttlHours > 8760 {
			ttlHours = 8760
		}
	}
	unban := true
	if req.Unban != nil {
		unban = *req.Unban
	}

	// Merge req.Items and req.IPs while preserving order and deduplicating
	items := make([]knockApplyItem, 0, len(req.Items)+len(req.IPs))
	for _, it := range req.Items {
		if strings.TrimSpace(it.CIDR) != "" {
			items = append(items, it)
		}
	}
	for _, rawIP := range req.IPs {
		for _, tok := range strings.FieldsFunc(rawIP, func(r rune) bool {
			return r == ',' || r == ';' || r == '\n' || r == '\r' || r == '\t' || r == ' '
		}) {
			if tok = strings.TrimSpace(tok); tok != "" {
				items = append(items, knockApplyItem{CIDR: tok, Remark: req.Remark})
			}
		}
	}
	if len(items) > knockMaxBatchItems {
		items = items[:knockMaxBatchItems]
	}

	var exp *time.Time
	if mode == "knock" && ttlHours > 0 {
		t := now.Add(time.Duration(ttlHours) * time.Hour)
		exp = &t
	}

	summary := knockApplySummary{
		Mode:      mode,
		TTLHours:  ttlHours,
		ExpiresAt: exp,
		Results:   make([]knockApplyItemResult, 0, len(items)),
	}
	if mode == "static" {
		summary.TTLHours = 0
		summary.ExpiresAt = nil
	}

	seenNorm := make(map[string]bool, len(items))
	var allUnbanned []string
	seenUnban := make(map[string]bool)
	var latestBLVer int64
	needWhitelistSync := false
	needPrune := false

	for _, it := range items {
		norm, err := validateKnockTargetCIDR(it.CIDR)
		if err != nil {
			summary.Results = append(summary.Results, knockApplyItemResult{
				Input: it.CIDR,
				OK:    false,
				Error: err.Error(),
			})
			continue
		}
		if seenNorm[norm] {
			continue
		}
		seenNorm[norm] = true

		remark := strings.TrimSpace(it.Remark)
		if remark == "" {
			remark = strings.TrimSpace(req.Remark)
		}
		if remark == "" {
			if mode == "static" {
				remark = "2FA 自助工作台（永久静态）"
			} else {
				remark = fmt.Sprintf("2FA 隐身敲门（%s）", formatKnockTTLText(ttlHours))
			}
		}
		if len(remark) > 120 {
			remark = remark[:120]
		}

		res := knockApplyItemResult{
			Input: it.CIDR,
			CIDR:  norm,
			Mode:  mode,
		}

		if mode == "static" {
			if err := s.store.AddFirewallWhitelistEx("global", norm, remark, true, "static", nil); err != nil {
				res.Error = err.Error()
				summary.Results = append(summary.Results, res)
				continue
			}
			if s.guard != nil {
				s.guard.SyncWhitelistFromFirewall("add", norm, remark)
			}
			res.OK = true
			summary.AddedCount++
			needWhitelistSync = true
		} else {
			preservedStatic, err := s.store.UpsertKnockWhitelist(norm, remark, exp)
			if err != nil {
				res.Error = err.Error()
				summary.Results = append(summary.Results, res)
				continue
			}
			res.OK = true
			res.PreservedStatic = preservedStatic
			if preservedStatic {
				summary.PreservedCount++
			} else {
				summary.AddedCount++
				needWhitelistSync = true
				needPrune = true
			}
		}

		if s.guard != nil {
			if !strings.Contains(norm, "/") {
				s.guard.ProtectAdminIP(norm)
				s.guard.ClearIPFailures(norm, "")
			}
		}

		// Optionally clear any matching blacklist entries in DB, AccessGuard, and cluster nftables
		if unban {
			removedBL, ver, _ := s.store.RemoveFirewallBlacklistMatching(norm)
			if ver > latestBLVer {
				latestBLVer = ver
			}
			for _, rem := range removedBL {
				if !seenUnban[rem] {
					seenUnban[rem] = true
					allUnbanned = append(allUnbanned, rem)
				}
				res.Unbanned = append(res.Unbanned, rem)
			}
			if s.guard != nil {
				if len(removedBL) > 0 {
					s.guard.SyncBatchUnbanFromFirewall(removedBL)
				}
				s.guard.SyncUnbanFromFirewall(norm)
			}
		}

		summary.Results = append(summary.Results, res)
	}

	if needPrune {
		if pruned, _ := s.store.PruneKnockWhitelist(cfg.MaxKeepIPs); len(pruned) > 0 {
			summary.PrunedCIDRs = pruned
		}
	}

	if needWhitelistSync || len(allUnbanned) > 0 || summary.PreservedCount > 0 {
		s.refreshGuardDynamicWhitelist()
	}
	if s.hub != nil {
		if needWhitelistSync {
			s.hub.BroadcastMeshWhitelist()
		}
		if len(allUnbanned) > 0 {
			s.hub.BroadcastBlacklistDiff(protocol.BlacklistDiffPayload{
				Version: latestBLVer,
				Remove:  allUnbanned,
			})
			// Flush immediately so rescued IPs regain connectivity across all nodes right away
			s.hub.FlushBlacklistDiff()
		}
	}

	summary.UnbannedCIDRs = allUnbanned
	summary.OK = summary.AddedCount > 0 || summary.PreservedCount > 0

	if s.guard != nil && summary.OK {
		var addedList []string
		for _, r := range summary.Results {
			if r.OK {
				addedList = append(addedList, r.CIDR)
			}
		}
		detail := fmt.Sprintf("%s成功：%s（模式:%s", sourceLabel, strings.Join(addedList, ", "), mode)
		if mode == "knock" {
			detail += "，" + formatKnockTTLText(ttlHours)
		}
		if len(allUnbanned) > 0 {
			detail += fmt.Sprintf("，已同步解封黑名单 %d 条", len(allUnbanned))
		}
		detail += "）"
		s.guard.RecordEvent(security.GuardEvent{
			IP:          client.IP,
			DeviceID:    client.DeviceID,
			DeviceLabel: client.DeviceLabel,
			UserAgent:   client.UserAgent,
			Method:      http.MethodPost,
			Path:        "/api/<stealth-knock>",
			Category:    "2fa",
			Severity:    "info",
			Action:      "allowed",
			Detail:      detail,
			CreatedAt:   now,
		})
	}
	return summary
}

type knockIPInspectResult struct {
	IP             string   `json:"ip"`
	Family         string   `json:"family"` // "v4" | "v6"
	Whitelisted    bool     `json:"whitelisted"`
	WhitelistType  string   `json:"whitelist_type,omitempty"`  // "static" | "knock" | "ddns" | "mesh"
	WhitelistMatch string   `json:"whitelist_match,omitempty"` // matched CIDR or domain
	Banned         bool     `json:"banned"`
	BanReason      string   `json:"ban_reason,omitempty"`
	SuggestedCIDRs []string `json:"suggested_cidrs"`
}

type knockSubnetInspectResult struct {
	CIDR           string `json:"cidr"`
	Family         string `json:"family"` // "v4" | "v6"
	Whitelisted    bool   `json:"whitelisted"`
	WhitelistType  string `json:"whitelist_type,omitempty"`  // "static" | "knock"
	WhitelistMatch string `json:"whitelist_match,omitempty"` // matched CIDR
	Banned         bool   `json:"banned"`
	BanReason      string `json:"ban_reason,omitempty"`
}

func buildSuggestedCIDRs(addr netip.Addr) []string {
	addr = addr.Unmap()
	if addr.Is4() {
		out := []string{addr.String()}
		if p24, err := addr.Prefix(24); err == nil {
			out = append(out, p24.Masked().String())
		}
		return out
	}
	out := []string{addr.String()}
	if p64, err := addr.Prefix(64); err == nil {
		out = append(out, p64.Masked().String())
	}
	if p56, err := addr.Prefix(56); err == nil {
		out = append(out, p56.Masked().String())
	}
	return out
}

func (s *Server) inspectIPsForKnock(rawIPs []string) []knockIPInspectResult {
	now := time.Now().UTC()
	wlRecords, _ := s.store.ListFirewallWhitelist("global")

	// Collect cluster node public IPs for mesh badge matching
	meshIPSet := make(map[string]string)
	if s.store != nil {
		if nodes, err := s.store.ListNodes(s.cfg.TenantID, ""); err == nil {
			for _, n := range nodes {
				label := strings.TrimSpace(n.Alias)
				if label == "" {
					label = n.ID
				}
				for _, cand := range []string{n.PublicIPv4, n.PublicIPv6} {
					if a, err := netip.ParseAddr(strings.TrimSpace(cand)); err == nil {
						meshIPSet[a.Unmap().String()] = label
					}
				}
			}
		}
	}

	seen := make(map[string]bool, len(rawIPs))
	results := make([]knockIPInspectResult, 0, len(rawIPs))
	for _, raw := range rawIPs {
		if len(results) >= 30 {
			break
		}
		addr, err := netip.ParseAddr(strings.Trim(strings.TrimSpace(raw), "[]"))
		if err != nil {
			continue
		}
		addr = addr.Unmap()
		if addr.IsUnspecified() || addr.IsLoopback() || addr.IsMulticast() || addr.IsLinkLocalUnicast() {
			continue
		}
		norm := addr.String()
		if seen[norm] {
			continue
		}
		seen[norm] = true

		fam := "v4"
		if addr.Is6() {
			fam = "v6"
		}
		item := knockIPInspectResult{
			IP:             norm,
			Family:         fam,
			SuggestedCIDRs: buildSuggestedCIDRs(addr),
		}

		// Check mesh nodes first
		if nodeLabel, ok := meshIPSet[norm]; ok {
			item.Whitelisted = true
			item.WhitelistType = "mesh"
			item.WhitelistMatch = nodeLabel
		}

		// Check stored global whitelist records (static / knock / ddns)
		if !item.Whitelisted {
			for _, w := range wlRecords {
				if w.Scope != "" && w.Scope != "global" {
					continue
				}
				if w.ExpiresAt != nil && !now.Before(*w.ExpiresAt) {
					continue
				}
				et := w.EntryType
				if et == "" {
					et = "static"
				}
				if et == "ddns" {
					for _, rip := range w.ResolvedIPs {
						if ra, rErr := netip.ParseAddr(strings.TrimSpace(rip)); rErr == nil && ra.Unmap() == addr {
							item.Whitelisted = true
							item.WhitelistType = "ddns"
							item.WhitelistMatch = w.CIDR
							break
						}
					}
					if item.Whitelisted {
						break
					}
					continue
				}
				if strings.Contains(w.CIDR, "/") {
					if pref, pErr := netip.ParsePrefix(strings.TrimSpace(w.CIDR)); pErr == nil && pref.Contains(addr) {
						item.Whitelisted = true
						item.WhitelistType = et
						item.WhitelistMatch = pref.Masked().String()
						break
					}
				} else if wa, aErr := netip.ParseAddr(strings.TrimSpace(w.CIDR)); aErr == nil && wa.Unmap() == addr {
					item.Whitelisted = true
					item.WhitelistType = et
					item.WhitelistMatch = norm
					break
				}
			}
		}

		// Fallback to AccessGuard in-memory whitelist
		if !item.Whitelisted && s.guard != nil && s.guard.IsWhitelisted(norm) {
			item.Whitelisted = true
			item.WhitelistType = "static"
			item.WhitelistMatch = norm
		}

		// Check blacklist status in both firewall_blacklist DB and AccessGuard
		if rec, ok := s.store.LookupFirewallBlacklistForIP(norm); ok && rec != nil {
			item.Banned = true
			reason := strings.TrimSpace(rec.Reason)
			if reason == "" {
				reason = "防火墙全局黑名单"
			}
			if rec.CIDR != norm {
				reason = fmt.Sprintf("%s（命中 %s）", reason, rec.CIDR)
			}
			item.BanReason = reason
		} else if s.guard != nil {
			if banned, reason := s.guard.InspectIPBan(norm); banned {
				item.Banned = true
				item.BanReason = reason
			}
		}

		results = append(results, item)
	}
	return results
}

func (s *Server) inspectSubnetsForKnock(rawCIDRs []string) map[string]knockSubnetInspectResult {
	now := time.Now().UTC()
	wlRecords, _ := s.store.ListFirewallWhitelist("global")

	out := make(map[string]knockSubnetInspectResult, len(rawCIDRs))
	for _, raw := range rawCIDRs {
		if len(out) >= 60 {
			break
		}
		pref, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil || !pref.IsValid() {
			continue
		}
		pref = pref.Masked()
		addr := pref.Addr().Unmap()
		pref = netip.PrefixFrom(addr, pref.Bits()).Masked()
		if addr.IsUnspecified() || addr.IsLoopback() || addr.IsMulticast() || addr.IsLinkLocalUnicast() {
			continue
		}
		norm := pref.String()
		if _, exists := out[norm]; exists {
			continue
		}
		fam := "v4"
		if addr.Is6() {
			fam = "v6"
		}
		res := knockSubnetInspectResult{
			CIDR:   norm,
			Family: fam,
		}

		for _, w := range wlRecords {
			if w.Scope != "" && w.Scope != "global" {
				continue
			}
			if w.ExpiresAt != nil && !now.Before(*w.ExpiresAt) {
				continue
			}
			if !strings.Contains(w.CIDR, "/") {
				continue
			}
			wPref, pErr := netip.ParsePrefix(strings.TrimSpace(w.CIDR))
			if pErr != nil || !wPref.IsValid() {
				continue
			}
			wPref = wPref.Masked()
			wAddr := wPref.Addr().Unmap()
			wPref = netip.PrefixFrom(wAddr, wPref.Bits()).Masked()
			if wAddr.Is4() != addr.Is4() {
				continue
			}
			if wPref.Bits() <= pref.Bits() && wPref.Contains(addr) {
				et := w.EntryType
				if et == "" {
					et = "static"
				}
				res.Whitelisted = true
				res.WhitelistType = et
				res.WhitelistMatch = wPref.String()
				break
			}
		}

		if rec, ok := s.store.LookupFirewallBlacklistForIP(addr.String()); ok && rec != nil && strings.Contains(rec.CIDR, "/") {
			if bPref, bErr := netip.ParsePrefix(strings.TrimSpace(rec.CIDR)); bErr == nil && bPref.IsValid() {
				bPref = bPref.Masked()
				bAddr := bPref.Addr().Unmap()
				bPref = netip.PrefixFrom(bAddr, bPref.Bits()).Masked()
				if bAddr.Is4() == addr.Is4() && bPref.Bits() <= pref.Bits() && bPref.Contains(addr) {
					res.Banned = true
					reason := strings.TrimSpace(rec.Reason)
					if reason == "" {
						reason = "防火墙全局黑名单"
					}
					if bPref.String() != norm {
						reason = fmt.Sprintf("%s（命中 %s）", reason, bPref.String())
					}
					res.BanReason = reason
				}
			}
		}

		out[norm] = res
	}
	return out
}

func (s *Server) handleKnockSessionAPI(w http.ResponseWriter, r *http.Request, cfg StealthKnockConfig, action string) bool {
	if r.Method != http.MethodPost {
		return false
	}
	token := strings.TrimSpace(r.Header.Get("X-Knock-Token"))
	if token == "" {
		return false
	}
	client := s.guard.ExtractClient(r)

	switch action {
	case "inspect":
		if _, ok := s.validateAndTouchKnockSession(token); !ok {
			return false
		}
		var req struct {
			IPs   []string `json:"ips"`
			CIDRs []string `json:"cidrs"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid json"})
			return true
		}
		results := s.inspectIPsForKnock(req.IPs)
		subnetTargets := make([]string, 0, len(results)*2+len(req.CIDRs))
		for _, it := range results {
			for _, sc := range it.SuggestedCIDRs {
				if strings.Contains(sc, "/") {
					subnetTargets = append(subnetTargets, sc)
				}
			}
		}
		subnetTargets = append(subnetTargets, req.CIDRs...)
		subnets := s.inspectSubnetsForKnock(subnetTargets)
		w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":      true,
			"items":   results,
			"subnets": subnets,
		})
		return true

	case "apply":
		if _, ok := s.validateAndTouchKnockSession(token); !ok {
			return false
		}
		var req knockApplyRequest
		if err := json.NewDecoder(io.LimitReader(r.Body, 32*1024)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "请求参数格式错误"})
			return true
		}
		if len(req.Items) == 0 && len(req.IPs) == 0 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "请至少选择或输入一个 IP/CIDR"})
			return true
		}
		summary := s.applyKnockWhitelistBatch(cfg, client, req, "2FA 自助工作台加白")
		w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
		writeJSON(w, http.StatusOK, summary)
		return true

	case "revoke":
		if !s.revokeKnockSession(token) {
			return false
		}
		w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		return true

	default:
		return false
	}
}

func isAutoKnockRequest(r *http.Request) bool {
	q := r.URL.Query()
	if q.Get("ui") == "1" || strings.EqualFold(q.Get("ui"), "true") {
		return false
	}
	if r.Method == http.MethodPost {
		return true
	}
	if v := strings.ToLower(strings.TrimSpace(q.Get("auto"))); v == "1" || v == "true" || v == "yes" {
		return true
	}
	if strings.EqualFold(strings.TrimSpace(q.Get("mode")), "auto") {
		return true
	}
	if strings.TrimSpace(q.Get("ips")) != "" || strings.TrimSpace(q.Get("ip")) != "" {
		return true
	}
	accept := strings.ToLower(r.Header.Get("Accept"))
	if strings.Contains(accept, "application/json") || strings.Contains(accept, "text/plain") {
		return true
	}
	// Scripts (curl/wget/python/shortcuts) normally send "*/*" or empty Accept rather than "text/html".
	if !strings.Contains(accept, "text/html") {
		return true
	}
	return false
}

func parseAutoKnockRequest(r *http.Request, defaultIP string) knockApplyRequest {
	req := knockApplyRequest{}
	if r.Method == http.MethodPost && r.Body != nil {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 32*1024))
		if len(strings.TrimSpace(string(body))) > 0 {
			_ = json.Unmarshal(body, &req)
		}
	}
	q := r.URL.Query()
	if rawIPs := strings.TrimSpace(q.Get("ips")); rawIPs != "" {
		req.IPs = append(req.IPs, rawIPs)
	}
	if rawIP := strings.TrimSpace(q.Get("ip")); rawIP != "" {
		req.IPs = append(req.IPs, rawIP)
	}
	if m := strings.TrimSpace(q.Get("mode")); m != "" && req.Mode == "" && !strings.EqualFold(m, "auto") {
		req.Mode = m
	}
	if ttlRaw := strings.TrimSpace(q.Get("ttl_hours")); ttlRaw != "" && req.TTLHours == nil {
		if n, err := strconv.Atoi(ttlRaw); err == nil {
			req.TTLHours = &n
		}
	}
	if rem := strings.TrimSpace(q.Get("remark")); rem != "" && req.Remark == "" {
		req.Remark = rem
	}
	if ub := strings.ToLower(strings.TrimSpace(q.Get("unban"))); ub != "" && req.Unban == nil {
		val := !(ub == "0" || ub == "false" || ub == "no")
		req.Unban = &val
	}
	if len(req.Items) == 0 && len(req.IPs) == 0 && strings.TrimSpace(defaultIP) != "" {
		req.IPs = []string{defaultIP}
	}
	return req
}

// tryHandleStealthKnock checks whether the incoming request is a valid zero-oracle 2FA stealth knock
// at /api/<slug>/<6-digit-totp> or an active workbench session call at /api/<slug>/_session/<action>.
//
// Security invariant: on ANY mismatch (wrong slug, invalid/expired/replayed TOTP, disabled feature,
// locked banned IP, invalid session token, or tripped global circuit breaker), this function writes
// NOTHING and returns false so the request falls straight through to the normal AccessGuard /
// strict-whitelist / 404 path — completely indistinguishable from a non-existent endpoint or normal block.
func (s *Server) tryHandleStealthKnock(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		return false
	}
	if !strings.HasPrefix(r.URL.Path, "/api/") {
		return false
	}
	cfg := s.loadStealthKnockConfig()
	if !cfg.Enabled || cfg.PathSlug == "" {
		return false
	}

	s.rtMu.RLock()
	totpOn := s.cfg.Web.TOTPEnabled
	totpSecret := strings.TrimSpace(s.cfg.Web.TOTPSecret)
	s.rtMu.RUnlock()
	if !totpOn || totpSecret == "" {
		return false
	}

	prefix := "/api/" + cfg.PathSlug + "/"
	if !strings.HasPrefix(r.URL.Path, prefix) {
		return false
	}
	tail := strings.TrimPrefix(r.URL.Path, prefix)
	if s.guard == nil || s.store == nil {
		return false
	}

	// Sub-route: active self-service workbench session APIs (/api/<slug>/_session/<action>)
	if strings.HasPrefix(tail, "_session/") {
		action := strings.TrimPrefix(tail, "_session/")
		return s.handleKnockSessionAPI(w, r, cfg, action)
	}

	// Main knock entry: /api/<slug>/<6-digit-code>
	code := tail
	if strings.Contains(code, "/") || !isSixDigits(code) {
		return false
	}

	client := s.guard.ExtractClient(r)
	if client.IP == "" {
		return false
	}
	// Never let link-preview crawlers (e.g. TelegramBot) consume one-time 2FA codes or whitelist their own IPs
	if isLinkPreviewBot(client.UserAgent) {
		return false
	}

	isBanned := s.guard.IsBanned(client)
	if isBanned && !cfg.AllowBanned {
		return false
	}

	now := time.Now().UTC()
	s.knockMu.Lock()
	if isBanned && s.isBannedIPKnockLockedLocked(client.IP, now) {
		s.knockMu.Unlock()
		return false
	}
	if now.Before(s.knockCooldownUntil) {
		s.knockMu.Unlock()
		return false
	}
	// Prune expired replay entries
	for k, exp := range s.knockUsedCodes {
		if now.After(exp) {
			delete(s.knockUsedCodes, k)
		}
	}
	if exp, used := s.knockUsedCodes[code]; used && now.Before(exp) {
		s.recordKnockGlobalFailLocked(now)
		if isBanned {
			s.recordBannedIPKnockFailLocked(client.IP, now)
		}
		s.knockMu.Unlock()
		s.guard.RecordFailure(client, "2fa", r.Method, "/api/<stealth-knock>", "2FA 隐身敲门验证码重复使用")
		return false
	}
	s.knockMu.Unlock()

	if !security.VerifyTOTPPastAndCurrent(totpSecret, code, now) {
		s.knockMu.Lock()
		s.recordKnockGlobalFailLocked(now)
		bannedLocked := false
		if isBanned {
			bannedLocked = s.recordBannedIPKnockFailLocked(client.IP, now)
		}
		s.knockMu.Unlock()
		detail := "2FA 隐身敲门验证码错误"
		if bannedLocked {
			detail = "黑名单 IP 2FA 隐身敲门连续失败，已触发 30 分钟单 IP 严格冷却"
		}
		s.guard.RecordFailure(client, "2fa", r.Method, "/api/<stealth-knock>", detail)
		return false
	}

	// Mark code as one-time used before performing side effects (re-checking under lock to prevent concurrent replay)
	s.knockMu.Lock()
	if s.knockUsedCodes == nil {
		s.knockUsedCodes = make(map[string]time.Time)
	}
	if exp, used := s.knockUsedCodes[code]; used && now.Before(exp) {
		s.recordKnockGlobalFailLocked(now)
		if isBanned {
			s.recordBannedIPKnockFailLocked(client.IP, now)
		}
		s.knockMu.Unlock()
		s.guard.RecordFailure(client, "2fa", r.Method, "/api/<stealth-knock>", "2FA 隐身敲门验证码并发重复使用")
		return false
	}
	s.knockUsedCodes[code] = now.Add(knockReplayWindow)
	if isBanned {
		s.clearBannedIPKnockFailLocked(client.IP)
	}
	s.knockMu.Unlock()

	s.guard.ClearIPFailures(client.IP, "2fa")

	// Track A: Automated script / curl / POST / ?auto=1 / ?ips=... -> apply directly & return plain text or JSON
	if isAutoKnockRequest(r) {
		applyReq := parseAutoKnockRequest(r, client.IP)
		summary := s.applyKnockWhitelistBatch(cfg, client, applyReq, "2FA 隐身敲门")

		w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
		if strings.Contains(strings.ToLower(r.Header.Get("Accept")), "application/json") || r.Method == http.MethodPost {
			resp := map[string]any{
				"ok":               summary.OK,
				"ip":               client.IP,
				"mode":             summary.Mode,
				"ttl_hours":        summary.TTLHours,
				"expires_at":       summary.ExpiresAt,
				"added_count":      summary.AddedCount,
				"preserved_count":  summary.PreservedCount,
				"preserved_static": len(summary.Results) == 1 && summary.Results[0].PreservedStatic,
				"unbanned_cidrs":   summary.UnbannedCIDRs,
				"pruned_cidrs":     summary.PrunedCIDRs,
				"results":          summary.Results,
			}
			writeJSON(w, http.StatusOK, resp)
			return true
		}

		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		if len(summary.Results) == 1 && summary.Results[0].OK {
			r0 := summary.Results[0]
			extra := ""
			if len(summary.UnbannedCIDRs) > 0 {
				extra = fmt.Sprintf("（同时已自动解封黑名单：%s）", strings.Join(summary.UnbannedCIDRs, ", "))
			}
			if r0.PreservedStatic {
				_, _ = fmt.Fprintf(w, "OK · 当前 IP %s 已在永久静态白名单中（已保留永久有效，未被覆盖为临时记录）%s。\n", r0.CIDR, extra)
			} else if summary.Mode == "static" {
				_, _ = fmt.Fprintf(w, "OK · 已将 %s 加入永久静态白名单，全网防火墙已同步放行%s。\n", r0.CIDR, extra)
			} else {
				_, _ = fmt.Fprintf(w, "OK · 已将 %s 加入全集群白名单（%s），全网防火墙已同步放行%s。\n", r0.CIDR, formatKnockTTLText(summary.TTLHours), extra)
			}
			return true
		}
		var okList, errList []string
		for _, item := range summary.Results {
			if item.OK {
				if item.PreservedStatic {
					okList = append(okList, item.CIDR+"(保留永久)")
				} else {
					okList = append(okList, item.CIDR)
				}
			} else {
				errList = append(errList, fmt.Sprintf("%s(%s)", item.Input, item.Error))
			}
		}
		if len(okList) > 0 {
			_, _ = fmt.Fprintf(w, "OK · 已处理 %d 项：%s（%s）\n", len(okList), strings.Join(okList, ", "), formatKnockTTLText(summary.TTLHours))
		}
		if len(summary.UnbannedCIDRs) > 0 {
			_, _ = fmt.Fprintf(w, "UNBANNED · 已同步解封黑名单：%s\n", strings.Join(summary.UnbannedCIDRs, ", "))
		}
		if len(errList) > 0 {
			_, _ = fmt.Fprintf(w, "SKIPPED · %s\n", strings.Join(errList, "; "))
		}
		return true
	}

	// Track B: Interactive browser session -> mint short-lived session token and serve self-service IP scanner workbench
	s.knockMu.Lock()
	sess, err := s.createKnockSessionLocked(client, isBanned, now)
	s.knockMu.Unlock()
	if err != nil {
		return false
	}

	detail := "2FA 隐身敲门通过，已打开自助 IP 扫描加白工作台"
	if isBanned {
		detail = "黑名单 IP 通过 2FA 隐身敲门自救校验，已打开自助加白工作台"
	}
	s.guard.RecordEvent(security.GuardEvent{
		IP:          client.IP,
		DeviceID:    client.DeviceID,
		DeviceLabel: client.DeviceLabel,
		UserAgent:   client.UserAgent,
		Method:      r.Method,
		Path:        "/api/<stealth-knock>",
		Category:    "2fa",
		Severity:    "info",
		Action:      "allowed",
		Detail:      detail,
		CreatedAt:   now,
	})

	s.serveKnockWorkbenchHTML(w, r, cfg, sess, client)
	return true
}
