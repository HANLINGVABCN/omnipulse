package master

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"time"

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
)

// StealthKnockConfig controls the zero-oracle 2FA dynamic whitelist knock endpoint.
type StealthKnockConfig struct {
	Enabled    bool   `json:"enabled"`
	PathSlug   string `json:"path_slug"`    // /api/<path_slug>/<6-digit-totp>
	TTLHours   int    `json:"ttl_hours"`    // 0 = permanent, default 24
	MaxKeepIPs int    `json:"max_keep_ips"` // default 1 (1..10)
}

func defaultStealthKnockConfig() StealthKnockConfig {
	return StealthKnockConfig{
		Enabled:    false,
		PathSlug:   "knock",
		TTLHours:   24,
		MaxKeepIPs: 1,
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
		cfg.MaxKeepIPs = 1
	}
	if cfg.MaxKeepIPs > 10 {
		cfg.MaxKeepIPs = 10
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

// refreshGuardDynamicWhitelist syncs all active DDNS-resolved IPs and non-expired 2FA knock IPs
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
			Enabled    *bool  `json:"enabled"`
			PathSlug   string `json:"path_slug"`
			TTLHours   *int   `json:"ttl_hours"`
			MaxKeepIPs *int   `json:"max_keep_ips"`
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
			if mk < 1 || mk > 10 {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "同时保留的动态 IP 数量需在 1～10 之间"})
				return
			}
			cfg.MaxKeepIPs = mk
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

func formatKnockTTLText(ttlHours int) string {
	if ttlHours <= 0 {
		return "永久有效"
	}
	if ttlHours%24 == 0 {
		return fmt.Sprintf("%d 天（%d 小时）", ttlHours/24, ttlHours)
	}
	return fmt.Sprintf("%d 小时", ttlHours)
}

// tryHandleStealthKnock checks whether the incoming request is a valid zero-oracle 2FA stealth knock
// at /api/<slug>/<6-digit-totp>.
//
// Security invariant: on ANY mismatch (wrong slug, invalid/expired/replayed TOTP, disabled feature,
// banned IP, or tripped global circuit breaker), this function writes NOTHING and returns false so
// the request falls straight through to the normal AccessGuard / strict-whitelist / 404 path —
// completely indistinguishable from a non-existent endpoint or normal block.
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

	// Exact match: /api/<slug>/<6-digit-code>
	prefix := "/api/" + cfg.PathSlug + "/"
	if !strings.HasPrefix(r.URL.Path, prefix) {
		return false
	}
	code := strings.TrimPrefix(r.URL.Path, prefix)
	if strings.Contains(code, "/") || !isSixDigits(code) {
		return false
	}

	if s.guard == nil || s.store == nil {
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
	// Blacklisted IPs/devices can NEVER knock
	if s.guard.IsBanned(client) {
		return false
	}

	now := time.Now().UTC()
	s.knockMu.Lock()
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
		s.knockMu.Unlock()
		s.guard.RecordFailure(client, "2fa", r.Method, "/api/<stealth-knock>", "2FA 隐身敲门验证码重复使用")
		return false
	}
	s.knockMu.Unlock()

	if !security.VerifyTOTPPastAndCurrent(totpSecret, code, now) {
		s.knockMu.Lock()
		s.recordKnockGlobalFailLocked(now)
		s.knockMu.Unlock()
		s.guard.RecordFailure(client, "2fa", r.Method, "/api/<stealth-knock>", "2FA 隐身敲门验证码错误")
		return false
	}

	// Mark code as one-time used before performing side effects
	s.knockMu.Lock()
	if s.knockUsedCodes == nil {
		s.knockUsedCodes = make(map[string]time.Time)
	}
	s.knockUsedCodes[code] = now.Add(knockReplayWindow)
	s.knockMu.Unlock()

	s.guard.ClearIPFailures(client.IP, "2fa")
	s.guard.ProtectAdminIP(client.IP)

	var exp *time.Time
	if cfg.TTLHours > 0 {
		t := now.Add(time.Duration(cfg.TTLHours) * time.Hour)
		exp = &t
	}
	remark := fmt.Sprintf("2FA 隐身敲门（%s）", formatKnockTTLText(cfg.TTLHours))
	preservedStatic, err := s.store.UpsertKnockWhitelist(client.IP, remark, exp)
	if err != nil {
		return false
	}
	if !preservedStatic {
		_, _ = s.store.PruneKnockWhitelist(cfg.MaxKeepIPs)
		s.refreshGuardDynamicWhitelist()
		if s.hub != nil {
			s.hub.BroadcastMeshWhitelist()
		}
	}

	detail := fmt.Sprintf("2FA 隐身敲门加白成功（%s）", formatKnockTTLText(cfg.TTLHours))
	if preservedStatic {
		detail = "2FA 隐身敲门校验通过（当前 IP 已在永久静态白名单中，已保持永久有效未覆盖）"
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

	w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
	if strings.Contains(r.Header.Get("Accept"), "application/json") {
		resp := map[string]any{
			"ok":               true,
			"ip":               client.IP,
			"preserved_static": preservedStatic,
		}
		if !preservedStatic {
			resp["ttl_hours"] = cfg.TTLHours
			resp["expires_at"] = exp
		}
		writeJSON(w, http.StatusOK, resp)
		return true
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if preservedStatic {
		_, _ = fmt.Fprintf(w, "OK · 当前 IP %s 已在永久静态白名单中（已保留永久有效，未被覆盖为临时记录）。\n", client.IP)
	} else {
		_, _ = fmt.Fprintf(w, "OK · 已将 %s 加入全集群白名单（%s），全网防火墙已同步放行。\n", client.IP, formatKnockTTLText(cfg.TTLHours))
	}
	return true
}
