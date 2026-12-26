package master

import (
	"bufio"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/security"
)

// Strict Zero-Leak CSP: completely blocks external fonts, Google telemetry, or CDN scripts.
// The inline <script type="importmap"> is explicitly allowlisted by its exact SHA-256 hash.
func strictCSPHeader() string {
	b := getWebAssetBundle()
	scriptSrc := "'self'"
	if b != nil && b.importMapHash != "" {
		scriptSrc = "'self' 'sha256-" + b.importMapHash + "'"
	}
	return "default-src 'self'; script-src " + scriptSrc + "; worker-src 'self'; manifest-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self' ws: wss:; frame-src 'self'; frame-ancestors 'self'; base-uri 'self';"
}

const embedCSP = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; media-src 'self' data: blob:; font-src 'self' data:; connect-src 'self' ws: wss:; frame-src 'self'; frame-ancestors 'self'; base-uri 'self';"
const oauthCSP = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self'; form-action 'self' https: http://127.0.0.1:* http://localhost:*; frame-ancestors 'none'; base-uri 'self';"

const (
	sessionTTL           = security.DefaultSessionTTL
	sessionRenewInterval = security.SessionRenewInterval
	sessionRenewHeader   = "X-OmniPulse-Session-Token"
)

func (s *Server) allProtectedCIDRs() []string {
	out := append([]string(nil), s.cfg.Firewall.ProtectedCIDRs...)
	if s.guard != nil {
		out = append(out, s.guard.ProtectedCIDRs()...)
	}
	return out
}

func (s *Server) currentSessionEpoch() int64 {
	s.rtMu.RLock()
	defer s.rtMu.RUnlock()
	return s.cfg.Web.SessionEpoch
}

func (s *Server) setSessionCookie(w http.ResponseWriter, r *http.Request, tok string) {
	secure := r.TLS != nil || s.cfg.TLS.Enabled || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
	http.SetCookie(w, &http.Cookie{
		Name:     "op_session",
		Value:    tok,
		Path:     "/",
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(sessionTTL.Seconds()),
	})
}

func (s *Server) checkSameOriginWS(r *http.Request) bool {
	orig := strings.TrimSpace(r.Header.Get("Origin"))
	if orig == "" {
		return true
	}
	if !strings.Contains(orig, "://") {
		return false
	}
	rest := orig[strings.Index(orig, "://")+3:]
	if idx := strings.IndexByte(rest, '/'); idx >= 0 {
		rest = rest[:idx]
	}
	return strings.EqualFold(strings.TrimSpace(rest), strings.TrimSpace(r.Host))
}

func (s *Server) encryptSecret(plain string) string {
	if plain == "" {
		return ""
	}
	enc, err := security.EncryptString(s.sessionSecret, plain)
	if err != nil {
		return plain
	}
	return enc
}

func (s *Server) decryptSecret(stored string) string {
	if stored == "" {
		return ""
	}
	dec, err := security.DecryptString(s.sessionSecret, stored)
	if err != nil {
		return stored
	}
	return dec
}

func (s *Server) consumeTOTPCode(code string) bool {
	code = strings.TrimSpace(code)
	if code == "" {
		return false
	}
	now := time.Now().UTC()
	s.usedTOTPMu.Lock()
	defer s.usedTOTPMu.Unlock()
	for k, exp := range s.usedTOTP {
		if now.After(exp) {
			delete(s.usedTOTP, k)
		}
	}
	if _, used := s.usedTOTP[code]; used {
		return false
	}
	s.usedTOTP[code] = now.Add(95 * time.Second)
	return true
}

func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/embed/") {
			w.Header().Set("Content-Security-Policy", embedCSP)
		} else if isMCPOAuthAuthorizePath(r.URL.Path) {
			w.Header().Set("Content-Security-Policy", oauthCSP)
		} else {
			w.Header().Set("Content-Security-Policy", strictCSPHeader())
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "SAMEORIGIN")
		w.Header().Set("Referrer-Policy", "no-referrer")
		if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
			w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}

		// Global Access Guard: IP/CIDR & Device blacklist + Strict Whitelist + bad-UA, scanner/trap, CC flood, and 404 enum defense
		if s.guard != nil && r.URL.Path != "/ws/agent" && r.URL.Path != "/healthz" && !s.isValidMeshWSSPath(r.URL.Path) {
			if s.tryHandleStealthKnock(w, r) {
				return
			}
			allowed, _, client := s.guard.CheckRequest(r)
			if !allowed {
				s.rejectBlockedRequest(w, r)
				return
			}
			authed := s.isRequestAuthenticated(r)
			if !authed && !s.guard.IsWhitelisted(client.IP) {
				isWebDAV := isWebDAVPath(r.URL.Path)
				isPublicMCP := isPublicMCPPath(r.URL.Path)
				allowEmptyUA := isWebDAV || isPublicMCP || strings.HasPrefix(r.URL.Path, "/install/") || strings.HasPrefix(r.URL.Path, "/dl/")
				if isBadUA, uaReason := s.guard.CheckBadUserAgent(client.UserAgent, allowEmptyUA); isBadUA {
					s.guard.RecordFailure(client, "bad_ua", r.Method, r.URL.Path, uaReason)
					s.rejectBlockedRequest(w, r)
					return
				}
				if isScan, sig := s.guard.CheckScannerPath(r.URL.Path, r.URL.RawQuery); isScan {
					s.guard.RecordFailure(client, "scanner", r.Method, r.URL.Path, sig)
					s.rejectBlockedRequest(w, r)
					return
				}
				if !isWebDAV {
					if flooded, _ := s.guard.CheckFlood(client, r.Method, r.URL.Path); flooded {
						s.rejectBlockedRequest(w, r)
						return
					}
				}
				sw := &guardStatusWriter{ResponseWriter: w, status: http.StatusOK}
				s.mux.ServeHTTP(sw, r)
				if !isWebDAV && sw.status == http.StatusNotFound && !isBenignStaticPath(r.URL.Path) {
					s.guard.RecordFailure(client, "notfound", r.Method, r.URL.Path, "未授权高频 404 路径探测")
				}
				return
			}
		}
		s.mux.ServeHTTP(w, r)
	})
}

type guardStatusWriter struct {
	http.ResponseWriter
	status int
}

func (w *guardStatusWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

func (w *guardStatusWriter) Flush() {
	if fl, ok := w.ResponseWriter.(http.Flusher); ok {
		fl.Flush()
	}
}

func (w *guardStatusWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hj, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("hijack not supported")
	}
	return hj.Hijack()
}

func (w *guardStatusWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func isWebDAVPath(p string) bool {
	low := strings.ToLower(p)
	return strings.Contains(low, "/webdav/") || strings.HasSuffix(low, "/webdav")
}

func isBenignStaticPath(p string) bool {
	low := strings.ToLower(p)
	return low == "/favicon.ico" || low == "/robots.txt" || low == "/apple-touch-icon.png" ||
		low == "/manifest.webmanifest" || low == "/sw.js" ||
		strings.HasPrefix(low, "/icons/") ||
		strings.HasPrefix(low, "/css/") || strings.HasPrefix(low, "/js/")
}

func (s *Server) requireWebEnabled(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.IsWebEnabled() {
			http.NotFound(w, r)
			return
		}
		next(w, r)
	}
}

type authCandidate struct {
	token  string
	source string // "bearer" | "cookie" | "query"
}

type adminAuthResult struct {
	user                string
	authenticated       bool
	isSessionToken      bool
	expiresAt           time.Time
	source              string
	staleBearerFallback bool
	hasCookie           bool
}

func (s *Server) extractAuthCandidates(r *http.Request) ([]authCandidate, bool) {
	var cands []authCandidate
	seen := make(map[string]struct{}, 3)
	add := func(tok, src string) {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			return
		}
		if _, dup := seen[tok]; dup {
			return
		}
		seen[tok] = struct{}{}
		cands = append(cands, authCandidate{token: tok, source: src})
	}
	auth := r.Header.Get("Authorization")
	if strings.HasPrefix(auth, "Bearer ") {
		add(strings.TrimPrefix(auth, "Bearer "), "bearer")
	}
	hasCookie := false
	if c, err := r.Cookie("op_session"); err == nil && strings.TrimSpace(c.Value) != "" {
		hasCookie = true
		add(c.Value, "cookie")
	}
	add(r.URL.Query().Get("token"), "query")
	return cands, hasCookie
}

func (s *Server) extractAuthToken(r *http.Request) string {
	cands, _ := s.extractAuthCandidates(r)
	if len(cands) == 0 {
		return ""
	}
	return cands[0].token
}

func (s *Server) authenticateAdmin(r *http.Request) adminAuthResult {
	cands, hasCookie := s.extractAuthCandidates(r)
	if len(cands) == 0 {
		return adminAuthResult{hasCookie: hasCookie}
	}
	epoch := s.currentSessionEpoch()
	hasBearer := false
	for _, c := range cands {
		if c.source == "bearer" {
			hasBearer = true
		}
		if user, exp, ok := security.VerifySessionTokenEpochWithExpiry(s.sessionSecret, c.token, epoch); ok {
			if s.guard != nil {
				s.guard.ProtectAdminIP(s.guard.ExtractClient(r).IP)
			}
			return adminAuthResult{
				user:                user,
				authenticated:       true,
				isSessionToken:      true,
				expiresAt:           exp,
				source:              c.source,
				staleBearerFallback: hasBearer && c.source != "bearer",
				hasCookie:           hasCookie,
			}
		}
	}
	s.rtMu.RLock()
	hasPass := s.cfg.Web.PasswordHash != ""
	staticTok := s.cfg.Auth.WebToken
	wantUser := s.cfg.Web.Username
	s.rtMu.RUnlock()
	if !hasPass && staticTok != "" {
		for _, c := range cands {
			if subtle.ConstantTimeCompare([]byte(c.token), []byte(staticTok)) == 1 {
				if s.guard != nil {
					s.guard.ProtectAdminIP(s.guard.ExtractClient(r).IP)
				}
				if strings.TrimSpace(wantUser) == "" {
					wantUser = "admin"
				}
				return adminAuthResult{
					user:          wantUser,
					authenticated: true,
					source:        c.source,
					hasCookie:     hasCookie,
				}
			}
		}
	}
	return adminAuthResult{hasCookie: hasCookie}
}

func (s *Server) maybeRenewSession(w http.ResponseWriter, r *http.Request, auth adminAuthResult) string {
	if !auth.authenticated || !auth.isSessionToken {
		return ""
	}
	remaining := time.Until(auth.expiresAt)
	needRenew := auth.staleBearerFallback || !auth.hasCookie || remaining <= sessionTTL-sessionRenewInterval
	if !needRenew {
		return ""
	}
	epoch := s.currentSessionEpoch()
	newTok := security.IssueSessionTokenEpoch(s.sessionSecret, auth.user, sessionTTL, epoch)
	s.setSessionCookie(w, r, newTok)
	w.Header().Set(sessionRenewHeader, newTok)
	if w.Header().Get("Cache-Control") == "" {
		w.Header().Set("Cache-Control", "no-store")
	}
	return newTok
}

func (s *Server) authenticatedAdminUser(r *http.Request) (string, bool) {
	res := s.authenticateAdmin(r)
	return res.user, res.authenticated
}

func (s *Server) isRequestAuthenticated(r *http.Request) bool {
	_, ok := s.authenticatedAdminUser(r)
	return ok
}

func (s *Server) requireAPIAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		auth := s.authenticateAdmin(r)
		if auth.authenticated {
			s.maybeRenewSession(w, r, auth)
			next(w, r)
			return
		}
		if s.guard != nil {
			client := s.guard.ExtractClient(r)
			s.guard.RecordFailure(client, "api", r.Method, r.URL.Path, "未授权访问受保护接口")
		}
		http.Error(w, "401 Unauthorized", http.StatusUnauthorized)
	}
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		TOTPCode string `json:"totp_code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}

	var client security.ClientInfo
	if s.guard != nil {
		client = s.guard.ExtractClient(r)
	}

	s.rtMu.RLock()
	wantUser := s.cfg.Web.Username
	passHash := s.cfg.Web.PasswordHash
	staticTok := s.cfg.Auth.WebToken
	totpOn := s.cfg.Web.TOTPEnabled
	totpSec := s.cfg.Web.TOTPSecret
	epoch := s.cfg.Web.SessionEpoch
	recHashes := append([]string(nil), s.cfg.Web.RecoveryHashes...)
	s.rtMu.RUnlock()

	userMatch := subtle.ConstantTimeCompare([]byte(strings.TrimSpace(req.Username)), []byte(wantUser)) == 1
	passOK := false
	if passHash != "" {
		passOK = userMatch && security.VerifyPassword(passHash, req.Password)
	} else if staticTok != "" {
		passOK = subtle.ConstantTimeCompare([]byte(req.Password), []byte(staticTok)) == 1
	}

	if !passOK {
		if s.guard != nil {
			banned, reason := s.guard.RecordFailure(client, "login", r.Method, r.URL.Path, "登录账号或密码错误（尝试账号: "+strings.TrimSpace(req.Username)+"）")
			if banned {
				writeJSON(w, http.StatusForbidden, map[string]any{"error": "登录失败次数过多，已触发自动封禁：" + reason, "banned": true})
				return
			}
		}
		http.Error(w, "401 Invalid credentials", http.StatusUnauthorized)
		return
	}

	if totpOn && totpSec != "" {
		code := strings.TrimSpace(req.TOTPCode)
		if code == "" {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"totp_required": true, "error": "需要输入 2FA 验证码"})
			return
		}
		ok2fa := security.VerifyTOTP(totpSec, code, time.Now().UTC()) && s.consumeTOTPCode(code)
		if !ok2fa {
			for _, rh := range recHashes {
				if security.VerifyPassword(rh, code) {
					s.rtMu.Lock()
					for curIdx, curHash := range s.cfg.Web.RecoveryHashes {
						if curHash == rh {
							s.cfg.Web.RecoveryHashes = append(s.cfg.Web.RecoveryHashes[:curIdx], s.cfg.Web.RecoveryHashes[curIdx+1:]...)
							s.persistConfigLocked()
							ok2fa = true
							break
						}
					}
					s.rtMu.Unlock()
					break
				}
			}
		}
		if !ok2fa {
			if s.guard != nil {
				banned, reason := s.guard.RecordFailure(client, "2fa", r.Method, r.URL.Path, "2FA 动态码错误或重复使用")
				if banned {
					writeJSON(w, http.StatusForbidden, map[string]any{"error": "2FA 验证失败过多，已触发自动封禁：" + reason, "banned": true})
					return
				}
			}
			writeJSON(w, http.StatusUnauthorized, map[string]any{"totp_required": true, "error": "2FA 验证码错误或已使用"})
			return
		}
	}

	if s.guard != nil {
		s.guard.ClearIPFailures(client.IP, "login")
		s.guard.ClearIPFailures(client.IP, "2fa")
		s.guard.ProtectAdminIP(client.IP)
		s.guard.RecordEvent(security.GuardEvent{
			IP: client.IP, DeviceID: client.DeviceID, DeviceLabel: client.DeviceLabel, UserAgent: client.UserAgent,
			Method: r.Method, Path: r.URL.Path, Category: "login", Severity: "info", Action: "allowed",
			Detail: "管理员 " + wantUser + " 登录成功",
		})
	}

	tok := security.IssueSessionTokenEpoch(s.sessionSecret, wantUser, sessionTTL, epoch)
	s.setSessionCookie(w, r, tok)
	writeJSON(w, http.StatusOK, map[string]any{
		"token":        tok,
		"username":     wantUser,
		"totp_enabled": totpOn,
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	secure := r.TLS != nil || s.cfg.TLS.Enabled || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
	http.SetCookie(w, &http.Cookie{Name: "op_session", Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: secure, SameSite: http.SameSiteLaxMode})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleAuthStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	auth := s.authenticateAdmin(r)
	if !auth.authenticated {
		writeJSON(w, http.StatusOK, map[string]any{
			"authenticated": false,
			"totp_enabled":  false,
		})
		return
	}
	renewed := s.maybeRenewSession(w, r, auth)
	s.rtMu.RLock()
	totpOn := s.cfg.Web.TOTPEnabled
	user := s.cfg.Web.Username
	s.rtMu.RUnlock()
	resp := map[string]any{
		"authenticated": true,
		"username":      user,
		"totp_enabled":  totpOn,
	}
	if renewed != "" {
		resp["token"] = renewed
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) refreshGuardDynamicNodeIPs() {
	if s.guard == nil || s.store == nil {
		return
	}
	seen := make(map[string]struct{})
	ips := make([]string, 0, 16)
	addIP := func(raw string) {
		ip := canonicalIP(raw)
		if ip == "" {
			return
		}
		if _, ok := seen[ip]; ok {
			return
		}
		seen[ip] = struct{}{}
		ips = append(ips, ip)
	}
	if nodes, err := s.store.ListNodes(s.cfg.TenantID, ""); err == nil {
		for _, n := range nodes {
			addIP(n.PublicIPv4)
			addIP(n.PublicIPv6)
			for _, dip := range n.DetectedIPs {
				addIP(dip)
			}
		}
	}
	if meshList, err := s.store.ListMeshNodes(); err == nil {
		for _, m := range meshList {
			addIP(m.MeshIP)
		}
	}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok && ipn.IP != nil && !ipn.IP.IsLoopback() && !ipn.IP.IsUnspecified() {
				addIP(ipn.IP.String())
			}
		}
	}
	s.guard.SetDynamicNodeIPs(ips)
}

func (s *Server) refreshGuardFirewallMemory() {
	if s.guard == nil || s.store == nil {
		return
	}
	if purged, err := s.store.PurgeOrphanFirewallGuardBans(); err == nil && purged > 0 {
		_ = s.guard.Reload()
	}
	fwBL, _, err := s.store.ListFirewallBlacklist(true)
	if err != nil {
		return
	}
	cidrs := make([]string, 0, len(fwBL))
	for _, b := range fwBL {
		cidrs = append(cidrs, b.CIDR)
	}
	s.guard.SetFirewallMemoryBlacklist(cidrs)
}

func (s *Server) isBehindTrustedProxy(r *http.Request) bool {
	if s.guard == nil || r == nil || !s.guard.IsTrustedRemote(r.RemoteAddr) {
		return false
	}
	return strings.TrimSpace(r.Header.Get("CF-Connecting-IP")) != "" ||
		strings.TrimSpace(r.Header.Get("CF-Ray")) != "" ||
		strings.TrimSpace(r.Header.Get("X-Forwarded-For")) != "" ||
		strings.TrimSpace(r.Header.Get("X-Real-IP")) != ""
}

// rejectBlockedRequest exposes ZERO diagnostic details to blocked visitors:
// - Direct connections: hijacks and immediately closes the TCP socket (Nginx 444 style: browser cannot load page).
// - Behind Cloudflare Tunnel / reverse proxy: returns an empty 0-byte 403 (no text leak, no Cloudflare 502 retry storm).
func (s *Server) rejectBlockedRequest(w http.ResponseWriter, r *http.Request) {
	if !s.isBehindTrustedProxy(r) {
		if hj, ok := w.(http.Hijacker); ok {
			if conn, _, err := hj.Hijack(); err == nil && conn != nil {
				_ = conn.Close()
				return
			}
		}
	}
	w.Header().Del("Content-Type")
	w.Header().Set("Content-Length", "0")
	w.WriteHeader(http.StatusForbidden)
}

func (s *Server) initialSyncSecurityAndFirewall() {
	if s.guard == nil || s.store == nil {
		return
	}
	s.store.NormalizeFirewallBlacklistReasons()
	_, _ = s.store.SyncGuardBansPermanentFromFirewall()
	_ = s.store.PurgeBulkFirewallGuardBans()
	_, _ = s.store.PurgeOrphanFirewallGuardBans()
	s.refreshGuardDynamicNodeIPs()
	if fwWL, err := s.store.ListFirewallWhitelist(""); err == nil {
		for _, w := range fwWL {
			if (w.Scope == "global" || w.Scope == "") && (w.EntryType == "" || w.EntryType == "static") {
				s.guard.SyncWhitelistFromFirewallNoReload("add", w.CIDR, w.Remark)
			}
		}
	}
	s.refreshGuardDynamicWhitelist()
	if secWL, err := s.store.ListGuardWhitelist(); err == nil {
		for _, w := range secWL {
			_ = s.store.AddFirewallWhitelist("global", w.CIDR, w.Remark, true)
		}
	}
	_ = s.guard.Reload()
	if fwBL, _, err := s.store.ListFirewallBlacklist(true); err == nil {
		cidrs := make([]string, 0, len(fwBL))
		mirrored := 0
		for _, b := range fwBL {
			cidrs = append(cidrs, b.CIDR)
			if strings.HasPrefix(b.Reason, "feed:") || b.Reason == "batch_import" || mirrored >= 200 {
				continue
			}
			ttlMin := 0
			perm := b.ExpiresAt == nil
			if b.ExpiresAt != nil {
				rem := int(time.Until(*b.ExpiresAt).Minutes())
				if rem <= 0 {
					continue
				}
				ttlMin = rem
			}
			s.guard.SyncBanFromFirewallNoReload(b.CIDR, b.Reason, ttlMin, perm)
			mirrored++
		}
		s.guard.SetFirewallMemoryBlacklist(cidrs)
		if mirrored > 0 {
			_ = s.guard.Reload()
		}
	}
	// One-time upgrade sync: if security_guard_policy has never explicitly saved `strict_whitelist`
	// and the Master host node already has Firewall Strict Whitelist ON (with a non-empty whitelist),
	// automatically enable Web Guard Strict Whitelist so Cloudflare Tunnel / reverse proxy is protected too.
	if rawPol, ok, _ := s.store.GetKV("security_guard_policy"); !ok || !strings.Contains(rawPol, `"strict_whitelist"`) {
		if secWL, err := s.store.ListGuardWhitelist(); err == nil && len(secWL) > 0 {
			if policies, err := s.store.ListFirewallPolicies(); err == nil {
				for _, fp := range policies {
					if fp.TakeoverEnabled && fp.StrictWhitelist && s.isMasterHostNode(fp.NodeID) {
						pol := s.guard.Policy()
						pol.StrictWhitelist = true
						_, _ = s.guard.UpdatePolicy(pol)
						break
					}
				}
			}
		}
	}
}

func canonicalIP(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if a, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil {
		return a.Unmap().String()
	}
	return s
}

func (s *Server) isClusterOrLocalIP(ip string) bool {
	target := canonicalIP(ip)
	if target == "" {
		return false
	}
	if s.hub != nil && s.hub.IsConnectedAgentIP(target) {
		return true
	}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok && ipn.IP != nil && canonicalIP(ipn.IP.String()) == target {
				return true
			}
		}
	}
	if s.store != nil {
		if nodes, err := s.store.ListNodes(s.cfg.TenantID, ""); err == nil {
			for _, n := range nodes {
				if canonicalIP(n.PublicIPv4) == target || canonicalIP(n.PublicIPv6) == target {
					return true
				}
			}
		}
	}
	return false
}

func (s *Server) isMasterHostNode(nodeID string) bool {
	if s.store == nil || strings.TrimSpace(nodeID) == "" {
		return false
	}
	node, err := s.store.GetNodeByID(s.cfg.TenantID, nodeID)
	if err != nil || node == nil {
		return false
	}
	localIPs := make(map[string]bool)
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok && ipn.IP != nil {
				localIPs[ipn.IP.String()] = true
			}
		}
	}
	if ip4 := strings.TrimSpace(node.PublicIPv4); ip4 != "" && localIPs[ip4] {
		return true
	}
	if ip6 := strings.TrimSpace(node.PublicIPv6); ip6 != "" && localIPs[ip6] {
		return true
	}
	if host, err := os.Hostname(); err == nil && host != "" && node.SysMetrics != nil && strings.EqualFold(strings.TrimSpace(node.SysMetrics.Hostname), strings.TrimSpace(host)) {
		return true
	}
	return false
}

// ensureClientWhitelisted guarantees enabling Strict Whitelist never locks out the current admin.
func (s *Server) ensureClientWhitelisted(r *http.Request, remark string) string {
	if s.guard == nil || r == nil {
		return ""
	}
	ci := s.guard.ExtractClient(r)
	ip := strings.TrimSpace(ci.IP)
	if ip == "" {
		return ""
	}
	if parsed := net.ParseIP(ip); parsed == nil || parsed.IsLoopback() {
		return ""
	}
	if s.guard.IsWhitelisted(ip) {
		return ip
	}
	if remark == "" {
		remark = "开启严格白名单自动加白当前 IP"
	}
	_, _ = s.guard.AddWhitelist(ip, remark, ci)
	return ip
}

func (s *Server) hasValidInstallToken(rawToken string) bool {
	tok := strings.TrimSpace(rawToken)
	if len(tok) < 32 || s.store == nil {
		return false
	}
	_, _, ok, err := s.store.ValidateInstallToken(s.cfg.TenantID, hashInstallToken(tok), time.Now().UTC())
	return err == nil && ok
}

func (s *Server) rememberTempInstallDLIP(ip string) {
	key := strings.TrimSpace(ip)
	if key == "" {
		return
	}
	now := time.Now().UTC()
	s.installDLMu.Lock()
	if s.installDLIPs == nil {
		s.installDLIPs = make(map[string]time.Time)
	}
	for k, exp := range s.installDLIPs {
		if now.After(exp) {
			delete(s.installDLIPs, k)
		}
	}
	s.installDLIPs[key] = now.Add(10 * time.Minute)
	s.installDLMu.Unlock()
}

func (s *Server) isTempInstallDLIP(ip string) bool {
	key := strings.TrimSpace(ip)
	if key == "" {
		return false
	}
	now := time.Now().UTC()
	s.installDLMu.Lock()
	defer s.installDLMu.Unlock()
	exp, ok := s.installDLIPs[key]
	if !ok {
		return false
	}
	if now.After(exp) {
		delete(s.installDLIPs, key)
		return false
	}
	return true
}
