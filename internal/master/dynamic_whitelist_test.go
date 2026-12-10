package master

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/security"
	"github.com/HANLINGVABCN/omnipulse/internal/storage"
)

func newDynamicWhitelistTestServer(t *testing.T, totpSecret string) (*Server, string) {
	t.Helper()
	srv, _, tok := newTestMaster(t)
	if totpSecret != "" {
		srv.rtMu.Lock()
		srv.cfg.Web.TOTPEnabled = true
		srv.cfg.Web.TOTPSecret = totpSecret
		srv.rtMu.Unlock()
	}
	return srv, tok
}

func TestDDNSWhitelistResolveAndUpdate(t *testing.T) {
	srv, tok := newDynamicWhitelistTestServer(t, "")
	currentIPs := []net.IP{net.ParseIP("198.51.100.10")}
	var lookupErr error
	srv.ddnsLookupIP = func(ctx context.Context, host string) ([]net.IP, error) {
		if lookupErr != nil {
			return nil, lookupErr
		}
		if host != "home.example.com" {
			return nil, errors.New("nxdomain")
		}
		return currentIPs, nil
	}

	// 1. Add DDNS domain via API -> auto-detected as ddns and immediately resolved
	body, _ := json.Marshal(map[string]any{
		"scope":        "global",
		"cidr":         "HOME.EXAMPLE.COM.",
		"remark":       "家里宽带 DDNS",
		"is_protected": true,
	})
	req := httptest.NewRequest(http.MethodPost, "/api/firewall/whitelist", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+tok)
	req.RemoteAddr = "127.0.0.1:12345"
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("add DDNS failed: code=%d body=%s", rec.Code, rec.Body.String())
	}
	var addResp map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &addResp)
	if addResp["entry_type"] != "ddns" || addResp["domain"] != "home.example.com" {
		t.Fatalf("unexpected DDNS add response: %+v", addResp)
	}
	if !srv.guard.IsWhitelisted("198.51.100.10") {
		t.Fatalf("expected resolved DDNS IP 198.51.100.10 to be whitelisted")
	}

	// Verify ExpandWhitelistCIDRs outputs concrete IPs only (never raw domain)
	wl, _ := srv.store.ListFirewallWhitelist("")
	expanded := storage.ExpandWhitelistCIDRs(wl, time.Now().UTC())
	if len(expanded) != 1 || expanded[0] != "198.51.100.10" {
		t.Fatalf("unexpected expanded CIDRs: %v", expanded)
	}

	// 2. Simulate dynamic residential IP change (IPv4 + IPv6)
	currentIPs = []net.IP{net.ParseIP("198.51.100.22"), net.ParseIP("2001:db8::5")}
	resolved, changed := srv.ResolveWhitelistDDNSNow(context.Background())
	if resolved != 1 || changed != 1 {
		t.Fatalf("expected resolved=1 changed=1, got %d/%d", resolved, changed)
	}
	if srv.guard.IsWhitelisted("198.51.100.10") {
		t.Fatalf("old DDNS IP 198.51.100.10 should no longer be whitelisted")
	}
	if !srv.guard.IsWhitelisted("198.51.100.22") || !srv.guard.IsWhitelisted("2001:db8::5") {
		t.Fatalf("new DDNS IPv4/IPv6 should be whitelisted")
	}

	// 3. Transient DNS error preserves previously resolved IPs
	lookupErr = errors.New("dns timeout")
	srv.ResolveWhitelistDDNSNow(context.Background())
	if !srv.guard.IsWhitelisted("198.51.100.22") {
		t.Fatalf("transient DNS error should preserve previously resolved IP")
	}
	wl2, _ := srv.store.ListFirewallWhitelist("")
	if len(wl2) != 1 || wl2[0].LastError == "" {
		t.Fatalf("expected last_error to be recorded on DNS failure")
	}
}

func TestStealth2FAKnockZeroOracleAndTTL(t *testing.T) {
	secret, err := security.GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("GenerateTOTPSecret: %v", err)
	}
	srv, tok := newDynamicWhitelistTestServer(t, secret)

	// Enable strict whitelist with one static admin IP (10.9.0.1) so unknown IPs are blocked
	_ = srv.store.AddFirewallWhitelist("global", "10.9.0.1", "static admin", true)
	srv.guard.SyncWhitelistFromFirewall("add", "10.9.0.1", "static admin")
	pol := srv.guard.Policy()
	pol.StrictWhitelist = true
	if _, err := srv.guard.UpdatePolicy(pol); err != nil {
		t.Fatalf("UpdatePolicy: %v", err)
	}

	// Configure stealth knock via API: custom slug "mygate", 1h TTL, keep max 1 IP, allow_banned=false first
	cfgBody, _ := json.Marshal(map[string]any{
		"enabled":      true,
		"path_slug":    "mygate",
		"ttl_hours":    1,
		"max_keep_ips": 1,
		"allow_banned": false,
	})
	req := httptest.NewRequest(http.MethodPost, "/api/firewall/knock-config", bytes.NewReader(cfgBody))
	req.Header.Set("Authorization", "Bearer "+tok)
	req.RemoteAddr = "10.9.0.1:5000"
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("save knock-config failed: code=%d body=%s", rec.Code, rec.Body.String())
	}

	now := time.Now().UTC()
	curCode, _ := security.ComputeTOTPAt(secret, now)
	prevCode, _ := security.ComputeTOTPAt(secret, now.Add(-30*time.Second))
	futureCode, _ := security.ComputeTOTPAt(secret, now.Add(30*time.Second))

	// Baseline: normal unknown IP hitting random URL under strict whitelist
	baseReq := httptest.NewRequest(http.MethodGet, "/api/random/123456", nil)
	baseReq.RemoteAddr = "203.0.113.10:4000"
	baseRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(baseRec, baseReq)

	// 1. Wrong slug with valid code -> MUST be indistinguishable from baseline block
	wrongSlugReq := httptest.NewRequest(http.MethodGet, "/api/knock/"+curCode, nil)
	wrongSlugReq.RemoteAddr = "203.0.113.11:4000"
	wrongSlugRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(wrongSlugRec, wrongSlugReq)
	if wrongSlugRec.Code != baseRec.Code || wrongSlugRec.Body.String() != baseRec.Body.String() {
		t.Fatalf("wrong slug leaked difference: got (%d %q) vs baseline (%d %q)", wrongSlugRec.Code, wrongSlugRec.Body.String(), baseRec.Code, baseRec.Body.String())
	}

	// 2. Right slug with wrong code -> MUST be indistinguishable from baseline block (no oracle)
	wrongCodeReq := httptest.NewRequest(http.MethodGet, "/api/mygate/000000", nil)
	if curCode == "000000" || prevCode == "000000" {
		wrongCodeReq = httptest.NewRequest(http.MethodGet, "/api/mygate/999999", nil)
	}
	wrongCodeReq.RemoteAddr = "203.0.113.12:4000"
	wrongCodeRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(wrongCodeRec, wrongCodeReq)
	if wrongCodeRec.Code != baseRec.Code || wrongCodeRec.Body.String() != baseRec.Body.String() {
		t.Fatalf("wrong code leaked oracle: got (%d %q) vs baseline (%d %q)", wrongCodeRec.Code, wrongCodeRec.Body.String(), baseRec.Code, baseRec.Body.String())
	}

	// 3. Future (+30s) code MUST be rejected silently (only -30s and 0s allowed)
	if futureCode != curCode && futureCode != prevCode {
		futReq := httptest.NewRequest(http.MethodGet, "/api/mygate/"+futureCode, nil)
		futReq.RemoteAddr = "203.0.113.13:4000"
		futRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(futRec, futReq)
		if futRec.Code != baseRec.Code {
			t.Fatalf("future +30s TOTP should be rejected silently, got %d", futRec.Code)
		}
	}

	// 4. When allow_banned=false, Banned IP with VALID code MUST be rejected
	srv.guard.SyncBanFromFirewall("203.0.113.99", "manual ban", 60, false)
	banReq := httptest.NewRequest(http.MethodGet, "/api/mygate/"+curCode, nil)
	banReq.RemoteAddr = "203.0.113.99:4000"
	banRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(banRec, banReq)
	if banRec.Code == http.StatusOK || srv.guard.IsWhitelisted("203.0.113.99") {
		t.Fatalf("banned IP must be rejected when allow_banned=false")
	}

	// 4b. Link-preview bot (e.g. TelegramBot) with VALID code MUST be ignored without consuming the one-time code
	tgReq := httptest.NewRequest(http.MethodGet, "/api/mygate/"+curCode, nil)
	tgReq.RemoteAddr = "149.154.161.205:4000"
	tgReq.Header.Set("User-Agent", "TelegramBot (like TwitterBot)")
	tgRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(tgRec, tgReq)
	if tgRec.Code == http.StatusOK || srv.guard.IsWhitelisted("149.154.161.205") {
		t.Fatalf("TelegramBot preview must never succeed or whitelist its IP: code=%d", tgRec.Code)
	}

	// 5. Valid current (0s) code from non-whitelisted residential IP -> 200 OK & immediately whitelisted!
	okReq := httptest.NewRequest(http.MethodGet, "/api/mygate/"+curCode, nil)
	okReq.RemoteAddr = "203.0.113.50:4000"
	okRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(okRec, okReq)
	if okRec.Code != http.StatusOK || !strings.Contains(okRec.Body.String(), "203.0.113.50") {
		t.Fatalf("valid knock failed: code=%d body=%s", okRec.Code, okRec.Body.String())
	}
	if !srv.guard.IsWhitelisted("203.0.113.50") {
		t.Fatalf("expected 203.0.113.50 to be immediately whitelisted after knock")
	}

	// 6. Replaying the exact same curCode MUST fail silently (one-time anti-replay)
	replayReq := httptest.NewRequest(http.MethodGet, "/api/mygate/"+curCode, nil)
	replayReq.RemoteAddr = "203.0.113.51:4000"
	replayRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(replayRec, replayReq)
	if replayRec.Code != baseRec.Code || srv.guard.IsWhitelisted("203.0.113.51") {
		t.Fatalf("replayed TOTP code must be rejected silently, got %d", replayRec.Code)
	}

	// 7. Valid previous (-30s) code from new IP -> whitelists new IP and rolls off old knock IP (max_keep_ips=1)
	if prevCode != curCode {
		prevReq := httptest.NewRequest(http.MethodGet, "/api/mygate/"+prevCode, nil)
		prevReq.RemoteAddr = "203.0.113.88:4000"
		prevRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(prevRec, prevReq)
		if prevRec.Code != http.StatusOK {
			t.Fatalf("previous (-30s) TOTP knock failed: code=%d body=%s", prevRec.Code, prevRec.Body.String())
		}
		if !srv.guard.IsWhitelisted("203.0.113.88") {
			t.Fatalf("expected 203.0.113.88 to be whitelisted")
		}
		if srv.guard.IsWhitelisted("203.0.113.50") {
			t.Fatalf("expected previous knock IP 203.0.113.50 to be pruned when max_keep_ips=1")
		}
	}

	// 8. Expiry timer purge removes expired knock IP cleanly
	past := time.Now().UTC().Add(-2 * time.Minute)
	_ = srv.store.AddFirewallWhitelistEx("global", "203.0.113.88", "expired knock", true, "knock", &past)
	srv.refreshGuardDynamicWhitelist()
	purged := srv.PurgeExpiredWhitelistNow()
	if purged != 1 {
		t.Fatalf("expected 1 expired knock entry purged, got %d", purged)
	}
	if srv.guard.IsWhitelisted("203.0.113.88") {
		t.Fatalf("expired knock IP must not remain whitelisted")
	}

	// 9. Knocking from an already permanent static whitelisted IP MUST preserve static entry (no overwrite/expiry)
	if err := srv.store.AddFirewallWhitelist("global", "198.51.100.10", "permanent office", true); err != nil {
		t.Fatalf("add static whitelist: %v", err)
	}
	srv.knockMu.Lock()
	srv.knockUsedCodes = make(map[string]time.Time)
	srv.knockMu.Unlock()
	stReq := httptest.NewRequest(http.MethodGet, "/api/mygate/"+curCode, nil)
	stReq.RemoteAddr = "198.51.100.10:4000"
	stRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(stRec, stReq)
	if stRec.Code != http.StatusOK || !strings.Contains(stRec.Body.String(), "永久静态白名单") {
		t.Fatalf("expected 200 preserving static whitelist, got code=%d body=%s", stRec.Code, stRec.Body.String())
	}
	wl, _ := srv.store.ListFirewallWhitelist("global")
	foundStatic := false
	for _, w := range wl {
		if w.CIDR == "198.51.100.10" {
			foundStatic = true
			if w.EntryType != "static" || w.ExpiresAt != nil || w.Remark != "permanent office" {
				t.Fatalf("static whitelist entry was overwritten by knock: %+v", w)
			}
		}
	}
	if !foundStatic {
		t.Fatalf("static whitelist entry 198.51.100.10 disappeared after knock")
	}
}

func TestStealthKnockWorkbenchBannedRescueAndDualStackBatch(t *testing.T) {
	secret, err := security.GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("GenerateTOTPSecret: %v", err)
	}
	srv, tok := newDynamicWhitelistTestServer(t, secret)

	// Verify defaults: max_keep_ips=10, allow_banned=true
	getCfgReq := httptest.NewRequest(http.MethodGet, "/api/firewall/knock-config", nil)
	getCfgReq.Header.Set("Authorization", "Bearer "+tok)
	getCfgReq.RemoteAddr = "127.0.0.1:4000"
	getCfgRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(getCfgRec, getCfgReq)
	if getCfgRec.Code != http.StatusOK {
		t.Fatalf("get knock-config failed: %d %s", getCfgRec.Code, getCfgRec.Body.String())
	}
	var cfgResp struct {
		Config StealthKnockConfig `json:"config"`
	}
	_ = json.Unmarshal(getCfgRec.Body.Bytes(), &cfgResp)
	if cfgResp.Config.MaxKeepIPs != 10 || !cfgResp.Config.AllowBanned {
		t.Fatalf("expected defaults max_keep_ips=10 allow_banned=true, got %+v", cfgResp.Config)
	}

	// Reject out-of-range max_keep_ips (>100)
	badMaxBody, _ := json.Marshal(map[string]any{"max_keep_ips": 101})
	badMaxReq := httptest.NewRequest(http.MethodPost, "/api/firewall/knock-config", bytes.NewReader(badMaxBody))
	badMaxReq.Header.Set("Authorization", "Bearer "+tok)
	badMaxReq.RemoteAddr = "127.0.0.1:4000"
	badMaxRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(badMaxRec, badMaxReq)
	if badMaxRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for max_keep_ips=101, got %d", badMaxRec.Code)
	}

	// Enable strict whitelist + stealth knock with custom max_keep_ips=15 and allow_banned=true
	_ = srv.store.AddFirewallWhitelist("global", "10.9.0.1", "static admin", true)
	srv.guard.SyncWhitelistFromFirewall("add", "10.9.0.1", "static admin")
	pol := srv.guard.Policy()
	pol.StrictWhitelist = true
	if _, err := srv.guard.UpdatePolicy(pol); err != nil {
		t.Fatalf("UpdatePolicy: %v", err)
	}
	saveBody, _ := json.Marshal(map[string]any{
		"enabled":      true,
		"path_slug":    "rescue",
		"ttl_hours":    24,
		"max_keep_ips": 15,
		"allow_banned": true,
	})
	saveReq := httptest.NewRequest(http.MethodPost, "/api/firewall/knock-config", bytes.NewReader(saveBody))
	saveReq.Header.Set("Authorization", "Bearer "+tok)
	saveReq.RemoteAddr = "10.9.0.1:5000"
	saveRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(saveRec, saveReq)
	if saveRec.Code != http.StatusOK {
		t.Fatalf("save knock-config failed: %d %s", saveRec.Code, saveRec.Body.String())
	}

	// Put both a home IPv4 and two home IPv6 addresses into global firewall blacklist + AccessGuard ban
	_, _ = srv.store.UpsertFirewallBlacklist("203.0.113.43", "port_scan", "edge-node", nil)
	_, _ = srv.store.UpsertFirewallBlacklist("2001:db8:2d60:7a6::1", "port_scan", "edge-node", nil)
	_, _ = srv.store.UpsertFirewallBlacklist("2001:db8:2d60:7a6::2", "port_scan", "edge-node", nil)
	srv.guard.SyncBanFromFirewall("203.0.113.43", "port_scan", 0, true)
	srv.guard.SyncBanFromFirewall("2001:db8:2d60:7a6::1", "port_scan", 0, true)
	srv.guard.SyncBanFromFirewall("2001:db8:2d60:7a6::2", "port_scan", 0, true)

	now := time.Now().UTC()
	curCode, _ := security.ComputeTOTPAt(secret, now)
	wrongCode := "000000"
	if curCode == wrongCode {
		wrongCode = "999999"
	}

	// 1. Banned attacker failing 2 times gets locked for 30m — even a valid 3rd code MUST be silently rejected
	_, _ = srv.store.UpsertFirewallBlacklist("198.51.100.77", "scanner", "edge-node", nil)
	srv.guard.SyncBanFromFirewall("198.51.100.77", "scanner", 0, true)
	for i := 0; i < 2; i++ {
		badReq := httptest.NewRequest(http.MethodGet, "/api/rescue/"+wrongCode, nil)
		badReq.RemoteAddr = "198.51.100.77:4000"
		badRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(badRec, badReq)
		if badRec.Code == http.StatusOK {
			t.Fatalf("wrong code from banned IP must not succeed")
		}
	}
	lockedReq := httptest.NewRequest(http.MethodGet, "/api/rescue/"+curCode, nil)
	lockedReq.RemoteAddr = "198.51.100.77:4000"
	lockedRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(lockedRec, lockedReq)
	if lockedRec.Code == http.StatusOK || srv.guard.IsWhitelisted("198.51.100.77") {
		t.Fatalf("banned IP in strict 30m cooldown must not be allowed to knock even with valid TOTP")
	}

	// 2. Legitimate banned user opens knock URL in browser (Accept: text/html) -> gets workbench HTML with relaxed CSP + session token
	wbReq := httptest.NewRequest(http.MethodGet, "/api/rescue/"+curCode, nil)
	wbReq.RemoteAddr = "[2001:db8:2d60:7a6::1]:54321"
	wbReq.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	wbRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(wbRec, wbReq)
	if wbRec.Code != http.StatusOK {
		t.Fatalf("expected 200 workbench HTML for banned user with valid 2FA, got %d %s", wbRec.Code, wbRec.Body.String())
	}
	if !strings.Contains(wbRec.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("expected text/html content-type, got %q", wbRec.Header().Get("Content-Type"))
	}
	if !strings.Contains(wbRec.Header().Get("Content-Security-Policy"), "api4.ipify.org") {
		t.Fatalf("expected workbench CSP allowing probe endpoints, got %q", wbRec.Header().Get("Content-Security-Policy"))
	}
	bodyStr := wbRec.Body.String()
	const marker = "const BOOT = "
	idx := strings.Index(bodyStr, marker)
	if idx < 0 {
		t.Fatalf("workbench HTML missing BOOT payload")
	}
	rest := bodyStr[idx+len(marker):]
	endIdx := strings.Index(rest, ";\n")
	if endIdx < 0 {
		t.Fatalf("workbench HTML malformed BOOT JSON")
	}
	var boot knockWorkbenchBootstrap
	if err := json.Unmarshal([]byte(rest[:endIdx]), &boot); err != nil {
		t.Fatalf("parse BOOT JSON: %v", err)
	}
	if boot.Token == "" || !boot.WasBanned || boot.ServerIP != "2001:db8:2d60:7a6::1" {
		t.Fatalf("unexpected BOOT state: %+v", boot)
	}

	// 3. Invalid session token MUST be rejected silently (zero-oracle)
	badSessReq := httptest.NewRequest(http.MethodPost, "/api/rescue/_session/inspect", strings.NewReader(`{"ips":["203.0.113.43"]}`))
	badSessReq.RemoteAddr = "[2001:db8:2d60:7a6::1]:54322"
	badSessReq.Header.Set("X-Knock-Token", "invalid-token-0000000000000000000000000000")
	badSessRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(badSessRec, badSessReq)
	if badSessRec.Code == http.StatusOK {
		t.Fatalf("invalid session token must be rejected")
	}

	// 4. Inspect discovered IPs via session token -> detects banned status and suggests /64 & /56 for IPv6
	insReq := httptest.NewRequest(http.MethodPost, "/api/rescue/_session/inspect", strings.NewReader(`{"ips":["203.0.113.43","2001:db8:2d60:7a6::1","198.51.100.88"]}`))
	insReq.RemoteAddr = "[2001:db8:2d60:7a6::1]:54323"
	insReq.Header.Set("X-Knock-Token", boot.Token)
	insRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(insRec, insReq)
	if insRec.Code != http.StatusOK {
		t.Fatalf("inspect failed: %d %s", insRec.Code, insRec.Body.String())
	}
	var insResp struct {
		OK    bool                   `json:"ok"`
		Items []knockIPInspectResult `json:"items"`
	}
	_ = json.Unmarshal(insRec.Body.Bytes(), &insResp)
	if !insResp.OK || len(insResp.Items) != 3 {
		t.Fatalf("unexpected inspect response: %+v", insResp)
	}
	if !insResp.Items[1].Banned || len(insResp.Items[1].SuggestedCIDRs) != 3 || insResp.Items[1].SuggestedCIDRs[2] != "2001:db8:2d60:700::/56" {
		t.Fatalf("expected IPv6 banned with /56 suggestion, got %+v", insResp.Items[1])
	}

	// 5. Apply batch via workbench: IPv4 + IPv6 /56 prefix + proxy IP + overly broad 0.0.0.0/0 (rejected)
	applyBody := `{"mode":"knock","unban":true,"items":[{"cidr":"203.0.113.43","remark":"国内直连IPv4"},{"cidr":"2001:db8:2d60:700::/56","remark":"国内IPv6/56"},{"cidr":"198.51.100.88","remark":"代理出口IP"},{"cidr":"0.0.0.0/0","remark":"too broad"}]}`
	appReq := httptest.NewRequest(http.MethodPost, "/api/rescue/_session/apply", strings.NewReader(applyBody))
	appReq.RemoteAddr = "[2001:db8:2d60:7a6::1]:54324"
	appReq.Header.Set("X-Knock-Token", boot.Token)
	appRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(appRec, appReq)
	if appRec.Code != http.StatusOK {
		t.Fatalf("apply failed: %d %s", appRec.Code, appRec.Body.String())
	}
	var appSummary knockApplySummary
	_ = json.Unmarshal(appRec.Body.Bytes(), &appSummary)
	if !appSummary.OK || appSummary.AddedCount != 3 {
		t.Fatalf("expected 3 added items (and 0.0.0.0/0 rejected), got %+v", appSummary)
	}
	// Verify CIDR dynamic whitelist works in AccessGuard for ANY IP inside 2001:db8:2d60:700::/56!
	if !srv.guard.IsWhitelisted("203.0.113.43") || !srv.guard.IsWhitelisted("2001:db8:2d60:7a6::1") || !srv.guard.IsWhitelisted("2001:db8:2d60:799::abcd") || !srv.guard.IsWhitelisted("198.51.100.88") {
		t.Fatalf("expected all submitted IPv4, IPv6 /56 members, and proxy IP to be whitelisted immediately")
	}
	// Verify all covered blacklist entries (including ::1 and ::2 under /56, plus 203.0.113.43) were auto-unbanned
	if _, stillBanned := srv.store.LookupFirewallBlacklistForIP("2001:db8:2d60:7a6::1"); stillBanned {
		t.Fatalf("expected 2001:db8:2d60:7a6::1 to be auto-removed from firewall_blacklist")
	}
	if _, stillBanned := srv.store.LookupFirewallBlacklistForIP("2001:db8:2d60:7a6::2"); stillBanned {
		t.Fatalf("expected 2001:db8:2d60:7a6::2 covered by /56 to be auto-removed from firewall_blacklist")
	}
	if _, stillBanned := srv.store.LookupFirewallBlacklistForIP("203.0.113.43"); stillBanned {
		t.Fatalf("expected 203.0.113.43 to be auto-removed from firewall_blacklist")
	}

	// 6. Revoke session -> token immediately stops working
	revReq := httptest.NewRequest(http.MethodPost, "/api/rescue/_session/revoke", strings.NewReader(`{}`))
	revReq.RemoteAddr = "[2001:db8:2d60:7a6::1]:54325"
	revReq.Header.Set("X-Knock-Token", boot.Token)
	revRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(revRec, revReq)
	if revRec.Code != http.StatusOK {
		t.Fatalf("revoke failed: %d", revRec.Code)
	}
	afterRevReq := httptest.NewRequest(http.MethodPost, "/api/rescue/_session/inspect", strings.NewReader(`{"ips":["203.0.113.43"]}`))
	afterRevReq.RemoteAddr = "203.0.113.200:4000"
	afterRevReq.Header.Set("X-Knock-Token", boot.Token)
	afterRevRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(afterRevRec, afterRevReq)
	if afterRevRec.Code == http.StatusOK {
		t.Fatalf("revoked session token must not be accepted")
	}

	// 7. Automated script batch mode: single GET with ?auto=1&ips=... adds IPv4 + IPv6 /64 using 1 TOTP code
	srv.knockMu.Lock()
	srv.knockUsedCodes = make(map[string]time.Time)
	srv.knockMu.Unlock()
	_, _ = srv.store.UpsertFirewallBlacklist("2001:db8:2d81:91f1:4cb6:cd81:1a8a:4066", "port_scan", "edge-node", nil)
	scriptReq := httptest.NewRequest(http.MethodGet, "/api/rescue/"+curCode+"?auto=1&ips=203.0.113.66,2001:db8:2d81:91f1::/64", nil)
	scriptReq.RemoteAddr = "203.0.113.66:4000"
	scriptReq.Header.Set("Accept", "*/*")
	scriptRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(scriptRec, scriptReq)
	if scriptRec.Code != http.StatusOK || !strings.Contains(scriptRec.Body.String(), "OK") || !strings.Contains(scriptRec.Body.String(), "UNBANNED") {
		t.Fatalf("script batch knock failed: %d %s", scriptRec.Code, scriptRec.Body.String())
	}
	if !srv.guard.IsWhitelisted("203.0.113.66") || !srv.guard.IsWhitelisted("2001:db8:2d81:91f1:4cb6:cd81:1a8a:4066") {
		t.Fatalf("expected script batch IPv4 and IPv6 /64 to be whitelisted")
	}
	if _, stillBanned := srv.store.LookupFirewallBlacklistForIP("2001:db8:2d81:91f1:4cb6:cd81:1a8a:4066"); stillBanned {
		t.Fatalf("expected script batch knock to auto-unban covered IPv6 blacklist entry")
	}
}

func TestKnockSubnetInspectUnmergedAndWhitelistTTLEdit(t *testing.T) {
	secret, err := security.GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("GenerateTOTPSecret: %v", err)
	}
	srv, tok := newDynamicWhitelistTestServer(t, secret)

	// Enable stealth knock
	saveBody, _ := json.Marshal(map[string]any{
		"enabled":      true,
		"path_slug":    "grp",
		"ttl_hours":    24,
		"max_keep_ips": 20,
		"allow_banned": true,
	})
	saveReq := httptest.NewRequest(http.MethodPost, "/api/firewall/knock-config", bytes.NewReader(saveBody))
	saveReq.Header.Set("Authorization", "Bearer "+tok)
	saveReq.RemoteAddr = "127.0.0.1:4000"
	saveRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(saveRec, saveReq)
	if saveRec.Code != http.StatusOK {
		t.Fatalf("save knock-config failed: %d %s", saveRec.Code, saveRec.Body.String())
	}

	// Open workbench session
	curCode, _ := security.ComputeTOTPAt(secret, time.Now().UTC())
	wbReq := httptest.NewRequest(http.MethodGet, "/api/grp/"+curCode, nil)
	wbReq.RemoteAddr = "203.0.113.10:5000"
	wbReq.Header.Set("Accept", "text/html")
	wbRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(wbRec, wbReq)
	if wbRec.Code != http.StatusOK {
		t.Fatalf("workbench HTML failed: %d", wbRec.Code)
	}
	bodyStr := wbRec.Body.String()
	const marker = "const BOOT = "
	idx := strings.Index(bodyStr, marker)
	rest := bodyStr[idx+len(marker):]
	endIdx := strings.Index(rest, ";\n")
	var boot knockWorkbenchBootstrap
	if err := json.Unmarshal([]byte(rest[:endIdx]), &boot); err != nil {
		t.Fatalf("parse BOOT: %v", err)
	}

	// 1. Apply BOTH a subnet (203.0.113.0/24) AND two single IPs in the same subnet + an IPv6 /56
	// Verify NONE of them are merged in firewall_whitelist
	applyBody := `{"mode":"knock","ttl_hours":12,"items":[
		{"cidr":"203.0.113.0/24","remark":"同段网段"},
		{"cidr":"203.0.113.10","remark":"单IP-10"},
		{"cidr":"203.0.113.20","remark":"单IP-20"},
		{"cidr":"2001:db8:abcd:100::/56","remark":"IPv6段"}
	]}`
	appReq := httptest.NewRequest(http.MethodPost, "/api/grp/_session/apply", strings.NewReader(applyBody))
	appReq.RemoteAddr = "203.0.113.10:5001"
	appReq.Header.Set("X-Knock-Token", boot.Token)
	appRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(appRec, appReq)
	if appRec.Code != http.StatusOK {
		t.Fatalf("apply failed: %d %s", appRec.Code, appRec.Body.String())
	}

	wl, err := srv.store.ListFirewallWhitelist("global")
	if err != nil {
		t.Fatalf("ListFirewallWhitelist: %v", err)
	}
	byCIDR := make(map[string]int64)
	for _, w := range wl {
		byCIDR[w.CIDR] = w.ID
	}
	for _, want := range []string{"203.0.113.0/24", "203.0.113.10", "203.0.113.20", "2001:db8:abcd:100::/56"} {
		if _, ok := byCIDR[want]; !ok {
			t.Fatalf("expected unmerged whitelist entry %q to exist separately, got %v", want, byCIDR)
		}
	}

	// 2. Add a single static IP (198.51.100.5) and inspect both IPs + subnets
	addStaticBody := `{"scope":"global","cidr":"198.51.100.5","remark":"静态单IP","is_protected":true}`
	addReq := httptest.NewRequest(http.MethodPost, "/api/firewall/whitelist", strings.NewReader(addStaticBody))
	addReq.Header.Set("Authorization", "Bearer "+tok)
	addReq.RemoteAddr = "127.0.0.1:4001"
	addRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(addRec, addReq)
	if addRec.Code != http.StatusOK {
		t.Fatalf("add static whitelist failed: %d %s", addRec.Code, addRec.Body.String())
	}

	insReq := httptest.NewRequest(http.MethodPost, "/api/grp/_session/inspect", strings.NewReader(`{"ips":["198.51.100.5","2001:db8:abcd:1a2::1","203.0.113.10"]}`))
	insReq.RemoteAddr = "203.0.113.10:5002"
	insReq.Header.Set("X-Knock-Token", boot.Token)
	insRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(insRec, insReq)
	if insRec.Code != http.StatusOK {
		t.Fatalf("inspect failed: %d %s", insRec.Code, insRec.Body.String())
	}
	var insResp struct {
		OK      bool                                `json:"ok"`
		Items   []knockIPInspectResult              `json:"items"`
		Subnets map[string]knockSubnetInspectResult `json:"subnets"`
	}
	_ = json.Unmarshal(insRec.Body.Bytes(), &insResp)
	if !insResp.OK {
		t.Fatalf("inspect not ok: %+v", insResp)
	}
	// Single IP 198.51.100.5 whitelisted must NOT mark 198.51.100.0/24 subnet as whitelisted
	if sub := insResp.Subnets["198.51.100.0/24"]; sub.Whitelisted {
		t.Fatalf("single IP whitelist must not mark whole /24 subnet as whitelisted: %+v", sub)
	}
	// /56 whitelisted MUST mark covered /64 subnet as whitelisted with supernet match
	if sub := insResp.Subnets["2001:db8:abcd:1a2::/64"]; !sub.Whitelisted || sub.WhitelistMatch != "2001:db8:abcd:100::/56" {
		t.Fatalf("expected /64 subnet covered by /56 whitelist, got %+v", sub)
	}
	// Exact /24 whitelisted MUST mark 203.0.113.0/24 as whitelisted
	if sub := insResp.Subnets["203.0.113.0/24"]; !sub.Whitelisted || sub.WhitelistType != "knock" {
		t.Fatalf("expected 203.0.113.0/24 subnet whitelisted as knock, got %+v", sub)
	}

	// 3. Edit knock entry remaining TTL -> permanent, preserving entry_type="knock" & remark
	knockID := byCIDR["203.0.113.10"]
	editKnockReq := httptest.NewRequest(http.MethodPut, "/api/firewall/whitelist", strings.NewReader(fmt.Sprintf(`{"id":%d,"permanent":true,"ttl_hours":0}`, knockID)))
	editKnockReq.Header.Set("Authorization", "Bearer "+tok)
	editKnockReq.RemoteAddr = "127.0.0.1:4002"
	editKnockRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(editKnockRec, editKnockReq)
	if editKnockRec.Code != http.StatusOK {
		t.Fatalf("edit knock expiry failed: %d %s", editKnockRec.Code, editKnockRec.Body.String())
	}
	updatedKnock, err := srv.store.GetFirewallWhitelistByID(knockID)
	if err != nil {
		t.Fatalf("GetFirewallWhitelistByID knock: %v", err)
	}
	if updatedKnock.EntryType != "knock" || updatedKnock.Remark != "单IP-10" || updatedKnock.ExpiresAt != nil {
		t.Fatalf("expected knock identity preserved and expires_at nil, got %+v", updatedKnock)
	}

	// 3b. Edit ONLY remark on a knock entry -> keeps entry_type AND exact expires_at untouched
	knock20ID := byCIDR["203.0.113.20"]
	before20, err := srv.store.GetFirewallWhitelistByID(knock20ID)
	if err != nil || before20.ExpiresAt == nil {
		t.Fatalf("expected 203.0.113.20 with non-nil expires_at, got %+v err=%v", before20, err)
	}
	editRemarkReq := httptest.NewRequest(http.MethodPut, "/api/firewall/whitelist", strings.NewReader(fmt.Sprintf(`{"id":%d,"remark":"书房电脑 5G"}`, knock20ID)))
	editRemarkReq.Header.Set("Authorization", "Bearer "+tok)
	editRemarkReq.RemoteAddr = "127.0.0.1:4002"
	editRemarkRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(editRemarkRec, editRemarkReq)
	if editRemarkRec.Code != http.StatusOK {
		t.Fatalf("edit remark only failed: %d %s", editRemarkRec.Code, editRemarkRec.Body.String())
	}
	after20, err := srv.store.GetFirewallWhitelistByID(knock20ID)
	if err != nil {
		t.Fatalf("GetFirewallWhitelistByID knock20: %v", err)
	}
	if after20.EntryType != "knock" || after20.Remark != "书房电脑 5G" || after20.ExpiresAt == nil || !after20.ExpiresAt.Equal(*before20.ExpiresAt) {
		t.Fatalf("expected remark-only edit to preserve entry_type and expires_at, before=%+v after=%+v", before20, after20)
	}

	// 4. Edit static entry remaining TTL -> 48 hours AND remark together, preserving entry_type="static"
	wl2, _ := srv.store.ListFirewallWhitelist("global")
	var staticID int64
	for _, w := range wl2 {
		if w.CIDR == "198.51.100.5" {
			staticID = w.ID
			break
		}
	}
	if staticID == 0 {
		t.Fatalf("static entry 198.51.100.5 not found")
	}
	editStaticReq := httptest.NewRequest(http.MethodPut, "/api/firewall/whitelist", strings.NewReader(fmt.Sprintf(`{"id":%d,"permanent":false,"ttl_hours":48,"remark":"办公室固定IP"}`, staticID)))
	editStaticReq.Header.Set("Authorization", "Bearer "+tok)
	editStaticReq.RemoteAddr = "127.0.0.1:4003"
	editStaticRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(editStaticRec, editStaticReq)
	if editStaticRec.Code != http.StatusOK {
		t.Fatalf("edit static expiry failed: %d %s", editStaticRec.Code, editStaticRec.Body.String())
	}
	updatedStatic, err := srv.store.GetFirewallWhitelistByID(staticID)
	if err != nil {
		t.Fatalf("GetFirewallWhitelistByID static: %v", err)
	}
	if updatedStatic.EntryType != "static" || updatedStatic.Remark != "办公室固定IP" || updatedStatic.ExpiresAt == nil {
		t.Fatalf("expected static identity preserved, remark updated, and expires_at set, got %+v", updatedStatic)
	}
	rem := time.Until(*updatedStatic.ExpiresAt)
	if rem < 47*time.Hour || rem > 49*time.Hour {
		t.Fatalf("expected ~48h remaining, got %v", rem)
	}

	// 5. When a static entry with temporary expiry expires, PurgeExpiredWhitelistNow cleans BOTH DB and AccessGuard
	past := time.Now().UTC().Add(-time.Minute)
	if _, _, err := srv.store.UpdateFirewallWhitelistExpiry(staticID, &past); err != nil {
		t.Fatalf("force past expiry: %v", err)
	}
	if n := srv.PurgeExpiredWhitelistNow(); n != 1 {
		t.Fatalf("expected 1 expired entry purged, got %d", n)
	}
	if srv.guard.IsWhitelisted("198.51.100.5") {
		t.Fatalf("expected expired static entry 198.51.100.5 to be removed from AccessGuard")
	}
}
