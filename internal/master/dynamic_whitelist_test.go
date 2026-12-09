package master

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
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
		if host != "home.hanling.me" {
			return nil, errors.New("nxdomain")
		}
		return currentIPs, nil
	}

	// 1. Add DDNS domain via API -> auto-detected as ddns and immediately resolved
	body, _ := json.Marshal(map[string]any{
		"scope":        "global",
		"cidr":         "HOME.HANLING.ME.",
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
	if addResp["entry_type"] != "ddns" || addResp["domain"] != "home.hanling.me" {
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

	// Configure stealth knock via API: custom slug "mygate", 1h TTL, keep max 1 IP
	cfgBody, _ := json.Marshal(map[string]any{
		"enabled":      true,
		"path_slug":    "mygate",
		"ttl_hours":    1,
		"max_keep_ips": 1,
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

	// 4. Banned IP with VALID code MUST be rejected (blacklist takes priority)
	srv.guard.SyncBanFromFirewall("203.0.113.99", "manual ban", 60, false)
	banReq := httptest.NewRequest(http.MethodGet, "/api/mygate/"+curCode, nil)
	banReq.RemoteAddr = "203.0.113.99:4000"
	banRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(banRec, banReq)
	if banRec.Code == http.StatusOK || srv.guard.IsWhitelisted("203.0.113.99") {
		t.Fatalf("banned IP must never be allowed to knock")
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
