package security

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestEncryptDecryptAtRest(t *testing.T) {
	sec := "super-secret-master-key-32-bytes"
	plain := `{"secret_key":"abc123","password":"p@ss"}`
	enc, err := EncryptString(sec, plain)
	if err != nil {
		t.Fatalf("encrypt failed: %v", err)
	}
	if enc == plain {
		t.Fatal("expected ciphertext to differ from plaintext")
	}
	dec, err := DecryptString(sec, enc)
	if err != nil || dec != plain {
		t.Fatalf("decrypt mismatch: got %q err %v", dec, err)
	}
	// Legacy plaintext passes through transparently
	leg, err := DecryptString(sec, plain)
	if err != nil || leg != plain {
		t.Fatalf("legacy plaintext failed: got %q err %v", leg, err)
	}
}

func TestSessionTokenEpochRevocation(t *testing.T) {
	sec := "session-secret-test"
	tok0 := IssueSessionTokenEpoch(sec, "admin", time.Hour, 0)
	if u, ok := VerifySessionTokenEpoch(sec, tok0, 0); !ok || u != "admin" {
		t.Fatal("epoch 0 token should verify at epoch 0")
	}
	if _, ok := VerifySessionTokenEpoch(sec, tok0, 1); ok {
		t.Fatal("epoch 0 token must be rejected after session epoch increments to 1")
	}
	tok1 := IssueSessionTokenEpoch(sec, "admin", time.Hour, 1)
	if u, ok := VerifySessionTokenEpoch(sec, tok1, 1); !ok || u != "admin" {
		t.Fatal("epoch 1 token should verify at epoch 1")
	}
	if _, ok := VerifySessionTokenEpoch(sec, tok1, 2); ok {
		t.Fatal("epoch 1 token must be rejected at epoch 2")
	}
}

func TestValidateProxyURLBlocksInternal(t *testing.T) {
	bad := []string{
		"http://127.0.0.1:8080",
		"socks5://localhost:1080",
		"http://169.254.169.254/latest/meta-data",
		"http://10.0.0.1:3128",
		"file:///etc/passwd",
	}
	for _, u := range bad {
		if _, err := ValidateProxyURL(u, false); err == nil {
			t.Errorf("expected ValidateProxyURL to block %s", u)
		}
	}
	if _, err := ValidateProxyURL("socks5h://user:pass@1.1.1.1:1080", false); err != nil {
		t.Errorf("expected public proxy to be allowed, got: %v", err)
	}
}

func TestAccessGuardTrustedProxyAndAutoBan(t *testing.T) {
	g := NewAccessGuard(nil)
	pol := DefaultGuardPolicy()
	pol.LoginMaxFails = 3
	pol.WebDAVMaxFails = 3
	pol.ScannerMaxHits = 2
	pol.DeviceBanEnabled = true
	_, _ = g.UpdatePolicy(pol)

	// 1. Untrusted direct peer CANNOT spoof CF-Connecting-IP / X-Forwarded-For
	rSpoof := httptest.NewRequest(http.MethodPost, "/api/login", nil)
	rSpoof.RemoteAddr = "198.51.100.22:55555"
	rSpoof.Header.Set("CF-Connecting-IP", "8.8.8.8")
	rSpoof.Header.Set("X-Forwarded-For", "1.1.1.1")
	cSpoof := g.ExtractClient(rSpoof)
	if cSpoof.IP != "198.51.100.22" {
		t.Fatalf("untrusted remote spoofed IP: got %s", cSpoof.IP)
	}

	// 2. Trusted loopback proxy (Cloudflare Tunnel / Nginx) extracts CF-Connecting-IP authentically
	rProxied := httptest.NewRequest(http.MethodPost, "/api/login", nil)
	rProxied.RemoteAddr = "127.0.0.1:41234"
	rProxied.Header.Set("CF-Connecting-IP", "203.0.113.99")
	rProxied.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0) Chrome/135.0")
	cReal := g.ExtractClient(rProxied)
	if cReal.IP != "203.0.113.99" {
		t.Fatalf("trusted proxy failed to extract real IP: got %s", cReal.IP)
	}

	// 3. Auto-ban after 3 WebDAV auth failures
	for i := 0; i < 2; i++ {
		if banned, _ := g.RecordFailure(cReal, "webdav", "PROPFIND", "/vps1/webdav/", "bad pass"); banned {
			t.Fatalf("should not ban on failure %d", i+1)
		}
	}
	if banned, _ := g.RecordFailure(cReal, "webdav", "PROPFIND", "/vps1/webdav/", "bad pass"); !banned {
		t.Fatal("expected IP to be auto-banned on 3rd WebDAV failure")
	}
	if ok, _, _ := g.CheckRequest(rProxied); ok {
		t.Fatal("banned IP must be rejected by CheckRequest")
	}

	// 4. Scanner signature detection
	for _, p := range []string{"/.env", "/wp-login.php", "/api/../../etc/passwd", "/.git/config"} {
		if isScan, _ := IsMaliciousScannerPath(p, ""); !isScan {
			t.Errorf("expected %s to trigger scanner detection", p)
		}
	}
	if isScan, _ := IsMaliciousScannerPath("/api/overview", ""); isScan {
		t.Error("normal API path falsely flagged as scanner")
	}
}

func TestAccessGuardZeroMeansPermanentAndExpandedPolicies(t *testing.T) {
	g := NewAccessGuard(nil)
	pol := DefaultGuardPolicy()
	pol.LoginMaxFails = 2
	pol.LoginBanMinutes = 0 // 0 = 永久封禁
	pol.TOTPMaxFails = 2
	pol.TOTPBanMinutes = 0
	pol.WebDAVMaxFails = 2
	pol.WebDAVBanMinutes = 0
	pol.ScannerMaxHits = 1
	pol.ScannerBanMinutes = 0
	pol.CustomTrapPaths = []string{"/secret-trap"}
	pol.FloodAutoBan = true
	pol.FloodMaxReqs = 10
	pol.FloodWindowSec = 10
	pol.FloodBanMinutes = 0
	pol.NotFoundAutoBan = true
	pol.NotFoundMaxHits = 3
	pol.NotFoundWindowSec = 60
	pol.NotFoundBanMinutes = 0
	pol.BadUAAutoBan = true
	pol.BadUABanMinutes = 0
	pol.BlockEmptyUA = true
	pol.CustomBadUAs = []string{"evil-probe"}
	pol.SubnetAutoBan = true
	pol.SubnetBanIPThreshold = 3
	pol.SubnetBanMinutes = 0
	pol.DeviceBanEnabled = true
	pol.DeviceBanWithIP = true

	saved, err := g.UpdatePolicy(pol)
	if err != nil {
		t.Fatalf("UpdatePolicy failed: %v", err)
	}
	if saved.LoginBanMinutes != 0 || saved.TOTPBanMinutes != 0 || saved.WebDAVBanMinutes != 0 ||
		saved.ScannerBanMinutes != 0 || saved.FloodBanMinutes != 0 || saved.NotFoundBanMinutes != 0 ||
		saved.BadUABanMinutes != 0 || saved.SubnetBanMinutes != 0 {
		t.Fatalf("expected all 0 ban durations to remain 0 (permanent), got: %+v", saved)
	}

	// 1. Login ban with duration 0 => Permanent + DeviceBanWithIP also permanently bans device
	c1 := ClientInfo{IP: "203.0.113.10", DeviceID: "dev_login_perm", DeviceLabel: "Chrome / Linux", UserAgent: "Chrome/135"}
	g.RecordFailure(c1, "login", "POST", "/api/login", "bad pass")
	if banned, _ := g.RecordFailure(c1, "login", "POST", "/api/login", "bad pass"); !banned {
		t.Fatal("expected login auto-ban on 2nd failure")
	}
	var foundIP, foundDev *GuardBan
	for _, b := range g.ActiveBans() {
		cp := b
		if b.Kind == "ip" && b.Value == "203.0.113.10" {
			foundIP = &cp
		}
		if b.Kind == "device" && b.Value == "dev_login_perm" {
			foundDev = &cp
		}
	}
	if foundIP == nil || !foundIP.Permanent || foundIP.ExpiresAt != nil {
		t.Fatalf("expected permanent IP ban for 0 minutes, got: %+v", foundIP)
	}
	if foundDev == nil || !foundDev.Permanent {
		t.Fatalf("expected DeviceBanWithIP permanent device ban, got: %+v", foundDev)
	}

	// 2. Bad UA & Custom UA & Empty UA
	if ok, _ := g.CheckBadUserAgent("sqlmap/1.7", false); !ok {
		t.Fatal("expected sqlmap UA blocked")
	}
	if ok, _ := g.CheckBadUserAgent("My-Evil-Probe/2.0", false); !ok {
		t.Fatal("expected custom UA blocked")
	}
	if ok, _ := g.CheckBadUserAgent("", false); !ok {
		t.Fatal("expected empty UA blocked when BlockEmptyUA=true")
	}
	if ok, _ := g.CheckBadUserAgent("", true); ok {
		t.Fatal("expected empty UA allowed when allowEmpty=true")
	}

	// 3. Custom trap path detection
	if ok, _ := g.CheckScannerPath("/secret-trap/index", ""); !ok {
		t.Fatal("expected custom trap path to trigger CheckScannerPath")
	}

	// 4. CC Flood auto-ban with 0 = permanent
	cFlood := ClientInfo{IP: "203.0.113.55", DeviceID: "dev_flood", DeviceLabel: "curl", UserAgent: "curl/8.0"}
	tripped := false
	for i := 0; i < 12; i++ {
		if b, _ := g.CheckFlood(cFlood, "GET", "/"); b {
			tripped = true
			break
		}
	}
	if !tripped {
		t.Fatal("expected CC flood auto-ban after exceeding 10 reqs")
	}

	// 5. Subnet /24 auto-ban after 3 IPs in 198.51.100.0/24
	for idx, ip := range []string{"198.51.100.11", "198.51.100.12", "198.51.100.13"} {
		ci := ClientInfo{IP: ip, DeviceID: "dev_sub_" + string(rune('a'+idx)), DeviceLabel: "Python", UserAgent: "python-requests/2.31"}
		g.RecordFailure(ci, "bad_ua", "GET", "/", "sqlmap")
	}
	rPeer := httptest.NewRequest(http.MethodGet, "/", nil)
	rPeer.RemoteAddr = "198.51.100.250:44444"
	if allowed, _, _ := g.CheckRequest(rPeer); allowed {
		t.Fatal("expected entire 198.51.100.0/24 subnet to be auto-banned after 3 IPs")
	}

	// 6. Subnet protection: NEVER auto-ban /24 containing a whitelisted IP
	_, _ = g.AddWhitelist("192.0.2.1", "admin subnet", ClientInfo{IP: "127.0.0.1"})
	for idx, ip := range []string{"192.0.2.11", "192.0.2.12", "192.0.2.13"} {
		ci := ClientInfo{IP: ip, DeviceID: "dev_wlsub_" + string(rune('a'+idx)), DeviceLabel: "Python", UserAgent: "python-requests/2.31"}
		g.RecordFailure(ci, "bad_ua", "GET", "/", "sqlmap")
	}
	rCleanPeer := httptest.NewRequest(http.MethodGet, "/", nil)
	rCleanPeer.RemoteAddr = "192.0.2.99:44444"
	if allowed, _, _ := g.CheckRequest(rCleanPeer); !allowed {
		t.Fatal("subnet containing whitelisted IP 192.0.2.1 must NOT be auto-banned")
	}
}

func TestAccessGuardStrictWhitelist(t *testing.T) {
	g := NewAccessGuard(nil)
	pol := DefaultGuardPolicy()
	pol.StrictWhitelist = true
	_, _ = g.UpdatePolicy(pol)

	// Empty whitelist must fail safe so admin is never locked out.
	rEmpty := httptest.NewRequest(http.MethodGet, "/", nil)
	rEmpty.RemoteAddr = "127.0.0.1:41000"
	rEmpty.Header.Set("CF-Connecting-IP", "198.51.100.77")
	if allowed, _, _ := g.CheckRequest(rEmpty); !allowed {
		t.Fatal("expected fail-safe allow when whitelist is completely empty")
	}

	// Populate whitelist with 198.51.100.10.
	_, _ = g.AddWhitelist("198.51.100.10", "admin", ClientInfo{IP: "127.0.0.1"})

	// Non-whitelisted IP behind Cloudflare Tunnel (127.0.0.1 trusted proxy + CF-Connecting-IP) MUST be blocked!
	rStranger := httptest.NewRequest(http.MethodGet, "/api/auth/status", nil)
	rStranger.RemoteAddr = "127.0.0.1:41001"
	rStranger.Header.Set("CF-Connecting-IP", "198.51.100.77")
	if allowed, reason, ci := g.CheckRequest(rStranger); allowed || ci.IP != "198.51.100.77" || reason == "" {
		t.Fatalf("expected non-whitelisted tunnel visitor 198.51.100.77 to be blocked, got allowed=%v ip=%q reason=%q", allowed, ci.IP, reason)
	}

	// Whitelisted IP behind Cloudflare Tunnel MUST be allowed.
	rAdmin := httptest.NewRequest(http.MethodGet, "/api/auth/status", nil)
	rAdmin.RemoteAddr = "127.0.0.1:41002"
	rAdmin.Header.Set("CF-Connecting-IP", "198.51.100.10")
	if allowed, reason, _ := g.CheckRequest(rAdmin); !allowed {
		t.Fatalf("expected whitelisted IP 198.51.100.10 to be allowed, got reason=%q", reason)
	}

	// Direct loopback request without proxy headers MUST be allowed.
	rLocal := httptest.NewRequest(http.MethodGet, "/api/auth/status", nil)
	rLocal.RemoteAddr = "127.0.0.1:41003"
	if allowed, reason, _ := g.CheckRequest(rLocal); !allowed {
		t.Fatalf("expected direct loopback to be allowed, got reason=%q", reason)
	}

	// Disabling StrictWhitelist restores normal access for non-banned IPs.
	pol.StrictWhitelist = false
	_, _ = g.UpdatePolicy(pol)
	if allowed, reason, _ := g.CheckRequest(rStranger); !allowed {
		t.Fatalf("expected non-whitelisted IP allowed once StrictWhitelist=false, got reason=%q", reason)
	}
}
