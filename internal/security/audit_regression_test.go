package security

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type nestedSecretValuer struct {
	User     string
	APIToken string
}

func (v nestedSecretValuer) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("user", v.User),
		slog.String("api_token", v.APIToken),
	)
}

func TestAuditRegressions_SSRFReservedAndObfuscatedHosts(t *testing.T) {
	blockedIPs := []string{
		"0.0.0.0", "0.1.2.3",
		"127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.1.1",
		"169.254.169.254", "100.64.0.1",
		"192.0.0.1", "240.0.0.1", "255.255.255.255",
		"::1", "fc00::1", "fe80::1", "2001:db8::1%eth0",
		"2001::1", "2002:7f00:0001::1",
	}
	for _, ip := range blockedIPs {
		if _, err := ValidatePublicIP(ip); err == nil {
			t.Errorf("ValidatePublicIP(%q) expected error, got nil", ip)
		}
	}
	for _, okIP := range []string{"1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"} {
		if _, err := ValidatePublicIP(okIP); err != nil {
			t.Errorf("ValidatePublicIP(%q) unexpected error: %v", okIP, err)
		}
	}

	blockedURLs := []string{
		"http://localhost./secret",
		"https://sub.localhost./",
		"http://metadata.google.internal./computeMetadata/v1/",
		"http://2130706433/",       // decimal 127.0.0.1
		"http://0x7f000001/",       // hex 127.0.0.1
		"http://0177.0.0.1/",       // octal 127.0.0.1
		"http://127.1/",            // shorthand 127.0.0.1
		"ftp://example.com/file",   // unsupported scheme
		"HTTP://127.0.0.1/admin",   // uppercase scheme + loopback
	}
	for _, u := range blockedURLs {
		if _, err := ValidateExternalURL(u, false); err == nil {
			t.Errorf("ValidateExternalURL(%q, false) expected error, got nil", u)
		}
	}
	for _, pu := range []string{
		"http://localhost.:8080",
		"socks5://metadata.google.internal.:1080",
		"http://2130706433:8080",
		"http://0177.0.0.1:8080",
		"http://127.1:8080",
	} {
		if _, err := ValidateProxyURL(pu, false); err == nil {
			t.Errorf("ValidateProxyURL(%q, false) expected error, got nil", pu)
		}
	}
}

func TestAuditRegressions_RedactingHandlerResolvesLogValuer(t *testing.T) {
	var buf bytes.Buffer
	h := NewRedactingHandler(slog.NewTextHandler(&buf, nil))
	logger := slog.New(h)
	logger.Info("auth", "creds", nestedSecretValuer{User: "alice", APIToken: "super-secret-value"})

	out := buf.String()
	if strings.Contains(out, "super-secret-value") {
		t.Fatalf("LogValuer secret leaked into logs: %s", out)
	}
	if !strings.Contains(out, "alice") || !strings.Contains(out, "[REDACTED]") {
		t.Fatalf("expected user preserved and secret redacted, got: %s", out)
	}
}

func TestAuditRegressions_AccessGuardXFFWhitelistOverlapAndSubnetGuard(t *testing.T) {
	g := NewAccessGuard(nil)

	// 1. Right-to-left XFF parsing prevents leftmost spoofing
	reqSpoof := httptest.NewRequest(http.MethodGet, "/", nil)
	reqSpoof.RemoteAddr = "127.0.0.1:12345"
	reqSpoof.Header.Set("X-Forwarded-For", "1.1.1.1, 203.0.113.5")
	if got := g.ExtractClient(reqSpoof).IP; got != "203.0.113.5" {
		t.Fatalf("XFF spoofed! expected rightmost untrusted 203.0.113.5, got %s", got)
	}

	// Multi-hop trusted proxies: 127.0.0.1 is trusted, so 203.0.113.5 is extracted
	reqChain := httptest.NewRequest(http.MethodGet, "/", nil)
	reqChain.RemoteAddr = "127.0.0.1:12345"
	reqChain.Header.Set("X-Forwarded-For", "198.51.100.9, 203.0.113.5, 127.0.0.1")
	if got := g.ExtractClient(reqChain).IP; got != "203.0.113.5" {
		t.Fatalf("expected 203.0.113.5 behind trusted proxy chain, got %s", got)
	}

	// Untrusted RemoteAddr ignores XFF completely
	reqDirect := httptest.NewRequest(http.MethodGet, "/", nil)
	reqDirect.RemoteAddr = "203.0.113.99:5555"
	reqDirect.Header.Set("X-Forwarded-For", "1.1.1.1")
	if got := g.ExtractClient(reqDirect).IP; got != "203.0.113.99" {
		t.Fatalf("untrusted RemoteAddr must ignore XFF, got %s", got)
	}

	// 2. OverlapsWhitelist prevents BanManual from banning a CIDR covering a whitelisted IP
	actor := ClientInfo{IP: "127.0.0.1"}
	if _, err := g.AddWhitelist("198.51.100.10", "admin", actor); err != nil {
		t.Fatalf("AddWhitelist: %v", err)
	}
	if !g.OverlapsWhitelist("198.51.100.0/24") {
		t.Fatal("expected OverlapsWhitelist to detect CIDR covering whitelisted single IP")
	}
	if _, err := g.BanManual("ip", "198.51.100.0/24", "", "cidr test", 60, actor); err == nil {
		t.Fatal("expected BanManual to reject CIDR overlapping whitelisted IP")
	}

	// 3. maybeAutoBanSubnet must NOT ban a /24 containing dynNodeIPs or dynWLIPs
	pol := DefaultGuardPolicy()
	pol.SubnetAutoBan = true
	pol.SubnetBanIPThreshold = 2
	pol.ScannerAutoBan = true
	pol.ScannerMaxHits = 1
	if _, err := g.UpdatePolicy(pol); err != nil {
		t.Fatalf("UpdatePolicy: %v", err)
	}
	g.SetDynamicNodeIPs([]string{"203.0.113.50"})
	g.SetDynamicWhitelistIPs([]string{"192.0.2.50"})

	// Ban 2 IPs in 203.0.113.0/24 (contains dynNodeIP 203.0.113.50)
	g.RecordFailure(ClientInfo{IP: "203.0.113.1"}, "scanner", "GET", "/.env", "scan")
	g.RecordFailure(ClientInfo{IP: "203.0.113.2"}, "scanner", "GET", "/.env", "scan")
	for _, b := range g.ActiveBans() {
		if b.Value == "203.0.113.0/24" {
			t.Fatal("maybeAutoBanSubnet must NOT ban subnet containing dynNodeIP 203.0.113.50")
		}
	}

	// Ban 2 IPs in 192.0.2.0/24 (contains dynWLIP 192.0.2.50)
	g.RecordFailure(ClientInfo{IP: "192.0.2.1"}, "scanner", "GET", "/.env", "scan")
	g.RecordFailure(ClientInfo{IP: "192.0.2.2"}, "scanner", "GET", "/.env", "scan")
	for _, b := range g.ActiveBans() {
		if b.Value == "192.0.2.0/24" {
			t.Fatal("maybeAutoBanSubnet must NOT ban subnet containing dynWLIP 192.0.2.50")
		}
	}

	// Sanity: an unprotected public /24 SHOULD be auto-banned after threshold=2
	g.RecordFailure(ClientInfo{IP: "198.18.10.1"}, "scanner", "GET", "/.env", "scan")
	g.RecordFailure(ClientInfo{IP: "198.18.10.2"}, "scanner", "GET", "/.env", "scan")
	foundSubnetBan := false
	for _, b := range g.ActiveBans() {
		if b.Value == "198.18.10.0/24" {
			foundSubnetBan = true
			break
		}
	}
	if !foundSubnetBan {
		t.Fatal("expected unprotected subnet 198.18.10.0/24 to be auto-banned after reaching threshold")
	}
}
