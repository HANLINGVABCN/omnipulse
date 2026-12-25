package protocol

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/config"
)

func mustSelfSignedPEM(t *testing.T, cn string, org []string, dnsNames []string, notBefore, notAfter time.Time) (string, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName:   cn,
			Organization: org,
		},
		DNSNames:  dnsNames,
		NotBefore: notBefore,
		NotAfter:  notAfter,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("MarshalECPrivateKey: %v", err)
	}
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
	return certPEM, keyPEM
}

func TestWrapAndEnvelopeRoundtrip(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	hb := HeartbeatPayload{
		NodeID:       "node-us-1",
		NodeAlias:    "US-West",
		Tags:         []string{"us", "edge"},
		AgentVersion: "2.3.4",
		UptimeSec:    3600,
		SysMetrics: &SysMetrics{
			Hostname:   "vps-us",
			OS:         "linux",
			Arch:       "amd64",
			CPUPercent: 12.5,
			MemUsed:    512 << 20,
			MemTotal:   2048 << 20,
		},
		Profiles: []ProfileStatus{{
			ProfileID:          "default-v4",
			Name:               "Primary",
			EgressMode:         "direct",
			CurrentIP:          "93.184.216.34",
			RegionCode:         "US",
			State:              "HEALTHY",
			BackoffUntil:       &now,
			MaintenanceEnabled: true,
			MaintenanceMode:    "adaptive",
		}},
	}

	raw, err := Wrap(MsgHeartbeat, "env-123", hb)
	if err != nil {
		t.Fatalf("Wrap failed: %v", err)
	}
	var env Envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatalf("unmarshal envelope: %v", err)
	}
	if env.Type != MsgHeartbeat || env.ID != "env-123" || env.Timestamp.IsZero() {
		t.Fatalf("unexpected envelope header: %+v", env)
	}
	var decoded HeartbeatPayload
	if err := json.Unmarshal(env.Payload, &decoded); err != nil {
		t.Fatalf("unmarshal heartbeat payload: %v", err)
	}
	if decoded.NodeID != hb.NodeID || decoded.SysMetrics == nil || decoded.SysMetrics.Hostname != "vps-us" || len(decoded.Profiles) != 1 {
		t.Fatalf("heartbeat roundtrip mismatch: %+v", decoded)
	}

	// Empty ID is omitted in JSON.
	rawNoID, err := Wrap(MsgCommandAck, "", CommandAckPayload{CommandID: "c1", NodeID: "n1", OK: true, Message: "done"})
	if err != nil {
		t.Fatalf("Wrap without ID: %v", err)
	}
	if strings.Contains(string(rawNoID), `"id"`) {
		t.Fatalf("expected empty id to be omitted, got %s", string(rawNoID))
	}

	// Unmarshalable payload returns error.
	if _, err := Wrap(MsgCommand, "bad", make(chan int)); err == nil {
		t.Fatal("expected Wrap to fail for unmarshalable channel payload")
	}
}

func TestNodeCapabilitiesPrivilegeTier(t *testing.T) {
	if (NodeCapabilities{}).RequiresManagedPrivilege() || (NodeCapabilities{}).PrivilegeTier() != "nonroot" {
		t.Fatal("empty capabilities should be nonroot")
	}
	ipCareOnly := NodeCapabilities{IPCare: true}
	if ipCareOnly.RequiresManagedPrivilege() || ipCareOnly.PrivilegeTier() != "nonroot" {
		t.Fatal("ip_care-only capabilities should be nonroot")
	}
	cases := []NodeCapabilities{
		{Mesh: true},
		{Firewall: true},
		{Drive: true},
		{ProxyDeploy: true},
		{ShellPilot: true},
	}
	for _, c := range cases {
		if !c.RequiresManagedPrivilege() || c.PrivilegeTier() != "managed" {
			t.Fatalf("expected %+v to require managed privilege", c)
		}
	}
}

func TestNormalizeIPFamily(t *testing.T) {
	tests := map[string]string{
		"ipv4": "ipv4", "IPv4": "ipv4", " v4 ": "ipv4", "4": "ipv4",
		"ipv6": "ipv6", "V6": "ipv6", "6": "ipv6",
		"": "", "both": "", "dual": "", "invalid": "",
	}
	for in, want := range tests {
		if got := NormalizeIPFamily(in); got != want {
			t.Errorf("NormalizeIPFamily(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCustomLogJailMatchingAndValidation(t *testing.T) {
	jAll := CustomLogJail{Name: "all"}
	if !jAll.MatchesNode("n1", "Tokyo") {
		t.Fatal("empty Nodes should match all nodes")
	}
	jStar := CustomLogJail{Name: "star", Nodes: []string{" * "}}
	if !jStar.MatchesNode("n1", "") {
		t.Fatal("wildcard * should match any node")
	}
	jScoped := CustomLogJail{Name: "scoped", Nodes: []string{"node-1", "Tokyo-Node"}}
	if !jScoped.MatchesNode("node-1", "Other") || !jScoped.MatchesNode("node-2", "tokyo-node") {
		t.Fatal("expected match by nodeID or case-insensitive alias")
	}
	if jScoped.MatchesNode("node-3", "Osaka") {
		t.Fatal("unexpected match for unrelated node")
	}

	validJails := []CustomLogJail{
		{Name: "nginx_404", Enabled: true, Source: "/var/log/nginx/access.log", Pattern: `^([0-9a-fA-F:.]+)\s+.*" 404 `, IgnoreRegex: `^127\.0\.0\.1`, WindowSec: 60, Threshold: 5, BanHours: 24},
		{Name: "docker-app", Enabled: true, Source: "docker:my_app.1", Pattern: `from (?P<ip>[0-9.]+)`, WindowSec: 0, Threshold: 0, BanHours: -1},
		{Name: "systemd-ssh", Enabled: true, Source: "journal:sshd@main.service", Pattern: `src=([0-9.]+)`, WindowSec: 300, Threshold: 10, BanHours: 0},
	}
	for _, j := range validJails {
		if err := ValidateCustomJail(j); err != nil {
			t.Errorf("expected valid jail %+v, got error: %v", j, err)
		}
	}

	invalidJails := []struct {
		desc string
		jail CustomLogJail
	}{
		{"empty name", CustomLogJail{Name: "", Source: "/var/log/a.log", Pattern: `([0-9.]+)`}},
		{"bad name chars", CustomLogJail{Name: "../bad", Source: "/var/log/a.log", Pattern: `([0-9.]+)`}},
		{"empty source", CustomLogJail{Name: "j1", Source: "", Pattern: `([0-9.]+)`}},
		{"newline source", CustomLogJail{Name: "j1", Source: "/var/log/a.log\n", Pattern: `([0-9.]+)`}},
		{"null source", CustomLogJail{Name: "j1", Source: "/var/log/a\x00.log", Pattern: `([0-9.]+)`}},
		{"bad docker name", CustomLogJail{Name: "j1", Source: "docker:-flag", Pattern: `([0-9.]+)`}},
		{"bad journal unit", CustomLogJail{Name: "j1", Source: "journal:foo;id", Pattern: `([0-9.]+)`}},
		{"relative path", CustomLogJail{Name: "j1", Source: "var/log/a.log", Pattern: `([0-9.]+)`}},
		{"dotdot path", CustomLogJail{Name: "j1", Source: "/var/log/../etc/shadow", Pattern: `([0-9.]+)`}},
		{"empty pattern", CustomLogJail{Name: "j1", Source: "/var/log/a.log", Pattern: ""}},
		{"invalid regex", CustomLogJail{Name: "j1", Source: "/var/log/a.log", Pattern: `([0-9.`}},
		{"no capture group", CustomLogJail{Name: "j1", Source: "/var/log/a.log", Pattern: `[0-9.]+`}},
		{"invalid ignore regex", CustomLogJail{Name: "j1", Source: "/var/log/a.log", Pattern: `([0-9.]+)`, IgnoreRegex: `[bad`}},
		{"negative window", CustomLogJail{Name: "j1", Source: "/var/log/a.log", Pattern: `([0-9.]+)`, WindowSec: -5}},
		{"huge window", CustomLogJail{Name: "j1", Source: "/var/log/a.log", Pattern: `([0-9.]+)`, WindowSec: 100000}},
		{"negative threshold", CustomLogJail{Name: "j1", Source: "/var/log/a.log", Pattern: `([0-9.]+)`, Threshold: -1}},
		{"huge threshold", CustomLogJail{Name: "j1", Source: "/var/log/a.log", Pattern: `([0-9.]+)`, Threshold: 10001}},
		{"ban hours too low", CustomLogJail{Name: "j1", Source: "/var/log/a.log", Pattern: `([0-9.]+)`, BanHours: -2}},
		{"ban hours too high", CustomLogJail{Name: "j1", Source: "/var/log/a.log", Pattern: `([0-9.]+)`, BanHours: 9000}},
	}
	for _, tc := range invalidJails {
		if err := ValidateCustomJail(tc.jail); err == nil {
			t.Errorf("expected ValidateCustomJail error for %s", tc.desc)
		}
	}
}

func TestFirewallBanPolicyNormalizeAndValidate(t *testing.T) {
	def := DefaultFirewallBanPolicy()
	if !def.Enabled || def.BaseBanHours != 24 || len(def.HoneypotPorts) == 0 {
		t.Fatalf("unexpected default policy: %+v", def)
	}
	if err := def.Validate(); err != nil {
		t.Fatalf("default policy should validate: %v", err)
	}

	raw := FirewallBanPolicy{
		PortScanWindowSec:      5,
		PortScanDistinctPorts:  999,
		PortScanSinglePortHits: 1,
		HoneypotHits:           99,
		HoneypotPorts:          []int{0, -1, 23, 23, 65536, 3389},
		SSHBruteWindowSec:      99999,
		SSHBruteThreshold:      1,
		WebProbeThreshold:      999,
		StrictDropThreshold:    1,
		CBlockWindowMin:        1,
		CBlockUniqueIPs:        999,
		CBlockBanHours:         -5,
		CrossNodeWindowMin:     9999,
		CrossNodeMinNodes:      1,
		CrossNodeBanHours:      99999,
		BaseBanHours:           -1,
		RepeatSecondHours:      99999,
		RepeatPermAt:           99,
		CustomJails: []CustomLogJail{
			{Name: "  ", Source: "/var/log/a.log", Pattern: "([0-9.]+)"},
			{Name: " j1 ", Source: " /var/log/a.log ", Pattern: " ([0-9.]+) ", WindowSec: 3, Threshold: 99999, BanHours: -5, Nodes: []string{"", " n1 "}},
			{Name: "j1", Source: "/var/log/dup.log", Pattern: "([0-9.]+)"},
			{Name: "j2", Source: "/var/log/b.log", Pattern: "([0-9.]+)", WindowSec: 999999, Threshold: 0, BanHours: 99999},
		},
	}
	norm := raw.Normalized()
	if norm.PortScanWindowSec != 30 || norm.PortScanDistinctPorts != 100 || norm.PortScanSinglePortHits != 3 {
		t.Fatalf("unexpected port scan clamps: %+v", norm)
	}
	if norm.HoneypotHits != 20 || len(norm.HoneypotPorts) != 2 || norm.HoneypotPorts[0] != 23 || norm.HoneypotPorts[1] != 3389 {
		t.Fatalf("unexpected honeypot norm: %+v", norm)
	}
	if norm.CBlockBanHours != 72 || norm.CrossNodeBanHours != 8760 || norm.BaseBanHours != 24 || norm.RepeatSecondHours != 8760 || norm.RepeatPermAt != 20 {
		t.Fatalf("unexpected ban hour clamps: %+v", norm)
	}
	if len(norm.CustomJails) != 2 {
		t.Fatalf("expected 2 deduped jails, got %d: %+v", len(norm.CustomJails), norm.CustomJails)
	}
	if norm.CustomJails[0].WindowSec != 10 || norm.CustomJails[0].Threshold != 10000 || norm.CustomJails[0].BanHours != -1 || len(norm.CustomJails[0].Nodes) != 1 || norm.CustomJails[0].Nodes[0] != "n1" {
		t.Fatalf("unexpected j1 normalized: %+v", norm.CustomJails[0])
	}
	if norm.CustomJails[1].WindowSec != 86400 || norm.CustomJails[1].Threshold != 5 || norm.CustomJails[1].BanHours != 8760 {
		t.Fatalf("unexpected j2 normalized: %+v", norm.CustomJails[1])
	}

	// Duplicate names rejected by Validate().
	dupPol := FirewallBanPolicy{
		CustomJails: []CustomLogJail{
			{Name: "same", Source: "/var/log/a.log", Pattern: "([0-9.]+)"},
			{Name: "same", Source: "/var/log/b.log", Pattern: "([0-9.]+)"},
		},
	}
	if err := dupPol.Validate(); err == nil {
		t.Fatal("expected duplicate custom jail names to fail Validate")
	}

	// >64 jails rejected by Validate(), capped at 64 by Normalized().
	var many []CustomLogJail
	for i := 0; i < 70; i++ {
		many = append(many, CustomLogJail{
			Name:    "jail_" + string(rune('a'+i/26)) + string(rune('a'+i%26)),
			Source:  "/var/log/a.log",
			Pattern: `([0-9.]+)`,
		})
	}
	manyPol := FirewallBanPolicy{CustomJails: many}
	if err := manyPol.Validate(); err == nil {
		t.Fatal("expected >64 custom jails to fail Validate")
	}
	if got := len(manyPol.Normalized().CustomJails); got != 64 {
		t.Fatalf("expected Normalized to cap CustomJails at 64, got %d", got)
	}
}

func TestConfigSyncAndAllPayloadRoundtrips(t *testing.T) {
	bh := 48
	sync := ConfigSyncPayload{
		Revision:      7,
		NodeAlias:     "Edge-JP",
		Tags:          []string{"jp"},
		ProtectedLock: true,
		Capabilities:  NodeCapabilities{Mesh: true, Firewall: true, Drive: true},
		SSHPublicKeys: []string{"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA test"},
		SSHUser:       "root",
		Profiles:      []config.ProfileConfig{config.DefaultInitialProfile("JP", "adaptive")},
		MeshConfig:    &MeshAgentConfig{Enabled: true, NetworkName: "op", MeshIP: "10.66.0.2", SubnetMask: 16},
		FirewallConfig: &FirewallAgentConfig{
			TakeoverEnabled: true,
			PublicPorts:     []FirewallPortRule{{Proto: "tcp", Port: 443, Action: "accept"}},
			Blacklist:       []BlacklistEntry{{CIDR: "198.51.100.1", TTLSec: 3600}},
		},
		DriveConfig: &DriveAgentConfig{Enabled: true, RootDir: "/srv/drive"},
		ProxyConfig: &ProxyAgentConfig{Inbounds: []ProxyAgentInbound{{ID: "n1:vless", Protocol: "vless_reality", ListenPort: 24433, Enabled: true, ConfigJSON: json.RawMessage(`{}`)}}},
		SiteConfig:  &SiteAgentConfig{Enabled: true, HTTPPort: 80, HTTPSPort: 443},
	}
	raw, err := Wrap(MsgConfigSync, "sync-7", sync)
	if err != nil {
		t.Fatalf("Wrap ConfigSync: %v", err)
	}
	var env Envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatal(err)
	}
	var dec ConfigSyncPayload
	if err := json.Unmarshal(env.Payload, &dec); err != nil {
		t.Fatal(err)
	}
	if dec.Revision != 7 || !dec.ProtectedLock || !dec.Capabilities.Mesh || dec.MeshConfig.MeshIP != "10.66.0.2" {
		t.Fatalf("ConfigSync roundtrip mismatch: %+v", dec)
	}

	// ThreatEvent, TunnelFrame, RPC, MaintenanceEvent, IPChanged
	threat := ThreatEventPayload{NodeID: "n1", SourceIP: "203.0.113.5", Category: "custom_jail", JailName: "nginx", BanHours: &bh, Count: 6, OccurredAt: time.Now().UTC()}
	if _, err := Wrap(MsgThreatEvent, "", threat); err != nil {
		t.Fatalf("Wrap ThreatEvent: %v", err)
	}
	tf := TunnelFramePayload{StreamID: "s1", Kind: "open", TargetPort: 22}
	if _, err := Wrap(MsgTunnelFrame, "s1", tf); err != nil {
		t.Fatalf("Wrap TunnelFrame: %v", err)
	}
	rpcReq := RPCRequestPayload{RequestID: "r1", Service: "drive", Method: "list", Params: map[string]string{"path": "/"}}
	if _, err := Wrap(MsgRPCRequest, "r1", rpcReq); err != nil {
		t.Fatalf("Wrap RPCRequest: %v", err)
	}
}

func TestSiteCertAndRecordHelpersAndValidation(t *testing.T) {
	now := time.Now().UTC()
	validCert, validKey := mustSelfSignedPEM(t, "blog.example.com", []string{"Test Org"}, []string{"blog.example.com"}, now.Add(-time.Hour), now.Add(90*24*time.Hour))
	expiredCert, _ := mustSelfSignedPEM(t, "", []string{"Fallback Org"}, []string{"old.example.com"}, now.Add(-100*24*time.Hour), now.Add(-5*24*time.Hour))
	_, otherKey := mustSelfSignedPEM(t, "other.example.com", nil, nil, now.Add(-time.Hour), now.Add(time.Hour))

	issuer, notAfter, daysLeft, summary := ParseCertPEMMeta(validCert)
	if issuer != "blog.example.com" || notAfter.IsZero() || daysLeft < 85 || !strings.Contains(summary, "剩余") {
		t.Fatalf("unexpected ParseCertPEMMeta: issuer=%q days=%d summary=%q", issuer, daysLeft, summary)
	}
	issuer2, _, days2, sum2 := ParseCertPEMMeta(expiredCert)
	if issuer2 != "Fallback Org" || days2 >= 0 || !strings.Contains(sum2, "已过期") || !strings.Contains(sum2, "old.example.com") {
		t.Fatalf("unexpected expired cert meta: issuer=%q days=%d summary=%q", issuer2, days2, sum2)
	}
	if i, na, d, s := ParseCertPEMMeta("not-a-pem"); i != "" || !na.IsZero() || d != 0 || s != "" {
		t.Fatalf("expected empty meta for invalid PEM")
	}

	certRec := SiteCertRecord{ID: "c1", Name: "Wild", CertPEM: validCert, KeyPEM: validKey}
	redCert := certRec.RedactedForAPI(3)
	if redCert.CertPEM != "" || redCert.KeyPEM != "" || redCert.UsedBy != 3 || redCert.Issuer != "blog.example.com" {
		t.Fatalf("RedactedForAPI cert mismatch: %+v", redCert)
	}

	// SiteRecord TLS mode & redaction
	sr := SiteRecord{
		ID:            "s1",
		Domain:        "blog.example.com",
		Type:          "proxy",
		Upstream:      "127.0.0.1:3000",
		TLSMode:       "custom",
		CustomCertPEM: validCert,
		CustomKeyPEM:  validKey,
		BasicAuthUser: "admin",
		BasicAuthHash: "$2a$10$abcdefghijklmnopqrstuv",
		BasicAuthPass: "plaintext-secret",
	}
	if sr.EffectiveTLSMode() != "custom" || !sr.UsesFileCert() {
		t.Fatalf("expected custom TLS mode with file cert")
	}
	redSR := sr.RedactedForAPI()
	if redSR.CustomKeyPEM != "" || redSR.BasicAuthHash != "" || redSR.BasicAuthPass != "" || !redSR.HasCustomCert || !redSR.HasBasicAuth || redSR.CustomCertInfo == "" {
		t.Fatalf("SiteRecord.RedactedForAPI leaked or missed flags: %+v", redSR)
	}

	// EffectiveTLSMode fallbacks
	if (SiteRecord{CertID: "c1"}).EffectiveTLSMode() != "cert_ref" {
		t.Fatal("expected CertID fallback to cert_ref")
	}
	if (SiteRecord{AutoHTTPS: true}).EffectiveTLSMode() != "auto" {
		t.Fatal("expected AutoHTTPS fallback to auto")
	}
	if (SiteRecord{}).EffectiveTLSMode() != "off" {
		t.Fatal("expected zero SiteRecord fallback to off")
	}
	if (SiteRecord{TLSMode: "http"}).EffectiveTLSMode() != "off" {
		t.Fatal("expected http alias to normalize to off")
	}

	// SiteNodeSettings defaults & normalization
	st := DefaultSiteNodeSettings("n1")
	if st.HTTPPort != 80 || st.HTTPSPort != 443 || !st.AutoOpenFirewall || !st.PassRealIP {
		t.Fatalf("unexpected DefaultSiteNodeSettings: %+v", st)
	}
	st.HTTPPort = 99999
	st.HTTPSPort = -1
	st.ACMEEmail = " admin@example.com "
	st.GlobalDirectives = "  a\r\nb  "
	normSt := st.Normalized()
	if normSt.HTTPPort != 80 || normSt.HTTPSPort != 443 || normSt.ACMEEmail != "admin@example.com" || normSt.GlobalDirectives != "a\nb" {
		t.Fatalf("unexpected Normalized settings: %+v", normSt)
	}

	// SplitSiteDomains dedupes case-insensitively across separators
	doms := SplitSiteDomains("a.com, www.a.com; A.COM\t\nb.com")
	if len(doms) != 3 || doms[0] != "a.com" || doms[1] != "www.a.com" || doms[2] != "b.com" {
		t.Fatalf("unexpected SplitSiteDomains: %v", doms)
	}

	// ValidateSiteRecord valid cases
	for _, valid := range []SiteRecord{
		{Domain: "blog.example.com", Type: "proxy", Upstream: "127.0.0.1:8080", TLSMode: "auto"},
		{Domain: ":8080", Type: "static", RootDir: "/var/www/html", TLSMode: "off"},
		{Domain: "old.example.com", Type: "redirect", Upstream: "https://new.example.com", TLSMode: "cert_ref", CertID: "c1"},
		{Domain: "custom.example.com", Type: "proxy", Upstream: "127.0.0.1:9000", TLSMode: "custom", CustomCertPEM: validCert, CustomKeyPEM: validKey},
		{Domain: "raw.example.com", CustomBlockMode: true, CustomBlock: "raw.example.com {\n\trespond \"ok\"\n}"},
	} {
		if err := ValidateSiteRecord(valid); err != nil {
			t.Errorf("expected valid site %+v, got: %v", valid, err)
		}
	}

	// ValidateSiteRecord invalid cases (including :PORT & BasicAuthHash Caddyfile injection regressions)
	badSites := []struct {
		desc string
		site SiteRecord
	}{
		{"empty domain", SiteRecord{Type: "proxy", Upstream: "127.0.0.1:80"}},
		{"brace in domain", SiteRecord{Domain: "a.com{evil}", Type: "proxy", Upstream: "127.0.0.1:80"}},
		{"non-numeric port", SiteRecord{Domain: ":abc", Type: "proxy", Upstream: "127.0.0.1:80"}},
		{"zero port", SiteRecord{Domain: ":0", Type: "proxy", Upstream: "127.0.0.1:80"}},
		{"port > 65535", SiteRecord{Domain: ":70000", Type: "proxy", Upstream: "127.0.0.1:80"}},
		{"negative port", SiteRecord{Domain: ":-80", Type: "proxy", Upstream: "127.0.0.1:80"}},
		{"empty custom block", SiteRecord{Domain: "a.com", CustomBlockMode: true, CustomBlock: "   "}},
		{"missing proxy upstream", SiteRecord{Domain: "a.com", Type: "proxy"}},
		{"injection in upstream", SiteRecord{Domain: "a.com", Type: "proxy", Upstream: "127.0.0.1:80\nfile_server"}},
		{"relative static root", SiteRecord{Domain: "a.com", Type: "static", RootDir: "www/html"}},
		{"traversal static root", SiteRecord{Domain: "a.com", Type: "static", RootDir: "/var/www/../etc"}},
		{"non-http redirect", SiteRecord{Domain: "a.com", Type: "redirect", Upstream: "javascript:alert(1)"}},
		{"unsupported type", SiteRecord{Domain: "a.com", Type: "ftp"}},
		{"unsupported tls_mode", SiteRecord{Domain: "a.com", Type: "proxy", Upstream: "127.0.0.1:80", TLSMode: "magic"}},
		{"cert_ref without cert_id", SiteRecord{Domain: "a.com", Type: "proxy", Upstream: "127.0.0.1:80", TLSMode: "cert_ref"}},
		{"custom cert missing key", SiteRecord{Domain: "a.com", Type: "proxy", Upstream: "127.0.0.1:80", TLSMode: "custom", CustomCertPEM: validCert}},
		{"custom cert/key mismatch", SiteRecord{Domain: "a.com", Type: "proxy", Upstream: "127.0.0.1:80", TLSMode: "custom", CustomCertPEM: validCert, CustomKeyPEM: otherKey}},
		{"max_body_mb out of range", SiteRecord{Domain: "a.com", Type: "proxy", Upstream: "127.0.0.1:80", MaxBodyMB: 200000}},
		{"bad basic auth user", SiteRecord{Domain: "a.com", Type: "proxy", Upstream: "127.0.0.1:80", BasicAuthUser: "bad user", BasicAuthPass: "pw"}},
		{"basic auth without pass/hash", SiteRecord{Domain: "a.com", Type: "proxy", Upstream: "127.0.0.1:80", BasicAuthUser: "admin"}},
		{"basic auth hash newline injection", SiteRecord{Domain: "a.com", Type: "proxy", Upstream: "127.0.0.1:80", BasicAuthUser: "admin", BasicAuthHash: "$2a$10$abc\n}\nfile_server /"}},
		{"basic auth hash brace injection", SiteRecord{Domain: "a.com", Type: "proxy", Upstream: "127.0.0.1:80", BasicAuthUser: "admin", BasicAuthHash: "$2a$10$abc}"}},
	}
	for _, tc := range badSites {
		if err := ValidateSiteRecord(tc.site); err == nil {
			t.Errorf("expected ValidateSiteRecord to reject %s", tc.desc)
		}
	}
}
