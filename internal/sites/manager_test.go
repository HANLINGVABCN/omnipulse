package sites

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
)

func makeSelfSignedPEM(t *testing.T, cn string) (string, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     []string{cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return string(certPEM), string(keyPEM)
}

func TestRenderCaddyfileAndValidation(t *testing.T) {
	certPEM, keyPEM := makeSelfSignedPEM(t, "cf.example.com")

	cfg := protocol.SiteAgentConfig{
		Enabled:      true,
		HTTPPort:     80,
		HTTPSPort:    443,
		ACMEEmail:    "admin@example.com",
		AutoFail2ban: true,
		Sites: []protocol.SiteRecord{
			{
				ID:               "s1",
				Domain:           "blog.example.com",
				Type:             "proxy",
				Upstream:         "https://127.0.0.1:3000",
				Enabled:          true,
				AutoHTTPS:        true,
				EncodeGzip:       true,
				AutoFail2ban:     true,
				UpstreamInsecure: true,
				MaxBodyMB:        200,
				BasicAuthUser:    "admin",
				BasicAuthHash:    "$2a$10$fakebcrypthashvalue",
				Remark:           "My Blog",
			},
			{
				ID:          "s2",
				Domain:      "static.example.com",
				Type:        "static",
				RootDir:     "/var/www/static",
				Enabled:     true,
				AutoHTTPS:   false,
				SPAFallback: true,
				DirBrowse:   true,
			},
			{
				ID:        "s3",
				Domain:    "old.example.com",
				Type:      "redirect",
				Upstream:  "https://new.example.com",
				Enabled:   true,
				AutoHTTPS: true,
			},
			{
				ID:            "s5",
				Domain:        "cf.example.com",
				Type:          "proxy",
				Upstream:      "127.0.0.1:8080",
				Enabled:       true,
				TLSMode:       "custom",
				CustomCertPEM: certPEM,
				CustomKeyPEM:  keyPEM,
			},
			{
				ID:       "s4",
				Domain:   "disabled.example.com",
				Type:     "proxy",
				Upstream: "127.0.0.1:9999",
				Enabled:  false,
			},
		},
	}

	if err := protocol.ValidateSiteRecord(cfg.Sites[3]); err != nil {
		t.Fatalf("expected valid custom cert site, got %v", err)
	}
	redacted := cfg.Sites[3].RedactedForAPI()
	if redacted.CustomKeyPEM != "" || !redacted.HasCustomCert || !strings.Contains(redacted.CustomCertInfo, "cf.example.com") {
		t.Fatalf("unexpected redacted site: %+v", redacted)
	}

	out := RenderCaddyfile(cfg, "/var/lib/omnipulse", DefaultAccessLogPath)
	for _, want := range []string{
		"email admin@example.com",
		"blog.example.com {",
		"reverse_proxy https://127.0.0.1:3000 {",
		"tls_insecure_skip_verify",
		"max_size 200MB",
		"basic_auth {",
		"admin $2a$10$fakebcrypthashvalue",
		"encode zstd gzip",
		"output file /var/log/omnipulse-sites/access.log",
		"http://static.example.com {",
		"root * /var/www/static",
		"try_files {path} /index.html",
		"file_server browse",
		"old.example.com {",
		"redir https://new.example.com{uri} permanent",
		"cf.example.com {",
		"tls /var/lib/omnipulse/caddy/certs/s5.crt /var/lib/omnipulse/caddy/certs/s5.key",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("rendered Caddyfile missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "disabled.example.com") {
		t.Fatalf("disabled site should not appear in Caddyfile:\n%s", out)
	}

	// Reject injection, path traversal, invalid custom cert & invalid basic auth user
	for _, bad := range []protocol.SiteRecord{
		{Domain: "evil.com { exec }", Type: "proxy", Upstream: "127.0.0.1:80"},
		{Domain: "ok.com", Type: "proxy", Upstream: "127.0.0.1:80; bad"},
		{Domain: "ok.com", Type: "static", RootDir: "/var/www/../../etc"},
		{Domain: "ok.com", Type: "redirect", Upstream: "javascript:alert(1)"},
		{Domain: "ok.com", Type: "proxy", Upstream: "127.0.0.1:80", TLSMode: "custom", CustomCertPEM: "bad", CustomKeyPEM: "bad"},
		{Domain: "ok.com", Type: "proxy", Upstream: "127.0.0.1:80", BasicAuthUser: "bad user", BasicAuthPass: "123"},
	} {
		if err := protocol.ValidateSiteRecord(bad); err == nil {
			t.Fatalf("expected validation error for %+v", bad)
		}
	}

	// Access log JSON formatter
	rawJSON := `{"ts":1765000000,"status":404,"size":123,"request":{"client_ip":"198.51.100.23","host":"blog.example.com","method":"GET","uri":"/.env"}}`
	formatted := formatAccessLogLine(rawJSON)
	if !strings.Contains(formatted, "198.51.100.23") || !strings.Contains(formatted, "/.env") || !strings.Contains(formatted, "-> 404") {
		t.Fatalf("unexpected formatted access log: %s", formatted)
	}
}

func TestDiagnoseSiteStaticAndCustomCert(t *testing.T) {
	dir := t.TempDir()
	webRoot := filepath.Join(dir, "www")
	_ = os.MkdirAll(webRoot, 0755)
	_ = os.WriteFile(filepath.Join(webRoot, "index.html"), []byte("<h1>hi</h1>"), 0644)
	certPEM, keyPEM := makeSelfSignedPEM(t, "test.local")

	mgr := NewManager(dir, nil)
	res := mgr.diagnoseSite(context.Background(), DiagnoseRequest{
		Site: protocol.SiteRecord{
			ID:            "s-diag",
			Domain:        ":8088",
			Type:          "static",
			RootDir:       webRoot,
			Enabled:       true,
			TLSMode:       "custom",
			CustomCertPEM: certPEM,
			CustomKeyPEM:  keyPEM,
		},
		HTTPPort:  8088,
		HTTPSPort: 8443,
	})
	foundBackendOK := false
	foundTLSOK := false
	for _, c := range res.Checks {
		if c.Key == "backend" && c.Status == "ok" {
			foundBackendOK = true
		}
		if c.Key == "tls" && c.Status == "ok" && strings.Contains(c.Detail, "test.local") {
			foundTLSOK = true
		}
	}
	if !foundBackendOK || !foundTLSOK {
		t.Fatalf("expected backend & custom tls ok in diagnose result, got %+v", res)
	}
}

func TestSitesLazyNoAutoDownloadAndUninstall(t *testing.T) {
	dir := t.TempDir()
	mgr := NewManager(dir, nil)
	if st := mgr.Status(); st.CaddyInstalled {
		t.Skip("system caddy exists in PATH on test machine")
	}
	err := mgr.Apply(context.Background(), &protocol.SiteAgentConfig{
		Enabled: true,
		Sites:   []protocol.SiteRecord{{ID: "s1", Domain: "a.example.com", Type: "proxy", Upstream: "127.0.0.1:8080", Enabled: true}},
	})
	if err == nil || !strings.Contains(err.Error(), "尚未安装") {
		t.Fatalf("expected Apply to refuse when Caddy is not installed, got: %v", err)
	}
	binPath := filepath.Join(dir, "bin", "caddy")
	_ = os.MkdirAll(filepath.Dir(binPath), 0755)
	_ = os.WriteFile(binPath, []byte("fake"), 0755)
	if !mgr.Status().CaddyInstalled {
		t.Fatalf("expected CaddyInstalled=true after placing binary")
	}
	if err := mgr.Uninstall(); err != nil {
		t.Fatalf("Uninstall failed: %v", err)
	}
	if _, err := os.Stat(binPath); !os.IsNotExist(err) {
		t.Fatalf("expected caddy binary to be deleted after Uninstall")
	}
	if mgr.Status().CaddyInstalled {
		t.Fatalf("expected CaddyInstalled=false after Uninstall")
	}
}

func TestRenderCaddyfileGlobalEngineSettings(t *testing.T) {
	baseSites := []protocol.SiteRecord{
		{
			ID:        "p1",
			Domain:    "proxy.example.com",
			Type:      "proxy",
			Upstream:  "127.0.0.1:3000",
			Enabled:   true,
			AutoHTTPS: true,
		},
		{
			ID:              "p2",
			Domain:          "custom.example.com",
			Type:            "proxy",
			Upstream:        "127.0.0.1:4000",
			Enabled:         true,
			CustomBlockMode: true,
			CustomBlock:     "custom.example.com {\n\trequest_header X-Real-IP {http.request.header.CF-Connecting-IP}\n\treverse_proxy 127.0.0.1:4000\n}\n",
		},
		{
			ID:        "s1",
			Domain:    "static.example.com",
			Type:      "static",
			RootDir:   "/var/www/demo",
			Enabled:   true,
			AutoHTTPS: true,
		},
	}

	// 1. DisableHTTP3 + PassRealIP + plain GlobalDirectives
	cfg1 := protocol.SiteAgentConfig{
		Enabled:          true,
		HTTPPort:         80,
		HTTPSPort:        443,
		DisableHTTP3:     true,
		PassRealIP:       true,
		GlobalDirectives: "grace_period 5s",
		Sites:            baseSites,
	}
	out1 := RenderCaddyfile(cfg1, "/var/lib/omnipulse", DefaultAccessLogPath)
	for _, want := range []string{
		"\tservers {\n\t\tprotocols h1 h2\n\t}",
		"\tgrace_period 5s",
		"\trequest_header X-Real-IP {client_ip}",
		"\trequest_header X-Real-IP {http.request.header.CF-Connecting-IP}",
		"\theader Alt-Svc \"clear\"",
	} {
		if !strings.Contains(out1, want) {
			t.Fatalf("out1 missing %q:\n%s", want, out1)
		}
	}
	// Only p1 should have auto-injected {client_ip}; p2 already has X-Real-IP, s1 is static
	if strings.Count(out1, "request_header X-Real-IP {client_ip}") != 1 {
		t.Fatalf("expected exactly 1 auto-injected X-Real-IP header, got:\n%s", out1)
	}

	// 2. DisableHTTP3 merged into user's existing unnamed servers { ... } block without duplicating
	cfg2 := protocol.SiteAgentConfig{
		Enabled:          true,
		HTTPPort:         80,
		HTTPSPort:        443,
		DisableHTTP3:     true,
		PassRealIP:       false,
		GlobalDirectives: "servers {\n\ttrusted_proxies static 10.66.0.0/16\n}",
		Sites:            baseSites[:1],
	}
	out2 := RenderCaddyfile(cfg2, "/var/lib/omnipulse", DefaultAccessLogPath)
	if strings.Count(out2, "servers {") != 1 {
		t.Fatalf("expected protocols merged into existing servers block (single servers block), got:\n%s", out2)
	}
	if !strings.Contains(out2, "protocols h1 h2") || !strings.Contains(out2, "trusted_proxies static 10.66.0.0/16") {
		t.Fatalf("expected both protocols and trusted_proxies in servers block:\n%s", out2)
	}
	if strings.Contains(out2, "X-Real-IP") {
		t.Fatalf("expected no X-Real-IP injection when PassRealIP=false:\n%s", out2)
	}

	// 3. Named servers block only: inject protocols into it AND emit an unnamed default block; strip stray h3
	cfg3 := cfg2
	cfg3.GlobalDirectives = "servers :443 {\n\tprotocols h1 h2 h3\n\ttimeouts {\n\t\tread_body 10s\n\t}\n}\nservers :80 {\n\ttrusted_proxies static 10.0.0.0/8\n}"
	out3 := RenderCaddyfile(cfg3, "/var/lib/omnipulse", DefaultAccessLogPath)
	if strings.Contains(out3, "h3") {
		t.Fatalf("expected h3 stripped when DisableHTTP3=true:\n%s", out3)
	}
	if strings.Count(out3, "protocols h1 h2") != 3 {
		t.Fatalf("expected protocols h1 h2 in unnamed + both named servers blocks:\n%s", out3)
	}
	if !strings.Contains(out3, "\tservers {\n\t\tprotocols h1 h2\n\t}") || !strings.Contains(out3, "read_body 10s") {
		t.Fatalf("expected unnamed default servers block and preserved sub-blocks:\n%s", out3)
	}
}

func TestCheckGlobalEngineSettings(t *testing.T) {
	if err := CheckGlobalEngineSettings(true, "grace_period 5s\nservers {\n\ttrusted_proxies static 10.66.0.0/16\n}"); err != nil {
		t.Fatalf("expected valid directives, got %v", err)
	}
	if err := CheckGlobalEngineSettings(false, "servers {\n\tprotocols h1 h2 h3\n}"); err != nil {
		t.Fatalf("h3 allowed when DisableHTTP3=false, got %v", err)
	}
	if err := CheckGlobalEngineSettings(true, "servers {\n\tprotocols h1 h2 h3\n}"); err == nil || !strings.Contains(err.Error(), "h3") {
		t.Fatalf("expected h3 conflict error, got %v", err)
	}
	if err := CheckGlobalEngineSettings(false, "}\nevil.example.com {\n\trespond hi\n"); err == nil {
		t.Fatalf("expected error for directives escaping the global block")
	}
	if err := CheckGlobalEngineSettings(false, "servers {\n\ttrusted_proxies static 10.0.0.0/8"); err == nil {
		t.Fatalf("expected error for unclosed brace")
	}
}
