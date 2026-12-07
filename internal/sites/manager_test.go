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
