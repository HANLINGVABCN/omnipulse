package sites

import (
	"strings"
	"testing"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
)

func TestParseGlobalCaddyfileRoundTripAndSync(t *testing.T) {
	createdAt := time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC)
	existingSettings := protocol.SiteNodeSettings{
		NodeID:           "n1",
		Enabled:          true,
		HTTPPort:         80,
		HTTPSPort:        443,
		ACMEEmail:        "old@example.com",
		AutoOpenFirewall: true,
		AutoFail2ban:     true,
		DisableHTTP3:     true,
		PassRealIP:       true,
		GlobalDirectives: "servers {\n\ttrusted_proxies static 10.66.0.0/16\n}\ngrace_period 5s",
	}
	existingSites := []protocol.SiteRecord{
		{
			ID: "site-api", NodeID: "n1", Domain: "api.example.com", Type: "proxy", Upstream: "10.66.0.3:5000",
			Enabled: true, TLSMode: "cert_ref", CertID: "wild", EncodeGzip: true, CreatedAt: createdAt,
		},
		{
			ID: "site-old", NodeID: "n1", Domain: "remove-me.example.com", Type: "proxy", Upstream: "127.0.0.1:9000",
			Enabled: true, TLSMode: "auto", AutoHTTPS: true,
		},
		{
			ID: "site-stopped", NodeID: "n1", Domain: "paused.example.com", Type: "static", RootDir: "/var/www/paused",
			Enabled: false, TLSMode: "off",
		},
	}

	// 1. Render canonical global Caddyfile and parse it right back -> lossless round-trip!
	rendered := RenderCaddyfile(protocol.SiteAgentConfig{
		Enabled:          true,
		HTTPPort:         existingSettings.HTTPPort,
		HTTPSPort:        existingSettings.HTTPSPort,
		ACMEEmail:        existingSettings.ACMEEmail,
		AutoFail2ban:     existingSettings.AutoFail2ban,
		DisableHTTP3:     existingSettings.DisableHTTP3,
		PassRealIP:       existingSettings.PassRealIP,
		GlobalDirectives: existingSettings.GlobalDirectives,
		Sites:            existingSites,
	}, "/var/lib/omnipulse", DefaultAccessLogPath)

	res, err := ParseGlobalCaddyfile(rendered, existingSettings, existingSites)
	if err != nil {
		t.Fatalf("ParseGlobalCaddyfile round-trip: %v", err)
	}
	if !res.Settings.DisableHTTP3 || !res.Settings.PassRealIP || res.Settings.ACMEEmail != "old@example.com" {
		t.Fatalf("unexpected round-trip settings: %+v", res.Settings)
	}
	if strings.Contains(res.Settings.GlobalDirectives, "protocols h1 h2") {
		t.Fatalf("auto protocols h1 h2 should not duplicate into GlobalDirectives: %q", res.Settings.GlobalDirectives)
	}
	if !strings.Contains(res.Settings.GlobalDirectives, "trusted_proxies static 10.66.0.0/16") || !strings.Contains(res.Settings.GlobalDirectives, "grace_period 5s") {
		t.Fatalf("expected custom global directives preserved: %q", res.Settings.GlobalDirectives)
	}
	if len(res.Sites) != 2 || len(res.KeptDisabled) != 1 || res.KeptDisabled[0].ID != "site-stopped" || len(res.DeletedSiteIDs) != 0 {
		t.Fatalf("unexpected site counts: sites=%d disabled=%d deleted=%v", len(res.Sites), len(res.KeptDisabled), res.DeletedSiteIDs)
	}
	if res.Sites[0].ID != "site-api" || !res.Sites[0].CreatedAt.Equal(createdAt) {
		t.Fatalf("expected matched existing site-api ID & CreatedAt preserved: %+v", res.Sites[0])
	}
	// Auto-injected request_header X-Real-IP {client_ip} and header Alt-Svc "clear" should be stripped on round-trip
	if strings.Contains(res.Sites[0].CustomBlock, RealIPHeaderDirective) || strings.Contains(res.Sites[0].CustomBlock, ClearAltSvcHeaderDirective) {
		t.Fatalf("expected boilerplate auto lines stripped on round-trip:\n%s", res.Sites[0].CustomBlock)
	}

	// 2. User edits global Caddyfile directly: changes ports/email, disables H3 toggle (removes protocols),
	// updates api upstream + adds header, deletes remove-me.example.com, adds brand-new site blog.example.com,
	// and removes auto X-Real-IP lines -> PassRealIP cleanly turns false!
	edited := strings.Join([]string{
		"{",
		"\tadmin unix//var/lib/omnipulse/caddy/admin.sock",
		"\thttp_port 8080",
		"\thttps_port 8443",
		"\temail new@example.com",
		"\tgrace_period 10s",
		"}",
		"",
		"# Updated API",
		"api.example.com {",
		"\ttls /var/lib/omnipulse/caddy/certs/cert_wild.crt /var/lib/omnipulse/caddy/certs/cert_wild.key",
		"\theader X-Env prod",
		"\treverse_proxy 10.66.0.9:6000",
		"}",
		"",
		"blog.example.com {",
		"\troot * /var/www/blog",
		"\tfile_server",
		"}",
		"",
	}, "\n")

	res2, err := ParseGlobalCaddyfile(edited, existingSettings, existingSites)
	if err != nil {
		t.Fatalf("ParseGlobalCaddyfile edited: %v", err)
	}
	if res2.Settings.HTTPPort != 8080 || res2.Settings.HTTPSPort != 8443 || res2.Settings.ACMEEmail != "new@example.com" || res2.Settings.DisableHTTP3 || res2.Settings.PassRealIP {
		t.Fatalf("unexpected edited settings: %+v", res2.Settings)
	}
	if res2.Settings.GlobalDirectives != "grace_period 10s" {
		t.Fatalf("unexpected edited GlobalDirectives: %q", res2.Settings.GlobalDirectives)
	}
	if len(res2.Sites) != 2 || len(res2.DeletedSiteIDs) != 1 || res2.DeletedSiteIDs[0] != "site-old" || len(res2.KeptDisabled) != 1 {
		t.Fatalf("unexpected edited site sync: sites=%d deleted=%v disabled=%d", len(res2.Sites), res2.DeletedSiteIDs, len(res2.KeptDisabled))
	}
	if res2.Sites[0].ID != "site-api" || res2.Sites[0].Upstream != "10.66.0.9:6000" || res2.Sites[0].ExtraDirectives != "header X-Env prod" || res2.Sites[0].Remark != "Updated API" {
		t.Fatalf("unexpected synced site-api: %+v", res2.Sites[0])
	}
	if res2.Sites[1].ID != "" || res2.Sites[1].Domain != "blog.example.com" || res2.Sites[1].Type != "static" || res2.Sites[1].RootDir != "/var/www/blog" {
		t.Fatalf("unexpected new site blog: %+v", res2.Sites[1])
	}
}

func TestParseGlobalCaddyfileRejectsInvalidInputs(t *testing.T) {
	st := protocol.DefaultSiteNodeSettings("n1")
	for _, tc := range []struct {
		name string
		raw  string
	}{
		{"duplicate_global", "{\n\temail a@b.com\n}\n{\n\temail c@d.com\n}\n"},
		{"duplicate_domain", "a.example.com {\n\trespond ok\n}\na.example.com {\n\trespond ok2\n}\n"},
		{"unclosed_brace", "a.example.com {\n\trespond ok\n"},
		{"bad_http_port", "{\n\thttp_port 99999\n}\n"},
		{"bare_top_directive", "encode gzip\n"},
	} {
		if _, err := ParseGlobalCaddyfile(tc.raw, st, nil); err == nil {
			t.Fatalf("case %s: expected error, got nil", tc.name)
		}
	}
}
