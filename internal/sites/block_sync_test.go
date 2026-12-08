package sites

import (
	"strings"
	"testing"

	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
)

func TestRenderAndParseSingleSiteBlockRoundTrip(t *testing.T) {
	orig := protocol.SiteRecord{
		ID:               "site-abc",
		Domain:           "app.example.com",
		Type:             "proxy",
		Upstream:         "https://127.0.0.1:8443",
		Enabled:          true,
		TLSMode:          "cert_ref",
		CertID:           "cert123",
		EncodeGzip:       true,
		AutoFail2ban:     true,
		UpstreamInsecure: true,
		MaxBodyMB:        500,
		ExtraDirectives:  "header X-Robots-Tag noindex",
		Remark:           "App Demo",
	}

	blk := RenderSingleSiteFormBlock(orig, false, "/var/lib/omnipulse", DefaultAccessLogPath)
	for _, want := range []string{
		"app.example.com {",
		"tls /var/lib/omnipulse/caddy/certs/cert_cert123.crt /var/lib/omnipulse/caddy/certs/cert_cert123.key",
		"max_size 500MB",
		"tls_insecure_skip_verify",
		"tls_server_name {http.request.host}",
		"header X-Robots-Tag noindex",
	} {
		if !strings.Contains(blk, want) {
			t.Fatalf("rendered block missing %q:\n%s", want, blk)
		}
	}

	parsed, warns, err := ParseSingleSiteBlockToForm(blk, protocol.SiteRecord{ID: "site-abc"})
	if err != nil {
		t.Fatalf("ParseSingleSiteBlockToForm: %v", err)
	}
	if parsed.Domain != "app.example.com" || parsed.Type != "proxy" || parsed.Upstream != "https://127.0.0.1:8443" {
		t.Fatalf("unexpected basic parsed fields: %+v", parsed)
	}
	if parsed.TLSMode != "cert_ref" || parsed.CertID != "cert123" || !parsed.UpstreamInsecure || parsed.MaxBodyMB != 500 || !parsed.EncodeGzip || !parsed.AutoFail2ban {
		t.Fatalf("unexpected parsed flags: %+v", parsed)
	}
	if !strings.Contains(parsed.ExtraDirectives, "header X-Robots-Tag noindex") || len(warns) == 0 {
		t.Fatalf("expected extra directives preserved with warning, got extra=%q warns=%v", parsed.ExtraDirectives, warns)
	}
}

func TestRenderCustomBlockOverridesSingleSiteOnly(t *testing.T) {
	cfg := protocol.SiteAgentConfig{
		Enabled:   true,
		HTTPPort:  80,
		HTTPSPort: 443,
		Sites: []protocol.SiteRecord{
			{
				ID:              "s1",
				Domain:          "a.example.com",
				Type:            "proxy",
				Upstream:        "127.0.0.1:3000",
				Enabled:         true,
				CustomBlockMode: true,
				CustomBlock:     "a.example.com {\n\trespond \"hello-custom\"\n}",
			},
			{
				ID:        "s2",
				Domain:    "b.example.com",
				Type:      "static",
				RootDir:   "/var/www/b",
				Enabled:   true,
				AutoHTTPS: true,
			},
		},
	}
	out := RenderCaddyfile(cfg, "/var/lib/omnipulse", DefaultAccessLogPath)
	if !strings.Contains(out, `respond "hello-custom"`) || strings.Contains(out, "127.0.0.1:3000") {
		t.Fatalf("expected s1 custom block to take priority:\n%s", out)
	}
	if !strings.Contains(out, "root * /var/www/b") {
		t.Fatalf("expected s2 form block to remain unaffected:\n%s", out)
	}
}

func TestSingleSiteUncheckedAutoFail2banEmitsNoExtraLog(t *testing.T) {
	s := protocol.SiteRecord{
		ID:           "s-nolog",
		Domain:       "clean.example.com",
		Type:         "static",
		RootDir:      "/var/www/clean",
		Enabled:      true,
		AutoHTTPS:    true,
		AutoFail2ban: false,
	}
	blk := RenderSingleSiteFormBlock(s, true, "/var/lib/omnipulse", DefaultAccessLogPath)
	if strings.Contains(blk, "access.log") || strings.Contains(blk, "\tlog {") {
		t.Fatalf("expected no log block when site.AutoFail2ban=false, got:\n%s", blk)
	}
}

func TestLongCertIDNoTruncation(t *testing.T) {
	longID := "30aa16ffe2b3ea1a7e926656462bdff812b89609ab8e1f55e17fea9adc70b393"
	s := protocol.SiteRecord{
		ID:      "site-long",
		Domain:  "test.example.com",
		Type:    "static",
		RootDir: "/var/www/demo",
		TLSMode: "cert_ref",
		CertID:  longID,
	}
	base := CertFileBaseForSite(s)
	if base != "cert_"+longID {
		t.Fatalf("unexpected CertFileBaseForSite: %q", base)
	}
	if SafeCertFileBase(base) != base {
		t.Fatalf("SafeCertFileBase truncated cert base: %q -> %q", base, SafeCertFileBase(base))
	}
	blk := RenderSingleSiteFormBlock(s, false, "/var/lib/omnipulse", DefaultAccessLogPath)
	if !strings.Contains(blk, "/caddy/certs/"+base+".crt") {
		t.Fatalf("rendered block missing full cert path:\n%s", blk)
	}
}
