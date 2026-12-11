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

func TestPatchSingleSiteBlockPreservesComplexReverseProxyAndDirectives(t *testing.T) {
	origBlock := strings.Join([]string{
		"# Production API",
		"api.example.com {",
		"\ttls /var/lib/omnipulse/caddy/certs/cert_oldcert.crt /var/lib/omnipulse/caddy/certs/cert_oldcert.key",
		"\tencode zstd gzip",
		"\tredir / /management.html permanent",
		"\treverse_proxy 10.66.0.3:53412 { # primary backend",
		"\t\theader_up Host {upstream_hostport}",
		"\t\theader_up X-Custom-Foo bar",
		"\t\tflush_interval -1",
		"\t}",
		"\theader Strict-Transport-Security \"max-age=31536000\"",
		"\t# keep this comment",
		"}",
		"",
		"legacy.example.com {",
		"\tredir https://api.example.com{uri} permanent",
		"}",
		"",
	}, "\n")

	parsed, caps, _, err := InspectSingleSiteBlock(origBlock, protocol.SiteRecord{ID: "site-api"})
	if err != nil {
		t.Fatalf("InspectSingleSiteBlock: %v", err)
	}
	if caps.RoutingLocked {
		t.Fatalf("path-scoped redir + single reverse_proxy should NOT lock routing: %+v", caps)
	}
	if !caps.HasAdvanced {
		t.Fatalf("expected HasAdvanced=true for custom subdirectives & redir, got %+v", caps)
	}
	if parsed.Domain != "api.example.com" || parsed.Type != "proxy" || parsed.Upstream != "10.66.0.3:53412" || parsed.CertID != "oldcert" || !parsed.EncodeGzip {
		t.Fatalf("unexpected inspected fields: %+v", parsed)
	}

	// Patch basic form fields: domain, upstream, insecure TLS, cert_ref, max_body, fail2ban, disable gzip
	form := parsed
	form.Domain = "api2.example.com"
	form.Upstream = "https://10.66.0.9:8443"
	form.UpstreamInsecure = true
	form.TLSMode = "cert_ref"
	form.CertID = "newcert"
	form.EncodeGzip = false
	form.MaxBodyMB = 250
	form.AutoFail2ban = true
	form.Remark = "Production API v2"

	patched, err := PatchSingleSiteBlockFromForm(origBlock, form, true, "/var/lib/omnipulse", DefaultAccessLogPath)
	if err != nil {
		t.Fatalf("PatchSingleSiteBlockFromForm: %v", err)
	}
	for _, want := range []string{
		"# Production API v2",
		"api2.example.com {",
		"tls /var/lib/omnipulse/caddy/certs/cert_newcert.crt /var/lib/omnipulse/caddy/certs/cert_newcert.key",
		"max_size 250MB",
		"output file /var/log/omnipulse-sites/access.log",
		"redir / /management.html permanent",
		"reverse_proxy https://10.66.0.9:8443 { # primary backend",
		"header_up Host {upstream_hostport}",
		"header_up X-Custom-Foo bar",
		"flush_interval -1",
		"tls_insecure_skip_verify",
		"tls_server_name {http.request.host}",
		`header Strict-Transport-Security "max-age=31536000"`,
		"# keep this comment",
		"legacy.example.com {",
		"redir https://api.example.com{uri} permanent",
	} {
		if !strings.Contains(patched, want) {
			t.Fatalf("patched block missing %q:\n%s", want, patched)
		}
	}
	if strings.Contains(patched, "encode zstd gzip") || strings.Contains(patched, "cert_oldcert") || strings.Contains(patched, "10.66.0.3:53412") {
		t.Fatalf("patched block kept stale form values:\n%s", patched)
	}

	// Uncheck UpstreamInsecure: should remove transport http block while preserving header_up/flush_interval
	form.UpstreamInsecure = false
	patched2, err := PatchSingleSiteBlockFromForm(patched, form, true, "/var/lib/omnipulse", DefaultAccessLogPath)
	if err != nil {
		t.Fatalf("second PatchSingleSiteBlockFromForm: %v", err)
	}
	if strings.Contains(patched2, "tls_insecure_skip_verify") || strings.Contains(patched2, "transport http") {
		t.Fatalf("expected empty transport block removed:\n%s", patched2)
	}
	for _, keep := range []string{"header_up X-Custom-Foo bar", "flush_interval -1", "redir / /management.html permanent"} {
		if !strings.Contains(patched2, keep) {
			t.Fatalf("second patch dropped custom directive %q:\n%s", keep, patched2)
		}
	}
}

func TestInspectAndPatchMultiHandleLocksOnlyRoutingAndPathAuth(t *testing.T) {
	complexBlock := strings.Join([]string{
		"portal.example.com {",
		"\ttls {",
		"\t\tdns cloudflare {env.CF_API_TOKEN}",
		"\t}",
		"\tbasic_auth /admin/* {",
		"\t\tadmin $2a$10$hash1",
		"\t\toperator $2a$10$hash2",
		"\t}",
		"\thandle /api/* {",
		"\t\treverse_proxy 127.0.0.1:8080",
		"\t}",
		"\thandle {",
		"\t\troot * /var/www/portal",
		"\t\tfile_server",
		"\t}",
		"}",
		"",
	}, "\n")

	parsed, caps, _, err := InspectSingleSiteBlock(complexBlock, protocol.SiteRecord{ID: "site-portal"})
	if err != nil {
		t.Fatalf("InspectSingleSiteBlock: %v", err)
	}
	if !caps.RoutingLocked || !caps.BasicAuthLocked || !caps.TLSLocked {
		t.Fatalf("expected routing/basic_auth/tls locks, got %+v", caps)
	}
	if parsed.TLSMode != "custom_raw" || parsed.Upstream != "127.0.0.1:8080" {
		t.Fatalf("unexpected parsed metadata: %+v", parsed)
	}

	// Safely patch domain, gzip, and max_body without touching custom tls, basic_auth /admin/*, or handle blocks
	form := parsed
	form.Domain = "portal2.example.com"
	form.EncodeGzip = true
	form.MaxBodyMB = 100
	patched, err := PatchSingleSiteBlockFromForm(complexBlock, form, false, "/var/lib/omnipulse", DefaultAccessLogPath)
	if err != nil {
		t.Fatalf("PatchSingleSiteBlockFromForm: %v", err)
	}
	for _, want := range []string{
		"portal2.example.com {",
		"dns cloudflare {env.CF_API_TOKEN}",
		"encode zstd gzip",
		"max_size 100MB",
		"basic_auth /admin/* {",
		"operator $2a$10$hash2",
		"handle /api/* {",
		"reverse_proxy 127.0.0.1:8080",
		"root * /var/www/portal",
	} {
		if !strings.Contains(patched, want) {
			t.Fatalf("patched complex block missing %q:\n%s", want, patched)
		}
	}
}

func TestInjectRealIPHeaderIfNeeded(t *testing.T) {
	// 1. Proxy block with nested log block -> injects with single top-level indent (not nested indent!)
	blk := strings.Join([]string{
		"bot.example.com {",
		"\tlog {",
		"\t\toutput file /var/log/omnipulse-sites/access.log {",
		"\t\t\troll_size 20mb",
		"\t\t}",
		"\t}",
		"\t# request_header X-Real-IP {remote_host}",
		"\treverse_proxy 10.66.0.3:61948",
		"}",
		"",
	}, "\n")
	out := InjectRealIPHeaderIfNeeded(blk)
	if !strings.Contains(out, "\n\trequest_header X-Real-IP {client_ip}\n}") {
		t.Fatalf("expected single-tab request_header before closing brace, got:\n%s", out)
	}

	// 2. Already sets X-Real-IP (case-insensitive) -> do NOT duplicate
	already := "a.example.com {\n\treverse_proxy 127.0.0.1:3000 {\n\t\theader_up x-real-ip {remote_host}\n\t}\n}\n"
	if got := InjectRealIPHeaderIfNeeded(already); got != already {
		t.Fatalf("expected block with existing X-Real-IP unchanged, got:\n%s", got)
	}

	// 3. Static site -> untouched
	staticBlk := "s.example.com {\n\troot * /var/www/html\n\tfile_server\n}\n"
	if got := InjectRealIPHeaderIfNeeded(staticBlk); got != staticBlk {
		t.Fatalf("expected static block unchanged, got:\n%s", got)
	}
}

func TestExtraDirectivesBidirectionalSync(t *testing.T) {
	orig := strings.Join([]string{
		"app.example.com {",
		"\tencode zstd gzip",
		"\tredir / /dashboard permanent",
		"\treverse_proxy 127.0.0.1:8080 {",
		"\t\theader_up X-Foo bar",
		"\t}",
		"\theader X-Frame-Options SAMEORIGIN",
		"\t# user note",
		"}",
		"",
	}, "\n")

	parsed, _, _, err := InspectSingleSiteBlock(orig, protocol.SiteRecord{ID: "s-extra"})
	if err != nil {
		t.Fatalf("InspectSingleSiteBlock: %v", err)
	}
	wantExtra := "redir / /dashboard permanent\nheader X-Frame-Options SAMEORIGIN"
	if parsed.ExtraDirectives != wantExtra {
		t.Fatalf("expected clean dedented ExtraDirectives=%q, got %q", wantExtra, parsed.ExtraDirectives)
	}

	// 1. Add a directive in ExtraDirectives -> reflected in block while reverse_proxy subdirectives & comment survive
	form := parsed
	form.ExtraDirectives = parsed.ExtraDirectives + "\nheader X-Robots-Tag noindex"
	patched, err := PatchSingleSiteBlockFromForm(orig, form, false, "/var/lib/omnipulse", DefaultAccessLogPath)
	if err != nil {
		t.Fatalf("PatchSingleSiteBlockFromForm add extra: %v", err)
	}
	for _, want := range []string{
		"\tredir / /dashboard permanent",
		"\theader X-Frame-Options SAMEORIGIN",
		"\theader X-Robots-Tag noindex",
		"\t\theader_up X-Foo bar",
		"\t# user note",
	} {
		if !strings.Contains(patched, want) {
			t.Fatalf("patched missing %q:\n%s", want, patched)
		}
	}

	// 2. Clear ExtraDirectives -> removes only extra directives, keeps reverse_proxy & header_up & comment
	form.ExtraDirectives = ""
	cleared, err := PatchSingleSiteBlockFromForm(patched, form, false, "/var/lib/omnipulse", DefaultAccessLogPath)
	if err != nil {
		t.Fatalf("PatchSingleSiteBlockFromForm clear extra: %v", err)
	}
	if strings.Contains(cleared, "X-Robots-Tag") || strings.Contains(cleared, "X-Frame-Options") || strings.Contains(cleared, "/dashboard") {
		t.Fatalf("expected extra directives cleared:\n%s", cleared)
	}
	if !strings.Contains(cleared, "header_up X-Foo bar") || !strings.Contains(cleared, "# user note") {
		t.Fatalf("clearing extra directives must keep reverse_proxy subdirectives & comments:\n%s", cleared)
	}

	// 3. Unbalanced braces in ExtraDirectives must be rejected cleanly
	form.ExtraDirectives = "handle_errors {\n\trespond \"err\""
	if _, err := PatchSingleSiteBlockFromForm(cleared, form, false, "/var/lib/omnipulse", DefaultAccessLogPath); err == nil {
		t.Fatalf("expected error for unclosed brace in ExtraDirectives")
	}
}
