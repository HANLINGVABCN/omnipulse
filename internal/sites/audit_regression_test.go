package sites

import (
	"strings"
	"testing"

	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
)

func TestAuditRegressions_CaddyfileInjectionSanitization(t *testing.T) {
	site := protocol.SiteRecord{
		ID:            "s1",
		Domain:        "app.example.com",
		Type:          "proxy",
		Upstream:      "http://127.0.0.1:8080",
		Enabled:       true,
		Remark:        "hello\rrespond \"injected\" 200",
		BasicAuthUser: "admin",
		BasicAuthHash: "$2a$14$hash\n}\nrespond \"pwned\" 200\n{",
	}
	blk := RenderSingleSiteFormBlock(site, false, t.TempDir(), "")
	if strings.Contains(blk, "\r") {
		t.Fatalf("CR must be sanitized from Remark:\n%s", blk)
	}
	// Remark must stay on a single comment line
	for _, line := range strings.Split(blk, "\n") {
		if strings.Contains(line, "injected") && !strings.HasPrefix(line, "# ") {
			t.Fatalf("Remark broke out of comment line:\n%s", blk)
		}
	}
	// Malicious BasicAuthHash must be rejected and NOT rendered
	if strings.Contains(blk, "basic_auth") || strings.Contains(blk, "pwned") {
		t.Fatalf("malicious BasicAuthHash must not be emitted into Caddyfile:\n%s", blk)
	}

	// ACMEEmail with tab/newline must be omitted in RenderCaddyfile
	cf := RenderCaddyfile(protocol.SiteAgentConfig{
		Enabled:   true,
		ACMEEmail: "ops@example.com\tinjected",
		Sites: []protocol.SiteRecord{{
			ID:       "s2",
			Domain:   "ok.example.com",
			Type:     "proxy",
			Upstream: "http://127.0.0.1:8080",
			Enabled:  true,
		}},
	}, t.TempDir(), "")
	if strings.Contains(cf, "email ops@example.com") {
		t.Fatalf("ACMEEmail containing tab must not be emitted:\n%s", cf)
	}
}
