package master

import (
	"strings"
	"testing"

	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
)

func TestParseBanPolicyConfigYAMLAndJSON(t *testing.T) {
	pol := protocol.DefaultFirewallBanPolicy()
	pol.BaseBanHours = 48
	pol.CustomJails = []protocol.CustomLogJail{
		{
			Name:        "nginx-probe",
			Enabled:     true,
			Nodes:       []string{"seattle"},
			Source:      "/var/log/nginx/access.log",
			Pattern:     `^(?P<ip>[0-9a-fA-F:.]+)\s+.*"/\.env"`,
			IgnoreRegex: `Googlebot`,
			WindowSec:   300,
			Threshold:   2,
			BanHours:    0,
			Remark:      "test jail",
		},
	}

	yml := formatBanPolicyYAML(pol)
	if !strings.Contains(yml, "custom_jails:") || !strings.Contains(yml, "nginx-probe") {
		t.Fatalf("expected YAML output to contain custom_jails:\n%s", yml)
	}
	parsed, err := parseBanPolicyConfigText("yaml", yml)
	if err != nil {
		t.Fatalf("parseBanPolicyConfigText yaml failed: %v", err)
	}
	if parsed.BaseBanHours != 48 || len(parsed.CustomJails) != 1 || parsed.CustomJails[0].Name != "nginx-probe" || parsed.CustomJails[0].BanHours != 0 {
		t.Fatalf("round-trip mismatch: %+v", parsed)
	}

	// Reject AI/user field typo (KnownFields strict mode)
	if _, err := parseBanPolicyConfigText("yaml", "enabled: true\nbantime: 999\n"); err == nil {
		t.Fatalf("expected error on unknown YAML field 'bantime'")
	}
	if _, err := parseBanPolicyConfigText("json", `{"enabled":true,"unknown_key":1}`); err == nil {
		t.Fatalf("expected error on unknown JSON field")
	}
	// Reject invalid regex inside custom_jails
	badYAML := "enabled: true\ncustom_jails:\n  - name: broken\n    enabled: true\n    source: /var/log/a.log\n    pattern: '([bad'\n"
	if _, err := parseBanPolicyConfigText("yaml", badYAML); err == nil {
		t.Fatalf("expected error on invalid regex in YAML custom_jails")
	}
}
