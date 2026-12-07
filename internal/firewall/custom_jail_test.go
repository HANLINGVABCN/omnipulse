package firewall

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/config"
	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
	"github.com/HANLINGVABCN/omnipulse/internal/storage"
)

func TestCustomJailSensorAndCorrelator(t *testing.T) {
	st, err := storage.Open(filepath.Join(t.TempDir(), "cj.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer func() { _ = st.Close() }()

	pol := protocol.DefaultFirewallBanPolicy()
	pol.BaseBanHours = 24
	pol.CustomJails = []protocol.CustomLogJail{
		{
			Name:        "nginx-probe",
			Enabled:     true,
			Source:      "/var/log/nginx/access.log",
			Pattern:     `^(?P<ip>[0-9a-fA-F:.]+)\s+.*"(?:GET|POST)\s+[^"]*(?:/\.env|/wp-login\.php)`,
			IgnoreRegex: `Googlebot|UptimeRobot`,
			WindowSec:   300,
			Threshold:   2,
			BanHours:    0, // permanent
			Remark:      "Nginx probe permanent ban",
		},
		{
			Name:      "docker-404",
			Enabled:   true,
			Source:    "docker:nginx",
			Pattern:   `([0-9a-fA-F:.]+)\s+.*"[^"]*HTTP/1\.1"\s+404\b`,
			WindowSec: 60,
			Threshold: 2,
			BanHours:  48,
		},
	}
	if err := pol.Validate(); err != nil {
		t.Fatalf("expected valid policy, got: %v", err)
	}

	sa := NewSensorAnalyzer("node-1")
	sa.SetPolicy(pol)
	corr := NewCorrelator(st, config.FirewallConfig{DefaultBanHours: 24})
	corr.SetPolicy(pol)

	now := time.Now().UTC()
	// Ignored bot line must not count
	if ev := sa.AnalyzeCustomJailLine("nginx-probe", `198.51.100.77 - - [05/Dec] "GET /.env HTTP/1.1" 404 10 "Googlebot"`, now); ev != nil {
		t.Fatalf("expected ignored bot line to produce nil, got %+v", ev)
	}
	// Private IP must not count
	if ev := sa.AnalyzeCustomJailLine("nginx-probe", `127.0.0.1 - - [05/Dec] "GET /.env HTTP/1.1" 404 10`, now); ev != nil {
		t.Fatalf("expected private ip to produce nil")
	}
	// 1st hit below threshold
	if ev := sa.AnalyzeCustomJailLine("nginx-probe", `198.51.100.77 - - [05/Dec] "GET /.env HTTP/1.1" 404 10`, now); ev != nil {
		t.Fatalf("expected 1st hit below threshold, got %+v", ev)
	}
	// 2nd hit reaches threshold -> permanent ban
	ev := sa.AnalyzeCustomJailLine("nginx-probe", `198.51.100.77 - - [05/Dec] "GET /wp-login.php HTTP/1.1" 404 10`, now.Add(time.Second))
	if ev == nil || ev.Category != "custom_jail" || ev.JailName != "nginx-probe" || ev.BanHours == nil || *ev.BanHours != 0 {
		t.Fatalf("unexpected threat event: %+v", ev)
	}
	diff, act := corr.ProcessThreatEvent(*ev, nil)
	if diff == nil || act != "global_ban_permanent" || len(diff.Add) != 1 {
		t.Fatalf("expected permanent global ban, got act=%q diff=%+v", act, diff)
	}
	if diff.Add[0].Reason != "jail:nginx-probe" || diff.Add[0].ExpiresAt != nil {
		t.Fatalf("unexpected blacklist entry: %+v", diff.Add[0])
	}

	// Custom 48h jail using positional capture group 1
	_ = sa.AnalyzeCustomJailLine("docker-404", `203.0.113.88 - - [05/Dec] "GET /a HTTP/1.1" 404 0`, now)
	ev2 := sa.AnalyzeCustomJailLine("docker-404", `203.0.113.88 - - [05/Dec] "GET /b HTTP/1.1" 404 0`, now.Add(time.Second))
	if ev2 == nil || ev2.BanHours == nil || *ev2.BanHours != 48 {
		t.Fatalf("expected 48h custom jail event, got %+v", ev2)
	}
	diff2, act2 := corr.ProcessThreatEvent(*ev2, nil)
	if diff2 == nil || act2 != "global_ban_48h" || diff2.Add[0].Reason != "jail:docker-404" || diff2.Add[0].ExpiresAt == nil {
		t.Fatalf("expected 48h ban, got act=%q diff=%+v", act2, diff2)
	}

	// Inline tester check
	ips, lines, err := TestCustomJailLines(pol.CustomJails[0].Pattern, pol.CustomJails[0].IgnoreRegex,
		"198.51.100.77 - - \"GET /.env HTTP/1.1\" 404\n198.51.100.99 - - \"GET /.env HTTP/1.1\" 404 Googlebot\n10.0.0.1 - - \"GET /.env HTTP/1.1\" 404")
	if err != nil {
		t.Fatalf("TestCustomJailLines failed: %v", err)
	}
	if len(ips) != 1 || ips[0] != "198.51.100.77" || len(lines) != 1 {
		t.Fatalf("unexpected tester output: ips=%v lines=%v", ips, lines)
	}
}

func TestCustomJailValidation(t *testing.T) {
	bad := []protocol.CustomLogJail{
		{Name: "bad name!", Source: "/var/log/a.log", Pattern: `(\S+)`},
		{Name: "path-trav", Source: "/var/log/../etc/shadow", Pattern: `(\S+)`},
		{Name: "docker-inj", Source: "docker:nginx;rm -rf /", Pattern: `(\S+)`},
		{Name: "journal-inj", Source: "journal:sshd && id", Pattern: `(\S+)`},
		{Name: "no-group", Source: "/var/log/a.log", Pattern: `Failed password`},
		{Name: "bad-regex", Source: "/var/log/a.log", Pattern: `([unclosed`},
		{Name: "bad-ignore", Source: "/var/log/a.log", Pattern: `(\S+)`, IgnoreRegex: `[bad`},
	}
	for _, j := range bad {
		if err := protocol.ValidateCustomJail(j); err == nil {
			t.Fatalf("expected validation error for jail %+v, got nil", j)
		}
	}
}

func TestRenderNftRulesetPreviewCompact(t *testing.T) {
	var bl []protocol.BlacklistEntry
	for i := 1; i <= 200; i++ {
		bl = append(bl, protocol.BlacklistEntry{CIDR: fmt.Sprintf("198.51.100.%d", i)})
	}
	out := RenderNftRulesetPreview(protocol.FirewallAgentConfig{
		TakeoverEnabled: true,
		MeshInterface:   "et0",
		Blacklist:       bl,
	})
	if !strings.Contains(out, "黑名单共 200 条，预览已折叠其余 185 条") {
		t.Fatalf("expected 15-entry collapse notice, got:\n%s", out)
	}
	for _, ln := range strings.Split(out, "\n") {
		if strings.Contains(ln, "elements = {") && len(ln) > 120 {
			t.Fatalf("expected wrapped elements line <=120 chars, got len=%d: %s", len(ln), ln)
		}
	}
}
