package diffalert

import (
	"testing"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/config"
	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
)

func TestDiffAlertOnlyOnRegressionsAndCooldown(t *testing.T) {
	eng := NewEngine("default", config.AlertRulesConfig{
		RiskScoreHigh:   60,
		RiskScoreDelta:  15,
		CooldownMinutes: 30,
	})
	t0 := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	eng.nowFn = func() time.Time { return t0 }

	clean := protocol.ProbeResultPayload{
		NodeID:        "node-us",
		ProfileID:     "us-v4",
		PublicIP:      "93.184.216.34",
		RiskScore:     20,
		GoogleRegion:  "US",
		DNSAligned:    true,
		AIServices:    map[string]string{"openai": "Unlocked"},
		MediaServices: map[string]string{"netflix": "Full"},
	}

	// Unchanged clean snapshot -> zero alerts (no spam!)
	if alerts := eng.EvaluateProbeDiff("DemoNodeUS", &clean, clean, "US"); len(alerts) != 0 {
		t.Fatalf("expected 0 alerts for unchanged clean snapshot, got %d", len(alerts))
	}

	// Regression snapshot -> fires CN lock, captcha, risk spike, AI regression, Netflix regression, DNS misaligned
	bad := protocol.ProbeResultPayload{
		NodeID:        "node-us",
		ProfileID:     "us-v4",
		PublicIP:      "93.184.216.34",
		RiskScore:     75,
		GoogleRegion:  "CN",
		GoogleCaptcha: true,
		DNSAligned:    false,
		DNSExitInfo:   "114.114.114.114 (China)",
		AIServices:    map[string]string{"openai": "Blocked"},
		MediaServices: map[string]string{"netflix": "OriginalsOnly"},
		DNSBLHits:     []string{"zen.spamhaus.org"},
	}
	alerts := eng.EvaluateProbeDiff("DemoNodeUS", &clean, bad, "US")
	if len(alerts) < 6 {
		t.Fatalf("expected >=6 regression alerts, got %d: %+v", len(alerts), alerts)
	}

	// Re-trigger within cooldown window -> suppressed
	eng.nowFn = func() time.Time { return t0.Add(5 * time.Minute) }
	if dup := eng.EvaluateProbeDiff("DemoNodeUS", &clean, bad, "US"); len(dup) != 0 {
		t.Fatalf("expected alerts suppressed during cooldown, got %d", len(dup))
	}
}
