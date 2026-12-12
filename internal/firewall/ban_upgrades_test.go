package firewall

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/config"
	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
	"github.com/HANLINGVABCN/omnipulse/internal/storage"
)

func TestCorrelatorDDNSWhitelistProtectionAndNoDowngrade(t *testing.T) {
	store, err := storage.Open(filepath.Join(t.TempDir(), "ban_upgrade.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer func() { _ = store.Close() }()

	// 1. DDNS whitelist with resolved IPv4 & IPv6 must protect both exact IPs and overlapping /24 & /64!
	if err := store.AddFirewallWhitelistEx("global", "home.example.com", "home ddns", false, "ddns", nil); err != nil {
		t.Fatalf("add ddns whitelist: %v", err)
	}
	wl, _ := store.ListFirewallWhitelist("")
	if len(wl) != 1 {
		t.Fatalf("expected 1 whitelist record, got %d", len(wl))
	}
	now := time.Now().UTC()
	if err := store.UpdateFirewallWhitelistDDNS(wl[0].ID, []string{"203.0.113.44", "2001:db8:aaaa:1111::9"}, &now, ""); err != nil {
		t.Fatalf("update ddns resolved ips: %v", err)
	}
	// Expired knock whitelist entry must NOT protect an attacker
	past := now.Add(-10 * time.Minute)
	if err := store.AddFirewallWhitelistEx("global", "198.51.100.200", "expired knock", true, "knock", &past); err != nil {
		t.Fatalf("add expired knock: %v", err)
	}

	corr := NewCorrelator(store, config.FirewallConfig{})
	pol := protocol.DefaultFirewallBanPolicy()
	corr.SetPolicy(pol)

	if !corr.IsProtected("203.0.113.44", nil) {
		t.Fatalf("expected DDNS resolved IPv4 203.0.113.44 to be protected")
	}
	if !corr.IsProtected("203.0.113.0/24", nil) {
		t.Fatalf("expected /24 containing DDNS resolved IPv4 to be protected from C-block ban")
	}
	if !corr.IsProtected("2001:db8:aaaa:1111::/64", nil) {
		t.Fatalf("expected IPv6 /64 containing DDNS resolved IPv6 to be protected")
	}
	if corr.IsProtected("198.51.100.200", nil) {
		t.Fatalf("expired knock whitelist entry must NOT stay protected")
	}

	// 2. Permanent ban MUST NOT be downgraded by a shorter custom_jail ban later
	if _, err := store.UpsertFirewallBlacklist("198.51.100.55", "manual_perm", "master", nil); err != nil {
		t.Fatalf("seed permanent ban: %v", err)
	}
	shortHours := 6
	diff, act := corr.ProcessThreatEvent(protocol.ThreatEventPayload{
		NodeID:     "n1",
		SourceIP:   "198.51.100.55",
		Category:   "custom_jail",
		JailName:   "nginx-404",
		BanHours:   &shortHours,
		Count:      30,
		Hits:       30,
		OccurredAt: now,
	}, nil)
	if diff == nil || act != "global_ban_permanent" || len(diff.Add) != 1 || diff.Add[0].ExpiresAt != nil || diff.Add[0].TTLSec != 0 {
		t.Fatalf("permanent ban was unexpectedly downgraded: act=%s diff=%+v", act, diff)
	}
	rec, ok := store.LookupFirewallBlacklistForIP("198.51.100.55")
	if !ok || rec == nil || rec.ExpiresAt != nil {
		t.Fatalf("DB permanent ban must remain permanent, got %+v", rec)
	}

	// 3. Longer active ban (168h) MUST NOT be shortened by a 6h ban
	longExp := now.Add(168 * time.Hour)
	if _, err := store.UpsertFirewallBlacklist("198.51.100.56", "cross_node", "n1", &longExp); err != nil {
		t.Fatalf("seed 168h ban: %v", err)
	}
	polNoRepeat := pol
	polNoRepeat.RepeatBanEnabled = false
	corr.SetPolicy(polNoRepeat)
	diff2, _ := corr.ProcessThreatEvent(protocol.ThreatEventPayload{
		NodeID:     "n1",
		SourceIP:   "198.51.100.56",
		Category:   "custom_jail",
		JailName:   "nginx-short",
		BanHours:   &shortHours,
		Count:      10,
		Hits:       10,
		OccurredAt: now,
	}, nil)
	if diff2 == nil || len(diff2.Add) != 1 || diff2.Add[0].ExpiresAt == nil || time.Until(*diff2.Add[0].ExpiresAt) < 160*time.Hour {
		t.Fatalf("expected 168h ban preserved without shortening, got %+v", diff2)
	}
}

func TestCorrelatorIPv6SubnetAggregationAndPriorityRateLimit(t *testing.T) {
	store, err := storage.Open(filepath.Join(t.TempDir(), "v6_rate.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer func() { _ = store.Close() }()

	corr := NewCorrelator(store, config.FirewallConfig{})
	pol := protocol.DefaultFirewallBanPolicy()
	pol.CBlockUniqueIPs = 3
	corr.SetPolicy(pol)
	now := time.Now().UTC()

	// 1. 3 distinct IPv6 attackers in the same /64 trigger a /64 subnet ban
	v6IPs := []string{"2001:db8:cafe:9999::1", "2001:db8:cafe:9999::2", "2001:db8:cafe:9999::3"}
	var lastDiff *protocol.BlacklistDiffPayload
	var lastAct string
	for _, ip := range v6IPs {
		lastDiff, lastAct = corr.ProcessThreatEvent(protocol.ThreatEventPayload{
			NodeID:     "n1",
			SourceIP:   ip,
			Category:   "port_scan",
			Count:      2,
			Hits:       2,
			OccurredAt: now,
		}, nil)
	}
	if lastDiff == nil || len(lastDiff.Add) != 1 || lastDiff.Add[0].CIDR != "2001:db8:cafe:9999::/64" || !strings.Contains(lastAct, "cblock") {
		t.Fatalf("expected IPv6 /64 subnet ban, got act=%s diff=%+v", lastAct, lastDiff)
	}

	// 2. Flood low-severity watch probes (>60/min) on node "busy-node" -> watch lane rate-limited,
	//    but high-severity honeypot_hit from the SAME node MUST NOT be starved!
	watchLimited := 0
	for i := 0; i < 75; i++ {
		_, a := corr.ProcessThreatEvent(protocol.ThreatEventPayload{
			NodeID:     "busy-node",
			SourceIP:   "203.0.113.199",
			Category:   "port_scan",
			Count:      2,
			Hits:       2,
			OccurredAt: now,
		}, nil)
		if a == "rate_limited" {
			watchLimited++
		}
	}
	if watchLimited == 0 {
		t.Fatalf("expected watch lane to rate-limit after 60/min probes")
	}
	hpDiff, hpAct := corr.ProcessThreatEvent(protocol.ThreatEventPayload{
		NodeID:     "busy-node",
		SourceIP:   "203.0.113.201",
		Category:   "honeypot_hit",
		Count:      1,
		Hits:       1,
		OccurredAt: now,
	}, nil)
	if hpDiff == nil || hpAct == "rate_limited" {
		t.Fatalf("high-severity honeypot_hit must NOT be starved by watch probes: act=%s diff=%+v", hpAct, hpDiff)
	}
}

func TestEnhancedSSHAndCaddyJSONWebSensors(t *testing.T) {
	sa := NewSensorAnalyzer("node-1")
	pol := protocol.DefaultFirewallBanPolicy()
	pol.SSHBruteThreshold = 3
	pol.WebProbeThreshold = 2
	sa.SetPolicy(pol)
	now := time.Now().UTC()

	// Normal accepted login must NEVER trigger
	if ev := sa.AnalyzeSSHLine("Accepted publickey for root from 203.0.113.10 port 54321 ssh2", now); ev != nil {
		t.Fatalf("normal accepted login must not trigger: %+v", ev)
	}
	if ev := sa.AnalyzeSSHLine("Disconnected from user root 203.0.113.10 port 54321", now); ev != nil {
		t.Fatalf("normal user disconnect must not trigger: %+v", ev)
	}

	// Modern OpenSSH preauth / no-ident brute patterns must trigger at threshold=3
	sshLines := []string{
		"Connection closed by authenticating user root 203.0.113.77 port 41111 [preauth]",
		"Disconnected from invalid user admin 203.0.113.77 port 41112 [preauth]",
		"Did not receive identification string from 203.0.113.77 port 41113",
	}
	var sshEv *protocol.ThreatEventPayload
	for i, ln := range sshLines {
		if ev := sa.AnalyzeSSHLine(ln, now.Add(time.Duration(i)*time.Second)); ev != nil {
			sshEv = ev
		}
	}
	if sshEv == nil || sshEv.Category != "ssh_brute" || sshEv.SourceIP != "203.0.113.77" || sshEv.Count != 3 {
		t.Fatalf("expected ssh_brute after 3 modern preauth lines, got %+v", sshEv)
	}

	// Caddy structured JSON log (with uri before client_ip too!) must trigger web_probe
	webLines := []string{
		`{"level":"info","request":{"uri":"/.env","client_ip":"198.51.100.88"},"status":404}`,
		`{"level":"info","request":{"remote_ip":"198.51.100.88","uri":"/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php"},"status":404}`,
	}
	var webEv *protocol.ThreatEventPayload
	for i, ln := range webLines {
		if ev := sa.AnalyzeWebLine(ln, now.Add(time.Duration(i)*time.Second)); ev != nil {
			webEv = ev
		}
	}
	if webEv == nil || webEv.Category != "web_probe" || webEv.SourceIP != "198.51.100.88" {
		t.Fatalf("expected web_probe from Caddy JSON access logs, got %+v", webEv)
	}
}
