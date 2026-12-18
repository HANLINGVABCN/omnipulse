package firewall

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/config"
	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
	"github.com/HANLINGVABCN/omnipulse/internal/storage"
)

func TestRenderNftRulesetPrecedenceAndStrictMode(t *testing.T) {
	script := RenderNftRuleset(protocol.FirewallAgentConfig{
		TakeoverEnabled: true,
		StrictWhitelist: true,
		MeshInterface:   "et0",
		MeshNodeIPs:     []string{"1.1.1.1"},
		UserWhitelist:   []string{"8.8.8.8"},
		PublicPorts: []protocol.FirewallPortRule{
			{Proto: "tcp", Port: 43127, Action: "accept", Source: "system"},
			{Proto: "tcp", Port: 8080, Action: "accept", Source: "manual"},
		},
		StrictExemptPorts: []protocol.FirewallPortRule{
			{Proto: "tcp", Port: 443, Action: "accept", Source: "proxy"},
			{Proto: "udp", Port: 28412, Action: "accept", Source: "manual"},
		},
		Blacklist:       []protocol.BlacklistEntry{{CIDR: "45.33.32.156", TTLSec: 3600}},
	})

	mustContainInOrder := []string{
		"table inet meshguard",
		"delete table inet meshguard",
		`iifname "lo" accept`,
		"ct state established,related ct direction reply accept",
		"icmp type { destination-unreachable, time-exceeded, parameter-problem } accept",
		"icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept",
		"meta nfproto ipv4 udp sport 67 udp dport 68 accept",
		"ip6 saddr fe80::/10 udp sport 547 udp dport 546 accept",
		`iifname "et0" accept`,
		"ip saddr @mesh_nodes accept",
		"ip saddr @user_whitelist accept",
		"ip saddr @global_blacklist counter drop",
		"tcp dport @public_tcp_ports accept",
		"udp dport @public_udp_ports accept",
		"fib daddr type { broadcast, multicast } drop",
		`log prefix "[MG-DROP] "`,
		"counter drop",
		"chain forward_guard",
		"chain forward",
		"ct status dnat counter drop",
	}
	prev := 0
	for _, needle := range mustContainInOrder {
		idx := strings.Index(script[prev:], needle)
		if idx < 0 {
			t.Fatalf("missing %q after offset %d in rendered nft script:\n%s", needle, prev, script)
		}
		prev += idx + len(needle)
	}
	if !strings.Contains(script, "elements = { 443 }") || !strings.Contains(script, "elements = { 28412 }") {
		t.Fatalf("expected StrictExemptPorts (443, 28412) in strict mode, got:\n%s", script)
	}
	if strings.Contains(script, "43127") || strings.Contains(script, "8080") {
		t.Fatalf("expected PublicPorts (43127, 8080) NOT leaked in strict mode, got:\n%s", script)
	}
	if strings.Contains(script, "echo-request accept") {
		t.Fatalf("strict mode must NOT allow unwhitelisted ICMP echo-request (ping)")
	}
}

func TestDeadMansSwitchRollbackAndCommit(t *testing.T) {
	drv := &MockDriver{}
	ctrl := NewAgentController(drv, nil)

	// 1. Unconfirmed apply rolls back after timeout.
	err := ctrl.Apply(context.Background(), protocol.FirewallAgentConfig{
		TakeoverEnabled:   true,
		StrictWhitelist:   true,
		RequireConfirm:    true,
		ConfirmTimeoutSec: 1,
		Revision:          10,
	})
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	// wait slightly past 1s? Use even shorter via direct call? Let's test 1.15s real timer!
	time.Sleep(1150 * time.Millisecond)
	st := ctrl.Status(context.Background())
	if st.State != "rolled_back" || st.TakeoverEnabled {
		t.Fatalf("expected rolled_back state, got %+v", st)
	}
	drv.mu.Lock()
	dc := drv.DestroyCount
	drv.mu.Unlock()
	if dc == 0 {
		t.Fatalf("expected driver.Destroy on rollback")
	}

	// 2. Confirmed apply stays active.
	err = ctrl.Apply(context.Background(), protocol.FirewallAgentConfig{
		TakeoverEnabled:   true,
		RequireConfirm:    true,
		ConfirmTimeoutSec: 2,
		Revision:          11,
	})
	if err != nil {
		t.Fatalf("apply 2: %v", err)
	}
	if !ctrl.Commit(11) {
		t.Fatalf("expected Commit(11) to succeed")
	}
	st2 := ctrl.Status(context.Background())
	if st2.State != "active" || !st2.TakeoverEnabled {
		t.Fatalf("expected active state after commit, got %+v", st2)
	}
}

func TestCorrelatorNeverBanGuardAndCrossNodeRoaming(t *testing.T) {
	st, err := storage.Open(filepath.Join(t.TempDir(), "fw.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer func() { _ = st.Close() }()

	// Provision a protected node IP and protected whitelist CIDR.
	_ = st.ProvisionNode("default", "node-us", "agent", "US", nil, strings.Repeat("a", 64), "", time.Time{}, nil)
	_ = st.UpsertHeartbeat("default", protocol.HeartbeatPayload{
		NodeID:     "node-us",
		PublicIPv4: "198.51.100.10",
	}, time.Now())
	_ = st.AddFirewallWhitelist("global", "203.0.113.5", "Rescue IP", true)

	corr := NewCorrelator(st, config.FirewallConfig{
		DefaultBanHours:    24,
		CrossNodeWindowMin: 30,
		CrossNodeMinNodes:  2,
		ProtectedCIDRs:     []string{"192.0.2.1"},
	})

	// 1. Node public IP, master protected IP, and private IP must NEVER be banned.
	for _, safeIP := range []string{"198.51.100.10", "203.0.113.5", "192.0.2.1", "10.66.0.5"} {
		diff, act := corr.ProcessThreatEvent(protocol.ThreatEventPayload{
			NodeID:     "node-jp",
			SourceIP:   safeIP,
			Category:   "ssh_brute",
			Count:      99,
			OccurredAt: time.Now().UTC(),
		}, []string{"192.0.2.99"})
		if diff != nil || act != "ignored_protected" {
			t.Fatalf("safe IP %s should never be banned, got act=%s diff=%v", safeIP, act, diff)
		}
	}

	// 2. Cross-node roaming scan (below single-node threshold, hits 2 distinct nodes).
	roamer := "45.33.32.156"
	diff1, act1 := corr.ProcessThreatEvent(protocol.ThreatEventPayload{
		NodeID:     "node-us",
		SourceIP:   roamer,
		Category:   "port_scan",
		Count:      2,
		OccurredAt: time.Now().UTC(),
	}, nil)
	if diff1 != nil || act1 != "recorded_watching" {
		t.Fatalf("first low-count sighting should only watch, got %s", act1)
	}
	diff2, act2 := corr.ProcessThreatEvent(protocol.ThreatEventPayload{
		NodeID:     "node-jp",
		SourceIP:   roamer,
		Category:   "port_scan",
		Count:      2,
		OccurredAt: time.Now().UTC(),
	}, nil)
	if diff2 == nil || len(diff2.Add) != 1 || diff2.Add[0].CIDR != roamer || !strings.HasPrefix(act2, "global_ban_") {
		t.Fatalf("expected cross-node global ban, got act=%s diff=%+v", act2, diff2)
	}
}

func TestPreflightAndExplicitRollbackCallback(t *testing.T) {
	drv := &MockDriver{}
	ctrl := NewAgentController(drv, nil)

	rolled := make(chan struct{}, 2)
	ctrl.SetOnRollback(func() {
		rolled <- struct{}{}
	})

	spec := protocol.FirewallAgentConfig{
		TakeoverEnabled:   true,
		StrictWhitelist:   true,
		RequireConfirm:    true,
		ConfirmTimeoutSec: 30,
		Revision:          42,
	}
	script, err := ctrl.Preflight(context.Background(), spec)
	if err != nil || !strings.Contains(script, "table inet meshguard") {
		t.Fatalf("preflight failed: err=%v", err)
	}
	drv.mu.Lock()
	checked := drv.Checked
	drv.mu.Unlock()
	if len(checked) == 0 {
		t.Fatalf("expected MockDriver.CheckRuleset to be called")
	}

	if err := ctrl.Apply(context.Background(), spec); err != nil {
		t.Fatalf("apply: %v", err)
	}
	st := ctrl.Status(context.Background())
	if st.State != "pending_confirm" || st.PendingRevision != 42 || st.ConfirmDeadline == nil {
		t.Fatalf("expected pending_confirm with deadline & pending_revision, got %+v", st)
	}

	if err := ctrl.Rollback(context.Background()); err != nil {
		t.Fatalf("rollback: %v", err)
	}
	stAfter := ctrl.Status(context.Background())
	if stAfter.State != "rolled_back" || stAfter.TakeoverEnabled || stAfter.StrictWhitelist {
		t.Fatalf("expected rolled_back cleared state, got %+v", stAfter)
	}
	select {
	case <-rolled:
	case <-time.After(time.Second):
		t.Fatalf("expected onRollback callback to fire")
	}
}

func TestRenderNftRulesetAdvancedPortRules(t *testing.T) {
	script := RenderNftRuleset(protocol.FirewallAgentConfig{
		TakeoverEnabled: true,
		StrictWhitelist: false,
		MeshInterface:   "et0",
		PublicPorts: []protocol.FirewallPortRule{
			{Proto: "both", Port: 8000, PortEnd: 8010, Action: "accept", Source: "manual"},
			{Proto: "tcp", Port: 5355, Action: "drop", Source: "manual"},
			{Proto: "tcp", Port: 3306, Action: "accept", AllowIPs: "1.2.3.4,5.6.7.0/24", Source: "manual"},
		},
	})
	for _, want := range []string{
		"flags interval",
		"8000-8010",
		"tcp dport 5355 counter drop",
		"ip saddr { 1.2.3.4, 5.6.7.0/24 } tcp dport 3306 accept",
		"tcp dport 3306 counter drop",
		"tcp dport @public_tcp_ports accept",
		`log prefix "[MG-SCAN] "`,
		"counter drop",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("expected %q in rendered nft ruleset:\n%s", want, script)
		}
	}
}


func TestSensorAnalyzerKernelPortScanWatchAndBan(t *testing.T) {
	sa := NewSensorAnalyzer("node-test")
	now := time.Now().UTC()
	// Unspecified 0.0.0.0 DHCP noise must be ignored
	if ev := sa.AnalyzeKernelLogLine("[MG-DROP] IN=eth0 SRC=0.0.0.0 DST=255.255.255.255 PROTO=UDP DPT=67", now); ev != nil {
		t.Fatalf("expected 0.0.0.0 ignored, got %+v", ev)
	}
	// 1st distinct port: no event yet
	if ev := sa.AnalyzeKernelLogLine("[MG-SCAN] IN=eth0 SRC=198.51.100.42 DST=192.0.2.10 PROTO=TCP DPT=1001", now); ev != nil {
		t.Fatalf("unexpected event on 1st port: %+v", ev)
	}
	// 2nd distinct port: watch event emitted
	ev2 := sa.AnalyzeKernelLogLine("[MG-SCAN] IN=eth0 SRC=198.51.100.42 DST=192.0.2.10 PROTO=TCP DPT=1002", now.Add(time.Second))
	if ev2 == nil || ev2.Category != "port_scan" || ev2.Count != 2 {
		t.Fatalf("expected port_scan watch event count=2, got %+v", ev2)
	}
	// 3rd port within watch cooldown -> no duplicate spam
	if ev3 := sa.AnalyzeKernelLogLine("[MG-SCAN] IN=eth0 SRC=198.51.100.42 DST=192.0.2.10 PROTO=TCP DPT=1003", now.Add(2*time.Second)); ev3 != nil {
		t.Fatalf("expected watch cooldown on 3rd port, got %+v", ev3)
	}
	// 4th distinct port (default threshold=4) -> immediate ban escalation (separate scan-ban cooldown!)
	ev4 := sa.AnalyzeKernelLogLine("[MG-SCAN] IN=eth0 SRC=198.51.100.42 DST=192.0.2.10 PROTO=TCP DPT=1004", now.Add(3*time.Second))
	if ev4 == nil || ev4.Category != "port_scan" || ev4.Count != 4 {
		t.Fatalf("expected immediate ban escalation count=4, got %+v", ev4)
	}
}


func TestAdvancedBanPolicyHoneypotCBlockRepeatAnd10kScale(t *testing.T) {
	// 1. Sensor: honeypot 1-hit fast-ban & single-port flood
	sa := NewSensorAnalyzer("node-a")
	pol := protocol.DefaultFirewallBanPolicy()
	pol.PortScanDistinctPorts = 4
	pol.PortScanSinglePortHits = 6
	pol.RepeatPermAt = 3
	sa.SetPolicy(pol)
	now := time.Now().UTC()

	hp := sa.AnalyzeKernelLogLine("[MG-SCAN] IN=eth0 SRC=198.51.100.77 DST=192.0.2.10 PROTO=TCP DPT=3389", now)
	if hp == nil || hp.Category != "honeypot_hit" {
		t.Fatalf("expected honeypot_hit on closed RDP 3389, got %+v", hp)
	}
	var flood *protocol.ThreatEventPayload
	for i := 0; i < 6; i++ {
		if ev := sa.AnalyzeKernelLogLine("[MG-SCAN] IN=eth0 SRC=198.51.100.88 DST=192.0.2.10 PROTO=TCP DPT=9999", now.Add(time.Duration(i)*time.Second)); ev != nil && ev.Hits >= 6 {
			flood = ev
		}
	}
	if flood == nil || flood.Hits < 6 {
		t.Fatalf("expected single-port flood event >=6 hits, got %+v", flood)
	}

	// 2. Correlator: /24 distributed botnet killer + Never-Ban Guard + repeat-offender escalation
	store, err := storage.Open(filepath.Join(t.TempDir(), "adv.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer func() { _ = store.Close() }()
	_ = store.AddFirewallWhitelist("global", "203.0.113.5", "admin", true)

	corr := NewCorrelator(store, config.FirewallConfig{})
	corr.SetPolicy(pol)

	d1, a1 := corr.ProcessThreatEvent(protocol.ThreatEventPayload{NodeID: "n1", SourceIP: "192.0.2.6", Category: "port_scan", Count: 2, Hits: 2, OccurredAt: now}, nil)
	if d1 != nil || a1 != "recorded_watching" {
		t.Fatalf("1st /24 sighting should watch, got %s", a1)
	}
	d2, a2 := corr.ProcessThreatEvent(protocol.ThreatEventPayload{NodeID: "n1", SourceIP: "192.0.2.46", Category: "port_scan", Count: 2, Hits: 2, OccurredAt: now}, nil)
	if d2 != nil || a2 != "recorded_watching" {
		t.Fatalf("2nd /24 sighting should watch, got %s", a2)
	}
	d3, a3 := corr.ProcessThreatEvent(protocol.ThreatEventPayload{NodeID: "n1", SourceIP: "192.0.2.54", Category: "port_scan", Count: 2, Hits: 2, OccurredAt: now}, nil)
	if d3 == nil || len(d3.Add) != 1 || d3.Add[0].CIDR != "192.0.2.0/24" || !strings.Contains(a3, "cblock") {
		t.Fatalf("3rd /24 sighting should ban 192.0.2.0/24, got act=%s diff=%+v", a3, d3)
	}

	// Protected /24 containing admin 203.0.113.5 MUST NOT be C-block banned
	for _, ip := range []string{"203.0.113.10", "203.0.113.11", "203.0.113.12"} {
		d, _ := corr.ProcessThreatEvent(protocol.ThreatEventPayload{NodeID: "n1", SourceIP: ip, Category: "port_scan", Count: 2, Hits: 2, OccurredAt: now}, nil)
		if d != nil {
			t.Fatalf("protected /24 must NEVER be C-block banned, got %+v", d)
		}
	}

	// Repeat-offender escalation: 1st 24h -> 2nd 168h -> 3rd permanent
	r1, act1 := corr.ProcessThreatEvent(protocol.ThreatEventPayload{NodeID: "n1", SourceIP: "198.51.100.77", Category: "honeypot_hit", Count: 1, Hits: 1, OccurredAt: now}, nil)
	if r1 == nil || act1 != "global_ban_24h" {
		t.Fatalf("1st offense expected global_ban_24h, got %s", act1)
	}
	r2, act2 := corr.ProcessThreatEvent(protocol.ThreatEventPayload{NodeID: "n1", SourceIP: "198.51.100.77", Category: "honeypot_hit", Count: 1, Hits: 1, OccurredAt: now.Add(time.Minute)}, nil)
	if r2 == nil || !strings.HasPrefix(act2, "global_ban_168h") {
		t.Fatalf("2nd offense expected 168h escalation, got %s", act2)
	}
	r3, act3 := corr.ProcessThreatEvent(protocol.ThreatEventPayload{NodeID: "n1", SourceIP: "198.51.100.77", Category: "honeypot_hit", Count: 1, Hits: 1, OccurredAt: now.Add(2 * time.Minute)}, nil)
	if r3 == nil || act3 != "global_ban_permanent" || r3.Add[0].ExpiresAt != nil {
		t.Fatalf("3rd offense expected permanent ban, got act=%s diff=%+v", act3, r3)
	}

	// 3. 15,000-IP O(N log N) overlap dedup + chunked nftables render performance check
	bulk := make([]protocol.BlacklistEntry, 0, 15002)
	bulk = append(bulk, protocol.BlacklistEntry{CIDR: "192.0.2.0/24", TTLSec: 7200})
	bulk = append(bulk, protocol.BlacklistEntry{CIDR: "192.0.2.6", TTLSec: 3600}) // overlapped by /24
	for i := 0; i < 15000; i++ {
		bulk = append(bulk, protocol.BlacklistEntry{
			CIDR:   fmt.Sprintf("11.%d.%d.%d", (i>>16)&255, (i>>8)&255, i&255),
			TTLSec: 86400,
		})
	}
	t0 := time.Now()
	script := RenderNftRuleset(protocol.FirewallAgentConfig{
		TakeoverEnabled: true,
		Blacklist:       bulk,
	})
	elapsed := time.Since(t0)
	if elapsed > 2*time.Second {
		t.Fatalf("15k CIDR render too slow: %v", elapsed)
	}
	if !strings.Contains(script, "add element inet meshguard global_blacklist {") {
		t.Fatalf("expected chunked add element statements for >500 blacklist entries")
	}
	if strings.Contains(script, "192.0.2.6 ") {
		t.Fatalf("expected overlapped single IP 192.0.2.6 deduplicated by 192.0.2.0/24")
	}
	preview := RenderNftRulesetPreview(protocol.FirewallAgentConfig{TakeoverEnabled: true, Blacklist: bulk})
	if len(preview) > 25000 {
		t.Fatalf("expected lightweight preview, got %d bytes", len(preview))
	}
}


func TestWatchdogBlacklistDiffOverlapAutoRecovery(t *testing.T) {
	drv := &MockDriver{}
	ctrl := NewAgentController(drv, nil)
	spec := protocol.FirewallAgentConfig{
		TakeoverEnabled: true,
		Revision:        1,
		Blacklist: []protocol.BlacklistEntry{
			{CIDR: "198.51.100.2", TTLSec: 3600, Reason: "port_scan"},
		},
	}
	if err := ctrl.Apply(context.Background(), spec); err != nil {
		t.Fatalf("ApplyConfig: %v", err)
	}
	// Simulate nftables "Error: interval overlaps with an existing one" when upgrading 198.51.100.2 to permanent
	drv.DiffErr = fmt.Errorf("nft -f -: exit status 1 (Error: interval overlaps with an existing one)")
	err := ctrl.ApplyBlacklistDiff(context.Background(), protocol.BlacklistDiffPayload{
		Version: 2,
		Add:     []protocol.BlacklistEntry{{CIDR: "198.51.100.2", TTLSec: 0, Reason: "port_scan"}},
	})
	if err != nil {
		t.Fatalf("expected auto-recovery via ApplyRuleset, got err: %v", err)
	}
	st := ctrl.Status(context.Background())
	if st.LastErr != "" {
		t.Fatalf("expected LastErr cleared after recovery, got %q", st.LastErr)
	}
	if len(drv.Applied) < 2 {
		t.Fatalf("expected ApplyRuleset fallback invoked, applied=%d", len(drv.Applied))
	}
	lastSpec := drv.Applied[len(drv.Applied)-1]
	if len(lastSpec.Blacklist) != 1 || lastSpec.Blacklist[0].CIDR != "198.51.100.2" || lastSpec.Blacklist[0].TTLSec != 0 {
		t.Fatalf("expected merged permanent entry in fallback spec, got %+v", lastSpec.Blacklist)
	}
}

func TestWatchdogSkipsRedundantReloadAcrossRestart(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "fw_applied_state.json")
	spec := protocol.FirewallAgentConfig{
		TakeoverEnabled:  true,
		Revision:         5,
		BlacklistVersion: 42,
		PublicPorts:      []protocol.FirewallPortRule{{Proto: "tcp", Port: 443, Action: "accept"}},
		Blacklist: []protocol.BlacklistEntry{
			{CIDR: "198.51.100.9", TTLSec: 0, Reason: "port_scan"},
		},
	}

	drv1 := &MockDriver{}
	ctrl1 := NewAgentController(drv1, nil)
	ctrl1.SetStateFile(statePath)
	if err := ctrl1.Apply(context.Background(), spec); err != nil {
		t.Fatalf("first Apply: %v", err)
	}
	if len(drv1.Applied) != 1 {
		t.Fatalf("expected 1 apply on first run, got %d", len(drv1.Applied))
	}

	drv2 := &MockDriver{}
	ctrl2 := NewAgentController(drv2, nil)
	ctrl2.SetStateFile(statePath)
	if err := ctrl2.Apply(context.Background(), spec); err != nil {
		t.Fatalf("second Apply after restart: %v", err)
	}
	if len(drv2.Applied) != 0 {
		t.Fatalf("expected unchanged ruleset across restart to skip nft ApplyRuleset, got %d applies", len(drv2.Applied))
	}
	if st := ctrl2.Status(context.Background()); st.State != "active" || st.BlacklistCount != 1 {
		t.Fatalf("expected active state restored, got %+v", st)
	}

	specChanged := spec
	specChanged.PublicPorts = append(append([]protocol.FirewallPortRule(nil), spec.PublicPorts...), protocol.FirewallPortRule{Proto: "tcp", Port: 80, Action: "accept"})
	if err := ctrl2.Apply(context.Background(), specChanged); err != nil {
		t.Fatalf("changed Apply: %v", err)
	}
	if len(drv2.Applied) != 1 {
		t.Fatalf("expected changed ruleset to invoke ApplyRuleset, got %d", len(drv2.Applied))
	}
}

func TestNftCLIDriverSinglePassApplyAndFastDiff(t *testing.T) {
	type call struct {
		args   []string
		script string
	}
	var calls []call
	drv := &NftCLIDriver{
		NftBin: "nft",
		runFn: func(_ context.Context, script string, args ...string) error {
			calls = append(calls, call{args: append([]string(nil), args...), script: script})
			return nil
		},
	}

	spec := protocol.FirewallAgentConfig{
		TakeoverEnabled: true,
		Blacklist:       []protocol.BlacklistEntry{{CIDR: "198.51.100.1", TTLSec: 3600}},
	}
	if err := drv.ApplyRuleset(context.Background(), spec); err != nil {
		t.Fatalf("ApplyRuleset: %v", err)
	}
	if len(calls) != 1 || len(calls[0].args) != 2 || calls[0].args[0] != "-f" {
		t.Fatalf("expected single atomic `-f -` ApplyRuleset call (no redundant -c), got %+v", calls)
	}

	calls = nil
	if err := drv.CheckRuleset(context.Background(), spec); err != nil {
		t.Fatalf("CheckRuleset: %v", err)
	}
	if len(calls) != 1 || len(calls[0].args) != 3 || calls[0].args[0] != "-c" {
		t.Fatalf("expected CheckRuleset to pass `-c -f -`, got %+v", calls)
	}

	// Pure new-IP incremental diff should run ONE `add element` call with zero pre-deletes.
	calls = nil
	err := drv.UpdateBlacklistDiff(context.Background(), protocol.BlacklistDiffPayload{
		Version: 10,
		Add:     []protocol.BlacklistEntry{{CIDR: "203.0.113.5", TTLSec: 86400}},
	})
	if err != nil {
		t.Fatalf("UpdateBlacklistDiff fast path: %v", err)
	}
	if len(calls) != 1 || !strings.Contains(calls[0].script, "add element") || strings.Contains(calls[0].script, "delete element") {
		t.Fatalf("expected 1 add-only nft call on fast path, got %d calls: %+v", len(calls), calls)
	}

	// Overlap error on add should automatically pre-delete colliding CIDRs and retry add once.
	calls = nil
	addAttempts := 0
	drv.runFn = func(_ context.Context, script string, args ...string) error {
		calls = append(calls, call{args: append([]string(nil), args...), script: script})
		if strings.Contains(script, "add element") {
			addAttempts++
			if addAttempts == 1 {
				return fmt.Errorf("nft -f -: exit status 1 (Error: interval overlaps with an existing one)")
			}
		}
		return nil
	}
	err = drv.UpdateBlacklistDiff(context.Background(), protocol.BlacklistDiffPayload{
		Version: 11,
		Add:     []protocol.BlacklistEntry{{CIDR: "203.0.113.5", TTLSec: 0}},
	})
	if err != nil {
		t.Fatalf("UpdateBlacklistDiff overlap retry failed: %v", err)
	}
	if len(calls) != 3 || !strings.Contains(calls[0].script, "add element") || !strings.Contains(calls[1].script, "delete element") || !strings.Contains(calls[2].script, "add element") {
		t.Fatalf("expected add -> delete -> retry add sequence, got %+v", calls)
	}
}

func TestWatchdogStatusCachesBlockedPacketsAndDebouncesHash(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "fw_applied_state.json")
	drv := &MockDriver{}
	ctrl := NewAgentController(drv, nil)
	ctrl.blockedPktsTTL = 5 * time.Second
	ctrl.hashPersistDelay = 80 * time.Millisecond
	ctrl.SetStateFile(statePath)

	spec := protocol.FirewallAgentConfig{
		TakeoverEnabled:  true,
		Revision:         1,
		BlacklistVersion: 1,
		Blacklist:        []protocol.BlacklistEntry{{CIDR: "198.51.100.1", TTLSec: 0}},
	}
	if err := ctrl.Apply(context.Background(), spec); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	// Multiple Status() calls within TTL should only invoke ReadBlockedPackets once.
	for i := 0; i < 5; i++ {
		st := ctrl.Status(context.Background())
		if st.BlockedPackets != 42 {
			t.Fatalf("expected cached blocked packets 42, got %d", st.BlockedPackets)
		}
	}
	if drv.ReadBlockedCount != 1 {
		t.Fatalf("expected ReadBlockedPackets cached to 1 call, got %d", drv.ReadBlockedCount)
	}

	// Incremental diffs should debounce persisting fw_applied_state.json and write the latest version once.
	if err := ctrl.ApplyBlacklistDiff(context.Background(), protocol.BlacklistDiffPayload{
		Version: 2,
		Add:     []protocol.BlacklistEntry{{CIDR: "198.51.100.2", TTLSec: 3600}},
	}); err != nil {
		t.Fatalf("diff 2: %v", err)
	}
	if err := ctrl.ApplyBlacklistDiff(context.Background(), protocol.BlacklistDiffPayload{
		Version: 3,
		Add:     []protocol.BlacklistEntry{{CIDR: "198.51.100.3", TTLSec: 3600}},
	}); err != nil {
		t.Fatalf("diff 3: %v", err)
	}

	time.Sleep(180 * time.Millisecond)
	raw, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatalf("read persisted state: %v", err)
	}
	if !strings.Contains(string(raw), `"blacklist_version":3`) {
		t.Fatalf("expected debounced state file updated to blacklist_version 3, got %s", string(raw))
	}
}

func TestRenderNftRulesetIPFamilyRulesAndHashDiff(t *testing.T) {
	spec := protocol.FirewallAgentConfig{
		TakeoverEnabled: true,
		MeshInterface:   "et0",
		PublicPorts: []protocol.FirewallPortRule{
			{Proto: "tcp", Port: 22, IPFamily: "ipv4", Action: "accept", Source: "system"},
			{Proto: "tcp", Port: 23425, IPFamily: "ipv6", Action: "accept", Source: "system"},
			{Proto: "both", Port: 30883, IPFamily: "", Action: "accept", Source: "proxy"},
			{Proto: "tcp", Port: 8080, IPFamily: "ipv6", Action: "drop", Source: "manual"},
			{Proto: "tcp", Port: 3306, IPFamily: "ipv4", Action: "accept", AllowIPs: "1.2.3.4,2001:db8::1", Source: "manual"},
		},
	}
	script := RenderNftRuleset(spec)
	for _, want := range []string{
		"meta nfproto ipv4 tcp dport 22 accept",
		"meta nfproto ipv6 tcp dport 23425 accept",
		"meta nfproto ipv6 tcp dport 8080 counter drop",
		"ip saddr 1.2.3.4 tcp dport 3306 accept",
		"meta nfproto ipv4 tcp dport 3306 counter drop",
		"elements = { 30883 }",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("missing %q in rendered script:\n%s", want, script)
		}
	}
	// IPv4-only 22 & IPv6-only 23425 must NOT leak into dual-stack @public_tcp_ports set,
	// and IPv6 source IP must be ignored on an ipv4-only rule.
	if strings.Contains(script, "ip6 saddr 2001:db8::1 tcp dport 3306 accept") {
		t.Fatalf("ipv4-only rule must not emit ip6 saddr accept:\n%s", script)
	}
	if strings.Contains(script, "elements = { 22") || strings.Contains(script, "23425") && strings.Contains(script, "elements = { 23425") {
		t.Fatalf("single-stack ports must not be added to dual-stack @public_tcp_ports:\n%s", script)
	}

	// Changing IPFamily must produce a distinct spec hash so agent reloads nftables.
	spec2 := spec
	spec2.PublicPorts = append([]protocol.FirewallPortRule(nil), spec.PublicPorts...)
	spec2.PublicPorts[0].IPFamily = ""
	if ComputeFirewallSpecHash(spec) == ComputeFirewallSpecHash(spec2) {
		t.Fatalf("expected ComputeFirewallSpecHash to differ when IPFamily changes")
	}
}
