package firewall

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
)

func TestAuditRegressions_RenderNftSecurityAndFailClosed(t *testing.T) {
	// 1. Malicious MeshInterface must fall back to "et0" (no nftables injection)
	script := RenderNftRuleset(protocol.FirewallAgentConfig{
		TakeoverEnabled: true,
		MeshInterface:   "et0\" accept\n# injected",
		Blacklist: []protocol.BlacklistEntry{
			{CIDR: "::ffff:203.0.113.9"},    // IPv4-mapped IPv6 must unmap to IPv4 global_blacklist
			{CIDR: "::ffff:198.51.100.0/120"}, // IPv4-mapped IPv6 CIDR must unmap to 198.51.100.0/24
			{CIDR: "fe80::1%eth0"},           // zoned IPv6 must be rejected
		},
		PublicPorts: []protocol.FirewallPortRule{
			// Invalid AllowIPs on accept rule MUST fail closed (NOT open port 9999 to 0.0.0.0/0!)
			{Proto: "tcp", Port: 9999, Action: "accept", AllowIPs: "not-an-ip, bogus/99"},
			// IPv4-only rule given only IPv6 AllowIPs MUST fail closed!
			{Proto: "tcp", Port: 9998, IPFamily: "ipv4", Action: "accept", AllowIPs: "2001:db8::1"},
			// Valid open port for sanity
			{Proto: "tcp", Port: 443, Action: "accept"},
		},
	})

	if strings.Contains(script, "# injected") {
		t.Fatalf("MeshInterface injection was not sanitized:\n%s", script)
	}
	if !strings.Contains(script, `iifname "et0" accept`) {
		t.Fatalf("expected fallback interface et0:\n%s", script)
	}
	if strings.Contains(script, "::ffff:") {
		t.Fatalf("IPv4-mapped IPv6 address must be unmapped before nft rendering:\n%s", script)
	}
	if !strings.Contains(script, "203.0.113.9") || !strings.Contains(script, "198.51.100.0/24") {
		t.Fatalf("expected unmapped IPv4 blacklist entries:\n%s", script)
	}
	if strings.Contains(script, "fe80::1%eth0") {
		t.Fatalf("zoned IPv6 address must be skipped:\n%s", script)
	}
	if strings.Contains(script, "9999") {
		// Make sure 9999 was NOT placed into public_tcp_ports or accepted!
		if strings.Contains(script, "9999 accept") || strings.Contains(script, "{ 443, 9999 }") || strings.Contains(script, "{ 9999, 443 }") {
			t.Fatalf("accept rule with invalid AllowIPs must fail CLOSED, not open port 9999:\n%s", script)
		}
	}
	if strings.Contains(script, "9998 accept") || strings.Contains(script, "{ 443, 9998 }") || strings.Contains(script, "{ 9998, 443 }") {
		t.Fatalf("ipv4 accept rule with ipv6-only AllowIPs must fail CLOSED:\n%s", script)
	}
}

func TestAuditRegressions_DisableClearsHashAndConcurrentRace(t *testing.T) {
	drv := &MockDriver{}
	ctrl := NewAgentController(drv, nil)
	stateFile := filepath.Join(t.TempDir(), "fw-state.json")
	ctrl.SetStateFile(stateFile)

	spec := protocol.FirewallAgentConfig{
		TakeoverEnabled:  true,
		MeshInterface:    "et0",
		Revision:         1,
		BlacklistVersion: 1,
		PublicPorts:      []protocol.FirewallPortRule{{Proto: "tcp", Port: 443, Action: "accept"}},
		Blacklist:        []protocol.BlacklistEntry{{CIDR: "203.0.113.10"}},
	}
	ctx := context.Background()
	if err := ctrl.Apply(ctx, spec); err != nil {
		t.Fatalf("initial Apply: %v", err)
	}
	// Mutating caller's slices after Apply must not affect internal currentSpec
	spec.Blacklist[0].CIDR = "1.1.1.1"
	if ctrl.currentSpec.Blacklist[0].CIDR != "203.0.113.10" {
		t.Fatal("Apply did not deep-copy spec slices")
	}

	// Disable must clear appliedHash and delete stateFile so re-applying the exact same spec executes ApplyRuleset again
	if err := ctrl.Disable(ctx); err != nil {
		t.Fatalf("Disable: %v", err)
	}
	if _, err := os.Stat(stateFile); !os.IsNotExist(err) {
		t.Fatalf("expected stateFile to be removed on Disable, stat err=%v", err)
	}

	beforeCalls := len(drv.Applied)
	spec.Blacklist[0].CIDR = "203.0.113.10"
	if err := ctrl.Apply(ctx, spec); err != nil {
		t.Fatalf("re-Apply after Disable: %v", err)
	}
	if len(drv.Applied) <= beforeCalls {
		t.Fatalf("expected Apply after Disable to invoke driver.ApplyRuleset (before=%d after=%d)", beforeCalls, len(drv.Applied))
	}

	// Concurrent Apply + ApplyBlacklistDiff + Status under -race
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 8; j++ {
				_ = ctrl.ApplyBlacklistDiff(ctx, protocol.BlacklistDiffPayload{
					Version: int64(10 + id*10 + j),
					Add:     []protocol.BlacklistEntry{{CIDR: "198.51.100.1"}},
				})
				_ = ctrl.Status(ctx)
			}
		}(i)
	}
	wg.Wait()
}
