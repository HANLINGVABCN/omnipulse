package master

import (
	"testing"

	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
	"github.com/HANLINGVABCN/omnipulse/internal/storage"
)

func TestFilterAutoImportListeningPortsPreservesProxySkipsNoise(t *testing.T) {
	scanned := []scannedListeningPort{
		// Real proxy service (e.g. sing-box)
		{Proto: "tcp", Port: 443, Addr: "0.0.0.0", Scope: "public", Process: "sing-box"},
		{Proto: "udp", Port: 443, Addr: "0.0.0.0", Scope: "public", Process: "sing-box"},
		{Proto: "tcp", Port: 32802, Addr: "0.0.0.0", Scope: "public", Process: "sing-box"},
		{Proto: "udp", Port: 32802, Addr: "0.0.0.0", Scope: "public", Process: "sing-box"},
		{Proto: "udp", Port: 32804, Addr: "0.0.0.0", Scope: "public", Process: "sing-box"},
		{Proto: "tcp", Port: 32805, Addr: "0.0.0.0", Scope: "public", Process: "sing-box"},
		{Proto: "udp", Port: 47224, Addr: "::", Scope: "public", Process: "sing-box"},
		// Already managed or noisy system ports — MUST be skipped
		{Proto: "tcp", Port: 28169, Addr: "0.0.0.0", Scope: "public", Process: "sshd"},
		{Proto: "tcp", Port: 11110, Addr: "0.0.0.0", Scope: "public", Process: "easytier-core"},
		{Proto: "tcp", Port: 111, Addr: "0.0.0.0", Scope: "public", Process: "rpcbind"},
		{Proto: "udp", Port: 68, Addr: "0.0.0.0", Scope: "public", Process: "systemd-networkd"},
		{Proto: "udp", Port: 546, Addr: "::", Scope: "public", Process: "systemd-networkd"},
		{Proto: "tcp", Port: 18443, Addr: "127.0.0.1", Scope: "loopback", Process: "omnipulse"},
		{Proto: "tcp", Port: 18989, Addr: "10.66.0.3", Scope: "mesh", Process: "omnipulse"},
		{Proto: "udp", Port: 55123, Addr: "0.0.0.0", Scope: "public", Process: ""},
		// Already in existing rules — MUST not duplicate
		{Proto: "tcp", Port: 8080, Addr: "0.0.0.0", Scope: "public", Process: "nginx"},
	}

	existing := []protocol.FirewallPortRule{
		{Proto: "tcp", Port: 8080, Action: "accept", Source: "manual"},
	}

	got := filterAutoImportListeningPorts(scanned, 28169, 11110, existing)
	if len(got) != 5 {
		t.Fatalf("expected 5 auto-imported proxy ports, got %d: %+v", len(got), got)
	}
	want := map[int]string{
		443:   "both",
		32802: "both",
		32804: "udp",
		32805: "tcp",
		47224: "udp",
	}
	for _, r := range got {
		if want[r.Port] != r.Proto {
			t.Fatalf("port %d proto = %q, want %q (rule=%+v)", r.Port, r.Proto, want[r.Port], r)
		}
		if r.Remark != "自动发现: sing-box" {
			t.Fatalf("unexpected remark for port %d: %q", r.Port, r.Remark)
		}
	}
}

func TestPushFirewallNodeDefersWhileFirstTakeoverPending(t *testing.T) {
	srv, _, _ := newTestMaster(t)
	nodeID := "node-pending-fw"
	_ = srv.store.SaveFirewallPolicy(storage.FirewallPolicyRecord{
		NodeID:          nodeID,
		TakeoverEnabled: true,
		StrictWhitelist: false,
		PublicPorts:     []protocol.FirewallPortRule{},
		Sensors:         protocol.FirewallSensorsConfig{SSH: true, PortScan: true},
		State:           "inactive",
	})

	if !srv.hub.isPendingFirstTakeover(nodeID) {
		t.Fatalf("expected node with TakeoverEnabled=true, State=inactive, PublicPorts=[] to be pending first takeover")
	}

	// While pending first-time port auto-import, PushFirewallNode MUST defer and return nil
	// instead of dispatching an empty-port CmdFirewallApply (e.g. from ApplyDetectedSSH or BroadcastMeshWhitelist).
	if err := srv.hub.PushFirewallNode(nodeID, false); err != nil {
		t.Fatalf("expected PushFirewallNode to defer (return nil) while pending first takeover, got: %v", err)
	}

	// Once first-time import completes and flips state to active, PushFirewallNode proceeds to SendCommand.
	fp, err := srv.store.GetFirewallPolicy(nodeID)
	if err != nil {
		t.Fatalf("GetFirewallPolicy: %v", err)
	}
	fp.State = "active"
	fp.PublicPorts = []protocol.FirewallPortRule{{Proto: "tcp", Port: 443, Action: "accept", Source: "manual"}}
	if err := srv.store.SaveFirewallPolicy(*fp); err != nil {
		t.Fatalf("SaveFirewallPolicy: %v", err)
	}
	if srv.hub.isPendingFirstTakeover(nodeID) {
		t.Fatalf("expected pending first takeover to be false after state=active")
	}
	// Node is offline so SendCommand returns an offline error, proving PushFirewallNode no longer defers.
	if err := srv.hub.PushFirewallNode(nodeID, false); err == nil {
		t.Fatalf("expected PushFirewallNode to attempt SendCommand once active")
	}
}

func TestFilterAutoImportSkipsTruncatedSystemdEasyTierAndPreservesIPFamily(t *testing.T) {
	scanned := []scannedListeningPort{
		// Truncated Linux /proc/<pid>/comm names & LLMNR 5355 — MUST be skipped
		{Proto: "tcp", Port: 5355, Addr: "*", Scope: "public", IPFamily: "both", Process: "systemd-resolve"},
		{Proto: "udp", Port: 5355, Addr: "*", Scope: "public", IPFamily: "both", Process: "systemd-resolve"},
		{Proto: "udp", Port: 546, Addr: "fe80::1", Scope: "public", IPFamily: "ipv6", Process: "systemd-network"},
		// Ephemeral EasyTier & OmniPulse ports — MUST be skipped
		{Proto: "tcp", Port: 38031, Addr: "::", Scope: "public", IPFamily: "ipv6", Process: "easytier-core"},
		{Proto: "tcp", Port: 18989, Addr: "0.0.0.0", Scope: "public", IPFamily: "ipv4", Process: "omnipulse-agent"},
		// Real services with distinct IP stacks
		{Proto: "tcp", Port: 23425, Addr: "::", Scope: "public", IPFamily: "ipv6", Process: "sshd"},
		{Proto: "tcp", Port: 30883, Addr: "*", Scope: "public", IPFamily: "both", Process: "sing-box"},
		{Proto: "udp", Port: 30883, Addr: "*", Scope: "public", IPFamily: "both", Process: "sing-box"},
		{Proto: "tcp", Port: 8443, Addr: "0.0.0.0", Scope: "public", IPFamily: "ipv4", Process: "caddy"},
	}

	got := filterAutoImportListeningPorts(scanned, 22, 11010, nil)
	if len(got) != 3 {
		t.Fatalf("expected 3 real service ports (23425, 30883, 8443), got %d: %+v", len(got), got)
	}
	byPort := map[int]protocol.FirewallPortRule{}
	for _, r := range got {
		byPort[r.Port] = r
	}
	if r := byPort[23425]; r.Proto != "tcp" || r.IPFamily != "ipv6" {
		t.Fatalf("expected 23425 to be tcp/ipv6, got %+v", r)
	}
	if r := byPort[30883]; r.Proto != "both" || r.IPFamily != "" {
		t.Fatalf("expected 30883 to be both/dual-stack, got %+v", r)
	}
	if r := byPort[8443]; r.Proto != "tcp" || r.IPFamily != "ipv4" {
		t.Fatalf("expected 8443 to be tcp/ipv4, got %+v", r)
	}
}

func TestEffectiveFirewallPortsProtectsMultiStackSSHListeners(t *testing.T) {
	srv, _, _ := newTestMaster(t)
	nodeID := "node-dual-ssh"
	srv.hub.mu.Lock()
	srv.hub.nodeRuntime[nodeID] = &nodeRuntimeSnapshot{
		SSHListeners: []protocol.SSHListener{
			{Port: 22, IPFamily: "ipv4"},
			{Port: 23425, IPFamily: "ipv6"},
		},
	}
	srv.hub.mu.Unlock()

	eff := srv.hub.EffectiveFirewallPorts(nodeID, nil)
	if len(eff) != 2 {
		t.Fatalf("expected 2 system SSH rules, got %+v", eff)
	}
	if eff[0].Port != 22 || eff[0].IPFamily != "ipv4" || eff[0].Source != "system" {
		t.Fatalf("unexpected first system SSH rule: %+v", eff[0])
	}
	if eff[1].Port != 23425 || eff[1].IPFamily != "ipv6" || eff[1].Source != "system" {
		t.Fatalf("unexpected second system SSH rule: %+v", eff[1])
	}

	// Auto-import must NOT duplicate 23425 because EffectiveFirewallPorts already system-protects it.
	scanned := []scannedListeningPort{
		{Proto: "tcp", Port: 22, Addr: "0.0.0.0", Scope: "public", IPFamily: "ipv4", Process: "sshd"},
		{Proto: "tcp", Port: 23425, Addr: "::", Scope: "public", IPFamily: "ipv6", Process: "sshd"},
	}
	added := filterAutoImportListeningPorts(scanned, 22, 11010, eff)
	if len(added) != 0 {
		t.Fatalf("expected 0 duplicate SSH auto-imports, got %+v", added)
	}
}
