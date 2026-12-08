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
