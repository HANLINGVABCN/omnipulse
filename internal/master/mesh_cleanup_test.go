package master

import (
	"testing"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
	"github.com/HANLINGVABCN/omnipulse/internal/storage"
)

func TestMeshDeleteNodeCleanupGhostRelayAndPublicIPFallback(t *testing.T) {
	srv, _, _ := newTestMaster(t)
	now := time.Now().UTC()

	// Create 3 nodes: ghost-relay (will be deleted), node-a (same IP as ghost-relay), node-b
	for _, n := range []struct{ id, alias string }{
		{"node-ghost", "old-seattle"},
		{"node-a", "seattle"},
		{"node-b", "la"},
	} {
		if err := srv.store.ProvisionNode(srv.cfg.TenantID, n.id, "agent", n.alias, nil, "sec-"+n.id, "", time.Time{}, nil); err != nil {
			t.Fatalf("ProvisionNode %s: %v", n.id, err)
		}
	}

	// Simulate orphan/legacy rows on node-ghost before deleting it
	_ = srv.store.UpsertMeshNode(storage.MeshNodeRecord{
		NodeID: "node-ghost", Enabled: true, IPMode: "ipam", MeshIP: "10.66.0.3", Role: "relay", ListenPort: 11110, PublicEndpoint: "93.184.216.35",
	})
	_ = srv.store.SaveFirewallPolicy(storage.FirewallPolicyRecord{NodeID: "node-ghost", TakeoverEnabled: true, StrictWhitelist: true})
	_ = srv.store.UpsertDriveInstance(storage.DriveInstanceRecord{NodeID: "node-ghost", Enabled: true, RootDir: "/srv/omnipulse-drive"})

	// DeleteNode must cascade clean mesh_nodes, firewall_policies, drive_instances
	if err := srv.store.DeleteNode(srv.cfg.TenantID, "node-ghost"); err != nil {
		t.Fatalf("DeleteNode: %v", err)
	}
	if _, err := srv.store.GetMeshNode("node-ghost"); err == nil {
		t.Fatalf("expected deleted node mesh_nodes row to be removed")
	}
	if fp, _ := srv.store.GetFirewallPolicy("node-ghost"); fp != nil && fp.TakeoverEnabled {
		t.Fatalf("expected deleted node firewall_policies row to be removed")
	}

	// Also insert a raw orphan ghost relay directly into mesh_nodes to verify buildMeshAgentConfig ignores deleted nodes!
	_ = srv.store.UpsertMeshNode(storage.MeshNodeRecord{
		NodeID: "node-orphan-ghost", Enabled: true, IPMode: "ipam", MeshIP: "10.66.0.99", Role: "relay", ListenPort: 11110, PublicEndpoint: "93.184.216.35",
	})

	// node-a & node-b both enabled as peer (no live relay manually set)
	_ = srv.store.UpsertMeshNode(storage.MeshNodeRecord{
		NodeID: "node-a", Enabled: true, IPMode: "ipam", MeshIP: "10.66.0.4", Role: "peer", ListenPort: 11110,
	})
	_ = srv.store.UpsertMeshNode(storage.MeshNodeRecord{
		NodeID: "node-b", Enabled: true, IPMode: "ipam", MeshIP: "10.66.0.5", Role: "peer", ListenPort: 11110,
	})

	// Heartbeat with empty PublicIPv4 but public NIC IP in LocalIPv4s (plus private LAN IP that must be skipped)
	hbA := protocol.HeartbeatPayload{
		NodeID:       "node-a",
		AgentVersion: "1.0.0",
		SysMetrics:   &protocol.SysMetrics{LocalIPv4s: []string{"10.0.0.5", "93.184.216.35"}},
	}
	sanitizeHeartbeatPublicIPs(&hbA)
	srv.hub.IngestHeartbeat(hbA)
	_ = now
	nodeA, _ := srv.store.GetNodeByID(srv.cfg.TenantID, "node-a")
	if nodeA == nil || nodeA.PublicIPv4 != "93.184.216.35" {
		t.Fatalf("expected PublicIPv4 fallback to 93.184.216.35, got %+v", nodeA)
	}

	// With no live relay designated, RelayPeers MUST stay empty (orphan ghost relay ignored, manual relay policy preserved!)
	cfgA := srv.hub.buildMeshAgentConfig("node-a")
	if cfgA == nil || len(cfgA.RelayPeers) != 0 {
		t.Fatalf("expected 0 RelayPeers when only orphan ghost relay exists and no live relay is set, got %+v", cfgA)
	}

	// Once user manually designates node-a as relay, node-b gets node-a's IP and node-a does NOT connect to itself
	_ = srv.store.UpsertMeshNode(storage.MeshNodeRecord{
		NodeID: "node-a", Enabled: true, IPMode: "ipam", MeshIP: "10.66.0.4", Role: "relay", ListenPort: 11110,
	})
	cfgA2 := srv.hub.buildMeshAgentConfig("node-a")
	if len(cfgA2.RelayPeers) != 0 {
		t.Fatalf("relay node-a must never connect to itself, got %+v", cfgA2.RelayPeers)
	}
	cfgB2 := srv.hub.buildMeshAgentConfig("node-b")
	if len(cfgB2.RelayPeers) != 1 || cfgB2.RelayPeers[0] != "tcp://93.184.216.35:11110" {
		t.Fatalf("expected node-b to connect to manual relay tcp://93.184.216.35:11110, got %+v", cfgB2.RelayPeers)
	}
}
