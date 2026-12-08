package mesh

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
	"github.com/HANLINGVABCN/omnipulse/internal/storage"
)

func TestIPAMAllocateAndReuse(t *testing.T) {
	st, err := storage.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer func() { _ = st.Close() }()

	ipam, err := NewIPAM(st, "10.66.0.0/16")
	if err != nil {
		t.Fatalf("NewIPAM: %v", err)
	}
	ip1, err := ipam.Allocate("node-a")
	if err != nil || ip1 != "10.66.0.2" {
		t.Fatalf("expected 10.66.0.2, got %q err=%v", ip1, err)
	}
	if err := st.UpsertMeshNode(storage.MeshNodeRecord{NodeID: "node-a", Enabled: true, MeshIP: ip1}); err != nil {
		t.Fatalf("upsert: %v", err)
	}
	// Re-allocating same node returns same IP.
	ip1Again, err := ipam.Allocate("node-a")
	if err != nil || ip1Again != ip1 {
		t.Fatalf("expected reuse %s, got %s", ip1, ip1Again)
	}
	// Next node gets .0.3
	ip2, err := ipam.Allocate("node-b")
	if err != nil || ip2 != "10.66.0.3" {
		t.Fatalf("expected 10.66.0.3, got %q err=%v", ip2, err)
	}
}

func TestBuildEasyTierArgsNeverHijacksDefaultRoute(t *testing.T) {
	args := BuildEasyTierArgs("vps-jp", protocol.MeshAgentConfig{
		Enabled:       true,
		NetworkName:   "omnipulse-net",
		NetworkSecret: "secret",
		MeshIP:        "10.66.0.5",
		SubnetMask:    16,
		Role:          "peer",
		RelayPeers:    []string{"tcp://1.2.3.4:11010"},
	})
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "--enable-exit-node=false") {
		t.Fatalf("missing --enable-exit-node=false invariant: %s", joined)
	}
	if !strings.Contains(joined, "--rpc-portal 127.0.0.1:15888") {
		t.Fatalf("missing localhost-only --rpc-portal 127.0.0.1:15888: %s", joined)
	}
	if !strings.Contains(joined, "--dev-name et0") {
		t.Fatalf("missing --dev-name et0: %s", joined)
	}
	if strings.Contains(joined, "0.0.0.0/0") {
		t.Fatalf("unexpected default route hijack in args: %s", joined)
	}
	if !strings.Contains(joined, "--private-mode true") {
		t.Fatalf("missing --private-mode true in args: %s", joined)
	}
	relayArgs := strings.Join(BuildEasyTierArgs("vps-relay", protocol.MeshAgentConfig{
		Enabled:       true,
		NetworkName:   "omnipulse-net",
		NetworkSecret: "secret",
		MeshIP:        "10.66.0.2",
		Role:          "relay",
	}), " ")
	if !strings.Contains(relayArgs, "--relay-network-whitelist omnipulse-net") || strings.Contains(relayArgs, "--relay-all-peer-rpc") {
		t.Fatalf("relay args must enforce private network whitelist only: %s", relayArgs)
	}
}

func TestIPAMMigrationTransactionalAndManualGuard(t *testing.T) {
	st, err := storage.Open(filepath.Join(t.TempDir(), "mig.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer func() { _ = st.Close() }()

	ipam, err := NewIPAM(st, "10.66.0.0/16")
	if err != nil {
		t.Fatalf("NewIPAM: %v", err)
	}
	_ = st.UpsertMeshNode(storage.MeshNodeRecord{NodeID: "n1", Enabled: true, IPMode: "ipam", MeshIP: "10.66.0.2"})
	_ = st.UpsertMeshNode(storage.MeshNodeRecord{NodeID: "n2", Enabled: true, IPMode: "ipam", MeshIP: "10.66.0.3"})
	_ = st.UpsertMeshNode(storage.MeshNodeRecord{NodeID: "n3", Enabled: true, IPMode: "manual", MeshIP: "10.66.1.50"})
	_ = st.UpsertMeshNode(storage.MeshNodeRecord{NodeID: "n4", Enabled: true, IPMode: "dhcp", MeshIP: ""})

	// Preview migration to disjoint subnet without migrating manual nodes.
	plan, err := ipam.PlanMigration("10.126.126.0/24", true, false)
	if err != nil {
		t.Fatalf("PlanMigration: %v", err)
	}
	if len(plan.Migrated) != 2 || len(plan.OutOfSubnetManual) != 1 || plan.OutOfSubnetManual[0].NodeID != "n3" {
		t.Fatalf("unexpected plan: %+v", plan)
	}

	// Apply migration including manual node.
	applied, err := ipam.ApplyMigration("10.126.126.0/24", true, true)
	if err != nil {
		t.Fatalf("ApplyMigration: %v", err)
	}
	if len(applied.Migrated) != 3 || len(applied.OutOfSubnetManual) != 0 {
		t.Fatalf("expected all 3 migrated, got %+v", applied)
	}
	if ipam.Subnet() != "10.126.126.0/24" {
		t.Fatalf("subnet did not update: %s", ipam.Subnet())
	}

	// Verify DB rows are all inside 10.126.126.0/24 and unique.
	all, _ := st.ListMeshNodes()
	seen := map[string]bool{}
	for _, r := range all {
		if r.IPMode == "dhcp" {
			continue
		}
		if !strings.HasPrefix(r.MeshIP, "10.126.126.") {
			t.Fatalf("node %s has stale IP %s", r.NodeID, r.MeshIP)
		}
		if seen[r.MeshIP] {
			t.Fatalf("duplicate migrated IP %s", r.MeshIP)
		}
		seen[r.MeshIP] = true
	}

	// Allocate must NOT return stale out-of-subnet IP if a node somehow holds one.
	_ = st.UpsertMeshNode(storage.MeshNodeRecord{NodeID: "stale", Enabled: true, IPMode: "ipam", MeshIP: "10.66.9.9"})
	freshIP, err := ipam.Allocate("stale")
	if err != nil || !strings.HasPrefix(freshIP, "10.126.126.") {
		t.Fatalf("expected fresh IP inside new subnet, got %q err=%v", freshIP, err)
	}
}

func TestParseEasyTierPeersJSONv264(t *testing.T) {
	sample := `[
		{"cidr":"10.66.0.4/16","ipv4":"10.66.0.4","hostname":"node-self","cost":"Local","lat_ms":"-","loss_rate":"-","rx_bytes":"-","tx_bytes":"-","tunnel_proto":"-","nat_type":"PortRestricted","id":"756653779","version":"2.6.4-8428a89d"},
		{"cidr":"10.66.0.5/16","ipv4":"10.66.0.5","hostname":"node-la","cost":"p2p","lat_ms":"18.42","loss_rate":"0.0%","rx_bytes":"5.20 kB","tx_bytes":"6.26 kB","tunnel_proto":"tcp","nat_type":"PortRestricted","id":"1300166156","version":"2.6.4-8428a89d"},
		{"cidr":"10.66.0.6/16","ipv4":"10.66.0.6/16","hostname":"node-jp","cost":"relay(1)","lat_ms":"142.5ms","loss_rate":"1.25%","rx_bytes":"1.10 MB","tx_bytes":"890 kB","tunnel_proto":"udp","nat_type":"Symmetric","id":999888,"version":"2.6.4"}
	]`
	selfPeer, peers, ok := parseEasyTierPeersJSON([]byte(sample))
	if !ok {
		t.Fatalf("parseEasyTierPeersJSON failed")
	}
	if selfPeer == nil || selfPeer.Hostname != "node-self" || selfPeer.NATType != "PortRestricted" || selfPeer.Version != "2.6.4-8428a89d" || selfPeer.PeerID != "756653779" {
		t.Fatalf("unexpected selfPeer: %+v", selfPeer)
	}
	if len(peers) != 2 {
		t.Fatalf("expected 2 remote peers (Local separated into selfPeer), got %+v", peers)
	}
	if peers[0].Hostname != "node-la" || peers[0].MeshIP != "10.66.0.5" || peers[0].ConnType != "p2p" || peers[0].TunnelProto != "tcp" || peers[0].RxBytes != "5.20 kB" || peers[0].TxBytes != "6.26 kB" || peers[0].NATType != "PortRestricted" || peers[0].LatencyMs < 18.4 || peers[0].LatencyMs > 18.5 {
		t.Fatalf("unexpected peer[0]: %+v", peers[0])
	}
	if peers[1].Hostname != "node-jp" || peers[1].MeshIP != "10.66.0.6" || peers[1].ConnType != "relay" || peers[1].Cost != "relay(1)" || peers[1].TunnelProto != "udp" || peers[1].PeerID != "999888" || peers[1].LatencyMs < 142.4 || peers[1].LossRate < 0.012 || peers[1].LossRate > 0.013 {
		t.Fatalf("unexpected peer[1]: %+v", peers[1])
	}
}

func TestExtractEasyTierZipInstallsCoreAndCLI(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	addFile := func(name, content string) {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatalf("zip create %s: %v", name, err)
		}
		if _, err := w.Write([]byte(content)); err != nil {
			t.Fatalf("zip write %s: %v", name, err)
		}
	}
	addFile("easytier-linux-x86_64/easytier-core", "fake-core-bin")
	addFile("easytier-linux-x86_64/easytier-cli", "fake-cli-bin")
	addFile("easytier-linux-x86_64/README.txt", "ignore-me")
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}

	binDir := filepath.Join(t.TempDir(), "bin")
	corePath, cliPath, err := extractEasyTierZip(buf.Bytes(), binDir)
	if err != nil {
		t.Fatalf("extractEasyTierZip: %v", err)
	}
	if corePath != filepath.Join(binDir, "easytier-core") || cliPath != filepath.Join(binDir, "easytier-cli") {
		t.Fatalf("unexpected extracted paths: core=%q cli=%q", corePath, cliPath)
	}
	if got, _ := os.ReadFile(corePath); string(got) != "fake-core-bin" {
		t.Fatalf("unexpected core content: %q", string(got))
	}
	if got, _ := os.ReadFile(cliPath); string(got) != "fake-cli-bin" {
		t.Fatalf("unexpected cli content: %q", string(got))
	}
	if _, err := os.Stat(filepath.Join(binDir, "README.txt")); !os.IsNotExist(err) {
		t.Fatalf("expected non-binary files not to be extracted")
	}

	// Missing easytier-core must return error
	var emptyZip bytes.Buffer
	zw2 := zip.NewWriter(&emptyZip)
	w2, _ := zw2.Create("easytier-linux-x86_64/easytier-cli")
	_, _ = w2.Write([]byte("cli-only"))
	_ = zw2.Close()
	if _, _, err := extractEasyTierZip(emptyZip.Bytes(), binDir); err == nil {
		t.Fatalf("expected error when zip is missing easytier-core")
	}
}
