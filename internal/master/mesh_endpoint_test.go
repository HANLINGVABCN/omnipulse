package master

import (
	"testing"

	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
	"github.com/HANLINGVABCN/omnipulse/internal/storage"
)

func TestParseMeshEndpoint(t *testing.T) {
	cases := []struct {
		raw      string
		defPort  int
		wantHost string
		wantPort int
		wantErr  bool
	}{
		{"203.0.113.12", 11010, "203.0.113.12", 11010, false},
		{"203.0.113.12:22020", 11010, "203.0.113.12", 22020, false},
		{"tcp://198.51.100.38:11010", 11010, "198.51.100.38", 11010, false},
		{"2001:db8:400::43", 11010, "2001:db8:400::43", 11010, false},
		{"[2001:db8:400::43]", 11010, "2001:db8:400::43", 11010, false},
		{"[2001:db8:400::43]:19999", 11010, "2001:db8:400::43", 19999, false},
		{"arm.example.com", 11010, "arm.example.com", 11010, false},
		{"arm.example.com:32451", 11010, "arm.example.com", 32451, false},
		{"bad host/path", 11010, "", 0, true},
		{"1.2.3.4:99999", 11010, "", 0, true},
	}
	for _, tc := range cases {
		h, p, _, err := ParseMeshEndpoint(tc.raw, tc.defPort)
		if tc.wantErr {
			if err == nil {
				t.Fatalf("ParseMeshEndpoint(%q): expected error, got %s:%d", tc.raw, h, p)
			}
			continue
		}
		if err != nil || h != tc.wantHost || p != tc.wantPort {
			t.Fatalf("ParseMeshEndpoint(%q) = (%q, %d, %v), want (%q, %d, nil)", tc.raw, h, p, err, tc.wantHost, tc.wantPort)
		}
	}
}

func TestResolveMeshNodeEndpointInboundOverEgress(t *testing.T) {
	origDial := meshDialProbe
	defer func() {
		meshDialProbe = origDial
		InvalidateMeshEndpointProbe("")
	}()
	InvalidateMeshEndpointProbe("")

	// Simulate Azure-like node: outbound SNAT IPv4 (unreachable) + real public IPv6 (reachable)
	meshDialProbe = func(host string, port int) bool {
		return host == "2001:db8:400::43" || host == "203.0.113.12"
	}

	azNode := storage.NodeRecord{
		ID:         "node-az",
		Status:     "online",
		PublicIPv4: "192.0.2.93",
		PublicIPv6: "2001:db8:400::43",
	}
	azMesh := storage.MeshNodeRecord{
		NodeID:     "node-az",
		Enabled:    true,
		Role:       "relay",
		ListenPort: 11010,
	}

	// 1. Auto-probe detects IPv4 is outbound-only SNAT and automatically picks reachable IPv6 entry!
	ep := ResolveMeshNodeEndpoint(azNode, azMesh, true)
	if ep.EntryHost != "2001:db8:400::43" || ep.RelayURI != "tcp://[2001:db8:400::43]:11010" {
		t.Fatalf("expected IPv6 inbound fallback, got %+v", ep)
	}
	if ep.EntrySource != "probe_v6" || !ep.EntryDiffEgress {
		t.Fatalf("expected probe_v6 & EntryDiffEgress=true, got %+v", ep)
	}

	// 2. Normal single-IP VPS: IPv4 reachable -> EntryDiffEgress=false
	oraNode := storage.NodeRecord{
		ID:         "node-ora",
		Status:     "online",
		PublicIPv4: "203.0.113.12",
		PublicIPv6: "2001:db8:c021::1",
	}
	oraMesh := storage.MeshNodeRecord{NodeID: "node-ora", Enabled: true, Role: "relay", ListenPort: 11010}
	ep2 := ResolveMeshNodeEndpoint(oraNode, oraMesh, true)
	if ep2.EntryHost != "203.0.113.12" || ep2.RelayURI != "tcp://203.0.113.12:11010" || ep2.EntryDiffEgress {
		t.Fatalf("expected reachable IPv4 with EntryDiffEgress=false, got %+v", ep2)
	}

	// 3. Manual custom_endpoint (e.g. NAT mapped host:port) always overrides PublicIPv4
	natMesh := storage.MeshNodeRecord{
		NodeID:         "node-ora",
		Enabled:        true,
		Role:           "relay",
		ListenPort:     11010,
		CustomEndpoint: "nat.example.com:23456",
	}
	ep3 := ResolveMeshNodeEndpoint(oraNode, natMesh, false)
	if ep3.EntrySource != "manual" || ep3.RelayURI != "tcp://nat.example.com:23456" || !ep3.EntryDiffEgress {
		t.Fatalf("expected manual override with EntryDiffEgress=true, got %+v", ep3)
	}
}

func TestSanitizeHeartbeatBackfillsPublicIPv6FromDetectedIPs(t *testing.T) {
	hb := protocol.HeartbeatPayload{
		NodeID:      "node-az",
		PublicIPv4:  "1.1.1.1",
		PublicIPv6:  "ace:cab:deca:deed::4", // Azure internal non-2000::/3 IPv6 must be rejected
		DetectedIPs: []string{"1.1.1.1@10.0.0.4", "ace:cab:deca:deed::4", "2606:4700:4700::1111@ace:cab:deca:deed::4"},
	}
	sanitizeHeartbeatPublicIPs(&hb)
	if hb.PublicIPv6 != "2606:4700:4700::1111" {
		t.Fatalf("expected Azure internal IPv6 rejected and real PublicIPv6 backfilled, got %q", hb.PublicIPv6)
	}
}
