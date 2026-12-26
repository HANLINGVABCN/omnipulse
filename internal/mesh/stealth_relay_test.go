package mesh

import (
	"strings"
	"testing"

	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
)

func TestBuildEasyTierArgsRelayLoopbackWSAndStealthClient(t *testing.T) {
	// 1. Relay node gets loopback-only ws://127.0.0.1:<wsPort> alongside standard TCP/UDP listeners
	relayArgs := BuildEasyTierArgs("relay-1", protocol.MeshAgentConfig{
		Enabled:      true,
		NetworkName:  "op-net",
		MeshIP:       "10.66.0.3",
		SubnetMask:   16,
		Role:         "relay",
		ListenPort:   11010,
		WSListenPort: 11011,
	})
	relayJoined := strings.Join(relayArgs, " ")
	for _, want := range []string{
		"tcp://0.0.0.0:11010",
		"udp://0.0.0.0:11010",
		"ws://127.0.0.1:11011",
		"--relay-network-whitelist op-net",
		"--enable-exit-node=false",
	} {
		if !strings.Contains(relayJoined, want) {
			t.Fatalf("relay args missing %q:\n%s", want, relayJoined)
		}
	}
	if strings.Contains(relayJoined, "ws://0.0.0.0:") {
		t.Fatalf("relay WS listener must NEVER bind 0.0.0.0:\n%s", relayJoined)
	}

	// 2. Stealth domestic client gets WSS-only peer, --no-listener, --disable-p2p, no hole punching, no STUN
	stealthArgs := BuildEasyTierArgs("wsl-cn", protocol.MeshAgentConfig{
		Enabled:      true,
		NetworkName:  "op-net",
		MeshIP:       "10.66.0.13",
		SubnetMask:   16,
		Role:         "peer",
		StealthRelay: true,
		RelayPeers:   []string{"wss://vps.example.com/ws/mesh/deadbeef1234567890"},
	})
	stealthJoined := strings.Join(stealthArgs, " ")
	for _, want := range []string{
		"--no-listener",
		"--disable-p2p true",
		"--disable-udp-hole-punching true",
		"--disable-tcp-hole-punching true",
		"--disable-sym-hole-punching true",
		"--disable-upnp true",
		"--bind-device false",
		"--peers wss://vps.example.com/ws/mesh/deadbeef1234567890",
		"--enable-exit-node=false",
		"--private-mode true",
	} {
		if !strings.Contains(stealthJoined, want) {
			t.Fatalf("stealth args missing %q:\n%s", want, stealthJoined)
		}
	}
	// Verify empty --stun-servers argument is explicitly present as two adjacent args ("--stun-servers", "")
	foundEmptyStun := false
	for i := 0; i < len(stealthArgs)-1; i++ {
		if stealthArgs[i] == "--stun-servers" && stealthArgs[i+1] == "" {
			foundEmptyStun = true
			break
		}
	}
	if !foundEmptyStun {
		t.Fatalf("stealth args must pass --stun-servers \"\": %#v", stealthArgs)
	}
	for _, forbid := range []string{"--listeners", "tcp://", "udp://", "--relay-network-whitelist"} {
		if strings.Contains(stealthJoined, forbid) {
			t.Fatalf("stealth args must NOT contain %q:\n%s", forbid, stealthJoined)
		}
	}

	// 3. equalMeshCfg detects StealthRelay and WSListenPort transitions
	a := protocol.MeshAgentConfig{Enabled: true, MeshIP: "10.66.0.13", Role: "peer", ListenPort: 11010}
	b := a
	b.StealthRelay = true
	if equalMeshCfg(a, b) {
		t.Fatalf("equalMeshCfg must return false when StealthRelay changes")
	}
	c := a
	c.WSListenPort = 11011
	if equalMeshCfg(a, c) {
		t.Fatalf("equalMeshCfg must return false when WSListenPort changes")
	}
}
