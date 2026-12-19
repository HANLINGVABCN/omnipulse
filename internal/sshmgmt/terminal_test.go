package sshmgmt

import (
	"crypto/ed25519"
	"crypto/rand"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func mustGenSSHPubKey(t *testing.T) ssh.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	spub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("ssh.NewPublicKey: %v", err)
	}
	return spub
}

func TestTofuHostKeyCallbackStrictVsAgentTunnelAutoRotate(t *testing.T) {
	kh := filepath.Join(t.TempDir(), "known_hosts")
	k1 := mustGenSSHPubKey(t)
	k2 := mustGenSSHPubKey(t)

	// 1. Strict TOFU (public / manual): first key pins, rotated key MUST be rejected.
	strictCB := tofuHostKeyCallback(kh)
	if err := strictCB("node:node-pub", nil, k1); err != nil {
		t.Fatalf("first use should succeed: %v", err)
	}
	if err := strictCB("node:node-pub", nil, k1); err != nil {
		t.Fatalf("same key should succeed: %v", err)
	}
	if err := strictCB("node:node-pub", nil, k2); err == nil || !strings.Contains(err.Error(), "指纹变更") {
		t.Fatalf("strict TOFU must reject changed host key, got: %v", err)
	}

	// 2. Agent-tunnel callback: auto-rotates when shouldAutoRotate returns true,
	// and blocks when transport fell back (shouldAutoRotate returns false).
	viaAgentTunnel := true
	tunnelCB := tofuHostKeyCallbackWithRotate(kh, func() bool { return viaAgentTunnel }, nil)
	if err := tunnelCB("node:node-tunnel", nil, k1); err != nil {
		t.Fatalf("tunnel first use should succeed: %v", err)
	}
	if err := tunnelCB("node:node-tunnel", nil, k2); err != nil {
		t.Fatalf("agent-tunnel host key rotation should auto-trust: %v", err)
	}
	// Verify k2 is now persisted: disabling auto-rotate still accepts k2 and rejects k1.
	viaAgentTunnel = false
	if err := tunnelCB("node:node-tunnel", nil, k2); err != nil {
		t.Fatalf("persisted rotated key k2 should succeed even when strict: %v", err)
	}
	if err := tunnelCB("node:node-tunnel", nil, k1); err == nil {
		t.Fatalf("fallback non-tunnel transport must reject key change back to k1")
	}
}
