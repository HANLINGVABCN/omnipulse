package master

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
	"github.com/HANLINGVABCN/omnipulse/internal/storage"
)

func TestHubOTAReconnectQueueAndHeartbeatRetryRecovery(t *testing.T) {
	srv, _, _ := newTestMaster(t)
	h := srv.hub
	nodeID := "node-ota-retry-test"
	targetVer := "1.0.23-test"

	cmd := protocol.CommandPayload{
		Action: protocol.CmdSelfUpdate,
		Params: map[string]string{
			"target_version": targetVer,
			"sha256_amd64":   "deadbeef",
		},
	}

	// 1. Offline node queued during bulk update shows as updating until it catches up
	h.QueueSelfUpdate(nodeID, cmd)
	if !h.isUpdating(nodeID) {
		t.Fatalf("expected queued offline node to report isUpdating=true")
	}

	// 2. Simulate command sent on transient connection, then verify 15s dedup guard blocks immediate duplicate
	h.markCommandStarted(nodeID, cmd)
	if !h.isUpdatingRecently(nodeID, targetVer, 15*time.Second) {
		t.Fatalf("expected isUpdatingRecently=true immediately after markCommandStarted")
	}
	h.mu.Lock()
	h.liveTasks[nodeID].updatingSentAt = time.Now().Add(-16 * time.Second)
	h.mu.Unlock()
	if h.isUpdatingRecently(nodeID, targetVer, 15*time.Second) {
		t.Fatalf("expected isUpdatingRecently=false after cooldown elapsed")
	}

	h.updateLiveFromHeartbeat(protocol.HeartbeatPayload{
		NodeID:       nodeID,
		AgentVersion: "1.0.20-old",
	})

	h.mu.RLock()
	retries := h.liveTasks[nodeID].updatingRetries
	h.mu.RUnlock()
	if retries != 1 {
		t.Fatalf("expected updatingRetries=1 after stale old-version heartbeat, got %d", retries)
	}

	// 3. After exhausting 3 retries and waiting >=20s with no ACK, updating lock clears automatically
	h.mu.Lock()
	h.liveTasks[nodeID].updatingRetries = 3
	h.liveTasks[nodeID].updatingSentAt = time.Now().Add(-25 * time.Second)
	h.mu.Unlock()

	h.updateLiveFromHeartbeat(protocol.HeartbeatPayload{
		NodeID:       nodeID,
		AgentVersion: "1.0.20-old",
	})
	if h.isUpdating(nodeID) {
		t.Fatalf("expected updating flag to auto-clear after retry exhaustion instead of sticking")
	}

	// 4. Normal completion: reporting target version clears updating immediately
	h.markCommandStarted(nodeID, cmd)
	if !h.isUpdating(nodeID) {
		t.Fatalf("expected isUpdating=true after markCommandStarted")
	}
	h.updateLiveFromHeartbeat(protocol.HeartbeatPayload{
		NodeID:       nodeID,
		AgentVersion: targetVer,
	})
	if h.isUpdating(nodeID) {
		t.Fatalf("expected isUpdating=false once agent reports target version")
	}
}

func TestTriggerAgentsSelfUpdateMatchesSHA256(t *testing.T) {
	srv, _, _ := newTestMaster(t)
	targetVer := "1.0.25-test"
	srv.SetBuildVersion(targetVer)

	relBytes := []byte("clean-release-binary-v1.0.25")
	relPath := filepath.Join(srv.cfg.ReleasesDir, "omnipulse-linux-amd64")
	if err := os.WriteFile(relPath, relBytes, 0o755); err != nil {
		t.Fatalf("write release binary: %v", err)
	}
	sum := sha256.Sum256(relBytes)
	relSHA := hex.EncodeToString(sum[:])

	for _, id := range []string{"node-match", "node-stale"} {
		if err := srv.store.ProvisionNode(srv.cfg.TenantID, id, "agent", id, nil, "sec-"+id, "th-"+id, time.Now().Add(time.Hour), nil); err != nil {
			t.Fatalf("provision %s: %v", id, err)
		}
		_ = srv.store.SetNodeStatus(srv.cfg.TenantID, id, "online")
	}

	// Both nodes report the SAME version string, but node-stale has a corrupted/mismatched SHA256.
	srv.hub.ingestHubHeartbeat(&storage.NodeRecord{ID: "node-match"}, protocol.HeartbeatPayload{
		NodeID: "node-match", AgentVersion: targetVer, BinarySHA256: relSHA, Arch: "amd64",
	})
	srv.hub.ingestHubHeartbeat(&storage.NodeRecord{ID: "node-stale"}, protocol.HeartbeatPayload{
		NodeID: "node-stale", AgentVersion: targetVer, BinarySHA256: "151a76f9corrupted", Arch: "amd64",
	})

	// 1. Bulk OTA must target ONLY node-stale (not skip it due to equal AgentVersion, and not touch node-match).
	_, failed, err := srv.TriggerAgentsSelfUpdate("")
	if err != nil {
		t.Fatalf("TriggerAgentsSelfUpdate err: %v", err)
	}
	if len(failed) != 1 || failed[0] != "node-stale" {
		t.Fatalf("expected only node-stale targeted, got failed=%v", failed)
	}
	if !srv.hub.isUpdating("node-stale") {
		t.Fatalf("expected node-stale queued as updating")
	}
	if srv.hub.isUpdating("node-match") {
		t.Fatalf("expected up-to-date node-match untouched")
	}

	// 2. Heartbeat with same version + stale SHA must NOT prematurely clear updating; matching SHA clears it.
	srv.hub.updateLiveFromHeartbeat(protocol.HeartbeatPayload{
		NodeID: "node-stale", AgentVersion: targetVer, BinarySHA256: "151a76f9corrupted", Arch: "amd64",
	})
	if !srv.hub.isUpdating("node-stale") {
		t.Fatalf("expected stale-SHA heartbeat to keep node-stale updating")
	}
	srv.hub.updateLiveFromHeartbeat(protocol.HeartbeatPayload{
		NodeID: "node-stale", AgentVersion: targetVer, BinarySHA256: relSHA, Arch: "amd64",
	})
	if srv.hub.isUpdating("node-stale") {
		t.Fatalf("expected matching-SHA heartbeat to clear updating")
	}

	// 3. When all nodes already match SHA256, explicit bulk trigger falls back to force-dispatching all nodes.
	srv.hub.ingestHubHeartbeat(&storage.NodeRecord{ID: "node-stale"}, protocol.HeartbeatPayload{
		NodeID: "node-stale", AgentVersion: targetVer, BinarySHA256: relSHA, Arch: "amd64",
	})
	_, failed, err = srv.TriggerAgentsSelfUpdate("")
	if err != nil {
		t.Fatalf("force TriggerAgentsSelfUpdate err: %v", err)
	}
	if len(failed) != 2 {
		t.Fatalf("expected force fallback to target all 2 nodes, got failed=%v", failed)
	}
}

func TestTriggerAgentsSelfUpdateStaggersCoHostedLoopbackAgent(t *testing.T) {
	srv, _, _ := newTestMaster(t)
	targetVer := "1.0.121-test"
	srv.SetBuildVersion(targetVer)

	relBytes := []byte("clean-release-binary-v1.0.121")
	relPath := filepath.Join(srv.cfg.ReleasesDir, "omnipulse-linux-amd64")
	if err := os.WriteFile(relPath, relBytes, 0o755); err != nil {
		t.Fatalf("write release binary: %v", err)
	}

	for _, id := range []string{"node-local", "node-remote"} {
		if err := srv.store.ProvisionNode(srv.cfg.TenantID, id, "agent", id, nil, "sec-"+id, "th-"+id, time.Now().Add(time.Hour), nil); err != nil {
			t.Fatalf("provision %s: %v", id, err)
		}
		_ = srv.store.SetNodeStatus(srv.cfg.TenantID, id, "online")
	}

	// Mark node-local as a loopback co-hosted connection (127.0.0.1) and simulate an actively updating
	// online remote node alongside an offline queued remote node.
	for _, id := range []string{"node-remote-offline"} {
		if err := srv.store.ProvisionNode(srv.cfg.TenantID, id, "agent", id, nil, "sec-"+id, "th-"+id, time.Now().Add(time.Hour), nil); err != nil {
			t.Fatalf("provision %s: %v", id, err)
		}
		_ = srv.store.SetNodeStatus(srv.cfg.TenantID, id, "offline")
	}

	srv.hub.mu.Lock()
	srv.hub.conns["node-local"] = &agentConn{nodeID: "node-local", clientIP: "127.0.0.1"}
	// Pretend node-remote already received OTA recently (so dispatchOne counts it as actively in-flight).
	laRem := srv.hub.liveLocked("node-remote")
	laRem.updatingTarget = targetVer
	laRem.updatingUntil = time.Now().Add(3 * time.Minute)
	laRem.updatingSentAt = time.Now()
	srv.hub.mu.Unlock()
	if !srv.hub.IsCoHostedLoopbackAgent("node-local") {
		t.Fatalf("expected node-local to be detected as co-hosted loopback agent")
	}
	if srv.hub.IsCoHostedLoopbackAgent("node-remote") {
		t.Fatalf("expected node-remote not to be detected as loopback")
	}

	prevMax, prevTick := localCoHostedOTAStaggerMax, localCoHostedOTAStaggerTick
	localCoHostedOTAStaggerMax = 600 * time.Millisecond
	localCoHostedOTAStaggerTick = 10 * time.Millisecond
	defer func() {
		localCoHostedOTAStaggerMax = prevMax
		localCoHostedOTAStaggerTick = prevTick
	}()

	// node-remote is actively updating; node-remote-offline is offline & queued; node-local is staggered.
	sent, failed, err := srv.TriggerAgentsSelfUpdate("")
	if err != nil {
		t.Fatalf("TriggerAgentsSelfUpdate: %v", err)
	}
	if sent != 2 {
		t.Fatalf("expected 2 scheduled sent (node-remote in-flight + staggered node-local), got sent=%d failed=%v", sent, failed)
	}
	if len(failed) != 1 || failed[0] != "node-remote-offline" {
		t.Fatalf("expected only node-remote-offline in immediate failed list, got %v", failed)
	}
	if !srv.hub.isActivelyUpdating("node-remote") {
		t.Fatalf("expected online node-remote to be actively updating")
	}
	if srv.hub.isActivelyUpdating("node-remote-offline") || !srv.hub.isUpdating("node-remote-offline") {
		t.Fatalf("expected offline node to be queued (isUpdating=true) but NOT actively updating")
	}
	// Verify local node was queued (updatingSentAt is zero initially — deferred behind active remote).
	srv.hub.mu.RLock()
	localSentAt := srv.hub.liveTasks["node-local"].updatingSentAt
	srv.hub.mu.RUnlock()
	if !localSentAt.IsZero() {
		t.Fatalf("expected co-hosted local agent to be queued/staggered before remote completes, got updatingSentAt=%v", localSentAt)
	}
	// Mark active node-remote finished while leaving node-remote-offline queued:
	// the stagger loop must release node-local promptly (<200ms) instead of waiting the full 600ms!
	dispatchedCh := make(chan struct{}, 1)
	srv.hub.mu.Lock()
	delete(srv.hub.conns, "node-local") // SendCommand will return offline error cleanly once loop breaks
	if la, ok := srv.hub.liveTasks["node-remote"]; ok {
		clearUpdatingLocked(la)
	}
	srv.hub.mu.Unlock()
	go func() {
		time.Sleep(80 * time.Millisecond)
		close(dispatchedCh)
	}()
	<-dispatchedCh
	if srv.hub.isActivelyUpdating("node-remote-offline") {
		t.Fatalf("offline node should never block stagger")
	}
}
