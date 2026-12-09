package master

import (
	"testing"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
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
