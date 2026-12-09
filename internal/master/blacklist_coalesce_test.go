package master

import (
	"sync"
	"testing"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
)

func TestHubBlacklistDiffCoalescingAndManualFlush(t *testing.T) {
	srv, _, _ := newTestMaster(t)
	h := srv.hub
	h.blDiffMu.Lock()
	h.blDiffWindow = 80 * time.Millisecond
	var mu sync.Mutex
	var sent []protocol.BlacklistDiffPayload
	h.onBlacklistBroadcast = func(d protocol.BlacklistDiffPayload) {
		mu.Lock()
		sent = append(sent, d)
		mu.Unlock()
	}
	h.blDiffMu.Unlock()

	// 1. Multiple automated threat diffs (including duplicates and add->remove cancellation)
	// within the coalesce window must collapse into ONE single broadcast.
	h.EnqueueBlacklistDiff(protocol.BlacklistDiffPayload{
		Version: 10,
		Add:     []protocol.BlacklistEntry{{CIDR: "203.0.113.10", TTLSec: 3600, Reason: "port_scan"}},
	})
	h.EnqueueBlacklistDiff(protocol.BlacklistDiffPayload{
		Version: 11,
		Add: []protocol.BlacklistEntry{
			{CIDR: "203.0.113.10", TTLSec: 0, Reason: "repeat_offender"}, // upgrades v10 entry
			{CIDR: "203.0.113.20", TTLSec: 3600, Reason: "honeypot_hit"},
		},
	})
	h.EnqueueBlacklistDiff(protocol.BlacklistDiffPayload{
		Version: 12,
		Remove:  []string{"203.0.113.20"}, // cancels .20 add and queues remove
	})

	mu.Lock()
	earlyCount := len(sent)
	mu.Unlock()
	if earlyCount != 0 {
		t.Fatalf("expected diffs buffered during coalesce window, got %d early broadcasts", earlyCount)
	}

	time.Sleep(180 * time.Millisecond)

	mu.Lock()
	if len(sent) != 1 {
		mu.Unlock()
		t.Fatalf("expected 1 coalesced broadcast, got %d: %+v", len(sent), sent)
	}
	got := sent[0]
	sent = nil
	mu.Unlock()

	if got.Version != 12 {
		t.Fatalf("expected coalesced version 12, got %d", got.Version)
	}
	if len(got.Add) != 1 || got.Add[0].CIDR != "203.0.113.10" || got.Add[0].TTLSec != 0 {
		t.Fatalf("expected deduplicated upgraded add entry for 203.0.113.10, got %+v", got.Add)
	}
	if len(got.Remove) != 1 || got.Remove[0] != "203.0.113.20" {
		t.Fatalf("expected remove entry for 203.0.113.20, got %+v", got.Remove)
	}

	// 2. Manual BroadcastBlacklistDiff merges any queued automated diff and flushes immediately.
	h.EnqueueBlacklistDiff(protocol.BlacklistDiffPayload{
		Version: 13,
		Add:     []protocol.BlacklistEntry{{CIDR: "203.0.113.30", TTLSec: 3600}},
	})
	h.BroadcastBlacklistDiff(protocol.BlacklistDiffPayload{
		Version: 14,
		Add:     []protocol.BlacklistEntry{{CIDR: "203.0.113.40", TTLSec: 0, Reason: "manual"}},
	})

	mu.Lock()
	if len(sent) != 1 || sent[0].Version != 14 || len(sent[0].Add) != 2 {
		mu.Unlock()
		t.Fatalf("expected immediate merged flush on manual broadcast, got %+v", sent)
	}
	sent = nil
	mu.Unlock()

	// 3. FullSync supersedes queued incremental diffs.
	h.EnqueueBlacklistDiff(protocol.BlacklistDiffPayload{
		Version: 15,
		Add:     []protocol.BlacklistEntry{{CIDR: "203.0.113.50", TTLSec: 3600}},
	})
	h.BroadcastBlacklistDiff(protocol.BlacklistDiffPayload{
		Version:  16,
		FullSync: true,
		Add:      []protocol.BlacklistEntry{{CIDR: "203.0.113.99", TTLSec: 0}},
	})
	time.Sleep(150 * time.Millisecond)

	mu.Lock()
	if len(sent) != 1 || !sent[0].FullSync || sent[0].Version != 16 {
		mu.Unlock()
		t.Fatalf("expected only FullSync v16 broadcast (pending v15 superseded), got %+v", sent)
	}
	mu.Unlock()
}
