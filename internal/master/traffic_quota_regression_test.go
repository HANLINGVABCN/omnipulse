package master

import (
	"testing"

	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
	"github.com/HANLINGVABCN/omnipulse/internal/storage"
)

func TestTrafficQuotaNoExplosionOnOutOfOrderOrVirtualNICDrop(t *testing.T) {
	srv, _, _ := newTestMaster(t)

	const GiB uint64 = 1 << 30
	if err := srv.store.UpsertNodeTrafficQuota(storage.NodeTrafficQuotaRecord{
		NodeID:     "node-lax",
		Enabled:    true,
		ResetDay:   1,
		Direction:  "both",
		LimitBytes: 2048 * GiB,
		WarnPct:    80,
		CritPct:    95,
	}); err != nil {
		t.Fatalf("UpsertNodeTrafficQuota: %v", err)
	}

	// 1. Baseline: host up 5 days, eth0 cumulative 24 GiB rx / 12 GiB tx
	srv.metricsAlertEngine.OnMetricsSample("node-lax", &protocol.SysMetrics{
		BootUptimeSec: 500000,
		NetRxBytes:    24 * GiB,
		NetTxBytes:    12 * GiB,
	})
	// Normal increment: +10 MiB rx, +5 MiB tx
	srv.metricsAlertEngine.OnMetricsSample("node-lax", &protocol.SysMetrics{
		BootUptimeSec: 500060,
		NetRxBytes:    24*GiB + 10*(1<<20),
		NetTxBytes:    12*GiB + 5*(1<<20),
	})

	// 2. Out-of-order older snapshot arrives (5 KiB behind LastRawRx, same uptime):
	// MUST NOT add 24 GiB! And LastRawRx must remain at high-water mark.
	srv.metricsAlertEngine.OnMetricsSample("node-lax", &protocol.SysMetrics{
		BootUptimeSec: 500059,
		NetRxBytes:    24*GiB + 10*(1<<20) - 5120,
		NetTxBytes:    12*GiB + 5*(1<<20),
	})
	// Next normal heartbeat continues smoothly (+2 MiB rx, +1 MiB tx)
	srv.metricsAlertEngine.OnMetricsSample("node-lax", &protocol.SysMetrics{
		BootUptimeSec: 500120,
		NetRxBytes:    24*GiB + 12*(1<<20),
		NetTxBytes:    12*GiB + 6*(1<<20),
	})
	q, err := srv.store.GetNodeTrafficQuota("node-lax")
	if err != nil || q == nil {
		t.Fatalf("GetNodeTrafficQuota: %v", err)
	}
	wantRx := uint64(12 * (1 << 20))
	wantTx := uint64(6 * (1 << 20))
	if q.AccRx != wantRx || q.AccTx != wantTx {
		t.Fatalf("out-of-order sample inflated quota: got accRx=%d accTx=%d, want (%d, %d)", q.AccRx, q.AccTx, wantRx, wantTx)
	}

	// 3. Persistent baseline drop without reboot (e.g. agent upgrade excludes 700 MiB docker0):
	// Two consecutive lower readings must silently re-baseline with 0 added to AccRx/AccTx!
	srv.metricsAlertEngine.OnMetricsSample("node-lax", &protocol.SysMetrics{
		BootUptimeSec: 500180,
		NetRxBytes:    24*GiB - 700*(1<<20),
		NetTxBytes:    12*GiB - 500*(1<<20),
	})
	srv.metricsAlertEngine.OnMetricsSample("node-lax", &protocol.SysMetrics{
		BootUptimeSec: 500240,
		NetRxBytes:    24*GiB - 699*(1<<20),
		NetTxBytes:    12*GiB - 499*(1<<20),
	})
	// Third heartbeat after re-baseline: +3 MiB rx, +2 MiB tx
	srv.metricsAlertEngine.OnMetricsSample("node-lax", &protocol.SysMetrics{
		BootUptimeSec: 500300,
		NetRxBytes:    24*GiB - 696*(1<<20),
		NetTxBytes:    12*GiB - 497*(1<<20),
	})
	q, _ = srv.store.GetNodeTrafficQuota("node-lax")
	wantRx += 3 * (1 << 20)
	wantTx += 2 * (1 << 20)
	if q.AccRx != wantRx || q.AccTx != wantTx {
		t.Fatalf("virtual NIC baseline drop inflated quota: got accRx=%d accTx=%d, want (%d, %d)", q.AccRx, q.AccTx, wantRx, wantTx)
	}

	// 4. Genuine host reboot (BootUptimeSec drops from 500300 to 45s, counters reset to 20 MiB / 10 MiB):
	// MUST credit post-reboot traffic accurately!
	srv.metricsAlertEngine.OnMetricsSample("node-lax", &protocol.SysMetrics{
		BootUptimeSec: 45,
		NetRxBytes:    20 * (1 << 20),
		NetTxBytes:    10 * (1 << 20),
	})
	q, _ = srv.store.GetNodeTrafficQuota("node-lax")
	wantRx += 20 * (1 << 20)
	wantTx += 10 * (1 << 20)
	if q.AccRx != wantRx || q.AccTx != wantTx {
		t.Fatalf("genuine reboot accounting mismatch: got accRx=%d accTx=%d, want (%d, %d)", q.AccRx, q.AccTx, wantRx, wantTx)
	}

	// 5. RecordMetricsHistoryOnly (used by status_detail RPC) MUST NOT invoke quota accounting
	srv.hub.RecordMetricsHistoryOnly("node-lax", &protocol.SysMetrics{
		BootUptimeSec: 40,
		NetRxBytes:    1 * (1 << 20),
		NetTxBytes:    1 * (1 << 20),
	})
	q, _ = srv.store.GetNodeTrafficQuota("node-lax")
	if q.AccRx != wantRx || q.AccTx != wantTx {
		t.Fatalf("RecordMetricsHistoryOnly should not alter quota: got (%d, %d), want (%d, %d)", q.AccRx, q.AccTx, wantRx, wantTx)
	}
}
