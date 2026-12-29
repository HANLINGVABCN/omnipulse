package master

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/probe"
	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
	"github.com/HANLINGVABCN/omnipulse/internal/storage"
)

func newTestFeatureServer(t *testing.T) *Server {
	t.Helper()
	srv, _, _ := newTestMaster(t)
	return srv
}

func TestMetricsHistoryRollupAndQuotaRebootSafety(t *testing.T) {
	srv := newTestFeatureServer(t)
	now := time.Now().UTC()
	prevHour := now.Truncate(time.Hour).Add(-2 * time.Hour).Unix()

	for i := 0; i < 4; i++ {
		if err := srv.store.InsertNodeMetricRaw(storage.NodeMetricPoint{
			TS:        prevHour + int64(i*60),
			NodeID:    "node-a",
			CPU:       float64(20 + i*10),
			MemPct:    50,
			DiskPct:   40,
			NetRxRate: 1024 * uint64(i+1),
			NetTxRate: 2048 * uint64(i+1),
			MeshRTTMs: 12.5,
			WSSRTTMs:  28.0,
		}); err != nil {
			t.Fatalf("InsertNodeMetricRaw: %v", err)
		}
	}

	pts24, err := srv.store.QueryNodeMetricsHistory("node-a", "24h")
	if err != nil || len(pts24) != 4 {
		t.Fatalf("expected 4 raw points in 24h, got %d (err=%v)", len(pts24), err)
	}

	if err := srv.store.RollupAndPruneMetrics(now); err != nil {
		t.Fatalf("RollupAndPruneMetrics: %v", err)
	}
	pts7d, err := srv.store.QueryNodeMetricsHistory("node-a", "7d")
	if err != nil || len(pts7d) == 0 {
		t.Fatalf("expected rolled-up points in 7d, got %d (err=%v)", len(pts7d), err)
	}
	if pts7d[0].CPUMax < 50 {
		t.Fatalf("expected CPUMax >= 50, got %v", pts7d[0].CPUMax)
	}

	// Monthly traffic quota accounting across host reboot counter reset
	if err := srv.store.UpsertNodeTrafficQuota(storage.NodeTrafficQuotaRecord{
		NodeID:     "node-a",
		Enabled:    true,
		ResetDay:   1,
		Direction:  "both",
		LimitBytes: 10000,
		WarnPct:    80,
		CritPct:    95,
	}); err != nil {
		t.Fatalf("UpsertNodeTrafficQuota: %v", err)
	}
	// First sample establishes baseline
	srv.metricsAlertEngine.OnMetricsSample("node-a", &protocol.SysMetrics{NetRxBytes: 1000, NetTxBytes: 1000})
	// Second sample adds +1500 rx, +2500 tx => 4000 total
	srv.metricsAlertEngine.OnMetricsSample("node-a", &protocol.SysMetrics{NetRxBytes: 2500, NetTxBytes: 3500})
	// Simulate reboot: counters drop to 500 rx, 500 tx => +1000 total => 5000 total
	srv.metricsAlertEngine.OnMetricsSample("node-a", &protocol.SysMetrics{NetRxBytes: 500, NetTxBytes: 500})

	q, err := srv.store.GetNodeTrafficQuota("node-a")
	if err != nil || q == nil {
		t.Fatalf("GetNodeTrafficQuota: %v", err)
	}
	if q.UsedBytes() != 5000 {
		t.Fatalf("expected reboot-safe UsedBytes=5000, got %d (accRx=%d accTx=%d)", q.UsedBytes(), q.AccRx, q.AccTx)
	}
}

func TestUptimeProbingHTTPAndTCP(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("hello omnipulse ok"))
	}))
	defer ts.Close()

	okRes := probe.RunUptimeCheck(context.Background(), probe.UptimeCheckRequest{
		Kind:           "http",
		Target:         ts.URL,
		ExpectedStatus: 200,
		Keyword:        "omnipulse ok",
		TimeoutSec:     5,
	})
	if !okRes.OK || okRes.StatusCode != 200 {
		t.Fatalf("expected HTTP probe OK, got %+v", okRes)
	}

	missRes := probe.RunUptimeCheck(context.Background(), probe.UptimeCheckRequest{
		Kind:       "http",
		Target:     ts.URL,
		Keyword:    "missing-token",
		TimeoutSec: 5,
	})
	if missRes.OK {
		t.Fatalf("expected keyword mismatch failure, got OK")
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("tcp listen: %v", err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	tcpRes := probe.RunUptimeCheck(context.Background(), probe.UptimeCheckRequest{
		Kind:       "tcp",
		Target:     ln.Addr().String(),
		TimeoutSec: 3,
	})
	if !tcpRes.OK {
		t.Fatalf("expected TCP probe OK, got %+v", tcpRes)
	}

	srv := newTestFeatureServer(t)
	if err := srv.store.UpsertUptimeMonitor(storage.UptimeMonitorRecord{
		ID:            "up_test1",
		Name:          "Local Test",
		Kind:          "http",
		Target:        ts.URL,
		ProbeNodes:    []string{"master"},
		Enabled:       true,
		IntervalSec:   60,
		TimeoutSec:    5,
		FailThreshold: 2,
	}); err != nil {
		t.Fatalf("UpsertUptimeMonitor: %v", err)
	}
	results, err := srv.uptimeEngine.CheckMonitorNow(context.Background(), "up_test1")
	if err != nil || len(results) != 1 || !results[0].OK {
		t.Fatalf("CheckMonitorNow failed: results=%+v err=%v", results, err)
	}
}

func TestBackupMasterSnapshotAndSSRRoutes(t *testing.T) {
	srv := newTestFeatureServer(t)
	tarPath, err := srv.backupCenter.buildMasterSnapshotTarGz()
	if err != nil {
		t.Fatalf("buildMasterSnapshotTarGz: %v", err)
	}
	defer func() { _ = os.Remove(tarPath) }()

	f, err := os.Open(tarPath)
	if err != nil {
		t.Fatalf("open snapshot: %v", err)
	}
	defer func() { _ = f.Close() }()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatalf("gzip reader: %v", err)
	}
	defer func() { _ = gz.Close() }()
	tr := tar.NewReader(gz)
	foundDB := false
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("tar read: %v", err)
		}
		if hdr.Name == "master/omnipulse.db" && hdr.Size > 0 {
			foundDB = true
		}
	}
	if !foundDB {
		t.Fatalf("expected master/omnipulse.db inside snapshot tar.gz")
	}

	// Verify new SSR routes render with matching active nav and title
	for path, wantTitle := range map[string]string{
		"/uptime":  "服务拨测",
		"/alerts":  "告警与配额",
		"/backups": "备份中心",
	} {
		view, title := resolveInitialWebView(path)
		if !strings.Contains(path, view) || title != wantTitle {
			t.Fatalf("resolveInitialWebView(%s) = (%q, %q), want title %q", path, view, title, wantTitle)
		}
	}
}
