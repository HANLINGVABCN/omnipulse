package master

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"encoding/json"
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

	// Custom auto_pause_pct (e.g. 90% instead of hardcoded 100%) triggers auto-pause proxy early!
	if err := srv.store.UpsertProxyInbound(storage.ProxyInboundRecord{
		NodeID:     "node-a",
		Protocol:   "vless_reality",
		Enabled:    true,
		ListenPort: 44321,
	}); err != nil {
		t.Fatalf("UpsertProxyInbound: %v", err)
	}
	q.AutoPauseProxy = true
	q.AutoPausePct = 90
	if err := srv.store.UpsertNodeTrafficQuota(*q); err != nil {
		t.Fatalf("UpsertNodeTrafficQuota custom pause pct: %v", err)
	}
	// Add +4100 bytes => 9100 / 10000 = 91% >= 90% => should pause vless_reality BEFORE 100%!
	srv.metricsAlertEngine.OnMetricsSample("node-a", &protocol.SysMetrics{NetRxBytes: 2550, NetTxBytes: 2550})
	qAfter, err := srv.store.GetNodeTrafficQuota("node-a")
	if err != nil || qAfter == nil {
		t.Fatalf("GetNodeTrafficQuota after pause: %v", err)
	}
	if qAfter.AutoPausePct != 90 {
		t.Fatalf("expected AutoPausePct=90, got %v", qAfter.AutoPausePct)
	}
	if len(qAfter.PausedProtocols) != 1 || qAfter.PausedProtocols[0] != "vless_reality" {
		t.Fatalf("expected vless_reality auto-paused at 91%% (>=90%% threshold), got paused=%v (used=%d pct=%.1f)", qAfter.PausedProtocols, qAfter.UsedBytes(), qAfter.UsagePct())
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
		"/uptime":  "站点与端口监测",
		"/alerts":  "告警与配额",
		"/backups": "备份中心",
	} {
		view, title := resolveInitialWebView(path)
		if !strings.Contains(path, view) || title != wantTitle {
			t.Fatalf("resolveInitialWebView(%s) = (%q, %q), want title %q", path, view, title, wantTitle)
		}
	}
}

func TestProvisionAndDetailTrafficQuotaAutoPausePct(t *testing.T) {
	srv, ts, tok := newTestMaster(t)
	_ = srv

	code, raw := apiDo(t, ts, tok, http.MethodPost, "/api/nodes/provision", map[string]any{
		"node_id": "node-quota-init",
		"alias":   "配额测试节点",
		"traffic_quota": map[string]any{
			"enabled":          true,
			"limit_gb":         500,
			"direction":        "tx",
			"reset_day":        15,
			"warn_pct":         75,
			"crit_pct":         88,
			"auto_pause_proxy": true,
			"auto_pause_pct":   92,
		},
	})
	if code != http.StatusCreated {
		t.Fatalf("provision with traffic_quota failed (%d): %s", code, raw)
	}

	code, raw = apiDo(t, ts, tok, http.MethodGet, "/api/nodes/node-quota-init/detail", nil)
	if code != http.StatusOK {
		t.Fatalf("GET detail failed (%d): %s", code, raw)
	}
	var detail struct {
		Quota *struct {
			Enabled        bool    `json:"enabled"`
			Direction      string  `json:"direction"`
			ResetDay       int     `json:"reset_day"`
			WarnPct        float64 `json:"warn_pct"`
			CritPct        float64 `json:"crit_pct"`
			AutoPauseProxy bool    `json:"auto_pause_proxy"`
			AutoPausePct   float64 `json:"auto_pause_pct"`
		} `json:"quota"`
	}
	if err := json.Unmarshal(raw, &detail); err != nil {
		t.Fatalf("decode detail: %v", err)
	}
	if detail.Quota == nil || !detail.Quota.Enabled || detail.Quota.Direction != "tx" || detail.Quota.ResetDay != 15 || !detail.Quota.AutoPauseProxy || detail.Quota.AutoPausePct != 92 {
		t.Fatalf("unexpected detail quota: %+v", detail.Quota)
	}
}

func TestTsubasaVersionValidationAndUptimeDiscoverImport(t *testing.T) {
	// 1. Tsubasa two-part & three-part versions must validate; path/URL injections must fail.
	for _, good := range []string{"312.25", "313.43", "313.43.1", "313.43-rc1"} {
		if !safeTsubasaVersionRe.MatchString(good) {
			t.Fatalf("expected valid Tsubasa version %q to pass", good)
		}
	}
	for _, bad := range []string{"", "313", "../313.43", "313.43/evil", "v313.43", "abc.def"} {
		if safeTsubasaVersionRe.MatchString(bad) {
			t.Fatalf("expected invalid Tsubasa version %q to be rejected", bad)
		}
	}

	// 2. Uptime discover & import should find managed sites + TCP proxy ports and deduplicate imports.
	srv, ts, tok := newTestMaster(t)
	if err := srv.store.ProvisionNode(srv.cfg.TenantID, "node-disc", "agent", "香港节点", nil, "sec-d", "th-d", time.Now().Add(time.Hour), nil); err != nil {
		t.Fatalf("ProvisionNode: %v", err)
	}
	_ = srv.store.UpsertHeartbeat(srv.cfg.TenantID, protocol.HeartbeatPayload{
		NodeID:     "node-disc",
		PublicIPv4: "203.0.113.10",
	}, time.Now().UTC())
	if err := srv.store.UpsertSite(protocol.SiteRecord{
		ID:        "site-1",
		NodeID:    "node-disc",
		Domain:    "panel.example.com",
		Type:      "reverse_proxy",
		Upstream:  "127.0.0.1:8080",
		Enabled:   true,
		AutoHTTPS: true,
		TLSMode:   "auto",
	}); err != nil {
		t.Fatalf("UpsertSite: %v", err)
	}
	if err := srv.store.UpsertProxyInbound(storage.ProxyInboundRecord{
		NodeID:     "node-disc",
		Protocol:   "vless_reality",
		Enabled:    true,
		ListenPort: 44443,
	}); err != nil {
		t.Fatalf("UpsertProxyInbound: %v", err)
	}

	code, raw := apiDo(t, ts, tok, http.MethodGet, "/api/uptime/discover", nil)
	if code != http.StatusOK {
		t.Fatalf("discover failed (%d): %s", code, raw)
	}
	var disc struct {
		Items []uptimeDiscoverItem `json:"items"`
	}
	if err := json.Unmarshal(raw, &disc); err != nil {
		t.Fatalf("decode discover: %v", err)
	}
	if len(disc.Items) != 2 {
		t.Fatalf("expected 2 discovered items (1 site + 1 proxy), got %d: %+v", len(disc.Items), disc.Items)
	}

	code, raw = apiDo(t, ts, tok, http.MethodPost, "/api/uptime/import", map[string]any{
		"items": disc.Items,
	})
	if code != http.StatusOK {
		t.Fatalf("import failed (%d): %s", code, raw)
	}
	var imp struct {
		Created int `json:"created"`
		Skipped int `json:"skipped"`
	}
	_ = json.Unmarshal(raw, &imp)
	if imp.Created != 2 || imp.Skipped != 0 {
		t.Fatalf("expected created=2 skipped=0, got %+v", imp)
	}

	// Second import of same items should skip both cleanly.
	code, raw = apiDo(t, ts, tok, http.MethodPost, "/api/uptime/import", map[string]any{
		"items": disc.Items,
	})
	if code != http.StatusOK {
		t.Fatalf("second import failed (%d): %s", code, raw)
	}
	_ = json.Unmarshal(raw, &imp)
	if imp.Created != 0 || imp.Skipped != 2 {
		t.Fatalf("expected second import created=0 skipped=2, got %+v", imp)
	}
}
