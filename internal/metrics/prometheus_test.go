package metrics

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/diffalert"
	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
	"github.com/HANLINGVABCN/omnipulse/internal/storage"
)

func openTestStore(t *testing.T) *storage.Store {
	t.Helper()
	st, err := storage.Open(filepath.Join(t.TempDir(), "metrics.db"))
	if err != nil {
		t.Fatalf("storage.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func TestHandlerEmptyStoreAndHeaders(t *testing.T) {
	st := openTestStore(t)
	h := Handler(st, "default")

	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "text/plain; version=0.0.4; charset=utf-8" {
		t.Fatalf("unexpected Content-Type: %q", ct)
	}
	body := rec.Body.String()
	for _, want := range []string{
		"# TYPE omnipulse_node_online gauge",
		`omnipulse_alerts_total{tenant="default"} 0`,
		`omnipulse_maintenance_actions_total{tenant="default",result="ok"} 0`,
		`omnipulse_maintenance_actions_total{tenant="default",result="blocked"} 0`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("expected metrics output to contain %q:\n%s", want, body)
		}
	}
}

func TestHandlerMetricsValuesGroupingAndLabelEscaping(t *testing.T) {
	st := openTestStore(t)
	now := time.Now().UTC()

	// Node 1: online, alias contains quotes, backslashes, newlines, tabs, CR, and Chinese UTF-8.
	if err := st.UpsertHeartbeat("tenant\"1\\a\nb", protocol.HeartbeatPayload{
		NodeID:       "n1",
		NodeAlias:    "牛马云\"Tokyo\\1\nline2\r\t",
		AgentVersion: "1.9.0",
		Profiles: []protocol.ProfileStatus{
			{ProfileID: "p-healthy", Name: "P1", EgressMode: "direct", CurrentIP: "1.1.1.1", RegionCode: "US", State: "HEALTHY"},
			{ProfileID: "p-cn", Name: "P2", EgressMode: "proxy", CurrentIP: "2.2.2.2", RegionCode: "JP", State: "CN_LOCKED"},
		},
	}, now); err != nil {
		t.Fatalf("UpsertHeartbeat n1: %v", err)
	}
	if err := st.SaveProbeResult("tenant\"1\\a\nb", protocol.ProbeResultPayload{
		NodeID: "n1", ProfileID: "p-cn", CheckedAt: now, PublicIP: "2.2.2.2",
		RiskScore: 78, GoogleRegion: "CN", GoogleCaptcha: true, DNSAligned: false,
	}); err != nil {
		t.Fatalf("SaveProbeResult: %v", err)
	}

	// Node 2: offline with additional states
	if err := st.UpsertHeartbeat("tenant\"1\\a\nb", protocol.HeartbeatPayload{
		NodeID:       "n2",
		NodeAlias:    "OfflineNode",
		AgentVersion: "1.8.0",
		Profiles: []protocol.ProfileStatus{
			{ProfileID: "p-drift", Name: "P3", EgressMode: "direct", CurrentIP: "3.3.3.3", RegionCode: "SG", State: "DRIFTED"},
			{ProfileID: "p-bo", Name: "P4", EgressMode: "direct", CurrentIP: "4.4.4.4", RegionCode: "GB", State: "BACKOFF"},
			{ProfileID: "p-mon", Name: "P5", EgressMode: "direct", CurrentIP: "5.5.5.5", RegionCode: "TW", State: "MONITOR_ONLY"},
			{ProfileID: "p-unk", Name: "P6", EgressMode: "direct", CurrentIP: "6.6.6.6", RegionCode: "DE", State: "WEIRD"},
		},
	}, now); err != nil {
		t.Fatalf("UpsertHeartbeat n2: %v", err)
	}
	_ = st.SetNodeStatus("tenant\"1\\a\nb", "n2", "offline")

	_ = st.SaveAlert(diffalert.Alert{TenantID: "tenant\"1\\a\nb", NodeID: "n1", Severity: "WARN", Kind: "k", Title: "t", Message: "m", CreatedAt: now})
	_ = st.SaveMaintenanceEvent("tenant\"1\\a\nb", protocol.MaintenanceEventPayload{
		NodeID: "n1", ProfileID: "p-healthy", OccurredAt: now, StateBefore: "DRIFTED", StateAfter: "HEALTHY",
		ActionsOK: 5, ActionsBlocked: 2,
	})

	rec := httptest.NewRecorder()
	Handler(st, "tenant\"1\\a\nb").ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	body := rec.Body.String()

	// 1. Verify Prometheus 0.0.4 label escaping (valid \\, \", \n, raw UTF-8, NO Go %q \r/\t/\u escapes!)
	wantNode1 := `omnipulse_node_online{node_id="n1",alias="牛马云\"Tokyo\\1\nline2` + "\t" + `",version="1.9.0"} 1`
	if !strings.Contains(body, wantNode1) {
		t.Fatalf("missing/improperly escaped node1 metric.\nwant: %s\ngot:\n%s", wantNode1, body)
	}
	if strings.Contains(body, `\t`) || strings.Contains(body, `\r`) {
		t.Fatalf("Prometheus exposition output must NOT contain Go %%q \\t or \\r escapes:\n%s", body)
	}
	if !strings.Contains(body, `omnipulse_node_online{node_id="n2",alias="OfflineNode",version="1.8.0"} 0`) {
		t.Fatalf("expected offline node2 value 0:\n%s", body)
	}

	// 2. Verify profile values and all stateCode mappings
	for _, want := range []string{
		`omnipulse_profile_risk_score{node_id="n1",profile_id="p-cn",region="JP",ip="2.2.2.2",egress="proxy"} 78`,
		`omnipulse_profile_google_cn{node_id="n1",profile_id="p-cn",region="JP",ip="2.2.2.2",egress="proxy"} 1`,
		`omnipulse_profile_google_captcha{node_id="n1",profile_id="p-cn",region="JP",ip="2.2.2.2",egress="proxy"} 1`,
		`omnipulse_profile_dns_aligned{node_id="n1",profile_id="p-cn",region="JP",ip="2.2.2.2",egress="proxy"} 0`,
		`omnipulse_profile_state{node_id="n1",profile_id="p-healthy",region="US",ip="1.1.1.1",egress="direct"} 0`,
		`omnipulse_profile_state{node_id="n2",profile_id="p-drift",region="SG",ip="3.3.3.3",egress="direct"} 1`,
		`omnipulse_profile_state{node_id="n1",profile_id="p-cn",region="JP",ip="2.2.2.2",egress="proxy"} 2`,
		`omnipulse_profile_state{node_id="n2",profile_id="p-bo",region="GB",ip="4.4.4.4",egress="direct"} 3`,
		`omnipulse_profile_state{node_id="n2",profile_id="p-mon",region="TW",ip="5.5.5.5",egress="direct"} 4`,
		`omnipulse_profile_state{node_id="n2",profile_id="p-unk",region="DE",ip="6.6.6.6",egress="direct"} -1`,
		`omnipulse_alerts_total{tenant="tenant\"1\\a\nb"} 1`,
		`omnipulse_maintenance_actions_total{tenant="tenant\"1\\a\nb",result="ok"} 5`,
		`omnipulse_maintenance_actions_total{tenant="tenant\"1\\a\nb",result="blocked"} 2`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing expected metric line: %s", want)
		}
	}

	// 3. Verify strict Prometheus metric-family grouping: once a metric family ends, it must NEVER reappear interleaved.
	seenClosed := make(map[string]bool)
	currentFamily := ""
	for _, line := range strings.Split(strings.TrimSpace(body), "\n") {
		if strings.HasPrefix(line, "#") || strings.TrimSpace(line) == "" {
			continue
		}
		name, _, ok := strings.Cut(line, "{")
		if !ok {
			name, _, _ = strings.Cut(line, " ")
		}
		if name != currentFamily {
			if seenClosed[name] {
				t.Fatalf("metric family %q is interleaved across multiple groups in exposition output:\n%s", name, body)
			}
			if currentFamily != "" {
				seenClosed[currentFamily] = true
			}
			currentFamily = name
		}
	}
}

func TestHandlerStoreErrorAndConcurrentScrapes(t *testing.T) {
	st := openTestStore(t)
	h := Handler(st, "default")

	// Concurrent scrapes + heartbeats under -race
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			for j := 0; j < 5; j++ {
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
				if rec.Code != http.StatusOK {
					t.Errorf("concurrent scrape status %d", rec.Code)
				}
			}
		}(i)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for j := 0; j < 5; j++ {
			_ = st.UpsertHeartbeat("default", protocol.HeartbeatPayload{NodeID: "race-node", AgentVersion: "1.0"}, time.Now().UTC())
		}
	}()
	wg.Wait()

	// Closed DB returns 500
	_ = st.Close()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on closed store, got %d", rec.Code)
	}
}
