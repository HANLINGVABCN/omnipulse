package master

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/agent"
	"github.com/HANLINGVABCN/omnipulse/internal/config"
	"github.com/HANLINGVABCN/omnipulse/internal/firewall"
	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
)

func TestUIPrefsWorkModeAndFocusNodePersistence(t *testing.T) {
	srv, _, tok := newTestMaster(t)

	// Default should be multi
	req := httptest.NewRequest(http.MethodGet, "/api/ui/prefs", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/ui/prefs status=%d", rec.Code)
	}
	var prefs map[string]string
	_ = json.Unmarshal(rec.Body.Bytes(), &prefs)
	if prefs["work_mode"] != "multi" {
		t.Fatalf("expected default work_mode=multi, got %q", prefs["work_mode"])
	}

	// Switch to single mode with focus_node
	body, _ := json.Marshal(map[string]any{"work_mode": "single", "focus_node": "node-seattle"})
	putReq := httptest.NewRequest(http.MethodPut, "/api/ui/prefs", bytes.NewReader(body))
	putReq.Header.Set("Authorization", "Bearer "+tok)
	putRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(putRec, putReq)
	if putRec.Code != http.StatusOK {
		t.Fatalf("PUT work_mode status=%d", putRec.Code)
	}

	// Updating theme only must NOT clear work_mode or focus_node
	tBody, _ := json.Marshal(map[string]any{"theme": "emerald", "mode": "dark"})
	tReq := httptest.NewRequest(http.MethodPut, "/api/ui/prefs", bytes.NewReader(tBody))
	tReq.Header.Set("Authorization", "Bearer "+tok)
	tRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(tRec, tReq)
	if tRec.Code != http.StatusOK {
		t.Fatalf("PUT theme status=%d", tRec.Code)
	}

	req2 := httptest.NewRequest(http.MethodGet, "/api/ui/prefs", nil)
	req2.Header.Set("Authorization", "Bearer "+tok)
	rec2 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec2, req2)
	var prefs2 map[string]string
	_ = json.Unmarshal(rec2.Body.Bytes(), &prefs2)
	if prefs2["theme"] != "emerald" || prefs2["work_mode"] != "single" || prefs2["focus_node"] != "node-seattle" {
		t.Fatalf("unexpected prefs after partial update: %+v", prefs2)
	}
}

func TestNodeStatusHistoryAndProcessesOverviewAPI(t *testing.T) {
	srv, _, tok := newTestMaster(t)

	if err := srv.store.ProvisionNode(srv.cfg.TenantID, "node-probe-1", "agent", "Seattle-Test", nil, "sec-probe-1", "", time.Time{}, nil); err != nil {
		t.Fatalf("ProvisionNode agent: %v", err)
	}
	if err := srv.store.ProvisionNode(srv.cfg.TenantID, "proxy-only-1", "proxy", "Pure-Proxy", nil, "sec-proxy-1", "", time.Time{}, nil); err != nil {
		t.Fatalf("ProvisionNode proxy: %v", err)
	}

	srv.hub.IngestHeartbeat(protocol.HeartbeatPayload{
		NodeID:       "node-probe-1",
		AgentVersion: "1.0.51",
		PublicIPv4:   "203.0.113.10",
		SysMetrics: &protocol.SysMetrics{
			Hostname:       "seattle-box",
			OS:             "Debian GNU/Linux 12",
			Arch:           "amd64",
			Kernel:         "6.1.0-31-cloud-amd64",
			CPUModel:       "AMD EPYC 7763",
			Virtualization: "KVM",
			BootUptimeSec:  86400,
			CPUCores:       4,
			CPUPercent:     23.5,
			MemUsed:        1024 * 1024 * 512,
			MemTotal:       1024 * 1024 * 2048,
			DiskUsed:       10 * 1024 * 1024 * 1024,
			DiskTotal:      40 * 1024 * 1024 * 1024,
			NetRxRate:      125000,
			NetTxRate:      64000,
			ProcsRunning:   2,
			ProcsTotal:     112,
			TCPConns:       18,
			UDPConns:       4,
		},
	})

	// 1. GET /api/nodes/node-probe-1/status
	sReq := httptest.NewRequest(http.MethodGet, "/api/nodes/node-probe-1/status", nil)
	sReq.Header.Set("Authorization", "Bearer "+tok)
	sRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(sRec, sReq)
	if sRec.Code != http.StatusOK {
		t.Fatalf("GET /api/nodes/node-probe-1/status failed: %d %s", sRec.Code, sRec.Body.String())
	}
	var sResp struct {
		Live struct {
			Metrics *protocol.SysMetrics `json:"metrics"`
		} `json:"live"`
		History []MetricsSample `json:"history"`
	}
	if err := json.Unmarshal(sRec.Body.Bytes(), &sResp); err != nil {
		t.Fatalf("decode status resp: %v", err)
	}
	if sResp.Live.Metrics == nil || sResp.Live.Metrics.CPUModel != "AMD EPYC 7763" || sResp.Live.Metrics.ProcsTotal != 112 {
		t.Fatalf("unexpected live metrics: %+v", sResp.Live.Metrics)
	}
	if len(sResp.History) == 0 || sResp.History[0].CPU != 23.5 {
		t.Fatalf("expected recorded history sample, got %+v", sResp.History)
	}

	// 2. GET /api/processes/overview (should exclude proxy node)
	pReq := httptest.NewRequest(http.MethodGet, "/api/processes/overview", nil)
	pReq.Header.Set("Authorization", "Bearer "+tok)
	pRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(pRec, pReq)
	if pRec.Code != http.StatusOK {
		t.Fatalf("GET /api/processes/overview failed: %d %s", pRec.Code, pRec.Body.String())
	}
	var pResp struct {
		Nodes []struct {
			NodeID string `json:"node_id"`
		} `json:"nodes"`
	}
	_ = json.Unmarshal(pRec.Body.Bytes(), &pResp)
	if len(pResp.Nodes) != 1 || pResp.Nodes[0].NodeID != "node-probe-1" {
		t.Fatalf("expected only agent node in processes overview, got %+v", pResp.Nodes)
	}

	// 3. Offline node list returns 409 conflict
	lReq := httptest.NewRequest(http.MethodGet, "/api/processes/nodes/node-probe-1/list", nil)
	lReq.Header.Set("Authorization", "Bearer "+tok)
	lRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(lRec, lReq)
	if lRec.Code != http.StatusConflict {
		t.Fatalf("expected 409 for offline node process list, got %d", lRec.Code)
	}
}

func TestNodeStatusAndProcessesLiveE2E(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux only")
	}
	srv, ts, tok := newTestMaster(t)

	if err := srv.store.ProvisionNode(srv.cfg.TenantID, "vps-proc-e2e", "agent", "Seattle-Live", nil, "sec-proc-e2e", "", time.Time{}, nil); err != nil {
		t.Fatalf("ProvisionNode: %v", err)
	}
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws/agent"
	agCfg := &config.AgentConfig{
		NodeID:    "vps-proc-e2e",
		NodeAlias: "Seattle-Live",
		Master: config.AgentMasterConfig{
			URL:                  wsURL,
			Secret:               "sec-proc-e2e",
			HeartbeatIntervalSec: 2,
			ReconnectMinSec:      1,
			ReconnectMaxSec:      3,
		},
		Storage: config.AgentStorageConfig{DataDir: t.TempDir()},
	}
	agCfg.ApplyDefaults()
	ag, err := agent.New(agCfg, agent.Options{
		Version:            "1.0.51-test",
		Logger:             slog.New(slog.NewTextHandler(io.Discard, nil)),
		InsecureSkipVerify: true,
		FirewallDriver:     &firewall.MockDriver{},
	})
	if err != nil {
		t.Fatalf("agent.New: %v", err)
	}
	agCtx, agCancel := context.WithCancel(context.Background())
	agDone := make(chan struct{})
	go func() {
		defer close(agDone)
		_ = ag.Run(agCtx)
	}()
	defer func() {
		agCancel()
		select {
		case <-agDone:
		case <-time.After(3 * time.Second):
		}
		time.Sleep(60 * time.Millisecond)
	}()

	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if srv.hub.IsNodeOnline("vps-proc-e2e") {
			break
		}
		time.Sleep(60 * time.Millisecond)
	}
	if !srv.hub.IsNodeOnline("vps-proc-e2e") {
		t.Fatalf("agent failed to connect to master")
	}

	// 1. Live probe status endpoint
	code, raw := apiDo(t, ts, tok, http.MethodGet, "/api/nodes/vps-proc-e2e/status", nil)
	if code != http.StatusOK {
		t.Fatalf("GET status failed (%d): %s", code, raw)
	}
	var stResp struct {
		Online      bool                             `json:"online"`
		AgentLegacy bool                             `json:"agent_legacy"`
		Live        protocol.NodeStatusDetailPayload `json:"live"`
		History     []MetricsSample                  `json:"history"`
	}
	if err := json.Unmarshal(raw, &stResp); err != nil {
		t.Fatalf("decode live status: %v", err)
	}
	if !stResp.Online || stResp.AgentLegacy {
		t.Fatalf("expected online modern agent, got online=%v legacy=%v", stResp.Online, stResp.AgentLegacy)
	}
	if stResp.Live.Metrics == nil || stResp.Live.Metrics.Kernel == "" || stResp.Live.Metrics.BootUptimeSec <= 0 {
		t.Fatalf("expected extended probe metrics, got %+v", stResp.Live.Metrics)
	}
	if len(stResp.Live.TopCPU) == 0 || len(stResp.Live.TopMem) == 0 {
		t.Fatalf("expected non-empty top_cpu (%d) and top_mem (%d)", len(stResp.Live.TopCPU), len(stResp.Live.TopMem))
	}
	if len(stResp.History) == 0 {
		t.Fatalf("expected metrics history recorded")
	}

	// 2. Spawn a harmless dummy sleep child process for detail & signal verification
	cmd := exec.Command("sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start dummy sleep: %v", err)
	}
	dummyPID := cmd.Process.Pid
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()

	// 3. Process list endpoint
	code, raw = apiDo(t, ts, tok, http.MethodGet, "/api/processes/nodes/vps-proc-e2e/list", nil)
	if code != http.StatusOK {
		t.Fatalf("GET process list failed (%d): %s", code, raw)
	}
	var listResp protocol.ProcessListResponse
	if err := json.Unmarshal(raw, &listResp); err != nil {
		t.Fatalf("decode process list: %v", err)
	}
	if listResp.Summary.Total == 0 || len(listResp.Items) == 0 {
		t.Fatalf("expected non-empty process list")
	}

	// 4. Process detail endpoint
	code, raw = apiDo(t, ts, tok, http.MethodGet, "/api/processes/nodes/vps-proc-e2e/detail?pid="+strconv.Itoa(dummyPID), nil)
	if code != http.StatusOK {
		t.Fatalf("GET process detail failed (%d): %s", code, raw)
	}
	var detResp protocol.ProcessDetailResponse
	if err := json.Unmarshal(raw, &detResp); err != nil {
		t.Fatalf("decode process detail: %v", err)
	}
	if detResp.Process.PID != dummyPID || !strings.Contains(detResp.Process.Cmdline, "sleep") {
		t.Fatalf("unexpected process detail: %+v", detResp.Process)
	}

	// 5. Protected lock MUST block remote process signals
	if err := srv.store.SetNodeProtectedLock(srv.cfg.TenantID, "vps-proc-e2e", true); err != nil {
		t.Fatalf("SetNodeProtectedLock(true): %v", err)
	}
	code, raw = apiDo(t, ts, tok, http.MethodPost, "/api/processes/nodes/vps-proc-e2e/signal", map[string]any{
		"pid":    dummyPID,
		"signal": "TERM",
	})
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 under protected_lock, got %d: %s", code, raw)
	}

	// 6. Unlock and verify TERM terminates dummy process cleanly
	if err := srv.store.SetNodeProtectedLock(srv.cfg.TenantID, "vps-proc-e2e", false); err != nil {
		t.Fatalf("SetNodeProtectedLock(false): %v", err)
	}
	code, raw = apiDo(t, ts, tok, http.MethodPost, "/api/processes/nodes/vps-proc-e2e/signal", map[string]any{
		"pid":    dummyPID,
		"signal": "TERM",
	})
	if code != http.StatusOK {
		t.Fatalf("POST signal TERM failed (%d): %s", code, raw)
	}
	waitDone := make(chan error, 1)
	go func() { waitDone <- cmd.Wait() }()
	select {
	case <-waitDone:
	case <-time.After(3 * time.Second):
		t.Fatalf("dummy process PID %d did not exit after SIGTERM", dummyPID)
	}
}
