package master

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/agent"
	"github.com/HANLINGVABCN/omnipulse/internal/config"
	"github.com/HANLINGVABCN/omnipulse/internal/drive"
	"github.com/HANLINGVABCN/omnipulse/internal/firewall"
	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
	"github.com/HANLINGVABCN/omnipulse/internal/storage"
)

func TestSmartTransportSSHRTTDecisionAndHysteresis(t *testing.T) {
	srv, ts, tok := newTestMaster(t)
	defer func() { _ = srv.hub.CloseAll() }()

	// 1. Switch to "smart" via Settings API and verify persistence
	code, raw := apiDo(t, ts, tok, http.MethodPut, "/api/settings", map[string]any{"transport_priority": "smart"})
	if code != http.StatusOK {
		t.Fatalf("PUT /api/settings smart failed (%d): %s", code, raw)
	}
	code, raw = apiDo(t, ts, tok, http.MethodGet, "/api/settings", nil)
	if code != http.StatusOK {
		t.Fatalf("GET /api/settings failed (%d): %s", code, raw)
	}
	var st map[string]any
	_ = json.Unmarshal(raw, &st)
	if st["transport_priority"] != config.TransportPrioritySmart {
		t.Fatalf("expected transport_priority=smart, got %v", st["transport_priority"])
	}

	nodeID := "node-smart-hyst"
	// Without Mesh -> always WSS
	if srv.hub.ShouldPreferMeshForSSH(nodeID) {
		t.Fatalf("expected false for node without mesh")
	}

	_ = srv.store.UpsertMeshNode(storage.MeshNodeRecord{
		NodeID:  nodeID,
		Enabled: true,
		MeshIP:  "10.66.0.10",
		Status:  "running",
	})

	// No telemetry yet -> safe default WSS
	if srv.hub.ShouldPreferMeshForSSH(nodeID) {
		t.Fatalf("expected safe default WSS before telemetry arrives")
	}

	setMetrics := func(wssMs, meshMs, loss float64, reachable bool) {
		now := time.Now()
		srv.hub.transportMu.Lock()
		m := srv.hub.ensureRouteMetricsLocked(nodeID)
		m.WSSRTTMs = wssMs
		m.WSSUpdatedAt = now
		m.MeshRTTMs = meshMs
		m.MeshLossRate = loss
		m.MeshReachable = boolPtrCopy(reachable)
		m.MeshUpdatedAt = now
		m.MeshFailUntil = time.Time{}
		srv.hub.transportMu.Unlock()
	}

	// Mesh meaningfully faster than WSS (20ms vs 50ms) -> switches to Mesh
	setMetrics(50, 20, 0, true)
	if !srv.hub.ShouldPreferMeshForSSH(nodeID) {
		t.Fatalf("expected mesh when mesh(20ms) < wss(50ms)")
	}

	// Small jitter: Mesh 58ms vs WSS 50ms (+8ms < 15ms hysteresis margin) -> STAYS on Mesh (no flap!)
	setMetrics(50, 58, 0, true)
	if !srv.hub.ShouldPreferMeshForSSH(nodeID) {
		t.Fatalf("expected hysteresis to keep mesh on small +8ms jitter")
	}

	// Mesh degrades clearly: Mesh 95ms vs WSS 50ms -> switches to WSS
	setMetrics(50, 95, 0, true)
	if srv.hub.ShouldPreferMeshForSSH(nodeID) {
		t.Fatalf("expected switch to wss when mesh(95ms) >> wss(50ms)")
	}

	// Small recovery: Mesh 42ms vs WSS 50ms (-8ms < 15ms hysteresis margin) -> STAYS on WSS (no flap!)
	setMetrics(50, 42, 0, true)
	if srv.hub.ShouldPreferMeshForSSH(nodeID) {
		t.Fatalf("expected hysteresis to keep wss on small -8ms difference")
	}

	// Clear improvement: Mesh 25ms vs WSS 50ms (-25ms > 15ms margin) -> switches back to Mesh
	setMetrics(50, 25, 0, true)
	if !srv.hub.ShouldPreferMeshForSSH(nodeID) {
		t.Fatalf("expected switch back to mesh when mesh(25ms) << wss(50ms)")
	}

	// High packet loss (8%) even with low 20ms RTT -> drops back to WSS
	setMetrics(50, 20, 0.08, true)
	if srv.hub.ShouldPreferMeshForSSH(nodeID) {
		t.Fatalf("expected wss when mesh loss rate is 8%%")
	}

	// Dial failure cooldown overrides even healthy metrics
	setMetrics(50, 20, 0, true)
	srv.hub.recordMeshDialFailure(nodeID)
	if srv.hub.ShouldPreferMeshForSSH(nodeID) {
		t.Fatalf("expected wss immediately after mesh dial failure")
	}
}

func TestSmartTransportDriveOffloadAndDetourGuard(t *testing.T) {
	srv, _, _ := newTestMaster(t)
	defer func() { _ = srv.hub.CloseAll() }()
	srv.hub.SetTransportPriority(config.TransportPrioritySmart)

	nodeID := "node-smart-drive"
	_ = srv.store.UpsertMeshNode(storage.MeshNodeRecord{
		NodeID:  nodeID,
		Enabled: true,
		MeshIP:  "10.66.0.11",
		Status:  "running",
	})

	setMetrics := func(wssMs, meshMs, loss float64, reachable bool) {
		now := time.Now()
		srv.hub.transportMu.Lock()
		m := srv.hub.ensureRouteMetricsLocked(nodeID)
		m.WSSRTTMs = wssMs
		m.WSSUpdatedAt = now
		m.MeshRTTMs = meshMs
		m.MeshLossRate = loss
		m.MeshReachable = boolPtrCopy(reachable)
		m.MeshUpdatedAt = now
		m.MeshFailUntil = time.Time{}
		srv.hub.transportMu.Unlock()
	}

	// Healthy Mesh slightly slower than WSS (65ms vs 40ms) -> STILL prefers Mesh for Drive bulk offload!
	setMetrics(40, 65, 0, true)
	if !srv.hub.ShouldPreferMeshForDrive(nodeID) {
		t.Fatalf("expected smart drive to offload to healthy mesh (65ms vs wss 40ms)")
	}

	// Severely detoured Mesh (290ms vs 40ms) -> falls back to WSS
	setMetrics(40, 290, 0, true)
	if srv.hub.ShouldPreferMeshForDrive(nodeID) {
		t.Fatalf("expected smart drive to reject severely detoured mesh (290ms)")
	}

	// High loss (6%) -> falls back to WSS
	setMetrics(40, 50, 0.06, true)
	if srv.hub.ShouldPreferMeshForDrive(nodeID) {
		t.Fatalf("expected smart drive to reject high-loss mesh")
	}

	// Unreachable -> falls back to WSS
	setMetrics(40, 20, 0, false)
	if srv.hub.ShouldPreferMeshForDrive(nodeID) {
		t.Fatalf("expected smart drive to reject unreachable mesh")
	}
}

func TestSmartTransportRealWSSPingAndMeshDriveE2E(t *testing.T) {
	srv, ts, tok := newTestMaster(t)
	defer func() { _ = srv.hub.CloseAll() }()

	wssDriveRoot := t.TempDir()
	meshDriveRoot := t.TempDir()
	_ = os.WriteFile(filepath.Join(wssDriveRoot, "smart-wss.txt"), []byte("wss"), 0644)
	_ = os.WriteFile(filepath.Join(meshDriveRoot, "smart-mesh.txt"), []byte("mesh"), 0644)

	nodeID := "node-smart-e2e"
	code, raw := apiDo(t, ts, tok, http.MethodPost, "/api/nodes/provision", map[string]any{
		"node_id":        nodeID,
		"alias":          "Smart-E2E",
		"ssh_port":       22,
		"ssh_user":       "root",
		"drive_root_dir": wssDriveRoot,
		"capabilities": map[string]bool{
			"mesh":  false,
			"drive": true,
		},
	})
	if code != http.StatusCreated {
		t.Fatalf("provision failed (%d): %s", code, raw)
	}
	nodeSecret, exists, err := srv.store.GetNodeAuth("default", nodeID)
	if err != nil || !exists {
		t.Fatalf("GetNodeAuth failed: exists=%v err=%v", exists, err)
	}

	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws/agent"
	agCfg := &config.AgentConfig{
		NodeID:    nodeID,
		NodeAlias: "Smart-E2E",
		Master: config.AgentMasterConfig{
			URL:                  wsURL,
			Secret:               nodeSecret,
			HeartbeatIntervalSec: 60,
			ReconnectMinSec:      1,
			ReconnectMaxSec:      2,
		},
		Storage: config.AgentStorageConfig{DataDir: t.TempDir()},
	}
	agCfg.ApplyDefaults()
	ag, err := agent.New(agCfg, agent.Options{
		Version:            "1.0.0-test",
		Logger:             slog.New(slog.NewTextHandler(io.Discard, nil)),
		InsecureSkipVerify: true,
		FirewallDriver:     &firewall.MockDriver{},
	})
	if err != nil {
		t.Fatalf("agent.New: %v", err)
	}
	agCtx, agCancel := context.WithCancel(context.Background())
	agDone := make(chan error, 1)
	go func() { agDone <- ag.Run(agCtx) }()
	defer func() {
		agCancel()
		<-agDone
	}()

	// Wait for Agent WSS + drive ready
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if srv.hub.NodeSupportsTunnel(nodeID) {
			cCtx, cCancel := context.WithTimeout(context.Background(), 2*time.Second)
			r, rErr := srv.hub.SendRPC(cCtx, nodeID, protocol.RPCRequestPayload{
				Service: "drive", Method: "list", Params: map[string]string{"path": "/"},
			})
			cCancel()
			if rErr == nil && r.OK {
				break
			}
		}
		time.Sleep(80 * time.Millisecond)
	}
	time.Sleep(150 * time.Millisecond)

	// Start real mesh drive listener
	probeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("free port: %v", err)
	}
	davPort := probeLn.Addr().(*net.TCPAddr).Port
	_ = probeLn.Close()

	meshDS := drive.NewService(t.TempDir(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	meshDS.SetMeshRPCSecret(nodeSecret)
	defer meshDS.Stop()
	if err := meshDS.Apply(context.Background(), &protocol.DriveAgentConfig{
		Enabled:       true,
		RootDir:       meshDriveRoot,
		WebDAVEnabled: true,
		WebDAVBindIP:  "127.0.0.1",
		WebDAVPort:    davPort,
	}); err != nil {
		t.Fatalf("mesh drive Apply: %v", err)
	}
	meshDS.ReconcileWebDAV(true, "127.0.0.1")

	_ = srv.store.UpsertMeshNode(storage.MeshNodeRecord{NodeID: nodeID, Enabled: true, MeshIP: "127.0.0.1", Status: "running"})
	_ = srv.store.SetKV("drive_mesh_port:"+nodeID, strconv.Itoa(davPort))

	// Switch to smart mode via Settings API and trigger probe
	code, raw = apiDo(t, ts, tok, http.MethodPut, "/api/settings", map[string]any{"transport_priority": "smart"})
	if code != http.StatusOK {
		t.Fatalf("PUT /api/settings smart failed (%d): %s", code, raw)
	}

	probeCtx, pCancel := context.WithTimeout(context.Background(), 5*time.Second)
	srv.hub.ProbeNodeTransport(probeCtx, nodeID)
	pCancel()

	// Wait for real WS PongHandler to record WSSRTTMs > 0
	waitPong := time.Now().Add(3 * time.Second)
	for time.Now().Before(waitPong) {
		if snap := srv.hub.NodeTransportMetricsSnapshot(nodeID); snap != nil && snap.WSSRTTMs > 0 && snap.MeshReachable != nil && *snap.MeshReachable {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	snap := srv.hub.NodeTransportMetricsSnapshot(nodeID)
	if snap == nil || snap.WSSRTTMs <= 0 || snap.MeshReachable == nil || !*snap.MeshReachable || snap.MeshRTTMs <= 0 {
		t.Fatalf("expected live WSS pong RTT and Mesh probe RTT, got %+v", snap)
	}

	listDrive := func() string {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		resp, err := srv.hub.SendRPC(ctx, nodeID, protocol.RPCRequestPayload{
			Service: "drive", Method: "list", Params: map[string]string{"path": "/"},
		})
		if err != nil || !resp.OK {
			t.Fatalf("SendRPC drive list failed: err=%v resp=%+v", err, resp)
		}
		b, _ := base64.StdEncoding.DecodeString(resp.BodyBase64)
		return string(b)
	}

	// In smart mode with healthy local mesh probe -> Drive automatically offloads to EasyTier Mesh!
	if body := listDrive(); !strings.Contains(body, "smart-mesh.txt") || srv.hub.LastDriveRoute(nodeID) != "mesh" {
		t.Fatalf("expected smart mode to offload Drive to mesh, got route=%q body=%s", srv.hub.LastDriveRoute(nodeID), body)
	}

	// Stop mesh listener -> Smart mode seamlessly falls back to WSS without error!
	meshDS.Stop()
	if body := listDrive(); !strings.Contains(body, "smart-wss.txt") || srv.hub.LastDriveRoute(nodeID) != "wss" {
		t.Fatalf("expected smart mode to fall back cleanly to wss, got route=%q body=%s", srv.hub.LastDriveRoute(nodeID), body)
	}
}

func TestSmoothRTTSubMillisecondFloor(t *testing.T) {
	if got := smoothRTT(0, 0.038); got != 0.1 {
		t.Fatalf("expected sub-0.1ms first sample to clamp to 0.1, got %v", got)
	}
	if got := smoothRTT(0.1, 0.01); got != 0.1 {
		t.Fatalf("expected sub-0.1ms smoothed sample to stay at 0.1, got %v", got)
	}
	if got := smoothRTT(10, 0); got != 10 {
		t.Fatalf("expected non-positive sample to preserve prev 10, got %v", got)
	}
	if got := smoothRTT(0, 0); got != 0 {
		t.Fatalf("expected zero sample with zero prev to stay 0, got %v", got)
	}
}
