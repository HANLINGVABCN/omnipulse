package master

import (
	"bytes"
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

func TestUnifiedAgentTunnelAndSSHBridgeE2E(t *testing.T) {
	// 1. Start a local loopback TCP echo server simulating sshd on a NAT/container node (no mesh, no public port)
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	defer func() { _ = echoLn.Close() }()
	echoPort := echoLn.Addr().(*net.TCPAddr).Port

	go func() {
		for {
			c, aErr := echoLn.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	// 2. Start Master and provision a node with mesh=false & shellpilot=true
	srv, ts, tok := newTestMaster(t)
	defer func() { _ = srv.hub.CloseAll() }()

	nodeID := "node-tun-nomesh"
	code, raw := apiDo(t, ts, tok, http.MethodPost, "/api/nodes/provision", map[string]any{
		"node_id": nodeID,
		"alias":   "NAT-Container-NoMesh",
		"capabilities": map[string]bool{
			"mesh":       false,
			"shellpilot": true,
		},
	})
	if code != http.StatusCreated {
		t.Fatalf("provision failed (%d): %s", code, raw)
	}

	nodeSecret, exists, err := srv.store.GetNodeAuth("default", nodeID)
	if err != nil || !exists {
		t.Fatalf("GetNodeAuth failed: exists=%v err=%v", exists, err)
	}

	// 3. Connect real Agent over WSS
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws/agent"
	agCfg := &config.AgentConfig{
		NodeID:    nodeID,
		NodeAlias: "NAT-Container-NoMesh",
		Master: config.AgentMasterConfig{
			URL:                  wsURL,
			Secret:               nodeSecret,
			HeartbeatIntervalSec: 1,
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

	// Wait until Agent connects and reports TunnelSupported=true via heartbeat
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if srv.hub.NodeSupportsTunnel(nodeID) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !srv.hub.NodeSupportsTunnel(nodeID) {
		t.Fatalf("expected agent %s to connect and advertise TunnelSupported=true", nodeID)
	}

	// 4. Test direct DialNodeLoopback with multi-chunk ~144 KiB payload
	payload := bytes.Repeat([]byte("OmniPulse-Unified-Tunnel-0123456789!"), 4000)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	tConn, err := srv.hub.DialNodeLoopback(ctx, nodeID, echoPort)
	if err != nil {
		t.Fatalf("DialNodeLoopback failed: %v", err)
	}
	errCh := make(chan error, 1)
	go func() {
		_, wErr := tConn.Write(payload)
		errCh <- wErr
	}()
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(tConn, got); err != nil {
		t.Fatalf("ReadFull via tunnel failed: %v", err)
	}
	if wErr := <-errCh; wErr != nil {
		t.Fatalf("Write via tunnel failed: %v", wErr)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("echoed payload mismatch (%d bytes)", len(got))
	}
	_ = tConn.Close()

	// 5. Test localhost SSH bridge (used by Embedded ShellPilot) end-to-end
	bridgePort, err := srv.hub.EnsureSSHTunnelBridge(nodeID, echoPort)
	if err != nil || bridgePort <= 0 {
		t.Fatalf("EnsureSSHTunnelBridge failed: port=%d err=%v", bridgePort, err)
	}
	// Stable port check across repeated calls
	bridgePort2, err := srv.hub.EnsureSSHTunnelBridge(nodeID, echoPort)
	if err != nil || bridgePort2 != bridgePort {
		t.Fatalf("expected stable bridge port %d, got %d (err=%v)", bridgePort, bridgePort2, err)
	}

	localConn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(bridgePort)), 5*time.Second)
	if err != nil {
		t.Fatalf("dial localhost bridge failed: %v", err)
	}
	msg := []byte("SSH-2.0-ShellPilot-Bridge-Test\r\n")
	if _, err := localConn.Write(msg); err != nil {
		t.Fatalf("write to bridge: %v", err)
	}
	reply := make([]byte, len(msg))
	if _, err := io.ReadFull(localConn, reply); err != nil {
		t.Fatalf("read from bridge: %v", err)
	}
	if !bytes.Equal(reply, msg) {
		t.Fatalf("bridge echo mismatch: got %q want %q", reply, msg)
	}
	_ = localConn.Close()
	srv.hub.CloseSSHTunnelBridge(nodeID)
}

func TestSSHBridgeFallbackWhenAgentOffline(t *testing.T) {
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	defer func() { _ = echoLn.Close() }()
	echoPort := echoLn.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			c, aErr := echoLn.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	srv, ts, tok := newTestMaster(t)
	defer func() { _ = srv.hub.CloseAll() }()

	nodeID := "node-ssh-fallback"
	code, raw := apiDo(t, ts, tok, http.MethodPost, "/api/nodes/provision", map[string]any{
		"node_id": nodeID,
		"alias":   "Fallback-Test",
		"capabilities": map[string]bool{
			"mesh":       true,
			"shellpilot": true,
		},
	})
	if code != http.StatusCreated {
		t.Fatalf("provision failed (%d): %s", code, raw)
	}

	// Agent is intentionally OFFLINE. Configure MeshIP=127.0.0.1 so Tier 2 (Mesh fallback) hits echoLn!
	_ = srv.store.UpsertMeshNode(storage.MeshNodeRecord{
		NodeID:  nodeID,
		Enabled: true,
		MeshIP:  "127.0.0.1",
		Status:  "running",
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, route, err := srv.hub.DialNodeSSHWithFallback(ctx, nodeID, echoPort)
	if err != nil {
		t.Fatalf("expected mesh fallback to succeed, got err: %v", err)
	}
	if route != "mesh:127.0.0.1" {
		t.Fatalf("expected route mesh:127.0.0.1, got %q", route)
	}
	_ = conn.Close()

	// Verify ShellPilot localhost bridge also works seamlessly via Mesh fallback when Agent is offline
	brPort, err := srv.hub.EnsureSSHTunnelBridge(nodeID, echoPort)
	if err != nil {
		t.Fatalf("EnsureSSHTunnelBridge failed: %v", err)
	}
	lc, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(brPort)), 3*time.Second)
	if err != nil {
		t.Fatalf("dial bridge: %v", err)
	}
	want := []byte("MESH-FALLBACK-OK\n")
	_, _ = lc.Write(want)
	got := make([]byte, len(want))
	if _, err := io.ReadFull(lc, got); err != nil || !bytes.Equal(got, want) {
		t.Fatalf("bridge mesh fallback echo failed: got=%q err=%v", got, err)
	}
	_ = lc.Close()

	// Disable Mesh and set PublicIPv4=127.0.0.1 -> must automatically fall back to Tier 3 (Public IP)!
	_ = srv.store.UpsertMeshNode(storage.MeshNodeRecord{NodeID: nodeID, Enabled: false, MeshIP: ""})
	_ = srv.store.UpsertHeartbeat("default", protocol.HeartbeatPayload{NodeID: nodeID, AgentVersion: "1.0.0", PublicIPv4: "127.0.0.1"}, time.Now().UTC())

	conn2, route2, err := srv.hub.DialNodeSSHWithFallback(ctx, nodeID, echoPort)
	if err != nil {
		t.Fatalf("expected public IP fallback to succeed, got err: %v", err)
	}
	if route2 != "public:127.0.0.1" {
		t.Fatalf("expected route public:127.0.0.1, got %q", route2)
	}
	_ = conn2.Close()
}

func TestDriveRPCMeshFallbackWhenAgentOffline(t *testing.T) {
	srv, ts, tok := newTestMaster(t)
	defer func() { _ = srv.hub.CloseAll() }()

	driveRoot := t.TempDir()
	if err := os.WriteFile(filepath.Join(driveRoot, "hello.txt"), []byte("mesh-fallback-content"), 0644); err != nil {
		t.Fatalf("write test file: %v", err)
	}

	nodeID := "node-drive-fallback"
	code, raw := apiDo(t, ts, tok, http.MethodPost, "/api/nodes/provision", map[string]any{
		"node_id":        nodeID,
		"alias":          "Drive-Fallback",
		"drive_root_dir": driveRoot,
		"capabilities": map[string]bool{
			"mesh":  true,
			"drive": true,
		},
	})
	if code != http.StatusCreated {
		t.Fatalf("provision failed (%d): %s", code, raw)
	}
	nodeSecret, exists, err := srv.store.GetNodeAuth("default", nodeID)
	if err != nil || !exists {
		t.Fatalf("GetNodeAuth: exists=%v err=%v", exists, err)
	}

	// Pick a free loopback port to simulate <meshIP>:18989 while Agent WSS is completely OFFLINE
	probeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("free port: %v", err)
	}
	davPort := probeLn.Addr().(*net.TCPAddr).Port
	_ = probeLn.Close()

	// Start real drive.Service listening on 127.0.0.1:<davPort> with nodeSecret auth
	ds := drive.NewService(t.TempDir(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	ds.SetMeshRPCSecret(nodeSecret)
	defer ds.Stop()
	if err := ds.Apply(context.Background(), &protocol.DriveAgentConfig{
		Enabled:       true,
		RootDir:       driveRoot,
		WebDAVEnabled: true,
		WebDAVBindIP:  "127.0.0.1",
		WebDAVPort:    davPort,
	}); err != nil {
		t.Fatalf("drive Apply: %v", err)
	}
	ds.ReconcileWebDAV(true, "127.0.0.1")

	// Unauthenticated POST to /__op_mesh_rpc MUST be rejected with 403
	respUnauth, err := http.Post("http://127.0.0.1:"+strconv.Itoa(davPort)+drive.MeshRPCPath, "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatalf("unauth post failed: %v", err)
	}
	_ = respUnauth.Body.Close()
	if respUnauth.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for unauthenticated mesh rpc, got %d", respUnauth.StatusCode)
	}

	// Configure Master store with MeshIP=127.0.0.1 and Drive WebDAVPort=davPort (Agent stays OFFLINE!)
	_ = srv.store.UpsertMeshNode(storage.MeshNodeRecord{NodeID: nodeID, Enabled: true, MeshIP: "127.0.0.1", Status: "running"})
	_ = srv.store.UpsertDriveInstance(storage.DriveInstanceRecord{NodeID: nodeID, Enabled: true, RootDir: driveRoot, WebDAVEnabled: true})
	_ = srv.store.SetKV("drive_mesh_port:"+nodeID, strconv.Itoa(davPort))

	if !srv.hub.CanReachDriveViaMesh(nodeID) {
		t.Fatalf("expected CanReachDriveViaMesh to return true")
	}

	// Master SendRPC with Agent OFFLINE must transparently fall back over EasyTier Mesh RPC!
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rpcResp, err := srv.hub.SendRPC(ctx, nodeID, protocol.RPCRequestPayload{
		Service: "drive",
		Method:  "list",
		Params:  map[string]string{"path": "/"},
	})
	if err != nil {
		t.Fatalf("SendRPC drive mesh fallback failed: %v", err)
	}
	if !rpcResp.OK || !strings.Contains(rpcResp.BodyBase64, "") {
		t.Fatalf("expected OK rpc response, got: %+v", rpcResp)
	}
	decoded, err := base64.StdEncoding.DecodeString(rpcResp.BodyBase64)
	if err != nil || !strings.Contains(string(decoded), "hello.txt") {
		t.Fatalf("expected hello.txt in mesh fallback drive listing, got (%v): %s", err, string(decoded))
	}
}

func TestTransportPriorityMeshFirstSSHAndFallback(t *testing.T) {
	// Echo listener bound strictly to 127.0.0.1 so dialing 127.0.0.2 fails immediately with ECONNREFUSED
	// while Agent WSS loopback dial (127.0.0.1) succeeds!
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	defer func() { _ = echoLn.Close() }()
	echoPort := echoLn.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			c, aErr := echoLn.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	srv, ts, tok := newTestMaster(t)
	defer func() { _ = srv.hub.CloseAll() }()

	// 1. Default transport_priority is wss_first, and invalid values are rejected with 400.
	code, raw := apiDo(t, ts, tok, http.MethodGet, "/api/settings", nil)
	if code != http.StatusOK {
		t.Fatalf("GET /api/settings failed (%d): %s", code, raw)
	}
	var stMap map[string]any
	_ = json.Unmarshal(raw, &stMap)
	if stMap["transport_priority"] != config.TransportPriorityWSSFirst {
		t.Fatalf("expected default transport_priority=wss_first, got %v", stMap["transport_priority"])
	}
	code, _ = apiDo(t, ts, tok, http.MethodPut, "/api/settings", map[string]any{"transport_priority": "invalid_mode"})
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid transport_priority, got %d", code)
	}

	// 2. Provision node (pre-fill ssh_port/ssh_user so heartbeat won't trigger an async sshAdopted ConfigSync mid-test)
	nodeID := "node-tp-ssh"
	code, raw = apiDo(t, ts, tok, http.MethodPost, "/api/nodes/provision", map[string]any{
		"node_id":  nodeID,
		"alias":    "TP-SSH",
		"ssh_port": 22,
		"ssh_user": "root",
		"capabilities": map[string]bool{
			"mesh":       false, // keep Agent from spawning real easytier binary in test
			"shellpilot": true,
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
		NodeAlias: "TP-SSH",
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

	// Wait until Agent connects, advertises TunnelSupported=true, and settles initial ConfigSync heartbeat
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if srv.hub.NodeSupportsTunnel(nodeID) {
			if n, nErr := srv.store.GetNodeByID("default", nodeID); nErr == nil && n.ConfigRevision > 0 {
				if rt := srv.hub.NodeRuntime(nodeID); rt.Mesh != nil {
					break
				}
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !srv.hub.NodeSupportsTunnel(nodeID) {
		t.Fatalf("agent %s did not connect in time", nodeID)
	}
	// Let the initial ConfigSync ack heartbeat flush before we inject simulated Mesh runtime state
	time.Sleep(150 * time.Millisecond)

	setMesh := func(ip, status string) {
		_ = srv.store.UpsertMeshNode(storage.MeshNodeRecord{
			NodeID:  nodeID,
			Enabled: true,
			MeshIP:  ip,
			Status:  status,
		})
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 3. Under wss_first (default), SSH MUST choose agent-tunnel even when Mesh is running.
	setMesh("127.0.0.1", "running")
	conn1, route1, err := srv.hub.DialNodeSSHWithFallback(ctx, nodeID, echoPort)
	if err != nil {
		t.Fatalf("wss_first dial failed: %v", err)
	}
	_ = conn1.Close()
	if route1 != "agent-tunnel" || srv.hub.LastSSHRoute(nodeID) != "agent-tunnel" {
		t.Fatalf("expected agent-tunnel under wss_first, got route=%q last=%q", route1, srv.hub.LastSSHRoute(nodeID))
	}

	// 4. Switch to mesh_first via Settings API -> SSH MUST choose EasyTier Mesh first!
	code, raw = apiDo(t, ts, tok, http.MethodPut, "/api/settings", map[string]any{"transport_priority": "mesh_first"})
	if code != http.StatusOK {
		t.Fatalf("PUT /api/settings mesh_first failed (%d): %s", code, raw)
	}
	setMesh("127.0.0.1", "running")
	conn2, route2, err := srv.hub.DialNodeSSHWithFallback(ctx, nodeID, echoPort)
	if err != nil {
		t.Fatalf("mesh_first dial failed: %v", err)
	}
	_ = conn2.Close()
	if route2 != "mesh:127.0.0.1" || srv.hub.LastSSHRoute(nodeID) != "mesh:127.0.0.1" {
		t.Fatalf("expected mesh:127.0.0.1 under mesh_first, got route=%q last=%q", route2, srv.hub.LastSSHRoute(nodeID))
	}

	// 5. When Mesh status is "stopped", mesh_first MUST skip Mesh and immediately use WSS agent-tunnel!
	setMesh("127.0.0.1", "stopped")
	connStopped, routeStopped, err := srv.hub.DialNodeSSHWithFallback(ctx, nodeID, echoPort)
	if err != nil {
		t.Fatalf("mesh_first stopped-mesh dial failed: %v", err)
	}
	_ = connStopped.Close()
	if routeStopped != "agent-tunnel" || srv.hub.LastSSHRoute(nodeID) != "agent-tunnel" {
		t.Fatalf("expected agent-tunnel when mesh is stopped, got route=%q last=%q", routeStopped, srv.hub.LastSSHRoute(nodeID))
	}

	// 6. Make Mesh unreachable (running on 127.0.0.2 which has no listener on echoPort) -> MUST fall back seamlessly to WSS agent-tunnel!
	setMesh("127.0.0.2", "running")
	conn3, route3, err := srv.hub.DialNodeSSHWithFallback(ctx, nodeID, echoPort)
	if err != nil {
		t.Fatalf("mesh_first fallback to wss failed: %v", err)
	}
	_ = conn3.Close()
	if route3 != "agent-tunnel" || srv.hub.LastSSHRoute(nodeID) != "agent-tunnel" {
		t.Fatalf("expected automatic fallback to agent-tunnel, got route=%q last=%q", route3, srv.hub.LastSSHRoute(nodeID))
	}
}

func TestTransportPriorityMeshFirstDriveAndBackoffFallback(t *testing.T) {
	srv, ts, tok := newTestMaster(t)
	defer func() { _ = srv.hub.CloseAll() }()

	wssDriveRoot := t.TempDir()
	meshDriveRoot := t.TempDir()
	if err := os.WriteFile(filepath.Join(wssDriveRoot, "from-wss.txt"), []byte("wss"), 0644); err != nil {
		t.Fatalf("write wss marker: %v", err)
	}
	if err := os.WriteFile(filepath.Join(meshDriveRoot, "from-mesh.txt"), []byte("mesh"), 0644); err != nil {
		t.Fatalf("write mesh marker: %v", err)
	}

	nodeID := "node-tp-drive"
	code, raw := apiDo(t, ts, tok, http.MethodPost, "/api/nodes/provision", map[string]any{
		"node_id":        nodeID,
		"alias":          "TP-Drive",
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

	// Connect real Agent serving wssDriveRoot over WSS
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws/agent"
	agCfg := &config.AgentConfig{
		NodeID:    nodeID,
		NodeAlias: "TP-Drive",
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

	// Wait for Agent WSS + drive config sync
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if srv.hub.NodeSupportsTunnel(nodeID) {
			ctxCheck, cCancel := context.WithTimeout(context.Background(), 2*time.Second)
			r, rErr := srv.hub.SendRPC(ctxCheck, nodeID, protocol.RPCRequestPayload{
				Service: "drive", Method: "list", Params: map[string]string{"path": "/"},
			})
			cCancel()
			if rErr == nil && r.OK {
				break
			}
		}
		time.Sleep(80 * time.Millisecond)
	}

	// Start a separate real drive.Service listening on 127.0.0.1:<davPort> serving meshDriveRoot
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

	listDrive := func() string {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		resp, err := srv.hub.SendRPC(ctx, nodeID, protocol.RPCRequestPayload{
			Service: "drive", Method: "list", Params: map[string]string{"path": "/"},
		})
		if err != nil || !resp.OK {
			t.Fatalf("SendRPC drive list failed: err=%v resp=%+v", err, resp)
		}
		rawBody, err := base64.StdEncoding.DecodeString(resp.BodyBase64)
		if err != nil {
			t.Fatalf("decode body: %v", err)
		}
		return string(rawBody)
	}

	// 1. Default wss_first -> MUST serve from WSS (from-wss.txt)
	if body := listDrive(); !strings.Contains(body, "from-wss.txt") || srv.hub.LastDriveRoute(nodeID) != "wss" {
		t.Fatalf("expected wss_first to serve from-wss.txt via wss, got route=%q body=%s", srv.hub.LastDriveRoute(nodeID), body)
	}

	// 2. Switch to mesh_first -> MUST serve from EasyTier Mesh (from-mesh.txt)
	code, raw = apiDo(t, ts, tok, http.MethodPut, "/api/settings", map[string]any{"transport_priority": "mesh_first"})
	if code != http.StatusOK {
		t.Fatalf("PUT /api/settings mesh_first failed (%d): %s", code, raw)
	}
	_ = srv.store.UpsertMeshNode(storage.MeshNodeRecord{NodeID: nodeID, Enabled: true, MeshIP: "127.0.0.1", Status: "running"})
	if body := listDrive(); !strings.Contains(body, "from-mesh.txt") || srv.hub.LastDriveRoute(nodeID) != "mesh" {
		t.Fatalf("expected mesh_first to serve from-mesh.txt via mesh, got route=%q body=%s", srv.hub.LastDriveRoute(nodeID), body)
	}

	// 3. Stop Mesh listener while WSS stays up -> MUST seamlessly fall back to WSS and set backoff!
	meshDS.Stop()
	if body := listDrive(); !strings.Contains(body, "from-wss.txt") || srv.hub.LastDriveRoute(nodeID) != "wss" {
		t.Fatalf("expected seamless fallback to wss, got route=%q body=%s", srv.hub.LastDriveRoute(nodeID), body)
	}
	if !srv.hub.isMeshDriveBackedOff(nodeID) {
		t.Fatalf("expected mesh drive backoff to be active after unreachable mesh attempt")
	}

	// 4. Verify persistence across Hub reload from SQLite KV
	reloadedHub := NewHub(srv.cfg, srv.store, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if reloadedHub.TransportPriority() != config.TransportPriorityMeshFirst {
		t.Fatalf("expected reloaded Hub to preserve mesh_first from KV, got %q", reloadedHub.TransportPriority())
	}
}
