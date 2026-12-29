package master

import (
	"encoding/json"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
	"github.com/HANLINGVABCN/omnipulse/internal/storage"
)

func TestMeshCapabilityDisableSyncsMeshNodeAndUnsupportedReconciles(t *testing.T) {
	srv, ts, tok := newTestMaster(t)

	// 1. Provision WSL node (supported) + Termux node (unsupported for mesh)
	for _, n := range []struct{ id, alias string }{
		{"node-wsl", "我的wsl"},
		{"node-termux", "termux"},
	} {
		if err := srv.store.ProvisionNode(srv.cfg.TenantID, n.id, "agent", n.alias, nil, "sec-"+n.id, "", time.Time{}, nil); err != nil {
			t.Fatalf("ProvisionNode %s: %v", n.id, err)
		}
		_ = srv.store.SetNodeCapabilities(srv.cfg.TenantID, n.id, protocol.NodeCapabilities{Mesh: true, SSH: true}, false, "managed", 22, "root")
		_ = srv.store.UpsertMeshNode(storage.MeshNodeRecord{
			NodeID: n.id, Enabled: true, IPMode: "ipam", MeshIP: "10.66.0.1" + string(rune('2'+len(n.id)%3)), Role: "peer", ListenPort: 11010, Status: "stopped",
		})
	}
	// Give distinct mesh IPs
	_ = srv.store.UpsertMeshNode(storage.MeshNodeRecord{
		NodeID: "node-wsl", Enabled: true, IPMode: "ipam", MeshIP: "10.66.0.13", Role: "peer", ListenPort: 11010, Status: "running",
	})
	_ = srv.store.UpsertMeshNode(storage.MeshNodeRecord{
		NodeID: "node-termux", Enabled: true, IPMode: "ipam", MeshIP: "10.66.0.12", Role: "peer", ListenPort: 11010, Status: "stopped",
	})

	// Simulate Termux heartbeat reporting non-root Android Termux (module_support.mesh.supported = false)
	srv.hub.IngestHeartbeat(protocol.HeartbeatPayload{
		NodeID:       "node-termux",
		AgentVersion: "1.0.95",
		SysMetrics: &protocol.SysMetrics{
			OS:          "Android (Termux)",
			PlatformEnv: "termux",
			IsRoot:      false,
		},
	})

	// Termux's stale mesh_nodes.enabled=true must be automatically cleaned up!
	termuxMesh, err := srv.store.GetMeshNode("node-termux")
	if err != nil || termuxMesh.Enabled {
		t.Fatalf("expected Termux stale mesh_nodes.enabled to auto-clear, got err=%v rec=%+v", err, termuxMesh)
	}
	if cfgT := srv.hub.buildMeshAgentConfig("node-termux"); cfgT == nil || cfgT.Enabled {
		t.Fatalf("expected Termux buildMeshAgentConfig to force Enabled=false, got %+v", cfgT)
	}

	// Re-insert stale enabled=true on Termux to also verify GET /api/mesh/overview self-heals & POST toggle rejects it
	_ = srv.store.UpsertMeshNode(storage.MeshNodeRecord{
		NodeID: "node-termux", Enabled: true, IPMode: "ipam", MeshIP: "10.66.0.12", Role: "peer", ListenPort: 11010, Status: "stopped",
	})
	code, raw := apiDo(t, ts, tok, http.MethodGet, "/api/mesh/overview", nil)
	if code != http.StatusOK {
		t.Fatalf("GET /api/mesh/overview failed (%d): %s", code, raw)
	}
	var ov struct {
		Nodes []struct {
			NodeID  string `json:"node_id"`
			Enabled bool   `json:"enabled"`
		} `json:"nodes"`
	}
	_ = json.Unmarshal([]byte(raw), &ov)
	for _, n := range ov.Nodes {
		if n.NodeID == "node-termux" && n.Enabled {
			t.Fatalf("expected /api/mesh/overview to self-heal unsupported Termux enabled=false")
		}
	}
	code, _ = apiDo(t, ts, tok, http.MethodPost, "/api/mesh/nodes/node-termux/toggle", map[string]any{"enabled": true})
	if code != http.StatusBadRequest {
		t.Fatalf("expected toggling mesh ON for unsupported Termux to return 400, got %d", code)
	}

	// 2. Bug #1: Disabling mesh in node capabilities config MUST immediately disable mesh_nodes.enabled!
	code, raw = apiDo(t, ts, tok, http.MethodPut, "/api/nodes/node-wsl/capabilities", map[string]any{
		"capabilities": map[string]bool{"mesh": false, "ssh": true},
	})
	if code != http.StatusOK {
		t.Fatalf("PUT /api/nodes/node-wsl/capabilities failed (%d): %s", code, raw)
	}
	wslMesh, err := srv.store.GetMeshNode("node-wsl")
	if err != nil || wslMesh.Enabled || wslMesh.Status != "stopped" {
		t.Fatalf("expected disabling capabilities.mesh to stop mesh_nodes.enabled, got err=%v rec=%+v", err, wslMesh)
	}

	// Re-enable via mesh toggle, then disable via capability-toggle drawer API -> must also disable mesh_nodes.enabled!
	code, _ = apiDo(t, ts, tok, http.MethodPost, "/api/mesh/nodes/node-wsl/toggle", map[string]any{"enabled": true})
	if code != http.StatusOK {
		t.Fatalf("POST /api/mesh/nodes/node-wsl/toggle failed: %d", code)
	}
	code, _ = apiDo(t, ts, tok, http.MethodPost, "/api/nodes/node-wsl/capability-toggle", map[string]any{
		"module": "mesh", "enabled": false,
	})
	if code != http.StatusOK {
		t.Fatalf("POST /api/nodes/node-wsl/capability-toggle failed: %d", code)
	}
	wslMesh2, _ := srv.store.GetMeshNode("node-wsl")
	if wslMesh2 == nil || wslMesh2.Enabled {
		t.Fatalf("expected capability-toggle mesh=false to disable mesh_nodes.enabled, got %+v", wslMesh2)
	}
}

func TestMeshWSSStealthRelayConfigAndEndToEndProxy(t *testing.T) {
	srv, ts, tok := newTestMaster(t)
	srv.cfg.PublicURL = ts.URL

	// Start a mock upstream EasyTier WebSocket echo server on 127.0.0.1:<freePort>
	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock ws upstream: %v", err)
	}
	defer upLn.Close()
	wsPort := upLn.Addr().(*net.TCPAddr).Port
	relayListenPort := wsPort - 1 // meshRelayWSPort(relayListenPort) == wsPort

	var seenPath string
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	upSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			seenPath = r.URL.Path
			c, err := upgrader.Upgrade(w, r, nil)
			if err != nil {
				return
			}
			defer c.Close()
			for {
				mt, msg, err := c.ReadMessage()
				if err != nil {
					return
				}
				if err := c.WriteMessage(mt, append([]byte("relay-echo:"), msg...)); err != nil {
					return
				}
			}
		}),
	}
	go func() { _ = upSrv.Serve(upLn) }()
	defer upSrv.Close()

	// Provision 3 nodes: local relay (hostdzire), overseas normal peer (tokyo), domestic stealth peer (wsl)
	for _, n := range []struct {
		id, alias, ip, role string
		port                int
		stealth             bool
	}{
		{"node-relay", "hostdzire", "10.66.0.3", "relay", relayListenPort, false},
		{"node-overseas", "tokyo", "10.66.0.4", "peer", 11010, false},
		{"node-wsl-cn", "wsl-cn", "10.66.0.13", "peer", 11010, true},
	} {
		if err := srv.store.ProvisionNode(srv.cfg.TenantID, n.id, "agent", n.alias, nil, "sec-"+n.id, "", time.Time{}, nil); err != nil {
			t.Fatalf("ProvisionNode %s: %v", n.id, err)
		}
		_ = srv.store.UpsertMeshNode(storage.MeshNodeRecord{
			NodeID: n.id, Enabled: true, IPMode: "ipam", MeshIP: n.ip, Role: n.role,
			ListenPort: n.port, StealthRelay: n.stealth, Status: "running", PublicEndpoint: "23.80.82.238",
		})
	}
	srv.hub.IngestHeartbeat(protocol.HeartbeatPayload{
		NodeID: "node-relay", AgentVersion: "1.0.95", PublicIPv4: "23.80.82.238",
		SysMetrics: &protocol.SysMetrics{OS: "Ubuntu", PlatformEnv: "linux", IsRoot: true, HasTun: true},
	})
	// Mark node-relay as online & local loopback (simulating local agent on Master)
	srv.hub.mu.Lock()
	srv.hub.conns["node-relay"] = &agentConn{nodeID: "node-relay", clientIP: "127.0.0.1"}
	srv.hub.mu.Unlock()

	// 1. Verify config isolation:
	// - Relay gets WSListenPort == wsPort and normal TCP/UDP role
	relayCfg := srv.hub.buildMeshAgentConfig("node-relay")
	if relayCfg == nil || relayCfg.WSListenPort != wsPort || relayCfg.StealthRelay {
		t.Fatalf("unexpected relay mesh config: %+v", relayCfg)
	}
	// - Overseas normal peer still uses direct tcp:// relay (ZERO impact from stealth mode!)
	overseasCfg := srv.hub.buildMeshAgentConfig("node-overseas")
	if overseasCfg == nil || overseasCfg.StealthRelay || len(overseasCfg.RelayPeers) != 1 || !strings.HasPrefix(overseasCfg.RelayPeers[0], "tcp://") {
		t.Fatalf("overseas peer should remain untouched direct tcp:// relay, got %+v", overseasCfg)
	}
	// - Domestic stealth peer ONLY gets /ws/mesh/<token> peer (NO raw tcp://!)
	stealthCfg := srv.hub.buildMeshAgentConfig("node-wsl-cn")
	if stealthCfg == nil || !stealthCfg.StealthRelay || stealthCfg.Role != "peer" || len(stealthCfg.RelayPeers) != 1 || !strings.Contains(stealthCfg.RelayPeers[0], "/ws/mesh/") {
		t.Fatalf("stealth peer should receive ONLY /ws/mesh/<token> peer, got %+v", stealthCfg)
	}

	// 2. Verify anti-deadlock guardrails on PUT /api/mesh/nodes/{id}/config:
	// 2a. Local master / relay node MUST be rejected (400) if stealth_relay=true is requested
	code, raw := apiDo(t, ts, tok, http.MethodPut, "/api/mesh/nodes/node-relay/config", map[string]any{
		"ip_mode": "ipam", "role": "peer", "stealth_relay": true,
	})
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 rejecting stealth_relay on local/relay node, got %d: %s", code, raw)
	}
	// 2b. Relay role combined with stealth_relay=true on ordinary peer MUST be rejected (400)
	code, raw = apiDo(t, ts, tok, http.MethodPut, "/api/mesh/nodes/node-wsl-cn/config", map[string]any{
		"ip_mode": "ipam", "role": "relay", "stealth_relay": true,
	})
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 rejecting role=relay + stealth_relay=true, got %d: %s", code, raw)
	}
	// 2c. Node hosting the WSS public gateway site MUST be rejected (400) even as a peer
	if err := srv.store.ProvisionNode(srv.cfg.TenantID, "node-gw", "agent", "oracle-arm", nil, "sec-gw", "", time.Time{}, nil); err != nil {
		t.Fatalf("ProvisionNode node-gw: %v", err)
	}
	_ = srv.store.UpsertMeshNode(storage.MeshNodeRecord{
		NodeID: "node-gw", Enabled: true, IPMode: "ipam", MeshIP: "10.66.0.2", Role: "peer", ListenPort: 11010,
	})
	srv.hub.SetPublicBaseURLProvider(func() string { return "https://vps.example.test" })
	if err := srv.store.UpsertSite(protocol.SiteRecord{
		ID: "site-master-gw", NodeID: "node-gw", Domain: "vps.example.test", Type: "proxy", Upstream: "10.66.0.3:18080", Enabled: true,
	}); err != nil {
		t.Fatalf("UpsertSite: %v", err)
	}
	code, raw = apiDo(t, ts, tok, http.MethodPut, "/api/mesh/nodes/node-gw/config", map[string]any{
		"ip_mode": "ipam", "role": "peer", "stealth_relay": true,
	})
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 rejecting stealth_relay on node hosting WSS gateway domain, got %d: %s", code, raw)
	}
	// Restore test server URL provider for live WS proxy dial below
	srv.hub.SetPublicBaseURLProvider(func() string { return ts.URL })

	// 2d. Valid ordinary peer node CAN enable stealth_relay=true with role=peer
	code, raw = apiDo(t, ts, tok, http.MethodPut, "/api/mesh/nodes/node-wsl-cn/config", map[string]any{
		"ip_mode": "ipam", "role": "peer", "stealth_relay": true,
	})
	if code != http.StatusOK {
		t.Fatalf("PUT stealth config on ordinary peer failed (%d): %s", code, raw)
	}
	rec, _ := srv.store.GetMeshNode("node-wsl-cn")
	if !rec.StealthRelay || rec.Role != "peer" {
		t.Fatalf("expected stealth_relay=true and role=peer, got %+v", rec)
	}

	// 3. Security checks on /ws/mesh/:
	// - Invalid token returns 404
	badResp, err := http.Get(ts.URL + "/ws/mesh/wrongtoken0000000000000000000000")
	if err != nil {
		t.Fatalf("GET bad token: %v", err)
	}
	_ = badResp.Body.Close()
	if badResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for wrong /ws/mesh token, got %d", badResp.StatusCode)
	}

	// - Valid token WITHOUT Upgrade: websocket header returns 404 (zero fingerprint!)
	wssTok := srv.hub.EnsureMeshWSSToken()
	plainResp, err := http.Get(ts.URL + "/ws/mesh/" + wssTok)
	if err != nil {
		t.Fatalf("GET valid token without upgrade: %v", err)
	}
	_ = plainResp.Body.Close()
	if plainResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for non-websocket GET to valid /ws/mesh token, got %d", plainResp.StatusCode)
	}

	// 4. Enable Strict Whitelist on AccessGuard to prove dynamic-IP domestic stealth nodes STILL connect!
	pol := srv.guard.Policy()
	pol.Enabled = true
	pol.StrictWhitelist = true
	if _, err := srv.guard.UpdatePolicy(pol); err != nil {
		t.Fatalf("enable strict whitelist: %v", err)
	}

	// 5. Dial live WebSocket to /ws/mesh/<token> and verify bidirectional framing + path rewrite to "/"
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws/mesh/" + wssTok
	clientWS, resp, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		st := 0
		if resp != nil {
			st = resp.StatusCode
		}
		t.Fatalf("WebSocket dial %s failed (status=%d): %v", wsURL, st, err)
	}
	defer clientWS.Close()

	if err := clientWS.WriteMessage(websocket.BinaryMessage, []byte("hello-easytier-frame")); err != nil {
		t.Fatalf("ws write: %v", err)
	}
	_, echoed, err := clientWS.ReadMessage()
	if err != nil {
		t.Fatalf("ws read: %v", err)
	}
	if string(echoed) != "relay-echo:hello-easytier-frame" {
		t.Fatalf("unexpected proxied payload: %q", string(echoed))
	}
	if seenPath != "/" {
		t.Fatalf("expected upstream WS path rewritten to '/', got %q", seenPath)
	}
}

func TestMeshOverviewPeerVerifiedOfflineDetection(t *testing.T) {
	srv, ts, tok := newTestMaster(t)

	for _, n := range []struct {
		id, alias, ip, role string
	}{
		{"node-relay", "hostdzire", "10.66.0.3", "relay"},
		{"node-wsl-off", "WSL-关机", "10.66.0.14", "peer"},
		{"node-wss-drop", "仅探针离线但组网仍连", "10.66.0.15", "peer"},
	} {
		if err := srv.store.ProvisionNode(srv.cfg.TenantID, n.id, "agent", n.alias, nil, "sec-"+n.id, "", time.Time{}, nil); err != nil {
			t.Fatalf("ProvisionNode %s: %v", n.id, err)
		}
		_ = srv.store.UpsertMeshNode(storage.MeshNodeRecord{
			NodeID: n.id, Enabled: true, IPMode: "ipam", MeshIP: n.ip, Role: n.role, ListenPort: 11010, Status: "running",
		})
	}

	// Online relay actively sees ONLY node-wss-drop (18.5ms, 0% loss), NOT node-wsl-off!
	_ = srv.store.SetNodeStatus(srv.cfg.TenantID, "node-relay", "online")
	_ = srv.store.UpdateMeshRuntime("node-relay", "running", []protocol.MeshPeerInfo{
		{Hostname: "node-wss-drop", MeshIP: "10.66.0.15", ConnType: "p2p", TunnelProto: "udp", LatencyMs: 18.5, LossRate: 0.0, NATType: "PortRestricted", Version: "2.4.5"},
	}, "")

	// Both offline nodes have stale pre-shutdown snapshots in mesh_nodes DB!
	_ = srv.store.SetNodeStatus(srv.cfg.TenantID, "node-wsl-off", "offline")
	_ = srv.store.UpdateMeshRuntime("node-wsl-off", "running", []protocol.MeshPeerInfo{
		{Hostname: "node-relay", MeshIP: "10.66.0.3", ConnType: "p2p", LatencyMs: 12.3},
	}, "")

	_ = srv.store.SetNodeStatus(srv.cfg.TenantID, "node-wss-drop", "offline")
	_ = srv.store.UpdateMeshRuntime("node-wss-drop", "running", []protocol.MeshPeerInfo{
		{Hostname: "node-relay", MeshIP: "10.66.0.3", ConnType: "p2p", LatencyMs: 99.9},
	}, "")

	code, raw := apiDo(t, ts, tok, http.MethodGet, "/api/mesh/overview", nil)
	if code != http.StatusOK {
		t.Fatalf("GET /api/mesh/overview failed (%d): %s", code, raw)
	}
	var ov struct {
		Nodes []struct {
			NodeID       string                  `json:"node_id"`
			NodeStatus   string                  `json:"node_status"`
			Status       string                  `json:"status"`
			PeerObserved bool                    `json:"peer_observed"`
			Peers        []protocol.MeshPeerInfo `json:"peers"`
		} `json:"nodes"`
	}
	if err := json.Unmarshal(raw, &ov); err != nil {
		t.Fatalf("decode overview: %v", err)
	}
	byID := map[string]struct {
		NodeStatus   string
		Status       string
		PeerObserved bool
		Peers        []protocol.MeshPeerInfo
	}{}
	for _, x := range ov.Nodes {
		byID[x.NodeID] = struct {
			NodeStatus   string
			Status       string
			PeerObserved bool
			Peers        []protocol.MeshPeerInfo
		}{x.NodeStatus, x.Status, x.PeerObserved, x.Peers}
	}

	// 1. Truly shut down WSL node MUST show offline with zero stale peers/latency and self-heal DB!
	wsl := byID["node-wsl-off"]
	if wsl.Status != "offline" || wsl.PeerObserved || len(wsl.Peers) != 0 {
		t.Fatalf("expected shut down WSL to be offline with no stale peers, got %+v", wsl)
	}
	if dbRec, err := srv.store.GetMeshNode("node-wsl-off"); err != nil || dbRec.Status != "offline" || len(dbRec.Peers) != 0 {
		t.Fatalf("expected DB self-heal for offline WSL, got err=%v rec=%+v", err, dbRec)
	}

	// 2. Offline-agent node that IS still genuinely seen by online relay MUST show peer_observed=true with real 18.5ms latency!
	drop := byID["node-wss-drop"]
	if drop.Status != "running" || !drop.PeerObserved || len(drop.Peers) != 1 || drop.Peers[0].Hostname != "node-relay" || drop.Peers[0].LatencyMs != 18.5 {
		t.Fatalf("expected peer-observed live mesh connectivity (18.5ms), got %+v", drop)
	}
}
