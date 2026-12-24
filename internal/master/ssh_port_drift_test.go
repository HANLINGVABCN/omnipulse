package master

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
)

func TestHeartbeatAutoFollowsSSHPortDriftAndPreservesManualChoices(t *testing.T) {
	srv, ts, tok := newTestMaster(t)
	defer srv.hub.CloseAllSSHTunnelBridges()

	provision := func(id string, sshPort int) {
		t.Helper()
		if err := srv.store.ProvisionNode(srv.cfg.TenantID, id, "agent", id, nil, "sec-"+id, "", time.Time{}, nil); err != nil {
			t.Fatalf("ProvisionNode(%s): %v", id, err)
		}
		if err := srv.store.SetNodeCapabilities(srv.cfg.TenantID, id, protocol.NodeCapabilities{ShellPilot: true}, false, "managed", sshPort, "root"); err != nil {
			t.Fatalf("SetNodeCapabilities(%s): %v", id, err)
		}
	}

	// 1. Standard node starts at 22, temporarily listens on 22+39184 (keeps 22),
	// then closes 22 so only 39184 remains -> MUST auto-drift ssh_port & live tunnel bridge to 39184!
	provision("node-drift", 22)
	if _, err := srv.hub.EnsureSSHTunnelBridge("node-drift", 22); err != nil {
		t.Fatalf("EnsureSSHTunnelBridge: %v", err)
	}
	srv.hub.IngestHeartbeat(protocol.HeartbeatPayload{
		NodeID:          "node-drift",
		PublicIPv4:      "192.255.178.90",
		DetectedSSHPort: 39184,
		DetectedSSHUser: "root",
		DetectedSSHListeners: []protocol.SSHListener{
			{Port: 22},
			{Port: 39184},
		},
		SysMetrics: &protocol.SysMetrics{IsRoot: true, TunnelSupported: true},
	})
	n, _ := srv.store.GetNodeByID(srv.cfg.TenantID, "node-drift")
	if n.SSHPort != 22 {
		t.Fatalf("expected ssh_port to remain 22 while 22 is still listening, got %d", n.SSHPort)
	}

	// Now port 22 is closed; only 39184 is listening.
	srv.hub.IngestHeartbeat(protocol.HeartbeatPayload{
		NodeID:          "node-drift",
		PublicIPv4:      "192.255.178.90",
		DetectedSSHPort: 39184,
		DetectedSSHUser: "root",
		DetectedSSHListeners: []protocol.SSHListener{
			{Port: 39184},
		},
		SysMetrics: &protocol.SysMetrics{IsRoot: true, TunnelSupported: true},
	})
	n, _ = srv.store.GetNodeByID(srv.cfg.TenantID, "node-drift")
	if n.SSHPort != 39184 {
		t.Fatalf("expected ssh_port to auto-drift to 39184 once 22 stopped listening, got %d", n.SSHPort)
	}
	srv.hub.tunnelMu.Lock()
	bridgePort := int(srv.hub.sshBridges["node-drift"].targetPort.Load())
	srv.hub.tunnelMu.Unlock()
	if bridgePort != 39184 {
		t.Fatalf("expected live sshTunnelBridge targetPort=39184, got %d", bridgePort)
	}

	// 2. Non-tunnel, non-mesh NAT node with external mapped SSH port 37756 while local sshd listens on 22
	// MUST NOT overwrite manual external port 37756.
	provision("node-nat-notunnel", 37756)
	srv.hub.IngestHeartbeat(protocol.HeartbeatPayload{
		NodeID:               "node-nat-notunnel",
		PublicIPv4:           "112.119.58.117",
		DetectedSSHPort:      22,
		DetectedSSHUser:      "root",
		DetectedSSHListeners: []protocol.SSHListener{{Port: 22}},
		SysMetrics:           &protocol.SysMetrics{IsRoot: true, IsNAT: true, TunnelSupported: false},
	})
	n, _ = srv.store.GetNodeByID(srv.cfg.TenantID, "node-nat-notunnel")
	if n.SSHPort != 37756 {
		t.Fatalf("expected non-tunnel NAT node external ssh_port=37756 to be preserved, got %d", n.SSHPort)
	}

	// 3. Tunnel-enabled NAT node dials local loopback 127.0.0.1:<port>, so it MUST follow local sshd drift.
	provision("node-nat-tunnel", 22)
	srv.hub.IngestHeartbeat(protocol.HeartbeatPayload{
		NodeID:               "node-nat-tunnel",
		PublicIPv4:           "112.119.58.117",
		DetectedSSHPort:      24567,
		DetectedSSHUser:      "root",
		DetectedSSHListeners: []protocol.SSHListener{{Port: 24567}},
		SysMetrics:           &protocol.SysMetrics{IsRoot: true, IsNAT: true, TunnelSupported: true},
	})
	n, _ = srv.store.GetNodeByID(srv.cfg.TenantID, "node-nat-tunnel")
	if n.SSHPort != 24567 {
		t.Fatalf("expected tunnel-enabled NAT node to drift to local sshd port 24567, got %d", n.SSHPort)
	}

	// 4. Non-root node fallback safety: fallback port 22 must NOT overwrite custom 28169,
	// whereas an explicit non-22 detected port (39184) DOES drift.
	provision("node-nonroot", 28169)
	srv.hub.IngestHeartbeat(protocol.HeartbeatPayload{
		NodeID:               "node-nonroot",
		PublicIPv4:           "198.51.100.10",
		DetectedSSHPort:      22,
		DetectedSSHUser:      "ubuntu",
		DetectedSSHListeners: []protocol.SSHListener{{Port: 22}},
		SysMetrics:           &protocol.SysMetrics{IsRoot: false, TunnelSupported: true},
	})
	n, _ = srv.store.GetNodeByID(srv.cfg.TenantID, "node-nonroot")
	if n.SSHPort != 28169 {
		t.Fatalf("expected non-root fallback port 22 not to overwrite custom 28169, got %d", n.SSHPort)
	}
	srv.hub.IngestHeartbeat(protocol.HeartbeatPayload{
		NodeID:               "node-nonroot",
		PublicIPv4:           "198.51.100.10",
		DetectedSSHPort:      39184,
		DetectedSSHUser:      "ubuntu",
		DetectedSSHListeners: []protocol.SSHListener{{Port: 39184}},
		SysMetrics:           &protocol.SysMetrics{IsRoot: false, TunnelSupported: true},
	})
	n, _ = srv.store.GetNodeByID(srv.cfg.TenantID, "node-nonroot")
	if n.SSHPort != 39184 {
		t.Fatalf("expected non-root explicit port 39184 to auto-drift, got %d", n.SSHPort)
	}

	// 5. PUT /api/nodes/{id}/meta with ssh_port: 0 ("留空自动探测"):
	// 5a. Online node with dual-port [22, 39184] immediately resolves to custom port 39184.
	provision("node-meta-clear", 22)
	if _, err := srv.hub.EnsureSSHTunnelBridge("node-meta-clear", 22); err != nil {
		t.Fatalf("EnsureSSHTunnelBridge: %v", err)
	}
	srv.hub.IngestHeartbeat(protocol.HeartbeatPayload{
		NodeID:          "node-meta-clear",
		PublicIPv4:      "192.255.178.91",
		DetectedSSHPort: 22, // simulate older agent sending 22 as primary while listeners have both
		DetectedSSHUser: "root",
		DetectedSSHListeners: []protocol.SSHListener{
			{Port: 22},
			{Port: 39184},
		},
		SysMetrics: &protocol.SysMetrics{IsRoot: true, TunnelSupported: true},
	})
	code, raw := apiDo(t, ts, tok, http.MethodPut, "/api/nodes/node-meta-clear/meta", map[string]any{
		"alias":    "node-meta-clear",
		"ssh_port": 0,
		"ssh_user": "",
	})
	if code != http.StatusOK {
		t.Fatalf("PUT /meta clear failed (%d): %s", code, raw)
	}
	var metaResp struct {
		OK      bool   `json:"ok"`
		SSHPort int    `json:"ssh_port"`
		SSHUser string `json:"ssh_user"`
	}
	_ = json.Unmarshal([]byte(raw), &metaResp)
	if metaResp.SSHPort != 39184 || metaResp.SSHUser != "root" {
		t.Fatalf("expected immediate re-detect to 39184/root, got %+v", metaResp)
	}
	n, _ = srv.store.GetNodeByID(srv.cfg.TenantID, "node-meta-clear")
	if n.SSHPort != 39184 || n.SSHUser != "root" {
		t.Fatalf("expected DB ssh_port=39184 ssh_user=root, got %d/%q", n.SSHPort, n.SSHUser)
	}
	srv.hub.tunnelMu.Lock()
	bridgePort = int(srv.hub.sshBridges["node-meta-clear"].targetPort.Load())
	srv.hub.tunnelMu.Unlock()
	if bridgePort != 39184 {
		t.Fatalf("expected tunnel bridge targetPort updated to 39184 after /meta clear, got %d", bridgePort)
	}

	// 5b. Partial PUT /meta omitting ssh_port preserves existing ssh_port (39184).
	code, raw = apiDo(t, ts, tok, http.MethodPut, "/api/nodes/node-meta-clear/meta", map[string]any{
		"alias": "node-meta-renamed",
	})
	if code != http.StatusOK {
		t.Fatalf("partial PUT /meta failed (%d): %s", code, raw)
	}
	n, _ = srv.store.GetNodeByID(srv.cfg.TenantID, "node-meta-clear")
	if n.Alias != "node-meta-renamed" || n.SSHPort != 39184 || n.SSHUser != "root" {
		t.Fatalf("partial PUT /meta clobbered SSH settings: alias=%q port=%d user=%q", n.Alias, n.SSHPort, n.SSHUser)
	}

	// 5c. Offline node (no runtime snapshot yet): clearing ssh_port sets 0, then next heartbeat adopts new port.
	provision("node-meta-offline", 22)
	code, raw = apiDo(t, ts, tok, http.MethodPut, "/api/nodes/node-meta-offline/meta", map[string]any{
		"alias":    "node-meta-offline",
		"ssh_port": 0,
	})
	if code != http.StatusOK {
		t.Fatalf("PUT /meta clear on offline node failed (%d): %s", code, raw)
	}
	n, _ = srv.store.GetNodeByID(srv.cfg.TenantID, "node-meta-offline")
	if n.SSHPort != 0 {
		t.Fatalf("expected offline node ssh_port cleared to 0, got %d", n.SSHPort)
	}
	srv.hub.IngestHeartbeat(protocol.HeartbeatPayload{
		NodeID:               "node-meta-offline",
		PublicIPv4:           "198.51.100.20",
		DetectedSSHPort:      41234,
		DetectedSSHUser:      "root",
		DetectedSSHListeners: []protocol.SSHListener{{Port: 41234}},
		SysMetrics:           &protocol.SysMetrics{IsRoot: true, TunnelSupported: true},
	})
	n, _ = srv.store.GetNodeByID(srv.cfg.TenantID, "node-meta-offline")
	if n.SSHPort != 41234 {
		t.Fatalf("expected subsequent heartbeat to adopt 41234, got %d", n.SSHPort)
	}
}
