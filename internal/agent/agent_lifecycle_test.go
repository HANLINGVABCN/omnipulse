package agent

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/HANLINGVABCN/omnipulse/internal/config"
	"github.com/HANLINGVABCN/omnipulse/internal/firewall"
	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
	"github.com/HANLINGVABCN/omnipulse/internal/security"
)

type fakeMasterWS struct {
	srv      *httptest.Server
	secret   string
	upgrader websocket.Upgrader

	mu             sync.Mutex
	conn           *websocket.Conn
	connCount      atomic.Int32
	rejectFirstN   atomic.Int32
	dropAfterHB    atomic.Bool
	received       []protocol.Envelope
	msgCh          chan protocol.Envelope
	connectedCh    chan struct{}
	handshakeErrCh chan error
	writeMu        sync.Mutex
}

func newFakeMasterWS(t *testing.T, secret string) *fakeMasterWS {
	t.Helper()
	fm := &fakeMasterWS{
		secret: secret,
		upgrader: websocket.Upgrader{
			CheckOrigin: func(r *http.Request) bool { return true },
		},
		msgCh:          make(chan protocol.Envelope, 256),
		connectedCh:    make(chan struct{}, 16),
		handshakeErrCh: make(chan error, 8),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/ws/agent", fm.handleWS)
	fm.srv = httptest.NewServer(mux)
	t.Cleanup(func() {
		fm.closeConn()
		fm.srv.Close()
	})
	return fm
}

func (fm *fakeMasterWS) wsURL() string {
	return "ws" + strings.TrimPrefix(fm.srv.URL, "http") + "/ws/agent"
}

func (fm *fakeMasterWS) closeConn() {
	fm.mu.Lock()
	c := fm.conn
	fm.conn = nil
	fm.mu.Unlock()
	if c != nil {
		_ = c.Close()
	}
}

func (fm *fakeMasterWS) handleWS(w http.ResponseWriter, r *http.Request) {
	n := fm.connCount.Add(1)
	if n <= fm.rejectFirstN.Load() {
		http.Error(w, "temporarily unavailable", http.StatusServiceUnavailable)
		return
	}

	nodeID := r.Header.Get(protocol.HeaderNodeID)
	tsRaw := r.Header.Get(protocol.HeaderTimestamp)
	nonce := r.Header.Get(protocol.HeaderNonce)
	sig := r.Header.Get(protocol.HeaderSignature)
	ts, err := strconv.ParseInt(tsRaw, 10, 64)
	if err != nil || sig == "" || security.ComputeHandshakeHMAC(fm.secret, nodeID, ts, nonce) != sig {
		select {
		case fm.handshakeErrCh <- fmt.Errorf("invalid hmac handshake: node=%q ts=%q", nodeID, tsRaw):
		default:
		}
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	ws, err := fm.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	fm.mu.Lock()
	if fm.conn != nil {
		_ = fm.conn.Close()
	}
	fm.conn = ws
	fm.mu.Unlock()

	select {
	case fm.connectedCh <- struct{}{}:
	default:
	}

	defer func() {
		fm.mu.Lock()
		if fm.conn == ws {
			fm.conn = nil
		}
		fm.mu.Unlock()
		_ = ws.Close()
	}()

	for {
		_, raw, err := ws.ReadMessage()
		if err != nil {
			return
		}
		var env protocol.Envelope
		if json.Unmarshal(raw, &env) != nil {
			continue
		}
		fm.mu.Lock()
		fm.received = append(fm.received, env)
		fm.mu.Unlock()
		select {
		case fm.msgCh <- env:
		default:
		}
		if env.Type == protocol.MsgHeartbeat && fm.dropAfterHB.CompareAndSwap(true, false) {
			_ = ws.Close()
			return
		}
	}
}

func (fm *fakeMasterWS) send(t *testing.T, msgType protocol.MessageType, id string, payload any) {
	t.Helper()
	raw, err := protocol.Wrap(msgType, id, payload)
	if err != nil {
		t.Fatalf("wrap %s: %v", msgType, err)
	}
	fm.mu.Lock()
	c := fm.conn
	fm.mu.Unlock()
	if c == nil {
		t.Fatalf("fakeMasterWS has no active connection")
	}
	fm.writeMu.Lock()
	defer fm.writeMu.Unlock()
	_ = c.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if err := c.WriteMessage(websocket.TextMessage, raw); err != nil {
		t.Fatalf("write %s: %v", msgType, err)
	}
}

func (fm *fakeMasterWS) waitFor(t *testing.T, timeout time.Duration, pred func(protocol.Envelope) bool) protocol.Envelope {
	t.Helper()
	deadline := time.After(timeout)
	for {
		select {
		case env := <-fm.msgCh:
			if pred(env) {
				return env
			}
		case <-deadline:
			t.Fatalf("timed out waiting for expected envelope")
		}
	}
}

func newTestAgent(t *testing.T, wsURL, secret string, fwDriver firewall.Driver, profiles []config.ProfileConfig) *Agent {
	t.Helper()
	dir := t.TempDir()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg := &config.AgentConfig{
		NodeID:    "test-node-01",
		NodeAlias: "Test Alias",
		Tags:      []string{"edge", "test"},
		Master: config.AgentMasterConfig{
			URL:                  wsURL,
			Secret:               secret,
			HeartbeatIntervalSec: 30,
			ReconnectMinSec:      1,
			ReconnectMaxSec:      2,
		},
		Storage: config.AgentStorageConfig{
			DataDir: dir,
		},
		Profiles: profiles,
	}
	ag, err := New(cfg, Options{
		Version:        "1.2.3-test",
		Logger:         logger,
		FirewallDriver: fwDriver,
	})
	if err != nil {
		t.Fatalf("New agent: %v", err)
	}
	// Pre-populate detected egress IPs so sendHeartbeat never spawns external ipify HTTP probes.
	ag.detectedMu.Lock()
	ag.detectedIPs = []string{"1.1.1.1", "2606:4700:4700::1111"}
	ag.detectedAt = time.Now()
	ag.detectedMu.Unlock()
	return ag
}

func sampleProfile(id string) config.ProfileConfig {
	p := config.DefaultInitialProfile("US-CA-Los_Angeles", "adaptive")
	p.ID = id
	p.Name = "Profile " + id
	p.Tags = []string{"us"}
	p.Probe.Enabled = false
	p.Probe.WatchIPChange = false
	p.Maintenance.Enabled = false
	return p
}

func TestAgentHeartbeatPayloadAndMetrics(t *testing.T) {
	const secret = "0123456789abcdef0123456789abcdef"
	fm := newFakeMasterWS(t, secret)
	mockFW := &firewall.MockDriver{}
	ag := newTestAgent(t, fm.wsURL(), secret, mockFW, []config.ProfileConfig{sampleProfile("p1")})

	// Exercise profileRuntime task tracking directly before heartbeat
	ag.profMu.RLock()
	rt := ag.profiles["p1"]
	ag.profMu.RUnlock()
	rt.beginTask("probe")
	rt.beginTask("google_remediate")
	if got := rt.activeTaskList(); len(got) != 2 || got[0] != "google_remediate" || got[1] != "probe" {
		t.Fatalf("unexpected activeTaskList: %v", got)
	}
	rt.endTask("google_remediate")
	if got := rt.activeTaskList(); len(got) != 1 || got[0] != "probe" {
		t.Fatalf("unexpected activeTaskList after endTask: %v", got)
	}

	ctx, cancel := context.WithCancel(context.Background())
	ag.runCtx = ctx
	doneCh := make(chan error, 1)
	go func() {
		doneCh <- ag.connectAndServe(ctx)
	}()

	env := fm.waitFor(t, 5*time.Second, func(e protocol.Envelope) bool {
		return e.Type == protocol.MsgHeartbeat
	})
	var hb protocol.HeartbeatPayload
	if err := json.Unmarshal(env.Payload, &hb); err != nil {
		t.Fatalf("unmarshal heartbeat: %v", err)
	}
	if hb.NodeID != "test-node-01" || hb.NodeAlias != "Test Alias" || hb.AgentVersion != "1.2.3-test" {
		t.Fatalf("unexpected heartbeat identity: %+v", hb)
	}
	if hb.Arch != runtime.GOARCH || hb.BinarySHA256 == "" {
		t.Fatalf("expected arch=%s and non-empty binary sha256, got arch=%s sha=%q", runtime.GOARCH, hb.Arch, hb.BinarySHA256)
	}
	if hb.PublicIPv4 != "1.1.1.1" || hb.PublicIPv6 != "2606:4700:4700::1111" {
		t.Fatalf("unexpected public IPs: v4=%q v6=%q", hb.PublicIPv4, hb.PublicIPv6)
	}
	if len(hb.Profiles) != 1 || hb.Profiles[0].ProfileID != "p1" || len(hb.Profiles[0].ActiveTasks) != 1 || hb.Profiles[0].ActiveTasks[0] != "probe" {
		t.Fatalf("unexpected profile statuses: %+v", hb.Profiles)
	}
	if len(hb.ActiveTasks) != 1 || hb.ActiveTasks[0] != "probe" {
		t.Fatalf("unexpected node active tasks: %v", hb.ActiveTasks)
	}
	if hb.SysMetrics == nil || hb.SysMetrics.Hostname == "" || hb.SysMetrics.MemTotal == 0 {
		t.Fatalf("expected populated SysMetrics, got %+v", hb.SysMetrics)
	}
	if hb.Firewall == nil || hb.Drive == nil || hb.Mesh == nil || hb.Proxy == nil || hb.Sites == nil {
		t.Fatalf("expected subsystem statuses populated in heartbeat")
	}

	// Exercise additional SysMetrics & Process helpers
	mc := NewMetricsCollector()
	m1 := mc.Collect()
	if m1 == nil || m1.Arch != runtime.GOARCH {
		t.Fatalf("Collect() failed: %+v", m1)
	}
	_ = mc.CollectDiskPartitions()
	_ = mc.CollectNetInterfaces()
	_ = CollectTCPStates()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err == nil {
		port := ln.Addr().(*net.TCPAddr).Port
		inUse, _ := checkPortInUse("tcp", port)
		if !inUse {
			t.Fatalf("expected bound loopback port %d to report in_use=true", port)
		}
		_ = ln.Close()
	}
	procList := NewProcessCollector().ListProcesses()
	topCPU, topMem := TopProcesses(procList.Items, 5)
	if len(procList.Items) > 0 && (len(topCPU) == 0 || len(topMem) == 0) {
		t.Fatalf("expected non-empty top processes")
	}

	cancel()
	select {
	case <-doneCh:
	case <-time.After(3 * time.Second):
		t.Fatal("connectAndServe did not stop after cancel")
	}
	ag.CleanupSubsystems()
}

func TestAgentInboundConfigSyncAndCommands(t *testing.T) {
	const secret = "fedcba9876543210fedcba9876543210"
	fm := newFakeMasterWS(t, secret)
	mockFW := &firewall.MockDriver{}
	ag := newTestAgent(t, fm.wsURL(), secret, mockFW, nil)

	ctx, cancel := context.WithCancel(context.Background())
	ag.runCtx = ctx
	doneCh := make(chan error, 1)
	go func() {
		doneCh <- ag.connectAndServe(ctx)
	}()

	// Wait for initial heartbeat
	fm.waitFor(t, 5*time.Second, func(e protocol.Envelope) bool {
		return e.Type == protocol.MsgHeartbeat
	})

	// 1. Invalid config_sync (duplicate profile IDs) -> rejected with OK=false
	badP := sampleProfile("dup")
	fm.send(t, protocol.MsgConfigSync, "sync-bad", protocol.ConfigSyncPayload{
		Revision: 1,
		Profiles: []config.ProfileConfig{badP, badP},
	})
	ack := fm.waitFor(t, 5*time.Second, func(e protocol.Envelope) bool {
		if e.Type != protocol.MsgCommandAck {
			return false
		}
		var a protocol.CommandAckPayload
		return json.Unmarshal(e.Payload, &a) == nil && a.CommandID == "sync-bad"
	})
	var ackPayload protocol.CommandAckPayload
	_ = json.Unmarshal(ack.Payload, &ackPayload)
	if ackPayload.OK {
		t.Fatalf("expected invalid config_sync to fail ack, got %+v", ackPayload)
	}

	// 2. Valid config_sync with profiles + firewall policy + custom jail
	jailLog := filepath.Join(t.TempDir(), "custom_app.log")
	_ = os.WriteFile(jailLog, []byte("boot\n"), 0600)
	fwSpec := protocol.FirewallAgentConfig{
		Revision:        1,
		TakeoverEnabled: true,
		PublicPorts:     []protocol.FirewallPortRule{{Port: 22, Proto: "tcp"}},
		BanPolicy: &protocol.FirewallBanPolicy{
			CustomJails: []protocol.CustomLogJail{
				{
					Name:      "app-auth",
					Enabled:   true,
					Source:    jailLog,
					Pattern:   `FAILED\s+(?P<ip>\d+\.\d+\.\d+\.\d+)`,
					Threshold: 2,
					WindowSec: 60,
					BanHours:  24,
				},
			},
		},
	}
	p1 := sampleProfile("p1")
	fm.send(t, protocol.MsgConfigSync, "sync-1", protocol.ConfigSyncPayload{
		Revision:       2,
		NodeAlias:      "Updated Alias",
		Tags:           []string{"prod"},
		Profiles:       []config.ProfileConfig{p1},
		FirewallConfig: &fwSpec,
	})
	ack = fm.waitFor(t, 5*time.Second, func(e protocol.Envelope) bool {
		if e.Type != protocol.MsgCommandAck {
			return false
		}
		var a protocol.CommandAckPayload
		return json.Unmarshal(e.Payload, &a) == nil && a.CommandID == "sync-1"
	})
	_ = json.Unmarshal(ack.Payload, &ackPayload)
	if !ackPayload.OK {
		t.Fatalf("expected sync-1 OK, got %+v", ackPayload)
	}
	if !ag.hasCustomJailForSource(jailLog) {
		t.Fatal("expected custom jail to be registered for jailLog")
	}
	if loaded := ag.loadCachedProfiles(); len(loaded) != 1 || loaded[0].ID != "p1" {
		t.Fatalf("expected synced_profiles.json to persist p1, got %+v", loaded)
	}

	// Re-send identical profiles with bumped revision -> hits fast unchanged branch
	fm.send(t, protocol.MsgConfigSync, "sync-2", protocol.ConfigSyncPayload{
		Revision:  3,
		NodeAlias: "Updated Alias 2",
		Tags:      []string{"prod", "v2"},
		Profiles:  []config.ProfileConfig{p1},
	})
	ack = fm.waitFor(t, 5*time.Second, func(e protocol.Envelope) bool {
		if e.Type != protocol.MsgCommandAck {
			return false
		}
		var a protocol.CommandAckPayload
		return json.Unmarshal(e.Payload, &a) == nil && a.CommandID == "sync-2"
	})
	_ = json.Unmarshal(ack.Payload, &ackPayload)
	if !ackPayload.OK {
		t.Fatalf("expected sync-2 OK, got %+v", ackPayload)
	}

	waitAck := func(cmdID string) protocol.CommandAckPayload {
		t.Helper()
		e := fm.waitFor(t, 5*time.Second, func(env protocol.Envelope) bool {
			if env.Type != protocol.MsgCommandAck {
				return false
			}
			var a protocol.CommandAckPayload
			return json.Unmarshal(env.Payload, &a) == nil && a.CommandID == cmdID
		})
		var out protocol.CommandAckPayload
		_ = json.Unmarshal(e.Payload, &out)
		return out
	}

	// 3. Profile & alias commands
	fm.send(t, protocol.MsgCommand, "cmd-missing", protocol.CommandPayload{
		Action:    protocol.CmdToggleMaintenance,
		ProfileID: "does-not-exist",
		Params:    map[string]string{"enabled": "true"},
	})
	if a := waitAck("cmd-missing"); a.OK {
		t.Fatalf("expected missing profile command to fail, got %+v", a)
	}

	fm.send(t, protocol.MsgCommand, "cmd-rename", protocol.CommandPayload{
		Action: protocol.CmdRenameAlias,
		Params: map[string]string{"alias": "Renamed Edge"},
	})
	if a := waitAck("cmd-rename"); !a.OK {
		t.Fatalf("rename failed: %+v", a)
	}

	fm.send(t, protocol.MsgCommand, "cmd-maint-on", protocol.CommandPayload{
		Action:    protocol.CmdToggleMaintenance,
		ProfileID: "p1",
		Params:    map[string]string{"enabled": "true"},
	})
	if a := waitAck("cmd-maint-on"); !a.OK {
		t.Fatalf("toggle maintenance on failed: %+v", a)
	}

	fm.send(t, protocol.MsgCommand, "cmd-mode-bad", protocol.CommandPayload{
		Action: protocol.CmdSetMaintenanceMode,
		Params: map[string]string{"mode": "bogus"},
	})
	if a := waitAck("cmd-mode-bad"); a.OK {
		t.Fatalf("expected invalid mode rejected, got %+v", a)
	}

	fm.send(t, protocol.MsgCommand, "cmd-mode-ok", protocol.CommandPayload{
		Action: protocol.CmdSetMaintenanceMode,
		Params: map[string]string{"mode": "monitor_only"},
	})
	if a := waitAck("cmd-mode-ok"); !a.OK {
		t.Fatalf("set maintenance mode failed: %+v", a)
	}

	// 4. Firewall commands & BlacklistDiff
	fwJSON, _ := json.Marshal(protocol.FirewallAgentConfig{Revision: 4, TakeoverEnabled: true, RequireConfirm: true, ConfirmTimeoutSec: 30, PublicPorts: []protocol.FirewallPortRule{{Port: 22, Proto: "tcp"}}})
	fm.send(t, protocol.MsgCommand, "cmd-fw-apply", protocol.CommandPayload{
		Action: protocol.CmdFirewallApply,
		Params: map[string]string{"config_json": string(fwJSON)},
	})
	if a := waitAck("cmd-fw-apply"); !a.OK {
		t.Fatalf("fw apply failed: %+v", a)
	}
	fm.send(t, protocol.MsgCommand, "cmd-fw-commit", protocol.CommandPayload{
		Action: protocol.CmdFirewallCommit,
		Params: map[string]string{"revision": "4"},
	})
	if a := waitAck("cmd-fw-commit"); !a.OK {
		t.Fatalf("fw commit failed: %+v", a)
	}
	diffJSON, _ := json.Marshal(protocol.BlacklistDiffPayload{
		Version: 10,
		Add:     []protocol.BlacklistEntry{{CIDR: "198.51.100.7/32", Reason: "unit-test"}},
	})
	fm.send(t, protocol.MsgCommand, "cmd-bl-sync", protocol.CommandPayload{
		Action: protocol.CmdSyncBlacklist,
		Params: map[string]string{"diff_json": string(diffJSON)},
	})
	if a := waitAck("cmd-bl-sync"); !a.OK {
		t.Fatalf("sync blacklist failed: %+v", a)
	}
	fm.send(t, protocol.MsgBlacklistDiff, "bl-direct", protocol.BlacklistDiffPayload{
		Version: 11,
		Add:     []protocol.BlacklistEntry{{CIDR: "198.51.100.8/32", Reason: "direct-diff"}},
	})
	fm.send(t, protocol.MsgCommand, "cmd-fw-rollback", protocol.CommandPayload{Action: protocol.CmdFirewallRollback})
	_ = waitAck("cmd-fw-rollback")
	fm.send(t, protocol.MsgCommand, "cmd-fw-disable", protocol.CommandPayload{Action: protocol.CmdFirewallDisable})
	if a := waitAck("cmd-fw-disable"); !a.OK {
		t.Fatalf("fw disable failed: %+v", a)
	}

	// Invalid JSON payloads for hub commands return clean error acks
	for _, tc := range []struct {
		id  string
		act protocol.CommandAction
	}{
		{"cmd-bad-mesh", protocol.CmdMeshApply},
		{"cmd-bad-fw", protocol.CmdFirewallApply},
		{"cmd-bad-drive", protocol.CmdDriveApply},
		{"cmd-bad-proxy", protocol.CmdProxyApply},
		{"cmd-bad-sites", protocol.CmdSitesApply},
		{"cmd-bad-bl", protocol.CmdSyncBlacklist},
	} {
		fm.send(t, protocol.MsgCommand, tc.id, protocol.CommandPayload{
			Action: tc.act,
			Params: map[string]string{"config_json": "{bad", "diff_json": "{bad"},
		})
		if a := waitAck(tc.id); a.OK {
			t.Fatalf("expected %s to fail on bad json", tc.id)
		}
	}

	// SSH inject key dispatches cleanly (sshmgmt guards real ~/.ssh during `go test`)
	fm.send(t, protocol.MsgCommand, "cmd-ssh-inject", protocol.CommandPayload{
		Action: protocol.CmdSSHInjectKey,
		Params: map[string]string{"ssh_user": "current", "keys_json": `["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey test@local"]`},
	})
	if a := waitAck("cmd-ssh-inject"); !a.OK {
		t.Fatalf("expected ssh inject ack OK under test guard, got %+v", a)
	}

	// 5. RPC routing across sys / firewall / drive / docker / sites / proxy / mesh / unknown
	waitRPC := func(reqID string) protocol.RPCResponsePayload {
		t.Helper()
		e := fm.waitFor(t, 5*time.Second, func(env protocol.Envelope) bool {
			if env.Type != protocol.MsgRPCResponse {
				return false
			}
			var r protocol.RPCResponsePayload
			return json.Unmarshal(env.Payload, &r) == nil && r.RequestID == reqID
		})
		var out protocol.RPCResponsePayload
		_ = json.Unmarshal(e.Payload, &out)
		return out
	}

	rpcCases := []struct {
		req    protocol.RPCRequestPayload
		wantOK bool
	}{
		{protocol.RPCRequestPayload{RequestID: "rpc-sys-port", Service: "sys", Method: "check_port", Params: map[string]string{"port": "1", "proto": "tcp"}}, true},
		{protocol.RPCRequestPayload{RequestID: "rpc-sys-listen", Service: "sys", Method: "listening_ports"}, true},
		{protocol.RPCRequestPayload{RequestID: "rpc-sys-detail", Service: "sys", Method: "status_detail"}, true},
		{protocol.RPCRequestPayload{RequestID: "rpc-sys-procs", Service: "sys", Method: "list_processes"}, true},
		{protocol.RPCRequestPayload{RequestID: "rpc-sys-pdetail", Service: "sys", Method: "process_detail", Params: map[string]string{"pid": strconv.Itoa(os.Getpid())}}, true},
		{protocol.RPCRequestPayload{RequestID: "rpc-sys-pdetail-bad", Service: "sys", Method: "process_detail", Params: map[string]string{"pid": "-1"}}, false},
		{protocol.RPCRequestPayload{RequestID: "rpc-sys-unknown", Service: "sys", Method: "no_such_method"}, false},
		{protocol.RPCRequestPayload{RequestID: "rpc-fw-preflight", Service: "firewall", Method: "preflight", Params: map[string]string{"config_json": string(fwJSON)}}, true},
		{protocol.RPCRequestPayload{RequestID: "rpc-fw-badjson", Service: "firewall", Method: "preflight", Params: map[string]string{"config_json": "{bad"}}, false},
		{protocol.RPCRequestPayload{RequestID: "rpc-fw-unknown", Service: "firewall", Method: "unknown"}, false},
		{protocol.RPCRequestPayload{RequestID: "rpc-drive", Service: "drive", Method: "unknown"}, false},
		{protocol.RPCRequestPayload{RequestID: "rpc-docker", Service: "docker", Method: "unknown"}, false},
		{protocol.RPCRequestPayload{RequestID: "rpc-sites", Service: "sites", Method: "unknown"}, false},
		{protocol.RPCRequestPayload{RequestID: "rpc-proxy-test-bad", Service: "proxy", Method: "test_node", BodyBase64: base64.StdEncoding.EncodeToString([]byte(`{}`))}, false},
		{protocol.RPCRequestPayload{RequestID: "rpc-proxy-unknown", Service: "proxy", Method: "unknown"}, false},
		{protocol.RPCRequestPayload{RequestID: "rpc-mesh-unknown", Service: "mesh", Method: "unknown"}, false},
		{protocol.RPCRequestPayload{RequestID: "rpc-unknown-svc", Service: "does_not_exist", Method: "ping"}, false},
	}
	for _, tc := range rpcCases {
		fm.send(t, protocol.MsgRPCRequest, tc.req.RequestID, tc.req)
		got := waitRPC(tc.req.RequestID)
		if got.OK != tc.wantOK {
			t.Fatalf("RPC %s/%s: got OK=%v (err=%q), want %v", tc.req.Service, tc.req.Method, got.OK, got.Error, tc.wantOK)
		}
	}

	// 6. Tunnel frame dispatch via WSS
	fm.send(t, protocol.MsgTunnelFrame, "tun-bad", protocol.TunnelFramePayload{
		StreamID:   "tun-bad",
		Kind:       "open",
		TargetPort: 0,
	})
	tunEnv := fm.waitFor(t, 5*time.Second, func(e protocol.Envelope) bool {
		return e.Type == protocol.MsgTunnelFrame
	})
	var tunFrame protocol.TunnelFramePayload
	_ = json.Unmarshal(tunEnv.Payload, &tunFrame)
	if tunFrame.Kind != "close" || tunFrame.Error == "" {
		t.Fatalf("expected close error tunnel frame, got %+v", tunFrame)
	}

	// 7. Enable ProtectedLock via config_sync and verify mutations are refused
	fm.send(t, protocol.MsgConfigSync, "sync-lock", protocol.ConfigSyncPayload{
		Revision:      5,
		ProtectedLock: true,
		Profiles:      []config.ProfileConfig{p1},
		FirewallConfig: &protocol.FirewallAgentConfig{
			BanPolicy: &protocol.FirewallBanPolicy{},
		},
	})
	if a := waitAck("sync-lock"); !a.OK {
		t.Fatalf("sync-lock failed: %+v", a)
	}
	for _, tc := range []struct {
		id  string
		act protocol.CommandAction
	}{
		{"lock-mesh", protocol.CmdMeshApply},
		{"lock-fw", protocol.CmdFirewallApply},
		{"lock-fw-rb", protocol.CmdFirewallRollback},
		{"lock-fw-dis", protocol.CmdFirewallDisable},
		{"lock-proxy", protocol.CmdProxyApply},
		{"lock-sites", protocol.CmdSitesApply},
		{"lock-bl", protocol.CmdSyncBlacklist},
	} {
		fm.send(t, protocol.MsgCommand, tc.id, protocol.CommandPayload{Action: tc.act})
		if a := waitAck(tc.id); a.OK || !strings.Contains(a.Message, "protected_lock") {
			t.Fatalf("expected %s refused by protected_lock, got %+v", tc.id, a)
		}
	}
	fm.send(t, protocol.MsgRPCRequest, "rpc-sig-locked", protocol.RPCRequestPayload{
		RequestID: "rpc-sig-locked",
		Service:   "sys",
		Method:    "process_signal",
		Params:    map[string]string{"pid": strconv.Itoa(os.Getpid()), "signal": "TERM"},
	})
	if got := waitRPC("rpc-sig-locked"); got.OK || !strings.Contains(got.Error, "高敏保护锁") {
		t.Fatalf("expected process_signal blocked by protected_lock, got %+v", got)
	}

	cancel()
	select {
	case <-doneCh:
	case <-time.After(3 * time.Second):
		t.Fatal("connectAndServe did not exit")
	}
	ag.CleanupSubsystems()
}

func TestAgentOTAArtifactAndSelfUpdateErrors(t *testing.T) {
	const secret = "11223344556677881122334455667788"
	payloadBytes := []byte(strings.Repeat("fake-ota-binary-payload-0123456789abcdef", 64))
	var partialAttempts atomic.Int32

	// Single httptest server handling both /ws/agent and /dl/omnipulse-linux-<arch>
	fm := &fakeMasterWS{
		secret: secret,
		upgrader: websocket.Upgrader{
			CheckOrigin: func(r *http.Request) bool { return true },
		},
		msgCh:          make(chan protocol.Envelope, 128),
		connectedCh:    make(chan struct{}, 8),
		handshakeErrCh: make(chan error, 8),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/ws/agent", fm.handleWS)
	mux.HandleFunc("/dl/", func(w http.ResponseWriter, r *http.Request) {
		attempt := partialAttempts.Add(1)
		if attempt == 1 {
			// Return full payload with 200 OK (for instant SHA256 mismatch test)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(payloadBytes)
			return
		}
		if attempt == 2 && r.Header.Get("Range") == "" {
			// Simulate mid-stream disconnect after half payload to exercise HTTP 206 Range resume!
			half := len(payloadBytes) / 2
			w.Header().Set("Content-Length", strconv.Itoa(len(payloadBytes)))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(payloadBytes[:half])
			if fl, ok := w.(http.Flusher); ok {
				fl.Flush()
			}
			if hj, ok := w.(http.Hijacker); ok {
				if conn, _, err := hj.Hijack(); err == nil {
					_ = conn.Close()
				}
			}
			return
		}
		// Resume from Range header with 206 Partial Content
		rng := strings.TrimPrefix(r.Header.Get("Range"), "bytes=")
		startStr := strings.SplitN(rng, "-", 2)[0]
		start, _ := strconv.Atoi(startStr)
		if start < 0 || start > len(payloadBytes) {
			start = 0
		}
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, len(payloadBytes)-1, len(payloadBytes)))
		w.WriteHeader(http.StatusPartialContent)
		_, _ = w.Write(payloadBytes[start:])
	})
	fm.srv = httptest.NewServer(mux)
	defer func() {
		fm.closeConn()
		fm.srv.Close()
	}()

	ag := newTestAgent(t, fm.wsURL(), secret, &firewall.MockDriver{}, nil)

	// 1. masterDownloadURL conversion tests
	for _, tc := range []struct {
		masterURL string
		want      string
		wantErr   bool
	}{
		{"wss://hub.example.com/ws/agent", "https://hub.example.com/dl/omnipulse-linux-amd64", false},
		{"ws://127.0.0.1:8080/ws/agent", "http://127.0.0.1:8080/dl/omnipulse-linux-amd64", false},
		{"https://hub.example.com/ws/agent", "https://hub.example.com/dl/omnipulse-linux-amd64", false},
		{"ftp://hub.example.com/ws/agent", "", true},
	} {
		ag.cfg.Master.URL = tc.masterURL
		got, err := ag.masterDownloadURL("omnipulse-linux-amd64")
		if (err != nil) != tc.wantErr {
			t.Fatalf("masterDownloadURL(%q) err=%v wantErr=%v", tc.masterURL, err, tc.wantErr)
		}
		if !tc.wantErr && got != tc.want {
			t.Fatalf("masterDownloadURL(%q) = %q, want %q", tc.masterURL, got, tc.want)
		}
	}
	ag.cfg.Master.URL = fm.wsURL()

	// 2. VerifyReleaseArtifact must block SSRF loopback URL cleanly
	if err := VerifyReleaseArtifact(context.Background(), fm.srv.URL+"/dl/omnipulse-linux-amd64", "deadbeef", filepath.Join(t.TempDir(), "bin")); err == nil {
		t.Fatal("expected VerifyReleaseArtifact to block loopback URL via SSRF validator")
	}

	ctx, cancel := context.WithCancel(context.Background())
	ag.runCtx = ctx
	doneCh := make(chan error, 1)
	go func() {
		doneCh <- ag.connectAndServe(ctx)
	}()
	fm.waitFor(t, 5*time.Second, func(e protocol.Envelope) bool { return e.Type == protocol.MsgHeartbeat })

	waitAck := func(cmdID string) protocol.CommandAckPayload {
		t.Helper()
		e := fm.waitFor(t, 8*time.Second, func(env protocol.Envelope) bool {
			if env.Type != protocol.MsgCommandAck {
				return false
			}
			var a protocol.CommandAckPayload
			return json.Unmarshal(env.Payload, &a) == nil && a.CommandID == cmdID
		})
		var out protocol.CommandAckPayload
		_ = json.Unmarshal(e.Payload, &out)
		return out
	}

	// 3. Missing sha256 param -> clean rejection
	fm.send(t, protocol.MsgCommand, "ota-missing-sha", protocol.CommandPayload{
		Action: protocol.CmdSelfUpdate,
		Params: map[string]string{"target_version": "2.0.0"},
	})
	if a := waitAck("ota-missing-sha"); a.OK || !strings.Contains(a.Message, "missing sha256") {
		t.Fatalf("expected missing sha256 error, got %+v", a)
	}

	// 4. Duplicate concurrent OTA while updating=true -> ignored cleanly
	ag.updating.Store(true)
	shaKey := "sha256_" + runtime.GOARCH
	fm.send(t, protocol.MsgCommand, "ota-dup", protocol.CommandPayload{
		Action: protocol.CmdSelfUpdate,
		Params: map[string]string{shaKey: "0000", "target_version": "2.0.0"},
	})
	if a := waitAck("ota-dup"); !a.OK || !strings.Contains(a.Message, "already in progress") {
		t.Fatalf("expected duplicate OTA ack, got %+v", a)
	}
	ag.updating.Store(false)

	// 5. Real HTTP download + SHA256 mismatch -> aborts before replace, cleans temp file, resets updating=false
	wrongSum := sha256.Sum256([]byte("completely-different-binary"))
	wrongHex := hex.EncodeToString(wrongSum[:])
	fm.send(t, protocol.MsgCommand, "ota-mismatch", protocol.CommandPayload{
		Action: protocol.CmdSelfUpdate,
		Params: map[string]string{shaKey: wrongHex, "target_version": "2.0.0"},
	})
	if a := waitAck("ota-mismatch"); a.OK || !strings.Contains(a.Message, "sha256 mismatch") {
		t.Fatalf("expected sha256 mismatch ack, got %+v", a)
	}
	if ag.updating.Load() {
		t.Fatal("expected ag.updating reset to false after failed OTA")
	}

	// 6. Mid-stream disconnect + HTTP 206 Range resume + SHA256 mismatch (proves streaming resume works and cleans up)
	fm.send(t, protocol.MsgCommand, "ota-resume", protocol.CommandPayload{
		Action: protocol.CmdSelfUpdate,
		Params: map[string]string{shaKey: wrongHex, "target_version": "2.0.1"},
	})
	if a := waitAck("ota-resume"); a.OK || !strings.Contains(a.Message, "sha256 mismatch") {
		t.Fatalf("expected sha256 mismatch after 206 resume, got %+v", a)
	}
	if partialAttempts.Load() < 3 {
		t.Fatalf("expected at least 3 HTTP requests (1 mismatch + 2 resume), got %d", partialAttempts.Load())
	}
	if ag.updating.Load() {
		t.Fatal("expected ag.updating reset to false after resumed mismatch OTA")
	}

	cancel()
	select {
	case <-doneCh:
	case <-time.After(3 * time.Second):
		t.Fatal("connectAndServe did not exit")
	}
	ag.DetachSubsystemsForOTA()
}

func TestAgentOTASurvivesWSSessionCancelAndAbortsFastOnRunCtxCancel(t *testing.T) {
	// Serve a tiny payload with a brief delay; cancel the per-WS session ctx immediately
	// and verify handleSelfUpdate ignores the dead WS session ctx and still finishes downloading
	// (failing at sha256 mismatch rather than context canceled).
	var hits atomic.Int32
	dlSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		time.Sleep(120 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("fake-new-binary-bytes"))
	}))
	defer dlSrv.Close()

	ag := newTestAgent(t, strings.Replace(dlSrv.URL, "http://", "ws://", 1)+"/ws/agent", "test-secret", &firewall.MockDriver{}, nil)

	runCtx, cancelRun := context.WithCancel(context.Background())
	defer cancelRun()
	ag.runCtx = runCtx

	// Pass an ALREADY-CANCELED per-WS session ctx (simulating a transient WSS drop mid-OTA).
	deadWSCtx, cancelWS := context.WithCancel(context.Background())
	cancelWS()

	wrongSum := sha256.Sum256([]byte("other"))
	shaKey := "sha256_" + runtime.GOARCH
	ag.handleSelfUpdate(deadWSCtx, "cmd-survive-ws", protocol.CommandPayload{
		Action: protocol.CmdSelfUpdate,
		Params: map[string]string{shaKey: hex.EncodeToString(wrongSum[:]), "target_version": "2.0.0"},
	})
	if hits.Load() != 1 {
		t.Fatalf("expected OTA download to ignore dead WS session ctx and complete 1 HTTP GET, got %d", hits.Load())
	}
	if ag.updating.Load() {
		t.Fatalf("expected ag.updating released after mismatch")
	}

	// Now cancel process-level runCtx and verify handleSelfUpdate aborts immediately (not 6*2s=12s).
	cancelRun()
	start := time.Now()
	ag.handleSelfUpdate(context.Background(), "cmd-fast-abort", protocol.CommandPayload{
		Action: protocol.CmdSelfUpdate,
		Params: map[string]string{shaKey: hex.EncodeToString(wrongSum[:]), "target_version": "2.0.0"},
	})
	if elapsed := time.Since(start); elapsed > 1500*time.Millisecond {
		t.Fatalf("expected immediate abort when runCtx is canceled, took %v", elapsed)
	}
	if ag.updating.Load() {
		t.Fatalf("expected ag.updating released on fast abort")
	}
}

func TestAgentReconnectBackoffAndCleanShutdown(t *testing.T) {
	const secret = "aabbccddeeff00112233445566778899"
	fm := newFakeMasterWS(t, secret)
	// Reject 1st dial (503) -> accept 2nd dial and drop after 1st heartbeat -> accept 3rd dial cleanly
	fm.rejectFirstN.Store(1)
	fm.dropAfterHB.Store(true)

	baseGoroutines := runtime.NumGoroutine()
	ag := newTestAgent(t, fm.wsURL(), secret, &firewall.MockDriver{}, []config.ProfileConfig{sampleProfile("p1")})

	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan error, 1)
	go func() {
		runDone <- ag.Run(ctx)
	}()

	// Wait for 2 successful connections (conn #2 after 503 reject, then conn #3 after server drop)
	for i := 0; i < 2; i++ {
		select {
		case <-fm.connectedCh:
		case err := <-fm.handshakeErrCh:
			t.Fatalf("handshake failed: %v", err)
		case <-time.After(10 * time.Second):
			t.Fatalf("timed out waiting for connection #%d (total attempts=%d)", i+1, fm.connCount.Load())
		}
	}
	if got := fm.connCount.Load(); got < 3 {
		t.Fatalf("expected >=3 dial attempts (1 reject + 1 drop + 1 reconnect), got %d", got)
	}

	// Cancel context and verify Run exits promptly
	cancel()
	select {
	case err := <-runDone:
		if err != nil {
			t.Fatalf("Run returned unexpected error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Agent.Run did not shut down cleanly within 5s")
	}

	// Wait briefly for goroutines to unwind and assert no runaway leak
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= baseGoroutines+6 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if leaked := runtime.NumGoroutine() - baseGoroutines; leaked > 8 {
		t.Fatalf("possible goroutine leak after Agent.Run shutdown: base=%d now=%d (+%d)", baseGoroutines, runtime.NumGoroutine(), leaked)
	}
}

func TestAgentNetworkAndLogHelpers(t *testing.T) {
	// isPrivateOrCGNAT
	cases := []struct {
		ip   string
		want bool
	}{
		{"10.0.0.1", true},
		{"172.16.5.1", true},
		{"192.168.1.1", true},
		{"100.64.0.1", true},
		{"100.127.255.254", true},
		{"100.128.0.1", false},
		{"8.8.8.8", false},
		{"2001:4860:4860::8888", false},
		{"fc00::1", true},
		{"ace:cab:deca:deed::1", true},
	}
	for _, tc := range cases {
		addr := netip.MustParseAddr(tc.ip)
		if got := isPrivateOrCGNAT(addr); got != tc.want {
			t.Fatalf("isPrivateOrCGNAT(%s) = %v, want %v", tc.ip, got, tc.want)
		}
	}

	// isVirtualContainerIface
	if !isVirtualContainerIface("docker0") || !isVirtualContainerIface("veth123") || !isVirtualContainerIface("tun0-easytier") && !isVirtualContainerIface("et0") {
		if !isVirtualContainerIface("br-abc") {
			t.Fatal("expected br-abc to be virtual container iface")
		}
	}
	if isVirtualContainerIface("eth0") || isVirtualContainerIface("ens3") {
		t.Fatal("expected eth0/ens3 to be physical ifaces")
	}

	// streamLogSource with an actual temp file
	logPath := filepath.Join(t.TempDir(), "auth.log")
	if err := os.WriteFile(logPath, []byte("initial\n"), 0600); err != nil {
		t.Fatal(err)
	}
	ag := newTestAgent(t, "ws://127.0.0.1:1/ws/agent", "secret", &firewall.MockDriver{}, nil)
	ctx, cancel := context.WithCancel(context.Background())
	lineCh := make(chan string, 4)
	done := make(chan struct{})
	go func() {
		defer close(done)
		ag.streamLogSource(ctx, []string{logPath}, nil, func(line string) {
			lineCh <- line
		})
	}()
	time.Sleep(150 * time.Millisecond)
	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("Failed password for root from 203.0.113.55 port 2222 ssh2\n")
	_ = f.Close()
	select {
	case got := <-lineCh:
		if !strings.Contains(got, "203.0.113.55") {
			t.Fatalf("unexpected log line: %q", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for streamLogSource line")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("streamLogSource did not stop on cancel")
	}

	// reapExecInheritedChildren on empty temp dir must be a clean no-op
	reapExecInheritedChildren(t.TempDir(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	reapZombies()
}

func TestAgentAutoCompensatesMasterClockSkew(t *testing.T) {
	const secret = "clock-skew-test-secret-0123456789abcdef"
	const skewSec = int64(7200) // simulate WSL2 clock 2 hours behind Master

	var attempts atomic.Int32
	connected := make(chan struct{}, 1)
	upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		nodeID := r.Header.Get(protocol.HeaderNodeID)
		tsRaw := r.Header.Get(protocol.HeaderTimestamp)
		nonce := r.Header.Get(protocol.HeaderNonce)
		sig := r.Header.Get(protocol.HeaderSignature)

		masterNow := time.Now().UTC().Unix() + skewSec
		ts, err := strconv.ParseInt(tsRaw, 10, 64)
		if err != nil || ts < masterNow-60 || ts > masterNow+60 {
			w.Header().Set(protocol.HeaderServerTime, strconv.FormatInt(masterNow, 10))
			http.Error(w, "401 Unauthorized: "+security.ErrExpiredRequest.Error(), http.StatusUnauthorized)
			return
		}
		if security.ComputeHandshakeHMAC(secret, nodeID, ts, nonce) != sig {
			http.Error(w, "401 Unauthorized: bad hmac", http.StatusUnauthorized)
			return
		}
		c, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		select {
		case connected <- struct{}{}:
		default:
		}
		_, _, _ = c.ReadMessage()
	}))
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/ws/agent"
	ag := newTestAgent(t, wsURL, secret, &firewall.MockDriver{}, nil)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Attempt 1 should fail with 401 and record the +7200s clock offset automatically.
	if err := ag.connectAndServe(ctx); err == nil {
		t.Fatalf("expected first handshake with +7200s skew to fail")
	}
	if off := ag.clockOffsetSec.Load(); off < skewSec-5 || off > skewSec+5 {
		t.Fatalf("expected clockOffsetSec near +%d, got %d", skewSec, off)
	}

	// Attempt 2 should succeed immediately using the compensated timestamp.
	errCh := make(chan error, 1)
	go func() {
		errCh <- ag.connectAndServe(ctx)
	}()
	select {
	case <-connected:
		cancel()
		<-errCh
	case err := <-errCh:
		t.Fatalf("second handshake after clock offset failed: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for compensated handshake")
	}
	if attempts.Load() < 2 {
		t.Fatalf("expected at least 2 handshake attempts, got %d", attempts.Load())
	}
}
