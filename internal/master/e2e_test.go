package master

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/agent"
	"github.com/HANLINGVABCN/omnipulse/internal/config"
	"github.com/HANLINGVABCN/omnipulse/internal/drive"
	"github.com/HANLINGVABCN/omnipulse/internal/firewall"
	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
	"github.com/HANLINGVABCN/omnipulse/internal/security"
	"github.com/HANLINGVABCN/omnipulse/internal/storage"
	"golang.org/x/net/webdav"
)

func newTestMaster(t *testing.T) (*Server, *httptest.Server, string) {
	t.Helper()
	tmp := t.TempDir()
	pwHash, err := security.HashPassword("testpass123")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	cfg := &config.MasterConfig{
		Listen:       "127.0.0.1:0",
		ReleasesDir:  tmp,
		TenantID:     "default",
		DatabasePath: filepath.Join(tmp, "master.db"),
		Web: config.WebConfig{
			Enabled:      true,
			Username:     "admin",
			PasswordHash: pwHash,
		},
		Auth: config.MasterAuthConfig{
			AgentSecret:     strings.Repeat("a", 64),
			WebToken:        strings.Repeat("b", 48),
			MaxClockSkewSec: 60,
		},
		SSH: config.SSHConfig{
			KeyPath: filepath.Join(tmp, "id_ed25519"),
		},
	}
	cfg.ApplyDefaults()

	store, err := storage.Open(cfg.DatabasePath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	srv := NewServer(cfg, store, slog.New(slog.NewTextHandler(io.Discard, nil)))
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	// Login to obtain bearer session token
	reqBody, _ := json.Marshal(map[string]string{"username": "admin", "password": "testpass123"})
	resp, err := http.Post(ts.URL+"/api/login", "application/json", bytes.NewReader(reqBody))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("login failed: resp=%v err=%v", resp, err)
	}
	var loginOut struct {
		Token string `json:"token"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&loginOut)
	_ = resp.Body.Close()
	if loginOut.Token == "" {
		t.Fatalf("empty session token")
	}
	return srv, ts, loginOut.Token
}

func apiDo(t *testing.T, ts *httptest.Server, token, method, path string, body any) (int, []byte) {
	t.Helper()
	var rd io.Reader
	if body != nil {
		switch v := body.(type) {
		case []byte:
			rd = bytes.NewReader(v)
		default:
			b, _ := json.Marshal(v)
			rd = bytes.NewReader(b)
		}
	}
	req, err := http.NewRequest(method, ts.URL+path, rd)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != nil {
		if _, isRaw := body.([]byte); !isRaw {
			req.Header.Set("Content-Type", "application/json")
		}
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, raw
}

func TestOmniPulseMasterAgentFullE2E(t *testing.T) {
	srv, ts, tok := newTestMaster(t)

	// 0. Fresh empty DB list endpoints must return JSON arrays [], never null
	for _, ep := range []string{"/api/nodes", "/api/drive/nodes", "/api/alerts"} {
		c, b := apiDo(t, ts, tok, http.MethodGet, ep, nil)
		if c != http.StatusOK || strings.TrimSpace(string(b)) != "[]" {
			t.Fatalf("empty %s should return [], got (%d): %s", ep, c, b)
		}
	}
	for _, ep := range []string{"/api/mesh/overview", "/api/firewall/overview"} {
		c, b := apiDo(t, ts, tok, http.MethodGet, ep, nil)
		if c != http.StatusOK || strings.Contains(string(b), `"nodes":null`) {
			t.Fatalf("empty %s contains null nodes (%d): %s", ep, c, b)
		}
	}

	// 1. Verify embedded Web UI assets & strict CSP
	for _, p := range []string{"/", "/css/themes.css", "/css/app.css", "/js/app.js", "/js/views/proxy.js", "/js/views/drive.js"} {
		resp, err := http.Get(ts.URL + p)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s failed: resp=%v err=%v", p, resp, err)
		}
		csp := resp.Header.Get("Content-Security-Policy")
		if !strings.Contains(csp, "default-src 'self'") {
			t.Fatalf("missing strict CSP on %s: %q", p, csp)
		}
		_ = resp.Body.Close()
	}

	// 2. Provision a managed node with Mesh + Firewall + Drive + Proxy + IPCare
	driveDir := filepath.Join(t.TempDir(), "node_drive")
	code, raw := apiDo(t, ts, tok, http.MethodPost, "/api/nodes/provision", map[string]any{
		"node_id":        "vps-e2e-1",
		"alias":          "Tokyo-E2E",
		"drive_root_dir": driveDir,
		"capabilities": map[string]bool{
			"mesh":         true,
			"firewall":     true,
			"drive":        true,
			"ip_care":      true,
			"proxy_deploy": true,
			"ssh":   true,
		},
	})
	if code != http.StatusCreated {
		t.Fatalf("provision failed (%d): %s", code, raw)
	}
	var prov ProvisionResult
	_ = json.Unmarshal(raw, &prov)
	if prov.PrivilegeTier != "managed" || prov.MeshIP == "" || prov.InstallURL == "" {
		t.Fatalf("unexpected provision result: %+v", prov)
	}

	// Fetch install script and verify privilege tier & SHA256 check included
	instResp, err := http.Get(prov.InstallURL)
	if err != nil || instResp.StatusCode != http.StatusOK {
		t.Fatalf("fetch install script failed: %v", err)
	}
	instBytes, _ := io.ReadAll(instResp.Body)
	_ = instResp.Body.Close()
	if !strings.Contains(string(instBytes), "PRIV_TIER=\"managed\"") || !strings.Contains(string(instBytes), "sha256sum") {
		t.Fatalf("install script missing expected tier/sha256 checks")
	}

	// 3. Connect real Agent over WSS using MockDriver for nftables
	nodeSecret, exists, err := srv.store.GetNodeAuth("default", "vps-e2e-1")
	if err != nil || !exists {
		t.Fatalf("GetNodeAuth failed: %v", err)
	}
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws/agent"
	agCfg := &config.AgentConfig{
		NodeID:    "vps-e2e-1",
		NodeAlias: "Tokyo-E2E",
		Master: config.AgentMasterConfig{
			URL:                  wsURL,
			Secret:               nodeSecret,
			HeartbeatIntervalSec: 2,
			ReconnectMinSec:      1,
			ReconnectMaxSec:      3,
		},
		Storage: config.AgentStorageConfig{DataDir: t.TempDir()},
	}
	agCfg.ApplyDefaults()
	fwDrv := &firewall.MockDriver{}
	ag, err := agent.New(agCfg, agent.Options{
		Version:            "1.0.0-test",
		Logger:             slog.New(slog.NewTextHandler(io.Discard, nil)),
		InsecureSkipVerify: true,
		FirewallDriver:     fwDrv,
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
		// Allow any in-flight config cache write goroutine to settle before t.TempDir() RemoveAll.
		time.Sleep(80 * time.Millisecond)
	}()

	// Wait until Agent is online in Hub
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if srv.hub.IsNodeOnline("vps-e2e-1") {
			break
		}
		time.Sleep(80 * time.Millisecond)
	}
	if !srv.hub.IsNodeOnline("vps-e2e-1") {
		t.Fatalf("agent failed to connect to master WSS")
	}

	// 4. Test One-Click Proxy Protocol toggle ON -> generates link + opens firewall port; toggle OFF -> closes port
	code, raw = apiDo(t, ts, tok, http.MethodPost, "/api/proxy/nodes/vps-e2e-1/toggle", map[string]any{
		"protocol": "vless_reality",
		"enabled":  true,
	})
	if code != http.StatusOK {
		t.Fatalf("proxy toggle ON failed (%d): %s", code, raw)
	}
	var inb storage.ProxyInboundRecord
	_ = json.Unmarshal(raw, &inb)
	if !inb.Enabled || !strings.HasPrefix(inb.ShareURI, "vless://") || inb.ListenPort <= 0 {
		t.Fatalf("unexpected proxy inbound: %+v", inb)
	}
	fp, _ := srv.store.GetFirewallPolicy("vps-e2e-1")
	if len(fp.PublicPorts) != 1 || fp.PublicPorts[0].Port != inb.ListenPort || fp.PublicPorts[0].Source != "proxy" {
		t.Fatalf("expected firewall public_ports to include proxy port %d, got %+v", inb.ListenPort, fp.PublicPorts)
	}

	// Subscription endpoint returns valid base64 link
	subCode, subRaw := apiDo(t, ts, tok, http.MethodGet, "/api/proxy/catalog", nil)
	if subCode != http.StatusOK || !strings.Contains(string(subRaw), "vless_reality") {
		t.Fatalf("proxy catalog failed: %d %s", subCode, subRaw)
	}

	// Toggle OFF removes proxy port from firewall
	code, _ = apiDo(t, ts, tok, http.MethodPost, "/api/proxy/nodes/vps-e2e-1/toggle", map[string]any{
		"protocol": "vless_reality",
		"enabled":  false,
	})
	if code != http.StatusOK {
		t.Fatalf("proxy toggle OFF failed: %d", code)
	}
	fp, _ = srv.store.GetFirewallPolicy("vps-e2e-1")
	if len(fp.PublicPorts) != 0 {
		t.Fatalf("expected proxy port removed from firewall, got %+v", fp.PublicPorts)
	}

	// 5. Protected Lock enforcement (403 on proxy/firewall/mesh)
	code, _ = apiDo(t, ts, tok, http.MethodPut, "/api/nodes/vps-e2e-1/lock", map[string]any{"locked": true})
	if code != http.StatusOK {
		t.Fatalf("lock failed: %d", code)
	}
	for _, tc := range []struct {
		path string
		body any
	}{
		{"/api/proxy/nodes/vps-e2e-1/toggle", map[string]any{"protocol": "ss2022", "enabled": true}},
		{"/api/firewall/nodes/vps-e2e-1/takeover", map[string]any{"enabled": true}},
		{"/api/mesh/nodes/vps-e2e-1/toggle", map[string]any{"enabled": false}},
	} {
		c, _ := apiDo(t, ts, tok, http.MethodPost, tc.path, tc.body)
		if c != http.StatusForbidden {
			t.Fatalf("expected 403 Forbidden on locked node for %s, got %d", tc.path, c)
		}
	}

	// 6. Global Blacklist manual ban + Never-Ban guard + unban
	badCode, _ := apiDo(t, ts, tok, http.MethodPost, "/api/firewall/blacklist", map[string]any{"cidr": "10.66.0.5"})
	if badCode != http.StatusBadRequest {
		t.Fatalf("expected private IP ban rejected with 400, got %d", badCode)
	}
	code, _ = apiDo(t, ts, tok, http.MethodPost, "/api/firewall/blacklist", map[string]any{"cidr": "45.33.32.156", "ttl_hours": 12})
	if code != http.StatusOK {
		t.Fatalf("manual ban failed: %d", code)
	}

	// 7. Multi-Machine Drive over WSS RPC (upload, list, read, public temp share)
	// Poll briefly until initial config_sync has initialized DriveService on Agent
	driveDeadline := time.Now().Add(5 * time.Second)
	for {
		code, raw = apiDo(t, ts, tok, http.MethodPost, "/api/drive/vps-e2e-1/upload?path=hello.txt", []byte("omni-drive-ok"))
		if code == http.StatusOK || time.Now().After(driveDeadline) || !strings.Contains(string(raw), "drive not enabled") {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if code != http.StatusOK {
		t.Fatalf("drive upload failed (%d): %s", code, raw)
	}
	code, raw = apiDo(t, ts, tok, http.MethodGet, "/api/drive/vps-e2e-1/list?path=", nil)
	if code != http.StatusOK || !strings.Contains(string(raw), "hello.txt") {
		t.Fatalf("drive list failed (%d): %s", code, raw)
	}
	code, raw = apiDo(t, ts, tok, http.MethodPost, "/api/drive/shares", map[string]any{
		"node_id":     "vps-e2e-1",
		"rel_path":    "hello.txt",
		"ttl_minutes": 60,
	})
	if code != http.StatusCreated {
		t.Fatalf("create share failed (%d): %s", code, raw)
	}
	var shOut struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(raw, &shOut)
	shResp, err := http.Get(ts.URL + "/s/" + shOut.Token)
	if err != nil || shResp.StatusCode != http.StatusOK {
		t.Fatalf("public share download failed: %v", err)
	}
	shBytes, _ := io.ReadAll(shResp.Body)
	_ = shResp.Body.Close()
	if string(shBytes) != "omni-drive-ok" {
		t.Fatalf("share content mismatch: %q", string(shBytes))
	}
	// Suppress unused check on protocol import
	_ = protocol.CmdMeshApply
}

func TestRoadmapFeaturesE2E(t *testing.T) {
	srv, ts, tok := newTestMaster(t)

	// 1. Dynamic /dl/checksums.sha256 serves SHA256 for binaries present in ReleasesDir
	binData := []byte("fake-easytier-binary-payload")
	if err := os.WriteFile(filepath.Join(srv.cfg.ReleasesDir, "easytier-linux-amd64"), binData, 0755); err != nil {
		t.Fatalf("write fake binary: %v", err)
	}
	c, raw := apiDo(t, ts, "", http.MethodGet, "/dl/checksums.sha256", nil)
	if c != http.StatusOK || !strings.Contains(string(raw), "easytier-linux-amd64") {
		t.Fatalf("expected dynamic checksums to include easytier-linux-amd64, got (%d): %s", c, raw)
	}

	// 2. Provision two nodes and verify transactional Mesh CIDR migration preview & apply
	for _, nid := range []string{"mig-a", "mig-b"} {
		code, body := apiDo(t, ts, tok, http.MethodPost, "/api/nodes/provision", map[string]any{
			"node_id":      nid,
			"alias":        "Node-" + nid,
			"capabilities": map[string]bool{"mesh": true, "proxy_deploy": true, "ip_care": true},
		})
		if code != http.StatusCreated {
			t.Fatalf("provision %s failed (%d): %s", nid, code, body)
		}
	}
	c, raw = apiDo(t, ts, tok, http.MethodPost, "/api/mesh/config/preview", map[string]any{
		"subnet":       "10.188.0.0/24",
		"migrate_ipam": true,
	})
	if c != http.StatusOK || !strings.Contains(string(raw), "10.188.0.") {
		t.Fatalf("mesh preview failed (%d): %s", c, raw)
	}
	c, raw = apiDo(t, ts, tok, http.MethodPut, "/api/mesh/config", map[string]any{
		"subnet":       "10.188.0.0/24",
		"migrate_ipam": true,
	})
	if c != http.StatusOK {
		t.Fatalf("mesh migrate failed (%d): %s", c, raw)
	}
	if got := srv.ipam.Subnet(); got != "10.188.0.0/24" {
		t.Fatalf("expected migrated subnet 10.188.0.0/24, got %s", got)
	}

	// 3. Clean subscription filtering excludes CN_LOCKED nodes when ?exclude_cn_locked=1
	_ = srv.store.UpsertHeartbeat("default", protocol.HeartbeatPayload{
		NodeID:     "mig-a",
		PublicIPv4: "198.51.100.11",
		Profiles: []protocol.ProfileStatus{{
			ProfileID: "default", State: "CN_LOCKED", CurrentIP: "198.51.100.11",
		}},
	}, time.Now())
	_ = srv.store.UpsertHeartbeat("default", protocol.HeartbeatPayload{
		NodeID:     "mig-b",
		PublicIPv4: "198.51.100.12",
		Profiles: []protocol.ProfileStatus{{
			ProfileID: "default", State: "HEALTHY", CurrentIP: "198.51.100.12",
		}},
	}, time.Now())
	_, _ = apiDo(t, ts, tok, http.MethodPost, "/api/proxy/nodes/mig-a/toggle", map[string]any{"protocol": "vless_reality", "enabled": true})
	_, _ = apiDo(t, ts, tok, http.MethodPost, "/api/proxy/nodes/mig-b/toggle", map[string]any{"protocol": "vless_reality", "enabled": true})
	subPath := "/api/proxy/subscription/" + srv.subToken + "?format=raw&exclude_cn_locked=1"
	c, raw = apiDo(t, ts, "", http.MethodGet, subPath, nil)
	if c != http.StatusOK || strings.Contains(string(raw), "198.51.100.11") || !strings.Contains(string(raw), "198.51.100.12") {
		t.Fatalf("clean subscription should exclude CN_LOCKED mig-a and keep healthy mig-b, got (%d): %s", c, raw)
	}

	// 4. Native SSH managed host auto-listing & delete protection
	_ = srv.store.SetNodeCapabilities("default", "mig-a", protocol.NodeCapabilities{SSH: true}, false, "managed", 22, "root")
	c, raw = apiDo(t, ts, tok, http.MethodGet, "/api/ssh/hosts", nil)
	if c != http.StatusOK || !strings.Contains(string(raw), "mig-a") {
		t.Fatalf("GET /api/ssh/hosts missing managed node mig-a (%d): %s", c, raw)
	}
	c, _ = apiDo(t, ts, tok, http.MethodDelete, "/api/ssh/hosts/mig-a", nil)
	if c != http.StatusForbidden {
		t.Fatalf("expected 403 blocking delete of OmniPulse-managed SSH host, got %d", c)
	}
}


func TestSharedPortMCPProxyAndCleanSPARoutes(t *testing.T) {
	// 1. Strict path allowlist for /omnipulse-ssh/<prefix>/* and /.well-known/oauth-*/omnipulse-ssh/<prefix>*
	validPrefix := "AbCdEf1234567890AbCdEf123456"
	valid := []string{
		"/omnipulse-ssh/" + validPrefix + "/mcp",
		"/omnipulse-ssh/" + validPrefix + "/sse",
		"/omnipulse-ssh/" + validPrefix + "/messages",
		"/omnipulse-ssh/" + validPrefix + "/oauth/authorize",
		"/omnipulse-ssh/" + validPrefix + "/cli/hosts",
		"/.well-known/oauth-protected-resource/omnipulse-ssh/" + validPrefix + "/mcp",
		"/.well-known/oauth-authorization-server/omnipulse-ssh/" + validPrefix,
	}
	for _, p := range valid {
		if !isPublicMCPPath(p) {
			t.Fatalf("expected valid MCP path: %s", p)
		}
	}
	invalid := []string{
		"/omnipulse-ssh/",
		"/omnipulse-ssh/short/mcp",
		"/omnipulse-ssh/api/hosts",
		"/omnipulse-ssh/" + validPrefix,
		"/omnipulse-ssh/" + validPrefix + "/api/hosts",
		"/omnipulse-ssh/" + validPrefix + "/extra/unknown",
		"/omnipulse-ssh/../etc/mcp",
		"/mcp/" + validPrefix,
	}
	for _, p := range invalid {
		if isPublicMCPPath(p) {
			t.Fatalf("expected rejected MCP path: %s", p)
		}
	}

	srv, ts, tok := newTestMaster(t)

	// 2. Clean SPA path fallback returns index.html (200) and missing assets return 404
	for _, route := range []string{"/nodes", "/nodes/seattle/config", "/mesh/seattle", "/firewall/blacklist", "/proxy/seattle", "/drive/seattle", "/ipcare", "/terminal", "/settings/ssh"} {
		resp, err := http.Get(ts.URL + route)
		if err != nil {
			t.Fatalf("GET %s failed: %v", route, err)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), "<title>OmniPulse") {
			t.Fatalf("GET %s expected 200 SPA index.html, got %d (%d bytes)", route, resp.StatusCode, len(raw))
		}
	}
	resp404, err := http.Get(ts.URL + "/js/does-not-exist.js")
	if err != nil {
		t.Fatalf("GET missing asset: %v", err)
	}
	_ = resp404.Body.Close()
	if resp404.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for missing static asset, got %d", resp404.StatusCode)
	}

	// 3. Native MCP endpoint at /omnipulse-ssh/<prefix>/mcp responds directly without OmniPulse web auth cookie
	prefix := srv.sshEngine.MCPPrefix()
	if prefix == "" {
		t.Fatalf("expected non-empty MCP prefix")
	}
	_, tokRaw := apiDo(t, ts, tok, http.MethodPost, "/api/ssh/mcp/rotate", map[string]any{"target": "token"})
	var tokResp struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(tokRaw, &tokResp)
	if tokResp.Token == "" {
		t.Fatalf("expected rotated mcp token, got: %s", tokRaw)
	}
	_, _ = apiDo(t, ts, tok, http.MethodPut, "/api/ssh/settings", map[string]any{"mcpEnabled": true})

	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/omnipulse-ssh/"+prefix+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`))
	req.Header.Set("Authorization", "Bearer "+tokResp.Token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST native MCP failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"name":"omnipulse-ssh"`) {
		t.Fatalf("unexpected MCP initialize response (%d): %s", resp.StatusCode, body)
	}

	// Wrong prefix under /omnipulse-ssh/ must return 404
	badResp, err := http.Get(ts.URL + "/omnipulse-ssh/wrong-prefix-123/mcp")
	if err != nil {
		t.Fatalf("GET /omnipulse-ssh/wrong-prefix-123/mcp: %v", err)
	}
	_ = badResp.Body.Close()
	if badResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for wrong MCP prefix, got %d", badResp.StatusCode)
	}
}


func TestUnifiedDriveMountsFixedIDAndWebDAV(t *testing.T) {
	srv, ts, tok := newTestMaster(t)

	_, _ = apiDo(t, ts, tok, http.MethodPost, "/api/nodes/provision", map[string]any{"node_id": "node-sea1", "alias": "西雅图节点"})
	_ = srv.store.UpsertHeartbeat("default", protocol.HeartbeatPayload{
		NodeID: "node-sea1", PublicIPv4: "192.0.2.21",
	}, time.Now())

	c, raw := apiDo(t, ts, tok, http.MethodGet, "/api/drive/mounts", nil)
	if c != http.StatusOK {
		t.Fatalf("GET /api/drive/mounts expected 200, got %d: %s", c, raw)
	}
	var listResp struct {
		Mounts []driveMountDTO `json:"mounts"`
	}
	_ = json.Unmarshal(raw, &listResp)
	if len(listResp.Mounts) != 1 {
		t.Fatalf("expected 1 node drive mount, got %d", len(listResp.Mounts))
	}
	nodeDisk := listResp.Mounts[0]
	if !strings.HasPrefix(nodeDisk.ID, "drv_") || nodeDisk.MountName != "西雅图节点" || !strings.Contains(nodeDisk.OriginFingerprint, "192.0.2.21") {
		t.Fatalf("unexpected initial node drive mount: %+v", nodeDisk)
	}

	// Rename node drive -> mount_name updates, fixed ID + origin fingerprint stay immutable
	c, raw = apiDo(t, ts, tok, http.MethodPut, "/api/drive/mounts/"+nodeDisk.ID, map[string]any{
		"mount_name": "我的影音盘",
	})
	if c != http.StatusOK {
		t.Fatalf("rename drive failed (%d): %s", c, raw)
	}
	c, raw = apiDo(t, ts, tok, http.MethodGet, "/api/drive/mounts/"+nodeDisk.ID, nil)
	var afterRename driveMountDTO
	_ = json.Unmarshal(raw, &afterRename)
	if afterRename.ID != nodeDisk.ID || afterRename.OriginFingerprint != nodeDisk.OriginFingerprint || afterRename.MountName != "我的影音盘" {
		t.Fatalf("fixed ID or fingerprint mutated after rename: before=%+v after=%+v", nodeDisk, afterRename)
	}

	// Mount external WebDAV + Google Drive + OneDrive drives side-by-side
	drive.AllowPrivateEndpointsForTest = true
	defer func() { drive.AllowPrivateEndpointsForTest = false }()
	upDir := t.TempDir()
	mockDav := httptest.NewServer(&webdav.Handler{
		FileSystem: webdav.Dir(upDir),
		LockSystem: webdav.NewMemLS(),
	})
	defer mockDav.Close()

	c, raw = apiDo(t, ts, tok, http.MethodPost, "/api/drive/mounts", map[string]any{
		"kind": "webdav", "mount_name": "外挂盘",
		"config": map[string]any{"url": mockDav.URL},
	})
	if c != http.StatusOK {
		t.Fatalf("mount external webdav failed (%d): %s", c, raw)
	}
	var extCreate struct {
		Mount storage.DriveMountRecord `json:"mount"`
	}
	_ = json.Unmarshal(raw, &extCreate)
	extID := extCreate.Mount.ID

	c, raw = apiDo(t, ts, tok, http.MethodPost, "/api/drive/mounts", map[string]any{
		"kind": "gdrive", "mount_name": "谷歌网盘",
		"config": map[string]any{"access_token": "tok-demo"},
	})
	if c != http.StatusOK {
		t.Fatalf("mount gdrive failed (%d): %s", c, raw)
	}
	c, raw = apiDo(t, ts, tok, http.MethodPost, "/api/drive/mounts", map[string]any{
		"kind": "onedrive", "mount_name": "微软盘",
		"config": map[string]any{"access_token": "tok-demo"},
	})
	if c != http.StatusOK {
		t.Fatalf("mount onedrive failed (%d): %s", c, raw)
	}

	// Mount second external WebDAV drive to verify strict per-drive isolation
	upDir2 := t.TempDir()
	mockDav2 := httptest.NewServer(&webdav.Handler{
		FileSystem: webdav.Dir(upDir2),
		LockSystem: webdav.NewMemLS(),
	})
	defer mockDav2.Close()

	c, raw = apiDo(t, ts, tok, http.MethodPost, "/api/drive/mounts", map[string]any{
		"kind": "webdav", "mount_name": "二号盘",
		"config": map[string]any{"url": mockDav2.URL},
	})
	if c != http.StatusOK {
		t.Fatalf("mount second external webdav failed (%d): %s", c, raw)
	}

	// 1. Unauthenticated per-drive WebDAV request gets 401 Basic Auth challenge
	unauthReq, _ := http.NewRequest("PROPFIND", ts.URL+"/"+url.PathEscape("外挂盘")+"/webdav/", nil)
	unauthResp, err := http.DefaultClient.Do(unauthReq)
	if err != nil {
		t.Fatalf("unauth PROPFIND: %v", err)
	}
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized || !strings.Contains(unauthResp.Header.Get("WWW-Authenticate"), "Basic") {
		t.Fatalf("expected 401 Basic auth challenge, got %d hdr=%q", unauthResp.StatusCode, unauthResp.Header.Get("WWW-Authenticate"))
	}

	// 2. Default system auth writes into /<mount_name>/webdav/hello.txt
	putReq, _ := http.NewRequest(http.MethodPut, ts.URL+"/"+url.PathEscape("外挂盘")+"/webdav/hello.txt", strings.NewReader("stored-via-per-drive-webdav"))
	putReq.SetBasicAuth("admin", "testpass123")
	putResp, err := http.DefaultClient.Do(putReq)
	if err != nil {
		t.Fatalf("PUT per-drive webdav: %v", err)
	}
	_ = putResp.Body.Close()
	if putResp.StatusCode != http.StatusCreated {
		t.Fatalf("PUT expected 201, got %d", putResp.StatusCode)
	}

	// 3. Configure custom WebDAV credentials ONLY on "外挂盘" -> isolated per drive!
	c, raw = apiDo(t, ts, tok, http.MethodPut, "/api/drive/mounts/"+extID+"/webdav", map[string]any{
		"webdav_enabled":   true,
		"webdav_auth_mode": "custom",
		"webdav_username":  "dav1",
		"webdav_password":  "secret111",
	})
	if c != http.StatusOK {
		t.Fatalf("PUT per-drive webdav settings failed (%d): %s", c, raw)
	}
	// System password rejected on 外挂盘
	sysTry, _ := http.NewRequest(http.MethodGet, ts.URL+"/"+url.PathEscape("外挂盘")+"/webdav/hello.txt", nil)
	sysTry.SetBasicAuth("admin", "testpass123")
	sysResp, _ := http.DefaultClient.Do(sysTry)
	_ = sysResp.Body.Close()
	if sysResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected system password rejected on custom-auth drive, got %d", sysResp.StatusCode)
	}
	// Custom password succeeds on 外挂盘
	cusTry, _ := http.NewRequest(http.MethodGet, ts.URL+"/"+url.PathEscape("外挂盘")+"/webdav/hello.txt", nil)
	cusTry.SetBasicAuth("dav1", "secret111")
	cusResp, _ := http.DefaultClient.Do(cusTry)
	cusBody, _ := io.ReadAll(cusResp.Body)
	_ = cusResp.Body.Close()
	if cusResp.StatusCode != http.StatusOK || string(cusBody) != "stored-via-per-drive-webdav" {
		t.Fatalf("expected custom credentials to read file, got %d: %q", cusResp.StatusCode, string(cusBody))
	}
	// Meanwhile 二号盘 still uses system auth and rejects 外挂盘's custom password!
	d2Bad, _ := http.NewRequest(http.MethodPut, ts.URL+"/"+url.PathEscape("二号盘")+"/webdav/d2.txt", strings.NewReader("d2"))
	d2Bad.SetBasicAuth("dav1", "secret111")
	d2BadResp, _ := http.DefaultClient.Do(d2Bad)
	_ = d2BadResp.Body.Close()
	if d2BadResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected drive1 custom password rejected on drive2, got %d", d2BadResp.StatusCode)
	}
	d2Ok, _ := http.NewRequest(http.MethodPut, ts.URL+"/"+url.PathEscape("二号盘")+"/webdav/d2.txt", strings.NewReader("d2-ok"))
	d2Ok.SetBasicAuth("admin", "testpass123")
	d2OkResp, _ := http.DefaultClient.Do(d2Ok)
	_ = d2OkResp.Body.Close()
	if d2OkResp.StatusCode != http.StatusCreated {
		t.Fatalf("expected system auth still works on drive2, got %d", d2OkResp.StatusCode)
	}

	// 4. Rename 外挂盘 -> 工作网盘: new path works with custom creds, old path 404s, fixed ID unchanged
	c, raw = apiDo(t, ts, tok, http.MethodPut, "/api/drive/mounts/"+extID, map[string]any{"mount_name": "工作网盘"})
	if c != http.StatusOK {
		t.Fatalf("rename external drive failed (%d): %s", c, raw)
	}
	gReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/"+url.PathEscape("工作网盘")+"/webdav/hello.txt", nil)
	gReq.SetBasicAuth("dav1", "secret111")
	gResp, gErr := http.DefaultClient.Do(gReq)
	if gErr != nil {
		t.Fatalf("GET renamed drive: %v", gErr)
	}
	b, _ := io.ReadAll(gResp.Body)
	_ = gResp.Body.Close()
	if gResp.StatusCode != http.StatusOK || string(b) != "stored-via-per-drive-webdav" {
		t.Fatalf("GET renamed drive expected 200, got %d: %q", gResp.StatusCode, string(b))
	}
	oldReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/"+url.PathEscape("外挂盘")+"/webdav/hello.txt", nil)
	oldReq.SetBasicAuth("dav1", "secret111")
	oldResp, _ := http.DefaultClient.Do(oldReq)
	_ = oldResp.Body.Close()
	if oldResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 on old mount name after rename, got %d", oldResp.StatusCode)
	}

	// 5. Disable WebDAV ONLY on 工作网盘 -> 403 on 工作网盘, 二号盘 still 200
	c, raw = apiDo(t, ts, tok, http.MethodPut, "/api/drive/mounts/"+extID+"/webdav", map[string]any{"webdav_enabled": false})
	if c != http.StatusOK {
		t.Fatalf("disable per-drive webdav failed (%d): %s", c, raw)
	}
	disTry, _ := http.NewRequest(http.MethodGet, ts.URL+"/"+url.PathEscape("工作网盘")+"/webdav/hello.txt", nil)
	disTry.SetBasicAuth("dav1", "secret111")
	disResp, _ := http.DefaultClient.Do(disTry)
	_ = disResp.Body.Close()
	if disResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on disabled drive, got %d", disResp.StatusCode)
	}
	d2Get, _ := http.NewRequest(http.MethodGet, ts.URL+"/"+url.PathEscape("二号盘")+"/webdav/d2.txt", nil)
	d2Get.SetBasicAuth("admin", "testpass123")
	d2GetResp, _ := http.DefaultClient.Do(d2Get)
	_ = d2GetResp.Body.Close()
	if d2GetResp.StatusCode != http.StatusOK {
		t.Fatalf("expected unaffected drive2 still 200, got %d", d2GetResp.StatusCode)
	}
}

func TestSecurityShieldAndHardeningE2E(t *testing.T) {
	srv, ts, tok := newTestMaster(t)

	// 1. Unauthenticated /api/auth/status must NOT leak admin username
	c, raw := apiDo(t, ts, "", http.MethodGet, "/api/auth/status", nil)
	if c != http.StatusOK || strings.Contains(string(raw), "admin") {
		t.Fatalf("unauthenticated /api/auth/status leaked username (%d): %s", c, raw)
	}

	// 2. SSRF block on /api/proxy/test
	c, raw = apiDo(t, ts, tok, http.MethodPost, "/api/proxy/test", map[string]any{
		"proxy_url": "http://127.0.0.1:8080",
	})
	if c != http.StatusBadRequest {
		t.Fatalf("expected 400 SSRF block on loopback proxy_url, got %d: %s", c, raw)
	}
	c, raw = apiDo(t, ts, tok, http.MethodPost, "/api/proxy/test", map[string]any{
		"proxy_url": "socks5h://1.1.1.1:1080",
		"test_url":  "http://169.254.169.254/latest/meta-data/",
	})
	if c != http.StatusBadRequest {
		t.Fatalf("expected 400 SSRF block on metadata test_url, got %d: %s", c, raw)
	}

	// 3. SSRF block on external WebDAV mount + secret redaction on cloud mount response
	c, raw = apiDo(t, ts, tok, http.MethodPost, "/api/drive/mounts", map[string]any{
		"kind": "webdav", "mount_name": "meta-ssrf",
		"config": map[string]any{"url": "http://169.254.169.254/dav"},
	})
	if c != http.StatusBadRequest {
		t.Fatalf("expected 400 SSRF block on metadata webdav mount, got %d: %s", c, raw)
	}
	c, raw = apiDo(t, ts, tok, http.MethodPost, "/api/drive/mounts", map[string]any{
		"kind": "s3", "mount_name": "r2-secret-test",
		"config": map[string]any{
			"endpoint": "https://s3.example.com", "bucket": "myb",
			"access_key": "AKIA123", "secret_key": "SUPER_PLAIN_SECRET_VALUE",
		},
	})
	if c != http.StatusOK {
		t.Fatalf("create s3 mount failed (%d): %s", c, raw)
	}
	if strings.Contains(string(raw), "SUPER_PLAIN_SECRET_VALUE") {
		t.Fatalf("POST /api/drive/mounts leaked plaintext secret_key: %s", raw)
	}

	// 4. Scanner auto-ban from proxied external attacker IP
	pol := security.DefaultGuardPolicy()
	pol.ScannerMaxHits = 2
	c, raw = apiDo(t, ts, tok, http.MethodPut, "/api/security/policy", pol)
	if c != http.StatusOK {
		t.Fatalf("update security policy failed (%d): %s", c, raw)
	}
	attackerIP := "198.51.100.77"
	for i := 0; i < 2; i++ {
		req, _ := http.NewRequest(http.MethodGet, ts.URL+"/.env", nil)
		req.Header.Set("CF-Connecting-IP", attackerIP)
		req.Header.Set("User-Agent", "EvilScanner/1.0")
		resp, _ := http.DefaultClient.Do(req)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 on /.env probe %d, got %d", i+1, resp.StatusCode)
		}
	}
	// Now even normal /api/auth/status must be blocked for attackerIP!
	chkReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/auth/status", nil)
	chkReq.Header.Set("CF-Connecting-IP", attackerIP)
	chkResp, _ := http.DefaultClient.Do(chkReq)
	_ = chkResp.Body.Close()
	if chkResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected auto-banned IP to receive 403, got %d", chkResp.StatusCode)
	}

	// 5. Security overview lists the banned IP & events
	c, raw = apiDo(t, ts, tok, http.MethodGet, "/api/security/overview", nil)
	if c != http.StatusOK || !strings.Contains(string(raw), attackerIP) {
		t.Fatalf("security overview missing auto-banned IP (%d): %s", c, raw)
	}

	// 6. 2FA disable requires valid password
	c, raw = apiDo(t, ts, tok, http.MethodPost, "/api/settings/2fa/disable", map[string]any{"password": "wrong"})
	if c != http.StatusUnauthorized {
		t.Fatalf("expected 401 on 2FA disable with wrong password, got %d: %s", c, raw)
	}

	// 7. Revoke all sessions invalidates old token immediately and issues fresh token
	c, raw = apiDo(t, ts, tok, http.MethodPost, "/api/security/sessions/revoke", nil)
	if c != http.StatusOK {
		t.Fatalf("revoke sessions failed (%d): %s", c, raw)
	}
	var revResp struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(raw, &revResp)
	if revResp.Token == "" {
		t.Fatalf("expected fresh token from revoke sessions: %s", raw)
	}
	c, _ = apiDo(t, ts, tok, http.MethodGet, "/api/overview", nil)
	if c != http.StatusUnauthorized {
		t.Fatalf("old token must be rejected after session revoke, got %d", c)
	}
	c, _ = apiDo(t, ts, revResp.Token, http.MethodGet, "/api/overview", nil)
	if c != http.StatusOK {
		t.Fatalf("new token should work after session revoke, got %d", c)
	}

	// 8. Manual ban of an IP that previously logged in (ProtectAdminIP) MUST still sync to firewall_blacklist as reason=manual,
	// AND blocked responses must return 0-byte silent 403 behind proxy with ZERO diagnostic info leaked!
	prevAdminIP := "93.184.216.34"
	srv.guard.ProtectAdminIP(prevAdminIP)
	c, raw = apiDo(t, ts, revResp.Token, http.MethodPost, "/api/security/bans", map[string]any{
		"kind": "ip", "value": prevAdminIP, "duration_minutes": 1440, "reason": "管理员手动封禁",
	})
	if c != http.StatusCreated {
		t.Fatalf("manual ban failed (%d): %s", c, raw)
	}
	c, raw = apiDo(t, ts, revResp.Token, http.MethodGet, "/api/firewall/blacklist?reason=manual&q="+prevAdminIP, nil)
	if c != http.StatusOK || !strings.Contains(string(raw), prevAdminIP) {
		t.Fatalf("manual ban from security settings MUST appear in firewall blacklist under reason=manual (%d): %s", c, raw)
	}
	// Verify silent 0-byte 403 behind Cloudflare Tunnel (zero leaked text)
	blkReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/", nil)
	blkReq.Header.Set("CF-Connecting-IP", prevAdminIP)
	blkResp, err := http.DefaultClient.Do(blkReq)
	if err != nil {
		t.Fatalf("proxied blocked request failed unexpectedly: %v", err)
	}
	blkBody, _ := io.ReadAll(blkResp.Body)
	_ = blkResp.Body.Close()
	if blkResp.StatusCode != http.StatusForbidden || len(blkBody) != 0 {
		t.Fatalf("expected silent 0-byte 403 behind proxy, got status=%d body=%q", blkResp.StatusCode, string(blkBody))
	}
}

func TestSession30DaySlidingRenewalAndFallbackE2E(t *testing.T) {
	srv, ts, freshTok := newTestMaster(t)

	// 1. Fresh token issued at login has ~30-day expiry
	user, exp, ok := security.VerifySessionTokenEpochWithExpiry(srv.sessionSecret, freshTok, srv.currentSessionEpoch())
	if !ok || user != "admin" {
		t.Fatalf("fresh login token invalid: user=%q ok=%v", user, ok)
	}
	if rem := time.Until(exp); rem < 29*24*time.Hour+23*time.Hour || rem > 30*24*time.Hour+time.Minute {
		t.Fatalf("expected 30d login token TTL, got %v", rem)
	}

	// 2. Request carrying fresh Bearer + matching Cookie should NOT churn Set-Cookie / renewal header within throttle window
	reqFresh, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/auth/status", nil)
	reqFresh.Header.Set("Authorization", "Bearer "+freshTok)
	reqFresh.AddCookie(&http.Cookie{Name: "op_session", Value: freshTok})
	respFresh, err := http.DefaultClient.Do(reqFresh)
	if err != nil {
		t.Fatalf("fresh auth status failed: %v", err)
	}
	_ = respFresh.Body.Close()
	if respFresh.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for fresh status, got %d", respFresh.StatusCode)
	}
	if h := respFresh.Header.Get(sessionRenewHeader); h != "" {
		t.Fatalf("expected no renewal within throttle window, got header %q", h)
	}

	// 3. Aging session (>10m elapsed) MUST auto-renew to ~30d on /api/auth/status and protected APIs
	agingTok := security.IssueSessionTokenEpoch(srv.sessionSecret, "admin", 29*24*time.Hour, srv.currentSessionEpoch())
	reqAge, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/overview", nil)
	reqAge.AddCookie(&http.Cookie{Name: "op_session", Value: agingTok})
	respAge, err := http.DefaultClient.Do(reqAge)
	if err != nil {
		t.Fatalf("aging overview failed: %v", err)
	}
	_ = respAge.Body.Close()
	if respAge.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for aging session, got %d", respAge.StatusCode)
	}
	renewedTok := respAge.Header.Get(sessionRenewHeader)
	if renewedTok == "" || renewedTok == agingTok {
		t.Fatalf("expected renewed token header for aging session, got %q", renewedTok)
	}
	_, renewedExp, ok := security.VerifySessionTokenEpochWithExpiry(srv.sessionSecret, renewedTok, srv.currentSessionEpoch())
	if !ok || time.Until(renewedExp) < 29*24*time.Hour+23*time.Hour {
		t.Fatalf("renewed token should extend back to ~30d, ok=%v rem=%v", ok, time.Until(renewedExp))
	}
	var gotCookie *http.Cookie
	for _, c := range respAge.Cookies() {
		if c.Name == "op_session" {
			gotCookie = c
		}
	}
	if gotCookie == nil || gotCookie.Value != renewedTok || gotCookie.MaxAge != int(sessionTTL.Seconds()) {
		t.Fatalf("expected refreshed 30d op_session cookie, got %+v", gotCookie)
	}

	// 4. Stale/expired Bearer token MUST fall back to valid op_session cookie and emit renewal header to heal localStorage
	reqFb, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/auth/status", nil)
	reqFb.Header.Set("Authorization", "Bearer expired.invalid")
	reqFb.AddCookie(&http.Cookie{Name: "op_session", Value: freshTok})
	respFb, err := http.DefaultClient.Do(reqFb)
	if err != nil {
		t.Fatalf("fallback auth status failed: %v", err)
	}
	var fbBody map[string]any
	_ = json.NewDecoder(respFb.Body).Decode(&fbBody)
	_ = respFb.Body.Close()
	if respFb.StatusCode != http.StatusOK || fbBody["authenticated"] != true {
		t.Fatalf("expected stale Bearer to fall back to valid cookie, status=%d body=%+v", respFb.StatusCode, fbBody)
	}
	if healed := respFb.Header.Get(sessionRenewHeader); healed == "" {
		t.Fatalf("expected renewal header to heal stale Bearer localStorage token")
	}

	// 5. Password change via PUT /api/settings rotates epoch and issues a fresh 30d token + cookie
	c, raw := apiDo(t, ts, freshTok, http.MethodPut, "/api/settings", map[string]any{
		"web_username": "admin",
		"web_password": "new-password-123",
	})
	if c != http.StatusOK {
		t.Fatalf("PUT /api/settings password change failed (%d): %s", c, raw)
	}
	var setResp struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(raw, &setResp)
	if setResp.Token == "" {
		t.Fatalf("expected fresh token after password change, got: %s", raw)
	}
	if oldCode, _ := apiDo(t, ts, freshTok, http.MethodGet, "/api/overview", nil); oldCode != http.StatusUnauthorized {
		t.Fatalf("expected old token rejected after password change, got %d", oldCode)
	}
	if newCode, _ := apiDo(t, ts, setResp.Token, http.MethodGet, "/api/overview", nil); newCode != http.StatusOK {
		t.Fatalf("expected rotated token accepted after password change, got %d", newCode)
	}
}

func TestInstallerIncludesTermuxAndWSLAutostart(t *testing.T) {
	script := renderInstallScript("https://panel.example.com", "wss://panel.example.com/ws/agent", "node-termux-1", "secret123", "", "managed", "", "", "tok123")
	if strings.Contains(script, "%!(") {
		t.Fatalf("install script has fmt.Sprintf formatting defect")
	}
	for _, want := range []string{
		"ensure-running.sh",
		"# >>> omnipulse-termux-autostart >>>",
		"/.termux/boot/omnipulse-agent.sh",
		"# >>> omnipulse-wsl-autostart >>>",
		"sed -i '/# >>> omnipulse-termux-autostart >>>/",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("install script missing expected autostart snippet %q", want)
		}
	}
}
