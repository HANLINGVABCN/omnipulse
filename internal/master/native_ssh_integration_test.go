package master

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
)

func TestNativeSSHEngineAndMCPEndpoints(t *testing.T) {
	srv, ts, tok := newTestMaster(t)

	// 1. Provision a managed node with SSH capability and verify it auto-appears in /api/ssh/hosts
	code, raw := apiDo(t, ts, tok, http.MethodPost, "/api/nodes/provision", map[string]any{
		"node_id":  "node-tokyo-ssh",
		"alias":    "东京测试机",
		"ssh_port": 2222,
		"ssh_user": "root",
		"capabilities": map[string]any{
			"ssh": true,
		},
	})
	if code != http.StatusOK && code != http.StatusCreated {
		t.Fatalf("provision node failed (%d): %s", code, raw)
	}
	_ = srv.store.UpsertHeartbeat("default", protocol.HeartbeatPayload{
		NodeID: "node-tokyo-ssh", PublicIPv4: "198.51.100.10",
	}, time.Now())
	srv.hub.NotifySSHNodesChanged("node-tokyo-ssh")

	code, hostsRaw := apiDo(t, ts, tok, http.MethodGet, "/api/ssh/hosts", nil)
	if code != http.StatusOK {
		t.Fatalf("GET /api/ssh/hosts failed (%d): %s", code, hostsRaw)
	}
	var hosts []struct {
		ID            string `json:"id"`
		Name          string `json:"name"`
		Host          string `json:"host"`
		Port          int    `json:"port"`
		ManagedBy     string `json:"managedBy"`
		ManagedNodeID string `json:"managedNodeId"`
	}
	if err := json.Unmarshal(hostsRaw, &hosts); err != nil {
		t.Fatalf("decode /api/ssh/hosts: %v (%s)", err, hostsRaw)
	}
	var foundID string
	for _, h := range hosts {
		if h.ManagedBy == "omnipulse" && h.ManagedNodeID == "node-tokyo-ssh" {
			foundID = h.ID
			if h.Name != "东京测试机" || h.Port != 2222 {
				t.Fatalf("unexpected synced host metadata: %+v", h)
			}
		}
	}
	if foundID == "" {
		t.Fatalf("managed node was not auto-synced into /api/ssh/hosts: %s", hostsRaw)
	}

	// 2. Verify Cross-Drive resolver recognizes ssh:<hostID> directly
	mount := srv.resolveDriveMountAny("ssh:" + foundID)
	if mount == nil {
		t.Fatalf("resolveDriveMountAny(ssh:%s) returned nil", foundID)
	}
	if mount.Kind != "ssh" || mount.MountName != "SSH:东京测试机" {
		t.Fatalf("unexpected resolved ssh drive mount: %+v", mount)
	}

	// 3. Enable MCP + rotate token + create CLI token, verify /omnipulse-ssh/{prefix}/mcp and /.well-known/*
	prefix := srv.sshEngine.MCPPrefix()
	if prefix == "" {
		t.Fatalf("expected non-empty MCP prefix")
	}
	code, _ = apiDo(t, ts, tok, http.MethodPut, "/api/ssh/settings", map[string]any{"mcpEnabled": true})
	if code != http.StatusOK {
		t.Fatalf("PUT /api/ssh/settings status=%d", code)
	}
	code, tokRaw := apiDo(t, ts, tok, http.MethodPost, "/api/ssh/mcp/rotate", map[string]any{"target": "token"})
	if code != http.StatusOK {
		t.Fatalf("rotate token status=%d: %s", code, tokRaw)
	}
	var tokResp struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(tokRaw, &tokResp)

	// Enable stealth guard policy to verify /omnipulse-ssh/{prefix}/* and /.well-known/* pass cleanly while invalid paths stay blocked
	if srv.guard != nil {
		pol := srv.guard.Policy()
		pol.Enabled = true
		_, _ = srv.guard.UpdatePolicy(pol)
	}

	// OAuth protected resource discovery
	wkResp, err := http.Get(ts.URL + "/.well-known/oauth-protected-resource/omnipulse-ssh/" + prefix + "/mcp")
	if err != nil {
		t.Fatalf("GET well-known protected-resource: %v", err)
	}
	wkBody, _ := io.ReadAll(wkResp.Body)
	_ = wkResp.Body.Close()
	if wkResp.StatusCode != http.StatusOK || !strings.Contains(string(wkBody), "/omnipulse-ssh/"+prefix+"/mcp") {
		t.Fatalf("unexpected protected-resource response (%d): %s", wkResp.StatusCode, wkBody)
	}

	// MCP tools/list over Streamable HTTP
	mcpReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/omnipulse-ssh/"+prefix+"/mcp", bytes.NewBufferString(`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`))
	mcpReq.Header.Set("Authorization", "Bearer "+tokResp.Token)
	mcpReq.Header.Set("Content-Type", "application/json")
	mcpResp, err := http.DefaultClient.Do(mcpReq)
	if err != nil {
		t.Fatalf("POST /omnipulse-ssh/{prefix}/mcp tools/list: %v", err)
	}
	mcpBody, _ := io.ReadAll(mcpResp.Body)
	_ = mcpResp.Body.Close()
	if mcpResp.StatusCode != http.StatusOK || !strings.Contains(string(mcpBody), "vps_exec") || !strings.Contains(string(mcpBody), "vps_list") {
		t.Fatalf("unexpected tools/list response (%d): %s", mcpResp.StatusCode, mcpBody)
	}

	// Mint CLI token and hit /omnipulse-ssh/{prefix}/cli/hosts
	code, cliRaw := apiDo(t, ts, tok, http.MethodPost, "/api/ssh/mcp/cli-tokens", map[string]any{
		"name":  "test-cli",
		"scope": "read",
	})
	if code != http.StatusOK {
		t.Fatalf("POST /api/ssh/mcp/cli-tokens failed (%d): %s", code, cliRaw)
	}
	var cliTokResp struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(cliRaw, &cliTokResp)
	if !strings.HasPrefix(cliTokResp.Token, "opcli_") {
		t.Fatalf("expected opcli_ token prefix, got %q", cliTokResp.Token)
	}

	cliReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/omnipulse-ssh/"+prefix+"/cli/hosts", nil)
	cliReq.Header.Set("Authorization", "Bearer "+cliTokResp.Token)
	cliResp, err := http.DefaultClient.Do(cliReq)
	if err != nil {
		t.Fatalf("GET /omnipulse-ssh/{prefix}/cli/hosts: %v", err)
	}
	cliHostsBody, _ := io.ReadAll(cliResp.Body)
	_ = cliResp.Body.Close()
	if cliResp.StatusCode != http.StatusOK || !strings.Contains(string(cliHostsBody), foundID) {
		t.Fatalf("unexpected CLI hosts response (%d): %s", cliResp.StatusCode, cliHostsBody)
	}
}
