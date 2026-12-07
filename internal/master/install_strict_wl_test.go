package master

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
	"github.com/HANLINGVABCN/omnipulse/internal/security"
)

func TestInstallAndBinaryDownloadUnderStrictWhitelist(t *testing.T) {
	srv, ts, _ := newTestMaster(t)

	// Place sample binaries in ReleasesDir
	_ = os.MkdirAll(srv.cfg.ReleasesDir, 0755)
	_ = os.WriteFile(filepath.Join(srv.cfg.ReleasesDir, "omnipulse-linux-amd64"), []byte("fake-agent-bin"), 0755)
	_ = os.WriteFile(filepath.Join(srv.cfg.ReleasesDir, "caddy-linux-amd64"), []byte("fake-caddy-bin"), 0755)

	// Enable strict whitelist with only admin IP 198.51.100.1
	if _, err := srv.guard.AddWhitelist("198.51.100.1", "admin", security.ClientInfo{}); err != nil {
		t.Fatalf("AddWhitelist: %v", err)
	}
	pol := srv.guard.Policy()
	pol.StrictWhitelist = true
	if _, err := srv.guard.UpdatePolicy(pol); err != nil {
		t.Fatalf("UpdatePolicy: %v", err)
	}

	// Provision a node with a valid 48-char install token
	rawToken := "44a27dfe6d397733a1759d834771c691b7e5da3f0865ef1e"
	if err := srv.store.ProvisionNode(srv.cfg.TenantID, "node-strict-dl", "agent", "test-node", nil, "secret123", hashInstallToken(rawToken), time.Now().UTC().Add(30*time.Minute), nil); err != nil {
		t.Fatalf("CreateNodeWithToken: %v", err)
	}

	doFromIP := func(ip, reqPath string) (int, string) {
		req, _ := http.NewRequest(http.MethodGet, ts.URL+reqPath, nil)
		req.Header.Set("CF-Connecting-IP", ip)
		req.Header.Set("User-Agent", "curl/7.88.1")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("GET %s from %s: %v", reqPath, ip, err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode, string(b)
	}

	// 1. Non-whitelisted IP cannot access web UI, fake install token, or raw /dl/
	if st, _ := doFromIP("203.0.113.55", "/"); st != http.StatusForbidden {
		t.Fatalf("expected 403 for /, got %d", st)
	}
	if st, _ := doFromIP("203.0.113.55", "/install/deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"); st != http.StatusForbidden {
		t.Fatalf("expected 403 for invalid install token, got %d", st)
	}
	if st, _ := doFromIP("203.0.113.55", "/dl/omnipulse-linux-amd64"); st != http.StatusForbidden {
		t.Fatalf("expected 403 for unauthenticated /dl/, got %d", st)
	}

	// 2. Valid install token bypasses strict whitelist and renders tokenized /dl/ URLs
	st, script := doFromIP("2606:2800:220:1::10", "/install/"+rawToken)
	if st != http.StatusOK {
		t.Fatalf("expected 200 for valid install token, got %d (%s)", st, script)
	}
	if !strings.Contains(script, `INSTALL_TOKEN="`+rawToken+`"`) || !strings.Contains(script, `${BASE_URL}/dl/${BIN_NAME}${DL_QS}`) {
		t.Fatalf("rendered install script missing tokenized download URL")
	}

	// 3. Same IP can now fetch /dl/ even without query param, and a dual-stack switched IP can fetch with ?t=token
	if st, body := doFromIP("2606:2800:220:1::10", "/dl/omnipulse-linux-amd64"); st != http.StatusOK || body != "fake-agent-bin" {
		t.Fatalf("expected 200 for same IP /dl/, got %d %q", st, body)
	}
	if st, body := doFromIP("203.0.113.88", "/dl/omnipulse-linux-amd64?t="+rawToken); st != http.StatusOK || body != "fake-agent-bin" {
		t.Fatalf("expected 200 for dual-stack IP /dl/?t=token, got %d %q", st, body)
	}
	if st, body := doFromIP("203.0.113.88", "/dl/caddy-linux-amd64?t="+rawToken); st != http.StatusOK || body != "fake-caddy-bin" {
		t.Fatalf("expected 200 for /dl/caddy-linux-amd64, got %d %q", st, body)
	}
	// Web UI stays 403 even after temp /dl/ grant!
	if st, _ := doFromIP("2606:2800:220:1::10", "/"); st != http.StatusForbidden {
		t.Fatalf("expected 403 for web UI from installer IP, got %d", st)
	}

	// 4. After revoking the token (simulating Agent connected), /install/<token> is blocked again
	if err := srv.store.RevokeInstallToken(srv.cfg.TenantID, "node-strict-dl"); err != nil {
		t.Fatalf("RevokeInstallToken: %v", err)
	}
	if st, _ := doFromIP("203.0.113.99", "/install/"+rawToken); st != http.StatusForbidden {
		t.Fatalf("expected 403 after token revoked, got %d", st)
	}
}

func TestConnectedAgentDualStackIPv6DownloadBypass(t *testing.T) {
	srv, ts, _ := newTestMaster(t)

	_ = os.MkdirAll(srv.cfg.ReleasesDir, 0755)
	_ = os.WriteFile(filepath.Join(srv.cfg.ReleasesDir, "omnipulse-linux-amd64"), []byte("ota-v41"), 0755)

	// Enable strict whitelist with only admin IP 198.51.100.1
	if _, err := srv.guard.AddWhitelist("198.51.100.1", "admin", security.ClientInfo{}); err != nil {
		t.Fatalf("AddWhitelist: %v", err)
	}
	pol := srv.guard.Policy()
	pol.StrictWhitelist = true
	if _, err := srv.guard.UpdatePolicy(pol); err != nil {
		t.Fatalf("UpdatePolicy: %v", err)
	}

	agentIPv6 := "2606:2800:220:1::20"
	doReq := func(method, reqPath string) (int, string) {
		req, _ := http.NewRequest(method, ts.URL+reqPath, nil)
		req.Header.Set("CF-Connecting-IP", agentIPv6)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, reqPath, err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode, string(b)
	}

	// Before agent connects, its IPv6 is blocked on /dl/
	if st, _ := doReq(http.MethodGet, "/dl/omnipulse-linux-amd64"); st != http.StatusForbidden {
		t.Fatalf("expected 403 before agent connect, got %d", st)
	}

	// Simulate an authenticated Agent connected over WS with real client IPv6
	srv.hub.mu.Lock()
	srv.hub.conns["node-dualstack"] = &agentConn{nodeID: "node-dualstack", clientIP: agentIPv6}
	srv.hub.mu.Unlock()

	// Now OTA /dl/ GET & HEAD succeed with 200, while Web UI / remains 403!
	if st, body := doReq(http.MethodGet, "/dl/omnipulse-linux-amd64"); st != http.StatusOK || body != "ota-v41" {
		t.Fatalf("expected 200 for connected agent /dl/, got %d %q", st, body)
	}
	if st, _ := doReq(http.MethodHead, "/dl/omnipulse-linux-amd64"); st != http.StatusOK {
		t.Fatalf("expected 200 for connected agent HEAD /dl/, got %d", st)
	}
	if st, _ := doReq(http.MethodGet, "/"); st != http.StatusForbidden {
		t.Fatalf("expected 403 for web UI from agent IPv6, got %d", st)
	}

	// Heartbeat auto-fills missing PublicIPv6 from authenticated WS clientIP
	hb := protocol.HeartbeatPayload{NodeID: "node-dualstack", PublicIPv4: "93.184.216.38"}
	fillHeartbeatConnIP(&hb, srv.hub.connectedAgentIP("node-dualstack"))
	if hb.PublicIPv6 != agentIPv6 {
		t.Fatalf("expected PublicIPv6 backfilled to %s, got %q", agentIPv6, hb.PublicIPv6)
	}
}
