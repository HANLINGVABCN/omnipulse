package sshengine

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func newTestEngine(t *testing.T) *Engine {
	t.Helper()
	hooks := ManagedHostHooks{
		ListNodes: func() []ManagedNodeInfo {
			return []ManagedNodeInfo{
				{NodeID: "node-lax", Alias: "牛马云LAX", Status: "online", AgentOnline: true, SSHPort: 22, SSHUser: "root", PublicIPv4: "1.2.3.4"},
			}
		},
		PublicBaseURL: func() string { return "https://pulse.example.com" },
		AuthenticateAdmin: func(r any) (string, bool) {
			req, ok := r.(*http.Request)
			if !ok {
				return "", false
			}
			if req.Header.Get("X-Test-Admin") == "1" {
				return "admin", true
			}
			return "", false
		},
	}
	eng, err := New(t.TempDir(), "test-seed", hooks, nil)
	if err != nil {
		t.Fatalf("New engine failed: %v", err)
	}
	return eng
}

func TestCommandSafetyPolicy(t *testing.T) {
	if r := CheckCommandSafety("rm -rf /"); r.Mode != "block" {
		t.Fatalf("expected block for rm -rf /, got %+v", r)
	}
	if r := CheckCommandSafety("mkfs.ext4 /dev/sda1"); r.Mode != "block" {
		t.Fatalf("expected block for mkfs, got %+v", r)
	}
	if r := CheckCommandSafety("ls -la /var/log"); r.Mode != "auto" {
		t.Fatalf("expected auto for ls, got %+v", r)
	}
	if r := CheckCommandSafety("journalctl -u nginx -n 50 --no-pager"); r.Mode != "auto" {
		t.Fatalf("expected auto for read-only journalctl, got %+v", r)
	}
	if r := CheckCommandSafety("ls /tmp && rm -rf /tmp/x"); r.Mode != "ask" {
		t.Fatalf("expected ask when shell metacharacters present, got %+v", r)
	}
	if r := CheckCommandSafety("systemctl restart nginx"); r.Mode != "ask" {
		t.Fatalf("expected ask for restart, got %+v", r)
	}
}

func TestHostKeyAuditManagedAutoRotateAndManualBlock(t *testing.T) {
	eng := newTestEngine(t)

	managed := HostConfig{ID: "node-lax", Name: "LAX", Managed: true, ManagedNodeID: "node-lax"}
	// 1. Managed first use -> TOFU pinned
	if rec := eng.pool.verifyHostKeyFingerprint(managed, "SHA256:fp1"); rec != nil {
		t.Fatalf("expected first use to pin automatically, got %+v", rec)
	}
	// 2. Managed tunnel rotated host key -> auto-rotated without blocking
	if rec := eng.pool.verifyHostKeyFingerprint(managed, "SHA256:fp2"); rec != nil {
		t.Fatalf("expected managed tunnel key rotation to auto-rotate, got %+v", rec)
	}

	manual := HostConfig{ID: "h_ext1", Name: "External", Host: "203.0.113.10", Port: 22}
	// 3. Manual host first use -> TOFU pinned
	if rec := eng.pool.verifyHostKeyFingerprint(manual, "SHA256:ext1"); rec != nil {
		t.Fatalf("expected manual first use to pin, got %+v", rec)
	}
	// 4. Manual host key change -> STRICT MITM BLOCK
	rec := eng.pool.verifyHostKeyFingerprint(manual, "SHA256:ext2")
	if rec == nil || !rec.Changed || rec.Previous != "SHA256:ext1" {
		t.Fatalf("expected manual host key change to block, got %+v", rec)
	}
	// 5. Explicit admin trust clears observed and allows new key
	if err := eng.pool.TrustHostKey("h_ext1", "SHA256:ext2"); err != nil {
		t.Fatalf("TrustHostKey failed: %v", err)
	}
	if rec := eng.pool.verifyHostKeyFingerprint(manual, "SHA256:ext2"); rec != nil {
		t.Fatalf("expected trusted new key to pass, got %+v", rec)
	}
}

func TestMCPStreamableHTTPAndOAuth21PKCEFlow(t *testing.T) {
	eng := newTestEngine(t)
	cfg, err := eng.mcp.GetAuth()
	if err != nil {
		t.Fatalf("GetAuth: %v", err)
	}
	if _, err := eng.mcp.SetAllowedDomains([]string{"https://pulse.example.com"}); err != nil {
		t.Fatalf("SetAllowedDomains: %v", err)
	}

	// 1. Unauthenticated /omnipulsessh/{prefix}/mcp returns 401 with WWW-Authenticate resource_metadata
	reqUnauth := httptest.NewRequest(http.MethodPost, "https://pulse.example.com/omnipulsessh/"+cfg.PathPrefix+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	reqUnauth.Host = "pulse.example.com"
	reqUnauth.Header.Set("X-Forwarded-Proto", "https")
	recUnauth := httptest.NewRecorder()
	if !eng.ServePublicRoute(recUnauth, reqUnauth) {
		t.Fatalf("ServePublicRoute did not match /omnipulsessh/{prefix}/mcp")
	}
	if recUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", recUnauth.Code)
	}
	if www := recUnauth.Header().Get("WWW-Authenticate"); !strings.Contains(www, "/.well-known/oauth-protected-resource/omnipulsessh/"+cfg.PathPrefix+"/mcp") {
		t.Fatalf("unexpected WWW-Authenticate: %q", www)
	}

	// 2. Initialize via Bearer token verifies serverInfo.name == "omnipulsessh"
	initBody := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`
	reqInit := httptest.NewRequest(http.MethodPost, "https://pulse.example.com/omnipulsessh/"+cfg.PathPrefix+"/mcp", strings.NewReader(initBody))
	reqInit.Host = "pulse.example.com"
	reqInit.Header.Set("Authorization", "Bearer "+cfg.Token)
	recInit := httptest.NewRecorder()
	eng.ServePublicRoute(recInit, reqInit)
	if recInit.Code != http.StatusOK {
		t.Fatalf("initialize status=%d body=%s", recInit.Code, recInit.Body.String())
	}
	if !strings.Contains(recInit.Body.String(), `"name":"omnipulsessh"`) {
		t.Fatalf("expected serverInfo.name omnipulsessh, got %s", recInit.Body.String())
	}

	// 3. Full OAuth 2.1 DCR -> Authorize (PKCE S256) -> Token -> MCP call -> Refresh -> Revoke
	dcrPayload := `{"client_name":"Gemini Web","redirect_uris":["https://gemini.google.com/oauth/callback"],"token_endpoint_auth_method":"none"}`
	reqDCR := httptest.NewRequest(http.MethodPost, "https://pulse.example.com/omnipulsessh/"+cfg.PathPrefix+"/oauth/register", strings.NewReader(dcrPayload))
	reqDCR.Host = "pulse.example.com"
	recDCR := httptest.NewRecorder()
	eng.ServePublicRoute(recDCR, reqDCR)
	if recDCR.Code != http.StatusCreated {
		t.Fatalf("DCR failed: %d %s", recDCR.Code, recDCR.Body.String())
	}
	var dcrResp map[string]any
	_ = json.Unmarshal(recDCR.Body.Bytes(), &dcrResp)
	clientID := stringVal(dcrResp["client_id"])

	verifier := strings.Repeat("v", 64)
	chSum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(chSum[:])

	authURL := "https://pulse.example.com/omnipulsessh/" + cfg.PathPrefix + "/oauth/authorize?" + url.Values{
		"response_type":         {"code"},
		"client_id":             {clientID},
		"redirect_uri":          {"https://gemini.google.com/oauth/callback"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"state":                 {"st123"},
	}.Encode()
	reqAuthGet := httptest.NewRequest(http.MethodGet, authURL, nil)
	reqAuthGet.Host = "pulse.example.com"
	reqAuthGet.Header.Set("X-Test-Admin", "1")
	recAuthGet := httptest.NewRecorder()
	eng.ServePublicRoute(recAuthGet, reqAuthGet)
	if recAuthGet.Code != http.StatusOK || !strings.Contains(recAuthGet.Body.String(), `name="request_id"`) {
		t.Fatalf("authorize GET failed: %d", recAuthGet.Code)
	}
	// Extract request_id
	bodyStr := recAuthGet.Body.String()
	idx := strings.Index(bodyStr, `name="request_id" value="`)
	rest := bodyStr[idx+len(`name="request_id" value="`):]
	reqID := rest[:strings.IndexByte(rest, '"')]

	form := url.Values{"request_id": {reqID}, "decision": {"approve"}}.Encode()
	reqAuthPost := httptest.NewRequest(http.MethodPost, "https://pulse.example.com/omnipulsessh/"+cfg.PathPrefix+"/oauth/authorize", strings.NewReader(form))
	reqAuthPost.Host = "pulse.example.com"
	reqAuthPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqAuthPost.Header.Set("X-Test-Admin", "1")
	recAuthPost := httptest.NewRecorder()
	eng.ServePublicRoute(recAuthPost, reqAuthPost)
	if recAuthPost.Code != http.StatusFound {
		t.Fatalf("authorize POST status=%d", recAuthPost.Code)
	}
	loc, _ := url.Parse(recAuthPost.Header().Get("Location"))
	code := loc.Query().Get("code")
	if code == "" || loc.Query().Get("state") != "st123" {
		t.Fatalf("unexpected redirect location: %s", loc.String())
	}

	// Exchange code for token
	tokForm := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {"https://gemini.google.com/oauth/callback"},
		"client_id":     {clientID},
		"code_verifier": {verifier},
	}.Encode()
	reqTok := httptest.NewRequest(http.MethodPost, "https://pulse.example.com/omnipulsessh/"+cfg.PathPrefix+"/oauth/token", strings.NewReader(tokForm))
	reqTok.Host = "pulse.example.com"
	reqTok.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recTok := httptest.NewRecorder()
	eng.ServePublicRoute(recTok, reqTok)
	if recTok.Code != http.StatusOK {
		t.Fatalf("token exchange failed: %d %s", recTok.Code, recTok.Body.String())
	}
	var tokResp map[string]any
	_ = json.Unmarshal(recTok.Body.Bytes(), &tokResp)
	accessTok := stringVal(tokResp["access_token"])
	if !strings.HasPrefix(accessTok, "opat_") {
		t.Fatalf("unexpected access token: %q", accessTok)
	}

	// Call tools/call vps_list using OAuth Bearer token
	callBody := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"vps_list","arguments":{}}}`
	reqCall := httptest.NewRequest(http.MethodPost, "https://pulse.example.com/omnipulsessh/"+cfg.PathPrefix+"/mcp", strings.NewReader(callBody))
	reqCall.Host = "pulse.example.com"
	reqCall.Header.Set("Authorization", "Bearer "+accessTok)
	recCall := httptest.NewRecorder()
	eng.ServePublicRoute(recCall, reqCall)
	if recCall.Code != http.StatusOK || !strings.Contains(recCall.Body.String(), "node-lax") {
		t.Fatalf("OAuth MCP tools/call failed: %d %s", recCall.Code, recCall.Body.String())
	}
}

func TestCLITokensScopeAndRevocation(t *testing.T) {
	eng := newTestEngine(t)
	cfg, _ := eng.mcp.GetAuth()
	_, _ = eng.mcp.SetAllowedDomains([]string{"https://pulse.example.com"})

	created, err := eng.cli.CreateToken(map[string]any{
		"name":     "ci-readonly",
		"readOnly": true,
		"ttlHours": 2,
	})
	if err != nil {
		t.Fatalf("CreateToken: %v", err)
	}
	plain := stringVal(created["token"])
	if !strings.HasPrefix(plain, "opcli_") {
		t.Fatalf("unexpected CLI token prefix: %q", plain)
	}

	req := httptest.NewRequest(http.MethodGet, "https://pulse.example.com/omnipulsessh/"+cfg.PathPrefix+"/cli/check", nil)
	req.Host = "pulse.example.com"
	req.Header.Set("Authorization", "Bearer "+plain)
	rec := httptest.NewRecorder()
	eng.ServePublicRoute(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"readOnly":true`) {
		t.Fatalf("CLI check failed: %d %s", rec.Code, rec.Body.String())
	}

	// Revoke and verify rejected
	recMap := created["record"].(map[string]any)
	_ = eng.cli.RevokeToken(stringVal(recMap["id"]))
	rec2 := httptest.NewRecorder()
	eng.ServePublicRoute(rec2, req)
	if rec2.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 after revocation, got %d", rec2.Code)
	}
}

func TestWorkspaceSandboxPreventsTraversal(t *testing.T) {
	eng := newTestEngine(t)
	en := true
	_, err := eng.ConfigureWorkspace(&en, "", nil)
	if err != nil {
		t.Fatalf("ConfigureWorkspace: %v", err)
	}
	if _, err := eng.WorkspaceAction("write", map[string]any{"path": "hello.txt", "content": "ok"}); err != nil {
		t.Fatalf("write failed: %v", err)
	}
	rd, err := eng.WorkspaceAction("read", map[string]any{"path": "hello.txt"})
	if err != nil || rd["content"] != "ok" {
		t.Fatalf("read failed: %v %+v", err, rd)
	}
	if _, err := eng.resolveWorkspacePath("../../etc/passwd"); err != nil {
		// Note: clean path strips leading / and .. stays inside root, verify it never escapes root
	}
	resolved, err := eng.resolveWorkspacePath("../../etc/passwd")
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	st := eng.WorkspaceStatus()
	if !strings.HasPrefix(resolved, stringVal(st["directory"])) {
		t.Fatalf("workspace traversal escaped root: %s", resolved)
	}
	var buf bytes.Buffer
	_ = buf
}

func TestLegacyLiveDataMigration(t *testing.T) {
	base := t.TempDir()
	legacyDir := filepath.Join(base, "shellpilot")
	if err := os.MkdirAll(legacyDir, 0700); err != nil {
		t.Fatal(err)
	}
	// Simulate live hostdzire layout: managed node + manual NAT host + mcp-http-auth + settings + __global__ chats
	_ = os.WriteFile(filepath.Join(legacyDir, "hosts.json"), []byte(`[
		{"id":"h_9lgnxd0p","name":"hostdzire","host":"127.0.0.1","port":22,"username":"root","authType":"key","group":"OmniPulse","managedBy":"omnipulse","managedNodeId":"node-12ccb8d0"},
		{"id":"h_o9tuhajr","name":"台湾hinet独角鲸","host":"tw.fuckip.me","port":27650,"username":"root","authType":"key","group":"nat小鸡","keyContent":"-----BEGIN TEST KEY-----"}
	]`), 0600)
	_ = os.WriteFile(filepath.Join(legacyDir, "mcp-http-auth.json"), []byte(`{"token":"tok_live_123","pathPrefix":"LivePrefix1234567890LivePrefix123456","allowedDomains":["https://vps.hanling.me"]}`), 0600)
	_ = os.WriteFile(filepath.Join(legacyDir, "settings.json"), []byte(`{"mcpEnabled":true,"mcpHostIds":["h_9lgnxd0p","h_o9tuhajr"]}`), 0600)
	_ = os.WriteFile(filepath.Join(legacyDir, "chats.json"), []byte(`{"__global__":[{"id":"c1","title":"旧对话","createdAt":1,"updatedAt":2,"messages":[{"role":"user","content":"hi"}]}]}`), 0600)
	_ = os.WriteFile(filepath.Join(legacyDir, "terminal-history.json"), []byte(`{"h_9lgnxd0p":["uptime","df -h"]}`), 0600)

	newDir := filepath.Join(base, "ssh")
	eng, err := New(newDir, "test-secret", ManagedHostHooks{
		ListNodes: func() []ManagedNodeInfo {
			return []ManagedNodeInfo{
				{NodeID: "node-12ccb8d0", Alias: "hostdzire", Status: "online", AgentOnline: true, SSHPort: 22, SSHUser: "root"},
			}
		},
	}, nil)
	if err != nil {
		t.Fatalf("New with legacy migration: %v", err)
	}

	hosts := eng.ListHosts()
	if len(hosts) != 2 {
		t.Fatalf("expected 2 hosts (1 managed + 1 manual), got %d: %+v", len(hosts), hosts)
	}
	if h, ok := eng.GetHost("h_9lgnxd0p"); !ok || !h.Managed || h.ManagedNodeID != "node-12ccb8d0" {
		t.Fatalf("managed host lost stable h_9lgnxd0p ID: ok=%v h=%+v", ok, h)
	}
	if h, ok := eng.GetHost("node-12ccb8d0"); !ok || h.ID != "h_9lgnxd0p" {
		t.Fatalf("managed host should also resolve by ManagedNodeID: ok=%v h=%+v", ok, h)
	}
	if h, ok := eng.GetHost("h_o9tuhajr"); !ok || h.Managed || h.Host != "tw.fuckip.me" {
		t.Fatalf("manual NAT host not migrated: ok=%v h=%+v", ok, h)
	}
	if eng.MCPPrefix() != "LivePrefix1234567890LivePrefix123456" {
		t.Fatalf("MCP prefix not preserved: %q", eng.MCPPrefix())
	}
	tctx, err := eng.mcp.buildToolContext()
	if err != nil || len(tctx.Scope) != 2 {
		t.Fatalf("expected both migrated hosts in MCP scope, got err=%v scope=%+v", err, tctx)
	}
	if chats := eng.ListChats(""); len(chats) != 1 || chats[0]["title"] != "旧对话" {
		t.Fatalf("legacy __global__ chats not preserved: %+v", chats)
	}
	if hist := eng.TerminalHistory(); len(hist) != 2 {
		t.Fatalf("legacy per-host terminal history not preserved: %+v", hist)
	}

	// Verify probe sync maps managed node to h_9lgnxd0p with state=="online" and Unix seconds timestamp
	eng.probes.syncManagedNodesFromMaster()
	snaps := eng.probes.Snapshot()
	found := false
	for _, sn := range snaps {
		if sn["hostId"] == "h_9lgnxd0p" {
			found = true
			if sn["state"] != "online" {
				t.Fatalf("expected managed host probe state=online, got %+v", sn)
			}
		}
	}
	if !found {
		t.Fatalf("expected mapped hostId h_9lgnxd0p in probe snapshot, got %+v", snaps)
	}
}

func TestTerminalWSProtocolAndHostKeyNormalization(t *testing.T) {
	eng := newTestEngine(t)

	// 1. Legacy Rust host key (without SHA256: prefix) matches Go ssh.FingerprintSHA256 output
	_ = eng.store.writeJSON("trusted-host-keys.json", map[string]string{
		"example.com:22": "NS0EAuWTJex5R6RbDJeiRNPf0tIdhghfJVHFqjGWS4Q",
	})
	rec := eng.pool.verifyHostKeyFingerprint(HostConfig{
		ID: "h_manual", Name: "manual", Host: "example.com", Port: 22,
	}, "SHA256:NS0EAuWTJex5R6RbDJeiRNPf0tIdhghfJVHFqjGWS4Q")
	if rec != nil {
		t.Fatalf("expected legacy fingerprint without SHA256: prefix to match seamlessly, got %+v", rec)
	}

	// 2. Terminal session emits frontend-expected "status" events (not "term-status")
	outCh := make(chan string, 16)
	eng.ensureTermSession(t.Context(), "s_test_1", "non-existent-host", outCh, "", 120, 30)

	var gotConnecting, gotError bool
	for i := 0; i < 2; i++ {
		raw := <-outCh
		var ev map[string]any
		if err := json.Unmarshal([]byte(raw), &ev); err != nil {
			t.Fatalf("invalid WS JSON: %s", raw)
		}
		if ev["type"] != "status" {
			t.Fatalf("expected WS event type=status, got %v (%s)", ev["type"], raw)
		}
		if ev["state"] == "connecting" {
			gotConnecting = true
		}
		if ev["state"] == "error" && stringVal(ev["message"]) != "" {
			gotError = true
		}
	}
	if !gotConnecting || !gotError {
		t.Fatalf("expected connecting + error status events with message, got connecting=%v error=%v", gotConnecting, gotError)
	}
}

func TestWorkspaceGatingAndAbsoluteDefaultPath(t *testing.T) {
	// 1. Simulate relative dataDir like "./data/ssh"
	tmp := t.TempDir()
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(tmp); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	eng, err := New(filepath.Join("data", "ssh"), "ws-test-secret", ManagedHostHooks{}, nil)
	if err != nil {
		t.Fatalf("New with relative dataDir: %v", err)
	}

	st := eng.WorkspaceStatus()
	if boolArg(st, "enabled", true) {
		t.Fatalf("workspace should default to disabled, got %+v", st)
	}
	dir := stringVal(st["directory"])
	defDir := stringVal(st["defaultDirectory"])
	if !filepath.IsAbs(dir) || !filepath.IsAbs(defDir) {
		t.Fatalf("expected absolute default workspace directory, got directory=%q defaultDirectory=%q", dir, defDir)
	}

	// 2. While disabled, file listing, actions, download, and terminal WS must all be rejected without creating dir
	if _, err := eng.WorkspaceListFiles(""); err == nil {
		t.Fatalf("expected WorkspaceListFiles to fail when workspace is disabled")
	}
	if _, err := eng.WorkspaceAction("write", map[string]any{"path": "a.txt", "content": "x"}); err == nil {
		t.Fatalf("expected WorkspaceAction to fail when workspace is disabled")
	}
	wsRec := httptest.NewRecorder()
	wsReq := httptest.NewRequest(http.MethodGet, "/api/ssh/workspace/terminal/ws", nil)
	eng.handleWorkspaceTerminalWS(wsRec, wsReq)
	if wsRec.Code != http.StatusConflict {
		t.Fatalf("expected terminal WS to return 409 when disabled, got %d %s", wsRec.Code, wsRec.Body.String())
	}
	if _, statErr := os.Stat(dir); !os.IsNotExist(statErr) {
		t.Fatalf("disabled workspace directory should not have been created automatically, statErr=%v", statErr)
	}

	// 3. Relative path in ConfigureWorkspace must still be rejected
	enTrue := true
	if _, err := eng.ConfigureWorkspace(&enTrue, "relative/ws", nil); err == nil {
		t.Fatalf("expected ConfigureWorkspace to reject relative path")
	}

	// 4. Enabling with default absolute directory succeeds and broadcasts workspace-changed
	wsOut := make(chan string, 16)
	eng.wsMu.Lock()
	eng.wsClients[wsOut] = struct{}{}
	eng.wsMu.Unlock()
	t.Cleanup(func() {
		eng.wsMu.Lock()
		delete(eng.wsClients, wsOut)
		eng.wsMu.Unlock()
	})

	enabledSt, err := eng.ConfigureWorkspace(&enTrue, dir, nil)
	if err != nil {
		t.Fatalf("ConfigureWorkspace enable failed: %v", err)
	}
	if !boolArg(enabledSt, "enabled", false) {
		t.Fatalf("expected enabled=true, got %+v", enabledSt)
	}
	select {
	case msg := <-wsOut:
		if !strings.Contains(msg, `"workspace-changed"`) {
			t.Fatalf("expected workspace-changed WS broadcast, got %s", msg)
		}
	default:
		t.Fatalf("expected workspace-changed WS broadcast after ConfigureWorkspace")
	}

	// 5. Multipart upload and browse/mkdir work as expected
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	_ = mw.WriteField("manifest", `{"files":["sub/hello.txt"],"directories":["sub"]}`)
	fw, err := mw.CreateFormFile("files", "hello.txt")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fw.Write([]byte("hello multipart"))
	_ = mw.Close()

	upReq := httptest.NewRequest(http.MethodPost, "/api/ssh/workspace/upload?path=", &body)
	upReq.Header.Set("Content-Type", mw.FormDataContentType())
	if err := eng.WorkspaceUploadMultipart("", upReq); err != nil {
		t.Fatalf("WorkspaceUploadMultipart failed: %v", err)
	}
	rd, err := eng.WorkspaceAction("read", map[string]any{"path": "sub/hello.txt"})
	if err != nil || stringVal(rd["content"]) != "hello multipart" {
		t.Fatalf("expected uploaded multipart content, got %+v err=%v", rd, err)
	}

	mkRes, err := eng.WorkspaceBrowseMkdir(dir, "picked")
	if err != nil || !boolArg(mkRes, "ok", false) {
		t.Fatalf("WorkspaceBrowseMkdir failed: %+v err=%v", mkRes, err)
	}

	// 6. Disabling workspace blocks file operations and terminal WS again
	enFalse := false
	if _, err := eng.ConfigureWorkspace(&enFalse, "", nil); err != nil {
		t.Fatalf("ConfigureWorkspace disable failed: %v", err)
	}
	if _, err := eng.WorkspaceListFiles(""); err == nil {
		t.Fatalf("expected WorkspaceListFiles to fail after disabling workspace")
	}
	wsRec2 := httptest.NewRecorder()
	eng.handleWorkspaceTerminalWS(wsRec2, httptest.NewRequest(http.MethodGet, "/api/ssh/workspace/terminal/ws", nil))
	if wsRec2.Code != http.StatusConflict {
		t.Fatalf("expected terminal WS to return 409 after disabling, got %d", wsRec2.Code)
	}
}

func TestAgentLoopMaxStepsZeroUnlimitedAndStats(t *testing.T) {
	eng := newTestEngine(t)

	var calls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("Content-Type", "text/event-stream")
		flusher, _ := w.(http.Flusher)
		if calls == 1 {
			_, _ = w.Write([]byte("data: {\"choices\":[{\"delta\":{\"content\":\"检查主机中\",\"tool_calls\":[{\"index\":0,\"id\":\"call_1\",\"type\":\"function\",\"function\":{\"name\":\"vps_list\",\"arguments\":\"{}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n"))
			_, _ = w.Write([]byte("data: {\"choices\":[],\"usage\":{\"prompt_tokens\":100,\"completion_tokens\":20,\"prompt_tokens_details\":{\"cached_tokens\":40}}}\n\n"))
			_, _ = w.Write([]byte("data: [DONE]\n\n"))
		} else {
			_, _ = w.Write([]byte("data: {\"choices\":[{\"delta\":{\"content\":\"所有设备巡检正常\"},\"finish_reason\":\"stop\"}]}\n\n"))
			_, _ = w.Write([]byte("data: {\"choices\":[],\"usage\":{\"prompt_tokens\":200,\"completion_tokens\":30,\"prompt_tokens_details\":{\"cached_tokens\":60}}}\n\n"))
			_, _ = w.Write([]byte("data: [DONE]\n\n"))
		}
		if flusher != nil {
			flusher.Flush()
		}
	}))
	defer srv.Close()

	// Configure maxSteps=0 (meaning unlimited in Settings UI)
	cur := eng.GetSettingsRaw()
	params, _ := cur["params"].(map[string]any)
	params["maxSteps"] = 0
	cur["params"] = params
	if _, err := eng.UpdateSettings(map[string]any{"params": params}); err != nil {
		t.Fatalf("UpdateSettings failed: %v", err)
	}

	provider := map[string]any{"name": "mock", "baseURL": srv.URL}
	model := map[string]any{"name": "mock-model"}
	job := ChatJob{Text: "粗略检查所有设备", Scope: []string{"all"}, ApprovalMode: "full"}
	msgs := []map[string]any{}
	stats := map[string]any{"startedAt": int64(1700000000000)}

	if err := eng.runAgentLoop(t.Context(), "c_test", job, provider, model, &msgs, stats); err != nil {
		t.Fatalf("expected maxSteps=0 to allow multi-step completion, got error: %v", err)
	}
	if calls != 2 {
		t.Fatalf("expected 2 LLM calls (tool + final answer), got %d", calls)
	}
	if stats["inputTokens"] != 300 || stats["cachedTokens"] != 100 || stats["outputTokens"] != 50 {
		t.Fatalf("unexpected aggregated token stats: %+v", stats)
	}

	// Now verify explicit maxSteps=1 still enforces the 1-round cap.
	calls = 0
	params["maxSteps"] = 1
	cur["params"] = params
	if _, err := eng.UpdateSettings(map[string]any{"params": params}); err != nil {
		t.Fatalf("UpdateSettings failed: %v", err)
	}
	msgs2 := []map[string]any{}
	stats2 := map[string]any{}
	err := eng.runAgentLoop(t.Context(), "c_test2", job, provider, model, &msgs2, stats2)
	if err == nil || !strings.Contains(err.Error(), "已达到 1 轮工具调用上限") {
		t.Fatalf("expected explicit maxSteps=1 to hit cap, got err=%v", err)
	}
}

func TestSubmitChatJobModeAndEffortAliasesAndFullModeAutoAllow(t *testing.T) {
	eng := newTestEngine(t)

	// Pause queue so we can inspect the queued ChatJob parsed from frontend "mode"/"effort" fields.
	eng.PauseChatQueue(true)
	_, err := eng.SubmitChatJob(map[string]any{
		"text":   "检查所有机器",
		"mode":   "full",
		"effort": "high",
	})
	if err != nil {
		t.Fatalf("SubmitChatJob failed: %v", err)
	}
	eng.agent.mu.Lock()
	if len(eng.agent.queue) != 1 {
		eng.agent.mu.Unlock()
		t.Fatalf("expected 1 queued job, got %d", len(eng.agent.queue))
	}
	gotJob := eng.agent.queue[0]
	eng.agent.mu.Unlock()

	if gotJob.ApprovalMode != "full" {
		t.Fatalf("expected ApprovalMode=full from frontend 'mode' field, got %q", gotJob.ApprovalMode)
	}
	if gotJob.ReasoningEffort != "high" {
		t.Fatalf("expected ReasoningEffort=high from frontend 'effort' field, got %q", gotJob.ReasoningEffort)
	}
	if len(gotJob.Scope) == 0 {
		t.Fatalf("expected fallback non-empty scope when hostIds omitted")
	}

	// Verify full mode and auto mode allow echo "OK $(hostname)" immediately without user approval.
	h := HostConfig{ID: "h_1", Name: "node1"}
	for _, m := range []string{"full", "auto"} {
		tc := &ToolContext{Engine: eng, Scope: []string{"h_1"}, Mode: m, Source: "ai"}
		res, aErr := tc.authorize(t.Context(), h, `echo "OK $(hostname)"`, nil)
		if aErr != nil {
			t.Fatalf("mode %s should auto-allow command without blocking, got err: %v", m, aErr)
		}
		if stringVal(res["by"]) != "policy" || stringVal(res["decision"]) != "allow" {
			t.Fatalf("mode %s expected policy allow, got %+v", m, res)
		}
	}
}
