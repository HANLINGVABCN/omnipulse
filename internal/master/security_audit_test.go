package master

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/drive"
	"github.com/HANLINGVABCN/omnipulse/internal/security"
)

func genTOTPForTest(t *testing.T, secret string, now time.Time) string {
	t.Helper()
	sec := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(secret), " ", ""))
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(sec)
	if err != nil {
		t.Fatalf("decode totp secret: %v", err)
	}
	counter := uint64(now.Unix() / 30)
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], counter)
	mac := hmac.New(sha1.New, key)
	mac.Write(buf[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	bin := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	return fmt.Sprintf("%06d", bin%1000000)
}

func TestTOTPReplayBlockedAcrossStepBoundary(t *testing.T) {
	srv, _, _ := newTestMaster(t)
	if !srv.consumeTOTPCode("654321") {
		t.Fatalf("first consumption of TOTP code should succeed")
	}
	if srv.consumeTOTPCode("654321") {
		t.Fatalf("immediate replay of same TOTP code must be rejected")
	}
	// Verify internal key does not depend on 30s step bucket
	srv.usedTOTPMu.Lock()
	_, keyedByCode := srv.usedTOTP["654321"]
	srv.usedTOTPMu.Unlock()
	if !keyedByCode {
		t.Fatalf("expected usedTOTP to key directly by code so 30s boundary replays are blocked")
	}
}

func TestRecoveryCodeConcurrentSingleUseNoRace(t *testing.T) {
	srv, ts, _ := newTestMaster(t)
	totpSec, err := security.GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("GenerateTOTPSecret: %v", err)
	}
	plain, hashes, err := security.GenerateRecoveryCodes(4)
	if err != nil {
		t.Fatalf("GenerateRecoveryCodes: %v", err)
	}

	srv.rtMu.Lock()
	srv.cfg.Web.TOTPEnabled = true
	srv.cfg.Web.TOTPSecret = totpSec
	srv.cfg.Web.RecoveryHashes = hashes
	srv.rtMu.Unlock()

	// Raise login failure thresholds so guard does not interfere with concurrency assertion
	pol := srv.guard.Policy()
	pol.TOTPMaxFails = 100
	pol.LoginMaxFails = 100
	_, _ = srv.guard.UpdatePolicy(pol)

	const workers = 6
	var okCount atomic.Int32
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			body, _ := json.Marshal(map[string]string{
				"username":  "admin",
				"password":  "testpass123",
				"totp_code": plain[0],
			})
			resp, rErr := http.Post(ts.URL+"/api/login", "application/json", bytes.NewReader(body))
			if rErr != nil {
				return
			}
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				okCount.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()

	if got := okCount.Load(); got != 1 {
		t.Fatalf("expected exactly 1 concurrent recovery-code login to succeed, got %d", got)
	}
	srv.rtMu.RLock()
	remaining := len(srv.cfg.Web.RecoveryHashes)
	srv.rtMu.RUnlock()
	if remaining != len(hashes)-1 {
		t.Fatalf("expected %d remaining recovery hashes, got %d", len(hashes)-1, remaining)
	}
}

func TestStealthKnockConcurrentReplayBlocked(t *testing.T) {
	srv, ts, _ := newTestMaster(t)
	totpSec, err := security.GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("GenerateTOTPSecret: %v", err)
	}
	srv.rtMu.Lock()
	srv.cfg.Web.TOTPEnabled = true
	srv.cfg.Web.TOTPSecret = totpSec
	srv.rtMu.Unlock()

	if err := srv.saveStealthKnockConfig(StealthKnockConfig{
		Enabled:     true,
		PathSlug:    "raceknock",
		TTLHours:    24,
		MaxKeepIPs:  10,
		AllowBanned: true,
	}); err != nil {
		t.Fatalf("saveStealthKnockConfig: %v", err)
	}

	code := genTOTPForTest(t, totpSec, time.Now().UTC())
	const workers = 8
	var okCount atomic.Int32
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/raceknock/"+code+"?ip=203.0.113.55", nil)
			req.Header.Set("Accept", "application/json")
			resp, rErr := http.DefaultClient.Do(req)
			if rErr != nil {
				return
			}
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				okCount.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()

	if got := okCount.Load(); got != 1 {
		t.Fatalf("expected exactly 1 concurrent stealth-knock with same TOTP to succeed, got %d", got)
	}
}

func TestNativeSSHEngineSettingsMasksSecrets(t *testing.T) {
	_, ts, tok := newTestMaster(t)
	raw := []byte(`{"mcpEnabled":true,"providers":[{"id":"p1","name":"OpenAI","baseURL":"https://api.openai.com/v1","apiKey":"sk-super-secret-key-12345"}]}`)
	req, _ := http.NewRequest(http.MethodPut, ts.URL+"/api/ssh/settings", bytes.NewReader(raw))
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT /api/ssh/settings failed: resp=%v err=%v", resp, err)
	}
	_ = resp.Body.Close()

	getReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/ssh/settings", nil)
	getReq.Header.Set("Authorization", "Bearer "+tok)
	getResp, err := http.DefaultClient.Do(getReq)
	if err != nil || getResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/ssh/settings failed: resp=%v err=%v", getResp, err)
	}
	body, _ := io.ReadAll(getResp.Body)
	_ = getResp.Body.Close()
	if strings.Contains(string(body), "sk-super-secret-key-12345") {
		t.Fatalf("GET /api/ssh/settings leaked raw API key: %s", body)
	}
	if !strings.Contains(string(body), `"hasApiKey":true`) {
		t.Fatalf("GET /api/ssh/settings missing hasApiKey flag: %s", body)
	}
}

func TestMeshSecretAndConfigConcurrentNoRace(t *testing.T) {
	srv, _, _ := newTestMaster(t)
	srv.hub.mu.Lock()
	srv.hub.cfg.Mesh.NetworkSecret = ""
	srv.hub.mu.Unlock()
	_ = srv.store.SetKV("mesh_network_secret", "")

	const workers = 12
	secrets := make([]string, workers)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			if idx%3 == 0 {
				srv.hub.updateMeshConfigFields("10.77.0.0/16", "race-mesh", "")
			}
			secrets[idx] = srv.hub.ensureMeshSecret()
			_, _ = srv.hub.meshConfigSnapshot()
		}(i)
	}
	close(start)
	wg.Wait()

	first := secrets[0]
	if first == "" {
		t.Fatalf("expected non-empty generated mesh secret")
	}
	for i, sec := range secrets {
		if sec != first {
			t.Fatalf("split-brain mesh secret detected: worker %d got %q vs %q", i, sec, first)
		}
	}
}

func TestEmbedDriveInlineActiveContentSandboxedCSP(t *testing.T) {
	recHTML := httptest.NewRecorder()
	recHTML.Header().Set("Content-Security-Policy", embedCSP)
	applySafeDriveDownloadCSP(recHTML, "text/html; charset=utf-8")
	if got := recHTML.Header().Get("Content-Security-Policy"); !strings.Contains(got, "sandbox") {
		t.Fatalf("expected sandbox CSP for text/html, got %q", got)
	}

	recSVG := httptest.NewRecorder()
	recSVG.Header().Set("Content-Security-Policy", embedCSP)
	applySafeDriveDownloadCSP(recSVG, "image/svg+xml")
	if got := recSVG.Header().Get("Content-Security-Policy"); !strings.Contains(got, "sandbox") {
		t.Fatalf("expected sandbox CSP for image/svg+xml, got %q", got)
	}

	recPDF := httptest.NewRecorder()
	recPDF.Header().Set("Content-Security-Policy", embedCSP)
	applySafeDriveDownloadCSP(recPDF, "application/pdf")
	if got := recPDF.Header().Get("Content-Security-Policy"); strings.Contains(got, "sandbox") {
		t.Fatalf("PDF should NOT be sandboxed (breaks browser built-in viewer), got %q", got)
	}
}

func TestExternalDriveFSAndNodeDirRejectTraversal(t *testing.T) {
	srv, ts, tok := newTestMaster(t)
	drive.AllowPrivateEndpointsForTest = true
	defer func() { drive.AllowPrivateEndpointsForTest = false }()

	// 1. nodeDirCloudProvider must reject traversal paths with explicit error instead of mapping to root
	ndp := &nodeDirCloudProvider{srv: srv, nodeID: "missing-node", rootDir: "/srv/data"}
	if _, err := ndp.List(context.Background(), "../../etc"); err == nil {
		t.Fatalf("expected nodeDirCloudProvider.List to reject traversal path")
	}
	if err := ndp.Mkdir(context.Background(), "../../etc/evil"); err == nil {
		t.Fatalf("expected nodeDirCloudProvider.Mkdir to reject traversal path")
	}

	// 2. /api/drive/mounts/<id>/fs/* must reject traversal paths with HTTP 400
	cfgBytes, _ := json.Marshal(drive.CloudMountConfig{
		URL: "http://127.0.0.1:1/webdav",
	})
	rec, err := srv.store.CreateExternalDriveMount("webdav", "testdav", "http://127.0.0.1:1/webdav", srv.encryptSecret(string(cfgBytes)))
	if err != nil {
		t.Fatalf("CreateExternalDriveMount: %v", err)
	}
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/drive/mounts/"+rec.ID+"/fs/list?path=../../etc", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET fs/list: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for traversal in fs/list, got %d", resp.StatusCode)
	}

	// 3. /api/drive/shares POST must reject traversal rel_path
	shareBody, _ := json.Marshal(map[string]any{"node_id": "node-1", "rel_path": "../../etc/passwd"})
	sReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/drive/shares", bytes.NewReader(shareBody))
	sReq.Header.Set("Authorization", "Bearer "+tok)
	sReq.Header.Set("Content-Type", "application/json")
	sResp, err := http.DefaultClient.Do(sReq)
	if err != nil {
		t.Fatalf("POST /api/drive/shares: %v", err)
	}
	_ = sResp.Body.Close()
	if sResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for traversal in /api/drive/shares, got %d", sResp.StatusCode)
	}
}

func TestFirewallBlacklistValidatesCIDRAndGuardProtection(t *testing.T) {
	srv, ts, tok := newTestMaster(t)

	// Invalid CIDR must be rejected with 400
	badBody, _ := json.Marshal(map[string]any{"cidr": "not-an-ip!!", "reason": "test"})
	req1, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/firewall/blacklist", bytes.NewReader(badBody))
	req1.Header.Set("Authorization", "Bearer "+tok)
	req1.Header.Set("Content-Type", "application/json")
	resp1, err := http.DefaultClient.Do(req1)
	if err != nil {
		t.Fatalf("POST invalid cidr: %v", err)
	}
	_ = resp1.Body.Close()
	if resp1.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid CIDR, got %d", resp1.StatusCode)
	}

	// Guard-protected admin IP must be blocked from manual blacklisting
	srv.guard.ProtectAdminIP("198.51.100.42")
	protBody, _ := json.Marshal(map[string]any{"cidr": "198.51.100.42", "reason": "test"})
	req2, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/firewall/blacklist", bytes.NewReader(protBody))
	req2.Header.Set("Authorization", "Bearer "+tok)
	req2.Header.Set("Content-Type", "application/json")
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatalf("POST protected cidr: %v", err)
	}
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 when banning guard-protected IP, got %d", resp2.StatusCode)
	}
}
