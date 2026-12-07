package master

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
	"github.com/HANLINGVABCN/omnipulse/internal/storage"
)

func doAuthJSON(t *testing.T, method, url, tok string, body any) (int, map[string]any) {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	req, err := http.NewRequest(method, url, &buf)
	if err != nil {
		t.Fatalf("new req: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do req %s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func TestBidirectionalSecurityFirewallSync(t *testing.T) {
	srv, ts, tok := newTestMaster(t)

	// 1. Website Security whitelist -> Firewall global whitelist
	code, res := doAuthJSON(t, "POST", ts.URL+"/api/security/whitelist", tok, map[string]any{
		"cidr": "45.33.32.10", "remark": "from-sec",
	})
	if code != http.StatusCreated {
		t.Fatalf("sec wl add failed: %d %v", code, res)
	}
	fwWL, _ := srv.store.ListFirewallWhitelist("")
	found := false
	for _, w := range fwWL {
		if w.Scope == "global" && w.CIDR == "45.33.32.10" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected 45.33.32.10 in firewall global whitelist, got %+v", fwWL)
	}

	// Remove from Website Security -> removed from Firewall
	entry := res["entry"].(map[string]any)
	wlID := int64(entry["id"].(float64))
	code, _ = doAuthJSON(t, "DELETE", ts.URL+"/api/security/whitelist/"+itoa64(wlID), tok, nil)
	if code != http.StatusOK {
		t.Fatalf("sec wl del failed: %d", code)
	}
	fwWL, _ = srv.store.ListFirewallWhitelist("")
	for _, w := range fwWL {
		if w.Scope == "global" && w.CIDR == "45.33.32.10" {
			t.Fatalf("expected 45.33.32.10 removed from firewall whitelist")
		}
	}

	// 2. Firewall global whitelist -> Website Security whitelist
	code, res = doAuthJSON(t, "POST", ts.URL+"/api/firewall/whitelist", tok, map[string]any{
		"scope": "global", "cidr": "45.33.32.11", "remark": "from-fw", "is_protected": true,
	})
	if code != http.StatusOK && code != http.StatusCreated {
		t.Fatalf("fw wl add failed: %d %v", code, res)
	}
	if !srv.guard.IsWhitelisted("45.33.32.11") {
		t.Fatalf("expected 45.33.32.11 whitelisted in AccessGuard")
	}
	var fwID int64
	for _, w := range func() []storage.FirewallWhitelistRecord { x, _ := srv.store.ListFirewallWhitelist(""); return x }() {
		if w.Scope == "global" && w.CIDR == "45.33.32.11" { fwID = w.ID }
	}
	if fwID == 0 { t.Fatalf("could not find added firewall whitelist id") }
	code, _ = doAuthJSON(t, "DELETE", ts.URL+"/api/firewall/whitelist?id="+itoa64(fwID), tok, nil)
	if code != http.StatusOK {
		t.Fatalf("fw wl del failed: %d", code)
	}
	if srv.guard.IsWhitelisted("45.33.32.11") {
		t.Fatalf("expected 45.33.32.11 removed from AccessGuard whitelist")
	}
}

func itoa64(v int64) string {
	if v == 0 {
		return "0"
	}
	var b [24]byte
	i := len(b)
	for v > 0 {
		i--
		b[i] = byte('0' + v%10)
		v /= 10
	}
	return string(b[i:])
}

func TestBidirectionalBlacklistSyncAndOTAStatus(t *testing.T) {
	srv, ts, tok := newTestMaster(t)

	// 1. Website Security manual IP ban -> Firewall global blacklist
	code, res := doAuthJSON(t, "POST", ts.URL+"/api/security/bans", tok, map[string]any{
		"kind": "ip", "value": "45.33.32.55", "duration_minutes": 0, "reason": "sec-ban-test",
	})
	if code != http.StatusCreated {
		t.Fatalf("sec ban failed: %d %v", code, res)
	}
	fwBL, _, _ := srv.store.ListFirewallBlacklist(true)
	hasBL := false
	for _, b := range fwBL {
		if b.CIDR == "45.33.32.55" {
			hasBL = true
		}
	}
	if !hasBL {
		t.Fatalf("expected 45.33.32.55 in firewall blacklist")
	}

	// Unban from Website Security -> removed from Firewall blacklist
	ban := res["ban"].(map[string]any)
	banID := int64(ban["id"].(float64))
	code, _ = doAuthJSON(t, "DELETE", ts.URL+"/api/security/bans/"+itoa64(banID), tok, nil)
	if code != http.StatusOK {
		t.Fatalf("sec unban failed: %d", code)
	}
	fwBL, _, _ = srv.store.ListFirewallBlacklist(true)
	for _, b := range fwBL {
		if b.CIDR == "45.33.32.55" {
			t.Fatalf("expected 45.33.32.55 removed from firewall blacklist")
		}
	}

	// 2. Firewall blacklist add -> Website Security ban
	code, res = doAuthJSON(t, "POST", ts.URL+"/api/firewall/blacklist", tok, map[string]any{
		"cidr": "45.33.32.88", "ttl_hours": 0, "reason": "fw-ban-test",
	})
	if code != http.StatusOK && code != http.StatusCreated {
		t.Fatalf("fw bl add failed: %d %v", code, res)
	}
	if !hasGuardBan(srv, "45.33.32.88") {
		t.Fatalf("expected 45.33.32.88 banned in AccessGuard")
	}
	code, _ = doAuthJSON(t, "DELETE", ts.URL+"/api/firewall/blacklist?cidr=45.33.32.88", tok, nil)
	if code != http.StatusOK {
		t.Fatalf("fw bl del failed: %d", code)
	}
	if hasGuardBan(srv, "45.33.32.88") {
		t.Fatalf("expected 45.33.32.88 unbanned in AccessGuard")
	}

	// 3. OTA status detects outdated online agent by binary SHA256 mismatch
	relPath := filepath.Join(srv.cfg.ReleasesDir, "omnipulse-linux-amd64")
	relBytes := []byte("fake-new-omnipulse-binary-payload")
	if err := os.WriteFile(relPath, relBytes, 0o755); err != nil {
		t.Fatalf("write release bin: %v", err)
	}
	sum := sha256.Sum256(relBytes)
	relSHA := hex.EncodeToString(sum[:])

	_ = srv.store.ProvisionNode(srv.cfg.TenantID, "node-ota-1", "agent", "OTA-Box", nil, "sec", "th", time.Now().Add(time.Hour), nil)
	_ = srv.store.SetNodeStatus(srv.cfg.TenantID, "node-ota-1", "online")
	srv.hub.ingestHubHeartbeat(&storage.NodeRecord{ID: "node-ota-1"}, protocol.HeartbeatPayload{
		NodeID: "node-ota-1", AgentVersion: srv.BuildVersion(), BinarySHA256: "0000000000000000", Arch: "amd64",
	})
	code, ota := doAuthJSON(t, "GET", ts.URL+"/api/ota/status", tok, nil)
	if code != http.StatusOK {
		t.Fatalf("ota status failed: %d", code)
	}
	if int(ota["outdated_count"].(float64)) != 1 {
		t.Fatalf("expected outdated_count=1, got %v", ota)
	}

	// Matching binary SHA256 clears update_available
	srv.hub.ingestHubHeartbeat(&storage.NodeRecord{ID: "node-ota-1"}, protocol.HeartbeatPayload{
		NodeID: "node-ota-1", AgentVersion: srv.BuildVersion(), BinarySHA256: relSHA, Arch: "amd64",
	})
	code, ota = doAuthJSON(t, "GET", ts.URL+"/api/ota/status", tok, nil)
	if code != http.StatusOK || int(ota["outdated_count"].(float64)) != 0 {
		t.Fatalf("expected outdated_count=0 after matching sha, got code=%d ota=%v", code, ota)
	}
}

func hasGuardBan(srv *Server, val string) bool {
	for _, b := range srv.guard.ActiveBans() {
		if b.Kind == "ip" && b.Value == val { return true }
	}
	return false
}
