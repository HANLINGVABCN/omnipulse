package master

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
)

func TestShellPilotCapabilityPrivilegeTier(t *testing.T) {
	srv, ts, tok := newTestMaster(t)

	// 1. Protected node with ONLY IPCare + ShellPilot (no mesh/firewall/drive/proxy)
	// must be provisioned as "managed" so root/sudo installs do not drop to the locked
	// `omnipulse` user (ProtectHome=yes) and break automatic authorized_keys injection.
	code, raw := apiDo(t, ts, tok, http.MethodPost, "/api/nodes/provision", map[string]any{
		"node_id":        "wsl-ssh-only",
		"alias":          "Local-WSL",
		"protected_lock": true,
		"capabilities": map[string]bool{
			"mesh":         false,
			"firewall":     false,
			"drive":        false,
			"ip_care":      true,
			"proxy_deploy": false,
			"shellpilot":   true,
		},
	})
	if code != http.StatusCreated {
		t.Fatalf("provision failed (%d): %s", code, raw)
	}
	var prov ProvisionResult
	if err := json.Unmarshal(raw, &prov); err != nil {
		t.Fatalf("unmarshal provision: %v", err)
	}
	if prov.PrivilegeTier != "managed" {
		t.Fatalf("expected PrivilegeTier=managed when shellpilot=true, got %q", prov.PrivilegeTier)
	}
	resp, err := http.Get(prov.InstallURL)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("fetch install script failed: %v", err)
	}
	scriptBytes, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if !strings.Contains(string(scriptBytes), `PRIV_TIER="managed"`) {
		t.Fatalf("expected PRIV_TIER=\"managed\" in install script")
	}
	if !strings.Contains(string(scriptBytes), "nftables") || !strings.Contains(string(scriptBytes), "command -v nft") {
		t.Fatalf("expected managed install script to include automatic nftables dependency check/install")
	}

	// 2. Pure IPCare/probe node without ShellPilot or other managed caps stays "nonroot".
	code, raw = apiDo(t, ts, tok, http.MethodPost, "/api/nodes/provision", map[string]any{
		"node_id":        "probe-only-node",
		"alias":          "Probe-Only",
		"protected_lock": true,
		"capabilities": map[string]bool{
			"mesh":         false,
			"firewall":     false,
			"drive":        false,
			"ip_care":      true,
			"proxy_deploy": false,
			"shellpilot":   false,
		},
	})
	if code != http.StatusCreated {
		t.Fatalf("provision probe-only failed (%d): %s", code, raw)
	}
	var provNonRoot ProvisionResult
	if err := json.Unmarshal(raw, &provNonRoot); err != nil {
		t.Fatalf("unmarshal probe-only provision: %v", err)
	}
	if provNonRoot.PrivilegeTier != "nonroot" {
		t.Fatalf("expected PrivilegeTier=nonroot when only ip_care=true, got %q", provNonRoot.PrivilegeTier)
	}
	resp2, err := http.Get(provNonRoot.InstallURL)
	if err != nil || resp2.StatusCode != http.StatusOK {
		t.Fatalf("fetch probe-only install script failed: %v", err)
	}
	scriptBytes2, _ := io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	if !strings.Contains(string(scriptBytes2), `PRIV_TIER="nonroot"`) {
		t.Fatalf("expected PRIV_TIER=\"nonroot\" in probe-only install script")
	}

	// 3. Enabling ShellPilot later via capabilities API upgrades stored privilege_tier to "managed".
	code, raw = apiDo(t, ts, tok, http.MethodPut, "/api/nodes/probe-only-node/capabilities", map[string]any{
		"capabilities": map[string]bool{
			"mesh":         false,
			"firewall":     false,
			"drive":        false,
			"ip_care":      true,
			"proxy_deploy": false,
			"shellpilot":   true,
		},
	})
	if code != http.StatusOK {
		t.Fatalf("update capabilities failed (%d): %s", code, raw)
	}
	updated, err := srv.store.GetNodeByID(srv.cfg.TenantID, "probe-only-node")
	if err != nil {
		t.Fatalf("GetNodeByID: %v", err)
	}
	if updated.PrivilegeTier != "managed" {
		t.Fatalf("expected updated PrivilegeTier=managed after enabling shellpilot, got %q", updated.PrivilegeTier)
	}

	// 4. Legacy node stored with privilege_tier="nonroot" + shellpilot=true still gets PRIV_TIER="managed" on install script fetch.
	legacyToken := "99a27dfe6d397733a1759d834771c691b7e5da3f0865ef1e"
	if err := srv.store.ProvisionNode(srv.cfg.TenantID, "legacy-sp-node", "agent", "Legacy-SP", nil, "secret-legacy", hashInstallToken(legacyToken), time.Now().UTC().Add(30*time.Minute), nil); err != nil {
		t.Fatalf("ProvisionNode legacy: %v", err)
	}
	if err := srv.store.SetNodeCapabilities(srv.cfg.TenantID, "legacy-sp-node", protocol.NodeCapabilities{IPCare: true, ShellPilot: true}, true, "nonroot", 0, ""); err != nil {
		t.Fatalf("SetNodeCapabilities legacy: %v", err)
	}
	resp3, err := http.Get(ts.URL + "/install/" + legacyToken)
	if err != nil || resp3.StatusCode != http.StatusOK {
		t.Fatalf("fetch legacy install script failed: %v", err)
	}
	scriptBytes3, _ := io.ReadAll(resp3.Body)
	_ = resp3.Body.Close()
	if !strings.Contains(string(scriptBytes3), `PRIV_TIER="managed"`) {
		t.Fatalf("expected legacy shellpilot node install script to upgrade to PRIV_TIER=\"managed\"")
	}
}
