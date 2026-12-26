package master

import (
	"encoding/json"
	"io"
	"net/http"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
)

func TestDeviceRoleAutoResolutionAndOfflineAlertSuppression(t *testing.T) {
	srv, ts, tok := newTestMaster(t)

	// 1. Provision a Termux node with node_role="auto" and a VPS node with node_role="server".
	for _, item := range []map[string]any{
		{"node_id": "phone-termux", "alias": "韩凌手机Termux", "node_role": "auto"},
		{"node_id": "vps-tokyo", "alias": "东京VPS", "node_role": "server"},
	} {
		code, raw := apiDo(t, ts, tok, http.MethodPost, "/api/nodes/provision", item)
		if code != http.StatusCreated {
			t.Fatalf("provision %v failed (%d): %s", item["node_id"], code, raw)
		}
	}

	// 2. Simulate first heartbeats: phone reports platform_env="termux", VPS reports "linux".
	srv.hub.IngestHeartbeat(protocol.HeartbeatPayload{
		NodeID:     "phone-termux",
		PublicIPv4: "198.51.100.10",
		SysMetrics: &protocol.SysMetrics{
			OS:          "Android Termux 0.118.1",
			Arch:        "arm64",
			PlatformEnv: "termux",
			IsRoot:      false,
			HasTun:      false,
		},
	})
	srv.hub.IngestHeartbeat(protocol.HeartbeatPayload{
		NodeID:     "vps-tokyo",
		PublicIPv4: "198.51.100.20",
		SysMetrics: &protocol.SysMetrics{
			OS:          "Ubuntu 24.04",
			Arch:        "amd64",
			PlatformEnv: "linux",
			IsRoot:      true,
			HasTun:      true,
			HasNft:      true,
		},
	})

	phone, err := srv.store.GetNodeByID(srv.cfg.TenantID, "phone-termux")
	if err != nil {
		t.Fatalf("GetNodeByID phone: %v", err)
	}
	if phone.NodeRole != protocol.NodeRoleDevice {
		t.Fatalf("expected Termux node auto-resolved to device role, got %q", phone.NodeRole)
	}
	if phone.ModuleSupport["firewall"].Supported || phone.ModuleSupport["mesh"].Supported || phone.ModuleSupport["tsubasa"].Supported {
		t.Fatalf("expected Termux firewall/mesh/tsubasa unsupported, got %+v", phone.ModuleSupport)
	}
	if !phone.ModuleSupport["shellpilot"].Supported || !phone.ModuleSupport["drive"].Supported {
		t.Fatalf("expected Termux shellpilot & drive supported")
	}
	if srv.hub.isPendingFirstTakeover("phone-termux") {
		t.Fatalf("device/Termux node must never trigger pending first-time firewall takeover")
	}

	// 3. Simulate offline timeout for both nodes (neither is connected over WS).
	srv.hub.checkOfflineNodes(-1 * time.Second)

	alerts, err := srv.store.ListAlerts(srv.cfg.TenantID, 50)
	if err != nil {
		t.Fatalf("ListAlerts: %v", err)
	}
	sawPhoneAlert := false
	sawVPSAlert := false
	for _, a := range alerts {
		if a.NodeID == "phone-termux" {
			sawPhoneAlert = true
		}
		if a.NodeID == "vps-tokyo" {
			sawVPSAlert = true
		}
	}
	if sawPhoneAlert {
		t.Fatalf("device-role node phone-termux MUST NOT trigger offline alerts")
	}
	if !sawVPSAlert {
		t.Fatalf("server-role node vps-tokyo MUST trigger offline alert")
	}

	// 4. Attempting to enable Tsubasa on Termux node MUST be rejected with HTTP 400.
	code, raw := apiDo(t, ts, tok, http.MethodPost, "/api/proxy/nodes/phone-termux/toggle", map[string]any{
		"protocol": "tsubasa",
		"enabled":  true,
		"port":     45300,
	})
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 enabling Tsubasa on Termux, got %d: %s", code, raw)
	}
}

func TestTsubasaFirewallRangeSyncAndSubscription(t *testing.T) {
	srv, ts, tok := newTestMaster(t)

	code, raw := apiDo(t, ts, tok, http.MethodPost, "/api/nodes/provision", map[string]any{
		"node_id":   "lax-vps",
		"alias":     "牛马云LAX",
		"node_role": "server",
		"capabilities": map[string]bool{
			"firewall":     true,
			"proxy_deploy": true,
			"shellpilot":   true,
		},
	})
	if code != http.StatusCreated {
		t.Fatalf("provision failed (%d): %s", code, raw)
	}
	srv.hub.IngestHeartbeat(protocol.HeartbeatPayload{
		NodeID:     "lax-vps",
		PublicIPv4: "192.255.178.90",
		SysMetrics: &protocol.SysMetrics{
			OS:          "Debian 12",
			Arch:        "amd64",
			PlatformEnv: "linux",
			IsRoot:      true,
			HasTun:      true,
			HasNft:      true,
		},
	})

	// Enable Tsubasa on UDP 45300-45307
	code, raw = apiDo(t, ts, tok, http.MethodPost, "/api/proxy/nodes/lax-vps/toggle", map[string]any{
		"protocol":    "tsubasa",
		"enabled":     true,
		"port":        45300,
		"port_end":    45307,
		"obfs_prefix": "tls",
	})
	if code != http.StatusOK {
		t.Fatalf("enable tsubasa failed (%d): %s", code, raw)
	}

	// Verify firewall policy automatically synced UDP port range 45300-45307 with Source="proxy"
	fp, err := srv.store.GetFirewallPolicy("lax-vps")
	if err != nil {
		t.Fatalf("GetFirewallPolicy: %v", err)
	}
	foundRange := false
	for _, r := range fp.PublicPorts {
		if r.Source == "proxy" && r.Proto == "udp" && r.Port == 45300 && r.PortEnd == 45307 {
			foundRange = true
			break
		}
	}
	if !foundRange {
		t.Fatalf("expected proxy firewall rule udp 45300-45307, got %+v", fp.PublicPorts)
	}

	// Verify dedicated ?format=tsubasa subscription returns tsubasa:// while ?format=clash omits it
	resp, err := http.Get(ts.URL + "/api/proxy/subscription/" + srv.subToken + "?format=tsubasa")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET tsubasa sub failed: %v", err)
	}
	tsubBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if !strings.Contains(string(tsubBody), "tsubasa://") || !strings.Contains(string(tsubBody), "@192.255.178.90:45300") {
		t.Fatalf("unexpected tsubasa subscription: %s", string(tsubBody))
	}

	respClash, err := http.Get(ts.URL + "/api/proxy/subscription/" + srv.subToken + "?format=clash")
	if err != nil || respClash.StatusCode != http.StatusOK {
		t.Fatalf("GET clash sub failed: %v", err)
	}
	clashBody, _ := io.ReadAll(respClash.Body)
	_ = respClash.Body.Close()
	if strings.Contains(string(clashBody), "tsubasa") {
		t.Fatalf("clash subscription must not include tsubasa: %s", string(clashBody))
	}

	// Disable Tsubasa -> verify UDP 45300-45307 rule is automatically removed from firewall
	code, raw = apiDo(t, ts, tok, http.MethodPost, "/api/proxy/nodes/lax-vps/toggle", map[string]any{
		"protocol": "tsubasa",
		"enabled":  false,
	})
	if code != http.StatusOK {
		t.Fatalf("disable tsubasa failed (%d): %s", code, raw)
	}
	fp2, err := srv.store.GetFirewallPolicy("lax-vps")
	if err != nil {
		t.Fatalf("GetFirewallPolicy after disable: %v", err)
	}
	for _, r := range fp2.PublicPorts {
		if r.Source == "proxy" && r.Port == 45300 {
			t.Fatalf("expected tsubasa firewall rule removed after disable, still found %+v", r)
		}
	}
}

func TestMultiPlatformInstallerScriptContent(t *testing.T) {
	_, ts, tok := newTestMaster(t)
	code, raw := apiDo(t, ts, tok, http.MethodPost, "/api/nodes/provision", map[string]any{
		"node_id":   "multi-os-test",
		"alias":     "MultiOS",
		"node_role": "auto",
	})
	if code != http.StatusCreated {
		t.Fatalf("provision failed (%d): %s", code, raw)
	}
	var prov ProvisionResult
	if err := json.Unmarshal(raw, &prov); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	resp, err := http.Get(prov.InstallURL)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("fetch installer: %v", err)
	}
	bodyBytes, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	script := string(bodyBytes)
	for _, needle := range []string{
		`omnipulse-android-${ARCH}`,
		`omnipulse-darwin-${ARCH}`,
		`omnipulse-linux-${ARCH}`,
		`TERMUX_VERSION`,
		`LaunchAgents`,
		`shasum -a 256`,
		`IS_WSL`,
	} {
		if !strings.Contains(script, needle) {
			t.Fatalf("installer script missing multi-platform marker %q", needle)
		}
	}
	if bashPath, err := exec.LookPath("bash"); err == nil {
		cmd := exec.Command(bashPath, "-n")
		cmd.Stdin = strings.NewReader(script)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("rendered install script failed bash -n: %v\n%s", err, string(out))
		}
	}
}

func TestCapabilityToggleAndLegacySitesDockerDefaults(t *testing.T) {
	// 1. Legacy JSON without sites/docker keys must default both to true
	var caps protocol.NodeCapabilities
	if err := json.Unmarshal([]byte(`{"mesh":true,"firewall":false,"proxy_deploy":true}`), &caps); err != nil {
		t.Fatalf("unmarshal legacy caps: %v", err)
	}
	if !caps.Sites || !caps.Docker || !caps.Mesh || caps.Firewall {
		t.Fatalf("unexpected legacy caps unmarshal: %+v", caps)
	}
	// Explicit false must be respected
	var caps2 protocol.NodeCapabilities
	if err := json.Unmarshal([]byte(`{"sites":false,"docker":false}`), &caps2); err != nil {
		t.Fatalf("unmarshal explicit false caps: %v", err)
	}
	if caps2.Sites || caps2.Docker {
		t.Fatalf("expected explicit sites/docker=false respected, got %+v", caps2)
	}

	// 2. Single-module capability-toggle API for supported & unsupported nodes
	srv, ts, tok := newTestMaster(t)
	code, raw := apiDo(t, ts, tok, http.MethodPost, "/api/nodes/provision", map[string]any{
		"node_id":   "tmx-drawer",
		"alias":     "TermuxDrawer",
		"node_role": "auto",
	})
	if code != http.StatusCreated {
		t.Fatalf("provision failed (%d): %s", code, raw)
	}
	srv.hub.IngestHeartbeat(protocol.HeartbeatPayload{
		NodeID:     "tmx-drawer",
		PublicIPv4: "198.51.100.44",
		SysMetrics: &protocol.SysMetrics{
			OS:          "Android Termux",
			Arch:        "arm64",
			PlatformEnv: "termux",
		},
	})

	// Enable unsupported module -> persists enabled=true AND returns supported=false + reason
	code, raw = apiDo(t, ts, tok, http.MethodPost, "/api/nodes/tmx-drawer/capability-toggle", map[string]any{
		"module":  "firewall",
		"enabled": true,
	})
	if code != http.StatusOK {
		t.Fatalf("toggle firewall on failed (%d): %s", code, raw)
	}
	var res map[string]any
	_ = json.Unmarshal(raw, &res)
	if res["enabled"] != true || res["supported"] != false || strings.TrimSpace(res["reason"].(string)) == "" {
		t.Fatalf("expected enabled=true, supported=false with reason, got %s", string(raw))
	}

	// Disable unsupported module -> cleanly turns back off
	code, raw = apiDo(t, ts, tok, http.MethodPost, "/api/nodes/tmx-drawer/capability-toggle", map[string]any{
		"module":  "firewall",
		"enabled": false,
	})
	if code != http.StatusOK {
		t.Fatalf("toggle firewall off failed (%d): %s", code, raw)
	}
	n, err := srv.store.GetNodeByID(srv.cfg.TenantID, "tmx-drawer")
	if err != nil || n.Capabilities.Firewall {
		t.Fatalf("expected firewall cap disabled after toggle off, got %+v err=%v", n, err)
	}
}
