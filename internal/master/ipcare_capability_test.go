package master

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/config"
	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
	"github.com/HANLINGVABCN/omnipulse/internal/storage"
)

func TestIPCareCapabilityLifecycleAndScopeIsolation(t *testing.T) {
	srv, ts, tok := newTestMaster(t)

	// 1. Deploy an agent node with ip_care=false (even though region_id is supplied by the UI form)
	code, raw := apiDo(t, ts, tok, http.MethodPost, "/api/nodes/provision", map[string]any{
		"node_id":   "tamago-hk",
		"node_type": "agent",
		"alias":     "tamago香港",
		"region_id": "HK-Hong_Kong",
		"ssh_port":  37756,
		"ssh_user":  "root",
		"capabilities": map[string]bool{
			"mesh":         false,
			"firewall":     true,
			"drive":        true,
			"ip_care":      false,
			"proxy_deploy": true,
			"shellpilot":   true,
		},
	})
	if code != http.StatusCreated {
		t.Fatalf("provision tamago-hk failed (%d): %s", code, raw)
	}

	// Verify ZERO IP Care profiles were created for tamago-hk
	tamago, err := srv.store.GetNodeByID(srv.cfg.TenantID, "tamago-hk")
	if err != nil {
		t.Fatalf("GetNodeByID tamago-hk: %v", err)
	}
	if tamago.IsIPCareEnabled() {
		t.Fatalf("expected tamago-hk IsIPCareEnabled=false, got true")
	}
	if len(tamago.DesiredProfiles) != 0 {
		t.Fatalf("expected 0 desired profiles when ip_care=false, got %d", len(tamago.DesiredProfiles))
	}

	// 2. Deploy a second agent node with ip_care=true and a pure proxy node
	code, raw = apiDo(t, ts, tok, http.MethodPost, "/api/nodes/provision", map[string]any{
		"node_id":   "oracle-jp",
		"node_type": "agent",
		"alias":     "oracle-amd2",
		"region_id": "JP-Tokyo",
		"capabilities": map[string]bool{
			"ip_care":    true,
			"shellpilot": true,
		},
	})
	if code != http.StatusCreated {
		t.Fatalf("provision oracle-jp failed (%d): %s", code, raw)
	}
	code, raw = apiDo(t, ts, tok, http.MethodPost, "/api/nodes/provision", map[string]any{
		"node_id":   "proxy-tw",
		"node_type": "proxy",
		"alias":     "台湾家宽代理",
		"region_id": "TW-Taipei",
	})
	if code != http.StatusCreated {
		t.Fatalf("provision proxy-tw failed (%d): %s", code, raw)
	}

	// 3. Simulate stale agent heartbeat + probe result from tamago-hk (as if upgraded from old master):
	// Master must strip hb.Profiles and ignore ProbeResult when ip_care=false.
	srv.hub.IngestHeartbeat(protocol.HeartbeatPayload{
		NodeID:       "tamago-hk",
		NodeAlias:    "tamago香港",
		AgentVersion: "1.0.65",
		Profiles: []protocol.ProfileStatus{{
			ProfileID:  "default-v4",
			Name:       "默认出口",
			CurrentIP:  "112.119.58.117",
			RegionCode: "HK",
			State:      "MONITOR_ONLY",
		}},
	})
	srv.hub.IngestProbeResult(protocol.ProbeResultPayload{
		NodeID:       "tamago-hk",
		ProfileID:    "default-v4",
		PublicIP:     "112.119.58.117",
		GoogleRegion: "CN",
		RiskScore:    85,
		CheckedAt:    time.Now().UTC(),
	})

	// Simulate active heartbeat for oracle-jp
	srv.hub.IngestHeartbeat(protocol.HeartbeatPayload{
		NodeID:       "oracle-jp",
		NodeAlias:    "oracle-amd2",
		AgentVersion: "1.0.65",
		Profiles: []protocol.ProfileStatus{{
			ProfileID:          "default-v4",
			Name:               "默认出口",
			CurrentIP:          "161.33.184.149",
			RegionCode:         "JP",
			State:              "HEALTHY",
			MaintenanceEnabled: true,
			MaintenanceMode:    "adaptive",
		}},
	})

	// tamago-hk must still have 0 runtime profiles
	tamago, _ = srv.store.GetNodeByID(srv.cfg.TenantID, "tamago-hk")
	if len(tamago.Profiles) != 0 {
		t.Fatalf("expected 0 runtime profiles on tamago-hk after stale heartbeat/probe, got %d", len(tamago.Profiles))
	}

	// 4. Verify scope=ipcare isolation on /api/nodes, /api/overview, and /api/export
	code, raw = apiDo(t, ts, tok, http.MethodGet, "/api/nodes", nil)
	if code != http.StatusOK {
		t.Fatalf("GET /api/nodes failed (%d): %s", code, raw)
	}
	var allNodes []storage.NodeRecord
	_ = json.Unmarshal([]byte(raw), &allNodes)
	if len(allNodes) != 3 {
		t.Fatalf("expected 3 total nodes in /api/nodes, got %d", len(allNodes))
	}

	code, raw = apiDo(t, ts, tok, http.MethodGet, "/api/nodes?scope=ipcare", nil)
	if code != http.StatusOK {
		t.Fatalf("GET /api/nodes?scope=ipcare failed (%d): %s", code, raw)
	}
	var ipNodes []storage.NodeRecord
	_ = json.Unmarshal([]byte(raw), &ipNodes)
	if len(ipNodes) != 2 {
		t.Fatalf("expected 2 nodes in /api/nodes?scope=ipcare (oracle-jp + proxy-tw), got %d", len(ipNodes))
	}
	for _, n := range ipNodes {
		if n.ID == "tamago-hk" {
			t.Fatalf("tamago-hk must NOT appear in /api/nodes?scope=ipcare")
		}
	}

	code, raw = apiDo(t, ts, tok, http.MethodGet, "/api/overview", nil)
	var ovAll map[string]any
	_ = json.Unmarshal([]byte(raw), &ovAll)
	if int(ovAll["nodes_total"].(float64)) != 3 {
		t.Fatalf("expected global /api/overview nodes_total=3, got %v", ovAll["nodes_total"])
	}

	code, raw = apiDo(t, ts, tok, http.MethodGet, "/api/overview?scope=ipcare", nil)
	var ovIP map[string]any
	_ = json.Unmarshal([]byte(raw), &ovIP)
	if int(ovIP["nodes_total"].(float64)) != 2 || int(ovIP["nodes_online"].(float64)) != 1 || int(ovIP["profiles_total"].(float64)) != 1 {
		t.Fatalf("unexpected /api/overview?scope=ipcare: %v", ovIP)
	}

	code, raw = apiDo(t, ts, tok, http.MethodGet, "/api/export?format=json&scope=ipcare", nil)
	if code != http.StatusOK || strings.Contains(string(raw), "tamago-hk") {
		t.Fatalf("expected /api/export?scope=ipcare to exclude tamago-hk, got code=%d body=%s", code, raw)
	}

	// 5. Enroll tamago-hk into IP Care via PUT /api/nodes/tamago-hk/ipcare without clobbering other caps or SSH settings!
	code, raw = apiDo(t, ts, tok, http.MethodPut, "/api/nodes/tamago-hk/ipcare", map[string]any{
		"enabled":   true,
		"region_id": "HK-Hong_Kong",
		"features": map[string]bool{
			"google_remediation": true,
			"ip_maintenance":     false,
			"scheduled_probe":    true,
			"dns_check":          true,
			"watch_ip_change":    false,
		},
	})
	if code != http.StatusOK {
		t.Fatalf("enroll tamago-hk into ipcare failed (%d): %s", code, raw)
	}
	tamago, _ = srv.store.GetNodeByID(srv.cfg.TenantID, "tamago-hk")
	if !tamago.IsIPCareEnabled() {
		t.Fatalf("expected tamago-hk IsIPCareEnabled=true after enroll")
	}
	if !tamago.Capabilities.Firewall || !tamago.Capabilities.Drive || !tamago.Capabilities.ProxyDeploy || !tamago.Capabilities.ShellPilot {
		t.Fatalf("other capabilities must be preserved after ipcare enroll: %+v", tamago.Capabilities)
	}
	if tamago.SSHPort != 37756 || tamago.SSHUser != "root" {
		t.Fatalf("SSH meta must be preserved after ipcare enroll: port=%d user=%q", tamago.SSHPort, tamago.SSHUser)
	}
	if len(tamago.DesiredProfiles) != 1 || tamago.DesiredProfiles[0].Region.ID != "HK-Hong_Kong" {
		t.Fatalf("expected 1 HK-Hong_Kong profile after enroll, got %+v", tamago.DesiredProfiles)
	}
	if !tamago.DesiredProfiles[0].Maintenance.GoogleRemediationEnabled() || tamago.DesiredProfiles[0].Maintenance.IPMaintenanceEnabled() {
		t.Fatalf("expected feature toggles to apply on enroll: %+v", tamago.DesiredProfiles[0].Maintenance)
	}

	// 6. Safely remove oracle-jp from IP Care (must NOT delete node or touch ShellPilot/other caps!)
	code, raw = apiDo(t, ts, tok, http.MethodPut, "/api/nodes/oracle-jp/ipcare", map[string]any{
		"enabled": false,
	})
	if code != http.StatusOK {
		t.Fatalf("remove oracle-jp from ipcare failed (%d): %s", code, raw)
	}
	oracle, err := srv.store.GetNodeByID(srv.cfg.TenantID, "oracle-jp")
	if err != nil {
		t.Fatalf("oracle-jp must NOT be deleted when removed from ipcare: %v", err)
	}
	if oracle.IsIPCareEnabled() {
		t.Fatalf("expected oracle-jp IsIPCareEnabled=false after removal")
	}
	if !oracle.Capabilities.ShellPilot {
		t.Fatalf("expected oracle-jp ShellPilot capability preserved after ipcare removal")
	}
	if len(oracle.Profiles) != 0 {
		t.Fatalf("expected oracle-jp runtime profiles cleared after ipcare removal, got %d", len(oracle.Profiles))
	}

	// 7. Pure proxy node cannot be removed via /ipcare (must delete proxy node instead)
	code, _ = apiDo(t, ts, tok, http.MethodPut, "/api/nodes/proxy-tw/ipcare", map[string]any{
		"enabled": false,
	})
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 when disabling ipcare on proxy node, got %d", code)
	}

	// 8. Legacy node (created via ProvisionNode directly with capabilities_json='{}') defaults to IsIPCareEnabled=true
	if _, err := srv.ProvisionNode("legacy-node", "agent", "老节点", nil, "US-CA-Los_Angeles", "adaptive", "", nil, []config.ProfileConfig{config.DefaultInitialProfile("US-CA-Los_Angeles", "adaptive")}, ""); err != nil {
		t.Fatalf("ProvisionNode legacy-node: %v", err)
	}
	legacy, err := srv.store.GetNodeByID(srv.cfg.TenantID, "legacy-node")
	if err != nil || !legacy.IsIPCareEnabled() {
		t.Fatalf("expected legacy node with empty capabilities_json to default to IsIPCareEnabled=true, err=%v node=%+v", err, legacy)
	}
}
