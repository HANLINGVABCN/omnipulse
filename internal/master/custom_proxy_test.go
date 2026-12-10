package master

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
	"github.com/HANLINGVABCN/omnipulse/internal/proxydeploy"
	"gopkg.in/yaml.v3"
)

func TestProxyPortConflictDetectionAndCustomProxySubsFlow(t *testing.T) {
	srv, _, tok := newTestMaster(t)

	// Register a test VPS node with sing-box installed
	if err := srv.store.ProvisionNode(srv.cfg.TenantID, "vps-custom-1", "agent", "Tokyo-Node", nil, "sec-custom-1", "", time.Time{}, nil); err != nil {
		t.Fatalf("ProvisionNode: %v", err)
	}
	if err := srv.store.UpsertHeartbeat(srv.cfg.TenantID, protocol.HeartbeatPayload{
		NodeID:     "vps-custom-1",
		PublicIPv4: "203.0.113.55",
		SysMetrics: &protocol.SysMetrics{
			HasSingBox: true,
			IsRoot:     true,
		},
	}, time.Now().UTC()); err != nil {
		t.Fatalf("UpsertHeartbeat: %v", err)
	}

	// Enable VLESS Reality on TCP port 24433
	toggleBody, _ := json.Marshal(map[string]any{
		"protocol": "vless_reality",
		"enabled":  true,
		"port":     24433,
	})
	tReq := httptest.NewRequest(http.MethodPost, "/api/proxy/nodes/vps-custom-1/toggle", bytes.NewReader(toggleBody))
	tReq.Header.Set("Authorization", "Bearer "+tok)
	tRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(tRec, tReq)
	if tRec.Code != http.StatusOK {
		t.Fatalf("enable vless_reality failed: %d %s", tRec.Code, tRec.Body.String())
	}

	// 1. Check port conflict: Trojan (TCP) on 24433 MUST report occupied_by_proxy=true with vless_reality
	chkReq := httptest.NewRequest(http.MethodGet, "/api/proxy/nodes/vps-custom-1/check-port?port=24433&proto=tcp&exclude_proto=trojan", nil)
	chkReq.Header.Set("Authorization", "Bearer "+tok)
	chkRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(chkRec, chkReq)
	if chkRec.Code != http.StatusOK {
		t.Fatalf("check-port failed: %d %s", chkRec.Code, chkRec.Body.String())
	}
	var chkResp struct {
		InUse                bool   `json:"in_use"`
		OccupiedByProxy      bool   `json:"occupied_by_proxy"`
		OccupiedProtocol     string `json:"occupied_protocol"`
		OccupiedProtocolName string `json:"occupied_protocol_name"`
		OccupiedPort         int    `json:"occupied_port"`
	}
	_ = json.Unmarshal(chkRec.Body.Bytes(), &chkResp)
	if !chkResp.InUse || !chkResp.OccupiedByProxy || chkResp.OccupiedProtocol != "vless_reality" || chkResp.OccupiedPort != 24433 {
		t.Fatalf("expected occupied_by_proxy=vless_reality:24433, got %+v", chkResp)
	}

	// 1b. Check non-overlapping UDP (Hysteria2) on 24433 -> NOT occupied by TCP vless_reality
	chkUDPReq := httptest.NewRequest(http.MethodGet, "/api/proxy/nodes/vps-custom-1/check-port?port=24433&proto=udp&exclude_proto=hysteria2", nil)
	chkUDPReq.Header.Set("Authorization", "Bearer "+tok)
	chkUDPRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(chkUDPRec, chkUDPReq)
	var chkUDPResp struct {
		OccupiedByProxy bool `json:"occupied_by_proxy"`
	}
	_ = json.Unmarshal(chkUDPRec.Body.Bytes(), &chkUDPResp)
	if chkUDPResp.OccupiedByProxy {
		t.Fatalf("UDP hysteria2 must not conflict with TCP vless_reality on port 24433")
	}

	// 2. Fetch custom overview -> verify project_nodes and sing-box tester_nodes
	ovReq := httptest.NewRequest(http.MethodGet, "/api/proxy/custom/overview", nil)
	ovReq.Header.Set("Authorization", "Bearer "+tok)
	ovRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(ovRec, ovReq)
	if ovRec.Code != http.StatusOK {
		t.Fatalf("custom overview failed: %d %s", ovRec.Code, ovRec.Body.String())
	}
	var ovResp struct {
		ProjectNodes []projectProxyNodeView `json:"project_nodes"`
		TesterNodes  []testerNodeView       `json:"tester_nodes"`
	}
	_ = json.Unmarshal(ovRec.Body.Bytes(), &ovResp)
	if len(ovResp.ProjectNodes) != 1 || ovResp.ProjectNodes[0].Port != 24433 {
		t.Fatalf("expected 1 project node on 24433, got %+v", ovResp.ProjectNodes)
	}
	if len(ovResp.TesterNodes) != 1 || ovResp.TesterNodes[0].NodeID != "vps-custom-1" {
		t.Fatalf("expected 1 sing-box tester node, got %+v", ovResp.TesterNodes)
	}

	// 3. Scan pasted config containing 1 duplicate of the project node + 1 new socks5 landing node
	projURI := ovResp.ProjectNodes[0].ShareURI
	pasteRaw := projURI + "\nsocks5://alice:bob@198.51.100.99:1080#Home-Resi\n"
	scanBody, _ := json.Marshal(map[string]any{"raw": pasteRaw})
	scanReq := httptest.NewRequest(http.MethodPost, "/api/proxy/custom/import/scan", bytes.NewReader(scanBody))
	scanReq.Header.Set("Authorization", "Bearer "+tok)
	scanRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(scanRec, scanReq)
	if scanRec.Code != http.StatusOK {
		t.Fatalf("import scan failed: %d %s", scanRec.Code, scanRec.Body.String())
	}
	var scanResp struct {
		OK       bool                      `json:"ok"`
		NewCount int                       `json:"new_count"`
		DupCount int                       `json:"dup_count"`
		Items    []proxydeploy.CustomEntry `json:"items"`
	}
	_ = json.Unmarshal(scanRec.Body.Bytes(), &scanResp)
	if !scanResp.OK || scanResp.NewCount != 1 || scanResp.DupCount != 1 {
		t.Fatalf("expected 1 new + 1 project duplicate, got %+v", scanResp)
	}
	if !scanResp.Items[0].Duplicate || scanResp.Items[0].DupSource != "project" {
		t.Fatalf("expected item 0 marked duplicate of project node, got %+v", scanResp.Items[0])
	}

	// 4. Import with skip_duplicates=true -> imports only Home-Resi
	impBody, _ := json.Marshal(map[string]any{
		"items":           scanResp.Items,
		"skip_duplicates": true,
	})
	impReq := httptest.NewRequest(http.MethodPost, "/api/proxy/custom/nodes", bytes.NewReader(impBody))
	impReq.Header.Set("Authorization", "Bearer "+tok)
	impRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(impRec, impReq)
	if impRec.Code != http.StatusOK {
		t.Fatalf("import nodes failed: %d %s", impRec.Code, impRec.Body.String())
	}
	var impResp struct {
		Imported int                   `json:"imported"`
		Skipped  int                   `json:"skipped"`
		Items    []customProxyNodeView `json:"items"`
	}
	_ = json.Unmarshal(impRec.Body.Bytes(), &impResp)
	if impResp.Imported != 1 || impResp.Skipped != 1 || len(impResp.Items) != 1 {
		t.Fatalf("expected imported=1 skipped=1, got %+v", impResp)
	}

	// 5. Create custom subscription with 1 single node + 1 chain (Tokyo-Node -> Home-Resi)
	projHop := ovResp.ProjectNodes[0].Hops[0]
	resiHop := impResp.Items[0].Hops[0]
	createSubBody, _ := json.Marshal(map[string]any{
		"name": "主力链式订阅",
		"items": []proxydeploy.CustomEntry{
			{Name: "Tokyo直连", Kind: "single", Hops: []proxydeploy.CustomHop{projHop}},
			{Name: "Tokyo → Home", Kind: "chain", Hops: []proxydeploy.CustomHop{projHop, resiHop}},
		},
	})
	csReq := httptest.NewRequest(http.MethodPost, "/api/proxy/custom/subs", bytes.NewReader(createSubBody))
	csReq.Header.Set("Authorization", "Bearer "+tok)
	csRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(csRec, csReq)
	if csRec.Code != http.StatusOK {
		t.Fatalf("create custom sub failed: %d %s", csRec.Code, csRec.Body.String())
	}
	var csResp struct {
		Sub customProxySubView `json:"sub"`
	}
	_ = json.Unmarshal(csRec.Body.Bytes(), &csResp)
	clashURL := csResp.Sub.URLs["clash"]
	if clashURL == "" {
		t.Fatalf("expected non-empty clash URL in %+v", csResp.Sub)
	}

	// 6. Change project node port to 35555 -> verify public custom Clash sub auto-resolves new live port!
	updPortBody, _ := json.Marshal(map[string]any{"protocol": "vless_reality", "enabled": true, "port": 35555})
	upReq := httptest.NewRequest(http.MethodPost, "/api/proxy/nodes/vps-custom-1/toggle", bytes.NewReader(updPortBody))
	upReq.Header.Set("Authorization", "Bearer "+tok)
	upRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(upRec, upReq)
	if upRec.Code != http.StatusOK {
		t.Fatalf("update project port failed: %d", upRec.Code)
	}

	pubPath := clashURL[strings.Index(clashURL, "/api/proxy/custom-sub/"):]
	pubReq := httptest.NewRequest(http.MethodGet, pubPath, nil)
	pubRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(pubRec, pubReq)
	if pubRec.Code != http.StatusOK {
		t.Fatalf("fetch custom clash sub failed: %d %s", pubRec.Code, pubRec.Body.String())
	}
	var doc struct {
		Proxies []map[string]any `yaml:"proxies"`
	}
	if err := yaml.Unmarshal(pubRec.Body.Bytes(), &doc); err != nil {
		t.Fatalf("invalid clash yaml: %v\n%s", err, pubRec.Body.String())
	}
	foundLivePort := false
	foundChainDialer := false
	for _, p := range doc.Proxies {
		if p["name"] == "Tokyo直连" && p["port"] == 35555 {
			foundLivePort = true
		}
		if p["name"] == "Tokyo → Home" && p["dialer-proxy"] == "Tokyo直连" {
			foundChainDialer = true
		}
	}
	if !foundLivePort || !foundChainDialer {
		t.Fatalf("expected live updated port 35555 and chain dialer-proxy, got YAML:\n%s", pubRec.Body.String())
	}

	// 7. Outbound-SNAT IPv4 + reachable IPv6 node (Azure IPv6-only scenario) must automatically select PublicIPv6
	origDial := meshDialProbe
	defer func() {
		meshDialProbe = origDial
		InvalidateMeshEndpointProbe("")
	}()
	InvalidateMeshEndpointProbe("")
	meshDialProbe = func(host string, port int) bool {
		return host == "2001:db8:400::88" && port == 443
	}
	if err := srv.store.ProvisionNode(srv.cfg.TenantID, "vps-v6-only", "agent", "Azure-V6", nil, "sec-v6", "", time.Time{}, nil); err != nil {
		t.Fatalf("ProvisionNode v6: %v", err)
	}
	if err := srv.store.UpsertHeartbeat(srv.cfg.TenantID, protocol.HeartbeatPayload{
		NodeID:     "vps-v6-only",
		PublicIPv4: "198.51.100.44", // unreachable outbound SNAT IPv4
		PublicIPv6: "2001:db8:400::88",
		SysMetrics: &protocol.SysMetrics{HasSingBox: true, IsRoot: true},
	}, time.Now().UTC()); err != nil {
		t.Fatalf("UpsertHeartbeat v6: %v", err)
	}
	v6Toggle, _ := json.Marshal(map[string]any{"protocol": "vless_reality", "enabled": true, "port": 443})
	v6Req := httptest.NewRequest(http.MethodPost, "/api/proxy/nodes/vps-v6-only/toggle", bytes.NewReader(v6Toggle))
	v6Req.Header.Set("Authorization", "Bearer "+tok)
	v6Rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(v6Rec, v6Req)
	if v6Rec.Code != http.StatusOK {
		t.Fatalf("enable v6 node vless failed: %d %s", v6Rec.Code, v6Rec.Body.String())
	}
	pNodes, _, _, _ := srv.collectProjectProxyNodes()
	foundV6 := false
	for _, pn := range pNodes {
		if pn.NodeID == "vps-v6-only" {
			foundV6 = true
			if pn.Server != "2001:db8:400::88" || pn.AltServer != "198.51.100.44" {
				t.Fatalf("expected IPv6-only node to auto-pick reachable PublicIPv6 2001:db8:400::88, got server=%q alt=%q", pn.Server, pn.AltServer)
			}
		}
	}
	if !foundV6 {
		t.Fatalf("vps-v6-only missing from collectProjectProxyNodes")
	}
}
