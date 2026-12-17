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
	"gopkg.in/yaml.v3"
)

func TestParseNATPortExpr(t *testing.T) {
	rules, err := ParseNATPortExpr("20000-20050, 27651/tcp，35000 → 8443 / udp;\n30000-30009->10000-10009\n40000-40004:12000/tcp")
	if err != nil {
		t.Fatalf("ParseNATPortExpr failed: %v", err)
	}
	if len(rules) != 5 {
		t.Fatalf("expected 5 rules, got %d: %+v", len(rules), rules)
	}
	if rules[0].ExternalStart != 20000 || rules[0].ExternalEnd != 20050 || rules[0].InternalStart != 20000 || rules[0].Proto != "both" {
		t.Fatalf("unexpected rule 0: %+v", rules[0])
	}
	if rules[1].ExternalStart != 27651 || rules[1].ExternalEnd != 27651 || rules[1].InternalStart != 27651 || rules[1].Proto != "tcp" {
		t.Fatalf("unexpected rule 1: %+v", rules[1])
	}
	if rules[2].ExternalStart != 35000 || rules[2].ExternalEnd != 35000 || rules[2].InternalStart != 8443 || rules[2].Proto != "udp" {
		t.Fatalf("unexpected rule 2: %+v", rules[2])
	}
	if rules[3].ExternalStart != 30000 || rules[3].ExternalEnd != 30009 || rules[3].InternalStart != 10000 || rules[3].Proto != "both" {
		t.Fatalf("unexpected rule 3: %+v", rules[3])
	}
	if rules[4].ExternalStart != 40000 || rules[4].ExternalEnd != 40004 || rules[4].InternalStart != 12000 || rules[4].Proto != "tcp" {
		t.Fatalf("unexpected rule 4: %+v", rules[4])
	}

	badInputs := []string{
		"70000",
		"20050-20000",
		"20000-20005->10000-10002", // span mismatch
		"35000->8443/icmp",         // bad proto
		"35000->8443/tcp, 35001->8443/tcp", // same internal+proto mapped to two external ports
	}
	for _, in := range badInputs {
		if _, err := ParseNATPortExpr(in); err == nil {
			t.Fatalf("expected error for invalid expr %q, got nil", in)
		}
	}
}

func TestNATConfigEntryHostAndMatching(t *testing.T) {
	// Entry host validation
	cfg, err := NormalizeAndValidateNATConfig(NATConfig{
		EntryMode: NATEntryModeCustom,
		EntryHost: "https://hk1.tamago.example.com/",
		Rules: []NATPortRule{
			{ExternalStart: 35000, InternalStart: 8443, Proto: "tcp"},
			{ExternalStart: 35000, InternalStart: 8443, Proto: "udp"},
			{ExternalStart: 36000, InternalStart: 9443, Proto: "tcp"},
			{ExternalStart: 36001, InternalStart: 9443, Proto: "udp"},
			{ExternalStart: 30000, ExternalEnd: 30009, InternalStart: 10000, Proto: "both"},
		},
	})
	if err != nil {
		t.Fatalf("NormalizeAndValidateNATConfig failed: %v", err)
	}
	if cfg.EntryHost != "hk1.tamago.example.com" {
		t.Fatalf("expected stripped domain hk1.tamago.example.com, got %q", cfg.EntryHost)
	}

	// Reject host:port in EntryHost
	if _, err := NormalizeAndValidateNATConfig(NATConfig{EntryMode: NATEntryModeCustom, EntryHost: "1.2.3.4:20000"}); err == nil {
		t.Fatalf("expected error when EntryHost contains port")
	}
	// Accept bracketed IPv6
	v6Cfg, err := NormalizeAndValidateNATConfig(NATConfig{EntryMode: NATEntryModeCustom, EntryHost: "[2001:db8::1]"})
	if err != nil || v6Cfg.EntryHost != "2001:db8::1" {
		t.Fatalf("expected normalized bare IPv6, got %+v err=%v", v6Cfg, err)
	}

	// Dual rules with SAME external port -> "both" covered!
	mBothOK := cfg.MatchInternalPort(8443, "both")
	if !mBothOK.Covered || mBothOK.ExternalPort != 35000 {
		t.Fatalf("expected 8443/both covered via ext 35000, got %+v", mBothOK)
	}

	// Dual rules with DIFFERENT external ports -> TCP ok, UDP ok, BOTH ambiguous!
	mTCP := cfg.MatchInternalPort(9443, "tcp")
	mUDP := cfg.MatchInternalPort(9443, "udp")
	mBothBad := cfg.MatchInternalPort(9443, "both")
	if !mTCP.Covered || mTCP.ExternalPort != 36000 {
		t.Fatalf("expected 9443/tcp -> 36000, got %+v", mTCP)
	}
	if !mUDP.Covered || mUDP.ExternalPort != 36001 {
		t.Fatalf("expected 9443/udp -> 36001, got %+v", mUDP)
	}
	if mBothBad.Covered || !mBothBad.AmbiguousExternal {
		t.Fatalf("expected 9443/both ambiguous external conflict, got %+v", mBothBad)
	}

	// Offset range mapping: internal 10004 -> external 30004
	mRange := cfg.MatchInternalPort(10004, "udp")
	if !mRange.Covered || mRange.ExternalPort != 30004 {
		t.Fatalf("expected 10004/udp -> 30004, got %+v", mRange)
	}

	// Unmatched port
	mMiss := cfg.MatchInternalPort(55555, "tcp")
	if mMiss.Covered || mMiss.PortMatched {
		t.Fatalf("expected 55555 unmatched, got %+v", mMiss)
	}
}

func TestNATConfigEndToEndProxyFlow(t *testing.T) {
	srv, _, tok := newTestMaster(t)

	if err := srv.store.ProvisionNode(srv.cfg.TenantID, "tamago-hk", "agent", "tamago香港", nil, "sec-tamago", "", time.Time{}, nil); err != nil {
		t.Fatalf("ProvisionNode: %v", err)
	}
	if err := srv.store.UpsertHeartbeat(srv.cfg.TenantID, protocol.HeartbeatPayload{
		NodeID:     "tamago-hk",
		PublicIPv4: "198.51.100.10",
		PublicIPv6: "2001:db8::99",
		SysMetrics: &protocol.SysMetrics{
			IsNAT:         true,
			HasPublicIPv6: true,
			HasSingBox:    true,
			IsRoot:        true,
		},
	}, time.Now().UTC()); err != nil {
		t.Fatalf("UpsertHeartbeat: %v", err)
	}

	// Enable VLESS Reality (TCP :8443) and Hysteria2 (UDP :9443)
	for _, tc := range []struct {
		proto string
		port  int
	}{
		{"vless_reality", 8443},
		{"hysteria2", 9443},
	} {
		body, _ := json.Marshal(map[string]any{"protocol": tc.proto, "enabled": true, "port": tc.port})
		req := httptest.NewRequest(http.MethodPost, "/api/proxy/nodes/tamago-hk/toggle", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("enable %s failed: %d %s", tc.proto, rec.Code, rec.Body.String())
		}
	}

	// Configure custom NAT entry host + asymmetric port mappings + range
	envBody, _ := json.Marshal(map[string]any{
		"nat_config": map[string]any{
			"entry_mode": "custom",
			"entry_host": "hk1.tamago.example.com",
			"rules": []map[string]any{
				{"external_start": 35000, "external_end": 35000, "internal_start": 8443, "proto": "tcp", "remark": "Reality"},
				{"external_start": 35001, "external_end": 35001, "internal_start": 9443, "proto": "udp", "remark": "Hy2"},
				{"external_start": 20000, "external_end": 20010, "internal_start": 20000, "proto": "both"},
			},
		},
	})
	envReq := httptest.NewRequest(http.MethodPut, "/api/proxy/nodes/tamago-hk/env", bytes.NewReader(envBody))
	envReq.Header.Set("Authorization", "Bearer "+tok)
	envRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(envRec, envReq)
	if envRec.Code != http.StatusOK {
		t.Fatalf("save nat_config failed: %d %s", envRec.Code, envRec.Body.String())
	}
	var envResp struct {
		OK                bool      `json:"ok"`
		NATPortRange      string    `json:"nat_port_range"`
		NATConfig         NATConfig `json:"nat_config"`
		RefreshedInbounds int       `json:"refreshed_inbounds"`
	}
	_ = json.Unmarshal(envRec.Body.Bytes(), &envResp)
	if !envResp.OK || envResp.RefreshedInbounds != 2 || len(envResp.NATConfig.Rules) != 3 {
		t.Fatalf("unexpected env save response: %+v", envResp)
	}

	// Verify GET /api/proxy/nodes/tamago-hk returns refreshed URIs & effective_endpoints
	ndReq := httptest.NewRequest(http.MethodGet, "/api/proxy/nodes/tamago-hk", nil)
	ndReq.Header.Set("Authorization", "Bearer "+tok)
	ndRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(ndRec, ndReq)
	if ndRec.Code != http.StatusOK {
		t.Fatalf("get proxy node failed: %d %s", ndRec.Code, ndRec.Body.String())
	}
	var ndResp struct {
		EffectiveHost      string                           `json:"effective_host"`
		EffectiveEndpoints map[string]ResolvedProxyEndpoint `json:"effective_endpoints"`
		Inbounds           map[string]struct {
			ListenPort int    `json:"listen_port"`
			ShareURI   string `json:"share_uri"`
		} `json:"inbounds"`
	}
	_ = json.Unmarshal(ndRec.Body.Bytes(), &ndResp)
	if ndResp.EffectiveHost != "hk1.tamago.example.com" {
		t.Fatalf("expected effective_host hk1.tamago.example.com, got %q", ndResp.EffectiveHost)
	}
	if !strings.Contains(ndResp.Inbounds["vless_reality"].ShareURI, "@hk1.tamago.example.com:35000?") {
		t.Fatalf("expected vless URI to use custom entry & ext port 35000, got %s", ndResp.Inbounds["vless_reality"].ShareURI)
	}
	if !strings.Contains(ndResp.Inbounds["hysteria2"].ShareURI, "@hk1.tamago.example.com:35001/") {
		t.Fatalf("expected hy2 URI to use custom entry & ext port 35001, got %s", ndResp.Inbounds["hysteria2"].ShareURI)
	}
	if !ndResp.EffectiveEndpoints["vless_reality"].IsMapped || ndResp.EffectiveEndpoints["vless_reality"].Port != 35000 {
		t.Fatalf("unexpected effective_endpoints[vless_reality]: %+v", ndResp.EffectiveEndpoints["vless_reality"])
	}

	// Verify check-port reports proto mismatch for UDP on 8443, and mapped OK for TCP on 8443
	chkBadReq := httptest.NewRequest(http.MethodGet, "/api/proxy/nodes/tamago-hk/check-port?port=8443&proto=udp", nil)
	chkBadReq.Header.Set("Authorization", "Bearer "+tok)
	chkBadRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(chkBadRec, chkBadReq)
	var chkBad struct {
		InNATRange       bool   `json:"in_nat_range"`
		NATProtoMismatch bool   `json:"nat_proto_mismatch"`
		NATAllowedProto  string `json:"nat_allowed_proto"`
	}
	_ = json.Unmarshal(chkBadRec.Body.Bytes(), &chkBad)
	if chkBad.InNATRange || !chkBad.NATProtoMismatch || chkBad.NATAllowedProto != "tcp" {
		t.Fatalf("expected udp mismatch on 8443, got %+v", chkBad)
	}

	chkOKReq := httptest.NewRequest(http.MethodGet, "/api/proxy/nodes/tamago-hk/check-port?port=8443&proto=tcp&exclude_proto=vless_reality", nil)
	chkOKReq.Header.Set("Authorization", "Bearer "+tok)
	chkOKRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(chkOKRec, chkOKReq)
	var chkOK struct {
		InNATRange      bool   `json:"in_nat_range"`
		NATExternalPort int    `json:"nat_external_port"`
		NATIsMapped     bool   `json:"nat_is_mapped"`
		NATConnectHost  string `json:"nat_connect_host"`
	}
	_ = json.Unmarshal(chkOKRec.Body.Bytes(), &chkOK)
	if !chkOK.InNATRange || !chkOK.NATIsMapped || chkOK.NATExternalPort != 35000 || chkOK.NATConnectHost != "hk1.tamago.example.com" {
		t.Fatalf("expected mapped tcp check-port OK, got %+v", chkOK)
	}

	// Verify Clash subscription uses custom entry host & mapped external ports!
	subReq := httptest.NewRequest(http.MethodGet, "/api/proxy/subscription/"+srv.subToken+"?format=clash", nil)
	subRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(subRec, subReq)
	if subRec.Code != http.StatusOK {
		t.Fatalf("clash sub failed: %d", subRec.Code)
	}
	var clashDoc struct {
		Proxies []map[string]any `yaml:"proxies"`
	}
	if err := yaml.Unmarshal(subRec.Body.Bytes(), &clashDoc); err != nil {
		t.Fatalf("unmarshal clash yaml: %v", err)
	}
	seenPorts := map[int]string{}
	for _, p := range clashDoc.Proxies {
		server, _ := p["server"].(string)
		port, _ := p["port"].(int)
		seenPorts[port] = server
	}
	if seenPorts[35000] != "hk1.tamago.example.com" || seenPorts[35001] != "hk1.tamago.example.com" {
		t.Fatalf("expected clash subscription ports 35000 & 35001 on hk1.tamago.example.com, got %+v", seenPorts)
	}

	// Verify custom proxy overview project_nodes also use custom entry & mapped external ports!
	coReq := httptest.NewRequest(http.MethodGet, "/api/proxy/custom/overview", nil)
	coReq.Header.Set("Authorization", "Bearer "+tok)
	coRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(coRec, coReq)
	var coResp struct {
		ProjectNodes []struct {
			RawProto string `json:"raw_proto"`
			Server   string `json:"server"`
			Port     int    `json:"port"`
			ShareURI string `json:"share_uri"`
		} `json:"project_nodes"`
	}
	_ = json.Unmarshal(coRec.Body.Bytes(), &coResp)
	for _, pn := range coResp.ProjectNodes {
		if pn.RawProto == "vless_reality" && (pn.Server != "hk1.tamago.example.com" || pn.Port != 35000) {
			t.Fatalf("unexpected custom project node vless_reality: %+v", pn)
		}
		if pn.RawProto == "hysteria2" && (pn.Server != "hk1.tamago.example.com" || pn.Port != 35001) {
			t.Fatalf("unexpected custom project node hysteria2: %+v", pn)
		}
	}

	// Legacy nat_port_range PATCH preserves entry_host!
	legBody, _ := json.Marshal(map[string]any{"nat_port_range": "20001, 35000->8443/tcp"})
	legReq := httptest.NewRequest(http.MethodPut, "/api/proxy/nodes/tamago-hk/env", bytes.NewReader(legBody))
	legReq.Header.Set("Authorization", "Bearer "+tok)
	legRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(legRec, legReq)
	if legRec.Code != http.StatusOK {
		t.Fatalf("legacy env update failed: %d %s", legRec.Code, legRec.Body.String())
	}
	loaded := srv.loadNodeNATConfig("tamago-hk")
	if loaded.EntryMode != NATEntryModeCustom || loaded.EntryHost != "hk1.tamago.example.com" || len(loaded.Rules) != 2 {
		t.Fatalf("expected legacy update to preserve EntryHost, got %+v", loaded)
	}

	// Switch to IPv6 direct mode -> bypasses IPv4 NAT port rewrite and uses [2001:db8::99]:8443
	v6Body, _ := json.Marshal(map[string]any{
		"nat_config": map[string]any{
			"entry_mode": "ipv6",
			"rules":      loaded.Rules,
		},
	})
	v6Req := httptest.NewRequest(http.MethodPut, "/api/proxy/nodes/tamago-hk/env", bytes.NewReader(v6Body))
	v6Req.Header.Set("Authorization", "Bearer "+tok)
	v6Rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(v6Rec, v6Req)
	if v6Rec.Code != http.StatusOK {
		t.Fatalf("switch to ipv6 failed: %d %s", v6Rec.Code, v6Rec.Body.String())
	}
	nodeRec, err := srv.store.GetNodeByID(srv.cfg.TenantID, "tamago-hk")
	if err != nil {
		t.Fatalf("GetNodeByID: %v", err)
	}
	epV6 := srv.resolveProxyInboundEndpoint(*nodeRec, 8443, "vless_reality")
	if !epV6.IPv6Direct || epV6.Host != "2001:db8::99" || epV6.Port != 8443 || epV6.IsMapped {
		t.Fatalf("expected IPv6 direct bypass, got %+v", epV6)
	}
}
