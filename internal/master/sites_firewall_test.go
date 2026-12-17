package master

import (
	"encoding/json"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/config"
	"github.com/HANLINGVABCN/omnipulse/internal/firewall"
	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
	"github.com/HANLINGVABCN/omnipulse/internal/storage"
)

func TestSiteAutoFirewallPortsAndFail2banIntegration(t *testing.T) {
	st, err := storage.Open(filepath.Join(t.TempDir(), "sf.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer func() { _ = st.Close() }()

	cfg := config.MasterConfig{TenantID: "default"}
	hub := NewHub(&cfg, st, nil, nil)
	const nodeID = "node-web-1"
	_ = st.ProvisionNode("default", nodeID, "agent", "WebNode", nil, "secret", "", time.Time{}, nil)

	// Keep a user-defined custom jail to ensure reconciliation never clobbers user rules.
	basePol := hub.LoadBanPolicy()
	basePol.CustomJails = []protocol.CustomLogJail{{
		Name:      "user-app",
		Enabled:   true,
		Source:    "/var/log/app.log",
		Pattern:   `from (?P<ip>[0-9a-fA-F:.]+)`,
		WindowSec: 60,
		Threshold: 3,
		BanHours:  24,
	}}
	if err := hub.SaveBanPolicy(basePol); err != nil {
		t.Fatalf("SaveBanPolicy: %v", err)
	}

	// Enable site settings & create an HTTPS reverse proxy site
	ss := protocol.DefaultSiteNodeSettings(nodeID)
	ss.Enabled = true
	if err := st.UpsertSiteNodeSettings(ss); err != nil {
		t.Fatalf("UpsertSiteNodeSettings: %v", err)
	}
	if err := st.UpsertSite(protocol.SiteRecord{
		ID:           "site-1",
		NodeID:       nodeID,
		Domain:       "blog.example.com",
		Type:         "proxy",
		Upstream:     "127.0.0.1:3000",
		Enabled:      true,
		AutoHTTPS:    true,
		EncodeGzip:   true,
		AutoFail2ban: true,
	}); err != nil {
		t.Fatalf("UpsertSite: %v", err)
	}

	// 1. Auto firewall ports (both normal & strict whitelist exempt!)
	eff := hub.EffectiveFirewallPorts(nodeID, nil)
	strict := hub.EffectiveStrictExemptPorts(nodeID, nil)
	hasPort := func(rules []protocol.FirewallPortRule, port int, src string) bool {
		for _, r := range rules {
			if r.Port == port && r.Source == src {
				return true
			}
		}
		return false
	}
	if !hasPort(eff, 80, "site") || !hasPort(eff, 443, "site") {
		t.Fatalf("expected auto site ports 80 & 443 in normal EffectiveFirewallPorts, got %+v", eff)
	}
	if hasPort(strict, 80, "site") || hasPort(strict, 443, "site") || len(strict) != 0 {
		t.Fatalf("Strict Whitelist exempt ports must be 100%% manual (never auto-add site/proxy), got %+v", strict)
	}
	manualStrict := hub.EffectiveStrictExemptPorts(nodeID, []protocol.FirewallPortRule{{Proto: "tcp", Port: 443, Source: "manual"}})
	if !hasPort(manualStrict, 443, "manual") {
		t.Fatalf("expected manual strict exempt port 443 to be preserved, got %+v", manualStrict)
	}

	// 2. Auto Fail2ban jail reconciliation + real Caddy JSON log match test
	hub.ReconcileSitesFail2banJails()
	pol := hub.LoadBanPolicy()
	if len(pol.CustomJails) != 3 {
		t.Fatalf("expected 1 user jail + 2 managed site jails, got %d: %+v", len(pol.CustomJails), pol.CustomJails)
	}
	sa := firewall.NewSensorAnalyzer(nodeID)
	sa.SetPolicy(pol)
	now := time.Now().UTC()
	caddyLog := `{"level":"info","ts":1765000000,"logger":"http.log.access","request":{"remote_ip":"198.51.100.55","client_ip":"198.51.100.55","method":"GET","uri":"/.env","headers":{"User-Agent":["curl/8.0"]}},"status":404}`
	_ = sa.AnalyzeCustomJailLine("sites-probe-guard", caddyLog, now)
	ev := sa.AnalyzeCustomJailLine("sites-probe-guard", caddyLog, now.Add(time.Second))
	if ev == nil || ev.SourceIP != "198.51.100.55" || ev.JailName != "sites-probe-guard" {
		t.Fatalf("expected managed sites-probe-guard to catch Caddy JSON log, got %+v", ev)
	}

	// 3. Delete site -> auto ports & managed jails cleanly removed, user jail preserved!
	if err := st.DeleteSite(nodeID, "site-1"); err != nil {
		t.Fatalf("DeleteSite: %v", err)
	}
	hub.ReconcileSitesFail2banJails()
	if hasPort(hub.EffectiveFirewallPorts(nodeID, nil), 80, "site") || hasPort(hub.EffectiveStrictExemptPorts(nodeID, nil), 443, "site") {
		t.Fatalf("expected site ports to be removed after deleting last site")
	}
	polAfter := hub.LoadBanPolicy()
	if len(polAfter.CustomJails) != 1 || polAfter.CustomJails[0].Name != "user-app" {
		t.Fatalf("expected only user-app jail to remain, got %+v", polAfter.CustomJails)
	}
}

func TestDisableAllSitesByNodePreservesConfigAsStopped(t *testing.T) {
	st, err := storage.Open(filepath.Join(t.TempDir(), "sdis.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer func() { _ = st.Close() }()
	_ = st.UpsertSite(protocol.SiteRecord{
		ID: "s-keep", NodeID: "n1", Domain: "keep.example.com", Type: "static", RootDir: "/var/www/demo", Enabled: true,
	})
	if err := st.DisableAllSitesByNode("n1"); err != nil {
		t.Fatalf("DisableAllSitesByNode: %v", err)
	}
	list, err := st.ListSites("n1")
	if err != nil || len(list) != 1 || list[0].Domain != "keep.example.com" || list[0].Enabled {
		t.Fatalf("expected 1 preserved disabled site, got %+v err=%v", list, err)
	}
}

func TestSiteEngineSettingsStorageAndFirewallHTTP3Proto(t *testing.T) {
	st, err := storage.Open(filepath.Join(t.TempDir(), "seng.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer func() { _ = st.Close() }()

	cfg := config.MasterConfig{TenantID: "default"}
	hub := NewHub(&cfg, st, nil, nil)
	const nodeID = "node-h3"
	_ = st.ProvisionNode("default", nodeID, "agent", "H3Node", nil, "secret", "", time.Time{}, nil)

	// Default settings: PassRealIP=true, DisableHTTP3=false
	def, err := st.GetSiteNodeSettings(nodeID)
	if err != nil {
		t.Fatalf("GetSiteNodeSettings default: %v", err)
	}
	if !def.PassRealIP || def.DisableHTTP3 || def.GlobalDirectives != "" {
		t.Fatalf("unexpected default settings: %+v", def)
	}

	def.Enabled = true
	def.DisableHTTP3 = true
	def.PassRealIP = false
	def.GlobalDirectives = "grace_period 5s"
	if err := st.UpsertSiteNodeSettings(def); err != nil {
		t.Fatalf("UpsertSiteNodeSettings: %v", err)
	}
	got, err := st.GetSiteNodeSettings(nodeID)
	if err != nil {
		t.Fatalf("GetSiteNodeSettings after upsert: %v", err)
	}
	if !got.DisableHTTP3 || got.PassRealIP || got.GlobalDirectives != "grace_period 5s" {
		t.Fatalf("storage round-trip mismatch: %+v", got)
	}

	// Add HTTPS site -> DisableHTTP3=true must open 443 TCP-only (no UDP/QUIC)
	_ = st.UpsertSite(protocol.SiteRecord{
		ID: "s-https", NodeID: nodeID, Domain: "secure.example.com", Type: "proxy", Upstream: "127.0.0.1:8080",
		Enabled: true, TLSMode: "auto", AutoHTTPS: true,
	})
	findPortProto := func(rules []protocol.FirewallPortRule, port int) string {
		for _, r := range rules {
			if r.Port == port && r.Source == "site" {
				return r.Proto
			}
		}
		return ""
	}
	if proto := findPortProto(hub.EffectiveFirewallPorts(nodeID, nil), 443); proto != "tcp" {
		t.Fatalf("expected 443 proto=tcp when DisableHTTP3=true, got %q", proto)
	}

	// Toggle DisableHTTP3=false -> 443 opens both TCP & UDP
	got.DisableHTTP3 = false
	_ = st.UpsertSiteNodeSettings(got)
	if proto := findPortProto(hub.EffectiveFirewallPorts(nodeID, nil), 443); proto != "both" {
		t.Fatalf("expected 443 proto=both when DisableHTTP3=false, got %q", proto)
	}

	// HTTP-only unified CustomBlockMode site must NOT force 443 open
	_ = st.DeleteSite(nodeID, "s-https")
	_ = st.UpsertSite(protocol.SiteRecord{
		ID: "s-http", NodeID: nodeID, Domain: "plain.example.com", Type: "proxy", Upstream: "127.0.0.1:8080",
		Enabled: true, TLSMode: "off", AutoHTTPS: false, CustomBlockMode: true,
		CustomBlock: "http://plain.example.com {\n\treverse_proxy 127.0.0.1:8080\n}\n",
	})
	if proto443 := findPortProto(hub.EffectiveFirewallPorts(nodeID, nil), 443); proto443 != "" {
		t.Fatalf("expected HTTP-only unified site not to open 443, got proto=%q", proto443)
	}
	if proto80 := findPortProto(hub.EffectiveFirewallPorts(nodeID, nil), 80); proto80 != "tcp" {
		t.Fatalf("expected HTTP-only site to open 80 tcp, got %q", proto80)
	}
}

func TestSitesUnifiedSyncAPIEndpoints(t *testing.T) {
	srv, ts, token := newTestMaster(t)
	const nodeID = "node-sync-1"
	_ = srv.store.ProvisionNode("default", nodeID, "agent", "SyncNode", nil, "secret", "", time.Time{}, nil)
	_ = srv.store.UpsertSiteCert(protocol.SiteCertRecord{
		ID:      "cert-wild",
		Name:    "Wildcard Cert",
		Domains: "*.example.com, example.com",
		Source:  "manual",
		CertPEM: "dummy-cert",
		KeyPEM:  "dummy-key",
	})

	// 1. Inspect a complex block via /api/sites/inspect-block
	rawBlock := strings.Join([]string{
		"# My Service",
		"svc.example.com {",
		"\tbasic_auth {",
		"\t\tops $2a$10$existingbcrypthashvalue1234567890",
		"\t}",
		"\tredir / /app permanent",
		"\treverse_proxy 10.66.0.3:5000 {",
		"\t\theader_up X-Foo bar",
		"\t}",
		"}",
		"",
	}, "\n")
	code, body := apiDo(t, ts, token, http.MethodPost, "/api/sites/inspect-block", map[string]any{
		"block": rawBlock,
		"base":  map[string]any{"id": "site-svc"},
	})
	if code != http.StatusOK {
		t.Fatalf("inspect-block status=%d body=%s", code, body)
	}
	var inspResp struct {
		OK           bool                          `json:"ok"`
		Site         protocol.SiteRecord           `json:"site"`
		Capabilities protocol.SiteFormCapabilities `json:"capabilities"`
	}
	if err := json.Unmarshal(body, &inspResp); err != nil || !inspResp.OK {
		t.Fatalf("inspect-block parse err=%v body=%s", err, body)
	}
	if inspResp.Capabilities.RoutingLocked || !inspResp.Capabilities.HasAdvanced || inspResp.Site.Upstream != "10.66.0.3:5000" || inspResp.Site.BasicAuthUser != "ops" {
		t.Fatalf("unexpected inspect-block result: site=%+v caps=%+v", inspResp.Site, inspResp.Capabilities)
	}

	// 2. Patch block via /api/sites/patch-block (blank basic_auth_pass must preserve existing hash in block!)
	code, body = apiDo(t, ts, token, http.MethodPost, "/api/sites/patch-block", map[string]any{
		"node_id":        nodeID,
		"existing_block": rawBlock,
		"site": map[string]any{
			"id":              "site-svc",
			"domain":          "svc2.example.com",
			"type":            "proxy",
			"upstream":        "10.66.0.9:7000",
			"tls_mode":        "cert_ref",
			"cert_id":         "cert-wild",
			"max_body_mb":     500,
			"encode_gzip":     true,
			"basic_auth_user": "ops",
			"basic_auth_pass": "",
		},
	})
	if code != http.StatusOK {
		t.Fatalf("patch-block status=%d body=%s", code, body)
	}
	var patchResp struct {
		OK    bool   `json:"ok"`
		Block string `json:"block"`
	}
	_ = json.Unmarshal(body, &patchResp)
	for _, want := range []string{
		"svc2.example.com {",
		"cert_cert-wild.crt",
		"ops $2a$10$existingbcrypthashvalue1234567890",
		"redir / /app permanent",
		"reverse_proxy 10.66.0.9:7000 {",
		"header_up X-Foo bar",
		"max_size 500MB",
	} {
		if !strings.Contains(patchResp.Block, want) {
			t.Fatalf("patch-block missing %q:\n%s", want, patchResp.Block)
		}
	}

	// 3. Save via unified POST /api/sites/nodes/{id}/sites with patch_from_form=true (including multi-handle locked routing)
	multiHandleBlock := "multi.example.com {\n\thandle /api/* {\n\t\treverse_proxy 127.0.0.1:9000\n\t}\n\thandle {\n\t\troot * /var/www/ui\n\t\tfile_server\n\t}\n}\n"
	code, body = apiDo(t, ts, token, http.MethodPost, "/api/sites/nodes/"+nodeID+"/sites", map[string]any{
		"id":              "site-multi",
		"domain":          "multi-updated.example.com",
		"enabled":         true,
		"tls_mode":        "cert_ref",
		"cert_id":         "cert-wild",
		"encode_gzip":     true,
		"custom_block":    multiHandleBlock,
		"patch_from_form": true,
	})
	if code != http.StatusOK {
		t.Fatalf("save multi-handle site status=%d body=%s", code, body)
	}
	saved, err := srv.store.GetSite(nodeID, "site-multi")
	if err != nil {
		t.Fatalf("GetSite site-multi: %v", err)
	}
	if saved.Domain != "multi-updated.example.com" || saved.CertID != "cert-wild" || !saved.EncodeGzip {
		t.Fatalf("expected DB columns synced from canonical patched block, got %+v", saved)
	}
	if !strings.Contains(saved.CustomBlock, "handle /api/* {") || !strings.Contains(saved.CustomBlock, "reverse_proxy 127.0.0.1:9000") || !strings.Contains(saved.CustomBlock, "encode zstd gzip") {
		t.Fatalf("expected multi-handle routes preserved and gzip added:\n%s", saved.CustomBlock)
	}

	// 4. Engine settings: conflicting h3 / unbalanced braces are rejected even while node is offline
	settingsPath := "/api/sites/nodes/" + nodeID + "/settings"
	code, body = apiDo(t, ts, token, http.MethodPost, settingsPath, map[string]any{
		"enabled": true, "http_port": 80, "https_port": 443, "pass_real_ip": true,
		"disable_http3":     true,
		"global_directives": "servers {\n\tprotocols h1 h2 h3\n}",
	})
	if code != http.StatusBadRequest || !strings.Contains(string(body), "h3") {
		t.Fatalf("expected 400 h3 conflict, got %d %s", code, body)
	}
	code, body = apiDo(t, ts, token, http.MethodPost, settingsPath, map[string]any{
		"enabled": true, "http_port": 80, "https_port": 443,
		"global_directives": "}\nevil.example.com {\n\trespond hi\n",
	})
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 for brace escape, got %d %s", code, body)
	}
	code, body = apiDo(t, ts, token, http.MethodPost, settingsPath, map[string]any{
		"enabled": true, "http_port": 80, "https_port": 443, "pass_real_ip": true,
		"disable_http3":     true,
		"global_directives": "servers {\n\ttrusted_proxies static 10.66.0.0/16\n}",
	})
	if code != http.StatusOK {
		t.Fatalf("expected valid engine settings saved, got %d %s", code, body)
	}
	stSaved, _ := srv.store.GetSiteNodeSettings(nodeID)
	if !stSaved.DisableHTTP3 || !stSaved.PassRealIP || !strings.Contains(stSaved.GlobalDirectives, "trusted_proxies") {
		t.Fatalf("unexpected saved engine settings: %+v", stSaved)
	}

	// 5. Form extra_directives add & clear sync via /api/sites/patch-block and /sites
	code, body = apiDo(t, ts, token, http.MethodPost, "/api/sites/patch-block", map[string]any{
		"node_id":        nodeID,
		"existing_block": rawBlock,
		"site": map[string]any{
			"id":               "site-svc",
			"domain":           "svc.example.com",
			"type":             "proxy",
			"upstream":         "10.66.0.3:5000",
			"basic_auth_user":  "ops",
			"extra_directives": "redir / /app permanent\nheader X-Robots-Tag noindex",
		},
	})
	if code != http.StatusOK || !strings.Contains(string(body), "header X-Robots-Tag noindex") || !strings.Contains(string(body), "header_up X-Foo bar") {
		t.Fatalf("patch-block with extra_directives failed: %d %s", code, body)
	}
	// Explicitly clear extra_directives ("") -> removes extra directives while preserving header_up
	code, body = apiDo(t, ts, token, http.MethodPost, "/api/sites/patch-block", map[string]any{
		"node_id":        nodeID,
		"existing_block": rawBlock,
		"site": map[string]any{
			"id":               "site-svc",
			"domain":           "svc.example.com",
			"type":             "proxy",
			"upstream":         "10.66.0.3:5000",
			"basic_auth_user":  "ops",
			"extra_directives": "",
		},
	})
	if code != http.StatusOK || strings.Contains(string(body), "redir / /app") || !strings.Contains(string(body), "header_up X-Foo bar") {
		t.Fatalf("patch-block clearing extra_directives failed: %d %s", code, body)
	}

	// 6. Global Caddyfile bidirectional sync (/api/sites/nodes/{id}/global-sync)
	// Seed a disabled site first to verify disabled sites are preserved
	_ = srv.store.UpsertSite(protocol.SiteRecord{
		ID: "site-paused", NodeID: nodeID, Domain: "paused.example.com", Type: "static", RootDir: "/var/www/p", Enabled: false, TLSMode: "off",
	})
	globalCF := strings.Join([]string{
		"{",
		"\tadmin unix//var/lib/omnipulse/caddy/admin.sock",
		"\thttp_port 8080",
		"\thttps_port 8443",
		"\temail ops@example.com",
		"\tservers {",
		"\t\tprotocols h1 h2",
		"\t\ttrusted_proxies static 10.66.0.0/16",
		"\t}",
		"}",
		"",
		"multi-updated.example.com {",
		"\ttls /var/lib/omnipulse/caddy/certs/cert_cert-wild.crt /var/lib/omnipulse/caddy/certs/cert_cert-wild.key",
		"\tencode zstd gzip",
		"\theader X-Global-Edit 1",
		"\thandle /api/* {",
		"\t\treverse_proxy 127.0.0.1:9001",
		"\t}",
		"\thandle {",
		"\t\troot * /var/www/ui",
		"\t\tfile_server",
		"\t}",
		"\trequest_header X-Real-IP {client_ip}",
		"}",
		"",
		"brandnew.example.com {",
		"\ttls /var/lib/omnipulse/caddy/certs/cert_cert-wild.crt /var/lib/omnipulse/caddy/certs/cert_cert-wild.key",
		"\treverse_proxy 127.0.0.1:4321",
		"\trequest_header X-Real-IP {client_ip}",
		"}",
		"",
	}, "\n")
	code, body = apiDo(t, ts, token, http.MethodPost, "/api/sites/nodes/"+nodeID+"/global-sync", map[string]any{
		"caddyfile": globalCF,
	})
	if code != http.StatusOK {
		t.Fatalf("global-sync status=%d body=%s", code, body)
	}
	stAfter, _ := srv.store.GetSiteNodeSettings(nodeID)
	if stAfter.HTTPPort != 8080 || stAfter.HTTPSPort != 8443 || stAfter.ACMEEmail != "ops@example.com" || !stAfter.DisableHTTP3 || !stAfter.PassRealIP || stAfter.CustomCaddyfileMode {
		t.Fatalf("global-sync settings mismatch: %+v", stAfter)
	}
	allAfter, _ := srv.store.ListSites(nodeID)
	if len(allAfter) != 3 { // multi-updated + brandnew + preserved site-paused
		t.Fatalf("expected 3 sites after global-sync (2 enabled + 1 preserved disabled), got %d: %+v", len(allAfter), allAfter)
	}
	var foundNew, foundPaused, foundMulti bool
	for _, item := range allAfter {
		switch item.Domain {
		case "brandnew.example.com":
			foundNew = item.Enabled && item.Upstream == "127.0.0.1:4321" && item.CertID == "cert-wild"
		case "paused.example.com":
			foundPaused = !item.Enabled && item.ID == "site-paused"
		case "multi-updated.example.com":
			foundMulti = item.ID == "site-multi" && strings.Contains(item.CustomBlock, "127.0.0.1:9001") && item.ExtraDirectives == "header X-Global-Edit 1"
		}
	}
	if !foundNew || !foundPaused || !foundMulti {
		t.Fatalf("global-sync site assertions failed: new=%v paused=%v multi=%v sites=%+v", foundNew, foundPaused, foundMulti, allAfter)
	}
}

func TestCrossNodeSiteRefsOnDeleteCheckAndCleanup(t *testing.T) {
	srv, ts, token := newTestMaster(t)
	st := srv.store

	_ = st.ProvisionNode("default", "node-host", "agent", "HostDzire", nil, "s1", "", time.Time{}, nil)
	_ = st.UpsertHeartbeat("default", protocol.HeartbeatPayload{NodeID: "node-host", NodeAlias: "HostDzire", PublicIPv4: "198.51.100.3"}, time.Now().UTC())
	_ = st.UpsertMeshNode(storage.MeshNodeRecord{NodeID: "node-host", Enabled: true, MeshIP: "10.66.0.3", Status: "running"})

	_ = st.ProvisionNode("default", "node-target", "agent", "CloudCone", nil, "s2", "", time.Time{}, nil)
	_ = st.UpsertHeartbeat("default", protocol.HeartbeatPayload{NodeID: "node-target", NodeAlias: "CloudCone", PublicIPv4: "198.51.100.4"}, time.Now().UTC())
	_ = st.UpsertMeshNode(storage.MeshNodeRecord{NodeID: "node-target", Enabled: true, MeshIP: "10.66.0.4", Status: "running"})

	// Cross-node proxies hosted on node-host pointing to node-target's mesh IP & public IP
	_ = st.UpsertSite(protocol.SiteRecord{
		ID: "s-cc-mesh", NodeID: "node-host", Domain: "botchat.hanling.cc", Type: "proxy", Upstream: "10.66.0.4:12937", Enabled: true,
	})
	_ = st.UpsertSite(protocol.SiteRecord{
		ID: "s-cc-pub", NodeID: "node-host", Domain: "pub.hanling.cc", Type: "proxy", Upstream: "http://198.51.100.4:8080/api", Enabled: true,
	})
	// Local proxy on node-host (must NOT be flagged or removed)
	_ = st.UpsertSite(protocol.SiteRecord{
		ID: "s-local", NodeID: "node-host", Domain: "local.hanling.me", Type: "proxy", Upstream: "127.0.0.1:3000", Enabled: true,
	})
	// Site hosted on node-target itself (cascade deleted by DeleteNode, not a cross-node ref)
	_ = st.UpsertSite(protocol.SiteRecord{
		ID: "s-self", NodeID: "node-target", Domain: "self.hanling.cc", Type: "proxy", Upstream: "127.0.0.1:8080", Enabled: true,
	})

	code, body := apiDo(t, ts, token, http.MethodGet, "/api/nodes/node-target/delete-check", nil)
	if code != http.StatusOK {
		t.Fatalf("delete-check status=%d body=%s", code, body)
	}
	var chkResp struct {
		OK            bool               `json:"ok"`
		CrossSiteRefs []CrossNodeSiteRef `json:"cross_site_refs"`
	}
	if err := json.Unmarshal(body, &chkResp); err != nil {
		t.Fatalf("decode delete-check: %v", err)
	}
	if len(chkResp.CrossSiteRefs) != 2 {
		t.Fatalf("expected 2 cross-node site refs, got %+v", chkResp.CrossSiteRefs)
	}

	code, body = apiDo(t, ts, token, http.MethodDelete, "/api/nodes/node-target?uninstall=0&cleanup_refs=1", nil)
	if code != http.StatusOK {
		t.Fatalf("delete with cleanup_refs status=%d body=%s", code, body)
	}
	var delResp struct {
		Deleted         string `json:"deleted"`
		CleanedSiteRefs int    `json:"cleaned_site_refs"`
	}
	if err := json.Unmarshal(body, &delResp); err != nil {
		t.Fatalf("decode delete resp: %v", err)
	}
	if delResp.Deleted != "node-target" || delResp.CleanedSiteRefs != 2 {
		t.Fatalf("unexpected delete response: %+v", delResp)
	}
	remHost, _ := st.ListSites("node-host")
	if len(remHost) != 1 || remHost[0].ID != "s-local" {
		t.Fatalf("expected only s-local to remain on node-host, got %+v", remHost)
	}
	remTarget, _ := st.ListSites("node-target")
	if len(remTarget) != 0 {
		t.Fatalf("expected 0 sites left on deleted node-target, got %+v", remTarget)
	}
}
