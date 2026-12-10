package proxydeploy

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestParseArbitraryProxyConfigClashSingBoxAndURIs(t *testing.T) {
	// 1. Clash YAML with single node + 2-hop chain (dialer-proxy) + 3-hop chain
	clashYAML := `
proxies:
  - name: Relay-Tokyo
    type: hysteria2
    server: 203.0.113.10
    port: 443
    password: secret-relay-password
    sni: cdn.example.com
    skip-cert-verify: true
  - name: Mid-SG
    type: vless
    server: 203.0.113.20
    port: 8443
    uuid: 11111111-2222-3333-4444-555555555555
    tls: true
    servername: mid.example.com
    dialer-proxy: Relay-Tokyo
  - name: Home-Landing
    type: socks5
    server: 198.51.100.50
    port: 1080
    username: alice
    password: bob
    dialer-proxy: Mid-SG
`
	entries, fmtKind, err := ParseArbitraryProxyConfig(clashYAML)
	if err != nil {
		t.Fatalf("ParseArbitraryProxyConfig clash failed: %v", err)
	}
	if fmtKind != "clash_yaml" || len(entries) != 3 {
		t.Fatalf("expected clash_yaml with 3 entries, got %s len=%d", fmtKind, len(entries))
	}
	if entries[0].Kind != "single" || len(entries[0].Hops) != 1 {
		t.Fatalf("expected entry 0 single, got %+v", entries[0])
	}
	if entries[1].Kind != "chain" || len(entries[1].Hops) != 2 || entries[1].Hops[0].Name != "Relay-Tokyo" || entries[1].Hops[1].Name != "Mid-SG" {
		t.Fatalf("expected 2-hop chain Relay-Tokyo -> Mid-SG, got %+v", entries[1])
	}
	if entries[2].Kind != "chain" || len(entries[2].Hops) != 3 || entries[2].Hops[0].Name != "Relay-Tokyo" || entries[2].Hops[2].Name != "Home-Landing" {
		t.Fatalf("expected 3-hop chain Relay-Tokyo -> Mid-SG -> Home-Landing, got %+v", entries[2])
	}

	// 2. sing-box JSON with detour chain
	sbJSON := `{
		"outbounds": [
			{"type":"direct","tag":"direct"},
			{"type":"hysteria2","tag":"sb-entry","server":"203.0.113.11","server_port":8443,"password":"pw1","tls":{"enabled":true,"server_name":"a.example.com","insecure":true}},
			{"type":"socks","tag":"sb-exit","server":"198.51.100.60","server_port":1080,"username":"u","password":"p","detour":"sb-entry"}
		]
	}`
	sbEntries, sbFmt, err := ParseArbitraryProxyConfig(sbJSON)
	if err != nil || sbFmt != "singbox_json" || len(sbEntries) != 2 {
		t.Fatalf("expected singbox_json with 2 entries, got fmt=%s len=%d err=%v", sbFmt, len(sbEntries), err)
	}
	if sbEntries[1].Kind != "chain" || len(sbEntries[1].Hops) != 2 {
		t.Fatalf("expected sing-box detour chain, got %+v", sbEntries[1])
	}

	// 3. Base64 subscription with multiple protocols
	rawURIs := strings.Join([]string{
		"vless://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@203.0.113.30:443?security=reality&sni=www.example.com&pbk=pub123&sid=abcd&flow=xtls-rprx-vision#VLESS-Test",
		"hy2://pass123@203.0.113.31:443?sni=hy2.example.com&insecure=1#Hy2-Test",
		"socks5://user1:pass1@198.51.100.70:1080#Socks-Test",
	}, "\n")
	b64Sub := base64.StdEncoding.EncodeToString([]byte(rawURIs))
	b64Entries, b64Fmt, err := ParseArbitraryProxyConfig(b64Sub)
	if err != nil || b64Fmt != "base64" || len(b64Entries) != 3 {
		t.Fatalf("expected base64 with 3 entries, got fmt=%s len=%d err=%v", b64Fmt, len(b64Entries), err)
	}
	if b64Entries[0].Hops[0].Protocol != "vless" || b64Entries[1].Hops[0].Protocol != "hysteria2" || b64Entries[2].Hops[0].Protocol != "socks5" {
		t.Fatalf("unexpected parsed URI protocols: %+v", b64Entries)
	}
}

func TestMarkDuplicatesAndRenderClashChainsAndSingBoxTestConfig(t *testing.T) {
	hopA := CustomHop{
		Name:     "Relay-A",
		Protocol: "vless",
		Server:   "203.0.113.10",
		Port:     443,
		ClashProxy: map[string]any{
			"type": "vless", "server": "203.0.113.10", "port": 443, "uuid": "1111-2222", "tls": true, "servername": "a.example.com",
		},
	}
	hopA.Fingerprint = ComputeHopFingerprint(hopA.Protocol, hopA.Server, hopA.Port, hopA.ClashProxy)

	hopB := CustomHop{
		Name:     "Relay-B",
		Protocol: "hysteria2",
		Server:   "203.0.113.20",
		Port:     8443,
		ClashProxy: map[string]any{
			"type": "hysteria2", "server": "203.0.113.20", "port": 8443, "password": "pwB", "sni": "b.example.com", "skip-cert-verify": true,
		},
	}
	hopB.Fingerprint = ComputeHopFingerprint(hopB.Protocol, hopB.Server, hopB.Port, hopB.ClashProxy)

	hopLanding := CustomHop{
		Name:     "Resi-Landing",
		Protocol: "socks5",
		Server:   "198.51.100.88",
		Port:     1080,
		ClashProxy: map[string]any{
			"type": "socks5", "server": "198.51.100.88", "port": 1080, "username": "u", "password": "p",
		},
	}
	hopLanding.Fingerprint = ComputeHopFingerprint(hopLanding.Protocol, hopLanding.Server, hopLanding.Port, hopLanding.ClashProxy)

	// Dedup against project + existing + batch
	scanned := []CustomEntry{
		{Name: "SameAsProject", Kind: "single", Hops: []CustomHop{hopA}, Fingerprint: hopA.Fingerprint},
		{Name: "SameAsExisting", Kind: "single", Hops: []CustomHop{hopB}, Fingerprint: hopB.Fingerprint},
		{Name: "BrandNew", Kind: "single", Hops: []CustomHop{hopLanding}, Fingerprint: hopLanding.Fingerprint},
		{Name: "DupInBatch", Kind: "single", Hops: []CustomHop{hopLanding}, Fingerprint: hopLanding.Fingerprint},
	}
	marked := MarkScannedDuplicates(scanned,
		map[string]string{hopA.Fingerprint: "Oracle-vless"},
		map[string]string{hopB.Fingerprint: "Saved-Hy2"},
	)
	if !marked[0].Duplicate || marked[0].DupSource != "project" {
		t.Fatalf("expected item 0 duplicate of project, got %+v", marked[0])
	}
	if !marked[1].Duplicate || marked[1].DupSource != "existing" {
		t.Fatalf("expected item 1 duplicate of existing, got %+v", marked[1])
	}
	if marked[2].Duplicate {
		t.Fatalf("expected item 2 unique, got %+v", marked[2])
	}
	if !marked[3].Duplicate || marked[3].DupSource != "batch" {
		t.Fatalf("expected item 3 batch duplicate, got %+v", marked[3])
	}

	// Render Clash YAML with TWO chains sharing the SAME landing node -> zero duplicate names!
	subEntries := []CustomEntry{
		{Name: "Relay-A", Kind: "single", Hops: []CustomHop{hopA}},
		{Name: "A → Landing", Kind: "chain", Hops: []CustomHop{hopA, hopLanding}},
		{Name: "B → Landing", Kind: "chain", Hops: []CustomHop{hopB, hopLanding}},
	}
	outYAML := RenderCustomSubscription(subEntries, "MyCustomSub", "clash")
	var parsed struct {
		Proxies     []map[string]any `yaml:"proxies"`
		ProxyGroups []struct {
			Name    string   `yaml:"name"`
			Proxies []string `yaml:"proxies"`
		} `yaml:"proxy-groups"`
	}
	if err := yaml.Unmarshal([]byte(outYAML), &parsed); err != nil {
		t.Fatalf("RenderCustomSubscription invalid YAML: %v\n%s", err, outYAML)
	}
	seenNames := make(map[string]bool)
	dialerMap := make(map[string]string)
	for _, p := range parsed.Proxies {
		n, _ := p["name"].(string)
		if seenNames[n] {
			t.Fatalf("duplicate proxy name in Clash YAML: %q", n)
		}
		seenNames[n] = true
		if dp, ok := p["dialer-proxy"].(string); ok {
			dialerMap[n] = dp
		}
	}
	if dialerMap["A → Landing"] != "Relay-A" {
		t.Fatalf("expected 'A → Landing' dialer-proxy=Relay-A, got %q (all=%v)", dialerMap["A → Landing"], dialerMap)
	}
	if dialerMap["B → Landing"] != "Relay-B" {
		t.Fatalf("expected 'B → Landing' dialer-proxy=Relay-B, got %q (all=%v)", dialerMap["B → Landing"], dialerMap)
	}
	if len(parsed.ProxyGroups) != 1 || parsed.ProxyGroups[0].Name != "MyCustomSub" {
		t.Fatalf("unexpected proxy-groups: %+v", parsed.ProxyGroups)
	}

	// Build ephemeral sing-box test config for 2-hop chain
	sbBytes, err := BuildSingBoxTestConfig([]CustomHop{hopB, hopLanding}, 18999)
	if err != nil {
		t.Fatalf("BuildSingBoxTestConfig failed: %v", err)
	}
	var sbDoc map[string]any
	if err := json.Unmarshal(sbBytes, &sbDoc); err != nil {
		t.Fatalf("invalid sing-box JSON: %v", err)
	}
	obs, _ := sbDoc["outbounds"].([]any)
	if len(obs) != 3 {
		t.Fatalf("expected 3 outbounds (hop-0, hop-1, direct), got %d", len(obs))
	}
	hop1, _ := obs[1].(map[string]any)
	if hop1["detour"] != "hop-0" {
		t.Fatalf("expected hop-1 detour=hop-0, got %+v", hop1)
	}
}
