package proxydeploy

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func TestGenerateAllProtocolsAndRenderSingBox(t *testing.T) {
	var specs []InboundSpec
	var items []SubItem

	cat := Catalog()
	if len(cat) != 9 {
		t.Fatalf("expected 9 protocols in catalog, got %d", len(cat))
	}

	singBoxCount := 0
	for _, meta := range cat {
		spec, uri, err := GenerateInbound("vps-1", "Tokyo", "198.51.100.2", meta.ID, 0, "www.apple.com")
		if err != nil {
			t.Fatalf("GenerateInbound(%s): %v", meta.ID, err)
		}
		if uri == "" {
			t.Fatalf("expected non-empty URI for %s", meta.ID)
		}
		if meta.ID != "tsubasa" {
			singBoxCount++
		}
		switch meta.ID {
		case "vless_reality":
			if !strings.HasPrefix(uri, "vless://") || spec.PrivateKey == "" || spec.PublicKey == "" || spec.Fingerprint != "chrome" {
				t.Fatalf("invalid vless_reality: %s", uri)
			}
		case "hysteria2":
			if !strings.HasPrefix(uri, "hysteria2://") || spec.CertPEM == "" || spec.Transport != "udp" {
				t.Fatalf("invalid hysteria2: %s", uri)
			}
			if !spec.EffectiveIgnoreClientBandwidth() {
				t.Fatalf("expected hysteria2 default ignore_client_bandwidth=true for NAT safety")
			}
			if spec.Masquerade != DefaultHy2Masquerade {
				t.Fatalf("expected default masquerade %q, got %q", DefaultHy2Masquerade, spec.Masquerade)
			}
		case "tuic":
			if !strings.HasPrefix(uri, "tuic://") || spec.UUID == "" || spec.Password == "" || spec.CertPEM == "" || spec.Transport != "udp" {
				t.Fatalf("invalid tuic: %s", uri)
			}
			if spec.CongestionControl != "bbr" {
				t.Fatalf("expected tuic default bbr, got %q", spec.CongestionControl)
			}
		case "ss2022":
			if !strings.HasPrefix(uri, "ss://") || spec.Method != "2022-blake3-aes-128-gcm" || spec.Transport != "both" {
				t.Fatalf("invalid ss2022: %s (transport=%s)", uri, spec.Transport)
			}
			if keyLenForSS2022Password(spec.Password) != 16 {
				t.Fatalf("expected 16-byte PSK for aes-128-gcm, got %d", keyLenForSS2022Password(spec.Password))
			}
		case "vmess_ws":
			if !strings.HasPrefix(uri, "vmess://") || spec.WSPath == "" {
				t.Fatalf("invalid vmess_ws: %s", uri)
			}
		case "trojan":
			if !strings.HasPrefix(uri, "trojan://") || spec.CertPEM == "" {
				t.Fatalf("invalid trojan: %s", uri)
			}
		case "anytls":
			if !strings.HasPrefix(uri, "anytls://") || spec.Password == "" || spec.CertPEM == "" {
				t.Fatalf("invalid anytls: %s", uri)
			}
		case "socks5":
			if !strings.HasPrefix(uri, "socks5://") || spec.Username == "" || spec.Transport != "both" {
				t.Fatalf("invalid socks5: %s (transport=%s)", uri, spec.Transport)
			}
		case "tsubasa":
			if !strings.HasPrefix(uri, "tsubasa://") || spec.Password == "" || spec.Transport != "udp" || spec.PortEnd <= spec.ListenPort {
				t.Fatalf("invalid tsubasa: %s (port=%d-%d transport=%s)", uri, spec.ListenPort, spec.PortEnd, spec.Transport)
			}
		}
		specs = append(specs, spec)
		items = append(items, SubItem{
			NodeAlias:  "Tokyo",
			ServerHost: "198.51.100.2",
			Spec:       spec,
			ShareURI:   uri,
		})
	}

	rawCfg, err := RenderSingBoxConfig(specs, "/tmp/sb-certs")
	if err != nil {
		t.Fatalf("RenderSingBoxConfig: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(rawCfg, &parsed); err != nil {
		t.Fatalf("invalid sing-box JSON: %v", err)
	}
	inb, _ := parsed["inbounds"].([]any)
	if len(inb) != singBoxCount {
		t.Fatalf("expected %d sing-box inbounds (excluding tsubasa sidecar), got %d", singBoxCount, len(inb))
	}

	cfgText := string(rawCfg)
	for _, mustContain := range []string{
		`"action": "sniff"`,
		`"ip_is_private": true`,
		`"10.66.0.0/16"`,
		`"169.254.0.0/16"`,
		`"protocol": "bittorrent"`,
		`"ignore_client_bandwidth": true`,
		`"masquerade": "https://www.bing.com"`,
		`"type": "tuic"`,
		`"type": "anytls"`,
	} {
		if !strings.Contains(cfgText, mustContain) {
			t.Fatalf("expected sing-box config to contain %s, got:\n%s", mustContain, cfgText)
		}
	}

	b64Sub := RenderSubscription(items, "base64")
	decoded, err := base64.StdEncoding.DecodeString(b64Sub)
	if err != nil {
		t.Fatalf("decode base64 sub: %v", err)
	}
	if len(strings.Split(strings.TrimSpace(string(decoded)), "\n")) != singBoxCount {
		t.Fatalf("expected %d lines in decoded base64 sub (excluding tsubasa), got %d", singBoxCount, len(strings.Split(strings.TrimSpace(string(decoded)), "\n")))
	}
	tsubasaSub := strings.TrimSpace(RenderSubscription(items, "tsubasa"))
	if !strings.HasPrefix(tsubasaSub, "tsubasa://") || len(strings.Split(tsubasaSub, "\n")) != 1 {
		t.Fatalf("expected 1 tsubasa:// line in tsubasa sub, got %q", tsubasaSub)
	}

	clashYAML := RenderSubscription(items, "clash")
	if strings.Contains(clashYAML, "tsubasa://") || strings.Contains(clashYAML, "Tsubasa") {
		t.Fatalf("expected clash YAML to exclude tsubasa:\n%s", clashYAML)
	}
	for _, kw := range []string{"proxies:", "reality-opts:", "type: tuic", "congestion-controller: bbr", "type: hysteria2", "type: anytls"} {
		if !strings.Contains(clashYAML, kw) {
			t.Fatalf("expected clash YAML to contain %q:\n%s", kw, clashYAML)
		}
	}
}

func TestHysteria2BandwidthValidationAndObfs(t *testing.T) {
	bbrOff := false
	badLow := 1
	badHigh := 10000
	good := 200
	obfs := "secret-salamander"

	if _, _, err := GenerateInboundWithOptions("n1", "HK", "1.2.3.4", "hysteria2", InboundOptions{
		IgnoreClientBandwidth: &bbrOff,
		UpMbps:                &badLow,
	}); err == nil {
		t.Fatalf("expected error for up_mbps=1")
	}

	if _, _, err := GenerateInboundWithOptions("n1", "HK", "1.2.3.4", "hysteria2", InboundOptions{
		IgnoreClientBandwidth: &bbrOff,
		DownMbps:              &badHigh,
	}); err == nil {
		t.Fatalf("expected error for down_mbps=10000")
	}

	spec, uri, err := GenerateInboundWithOptions("n1", "HK", "1.2.3.4", "hysteria2", InboundOptions{
		Port:                  24443,
		SNI:                   "hy2.example.com",
		IgnoreClientBandwidth: &bbrOff,
		UpMbps:                &good,
		DownMbps:              &good,
		ObfsPassword:          &obfs,
		CertID:                "cert-1",
		CertPEM:               "FAKE-CERT",
		KeyPEM:                "FAKE-KEY",
		CertTrusted:           true,
	})
	if err != nil {
		t.Fatalf("valid hy2 options failed: %v", err)
	}
	if !strings.Contains(uri, "insecure=0") || !strings.Contains(uri, "obfs=salamander") {
		t.Fatalf("unexpected hy2 URI: %s", uri)
	}
	rawCfg, err := RenderSingBoxConfig([]InboundSpec{spec}, "/tmp/sb-certs")
	if err != nil {
		t.Fatalf("RenderSingBoxConfig: %v", err)
	}
	cfgStr := string(rawCfg)
	if !strings.Contains(cfgStr, `"up_mbps": 200`) || !strings.Contains(cfgStr, `"salamander"`) || strings.Contains(cfgStr, `"ignore_client_bandwidth"`) {
		t.Fatalf("unexpected hy2 sing-box config:\n%s", cfgStr)
	}
}

func TestApplyInboundOptionsPreservesCredentials(t *testing.T) {
	orig, _, err := GenerateInboundWithOptions("n1", "JP", "198.51.100.9", "vless_reality", InboundOptions{
		Port: 23456,
		SNI:  "www.apple.com",
	})
	if err != nil {
		t.Fatalf("GenerateInboundWithOptions: %v", err)
	}

	updated, uri, err := ApplyInboundOptions(orig, "JP", "198.51.100.9", InboundOptions{
		Port:        34567,
		SNI:         "www.icloud.com",
		Fingerprint: "safari",
	})
	if err != nil {
		t.Fatalf("ApplyInboundOptions: %v", err)
	}
	if updated.UUID != orig.UUID || updated.PrivateKey != orig.PrivateKey || updated.PublicKey != orig.PublicKey || updated.ShortID != orig.ShortID {
		t.Fatalf("expected credentials to be preserved on port/options update")
	}
	if updated.ListenPort != 34567 || updated.SNI != "www.icloud.com" || updated.Fingerprint != "safari" {
		t.Fatalf("updated fields not applied: %+v", updated)
	}
	if !strings.Contains(uri, "fp=safari") || !strings.Contains(uri, "sni=www.icloud.com") || !strings.Contains(uri, ":34567?") {
		t.Fatalf("unexpected updated URI: %s", uri)
	}

	// SS2022 cipher upgrade from 16-byte to 32-byte key auto-adjusts PSK length
	ssOrig, _, err := GenerateInboundWithOptions("n1", "JP", "198.51.100.9", "ss2022", InboundOptions{Port: 25000})
	if err != nil {
		t.Fatalf("ss2022 generate: %v", err)
	}
	ss256, _, err := ApplyInboundOptions(ssOrig, "JP", "198.51.100.9", InboundOptions{
		Port:   25001,
		Method: "2022-blake3-aes-256-gcm",
	})
	if err != nil {
		t.Fatalf("ss2022 apply: %v", err)
	}
	if ss256.Method != "2022-blake3-aes-256-gcm" || keyLenForSS2022Password(ss256.Password) != 32 {
		t.Fatalf("expected 32-byte key for aes-256-gcm, got method=%s len=%d", ss256.Method, keyLenForSS2022Password(ss256.Password))
	}

	// VMess + WS + TLS with trusted cert
	tlsOn := true
	vm, vmURI, err := GenerateInboundWithOptions("n1", "JP", "198.51.100.9", "vmess_ws", InboundOptions{
		Port:        26000,
		WSPath:      "/cdn-ws",
		WSHost:      "ws.example.com",
		TLSEnabled:  &tlsOn,
		CertID:      "cert-cdn",
		CertPEM:     "CERT",
		KeyPEM:      "KEY",
		CertTrusted: true,
	})
	if err != nil {
		t.Fatalf("vmess_ws generate: %v", err)
	}
	if !vm.TLSEnabled || vm.SNI != "ws.example.com" || vm.WSPath != "/cdn-ws" {
		t.Fatalf("unexpected vmess spec: %+v", vm)
	}
	clash := RenderSubscription([]SubItem{{NodeAlias: "JP", ServerHost: "198.51.100.9", Spec: vm, ShareURI: vmURI}}, "clash")
	if !strings.Contains(clash, "Host: ws.example.com") || !strings.Contains(clash, "skip-cert-verify: false") {
		t.Fatalf("unexpected vmess clash YAML:\n%s", clash)
	}
}

func TestWARPImportAndSingBoxRendering(t *testing.T) {
	priv, _, err := generateWireGuardKeypair()
	if err != nil {
		t.Fatalf("generateWireGuardKeypair: %v", err)
	}

	legacyJSON := `{"private_key":"` + priv + `","peer_public_key":"bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=","reserved":[93,116,113],"v4_address":"172.16.0.2/32","v6_address":"2606:4700:110::2/128","endpoint":"162.159.192.10","endpoint_port":2408}`
	warp, err := ParseWARPImportJSON(legacyJSON)
	if err != nil {
		t.Fatalf("ParseWARPImportJSON: %v", err)
	}
	if warp.Endpoint != "162.159.192.10:2408" || len(warp.Reserved) != 3 || warp.Reserved[0] != 93 {
		t.Fatalf("unexpected imported warp: %+v", warp)
	}

	redacted := warp.RedactedForAPI()
	if _, leaked := redacted["private_key"]; leaked {
		t.Fatalf("RedactedForAPI must never leak private_key")
	}

	spec, _, err := GenerateInbound("n1", "JP", "1.2.3.4", "vless_reality", 443, "www.apple.com")
	if err != nil {
		t.Fatalf("GenerateInbound: %v", err)
	}

	// Smart AI/Media unlock mode
	warp.Enabled = true
	warp.Mode = WARPModeAIMedia
	warp.CustomDomains = []string{"reddit.com"}
	rawAI, err := RenderSingBoxConfigWithWARP([]InboundSpec{spec}, "/tmp/sb-certs", warp)
	if err != nil {
		t.Fatalf("RenderSingBoxConfigWithWARP(ai_media): %v", err)
	}
	strAI := string(rawAI)
	for _, kw := range []string{`"endpoints"`, `"type": "wireguard"`, `"tag": "warp-out"`, `"openai.com"`, `"claude.ai"`, `"reddit.com"`, `"final": "direct"`, `"10.66.0.0/16"`} {
		if !strings.Contains(strAI, kw) {
			t.Fatalf("expected ai_media config to contain %s:\n%s", kw, strAI)
		}
	}

	// Global WARP mode with hostname endpoint (verifies DNS block added)
	warp.Mode = WARPModeGlobal
	warp.Endpoint = "engage.cloudflareclient.com:2408"
	rawGlobal, err := RenderSingBoxConfigWithWARP([]InboundSpec{spec}, "/tmp/sb-certs", warp)
	if err != nil {
		t.Fatalf("RenderSingBoxConfigWithWARP(global): %v", err)
	}
	strGlobal := string(rawGlobal)
	for _, kw := range []string{`"final": "warp-out"`, `"engage.cloudflareclient.com"`, `"dns-cf"`, `"protocol": "bittorrent"`} {
		if !strings.Contains(strGlobal, kw) {
			t.Fatalf("expected global config to contain %s:\n%s", kw, strGlobal)
		}
	}
}

func TestBuildShareURIWithPortAndSubscriptionExternalPort(t *testing.T) {
	spec, _, err := GenerateInbound("nat-1", "TamagoHK", "hk.example.com", "vless_reality", 8443, "www.apple.com")
	if err != nil {
		t.Fatalf("GenerateInbound: %v", err)
	}
	uri := BuildShareURIWithPort(spec, "TamagoHK", "hk.example.com", 35000)
	if !strings.Contains(uri, "@hk.example.com:35000?") {
		t.Fatalf("expected external port 35000 in share URI, got %s", uri)
	}
	if strings.Contains(uri, ":8443") {
		t.Fatalf("did not expect internal port 8443 in external share URI, got %s", uri)
	}
	item := SubItem{
		NodeAlias:  "TamagoHK",
		ServerHost: "hk.example.com",
		ServerPort: 35000,
		Spec:       spec,
		ShareURI:   uri,
	}
	clash := RenderSubscription([]SubItem{item}, "clash")
	if !strings.Contains(clash, "port: 35000") || !strings.Contains(clash, "server: hk.example.com") {
		t.Fatalf("expected Clash YAML to use external port 35000, got:\n%s", clash)
	}
	hop := BuildHopFromProjectInbound("nat-1", item)
	if hop.Port != 35000 || hop.Server != "hk.example.com" {
		t.Fatalf("expected CustomHop to use external port 35000, got %+v", hop)
	}
}
