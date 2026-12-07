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

	for _, meta := range Catalog() {
		spec, uri, err := GenerateInbound("vps-1", "Tokyo", "198.51.100.2", meta.ID, 0, "www.apple.com")
		if err != nil {
			t.Fatalf("GenerateInbound(%s): %v", meta.ID, err)
		}
		if uri == "" {
			t.Fatalf("expected non-empty URI for %s", meta.ID)
		}
		switch meta.ID {
		case "vless_reality":
			if !strings.HasPrefix(uri, "vless://") || spec.PrivateKey == "" || spec.PublicKey == "" {
				t.Fatalf("invalid vless_reality: %s", uri)
			}
		case "hysteria2":
			if !strings.HasPrefix(uri, "hysteria2://") || spec.CertPEM == "" || spec.Transport != "udp" {
				t.Fatalf("invalid hysteria2: %s", uri)
			}
		case "ss2022":
			if !strings.HasPrefix(uri, "ss://") || spec.Method != "2022-blake3-aes-128-gcm" {
				t.Fatalf("invalid ss2022: %s", uri)
			}
		case "vmess_ws":
			if !strings.HasPrefix(uri, "vmess://") || spec.WSPath == "" {
				t.Fatalf("invalid vmess_ws: %s", uri)
			}
		case "trojan":
			if !strings.HasPrefix(uri, "trojan://") || spec.CertPEM == "" {
				t.Fatalf("invalid trojan: %s", uri)
			}
		case "socks5":
			if !strings.HasPrefix(uri, "socks5://") || spec.Username == "" {
				t.Fatalf("invalid socks5: %s", uri)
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
	if len(inb) != len(Catalog()) {
		t.Fatalf("expected %d inbounds, got %d", len(Catalog()), len(inb))
	}

	b64Sub := RenderSubscription(items, "base64")
	decoded, err := base64.StdEncoding.DecodeString(b64Sub)
	if err != nil {
		t.Fatalf("decode base64 sub: %v", err)
	}
	if len(strings.Split(strings.TrimSpace(string(decoded)), "\n")) != len(Catalog()) {
		t.Fatalf("expected %d lines in decoded sub", len(Catalog()))
	}

	clashYAML := RenderSubscription(items, "clash")
	if !strings.Contains(clashYAML, "proxies:") || !strings.Contains(clashYAML, "reality-opts:") {
		t.Fatalf("unexpected clash YAML:\n%s", clashYAML)
	}
}
