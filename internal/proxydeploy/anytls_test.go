package proxydeploy

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestAnyTLSLifecycleConfigAndSubscription(t *testing.T) {
	spec, uri, err := GenerateInboundWithOptions("lax-1", "牛马云LAX", "192.255.178.90", "anytls", InboundOptions{
		Port:        24433,
		SNI:         "cdn.example.com",
		Fingerprint: "safari",
	})
	if err != nil {
		t.Fatalf("GenerateInboundWithOptions(anytls): %v", err)
	}
	if spec.Protocol != "anytls" || spec.Transport != "tcp" || spec.ListenPort != 24433 {
		t.Fatalf("unexpected spec header: %+v", spec)
	}
	if spec.Password == "" || spec.CertPEM == "" || spec.KeyPEM == "" {
		t.Fatalf("expected password and self-signed cert/key generated")
	}
	if !strings.HasPrefix(uri, "anytls://") || !strings.Contains(uri, "sni=cdn.example.com") || !strings.Contains(uri, "insecure=1") || !strings.Contains(uri, "fp=safari") {
		t.Fatalf("unexpected anytls share URI: %s", uri)
	}

	// Render sing-box JSON and verify anytls inbound structure
	rawCfg, err := RenderSingBoxConfig([]InboundSpec{spec}, "/tmp/certs")
	if err != nil {
		t.Fatalf("RenderSingBoxConfig(anytls): %v", err)
	}
	var doc struct {
		Inbounds []map[string]any `json:"inbounds"`
	}
	if err := json.Unmarshal(rawCfg, &doc); err != nil {
		t.Fatalf("unmarshal sing-box config: %v", err)
	}
	if len(doc.Inbounds) != 1 || doc.Inbounds[0]["type"] != "anytls" {
		t.Fatalf("expected 1 anytls inbound, got %+v", doc.Inbounds)
	}
	users, _ := doc.Inbounds[0]["users"].([]any)
	if len(users) != 1 {
		t.Fatalf("expected 1 anytls user, got %+v", doc.Inbounds[0]["users"])
	}

	// Clash/Mihomo YAML export
	clashYAML := RenderSubscription([]SubItem{{
		NodeAlias:  "牛马云LAX",
		ServerHost: "192.255.178.90",
		ServerPort: 24433,
		Spec:       spec,
		ShareURI:   uri,
	}}, "clash")
	for _, want := range []string{"type: anytls", "sni: cdn.example.com", "client-fingerprint: safari", "skip-cert-verify: true"} {
		if !strings.Contains(clashYAML, want) {
			t.Fatalf("clash YAML missing %q:\n%s", want, clashYAML)
		}
	}

	// Round-trip parse via ParseArbitraryProxyConfig + ConvertClashProxyToSingBoxOutbound
	entries, kind, err := ParseArbitraryProxyConfig(uri)
	if err != nil || kind != "raw_uri" || len(entries) != 1 {
		t.Fatalf("ParseArbitraryProxyConfig(anytls): err=%v kind=%q len=%d", err, kind, len(entries))
	}
	hop := entries[0].Hops[0]
	if hop.Protocol != "anytls" || hop.Port != 24433 {
		t.Fatalf("unexpected parsed hop: %+v", hop)
	}
	ob, err := ConvertClashProxyToSingBoxOutbound("test-anytls", hop.ClashProxy, "")
	if err != nil || ob["type"] != "anytls" || ob["password"] != spec.Password {
		t.Fatalf("ConvertClashProxyToSingBoxOutbound(anytls): err=%v ob=%+v", err, ob)
	}

	// ApplyInboundOptions preserves password while updating SNI and port
	spec2, uri2, err := ApplyInboundOptions(spec, "牛马云LAX", "192.255.178.90", InboundOptions{
		Port:        25555,
		SNI:         "edge.example.org",
		CertID:      "cert-1",
		CertPEM:     spec.CertPEM,
		KeyPEM:      spec.KeyPEM,
		CertTrusted: true,
	})
	if err != nil {
		t.Fatalf("ApplyInboundOptions(anytls): %v", err)
	}
	if spec2.Password != spec.Password || spec2.ListenPort != 25555 || !spec2.CertTrusted {
		t.Fatalf("unexpected updated spec: %+v", spec2)
	}
	if !strings.Contains(uri2, "insecure=0") || !strings.Contains(uri2, "sni=edge.example.org") {
		t.Fatalf("unexpected updated URI: %s", uri2)
	}
}
