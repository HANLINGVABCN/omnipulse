package proxydeploy

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"
)

type SubItem struct {
	NodeAlias  string
	ServerHost string
	ServerPort int // optional external/NAT connect port; 0 falls back to Spec.ListenPort
	Spec       InboundSpec
	ShareURI   string
}

func RenderSubscription(items []SubItem, format string) string {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "tsubasa", "yamabiko":
		var lines []string
		for _, it := range items {
			if it.Spec.Protocol == "tsubasa" && it.ShareURI != "" {
				lines = append(lines, it.ShareURI)
			}
		}
		return strings.Join(lines, "\n")

	case "raw":
		var lines []string
		for _, it := range items {
			if it.Spec.Protocol == "tsubasa" {
				continue
			}
			if it.ShareURI != "" {
				lines = append(lines, it.ShareURI)
			}
		}
		return strings.Join(lines, "\n")

	case "clash", "yaml":
		proxies := make([]map[string]any, 0, len(items))
		names := make([]string, 0, len(items))
		for _, it := range items {
			p := toClashProxy(it)
			if p != nil {
				name, _ := p["name"].(string)
				proxies = append(proxies, p)
				names = append(names, name)
			}
		}
		doc := map[string]any{
			"proxies": proxies,
			"proxy-groups": []map[string]any{
				{
					"name":    "OmniPulse",
					"type":    "select",
					"proxies": append([]string{"DIRECT"}, names...),
				},
			},
		}
		raw, _ := yaml.Marshal(doc)
		return string(raw)

	default: // base64
		var lines []string
		for _, it := range items {
			if it.Spec.Protocol == "tsubasa" {
				continue
			}
			if it.ShareURI != "" {
				lines = append(lines, it.ShareURI)
			}
		}
		return base64.StdEncoding.EncodeToString([]byte(strings.Join(lines, "\n")))
	}
}

func toClashProxy(it SubItem) map[string]any {
	s := it.Spec
	port := it.ServerPort
	if port <= 0 {
		port = s.ListenPort
	}
	name := it.NodeAlias + "-" + s.Protocol
	switch s.Protocol {
	case "vless_reality":
		fp := s.Fingerprint
		if fp == "" {
			fp = "chrome"
		}
		return map[string]any{
			"name":               name,
			"type":               "vless",
			"server":             it.ServerHost,
			"port":               port,
			"uuid":               s.UUID,
			"network":            "tcp",
			"tls":                true,
			"udp":                true,
			"flow":               "xtls-rprx-vision",
			"servername":         s.SNI,
			"client-fingerprint": fp,
			"reality-opts": map[string]any{
				"public-key": s.PublicKey,
				"short-id":   s.ShortID,
			},
		}
	case "hysteria2":
		p := map[string]any{
			"name":             name,
			"type":             "hysteria2",
			"server":           it.ServerHost,
			"port":             port,
			"password":         s.Password,
			"sni":              s.SNI,
			"skip-cert-verify": !s.CertTrusted,
		}
		if s.ObfsPassword != "" {
			p["obfs"] = "salamander"
			p["obfs-password"] = s.ObfsPassword
		}
		if !s.EffectiveIgnoreClientBandwidth() {
			if s.UpMbps > 0 {
				p["up"] = fmt.Sprintf("%d Mbps", s.UpMbps)
			}
			if s.DownMbps > 0 {
				p["down"] = fmt.Sprintf("%d Mbps", s.DownMbps)
			}
		}
		return p
	case "tuic":
		cc := s.CongestionControl
		if cc == "" {
			cc = "bbr"
		}
		return map[string]any{
			"name":                  name,
			"type":                  "tuic",
			"server":                it.ServerHost,
			"port":                  port,
			"uuid":                  s.UUID,
			"password":              s.Password,
			"sni":                   s.SNI,
			"alpn":                  []string{"h3"},
			"congestion-controller": cc,
			"udp-relay-mode":        "native",
			"skip-cert-verify":      !s.CertTrusted,
		}
	case "ss2022":
		return map[string]any{
			"name":     name,
			"type":     "ss",
			"server":   it.ServerHost,
			"port":     port,
			"cipher":   s.Method,
			"password": s.Password,
			"udp":      true,
		}
	case "vmess_ws":
		wsOpts := map[string]any{
			"path": s.WSPath,
		}
		if strings.TrimSpace(s.WSHost) != "" {
			wsOpts["headers"] = map[string]string{"Host": strings.TrimSpace(s.WSHost)}
		}
		p := map[string]any{
			"name":    name,
			"type":    "vmess",
			"server":  it.ServerHost,
			"port":    port,
			"uuid":    s.UUID,
			"alterId": 0,
			"cipher":  "auto",
			"network": "ws",
			"ws-opts": wsOpts,
		}
		if s.TLSEnabled {
			p["tls"] = true
			if s.SNI != "" {
				p["servername"] = s.SNI
			}
			p["skip-cert-verify"] = !s.CertTrusted
		}
		return p
	case "trojan":
		return map[string]any{
			"name":             name,
			"type":             "trojan",
			"server":           it.ServerHost,
			"port":             port,
			"password":         s.Password,
			"sni":              s.SNI,
			"skip-cert-verify": !s.CertTrusted,
		}
	case "anytls":
		fp := s.Fingerprint
		if fp == "" {
			fp = "chrome"
		}
		return map[string]any{
			"name":               name,
			"type":               "anytls",
			"server":             it.ServerHost,
			"port":               port,
			"password":           s.Password,
			"sni":                s.SNI,
			"client-fingerprint": fp,
			"udp":                true,
			"skip-cert-verify":   !s.CertTrusted,
		}
	case "socks5":
		return map[string]any{
			"name":     name,
			"type":     "socks5",
			"server":   it.ServerHost,
			"port":     port,
			"username": s.Username,
			"password": s.Password,
			"udp":      true,
		}
	}
	return nil
}

func ParseInboundSpec(raw json.RawMessage) (InboundSpec, error) {
	var s InboundSpec
	err := json.Unmarshal(raw, &s)
	return s, err
}
