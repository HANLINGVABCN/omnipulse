package proxydeploy

import (
	"encoding/base64"
	"encoding/json"
	"strings"

	"gopkg.in/yaml.v3"
)

type SubItem struct {
	NodeAlias  string
	ServerHost string
	Spec       InboundSpec
	ShareURI   string
}

func RenderSubscription(items []SubItem, format string) string {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "raw":
		var lines []string
		for _, it := range items {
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
			if it.ShareURI != "" {
				lines = append(lines, it.ShareURI)
			}
		}
		return base64.StdEncoding.EncodeToString([]byte(strings.Join(lines, "\n")))
	}
}

func toClashProxy(it SubItem) map[string]any {
	s := it.Spec
	name := it.NodeAlias + "-" + s.Protocol
	switch s.Protocol {
	case "vless_reality":
		return map[string]any{
			"name":               name,
			"type":               "vless",
			"server":             it.ServerHost,
			"port":               s.ListenPort,
			"uuid":               s.UUID,
			"network":            "tcp",
			"tls":                true,
			"udp":                true,
			"flow":               "xtls-rprx-vision",
			"servername":         s.SNI,
			"client-fingerprint": "chrome",
			"reality-opts": map[string]any{
				"public-key": s.PublicKey,
				"short-id":   s.ShortID,
			},
		}
	case "hysteria2":
		return map[string]any{
			"name":            name,
			"type":            "hysteria2",
			"server":          it.ServerHost,
			"port":            s.ListenPort,
			"password":        s.Password,
			"sni":             s.SNI,
			"skip-cert-verify": true,
		}
	case "ss2022":
		return map[string]any{
			"name":     name,
			"type":     "ss",
			"server":   it.ServerHost,
			"port":     s.ListenPort,
			"cipher":   s.Method,
			"password": s.Password,
			"udp":      true,
		}
	case "vmess_ws":
		return map[string]any{
			"name":    name,
			"type":    "vmess",
			"server":  it.ServerHost,
			"port":    s.ListenPort,
			"uuid":    s.UUID,
			"alterId": 0,
			"cipher":  "auto",
			"network": "ws",
			"ws-opts": map[string]any{
				"path": s.WSPath,
			},
		}
	case "trojan":
		return map[string]any{
			"name":             name,
			"type":             "trojan",
			"server":           it.ServerHost,
			"port":             s.ListenPort,
			"password":         s.Password,
			"sni":              s.SNI,
			"skip-cert-verify": true,
		}
	case "socks5":
		return map[string]any{
			"name":     name,
			"type":     "socks5",
			"server":   it.ServerHost,
			"port":     s.ListenPort,
			"username": s.Username,
			"password": s.Password,
		}
	}
	return nil
}

func ParseInboundSpec(raw json.RawMessage) (InboundSpec, error) {
	var s InboundSpec
	err := json.Unmarshal(raw, &s)
	return s, err
}
