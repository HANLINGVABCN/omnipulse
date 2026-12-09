package proxydeploy

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// RenderSingBoxConfig builds a complete, hardened sing-box 1.11+ JSON configuration from enabled InboundSpecs.
// Automatically applies modern route actions: protocol sniffing, private/EasyTier subnet isolation, and BitTorrent blocking.
func RenderSingBoxConfig(specs []InboundSpec, certDir string) ([]byte, error) {
	inbounds := make([]map[string]any, 0, len(specs))
	for _, s := range specs {
		switch s.Protocol {
		case "vless_reality":
			sni := strings.TrimSpace(s.SNI)
			if sni == "" {
				sni = DefaultRealitySNI
			}
			inbounds = append(inbounds, map[string]any{
				"type":        "vless",
				"tag":         s.Tag,
				"listen":      "::",
				"listen_port": s.ListenPort,
				"users": []map[string]any{
					{"uuid": s.UUID, "flow": "xtls-rprx-vision"},
				},
				"tls": map[string]any{
					"enabled":     true,
					"server_name": sni,
					"reality": map[string]any{
						"enabled": true,
						"handshake": map[string]any{
							"server":      sni,
							"server_port": 443,
						},
						"private_key": s.PrivateKey,
						"short_id":    []string{s.ShortID},
					},
				},
			})

		case "hysteria2":
			ib := map[string]any{
				"type":        "hysteria2",
				"tag":         s.Tag,
				"listen":      "::",
				"listen_port": s.ListenPort,
				"users": []map[string]any{
					{"password": s.Password},
				},
				"tls": map[string]any{
					"enabled":          true,
					"alpn":             []string{"h3"},
					"certificate_path": filepath.Join(certDir, s.Tag+".crt"),
					"key_path":         filepath.Join(certDir, s.Tag+".key"),
				},
			}
			if s.EffectiveIgnoreClientBandwidth() {
				// Force gentle BBR congestion control; prevents aggressive Brutal UDP flooding on NAT/shared hosts
				ib["ignore_client_bandwidth"] = true
			} else {
				if s.UpMbps >= MinSafeBandwidthMbps && s.UpMbps <= MaxSafeBandwidthMbps {
					ib["up_mbps"] = s.UpMbps
				}
				if s.DownMbps >= MinSafeBandwidthMbps && s.DownMbps <= MaxSafeBandwidthMbps {
					ib["down_mbps"] = s.DownMbps
				}
			}
			if masq := strings.TrimSpace(s.Masquerade); masq != "" {
				ib["masquerade"] = masq
			}
			if obfs := strings.TrimSpace(s.ObfsPassword); obfs != "" {
				ib["obfs"] = map[string]any{
					"type":     "salamander",
					"password": obfs,
				}
			}
			inbounds = append(inbounds, ib)

		case "tuic":
			cc := normalizeCongestionControl(s.CongestionControl)
			inbounds = append(inbounds, map[string]any{
				"type":               "tuic",
				"tag":                s.Tag,
				"listen":             "::",
				"listen_port":        s.ListenPort,
				"congestion_control": cc,
				"zero_rtt_handshake": false,
				"users": []map[string]any{
					{"uuid": s.UUID, "password": s.Password},
				},
				"tls": map[string]any{
					"enabled":          true,
					"alpn":             []string{"h3"},
					"certificate_path": filepath.Join(certDir, s.Tag+".crt"),
					"key_path":         filepath.Join(certDir, s.Tag+".key"),
				},
			})

		case "ss2022":
			inbounds = append(inbounds, map[string]any{
				"type":        "shadowsocks",
				"tag":         s.Tag,
				"listen":      "::",
				"listen_port": s.ListenPort,
				"method":      s.Method,
				"password":    s.Password,
			})

		case "vmess_ws":
			wsTransport := map[string]any{
				"type": "ws",
				"path": s.WSPath,
			}
			if host := strings.TrimSpace(s.WSHost); host != "" {
				wsTransport["headers"] = map[string]string{"Host": host}
			}
			ib := map[string]any{
				"type":        "vmess",
				"tag":         s.Tag,
				"listen":      "::",
				"listen_port": s.ListenPort,
				"users": []map[string]any{
					{"uuid": s.UUID, "alterId": 0},
				},
				"transport": wsTransport,
			}
			if s.TLSEnabled {
				ib["tls"] = map[string]any{
					"enabled":          true,
					"certificate_path": filepath.Join(certDir, s.Tag+".crt"),
					"key_path":         filepath.Join(certDir, s.Tag+".key"),
				}
			}
			inbounds = append(inbounds, ib)

		case "trojan":
			inbounds = append(inbounds, map[string]any{
				"type":        "trojan",
				"tag":         s.Tag,
				"listen":      "::",
				"listen_port": s.ListenPort,
				"users": []map[string]any{
					{"password": s.Password},
				},
				"tls": map[string]any{
					"enabled":          true,
					"certificate_path": filepath.Join(certDir, s.Tag+".crt"),
					"key_path":         filepath.Join(certDir, s.Tag+".key"),
				},
			})

		case "socks5":
			inbounds = append(inbounds, map[string]any{
				"type":        "socks",
				"tag":         s.Tag,
				"listen":      "::",
				"listen_port": s.ListenPort,
				"users": []map[string]any{
					{"username": s.Username, "password": s.Password},
				},
			})
		}
	}

	doc := map[string]any{
		"log": map[string]any{
			"level":     "warn",
			"timestamp": true,
		},
		"inbounds": inbounds,
		"outbounds": []map[string]any{
			{"type": "direct", "tag": "direct"},
		},
		"route": map[string]any{
			"auto_detect_interface": true,
			"rules": []map[string]any{
				{"action": "sniff"},
				{"ip_is_private": true, "action": "reject"},
				{
					"ip_cidr": []string{
						"10.66.0.0/16",    // OmniPulse EasyTier mesh subnet isolation
						"127.0.0.0/8",     // Loopback isolation
						"::1/128",         // IPv6 loopback isolation
						"169.254.0.0/16",  // Cloud metadata (IMDS) protection
						"fe80::/10",       // Link-local isolation
					},
					"action": "reject",
				},
				{"protocol": "bittorrent", "action": "reject"},
			},
			"final": "direct",
		},
	}
	return json.MarshalIndent(doc, "", "  ")
}

func WriteCertFiles(specs []InboundSpec, certDir string) error {
	if err := os.MkdirAll(certDir, 0700); err != nil {
		return err
	}
	for _, s := range specs {
		if s.CertPEM != "" && s.KeyPEM != "" {
			if err := os.WriteFile(filepath.Join(certDir, s.Tag+".crt"), []byte(s.CertPEM), 0600); err != nil {
				return fmt.Errorf("write cert: %w", err)
			}
			if err := os.WriteFile(filepath.Join(certDir, s.Tag+".key"), []byte(s.KeyPEM), 0600); err != nil {
				return fmt.Errorf("write key: %w", err)
			}
		}
	}
	return nil
}
