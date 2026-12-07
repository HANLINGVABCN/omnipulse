package proxydeploy

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// RenderSingBoxConfig builds a complete valid sing-box JSON configuration from enabled InboundSpecs.
// If certDir is non-empty, TLS PEM files are referenced inside certDir (and written by WriteCertFiles).
func RenderSingBoxConfig(specs []InboundSpec, certDir string) ([]byte, error) {
	inbounds := make([]map[string]any, 0, len(specs))
	for _, s := range specs {
		switch s.Protocol {
		case "vless_reality":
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
					"server_name": s.SNI,
					"reality": map[string]any{
						"enabled": true,
						"handshake": map[string]any{
							"server":      s.SNI,
							"server_port": 443,
						},
						"private_key": s.PrivateKey,
						"short_id":    []string{s.ShortID},
					},
				},
			})
		case "hysteria2":
			inbounds = append(inbounds, map[string]any{
				"type":        "hysteria2",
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
			inbounds = append(inbounds, map[string]any{
				"type":        "vmess",
				"tag":         s.Tag,
				"listen":      "::",
				"listen_port": s.ListenPort,
				"users": []map[string]any{
					{"uuid": s.UUID, "alterId": 0},
				},
				"transport": map[string]any{
					"type": "ws",
					"path": s.WSPath,
				},
			})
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
