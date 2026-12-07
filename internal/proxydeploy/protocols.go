package proxydeploy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/url"
	"strings"
	"time"

	"golang.org/x/crypto/curve25519"
)

type ProtocolMeta struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Transport   string `json:"transport"` // tcp | udp
	Description string `json:"description"`
}

func Catalog() []ProtocolMeta {
	return []ProtocolMeta{
		{ID: "vless_reality", Name: "VLESS + Reality", Transport: "tcp", Description: "无需域名证书，XTLS-Vision 抗特征强"},
		{ID: "hysteria2", Name: "Hysteria2", Transport: "udp", Description: "QUIC 高并发抗丢包，适合跨境高速传输"},
		{ID: "ss2022", Name: "Shadowsocks-2022", Transport: "tcp", Description: "2022-blake3-aes-128-gcm 轻量极速"},
		{ID: "vmess_ws", Name: "VMess + WebSocket", Transport: "tcp", Description: "兼容全客户端，支持 CDN 中转"},
		{ID: "trojan", Name: "Trojan + TLS", Transport: "tcp", Description: "标准 TLS 伪装，全平台通用"},
		{ID: "socks5", Name: "SOCKS5 代理", Transport: "tcp", Description: "内置鉴权标准 SOCKS5 入口"},
	}
}

type InboundSpec struct {
	Protocol   string `json:"protocol"`
	Tag        string `json:"tag"`
	ListenPort int    `json:"listen_port"`
	Transport  string `json:"transport"` // tcp | udp

	// Credentials / params depending on protocol
	UUID       string `json:"uuid,omitempty"`
	Password   string `json:"password,omitempty"`
	Username   string `json:"username,omitempty"`
	Method     string `json:"method,omitempty"`
	SNI        string `json:"sni,omitempty"`
	PrivateKey string `json:"private_key,omitempty"`
	PublicKey  string `json:"public_key,omitempty"`
	ShortID    string `json:"short_id,omitempty"`
	WSPath     string `json:"ws_path,omitempty"`
	CertPEM    string `json:"cert_pem,omitempty"`
	KeyPEM     string `json:"key_pem,omitempty"`
}

// GenerateInbound creates a fresh cryptographically secure inbound specification and ready-to-copy share URI.
func GenerateInbound(nodeID, nodeAlias, serverHost, proto string, customPort int, customSNI string) (InboundSpec, string, error) {
	if serverHost == "" {
		serverHost = "127.0.0.1"
	}
	if nodeAlias == "" {
		nodeAlias = nodeID
	}
	port := customPort
	if port <= 0 {
		port = randomHighPort()
	}
	sni := strings.TrimSpace(customSNI)
	if sni == "" {
		sni = "www.microsoft.com"
	}

	spec := InboundSpec{
		Protocol:   proto,
		Tag:        fmt.Sprintf("%s-%s", nodeID, proto),
		ListenPort: port,
		Transport:  "tcp",
		SNI:        sni,
	}

	switch proto {
	case "vless_reality":
		uuid, err := randomUUIDv4()
		if err != nil {
			return spec, "", err
		}
		priv, pub, err := generateX25519()
		if err != nil {
			return spec, "", err
		}
		sid := randomHex(4)
		spec.UUID = uuid
		spec.PrivateKey = priv
		spec.PublicKey = pub
		spec.ShortID = sid
		label := url.QueryEscape(nodeAlias + "-Reality")
		uri := fmt.Sprintf(
			"vless://%s@%s:%d?encryption=none&flow=xtls-rprx-vision&security=reality&sni=%s&fp=chrome&pbk=%s&sid=%s&type=tcp#%s",
			uuid, hostBracket(serverHost), port, url.QueryEscape(sni), url.QueryEscape(pub), sid, label,
		)
		return spec, uri, nil

	case "hysteria2":
		pass := randomBase64URL(18)
		cert, key, err := generateSelfSignedPEM(sni)
		if err != nil {
			return spec, "", err
		}
		spec.Transport = "udp"
		spec.Password = pass
		spec.CertPEM = cert
		spec.KeyPEM = key
		label := url.QueryEscape(nodeAlias + "-Hy2")
		uri := fmt.Sprintf("hysteria2://%s@%s:%d/?insecure=1&sni=%s#%s",
			url.QueryEscape(pass), hostBracket(serverHost), port, url.QueryEscape(sni), label)
		return spec, uri, nil

	case "ss2022":
		keyBytes := make([]byte, 16)
		if _, err := rand.Read(keyBytes); err != nil {
			return spec, "", err
		}
		keyB64 := base64.StdEncoding.EncodeToString(keyBytes)
		method := "2022-blake3-aes-128-gcm"
		spec.Method = method
		spec.Password = keyB64
		cred := base64.RawURLEncoding.EncodeToString([]byte(method + ":" + keyB64))
		label := url.QueryEscape(nodeAlias + "-SS2022")
		uri := fmt.Sprintf("ss://%s@%s:%d#%s", cred, hostBracket(serverHost), port, label)
		return spec, uri, nil

	case "vmess_ws":
		uuid, err := randomUUIDv4()
		if err != nil {
			return spec, "", err
		}
		wsPath := "/ws/" + randomHex(6)
		spec.UUID = uuid
		spec.WSPath = wsPath
		vmObj := map[string]any{
			"v":    "2",
			"ps":   nodeAlias + "-VMess",
			"add":  serverHost,
			"port": port,
			"id":   uuid,
			"aid":  0,
			"net":  "ws",
			"type": "none",
			"path": wsPath,
			"tls":  "",
		}
		raw, _ := json.Marshal(vmObj)
		uri := "vmess://" + base64.StdEncoding.EncodeToString(raw)
		return spec, uri, nil

	case "trojan":
		pass := randomBase64URL(18)
		cert, key, err := generateSelfSignedPEM(sni)
		if err != nil {
			return spec, "", err
		}
		spec.Password = pass
		spec.CertPEM = cert
		spec.KeyPEM = key
		label := url.QueryEscape(nodeAlias + "-Trojan")
		uri := fmt.Sprintf("trojan://%s@%s:%d?allowInsecure=1&sni=%s#%s",
			url.QueryEscape(pass), hostBracket(serverHost), port, url.QueryEscape(sni), label)
		return spec, uri, nil

	case "socks5":
		user := "op_" + randomHex(4)
		pass := randomBase64URL(14)
		spec.Username = user
		spec.Password = pass
		label := url.QueryEscape(nodeAlias + "-SOCKS5")
		uri := fmt.Sprintf("socks5://%s:%s@%s:%d#%s",
			url.QueryEscape(user), url.QueryEscape(pass), hostBracket(serverHost), port, label)
		return spec, uri, nil

	default:
		return spec, "", fmt.Errorf("unsupported protocol: %s", proto)
	}
}

func BuildShareURI(spec InboundSpec, nodeAlias, serverHost string) string {
	if serverHost == "" {
		serverHost = "127.0.0.1"
	}
	if nodeAlias == "" {
		nodeAlias = spec.Tag
	}
	switch spec.Protocol {
	case "vless_reality":
		return fmt.Sprintf("vless://%s@%s:%d?encryption=none&flow=xtls-rprx-vision&security=reality&sni=%s&fp=chrome&pbk=%s&sid=%s&type=tcp#%s",
			spec.UUID, hostBracket(serverHost), spec.ListenPort, url.QueryEscape(spec.SNI), url.QueryEscape(spec.PublicKey), spec.ShortID, url.QueryEscape(nodeAlias+"-Reality"))
	case "hysteria2":
		return fmt.Sprintf("hysteria2://%s@%s:%d/?insecure=1&sni=%s#%s",
			url.QueryEscape(spec.Password), hostBracket(serverHost), spec.ListenPort, url.QueryEscape(spec.SNI), url.QueryEscape(nodeAlias+"-Hy2"))
	case "ss2022":
		cred := base64.RawURLEncoding.EncodeToString([]byte(spec.Method + ":" + spec.Password))
		return fmt.Sprintf("ss://%s@%s:%d#%s", cred, hostBracket(serverHost), spec.ListenPort, url.QueryEscape(nodeAlias+"-SS2022"))
	case "vmess_ws":
		vmObj := map[string]any{
			"v": "2", "ps": nodeAlias + "-VMess", "add": serverHost, "port": spec.ListenPort,
			"id": spec.UUID, "aid": 0, "net": "ws", "type": "none", "path": spec.WSPath, "tls": "",
		}
		raw, _ := json.Marshal(vmObj)
		return "vmess://" + base64.StdEncoding.EncodeToString(raw)
	case "trojan":
		return fmt.Sprintf("trojan://%s@%s:%d?allowInsecure=1&sni=%s#%s",
			url.QueryEscape(spec.Password), hostBracket(serverHost), spec.ListenPort, url.QueryEscape(spec.SNI), url.QueryEscape(nodeAlias+"-Trojan"))
	case "socks5":
		return fmt.Sprintf("socks5://%s:%s@%s:%d#%s",
			url.QueryEscape(spec.Username), url.QueryEscape(spec.Password), hostBracket(serverHost), spec.ListenPort, url.QueryEscape(nodeAlias+"-SOCKS5"))
	default:
		return ""
	}
}

func hostBracket(h string) string {
	if strings.Contains(h, ":") && !strings.HasPrefix(h, "[") {
		return "[" + h + "]"
	}
	return h
}

func randomHighPort() int {
	n, err := rand.Int(rand.Reader, big.NewInt(30000))
	if err != nil {
		return 24433
	}
	return 20000 + int(n.Int64())
}

func randomHex(byteLen int) string {
	b := make([]byte, byteLen)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func randomBase64URL(byteLen int) string {
	b := make([]byte, byteLen)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func randomUUIDv4() (string, error) {
	var u [16]byte
	if _, err := rand.Read(u[:]); err != nil {
		return "", err
	}
	u[6] = (u[6] & 0x0f) | 0x40
	u[8] = (u[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		u[0:4], u[4:6], u[6:8], u[8:10], u[10:16]), nil
}

func generateX25519() (privB64, pubB64 string, err error) {
	var priv [32]byte
	if _, err := rand.Read(priv[:]); err != nil {
		return "", "", err
	}
	priv[0] &= 248
	priv[31] &= 127
	priv[31] |= 64
	pub, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		return "", "", err
	}
	return base64.RawURLEncoding.EncodeToString(priv[:]), base64.RawURLEncoding.EncodeToString(pub), nil
}

func generateSelfSignedPEM(commonName string) (certPEM, keyPEM string, err error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return "", "", err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: commonName},
		DNSNames:     []string{commonName},
		NotBefore:    time.Now().Add(-1 * time.Hour),
		NotAfter:     time.Now().Add(10 * 365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return "", "", err
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return "", "", err
	}
	cPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	kPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return string(cPEM), string(kPEM), nil
}
