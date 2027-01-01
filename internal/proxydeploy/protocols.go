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

const (
	DefaultRealitySNI     = "www.apple.com"
	DefaultTLSFakeSNI     = "www.bing.com"
	DefaultHy2Masquerade  = "https://www.bing.com"
	MinSafeBandwidthMbps  = 10
	MaxSafeBandwidthMbps  = 2000
)

type ProtocolMeta struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Transport    string `json:"transport"` // tcp | udp | both
	Description  string `json:"description"`
	SupportsSNI  bool   `json:"supports_sni"`
	SupportsCert bool   `json:"supports_cert"`
	SecurityNote string `json:"security_note,omitempty"`
}

func Catalog() []ProtocolMeta {
	return []ProtocolMeta{
		{
			ID:           "vless_reality",
			Name:         "VLESS + Reality",
			Transport:    "tcp",
			Description:  "无需域名证书，XTLS-Vision 抗特征强",
			SupportsSNI:  true,
			SupportsCert: false,
			SecurityNote: "建议优先选用低延迟大站域名作为 Reality 握手目标（如 www.apple.com / www.icloud.com）",
		},
		{
			ID:           "hysteria2",
			Name:         "Hysteria2",
			Transport:    "udp",
			Description:  "QUIC 高并发抗丢包，默认 BBR 防打爆 NAT 母鸡",
			SupportsSNI:  true,
			SupportsCert: true,
			SecurityNote: "默认开启忽略客户端暴力带宽（改走温和 BBR）并启用网页伪装回落，符合 NAT 小鸡合规要求",
		},
		{
			ID:           "tuic",
			Name:         "TUIC v5",
			Transport:    "udp",
			Description:  "基于 QUIC 的低延迟 UDP 多路复用代理，默认 BBR 拥塞控制",
			SupportsSNI:  true,
			SupportsCert: true,
			SecurityNote: "支持复用主控证书库真实证书（免跳过证书校验），UDP 转发体验极佳",
		},
		{
			ID:           "ss2022",
			Name:         "Shadowsocks-2022",
			Transport:    "both",
			Description:  "现代 AEAD-2022 轻量极速（自动放行 TCP + UDP）",
			SupportsSNI:  false,
			SupportsCert: false,
			SecurityNote: "纯加密隧道协议，无需伪装域名；防火墙自动同时放行 TCP 与 UDP",
		},
		{
			ID:           "vmess_ws",
			Name:         "VMess + WebSocket",
			Transport:    "tcp",
			Description:  "支持套 Cloudflare CDN 中转与可选 TLS 加密",
			SupportsSNI:  false,
			SupportsCert: true,
			SecurityNote: "直连建议开启 TLS 或配合 Cloudflare CDN（填写 WS Host 域名），避免明文特征暴露",
		},
		{
			ID:           "trojan",
			Name:         "Trojan + TLS",
			Transport:    "tcp",
			Description:  "标准 TLS 加密伪装，全平台客户端通用",
			SupportsSNI:  true,
			SupportsCert: true,
			SecurityNote: "建议绑定主控证书库中的真实域名证书以关闭客户端 allowInsecure",
		},
		{
			ID:           "anytls",
			Name:         "AnyTLS",
			Transport:    "tcp",
			Description:  "sing-box 1.12+ 原生动态填充抗 TLS-in-TLS 长度特征协议",
			SupportsSNI:  true,
			SupportsCert: true,
			SecurityNote: "现代抗指纹 TLS 代理（支持 Mihomo / sing-box 客户端），推荐绑定主控证书库中的真实域名证书",
		},
		{
			ID:           "socks5",
			Name:         "SOCKS5 代理",
			Transport:    "both",
			Description:  "内置鉴权标准 SOCKS5 入口（TCP + UDP）",
			SupportsSNI:  false,
			SupportsCert: false,
			SecurityNote: "⚠️ 明文传输协议，无 TLS 加密！仅建议配合防火墙严格白名单或内网中转使用",
		},
		{
			ID:           "tsubasa",
			Name:         "Tsubasa 抗丢包隧道",
			Transport:    "udp",
			Description:  "独立二进制 FEC 抗丢包 + 多路径 UDP 隧道（Yamabiko 客户端）",
			SupportsSNI:  false,
			SupportsCert: false,
			SecurityNote: "独立于 sing-box 运行，需 root 与 /dev/net/tun；开启自动放行 UDP 端口段，支持中枢一键热更与启动失败自动回滚",
		},
	}
}

// InboundOptions carries user-configurable protocol parameters passed from the API/UI.
type InboundOptions struct {
	Port                  int     `json:"port,omitempty"`
	PortEnd               int     `json:"port_end,omitempty"`
	SNI                   string  `json:"sni,omitempty"`
	Fingerprint           string  `json:"fingerprint,omitempty"`
	Method                string  `json:"method,omitempty"`
	WSPath                string  `json:"ws_path,omitempty"`
	WSHost                string  `json:"ws_host,omitempty"`
	TLSEnabled            *bool   `json:"tls_enabled,omitempty"`
	IgnoreClientBandwidth *bool   `json:"ignore_client_bandwidth,omitempty"`
	UpMbps                *int    `json:"up_mbps,omitempty"`
	DownMbps              *int    `json:"down_mbps,omitempty"`
	Masquerade            *string `json:"masquerade,omitempty"`
	ObfsPassword          *string `json:"obfs_password,omitempty"`
	CongestionControl     string  `json:"congestion_control,omitempty"`
	CertID                string  `json:"cert_id,omitempty"`
	CertPEM               string  `json:"cert_pem,omitempty"`
	KeyPEM                string  `json:"key_pem,omitempty"`
	CertTrusted           bool    `json:"cert_trusted,omitempty"`
	// Tsubasa anti-packet-loss sidecar options
	TunAddr          string  `json:"tun_addr,omitempty"`
	ConnWindow       string  `json:"conn_window,omitempty"`
	ObfsPrefix       *string `json:"obfs_prefix,omitempty"`       // tls | quic | none
	TsubasaTransport string  `json:"tsubasa_transport,omitempty"` // udp | auto | faketcp
	LookSite         *string `json:"look_site,omitempty"`         // optional host:port active-probe fallback for QUIC look
	ManageFirewall   *bool   `json:"manage_firewall,omitempty"`   // default false when managed by OmniPulse nftables
	MaxRate          *string `json:"max_rate,omitempty"`
	ExtraArgs        *string `json:"extra_args,omitempty"`
}

type InboundSpec struct {
	Protocol   string `json:"protocol"`
	Tag        string `json:"tag"`
	ListenPort int    `json:"listen_port"`
	PortEnd    int    `json:"port_end,omitempty"` // optional end port for UDP range protocols (tsubasa)
	Transport  string `json:"transport"`          // tcp | udp | both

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

	// Extended protocol-specific hardened parameters
	Fingerprint           string `json:"fingerprint,omitempty"`             // vless_reality: chrome/firefox/safari/ios/random
	IgnoreClientBandwidth *bool  `json:"ignore_client_bandwidth,omitempty"` // hysteria2: default true (BBR, NAT-safe)
	UpMbps                int    `json:"up_mbps,omitempty"`                 // hysteria2: 0 or 10..2000
	DownMbps              int    `json:"down_mbps,omitempty"`               // hysteria2: 0 or 10..2000
	Masquerade            string `json:"masquerade,omitempty"`              // hysteria2: active-probe HTTP/3 camouflage URL
	ObfsPassword          string `json:"obfs_password,omitempty"`           // hysteria2: optional salamander obfs password
	CongestionControl     string `json:"congestion_control,omitempty"`      // tuic: bbr | cubic | new_reno
	WSHost                string `json:"ws_host,omitempty"`                 // vmess_ws: optional CDN Host header
	TLSEnabled            bool   `json:"tls_enabled,omitempty"`             // vmess_ws: optional TLS
	CertID                string `json:"cert_id,omitempty"`                 // optional shared OmniPulse cert library ID
	CertTrusted           bool   `json:"cert_trusted,omitempty"`            // true when backed by real CA cert from library

	// Tsubasa sidecar parameters
	TunAddr          string `json:"tun_addr,omitempty"`          // e.g. 10.99.0.1/24
	ConnWindow       string `json:"conn_window,omitempty"`       // e.g. 64M
	ObfsPrefix       string `json:"obfs_prefix,omitempty"`       // tls | quic | none
	TsubasaTransport string `json:"tsubasa_transport,omitempty"` // udp | auto | faketcp
	LookSite         string `json:"look_site,omitempty"`         // optional host:port fallback for QUIC look
	ManageFirewall   *bool  `json:"manage_firewall,omitempty"`   // nil/false => -firewall=false on v313.05+
	MaxRate          string `json:"max_rate,omitempty"`          // optional e.g. 500M
	ExtraArgs        string `json:"extra_args,omitempty"`        // optional pass-through flags for upstream updates
}

func boolPtr(v bool) *bool { return &v }

// EffectiveTsubasaManageFirewall defaults to false so tsubasa-tun v313+ respects OmniPulse's own nftables firewall.
func (s InboundSpec) EffectiveTsubasaManageFirewall() bool {
	if s.ManageFirewall == nil {
		return false
	}
	return *s.ManageFirewall
}

// EffectiveTransport returns the actual firewall L4 transport ("tcp" | "udp" | "both") for this inbound.
func (s InboundSpec) EffectiveTransport() string {
	if s.Protocol == "tsubasa" {
		switch normalizeTsubasaTransport(s.TsubasaTransport) {
		case "auto":
			return "both"
		case "faketcp":
			return "tcp"
		default:
			return "udp"
		}
	}
	if s.Transport != "" {
		return s.Transport
	}
	return TransportForProtocol(s.Protocol)
}

// EffectiveIgnoreClientBandwidth defaults to true (BBR, NAT-safe) even for legacy Hysteria2 configs where the pointer is nil.
func (s InboundSpec) EffectiveIgnoreClientBandwidth() bool {
	if s.IgnoreClientBandwidth == nil {
		return true
	}
	return *s.IgnoreClientBandwidth
}

func normalizeSS2022Method(raw string) (string, int) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "2022-blake3-aes-256-gcm":
		return "2022-blake3-aes-256-gcm", 32
	case "2022-blake3-chacha20-poly1305":
		return "2022-blake3-chacha20-poly1305", 32
	default:
		return "2022-blake3-aes-128-gcm", 16
	}
}

func normalizeFingerprint(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "firefox", "safari", "ios", "edge", "android", "random", "randomized":
		return strings.ToLower(strings.TrimSpace(raw))
	default:
		return "chrome"
	}
}

func normalizeCongestionControl(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "cubic", "new_reno":
		return strings.ToLower(strings.TrimSpace(raw))
	default:
		return "bbr"
	}
}

func clampSafeBandwidthMbps(v int) (int, error) {
	if v == 0 {
		return 0, nil
	}
	if v < MinSafeBandwidthMbps || v > MaxSafeBandwidthMbps {
		return 0, fmt.Errorf("Hysteria2 带宽上限需在 %d～%d Mbps 之间（或填 0 不限/自动 BBR），严禁填 1 或 10000 等极端值", MinSafeBandwidthMbps, MaxSafeBandwidthMbps)
	}
	return v, nil
}

func normalizeMasqueradeURL(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil
	}
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", fmt.Errorf("Hysteria2 伪装站点必须是合法的 http(s):// 地址（如 https://www.bing.com）")
	}
	return s, nil
}

func normalizeWSPath(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "/ws/" + randomHex(6)
	}
	if !strings.HasPrefix(s, "/") {
		s = "/" + s
	}
	return s
}

func keyLenForSS2022Password(b64 string) int {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil {
		return 0
	}
	return len(raw)
}

func generateSS2022Key(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(b), nil
}

// GenerateInbound creates a fresh cryptographically secure inbound specification and ready-to-copy share URI.
func GenerateInbound(nodeID, nodeAlias, serverHost, proto string, customPort int, customSNI string) (InboundSpec, string, error) {
	return GenerateInboundWithOptions(nodeID, nodeAlias, serverHost, proto, InboundOptions{
		Port: customPort,
		SNI:  customSNI,
	})
}

// GenerateInboundWithOptions creates a fresh hardened inbound specification using optional per-protocol overrides.
func GenerateInboundWithOptions(nodeID, nodeAlias, serverHost, proto string, opts InboundOptions) (InboundSpec, string, error) {
	if serverHost == "" {
		serverHost = "127.0.0.1"
	}
	if nodeAlias == "" {
		nodeAlias = nodeID
	}
	port := opts.Port
	if port < 0 || port > 65535 {
		return InboundSpec{}, "", fmt.Errorf("监听端口 %d 不合法（需为 1~65535，或 0 随机）", port)
	}
	if port == 0 {
		port = randomHighPort()
	}

	spec := InboundSpec{
		Protocol:   proto,
		Tag:        fmt.Sprintf("%s-%s", nodeID, proto),
		ListenPort: port,
		Transport:  TransportForProtocol(proto),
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
		sni := strings.TrimSpace(opts.SNI)
		if sni == "" {
			sni = DefaultRealitySNI
		}
		spec.UUID = uuid
		spec.PrivateKey = priv
		spec.PublicKey = pub
		spec.ShortID = randomHex(4)
		spec.SNI = sni
		spec.Fingerprint = normalizeFingerprint(opts.Fingerprint)
		return spec, BuildShareURI(spec, nodeAlias, serverHost), nil

	case "hysteria2":
		pass := randomBase64URL(18)
		sni := strings.TrimSpace(opts.SNI)
		if sni == "" {
			sni = DefaultTLSFakeSNI
		}
		spec.Password = pass
		spec.SNI = sni
		spec.IgnoreClientBandwidth = boolPtr(true)
		spec.Masquerade = DefaultHy2Masquerade
		if err := applyTLSAndCert(&spec, opts, sni); err != nil {
			return spec, "", err
		}
		if err := applyHy2Options(&spec, opts); err != nil {
			return spec, "", err
		}
		return spec, BuildShareURI(spec, nodeAlias, serverHost), nil

	case "tuic":
		uuid, err := randomUUIDv4()
		if err != nil {
			return spec, "", err
		}
		sni := strings.TrimSpace(opts.SNI)
		if sni == "" {
			sni = DefaultTLSFakeSNI
		}
		spec.UUID = uuid
		spec.Password = randomBase64URL(16)
		spec.SNI = sni
		spec.CongestionControl = normalizeCongestionControl(opts.CongestionControl)
		if err := applyTLSAndCert(&spec, opts, sni); err != nil {
			return spec, "", err
		}
		return spec, BuildShareURI(spec, nodeAlias, serverHost), nil

	case "ss2022":
		method, keyLen := normalizeSS2022Method(opts.Method)
		keyB64, err := generateSS2022Key(keyLen)
		if err != nil {
			return spec, "", err
		}
		spec.Method = method
		spec.Password = keyB64
		return spec, BuildShareURI(spec, nodeAlias, serverHost), nil

	case "vmess_ws":
		uuid, err := randomUUIDv4()
		if err != nil {
			return spec, "", err
		}
		spec.UUID = uuid
		spec.WSPath = normalizeWSPath(opts.WSPath)
		spec.WSHost = strings.TrimSpace(opts.WSHost)
		if opts.TLSEnabled != nil && *opts.TLSEnabled {
			spec.TLSEnabled = true
			sni := strings.TrimSpace(opts.SNI)
			if sni == "" {
				sni = spec.WSHost
			}
			if sni == "" {
				sni = DefaultTLSFakeSNI
			}
			spec.SNI = sni
			if err := applyTLSAndCert(&spec, opts, sni); err != nil {
				return spec, "", err
			}
		}
		return spec, BuildShareURI(spec, nodeAlias, serverHost), nil

	case "trojan":
		sni := strings.TrimSpace(opts.SNI)
		if sni == "" {
			sni = DefaultTLSFakeSNI
		}
		spec.Password = randomBase64URL(18)
		spec.SNI = sni
		if err := applyTLSAndCert(&spec, opts, sni); err != nil {
			return spec, "", err
		}
		return spec, BuildShareURI(spec, nodeAlias, serverHost), nil

	case "anytls":
		sni := strings.TrimSpace(opts.SNI)
		if sni == "" {
			sni = DefaultTLSFakeSNI
		}
		spec.Password = randomBase64URL(18)
		spec.SNI = sni
		spec.Fingerprint = normalizeFingerprint(opts.Fingerprint)
		if err := applyTLSAndCert(&spec, opts, sni); err != nil {
			return spec, "", err
		}
		return spec, BuildShareURI(spec, nodeAlias, serverHost), nil

	case "socks5":
		spec.Username = "op_" + randomHex(4)
		spec.Password = randomBase64URL(14)
		return spec, BuildShareURI(spec, nodeAlias, serverHost), nil

	case "tsubasa":
		spec.Password = randomBase64URL(20)
		spec.TunAddr = DefaultTsubasaTunAddr
		spec.ConnWindow = DefaultTsubasaConnWindow
		spec.ObfsPrefix = "tls"
		if opts.PortEnd > 0 {
			pe, err := validateTsubasaPortRange(port, opts.PortEnd)
			if err != nil {
				return spec, "", err
			}
			spec.PortEnd = pe
		} else {
			// Default to 8 consecutive UDP ports for multipath stability unless near 65535.
			pe := port + DefaultTsubasaPortSpan - 1
			if pe > 65535 {
				pe = 65535
			}
			spec.PortEnd = pe
		}
		if err := applyTsubasaOptions(&spec, opts); err != nil {
			return spec, "", err
		}
		return spec, BuildShareURI(spec, nodeAlias, serverHost), nil

	default:
		return spec, "", fmt.Errorf("unsupported protocol: %s", proto)
	}
}

// ApplyInboundOptions updates port and protocol-specific settings on an existing InboundSpec
// WITHOUT regenerating UUIDs, passwords, or Reality private keys.
func ApplyInboundOptions(existing InboundSpec, nodeAlias, serverHost string, opts InboundOptions) (InboundSpec, string, error) {
	spec := existing
	spec.Transport = TransportForProtocol(spec.Protocol)
	if opts.Port < 0 || opts.Port > 65535 {
		return existing, "", fmt.Errorf("监听端口 %d 不合法（需为 1~65535）", opts.Port)
	}
	if opts.Port > 0 {
		spec.ListenPort = opts.Port
	}
	if spec.ListenPort <= 0 {
		spec.ListenPort = randomHighPort()
	}

	switch spec.Protocol {
	case "vless_reality":
		if strings.TrimSpace(opts.SNI) != "" {
			spec.SNI = strings.TrimSpace(opts.SNI)
		}
		if spec.SNI == "" {
			spec.SNI = DefaultRealitySNI
		}
		if strings.TrimSpace(opts.Fingerprint) != "" {
			spec.Fingerprint = normalizeFingerprint(opts.Fingerprint)
		}
		if spec.Fingerprint == "" {
			spec.Fingerprint = "chrome"
		}

	case "hysteria2":
		if strings.TrimSpace(opts.SNI) != "" {
			spec.SNI = strings.TrimSpace(opts.SNI)
		}
		if spec.SNI == "" {
			spec.SNI = DefaultTLSFakeSNI
		}
		if err := applyHy2Options(&spec, opts); err != nil {
			return spec, "", err
		}
		if opts.CertPEM != "" && opts.KeyPEM != "" {
			spec.CertID = opts.CertID
			spec.CertPEM = opts.CertPEM
			spec.KeyPEM = opts.KeyPEM
			spec.CertTrusted = opts.CertTrusted
		} else if opts.CertID == "" && spec.CertID != "" {
			// Switched back from library cert to self-signed
			cert, key, err := generateSelfSignedPEM(spec.SNI)
			if err != nil {
				return spec, "", err
			}
			spec.CertID = ""
			spec.CertPEM = cert
			spec.KeyPEM = key
			spec.CertTrusted = false
		} else if spec.CertPEM == "" || spec.KeyPEM == "" {
			cert, key, err := generateSelfSignedPEM(spec.SNI)
			if err != nil {
				return spec, "", err
			}
			spec.CertPEM = cert
			spec.KeyPEM = key
		}

	case "tuic":
		if strings.TrimSpace(opts.SNI) != "" {
			spec.SNI = strings.TrimSpace(opts.SNI)
		}
		if spec.SNI == "" {
			spec.SNI = DefaultTLSFakeSNI
		}
		if strings.TrimSpace(opts.CongestionControl) != "" {
			spec.CongestionControl = normalizeCongestionControl(opts.CongestionControl)
		}
		if spec.CongestionControl == "" {
			spec.CongestionControl = "bbr"
		}
		if opts.CertPEM != "" && opts.KeyPEM != "" {
			spec.CertID = opts.CertID
			spec.CertPEM = opts.CertPEM
			spec.KeyPEM = opts.KeyPEM
			spec.CertTrusted = opts.CertTrusted
		} else if opts.CertID == "" && spec.CertID != "" {
			cert, key, err := generateSelfSignedPEM(spec.SNI)
			if err != nil {
				return spec, "", err
			}
			spec.CertID = ""
			spec.CertPEM = cert
			spec.KeyPEM = key
			spec.CertTrusted = false
		}

	case "ss2022":
		if strings.TrimSpace(opts.Method) != "" {
			method, keyLen := normalizeSS2022Method(opts.Method)
			spec.Method = method
			if keyLenForSS2022Password(spec.Password) != keyLen {
				k, err := generateSS2022Key(keyLen)
				if err != nil {
					return spec, "", err
				}
				spec.Password = k
			}
		}

	case "vmess_ws":
		if strings.TrimSpace(opts.WSPath) != "" {
			spec.WSPath = normalizeWSPath(opts.WSPath)
		}
		spec.WSHost = strings.TrimSpace(opts.WSHost)
		if opts.TLSEnabled != nil {
			spec.TLSEnabled = *opts.TLSEnabled
		}
		if spec.TLSEnabled {
			if strings.TrimSpace(opts.SNI) != "" {
				spec.SNI = strings.TrimSpace(opts.SNI)
			}
			if spec.SNI == "" {
				spec.SNI = spec.WSHost
			}
			if spec.SNI == "" {
				spec.SNI = DefaultTLSFakeSNI
			}
			if opts.CertPEM != "" && opts.KeyPEM != "" {
				spec.CertID = opts.CertID
				spec.CertPEM = opts.CertPEM
				spec.KeyPEM = opts.KeyPEM
				spec.CertTrusted = opts.CertTrusted
			} else if spec.CertPEM == "" || spec.KeyPEM == "" || (opts.CertID == "" && spec.CertID != "") {
				cert, key, err := generateSelfSignedPEM(spec.SNI)
				if err != nil {
					return spec, "", err
				}
				spec.CertID = ""
				spec.CertPEM = cert
				spec.KeyPEM = key
				spec.CertTrusted = false
			}
		} else {
			spec.CertID = ""
			spec.CertTrusted = false
		}

	case "trojan":
		if strings.TrimSpace(opts.SNI) != "" {
			spec.SNI = strings.TrimSpace(opts.SNI)
		}
		if spec.SNI == "" {
			spec.SNI = DefaultTLSFakeSNI
		}
		if opts.CertPEM != "" && opts.KeyPEM != "" {
			spec.CertID = opts.CertID
			spec.CertPEM = opts.CertPEM
			spec.KeyPEM = opts.KeyPEM
			spec.CertTrusted = opts.CertTrusted
		} else if opts.CertID == "" && spec.CertID != "" {
			cert, key, err := generateSelfSignedPEM(spec.SNI)
			if err != nil {
				return spec, "", err
			}
			spec.CertID = ""
			spec.CertPEM = cert
			spec.KeyPEM = key
			spec.CertTrusted = false
		}

	case "anytls":
		if strings.TrimSpace(opts.SNI) != "" {
			spec.SNI = strings.TrimSpace(opts.SNI)
		}
		if spec.SNI == "" {
			spec.SNI = DefaultTLSFakeSNI
		}
		if strings.TrimSpace(opts.Fingerprint) != "" {
			spec.Fingerprint = normalizeFingerprint(opts.Fingerprint)
		}
		if spec.Fingerprint == "" {
			spec.Fingerprint = "chrome"
		}
		if opts.CertPEM != "" && opts.KeyPEM != "" {
			spec.CertID = opts.CertID
			spec.CertPEM = opts.CertPEM
			spec.KeyPEM = opts.KeyPEM
			spec.CertTrusted = opts.CertTrusted
		} else if opts.CertID == "" && spec.CertID != "" {
			cert, key, err := generateSelfSignedPEM(spec.SNI)
			if err != nil {
				return spec, "", err
			}
			spec.CertID = ""
			spec.CertPEM = cert
			spec.KeyPEM = key
			spec.CertTrusted = false
		} else if spec.CertPEM == "" || spec.KeyPEM == "" {
			cert, key, err := generateSelfSignedPEM(spec.SNI)
			if err != nil {
				return spec, "", err
			}
			spec.CertPEM = cert
			spec.KeyPEM = key
		}

	case "socks5":
		// Port update only; credentials preserved

	case "tsubasa":
		prevPort := existing.ListenPort
		prevEnd := existing.PortEnd
		if opts.PortEnd > 0 {
			pe, err := validateTsubasaPortRange(spec.ListenPort, opts.PortEnd)
			if err != nil {
				return spec, "", err
			}
			spec.PortEnd = pe
		} else if opts.Port > 0 && prevPort > 0 && prevEnd >= prevPort {
			// Preserve previous port range width when only the start port was changed.
			span := prevEnd - prevPort
			pe := spec.ListenPort + span
			if pe > 65535 {
				pe = 65535
			}
			spec.PortEnd = pe
		} else if spec.PortEnd < spec.ListenPort {
			spec.PortEnd = spec.ListenPort
		}
		if err := applyTsubasaOptions(&spec, opts); err != nil {
			return spec, "", err
		}
	}

	return spec, BuildShareURI(spec, nodeAlias, serverHost), nil
}

func applyTLSAndCert(spec *InboundSpec, opts InboundOptions, sni string) error {
	if opts.CertPEM != "" && opts.KeyPEM != "" {
		spec.CertID = opts.CertID
		spec.CertPEM = opts.CertPEM
		spec.KeyPEM = opts.KeyPEM
		spec.CertTrusted = opts.CertTrusted
		return nil
	}
	cert, key, err := generateSelfSignedPEM(sni)
	if err != nil {
		return err
	}
	spec.CertID = ""
	spec.CertPEM = cert
	spec.KeyPEM = key
	spec.CertTrusted = false
	return nil
}

func applyHy2Options(spec *InboundSpec, opts InboundOptions) error {
	if opts.IgnoreClientBandwidth != nil {
		v := *opts.IgnoreClientBandwidth
		spec.IgnoreClientBandwidth = &v
	} else if spec.IgnoreClientBandwidth == nil {
		spec.IgnoreClientBandwidth = boolPtr(true)
	}
	if opts.UpMbps != nil {
		u, err := clampSafeBandwidthMbps(*opts.UpMbps)
		if err != nil {
			return err
		}
		spec.UpMbps = u
	}
	if opts.DownMbps != nil {
		d, err := clampSafeBandwidthMbps(*opts.DownMbps)
		if err != nil {
			return err
		}
		spec.DownMbps = d
	}
	if opts.Masquerade != nil {
		m, err := normalizeMasqueradeURL(*opts.Masquerade)
		if err != nil {
			return err
		}
		spec.Masquerade = m
	}
	if opts.ObfsPassword != nil {
		spec.ObfsPassword = strings.TrimSpace(*opts.ObfsPassword)
	}
	return nil
}

func BuildShareURI(spec InboundSpec, nodeAlias, serverHost string) string {
	return BuildShareURIWithPort(spec, nodeAlias, serverHost, 0)
}

// BuildShareURIWithPort builds a client share URI using externalPort when > 0 (for asymmetric NAT mapping),
// falling back to spec.ListenPort otherwise.
func BuildShareURIWithPort(spec InboundSpec, nodeAlias, serverHost string, externalPort int) string {
	if serverHost == "" {
		serverHost = "127.0.0.1"
	}
	if nodeAlias == "" {
		nodeAlias = spec.Tag
	}
	port := externalPort
	if port <= 0 {
		port = spec.ListenPort
	}
	switch spec.Protocol {
	case "vless_reality":
		fp := spec.Fingerprint
		if fp == "" {
			fp = "chrome"
		}
		return fmt.Sprintf("vless://%s@%s:%d?encryption=none&flow=xtls-rprx-vision&security=reality&sni=%s&fp=%s&pbk=%s&sid=%s&type=tcp#%s",
			spec.UUID, hostBracket(serverHost), port, url.QueryEscape(spec.SNI), url.QueryEscape(fp), url.QueryEscape(spec.PublicKey), spec.ShortID, url.QueryEscape(nodeAlias+"-Reality"))

	case "hysteria2":
		q := url.Values{}
		if spec.CertTrusted {
			q.Set("insecure", "0")
		} else {
			q.Set("insecure", "1")
		}
		if spec.SNI != "" {
			q.Set("sni", spec.SNI)
		}
		if spec.ObfsPassword != "" {
			q.Set("obfs", "salamander")
			q.Set("obfs-password", spec.ObfsPassword)
		}
		return fmt.Sprintf("hysteria2://%s@%s:%d/?%s#%s",
			url.QueryEscape(spec.Password), hostBracket(serverHost), port, q.Encode(), url.QueryEscape(nodeAlias+"-Hy2"))

	case "tuic":
		cc := spec.CongestionControl
		if cc == "" {
			cc = "bbr"
		}
		q := url.Values{}
		q.Set("congestion_control", cc)
		q.Set("alpn", "h3")
		q.Set("udp_relay_mode", "native")
		if spec.SNI != "" {
			q.Set("sni", spec.SNI)
		}
		if !spec.CertTrusted {
			q.Set("allow_insecure", "1")
		}
		return fmt.Sprintf("tuic://%s:%s@%s:%d?%s#%s",
			url.QueryEscape(spec.UUID), url.QueryEscape(spec.Password), hostBracket(serverHost), port, q.Encode(), url.QueryEscape(nodeAlias+"-TUIC"))

	case "ss2022":
		cred := base64.RawURLEncoding.EncodeToString([]byte(spec.Method + ":" + spec.Password))
		return fmt.Sprintf("ss://%s@%s:%d#%s", cred, hostBracket(serverHost), port, url.QueryEscape(nodeAlias+"-SS2022"))

	case "vmess_ws":
		tlsStr := ""
		sniStr := ""
		if spec.TLSEnabled {
			tlsStr = "tls"
			sniStr = spec.SNI
		}
		vmObj := map[string]any{
			"v":    "2",
			"ps":   nodeAlias + "-VMess",
			"add":  serverHost,
			"port": port,
			"id":   spec.UUID,
			"aid":  0,
			"net":  "ws",
			"type": "none",
			"host": spec.WSHost,
			"path": spec.WSPath,
			"tls":  tlsStr,
			"sni":  sniStr,
		}
		raw, _ := json.Marshal(vmObj)
		return "vmess://" + base64.StdEncoding.EncodeToString(raw)

	case "trojan":
		insec := "1"
		if spec.CertTrusted {
			insec = "0"
		}
		return fmt.Sprintf("trojan://%s@%s:%d?allowInsecure=%s&sni=%s#%s",
			url.QueryEscape(spec.Password), hostBracket(serverHost), port, insec, url.QueryEscape(spec.SNI), url.QueryEscape(nodeAlias+"-Trojan"))

	case "anytls":
		q := url.Values{}
		if spec.SNI != "" {
			q.Set("sni", spec.SNI)
		}
		if spec.CertTrusted {
			q.Set("insecure", "0")
		} else {
			q.Set("insecure", "1")
		}
		if fp := strings.TrimSpace(spec.Fingerprint); fp != "" {
			q.Set("fp", fp)
		}
		return fmt.Sprintf("anytls://%s@%s:%d/?%s#%s",
			url.QueryEscape(spec.Password), hostBracket(serverHost), port, q.Encode(), url.QueryEscape(nodeAlias+"-AnyTLS"))

	case "socks5":
		return fmt.Sprintf("socks5://%s:%s@%s:%d#%s",
			url.QueryEscape(spec.Username), url.QueryEscape(spec.Password), hostBracket(serverHost), port, url.QueryEscape(nodeAlias+"-SOCKS5"))

	case "tsubasa":
		q := url.Values{}
		switch strings.ToLower(strings.TrimSpace(spec.ObfsPrefix)) {
		case "none", "off":
			// No obfuscation query parameter
		case "quic":
			q.Set("look", "quic")
			sni := strings.TrimSpace(spec.SNI)
			if sni == "" {
				sni = DefaultTLSFakeSNI
			}
			q.Set("sni", sni)
		default: // "tls"
			q.Set("obfs", "tls")
		}
		switch normalizeTsubasaTransport(spec.TsubasaTransport) {
		case "auto":
			q.Set("transport", "faketcp-auto")
		case "faketcp":
			q.Set("transport", "faketcp")
		}
		qs := ""
		if enc := q.Encode(); enc != "" {
			qs = "?" + enc
		}
		return fmt.Sprintf("tsubasa://%s@%s:%d%s#%s",
			url.QueryEscape(spec.Password), hostBracket(serverHost), port, qs, url.QueryEscape(nodeAlias+"-Tsubasa"))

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
