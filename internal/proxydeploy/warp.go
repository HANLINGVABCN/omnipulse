package proxydeploy

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/curve25519"
)

const (
	DefaultWARPPeerPublicKey = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
	DefaultWARPEndpoint      = "162.159.192.1:2408"
	DefaultWARPMTU           = 1280

	WARPModeOff     = "off"
	WARPModeAIMedia = "ai_media"
	WARPModeGlobal  = "global"
)

// WARPConfig stores a node's Cloudflare WARP WireGuard egress configuration.
type WARPConfig struct {
	Enabled       bool     `json:"enabled"`
	Mode          string   `json:"mode"` // off | ai_media | global
	PrivateKey    string   `json:"private_key,omitempty"`
	PeerPublicKey string   `json:"peer_public_key,omitempty"`
	AddressV4     string   `json:"address_v4,omitempty"`
	AddressV6     string   `json:"address_v6,omitempty"`
	Reserved      []int    `json:"reserved,omitempty"`
	Endpoint      string   `json:"endpoint,omitempty"`
	MTU           int      `json:"mtu,omitempty"`
	CustomDomains []string `json:"custom_domains,omitempty"`
	DeviceID      string   `json:"device_id,omitempty"`
	UpdatedAt     string   `json:"updated_at,omitempty"`
}

func NormalizeWARPMode(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case WARPModeGlobal:
		return WARPModeGlobal
	case WARPModeAIMedia:
		return WARPModeAIMedia
	case WARPModeOff:
		return WARPModeOff
	default:
		return WARPModeAIMedia
	}
}

func (w *WARPConfig) Normalize() {
	if w == nil {
		return
	}
	w.PrivateKey = strings.TrimSpace(w.PrivateKey)
	w.PeerPublicKey = strings.TrimSpace(w.PeerPublicKey)
	if w.PeerPublicKey == "" {
		w.PeerPublicKey = DefaultWARPPeerPublicKey
	}
	w.AddressV4 = strings.TrimSpace(w.AddressV4)
	if w.AddressV4 != "" && !strings.Contains(w.AddressV4, "/") {
		w.AddressV4 += "/32"
	}
	if w.AddressV4 == "" && w.PrivateKey != "" {
		w.AddressV4 = "172.16.0.2/32"
	}
	w.AddressV6 = strings.TrimSpace(w.AddressV6)
	if w.AddressV6 != "" && !strings.Contains(w.AddressV6, "/") {
		w.AddressV6 += "/128"
	}
	w.Endpoint = strings.TrimSpace(w.Endpoint)
	if w.Endpoint == "" {
		w.Endpoint = DefaultWARPEndpoint
	}
	if w.MTU < 1200 || w.MTU > 1500 {
		w.MTU = DefaultWARPMTU
	}
	if !w.Enabled {
		if strings.TrimSpace(w.Mode) == "" {
			w.Mode = WARPModeAIMedia
		} else {
			w.Mode = NormalizeWARPMode(w.Mode)
		}
	} else {
		w.Mode = NormalizeWARPMode(w.Mode)
		if w.Mode == WARPModeOff {
			w.Enabled = false
		}
	}
	if len(w.CustomDomains) > 0 {
		seen := make(map[string]bool, len(w.CustomDomains))
		cleaned := make([]string, 0, len(w.CustomDomains))
		for _, d := range w.CustomDomains {
			d = strings.TrimLeft(strings.ToLower(strings.TrimSpace(d)), ".")
			if d == "" || seen[d] {
				continue
			}
			seen[d] = true
			cleaned = append(cleaned, d)
		}
		w.CustomDomains = cleaned
	}
}

func (w *WARPConfig) IsConfigured() bool {
	return w != nil && strings.TrimSpace(w.PrivateKey) != ""
}

func (w *WARPConfig) IsActive() bool {
	if w == nil || !w.Enabled || !w.IsConfigured() {
		return false
	}
	m := NormalizeWARPMode(w.Mode)
	return m == WARPModeAIMedia || m == WARPModeGlobal
}

// RedactedForAPI returns a frontend-safe map omitting PrivateKey.
func (w *WARPConfig) RedactedForAPI() map[string]any {
	if w == nil {
		return map[string]any{
			"enabled":        false,
			"mode":           WARPModeAIMedia,
			"configured":     false,
			"endpoint":       DefaultWARPEndpoint,
			"mtu":            DefaultWARPMTU,
			"custom_domains": []string{},
		}
	}
	cp := *w
	cp.Normalize()
	doms := cp.CustomDomains
	if doms == nil {
		doms = []string{}
	}
	return map[string]any{
		"enabled":        cp.Enabled,
		"mode":           cp.Mode,
		"configured":     cp.IsConfigured(),
		"address_v4":     cp.AddressV4,
		"address_v6":     cp.AddressV6,
		"reserved":       cp.Reserved,
		"endpoint":       cp.Endpoint,
		"mtu":            cp.MTU,
		"custom_domains": doms,
		"device_id":      cp.DeviceID,
		"updated_at":     cp.UpdatedAt,
	}
}

func ParseWARPConfig(raw []byte) (*WARPConfig, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, nil
	}
	var w WARPConfig
	if err := json.Unmarshal(raw, &w); err != nil {
		return nil, err
	}
	w.Normalize()
	return &w, nil
}

// ParseWARPImportJSON parses either an OmniPulse WARPConfig JSON or a legacy warp_wg.json snippet.
func ParseWARPImportJSON(raw string) (*WARPConfig, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, fmt.Errorf("导入内容不能为空")
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(raw), &obj); err != nil {
		return nil, fmt.Errorf("JSON 格式无效: %w", err)
	}
	strOf := func(keys ...string) string {
		for _, k := range keys {
			if v, ok := obj[k].(string); ok && strings.TrimSpace(v) != "" {
				return strings.TrimSpace(v)
			}
		}
		return ""
	}
	priv := strOf("private_key", "privateKey")
	if priv == "" {
		return nil, fmt.Errorf("缺少 private_key 字段")
	}
	dec, err := base64.StdEncoding.DecodeString(priv)
	if err != nil || len(dec) != 32 {
		return nil, fmt.Errorf("private_key 必须是有效的 32 字节 Base64 WireGuard 私钥")
	}

	ep := strOf("endpoint")
	if ep != "" && !strings.Contains(ep, ":") {
		port := 2408
		if pf, ok := obj["endpoint_port"].(float64); ok && pf > 0 && pf <= 65535 {
			port = int(pf)
		}
		ep = net.JoinHostPort(ep, strconv.Itoa(port))
	}

	var reserved []int
	if rv, ok := obj["reserved"].([]any); ok && len(rv) == 3 {
		for _, x := range rv {
			if f, ok := x.(float64); ok && f >= 0 && f <= 255 {
				reserved = append(reserved, int(f))
			}
		}
		if len(reserved) != 3 {
			reserved = nil
		}
	} else if cid := strOf("client_id"); cid != "" {
		if cb, cErr := base64.StdEncoding.DecodeString(cid); cErr == nil && len(cb) >= 3 {
			reserved = []int{int(cb[0]), int(cb[1]), int(cb[2])}
		}
	}

	w := &WARPConfig{
		PrivateKey:    priv,
		PeerPublicKey: strOf("peer_public_key", "peerPublicKey", "public_key"),
		AddressV4:     strOf("address_v4", "v4_address", "v4"),
		AddressV6:     strOf("address_v6", "v6_address", "v6"),
		Reserved:      reserved,
		Endpoint:      ep,
		UpdatedAt:     time.Now().UTC().Format(time.RFC3339),
	}
	w.Normalize()
	return w, nil
}

func ParseWARPEndpoint(ep string) (string, int) {
	ep = strings.TrimSpace(ep)
	if ep == "" {
		return "162.159.192.1", 2408
	}
	host, portStr, err := net.SplitHostPort(ep)
	if err != nil {
		return ep, 2408
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p <= 0 || p > 65535 {
		p = 2408
	}
	if strings.TrimSpace(host) == "" {
		host = "162.159.192.1"
	}
	return host, p
}

// DefaultWARPAIMediaDomains returns curated AI, Google, and Streaming domains for smart WARP routing.
func DefaultWARPAIMediaDomains() []string {
	return []string{
		"openai.com",
		"chatgpt.com",
		"oaistatic.com",
		"oaiusercontent.com",
		"anthropic.com",
		"claude.ai",
		"claude.com",
		"gemini.google.com",
		"generativelanguage.googleapis.com",
		"aistudio.google.com",
		"labs.google",
		"notebooklm.google.com",
		"perplexity.ai",
		"x.ai",
		"grok.com",
		"copilot.microsoft.com",
		"poe.com",
		"meta.ai",
		"google.com",
		"googleapis.com",
		"gstatic.com",
		"youtube.com",
		"googlevideo.com",
		"ytimg.com",
		"netflix.com",
		"netflix.net",
		"nflxvideo.net",
		"nflximg.net",
		"nflxso.net",
		"disneyplus.com",
		"bamgrid.com",
		"hulu.com",
		"spotify.com",
		"tiktok.com",
		"twitch.tv",
		"bahamut.com.tw",
		"gamer.com.tw",
	}
}

func generateWireGuardKeypair() (privB64, pubB64 string, err error) {
	var priv [32]byte
	if _, err = rand.Read(priv[:]); err != nil {
		return "", "", err
	}
	priv[0] &= 248
	priv[31] &= 127
	priv[31] |= 64
	pub, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(priv[:]), base64.StdEncoding.EncodeToString(pub), nil
}

// RegisterWARPAccount registers a fresh free Cloudflare WARP WireGuard device credential.
func RegisterWARPAccount(ctx context.Context) (*WARPConfig, error) {
	privB64, pubB64, err := generateWireGuardKeypair()
	if err != nil {
		return nil, fmt.Errorf("生成 WireGuard 密钥失败: %w", err)
	}

	installID := randomBase64URL(16)
	payload := map[string]any{
		"key":        pubB64,
		"install_id": installID,
		"fcm_token":  installID + ":APA91b" + randomBase64URL(64),
		"tos":        time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
		"model":      "PC",
		"type":       "Android",
		"locale":     "en_US",
	}
	bodyBytes, _ := json.Marshal(payload)

	endpoints := []string{
		"https://api.cloudflareclient.com/v0a2158/reg",
		"https://api.cloudflareclient.com/v0a4005/reg",
	}
	client := &http.Client{Timeout: 15 * time.Second}

	var lastErr error
	for _, apiURL := range endpoints {
		req, rErr := http.NewRequestWithContext(ctx, http.MethodPost, apiURL, bytes.NewReader(bodyBytes))
		if rErr != nil {
			lastErr = rErr
			continue
		}
		req.Header.Set("Content-Type", "application/json; charset=UTF-8")
		req.Header.Set("User-Agent", "okhttp/3.12.1")
		req.Header.Set("CF-Client-Version", "a-6.11-2223")

		resp, doErr := client.Do(req)
		if doErr != nil {
			lastErr = doErr
			continue
		}
		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		_ = resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			lastErr = fmt.Errorf("Cloudflare WARP 接口返回 HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
			continue
		}

		var parsed struct {
			ID     string `json:"id"`
			Config struct {
				ClientID  string `json:"client_id"`
				Interface struct {
					Addresses struct {
						V4 string `json:"v4"`
						V6 string `json:"v6"`
					} `json:"addresses"`
				} `json:"interface"`
				Peers []struct {
					PublicKey string `json:"public_key"`
					Endpoint  struct {
						V4   string `json:"v4"`
						Host string `json:"host"`
					} `json:"endpoint"`
				} `json:"peers"`
			} `json:"config"`
		}
		if err := json.Unmarshal(respBody, &parsed); err != nil {
			lastErr = fmt.Errorf("解析 WARP 响应失败: %w", err)
			continue
		}

		var reserved []int
		if parsed.Config.ClientID != "" {
			if rawCID, dErr := base64.StdEncoding.DecodeString(strings.TrimSpace(parsed.Config.ClientID)); dErr == nil && len(rawCID) >= 3 {
				reserved = []int{int(rawCID[0]), int(rawCID[1]), int(rawCID[2])}
			}
		}
		peerPub := DefaultWARPPeerPublicKey
		ep := DefaultWARPEndpoint
		if len(parsed.Config.Peers) > 0 {
			if p := strings.TrimSpace(parsed.Config.Peers[0].PublicKey); p != "" {
				peerPub = p
			}
			if v4ep := strings.TrimSpace(parsed.Config.Peers[0].Endpoint.V4); v4ep != "" {
				// Cloudflare returns "162.159.192.1:0" or "162.159.192.1:2408"
				h, pt := ParseWARPEndpoint(v4ep)
				if pt <= 0 || pt == 0 {
					pt = 2408
				}
				ep = net.JoinHostPort(h, strconv.Itoa(pt))
			}
		}
		w := &WARPConfig{
			Enabled:       true,
			Mode:          WARPModeAIMedia,
			PrivateKey:    privB64,
			PeerPublicKey: peerPub,
			AddressV4:     parsed.Config.Interface.Addresses.V4,
			AddressV6:     parsed.Config.Interface.Addresses.V6,
			Reserved:      reserved,
			Endpoint:      ep,
			MTU:           DefaultWARPMTU,
			DeviceID:      parsed.ID,
			UpdatedAt:     time.Now().UTC().Format(time.RFC3339),
		}
		w.Normalize()
		return w, nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("WARP 注册失败")
	}
	return nil, lastErr
}
