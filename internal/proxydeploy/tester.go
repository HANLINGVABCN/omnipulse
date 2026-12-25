package proxydeploy

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	xproxy "golang.org/x/net/proxy"
)

type ProxyTestResult struct {
	OK         bool   `json:"ok"`
	LatencyMS  int64  `json:"latency_ms,omitempty"`
	StatusCode int    `json:"status_code,omitempty"`
	Method     string `json:"method,omitempty"`
	Error      string `json:"error,omitempty"`
	Detail     string `json:"detail,omitempty"`
}

type syncLogBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.buf.Len() < 8192 {
		b.buf.Write(p)
	}
	return len(p), nil
}

func (b *syncLogBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

var ansiEscapeRe = regexp.MustCompile(`\x1b\[[0-9;]*[a-zA-Z]`)

// testSem limits concurrent ephemeral sing-box test processes on an edge node.
var testSem = make(chan struct{}, 4)

// SingBoxBinaryPath returns the OmniPulse-installed sing-box binary path (or PATH fallback).
func (m *Manager) SingBoxBinaryPath() string {
	if m != nil && m.dataDir != "" {
		cand := filepath.Join(m.dataDir, "bin", "sing-box")
		if info, err := os.Stat(cand); err == nil && !info.IsDir() {
			return cand
		}
	}
	if p, err := exec.LookPath("sing-box"); err == nil {
		return p
	}
	return ""
}

func isBlockedTestHost(host string) bool {
	h := strings.TrimRight(normalizeServerHost(host), ".")
	if h == "" || h == "localhost" || strings.HasSuffix(h, ".localhost") || strings.HasSuffix(h, ".local") || strings.HasSuffix(h, ".internal") {
		return true
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		addr = addr.Unmap()
		if addr.IsLoopback() || addr.IsUnspecified() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() {
			return true
		}
		if addr.Is4() {
			b := addr.As4()
			if b[0] == 169 && b[1] == 254 {
				return true
			}
		}
	}
	return false
}

// TestProxyHops launches a short-lived ephemeral sing-box client process on loopback
// and performs a real end-to-end HTTP 204 connectivity & latency probe through the full hop chain.
func (m *Manager) TestProxyHops(ctx context.Context, hops []CustomHop) ProxyTestResult {
	if len(hops) == 0 {
		return ProxyTestResult{OK: false, Error: "没有可测试的节点"}
	}
	for i, h := range hops {
		if isBlockedTestHost(h.Server) {
			return ProxyTestResult{OK: false, Error: fmt.Sprintf("第 %d 跳地址 (%s) 不允许作为测试目标", i+1, h.Server)}
		}
	}

	binPath := m.SingBoxBinaryPath()
	if binPath == "" {
		return ProxyTestResult{OK: false, Error: "该机器尚未安装 sing-box，请选择已安装 sing-box 的机器测速"}
	}

	select {
	case testSem <- struct{}{}:
		defer func() { <-testSem }()
	case <-ctx.Done():
		return ProxyTestResult{OK: false, Error: "测速排队超时"}
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return ProxyTestResult{OK: false, Error: "分配本地测速端口失败: " + err.Error()}
	}
	localPort := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	cfgBytes, err := BuildSingBoxTestConfig(hops, localPort)
	if err != nil {
		return ProxyTestResult{OK: false, Error: err.Error()}
	}

	tmpFile, err := os.CreateTemp("", "op-sb-test-*.json")
	if err != nil {
		return ProxyTestResult{OK: false, Error: "创建临时测速配置失败: " + err.Error()}
	}
	tmpPath := tmpFile.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	if _, err := tmpFile.Write(cfgBytes); err != nil {
		_ = tmpFile.Close()
		return ProxyTestResult{OK: false, Error: "写入临时配置失败: " + err.Error()}
	}
	_ = tmpFile.Close()
	_ = os.Chmod(tmpPath, 0o600)

	testCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	cmd := exec.CommandContext(testCtx, binPath, "run", "-c", tmpPath)
	var logBuf syncLogBuffer
	cmd.Stdout = &logBuf
	cmd.Stderr = &logBuf
	if err := cmd.Start(); err != nil {
		return ProxyTestResult{OK: false, Error: "启动 sing-box 测速进程失败", Detail: err.Error()}
	}
	procDone := make(chan error, 1)
	go func() {
		procDone <- cmd.Wait()
	}()
	defer func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		select {
		case <-procDone:
		case <-time.After(1500 * time.Millisecond):
		}
	}()

	localAddr := fmt.Sprintf("127.0.0.1:%d", localPort)
	ready := false
	deadline := time.Now().Add(2500 * time.Millisecond)
	for time.Now().Before(deadline) {
		select {
		case wErr := <-procDone:
			msg := cleanSingBoxLog(logBuf.String())
			if msg == "" && wErr != nil {
				msg = wErr.Error()
			}
			return ProxyTestResult{OK: false, Error: "sing-box 启动失败", Detail: msg}
		default:
		}
		conn, dErr := net.DialTimeout("tcp", localAddr, 100*time.Millisecond)
		if dErr == nil {
			_ = conn.Close()
			ready = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !ready {
		return ProxyTestResult{OK: false, Error: "sing-box 就绪超时", Detail: cleanSingBoxLog(logBuf.String())}
	}

	socksDialer, err := xproxy.SOCKS5("tcp", localAddr, nil, &net.Dialer{Timeout: 6 * time.Second})
	if err != nil {
		return ProxyTestResult{OK: false, Error: "SOCKS5 初始化失败", Detail: err.Error()}
	}
	httpClient := &http.Client{
		Timeout: 7 * time.Second,
		Transport: &http.Transport{
			DialContext: func(c context.Context, network, addr string) (net.Conn, error) {
				if cd, ok := socksDialer.(xproxy.ContextDialer); ok {
					return cd.DialContext(c, network, addr)
				}
				return socksDialer.Dial(network, addr)
			},
			DisableKeepAlives: true,
		},
	}

	// Probe Cloudflare 204 endpoint (zero Google requests / zero account risk)
	req, err := http.NewRequestWithContext(testCtx, http.MethodGet, "http://cp.cloudflare.com/generate_204", nil)
	if err != nil {
		return ProxyTestResult{OK: false, Error: err.Error()}
	}
	req.Header.Set("User-Agent", "Mozilla/5.0")

	start := time.Now()
	resp, err := httpClient.Do(req)
	elapsed := time.Since(start).Milliseconds()
	if err != nil {
		time.Sleep(40 * time.Millisecond) // allow sing-box to flush outbound error line
		sbLog := cleanSingBoxLog(logBuf.String())
		shortErr, detail := summarizeTestErr(err, sbLog)
		return ProxyTestResult{OK: false, Method: "sing-box", Error: shortErr, Detail: detail}
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()

	if elapsed < 1 {
		elapsed = 1
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 400 {
		return ProxyTestResult{
			OK:         true,
			LatencyMS:  elapsed,
			StatusCode: resp.StatusCode,
			Method:     "sing-box",
		}
	}
	return ProxyTestResult{
		OK:         false,
		LatencyMS:  elapsed,
		StatusCode: resp.StatusCode,
		Method:     "sing-box",
		Error:      fmt.Sprintf("HTTP %d", resp.StatusCode),
		Detail:     fmt.Sprintf("目标返回 HTTP 状态码 %d", resp.StatusCode),
	}
}

func cleanSingBoxLog(raw string) string {
	s := ansiEscapeRe.ReplaceAllString(raw, "")
	lines := strings.Split(strings.TrimSpace(s), "\n")
	kept := make([]string, 0, len(lines))
	for _, ln := range lines {
		ln = strings.TrimSpace(ln)
		if ln != "" {
			kept = append(kept, ln)
		}
	}
	if len(kept) > 6 {
		kept = kept[len(kept)-6:]
	}
	out := strings.Join(kept, "\n")
	if len(out) > 480 {
		out = out[len(out)-480:]
	}
	return out
}

func summarizeTestErr(err error, sbLog string) (string, string) {
	rawErr := strings.TrimSpace(err.Error())
	combined := strings.ToLower(rawErr + "\n" + sbLog)
	detail := rawErr
	if sbLog != "" {
		detail = sbLog + "\n(" + rawErr + ")"
	}
	switch {
	case strings.Contains(combined, "network is unreachable"), strings.Contains(combined, "no route to host"):
		return "网络不可达(IPv4/IPv6不通)", detail
	case strings.Contains(combined, "connection refused"):
		return "目标拒绝连接", detail
	case strings.Contains(combined, "i/o timeout"), strings.Contains(combined, "context deadline exceeded"), strings.Contains(combined, "timeout"):
		return "连接超时", detail
	case strings.Contains(combined, "reality"), strings.Contains(combined, "handshake"), strings.Contains(combined, "certificate"), strings.Contains(combined, "tls:"):
		return "TLS/Reality 握手失败", detail
	case strings.Contains(combined, "authentication"), strings.Contains(combined, "invalid user"), strings.Contains(combined, "bad password"):
		return "认证失败(密码/UUID错)", detail
	case strings.Contains(combined, "no such host"):
		return "域名无法解析", detail
	case strings.Contains(combined, "eof"), strings.Contains(combined, "connection reset"):
		return "连接被重置(EOF)", detail
	case strings.Contains(combined, "general socks server failure"):
		return "代理拨号失败(目标不可达)", detail
	default:
		return "连接失败", detail
	}
}
