package probe

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type UptimeCheckRequest struct {
	Kind               string `json:"kind"` // http | https | tcp
	Target             string `json:"target"`
	Method             string `json:"method,omitempty"`
	ExpectedStatus     int    `json:"expected_status,omitempty"`
	Keyword            string `json:"keyword,omitempty"`
	InsecureSkipVerify bool   `json:"insecure_skip_verify,omitempty"`
	TimeoutSec         int    `json:"timeout_sec,omitempty"`
}

type UptimeCheckResult struct {
	OK           bool      `json:"ok"`
	StatusCode   int       `json:"status_code,omitempty"`
	LatencyMs    int       `json:"latency_ms"`
	SSLDaysLeft  int       `json:"ssl_days_left"` // -1 if not applicable
	SSLExpiresAt string    `json:"ssl_expires_at,omitempty"`
	SSLSubject   string    `json:"ssl_subject,omitempty"`
	ErrorMsg     string    `json:"error_msg,omitempty"`
	CheckedAt    time.Time `json:"checked_at"`
}

func RunUptimeCheck(ctx context.Context, req UptimeCheckRequest) UptimeCheckResult {
	now := time.Now().UTC()
	res := UptimeCheckResult{
		SSLDaysLeft: -1,
		CheckedAt:   now,
	}

	timeoutSec := req.TimeoutSec
	if timeoutSec < 2 {
		timeoutSec = 8
	}
	if timeoutSec > 15 {
		timeoutSec = 15
	}
	timeout := time.Duration(timeoutSec) * time.Second
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	kind := strings.ToLower(strings.TrimSpace(req.Kind))
	target := strings.TrimSpace(req.Target)
	if target == "" {
		res.ErrorMsg = "target is empty"
		return res
	}

	switch kind {
	case "tcp":
		return runTCPCheck(runCtx, target, timeout, now)
	case "http", "https":
		return runHTTPCheck(runCtx, kind, req, timeout, now)
	default:
		res.ErrorMsg = "unsupported monitor kind: " + kind
		return res
	}
}

func runTCPCheck(ctx context.Context, target string, timeout time.Duration, now time.Time) UptimeCheckResult {
	res := UptimeCheckResult{SSLDaysLeft: -1, CheckedAt: now}
	addr := strings.TrimSpace(target)
	if strings.Contains(addr, "://") {
		if u, err := url.Parse(addr); err == nil && u.Host != "" {
			addr = u.Host
		}
	}
	if _, _, err := net.SplitHostPort(addr); err != nil {
		res.ErrorMsg = "TCP 目标必须为 host:port 格式"
		return res
	}
	dialer := &net.Dialer{Timeout: timeout}
	start := time.Now()
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	dur := time.Since(start)
	ms := int(math.Round(float64(dur.Microseconds()) / 1000.0))
	if ms == 0 && dur > 0 {
		ms = 1
	}
	res.LatencyMs = ms
	if err != nil {
		res.ErrorMsg = truncateProbeError(err.Error())
		return res
	}
	_ = conn.Close()
	res.OK = true
	return res
}

func runHTTPCheck(ctx context.Context, kind string, req UptimeCheckRequest, timeout time.Duration, now time.Time) UptimeCheckResult {
	res := UptimeCheckResult{SSLDaysLeft: -1, CheckedAt: now}
	rawURL := strings.TrimSpace(req.Target)
	if !strings.HasPrefix(strings.ToLower(rawURL), "http://") && !strings.HasPrefix(strings.ToLower(rawURL), "https://") {
		rawURL = kind + "://" + rawURL
	}
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Host == "" {
		res.ErrorMsg = "无效的 HTTP(S) URL"
		return res
	}
	method := strings.ToUpper(strings.TrimSpace(req.Method))
	if method != http.MethodHead && method != http.MethodGet {
		method = http.MethodGet
	}

	transport := &http.Transport{
		Proxy: nil,
		DialContext: (&net.Dialer{
			Timeout:   timeout,
			KeepAlive: 0,
		}).DialContext,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: req.InsecureSkipVerify,
			MinVersion:         tls.VersionTLS12,
		},
		DisableKeepAlives:     true,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return fmt.Errorf("too many redirects")
			}
			return nil
		},
	}

	httpReq, err := http.NewRequestWithContext(ctx, method, parsed.String(), nil)
	if err != nil {
		res.ErrorMsg = truncateProbeError(err.Error())
		return res
	}
	httpReq.Header.Set("User-Agent", "OmniPulse-UptimeProbe/1.0")

	start := time.Now()
	resp, err := client.Do(httpReq)
	dur := time.Since(start)
	ms := int(math.Round(float64(dur.Microseconds()) / 1000.0))
	if ms == 0 && dur > 0 {
		ms = 1
	}
	res.LatencyMs = ms
	if err != nil {
		res.ErrorMsg = truncateProbeError(err.Error())
		return res
	}
	defer func() { _ = resp.Body.Close() }()

	res.StatusCode = resp.StatusCode
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		leaf := resp.TLS.PeerCertificates[0]
		res.SSLExpiresAt = leaf.NotAfter.UTC().Format(time.RFC3339)
		res.SSLDaysLeft = int(time.Until(leaf.NotAfter).Hours() / 24)
		res.SSLSubject = leaf.Subject.CommonName
	}

	statusOK := false
	if req.ExpectedStatus > 0 {
		statusOK = resp.StatusCode == req.ExpectedStatus
	} else {
		statusOK = resp.StatusCode >= 200 && resp.StatusCode < 400
	}
	if !statusOK {
		res.ErrorMsg = fmt.Sprintf("HTTP 状态码异常: %d", resp.StatusCode)
		return res
	}

	keyword := strings.TrimSpace(req.Keyword)
	if keyword != "" && method != http.MethodHead {
		bodyBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
		if readErr != nil {
			res.ErrorMsg = "读取响应体失败: " + truncateProbeError(readErr.Error())
			return res
		}
		if !strings.Contains(string(bodyBytes), keyword) {
			res.ErrorMsg = fmt.Sprintf("响应未包含关键字 %q", keyword)
			return res
		}
	} else {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	}

	res.OK = true
	return res
}

func truncateProbeError(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 220 {
		return s[:220] + "..."
	}
	return s
}
