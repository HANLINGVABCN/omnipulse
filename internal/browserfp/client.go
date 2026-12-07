package browserfp

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/egress"
	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/http2"
)

// Client sends HTTP/HTTPS requests using real browser TLS ClientHello fingerprints (utls)
// and aligned HTTP/2 + HTTP headers routed through an egress.Dialer.
type Client struct {
	persona            Persona
	acceptLanguage     string
	dialer             *egress.Dialer
	jar                *PersistentJar
	httpClient         *http.Client
	insecureSkipVerify bool // strictly for local httptest self-signed test harnesses
}

type Options struct {
	Persona            Persona
	AcceptLanguage     string
	Dialer             *egress.Dialer
	Jar                *PersistentJar
	Timeout            time.Duration
	InsecureSkipVerify bool
}

func NewClient(opts Options) *Client {
	if opts.Timeout <= 0 {
		opts.Timeout = 15 * time.Second
	}
	if opts.AcceptLanguage == "" {
		opts.AcceptLanguage = "en-US,en;q=0.9"
	}
	c := &Client{
		persona:            opts.Persona,
		acceptLanguage:     opts.AcceptLanguage,
		dialer:             opts.Dialer,
		jar:                opts.Jar,
		insecureSkipVerify: opts.InsecureSkipVerify,
	}

	tr := &utlsRoundTripper{
		client: c,
		h1: &http.Transport{
			DialContext: c.dialer.DialContext,
		},
	}

	hc := &http.Client{
		Transport: tr,
		Timeout:   opts.Timeout,
	}
	if opts.Jar != nil {
		hc.Jar = opts.Jar
	}
	c.httpClient = hc
	return c
}

func (c *Client) Persona() Persona {
	return c.persona
}

func (c *Client) Jar() *PersistentJar {
	return c.jar
}

// ResponseResult captures status, final URL, and a bounded body snippet for real block/captcha detection.
type ResponseResult struct {
	StatusCode  int
	FinalURL    string
	BodySnippet string
	Blocked     bool
	BlockReason string
}

// Get performs a browser-impersonated GET request with aligned headers and body block inspection.
func (c *Client) Get(ctx context.Context, targetURL, referer string) (*ResponseResult, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, err
	}
	c.applyHeaders(req, referer)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	// Read up to 32KB to inspect for Google /sorry/, Cloudflare challenges, or WAF blocks.
	snippetBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 32*1024))
	snippet := string(snippetBytes)
	finalURL := targetURL
	if resp.Request != nil && resp.Request.URL != nil {
		finalURL = resp.Request.URL.String()
	}

	blocked, reason := DetectBlockOrCaptcha(resp.StatusCode, finalURL, snippet)
	return &ResponseResult{
		StatusCode:  resp.StatusCode,
		FinalURL:    finalURL,
		BodySnippet: snippet,
		Blocked:     blocked,
		BlockReason: reason,
	}, nil
}

func (c *Client) applyHeaders(req *http.Request, referer string) {
	req.Header.Set("User-Agent", c.persona.UserAgent)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8")
	req.Header.Set("Accept-Language", c.acceptLanguage)
	req.Header.Set("Upgrade-Insecure-Requests", "1")
	req.Header.Set("Sec-Fetch-Dest", "document")
	req.Header.Set("Sec-Fetch-Mode", "navigate")
	if referer != "" {
		req.Header.Set("Referer", referer)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
	} else {
		req.Header.Set("Sec-Fetch-Site", "none")
	}
	if c.persona.Family == "chrome" {
		req.Header.Set("Sec-CH-UA", c.persona.SecCHUA)
		req.Header.Set("Sec-CH-UA-Mobile", c.persona.SecCHUAMobile)
		req.Header.Set("Sec-CH-UA-Platform", c.persona.SecCHUAPlat)
	}
}

// DetectBlockOrCaptcha inspects HTTP status, redirect URL, and HTML snippet for real anti-bot blocks.
func DetectBlockOrCaptcha(status int, finalURL, body string) (bool, string) {
	lowerURL := strings.ToLower(finalURL)
	lowerBody := strings.ToLower(body)

	if status == http.StatusTooManyRequests {
		return true, "http_429_rate_limited"
	}
	if strings.Contains(lowerURL, "/sorry/index") || strings.Contains(lowerURL, "google.com/sorry") {
		return true, "google_sorry_captcha"
	}
	if strings.Contains(lowerBody, "unusual traffic from your computer network") ||
		strings.Contains(lowerBody, "our systems have detected unusual traffic") {
		return true, "google_unusual_traffic"
	}
	if strings.Contains(lowerBody, "cf-challenge") ||
		strings.Contains(lowerBody, "just a moment...") ||
		strings.Contains(lowerBody, "challenge-platform") {
		return true, "cloudflare_challenge"
	}
	return false, ""
}

// connClosingBody wraps resp.Body so closing the body deterministically closes the underlying
// single-use utls/HTTP2 connection, preventing FD/socket leaks during multi-day remediation runs.
type connClosingBody struct {
	io.ReadCloser
	cleanup func()
}

func (b *connClosingBody) Close() error {
	err := b.ReadCloser.Close()
	if b.cleanup != nil {
		b.cleanup()
		b.cleanup = nil
	}
	return err
}

// utlsRoundTripper establishes a utls connection matching the Persona's ClientHelloID,
// negotiates ALPN (h2 vs http/1.1), and dispatches the request accordingly.
type utlsRoundTripper struct {
	client *Client
	h1     *http.Transport
}

func (rt *utlsRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme == "http" {
		return rt.h1.RoundTrip(req)
	}
	if req.URL.Scheme != "https" {
		return nil, fmt.Errorf("unsupported scheme %q", req.URL.Scheme)
	}

	addr := req.URL.Host
	if _, _, err := net.SplitHostPort(addr); err != nil {
		addr = net.JoinHostPort(addr, "443")
	}
	host := req.URL.Hostname()

	rawConn, err := rt.client.dialer.DialContext(req.Context(), "tcp", addr)
	if err != nil {
		return nil, err
	}

	uCfg := &utls.Config{
		ServerName:         host,
		InsecureSkipVerify: rt.client.insecureSkipVerify,
		MinVersion:         tls.VersionTLS12,
	}
	uConn := utls.UClient(rawConn, uCfg, rt.client.persona.ClientHelloID)
	if err := uConn.HandshakeContext(req.Context()); err != nil {
		_ = rawConn.Close()
		return nil, fmt.Errorf("utls handshake failed: %w", err)
	}

	alpn := uConn.ConnectionState().NegotiatedProtocol
	if alpn == "h2" {
		h2Tr := &http2.Transport{}
		cc, err := h2Tr.NewClientConn(uConn)
		if err != nil {
			_ = uConn.Close()
			return nil, fmt.Errorf("h2 client conn failed: %w", err)
		}
		resp, err := cc.RoundTrip(req)
		if err != nil {
			_ = cc.Close()
			_ = uConn.Close()
			return nil, err
		}
		resp.Body = &connClosingBody{
			ReadCloser: resp.Body,
			cleanup: func() {
				_ = cc.Close()
				_ = uConn.Close()
			},
		}
		return resp, nil
	}

	// Fallback to HTTP/1.1 over the already-established utls connection.
	singleH1 := &http.Transport{
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return uConn, nil
		},
		DisableKeepAlives: true,
	}
	resp, err := singleH1.RoundTrip(req)
	if err != nil {
		_ = uConn.Close()
		return nil, err
	}
	resp.Body = &connClosingBody{
		ReadCloser: resp.Body,
		cleanup: func() {
			singleH1.CloseIdleConnections()
			_ = uConn.Close()
		},
	}
	return resp, nil
}
