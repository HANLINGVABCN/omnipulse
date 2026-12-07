package egress

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/config"
	xproxy "golang.org/x/net/proxy"
)

var (
	ErrBindIPNotPresent = errors.New("strict_bind enabled: configured bind_ip not present on any local network interface")
)

// Dialer abstracts outbound TCP dialing with strict IPv4/IPv6 local binding or SOCKS5/HTTP proxy chaining.
type Dialer struct {
	cfg     config.EgressConfig
	timeout time.Duration
}

func NewDialer(cfg config.EgressConfig, timeout time.Duration) *Dialer {
	if timeout <= 0 {
		timeout = 12 * time.Second
	}
	return &Dialer{cfg: cfg, timeout: timeout}
}

// LocalInterfaceHasIP checks whether rawIP is currently assigned to any local interface.
func LocalInterfaceHasIP(rawIP string) (bool, error) {
	cleaned := strings.Trim(strings.TrimSpace(rawIP), "[]")
	want, err := netip.ParseAddr(cleaned)
	if err != nil {
		return false, err
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false, err
	}
	for _, a := range addrs {
		ipNet, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		got, ok := netip.AddrFromSlice(ipNet.IP)
		if !ok {
			continue
		}
		if got.Unmap() == want.Unmap() {
			return true, nil
		}
	}
	return false, nil
}

// DialContext opens a TCP connection honoring direct strict_bind / IP version or SOCKS5/HTTP proxy.
func (d *Dialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if d.cfg.Mode == "proxy" {
		return d.dialViaProxy(ctx, network, addr)
	}
	return d.dialDirect(ctx, network, addr)
}

func (d *Dialer) dialDirect(ctx context.Context, network, addr string) (net.Conn, error) {
	netProto := network
	if d.cfg.IPVersion == 4 {
		netProto = "tcp4"
	} else if d.cfg.IPVersion == 6 {
		netProto = "tcp6"
	}

	nd := &net.Dialer{
		Timeout:   d.timeout,
		KeepAlive: 30 * time.Second,
	}

	bindIP := strings.Trim(strings.TrimSpace(d.cfg.BindIP), "[]")
	if bindIP != "" {
		present, err := LocalInterfaceHasIP(bindIP)
		if err != nil {
			return nil, fmt.Errorf("invalid bind_ip %q: %w", bindIP, err)
		}
		if !present {
			if d.cfg.StrictBind {
				return nil, fmt.Errorf("%w (%s)", ErrBindIPNotPresent, bindIP)
			}
		} else {
			ip := net.ParseIP(bindIP)
			if ip == nil {
				return nil, fmt.Errorf("invalid bind_ip %q", bindIP)
			}
			nd.LocalAddr = &net.TCPAddr{IP: ip}
			if ip.To4() != nil {
				netProto = "tcp4"
			} else {
				netProto = "tcp6"
			}
		}
	}

	return nd.DialContext(ctx, netProto, addr)
}

func (d *Dialer) dialViaProxy(ctx context.Context, network, addr string) (net.Conn, error) {
	u, err := url.Parse(strings.TrimSpace(d.cfg.ProxyURL))
	if err != nil {
		return nil, fmt.Errorf("invalid proxy_url: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "socks5", "socks5h":
		var auth *xproxy.Auth
		if u.User != nil {
			pw, _ := u.User.Password()
			auth = &xproxy.Auth{User: u.User.Username(), Password: pw}
		}
		baseDialer := &net.Dialer{Timeout: d.timeout}
		socksDialer, err := xproxy.SOCKS5("tcp", u.Host, auth, baseDialer)
		if err != nil {
			return nil, fmt.Errorf("socks5 init failed: %w", err)
		}
		if cd, ok := socksDialer.(xproxy.ContextDialer); ok {
			return cd.DialContext(ctx, network, addr)
		}
		return socksDialer.Dial(network, addr)

	case "http", "https":
		return d.dialHTTPConnect(ctx, u, addr)
	default:
		return nil, fmt.Errorf("unsupported proxy scheme %q", u.Scheme)
	}
}

func (d *Dialer) dialHTTPConnect(ctx context.Context, proxyURL *url.URL, targetAddr string) (net.Conn, error) {
	nd := &net.Dialer{Timeout: d.timeout}
	conn, err := nd.DialContext(ctx, "tcp", proxyURL.Host)
	if err != nil {
		return nil, fmt.Errorf("http proxy dial failed: %w", err)
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
		defer func() { _ = conn.SetDeadline(time.Time{}) }()
	}
	req := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Opaque: targetAddr},
		Host:   targetAddr,
		Header: make(http.Header),
	}
	if proxyURL.User != nil {
		creds := proxyURL.User.Username()
		if pw, ok := proxyURL.User.Password(); ok {
			creds += ":" + pw
		}
		req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(creds)))
	}
	if err := req.Write(conn); err != nil {
		_ = conn.Close()
		return nil, err
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_ = conn.Close()
		return nil, fmt.Errorf("http proxy CONNECT failed: %s", resp.Status)
	}
	return conn, nil
}

// HTTPClient returns a standard *http.Client routed strictly through this egress dialer.
func (d *Dialer) HTTPClient(timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = d.timeout
	}
	tr := &http.Transport{
		DialContext:           d.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          16,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 2 * time.Second,
	}
	return &http.Client{
		Transport: tr,
		Timeout:   timeout,
	}
}

// IPWatcher monitors an egress profile's public IP and detects dynamic IP changes (e.g., residential HiNet).
type IPWatcher struct {
	dialer    *Dialer
	endpoints []string
	mu        sync.Mutex
	lastIP    string
}

func NewIPWatcher(dialer *Dialer, customEndpoint string) *IPWatcher {
	eps := []string{
		"https://api.ip.sb/ip",
		"https://ifconfig.me/ip",
		"https://icanhazip.com",
	}
	if strings.TrimSpace(customEndpoint) != "" {
		eps = []string{strings.TrimSpace(customEndpoint)}
	}
	return &IPWatcher{
		dialer:    dialer,
		endpoints: eps,
	}
}

func (w *IPWatcher) CurrentIP() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.lastIP
}

// Check queries the current public IP and reports (newIP, oldIP, changed, err).
func (w *IPWatcher) Check(ctx context.Context) (string, string, bool, error) {
	client := w.dialer.HTTPClient(8 * time.Second)
	var detected string
	var lastErr error
	for _, ep := range w.endpoints {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, ep, nil)
		if err != nil {
			lastErr = err
			continue
		}
		req.Header.Set("User-Agent", "curl/8.7.1")
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 256))
		_ = resp.Body.Close()
		if readErr != nil || resp.StatusCode != http.StatusOK {
			lastErr = fmt.Errorf("ip endpoint %s status %d", ep, resp.StatusCode)
			continue
		}
		candidate := strings.TrimSpace(string(body))
		if addr, err := netip.ParseAddr(candidate); err == nil {
			detected = addr.Unmap().String()
			break
		}
		lastErr = fmt.Errorf("non-ip response from %s: %q", ep, candidate)
	}
	if detected == "" {
		if lastErr == nil {
			lastErr = errors.New("failed to detect public IP")
		}
		return "", "", false, lastErr
	}

	w.mu.Lock()
	defer w.mu.Unlock()
	old := w.lastIP
	w.lastIP = detected
	changed := old != "" && old != detected
	return detected, old, changed, nil
}
