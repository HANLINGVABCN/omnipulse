package security

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

// ValidateProxyURL validates a proxy URL (http/https/socks5/socks5h) and blocks loopback/private/metadata targets.
func ValidateProxyURL(raw string, allowPrivate bool) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return nil, ErrInvalidAddress
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https", "socks5", "socks5h":
	default:
		return nil, fmt.Errorf("%w: unsupported proxy scheme %s", ErrInvalidAddress, u.Scheme)
	}
	host := strings.ToLower(u.Hostname())
	if !allowPrivate {
		if host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") {
			return nil, fmt.Errorf("%w: %s", ErrForbiddenAddress, host)
		}
		if ip, parseErr := netip.ParseAddr(host); parseErr == nil {
			if _, pubErr := ValidatePublicIP(ip.String()); pubErr != nil {
				return nil, pubErr
			}
		} else {
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			defer cancel()
			if ips, lErr := net.DefaultResolver.LookupIPAddr(ctx, host); lErr == nil {
				for _, ipAddr := range ips {
					if _, pubErr := ValidatePublicIP(ipAddr.IP.String()); pubErr != nil {
						return nil, pubErr
					}
				}
			}
		}
	}
	return u, nil
}

// SafeDialContext resolves hostnames and validates EVERY resolved IP with ValidatePublicIP
// before dialing the verified IP directly, blocking DNS rebinding and cloud metadata SSRF.
func SafeDialContext(timeout time.Duration, allowPrivate bool) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	baseDialer := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if allowPrivate {
			return baseDialer.DialContext(ctx, network, addr)
		}
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		lowHost := strings.ToLower(strings.TrimSpace(host))
		if lowHost == "localhost" || strings.HasSuffix(lowHost, ".localhost") || strings.HasSuffix(lowHost, ".local") || strings.HasSuffix(lowHost, ".internal") {
			return nil, fmt.Errorf("%w: %s", ErrForbiddenAddress, host)
		}
		if ip, parseErr := netip.ParseAddr(lowHost); parseErr == nil {
			pub, pubErr := ValidatePublicIP(ip.String())
			if pubErr != nil {
				return nil, pubErr
			}
			return baseDialer.DialContext(ctx, network, net.JoinHostPort(pub.String(), port))
		}
		ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil || len(ips) == 0 {
			if err != nil {
				return nil, err
			}
			return nil, fmt.Errorf("%w: no DNS records for %s", ErrInvalidAddress, host)
		}
		var validIPs []string
		for _, ipAddr := range ips {
			pub, pubErr := ValidatePublicIP(ipAddr.IP.String())
			if pubErr != nil {
				return nil, fmt.Errorf("%w: %s resolved to %s", ErrForbiddenAddress, host, ipAddr.IP.String())
			}
			validIPs = append(validIPs, pub.String())
		}
		var lastErr error
		for _, vip := range validIPs {
			conn, dErr := baseDialer.DialContext(ctx, network, net.JoinHostPort(vip, port))
			if dErr == nil {
				return conn, nil
			}
			lastErr = dErr
		}
		return nil, lastErr
	}
}

// NewSafeHTTPClient builds an HTTP client resistant to SSRF, redirect-to-internal, and DNS rebinding.
func NewSafeHTTPClient(timeout time.Duration, allowPrivate bool) *http.Client {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DialContext:           SafeDialContext(10*time.Second, allowPrivate),
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: timeout,
			MaxIdleConns:          32,
			IdleConnTimeout:       60 * time.Second,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 6 {
				return errors.New("too many redirects")
			}
			if _, err := ValidateExternalURL(req.URL.String(), allowPrivate); err != nil {
				return err
			}
			return nil
		},
	}
}
