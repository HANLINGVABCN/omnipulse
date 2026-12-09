package security

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strings"
)

var (
	ErrForbiddenAddress = errors.New("forbidden private, loopback, link-local, or reserved address")
	ErrInvalidAddress   = errors.New("invalid IP or URL format")
)

var (
	cgnatPrefix     = netip.MustParsePrefix("100.64.0.0/10")
	benchmarkPrefix = netip.MustParsePrefix("198.18.0.0/15")
	docV4A          = netip.MustParsePrefix("192.0.2.0/24")
	docV4B          = netip.MustParsePrefix("198.51.100.0/24")
	docV4C          = netip.MustParsePrefix("203.0.113.0/24")
	docV6           = netip.MustParsePrefix("2001:db8::/32")
	globalUnicastV6 = netip.MustParsePrefix("2000::/3")
	cloudMetaV4     = netip.MustParsePrefix("169.254.169.254/32")
)

// ValidatePublicIP checks a single IP string (with optional IPv6 brackets) and rejects
// private, loopback, link-local, unspecified, multicast, CGNAT, cloud metadata, and IPv4-mapped private IPv6.
func ValidatePublicIP(raw string) (netip.Addr, error) {
	cleaned := strings.TrimSpace(raw)
	cleaned = strings.TrimPrefix(cleaned, "[")
	cleaned = strings.TrimSuffix(cleaned, "]")
	if cleaned == "" {
		return netip.Addr{}, ErrInvalidAddress
	}
	addr, err := netip.ParseAddr(cleaned)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("%w: %s", ErrInvalidAddress, raw)
	}
	// Unmap IPv4-mapped IPv6 addresses like ::ffff:127.0.0.1 so they cannot bypass checks.
	addr = addr.Unmap()

	if !addr.IsValid() ||
		addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified() ||
		cgnatPrefix.Contains(addr) ||
		benchmarkPrefix.Contains(addr) ||
		docV4A.Contains(addr) ||
		docV4B.Contains(addr) ||
		docV4C.Contains(addr) ||
		docV6.Contains(addr) ||
		(addr.Is6() && !globalUnicastV6.Contains(addr)) ||
		cloudMetaV4.Contains(addr) {
		return netip.Addr{}, fmt.Errorf("%w: %s", ErrForbiddenAddress, addr.String())
	}
	return addr, nil
}

// ValidatePublicIPList validates EVERY address in a comma/underscore separated list,
// preventing multi-IP SSRF bypasses like "1.1.1.1_127.0.0.1".
func ValidatePublicIPList(raw string) ([]netip.Addr, error) {
	replaced := strings.NewReplacer("_", ",", ";", ",").Replace(strings.TrimSpace(raw))
	parts := strings.Split(replaced, ",")
	var result []netip.Addr
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		addr, err := ValidatePublicIP(p)
		if err != nil {
			return nil, err
		}
		result = append(result, addr)
	}
	if len(result) == 0 {
		return nil, ErrInvalidAddress
	}
	return result, nil
}

// ValidateExternalURL validates that a URL uses http/https and does not target localhost or private IPs.
func ValidateExternalURL(raw string, allowPrivate bool) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return nil, ErrInvalidAddress
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("%w: unsupported scheme %s", ErrInvalidAddress, u.Scheme)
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
		}
	}
	return u, nil
}
