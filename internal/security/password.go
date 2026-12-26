package security

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// HashPassword hashes a plaintext password with bcrypt (never store plaintext passwords in config).
func HashPassword(plain string) (string, error) {
	if len(plain) < 4 {
		return "", errors.New("password must be at least 4 characters")
	}
	b, err := bcrypt.GenerateFromPassword([]byte(plain), bcrypt.DefaultCost)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// VerifyPassword verifies a plaintext password against a bcrypt hash in constant time.
func VerifyPassword(hash, plain string) bool {
	if hash == "" || plain == "" {
		return false
	}
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(plain)) == nil
}

const (
	// DefaultSessionTTL is the default admin web session lifetime (30 days).
	DefaultSessionTTL = 30 * 24 * time.Hour
	// SessionRenewInterval throttles sliding-window session renewal so active visits
	// automatically extend expiration to now + DefaultSessionTTL without churning on
	// concurrent requests within the same page load.
	SessionRenewInterval = 10 * time.Minute
)

// IssueSessionToken creates a signed session token with epoch 0.
func IssueSessionToken(secret, username string, ttl time.Duration) string {
	return IssueSessionTokenEpoch(secret, username, ttl, 0)
}

// IssueSessionTokenEpoch creates an HMAC-SHA256 signed session token bound to a revocation epoch.
func IssueSessionTokenEpoch(secret, username string, ttl time.Duration, epoch int64) string {
	if ttl <= 0 {
		ttl = DefaultSessionTTL
	}
	exp := time.Now().UTC().Add(ttl).Unix()
	payload := fmt.Sprintf("%s|%d", username, exp)
	if epoch > 0 {
		payload = fmt.Sprintf("%s|%d|%d", username, exp, epoch)
	}
	enc := base64.RawURLEncoding.EncodeToString([]byte(payload))
	sig := ComputePayloadHMAC(secret, []byte(enc))
	return enc + "." + sig
}

// VerifySessionToken validates a signed session token (epoch 0).
func VerifySessionToken(secret, token string) (string, bool) {
	return VerifySessionTokenEpoch(secret, token, 0)
}

// VerifySessionTokenEpoch validates a signed session token and verifies its revocation epoch matches requiredEpoch.
func VerifySessionTokenEpoch(secret, token string, requiredEpoch int64) (string, bool) {
	user, _, ok := VerifySessionTokenEpochWithExpiry(secret, token, requiredEpoch)
	return user, ok
}

// VerifySessionTokenEpochWithExpiry validates a signed session token, verifies its revocation epoch,
// and returns the username along with the token's UTC expiration time.
func VerifySessionTokenEpochWithExpiry(secret, token string, requiredEpoch int64) (string, time.Time, bool) {
	if secret == "" || token == "" {
		return "", time.Time{}, false
	}
	enc, sig, ok := strings.Cut(strings.TrimSpace(token), ".")
	if !ok || enc == "" || sig == "" {
		return "", time.Time{}, false
	}
	expected := ComputePayloadHMAC(secret, []byte(enc))
	if !hmac.Equal([]byte(expected), []byte(strings.ToLower(sig))) {
		return "", time.Time{}, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(enc)
	if err != nil {
		return "", time.Time{}, false
	}
	parts := strings.Split(string(raw), "|")
	if len(parts) < 2 || parts[0] == "" {
		return "", time.Time{}, false
	}
	exp, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || time.Now().UTC().Unix() > exp {
		return "", time.Time{}, false
	}
	var tokEpoch int64
	if len(parts) >= 3 {
		tokEpoch, err = strconv.ParseInt(parts[2], 10, 64)
		if err != nil {
			return "", time.Time{}, false
		}
	}
	if requiredEpoch > 0 && tokEpoch != requiredEpoch {
		return "", time.Time{}, false
	}
	return parts[0], time.Unix(exp, 0).UTC(), true
}

// EnsureSelfSignedCert loads an existing PEM certificate or generates a fresh ECDSA P-256 self-signed
// certificate (valid 10 years, with optional IP SAN), returning its leaf SHA256 fingerprint hex for pinning.
func EnsureSelfSignedCert(certPath, keyPath, publicIP string) (string, error) {
	if rawCert, err := os.ReadFile(certPath); err == nil {
		if _, kErr := os.Stat(keyPath); kErr == nil {
			if block, _ := pem.Decode(rawCert); block != nil {
				sum := sha256.Sum256(block.Bytes)
				return hex.EncodeToString(sum[:]), nil
			}
		}
	}

	if err := os.MkdirAll(filepath.Dir(certPath), 0700); err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(keyPath), 0700); err != nil {
		return "", err
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return "", err
	}

	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			Organization: []string{"OmniPulse"},
			CommonName:   "omnipulse-master",
		},
		NotBefore:             time.Now().UTC().Add(-time.Hour),
		NotAfter:              time.Now().UTC().Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost", "omnipulse-master"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	if ip := net.ParseIP(strings.Trim(strings.TrimSpace(publicIP), "[]")); ip != nil {
		tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return "", err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes})
	keyBytes, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return "", err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyBytes})

	if err := os.WriteFile(certPath, certPEM, 0644); err != nil {
		return "", err
	}
	if err := os.WriteFile(keyPath, keyPEM, 0600); err != nil {
		return "", err
	}

	sum := sha256.Sum256(derBytes)
	return hex.EncodeToString(sum[:]), nil
}

// DetectPublicIPv4 performs a quick best-effort lookup of the Master host's public IPv4 address
// so one-click install commands can be generated automatically without asking the user for public_url.
func DetectPublicIPv4(ctx context.Context) string {
	endpoints := []string{
		"https://api.ip.sb/ip",
		"https://ifconfig.me/ip",
		"https://ipv4.icanhazip.com",
	}
	dialer := &net.Dialer{Timeout: 3 * time.Second}
	client := &http.Client{
		Timeout: 4 * time.Second,
		Transport: &http.Transport{
			DialContext: func(c context.Context, _, addr string) (net.Conn, error) {
				return dialer.DialContext(c, "tcp4", addr)
			},
		},
	}
	for _, ep := range endpoints {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, ep, nil)
		if err != nil {
			continue
		}
		req.Header.Set("User-Agent", "curl/8.7.1")
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 128))
		_ = resp.Body.Close()
		if resp.StatusCode != 200 {
			continue
		}
		ipStr := strings.TrimSpace(string(body))
		if addr, err := netip.ParseAddr(ipStr); err == nil && addr.Is4() {
			return addr.String()
		}
	}
	return ""
}
