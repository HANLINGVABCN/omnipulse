package security

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"io"
	"os"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	ErrMissingAuth     = errors.New("missing authentication headers")
	ErrExpiredRequest  = errors.New("request timestamp outside allowed skew window")
	ErrReplayDetected  = errors.New("replay attack detected: nonce already used")
	ErrInvalidHMAC     = errors.New("hmac signature mismatch")
	ErrCertPinMismatch = errors.New("tls certificate sha256 pin mismatch")
)

// GenerateSecretHex generates a cryptographically secure random hex secret of byteLen bytes.
// For 256-bit security, pass byteLen=32 (produces 64 hex chars).
func GenerateSecretHex(byteLen int) (string, error) {
	if byteLen < 16 {
		byteLen = 32
	}
	b := make([]byte, byteLen)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("crypto/rand failed: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// ComputeHandshakeHMAC signs nodeID, timestamp (unix seconds), and nonce using HMAC-SHA256.
func ComputeHandshakeHMAC(secret, nodeID string, ts int64, nonce string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(nodeID))
	mac.Write([]byte(":"))
	mac.Write([]byte(strconv.FormatInt(ts, 10)))
	mac.Write([]byte(":"))
	mac.Write([]byte(nonce))
	return hex.EncodeToString(mac.Sum(nil))
}

// ComputePayloadHMAC signs an arbitrary payload (e.g., webhook JSON body) with HMAC-SHA256.
func ComputePayloadHMAC(secret string, payload []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(payload)
	return hex.EncodeToString(mac.Sum(nil))
}

// VerifyPayloadHMAC verifies a hex-encoded HMAC-SHA256 signature in constant time.
func VerifyPayloadHMAC(secret string, payload []byte, sigHex string) bool {
	sigHex = strings.TrimPrefix(strings.TrimSpace(sigHex), "sha256=")
	expected := ComputePayloadHMAC(secret, payload)
	return hmac.Equal([]byte(expected), []byte(strings.ToLower(sigHex)))
}

// NonceGuard validates HMAC-SHA256 handshake requests with timestamp skew & replay defense.
type NonceGuard struct {
	maxSkew time.Duration
	mu      sync.Mutex
	used    map[string]time.Time
	nowFn   func() time.Time
}

func NewNonceGuard(maxSkew time.Duration) *NonceGuard {
	if maxSkew <= 0 {
		maxSkew = 60 * time.Second
	}
	return &NonceGuard{
		maxSkew: maxSkew,
		used:    make(map[string]time.Time),
		nowFn:   time.Now,
	}
}

func (g *NonceGuard) Verify(secret, nodeID, tsStr, nonce, sigHex string) error {
	if secret == "" || nodeID == "" || tsStr == "" || nonce == "" || sigHex == "" {
		return ErrMissingAuth
	}
	if len(nonce) < 16 {
		return ErrMissingAuth
	}
	ts, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil {
		return ErrExpiredRequest
	}
	now := g.nowFn()
	diff := math.Abs(float64(now.Unix() - ts))
	if diff > g.maxSkew.Seconds() {
		return ErrExpiredRequest
	}

	expected := ComputeHandshakeHMAC(secret, nodeID, ts, nonce)
	if !hmac.Equal([]byte(expected), []byte(strings.ToLower(strings.TrimSpace(sigHex)))) {
		return ErrInvalidHMAC
	}

	g.mu.Lock()
	defer g.mu.Unlock()
	cutoff := now.Add(-(g.maxSkew + 10*time.Second))
	for k, seenAt := range g.used {
		if seenAt.Before(cutoff) {
			delete(g.used, k)
		}
	}
	replayKey := nodeID + ":" + nonce
	if _, exists := g.used[replayKey]; exists {
		return ErrReplayDetected
	}
	g.used[replayKey] = now
	return nil
}

// VerifyCertSHA256 builds a tls.Config.VerifyPeerCertificate callback that pins
// the leaf certificate's SHA256 fingerprint (replacing insecure curl -k).
func VerifyCertSHA256(expectedHex string) func(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error {
	norm := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(expectedHex), ":", ""))
	return func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		if len(rawCerts) == 0 {
			return ErrCertPinMismatch
		}
		sum := sha256.Sum256(rawCerts[0])
		actual := hex.EncodeToString(sum[:])
		if !hmac.Equal([]byte(norm), []byte(actual)) {
			return fmt.Errorf("%w: got %s", ErrCertPinMismatch, actual)
		}
		return nil
	}
}

// VerifySHA256Bytes verifies that data matches expectedHex SHA256 checksum (for safe OTA & data bundles).
func VerifySHA256Bytes(data []byte, expectedHex string) bool {
	norm := strings.ToLower(strings.TrimSpace(expectedHex))
	sum := sha256.Sum256(data)
	actual := hex.EncodeToString(sum[:])
	return hmac.Equal([]byte(norm), []byte(actual))
}

// RedactingHandler wraps an slog.Handler to automatically redact sensitive attribute values.
type RedactingHandler struct {
	inner slog.Handler
}

var sensitiveKeys = []string{
	"token", "secret", "password", "passwd", "authorization",
	"api_key", "apikey", "proxy_url", "device_key", "bot_token",
}

func NewRedactingHandler(inner slog.Handler) slog.Handler {
	return &RedactingHandler{inner: inner}
}

func (h *RedactingHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.inner.Enabled(ctx, level)
}

func (h *RedactingHandler) Handle(ctx context.Context, r slog.Record) error {
	clean := slog.NewRecord(r.Time, r.Level, r.Message, r.PC)
	r.Attrs(func(a slog.Attr) bool {
		clean.AddAttrs(redactAttr(a))
		return true
	})
	return h.inner.Handle(ctx, clean)
}

func (h *RedactingHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	out := make([]slog.Attr, len(attrs))
	for i, a := range attrs {
		out[i] = redactAttr(a)
	}
	return &RedactingHandler{inner: h.inner.WithAttrs(out)}
}

func (h *RedactingHandler) WithGroup(name string) slog.Handler {
	return &RedactingHandler{inner: h.inner.WithGroup(name)}
}

func redactAttr(a slog.Attr) slog.Attr {
	a.Value = a.Value.Resolve()
	if a.Value.Kind() == slog.KindGroup {
		g := a.Value.Group()
		out := make([]slog.Attr, len(g))
		for i, ga := range g {
			out[i] = redactAttr(ga)
		}
		return slog.Attr{Key: a.Key, Value: slog.GroupValue(out...)}
	}
	lower := strings.ToLower(a.Key)
	for _, sk := range sensitiveKeys {
		if strings.Contains(lower, sk) {
			return slog.String(a.Key, "[REDACTED]")
		}
	}
	return a
}

// FileSHA256Hex computes the lowercase hex SHA-256 digest of a file on disk.
func FileSHA256Hex(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
