package security

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"log/slog"
	"math/big"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestGenerateSecretHexAndHandshake(t *testing.T) {
	secret, err := GenerateSecretHex(32)
	if err != nil {
		t.Fatalf("GenerateSecretHex failed: %v", err)
	}
	if len(secret) != 64 {
		t.Fatalf("expected 64 hex chars, got %d", len(secret))
	}

	guard := NewNonceGuard(60 * time.Second)
	fixedNow := time.Unix(1700000000, 0)
	guard.nowFn = func() time.Time { return fixedNow }

	nonce, _ := GenerateSecretHex(16)
	ts := fixedNow.Unix()
	sig := ComputeHandshakeHMAC(secret, "node-us-1", ts, nonce)

	// 1. Valid request passes
	if err := guard.Verify(secret, "node-us-1", strconv.FormatInt(ts, 10), nonce, sig); err != nil {
		t.Fatalf("valid handshake rejected: %v", err)
	}

	// 2. Replay with same nonce is rejected
	if err := guard.Verify(secret, "node-us-1", strconv.FormatInt(ts, 10), nonce, sig); !errors.Is(err, ErrReplayDetected) {
		t.Fatalf("expected ErrReplayDetected, got %v", err)
	}

	// 3. Expired timestamp is rejected
	oldTS := fixedNow.Add(-120 * time.Second).Unix()
	nonce2, _ := GenerateSecretHex(16)
	oldSig := ComputeHandshakeHMAC(secret, "node-us-1", oldTS, nonce2)
	if err := guard.Verify(secret, "node-us-1", strconv.FormatInt(oldTS, 10), nonce2, oldSig); !errors.Is(err, ErrExpiredRequest) {
		t.Fatalf("expected ErrExpiredRequest, got %v", err)
	}

	// 4. Tampered nodeID fails HMAC
	nonce3, _ := GenerateSecretHex(16)
	sig3 := ComputeHandshakeHMAC(secret, "node-us-1", ts, nonce3)
	if err := guard.Verify(secret, "node-evil", strconv.FormatInt(ts, 10), nonce3, sig3); !errors.Is(err, ErrInvalidHMAC) {
		t.Fatalf("expected ErrInvalidHMAC, got %v", err)
	}
}

func TestSSRFDefenses(t *testing.T) {
	blocked := []string{
		"127.0.0.1",
		"10.0.0.1",
		"172.16.5.10",
		"192.168.1.1",
		"169.254.169.254",
		"100.64.0.1",
		"0.0.0.0",
		"::1",
		"[::1]",
		"[::ffff:127.0.0.1]",
		"[::ffff:169.254.169.254]",
		"fe80::1",
		"fc00::1",
		"1.1.1.1_127.0.0.1",           // multi-IP SSRF bypass attempt
		"93.184.216.34_[::1]",          // multi-IP IPv6 loopback bypass
		"93.184.216.34,169.254.169.254", // metadata bypass
		"localhost",
	}
	for _, raw := range blocked {
		if _, err := ValidatePublicIPList(raw); err == nil {
			t.Errorf("expected SSRF rejection for %q, but it passed", raw)
		}
	}

	allowed := []string{
		"93.184.216.34",
		"93.184.216.34_[2606:2800:220:1::34]",
		"1.1.1.1,8.8.8.8",
	}
	for _, raw := range allowed {
		addrs, err := ValidatePublicIPList(raw)
		if err != nil || len(addrs) == 0 {
			t.Errorf("expected valid public IP list for %q, got err=%v", raw, err)
		}
	}

	if _, err := ValidateExternalURL("http://localhost:8080/hook", false); err == nil {
		t.Errorf("expected localhost URL rejection")
	}
	if _, err := ValidateExternalURL("http://169.254.169.254/latest/meta-data", false); err == nil {
		t.Errorf("expected metadata URL rejection")
	}
	if _, err := ValidateExternalURL("https://example.com/webhook", false); err != nil {
		t.Errorf("expected external URL allowed, got %v", err)
	}
}

func TestCertPinningAndRedaction(t *testing.T) {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "master-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate failed: %v", err)
	}
	sum := sha256.Sum256(der)
	pin := hex.EncodeToString(sum[:])

	verifyOK := VerifyCertSHA256(pin)
	if err := verifyOK([][]byte{der}, nil); err != nil {
		t.Fatalf("expected cert pin match, got %v", err)
	}
	verifyBad := VerifyCertSHA256(strings.Repeat("0", 64))
	if err := verifyBad([][]byte{der}, nil); !errors.Is(err, ErrCertPinMismatch) {
		t.Fatalf("expected ErrCertPinMismatch, got %v", err)
	}

	// Test slog secret redaction
	var buf bytes.Buffer
	logger := slog.New(NewRedactingHandler(slog.NewTextHandler(&buf, nil)))
	logger.Info("config loaded", "bot_token", "123456:SECRET_TOKEN", "agent_secret", "deadbeef", "node_id", "la-01")
	out := buf.String()
	if strings.Contains(out, "SECRET_TOKEN") || strings.Contains(out, "deadbeef") {
		t.Fatalf("sensitive values leaked in log output: %s", out)
	}
	if !strings.Contains(out, "[REDACTED]") || !strings.Contains(out, "la-01") {
		t.Fatalf("unexpected log output: %s", out)
	}
}

func TestPasswordSessionAndAutoSelfSignedCert(t *testing.T) {
	hash, err := HashPassword("super-secret-pass")
	if err != nil {
		t.Fatalf("HashPassword failed: %v", err)
	}
	if !VerifyPassword(hash, "super-secret-pass") || VerifyPassword(hash, "wrong-pass") {
		t.Fatalf("VerifyPassword mismatch")
	}

	sec, _ := GenerateSecretHex(32)
	tok := IssueSessionToken(sec, "admin", time.Hour)
	user, ok := VerifySessionToken(sec, tok)
	if !ok || user != "admin" {
		t.Fatalf("VerifySessionToken failed: user=%q ok=%v", user, ok)
	}
	defaultTok := IssueSessionToken(sec, "admin", 0)
	u2, exp2, ok2 := VerifySessionTokenEpochWithExpiry(sec, defaultTok, 0)
	if !ok2 || u2 != "admin" {
		t.Fatalf("VerifySessionTokenEpochWithExpiry failed: user=%q ok=%v", u2, ok2)
	}
	if rem := time.Until(exp2); rem < 29*24*time.Hour || rem > 30*24*time.Hour+time.Minute {
		t.Fatalf("expected default session TTL ~30d, got remaining %v", rem)
	}
	if _, ok := VerifySessionToken(sec, tok+"tampered"); ok {
		t.Fatalf("expected tampered session token rejected")
	}

	dir := t.TempDir()
	pin1, err := EnsureSelfSignedCert(dir+"/master.crt", dir+"/master.key", "93.184.216.34")
	if err != nil || len(pin1) != 64 {
		t.Fatalf("EnsureSelfSignedCert failed: pin=%q err=%v", pin1, err)
	}
	pin2, err := EnsureSelfSignedCert(dir+"/master.crt", dir+"/master.key", "93.184.216.34")
	if err != nil || pin2 != pin1 {
		t.Fatalf("EnsureSelfSignedCert should reuse existing cert: pin1=%s pin2=%s err=%v", pin1, pin2, err)
	}
}
