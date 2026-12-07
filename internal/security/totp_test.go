package security

import (
	"testing"
	"time"
)

func TestTOTPGenerateAndVerify(t *testing.T) {
	sec, err := GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("GenerateTOTPSecret: %v", err)
	}
	now := time.Unix(1700000000, 0).UTC()
	code, err := ComputeTOTPAt(sec, now)
	if err != nil {
		t.Fatalf("ComputeTOTPAt: %v", err)
	}
	if !VerifyTOTP(sec, code, now) {
		t.Fatalf("expected valid TOTP code %s", code)
	}
	if !VerifyTOTP(sec, code, now.Add(25*time.Second)) {
		t.Fatalf("expected skew-tolerant TOTP verification")
	}
	if VerifyTOTP(sec, "000000", now.Add(5*time.Minute)) {
		t.Fatalf("expected expired/wrong code to fail")
	}
	uri := BuildOTPAuthURI("OmniPulse", "admin", sec)
	if uri == "" {
		t.Fatalf("expected non-empty otpauth uri")
	}
	plain, hashes, err := GenerateRecoveryCodes(4)
	if err != nil || len(plain) != 4 || len(hashes) != 4 {
		t.Fatalf("GenerateRecoveryCodes failed: %v", err)
	}
	if !VerifyPassword(hashes[0], plain[0]) {
		t.Fatalf("recovery code hash mismatch")
	}
}
