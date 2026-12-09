package security

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// GenerateTOTPSecret generates a 160-bit Base32 TOTP secret without padding.
func GenerateTOTPSecret() (string, error) {
	b := make([]byte, 20)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b), nil
}

// BuildOTPAuthURI builds a standard otpauth://totp/... URI for authenticator apps.
func BuildOTPAuthURI(issuer, account, secret string) string {
	label := url.PathEscape(issuer + ":" + account)
	v := url.Values{}
	v.Set("secret", strings.ToUpper(strings.TrimSpace(secret)))
	v.Set("issuer", issuer)
	v.Set("algorithm", "SHA1")
	v.Set("digits", "6")
	v.Set("period", "30")
	return "otpauth://totp/" + label + "?" + v.Encode()
}

// ComputeTOTPAt computes the 6-digit RFC 6238 TOTP code at the specified timestamp.
func ComputeTOTPAt(secret string, at time.Time) (string, error) {
	norm := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(secret), " ", ""))
	norm = strings.TrimRight(norm, "=")
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(norm)
	if err != nil {
		return "", fmt.Errorf("invalid totp secret: %w", err)
	}
	counter := uint64(at.UTC().Unix() / 30)
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], counter)
	mac := hmac.New(sha1.New, key)
	mac.Write(buf[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	code := (uint32(sum[offset]&0x7f) << 24) |
		(uint32(sum[offset+1]) << 16) |
		(uint32(sum[offset+2]) << 8) |
		uint32(sum[offset+3])
	return fmt.Sprintf("%06d", code%1000000), nil
}

// VerifyTOTP checks a 6-digit TOTP code with +/- 1 step (30s) clock skew tolerance.
func VerifyTOTP(secret, code string, now time.Time) bool {
	return verifyTOTPWithOffsets(secret, code, now, []int64{-30, 0, 30})
}

// VerifyTOTPPastAndCurrent checks a 6-digit TOTP code strictly against the previous (-30s)
// and current (0s) 30-second windows (never accepting future windows).
func VerifyTOTPPastAndCurrent(secret, code string, now time.Time) bool {
	return verifyTOTPWithOffsets(secret, code, now, []int64{-30, 0})
}

func verifyTOTPWithOffsets(secret, code string, now time.Time, offsets []int64) bool {
	code = strings.TrimSpace(code)
	if len(code) != 6 {
		return false
	}
	for i := 0; i < 6; i++ {
		if code[i] < '0' || code[i] > '9' {
			return false
		}
	}
	for _, offset := range offsets {
		expected, err := ComputeTOTPAt(secret, now.Add(time.Duration(offset)*time.Second))
		if err != nil {
			return false
		}
		if hmac.Equal([]byte(expected), []byte(code)) {
			return true
		}
	}
	return false
}

// GenerateRecoveryCodes creates n random 10-character recovery codes and their bcrypt hashes.
func GenerateRecoveryCodes(n int) (plain []string, hashes []string, err error) {
	if n <= 0 {
		n = 8
	}
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	plain = make([]string, 0, n)
	hashes = make([]string, 0, n)
	for i := 0; i < n; i++ {
		raw := make([]byte, 10)
		if _, err := rand.Read(raw); err != nil {
			return nil, nil, err
		}
		var sb strings.Builder
		for j, b := range raw {
			if j == 5 {
				sb.WriteByte('-')
			}
			sb.WriteByte(alphabet[int(b)%len(alphabet)])
		}
		code := sb.String()
		h, err := HashPassword(code)
		if err != nil {
			return nil, nil, err
		}
		plain = append(plain, code)
		hashes = append(hashes, h)
	}
	return plain, hashes, nil
}
