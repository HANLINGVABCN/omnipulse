package sshengine

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const encPrefix = "op-enc-v1:"

type fileStore struct {
	dir     string
	key     []byte
	mu      sync.Mutex
	faultMu sync.RWMutex
	fault   string
}

func newFileStore(dir string, secretSeed string) (*fileStore, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	_ = os.Chmod(dir, 0700)
	keyPath := filepath.Join(dir, ".secret.key")
	var key []byte
	if raw, err := os.ReadFile(keyPath); err == nil && len(raw) >= 32 {
		sum := sha256.Sum256(raw)
		key = sum[:]
	} else {
		seed := make([]byte, 32)
		if _, rErr := io.ReadFull(rand.Reader, seed); rErr != nil {
			sum := sha256.Sum256([]byte(secretSeed + "|omnipulse-ssh-store"))
			key = sum[:]
		} else {
			_ = os.WriteFile(keyPath, seed, 0600)
			sum := sha256.Sum256(seed)
			key = sum[:]
		}
	}
	return &fileStore{dir: dir, key: key}, nil
}

func (s *fileStore) setFault(msg string) {
	s.faultMu.Lock()
	s.fault = msg
	s.faultMu.Unlock()
}

func (s *fileStore) faultMsg() string {
	s.faultMu.RLock()
	defer s.faultMu.RUnlock()
	return s.fault
}

func (s *fileStore) path(name string) string {
	return filepath.Join(s.dir, filepath.Base(name))
}

func (s *fileStore) readJSON(name string, out any) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	raw, err := os.ReadFile(s.path(name))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return false, nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return false, err
	}
	return true, nil
}

func (s *fileStore) writeJSON(name string, v any) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	target := s.path(name)
	tmp := fmt.Sprintf("%s.%d.tmp", target, time.Now().UnixNano())
	if err := os.WriteFile(tmp, raw, 0600); err != nil {
		s.setFault(fmt.Sprintf("写入 %s 失败: %v", name, err))
		return err
	}
	if err := os.Rename(tmp, target); err != nil {
		_ = os.Remove(tmp)
		s.setFault(fmt.Sprintf("保存 %s 失败: %v", name, err))
		return err
	}
	_ = os.Chmod(target, 0600)
	s.setFault("")
	return nil
}

func (s *fileStore) appendAudit(entry map[string]any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := entry["ts"]; !ok {
		entry["ts"] = time.Now().UnixMilli()
	}
	line, err := json.Marshal(entry)
	if err != nil {
		return
	}
	p := s.path("audit.log")
	f, err := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return
	}
	_, _ = f.Write(append(line, '\n'))
	_ = f.Close()
}

func (s *fileStore) readAuditTail(limit int) []map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	raw, err := os.ReadFile(s.path("audit.log"))
	if err != nil {
		return []map[string]any{}
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) > limit {
		lines = lines[len(lines)-limit:]
	}
	out := make([]map[string]any, 0, len(lines))
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if line == "" {
			continue
		}
		var m map[string]any
		if json.Unmarshal([]byte(line), &m) == nil {
			out = append(out, m)
		}
	}
	return out
}

func (s *fileStore) encryptString(plain string) string {
	if plain == "" || strings.HasPrefix(plain, encPrefix) {
		return plain
	}
	block, err := aes.NewCipher(s.key)
	if err != nil {
		return plain
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return plain
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return plain
	}
	ct := gcm.Seal(nonce, nonce, []byte(plain), nil)
	return encPrefix + base64.StdEncoding.EncodeToString(ct)
}

func (s *fileStore) decryptString(val string) string {
	if !strings.HasPrefix(val, encPrefix) {
		return val
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(val, encPrefix))
	if err != nil {
		return ""
	}
	block, err := aes.NewCipher(s.key)
	if err != nil {
		return ""
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil || len(raw) < gcm.NonceSize() {
		return ""
	}
	ns := gcm.NonceSize()
	pt, err := gcm.Open(nil, raw[:ns], raw[ns:], nil)
	if err != nil {
		return ""
	}
	return string(pt)
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = io.ReadFull(rand.Reader, b)
	return hex.EncodeToString(b)
}

func randomURLSafe(length int) string {
	const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_"
	b := make([]byte, length)
	_, _ = io.ReadFull(rand.Reader, b)
	out := make([]byte, length)
	for i := range out {
		out[i] = alphabet[int(b[i])%len(alphabet)]
	}
	return string(out)
}

func randomID(prefix string) string {
	return prefix + "_" + randomHex(4)
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func shq(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func validRemotePath(p string) bool {
	if p == "" || !strings.HasPrefix(p, "/") {
		return false
	}
	return !strings.ContainsAny(p, "\x00\r\n")
}

func validFileName(name string) bool {
	if name == "" || name == "." || name == ".." {
		return false
	}
	return !strings.ContainsAny(name, "/\\\x00\r\n")
}
