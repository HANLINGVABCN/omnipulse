package binfetch

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/security"
)

// Options configures fetching and verifying a managed runtime binary from Master /dl/.
type Options struct {
	MasterBaseURL      string
	CertSHA256         string
	InsecureSkipVerify bool
	BinDir             string
	RemoteName         string // e.g. "easytier-linux-amd64"
	LocalName          string // e.g. "easytier-core"
	MaxSizeBytes       int64  // default 120MB
}

// Result describes where the resolved binary lives and whether it was updated.
type Result struct {
	Path    string
	Updated bool
	SHA256  string
}

var downloadMu sync.Mutex

// PlatformRemoteName returns "<prefix>-<goos>-<goarch>".
func PlatformRemoteName(prefix string) string {
	return fmt.Sprintf("%s-%s-%s", prefix, runtime.GOOS, runtime.GOARCH)
}

// EnsureBinary resolves a binary in BinDir, auto-downloading or upgrading it from Master /dl/
// with SHA256 verification when Master serves a checksum for RemoteName. Falls back to existing
// local binary or PATH when Master does not serve RemoteName or is unreachable.
func EnsureBinary(ctx context.Context, opts Options) (Result, error) {
	if strings.TrimSpace(opts.LocalName) == "" {
		return Result{}, errors.New("binfetch: LocalName is required")
	}
	localName := opts.LocalName
	if runtime.GOOS == "windows" && !strings.HasSuffix(strings.ToLower(localName), ".exe") {
		localName += ".exe"
	}
	var localPath string
	if strings.TrimSpace(opts.BinDir) != "" {
		localPath = filepath.Join(opts.BinDir, localName)
	}

	existingOK := false
	existingSHA := ""
	if localPath != "" {
		if st, err := os.Stat(localPath); err == nil && !st.IsDir() {
			existingOK = true
			existingSHA, _ = fileSHA256(localPath)
		}
	}

	baseURL := strings.TrimRight(strings.TrimSpace(opts.MasterBaseURL), "/")
	remoteName := strings.TrimSpace(opts.RemoteName)
	if baseURL != "" && remoteName != "" && localPath != "" {
		downloadMu.Lock()
		defer downloadMu.Unlock()

		if st, err := os.Stat(localPath); err == nil && !st.IsDir() {
			existingOK = true
			existingSHA, _ = fileSHA256(localPath)
		}

		client := buildHTTPClient(opts.CertSHA256, opts.InsecureSkipVerify)
		expectedSHA, found, cErr := fetchExpectedSHA(ctx, client, baseURL+"/dl/checksums.sha256", remoteName)
		if cErr == nil && found && expectedSHA != "" {
			if existingOK && strings.EqualFold(existingSHA, expectedSHA) {
				return Result{Path: localPath, Updated: false, SHA256: existingSHA}, nil
			}
			maxSz := opts.MaxSizeBytes
			if maxSz <= 0 {
				maxSz = 120 << 20
			}
			if dlErr := downloadAndInstall(ctx, client, baseURL+"/dl/"+remoteName, localPath, expectedSHA, maxSz); dlErr == nil {
				return Result{Path: localPath, Updated: true, SHA256: expectedSHA}, nil
			} else if !existingOK {
				if p, pErr := exec.LookPath(opts.LocalName); pErr == nil {
					return Result{Path: p, Updated: false}, nil
				}
				return Result{}, fmt.Errorf("download %s from master failed: %w", remoteName, dlErr)
			}
		}
	}

	if existingOK {
		return Result{Path: localPath, Updated: false, SHA256: existingSHA}, nil
	}
	if p, err := exec.LookPath(opts.LocalName); err == nil {
		return Result{Path: p, Updated: false}, nil
	}
	return Result{}, fmt.Errorf("%s binary not found in %s or PATH (and not available on master /dl/%s)", opts.LocalName, opts.BinDir, remoteName)
}

func buildHTTPClient(certSHA256 string, insecureSkipVerify bool) *http.Client {
	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: insecureSkipVerify,
		NextProtos:         []string{"http/1.1"},
	}
	if pin := strings.TrimSpace(certSHA256); pin != "" {
		tlsCfg.InsecureSkipVerify = true
		tlsCfg.VerifyPeerCertificate = security.VerifyCertSHA256(pin)
	}
	return &http.Client{
		Timeout: 180 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig:   tlsCfg,
			ForceAttemptHTTP2: false,
		},
	}
}

func fetchExpectedSHA(ctx context.Context, client *http.Client, checksumURL, filename string) (string, bool, error) {
	cctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, checksumURL, nil)
	if err != nil {
		return "", false, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", false, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", false, fmt.Errorf("checksums status %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	if err != nil {
		return "", false, err
	}
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 2 {
			continue
		}
		name := strings.TrimPrefix(fields[1], "*")
		name = filepath.Base(name)
		if name == filename {
			return strings.ToLower(fields[0]), true, nil
		}
	}
	return "", false, nil
}

func downloadAndInstall(ctx context.Context, client *http.Client, urlStr, dstPath, expectedSHA string, maxSize int64) error {
	if err := os.MkdirAll(filepath.Dir(dstPath), 0755); err != nil {
		return err
	}
	var buf bytes.Buffer
	var lastErr error
	for attempt := 0; attempt < 6; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Duration(attempt) * time.Second):
			}
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, urlStr, nil)
		if err != nil {
			return err
		}
		if buf.Len() > 0 {
			req.Header.Set("Range", fmt.Sprintf("bytes=%d-", buf.Len()))
		}
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		if resp.StatusCode == http.StatusOK {
			buf.Reset()
		} else if resp.StatusCode != http.StatusPartialContent {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusNotFound {
				return fmt.Errorf("HTTP 404 for %s", urlStr)
			}
			lastErr = fmt.Errorf("HTTP %d", resp.StatusCode)
			continue
		}
		remaining := maxSize - int64(buf.Len())
		if remaining <= 0 {
			_ = resp.Body.Close()
			return errors.New("binary exceeds max allowed size")
		}
		_, copyErr := io.Copy(&buf, io.LimitReader(resp.Body, remaining+1))
		_ = resp.Body.Close()
		if int64(buf.Len()) > maxSize {
			return errors.New("binary exceeds max allowed size")
		}
		if copyErr != nil {
			lastErr = copyErr
			continue
		}
		lastErr = nil
		break
	}
	if lastErr != nil {
		return lastErr
	}
	data := buf.Bytes()
	if len(data) == 0 {
		return errors.New("empty binary downloaded")
	}
	if !security.VerifySHA256Bytes(data, expectedSHA) {
		return errors.New("sha256 mismatch")
	}
	tmp := dstPath + ".dl.tmp"
	if err := os.WriteFile(tmp, data, 0755); err != nil {
		return err
	}
	_ = os.Chmod(tmp, 0755)
	if err := os.Rename(tmp, dstPath); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func fileSHA256(path string) (string, error) {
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

// TailBuffer captures up to maxBytes of trailing subprocess output for diagnostics while optionally mirroring to another writer.
type TailBuffer struct {
	mu     sync.Mutex
	max    int
	buf    []byte
	mirror io.Writer
}

func NewTailBuffer(maxBytes int, mirror io.Writer) *TailBuffer {
	if maxBytes <= 0 {
		maxBytes = 4096
	}
	return &TailBuffer{max: maxBytes, mirror: mirror}
}

func (t *TailBuffer) Write(p []byte) (int, error) {
	if t.mirror != nil {
		_, _ = t.mirror.Write(p)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(p) >= t.max {
		t.buf = append(t.buf[:0], p[len(p)-t.max:]...)
		return len(p), nil
	}
	t.buf = append(t.buf, p...)
	if len(t.buf) > t.max {
		t.buf = append(t.buf[:0], t.buf[len(t.buf)-t.max:]...)
	}
	return len(p), nil
}

// LastLine returns the most informative trailing error line (capped to 320 chars).
// When the final line is a generic wrapper (e.g. "some instances stopped with errors"), it prefers a nearby root-cause line.
func (t *TailBuffer) LastLine() string {
	t.mu.Lock()
	raw := string(t.buf)
	t.mu.Unlock()
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	lastNonEmpty, bestRoot := "", ""
	generics := []string{"some instances stopped with errors", "exiting with error"}
	hints := []string{"operation not permitted", "permission denied", "tun error", "address already in use", "address in use", "failed to listen", "no such file or directory", "bind:", "failed to create tun", "netlink:", "cannot open", "invalid argument"}
	hasAny := func(low string, xs []string) bool {
		for _, x := range xs {
			if strings.Contains(low, x) {
				return true
			}
		}
		return false
	}
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if line == "" {
			continue
		}
		if lastNonEmpty == "" {
			lastNonEmpty = line
		}
		low := strings.ToLower(line)
		if bestRoot == "" && hasAny(low, hints) && !hasAny(low, generics) {
			bestRoot = line
			break
		}
	}
	pick := lastNonEmpty
	if bestRoot != "" && (lastNonEmpty == "" || hasAny(strings.ToLower(lastNonEmpty), generics)) {
		pick = bestRoot
	}
	if len(pick) > 320 {
		return pick[len(pick)-320:]
	}
	return pick
}
