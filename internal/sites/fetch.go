package sites

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/binfetch"
)

const (
	DefaultCaddyVersion  = "2.11.9"
	caddyFallbackVersion = DefaultCaddyVersion
	defaultCaddyRepo     = "caddyserver/caddy"
	caddyMaxArchiveBytes = 120 << 20
	caddyMaxBinaryBytes  = 120 << 20
)

// Overridable in unit tests.
var (
	caddyGitHubAPIBase = "https://api.github.com"
	caddyReleaseBase   = "https://github.com/caddyserver/caddy/releases/download"
)

// CaddyReleaseInfo describes the latest stable upstream Caddy release.
type CaddyReleaseInfo struct {
	Tag        string `json:"tag"`
	Version    string `json:"version"`
	ReleaseURL string `json:"release_url"`
	Published  string `json:"published_at,omitempty"`
}

// FetchLatestCaddyRelease queries GitHub Releases for the latest stable caddyserver/caddy release.
func FetchLatestCaddyRelease(ctx context.Context) (CaddyReleaseInfo, error) {
	cctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	urlStr := strings.TrimRight(caddyGitHubAPIBase, "/") + "/repos/" + defaultCaddyRepo + "/releases/latest"
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, urlStr, nil)
	if err != nil {
		return CaddyReleaseInfo{}, err
	}
	req.Header.Set("User-Agent", "OmniPulse/1.0")
	req.Header.Set("Accept", "application/vnd.github+json")
	if tok := strings.TrimSpace(os.Getenv("GITHUB_TOKEN")); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := (&http.Client{Timeout: 12 * time.Second}).Do(req)
	if err != nil {
		return CaddyReleaseInfo{}, fmt.Errorf("连接 GitHub 获取 Caddy 版本失败: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return CaddyReleaseInfo{}, fmt.Errorf("GitHub API 返回 HTTP %d", resp.StatusCode)
	}
	var payload struct {
		TagName     string `json:"tag_name"`
		HTMLURL     string `json:"html_url"`
		PublishedAt string `json:"published_at"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 256<<10)).Decode(&payload); err != nil {
		return CaddyReleaseInfo{}, err
	}
	tag := strings.TrimSpace(payload.TagName)
	if tag == "" {
		return CaddyReleaseInfo{}, errors.New("未解析到 Caddy Release 标签")
	}
	ver := strings.TrimPrefix(strings.TrimPrefix(tag, "v"), "V")
	return CaddyReleaseInfo{
		Tag:        tag,
		Version:    ver,
		ReleaseURL: strings.TrimSpace(payload.HTMLURL),
		Published:  strings.TrimSpace(payload.PublishedAt),
	}, nil
}

// DownloadOfficialCaddyVersion downloads caddy_<ver>_<goos>_<goarch>.tar.gz, verifies its SHA256
// strictly against upstream caddy_<ver>_checksums.txt, and atomically extracts `caddy` to dstPath.
func DownloadOfficialCaddyVersion(ctx context.Context, version, goos, goarch, dstPath string) (string, error) {
	if goos == "" {
		goos = runtime.GOOS
	}
	if goarch != "amd64" && goarch != "arm64" {
		return "", fmt.Errorf("unsupported arch for official Caddy download: %s", goarch)
	}
	ver := strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(version), "v"), "V")
	if ver == "" {
		ver = DefaultCaddyVersion
	}
	tag := "v" + ver
	archiveName := fmt.Sprintf("caddy_%s_%s_%s.tar.gz", ver, goos, goarch)
	sumsName := fmt.Sprintf("caddy_%s_checksums.txt", ver)
	base := strings.TrimRight(caddyReleaseBase, "/")
	sumsURL := fmt.Sprintf("%s/%s/%s", base, tag, sumsName)
	archiveURL := fmt.Sprintf("%s/%s/%s", base, tag, archiveName)

	client := &http.Client{Timeout: 180 * time.Second}
	doGet := func(u string, limit int64) ([]byte, error) {
		cctx, cancel := context.WithTimeout(ctx, 180*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(cctx, http.MethodGet, u, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", "OmniPulse/1.0")
		if tok := strings.TrimSpace(os.Getenv("GITHUB_TOKEN")); tok != "" && strings.Contains(u, "github.com") {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("GitHub HTTP %d (%s)", resp.StatusCode, filepath.Base(u))
		}
		var buf bytes.Buffer
		if _, err := io.Copy(&buf, io.LimitReader(resp.Body, limit+1)); err != nil {
			return nil, err
		}
		if int64(buf.Len()) > limit {
			return nil, errors.New("Caddy 下载文件超过允许上限")
		}
		return buf.Bytes(), nil
	}

	sumsRaw, err := doGet(sumsURL, 256<<10)
	if err != nil {
		return "", fmt.Errorf("下载 %s 失败: %w", sumsName, err)
	}
	expectedSHA := parseCaddyChecksum(sumsRaw, archiveName)
	if expectedSHA == "" {
		return "", fmt.Errorf("%s 中未找到 %s 校验项", sumsName, archiveName)
	}

	archiveBytes, err := doGet(archiveURL, caddyMaxArchiveBytes)
	if err != nil {
		return "", err
	}
	// Official caddy_<ver>_checksums.txt publishes SHA-512 (128 hex chars); also support SHA-256 (64 hex chars).
	switch len(expectedSHA) {
	case 128:
		got := sha512.Sum512(archiveBytes)
		if !strings.EqualFold(hex.EncodeToString(got[:]), expectedSHA) {
			return "", fmt.Errorf("%s SHA512 校验失败（期望 %s，实际 %x）", archiveName, expectedSHA, got[:])
		}
	case 64:
		got := sha256.Sum256(archiveBytes)
		if !strings.EqualFold(hex.EncodeToString(got[:]), expectedSHA) {
			return "", fmt.Errorf("%s SHA256 校验失败（期望 %s，实际 %x）", archiveName, expectedSHA, got[:])
		}
	default:
		return "", fmt.Errorf("%s 校验和长度不受支持（len=%d）", archiveName, len(expectedSHA))
	}

	if err := extractCaddyTarGz(bytes.NewReader(archiveBytes), dstPath); err != nil {
		return "", err
	}
	return fileSHA256Hex(dstPath)
}

func parseCaddyChecksum(raw []byte, target string) string {
	for _, line := range strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 2 {
			continue
		}
		name := filepath.Base(strings.TrimPrefix(fields[1], "*"))
		if name == target {
			return strings.ToLower(fields[0])
		}
	}
	return ""
}

func extractCaddyTarGz(r io.Reader, dstPath string) error {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return fmt.Errorf("open caddy gzip: %w", err)
	}
	defer func() { _ = gz.Close() }()
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("read caddy tar: %w", err)
		}
		if filepath.Base(hdr.Name) != "caddy" || hdr.Typeflag != tar.TypeReg {
			continue
		}
		if err := os.MkdirAll(filepath.Dir(dstPath), 0755); err != nil {
			return err
		}
		tmp := dstPath + ".dl.tmp"
		f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0755)
		if err != nil {
			return err
		}
		n, copyErr := io.Copy(f, io.LimitReader(tr, caddyMaxBinaryBytes+1))
		closeErr := f.Close()
		if copyErr != nil {
			_ = os.Remove(tmp)
			return copyErr
		}
		if closeErr != nil {
			_ = os.Remove(tmp)
			return closeErr
		}
		if n <= 0 || n > caddyMaxBinaryBytes {
			_ = os.Remove(tmp)
			return errors.New("extracted caddy binary size invalid")
		}
		_ = os.Chmod(tmp, 0755)
		if err := os.Rename(tmp, dstPath); err != nil {
			_ = os.Remove(tmp)
			return err
		}
		return nil
	}
	return errors.New("tarball missing caddy binary")
}

// CaddySupportsRollCompressionZstd reports whether the detected Caddy version is >= 2.11.2,
// where `roll_compression zstd` was introduced (preventing syntax errors on older 2.9/2.10 nodes).
func CaddySupportsRollCompressionZstd(ver string) bool {
	fields := strings.Fields(strings.TrimSpace(ver))
	if len(fields) == 0 {
		return false
	}
	v := strings.TrimPrefix(strings.TrimPrefix(fields[0], "v"), "V")
	if v == "" {
		return false
	}
	if idx := strings.IndexAny(v, "-+"); idx > 0 {
		v = v[:idx]
	}
	parts := strings.Split(v, ".")
	if len(parts) < 3 {
		return false
	}
	maj, err1 := strconv.Atoi(parts[0])
	min, err2 := strconv.Atoi(parts[1])
	pat, err3 := strconv.Atoi(parts[2])
	if err1 != nil || err2 != nil || err3 != nil {
		return false
	}
	if maj != 2 {
		return maj > 2
	}
	if min != 11 {
		return min > 11
	}
	return pat >= 2
}

// applyRollCompressionZstd upgrades OmniPulse-generated fail2ban log rotation blocks
// (`roll_size 20mb` / `roll_keep 3`) to include `roll_compression zstd` on Caddy >= 2.11.2.
func applyRollCompressionZstd(caddyfile string) string {
	lines := strings.Split(caddyfile, "\n")
	out := make([]string, 0, len(lines)+4)
	for i, ln := range lines {
		out = append(out, ln)
		tr := strings.TrimSpace(ln)
		if tr == "roll_keep 3" && i > 0 && strings.TrimSpace(lines[i-1]) == "roll_size 20mb" {
			// Skip if next line already specifies roll_compression or roll_gzip
			if i+1 < len(lines) {
				next := strings.TrimSpace(lines[i+1])
				if strings.HasPrefix(next, "roll_compression") || strings.HasPrefix(next, "roll_gzip") {
					continue
				}
			}
			indent := ln[:len(ln)-len(strings.TrimLeft(ln, " \t"))]
			out = append(out, indent+"roll_compression zstd")
		}
	}
	return strings.Join(out, "\n")
}

func fileSHA256Hex(path string) (string, error) {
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

func copyFileAtomic(src, dst string, perm os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	if err := os.MkdirAll(filepath.Dir(dst), 0755); err != nil {
		return err
	}
	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	_ = os.Chmod(tmp, perm)
	return os.Rename(tmp, dst)
}

// UpgradeAndVerify hot-updates Caddy (backing up the current binary to caddy.bak), verifies
// `caddy version` and `caddy validate` on the active Caddyfile, restarts Caddy if running,
// and automatically rolls back to caddy.bak if verification or startup fails.
func (m *Manager) UpgradeAndVerify(ctx context.Context) (string, error) {
	m.mu.Lock()
	baseURL := m.masterBaseURL
	certSHA := m.certSHA256
	insec := m.insecureTLS
	dataDir := m.dataDir
	wasRunning := m.running
	rendered := m.rendered
	delay := m.preflightDelay
	if delay <= 0 {
		delay = 2200 * time.Millisecond
	}
	m.mu.Unlock()

	binDir := filepath.Join(dataDir, "bin")
	dst := filepath.Join(binDir, "caddy")
	bak := dst + ".bak"
	hadBak := false
	if _, err := os.Stat(dst); err == nil {
		if copyFileAtomic(dst, bak, 0755) == nil {
			hadBak = true
		}
	}
	restoreBak := func() {
		if hadBak {
			_ = copyFileAtomic(bak, dst, 0755)
		}
	}

	updated := false
	if baseURL != "" {
		if res, err := binfetch.EnsureBinary(ctx, binfetch.Options{
			MasterBaseURL:      baseURL,
			CertSHA256:         certSHA,
			InsecureSkipVerify: insec,
			BinDir:             binDir,
			RemoteName:         binfetch.PlatformRemoteName("caddy"),
			LocalName:          "caddy",
			MaxSizeBytes:       caddyMaxBinaryBytes,
		}); err == nil && res.Path != "" && res.Updated {
			updated = true
		}
	}

	if !updated && runtime.GOOS == "linux" && (runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64") {
		targetVer := DefaultCaddyVersion
		if rel, rErr := FetchLatestCaddyRelease(ctx); rErr == nil && rel.Version != "" {
			targetVer = rel.Version
		}
		if _, dlErr := DownloadOfficialCaddyVersion(ctx, targetVer, runtime.GOOS, runtime.GOARCH, dst); dlErr != nil {
			restoreBak()
			return "", fmt.Errorf("从上游下载校验 Caddy 失败，已保留原版本: %w", dlErr)
		}
	}

	newVer := readCaddyVersion(ctx, dst)
	if newVer == "" {
		restoreBak()
		return "", errors.New("新版本 Caddy 自检 (caddy version) 失败，已自动回滚到旧版本")
	}

	// Validate current active Caddyfile against the new binary BEFORE interrupting service.
	if strings.TrimSpace(rendered) != "" {
		if vErr := m.validateWithBinary(ctx, dst, rendered, nil); vErr != nil {
			restoreBak()
			oldVer := readCaddyVersion(ctx, dst)
			return oldVer, fmt.Errorf("新版本 Caddy (%s) 无法通过现有 Caddyfile 语法校验，已自动回滚至 %s: %w", newVer, oldVer, vErr)
		}
	}

	m.mu.Lock()
	m.caddyBin = dst
	m.caddyVersion = newVer
	cfgCopy := m.lastCfg
	m.mu.Unlock()

	if !wasRunning || cfgCopy == nil {
		return newVer, nil
	}

	// Restart with upgraded binary (Caddy reload stays inside the old process binary, so binary upgrade requires restart).
	m.mu.Lock()
	m.stopLocked()
	m.lastHash = ""
	m.mu.Unlock()

	cp := *cfgCopy
	startErr := m.Apply(ctx, &cp)
	if startErr == nil {
		m.mu.Lock()
		doneCh := m.done
		m.mu.Unlock()
		if doneCh != nil {
			select {
			case <-doneCh:
				startErr = errors.New("新版本 Caddy 启动后立即退出")
			case <-time.After(delay):
			}
		}
	}
	if startErr != nil {
		m.mu.Lock()
		errDetail := m.lastErr
		m.mu.Unlock()
		if errDetail == "" {
			errDetail = startErr.Error()
		}
		if hadBak {
			m.logger.Warn("caddy upgrade failed preflight, rolling back to .bak", "error", errDetail)
			restoreBak()
			oldVer := readCaddyVersion(ctx, dst)
			m.mu.Lock()
			m.caddyBin = dst
			m.caddyVersion = oldVer
			m.stopLocked()
			m.lastHash = ""
			m.mu.Unlock()
			_ = m.Apply(ctx, &cp)
			return oldVer, fmt.Errorf("新版本 Caddy 启动自检失败（%s），已自动回滚至 %s", errDetail, oldVer)
		}
		return newVer, fmt.Errorf("新版本 Caddy 启动失败: %s", errDetail)
	}
	return newVer, nil
}

// Rollback restores caddy.bak and restarts Caddy if active.
func (m *Manager) Rollback(ctx context.Context) (string, error) {
	m.mu.Lock()
	dataDir := m.dataDir
	wasRunning := m.running
	cfgCopy := m.lastCfg
	m.mu.Unlock()

	dst := filepath.Join(dataDir, "bin", "caddy")
	bak := dst + ".bak"
	if _, err := os.Stat(bak); err != nil {
		return "", errors.New("未找到可回滚的旧版备份文件 (caddy.bak)")
	}
	if err := copyFileAtomic(bak, dst, 0755); err != nil {
		return "", fmt.Errorf("恢复 Caddy 备份失败: %w", err)
	}
	ver := readCaddyVersion(ctx, dst)
	m.mu.Lock()
	m.caddyBin = dst
	m.caddyVersion = ver
	m.lastHash = ""
	m.mu.Unlock()
	if wasRunning && cfgCopy != nil {
		m.mu.Lock()
		m.stopLocked()
		m.mu.Unlock()
		cp := *cfgCopy
		if err := m.Apply(ctx, &cp); err != nil {
			return ver, err
		}
	}
	return ver, nil
}
