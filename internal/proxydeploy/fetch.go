package proxydeploy

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/binfetch"
)

const (
	DefaultSingBoxVersion  = "1.14.13"
	singboxFallbackVersion = DefaultSingBoxVersion
	defaultSingBoxRepo     = "SagerNet/sing-box"
	singboxMaxBinaryBytes  = 160 << 20
	singboxMaxArchiveBytes = 150 << 20
)

// Pinned SHA256 checksums for official DefaultSingBoxVersion (v1.14.13) release tarballs.
var pinnedSingBoxSHA256 = map[string]string{
	"sing-box-1.14.13-linux-amd64.tar.gz": "330664c1c5e10594ca2800a92365459afff3edaf1fae23d8231704f9c136bdb6",
	"sing-box-1.14.13-linux-arm64.tar.gz": "7575d2f2cbf7b94a69d3d2d14e7c999eb1f26ead5b8fed0679e3170a0fe70b6b",
}

// Overridable in unit tests to point at an httptest server.
var (
	singboxGitHubAPIBase  = "https://api.github.com"
	singboxReleaseBaseURL = "https://github.com/SagerNet/sing-box/releases/download"
)

var (
	singboxDownloadMu sync.Mutex
	singboxVerRe      = regexp.MustCompile(`sing-box\s+version\s+v?([0-9]+(?:\.[0-9]+){1,2}(?:[.-][a-zA-Z0-9]+)?)`)
)

// SingBoxReleaseInfo describes the latest upstream stable release of SagerNet/sing-box.
type SingBoxReleaseInfo struct {
	Tag        string            `json:"tag"`
	Version    string            `json:"version"`
	ReleaseURL string            `json:"release_url"`
	Published  string            `json:"published_at,omitempty"`
	Digests    map[string]string `json:"digests,omitempty"`
}

// SingBoxBinaryInfo holds parsed metadata from `sing-box version`.
type SingBoxBinaryInfo struct {
	Path      string `json:"path,omitempty"`
	Version   string `json:"version,omitempty"`
	RawOutput string `json:"raw_output,omitempty"`
}

// ParseSingBoxVersion extracts the version token from `sing-box version` output.
func ParseSingBoxVersion(out string) SingBoxBinaryInfo {
	s := strings.TrimSpace(out)
	info := SingBoxBinaryInfo{RawOutput: s}
	if m := singboxVerRe.FindStringSubmatch(s); len(m) == 2 {
		info.Version = m[1]
	}
	return info
}

type singboxProbeCacheEntry struct {
	mtime int64
	size  int64
	info  SingBoxBinaryInfo
}

var (
	singboxProbeMu    sync.Mutex
	singboxProbeCache = make(map[string]singboxProbeCacheEntry)
)

// ProbeSingBoxBinary locates sing-box in binDir (or PATH) and parses its `version` output,
// caching by mtime/size so heartbeats remain instant.
func ProbeSingBoxBinary(binDir string) (SingBoxBinaryInfo, bool) {
	var cand string
	if strings.TrimSpace(binDir) != "" {
		p := filepath.Join(binDir, "sing-box")
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			cand = p
		}
	}
	if cand == "" {
		if p, err := exec.LookPath("sing-box"); err == nil {
			cand = p
		}
	}
	if cand == "" {
		return SingBoxBinaryInfo{}, false
	}
	return ProbeSingBoxBinaryPath(cand)
}

// ProbeSingBoxBinaryPath probes an explicit sing-box binary path with mtime/size caching.
func ProbeSingBoxBinaryPath(cand string) (SingBoxBinaryInfo, bool) {
	st, err := os.Stat(cand)
	if err != nil || st.IsDir() {
		return SingBoxBinaryInfo{}, false
	}
	mtime := st.ModTime().UnixNano()
	size := st.Size()

	singboxProbeMu.Lock()
	if ent, ok := singboxProbeCache[cand]; ok && ent.mtime == mtime && ent.size == size {
		singboxProbeMu.Unlock()
		return ent.info, true
	}
	singboxProbeMu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, cand, "version").CombinedOutput()
	info := ParseSingBoxVersion(string(out))
	info.Path = cand
	if err != nil && info.Version == "" {
		return info, true
	}
	singboxProbeMu.Lock()
	singboxProbeCache[cand] = singboxProbeCacheEntry{mtime: mtime, size: size, info: info}
	singboxProbeMu.Unlock()
	return info, true
}

// FetchLatestSingBoxRelease queries GitHub Releases for the latest stable SagerNet/sing-box release.
func FetchLatestSingBoxRelease(ctx context.Context) (SingBoxReleaseInfo, error) {
	return fetchSingBoxReleaseByEndpoint(ctx, "/repos/"+defaultSingBoxRepo+"/releases/latest")
}

func fetchSingBoxReleaseByTag(ctx context.Context, tag string) (SingBoxReleaseInfo, error) {
	return fetchSingBoxReleaseByEndpoint(ctx, "/repos/"+defaultSingBoxRepo+"/releases/tags/"+tag)
}

func fetchSingBoxReleaseByEndpoint(ctx context.Context, endpoint string) (SingBoxReleaseInfo, error) {
	cctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	urlStr := strings.TrimRight(singboxGitHubAPIBase, "/") + endpoint
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, urlStr, nil)
	if err != nil {
		return SingBoxReleaseInfo{}, err
	}
	req.Header.Set("User-Agent", "OmniPulse/1.0")
	req.Header.Set("Accept", "application/vnd.github+json")
	if tok := strings.TrimSpace(os.Getenv("GITHUB_TOKEN")); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := (&http.Client{Timeout: 12 * time.Second}).Do(req)
	if err != nil {
		return SingBoxReleaseInfo{}, fmt.Errorf("连接 GitHub 获取 sing-box 版本失败: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return SingBoxReleaseInfo{}, fmt.Errorf("GitHub API 返回 HTTP %d", resp.StatusCode)
	}
	var payload struct {
		TagName     string `json:"tag_name"`
		HTMLURL     string `json:"html_url"`
		PublishedAt string `json:"published_at"`
		Assets      []struct {
			Name   string `json:"name"`
			Digest string `json:"digest"`
		} `json:"assets"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 512<<10)).Decode(&payload); err != nil {
		return SingBoxReleaseInfo{}, err
	}
	tag := strings.TrimSpace(payload.TagName)
	if tag == "" {
		return SingBoxReleaseInfo{}, errors.New("未解析到 sing-box Release 标签")
	}
	digests := make(map[string]string)
	for _, a := range payload.Assets {
		d := strings.TrimSpace(a.Digest)
		if strings.HasPrefix(strings.ToLower(d), "sha256:") {
			digests[a.Name] = strings.ToLower(strings.TrimPrefix(strings.ToLower(d), "sha256:"))
		}
	}
	ver := strings.TrimPrefix(strings.TrimPrefix(tag, "v"), "V")
	return SingBoxReleaseInfo{
		Tag:        tag,
		Version:    ver,
		ReleaseURL: strings.TrimSpace(payload.HTMLURL),
		Published:  strings.TrimSpace(payload.PublishedAt),
		Digests:    digests,
	}, nil
}

// DownloadOfficialSingBox downloads sing-box-<ver>-linux-<arch>.tar.gz, verifies its SHA256
// against the official GitHub Release asset digest (or pinned default checksum), and extracts
// the `sing-box` binary atomically to dstPath.
func DownloadOfficialSingBox(ctx context.Context, version, arch, dstPath string) (string, error) {
	if arch != "amd64" && arch != "arm64" {
		return "", fmt.Errorf("unsupported arch for official sing-box download: %s", arch)
	}
	ver := strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(version), "v"), "V")
	if ver == "" {
		ver = DefaultSingBoxVersion
	}
	tag := "v" + ver
	archiveName := fmt.Sprintf("sing-box-%s-linux-%s.tar.gz", ver, arch)

	// Resolve expected SHA256 from pinned defaults or GitHub Release API asset digest.
	expectedSHA := ""
	if singboxReleaseBaseURL == "https://github.com/SagerNet/sing-box/releases/download" {
		expectedSHA = pinnedSingBoxSHA256[archiveName]
	}
	if expectedSHA == "" && (singboxGitHubAPIBase != "https://api.github.com" || singboxReleaseBaseURL == "https://github.com/SagerNet/sing-box/releases/download") {
		if rel, rErr := fetchSingBoxReleaseByTag(ctx, tag); rErr == nil {
			expectedSHA = rel.Digests[archiveName]
		}
	}

	urlStr := fmt.Sprintf("%s/%s/%s", strings.TrimRight(singboxReleaseBaseURL, "/"), tag, archiveName)
	client := &http.Client{Timeout: 180 * time.Second}
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return "", ctx.Err()
			case <-time.After(time.Duration(attempt*2) * time.Second):
			}
		}
		cctx, cancel := context.WithTimeout(ctx, 180*time.Second)
		req, err := http.NewRequestWithContext(cctx, http.MethodGet, urlStr, nil)
		if err != nil {
			cancel()
			return "", err
		}
		req.Header.Set("User-Agent", "OmniPulse-Agent/1.0")
		if tok := strings.TrimSpace(os.Getenv("GITHUB_TOKEN")); tok != "" && strings.Contains(urlStr, "github.com") {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		resp, err := client.Do(req)
		if err != nil {
			cancel()
			lastErr = err
			continue
		}
		if resp.StatusCode != http.StatusOK {
			_ = resp.Body.Close()
			cancel()
			lastErr = fmt.Errorf("GitHub HTTP %d", resp.StatusCode)
			if resp.StatusCode == http.StatusNotFound {
				return "", lastErr
			}
			continue
		}
		archiveBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, singboxMaxArchiveBytes+1))
		_ = resp.Body.Close()
		cancel()
		if readErr != nil {
			lastErr = readErr
			continue
		}
		if int64(len(archiveBytes)) > singboxMaxArchiveBytes {
			return "", errors.New("sing-box 发行包超过允许大小上限")
		}
		if expectedSHA != "" {
			got := sha256.Sum256(archiveBytes)
			if !strings.EqualFold(hex.EncodeToString(got[:]), expectedSHA) {
				return "", fmt.Errorf("%s SHA256 校验失败（期望 %s，实际 %x）", archiveName, expectedSHA, got[:])
			}
		}
		if extErr := extractSingBoxTarGz(bytes.NewReader(archiveBytes), dstPath); extErr != nil {
			lastErr = extErr
			continue
		}
		return fileSHA256Hex(dstPath)
	}
	return "", lastErr
}

// ensureSingBoxBinary resolves sing-box by preferring Master /dl/ (with SHA256 pinning)
// and automatically falling back to official SagerNet/sing-box GitHub Releases on Linux amd64/arm64
// when Master does not bundle sing-box yet (matching EasyTier and Caddy resilience).
func (m *Manager) ensureSingBoxBinary(ctx context.Context) (binfetch.Result, error) {
	return m.ensureSingBoxBinaryForce(ctx, false)
}

func (m *Manager) ensureSingBoxBinaryForce(ctx context.Context, forceDownload bool) (binfetch.Result, error) {
	m.mu.Lock()
	baseURL := m.masterBaseURL
	certPin := m.certSHA256
	insecure := m.insecureTLS
	dataDir := m.dataDir
	m.mu.Unlock()

	binDir := filepath.Join(dataDir, "bin")
	res, err := binfetch.EnsureBinary(ctx, binfetch.Options{
		MasterBaseURL:      baseURL,
		CertSHA256:         certPin,
		InsecureSkipVerify: insecure,
		BinDir:             binDir,
		RemoteName:         binfetch.PlatformRemoteName("sing-box"),
		LocalName:          "sing-box",
		MaxSizeBytes:       singboxMaxBinaryBytes,
	})
	if err == nil && res.Path != "" && (!forceDownload || res.Updated) {
		return res, nil
	}

	if runtime.GOOS == "linux" && (runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64") {
		singboxDownloadMu.Lock()
		defer singboxDownloadMu.Unlock()

		dst := filepath.Join(binDir, "sing-box")
		if !forceDownload {
			if st, sErr := os.Stat(dst); sErr == nil && !st.IsDir() && st.Size() > 0 {
				sha, _ := fileSHA256Hex(dst)
				return binfetch.Result{Path: dst, Updated: false, SHA256: sha}, nil
			}
		}

		targetVer := DefaultSingBoxVersion
		if forceDownload {
			if rel, rErr := FetchLatestSingBoxRelease(ctx); rErr == nil && rel.Version != "" {
				targetVer = rel.Version
			}
		}
		if sha, dlErr := DownloadOfficialSingBox(ctx, targetVer, runtime.GOARCH, dst); dlErr == nil {
			if m.logger != nil {
				m.logger.Info("downloaded official sing-box fallback from GitHub",
					"version", targetVer,
					"arch", runtime.GOARCH,
					"path", dst,
				)
			}
			return binfetch.Result{Path: dst, Updated: true, SHA256: sha}, nil
		} else {
			if err == nil && res.Path != "" {
				return res, nil
			}
			return binfetch.Result{}, fmt.Errorf("未找到 sing-box 且从 GitHub 官方自动下载失败: %w（中枢原因: %v）", dlErr, err)
		}
	}

	return binfetch.Result{}, err
}

func downloadOfficialSingBox(ctx context.Context, dstPath, arch string) error {
	_, err := DownloadOfficialSingBox(ctx, singboxFallbackVersion, arch, dstPath)
	return err
}

func extractSingBoxTarGz(r io.Reader, dstPath string) error {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return fmt.Errorf("open sing-box gzip: %w", err)
	}
	defer func() { _ = gz.Close() }()

	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("read sing-box tar: %w", err)
		}
		if hdr.Typeflag != tar.TypeReg || filepath.Base(hdr.Name) != "sing-box" {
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
		n, copyErr := io.Copy(f, io.LimitReader(tr, singboxMaxBinaryBytes+1))
		closeErr := f.Close()
		if copyErr != nil {
			_ = os.Remove(tmp)
			return copyErr
		}
		if closeErr != nil {
			_ = os.Remove(tmp)
			return closeErr
		}
		if n <= 0 {
			_ = os.Remove(tmp)
			return errors.New("extracted sing-box binary is empty")
		}
		if n > singboxMaxBinaryBytes {
			_ = os.Remove(tmp)
			return errors.New("sing-box binary exceeds max allowed size")
		}
		_ = os.Chmod(tmp, 0755)
		if err := os.Rename(tmp, dstPath); err != nil {
			_ = os.Remove(tmp)
			return err
		}
		return nil
	}
	return errors.New("tarball missing sing-box binary")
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
