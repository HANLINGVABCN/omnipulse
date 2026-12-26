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
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/binfetch"
)

const (
	DefaultTsubasaVersion   = "312.25"
	tsubasaMaxBinaryBytes   = 80 << 20
	tsubasaMaxArchiveBytes  = 100 << 20
	defaultTsubasaRepo      = "AFK-in-RL/tsubasa"
)

// Overridable in unit tests to point at an httptest server.
var (
	tsubasaGitHubAPIBase = "https://api.github.com"
	tsubasaReleaseBase   = "https://github.com/AFK-in-RL/tsubasa/releases/download"
)

var tsubasaDownloadMu sync.Mutex

// TsubasaReleaseInfo describes the latest upstream release of AFK-in-RL/tsubasa.
type TsubasaReleaseInfo struct {
	Tag        string `json:"tag"`
	Version    string `json:"version"`
	ReleaseURL string `json:"release_url"`
	Published  string `json:"published_at,omitempty"`
}

// FetchLatestTsubasaRelease queries GitHub Releases for AFK-in-RL/tsubasa.
func FetchLatestTsubasaRelease(ctx context.Context) (TsubasaReleaseInfo, error) {
	cctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	urlStr := strings.TrimRight(tsubasaGitHubAPIBase, "/") + "/repos/" + defaultTsubasaRepo + "/releases/latest"
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, urlStr, nil)
	if err != nil {
		return TsubasaReleaseInfo{}, err
	}
	req.Header.Set("User-Agent", "OmniPulse-Master/1.0")
	req.Header.Set("Accept", "application/vnd.github+json")
	if tok := strings.TrimSpace(os.Getenv("GITHUB_TOKEN")); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := (&http.Client{Timeout: 12 * time.Second}).Do(req)
	if err != nil {
		return TsubasaReleaseInfo{}, fmt.Errorf("连接 GitHub 获取 Tsubasa 版本失败: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return TsubasaReleaseInfo{}, fmt.Errorf("GitHub API 返回 HTTP %d", resp.StatusCode)
	}
	var payload struct {
		TagName     string `json:"tag_name"`
		HTMLURL     string `json:"html_url"`
		PublishedAt string `json:"published_at"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 256<<10)).Decode(&payload); err != nil {
		return TsubasaReleaseInfo{}, err
	}
	tag := strings.TrimSpace(payload.TagName)
	if tag == "" {
		return TsubasaReleaseInfo{}, errors.New("未解析到 Tsubasa Release 标签")
	}
	ver := strings.TrimPrefix(strings.TrimPrefix(tag, "v"), "V")
	return TsubasaReleaseInfo{
		Tag:        tag,
		Version:    ver,
		ReleaseURL: strings.TrimSpace(payload.HTMLURL),
		Published:  strings.TrimSpace(payload.PublishedAt),
	}, nil
}

// DownloadOfficialTsubasa downloads `tsubasa-<ver>-linux-<arch>.tar.gz` and verifies its SHA256
// strictly against upstream `SHA256SUMS-<ver>` before extracting `tsubasa-tun` to dstPath.
func DownloadOfficialTsubasa(ctx context.Context, version, arch, dstPath string) (string, error) {
	if arch != "amd64" && arch != "arm64" {
		return "", fmt.Errorf("unsupported arch for tsubasa-tun: %s", arch)
	}
	ver := strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(version), "v"), "V")
	if ver == "" {
		ver = DefaultTsubasaVersion
	}
	tag := "v" + ver
	archiveName := fmt.Sprintf("tsubasa-%s-linux-%s.tar.gz", ver, arch)
	sumsURL := fmt.Sprintf("%s/%s/SHA256SUMS-%s", strings.TrimRight(tsubasaReleaseBase, "/"), tag, ver)
	archiveURL := fmt.Sprintf("%s/%s/%s", strings.TrimRight(tsubasaReleaseBase, "/"), tag, archiveName)

	client := &http.Client{Timeout: 180 * time.Second}
	doGet := func(u string, limit int64) ([]byte, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", "OmniPulse/1.0")
		if tok := strings.TrimSpace(os.Getenv("GITHUB_TOKEN")); tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("HTTP %d (%s)", resp.StatusCode, u)
		}
		var buf bytes.Buffer
		if _, err := io.Copy(&buf, io.LimitReader(resp.Body, limit+1)); err != nil {
			return nil, err
		}
		if int64(buf.Len()) > limit {
			return nil, errors.New("下载文件超过允许上限")
		}
		return buf.Bytes(), nil
	}

	sumsRaw, err := doGet(sumsURL, 256<<10)
	if err != nil {
		return "", fmt.Errorf("下载 Tsubasa SHA256SUMS-%s 失败: %w", ver, err)
	}
	expectedTarSHA := parseNamedSHA256(sumsRaw, archiveName)
	if expectedTarSHA == "" {
		return "", fmt.Errorf("SHA256SUMS-%s 中未找到 %s 校验项", ver, archiveName)
	}

	archiveBytes, err := doGet(archiveURL, tsubasaMaxArchiveBytes)
	if err != nil {
		return "", fmt.Errorf("下载 %s 失败: %w", archiveName, err)
	}
	gotTarSHA := sha256.Sum256(archiveBytes)
	if !strings.EqualFold(hex.EncodeToString(gotTarSHA[:]), expectedTarSHA) {
		return "", fmt.Errorf("%s SHA256 校验失败（期望 %s，实际 %x）", archiveName, expectedTarSHA, gotTarSHA[:])
	}

	if err := extractTsubasaTarGz(bytes.NewReader(archiveBytes), dstPath); err != nil {
		return "", err
	}
	return fileSHA256Hex(dstPath)
}

func parseNamedSHA256(raw []byte, target string) string {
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

func extractTsubasaTarGz(r io.Reader, dstPath string) error {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return fmt.Errorf("open tsubasa gzip: %w", err)
	}
	defer func() { _ = gz.Close() }()

	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("read tsubasa tar: %w", err)
		}
		if hdr.Typeflag != tar.TypeReg || filepath.Base(hdr.Name) != "tsubasa-tun" {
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
		n, copyErr := io.Copy(f, io.LimitReader(tr, tsubasaMaxBinaryBytes+1))
		closeErr := f.Close()
		if copyErr != nil {
			_ = os.Remove(tmp)
			return copyErr
		}
		if closeErr != nil {
			_ = os.Remove(tmp)
			return closeErr
		}
		if n <= 0 || n > tsubasaMaxBinaryBytes {
			_ = os.Remove(tmp)
			return errors.New("extracted tsubasa-tun binary size invalid")
		}
		_ = os.Chmod(tmp, 0755)
		if err := os.Rename(tmp, dstPath); err != nil {
			_ = os.Remove(tmp)
			return err
		}
		return nil
	}
	return errors.New("tarball missing tsubasa-tun binary")
}

// ensureTsubasaBinary resolves tsubasa-tun by preferring Master /dl/tsubasa-tun-linux-<arch>
// (with SHA256 verification), and falling back to official AFK-in-RL/tsubasa GitHub Releases.
func (t *TsubasaSidecar) ensureTsubasaBinary(ctx context.Context, forceDownload bool) (binfetch.Result, error) {
	t.mu.Lock()
	baseURL := t.masterBaseURL
	certPin := t.certSHA256
	insecure := t.insecureTLS
	dataDir := t.dataDir
	t.mu.Unlock()

	binDir := filepath.Join(dataDir, "bin")
	res, err := binfetch.EnsureBinary(ctx, binfetch.Options{
		MasterBaseURL:      baseURL,
		CertSHA256:         certPin,
		InsecureSkipVerify: insecure,
		BinDir:             binDir,
		RemoteName:         binfetch.PlatformRemoteName("tsubasa-tun"),
		LocalName:          "tsubasa-tun",
		MaxSizeBytes:       tsubasaMaxBinaryBytes,
	})
	if err == nil && res.Path != "" && (!forceDownload || res.Updated) {
		return res, nil
	}

	if runtime.GOOS == "linux" && (runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64") {
		tsubasaDownloadMu.Lock()
		defer tsubasaDownloadMu.Unlock()

		dst := filepath.Join(binDir, "tsubasa-tun")
		if !forceDownload {
			if st, sErr := os.Stat(dst); sErr == nil && !st.IsDir() && st.Size() > 0 {
				sha, _ := fileSHA256Hex(dst)
				return binfetch.Result{Path: dst, Updated: false, SHA256: sha}, nil
			}
		}

		targetVer := DefaultTsubasaVersion
		if forceDownload {
			if rel, rErr := FetchLatestTsubasaRelease(ctx); rErr == nil && rel.Version != "" {
				targetVer = rel.Version
			}
		}
		sha, dlErr := DownloadOfficialTsubasa(ctx, targetVer, runtime.GOARCH, dst)
		if dlErr == nil {
			if t.logger != nil {
				t.logger.Info("downloaded verified tsubasa-tun from GitHub",
					"version", targetVer, "arch", runtime.GOARCH, "path", dst)
			}
			return binfetch.Result{Path: dst, Updated: true, SHA256: sha}, nil
		}
		if err == nil && res.Path != "" {
			return res, nil
		}
		return binfetch.Result{}, fmt.Errorf("未找到 tsubasa-tun 且从 GitHub 自动下载校验失败: %w（中枢原因: %v）", dlErr, err)
	}

	return binfetch.Result{}, err
}
