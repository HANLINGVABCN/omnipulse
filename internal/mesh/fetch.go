package mesh

import (
	"bytes"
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
	DefaultEasyTierVersion  = "2.7.2"
	easytierFallbackVersion = DefaultEasyTierVersion
	defaultEasyTierRepo     = "EasyTier/EasyTier"
	easytierMaxZipBytes     = 140 << 20
)

// Overridable in unit tests.
var (
	easytierGitHubAPIBase = "https://api.github.com"
	easytierReleaseBase   = "https://github.com/EasyTier/EasyTier/releases/download"
)

var (
	easytierVerRe      = regexp.MustCompile(`(?:easytier(?:-core|-cli)?\s+)?v?([0-9]+\.[0-9]+\.[0-9]+(?:[-+][a-zA-Z0-9.]+)?)`)
	easytierProbeMu    sync.Mutex
	easytierProbeCache = make(map[string]easytierProbeEntry)
)

type easytierProbeEntry struct {
	mtime int64
	size  int64
	info  EasyTierBinaryInfo
}

// EasyTierReleaseInfo describes the latest stable upstream EasyTier release.
type EasyTierReleaseInfo struct {
	Tag        string `json:"tag"`
	Version    string `json:"version"`
	ReleaseURL string `json:"release_url"`
	Published  string `json:"published_at,omitempty"`
}

// EasyTierBinaryInfo holds parsed metadata from `easytier-core --version`.
type EasyTierBinaryInfo struct {
	Path      string `json:"path,omitempty"`
	Version   string `json:"version,omitempty"`
	RawOutput string `json:"raw_output,omitempty"`
}

// ParseEasyTierVersion extracts the semver core version (without trailing git hash) from `--version` output.
func ParseEasyTierVersion(out string) EasyTierBinaryInfo {
	s := strings.TrimSpace(out)
	info := EasyTierBinaryInfo{RawOutput: s}
	if m := easytierVerRe.FindStringSubmatch(s); len(m) == 2 {
		ver := m[1]
		// Strip trailing commit suffix such as "2.7.2-abcdef01~" while keeping base semver clean.
		if idx := strings.IndexByte(ver, '-'); idx > 0 {
			ver = ver[:idx]
		}
		info.Version = ver
	}
	return info
}

// ProbeEasyTierBinary locates easytier-core in binDir (or PATH) and parses its `--version` output with caching.
func ProbeEasyTierBinary(binDir string) (EasyTierBinaryInfo, bool) {
	var cand string
	if strings.TrimSpace(binDir) != "" {
		p := filepath.Join(binDir, "easytier-core")
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			cand = p
		}
	}
	if cand == "" {
		if p, err := exec.LookPath("easytier-core"); err == nil {
			cand = p
		}
	}
	if cand == "" {
		return EasyTierBinaryInfo{}, false
	}
	return ProbeEasyTierBinaryPath(cand)
}

// ProbeEasyTierBinaryPath probes an explicit easytier-core binary path with mtime/size caching.
func ProbeEasyTierBinaryPath(cand string) (EasyTierBinaryInfo, bool) {
	st, err := os.Stat(cand)
	if err != nil || st.IsDir() {
		return EasyTierBinaryInfo{}, false
	}
	mtime := st.ModTime().UnixNano()
	size := st.Size()

	easytierProbeMu.Lock()
	if ent, ok := easytierProbeCache[cand]; ok && ent.mtime == mtime && ent.size == size {
		easytierProbeMu.Unlock()
		return ent.info, true
	}
	easytierProbeMu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, cand, "--version").CombinedOutput()
	info := ParseEasyTierVersion(string(out))
	info.Path = cand
	if err != nil && info.Version == "" {
		return info, true
	}
	easytierProbeMu.Lock()
	easytierProbeCache[cand] = easytierProbeEntry{mtime: mtime, size: size, info: info}
	easytierProbeMu.Unlock()
	return info, true
}

// FetchLatestEasyTierRelease queries GitHub Releases for the latest stable EasyTier/EasyTier release.
func FetchLatestEasyTierRelease(ctx context.Context) (EasyTierReleaseInfo, error) {
	cctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	urlStr := strings.TrimRight(easytierGitHubAPIBase, "/") + "/repos/" + defaultEasyTierRepo + "/releases/latest"
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, urlStr, nil)
	if err != nil {
		return EasyTierReleaseInfo{}, err
	}
	req.Header.Set("User-Agent", "OmniPulse/1.0")
	req.Header.Set("Accept", "application/vnd.github+json")
	if tok := strings.TrimSpace(os.Getenv("GITHUB_TOKEN")); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := (&http.Client{Timeout: 12 * time.Second}).Do(req)
	if err != nil {
		return EasyTierReleaseInfo{}, fmt.Errorf("连接 GitHub 获取 EasyTier 版本失败: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return EasyTierReleaseInfo{}, fmt.Errorf("GitHub API 返回 HTTP %d", resp.StatusCode)
	}
	var payload struct {
		TagName     string `json:"tag_name"`
		HTMLURL     string `json:"html_url"`
		PublishedAt string `json:"published_at"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 256<<10)).Decode(&payload); err != nil {
		return EasyTierReleaseInfo{}, err
	}
	tag := strings.TrimSpace(payload.TagName)
	if tag == "" {
		return EasyTierReleaseInfo{}, errors.New("未解析到 EasyTier Release 标签")
	}
	ver := strings.TrimPrefix(strings.TrimPrefix(tag, "v"), "V")
	return EasyTierReleaseInfo{
		Tag:        tag,
		Version:    ver,
		ReleaseURL: strings.TrimSpace(payload.HTMLURL),
		Published:  strings.TrimSpace(payload.PublishedAt),
	}, nil
}

// DownloadOfficialEasyTierVersion downloads easytier-linux-<arch>-v<ver>.zip, verifies its SHA256
// strictly against upstream SHA256SUMS, and extracts both easytier-core and easytier-cli into binDir.
func DownloadOfficialEasyTierVersion(ctx context.Context, version, goarch, binDir string) (corePath, cliPath string, err error) {
	arch, ok := easyTierLinuxArch(goarch)
	if !ok {
		return "", "", fmt.Errorf("unsupported arch for official EasyTier download: %s", goarch)
	}
	ver := strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(version), "v"), "V")
	if ver == "" {
		ver = DefaultEasyTierVersion
	}
	tag := "v" + ver
	zipName := fmt.Sprintf("easytier-linux-%s-%s.zip", arch, tag)
	base := strings.TrimRight(easytierReleaseBase, "/")
	sumsURL := fmt.Sprintf("%s/%s/SHA256SUMS", base, tag)
	zipURL := fmt.Sprintf("%s/%s/%s", base, tag, zipName)

	client := &http.Client{Timeout: 180 * time.Second}
	doGet := func(u string, limit int64) ([]byte, error) {
		cctx, cancel := context.WithTimeout(ctx, 180*time.Second)
		defer cancel()
		req, rErr := http.NewRequestWithContext(cctx, http.MethodGet, u, nil)
		if rErr != nil {
			return nil, rErr
		}
		req.Header.Set("User-Agent", "OmniPulse/1.0")
		if tok := strings.TrimSpace(os.Getenv("GITHUB_TOKEN")); tok != "" && strings.Contains(u, "github.com") {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		resp, dErr := client.Do(req)
		if dErr != nil {
			return nil, dErr
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("GitHub HTTP %d (%s)", resp.StatusCode, filepath.Base(u))
		}
		var buf bytes.Buffer
		if _, cErr := io.Copy(&buf, io.LimitReader(resp.Body, limit+1)); cErr != nil {
			return nil, cErr
		}
		if int64(buf.Len()) > limit {
			return nil, errors.New("easytier 下载文件超过允许上限")
		}
		return buf.Bytes(), nil
	}

	sumsRaw, err := doGet(sumsURL, 256<<10)
	if err != nil {
		return "", "", fmt.Errorf("下载 EasyTier SHA256SUMS 失败: %w", err)
	}
	expectedZipSHA := parseNamedSHA256Sum(sumsRaw, zipName)
	if expectedZipSHA == "" {
		return "", "", fmt.Errorf("EasyTier SHA256SUMS 中未找到 %s 校验项", zipName)
	}

	raw, err := doGet(zipURL, easytierMaxZipBytes)
	if err != nil {
		return "", "", err
	}
	gotSHA := sha256.Sum256(raw)
	if !strings.EqualFold(hex.EncodeToString(gotSHA[:]), expectedZipSHA) {
		return "", "", fmt.Errorf("%s SHA256 校验失败（期望 %s，实际 %x）", zipName, expectedZipSHA, gotSHA[:])
	}

	return extractEasyTierZip(raw, binDir)
}

// DownloadOfficialEasyTierToDist downloads and verifies EasyTier for goarch into a temp directory
// and installs easytier-core to coreDst and easytier-cli to cliDst, returning their SHA256 hex digests.
func DownloadOfficialEasyTierToDist(ctx context.Context, version, goarch, coreDst, cliDst string) (coreSHA, cliSHA string, err error) {
	tmpDir, err := os.MkdirTemp("", "op-easytier-dl-*")
	if err != nil {
		return "", "", err
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	coreTmp, cliTmp, err := DownloadOfficialEasyTierVersion(ctx, version, goarch, tmpDir)
	if err != nil {
		return "", "", err
	}
	if err := copyFileAtomic(coreTmp, coreDst, 0755); err != nil {
		return "", "", err
	}
	coreSHA, _ = fileSHA256Hex(coreDst)
	if cliTmp != "" && strings.TrimSpace(cliDst) != "" {
		if err := copyFileAtomic(cliTmp, cliDst, 0755); err != nil {
			return coreSHA, "", err
		}
		cliSHA, _ = fileSHA256Hex(cliDst)
	}
	return coreSHA, cliSHA, nil
}

func parseNamedSHA256Sum(raw []byte, target string) string {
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

// UpgradeAndVerify hot-updates easytier-core & easytier-cli (backing up existing binaries to .bak),
// smoke-tests `--version`, restarts the mesh daemon if active, and automatically rolls back to .bak
// if the upgraded binary crashes during the preflight window.
func (m *Manager) UpgradeAndVerify(ctx context.Context) (EasyTierBinaryInfo, error) {
	m.mu.Lock()
	baseURL := m.masterBaseURL
	certPin := m.certSHA256
	insecure := m.insecureTLS
	dataDir := m.dataDir
	cfgCopy := m.cfg
	wasRunning := m.running
	delay := m.preflightDelay
	if delay <= 0 {
		delay = 2200 * time.Millisecond
	}
	m.mu.Unlock()

	binDir := filepath.Join(dataDir, "bin")
	coreDst := filepath.Join(binDir, "easytier-core")
	cliDst := filepath.Join(binDir, "easytier-cli")
	coreBak := coreDst + ".bak"
	cliBak := cliDst + ".bak"

	hadCoreBak := false
	if _, err := os.Stat(coreDst); err == nil {
		if copyFileAtomic(coreDst, coreBak, 0755) == nil {
			hadCoreBak = true
		}
	}
	hadCLIBak := false
	if _, err := os.Stat(cliDst); err == nil {
		if copyFileAtomic(cliDst, cliBak, 0755) == nil {
			hadCLIBak = true
		}
	}

	restoreBak := func() {
		if hadCoreBak {
			_ = copyFileAtomic(coreBak, coreDst, 0755)
		}
		if hadCLIBak {
			_ = copyFileAtomic(cliBak, cliDst, 0755)
		}
	}

	updated := false
	if baseURL != "" {
		if res, err := binfetch.EnsureBinary(ctx, binfetch.Options{
			MasterBaseURL:      baseURL,
			CertSHA256:         certPin,
			InsecureSkipVerify: insecure,
			BinDir:             binDir,
			RemoteName:         binfetch.PlatformRemoteName("easytier"),
			LocalName:          "easytier-core",
		}); err == nil && res.Path != "" && res.Updated {
			updated = true
			_, _ = binfetch.EnsureBinary(ctx, binfetch.Options{
				MasterBaseURL:      baseURL,
				CertSHA256:         certPin,
				InsecureSkipVerify: insecure,
				BinDir:             binDir,
				RemoteName:         binfetch.PlatformRemoteName("easytier-cli"),
				LocalName:          "easytier-cli",
			})
		}
	}

	if !updated && runtime.GOOS == "linux" {
		if _, ok := easyTierLinuxArch(runtime.GOARCH); ok {
			targetVer := DefaultEasyTierVersion
			if rel, rErr := FetchLatestEasyTierRelease(ctx); rErr == nil && rel.Version != "" {
				targetVer = rel.Version
			}
			if _, _, dlErr := DownloadOfficialEasyTierVersion(ctx, targetVer, runtime.GOARCH, binDir); dlErr != nil {
				if !hadCoreBak {
					return EasyTierBinaryInfo{}, fmt.Errorf("升级 EasyTier 失败: %w", dlErr)
				}
				restoreBak()
				return EasyTierBinaryInfo{}, fmt.Errorf("从上游下载校验 EasyTier 失败，已保留原版本: %w", dlErr)
			}
		}
	}

	info, _ := ProbeEasyTierBinaryPath(coreDst)
	if info.Version == "" {
		restoreBak()
		return EasyTierBinaryInfo{}, errors.New("新版本 easytier-core 自检 (--version) 失败，已自动回滚到旧版本")
	}

	if !wasRunning || cfgCopy == nil || !cfgCopy.Enabled {
		return info, nil
	}

	// Force restart with upgraded local binary (pass "" masterBaseURL so Apply doesn't re-fetch)
	cp := *cfgCopy
	m.Stop()
	startErr := m.Apply(ctx, &cp, "")
	if startErr == nil {
		m.mu.Lock()
		doneCh := m.done
		m.mu.Unlock()
		if doneCh != nil {
			select {
			case <-doneCh:
				startErr = errors.New("新版本 easytier-core 启动后立即退出")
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
		if hadCoreBak {
			m.logger.Warn("easytier-core upgrade failed preflight, rolling back to .bak", "error", errDetail)
			restoreBak()
			oldInfo, _ := ProbeEasyTierBinaryPath(coreDst)
			m.Stop()
			// Pass "" masterBaseURL so rollback restarts the restored .bak without re-downloading the broken Master binary!
			_ = m.Apply(ctx, &cp, "")
			return oldInfo, fmt.Errorf("新版本 EasyTier 启动自检失败（%s），已自动回滚至 v%s", errDetail, oldInfo.Version)
		}
		return info, fmt.Errorf("新版本 EasyTier 启动失败: %s", errDetail)
	}
	return info, nil
}

// Rollback restores easytier-core.bak (and easytier-cli.bak if present) and restarts mesh if active.
func (m *Manager) Rollback(ctx context.Context) (EasyTierBinaryInfo, error) {
	m.mu.Lock()
	dataDir := m.dataDir
	cfgCopy := m.cfg
	wasRunning := m.running
	m.mu.Unlock()

	binDir := filepath.Join(dataDir, "bin")
	coreDst := filepath.Join(binDir, "easytier-core")
	cliDst := filepath.Join(binDir, "easytier-cli")
	coreBak := coreDst + ".bak"
	cliBak := cliDst + ".bak"

	if _, err := os.Stat(coreBak); err != nil {
		return EasyTierBinaryInfo{}, errors.New("未找到可回滚的旧版备份文件 (easytier-core.bak)")
	}
	if err := copyFileAtomic(coreBak, coreDst, 0755); err != nil {
		return EasyTierBinaryInfo{}, fmt.Errorf("恢复 easytier-core 备份失败: %w", err)
	}
	if _, err := os.Stat(cliBak); err == nil {
		_ = copyFileAtomic(cliBak, cliDst, 0755)
	}
	info, _ := ProbeEasyTierBinaryPath(coreDst)
	if wasRunning && cfgCopy != nil && cfgCopy.Enabled {
		cp := *cfgCopy
		m.Stop()
		if err := m.Apply(ctx, &cp, ""); err != nil {
			return info, err
		}
	}
	return info, nil
}
