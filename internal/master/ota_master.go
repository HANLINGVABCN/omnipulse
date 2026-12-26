package master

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
	"strconv"
	"strings"
	"time"
)

const (
	defaultMasterRepo    = "HANLINGVABCN/omnipulse"
	masterReleaseTTL     = 10 * time.Minute
	maxMasterBinaryBytes = 120 << 20
)

// Overridable in tests.
var (
	githubAPIBaseURL = "https://api.github.com"
	githubWebBaseURL = "https://github.com"
)

var safeReleaseTagRe = regexp.MustCompile(`^[vV]?[0-9]+\.[0-9]+\.[0-9]+([.-][a-zA-Z0-9]+)*$`)

type masterReleaseInfo struct {
	LatestTag     string
	LatestVersion string
	ReleaseURL    string
	CheckedAt     time.Time
	Err           string
}

func masterGitHubRepo() string {
	if r := strings.TrimSpace(os.Getenv("OMNIPULSE_REPO")); r != "" && strings.Count(r, "/") == 1 {
		return r
	}
	return defaultMasterRepo
}

// normalizeSemver extracts numeric major.minor.patch from strings like "v1.0.3" or "1.0.1-8c6723b".
func normalizeSemver(raw string) ([3]int, bool) {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(strings.TrimPrefix(s, "v"), "V")
	if idx := strings.IndexAny(s, "-+"); idx >= 0 {
		s = s[:idx]
	}
	parts := strings.Split(s, ".")
	if len(parts) < 2 || len(parts) > 3 {
		return [3]int{}, false
	}
	var out [3]int
	for i := 0; i < len(parts); i++ {
		n, err := strconv.Atoi(parts[i])
		if err != nil || n < 0 {
			return [3]int{}, false
		}
		out[i] = n
	}
	return out, true
}

// compareSemver returns -1 if a < b, 0 if equal (or incomparable), +1 if a > b.
func compareSemver(a, b string) int {
	va, okA := normalizeSemver(a)
	vb, okB := normalizeSemver(b)
	if !okA || !okB {
		return 0
	}
	for i := 0; i < 3; i++ {
		if va[i] < vb[i] {
			return -1
		}
		if va[i] > vb[i] {
			return 1
		}
	}
	return 0
}

func (s *Server) checkMasterRemoteRelease(ctx context.Context, force bool) masterReleaseInfo {
	s.masterOTAMu.Lock()
	cached := s.masterOTACache
	if !force && !cached.CheckedAt.IsZero() && time.Since(cached.CheckedAt) < masterReleaseTTL {
		s.masterOTAMu.Unlock()
		return cached
	}
	s.masterOTAMu.Unlock()

	timeout := 6 * time.Second
	if force {
		timeout = 12 * time.Second
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	repo := masterGitHubRepo()
	apiURL := strings.TrimRight(githubAPIBaseURL, "/") + "/repos/" + repo + "/releases/latest"
	info := masterReleaseInfo{CheckedAt: time.Now().UTC()}

	req, err := http.NewRequestWithContext(cctx, http.MethodGet, apiURL, nil)
	if err != nil {
		info.Err = err.Error()
		s.storeMasterOTACache(info)
		return info
	}
	req.Header.Set("User-Agent", "OmniPulse-Master/1.0")
	req.Header.Set("Accept", "application/vnd.github+json")
	if tok := strings.TrimSpace(os.Getenv("GITHUB_TOKEN")); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}

	resp, err := (&http.Client{Timeout: timeout}).Do(req)
	if err != nil {
		info.Err = "连接 GitHub 失败: " + err.Error()
		s.storeMasterOTACache(info)
		return info
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		info.Err = fmt.Sprintf("GitHub API 返回 HTTP %d", resp.StatusCode)
		s.storeMasterOTACache(info)
		return info
	}

	var payload struct {
		TagName string `json:"tag_name"`
		HTMLURL string `json:"html_url"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 256<<10)).Decode(&payload); err != nil {
		info.Err = "解析 GitHub Release 失败: " + err.Error()
		s.storeMasterOTACache(info)
		return info
	}
	tag := strings.TrimSpace(payload.TagName)
	if tag == "" {
		info.Err = "未检测到已发布的 Release 版本"
		s.storeMasterOTACache(info)
		return info
	}
	info.LatestTag = tag
	info.LatestVersion = strings.TrimPrefix(strings.TrimPrefix(tag, "v"), "V")
	info.ReleaseURL = strings.TrimSpace(payload.HTMLURL)
	if info.ReleaseURL == "" {
		info.ReleaseURL = strings.TrimRight(githubWebBaseURL, "/") + "/" + repo + "/releases/tag/" + tag
	}
	s.storeMasterOTACache(info)
	return info
}

func (s *Server) storeMasterOTACache(info masterReleaseInfo) {
	s.masterOTAMu.Lock()
	s.masterOTACache = info
	s.masterOTAMu.Unlock()
}

func parseChecksumsMap(raw []byte) map[string]string {
	out := make(map[string]string)
	for _, line := range strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 2 {
			continue
		}
		name := filepath.Base(strings.TrimPrefix(fields[1], "*"))
		if name != "" {
			out[name] = strings.ToLower(fields[0])
		}
	}
	return out
}

// mergeChecksumsFile writes incoming checksum entries first and preserves any existing
// entries in dstPath whose filenames are not in incoming (such as caddy-* or easytier-*).
func mergeChecksumsFile(dstPath string, incoming []byte) error {
	seen := make(map[string]bool)
	var lines []string
	appendLines := func(raw []byte) {
		for _, line := range strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
			tr := strings.TrimSpace(line)
			if tr == "" {
				continue
			}
			fields := strings.Fields(tr)
			if len(fields) < 2 {
				continue
			}
			name := filepath.Base(strings.TrimPrefix(fields[1], "*"))
			if name == "" || seen[name] {
				continue
			}
			seen[name] = true
			lines = append(lines, fields[0]+"  "+name)
		}
	}
	appendLines(incoming)
	if existing, err := os.ReadFile(dstPath); err == nil {
		appendLines(existing)
	}
	if err := os.MkdirAll(filepath.Dir(dstPath), 0755); err != nil {
		return err
	}
	tmp := dstPath + ".new"
	data := strings.Join(lines, "\n") + "\n"
	if err := os.WriteFile(tmp, []byte(data), 0644); err != nil {
		return err
	}
	return os.Rename(tmp, dstPath)
}

func downloadGitHubAsset(ctx context.Context, urlStr string, maxBytes int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, urlStr, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "OmniPulse-Master/1.0")
	if tok := strings.TrimSpace(os.Getenv("GITHUB_TOKEN")); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := (&http.Client{Timeout: 180 * time.Second}).Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("下载失败 HTTP %d (%s)", resp.StatusCode, urlStr)
	}
	var buf bytes.Buffer
	if _, err := io.Copy(&buf, io.LimitReader(resp.Body, maxBytes+1)); err != nil {
		return nil, err
	}
	if int64(buf.Len()) > maxBytes {
		return nil, errors.New("下载文件超过允许大小上限")
	}
	if buf.Len() == 0 {
		return nil, errors.New("下载文件内容为空")
	}
	return buf.Bytes(), nil
}

func writeExecutableAtomic(dstPath string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(dstPath), 0755); err != nil {
		return err
	}
	tmp := dstPath + ".upgrade.tmp"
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

func (s *Server) isMasterUpgrading() bool {
	s.masterOTAMu.Lock()
	defer s.masterOTAMu.Unlock()
	return s.masterUpgrading
}

func (s *Server) handleOTAMasterUpgrade(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if runtime.GOOS != "linux" || (runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64") {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "在线升级仅支持 Linux amd64 / arm64 中枢"})
		return
	}
	var req struct {
		Tag string `json:"tag"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 4<<10)).Decode(&req)

	s.masterOTAMu.Lock()
	if s.masterUpgrading {
		s.masterOTAMu.Unlock()
		writeJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": "中枢升级正在进行中，请稍候"})
		return
	}
	s.masterUpgrading = true
	s.masterOTAMu.Unlock()

	clearFlag := true
	defer func() {
		if clearFlag {
			s.masterOTAMu.Lock()
			s.masterUpgrading = false
			s.masterOTAMu.Unlock()
		}
	}()

	tag := strings.TrimSpace(req.Tag)
	if tag == "" {
		info := s.checkMasterRemoteRelease(r.Context(), true)
		if info.Err != "" || info.LatestTag == "" {
			errMsg := info.Err
			if errMsg == "" {
				errMsg = "未获取到最新 Release 标签"
			}
			writeJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": errMsg})
			return
		}
		tag = info.LatestTag
	}
	if !safeReleaseTagRe.MatchString(tag) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "无效的版本标签格式"})
		return
	}
	if !strings.HasPrefix(tag, "v") && !strings.HasPrefix(tag, "V") {
		tag = "v" + tag
	}

	dlCtx, cancel := context.WithTimeout(r.Context(), 240*time.Second)
	defer cancel()

	repo := masterGitHubRepo()
	dlBase := strings.TrimRight(githubWebBaseURL, "/") + "/" + repo + "/releases/download/" + tag

	checksumRaw, err := downloadGitHubAsset(dlCtx, dlBase+"/checksums.sha256", 256<<10)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": "下载 checksums.sha256 失败: " + err.Error()})
		return
	}
	sums := parseChecksumsMap(checksumRaw)

	downloadVerified := func(name string) ([]byte, error) {
		expected, ok := sums[name]
		if !ok || expected == "" {
			return nil, fmt.Errorf("checksums.sha256 中缺少 %s", name)
		}
		data, dErr := downloadGitHubAsset(dlCtx, dlBase+"/"+name, maxMasterBinaryBytes)
		if dErr != nil {
			return nil, dErr
		}
		got := sha256.Sum256(data)
		if !strings.EqualFold(hex.EncodeToString(got[:]), expected) {
			return nil, fmt.Errorf("%s SHA256 校验不匹配", name)
		}
		return data, nil
	}

	amd64Bin, err := downloadVerified("omnipulse-linux-amd64")
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	arm64Bin, err := downloadVerified("omnipulse-linux-arm64")
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": err.Error()})
		return
	}

	spName := "shellpilot-linux-" + runtime.GOARCH
	var spBin []byte
	if _, hasSP := sums[spName]; hasSP {
		if data, spErr := downloadVerified(spName); spErr == nil {
			spBin = data
		} else if s.logger != nil {
			s.logger.Warn("optional shellpilot upgrade download failed, keeping existing binary", "file", spName, "error", spErr)
		}
	}

	// Best-effort download of optional multi-platform agent binaries (macOS / Android Termux)
	optionalAgents := make(map[string][]byte)
	for _, optName := range []string{"omnipulse-darwin-amd64", "omnipulse-darwin-arm64", "omnipulse-android-arm64"} {
		if _, hasOpt := sums[optName]; hasOpt {
			if data, optErr := downloadVerified(optName); optErr == nil {
				optionalAgents[optName] = data
			} else if s.logger != nil {
				s.logger.Warn("optional multi-platform agent download failed, skipping", "file", optName, "error", optErr)
			}
		}
	}

	relDir := s.cfg.ReleasesDir
	if strings.TrimSpace(relDir) == "" {
		relDir = "./dist"
	}
	if err := writeExecutableAtomic(filepath.Join(relDir, "omnipulse-linux-amd64"), amd64Bin); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "写入 amd64 分发包失败: " + err.Error()})
		return
	}
	if err := writeExecutableAtomic(filepath.Join(relDir, "omnipulse-linux-arm64"), arm64Bin); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "写入 arm64 分发包失败: " + err.Error()})
		return
	}
	for optName, optData := range optionalAgents {
		if err := writeExecutableAtomic(filepath.Join(relDir, optName), optData); err != nil && s.logger != nil {
			s.logger.Warn("write optional agent binary failed", "file", optName, "error", err)
		}
	}
	if len(spBin) > 0 {
		if err := writeExecutableAtomic(filepath.Join(relDir, spName), spBin); err != nil && s.logger != nil {
			s.logger.Warn("write upgraded shellpilot binary failed", "file", spName, "error", err)
		}
	}
	if err := mergeChecksumsFile(filepath.Join(relDir, "checksums.sha256"), checksumRaw); err != nil && s.logger != nil {
		s.logger.Warn("merge checksums.sha256 failed", "error", err)
	}

	exePath, err := os.Executable()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "定位当前中枢二进制路径失败: " + err.Error()})
		return
	}
	if resolved, rErr := filepath.EvalSymlinks(exePath); rErr == nil {
		exePath = resolved
	}
	selfBin := amd64Bin
	if runtime.GOARCH == "arm64" {
		selfBin = arm64Bin
	}
	if err := writeExecutableAtomic(exePath, selfBin); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "替换中枢可执行文件失败: " + err.Error()})
		return
	}

	s.storeMasterOTACache(masterReleaseInfo{})
	clearFlag = false

	targetVer := strings.TrimPrefix(strings.TrimPrefix(tag, "v"), "V")
	if s.logger != nil {
		s.logger.Info("master self-upgrade binaries installed, scheduling restart", "tag", tag, "exe", exePath)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":             true,
		"target_tag":     tag,
		"target_version": targetVer,
		"restarting":     true,
	})
	if fl, ok := w.(http.Flusher); ok {
		fl.Flush()
	}

	go func() {
		time.Sleep(700 * time.Millisecond)
		if err := exec.Command("systemctl", "restart", "--no-block", "omnipulse-master").Run(); err == nil {
			return
		}
		// Fallback for non-systemd supervisors or Restart=on-failure
		os.Exit(1)
	}()
}
