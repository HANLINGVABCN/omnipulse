package sites

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/binfetch"
	"github.com/HANLINGVABCN/omnipulse/internal/procadopt"
	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
)

const (
	DefaultAccessLogPath = "/var/log/omnipulse-sites/access.log"
	caddyFallbackVersion = "2.9.1"
)

var safeCertIDRe = regexp.MustCompile(`[^a-zA-Z0-9_-]+`)

func SafeCertFileBase(siteID string) string {
	s := safeCertIDRe.ReplaceAllString(strings.TrimSpace(siteID), "_")
	if s == "" {
		return "site"
	}
	if len(s) > 96 {
		s = s[:96]
	}
	return s
}

// Manager manages the local Caddy reverse-proxy / static-site engine on an Agent node.
type Manager struct {
	dataDir string
	logger  *slog.Logger

	mu                sync.Mutex
	cmd               *exec.Cmd
	done              chan struct{}
	adoptedPID        int
	adoptedBin        string
	adoptStop         chan struct{}
	running           bool
	caddyBin          string
	caddyVersion      string
	siteCount         int
	httpPort          int
	httpsPort         int
	portConflict      string
	portOccupancy     []protocol.SitePortOccupant
	lastOccupancyScan time.Time
	lastErr           string
	lastHash          string
	rendered          string
	accessLogPath     string

	sitesSnapshot       []protocol.SiteRecord
	customCaddyfileMode bool
	siteHealth          map[string]protocol.SiteRuntimeHealth
	lastHealthScan      time.Time
	healthScanning      bool
	healthGen           uint64
	healthCancel        context.CancelFunc
	onHealthUpdated     func()

	masterBaseURL string
	certSHA256    string
	insecureTLS   bool
}

func (m *Manager) statePath() string {
	return procadopt.StatePath(m.dataDir, "caddy")
}

func (m *Manager) logPath() string {
	return procadopt.LogPath(m.dataDir, "caddy")
}

func (m *Manager) watchAdoptedLocked(pid int, binPath string) {
	if m.adoptStop != nil {
		close(m.adoptStop)
	}
	stopCh := make(chan struct{})
	m.adoptedPID = pid
	m.adoptedBin = binPath
	m.adoptStop = stopCh
	go func() {
		tk := time.NewTicker(2 * time.Second)
		defer tk.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-tk.C:
				if !procadopt.VerifyAlive(pid, binPath) {
					m.mu.Lock()
					if m.adoptedPID == pid {
						m.running = false
						m.adoptedPID = 0
						m.adoptedBin = ""
						m.adoptStop = nil
						if detail := procadopt.ReadLastLogLine(m.logPath()); detail != "" {
							m.lastErr = detail
						} else {
							m.lastErr = "Caddy 进程已退出"
						}
						procadopt.RemoveState(m.statePath())
					}
					m.mu.Unlock()
					return
				}
			}
		}
	}()
}

func NewManager(dataDir string, logger *slog.Logger) *Manager {
	if logger == nil {
		logger = slog.Default()
	}
	return &Manager{
		dataDir:   dataDir,
		logger:    logger,
		httpPort:  80,
		httpsPort: 443,
	}
}

func (m *Manager) SetMasterFetch(baseURL, certSHA256 string, insecureSkipVerify bool) {
	m.mu.Lock()
	m.masterBaseURL = baseURL
	m.certSHA256 = certSHA256
	m.insecureTLS = insecureSkipVerify
	m.mu.Unlock()
}

// SetOnHealthUpdated registers a callback invoked when background site health probing
// finishes with a changed status or reason.
func (m *Manager) SetOnHealthUpdated(fn func()) {
	m.mu.Lock()
	m.onHealthUpdated = fn
	m.mu.Unlock()
}

func (m *Manager) resolveAccessLogPath() string {
	dir := filepath.Dir(DefaultAccessLogPath)
	if err := os.MkdirAll(dir, 0755); err == nil {
		probe := filepath.Join(dir, ".write_test")
		if f, err := os.OpenFile(probe, os.O_CREATE|os.O_WRONLY, 0644); err == nil {
			_ = f.Close()
			_ = os.Remove(probe)
			return DefaultAccessLogPath
		}
	}
	fallbackDir := filepath.Join(m.dataDir, "caddy")
	_ = os.MkdirAll(fallbackDir, 0755)
	return filepath.Join(fallbackDir, "access.log")
}

func (m *Manager) adminSocketPath() string {
	return filepath.Join(m.dataDir, "caddy", "admin.sock")
}

func (m *Manager) certsDir() string {
	return filepath.Join(m.dataDir, "caddy", "certs")
}

// RenderCaddyfile renders a clean, readable Caddyfile for the given SiteAgentConfig.
func RenderCaddyfile(cfg protocol.SiteAgentConfig, dataDir, accessLogPath string) string {
	if cfg.CustomCaddyfileMode && strings.TrimSpace(cfg.CustomCaddyfile) != "" {
		return strings.ReplaceAll(cfg.CustomCaddyfile, "\r\n", "\n")
	}
	httpPort := cfg.HTTPPort
	if httpPort <= 0 || httpPort > 65535 {
		httpPort = 80
	}
	httpsPort := cfg.HTTPSPort
	if httpsPort <= 0 || httpsPort > 65535 {
		httpsPort = 443
	}
	caddyDir := filepath.Join(dataDir, "caddy")
	adminSock := filepath.Join(caddyDir, "admin.sock")
	storageRoot := filepath.Join(caddyDir, "data")

	var sb strings.Builder
	sb.WriteString("# Managed by OmniPulse Sites (Caddy)\n")
	sb.WriteString("{\n")
	if runtime.GOOS == "linux" && dataDir != "" {
		sb.WriteString(fmt.Sprintf("\tadmin unix/%s\n", adminSock))
	} else {
		sb.WriteString("\tadmin 127.0.0.1:2019\n")
	}
	if dataDir != "" {
		sb.WriteString("\tstorage file_system {\n")
		sb.WriteString(fmt.Sprintf("\t\troot %s\n", storageRoot))
		sb.WriteString("\t}\n")
	}
	if httpPort != 80 {
		sb.WriteString(fmt.Sprintf("\thttp_port %d\n", httpPort))
	}
	if httpsPort != 443 {
		sb.WriteString(fmt.Sprintf("\thttps_port %d\n", httpsPort))
	}
	if email := strings.TrimSpace(cfg.ACMEEmail); email != "" && !strings.ContainsAny(email, "\r\n\t{} ") {
		sb.WriteString(fmt.Sprintf("\temail %s\n", email))
	}
	globalExtra := strings.TrimSpace(strings.ReplaceAll(cfg.GlobalDirectives, "\r\n", "\n"))
	if cfg.DisableHTTP3 {
		hasUnnamed := false
		if globalExtra != "" {
			globalExtra, hasUnnamed = applyDisableHTTP3ToGlobal(globalExtra)
		}
		if !hasUnnamed {
			sb.WriteString("\tservers {\n\t\tprotocols h1 h2\n\t}\n")
		}
	}
	if globalExtra != "" {
		for _, ln := range strings.Split(globalExtra, "\n") {
			if strings.TrimSpace(ln) == "" {
				continue
			}
			sb.WriteString("\t" + ln + "\n")
		}
	}
	sb.WriteString("}\n\n")

	for _, site := range cfg.Sites {
		if !site.Enabled {
			continue
		}
		blk := RenderSingleSiteBlock(site, cfg.AutoFail2ban, dataDir, accessLogPath)
		if strings.TrimSpace(blk) != "" {
			if cfg.PassRealIP {
				blk = InjectRealIPHeaderIfNeeded(blk)
			}
			if cfg.DisableHTTP3 {
				blk = InjectClearAltSvcIfNeeded(blk)
			}
			sb.WriteString(blk)
			sb.WriteString("\n")
		}
	}
	return sb.String()
}

// CheckGlobalEngineSettings validates user-supplied global directives structurally (balanced braces, so they
// can never escape the global `{ ... }` block) and rejects explicit conflicts with engine toggles such as
// `protocols ... h3` while "Disable HTTP/3" is enabled. It needs no Caddy binary, so it also works offline.
func CheckGlobalEngineSettings(disableHTTP3 bool, globalDirectives string) error {
	text := strings.ReplaceAll(globalDirectives, "\r\n", "\n")
	if strings.TrimSpace(text) == "" {
		return nil
	}
	depth := 0
	for i, ln := range strings.Split(text, "\n") {
		depth += countBlockBraces(ln)
		if depth < 0 {
			return fmt.Errorf("附加全局指令第 %d 行多出了 `}`，大括号不配对", i+1)
		}
		if disableHTTP3 {
			code, _ := splitCodeAndComment(ln)
			f := strings.Fields(code)
			if len(f) > 0 && f[0] == "protocols" {
				for _, p := range f[1:] {
					if strings.EqualFold(p, "h3") {
						return fmt.Errorf("附加全局指令第 %d 行 `%s` 开启了 h3，与「关闭 HTTP/3」冲突：请删掉 h3，或取消勾选「关闭 HTTP/3」", i+1, strings.TrimSpace(code))
					}
				}
			}
		}
	}
	if depth != 0 {
		return fmt.Errorf("附加全局指令的大括号 `{}` 未闭合")
	}
	return nil
}

// applyDisableHTTP3ToGlobal makes every `servers [addr] { ... }` block in the user's global directives
// HTTP/1.1 + HTTP/2 only: blocks without `protocols` get `protocols h1 h2`, and any `h3` token is stripped
// defensively. It reports whether an unnamed `servers { ... }` block exists (so the caller doesn't emit a duplicate).
func applyDisableHTTP3ToGlobal(text string) (string, bool) {
	lines := strings.Split(text, "\n")
	out := make([]string, 0, len(lines)+4)
	hasUnnamed := false
	for i := 0; i < len(lines); i++ {
		ln := lines[i]
		code, _ := splitCodeAndComment(ln)
		tr := strings.TrimSpace(code)
		f := strings.Fields(strings.TrimSuffix(tr, "{"))
		if len(f) == 0 || f[0] != "servers" || !strings.HasSuffix(tr, "{") {
			out = append(out, ln)
			continue
		}
		if len(f) == 1 {
			hasUnnamed = true
		}
		depth := countBlockBraces(ln)
		if depth <= 0 { // single-line `servers { ... }` — leave untouched
			out = append(out, ln)
			continue
		}
		j := i
		for depth > 0 && j+1 < len(lines) {
			j++
			depth += countBlockBraces(lines[j])
		}
		block := append([]string(nil), lines[i:j+1]...)
		hasProto := false
		for k := 1; k < len(block); k++ {
			c, cm := splitCodeAndComment(block[k])
			bf := strings.Fields(c)
			if len(bf) == 0 || bf[0] != "protocols" {
				continue
			}
			hasProto = true
			kept := make([]string, 0, len(bf))
			for _, p := range bf[1:] {
				if !strings.EqualFold(p, "h3") {
					kept = append(kept, p)
				}
			}
			if len(kept) == 0 {
				kept = []string{"h1", "h2"}
			}
			nl := leadingIndent(block[k]) + "protocols " + strings.Join(kept, " ")
			if cm != "" {
				nl += " " + cm
			}
			block[k] = nl
		}
		out = append(out, block[0])
		if !hasProto {
			out = append(out, leadingIndent(block[0])+"\tprotocols h1 h2")
		}
		out = append(out, block[1:]...)
		i = j
	}
	return strings.Join(out, "\n"), hasUnnamed
}

func (m *Manager) syncCustomCerts(cfg protocol.SiteAgentConfig) error {
	dir := m.certsDir()
	wanted := make(map[string]bool)
	for _, s := range cfg.Sites {
		if !s.Enabled || (!s.UsesFileCert() && !s.CustomBlockMode) {
			continue
		}
		certPEM := strings.TrimSpace(s.CustomCertPEM)
		keyPEM := strings.TrimSpace(s.CustomKeyPEM)
		if certPEM == "" || keyPEM == "" {
			continue
		}
		if err := os.MkdirAll(dir, 0700); err != nil {
			return err
		}
		base := CertFileBaseForSite(s)
		wanted[base+".crt"] = true
		wanted[base+".key"] = true
		if err := os.WriteFile(filepath.Join(dir, base+".crt"), []byte(certPEM+"\n"), 0644); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, base+".key"), []byte(keyPEM+"\n"), 0600); err != nil {
			return err
		}
	}
	// Clean up stale cert files when sites are removed or switched off custom TLS
	if entries, err := os.ReadDir(dir); err == nil {
		for _, ent := range entries {
			if !ent.IsDir() && !wanted[ent.Name()] {
				_ = os.Remove(filepath.Join(dir, ent.Name()))
			}
		}
	}
	return nil
}

func (m *Manager) ensureCaddyBinary(ctx context.Context) (string, string, error) {
	m.mu.Lock()
	baseURL := m.masterBaseURL
	certSHA := m.certSHA256
	insec := m.insecureTLS
	m.mu.Unlock()

	binDir := filepath.Join(m.dataDir, "bin")
	res, err := binfetch.EnsureBinary(ctx, binfetch.Options{
		MasterBaseURL:      baseURL,
		CertSHA256:         certSHA,
		InsecureSkipVerify: insec,
		BinDir:             binDir,
		RemoteName:         binfetch.PlatformRemoteName("caddy"),
		LocalName:          "caddy",
		MaxSizeBytes:       120 << 20,
	})
	if err == nil && res.Path != "" {
		ver := readCaddyVersion(ctx, res.Path)
		return res.Path, ver, nil
	}

	if runtime.GOOS == "linux" && (runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64") {
		dst := filepath.Join(binDir, "caddy")
		if dlErr := downloadOfficialCaddy(ctx, dst); dlErr == nil {
			ver := readCaddyVersion(ctx, dst)
			return dst, ver, nil
		} else {
			return "", "", fmt.Errorf("未找到 Caddy 且自动下载失败: %w（原错误: %v）", dlErr, err)
		}
	}
	return "", "", err
}

func readCaddyVersion(ctx context.Context, bin string) string {
	cctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, bin, "version").Output()
	if err != nil {
		return ""
	}
	fields := strings.Fields(string(out))
	if len(fields) > 0 {
		return fields[0]
	}
	return ""
}

func downloadOfficialCaddy(ctx context.Context, dstPath string) error {
	urlStr := fmt.Sprintf("https://github.com/caddyserver/caddy/releases/download/v%s/caddy_%s_%s_%s.tar.gz",
		caddyFallbackVersion, caddyFallbackVersion, runtime.GOOS, runtime.GOARCH)
	cctx, cancel := context.WithTimeout(ctx, 120*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, urlStr, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "OmniPulse-Agent/1.0")
	resp, err := (&http.Client{Timeout: 120 * time.Second}).Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GitHub HTTP %d", resp.StatusCode)
	}
	gz, err := gzip.NewReader(io.LimitReader(resp.Body, 100<<20))
	if err != nil {
		return err
	}
	defer func() { _ = gz.Close() }()
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if filepath.Base(hdr.Name) == "caddy" && hdr.Typeflag == tar.TypeReg {
			if err := os.MkdirAll(filepath.Dir(dstPath), 0755); err != nil {
				return err
			}
			tmp := dstPath + ".dl.tmp"
			f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0755)
			if err != nil {
				return err
			}
			_, copyErr := io.Copy(f, io.LimitReader(tr, 100<<20))
			_ = f.Close()
			if copyErr != nil {
				_ = os.Remove(tmp)
				return copyErr
			}
			_ = os.Chmod(tmp, 0755)
			return os.Rename(tmp, dstPath)
		}
	}
	return errors.New("tarball missing caddy binary")
}

var ssProcRe = regexp.MustCompile(`users:\(\("([^"]+)",pid=(\d+)`)

// inspectPortOccupancy lists processes listening on the requested TCP ports on Linux.
func inspectPortOccupancy(ctx context.Context, ports []int, selfPID int) []protocol.SitePortOccupant {
	if runtime.GOOS != "linux" || len(ports) == 0 {
		return nil
	}
	cctx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	defer cancel()
	out, err := exec.CommandContext(cctx, "ss", "-tlnp").Output()
	if err != nil {
		return nil
	}
	want := make(map[int]bool, len(ports))
	for _, p := range ports {
		if p > 0 && p <= 65535 {
			want[p] = true
		}
	}
	var res []protocol.SitePortOccupant
	seen := make(map[string]bool)
	for _, ln := range strings.Split(string(out), "\n") {
		fields := strings.Fields(ln)
		if len(fields) < 4 || fields[0] != "LISTEN" {
			continue
		}
		localAddr := fields[3]
		idx := strings.LastIndex(localAddr, ":")
		if idx < 0 {
			continue
		}
		port, err := strconv.Atoi(localAddr[idx+1:])
		if err != nil || !want[port] {
			continue
		}
		procName := "其他服务"
		pid := 0
		if pm := ssProcRe.FindStringSubmatch(ln); len(pm) >= 3 {
			procName = pm[1]
			pid, _ = strconv.Atoi(pm[2])
		}
		isSelf := selfPID > 0 && pid == selfPID
		key := fmt.Sprintf("%d:%s:%v", port, procName, isSelf)
		if seen[key] {
			continue
		}
		seen[key] = true
		res = append(res, protocol.SitePortOccupant{
			Port:    port,
			Process: procName,
			PID:     pid,
			IsSelf:  isSelf,
		})
	}
	sort.Slice(res, func(i, j int) bool {
		if res[i].Port != res[j].Port {
			return res[i].Port < res[j].Port
		}
		return res[i].Process < res[j].Process
	})
	return res
}

// detectPortConflict checks if any target TCP port is currently occupied by a non-self process on Linux.
func detectPortConflict(ctx context.Context, ports []int, selfPID int) string {
	occ := inspectPortOccupancy(ctx, ports, selfPID)
	var conflicts []string
	for _, o := range occ {
		if o.IsSelf {
			continue
		}
		if o.PID > 0 {
			conflicts = append(conflicts, fmt.Sprintf("端口 %d 已被 %s (PID %d) 占用", o.Port, o.Process, o.PID))
		} else {
			conflicts = append(conflicts, fmt.Sprintf("端口 %d 已被占用", o.Port))
		}
	}
	if len(conflicts) == 0 {
		return ""
	}
	return strings.Join(conflicts, "；") + " — 为保护现有服务未强行抢占，请在「引擎设置」修改为其他空闲端口或停止占用进程后重试"
}

func (m *Manager) findInstalledCaddy() (string, bool) {
	binPath := filepath.Join(m.dataDir, "bin", "caddy")
	if st, err := os.Stat(binPath); err == nil && !st.IsDir() {
		return binPath, true
	}
	if p, err := exec.LookPath("caddy"); err == nil {
		return p, true
	}
	return "", false
}

func (m *Manager) Uninstall() error {
	m.mu.Lock()
	m.stopLocked()
	m.caddyBin = ""
	m.caddyVersion = ""
	m.lastHash = ""
	m.lastErr = ""
	m.portConflict = ""
	m.mu.Unlock()
	_ = os.Remove(filepath.Join(m.dataDir, "bin", "caddy"))
	_ = os.Remove(m.adminSocketPath())
	return nil
}

type TempCertPair struct {
	CertPEM string `json:"cert_pem"`
	KeyPEM  string `json:"key_pem"`
}

func (m *Manager) ValidateCaddyfile(ctx context.Context, caddyfile string) error {
	return m.ValidateCaddyfileWithCerts(ctx, caddyfile, nil)
}

func (m *Manager) ValidateCaddyfileWithCerts(ctx context.Context, caddyfile string, tempCerts map[string]TempCertPair) error {
	bin, ok := m.findInstalledCaddy()
	if !ok {
		return errors.New("Caddy 尚未安装，请先点击「安装 Caddy」后再校验语法")
	}
	ver := readCaddyVersion(ctx, bin)
	m.mu.Lock()
	m.caddyBin = bin
	if ver != "" {
		m.caddyVersion = ver
	}
	m.mu.Unlock()

	tmpDir, err := os.MkdirTemp("", "op-caddy-check-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	rendered := caddyfile
	if len(tempCerts) > 0 {
		tmpCertDir := filepath.Join(tmpDir, "certs")
		_ = os.MkdirAll(tmpCertDir, 0700)
		for siteID, pair := range tempCerts {
			base := SafeCertFileBase(siteID)
			cPath := filepath.Join(tmpCertDir, base+".crt")
			kPath := filepath.Join(tmpCertDir, base+".key")
			_ = os.WriteFile(cPath, []byte(strings.TrimSpace(pair.CertPEM)+"\n"), 0644)
			_ = os.WriteFile(kPath, []byte(strings.TrimSpace(pair.KeyPEM)+"\n"), 0600)
			reCrt := regexp.MustCompile(`[^\s"']+/caddy/certs/` + regexp.QuoteMeta(base) + `\.crt`)
			reKey := regexp.MustCompile(`[^\s"']+/caddy/certs/` + regexp.QuoteMeta(base) + `\.key`)
			rendered = reCrt.ReplaceAllString(rendered, filepath.ToSlash(cPath))
			rendered = reKey.ReplaceAllString(rendered, filepath.ToSlash(kPath))
		}
	}

	tmpPath := filepath.Join(tmpDir, "Caddyfile")
	if err := os.WriteFile(tmpPath, []byte(rendered), 0600); err != nil {
		return err
	}
	cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	out, vErr := exec.CommandContext(cctx, bin, "validate", "--config", tmpPath, "--adapter", "caddyfile").CombinedOutput()
	if vErr != nil {
		return fmt.Errorf("Caddyfile 语法校验失败:\n%s", strings.TrimSpace(string(out)))
	}
	return nil
}

// Apply reconciles Caddy with the desired SiteAgentConfig from Master.
func (m *Manager) Apply(ctx context.Context, cfg *protocol.SiteAgentConfig) error {
	m.mu.Lock()
	if cfg == nil {
		m.mu.Unlock()
		return nil
	}
	m.snapshotSitesLocked(cfg)
	defer m.triggerSiteHealthRefresh(true)

	httpPort := cfg.HTTPPort
	if httpPort <= 0 || httpPort > 65535 {
		httpPort = 80
	}
	httpsPort := cfg.HTTPSPort
	if httpsPort <= 0 || httpsPort > 65535 {
		httpsPort = 443
	}
	m.httpPort = httpPort
	m.httpsPort = httpsPort

	enabledCount := 0
	anyHTTPS := false
	for _, s := range cfg.Sites {
		if s.Enabled {
			enabledCount++
			if s.EffectiveTLSMode() != "off" {
				anyHTTPS = true
			}
		}
	}
	active := cfg.Enabled && (enabledCount > 0 || (cfg.CustomCaddyfileMode && strings.TrimSpace(cfg.CustomCaddyfile) != ""))
	m.siteCount = enabledCount

	if !active {
		m.stopLocked()
		m.lastErr = ""
		m.portConflict = ""
		m.lastHash = ""
		m.rendered = RenderCaddyfile(*cfg, m.dataDir, m.resolveAccessLogPath())
		m.lastOccupancyScan = time.Time{}
		m.mu.Unlock()
		_ = m.syncCustomCerts(*cfg)
		return nil
	}
	m.mu.Unlock()

	accessLog := m.resolveAccessLogPath()
	if err := m.syncCustomCerts(*cfg); err != nil {
		m.mu.Lock()
		m.lastErr = "写入自备证书失败: " + err.Error()
		m.mu.Unlock()
		return err
	}

	caddyfile := RenderCaddyfile(*cfg, m.dataDir, accessLog)
	// Include custom cert content hash so replacing a cert forces reload even though cert path is identical!
	hasher := sha256.New()
	_, _ = hasher.Write([]byte(caddyfile))
	for _, s := range cfg.Sites {
		if s.Enabled && strings.TrimSpace(s.CustomCertPEM) != "" {
			_, _ = hasher.Write([]byte("\n" + CertFileBaseForSite(s) + "\n" + s.CustomCertPEM + "\n" + s.CustomKeyPEM))
		}
	}
	hashHex := hex.EncodeToString(hasher.Sum(nil))

	bin, ok := m.findInstalledCaddy()
	if !ok {
		msg := "Caddy 尚未安装，请先在「网站托管」页面点击「安装 Caddy」"
		m.mu.Lock()
		m.lastErr = msg
		m.rendered = caddyfile
		m.accessLogPath = accessLog
		m.mu.Unlock()
		return errors.New(msg)
	}
	ver := readCaddyVersion(ctx, bin)

	if err := m.ValidateCaddyfile(ctx, caddyfile); err != nil {
		m.mu.Lock()
		m.lastErr = err.Error()
		m.rendered = caddyfile
		m.accessLogPath = accessLog
		m.mu.Unlock()
		return err
	}

	caddyDir := filepath.Join(m.dataDir, "caddy")
	if err := os.MkdirAll(filepath.Join(caddyDir, "data"), 0755); err != nil {
		return err
	}
	cfgPath := filepath.Join(caddyDir, "Caddyfile")
	if err := os.WriteFile(cfgPath, []byte(caddyfile), 0644); err != nil {
		return err
	}

	m.mu.Lock()
	m.caddyBin = bin
	if ver != "" {
		m.caddyVersion = ver
	}
	m.rendered = caddyfile
	m.accessLogPath = accessLog
	stateHash := procadopt.HashStrings(bin, hashHex)

	if m.running && m.lastHash == hashHex {
		m.lastErr = ""
		m.portConflict = ""
		m.mu.Unlock()
		return nil
	}

	// Zero-downtime OTA adopt: if Caddy survived agent syscall.Exec with identical config & certs, adopt it untouched!
	if !m.running {
		if pid, ok := procadopt.TryAdopt(m.statePath(), bin, stateHash); ok {
			m.running = true
			m.lastHash = hashHex
			m.lastErr = ""
			m.portConflict = ""
			m.lastOccupancyScan = time.Time{}
			m.watchAdoptedLocked(pid, bin)
			m.mu.Unlock()
			m.logger.Info("adopted running caddy across OTA restart (zero-downtime)", "pid", pid, "sites", enabledCount)
			return nil
		}
	}

	staleLivePID := 0
	if !m.running {
		staleLivePID = procadopt.LivePID(m.statePath(), bin)
	}
	if (m.running || staleLivePID > 0) && !cfg.CustomCaddyfileMode && runtime.GOOS == "linux" {
		sockAddr := "unix/" + m.adminSocketPath()
		m.mu.Unlock()
		rctx, rcancel := context.WithTimeout(ctx, 15*time.Second)
		rOut, rErr := exec.CommandContext(rctx, bin, "reload", "--config", cfgPath, "--adapter", "caddyfile", "--address", sockAddr).CombinedOutput()
		rcancel()
		if rErr == nil {
			m.mu.Lock()
			if staleLivePID > 0 && !m.running {
				m.running = true
				m.watchAdoptedLocked(staleLivePID, bin)
				_ = procadopt.SaveState(m.statePath(), procadopt.State{
					Name:       "caddy",
					PID:        staleLivePID,
					BinPath:    bin,
					ConfigHash: stateHash,
				})
			} else if curPID := m.currentPIDLocked(); curPID > 0 {
				_ = procadopt.SaveState(m.statePath(), procadopt.State{
					Name:       "caddy",
					PID:        curPID,
					BinPath:    bin,
					ConfigHash: stateHash,
				})
			}
			m.lastHash = hashHex
			m.lastErr = ""
			m.portConflict = ""
			m.lastOccupancyScan = time.Time{}
			m.mu.Unlock()
			m.logger.Info("caddy gracefully reloaded", "sites", enabledCount)
			return nil
		}
		m.logger.Warn("caddy graceful reload failed, restarting process", "error", strings.TrimSpace(string(rOut)))
		m.mu.Lock()
	}

	selfPID := m.currentPIDLocked()
	if selfPID == 0 {
		selfPID = staleLivePID
	}
	checkPorts := []int{httpPort}
	if anyHTTPS || cfg.CustomCaddyfileMode {
		checkPorts = append(checkPorts, httpsPort)
	}
	if conflict := detectPortConflict(ctx, checkPorts, selfPID); conflict != "" {
		m.portConflict = conflict
		m.lastErr = conflict
		m.portOccupancy = inspectPortOccupancy(ctx, []int{httpPort, httpsPort}, selfPID)
		m.lastOccupancyScan = time.Now()
		m.mu.Unlock()
		return errors.New(conflict)
	}

	m.stopLocked()
	_ = os.Remove(m.adminSocketPath())

	cmd := exec.Command(bin, "run", "--config", cfgPath, "--adapter", "caddyfile")
	cmd.Dir = caddyDir
	var logFile *os.File
	if lf, lfErr := procadopt.OpenLogFile(m.dataDir, "caddy"); lfErr == nil {
		logFile = lf
		cmd.Stdout = lf
		cmd.Stderr = lf
	}
	if err := cmd.Start(); err != nil {
		if logFile != nil {
			_ = logFile.Close()
		}
		m.lastErr = "启动 Caddy 失败: " + err.Error()
		m.mu.Unlock()
		return err
	}
	if logFile != nil {
		_ = logFile.Close()
	}
	_ = procadopt.SaveState(m.statePath(), procadopt.State{
		Name:       "caddy",
		PID:        cmd.Process.Pid,
		BinPath:    bin,
		ConfigHash: stateHash,
	})
	done := make(chan struct{})
	m.cmd = cmd
	m.done = done
	m.running = true
	m.lastHash = hashHex
	m.lastErr = ""
	m.portConflict = ""
	m.lastOccupancyScan = time.Time{}
	m.mu.Unlock()

	go func() {
		err := cmd.Wait()
		close(done)
		m.mu.Lock()
		if m.cmd == cmd {
			m.running = false
			m.cmd = nil
			m.done = nil
			procadopt.RemoveState(m.statePath())
			if err != nil {
				detail := procadopt.ReadLastLogLine(m.logPath())
				if detail != "" {
					m.lastErr = detail
				} else {
					m.lastErr = "Caddy 意外退出: " + err.Error()
				}
			}
		}
		m.mu.Unlock()
	}()

	select {
	case <-done:
		m.mu.Lock()
		errMsg := m.lastErr
		m.mu.Unlock()
		if errMsg == "" {
			errMsg = "Caddy 启动后立即退出"
		}
		return errors.New(errMsg)
	case <-time.After(600 * time.Millisecond):
	}
	m.logger.Info("caddy started", "sites", enabledCount, "http_port", httpPort, "https_port", httpsPort)
	return nil
}

func (m *Manager) currentPIDLocked() int {
	if m.cmd != nil && m.cmd.Process != nil {
		return m.cmd.Process.Pid
	}
	return m.adoptedPID
}

// DetachForOTA releases in-process handles before Agent syscall.Exec while keeping
// the running Caddy server alive for zero-downtime adoption by the new Agent.
func (m *Manager) DetachForOTA() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cancelHealthScanLocked()
	if m.adoptStop != nil {
		close(m.adoptStop)
		m.adoptStop = nil
	}
	m.cmd = nil
	m.done = nil
	m.adoptedPID = 0
	m.adoptedBin = ""
	m.running = false
}

func (m *Manager) stopLocked() {
	m.cancelHealthScanLocked()
	m.siteHealth = nil
	if m.adoptStop != nil {
		close(m.adoptStop)
		m.adoptStop = nil
	}
	if m.adoptedPID > 0 {
		pid, bin := m.adoptedPID, m.adoptedBin
		m.adoptedPID = 0
		m.adoptedBin = ""
		m.running = false
		m.mu.Unlock()
		procadopt.KillVerified(pid, bin)
		m.mu.Lock()
	}
	if m.cmd != nil && m.cmd.Process != nil {
		_ = m.cmd.Process.Kill()
	}
	if m.done != nil {
		done := m.done
		m.done = nil
		m.cmd = nil
		m.running = false
		m.mu.Unlock()
		select {
		case <-done:
		case <-time.After(4 * time.Second):
		}
		m.mu.Lock()
	}
	m.cmd = nil
	m.running = false
	statePath, fallbackBin := m.statePath(), m.caddyBin
	m.mu.Unlock()
	procadopt.CleanupStale(statePath, fallbackBin)
	m.mu.Lock()
}

func (m *Manager) Stop() {
	m.mu.Lock()
	m.stopLocked()
	m.mu.Unlock()
}

func (m *Manager) Status() *protocol.SiteRuntimeStatus {
	m.mu.Lock()
	httpPort := m.httpPort
	httpsPort := m.httpsPort
	needScan := time.Since(m.lastOccupancyScan) >= 15*time.Second
	selfPID := m.currentPIDLocked()
	m.mu.Unlock()

	if needScan {
		occ := inspectPortOccupancy(context.Background(), []int{httpPort, httpsPort}, selfPID)
		m.mu.Lock()
		m.portOccupancy = occ
		m.lastOccupancyScan = time.Now()
		m.mu.Unlock()
	}

	m.mu.Lock()
	needHealth := !m.healthScanning && !m.customCaddyfileMode && len(m.sitesSnapshot) > 0 && (m.lastHealthScan.IsZero() || time.Since(m.lastHealthScan) >= 20*time.Second)
	binPath, installed := m.findInstalledCaddy()
	if installed {
		m.caddyBin = binPath
	} else {
		m.caddyBin = ""
		m.caddyVersion = ""
	}
	var healthCopy map[string]protocol.SiteRuntimeHealth
	if len(m.siteHealth) > 0 {
		healthCopy = make(map[string]protocol.SiteRuntimeHealth, len(m.siteHealth))
		for k, v := range m.siteHealth {
			healthCopy[k] = v
		}
	}
	st := &protocol.SiteRuntimeStatus{
		Running:           m.running,
		CaddyInstalled:    installed,
		CaddyVersion:      m.caddyVersion,
		SiteCount:         m.siteCount,
		HTTPPort:          m.httpPort,
		HTTPSPort:         m.httpsPort,
		PortConflict:      m.portConflict,
		PortOccupancy:     append([]protocol.SitePortOccupant(nil), m.portOccupancy...),
		LastErr:           m.lastErr,
		AccessLogPath:     m.accessLogPath,
		RenderedCaddyfile: m.rendered,
		SiteHealth:        healthCopy,
	}
	m.mu.Unlock()
	if needHealth {
		m.triggerSiteHealthRefresh(false)
	}
	return st
}

func (m *Manager) HandleRPC(ctx context.Context, req protocol.RPCRequestPayload) protocol.RPCResponsePayload {
	resp := protocol.RPCResponsePayload{RequestID: req.RequestID}
	var raw json.RawMessage
	if strings.TrimSpace(req.BodyBase64) != "" {
		dec, err := base64.StdEncoding.DecodeString(req.BodyBase64)
		if err != nil {
			resp.Error = "invalid base64 body: " + err.Error()
			return resp
		}
		raw = dec
	}
	out, err := m.dispatch(ctx, req.Method, raw)
	if err != nil {
		resp.Error = err.Error()
		return resp
	}
	b, mErr := json.Marshal(out)
	if mErr != nil {
		resp.Error = mErr.Error()
		return resp
	}
	resp.OK = true
	resp.BodyBase64 = base64.StdEncoding.EncodeToString(b)
	return resp
}

type DiagnoseRequest struct {
	Site            protocol.SiteRecord `json:"site"`
	HTTPPort        int                 `json:"http_port"`
	HTTPSPort       int                 `json:"https_port"`
	NodeIPv4        string              `json:"node_ipv4"`
	NodeIPv6        string              `json:"node_ipv6"`
	StrictWhitelist bool                `json:"strict_whitelist"`
	StrictPortsOpen bool                `json:"strict_ports_open"`
}

type DiagnoseCheckItem struct {
	Key    string `json:"key"`
	Title  string `json:"title"`
	Status string `json:"status"` // ok | warn | err | info
	Detail string `json:"detail"`
	Hint   string `json:"hint,omitempty"`
}

type DiagnoseResult struct {
	Domain    string              `json:"domain"`
	CheckedAt string              `json:"checked_at"`
	Overall   string              `json:"overall"` // ok | warn | err
	Checks    []DiagnoseCheckItem `json:"checks"`
}

func (m *Manager) dispatch(ctx context.Context, action string, raw json.RawMessage) (any, error) {
	switch action {
	case "status":
		return m.Status(), nil
	case "install_caddy":
		bin, ver, err := m.ensureCaddyBinary(ctx)
		if err != nil {
			return nil, err
		}
		m.mu.Lock()
		m.caddyBin = bin
		m.caddyVersion = ver
		m.mu.Unlock()
		return map[string]any{"ok": true, "path": bin, "version": ver}, nil
	case "uninstall_caddy":
		if err := m.Uninstall(); err != nil {
			return nil, err
		}
		return map[string]any{"ok": true}, nil
	case "validate":
		var p struct {
			Caddyfile string                  `json:"caddyfile"`
			TempCerts map[string]TempCertPair `json:"temp_certs,omitempty"`
		}
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, err
		}
		if err := m.ValidateCaddyfileWithCerts(ctx, p.Caddyfile, p.TempCerts); err != nil {
			return nil, err
		}
		return map[string]any{"ok": true, "message": "Caddyfile 语法校验通过"}, nil
	case "diagnose":
		var p DiagnoseRequest
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, err
		}
		return m.diagnoseSite(ctx, p), nil
	case "logs":
		var p struct {
			Domain string `json:"domain"`
			Tail   int    `json:"tail"`
		}
		_ = json.Unmarshal(raw, &p)
		if p.Tail <= 0 {
			p.Tail = 150
		}
		if p.Tail > 1000 {
			p.Tail = 1000
		}
		return m.readAccessLogs(p.Domain, p.Tail)
	default:
		return nil, fmt.Errorf("unknown sites rpc action: %s", action)
	}
}

func extractHostOnly(dom string) string {
	d := strings.TrimSpace(dom)
	d = strings.TrimPrefix(d, "https://")
	d = strings.TrimPrefix(d, "http://")
	if idx := strings.IndexByte(d, '/'); idx >= 0 {
		d = d[:idx]
	}
	if h, _, err := net.SplitHostPort(d); err == nil {
		return h
	}
	return strings.Trim(d, "[]")
}

func extractDialAddr(upstream string) string {
	up := strings.TrimSpace(upstream)
	if strings.HasPrefix(up, "http://") || strings.HasPrefix(up, "https://") || strings.HasPrefix(up, "h2c://") {
		if u, err := url.Parse(up); err == nil && u.Host != "" {
			if _, _, err := net.SplitHostPort(u.Host); err == nil {
				return u.Host
			}
			if u.Scheme == "https" {
				return net.JoinHostPort(u.Hostname(), "443")
			}
			return net.JoinHostPort(u.Hostname(), "80")
		}
	}
	if idx := strings.IndexByte(up, '/'); idx >= 0 {
		up = up[:idx]
	}
	if up == "" {
		return ""
	}
	if _, _, err := net.SplitHostPort(up); err == nil {
		return up
	}
	return net.JoinHostPort(up, "80")
}

func extractDialTarget(upstream string) (network, addr string) {
	up := strings.TrimSpace(upstream)
	if up == "" {
		return "", ""
	}
	if strings.HasPrefix(up, "unix/") {
		return "unix", strings.TrimPrefix(up, "unix/")
	}
	if strings.HasPrefix(up, "unix:") {
		return "unix", strings.TrimPrefix(up, "unix:")
	}
	return "tcp", extractDialAddr(up)
}

func summarizeDialError(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "连接超时"
	}
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		return "连接超时"
	}
	msg := err.Error()
	low := strings.ToLower(msg)
	switch {
	case strings.Contains(low, "connection refused"):
		return "连接被拒绝"
	case strings.Contains(low, "no route to host"):
		return "路由不可达"
	case strings.Contains(low, "network is unreachable"):
		return "网络不可达"
	case strings.Contains(low, "no such host"):
		return "域名无法解析"
	case strings.Contains(low, "no such file or directory"):
		return "Socket 文件不存在"
	default:
		return msg
	}
}

func (m *Manager) cancelHealthScanLocked() {
	m.healthGen++
	if m.healthCancel != nil {
		m.healthCancel()
		m.healthCancel = nil
	}
	m.healthScanning = false
}

func (m *Manager) snapshotSitesLocked(cfg *protocol.SiteAgentConfig) {
	m.cancelHealthScanLocked()
	m.lastHealthScan = time.Time{}
	m.customCaddyfileMode = cfg.CustomCaddyfileMode
	snap := make([]protocol.SiteRecord, 0, len(cfg.Sites))
	enabledIDs := make(map[string]bool, len(cfg.Sites))
	for _, s := range cfg.Sites {
		snap = append(snap, protocol.SiteRecord{
			ID:              s.ID,
			Domain:          s.Domain,
			Type:            s.Type,
			Upstream:        s.Upstream,
			RootDir:         s.RootDir,
			Enabled:         s.Enabled,
			CustomBlockMode: s.CustomBlockMode,
			CustomBlock:     s.CustomBlock,
		})
		if s.Enabled && s.ID != "" {
			enabledIDs[s.ID] = true
		}
	}
	m.sitesSnapshot = snap
	if cfg.CustomCaddyfileMode || len(enabledIDs) == 0 {
		m.siteHealth = nil
		return
	}
	if len(m.siteHealth) > 0 {
		for id := range m.siteHealth {
			if !enabledIDs[id] {
				delete(m.siteHealth, id)
			}
		}
	}
}

func siteHealthEquivalent(a, b map[string]protocol.SiteRuntimeHealth) bool {
	if len(a) != len(b) {
		return false
	}
	for id, va := range a {
		vb, ok := b[id]
		if !ok || va.Status != vb.Status || va.Reason != vb.Reason {
			return false
		}
	}
	return true
}

func probeSingleSiteHealth(ctx context.Context, site protocol.SiteRecord, caddyRunning bool, caddyErr string) protocol.SiteRuntimeHealth {
	now := time.Now().UTC()
	out := protocol.SiteRuntimeHealth{
		SiteID:    site.ID,
		Status:    "ok",
		CheckedAt: now,
	}
	if !caddyRunning {
		out.Status = "error"
		if strings.TrimSpace(caddyErr) != "" {
			out.Reason = "Caddy 引擎未运行：" + strings.TrimSpace(caddyErr)
		} else {
			out.Reason = "Caddy 引擎当前未运行"
		}
		return out
	}

	eff := site
	var caps protocol.SiteFormCapabilities
	if site.CustomBlockMode && strings.TrimSpace(site.CustomBlock) != "" {
		base := protocol.SiteRecord{ID: site.ID, Domain: site.Domain, Enabled: site.Enabled}
		if parsed, c, _, err := InspectSingleSiteBlock(site.CustomBlock, base); err == nil {
			eff = parsed
			caps = c
		}
	}

	switch eff.Type {
	case "static":
		dir := strings.TrimSpace(eff.RootDir)
		if dir == "" {
			if caps.RoutingLocked {
				return out
			}
			out.Status = "error"
			out.Reason = "未配置静态网站目录"
			return out
		}
		st, err := os.Stat(dir)
		if err != nil || !st.IsDir() {
			out.Status = "error"
			out.Reason = fmt.Sprintf("静态目录 %s 不存在或不可访问", dir)
			return out
		}
		return out
	case "redirect":
		return out
	default:
		up := strings.TrimSpace(eff.Upstream)
		if up == "" {
			return out
		}
		network, dialAddr := extractDialTarget(up)
		if dialAddr == "" {
			return out
		}
		dctx, dcancel := context.WithTimeout(ctx, 2*time.Second)
		defer dcancel()
		t0 := time.Now()
		conn, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(dctx, network, dialAddr)
		if err != nil {
			out.Status = "error"
			out.Reason = fmt.Sprintf("上游 %s 无法连接（%s）", dialAddr, summarizeDialError(err))
			return out
		}
		_ = conn.Close()
		out.LatencyMs = float64(time.Since(t0).Microseconds()) / 1000.0
		return out
	}
}

func (m *Manager) triggerSiteHealthRefresh(force bool) {
	m.mu.Lock()
	if m.customCaddyfileMode {
		m.siteHealth = nil
		m.lastHealthScan = time.Now()
		m.mu.Unlock()
		return
	}
	enabled := make([]protocol.SiteRecord, 0, len(m.sitesSnapshot))
	for _, s := range m.sitesSnapshot {
		if s.Enabled && s.ID != "" {
			enabled = append(enabled, s)
		}
	}
	if len(enabled) == 0 {
		m.siteHealth = nil
		m.lastHealthScan = time.Now()
		m.mu.Unlock()
		return
	}
	if m.healthScanning {
		m.mu.Unlock()
		return
	}
	if !force && !m.lastHealthScan.IsZero() && time.Since(m.lastHealthScan) < 20*time.Second {
		m.mu.Unlock()
		return
	}
	if m.healthCancel != nil {
		m.healthCancel()
	}
	scanCtx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	m.healthCancel = cancel
	m.healthScanning = true
	gen := m.healthGen
	running := m.running
	caddyErr := strings.TrimSpace(m.portConflict)
	if caddyErr == "" {
		caddyErr = strings.TrimSpace(m.lastErr)
	}
	m.mu.Unlock()

	go func() {
		defer cancel()
		results := make(map[string]protocol.SiteRuntimeHealth, len(enabled))
		var resMu sync.Mutex
		sem := make(chan struct{}, 6)
		var wg sync.WaitGroup
		for _, site := range enabled {
			if scanCtx.Err() != nil {
				break
			}
			wg.Add(1)
			go func(s protocol.SiteRecord) {
				defer wg.Done()
				select {
				case sem <- struct{}{}:
					defer func() { <-sem }()
				case <-scanCtx.Done():
					return
				}
				item := probeSingleSiteHealth(scanCtx, s, running, caddyErr)
				resMu.Lock()
				results[s.ID] = item
				resMu.Unlock()
			}(site)
		}
		wg.Wait()

		m.mu.Lock()
		if m.healthGen != gen || errors.Is(scanCtx.Err(), context.Canceled) {
			if m.healthGen == gen {
				m.healthScanning = false
			}
			m.mu.Unlock()
			return
		}
		changed := !siteHealthEquivalent(m.siteHealth, results)
		m.siteHealth = results
		m.lastHealthScan = time.Now()
		m.healthScanning = false
		cb := m.onHealthUpdated
		m.mu.Unlock()

		if changed && cb != nil {
			cb()
		}
	}()
}

func (m *Manager) diagnoseSite(ctx context.Context, req DiagnoseRequest) DiagnoseResult {
	doms := protocol.SplitSiteDomains(req.Site.Domain)
	primary := ""
	if len(doms) > 0 {
		primary = doms[0]
	}
	host := extractHostOnly(primary)
	httpPort := req.HTTPPort
	if httpPort <= 0 {
		httpPort = 80
	}
	httpsPort := req.HTTPSPort
	if httpsPort <= 0 {
		httpsPort = 443
	}
	tlsMode := req.Site.EffectiveTLSMode()
	checks := make([]DiagnoseCheckItem, 0, 5)

	// 1. DNS check
	if host == "" || strings.HasPrefix(primary, ":") || net.ParseIP(host) != nil {
		checks = append(checks, DiagnoseCheckItem{
			Key:    "dns",
			Title:  "域名 DNS 解析",
			Status: "info",
			Detail: "当前使用端口或 IP 直接访问，无需域名 DNS 解析",
		})
	} else {
		dctx, dcancel := context.WithTimeout(ctx, 3*time.Second)
		ips, err := net.DefaultResolver.LookupIP(dctx, "ip", host)
		dcancel()
		if err != nil || len(ips) == 0 {
			checks = append(checks, DiagnoseCheckItem{
				Key:    "dns",
				Title:  "域名 DNS 解析",
				Status: "err",
				Detail: fmt.Sprintf("域名 %s 尚未解析成功（%v）", host, err),
				Hint:   fmt.Sprintf("请先到域名商后台添加 A 记录指向本机公网 IP：%s", firstNonEmpty(req.NodeIPv4, req.NodeIPv6, "该机器公网 IP")),
			})
		} else {
			ipStrs := make([]string, 0, len(ips))
			matched := false
			for _, ip := range ips {
				s := ip.String()
				ipStrs = append(ipStrs, s)
				if (req.NodeIPv4 != "" && s == strings.TrimSpace(req.NodeIPv4)) || (req.NodeIPv6 != "" && s == strings.TrimSpace(req.NodeIPv6)) {
					matched = true
				}
			}
			if matched {
				checks = append(checks, DiagnoseCheckItem{
					Key:    "dns",
					Title:  "域名 DNS 解析",
					Status: "ok",
					Detail: fmt.Sprintf("%s 已正确解析到本机（%s）", host, strings.Join(ipStrs, ", ")),
				})
			} else {
				checks = append(checks, DiagnoseCheckItem{
					Key:    "dns",
					Title:  "域名 DNS 解析",
					Status: "warn",
					Detail: fmt.Sprintf("%s 当前解析到 %s，与本机直连 IP (%s) 不同", host, strings.Join(ipStrs, ", "), firstNonEmpty(req.NodeIPv4, req.NodeIPv6, "未知")),
					Hint:   "如果你开启了 Cloudflare 代理（小黄云）或 CDN 属正常现象；否则请核对域名 A/AAAA 记录是否指错服务器。",
				})
			}
		}
	}

	// 2. Backend / Static directory check
	switch req.Site.Type {
	case "static":
		st, err := os.Stat(req.Site.RootDir)
		if err != nil || !st.IsDir() {
			checks = append(checks, DiagnoseCheckItem{
				Key:    "backend",
				Title:  "静态网站目录",
				Status: "err",
				Detail: fmt.Sprintf("目录 %s 不存在或无法读取", req.Site.RootDir),
				Hint:   "请先在该机器创建该目录并通过「多机网盘」或 SSH 上传网页文件。",
			})
		} else {
			_, idxErr := os.Stat(filepath.Join(req.Site.RootDir, "index.html"))
			if idxErr == nil || req.Site.DirBrowse {
				checks = append(checks, DiagnoseCheckItem{
					Key:    "backend",
					Title:  "静态网站目录",
					Status: "ok",
					Detail: fmt.Sprintf("目录 %s 可正常读取%s", req.Site.RootDir, func() string { if idxErr == nil { return "（已检测到 index.html）" }; return "（已开启目录浏览）" }()),
				})
			} else {
				checks = append(checks, DiagnoseCheckItem{
					Key:    "backend",
					Title:  "静态网站目录",
					Status: "warn",
					Detail: fmt.Sprintf("目录 %s 存在，但未找到 index.html", req.Site.RootDir),
					Hint:   "访问首页可能会返回 404，请上传 index.html 或在站点设置里开启「目录浏览」。",
				})
			}
		}
	case "redirect":
		checks = append(checks, DiagnoseCheckItem{
			Key:    "backend",
			Title:  "域名跳转目标",
			Status: "ok",
			Detail: fmt.Sprintf("永久 301 跳转至 %s", req.Site.Upstream),
		})
	default: // proxy
		network, dialAddr := extractDialTarget(req.Site.Upstream)
		t0 := time.Now()
		conn, err := net.DialTimeout(network, dialAddr, 3*time.Second)
		if err != nil {
			checks = append(checks, DiagnoseCheckItem{
				Key:    "backend",
				Title:  "反代上游连通性",
				Status: "err",
				Detail: fmt.Sprintf("本机无法连接上游目标 %s（%s）", dialAddr, summarizeDialError(err)),
				Hint:   "请先检查「容器管理」里对应容器是否处于运行状态，或核对目标端口及跨机组网是否可达。",
			})
		} else {
			_ = conn.Close()
			checks = append(checks, DiagnoseCheckItem{
				Key:    "backend",
				Title:  "反代上游连通性",
				Status: "ok",
				Detail: fmt.Sprintf("上游 %s TCP 连通正常（%.1f ms）", dialAddr, float64(time.Since(t0).Microseconds())/1000.0),
			})
		}
	}

	// 3. Caddy engine & firewall check
	st := m.Status()
	if !st.Running {
		detail := "Caddy 网站引擎当前未运行"
		if st.PortConflict != "" {
			detail = st.PortConflict
		} else if st.LastErr != "" {
			detail = st.LastErr
		}
		checks = append(checks, DiagnoseCheckItem{
			Key:    "engine",
			Title:  "Caddy 引擎与端口",
			Status: "err",
			Detail: detail,
			Hint:   "如默认 80/443 端口已被其他服务占用，可在「引擎设置」修改为其他空闲端口。",
		})
	} else if req.StrictWhitelist && !req.StrictPortsOpen {
		checks = append(checks, DiagnoseCheckItem{
			Key:    "engine",
			Title:  "Caddy 引擎与防火墙",
			Status: "warn",
			Detail: fmt.Sprintf("Caddy 运行正常 (:%d / :%d)，但该机器开启了严格白名单且尚未手动放行网站端口", httpPort, httpsPort),
			Hint:   "如果你希望外网访客直接访问网站（不经过 Cloudflare Tunnel），请到该机防火墙手动添加例外端口。",
		})
	} else {
		checks = append(checks, DiagnoseCheckItem{
			Key:    "engine",
			Title:  "Caddy 引擎与端口",
			Status: "ok",
			Detail: fmt.Sprintf("Caddy %s 正在运行，监听 HTTP :%d / HTTPS :%d", st.CaddyVersion, httpPort, httpsPort),
		})
	}

	// 4. TLS certificate status
	switch tlsMode {
	case "off":
		checks = append(checks, DiagnoseCheckItem{
			Key:    "tls",
			Title:  "HTTPS 证书状态",
			Status: "info",
			Detail: "当前为纯 HTTP 模式（未开启 HTTPS）",
		})
	case "custom", "cf_dns", "cert_ref":
		title := "HTTPS 自备证书"
		if tlsMode == "cf_dns" || tlsMode == "cert_ref" {
			title = "HTTPS 证书（证书库 / Cloudflare DNS-01）"
		}
		block, _ := pem.Decode([]byte(strings.TrimSpace(req.Site.CustomCertPEM)))
		if block == nil {
			checks = append(checks, DiagnoseCheckItem{
				Key: "tls", Title: title, Status: "err", Detail: "尚未签发或无法解析证书 PEM",
				Hint: "请点击站点操作栏「🔄 续期/签发」重新通过 Cloudflare DNS-01 申请证书。",
			})
		} else if cert, err := x509.ParseCertificate(block.Bytes); err != nil {
			checks = append(checks, DiagnoseCheckItem{
				Key: "tls", Title: title, Status: "err", Detail: "证书解析失败: " + err.Error(),
			})
		} else {
			days := int(time.Until(cert.NotAfter).Hours() / 24)
			cStatus := "ok"
			hint := ""
			if tlsMode == "cf_dns" {
				hint = "已启用到期前 30 天后台自动续期（零 80 端口依赖）。"
			}
			if days < 0 {
				cStatus = "err"
				hint = "证书已过期，请立即点击续期或替换新证书。"
			} else if days < 15 {
				cStatus = "warn"
				hint = "证书即将过期，建议点击续期更新。"
			}
			checks = append(checks, DiagnoseCheckItem{
				Key:    "tls",
				Title:  title,
				Status: cStatus,
				Detail: fmt.Sprintf("签发者：%s · 主题：%s · 剩余 %d 天（到期 %s）",
					firstNonEmpty(cert.Issuer.CommonName, strings.Join(cert.Issuer.Organization, " "), "Let's Encrypt / 自定义 CA"),
					firstNonEmpty(cert.Subject.CommonName, strings.Join(cert.DNSNames, ", ")),
					days, cert.NotAfter.Format("2006-01-02")),
				Hint: hint,
			})
		}
	default: // auto HTTPS
		if !st.Running || host == "" || strings.HasPrefix(primary, ":") {
			checks = append(checks, DiagnoseCheckItem{
				Key:    "tls",
				Title:  "HTTPS 自动证书",
				Status: "warn",
				Detail: "等待 Caddy 正常运行后即可检测自动签发证书状态",
			})
		} else {
			dialer := &net.Dialer{Timeout: 3 * time.Second}
			conn, err := tls.DialWithDialer(dialer, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(httpsPort)), &tls.Config{
				ServerName:         host,
				InsecureSkipVerify: true,
			})
			if err != nil {
				checks = append(checks, DiagnoseCheckItem{
					Key:    "tls",
					Title:  "HTTPS 自动证书",
					Status: "warn",
					Detail: fmt.Sprintf("尚未拿到 %s 的有效 HTTPS 证书（%v）", host, err),
					Hint:   "首次建站时 Let's Encrypt 申请通常需要 5~30 秒，且要求域名已解析到本机并且 80/443 外网可达；如套了 Cloudflare 或 80 端口被占，可改用「自备证书（Cloudflare 15年源站证书）」。",
				})
			} else {
				certs := conn.ConnectionState().PeerCertificates
				_ = conn.Close()
				if len(certs) > 0 {
					cert := certs[0]
					days := int(time.Until(cert.NotAfter).Hours() / 24)
					cStatus := "ok"
					if days < 15 {
						cStatus = "warn"
					}
					checks = append(checks, DiagnoseCheckItem{
						Key:    "tls",
						Title:  "HTTPS 自动证书",
						Status: cStatus,
						Detail: fmt.Sprintf("证书生效中 · 签发者：%s · 剩余 %d 天（到期 %s）",
							firstNonEmpty(cert.Issuer.CommonName, strings.Join(cert.Issuer.Organization, " ")),
							days, cert.NotAfter.Format("2006-01-02")),
					})
				}
			}
		}
	}

	// 5. Local HTTP/HTTPS probe through Caddy
	if st.Running && req.Site.Enabled && primary != "" {
		useHTTPS := tlsMode != "off" && !strings.HasPrefix(primary, "http://") && !strings.HasPrefix(primary, ":")
		probePort := httpPort
		scheme := "http"
		if useHTTPS {
			probePort = httpsPort
			scheme = "https"
		} else if strings.HasPrefix(primary, ":") {
			if p, err := strconv.Atoi(strings.TrimPrefix(primary, ":")); err == nil && p > 0 {
				probePort = p
			}
		}
		targetHost := host
		if targetHost == "" {
			targetHost = "127.0.0.1"
		}
		tr := &http.Transport{
			TLSClientConfig: &tls.Config{ServerName: targetHost, InsecureSkipVerify: true},
			DialContext: func(dctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(dctx, network, net.JoinHostPort("127.0.0.1", strconv.Itoa(probePort)))
			},
		}
		client := &http.Client{
			Transport: tr,
			Timeout:   4 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		pReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("%s://%s/", scheme, targetHost), nil)
		pReq.Host = targetHost
		t0 := time.Now()
		pResp, err := client.Do(pReq)
		tr.CloseIdleConnections()
		if err != nil {
			checks = append(checks, DiagnoseCheckItem{
				Key:    "http_probe",
				Title:  "本机实测访问",
				Status: "warn",
				Detail: fmt.Sprintf("本机通过 Caddy 访问失败：%v", err),
				Hint:   "如刚刚新建站点，可能是自动证书仍在签发，等待 15 秒后再测一次。",
			})
		} else {
			_ = pResp.Body.Close()
			ms := float64(time.Since(t0).Microseconds()) / 1000.0
			stCode := pResp.StatusCode
			pStatus := "ok"
			extra := ""
			if stCode == 401 && req.Site.BasicAuthUser != "" {
				extra = "（基础密码保护已生效）"
			} else if stCode >= 500 {
				pStatus = "err"
				extra = "（上游服务异常或拒绝连接，请检查后端日志）"
			} else if stCode == 404 {
				pStatus = "warn"
				extra = "（路径 / 返回 404，如后端首页在子路径或未上传 index.html 属正常）"
			}
			checks = append(checks, DiagnoseCheckItem{
				Key:    "http_probe",
				Title:  "本机实测访问",
				Status: pStatus,
				Detail: fmt.Sprintf("%s://%s/ → HTTP %d %s（%.1f ms）%s", scheme, targetHost, stCode, http.StatusText(stCode), ms, extra),
			})
		}
	}

	overall := "ok"
	for _, c := range checks {
		if c.Status == "err" {
			overall = "err"
			break
		}
		if c.Status == "warn" {
			overall = "warn"
		}
	}
	return DiagnoseResult{
		Domain:    req.Site.Domain,
		CheckedAt: time.Now().UTC().Format(time.RFC3339),
		Overall:   overall,
		Checks:    checks,
	}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func (m *Manager) readAccessLogs(domain string, tail int) (map[string]any, error) {
	m.mu.Lock()
	logPath := m.accessLogPath
	m.mu.Unlock()
	if logPath == "" {
		logPath = m.resolveAccessLogPath()
	}
	f, err := os.Open(logPath)
	if err != nil {
		if os.IsNotExist(err) {
			return map[string]any{"ok": true, "path": logPath, "lines": []string{}}, nil
		}
		return nil, err
	}
	defer func() { _ = f.Close() }()

	if st, err := f.Stat(); err == nil && st.Size() > 512<<10 {
		_, _ = f.Seek(st.Size()-(512<<10), io.SeekStart)
	}
	data, err := io.ReadAll(io.LimitReader(f, 512<<10))
	if err != nil {
		return nil, err
	}
	domLow := strings.ToLower(strings.TrimSpace(domain))
	var matched []string
	for _, ln := range strings.Split(string(data), "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" {
			continue
		}
		if domLow != "" && !strings.Contains(strings.ToLower(ln), domLow) {
			continue
		}
		matched = append(matched, formatAccessLogLine(ln))
	}
	if len(matched) > tail {
		matched = matched[len(matched)-tail:]
	}
	if matched == nil {
		matched = []string{}
	}
	return map[string]any{"ok": true, "path": logPath, "lines": matched}, nil
}

// formatAccessLogLine turns Caddy's JSON access log line into a clean human-readable line if parseable.
func formatAccessLogLine(raw string) string {
	var rec struct {
		Ts      float64 `json:"ts"`
		Status  int     `json:"status"`
		Size    int64   `json:"size"`
		Request struct {
			ClientIP string `json:"client_ip"`
			RemoteIP string `json:"remote_ip"`
			Host     string `json:"host"`
			Method   string `json:"method"`
			URI      string `json:"uri"`
		} `json:"request"`
	}
	if json.Unmarshal([]byte(raw), &rec) != nil || rec.Request.Method == "" {
		return raw
	}
	ip := rec.Request.ClientIP
	if ip == "" {
		ip = rec.Request.RemoteIP
	}
	ts := ""
	if rec.Ts > 0 {
		ts = time.Unix(int64(rec.Ts), 0).UTC().Format("2006-01-02T15:04:05Z")
	}
	return fmt.Sprintf("[%s] %s %s %s %s -> %d (%dB)", ts, ip, rec.Request.Host, rec.Request.Method, rec.Request.URI, rec.Status, rec.Size)
}
