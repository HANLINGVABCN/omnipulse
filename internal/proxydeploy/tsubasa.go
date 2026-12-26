package proxydeploy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/procadopt"
)

const (
	DefaultTsubasaTunAddr    = "10.99.0.1/24"
	DefaultTsubasaConnWindow = "64M"
	DefaultTsubasaPortSpan   = 8
	MaxTsubasaPortSpan       = 64
	DefaultTsubasaTunName    = "tsub0"
)

var (
	tsubasaSizeRe    = regexp.MustCompile(`^[0-9]{1,4}[KMGkmg]?$`)
	tsubasaVerRe     = regexp.MustCompile(`tsubasa-tun\s+v?([0-9]+(?:\.[0-9]+)*)`)
	tsubasaWireRe    = regexp.MustCompile(`wire protocol\s+(\d+)`)
	tsubasaFECRe     = regexp.MustCompile(`fec\s+([a-zA-Z0-9_-]+)`)
	tsubasaExtraBan  = regexp.MustCompile("[\\r\\n\\x00;|&$`><]")
)

// TsubasaBinaryInfo holds parsed metadata from `tsubasa-tun -version`.
type TsubasaBinaryInfo struct {
	Path      string `json:"path,omitempty"`
	Version   string `json:"version,omitempty"`
	WireProto int    `json:"wire_proto,omitempty"`
	FEC       string `json:"fec,omitempty"`
	RawOutput string `json:"raw_output,omitempty"`
}

// ParseTsubasaVersion parses output such as:
// `tsubasa-tun 312.25 (wire protocol 2; go1.27.5 linux/amd64; fec avx2)`
func ParseTsubasaVersion(out string) TsubasaBinaryInfo {
	s := strings.TrimSpace(out)
	info := TsubasaBinaryInfo{RawOutput: s}
	if m := tsubasaVerRe.FindStringSubmatch(s); len(m) == 2 {
		info.Version = m[1]
	}
	if m := tsubasaWireRe.FindStringSubmatch(s); len(m) == 2 {
		info.WireProto, _ = strconv.Atoi(m[1])
	}
	if m := tsubasaFECRe.FindStringSubmatch(s); len(m) == 2 {
		info.FEC = strings.ToLower(m[1])
	}
	return info
}

type tsubasaProbeCacheEntry struct {
	path  string
	mtime int64
	size  int64
	info  TsubasaBinaryInfo
}

var (
	tsubasaProbeMu    sync.Mutex
	tsubasaProbeCache = make(map[string]tsubasaProbeCacheEntry)
)

// ProbeTsubasaBinary locates tsubasa-tun in binDir (or PATH) and parses its `-version` output,
// caching results by file mtime and size so heartbeats remain instant.
func ProbeTsubasaBinary(binDir string) (TsubasaBinaryInfo, bool) {
	var cand string
	if strings.TrimSpace(binDir) != "" {
		p := filepath.Join(binDir, "tsubasa-tun")
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			cand = p
		}
	}
	if cand == "" {
		if p, err := exec.LookPath("tsubasa-tun"); err == nil {
			cand = p
		}
	}
	if cand == "" {
		return TsubasaBinaryInfo{}, false
	}
	st, err := os.Stat(cand)
	if err != nil || st.IsDir() {
		return TsubasaBinaryInfo{}, false
	}
	mtime := st.ModTime().UnixNano()
	size := st.Size()

	tsubasaProbeMu.Lock()
	if ent, ok := tsubasaProbeCache[cand]; ok && ent.mtime == mtime && ent.size == size {
		tsubasaProbeMu.Unlock()
		return ent.info, true
	}
	tsubasaProbeMu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, cand, "-version").CombinedOutput()
	info := ParseTsubasaVersion(string(out))
	info.Path = cand
	if err != nil && info.Version == "" {
		return info, true
	}
	tsubasaProbeMu.Lock()
	tsubasaProbeCache[cand] = tsubasaProbeCacheEntry{path: cand, mtime: mtime, size: size, info: info}
	tsubasaProbeMu.Unlock()
	return info, true
}

func validateTsubasaPortRange(start, end int) (int, error) {
	if start <= 0 || start > 65535 {
		return 0, fmt.Errorf("Tsubasa 起始端口 %d 不合法（需在 1~65535）", start)
	}
	if end <= 0 || end == start {
		return start, nil
	}
	if end < start || end > 65535 {
		return 0, fmt.Errorf("Tsubasa 结束端口 %d 必须 >= 起始端口 %d 且 <= 65535", end, start)
	}
	if end-start+1 > MaxTsubasaPortSpan {
		return 0, fmt.Errorf("Tsubasa UDP 端口段最多支持 %d 个连续端口（当前跨度 %d）", MaxTsubasaPortSpan, end-start+1)
	}
	return end, nil
}

func normalizeTsubasaObfs(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "none", "off", "false":
		return "none"
	case "quic":
		return "quic"
	default:
		return "tls"
	}
}

func validateTsubasaExtraArgs(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil
	}
	if len(s) > 512 {
		return "", errors.New("Tsubasa 附加参数长度不能超过 512 字符")
	}
	if tsubasaExtraBan.MatchString(s) {
		return "", errors.New("Tsubasa 附加参数包含不允许的特殊字符（禁止换行/分号/管道/反引号/重定向）")
	}
	return s, nil
}

func applyTsubasaOptions(spec *InboundSpec, opts InboundOptions) error {
	if strings.TrimSpace(opts.TunAddr) != "" {
		p, err := netip.ParsePrefix(strings.TrimSpace(opts.TunAddr))
		if err != nil || !p.Addr().Is4() || p.Bits() < 16 || p.Bits() > 30 {
			return fmt.Errorf("Tsubasa TUN 地址 %q 不合法（示例: 10.99.0.1/24）", opts.TunAddr)
		}
		spec.TunAddr = p.String()
	}
	if spec.TunAddr == "" {
		spec.TunAddr = DefaultTsubasaTunAddr
	}
	if strings.TrimSpace(opts.ConnWindow) != "" {
		cw := strings.ToUpper(strings.TrimSpace(opts.ConnWindow))
		if !tsubasaSizeRe.MatchString(cw) {
			return fmt.Errorf("Tsubasa 连接窗口 %q 不合法（示例: 32M / 64M / 128M）", opts.ConnWindow)
		}
		spec.ConnWindow = cw
	}
	if spec.ConnWindow == "" {
		spec.ConnWindow = DefaultTsubasaConnWindow
	}
	if opts.ObfsPrefix != nil {
		spec.ObfsPrefix = normalizeTsubasaObfs(*opts.ObfsPrefix)
	}
	if spec.ObfsPrefix == "" {
		spec.ObfsPrefix = "tls"
	}
	if strings.TrimSpace(opts.SNI) != "" {
		spec.SNI = strings.TrimSpace(opts.SNI)
	}
	if opts.MaxRate != nil {
		mr := strings.ToUpper(strings.TrimSpace(*opts.MaxRate))
		if mr != "" && !tsubasaSizeRe.MatchString(mr) {
			return fmt.Errorf("Tsubasa 限速参数 %q 不合法（示例: 500M 或留空不限）", *opts.MaxRate)
		}
		spec.MaxRate = mr
	}
	if opts.ExtraArgs != nil {
		clean, err := validateTsubasaExtraArgs(*opts.ExtraArgs)
		if err != nil {
			return err
		}
		spec.ExtraArgs = clean
	}
	return nil
}

// TsubasaListenExpr formats ":45300" or ":45300-45307" for tsubasa-tun -listen.
func TsubasaListenExpr(spec InboundSpec) string {
	if spec.PortEnd > spec.ListenPort && spec.PortEnd <= 65535 {
		return fmt.Sprintf(":%d-%d", spec.ListenPort, spec.PortEnd)
	}
	return fmt.Sprintf(":%d", spec.ListenPort)
}

// TsubasaPortRangeLabel formats "45300" or "45300-45307" for display.
func TsubasaPortRangeLabel(spec InboundSpec) string {
	if spec.PortEnd > spec.ListenPort && spec.PortEnd <= 65535 {
		return fmt.Sprintf("%d-%d", spec.ListenPort, spec.PortEnd)
	}
	if spec.ListenPort > 0 {
		return strconv.Itoa(spec.ListenPort)
	}
	return ""
}

// BuildTsubasaServerArgs constructs the stable server CLI flags for tsubasa-tun.
// The PSK password is passed via the TSUBASA_PASSWORD environment variable instead of argv.
func BuildTsubasaServerArgs(spec InboundSpec) ([]string, error) {
	if spec.ListenPort <= 0 || spec.ListenPort > 65535 {
		return nil, fmt.Errorf("invalid tsubasa listen port %d", spec.ListenPort)
	}
	tunAddr := strings.TrimSpace(spec.TunAddr)
	if tunAddr == "" {
		tunAddr = DefaultTsubasaTunAddr
	}
	connWin := strings.TrimSpace(spec.ConnWindow)
	if connWin == "" {
		connWin = DefaultTsubasaConnWindow
	}
	args := []string{
		"-mode", "server",
		"-listen", TsubasaListenExpr(spec),
		"-tun", DefaultTsubasaTunName,
		"-tun-addr", tunAddr,
		"-gateway",
		"-fec",
		"-streams",
		"-multi",
		"-conn-window", connWin,
	}
	if normalizeTsubasaObfs(spec.ObfsPrefix) == "tls" {
		args = append(args, "-obfs", "-obfs-prefix", "tls")
	}
	if mr := strings.TrimSpace(spec.MaxRate); mr != "" {
		args = append(args, "-max-rate", mr)
	}
	if extra := strings.TrimSpace(spec.ExtraArgs); extra != "" {
		if _, err := validateTsubasaExtraArgs(extra); err != nil {
			return nil, err
		}
		args = append(args, strings.Fields(extra)...)
	}
	return args, nil
}

// TsubasaSidecar manages the independent `tsubasa-tun` process alongside sing-box,
// with procadopt zero-downtime OTA handoff and automatic binary rollback on upgrade failure.
type TsubasaSidecar struct {
	dataDir string
	logger  *slog.Logger

	mu             sync.Mutex
	cmd            *exec.Cmd
	done           chan struct{}
	adoptedPID     int
	adoptedBin     string
	adoptStop      chan struct{}
	running        bool
	lastSpec       *InboundSpec
	lastHash       string
	lastErr        string
	binInfo        TsubasaBinaryInfo
	masterBaseURL  string
	certSHA256     string
	insecureTLS    bool
	preflightDelay time.Duration // defaults to 2200ms; overridable in unit tests
}

func NewTsubasaSidecar(dataDir string, logger *slog.Logger) *TsubasaSidecar {
	if logger == nil {
		logger = slog.Default()
	}
	return &TsubasaSidecar{
		dataDir:        dataDir,
		logger:         logger,
		preflightDelay: 2200 * time.Millisecond,
	}
}

func (t *TsubasaSidecar) SetMasterFetch(baseURL, certSHA256 string, insecureSkipVerify bool) {
	t.mu.Lock()
	t.masterBaseURL = baseURL
	t.certSHA256 = certSHA256
	t.insecureTLS = insecureSkipVerify
	t.mu.Unlock()
}

func (t *TsubasaSidecar) statePath() string {
	return procadopt.StatePath(t.dataDir, "tsubasa")
}

func (t *TsubasaSidecar) logPath() string {
	return procadopt.LogPath(t.dataDir, "tsubasa")
}

func (t *TsubasaSidecar) binPath() string {
	return filepath.Join(t.dataDir, "bin", "tsubasa-tun")
}

func (t *TsubasaSidecar) backupBinPath() string {
	return filepath.Join(t.dataDir, "bin", "tsubasa-tun.bak")
}

func (t *TsubasaSidecar) watchAdoptedLocked(pid int, binPath string) {
	if t.adoptStop != nil {
		close(t.adoptStop)
	}
	stopCh := make(chan struct{})
	t.adoptedPID = pid
	t.adoptedBin = binPath
	t.adoptStop = stopCh
	go func() {
		tk := time.NewTicker(2 * time.Second)
		defer tk.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-tk.C:
				if !procadopt.VerifyAlive(pid, binPath) {
					t.mu.Lock()
					if t.adoptedPID == pid {
						t.running = false
						t.adoptedPID = 0
						t.adoptedBin = ""
						t.adoptStop = nil
						if detail := procadopt.ReadLastLogLine(t.logPath()); detail != "" {
							t.lastErr = detail
						} else {
							t.lastErr = "tsubasa-tun 进程已退出"
						}
						procadopt.RemoveState(t.statePath())
					}
					t.mu.Unlock()
					return
				}
			}
		}
	}()
}

// Apply starts, updates, adopts, or stops the tsubasa-tun sidecar.
func (t *TsubasaSidecar) Apply(ctx context.Context, spec *InboundSpec) error {
	if spec == nil {
		t.mu.Lock()
		t.stopLocked()
		t.lastSpec = nil
		t.lastHash = ""
		t.lastErr = ""
		t.mu.Unlock()
		return nil
	}

	if runtime.GOOS != "linux" {
		err := fmt.Errorf("Tsubasa 服务端仅支持 Linux 主机（当前系统: %s）", runtime.GOOS)
		t.mu.Lock()
		t.lastErr = err.Error()
		t.mu.Unlock()
		return err
	}
	if os.Geteuid() != 0 {
		err := errors.New("Tsubasa 服务端需要 root 权限以创建 TUN 虚拟网卡 (tsub0) 与网关 NAT 转发")
		t.mu.Lock()
		t.lastErr = err.Error()
		t.mu.Unlock()
		return err
	}
	if _, err := os.Stat("/dev/net/tun"); err != nil {
		tunErr := errors.New("主机缺少 /dev/net/tun 设备，无法启动 Tsubasa TUN 隧道")
		t.mu.Lock()
		t.lastErr = tunErr.Error()
		t.mu.Unlock()
		return tunErr
	}

	args, err := BuildTsubasaServerArgs(*spec)
	if err != nil {
		t.mu.Lock()
		t.lastErr = err.Error()
		t.mu.Unlock()
		return err
	}
	cfgHash := procadopt.HashStrings(append([]string{spec.Password}, args...)...)

	t.mu.Lock()
	if t.running && t.lastHash == cfgHash {
		cp := *spec
		t.lastSpec = &cp
		t.mu.Unlock()
		return nil
	}
	t.mu.Unlock()

	binRes, err := t.ensureTsubasaBinary(ctx, false)
	if err != nil {
		t.mu.Lock()
		cp := *spec
		t.lastSpec = &cp
		t.lastErr = err.Error()
		t.mu.Unlock()
		return err
	}
	info, _ := ProbeTsubasaBinary(filepath.Dir(binRes.Path))
	stateHash := procadopt.HashStrings(binRes.Path, binRes.SHA256, cfgHash)

	t.mu.Lock()
	cp := *spec
	t.lastSpec = &cp
	t.binInfo = info

	// Zero-downtime OTA adopt
	if !t.running && !binRes.Updated {
		if pid, ok := procadopt.TryAdopt(t.statePath(), binRes.Path, stateHash); ok {
			t.running = true
			t.lastHash = cfgHash
			t.lastErr = ""
			t.watchAdoptedLocked(pid, binRes.Path)
			t.mu.Unlock()
			t.logger.Info("adopted running tsubasa-tun across OTA restart (zero-downtime)", "pid", pid, "version", info.Version)
			return nil
		}
	}

	err = t.startLocked(binRes.Path, args, spec.Password, cfgHash, stateHash)
	t.mu.Unlock()
	return err
}

func (t *TsubasaSidecar) startLocked(binPath string, args []string, password, cfgHash, stateHash string) error {
	t.stopLocked()
	cmd := exec.Command(binPath, args...)
	cmd.Env = append(os.Environ(), "TSUBASA_PASSWORD="+password)
	cmd.Stdout = os.Stdout
	var logFile *os.File
	if lf, lfErr := procadopt.OpenLogFile(t.dataDir, "tsubasa"); lfErr == nil {
		logFile = lf
		cmd.Stderr = lf
	} else {
		cmd.Stderr = os.Stderr
	}
	if err := cmd.Start(); err != nil {
		if logFile != nil {
			_ = logFile.Close()
		}
		t.lastErr = fmt.Sprintf("start tsubasa-tun: %v", err)
		return err
	}
	if logFile != nil {
		_ = logFile.Close()
	}
	_ = procadopt.SaveState(t.statePath(), procadopt.State{
		Name:       "tsubasa",
		PID:        cmd.Process.Pid,
		BinPath:    binPath,
		ConfigHash: stateHash,
	})
	done := make(chan struct{})
	t.cmd = cmd
	t.done = done
	t.running = true
	t.lastHash = cfgHash
	t.lastErr = ""

	go func(c *exec.Cmd, ch chan struct{}) {
		waitErr := c.Wait()
		close(ch)
		t.mu.Lock()
		if t.cmd == c {
			t.running = false
			t.cmd = nil
			t.done = nil
			procadopt.RemoveState(t.statePath())
			if waitErr != nil {
				detail := procadopt.ReadLastLogLine(t.logPath())
				if detail != "" {
					t.lastErr = fmt.Sprintf("%s (%v)", detail, waitErr)
				} else {
					t.lastErr = waitErr.Error()
				}
			}
		}
		t.mu.Unlock()
	}(cmd, done)

	return nil
}

// UpgradeAndVerify hot-updates tsubasa-tun (backing up the current working binary to `.bak` first),
// verifies `-version`, restarts the sidecar if active, and AUTOMATICALLY rolls back to `.bak`
// if the new binary crashes or rejects CLI flags within the preflight window.
func (t *TsubasaSidecar) UpgradeAndVerify(ctx context.Context) (TsubasaBinaryInfo, error) {
	dst := t.binPath()
	bak := t.backupBinPath()

	hadBackup := false
	if _, err := os.Stat(dst); err == nil {
		if err := copyFileAtomic(dst, bak, 0755); err == nil {
			hadBackup = true
		}
	}

	binRes, err := t.ensureTsubasaBinary(ctx, true)
	if err != nil {
		return TsubasaBinaryInfo{}, err
	}

	info, _ := ProbeTsubasaBinary(filepath.Dir(binRes.Path))
	if info.Version == "" {
		// New binary failed `-version` smoke test -> auto-rollback!
		if hadBackup {
			_ = copyFileAtomic(bak, dst, 0755)
		}
		return TsubasaBinaryInfo{}, errors.New("新版本 tsubasa-tun 自检 (-version) 失败，已自动回滚到旧版本")
	}

	t.mu.Lock()
	specCopy := t.lastSpec
	wasRunning := t.running || specCopy != nil
	delay := t.preflightDelay
	if delay <= 0 {
		delay = 2200 * time.Millisecond
	}
	t.mu.Unlock()

	if !wasRunning || specCopy == nil {
		t.mu.Lock()
		t.binInfo = info
		t.mu.Unlock()
		return info, nil
	}

	args, err := BuildTsubasaServerArgs(*specCopy)
	if err != nil {
		return info, err
	}
	cfgHash := procadopt.HashStrings(append([]string{specCopy.Password}, args...)...)
	stateHash := procadopt.HashStrings(binRes.Path, binRes.SHA256, cfgHash)

	t.mu.Lock()
	startErr := t.startLocked(binRes.Path, args, specCopy.Password, cfgHash, stateHash)
	doneCh := t.done
	t.binInfo = info
	t.mu.Unlock()

	if startErr == nil && doneCh != nil {
		select {
		case <-doneCh:
			// Process exited immediately during preflight window!
			startErr = errors.New("新内核启动后立即退出")
		case <-time.After(delay):
			// Healthy for entire preflight window!
		}
	}

	if startErr != nil {
		logTail := procadopt.ReadLastLogLine(t.logPath())
		errDetail := startErr.Error()
		if logTail != "" {
			errDetail = logTail
		}
		if hadBackup {
			t.logger.Warn("tsubasa-tun upgrade failed preflight, rolling back to .bak", "error", errDetail)
			if rbErr := copyFileAtomic(bak, dst, 0755); rbErr == nil {
				oldInfo, _ := ProbeTsubasaBinary(filepath.Dir(dst))
				oldSHA, _ := fileSHA256Hex(dst)
				oldStateHash := procadopt.HashStrings(dst, oldSHA, cfgHash)
				t.mu.Lock()
				_ = t.startLocked(dst, args, specCopy.Password, cfgHash, oldStateHash)
				t.binInfo = oldInfo
				t.lastErr = fmt.Sprintf("升级自检失败已自动回滚至 %s（原因: %s）", oldInfo.Version, errDetail)
				t.mu.Unlock()
				return oldInfo, fmt.Errorf("新版本 tsubasa-tun 启动自检失败（%s），已自动回滚至 %s", errDetail, oldInfo.Version)
			}
		}
		t.mu.Lock()
		t.lastErr = fmt.Sprintf("升级启动失败: %s", errDetail)
		t.mu.Unlock()
		return info, fmt.Errorf("新版本 tsubasa-tun 启动失败: %s", errDetail)
	}

	return info, nil
}

// Rollback restores `tsubasa-tun.bak` and restarts the sidecar if active.
func (t *TsubasaSidecar) Rollback(ctx context.Context) (TsubasaBinaryInfo, error) {
	dst := t.binPath()
	bak := t.backupBinPath()
	if _, err := os.Stat(bak); err != nil {
		return TsubasaBinaryInfo{}, errors.New("未找到可回滚的旧版备份文件 (tsubasa-tun.bak)")
	}
	if err := copyFileAtomic(bak, dst, 0755); err != nil {
		return TsubasaBinaryInfo{}, fmt.Errorf("恢复备份失败: %w", err)
	}
	info, _ := ProbeTsubasaBinary(filepath.Dir(dst))
	t.mu.Lock()
	specCopy := t.lastSpec
	t.binInfo = info
	t.lastErr = ""
	t.mu.Unlock()

	if specCopy != nil {
		args, err := BuildTsubasaServerArgs(*specCopy)
		if err != nil {
			return info, err
		}
		sha, _ := fileSHA256Hex(dst)
		cfgHash := procadopt.HashStrings(append([]string{specCopy.Password}, args...)...)
		stateHash := procadopt.HashStrings(dst, sha, cfgHash)
		t.mu.Lock()
		err = t.startLocked(dst, args, specCopy.Password, cfgHash, stateHash)
		t.mu.Unlock()
		if err != nil {
			return info, err
		}
	}
	return info, nil
}

func (t *TsubasaSidecar) DetachForOTA() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.adoptStop != nil {
		close(t.adoptStop)
		t.adoptStop = nil
	}
	t.cmd = nil
	t.done = nil
	t.adoptedPID = 0
	t.adoptedBin = ""
	t.running = false
}

func (t *TsubasaSidecar) Stop() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.stopLocked()
}

func (t *TsubasaSidecar) Uninstall() error {
	t.mu.Lock()
	t.stopLocked()
	t.lastSpec = nil
	t.lastHash = ""
	t.lastErr = ""
	t.binInfo = TsubasaBinaryInfo{}
	t.mu.Unlock()
	_ = os.Remove(t.binPath())
	_ = os.Remove(t.backupBinPath())
	return nil
}

func (t *TsubasaSidecar) stopLocked() {
	if t.adoptStop != nil {
		close(t.adoptStop)
		t.adoptStop = nil
	}
	if t.adoptedPID > 0 {
		procadopt.KillVerified(t.adoptedPID, t.adoptedBin)
		t.adoptedPID = 0
		t.adoptedBin = ""
	}
	if t.cmd != nil && t.cmd.Process != nil {
		_ = t.cmd.Process.Kill()
	}
	done := t.done
	t.cmd = nil
	t.done = nil
	t.running = false
	if done != nil {
		select {
		case <-done:
		case <-time.After(1500 * time.Millisecond):
		}
	}
	procadopt.CleanupStale(t.statePath(), t.binPath())
}

type TsubasaRuntimeSnapshot struct {
	Running   bool
	Version   string
	WireProto int
	FEC       string
	PortRange string
	LastErr   string
}

func (t *TsubasaSidecar) Snapshot() TsubasaRuntimeSnapshot {
	t.mu.Lock()
	defer t.mu.Unlock()
	info := t.binInfo
	if info.Version == "" {
		if probed, ok := ProbeTsubasaBinary(filepath.Join(t.dataDir, "bin")); ok {
			info = probed
			t.binInfo = probed
		}
	}
	portRange := ""
	if t.lastSpec != nil {
		portRange = TsubasaPortRangeLabel(*t.lastSpec)
	}
	return TsubasaRuntimeSnapshot{
		Running:   t.running,
		Version:   info.Version,
		WireProto: info.WireProto,
		FEC:       info.FEC,
		PortRange: portRange,
		LastErr:   t.lastErr,
	}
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
