package proxydeploy

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/procadopt"
	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
)

// Manager manages the local sing-box daemon and optional Tsubasa sidecar on edge nodes.
type Manager struct {
	dataDir string
	logger  *slog.Logger
	tsubasa *TsubasaSidecar

	mu            sync.Mutex
	applySeq      uint64
	cmd           *exec.Cmd
	done          chan struct{}
	adoptedPID    int
	adoptedBin    string
	adoptStop     chan struct{}
	running       bool
	protocols     []string
	lastErr        string
	lastHash       string
	lastCfg        *protocol.ProxyAgentConfig
	masterBaseURL  string
	certSHA256     string
	insecureTLS    bool
	preflightDelay time.Duration
}

func (m *Manager) statePath() string {
	return procadopt.StatePath(m.dataDir, "singbox")
}

func (m *Manager) logPath() string {
	return procadopt.LogPath(m.dataDir, "singbox")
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
							m.lastErr = "sing-box 进程已退出"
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
		dataDir: dataDir,
		logger:  logger,
		tsubasa: NewTsubasaSidecar(dataDir, logger),
	}
}

func (m *Manager) SetMasterFetch(baseURL, certSHA256 string, insecureSkipVerify bool) {
	m.mu.Lock()
	m.masterBaseURL = baseURL
	m.certSHA256 = certSHA256
	m.insecureTLS = insecureSkipVerify
	m.mu.Unlock()
	if m.tsubasa != nil {
		m.tsubasa.SetMasterFetch(baseURL, certSHA256, insecureSkipVerify)
	}
}

func (m *Manager) UpgradeTsubasa(ctx context.Context) (TsubasaBinaryInfo, error) {
	if m.tsubasa == nil {
		return TsubasaBinaryInfo{}, fmt.Errorf("tsubasa sidecar unavailable")
	}
	return m.tsubasa.UpgradeAndVerify(ctx)
}

func (m *Manager) RollbackTsubasa(ctx context.Context) (TsubasaBinaryInfo, error) {
	if m.tsubasa == nil {
		return TsubasaBinaryInfo{}, fmt.Errorf("tsubasa sidecar unavailable")
	}
	return m.tsubasa.Rollback(ctx)
}

// UpgradeSingBox hot-updates sing-box (backing up the current binary to sing-box.bak),
// smoke-tests `sing-box version` and `sing-box check -c config.json`, restarts if running,
// and automatically rolls back to sing-box.bak if verification or startup fails.
func (m *Manager) UpgradeSingBox(ctx context.Context) (SingBoxBinaryInfo, error) {
	m.mu.Lock()
	dataDir := m.dataDir
	wasRunning := m.running
	cfgCopy := m.lastCfg
	delay := m.preflightDelay
	if delay <= 0 {
		delay = 2200 * time.Millisecond
	}
	m.mu.Unlock()

	dst := filepath.Join(dataDir, "bin", "sing-box")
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

	binRes, err := m.ensureSingBoxBinaryForce(ctx, true)
	if err != nil {
		restoreBak()
		return SingBoxBinaryInfo{}, err
	}
	info, _ := ProbeSingBoxBinaryPath(binRes.Path)
	if info.Version == "" {
		restoreBak()
		return SingBoxBinaryInfo{}, fmt.Errorf("新版本 sing-box 自检 (version) 失败，已自动回滚到旧版本")
	}

	cfgPath := filepath.Join(dataDir, "singbox", "config.json")
	if st, sErr := os.Stat(cfgPath); sErr == nil && !st.IsDir() && st.Size() > 0 {
		cctx, cancel := context.WithTimeout(ctx, 8*time.Second)
		out, cErr := exec.CommandContext(cctx, binRes.Path, "check", "-c", cfgPath).CombinedOutput()
		cancel()
		if cErr != nil {
			restoreBak()
			oldInfo, _ := ProbeSingBoxBinaryPath(dst)
			return oldInfo, fmt.Errorf("新版本 sing-box (v%s) 配置自检失败，已自动回滚至 v%s: %s", info.Version, oldInfo.Version, strings.TrimSpace(string(out)))
		}
	}

	if !wasRunning || cfgCopy == nil {
		return info, nil
	}

	m.mu.Lock()
	m.stopLocked()
	m.lastHash = ""
	m.mu.Unlock()

	cp := *cfgCopy
	startErr := m.applyWithOptions(ctx, &cp, true)
	if startErr == nil {
		m.mu.Lock()
		doneCh := m.done
		m.mu.Unlock()
		if doneCh != nil {
			select {
			case <-doneCh:
				startErr = fmt.Errorf("新版本 sing-box 启动后立即退出")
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
			m.logger.Warn("sing-box upgrade failed preflight, rolling back to .bak", "error", errDetail)
			restoreBak()
			oldInfo, _ := ProbeSingBoxBinaryPath(dst)
			m.mu.Lock()
			m.stopLocked()
			m.lastHash = ""
			m.mu.Unlock()
			_ = m.applyWithOptions(ctx, &cp, true)
			return oldInfo, fmt.Errorf("新版本 sing-box 启动自检失败（%s），已自动回滚至 v%s", errDetail, oldInfo.Version)
		}
		return info, fmt.Errorf("新版本 sing-box 启动失败: %s", errDetail)
	}
	return info, nil
}

// RollbackSingBox restores sing-box.bak and restarts sing-box if active.
func (m *Manager) RollbackSingBox(ctx context.Context) (SingBoxBinaryInfo, error) {
	m.mu.Lock()
	dataDir := m.dataDir
	wasRunning := m.running
	cfgCopy := m.lastCfg
	m.mu.Unlock()

	dst := filepath.Join(dataDir, "bin", "sing-box")
	bak := dst + ".bak"
	if _, err := os.Stat(bak); err != nil {
		return SingBoxBinaryInfo{}, fmt.Errorf("未找到可回滚的旧版备份文件 (sing-box.bak)")
	}
	if err := copyFileAtomic(bak, dst, 0755); err != nil {
		return SingBoxBinaryInfo{}, fmt.Errorf("恢复 sing-box 备份失败: %w", err)
	}
	info, _ := ProbeSingBoxBinaryPath(dst)
	if wasRunning && cfgCopy != nil {
		m.mu.Lock()
		m.stopLocked()
		m.lastHash = ""
		m.mu.Unlock()
		cp := *cfgCopy
		if err := m.applyWithOptions(ctx, &cp, true); err != nil {
			return info, err
		}
	}
	return info, nil
}

func (m *Manager) Apply(ctx context.Context, cfg *protocol.ProxyAgentConfig) error {
	return m.applyWithOptions(ctx, cfg, false)
}

func (m *Manager) applyWithOptions(ctx context.Context, cfg *protocol.ProxyAgentConfig, localBinaryOnly bool) error {
	m.mu.Lock()
	m.applySeq++
	seq := m.applySeq
	m.mu.Unlock()

	var singboxSpecs []InboundSpec
	var singboxProtos []string
	var tsubasaSpec *InboundSpec
	if cfg != nil {
		for _, inb := range cfg.Inbounds {
			if !inb.Enabled {
				continue
			}
			spec, err := ParseInboundSpec(inb.ConfigJSON)
			if err != nil {
				continue
			}
			if spec.Protocol == "tsubasa" || inb.Protocol == "tsubasa" {
				cp := spec
				tsubasaSpec = &cp
				continue
			}
			singboxSpecs = append(singboxSpecs, spec)
			singboxProtos = append(singboxProtos, inb.Protocol)
		}
	}

	// Apply independent Tsubasa sidecar first/independently so sing-box and tsubasa never interfere.
	var tsubasaErr error
	if m.tsubasa != nil {
		tsubasaErr = m.tsubasa.Apply(ctx, tsubasaSpec)
	}

	m.mu.Lock()
	if m.applySeq != seq {
		m.mu.Unlock()
		return tsubasaErr
	}
	if cfg != nil {
		cpCfg := *cfg
		m.lastCfg = &cpCfg
	} else {
		m.lastCfg = nil
	}
	if len(singboxSpecs) == 0 {
		m.stopLocked()
		m.protocols = nil
		m.lastErr = ""
		m.lastHash = ""
		m.mu.Unlock()
		return tsubasaErr
	}

	sbDir := filepath.Join(m.dataDir, "singbox")
	if err := WriteCertFiles(singboxSpecs, sbDir); err != nil {
		m.lastErr = err.Error()
		m.mu.Unlock()
		return err
	}
	var warpCfg *WARPConfig
	if cfg != nil && len(cfg.WARPJSON) > 0 {
		if w, wErr := ParseWARPConfig(cfg.WARPJSON); wErr == nil {
			warpCfg = w
		}
	}
	rawCfg, err := RenderSingBoxConfigWithWARP(singboxSpecs, sbDir, warpCfg)
	if err != nil {
		m.lastErr = err.Error()
		m.mu.Unlock()
		return err
	}
	cfgHash := string(rawCfg)
	if m.running && m.lastHash == cfgHash {
		m.mu.Unlock()
		return tsubasaErr
	}

	cfgPath := filepath.Join(sbDir, "config.json")
	if err := os.WriteFile(cfgPath, rawCfg, 0600); err != nil {
		m.lastErr = err.Error()
		m.mu.Unlock()
		return err
	}

	m.mu.Unlock()

	var binPath string
	var binUpdated bool
	if localBinaryOnly {
		dst := filepath.Join(m.dataDir, "bin", "sing-box")
		if st, sErr := os.Stat(dst); sErr != nil || st.IsDir() {
			err = fmt.Errorf("local sing-box binary not found at %s", dst)
		} else {
			binPath = dst
		}
	} else {
		binRes, bErr := m.ensureSingBoxBinary(ctx)
		if bErr != nil {
			err = bErr
		} else {
			binPath = binRes.Path
			binUpdated = binRes.Updated
		}
	}
	if err != nil {
		m.mu.Lock()
		if m.applySeq == seq {
			m.protocols = singboxProtos
			m.lastHash = cfgHash
			m.lastErr = err.Error()
		}
		m.mu.Unlock()
		return err
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.applySeq != seq {
		m.logger.Info("discarding superseded sing-box Apply after binary download", "seq", seq, "latest", m.applySeq)
		return tsubasaErr
	}

	hashParts := []string{binPath, cfgHash}
	for _, sp := range singboxSpecs {
		if sp.CertPEM != "" || sp.KeyPEM != "" {
			hashParts = append(hashParts, sp.CertPEM, sp.KeyPEM)
		}
	}
	stateHash := procadopt.HashStrings(hashParts...)

	// Zero-downtime OTA adopt: if sing-box survived agent syscall.Exec with identical config, binary & certs, adopt it untouched!
	if !m.running && !binUpdated {
		if pid, ok := procadopt.TryAdopt(m.statePath(), binPath, stateHash); ok {
			m.running = true
			m.protocols = singboxProtos
			m.lastHash = cfgHash
			m.lastErr = ""
			m.watchAdoptedLocked(pid, binPath)
			m.logger.Info("adopted running sing-box across OTA restart (zero-downtime)", "pid", pid, "protocols", len(singboxProtos))
			return tsubasaErr
		}
	}

	m.stopLocked()
	cmd := exec.Command(binPath, "run", "-c", cfgPath)
	cmd.Stdout = os.Stdout
	var logFile *os.File
	if lf, lfErr := procadopt.OpenLogFile(m.dataDir, "singbox"); lfErr == nil {
		logFile = lf
		cmd.Stderr = lf
	} else {
		cmd.Stderr = os.Stderr
	}
	if err := cmd.Start(); err != nil {
		if logFile != nil {
			_ = logFile.Close()
		}
		m.lastErr = fmt.Sprintf("start sing-box: %v", err)
		return err
	}
	if logFile != nil {
		_ = logFile.Close()
	}
	_ = procadopt.SaveState(m.statePath(), procadopt.State{
		Name:       "singbox",
		PID:        cmd.Process.Pid,
		BinPath:    binPath,
		ConfigHash: stateHash,
	})
	done := make(chan struct{})
	m.cmd = cmd
	m.done = done
	m.running = true
	m.protocols = singboxProtos
	m.lastHash = cfgHash
	m.lastErr = ""

	go func(c *exec.Cmd, ch chan struct{}) {
		waitErr := c.Wait()
		close(ch)
		m.mu.Lock()
		if m.cmd == c {
			m.running = false
			m.cmd = nil
			m.done = nil
			procadopt.RemoveState(m.statePath())
			if waitErr != nil {
				detail := procadopt.ReadLastLogLine(m.logPath())
				if detail != "" {
					m.lastErr = fmt.Sprintf("%s (%v)", detail, waitErr)
				} else {
					m.lastErr = waitErr.Error()
				}
			}
		}
		m.mu.Unlock()
	}(cmd, done)

	return tsubasaErr
}

// DetachForOTA releases in-process handles before Agent syscall.Exec while keeping
// the running sing-box daemon alive for zero-downtime adoption by the new Agent.
func (m *Manager) DetachForOTA() {
	m.mu.Lock()
	if m.adoptStop != nil {
		close(m.adoptStop)
		m.adoptStop = nil
	}
	m.cmd = nil
	m.done = nil
	m.adoptedPID = 0
	m.adoptedBin = ""
	m.running = false
	m.mu.Unlock()
	if m.tsubasa != nil {
		m.tsubasa.DetachForOTA()
	}
}

func (m *Manager) Stop() {
	m.mu.Lock()
	m.applySeq++
	m.stopLocked()
	m.mu.Unlock()
	if m.tsubasa != nil {
		m.tsubasa.Stop()
	}
}

func (m *Manager) Uninstall() error {
	m.mu.Lock()
	m.applySeq++
	m.stopLocked()
	m.protocols = nil
	m.lastErr = ""
	m.lastHash = ""
	m.mu.Unlock()
	_ = os.Remove(filepath.Join(m.dataDir, "bin", "sing-box"))
	_ = os.Remove(filepath.Join(m.dataDir, "singbox", "config.json"))
	return nil
}

func (m *Manager) UninstallTsubasa() error {
	if m.tsubasa == nil {
		return nil
	}
	return m.tsubasa.Uninstall()
}

func (m *Manager) stopLocked() {
	if m.adoptStop != nil {
		close(m.adoptStop)
		m.adoptStop = nil
	}
	if m.adoptedPID > 0 {
		procadopt.KillVerified(m.adoptedPID, m.adoptedBin)
		m.adoptedPID = 0
		m.adoptedBin = ""
	}
	if m.cmd != nil && m.cmd.Process != nil {
		_ = m.cmd.Process.Kill()
	}
	done := m.done
	m.cmd = nil
	m.done = nil
	m.running = false
	if done != nil {
		select {
		case <-done:
		case <-time.After(1500 * time.Millisecond):
		}
	}
	procadopt.CleanupStale(m.statePath(), filepath.Join(m.dataDir, "bin", "sing-box"))
}

func (m *Manager) Status() *protocol.ProxyRuntimeStatus {
	m.mu.Lock()
	dataDir := m.dataDir
	running := m.running
	protos := append([]string(nil), m.protocols...)
	lastErr := m.lastErr
	m.mu.Unlock()

	st := &protocol.ProxyRuntimeStatus{
		Running:     running,
		ActiveCount: len(protos),
		Protocols:   protos,
		LastErr:     lastErr,
	}
	if info, ok := ProbeSingBoxBinary(filepath.Join(dataDir, "bin")); ok && info.Version != "" {
		st.SingBoxVersion = info.Version
	}
	if m.tsubasa != nil {
		ts := m.tsubasa.Snapshot()
		st.TsubasaRunning = ts.Running
		st.TsubasaVersion = ts.Version
		st.TsubasaWireProto = ts.WireProto
		st.TsubasaFEC = ts.FEC
		st.TsubasaPortRange = ts.PortRange
		st.TsubasaLastErr = ts.LastErr
		if ts.Running {
			st.Running = true
			st.Protocols = append(st.Protocols, "tsubasa")
			st.ActiveCount = len(st.Protocols)
		}
	}
	return st
}

func MarshalSpecJSON(s InboundSpec) json.RawMessage {
	b, _ := json.Marshal(s)
	return b
}

func TransportForProtocol(proto string) string {
	for _, c := range Catalog() {
		if c.ID == strings.TrimSpace(proto) {
			return c.Transport
		}
	}
	return "tcp"
}
