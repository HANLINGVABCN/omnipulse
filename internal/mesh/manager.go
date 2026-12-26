package mesh

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/binfetch"
	"github.com/HANLINGVABCN/omnipulse/internal/procadopt"
	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
)

const easytierFallbackVersion = "2.6.4"

func hostSupportsIPv6Listen() bool {
	ln, err := net.Listen("tcp6", "[::]:0")
	if err != nil {
		return false
	}
	_ = ln.Close()
	return true
}

// BuildEasyTierArgs builds deterministic CLI flags for easytier-core.
// It ALWAYS passes --enable-exit-node=false and --dev-name et0 to guarantee zero default-route hijacking.
func BuildEasyTierArgs(nodeID string, cfg protocol.MeshAgentConfig) []string {
	mask := cfg.SubnetMask
	if mask <= 0 || mask > 30 {
		mask = 16
	}
	port := cfg.ListenPort
	if port <= 0 || port > 65535 {
		port = 11010
	}
	args := []string{
		"--hostname", nodeID,
		"--network-name", cfg.NetworkName,
	}
	if cfg.IPMode == "dhcp" || strings.TrimSpace(cfg.MeshIP) == "" {
		args = append(args, "-d")
	} else {
		args = append(args, "--ipv4", fmt.Sprintf("%s/%d", cfg.MeshIP, mask))
	}
	if cfg.StealthRelay {
		// Domestic / anti-censorship stealth relay client mode:
		// Connects solely over HTTPS/WSS 443 relay with zero open ports, zero P2P/UDP/TCP hole-punching, and zero STUN probes.
		args = append(args,
			"--dev-name", "et0",
			"--no-listener",
			"--disable-p2p", "true",
			"--disable-udp-hole-punching", "true",
			"--disable-tcp-hole-punching", "true",
			"--disable-sym-hole-punching", "true",
			"--disable-upnp", "true",
			"--bind-device", "false",
			"--stun-servers", "",
		)
	} else {
		listeners := []string{
			fmt.Sprintf("tcp://0.0.0.0:%d", port),
			fmt.Sprintf("udp://0.0.0.0:%d", port),
		}
		if hostSupportsIPv6Listen() {
			listeners = append(listeners,
				fmt.Sprintf("tcp://[::]:%d", port),
				fmt.Sprintf("udp://[::]:%d", port),
			)
		}
		if cfg.Role == "relay" && cfg.WSListenPort > 0 && cfg.WSListenPort <= 65535 {
			listeners = append(listeners, fmt.Sprintf("ws://127.0.0.1:%d", cfg.WSListenPort))
		}
		args = append(args, "--dev-name", "et0", "--listeners")
		args = append(args, listeners...)
	}
	args = append(args,
		"--rpc-portal", "127.0.0.1:15888",
		"--rpc-portal-whitelist", "127.0.0.1/32,::1/128",
		"--enable-exit-node=false",
		"--no-tun=false",
		"--private-mode", "true",
	)
	if !cfg.StealthRelay && cfg.Role == "relay" && strings.TrimSpace(cfg.NetworkName) != "" {
		args = append(args, "--relay-network-whitelist", strings.TrimSpace(cfg.NetworkName))
	}
	for _, peer := range cfg.RelayPeers {
		p := strings.TrimSpace(peer)
		if p != "" {
			args = append(args, "--peers", p)
		}
	}
	return args
}

type Manager struct {
	nodeID  string
	dataDir string
	logger  *slog.Logger

	mu             sync.Mutex
	cfg            *protocol.MeshAgentConfig
	cmd            *exec.Cmd
	done           chan struct{}
	adoptedPID     int
	adoptedBin     string
	adoptStop      chan struct{}
	running        bool
	lastErr        string
	selfPeer       *protocol.MeshPeerInfo
	peers          []protocol.MeshPeerInfo
	certSHA256     string
	insecureTLS    bool
	masterBaseURL  string
	lastCLIFetch   time.Time
	fwd            *Forwarder
	onStateChange  func(running bool, meshIP string)
}

func (m *Manager) statePath() string {
	return procadopt.StatePath(m.dataDir, "easytier")
}

func (m *Manager) logPath() string {
	return procadopt.LogPath(m.dataDir, "easytier")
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
					notify := false
					m.mu.Lock()
					if m.adoptedPID == pid {
						m.running = false
						m.adoptedPID = 0
						m.adoptedBin = ""
						m.adoptStop = nil
						m.selfPeer = nil
						m.peers = nil
						if detail := procadopt.ReadLastLogLine(m.logPath()); detail != "" {
							m.lastErr = detail
						} else {
							m.lastErr = "easytier-core 进程已退出"
						}
						procadopt.RemoveState(m.statePath())
						notify = true
					}
					m.mu.Unlock()
					if notify {
						m.notifyState(false, "")
					}
					return
				}
			}
		}
	}()
}

func NewManager(nodeID, dataDir string, logger *slog.Logger) *Manager {
	if logger == nil {
		logger = slog.Default()
	}
	return &Manager{
		nodeID:  nodeID,
		dataDir: dataDir,
		logger:  logger,
		fwd:     NewForwarder(logger),
	}
}

func (m *Manager) effectiveMeshIPLocked() string {
	if m.selfPeer != nil && strings.TrimSpace(m.selfPeer.MeshIP) != "" {
		return strings.TrimSpace(m.selfPeer.MeshIP)
	}
	if m.cfg != nil && strings.TrimSpace(m.cfg.MeshIP) != "" {
		return strings.TrimSpace(m.cfg.MeshIP)
	}
	return ""
}

func (m *Manager) SetFetchTLS(certSHA256 string, insecureSkipVerify bool) {
	m.mu.Lock()
	m.certSHA256 = certSHA256
	m.insecureTLS = insecureSkipVerify
	m.mu.Unlock()
}

func (m *Manager) SetOnStateChange(fn func(running bool, meshIP string)) {
	m.mu.Lock()
	m.onStateChange = fn
	m.mu.Unlock()
}

func (m *Manager) notifyState(running bool, meshIP string) {
	m.mu.Lock()
	cb := m.onStateChange
	m.mu.Unlock()
	if cb != nil {
		go cb(running, meshIP)
	}
}

func (m *Manager) Apply(ctx context.Context, cfg *protocol.MeshAgentConfig, masterBaseURL string) error {
	m.mu.Lock()

	if cfg == nil || !cfg.Enabled || (cfg.IPMode != "dhcp" && strings.TrimSpace(cfg.MeshIP) == "") {
		wasRunning := m.running
		m.stopLocked()
		m.cfg = cfg
		m.lastErr = ""
		m.peers = nil
		m.mu.Unlock()
		if wasRunning {
			m.notifyState(false, "")
		}
		return nil
	}

	if m.cfg != nil && m.running && equalMeshCfg(*m.cfg, *cfg) {
		m.cfg.PortForwards = append([]protocol.MeshPortForwardRule(nil), cfg.PortForwards...)
		bindIP := m.effectiveMeshIPLocked()
		fwds := append([]protocol.MeshPortForwardRule(nil), cfg.PortForwards...)
		fwd := m.fwd
		m.mu.Unlock()
		if fwd != nil {
			go fwd.Reconcile(bindIP, fwds)
		}
		return nil
	}

	if strings.TrimSpace(masterBaseURL) != "" {
		m.masterBaseURL = strings.TrimSpace(masterBaseURL)
	}
	certPin := m.certSHA256
	insecure := m.insecureTLS
	m.mu.Unlock()

	binDir := filepath.Join(m.dataDir, "bin")
	binRes, err := binfetch.EnsureBinary(ctx, binfetch.Options{
		MasterBaseURL:      masterBaseURL,
		CertSHA256:         certPin,
		InsecureSkipVerify: insecure,
		BinDir:             binDir,
		RemoteName:         binfetch.PlatformRemoteName("easytier"),
		LocalName:          "easytier-core",
	})
	if err != nil && runtime.GOOS == "linux" {
		if _, ok := easyTierLinuxArch(runtime.GOARCH); ok {
			if corePath, dlErr := downloadOfficialEasyTier(ctx, binDir); dlErr == nil {
				binRes = binfetch.Result{Path: corePath, Updated: true}
				err = nil
				if m.logger != nil {
					m.logger.Info("downloaded easytier from official GitHub release fallback",
						"version", easytierFallbackVersion, "path", corePath)
				}
			} else {
				err = fmt.Errorf("未找到 easytier-core 且官方自动下载失败: %w（原错误: %v）", dlErr, err)
			}
		}
	}
	if err != nil {
		m.mu.Lock()
		m.lastErr = err.Error()
		m.mu.Unlock()
		return err
	}
	// Best-effort fetch easytier-cli in background if Master serves it.
	if masterBaseURL != "" {
		go func() {
			_, _ = binfetch.EnsureBinary(context.Background(), binfetch.Options{
				MasterBaseURL:      masterBaseURL,
				CertSHA256:         certPin,
				InsecureSkipVerify: insecure,
				BinDir:             filepath.Join(m.dataDir, "bin"),
				RemoteName:         binfetch.PlatformRemoteName("easytier-cli"),
				LocalName:          "easytier-cli",
			})
		}()
	}

	args := BuildEasyTierArgs(m.nodeID, *cfg)
	cfgHash := procadopt.HashStrings(binRes.Path, strings.Join(args, "\x00"), cfg.NetworkSecret)

	m.mu.Lock()
	// Zero-downtime OTA adopt: if easytier-core survived agent syscall.Exec with identical config, adopt it without dropping a single packet!
	if !m.running {
		if pid, ok := procadopt.TryAdopt(m.statePath(), binRes.Path, cfgHash); ok {
			cp := *cfg
			m.cfg = &cp
			m.running = true
			m.lastErr = ""
			m.watchAdoptedLocked(pid, binRes.Path)
			meshIP := cfg.MeshIP
			fwds := append([]protocol.MeshPortForwardRule(nil), cfg.PortForwards...)
			fwd := m.fwd
			m.mu.Unlock()
			m.logger.Info("adopted running easytier-core across OTA restart (zero-downtime)", "pid", pid, "mesh_ip", meshIP)
			m.notifyState(true, meshIP)
			if fwd != nil && len(fwds) > 0 && meshIP != "" {
				go fwd.Reconcile(meshIP, fwds)
			}
			return nil
		}
	}

	m.stopLocked()
	cp := *cfg
	m.cfg = &cp

	cmd := exec.Command(binRes.Path, args...)
	// Pass network secret via environment variable instead of CLI args so `ps aux` / `/proc/<pid>/cmdline` never exposes it.
	cmd.Env = append(os.Environ(), "ET_NETWORK_SECRET="+cfg.NetworkSecret)
	cmd.Stdout = os.Stdout
	var logFile *os.File
	if lf, lfErr := procadopt.OpenLogFile(m.dataDir, "easytier"); lfErr == nil {
		logFile = lf
		cmd.Stderr = lf
	} else {
		cmd.Stderr = os.Stderr
	}
	if err := cmd.Start(); err != nil {
		if logFile != nil {
			_ = logFile.Close()
		}
		m.lastErr = fmt.Sprintf("start easytier-core: %v", err)
		m.mu.Unlock()
		m.notifyState(false, "")
		return err
	}
	if logFile != nil {
		_ = logFile.Close()
	}
	_ = procadopt.SaveState(m.statePath(), procadopt.State{
		Name:       "easytier",
		PID:        cmd.Process.Pid,
		BinPath:    binRes.Path,
		ConfigHash: cfgHash,
	})
	done := make(chan struct{})
	m.cmd = cmd
	m.done = done
	m.running = true
	m.lastErr = ""
	meshIP := cfg.MeshIP
	m.mu.Unlock()

	m.notifyState(true, meshIP)
	if m.fwd != nil && len(cfg.PortForwards) > 0 {
		fwds := append([]protocol.MeshPortForwardRule(nil), cfg.PortForwards...)
		go func(ip string, rules []protocol.MeshPortForwardRule) {
			time.Sleep(1200 * time.Millisecond)
			if ip != "" {
				m.fwd.Reconcile(ip, rules)
			}
		}(meshIP, fwds)
	}

	go func(c *exec.Cmd, ch chan struct{}) {
		waitErr := c.Wait()
		close(ch)
		notifyStopped := false
		m.mu.Lock()
		if m.cmd == c {
			m.running = false
			m.cmd = nil
			m.done = nil
			m.selfPeer = nil
			m.peers = nil
			procadopt.RemoveState(m.statePath())
			notifyStopped = true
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
		if notifyStopped {
			m.notifyState(false, "")
		}
	}(cmd, done)

	return nil
}

// DetachForOTA releases in-process resources before Agent syscall.Exec while keeping
// the running easytier-core process alive for zero-downtime adoption by the new Agent.
func (m *Manager) DetachForOTA() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fwd != nil {
		m.fwd.StopAll()
	}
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

func (m *Manager) Stop() {
	m.mu.Lock()
	wasRunning := m.running
	m.stopLocked()
	m.mu.Unlock()
	if wasRunning {
		m.notifyState(false, "")
	}
}

func (m *Manager) Uninstall() error {
	m.Stop()
	m.mu.Lock()
	m.lastErr = ""
	m.peers = nil
	m.cfg = nil
	m.mu.Unlock()
	_ = os.Remove(filepath.Join(m.dataDir, "bin", "easytier-core"))
	_ = os.Remove(filepath.Join(m.dataDir, "bin", "easytier-cli"))
	return nil
}

func (m *Manager) stopLocked() {
	if m.fwd != nil {
		m.fwd.StopAll()
	}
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
	procadopt.CleanupStale(m.statePath(), filepath.Join(m.dataDir, "bin", "easytier-core"))
}

func (m *Manager) Status() *protocol.MeshRuntimeStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := &protocol.MeshRuntimeStatus{
		Running: m.running,
		LastErr: m.lastErr,
		Peers:   append([]protocol.MeshPeerInfo(nil), m.peers...),
	}
	if m.selfPeer != nil {
		cp := *m.selfPeer
		st.Self = &cp
	}
	if m.fwd != nil {
		st.Forwards = m.fwd.Status()
	}
	if m.cfg != nil {
		st.Enabled = m.cfg.Enabled
		st.MeshIP = m.cfg.MeshIP
		st.Role = m.cfg.Role
	}
	return st
}

func (m *Manager) RefreshPeers(ctx context.Context) {
	m.mu.Lock()
	running := m.running
	baseURL := m.masterBaseURL
	certPin := m.certSHA256
	insecure := m.insecureTLS
	lastFetch := m.lastCLIFetch
	m.mu.Unlock()
	if !running {
		return
	}
	cli := m.findCLI()
	if cli == "" {
		if baseURL != "" && time.Since(lastFetch) >= time.Minute {
			m.mu.Lock()
			m.lastCLIFetch = time.Now()
			m.mu.Unlock()
			go func() {
				_, _ = binfetch.EnsureBinary(context.Background(), binfetch.Options{
					MasterBaseURL:      baseURL,
					CertSHA256:         certPin,
					InsecureSkipVerify: insecure,
					BinDir:             filepath.Join(m.dataDir, "bin"),
					RemoteName:         binfetch.PlatformRemoteName("easytier-cli"),
					LocalName:          "easytier-cli",
				})
			}()
		}
		return
	}
	cctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, cli, "-p", "127.0.0.1:15888", "-o", "json", "peer").Output()
	if err != nil || len(out) == 0 {
		return
	}
	selfPeer, peers, ok := parseEasyTierPeersJSON(out)
	if !ok {
		return
	}
	m.mu.Lock()
	m.selfPeer = selfPeer
	m.peers = peers
	bindIP := m.effectiveMeshIPLocked()
	var fwds []protocol.MeshPortForwardRule
	if m.running && m.cfg != nil && len(m.cfg.PortForwards) > 0 {
		fwds = append([]protocol.MeshPortForwardRule(nil), m.cfg.PortForwards...)
	}
	fwd := m.fwd
	m.mu.Unlock()
	if fwd != nil && bindIP != "" && len(fwds) > 0 {
		fwd.Reconcile(bindIP, fwds)
	}
}

func parseFlexFloat(raw json.RawMessage) float64 {
	s := strings.TrimSpace(string(raw))
	if s == "" || s == "null" {
		return 0
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil {
		return f
	}
	var str string
	if json.Unmarshal(raw, &str) == nil {
		str = strings.TrimSpace(strings.TrimSuffix(str, "%"))
		str = strings.TrimSpace(strings.TrimSuffix(str, "ms"))
		if str == "" || str == "-" {
			return 0
		}
		if f, err := strconv.ParseFloat(str, 64); err == nil {
			return f
		}
	}
	return 0
}

func cleanDash(s string) string {
	s = strings.TrimSpace(s)
	if s == "-" || strings.EqualFold(s, "null") {
		return ""
	}
	return s
}

func parseFlexString(raw json.RawMessage) string {
	s := strings.TrimSpace(string(raw))
	if s == "" || s == "null" {
		return ""
	}
	var str string
	if json.Unmarshal(raw, &str) == nil {
		return cleanDash(str)
	}
	return cleanDash(s)
}

func parseEasyTierPeersJSON(out []byte) (*protocol.MeshPeerInfo, []protocol.MeshPeerInfo, bool) {
	var rawPeers []struct {
		Hostname    string          `json:"hostname"`
		IPv4        string          `json:"ipv4"`
		CIDR        string          `json:"cidr"`
		Cost        string          `json:"cost"`
		LatMs       json.RawMessage `json:"lat_ms"`
		LatUs       json.RawMessage `json:"lat_us"`
		LossRate    json.RawMessage `json:"loss_rate"`
		RxBytes     json.RawMessage `json:"rx_bytes"`
		TxBytes     json.RawMessage `json:"tx_bytes"`
		TunnelProto string          `json:"tunnel_proto"`
		NATType     string          `json:"nat_type"`
		Version     string          `json:"version"`
		ID          json.RawMessage `json:"id"`
	}
	if err := json.Unmarshal(out, &rawPeers); err != nil {
		return nil, nil, false
	}
	var selfPeer *protocol.MeshPeerInfo
	peers := make([]protocol.MeshPeerInfo, 0, len(rawPeers))
	for _, rp := range rawPeers {
		meshIP := strings.Split(strings.TrimSpace(rp.IPv4), "/")[0]
		if meshIP == "" || meshIP == "-" {
			meshIP = strings.Split(strings.TrimSpace(rp.CIDR), "/")[0]
		}
		meshIP = cleanDash(meshIP)
		costRaw := cleanDash(rp.Cost)
		costLow := strings.ToLower(costRaw)
		if costLow == "local" {
			sp := protocol.MeshPeerInfo{
				Hostname:    strings.TrimSpace(rp.Hostname),
				MeshIP:      meshIP,
				ConnType:    "local",
				Cost:        "Local",
				TunnelProto: cleanDash(rp.TunnelProto),
				NATType:     cleanDash(rp.NATType),
				Version:     cleanDash(rp.Version),
				PeerID:      parseFlexString(rp.ID),
			}
			selfPeer = &sp
			continue
		}
		ct := "p2p"
		if strings.Contains(costLow, "relay") {
			ct = "relay"
		}
		latMs := parseFlexFloat(rp.LatMs)
		if latMs == 0 {
			if us := parseFlexFloat(rp.LatUs); us > 0 {
				latMs = us / 1000.0
			}
		}
		peers = append(peers, protocol.MeshPeerInfo{
			Hostname:    strings.TrimSpace(rp.Hostname),
			MeshIP:      meshIP,
			ConnType:    ct,
			Cost:        costRaw,
			TunnelProto: cleanDash(rp.TunnelProto),
			LatencyMs:   latMs,
			LossRate:    parseLossRate(rp.LossRate),
			RxBytes:     parseFlexString(rp.RxBytes),
			TxBytes:     parseFlexString(rp.TxBytes),
			NATType:     cleanDash(rp.NATType),
			Version:     cleanDash(rp.Version),
			PeerID:      parseFlexString(rp.ID),
		})
	}
	return selfPeer, peers, true
}

func (m *Manager) findCLI() string {
	localCLI := filepath.Join(m.dataDir, "bin", "easytier-cli")
	if st, err := os.Stat(localCLI); err == nil && !st.IsDir() {
		return localCLI
	}
	if p, err := exec.LookPath("easytier-cli"); err == nil {
		return p
	}
	return ""
}

func equalMeshCfg(a, b protocol.MeshAgentConfig) bool {
	if a.Enabled != b.Enabled || a.NetworkName != b.NetworkName || a.NetworkSecret != b.NetworkSecret ||
		a.IPMode != b.IPMode || a.MeshIP != b.MeshIP || a.SubnetMask != b.SubnetMask || a.Role != b.Role ||
		a.ListenPort != b.ListenPort || a.WSListenPort != b.WSListenPort || a.StealthRelay != b.StealthRelay ||
		len(a.RelayPeers) != len(b.RelayPeers) {
		return false
	}
	for i := range a.RelayPeers {
		if a.RelayPeers[i] != b.RelayPeers[i] {
			return false
		}
	}
	return true
}

func parseLossRate(raw json.RawMessage) float64 {
	var str string
	if json.Unmarshal(raw, &str) == nil {
		trimmed := strings.TrimSpace(str)
		if trimmed == "" || trimmed == "-" {
			return 0
		}
		if strings.HasSuffix(trimmed, "%") {
			if f, err := strconv.ParseFloat(strings.TrimSpace(strings.TrimSuffix(trimmed, "%")), 64); err == nil {
				return f / 100.0
			}
			return 0
		}
		if f, err := strconv.ParseFloat(trimmed, 64); err == nil {
			return f
		}
		return 0
	}
	return parseFlexFloat(raw)
}

func easyTierLinuxArch(goarch string) (string, bool) {
	switch goarch {
	case "amd64":
		return "x86_64", true
	case "arm64":
		return "aarch64", true
	default:
		return "", false
	}
}

func downloadOfficialEasyTier(ctx context.Context, binDir string) (string, error) {
	arch, ok := easyTierLinuxArch(runtime.GOARCH)
	if !ok {
		return "", fmt.Errorf("unsupported arch for official EasyTier download: %s", runtime.GOARCH)
	}
	urlStr := fmt.Sprintf(
		"https://github.com/EasyTier/EasyTier/releases/download/v%s/easytier-linux-%s-v%s.zip",
		easytierFallbackVersion, arch, easytierFallbackVersion,
	)
	cctx, cancel := context.WithTimeout(ctx, 120*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, urlStr, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "OmniPulse-Agent/1.0")
	resp, err := (&http.Client{Timeout: 120 * time.Second}).Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("GitHub HTTP %d", resp.StatusCode)
	}
	const maxZipBytes = 120 << 20
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxZipBytes+1))
	if err != nil {
		return "", err
	}
	if int64(len(raw)) > maxZipBytes {
		return "", errors.New("easytier zip exceeds max allowed size")
	}
	corePath, _, err := extractEasyTierZip(raw, binDir)
	return corePath, err
}

func extractEasyTierZip(data []byte, binDir string) (corePath string, cliPath string, err error) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return "", "", fmt.Errorf("open easytier zip: %w", err)
	}
	if err := os.MkdirAll(binDir, 0755); err != nil {
		return "", "", err
	}
	const maxBinBytes = 100 << 20
	for _, zf := range zr.File {
		if zf.FileInfo().IsDir() {
			continue
		}
		base := filepath.Base(zf.Name)
		if base != "easytier-core" && base != "easytier-cli" {
			continue
		}
		rc, oErr := zf.Open()
		if oErr != nil {
			return "", "", oErr
		}
		dst := filepath.Join(binDir, base)
		tmp := dst + ".dl.tmp"
		f, cErr := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0755)
		if cErr != nil {
			_ = rc.Close()
			return "", "", cErr
		}
		n, copyErr := io.Copy(f, io.LimitReader(rc, maxBinBytes+1))
		_ = rc.Close()
		_ = f.Close()
		if copyErr != nil {
			_ = os.Remove(tmp)
			return "", "", copyErr
		}
		if n > maxBinBytes {
			_ = os.Remove(tmp)
			return "", "", fmt.Errorf("%s exceeds max allowed size", base)
		}
		_ = os.Chmod(tmp, 0755)
		if rErr := os.Rename(tmp, dst); rErr != nil {
			_ = os.Remove(tmp)
			return "", "", rErr
		}
		if base == "easytier-core" {
			corePath = dst
		} else {
			cliPath = dst
		}
	}
	if corePath == "" {
		return "", "", errors.New("easytier zip missing easytier-core binary")
	}
	return corePath, cliPath, nil
}
