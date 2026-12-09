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

	"github.com/HANLINGVABCN/omnipulse/internal/binfetch"
	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
)

// Manager manages the local sing-box daemon on edge nodes.
type Manager struct {
	dataDir string
	logger  *slog.Logger

	mu            sync.Mutex
	cmd           *exec.Cmd
	cancel        context.CancelFunc
	done          chan struct{}
	running       bool
	protocols     []string
	lastErr       string
	lastHash      string
	masterBaseURL string
	certSHA256    string
	insecureTLS   bool
}

func NewManager(dataDir string, logger *slog.Logger) *Manager {
	if logger == nil {
		logger = slog.Default()
	}
	return &Manager{dataDir: dataDir, logger: logger}
}

func (m *Manager) SetMasterFetch(baseURL, certSHA256 string, insecureSkipVerify bool) {
	m.mu.Lock()
	m.masterBaseURL = baseURL
	m.certSHA256 = certSHA256
	m.insecureTLS = insecureSkipVerify
	m.mu.Unlock()
}

func (m *Manager) Apply(ctx context.Context, cfg *protocol.ProxyAgentConfig) error {
	m.mu.Lock()

	var enabledSpecs []InboundSpec
	var protos []string
	if cfg != nil {
		for _, inb := range cfg.Inbounds {
			if !inb.Enabled {
				continue
			}
			spec, err := ParseInboundSpec(inb.ConfigJSON)
			if err != nil {
				continue
			}
			enabledSpecs = append(enabledSpecs, spec)
			protos = append(protos, inb.Protocol)
		}
	}

	if len(enabledSpecs) == 0 {
		m.stopLocked()
		m.protocols = nil
		m.lastErr = ""
		m.lastHash = ""
		m.mu.Unlock()
		return nil
	}

	sbDir := filepath.Join(m.dataDir, "singbox")
	if err := WriteCertFiles(enabledSpecs, sbDir); err != nil {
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
	rawCfg, err := RenderSingBoxConfigWithWARP(enabledSpecs, sbDir, warpCfg)
	if err != nil {
		m.lastErr = err.Error()
		m.mu.Unlock()
		return err
	}
	cfgHash := string(rawCfg)
	if m.running && m.lastHash == cfgHash {
		m.mu.Unlock()
		return nil
	}

	cfgPath := filepath.Join(sbDir, "config.json")
	if err := os.WriteFile(cfgPath, rawCfg, 0600); err != nil {
		m.lastErr = err.Error()
		m.mu.Unlock()
		return err
	}

	baseURL := m.masterBaseURL
	certPin := m.certSHA256
	insecure := m.insecureTLS
	m.mu.Unlock()

	binRes, err := binfetch.EnsureBinary(ctx, binfetch.Options{
		MasterBaseURL:      baseURL,
		CertSHA256:         certPin,
		InsecureSkipVerify: insecure,
		BinDir:             filepath.Join(m.dataDir, "bin"),
		RemoteName:         binfetch.PlatformRemoteName("sing-box"),
		LocalName:          "sing-box",
	})
	if err != nil {
		m.mu.Lock()
		m.protocols = protos
		m.lastHash = cfgHash
		m.lastErr = err.Error()
		m.mu.Unlock()
		return err
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	m.stopLocked()
	runCtx, cancel := context.WithCancel(ctx)
	m.cancel = cancel
	cmd := exec.CommandContext(runCtx, binRes.Path, "run", "-c", cfgPath)
	stderrTail := binfetch.NewTailBuffer(4096, os.Stderr)
	cmd.Stdout = os.Stdout
	cmd.Stderr = stderrTail
	if err := cmd.Start(); err != nil {
		cancel()
		m.lastErr = fmt.Sprintf("start sing-box: %v", err)
		return err
	}
	done := make(chan struct{})
	m.cmd = cmd
	m.done = done
	m.running = true
	m.protocols = protos
	m.lastHash = cfgHash
	m.lastErr = ""

	go func(c *exec.Cmd, tail *binfetch.TailBuffer, ch chan struct{}) {
		waitErr := c.Wait()
		close(ch)
		m.mu.Lock()
		if m.cmd == c {
			m.running = false
			if waitErr != nil && runCtx.Err() == nil {
				detail := tail.LastLine()
				if detail != "" {
					m.lastErr = fmt.Sprintf("%s (%v)", detail, waitErr)
				} else {
					m.lastErr = waitErr.Error()
				}
			}
		}
		m.mu.Unlock()
	}(cmd, stderrTail, done)

	return nil
}

func (m *Manager) Stop() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stopLocked()
}

func (m *Manager) Uninstall() error {
	m.mu.Lock()
	m.stopLocked()
	m.protocols = nil
	m.lastErr = ""
	m.lastHash = ""
	m.mu.Unlock()
	_ = os.Remove(filepath.Join(m.dataDir, "bin", "sing-box"))
	_ = os.Remove(filepath.Join(m.dataDir, "singbox", "config.json"))
	return nil
}

func (m *Manager) stopLocked() {
	if m.cancel != nil {
		m.cancel()
		m.cancel = nil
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
}

func (m *Manager) Status() *protocol.ProxyRuntimeStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	return &protocol.ProxyRuntimeStatus{
		Running:     m.running,
		ActiveCount: len(m.protocols),
		Protocols:   append([]string(nil), m.protocols...),
		LastErr:     m.lastErr,
	}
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
