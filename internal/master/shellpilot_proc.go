package master

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/binfetch"
	"github.com/HANLINGVABCN/omnipulse/internal/config"
	"github.com/HANLINGVABCN/omnipulse/internal/security"
	"github.com/gorilla/websocket"
)

// ShellPilotEngine supervises the native embedded ShellPilot backend over a local Unix Domain Socket
// so ShellPilot requires zero standalone TCP port and shares OmniPulse's main HTTP port for both UI and MCP.
type ShellPilotEngine struct {
	cfg           *config.MasterConfig
	logger        *slog.Logger
	secret        string
	sockPath      string
	dataDir       string
	binPath       string
	sharedBaseURL string
	mcpMount      string
	transport     *http.Transport

	mu        sync.RWMutex
	startOnce sync.Once
	running bool
	pid     int
	lastErr string
	started time.Time
}

func NewShellPilotEngine(cfg *config.MasterConfig, logger *slog.Logger) *ShellPilotEngine {
	secret, err := security.GenerateSecretHex(32)
	if err != nil {
		secret = fmt.Sprintf("op-embed-%d-%d", time.Now().UnixNano(), os.Getpid())
	}

	baseDir := filepath.Dir(cfg.DatabasePath)
	if baseDir == "" || baseDir == "." {
		baseDir = os.TempDir()
	}

	sockPath := strings.TrimSpace(cfg.ShellPilotSync.UnixSocket)
	if sockPath == "" {
		sockPath = filepath.Join(baseDir, "shellpilot.sock")
	}

	dataDir := strings.TrimSpace(cfg.ShellPilotSync.DataDir)
	if dataDir == "" {
		if st, sErr := os.Stat("/var/lib/omnipulse-shellpilot"); sErr == nil && st.IsDir() {
			dataDir = "/var/lib/omnipulse-shellpilot"
		} else {
			dataDir = filepath.Join(baseDir, "shellpilot")
		}
	}

	binPath := resolveShellPilotBinary(cfg)
	sharedBase := deriveSharedBaseURL(cfg)

	dialer := &net.Dialer{Timeout: 5 * time.Second}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", sockPath)
		},
		MaxIdleConns:        64,
		MaxIdleConnsPerHost: 64,
		IdleConnTimeout:     90 * time.Second,
	}

	return &ShellPilotEngine{
		cfg:           cfg,
		logger:        logger,
		secret:        secret,
		sockPath:      sockPath,
		dataDir:       dataDir,
		binPath:       binPath,
		sharedBaseURL: sharedBase,
		mcpMount:      "/shellpilot",
		transport:     tr,
	}
}

func resolveShellPilotBinary(cfg *config.MasterConfig) string {
	candidates := []string{}
	if p := strings.TrimSpace(cfg.ShellPilotSync.BinaryPath); p != "" {
		candidates = append(candidates, p)
	}
	if cfg.ReleasesDir != "" {
		candidates = append(candidates,
			filepath.Join(cfg.ReleasesDir, "shellpilot-linux-"+runtime.GOARCH),
			filepath.Join(cfg.ReleasesDir, "shellpilot"),
		)
	}
	if exe, err := os.Executable(); err == nil {
		candidates = append(candidates, filepath.Join(filepath.Dir(exe), "shellpilot"))
	}
	candidates = append(candidates, "/usr/local/bin/shellpilot")
	for _, c := range candidates {
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			return c
		}
	}
	if p, err := exec.LookPath("shellpilot"); err == nil {
		return p
	}
	return ""
}

func deriveSharedBaseURL(cfg *config.MasterConfig) string {
	scheme := "http"
	if cfg.TLS.Enabled || cfg.TLS.AutoSelfSigned {
		scheme = "https"
	}
	_, port, err := net.SplitHostPort(strings.TrimSpace(cfg.Listen))
	if err != nil || port == "" {
		port = "18443"
	}
	return fmt.Sprintf("%s://127.0.0.1:%s", scheme, port)
}

func (e *ShellPilotEngine) HasBinary() bool {
	return e != nil && e.binPath != ""
}

func (e *ShellPilotEngine) SocketPath() string {
	if e == nil {
		return ""
	}
	return e.sockPath
}

func (e *ShellPilotEngine) Secret() string {
	if e == nil {
		return ""
	}
	return e.secret
}

func (e *ShellPilotEngine) MCPMount() string {
	if e == nil || e.mcpMount == "" {
		return "/shellpilot"
	}
	return e.mcpMount
}

// MatchesMCPPrefix checks whether prefix matches the current ShellPilot MCP random prefix in constant time.
func (e *ShellPilotEngine) MatchesMCPPrefix(prefix string) bool {
	if e == nil || prefix == "" {
		return false
	}
	raw, err := os.ReadFile(filepath.Join(e.dataDir, "mcp-http-auth.json"))
	if err != nil {
		return false
	}
	var m struct {
		PathPrefix string `json:"pathPrefix"`
	}
	if json.Unmarshal(raw, &m) != nil || m.PathPrefix == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(prefix), []byte(m.PathPrefix)) == 1
}

func (e *ShellPilotEngine) Transport() *http.Transport {
	if e == nil {
		return nil
	}
	return e.transport
}

func (e *ShellPilotEngine) HTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Transport: e.transport,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func (e *ShellPilotEngine) DialWS(ctx context.Context, subPath, rawQuery string, extra http.Header) (*websocket.Conn, *http.Response, error) {
	dialHost := "shellpilot.local"
	if extra != nil {
		if h := strings.TrimSpace(extra.Get("Host")); h != "" {
			dialHost = h
		}
	}
	u := "ws://" + dialHost + subPath
	if rawQuery != "" {
		u += "?" + rawQuery
	}
	hdr := http.Header{}
	for k, vals := range extra {
		if strings.EqualFold(k, "Host") {
			continue
		}
		for _, v := range vals {
			hdr.Add(k, v)
		}
	}
	hdr.Set("X-OmniPulse-Secret", e.secret)
	dialer := websocket.Dialer{
		HandshakeTimeout: 10 * time.Second,
		NetDialContext: func(dctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(dctx, "unix", e.sockPath)
		},
	}
	return dialer.DialContext(ctx, u, hdr)
}

func (e *ShellPilotEngine) IsRunning() bool {
	if e == nil {
		return false
	}
	e.mu.RLock()
	r := e.running
	e.mu.RUnlock()
	if !r {
		return false
	}
	_, err := os.Stat(e.sockPath)
	return err == nil
}

func (e *ShellPilotEngine) Status() map[string]any {
	if e == nil {
		return map[string]any{"running": false, "mode": "disabled"}
	}
	e.mu.RLock()
	running := e.running
	pid := e.pid
	lastErr := e.lastErr
	started := e.started
	e.mu.RUnlock()

	mcpPrefix := ""
	if raw, err := os.ReadFile(filepath.Join(e.dataDir, "mcp-http-auth.json")); err == nil {
		var m struct {
			PathPrefix string `json:"pathPrefix"`
		}
		if json.Unmarshal(raw, &m) == nil {
			mcpPrefix = m.PathPrefix
		}
	}
	mcpEnabled := false
	if raw, err := os.ReadFile(filepath.Join(e.dataDir, "settings.json")); err == nil {
		var st struct {
			MCPEnabled bool `json:"mcpEnabled"`
		}
		if json.Unmarshal(raw, &st) == nil {
			mcpEnabled = st.MCPEnabled
		}
	}

	return map[string]any{
		"running":        running,
		"mode":           "embedded",
		"binary":         e.binPath,
		"data_dir":       e.dataDir,
		"unix_socket":    e.sockPath,
		"pid":            pid,
		"last_err":       lastErr,
		"started_at":     started,
		"mcp_mount":      e.mcpMount,
		"mcp_prefix":     mcpPrefix,
		"mcp_enabled":    mcpEnabled,
		"shared_base":    e.sharedBaseURL,
		"standalone_tcp": false,
	}
}

func (e *ShellPilotEngine) Start(ctx context.Context) {
	if e == nil {
		return
	}
	if e.binPath == "" {
		e.mu.Lock()
		e.lastErr = "未检测到 shellpilot 二进制（请将 shellpilot 放入 /usr/local/bin/shellpilot 或 releases 目录）"
		e.mu.Unlock()
		if e.logger != nil {
			e.logger.Warn("embedded shellpilot binary not found; built-in terminal disabled")
		}
		return
	}
	e.startOnce.Do(func() { go e.supervise(ctx) })
}

func (e *ShellPilotEngine) supervise(ctx context.Context) {
	backoff := time.Second
	for {
		if ctx.Err() != nil {
			return
		}
		if err := os.MkdirAll(e.dataDir, 0700); err != nil {
			e.setErr(fmt.Sprintf("创建 ShellPilot 数据目录失败: %v", err))
			select {
			case <-ctx.Done():
				return
			case <-time.After(5 * time.Second):
				continue
			}
		}
		_ = os.Chmod(e.dataDir, 0700)
		for _, sf := range []string{"hosts.json", "mcp-http-auth.json", "mcp-oauth.json", "cli-tokens.json", "web-auth.json", "settings.json", "audit.log"} {
			_ = os.Chmod(filepath.Join(e.dataDir, sf), 0600)
		}
		_ = os.MkdirAll(filepath.Dir(e.sockPath), 0700)
		_ = os.Chmod(filepath.Dir(e.sockPath), 0700)
		_ = os.Remove(e.sockPath)

		cmd := exec.Command(e.binPath, "serve", "--unix-socket", e.sockPath, "--data-dir", e.dataDir)
		cmd.Env = append(os.Environ(),
			"SHELLPILOT_DATA="+e.dataDir,
			"SHELLPILOT_UNIX_SOCKET="+e.sockPath,
			"SHELLPILOT_EMBEDDED_SECRET="+e.secret,
			"SHELLPILOT_MCP_MOUNT="+e.mcpMount,
			"SHELLPILOT_SHARED_BASE_URL="+e.sharedBaseURL,
			"SHELLPILOT_PROBE_INTERVAL_SEC=15",
			"SHELLPILOT_PROBE_IDLE_INTERVAL_SEC=120",
		)
		tail := binfetch.NewTailBuffer(4096, nil)
		cmd.Stdout = tail
		cmd.Stderr = tail

		if err := cmd.Start(); err != nil {
			e.setErr(fmt.Sprintf("启动内置 ShellPilot 引擎失败: %v", err))
			if e.logger != nil {
				e.logger.Warn("failed to start embedded shellpilot", "error", err, "bin", e.binPath)
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
				if backoff < 15*time.Second {
					backoff *= 2
				}
				continue
			}
		}

		e.mu.Lock()
		e.running = true
		e.pid = cmd.Process.Pid
		e.lastErr = ""
		e.started = time.Now()
		e.mu.Unlock()
		if e.logger != nil {
			e.logger.Info("embedded shellpilot engine started (zero TCP port)", "pid", cmd.Process.Pid, "socket", e.sockPath, "data_dir", e.dataDir)
		}

		waitCh := make(chan error, 1)
		go func() { waitCh <- cmd.Wait() }()

		select {
		case <-ctx.Done():
			_ = cmd.Process.Signal(syscall.SIGTERM)
			select {
			case <-waitCh:
			case <-time.After(3 * time.Second):
				_ = cmd.Process.Kill()
				<-waitCh
			}
			_ = os.Remove(e.sockPath)
			e.mu.Lock()
			e.running = false
			e.pid = 0
			e.mu.Unlock()
			return
		case err := <-waitCh:
			_ = os.Remove(e.sockPath)
			msg := tail.LastLine()
			if err != nil {
				if msg != "" {
					msg = fmt.Sprintf("%s (%v)", msg, err)
				} else {
					msg = err.Error()
				}
			}
			e.mu.Lock()
			e.running = false
			e.pid = 0
			e.lastErr = msg
			e.mu.Unlock()
			if e.logger != nil {
				e.logger.Warn("embedded shellpilot exited; restarting", "error", msg)
			}
			if time.Since(e.started) > 15*time.Second {
				backoff = time.Second
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
				if backoff < 15*time.Second {
					backoff *= 2
				}
			}
		}
	}
}

func (e *ShellPilotEngine) setErr(msg string) {
	e.mu.Lock()
	e.running = false
	e.pid = 0
	e.lastErr = msg
	e.mu.Unlock()
}
