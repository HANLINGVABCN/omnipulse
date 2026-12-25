package sshmgmt

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"golang.org/x/crypto/ssh"
)

var knownHostsMu sync.Mutex

// tofuHostKeyCallback enforces Trust-On-First-Use SSH host key verification persisted in knownHostsPath,
// preventing silent MITM key-substitution attacks on subsequent connections.
func tofuHostKeyCallback(knownHostsPath string) ssh.HostKeyCallback {
	return tofuHostKeyCallbackWithRotate(knownHostsPath, nil, nil)
}

func tofuHostKeyCallbackWithRotate(knownHostsPath string, shouldAutoRotate func() bool, logger *slog.Logger) ssh.HostKeyCallback {
	return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		if strings.TrimSpace(knownHostsPath) == "" {
			return nil
		}
		fp := "SHA256:" + base64.RawStdEncoding.EncodeToString(sha256Sum(key.Marshal()))
		entryKey := strings.ToLower(strings.TrimSpace(hostname)) + "|" + key.Type()

		knownHostsMu.Lock()
		defer knownHostsMu.Unlock()

		existing := make(map[string]string)
		if raw, err := os.ReadFile(knownHostsPath); err == nil {
			for _, line := range strings.Split(string(raw), "\n") {
				parts := strings.Fields(strings.TrimSpace(line))
				if len(parts) >= 2 {
					existing[parts[0]] = parts[1]
				}
			}
		}
		if prevFP, ok := existing[entryKey]; ok {
			if prevFP != fp {
				if shouldAutoRotate != nil && shouldAutoRotate() {
					if logger != nil {
						logger.Warn("auto-rotated SSH host key over authenticated Agent tunnel",
							"host", hostname, "key_type", key.Type(), "previous", prevFP, "fingerprint", fp)
					}
				} else {
					return fmt.Errorf("SSH 主机指纹变更（疑似中间人攻击）: %s 期望 %s 实际 %s", hostname, prevFP, fp)
				}
			} else {
				return nil
			}
		}
		existing[entryKey] = fp
		dir := filepath.Dir(knownHostsPath)
		_ = os.MkdirAll(dir, 0700)
		var sb strings.Builder
		for k, v := range existing {
			sb.WriteString(k + " " + v + "\n")
		}
		if tf, tErr := os.CreateTemp(dir, ".known_hosts-*.tmp"); tErr == nil {
			tmpPath := tf.Name()
			_ = tf.Chmod(0600)
			_, wErr := tf.WriteString(sb.String())
			cErr := tf.Close()
			if wErr == nil && cErr == nil {
				if rErr := os.Rename(tmpPath, knownHostsPath); rErr != nil {
					_ = os.Remove(tmpPath)
				}
			} else {
				_ = os.Remove(tmpPath)
			}
		} else {
			_ = os.WriteFile(knownHostsPath, []byte(sb.String()), 0600)
		}
		return nil
	}
}

func sha256Sum(b []byte) []byte {
	s := sha256.Sum256(b)
	return s[:]
}

func defaultCheckOrigin(req *http.Request) bool {
	orig := strings.TrimSpace(req.Header.Get("Origin"))
	if orig == "" {
		return true
	}
	u, err := url.Parse(orig)
	if err != nil {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	if (scheme != "http" && scheme != "https") || u.User != nil || u.Host == "" {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(u.Host), strings.TrimSpace(req.Host))
}

type wsControlFrame struct {
	Type string `json:"type"`
	Cols int    `json:"cols"`
	Rows int    `json:"rows"`
	Data string `json:"data,omitempty"`
}

// ServeWSTerminal bridges a browser WebSocket directly to an interactive SSH PTY session (legacy wrapper).
func ServeWSTerminal(
	w http.ResponseWriter,
	r *http.Request,
	host string,
	port int,
	username string,
	privateKeyPEM string,
	password string,
	logger *slog.Logger,
) {
	ServeWSTerminalSecure(w, r, host, port, username, privateKeyPEM, password, "", nil, logger)
}

// ServeWSTerminalSecure bridges a browser WebSocket to an interactive SSH PTY session with
// Same-Origin enforcement and TOFU SSH host key verification.
func ServeWSTerminalSecure(
	w http.ResponseWriter,
	r *http.Request,
	host string,
	port int,
	username string,
	privateKeyPEM string,
	password string,
	knownHostsPath string,
	checkOrigin func(*http.Request) bool,
	logger *slog.Logger,
) {
	ServeWSTerminalWithDialer(w, r, host, port, username, privateKeyPEM, password, knownHostsPath, "", nil, checkOrigin, logger)
}

// ServeWSTerminalWithDialer bridges a browser WebSocket to an interactive SSH PTY session,
// optionally dialing over a custom transport (such as the unified Agent WSS tunnel).
func ServeWSTerminalWithDialer(
	w http.ResponseWriter,
	r *http.Request,
	host string,
	port int,
	username string,
	privateKeyPEM string,
	password string,
	knownHostsPath string,
	hostKeyID string,
	dialFn func(ctx context.Context) (net.Conn, string, error),
	checkOrigin func(*http.Request) bool,
	logger *slog.Logger,
) {
	ServeWSTerminalWithTunnelDialer(w, r, host, port, username, privateKeyPEM, password, knownHostsPath, hostKeyID, dialFn, nil, checkOrigin, logger)
}

// ServeWSTerminalWithTunnelDialer is like ServeWSTerminalWithDialer but allows callers to enable
// automatic host-key rotation ONLY when the active transport is an authenticated Agent tunnel.
func ServeWSTerminalWithTunnelDialer(
	w http.ResponseWriter,
	r *http.Request,
	host string,
	port int,
	username string,
	privateKeyPEM string,
	password string,
	knownHostsPath string,
	hostKeyID string,
	dialFn func(ctx context.Context) (net.Conn, string, error),
	shouldAutoRotateHostKey func() bool,
	checkOrigin func(*http.Request) bool,
	logger *slog.Logger,
) {
	if checkOrigin == nil {
		checkOrigin = defaultCheckOrigin
	}
	upgrader := websocket.Upgrader{
		CheckOrigin: checkOrigin,
	}
	wsConn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer func() { _ = wsConn.Close() }()

	var writeMu sync.Mutex
	sendText := func(s string) {
		writeMu.Lock()
		defer writeMu.Unlock()
		_ = wsConn.SetWriteDeadline(time.Now().Add(10 * time.Second))
		_ = wsConn.WriteMessage(websocket.TextMessage, []byte(s))
	}

	if port <= 0 {
		port = 22
	}
	if username == "" {
		username = "root"
	}

	var authMethods []ssh.AuthMethod
	if privateKeyPEM != "" {
		if signer, err := ssh.ParsePrivateKey([]byte(privateKeyPEM)); err == nil {
			authMethods = append(authMethods, ssh.PublicKeys(signer))
		}
	}
	if password != "" {
		authMethods = append(authMethods, ssh.Password(password))
	}
	if len(authMethods) == 0 {
		sendText("\r\n[OmniPulse SSH] 未配置可用 SSH 密钥或密码\r\n")
		return
	}

	clientCfg := &ssh.ClientConfig{
		User:            username,
		Auth:            authMethods,
		HostKeyCallback: tofuHostKeyCallbackWithRotate(knownHostsPath, shouldAutoRotateHostKey, logger),
		Timeout:         12 * time.Second,
	}

	addr := net.JoinHostPort(host, strconv.Itoa(port))
	var sshClient *ssh.Client
	if dialFn != nil {
		sendText(fmt.Sprintf("\r\n[OmniPulse SSH] 正在连接 %s (:%d) ...\r\n", username, port))
		rawConn, label, dErr := dialFn(r.Context())
		if dErr != nil {
			sendText(fmt.Sprintf("\r\n[OmniPulse SSH] 连接失败: %v\r\n", dErr))
			return
		}
		if label != "" {
			addr = label
			sendText(fmt.Sprintf("[OmniPulse SSH] 通道已建立 (%s)\r\n", label))
		}
		hkAddr := strings.TrimSpace(hostKeyID)
		if hkAddr == "" {
			hkAddr = addr
		}
		c, chans, reqs, sErr := ssh.NewClientConn(rawConn, hkAddr, clientCfg)
		if sErr != nil {
			_ = rawConn.Close()
			sendText(fmt.Sprintf("\r\n[OmniPulse SSH] SSH 握手失败: %v\r\n", sErr))
			return
		}
		sshClient = ssh.NewClient(c, chans, reqs)
	} else {
		sendText(fmt.Sprintf("\r\n[OmniPulse SSH] 正在连接 %s@%s ...\r\n", username, addr))
		sshClient, err = ssh.Dial("tcp", addr, clientCfg)
		if err != nil {
			sendText(fmt.Sprintf("\r\n[OmniPulse SSH] 连接失败: %v\r\n", err))
			return
		}
	}
	defer func() { _ = sshClient.Close() }()

	sess, err := sshClient.NewSession()
	if err != nil {
		sendText(fmt.Sprintf("\r\n[OmniPulse SSH] 创建会话失败: %v\r\n", err))
		return
	}
	defer func() { _ = sess.Close() }()

	modes := ssh.TerminalModes{
		ssh.ECHO:          1,
		ssh.TTY_OP_ISPEED: 14400,
		ssh.TTY_OP_OSPEED: 14400,
	}
	if err := sess.RequestPty("xterm-256color", 32, 110, modes); err != nil {
		sendText(fmt.Sprintf("\r\n[OmniPulse SSH] 申请 PTY 失败: %v\r\n", err))
		return
	}

	stdin, err := sess.StdinPipe()
	if err != nil {
		return
	}
	stdout, err := sess.StdoutPipe()
	if err != nil {
		return
	}
	stderr, err := sess.StderrPipe()
	if err != nil {
		return
	}
	if err := sess.Shell(); err != nil {
		sendText(fmt.Sprintf("\r\n[OmniPulse SSH] 启动 Shell 失败: %v\r\n", err))
		return
	}

	pumpOut := func(rd io.Reader) {
		buf := make([]byte, 4096)
		for {
			n, rErr := rd.Read(buf)
			if n > 0 {
				sendText(string(buf[:n]))
			}
			if rErr != nil {
				return
			}
		}
	}
	go pumpOut(stdout)
	go pumpOut(stderr)

	doneCh := make(chan struct{})
	go func() {
		_ = sess.Wait()
		close(doneCh)
	}()

	go func() {
		<-doneCh
		sendText("\r\n[OmniPulse SSH] 会话已结束\r\n")
		_ = wsConn.Close()
	}()

	for {
		mt, raw, err := wsConn.ReadMessage()
		if err != nil {
			break
		}
		if mt == websocket.TextMessage && len(raw) > 0 && raw[0] == '{' {
			var ctl wsControlFrame
			if json.Unmarshal(raw, &ctl) == nil {
				switch ctl.Type {
				case "resize":
					if ctl.Cols > 0 && ctl.Rows > 0 {
						_ = sess.WindowChange(ctl.Rows, ctl.Cols)
					}
					continue
				case "input":
					_, _ = stdin.Write([]byte(ctl.Data))
					continue
				}
			}
		}
		_, _ = stdin.Write(raw)
	}
	if logger != nil {
		logger.Debug("web ssh session closed", "addr", addr)
	}
}
