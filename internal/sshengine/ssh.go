package sshengine

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	maxOutputLimit = 64 * 1024
)

var (
	sshConnectTimeout      = 15 * time.Second
	sshSessionOpenTimeout  = 15 * time.Second
	sshKeepaliveInterval   = 15 * time.Second
	sshKeepaliveTimeout    = 20 * time.Second
	sshSessionCloseTimeout = 3 * time.Second
	errSessionOpenTimeout  = errors.New("ssh session open timeout")
)

type sshPool struct {
	engine *Engine

	mu    sync.Mutex
	conns map[string]*ssh.Client

	hostKeyMu sync.Mutex
}

func newSSHPool(engine *Engine) *sshPool {
	return &sshPool{
		engine: engine,
		conns:  make(map[string]*ssh.Client),
	}
}

func (p *sshPool) CloseHost(hostID string) {
	p.mu.Lock()
	c, ok := p.conns[hostID]
	delete(p.conns, hostID)
	p.mu.Unlock()
	if ok && c != nil {
		_ = c.Close()
	}
}

// evictClient removes target from the pool only if it is still the active entry for hostID,
// and closes target so any blocked NewSession / SendRequest calls unblock immediately.
func (p *sshPool) evictClient(hostID string, target *ssh.Client) {
	if target == nil {
		return
	}
	p.mu.Lock()
	if cur, ok := p.conns[hostID]; ok && cur == target {
		delete(p.conns, hostID)
	}
	p.mu.Unlock()
	_ = target.Close()
}

func (p *sshPool) CloseAll() {
	p.mu.Lock()
	all := make([]*ssh.Client, 0, len(p.conns))
	for id, c := range p.conns {
		if c != nil {
			all = append(all, c)
		}
		delete(p.conns, id)
	}
	p.mu.Unlock()
	for _, c := range all {
		_ = c.Close()
	}
}

func (p *sshPool) hostKeyCallback(cfg HostConfig, identityErr **HostKeyRecord) ssh.HostKeyCallback {
	return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		fp := ssh.FingerprintSHA256(key)
		rec := p.verifyHostKeyFingerprint(cfg, fp)
		if rec != nil {
			*identityErr = rec
			return fmt.Errorf("host key verification failed: %s", rec.Key)
		}
		return nil
	}
}

func (p *sshPool) hostKeyStorageKey(cfg HostConfig) string {
	if cfg.Managed && cfg.ManagedNodeID != "" {
		return "node:" + cfg.ManagedNodeID
	}
	port := cfg.Port
	if port <= 0 {
		port = 22
	}
	return fmt.Sprintf("%s:%d", strings.TrimSpace(cfg.Host), port)
}

func normalizeHostKeyFP(fp string) string {
	s := strings.TrimSpace(fp)
	s = strings.TrimPrefix(s, "SHA256:")
	s = strings.TrimRight(s, "=")
	return s
}

func (p *sshPool) verifyHostKeyFingerprint(cfg HostConfig, fingerprint string) *HostKeyRecord {
	key := p.hostKeyStorageKey(cfg)
	p.hostKeyMu.Lock()
	defer p.hostKeyMu.Unlock()

	trusted := map[string]string{}
	_, _ = p.engine.store.readJSON("trusted-host-keys.json", &trusted)
	if existing, ok := trusted[key]; ok {
		if existing == fingerprint {
			return nil
		}
		if normalizeHostKeyFP(existing) != "" && normalizeHostKeyFP(existing) == normalizeHostKeyFP(fingerprint) {
			trusted[key] = fingerprint
			_ = p.engine.store.writeJSON("trusted-host-keys.json", trusted)
			return nil
		}
	}
	observed := map[string]HostKeyRecord{}
	_, _ = p.engine.store.readJSON("observed-host-keys.json", &observed)

	// First use: TOFU pin automatically
	if _, existed := trusted[key]; !existed {
		trusted[key] = fingerprint
		if err := p.engine.store.writeJSON("trusted-host-keys.json", trusted); err != nil {
			return &HostKeyRecord{
				Key: key, HostID: cfg.ID, Name: cfg.Name, Host: cfg.Host, Port: cfg.Port,
				Fingerprint: fingerprint, Changed: false,
				StorageError: fmt.Sprintf("无法保存服务器身份：%v", err),
			}
		}
		delete(observed, key)
		_ = p.engine.store.writeJSON("observed-host-keys.json", observed)
		p.engine.store.appendAudit(map[string]any{
			"action": "ssh-first-use", "hostId": cfg.ID, "host": cfg.Host, "port": cfg.Port, "fingerprint": fingerprint,
		})
		return nil
	}

	// OmniPulse-managed nodes over cryptographically authenticated Agent tunnel: auto-rotate + audit
	if cfg.Managed && cfg.ManagedNodeID != "" && strings.TrimSpace(cfg.JumpHostID) == "" {
		prev := trusted[key]
		trusted[key] = fingerprint
		if err := p.engine.store.writeJSON("trusted-host-keys.json", trusted); err != nil {
			return &HostKeyRecord{
				Key: key, HostID: cfg.ID, Name: cfg.Name, Host: cfg.Host, Port: cfg.Port,
				Fingerprint: fingerprint, Previous: prev, Changed: true,
				StorageError: fmt.Sprintf("无法保存更新后的服务器身份：%v", err),
			}
		}
		delete(observed, key)
		_ = p.engine.store.writeJSON("observed-host-keys.json", observed)
		p.engine.store.appendAudit(map[string]any{
			"action": "ssh-host-key-auto-rotated", "reason": "omnipulse-agent-tunnel",
			"hostId": cfg.ID, "managedNodeId": cfg.ManagedNodeID,
			"previous": prev, "fingerprint": fingerprint,
		})
		return nil
	}

	// Public / manual hosts: strict MITM block until admin explicitly trusts new fingerprint
	rec := HostKeyRecord{
		Key: key, HostID: cfg.ID, Name: cfg.Name, Host: cfg.Host, Port: cfg.Port,
		Fingerprint: fingerprint, Previous: trusted[key], Changed: true,
	}
	observed[key] = rec
	_ = p.engine.store.writeJSON("observed-host-keys.json", observed)
	return &rec
}

func (p *sshPool) ListObservedHostKeys() []HostKeyRecord {
	p.hostKeyMu.Lock()
	defer p.hostKeyMu.Unlock()
	observed := map[string]HostKeyRecord{}
	_, _ = p.engine.store.readJSON("observed-host-keys.json", &observed)
	out := make([]HostKeyRecord, 0, len(observed))
	for _, r := range observed {
		out = append(out, r)
	}
	return out
}

func (p *sshPool) TrustHostKey(hostID, fingerprint string) error {
	p.hostKeyMu.Lock()
	defer p.hostKeyMu.Unlock()
	observed := map[string]HostKeyRecord{}
	_, _ = p.engine.store.readJSON("observed-host-keys.json", &observed)
	var matched *HostKeyRecord
	for _, r := range observed {
		if r.HostID == hostID && r.Fingerprint == fingerprint {
			cp := r
			matched = &cp
			break
		}
	}
	if matched == nil {
		return errors.New("指纹已变化或尚未观察到，请刷新后确认")
	}
	trusted := map[string]string{}
	_, _ = p.engine.store.readJSON("trusted-host-keys.json", &trusted)
	trusted[matched.Key] = fingerprint
	if err := p.engine.store.writeJSON("trusted-host-keys.json", trusted); err != nil {
		return err
	}
	delete(observed, matched.Key)
	_ = p.engine.store.writeJSON("observed-host-keys.json", observed)
	p.engine.store.appendAudit(map[string]any{
		"action": "ssh-host-key-trusted", "hostId": hostID, "key": matched.Key, "fingerprint": fingerprint,
	})
	return nil
}

func (p *sshPool) buildAuthMethods(cfg HostConfig) ([]ssh.AuthMethod, error) {
	var methods []ssh.AuthMethod
	// Key auth first if configured or managed
	keyRaw := strings.TrimSpace(cfg.KeyContent)
	if keyRaw == "" && cfg.Managed && p.engine.hooks.MasterPrivateKey != nil {
		keyRaw = strings.TrimSpace(p.engine.hooks.MasterPrivateKey())
	}
	if keyRaw == "" && strings.TrimSpace(cfg.KeyPath) != "" {
		b, err := os.ReadFile(strings.TrimSpace(cfg.KeyPath))
		if err != nil {
			return nil, fmt.Errorf("无法读取私钥文件 %s: %v", cfg.KeyPath, err)
		}
		keyRaw = string(b)
	}
	if keyRaw != "" {
		var signer ssh.Signer
		var err error
		if cfg.Passphrase != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase([]byte(keyRaw), []byte(cfg.Passphrase))
		} else {
			signer, err = ssh.ParsePrivateKey([]byte(keyRaw))
		}
		if err != nil {
			return nil, fmt.Errorf("私钥解析失败（请检查格式或口令）: %v", err)
		}
		methods = append(methods, ssh.PublicKeys(signer))
	}
	if cfg.Password != "" {
		pw := cfg.Password
		methods = append(methods, ssh.Password(pw), ssh.KeyboardInteractive(func(user, instruction string, questions []string, echos []bool) ([]string, error) {
			ans := make([]string, len(questions))
			for i := range questions {
				ans[i] = pw
			}
			return ans, nil
		}))
	}
	if len(methods) == 0 {
		return nil, errors.New("未配置 SSH 密码或私钥")
	}
	return methods, nil
}

func normalizeSSHError(err error, idErr *HostKeyRecord) *SSHError {
	if idErr != nil {
		name := idErr.Name
		if name == "" {
			name = idErr.Host
		}
		prefix := "首次连接，等待确认服务器身份"
		if idErr.Changed {
			prefix = "服务器身份已变化，连接已暂停"
		}
		return &SSHError{
			Message: fmt.Sprintf("%s：%s。请在当前页面的服务器身份提示中处理后连接", prefix, name),
			HostKey: idErr,
		}
	}
	if err == nil {
		return nil
	}
	m := err.Error()
	low := strings.ToLower(m)
	switch {
	case strings.Contains(low, "unable to authenticate") || strings.Contains(low, "authentication failed"):
		return &SSHError{Message: "认证失败：用户名、密码或密钥不正确"}
	case strings.Contains(low, "timeout") || strings.Contains(low, "connection refused") || strings.Contains(low, "no such host") || strings.Contains(low, "network is unreachable") || strings.Contains(low, "no route to host"):
		return &SSHError{Message: "连接失败：请检查节点在线状态、端口、防火墙与网络 (" + m + ")"}
	default:
		return &SSHError{Message: m}
	}
}

func (p *sshPool) dialClient(ctx context.Context, hostID string, visited map[string]bool) (*ssh.Client, error) {
	if visited == nil {
		visited = map[string]bool{}
	}
	if visited[hostID] {
		return nil, &SSHError{Message: "跳板机配置存在循环引用"}
	}
	visited[hostID] = true

	cfg, ok := p.engine.GetHostWithSecrets(hostID)
	if !ok {
		return nil, &SSHError{Message: fmt.Sprintf("主机 %s 不存在", hostID)}
	}
	auths, err := p.buildAuthMethods(cfg)
	if err != nil {
		return nil, &SSHError{Message: err.Error()}
	}
	var idErr *HostKeyRecord
	port := cfg.Port
	if port <= 0 {
		port = 22
	}
	user := cfg.Username
	if user == "" {
		user = "root"
	}
	clientCfg := &ssh.ClientConfig{
		User:            user,
		Auth:            auths,
		HostKeyCallback: p.hostKeyCallback(cfg, &idErr),
		Timeout:         sshConnectTimeout,
	}

	var rawConn net.Conn
	var addr string
	var jumpClient *ssh.Client

	if strings.TrimSpace(cfg.JumpHostID) != "" {
		jc, jErr := p.dialClient(ctx, cfg.JumpHostID, visited)
		if jErr != nil {
			return nil, jErr
		}
		jumpClient = jc
		addr = net.JoinHostPort(cfg.Host, strconv.Itoa(port))
		rawConn, err = jc.Dial("tcp", addr)
		if err != nil {
			_ = jc.Close()
			return nil, normalizeSSHError(err, nil)
		}
	} else if cfg.Managed && cfg.ManagedNodeID != "" && p.engine.hooks.DialManagedSSH != nil {
		addr = fmt.Sprintf("omnipulse-node-%s:%d", cfg.ManagedNodeID, port)
		dctx, cancel := context.WithTimeout(ctx, sshConnectTimeout)
		rawConn, err = p.engine.hooks.DialManagedSSH(dctx, cfg.ManagedNodeID, port)
		cancel()
		if err != nil {
			return nil, normalizeSSHError(err, nil)
		}
	} else {
		addr = net.JoinHostPort(cfg.Host, strconv.Itoa(port))
		dialer := &net.Dialer{Timeout: sshConnectTimeout, KeepAlive: 15 * time.Second}
		rawConn, err = dialer.DialContext(ctx, "tcp", addr)
		if err != nil {
			return nil, normalizeSSHError(err, nil)
		}
	}

	_ = rawConn.SetDeadline(time.Now().Add(sshConnectTimeout))
	cConn, chans, reqs, err := ssh.NewClientConn(rawConn, addr, clientCfg)
	_ = rawConn.SetDeadline(time.Time{})
	if err != nil {
		_ = rawConn.Close()
		if jumpClient != nil {
			_ = jumpClient.Close()
		}
		return nil, normalizeSSHError(err, idErr)
	}
	client := ssh.NewClient(cConn, chans, reqs)

	// Start bounded keepalive goroutine; closes & evicts dead/half-open clients and closes jumpClient on exit.
	kaInterval := sshKeepaliveInterval
	kaTimeout := sshKeepaliveTimeout
	go func() {
		ticker := time.NewTicker(kaInterval)
		defer ticker.Stop()
		defer func() {
			p.evictClient(hostID, client)
			if jumpClient != nil {
				_ = jumpClient.Close()
			}
		}()
		done := make(chan struct{})
		go func() {
			_ = client.Wait()
			close(done)
		}()
		missed := 0
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				kaCh := make(chan error, 1)
				go func() {
					_, _, err := client.SendRequest("keepalive@omnipulse", true, nil)
					kaCh <- err
				}()
				kaTimer := time.NewTimer(kaTimeout)
				select {
				case <-done:
					kaTimer.Stop()
					return
				case kaErr := <-kaCh:
					kaTimer.Stop()
					if kaErr != nil {
						missed++
						if missed >= 2 || isTransportBroken(kaErr) {
							return
						}
					} else {
						missed = 0
					}
				case <-kaTimer.C:
					// Underlying transport is half-open/stalled: closing client in defer unblocks SendRequest.
					return
				}
			}
		}
	}()

	return client, nil
}

// GetPooled returns a cached SSH client for exec/FS operations or creates a new one.
func (p *sshPool) GetPooled(ctx context.Context, hostID string) (*ssh.Client, error) {
	p.mu.Lock()
	existing := p.conns[hostID]
	p.mu.Unlock()
	if existing != nil {
		// Quick health check via opening nothing? Use session test on demand in caller; here return cached.
		return existing, nil
	}
	client, err := p.dialClient(ctx, hostID, nil)
	if err != nil {
		return nil, err
	}
	p.mu.Lock()
	if prev := p.conns[hostID]; prev != nil {
		p.mu.Unlock()
		_ = client.Close()
		return prev, nil
	}
	p.conns[hostID] = client
	p.mu.Unlock()
	return client, nil
}

// DialFresh creates a dedicated SSH client (used for interactive PTY terminal sessions so noisy PTY never blocks exec pool).
func (p *sshPool) DialFresh(ctx context.Context, hostID string) (*ssh.Client, error) {
	return p.dialClient(ctx, hostID, nil)
}

type boundedWriter struct {
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (w *boundedWriter) Write(p []byte) (int, error) {
	origLen := len(p)
	rem := w.limit - w.buf.Len()
	if rem <= 0 {
		w.truncated = true
		return origLen, nil
	}
	if len(p) > rem {
		_, _ = w.buf.Write(p[:rem])
		w.truncated = true
	} else {
		_, _ = w.buf.Write(p)
	}
	return origLen, nil
}

func (p *sshPool) ExecResult(ctx context.Context, hostID, command string, timeout time.Duration, limit int) (ExecResult, error) {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	if limit < 1024 {
		limit = 1024
	}
	if limit > maxOutputLimit {
		limit = maxOutputLimit
	}
	res, err := p.execOnce(ctx, hostID, command, nil, timeout, limit)
	if err != nil && isTransportBroken(err) {
		p.CloseHost(hostID)
		res, err = p.execOnce(ctx, hostID, command, nil, timeout, limit)
	}
	return res, err
}

func (p *sshPool) ExecString(ctx context.Context, hostID, command string, timeout time.Duration) (string, error) {
	res, err := p.ExecResult(ctx, hostID, command, timeout, maxOutputLimit)
	if err != nil {
		return "", err
	}
	if res.ExitCode != 0 {
		msg := strings.TrimSpace(res.Stderr)
		if msg == "" {
			msg = strings.TrimSpace(res.Stdout)
		}
		if msg == "" {
			msg = fmt.Sprintf("命令退出码 %d", res.ExitCode)
		}
		return "", &SSHError{Message: msg}
	}
	return res.Stdout, nil
}

func (p *sshPool) ExecStdin(ctx context.Context, hostID, command string, stdin []byte, timeout time.Duration) (string, error) {
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	res, err := p.execOnce(ctx, hostID, command, bytes.NewReader(stdin), timeout, maxOutputLimit)
	if err != nil && isTransportBroken(err) {
		p.CloseHost(hostID)
		res, err = p.execOnce(ctx, hostID, command, bytes.NewReader(stdin), timeout, maxOutputLimit)
	}
	if err != nil {
		return "", err
	}
	if res.ExitCode != 0 {
		msg := strings.TrimSpace(res.Stderr)
		if msg == "" {
			msg = strings.TrimSpace(res.Stdout)
		}
		if msg == "" {
			msg = fmt.Sprintf("命令退出码 %d", res.ExitCode)
		}
		return "", &SSHError{Message: msg}
	}
	return res.Stdout, nil
}

func isTransportBroken(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, errSessionOpenTimeout) {
		return true
	}
	var se *SSHError
	if errors.As(err, &se) && se.HostKey != nil {
		return false
	}
	low := strings.ToLower(err.Error())
	return strings.Contains(low, "eof") ||
		strings.Contains(low, "closed") ||
		strings.Contains(low, "broken pipe") ||
		strings.Contains(low, "reset")
}

// openSession opens an SSH session with a hard deadline so a half-open pooled client can never
// block callers indefinitely. On timeout (while caller ctx is still active), the wedged client
// is evicted and closed so the caller can redial cleanly.
func (p *sshPool) openSession(ctx context.Context, hostID string, client *ssh.Client, timeout time.Duration) (*ssh.Session, error) {
	waitDur := sshSessionOpenTimeout
	if timeout > 0 && timeout < waitDur {
		waitDur = timeout
	}
	sessCtx, cancel := context.WithTimeout(ctx, waitDur)
	defer cancel()

	type sessRes struct {
		sess *ssh.Session
		err  error
	}
	ch := make(chan sessRes, 1)
	go func() {
		s, err := client.NewSession()
		ch <- sessRes{sess: s, err: err}
	}()

	select {
	case res := <-ch:
		return res.sess, res.err
	case <-sessCtx.Done():
		go func() {
			if res := <-ch; res.sess != nil {
				_ = res.sess.Close()
			}
		}()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		p.evictClient(hostID, client)
		return nil, fmt.Errorf("%w: pooled SSH client unresponsive after %s", errSessionOpenTimeout, waitDur)
	}
}

// closeSessionWithEvict closes an SSH session without blocking indefinitely; if closing itself
// stalls past sshSessionCloseTimeout, the underlying pooled client is considered dead and evicted.
func (p *sshPool) closeSessionWithEvict(hostID string, client *ssh.Client, sess *ssh.Session) {
	if sess == nil {
		return
	}
	done := make(chan struct{})
	go func() {
		_ = sess.Close()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(sshSessionCloseTimeout):
		p.evictClient(hostID, client)
	}
}

func (p *sshPool) execOnce(ctx context.Context, hostID, command string, stdin io.Reader, timeout time.Duration, limit int) (ExecResult, error) {
	started := time.Now()
	client, err := p.GetPooled(ctx, hostID)
	if err != nil {
		return ExecResult{}, err
	}
	sess, err := p.openSession(ctx, hostID, client, timeout)
	if err != nil {
		return ExecResult{}, err
	}
	defer p.closeSessionWithEvict(hostID, client, sess)

	if stdin != nil {
		sess.Stdin = stdin
	}
	outW := &boundedWriter{limit: limit}
	errW := &boundedWriter{limit: limit}
	sess.Stdout = outW
	sess.Stderr = errW

	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- sess.Run(command)
	}()

	var runErr error
	select {
	case <-runCtx.Done():
		p.closeSessionWithEvict(hostID, client, sess)
		if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
			return ExecResult{}, &SSHError{Message: fmt.Sprintf("命令执行超过 %d 秒，通道已关闭；远程进程是否结束需再次检查", int(timeout.Seconds()))}
		}
		return ExecResult{}, &SSHError{Message: "命令已取消"}
	case runErr = <-done:
	}

	exitCode := 0
	if runErr != nil {
		var exitErr *ssh.ExitError
		if errors.As(runErr, &exitErr) {
			exitCode = exitErr.ExitStatus()
		} else {
			return ExecResult{}, runErr
		}
	}
	return ExecResult{
		ExitCode:   exitCode,
		Stdout:     outW.buf.String(),
		Stderr:     errW.buf.String(),
		Truncated:  outW.truncated || errW.truncated,
		DurationMs: time.Since(started).Milliseconds(),
	}, nil
}

// OpenExecPipe starts a streaming command on the remote host (used for zero-buffer file download & Cross-Drive transfer).
func (p *sshPool) OpenExecPipe(ctx context.Context, hostID, command string) (*ssh.Session, io.Reader, io.Reader, error) {
	open := func() (*ssh.Session, io.Reader, io.Reader, error) {
		client, err := p.GetPooled(ctx, hostID)
		if err != nil {
			return nil, nil, nil, err
		}
		sess, err := p.openSession(ctx, hostID, client, sshSessionOpenTimeout)
		if err != nil {
			return nil, nil, nil, err
		}
		stdout, err := sess.StdoutPipe()
		if err != nil {
			p.closeSessionWithEvict(hostID, client, sess)
			return nil, nil, nil, err
		}
		stderr, err := sess.StderrPipe()
		if err != nil {
			p.closeSessionWithEvict(hostID, client, sess)
			return nil, nil, nil, err
		}
		if err := sess.Start(command); err != nil {
			p.closeSessionWithEvict(hostID, client, sess)
			return nil, nil, nil, err
		}
		return sess, stdout, stderr, nil
	}
	sess, out, errR, err := open()
	if err != nil && isTransportBroken(err) {
		p.CloseHost(hostID)
		return open()
	}
	return sess, out, errR, err
}

// StreamWriteCommand pipes an io.Reader directly into a remote command's stdin (used for zero-buffer uploads & Cross-Drive transfers).
func (p *sshPool) StreamWriteCommand(ctx context.Context, hostID, command string, r io.Reader) error {
	openSess := func() (*ssh.Client, *ssh.Session, error) {
		client, err := p.GetPooled(ctx, hostID)
		if err != nil {
			return nil, nil, err
		}
		sess, err := p.openSession(ctx, hostID, client, sshSessionOpenTimeout)
		if err != nil {
			return nil, nil, err
		}
		return client, sess, nil
	}
	client, sess, err := openSess()
	if err != nil && isTransportBroken(err) {
		p.CloseHost(hostID)
		client, sess, err = openSess()
	}
	if err != nil {
		return err
	}
	defer p.closeSessionWithEvict(hostID, client, sess)

	sess.Stdin = r
	var stderr bytes.Buffer
	sess.Stderr = &stderr
	done := make(chan error, 1)
	go func() { done <- sess.Run(command) }()
	select {
	case <-ctx.Done():
		p.closeSessionWithEvict(hostID, client, sess)
		return ctx.Err()
	case err := <-done:
		if err != nil {
			if msg := strings.TrimSpace(stderr.String()); msg != "" {
				return errors.New(msg)
			}
			return err
		}
		return nil
	}
}
