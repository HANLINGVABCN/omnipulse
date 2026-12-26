package sshengine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"
)

const (
	maxTermSessions       = 64
	termScrollbackBytes   = 64 * 1024
	termInputQueueCap     = 1024
)

type termInputMsg struct {
	data  []byte
	cols  int
	rows  int
	isRsz bool
}

type termSession struct {
	id         string
	hostID     string
	remoteName string
	persist    string // "tmux" | "screen" | "direct"
	reattached bool

	mu         sync.Mutex
	osInfo     string
	scrollback string
	subs       map[chan string]struct{}
	client     *ssh.Client
	sess       *ssh.Session

	ready   atomic.Bool
	dead    atomic.Bool
	inputCh chan termInputMsg
	closeCh chan struct{}
}

func persistSessionName(sid string) string {
	sum := sha256.Sum256([]byte("omnipulse-term-v1:" + sid))
	return "op_" + hex.EncodeToString(sum[:8])
}

func buildEnvProbeCmd(remoteName string) string {
	return fmt.Sprintf(`printf 'SHELL=%%s\n' "${SHELL:-}"
if command -v tmux >/dev/null 2>&1; then
  printf 'MUX=tmux\n'
  tmux -L omnipulse has-session -t '=%s' 2>/dev/null && printf 'EXIST=1\n' || printf 'EXIST=0\n'
elif command -v screen >/dev/null 2>&1; then
  printf 'MUX=screen\n'
  SD="/tmp/omnipulse-screen-$(id -u)"
  SCREENDIR="$SD" screen -ls 2>/dev/null | grep -Eq '[.]%s([[:space:]]|$)' && printf 'EXIST=1\n' || printf 'EXIST=0\n'
else
  printf 'MUX=none\n'
fi`, remoteName, remoteName)
}

func parseEnvProbe(out string) (shell, mux string, existed bool) {
	mux = "none"
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if v, ok := strings.CutPrefix(line, "SHELL="); ok {
			shell = strings.TrimSpace(v)
		} else if v, ok := strings.CutPrefix(line, "MUX="); ok {
			mux = strings.TrimSpace(v)
		} else if v, ok := strings.CutPrefix(line, "EXIST="); ok {
			existed = strings.TrimSpace(v) == "1"
		}
	}
	return
}

func buildTmuxLaunchCmd(remoteName string, cols, rows int, cwd string) string {
	cwdStep := ""
	if validRemotePath(cwd) {
		q := shq(cwd)
		cwdStep = fmt.Sprintf("[ -d %s ] && cd %s 2>/dev/null || true\n", q, q)
	}
	return fmt.Sprintf(`if tmux -L omnipulse has-session -t '=%s' 2>/dev/null; then
  h=$(tmux -L omnipulse display-message -p -t '=%s:' '#{history_size}' 2>/dev/null || echo 0)
  case "$h" in ''|*[!0-9]*) h=0 ;; esac
  [ "$h" -gt 0 ] && tmux -L omnipulse capture-pane -p -e -S -200 -E -1 -t '=%s:' 2>/dev/null
  exec tmux -L omnipulse attach-session -d -t '=%s'
fi
%s_op_new() {
  tmux -L omnipulse -f /dev/null \
    start-server \; \
    set-option -g status off \; \
    set-option -g mouse off \; \
    set-option -g prefix None \; \
    set-option -g prefix2 None \; \
    set-option -g history-limit 10000 \; \
    set-option -sg escape-time 10 \; \
    set-option -g default-terminal xterm-256color \; \
    set-option -s terminal-overrides 'xterm*:smcup@:rmcup@:Tc' \; \
    new-session -d -s '%s' -x %d -y %d -c "$PWD"
}
_op_new 2>/dev/null || { sleep 0.2 2>/dev/null || sleep 1; _op_new 2>/dev/null; }
if tmux -L omnipulse has-session -t '=%s' 2>/dev/null; then
  exec tmux -L omnipulse attach-session -d -t '=%s'
fi
exec "${SHELL:-/bin/sh}" -l`, remoteName, remoteName, remoteName, remoteName, cwdStep, remoteName, cols, rows, remoteName, remoteName)
}

func buildScreenLaunchCmd(remoteName, cwd string) string {
	cwdStep := ""
	if validRemotePath(cwd) {
		q := shq(cwd)
		cwdStep = fmt.Sprintf("[ -d %s ] && cd %s 2>/dev/null || true\n", q, q)
	}
	return fmt.Sprintf(`SD="/tmp/omnipulse-screen-$(id -u)"
if mkdir -p "$SD" 2>/dev/null && chmod 700 "$SD" 2>/dev/null; then
  RC="$SD/screenrc"
  if [ ! -f "$RC" ]; then
    (umask 077 && printf 'startup_message off\nescape ""\ndefscrollback 10000\ndefutf8 on\nshell -$SHELL\nterm xterm-256color\ntermcapinfo xterm* ti@:te@\naltscreen on\n' > "$RC") 2>/dev/null
  fi
  %sexport SCREENDIR="$SD"
  exec screen -c "$RC" -T xterm-256color -U -D -R '%s'
fi
exec "${SHELL:-/bin/sh}" -l`, cwdStep, remoteName)
}

func buildRemoteKillCmd(remoteName string) string {
	return fmt.Sprintf(`tmux -L omnipulse kill-session -t '=%s' 2>/dev/null || true; SD="/tmp/omnipulse-screen-$(id -u)"; if [ -d "$SD" ]; then for sock in $(SCREENDIR="$SD" screen -ls 2>/dev/null | awk '/^[[:space:]]+[0-9]+\.%s([[:space:]]|$)/ {print $1}'); do SCREENDIR="$SD" screen -S "$sock" -X quit 2>/dev/null || true; done; fi`, remoteName, remoteName)
}

func (s *termSession) appendScrollback(chunk string) {
	s.mu.Lock()
	s.scrollback += chunk
	if len(s.scrollback) > termScrollbackBytes {
		cut := len(s.scrollback) - termScrollbackBytes
		for cut < len(s.scrollback) && !utf8.RuneStart(s.scrollback[cut]) {
			cut++
		}
		s.scrollback = s.scrollback[cut:]
	}
	s.mu.Unlock()
}

func (s *termSession) broadcast(payload string) {
	s.mu.Lock()
	subs := make([]chan string, 0, len(s.subs))
	for ch := range s.subs {
		subs = append(subs, ch)
	}
	s.mu.Unlock()
	for _, ch := range subs {
		select {
		case ch <- payload:
		default:
		}
	}
}

func (s *termSession) addSub(ch chan string) {
	s.mu.Lock()
	s.subs[ch] = struct{}{}
	s.mu.Unlock()
}

func (s *termSession) removeSub(ch chan string) {
	s.mu.Lock()
	delete(s.subs, ch)
	s.mu.Unlock()
}

func (e *Engine) ensureTermSession(ctx context.Context, sid, hostID string, outCh chan string, cwd string, cols, rows int) *termSession {
	if cols < 20 || cols > 400 {
		cols = 120
	}
	if rows < 6 || rows > 200 {
		rows = 30
	}

	// Reuse existing live session (instant scrollback replay on browser refresh!)
	e.sessMu.Lock()
	if existing, ok := e.sessions[sid]; ok && !existing.dead.Load() {
		existing.addSub(outCh)
		existing.mu.Lock()
		sb := existing.scrollback
		persist := existing.persist
		reattached := existing.reattached
		existing.mu.Unlock()
		ready := existing.ready.Load()
		e.sessMu.Unlock()

		if sb != "" {
			sendWSJSON(outCh, map[string]any{"type": "term-replay", "sessionId": sid, "hostId": hostID, "data": sb})
		}
		if ready {
			existing.mu.Lock()
			osInfo := existing.osInfo
			existing.mu.Unlock()
			ev := map[string]any{
				"type": "status", "sessionId": sid, "hostId": hostID,
				"state": "connected", "persistMode": persist, "reattached": reattached,
			}
			if osInfo != "" {
				ev["os"] = osInfo
			}
			sendWSJSON(outCh, ev)
		} else {
			sendWSJSON(outCh, map[string]any{"type": "status", "sessionId": sid, "hostId": hostID, "state": "connecting"})
		}
		return existing
	}
	if len(e.sessions) >= maxTermSessions {
		e.sessMu.Unlock()
		sendWSJSON(outCh, map[string]any{
			"type": "status", "sessionId": sid, "hostId": hostID,
			"state": "error", "message": fmt.Sprintf("活跃终端会话已达上限 (%d)，请先关闭部分标签页", maxTermSessions),
		})
		return nil
	}
	ts := &termSession{
		id:         sid,
		hostID:     hostID,
		remoteName: persistSessionName(sid),
		persist:    "direct",
		subs:       map[chan string]struct{}{outCh: {}},
		inputCh:    make(chan termInputMsg, termInputQueueCap),
		closeCh:    make(chan struct{}),
	}
	e.sessions[sid] = ts
	e.sessMu.Unlock()

	sendWSJSON(outCh, map[string]any{"type": "status", "sessionId": sid, "hostId": hostID, "state": "connecting"})

	go e.runTermSession(ts, cwd, cols, rows)
	return ts
}

func (e *Engine) runTermSession(ts *termSession, cwd string, cols, rows int) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	client, err := e.pool.DialFresh(ctx, ts.hostID)
	cancel()
	if err != nil {
		ts.dead.Store(true)
		e.sessMu.Lock()
		if e.sessions[ts.id] == ts {
			delete(e.sessions, ts.id)
		}
		e.sessMu.Unlock()

		var se *SSHError
		msg := err.Error()
		var hk *HostKeyRecord
		if errors.As(err, &se) {
			msg = se.Message
			hk = se.HostKey
		}
		state := "error"
		if hk != nil {
			state = "host-key-required"
		}
		ev := map[string]any{
			"type": "status", "sessionId": ts.id, "hostId": ts.hostID,
			"state": state, "message": msg,
		}
		if hk != nil {
			ev["hostKey"] = hk
		}
		ts.broadcast(mustJSON(ev))
		if hk != nil {
			e.BroadcastAll(map[string]any{
				"type":        "ssh-host-key-required",
				"key":         hk,
				"retryHostId": ts.hostID,
			})
		}
		return
	}

	ts.mu.Lock()
	ts.client = client
	ts.mu.Unlock()

	// Probe remote mux (tmux / screen) and OS info on a quick auxiliary session
	probeCtx, pCancel := context.WithTimeout(context.Background(), 6*time.Second)
	mux := "none"
	existed := false
	if ps, pErr := client.NewSession(); pErr == nil {
		done := make(chan []byte, 1)
		go func() {
			out, _ := ps.Output(buildEnvProbeCmd(ts.remoteName))
			done <- out
		}()
		select {
		case out := <-done:
			_, mux, existed = parseEnvProbe(string(out))
		case <-probeCtx.Done():
		}
		_ = ps.Close()
	}
	pCancel()

	// Async OS info collection for AI assistant context & MonitorView OS banner
	go func() {
		if osSess, oErr := client.NewSession(); oErr == nil {
			defer func() { _ = osSess.Close() }()
			if out, err := osSess.Output("uname -srm 2>/dev/null; grep -m1 PRETTY_NAME /etc/os-release 2>/dev/null | cut -d= -f2 | tr -d '\"'"); err == nil {
				info := strings.TrimSpace(string(out))
				if info != "" {
					ts.mu.Lock()
					ts.osInfo = info
					persist := ts.persist
					reattached := ts.reattached
					ts.mu.Unlock()
					if ts.ready.Load() && !ts.dead.Load() {
						ts.broadcast(mustJSON(map[string]any{
							"type": "status", "sessionId": ts.id, "hostId": ts.hostID,
							"state": "connected", "persistMode": persist, "reattached": reattached, "os": info,
						}))
					}
				}
			}
		}
	}()

	sess, err := client.NewSession()
	if err != nil {
		_ = client.Close()
		ts.dead.Store(true)
		e.removeSession(ts)
		ts.broadcast(mustJSON(map[string]any{
			"type": "status", "sessionId": ts.id, "hostId": ts.hostID,
			"state": "error", "message": "创建 SSH PTY 通道失败: " + err.Error(),
		}))
		return
	}

	modes := ssh.TerminalModes{
		ssh.ECHO:          1,
		ssh.TTY_OP_ISPEED: 14400,
		ssh.TTY_OP_OSPEED: 14400,
	}
	if err := sess.RequestPty("xterm-256color", rows, cols, modes); err != nil {
		_ = sess.Close()
		_ = client.Close()
		ts.dead.Store(true)
		e.removeSession(ts)
		ts.broadcast(mustJSON(map[string]any{
			"type": "status", "sessionId": ts.id, "hostId": ts.hostID,
			"state": "error", "message": "申请 PTY 失败: " + err.Error(),
		}))
		return
	}

	stdin, err := sess.StdinPipe()
	if err != nil {
		_ = sess.Close()
		_ = client.Close()
		ts.dead.Store(true)
		e.removeSession(ts)
		return
	}
	stdout, err := sess.StdoutPipe()
	if err != nil {
		_ = sess.Close()
		_ = client.Close()
		ts.dead.Store(true)
		e.removeSession(ts)
		return
	}
	stderr, _ := sess.StderrPipe()

	var launchErr error
	switch mux {
	case "tmux":
		ts.persist = "tmux"
		ts.reattached = existed
		launchErr = sess.Start(buildTmuxLaunchCmd(ts.remoteName, cols, rows, cwd))
	case "screen":
		ts.persist = "screen"
		ts.reattached = existed
		launchErr = sess.Start(buildScreenLaunchCmd(ts.remoteName, cwd))
	default:
		ts.persist = "direct"
		ts.reattached = false
		if validRemotePath(cwd) {
			launchErr = sess.Start(fmt.Sprintf("cd %s 2>/dev/null; exec \"${SHELL:-/bin/sh}\" -l", shq(cwd)))
		} else {
			launchErr = sess.Shell()
		}
	}
	if launchErr != nil {
		_ = sess.Close()
		_ = client.Close()
		ts.dead.Store(true)
		e.removeSession(ts)
		ts.broadcast(mustJSON(map[string]any{
			"type": "status", "sessionId": ts.id, "hostId": ts.hostID,
			"state": "error", "message": "启动远程 Shell 失败: " + launchErr.Error(),
		}))
		return
	}

	ts.mu.Lock()
	ts.sess = sess
	osInfo := ts.osInfo
	ts.mu.Unlock()
	ts.ready.Store(true)

	connEv := map[string]any{
		"type": "status", "sessionId": ts.id, "hostId": ts.hostID,
		"state": "connected", "persistMode": ts.persist, "reattached": ts.reattached,
	}
	if osInfo != "" {
		connEv["os"] = osInfo
	}
	ts.broadcast(mustJSON(connEv))

	// Input writer goroutine
	go func() {
		defer func() { _ = stdin.Close() }()
		for {
			select {
			case <-ts.closeCh:
				return
			case msg := <-ts.inputCh:
				if msg.isRsz {
					_ = sess.WindowChange(msg.rows, msg.cols)
				} else if len(msg.data) > 0 {
					if _, wErr := stdin.Write(msg.data); wErr != nil {
						return
					}
				}
			}
		}
	}()

	// Stdout / stderr pump goroutines
	pump := func(r io.Reader) {
		if r == nil {
			return
		}
		buf := make([]byte, 8192)
		for {
			n, rErr := r.Read(buf)
			if n > 0 {
				text := string(buf[:n])
				ts.appendScrollback(text)
				ts.broadcast(mustJSON(map[string]any{
					"type": "term-data", "sessionId": ts.id, "hostId": ts.hostID, "data": text,
				}))
			}
			if rErr != nil {
				return
			}
		}
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); pump(stdout) }()
	if stderr != nil {
		wg.Add(1)
		go func() { defer wg.Done(); pump(stderr) }()
	}

	_ = sess.Wait()
	wg.Wait()

	wasDead := ts.dead.Swap(true)
	select {
	case <-ts.closeCh:
	default:
		close(ts.closeCh)
	}
	_ = sess.Close()
	_ = client.Close()
	e.removeSession(ts)

	if !wasDead {
		ts.broadcast(mustJSON(map[string]any{
			"type": "status", "sessionId": ts.id, "hostId": ts.hostID,
			"state": "closed", "message": "远程终端已断开",
		}))
	}
}

func (e *Engine) removeSession(ts *termSession) {
	e.sessMu.Lock()
	if e.sessions[ts.id] == ts {
		delete(e.sessions, ts.id)
	}
	e.sessMu.Unlock()
}

func (e *Engine) destroySession(sid, reason string, killRemote bool) bool {
	e.sessMu.Lock()
	ts, ok := e.sessions[sid]
	if ok {
		delete(e.sessions, sid)
	}
	e.sessMu.Unlock()
	if !ok || ts == nil {
		return false
	}
	ts.dead.Store(true)
	select {
	case <-ts.closeCh:
	default:
		close(ts.closeCh)
	}
	ts.mu.Lock()
	sess := ts.sess
	client := ts.client
	persist := ts.persist
	remoteName := ts.remoteName
	hostID := ts.hostID
	ts.mu.Unlock()

	if sess != nil {
		_ = sess.Close()
	}
	if client != nil {
		_ = client.Close()
	}
	ts.broadcast(mustJSON(map[string]any{
		"type": "status", "sessionId": sid, "hostId": hostID,
		"state": "closed", "message": reason,
	}))
	if killRemote && persist != "direct" {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			_, _ = e.pool.ExecResult(ctx, hostID, buildRemoteKillCmd(remoteName), 8*time.Second, 2048)
		}()
	}
	return true
}

func (e *Engine) cleanupRemoteSessionByID(hostID, sid string) {
	remoteName := persistSessionName(sid)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		_, _ = e.pool.ExecResult(ctx, hostID, buildRemoteKillCmd(remoteName), 8*time.Second, 2048)
	}()
}

func (e *Engine) destroySessionsOfHost(hostID, reason string) {
	e.sessMu.Lock()
	var ids []string
	for id, ts := range e.sessions {
		if ts.hostID == hostID {
			ids = append(ids, id)
		}
	}
	e.sessMu.Unlock()
	for _, id := range ids {
		e.destroySession(id, reason, false)
	}
}

func (e *Engine) osInfoOfHost(hostID string) string {
	e.sessMu.Lock()
	defer e.sessMu.Unlock()
	for _, ts := range e.sessions {
		if ts.hostID == hostID {
			ts.mu.Lock()
			info := ts.osInfo
			ts.mu.Unlock()
			if info != "" {
				return info
			}
		}
	}
	return ""
}
