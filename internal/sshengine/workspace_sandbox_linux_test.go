//go:build linux

package sshengine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestWorkspaceSymlinkEscapeBlocked(t *testing.T) {
	eng := newTestEngine(t)
	wsDir := filepath.Join(t.TempDir(), "ws")
	en := true
	if _, err := eng.ConfigureWorkspace(&en, wsDir, nil); err != nil {
		t.Fatalf("ConfigureWorkspace failed: %v", err)
	}
	outsideDir := t.TempDir()
	outsideFile := filepath.Join(outsideDir, "host-secret.txt")
	if err := os.WriteFile(outsideFile, []byte("HOST_SECRET_DATA"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideFile, filepath.Join(wsDir, "escape.txt")); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.WorkspaceAction("read", map[string]any{"path": "escape.txt"}); err == nil {
		t.Fatalf("expected symlink read escape to be blocked")
	}
	if err := os.Symlink(outsideDir, filepath.Join(wsDir, "escape_dir")); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.WorkspaceAction("write", map[string]any{"path": "escape_dir/pwn.txt", "content": "bad"}); err == nil {
		t.Fatalf("expected symlink directory write escape to be blocked")
	}
}

func TestWorkspaceLinuxSandboxIsolation(t *testing.T) {
	eng := newTestEngine(t)
	wsDir := filepath.Join(t.TempDir(), "ws")
	en := true
	netOff := false
	if _, err := eng.ConfigureWorkspace(&en, wsDir, &netOff); err != nil {
		t.Fatalf("ConfigureWorkspace failed: %v", err)
	}

	// Secret outside workspace + secret env var on parent process.
	outsideDir := t.TempDir()
	outsideFile := filepath.Join(outsideDir, "host-secret.txt")
	if err := os.WriteFile(outsideFile, []byte("HOST_SECRET_DATA"), 0644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OMNIPULSE_SUPER_SECRET", "TOP_SECRET_ENV_VALUE")

	// Start a host TCP listener to verify netns isolation blocks reaching host loopback too.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	hostPort := ln.Addr().(*net.TCPAddr).Port

	cfg, err := eng.requireWorkspaceEnabled()
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// 1. Basic cwd, hostname, workspace R/W, /tmp R/W, hidden host path, clean env.
	script := fmt.Sprintf(`
set -e
echo "PWD=$(pwd)"
echo "HOST=$(hostname)"
echo "ENV_LEAK=$(env | grep -c TOP_SECRET_ENV_VALUE || true)"
echo "OUTSIDE_VISIBLE=$(test -e %q && echo yes || echo no)"
echo "RESOLV_EXISTS=$(test -e /etc/resolv.conf && echo yes || echo no)"
echo "from-sandbox" > /workspace/created.txt
echo "tmp-ok" > /tmp/scratch.txt
echo "TMP_READ=$(cat /tmp/scratch.txt)"
`, outsideFile)

	code, out, execErr := eng.execWorkspaceCommand(ctx, cfg, script)
	if execErr != nil {
		if os.Getuid() != 0 && (errors.Is(execErr, syscall.EACCES) || errors.Is(execErr, syscall.EPERM)) {
			t.Skipf("unprivileged user namespace restricted by host kernel/AppArmor: %v", execErr)
		}
		t.Fatalf("execWorkspaceCommand failed: %v", execErr)
	}
	if code != 0 {
		t.Fatalf("expected exit 0, got %d; output:\n%s", code, out)
	}
	for _, want := range []string{
		"PWD=/workspace",
		"HOST=workspace",
		"ENV_LEAK=0",
		"OUTSIDE_VISIBLE=no",
		"RESOLV_EXISTS=no",
		"TMP_READ=tmp-ok",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected %q in sandbox output, got:\n%s", want, out)
		}
	}

	// Verify file written inside /workspace persisted to host wsDir.
	raw, err := os.ReadFile(filepath.Join(wsDir, "created.txt"))
	if err != nil || strings.TrimSpace(string(raw)) != "from-sandbox" {
		t.Fatalf("expected host workspace file created.txt=from-sandbox, got %q err=%v", string(raw), err)
	}

	// 2. Root /, /etc, /usr must be strictly read-only, and capabilities dropped (cannot change hostname).
	roScript := `
echo "ROOT_WRITE=$( (touch /pwn 2>/dev/null && echo ok) || echo blocked )"
echo "ETC_WRITE=$( (touch /etc/pwn 2>/dev/null && echo ok) || echo blocked )"
echo "USR_WRITE=$( (touch /usr/pwn 2>/dev/null && echo ok) || echo blocked )"
echo "HOST_CHANGE=$( (hostname hacked 2>/dev/null && echo ok) || echo blocked )"
if [ -r /proc/self/status ]; then
  grep -E '^(NoNewPrivs|CapEff):' /proc/self/status
fi
`
	code, out, execErr = eng.execWorkspaceCommand(ctx, cfg, roScript)
	if execErr != nil || code != 0 {
		t.Fatalf("roScript failed: code=%d err=%v out=%s", code, execErr, out)
	}
	for _, want := range []string{
		"ROOT_WRITE=blocked",
		"ETC_WRITE=blocked",
		"USR_WRITE=blocked",
		"HOST_CHANGE=blocked",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected %q in output, got:\n%s", want, out)
		}
	}
	if strings.Contains(out, "CapEff:") {
		if !strings.Contains(out, "NoNewPrivs:\t1") || !strings.Contains(out, "CapEff:\t0000000000000000") {
			t.Fatalf("expected zero effective caps and NoNewPrivs=1, got:\n%s", out)
		}
	}

	// 3. Network isolation (network=false): cannot reach host 127.0.0.1:<hostPort>.
	netScript := fmt.Sprintf(`(exec 3<>/dev/tcp/127.0.0.1/%d) 2>/dev/null && echo REACHABLE || echo ISOLATED`, hostPort)
	code, out, execErr = eng.execWorkspaceCommand(ctx, cfg, fmt.Sprintf("bash -c %q", netScript))
	if execErr != nil || code != 0 {
		t.Fatalf("netScript failed: code=%d err=%v out=%s", code, execErr, out)
	}
	if !strings.Contains(out, "ISOLATED") {
		t.Fatalf("expected network isolation from host loopback port %d, got: %s", hostPort, out)
	}

	// 3b. When network=true, sandbox shares network namespace and exposes /etc/resolv.conf.
	netOn := true
	if _, err := eng.ConfigureWorkspace(&en, wsDir, &netOn); err != nil {
		t.Fatalf("ConfigureWorkspace network=true failed: %v", err)
	}
	cfgNet, err := eng.requireWorkspaceEnabled()
	if err != nil {
		t.Fatal(err)
	}
	code, out, execErr = eng.execWorkspaceCommand(ctx, cfgNet, fmt.Sprintf("bash -c %q", netScript))
	if execErr != nil || code != 0 {
		t.Fatalf("netOn script failed: code=%d err=%v out=%s", code, execErr, out)
	}
	if !strings.Contains(out, "REACHABLE") {
		t.Fatalf("expected network=true to allow connecting port %d, got: %s", hostPort, out)
	}

	// 4. Symlink escape protection in file manager APIs.
	if err := os.Symlink(outsideFile, filepath.Join(wsDir, "escape.txt")); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.WorkspaceAction("read", map[string]any{"path": "escape.txt"}); err == nil {
		t.Fatalf("expected symlink read escape to be blocked")
	}
	if err := os.Symlink(outsideDir, filepath.Join(wsDir, "escape_dir")); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.WorkspaceAction("write", map[string]any{"path": "escape_dir/pwn.txt", "content": "bad"}); err == nil {
		t.Fatalf("expected symlink directory write escape to be blocked")
	}

	// 5. Interactive PTY inside sandbox works cleanly.
	ptmx, pts, err := openLinuxPTY()
	if err != nil {
		t.Skipf("openLinuxPTY unavailable in this environment: %v", err)
	}
	defer func() { _ = ptmx.Close() }()
	setPTYWinSize(ptmx, 100, 30)

	ptyCmd, err := startWorkspaceSandboxCmd(ctx, workspaceSandboxSpec{
		HostDir:  wsDir,
		WorkDir:  "/workspace",
		Network:  false,
		PTY:      true,
		Hostname: "workspace",
	}, func(c *exec.Cmd) {
		c.Stdin = pts
		c.Stdout = pts
		c.Stderr = pts
	})
	_ = pts.Close()
	if err != nil {
		t.Fatalf("start sandbox PTY failed: %v", err)
	}

	ptyOutCh := make(chan string, 1)
	go func() {
		var sb strings.Builder
		buf := make([]byte, 4096)
		for {
			n, rErr := ptmx.Read(buf)
			if n > 0 {
				sb.Write(buf[:n])
			}
			if rErr != nil {
				break
			}
		}
		ptyOutCh <- sb.String()
	}()

	_, _ = ptmx.Write([]byte("echo PTY_PWD=$(pwd) PTY_HOST=$(hostname)\nexit\n"))
	waitDone := make(chan error, 1)
	go func() { waitDone <- ptyCmd.Wait() }()
	select {
	case err := <-waitDone:
		if err != nil {
			t.Fatalf("sandbox PTY exited with error: %v", err)
		}
	case <-time.After(10 * time.Second):
		_ = ptyCmd.Process.Kill()
		t.Fatalf("sandbox PTY timed out")
	}
	_ = ptmx.Close()
	ptyOut := <-ptyOutCh
	if !strings.Contains(ptyOut, "PTY_PWD=/workspace") || !strings.Contains(ptyOut, "PTY_HOST=workspace") {
		t.Fatalf("unexpected sandbox PTY output:\n%s", ptyOut)
	}
}
