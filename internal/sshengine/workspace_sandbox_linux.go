//go:build linux

package sshengine

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"unsafe"
)

const (
	workspaceSandboxEnvFlag = "_OMNIPULSE_WORKSPACE_SANDBOX"
	workspaceSandboxEnvSpec = "_OMNIPULSE_WORKSPACE_SANDBOX_CFG"

	prCapBsetDrop        = 24
	prSetNoNewPrivs      = 38
	prCapAmbient         = 47
	prCapAmbientClearAll = 4
	linuxCapVersion3     = 0x20080522
)

type workspaceSandboxSpec struct {
	HostDir  string `json:"hostDir"`
	WorkDir  string `json:"workDir"`
	Network  bool   `json:"network"`
	PTY      bool   `json:"pty"`
	Command  string `json:"command,omitempty"`
	Hostname string `json:"hostname,omitempty"`
}

type capUserHeader struct {
	version uint32
	pid     int32
}

type capUserData struct {
	effective   uint32
	permitted   uint32
	inheritable uint32
}

func init() {
	if os.Getenv(workspaceSandboxEnvFlag) == "1" {
		os.Exit(runWorkspaceSandboxInit())
	}
}

func workspaceSandboxSupported() bool {
	return true
}

func workspaceSandboxWorkDir(subRel string) string {
	clean := strings.TrimPrefix(path.Clean("/"+strings.ReplaceAll(strings.TrimSpace(subRel), "\\", "/")), "/")
	if clean == "" || clean == "." {
		return "/workspace"
	}
	return "/workspace/" + clean
}

func buildWorkspaceSandboxCmd(ctx context.Context, spec workspaceSandboxSpec, useUserNS bool) (*exec.Cmd, error) {
	if spec.Hostname == "" {
		spec.Hostname = "workspace"
	}
	if spec.WorkDir == "" {
		spec.WorkDir = "/workspace"
	}
	rawSpec, err := json.Marshal(spec)
	if err != nil {
		return nil, err
	}
	exePath := "/proc/self/exe"
	if _, statErr := os.Stat(exePath); statErr != nil {
		exePath, err = os.Executable()
		if err != nil {
			return nil, fmt.Errorf("定位当前可执行文件失败: %w", err)
		}
	}

	var cmd *exec.Cmd
	if ctx != nil {
		cmd = exec.CommandContext(ctx, exePath)
	} else {
		cmd = exec.Command(exePath)
	}
	cmd.Env = []string{
		workspaceSandboxEnvFlag + "=1",
		workspaceSandboxEnvSpec + "=" + base64.StdEncoding.EncodeToString(rawSpec),
		"TERM=xterm-256color",
	}

	cloneFlags := uintptr(syscall.CLONE_NEWNS | syscall.CLONE_NEWPID | syscall.CLONE_NEWUTS | syscall.CLONE_NEWIPC)
	if !spec.Network {
		cloneFlags |= syscall.CLONE_NEWNET
	}
	spa := &syscall.SysProcAttr{
		Cloneflags: cloneFlags,
	}
	if useUserNS {
		spa.Cloneflags |= syscall.CLONE_NEWUSER
		spa.UidMappings = []syscall.SysProcIDMap{
			{ContainerID: 0, HostID: os.Getuid(), Size: 1},
		}
		spa.GidMappings = []syscall.SysProcIDMap{
			{ContainerID: 0, HostID: os.Getgid(), Size: 1},
		}
		spa.GidMappingsEnableSetgroups = false
	}
	cmd.SysProcAttr = spa
	return cmd, nil
}

func startWorkspaceSandboxCmd(ctx context.Context, spec workspaceSandboxSpec, wire func(*exec.Cmd)) (*exec.Cmd, error) {
	tryStart := func(useUserNS bool) (*exec.Cmd, error) {
		cmd, err := buildWorkspaceSandboxCmd(ctx, spec, useUserNS)
		if err != nil {
			return nil, err
		}
		if wire != nil {
			wire(cmd)
		}
		if err := cmd.Start(); err != nil {
			return nil, err
		}
		return cmd, nil
	}

	cmd, err := tryStart(true)
	if err == nil {
		return cmd, nil
	}
	// If running as root on a host where AppArmor/seccomp blocks CLONE_NEWUSER
	// (e.g. Ubuntu 24.04 returns EACCES), fall back to direct mount/pid/uts/ipc/(net)
	// namespaces (still full pivot_root + read-only mounts + drop all caps + NO_NEW_PRIVS).
	if os.Getuid() == 0 && (errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EINVAL)) {
		if cmd2, err2 := tryStart(false); err2 == nil {
			return cmd2, nil
		}
	}
	return nil, fmt.Errorf("无法启动工作区独立沙箱: %w", err)
}

func (e *Engine) execWorkspaceCommand(ctx context.Context, cfg WorkspaceConfig, cmdStr string) (int, string, error) {
	spec := workspaceSandboxSpec{
		HostDir:  filepath.Clean(cfg.Directory),
		WorkDir:  "/workspace",
		Network:  cfg.Network,
		PTY:      false,
		Command:  cmdStr,
		Hostname: "workspace",
	}
	var outBuf limitedBuffer
	outBuf.limit = maxOutputLimit
	cmd, err := startWorkspaceSandboxCmd(ctx, spec, func(c *exec.Cmd) {
		c.Stdout = &outBuf
		c.Stderr = &outBuf
	})
	if err != nil {
		return 1, "", err
	}
	runErr := cmd.Wait()
	code := 0
	if runErr != nil {
		code = 1
		var ee *exec.ExitError
		if errors.As(runErr, &ee) {
			code = ee.ExitCode()
		} else if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return 124, outBuf.String() + "\n[命令执行超时，沙箱进程树已回收]", nil
		}
	}
	return code, outBuf.String(), nil
}

type limitedBuffer struct {
	buf   bytes.Buffer
	limit int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if b.limit <= 0 {
		return b.buf.Write(p)
	}
	remain := b.limit - b.buf.Len()
	if remain > 0 {
		if len(p) > remain {
			_, _ = b.buf.Write(p[:remain])
		} else {
			_, _ = b.buf.Write(p)
		}
	}
	return len(p), nil
}

func (b *limitedBuffer) String() string {
	return b.buf.String()
}

func runWorkspaceSandboxInit() int {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	rawB64 := os.Getenv(workspaceSandboxEnvSpec)
	_ = os.Unsetenv(workspaceSandboxEnvFlag)
	_ = os.Unsetenv(workspaceSandboxEnvSpec)

	raw, err := base64.StdEncoding.DecodeString(rawB64)
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "[sandbox] invalid spec encoding: %v\n", err)
		return 126
	}
	var spec workspaceSandboxSpec
	if err := json.Unmarshal(raw, &spec); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "[sandbox] invalid spec json: %v\n", err)
		return 126
	}
	if err := setupWorkspaceSandboxFS(spec); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "[sandbox] init failed: %v\n", err)
		return 126
	}
	if spec.Hostname != "" {
		_ = syscall.Sethostname([]byte(spec.Hostname))
	}
	if !spec.Network {
		bringUpLoopbackBestEffort()
	}
	if err := dropAllSandboxCapabilities(); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "[sandbox] drop capabilities failed: %v\n", err)
		return 126
	}

	workDir := spec.WorkDir
	if workDir == "" || !strings.HasPrefix(workDir, "/workspace") {
		workDir = "/workspace"
	}
	if st, sErr := os.Stat(workDir); sErr != nil || !st.IsDir() {
		workDir = "/workspace"
	}

	shell := pickSandboxShell()
	var child *exec.Cmd
	if spec.Command != "" {
		sh := "/bin/sh"
		if _, err := os.Stat(sh); err != nil {
			sh = shell
		}
		child = exec.Command(sh, "-c", spec.Command)
	} else {
		if strings.HasSuffix(shell, "/bash") {
			child = exec.Command(shell, "-l")
		} else {
			child = exec.Command(shell)
		}
	}
	child.Dir = workDir
	child.Env = []string{
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"HOME=/workspace",
		"USER=workspace",
		"LOGNAME=workspace",
		"SHELL=" + shell,
		"TERM=xterm-256color",
		"LANG=C.UTF-8",
		"LC_ALL=C.UTF-8",
		"TMPDIR=/tmp",
		"PS1=workspace:\\w\\$ ",
	}
	child.Stdin = os.Stdin
	child.Stdout = os.Stdout
	child.Stderr = os.Stderr
	if spec.PTY {
		child.SysProcAttr = &syscall.SysProcAttr{
			Setsid:  true,
			Setctty: true,
			Ctty:    0,
		}
	}

	if err := child.Start(); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "[sandbox] start shell failed: %v\n", err)
		return 127
	}

	sigCh := make(chan os.Signal, 8)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	doneCh := make(chan struct{})
	go func() {
		for {
			select {
			case sig := <-sigCh:
				if child.Process != nil {
					_ = child.Process.Signal(sig)
				}
			case <-doneCh:
				return
			}
		}
	}()

	waitErr := child.Wait()
	close(doneCh)
	signal.Stop(sigCh)
	if waitErr == nil {
		return 0
	}
	var ee *exec.ExitError
	if errors.As(waitErr, &ee) {
		if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			return 128 + int(ws.Signal())
		}
		return ee.ExitCode()
	}
	return 1
}

func pickSandboxStageAnchor(hostDir string) (string, error) {
	cleanHost := filepath.Clean(hostDir)
	isAncestorOrSelf := func(cand string) bool {
		c := filepath.Clean(cand)
		return cleanHost == c || strings.HasPrefix(cleanHost, c+string(os.PathSeparator))
	}
	for _, cand := range []string{"/mnt", "/media", "/srv", "/var/tmp", "/tmp"} {
		if isAncestorOrSelf(cand) {
			continue
		}
		if st, err := os.Stat(cand); err == nil && st.IsDir() {
			return cand, nil
		}
	}
	return "", errors.New("未找到可用的临时根挂载锚点目录")
}

func setupWorkspaceSandboxFS(spec workspaceSandboxSpec) error {
	hostDir := filepath.Clean(spec.HostDir)
	if !filepath.IsAbs(hostDir) {
		return errors.New("工作区目录必须为绝对路径")
	}
	if st, err := os.Stat(hostDir); err != nil || !st.IsDir() {
		return fmt.Errorf("工作区目录不存在: %s", hostDir)
	}

	// Disconnect mount propagation so nothing leaks back to host.
	if err := syscall.Mount("", "/", "", syscall.MS_REC|syscall.MS_PRIVATE, ""); err != nil {
		return fmt.Errorf("mount MS_PRIVATE failed: %w", err)
	}

	stageRoot, err := pickSandboxStageAnchor(hostDir)
	if err != nil {
		return err
	}
	if err := syscall.Mount("tmpfs", stageRoot, "tmpfs", syscall.MS_NOSUID|syscall.MS_NODEV, "size=128m,mode=0755"); err != nil {
		return fmt.Errorf("mount stage tmpfs failed: %w", err)
	}

	for _, d := range []struct {
		rel  string
		mode os.FileMode
	}{
		{"workspace", 0755},
		{"tmp", 0777},
		{"proc", 0555},
		{"dev", 0755},
		{"dev/shm", 0777},
		{"dev/pts", 0755},
		{"etc", 0755},
		{"run", 0755},
		{"var", 0755},
	} {
		p := filepath.Join(stageRoot, d.rel)
		if err := os.MkdirAll(p, d.mode); err != nil {
			return err
		}
		_ = os.Chmod(p, d.mode)
	}
	_ = os.Symlink("/tmp", filepath.Join(stageRoot, "var/tmp"))

	// Mount independent writable tmpfs on /tmp and /dev/shm so / itself can be locked read-only.
	if err := syscall.Mount("tmpfs", filepath.Join(stageRoot, "tmp"), "tmpfs", syscall.MS_NOSUID|syscall.MS_NODEV, "size=128m,mode=1777"); err != nil {
		return fmt.Errorf("mount /tmp tmpfs failed: %w", err)
	}
	_ = syscall.Mount("tmpfs", filepath.Join(stageRoot, "dev/shm"), "tmpfs", syscall.MS_NOSUID|syscall.MS_NODEV, "size=64m,mode=1777")

	// Mount host system executable/library trees strictly read-only.
	// Respect Debian usrmerge symlinks (/bin -> usr/bin, etc.).
	for _, sysPath := range []string{"/usr", "/bin", "/sbin", "/lib", "/lib64", "/lib32"} {
		fi, err := os.Lstat(sysPath)
		if err != nil {
			continue
		}
		dst := filepath.Join(stageRoot, strings.TrimPrefix(sysPath, "/"))
		if fi.Mode()&os.ModeSymlink != 0 {
			target, rErr := os.Readlink(sysPath)
			if rErr == nil {
				_ = os.Symlink(target, dst)
			}
			continue
		}
		if fi.IsDir() {
			if err := os.MkdirAll(dst, 0755); err != nil {
				return err
			}
			if err := bindMountReadOnly(sysPath, dst, false); err != nil {
				return fmt.Errorf("bind read-only %s failed: %w", sysPath, err)
			}
		}
	}

	// Bind-mount the workspace directory read-write (with nosuid,nodev).
	wsDst := filepath.Join(stageRoot, "workspace")
	if err := syscall.Mount(hostDir, wsDst, "", syscall.MS_BIND|syscall.MS_REC, ""); err != nil {
		return fmt.Errorf("bind workspace dir failed: %w", err)
	}
	remountPreserveFlags(wsDst, syscall.MS_NOSUID|syscall.MS_NODEV)

	// Populate minimal clean /etc (never exposing host /etc/shadow, /etc/ssh, etc.).
	shell := "/bin/bash"
	if _, err := os.Stat("/bin/bash"); err != nil {
		if _, err2 := os.Stat("/usr/bin/bash"); err2 == nil {
			shell = "/usr/bin/bash"
		} else {
			shell = "/bin/sh"
		}
	}
	etcFiles := map[string]string{
		"etc/passwd":   fmt.Sprintf("workspace:x:0:0:OmniPulse Workspace:/workspace:%s\nnobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n", shell),
		"etc/group":    "workspace:x:0:\nnogroup:x:65534:\n",
		"etc/hostname": "workspace\n",
		"etc/hosts":    "127.0.0.1 localhost workspace\n::1 localhost workspace\n",
		"etc/profile": strings.Join([]string{
			`export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"`,
			`export HOME="/workspace"`,
			`export USER="workspace"`,
			`export LOGNAME="workspace"`,
			`export PS1='workspace:\w\$ '`,
			`alias ll='ls -la'`,
			"",
		}, "\n"),
		"etc/bash.bashrc": "export PS1='workspace:\\w\\$ '\n",
	}
	for rel, content := range etcFiles {
		p := filepath.Join(stageRoot, rel)
		if err := os.WriteFile(p, []byte(content), 0644); err != nil {
			return err
		}
	}

	// Selectively expose minimal read-only host runtime dirs/files under /etc.
	for _, dirPath := range []string{"/etc/ssl", "/etc/ca-certificates", "/etc/terminfo", "/etc/alternatives"} {
		realPath, err := filepath.EvalSymlinks(dirPath)
		if err != nil {
			continue
		}
		if st, sErr := os.Stat(realPath); sErr != nil || !st.IsDir() {
			continue
		}
		dst := filepath.Join(stageRoot, strings.TrimPrefix(dirPath, "/"))
		if err := os.MkdirAll(dst, 0755); err != nil {
			continue
		}
		_ = bindMountReadOnly(realPath, dst, false)
	}
	roEtcFiles := []string{
		"/etc/nsswitch.conf",
		"/etc/localtime",
		"/etc/ld.so.cache",
		"/etc/ld.so.conf",
		"/etc/ca-certificates.conf",
		"/etc/services",
		"/etc/protocols",
	}
	if spec.Network {
		roEtcFiles = append(roEtcFiles, "/etc/resolv.conf")
	}
	for _, fPath := range roEtcFiles {
		realPath, err := filepath.EvalSymlinks(fPath)
		if err != nil {
			continue
		}
		if st, sErr := os.Stat(realPath); sErr != nil || st.IsDir() {
			continue
		}
		dst := filepath.Join(stageRoot, strings.TrimPrefix(fPath, "/"))
		_ = os.MkdirAll(filepath.Dir(dst), 0755)
		if err := copySmallFileOrBindRO(realPath, dst); err != nil {
			continue
		}
	}

	// Minimal safe device nodes in /dev.
	for _, devName := range []string{"null", "zero", "full", "random", "urandom", "tty"} {
		src := filepath.Join("/dev", devName)
		if _, err := os.Stat(src); err != nil {
			continue
		}
		dst := filepath.Join(stageRoot, "dev", devName)
		if f, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY, 0666); err == nil {
			_ = f.Close()
			_ = syscall.Mount(src, dst, "", syscall.MS_BIND, "")
		}
	}
	_ = os.Symlink("/proc/self/fd", filepath.Join(stageRoot, "dev/fd"))
	_ = os.Symlink("/proc/self/fd/0", filepath.Join(stageRoot, "dev/stdin"))
	_ = os.Symlink("/proc/self/fd/1", filepath.Join(stageRoot, "dev/stdout"))
	_ = os.Symlink("/proc/self/fd/2", filepath.Join(stageRoot, "dev/stderr"))

	// Switch root cleanly using pivot_root(".", ".") and detach the old host root forever.
	if err := os.Chdir(stageRoot); err != nil {
		return fmt.Errorf("chdir stageRoot failed: %w", err)
	}
	if err := syscall.PivotRoot(".", "."); err != nil {
		return fmt.Errorf("pivot_root failed: %w", err)
	}
	if err := syscall.Unmount(".", syscall.MNT_DETACH); err != nil {
		return fmt.Errorf("detach old root failed: %w", err)
	}
	if err := os.Chdir("/"); err != nil {
		return fmt.Errorf("chdir / failed: %w", err)
	}

	// Mount fresh PID-namespaced /proc (succeeds on real Linux hosts;
	// gracefully tolerated inside outer Docker containers with masked /proc).
	_ = syscall.Mount("proc", "/proc", "proc", syscall.MS_NOSUID|syscall.MS_NOEXEC|syscall.MS_NODEV, "")
	_ = syscall.Mount("devpts", "/dev/pts", "devpts", syscall.MS_NOSUID|syscall.MS_NOEXEC, "newinstance,ptmxmode=0666")

	// Lock the sandbox root tmpfs (including / and /etc) strictly read-only.
	_ = syscall.Mount("", "/", "", syscall.MS_REMOUNT|syscall.MS_RDONLY|syscall.MS_NOSUID|syscall.MS_NODEV, "")
	return nil
}

func bindMountReadOnly(src, dst string, noExec bool) error {
	if err := syscall.Mount(src, dst, "", syscall.MS_BIND|syscall.MS_REC, ""); err != nil {
		return err
	}
	extra := uintptr(syscall.MS_RDONLY | syscall.MS_NOSUID | syscall.MS_NODEV)
	if noExec {
		extra |= syscall.MS_NOEXEC
	}
	if err := remountPreserveFlags(dst, extra); err != nil {
		// Retry with minimal flags keeping existing mount flags if nosuid/nodev rejected.
		minExtra := uintptr(syscall.MS_RDONLY)
		if noExec {
			minExtra |= syscall.MS_NOEXEC
		}
		return remountPreserveFlags(dst, minExtra)
	}
	return nil
}

func remountPreserveFlags(target string, extra uintptr) error {
	flags := uintptr(syscall.MS_REMOUNT|syscall.MS_BIND) | extra
	var st syscall.Statfs_t
	if err := syscall.Statfs(target, &st); err == nil {
		const keepMask = syscall.MS_NOSUID | syscall.MS_NODEV | syscall.MS_NOEXEC | syscall.MS_NOATIME | syscall.MS_NODIRATIME | syscall.MS_RELATIME
		flags |= uintptr(st.Flags) & keepMask
	}
	return syscall.Mount("", target, "", flags, "")
}

func copySmallFileOrBindRO(src, dst string) error {
	st, err := os.Stat(src)
	if err != nil {
		return err
	}
	if st.Size() <= 256*1024 {
		in, err := os.Open(src)
		if err == nil {
			defer func() { _ = in.Close() }()
			raw, rErr := io.ReadAll(io.LimitReader(in, 256*1024+1))
			if rErr == nil && len(raw) <= 256*1024 {
				return os.WriteFile(dst, raw, 0444)
			}
		}
	}
	f, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY, 0444)
	if err != nil {
		return err
	}
	_ = f.Close()
	return bindMountReadOnly(src, dst, true)
}

func allOrCurrentThreadSyscall(trap, a1, a2, a3 uintptr) syscall.Errno {
	_, _, errno := syscall.AllThreadsSyscall(trap, a1, a2, a3)
	if errno == syscall.ENOTSUP {
		_, _, errno = syscall.Syscall(trap, a1, a2, a3)
	}
	return errno
}

func allOrCurrentThreadSyscall6(trap, a1, a2, a3, a4, a5, a6 uintptr) syscall.Errno {
	_, _, errno := syscall.AllThreadsSyscall6(trap, a1, a2, a3, a4, a5, a6)
	if errno == syscall.ENOTSUP {
		_, _, errno = syscall.Syscall6(trap, a1, a2, a3, a4, a5, a6)
	}
	return errno
}

func dropAllSandboxCapabilities() error {
	// 1. Clear bounding set (all threads when CGO_ENABLED=0, locked OS thread otherwise).
	for capNum := uintptr(0); capNum <= 63; capNum++ {
		errno := allOrCurrentThreadSyscall(syscall.SYS_PRCTL, prCapBsetDrop, capNum, 0)
		if errno == syscall.EINVAL {
			break
		}
	}
	// 2. Clear ambient capabilities.
	_ = allOrCurrentThreadSyscall6(syscall.SYS_PRCTL, prCapAmbient, prCapAmbientClearAll, 0, 0, 0, 0)
	// 3. Lock NO_NEW_PRIVS so setuid binaries or execve can never regain privileges.
	if errno := allOrCurrentThreadSyscall6(syscall.SYS_PRCTL, prSetNoNewPrivs, 1, 0, 0, 0, 0); errno != 0 {
		return errno
	}
	// 4. Zero Effective, Permitted, and Inheritable capability sets.
	hdr := capUserHeader{version: linuxCapVersion3, pid: 0}
	var data [2]capUserData
	if errno := allOrCurrentThreadSyscall(
		syscall.SYS_CAPSET,
		uintptr(unsafe.Pointer(&hdr)),
		uintptr(unsafe.Pointer(&data[0])),
		0,
	); errno != 0 {
		return errno
	}
	return nil
}

func bringUpLoopbackBestEffort() {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, 0)
	if err != nil {
		return
	}
	defer func() { _ = syscall.Close(fd) }()
	var ifr struct {
		name  [16]byte
		flags uint16
		pad   [22]byte
	}
	copy(ifr.name[:], "lo")
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), syscall.SIOCGIFFLAGS, uintptr(unsafe.Pointer(&ifr))); errno != 0 {
		return
	}
	ifr.flags |= syscall.IFF_UP
	_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), syscall.SIOCSIFFLAGS, uintptr(unsafe.Pointer(&ifr)))
}

func pickSandboxShell() string {
	for _, cand := range []string{"/bin/bash", "/usr/bin/bash", "/bin/sh", "/usr/bin/sh"} {
		if _, err := os.Stat(cand); err == nil {
			return cand
		}
	}
	return "/bin/sh"
}
