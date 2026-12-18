package firewall

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"
)

const (
	nftInstallTimeout       = 2 * time.Minute
	nftInstallRetryCooldown = 5 * time.Minute
)

var (
	nftInstallMu   sync.Mutex
	nftLastFailAt  time.Time
	nftLastFailErr string

	// Injectable hooks for deterministic unit testing.
	nftGOOS          = func() string { return runtime.GOOS }
	nftGeteuid       = os.Geteuid
	nftLookPath      = exec.LookPath
	nftStat          = os.Stat
	nftNow           = time.Now
	nftRunPkgInstall = runNftPkgInstall
)

func resetNftAutoInstallStateForTest() {
	nftInstallMu.Lock()
	nftLastFailAt = time.Time{}
	nftLastFailErr = ""
	nftInstallMu.Unlock()
}

func isExecutableRegularFile(st os.FileInfo) bool {
	return st != nil && !st.IsDir() && st.Mode()&0o111 != 0
}

func findNftBin(configured string) (string, bool) {
	bin := strings.TrimSpace(configured)
	if bin == "" {
		bin = "nft"
	}
	if strings.ContainsRune(bin, os.PathSeparator) {
		if st, err := nftStat(bin); err == nil && isExecutableRegularFile(st) {
			return bin, true
		}
		return "", false
	}
	if p, err := nftLookPath(bin); err == nil && p != "" {
		return p, true
	}
	if bin == "nft" {
		for _, cand := range []string{"/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft"} {
			if st, err := nftStat(cand); err == nil && isExecutableRegularFile(st) {
				return cand, true
			}
		}
	}
	return "", false
}

// ensureNftAvailable locates the `nft` binary and, when running as root on Linux with the default
// binary name, automatically installs the `nftables` package if missing.
func ensureNftAvailable(ctx context.Context, configured string) (string, error) {
	if p, ok := findNftBin(configured); ok {
		return p, nil
	}

	trimmed := strings.TrimSpace(configured)
	if trimmed != "" && trimmed != "nft" {
		return "", fmt.Errorf("未找到指定的 nft 可执行文件 %q", trimmed)
	}
	if goos := nftGOOS(); goos != "linux" {
		return "", fmt.Errorf("系统未安装 nftables（未找到 nft 命令，当前平台 %s 不支持自动安装）", goos)
	}
	if nftGeteuid() != 0 {
		return "", fmt.Errorf("系统未安装 nftables（未找到 nft 命令），当前为非 root 权限无法自动安装；请以 root 执行 apt-get install -y nftables（或 dnf/yum/apk install nftables）后重试")
	}
	if ctx != nil && ctx.Err() != nil {
		return "", ctx.Err()
	}

	nftInstallMu.Lock()
	defer nftInstallMu.Unlock()

	if p, ok := findNftBin(configured); ok {
		nftLastFailAt = time.Time{}
		nftLastFailErr = ""
		return p, nil
	}

	if !nftLastFailAt.IsZero() && nftNow().Sub(nftLastFailAt) < nftInstallRetryCooldown {
		return "", fmt.Errorf("系统未安装 nftables，上次自动安装失败（%s），将自动冷却后重试；也可手动执行 apt-get install -y nftables（或 dnf/yum/apk install nftables）后重试", nftLastFailErr)
	}

	slog.Info("nft binary missing on Linux root host; attempting automatic nftables installation")
	// Detach from short caller RPC deadlines so apt/dpkg is never SIGKILLed mid-unpack.
	installCtx, cancel := context.WithTimeout(context.Background(), nftInstallTimeout)
	defer cancel()

	pkgMgr, err := nftRunPkgInstall(installCtx)
	if err != nil {
		nftLastFailAt = nftNow()
		nftLastFailErr = err.Error()
		slog.Warn("automatic nftables installation failed", "pkg_mgr", pkgMgr, "error", err)
		return "", fmt.Errorf("系统未安装 nftables，自动安装失败（%s）；请手动执行 apt-get install -y nftables（或 dnf/yum/apk install nftables）后重试", err.Error())
	}

	p, ok := findNftBin(configured)
	if !ok {
		detail := fmt.Sprintf("已通过 %s 安装 nftables 但仍未找到 nft 可执行文件", pkgMgr)
		nftLastFailAt = nftNow()
		nftLastFailErr = detail
		slog.Warn("nft binary still missing after automatic installation", "pkg_mgr", pkgMgr)
		return "", fmt.Errorf("系统未安装 nftables，自动安装失败（%s）；请手动检查系统软件源并安装 nftables", detail)
	}

	nftLastFailAt = time.Time{}
	nftLastFailErr = ""
	slog.Info("automatically installed nftables", "pkg_mgr", pkgMgr, "bin", p)
	return p, nil
}

func runNftPkgInstall(ctx context.Context) (string, error) {
	if aptBin, err := nftLookPath("apt-get"); err == nil {
		env := append(os.Environ(),
			"DEBIAN_FRONTEND=noninteractive",
			"APT_LISTCHANGES_FRONTEND=none",
		)
		// Refresh package index on minimal images (best-effort: install may still work from existing cache).
		_, _ = runPkgCmd(ctx, env, aptBin, "update", "-qq")
		out, err := runPkgCmd(ctx, env, aptBin, "-o", "DPkg::Lock::Timeout=30", "install", "-y", "-qq", "--no-install-recommends", "nftables")
		if err != nil {
			return "apt-get", fmt.Errorf("apt-get install nftables: %s", formatPkgErr(err, out))
		}
		return "apt-get", nil
	}
	type pkgSpec struct {
		name string
		args []string
	}
	specs := []pkgSpec{
		{name: "dnf", args: []string{"install", "-y", "-q", "nftables"}},
		{name: "yum", args: []string{"install", "-y", "-q", "nftables"}},
		{name: "apk", args: []string{"add", "--no-cache", "nftables"}},
		{name: "pacman", args: []string{"-Sy", "--noconfirm", "--needed", "nftables"}},
		{name: "zypper", args: []string{"--non-interactive", "install", "nftables"}},
	}
	for _, s := range specs {
		bin, err := nftLookPath(s.name)
		if err != nil {
			continue
		}
		out, err := runPkgCmd(ctx, nil, bin, s.args...)
		if err != nil {
			return s.name, fmt.Errorf("%s install nftables: %s", s.name, formatPkgErr(err, out))
		}
		return s.name, nil
	}
	return "", fmt.Errorf("未检测到受支持的包管理器 (apt-get/dnf/yum/apk/pacman/zypper)")
}

func runPkgCmd(ctx context.Context, env []string, bin string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, bin, args...)
	if len(env) > 0 {
		cmd.Env = env
	}
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	err := cmd.Run()
	return strings.TrimSpace(buf.String()), err
}

func formatPkgErr(err error, output string) string {
	msg := strings.TrimSpace(output)
	if msg == "" {
		return err.Error()
	}
	msg = strings.Join(strings.Fields(msg), " ")
	if len(msg) > 220 {
		msg = msg[:220] + "..."
	}
	return fmt.Sprintf("%v: %s", err, msg)
}
