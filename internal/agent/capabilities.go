package agent

import (
	"bufio"
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// DetectPlatformEnv identifies the runtime execution environment:
//   - "termux": Android / Termux userspace
//   - "darwin": macOS
//   - "wsl":    Windows Subsystem for Linux (WSL2)
//   - "linux":  standard Linux VPS / host / container
func DetectPlatformEnv() string {
	return detectPlatformEnvFrom(
		runtime.GOOS,
		os.Getenv("TERMUX_VERSION"),
		os.Getenv("PREFIX"),
		os.Getenv("WSL_DISTRO_NAME"),
		os.Getenv("WSL_INTEROP"),
		fileExists("/proc/sys/fs/binfmt_misc/WSLInterop"),
		readFileStringLimited("/proc/version", 512),
	)
}

func detectPlatformEnvFrom(goos, termuxVer, prefix, wslDistro, wslInterop string, hasWSLInteropFile bool, procVersion string) string {
	if goos == "darwin" {
		return "darwin"
	}
	if goos == "android" || strings.TrimSpace(termuxVer) != "" || strings.Contains(prefix, "com.termux") {
		return "termux"
	}
	if strings.TrimSpace(wslDistro) != "" || strings.TrimSpace(wslInterop) != "" || hasWSLInteropFile ||
		strings.Contains(strings.ToLower(procVersion), "microsoft") {
		return "wsl"
	}
	return "linux"
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func readFileStringLimited(path string, maxBytes int64) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()
	buf := make([]byte, maxBytes)
	n, _ := f.Read(buf)
	return string(buf[:n])
}

// ProbeHasSystemd reports whether systemd is actively running as PID 1 on this host.
func ProbeHasSystemd() bool {
	if runtime.GOOS != "linux" {
		return false
	}
	st, err := os.Stat("/run/systemd/system")
	return err == nil && st.IsDir()
}

// ProbeHasTun checks whether the host has usable kernel TUN support for EasyTier / Tsubasa.
func ProbeHasTun(platformEnv string, isRoot bool) bool {
	switch platformEnv {
	case "termux":
		return false
	case "darwin":
		return isRoot
	default:
		if _, err := os.Stat("/dev/net/tun"); err != nil {
			return false
		}
		if isRoot {
			return true
		}
		f, err := os.OpenFile("/dev/net/tun", os.O_RDWR, 0)
		if err != nil {
			return false
		}
		_ = f.Close()
		return true
	}
}

// ProbeHasDocker performs a lightweight, non-blocking check for Docker daemon availability.
func ProbeHasDocker(platformEnv string) bool {
	if platformEnv == "termux" {
		return false
	}
	if !hasAnyBin("docker", "/usr/bin/docker", "/usr/local/bin/docker", "/opt/homebrew/bin/docker") {
		return false
	}
	if host := strings.TrimSpace(os.Getenv("DOCKER_HOST")); host != "" {
		return true
	}
	home, _ := os.UserHomeDir()
	sockCandidates := []string{
		"/var/run/docker.sock",
		"/run/docker.sock",
	}
	if home != "" {
		sockCandidates = append(sockCandidates,
			filepath.Join(home, ".docker", "run", "docker.sock"),
			filepath.Join(home, ".orbstack", "run", "docker.sock"),
			filepath.Join(home, ".colima", "default", "docker.sock"),
		)
	}
	for _, s := range sockCandidates {
		if _, err := os.Stat(s); err == nil {
			return true
		}
	}
	return false
}

var androidDNSOnce sync.Once

// InitAndroidDNSFallback configures a pure-Go UDP/TCP DNS resolver fallback on Android/Termux
// where /etc/resolv.conf does not exist, reading $PREFIX/etc/resolv.conf first and falling back
// to reliable public resolvers.
func InitAndroidDNSFallback() {
	androidDNSOnce.Do(func() {
		env := DetectPlatformEnv()
		if env != "termux" && runtime.GOOS != "android" {
			return
		}
		if _, err := os.Stat("/etc/resolv.conf"); err == nil {
			return
		}
		servers := readTermuxResolvers()
		if len(servers) == 0 {
			servers = []string{"223.5.5.5:53", "1.1.1.1:53", "8.8.8.8:53"}
		}
		net.DefaultResolver = &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				d := net.Dialer{Timeout: 4 * time.Second}
				var lastErr error
				for _, srv := range servers {
					conn, err := d.DialContext(ctx, network, srv)
					if err == nil {
						return conn, nil
					}
					lastErr = err
				}
				return nil, lastErr
			},
		}
	})
}

func readTermuxResolvers() []string {
	prefix := strings.TrimSpace(os.Getenv("PREFIX"))
	if prefix == "" {
		prefix = "/data/data/com.termux/files/usr"
	}
	f, err := os.Open(filepath.Join(prefix, "etc", "resolv.conf"))
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()
	var out []string
	seen := make(map[string]bool)
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "#") || line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && strings.EqualFold(fields[0], "nameserver") {
			ip := net.ParseIP(strings.TrimSpace(fields[1]))
			if ip == nil || ip.IsLoopback() {
				continue
			}
			addr := net.JoinHostPort(ip.String(), "53")
			if !seen[addr] {
				seen[addr] = true
				out = append(out, addr)
			}
		}
	}
	return out
}

func readDarwinOSPrettyName() string {
	out, err := exec.Command("sw_vers", "-productVersion").Output()
	if err == nil {
		if ver := strings.TrimSpace(string(out)); ver != "" {
			return "macOS " + ver
		}
	}
	return "macOS"
}

func readDarwinMemTotal() uint64 {
	out, err := exec.Command("sysctl", "-n", "hw.memsize").Output()
	if err != nil {
		return 0
	}
	n, _ := strconv.ParseUint(strings.TrimSpace(string(out)), 10, 64)
	return n
}

func readDarwinLoadAvg() (float64, float64, float64) {
	out, err := exec.Command("sysctl", "-n", "vm.loadavg").Output()
	if err != nil {
		return 0, 0, 0
	}
	cleaned := strings.Trim(strings.TrimSpace(string(out)), "{}")
	fields := strings.Fields(cleaned)
	if len(fields) < 3 {
		return 0, 0, 0
	}
	l1, _ := strconv.ParseFloat(fields[0], 64)
	l5, _ := strconv.ParseFloat(fields[1], 64)
	l15, _ := strconv.ParseFloat(fields[2], 64)
	return l1, l5, l15
}
