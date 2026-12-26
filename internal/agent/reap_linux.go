//go:build linux

package agent

import (
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/procadopt"
)

// reapExecInheritedChildren terminates and reaps any unmanaged/legacy child subprocesses
// (easytier-core, sing-box, webdav-fm) left running across an in-place syscall.Exec OTA update,
// while PRESERVING any easytier-core / sing-box / caddy PID tracked by procadopt state files
// so restoreCachedHubSubsystems can adopt them with 0ms zero-downtime.
func reapExecInheritedChildren(dataDir string, logger *slog.Logger) {
	preserved := make(map[int]string)
	if strings.TrimSpace(dataDir) != "" {
		for _, name := range []string{"easytier", "singbox", "tsubasa", "caddy"} {
			if st, ok := procadopt.ReadState(procadopt.StatePath(dataDir, name)); ok && st.PID > 1 {
				if procadopt.VerifyAlive(st.PID, st.BinPath) {
					preserved[st.PID] = name
				}
			}
		}
	}

	myPID := os.Getpid()
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return
	}
	var targets []int
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 1 || pid == myPID {
			continue
		}
		if name, keep := preserved[pid]; keep {
			if logger != nil {
				logger.Info("preserving adoptable subprocess across OTA exec for zero-downtime handoff", "name", name, "pid", pid)
			}
			continue
		}
		statRaw, err := os.ReadFile(filepath.Join("/proc", e.Name(), "stat"))
		if err != nil {
			continue
		}
		// Format: "<pid> (<comm>) <state> <ppid> ..."
		rp := strings.LastIndexByte(string(statRaw), ')')
		if rp < 0 || rp+2 >= len(statRaw) {
			continue
		}
		fields := strings.Fields(string(statRaw[rp+2:]))
		if len(fields) < 2 {
			continue
		}
		ppid, err := strconv.Atoi(fields[1])
		if err != nil || ppid != myPID {
			continue
		}
		cmdRaw, err := os.ReadFile(filepath.Join("/proc", e.Name(), "cmdline"))
		if err != nil {
			continue
		}
		cmdLine := strings.ReplaceAll(string(cmdRaw), "\x00", " ")
		if !strings.Contains(cmdLine, "easytier-core") &&
			!strings.Contains(cmdLine, "sing-box") &&
			!strings.Contains(cmdLine, "tsubasa-tun") &&
			!strings.Contains(cmdLine, "webdav-fm") {
			continue
		}
		targets = append(targets, pid)
		if logger != nil {
			logger.Warn("cleaning up inherited managed subprocess from prior OTA exec", "pid", pid, "cmd", strings.TrimSpace(cmdLine))
		}
		_ = syscall.Kill(pid, syscall.SIGTERM)
	}
	if len(targets) == 0 {
		return
	}

	deadline := time.Now().Add(1200 * time.Millisecond)
	for time.Now().Before(deadline) {
		reapZombies()
		alive := 0
		for _, pid := range targets {
			if syscall.Kill(pid, 0) == nil {
				alive++
			}
		}
		if alive == 0 {
			return
		}
		time.Sleep(80 * time.Millisecond)
	}
	for _, pid := range targets {
		if syscall.Kill(pid, 0) == nil {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
	}
	time.Sleep(150 * time.Millisecond)
	reapZombies()
}

func reapZombies() {
	var ws syscall.WaitStatus
	for {
		pid, err := syscall.Wait4(-1, &ws, syscall.WNOHANG, nil)
		if pid <= 0 || err != nil {
			return
		}
	}
}
