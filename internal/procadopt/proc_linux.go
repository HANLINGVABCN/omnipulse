//go:build linux

package procadopt

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

func resolveClean(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	if r, err := filepath.EvalSymlinks(p); err == nil {
		return filepath.Clean(r)
	}
	return filepath.Clean(p)
}

func isZombieProc(pid int) bool {
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return true
	}
	s := string(raw)
	idx := strings.LastIndexByte(s, ')')
	if idx < 0 || idx+2 >= len(s) {
		return false
	}
	state := s[idx+2]
	return state == 'Z' || state == 'X'
}

func matchesExpectedBinary(pid int, expectedBinPath string) bool {
	exp := strings.TrimSpace(expectedBinPath)
	if exp == "" {
		return true
	}
	expResolved := resolveClean(exp)
	expBase := filepath.Base(exp)

	if exeLink, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid)); err == nil && exeLink != "" {
		exeClean := strings.TrimSuffix(exeLink, " (deleted)")
		if resolveClean(exeClean) == expResolved || filepath.Clean(exeClean) == filepath.Clean(exp) {
			return true
		}
		if filepath.Base(exeClean) == expBase {
			return true
		}
		return false
	}

	// Fallback if /proc/<pid>/exe cannot be read: inspect argv[0] in cmdline.
	if raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid)); err == nil && len(raw) > 0 {
		parts := strings.Split(string(raw), "\x00")
		if len(parts) > 0 && parts[0] != "" {
			if resolveClean(parts[0]) == expResolved || filepath.Base(parts[0]) == expBase {
				return true
			}
		}
	}
	return false
}

// VerifyAlive checks whether pid is running (not exited, not zombie) and matches expectedBinPath.
// If pid is an exited direct child of the current process (e.g. inherited across syscall.Exec),
// VerifyAlive reaps it non-blockingly via wait4(WNOHANG) so no zombies accumulate.
func VerifyAlive(pid int, expectedBinPath string) bool {
	if pid <= 1 {
		return false
	}
	var ws syscall.WaitStatus
	if wpid, err := syscall.Wait4(pid, &ws, syscall.WNOHANG, nil); err == nil && wpid == pid {
		return false
	}
	if err := syscall.Kill(pid, 0); err != nil {
		return false
	}
	if isZombieProc(pid) {
		_, _ = syscall.Wait4(pid, &ws, syscall.WNOHANG, nil)
		return false
	}
	return matchesExpectedBinary(pid, expectedBinPath)
}

// KillVerified gracefully terminates pid (SIGTERM -> wait 1.5s -> SIGKILL) and reaps it
// only after verifying it matches expectedBinPath.
func KillVerified(pid int, expectedBinPath string) {
	if !VerifyAlive(pid, expectedBinPath) {
		return
	}
	_ = syscall.Kill(pid, syscall.SIGTERM)
	deadline := time.Now().Add(1500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if !VerifyAlive(pid, expectedBinPath) {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	if VerifyAlive(pid, expectedBinPath) {
		_ = syscall.Kill(pid, syscall.SIGKILL)
		killDeadline := time.Now().Add(500 * time.Millisecond)
		for time.Now().Before(killDeadline) {
			if !VerifyAlive(pid, expectedBinPath) {
				return
			}
			time.Sleep(30 * time.Millisecond)
		}
	}
}
