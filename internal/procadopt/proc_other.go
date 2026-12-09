//go:build !linux

package procadopt

// VerifyAlive always returns false on non-Linux platforms (OTA adopt is Linux-only).
func VerifyAlive(pid int, expectedBinPath string) bool {
	return false
}

// KillVerified is a no-op on non-Linux platforms.
func KillVerified(pid int, expectedBinPath string) {}
