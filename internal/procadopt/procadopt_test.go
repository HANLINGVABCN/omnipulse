//go:build linux

package procadopt

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestProcAdoptLifecycleAndCleanup(t *testing.T) {
	sleepBin, err := exec.LookPath("sleep")
	if err != nil {
		t.Skip("sleep binary not found")
	}
	dir := t.TempDir()
	logF, err := OpenLogFile(dir, "demo")
	if err != nil {
		t.Fatalf("OpenLogFile: %v", err)
	}
	cmd := exec.Command(sleepBin, "60")
	cmd.Stdout = logF
	cmd.Stderr = logF
	if err := cmd.Start(); err != nil {
		_ = logF.Close()
		t.Fatalf("start sleep: %v", err)
	}
	_ = logF.Close()
	pid := cmd.Process.Pid
	t.Cleanup(func() {
		KillVerified(pid, sleepBin)
	})

	statePath := StatePath(dir, "demo")
	hash1 := HashStrings(sleepBin, "60")
	if err := SaveState(statePath, State{
		Name:       "demo",
		PID:        pid,
		BinPath:    sleepBin,
		ConfigHash: hash1,
	}); err != nil {
		t.Fatalf("SaveState: %v", err)
	}

	// 1. Exact binary + config hash -> adopts running PID
	gotPID, ok := TryAdopt(statePath, sleepBin, hash1)
	if !ok || gotPID != pid {
		t.Fatalf("expected TryAdopt to return pid=%d, got pid=%d ok=%v", pid, gotPID, ok)
	}

	// 2. Wrong binary path -> must NOT falsely adopt
	if _, ok := TryAdopt(statePath, "/nonexistent/other-bin", hash1); ok {
		t.Fatalf("expected TryAdopt with wrong binary path to fail")
	}
	// Re-save state since failed VerifyAlive with wrong bin cleans statePath
	_ = SaveState(statePath, State{Name: "demo", PID: pid, BinPath: sleepBin, ConfigHash: hash1})

	// 3. Changed config hash -> rejects adoption while preserving statePath for CleanupStale
	if _, ok := TryAdopt(statePath, sleepBin, HashStrings(sleepBin, "90")); ok {
		t.Fatalf("expected TryAdopt with changed config hash to return false")
	}
	if _, err := os.Stat(statePath); err != nil {
		t.Fatalf("expected statePath to remain for CleanupStale after hash mismatch: %v", err)
	}

	// 4. CleanupStale terminates & reaps the process cleanly and removes state file
	CleanupStale(statePath, sleepBin)
	if VerifyAlive(pid, sleepBin) {
		t.Fatalf("expected pid %d dead after CleanupStale", pid)
	}
	if _, err := os.Stat(statePath); !os.IsNotExist(err) {
		t.Fatalf("expected statePath removed after CleanupStale, got err=%v", err)
	}

	// 5. Log tail helper reads last non-empty line
	lp := filepath.Join(dir, "run", "sample.log")
	_ = os.WriteFile(lp, []byte("first line\nsecond line\n   \n"), 0600)
	if last := ReadLastLogLine(lp); last != "second line" {
		t.Fatalf("expected 'second line', got %q", last)
	}
}
