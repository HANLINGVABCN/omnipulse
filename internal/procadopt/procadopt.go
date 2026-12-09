package procadopt

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// State records a detached/adoptable child daemon so a newly exec'd Agent can
// adopt it with zero downtime when its binary path and config hash match.
type State struct {
	Name       string `json:"name"`
	PID        int    `json:"pid"`
	BinPath    string `json:"bin_path"`
	ConfigHash string `json:"config_hash"`
	StartedAt  int64  `json:"started_at"`
}

func runDir(dataDir string) string {
	return filepath.Join(dataDir, "run")
}

// StatePath returns the state file path for a managed daemon under <dataDir>/run.
func StatePath(dataDir, name string) string {
	return filepath.Join(runDir(dataDir), name+".state.json")
}

// LogPath returns the persistent stderr/stdout log file path for a managed daemon.
// Using a real *os.File (instead of an in-process Go pipe) guarantees child daemons
// never receive SIGPIPE when the parent Agent executes syscall.Exec during OTA.
func LogPath(dataDir, name string) string {
	return filepath.Join(runDir(dataDir), name+".log")
}

// HashStrings returns a deterministic SHA-256 hex digest over parts.
func HashStrings(parts ...string) string {
	h := sha256.New()
	for _, p := range parts {
		_, _ = h.Write([]byte(p))
		_, _ = h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// OpenLogFile creates/truncates <dataDir>/run/<name>.log with mode 0600.
// The caller should pass the returned *os.File to cmd.Stderr (and/or cmd.Stdout)
// and close its own handle right after cmd.Start().
func OpenLogFile(dataDir, name string) (*os.File, error) {
	if err := os.MkdirAll(runDir(dataDir), 0700); err != nil {
		return nil, err
	}
	return os.OpenFile(LogPath(dataDir, name), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
}

// ReadLastLogLine reads up to the last 4 KiB of logPath and returns the last non-empty line.
func ReadLastLogLine(logPath string) string {
	f, err := os.Open(logPath)
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	if err != nil || st.Size() == 0 {
		return ""
	}
	const maxTail = 4096
	start := st.Size() - maxTail
	if start < 0 {
		start = 0
	}
	if _, err := f.Seek(start, io.SeekStart); err != nil {
		return ""
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxTail))
	if err != nil {
		return ""
	}
	lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if s := strings.TrimSpace(lines[i]); s != "" {
			if len(s) > 400 {
				return s[:400]
			}
			return s
		}
	}
	return ""
}

// SaveState atomically persists State to statePath.
func SaveState(statePath string, st State) error {
	if err := os.MkdirAll(filepath.Dir(statePath), 0700); err != nil {
		return err
	}
	if st.StartedAt == 0 {
		st.StartedAt = time.Now().Unix()
	}
	raw, err := json.Marshal(st)
	if err != nil {
		return err
	}
	tmp := fmt.Sprintf("%s.%d.tmp", statePath, os.Getpid())
	if err := os.WriteFile(tmp, raw, 0600); err != nil {
		return err
	}
	if err := os.Rename(tmp, statePath); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// ReadState reads and parses State from statePath.
func ReadState(statePath string) (*State, bool) {
	raw, err := os.ReadFile(statePath)
	if err != nil || len(raw) == 0 {
		return nil, false
	}
	var st State
	if err := json.Unmarshal(raw, &st); err != nil || st.PID <= 1 {
		return nil, false
	}
	return &st, true
}

// RemoveState deletes statePath (best effort).
func RemoveState(statePath string) {
	if statePath != "" {
		_ = os.Remove(statePath)
	}
}

// TryAdopt checks whether the process recorded in statePath is still alive,
// matches expectedBinPath, and has the exact expected configHash.
// If the process is dead, statePath is removed automatically.
// If the process is alive with a DIFFERENT configHash, it returns (0, false)
// without deleting statePath so CleanupStale can terminate it cleanly.
func TryAdopt(statePath, expectedBinPath, expectedConfigHash string) (int, bool) {
	st, ok := ReadState(statePath)
	if !ok {
		return 0, false
	}
	binToCheck := expectedBinPath
	if strings.TrimSpace(binToCheck) == "" {
		binToCheck = st.BinPath
	}
	if !VerifyAlive(st.PID, binToCheck) {
		// Only delete statePath if the recorded process itself is actually dead;
		// if it's still running under a different old BinPath, keep statePath so CleanupStale kills it!
		if st.BinPath == "" || st.BinPath == binToCheck || !VerifyAlive(st.PID, st.BinPath) {
			RemoveState(statePath)
		}
		return 0, false
	}
	if st.ConfigHash != expectedConfigHash {
		return 0, false
	}
	return st.PID, true
}

// LivePID returns the PID recorded in statePath if it is still alive and matches expectedBinPath.
func LivePID(statePath, expectedBinPath string) int {
	st, ok := ReadState(statePath)
	if !ok {
		return 0
	}
	binToCheck := expectedBinPath
	if strings.TrimSpace(binToCheck) == "" {
		binToCheck = st.BinPath
	}
	if !VerifyAlive(st.PID, binToCheck) {
		return 0
	}
	return st.PID
}

// CleanupStale terminates any surviving process recorded in statePath (after verifying
// its binary identity to prevent PID-reuse accidents) and deletes statePath.
func CleanupStale(statePath, fallbackBinPath string) {
	st, ok := ReadState(statePath)
	if ok && st.PID > 1 {
		bin := st.BinPath
		if strings.TrimSpace(bin) == "" {
			bin = fallbackBinPath
		}
		KillVerified(st.PID, bin)
	}
	RemoveState(statePath)
}
