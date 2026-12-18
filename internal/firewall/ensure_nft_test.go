package firewall

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"strings"
	"testing"
	"time"
)

type fakeExecFileInfo struct {
	name string
	mode fs.FileMode
}

func (f fakeExecFileInfo) Name() string       { return f.name }
func (f fakeExecFileInfo) Size() int64        { return 128 }
func (f fakeExecFileInfo) Mode() fs.FileMode  { return f.mode }
func (f fakeExecFileInfo) ModTime() time.Time { return time.Unix(0, 0) }
func (f fakeExecFileInfo) IsDir() bool        { return f.mode.IsDir() }
func (f fakeExecFileInfo) Sys() any           { return nil }

func stubNftEnv(t *testing.T) {
	t.Helper()
	origGOOS := nftGOOS
	origEuid := nftGeteuid
	origLookPath := nftLookPath
	origStat := nftStat
	origNow := nftNow
	origInstall := nftRunPkgInstall
	resetNftAutoInstallStateForTest()
	t.Cleanup(func() {
		nftGOOS = origGOOS
		nftGeteuid = origEuid
		nftLookPath = origLookPath
		nftStat = origStat
		nftNow = origNow
		nftRunPkgInstall = origInstall
		resetNftAutoInstallStateForTest()
	})
}

func TestEnsureNftAvailableFastPathExists(t *testing.T) {
	stubNftEnv(t)
	nftGOOS = func() string { return "linux" }
	nftGeteuid = func() int { return 0 }
	nftLookPath = func(file string) (string, error) {
		if file == "nft" {
			return "/usr/sbin/nft", nil
		}
		return "", errors.New("not found")
	}
	nftStat = func(string) (os.FileInfo, error) { return nil, os.ErrNotExist }
	installCalls := 0
	nftRunPkgInstall = func(context.Context) (string, error) {
		installCalls++
		return "apt-get", nil
	}

	got, err := ensureNftAvailable(context.Background(), "nft")
	if err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}
	if got != "/usr/sbin/nft" {
		t.Fatalf("expected /usr/sbin/nft, got %q", got)
	}
	if installCalls != 0 {
		t.Fatalf("expected 0 install calls when nft already exists, got %d", installCalls)
	}
}

func TestEnsureNftAvailableAutoInstallsOnRootLinux(t *testing.T) {
	stubNftEnv(t)
	nftGOOS = func() string { return "linux" }
	nftGeteuid = func() int { return 0 }
	installed := false
	nftLookPath = func(string) (string, error) { return "", errors.New("not in PATH") }
	nftStat = func(path string) (os.FileInfo, error) {
		if installed && path == "/usr/sbin/nft" {
			return fakeExecFileInfo{name: "nft", mode: 0o755}, nil
		}
		return nil, os.ErrNotExist
	}
	installCalls := 0
	nftRunPkgInstall = func(context.Context) (string, error) {
		installCalls++
		installed = true
		return "apt-get", nil
	}

	got, err := ensureNftAvailable(context.Background(), "")
	if err != nil {
		t.Fatalf("expected auto-install to succeed, got %v", err)
	}
	if got != "/usr/sbin/nft" {
		t.Fatalf("expected /usr/sbin/nft after install, got %q", got)
	}
	if installCalls != 1 {
		t.Fatalf("expected exactly 1 install call, got %d", installCalls)
	}

	// Second call should hit fast path without re-running package manager.
	got2, err := ensureNftAvailable(context.Background(), "nft")
	if err != nil || got2 != "/usr/sbin/nft" || installCalls != 1 {
		t.Fatalf("expected cached fast path on second call, got bin=%q err=%v calls=%d", got2, err, installCalls)
	}
}

func TestEnsureNftAvailableNonRootReturnsActionableError(t *testing.T) {
	stubNftEnv(t)
	nftGOOS = func() string { return "linux" }
	nftGeteuid = func() int { return 1000 }
	nftLookPath = func(string) (string, error) { return "", errors.New("not found") }
	nftStat = func(string) (os.FileInfo, error) { return nil, os.ErrNotExist }
	installCalls := 0
	nftRunPkgInstall = func(context.Context) (string, error) {
		installCalls++
		return "apt-get", nil
	}

	_, err := ensureNftAvailable(context.Background(), "nft")
	if err == nil {
		t.Fatalf("expected error for missing nft under non-root")
	}
	if installCalls != 0 {
		t.Fatalf("non-root must never invoke package manager, got %d calls", installCalls)
	}
	if !strings.Contains(err.Error(), "非 root") || !strings.Contains(err.Error(), "nftables") {
		t.Fatalf("expected actionable Chinese non-root error, got: %v", err)
	}
}

func TestEnsureNftAvailableInstallFailureAndCooldown(t *testing.T) {
	stubNftEnv(t)
	nftGOOS = func() string { return "linux" }
	nftGeteuid = func() int { return 0 }
	now := time.Date(2026, 12, 18, 13, 0, 0, 0, time.UTC)
	nftNow = func() time.Time { return now }
	installed := false
	nftLookPath = func(string) (string, error) { return "", errors.New("not found") }
	nftStat = func(path string) (os.FileInfo, error) {
		if installed && path == "/usr/sbin/nft" {
			return fakeExecFileInfo{name: "nft", mode: 0o755}, nil
		}
		return nil, os.ErrNotExist
	}
	installCalls := 0
	nftRunPkgInstall = func(context.Context) (string, error) {
		installCalls++
		if installCalls == 1 {
			return "apt-get", errors.New("apt mirror unreachable")
		}
		installed = true
		return "apt-get", nil
	}

	// First call fails and records cooldown.
	_, err := ensureNftAvailable(context.Background(), "nft")
	if err == nil || !strings.Contains(err.Error(), "自动安装失败") || !strings.Contains(err.Error(), "apt mirror unreachable") {
		t.Fatalf("expected install failure details, got %v", err)
	}
	if installCalls != 1 {
		t.Fatalf("expected 1 install call, got %d", installCalls)
	}

	// Second call within cooldown must NOT hammer package manager.
	now = now.Add(2 * time.Minute)
	_, err = ensureNftAvailable(context.Background(), "nft")
	if err == nil || !strings.Contains(err.Error(), "冷却") {
		t.Fatalf("expected cooldown error, got %v", err)
	}
	if installCalls != 1 {
		t.Fatalf("cooldown should prevent second install call, got %d", installCalls)
	}

	// After cooldown expires, auto-install retries and succeeds.
	now = now.Add(4 * time.Minute)
	got, err := ensureNftAvailable(context.Background(), "nft")
	if err != nil || got != "/usr/sbin/nft" {
		t.Fatalf("expected retry after cooldown to succeed, got bin=%q err=%v", got, err)
	}
	if installCalls != 2 {
		t.Fatalf("expected 2 total install calls after cooldown, got %d", installCalls)
	}
}

func TestEnsureNftAvailableCustomMissingPathDoesNotAutoInstall(t *testing.T) {
	stubNftEnv(t)
	nftGOOS = func() string { return "linux" }
	nftGeteuid = func() int { return 0 }
	nftLookPath = func(string) (string, error) { return "", errors.New("not found") }
	nftStat = func(string) (os.FileInfo, error) { return nil, os.ErrNotExist }
	installCalls := 0
	nftRunPkgInstall = func(context.Context) (string, error) {
		installCalls++
		return "apt-get", nil
	}

	_, err := ensureNftAvailable(context.Background(), "/opt/custom/missing-nft")
	if err == nil || !strings.Contains(err.Error(), "/opt/custom/missing-nft") {
		t.Fatalf("expected custom missing path error, got %v", err)
	}
	if installCalls != 0 {
		t.Fatalf("custom explicit binary path should not trigger package install, got %d calls", installCalls)
	}
}

func TestNftCLIDriverMissingBinaryGracefulDestroyAndStatus(t *testing.T) {
	stubNftEnv(t)
	nftLookPath = func(string) (string, error) { return "", errors.New("not found") }
	nftStat = func(string) (os.FileInfo, error) { return nil, os.ErrNotExist }

	drv := NewNftCLIDriver()
	if err := drv.Destroy(context.Background()); err != nil {
		t.Fatalf("Destroy should return nil when nft is not installed, got %v", err)
	}
	if drv.HasMeshGuardTable(context.Background()) {
		t.Fatalf("HasMeshGuardTable should return false when nft is not installed")
	}
	pkts, err := drv.ReadBlockedPackets(context.Background())
	if err != nil || pkts != 0 {
		t.Fatalf("ReadBlockedPackets should return (0, nil) when nft is not installed, got (%d, %v)", pkts, err)
	}
}
