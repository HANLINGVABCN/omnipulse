package sshmgmt

import (
	"os"
	"path/filepath"
	"testing"
)

func TestInjectAuthorizedKeySkippedUnderGoTest(t *testing.T) {
	kp, err := EnsureKeyPair(filepath.Join(t.TempDir(), "id_ed25519"))
	if err != nil {
		t.Fatalf("EnsureKeyPair: %v", err)
	}
	fakeHome := t.TempDir()
	t.Setenv("HOME", fakeHome)
	if err := InjectAuthorizedKey("current", []string{kp.PublicAuth}); err != nil {
		t.Fatalf("InjectAuthorizedKey returned error: %v", err)
	}
	if _, err := os.Stat(filepath.Join(fakeHome, ".ssh", "authorized_keys")); !os.IsNotExist(err) {
		t.Fatalf("expected InjectAuthorizedKey to be a no-op under go test, but file exists")
	}
}
