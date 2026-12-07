package sshmgmt

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseSSHPortFromFilesFirstMatchAndMatchSkip(t *testing.T) {
	dir := t.TempDir()
	f01 := filepath.Join(dir, "01-tempuser.conf")
	f50 := filepath.Join(dir, "50-cloud.conf")
	f99 := filepath.Join(dir, "99-custom.conf")
	main := filepath.Join(dir, "sshd_config")

	// 01 has Match block (should be ignored for global port) + comment
	_ = os.WriteFile(f01, []byte("# Port 2222\nMatch User optest\n  Port 9999\nMatch all\n"), 0644)
	_ = os.WriteFile(f50, []byte("PasswordAuthentication no\n"), 0644)
	_ = os.WriteFile(f99, []byte("Port 43127\n"), 0644)
	_ = os.WriteFile(main, []byte("Port 22\n"), 0644)

	got := parseSSHPortFromFiles([]string{f01, f50, f99, main})
	if got != 43127 {
		t.Fatalf("expected 43127 (first active global Port), got %d", got)
	}

	gotSshdT := parseSshdDumpPort("passwordauthentication no\nport 43127\npermitrootlogin yes\n")
	if gotSshdT != 43127 {
		t.Fatalf("expected 43127 from sshd -T, got %d", gotSshdT)
	}
}
