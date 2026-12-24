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

func TestParseSshdDumpListenersDualPortV4AndV6(t *testing.T) {
	// Real sshd -T output from a NAT VPS with IPv4 on 22 and IPv6 on 23425
	dump := "port 22\nlistenaddress 0.0.0.0:22\nlistenaddress [::]:23425\n"
	got := parseSshdDumpListeners(dump)
	if len(got) != 2 {
		t.Fatalf("expected 2 SSH listeners, got %+v", got)
	}
	if got[0].Port != 22 || got[0].IPFamily != "ipv4" {
		t.Fatalf("expected first listener {22 ipv4}, got %+v", got[0])
	}
	if got[1].Port != 23425 || got[1].IPFamily != "ipv6" {
		t.Fatalf("expected second listener {23425 ipv6}, got %+v", got[1])
	}
	if primary := pickPrimarySSHPort(got); primary != 22 {
		t.Fatalf("expected primary SSH port 22 (IPv4 reachable), got %d", primary)
	}

	// IPv6-only custom ListenAddress (sshd -T still prints default `port 22`, but listenaddress overrides!)
	v6OnlyDump := "port 22\nlistenaddress [::]:23425\n"
	gotV6 := parseSshdDumpListeners(v6OnlyDump)
	if len(gotV6) != 1 || gotV6[0].Port != 23425 || gotV6[0].IPFamily != "ipv6" {
		t.Fatalf("expected single IPv6 listener {23425 ipv6}, got %+v", gotV6)
	}
	if primary := pickPrimarySSHPort(gotV6); primary != 23425 {
		t.Fatalf("expected primary SSH port 23425 on IPv6-only box, got %d", primary)
	}

	// Same port on both IPv4 and IPv6 merges to dual-stack ("")
	dualDump := "port 2222\nlistenaddress 0.0.0.0:2222\nlistenaddress [::]:2222\n"
	gotDual := parseSshdDumpListeners(dualDump)
	if len(gotDual) != 1 || gotDual[0].Port != 2222 || gotDual[0].IPFamily != "" {
		t.Fatalf("expected merged dual-stack listener {2222 \"\"}, got %+v", gotDual)
	}

	// Dual-stack custom port alongside default port 22 prefers the custom port
	migDump := "port 39184\nport 22\nlistenaddress [::]:39184\nlistenaddress 0.0.0.0:39184\nlistenaddress [::]:22\nlistenaddress 0.0.0.0:22\n"
	gotMig := parseSshdDumpListeners(migDump)
	if len(gotMig) != 2 {
		t.Fatalf("expected 2 listeners for migration dump, got %+v", gotMig)
	}
	if primary := PickPrimarySSHPort(gotMig); primary != 39184 {
		t.Fatalf("expected primary SSH port 39184 when 39184 and 22 coexist on dual-stack, got %d", primary)
	}
}
