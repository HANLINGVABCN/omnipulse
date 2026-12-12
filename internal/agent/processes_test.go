package agent

import (
	"os"
	"runtime"
	"testing"
)

func TestParseProcStatLineWithSpacesAndParens(t *testing.T) {
	line := "1234 (Web Content (1)) R 100 1234 1234 0 -1 4194304 100 0 0 0 500 250 0 0 20 -5 4 0 98765 104857600 2048 18446744073709551615"
	st, ok := parseProcStatLine(1234, line, 4096)
	if !ok {
		t.Fatalf("expected parseProcStatLine to succeed")
	}
	if st.comm != "Web Content (1)" {
		t.Fatalf("comm=%q, want %q", st.comm, "Web Content (1)")
	}
	if st.state != "R" || st.ppid != 100 {
		t.Fatalf("state=%q ppid=%d, want R / 100", st.state, st.ppid)
	}
	if st.utime != 500 || st.stime != 250 {
		t.Fatalf("utime=%d stime=%d, want 500/250", st.utime, st.stime)
	}
	if st.nice != -5 || st.threads != 4 {
		t.Fatalf("nice=%d threads=%d, want -5/4", st.nice, st.threads)
	}
	if st.startTicks != 98765 || st.vsize != 104857600 || st.rssBytes != 2048*4096 {
		t.Fatalf("unexpected metrics: %+v", st)
	}
}

func TestParseCgroupLabel(t *testing.T) {
	cases := []struct {
		raw  string
		want string
	}{
		{"0::/system.slice/caddy.service\n", "caddy"},
		{"0::/system.slice/docker-3f8a9c1b2d4e5f6a7b8c.scope\n", "docker:3f8a9c1b2d4e"},
		{"12:pids:/docker/abcdef1234567890\n", "docker:abcdef123456"},
		{"0::/\n", ""},
	}
	for _, tc := range cases {
		if got := parseCgroupLabel(tc.raw); got != tc.want {
			t.Errorf("parseCgroupLabel(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}
}

func TestMaskEnvEntry(t *testing.T) {
	if got := maskEnvEntry("API_SECRET_KEY=supersecret"); got != "API_SECRET_KEY=***" {
		t.Fatalf("expected secret masked, got %q", got)
	}
	if got := maskEnvEntry("DB_PASSWORD=12345"); got != "DB_PASSWORD=***" {
		t.Fatalf("expected password masked, got %q", got)
	}
	if got := maskEnvEntry("PATH=/usr/bin:/bin"); got != "PATH=/usr/bin:/bin" {
		t.Fatalf("expected non-secret preserved, got %q", got)
	}
}

func TestIsWholeBlockDisk(t *testing.T) {
	whole := []string{"sda", "vda", "xvda", "nvme0n1", "mmcblk0", "dm-0", "md0"}
	for _, d := range whole {
		if !isWholeBlockDisk(d) {
			t.Errorf("expected %q to be whole disk", d)
		}
	}
	parts := []string{"sda1", "vda2", "nvme0n1p1", "mmcblk0p2", "loop0", "ram0", "sr0", "zram0"}
	for _, d := range parts {
		if isWholeBlockDisk(d) {
			t.Errorf("expected %q NOT to be whole disk", d)
		}
	}
}

func TestProcessCollectorAndSafetyGuards(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux only")
	}
	pc := NewProcessCollector()
	res := pc.ListProcesses()
	if res.Summary.Total == 0 || len(res.Items) == 0 {
		t.Fatalf("expected non-empty process list on linux")
	}
	foundSelf := false
	myPID := os.Getpid()
	for _, it := range res.Items {
		if it.PID == myPID {
			foundSelf = true
			break
		}
	}
	if !foundSelf {
		t.Fatalf("expected current test process PID %d in ListProcesses", myPID)
	}
	det, err := pc.GetProcessDetail(myPID)
	if err != nil {
		t.Fatalf("GetProcessDetail(%d) failed: %v", myPID, err)
	}
	if det.Process.PID != myPID {
		t.Fatalf("detail pid=%d want %d", det.Process.PID, myPID)
	}
	// Safety guards
	if err := SendProcessSignal(1, "TERM"); err == nil {
		t.Fatalf("expected PID 1 kill to be rejected")
	}
	if err := SendProcessSignal(myPID, "TERM"); err == nil {
		t.Fatalf("expected self PID kill to be rejected")
	}
	if err := SendProcessSignal(myPID+999999, "INVALID_SIG"); err == nil {
		t.Fatalf("expected invalid signal to be rejected")
	}
}
