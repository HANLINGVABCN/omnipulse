package agent

import (
	"bufio"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// SecurityBaseline captures lightweight read-only host security posture indicators
// (SSH password authentication & active system logging daemon).
type SecurityBaseline struct {
	SSHChecked      bool   `json:"ssh_checked"`
	SSHPasswordAuth bool   `json:"ssh_password_auth"`
	SSHPermitRoot   string `json:"ssh_permit_root,omitempty"`
	SyslogChecked   bool   `json:"syslog_checked"`
	SyslogRunning   bool   `json:"syslog_running"`
	SyslogDaemon    string `json:"syslog_daemon,omitempty"`
}

func parseSSHDTestOutput(raw string) (checked bool, passAuth bool, permitRoot string) {
	sc := bufio.NewScanner(strings.NewReader(raw))
	for sc.Scan() {
		fields := strings.Fields(strings.ToLower(strings.TrimSpace(sc.Text())))
		if len(fields) < 2 {
			continue
		}
		switch fields[0] {
		case "passwordauthentication":
			checked = true
			passAuth = fields[1] == "yes"
		case "permitrootlogin":
			checked = true
			permitRoot = fields[1]
		}
	}
	return checked, passAuth, permitRoot
}

func detectRunningSyslogDaemon() (checked bool, running bool, daemon string) {
	if runtime.GOOS != "linux" {
		return false, false, ""
	}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return false, false, ""
	}
	known := map[string]string{
		"systemd-journald": "systemd-journald",
		"systemd-journal":  "systemd-journald", // 15-char /proc/<pid>/comm truncation
		"rsyslogd":         "rsyslogd",
		"syslog-ng":        "syslog-ng",
		"syslogd":          "syslogd",
		"metalog":          "metalog",
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		commRaw, err := os.ReadFile(filepath.Join("/proc", e.Name(), "comm"))
		if err != nil {
			continue
		}
		comm := strings.ToLower(strings.TrimSpace(string(commRaw)))
		if label, ok := known[comm]; ok {
			return true, true, label
		}
	}
	return true, false, ""
}

func collectSecurityBaseline(ctx context.Context) SecurityBaseline {
	var out SecurityBaseline
	if runtime.GOOS != "linux" {
		return out
	}
	out.SyslogChecked, out.SyslogRunning, out.SyslogDaemon = detectRunningSyslogDaemon()

	sshdPath := ""
	for _, cand := range []string{"/usr/sbin/sshd", "/sbin/sshd", "sshd"} {
		if p, err := exec.LookPath(cand); err == nil {
			sshdPath = p
			break
		}
	}
	if sshdPath != "" {
		c, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		cmd := exec.CommandContext(c, sshdPath, "-T")
		if raw, err := cmd.Output(); err == nil && len(raw) > 0 {
			out.SSHChecked, out.SSHPasswordAuth, out.SSHPermitRoot = parseSSHDTestOutput(string(raw))
		}
	}
	return out
}
