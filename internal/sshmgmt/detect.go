package sshmgmt

import (
	"bufio"
	"bytes"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// DetectLocalSSH inspects the host's sshd configuration and runtime user to report
// the real SSH listening port and recommended login user automatically.
func DetectLocalSSH() (int, string) {
	port := detectSSHPort()
	usr := detectSSHUser()
	return port, usr
}

func detectSSHUser() string {
	name := ""
	if u, err := user.Current(); err == nil {
		name = strings.TrimSpace(u.Username)
	}
	if name == "" {
		name = strings.TrimSpace(os.Getenv("USER"))
	}
	if name == "" || name == "omnipulse" {
		if env := strings.TrimSpace(os.Getenv("OMNIPULSE_SSH_USER")); env != "" {
			return env
		}
		return "root"
	}
	return name
}

func detectSSHPort() int {
	for _, cand := range []string{"sshd", "/usr/sbin/sshd", "/sbin/sshd"} {
		bin := cand
		if !strings.Contains(cand, "/") {
			if p, err := exec.LookPath(cand); err == nil {
				bin = p
			} else {
				continue
			}
		}
		if st, err := os.Stat(bin); err != nil || st.IsDir() {
			continue
		}
		if out, err := exec.Command(bin, "-T").Output(); err == nil {
			if p := parseSshdDumpPort(string(out)); p > 0 {
				return p
			}
		}
	}

	var files []string
	if entries, err := filepath.Glob("/etc/ssh/sshd_config.d/*.conf"); err == nil {
		sort.Strings(entries)
		files = append(files, entries...)
	}
	files = append(files, "/etc/ssh/sshd_config")
	if p := parseSSHPortFromFiles(files); p > 0 {
		return p
	}
	return 22
}

func parseSshdDumpPort(out string) int {
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(strings.ToLower(sc.Text()))
		if strings.HasPrefix(line, "port ") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				if p, err := strconv.Atoi(fields[1]); err == nil && p > 0 && p <= 65535 {
					return p
				}
			}
		}
	}
	return 0
}

// parseSSHPortFromFiles reads OpenSSH config files in OpenSSH first-match-wins order
// (outside conditional Match blocks).
func parseSSHPortFromFiles(paths []string) int {
	for _, path := range paths {
		raw, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		if p := parseSSHPortFromContent(raw); p > 0 {
			return p
		}
	}
	return 0
}

func parseSSHPortFromContent(raw []byte) int {
	sc := bufio.NewScanner(bytes.NewReader(raw))
	inMatch := false
	for sc.Scan() {
		line := sc.Text()
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = line[:idx]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		key := strings.ToLower(fields[0])
		if key == "match" {
			inMatch = strings.ToLower(fields[1]) != "all"
			continue
		}
		if inMatch {
			continue
		}
		if key == "port" {
			if p, err := strconv.Atoi(fields[1]); err == nil && p > 0 && p <= 65535 {
				return p
			}
		}
	}
	return 0
}
