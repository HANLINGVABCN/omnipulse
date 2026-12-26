package sshmgmt

import (
	"bufio"
	"bytes"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"

	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
)

// DetectLocalSSH inspects the host's sshd configuration and runtime user to report
// the primary SSH listening port and recommended login user automatically.
func DetectLocalSSH() (int, string) {
	port, usr, _ := DetectLocalSSHFull()
	return port, usr
}

// DetectLocalSSHFull returns the primary SSH port, login user, and all detected public
// SSH listener endpoints in a single sshd inspection pass.
func DetectLocalSSHFull() (int, string, []protocol.SSHListener) {
	listeners := DetectLocalSSHListeners()
	return pickPrimarySSHPort(listeners), detectSSHUser(), listeners
}

func isTermuxEnv() bool {
	return runtime.GOOS == "android" ||
		strings.TrimSpace(os.Getenv("TERMUX_VERSION")) != "" ||
		strings.Contains(os.Getenv("PREFIX"), "com.termux")
}

// DetectLocalSSHListeners returns all active public SSH listener endpoints (port + IP stack)
// configured on the host (e.g. ListenAddress 0.0.0.0:22 + ListenAddress [::]:23425).
func DetectLocalSSHListeners() []protocol.SSHListener {
	if isTermuxEnv() {
		prefix := strings.TrimSpace(os.Getenv("PREFIX"))
		if prefix == "" {
			prefix = "/data/data/com.termux/files/usr"
		}
		var files []string
		if entries, err := filepath.Glob(filepath.Join(prefix, "etc", "ssh", "sshd_config.d", "*.conf")); err == nil {
			sort.Strings(entries)
			files = append(files, entries...)
		}
		files = append(files, filepath.Join(prefix, "etc", "ssh", "sshd_config"))
		if listeners := parseSSHListenersFromFiles(files); len(listeners) > 0 {
			return listeners
		}
		// Termux OpenSSH defaults to port 8022 when no explicit Port directive is uncommented.
		return []protocol.SSHListener{{Port: 8022}}
	}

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
			if listeners := parseSshdDumpListeners(string(out)); len(listeners) > 0 {
				return listeners
			}
		}
	}

	var files []string
	if entries, err := filepath.Glob("/etc/ssh/sshd_config.d/*.conf"); err == nil {
		sort.Strings(entries)
		files = append(files, entries...)
	}
	files = append(files, "/etc/ssh/sshd_config")
	if listeners := parseSSHListenersFromFiles(files); len(listeners) > 0 {
		return listeners
	}
	return []protocol.SSHListener{{Port: 22}}
}

// PickPrimarySSHPort chooses the preferred SSH port from a list of listeners.
// It prefers dual-stack or IPv4 listeners (so loopback / IPv4 tunnels work seamlessly),
// and when multiple IPv4/dual-stack listeners coexist (e.g., during a port migration with
// both 22 and a custom port), prefers the explicit custom port (!= 22).
func PickPrimarySSHPort(listeners []protocol.SSHListener) int {
	if len(listeners) == 0 {
		return 22
	}
	for _, l := range listeners {
		if l.Port > 0 && l.Port != 22 && l.IPFamily != "ipv6" {
			return l.Port
		}
	}
	for _, l := range listeners {
		if l.Port > 0 && l.IPFamily != "ipv6" {
			return l.Port
		}
	}
	for _, l := range listeners {
		if l.Port > 0 && l.Port != 22 {
			return l.Port
		}
	}
	for _, l := range listeners {
		if l.Port > 0 {
			return l.Port
		}
	}
	return 22
}

func pickPrimarySSHPort(listeners []protocol.SSHListener) int {
	return PickPrimarySSHPort(listeners)
}

func detectSSHUser() string {
	if isTermuxEnv() {
		if env := strings.TrimSpace(os.Getenv("USER")); env != "" && env != "android" {
			return env
		}
		for _, idBin := range []string{"/system/bin/id", "id"} {
			if out, err := exec.Command(idBin, "-un").Output(); err == nil {
				if n := strings.TrimSpace(string(out)); n != "" && n != "android" {
					return n
				}
			}
		}
		if uid := os.Getuid(); uid >= 10000 {
			userNum := uid / 100000
			appID := (uid % 100000) - 10000
			if appID >= 0 {
				return fmt.Sprintf("u%d_a%d", userNum, appID)
			}
		}
	}
	name := ""
	if u, err := user.Current(); err == nil {
		name = strings.TrimSpace(u.Username)
	}
	if name == "" {
		name = strings.TrimSpace(os.Getenv("USER"))
	}
	if name == "" {
		if out, err := exec.Command("id", "-un").Output(); err == nil {
			name = strings.TrimSpace(string(out))
		}
	}
	if name == "" || name == "omnipulse" {
		if env := strings.TrimSpace(os.Getenv("OMNIPULSE_SSH_USER")); env != "" {
			return env
		}
		return "root"
	}
	return name
}

func parseListenAddressToken(raw string) (host string, port int, fam string, loopback bool, ok bool) {
	tok := strings.TrimSpace(raw)
	if tok == "" {
		return "", 0, "", false, false
	}
	// Strip optional routing domain suffix (e.g., "0.0.0.0:22 rdomain ...").
	if fields := strings.Fields(tok); len(fields) > 0 {
		tok = fields[0]
	}

	// Bracketed IPv6: [::]:23425 or [::]
	if strings.HasPrefix(tok, "[") {
		if h, pStr, err := net.SplitHostPort(tok); err == nil {
			p, pErr := strconv.Atoi(pStr)
			if pErr == nil && p > 0 && p <= 65535 {
				host = h
				port = p
			}
		} else {
			host = strings.Trim(tok, "[]")
		}
	} else if strings.Count(tok, ":") == 1 {
		// IPv4:port or hostname:port (e.g., 0.0.0.0:22)
		if h, pStr, err := net.SplitHostPort(tok); err == nil {
			if p, pErr := strconv.Atoi(pStr); pErr == nil && p > 0 && p <= 65535 {
				host = h
				port = p
			}
		}
	} else {
		// Bare IPv4 or bare IPv6 (e.g. 0.0.0.0 or :: or 2404:...)
		host = tok
	}

	host = strings.TrimSpace(host)
	if idx := strings.IndexByte(host, '%'); idx >= 0 {
		host = host[:idx]
	}
	if host == "" || host == "*" {
		return host, port, "", false, true
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		if ip.IsLoopback() {
			loopback = true
		}
		if ip.Is6() {
			fam = "ipv6"
		} else {
			fam = "ipv4"
		}
		return host, port, fam, loopback, true
	}
	return host, port, "", false, true
}

func mergeSSHListeners(ports []int, listenAddrs []string) []protocol.SSHListener {
	type famFlags struct {
		v4 bool
		v6 bool
	}
	pub := make(map[int]*famFlags)
	local := make(map[int]*famFlags)
	add := func(m map[int]*famFlags, p int, fam string) {
		if p <= 0 || p > 65535 {
			return
		}
		f, ok := m[p]
		if !ok {
			f = &famFlags{}
			m[p] = f
		}
		switch fam {
		case "ipv4":
			f.v4 = true
		case "ipv6":
			f.v6 = true
		default:
			f.v4 = true
			f.v6 = true
		}
	}

	if len(ports) == 0 {
		ports = []int{22}
	}

	if len(listenAddrs) > 0 {
		for _, raw := range listenAddrs {
			_, lp, fam, isLoop, ok := parseListenAddressToken(raw)
			if !ok {
				continue
			}
			target := pub
			if isLoop {
				target = local
			}
			if lp > 0 {
				add(target, lp, fam)
			} else {
				for _, p := range ports {
					add(target, p, fam)
				}
			}
		}
	} else {
		for _, p := range ports {
			add(pub, p, "")
		}
	}

	chosen := pub
	if len(chosen) == 0 {
		chosen = local
	}
	if len(chosen) == 0 {
		return nil
	}

	keys := make([]int, 0, len(chosen))
	for p := range chosen {
		keys = append(keys, p)
	}
	sort.Ints(keys)
	out := make([]protocol.SSHListener, 0, len(keys))
	for _, p := range keys {
		f := chosen[p]
		fam := ""
		if f.v4 && !f.v6 {
			fam = "ipv4"
		} else if f.v6 && !f.v4 {
			fam = "ipv6"
		}
		out = append(out, protocol.SSHListener{Port: p, IPFamily: fam})
	}
	return out
}

func parseSshdDumpListeners(out string) []protocol.SSHListener {
	var ports []int
	var listenAddrs []string
	seenPort := make(map[int]bool)

	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(strings.ToLower(sc.Text()))
		if strings.HasPrefix(line, "port ") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				if p, err := strconv.Atoi(fields[1]); err == nil && p > 0 && p <= 65535 && !seenPort[p] {
					seenPort[p] = true
					ports = append(ports, p)
				}
			}
		} else if strings.HasPrefix(line, "listenaddress ") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				listenAddrs = append(listenAddrs, fields[1])
			}
		}
	}
	if len(ports) == 0 && len(listenAddrs) == 0 {
		return nil
	}
	return mergeSSHListeners(ports, listenAddrs)
}

func parseSshdDumpPort(out string) int {
	listeners := parseSshdDumpListeners(out)
	if len(listeners) == 0 {
		return 0
	}
	return pickPrimarySSHPort(listeners)
}

// parseSSHListenersFromFiles reads OpenSSH config files in OpenSSH order (outside Match blocks).
func parseSSHListenersFromFiles(paths []string) []protocol.SSHListener {
	var ports []int
	var listenAddrs []string
	seenPort := make(map[int]bool)

	for _, path := range paths {
		raw, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		fp, fl := parseSSHDirectivesFromContent(raw)
		for _, p := range fp {
			if !seenPort[p] {
				seenPort[p] = true
				ports = append(ports, p)
			}
		}
		listenAddrs = append(listenAddrs, fl...)
	}
	if len(ports) == 0 && len(listenAddrs) == 0 {
		return nil
	}
	return mergeSSHListeners(ports, listenAddrs)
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

func parseSSHDirectivesFromContent(raw []byte) (ports []int, listenAddrs []string) {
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
		switch key {
		case "port":
			if p, err := strconv.Atoi(fields[1]); err == nil && p > 0 && p <= 65535 {
				ports = append(ports, p)
			}
		case "listenaddress":
			listenAddrs = append(listenAddrs, fields[1])
		}
	}
	return ports, listenAddrs
}

func parseSSHPortFromContent(raw []byte) int {
	ports, listenAddrs := parseSSHDirectivesFromContent(raw)
	if len(ports) > 0 {
		return ports[0]
	}
	if len(listenAddrs) > 0 {
		if listeners := mergeSSHListeners(nil, listenAddrs); len(listeners) > 0 {
			return pickPrimarySSHPort(listeners)
		}
	}
	return 0
}
