package agent

import (
	"bufio"
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

type ListeningPort struct {
	Proto    string `json:"proto"`
	Port     int    `json:"port"`
	Addr     string `json:"addr,omitempty"`
	Scope    string `json:"scope,omitempty"`     // public | mesh | local
	IPFamily string `json:"ip_family,omitempty"` // ipv4 | ipv6 | both
	Process  string `json:"process,omitempty"`
}

func parseProcHexAddr(hexStr string) (netip.Addr, bool) {
	hexStr = strings.TrimSpace(hexStr)
	switch len(hexStr) {
	case 8:
		v, err := strconv.ParseUint(hexStr, 16, 32)
		if err != nil {
			return netip.Addr{}, false
		}
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], uint32(v))
		return netip.AddrFrom4(b), true
	case 32:
		var b [16]byte
		for i := 0; i < 4; i++ {
			v, err := strconv.ParseUint(hexStr[i*8:(i+1)*8], 16, 32)
			if err != nil {
				return netip.Addr{}, false
			}
			binary.LittleEndian.PutUint32(b[i*4:(i+1)*4], uint32(v))
		}
		return netip.AddrFrom16(b).Unmap(), true
	default:
		return netip.Addr{}, false
	}
}

func classifyListenScope(addr netip.Addr, meshIPs map[string]bool) string {
	if !addr.IsValid() {
		return "public"
	}
	if addr.IsLoopback() {
		return "local"
	}
	if meshIPs[addr.String()] {
		return "mesh"
	}
	return "public"
}

func scopeRank(scope string) int {
	switch scope {
	case "public":
		return 0
	case "mesh":
		return 1
	default:
		return 2
	}
}

func collectMeshBindIPs(meshIP string) map[string]bool {
	m := make(map[string]bool)
	if ip := strings.TrimSpace(strings.Split(meshIP, "/")[0]); ip != "" {
		m[ip] = true
	}
	if iface, err := net.InterfaceByName("et0"); err == nil {
		if addrs, err := iface.Addrs(); err == nil {
			for _, a := range addrs {
				if ipNet, ok := a.(*net.IPNet); ok && ipNet.IP != nil {
					m[ipNet.IP.String()] = true
				}
			}
		}
	}
	return m
}

func mapSocketInodesToProcess(needed map[string]bool) map[string]string {
	out := make(map[string]string, len(needed))
	if len(needed) == 0 {
		return out
	}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return out
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		fdDir := filepath.Join("/proc", e.Name(), "fd")
		fds, err := os.ReadDir(fdDir)
		if err != nil {
			continue
		}
		var procName string
		for _, fd := range fds {
			link, err := os.Readlink(filepath.Join(fdDir, fd.Name()))
			if err != nil || !strings.HasPrefix(link, "socket:[") || !strings.HasSuffix(link, "]") {
				continue
			}
			inode := link[len("socket:[") : len(link)-1]
			if !needed[inode] {
				continue
			}
			if procName == "" {
				procName = readProcDisplayName(e.Name())
			}
			if procName != "" {
				out[inode] = procName
			}
			if len(out) >= len(needed) {
				return out
			}
		}
	}
	return out
}

func readProcDisplayName(pidStr string) string {
	commRaw, _ := os.ReadFile(filepath.Join("/proc", pidStr, "comm"))
	comm := strings.TrimSpace(string(commRaw))
	cmdRaw, _ := os.ReadFile(filepath.Join("/proc", pidStr, "cmdline"))
	cmd := strings.ReplaceAll(string(cmdRaw), "\x00", " ")
	switch {
	case strings.Contains(cmd, "webdav-fm/server.py"):
		return "webdav-fm"
	case comm == "omnipulse" && strings.Contains(cmd, " master "):
		return "omnipulse-master"
	case comm == "omnipulse" && strings.Contains(cmd, " agent "):
		return "omnipulse-agent"
	case comm != "":
		return comm
	default:
		return ""
	}
}

type ssStackHint struct {
	hasV4 bool
	hasV6 bool
}

// parseSSListeningStacks inspects `ss -tulnH` output so Linux wildcard IPv6 sockets
// (`*:port`, IPV6_V6ONLY=0 dual-stack) are accurately distinguished from IPv6-only
// sockets (`[::]:port`, IPV6_V6ONLY=1), which look identical in `/proc/net/tcp6`.
func parseSSListeningStacks(raw string) map[string]ssStackHint {
	hints := make(map[string]ssStackHint)
	sc := bufio.NewScanner(strings.NewReader(raw))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 5 {
			continue
		}
		proto := strings.ToLower(fields[0])
		if proto != "tcp" && proto != "udp" {
			continue
		}
		local := fields[4]
		sep := strings.LastIndexByte(local, ':')
		if sep <= 0 || sep >= len(local)-1 {
			continue
		}
		host := local[:sep]
		port, err := strconv.Atoi(local[sep+1:])
		if err != nil || port <= 0 || port > 65535 {
			continue
		}
		// Strip optional interface zone suffix (%eth0, %lo)
		if idx := strings.IndexByte(host, '%'); idx >= 0 {
			host = host[:idx]
		}
		key := proto + ":" + strconv.Itoa(port)
		h := hints[key]
		switch {
		case host == "*":
			// ss prints `*:<port>` specifically for AF_INET6 sockets with IPV6_V6ONLY=0 (dual-stack).
			h.hasV4 = true
			h.hasV6 = true
		case strings.HasPrefix(host, "[") || strings.Contains(host, ":"):
			h.hasV6 = true
		default:
			h.hasV4 = true
		}
		hints[key] = h
	}
	return hints
}

func readSSListeningStacks() (map[string]ssStackHint, bool) {
	ssBin, err := exec.LookPath("ss")
	if err != nil {
		for _, cand := range []string{"/usr/bin/ss", "/bin/ss", "/usr/sbin/ss", "/sbin/ss"} {
			if st, statErr := os.Stat(cand); statErr == nil && !st.IsDir() {
				ssBin = cand
				err = nil
				break
			}
		}
	}
	if err != nil {
		return nil, false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, ssBin, "-tulnH").Output()
	if err != nil {
		return nil, false
	}
	return parseSSListeningStacks(string(out)), true
}

func sysctlBindV6Only() bool {
	raw, err := os.ReadFile("/proc/sys/net/ipv6/bindv6only")
	if err != nil {
		return false
	}
	return strings.TrimSpace(string(raw)) == "1"
}

func readListeningPorts(meshIP string) []ListeningPort {
	type rawSock struct {
		proto      string
		port       int
		addr       string
		scope      string
		inode      string
		isV6       bool
		isWildcard bool
	}
	meshIPs := collectMeshBindIPs(meshIP)
	neededInodes := make(map[string]bool)
	var rows []rawSock

	parseFile := func(path, proto, listenState string, procIsV6 bool) {
		f, err := os.Open(path)
		if err != nil {
			return
		}
		defer func() { _ = f.Close() }()
		sc := bufio.NewScanner(f)
		first := true
		for sc.Scan() {
			if first {
				first = false
				continue
			}
			fields := strings.Fields(sc.Text())
			if len(fields) < 4 {
				continue
			}
			if listenState != "" && fields[3] != listenState {
				continue
			}
			parts := strings.Split(fields[1], ":")
			if len(parts) != 2 {
				continue
			}
			pVal, err := strconv.ParseInt(parts[1], 16, 32)
			if err != nil || pVal <= 0 || pVal > 65535 {
				continue
			}
			addr, ok := parseProcHexAddr(parts[0])
			addrStr := "0.0.0.0"
			isV6 := procIsV6
			isWildcard := false
			if ok {
				addrStr = addr.String()
				isV6 = addr.Is6()
				isWildcard = addr.IsUnspecified()
			}
			scope := classifyListenScope(addr, meshIPs)
			inode := ""
			if len(fields) >= 10 && fields[9] != "0" {
				inode = fields[9]
				neededInodes[inode] = true
			}
			rows = append(rows, rawSock{
				proto:      proto,
				port:       int(pVal),
				addr:       addrStr,
				scope:      scope,
				inode:      inode,
				isV6:       isV6,
				isWildcard: isWildcard,
			})
		}
	}

	parseFile("/proc/net/tcp", "tcp", "0A", false)
	parseFile("/proc/net/tcp6", "tcp", "0A", true)
	parseFile("/proc/net/udp", "udp", "07", false)
	parseFile("/proc/net/udp6", "udp", "07", true)

	inodeProc := mapSocketInodesToProcess(neededInodes)

	type aggPort struct {
		lp         ListeningPort
		hasV4      bool
		hasV6      bool
		v6Wildcard bool
	}
	byKey := make(map[string]*aggPort, len(rows))
	needSSCheck := false

	for _, r := range rows {
		key := r.proto + ":" + strconv.Itoa(r.port)
		proc := inodeProc[r.inode]
		entry, exists := byKey[key]
		if !exists {
			entry = &aggPort{
				lp: ListeningPort{Proto: r.proto, Port: r.port, Addr: r.addr, Scope: r.scope, Process: proc},
			}
			byKey[key] = entry
		} else {
			if scopeRank(r.scope) < scopeRank(entry.lp.Scope) {
				entry.lp.Scope = r.scope
				entry.lp.Addr = r.addr
			}
			if entry.lp.Process == "" && proc != "" {
				entry.lp.Process = proc
			}
		}
		if r.isV6 {
			entry.hasV6 = true
			if r.isWildcard && r.scope == "public" {
				entry.v6Wildcard = true
			}
		} else {
			entry.hasV4 = true
		}
	}

	for _, entry := range byKey {
		if entry.v6Wildcard && !entry.hasV4 {
			needSSCheck = true
			break
		}
	}

	var ssHints map[string]ssStackHint
	hasSS := false
	if needSSCheck {
		ssHints, hasSS = readSSListeningStacks()
	}
	defaultBindV6Only := false
	if needSSCheck && !hasSS {
		defaultBindV6Only = sysctlBindV6Only()
	}

	out := make([]ListeningPort, 0, len(byKey))
	for key, entry := range byKey {
		if entry.v6Wildcard && !entry.hasV4 {
			if hasSS {
				if h, ok := ssHints[key]; ok {
					if h.hasV4 {
						entry.hasV4 = true
					}
					if h.hasV6 {
						entry.hasV6 = true
					}
				}
			} else if !defaultBindV6Only {
				// Without `ss`, avoid misclassifying Go/dual-stack `::` listeners as IPv6-only.
				entry.hasV4 = true
			}
		}

		switch {
		case entry.hasV4 && entry.hasV6:
			entry.lp.IPFamily = "both"
			if entry.lp.Scope == "public" && (entry.lp.Addr == "0.0.0.0" || entry.lp.Addr == "::") {
				entry.lp.Addr = "*"
			}
		case entry.hasV6:
			entry.lp.IPFamily = "ipv6"
		default:
			entry.lp.IPFamily = "ipv4"
		}
		out = append(out, entry.lp)
	}
	sort.Slice(out, func(i, j int) bool {
		if scopeRank(out[i].Scope) != scopeRank(out[j].Scope) {
			return scopeRank(out[i].Scope) < scopeRank(out[j].Scope)
		}
		if out[i].Proto != out[j].Proto {
			return out[i].Proto < out[j].Proto
		}
		return out[i].Port < out[j].Port
	})
	return out
}
