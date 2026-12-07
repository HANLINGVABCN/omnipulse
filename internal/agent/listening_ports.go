package agent

import (
	"bufio"
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

type ListeningPort struct {
	Proto   string `json:"proto"`
	Port    int    `json:"port"`
	Addr    string `json:"addr,omitempty"`
	Scope   string `json:"scope,omitempty"`   // public | mesh | local
	Process string `json:"process,omitempty"`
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

func readListeningPorts(meshIP string) []ListeningPort {
	type rawSock struct {
		proto string
		port  int
		addr  string
		scope string
		inode string
	}
	meshIPs := collectMeshBindIPs(meshIP)
	neededInodes := make(map[string]bool)
	var rows []rawSock

	parseFile := func(path, proto, listenState string) {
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
			if ok {
				addrStr = addr.String()
			}
			scope := classifyListenScope(addr, meshIPs)
			inode := ""
			if len(fields) >= 10 && fields[9] != "0" {
				inode = fields[9]
				neededInodes[inode] = true
			}
			rows = append(rows, rawSock{
				proto: proto,
				port:  int(pVal),
				addr:  addrStr,
				scope: scope,
				inode: inode,
			})
		}
	}

	parseFile("/proc/net/tcp", "tcp", "0A")
	parseFile("/proc/net/tcp6", "tcp", "0A")
	parseFile("/proc/net/udp", "udp", "07")
	parseFile("/proc/net/udp6", "udp", "07")

	inodeProc := mapSocketInodesToProcess(neededInodes)

	byKey := make(map[string]ListeningPort, len(rows))
	for _, r := range rows {
		key := r.proto + ":" + strconv.Itoa(r.port)
		proc := inodeProc[r.inode]
		cur, exists := byKey[key]
		if !exists {
			byKey[key] = ListeningPort{Proto: r.proto, Port: r.port, Addr: r.addr, Scope: r.scope, Process: proc}
			continue
		}
		if scopeRank(r.scope) < scopeRank(cur.Scope) {
			cur.Scope = r.scope
			cur.Addr = r.addr
		}
		if cur.Process == "" && proc != "" {
			cur.Process = proc
		}
		byKey[key] = cur
	}

	out := make([]ListeningPort, 0, len(byKey))
	for _, lp := range byKey {
		out = append(out, lp)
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
