package agent

import (
	"bufio"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
)

const linuxClockTicks = 100.0

type procPrevSample struct {
	cpuTicks uint64
	ioRead   uint64
	ioWrite  uint64
}

type ProcessCollector struct {
	mu          sync.Mutex
	prevTotal   uint64
	prevProcs   map[int]procPrevSample
	prevAt      time.Time
	uidCache    map[int]string
	uidCacheAt  time.Time
	bootTimeSec int64
}

func NewProcessCollector() *ProcessCollector {
	return &ProcessCollector{
		prevProcs:   make(map[int]procPrevSample),
		uidCache:    make(map[int]string),
		bootTimeSec: readProcStatBootTime(),
	}
}

func readProcStatBootTime() int64 {
	f, err := os.Open("/proc/stat")
	if err != nil {
		return 0
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "btime ") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				v, _ := strconv.ParseInt(fields[1], 10, 64)
				return v
			}
		}
	}
	return 0
}

func (pc *ProcessCollector) lookupUsername(uid int) string {
	pc.mu.Lock()
	if time.Since(pc.uidCacheAt) > 2*time.Minute || len(pc.uidCache) == 0 {
		pc.uidCache = parseEtcPasswd()
		pc.uidCacheAt = time.Now()
	}
	name := pc.uidCache[uid]
	pc.mu.Unlock()
	if name != "" {
		return name
	}
	return strconv.Itoa(uid)
}

func parseEtcPasswd() map[int]string {
	m := make(map[int]string)
	f, err := os.Open("/etc/passwd")
	if err != nil {
		return m
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, ":")
		if len(parts) < 3 {
			continue
		}
		if uid, err := strconv.Atoi(parts[2]); err == nil {
			m[uid] = parts[0]
		}
	}
	return m
}

type rawProcStat struct {
	pid        int
	comm       string
	state      string
	ppid       int
	utime      uint64
	stime      uint64
	nice       int
	threads    int
	startTicks uint64
	vsize      uint64
	rssBytes   uint64
}

func parseProcStatLine(pid int, raw string, pageSize uint64) (rawProcStat, bool) {
	lp := strings.IndexByte(raw, '(')
	rp := strings.LastIndexByte(raw, ')')
	if lp < 0 || rp <= lp || rp+2 >= len(raw) {
		return rawProcStat{}, false
	}
	comm := raw[lp+1 : rp]
	fields := strings.Fields(raw[rp+2:])
	if len(fields) < 22 {
		return rawProcStat{}, false
	}
	ppid, _ := strconv.Atoi(fields[1])
	utime, _ := strconv.ParseUint(fields[11], 10, 64)
	stime, _ := strconv.ParseUint(fields[12], 10, 64)
	nice, _ := strconv.Atoi(fields[16])
	threads, _ := strconv.Atoi(fields[17])
	startTicks, _ := strconv.ParseUint(fields[19], 10, 64)
	vsize, _ := strconv.ParseUint(fields[20], 10, 64)
	rssPages, _ := strconv.ParseInt(fields[21], 10, 64)
	if rssPages < 0 {
		rssPages = 0
	}
	return rawProcStat{
		pid:        pid,
		comm:       comm,
		state:      fields[0],
		ppid:       ppid,
		utime:      utime,
		stime:      stime,
		nice:       nice,
		threads:    threads,
		startTicks: startTicks,
		vsize:      vsize,
		rssBytes:   uint64(rssPages) * pageSize,
	}, true
}

func readProcStatusFields(pid int) (uid int, swapBytes uint64, rssBytes uint64, hasRSS bool) {
	uid = -1
	f, err := os.Open(filepath.Join("/proc", strconv.Itoa(pid), "status"))
	if err != nil {
		return uid, 0, 0, false
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		switch {
		case strings.HasPrefix(line, "Uid:"):
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				uid, _ = strconv.Atoi(fields[1])
			}
		case strings.HasPrefix(line, "VmSwap:"):
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				v, _ := strconv.ParseUint(fields[1], 10, 64)
				swapBytes = v * 1024
			}
		case strings.HasPrefix(line, "VmRSS:"):
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				v, _ := strconv.ParseUint(fields[1], 10, 64)
				rssBytes = v * 1024
				hasRSS = true
			}
		}
	}
	return uid, swapBytes, rssBytes, hasRSS
}

func readProcCmdline(pid int) string {
	raw, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "cmdline"))
	if err != nil || len(raw) == 0 {
		return ""
	}
	for i := range raw {
		if raw[i] == 0 {
			raw[i] = ' '
		}
	}
	s := strings.TrimSpace(string(raw))
	if len(s) > 512 {
		s = s[:512] + "…"
	}
	return s
}

func readProcIOBytes(pid int) (readBytes, writeBytes uint64, ok bool) {
	raw, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "io"))
	if err != nil {
		return 0, 0, false
	}
	sc := bufio.NewScanner(strings.NewReader(string(raw)))
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "read_bytes:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				readBytes, _ = strconv.ParseUint(fields[1], 10, 64)
				ok = true
			}
		} else if strings.HasPrefix(line, "write_bytes:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				writeBytes, _ = strconv.ParseUint(fields[1], 10, 64)
				ok = true
			}
		}
	}
	return readBytes, writeBytes, ok
}

func countProcFDs(pid int) int {
	entries, err := os.ReadDir(filepath.Join("/proc", strconv.Itoa(pid), "fd"))
	if err != nil {
		return 0
	}
	return len(entries)
}

func readProcCgroupTag(pid int) string {
	raw, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "cgroup"))
	if err != nil {
		return ""
	}
	return parseCgroupLabel(string(raw))
}

func parseCgroupLabel(raw string) string {
	sc := bufio.NewScanner(strings.NewReader(raw))
	best := ""
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		parts := strings.SplitN(line, ":", 3)
		if len(parts) < 3 {
			continue
		}
		cgPath := strings.TrimSpace(parts[2])
		if cgPath == "" || cgPath == "/" {
			continue
		}
		if idx := strings.Index(cgPath, "docker-"); idx >= 0 {
			seg := cgPath[idx+len("docker-"):]
			seg = strings.TrimSuffix(strings.Split(seg, "/")[0], ".scope")
			if len(seg) > 12 {
				seg = seg[:12]
			}
			return "docker:" + seg
		}
		if strings.Contains(cgPath, "/docker/") {
			seg := cgPath[strings.Index(cgPath, "/docker/")+len("/docker/"):]
			seg = strings.Split(seg, "/")[0]
			if len(seg) > 12 {
				seg = seg[:12]
			}
			if seg != "" {
				return "docker:" + seg
			}
		}
		base := filepath.Base(cgPath)
		if strings.HasSuffix(base, ".service") {
			return strings.TrimSuffix(base, ".service")
		}
		if strings.HasSuffix(base, ".scope") && best == "" {
			best = strings.TrimSuffix(base, ".scope")
		}
	}
	return best
}

func (pc *ProcessCollector) takeLightSnapshot() (uint64, map[int]procPrevSample) {
	totalCPU, _ := readProcStatCPU()
	out := make(map[int]procPrevSample, 128)
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return totalCPU, out
	}
	pageSize := uint64(os.Getpagesize())
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 {
			continue
		}
		raw, err := os.ReadFile(filepath.Join("/proc", e.Name(), "stat"))
		if err != nil {
			continue
		}
		st, ok := parseProcStatLine(pid, string(raw), pageSize)
		if !ok {
			continue
		}
		rB, wB, _ := readProcIOBytes(pid)
		out[pid] = procPrevSample{
			cpuTicks: st.utime + st.stime,
			ioRead:   rB,
			ioWrite:  wB,
		}
	}
	return totalCPU, out
}

func (pc *ProcessCollector) ListProcesses() protocol.ProcessListResponse {
	pc.mu.Lock()
	needWarmup := pc.prevAt.IsZero() || time.Since(pc.prevAt) > 2*time.Minute
	pc.mu.Unlock()

	if needWarmup {
		t0, s0 := pc.takeLightSnapshot()
		pc.mu.Lock()
		pc.prevTotal = t0
		pc.prevProcs = s0
		pc.prevAt = time.Now()
		pc.mu.Unlock()
		time.Sleep(180 * time.Millisecond)
	}

	now := time.Now()
	nowUnix := now.Unix()
	totalCPU, idleCPU := readProcStatCPU()
	l1, l5, l15, _, _ := readLoadAvgFull()
	mem := readMemInfoFull()
	bootUptime := readBootUptimeSec()
	pageSize := uint64(os.Getpagesize())

	pc.mu.Lock()
	prevTotal := pc.prevTotal
	prevProcs := pc.prevProcs
	prevAt := pc.prevAt
	bootTime := pc.bootTimeSec
	if bootTime == 0 {
		bootTime = readProcStatBootTime()
		pc.bootTimeSec = bootTime
	}
	pc.mu.Unlock()

	dTotal := uint64(0)
	if totalCPU > prevTotal {
		dTotal = totalCPU - prevTotal
	}
	elapsedSec := 0.0
	if !prevAt.IsZero() {
		elapsedSec = now.Sub(prevAt).Seconds()
	}

	entries, err := os.ReadDir("/proc")
	if err != nil {
		return protocol.ProcessListResponse{CollectedAt: now.UTC(), SelfPID: os.Getpid()}
	}

	nextProcs := make(map[int]procPrevSample, len(entries))
	items := make([]protocol.ProcessInfo, 0, 128)
	sum := protocol.ProcessListSummary{
		CPUCores:      runtime.NumCPU(),
		MemUsed:       mem.used,
		MemTotal:      mem.total,
		Load1:         l1,
		Load5:         l5,
		Load15:        l15,
		BootUptimeSec: bootUptime,
	}
	if dTotal > 0 {
		// Compute aggregate CPU roughly from summed process deltas or /proc/stat delta
		_ = idleCPU
	}

	var cpuPctSum float64
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 {
			continue
		}
		statRaw, err := os.ReadFile(filepath.Join("/proc", e.Name(), "stat"))
		if err != nil {
			continue
		}
		st, ok := parseProcStatLine(pid, string(statRaw), pageSize)
		if !ok {
			continue
		}
		uid, swapBytes, statusRSS, hasRSS := readProcStatusFields(pid)
		rss := st.rssBytes
		if hasRSS {
			rss = statusRSS
		}
		cmdline := readProcCmdline(pid)
		isKernel := pid == 2 || st.ppid == 2 || (cmdline == "" && rss == 0 && st.vsize == 0)
		ioR, ioW, _ := readProcIOBytes(pid)
		fdCnt := countProcFDs(pid)
		cg := ""
		if !isKernel {
			cg = readProcCgroupTag(pid)
		}

		curTicks := st.utime + st.stime
		nextProcs[pid] = procPrevSample{
			cpuTicks: curTicks,
			ioRead:   ioR,
			ioWrite:  ioW,
		}

		var cpuPct float64
		var ioRRate, ioWRate uint64
		if prev, exists := prevProcs[pid]; exists {
			if dTotal > 0 && curTicks >= prev.cpuTicks {
				cpuPct = float64(curTicks-prev.cpuTicks) * 100.0 / float64(dTotal)
				if cpuPct > 100 {
					cpuPct = 100
				}
				cpuPct = math.Round(cpuPct*100) / 100
			}
			if elapsedSec >= 0.1 {
				if ioR >= prev.ioRead {
					ioRRate = uint64(float64(ioR-prev.ioRead) / elapsedSec)
				}
				if ioW >= prev.ioWrite {
					ioWRate = uint64(float64(ioW-prev.ioWrite) / elapsedSec)
				}
			}
		}

		memPct := 0.0
		if mem.total > 0 && rss > 0 {
			memPct = math.Round((float64(rss)*100.0/float64(mem.total))*100) / 100
		}

		var startUnix, upSec int64
		if bootTime > 0 && st.startTicks > 0 {
			startUnix = bootTime + int64(float64(st.startTicks)/linuxClockTicks)
			if nowUnix >= startUnix {
				upSec = nowUnix - startUnix
			}
		}

		user := "-"
		if uid >= 0 {
			user = pc.lookupUsername(uid)
		}

		sum.Total++
		sum.ThreadsTotal += st.threads
		if isKernel {
			sum.KernelCount++
		}
		switch st.state {
		case "R":
			sum.Running++
		case "S", "I":
			sum.Sleeping++
		case "D":
			sum.DiskSleep++
		case "Z":
			sum.Zombie++
		case "T", "t":
			sum.Stopped++
		}
		cpuPctSum += cpuPct

		items = append(items, protocol.ProcessInfo{
			PID:          pid,
			PPID:         st.ppid,
			Name:         st.comm,
			Cmdline:      cmdline,
			User:         user,
			State:        st.state,
			CPUPercent:   cpuPct,
			MemPercent:   memPct,
			RSS:          rss,
			VSize:        st.vsize,
			Swap:         swapBytes,
			Threads:      st.threads,
			Nice:         st.nice,
			FDCount:      fdCnt,
			IOReadBytes:  ioR,
			IOWriteBytes: ioW,
			IOReadRate:   ioRRate,
			IOWriteRate:  ioWRate,
			StartTime:    startUnix,
			UptimeSec:    upSec,
			Cgroup:       cg,
			IsKernel:     isKernel,
		})
	}

	if cpuPctSum > 100 {
		cpuPctSum = 100
	}
	sum.CPUPercent = math.Round(cpuPctSum*10) / 10

	pc.mu.Lock()
	pc.prevTotal = totalCPU
	pc.prevProcs = nextProcs
	pc.prevAt = now
	pc.mu.Unlock()

	sort.Slice(items, func(i, j int) bool {
		if items[i].CPUPercent != items[j].CPUPercent {
			return items[i].CPUPercent > items[j].CPUPercent
		}
		if items[i].RSS != items[j].RSS {
			return items[i].RSS > items[j].RSS
		}
		return items[i].PID < items[j].PID
	})

	return protocol.ProcessListResponse{
		CollectedAt: now.UTC(),
		Summary:     sum,
		Items:       items,
		SelfPID:     os.Getpid(),
	}
}

func TopProcesses(items []protocol.ProcessInfo, limit int) (topCPU []protocol.ProcessInfo, topMem []protocol.ProcessInfo) {
	if limit <= 0 {
		limit = 8
	}
	nonKernel := make([]protocol.ProcessInfo, 0, len(items))
	for _, it := range items {
		if !it.IsKernel {
			nonKernel = append(nonKernel, it)
		}
	}
	if len(nonKernel) == 0 {
		nonKernel = append(nonKernel, items...)
	}

	byCPU := append([]protocol.ProcessInfo(nil), nonKernel...)
	sort.Slice(byCPU, func(i, j int) bool {
		if byCPU[i].CPUPercent != byCPU[j].CPUPercent {
			return byCPU[i].CPUPercent > byCPU[j].CPUPercent
		}
		return byCPU[i].RSS > byCPU[j].RSS
	})
	if len(byCPU) > limit {
		byCPU = byCPU[:limit]
	}

	byMem := append([]protocol.ProcessInfo(nil), nonKernel...)
	sort.Slice(byMem, func(i, j int) bool {
		if byMem[i].RSS != byMem[j].RSS {
			return byMem[i].RSS > byMem[j].RSS
		}
		return byMem[i].CPUPercent > byMem[j].CPUPercent
	})
	if len(byMem) > limit {
		byMem = byMem[:limit]
	}
	return byCPU, byMem
}

func (pc *ProcessCollector) GetProcessDetail(pid int) (*protocol.ProcessDetailResponse, error) {
	if pid <= 0 {
		return nil, fmt.Errorf("无效 PID: %d", pid)
	}
	list := pc.ListProcesses()
	var target *protocol.ProcessInfo
	byPID := make(map[int]protocol.ProcessInfo, len(list.Items))
	for i := range list.Items {
		it := list.Items[i]
		byPID[it.PID] = it
		if it.PID == pid {
			cp := it
			target = &cp
		}
	}
	if target == nil {
		return nil, fmt.Errorf("进程 PID %d 不存在或已退出", pid)
	}

	pidStr := strconv.Itoa(pid)
	exe, _ := os.Readlink(filepath.Join("/proc", pidStr, "exe"))
	cwd, _ := os.Readlink(filepath.Join("/proc", pidStr, "cwd"))
	parentName := ""
	if p, ok := byPID[target.PPID]; ok {
		parentName = p.Name
	}

	children := make([]protocol.ProcessChildRef, 0)
	for _, it := range list.Items {
		if it.PPID == pid {
			children = append(children, protocol.ProcessChildRef{
				PID:   it.PID,
				Name:  it.Name,
				State: it.State,
				RSS:   it.RSS,
			})
		}
	}
	sort.Slice(children, func(i, j int) bool { return children[i].PID < children[j].PID })

	pss := readProcPSSBytes(pid)
	ports := readProcessListeningPorts(pid)
	envPreview := readProcEnvPreview(pid, 40)

	return &protocol.ProcessDetailResponse{
		Process:        *target,
		Exe:            exe,
		Cwd:            cwd,
		ParentName:     parentName,
		PSS:            pss,
		Children:       children,
		ListeningPorts: ports,
		EnvPreview:     envPreview,
		SelfPID:        os.Getpid(),
	}, nil
}

func readProcPSSBytes(pid int) uint64 {
	raw, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "smaps_rollup"))
	if err != nil {
		return 0
	}
	sc := bufio.NewScanner(strings.NewReader(string(raw)))
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "Pss:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				v, _ := strconv.ParseUint(fields[1], 10, 64)
				return v * 1024
			}
		}
	}
	return 0
}

func maskEnvEntry(entry string) string {
	idx := strings.IndexByte(entry, '=')
	if idx <= 0 {
		return entry
	}
	k := entry[:idx]
	v := entry[idx+1:]
	up := strings.ToUpper(k)
	for _, sens := range []string{"PASS", "SECRET", "TOKEN", "KEY", "AUTH", "COOKIE", "CRED", "CERT", "PRIVATE", "SIGNATURE"} {
		if strings.Contains(up, sens) {
			return k + "=***"
		}
	}
	if len(v) > 160 {
		v = v[:160] + "…"
	}
	return k + "=" + v
}

func readProcEnvPreview(pid int, limit int) []string {
	raw, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "environ"))
	if err != nil || len(raw) == 0 {
		return nil
	}
	parts := strings.Split(string(raw), "\x00")
	out := make([]string, 0, limit)
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		out = append(out, maskEnvEntry(p))
		if len(out) >= limit {
			break
		}
	}
	sort.Strings(out)
	return out
}

func readProcessListeningPorts(pid int) []protocol.ProcessPortRef {
	fdDir := filepath.Join("/proc", strconv.Itoa(pid), "fd")
	fds, err := os.ReadDir(fdDir)
	if err != nil || len(fds) == 0 {
		return nil
	}
	inodes := make(map[string]bool)
	for _, fd := range fds {
		link, err := os.Readlink(filepath.Join(fdDir, fd.Name()))
		if err != nil || !strings.HasPrefix(link, "socket:[") || !strings.HasSuffix(link, "]") {
			continue
		}
		inodes[link[len("socket:["):len(link)-1]] = true
	}
	if len(inodes) == 0 {
		return nil
	}
	seen := make(map[string]bool)
	out := make([]protocol.ProcessPortRef, 0)
	parse := func(path, proto, stateHex string) {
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
			if len(fields) < 10 {
				continue
			}
			if stateHex != "" && fields[3] != stateHex {
				continue
			}
			if !inodes[fields[9]] {
				continue
			}
			parts := strings.Split(fields[1], ":")
			if len(parts) != 2 {
				continue
			}
			portVal, err := strconv.ParseInt(parts[1], 16, 32)
			if err != nil || portVal <= 0 || portVal > 65535 {
				continue
			}
			addrStr := "0.0.0.0"
			if addr, ok := parseProcHexAddr(parts[0]); ok {
				addrStr = addr.String()
			}
			key := fmt.Sprintf("%s:%s:%d", proto, addrStr, portVal)
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, protocol.ProcessPortRef{
				Proto: proto,
				Addr:  addrStr,
				Port:  int(portVal),
			})
		}
	}
	parse("/proc/net/tcp", "tcp", "0A")
	parse("/proc/net/tcp6", "tcp", "0A")
	parse("/proc/net/udp", "udp", "07")
	parse("/proc/net/udp6", "udp", "07")
	sort.Slice(out, func(i, j int) bool {
		if out[i].Proto != out[j].Proto {
			return out[i].Proto < out[j].Proto
		}
		return out[i].Port < out[j].Port
	})
	return out
}

func SendProcessSignal(pid int, sigName string) error {
	if pid <= 1 {
		return fmt.Errorf("出于安全保护，禁止向系统核心进程 PID %d 发送信号", pid)
	}
	if pid == os.Getpid() {
		return fmt.Errorf("出于安全保护，禁止通过面板终止 OmniPulse Agent 自身进程 (PID %d)", pid)
	}
	if statRaw, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "stat")); err == nil {
		if st, ok := parseProcStatLine(pid, string(statRaw), uint64(os.Getpagesize())); ok {
			cmdline := readProcCmdline(pid)
			if pid == 2 || st.ppid == 2 || (cmdline == "" && st.rssBytes == 0 && st.vsize == 0) {
				return fmt.Errorf("出于安全保护，禁止操作内核线程 PID %d (%s)", pid, st.comm)
			}
		}
	} else {
		return fmt.Errorf("进程 PID %d 不存在或无权限访问", pid)
	}

	var sig syscall.Signal
	switch strings.ToUpper(strings.TrimSpace(sigName)) {
	case "TERM", "SIGTERM":
		sig = syscall.SIGTERM
	case "KILL", "SIGKILL":
		sig = syscall.SIGKILL
	case "HUP", "SIGHUP":
		sig = syscall.SIGHUP
	case "STOP", "SIGSTOP":
		sig = syscall.SIGSTOP
	case "CONT", "SIGCONT":
		sig = syscall.SIGCONT
	default:
		return fmt.Errorf("不支持的信号类型: %s（支持 TERM / KILL / HUP / STOP / CONT）", sigName)
	}

	if err := syscall.Kill(pid, sig); err != nil {
		return fmt.Errorf("向 PID %d 发送 %s 失败: %v", pid, strings.ToUpper(sigName), err)
	}
	return nil
}
