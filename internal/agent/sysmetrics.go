package agent

import (
	"bufio"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/mesh"
	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
	"github.com/HANLINGVABCN/omnipulse/internal/proxydeploy"
)

type ifaceCounter struct {
	rx uint64
	tx uint64
}

type MetricsCollector struct {
	mu             sync.Mutex
	prevTotal      uint64
	prevIdle       uint64
	prevUser       uint64
	prevSys        uint64
	prevIOWait     uint64
	prevRx         uint64
	prevTx         uint64
	prevDiskRead   uint64
	prevDiskWrite  uint64
	prevAt         time.Time
	prevIfaces     map[string]ifaceCounter
	prevIfaceAt    time.Time
	cachedOS          string
	cachedPlatformEnv string
	cachedKernel      string
	cachedCPUModel    string
	cachedVirt        string
	cachedCloudVPC    bool
	cachedNft         bool
	cachedPy3         bool
	cachedSystemd     bool
	cachedStatic      bool
	binDir            string
}

func (c *MetricsCollector) SetBinDir(dir string) {
	c.mu.Lock()
	c.binDir = dir
	c.mu.Unlock()
}

func NewMetricsCollector() *MetricsCollector {
	return &MetricsCollector{
		prevIfaces: make(map[string]ifaceCounter),
	}
}

func (c *MetricsCollector) Collect() *protocol.SysMetrics {
	return c.CollectWithPublic("", "")
}

func (c *MetricsCollector) CollectWithPublic(pubV4, pubV6 string) *protocol.SysMetrics {
	host, _ := os.Hostname()

	c.mu.Lock()
	if !c.cachedStatic {
		c.cachedPlatformEnv = DetectPlatformEnv()
		c.cachedOS = readOSPrettyNameForEnv(c.cachedPlatformEnv)
		c.cachedKernel = readKernelRelease()
		c.cachedCPUModel = readCPUModelName()
		c.cachedVirt = detectVirtualization()
		c.cachedCloudVPC = detectCloudVPCFromDMI()
		c.cachedSystemd = ProbeHasSystemd()
		c.cachedStatic = true
	}
	if !c.cachedNft && c.cachedPlatformEnv == "linux" {
		c.cachedNft = hasAnyBin("nft", "/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft")
	}
	if !c.cachedPy3 {
		c.cachedPy3 = hasAnyBin("python3")
	}
	platformEnv := c.cachedPlatformEnv
	osName := c.cachedOS
	kernel := c.cachedKernel
	cpuModel := c.cachedCPUModel
	virt := c.cachedVirt
	cloudVPC := c.cachedCloudVPC
	hasNft := c.cachedNft
	hasPy3 := c.cachedPy3
	hasSystemd := c.cachedSystemd
	binDir := c.binDir
	c.mu.Unlock()

	isRoot := os.Geteuid() == 0
	hasTun := ProbeHasTun(platformEnv, isRoot)
	hasDocker := ProbeHasDocker(platformEnv)
	hasEasyTier := hasAnyBin("easytier-core")
	if !hasEasyTier && binDir != "" {
		hasEasyTier = hasAnyBin(filepath.Join(binDir, "easytier-core"))
	}
	var easyTierVer string
	if hasEasyTier {
		if etInfo, ok := mesh.ProbeEasyTierBinary(binDir); ok {
			easyTierVer = etInfo.Version
		}
	}
	hasSingBox := hasAnyBin("sing-box")
	if !hasSingBox && binDir != "" {
		hasSingBox = hasAnyBin(filepath.Join(binDir, "sing-box"))
	}
	var singBoxVer string
	if hasSingBox {
		if sbInfo, ok := proxydeploy.ProbeSingBoxBinary(binDir); ok {
			singBoxVer = sbInfo.Version
		}
	}
	hasTsubasa := hasAnyBin("tsubasa-tun")
	if !hasTsubasa && binDir != "" {
		hasTsubasa = hasAnyBin(filepath.Join(binDir, "tsubasa-tun"))
	}
	var tsubasaVer, tsubasaFEC string
	var tsubasaWire int
	if hasTsubasa {
		if tInfo, ok := proxydeploy.ProbeTsubasaBinary(binDir); ok {
			tsubasaVer = tInfo.Version
			tsubasaWire = tInfo.WireProto
			tsubasaFEC = tInfo.FEC
		}
	}

	localV4s, hasGlobalV6 := collectLocalAddrs()
	isNAT := detectIsNATWithCloud(pubV4, localV4s, cloudVPC)

	m := &protocol.SysMetrics{
		Hostname:         host,
		OS:               osName,
		Arch:             runtime.GOARCH,
		Kernel:           kernel,
		CPUModel:         cpuModel,
		Virtualization:   virt,
		BootUptimeSec:    readBootUptimeSec(),
		CPUCores:         runtime.NumCPU(),
		IsNAT:            isNAT,
		HasPublicIPv6:    hasGlobalV6 || strings.TrimSpace(pubV6) != "",
		LocalIPv4s:       localV4s,
		HasNft:           hasNft,
		HasPython3:       hasPy3,
		HasEasyTier:      hasEasyTier,
		EasyTierVersion:  easyTierVer,
		HasSingBox:       hasSingBox,
		SingBoxVersion:   singBoxVer,
		IsRoot:           isRoot,
		TunnelSupported:  true,
		PlatformEnv:      platformEnv,
		HasSystemd:       hasSystemd,
		HasTun:           hasTun,
		HasDocker:        hasDocker,
		HasTsubasa:       hasTsubasa,
		TsubasaVersion:   tsubasaVer,
		TsubasaWireProto: tsubasaWire,
		TsubasaFEC:       tsubasaFEC,
	}

	m.Load1, m.Load5, m.Load15, m.ProcsRunning, m.ProcsTotal = readLoadAvgFull()
	if platformEnv == "darwin" && m.Load1 == 0 && m.Load5 == 0 && m.Load15 == 0 {
		m.Load1, m.Load5, m.Load15 = readDarwinLoadAvg()
	}
	memInfo := readMemInfoFull()
	if platformEnv == "darwin" && memInfo.total == 0 {
		memInfo.total = readDarwinMemTotal()
	}
	m.MemTotal = memInfo.total
	m.MemUsed = memInfo.used
	m.MemCached = memInfo.cached
	m.MemBuffers = memInfo.buffers
	m.SwapTotal = memInfo.swapTotal
	m.SwapUsed = memInfo.swapUsed
	if m.MemTotal > 0 && m.MemTotal < 600*1024*1024 {
		m.LowMemory = true
	}

	if platformEnv == "termux" {
		if st, err := statfsTermuxUserStorage(); err == nil {
			m.DiskTotal = st.Total
			if st.Total >= st.Avail {
				m.DiskUsed = st.Total - st.Avail
			}
		}
	} else {
		diskTotal, diskUsed := aggregateLocalDiskUsage(c.CollectDiskPartitions())
		if diskTotal > 0 {
			m.DiskTotal = diskTotal
			m.DiskUsed = diskUsed
		} else if st, err := statfsInfo("/"); err == nil {
			m.DiskTotal = st.Total
			if st.Total >= st.Avail {
				m.DiskUsed = st.Total - st.Avail
			}
		}
	}

	m.TCPConns, m.UDPConns = readSockStatCounts()
	m.FDAllocated, m.FDMax = readFileNR()
	m.TemperatureC = readThermalTempC()

	totalCPU, idleCPU, userCPU, sysCPU, iowaitCPU, cpuRestricted := readProcStatCPUFull()
	m.CPURestricted = cpuRestricted
	diskR, diskW := readProcDiskStatsBytes()

	c.mu.Lock()
	defer c.mu.Unlock()
	rx, tx := readProcNetDev()
	now := time.Now()
	if !c.prevAt.IsZero() {
		if totalCPU > c.prevTotal {
			dTotal := totalCPU - c.prevTotal
			dIdle := idleCPU - c.prevIdle
			if dTotal > 0 && dTotal >= dIdle {
				m.CPUPercent = float64(dTotal-dIdle) * 100.0 / float64(dTotal)
			}
			if dTotal > 0 {
				if userCPU >= c.prevUser {
					m.CPUUser = float64(userCPU-c.prevUser) * 100.0 / float64(dTotal)
				}
				if sysCPU >= c.prevSys {
					m.CPUSys = float64(sysCPU-c.prevSys) * 100.0 / float64(dTotal)
				}
				if iowaitCPU >= c.prevIOWait {
					m.CPUIOWait = float64(iowaitCPU-c.prevIOWait) * 100.0 / float64(dTotal)
				}
			}
		}
		sec := now.Sub(c.prevAt).Seconds()
		if sec >= 0.4 {
			if rx >= c.prevRx {
				m.NetRxRate = uint64(float64(rx-c.prevRx) / sec)
			}
			if tx >= c.prevTx {
				m.NetTxRate = uint64(float64(tx-c.prevTx) / sec)
			}
			if diskR >= c.prevDiskRead {
				m.DiskReadRate = uint64(float64(diskR-c.prevDiskRead) / sec)
			}
			if diskW >= c.prevDiskWrite {
				m.DiskWriteRate = uint64(float64(diskW-c.prevDiskWrite) / sec)
			}
		}
	}
	m.NetRxBytes = rx
	m.NetTxBytes = tx
	c.prevTotal = totalCPU
	c.prevIdle = idleCPU
	c.prevUser = userCPU
	c.prevSys = sysCPU
	c.prevIOWait = iowaitCPU
	c.prevRx = rx
	c.prevTx = tx
	c.prevDiskRead = diskR
	c.prevDiskWrite = diskW
	c.prevAt = now
	return m
}

func readOSPrettyNameForEnv(platformEnv string) string {
	switch platformEnv {
	case "termux":
		if v := strings.TrimSpace(os.Getenv("TERMUX_VERSION")); v != "" {
			return "Android Termux " + v
		}
		return "Android Termux"
	case "darwin":
		return readDarwinOSPrettyName()
	}
	name := readOSPrettyName()
	if platformEnv == "wsl" && !strings.Contains(strings.ToLower(name), "wsl") {
		return name + " (WSL2)"
	}
	return name
}

func readOSPrettyName() string {
	f, err := os.Open("/etc/os-release")
	if err != nil {
		return runtime.GOOS
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "PRETTY_NAME=") {
			return strings.Trim(strings.TrimPrefix(line, "PRETTY_NAME="), `"`)
		}
	}
	return runtime.GOOS
}

func readKernelRelease() string {
	raw, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
}

func readCPUModelName() string {
	f, err := os.Open("/proc/cpuinfo")
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()
	var model, hardware, impl string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		idx := strings.IndexByte(line, ':')
		if idx <= 0 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(line[:idx]))
		v := strings.TrimSpace(line[idx+1:])
		if v == "" {
			continue
		}
		switch k {
		case "model name":
			model = v
		case "hardware":
			if hardware == "" {
				hardware = v
			}
		case "cpu implementer":
			if impl == "" {
				impl = v
			}
		}
		if model != "" {
			break
		}
	}
	if model != "" {
		return model
	}
	if hardware != "" {
		return hardware
	}
	if runtime.GOARCH == "arm64" && impl != "" {
		return "ARM64 Processor"
	}
	return ""
}

func detectVirtualization() string {
	if runtime.GOOS != "linux" {
		return ""
	}
	if _, err := os.Stat("/.dockerenv"); err == nil {
		return "Docker"
	}
	if raw, err := os.ReadFile("/proc/1/cgroup"); err == nil {
		low := strings.ToLower(string(raw))
		switch {
		case strings.Contains(low, "docker"):
			return "Docker"
		case strings.Contains(low, "lxc"):
			return "LXC"
		case strings.Contains(low, "kubepods"):
			return "Kubernetes"
		}
	}
	if _, err := os.Stat("/proc/user_beancounters"); err == nil {
		return "OpenVZ"
	}
	var parts []string
	for _, fn := range []string{
		"/sys/class/dmi/id/product_name",
		"/sys/class/dmi/id/sys_vendor",
		"/sys/hypervisor/type",
	} {
		if b, err := os.ReadFile(fn); err == nil {
			s := strings.TrimSpace(string(b))
			if s != "" {
				parts = append(parts, s)
			}
		}
	}
	low := strings.ToLower(strings.Join(parts, " "))
	switch {
	case strings.Contains(low, "kvm") || strings.Contains(low, "qemu"):
		return "KVM"
	case strings.Contains(low, "vmware"):
		return "VMware"
	case strings.Contains(low, "microsoft") && strings.Contains(low, "virtual"):
		return "Hyper-V"
	case strings.Contains(low, "xen"):
		return "Xen"
	case strings.Contains(low, "oracle") || strings.Contains(low, "amazon ec2") || strings.Contains(low, "google compute"):
		return "KVM / Cloud"
	case strings.Contains(low, "virtualbox"):
		return "VirtualBox"
	case strings.Contains(low, "bhyve"):
		return "bhyve"
	}
	if raw, err := os.ReadFile("/proc/cpuinfo"); err == nil {
		if strings.Contains(string(raw), "hypervisor") {
			return "VM"
		}
	}
	return "Physical"
}

func readBootUptimeSec() int64 {
	raw, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0
	}
	fields := strings.Fields(string(raw))
	if len(fields) == 0 {
		return 0
	}
	v, err := strconv.ParseFloat(fields[0], 64)
	if err != nil || v < 0 {
		return 0
	}
	return int64(v)
}

func readLoadAvg() (float64, float64, float64) {
	l1, l5, l15, _, _ := readLoadAvgFull()
	return l1, l5, l15
}

func readLoadAvgFull() (l1, l5, l15 float64, running, total int) {
	raw, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return 0, 0, 0, 0, 0
	}
	fields := strings.Fields(string(raw))
	if len(fields) < 3 {
		return 0, 0, 0, 0, 0
	}
	l1, _ = strconv.ParseFloat(fields[0], 64)
	l5, _ = strconv.ParseFloat(fields[1], 64)
	l15, _ = strconv.ParseFloat(fields[2], 64)
	if len(fields) >= 4 {
		parts := strings.SplitN(fields[3], "/", 2)
		if len(parts) == 2 {
			running, _ = strconv.Atoi(parts[0])
			total, _ = strconv.Atoi(parts[1])
		}
	}
	return l1, l5, l15, running, total
}

type memInfoFull struct {
	total     uint64
	used      uint64
	cached    uint64
	buffers   uint64
	swapTotal uint64
	swapUsed  uint64
}

func readMemInfo() (totalBytes, usedBytes uint64) {
	m := readMemInfoFull()
	return m.total, m.used
}

func readMemInfoFull() memInfoFull {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return memInfoFull{}
	}
	defer func() { _ = f.Close() }()
	var memTotalKB, memAvailKB, memFreeKB, buffersKB, cachedKB, sReclaimableKB uint64
	var swapTotalKB, swapFreeKB uint64
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 {
			continue
		}
		v, _ := strconv.ParseUint(fields[1], 10, 64)
		switch fields[0] {
		case "MemTotal:":
			memTotalKB = v
		case "MemAvailable:":
			memAvailKB = v
		case "MemFree:":
			memFreeKB = v
		case "Buffers:":
			buffersKB = v
		case "Cached:":
			cachedKB = v
		case "SReclaimable:":
			sReclaimableKB = v
		case "SwapTotal:":
			swapTotalKB = v
		case "SwapFree:":
			swapFreeKB = v
		}
	}
	if memAvailKB == 0 && memTotalKB > 0 {
		memAvailKB = memFreeKB + buffersKB + cachedKB
	}
	out := memInfoFull{
		total:     memTotalKB * 1024,
		cached:    (cachedKB + sReclaimableKB) * 1024,
		buffers:   buffersKB * 1024,
		swapTotal: swapTotalKB * 1024,
	}
	if memTotalKB >= memAvailKB {
		out.used = (memTotalKB - memAvailKB) * 1024
	}
	if swapTotalKB >= swapFreeKB {
		out.swapUsed = (swapTotalKB - swapFreeKB) * 1024
	}
	return out
}

func readProcStatCPU() (total, idle uint64) {
	t, id, _, _, _, _ := readProcStatCPUFull()
	return t, id
}

func readProcStatCPUFull() (total, idle, user, sys, iowait uint64, restricted bool) {
	f, err := os.Open("/proc/stat")
	if err != nil {
		return 0, 0, 0, 0, 0, os.IsPermission(err)
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	if !sc.Scan() {
		return 0, 0, 0, 0, 0, false
	}
	fields := strings.Fields(sc.Text())
	if len(fields) < 5 || fields[0] != "cpu" {
		return 0, 0, 0, 0, 0, false
	}
	for i := 1; i < len(fields); i++ {
		v, _ := strconv.ParseUint(fields[i], 10, 64)
		total += v
		switch i {
		case 1, 2: // user, nice
			user += v
		case 3, 6, 7: // system, irq, softirq
			sys += v
		case 4: // idle
			idle += v
		case 5: // iowait
			idle += v
			iowait += v
		}
	}
	return total, idle, user, sys, iowait, false
}

func isWholeBlockDisk(name string) bool {
	if name == "" || strings.HasPrefix(name, "loop") || strings.HasPrefix(name, "ram") || strings.HasPrefix(name, "sr") || strings.HasPrefix(name, "zram") {
		return false
	}
	if strings.HasPrefix(name, "dm-") || strings.HasPrefix(name, "md") {
		return true
	}
	// nvme0n1 is whole disk, nvme0n1p1 is partition
	if strings.HasPrefix(name, "nvme") || strings.HasPrefix(name, "mmcblk") {
		if idx := strings.LastIndexByte(name, 'p'); idx > 0 && idx+1 < len(name) {
			allDigits := true
			for i := idx + 1; i < len(name); i++ {
				if name[i] < '0' || name[i] > '9' {
					allDigits = false
					break
				}
			}
			if allDigits {
				return false
			}
		}
		return true
	}
	// sda/vda/xvda/hda are whole disks; sda1/vda1 are partitions
	for _, pfx := range []string{"sd", "vd", "xvd", "hd"} {
		if strings.HasPrefix(name, pfx) {
			last := name[len(name)-1]
			return last < '0' || last > '9'
		}
	}
	return false
}

func readProcDiskStatsBytes() (readBytes, writeBytes uint64) {
	f, err := os.Open("/proc/diskstats")
	if err != nil {
		return 0, 0
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 14 {
			continue
		}
		name := fields[2]
		if !isWholeBlockDisk(name) {
			continue
		}
		sectorsRead, _ := strconv.ParseUint(fields[5], 10, 64)
		sectorsWritten, _ := strconv.ParseUint(fields[9], 10, 64)
		readBytes += sectorsRead * 512
		writeBytes += sectorsWritten * 512
	}
	return readBytes, writeBytes
}

func readSockStatCounts() (tcpConns, udpConns int) {
	parse := func(path string) {
		f, err := os.Open(path)
		if err != nil {
			return
		}
		defer func() { _ = f.Close() }()
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			fields := strings.Fields(sc.Text())
			if len(fields) < 3 {
				continue
			}
			switch fields[0] {
			case "TCP:", "TCP6:":
				for i := 1; i+1 < len(fields); i += 2 {
					if fields[i] == "inuse" {
						v, _ := strconv.Atoi(fields[i+1])
						tcpConns += v
					}
				}
			case "UDP:", "UDP6:":
				for i := 1; i+1 < len(fields); i += 2 {
					if fields[i] == "inuse" {
						v, _ := strconv.Atoi(fields[i+1])
						udpConns += v
					}
				}
			}
		}
	}
	parse("/proc/net/sockstat")
	parse("/proc/net/sockstat6")
	return tcpConns, udpConns
}

func readFileNR() (allocated, max uint64) {
	raw, err := os.ReadFile("/proc/sys/fs/file-nr")
	if err != nil {
		return 0, 0
	}
	fields := strings.Fields(string(raw))
	if len(fields) < 3 {
		return 0, 0
	}
	allocated, _ = strconv.ParseUint(fields[0], 10, 64)
	max, _ = strconv.ParseUint(fields[2], 10, 64)
	return allocated, max
}

func readThermalTempC() float64 {
	matches, err := filepath.Glob("/sys/class/thermal/thermal_zone*/temp")
	if err != nil || len(matches) == 0 {
		return 0
	}
	var best float64
	for _, p := range matches {
		raw, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		v, err := strconv.ParseFloat(strings.TrimSpace(string(raw)), 64)
		if err != nil || v <= 0 {
			continue
		}
		if v > 1000 {
			v /= 1000.0
		}
		if v >= 5 && v <= 130 && v > best {
			best = v
		}
	}
	return best
}

func readProcNetDevMap() map[string]ifaceCounter {
	out := make(map[string]ifaceCounter)
	f, err := os.Open("/proc/net/dev")
	if err != nil {
		return out
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			continue
		}
		iface := strings.TrimSpace(line[:colon])
		fields := strings.Fields(line[colon+1:])
		if len(fields) < 10 {
			continue
		}
		rx, _ := strconv.ParseUint(fields[0], 10, 64)
		tx, _ := strconv.ParseUint(fields[8], 10, 64)
		out[iface] = ifaceCounter{rx: rx, tx: tx}
	}
	return out
}

func aggregateProcNetDev(devMap map[string]ifaceCounter) (rxBytes, txBytes uint64) {
	matched := false
	for iface, cnt := range devMap {
		if isIgnoredLocalIface(iface) {
			continue
		}
		matched = true
		rxBytes += cnt.rx
		txBytes += cnt.tx
	}
	if !matched {
		for iface, cnt := range devMap {
			if iface == "lo" || isEasyTierIface(iface) {
				continue
			}
			rxBytes += cnt.rx
			txBytes += cnt.tx
		}
	}
	return rxBytes, txBytes
}

func readProcNetDev() (rxBytes, txBytes uint64) {
	return aggregateProcNetDev(readProcNetDevMap())
}

type procMountEntry struct {
	Device string
	Mount  string
	FSType string
}

type diskStatfsResult struct {
	Total uint64
	Avail uint64
	Fsid  [2]int32
}

func unescapeProcMountPath(s string) string {
	if !strings.Contains(s, "\\") {
		return s
	}
	replacer := strings.NewReplacer(
		`\040`, " ",
		`\011`, "\t",
		`\012`, "\n",
		`\134`, `\`,
	)
	return replacer.Replace(s)
}

func parseProcMounts(r io.Reader) []procMountEntry {
	var roots []procMountEntry
	var others []procMountEntry
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 3 {
			continue
		}
		entry := procMountEntry{
			Device: unescapeProcMountPath(fields[0]),
			Mount:  unescapeProcMountPath(fields[1]),
			FSType: fields[2],
		}
		if entry.Mount == "/" {
			roots = append(roots, entry)
		} else {
			others = append(others, entry)
		}
	}
	return append(roots, others...)
}

func hasMountPathPrefix(mount, prefix string) bool {
	return mount == prefix || strings.HasPrefix(mount, prefix+"/")
}

func isSkippedDiskFSType(fstype string) bool {
	if strings.HasPrefix(fstype, "fuse.") {
		return true
	}
	switch fstype {
	case "proc", "sysfs", "devtmpfs", "devpts", "tmpfs",
		"cgroup", "cgroup2", "pstore", "securityfs", "debugfs",
		"tracefs", "configfs", "fusectl", "mqueue", "hugetlbfs",
		"autofs", "rpc_pipefs", "overlay", "overlayfs", "squashfs",
		"nsfs", "ramfs", "efivarfs", "binfmt_misc", "bpf",
		"iso9660", "udf",
		"nfs", "nfs4", "cifs", "smb3", "smbfs", "ncpfs", "davfs",
		"9p", "glusterfs", "ceph", "lustre", "sshfs", "afs",
		"panfs", "pvfs2", "gpfs", "gfs", "gfs2", "ocfs2", "vxfs":
		return true
	}
	return false
}

func isIgnoredSystemMount(mount string) bool {
	if hasMountPathPrefix(mount, "/proc") ||
		hasMountPathPrefix(mount, "/sys") ||
		hasMountPathPrefix(mount, "/dev") ||
		hasMountPathPrefix(mount, "/run") ||
		hasMountPathPrefix(mount, "/snap") {
		return true
	}
	return strings.Contains(mount, "/docker/") ||
		strings.Contains(mount, "/containerd/") ||
		strings.Contains(mount, "/kubelet/") ||
		strings.Contains(mount, "/lxcfs")
}

func isVirtualBlockDevice(dev string) bool {
	if !strings.HasPrefix(dev, "/dev/") {
		return false
	}
	base := filepath.Base(dev)
	return strings.HasPrefix(base, "loop") ||
		strings.HasPrefix(base, "sr") ||
		strings.HasPrefix(base, "cdrom") ||
		strings.HasPrefix(base, "ram") ||
		strings.HasPrefix(base, "zram") ||
		strings.HasPrefix(base, "fd")
}

func isBootPartitionMount(mount string) bool {
	return hasMountPathPrefix(mount, "/boot")
}

func aggregateLocalDiskUsage(parts []protocol.DiskPartitionMetric) (total, used uint64) {
	for _, p := range parts {
		if isBootPartitionMount(p.Mount) {
			continue
		}
		total += p.Total
		used += p.Used
	}
	return total, used
}

func collectDiskPartitionsFrom(
	r io.Reader,
	statfsFn func(string) (diskStatfsResult, error),
	evalSymlinksFn func(string) (string, error),
) []protocol.DiskPartitionMetric {
	entries := parseProcMounts(r)
	seenDev := make(map[string]bool)
	seenMount := make(map[string]bool)
	seenFsid := make(map[[2]int32]bool)
	out := make([]protocol.DiskPartitionMetric, 0, 6)

	for _, e := range entries {
		isRoot := e.Mount == "/"
		if seenMount[e.Mount] {
			continue
		}
		if !isRoot {
			if isSkippedDiskFSType(e.FSType) || isIgnoredSystemMount(e.Mount) {
				continue
			}
			if !strings.HasPrefix(e.Device, "/dev/") || isVirtualBlockDevice(e.Device) {
				continue
			}
		}

		canonDev := e.Device
		if strings.HasPrefix(e.Device, "/dev/") && evalSymlinksFn != nil {
			if resolved, err := evalSymlinksFn(e.Device); err == nil && resolved != "" {
				canonDev = resolved
			}
		}
		if !isRoot && (seenDev[canonDev] || seenDev[e.Device] || isVirtualBlockDevice(canonDev)) {
			continue
		}

		st, err := statfsFn(e.Mount)
		if err != nil || st.Total == 0 {
			continue
		}
		if !isRoot && st.Total < 16*1024*1024 { // ignore tiny pseudo partitions < 16MB
			continue
		}
		zeroFsid := [2]int32{0, 0}
		if !isRoot && st.Fsid != zeroFsid && seenFsid[st.Fsid] {
			continue
		}

		var used uint64
		if st.Total >= st.Avail {
			used = st.Total - st.Avail
		}
		pct := 0.0
		if st.Total > 0 {
			pct = float64(used) * 100.0 / float64(st.Total)
		}

		seenDev[canonDev] = true
		seenDev[e.Device] = true
		seenMount[e.Mount] = true
		if st.Fsid != zeroFsid {
			seenFsid[st.Fsid] = true
		}

		out = append(out, protocol.DiskPartitionMetric{
			Mount:       e.Mount,
			Device:      e.Device,
			FSType:      e.FSType,
			Total:       st.Total,
			Used:        used,
			Avail:       st.Avail,
			UsedPercent: pct,
		})
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].Mount == "/" {
			return true
		}
		if out[j].Mount == "/" {
			return false
		}
		return out[i].Total > out[j].Total
	})
	return out
}

func statfsTermuxUserStorage() (diskStatfsResult, error) {
	for _, cand := range []string{strings.TrimSpace(os.Getenv("HOME")), "/data"} {
		if cand == "" {
			continue
		}
		if st, err := statfsInfo(cand); err == nil && st.Total > 0 {
			return st, nil
		}
	}
	return diskStatfsResult{}, os.ErrNotExist
}

func (c *MetricsCollector) CollectDiskPartitions() []protocol.DiskPartitionMetric {
	if DetectPlatformEnv() == "termux" {
		st, err := statfsTermuxUserStorage()
		if err != nil || st.Total == 0 {
			return nil
		}
		var used uint64
		if st.Total >= st.Avail {
			used = st.Total - st.Avail
		}
		pct := float64(used) * 100.0 / float64(st.Total)
		return []protocol.DiskPartitionMetric{{
			Mount:       "/data",
			Device:      "android-userdata",
			FSType:      "f2fs",
			Total:       st.Total,
			Used:        used,
			Avail:       st.Avail,
			UsedPercent: pct,
		}}
	}
	f, err := os.Open("/proc/mounts")
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()

	return collectDiskPartitionsFrom(f, statfsInfo, filepath.EvalSymlinks)
}

func (c *MetricsCollector) CollectNetInterfaces() []protocol.NetInterfaceMetric {
	devStats := readProcNetDevMap()
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	now := time.Now()
	c.mu.Lock()
	prevMap := c.prevIfaces
	prevAt := c.prevIfaceAt
	sec := 0.0
	if !prevAt.IsZero() {
		sec = now.Sub(prevAt).Seconds()
	}
	nextMap := make(map[string]ifaceCounter, len(devStats))
	for k, v := range devStats {
		nextMap[k] = v
	}
	c.prevIfaces = nextMap
	c.prevIfaceAt = now
	c.mu.Unlock()

	out := make([]protocol.NetInterfaceMetric, 0, len(ifaces))
	for _, iface := range ifaces {
		if iface.Flags&net.FlagLoopback != 0 || iface.Name == "lo" {
			continue
		}
		low := strings.ToLower(iface.Name)
		if strings.HasPrefix(low, "veth") {
			continue
		}
		cnt := devStats[iface.Name]
		up := iface.Flags&net.FlagUp != 0
		if !up && cnt.rx == 0 && cnt.tx == 0 {
			continue
		}
		item := protocol.NetInterfaceMetric{
			Name:    iface.Name,
			Up:      up,
			MTU:     iface.MTU,
			MAC:     iface.HardwareAddr.String(),
			RxBytes: cnt.rx,
			TxBytes: cnt.tx,
		}
		if sec >= 0.3 {
			if prev, ok := prevMap[iface.Name]; ok {
				if cnt.rx >= prev.rx {
					item.RxRate = uint64(float64(cnt.rx-prev.rx) / sec)
				}
				if cnt.tx >= prev.tx {
					item.TxRate = uint64(float64(cnt.tx-prev.tx) / sec)
				}
			}
		}
		if addrs, err := iface.Addrs(); err == nil {
			for _, a := range addrs {
				ipNet, ok := a.(*net.IPNet)
				if !ok || ipNet.IP == nil || ipNet.IP.IsLinkLocalUnicast() || ipNet.IP.IsLoopback() {
					continue
				}
				if v4 := ipNet.IP.To4(); v4 != nil {
					item.IPv4s = append(item.IPv4s, v4.String())
				} else {
					item.IPv6s = append(item.IPv6s, ipNet.IP.String())
				}
			}
		}
		out = append(out, item)
	}
	sort.Slice(out, func(i, j int) bool {
		// Prioritize non-virtual real NICs first, then traffic volume
		vi := isIgnoredLocalIface(out[i].Name)
		vj := isIgnoredLocalIface(out[j].Name)
		if vi != vj {
			return !vi
		}
		if out[i].Up != out[j].Up {
			return out[i].Up
		}
		return (out[i].RxBytes + out[i].TxBytes) > (out[j].RxBytes + out[j].TxBytes)
	})
	return out
}

func CollectTCPStates() map[string]int {
	stateNames := map[string]string{
		"01": "ESTABLISHED",
		"02": "SYN_SENT",
		"03": "SYN_RECV",
		"04": "FIN_WAIT1",
		"05": "FIN_WAIT2",
		"06": "TIME_WAIT",
		"07": "CLOSE",
		"08": "CLOSE_WAIT",
		"09": "LAST_ACK",
		"0A": "LISTEN",
		"0B": "CLOSING",
	}
	counts := make(map[string]int)
	parse := func(path string) {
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
			if name, ok := stateNames[strings.ToUpper(fields[3])]; ok {
				counts[name]++
			}
		}
	}
	parse("/proc/net/tcp")
	parse("/proc/net/tcp6")
	return counts
}

func hasAnyBin(names ...string) bool {
	for _, n := range names {
		if strings.Contains(n, "/") {
			if st, err := os.Stat(n); err == nil && !st.IsDir() {
				return true
			}
		} else if _, err := exec.LookPath(n); err == nil {
			return true
		}
	}
	return false
}

func isCGNAT(ip net.IP) bool {
	v4 := ip.To4()
	if v4 == nil {
		return false
	}
	return v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127
}

func isPublicRoutableIPv4(ip net.IP) bool {
	v4 := ip.To4()
	if v4 == nil {
		return false
	}
	if !v4.IsGlobalUnicast() || v4.IsPrivate() || isCGNAT(v4) {
		return false
	}
	// Exclude RFC 2544 benchmark (198.18.0.0/15)
	if v4[0] == 198 && (v4[1] == 18 || v4[1] == 19) {
		return false
	}
	return true
}

// isEasyTierIface matches EasyTier TUN devices ("et0", "et1", ...) without matching
// standard Ethernet NICs ("eth0", "eth1", "eth0.100", ...).
func isEasyTierIface(name string) bool {
	low := strings.ToLower(strings.TrimSpace(name))
	if len(low) < 3 || low[0] != 'e' || low[1] != 't' {
		return false
	}
	for i := 2; i < len(low); i++ {
		if low[i] < '0' || low[i] > '9' {
			return false
		}
	}
	return true
}

// isIgnoredLocalIface returns true for loopback, container/bridge, mesh, and VPN tunnel
// interfaces that should not be treated as the host's own physical/VPS NICs.
func isIgnoredLocalIface(name string) bool {
	low := strings.ToLower(strings.TrimSpace(name))
	if low == "" || low == "lo" || isEasyTierIface(low) {
		return true
	}
	prefixes := []string{
		"docker", "br-", "veth", "cni", "flannel", "virbr", "podman",
		"kube", "calico", "cilium", "lxc", "incus", "dummy", "ifb",
		"tun", "tap", "utun", "wg", "tailscale", "zt", "warp", "cfwarp",
		"meta", "singtun", "tsub", "sit", "ip6tnl", "gre",
	}
	for _, p := range prefixes {
		if strings.HasPrefix(low, p) {
			return true
		}
	}
	return false
}

// detectIsNAT determines whether the host sits behind IPv4 NAT.
// Any host that directly holds a routable public IPv4 on a real NIC (e.g. eth0/ens3)
// is NOT a NAT machine, even if its outbound egress probe differs (multi-IP / WARP).
func detectCloudVPCFromDMI() bool {
	if runtime.GOOS != "linux" {
		return false
	}
	var parts []string
	for _, fn := range []string{
		"/sys/class/dmi/id/sys_vendor",
		"/sys/class/dmi/id/product_name",
		"/sys/class/dmi/id/chassis_asset_tag",
		"/sys/class/dmi/id/board_vendor",
	} {
		if b, err := os.ReadFile(fn); err == nil {
			s := strings.TrimSpace(string(b))
			if s != "" {
				parts = append(parts, s)
			}
		}
	}
	return isCloudVPCVendor(strings.Join(parts, " "))
}

// isCloudVPCVendor matches major public cloud VPC instances that attach dedicated 1:1 elastic public IPs
// onto private RFC1918 NICs (so they are full-port dedicated public VPSes, NOT shared NAT boxes).
func isCloudVPCVendor(dmiText string) bool {
	low := strings.ToLower(strings.TrimSpace(dmiText))
	if low == "" {
		return false
	}
	markers := []string{
		"oraclecloud",
		"amazon ec2",
		"google compute engine",
		"microsoft corporation",
		"alibaba cloud",
		"aliyun",
		"tencent cloud",
		"huawei cloud",
		"huaweicloud",
		"volcengine",
	}
	for _, m := range markers {
		if strings.Contains(low, m) {
			return true
		}
	}
	return false
}

func detectIsNAT(pubV4 string, localV4s []string) bool {
	return detectIsNATWithCloud(pubV4, localV4s, false)
}

func detectIsNATWithCloud(pubV4 string, localV4s []string, cloudVPC bool) bool {
	pub := strings.TrimSpace(pubV4)
	if at := strings.IndexByte(pub, '@'); at > 0 {
		pub = strings.TrimSpace(pub[:at])
	}
	for _, ipStr := range localV4s {
		if pub != "" && ipStr == pub {
			return false
		}
		if ip := net.ParseIP(ipStr); ip != nil && isPublicRoutableIPv4(ip) {
			return false
		}
	}
	// Major cloud VPCs (Oracle/AWS/GCP/Azure/Aliyun/Tencent) use 1:1 elastic public IP mapping onto private NICs.
	if cloudVPC && len(localV4s) > 0 {
		return false
	}
	if pub != "" {
		return true
	}
	return len(localV4s) > 0
}

func collectLocalAddrs() (v4s []string, hasGlobalV6 bool) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, false
	}
	seenV4 := make(map[string]struct{})
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if isIgnoredLocalIface(iface.Name) {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok || ipNet.IP == nil || ipNet.IP.IsLoopback() || ipNet.IP.IsLinkLocalUnicast() || ipNet.IP.IsLinkLocalMulticast() || ipNet.IP.IsMulticast() || ipNet.IP.IsUnspecified() {
				continue
			}
			if v4 := ipNet.IP.To4(); v4 != nil {
				s := v4.String()
				if _, dup := seenV4[s]; !dup {
					seenV4[s] = struct{}{}
					v4s = append(v4s, s)
				}
			} else if ipNet.IP.IsGlobalUnicast() && !ipNet.IP.IsPrivate() {
				hasGlobalV6 = true
			}
		}
	}
	sort.Slice(v4s, func(i, j int) bool {
		pi := isPublicRoutableIPv4(net.ParseIP(v4s[i]))
		pj := isPublicRoutableIPv4(net.ParseIP(v4s[j]))
		if pi != pj {
			return pi
		}
		return v4s[i] < v4s[j]
	})
	return v4s, hasGlobalV6
}

func checkPortInUse(proto string, port int) (bool, string) {
	if port <= 0 || port > 65535 {
		return true, "无效端口号"
	}
	addr := ":" + strconv.Itoa(port)
	switch strings.ToLower(strings.TrimSpace(proto)) {
	case "both":
		ln, tcpErr := net.Listen("tcp", addr)
		if tcpErr != nil {
			return true, "TCP: " + tcpErr.Error()
		}
		_ = ln.Close()
		pc, udpErr := net.ListenPacket("udp", addr)
		if udpErr != nil {
			return true, "UDP: " + udpErr.Error()
		}
		_ = pc.Close()
		return false, ""
	case "udp":
		pc, err := net.ListenPacket("udp", addr)
		if err != nil {
			return true, err.Error()
		}
		_ = pc.Close()
		return false, ""
	default:
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			return true, err.Error()
		}
		_ = ln.Close()
		return false, ""
	}
}
