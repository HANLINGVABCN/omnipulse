package agent

import (
	"bufio"
	"net"
	"os"
	"os/exec"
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

type MetricsCollector struct {
	mu           sync.Mutex
	prevTotal    uint64
	prevIdle     uint64
	prevRx       uint64
	prevTx       uint64
	prevAt       time.Time
	cachedOS       string
	cachedCloudVPC bool
	cachedNft      bool
	cachedPy3      bool
	cachedStatic   bool
	binDir       string
}

func (c *MetricsCollector) SetBinDir(dir string) {
	c.mu.Lock()
	c.binDir = dir
	c.mu.Unlock()
}

func NewMetricsCollector() *MetricsCollector {
	return &MetricsCollector{}
}

func (c *MetricsCollector) Collect() *protocol.SysMetrics {
	return c.CollectWithPublic("", "")
}

func (c *MetricsCollector) CollectWithPublic(pubV4, pubV6 string) *protocol.SysMetrics {
	host, _ := os.Hostname()

	c.mu.Lock()
	if !c.cachedStatic {
		c.cachedOS = readOSPrettyName()
		c.cachedCloudVPC = detectCloudVPCFromDMI()
		c.cachedStatic = true
	}
	if !c.cachedNft {
		c.cachedNft = hasAnyBin("nft", "/usr/sbin/nft", "/sbin/nft")
	}
	if !c.cachedPy3 {
		c.cachedPy3 = hasAnyBin("python3")
	}
	osName := c.cachedOS
	cloudVPC := c.cachedCloudVPC
	hasNft := c.cachedNft
	hasPy3 := c.cachedPy3
	binDir := c.binDir
	c.mu.Unlock()

	hasEasyTier := hasAnyBin("easytier-core")
	if !hasEasyTier && binDir != "" {
		hasEasyTier = hasAnyBin(filepath.Join(binDir, "easytier-core"))
	}
	hasSingBox := hasAnyBin("sing-box")
	if !hasSingBox && binDir != "" {
		hasSingBox = hasAnyBin(filepath.Join(binDir, "sing-box"))
	}

	localV4s, hasGlobalV6 := collectLocalAddrs()
	isNAT := detectIsNATWithCloud(pubV4, localV4s, cloudVPC)

	m := &protocol.SysMetrics{
		Hostname:      host,
		OS:            osName,
		Arch:          runtime.GOARCH,
		CPUCores:      runtime.NumCPU(),
		IsNAT:         isNAT,
		HasPublicIPv6: hasGlobalV6 || strings.TrimSpace(pubV6) != "",
		LocalIPv4s:    localV4s,
		HasNft:        hasNft,
		HasPython3:    hasPy3,
		HasEasyTier:   hasEasyTier,
		HasSingBox:    hasSingBox,
		IsRoot:          os.Geteuid() == 0,
		TunnelSupported: true,
	}

	m.Load1, m.Load5, m.Load15 = readLoadAvg()
	m.MemTotal, m.MemUsed = readMemInfo()
	if m.MemTotal > 0 && m.MemTotal < 600*1024*1024 {
		m.LowMemory = true
	}

	var st syscall.Statfs_t
	if err := syscall.Statfs("/", &st); err == nil {
		m.DiskTotal = st.Blocks * uint64(st.Bsize)
		avail := st.Bavail * uint64(st.Bsize)
		if m.DiskTotal >= avail {
			m.DiskUsed = m.DiskTotal - avail
		}
	}

	totalCPU, idleCPU := readProcStatCPU()
	rx, tx := readProcNetDev()
	now := time.Now()

	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.prevAt.IsZero() {
		if totalCPU > c.prevTotal {
			dTotal := totalCPU - c.prevTotal
			dIdle := idleCPU - c.prevIdle
			if dTotal > 0 && dTotal >= dIdle {
				m.CPUPercent = float64(dTotal-dIdle) * 100.0 / float64(dTotal)
			}
		}
		sec := now.Sub(c.prevAt).Seconds()
		if sec >= 0.5 {
			if rx >= c.prevRx {
				m.NetRxRate = uint64(float64(rx-c.prevRx) / sec)
			}
			if tx >= c.prevTx {
				m.NetTxRate = uint64(float64(tx-c.prevTx) / sec)
			}
		}
	}
	m.NetRxBytes = rx
	m.NetTxBytes = tx
	c.prevTotal = totalCPU
	c.prevIdle = idleCPU
	c.prevRx = rx
	c.prevTx = tx
	c.prevAt = now
	return m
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

func readLoadAvg() (float64, float64, float64) {
	raw, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return 0, 0, 0
	}
	fields := strings.Fields(string(raw))
	if len(fields) < 3 {
		return 0, 0, 0
	}
	l1, _ := strconv.ParseFloat(fields[0], 64)
	l5, _ := strconv.ParseFloat(fields[1], 64)
	l15, _ := strconv.ParseFloat(fields[2], 64)
	return l1, l5, l15
}

func readMemInfo() (totalBytes, usedBytes uint64) {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return 0, 0
	}
	defer func() { _ = f.Close() }()
	var memTotalKB, memAvailKB, memFreeKB, buffersKB, cachedKB uint64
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
		}
	}
	if memAvailKB == 0 && memTotalKB > 0 {
		memAvailKB = memFreeKB + buffersKB + cachedKB
	}
	totalBytes = memTotalKB * 1024
	if memTotalKB >= memAvailKB {
		usedBytes = (memTotalKB - memAvailKB) * 1024
	}
	return totalBytes, usedBytes
}

func readProcStatCPU() (total, idle uint64) {
	f, err := os.Open("/proc/stat")
	if err != nil {
		return 0, 0
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	if !sc.Scan() {
		return 0, 0
	}
	fields := strings.Fields(sc.Text())
	if len(fields) < 5 || fields[0] != "cpu" {
		return 0, 0
	}
	for i := 1; i < len(fields); i++ {
		v, _ := strconv.ParseUint(fields[i], 10, 64)
		total += v
		if i == 4 || i == 5 {
			idle += v
		}
	}
	return total, idle
}

func readProcNetDev() (rxBytes, txBytes uint64) {
	f, err := os.Open("/proc/net/dev")
	if err != nil {
		return 0, 0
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
		if iface == "lo" || isEasyTierIface(iface) {
			continue
		}
		fields := strings.Fields(line[colon+1:])
		if len(fields) < 10 {
			continue
		}
		rx, _ := strconv.ParseUint(fields[0], 10, 64)
		tx, _ := strconv.ParseUint(fields[8], 10, 64)
		rxBytes += rx
		txBytes += tx
	}
	return rxBytes, txBytes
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
		"meta", "singtun", "sit", "ip6tnl", "gre",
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
