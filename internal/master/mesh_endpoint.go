package master

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/storage"
)

// ResolvedMeshEndpoint describes the effective inbound entry endpoint for a mesh node
// alongside its reported egress IPv4/IPv6 addresses so UI and relay selection always prefer
// real inbound-reachable addresses over outbound-only SNAT IPs (e.g. Azure SNAT IPv4).
type ResolvedMeshEndpoint struct {
	EntryHost       string `json:"entry_host"`
	EntryPort       int    `json:"entry_port"`
	EntryAddr       string `json:"entry_addr"`
	RelayURI        string `json:"relay_uri"`
	EntrySource     string `json:"entry_source"` // manual | probe_v4 | probe_v6 | auto_v4 | auto_v6 | none
	EntryReachable  *bool  `json:"entry_reachable,omitempty"`
	EgressIPv4      string `json:"egress_ipv4,omitempty"`
	EgressIPv6      string `json:"egress_ipv6,omitempty"`
	EntryDiffEgress bool   `json:"entry_diff_egress"`
}

type meshProbeCacheEntry struct {
	key       string
	v4OK      bool
	v6OK      bool
	checkedAt time.Time
}

const (
	meshProbeCacheTTL = 90 * time.Second
	meshProbeTimeout  = 1100 * time.Millisecond
)

var (
	meshProbeMu    sync.Mutex
	meshProbeCache = make(map[string]meshProbeCacheEntry)
	meshDialProbe  = defaultTCPDialProbe
)

func defaultTCPDialProbe(host string, port int) bool {
	if strings.TrimSpace(host) == "" || port <= 0 || port > 65535 {
		return false
	}
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), meshProbeTimeout)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

// InvalidateMeshEndpointProbe clears cached TCP reachability results for a node (or all nodes if empty).
func InvalidateMeshEndpointProbe(nodeID string) {
	meshProbeMu.Lock()
	defer meshProbeMu.Unlock()
	if strings.TrimSpace(nodeID) == "" {
		meshProbeCache = make(map[string]meshProbeCacheEntry)
		return
	}
	delete(meshProbeCache, nodeID)
}

// ParseMeshEndpoint parses and normalizes a user-supplied inbound mesh endpoint.
// Accepted formats:
//   - "1.2.3.4" or "1.2.3.4:21010"
//   - "2603:1040:400::43", "[2603:1040:400::43]", or "[2603:1040:400::43]:21010"
//   - "relay.example.com" or "relay.example.com:21010"
//   - Optional leading "tcp://" or "udp://" scheme (stripped automatically)
func ParseMeshEndpoint(raw string, defaultPort int) (host string, port int, normalized string, err error) {
	if defaultPort <= 0 || defaultPort > 65535 {
		defaultPort = 11010
	}
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", defaultPort, "", nil
	}
	low := strings.ToLower(s)
	if strings.HasPrefix(low, "tcp://") {
		s = strings.TrimSpace(s[6:])
	} else if strings.HasPrefix(low, "udp://") {
		s = strings.TrimSpace(s[6:])
	}
	s = strings.TrimRight(s, "/")
	if strings.ContainsAny(s, " \t\r\n/@?#\\") {
		return "", 0, "", errors.New("中继入口地址包含非法字符，请填写纯 IP、域名或 host:port")
	}

	// Case 1: bare IP (IPv4 or IPv6 without brackets/port)
	if addr, pErr := netip.ParseAddr(s); pErr == nil {
		h := addr.Unmap().String()
		return h, defaultPort, h, nil
	}
	// Case 2: bracketed bare IPv6 "[2603:...]" without port
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		inner := s[1 : len(s)-1]
		if addr, pErr := netip.ParseAddr(inner); pErr == nil {
			h := addr.Unmap().String()
			return h, defaultPort, h, nil
		}
		return "", 0, "", errors.New("中继入口 IPv6 地址格式无效")
	}
	// Case 3: host:port (including [ipv6]:port)
	if h, pStr, splitErr := net.SplitHostPort(s); splitErr == nil {
		pNum, nErr := strconv.Atoi(pStr)
		if nErr != nil || pNum < 1 || pNum > 65535 {
			return "", 0, "", errors.New("中继入口端口需在 1～65535 之间")
		}
		h = strings.TrimSpace(h)
		if addr, pErr := netip.ParseAddr(h); pErr == nil {
			clean := addr.Unmap().String()
			return clean, pNum, net.JoinHostPort(clean, strconv.Itoa(pNum)), nil
		}
		if dom, ok := IsDDNSDomain(h); ok {
			return dom, pNum, net.JoinHostPort(dom, strconv.Itoa(pNum)), nil
		}
		return "", 0, "", errors.New("中继入口主机名格式无效（请填写合法 IP 或域名）")
	}
	// Case 4: bare domain name
	if dom, ok := IsDDNSDomain(s); ok {
		return dom, defaultPort, dom, nil
	}
	return "", 0, "", errors.New("中继入口地址格式无效（支持 IPv4、IPv6、域名或 host:port）")
}

func probeNodeEndpointsCached(nodeID, v4, v6 string, port int) (v4OK, v6OK bool) {
	key := fmt.Sprintf("%s|%s|%d", v4, v6, port)
	now := time.Now()
	meshProbeMu.Lock()
	if ent, ok := meshProbeCache[nodeID]; ok && ent.key == key && now.Sub(ent.checkedAt) < meshProbeCacheTTL {
		meshProbeMu.Unlock()
		return ent.v4OK, ent.v6OK
	}
	dialFn := meshDialProbe
	meshProbeMu.Unlock()

	var wg sync.WaitGroup
	if v4 != "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			v4OK = dialFn(v4, port)
		}()
	}
	if v6 != "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			v6OK = dialFn(v6, port)
		}()
	}
	wg.Wait()

	meshProbeMu.Lock()
	meshProbeCache[nodeID] = meshProbeCacheEntry{
		key:       key,
		v4OK:      v4OK,
		v6OK:      v6OK,
		checkedAt: time.Now(),
	}
	meshProbeMu.Unlock()
	return v4OK, v6OK
}

// ResolveMeshNodeEndpoint resolves the effective inbound entry address for a node.
// Priority:
//  1. User-configured CustomEndpoint (manual override, never overwritten by heartbeats)
//  2. Live TCP reachability probe on PublicIPv4:port vs [PublicIPv6]:port (when allowProbe && enabled)
//  3. Fallback to PublicIPv4 -> PublicIPv6 -> legacy PublicEndpoint
func ResolveMeshNodeEndpoint(node storage.NodeRecord, mn storage.MeshNodeRecord, allowProbe bool) ResolvedMeshEndpoint {
	port := mn.ListenPort
	if port <= 0 || port > 65535 {
		port = 11010
	}
	v4 := strings.TrimSpace(node.PublicIPv4)
	v6 := strings.TrimSpace(node.PublicIPv6)
	res := ResolvedMeshEndpoint{
		EntryPort:  port,
		EgressIPv4: v4,
		EgressIPv6: v6,
		EntrySource: "none",
	}

	// 1. Manual override always takes top priority
	if raw := strings.TrimSpace(mn.CustomEndpoint); raw != "" {
		if h, p, _, err := ParseMeshEndpoint(raw, port); err == nil && h != "" {
			res.EntryHost = h
			res.EntryPort = p
			res.EntryAddr = net.JoinHostPort(h, strconv.Itoa(p))
			res.RelayURI = "tcp://" + res.EntryAddr
			res.EntrySource = "manual"
			if allowProbe && mn.Enabled && node.Status == "online" {
				ok := probeSingleEndpoint(mn.NodeID+":manual", h, p)
				res.EntryReachable = &ok
			}
			res.EntryDiffEgress = isEntryDifferentFromEgress(h, p, port, v4, v6)
			return res
		}
	}

	// 2. Auto-probe PublicIPv4 vs PublicIPv6 reachability for active enabled nodes
	if allowProbe && mn.Enabled && node.Status == "online" && (v4 != "" || v6 != "") {
		v4OK, v6OK := probeNodeEndpointsCached(node.ID, v4, v6, port)
		if v4 != "" && v4OK {
			ok := true
			res.EntryHost = v4
			res.EntryAddr = net.JoinHostPort(v4, strconv.Itoa(port))
			res.RelayURI = "tcp://" + res.EntryAddr
			res.EntrySource = "probe_v4"
			res.EntryReachable = &ok
			res.EntryDiffEgress = false
			return res
		}
		if v6 != "" && v6OK {
			ok := true
			res.EntryHost = v6
			res.EntryAddr = net.JoinHostPort(v6, strconv.Itoa(port))
			res.RelayURI = "tcp://" + res.EntryAddr
			res.EntrySource = "probe_v6"
			res.EntryReachable = &ok
			// If node also reports a different (unreachable SNAT) egress IPv4, mark entry != egress!
			res.EntryDiffEgress = v4 != ""
			return res
		}
		// Neither probed reachable yet -> fall back with EntryReachable=false
		f := false
		res.EntryReachable = &f
	}

	// 3. Static fallback when offline/disabled/not probed
	legacy := strings.TrimSpace(mn.PublicEndpoint)
	switch {
	case v4 != "":
		res.EntryHost = v4
		res.EntrySource = "auto_v4"
	case v6 != "":
		res.EntryHost = v6
		res.EntrySource = "auto_v6"
	case legacy != "":
		if h, p, _, err := ParseMeshEndpoint(legacy, port); err == nil && h != "" {
			res.EntryHost = h
			res.EntryPort = p
			res.EntrySource = "auto_v4"
		}
	}
	if res.EntryHost != "" {
		res.EntryAddr = net.JoinHostPort(res.EntryHost, strconv.Itoa(res.EntryPort))
		res.RelayURI = "tcp://" + res.EntryAddr
		res.EntryDiffEgress = isEntryDifferentFromEgress(res.EntryHost, res.EntryPort, port, v4, v6)
	}
	return res
}

// ResolveProxyInboundHost picks the best reachable inbound address (IPv4 vs IPv6) for a node's proxy protocol.
// Prevents outbound-only SNAT IPv4 nodes (e.g. IPv6-only Azure VMs) from advertising an unreachable IPv4.
func (s *Server) resolveProxyInboundHost(node storage.NodeRecord, listenPort int, proto string) string {
	v4 := strings.TrimSpace(node.PublicIPv4)
	v6 := strings.TrimSpace(node.PublicIPv6)
	if v4 == "" {
		return v6
	}
	if v6 == "" {
		return v4
	}
	// 1. Reuse EasyTier mesh reachability insight if available (already detects SNAT-only IPv4 -> probe_v6)
	if s != nil && s.store != nil {
		if mn, err := s.store.GetMeshNode(node.ID); err == nil && mn != nil && mn.Enabled {
			ep := ResolveMeshNodeEndpoint(node, *mn, node.Status == "online")
			if ep.EntrySource == "probe_v6" {
				return v6
			}
			if ep.EntrySource == "probe_v4" {
				return v4
			}
		}
	}
	// 2. For TCP-based proxy protocols, directly probe v4:port vs [v6]:port (cached 60s)
	low := strings.ToLower(strings.TrimSpace(proto))
	isUDPOnly := low == "hysteria2" || low == "tuic"
	if !isUDPOnly && listenPort > 0 && node.Status == "online" {
		cacheKey := fmt.Sprintf("proxy:%s:%d", node.ID, listenPort)
		v4OK, v6OK := probeNodeEndpointsCached(cacheKey, v4, v6, listenPort)
		if !v4OK && v6OK {
			return v6
		}
		if v4OK {
			return v4
		}
	}
	return v4
}

func probeSingleEndpoint(cacheKey, host string, port int) bool {
	key := fmt.Sprintf("m|%s|%d", host, port)
	now := time.Now()
	meshProbeMu.Lock()
	if ent, ok := meshProbeCache[cacheKey]; ok && ent.key == key && now.Sub(ent.checkedAt) < meshProbeCacheTTL {
		meshProbeMu.Unlock()
		return ent.v4OK
	}
	dialFn := meshDialProbe
	meshProbeMu.Unlock()

	ok := dialFn(host, port)
	meshProbeMu.Lock()
	meshProbeCache[cacheKey] = meshProbeCacheEntry{key: key, v4OK: ok, checkedAt: time.Now()}
	meshProbeMu.Unlock()
	return ok
}

func isEntryDifferentFromEgress(entryHost string, entryPort, listenPort int, egressV4, egressV6 string) bool {
	if entryHost == "" {
		return false
	}
	if entryPort != listenPort {
		return true
	}
	// If the node has an egress IPv4 and the entry host is not equal to it (e.g. Azure SNAT IPv4 vs IPv6 entry, or dual-IP / domain / NAT)
	if egressV4 != "" && !strings.EqualFold(entryHost, egressV4) {
		return true
	}
	if egressV4 == "" && egressV6 != "" && !strings.EqualFold(entryHost, egressV6) {
		return true
	}
	return false
}
