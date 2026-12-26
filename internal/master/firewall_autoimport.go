package master

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
	"github.com/HANLINGVABCN/omnipulse/internal/storage"
)

type scannedListeningPort struct {
	Proto    string `json:"proto"`
	Port     int    `json:"port"`
	Addr     string `json:"addr"`
	Scope    string `json:"scope"`
	IPFamily string `json:"ip_family,omitempty"` // ipv4 | ipv6 | both
	Process  string `json:"process"`
}

var autoImportSkipPorts = map[int]bool{
	53:    true, // DNS / systemd-resolved
	67:    true, // DHCP server
	68:    true, // DHCP client
	111:   true, // rpcbind / portmapper
	546:   true, // DHCPv6 client
	547:   true, // DHCPv6 server
	5353:  true, // mDNS / Avahi
	5355:  true, // LLMNR / systemd-resolved
	11010: true, // EasyTier default
	11110: true, // EasyTier alt
}

var autoImportSkipProcs = map[string]bool{
	"rpcbind":          true,
	"dhclient":         true,
	"dhcpcd":           true,
	"systemd-networkd": true,
	"systemd-network":  true, // Linux /proc/<pid>/comm 15-char truncation of systemd-networkd
	"systemd-resolved": true,
	"systemd-resolve":  true, // Linux /proc/<pid>/comm 15-char truncation of systemd-resolved
	"avahi-daemon":     true,
	"ntpd":             true,
	"chronyd":          true,
	"easytier-core":    true, // Main mesh port is system-protected; extra sockets are ephemeral/internal
	"omnipulse":        true,
	"omnipulse-agent":  true,
	"omnipulse-master": true,
}

func inferScannedIPFamily(lp scannedListeningPort) (hasV4, hasV6 bool) {
	switch strings.ToLower(strings.TrimSpace(lp.IPFamily)) {
	case "ipv4", "v4":
		return true, false
	case "ipv6", "v6":
		return false, true
	case "both", "dual":
		return true, true
	}
	addr := strings.TrimSpace(lp.Addr)
	if addr == "" || addr == "*" || addr == "::" {
		// Legacy Agent without ip_family cannot distinguish dual-stack `::` from IPV6_V6ONLY;
		// keep dual-stack to avoid accidentally breaking IPv4 traffic on Go/sing-box sockets.
		return true, true
	}
	if strings.Contains(addr, ":") {
		return false, true
	}
	return true, false
}

// filterAutoImportListeningPorts picks real public-facing service ports (e.g. sing-box, nginx, docker-proxy)
// while skipping loopback/mesh bindings, noisy system daemons (rpcbind/DHCP/mDNS/LLMNR), SSH/EasyTier (already auto-managed),
// ephemeral nameless high UDP sockets, and ports already covered by existing rules.
func filterAutoImportListeningPorts(ports []scannedListeningPort, sshPort, meshPort int, existing []protocol.FirewallPortRule) []protocol.FirewallPortRule {
	type agg struct {
		tcp   bool
		udp   bool
		hasV4 bool
		hasV6 bool
		procs map[string]bool
	}
	byPort := make(map[int]*agg)
	for _, lp := range ports {
		if !strings.EqualFold(strings.TrimSpace(lp.Scope), "public") {
			continue
		}
		if lp.Port <= 0 || lp.Port > 65535 {
			continue
		}
		if lp.Port == sshPort || lp.Port == meshPort || autoImportSkipPorts[lp.Port] {
			continue
		}
		proc := strings.TrimSpace(lp.Process)
		procLow := strings.ToLower(proc)
		if autoImportSkipProcs[procLow] {
			continue
		}
		proto := strings.ToLower(strings.TrimSpace(lp.Proto))
		if proto != "tcp" && proto != "udp" {
			continue
		}
		// Skip anonymous ephemeral UDP sockets (e.g. short-lived outbound clients) while keeping named services like sing-box
		if proto == "udp" && proc == "" && lp.Port >= 32768 {
			continue
		}
		if storedCoversProtoPort(existing, proto, lp.Port) {
			continue
		}
		entry, ok := byPort[lp.Port]
		if !ok {
			entry = &agg{procs: make(map[string]bool)}
			byPort[lp.Port] = entry
		}
		if proto == "tcp" {
			entry.tcp = true
		} else {
			entry.udp = true
		}
		v4, v6 := inferScannedIPFamily(lp)
		if v4 {
			entry.hasV4 = true
		}
		if v6 {
			entry.hasV6 = true
		}
		if proc != "" {
			entry.procs[proc] = true
		}
	}

	portNums := make([]int, 0, len(byPort))
	for p := range byPort {
		portNums = append(portNums, p)
	}
	sort.Ints(portNums)

	out := make([]protocol.FirewallPortRule, 0, len(portNums))
	for _, p := range portNums {
		a := byPort[p]
		proto := "tcp"
		if a.tcp && a.udp {
			proto = "both"
		} else if a.udp {
			proto = "udp"
		}
		ipFamily := ""
		if a.hasV4 && !a.hasV6 {
			ipFamily = "ipv4"
		} else if a.hasV6 && !a.hasV4 {
			ipFamily = "ipv6"
		}
		pNames := make([]string, 0, len(a.procs))
		for name := range a.procs {
			pNames = append(pNames, name)
		}
		sort.Strings(pNames)
		remark := "自动发现: 公网监听端口"
		if len(pNames) > 0 {
			remark = "自动发现: " + strings.Join(pNames, "/")
		}
		out = append(out, protocol.FirewallPortRule{
			Proto:    proto,
			Port:     p,
			IPFamily: ipFamily,
			Action:   "accept",
			Source:   "manual",
			Remark:   remark,
		})
	}
	return out
}

// AutoImportListeningPorts queries an online Agent's current public listening ports, merges any newly
// discovered service ports into its saved firewall policy, and persists the updated policy.
func (h *Hub) AutoImportListeningPorts(ctx context.Context, nodeID string) ([]protocol.FirewallPortRule, *storage.FirewallPolicyRecord, error) {
	fp, err := h.store.GetFirewallPolicy(nodeID)
	if err != nil {
		return nil, nil, err
	}
	rctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	resp, err := h.SendRPC(rctx, nodeID, protocol.RPCRequestPayload{
		Service: "sys",
		Method:  "listening_ports",
	})
	if err != nil {
		return nil, fp, fmt.Errorf("扫描节点监听端口失败: %w", err)
	}
	if !resp.OK || strings.TrimSpace(resp.BodyBase64) == "" {
		if resp.Error != "" {
			return nil, fp, fmt.Errorf("扫描节点监听端口失败: %s", resp.Error)
		}
		return nil, fp, fmt.Errorf("扫描节点监听端口返回空结果")
	}
	dec, err := base64.StdEncoding.DecodeString(resp.BodyBase64)
	if err != nil {
		return nil, fp, err
	}
	var payload struct {
		Ports []scannedListeningPort `json:"ports"`
	}
	if err := json.Unmarshal(dec, &payload); err != nil {
		return nil, fp, err
	}

	sshPort := 22
	if node, err := h.store.GetNodeByID(h.cfg.TenantID, nodeID); err == nil && node != nil && node.SSHPort > 0 {
		sshPort = node.SSHPort
	}
	meshPort := 11010
	if mn, err := h.store.GetMeshNode(nodeID); err == nil && mn != nil && mn.ListenPort > 0 {
		meshPort = mn.ListenPort
	}

	effExisting := h.EffectiveFirewallPorts(nodeID, fp.PublicPorts)
	added := filterAutoImportListeningPorts(payload.Ports, sshPort, meshPort, effExisting)
	if len(added) > 0 {
		fp.PublicPorts = append(fp.PublicPorts, added...)
		if err := h.store.SaveFirewallPolicy(*fp); err != nil {
			return nil, fp, err
		}
	}
	return added, fp, nil
}

// isPendingFirstTakeover reports whether a newly provisioned node has TakeoverEnabled=true
// with zero saved public ports and inactive state (meaning we must scan & import its live
// public ports BEFORE pushing nftables, so existing proxies/services are never cut off!).
func (h *Hub) isPendingFirstTakeover(nodeID string) bool {
	if node, nErr := h.store.GetNodeByID(h.cfg.TenantID, nodeID); nErr == nil && node != nil {
		if protocol.NormalizeNodeRole(node.NodeRole) == protocol.NodeRoleDevice {
			return false
		}
		if sup, ok := node.ModuleSupport["firewall"]; ok && !sup.Supported {
			return false
		}
	}
	fp, err := h.store.GetFirewallPolicy(nodeID)
	if err != nil || fp == nil {
		return false
	}
	return fp.TakeoverEnabled && !fp.StrictWhitelist && fp.State == "inactive" && len(fp.PublicPorts) == 0
}

// activateFirstFirewallTakeover runs asynchronously right after a newly enrolled Agent connects:
// it scans the machine's live public listening ports first, saves them into PublicPorts,
// and only THEN pushes the nftables takeover policy.
func (h *Hub) activateFirstFirewallTakeover(nodeID string) {
	if !h.isPendingFirstTakeover(nodeID) {
		return
	}
	h.firstTakeoverMu.Lock()
	if h.firstTakeoverBusy == nil {
		h.firstTakeoverBusy = make(map[string]bool)
	}
	if h.firstTakeoverBusy[nodeID] {
		h.firstTakeoverMu.Unlock()
		return
	}
	h.firstTakeoverBusy[nodeID] = true
	h.firstTakeoverMu.Unlock()
	defer func() {
		h.firstTakeoverMu.Lock()
		delete(h.firstTakeoverBusy, nodeID)
		h.firstTakeoverMu.Unlock()
	}()

	var (
		added []protocol.FirewallPortRule
		fp    *storage.FirewallPolicyRecord
		err   error
	)
	delays := []time.Duration{1200 * time.Millisecond, 2500 * time.Millisecond, 4000 * time.Millisecond}
	for attempt, d := range delays {
		time.Sleep(d)
		if !h.IsNodeOnline(nodeID) || !h.isPendingFirstTakeover(nodeID) {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		added, fp, err = h.AutoImportListeningPorts(ctx, nodeID)
		cancel()
		if err == nil && fp != nil {
			break
		}
		h.logger.Warn("first-time firewall port scan attempt failed, will retry",
			"node_id", nodeID, "attempt", attempt+1, "error", err)
	}
	if err != nil || fp == nil {
		h.logger.Warn("first-time firewall takeover deferred: failed to scan listening ports after retries (refusing to push empty port list)",
			"node_id", nodeID, "error", err)
		return
	}
	fp.State = "active"
	fp.AppliedRevision++
	_ = h.store.SaveFirewallPolicy(*fp)
	h.logger.Info("first-time firewall takeover auto-imported public listening ports before applying nftables",
		"node_id", nodeID, "imported_count", len(added))
	if err := h.PushFirewallNode(nodeID, false); err != nil {
		h.logger.Warn("first-time firewall push failed after port import", "node_id", nodeID, "error", err)
	}
}
