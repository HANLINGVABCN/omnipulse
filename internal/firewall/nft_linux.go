package firewall

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
)

const TableName = "meshguard"

var validNftIfaceRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}$`)

// RenderNftRuleset builds an atomic nftables script operating EXCLUSIVELY on `table inet meshguard`.
// Existing host rules (Docker, Mihomo, sing-box, UFW) are never flushed or modified.
func RenderNftRuleset(spec protocol.FirewallAgentConfig) string {
	meshIface := strings.TrimSpace(spec.MeshInterface)
	if !validNftIfaceRe.MatchString(meshIface) {
		meshIface = "et0"
	}

	v4Mesh, v6Mesh := splitV4V6(spec.MeshNodeIPs)
	v4WL, v6WL := splitV4V6(spec.UserWhitelist)
	v4BL, v6BL := splitBlacklist(spec.Blacklist)
	activePorts := spec.PublicPorts
	if spec.StrictWhitelist {
		activePorts = spec.StrictExemptPorts
	}
	tcpPorts, udpPorts, customPortLines, customFwdLines := compilePortRules(activePorts)

	var sb strings.Builder
	sb.WriteString("table inet " + TableName + "\n")
	sb.WriteString("delete table inet " + TableName + "\n")
	sb.WriteString("table inet " + TableName + " {\n")

	// Sets
	sb.WriteString("  set mesh_nodes {\n    type ipv4_addr\n    flags interval\n")
	if len(v4Mesh) > 0 {
		sb.WriteString("    elements = { " + strings.Join(v4Mesh, ", ") + " }\n")
	}
	sb.WriteString("  }\n")

	sb.WriteString("  set mesh_nodes6 {\n    type ipv6_addr\n    flags interval\n")
	if len(v6Mesh) > 0 {
		sb.WriteString("    elements = { " + strings.Join(v6Mesh, ", ") + " }\n")
	}
	sb.WriteString("  }\n")

	sb.WriteString("  set user_whitelist {\n    type ipv4_addr\n    flags interval\n")
	if len(v4WL) > 0 {
		sb.WriteString("    elements = { " + strings.Join(v4WL, ", ") + " }\n")
	}
	sb.WriteString("  }\n")

	sb.WriteString("  set user_whitelist6 {\n    type ipv6_addr\n    flags interval\n")
	if len(v6WL) > 0 {
		sb.WriteString("    elements = { " + strings.Join(v6WL, ", ") + " }\n")
	}
	sb.WriteString("  }\n")

	sb.WriteString("  set global_blacklist {\n    type ipv4_addr\n    flags interval, timeout\n")
	if len(v4BL) > 0 && len(v4BL) <= 500 {
		sb.WriteString("    elements = { " + strings.Join(v4BL, ", ") + " }\n")
	}
	sb.WriteString("  }\n")

	sb.WriteString("  set global_blacklist6 {\n    type ipv6_addr\n    flags interval, timeout\n")
	if len(v6BL) > 0 && len(v6BL) <= 500 {
		sb.WriteString("    elements = { " + strings.Join(v6BL, ", ") + " }\n")
	}
	sb.WriteString("  }\n")

	sb.WriteString("  set public_tcp_ports {\n    type inet_service\n    flags interval\n    auto-merge\n")
	if len(tcpPorts) > 0 {
		sb.WriteString("    elements = { " + strings.Join(tcpPorts, ", ") + " }\n")
	}
	sb.WriteString("  }\n")

	sb.WriteString("  set public_udp_ports {\n    type inet_service\n    flags interval\n    auto-merge\n")
	if len(udpPorts) > 0 {
		sb.WriteString("    elements = { " + strings.Join(udpPorts, ", ") + " }\n")
	}
	sb.WriteString("  }\n")

	// Input chain: strict precedence.
	// Note: `ct direction reply` ONLY allows return packets of outbound connections initiated by this host
	// (e.g. cloudflared, apt, curl, agent WSS), so pre-existing inbound TCP/SSH sessions from banned or
	// non-whitelisted IPs are cut off IMMEDIATELY when Strict Whitelist or a ban is applied!
	sb.WriteString("  chain input {\n")
	sb.WriteString("    type filter hook input priority -10; policy accept;\n")
	sb.WriteString("    iifname \"lo\" accept\n")
	sb.WriteString("    ct state established,related ct direction reply accept\n")
	sb.WriteString("    icmp type { destination-unreachable, time-exceeded, parameter-problem } accept\n")
	sb.WriteString("    icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept\n")
	// Allow DHCPv4 & link-local DHCPv6 client lease replies (DHCPv6 requests go to multicast ff02::1:2
	// while server replies arrive from unicast fe80::/10, so conntrack does not match them as established).
	sb.WriteString("    meta nfproto ipv4 udp sport 67 udp dport 68 accept\n")
	sb.WriteString("    ip6 saddr fe80::/10 udp sport 547 udp dport 546 accept\n")
	sb.WriteString(fmt.Sprintf("    iifname %q accept\n", meshIface))
	sb.WriteString("    ip saddr @mesh_nodes accept\n")
	sb.WriteString("    ip6 saddr @mesh_nodes6 accept\n")
	sb.WriteString("    ip saddr @user_whitelist accept\n")
	sb.WriteString("    ip6 saddr @user_whitelist6 accept\n")
	sb.WriteString("    ip saddr @global_blacklist counter drop\n")
	sb.WriteString("    ip6 saddr @global_blacklist6 counter drop\n")
	if !spec.StrictWhitelist {
		sb.WriteString("    icmp type echo-request accept\n")
		sb.WriteString("    icmpv6 type echo-request accept\n")
	}
	for _, line := range customPortLines {
		sb.WriteString("    " + line + "\n")
	}
	sb.WriteString("    tcp dport @public_tcp_ports accept\n")
	sb.WriteString("    udp dport @public_udp_ports accept\n")
	sb.WriteString("    fib daddr type { broadcast, multicast } drop\n")
	if spec.StrictWhitelist {
		sb.WriteString("    limit rate 20/second log prefix \"[MG-DROP] \"\n")
		sb.WriteString("    counter drop\n")
	} else {
		sb.WriteString("    ct state new limit rate 20/second log prefix \"[MG-SCAN] \"\n")
		sb.WriteString("    counter drop\n")
	}
	sb.WriteString("  }\n")

	// Prerouting early blacklist drop (covers both host and Docker/forwarded traffic)
	sb.WriteString("  chain forward_guard {\n")
	sb.WriteString("    type filter hook prerouting priority -150; policy accept;\n")
	sb.WriteString("    iifname \"lo\" accept\n")
	sb.WriteString("    ct state established,related ct direction reply accept\n")
	sb.WriteString(fmt.Sprintf("    iifname %q accept\n", meshIface))
	sb.WriteString("    ip saddr @mesh_nodes accept\n")
	sb.WriteString("    ip6 saddr @mesh_nodes6 accept\n")
	sb.WriteString("    ip saddr @user_whitelist accept\n")
	sb.WriteString("    ip6 saddr @user_whitelist6 accept\n")
	sb.WriteString("    ip saddr @global_blacklist counter drop\n")
	sb.WriteString("    ip6 saddr @global_blacklist6 counter drop\n")
	sb.WriteString("  }\n")

	// Forward chain: enforce port rules & Strict Whitelist on Docker -p DNAT published ports
	// (outbound container traffic is NOT dnat and remains untouched).
	sb.WriteString("  chain forward {\n")
	sb.WriteString("    type filter hook forward priority -10; policy accept;\n")
	sb.WriteString("    ct state established,related ct direction reply accept\n")
	sb.WriteString(fmt.Sprintf("    iifname %q accept\n", meshIface))
	sb.WriteString("    ip saddr @mesh_nodes accept\n")
	sb.WriteString("    ip6 saddr @mesh_nodes6 accept\n")
	sb.WriteString("    ip saddr @user_whitelist accept\n")
	sb.WriteString("    ip6 saddr @user_whitelist6 accept\n")
	sb.WriteString("    ip saddr @global_blacklist counter drop\n")
	sb.WriteString("    ip6 saddr @global_blacklist6 counter drop\n")
	for _, line := range customFwdLines {
		sb.WriteString("    " + line + "\n")
	}
	sb.WriteString("    ct status dnat meta l4proto tcp ct original proto-dst @public_tcp_ports accept\n")
	sb.WriteString("    ct status dnat meta l4proto udp ct original proto-dst @public_udp_ports accept\n")
	sb.WriteString("    ct status dnat counter drop\n")
	sb.WriteString("  }\n")

	sb.WriteString("}\n")
	writeChunkedElements := func(setName string, elems []string) {
		const chunkSize = 1000
		for i := 0; i < len(elems); i += chunkSize {
			end := i + chunkSize
			if end > len(elems) {
				end = len(elems)
			}
			sb.WriteString("add element inet " + TableName + " " + setName + " { " + strings.Join(elems[i:end], ", ") + " }\n")
		}
	}
	if len(v4BL) > 500 {
		writeChunkedElements("global_blacklist", v4BL)
	}
	if len(v6BL) > 500 {
		writeChunkedElements("global_blacklist6", v6BL)
	}
	return sb.String()
}

// RenderNftRulesetPreview renders a lightweight, cleanly wrapped preview for UI display.
func RenderNftRulesetPreview(spec protocol.FirewallAgentConfig) string {
	const maxPreview = 15
	total := len(spec.Blacklist)
	cp := spec
	if total > maxPreview {
		cp.Blacklist = spec.Blacklist[:maxPreview]
	}
	out := RenderNftRuleset(cp)
	// Wrap long single-line elements = { ... } into compact 4-per-line blocks to avoid browser reflow lag.
	lines := strings.Split(out, "\n")
	for i, ln := range lines {
		if strings.Contains(ln, "elements = { ") && len(ln) > 120 {
			prefixIdx := strings.Index(ln, "elements = { ")
			indent := ln[:prefixIdx]
			inner := strings.TrimSuffix(ln[prefixIdx+len("elements = { "):], " }")
			items := strings.Split(inner, ", ")
			var sb strings.Builder
			sb.WriteString(indent + "elements = {\n")
			for j := 0; j < len(items); j += 4 {
				end := j + 4
				if end > len(items) {
					end = len(items)
				}
				comma := ","
				if end == len(items) {
					comma = ""
				}
				sb.WriteString(indent + "  " + strings.Join(items[j:end], ", ") + comma + "\n")
			}
			sb.WriteString(indent + "}")
			lines[i] = sb.String()
		}
	}
	out = strings.Join(lines, "\n")
	if total > maxPreview {
		out += fmt.Sprintf("\n# ... 黑名单共 %d 条，预览已折叠其余 %d 条（内核 nftables 已全量生效）\n", total, total-maxPreview)
	}
	return out
}

type NftCLIDriver struct {
	NftBin string
	// runFn overrides execNftArgs for unit tests without requiring root/nft.
	runFn func(ctx context.Context, script string, args ...string) error
}

func NewNftCLIDriver() *NftCLIDriver {
	return &NftCLIDriver{NftBin: "nft"}
}

func (d *NftCLIDriver) runNft(ctx context.Context, script string, args ...string) error {
	if d.runFn != nil {
		return d.runFn(ctx, script, args...)
	}
	return d.execNftArgs(ctx, script, args...)
}

func (d *NftCLIDriver) CheckRuleset(ctx context.Context, spec protocol.FirewallAgentConfig) error {
	script := RenderNftRuleset(spec)
	return d.runNft(ctx, script, "-c", "-f", "-")
}

func (d *NftCLIDriver) ApplyRuleset(ctx context.Context, spec protocol.FirewallAgentConfig) error {
	// nft -f - executes inside a single atomic kernel transaction (any parse or kernel error
	// aborts the entire commit and leaves the existing table intact). Skipping a redundant
	// `-c` dry-run halves CPU and memory usage on 30k+ element rulesets.
	script := RenderNftRuleset(spec)
	return d.runNft(ctx, script, "-f", "-")
}

func isNftOverlapOrExistsErr(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "overlap") || strings.Contains(msg, "file exists") || strings.Contains(msg, "already exists")
}

func (d *NftCLIDriver) deleteBlacklistElements(ctx context.Context, raws []string) {
	if len(raws) == 0 {
		return
	}
	seen := make(map[string]bool, len(raws))
	var v4Del, v6Del []string
	for _, raw := range raws {
		cidr := normalizeAddrOrCIDR(raw)
		if cidr == "" || seen[cidr] {
			continue
		}
		seen[cidr] = true
		if strings.Contains(cidr, ":") {
			v6Del = append(v6Del, cidr)
		} else {
			v4Del = append(v4Del, cidr)
		}
	}
	total := len(v4Del) + len(v6Del)
	if total == 0 {
		return
	}
	var sb strings.Builder
	writeChunkedDel := func(setName string, elems []string) {
		const chunk = 1000
		for i := 0; i < len(elems); i += chunk {
			end := i + chunk
			if end > len(elems) {
				end = len(elems)
			}
			sb.WriteString("delete element inet " + TableName + " " + setName + " { " + strings.Join(elems[i:end], ", ") + " }\n")
		}
	}
	writeChunkedDel("global_blacklist", v4Del)
	writeChunkedDel("global_blacklist6", v6Del)
	// Fast path: try deleting all requested elements in one atomic nft invocation.
	if err := d.runNft(ctx, sb.String(), "-f", "-"); err == nil || total == 1 {
		return
	}
	// Fallback: nft aborts a batch delete if any element is absent; remove individually so
	// existing elements are still cleared cleanly.
	for _, cidr := range v4Del {
		_ = d.runNft(ctx, fmt.Sprintf("delete element inet %s global_blacklist { %s }\n", TableName, cidr), "-f", "-")
	}
	for _, cidr := range v6Del {
		_ = d.runNft(ctx, fmt.Sprintf("delete element inet %s global_blacklist6 { %s }\n", TableName, cidr), "-f", "-")
	}
}

func (d *NftCLIDriver) UpdateBlacklistDiff(ctx context.Context, diff protocol.BlacklistDiffPayload) error {
	if diff.FullSync {
		return nil // caller uses ApplyRuleset on full sync
	}
	if len(diff.Remove) > 0 {
		d.deleteBlacklistElements(ctx, diff.Remove)
	}
	if len(diff.Add) == 0 {
		return nil
	}
	v4Lines, v6Lines := splitBlacklist(diff.Add)
	var sb strings.Builder
	writeChunked := func(setName string, elems []string) {
		const chunk = 1000
		for i := 0; i < len(elems); i += chunk {
			end := i + chunk
			if end > len(elems) {
				end = len(elems)
			}
			sb.WriteString("add element inet " + TableName + " " + setName + " { " + strings.Join(elems[i:end], ", ") + " }\n")
		}
	}
	writeChunked("global_blacklist", v4Lines)
	writeChunked("global_blacklist6", v6Lines)
	if sb.Len() == 0 {
		return nil
	}
	addScript := sb.String()
	// Fast path: add directly in a single nft process (99%+ of incremental bans are brand-new CIDRs).
	err := d.runNft(ctx, addScript, "-f", "-")
	if err == nil {
		return nil
	}
	// Rare overlap path (e.g., upgrading an existing 24h ban to 168h or permanent on a flags-interval set):
	// pre-delete colliding CIDRs and retry the add transaction once before falling back to full ApplyRuleset.
	if isNftOverlapOrExistsErr(err) {
		addCIDRs := make([]string, 0, len(diff.Add))
		for _, a := range diff.Add {
			addCIDRs = append(addCIDRs, a.CIDR)
		}
		d.deleteBlacklistElements(ctx, addCIDRs)
		return d.runNft(ctx, addScript, "-f", "-")
	}
	return err
}

func resolveNftBin(configured string) string {
	if p, ok := findNftBin(configured); ok {
		return p
	}
	bin := strings.TrimSpace(configured)
	if bin == "" {
		return "nft"
	}
	return bin
}

func (d *NftCLIDriver) Destroy(ctx context.Context) error {
	bin, ok := findNftBin(d.NftBin)
	if !ok {
		return nil
	}
	cmd := exec.CommandContext(ctx, bin, "delete", "table", "inet", TableName)
	out, err := cmd.CombinedOutput()
	if err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			return nil
		}
		msg := strings.ToLower(string(out))
		if strings.Contains(msg, "no such file") || strings.Contains(msg, "does not exist") {
			return nil
		}
		return fmt.Errorf("nft delete table: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

var counterPacketsRegex = regexp.MustCompile(`counter packets (\d+)`)

// HasMeshGuardTable quickly checks via `nft list tables` (~1ms) whether inet meshguard is already loaded in kernel.
func (d *NftCLIDriver) HasMeshGuardTable(ctx context.Context) bool {
	bin, ok := findNftBin(d.NftBin)
	if !ok {
		return false
	}
	out, err := exec.CommandContext(ctx, bin, "list", "tables").Output()
	if err != nil {
		return false
	}
	for _, ln := range strings.Split(string(out), "\n") {
		if strings.TrimSpace(ln) == "table inet "+TableName {
			return true
		}
	}
	return false
}

// ReadBlockedPackets reads ONLY the small input/forward_guard chains (never dumping the 100k-entry blacklist sets!).
func (d *NftCLIDriver) ReadBlockedPackets(ctx context.Context) (uint64, error) {
	bin, ok := findNftBin(d.NftBin)
	if !ok {
		return 0, nil
	}
	var total uint64
	for _, chain := range []string{"input", "forward_guard"} {
		out, err := exec.CommandContext(ctx, bin, "list", "chain", "inet", TableName, chain).Output()
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(out), "\n") {
			if !strings.Contains(line, "drop") {
				continue
			}
			if m := counterPacketsRegex.FindStringSubmatch(line); len(m) == 2 {
				if n, err := strconv.ParseUint(m[1], 10, 64); err == nil {
					total += n
				}
			}
		}
	}
	return total, nil
}

func (d *NftCLIDriver) execNft(ctx context.Context, script string) error {
	return d.execNftArgs(ctx, script, "-f", "-")
}

func (d *NftCLIDriver) execNftArgs(ctx context.Context, script string, args ...string) error {
	bin, err := ensureNftAvailable(ctx, d.NftBin)
	if err != nil {
		return err
	}
	var cmd *exec.Cmd
	if runtime.GOOS == "linux" {
		if niceBin, err := exec.LookPath("nice"); err == nil {
			nArgs := append([]string{"-n", "10", bin}, args...)
			cmd = exec.CommandContext(ctx, niceBin, nArgs...)
		}
	}
	if cmd == nil {
		cmd = exec.CommandContext(ctx, bin, args...)
	}
	cmd.Stdin = bytes.NewBufferString(script)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("nft %s: %w (%s)", strings.Join(args, " "), err, strings.TrimSpace(out.String()))
	}
	return nil
}

func normalizeAddrOrCIDR(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil || p.Addr().Zone() != "" {
			return ""
		}
		p = p.Masked()
		if p.Addr().Is4In6() {
			u := p.Addr().Unmap()
			bits := p.Bits() - 96
			if bits < 0 {
				return ""
			}
			return netip.PrefixFrom(u, bits).Masked().String()
		}
		return p.String()
	}
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return ""
	}
	return a.Unmap().String()
}

func parsePrefixOrAddr(raw string) (netip.Prefix, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return netip.Prefix{}, false
	}
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil || p.Addr().Zone() != "" {
			return netip.Prefix{}, false
		}
		p = p.Masked()
		if p.Addr().Is4In6() {
			u := p.Addr().Unmap()
			bits := p.Bits() - 96
			if bits < 0 {
				return netip.Prefix{}, false
			}
			return netip.PrefixFrom(u, bits).Masked(), true
		}
		return p, true
	}
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return netip.Prefix{}, false
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), true
}

func dedupPrefixItems[T any](items []T, getPref func(T) netip.Prefix, getKey func(T) string) []string {
	if len(items) == 0 {
		return nil
	}
	sort.Slice(items, func(i, j int) bool {
		pi, pj := getPref(items[i]), getPref(items[j])
		if cmp := pi.Addr().Compare(pj.Addr()); cmp != 0 {
			return cmp < 0
		}
		if pi.Bits() != pj.Bits() {
			return pi.Bits() < pj.Bits()
		}
		return getKey(items[i]) < getKey(items[j])
	})
	out := make([]string, 0, len(items))
	var lastPref netip.Prefix
	hasLast := false
	for _, it := range items {
		p := getPref(it)
		if hasLast && lastPref.Overlaps(p) {
			continue
		}
		lastPref = p
		hasLast = true
		out = append(out, getKey(it))
	}
	return out
}

func splitV4V6(items []string) (v4 []string, v6 []string) {
	type it struct {
		p netip.Prefix
		s string
	}
	var l4, l6 []it
	for _, raw := range items {
		p, ok := parsePrefixOrAddr(raw)
		if !ok {
			continue
		}
		s := p.String()
		if p.Bits() == p.Addr().BitLen() {
			s = p.Addr().String()
		}
		if p.Addr().Is6() {
			l6 = append(l6, it{p, s})
		} else {
			l4 = append(l4, it{p, s})
		}
	}
	return dedupPrefixItems(l4, func(x it) netip.Prefix { return x.p }, func(x it) string { return x.s }),
		dedupPrefixItems(l6, func(x it) netip.Prefix { return x.p }, func(x it) string { return x.s })
}

func formatBlacklistElement(e protocol.BlacklistEntry) string {
	norm := normalizeAddrOrCIDR(e.CIDR)
	if norm == "" {
		return ""
	}
	ttl := e.TTLSec
	if ttl <= 0 && e.ExpiresAt != nil {
		rem := int64(time.Until(*e.ExpiresAt).Seconds())
		if rem <= 0 {
			return ""
		}
		ttl = rem
	}
	if ttl > 0 {
		return fmt.Sprintf("%s timeout %ds", norm, ttl)
	}
	return norm
}

func splitBlacklist(items []protocol.BlacklistEntry) (v4 []string, v6 []string) {
	type it struct {
		p netip.Prefix
		s string
	}
	var l4, l6 []it
	for _, e := range items {
		p, ok := parsePrefixOrAddr(e.CIDR)
		if !ok {
			continue
		}
		elem := formatBlacklistElement(e)
		if elem == "" {
			continue
		}
		if p.Addr().Is6() {
			l6 = append(l6, it{p, elem})
		} else {
			l4 = append(l4, it{p, elem})
		}
	}
	return dedupPrefixItems(l4, func(x it) netip.Prefix { return x.p }, func(x it) string { return x.s }),
		dedupPrefixItems(l6, func(x it) netip.Prefix { return x.p }, func(x it) string { return x.s })
}

func portExpr(port, portEnd int) string {
	if portEnd > port && portEnd <= 65535 {
		return fmt.Sprintf("%d-%d", port, portEnd)
	}
	return strconv.Itoa(port)
}

func protosForRule(proto string) []string {
	switch strings.ToLower(strings.TrimSpace(proto)) {
	case "udp":
		return []string{"udp"}
	case "both", "tcp+udp", "tcp/udp":
		return []string{"tcp", "udp"}
	default:
		return []string{"tcp"}
	}
}

func addrMatchExpr(addrs []string) string {
	if len(addrs) == 1 {
		return addrs[0]
	}
	return "{ " + strings.Join(addrs, ", ") + " }"
}

func compilePortRules(ports []protocol.FirewallPortRule) (tcp []string, udp []string, customLines []string, customFwdLines []string) {
	seenTCP := make(map[string]bool)
	seenUDP := make(map[string]bool)
	for _, pr := range ports {
		if pr.Port <= 0 || pr.Port > 65535 {
			continue
		}
		expr := portExpr(pr.Port, pr.PortEnd)
		fam := protocol.NormalizeIPFamily(pr.IPFamily)
		act := strings.ToLower(strings.TrimSpace(pr.Action))
		if act != "drop" {
			act = "accept"
		}
		rawIPs := strings.TrimSpace(pr.AllowIPs)
		var v4s, v6s []string
		if rawIPs != "" {
			toks := strings.FieldsFunc(rawIPs, func(r rune) bool {
				return r == ',' || r == ' ' || r == ';' || r == '\n' || r == '\r' || r == '\t'
			})
			v4s, v6s = splitV4V6(toks)
			if fam == "ipv4" {
				v6s = nil
			} else if fam == "ipv6" {
				v4s = nil
			}
		}
		protos := protosForRule(pr.Proto)
		nfPrefix := ""
		if fam != "" {
			nfPrefix = "meta nfproto " + fam + " "
		}

		if act == "drop" {
			for _, proto := range protos {
				if len(v4s) == 0 && len(v6s) == 0 {
					customLines = append(customLines, fmt.Sprintf("%s%s dport %s counter drop", nfPrefix, proto, expr))
					customFwdLines = append(customFwdLines, fmt.Sprintf("ct status dnat %smeta l4proto %s ct original proto-dst %s counter drop", nfPrefix, proto, expr))
				} else {
					if len(v4s) > 0 {
						customLines = append(customLines, fmt.Sprintf("ip saddr %s %s dport %s counter drop", addrMatchExpr(v4s), proto, expr))
						customFwdLines = append(customFwdLines, fmt.Sprintf("ct status dnat ip saddr %s meta l4proto %s ct original proto-dst %s counter drop", addrMatchExpr(v4s), proto, expr))
					}
					if len(v6s) > 0 {
						customLines = append(customLines, fmt.Sprintf("ip6 saddr %s %s dport %s counter drop", addrMatchExpr(v6s), proto, expr))
						customFwdLines = append(customFwdLines, fmt.Sprintf("ct status dnat ip6 saddr %s meta l4proto %s ct original proto-dst %s counter drop", addrMatchExpr(v6s), proto, expr))
					}
				}
			}
			continue
		}

		// Action == accept
		if rawIPs != "" {
			// Fail closed: if caller specified AllowIPs, never open the port to 0.0.0.0/0 when no valid IPs remain.
			for _, proto := range protos {
				if len(v4s) > 0 {
					customLines = append(customLines, fmt.Sprintf("ip saddr %s %s dport %s accept", addrMatchExpr(v4s), proto, expr))
					customFwdLines = append(customFwdLines, fmt.Sprintf("ct status dnat ip saddr %s meta l4proto %s ct original proto-dst %s accept", addrMatchExpr(v4s), proto, expr))
				}
				if len(v6s) > 0 {
					customLines = append(customLines, fmt.Sprintf("ip6 saddr %s %s dport %s accept", addrMatchExpr(v6s), proto, expr))
					customFwdLines = append(customFwdLines, fmt.Sprintf("ct status dnat ip6 saddr %s meta l4proto %s ct original proto-dst %s accept", addrMatchExpr(v6s), proto, expr))
				}
				customLines = append(customLines, fmt.Sprintf("%s%s dport %s counter drop", nfPrefix, proto, expr))
				customFwdLines = append(customFwdLines, fmt.Sprintf("ct status dnat %smeta l4proto %s ct original proto-dst %s counter drop", nfPrefix, proto, expr))
			}
			continue
		}

		if fam != "" {
			for _, proto := range protos {
				customLines = append(customLines, fmt.Sprintf("%s%s dport %s accept", nfPrefix, proto, expr))
				customFwdLines = append(customFwdLines, fmt.Sprintf("ct status dnat %smeta l4proto %s ct original proto-dst %s accept", nfPrefix, proto, expr))
			}
			continue
		}

		for _, proto := range protos {
			if proto == "udp" {
				if !seenUDP[expr] {
					seenUDP[expr] = true
					udp = append(udp, expr)
				}
			} else {
				if !seenTCP[expr] {
					seenTCP[expr] = true
					tcp = append(tcp, expr)
				}
			}
		}
	}
	sort.Strings(tcp)
	sort.Strings(udp)
	return tcp, udp, customLines, customFwdLines
}
