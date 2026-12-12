package firewall

import (
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
)

var (
	sshFailRegex      = regexp.MustCompile(`(?:Failed password|Invalid user|Failed publickey|authentication failure|maximum authentication attempts exceeded).*?(?:from |rhost=)([0-9a-fA-F:.]+)`)
	sshPreauthRegex   = regexp.MustCompile(`(?:Connection (?:closed|reset) by|Disconnected from)\s+(?:authenticating|invalid)\s+user\s+\S+\s+([0-9a-fA-F:.]+)`)
	sshNoIdentRegex   = regexp.MustCompile(`Did not receive identification string from\s+([0-9a-fA-F:.]+)`)
	mgLogRegex        = regexp.MustCompile(`\[MG-(?:DROP|SCAN)\].*?SRC=([0-9a-fA-F:.]+)`)
	mgDptRegex        = regexp.MustCompile(`\bDPT=(\d+)`)
	webIPRegex        = regexp.MustCompile(`^([0-9a-fA-F:.]+)\s+.*"(?:GET|POST|HEAD|PUT|DELETE|OPTIONS)\s+([^"\s]+)`)
	webJSONIPRegex    = regexp.MustCompile(`"(?:client_ip|remote_ip)"\s*:\s*"([0-9a-fA-F:.]+)"`)
	webJSONURIRegex   = regexp.MustCompile(`"uri"\s*:\s*"([^"]+)"`)
)

var suspiciousWebPaths = []string{
	"/.env", "/wp-login.php", "/xmlrpc.php", "/phpmyadmin", "/.git/", "/actuator", "/cgi-bin/",
	"/.aws/", "/vendor/phpunit", "/boaform/", "/solr/admin", "/.ds_store", "/wp-config.php",
	"/debug/pprof", "/.svn/", "../",
}

func extractSSHSourceIP(line string) string {
	if m := sshFailRegex.FindStringSubmatch(line); len(m) >= 2 {
		return m[1]
	}
	if m := sshPreauthRegex.FindStringSubmatch(line); len(m) >= 2 {
		return m[1]
	}
	if m := sshNoIdentRegex.FindStringSubmatch(line); len(m) >= 2 {
		return m[1]
	}
	return ""
}

func extractWebIPAndPath(line string) (string, string, bool) {
	if m := webIPRegex.FindStringSubmatch(line); len(m) >= 3 {
		return m[1], m[2], true
	}
	if strings.Contains(line, `"uri"`) {
		ipM := webJSONIPRegex.FindStringSubmatch(line)
		uriM := webJSONURIRegex.FindStringSubmatch(line)
		if len(ipM) >= 2 && len(uriM) >= 2 {
			return ipM[1], uriM[1], true
		}
	}
	return "", "", false
}

func pruneTimeMap(m map[string][]time.Time, cutoff time.Time, maxKeys int) {
	if len(m) <= maxKeys {
		return
	}
	for k, ts := range m {
		if fresh := pruneTimes(ts, cutoff); len(fresh) == 0 {
			delete(m, k)
		} else {
			m[k] = fresh
		}
	}
}

// SensorAnalyzer parses SSH auth, kernel [MG-DROP]/[MG-SCAN], and web access log lines
// into aggregated ThreatEventPayloads driven by the live FirewallBanPolicy.
type compiledCustomJail struct {
	cfg        protocol.CustomLogJail
	pattern    *regexp.Regexp
	ipGroupIdx int
	ignoreRe   *regexp.Regexp
	win        map[string][]time.Time
}

type SensorAnalyzer struct {
	nodeID        string
	mu            sync.Mutex
	policy        protocol.FirewallBanPolicy
	honeypotSet   map[int]bool
	customJails   map[string]*compiledCustomJail
	sshWin        map[string][]time.Time
	scan          map[string]map[int]time.Time
	scanHits      map[string][]time.Time
	honeypotWin   map[string][]time.Time
	strictDropWin map[string][]time.Time
	webWin        map[string][]time.Time
	sentAt        map[string]time.Time
}

func NewSensorAnalyzer(nodeID string) *SensorAnalyzer {
	sa := &SensorAnalyzer{
		nodeID:        nodeID,
		customJails:   make(map[string]*compiledCustomJail),
		sshWin:        make(map[string][]time.Time),
		scan:          make(map[string]map[int]time.Time),
		scanHits:      make(map[string][]time.Time),
		honeypotWin:   make(map[string][]time.Time),
		strictDropWin: make(map[string][]time.Time),
		webWin:        make(map[string][]time.Time),
		sentAt:        make(map[string]time.Time),
	}
	sa.SetPolicy(protocol.DefaultFirewallBanPolicy())
	return sa
}

func resolveIPCaptureIndex(re *regexp.Regexp) int {
	for idx, name := range re.SubexpNames() {
		if idx > 0 && strings.EqualFold(name, "ip") {
			return idx
		}
	}
	if re.NumSubexp() >= 1 {
		return 1
	}
	return -1
}

func (s *SensorAnalyzer) SetPolicy(pol protocol.FirewallBanPolicy) {
	pol = pol.Normalized()
	hp := make(map[int]bool, len(pol.HoneypotPorts))
	for _, p := range pol.HoneypotPorts {
		hp[p] = true
	}
	jails := make(map[string]*compiledCustomJail, len(pol.CustomJails))
	for _, j := range pol.CustomJails {
		if !j.Enabled {
			continue
		}
		re, err := regexp.Compile(j.Pattern)
		if err != nil {
			continue
		}
		ipIdx := resolveIPCaptureIndex(re)
		if ipIdx < 1 {
			continue
		}
		var ig *regexp.Regexp
		if strings.TrimSpace(j.IgnoreRegex) != "" {
			if compiled, iErr := regexp.Compile(j.IgnoreRegex); iErr == nil {
				ig = compiled
			}
		}
		jails[j.Name] = &compiledCustomJail{
			cfg:        j,
			pattern:    re,
			ipGroupIdx: ipIdx,
			ignoreRe:   ig,
			win:        make(map[string][]time.Time),
		}
	}
	s.mu.Lock()
	// Preserve existing sliding windows for unchanged jail names so hot-reloads don't lose burst state.
	for name, cj := range jails {
		if prev, ok := s.customJails[name]; ok && prev != nil {
			cj.win = prev.win
		}
	}
	s.policy = pol
	s.honeypotSet = hp
	s.customJails = jails
	s.mu.Unlock()
}

func (s *SensorAnalyzer) Policy() protocol.FirewallBanPolicy {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.policy
}

func pruneTimes(ts []time.Time, cutoff time.Time) []time.Time {
	var fresh []time.Time
	for _, t := range ts {
		if t.After(cutoff) {
			fresh = append(fresh, t)
		}
	}
	return fresh
}

func (s *SensorAnalyzer) AnalyzeSSHLine(line string, now time.Time) *protocol.ThreatEventPayload {
	rawIP := extractSSHSourceIP(line)
	if rawIP == "" {
		return nil
	}
	ip, ok := parsePublicSourceIP(rawIP)
	if !ok {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	pol := s.policy
	if !pol.Enabled || !pol.SSHBruteEnabled {
		return nil
	}
	win := time.Duration(pol.SSHBruteWindowSec) * time.Second
	cutoff := now.Add(-win)
	pruneTimeMap(s.sshWin, cutoff, 2048)
	fresh := append(pruneTimes(s.sshWin[ip], cutoff), now)
	s.sshWin[ip] = fresh
	if len(fresh) >= pol.SSHBruteThreshold && s.canEmitLocked("ssh:"+ip, now, 60*time.Second) {
		return &protocol.ThreatEventPayload{
			NodeID:     s.nodeID,
			SourceIP:   ip,
			Category:   "ssh_brute",
			Detail:     fmt.Sprintf("%d 秒内 SSH 认证失败/扫描 %d 次", pol.SSHBruteWindowSec, len(fresh)),
			Count:      len(fresh),
			Hits:       len(fresh),
			OccurredAt: now.UTC(),
		}
	}
	return nil
}

func (s *SensorAnalyzer) AnalyzeKernelLogLine(line string, now time.Time) *protocol.ThreatEventPayload {
	m := mgLogRegex.FindStringSubmatch(line)
	if len(m) < 2 {
		return nil
	}
	ip, ok := parsePublicSourceIP(m[1])
	if !ok {
		return nil
	}
	port := 0
	if dm := mgDptRegex.FindStringSubmatch(line); len(dm) >= 2 {
		port, _ = strconv.Atoi(dm[1])
	}
	isStrictDrop := strings.Contains(line, "[MG-DROP]")

	s.mu.Lock()
	defer s.mu.Unlock()
	pol := s.policy
	if !pol.Enabled {
		return nil
	}
	win := time.Duration(pol.PortScanWindowSec) * time.Second
	cutoff := now.Add(-win)

	if pol.HoneypotEnabled && port > 0 && s.honeypotSet[port] {
		hp := append(pruneTimes(s.honeypotWin[ip], cutoff), now)
		s.honeypotWin[ip] = hp
		if len(hp) >= pol.HoneypotHits && s.canEmitLocked("hp:"+ip, now, 120*time.Second) {
			return &protocol.ThreatEventPayload{
				NodeID:     s.nodeID,
				SourceIP:   ip,
				Category:   "honeypot_hit",
				Detail:     fmt.Sprintf("触碰高危诱饵端口 (端口 %d，命中 %d 次)", port, len(hp)),
				Count:      len(hp),
				Hits:       len(hp),
				OccurredAt: now.UTC(),
			}
		}
	}

	if isStrictDrop && pol.StrictDropBanEnabled {
		sd := append(pruneTimes(s.strictDropWin[ip], cutoff), now)
		s.strictDropWin[ip] = sd
		if len(sd) >= pol.StrictDropThreshold && s.canEmitLocked("sdrop:"+ip, now, 120*time.Second) {
			return &protocol.ThreatEventPayload{
				NodeID:     s.nodeID,
				SourceIP:   ip,
				Category:   "strict_drop",
				Detail:     fmt.Sprintf("严格白名单拦截陌生连接 %d 次 (最新端口: %d)", len(sd), port),
				Count:      len(sd),
				Hits:       len(sd),
				OccurredAt: now.UTC(),
			}
		}
	}

	if !pol.PortScanEnabled {
		return nil
	}
	if s.scan[ip] == nil {
		s.scan[ip] = make(map[int]time.Time)
	}
	for p, t := range s.scan[ip] {
		if t.Before(cutoff) {
			delete(s.scan[ip], p)
		}
	}
	if port > 0 {
		s.scan[ip][port] = now
	}
	freshHits := append(pruneTimes(s.scanHits[ip], cutoff), now)
	s.scanHits[ip] = freshHits

	distinctPorts := len(s.scan[ip])
	totalHits := len(freshHits)
	samplePorts := func() string {
		ps := make([]int, 0, len(s.scan[ip]))
		for p := range s.scan[ip] {
			ps = append(ps, p)
		}
		sort.Ints(ps)
		if len(ps) > 5 {
			ps = ps[:5]
		}
		parts := make([]string, 0, len(ps))
		for _, p := range ps {
			parts = append(parts, strconv.Itoa(p))
		}
		return strings.Join(parts, ", ")
	}

	if distinctPorts >= pol.PortScanDistinctPorts && s.canEmitLocked("scan-ban:"+ip, now, 60*time.Second) {
		return &protocol.ThreatEventPayload{
			NodeID:     s.nodeID,
			SourceIP:   ip,
			Category:   "port_scan",
			Detail:     fmt.Sprintf("高频扫描 %d 个未开放端口 (%s)", distinctPorts, samplePorts()),
			Count:      distinctPorts,
			Hits:       totalHits,
			OccurredAt: now.UTC(),
		}
	}
	if totalHits >= pol.PortScanSinglePortHits && s.canEmitLocked("scan-flood:"+ip, now, 60*time.Second) {
		return &protocol.ThreatEventPayload{
			NodeID:     s.nodeID,
			SourceIP:   ip,
			Category:   "port_scan",
			Detail:     fmt.Sprintf("高频撞击未开放端口 %d 次 (端口: %s)", totalHits, samplePorts()),
			Count:      distinctPorts,
			Hits:       totalHits,
			OccurredAt: now.UTC(),
		}
	}
	if (distinctPorts >= 2 || totalHits >= 3) && s.canEmitLocked("scan-watch:"+ip, now, 120*time.Second) {
		return &protocol.ThreatEventPayload{
			NodeID:     s.nodeID,
			SourceIP:   ip,
			Category:   "port_scan",
			Detail:     fmt.Sprintf("拦截未开放端口探测 %d 次 (端口: %s)", totalHits, samplePorts()),
			Count:      distinctPorts,
			Hits:       totalHits,
			OccurredAt: now.UTC(),
		}
	}
	return nil
}

func (s *SensorAnalyzer) AnalyzeWebLine(line string, now time.Time) *protocol.ThreatEventPayload {
	rawIP, rawPath, ok := extractWebIPAndPath(line)
	if !ok {
		return nil
	}
	ip, ok := parsePublicSourceIP(rawIP)
	if !ok {
		return nil
	}
	path := strings.ToLower(rawPath)
	matched := false
	for _, pat := range suspiciousWebPaths {
		if strings.Contains(path, pat) {
			matched = true
			break
		}
	}
	if !matched {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	pol := s.policy
	if !pol.Enabled || !pol.WebProbeEnabled {
		return nil
	}
	cutoff := now.Add(-120 * time.Second)
	pruneTimeMap(s.webWin, cutoff, 2048)
	fresh := append(pruneTimes(s.webWin[ip], cutoff), now)
	s.webWin[ip] = fresh
	if len(fresh) >= pol.WebProbeThreshold && s.canEmitLocked("web:"+ip, now, 60*time.Second) {
		if len(path) > 120 {
			path = path[:120] + "..."
		}
		return &protocol.ThreatEventPayload{
			NodeID:     s.nodeID,
			SourceIP:   ip,
			Category:   "web_probe",
			Detail:     "恶意路径探测: " + path,
			Count:      len(fresh),
			Hits:       len(fresh),
			OccurredAt: now.UTC(),
		}
	}
	return nil
}

func (s *SensorAnalyzer) canEmitLocked(key string, now time.Time, cooldown time.Duration) bool {
	if len(s.sentAt) > 2048 {
		cutoff := now.Add(-5 * time.Minute)
		for k, t := range s.sentAt {
			if t.Before(cutoff) {
				delete(s.sentAt, k)
			}
		}
	}
	if len(s.scan) > 2048 {
		for k := range s.scan {
			delete(s.scan, k)
			delete(s.scanHits, k)
			delete(s.honeypotWin, k)
			delete(s.strictDropWin, k)
			if len(s.scan) <= 1024 {
				break
			}
		}
	}
	if last, ok := s.sentAt[key]; ok && now.Sub(last) < cooldown {
		return false
	}
	s.sentAt[key] = now
	return true
}

func parsePublicSourceIP(raw string) (string, bool) {
	a, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return "", false
	}
	a = a.Unmap()
	if a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsMulticast() || a.IsUnspecified() {
		return "", false
	}
	return a.String(), true
}

// AnalyzeCustomJailLine evaluates a single log line against a named fail2ban-style CustomLogJail.
func (s *SensorAnalyzer) AnalyzeCustomJailLine(jailName, line string, now time.Time) *protocol.ThreatEventPayload {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.policy.Enabled {
		return nil
	}
	cj := s.customJails[jailName]
	if cj == nil || !cj.cfg.Enabled {
		return nil
	}
	if cj.ignoreRe != nil && cj.ignoreRe.MatchString(line) {
		return nil
	}
	m := cj.pattern.FindStringSubmatch(line)
	if len(m) <= cj.ipGroupIdx {
		return nil
	}
	ip, ok := parsePublicSourceIP(m[cj.ipGroupIdx])
	if !ok {
		return nil
	}
	win := time.Duration(cj.cfg.WindowSec) * time.Second
	cutoff := now.Add(-win)
	if len(cj.win) > 2048 {
		for k, ts := range cj.win {
			if pruned := pruneTimes(ts, cutoff); len(pruned) == 0 {
				delete(cj.win, k)
			} else {
				cj.win[k] = pruned
			}
		}
	}
	fresh := append(pruneTimes(cj.win[ip], cutoff), now)
	cj.win[ip] = fresh
	if len(fresh) >= cj.cfg.Threshold && s.canEmitLocked("jail:"+jailName+":"+ip, now, 60*time.Second) {
		bh := cj.cfg.BanHours
		return &protocol.ThreatEventPayload{
			NodeID:     s.nodeID,
			SourceIP:   ip,
			Category:   "custom_jail",
			JailName:   jailName,
			BanHours:   &bh,
			Detail:     fmt.Sprintf("自定义规则 [%s] %d秒内命中 %d次", jailName, cj.cfg.WindowSec, len(fresh)),
			Count:      len(fresh),
			Hits:       len(fresh),
			OccurredAt: now.UTC(),
		}
	}
	return nil
}

// TestCustomJailLines validates a custom jail pattern/ignore_regex against pasted sample log lines.
func TestCustomJailLines(pattern, ignoreRegex, sampleLog string) (matchedIPs []string, matchedLines []string, err error) {
	re, err := regexp.Compile(strings.TrimSpace(pattern))
	if err != nil {
		return nil, nil, fmt.Errorf("匹配正则语法错误: %w", err)
	}
	ipIdx := resolveIPCaptureIndex(re)
	if ipIdx < 1 {
		return nil, nil, fmt.Errorf("匹配正则必须包含至少 1 个提取 IP 的捕获组 (...)，如 (?P<ip>[0-9a-fA-F:.]+)")
	}
	var ig *regexp.Regexp
	if strings.TrimSpace(ignoreRegex) != "" {
		ig, err = regexp.Compile(strings.TrimSpace(ignoreRegex))
		if err != nil {
			return nil, nil, fmt.Errorf("忽略正则语法错误: %w", err)
		}
	}
	seen := make(map[string]bool)
	for _, rawLine := range strings.Split(sampleLog, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		if ig != nil && ig.MatchString(line) {
			continue
		}
		m := re.FindStringSubmatch(line)
		if len(m) <= ipIdx {
			continue
		}
		if ip, ok := parsePublicSourceIP(m[ipIdx]); ok {
			if !seen[ip] {
				seen[ip] = true
				matchedIPs = append(matchedIPs, ip)
			}
			if len(matchedLines) < 20 {
				if len(line) > 180 {
					line = line[:180] + "..."
				}
				matchedLines = append(matchedLines, ip+" ← "+line)
			}
		}
	}
	return matchedIPs, matchedLines, nil
}
