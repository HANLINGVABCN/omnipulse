package master

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/firewall"
	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
	"github.com/HANLINGVABCN/omnipulse/internal/security"
	"gopkg.in/yaml.v3"
)

type ThreatFeedConfig struct {
	ID            string     `json:"id"`
	Name          string     `json:"name"`
	URL           string     `json:"url"`
	Enabled       bool       `json:"enabled"`
	IntervalHours int        `json:"interval_hours"`
	Builtin       bool       `json:"builtin,omitempty"`
	LastSyncAt    *time.Time `json:"last_sync_at,omitempty"`
	LastCount     int        `json:"last_count"`
	LastErr       string     `json:"last_err,omitempty"`
}

func defaultThreatFeeds() []ThreatFeedConfig {
	return []ThreatFeedConfig{
		{
			ID:            "spamhaus_drop",
			Name:          "Spamhaus DROP（劫持/僵尸高危网段）",
			URL:           "https://www.spamhaus.org/drop/drop.txt",
			Enabled:       false,
			IntervalHours: 12,
			Builtin:       true,
		},
		{
			ID:            "firehol_level1",
			Name:          "FireHOL Level 1（聚合高危攻击 IP 段）",
			URL:           "https://iplists.firehol.org/files/firehol_level1.netset",
			Enabled:       false,
			IntervalHours: 12,
			Builtin:       true,
		},
		{
			ID:            "et_compromised",
			Name:          "Emerging Threats（活跃攻击主机 IP）",
			URL:           "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
			Enabled:       false,
			IntervalHours: 12,
			Builtin:       true,
		},
	}
}

func (h *Hub) LoadThreatFeeds() []ThreatFeedConfig {
	raw, ok, err := h.store.GetKV("firewall_threat_feeds")
	if err == nil && ok && strings.TrimSpace(raw) != "" {
		var list []ThreatFeedConfig
		if json.Unmarshal([]byte(raw), &list) == nil && len(list) > 0 {
			return list
		}
	}
	return defaultThreatFeeds()
}

func (h *Hub) SaveThreatFeeds(list []ThreatFeedConfig) error {
	b, err := json.Marshal(list)
	if err != nil {
		return err
	}
	return h.store.SetKV("firewall_threat_feeds", string(b))
}

// parseBulkCIDRText extracts up to 200,000 valid public IPv4/IPv6/CIDR tokens from bulk text,
// ignoring #/; comments and inline notes, deduplicating, and filtering protected IPs via Never-Ban Guard.
func parseBulkCIDRText(raw string, isProtected func(string) bool) (valid []string, skippedProtected int, skippedInvalid int) {
	seen := make(map[string]bool, 1024)
	valid = make([]string, 0, 256)
	sc := bufio.NewScanner(strings.NewReader(raw))
	sc.Buffer(make([]byte, 0, 64*1024), 512*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "//") {
			continue
		}
		// Strip inline comments (`1.2.3.0/24 ; SBL123` or `1.2.3.4 # note`)
		if idx := strings.IndexAny(line, "#;"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if line == "" {
			continue
		}
		fields := strings.FieldsFunc(line, func(r rune) bool {
			return r == ',' || r == ' ' || r == '\t'
		})
		for _, tok := range fields {
			tok = strings.TrimSpace(tok)
			if tok == "" {
				continue
			}
			var norm string
			if strings.Contains(tok, "/") {
				p, err := netip.ParsePrefix(tok)
				if err != nil {
					skippedInvalid++
					continue
				}
				norm = p.Masked().String()
			} else {
				a, err := netip.ParseAddr(tok)
				if err != nil {
					skippedInvalid++
					continue
				}
				norm = a.Unmap().String()
			}
			if seen[norm] {
				continue
			}
			seen[norm] = true
			if isProtected != nil && isProtected(norm) {
				skippedProtected++
				continue
			}
			valid = append(valid, norm)
			if len(valid) >= 200000 {
				return valid, skippedProtected, skippedInvalid
			}
		}
	}
	return valid, skippedProtected, skippedInvalid
}

func (h *Hub) PushAllFirewallNodes() {
	policies, err := h.store.ListFirewallPolicies()
	if err != nil {
		return
	}
	for _, fp := range policies {
		if fp.TakeoverEnabled && h.IsNodeOnline(fp.NodeID) {
			go func(id string) { _ = h.PushFirewallNode(id, false) }(fp.NodeID)
		}
	}
}

func (h *Hub) SyncThreatFeed(ctx context.Context, feedID string) (int, int, error) {
	feeds := h.LoadThreatFeeds()
	idx := -1
	for i := range feeds {
		if feeds[i].ID == feedID {
			idx = i
			break
		}
	}
	if idx < 0 {
		return 0, 0, fmt.Errorf("未找到订阅源: %s", feedID)
	}
	f := feeds[idx]
	if _, err := security.ValidateExternalURL(f.URL, false); err != nil {
		feeds[idx].LastErr = err.Error()
		_ = h.SaveThreatFeeds(feeds)
		return 0, 0, err
	}
	client := security.NewSafeHTTPClient(30*time.Second, false)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.URL, nil)
	if err != nil {
		return 0, 0, err
	}
	req.Header.Set("User-Agent", "OmniPulse-Firewall/1.0")
	resp, err := client.Do(req)
	if err != nil {
		feeds[idx].LastErr = err.Error()
		_ = h.SaveThreatFeeds(feeds)
		return 0, 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		err := fmt.Errorf("HTTP %d", resp.StatusCode)
		feeds[idx].LastErr = err.Error()
		_ = h.SaveThreatFeeds(feeds)
		return 0, 0, err
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		feeds[idx].LastErr = err.Error()
		_ = h.SaveThreatFeeds(feeds)
		return 0, 0, err
	}
	protCIDRs := h.protectedCIDRs()
	valid, skippedProt, _ := parseBulkCIDRText(string(body), func(c string) bool {
		return h.correlator.IsProtected(c, protCIDRs)
	})
	hrs := f.IntervalHours
	if hrs <= 0 {
		hrs = 12
	}
	exp := time.Now().UTC().Add(time.Duration(hrs*2+24) * time.Hour)
	reason := "feed:" + f.ID
	cnt, _, err := h.store.ReplaceFirewallBlacklistByReason(reason, valid, "feed", &exp)
	if err != nil {
		feeds[idx].LastErr = err.Error()
		_ = h.SaveThreatFeeds(feeds)
		return 0, skippedProt, err
	}
	now := time.Now().UTC()
	feeds[idx].LastSyncAt = &now
	feeds[idx].LastCount = cnt
	feeds[idx].LastErr = ""
	_ = h.SaveThreatFeeds(feeds)
	h.PushAllFirewallNodes()
	return cnt, skippedProt, nil
}

func (h *Hub) StartThreatFeedLoop(ctx context.Context) {
	go func() {
		tk := time.NewTicker(30 * time.Minute)
		defer tk.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tk.C:
				feeds := h.LoadThreatFeeds()
				now := time.Now().UTC()
				for _, f := range feeds {
					if !f.Enabled {
						continue
					}
					hrs := f.IntervalHours
					if hrs <= 0 {
						hrs = 12
					}
					if f.LastSyncAt == nil || now.Sub(*f.LastSyncAt) >= time.Duration(hrs)*time.Hour {
						sCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
						_, _, _ = h.SyncThreatFeed(sCtx, f.ID)
						cancel()
					}
				}
			}
		}
	}()
}

func formatBanPolicyYAML(pol protocol.FirewallBanPolicy) string {
	b, _ := yaml.Marshal(pol.Normalized())
	header := strings.Join([]string{
		"# OmniPulse 自动封禁策略 & 自定义日志防扫规则（YAML 配置文件）",
		"# - 支持直接交给 AI 编写或修改后粘贴回此处「校验语法」并「保存下发全网」",
		"# - ban_hours / base_ban_hours / cblock_ban_hours / cross_node_ban_hours: 0 = 永久封禁；custom_jails 中 -1 = 跟随全局 base_ban_hours",
		"# - cblock_enabled 同时开启 IPv4 /24 与 IPv6 /64 分布式同段聚合封禁（自动豁免白名单 / DDNS / 节点 IP 所在段）",
		"# - 自动封禁更新遵循「就长不就短」原则：已永久或更长封禁不会被短规则降级覆盖",
		"# - custom_jails[].source 支持三种日志源：",
		"#     1) 本机文件路径:    /var/log/nginx/access.log",
		"#     2) Docker 容器日志: docker:nginx",
		"#     3) Systemd 服务日志: journal:caddy.service",
		"# - custom_jails[].pattern 使用 Go RE2 正则，必须包含命名捕获组 (?P<ip>[0-9a-fA-F:.]+) 或第 1 个捕获组提取源 IP",
		"# - custom_jails[].nodes 留空或 [\"*\"] 表示全网所有节点生效；也可填节点 ID 或别名",
		"",
	}, "\n")
	return header + string(b)
}

func parseBanPolicyConfigText(format, text string) (protocol.FirewallBanPolicy, error) {
	raw := strings.TrimSpace(text)
	if raw == "" {
		return protocol.FirewallBanPolicy{}, fmt.Errorf("配置内容不能为空")
	}
	fmtLower := strings.ToLower(strings.TrimSpace(format))
	if fmtLower == "" {
		if strings.HasPrefix(raw, "{") {
			fmtLower = "json"
		} else {
			fmtLower = "yaml"
		}
	}
	pol := protocol.DefaultFirewallBanPolicy()
	switch fmtLower {
	case "json":
		dec := json.NewDecoder(strings.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&pol); err != nil {
			return protocol.FirewallBanPolicy{}, fmt.Errorf("JSON 语法或字段名错误: %w", err)
		}
	case "yaml", "yml":
		dec := yaml.NewDecoder(strings.NewReader(raw))
		dec.KnownFields(true)
		if err := dec.Decode(&pol); err != nil {
			return protocol.FirewallBanPolicy{}, fmt.Errorf("YAML 语法或字段名错误: %w", err)
		}
	default:
		return protocol.FirewallBanPolicy{}, fmt.Errorf("不支持的配置格式: %s（仅支持 yaml 或 json）", format)
	}
	pol = pol.Normalized()
	if err := pol.Validate(); err != nil {
		return protocol.FirewallBanPolicy{}, err
	}
	return pol, nil
}

func (s *Server) handleFirewallBanPolicy(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		pol := s.hub.LoadBanPolicy()
		if strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("format")), "yaml") {
			w.Header().Set("Content-Type", "text/yaml; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, formatBanPolicyYAML(pol))
			return
		}
		writeJSON(w, http.StatusOK, pol)
	case http.MethodPut, http.MethodPost:
		var pol protocol.FirewallBanPolicy
		if err := json.NewDecoder(r.Body).Decode(&pol); err != nil {
			http.Error(w, "invalid json: "+err.Error(), http.StatusBadRequest)
			return
		}
		if err := pol.Normalized().Validate(); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := s.hub.SaveBanPolicy(pol); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, s.hub.LoadBanPolicy())
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleFirewallBanPolicyConfig(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		pol := s.hub.LoadBanPolicy()
		prettyJSON, _ := json.MarshalIndent(pol, "", "  ")
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":                true,
			"policy":            pol,
			"yaml":              formatBanPolicyYAML(pol),
			"json":              string(prettyJSON),
			"custom_jail_count": len(pol.CustomJails),
		})
	case http.MethodPost, http.MethodPut:
		r.Body = http.MaxBytesReader(w, r.Body, 2<<20)
		var req struct {
			Format string `json:"format"`
			Text   string `json:"text"`
			DryRun bool   `json:"dry_run"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid request json"})
			return
		}
		pol, err := parseBanPolicyConfigText(req.Format, req.Text)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		if req.DryRun {
			prettyJSON, _ := json.MarshalIndent(pol, "", "  ")
			writeJSON(w, http.StatusOK, map[string]any{
				"ok":                true,
				"dry_run":           true,
				"policy":            pol,
				"yaml":              formatBanPolicyYAML(pol),
				"json":              string(prettyJSON),
				"custom_jail_count": len(pol.CustomJails),
			})
			return
		}
		if err := s.hub.SaveBanPolicy(pol); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		saved := s.hub.LoadBanPolicy()
		prettyJSON, _ := json.MarshalIndent(saved, "", "  ")
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":                true,
			"policy":            saved,
			"yaml":              formatBanPolicyYAML(saved),
			"json":              string(prettyJSON),
			"custom_jail_count": len(saved.CustomJails),
		})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleFirewallBanPolicyTestJail(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 512<<10)
	var req struct {
		Pattern     string `json:"pattern"`
		IgnoreRegex string `json:"ignore_regex"`
		SampleLog   string `json:"sample_log"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid json"})
		return
	}
	ips, lines, err := firewall.TestCustomJailLines(req.Pattern, req.IgnoreRegex, req.SampleLog)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":            true,
		"matched_ips":   ips,
		"matched_lines": lines,
		"match_count":   len(lines),
	})
}

// purgeConflictingBlacklistForCIDRs removes any active firewall_blacklist entries overlapping
// newly whitelisted CIDRs/IPs and syncs the unban cleanly to AccessGuard and connected nodes.
func (s *Server) purgeConflictingBlacklistForCIDRs(cidrs []string) int {
	if s.store == nil || len(cidrs) == 0 {
		return 0
	}
	var allRemoved []string
	var maxVer int64
	seen := make(map[string]bool)
	for _, raw := range cidrs {
		c := strings.TrimSpace(raw)
		if c == "" {
			continue
		}
		removed, ver, err := s.store.RemoveFirewallBlacklistMatching(c)
		if err != nil || len(removed) == 0 {
			continue
		}
		if ver > maxVer {
			maxVer = ver
		}
		for _, r := range removed {
			if !seen[r] {
				seen[r] = true
				allRemoved = append(allRemoved, r)
			}
		}
	}
	if len(allRemoved) == 0 {
		return 0
	}
	if s.guard != nil {
		s.guard.SyncBatchUnbanFromFirewall(allRemoved)
	}
	s.refreshGuardFirewallMemory()
	if s.hub != nil {
		s.hub.BroadcastBlacklistDiff(protocol.BlacklistDiffPayload{
			Version: maxVer,
			Remove:  allRemoved,
		})
	}
	return len(allRemoved)
}

// PurgeExpiredBlacklistNow deletes expired temporary blacklist rows from SQLite and
// refreshes AccessGuard's in-memory firewall mirror + orphan guard bans without forcing
// unnecessary full nftables reloads (kernel nftables sets already honor per-element timeouts).
func (s *Server) PurgeExpiredBlacklistNow() int {
	if s.store == nil {
		return 0
	}
	n, err := s.store.PurgeExpiredFirewallBlacklist()
	if err != nil || n <= 0 {
		return 0
	}
	if purgedOrphans, _ := s.store.PurgeOrphanFirewallGuardBans(); purgedOrphans > 0 && s.guard != nil {
		_ = s.guard.Reload()
	}
	s.refreshGuardFirewallMemory()
	return n
}

func (s *Server) startExpiredBlacklistReaper(ctx context.Context) {
	go func() {
		select {
		case <-ctx.Done():
			return
		case <-time.After(30 * time.Second):
			if n := s.PurgeExpiredBlacklistNow(); n > 0 && s.logger != nil {
				s.logger.Info("purged expired firewall blacklist entries on startup", "count", n)
			}
		}
		tk := time.NewTicker(15 * time.Minute)
		defer tk.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tk.C:
				if n := s.PurgeExpiredBlacklistNow(); n > 0 && s.logger != nil {
					s.logger.Info("purged expired firewall blacklist entries", "count", n)
				}
			}
		}
	}()
}

// handleFirewallIPCheck provides a single-shot diagnostic lookup for any IP/CIDR against
// the Never-Ban Guard, active whitelist/DDNS, cluster blacklist, AccessGuard, and repeat-offender ladder.
func (s *Server) handleFirewallIPCheck(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	raw := strings.TrimSpace(r.URL.Query().Get("ip"))
	if raw == "" {
		http.Error(w, "ip required", http.StatusBadRequest)
		return
	}
	norm, err := security.NormalizeIPOrCIDR(raw)
	if err != nil {
		http.Error(w, "请输入有效的 IPv4 / IPv6 或 CIDR 地址", http.StatusBadRequest)
		return
	}
	pol := s.hub.LoadBanPolicy()
	protected := false
	if s.hub != nil && s.hub.correlator != nil {
		protected = s.hub.correlator.IsProtected(norm, s.allProtectedCIDRs())
	}

	whitelisted := false
	whitelistSource := ""
	if wl, wErr := s.store.ListFirewallWhitelist(""); wErr == nil {
		now := time.Now().UTC()
		candPref, isPref := parseCheckPrefix(norm)
		if isPref {
			for _, wRec := range wl {
				if wRec.ExpiresAt != nil && !wRec.ExpiresAt.After(now) {
					continue
				}
				var candidates []string
				if wRec.EntryType == "ddns" {
					candidates = wRec.ResolvedIPs
				} else {
					candidates = []string{wRec.CIDR}
				}
				for _, c := range candidates {
					if wp, ok := parseCheckPrefix(c); ok && wp.Overlaps(candPref) {
						whitelisted = true
						if wRec.EntryType == "ddns" {
							whitelistSource = fmt.Sprintf("DDNS %s (%s)", wRec.CIDR, c)
						} else if wRec.EntryType == "knock" {
							whitelistSource = fmt.Sprintf("2FA 临时白名单 (%s)", wRec.CIDR)
						} else {
							whitelistSource = wRec.CIDR
						}
						break
					}
				}
				if whitelisted {
					break
				}
			}
		}
	}

	banned := false
	banCIDR := ""
	banReason := ""
	banPermanent := false
	var banExpiresAt *time.Time
	lookupIP := norm
	if idx := strings.IndexByte(lookupIP, '/'); idx > 0 {
		lookupIP = lookupIP[:idx]
	}
	if rec, ok := s.store.LookupFirewallBlacklistForIP(lookupIP); ok && rec != nil {
		banned = true
		banCIDR = rec.CIDR
		banReason = rec.Reason
		banExpiresAt = rec.ExpiresAt
		banPermanent = rec.ExpiresAt == nil
	} else if s.guard != nil {
		if gBanned, gReason := s.guard.InspectIPBan(lookupIP); gBanned {
			banned = true
			banCIDR = lookupIP
			banReason = gReason
		}
	}

	offenseCount, nextHours, nextPerm := 0, pol.BaseBanHours, pol.BaseBanHours <= 0
	if s.hub != nil && s.hub.correlator != nil {
		offenseCount, nextHours, nextPerm = s.hub.correlator.PredictNextBan(lookupIP)
	}

	archived := false
	archiveBanCount := 0
	archiveTotalHits := 0
	archiveLastReason := ""
	var archiveLastBannedAt *time.Time
	var archiveLastRemovedAt *time.Time
	if arch, ok := s.store.LookupFirewallBlacklistArchive(lookupIP); ok && arch != nil {
		archived = true
		archiveBanCount = arch.BanCount
		archiveTotalHits = arch.TotalHits
		archiveLastReason = arch.LastReason
		t := arch.LastBannedAt
		archiveLastBannedAt = &t
		archiveLastRemovedAt = arch.LastRemovedAt
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                      true,
		"ip":                      norm,
		"protected":               protected,
		"whitelisted":             whitelisted,
		"whitelist_source":        whitelistSource,
		"banned":                  banned,
		"ban_cidr":                banCIDR,
		"ban_reason":              banReason,
		"ban_permanent":           banPermanent,
		"ban_expires_at":          banExpiresAt,
		"offense_count":           offenseCount,
		"next_ban_hours":          nextHours,
		"next_ban_permanent":      nextPerm,
		"policy_enabled":          pol.Enabled,
		"archived":                archived,
		"archive_ban_count":       archiveBanCount,
		"archive_total_hits":      archiveTotalHits,
		"archive_last_reason":     archiveLastReason,
		"archive_last_banned_at":  archiveLastBannedAt,
		"archive_last_removed_at": archiveLastRemovedAt,
	})
}

func parseCheckPrefix(raw string) (netip.Prefix, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return netip.Prefix{}, false
	}
	if strings.Contains(s, "/") {
		if p, err := netip.ParsePrefix(s); err == nil {
			return p.Masked(), true
		}
		return netip.Prefix{}, false
	}
	if a, err := netip.ParseAddr(s); err == nil {
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()), true
	}
	return netip.Prefix{}, false
}

func (s *Server) handleFirewallBlacklistBatch(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<20)
	var req struct {
		Mode         string   `json:"mode"`
		Text         string   `json:"text"`
		CIDRs        []string `json:"cidrs"`
		Group        string   `json:"group"`
		Reason       string   `json:"reason"`
		NewReason    string   `json:"new_reason"`
		Query        string   `json:"q"`
		TTLHours     int      `json:"ttl_hours"`
		UpdateExpiry *bool    `json:"update_expiry"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	switch req.Mode {
	case "purge_expired":
		n, err := s.store.PurgeExpiredFirewallBlacklist()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if purgedOrphans, _ := s.store.PurgeOrphanFirewallGuardBans(); purgedOrphans > 0 && s.guard != nil {
			_ = s.guard.Reload()
		}
		s.hub.PushAllFirewallNodes()
		s.refreshGuardFirewallMemory()
		total, ver, _ := s.store.CountFirewallBlacklist(true)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "purged": n, "total": total, "version": ver})
		return
	case "clear_reason":
		rsn := strings.TrimSpace(req.Reason)
		if rsn == "" && strings.TrimSpace(req.Group) == "" {
			http.Error(w, "reason or group required", http.StatusBadRequest)
			return
		}
		n, ver, err := s.store.BatchDeleteFirewallBlacklistByFilterGrouped("", req.Group, rsn)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if purgedOrphans, _ := s.store.PurgeOrphanFirewallGuardBans(); purgedOrphans > 0 && s.guard != nil {
			_ = s.guard.Reload()
		}
		s.hub.PushAllFirewallNodes()
		s.refreshGuardFirewallMemory()
		total, _, _ := s.store.CountFirewallBlacklist(true)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "deleted": n, "total": total, "version": ver})
		return
	case "set_permanent_filter":
		n, ver, err := s.store.BatchUpdateFirewallBlacklistByFilter(req.Query, req.Group, req.Reason, true, nil, "")
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if _, _ = s.store.SyncGuardBansPermanentFromFirewall(); s.guard != nil {
			_ = s.guard.Reload()
		}
		s.hub.PushAllFirewallNodes()
		s.refreshGuardFirewallMemory()
		total, _, _ := s.store.CountFirewallBlacklist(true)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "updated": n, "total": total, "version": ver})
		return
	case "update_filter":
		updExp := req.UpdateExpiry == nil || *req.UpdateExpiry
		var exp *time.Time
		if updExp && req.TTLHours > 0 {
			t := time.Now().UTC().Add(time.Duration(req.TTLHours) * time.Hour)
			exp = &t
		}
		n, ver, err := s.store.BatchUpdateFirewallBlacklistByFilter(req.Query, req.Group, req.Reason, updExp, exp, req.NewReason)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if updExp && exp == nil {
			if _, _ = s.store.SyncGuardBansPermanentFromFirewall(); s.guard != nil {
				_ = s.guard.Reload()
			}
		}
		s.hub.PushAllFirewallNodes()
		s.refreshGuardFirewallMemory()
		total, _, _ := s.store.CountFirewallBlacklist(true)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "updated": n, "total": total, "version": ver})
		return
	case "update_cidrs":
		rawText := req.Text
		if len(req.CIDRs) > 0 {
			rawText += "\n" + strings.Join(req.CIDRs, "\n")
		}
		valid, _, _ := parseBulkCIDRText(rawText, nil)
		updExp := req.UpdateExpiry == nil || *req.UpdateExpiry
		var exp *time.Time
		if updExp && req.TTLHours > 0 {
			t := time.Now().UTC().Add(time.Duration(req.TTLHours) * time.Hour)
			exp = &t
		}
		n, ver, err := s.store.BatchUpdateFirewallBlacklistByCIDRs(valid, updExp, exp, req.NewReason)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if updExp && exp == nil {
			if _, _ = s.store.SyncGuardBansPermanentFromFirewall(); s.guard != nil {
				_ = s.guard.Reload()
			}
		}
		s.hub.PushAllFirewallNodes()
		s.refreshGuardFirewallMemory()
		total, _, _ := s.store.CountFirewallBlacklist(true)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "updated": n, "total": total, "version": ver})
		return
	case "delete_filter":
		n, ver, err := s.store.BatchDeleteFirewallBlacklistByFilterGrouped(req.Query, req.Group, req.Reason)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if purgedOrphans, _ := s.store.PurgeOrphanFirewallGuardBans(); purgedOrphans > 0 && s.guard != nil {
			_ = s.guard.Reload()
		}
		s.hub.PushAllFirewallNodes()
		s.refreshGuardFirewallMemory()
		total, _, _ := s.store.CountFirewallBlacklist(true)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "deleted": n, "total": total, "version": ver})
		return
	case "set_permanent":
		rawText := req.Text
		if len(req.CIDRs) > 0 {
			rawText += "\n" + strings.Join(req.CIDRs, "\n")
		}
		valid, _, _ := parseBulkCIDRText(rawText, nil)
		n, ver, err := s.store.BatchSetFirewallBlacklistPermanent(valid)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if _, _ = s.store.SyncGuardBansPermanentFromFirewall(); s.guard != nil {
			_ = s.guard.Reload()
		}
		s.hub.PushAllFirewallNodes()
		s.refreshGuardFirewallMemory()
		total, _, _ := s.store.CountFirewallBlacklist(true)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "updated": n, "total": total, "version": ver})
		return
	case "delete":
		rawText := req.Text
		if len(req.CIDRs) > 0 {
			rawText += "\n" + strings.Join(req.CIDRs, "\n")
		}
		valid, _, _ := parseBulkCIDRText(rawText, nil)
		n, ver, err := s.store.BatchDeleteFirewallBlacklist(valid)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if s.guard != nil {
			s.guard.SyncBatchUnbanFromFirewall(valid)
		}
		s.hub.PushAllFirewallNodes()
		s.refreshGuardFirewallMemory()
		total, _, _ := s.store.CountFirewallBlacklist(true)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "deleted": n, "total": total, "version": ver})
		return
	default:
		rawText := req.Text
		if len(req.CIDRs) > 0 {
			rawText += "\n" + strings.Join(req.CIDRs, "\n")
		}
		prot := s.hub.protectedCIDRs()
		valid, skippedProt, skippedInv := parseBulkCIDRText(rawText, func(c string) bool {
			return s.hub.correlator.IsProtected(c, prot)
		})
		if len(valid) == 0 {
			http.Error(w, fmt.Sprintf("未解析出有效可封禁 IP/CIDR（跳过保护池 %d 条，格式无效 %d 条）", skippedProt, skippedInv), http.StatusBadRequest)
			return
		}
		var exp *time.Time
		if req.TTLHours > 0 {
			t := time.Now().UTC().Add(time.Duration(req.TTLHours) * time.Hour)
			exp = &t
		}
		reason := strings.TrimSpace(req.Reason)
		if reason == "" {
			reason = "batch_import"
		}
		imported, ver, err := s.store.BatchUpsertFirewallBlacklist(valid, reason, "master", exp)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		s.hub.PushAllFirewallNodes()
		s.refreshGuardFirewallMemory()
		total, _, _ := s.store.CountFirewallBlacklist(true)
		writeJSON(w, http.StatusOK, map[string]any{
			"ok": true, "imported": imported, "skipped_protected": skippedProt,
			"skipped_invalid": skippedInv, "total": total, "version": ver,
		})
	}
}

func (s *Server) handleFirewallBlacklistExport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	group := strings.TrimSpace(r.URL.Query().Get("group"))
	reason := strings.TrimSpace(r.URL.Query().Get("reason"))
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	fname := "omnipulse-blacklist.txt"
	if group == "auto" {
		fname = "omnipulse-blacklist-auto.txt"
	} else if group == "manual" {
		fname = "omnipulse-blacklist-manual.txt"
	}
	w.Header().Set("Content-Disposition", `attachment; filename="`+fname+`"`)
	if q == "" && group == "" && reason == "" {
		items, _, err := s.store.ListFirewallBlacklist(true)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		for _, it := range items {
			_, _ = io.WriteString(w, it.CIDR+"\n")
		}
		return
	}
	for page := 1; page <= 500; page++ {
		items, total, _, err := s.store.QueryFirewallBlacklistGrouped(q, group, reason, page, 500, true)
		if err != nil || len(items) == 0 {
			break
		}
		for _, it := range items {
			_, _ = io.WriteString(w, it.CIDR+"\n")
		}
		if page*500 >= total {
			break
		}
	}
}

func (s *Server) handleFirewallFeeds(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{"items": s.hub.LoadThreatFeeds()})
	case http.MethodPost, http.MethodPut:
		var req struct {
			ID            string `json:"id"`
			Name          string `json:"name"`
			URL           string `json:"url"`
			Enabled       bool   `json:"enabled"`
			IntervalHours int    `json:"interval_hours"`
			SyncNow       bool   `json:"sync_now"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		feeds := s.hub.LoadThreatFeeds()
		id := strings.TrimSpace(req.ID)
		found := -1
		for i := range feeds {
			if feeds[i].ID == id && id != "" {
				found = i
				break
			}
		}
		if found >= 0 {
			if strings.TrimSpace(req.Name) != "" {
				feeds[found].Name = strings.TrimSpace(req.Name)
			}
			if strings.TrimSpace(req.URL) != "" {
				if _, err := security.ValidateExternalURL(req.URL, false); err != nil {
					http.Error(w, "无效订阅地址: "+err.Error(), http.StatusBadRequest)
					return
				}
				feeds[found].URL = strings.TrimSpace(req.URL)
			}
			feeds[found].Enabled = req.Enabled
			if req.IntervalHours > 0 {
				feeds[found].IntervalHours = req.IntervalHours
			}
			id = feeds[found].ID
		} else {
			if strings.TrimSpace(req.URL) == "" {
				http.Error(w, "订阅 URL 不能为空", http.StatusBadRequest)
				return
			}
			if _, err := security.ValidateExternalURL(req.URL, false); err != nil {
				http.Error(w, "无效订阅地址: "+err.Error(), http.StatusBadRequest)
				return
			}
			if id == "" {
				id = fmt.Sprintf("custom_%d", time.Now().Unix())
			}
			name := strings.TrimSpace(req.Name)
			if name == "" {
				name = id
			}
			hrs := req.IntervalHours
			if hrs <= 0 {
				hrs = 12
			}
			feeds = append(feeds, ThreatFeedConfig{
				ID: id, Name: name, URL: strings.TrimSpace(req.URL), Enabled: req.Enabled, IntervalHours: hrs,
			})
		}
		if err := s.hub.SaveThreatFeeds(feeds); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if !req.Enabled {
			_, _, _ = s.store.DeleteFirewallBlacklistByReason("feed:" + id)
			s.hub.PushAllFirewallNodes()
		s.refreshGuardFirewallMemory()
		} else if req.SyncNow {
			cnt, skipped, err := s.hub.SyncThreatFeed(r.Context(), id)
			if err != nil {
				writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": err.Error(), "items": s.hub.LoadThreatFeeds()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "synced": cnt, "skipped_protected": skipped, "items": s.hub.LoadThreatFeeds()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "items": s.hub.LoadThreatFeeds()})
	case http.MethodDelete:
		id := strings.TrimSpace(r.URL.Query().Get("id"))
		if id == "" {
			http.Error(w, "id required", http.StatusBadRequest)
			return
		}
		feeds := s.hub.LoadThreatFeeds()
		kept := make([]ThreatFeedConfig, 0, len(feeds))
		for _, f := range feeds {
			if f.ID == id && !f.Builtin {
				continue
			}
			if f.ID == id && f.Builtin {
				f.Enabled = false
				f.LastCount = 0
			}
			kept = append(kept, f)
		}
		_ = s.hub.SaveThreatFeeds(kept)
		_, _, _ = s.store.DeleteFirewallBlacklistByReason("feed:" + id)
		s.hub.PushAllFirewallNodes()
		s.refreshGuardFirewallMemory()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "items": kept})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleFirewallFeedsSync(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	id := strings.TrimSpace(req.ID)
	if id != "" {
		cnt, skipped, err := s.hub.SyncThreatFeed(r.Context(), id)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "synced": cnt, "skipped_protected": skipped, "items": s.hub.LoadThreatFeeds()})
		return
	}
	total := 0
	for _, f := range s.hub.LoadThreatFeeds() {
		if f.Enabled {
			if cnt, _, err := s.hub.SyncThreatFeed(r.Context(), f.ID); err == nil {
				total += cnt
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "synced": total, "items": s.hub.LoadThreatFeeds()})
}
