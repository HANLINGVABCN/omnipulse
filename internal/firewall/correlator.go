package firewall

import (
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/config"
	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
	"github.com/HANLINGVABCN/omnipulse/internal/storage"
)

type roamSighting struct {
	nodeID string
	at     time.Time
}

// Correlator is Master's global threat intelligence engine.
// It enforces the Never-Ban Guard, detects single-node bursts, honeypot hits,
// cross-node roaming scans, /24 distributed botnets, and escalating repeat-offender bans.
type Correlator struct {
	store           *storage.Store
	cfg             config.FirewallConfig
	tenantID        string
	mu              sync.Mutex
	policy          protocol.FirewallBanPolicy
	roam            map[string][]roamSighting
	cblockSightings map[string]map[string]time.Time
	cblockLastBan   map[string]time.Time
	nodeHighRate    map[string][]time.Time
	nodeWatchRate   map[string][]time.Time
}

func NewCorrelator(store *storage.Store, cfg config.FirewallConfig) *Correlator {
	pol := protocol.DefaultFirewallBanPolicy()
	if cfg.DefaultBanHours > 0 {
		pol.BaseBanHours = cfg.DefaultBanHours
	}
	if cfg.CrossNodeWindowMin > 0 {
		pol.CrossNodeWindowMin = cfg.CrossNodeWindowMin
	}
	if cfg.CrossNodeMinNodes > 0 {
		pol.CrossNodeMinNodes = cfg.CrossNodeMinNodes
	}
	if cfg.CBlockAutoBanThreshold > 0 {
		pol.CBlockEnabled = true
		pol.CBlockUniqueIPs = cfg.CBlockAutoBanThreshold
	}
	return &Correlator{
		store:           store,
		cfg:             cfg,
		tenantID:        "default",
		policy:          pol.Normalized(),
		roam:            make(map[string][]roamSighting),
		cblockSightings: make(map[string]map[string]time.Time),
		cblockLastBan:   make(map[string]time.Time),
		nodeHighRate:    make(map[string][]time.Time),
		nodeWatchRate:   make(map[string][]time.Time),
	}
}

func (c *Correlator) SetTenantID(tenantID string) {
	c.mu.Lock()
	if strings.TrimSpace(tenantID) != "" {
		c.tenantID = strings.TrimSpace(tenantID)
	}
	c.mu.Unlock()
}

func (c *Correlator) SetPolicy(pol protocol.FirewallBanPolicy) {
	c.mu.Lock()
	c.policy = pol.Normalized()
	c.mu.Unlock()
}

func (c *Correlator) Policy() protocol.FirewallBanPolicy {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.policy
}

// IsProtected checks the Never-Ban Guard: private/loopback/mesh CIDRs, Master/node IPs,
// and all active firewall whitelist entries (static CIDRs, resolved DDNS IPs, and non-expired
// 2FA knock entries) can NEVER be auto-banned (nor any /24 or /64 overlapping them).
func (c *Correlator) IsProtected(cidr string, extraProtected []string) bool {
	candAddr, addrErr := netip.ParseAddr(strings.TrimSpace(cidr))
	var candPref netip.Prefix
	if addrErr == nil {
		candAddr = candAddr.Unmap()
		if candAddr.IsLoopback() || candAddr.IsPrivate() || candAddr.IsLinkLocalUnicast() || candAddr.IsMulticast() || candAddr.IsUnspecified() {
			return true
		}
		candPref = netip.PrefixFrom(candAddr, candAddr.BitLen())
	} else {
		p, err := netip.ParsePrefix(strings.TrimSpace(cidr))
		if err != nil {
			return true
		}
		candPref = p.Masked()
		a := candPref.Addr().Unmap()
		if a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsMulticast() || a.IsUnspecified() {
			return true
		}
	}

	checkAgainst := func(raw string) bool {
		s := strings.TrimSpace(raw)
		if s == "" {
			return false
		}
		if strings.Contains(s, "/") {
			if p, err := netip.ParsePrefix(s); err == nil {
				return p.Overlaps(candPref)
			}
			return false
		}
		if a, err := netip.ParseAddr(s); err == nil {
			return candPref.Contains(a.Unmap())
		}
		return false
	}

	for _, p := range c.cfg.ProtectedCIDRs {
		if checkAgainst(p) {
			return true
		}
	}
	for _, p := range extraProtected {
		if checkAgainst(p) {
			return true
		}
	}
	if wl, err := c.store.ListFirewallWhitelist(""); err == nil {
		for _, expanded := range storage.ExpandWhitelistCIDRs(wl, time.Now().UTC()) {
			if checkAgainst(expanded) {
				return true
			}
		}
	}
	c.mu.Lock()
	tenantID := c.tenantID
	c.mu.Unlock()
	if tenantID == "" {
		tenantID = "default"
	}
	if nodes, err := c.store.ListNodes(tenantID, ""); err == nil {
		for _, n := range nodes {
			if checkAgainst(n.PublicIPv4) || checkAgainst(n.PublicIPv6) {
				return true
			}
			for _, ip := range n.DetectedIPs {
				if checkAgainst(ip) {
					return true
				}
			}
		}
	}
	return false
}

// PredictNextBan returns the current offense count and what duration/permanence
// the next single-IP ban under the current policy would apply.
func (c *Correlator) PredictNextBan(ip string) (offenseCount int, nextHours int, nextPermanent bool) {
	pol := c.Policy()
	offenseCount = c.store.GetBlacklistOffenseCount(strings.TrimSpace(ip))
	offenseNum := offenseCount + 1
	banHours := pol.BaseBanHours
	permanent := banHours <= 0
	if pol.RepeatBanEnabled {
		if pol.RepeatPermAt > 0 && offenseNum >= pol.RepeatPermAt {
			permanent = true
		} else if offenseNum >= 2 {
			if pol.RepeatSecondHours <= 0 {
				permanent = true
			} else if pol.RepeatSecondHours > banHours {
				banHours = pol.RepeatSecondHours
			}
		}
	}
	if permanent {
		return offenseCount, 0, true
	}
	return offenseCount, banHours, false
}

func subnetAggregationPrefix(rawIP string) (cidr string, label string, ok bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(rawIP))
	if err != nil {
		return "", "", false
	}
	addr = addr.Unmap()
	if addr.Is4() {
		return netip.PrefixFrom(addr, 24).Masked().String(), "/24", true
	}
	if addr.Is6() {
		return netip.PrefixFrom(addr, 64).Masked().String(), "/64", true
	}
	return "", "", false
}

func isHighSeverityThreat(ev protocol.ThreatEventPayload, pol protocol.FirewallBanPolicy) bool {
	switch ev.Category {
	case "honeypot_hit", "ssh_brute", "custom_jail", "web_probe", "strict_drop":
		return true
	case "port_scan":
		return ev.Count >= pol.PortScanDistinctPorts || ev.Hits >= pol.PortScanSinglePortHits
	default:
		return false
	}
}

// ProcessThreatEvent evaluates an incoming agent threat report, persists it, and if warranted
// creates a single-IP or /24 C-block global ban with repeat-offender escalation.
func (c *Correlator) ProcessThreatEvent(ev protocol.ThreatEventPayload, extraProtected []string) (*protocol.BlacklistDiffPayload, string) {
	if ev.OccurredAt.IsZero() {
		ev.OccurredAt = time.Now().UTC()
	}
	if c.IsProtected(ev.SourceIP, extraProtected) {
		_ = c.store.SaveFirewallEvent(storage.FirewallEventRecord{
			NodeID:      ev.NodeID,
			SourceIP:    ev.SourceIP,
			Category:    ev.Category,
			Detail:      ev.Detail,
			ActionTaken: "ignored_protected",
			OccurredAt:  ev.OccurredAt,
		})
		return nil, "ignored_protected"
	}

	c.mu.Lock()
	pol := c.policy
	now := time.Now().UTC()
	rateCut := now.Add(-60 * time.Second)
	highSev := isHighSeverityThreat(ev, pol)
	rateMap := c.nodeWatchRate
	rateCap := 60
	if highSev {
		rateMap = c.nodeHighRate
		rateCap = 120
	}
	var recent []time.Time
	for _, t := range rateMap[ev.NodeID] {
		if t.After(rateCut) {
			recent = append(recent, t)
		}
	}
	if len(recent) >= rateCap {
		rateMap[ev.NodeID] = recent
		c.mu.Unlock()
		return nil, "rate_limited"
	}
	rateMap[ev.NodeID] = append(recent, now)

	// Cross-node roaming check
	roamCut := ev.OccurredAt.Add(-time.Duration(pol.CrossNodeWindowMin) * time.Minute)
	if len(c.roam) > 4096 {
		for k, list := range c.roam {
			if len(list) == 0 || list[len(list)-1].at.Before(roamCut) {
				delete(c.roam, k)
			}
		}
	}
	var kept []roamSighting
	distinct := map[string]bool{ev.NodeID: true}
	for _, s := range c.roam[ev.SourceIP] {
		if s.at.After(roamCut) {
			kept = append(kept, s)
			distinct[s.nodeID] = true
		}
	}
	kept = append(kept, roamSighting{nodeID: ev.NodeID, at: ev.OccurredAt})
	c.roam[ev.SourceIP] = kept
	isRoaming := pol.CrossNodeEnabled && len(distinct) >= pol.CrossNodeMinNodes

	// Dual-stack distributed subnet sighting tracker (IPv4 /24 & IPv6 /64)
	cblockCandidate := ""
	cblockLabel := "/24"
	cblockCount := 0
	if pol.Enabled && pol.CBlockEnabled {
		if prefStr, pLabel, ok := subnetAggregationPrefix(ev.SourceIP); ok {
			addr, _ := netip.ParseAddr(strings.TrimSpace(ev.SourceIP))
			normIP := addr.Unmap().String()
			cbCut := now.Add(-time.Duration(pol.CBlockWindowMin) * time.Minute)
			if len(c.cblockSightings) > 2048 {
				for k, m := range c.cblockSightings {
					for ipk, ts := range m {
						if ts.Before(cbCut) {
							delete(m, ipk)
						}
					}
					if len(m) == 0 {
						delete(c.cblockSightings, k)
					}
				}
			}
			if len(c.cblockLastBan) > 2048 {
				lastCut := now.Add(-30 * time.Minute)
				for k, ts := range c.cblockLastBan {
					if ts.Before(lastCut) {
						delete(c.cblockLastBan, k)
					}
				}
			}
			if c.cblockSightings[prefStr] == nil {
				c.cblockSightings[prefStr] = make(map[string]time.Time)
			}
			for ipk, ts := range c.cblockSightings[prefStr] {
				if ts.Before(cbCut) {
					delete(c.cblockSightings[prefStr], ipk)
				}
			}
			c.cblockSightings[prefStr][normIP] = now
			if len(c.cblockSightings[prefStr]) >= pol.CBlockUniqueIPs {
				if last, ok := c.cblockLastBan[prefStr]; !ok || now.Sub(last) >= 10*time.Minute {
					cblockCandidate = prefStr
					cblockLabel = pLabel
					cblockCount = len(c.cblockSightings[prefStr])
				}
			}
		}
	}
	c.mu.Unlock()

	shouldBan := false
	reason := ev.Category
	if pol.Enabled {
		switch {
		case isRoaming:
			shouldBan = true
			reason = "cross_node"
		case ev.Category == "honeypot_hit" && pol.HoneypotEnabled && ev.Count >= pol.HoneypotHits:
			shouldBan = true
		case ev.Category == "strict_drop" && pol.StrictDropBanEnabled && ev.Count >= pol.StrictDropThreshold:
			shouldBan = true
		case ev.Category == "ssh_brute" && pol.SSHBruteEnabled && ev.Count >= pol.SSHBruteThreshold:
			shouldBan = true
		case ev.Category == "port_scan" && pol.PortScanEnabled &&
			(ev.Count >= pol.PortScanDistinctPorts || ev.Hits >= pol.PortScanSinglePortHits):
			shouldBan = true
		case ev.Category == "web_probe" && pol.WebProbeEnabled && ev.Count >= pol.WebProbeThreshold:
			shouldBan = true
		case ev.Category == "custom_jail":
			shouldBan = true
			if jn := strings.TrimSpace(ev.JailName); jn != "" {
				reason = "jail:" + jn
			} else {
				reason = "custom_jail"
			}
		}
	}

	// Evaluate C-block /24 ban (only if the /24 does NOT overlap any protected/whitelist/node IP)
	cblockTriggered := false
	if cblockCandidate != "" && !c.IsProtected(cblockCandidate, extraProtected) {
		cblockTriggered = true
		c.mu.Lock()
		c.cblockLastBan[cblockCandidate] = now
		c.mu.Unlock()
	}

	if !shouldBan && !cblockTriggered {
		_ = c.store.SaveFirewallEvent(storage.FirewallEventRecord{
			NodeID:      ev.NodeID,
			SourceIP:    ev.SourceIP,
			Category:    ev.Category,
			Detail:      ev.Detail,
			ActionTaken: "recorded_watching",
			OccurredAt:  ev.OccurredAt,
		})
		return nil, "recorded_watching"
	}

	var adds []protocol.BlacklistEntry
	var removes []string
	var ver int64
	action := ""

	if cblockTriggered {
		var cbExp *time.Time
		if pol.CBlockBanHours > 0 {
			t := now.Add(time.Duration(pol.CBlockBanHours) * time.Hour)
			cbExp = &t
		}
		removed, _ := c.store.DeleteFirewallBlacklistCoveredBy(cblockCandidate)
		removes = append(removes, removed...)
		v, effExp, err := c.store.UpsertFirewallBlacklistNoDowngrade(cblockCandidate, "cblock_auto", ev.NodeID, cbExp)
		if err == nil {
			ver = v
			var cbTTL int64
			if effExp != nil {
				cbTTL = int64(time.Until(*effExp).Seconds())
				if cbTTL < 1 {
					cbTTL = 1
				}
			}
			adds = append(adds, protocol.BlacklistEntry{
				CIDR:      cblockCandidate,
				TTLSec:    cbTTL,
				ExpiresAt: effExp,
				Reason:    "cblock_auto",
			})
			if effExp == nil {
				action = "global_ban_cblock_permanent"
			} else {
				action = fmt.Sprintf("global_ban_cblock_%dh", pol.CBlockBanHours)
			}
			_ = c.store.SaveFirewallEvent(storage.FirewallEventRecord{
				NodeID:      ev.NodeID,
				SourceIP:    cblockCandidate,
				Category:    "cblock_auto",
				Detail:      fmt.Sprintf("同 %s 段 %d 分钟内出现 %d 个异常 IP（触发源 %s），自动聚合封禁整段", cblockLabel, pol.CBlockWindowMin, cblockCount, ev.SourceIP),
				ActionTaken: action,
				OccurredAt:  ev.OccurredAt,
			})
		}
		if !shouldBan {
			_ = c.store.SaveFirewallEvent(storage.FirewallEventRecord{
				NodeID:      ev.NodeID,
				SourceIP:    ev.SourceIP,
				Category:    ev.Category,
				Detail:      ev.Detail,
				ActionTaken: action,
				OccurredAt:  ev.OccurredAt,
			})
		}
	}

	// If single IP also warrants a ban AND isn't already covered by the subnet we just banned, ban it with repeat escalation (never downgrading existing longer/permanent bans)!
	if shouldBan && !cblockTriggered {
		offenseNum := c.store.GetBlacklistOffenseCount(ev.SourceIP) + 1
		banHours := pol.BaseBanHours
		permanent := banHours <= 0
		if ev.Category == "custom_jail" && ev.BanHours != nil && *ev.BanHours >= 0 {
			banHours = *ev.BanHours
			permanent = banHours == 0
		}
		if isRoaming {
			if pol.CrossNodeBanHours <= 0 {
				permanent = true
			} else if pol.CrossNodeBanHours > banHours {
				banHours = pol.CrossNodeBanHours
			}
		}
		if pol.RepeatBanEnabled {
			if pol.RepeatPermAt > 0 && offenseNum >= pol.RepeatPermAt {
				permanent = true
			} else if offenseNum >= 2 {
				if pol.RepeatSecondHours <= 0 {
					permanent = true
				} else if pol.RepeatSecondHours > banHours {
					banHours = pol.RepeatSecondHours
				}
			}
		}
		var reqExp *time.Time
		if !permanent {
			t := now.Add(time.Duration(banHours) * time.Hour)
			reqExp = &t
		}
		v, effExp, err := c.store.UpsertFirewallBlacklistNoDowngrade(ev.SourceIP, reason, ev.NodeID, reqExp)
		if err != nil {
			return nil, "error"
		}
		ver = v
		var ttl int64
		if effExp == nil {
			action = "global_ban_permanent"
		} else {
			ttl = int64(time.Until(*effExp).Seconds())
			if ttl < 1 {
				ttl = 1
			}
			effHours := int(time.Until(*effExp).Hours() + 0.5)
			if effHours < banHours {
				effHours = banHours
			}
			if offenseNum >= 2 && pol.RepeatBanEnabled {
				action = fmt.Sprintf("global_ban_%dh_r%d", effHours, offenseNum)
			} else {
				action = fmt.Sprintf("global_ban_%dh", effHours)
			}
		}
		adds = append(adds, protocol.BlacklistEntry{
			CIDR:      ev.SourceIP,
			TTLSec:    ttl,
			ExpiresAt: effExp,
			Reason:    reason,
		})
		_ = c.store.SaveFirewallEvent(storage.FirewallEventRecord{
			NodeID:      ev.NodeID,
			SourceIP:    ev.SourceIP,
			Category:    ev.Category,
			Detail:      ev.Detail,
			ActionTaken: action,
			OccurredAt:  ev.OccurredAt,
		})
	} else if shouldBan && cblockTriggered {
		_ = c.store.SaveFirewallEvent(storage.FirewallEventRecord{
			NodeID:      ev.NodeID,
			SourceIP:    ev.SourceIP,
			Category:    ev.Category,
			Detail:      ev.Detail,
			ActionTaken: action,
			OccurredAt:  ev.OccurredAt,
		})
	}

	if len(adds) == 0 {
		return nil, "error"
	}
	return &protocol.BlacklistDiffPayload{
		Version: ver,
		Add:     adds,
		Remove:  removes,
	}, action
}
