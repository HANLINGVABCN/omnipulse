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
	mu              sync.Mutex
	policy          protocol.FirewallBanPolicy
	roam            map[string][]roamSighting
	cblockSightings map[string]map[string]time.Time
	cblockLastBan   map[string]time.Time
	nodeEventRate   map[string][]time.Time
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
		policy:          pol.Normalized(),
		roam:            make(map[string][]roamSighting),
		cblockSightings: make(map[string]map[string]time.Time),
		cblockLastBan:   make(map[string]time.Time),
		nodeEventRate:   make(map[string][]time.Time),
	}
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
// and user-marked is_protected=1 whitelist entries can NEVER be banned (nor any /24 overlapping them).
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
		a := candPref.Addr()
		if a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() {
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
		for _, w := range wl {
			if w.IsProtected && checkAgainst(w.CIDR) {
				return true
			}
		}
	}
	if nodes, err := c.store.ListNodes("default", ""); err == nil {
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
	var recent []time.Time
	for _, t := range c.nodeEventRate[ev.NodeID] {
		if t.After(rateCut) {
			recent = append(recent, t)
		}
	}
	if len(recent) >= 60 {
		c.nodeEventRate[ev.NodeID] = recent
		c.mu.Unlock()
		return nil, "rate_limited"
	}
	c.nodeEventRate[ev.NodeID] = append(recent, now)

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

	// Distributed /24 C-block sighting tracker (tracks both watching & banned unique IPs)
	cblockCandidate := ""
	cblockCount := 0
	if pol.Enabled && pol.CBlockEnabled {
		if addr, err := netip.ParseAddr(strings.TrimSpace(ev.SourceIP)); err == nil && addr.Unmap().Is4() {
			pref24 := netip.PrefixFrom(addr.Unmap(), 24).Masked().String()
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
			if c.cblockSightings[pref24] == nil {
				c.cblockSightings[pref24] = make(map[string]time.Time)
			}
			for ipk, ts := range c.cblockSightings[pref24] {
				if ts.Before(cbCut) {
					delete(c.cblockSightings[pref24], ipk)
				}
			}
			c.cblockSightings[pref24][addr.Unmap().String()] = now
			if len(c.cblockSightings[pref24]) >= pol.CBlockUniqueIPs {
				if last, ok := c.cblockLastBan[pref24]; !ok || now.Sub(last) >= 10*time.Minute {
					cblockCandidate = pref24
					cblockCount = len(c.cblockSightings[pref24])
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
		var cbTTL int64
		if pol.CBlockBanHours > 0 {
			t := now.Add(time.Duration(pol.CBlockBanHours) * time.Hour)
			cbExp = &t
			cbTTL = int64(time.Until(t).Seconds())
		}
		removed, _ := c.store.DeleteFirewallBlacklistCoveredBy(cblockCandidate)
		removes = append(removes, removed...)
		v, err := c.store.UpsertFirewallBlacklist(cblockCandidate, "cblock_auto", ev.NodeID, cbExp)
		if err == nil {
			ver = v
			adds = append(adds, protocol.BlacklistEntry{
				CIDR:      cblockCandidate,
				TTLSec:    cbTTL,
				ExpiresAt: cbExp,
				Reason:    "cblock_auto",
			})
			if cbExp == nil {
				action = "global_ban_cblock_permanent"
			} else {
				action = fmt.Sprintf("global_ban_cblock_%dh", pol.CBlockBanHours)
			}
			_ = c.store.SaveFirewallEvent(storage.FirewallEventRecord{
				NodeID:      ev.NodeID,
				SourceIP:    cblockCandidate,
				Category:    "cblock_auto",
				Detail:      fmt.Sprintf("同 /24 段 %d 分钟内出现 %d 个异常 IP（触发源 %s），自动聚合封禁整段", pol.CBlockWindowMin, cblockCount, ev.SourceIP),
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

	// If single IP also warrants a ban AND isn't already covered by the /24 we just banned, ban it with repeat escalation!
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
		var exp *time.Time
		var ttl int64
		if permanent {
			action = "global_ban_permanent"
		} else {
			t := now.Add(time.Duration(banHours) * time.Hour)
			exp = &t
			ttl = int64(time.Until(t).Seconds())
			if offenseNum >= 2 && pol.RepeatBanEnabled {
				action = fmt.Sprintf("global_ban_%dh_r%d", banHours, offenseNum)
			} else {
				action = fmt.Sprintf("global_ban_%dh", banHours)
			}
		}
		v, err := c.store.UpsertFirewallBlacklist(ev.SourceIP, reason, ev.NodeID, exp)
		if err != nil {
			return nil, "error"
		}
		ver = v
		adds = append(adds, protocol.BlacklistEntry{
			CIDR:      ev.SourceIP,
			TTLSec:    ttl,
			ExpiresAt: exp,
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
