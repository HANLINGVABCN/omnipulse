package firewall

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
)

// AgentController coordinates local firewall application, preflight validation (nft -c),
// incremental blacklist updates, and mandatory Dead Man Switch rollback protection.
type AgentController struct {
	driver Driver
	logger *slog.Logger

	mu               sync.Mutex
	takeoverEnabled  bool
	strictWhitelist  bool
	state            string // inactive | pending_confirm | active | rolled_back
	appliedRevision  int64
	pendingRevision  int64
	confirmDeadline  *time.Time
	blacklistVersion int64
	blacklistCount   int
	lastErr          string
	timer            *time.Timer
	currentSpec      *protocol.FirewallAgentConfig
	stateFile        string
	appliedHash      string
	onRollback       func()
	blockedPkts      uint64
	blockedPktsAt    time.Time
	blockedPktsTTL   time.Duration
	hashTimer        *time.Timer
	hashPersistDelay time.Duration
}

type tableChecker interface {
	HasMeshGuardTable(ctx context.Context) bool
}

type persistedFirewallState struct {
	Hash             string `json:"hash"`
	BlacklistVersion int64  `json:"blacklist_version"`
	Revision         int64  `json:"revision"`
}

func (c *AgentController) SetStateFile(path string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.stateFile = path
	if path == "" {
		return
	}
	if raw, err := os.ReadFile(path); err == nil {
		var ps persistedFirewallState
		if json.Unmarshal(raw, &ps) == nil && ps.Hash != "" {
			c.appliedHash = ps.Hash
			c.blacklistVersion = ps.BlacklistVersion
			c.appliedRevision = ps.Revision
		}
	}
}

func (c *AgentController) saveAppliedHashLocked(hash string, blVer, rev int64) {
	c.stopHashTimerLocked()
	c.appliedHash = hash
	if c.stateFile == "" {
		return
	}
	if hash == "" {
		_ = os.Remove(c.stateFile)
		return
	}
	_ = os.MkdirAll(filepath.Dir(c.stateFile), 0755)
	raw, _ := json.Marshal(persistedFirewallState{Hash: hash, BlacklistVersion: blVer, Revision: rev})
	_ = os.WriteFile(c.stateFile, raw, 0600)
}

func (c *AgentController) stopHashTimerLocked() {
	if c.hashTimer != nil {
		c.hashTimer.Stop()
		c.hashTimer = nil
	}
}

// scheduleStatePersistLocked defers the expensive 30k-entry ComputeFirewallSpecHash + disk write
// after incremental blacklist diffs so burstable low-CPU VMs don't sort & SHA256 megabytes on every ban.
func (c *AgentController) scheduleStatePersistLocked() {
	if c.stateFile == "" || c.currentSpec == nil {
		return
	}
	if c.hashTimer != nil {
		return // already scheduled; latest currentSpec will be persisted when timer fires
	}
	delay := c.hashPersistDelay
	if delay <= 0 {
		delay = 45 * time.Second
	}
	c.hashTimer = time.AfterFunc(delay, func() {
		c.mu.Lock()
		c.hashTimer = nil
		if c.currentSpec == nil || !c.takeoverEnabled || c.stateFile == "" {
			c.mu.Unlock()
			return
		}
		specCopy := *c.currentSpec
		specCopy.Blacklist = append([]protocol.BlacklistEntry(nil), c.currentSpec.Blacklist...)
		blVer := c.blacklistVersion
		rev := c.appliedRevision
		stateFile := c.stateFile
		c.mu.Unlock()

		hash := ComputeFirewallSpecHash(specCopy)
		c.mu.Lock()
		defer c.mu.Unlock()
		if !c.takeoverEnabled || c.stateFile != stateFile || c.blacklistVersion != blVer {
			return
		}
		c.appliedHash = hash
		_ = os.MkdirAll(filepath.Dir(stateFile), 0755)
		raw, _ := json.Marshal(persistedFirewallState{Hash: hash, BlacklistVersion: blVer, Revision: rev})
		_ = os.WriteFile(stateFile, raw, 0600)
	})
}

func ComputeFirewallSpecHash(spec protocol.FirewallAgentConfig) string {
	meshIPs := append([]string(nil), spec.MeshNodeIPs...)
	sort.Strings(meshIPs)
	wl := append([]string(nil), spec.UserWhitelist...)
	sort.Strings(wl)
	pub := append([]protocol.FirewallPortRule(nil), spec.PublicPorts...)
	sort.Slice(pub, func(i, j int) bool {
		if pub[i].Port != pub[j].Port { return pub[i].Port < pub[j].Port }
		if pub[i].PortEnd != pub[j].PortEnd { return pub[i].PortEnd < pub[j].PortEnd }
		if pub[i].Proto != pub[j].Proto { return pub[i].Proto < pub[j].Proto }
		if pub[i].IPFamily != pub[j].IPFamily { return pub[i].IPFamily < pub[j].IPFamily }
		if pub[i].Action != pub[j].Action { return pub[i].Action < pub[j].Action }
		return pub[i].AllowIPs < pub[j].AllowIPs
	})
	exempt := append([]protocol.FirewallPortRule(nil), spec.StrictExemptPorts...)
	sort.Slice(exempt, func(i, j int) bool {
		if exempt[i].Port != exempt[j].Port { return exempt[i].Port < exempt[j].Port }
		if exempt[i].PortEnd != exempt[j].PortEnd { return exempt[i].PortEnd < exempt[j].PortEnd }
		if exempt[i].Proto != exempt[j].Proto { return exempt[i].Proto < exempt[j].Proto }
		return exempt[i].IPFamily < exempt[j].IPFamily
	})
	blKeys := make([]string, 0, len(spec.Blacklist))
	for _, b := range spec.Blacklist {
		kind := "p"
		if b.TTLSec > 0 || b.ExpiresAt != nil {
			kind = "t"
		}
		blKeys = append(blKeys, b.CIDR+"|"+kind)
	}
	sort.Strings(blKeys)
	blob, _ := json.Marshal(map[string]any{
		"takeover": spec.TakeoverEnabled,
		"strict":   spec.StrictWhitelist,
		"if":       spec.MeshInterface,
		"mesh":     meshIPs,
		"wl":       wl,
		"pub":      pub,
		"exempt":   exempt,
		"bl_ver":   spec.BlacklistVersion,
		"bl":       blKeys,
	})
	sum := sha256.Sum256(blob)
	return hex.EncodeToString(sum[:])
}

func NewAgentController(driver Driver, logger *slog.Logger) *AgentController {
	if driver == nil {
		driver = NewNftCLIDriver()
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &AgentController{
		driver:           driver,
		logger:           logger,
		state:            "inactive",
		blockedPktsTTL:   60 * time.Second,
		hashPersistDelay: 45 * time.Second,
	}
}

func (c *AgentController) SetOnRollback(fn func()) {
	c.mu.Lock()
	c.onRollback = fn
	c.mu.Unlock()
}

// Preflight runs nft -c -f - dry-run validation against the rendered ruleset without modifying kernel tables.
func (c *AgentController) Preflight(ctx context.Context, spec protocol.FirewallAgentConfig) (string, error) {
	script := RenderNftRuleset(spec)
	if err := c.driver.CheckRuleset(ctx, spec); err != nil {
		return script, err
	}
	return script, nil
}

// Apply applies a full firewall specification. When spec.RequireConfirm is true,
// it arms a watchdog timer that automatically calls driver.Destroy() if Commit(revision)
// is not received within ConfirmTimeoutSec (default 60s).
func cloneFirewallSpec(spec protocol.FirewallAgentConfig) *protocol.FirewallAgentConfig {
	cp := spec
	cp.MeshNodeIPs = append([]string(nil), spec.MeshNodeIPs...)
	cp.UserWhitelist = append([]string(nil), spec.UserWhitelist...)
	cp.PublicPorts = append([]protocol.FirewallPortRule(nil), spec.PublicPorts...)
	cp.StrictExemptPorts = append([]protocol.FirewallPortRule(nil), spec.StrictExemptPorts...)
	cp.Blacklist = append([]protocol.BlacklistEntry(nil), spec.Blacklist...)
	return &cp
}

func (c *AgentController) Apply(ctx context.Context, spec protocol.FirewallAgentConfig) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.stopTimerLocked()

	if !spec.TakeoverEnabled {
		if err := c.driver.Destroy(ctx); err != nil {
			c.lastErr = err.Error()
			return err
		}
		c.takeoverEnabled = false
		c.strictWhitelist = false
		c.state = "inactive"
		c.appliedRevision = spec.Revision
		c.pendingRevision = 0
		c.confirmDeadline = nil
		c.blacklistCount = 0
		c.lastErr = ""
		c.currentSpec = nil
		c.blockedPkts = 0
		c.blockedPktsAt = time.Time{}
		c.saveAppliedHashLocked("", 0, spec.Revision)
		return nil
	}

	newHash := ComputeFirewallSpecHash(spec)
	if !spec.RequireConfirm && c.appliedHash != "" && c.appliedHash == newHash {
		tableIntact := true
		if tc, ok := c.driver.(tableChecker); ok {
			tableIntact = tc.HasMeshGuardTable(ctx)
		}
		if tableIntact {
			c.currentSpec = cloneFirewallSpec(spec)
			c.takeoverEnabled = true
			c.strictWhitelist = spec.StrictWhitelist
			c.appliedRevision = spec.Revision
			c.blacklistVersion = spec.BlacklistVersion
			c.blacklistCount = len(spec.Blacklist)
			c.state = "active"
			c.pendingRevision = 0
			c.confirmDeadline = nil
			c.lastErr = ""
			c.logger.Info("firewall ruleset unchanged in kernel, skipped redundant nft reload", "revision", spec.Revision, "blacklist", len(spec.Blacklist))
			return nil
		}
	}

	if err := c.driver.ApplyRuleset(ctx, spec); err != nil {
		c.lastErr = err.Error()
		return err
	}

	c.currentSpec = cloneFirewallSpec(spec)
	c.takeoverEnabled = true
	c.strictWhitelist = spec.StrictWhitelist
	c.appliedRevision = spec.Revision
	c.blacklistVersion = spec.BlacklistVersion
	c.blacklistCount = len(spec.Blacklist)
	c.lastErr = ""
	c.saveAppliedHashLocked(newHash, spec.BlacklistVersion, spec.Revision)

	if spec.RequireConfirm {
		timeout := time.Duration(spec.ConfirmTimeoutSec) * time.Second
		if timeout <= 0 {
			timeout = 60 * time.Second
		}
		deadline := time.Now().UTC().Add(timeout)
		c.state = "pending_confirm"
		c.pendingRevision = spec.Revision
		c.confirmDeadline = &deadline
		rev := spec.Revision
		c.timer = time.AfterFunc(timeout, func() {
			c.rollbackIfUnconfirmed(rev)
		})
	} else {
		c.state = "active"
		c.pendingRevision = 0
		c.confirmDeadline = nil
	}
	return nil
}

// Commit disarms the Dead Man Switch for the given revision.
func (c *AgentController) Commit(revision int64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.state != "pending_confirm" {
		return false
	}
	if revision > 0 && revision != c.appliedRevision {
		return false
	}
	c.stopTimerLocked()
	c.state = "active"
	c.pendingRevision = 0
	c.confirmDeadline = nil
	c.logger.Info("firewall revision confirmed", "revision", c.appliedRevision)
	return true
}

// Rollback manually triggers immediate rollback of pending/active firewall rules.
func (c *AgentController) Rollback(ctx context.Context) error {
	c.mu.Lock()
	c.stopTimerLocked()
	err := c.driver.Destroy(ctx)
	c.takeoverEnabled = false
	c.strictWhitelist = false
	c.state = "rolled_back"
	c.pendingRevision = 0
	c.confirmDeadline = nil
	c.currentSpec = nil
	c.blockedPkts = 0
	c.blockedPktsAt = time.Time{}
	c.saveAppliedHashLocked("", 0, 0)
	if err != nil {
		c.lastErr = err.Error()
	} else {
		c.lastErr = "rolled back manually for safety"
	}
	cb := c.onRollback
	c.mu.Unlock()
	if cb != nil {
		go cb()
	}
	return err
}

func (c *AgentController) rollbackIfUnconfirmed(rev int64) {
	c.mu.Lock()
	if c.state != "pending_confirm" || c.appliedRevision != rev {
		c.mu.Unlock()
		return
	}
	c.logger.Warn("firewall watchdog triggered: rolling back meshguard table", "revision", rev)
	c.stopTimerLocked()
	_ = c.driver.Destroy(context.Background())
	c.takeoverEnabled = false
	c.strictWhitelist = false
	c.state = "rolled_back"
	c.pendingRevision = 0
	c.confirmDeadline = nil
	c.lastErr = "confirmation timeout exceeded; auto-rolled back for safety"
	c.currentSpec = nil
	c.blockedPkts = 0
	c.blockedPktsAt = time.Time{}
	c.saveAppliedHashLocked("", 0, 0)
	cb := c.onRollback
	c.mu.Unlock()

	if cb != nil {
		go cb()
	}
}

func mergeBlacklistSpec(existing, adds []protocol.BlacklistEntry, removes []string) []protocol.BlacklistEntry {
	rm := make(map[string]bool, len(removes)+len(adds))
	for _, r := range removes {
		if n := normalizeAddrOrCIDR(r); n != "" {
			rm[n] = true
		}
	}
	for _, a := range adds {
		if n := normalizeAddrOrCIDR(a.CIDR); n != "" {
			rm[n] = true
		}
	}
	out := make([]protocol.BlacklistEntry, 0, len(existing)+len(adds))
	for _, e := range existing {
		if !rm[normalizeAddrOrCIDR(e.CIDR)] {
			out = append(out, e)
		}
	}
	out = append(out, adds...)
	return out
}

func (c *AgentController) ApplyBlacklistDiff(ctx context.Context, diff protocol.BlacklistDiffPayload) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.takeoverEnabled {
		return nil
	}
	if diff.FullSync && c.currentSpec != nil {
		cp := *c.currentSpec
		cp.Blacklist = diff.Add
		cp.BlacklistVersion = diff.Version
		if err := c.driver.ApplyRuleset(ctx, cp); err != nil {
			c.lastErr = err.Error()
			return err
		}
		c.currentSpec = &cp
		c.blacklistVersion = diff.Version
		c.blacklistCount = len(diff.Add)
		c.lastErr = ""
		c.saveAppliedHashLocked(ComputeFirewallSpecHash(cp), diff.Version, c.appliedRevision)
		return nil
	}
	if !diff.FullSync && len(diff.Add) == 0 && len(diff.Remove) == 0 {
		if diff.Version > c.blacklistVersion {
			c.blacklistVersion = diff.Version
		}
		return nil
	}
	var updatedSpec *protocol.FirewallAgentConfig
	if c.currentSpec != nil {
		cp := *c.currentSpec
		cp.Blacklist = mergeBlacklistSpec(cp.Blacklist, diff.Add, diff.Remove)
		cp.BlacklistVersion = diff.Version
		updatedSpec = &cp
	}
	if err := c.driver.UpdateBlacklistDiff(ctx, diff); err != nil {
		if updatedSpec != nil {
			if reloadErr := c.driver.ApplyRuleset(ctx, *updatedSpec); reloadErr == nil {
				c.currentSpec = updatedSpec
				c.blacklistVersion = diff.Version
				c.blacklistCount = len(updatedSpec.Blacklist)
				c.lastErr = ""
				c.scheduleStatePersistLocked()
				return nil
			} else {
				c.lastErr = reloadErr.Error()
				return reloadErr
			}
		}
		c.lastErr = err.Error()
		return err
	}
	if updatedSpec != nil {
		c.currentSpec = updatedSpec
		c.blacklistCount = len(updatedSpec.Blacklist)
	} else {
		c.blacklistCount += len(diff.Add) - len(diff.Remove)
		if c.blacklistCount < 0 {
			c.blacklistCount = 0
		}
	}
	c.blacklistVersion = diff.Version
	c.lastErr = ""
	if c.currentSpec != nil {
		c.scheduleStatePersistLocked()
	}
	return nil
}

func (c *AgentController) Disable(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.stopTimerLocked()
	err := c.driver.Destroy(ctx)
	c.takeoverEnabled = false
	c.strictWhitelist = false
	c.state = "inactive"
	c.pendingRevision = 0
	c.confirmDeadline = nil
	c.currentSpec = nil
	c.blockedPkts = 0
	c.blockedPktsAt = time.Time{}
	c.saveAppliedHashLocked("", 0, 0)
	if err != nil {
		c.lastErr = err.Error()
	} else {
		c.lastErr = ""
	}
	return err
}

func (c *AgentController) Status(ctx context.Context) *protocol.FirewallRuntimeStatus {
	c.mu.Lock()
	var deadlineCopy *time.Time
	if c.confirmDeadline != nil {
		t := *c.confirmDeadline
		deadlineCopy = &t
	}
	st := &protocol.FirewallRuntimeStatus{
		TakeoverEnabled: c.takeoverEnabled,
		StrictWhitelist: c.strictWhitelist,
		State:           c.state,
		AppliedRevision: c.appliedRevision,
		PendingRevision: c.pendingRevision,
		ConfirmDeadline: deadlineCopy,
		BlacklistCount:  c.blacklistCount,
		BlacklistVer:    c.blacklistVersion,
		LastErr:         c.lastErr,
	}
	active := c.takeoverEnabled
	ttl := c.blockedPktsTTL
	if ttl <= 0 {
		ttl = 60 * time.Second
	}
	needRead := active && (c.blockedPktsAt.IsZero() || time.Since(c.blockedPktsAt) >= ttl)
	if active && !needRead {
		st.BlockedPackets = c.blockedPkts
	}
	c.mu.Unlock()
	if needRead {
		if pkts, err := c.driver.ReadBlockedPackets(ctx); err == nil {
			st.BlockedPackets = pkts
			c.mu.Lock()
			if c.takeoverEnabled {
				c.blockedPkts = pkts
				c.blockedPktsAt = time.Now()
			}
			c.mu.Unlock()
		}
	}
	return st
}

func (c *AgentController) stopTimerLocked() {
	if c.timer != nil {
		c.timer.Stop()
		c.timer = nil
	}
}
