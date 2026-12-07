package master

import (
	"context"
	"fmt"
	"log/slog"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/config"
	"github.com/HANLINGVABCN/omnipulse/internal/egress"
	"github.com/HANLINGVABCN/omnipulse/internal/maintainer"
	"github.com/HANLINGVABCN/omnipulse/internal/probe"
	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
)

type localProfileRT struct {
	nodeID  string
	cfg     config.ProfileConfig
	dialer  *egress.Dialer
	watcher *egress.IPWatcher
	prober  *probe.Suite
	maint   *maintainer.Engine
	cancel  context.CancelFunc

	taskMu sync.Mutex
	tasks  map[string]int
}

func (rt *localProfileRT) beginTask(kind string) {
	rt.taskMu.Lock()
	if rt.tasks == nil {
		rt.tasks = make(map[string]int)
	}
	rt.tasks[kind]++
	rt.taskMu.Unlock()
}

func (rt *localProfileRT) endTask(kind string) {
	rt.taskMu.Lock()
	if rt.tasks != nil {
		rt.tasks[kind]--
		if rt.tasks[kind] <= 0 {
			delete(rt.tasks, kind)
		}
	}
	rt.taskMu.Unlock()
}

func (rt *localProfileRT) activeTaskList() []string {
	rt.taskMu.Lock()
	defer rt.taskMu.Unlock()
	if len(rt.tasks) == 0 {
		return nil
	}
	out := make([]string, 0, len(rt.tasks))
	for k, v := range rt.tasks {
		if v > 0 {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

type localNodeSlot struct {
	nodeID    string
	alias     string
	tags      []string
	revision  int64
	reachable bool
	profiles  map[string]*localProfileRT
}

// LocalRunner hosts ALL centrally-managed `node_type == "proxy"` nodes directly inside Master.
// Fresh Master starts completely empty (0 nodes); every proxy node you add gets its own row & lifecycle.
type LocalRunner struct {
	hub                *Hub
	dataDir            string
	logger             *slog.Logger
	startedAt          time.Time
	insecureSkipVerify bool

	mu     sync.RWMutex
	runCtx context.Context
	nodes  map[string]*localNodeSlot
}

func NewLocalRunner(hub *Hub, dataDir string, logger *slog.Logger) *LocalRunner {
	if dataDir == "" {
		dataDir = "./data/local_runner"
	}
	return &LocalRunner{
		hub:       hub,
		dataDir:   dataDir,
		logger:    logger,
		startedAt: time.Now().UTC(),
		nodes:     make(map[string]*localNodeSlot),
	}
}

// Start restores all persisted `proxy` nodes from SQLite (creates NOTHING if none exist).
func (r *LocalRunner) Start(ctx context.Context) {
	r.mu.Lock()
	r.runCtx = ctx
	r.mu.Unlock()

	nodes, err := r.hub.store.ListNodes(r.hub.cfg.TenantID, "")
	if err == nil {
		for _, n := range nodes {
			if n.NodeType == "proxy" {
				_ = r.SyncNode(n.ID, protocol.ConfigSyncPayload{
					Revision:  n.ConfigRevision,
					NodeAlias: n.Alias,
					Tags:      n.Tags,
					Profiles:  n.DesiredProfiles,
				})
			}
		}
	}

	go func() {
		tk := time.NewTicker(25 * time.Second)
		defer tk.Stop()
		for {
			select {
			case <-ctx.Done():
				r.stopAll()
				return
			case <-tk.C:
				r.emitAllHeartbeats()
			}
		}
	}()
}

func (r *LocalRunner) stopAll() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, slot := range r.nodes {
		for _, rt := range slot.profiles {
			if rt.cancel != nil {
				rt.cancel()
			}
		}
	}
}

func (r *LocalRunner) HasNode(nodeID string) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	_, ok := r.nodes[nodeID]
	return ok
}

func (r *LocalRunner) RemoveNode(nodeID string) {
	r.mu.Lock()
	slot, ok := r.nodes[nodeID]
	if ok {
		for _, rt := range slot.profiles {
			if rt.cancel != nil {
				rt.cancel()
			}
		}
		delete(r.nodes, nodeID)
	}
	r.mu.Unlock()
}

// SyncNode hot-reloads a proxy node's profiles inside Master.
// If profiles is empty (user created the node and deferred filling details), marks it cleanly as `unconfigured`.
func (r *LocalRunner) SyncNode(nodeID string, p protocol.ConfigSyncPayload) error {
	if len(p.Profiles) > 0 {
		if err := config.ValidateProfiles(p.Profiles); err != nil {
			return err
		}
	}

	cookieDir := filepath.Join(r.dataDir, "cookies", nodeID)
	nextProfs := make(map[string]*localProfileRT, len(p.Profiles))
	for _, prof := range p.Profiles {
		config.NormalizeProfile(&prof)
		if prof.Egress.Mode == "proxy" && strings.TrimSpace(prof.Egress.ProxyURL) == "" {
			// Draft proxy profile (user created node with region/features first and will fill proxy_url later)
			continue
		}
		d := egress.NewDialer(prof.Egress, 12*time.Second)
		w := egress.NewIPWatcher(d, prof.Probe.Endpoints.PublicIPURL)
		pr := probe.NewSuite(nodeID, prof, d)
		m, err := maintainer.NewEngine(maintainer.EngineOptions{
			NodeID:             nodeID,
			Profile:            prof,
			Dialer:             d,
			CookieDir:          cookieDir,
			InsecureSkipVerify: r.insecureSkipVerify,
		})
		if err != nil {
			return err
		}
		nextProfs[prof.ID] = &localProfileRT{
			nodeID:  nodeID,
			cfg:     prof,
			dialer:  d,
			watcher: w,
			prober:  pr,
			maint:   m,
		}
	}

	r.mu.Lock()
	if old, ok := r.nodes[nodeID]; ok {
		for _, rt := range old.profiles {
			if rt.cancel != nil {
				rt.cancel()
			}
		}
	}
	slot := &localNodeSlot{
		nodeID:   nodeID,
		alias:    p.NodeAlias,
		tags:     append([]string(nil), p.Tags...),
		revision: p.Revision,
		profiles: nextProfs,
	}
	r.nodes[nodeID] = slot
	ctx := r.runCtx
	if ctx != nil {
		for _, rt := range slot.profiles {
			pCtx, cancel := context.WithCancel(ctx)
			rt.cancel = cancel
			go r.runProfileLoop(pCtx, rt)
		}
	}
	r.mu.Unlock()

	if len(nextProfs) == 0 {
		_ = r.hub.store.SetNodeStatus(r.hub.cfg.TenantID, nodeID, "unconfigured")
	} else {
		// Do NOT falsely mark proxy online before verifying reachability; verify asynchronously now.
		_ = r.hub.store.SetNodeStatus(r.hub.cfg.TenantID, nodeID, "pending")
		checkCtx := ctx
		if checkCtx == nil {
			checkCtx = context.Background()
		}
		go r.verifyNodeConnectivity(checkCtx, nodeID)
	}
	return nil
}

// verifyNodeConnectivity actively checks whether at least one proxy profile on the node is reachable.
// If reachable -> marks online (yellow); if unreachable -> marks offline (gray).
func (r *LocalRunner) verifyNodeConnectivity(ctx context.Context, nodeID string) {
	r.mu.RLock()
	slot, ok := r.nodes[nodeID]
	if !ok || len(slot.profiles) == 0 {
		r.mu.RUnlock()
		return
	}
	rts := make([]*localProfileRT, 0, len(slot.profiles))
	for _, rt := range slot.profiles {
		rts = append(rts, rt)
	}
	r.mu.RUnlock()

	anyOK := false
	for _, rt := range rts {
		tCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		ip, _, _, err := rt.watcher.Check(tCtx)
		cancel()
		if err == nil && ip != "" {
			anyOK = true
			continue
		}
		// Fallback check via probe IP info endpoint (covers custom test endpoints or blocked public IP URLs)
		pCtx, pCancel := context.WithTimeout(ctx, 10*time.Second)
		res := rt.prober.Run(pCtx, "connect_check")
		pCancel()
		if res.PublicIP != "" {
			anyOK = true
			r.hub.IngestProbeResult(res)
		}
	}

	r.mu.Lock()
	if cur, exists := r.nodes[nodeID]; exists {
		cur.reachable = anyOK
	}
	r.mu.Unlock()

	if anyOK {
		r.emitHeartbeatFor(nodeID)
	} else {
		_ = r.hub.store.SetNodeStatus(r.hub.cfg.TenantID, nodeID, "offline")
	}
}

func (r *LocalRunner) HandleCommand(nodeID string, cmd protocol.CommandPayload) error {
	r.mu.RLock()
	slot, ok := r.nodes[nodeID]
	ctx := r.runCtx
	if !ok {
		r.mu.RUnlock()
		return fmt.Errorf("proxy node %q not active", nodeID)
	}
	var targets []*localProfileRT
	if cmd.ProfileID != "" {
		if rt, exists := slot.profiles[cmd.ProfileID]; exists {
			targets = []*localProfileRT{rt}
		}
	} else {
		for _, rt := range slot.profiles {
			targets = append(targets, rt)
		}
	}
	r.mu.RUnlock()

	if ctx == nil {
		ctx = context.Background()
	}
	if len(targets) == 0 {
		return fmt.Errorf("节点 %s 尚未配置代理出口，请先点击【配置】填写代理信息", nodeID)
	}

	switch cmd.Action {
	case protocol.CmdTriggerProbe:
		for _, rt := range targets {
			go r.runProbeOnce(ctx, rt, "manual")
		}
	case protocol.CmdTriggerMaintenance:
		for _, rt := range targets {
			go r.runGoogleMaintenanceOnce(ctx, rt, "manual", true)
		}
	case protocol.CmdTriggerIPMaintenance:
		for _, rt := range targets {
			go r.runIPMaintenanceOnce(ctx, rt, "manual", true)
		}
	case protocol.CmdToggleMaintenance:
		enabled := strings.EqualFold(cmd.Params["enabled"], "true")
		for _, rt := range targets {
			rt.cfg.Maintenance.Enabled = enabled
			rt.maint.SetEnabled(enabled)
		}
		r.emitHeartbeatFor(nodeID)
	case protocol.CmdSetMaintenanceMode:
		mode := cmd.Params["mode"]
		for _, rt := range targets {
			rt.cfg.Maintenance.Mode = mode
			rt.maint.SetMode(mode)
		}
		r.emitHeartbeatFor(nodeID)
	}
	return nil
}

func (r *LocalRunner) emitAllHeartbeats() {
	r.mu.RLock()
	var onlineIDs, recheckIDs []string
	ctx := r.runCtx
	for id, slot := range r.nodes {
		if len(slot.profiles) == 0 {
			continue
		}
		if slot.reachable {
			onlineIDs = append(onlineIDs, id)
		} else {
			recheckIDs = append(recheckIDs, id)
		}
	}
	r.mu.RUnlock()
	for _, id := range onlineIDs {
		r.emitHeartbeatFor(id)
	}
	if ctx != nil {
		for _, id := range recheckIDs {
			go r.verifyNodeConnectivity(ctx, id)
		}
	}
}

func (r *LocalRunner) emitHeartbeatFor(nodeID string) {
	r.mu.RLock()
	slot, ok := r.nodes[nodeID]
	if !ok {
		r.mu.RUnlock()
		return
	}
	if len(slot.profiles) == 0 {
		r.mu.RUnlock()
		_ = r.hub.store.SetNodeStatus(r.hub.cfg.TenantID, nodeID, "unconfigured")
		return
	}
	if !slot.reachable {
		r.mu.RUnlock()
		_ = r.hub.store.SetNodeStatus(r.hub.cfg.TenantID, nodeID, "offline")
		return
	}
	statuses := make([]protocol.ProfileStatus, 0, len(slot.profiles))
	nodeTaskSet := make(map[string]bool)
	for _, rt := range slot.profiles {
		st, bo := rt.maint.State()
		pTasks := rt.activeTaskList()
		for _, tk := range pTasks {
			nodeTaskSet[tk] = true
		}
		statuses = append(statuses, protocol.ProfileStatus{
			ProfileID:          rt.cfg.ID,
			Name:               rt.cfg.Name,
			Tags:               rt.cfg.Tags,
			EgressMode:         rt.cfg.Egress.Mode,
			CurrentIP:          rt.watcher.CurrentIP(),
			RegionCode:         rt.cfg.Region.Code,
			Timezone:           rt.cfg.Region.Timezone,
			State:              st,
			BackoffUntil:       bo,
			MaintenanceEnabled: rt.cfg.Maintenance.Enabled,
			MaintenanceMode:    rt.cfg.Maintenance.Mode,
			ActiveTasks:        pTasks,
		})
	}
	var nodeTasks []string
	for tk := range nodeTaskSet {
		nodeTasks = append(nodeTasks, tk)
	}
	sort.Strings(nodeTasks)
	hb := protocol.HeartbeatPayload{
		NodeID:         slot.nodeID,
		NodeAlias:      slot.alias,
		Tags:           append([]string(nil), slot.tags...),
		AgentVersion:   "proxy",
		UptimeSec:      int64(time.Since(r.startedAt).Seconds()),
		ConfigRevision: slot.revision,
		ActiveTasks:    nodeTasks,
		Profiles:       statuses,
	}
	r.mu.RUnlock()
	r.hub.IngestHeartbeat(hb)
}

func (r *LocalRunner) runProfileLoop(ctx context.Context, rt *localProfileRT) {
	var ipTick <-chan time.Time
	if rt.cfg.Probe.WatchIPChange {
		tk := time.NewTicker(time.Duration(rt.cfg.Probe.IPWatchIntervalMinutes) * time.Minute)
		defer tk.Stop()
		ipTick = tk.C
	}
	var probeTick <-chan time.Time
	if rt.cfg.Probe.Enabled {
		tk := time.NewTicker(time.Duration(rt.cfg.Probe.IntervalMinutes) * time.Minute)
		defer tk.Stop()
		probeTick = tk.C
	}
	googleTimer := time.NewTimer(rt.maint.NextGoogleInterval())
	defer googleTimer.Stop()

	ipMaintFirst := rt.maint.NextIPMaintInterval()
	if rt.cfg.Maintenance.IPMaintenanceEnabled() && ipMaintFirst > 15*time.Minute {
		ipMaintFirst = time.Duration(8+time.Now().UnixNano()%10) * time.Minute
	}
	ipMaintTimer := time.NewTimer(ipMaintFirst)
	defer ipMaintTimer.Stop()

	// Run an initial startup probe quickly (8s) when scheduled probing is enabled,
	// so CN-locked / drifted proxy exits immediately enter 20-min remediation instead of waiting hours!
	var initProbeCh <-chan time.Time
	if rt.cfg.Probe.Enabled {
		initTk := time.NewTimer(8 * time.Second)
		defer initTk.Stop()
		initProbeCh = initTk.C
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-initProbeCh:
			initProbeCh = nil
			r.runProbeOnce(ctx, rt, "startup")
			st, _ := rt.maint.State()
			if st == maintainer.StateCNLocked || st == maintainer.StateDrifted {
				if !googleTimer.Stop() {
					select {
					case <-googleTimer.C:
					default:
					}
				}
				googleTimer.Reset(time.Duration(60+time.Now().UnixNano()%60) * time.Second)
			}
		case <-ipTick:
			newIP, oldIP, changed, err := rt.watcher.Check(ctx)
			if err == nil && changed {
				r.hub.IngestIPChanged(protocol.IPChangedPayload{
					NodeID:    rt.nodeID,
					ProfileID: rt.cfg.ID,
					OldIP:     oldIP,
					NewIP:     newIP,
					ChangedAt: time.Now().UTC(),
				})
				r.runProbeOnce(ctx, rt, "ip_changed")
			}
		case <-probeTick:
			r.runProbeOnce(ctx, rt, "scheduled")
		case <-googleTimer.C:
			r.runGoogleMaintenanceOnce(ctx, rt, "scheduled", false)
			googleTimer.Reset(rt.maint.NextGoogleInterval())
		case <-ipMaintTimer.C:
			r.runIPMaintenanceOnce(ctx, rt, "scheduled", false)
			ipMaintTimer.Reset(rt.maint.NextIPMaintInterval())
		}
	}
}

func (r *LocalRunner) runProbeOnce(ctx context.Context, rt *localProfileRT, trigger string) {
	rt.beginTask("probe")
	r.emitHeartbeatFor(rt.nodeID)
	defer func() {
		rt.endTask("probe")
		r.emitHeartbeatFor(rt.nodeID)
	}()
	res := rt.prober.Run(ctx, trigger)
	ok := res.PublicIP != ""
	r.mu.Lock()
	if slot, exists := r.nodes[rt.nodeID]; exists {
		slot.reachable = ok
	}
	r.mu.Unlock()
	if !ok {
		_ = r.hub.store.SetNodeStatus(r.hub.cfg.TenantID, rt.nodeID, "offline")
		return
	}
	rt.maint.FeedProbeResult(res)
	r.hub.IngestProbeResult(res)
}

func (r *LocalRunner) runGoogleMaintenanceOnce(ctx context.Context, rt *localProfileRT, reason string, force bool) {
	rt.beginTask("google_remediate")
	r.emitHeartbeatFor(rt.nodeID)
	ev, err := rt.maint.RunGoogleSession(ctx, reason, force)
	rt.endTask("google_remediate")
	if err != nil {
		if r.logger != nil {
			r.logger.Warn("proxy google remediation session error", "node_id", rt.nodeID, "profile", rt.cfg.ID, "error", err)
		}
		r.emitHeartbeatFor(rt.nodeID)
		return
	}
	if ev != nil {
		r.hub.IngestMaintenanceEvent(*ev)
		if ev.StateBefore == maintainer.StateCNLocked || ev.StateBefore == maintainer.StateDrifted {
			r.runProbeOnce(ctx, rt, "post_remediation")
		} else {
			r.emitHeartbeatFor(rt.nodeID)
		}
	} else {
		r.emitHeartbeatFor(rt.nodeID)
	}
}

func (r *LocalRunner) runIPMaintenanceOnce(ctx context.Context, rt *localProfileRT, reason string, force bool) {
	rt.beginTask("ip_maintenance")
	r.emitHeartbeatFor(rt.nodeID)
	defer func() {
		rt.endTask("ip_maintenance")
		r.emitHeartbeatFor(rt.nodeID)
	}()
	ev, err := rt.maint.RunIPMaintenanceSession(ctx, reason, force)
	if err != nil {
		if r.logger != nil {
			r.logger.Warn("proxy ip maintenance session error", "node_id", rt.nodeID, "profile", rt.cfg.ID, "error", err)
		}
		return
	}
	if ev != nil {
		r.hub.IngestMaintenanceEvent(*ev)
	}
}
