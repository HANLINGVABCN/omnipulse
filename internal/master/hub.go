package master

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"github.com/HANLINGVABCN/omnipulse/internal/config"
	"github.com/HANLINGVABCN/omnipulse/internal/diffalert"
	"github.com/HANLINGVABCN/omnipulse/internal/firewall"
	"github.com/HANLINGVABCN/omnipulse/internal/notifier"
	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
	"github.com/HANLINGVABCN/omnipulse/internal/security"
	"github.com/HANLINGVABCN/omnipulse/internal/sshmgmt"
	"github.com/HANLINGVABCN/omnipulse/internal/storage"
)

type agentConn struct {
	nodeID      string
	conn        *websocket.Conn
	clientIP    string
	writeMu     sync.Mutex
	connectedAt time.Time
	lastSeen    time.Time
}

func (a *agentConn) writeJSON(raw []byte) error {
	a.writeMu.Lock()
	defer a.writeMu.Unlock()
	if a.conn == nil {
		return errors.New("agent websocket connection closed")
	}
	_ = a.conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
	return a.conn.WriteMessage(websocket.TextMessage, raw)
}

func (a *agentConn) writePing(payload []byte) error {
	a.writeMu.Lock()
	defer a.writeMu.Unlock()
	if a.conn == nil {
		return errors.New("agent websocket connection closed")
	}
	return a.conn.WriteControl(websocket.PingMessage, payload, time.Now().Add(5*time.Second))
}

type nodeLiveActivity struct {
	hbNodeTasks    []string
	hbProfileTasks  map[string][]string
	hbSawTask       map[string]bool
	pendingUntil    map[string]time.Time
	updatingTarget  string
	updatingUntil   time.Time
	updatingCmd     *protocol.CommandPayload
	updatingSentAt  time.Time
	updatingAcked   bool
	updatingRetries int
}

// Hub manages outbound WebSocket sessions from Edge Agents, per-node secret auth,
// instant config_sync hot-push, real-time heartbeat liveness, diff alerts, and command dispatch.
type Hub struct {
	cfg        *config.MasterConfig
	store      *storage.Store
	diffEng    *diffalert.Engine
	dispatcher *notifier.Dispatcher
	nonceGuard *security.NonceGuard
	logger     *slog.Logger
	upgrader   websocket.Upgrader

	mu          sync.RWMutex
	conns       map[string]*agentConn
	offlineNot  map[string]bool
	liveTasks   map[string]*nodeLiveActivity
	rpcWaiters     map[string]chan protocol.RPCResponsePayload
	nodeRuntime    map[string]*nodeRuntimeSnapshot
	metricsHistory map[string][]MetricsSample
	localRunner    *LocalRunner
	correlator  *firewall.Correlator
	sshKeyPair       *sshmgmt.KeyPair
	reportLocFn      func() *time.Location
	protectedCIDRsFn func() []string
	onClusterBanFn      func(entry protocol.BlacklistEntry)
	onNodesChangedFn    func()
	onSSHNodesChangedFn func(addedNodeID string)
	onMetricsSampleFn   func(nodeID string, m *protocol.SysMetrics)
	extractClientIPFn  func(r *http.Request) string
	secretDecryptFn    func(stored string) string
	publicBaseURLFn    func() string
	meshWSSToken       string

	tunnelMu    sync.Mutex
	tunnels     map[string]*agentTunnelConn
	nodeTunnels map[string]map[string]*agentTunnelConn
	sshBridges  map[string]*sshTunnelBridge

	transportMu       sync.RWMutex
	transportPriority string
	meshDriveClient   *http.Client
	meshDriveBackoff  map[string]time.Time
	routeMetrics      map[string]*NodeTransportMetrics
	wssPongWaiters    map[string][]chan float64
	smartProbeTrigger chan struct{}
	lastDriveRoute    map[string]string
	lastSSHRoute      map[string]string

	firstTakeoverMu   sync.Mutex
	firstTakeoverBusy map[string]bool

	blDiffMu             sync.Mutex
	blDiffTimer          *time.Timer
	blDiffDue            time.Time
	blDiffWindow         time.Duration
	blDiffUrgentWindow   time.Duration
	blDiffVer            int64
	blDiffAdd            map[string]protocol.BlacklistEntry
	blDiffRemove         map[string]bool
	onBlacklistBroadcast func(protocol.BlacklistDiffPayload)
}

type MetricsSample struct {
	TS            int64   `json:"ts"`
	CPU           float64 `json:"cpu"`
	MemPct        float64 `json:"mem_pct"`
	MemUsed       uint64  `json:"mem_used"`
	MemTotal      uint64  `json:"mem_total"`
	NetRxRate     uint64  `json:"net_rx_rate"`
	NetTxRate     uint64  `json:"net_tx_rate"`
	DiskReadRate  uint64  `json:"disk_read_rate"`
	DiskWriteRate uint64  `json:"disk_write_rate"`
	Load1         float64 `json:"load1"`
	TCPConns      int     `json:"tcp_conns"`
}

const maxMetricsHistoryPoints = 90

type nodeRuntimeSnapshot struct {
	Mesh         *protocol.MeshRuntimeStatus
	Firewall     *protocol.FirewallRuntimeStatus
	Drive        *protocol.DriveRuntimeStatus
	Proxy        *protocol.ProxyRuntimeStatus
	Sites        *protocol.SiteRuntimeStatus
	Docker       *protocol.DockerRuntimeStatus
	AgentVersion    string
	BinarySHA256    string
	Arch            string
	TunnelSupported bool
	SSHListeners    []protocol.SSHListener
	DetectedSSHPort int
	DetectedSSHUser string
}

func NewHub(cfg *config.MasterConfig, store *storage.Store, dispatcher *notifier.Dispatcher, logger *slog.Logger) *Hub {
	h := &Hub{
		cfg:        cfg,
		store:      store,
		diffEng:    diffalert.NewEngine(cfg.TenantID, cfg.AlertRules),
		dispatcher: dispatcher,
		nonceGuard: security.NewNonceGuard(time.Duration(cfg.Auth.MaxClockSkewSec) * time.Second),
		logger:     logger,
		upgrader: websocket.Upgrader{
			CheckOrigin: func(r *http.Request) bool { return true },
		},
		conns:       make(map[string]*agentConn),
		offlineNot:  make(map[string]bool),
		liveTasks:   make(map[string]*nodeLiveActivity),
		rpcWaiters:        make(map[string]chan protocol.RPCResponsePayload),
		nodeRuntime:       make(map[string]*nodeRuntimeSnapshot),
		metricsHistory:    make(map[string][]MetricsSample),
		tunnels:           make(map[string]*agentTunnelConn),
		nodeTunnels:       make(map[string]map[string]*agentTunnelConn),
		sshBridges:        make(map[string]*sshTunnelBridge),
		transportPriority: config.NormalizeTransportPriority(cfg.TransportPriority),
		meshDriveClient: &http.Client{
			Timeout: 45 * time.Second,
			Transport: &http.Transport{
				DialContext:         (&net.Dialer{Timeout: 2 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
				MaxIdleConns:        64,
				MaxIdleConnsPerHost: 16,
				IdleConnTimeout:     90 * time.Second,
			},
		},
		meshDriveBackoff:  make(map[string]time.Time),
		routeMetrics:      make(map[string]*NodeTransportMetrics),
		smartProbeTrigger: make(chan struct{}, 1),
		lastDriveRoute:    make(map[string]string),
		lastSSHRoute:      make(map[string]string),
		firstTakeoverBusy: make(map[string]bool),
		blDiffWindow:       15 * time.Second,
		blDiffUrgentWindow: 2 * time.Second,
		correlator:         firewall.NewCorrelator(store, cfg.Firewall),
	}
	h.correlator.SetTenantID(cfg.TenantID)
	h.LoadBanPolicy()
	if store != nil {
		if raw, ok, _ := store.GetKV("transport_priority"); ok && strings.TrimSpace(raw) != "" {
			h.transportPriority = config.NormalizeTransportPriority(raw)
		}
	}
	return h
}

func (h *Hub) TransportPriority() string {
	if h == nil {
		return config.TransportPriorityWSSFirst
	}
	h.transportMu.RLock()
	mode := h.transportPriority
	h.transportMu.RUnlock()
	return config.NormalizeTransportPriority(mode)
}

func (h *Hub) PreferMeshTransport() bool {
	return h.TransportPriority() == config.TransportPriorityMeshFirst
}

func (h *Hub) SetTransportPriority(mode string) string {
	norm := config.NormalizeTransportPriority(mode)
	if h == nil {
		return norm
	}
	h.transportMu.Lock()
	h.transportPriority = norm
	clear(h.meshDriveBackoff)
	for _, m := range h.routeMetrics {
		if m != nil {
			m.MeshFailUntil = time.Time{}
		}
	}
	h.transportMu.Unlock()
	if norm == config.TransportPrioritySmart {
		h.triggerSmartProbe()
	}
	return norm
}

func (h *Hub) isMeshDriveBackedOff(nodeID string) bool {
	h.transportMu.RLock()
	until, ok := h.meshDriveBackoff[nodeID]
	h.transportMu.RUnlock()
	return ok && time.Now().Before(until)
}

func (h *Hub) markMeshDriveBackoff(nodeID string) {
	h.transportMu.Lock()
	h.meshDriveBackoff[nodeID] = time.Now().Add(15 * time.Second)
	h.transportMu.Unlock()
}

func (h *Hub) clearMeshDriveBackoff(nodeID string) {
	h.transportMu.Lock()
	delete(h.meshDriveBackoff, nodeID)
	h.transportMu.Unlock()
}

func (h *Hub) recordDriveRoute(nodeID, route string) {
	h.transportMu.Lock()
	h.lastDriveRoute[nodeID] = route
	h.transportMu.Unlock()
}

func (h *Hub) LastDriveRoute(nodeID string) string {
	if h == nil {
		return ""
	}
	h.transportMu.RLock()
	r := h.lastDriveRoute[nodeID]
	h.transportMu.RUnlock()
	return r
}

func (h *Hub) recordSSHRoute(nodeID, route string) {
	h.transportMu.Lock()
	h.lastSSHRoute[nodeID] = route
	h.transportMu.Unlock()
}

func (h *Hub) LastSSHRoute(nodeID string) string {
	if h == nil {
		return ""
	}
	h.transportMu.RLock()
	r := h.lastSSHRoute[nodeID]
	h.transportMu.RUnlock()
	return r
}

func (h *Hub) liveLocked(nodeID string) *nodeLiveActivity {
	la, ok := h.liveTasks[nodeID]
	if !ok {
		la = &nodeLiveActivity{
			hbProfileTasks: make(map[string][]string),
			hbSawTask:      make(map[string]bool),
			pendingUntil:   make(map[string]time.Time),
		}
		h.liveTasks[nodeID] = la
	}
	return la
}

func (h *Hub) markCommandStarted(nodeID string, cmd protocol.CommandPayload) {
	now := time.Now()
	h.mu.Lock()
	defer h.mu.Unlock()
	la := h.liveLocked(nodeID)
	switch cmd.Action {
	case protocol.CmdTriggerProbe:
		la.pendingUntil["probe"] = now.Add(45 * time.Second)
		la.hbSawTask["probe"] = false
	case protocol.CmdTriggerMaintenance:
		la.pendingUntil["google_remediate"] = now.Add(10 * time.Minute)
		la.hbSawTask["google_remediate"] = false
	case protocol.CmdTriggerIPMaintenance:
		la.pendingUntil["ip_maintenance"] = now.Add(4 * time.Minute)
		la.hbSawTask["ip_maintenance"] = false
	case protocol.CmdSelfUpdate:
		target := strings.TrimSpace(cmd.Params["target_version"])
		isSameTarget := la.updatingTarget == target && la.updatingCmd != nil
		cmdCopy := cmd
		la.updatingTarget = target
		la.updatingUntil = now.Add(2 * time.Minute)
		la.updatingCmd = &cmdCopy
		la.updatingSentAt = now
		la.updatingAcked = false
		if !isSameTarget {
			la.updatingRetries = 0
		}
	}
}

// QueueSelfUpdate records a pending OTA self-update for a currently offline/reconnecting agent
// so it is automatically dispatched the moment the agent connects.
func (h *Hub) QueueSelfUpdate(nodeID string, cmd protocol.CommandPayload) {
	now := time.Now()
	target := strings.TrimSpace(cmd.Params["target_version"])
	if target == "" {
		return
	}
	cmdCopy := cmd
	h.mu.Lock()
	defer h.mu.Unlock()
	la := h.liveLocked(nodeID)
	la.updatingTarget = target
	la.updatingUntil = now.Add(3 * time.Minute)
	la.updatingCmd = &cmdCopy
	la.updatingSentAt = time.Time{} // queued, not yet transmitted
	la.updatingAcked = false
	la.updatingRetries = 0
}

func clearUpdatingLocked(la *nodeLiveActivity) {
	la.updatingTarget = ""
	la.updatingUntil = time.Time{}
	la.updatingCmd = nil
	la.updatingSentAt = time.Time{}
	la.updatingAcked = false
	la.updatingRetries = 0
}

// maybeRetryPendingOTA re-dispatches an unacknowledged or queued CmdSelfUpdate after an agent (re)connects.
func (h *Hub) maybeRetryPendingOTA(nodeID string, delay time.Duration) {
	if delay > 0 {
		time.Sleep(delay)
	}
	now := time.Now()
	var cmdToSend *protocol.CommandPayload
	var retryNum int

	h.mu.Lock()
	if ac, online := h.conns[nodeID]; online {
		if la, ok := h.liveTasks[nodeID]; ok && la.updatingCmd != nil && !la.updatingAcked {
			if now.After(la.updatingUntil) {
				clearUpdatingLocked(la)
			} else if la.updatingSentAt.IsZero() {
				// Queued while offline -> first real transmission
				cp := *la.updatingCmd
				cmdToSend = &cp
				retryNum = 0
			} else if la.updatingSentAt.Before(ac.connectedAt) && now.Sub(la.updatingSentAt) >= 4*time.Second {
				// Previous send happened on an OLD dropped socket -> safe to retry once on this new connection
				if la.updatingRetries < 3 {
					la.updatingRetries++
					retryNum = la.updatingRetries
					cp := *la.updatingCmd
					cmdToSend = &cp
				} else {
					clearUpdatingLocked(la)
				}
			}
		}
	}
	h.mu.Unlock()

	if cmdToSend == nil {
		return
	}
	if err := h.SendCommand(nodeID, *cmdToSend); err != nil {
		if h.logger != nil {
			h.logger.Warn("pending OTA dispatch on reconnect failed", "node_id", nodeID, "retry", retryNum, "error", err)
		}
		return
	}
	if h.logger != nil {
		h.logger.Info("dispatched pending OTA self-update on agent reconnect", "node_id", nodeID, "target", cmdToSend.Params["target_version"], "retry", retryNum)
	}
}

func (h *Hub) isUpdating(nodeID string) bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	la, ok := h.liveTasks[nodeID]
	if !ok {
		return false
	}
	return la.updatingTarget != "" && time.Now().Before(la.updatingUntil)
}

// isActivelyUpdating reports whether nodeID has an in-flight OTA command that was actually
// transmitted to the online agent (as opposed to merely queued while offline).
func (h *Hub) isActivelyUpdating(nodeID string) bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	la, ok := h.liveTasks[nodeID]
	if !ok {
		return false
	}
	return la.updatingTarget != "" && !la.updatingSentAt.IsZero() && time.Now().Before(la.updatingUntil)
}

func (h *Hub) isUpdatingRecently(nodeID, targetVer string, within time.Duration) bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	la, ok := h.liveTasks[nodeID]
	if !ok || la.updatingTarget == "" || la.updatingTarget != strings.TrimSpace(targetVer) {
		return false
	}
	if la.updatingSentAt.IsZero() {
		return false
	}
	return time.Since(la.updatingSentAt) < within
}

func (h *Hub) updateLiveFromHeartbeat(hb protocol.HeartbeatPayload) {
	now := time.Now()
	h.mu.Lock()
	defer h.mu.Unlock()
	la := h.liveLocked(hb.NodeID)

	la.hbNodeTasks = append([]string(nil), hb.ActiveTasks...)
	activeSet := make(map[string]bool, len(hb.ActiveTasks))
	for _, tk := range hb.ActiveTasks {
		activeSet[tk] = true
		la.hbSawTask[tk] = true
	}
	// If heartbeat previously reported a task active and now stopped reporting it, clear any optimistic pending window
	for tk := range la.pendingUntil {
		if la.hbSawTask[tk] && !activeSet[tk] {
			delete(la.pendingUntil, tk)
			delete(la.hbSawTask, tk)
		}
	}

	la.hbProfileTasks = make(map[string][]string, len(hb.Profiles))
	for _, p := range hb.Profiles {
		if len(p.ActiveTasks) > 0 {
			la.hbProfileTasks[p.ProfileID] = append([]string(nil), p.ActiveTasks...)
		}
	}

	// Clear OTA updating flag once the agent restarts on the target version,
	// or auto-retry if the agent keeps heartbeating on an old version without ever ACKing the OTA command.
	var retryCmd *protocol.CommandPayload
	var retryNum int
	if la.updatingTarget != "" {
		targetSHA := ""
		if la.updatingCmd != nil {
			arch := strings.TrimSpace(hb.Arch)
			if arch == "" && hb.SysMetrics != nil {
				arch = strings.TrimSpace(hb.SysMetrics.Arch)
			}
			if arch == "" {
				arch = "amd64"
			}
			targetSHA = strings.TrimSpace(la.updatingCmd.Params["sha256_"+arch])
		}
		reachedTarget := hb.AgentVersion == la.updatingTarget &&
			(targetSHA == "" || hb.BinarySHA256 == "" || strings.EqualFold(hb.BinarySHA256, targetSHA))
		if (reachedTarget && !activeSet["updating"]) || now.After(la.updatingUntil) {
			clearUpdatingLocked(la)
		} else if !activeSet["updating"] && !la.updatingAcked && la.updatingCmd != nil && !la.updatingSentAt.IsZero() {
			if now.Sub(la.updatingSentAt) >= 12*time.Second {
				if la.updatingRetries < 3 {
					la.updatingRetries++
					la.updatingSentAt = now
					retryNum = la.updatingRetries
					cp := *la.updatingCmd
					retryCmd = &cp
				} else if now.Sub(la.updatingSentAt) >= 20*time.Second {
					clearUpdatingLocked(la)
				}
			}
		}
	}
	if retryCmd != nil {
		go func(id string, c protocol.CommandPayload, attempt int) {
			if err := h.SendCommand(id, c); err != nil {
				if h.logger != nil {
					h.logger.Warn("heartbeat OTA auto-retry failed", "node_id", id, "retry", attempt, "error", err)
				}
				return
			}
			if h.logger != nil {
				h.logger.Info("auto-retried unacknowledged OTA self-update after old-version heartbeat", "node_id", id, "target", c.Params["target_version"], "retry", attempt)
			}
		}(hb.NodeID, *retryCmd, retryNum)
	}
}

func (h *Hub) clearPendingTask(nodeID, kind string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if la, ok := h.liveTasks[nodeID]; ok {
		delete(la.pendingUntil, kind)
		delete(la.hbSawTask, kind)
	}
}

// EnrichNodesWithLiveTasks overlays live in-memory running tasks (manual, auto, and OTA updating) onto NodeRecords.
func (h *Hub) EnrichNodesWithLiveTasks(nodes []storage.NodeRecord) {
	now := time.Now()
	h.mu.RLock()
	defer h.mu.RUnlock()
	for i := range nodes {
		la, ok := h.liveTasks[nodes[i].ID]
		if !ok {
			continue
		}
		taskSet := make(map[string]bool)
		for _, tk := range la.hbNodeTasks {
			taskSet[tk] = true
		}
		for tk, until := range la.pendingUntil {
			if now.Before(until) {
				taskSet[tk] = true
			}
		}
		if la.updatingTarget != "" && now.Before(la.updatingUntil) {
			taskSet["updating"] = true
		}
		if len(taskSet) > 0 {
			list := make([]string, 0, len(taskSet))
			for tk := range taskSet {
				list = append(list, tk)
			}
			sort.Strings(list)
			nodes[i].ActiveTasks = list
		}
		for j := range nodes[i].Profiles {
			if pt := la.hbProfileTasks[nodes[i].Profiles[j].ID]; len(pt) > 0 {
				nodes[i].Profiles[j].ActiveTasks = append([]string(nil), pt...)
			}
		}
	}
	for i := range nodes {
		if rtm := h.NodeTransportMetricsSnapshot(nodes[i].ID); rtm != nil {
			nodes[i].WSSRTTMs = rtm.WSSRTTMs
			nodes[i].MeshRTTMs = rtm.MeshRTTMs
			nodes[i].MeshLossRate = rtm.MeshLossRate
			nodes[i].MeshConnType = rtm.MeshConnType
		}
	}
}

func (h *Hub) SetLocalRunner(lr *LocalRunner) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.localRunner = lr
}

func (h *Hub) SetReportLocationFunc(fn func() *time.Location) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.reportLocFn = fn
}

func (h *Hub) SetProtectedCIDRsFunc(fn func() []string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.protectedCIDRsFn = fn
}

func (h *Hub) SetOnMetricsSample(fn func(nodeID string, m *protocol.SysMetrics)) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.onMetricsSampleFn = fn
}

func (h *Hub) protectedCIDRs() []string {
	h.mu.RLock()
	fn := h.protectedCIDRsFn
	h.mu.RUnlock()
	if fn != nil {
		return fn()
	}
	return h.cfg.Firewall.ProtectedCIDRs
}

func (h *Hub) refreshTodayDailyReport(nodeID, profileID string, ts time.Time) {
	if nodeID == "" || profileID == "" {
		return
	}
	h.mu.RLock()
	fn := h.reportLocFn
	h.mu.RUnlock()
	loc := time.FixedZone("CST", 8*3600)
	if fn != nil {
		loc = fn()
	}
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	day := ts.In(loc).Format("2006-01-02")
	_ = h.store.BuildAndSaveDailyReportForProfile(h.cfg.TenantID, nodeID, profileID, day, loc)
}

func (h *Hub) RecordMetricsSample(nodeID string, m *protocol.SysMetrics) {
	h.recordMetricsSample(nodeID, m, true)
}

// RecordMetricsHistoryOnly updates the in-memory live chart ring buffer without invoking
// persistent quota accounting or alert callbacks (prevents out-of-order RPC snapshots from
// colliding with ordered heartbeat traffic counters).
func (h *Hub) RecordMetricsHistoryOnly(nodeID string, m *protocol.SysMetrics) {
	h.recordMetricsSample(nodeID, m, false)
}

func (h *Hub) recordMetricsSample(nodeID string, m *protocol.SysMetrics, notifyEngine bool) {
	if nodeID == "" || m == nil {
		return
	}
	memPct := 0.0
	if m.MemTotal > 0 {
		memPct = float64(m.MemUsed) * 100.0 / float64(m.MemTotal)
	}
	sample := MetricsSample{
		TS:            time.Now().UTC().Unix(),
		CPU:           m.CPUPercent,
		MemPct:        memPct,
		MemUsed:       m.MemUsed,
		MemTotal:      m.MemTotal,
		NetRxRate:     m.NetRxRate,
		NetTxRate:     m.NetTxRate,
		DiskReadRate:  m.DiskReadRate,
		DiskWriteRate: m.DiskWriteRate,
		Load1:         m.Load1,
		TCPConns:      m.TCPConns,
	}
	h.mu.Lock()
	if h.metricsHistory == nil {
		h.metricsHistory = make(map[string][]MetricsSample)
	}
	buf := h.metricsHistory[nodeID]
	// Avoid flooding duplicate timestamps within 2s
	if n := len(buf); n > 0 && sample.TS-buf[n-1].TS < 2 {
		buf[n-1] = sample
		h.metricsHistory[nodeID] = buf
		cb := h.onMetricsSampleFn
		h.mu.Unlock()
		if notifyEngine && cb != nil {
			cb(nodeID, m)
		}
		return
	}
	buf = append(buf, sample)
	if len(buf) > maxMetricsHistoryPoints {
		buf = append([]MetricsSample(nil), buf[len(buf)-maxMetricsHistoryPoints:]...)
	}
	h.metricsHistory[nodeID] = buf
	cb := h.onMetricsSampleFn
	h.mu.Unlock()
	if notifyEngine && cb != nil {
		cb(nodeID, m)
	}
}

func (h *Hub) MetricsHistory(nodeID string) []MetricsSample {
	h.mu.RLock()
	defer h.mu.RUnlock()
	buf := h.metricsHistory[nodeID]
	if len(buf) == 0 {
		return []MetricsSample{}
	}
	out := make([]MetricsSample, len(buf))
	copy(out, buf)
	return out
}

func (h *Hub) IngestHeartbeat(hb protocol.HeartbeatPayload) {
	h.updateLiveFromHeartbeat(hb)
	if hb.SysMetrics != nil {
		h.RecordMetricsSample(hb.NodeID, hb.SysMetrics)
	}
	prevNode, _ := h.store.GetNodeByID(h.cfg.TenantID, hb.NodeID)
	needResyncEmptyProfiles := false
	if prevNode != nil && !prevNode.IsIPCareEnabled() {
		if len(hb.Profiles) > 0 {
			hb.Profiles = nil
			needResyncEmptyProfiles = true
		}
		if len(prevNode.Profiles) > 0 {
			_ = h.store.ClearNodeRuntimeProfiles(h.cfg.TenantID, hb.NodeID)
		}
	}
	if err := h.store.UpsertHeartbeat(h.cfg.TenantID, hb, time.Now().UTC()); err != nil && h.logger != nil {
		h.logger.Error("upsert heartbeat failed", "node_id", hb.NodeID, "error", err)
	}
	if prevNode != nil && prevNode.NodeRole == protocol.NodeRoleAuto && hb.SysMetrics != nil {
		if env := protocol.EffectivePlatformEnv(hb.SysMetrics); env != "" {
			if resolved, changed, rErr := h.store.ResolveAutoNodeRole(h.cfg.TenantID, hb.NodeID, env); rErr == nil && changed {
				prevNode.NodeRole = resolved
				if h.logger != nil {
					h.logger.Info("auto-resolved node role from platform probe", "node_id", hb.NodeID, "platform_env", env, "node_role", resolved)
				}
			}
		}
	}
	h.ingestHubHeartbeat(prevNode, hb)
	if needResyncEmptyProfiles {
		go func(id string) { _ = h.PushConfigSync(id) }(hb.NodeID)
	}
}

func (h *Hub) IngestProbeResult(pr protocol.ProbeResultPayload) {
	h.clearPendingTask(pr.NodeID, "probe")
	if node, err := h.store.GetNodeByID(h.cfg.TenantID, pr.NodeID); err == nil && !node.IsIPCareEnabled() {
		return
	}
	prev, _ := h.store.GetLatestSnapshot(h.cfg.TenantID, pr.NodeID, pr.ProfileID)
	if err := h.store.SaveProbeResult(h.cfg.TenantID, pr); err != nil {
		if h.logger != nil {
			h.logger.Error("save probe result failed", "node_id", pr.NodeID, "error", err)
		}
		return
	}
	nodeAlias, targetRegion := h.lookupProfileMeta(pr.NodeID, pr.ProfileID)
	alerts := h.diffEng.EvaluateProbeDiff(nodeAlias, prev, pr, targetRegion)
	if len(alerts) > 0 {
		for _, a := range alerts {
			_ = h.store.SaveAlert(a)
		}
		h.dispatchAlerts(alerts)
	}
	h.refreshTodayDailyReport(pr.NodeID, pr.ProfileID, pr.CheckedAt)
}

func (h *Hub) IngestMaintenanceEvent(ev protocol.MaintenanceEventPayload) {
	if strings.HasPrefix(ev.PersonaSummary, "ip_maintenance") || strings.HasPrefix(ev.PersonaSummary, "regional_trust") {
		h.clearPendingTask(ev.NodeID, "ip_maintenance")
	} else {
		h.clearPendingTask(ev.NodeID, "google_remediate")
	}
	if node, err := h.store.GetNodeByID(h.cfg.TenantID, ev.NodeID); err == nil && !node.IsIPCareEnabled() {
		return
	}
	if err := h.store.SaveMaintenanceEvent(h.cfg.TenantID, ev); err != nil && h.logger != nil {
		h.logger.Error("save maintenance event failed", "node_id", ev.NodeID, "error", err)
		return
	}
	h.refreshTodayDailyReport(ev.NodeID, ev.ProfileID, ev.OccurredAt)
}

func (h *Hub) IngestIPChanged(ev protocol.IPChangedPayload) {
	if node, err := h.store.GetNodeByID(h.cfg.TenantID, ev.NodeID); err == nil && !node.IsIPCareEnabled() {
		return
	}
	nodeAlias, _ := h.lookupProfileMeta(ev.NodeID, ev.ProfileID)
	al := h.diffEng.EvaluateIPChange(nodeAlias, ev)
	_ = h.store.SaveAlert(al)
	h.dispatchAlerts([]diffalert.Alert{al})
	h.refreshTodayDailyReport(ev.NodeID, ev.ProfileID, ev.ChangedAt)
}

func (h *Hub) SetDispatcher(d *notifier.Dispatcher) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.dispatcher = d
}

func (h *Hub) dispatchAlerts(alerts []diffalert.Alert) {
	h.mu.RLock()
	d := h.dispatcher
	h.mu.RUnlock()
	if d != nil {
		go d.Dispatch(context.Background(), alerts)
	}
}

func (h *Hub) resolveNodeSecret(nodeID string) string {
	// 1. Prefer unique per-node 256-bit secret provisioned in SQLite
	if dbSecret, exists, err := h.store.GetNodeAuth(h.cfg.TenantID, nodeID); err == nil && exists && dbSecret != "" {
		return dbSecret
	}
	// 2. Fallback to static config node_secrets or global agent_secret
	return h.cfg.StaticSecretForNode(nodeID)
}

// HandleAgentWS authenticates an outbound-initiated Agent WSS connection via per-node HMAC-SHA256 + Nonce,
// and immediately pushes the node's centrally-managed config via MsgConfigSync.
func (h *Hub) HandleAgentWS(w http.ResponseWriter, r *http.Request) {
	nodeID := r.Header.Get(protocol.HeaderNodeID)
	tsStr := r.Header.Get(protocol.HeaderTimestamp)
	nonce := r.Header.Get(protocol.HeaderNonce)
	sig := r.Header.Get(protocol.HeaderSignature)

	secret := h.resolveNodeSecret(nodeID)
	if err := h.nonceGuard.Verify(secret, nodeID, tsStr, nonce, sig); err != nil {
		h.logger.Warn("agent ws handshake rejected", "node_id", nodeID, "remote", r.RemoteAddr, "error", err)
		if errors.Is(err, security.ErrExpiredRequest) {
			w.Header().Set(protocol.HeaderServerTime, strconv.FormatInt(time.Now().UTC().Unix(), 10))
		}
		http.Error(w, "401 Unauthorized: "+err.Error(), http.StatusUnauthorized)
		return
	}

	ws, err := h.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	ws.SetReadLimit(64 << 20)
	ws.SetPongHandler(func(appData string) error {
		if sentNano, pErr := strconv.ParseInt(strings.TrimSpace(appData), 10, 64); pErr == nil && sentNano > 0 {
			rtt := time.Since(time.Unix(0, sentNano))
			h.recordWSSRTT(nodeID, rtt)
		}
		return nil
	})

	connIP := h.extractAgentConnIP(r)
	nowConn := time.Now()
	ac := &agentConn{nodeID: nodeID, conn: ws, clientIP: connIP, connectedAt: nowConn, lastSeen: nowConn.UTC()}
	var replaced *agentConn
	h.mu.Lock()
	if old, exists := h.conns[nodeID]; exists {
		replaced = old
		_ = old.conn.Close()
	}
	h.conns[nodeID] = ac
	wasOffline := h.offlineNot[nodeID]
	h.offlineNot[nodeID] = false
	h.mu.Unlock()
	if replaced != nil {
		// Immediately close all tunnels bound to the replaced WebSocket so pooled SSH clients
		// receive EOF right away instead of hanging on half-open streams after mobile IP/reconnect changes.
		h.closeNodeTunnelsForConn(nodeID, replaced, "agent reconnected")
	}

	h.logger.Info("agent connected via outbound WSS", "node_id", nodeID, "remote", r.RemoteAddr, "client_ip", connIP)
	_ = h.store.SetNodeStatus(h.cfg.TenantID, nodeID, "online")
	// Auto-burn any pending enrollment install token the instant this agent connects securely!
	_ = h.store.RevokeInstallToken(h.cfg.TenantID, nodeID)
	if wasOffline {
		isDevice := false
		if n, gErr := h.store.GetNodeByID(h.cfg.TenantID, nodeID); gErr == nil && protocol.NormalizeNodeRole(n.NodeRole) == protocol.NodeRoleDevice {
			isDevice = true
		}
		if !isDevice {
			al := h.diffEng.EvaluateNodeOffline(nodeID, nodeID, false)
			_ = h.store.SaveAlert(al)
			h.dispatchAlerts([]diffalert.Alert{al})
		}
	}

	// Immediately push centrally-managed profiles to the zero-config Agent!
	if err := h.PushConfigSync(nodeID); err != nil {
		h.logger.Debug("no pre-provisioned config to sync on connect", "node_id", nodeID, "reason", err)
	}
	if h.isPendingFirstTakeover(nodeID) {
		go h.activateFirstFirewallTakeover(nodeID)
	}
	go h.maybeRetryPendingOTA(nodeID, 1500*time.Millisecond)
	if h.TransportPriority() == config.TransportPrioritySmart {
		go func(id string, conn *agentConn) {
			time.Sleep(800 * time.Millisecond)
			_ = conn.writePing([]byte(strconv.FormatInt(time.Now().UnixNano(), 10)))
			h.syncMeshMetricsFromMasterPeers()
		}(nodeID, ac)
	}

	defer func() {
		removed := false
		h.mu.Lock()
		if cur, ok := h.conns[nodeID]; ok && cur == ac {
			delete(h.conns, nodeID)
			removed = true
		}
		h.mu.Unlock()
		// Always tear down tunnels owned by this specific WebSocket (even if already replaced by a newer conn).
		h.closeNodeTunnelsForConn(nodeID, ac, "agent disconnected")
		_ = ws.Close()
		h.logger.Info("agent disconnected", "node_id", nodeID)
		if removed {
			// Flip UI status to offline after a 5s reconnect grace window (20s if OTA updating in-place),
			// while keeping the 90s offline_timeout_sec debounce for Telegram offline alerts!
			go func(id string) {
				wait := 5 * time.Second
				if h.isUpdating(id) {
					wait = 20 * time.Second
				}
				time.Sleep(wait)
				h.mu.RLock()
				_, reconnected := h.conns[id]
				h.mu.RUnlock()
				if !reconnected {
					_ = h.store.SetNodeStatus(h.cfg.TenantID, id, "offline")
					h.clearOfflineNodeMeshRuntime(id)
				}
			}(nodeID)
		}
	}()

	for {
		_, data, err := ws.ReadMessage()
		if err != nil {
			return
		}
		ac.lastSeen = time.Now().UTC()
		h.handleMessage(nodeID, data)
	}
}

// PushConfigSync sends the node's desired profiles, metadata & hub subsystem configs from SQLite to the connected Agent.
func (h *Hub) PushConfigSync(nodeID string) error {
	nodeType, err := h.store.GetNodeType(h.cfg.TenantID, nodeID)
	if err != nil {
		return err
	}
	alias, tags, rev, profiles, err := h.store.GetNodeConfig(h.cfg.TenantID, nodeID)
	if err != nil {
		return err
	}
	if nodeType != "proxy" {
		if node, nErr := h.store.GetNodeByID(h.cfg.TenantID, nodeID); nErr == nil && !node.IsIPCareEnabled() {
			// When IP Care is disabled on an agent machine, always push empty profiles so the
			// agent stops all IP probe/remediation/maintenance loops cleanly.
			profiles = []config.ProfileConfig{}
			if len(node.Profiles) > 0 {
				_ = h.store.ClearNodeRuntimeProfiles(h.cfg.TenantID, nodeID)
			}
		}
	}
	payload := protocol.ConfigSyncPayload{
		Revision:  rev,
		NodeAlias: alias,
		Tags:      tags,
		Profiles:  profiles,
	}
	if nodeType == "proxy" {
		h.mu.RLock()
		lr := h.localRunner
		h.mu.RUnlock()
		if lr != nil {
			return lr.SyncNode(nodeID, payload)
		}
		return nil
	}
	h.enrichConfigSync(nodeID, &payload)
	h.mu.RLock()
	ac, ok := h.conns[nodeID]
	h.mu.RUnlock()
	if !ok {
		return fmt.Errorf("node %s is offline (config saved, will sync on reconnect)", nodeID)
	}
	syncID, _ := security.GenerateSecretHex(8)
	raw, err := protocol.Wrap(protocol.MsgConfigSync, syncID, payload)
	if err != nil {
		return err
	}
	return ac.writeJSON(raw)
}

func (h *Hub) handleMessage(nodeID string, data []byte) {
	var env protocol.Envelope
	if err := json.Unmarshal(data, &env); err != nil {
		h.logger.Warn("invalid envelope from agent", "node_id", nodeID, "error", err)
		return
	}

	switch env.Type {
	case protocol.MsgHeartbeat:
		var hb protocol.HeartbeatPayload
		if err := json.Unmarshal(env.Payload, &hb); err != nil {
			return
		}
		hb.NodeID = nodeID
		sanitizeHeartbeatPublicIPs(&hb)
		fillHeartbeatConnIP(&hb, h.connectedAgentIP(nodeID))
		if hb.DetectedSSHPort < 0 || hb.DetectedSSHPort > 65535 {
			hb.DetectedSSHPort = 0
		}
		if hb.DetectedSSHUser != "" && !isSafeUnixUsername(hb.DetectedSSHUser) {
			hb.DetectedSSHUser = ""
		}
		h.IngestHeartbeat(hb)

	case protocol.MsgProbeResult:
		var pr protocol.ProbeResultPayload
		if err := json.Unmarshal(env.Payload, &pr); err != nil {
			return
		}
		pr.NodeID = nodeID
		h.IngestProbeResult(pr)

	case protocol.MsgMaintenanceEvent:
		var ev protocol.MaintenanceEventPayload
		if err := json.Unmarshal(env.Payload, &ev); err != nil {
			return
		}
		ev.NodeID = nodeID
		h.IngestMaintenanceEvent(ev)

	case protocol.MsgIPChanged:
		var ev protocol.IPChangedPayload
		if err := json.Unmarshal(env.Payload, &ev); err != nil {
			return
		}
		ev.NodeID = nodeID
		h.IngestIPChanged(ev)

	case protocol.MsgCommandAck:
		var ack protocol.CommandAckPayload
		if err := json.Unmarshal(env.Payload, &ack); err == nil {
			h.logger.Info("command ack received", "node_id", nodeID, "cmd_id", ack.CommandID, "ok", ack.OK, "msg", ack.Message)
			low := strings.ToLower(ack.Message)
			if ack.OK {
				if strings.Contains(low, "ota") && strings.Contains(low, "restarting") {
					h.mu.Lock()
					if la, ok := h.liveTasks[nodeID]; ok && la.updatingTarget != "" {
						la.updatingAcked = true
					}
					h.mu.Unlock()
				}
			} else {
				if strings.Contains(low, "ota") || strings.Contains(low, "sha256") || strings.Contains(low, "download") || strings.Contains(low, "executable") {
					h.mu.Lock()
					if la, ok := h.liveTasks[nodeID]; ok {
						clearUpdatingLocked(la)
					}
					h.mu.Unlock()
				}
			}
		}

	case protocol.MsgThreatEvent:
		var ev protocol.ThreatEventPayload
		if err := json.Unmarshal(env.Payload, &ev); err == nil {
			ev.NodeID = nodeID
			h.handleThreatEvent(ev)
		}

	case protocol.MsgRPCResponse:
		var resp protocol.RPCResponsePayload
		if err := json.Unmarshal(env.Payload, &resp); err == nil {
			h.resolveRPCWaiter(nodeID, resp)
		}

	case protocol.MsgTunnelFrame:
		var frame protocol.TunnelFramePayload
		if err := json.Unmarshal(env.Payload, &frame); err == nil {
			h.HandleTunnelFrame(nodeID, frame)
		}
	}
}

func isSafeUnixUsername(u string) bool {
	u = strings.TrimSpace(u)
	if u == "" || len(u) > 32 || u == "." || u == ".." {
		return false
	}
	for _, r := range u {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' || r == '.') {
			return false
		}
	}
	return true
}

func (h *Hub) lookupProfileMeta(nodeID, profileID string) (string, string) {
	nodes, err := h.store.ListNodes(h.cfg.TenantID, "")
	if err != nil {
		return nodeID, ""
	}
	for _, n := range nodes {
		if n.ID == nodeID {
			for _, p := range n.Profiles {
				if p.ID == profileID {
					return n.Alias, p.RegionCode
				}
			}
			return n.Alias, ""
		}
	}
	return nodeID, ""
}

func (h *Hub) SendCommand(nodeID string, cmd protocol.CommandPayload) error {
	if nodeType, err := h.store.GetNodeType(h.cfg.TenantID, nodeID); err == nil && nodeType == "proxy" {
		h.mu.RLock()
		lr := h.localRunner
		h.mu.RUnlock()
		if lr == nil {
			return fmt.Errorf("proxy runner not active")
		}
		if err := lr.HandleCommand(nodeID, cmd); err != nil {
			return err
		}
		h.markCommandStarted(nodeID, cmd)
		return nil
	}
	h.mu.RLock()
	ac, ok := h.conns[nodeID]
	h.mu.RUnlock()
	if !ok {
		return fmt.Errorf("node %s is offline", nodeID)
	}
	cmdID, _ := security.GenerateSecretHex(8)
	raw, err := protocol.Wrap(protocol.MsgCommand, cmdID, cmd)
	if err != nil {
		return err
	}
	if err := ac.writeJSON(raw); err != nil {
		return err
	}
	h.markCommandStarted(nodeID, cmd)
	return nil
}

func isIPCareCommandAction(act protocol.CommandAction) bool {
	switch act {
	case protocol.CmdTriggerProbe,
		protocol.CmdTriggerMaintenance,
		protocol.CmdTriggerIPMaintenance,
		protocol.CmdSetMaintenanceMode:
		return true
	default:
		return false
	}
}

func (h *Hub) BatchCommand(tag string, cmd protocol.CommandPayload) (sent int, failed []string, err error) {
	nodes, err := h.store.ListNodes(h.cfg.TenantID, tag)
	if err != nil {
		return 0, nil, err
	}
	ipCareOnly := isIPCareCommandAction(cmd.Action)
	for _, n := range nodes {
		if ipCareOnly && !n.IsIPCareEnabled() {
			continue
		}
		if sendErr := h.SendCommand(n.ID, cmd); sendErr != nil {
			failed = append(failed, n.ID)
		} else {
			sent++
		}
	}
	return sent, failed, nil
}

func (h *Hub) RunLivenessLoop(ctx context.Context) {
	interval := time.Duration(h.cfg.Heartbeat.CheckIntervalSec) * time.Second
	timeout := time.Duration(h.cfg.Heartbeat.OfflineTimeoutSec) * time.Second
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			h.checkOfflineNodes(timeout)
		}
	}
}

func (h *Hub) checkOfflineNodes(timeout time.Duration) {
	nodes, err := h.store.ListNodes(h.cfg.TenantID, "")
	if err != nil {
		return
	}
	now := time.Now().UTC()
	for _, n := range nodes {
		if n.NodeType == "proxy" || n.Status == "pending" || n.Status == "unconfigured" {
			continue
		}
		h.mu.RLock()
		_, connected := h.conns[n.ID]
		h.mu.RUnlock()
		if connected {
			continue
		}
		if now.Sub(n.LastHeartbeatAt) > timeout {
			if n.Status != "offline" {
				_ = h.store.SetNodeStatus(h.cfg.TenantID, n.ID, "offline")
			}
			h.clearOfflineNodeMeshRuntime(n.ID)
			// Personal terminal devices ("device" role: phones/laptops/WSL) sleep frequently;
			// still mark them offline in the dashboard, but suppress noisy offline alerts.
			if protocol.NormalizeNodeRole(n.NodeRole) == protocol.NodeRoleDevice {
				continue
			}
			h.mu.Lock()
			already := h.offlineNot[n.ID]
			h.offlineNot[n.ID] = true
			h.mu.Unlock()
			if !already {
				al := h.diffEng.EvaluateNodeOffline(n.ID, n.Alias, true)
				_ = h.store.SaveAlert(al)
				h.dispatchAlerts([]diffalert.Alert{al})
			}
		}
	}
}

func (h *Hub) OnlineCount() int {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(h.conns)
}

// clearOfflineNodeMeshRuntime discards stale self-reported EasyTier runtime state for a node
// that has genuinely disconnected, without altering its saved mesh configuration (enabled/IP/role).
func (h *Hub) clearOfflineNodeMeshRuntime(nodeID string) {
	if h == nil || nodeID == "" {
		return
	}
	h.mu.Lock()
	_, connected := h.conns[nodeID]
	if !connected {
		if snap, ok := h.nodeRuntime[nodeID]; ok && snap != nil {
			snap.Mesh = nil
		}
	}
	h.mu.Unlock()
	if connected {
		return
	}
	if mn, err := h.store.GetMeshNode(nodeID); err == nil && mn != nil && mn.Enabled {
		if mn.Status != "offline" || len(mn.Peers) > 0 {
			_ = h.store.UpdateMeshRuntime(nodeID, "offline", nil, "")
		}
	}
}

func (h *Hub) CloseAll() error {
	h.blDiffMu.Lock()
	if h.blDiffTimer != nil {
		h.blDiffTimer.Stop()
		h.blDiffTimer = nil
	}
	h.blDiffAdd = nil
	h.blDiffRemove = nil
	h.blDiffMu.Unlock()
	h.CloseAllSSHTunnelBridges()
	h.mu.Lock()
	defer h.mu.Unlock()
	var errs []error
	for id, ac := range h.conns {
		if err := ac.conn.Close(); err != nil {
			errs = append(errs, err)
		}
		delete(h.conns, id)
	}
	return errors.Join(errs...)
}

// AgentBuildInfo returns the latest reported version, binary SHA256, arch, and OTA updating flag for nodeID.
func (h *Hub) AgentBuildInfo(nodeID string) (version, binarySHA, arch string, updating bool) {
	now := time.Now()
	h.mu.RLock()
	defer h.mu.RUnlock()
	if snap, ok := h.nodeRuntime[nodeID]; ok && snap != nil {
		version = snap.AgentVersion
		binarySHA = snap.BinarySHA256
		arch = snap.Arch
	}
	if la, ok := h.liveTasks[nodeID]; ok && la != nil {
		if la.updatingTarget != "" && now.Before(la.updatingUntil) {
			updating = true
		}
		for _, tk := range la.hbNodeTasks {
			if tk == "updating" {
				updating = true
				break
			}
		}
	}
	return version, binarySHA, arch, updating
}

// sanitizeHeartbeatPublicIPs validates agent-reported public IPs and falls back to public NIC IPv4s
// reported in SysMetrics when no IP-care profile has populated PublicIPv4 yet.
func sanitizeHeartbeatPublicIPs(hb *protocol.HeartbeatPayload) {
	if hb == nil {
		return
	}
	if hb.PublicIPv4 != "" {
		if pub, err := security.ValidatePublicIP(hb.PublicIPv4); err == nil && pub.Is4() {
			hb.PublicIPv4 = pub.String()
		} else {
			hb.PublicIPv4 = ""
		}
	}
	if hb.PublicIPv4 == "" && hb.SysMetrics != nil {
		for _, cand := range hb.SysMetrics.LocalIPv4s {
			if pub, err := security.ValidatePublicIP(cand); err == nil && pub.Is4() {
				hb.PublicIPv4 = pub.String()
				break
			}
		}
	}
	if hb.PublicIPv6 != "" {
		if pub, err := security.ValidatePublicIP(hb.PublicIPv6); err == nil && pub.Is6() {
			hb.PublicIPv6 = pub.String()
		} else {
			hb.PublicIPv6 = ""
		}
	}
	// Backfill PublicIPv4 / PublicIPv6 from agent DetectedIPs (format "publicIP" or "publicIP@localBind")
	// so nodes without IP-care profiles (e.g. dual-stack Azure/Oracle/GCP) still report real public IPv6/IPv4!
	if hb.PublicIPv4 == "" || hb.PublicIPv6 == "" {
		for _, raw := range hb.DetectedIPs {
			cand := strings.TrimSpace(strings.SplitN(raw, "@", 2)[0])
			if pub, err := security.ValidatePublicIP(cand); err == nil {
				if pub.Is4() && hb.PublicIPv4 == "" {
					hb.PublicIPv4 = pub.String()
				} else if pub.Is6() && hb.PublicIPv6 == "" {
					hb.PublicIPv6 = pub.String()
				}
			}
		}
	}
}

func (h *Hub) SetExtractClientIPFunc(fn func(r *http.Request) string) {
	h.mu.Lock()
	h.extractClientIPFn = fn
	h.mu.Unlock()
}

func (h *Hub) SetSecretDecryptor(fn func(stored string) string) {
	h.mu.Lock()
	h.secretDecryptFn = fn
	h.mu.Unlock()
}

func (h *Hub) decryptSecret(stored string) string {
	if stored == "" {
		return ""
	}
	h.mu.RLock()
	fn := h.secretDecryptFn
	h.mu.RUnlock()
	if fn != nil {
		return fn(stored)
	}
	return stored
}

func (h *Hub) extractAgentConnIP(r *http.Request) string {
	h.mu.RLock()
	fn := h.extractClientIPFn
	h.mu.RUnlock()
	raw := ""
	if fn != nil && r != nil {
		raw = strings.TrimSpace(fn(r))
	}
	if raw == "" && r != nil {
		host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
		if err == nil {
			raw = host
		} else {
			raw = strings.TrimSpace(r.RemoteAddr)
		}
	}
	if a, err := netip.ParseAddr(strings.Trim(raw, "[]")); err == nil {
		return a.Unmap().String()
	}
	return ""
}

func (h *Hub) connectedAgentIP(nodeID string) string {
	h.mu.RLock()
	defer h.mu.RUnlock()
	if ac, ok := h.conns[nodeID]; ok && ac != nil {
		return ac.clientIP
	}
	return ""
}

// IsCoHostedLoopbackAgent reports whether nodeID is connected over a loopback address (same host as Master).
func (h *Hub) IsCoHostedLoopbackAgent(nodeID string) bool {
	ip := strings.TrimSpace(h.connectedAgentIP(nodeID))
	if ip == "" {
		return false
	}
	addr, err := netip.ParseAddr(strings.Trim(ip, "[]"))
	return err == nil && addr.IsLoopback()
}

// SetPublicBaseURLProvider registers Master's live public base URL callback so Hub can construct
// built-in WSS 443 mesh relay peer URLs automatically with zero manual configuration.
func (h *Hub) SetPublicBaseURLProvider(fn func() string) {
	h.mu.Lock()
	h.publicBaseURLFn = fn
	h.mu.Unlock()
}

// IsLocalNode reports whether the online Agent connection for nodeID originates from loopback
// (same host as Master, e.g. hostdzire), allowing 0.1ms direct localhost relay dialing.
func (h *Hub) IsLocalNode(nodeID string) bool {
	ip := h.connectedAgentIP(nodeID)
	if ip == "" {
		return false
	}
	addr, err := netip.ParseAddr(ip)
	return err == nil && addr.IsLoopback()
}

// IsConnectedAgentIP reports whether ip matches the authenticated transport IP of any online Agent.
func (h *Hub) IsConnectedAgentIP(ip string) bool {
	target := strings.TrimSpace(ip)
	if target == "" {
		return false
	}
	if a, err := netip.ParseAddr(strings.Trim(target, "[]")); err == nil {
		target = a.Unmap().String()
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	for _, ac := range h.conns {
		if ac != nil && ac.clientIP != "" && ac.clientIP == target {
			return true
		}
	}
	return false
}

func fillHeartbeatConnIP(hb *protocol.HeartbeatPayload, connIP string) {
	if hb == nil || connIP == "" {
		return
	}
	pub, err := security.ValidatePublicIP(connIP)
	if err != nil {
		return
	}
	if pub.Is6() && hb.PublicIPv6 == "" {
		hb.PublicIPv6 = pub.String()
	} else if pub.Is4() && hb.PublicIPv4 == "" {
		hb.PublicIPv4 = pub.String()
	}
}
