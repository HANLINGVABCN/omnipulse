package master

import (
	"context"
	"math"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/config"
)

const (
	smartProbeInterval      = 45 * time.Second
	smartRTTStaleAfter      = 5 * time.Minute
	smartMeshFailCooldown   = 30 * time.Second
	smartMeshMaxLossRate    = 0.05 // >= 5% packet loss -> treat mesh as degraded
	smartSSHMaxBlindMeshMs  = 180.0
	smartDriveMaxMeshMs     = 250.0
	smartHysteresisMinMs    = 15.0
	smartHysteresisRatio    = 0.15
	smartRTTAlpha           = 0.35
)

// NodeTransportMetrics captures per-node live RTT and health telemetry used by Smart Transport mode.
type NodeTransportMetrics struct {
	WSSRTTMs         float64   `json:"wss_rtt_ms,omitempty"`
	WSSUpdatedAt     time.Time `json:"-"`
	MeshRTTMs        float64   `json:"mesh_rtt_ms,omitempty"`
	MeshLossRate     float64   `json:"mesh_loss_rate,omitempty"`
	MeshConnType     string    `json:"mesh_conn_type,omitempty"` // local | p2p | relay | probe
	MeshReachable    *bool     `json:"mesh_reachable,omitempty"`
	MeshUpdatedAt    time.Time `json:"-"`
	MeshFailUntil    time.Time `json:"-"`
	SmartSSHChoice   string    `json:"smart_ssh_choice,omitempty"`   // mesh | wss
	SmartDriveChoice string    `json:"smart_drive_choice,omitempty"` // mesh | wss
}

func smoothRTT(prev, sample float64) float64 {
	if sample <= 0 {
		return prev
	}
	if sample < 0.1 {
		sample = 0.1
	}
	if prev <= 0 {
		r := math.Round(sample*10) / 10
		if r < 0.1 {
			return 0.1
		}
		return r
	}
	v := smartRTTAlpha*sample + (1-smartRTTAlpha)*prev
	r := math.Round(v*10) / 10
	if r < 0.1 {
		return 0.1
	}
	return r
}

func boolPtrCopy(b bool) *bool {
	v := b
	return &v
}

func (h *Hub) ensureRouteMetricsLocked(nodeID string) *NodeTransportMetrics {
	if h.routeMetrics == nil {
		h.routeMetrics = make(map[string]*NodeTransportMetrics)
	}
	m := h.routeMetrics[nodeID]
	if m == nil {
		m = &NodeTransportMetrics{}
		h.routeMetrics[nodeID] = m
	}
	return m
}

func (h *Hub) recordWSSRTT(nodeID string, rtt time.Duration) {
	if h == nil || nodeID == "" || rtt <= 0 || rtt > 30*time.Second {
		return
	}
	ms := float64(rtt.Nanoseconds()) / 1e6
	h.transportMu.Lock()
	m := h.ensureRouteMetricsLocked(nodeID)
	m.WSSRTTMs = smoothRTT(m.WSSRTTMs, ms)
	m.WSSUpdatedAt = time.Now()
	waiters := h.wssPongWaiters[nodeID]
	if len(waiters) > 0 {
		delete(h.wssPongWaiters, nodeID)
	}
	h.transportMu.Unlock()
	for _, ch := range waiters {
		select {
		case ch <- ms:
		default:
		}
	}
}

// MeasureNodeRTTMs returns the live round-trip latency in milliseconds (clamped >= 1ms when measured)
// to an online node, reusing fresh Mesh/WSS telemetry or issuing an on-demand WebSocket Ping/Pong.
func (h *Hub) MeasureNodeRTTMs(ctx context.Context, nodeID string) int {
	if h == nil || nodeID == "" {
		return 0
	}
	now := time.Now()
	if rtm := h.NodeTransportMetricsSnapshot(nodeID); rtm != nil {
		if rtm.MeshRTTMs > 0 && now.Sub(rtm.MeshUpdatedAt) < 2*time.Minute {
			ms := int(math.Round(rtm.MeshRTTMs))
			if ms < 1 {
				ms = 1
			}
			return ms
		}
		if rtm.WSSRTTMs > 0 && now.Sub(rtm.WSSUpdatedAt) < 2*time.Minute {
			ms := int(math.Round(rtm.WSSRTTMs))
			if ms < 1 {
				ms = 1
			}
			return ms
		}
	}

	h.mu.RLock()
	ac := h.conns[nodeID]
	h.mu.RUnlock()
	if ac != nil && ac.conn != nil {
		ch := make(chan float64, 1)
		h.transportMu.Lock()
		if h.wssPongWaiters == nil {
			h.wssPongWaiters = make(map[string][]chan float64)
		}
		h.wssPongWaiters[nodeID] = append(h.wssPongWaiters[nodeID], ch)
		h.transportMu.Unlock()

		if err := ac.writePing([]byte(strconv.FormatInt(time.Now().UnixNano(), 10))); err == nil {
			timer := time.NewTimer(2 * time.Second)
			defer timer.Stop()
			select {
			case msVal := <-ch:
				ms := int(math.Round(msVal))
				if ms < 1 {
					ms = 1
				}
				return ms
			case <-timer.C:
			case <-ctx.Done():
			}
		}
		// Clean up waiter on timeout/error
		h.transportMu.Lock()
		list := h.wssPongWaiters[nodeID]
		for i, w := range list {
			if w == ch {
				h.wssPongWaiters[nodeID] = append(list[:i], list[i+1:]...)
				break
			}
		}
		h.transportMu.Unlock()
	}

	// Fallback to any historical cached RTT if on-demand ping timed out
	if rtm := h.NodeTransportMetricsSnapshot(nodeID); rtm != nil {
		if rtm.MeshRTTMs > 0 {
			ms := int(math.Round(rtm.MeshRTTMs))
			if ms < 1 {
				ms = 1
			}
			return ms
		}
		if rtm.WSSRTTMs > 0 {
			ms := int(math.Round(rtm.WSSRTTMs))
			if ms < 1 {
				ms = 1
			}
			return ms
		}
	}
	return 0
}

func (h *Hub) recordMeshProbeResult(nodeID string, rttMs, lossRate float64, connType string, reachable bool) {
	if h == nil || nodeID == "" {
		return
	}
	now := time.Now()
	h.transportMu.Lock()
	m := h.ensureRouteMetricsLocked(nodeID)
	m.MeshReachable = boolPtrCopy(reachable)
	m.MeshUpdatedAt = now
	if reachable {
		if rttMs > 0 {
			m.MeshRTTMs = smoothRTT(m.MeshRTTMs, rttMs)
		}
		if lossRate >= 0 {
			m.MeshLossRate = lossRate
		}
		if connType != "" {
			m.MeshConnType = connType
		}
		m.MeshFailUntil = time.Time{}
	} else {
		m.MeshFailUntil = now.Add(smartMeshFailCooldown)
	}
	h.transportMu.Unlock()
}

func (h *Hub) recordMeshDialFailure(nodeID string) {
	if h == nil || nodeID == "" {
		return
	}
	now := time.Now()
	h.transportMu.Lock()
	m := h.ensureRouteMetricsLocked(nodeID)
	m.MeshReachable = boolPtrCopy(false)
	m.MeshFailUntil = now.Add(smartMeshFailCooldown)
	m.MeshUpdatedAt = now
	h.transportMu.Unlock()
}

func (h *Hub) clearMeshFailure(nodeID string) {
	if h == nil || nodeID == "" {
		return
	}
	h.transportMu.Lock()
	delete(h.meshDriveBackoff, nodeID)
	if m := h.routeMetrics[nodeID]; m != nil {
		m.MeshFailUntil = time.Time{}
	}
	h.transportMu.Unlock()
}

// NodeTransportMetricsSnapshot returns a safe copy of live smart-routing telemetry for nodeID.
func (h *Hub) NodeTransportMetricsSnapshot(nodeID string) *NodeTransportMetrics {
	if h == nil || nodeID == "" {
		return nil
	}
	h.transportMu.RLock()
	m := h.routeMetrics[nodeID]
	if m == nil {
		h.transportMu.RUnlock()
		return nil
	}
	cp := *m
	if m.MeshReachable != nil {
		cp.MeshReachable = boolPtrCopy(*m.MeshReachable)
	}
	h.transportMu.RUnlock()
	return &cp
}

func (h *Hub) triggerSmartProbe() {
	if h == nil || h.smartProbeTrigger == nil {
		return
	}
	select {
	case h.smartProbeTrigger <- struct{}{}:
	default:
	}
}

// RunTransportProberLoop periodically measures WSS Ping/Pong RTT and EasyTier Mesh RTT
// while TransportPriority == "smart". It performs zero work in wss_first / mesh_first modes.
func (h *Hub) RunTransportProberLoop(ctx context.Context) {
	if h == nil {
		return
	}
	tk := time.NewTicker(smartProbeInterval)
	defer tk.Stop()

	if h.TransportPriority() == config.TransportPrioritySmart {
		go h.ProbeAllSmartNodes(ctx)
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-h.smartProbeTrigger:
			if h.TransportPriority() == config.TransportPrioritySmart {
				h.ProbeAllSmartNodes(ctx)
			}
		case <-tk.C:
			if h.TransportPriority() == config.TransportPrioritySmart {
				h.ProbeAllSmartNodes(ctx)
			}
		}
	}
}

// localHostIPSet returns all non-loopback unicast IPv4/IPv6 addresses configured on Master's host interfaces.
func localHostIPSet() map[string]bool {
	out := make(map[string]bool)
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return out
	}
	for _, a := range addrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if ip != nil && !ip.IsLoopback() {
			out[ip.String()] = true
		}
	}
	return out
}

// syncMeshMetricsFromMasterPeers ingests real Master -> Peer EasyTier latency and loss rates
// directly from the Master host's own EasyTier Agent peer table (zero extra network packets, zero sshd log noise).
func (h *Hub) syncMeshMetricsFromMasterPeers() map[string]bool {
	localIPs := localHostIPSet()
	covered := make(map[string]bool)
	if len(localIPs) == 0 {
		return covered
	}

	// Find Master's own running EasyTier runtime snapshot
	h.mu.RLock()
	var masterMeshPeers []struct {
		meshIP   string
		latMs    float64
		lossRate float64
		connType string
	}
	masterHasMesh := false
	for _, snap := range h.nodeRuntime {
		if snap == nil || snap.Mesh == nil || !snap.Mesh.Running {
			continue
		}
		selfIP := strings.TrimSpace(snap.Mesh.MeshIP)
		if selfIP == "" && snap.Mesh.Self != nil {
			selfIP = strings.TrimSpace(snap.Mesh.Self.MeshIP)
		}
		if selfIP != "" && localIPs[selfIP] {
			masterHasMesh = true
			for _, p := range snap.Mesh.Peers {
				pIP := strings.TrimSpace(p.MeshIP)
				if pIP == "" {
					continue
				}
				masterMeshPeers = append(masterMeshPeers, struct {
					meshIP   string
					latMs    float64
					lossRate float64
					connType string
				}{
					meshIP:   pIP,
					latMs:    p.LatencyMs,
					lossRate: p.LossRate,
					connType: strings.TrimSpace(p.ConnType),
				})
			}
			break
		}
	}
	h.mu.RUnlock()

	if !masterHasMesh {
		return covered
	}

	peerByIP := make(map[string]struct {
		latMs    float64
		lossRate float64
		connType string
	}, len(masterMeshPeers))
	for _, p := range masterMeshPeers {
		peerByIP[p.meshIP] = struct {
			latMs    float64
			lossRate float64
			connType string
		}{latMs: p.latMs, lossRate: p.lossRate, connType: p.connType}
	}

	meshNodes, err := h.store.ListMeshNodes()
	if err != nil {
		return covered
	}
	for _, mn := range meshNodes {
		if !mn.Enabled || mn.Status != "running" {
			continue
		}
		ip := strings.TrimSpace(mn.MeshIP)
		if ip == "" {
			continue
		}
		if localIPs[ip] {
			// Target node IS the Master host itself
			h.recordMeshProbeResult(mn.NodeID, 0.2, 0, "local", true)
			covered[mn.NodeID] = true
			continue
		}
		if p, ok := peerByIP[ip]; ok {
			// EasyTier peer table confirms Master has an active route to this peer
			h.recordMeshProbeResult(mn.NodeID, p.latMs, p.lossRate, p.connType, true)
			covered[mn.NodeID] = true
		}
	}
	return covered
}

// ProbeAllSmartNodes refreshes WSS Ping/Pong RTT and EasyTier Mesh reachability/RTT
// for online nodes. Never dials port 22 on a timer (zero sshd log noise).
func (h *Hub) ProbeAllSmartNodes(ctx context.Context) {
	if h == nil {
		return
	}
	coveredMesh := h.syncMeshMetricsFromMasterPeers()

	h.mu.RLock()
	onlineIDs := make([]string, 0, len(h.conns))
	conns := make(map[string]*agentConn, len(h.conns))
	for id, ac := range h.conns {
		onlineIDs = append(onlineIDs, id)
		conns[id] = ac
	}
	h.mu.RUnlock()

	var wg sync.WaitGroup
	for _, id := range onlineIDs {
		ac := conns[id]
		if ac != nil {
			_ = ac.writePing([]byte(strconv.FormatInt(time.Now().UnixNano(), 10)))
		}
		if coveredMesh[id] {
			continue
		}
		// Fallback lightweight probe ONLY against safe non-SSH Drive mesh listener (never port 22!)
		mn, err := h.store.GetMeshNode(id)
		if err != nil || mn == nil || !mn.Enabled || mn.Status != "running" || strings.TrimSpace(mn.MeshIP) == "" {
			continue
		}
		di, dErr := h.store.GetDriveInstance(id)
		if dErr != nil || di == nil || !di.Enabled {
			continue
		}
		meshIP := strings.TrimSpace(mn.MeshIP)
		port := h.driveMeshPort(id)
		wg.Add(1)
		go func(nodeID, ip string, p int) {
			defer wg.Done()
			pCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
			defer cancel()
			t0 := time.Now()
			d := &net.Dialer{Timeout: 1500 * time.Millisecond}
			c, dialErr := d.DialContext(pCtx, "tcp", net.JoinHostPort(ip, strconv.Itoa(p)))
			if dialErr != nil {
				h.recordMeshProbeResult(nodeID, 0, 1, "probe", false)
				return
			}
			rttMs := float64(time.Since(t0).Nanoseconds()) / 1e6
			_ = c.Close()
			h.recordMeshProbeResult(nodeID, rttMs, 0, "probe", true)
		}(id, meshIP, port)
	}
	wg.Wait()
}

// ProbeNodeTransport sends an immediate WSS ping (and safe Drive mesh probe if applicable) for a single node.
func (h *Hub) ProbeNodeTransport(ctx context.Context, nodeID string) {
	if h == nil || nodeID == "" {
		return
	}
	h.mu.RLock()
	ac := h.conns[nodeID]
	h.mu.RUnlock()
	if ac != nil {
		_ = ac.writePing([]byte(strconv.FormatInt(time.Now().UnixNano(), 10)))
	}
	covered := h.syncMeshMetricsFromMasterPeers()
	if covered[nodeID] {
		return
	}
	mn, err := h.store.GetMeshNode(nodeID)
	if err != nil || mn == nil || !mn.Enabled || mn.Status != "running" || strings.TrimSpace(mn.MeshIP) == "" {
		return
	}
	di, dErr := h.store.GetDriveInstance(nodeID)
	if dErr != nil || di == nil || !di.Enabled {
		return
	}
	pCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	t0 := time.Now()
	d := &net.Dialer{Timeout: 1500 * time.Millisecond}
	c, dialErr := d.DialContext(pCtx, "tcp", net.JoinHostPort(strings.TrimSpace(mn.MeshIP), strconv.Itoa(h.driveMeshPort(nodeID))))
	if dialErr != nil {
		h.recordMeshProbeResult(nodeID, 0, 1, "probe", false)
		return
	}
	rttMs := float64(time.Since(t0).Nanoseconds()) / 1e6
	_ = c.Close()
	h.recordMeshProbeResult(nodeID, rttMs, 0, "probe", true)
}

func smartHysteresisMargin(baseMs float64) float64 {
	m := baseMs * smartHysteresisRatio
	if m < smartHysteresisMinMs {
		return smartHysteresisMinMs
	}
	return m
}

// ShouldPreferMeshForSSH decides whether SSH should dial EasyTier Mesh before Agent WSS Tunnel.
//   - wss_first:  false
//   - mesh_first: true
//   - smart:      per-node RTT comparison with anti-flap hysteresis + health/loss guard
func (h *Hub) ShouldPreferMeshForSSH(nodeID string) bool {
	mode := h.TransportPriority()
	switch mode {
	case config.TransportPriorityWSSFirst:
		return false
	case config.TransportPriorityMeshFirst:
		return true
	case config.TransportPrioritySmart:
		return h.evalSmartSSHPreferMesh(nodeID)
	default:
		return false
	}
}

func (h *Hub) evalSmartSSHPreferMesh(nodeID string) bool {
	mn, err := h.store.GetMeshNode(nodeID)
	if err != nil || mn == nil || !mn.Enabled || mn.Status != "running" || strings.TrimSpace(mn.MeshIP) == "" {
		return false
	}

	now := time.Now()
	h.transportMu.Lock()
	defer h.transportMu.Unlock()

	m := h.ensureRouteMetricsLocked(nodeID)
	if !m.MeshFailUntil.IsZero() && now.Before(m.MeshFailUntil) {
		m.SmartSSHChoice = "wss"
		return false
	}

	meshFresh := !m.MeshUpdatedAt.IsZero() && now.Sub(m.MeshUpdatedAt) <= smartRTTStaleAfter
	wssFresh := !m.WSSUpdatedAt.IsZero() && now.Sub(m.WSSUpdatedAt) <= smartRTTStaleAfter

	// If Mesh was explicitly probed unreachable or has high packet loss, stick to WSS
	if meshFresh && m.MeshReachable != nil && !*m.MeshReachable {
		m.SmartSSHChoice = "wss"
		return false
	}
	if meshFresh && m.MeshLossRate >= smartMeshMaxLossRate {
		m.SmartSSHChoice = "wss"
		return false
	}

	var preferMesh bool
	switch {
	case meshFresh && m.MeshRTTMs > 0 && wssFresh && m.WSSRTTMs > 0:
		margin := smartHysteresisMargin(m.WSSRTTMs)
		switch m.SmartSSHChoice {
		case "mesh":
			// Stay on Mesh unless Mesh becomes meaningfully slower than WSS
			preferMesh = m.MeshRTTMs <= m.WSSRTTMs+margin
		case "wss":
			// Switch to Mesh only when Mesh is meaningfully faster than WSS
			preferMesh = m.MeshRTTMs < m.WSSRTTMs-margin
		default:
			// Initial decision: tie goes to Mesh (dedicated TCP, offloads WSS)
			preferMesh = m.MeshRTTMs <= m.WSSRTTMs
		}
	case meshFresh && m.MeshReachable != nil && *m.MeshReachable && m.MeshRTTMs > 0:
		preferMesh = m.MeshRTTMs <= smartSSHMaxBlindMeshMs
	default:
		// No fresh telemetry yet: default safely to WSS until first probe completes
		preferMesh = false
	}

	if preferMesh {
		m.SmartSSHChoice = "mesh"
	} else {
		m.SmartSSHChoice = "wss"
	}
	return preferMesh
}

// ShouldPreferMeshForDrive decides whether Drive RPC / cross-node transfers should use EasyTier Mesh first.
//   - wss_first:  false
//   - mesh_first: true
//   - smart:      offloads bulk Drive traffic to EasyTier Mesh whenever Mesh is healthy & not severely detoured
func (h *Hub) ShouldPreferMeshForDrive(nodeID string) bool {
	mode := h.TransportPriority()
	switch mode {
	case config.TransportPriorityWSSFirst:
		return false
	case config.TransportPriorityMeshFirst:
		return true
	case config.TransportPrioritySmart:
		return h.evalSmartDrivePreferMesh(nodeID)
	default:
		return false
	}
}

func (h *Hub) evalSmartDrivePreferMesh(nodeID string) bool {
	mn, err := h.store.GetMeshNode(nodeID)
	if err != nil || mn == nil || !mn.Enabled || mn.Status != "running" || strings.TrimSpace(mn.MeshIP) == "" {
		return false
	}

	now := time.Now()
	h.transportMu.Lock()
	defer h.transportMu.Unlock()

	m := h.ensureRouteMetricsLocked(nodeID)
	if !m.MeshFailUntil.IsZero() && now.Before(m.MeshFailUntil) {
		m.SmartDriveChoice = "wss"
		return false
	}
	if until, ok := h.meshDriveBackoff[nodeID]; ok && now.Before(until) {
		m.SmartDriveChoice = "wss"
		return false
	}

	meshFresh := !m.MeshUpdatedAt.IsZero() && now.Sub(m.MeshUpdatedAt) <= smartRTTStaleAfter
	wssFresh := !m.WSSUpdatedAt.IsZero() && now.Sub(m.WSSUpdatedAt) <= smartRTTStaleAfter

	if !meshFresh || m.MeshReachable == nil || !*m.MeshReachable {
		m.SmartDriveChoice = "wss"
		return false
	}
	if m.MeshLossRate >= smartMeshMaxLossRate {
		m.SmartDriveChoice = "wss"
		return false
	}

	preferMesh := true
	if m.MeshRTTMs > smartDriveMaxMeshMs {
		preferMesh = false
	} else if wssFresh && m.WSSRTTMs > 0 && m.MeshRTTMs > 0 {
		// Avoid severely detoured mesh paths while still preferring Mesh for bulk offloading
		detourCap := math.Max(m.WSSRTTMs*2.5, m.WSSRTTMs+80.0)
		if m.MeshRTTMs > detourCap {
			preferMesh = false
		}
	}

	if preferMesh {
		m.SmartDriveChoice = "mesh"
	} else {
		m.SmartDriveChoice = "wss"
	}
	return preferMesh
}
