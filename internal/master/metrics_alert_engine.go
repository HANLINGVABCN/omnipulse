package master

import (
	"context"
	"fmt"
	"math"
	"strings"
	"sync"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/diffalert"
	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
	"github.com/HANLINGVABCN/omnipulse/internal/storage"
)

type alertRuleEvalState struct {
	breachSince time.Time
	firing      bool
	lastAlertAt time.Time
	lastValue   float64
	nodeAlias   string
	ruleName    string
	metric      string
	severity    string
}

type quotaTrackState struct {
	lastUptimeSec int64
	rxDropStreak  int
	txDropStreak  int
}

type MetricsAlertEngine struct {
	srv *Server

	persistMu     sync.Mutex
	lastPersistAt map[string]time.Time
	quotaLock     sync.Mutex
	quotaStates   map[string]*quotaTrackState

	ruleMu     sync.Mutex
	ruleStates map[string]*alertRuleEvalState // key: ruleID + "|" + nodeID
}

func NewMetricsAlertEngine(s *Server) *MetricsAlertEngine {
	return &MetricsAlertEngine{
		srv:           s,
		lastPersistAt: make(map[string]time.Time),
		quotaStates:   make(map[string]*quotaTrackState),
		ruleStates:    make(map[string]*alertRuleEvalState),
	}
}

// WithQuotaLock serializes API-initiated quota mutations with live heartbeat accounting
// and optionally resets drop-streak tracking for the node.
func (e *MetricsAlertEngine) WithQuotaLock(nodeID string, resetTrack bool, fn func()) {
	if e == nil {
		fn()
		return
	}
	e.quotaLock.Lock()
	defer e.quotaLock.Unlock()
	if resetTrack && nodeID != "" && e.quotaStates != nil {
		if st, ok := e.quotaStates[nodeID]; ok {
			st.rxDropStreak = 0
			st.txDropStreak = 0
		}
	}
	fn()
}

// OnMetricsSample is invoked whenever a node reports fresh SysMetrics.
func (e *MetricsAlertEngine) OnMetricsSample(nodeID string, m *protocol.SysMetrics) {
	if e == nil || e.srv == nil || nodeID == "" || m == nil {
		return
	}
	now := time.Now().UTC()

	// 1. Throttled SQLite persistence (1 point per minute per node)
	shouldPersist := false
	e.persistMu.Lock()
	if last, ok := e.lastPersistAt[nodeID]; !ok || now.Sub(last) >= 55*time.Second {
		e.lastPersistAt[nodeID] = now
		shouldPersist = true
	}
	e.persistMu.Unlock()

	if shouldPersist {
		memPct := 0.0
		if m.MemTotal > 0 {
			memPct = math.Round(float64(m.MemUsed)*10000.0/float64(m.MemTotal)) / 100.0
		}
		diskPct := 0.0
		if m.DiskTotal > 0 {
			diskPct = math.Round(float64(m.DiskUsed)*10000.0/float64(m.DiskTotal)) / 100.0
		}
		var meshRTT, wssRTT float64
		if rtm := e.srv.hub.NodeTransportMetricsSnapshot(nodeID); rtm != nil {
			meshRTT = rtm.MeshRTTMs
			wssRTT = rtm.WSSRTTMs
		}
		pt := storage.NodeMetricPoint{
			TS:            now.Unix(),
			NodeID:        nodeID,
			CPU:           math.Round(m.CPUPercent*100) / 100,
			MemPct:        memPct,
			MemUsed:       m.MemUsed,
			MemTotal:      m.MemTotal,
			DiskPct:       diskPct,
			DiskUsed:      m.DiskUsed,
			DiskTotal:     m.DiskTotal,
			NetRxRate:     m.NetRxRate,
			NetTxRate:     m.NetTxRate,
			DiskReadRate:  m.DiskReadRate,
			DiskWriteRate: m.DiskWriteRate,
			Load1:         math.Round(m.Load1*100) / 100,
			TCPConns:      m.TCPConns,
			MeshRTTMs:     meshRTT,
			WSSRTTMs:      wssRTT,
		}
		if err := e.srv.store.InsertNodeMetricRaw(pt); err != nil && e.srv.logger != nil {
			e.srv.logger.Debug("persist raw metric failed", "node_id", nodeID, "error", err)
		}
	}

	// 2. Update monthly traffic quota accounting if configured on this node.
	e.updateNodeTrafficQuota(nodeID, m.NetRxBytes, m.NetTxBytes, m.BootUptimeSec, now)
}

func computeBillingCycle(now time.Time, loc *time.Location, resetDay int) (cycleKey string, nextReset time.Time) {
	if loc == nil {
		loc = time.FixedZone("CST", 8*3600)
	}
	if resetDay < 1 || resetDay > 28 {
		resetDay = 1
	}
	local := now.In(loc)
	y, mo, d := local.Date()
	var startYear int
	var startMonth time.Month
	if d >= resetDay {
		startYear, startMonth = y, mo
	} else {
		prev := time.Date(y, mo, 1, 0, 0, 0, 0, loc).AddDate(0, -1, 0)
		startYear, startMonth = prev.Year(), prev.Month()
	}
	cycleStart := time.Date(startYear, startMonth, resetDay, 0, 0, 0, 0, loc)
	nextReset = cycleStart.AddDate(0, 1, 0)
	cycleKey = cycleStart.Format("2006-01-02")
	return cycleKey, nextReset
}

func (e *MetricsAlertEngine) updateNodeTrafficQuota(nodeID string, rawRx, rawTx uint64, bootUptimeSec int64, now time.Time) {
	if rawRx == 0 && rawTx == 0 {
		return
	}
	e.quotaLock.Lock()
	defer e.quotaLock.Unlock()

	if e.quotaStates == nil {
		e.quotaStates = make(map[string]*quotaTrackState)
	}
	st := e.quotaStates[nodeID]
	if st == nil {
		st = &quotaTrackState{}
		e.quotaStates[nodeID] = st
	}

	q, err := e.srv.store.GetNodeTrafficQuota(nodeID)
	if err != nil || q == nil {
		if bootUptimeSec > 0 {
			st.lastUptimeSec = bootUptimeSec
		}
		return
	}

	loc := e.srv.reportLocation()
	cycleKey, _ := computeBillingCycle(now, loc, q.ResetDay)

	rolledOver := false
	needAutoResume := false
	var resumeProtos []string

	if q.CycleKey == "" {
		q.CycleKey = cycleKey
		q.LastRawRx = rawRx
		q.LastRawTx = rawTx
		st.rxDropStreak = 0
		st.txDropStreak = 0
		if bootUptimeSec > 0 {
			st.lastUptimeSec = bootUptimeSec
		}
		_ = e.srv.store.UpsertNodeTrafficQuota(*q)
		return
	}
	if q.CycleKey != cycleKey {
		// New billing month!
		rolledOver = true
		if len(q.PausedProtocols) > 0 {
			needAutoResume = true
			resumeProtos = append([]string(nil), q.PausedProtocols...)
		}
		q.CycleKey = cycleKey
		q.AccRx = 0
		q.AccTx = 0
		q.LastRawRx = rawRx
		q.LastRawTx = rawTx
		q.WarnSentCycle = ""
		q.CritSentCycle = ""
		q.PausedCycle = ""
		q.PausedProtocols = []string{}
		st.rxDropStreak = 0
		st.txDropStreak = 0
	} else {
		// Distinguish genuine host reboot from out-of-order samples or virtual NIC removal.
		// Never blindly add the entire cumulative raw counter on small counter dips!
		confirmedReboot := false
		if bootUptimeSec > 0 {
			if st.lastUptimeSec > 0 {
				confirmedReboot = bootUptimeSec+30 < st.lastUptimeSec
			} else {
				// Fresh Master boot without previous uptime snapshot: only treat as reboot
				// when host booted very recently (<10m) AND counters dropped dramatically.
				confirmedReboot = bootUptimeSec < 600 &&
					((q.LastRawRx > 0 && rawRx < q.LastRawRx/2) || (q.LastRawTx > 0 && rawTx < q.LastRawTx/2))
			}
		} else {
			// Legacy agent or test sample without BootUptimeSec: require BOTH counters to drop
			// sharply (>50%) to qualify as a host reboot rather than a minor out-of-order dip.
			confirmedReboot = (q.LastRawRx > 0 && rawRx < q.LastRawRx/2) &&
				(q.LastRawTx > 0 && rawTx < q.LastRawTx/2)
		}

		if rawRx >= q.LastRawRx {
			q.AccRx += rawRx - q.LastRawRx
			q.LastRawRx = rawRx
			st.rxDropStreak = 0
		} else if confirmedReboot {
			q.AccRx += rawRx
			q.LastRawRx = rawRx
			st.rxDropStreak = 0
		} else {
			// Non-reboot counter dip (out-of-order packet, virtual NIC destroyed, or agent NIC filter upgrade):
			// ignore single transient dip; on 2 consecutive dips, silently re-baseline without adding rawRx.
			st.rxDropStreak++
			if st.rxDropStreak >= 2 {
				q.LastRawRx = rawRx
				st.rxDropStreak = 0
			}
		}

		if rawTx >= q.LastRawTx {
			q.AccTx += rawTx - q.LastRawTx
			q.LastRawTx = rawTx
			st.txDropStreak = 0
		} else if confirmedReboot {
			q.AccTx += rawTx
			q.LastRawTx = rawTx
			st.txDropStreak = 0
		} else {
			st.txDropStreak++
			if st.txDropStreak >= 2 {
				q.LastRawTx = rawTx
				st.txDropStreak = 0
			}
		}
	}
	if bootUptimeSec > 0 {
		st.lastUptimeSec = bootUptimeSec
	}

	if err := e.srv.store.UpsertNodeTrafficQuota(*q); err != nil {
		return
	}

	if needAutoResume && len(resumeProtos) > 0 {
		go e.resumeProtocolsOnCycleReset(nodeID, resumeProtos, cycleKey)
	}
	if rolledOver || !q.Enabled || q.LimitBytes == 0 {
		return
	}

	pct := q.UsagePct()
	nodeAlias := nodeID
	var protectedLock bool
	if n, err := e.srv.store.GetNodeByID(e.srv.cfg.TenantID, nodeID); err == nil && n != nil {
		if n.Alias != "" {
			nodeAlias = n.Alias
		}
		protectedLock = n.ProtectedLock
	}

	var toDispatch []diffalert.Alert
	changed := false

	// Configurable auto-pause threshold (defaults to 100%, user-editable e.g. 90% / 95% / 98%)
	triggerPct := 100.0
	if q.AutoPauseProxy {
		triggerPct = q.EffectiveAutoPausePct()
	}
	if pct >= triggerPct && q.PausedCycle != cycleKey {
		q.PausedCycle = cycleKey
		changed = true
		msg := fmt.Sprintf("节点 %s 本计费周期 (%s) 流量已达 %s / %s (%.1f%%，计费方向: %s)",
			nodeAlias, cycleKey, formatBytesShort(q.UsedBytes()), formatBytesShort(q.LimitBytes), pct, q.Direction)
		title := fmt.Sprintf("月流量配额已用尽: %s (%.1f%%)", nodeAlias, pct)
		if q.AutoPauseProxy {
			title = fmt.Sprintf("月流量触发暂停保护 (≥%.0f%%): %s (%.1f%%)", triggerPct, nodeAlias, pct)
			if protectedLock {
				msg += fmt.Sprintf("；已达 %.0f%% 停机保护阈值，但节点开启了高敏保护锁，未自动暂停代理，请人工处理。", triggerPct)
			} else {
				paused, pauseErr := e.pauseNodeProxies(nodeID)
				if pauseErr != nil {
					msg += "；自动暂停代理失败: " + pauseErr.Error()
				} else if len(paused) > 0 {
					q.PausedProtocols = paused
					msg += fmt.Sprintf("；已达 %.0f%% 阈值并自动暂停代理协议 (%s) 防止超额停机，下个账单日将自动恢复。", triggerPct, strings.Join(paused, ", "))
				} else {
					msg += fmt.Sprintf("；已达 %.0f%% 阈值（当前节点无运行中的代理协议）。", triggerPct)
				}
			}
		}
		a := diffalert.Alert{
			TenantID:  e.srv.cfg.TenantID,
			NodeID:    nodeID,
			Severity:  "CRITICAL",
			Kind:      "TRAFFIC_QUOTA_EXCEEDED",
			Title:     title,
			Message:   msg,
			CreatedAt: now,
		}
		_ = e.srv.store.SaveAlert(a)
		toDispatch = append(toDispatch, a)
	} else if pct >= q.CritPct && q.CritSentCycle != cycleKey {
		q.CritSentCycle = cycleKey
		changed = true
		a := diffalert.Alert{
			TenantID:  e.srv.cfg.TenantID,
			NodeID:    nodeID,
			Severity:  "CRITICAL",
			Kind:      "TRAFFIC_QUOTA_CRIT",
			Title:     fmt.Sprintf("月流量高危预警: %s (%.1f%%)", nodeAlias, pct),
			Message:   fmt.Sprintf("节点 %s 本周期已用流量 %s / %s (%.1f%% >= %.0f%% 紧急阈值)", nodeAlias, formatBytesShort(q.UsedBytes()), formatBytesShort(q.LimitBytes), pct, q.CritPct),
			CreatedAt: now,
		}
		_ = e.srv.store.SaveAlert(a)
		toDispatch = append(toDispatch, a)
	} else if pct >= q.WarnPct && q.WarnSentCycle != cycleKey {
		q.WarnSentCycle = cycleKey
		changed = true
		a := diffalert.Alert{
			TenantID:  e.srv.cfg.TenantID,
			NodeID:    nodeID,
			Severity:  "WARN",
			Kind:      "TRAFFIC_QUOTA_WARN",
			Title:     fmt.Sprintf("月流量配额提醒: %s (%.1f%%)", nodeAlias, pct),
			Message:   fmt.Sprintf("节点 %s 本周期已用流量 %s / %s (%.1f%% >= %.0f%% 预警阈值)", nodeAlias, formatBytesShort(q.UsedBytes()), formatBytesShort(q.LimitBytes), pct, q.WarnPct),
			CreatedAt: now,
		}
		_ = e.srv.store.SaveAlert(a)
		toDispatch = append(toDispatch, a)
	}

	if changed {
		_ = e.srv.store.UpsertNodeTrafficQuota(*q)
	}
	if len(toDispatch) > 0 {
		e.srv.hub.dispatchAlerts(toDispatch)
	}
}

func (e *MetricsAlertEngine) pauseNodeProxies(nodeID string) ([]string, error) {
	inbounds, err := e.srv.store.ListProxyInbounds(nodeID)
	if err != nil {
		return nil, err
	}
	paused := make([]string, 0)
	for _, inb := range inbounds {
		if !inb.Enabled {
			continue
		}
		inb.Enabled = false
		if err := e.srv.store.UpsertProxyInbound(inb); err != nil {
			return paused, err
		}
		paused = append(paused, inb.Protocol)
	}
	if len(paused) == 0 {
		return paused, nil
	}
	e.srv.syncProxyFirewallPorts(nodeID)
	_ = e.srv.hub.PushProxyNode(nodeID)
	return paused, nil
}

func (e *MetricsAlertEngine) ResumeAutoPausedProxies(nodeID string) ([]string, error) {
	e.quotaLock.Lock()
	q, err := e.srv.store.GetNodeTrafficQuota(nodeID)
	if err != nil || q == nil {
		e.quotaLock.Unlock()
		return nil, fmt.Errorf("未配置月流量配额")
	}
	protos := append([]string(nil), q.PausedProtocols...)
	q.PausedProtocols = []string{}
	_ = e.srv.store.UpsertNodeTrafficQuota(*q)
	e.quotaLock.Unlock()

	return e.restoreProtocols(nodeID, protos)
}

func (e *MetricsAlertEngine) resumeProtocolsOnCycleReset(nodeID string, protos []string, cycleKey string) {
	restored, err := e.restoreProtocols(nodeID, protos)
	nodeAlias := nodeID
	if n, nErr := e.srv.store.GetNodeByID(e.srv.cfg.TenantID, nodeID); nErr == nil && n != nil && n.Alias != "" {
		nodeAlias = n.Alias
	}
	msg := fmt.Sprintf("节点 %s 进入新计费周期 (%s)，月流量已自动清零", nodeAlias, cycleKey)
	if err != nil {
		msg += "；自动恢复代理失败: " + err.Error()
	} else if len(restored) > 0 {
		msg += fmt.Sprintf("；已自动恢复上周期暂停的代理协议 (%s)。", strings.Join(restored, ", "))
	}
	a := diffalert.Alert{
		TenantID:  e.srv.cfg.TenantID,
		NodeID:    nodeID,
		Severity:  "INFO",
		Kind:      "TRAFFIC_QUOTA_RESET",
		Title:     fmt.Sprintf("月流量配额已重置: %s", nodeAlias),
		Message:   msg,
		CreatedAt: time.Now().UTC(),
	}
	_ = e.srv.store.SaveAlert(a)
	e.srv.hub.dispatchAlerts([]diffalert.Alert{a})
}

func (e *MetricsAlertEngine) restoreProtocols(nodeID string, protos []string) ([]string, error) {
	if len(protos) == 0 {
		return nil, nil
	}
	want := make(map[string]bool, len(protos))
	for _, p := range protos {
		want[p] = true
	}
	inbounds, err := e.srv.store.ListProxyInbounds(nodeID)
	if err != nil {
		return nil, err
	}
	restored := make([]string, 0, len(protos))
	for _, inb := range inbounds {
		if want[inb.Protocol] && !inb.Enabled {
			inb.Enabled = true
			if err := e.srv.store.UpsertProxyInbound(inb); err != nil {
				return restored, err
			}
			restored = append(restored, inb.Protocol)
		}
	}
	if len(restored) > 0 {
		e.srv.syncProxyFirewallPorts(nodeID)
		_ = e.srv.hub.PushProxyNode(nodeID)
	}
	return restored, nil
}

// RunLoop executes custom alert rule evaluations every 30s and hourly metric rollups every 15m.
func (e *MetricsAlertEngine) RunLoop(ctx context.Context) {
	evalTicker := time.NewTicker(30 * time.Second)
	rollupTicker := time.NewTicker(15 * time.Minute)
	defer evalTicker.Stop()
	defer rollupTicker.Stop()

	// Run one initial rollup shortly after startup.
	go func() {
		select {
		case <-ctx.Done():
			return
		case <-time.After(15 * time.Second):
			_ = e.srv.store.RollupAndPruneMetrics(time.Now().UTC())
		}
	}()

	for {
		select {
		case <-ctx.Done():
			return
		case <-evalTicker.C:
			e.evaluateAllRules(time.Now().UTC())
		case <-rollupTicker.C:
			if err := e.srv.store.RollupAndPruneMetrics(time.Now().UTC()); err != nil && e.srv.logger != nil {
				e.srv.logger.Warn("metrics rollup failed", "error", err)
			}
		}
	}
}

func (e *MetricsAlertEngine) evaluateAllRules(now time.Time) {
	rules, err := e.srv.store.ListAlertRules()
	if err != nil || len(rules) == 0 {
		return
	}
	nodes, err := e.srv.store.ListNodes(e.srv.cfg.TenantID, "")
	if err != nil || len(nodes) == 0 {
		return
	}

	activeRuleIDs := make(map[string]bool, len(rules))
	var toDispatch []diffalert.Alert

	for _, rule := range rules {
		if !rule.Enabled {
			continue
		}
		activeRuleIDs[rule.ID] = true
		scopeSet := make(map[string]bool, len(rule.ScopeNodes))
		for _, id := range rule.ScopeNodes {
			if strings.TrimSpace(id) != "" {
				scopeSet[strings.TrimSpace(id)] = true
			}
		}

		for _, n := range nodes {
			if n.NodeType == "proxy" || n.Status == "pending" || n.Status == "unconfigured" {
				continue
			}
			if len(scopeSet) > 0 && !scopeSet[n.ID] {
				continue
			}
			val, valid := e.sampleMetricForRule(n, rule.Metric, now)
			if !valid {
				continue
			}
			breached := compareThreshold(val, rule.Operator, rule.Threshold)
			key := rule.ID + "|" + n.ID

			e.ruleMu.Lock()
			st, ok := e.ruleStates[key]
			if !ok {
				st = &alertRuleEvalState{}
				e.ruleStates[key] = st
			}
			st.lastValue = val
			st.nodeAlias = n.Alias
			st.ruleName = rule.Name
			st.metric = rule.Metric
			st.severity = rule.Severity

			if breached {
				if st.breachSince.IsZero() {
					st.breachSince = now
				}
				durMet := rule.DurationSec <= 0 || now.Sub(st.breachSince) >= time.Duration(rule.DurationSec)*time.Second
				cooldownOK := st.lastAlertAt.IsZero() || now.Sub(st.lastAlertAt) >= time.Duration(rule.CooldownMin)*time.Minute
				if durMet && (!st.firing || cooldownOK) {
					st.firing = true
					st.lastAlertAt = now
					a := diffalert.Alert{
						TenantID:  e.srv.cfg.TenantID,
						NodeID:    n.ID,
						Severity:  rule.Severity,
						Kind:      "CUSTOM_RULE_" + strings.ToUpper(rule.Metric),
						Title:     fmt.Sprintf("[%s] %s · %s", rule.Severity, rule.Name, n.Alias),
						Message:   fmt.Sprintf("节点 %s 触发规则「%s」：当前 %s = %s（条件 %s %s）", n.Alias, rule.Name, metricLabel(rule.Metric), formatMetricValue(rule.Metric, val), rule.Operator, formatMetricValue(rule.Metric, rule.Threshold)),
						CreatedAt: now,
					}
					_ = e.srv.store.SaveAlert(a)
					toDispatch = append(toDispatch, a)
				}
			} else {
				wasFiring := st.firing
				st.breachSince = time.Time{}
				st.firing = false
				if wasFiring && rule.NotifyRecovery {
					a := diffalert.Alert{
						TenantID:  e.srv.cfg.TenantID,
						NodeID:    n.ID,
						Severity:  "INFO",
						Kind:      "CUSTOM_RULE_RECOVERED",
						Title:     fmt.Sprintf("[已恢复] %s · %s", rule.Name, n.Alias),
						Message:   fmt.Sprintf("节点 %s 规则「%s」已恢复正常：当前 %s = %s", n.Alias, rule.Name, metricLabel(rule.Metric), formatMetricValue(rule.Metric, val)),
						CreatedAt: now,
					}
					_ = e.srv.store.SaveAlert(a)
					toDispatch = append(toDispatch, a)
				}
			}
			e.ruleMu.Unlock()
		}
	}

	// Prune deleted/disabled rule states.
	e.ruleMu.Lock()
	for k := range e.ruleStates {
		if idx := strings.IndexByte(k, '|'); idx > 0 {
			if !activeRuleIDs[k[:idx]] {
				delete(e.ruleStates, k)
			}
		}
	}
	e.ruleMu.Unlock()

	if len(toDispatch) > 0 {
		e.srv.hub.dispatchAlerts(toDispatch)
	}
}

func (e *MetricsAlertEngine) ActiveFiringStates() []map[string]any {
	e.ruleMu.Lock()
	defer e.ruleMu.Unlock()
	out := make([]map[string]any, 0)
	for k, st := range e.ruleStates {
		if !st.firing {
			continue
		}
		parts := strings.SplitN(k, "|", 2)
		ruleID, nodeID := "", ""
		if len(parts) == 2 {
			ruleID, nodeID = parts[0], parts[1]
		}
		out = append(out, map[string]any{
			"rule_id":       ruleID,
			"rule_name":     st.ruleName,
			"node_id":       nodeID,
			"node_alias":    st.nodeAlias,
			"metric":        st.metric,
			"severity":      st.severity,
			"last_value":    st.lastValue,
			"breach_since":  st.breachSince,
			"last_alert_at": st.lastAlertAt,
		})
	}
	return out
}

func (e *MetricsAlertEngine) sampleMetricForRule(n storage.NodeRecord, metric string, now time.Time) (float64, bool) {
	online := e.srv.hub.IsNodeOnline(n.ID)
	if metric == "offline" {
		if online {
			return 0, true
		}
		if n.LastHeartbeatAt.IsZero() {
			return 0, false
		}
		return math.Max(0, now.Sub(n.LastHeartbeatAt).Seconds()), true
	}
	if !online || n.SysMetrics == nil {
		return 0, false
	}
	m := n.SysMetrics
	switch metric {
	case "cpu":
		return m.CPUPercent, true
	case "mem":
		if m.MemTotal == 0 {
			return 0, false
		}
		return float64(m.MemUsed) * 100.0 / float64(m.MemTotal), true
	case "disk":
		if m.DiskTotal == 0 {
			return 0, false
		}
		return float64(m.DiskUsed) * 100.0 / float64(m.DiskTotal), true
	case "load1":
		return m.Load1, true
	case "net_rate":
		// Total bandwidth in MB/s
		return float64(m.NetRxRate+m.NetTxRate) / (1024.0 * 1024.0), true
	case "mesh_rtt":
		rtm := e.srv.hub.NodeTransportMetricsSnapshot(n.ID)
		if rtm == nil || rtm.MeshRTTMs <= 0 {
			return 0, false
		}
		return rtm.MeshRTTMs, true
	case "wss_rtt":
		rtm := e.srv.hub.NodeTransportMetricsSnapshot(n.ID)
		if rtm == nil || rtm.WSSRTTMs <= 0 {
			return 0, false
		}
		return rtm.WSSRTTMs, true
	default:
		return 0, false
	}
}

func compareThreshold(val float64, op string, threshold float64) bool {
	switch op {
	case ">":
		return val > threshold
	case ">=":
		return val >= threshold
	case "<":
		return val < threshold
	case "<=":
		return val <= threshold
	default:
		return val > threshold
	}
}

func metricLabel(metric string) string {
	switch metric {
	case "cpu":
		return "CPU 使用率"
	case "mem":
		return "内存使用率"
	case "disk":
		return "磁盘使用率"
	case "load1":
		return "1 分钟负载"
	case "net_rate":
		return "实时总带宽"
	case "mesh_rtt":
		return "Mesh 延迟"
	case "wss_rtt":
		return "WSS 延迟"
	case "offline":
		return "离线时长"
	default:
		return metric
	}
}

func formatMetricValue(metric string, val float64) string {
	switch metric {
	case "cpu", "mem", "disk":
		return fmt.Sprintf("%.1f%%", val)
	case "net_rate":
		return fmt.Sprintf("%.2f MB/s", val)
	case "mesh_rtt", "wss_rtt":
		return fmt.Sprintf("%.1f ms", val)
	case "offline":
		return fmt.Sprintf("%.0f 秒", val)
	default:
		return fmt.Sprintf("%.2f", val)
	}
}

func formatBytesShort(b uint64) string {
	const (
		KB = 1024.0
		MB = 1024.0 * KB
		GB = 1024.0 * MB
		TB = 1024.0 * GB
	)
	f := float64(b)
	switch {
	case f >= TB:
		return fmt.Sprintf("%.2f TB", f/TB)
	case f >= GB:
		return fmt.Sprintf("%.2f GB", f/GB)
	case f >= MB:
		return fmt.Sprintf("%.1f MB", f/MB)
	case f >= KB:
		return fmt.Sprintf("%.1f KB", f/KB)
	default:
		return fmt.Sprintf("%d B", b)
	}
}
