package master

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/diffalert"
	"github.com/HANLINGVABCN/omnipulse/internal/probe"
	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
	"github.com/HANLINGVABCN/omnipulse/internal/storage"
)

type uptimeNodeFailState struct {
	streak      int
	downAlerted bool
}

type UptimeMonitorEngine struct {
	srv *Server

	mu            sync.Mutex
	lastRun       map[string]time.Time
	running       map[string]bool
	failStates    map[string]*uptimeNodeFailState // monitorID|nodeID
	sslAlertedDay map[string]string               // monitorID -> YYYY-MM-DD
}

func NewUptimeMonitorEngine(s *Server) *UptimeMonitorEngine {
	return &UptimeMonitorEngine{
		srv:           s,
		lastRun:       make(map[string]time.Time),
		running:       make(map[string]bool),
		failStates:    make(map[string]*uptimeNodeFailState),
		sslAlertedDay: make(map[string]string),
	}
}

func (e *UptimeMonitorEngine) RunLoop(ctx context.Context) {
	ticker := time.NewTicker(15 * time.Second)
	pruneTicker := time.NewTicker(6 * time.Hour)
	defer ticker.Stop()
	defer pruneTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			e.runDueMonitors(ctx)
		case <-pruneTicker.C:
			_ = e.srv.store.PruneUptimeResults(time.Now().UTC().Add(-14 * 24 * time.Hour))
		}
	}
}

func (e *UptimeMonitorEngine) runDueMonitors(ctx context.Context) {
	monitors, err := e.srv.store.ListUptimeMonitors()
	if err != nil || len(monitors) == 0 {
		return
	}
	now := time.Now().UTC()
	for _, m := range monitors {
		if !m.Enabled {
			continue
		}
		interval := time.Duration(m.IntervalSec) * time.Second
		if interval < 30*time.Second {
			interval = 60 * time.Second
		}
		e.mu.Lock()
		last := e.lastRun[m.ID]
		busy := e.running[m.ID]
		if busy || (!last.IsZero() && now.Sub(last) < interval) {
			e.mu.Unlock()
			continue
		}
		e.running[m.ID] = true
		e.lastRun[m.ID] = now
		e.mu.Unlock()

		mon := m
		go func() {
			defer func() {
				e.mu.Lock()
				delete(e.running, mon.ID)
				e.mu.Unlock()
			}()
			runCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
			defer cancel()
			_, _ = e.executeMonitor(runCtx, mon)
		}()
	}
}

func (e *UptimeMonitorEngine) CheckMonitorNow(ctx context.Context, monitorID string) ([]storage.UptimeResultRecord, error) {
	mon, err := e.srv.store.GetUptimeMonitor(monitorID)
	if err != nil {
		return nil, err
	}
	if mon == nil {
		return nil, fmt.Errorf("monitor not found")
	}
	e.mu.Lock()
	e.lastRun[mon.ID] = time.Now().UTC()
	e.mu.Unlock()
	return e.executeMonitor(ctx, *mon)
}

func (e *UptimeMonitorEngine) executeMonitor(ctx context.Context, mon storage.UptimeMonitorRecord) ([]storage.UptimeResultRecord, error) {
	probeNodes := mon.ProbeNodes
	if len(probeNodes) == 0 {
		probeNodes = []string{"master"}
	}
	// Resolve "all" wildcard to master + all online agent nodes.
	if len(probeNodes) == 1 && probeNodes[0] == "all" {
		expanded := []string{"master"}
		if nodes, err := e.srv.store.ListNodes(e.srv.cfg.TenantID, ""); err == nil {
			for _, n := range nodes {
				if n.NodeType != "proxy" && e.srv.hub.IsNodeOnline(n.ID) {
					expanded = append(expanded, n.ID)
				}
			}
		}
		probeNodes = expanded
	}

	req := probe.UptimeCheckRequest{
		Kind:               mon.Kind,
		Target:             mon.Target,
		Method:             mon.Method,
		ExpectedStatus:     mon.ExpectedStatus,
		Keyword:            mon.Keyword,
		InsecureSkipVerify: mon.InsecureSkipVerify,
		TimeoutSec:         mon.TimeoutSec,
	}

	type probeOutcome struct {
		nodeID string
		res    probe.UptimeCheckResult
		skip   bool
	}
	outcomes := make([]probeOutcome, len(probeNodes))
	var wg sync.WaitGroup
	for i, nid := range probeNodes {
		nid = strings.TrimSpace(nid)
		if nid == "" {
			outcomes[i].skip = true
			continue
		}
		wg.Add(1)
		go func(idx int, nodeID string) {
			defer wg.Done()
			if nodeID == "master" {
				outcomes[idx] = probeOutcome{nodeID: "master", res: probe.RunUptimeCheck(ctx, req)}
				return
			}
			if !e.srv.hub.IsNodeOnline(nodeID) {
				outcomes[idx] = probeOutcome{nodeID: nodeID, skip: true}
				return
			}
			outcomes[idx] = probeOutcome{nodeID: nodeID, res: e.runOnAgent(ctx, nodeID, req)}
		}(i, nid)
	}
	wg.Wait()

	aliasMap := map[string]string{"master": "中枢 Master"}
	if nodes, err := e.srv.store.ListNodes(e.srv.cfg.TenantID, ""); err == nil {
		for _, n := range nodes {
			aliasMap[n.ID] = n.Alias
		}
	}

	results := make([]storage.UptimeResultRecord, 0, len(outcomes))
	var toDispatch []diffalert.Alert
	now := time.Now().UTC()

	okCount, failCount := 0, 0
	var failedNodeNames []string
	minSSLDays := -1
	sslExp := ""

	for _, oc := range outcomes {
		if oc.skip {
			continue
		}
		rec := storage.UptimeResultRecord{
			MonitorID:    mon.ID,
			NodeID:       oc.nodeID,
			OK:           oc.res.OK,
			StatusCode:   oc.res.StatusCode,
			LatencyMs:    oc.res.LatencyMs,
			SSLDaysLeft:  oc.res.SSLDaysLeft,
			SSLExpiresAt: oc.res.SSLExpiresAt,
			ErrorMsg:     oc.res.ErrorMsg,
			CheckedAt:    oc.res.CheckedAt,
		}
		if rec.CheckedAt.IsZero() {
			rec.CheckedAt = now
		}
		_ = e.srv.store.InsertUptimeResult(rec)
		results = append(results, rec)

		if rec.OK {
			okCount++
			if rec.SSLDaysLeft >= 0 && (minSSLDays == -1 || rec.SSLDaysLeft < minSSLDays) {
				minSSLDays = rec.SSLDaysLeft
				sslExp = rec.SSLExpiresAt
			}
		} else {
			failCount++
			name := aliasMap[oc.nodeID]
			if name == "" {
				name = oc.nodeID
			}
			failedNodeNames = append(failedNodeNames, name)
		}

		// Per-(monitor, node) consecutive fail/recovery tracking
		key := mon.ID + "|" + oc.nodeID
		e.mu.Lock()
		st, ok := e.failStates[key]
		if !ok {
			st = &uptimeNodeFailState{}
			e.failStates[key] = st
		}
		if rec.OK {
			wasDown := st.downAlerted
			st.streak = 0
			st.downAlerted = false
			e.mu.Unlock()
			if wasDown && mon.NotifyRecovery {
				name := aliasMap[oc.nodeID]
				if name == "" {
					name = oc.nodeID
				}
				a := diffalert.Alert{
					TenantID:  e.srv.cfg.TenantID,
					NodeID:    oc.nodeID,
					Severity:  "INFO",
					Kind:      "UPTIME_RECOVERED",
					Title:     fmt.Sprintf("[拨测恢复] %s (%s)", mon.Name, name),
					Message:   fmt.Sprintf("目标 %s 从探针「%s」恢复可达（耗时 %dms，状态码 %d）", mon.Target, name, rec.LatencyMs, rec.StatusCode),
					CreatedAt: now,
				}
				_ = e.srv.store.SaveAlert(a)
				toDispatch = append(toDispatch, a)
			}
		} else {
			st.streak++
			shouldAlert := st.streak >= mon.FailThreshold && !st.downAlerted
			if shouldAlert {
				st.downAlerted = true
			}
			e.mu.Unlock()
			if shouldAlert {
				name := aliasMap[oc.nodeID]
				if name == "" {
					name = oc.nodeID
				}
				sev := "CRITICAL"
				hint := "探针连续探测失败"
				if okCount > 0 {
					sev = "WARN"
					hint = "部分地区/探针失联（疑似线路阻断或被墙）"
				}
				a := diffalert.Alert{
					TenantID:  e.srv.cfg.TenantID,
					NodeID:    oc.nodeID,
					Severity:  sev,
					Kind:      "UPTIME_DOWN",
					Title:     fmt.Sprintf("[拨测异常] %s (%s)", mon.Name, name),
					Message:   fmt.Sprintf("目标 %s 从探针「%s」连续 %d 次失败：%s（%s）", mon.Target, name, mon.FailThreshold, rec.ErrorMsg, hint),
					CreatedAt: now,
				}
				_ = e.srv.store.SaveAlert(a)
				toDispatch = append(toDispatch, a)
			}
		}
	}

	// SSL expiration alert (once per day per monitor)
	if mon.SSLWarnDays > 0 && minSSLDays >= 0 && minSSLDays <= mon.SSLWarnDays {
		today := now.In(e.srv.reportLocation()).Format("2006-01-02")
		e.mu.Lock()
		already := e.sslAlertedDay[mon.ID] == today
		if !already {
			e.sslAlertedDay[mon.ID] = today
		}
		e.mu.Unlock()
		if !already {
			sev := "WARN"
			if minSSLDays <= 3 {
				sev = "CRITICAL"
			}
			a := diffalert.Alert{
				TenantID:  e.srv.cfg.TenantID,
				Severity:  sev,
				Kind:      "UPTIME_SSL_EXPIRY",
				Title:     fmt.Sprintf("[证书临期] %s 剩余 %d 天", mon.Name, minSSLDays),
				Message:   fmt.Sprintf("拨测目标 %s 的 TLS 证书将于 %s 过期（仅剩 %d 天，告警阈值 %d 天）", mon.Target, sslExp, minSSLDays, mon.SSLWarnDays),
				CreatedAt: now,
			}
			_ = e.srv.store.SaveAlert(a)
			toDispatch = append(toDispatch, a)
		}
	}

	if len(toDispatch) > 0 {
		e.srv.hub.dispatchAlerts(toDispatch)
	}
	return results, nil
}

func (e *UptimeMonitorEngine) runOnAgent(ctx context.Context, nodeID string, req probe.UptimeCheckRequest) probe.UptimeCheckResult {
	rawReq, _ := json.Marshal(req)
	timeout := time.Duration(req.TimeoutSec+5) * time.Second
	if timeout < 10*time.Second {
		timeout = 10 * time.Second
	}
	c, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	resp, err := e.srv.hub.SendRPC(c, nodeID, protocol.RPCRequestPayload{
		Service: "uptime",
		Method:  "check",
		Params:  map[string]string{"req_json": string(rawReq)},
	})
	if err != nil {
		return probe.UptimeCheckResult{OK: false, SSLDaysLeft: -1, ErrorMsg: "RPC 超时/失败: " + err.Error(), CheckedAt: time.Now().UTC()}
	}
	if !resp.OK {
		msg := resp.Error
		if strings.Contains(msg, "unknown") {
			msg = "子机版本较旧，请先 OTA 更新子机以支持分布式拨测"
		}
		return probe.UptimeCheckResult{OK: false, SSLDaysLeft: -1, ErrorMsg: msg, CheckedAt: time.Now().UTC()}
	}
	raw, err := base64.StdEncoding.DecodeString(resp.BodyBase64)
	if err != nil {
		return probe.UptimeCheckResult{OK: false, SSLDaysLeft: -1, ErrorMsg: "解码子机拨测结果失败", CheckedAt: time.Now().UTC()}
	}
	var out probe.UptimeCheckResult
	if err := json.Unmarshal(raw, &out); err != nil {
		return probe.UptimeCheckResult{OK: false, SSLDaysLeft: -1, ErrorMsg: "解析子机拨测结果失败", CheckedAt: time.Now().UTC()}
	}
	return out
}
