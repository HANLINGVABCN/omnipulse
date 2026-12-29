package master

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/diffalert"
	"github.com/HANLINGVABCN/omnipulse/internal/security"
	"github.com/HANLINGVABCN/omnipulse/internal/storage"
)

func (s *Server) handleNodeMetricsHistory(w http.ResponseWriter, r *http.Request, nodeID string) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if _, err := s.store.GetNodeByID(s.cfg.TenantID, nodeID); err != nil {
		http.Error(w, "node not found", http.StatusNotFound)
		return
	}
	rangeKey := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("range")))
	if rangeKey == "" {
		rangeKey = "24h"
	}

	var pts []storage.NodeMetricPoint
	if rangeKey == "realtime" {
		memPts := s.hub.MetricsHistory(nodeID)
		var meshRTT, wssRTT float64
		if rtm := s.hub.NodeTransportMetricsSnapshot(nodeID); rtm != nil {
			meshRTT = rtm.MeshRTTMs
			wssRTT = rtm.WSSRTTMs
		}
		pts = make([]storage.NodeMetricPoint, 0, len(memPts))
		for _, p := range memPts {
			pts = append(pts, storage.NodeMetricPoint{
				TS:            p.TS,
				CPU:           p.CPU,
				MemPct:        p.MemPct,
				MemUsed:       p.MemUsed,
				MemTotal:      p.MemTotal,
				NetRxRate:     p.NetRxRate,
				NetTxRate:     p.NetTxRate,
				DiskReadRate:  p.DiskReadRate,
				DiskWriteRate: p.DiskWriteRate,
				Load1:         p.Load1,
				TCPConns:      p.TCPConns,
				MeshRTTMs:     meshRTT,
				WSSRTTMs:      wssRTT,
			})
		}
	} else {
		var err error
		pts, err = s.store.QueryNodeMetricsHistory(nodeID, rangeKey)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		// Fall back to in-memory buffer if DB hasn't accumulated points yet for short windows.
		if len(pts) == 0 && (rangeKey == "1h" || rangeKey == "6h" || rangeKey == "24h") {
			memPts := s.hub.MetricsHistory(nodeID)
			var meshRTT, wssRTT float64
			if rtm := s.hub.NodeTransportMetricsSnapshot(nodeID); rtm != nil {
				meshRTT = rtm.MeshRTTMs
				wssRTT = rtm.WSSRTTMs
			}
			for _, p := range memPts {
				pts = append(pts, storage.NodeMetricPoint{
					TS:            p.TS,
					CPU:           p.CPU,
					MemPct:        p.MemPct,
					MemUsed:       p.MemUsed,
					MemTotal:      p.MemTotal,
					NetRxRate:     p.NetRxRate,
					NetTxRate:     p.NetTxRate,
					DiskReadRate:  p.DiskReadRate,
					DiskWriteRate: p.DiskWriteRate,
					Load1:         p.Load1,
					TCPConns:      p.TCPConns,
					MeshRTTMs:     meshRTT,
					WSSRTTMs:      wssRTT,
				})
			}
		}
	}

	var cpuAvg, cpuMax, memAvg, memMax, diskAvg, rttAvg float64
	var rxMax, txMax uint64
	rttCnt := 0
	for _, p := range pts {
		cpuAvg += p.CPU
		if p.CPU > cpuMax {
			cpuMax = p.CPU
		}
		if p.CPUMax > cpuMax {
			cpuMax = p.CPUMax
		}
		memAvg += p.MemPct
		if p.MemPct > memMax {
			memMax = p.MemPct
		}
		diskAvg += p.DiskPct
		if p.NetRxRate > rxMax {
			rxMax = p.NetRxRate
		}
		if p.NetTxRate > txMax {
			txMax = p.NetTxRate
		}
		rtt := p.MeshRTTMs
		if rtt <= 0 {
			rtt = p.WSSRTTMs
		}
		if rtt > 0 {
			rttAvg += rtt
			rttCnt++
		}
	}
	if n := float64(len(pts)); n > 0 {
		cpuAvg /= n
		memAvg /= n
		diskAvg /= n
	}
	if rttCnt > 0 {
		rttAvg /= float64(rttCnt)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"node_id": nodeID,
		"range":   rangeKey,
		"points":  pts,
		"summary": map[string]any{
			"count":       len(pts),
			"cpu_avg":     cpuAvg,
			"cpu_max":     cpuMax,
			"mem_avg":     memAvg,
			"mem_max":     memMax,
			"disk_avg":    diskAvg,
			"net_rx_max":  rxMax,
			"net_tx_max":  txMax,
			"rtt_avg_ms":  rttAvg,
		},
	})
}

type trafficQuotaDTO struct {
	storage.NodeTrafficQuotaRecord
	NodeAlias   string    `json:"node_alias,omitempty"`
	UsedBytes   uint64    `json:"used_bytes"`
	UsagePct    float64   `json:"usage_pct"`
	NextResetAt time.Time `json:"next_reset_at"`
	AutoPaused  bool      `json:"auto_paused"`
}

func (s *Server) buildQuotaDTO(q storage.NodeTrafficQuotaRecord, alias string) trafficQuotaDTO {
	loc := s.reportLocation()
	cycleKey, nextReset := computeBillingCycle(time.Now().UTC(), loc, q.ResetDay)
	if q.CycleKey == "" {
		q.CycleKey = cycleKey
	}
	return trafficQuotaDTO{
		NodeTrafficQuotaRecord: q,
		NodeAlias:              alias,
		UsedBytes:              q.UsedBytes(),
		UsagePct:               q.UsagePct(),
		NextResetAt:            nextReset,
		AutoPaused:             len(q.PausedProtocols) > 0,
	}
}

func (s *Server) handleNodeTrafficQuota(w http.ResponseWriter, r *http.Request, nodeID string, subAction string) {
	node, err := s.store.GetNodeByID(s.cfg.TenantID, nodeID)
	if err != nil {
		http.Error(w, "node not found", http.StatusNotFound)
		return
	}

	if subAction == "reset" {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var (
			notFound bool
			saveErr  error
			updated  storage.NodeTrafficQuotaRecord
		)
		s.metricsAlertEngine.WithQuotaLock(nodeID, true, func() {
			q, _ := s.store.GetNodeTrafficQuota(nodeID)
			if q == nil {
				notFound = true
				return
			}
			freshNode, _ := s.store.GetNodeByID(s.cfg.TenantID, nodeID)
			if freshNode != nil {
				node = freshNode
			}
			loc := s.reportLocation()
			cycleKey, _ := computeBillingCycle(time.Now().UTC(), loc, q.ResetDay)
			q.CycleKey = cycleKey
			q.AccRx = 0
			q.AccTx = 0
			q.WarnSentCycle = ""
			q.CritSentCycle = ""
			q.PausedCycle = ""
			if node.SysMetrics != nil {
				q.LastRawRx = node.SysMetrics.NetRxBytes
				q.LastRawTx = node.SysMetrics.NetTxBytes
			}
			saveErr = s.store.UpsertNodeTrafficQuota(*q)
			updated = *q
		})
		if notFound {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "该节点尚未配置月流量配额"})
			return
		}
		if saveErr != nil {
			http.Error(w, saveErr.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "quota": s.buildQuotaDTO(updated, node.Alias)})
		return
	}

	if subAction == "resume-proxy" {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		restored, err := s.metricsAlertEngine.ResumeAutoPausedProxies(nodeID)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		q, _ := s.store.GetNodeTrafficQuota(nodeID)
		var dto any
		if q != nil {
			dto = s.buildQuotaDTO(*q, node.Alias)
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "restored_protocols": restored, "quota": dto})
		return
	}

	switch r.Method {
	case http.MethodGet:
		q, err := s.store.GetNodeTrafficQuota(nodeID)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if q == nil {
			loc := s.reportLocation()
			cycleKey, _ := computeBillingCycle(time.Now().UTC(), loc, 1)
			def := storage.NodeTrafficQuotaRecord{
				NodeID:          nodeID,
				Enabled:         false,
				ResetDay:        1,
				Direction:       "both",
				LimitBytes:      1024 * 1024 * 1024 * 1024, // 1 TB default template
				WarnPct:         80,
				CritPct:         95,
				AutoPausePct:    100,
				CycleKey:        cycleKey,
				PausedProtocols: []string{},
			}
			writeJSON(w, http.StatusOK, map[string]any{"configured": false, "quota": s.buildQuotaDTO(def, node.Alias)})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"configured": true, "quota": s.buildQuotaDTO(*q, node.Alias)})

	case http.MethodPut, http.MethodPost:
		var req struct {
			Enabled        bool    `json:"enabled"`
			ResetDay       int     `json:"reset_day"`
			Direction      string  `json:"direction"`
			LimitGB        float64 `json:"limit_gb"`
			LimitBytes     uint64  `json:"limit_bytes"`
			WarnPct        float64 `json:"warn_pct"`
			CritPct        float64 `json:"crit_pct"`
			AutoPauseProxy bool    `json:"auto_pause_proxy"`
			AutoPausePct   float64 `json:"auto_pause_pct"`
			AccRx          *uint64 `json:"acc_rx,omitempty"`
			AccTx          *uint64 `json:"acc_tx,omitempty"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		limitBytes := req.LimitBytes
		if limitBytes == 0 && req.LimitGB > 0 {
			limitBytes = uint64(req.LimitGB * 1024 * 1024 * 1024)
		}
		var (
			rec     storage.NodeTrafficQuotaRecord
			saveErr error
		)
		s.metricsAlertEngine.WithQuotaLock(nodeID, true, func() {
			existing, _ := s.store.GetNodeTrafficQuota(nodeID)
			rec = storage.NodeTrafficQuotaRecord{
				NodeID:          nodeID,
				PausedProtocols: []string{},
			}
			if existing != nil {
				rec = *existing
			} else {
				freshNode, _ := s.store.GetNodeByID(s.cfg.TenantID, nodeID)
				if freshNode != nil && freshNode.SysMetrics != nil {
					rec.LastRawRx = freshNode.SysMetrics.NetRxBytes
					rec.LastRawTx = freshNode.SysMetrics.NetTxBytes
				} else if node.SysMetrics != nil {
					rec.LastRawRx = node.SysMetrics.NetRxBytes
					rec.LastRawTx = node.SysMetrics.NetTxBytes
				}
			}
			rec.Enabled = req.Enabled
			if req.ResetDay >= 1 && req.ResetDay <= 28 {
				rec.ResetDay = req.ResetDay
			} else if rec.ResetDay == 0 {
				rec.ResetDay = 1
			}
			if strings.TrimSpace(req.Direction) != "" {
				rec.Direction = strings.TrimSpace(req.Direction)
			}
			if limitBytes > 0 {
				rec.LimitBytes = limitBytes
			}
			if req.WarnPct > 0 {
				rec.WarnPct = req.WarnPct
			}
			if req.CritPct > 0 {
				rec.CritPct = req.CritPct
			}
			rec.AutoPauseProxy = req.AutoPauseProxy
			if req.AutoPausePct > 0 && req.AutoPausePct <= 200 {
				rec.AutoPausePct = req.AutoPausePct
			} else if rec.AutoPausePct <= 0 {
				rec.AutoPausePct = 100
			}
			if req.AccRx != nil {
				rec.AccRx = *req.AccRx
			}
			if req.AccTx != nil {
				rec.AccTx = *req.AccTx
			}
			if rec.UsagePct() < rec.EffectiveAutoPausePct() && len(rec.PausedProtocols) == 0 {
				rec.PausedCycle = ""
			}
			loc := s.reportLocation()
			cycleKey, _ := computeBillingCycle(time.Now().UTC(), loc, rec.ResetDay)
			if rec.CycleKey == "" {
				rec.CycleKey = cycleKey
			}
			saveErr = s.store.UpsertNodeTrafficQuota(rec)
		})
		if saveErr != nil {
			http.Error(w, saveErr.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "quota": s.buildQuotaDTO(rec, node.Alias)})

	case http.MethodDelete:
		if err := s.store.DeleteNodeTrafficQuota(nodeID); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleQuotasOverview(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	quotas, err := s.store.ListNodeTrafficQuotas()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	nodes, _ := s.store.ListNodes(s.cfg.TenantID, "")
	aliasByID := make(map[string]string, len(nodes))
	for _, n := range nodes {
		aliasByID[n.ID] = n.Alias
	}
	byNode := make(map[string]trafficQuotaDTO, len(quotas))
	list := make([]trafficQuotaDTO, 0, len(quotas))
	for _, q := range quotas {
		dto := s.buildQuotaDTO(q, aliasByID[q.NodeID])
		byNode[q.NodeID] = dto
		list = append(list, dto)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"quotas":  list,
		"by_node": byNode,
	})
}

func (s *Server) handleAlertsOverview(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	rules, err := s.store.ListAlertRules()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	alerts, _ := s.store.ListAlerts(s.cfg.TenantID, 120)
	quotas, _ := s.store.ListNodeTrafficQuotas()
	nodes, _ := s.store.ListNodes(s.cfg.TenantID, "")
	aliasByID := make(map[string]string, len(nodes))
	nodeList := make([]map[string]any, 0, len(nodes))
	for _, n := range nodes {
		aliasByID[n.ID] = n.Alias
		if n.NodeType == "proxy" {
			continue
		}
		nodeList = append(nodeList, map[string]any{
			"node_id":        n.ID,
			"alias":          n.Alias,
			"online":         s.hub.IsNodeOnline(n.ID),
			"protected_lock": n.ProtectedLock,
		})
	}
	quotaDTOs := make([]trafficQuotaDTO, 0, len(quotas))
	for _, q := range quotas {
		quotaDTOs = append(quotaDTOs, s.buildQuotaDTO(q, aliasByID[q.NodeID]))
	}
	var firing []map[string]any
	if s.metricsAlertEngine != nil {
		firing = s.metricsAlertEngine.ActiveFiringStates()
	} else {
		firing = []map[string]any{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"rules":  rules,
		"firing": firing,
		"alerts": alerts,
		"quotas": quotaDTOs,
		"nodes":  nodeList,
	})
}

func (s *Server) handleAlertRules(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		rules, err := s.store.ListAlertRules()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"rules": rules})

	case http.MethodPost:
		var rule storage.AlertRuleRecord
		if err := json.NewDecoder(r.Body).Decode(&rule); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		if strings.TrimSpace(rule.ID) == "" {
			idHex, _ := security.GenerateSecretHex(6)
			rule.ID = "ar_" + idHex
		}
		if err := s.store.UpsertAlertRule(rule); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		saved, _ := s.store.GetAlertRule(rule.ID)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "rule": saved})

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleAlertRuleByID(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/alerts/rules/")
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		http.NotFound(w, r)
		return
	}
	id := parts[0]

	if len(parts) == 2 && parts[1] == "test" {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		rule, err := s.store.GetAlertRule(id)
		if err != nil || rule == nil {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "告警规则不存在"})
			return
		}
		a := diffalert.Alert{
			TenantID:  s.cfg.TenantID,
			Severity:  rule.Severity,
			Kind:      "CUSTOM_RULE_TEST",
			Title:     fmt.Sprintf("[测试推送] %s", rule.Name),
			Message:   fmt.Sprintf("这是告警规则「%s」（%s %s %s）的测试推送，当前通知通道配置正常。", rule.Name, metricLabel(rule.Metric), rule.Operator, formatMetricValue(rule.Metric, rule.Threshold)),
			CreatedAt: time.Now().UTC(),
		}
		_ = s.store.SaveAlert(a)
		s.hub.dispatchAlerts([]diffalert.Alert{a})
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "已向已配置的通知渠道发送测试告警"})
		return
	}

	switch r.Method {
	case http.MethodPut, http.MethodPost:
		existing, err := s.store.GetAlertRule(id)
		if err != nil || existing == nil {
			http.Error(w, "rule not found", http.StatusNotFound)
			return
		}
		var rule storage.AlertRuleRecord
		if err := json.NewDecoder(r.Body).Decode(&rule); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		rule.ID = id
		rule.CreatedAt = existing.CreatedAt
		if err := s.store.UpsertAlertRule(rule); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		saved, _ := s.store.GetAlertRule(id)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "rule": saved})

	case http.MethodDelete:
		if err := s.store.DeleteAlertRule(id); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}
