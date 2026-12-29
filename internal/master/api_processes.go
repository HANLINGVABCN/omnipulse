package master

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
	"github.com/HANLINGVABCN/omnipulse/internal/security"
)

func (s *Server) handleNodeStatus(w http.ResponseWriter, r *http.Request, nodeID string) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	node, err := s.store.GetNodeByID(s.cfg.TenantID, nodeID)
	if err != nil {
		http.Error(w, "node not found", http.StatusNotFound)
		return
	}
	mn, _ := s.store.GetMeshNode(nodeID)
	fp, _ := s.store.GetFirewallPolicy(nodeID)
	rt := s.hub.NodeRuntime(nodeID)
	online := s.hub.IsNodeOnline(nodeID)

	var live *protocol.NodeStatusDetailPayload
	agentLegacy := false
	rpcErr := ""

	if online {
		c, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		resp, rErr := s.hub.SendRPC(c, nodeID, protocol.RPCRequestPayload{
			Service: "sys",
			Method:  "status_detail",
		})
		cancel()
		if rErr != nil {
			rpcErr = rErr.Error()
		} else if !resp.OK {
			if strings.Contains(resp.Error, "unknown sys rpc method") {
				agentLegacy = true
			} else {
				rpcErr = resp.Error
			}
		} else if raw, dErr := base64.StdEncoding.DecodeString(resp.BodyBase64); dErr == nil {
			var parsed protocol.NodeStatusDetailPayload
			if json.Unmarshal(raw, &parsed) == nil {
				live = &parsed
				if parsed.Metrics != nil {
					s.hub.RecordMetricsHistoryOnly(nodeID, parsed.Metrics)
				}
			}
		}
	}

	if live == nil {
		live = &protocol.NodeStatusDetailPayload{
			CollectedAt: time.Now().UTC(),
			Metrics:     node.SysMetrics,
		}
	}

	history := s.hub.MetricsHistory(nodeID)
	if len(history) == 0 && live.Metrics != nil {
		memPct := 0.0
		if live.Metrics.MemTotal > 0 {
			memPct = float64(live.Metrics.MemUsed) * 100.0 / float64(live.Metrics.MemTotal)
		}
		history = []MetricsSample{{
			TS:            time.Now().UTC().Unix(),
			CPU:           live.Metrics.CPUPercent,
			MemPct:        memPct,
			MemUsed:       live.Metrics.MemUsed,
			MemTotal:      live.Metrics.MemTotal,
			NetRxRate:     live.Metrics.NetRxRate,
			NetTxRate:     live.Metrics.NetTxRate,
			DiskReadRate:  live.Metrics.DiskReadRate,
			DiskWriteRate: live.Metrics.DiskWriteRate,
			Load1:         live.Metrics.Load1,
			TCPConns:      live.Metrics.TCPConns,
		}}
	}

	var quotaDTO any
	if q, qErr := s.store.GetNodeTrafficQuota(nodeID); qErr == nil && q != nil {
		quotaDTO = s.buildQuotaDTO(*q, node.Alias)
	}
	transportSnap := s.hub.NodeTransportMetricsSnapshot(nodeID)

	writeJSON(w, http.StatusOK, map[string]any{
		"node":         node,
		"online":       online,
		"agent_legacy": agentLegacy,
		"rpc_error":    rpcErr,
		"mesh":         mn,
		"firewall":     fp,
		"quota":        quotaDTO,
		"transport":    transportSnap,
		"ip_health":    buildIPHealthSummary(node.Profiles, s.cfg.AlertRules.RiskScoreHigh),
		"runtime": map[string]any{
			"mesh":     rt.Mesh,
			"firewall": rt.Firewall,
			"drive":    rt.Drive,
			"proxy":    rt.Proxy,
			"docker":   rt.Docker,
			"sites":    rt.Sites,
		},
		"live":    live,
		"history": history,
	})
}

func (s *Server) handleProcessesOverview(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	nodes, err := s.store.ListNodes(s.cfg.TenantID, "")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	type procNodeSummary struct {
		NodeID        string               `json:"node_id"`
		Alias         string               `json:"alias"`
		Status        string               `json:"status"`
		Online        bool                 `json:"online"`
		ProtectedLock bool                 `json:"protected_lock"`
		PublicIPv4    string               `json:"public_ipv4"`
		PublicIPv6    string               `json:"public_ipv6"`
		AgentVersion  string               `json:"agent_version"`
		SysMetrics    *protocol.SysMetrics `json:"sys_metrics,omitempty"`
	}
	out := make([]procNodeSummary, 0, len(nodes))
	for _, n := range nodes {
		if n.NodeType == "proxy" {
			continue
		}
		out = append(out, procNodeSummary{
			NodeID:        n.ID,
			Alias:         n.Alias,
			Status:        n.Status,
			Online:        s.hub.IsNodeOnline(n.ID),
			ProtectedLock: n.ProtectedLock,
			PublicIPv4:    n.PublicIPv4,
			PublicIPv6:    n.PublicIPv6,
			AgentVersion:  n.AgentVersion,
			SysMetrics:    n.SysMetrics,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"nodes": out,
	})
}

func (s *Server) handleProcessesNodeAction(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/processes/nodes/")
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	if len(parts) < 2 || parts[0] == "" {
		http.NotFound(w, r)
		return
	}
	nodeID := parts[0]
	action := parts[1]

	node, err := s.store.GetNodeByID(s.cfg.TenantID, nodeID)
	if err != nil {
		http.Error(w, "node not found", http.StatusNotFound)
		return
	}
	if !s.hub.IsNodeOnline(nodeID) {
		writeJSON(w, http.StatusConflict, map[string]any{
			"error": "节点当前离线，无法获取实时进程或发送信号",
		})
		return
	}

	switch action {
	case "list":
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		c, cancel := context.WithTimeout(r.Context(), 8*time.Second)
		resp, rErr := s.hub.SendRPC(c, nodeID, protocol.RPCRequestPayload{
			Service: "sys",
			Method:  "list_processes",
		})
		cancel()
		if rErr != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{"error": "查询进程列表超时或失败: " + rErr.Error()})
			return
		}
		if !resp.OK {
			if strings.Contains(resp.Error, "unknown sys rpc method") {
				writeJSON(w, http.StatusNotImplemented, map[string]any{
					"error":        "该子机 Agent 版本较旧，尚未支持实时进程管理，请先在节点页执行一键 OTA 更新子机",
					"agent_legacy": true,
				})
				return
			}
			writeJSON(w, http.StatusBadGateway, map[string]any{"error": resp.Error})
			return
		}
		raw, dErr := base64.StdEncoding.DecodeString(resp.BodyBase64)
		if dErr != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "解码进程响应失败"})
			return
		}
		var parsed protocol.ProcessListResponse
		if err := json.Unmarshal(raw, &parsed); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "解析进程响应失败"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"node": map[string]any{
				"node_id":        node.ID,
				"alias":          node.Alias,
				"status":         node.Status,
				"protected_lock": node.ProtectedLock,
				"public_ipv4":    node.PublicIPv4,
				"public_ipv6":    node.PublicIPv6,
				"is_root":        node.SysMetrics == nil || node.SysMetrics.IsRoot,
			},
			"collected_at": parsed.CollectedAt,
			"summary":      parsed.Summary,
			"items":        parsed.Items,
			"self_pid":     parsed.SelfPID,
		})

	case "detail":
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		pidStr := strings.TrimSpace(r.URL.Query().Get("pid"))
		pid, err := strconv.Atoi(pidStr)
		if err != nil || pid <= 0 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "请提供有效的进程 PID"})
			return
		}
		c, cancel := context.WithTimeout(r.Context(), 6*time.Second)
		resp, rErr := s.hub.SendRPC(c, nodeID, protocol.RPCRequestPayload{
			Service: "sys",
			Method:  "process_detail",
			Params:  map[string]string{"pid": strconv.Itoa(pid)},
		})
		cancel()
		if rErr != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{"error": "获取进程详情失败: " + rErr.Error()})
			return
		}
		if !resp.OK {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": resp.Error})
			return
		}
		raw, dErr := base64.StdEncoding.DecodeString(resp.BodyBase64)
		if dErr != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "解码进程详情失败"})
			return
		}
		var parsed protocol.ProcessDetailResponse
		if err := json.Unmarshal(raw, &parsed); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "解析进程详情失败"})
			return
		}
		writeJSON(w, http.StatusOK, parsed)

	case "signal":
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if node.ProtectedLock {
			writeJSON(w, http.StatusForbidden, map[string]any{
				"error": "该节点已开启「高敏保护锁」，已禁止通过面板终止或操作进程；如需操作请先在节点配置中解除保护锁",
			})
			return
		}
		var req struct {
			PID    int    `json:"pid"`
			Signal string `json:"signal"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "无效的请求参数"})
			return
		}
		sig := strings.ToUpper(strings.TrimSpace(req.Signal))
		switch sig {
		case "TERM", "SIGTERM":
			sig = "TERM"
		case "KILL", "SIGKILL":
			sig = "KILL"
		case "HUP", "SIGHUP":
			sig = "HUP"
		case "STOP", "SIGSTOP":
			sig = "STOP"
		case "CONT", "SIGCONT":
			sig = "CONT"
		default:
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "不支持的信号类型（仅支持 TERM / KILL / HUP / STOP / CONT）"})
			return
		}
		if req.PID <= 1 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "禁止向 PID ≤ 1 的系统初始化进程发送信号"})
			return
		}
		c, cancel := context.WithTimeout(r.Context(), 6*time.Second)
		resp, rErr := s.hub.SendRPC(c, nodeID, protocol.RPCRequestPayload{
			Service: "sys",
			Method:  "process_signal",
			Params: map[string]string{
				"pid":    strconv.Itoa(req.PID),
				"signal": sig,
			},
		})
		cancel()
		if rErr != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{"error": "发送信号失败: " + rErr.Error()})
			return
		}
		if !resp.OK {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": resp.Error})
			return
		}
		if s.guard != nil {
			ci := s.guard.ExtractClient(r)
			s.guard.RecordEvent(security.GuardEvent{
				IP: ci.IP, DeviceID: ci.DeviceID, DeviceLabel: ci.DeviceLabel, UserAgent: ci.UserAgent,
				Method: r.Method, Path: r.URL.Path, Category: "admin", Severity: "medium", Action: "allowed",
				Detail: "向节点 " + node.Alias + " (" + nodeID + ") 进程 PID " + strconv.Itoa(req.PID) + " 发送信号 SIG" + sig,
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "pid": req.PID, "signal": sig})

	default:
		http.NotFound(w, r)
	}
}
