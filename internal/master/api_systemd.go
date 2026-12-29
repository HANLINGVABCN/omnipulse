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

func (s *Server) handleSystemdNodeAction(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/systemd/nodes/")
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
			"error": "节点当前离线，无法管理 Systemd 服务",
		})
		return
	}

	switch action {
	case "list":
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		c, cancel := context.WithTimeout(r.Context(), 12*time.Second)
		resp, rErr := s.hub.SendRPC(c, nodeID, protocol.RPCRequestPayload{
			Service: "sys",
			Method:  "systemd_list",
		})
		cancel()
		if rErr != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{"error": "查询 Systemd 服务失败: " + rErr.Error()})
			return
		}
		if !resp.OK {
			if strings.Contains(resp.Error, "unknown sys rpc method") {
				writeJSON(w, http.StatusNotImplemented, map[string]any{
					"error":        "该子机 Agent 版本较旧，请先 OTA 更新子机以支持 Systemd 服务管理",
					"agent_legacy": true,
				})
				return
			}
			writeJSON(w, http.StatusBadGateway, map[string]any{"error": resp.Error})
			return
		}
		raw, err := base64.StdEncoding.DecodeString(resp.BodyBase64)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "解码服务列表失败"})
			return
		}
		var parsed struct {
			Items []map[string]any `json:"items"`
		}
		if err := json.Unmarshal(raw, &parsed); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "解析服务列表失败"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"node": map[string]any{
				"node_id":        node.ID,
				"alias":          node.Alias,
				"protected_lock": node.ProtectedLock,
				"is_root":        node.SysMetrics == nil || node.SysMetrics.IsRoot,
				"has_systemd":    node.SysMetrics == nil || node.SysMetrics.HasSystemd,
			},
			"items": parsed.Items,
		})

	case "action":
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if node.ProtectedLock {
			writeJSON(w, http.StatusForbidden, map[string]any{
				"error": "该节点已开启「高敏保护锁」，已禁止通过面板启停或修改 Systemd 服务；如需操作请先解除保护锁",
			})
			return
		}
		var req struct {
			Unit   string `json:"unit"`
			Action string `json:"action"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		req.Unit = strings.TrimSpace(req.Unit)
		req.Action = strings.ToLower(strings.TrimSpace(req.Action))
		if req.Unit == "" || req.Action == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "缺少 unit 或 action 参数"})
			return
		}
		c, cancel := context.WithTimeout(r.Context(), 22*time.Second)
		resp, rErr := s.hub.SendRPC(c, nodeID, protocol.RPCRequestPayload{
			Service: "sys",
			Method:  "systemd_action",
			Params: map[string]string{
				"unit":   req.Unit,
				"action": req.Action,
			},
		})
		cancel()
		if rErr != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{"error": "操作 Systemd 服务失败: " + rErr.Error()})
			return
		}
		if !resp.OK {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": resp.Error})
			return
		}
		if s.guard != nil {
			c := s.guard.ExtractClient(r)
			s.guard.RecordEvent(security.GuardEvent{
				IP: c.IP, DeviceID: c.DeviceID, DeviceLabel: c.DeviceLabel, UserAgent: c.UserAgent,
				Method: r.Method, Path: r.URL.Path, Category: "admin", Severity: "info", Action: "allowed",
				Detail: node.Alias + " (" + nodeID + "): systemctl " + req.Action + " " + req.Unit,
			})
		}
		raw, _ := base64.StdEncoding.DecodeString(resp.BodyBase64)
		var out map[string]any
		_ = json.Unmarshal(raw, &out)
		if out == nil {
			out = map[string]any{"ok": true}
		}
		writeJSON(w, http.StatusOK, out)

	case "logs":
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		unit := strings.TrimSpace(r.URL.Query().Get("unit"))
		lines, _ := strconv.Atoi(r.URL.Query().Get("lines"))
		if lines <= 0 {
			lines = 120
		}
		if unit == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "缺少 unit 参数"})
			return
		}
		c, cancel := context.WithTimeout(r.Context(), 12*time.Second)
		resp, rErr := s.hub.SendRPC(c, nodeID, protocol.RPCRequestPayload{
			Service: "sys",
			Method:  "systemd_logs",
			Params: map[string]string{
				"unit":  unit,
				"lines": strconv.Itoa(lines),
			},
		})
		cancel()
		if rErr != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{"error": "读取服务日志失败: " + rErr.Error()})
			return
		}
		if !resp.OK {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": resp.Error})
			return
		}
		raw, _ := base64.StdEncoding.DecodeString(resp.BodyBase64)
		var out map[string]any
		_ = json.Unmarshal(raw, &out)
		if out == nil {
			out = map[string]any{"unit": unit, "logs": ""}
		}
		writeJSON(w, http.StatusOK, out)

	default:
		http.NotFound(w, r)
	}
}
