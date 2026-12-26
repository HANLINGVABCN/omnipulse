package master

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
)

func (s *Server) callNodeJSONRPC(ctx context.Context, nodeID, service, method string, payload any) (json.RawMessage, error) {
	req := protocol.RPCRequestPayload{
		Service: service,
		Method:  method,
	}
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return nil, err
		}
		req.BodyBase64 = base64.StdEncoding.EncodeToString(b)
	}
	resp, err := s.hub.SendRPC(ctx, nodeID, req)
	if err != nil {
		return nil, err
	}
	if !resp.OK {
		if errMsg := strings.TrimSpace(resp.Error); errMsg != "" {
			if strings.HasPrefix(errMsg, "unknown docker rpc action:") || strings.HasPrefix(errMsg, "unknown sites rpc action:") {
				return nil, fmt.Errorf("该机器上的子机程序 (Agent) 版本较旧，暂不支持此新功能 (%s)。请先到左侧「节点」页面给该机器点击「⬆️ 更新子机」，等待 5~10 秒重连后再试。", method)
			}
			return nil, fmt.Errorf("%s", errMsg)
		}
		return nil, fmt.Errorf("agent rpc %s/%s failed", service, method)
	}
	if strings.TrimSpace(resp.BodyBase64) == "" {
		return json.RawMessage(`{}`), nil
	}
	dec, err := base64.StdEncoding.DecodeString(resp.BodyBase64)
	if err != nil {
		return nil, err
	}
	return json.RawMessage(dec), nil
}

func (s *Server) handleDockerOverview(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	nodes, err := s.store.ListNodes(s.cfg.TenantID, "")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	type nodeItem struct {
		NodeID        string                            `json:"node_id"`
		Alias         string                            `json:"alias"`
		Online        bool                              `json:"online"`
		ProtectedLock bool                              `json:"protected_lock"`
		Capabilities  protocol.NodeCapabilities         `json:"capabilities"`
		NodeRole      string                            `json:"node_role,omitempty"`
		PlatformEnv   string                            `json:"platform_env,omitempty"`
		ModuleSupport map[string]protocol.ModuleSupport `json:"module_support,omitempty"`
		SysMetrics    *protocol.SysMetrics              `json:"sys_metrics,omitempty"`
		PublicIPv4    string                            `json:"public_ipv4"`
		PublicIPv6    string                            `json:"public_ipv6"`
		DockerStatus  *protocol.DockerRuntimeStatus     `json:"docker_status,omitempty"`
	}
	out := make([]nodeItem, 0, len(nodes))
	for _, n := range nodes {
		if n.NodeType == "proxy" {
			continue
		}
		snap := s.hub.NodeRuntime(n.ID)
		out = append(out, nodeItem{
			NodeID:        n.ID,
			Alias:         n.Alias,
			Online:        s.hub.IsNodeOnline(n.ID),
			ProtectedLock: n.ProtectedLock,
			Capabilities:  n.Capabilities,
			NodeRole:      n.NodeRole,
			PlatformEnv:   protocol.EffectivePlatformEnv(n.SysMetrics),
			ModuleSupport: n.ModuleSupport,
			SysMetrics:    n.SysMetrics,
			PublicIPv4:    n.PublicIPv4,
			PublicIPv6:    n.PublicIPv6,
			DockerStatus:  snap.Docker,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"nodes": out})
}

func (s *Server) handleDockerNodeAction(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/docker/nodes/")
	parts := strings.SplitN(rest, "/", 2)
	if len(parts) < 2 || strings.TrimSpace(parts[0]) == "" {
		http.Error(w, "invalid docker path", http.StatusBadRequest)
		return
	}
	nodeID := strings.TrimSpace(parts[0])
	sub := strings.Trim(parts[1], "/")

	writeRawRPC := func(timeout time.Duration, method string, payload any) {
		ctx, cancel := context.WithTimeout(r.Context(), timeout)
		defer cancel()
		raw, err := s.callNodeJSONRPC(ctx, nodeID, "docker", method, payload)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(raw)
	}

	switch sub {
	case "info":
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		writeRawRPC(12*time.Second, "info", nil)

	case "containers":
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		writeRawRPC(20*time.Second, "list_containers", nil)

	case "containers/inspect":
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		writeRawRPC(15*time.Second, "container_inspect", map[string]any{
			"id": strings.TrimSpace(r.URL.Query().Get("id")),
		})

	case "containers/update":
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req map[string]any
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		writeRawRPC(20*time.Second, "container_update", req)

	case "containers/action":
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req map[string]any
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		writeRawRPC(50*time.Second, "container_action", req)

	case "containers/logs":
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		tail, _ := strconv.Atoi(r.URL.Query().Get("tail"))
		writeRawRPC(15*time.Second, "container_logs", map[string]any{
			"id":   strings.TrimSpace(r.URL.Query().Get("id")),
			"tail": tail,
		})

	case "images":
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		writeRawRPC(15*time.Second, "list_images", nil)

	case "images/pull":
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req map[string]any
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		writeRawRPC(5*time.Minute, "pull_image", req)

	case "images/remove":
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req map[string]any
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		writeRawRPC(35*time.Second, "remove_image", req)

	case "images/prune":
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		writeRawRPC(65*time.Second, "prune_images", nil)

	case "stacks":
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		writeRawRPC(15*time.Second, "list_stacks", nil)

	case "stacks/get":
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		writeRawRPC(15*time.Second, "get_stack", map[string]any{
			"name":         strings.TrimSpace(r.URL.Query().Get("name")),
			"compose_file": strings.TrimSpace(r.URL.Query().Get("compose_file")),
		})

	case "stacks/save":
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 2<<20)
		var req map[string]any
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		writeRawRPC(25*time.Second, "save_stack", req)

	case "stacks/action":
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req map[string]any
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		writeRawRPC(6*time.Minute, "stack_action", req)

	default:
		http.Error(w, "unknown docker endpoint", http.StatusNotFound)
	}
}
