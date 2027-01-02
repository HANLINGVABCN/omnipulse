//go:build !windows

package master

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
)

// ResolveAdminSocketPath determines the local Unix Domain Socket path for `omnipulse` Admin CLI.
// Returns "" if explicitly disabled via config ("disabled" / "none").
func (s *Server) ResolveAdminSocketPath() string {
	raw := strings.TrimSpace(s.cfg.AdminSocket)
	switch strings.ToLower(raw) {
	case "disabled", "none", "off", "false":
		return ""
	}
	if raw != "" {
		return raw
	}
	if os.Geteuid() == 0 {
		if err := os.MkdirAll("/run/omnipulse", 0o700); err == nil {
			return "/run/omnipulse/admin.sock"
		}
	}
	if dbPath := strings.TrimSpace(s.cfg.DatabasePath); dbPath != "" {
		return filepath.Join(filepath.Dir(dbPath), "admin.sock")
	}
	return ""
}

// adminSocketHandler serves local-only administrative operations strictly over a 0600 Unix socket.
// Never exposed over TCP; every mutation goes through Master's standard validation, ProtectedLock,
// and live Agent push/watchdog paths.
func (s *Server) adminSocketHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/admin/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":           true,
			"version":      s.BuildVersion(),
			"online_nodes": s.hub.OnlineCount(),
		})
	})
	mux.HandleFunc("/admin/nodes", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		nodes, err := s.store.ListNodes(s.cfg.TenantID, "")
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		out := make([]map[string]any, 0, len(nodes))
		for _, n := range nodes {
			if n.NodeType == "proxy" {
				continue
			}
			out = append(out, map[string]any{
				"node_id":        n.ID,
				"alias":          n.Alias,
				"status":         n.Status,
				"online":         s.hub.IsNodeOnline(n.ID),
				"public_ipv4":    n.PublicIPv4,
				"public_ipv6":    n.PublicIPv6,
				"ssh_port":       n.SSHPort,
				"protected_lock": n.ProtectedLock,
				"agent_version":  n.AgentVersion,
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{"nodes": out})
	})
	mux.HandleFunc("/admin/firewall/overview", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		nodes, err := s.store.ListNodes(s.cfg.TenantID, "")
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		out := make([]map[string]any, 0, len(nodes))
		for _, n := range nodes {
			if n.NodeType == "proxy" {
				continue
			}
			if item, bErr := s.BuildFirewallNodeSummary(r.Context(), n.ID, false); bErr == nil {
				out = append(out, item)
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"nodes": out})
	})
	mux.HandleFunc("/admin/firewall/nodes/", func(w http.ResponseWriter, r *http.Request) {
		rest := strings.TrimPrefix(r.URL.Path, "/admin/firewall/nodes/")
		parts := strings.Split(strings.Trim(rest, "/"), "/")
		if len(parts) != 2 {
			http.NotFound(w, r)
			return
		}
		nodeQuery, action := parts[0], parts[1]
		node, err := s.ResolveManagedNodeID(nodeQuery)
		if err != nil {
			writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		switch action {
		case "detail":
			if r.Method != http.MethodGet {
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			summary, bErr := s.BuildFirewallNodeSummary(r.Context(), node.ID, true)
			if bErr != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": bErr.Error()})
				return
			}
			writeJSON(w, http.StatusOK, summary)
		case "ports":
			if r.Method != http.MethodPost {
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			var req struct {
				Ports []protocol.FirewallPortRule `json:"ports"`
			}
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 512<<10)).Decode(&req); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid json"})
				return
			}
			updated, uErr := s.SetNodeManualFirewallPorts(node.ID, req.Ports)
			if uErr != nil {
				code := http.StatusBadRequest
				if strings.Contains(uErr.Error(), "保护锁") {
					code = http.StatusForbidden
				}
				writeJSON(w, code, map[string]any{"ok": false, "error": uErr.Error()})
				return
			}
			writeJSON(w, http.StatusOK, updated)
		case "commit":
			if r.Method != http.MethodPost {
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			rev, cErr := s.CommitNodeFirewall(node.ID)
			if cErr != nil {
				code := http.StatusBadGateway
				if strings.Contains(cErr.Error(), "保护锁") {
					code = http.StatusForbidden
				}
				writeJSON(w, code, map[string]any{"ok": false, "error": cErr.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "node_id": node.ID, "alias": node.Alias, "state": "active", "revision": rev})
		case "rollback":
			if r.Method != http.MethodPost {
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			if node.ProtectedLock {
				writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "节点已开启高敏保护锁"})
				return
			}
			fp, gErr := s.store.GetFirewallPolicy(node.ID)
			if gErr != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": gErr.Error()})
				return
			}
			_ = s.hub.SendCommand(node.ID, protocol.CommandPayload{Action: protocol.CmdFirewallRollback})
			fp.TakeoverEnabled = false
			fp.StrictWhitelist = false
			fp.State = "rolled_back"
			_ = s.store.SaveFirewallPolicy(*fp)
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "node_id": node.ID, "alias": node.Alias, "state": "rolled_back"})
		default:
			http.NotFound(w, r)
		}
	})
	return mux
}

func (s *Server) startAdminUnixSocket(ctx context.Context) func() {
	sockPath := s.ResolveAdminSocketPath()
	if sockPath == "" {
		return func() {}
	}
	if err := os.MkdirAll(filepath.Dir(sockPath), 0o700); err != nil {
		if s.logger != nil {
			s.logger.Warn("admin unix socket mkdir failed", "path", sockPath, "error", err)
		}
		return func() {}
	}
	_ = os.Remove(sockPath)
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		if s.logger != nil {
			s.logger.Warn("admin unix socket listen failed", "path", sockPath, "error", err)
		}
		return func() {}
	}
	_ = os.Chmod(sockPath, 0o600)

	srv := &http.Server{
		Handler:           s.adminSocketHandler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		if s.logger != nil {
			s.logger.Info("omnipulse local admin socket listening", "path", sockPath)
		}
		if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
			if s.logger != nil {
				s.logger.Warn("admin unix socket stopped with error", "path", sockPath, "error", err)
			}
		}
	}()
	return func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		_ = os.Remove(sockPath)
	}
}
