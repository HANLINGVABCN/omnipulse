package master

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/security"
)

func (s *Server) registerSecurityRoutes() {
	s.mux.HandleFunc("/api/security/overview", s.requireWebEnabled(s.requireAPIAuth(s.handleSecurityOverview)))
	s.mux.HandleFunc("/api/security/policy", s.requireWebEnabled(s.requireAPIAuth(s.handleSecurityPolicy)))
	s.mux.HandleFunc("/api/security/strict", s.requireWebEnabled(s.requireAPIAuth(s.handleSecurityStrict)))
	s.mux.HandleFunc("/api/security/bans", s.requireWebEnabled(s.requireAPIAuth(s.handleSecurityBans)))
	s.mux.HandleFunc("/api/security/bans/", s.requireWebEnabled(s.requireAPIAuth(s.handleSecurityBanItem)))
	s.mux.HandleFunc("/api/security/whitelist", s.requireWebEnabled(s.requireAPIAuth(s.handleSecurityWhitelist)))
	s.mux.HandleFunc("/api/security/whitelist/", s.requireWebEnabled(s.requireAPIAuth(s.handleSecurityWhitelistItem)))
	s.mux.HandleFunc("/api/security/events", s.requireWebEnabled(s.requireAPIAuth(s.handleSecurityEvents)))
	s.mux.HandleFunc("/api/security/events/export", s.requireWebEnabled(s.requireAPIAuth(s.handleSecurityEventsExport)))
	s.mux.HandleFunc("/api/security/sessions/revoke", s.requireWebEnabled(s.requireAPIAuth(s.handleRevokeAllSessions)))
}

func (s *Server) handleSecurityOverview(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	client := s.guard.ExtractClient(r)
	bans, _ := s.store.ListGuardBans(r.URL.Query().Get("all") == "1")
	wl, _ := s.store.ListGuardWhitelist()
	fwWL, _ := s.store.ListFirewallWhitelist("global")
	events, _ := s.store.QueryGuardEvents("all", "all", "", 80)

	s.rtMu.RLock()
	totpOn := s.cfg.Web.TOTPEnabled
	epoch := s.cfg.Web.SessionEpoch
	s.rtMu.RUnlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"stats":                 s.guard.Stats(),
		"policy":                s.guard.Policy(),
		"current_client":        client,
		"current_is_wl":         s.guard.IsWhitelisted(client.IP),
		"bans":                  bans,
		"whitelist":             wl,
		"firewall_whitelist":    fwWL,
		"recent_events":         events,
		"totp_enabled":          totpOn,
		"session_epoch":         epoch,
		"fw_blacklist_synced":   s.guard.FirewallMemoryCount(),
		"dynamic_node_wl_count": s.guard.DynamicNodeIPCount(),
	})
}

func (s *Server) handleSecurityPolicy(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, s.guard.Policy())
	case http.MethodPut, http.MethodPost:
		r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
		pol := s.guard.Policy()
		if err := json.NewDecoder(r.Body).Decode(&pol); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid json"})
			return
		}
		if pol.StrictWhitelist {
			s.ensureClientWhitelisted(r, "开启网站严格白名单自动加白当前 IP")
		}
		saved, err := s.guard.UpdatePolicy(pol)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		actor := s.guard.ExtractClient(r)
		s.guard.RecordEvent(security.GuardEvent{
			IP:          actor.IP,
			DeviceID:    actor.DeviceID,
			DeviceLabel: actor.DeviceLabel,
			UserAgent:   actor.UserAgent,
			Method:      r.Method,
			Path:        "/api/security/policy",
			Category:    "admin",
			Severity:    "info",
			Action:      "allowed",
			Detail:      fmt.Sprintf("更新安全防护策略（总开关=%v, 严格白名单=%v, 登录=%d次/%d分, 2FA=%d次/%d分, WebDAV=%d次/%d分, CC=%v, 404=%v, 恶意UA=%v, C段联动=%v, 防火墙=%v）", saved.Enabled, saved.StrictWhitelist, saved.LoginMaxFails, saved.LoginBanMinutes, saved.TOTPMaxFails, saved.TOTPBanMinutes, saved.WebDAVMaxFails, saved.WebDAVBanMinutes, saved.FloodAutoBan, saved.NotFoundAutoBan, saved.BadUAAutoBan, saved.SubnetAutoBan, saved.SyncToClusterFirewall),
		})
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "policy": saved})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleSecurityStrict(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost && r.Method != http.MethodPut {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid json"})
		return
	}
	autoWL := ""
	if req.Enabled {
		autoWL = s.ensureClientWhitelisted(r, "开启网站严格白名单自动加白当前 IP")
	}
	pol := s.guard.Policy()
	pol.StrictWhitelist = req.Enabled
	if req.Enabled {
		pol.Enabled = true
	}
	saved, err := s.guard.UpdatePolicy(pol)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	actor := s.guard.ExtractClient(r)
	s.guard.RecordEvent(security.GuardEvent{
		IP: actor.IP, DeviceID: actor.DeviceID, DeviceLabel: actor.DeviceLabel, UserAgent: actor.UserAgent,
		Method: r.Method, Path: "/api/security/strict", Category: "admin", Severity: "warn", Action: "allowed",
		Detail: fmt.Sprintf("%s网站/隧道严格白名单模式（仅放行白名单 IP）", map[bool]string{true: "开启", false: "关闭"}[req.Enabled]),
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "strict_whitelist": saved.StrictWhitelist, "auto_whitelisted_ip": autoWL, "policy": saved})
}

func (s *Server) handleSecurityBans(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		includeExp := r.URL.Query().Get("all") == "1"
		bans, err := s.store.ListGuardBans(includeExp)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"bans": bans})
	case http.MethodPost:
		r.Body = http.MaxBytesReader(w, r.Body, 32<<10)
		var req struct {
			Kind        string `json:"kind"` // "ip" | "device"
			Value       string `json:"value"`
			DeviceLabel string `json:"device_label"`
			Reason      string `json:"reason"`
			DurationMin int    `json:"duration_minutes"` // <=0 means permanent
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid json"})
			return
		}
		if req.Kind == "" {
			req.Kind = "ip"
		}
		actor := s.guard.ExtractClient(r)
		// Self-lockout guard: prevent accidentally banning your own active IP
		if req.Kind == "ip" && strings.TrimSpace(req.Value) == actor.IP {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "不能封禁你当前正在访问控制台的本机 IP (" + actor.IP + ")"})
			return
		}
		rec, err := s.guard.BanManual(req.Kind, req.Value, req.DeviceLabel, req.Reason, req.DurationMin, actor)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "ban": rec})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleSecurityBanItem(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/security/bans/")
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		http.NotFound(w, r)
		return
	}
	if len(parts) == 1 && parts[0] == "batch" && r.Method == http.MethodPost {
		var req struct {
			Action string  `json:"action"` // permanent | temp24h | unban
			IDs    []int64 `json:"ids"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid json"})
			return
		}
		actor := s.guard.ExtractClient(r)
		var affectedIPs []string
		var done int
		var opErr error
		var actionVerb, eventAct string
		switch req.Action {
		case "permanent":
			affectedIPs, done, opErr = s.store.BatchSetGuardBansPermanent(req.IDs, true)
			actionVerb, eventAct = "批量升级为永久封禁", "allowed"
		case "temp24h":
			affectedIPs, done, opErr = s.store.BatchSetGuardBansPermanent(req.IDs, false)
			actionVerb, eventAct = "批量改为 24 小时临时封禁", "allowed"
		case "unban":
			affectedIPs, done, opErr = s.store.BatchDeleteGuardBans(req.IDs)
			actionVerb, eventAct = "批量解封黑名单", "unbanned"
		default:
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid action"})
			return
		}
		if opErr != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": opErr.Error()})
			return
		}
		// Filter public non-whitelisted IPs for ONE bulk firewall sync + ONE push + ONE memory refresh!
		pubIPs := make([]string, 0, len(affectedIPs))
		for _, rawIP := range affectedIPs {
			chk := rawIP
			if idx := strings.IndexByte(chk, '/'); idx > 0 {
				chk = chk[:idx]
			}
			if _, err := security.ValidatePublicIP(chk); err != nil {
				continue
			}
			if req.Action != "unban" && s.guard.IsWhitelisted(chk) {
				continue
			}
			pubIPs = append(pubIPs, rawIP)
		}
		if len(pubIPs) > 0 {
			switch req.Action {
			case "permanent":
				_, _, _ = s.store.BatchSetFirewallBlacklistExpiry(pubIPs, nil)
			case "temp24h":
				exp := time.Now().UTC().Add(24 * time.Hour)
				_, _, _ = s.store.BatchSetFirewallBlacklistExpiry(pubIPs, &exp)
			case "unban":
				_, _, _ = s.store.BatchDeleteFirewallBlacklist(pubIPs)
			}
			s.hub.PushAllFirewallNodes()
			s.refreshGuardFirewallMemory()
		}
		_ = s.guard.Reload()
		s.guard.RecordEvent(security.GuardEvent{
			IP:          actor.IP,
			DeviceID:    actor.DeviceID,
			DeviceLabel: actor.DeviceLabel,
			UserAgent:   actor.UserAgent,
			Method:      "POST",
			Path:        "/api/security/bans/batch",
			Category:    "admin",
			Severity:    "info",
			Action:      eventAct,
			Detail:      fmt.Sprintf("%s %d 条（同步防火墙 %d 个 IP）", actionVerb, done, len(pubIPs)),
		})
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "count": done})
		return
	}
	id, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || id <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid ban id"})
		return
	}
	actor := s.guard.ExtractClient(r)

	if len(parts) == 2 && parts[1] == "permanent" && r.Method == http.MethodPost {
		var req struct {
			Permanent bool `json:"permanent"`
		}
		_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req)
		if err := s.guard.SetBanPermanent(id, req.Permanent, actor); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		return
	}
	if len(parts) == 1 && r.Method == http.MethodDelete {
		if err := s.guard.Unban(id, actor); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		return
	}
	http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
}

func (s *Server) handleSecurityWhitelist(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		wl, err := s.store.ListGuardWhitelist()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"whitelist": wl})
	case http.MethodPost:
		r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
		var req struct {
			CIDR   string `json:"cidr"`
			Remark string `json:"remark"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid json"})
			return
		}
		actor := s.guard.ExtractClient(r)
		if strings.TrimSpace(req.CIDR) == "" || strings.EqualFold(strings.TrimSpace(req.CIDR), "self") {
			req.CIDR = actor.IP
			if strings.TrimSpace(req.Remark) == "" {
				req.Remark = "管理员当前 IP"
			}
		}
		rec, err := s.guard.AddWhitelist(req.CIDR, req.Remark, actor)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "entry": rec})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleSecurityWhitelistItem(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	idStr := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/security/whitelist/"), "/")
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil || id <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid whitelist id"})
		return
	}
	actor := s.guard.ExtractClient(r)
	if err := s.guard.RemoveWhitelist(id, actor); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleSecurityEvents(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		cat := r.URL.Query().Get("category")
		sev := r.URL.Query().Get("severity")
		q := r.URL.Query().Get("q")
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		if limit <= 0 {
			limit = 200
		}
		items, err := s.store.QueryGuardEvents(cat, sev, q, limit)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"events": items})
	case http.MethodDelete:
		if err := s.store.ClearGuardEvents(); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		actor := s.guard.ExtractClient(r)
		s.guard.RecordEvent(security.GuardEvent{
			IP:          actor.IP,
			DeviceID:    actor.DeviceID,
			DeviceLabel: actor.DeviceLabel,
			Method:      "DELETE",
			Path:        "/api/security/events",
			Category:    "admin",
			Severity:    "warn",
			Action:      "allowed",
			Detail:      "管理员清空了历史安全日志",
		})
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleSecurityEventsExport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	items, err := s.store.QueryGuardEvents(r.URL.Query().Get("category"), r.URL.Query().Get("severity"), r.URL.Query().Get("q"), 1000)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="omnipulse-security-events-%s.csv"`, time.Now().Format("20060102-150405")))
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"ID", "Time(UTC)", "IP", "DeviceID", "Device", "Method", "Path", "Category", "Severity", "Action", "Detail", "UserAgent"})
	for _, e := range items {
		_ = cw.Write([]string{
			strconv.FormatInt(e.ID, 10),
			e.CreatedAt.UTC().Format(time.RFC3339),
			e.IP, e.DeviceID, e.DeviceLabel, e.Method, e.Path,
			e.Category, e.Severity, e.Action, e.Detail, e.UserAgent,
		})
	}
	cw.Flush()
}

func (s *Server) handleRevokeAllSessions(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.rtMu.Lock()
	s.cfg.Web.SessionEpoch++
	newEpoch := s.cfg.Web.SessionEpoch
	user := s.cfg.Web.Username
	s.persistConfigLocked()
	s.rtMu.Unlock()

	// Issue a fresh token for the current admin so their active browser stays logged in while all other sessions die immediately
	tok := security.IssueSessionTokenEpoch(s.sessionSecret, user, 7*24*time.Hour, newEpoch)
	s.setSessionCookie(w, r, tok)

	actor := s.guard.ExtractClient(r)
	s.guard.RecordEvent(security.GuardEvent{
		IP:          actor.IP,
		DeviceID:    actor.DeviceID,
		DeviceLabel: actor.DeviceLabel,
		Method:      "POST",
		Path:        "/api/security/sessions/revoke",
		Category:    "admin",
		Severity:    "high",
		Action:      "allowed",
		Detail:      fmt.Sprintf("已强制吊销全部旧会话令牌（Session Epoch -> %d）", newEpoch),
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "session_epoch": newEpoch, "token": tok})
}
