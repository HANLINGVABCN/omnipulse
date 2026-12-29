package master

import (
	"context"
	"encoding/json"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/security"
	"github.com/HANLINGVABCN/omnipulse/internal/storage"
)

func (s *Server) handleUptimeMonitors(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		monitors, err := s.store.ListUptimeMonitors()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"monitors": monitors})

	case http.MethodPost:
		var m storage.UptimeMonitorRecord
		if err := json.NewDecoder(r.Body).Decode(&m); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		if strings.TrimSpace(m.ID) == "" {
			hexID, _ := security.GenerateSecretHex(6)
			m.ID = "up_" + hexID
		}
		if err := s.store.UpsertUptimeMonitor(m); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		saved, _ := s.store.GetUptimeMonitor(m.ID)
		// Run an immediate asynchronous probe so user gets results within seconds.
		if saved != nil && saved.Enabled && s.uptimeEngine != nil {
			go func(id string) {
				ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
				defer cancel()
				_, _ = s.uptimeEngine.CheckMonitorNow(ctx, id)
			}(saved.ID)
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "monitor": saved})

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleUptimeMonitorByID(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/uptime/monitors/")
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		http.NotFound(w, r)
		return
	}
	id := parts[0]

	if len(parts) == 2 && parts[1] == "check" {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
		defer cancel()
		results, err := s.uptimeEngine.CheckMonitorNow(ctx, id)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "results": results})
		return
	}

	if len(parts) == 2 && parts[1] == "history" {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		rangeKey := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("range")))
		since := time.Now().UTC().Add(-24 * time.Hour)
		switch rangeKey {
		case "7d":
			since = time.Now().UTC().Add(-7 * 24 * time.Hour)
		case "14d", "30d":
			since = time.Now().UTC().Add(-14 * 24 * time.Hour)
		}
		rows, err := s.store.ListUptimeHistory(id, since, 500)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"monitor_id": id, "history": rows})
		return
	}

	switch r.Method {
	case http.MethodPut, http.MethodPost:
		existing, err := s.store.GetUptimeMonitor(id)
		if err != nil || existing == nil {
			http.Error(w, "monitor not found", http.StatusNotFound)
			return
		}
		var m storage.UptimeMonitorRecord
		if err := json.NewDecoder(r.Body).Decode(&m); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		m.ID = id
		m.CreatedAt = existing.CreatedAt
		if err := s.store.UpsertUptimeMonitor(m); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		saved, _ := s.store.GetUptimeMonitor(id)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "monitor": saved})

	case http.MethodDelete:
		if err := s.store.DeleteUptimeMonitor(id); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleUptimeMatrix(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	monitors, err := s.store.ListUptimeMonitors()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	latest, _ := s.store.ListLatestUptimeResults()
	avail24, _ := s.store.ListUptimeAvailabilitySince(time.Now().UTC().Add(-24 * time.Hour))
	nodes, _ := s.store.ListNodes(s.cfg.TenantID, "")

	probeSources := []map[string]any{
		{"node_id": "master", "alias": "中枢 Master", "online": true},
	}
	for _, n := range nodes {
		if n.NodeType == "proxy" {
			continue
		}
		probeSources = append(probeSources, map[string]any{
			"node_id": n.ID,
			"alias":   n.Alias,
			"online":  s.hub.IsNodeOnline(n.ID),
		})
	}

	// Index latest results and 24h availability by monitor_id -> node_id
	latestMap := make(map[string]map[string]storage.UptimeResultRecord)
	for _, r := range latest {
		if latestMap[r.MonitorID] == nil {
			latestMap[r.MonitorID] = make(map[string]storage.UptimeResultRecord)
		}
		latestMap[r.MonitorID][r.NodeID] = r
	}
	availMap := make(map[string]map[string]storage.UptimeAvailabilityStat)
	for _, st := range avail24 {
		if availMap[st.MonitorID] == nil {
			availMap[st.MonitorID] = make(map[string]storage.UptimeAvailabilityStat)
		}
		availMap[st.MonitorID][st.NodeID] = st
	}

	rows := make([]map[string]any, 0, len(monitors))
	for _, m := range monitors {
		cells := latestMap[m.ID]
		if cells == nil {
			cells = map[string]storage.UptimeResultRecord{}
		}
		stats := availMap[m.ID]
		okCnt, failCnt, totalChecks, okChecks := 0, 0, 0, 0
		sslDays := -1
		sslExp := ""
		avgLatSum := 0.0
		avgLatN := 0

		for _, r := range cells {
			if r.OK {
				okCnt++
				if r.LatencyMs > 0 {
					avgLatSum += float64(r.LatencyMs)
					avgLatN++
				}
				if r.SSLDaysLeft >= 0 && (sslDays == -1 || r.SSLDaysLeft < sslDays) {
					sslDays = r.SSLDaysLeft
					sslExp = r.SSLExpiresAt
				}
			} else {
				failCnt++
			}
		}
		for _, st := range stats {
			totalChecks += st.Total
			okChecks += st.OKCount
		}
		availPct := -1.0
		if totalChecks > 0 {
			availPct = math.Round(float64(okChecks)*10000.0/float64(totalChecks)) / 100.0
		}
		avgLat := 0
		if avgLatN > 0 {
			avgLat = int(math.Round(avgLatSum / float64(avgLatN)))
		}
		status := "pending"
		if okCnt > 0 && failCnt == 0 {
			status = "up"
		} else if okCnt > 0 && failCnt > 0 {
			status = "partial" // Suspected regional block / partial outage!
		} else if failCnt > 0 {
			status = "down"
		}

		rows = append(rows, map[string]any{
			"monitor":       m,
			"status":        status,
			"ok_nodes":      okCnt,
			"fail_nodes":    failCnt,
			"avail_24h_pct": availPct,
			"avg_latency":   avgLat,
			"ssl_days_left": sslDays,
			"ssl_expires":   sslExp,
			"cells":         cells,
			"node_stats":    stats,
		})
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"monitors":      rows,
		"probe_sources": probeSources,
	})
}
