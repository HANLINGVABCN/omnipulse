package master

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"net/http"
	"strconv"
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

type uptimeDiscoverItem struct {
	Source           string `json:"source"` // site | proxy
	NodeID           string `json:"node_id"`
	NodeAlias        string `json:"node_alias"`
	Name             string `json:"name"`
	Kind             string `json:"kind"` // https | http | tcp
	Target           string `json:"target"`
	Detail           string `json:"detail,omitempty"`
	AlreadyMonitored bool   `json:"already_monitored"`
}

func (s *Server) handleUptimeDiscover(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	filterNodeID := strings.TrimSpace(r.URL.Query().Get("node_id"))
	monitors, _ := s.store.ListUptimeMonitors()
	existingSet := make(map[string]bool, len(monitors))
	for _, m := range monitors {
		existingSet[strings.ToLower(strings.TrimSpace(m.Kind))+"|"+strings.ToLower(strings.TrimRight(strings.TrimSpace(m.Target), "/"))] = true
	}

	nodes, _ := s.store.ListNodes(s.cfg.TenantID, "")
	nodeByID := make(map[string]storage.NodeRecord, len(nodes))
	for _, n := range nodes {
		nodeByID[n.ID] = n
	}

	seen := make(map[string]bool)
	items := make([]uptimeDiscoverItem, 0)

	// 1. Discover managed websites from 网站托管 (Caddy sites)
	sites, _ := s.store.ListSites(filterNodeID)
	for _, st := range sites {
		if !st.Enabled {
			continue
		}
		dom := strings.TrimSpace(st.Domain)
		if dom == "" || strings.Contains(dom, "*") || strings.HasPrefix(dom, ":") {
			continue
		}
		kind := "https"
		target := dom
		low := strings.ToLower(dom)
		if strings.HasPrefix(low, "http://") {
			kind = "http"
		} else if strings.HasPrefix(low, "https://") {
			kind = "https"
		} else {
			if st.TLSMode == "off" || (!st.AutoHTTPS && st.TLSMode == "") {
				kind = "http"
				target = "http://" + dom
			} else {
				kind = "https"
				target = "https://" + dom
			}
		}
		key := kind + "|" + strings.ToLower(strings.TrimRight(target, "/"))
		if seen[key] {
			continue
		}
		seen[key] = true
		alias := st.NodeID
		if n, ok := nodeByID[st.NodeID]; ok && n.Alias != "" {
			alias = n.Alias
		}
		items = append(items, uptimeDiscoverItem{
			Source:           "site",
			NodeID:           st.NodeID,
			NodeAlias:        alias,
			Name:             fmt.Sprintf("%s (%s)", strings.TrimPrefix(strings.TrimPrefix(target, "https://"), "http://"), alias),
			Kind:             kind,
			Target:           target,
			Detail:           "网站托管 · " + strings.ToUpper(kind),
			AlreadyMonitored: existingSet[key],
		})
	}

	// 2. Discover TCP-capable proxy protocol ports from 代理协议
	inbs, _ := s.store.ListProxyInbounds(filterNodeID)
	for _, ib := range inbs {
		if !ib.Enabled || ib.ListenPort <= 0 {
			continue
		}
		// Only protocols that accept TCP connections can be TCP-probed reliably.
		switch ib.Protocol {
		case "vless_reality", "trojan", "vmess_ws", "ss2022", "socks5":
		default:
			continue
		}
		n, ok := nodeByID[ib.NodeID]
		if !ok || n.NodeType == "proxy" {
			continue
		}
		ep := s.resolveProxyInboundEndpoint(n, ib.ListenPort, ib.Protocol)
		host := strings.TrimSpace(ep.Host)
		port := ep.Port
		if host == "" || port <= 0 {
			continue
		}
		target := net.JoinHostPort(host, strconv.Itoa(port))
		key := "tcp|" + strings.ToLower(target)
		if seen[key] {
			continue
		}
		seen[key] = true
		alias := n.Alias
		if alias == "" {
			alias = n.ID
		}
		items = append(items, uptimeDiscoverItem{
			Source:           "proxy",
			NodeID:           n.ID,
			NodeAlias:        alias,
			Name:             fmt.Sprintf("%s · %s (:%d)", alias, ib.Protocol, port),
			Kind:             "tcp",
			Target:           target,
			Detail:           fmt.Sprintf("代理端口 · %s", ib.Protocol),
			AlreadyMonitored: existingSet[key],
		})
	}

	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleUptimeImport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Items []struct {
			Name       string   `json:"name"`
			Kind       string   `json:"kind"`
			Target     string   `json:"target"`
			ProbeNodes []string `json:"probe_nodes"`
		} `json:"items"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	monitors, _ := s.store.ListUptimeMonitors()
	existingSet := make(map[string]bool, len(monitors))
	for _, m := range monitors {
		existingSet[strings.ToLower(strings.TrimSpace(m.Kind))+"|"+strings.ToLower(strings.TrimRight(strings.TrimSpace(m.Target), "/"))] = true
	}

	created := make([]storage.UptimeMonitorRecord, 0)
	skipped := 0
	for _, it := range req.Items {
		kind := strings.ToLower(strings.TrimSpace(it.Kind))
		target := strings.TrimSpace(it.Target)
		name := strings.TrimSpace(it.Name)
		if target == "" || name == "" {
			continue
		}
		if kind != "https" && kind != "http" && kind != "tcp" {
			kind = "https"
		}
		key := kind + "|" + strings.ToLower(strings.TrimRight(target, "/"))
		if existingSet[key] {
			skipped++
			continue
		}
		pNodes := it.ProbeNodes
		if len(pNodes) == 0 {
			pNodes = []string{"all"}
		}
		hexID, _ := security.GenerateSecretHex(6)
		rec := storage.UptimeMonitorRecord{
			ID:             "up_" + hexID,
			Name:           name,
			Kind:           kind,
			Target:         target,
			Method:         "GET",
			TimeoutSec:     8,
			IntervalSec:    60,
			SSLWarnDays:    14,
			ProbeNodes:     pNodes,
			Enabled:        true,
			FailThreshold:  2,
			NotifyRecovery: true,
		}
		if err := s.store.UpsertUptimeMonitor(rec); err != nil {
			continue
		}
		existingSet[key] = true
		created = append(created, rec)
		if s.uptimeEngine != nil {
			go func(id string) {
				ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
				defer cancel()
				_, _ = s.uptimeEngine.CheckMonitorNow(ctx, id)
			}(rec.ID)
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"created":  len(created),
		"skipped":  skipped,
		"monitors": created,
	})
}
