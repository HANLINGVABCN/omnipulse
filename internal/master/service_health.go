package master

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/probe"
	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
	"github.com/HANLINGVABCN/omnipulse/internal/storage"
)

const serviceHealthTTL = 3 * time.Minute

type SiteHealthItem struct {
	SiteID       string    `json:"site_id"`
	NodeID       string    `json:"node_id"`
	NodeAlias    string    `json:"node_alias"`
	Domain       string    `json:"domain"`
	URL          string    `json:"url"`
	Type         string    `json:"type"`
	Enabled      bool      `json:"enabled"`
	Status       string    `json:"status"` // ok | error | disabled | pending
	StatusCode   int       `json:"status_code,omitempty"`
	LatencyMs    int       `json:"latency_ms"`
	SSLDaysLeft  int       `json:"ssl_days_left"`
	SSLExpiresAt string    `json:"ssl_expires_at,omitempty"`
	ErrorMsg     string    `json:"error_msg,omitempty"`
	CheckedAt    time.Time `json:"checked_at,omitempty"`
}

type ProxyHealthItem struct {
	Key           string    `json:"key"`
	NodeID        string    `json:"node_id"`
	NodeAlias     string    `json:"node_alias"`
	Protocol      string    `json:"protocol"`
	ProtocolLabel string    `json:"protocol_label"`
	Transport     string    `json:"transport"`
	Target        string    `json:"target"`
	ListenPort    int       `json:"listen_port"`
	NodeOnline    bool      `json:"node_online"`
	ProbeMode     string    `json:"probe_mode"` // tcp | udp_runtime
	Status        string    `json:"status"`     // ok | error | pending
	LatencyMs     int       `json:"latency_ms"`
	ErrorMsg      string    `json:"error_msg,omitempty"`
	CheckedAt     time.Time `json:"checked_at,omitempty"`
}

type ServiceHealthMonitor struct {
	srv *Server

	mu              sync.RWMutex
	siteCache       map[string]SiteHealthItem
	siteCheckedAt   time.Time
	siteRefreshing  bool
	proxyCache      map[string]ProxyHealthItem
	proxyCheckedAt  time.Time
	proxyRefreshing bool
}

func NewServiceHealthMonitor(s *Server) *ServiceHealthMonitor {
	return &ServiceHealthMonitor{
		srv:        s,
		siteCache:  make(map[string]SiteHealthItem),
		proxyCache: make(map[string]ProxyHealthItem),
	}
}

func (m *ServiceHealthMonitor) RunLoop(ctx context.Context) {
	// Warm up cache shortly after startup so first page view has live status dots.
	go func() {
		select {
		case <-ctx.Done():
			return
		case <-time.After(12 * time.Second):
			wCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
			defer cancel()
			m.RefreshSites(wCtx, "")
			m.RefreshProxies(wCtx, "")
		}
	}()

	ticker := time.NewTicker(serviceHealthTTL)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			rCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
			m.RefreshSites(rCtx, "")
			m.RefreshProxies(rCtx, "")
			cancel()
		}
	}
}

func siteHealthKey(nodeID, siteID string) string {
	return nodeID + "|" + siteID
}

func proxyHealthKey(nodeID, proto string) string {
	return nodeID + "|" + proto
}

func buildSiteProbeTarget(st protocol.SiteRecord) (kind string, targetURL string, isWildcard bool) {
	dom := strings.TrimSpace(st.Domain)
	if dom == "" || strings.Contains(dom, "*") || strings.HasPrefix(dom, ":") {
		return "https", dom, true
	}
	low := strings.ToLower(dom)
	if strings.HasPrefix(low, "http://") {
		return "http", dom, false
	}
	if strings.HasPrefix(low, "https://") {
		return "https", dom, false
	}
	if strings.EqualFold(st.TLSMode, "off") || (!st.AutoHTTPS && strings.TrimSpace(st.TLSMode) == "") {
		return "http", "http://" + dom, false
	}
	return "https", "https://" + dom, false
}

func (m *ServiceHealthMonitor) probeOneSite(ctx context.Context, st protocol.SiteRecord, alias string) SiteHealthItem {
	kind, targetURL, isWildcard := buildSiteProbeTarget(st)
	item := SiteHealthItem{
		SiteID:      st.ID,
		NodeID:      st.NodeID,
		NodeAlias:   alias,
		Domain:      st.Domain,
		URL:         targetURL,
		Type:        st.Type,
		Enabled:     st.Enabled,
		SSLDaysLeft: -1,
		CheckedAt:   time.Now().UTC(),
	}
	if !st.Enabled {
		item.Status = "disabled"
		return item
	}
	rt := m.srv.hub.NodeRuntime(st.NodeID).Sites
	if isWildcard {
		if rt != nil && rt.CaddyInstalled && !rt.Running {
			item.Status = "error"
			item.ErrorMsg = firstNonEmpty(rt.PortConflict, rt.LastErr, "Caddy 引擎未运行")
		} else if rt != nil && rt.SiteHealth != nil {
			if sh, ok := rt.SiteHealth[st.ID]; ok && sh.Status == "error" {
				item.Status = "error"
				item.ErrorMsg = firstNonEmpty(sh.Reason, "上游目标异常")
			} else {
				item.Status = "ok"
			}
		} else {
			item.Status = "ok"
		}
		return item
	}

	res := probe.RunUptimeCheck(ctx, probe.UptimeCheckRequest{
		Kind:       kind,
		Target:     targetURL,
		Method:     http.MethodGet,
		TimeoutSec: 5,
	})
	item.StatusCode = res.StatusCode
	item.LatencyMs = res.LatencyMs
	item.SSLDaysLeft = res.SSLDaysLeft
	item.SSLExpiresAt = res.SSLExpiresAt
	item.CheckedAt = res.CheckedAt

	// Treat HTTP 200..499 (including 401 BasicAuth / 403 CF Access / 404 API root) as reachable web service;
	// 5xx (502/503/504/52x) or network/DNS/TLS errors are marked as down/error.
	if res.OK || (res.StatusCode >= 200 && res.StatusCode < 500) {
		item.Status = "ok"
		item.ErrorMsg = ""
		return item
	}
	item.Status = "error"
	item.ErrorMsg = firstNonEmpty(res.ErrorMsg, fmt.Sprintf("HTTP %d", res.StatusCode))
	return item
}

func (m *ServiceHealthMonitor) RefreshSites(ctx context.Context, onlySiteKey string) []SiteHealthItem {
	sites, err := m.srv.store.ListSites("")
	if err != nil {
		return nil
	}
	nodes, _ := m.srv.store.ListNodes(m.srv.cfg.TenantID, "")
	aliasByID := make(map[string]string, len(nodes))
	for _, n := range nodes {
		if n.Alias != "" {
			aliasByID[n.ID] = n.Alias
		} else {
			aliasByID[n.ID] = n.ID
		}
	}

	var targets []protocol.SiteRecord
	validKeys := make(map[string]bool, len(sites))
	for _, st := range sites {
		k := siteHealthKey(st.NodeID, st.ID)
		validKeys[k] = true
		if onlySiteKey == "" || onlySiteKey == k || onlySiteKey == st.ID {
			targets = append(targets, st)
		}
	}

	if onlySiteKey == "" {
		m.mu.Lock()
		m.siteRefreshing = true
		m.mu.Unlock()
		defer func() {
			m.mu.Lock()
			m.siteRefreshing = false
			m.mu.Unlock()
		}()
	}

	results := make([]SiteHealthItem, len(targets))
	sem := make(chan struct{}, 10)
	var wg sync.WaitGroup
	for i, st := range targets {
		wg.Add(1)
		go func(idx int, rec protocol.SiteRecord) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			alias := aliasByID[rec.NodeID]
			if alias == "" {
				alias = rec.NodeID
			}
			results[idx] = m.probeOneSite(ctx, rec, alias)
		}(i, st)
	}
	wg.Wait()

	now := time.Now().UTC()
	m.mu.Lock()
	if onlySiteKey == "" {
		// Prune deleted sites
		for k := range m.siteCache {
			if !validKeys[k] {
				delete(m.siteCache, k)
			}
		}
		m.siteCheckedAt = now
	}
	for _, it := range results {
		m.siteCache[siteHealthKey(it.NodeID, it.SiteID)] = it
	}
	m.mu.Unlock()

	return m.SnapshotSites()
}

func (m *ServiceHealthMonitor) SnapshotSites() []SiteHealthItem {
	sites, _ := m.srv.store.ListSites("")
	nodes, _ := m.srv.store.ListNodes(m.srv.cfg.TenantID, "")
	aliasByID := make(map[string]string, len(nodes))
	for _, n := range nodes {
		if n.Alias != "" {
			aliasByID[n.ID] = n.Alias
		} else {
			aliasByID[n.ID] = n.ID
		}
	}

	m.mu.RLock()
	out := make([]SiteHealthItem, 0, len(sites))
	needAsyncWarm := false
	for _, st := range sites {
		k := siteHealthKey(st.NodeID, st.ID)
		alias := aliasByID[st.NodeID]
		if alias == "" {
			alias = st.NodeID
		}
		if cached, ok := m.siteCache[k]; ok && cached.Enabled == st.Enabled && cached.Domain == st.Domain {
			cached.NodeAlias = alias
			out = append(out, cached)
			continue
		}
		_, targetURL, _ := buildSiteProbeTarget(st)
		status := "pending"
		if !st.Enabled {
			status = "disabled"
		} else {
			needAsyncWarm = true
		}
		out = append(out, SiteHealthItem{
			SiteID:      st.ID,
			NodeID:      st.NodeID,
			NodeAlias:   alias,
			Domain:      st.Domain,
			URL:         targetURL,
			Type:        st.Type,
			Enabled:     st.Enabled,
			Status:      status,
			SSLDaysLeft: -1,
		})
	}
	stale := m.siteCheckedAt.IsZero() || time.Since(m.siteCheckedAt) > serviceHealthTTL
	busy := m.siteRefreshing
	m.mu.RUnlock()

	if (needAsyncWarm || (stale && len(sites) > 0)) && !busy {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
			defer cancel()
			m.RefreshSites(ctx, "")
		}()
	}

	sortSiteHealth(out)
	return out
}

func sortSiteHealth(items []SiteHealthItem) {
	rank := func(s string) int {
		switch s {
		case "error":
			return 0
		case "pending":
			return 1
		case "ok":
			return 2
		default:
			return 3
		}
	}
	sort.Slice(items, func(i, j int) bool {
		ri, rj := rank(items[i].Status), rank(items[j].Status)
		if ri != rj {
			return ri < rj
		}
		if items[i].Domain != items[j].Domain {
			return items[i].Domain < items[j].Domain
		}
		return items[i].NodeAlias < items[j].NodeAlias
	})
}

func proxyProtocolMeta(proto string) (label, transport string) {
	switch strings.ToLower(strings.TrimSpace(proto)) {
	case "vless_reality":
		return "VLESS Reality", "tcp"
	case "hysteria2":
		return "Hysteria2", "udp"
	case "tuic":
		return "TUIC v5", "udp"
	case "trojan":
		return "Trojan", "tcp"
	case "vmess_ws":
		return "VMess WS", "tcp"
	case "ss2022":
		return "SS-2022", "both"
	case "socks5":
		return "SOCKS5", "both"
	case "tsubasa":
		return "Tsubasa", "udp"
	default:
		return proto, "tcp"
	}
}

func (m *ServiceHealthMonitor) probeOneProxy(ctx context.Context, ib storage.ProxyInboundRecord, node storage.NodeRecord) ProxyHealthItem {
	label, transport := proxyProtocolMeta(ib.Protocol)
	alias := node.Alias
	if alias == "" {
		alias = node.ID
	}
	ep := m.srv.resolveProxyInboundEndpoint(node, ib.ListenPort, ib.Protocol)
	host := strings.TrimSpace(ep.Host)
	port := ep.Port
	target := ""
	if host != "" && port > 0 {
		target = net.JoinHostPort(host, strconv.Itoa(port))
	} else if port > 0 {
		target = fmt.Sprintf(":%d", port)
	}
	online := m.srv.hub.IsNodeOnline(node.ID)
	prt := m.srv.hub.NodeRuntime(node.ID).Proxy
	now := time.Now().UTC()

	item := ProxyHealthItem{
		Key:           proxyHealthKey(node.ID, ib.Protocol),
		NodeID:        node.ID,
		NodeAlias:     alias,
		Protocol:      ib.Protocol,
		ProtocolLabel: label,
		Transport:     transport,
		Target:        target,
		ListenPort:    port,
		NodeOnline:    online,
		CheckedAt:     now,
	}

	if transport == "udp" {
		item.ProbeMode = "udp_runtime"
		if !online {
			item.Status = "error"
			item.ErrorMsg = "节点离线"
			return item
		}
		item.LatencyMs = m.srv.hub.MeasureNodeRTTMs(ctx, node.ID)
		if item.LatencyMs <= 0 && host != "" {
			// Fallback: probe node's SSH port TCP RTT if WSS Pong wasn't available
			sshPort := node.SSHPort
			if sshPort <= 0 {
				sshPort = 22
			}
			if r := probe.RunUptimeCheck(ctx, probe.UptimeCheckRequest{
				Kind:       "tcp",
				Target:     net.JoinHostPort(host, strconv.Itoa(sshPort)),
				TimeoutSec: 3,
			}); r.OK && r.LatencyMs > 0 {
				item.LatencyMs = r.LatencyMs
			}
		}
		if ib.Protocol == "tsubasa" {
			if prt != nil && prt.TsubasaRunning {
				item.Status = "ok"
			} else {
				item.Status = "error"
				item.ErrorMsg = firstNonEmpty(func() string {
					if prt != nil {
						return prt.TsubasaLastErr
					}
					return ""
				}(), "Tsubasa 进程未运行")
			}
			return item
		}
		if prt != nil && prt.Running {
			item.Status = "ok"
		} else if prt != nil && prt.LastErr != "" {
			item.Status = "error"
			item.ErrorMsg = prt.LastErr
		} else {
			item.Status = "error"
			item.ErrorMsg = "sing-box 进程未运行"
		}
		return item
	}

	// TCP / Dual-stack protocols: run real TCP connect check against resolved public host:port.
	item.ProbeMode = "tcp"
	if !online {
		item.Status = "error"
		item.ErrorMsg = "节点离线"
		return item
	}
	if prt != nil && !prt.Running && prt.LastErr != "" {
		item.Status = "error"
		item.ErrorMsg = prt.LastErr
		return item
	}
	if host == "" || port <= 0 {
		item.Status = "error"
		item.ErrorMsg = "缺少公网连接地址或端口"
		return item
	}
	res := probe.RunUptimeCheck(ctx, probe.UptimeCheckRequest{
		Kind:       "tcp",
		Target:     target,
		TimeoutSec: 5,
	})
	item.LatencyMs = res.LatencyMs
	item.CheckedAt = res.CheckedAt
	if res.OK {
		item.Status = "ok"
	} else {
		item.Status = "error"
		item.ErrorMsg = firstNonEmpty(res.ErrorMsg, "TCP 端口不可达")
	}
	return item
}

func (m *ServiceHealthMonitor) RefreshProxies(ctx context.Context, onlyKey string) []ProxyHealthItem {
	inbs, err := m.srv.store.ListProxyInbounds("")
	if err != nil {
		return nil
	}
	nodes, _ := m.srv.store.ListNodes(m.srv.cfg.TenantID, "")
	nodeByID := make(map[string]storage.NodeRecord, len(nodes))
	for _, n := range nodes {
		nodeByID[n.ID] = n
	}

	type pair struct {
		ib   storage.ProxyInboundRecord
		node storage.NodeRecord
	}
	var targets []pair
	validKeys := make(map[string]bool)
	for _, ib := range inbs {
		if !ib.Enabled {
			continue
		}
		n, ok := nodeByID[ib.NodeID]
		if !ok || n.NodeType == "proxy" {
			continue
		}
		k := proxyHealthKey(ib.NodeID, ib.Protocol)
		validKeys[k] = true
		if onlyKey == "" || onlyKey == k {
			targets = append(targets, pair{ib: ib, node: n})
		}
	}

	if onlyKey == "" {
		m.mu.Lock()
		m.proxyRefreshing = true
		m.mu.Unlock()
		defer func() {
			m.mu.Lock()
			m.proxyRefreshing = false
			m.mu.Unlock()
		}()
	}

	results := make([]ProxyHealthItem, len(targets))
	sem := make(chan struct{}, 10)
	var wg sync.WaitGroup
	for i, p := range targets {
		wg.Add(1)
		go func(idx int, item pair) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			results[idx] = m.probeOneProxy(ctx, item.ib, item.node)
		}(i, p)
	}
	wg.Wait()

	now := time.Now().UTC()
	m.mu.Lock()
	if onlyKey == "" {
		for k := range m.proxyCache {
			if !validKeys[k] {
				delete(m.proxyCache, k)
			}
		}
		m.proxyCheckedAt = now
	}
	for _, it := range results {
		m.proxyCache[it.Key] = it
	}
	m.mu.Unlock()

	return m.SnapshotProxies()
}

func (m *ServiceHealthMonitor) SnapshotProxies() []ProxyHealthItem {
	inbs, _ := m.srv.store.ListProxyInbounds("")
	nodes, _ := m.srv.store.ListNodes(m.srv.cfg.TenantID, "")
	nodeByID := make(map[string]storage.NodeRecord, len(nodes))
	for _, n := range nodes {
		nodeByID[n.ID] = n
	}

	m.mu.RLock()
	out := make([]ProxyHealthItem, 0, len(inbs))
	needAsyncWarm := false
	enabledCount := 0
	for _, ib := range inbs {
		if !ib.Enabled {
			continue
		}
		n, ok := nodeByID[ib.NodeID]
		if !ok || n.NodeType == "proxy" {
			continue
		}
		enabledCount++
		k := proxyHealthKey(ib.NodeID, ib.Protocol)
		alias := n.Alias
		if alias == "" {
			alias = n.ID
		}
		if cached, ok := m.proxyCache[k]; ok {
			cached.NodeAlias = alias
			cached.NodeOnline = m.srv.hub.IsNodeOnline(n.ID)
			out = append(out, cached)
			continue
		}
		needAsyncWarm = true
		label, tr := proxyProtocolMeta(ib.Protocol)
		ep := m.srv.resolveProxyInboundEndpoint(n, ib.ListenPort, ib.Protocol)
		target := ""
		if ep.Host != "" && ep.Port > 0 {
			target = net.JoinHostPort(ep.Host, strconv.Itoa(ep.Port))
		}
		out = append(out, ProxyHealthItem{
			Key:           k,
			NodeID:        n.ID,
			NodeAlias:     alias,
			Protocol:      ib.Protocol,
			ProtocolLabel: label,
			Transport:     tr,
			Target:        target,
			ListenPort:    ep.Port,
			NodeOnline:    m.srv.hub.IsNodeOnline(n.ID),
			ProbeMode:     func() string { if tr == "udp" { return "udp_runtime" }; return "tcp" }(),
			Status:        "pending",
		})
	}
	stale := m.proxyCheckedAt.IsZero() || time.Since(m.proxyCheckedAt) > serviceHealthTTL
	busy := m.proxyRefreshing
	m.mu.RUnlock()

	if (needAsyncWarm || (stale && enabledCount > 0)) && !busy {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
			defer cancel()
			m.RefreshProxies(ctx, "")
		}()
	}

	sortProxyHealth(out)
	return out
}

func sortProxyHealth(items []ProxyHealthItem) {
	rank := func(s string) int {
		switch s {
		case "error":
			return 0
		case "pending":
			return 1
		default:
			return 2
		}
	}
	sort.Slice(items, func(i, j int) bool {
		ri, rj := rank(items[i].Status), rank(items[j].Status)
		if ri != rj {
			return ri < rj
		}
		if items[i].NodeAlias != items[j].NodeAlias {
			return items[i].NodeAlias < items[j].NodeAlias
		}
		return items[i].Protocol < items[j].Protocol
	})
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

// --- HTTP Handlers ---

func (s *Server) handleSitesHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	items := s.serviceHealth.SnapshotSites()
	s.serviceHealth.mu.RLock()
	checkedAt := s.serviceHealth.siteCheckedAt
	refreshing := s.serviceHealth.siteRefreshing
	s.serviceHealth.mu.RUnlock()
	writeJSON(w, http.StatusOK, buildSitesHealthResp(items, checkedAt, refreshing))
}

func (s *Server) handleSitesHealthCheck(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		NodeID string `json:"node_id"`
		SiteID string `json:"site_id"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	key := ""
	if strings.TrimSpace(req.NodeID) != "" && strings.TrimSpace(req.SiteID) != "" {
		key = siteHealthKey(strings.TrimSpace(req.NodeID), strings.TrimSpace(req.SiteID))
	} else if strings.TrimSpace(req.SiteID) != "" {
		key = strings.TrimSpace(req.SiteID)
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	items := s.serviceHealth.RefreshSites(ctx, key)
	s.serviceHealth.mu.RLock()
	checkedAt := s.serviceHealth.siteCheckedAt
	s.serviceHealth.mu.RUnlock()
	writeJSON(w, http.StatusOK, buildSitesHealthResp(items, checkedAt, false))
}

func buildSitesHealthResp(items []SiteHealthItem, checkedAt time.Time, refreshing bool) map[string]any {
	var okCnt, errCnt, disCnt, pendCnt, enabledCnt int
	for _, it := range items {
		if it.Enabled {
			enabledCnt++
		}
		switch it.Status {
		case "ok":
			okCnt++
		case "error":
			errCnt++
		case "disabled":
			disCnt++
		default:
			pendCnt++
		}
	}
	return map[string]any{
		"checked_at": checkedAt,
		"refreshing": refreshing,
		"summary": map[string]int{
			"total":    len(items),
			"enabled":  enabledCnt,
			"ok":       okCnt,
			"error":    errCnt,
			"disabled": disCnt,
			"pending":  pendCnt,
		},
		"items": items,
	}
}

func (s *Server) handleProxyHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	items := s.serviceHealth.SnapshotProxies()
	s.serviceHealth.mu.RLock()
	checkedAt := s.serviceHealth.proxyCheckedAt
	refreshing := s.serviceHealth.proxyRefreshing
	s.serviceHealth.mu.RUnlock()
	writeJSON(w, http.StatusOK, buildProxyHealthResp(items, checkedAt, refreshing))
}

func (s *Server) handleProxyHealthCheck(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		NodeID   string `json:"node_id"`
		Protocol string `json:"protocol"`
		Key      string `json:"key"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	key := strings.TrimSpace(req.Key)
	if key == "" && strings.TrimSpace(req.NodeID) != "" && strings.TrimSpace(req.Protocol) != "" {
		key = proxyHealthKey(strings.TrimSpace(req.NodeID), strings.TrimSpace(req.Protocol))
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	items := s.serviceHealth.RefreshProxies(ctx, key)
	s.serviceHealth.mu.RLock()
	checkedAt := s.serviceHealth.proxyCheckedAt
	s.serviceHealth.mu.RUnlock()
	writeJSON(w, http.StatusOK, buildProxyHealthResp(items, checkedAt, false))
}

func buildProxyHealthResp(items []ProxyHealthItem, checkedAt time.Time, refreshing bool) map[string]any {
	var okCnt, errCnt, pendCnt int
	for _, it := range items {
		switch it.Status {
		case "ok":
			okCnt++
		case "error":
			errCnt++
		default:
			pendCnt++
		}
	}
	return map[string]any{
		"checked_at": checkedAt,
		"refreshing": refreshing,
		"summary": map[string]int{
			"total":   len(items),
			"ok":      okCnt,
			"error":   errCnt,
			"pending": pendCnt,
		},
		"items": items,
	}
}
