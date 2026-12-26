package master

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
	"github.com/HANLINGVABCN/omnipulse/internal/proxydeploy"
	"github.com/HANLINGVABCN/omnipulse/internal/storage"
)

func (s *Server) registerCustomProxyRoutes() {
	s.mux.HandleFunc("/api/proxy/custom/overview", s.requireWebEnabled(s.requireAPIAuth(s.handleCustomProxyOverview)))
	s.mux.HandleFunc("/api/proxy/custom/import/scan", s.requireWebEnabled(s.requireAPIAuth(s.handleCustomProxyImportScan)))
	s.mux.HandleFunc("/api/proxy/custom/nodes", s.requireWebEnabled(s.requireAPIAuth(s.handleCustomProxyNodes)))
	s.mux.HandleFunc("/api/proxy/custom/nodes/", s.requireWebEnabled(s.requireAPIAuth(s.handleCustomProxyNodeItem)))
	s.mux.HandleFunc("/api/proxy/custom/subs", s.requireWebEnabled(s.requireAPIAuth(s.handleCustomProxySubs)))
	s.mux.HandleFunc("/api/proxy/custom/subs/", s.requireWebEnabled(s.requireAPIAuth(s.handleCustomProxySubItem)))
	s.mux.HandleFunc("/api/proxy/custom/test", s.requireWebEnabled(s.requireAPIAuth(s.handleCustomProxyTest)))
	s.mux.HandleFunc("/api/proxy/custom-sub/", s.handleCustomProxySubPublic)
}

func randomHexID(prefix string, nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return prefix + hex.EncodeToString(b)
}

type projectProxyNodeView struct {
	ID         string                 `json:"id"`
	NodeID     string                 `json:"node_id"`
	NodeAlias  string                 `json:"node_alias"`
	NodeStatus string                 `json:"node_status"`
	CNLocked   bool                   `json:"cn_locked"`
	RiskScore  int                    `json:"risk_score"`
	Name       string                 `json:"name"`
	Kind       string                 `json:"kind"`
	Protocol   string                 `json:"protocol"`
	RawProto    string                  `json:"raw_protocol"`
	Server      string                  `json:"server"`
	AltServer   string                  `json:"alt_server,omitempty"`
	Port        int                     `json:"port"`
	Fingerprint string                `json:"fingerprint"`
	Hops       []proxydeploy.CustomHop `json:"hops"`
	ShareURI   string                 `json:"share_uri,omitempty"`
}

type customProxyNodeView struct {
	ID          string                  `json:"id"`
	Name        string                  `json:"name"`
	Kind        string                  `json:"kind"`
	Protocol    string                  `json:"protocol"`
	Server      string                  `json:"server"`
	Port        int                     `json:"port"`
	Fingerprint string                  `json:"fingerprint"`
	Hops        []proxydeploy.CustomHop `json:"hops"`
	ShareURI    string                  `json:"share_uri,omitempty"`
	CreatedAt   time.Time               `json:"created_at"`
	UpdatedAt   time.Time               `json:"updated_at"`
}

type testerNodeView struct {
	NodeID          string   `json:"node_id"`
	Alias           string   `json:"alias"`
	Online          bool     `json:"online"`
	PublicIPv4      string   `json:"public_ipv4,omitempty"`
	PublicIPv6      string   `json:"public_ipv6,omitempty"`
	ActiveProtocols []string `json:"active_protocols,omitempty"`
}

type customProxySubView struct {
	ID          string                    `json:"id"`
	Name        string                    `json:"name"`
	Remark      string                    `json:"remark,omitempty"`
	SingleCount int                       `json:"single_count"`
	ChainCount  int                       `json:"chain_count"`
	ItemsCount  int                       `json:"items_count"`
	Items       []proxydeploy.CustomEntry `json:"items,omitempty"`
	URLs        map[string]string         `json:"urls"`
	CreatedAt   time.Time                 `json:"created_at"`
	UpdatedAt   time.Time                 `json:"updated_at"`
}

func (s *Server) collectProjectProxyNodes() ([]projectProxyNodeView, map[string]proxydeploy.CustomHop, map[string]string, map[string][]string) {
	nodes, _ := s.store.ListNodes(s.cfg.TenantID, "")
	nodeMap := make(map[string]storage.NodeRecord, len(nodes))
	for _, n := range nodes {
		nodeMap[n.ID] = n
	}
	inbs, _ := s.store.ListProxyInbounds("")
	out := make([]projectProxyNodeView, 0)
	hopByRef := make(map[string]proxydeploy.CustomHop)
	fpToName := make(map[string]string)
	activeProtosByNode := make(map[string][]string)

	for _, inb := range inbs {
		if !inb.Enabled || inb.Protocol == "tsubasa" {
			continue
		}
		n, ok := nodeMap[inb.NodeID]
		if !ok {
			continue
		}
		activeProtosByNode[n.ID] = append(activeProtosByNode[n.ID], inb.Protocol)
		ep := s.resolveProxyInboundEndpoint(n, inb.ListenPort, inb.Protocol)
		host := ep.Host
		if host == "" {
			continue
		}
		altHost := ""
		if ep.EntrySource == "nat_custom" {
			if v6 := strings.TrimSpace(n.PublicIPv6); v6 != "" && v6 != host {
				altHost = v6
			}
		} else if strings.TrimSpace(n.PublicIPv4) != "" && strings.TrimSpace(n.PublicIPv6) != "" {
			if host == strings.TrimSpace(n.PublicIPv4) {
				altHost = strings.TrimSpace(n.PublicIPv6)
			} else {
				altHost = strings.TrimSpace(n.PublicIPv4)
			}
		}
		spec, err := proxydeploy.ParseInboundSpec(inb.ConfigJSON)
		if err != nil {
			continue
		}
		alias := strings.TrimSpace(n.Alias)
		if alias == "" {
			alias = n.ID
		}
		uri := proxydeploy.BuildShareURIWithPort(spec, alias, host, ep.Port)
		subItem := proxydeploy.SubItem{
			NodeAlias:  alias,
			ServerHost: host,
			ServerPort: ep.Port,
			Spec:       spec,
			ShareURI:   uri,
		}
		hop := proxydeploy.BuildHopFromProjectInbound(n.ID, subItem)
		hopByRef[hop.RefID] = hop
		fpToName[hop.Fingerprint] = hop.Name

		cnLocked := false
		riskScore := 0
		if ih := buildIPHealthSummary(n.Profiles, s.cfg.AlertRules.RiskScoreHigh); ih != nil {
			cnLocked = ih.CNLocked
			riskScore = ih.RiskScore
		}
		status := n.Status
		if s.hub != nil && s.hub.IsNodeOnline(n.ID) {
			status = "online"
		}
		out = append(out, projectProxyNodeView{
			ID:          hop.RefID,
			NodeID:      n.ID,
			NodeAlias:   alias,
			NodeStatus:  status,
			CNLocked:    cnLocked,
			RiskScore:   riskScore,
			Name:        hop.Name,
			Kind:        "single",
			Protocol:    hop.Protocol,
			RawProto:    inb.Protocol,
			Server:      hop.Server,
			AltServer:   altHost,
			Port:        hop.Port,
			Fingerprint: hop.Fingerprint,
			Hops:        []proxydeploy.CustomHop{hop},
			ShareURI:    hop.ShareURI,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].NodeAlias != out[j].NodeAlias {
			return out[i].NodeAlias < out[j].NodeAlias
		}
		return out[i].RawProto < out[j].RawProto
	})
	return out, hopByRef, fpToName, activeProtosByNode
}

func (s *Server) collectCustomProxyNodes() ([]customProxyNodeView, map[string]proxydeploy.CustomEntry, map[string]string) {
	recs, _ := s.store.ListCustomProxyNodes()
	out := make([]customProxyNodeView, 0, len(recs))
	byID := make(map[string]proxydeploy.CustomEntry, len(recs))
	fpToName := make(map[string]string, len(recs))
	for _, r := range recs {
		var hops []proxydeploy.CustomHop
		_ = json.Unmarshal([]byte(r.ConfigJSON), &hops)
		if len(hops) == 0 {
			continue
		}
		// Ensure ref_id is populated on single external nodes
		if len(hops) == 1 && hops[0].RefID == "" {
			hops[0].RefID = r.ID
			hops[0].Source = "custom"
		}
		kind := r.Kind
		if kind == "" {
			if len(hops) > 1 {
				kind = "chain"
			} else {
				kind = "single"
			}
		}
		fp := r.Fingerprint
		if fp == "" {
			fp = proxydeploy.ComputeEntryFingerprint(hops)
		}
		fpToName[fp] = r.Name
		byID[r.ID] = proxydeploy.CustomEntry{
			ID:          r.ID,
			Name:        r.Name,
			Kind:        kind,
			Hops:        hops,
			Fingerprint: fp,
		}
		out = append(out, customProxyNodeView{
			ID:          r.ID,
			Name:        r.Name,
			Kind:        kind,
			Protocol:    r.Protocol,
			Server:      r.Server,
			Port:        r.Port,
			Fingerprint: fp,
			Hops:        hops,
			ShareURI:    r.ShareURI,
			CreatedAt:   r.CreatedAt,
			UpdatedAt:   r.UpdatedAt,
		})
	}
	return out, byID, fpToName
}

func (s *Server) collectSingBoxTesterNodes(activeProtosByNode map[string][]string) []testerNodeView {
	nodes, _ := s.store.ListNodes(s.cfg.TenantID, "")
	out := make([]testerNodeView, 0)
	for _, n := range nodes {
		hasSB := n.SysMetrics != nil && n.SysMetrics.HasSingBox
		active := activeProtosByNode[n.ID]
		if !hasSB && len(active) == 0 {
			continue
		}
		alias := strings.TrimSpace(n.Alias)
		if alias == "" {
			alias = n.ID
		}
		online := n.Status == "online"
		if s.hub != nil && s.hub.IsNodeOnline(n.ID) {
			online = true
		}
		out = append(out, testerNodeView{
			NodeID:          n.ID,
			Alias:           alias,
			Online:          online,
			PublicIPv4:      n.PublicIPv4,
			PublicIPv6:      n.PublicIPv6,
			ActiveProtocols: active,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Online != out[j].Online {
			return out[i].Online
		}
		return out[i].Alias < out[j].Alias
	})
	return out
}

func (s *Server) buildCustomSubURLs(r *http.Request, token string) map[string]string {
	base := strings.TrimRight(s.resolvePublicBaseURL(r), "/")
	subBase := fmt.Sprintf("%s/api/proxy/custom-sub/%s", base, token)
	return map[string]string{
		"clash":  subBase + "?format=clash",
		"base64": subBase + "?format=base64",
		"raw":    subBase + "?format=raw",
	}
}

func (s *Server) buildCustomSubView(r *http.Request, rec storage.CustomProxySubRecord, includeItems bool) customProxySubView {
	var items []proxydeploy.CustomEntry
	_ = json.Unmarshal([]byte(rec.ItemsJSON), &items)
	singleCnt, chainCnt := 0, 0
	for _, it := range items {
		if len(it.Hops) > 1 || it.Kind == "chain" {
			chainCnt++
		} else if len(it.Hops) == 1 {
			singleCnt++
		}
	}
	v := customProxySubView{
		ID:          rec.ID,
		Name:        rec.Name,
		Remark:      rec.Remark,
		SingleCount: singleCnt,
		ChainCount:  chainCnt,
		ItemsCount:  len(items),
		URLs:        s.buildCustomSubURLs(r, rec.Token),
		CreatedAt:   rec.CreatedAt,
		UpdatedAt:   rec.UpdatedAt,
	}
	if includeItems {
		if items == nil {
			items = []proxydeploy.CustomEntry{}
		}
		v.Items = s.resolveEntriesLive(items)
	}
	return v
}

func (s *Server) resolveEntriesLive(entries []proxydeploy.CustomEntry) []proxydeploy.CustomEntry {
	_, projByRef, _, _ := s.collectProjectProxyNodes()
	_, extByID, _ := s.collectCustomProxyNodes()
	out := make([]proxydeploy.CustomEntry, 0, len(entries))
	for _, e := range entries {
		if len(e.Hops) == 0 {
			continue
		}
		resolvedHops := make([]proxydeploy.CustomHop, 0, len(e.Hops))
		for _, h := range e.Hops {
			if strings.HasPrefix(h.RefID, "op:") {
				if live, ok := projByRef[h.RefID]; ok {
					// Only preserve an explicit alternate IP if the user manually pinned IPv4/IPv6 via the toggle
					if h.ServerPinned && h.Server != "" && h.Server != live.Server && live.ClashProxy != nil {
						parts := strings.Split(h.RefID, ":")
						if len(parts) == 3 {
							if nRec, nErr := s.store.GetNodeByID(s.cfg.TenantID, parts[1]); nErr == nil {
								v4 := strings.TrimSpace(nRec.PublicIPv4)
								v6 := strings.TrimSpace(nRec.PublicIPv6)
								if (h.Server == v4 && v4 != "") || (h.Server == v6 && v6 != "") {
									live.Server = h.Server
									live.ServerPinned = true
									live.ClashProxy["server"] = h.Server
									live.Fingerprint = proxydeploy.ComputeHopFingerprint(live.Protocol, live.Server, live.Port, live.ClashProxy)
									live.ShareURI = proxydeploy.BuildShareURIFromClashProxy(live.Name, live.ClashProxy)
								}
							}
						}
					}
					resolvedHops = append(resolvedHops, live)
					continue
				}
			} else if strings.HasPrefix(h.RefID, "ext:") {
				if liveExt, ok := extByID[h.RefID]; ok && len(liveExt.Hops) == 1 {
					cp := liveExt.Hops[0]
					if h.Name != "" {
						cp.Name = h.Name
					}
					resolvedHops = append(resolvedHops, cp)
					continue
				}
			}
			if h.ClashProxy != nil {
				resolvedHops = append(resolvedHops, h)
			}
		}
		if len(resolvedHops) == 0 {
			continue
		}
		e.Hops = resolvedHops
		if len(resolvedHops) > 1 {
			e.Kind = "chain"
		} else {
			e.Kind = "single"
		}
		e.Fingerprint = proxydeploy.ComputeEntryFingerprint(resolvedHops)
		out = append(out, e)
	}
	return out
}

func (s *Server) handleCustomProxyOverview(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	projNodes, _, _, activeByNode := s.collectProjectProxyNodes()
	customNodes, _, _ := s.collectCustomProxyNodes()
	subRecs, _ := s.store.ListCustomProxySubs()
	subs := make([]customProxySubView, 0, len(subRecs))
	for _, sr := range subRecs {
		subs = append(subs, s.buildCustomSubView(r, sr, false))
	}
	testers := s.collectSingBoxTesterNodes(activeByNode)

	writeJSON(w, http.StatusOK, map[string]any{
		"project_nodes": projNodes,
		"custom_nodes":  customNodes,
		"subs":          subs,
		"tester_nodes":  testers,
	})
}

func (s *Server) handleCustomProxyImportScan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Raw string `json:"raw"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	parsed, format, err := proxydeploy.ParseArbitraryProxyConfig(req.Raw)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	_, _, projFP, _ := s.collectProjectProxyNodes()
	_, _, extFP := s.collectCustomProxyNodes()
	marked := proxydeploy.MarkScannedDuplicates(parsed, projFP, extFP)

	newCnt, dupCnt, chainCnt := 0, 0, 0
	for _, it := range marked {
		if it.Duplicate {
			dupCnt++
		} else {
			newCnt++
		}
		if it.Kind == "chain" || len(it.Hops) > 1 {
			chainCnt++
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"format":      format,
		"total":       len(marked),
		"new_count":   newCnt,
		"dup_count":   dupCnt,
		"chain_count": chainCnt,
		"items":       marked,
	})
}

func (s *Server) handleCustomProxyNodes(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		list, _, _ := s.collectCustomProxyNodes()
		writeJSON(w, http.StatusOK, map[string]any{"items": list})
	case http.MethodPost:
		var req struct {
			Items          []proxydeploy.CustomEntry `json:"items"`
			SkipDuplicates bool                      `json:"skip_duplicates"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&req); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		if len(req.Items) == 0 {
			http.Error(w, "items required", http.StatusBadRequest)
			return
		}
		_, _, projFP, _ := s.collectProjectProxyNodes()
		_, _, extFP := s.collectCustomProxyNodes()
		seenNew := make(map[string]bool)

		imported := 0
		skipped := 0
		for _, it := range req.Items {
			if len(it.Hops) == 0 {
				continue
			}
			for i := range it.Hops {
				it.Hops[i].Protocol = proxydeploy.NormalizeProxyProtocol(it.Hops[i].Protocol)
				if it.Hops[i].Fingerprint == "" {
					it.Hops[i].Fingerprint = proxydeploy.ComputeHopFingerprint(it.Hops[i].Protocol, it.Hops[i].Server, it.Hops[i].Port, it.Hops[i].ClashProxy)
				}
			}
			fp := proxydeploy.ComputeEntryFingerprint(it.Hops)
			if req.SkipDuplicates {
				if _, isProj := projFP[fp]; isProj {
					skipped++
					continue
				}
				if _, isExt := extFP[fp]; isExt {
					skipped++
					continue
				}
				if seenNew[fp] {
					skipped++
					continue
				}
			}
			seenNew[fp] = true

			id := randomHexID("ext:", 8)
			kind := "single"
			proto := it.Hops[0].Protocol
			server := it.Hops[0].Server
			port := it.Hops[0].Port
			shareURI := it.Hops[0].ShareURI
			if len(it.Hops) > 1 {
				kind = "chain"
				last := it.Hops[len(it.Hops)-1]
				proto = fmt.Sprintf("chain(%d)", len(it.Hops))
				server = last.Server
				port = last.Port
				shareURI = ""
			} else {
				it.Hops[0].RefID = id
				it.Hops[0].Source = "custom"
			}
			name := strings.TrimSpace(it.Name)
			if name == "" {
				if kind == "chain" {
					parts := make([]string, len(it.Hops))
					for i, h := range it.Hops {
						parts[i] = h.Name
					}
					name = strings.Join(parts, " → ")
				} else {
					name = it.Hops[0].Name
				}
			}
			rawHops, _ := json.Marshal(it.Hops)
			rec := storage.CustomProxyNodeRecord{
				ID:          id,
				Name:        name,
				Kind:        kind,
				Protocol:    proto,
				Server:      server,
				Port:        port,
				Fingerprint: fp,
				ConfigJSON:  string(rawHops),
				ShareURI:    shareURI,
			}
			if err := s.store.UpsertCustomProxyNode(rec); err == nil {
				imported++
			}
		}
		list, _, _ := s.collectCustomProxyNodes()
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":       true,
			"imported": imported,
			"skipped":  skipped,
			"items":    list,
		})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleCustomProxyNodeItem(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(strings.TrimPrefix(r.URL.Path, "/api/proxy/custom/nodes/"))
	if id == "" || strings.Contains(id, "/") {
		http.NotFound(w, r)
		return
	}
	switch r.Method {
	case http.MethodPut, http.MethodPatch:
		var req struct {
			Name string `json:"name"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req); err != nil || strings.TrimSpace(req.Name) == "" {
			http.Error(w, "name required", http.StatusBadRequest)
			return
		}
		ok, err := s.store.RenameCustomProxyNode(id, req.Name)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if !ok {
			http.Error(w, "节点不存在", http.StatusNotFound)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	case http.MethodDelete:
		if err := s.store.DeleteCustomProxyNode(id); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleCustomProxySubs(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		recs, _ := s.store.ListCustomProxySubs()
		out := make([]customProxySubView, 0, len(recs))
		for _, rec := range recs {
			out = append(out, s.buildCustomSubView(r, rec, false))
		}
		writeJSON(w, http.StatusOK, map[string]any{"subs": out})
	case http.MethodPost:
		var req struct {
			Name   string                    `json:"name"`
			Remark string                    `json:"remark"`
			Items  []proxydeploy.CustomEntry `json:"items"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&req); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		name := strings.TrimSpace(req.Name)
		if name == "" {
			name = "自定义订阅"
		}
		if req.Items == nil {
			req.Items = []proxydeploy.CustomEntry{}
		}
		rawItems, _ := json.Marshal(req.Items)
		rec := storage.CustomProxySubRecord{
			ID:        randomHexID("sub_", 8),
			Token:     randomHexID("", 16),
			Name:      name,
			Remark:    strings.TrimSpace(req.Remark),
			ItemsJSON: string(rawItems),
		}
		if err := s.store.UpsertCustomProxySub(rec); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		saved, _ := s.store.GetCustomProxySub(rec.ID)
		if saved != nil {
			rec = *saved
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "sub": s.buildCustomSubView(r, rec, true)})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleCustomProxySubItem(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(strings.TrimPrefix(r.URL.Path, "/api/proxy/custom/subs/"))
	if id == "" || strings.Contains(id, "/") {
		http.NotFound(w, r)
		return
	}
	switch r.Method {
	case http.MethodGet:
		rec, err := s.store.GetCustomProxySub(id)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if rec == nil {
			http.Error(w, "自定义订阅不存在", http.StatusNotFound)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "sub": s.buildCustomSubView(r, *rec, true)})
	case http.MethodPut, http.MethodPatch:
		rec, err := s.store.GetCustomProxySub(id)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if rec == nil {
			http.Error(w, "自定义订阅不存在", http.StatusNotFound)
			return
		}
		var req struct {
			Name   *string                    `json:"name"`
			Remark *string                    `json:"remark"`
			Items  *[]proxydeploy.CustomEntry `json:"items"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&req); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		if req.Name != nil && strings.TrimSpace(*req.Name) != "" {
			rec.Name = strings.TrimSpace(*req.Name)
		}
		if req.Remark != nil {
			rec.Remark = strings.TrimSpace(*req.Remark)
		}
		if req.Items != nil {
			sanitized := make([]proxydeploy.CustomEntry, 0, len(*req.Items))
			for _, it := range *req.Items {
				if len(it.Hops) == 0 {
					continue
				}
				if len(it.Hops) > 1 {
					it.Kind = "chain"
				} else {
					it.Kind = "single"
				}
				it.Fingerprint = proxydeploy.ComputeEntryFingerprint(it.Hops)
				sanitized = append(sanitized, it)
			}
			raw, _ := json.Marshal(sanitized)
			rec.ItemsJSON = string(raw)
		}
		if err := s.store.UpsertCustomProxySub(*rec); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		updated, _ := s.store.GetCustomProxySub(rec.ID)
		if updated != nil {
			rec = updated
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "sub": s.buildCustomSubView(r, *rec, true)})
	case http.MethodDelete:
		if err := s.store.DeleteCustomProxySub(id); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleCustomProxyTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		TesterNodeID string                  `json:"tester_node_id"`
		Hops         []proxydeploy.CustomHop `json:"hops"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 512*1024)).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	req.TesterNodeID = strings.TrimSpace(req.TesterNodeID)
	if req.TesterNodeID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "请先选择一台已安装 sing-box 的机器作为测速节点"})
		return
	}
	if len(req.Hops) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "缺少待测试节点信息"})
		return
	}
	node, err := s.store.GetNodeByID(s.cfg.TenantID, req.TesterNodeID)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "所选测速机器不存在"})
		return
	}
	if s.hub == nil || !s.hub.IsNodeOnline(req.TesterNodeID) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "所选测速机器当前离线，请换一台在线机器"})
		return
	}

	resolved := s.resolveEntriesLive([]proxydeploy.CustomEntry{{Name: "test", Hops: req.Hops}})
	if len(resolved) == 0 || len(resolved[0].Hops) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "节点配置无法解析，请检查是否已删除源节点"})
		return
	}
	payloadBytes, _ := json.Marshal(map[string]any{"hops": resolved[0].Hops})
	ctx, cancel := context.WithTimeout(r.Context(), 16*time.Second)
	defer cancel()
	rpcResp, err := s.hub.SendRPC(ctx, req.TesterNodeID, protocol.RPCRequestPayload{
		Service:    "proxy",
		Method:     "test_node",
		BodyBase64: base64.StdEncoding.EncodeToString(payloadBytes),
	})
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":                false,
			"error":             "测速 RPC 超时或断开: " + err.Error(),
			"tester_node_id":    node.ID,
			"tester_node_alias": node.Alias,
		})
		return
	}
	if !rpcResp.OK {
		errMsg := rpcResp.Error
		if strings.Contains(errMsg, "unknown proxy rpc method") {
			errMsg = "该机器 Agent 版本较旧，请先在「节点」页升级该机器 Agent 后再用于测速"
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":                false,
			"error":             errMsg,
			"tester_node_id":    node.ID,
			"tester_node_alias": node.Alias,
		})
		return
	}
	raw, dErr := base64.StdEncoding.DecodeString(rpcResp.BodyBase64)
	if dErr != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": "测速结果解码失败"})
		return
	}
	var res proxydeploy.ProxyTestResult
	if err := json.Unmarshal(raw, &res); err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": "测速结果解析失败"})
		return
	}
	targets := make([]string, 0, len(resolved[0].Hops))
	for _, h := range resolved[0].Hops {
		targets = append(targets, fmt.Sprintf("%s (%s:%d)", h.Name, h.Server, h.Port))
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                res.OK,
		"latency_ms":        res.LatencyMS,
		"status_code":       res.StatusCode,
		"method":            res.Method,
		"error":             res.Error,
		"detail":            res.Detail,
		"tested_target":     strings.Join(targets, " → "),
		"tester_node_id":    node.ID,
		"tester_node_alias": node.Alias,
	})
}

func (s *Server) handleCustomProxySubPublic(w http.ResponseWriter, r *http.Request) {
	tok := strings.TrimPrefix(r.URL.Path, "/api/proxy/custom-sub/")
	tok = strings.TrimSpace(strings.Split(tok, "/")[0])
	if tok == "" {
		http.Error(w, "401 Invalid Custom Subscription Token", http.StatusUnauthorized)
		return
	}
	rec, err := s.store.GetCustomProxySubByToken(tok)
	if err != nil || rec == nil {
		if s.guard != nil {
			c := s.guard.ExtractClient(r)
			s.guard.RecordFailure(c, "api", r.Method, r.URL.Path, "自定义订阅 Token 探测失败")
		}
		http.Error(w, "401 Invalid Custom Subscription Token", http.StatusUnauthorized)
		return
	}
	var items []proxydeploy.CustomEntry
	_ = json.Unmarshal([]byte(rec.ItemsJSON), &items)
	resolved := s.resolveEntriesLive(items)

	format := strings.TrimSpace(r.URL.Query().Get("format"))
	if format == "" {
		format = "clash"
	}
	out := proxydeploy.RenderCustomSubscription(resolved, rec.Name, format)
	if strings.EqualFold(format, "clash") || strings.EqualFold(format, "yaml") {
		w.Header().Set("Content-Type", "text/yaml; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`inline; filename="%s.yaml"`, strings.ReplaceAll(rec.ID, `"`, "")))
	} else {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	}
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(out))
}
