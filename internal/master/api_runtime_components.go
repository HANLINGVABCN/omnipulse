package master

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/mesh"
	"github.com/HANLINGVABCN/omnipulse/internal/proxydeploy"
	"github.com/HANLINGVABCN/omnipulse/internal/security"
	"github.com/HANLINGVABCN/omnipulse/internal/sites"
)

const (
	kvSingBoxMasterMeta  = "singbox_master_meta"
	kvEasyTierMasterMeta = "easytier_master_meta"
	kvCaddyMasterMeta    = "caddy_master_meta"
)

var safeSemverRe = regexp.MustCompile(`^[0-9]+(?:\.[0-9]+){1,2}(?:[.-][a-zA-Z0-9]+)*$`)

type componentMasterMeta struct {
	Version   string    `json:"version"`
	UpdatedAt time.Time `json:"updated_at"`
}

func (s *Server) loadComponentMeta(kvKey string) componentMasterMeta {
	var m componentMasterMeta
	if raw, ok, _ := s.store.GetKV(kvKey); ok && strings.TrimSpace(raw) != "" {
		_ = json.Unmarshal([]byte(raw), &m)
	}
	return m
}

func (s *Server) saveComponentMeta(kvKey, ver string) {
	raw, err := json.Marshal(componentMasterMeta{
		Version:   ver,
		UpdatedAt: time.Now().UTC(),
	})
	if err == nil {
		_ = s.store.SetKV(kvKey, string(raw))
	}
}

func (s *Server) effectiveReleasesDir() string {
	relDir := strings.TrimSpace(s.cfg.ReleasesDir)
	if relDir == "" {
		return "./dist"
	}
	return relDir
}

func probeCaddyVersionDirect(path string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	out, err := execCommandCombined(ctx, path, "version")
	if err != nil {
		return ""
	}
	fields := strings.Fields(out)
	if len(fields) > 0 {
		return strings.TrimPrefix(strings.TrimPrefix(fields[0], "v"), "V")
	}
	return ""
}

// --- sing-box Master Version & Fleet Upgrade ---

func (s *Server) handleSingBoxVersion(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	relDir := s.effectiveReleasesDir()
	meta := s.loadComponentMeta(kvSingBoxMasterMeta)

	bins := make(map[string]map[string]any, 2)
	for _, arch := range []string{"amd64", "arm64"} {
		name := "sing-box-linux-" + arch
		fp := filepath.Join(relDir, name)
		if sha, sz, mt, ok := fileSHA256Meta(fp); ok {
			entry := map[string]any{
				"available":  true,
				"sha256":     sha,
				"short_sha":  sha[:12],
				"size":       sz,
				"updated_at": mt,
			}
			if runtime.GOOS == "linux" && runtime.GOARCH == arch {
				if info, ok := proxydeploy.ProbeSingBoxBinaryPath(fp); ok && info.Version != "" {
					entry["version"] = info.Version
					if meta.Version == "" {
						meta.Version = info.Version
					}
				}
			}
			bins[arch] = entry
		} else {
			bins[arch] = map[string]any{"available": false}
		}
	}

	var remote *proxydeploy.SingBoxReleaseInfo
	remoteErr := ""
	if r.URL.Query().Get("check_remote") == "1" {
		rel, err := proxydeploy.FetchLatestSingBoxRelease(r.Context())
		if err != nil {
			remoteErr = err.Error()
		} else {
			remote = &rel
		}
	}

	nodes, _ := s.store.ListNodes(s.cfg.TenantID, "")
	inbs, _ := s.store.ListProxyInbounds("")
	sbEnabled := make(map[string]bool)
	for _, ib := range inbs {
		if ib.Enabled && ib.Protocol != "tsubasa" {
			sbEnabled[ib.NodeID] = true
		}
	}
	type nodeItem struct {
		NodeID    string `json:"node_id"`
		Alias     string `json:"alias"`
		Online    bool   `json:"online"`
		Installed bool   `json:"installed"`
		Running   bool   `json:"running"`
		Version   string `json:"version,omitempty"`
		LastErr   string `json:"last_err,omitempty"`
	}
	nodeStates := make([]nodeItem, 0)
	for _, n := range nodes {
		if n.NodeType == "proxy" {
			continue
		}
		rt := s.hub.NodeRuntime(n.ID).Proxy
		installed := n.SysMetrics != nil && n.SysMetrics.HasSingBox
		running := rt != nil && rt.Running && len(rt.Protocols) > 0 && !(len(rt.Protocols) == 1 && rt.Protocols[0] == "tsubasa")
		ver := ""
		if rt != nil && rt.SingBoxVersion != "" {
			ver = rt.SingBoxVersion
		} else if n.SysMetrics != nil && n.SysMetrics.SingBoxVersion != "" {
			ver = n.SysMetrics.SingBoxVersion
		}
		if !installed && !sbEnabled[n.ID] && !running && ver == "" {
			continue
		}
		item := nodeItem{
			NodeID:    n.ID,
			Alias:     n.Alias,
			Online:    s.hub.IsNodeOnline(n.ID),
			Installed: installed || ver != "",
			Running:   running,
			Version:   ver,
		}
		if rt != nil {
			item.LastErr = rt.LastErr
		}
		nodeStates = append(nodeStates, item)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"component":       "sing-box",
		"default_version": proxydeploy.DefaultSingBoxVersion,
		"cached_version":  meta.Version,
		"binaries":        bins,
		"remote":          remote,
		"remote_error":    remoteErr,
		"nodes":           nodeStates,
	})
}

func (s *Server) handleSingBoxUpgrade(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Version   string `json:"version"`
		PushNodes *bool  `json:"push_nodes"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 8<<10)).Decode(&req)

	ver := strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(req.Version), "v"), "V")
	if ver == "" {
		rel, err := proxydeploy.FetchLatestSingBoxRelease(r.Context())
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		ver = rel.Version
	}
	if !safeSemverRe.MatchString(ver) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "无效的 sing-box 版本号格式"})
		return
	}

	relDir := s.effectiveReleasesDir()
	if err := os.MkdirAll(relDir, 0755); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}

	dlCtx, cancel := context.WithTimeout(r.Context(), 300*time.Second)
	defer cancel()

	var sumLines []string
	for _, arch := range []string{"amd64", "arm64"} {
		name := "sing-box-linux-" + arch
		dst := filepath.Join(relDir, name)
		sha, err := proxydeploy.DownloadOfficialSingBox(dlCtx, ver, arch, dst)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": fmt.Sprintf("下载校验 %s 失败: %v", name, err)})
			return
		}
		if sha == "" {
			sha, _ = security.FileSHA256Hex(dst)
		}
		sumLines = append(sumLines, fmt.Sprintf("%s  %s", sha, name))
	}
	if err := mergeChecksumsFile(filepath.Join(relDir, "checksums.sha256"), []byte(strings.Join(sumLines, "\n")+"\n")); err != nil && s.logger != nil {
		s.logger.Warn("merge sing-box checksums failed", "error", err)
	}
	s.saveComponentMeta(kvSingBoxMasterMeta, ver)

	pushNodes := true
	if req.PushNodes != nil {
		pushNodes = *req.PushNodes
	}
	nodeResults := make([]map[string]any, 0)
	if pushNodes {
		nodes, _ := s.store.ListNodes(s.cfg.TenantID, "")
		inbs, _ := s.store.ListProxyInbounds("")
		sbNodes := make(map[string]bool)
		for _, ib := range inbs {
			if ib.Enabled && ib.Protocol != "tsubasa" {
				sbNodes[ib.NodeID] = true
			}
		}
		for _, n := range nodes {
			if n.NodeType == "proxy" {
				continue
			}
			installed := n.SysMetrics != nil && n.SysMetrics.HasSingBox
			if !installed && !sbNodes[n.ID] {
				continue
			}
			if n.ProtectedLock {
				nodeResults = append(nodeResults, map[string]any{"node_id": n.ID, "alias": n.Alias, "ok": false, "error": "节点已开启高敏保护锁，已跳过"})
				continue
			}
			if !s.hub.IsNodeOnline(n.ID) {
				nodeResults = append(nodeResults, map[string]any{"node_id": n.ID, "alias": n.Alias, "ok": false, "error": "节点离线（待上线后可手动触发热更）"})
				continue
			}
			pCtx, pCancel := context.WithTimeout(r.Context(), 150*time.Second)
			_, pErr := s.callNodeJSONRPC(pCtx, n.ID, "proxy", "singbox_upgrade", nil)
			pCancel()
			if pErr != nil {
				nodeResults = append(nodeResults, map[string]any{"node_id": n.ID, "alias": n.Alias, "ok": false, "error": pErr.Error()})
			} else {
				nodeResults = append(nodeResults, map[string]any{"node_id": n.ID, "alias": n.Alias, "ok": true})
			}
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":           true,
		"component":    "sing-box",
		"version":      ver,
		"node_results": nodeResults,
	})
}

// --- EasyTier Master Version & Fleet Upgrade ---

func (s *Server) handleEasyTierVersion(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	relDir := s.effectiveReleasesDir()
	meta := s.loadComponentMeta(kvEasyTierMasterMeta)

	bins := make(map[string]map[string]any, 2)
	for _, arch := range []string{"amd64", "arm64"} {
		name := "easytier-linux-" + arch
		fp := filepath.Join(relDir, name)
		if sha, sz, mt, ok := fileSHA256Meta(fp); ok {
			entry := map[string]any{
				"available":  true,
				"sha256":     sha,
				"short_sha":  sha[:12],
				"size":       sz,
				"updated_at": mt,
			}
			if runtime.GOOS == "linux" && runtime.GOARCH == arch {
				if info, ok := mesh.ProbeEasyTierBinaryPath(fp); ok && info.Version != "" {
					entry["version"] = info.Version
					if meta.Version == "" {
						meta.Version = info.Version
					}
				}
			}
			bins[arch] = entry
		} else {
			bins[arch] = map[string]any{"available": false}
		}
	}

	var remote *mesh.EasyTierReleaseInfo
	remoteErr := ""
	if r.URL.Query().Get("check_remote") == "1" {
		rel, err := mesh.FetchLatestEasyTierRelease(r.Context())
		if err != nil {
			remoteErr = err.Error()
		} else {
			remote = &rel
		}
	}

	nodes, _ := s.store.ListNodes(s.cfg.TenantID, "")
	meshNodes, _ := s.store.ListMeshNodes()
	meshMap := make(map[string]bool, len(meshNodes))
	for _, m := range meshNodes {
		if m.Enabled {
			meshMap[m.NodeID] = true
		}
	}
	type nodeItem struct {
		NodeID    string `json:"node_id"`
		Alias     string `json:"alias"`
		Online    bool   `json:"online"`
		Installed bool   `json:"installed"`
		Running   bool   `json:"running"`
		Version   string `json:"version,omitempty"`
		LastErr   string `json:"last_err,omitempty"`
	}
	nodeStates := make([]nodeItem, 0)
	for _, n := range nodes {
		if n.NodeType == "proxy" {
			continue
		}
		rt := s.hub.NodeRuntime(n.ID).Mesh
		installed := n.SysMetrics != nil && n.SysMetrics.HasEasyTier
		running := rt != nil && rt.Running
		ver := ""
		if rt != nil && rt.EasyTierVersion != "" {
			ver = rt.EasyTierVersion
		} else if rt != nil && rt.Self != nil && rt.Self.Version != "" {
			ver = mesh.ParseEasyTierVersion(rt.Self.Version).Version
		} else if n.SysMetrics != nil && n.SysMetrics.EasyTierVersion != "" {
			ver = n.SysMetrics.EasyTierVersion
		}
		if !installed && !meshMap[n.ID] && !running && ver == "" {
			continue
		}
		item := nodeItem{
			NodeID:    n.ID,
			Alias:     n.Alias,
			Online:    s.hub.IsNodeOnline(n.ID),
			Installed: installed || ver != "",
			Running:   running,
			Version:   ver,
		}
		if rt != nil {
			item.LastErr = rt.LastErr
		}
		nodeStates = append(nodeStates, item)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"component":       "easytier",
		"default_version": mesh.DefaultEasyTierVersion,
		"cached_version":  meta.Version,
		"binaries":        bins,
		"remote":          remote,
		"remote_error":    remoteErr,
		"nodes":           nodeStates,
	})
}

func (s *Server) handleEasyTierUpgrade(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Version   string `json:"version"`
		PushNodes *bool  `json:"push_nodes"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 8<<10)).Decode(&req)

	ver := strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(req.Version), "v"), "V")
	if ver == "" {
		rel, err := mesh.FetchLatestEasyTierRelease(r.Context())
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		ver = rel.Version
	}
	if !safeSemverRe.MatchString(ver) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "无效的 EasyTier 版本号格式"})
		return
	}

	relDir := s.effectiveReleasesDir()
	if err := os.MkdirAll(relDir, 0755); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}

	dlCtx, cancel := context.WithTimeout(r.Context(), 300*time.Second)
	defer cancel()

	var sumLines []string
	for _, arch := range []string{"amd64", "arm64"} {
		coreName := "easytier-linux-" + arch
		cliName := "easytier-cli-linux-" + arch
		coreDst := filepath.Join(relDir, coreName)
		cliDst := filepath.Join(relDir, cliName)
		coreSHA, cliSHA, err := mesh.DownloadOfficialEasyTierToDist(dlCtx, ver, arch, coreDst, cliDst)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": fmt.Sprintf("下载校验 %s 失败: %v", coreName, err)})
			return
		}
		if coreSHA != "" {
			sumLines = append(sumLines, fmt.Sprintf("%s  %s", coreSHA, coreName))
		}
		if cliSHA != "" {
			sumLines = append(sumLines, fmt.Sprintf("%s  %s", cliSHA, cliName))
		}
	}
	if err := mergeChecksumsFile(filepath.Join(relDir, "checksums.sha256"), []byte(strings.Join(sumLines, "\n")+"\n")); err != nil && s.logger != nil {
		s.logger.Warn("merge easytier checksums failed", "error", err)
	}
	s.saveComponentMeta(kvEasyTierMasterMeta, ver)

	pushNodes := true
	if req.PushNodes != nil {
		pushNodes = *req.PushNodes
	}
	nodeResults := make([]map[string]any, 0)
	if pushNodes {
		nodes, _ := s.store.ListNodes(s.cfg.TenantID, "")
		meshNodes, _ := s.store.ListMeshNodes()
		meshEnabled := make(map[string]bool, len(meshNodes))
		for _, m := range meshNodes {
			if m.Enabled {
				meshEnabled[m.NodeID] = true
			}
		}
		for _, n := range nodes {
			if n.NodeType == "proxy" {
				continue
			}
			installed := n.SysMetrics != nil && n.SysMetrics.HasEasyTier
			if !installed && !meshEnabled[n.ID] {
				continue
			}
			if n.ProtectedLock {
				nodeResults = append(nodeResults, map[string]any{"node_id": n.ID, "alias": n.Alias, "ok": false, "error": "节点已开启高敏保护锁，已跳过"})
				continue
			}
			if !s.hub.IsNodeOnline(n.ID) {
				nodeResults = append(nodeResults, map[string]any{"node_id": n.ID, "alias": n.Alias, "ok": false, "error": "节点离线（待上线后可手动触发热更）"})
				continue
			}
			pCtx, pCancel := context.WithTimeout(r.Context(), 150*time.Second)
			_, pErr := s.callNodeJSONRPC(pCtx, n.ID, "mesh", "upgrade", nil)
			pCancel()
			if pErr != nil {
				nodeResults = append(nodeResults, map[string]any{"node_id": n.ID, "alias": n.Alias, "ok": false, "error": pErr.Error()})
			} else {
				nodeResults = append(nodeResults, map[string]any{"node_id": n.ID, "alias": n.Alias, "ok": true})
			}
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":           true,
		"component":    "easytier",
		"version":      ver,
		"node_results": nodeResults,
	})
}

// --- Caddy Master Version & Fleet Upgrade ---

func (s *Server) handleCaddyVersion(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	relDir := s.effectiveReleasesDir()
	meta := s.loadComponentMeta(kvCaddyMasterMeta)

	bins := make(map[string]map[string]any, 2)
	for _, arch := range []string{"amd64", "arm64"} {
		name := "caddy-linux-" + arch
		fp := filepath.Join(relDir, name)
		if sha, sz, mt, ok := fileSHA256Meta(fp); ok {
			entry := map[string]any{
				"available":  true,
				"sha256":     sha,
				"short_sha":  sha[:12],
				"size":       sz,
				"updated_at": mt,
			}
			if runtime.GOOS == "linux" && runtime.GOARCH == arch {
				if v := probeCaddyVersionDirect(fp); v != "" {
					entry["version"] = v
					if meta.Version == "" {
						meta.Version = v
					}
				}
			}
			bins[arch] = entry
		} else {
			bins[arch] = map[string]any{"available": false}
		}
	}

	var remote *sites.CaddyReleaseInfo
	remoteErr := ""
	if r.URL.Query().Get("check_remote") == "1" {
		rel, err := sites.FetchLatestCaddyRelease(r.Context())
		if err != nil {
			remoteErr = err.Error()
		} else {
			remote = &rel
		}
	}

	nodes, _ := s.store.ListNodes(s.cfg.TenantID, "")
	type nodeItem struct {
		NodeID    string `json:"node_id"`
		Alias     string `json:"alias"`
		Online    bool   `json:"online"`
		Installed bool   `json:"installed"`
		Running   bool   `json:"running"`
		Version   string `json:"version,omitempty"`
		LastErr   string `json:"last_err,omitempty"`
	}
	nodeStates := make([]nodeItem, 0)
	for _, n := range nodes {
		if n.NodeType == "proxy" {
			continue
		}
		rt := s.hub.NodeRuntime(n.ID).Sites
		if rt == nil || (!rt.CaddyInstalled && !rt.Running && rt.CaddyVersion == "") {
			continue
		}
		nodeStates = append(nodeStates, nodeItem{
			NodeID:    n.ID,
			Alias:     n.Alias,
			Online:    s.hub.IsNodeOnline(n.ID),
			Installed: rt.CaddyInstalled,
			Running:   rt.Running,
			Version:   strings.TrimPrefix(strings.TrimPrefix(rt.CaddyVersion, "v"), "V"),
			LastErr:   rt.LastErr,
		})
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"component":       "caddy",
		"default_version": sites.DefaultCaddyVersion,
		"cached_version":  meta.Version,
		"binaries":        bins,
		"remote":          remote,
		"remote_error":    remoteErr,
		"nodes":           nodeStates,
	})
}

func (s *Server) handleCaddyUpgrade(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Version   string `json:"version"`
		PushNodes *bool  `json:"push_nodes"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 8<<10)).Decode(&req)

	ver := strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(req.Version), "v"), "V")
	if ver == "" {
		rel, err := sites.FetchLatestCaddyRelease(r.Context())
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		ver = rel.Version
	}
	if !safeSemverRe.MatchString(ver) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "无效的 Caddy 版本号格式"})
		return
	}

	relDir := s.effectiveReleasesDir()
	if err := os.MkdirAll(relDir, 0755); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}

	dlCtx, cancel := context.WithTimeout(r.Context(), 300*time.Second)
	defer cancel()

	var sumLines []string
	for _, arch := range []string{"amd64", "arm64"} {
		name := "caddy-linux-" + arch
		dst := filepath.Join(relDir, name)
		sha, err := sites.DownloadOfficialCaddyVersion(dlCtx, ver, "linux", arch, dst)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": fmt.Sprintf("下载校验 %s 失败: %v", name, err)})
			return
		}
		if sha == "" {
			sha, _ = security.FileSHA256Hex(dst)
		}
		sumLines = append(sumLines, fmt.Sprintf("%s  %s", sha, name))
	}
	if err := mergeChecksumsFile(filepath.Join(relDir, "checksums.sha256"), []byte(strings.Join(sumLines, "\n")+"\n")); err != nil && s.logger != nil {
		s.logger.Warn("merge caddy checksums failed", "error", err)
	}
	s.saveComponentMeta(kvCaddyMasterMeta, ver)

	pushNodes := true
	if req.PushNodes != nil {
		pushNodes = *req.PushNodes
	}
	nodeResults := make([]map[string]any, 0)
	if pushNodes {
		nodes, _ := s.store.ListNodes(s.cfg.TenantID, "")
		for _, n := range nodes {
			if n.NodeType == "proxy" {
				continue
			}
			rt := s.hub.NodeRuntime(n.ID).Sites
			if rt == nil || (!rt.CaddyInstalled && !rt.Running) {
				continue
			}
			if n.ProtectedLock {
				nodeResults = append(nodeResults, map[string]any{"node_id": n.ID, "alias": n.Alias, "ok": false, "error": "节点已开启高敏保护锁，已跳过"})
				continue
			}
			if !s.hub.IsNodeOnline(n.ID) {
				nodeResults = append(nodeResults, map[string]any{"node_id": n.ID, "alias": n.Alias, "ok": false, "error": "节点离线（待上线后可手动触发热更）"})
				continue
			}
			pCtx, pCancel := context.WithTimeout(r.Context(), 150*time.Second)
			raw, pErr := s.callNodeJSONRPC(pCtx, n.ID, "sites", "upgrade_caddy", nil)
			pCancel()
			if pErr != nil {
				nodeResults = append(nodeResults, map[string]any{"node_id": n.ID, "alias": n.Alias, "ok": false, "error": pErr.Error()})
			} else {
				var uRes struct {
					Version string `json:"version"`
				}
				_ = json.Unmarshal(raw, &uRes)
				if uRes.Version != "" {
					s.hub.PatchNodeSiteInstalled(n.ID, true, uRes.Version)
				}
				nodeResults = append(nodeResults, map[string]any{"node_id": n.ID, "alias": n.Alias, "ok": true, "version": uRes.Version})
			}
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":           true,
		"component":    "caddy",
		"version":      ver,
		"node_results": nodeResults,
	})
}
