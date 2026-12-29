package master

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/proxydeploy"
	"github.com/HANLINGVABCN/omnipulse/internal/security"
)

const kvTsubasaMasterMeta = "tsubasa_master_meta"

// Tsubasa upstream releases use two-part (e.g. "312.25", "313.43") or three-part (e.g. "313.43.1") versions.
var safeTsubasaVersionRe = regexp.MustCompile(`^[0-9]+(?:\.[0-9]+){1,2}(?:[.-][a-zA-Z0-9]+)*$`)

type tsubasaMasterMeta struct {
	Version   string    `json:"version"`
	WireProto int       `json:"wire_proto,omitempty"`
	UpdatedAt time.Time `json:"updated_at"`
}

func (s *Server) loadTsubasaMasterMeta() tsubasaMasterMeta {
	var m tsubasaMasterMeta
	if raw, ok, _ := s.store.GetKV(kvTsubasaMasterMeta); ok && strings.TrimSpace(raw) != "" {
		_ = json.Unmarshal([]byte(raw), &m)
	}
	return m
}

func (s *Server) handleTsubasaVersion(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	relDir := s.cfg.ReleasesDir
	if strings.TrimSpace(relDir) == "" {
		relDir = "./dist"
	}
	meta := s.loadTsubasaMasterMeta()

	bins := make(map[string]map[string]any, 2)
	for _, arch := range []string{"amd64", "arm64"} {
		name := "tsubasa-tun-linux-" + arch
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
				if info, ok := probeBinaryDirect(fp); ok && info.Version != "" {
					entry["version"] = info.Version
					entry["wire_proto"] = info.WireProto
					entry["fec"] = info.FEC
					if meta.Version == "" {
						meta.Version = info.Version
						meta.WireProto = info.WireProto
					}
				}
			}
			bins[arch] = entry
		} else {
			bins[arch] = map[string]any{"available": false}
		}
	}

	var remote *proxydeploy.TsubasaReleaseInfo
	remoteErr := ""
	if r.URL.Query().Get("check_remote") == "1" {
		rel, err := proxydeploy.FetchLatestTsubasaRelease(r.Context())
		if err != nil {
			remoteErr = err.Error()
		} else {
			remote = &rel
		}
	}

	// Collect per-node Tsubasa runtime status across the fleet
	nodes, _ := s.store.ListNodes(s.cfg.TenantID, "")
	inbs, _ := s.store.ListProxyInbounds("")
	tsubEnabled := make(map[string]bool)
	for _, ib := range inbs {
		if ib.Enabled && ib.Protocol == "tsubasa" {
			tsubEnabled[ib.NodeID] = true
		}
	}
	type nodeItem struct {
		NodeID     string `json:"node_id"`
		Alias      string `json:"alias"`
		Online     bool   `json:"online"`
		Enabled    bool   `json:"enabled"`
		Running    bool   `json:"running"`
		Version    string `json:"version,omitempty"`
		WireProto  int    `json:"wire_proto,omitempty"`
		FEC        string `json:"fec,omitempty"`
		PortRange  string `json:"port_range,omitempty"`
		LastErr    string `json:"last_err,omitempty"`
	}
	nodeStates := make([]nodeItem, 0)
	wireSet := make(map[int]bool)
	for _, n := range nodes {
		if n.NodeType == "proxy" {
			continue
		}
		rt := s.hub.NodeRuntime(n.ID).Proxy
		hasRT := rt != nil && (rt.TsubasaRunning || rt.TsubasaVersion != "" || rt.TsubasaLastErr != "")
		hasSys := n.SysMetrics != nil && (n.SysMetrics.HasTsubasa || n.SysMetrics.TsubasaVersion != "")
		if !tsubEnabled[n.ID] && !hasRT && !hasSys {
			continue
		}
		item := nodeItem{
			NodeID:  n.ID,
			Alias:   n.Alias,
			Online:  s.hub.IsNodeOnline(n.ID),
			Enabled: tsubEnabled[n.ID],
		}
		if rt != nil {
			item.Running = rt.TsubasaRunning
			item.Version = rt.TsubasaVersion
			item.WireProto = rt.TsubasaWireProto
			item.FEC = rt.TsubasaFEC
			item.PortRange = rt.TsubasaPortRange
			item.LastErr = rt.TsubasaLastErr
		}
		if item.Version == "" && n.SysMetrics != nil {
			item.Version = n.SysMetrics.TsubasaVersion
			item.WireProto = n.SysMetrics.TsubasaWireProto
			item.FEC = n.SysMetrics.TsubasaFEC
		}
		if item.WireProto > 0 {
			wireSet[item.WireProto] = true
		}
		nodeStates = append(nodeStates, item)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"default_version":   proxydeploy.DefaultTsubasaVersion,
		"cached_version":    meta.Version,
		"cached_wire_proto": meta.WireProto,
		"binaries":          bins,
		"remote":            remote,
		"remote_error":      remoteErr,
		"wire_mismatch":     len(wireSet) > 1,
		"nodes":             nodeStates,
	})
}

func execCommandCombined(ctx context.Context, path string, args ...string) (string, error) {
	out, err := exec.CommandContext(ctx, path, args...).CombinedOutput()
	return string(out), err
}

func probeBinaryDirect(path string) (proxydeploy.TsubasaBinaryInfo, bool) {
	dir := filepath.Dir(path)
	if filepath.Base(path) == "tsubasa-tun" {
		return proxydeploy.ProbeTsubasaBinary(dir)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, err := execCommandCombined(ctx, path, "-version")
	info := proxydeploy.ParseTsubasaVersion(out)
	info.Path = path
	if err != nil && info.Version == "" {
		return info, false
	}
	return info, true
}

func (s *Server) handleTsubasaUpgrade(w http.ResponseWriter, r *http.Request) {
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
		rel, err := proxydeploy.FetchLatestTsubasaRelease(r.Context())
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		ver = rel.Version
	}
	if !safeTsubasaVersionRe.MatchString(ver) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "无效的 Tsubasa 版本号格式"})
		return
	}

	relDir := s.cfg.ReleasesDir
	if strings.TrimSpace(relDir) == "" {
		relDir = "./dist"
	}
	if err := os.MkdirAll(relDir, 0755); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}

	dlCtx, cancel := context.WithTimeout(r.Context(), 240*time.Second)
	defer cancel()

	var sumLines []string
	var detectedWire int
	for _, arch := range []string{"amd64", "arm64"} {
		name := "tsubasa-tun-linux-" + arch
		dst := filepath.Join(relDir, name)
		sha, err := proxydeploy.DownloadOfficialTsubasa(dlCtx, ver, arch, dst)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": fmt.Sprintf("下载校验 %s 失败: %v", name, err)})
			return
		}
		if sha == "" {
			sha, _ = security.FileSHA256Hex(dst)
		}
		sumLines = append(sumLines, fmt.Sprintf("%s  %s", sha, name))
		if runtime.GOOS == "linux" && runtime.GOARCH == arch {
			if info, ok := probeBinaryDirect(dst); ok && info.WireProto > 0 {
				detectedWire = info.WireProto
			}
		}
	}

	if err := mergeChecksumsFile(filepath.Join(relDir, "checksums.sha256"), []byte(strings.Join(sumLines, "\n")+"\n")); err != nil && s.logger != nil {
		s.logger.Warn("merge tsubasa checksums failed", "error", err)
	}

	prevMeta := s.loadTsubasaMasterMeta()
	newMeta := tsubasaMasterMeta{
		Version:   ver,
		WireProto: detectedWire,
		UpdatedAt: time.Now().UTC(),
	}
	if raw, err := json.Marshal(newMeta); err == nil {
		_ = s.store.SetKV(kvTsubasaMasterMeta, string(raw))
	}

	pushNodes := true
	if req.PushNodes != nil {
		pushNodes = *req.PushNodes
	}
	nodeResults := make([]map[string]any, 0)
	if pushNodes {
		inbs, _ := s.store.ListProxyInbounds("")
		for _, ib := range inbs {
			if !ib.Enabled || ib.Protocol != "tsubasa" {
				continue
			}
			if !s.hub.IsNodeOnline(ib.NodeID) {
				nodeResults = append(nodeResults, map[string]any{
					"node_id": ib.NodeID,
					"ok":      false,
					"error":   "节点离线（待上线后可手动触发热更）",
				})
				continue
			}
			pCtx, pCancel := context.WithTimeout(r.Context(), 120*time.Second)
			_, pErr := s.callNodeJSONRPC(pCtx, ib.NodeID, "proxy", "tsubasa_upgrade", nil)
			pCancel()
			if pErr != nil {
				nodeResults = append(nodeResults, map[string]any{
					"node_id": ib.NodeID,
					"ok":      false,
					"error":   pErr.Error(),
				})
			} else {
				nodeResults = append(nodeResults, map[string]any{
					"node_id": ib.NodeID,
					"ok":      true,
				})
			}
		}
	}

	wireChanged := prevMeta.WireProto > 0 && detectedWire > 0 && prevMeta.WireProto != detectedWire
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":           true,
		"version":      ver,
		"wire_proto":   detectedWire,
		"wire_changed": wireChanged,
		"node_results": nodeResults,
	})
}
