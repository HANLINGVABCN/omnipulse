package master

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
	"github.com/HANLINGVABCN/omnipulse/internal/security"
	"github.com/HANLINGVABCN/omnipulse/internal/storage"
)

//go:embed all:web
var webFS embed.FS

type webAssetBundle struct {
	appCSS        []byte
	hashes        map[string]string // "/js/app.js" -> "a1b2c3d4"
	importMapHTML string            // <script type="importmap">...</script>
	importMapHash string            // base64 sha256 hash for CSP script-src
}

var (
	webBundleOnce sync.Once
	webBundle     *webAssetBundle
)

func getWebAssetBundle() *webAssetBundle {
	webBundleOnce.Do(func() {
		b := &webAssetBundle{
			hashes: make(map[string]string),
		}
		sub, err := fs.Sub(webFS, "web")
		if err != nil {
			webBundle = b
			return
		}

		// 1. Concatenate modular stylesheets under css/app/*.css in deterministic order as virtual /css/app.css
		if entries, err := fs.ReadDir(sub, "css/app"); err == nil {
			names := make([]string, 0, len(entries))
			for _, e := range entries {
				if !e.IsDir() && strings.HasSuffix(e.Name(), ".css") {
					names = append(names, e.Name())
				}
			}
			sort.Strings(names)
			var cssBuf bytes.Buffer
			for i, name := range names {
				raw, rErr := fs.ReadFile(sub, path.Join("css/app", name))
				if rErr != nil {
					continue
				}
				if i > 0 {
					cssBuf.WriteString("\n\n")
				}
				cssBuf.Write(raw)
			}
			b.appCSS = cssBuf.Bytes()
			sum := sha256.Sum256(b.appCSS)
			b.hashes["/css/app.css"] = hex.EncodeToString(sum[:4])
		}

		// 2. Hash all embedded static assets and build native ESM import map for /js/**/*.js
		classicScripts := map[string]bool{
			"/js/preboot.js":            true,
			"/js/embed-drive-bridge.js": true,
		}
		imports := make(map[string]string)
		_ = fs.WalkDir(sub, ".", func(p string, d fs.DirEntry, wErr error) error {
			if wErr != nil || d.IsDir() {
				return nil
			}
			ext := strings.ToLower(path.Ext(p))
			switch ext {
			case ".js", ".css", ".svg", ".png", ".ico", ".woff2":
			default:
				return nil
			}
			raw, rErr := fs.ReadFile(sub, p)
			if rErr != nil {
				return nil
			}
			webPath := "/" + strings.TrimPrefix(p, "/")
			sum := sha256.Sum256(raw)
			h := hex.EncodeToString(sum[:4])
			b.hashes[webPath] = h
			if (strings.HasPrefix(webPath, "/js/") || webPath == "/terminal/workbench.js") && ext == ".js" && !classicScripts[webPath] {
				imports[webPath] = webPath + "?v=" + h
			}
			return nil
		})

		if len(imports) > 0 {
			payload, err := json.Marshal(map[string]any{"imports": imports})
			if err == nil {
				safe := strings.ReplaceAll(string(payload), "</", `<\/`)
				b.importMapHTML = `<script type="importmap">` + safe + `</script>`
				hSum := sha256.Sum256([]byte(safe))
				b.importMapHash = base64.StdEncoding.EncodeToString(hSum[:])
			}
		}
		webBundle = b
	})
	return webBundle
}

func (b *webAssetBundle) versionedURL(webPath string) string {
	if b == nil {
		return webPath
	}
	if h, ok := b.hashes[webPath]; ok && h != "" {
		return webPath + "?v=" + h
	}
	return webPath
}

func (s *Server) registerWebRoutes() {
	sub, err := fs.Sub(webFS, "web")
	if err != nil {
		return
	}
	bundle := getWebAssetBundle()
	fileSrv := http.FileServer(http.FS(sub))
	indexHTML, _ := fs.ReadFile(sub, "index.html")
	serveIndex := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
		w.Header().Set("Pragma", "no-cache")
		if auth := s.authenticateAdmin(r); auth.authenticated {
			s.maybeRenewSession(w, r, auth)
		}
		rendered := s.renderIndexHTML(indexHTML, r.URL.Path)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		writeMaybeGzip(w, r, rendered)
	}
	s.mux.HandleFunc("/", s.requireWebEnabled(func(w http.ResponseWriter, r *http.Request) {
		if s.tryServeDriveWebDAV(w, r) {
			return
		}
		clean := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
		if (clean == "" || clean == "index.html") && (r.Method == http.MethodGet || r.Method == http.MethodHead) && len(indexHTML) > 0 {
			serveIndex(w, r)
			return
		}
		if clean == "css/app.css" && len(bundle.appCSS) > 0 && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
			if strings.TrimSpace(r.URL.Query().Get("v")) != "" {
				w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
			} else {
				w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
				w.Header().Set("Pragma", "no-cache")
			}
			setStaticContentType(w, ".css")
			writeMaybeGzip(w, r, bundle.appCSS)
			return
		}
		if st, statErr := fs.Stat(sub, clean); statErr == nil && !st.IsDir() {
			ext := strings.ToLower(path.Ext(clean))
			if clean == "sw.js" {
				w.Header().Set("Service-Worker-Allowed", "/")
			}
			isVersionedAsset := clean != "sw.js" && strings.TrimSpace(r.URL.Query().Get("v")) != "" &&
				(ext == ".js" || ext == ".css" || ext == ".svg" || ext == ".png" || ext == ".woff2" || ext == ".ico")
			if isVersionedAsset {
				w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
			} else {
				w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
				w.Header().Set("Pragma", "no-cache")
			}
			// Compress text assets (JS/CSS/SVG/HTML/JSON/WebManifest) when client supports gzip to cut high-RTT tunnel latency.
			if (r.Method == http.MethodGet || r.Method == http.MethodHead) &&
				strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") &&
				(ext == ".js" || ext == ".css" || ext == ".svg" || ext == ".html" || ext == ".json" || ext == ".webmanifest") {
				if rawAsset, rErr := fs.ReadFile(sub, clean); rErr == nil {
					setStaticContentType(w, ext)
					writeMaybeGzip(w, r, rawAsset)
					return
				}
			}
			if ext == ".webmanifest" {
				setStaticContentType(w, ext)
			}
			fileSrv.ServeHTTP(w, r)
			return
		}
		if (r.Method == http.MethodGet || r.Method == http.MethodHead) &&
			!strings.Contains(path.Base(clean), ".") &&
			!strings.HasPrefix(clean, "api/") &&
			!strings.HasPrefix(clean, "ws/") &&
			!strings.HasPrefix(clean, "embed/") &&
			!strings.HasPrefix(clean, "omnipulsessh/") &&
			!strings.HasPrefix(clean, ".well-known/") &&
			len(indexHTML) > 0 {
			serveIndex(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
		http.NotFound(w, r)
	}))
}

// BuildSelfUpdateCommand computes live SHA256 digests of the release binaries in ReleasesDir
// and constructs a verified CmdSelfUpdate payload for remote Agents.
func (s *Server) BuildSelfUpdateCommand() (protocol.CommandPayload, error) {
	params := map[string]string{
		"target_version": s.BuildVersion(),
	}
	found := 0
	targets := [][2]string{
		{"linux", "amd64"},
		{"linux", "arm64"},
		{"darwin", "amd64"},
		{"darwin", "arm64"},
		{"android", "arm64"},
	}
	for _, pair := range targets {
		goos, arch := pair[0], pair[1]
		fullPath := filepath.Join(s.cfg.ReleasesDir, fmt.Sprintf("omnipulse-%s-%s", goos, arch))
		raw, err := os.ReadFile(fullPath)
		if err != nil {
			continue
		}
		sum := sha256.Sum256(raw)
		digest := hex.EncodeToString(sum[:])
		params[fmt.Sprintf("sha256_%s_%s", goos, arch)] = digest
		if goos == "linux" {
			// Preserve legacy sha256_amd64 / sha256_arm64 keys for older Linux agents.
			params["sha256_"+arch] = digest
		}
		found++
	}
	if found == 0 {
		return protocol.CommandPayload{}, fmt.Errorf("中枢 %s 目录中未找到可分发的子机二进制文件 (omnipulse-linux-amd64 / arm64)", s.cfg.ReleasesDir)
	}
	return protocol.CommandPayload{
		Action: protocol.CmdSelfUpdate,
		Params: params,
	}, nil
}

// Overridable in tests for deterministic stagger timing.
var (
	localCoHostedOTAStaggerMax  = 25 * time.Second
	localCoHostedOTAStaggerTick = 1 * time.Second
)

// TriggerAgentsSelfUpdate dispatches verified OTA self-update to one agent node (if nodeID != "")
// or all currently online agent nodes (if nodeID == "").
func (s *Server) TriggerAgentsSelfUpdate(nodeID string) (sent int, failed []string, err error) {
	cmd, err := s.BuildSelfUpdateCommand()
	if err != nil {
		return 0, nil, err
	}
	if strings.TrimSpace(nodeID) != "" {
		nt, gErr := s.store.GetNodeType(s.cfg.TenantID, nodeID)
		if gErr == nil && nt == "proxy" {
			return 0, nil, errors.New("代理节点由中枢本机直接运行，无需子机更新")
		}
		if sErr := s.hub.SendCommand(nodeID, cmd); sErr != nil {
			return 0, []string{nodeID}, sErr
		}
		return 1, nil, nil
	}
	nodes, err := s.store.ListNodes(s.cfg.TenantID, "")
	if err != nil {
		return 0, nil, err
	}
	targetVer := strings.TrimSpace(cmd.Params["target_version"])
	var outdatedNodes, allNodes []storage.NodeRecord
	for _, n := range nodes {
		if n.NodeType == "proxy" {
			continue
		}
		allNodes = append(allNodes, n)
		_, liveSHA, liveArch, _ := s.hub.AgentBuildInfo(n.ID)
		arch := liveArch
		if arch == "" && n.SysMetrics != nil && n.SysMetrics.Arch != "" {
			arch = n.SysMetrics.Arch
		}
		if arch == "" {
			arch = "amd64"
		}
		targetOS := "linux"
		if n.SysMetrics != nil {
			switch strings.ToLower(strings.TrimSpace(n.SysMetrics.PlatformEnv)) {
			case "darwin":
				targetOS = "darwin"
			case "termux":
				targetOS = "android"
			}
		}
		targetSHA := strings.TrimSpace(cmd.Params["sha256_"+targetOS+"_"+arch])
		if targetSHA == "" && targetOS == "linux" {
			targetSHA = strings.TrimSpace(cmd.Params["sha256_"+arch])
		}
		if targetSHA != "" {
			if liveSHA == "" || !strings.EqualFold(liveSHA, targetSHA) {
				outdatedNodes = append(outdatedNodes, n)
			}
		} else if targetVer != "" && strings.TrimSpace(n.AgentVersion) != targetVer {
			outdatedNodes = append(outdatedNodes, n)
		}
	}
	targets := outdatedNodes
	if len(targets) == 0 {
		// All nodes already match SHA256/version; user explicitly requested force re-dispatch.
		targets = allNodes
	}

	// Partition co-hosted loopback agents (same machine as Master) so they restart AFTER remote
	// agents finish downloading, preventing local mesh port-forwarders from dropping remote WSS/DL sessions.
	var remoteTargets, localTargets []storage.NodeRecord
	for _, n := range targets {
		if s.hub.IsCoHostedLoopbackAgent(n.ID) {
			localTargets = append(localTargets, n)
		} else {
			remoteTargets = append(remoteTargets, n)
		}
	}

	dispatchOne := func(n storage.NodeRecord) {
		if targetVer != "" && s.hub.isUpdatingRecently(n.ID, targetVer, 15*time.Second) {
			sent++
			return
		}
		if sErr := s.hub.SendCommand(n.ID, cmd); sErr != nil {
			// Node is likely still reconnecting right after a Master upgrade; queue OTA for automatic delivery on connect.
			if n.Status != "pending" {
				s.hub.QueueSelfUpdate(n.ID, cmd)
			}
			failed = append(failed, n.ID)
		} else {
			sent++
		}
	}

	for _, n := range remoteTargets {
		dispatchOne(n)
	}

	if len(remoteTargets) == 0 {
		for _, n := range localTargets {
			dispatchOne(n)
		}
		return sent, failed, nil
	}

	// Stagger co-hosted loopback agents: mark them updating immediately so UI shows progress,
	// then send CmdSelfUpdate once all remote targets finish updating (or max stagger window elapses).
	if len(localTargets) > 0 {
		remoteIDs := make([]string, 0, len(remoteTargets))
		for _, rn := range remoteTargets {
			remoteIDs = append(remoteIDs, rn.ID)
		}
		localIDs := make([]string, 0, len(localTargets))
		for _, ln := range localTargets {
			s.hub.QueueSelfUpdate(ln.ID, cmd)
			localIDs = append(localIDs, ln.ID)
			sent++
		}
		cmdCopy := cmd
		staggerMax := localCoHostedOTAStaggerMax
		staggerTick := localCoHostedOTAStaggerTick
		go func() {
			deadline := time.Now().Add(staggerMax)
			tick := staggerTick
			if tick <= 0 {
				tick = 50 * time.Millisecond
			}
			for time.Now().Before(deadline) {
				anyRemoteUpdating := false
				for _, rid := range remoteIDs {
					// Only wait for remote nodes that actually received the OTA command while online;
					// offline queued nodes have updatingSentAt == zero and must not stall the local host.
					if s.hub.isActivelyUpdating(rid) {
						anyRemoteUpdating = true
						break
					}
				}
				if !anyRemoteUpdating {
					break
				}
				time.Sleep(tick)
			}
			for _, lid := range localIDs {
				if targetVer != "" && s.hub.isUpdatingRecently(lid, targetVer, 30*time.Second) {
					continue
				}
				if err := s.hub.SendCommand(lid, cmdCopy); err != nil {
					if s.logger != nil {
						s.logger.Warn("staggered local co-hosted OTA dispatch failed", "node_id", lid, "error", err)
					}
				} else if s.logger != nil {
					s.logger.Info("dispatched staggered OTA self-update to co-hosted local agent", "node_id", lid, "target", cmdCopy.Params["target_version"])
				}
			}
		}()
	}
	return sent, failed, nil
}

func (s *Server) DefaultInstallBaseURL() string {
	s.rtMu.RLock()
	pub := strings.TrimSpace(s.cfg.PublicURL)
	auto := s.autoPublicBase
	listen := s.cfg.Listen
	tlsOn := s.cfg.TLS.Enabled
	s.rtMu.RUnlock()

	if pub != "" {
		return strings.TrimRight(pub, "/")
	}
	if auto != "" {
		return auto
	}
	scheme := "http"
	if tlsOn {
		scheme = "https"
	}
	return scheme + "://" + listen
}

func isSafeHostHeader(h string) bool {
	h = strings.TrimSpace(h)
	if h == "" || len(h) > 255 {
		return false
	}
	return !strings.ContainsAny(h, " \t\r\n/\\'\"`$;|&<>")
}

func (s *Server) resolvePublicBaseURL(r *http.Request) string {
	s.rtMu.RLock()
	pub := strings.TrimSpace(s.cfg.PublicURL)
	tlsOn := s.cfg.TLS.Enabled
	s.rtMu.RUnlock()

	if pub != "" {
		return strings.TrimRight(pub, "/")
	}
	trustedProxy := s.guard != nil && s.guard.IsTrustedRemote(r.RemoteAddr)
	scheme := "http"
	if r.TLS != nil || tlsOn || (trustedProxy && strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")) {
		scheme = "https"
	}
	host := r.Host
	if trustedProxy {
		if xfh := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Host"), ",")[0]); isSafeHostHeader(xfh) {
			host = xfh
		}
	}
	if !isSafeHostHeader(host) {
		return s.DefaultInstallBaseURL()
	}
	return scheme + "://" + strings.TrimRight(host, "/")
}

func baseToWSURL(publicBase string) string {
	if strings.HasPrefix(publicBase, "https://") {
		return "wss://" + strings.TrimPrefix(publicBase, "https://") + "/ws/agent"
	}
	return "ws://" + strings.TrimPrefix(publicBase, "http://") + "/ws/agent"
}

func (s *Server) formatCurlInstallCmd(installURL string) string {
	s.rtMu.RLock()
	hasSelfPin := s.certPin != "" && strings.HasPrefix(installURL, "https://")
	s.rtMu.RUnlock()
	if hasSelfPin {
		return fmt.Sprintf("curl -fsSLk %q | bash", installURL)
	}
	return fmt.Sprintf("curl -fsSL %q | bash", installURL)
}

func (s *Server) handleInstallScript(w http.ResponseWriter, r *http.Request) {
	rawToken := strings.TrimPrefix(r.URL.Path, "/install/")
	rawToken = strings.TrimSpace(strings.Split(rawToken, "/")[0])
	if len(rawToken) < 32 {
		http.Error(w, "404 Invalid Install Token", http.StatusNotFound)
		return
	}
	nodeID, nodeSecret, ok, err := s.store.ValidateInstallToken(s.cfg.TenantID, hashInstallToken(rawToken), time.Now().UTC())
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if !ok {
		http.Error(w, "#!/bin/sh\necho '❌ 安装令牌无效、已过期或已被使用，请在中枢面板或 Bot 重新签发。' >&2\nexit 1\n", http.StatusGone)
		return
	}
	baseURL := s.resolvePublicBaseURL(r)
	s.rtMu.RLock()
	pin := s.certPin
	s.rtMu.RUnlock()
	tier := "nonroot"
	if n, err := s.store.GetNodeByID(s.cfg.TenantID, nodeID); err == nil {
		if n.PrivilegeTier != "" {
			tier = n.PrivilegeTier
		}
		if tier != "managed" && n.Capabilities.RequiresManagedPrivilege() {
			tier = "managed"
		}
	}
	amd64SHA, _ := security.FileSHA256Hex(filepath.Join(s.cfg.ReleasesDir, "omnipulse-linux-amd64"))
	arm64SHA, _ := security.FileSHA256Hex(filepath.Join(s.cfg.ReleasesDir, "omnipulse-linux-arm64"))
	script := renderInstallScript(baseURL, baseToWSURL(baseURL), nodeID, nodeSecret, pin, tier, amd64SHA, arm64SHA, rawToken)
	w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(script))
}

func (s *Server) handleDownloadBinary(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimPrefix(r.URL.Path, "/dl/")
	artifacts := []string{
		"omnipulse-linux-amd64",
		"omnipulse-linux-arm64",
		"omnipulse-darwin-amd64",
		"omnipulse-darwin-arm64",
		"omnipulse-android-arm64",
		"easytier-linux-amd64",
		"easytier-linux-arm64",
		"easytier-cli-linux-amd64",
		"easytier-cli-linux-arm64",
		"sing-box-linux-amd64",
		"sing-box-linux-arm64",
		"tsubasa-tun-linux-amd64",
		"tsubasa-tun-linux-arm64",
		"caddy-linux-amd64",
		"caddy-linux-arm64",
	}
	allowed := map[string]bool{"checksums.sha256": true}
	for _, a := range artifacts {
		allowed[a] = true
	}
	if !allowed[name] {
		http.Error(w, "404 Not Found", http.StatusNotFound)
		return
	}
	if name == "checksums.sha256" {
		var sb strings.Builder
		seen := make(map[string]bool)
		for _, a := range artifacts {
			full := filepath.Join(s.cfg.ReleasesDir, a)
			if sum, err := security.FileSHA256Hex(full); err == nil && sum != "" {
				sb.WriteString(sum + "  " + a + "\n")
				seen[a] = true
			}
		}
		if raw, err := os.ReadFile(filepath.Join(s.cfg.ReleasesDir, "checksums.sha256")); err == nil {
			for _, line := range strings.Split(string(raw), "\n") {
				fields := strings.Fields(strings.TrimSpace(line))
				if len(fields) >= 2 && !seen[filepath.Base(strings.TrimPrefix(fields[1], "*"))] {
					sb.WriteString(strings.TrimSpace(line) + "\n")
				}
			}
		}
		if sb.Len() == 0 {
			http.Error(w, "checksums.sha256 not found on master", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write([]byte(sb.String()))
		return
	}
	fullPath := filepath.Join(s.cfg.ReleasesDir, name)
	if _, err := os.Stat(fullPath); err != nil {
		http.Error(w, "binary artifact not found on master (run `make build-all`)", http.StatusNotFound)
		return
	}
	http.ServeFile(w, r, fullPath)
}

func resolveInitialWebView(urlPath string) (view string, title string) {
	titles := map[string]string{
		"nodes":     "节点",
		"processes": "进程与服务",
		"docker":    "容器管理",
		"sites":     "网站托管",
		"mesh":      "私有组网",
		"firewall":  "防火墙联防",
		"proxy":     "代理协议",
		"drive":     "多机网盘",
		"ipcare":    "IP 养护",
		"alerts":    "告警与配额",
		"terminal":  "SSH 终端",
		"settings":  "系统设置",
	}
	trimmed := strings.Trim(path.Clean("/"+urlPath), "/")
	if trimmed == "" || trimmed == "index.html" {
		return "nodes", titles["nodes"]
	}
	parts := strings.Split(trimmed, "/")
	p0 := parts[0]
	p1 := ""
	if len(parts) > 1 {
		p1 = parts[1]
	}
	switch p0 {
	case "security", "backups":
		return "settings", titles["settings"]
	case "settings":
		switch p1 {
		case "ssh":
			return "terminal", titles["terminal"]
		case "notifications", "telegram":
			return "ipcare", titles["ipcare"]
		default:
			return "settings", titles["settings"]
		}
	default:
		if t, ok := titles[p0]; ok {
			return p0, t
		}
		return "nodes", titles["nodes"]
	}
}

func (s *Server) renderIndexHTML(raw []byte, urlPath string) []byte {
	theme := s.cfg.Web.DefaultTheme
	mode := s.cfg.Web.DefaultMode
	if s.store != nil {
		if t, ok, _ := s.store.GetKV("ui_theme"); ok && strings.TrimSpace(t) != "" {
			theme = strings.TrimSpace(t)
		}
		if m, ok, _ := s.store.GetKV("ui_mode"); ok && strings.TrimSpace(m) != "" {
			mode = strings.TrimSpace(m)
		}
	}
	switch theme {
	case "amber", "cobalt", "emerald", "violet", "mono":
	default:
		theme = "amber"
	}
	switch mode {
	case "dark", "light", "system":
	default:
		mode = "dark"
	}
	resolvedMode := "dark"
	if mode == "light" {
		resolvedMode = "light"
	}

	view, title := resolveInitialWebView(urlPath)
	html := string(raw)
	html = strings.Replace(
		html,
		`data-theme="amber" data-mode="dark" data-resolved-mode="dark"`,
		fmt.Sprintf(`data-theme="%s" data-mode="%s" data-resolved-mode="%s"`, theme, mode, resolvedMode),
		1,
	)
	html = strings.Replace(
		html,
		`<title>OmniPulse — 个人多机基础设施中枢</title>`,
		fmt.Sprintf(`<title>OmniPulse — %s</title>`, title),
		1,
	)
	html = strings.Replace(
		html,
		`<strong id="mobileViewTitle">OmniPulse</strong>`,
		fmt.Sprintf(`<strong id="mobileViewTitle">%s</strong>`, title),
		1,
	)
	navNeedle := fmt.Sprintf(`<a class="nav-btn" href="/%s" data-view="%s"`, view, view)
	navRepl := fmt.Sprintf(`<a class="nav-btn active" href="/%s" data-view="%s"`, view, view)
	html = strings.Replace(html, navNeedle, navRepl, 1)

	swatchNeedle := fmt.Sprintf(`<button class="swatch" data-theme-pick="%s"`, theme)
	swatchRepl := fmt.Sprintf(`<button class="swatch active" data-theme-pick="%s"`, theme)
	html = strings.Replace(html, swatchNeedle, swatchRepl, 1)

	bundle := getWebAssetBundle()
	for _, assetPath := range []string{
		"/favicon.ico",
		"/icons/icon.svg",
		"/icons/icon-192.png",
		"/icons/apple-touch-icon.png",
		"/css/themes.css",
		"/css/app.css",
		"/terminal/workbench.css",
		"/js/preboot.js",
		"/js/app.js",
	} {
		verURL := bundle.versionedURL(assetPath)
		if verURL != assetPath {
			html = strings.ReplaceAll(html, `"`+assetPath+`"`, `"`+verURL+`"`)
		}
	}
	if bundle.importMapHTML != "" {
		html = strings.Replace(html, `<!--OMNIPULSE_IMPORTMAP-->`, bundle.importMapHTML, 1)
	}

	return []byte(html)
}

func setStaticContentType(w http.ResponseWriter, ext string) {
	switch ext {
	case ".js":
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	case ".css":
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
	case ".svg":
		w.Header().Set("Content-Type", "image/svg+xml")
	case ".json":
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
	case ".webmanifest":
		w.Header().Set("Content-Type", "application/manifest+json; charset=utf-8")
	case ".html":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
	}
}

func writeMaybeGzip(w http.ResponseWriter, r *http.Request, data []byte) {
	w.Header().Add("Vary", "Accept-Encoding")
	if len(data) >= 512 && strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
		w.Header().Set("Content-Encoding", "gzip")
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodHead {
			return
		}
		gz, err := gzip.NewWriterLevel(w, gzip.BestSpeed)
		if err != nil {
			_, _ = w.Write(data)
			return
		}
		_, _ = io.Writer(gz).Write(data)
		_ = gz.Close()
		return
	}
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(data)
	}
}
