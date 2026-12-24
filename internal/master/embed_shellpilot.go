package master

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"io/fs"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/config"
	"github.com/gorilla/websocket"
)

func (s *Server) currentShellPilotConfig() config.ShellPilotSyncConfig {
	spCfg := s.cfg.ShellPilotSync
	if raw, ok, _ := s.store.GetKV("shellpilot_sync_config"); ok && raw != "" {
		_ = json.Unmarshal([]byte(s.decryptSecret(raw)), &spCfg)
	}
	return spCfg
}

func (s *Server) shouldStartEmbeddedShellPilot() bool {
	if s.shellPilotEngine == nil || !s.shellPilotEngine.HasBinary() {
		return false
	}
	spCfg := s.currentShellPilotConfig()
	return strings.ToLower(strings.TrimSpace(spCfg.Mode)) != "external"
}

func (s *Server) useEmbeddedShellPilot() bool {
	return s.shouldStartEmbeddedShellPilot()
}

func (s *Server) shellPilotBaseAndCookie(ctx context.Context, forceRefresh bool) (string, string, string, error) {
	if s.useEmbeddedShellPilot() {
		return "unix://" + s.shellPilotEngine.SocketPath(), "", "", nil
	}
	spCfg := s.currentShellPilotConfig()
	baseURL := strings.TrimRight(strings.TrimSpace(spCfg.BaseURL), "/")
	if !spCfg.Enabled || baseURL == "" {
		return "", "", "ShellPilot 内置引擎未检测到二进制文件，且尚未配置外部地址", nil
	}

	s.spCookieMu.Lock()
	defer s.spCookieMu.Unlock()

	if !forceRefresh && s.spCookie != "" {
		return baseURL, s.spCookie, "", nil
	}
	if spCfg.Username == "" || spCfg.Password == "" {
		return baseURL, "", "", nil
	}

	client := &http.Client{Timeout: 8 * time.Second}
	payload, _ := json.Marshal(map[string]string{
		"username": spCfg.Username,
		"password": spCfg.Password,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/api/auth/login", bytes.NewReader(payload))
	if err != nil {
		return baseURL, "", "", err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return baseURL, "", "", err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return baseURL, "", "", fmt.Errorf("ShellPilot 自动登录失败 (%d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	for _, c := range resp.Cookies() {
		if c.Name == "sp_session" && c.Value != "" {
			s.spCookie = c.Value
			return baseURL, s.spCookie, "", nil
		}
	}
	return baseURL, "", "", fmt.Errorf("ShellPilot 登录未返回 sp_session cookie")
}

func writeShellPilotUnconfiguredHTML(w http.ResponseWriter, title, detail string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprintf(w, `<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8"><style>
body{margin:0;padding:32px;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;background:#0a0b0d;color:#e6e8ec;}
.box{max-width:540px;margin:40px auto;padding:24px;border:1px solid rgba(255,255,255,.1);border-radius:10px;background:#14171c;}
h2{margin:0 0 10px;font-size:18px;color:#e2a85c;} p{color:#b4bac4;line-height:1.6;margin:8px 0;}
</style></head><body><div class="box"><h2>%s</h2><p>%s</p><p>OmniPulse 默认通过本机 Unix Socket 原生内置托管 ShellPilot（零独立端口，共享网页端口并提供 <code>/shellpilot/&lt;随机长字符&gt;/mcp</code>）。请确认 <code>/usr/local/bin/shellpilot</code> 二进制已就绪，或前往「系统设置 → ShellPilot 同步」查看引擎状态。</p></div></body></html>`, html.EscapeString(title), html.EscapeString(detail))
}

func isValidShellPilotPrefixSeg(prefix string) bool {
	return prefix != "" &&
		prefix != "api" &&
		prefix != "shellpilot" &&
		prefix != ".well-known" &&
		!strings.Contains(prefix, "..") &&
		!strings.ContainsAny(prefix, " \t\r\n")
}

// extractShellPilotPublicPrefix validates and returns the secret prefix segment for all
// ShellPilot public endpoints (MCP, OAuth 2.1, RFC 9728/8414 discovery, and stateless CLI API).
func extractShellPilotPublicPrefix(p string) (string, bool) {
	if strings.HasPrefix(p, "/.well-known/oauth-protected-resource/shellpilot/") {
		rest := strings.TrimPrefix(p, "/.well-known/oauth-protected-resource/shellpilot/")
		parts := strings.Split(rest, "/")
		if len(parts) < 2 || len(parts) > 3 || !isValidShellPilotPrefixSeg(parts[0]) || parts[1] != "mcp" {
			return "", false
		}
		if len(parts) == 2 || parts[2] == "sse" {
			return parts[0], true
		}
		return "", false
	}
	for _, wk := range []string{"/.well-known/oauth-authorization-server/shellpilot/", "/.well-known/openid-configuration/shellpilot/"} {
		if strings.HasPrefix(p, wk) {
			rest := strings.TrimPrefix(p, wk)
			parts := strings.Split(rest, "/")
			if len(parts) == 2 && isValidShellPilotPrefixSeg(parts[0]) && (parts[1] == "oauth" || parts[1] == "mcp") {
				return parts[0], true
			}
			return "", false
		}
	}
	if !strings.HasPrefix(p, "/shellpilot/") {
		return "", false
	}
	rest := strings.TrimPrefix(p, "/shellpilot/")
	parts := strings.Split(rest, "/")
	if len(parts) < 2 || !isValidShellPilotPrefixSeg(parts[0]) {
		return "", false
	}
	prefix := parts[0]
	switch parts[1] {
	case "mcp":
		if len(parts) == 2 {
			return prefix, true
		}
		if len(parts) == 3 && (parts[2] == "sse" || parts[2] == "messages") {
			return prefix, true
		}
		if len(parts) == 4 && parts[2] == ".well-known" &&
			(parts[3] == "oauth-protected-resource" || parts[3] == "oauth-authorization-server") {
			return prefix, true
		}
		return "", false
	case "oauth":
		if len(parts) == 3 {
			switch parts[2] {
			case "authorize", "token", "register", "revoke":
				return prefix, true
			}
		}
		if len(parts) == 4 && parts[2] == ".well-known" &&
			(parts[3] == "oauth-authorization-server" || parts[3] == "openid-configuration") {
			return prefix, true
		}
		return "", false
	case "cli":
		if len(parts) == 3 {
			switch parts[2] {
			case "check", "hosts", "call", "exec", "batch", "read", "write", "metrics", "diagnose", "logs", "add-host":
				return prefix, true
			}
		}
		return "", false
	default:
		return "", false
	}
}

// isValidShellPilotMCPPath strictly permits only ShellPilot public MCP, OAuth 2.1, discovery, and CLI endpoints.
func isValidShellPilotMCPPath(p string) bool {
	_, ok := extractShellPilotPublicPrefix(p)
	return ok
}

func isShellPilotOAuthAuthorizePath(p string) bool {
	if !strings.HasPrefix(p, "/shellpilot/") {
		return false
	}
	rest := strings.TrimPrefix(p, "/shellpilot/")
	parts := strings.Split(rest, "/")
	return len(parts) == 3 && isValidShellPilotPrefixSeg(parts[0]) && parts[1] == "oauth" && parts[2] == "authorize"
}

func writeOmniPulseOAuthLoginHTML(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>管理员登录 — OmniPulse MCP OAuth 授权</title>
<style>
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:20px;background:#0a0b0d;color:#e6e8ec;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}
.card{width:100%;max-width:420px;background:#13161b;border:1px solid rgba(255,255,255,.1);border-radius:14px;padding:24px;box-shadow:0 18px 48px rgba(0,0,0,.45)}
.badge{display:inline-block;padding:3px 9px;border-radius:999px;font-size:11.5px;background:rgba(226,168,92,.14);color:#e2a85c;margin-bottom:10px}
h1{margin:0 0 6px;font-size:18px;color:#fff}
.sub{margin:0 0 18px;font-size:13px;color:#9aa3b2;line-height:1.55}
label{display:block;margin:0 0 12px;font-size:12.5px;color:#b4bac4}
input{width:100%;margin-top:6px;padding:10px 12px;border-radius:8px;border:1px solid rgba(255,255,255,.14);background:#0c0e12;color:#fff;font-size:14px}
button{width:100%;margin-top:8px;padding:11px 14px;border:none;border-radius:8px;background:#e2a85c;color:#111;font-weight:700;font-size:14px;cursor:pointer}
.err{margin:10px 0 0;font-size:12.5px;color:#f07178;min-height:18px}
.hidden{display:none}
</style>
</head>
<body>
<div class="card">
  <span class="badge">OmniPulse · OAuth 2.1</span>
  <h1>管理员登录以继续 MCP 授权</h1>
  <p class="sub">外部 AI 正在请求通过标准 OAuth 2.1 连接 ShellPilot MCP。请先验证 OmniPulse 管理员身份，登录成功后将自动进入授权确认页。</p>
  <form id="f">
    <label>管理员账号<input id="u" autocomplete="username" placeholder="管理员账号"></label>
    <label>密码<input id="p" type="password" autocomplete="current-password" required></label>
    <label id="totpWrap" class="hidden">两步验证码 (2FA)<input id="t" inputmode="numeric" autocomplete="one-time-code" placeholder="6 位动态码或恢复码"></label>
    <button id="btn" type="submit">登录并继续授权</button>
    <div id="err" class="err"></div>
  </form>
</div>
<script>
const f=document.getElementById('f'),err=document.getElementById('err'),tw=document.getElementById('totpWrap'),btn=document.getElementById('btn');
f.addEventListener('submit',async e=>{
  e.preventDefault(); err.textContent=''; btn.disabled=true;
  const body={username:document.getElementById('u').value.trim(),password:document.getElementById('p').value};
  const code=document.getElementById('t').value.trim();
  if(code) body.totp_code=code;
  try{
    const r=await fetch('/api/login',{method:'POST',headers:{'Content-Type':'application/json'},credentials:'same-origin',body:JSON.stringify(body)});
    const d=await r.json().catch(()=>({}));
    if(!r.ok){
      if(d.totp_required){tw.classList.remove('hidden');document.getElementById('t').focus();}
      err.textContent=d.error||'登录失败，请核对账号和密码';
      btn.disabled=false;
      return;
    }
    if(d&&d.token){try{localStorage.setItem('omnipulse_token',d.token);localStorage.setItem('geopulse_session',d.token);}catch{}}
    window.location.reload();
  }catch(ex){err.textContent='网络异常，请重试';btn.disabled=false;}
});
</script>
</body>
</html>`)
}

// handleShellPilotPublicMCP exposes ShellPilot MCP, OAuth 2.1, discovery metadata, and stateless CLI endpoints
// directly on OmniPulse's main web port.
// Security is enforced natively by ShellPilot's 3-layer gate (constant-time prefix + Host allowlist + token/OAuth),
// and interactive /oauth/authorize strictly requires a verified OmniPulse admin session.
func (s *Server) handleShellPilotPublicMCP(w http.ResponseWriter, r *http.Request) {
	prefix, ok := extractShellPilotPublicPrefix(r.URL.Path)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "not found"})
		return
	}

	isAuthorize := isShellPilotOAuthAuthorizePath(r.URL.Path)
	embedded := s.useEmbeddedShellPilot()
	var adminUser string
	if isAuthorize {
		if !s.IsWebEnabled() {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "not found"})
			return
		}
		if embedded && !s.shellPilotEngine.MatchesMCPPrefix(prefix) {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "not found"})
			return
		}
		var authed bool
		adminUser, authed = s.authenticatedAdminUser(r)
		if !authed {
			if r.Method == http.MethodGet {
				writeOmniPulseOAuthLoginHTML(w)
			} else {
				writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "请先登录 OmniPulse 管理员账号"})
			}
			return
		}
	}

	var transport http.RoundTripper
	var targetURL *url.URL
	var externalCookie string
	if embedded {
		transport = s.shellPilotEngine.Transport()
		targetURL, _ = url.Parse("http://shellpilot.local")
	} else {
		spCfg := s.currentShellPilotConfig()
		baseURL := strings.TrimRight(strings.TrimSpace(spCfg.BaseURL), "/")
		if !spCfg.Enabled || baseURL == "" {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "not found"})
			return
		}
		var err error
		targetURL, err = url.Parse(baseURL)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{"error": "invalid shellpilot upstream"})
			return
		}
		if isAuthorize {
			_, externalCookie, _, _ = s.shellPilotBaseAndCookie(r.Context(), false)
		}
		transport = http.DefaultTransport
	}

	origHost := r.Host
	origIsTLS := r.TLS != nil
	proxy := &httputil.ReverseProxy{
		Transport:     transport,
		FlushInterval: -1,
		Director: func(req *http.Request) {
			req.URL.Scheme = targetURL.Scheme
			req.URL.Host = targetURL.Host
			// Preserve client Host header so ShellPilot's Host/allowedDomains allowlist validates authentically.
			req.Host = origHost
			if origIsTLS && strings.TrimSpace(req.Header.Get("X-Forwarded-Proto")) == "" {
				req.Header.Set("X-Forwarded-Proto", "https")
			}
			// Never allow untrusted callers to spoof internal OmniPulse headers.
			req.Header.Del("X-OmniPulse-Secret")
			req.Header.Del("X-OmniPulse-Sync")
			req.Header.Del("X-OmniPulse-Admin-User")
			req.Header.Del("Cookie")
			if isAuthorize && adminUser != "" {
				if embedded {
					req.Header.Set("X-OmniPulse-Secret", s.shellPilotEngine.Secret())
					req.Header.Set("X-OmniPulse-Admin-User", adminUser)
				} else if externalCookie != "" {
					req.Header.Set("Cookie", "sp_session="+externalCookie)
				}
			}
		},
		ModifyResponse: func(resp *http.Response) error {
			authed := resp.Header.Get("X-ShellPilot-MCP-Authed") == "1"
			resp.Header.Del("X-ShellPilot-MCP-Authed")
			// Standard OAuth 2.1 discovery challenge (401 with WWW-Authenticate on a valid prefix) is benign.
			isOAuthChallenge := resp.StatusCode == http.StatusUnauthorized && strings.TrimSpace(resp.Header.Get("WWW-Authenticate")) != ""
			if !authed && !isOAuthChallenge && (resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusNotFound) && s.guard != nil {
				client := s.guard.ExtractClient(r)
				s.guard.RecordFailure(client, "api", r.Method, r.URL.Path, fmt.Sprintf("MCP/CLI 外部端点鉴权或前缀探测失败 (HTTP %d)", resp.StatusCode))
			}
			return nil
		},
		ErrorHandler: func(rw http.ResponseWriter, req *http.Request, err error) {
			writeJSON(rw, http.StatusBadGateway, map[string]any{"error": "shellpilot mcp upstream unavailable"})
		},
	}
	proxy.ServeHTTP(w, r)
}

func (s *Server) handleEmbedShellPilot(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/embed/shellpilot" {
		target := "/embed/shellpilot/"
		if r.URL.RawQuery != "" {
			target += "?" + r.URL.RawQuery
		}
		http.Redirect(w, r, target, http.StatusFound)
		return
	}

	subPath := strings.TrimPrefix(r.URL.Path, "/embed/shellpilot")
	if subPath == "" {
		subPath = "/"
	}

	if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		s.handleEmbedShellPilotWS(w, r, subPath)
		return
	}

	// Defense-in-depth: also keep standalone auth/web-service mutations gated at the proxy layer for external mode.
	if isBlockedShellPilotRoute(r.Method, subPath) {
		writeJSON(w, http.StatusForbidden, map[string]any{
			"ok":    false,
			"error": "账号、密码、2FA、远程端口与更新已由 OmniPulse 主控制台统一管理",
		})
		return
	}

	// Guard OmniPulse-managed hosts from conflicting edits/deletes while allowing user-added SSH hosts freely.
	if (r.Method == http.MethodPut || r.Method == http.MethodDelete) && strings.HasPrefix(subPath, "/api/hosts/") {
		hostID := strings.Trim(strings.TrimPrefix(subPath, "/api/hosts/"), "/")
		if hostID != "" && !strings.Contains(hostID, "/") {
			if b, bErr := s.store.GetExternalBindingByExternalID("shellpilot", hostID); bErr == nil && b != nil {
				writeJSON(w, http.StatusForbidden, map[string]any{
					"ok":      false,
					"managed": true,
					"node_id": b.NodeID,
					"error":   "该主机由 OmniPulse 集群自动同步托管，请在「节点与探针」修改或删除（手动添加的非 Agent 主机不受限制）",
				})
				return
			}
		}
	}

	embedded := s.useEmbeddedShellPilot()
	var (
		baseURL     string
		cookie      string
		notReadyMsg string
		err         error
	)
	if !embedded {
		baseURL, cookie, notReadyMsg, err = s.shellPilotBaseAndCookie(r.Context(), false)
		if notReadyMsg != "" {
			writeShellPilotUnconfiguredHTML(w, "ShellPilot 尚未配置", notReadyMsg)
			return
		}
		if err != nil {
			writeShellPilotUnconfiguredHTML(w, "无法连接 ShellPilot 服务", err.Error())
			return
		}
	}

	bodyBytes, err := io.ReadAll(io.LimitReader(r.Body, 44<<20))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	doUpstream := func(spCookie string) (*http.Response, error) {
		targetBase := baseURL
		var client *http.Client
		if embedded {
			targetBase = "http://shellpilot.local"
			client = s.shellPilotEngine.HTTPClient(0) // no hard timeout so AI SSE streams never truncate
		} else {
			client = &http.Client{
				Timeout: 0,
				CheckRedirect: func(req *http.Request, via []*http.Request) error {
					return http.ErrUseLastResponse
				},
			}
		}
		target := targetBase + subPath
		if r.URL.RawQuery != "" {
			target += "?" + r.URL.RawQuery
		}
		req, err := http.NewRequestWithContext(r.Context(), r.Method, target, bytes.NewReader(bodyBytes))
		if err != nil {
			return nil, err
		}
		for k, vals := range r.Header {
			kl := strings.ToLower(k)
			if kl == "host" || kl == "cookie" || kl == "accept-encoding" || kl == "connection" ||
				kl == "authorization" || kl == "x-omnipulse-secret" || kl == "x-omnipulse-sync" ||
				strings.HasPrefix(kl, "x-forwarded-") {
				continue
			}
			for _, v := range vals {
				req.Header.Add(k, v)
			}
		}
		if embedded {
			if strings.TrimSpace(r.Host) != "" {
				req.Host = r.Host
			}
			req.Header.Set("X-OmniPulse-Secret", s.shellPilotEngine.Secret())
		} else {
			if orig := strings.TrimSpace(r.Header.Get("Origin")); orig != "" {
				if ou, oErr := url.Parse(orig); oErr == nil && strings.EqualFold(ou.Host, r.Host) {
					req.Header.Set("Origin", targetBase)
				}
			}
			if spCookie != "" {
				req.Header.Set("Cookie", "sp_session="+spCookie)
			}
		}
		return client.Do(req)
	}

	resp, err := doUpstream(cookie)
	if err != nil {
		if strings.HasPrefix(subPath, "/api/") {
			http.Error(w, "shellpilot upstream error: "+err.Error(), http.StatusBadGateway)
		} else {
			writeShellPilotUnconfiguredHTML(w, "内置 ShellPilot 引擎正在启动或连接异常", err.Error())
		}
		return
	}

	if !embedded && resp.StatusCode == http.StatusUnauthorized {
		_ = resp.Body.Close()
		var rErr error
		baseURL, cookie, _, rErr = s.shellPilotBaseAndCookie(r.Context(), true)
		if rErr == nil {
			resp, err = doUpstream(cookie)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
		}
	}
	defer func() { _ = resp.Body.Close() }()

	ctype := ""
	for k, vals := range resp.Header {
		kl := strings.ToLower(k)
		if kl == "content-length" || kl == "transfer-encoding" || kl == "connection" ||
			kl == "content-security-policy" || kl == "x-frame-options" || kl == "set-cookie" {
			continue
		}
		if kl == "content-type" && len(vals) > 0 {
			ctype = vals[0]
		}
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}

	lcType := strings.ToLower(ctype)
	acceptGzip := strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") && w.Header().Get("Content-Encoding") == ""

	if strings.Contains(lcType, "text/html") {
		respBody, rErr := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
		if rErr != nil {
			http.Error(w, rErr.Error(), http.StatusBadGateway)
			return
		}
		htmlStr := string(respBody)
		htmlStr = strings.ReplaceAll(htmlStr, `src="/assets/`, `src="/embed/shellpilot/assets/`)
		htmlStr = strings.ReplaceAll(htmlStr, `href="/assets/`, `href="/embed/shellpilot/assets/`)
		htmlStr = strings.ReplaceAll(htmlStr, `href="/shellpilot.svg"`, `href="/embed/shellpilot/shellpilot.svg"`)
		htmlStr = strings.ReplaceAll(htmlStr, `src="/shellpilot.svg"`, `src="/embed/shellpilot/shellpilot.svg"`)
		bridgeJS, _ := fs.ReadFile(webFS, "web/js/embed-shellpilot-bridge.js")
		bridgeCSS, _ := fs.ReadFile(webFS, "web/css/embed-shellpilot-bridge.css")
		safeJS := strings.ReplaceAll(string(bridgeJS), "</script", `<\/script`)
		safeCSS := strings.ReplaceAll(string(bridgeCSS), "</style", `<\/style`)
		inject := fmt.Sprintf("<script>%s</script><style>%s</style>", safeJS, safeCSS)
		if idx := strings.Index(strings.ToLower(htmlStr), "<head>"); idx >= 0 {
			pos := idx + len("<head>")
			htmlStr = htmlStr[:pos] + inject + htmlStr[pos:]
		} else {
			htmlStr = inject + htmlStr
		}
		w.Header().Set("Cache-Control", "no-store")
		if acceptGzip {
			w.Header().Set("Content-Encoding", "gzip")
			w.Header().Add("Vary", "Accept-Encoding")
			w.WriteHeader(resp.StatusCode)
			gz := gzip.NewWriter(w)
			_, _ = io.WriteString(gz, htmlStr)
			_ = gz.Close()
			return
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = io.WriteString(w, htmlStr)
		return
	}

	flusher, canFlush := w.(http.Flusher)
	if canFlush && strings.Contains(lcType, "text/event-stream") {
		w.WriteHeader(resp.StatusCode)
		buf := make([]byte, 4096)
		for {
			n, rErr := resp.Body.Read(buf)
			if n > 0 {
				_, _ = w.Write(buf[:n])
				flusher.Flush()
			}
			if rErr != nil {
				break
			}
		}
		return
	}
	if acceptGzip && (strings.Contains(lcType, "javascript") || strings.Contains(lcType, "text/css") || strings.Contains(lcType, "image/svg") || strings.Contains(lcType, "application/json")) {
		isHashedAsset := strings.HasPrefix(subPath, "/assets/") && resp.StatusCode == http.StatusOK
		if isHashedAsset {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
			if cached, ok := getCachedSPAssetGzip(subPath); ok {
				w.Header().Set("Content-Encoding", "gzip")
				w.Header().Add("Vary", "Accept-Encoding")
				w.WriteHeader(resp.StatusCode)
				_, _ = w.Write(cached)
				return
			}
			var buf bytes.Buffer
			gz := gzip.NewWriter(&buf)
			_, _ = io.Copy(gz, io.LimitReader(resp.Body, 16<<20))
			_ = gz.Close()
			gzBytes := buf.Bytes()
			putCachedSPAssetGzip(subPath, gzBytes)
			w.Header().Set("Content-Encoding", "gzip")
			w.Header().Add("Vary", "Accept-Encoding")
			w.WriteHeader(resp.StatusCode)
			_, _ = w.Write(gzBytes)
			return
		}
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Add("Vary", "Accept-Encoding")
		w.WriteHeader(resp.StatusCode)
		gz := gzip.NewWriter(w)
		_, _ = io.Copy(gz, resp.Body)
		_ = gz.Close()
		return
	}
	if strings.HasPrefix(subPath, "/assets/") && resp.StatusCode == http.StatusOK {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

var (
	spAssetCacheMu sync.RWMutex
	spAssetCache   = map[string][]byte{}
)

func getCachedSPAssetGzip(key string) ([]byte, bool) {
	spAssetCacheMu.RLock()
	defer spAssetCacheMu.RUnlock()
	b, ok := spAssetCache[key]
	return b, ok
}

func putCachedSPAssetGzip(key string, val []byte) {
	if len(val) == 0 || len(val) > 4<<20 {
		return
	}
	spAssetCacheMu.Lock()
	if len(spAssetCache) >= 32 {
		spAssetCache = map[string][]byte{}
	}
	spAssetCache[key] = val
	spAssetCacheMu.Unlock()
}

func (s *Server) handleEmbedShellPilotWS(w http.ResponseWriter, r *http.Request, subPath string) {
	embedded := s.useEmbeddedShellPilot()
	var (
		upConn *websocket.Conn
		err    error
	)

	if embedded {
		wsHdr := http.Header{}
		if strings.TrimSpace(r.Host) != "" {
			wsHdr.Set("Host", r.Host)
		}
		if orig := strings.TrimSpace(r.Header.Get("Origin")); orig != "" {
			wsHdr.Set("Origin", orig)
		}
		upConn, _, err = s.shellPilotEngine.DialWS(r.Context(), subPath, r.URL.RawQuery, wsHdr)
	} else {
		baseURL, cookie, notReadyMsg, bErr := s.shellPilotBaseAndCookie(r.Context(), false)
		if notReadyMsg != "" || bErr != nil {
			http.Error(w, "ShellPilot WS unavailable", http.StatusBadGateway)
			return
		}
		dialUpstream := func(spCookie string) (*websocket.Conn, *http.Response, error) {
			u, uErr := url.Parse(baseURL)
			if uErr != nil {
				return nil, nil, uErr
			}
			if u.Scheme == "https" {
				u.Scheme = "wss"
			} else {
				u.Scheme = "ws"
			}
			u.Path = subPath
			u.RawQuery = r.URL.RawQuery
			hdr := http.Header{}
			hdr.Set("Origin", baseURL)
			if spCookie != "" {
				hdr.Set("Cookie", "sp_session="+spCookie)
			}
			dialer := websocket.Dialer{HandshakeTimeout: 10 * time.Second}
			return dialer.DialContext(r.Context(), u.String(), hdr)
		}
		var upResp *http.Response
		upConn, upResp, err = dialUpstream(cookie)
		if err != nil && upResp != nil && upResp.StatusCode == http.StatusUnauthorized {
			_, cookie, _, rErr := s.shellPilotBaseAndCookie(r.Context(), true)
			if rErr == nil {
				upConn, _, err = dialUpstream(cookie)
			}
		}
	}
	if err != nil {
		http.Error(w, "ShellPilot WS dial failed: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer func() { _ = upConn.Close() }()

	upgrader := websocket.Upgrader{
		CheckOrigin: s.checkSameOriginWS,
	}
	cliConn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer func() { _ = cliConn.Close() }()

	cliConn.SetReadLimit(16 << 20)
	upConn.SetReadLimit(16 << 20)

	var cliWriteMu, upWriteMu sync.Mutex
	done := make(chan struct{})
	defer close(done)

	// Periodic WebSocket Ping keepalive prevents idle drops across Caddy / EasyTier / NAT.
	go func() {
		tk := time.NewTicker(25 * time.Second)
		defer tk.Stop()
		for {
			select {
			case <-done:
				return
			case <-tk.C:
				deadline := time.Now().Add(8 * time.Second)
				cliWriteMu.Lock()
				_ = cliConn.WriteControl(websocket.PingMessage, []byte("kp"), deadline)
				cliWriteMu.Unlock()
				upWriteMu.Lock()
				_ = upConn.WriteControl(websocket.PingMessage, []byte("kp"), deadline)
				upWriteMu.Unlock()
			}
		}
	}()

	errCh := make(chan error, 2)
	relay := func(dst, src *websocket.Conn, dstMu *sync.Mutex) {
		for {
			mt, data, rErr := src.ReadMessage()
			if rErr != nil {
				errCh <- rErr
				return
			}
			dstMu.Lock()
			wErr := dst.WriteMessage(mt, data)
			dstMu.Unlock()
			if wErr != nil {
				errCh <- wErr
				return
			}
		}
	}
	go relay(upConn, cliConn, &upWriteMu)
	go relay(cliConn, upConn, &cliWriteMu)
	<-errCh
}

type sshNodeSummary struct {
	HostID            string  `json:"host_id,omitempty"`
	SyncedAddr        string  `json:"synced_addr,omitempty"`
	ViaTunnel         bool    `json:"via_tunnel"`
	ViaMesh           bool    `json:"via_mesh"`
	ActiveRoute       string  `json:"active_route,omitempty"`
	TransportPriority string  `json:"transport_priority,omitempty"`
	WSSRTTMs          float64 `json:"wss_rtt_ms,omitempty"`
	MeshRTTMs         float64 `json:"mesh_rtt_ms,omitempty"`
	MeshConnType      string  `json:"mesh_conn_type,omitempty"`
	SSHUser           string  `json:"ssh_user,omitempty"`
	SSHPort           int     `json:"ssh_port,omitempty"`
	AutoPending       bool    `json:"auto_pending"`
	State             string  `json:"state"`
	Error             string  `json:"error,omitempty"`
	ErrorZh           string  `json:"error_zh,omitempty"`
}

func translateSSHErrorZh(raw string) string {
	l := strings.ToLower(strings.TrimSpace(raw))
	if l == "" {
		return ""
	}
	switch {
	case strings.Contains(l, "connection refused") || strings.Contains(l, "111"):
		return "端口连接被拒（请核对真实 SSH 端口）"
	case strings.Contains(l, "timed out") || strings.Contains(l, "timeout"):
		return "连接超时（防火墙放行或网络不可达）"
	case strings.Contains(l, "authentication") || strings.Contains(l, "permission denied") || strings.Contains(l, "auth"):
		return "公钥认证未通过（可点击重同步自动补写公钥）"
	case strings.Contains(l, "host key") || strings.Contains(l, "fingerprint"):
		return "主机指纹变更或待信任"
	case strings.Contains(l, "no route") || strings.Contains(l, "unreachable"):
		return "目标网络不可达（检查私网或公网 IP）"
	default:
		return raw
	}
}

func (s *Server) handleSSHSummary(w http.ResponseWriter, r *http.Request) {
	nodes, _ := s.store.ListNodes(s.cfg.TenantID, "")
	meshNodes, _ := s.store.ListMeshNodes()
	meshByID := make(map[string]bool, len(meshNodes))
	meshIPByID := make(map[string]string, len(meshNodes))
	for _, mn := range meshNodes {
		if mn.Enabled && mn.Status == "running" && mn.MeshIP != "" {
			meshByID[mn.NodeID] = true
			meshIPByID[mn.NodeID] = mn.MeshIP
		}
	}

	probeByID := make(map[string]struct {
		State string
		Error string
	})
	var resp *http.Response
	var pErr error
	if s.useEmbeddedShellPilot() {
		req, rErr := http.NewRequestWithContext(r.Context(), http.MethodGet, "http://shellpilot.local/api/probe", nil)
		if rErr == nil {
			req.Header.Set("X-OmniPulse-Secret", s.shellPilotEngine.Secret())
			resp, pErr = s.shellPilotEngine.HTTPClient(3 * time.Second).Do(req)
		}
	} else {
		baseURL, cookie, notReady, err := s.shellPilotBaseAndCookie(r.Context(), false)
		if notReady == "" && err == nil && baseURL != "" {
			fetchProbe := func(spCookie string) (*http.Response, error) {
				req, rErr := http.NewRequestWithContext(r.Context(), http.MethodGet, baseURL+"/api/probe", nil)
				if rErr != nil {
					return nil, rErr
				}
				if spCookie != "" {
					req.Header.Set("Cookie", "sp_session="+spCookie)
				}
				return (&http.Client{Timeout: 3 * time.Second}).Do(req)
			}
			resp, pErr = fetchProbe(cookie)
			if pErr == nil && resp.StatusCode == http.StatusUnauthorized {
				_ = resp.Body.Close()
				if b2, c2, _, rErr := s.shellPilotBaseAndCookie(r.Context(), true); rErr == nil && b2 != "" {
					resp, pErr = fetchProbe(c2)
				}
			}
		}
	}
	if pErr == nil && resp != nil {
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode == http.StatusOK {
			var items []struct {
				HostID string  `json:"hostId"`
				State  string  `json:"state"`
				Error  *string `json:"error"`
			}
			if json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(&items) == nil {
				for _, it := range items {
					errMsg := ""
					if it.Error != nil {
						errMsg = *it.Error
					}
					probeByID[it.HostID] = struct {
						State string
						Error string
					}{State: it.State, Error: errMsg}
				}
			}
		}
	}

	out := make(map[string]sshNodeSummary, len(nodes))
	for _, n := range nodes {
		if n.NodeType == "proxy" {
			continue
		}
		item := sshNodeSummary{
			SSHUser:     n.SSHUser,
			SSHPort:     n.SSHPort,
			AutoPending: n.SSHPort <= 0 || strings.TrimSpace(n.SSHUser) == "",
			State:       "pending",
		}
		if b, bErr := s.store.GetExternalBinding(n.ID, "shellpilot"); bErr == nil && b != nil {
			item.HostID = b.ExternalID
			item.SyncedAddr = b.SyncedAddr
			item.TransportPriority = s.hub.TransportPriority()
			activeRoute := s.hub.LastSSHRoute(n.ID)
			item.ActiveRoute = activeRoute
			if tm := s.hub.NodeTransportMetricsSnapshot(n.ID); tm != nil {
				item.WSSRTTMs = tm.WSSRTTMs
				item.MeshRTTMs = tm.MeshRTTMs
				item.MeshConnType = tm.MeshConnType
			}
			if b.SyncedAddr == "agent-tunnel" || strings.HasPrefix(b.SyncedAddr, "127.0.0.1") {
				item.ViaTunnel = true
				if strings.HasPrefix(activeRoute, "mesh:") || (activeRoute == "" && s.hub.ShouldPreferMeshForSSH(n.ID) && meshByID[n.ID]) {
					item.ViaMesh = true
				}
			} else if meshByID[n.ID] && b.SyncedAddr == meshIPByID[n.ID] {
				item.ViaMesh = true
			}
			if pr, ok := probeByID[b.ExternalID]; ok {
				if pr.State != "" {
					item.State = pr.State
				}
				item.Error = pr.Error
				item.ErrorZh = translateSSHErrorZh(pr.Error)
			} else if item.HostID != "" {
				item.State = "connecting"
			}
		} else if !n.Capabilities.ShellPilot {
			item.State = "disabled"
		}
		out[n.ID] = item
	}
	writeJSON(w, http.StatusOK, out)
}

func isBlockedShellPilotRoute(method, subPath string) bool {
	p := strings.TrimRight(strings.ToLower(strings.TrimSpace(subPath)), "/")
	m := strings.ToUpper(strings.TrimSpace(method))
	switch p {
	case "/api/auth/logout", "/api/auth/login", "/api/auth/password", "/api/auth/change-password":
		return m != http.MethodGet && m != http.MethodHead && m != http.MethodOptions
	}
	if strings.HasPrefix(p, "/api/web-service/") || strings.HasPrefix(p, "/api/update/") {
		return m != http.MethodGet && m != http.MethodHead && m != http.MethodOptions
	}
	return false
}
