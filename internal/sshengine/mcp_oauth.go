package sshengine

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	mcpOAuthFile        = "mcp-oauth.json"
	oauthAccessTTLSec   = 3600
	oauthRefreshTTLSec  = 30 * 24 * 3600
	oauthDefaultScope   = "mcp:tools"
	maxOAuthTokens      = 128
	maxDCRClients       = 64
	maxPendingAuths     = 128
	maxAuthCodes        = 128
	pendingAuthTTL      = 10 * time.Minute
	authCodeTTL         = 120 * time.Second
)

type pendingOAuthAuth struct {
	ClientID       string
	ClientName     string
	IsStatic       bool
	RedirectURI    string
	RedirectOrigin string
	CodeChallenge  string
	State          string
	Scope          string
	Resource       string
	PathPrefix     string
	AdminUser      string
	CreatedAt      time.Time
}

type oauthCodeEntry struct {
	ClientID       string
	ClientName     string
	IsStatic       bool
	RedirectURI    string
	RedirectOrigin string
	CodeChallenge  string
	Scope          string
	Resource       string
	PathPrefix     string
	AdminUser      string
	CreatedAt      time.Time
}

type oauthHub struct {
	engine   *Engine
	mu       sync.Mutex
	pendings map[string]pendingOAuthAuth
	codes    map[string]oauthCodeEntry
}

func newOAuthHub(engine *Engine) *oauthHub {
	return &oauthHub{
		engine:   engine,
		pendings: map[string]pendingOAuthAuth{},
		codes:    map[string]oauthCodeEntry{},
	}
}

func newStaticOAuthClient() StaticOAuthClient {
	return StaticOAuthClient{
		ClientID:     "op_client_" + randomURLSafe(18),
		ClientSecret: randomHex(24),
		CreatedAt:    time.Now().Unix(),
	}
}

func (o *oauthHub) loadStoreLocked() (OAuthStore, error) {
	var st OAuthStore
	ok, _ := o.engine.store.readJSON(mcpOAuthFile, &st)
	dirty := !ok
	if strings.TrimSpace(st.StaticClient.ClientID) == "" || strings.TrimSpace(st.StaticClient.ClientSecret) == "" {
		st.StaticClient = newStaticOAuthClient()
		dirty = true
	}
	now := time.Now().Unix()
	alive := make([]OAuthTokenRecord, 0, len(st.Tokens))
	for _, t := range st.Tokens {
		if t.RefreshExpiresAt > now {
			alive = append(alive, t)
		} else {
			dirty = true
		}
	}
	st.Tokens = alive
	if st.Clients == nil {
		st.Clients = []DynamicOAuthClient{}
	}
	if dirty {
		_ = o.engine.store.writeJSON(mcpOAuthFile, st)
	}
	return st, nil
}

func (o *oauthHub) saveStoreLocked(st OAuthStore) error {
	return o.engine.store.writeJSON(mcpOAuthFile, st)
}

func setOAuthCORS(w http.ResponseWriter, methods string) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", methods)
	w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, Accept, MCP-Protocol-Version, Mcp-Session-Id")
}

func writeOAuthError(w http.ResponseWriter, status int, code, desc string) {
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, status, map[string]any{"error": code, "error_description": desc})
}

func validateRedirectURI(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", errors.New("redirect_uri 格式无效")
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	isLoopback := host == "127.0.0.1" || host == "localhost" || host == "::1"
	if scheme != "https" && !(scheme == "http" && isLoopback) {
		return "", errors.New("redirect_uri 必须使用 HTTPS（仅允许本机 localhost/127.0.0.1 使用 HTTP）")
	}
	if u.Fragment != "" {
		return "", errors.New("redirect_uri 不能包含锚点 #fragment")
	}
	return u.String(), nil
}

func extractOrigin(rawURI string) string {
	u, err := url.Parse(rawURI)
	if err != nil {
		return rawURI
	}
	return fmt.Sprintf("%s://%s", strings.ToLower(u.Scheme), strings.ToLower(u.Host))
}

func appendQueryParams(baseURI string, params map[string]string) string {
	u, err := url.Parse(baseURI)
	if err != nil {
		return baseURI
	}
	q := u.Query()
	for k, v := range params {
		if v != "" {
			q.Set(k, v)
		}
	}
	u.RawQuery = q.Encode()
	return u.String()
}

func verifyPKCES256(verifier, challenge string) bool {
	if len(verifier) < 43 || len(verifier) > 128 {
		return false
	}
	sum := sha256.Sum256([]byte(verifier))
	computed := base64.RawURLEncoding.EncodeToString(sum[:])
	return subtle.ConstantTimeCompare([]byte(computed), []byte(challenge)) == 1
}

// VerifyAccessToken checks an incoming OAuth 2.1 Bearer access token against stored SHA256 hashes.
func (o *oauthHub) VerifyAccessToken(token, pathPrefix string) bool {
	if token == "" || !strings.HasPrefix(token, "opat_") && !strings.HasPrefix(token, "spat_") {
		return false
	}
	h := sha256Hex([]byte(token))
	now := time.Now().Unix()
	o.mu.Lock()
	defer o.mu.Unlock()
	st, err := o.loadStoreLocked()
	if err != nil {
		return false
	}
	for i := range st.Tokens {
		rec := &st.Tokens[i]
		if subtle.ConstantTimeCompare([]byte(rec.AccessTokenHash), []byte(h)) == 1 {
			if rec.AccessExpiresAt <= now || subtle.ConstantTimeCompare([]byte(rec.PathPrefix), []byte(pathPrefix)) != 1 {
				return false
			}
			if now-rec.LastUsedAt >= 60 {
				rec.LastUsedAt = now
				_ = o.saveStoreLocked(st)
			}
			return true
		}
	}
	return false
}

// ---------- RFC 9728 / RFC 8414 Discovery ----------

func (o *oauthHub) HandleProtectedResourceMetadata(w http.ResponseWriter, r *http.Request, prefix string, isSSE bool) {
	setOAuthCORS(w, "GET, OPTIONS")
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	cfg, err := o.engine.mcp.GetAuth()
	if err != nil || subtle.ConstantTimeCompare([]byte(prefix), []byte(cfg.PathPrefix)) != 1 {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "not found"})
		return
	}
	origin, ok := o.engine.mcp.resolvePublicOrigin(r, cfg.AllowedDomains)
	if !ok {
		writeOAuthError(w, http.StatusForbidden, "access_denied", "Origin not allowed")
		return
	}
	suffix := "/mcp"
	if isSSE {
		suffix = "/sse"
	}
	resource := fmt.Sprintf("%s/omnipulse-ssh/%s%s", origin, cfg.PathPrefix, suffix)
	issuer := fmt.Sprintf("%s/omnipulse-ssh/%s/oauth", origin, cfg.PathPrefix)
	writeJSON(w, http.StatusOK, map[string]any{
		"resource":                 resource,
		"authorization_servers":    []string{issuer},
		"scopes_supported":         []string{oauthDefaultScope},
		"bearer_methods_supported": []string{"header"},
	})
}

func (o *oauthHub) HandleAuthServerMetadata(w http.ResponseWriter, r *http.Request, prefix string) {
	setOAuthCORS(w, "GET, OPTIONS")
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	cfg, err := o.engine.mcp.GetAuth()
	if err != nil || subtle.ConstantTimeCompare([]byte(prefix), []byte(cfg.PathPrefix)) != 1 {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "not found"})
		return
	}
	origin, ok := o.engine.mcp.resolvePublicOrigin(r, cfg.AllowedDomains)
	if !ok {
		writeOAuthError(w, http.StatusForbidden, "access_denied", "Origin not allowed")
		return
	}
	base := fmt.Sprintf("%s/omnipulse-ssh/%s/oauth", origin, cfg.PathPrefix)
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer":                                base,
		"authorization_endpoint":                base + "/authorize",
		"token_endpoint":                        base + "/token",
		"registration_endpoint":                 base + "/register",
		"revocation_endpoint":                   base + "/revoke",
		"response_types_supported":              []string{"code"},
		"grant_types_supported":                 []string{"authorization_code", "refresh_token"},
		"token_endpoint_auth_methods_supported": []string{"none", "client_secret_post", "client_secret_basic"},
		"code_challenge_methods_supported":      []string{"S256"},
		"scopes_supported":                      []string{oauthDefaultScope},
	})
}

// ---------- RFC 7591 Dynamic Client Registration ----------

func (o *oauthHub) HandleRegister(w http.ResponseWriter, r *http.Request, prefix string) {
	setOAuthCORS(w, "POST, OPTIONS")
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	cfg, err := o.engine.mcp.GetAuth()
	if err != nil || subtle.ConstantTimeCompare([]byte(prefix), []byte(cfg.PathPrefix)) != 1 {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "not found"})
		return
	}
	if _, ok := o.engine.mcp.resolvePublicOrigin(r, cfg.AllowedDomains); !ok {
		writeOAuthError(w, http.StatusForbidden, "access_denied", "Origin not allowed")
		return
	}
	var body struct {
		ClientName              string   `json:"client_name"`
		RedirectURIs            []string `json:"redirect_uris"`
		TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&body); err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_client_metadata", "Invalid JSON payload")
		return
	}
	if len(body.RedirectURIs) == 0 || len(body.RedirectURIs) > 16 {
		writeOAuthError(w, http.StatusBadRequest, "invalid_redirect_uri", "At least one valid redirect_uri is required")
		return
	}
	validURIs := make([]string, 0, len(body.RedirectURIs))
	for _, raw := range body.RedirectURIs {
		u, uErr := validateRedirectURI(raw)
		if uErr != nil {
			writeOAuthError(w, http.StatusBadRequest, "invalid_redirect_uri", uErr.Error())
			return
		}
		validURIs = append(validURIs, u)
	}
	name := strings.TrimSpace(body.ClientName)
	if name == "" {
		name = "MCP OAuth 客户端"
	}
	if len([]rune(name)) > 80 {
		name = string([]rune(name)[:80])
	}
	authMethod := strings.TrimSpace(body.TokenEndpointAuthMethod)
	if authMethod == "" {
		authMethod = "none"
	}

	clientID := "op_dcr_" + randomURLSafe(18)
	var clientSecret, secretHash string
	if authMethod == "client_secret_post" || authMethod == "client_secret_basic" {
		clientSecret = randomHex(24)
		secretHash = sha256Hex([]byte(clientSecret))
	} else {
		authMethod = "none"
	}
	now := time.Now().Unix()

	o.mu.Lock()
	st, err := o.loadStoreLocked()
	if err != nil {
		o.mu.Unlock()
		writeOAuthError(w, http.StatusInternalServerError, "server_error", err.Error())
		return
	}
	st.Clients = append(st.Clients, DynamicOAuthClient{
		ClientID:                clientID,
		ClientSecretHash:        secretHash,
		ClientName:              name,
		RedirectURIs:            validURIs,
		TokenEndpointAuthMethod: authMethod,
		CreatedAt:               now,
	})
	if len(st.Clients) > maxDCRClients {
		st.Clients = st.Clients[len(st.Clients)-maxDCRClients:]
	}
	_ = o.saveStoreLocked(st)
	o.mu.Unlock()

	resp := map[string]any{
		"client_id":                  clientID,
		"client_name":                name,
		"redirect_uris":              validURIs,
		"token_endpoint_auth_method": authMethod,
		"grant_types":                []string{"authorization_code", "refresh_token"},
		"response_types":             []string{"code"},
		"client_id_issued_at":        now,
	}
	if clientSecret != "" {
		resp["client_secret"] = clientSecret
		resp["client_secret_expires_at"] = 0
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusCreated, resp)
}

// ---------- OAuth 2.1 Authorization Endpoint (GET consent + POST decision) ----------

func renderOAuthErrorHTML(w http.ResponseWriter, status int, title, detail string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w, `<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>%s</title>
<style>body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:20px;background:#0a0b0d;color:#e6e8ec;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}
.box{max-width:460px;width:100%%;background:#13161b;border:1px solid rgba(255,255,255,.1);border-radius:14px;padding:24px}
h1{margin:0 0 10px;font-size:18px;color:#f07178}p{margin:0;font-size:13.5px;color:#b4bac4;line-height:1.6}</style>
</head><body><div class="box"><h1>%s</h1><p>%s</p></div></body></html>`,
		html.EscapeString(title), html.EscapeString(title), html.EscapeString(detail))
}

func renderOAuthLoginHTML(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprint(w, `<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>管理员登录 — OmniPulse OAuth 授权</title>
<style>*{box-sizing:border-box}body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:20px;background:#0a0b0d;color:#e6e8ec;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}
.card{width:100%;max-width:380px;background:#13161b;border:1px solid rgba(255,255,255,.1);border-radius:14px;padding:24px}
h1{margin:0 0 6px;font-size:18px}p{margin:0 0 18px;font-size:12.5px;color:#9aa3b2}
label{display:block;font-size:12px;color:#b4bac4;margin-bottom:5px}
input{width:100%;padding:10px 12px;margin-bottom:12px;border-radius:8px;border:1px solid rgba(255,255,255,.14);background:#0c0e12;color:#fff;font-size:14px}
button{width:100%;padding:11px;border:none;border-radius:8px;background:#e2a85c;color:#111;font-weight:700;font-size:14px;cursor:pointer}
.err{color:#f07178;font-size:12.5px;min-height:18px;margin-bottom:8px}</style></head><body>
<div class="card"><h1>OmniPulse 管理员验证</h1><p>请验证管理员身份后继续外部 AI MCP OAuth 授权。</p>
<div class="err" id="err"></div>
<form id="f"><label>账号</label><input id="u" value="admin" autocomplete="username" required>
<label>密码</label><input id="p" type="password" autocomplete="current-password" required>
<div id="totpWrap" style="display:none"><label>2FA 验证码</label><input id="t" inputmode="numeric" autocomplete="one-time-code" placeholder="6 位动态码或恢复码"></div>
<button type="submit">验证并继续</button></form></div>
<script>
document.getElementById('f').addEventListener('submit', async (e) => {
  e.preventDefault();
  const errEl = document.getElementById('err'); errEl.textContent = '';
  const r = await fetch('/api/login', {
    method: 'POST', credentials: 'same-origin',
    headers: {'Content-Type':'application/json','X-Requested-With':'OmniPulse-UI'},
    body: JSON.stringify({ username: document.getElementById('u').value.trim(), password: document.getElementById('p').value, totp_code: document.getElementById('t').value.trim() })
  });
  const d = await r.json().catch(() => ({}));
  if (r.status === 401 && d.totp_required) { document.getElementById('totpWrap').style.display = 'block'; errEl.textContent = '请输入 2FA 验证码'; return; }
  if (!r.ok) { errEl.textContent = d.error || '登录失败'; return; }
  if (d.token) { try { localStorage.setItem('omnipulse_token', d.token); } catch {} }
  location.reload();
});
</script></body></html>`)
}

func (o *oauthHub) HandleAuthorize(w http.ResponseWriter, r *http.Request, prefix string) {
	cfg, err := o.engine.mcp.GetAuth()
	if err != nil || subtle.ConstantTimeCompare([]byte(prefix), []byte(cfg.PathPrefix)) != 1 {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "not found"})
		return
	}
	origin, ok := o.engine.mcp.resolvePublicOrigin(r, cfg.AllowedDomains)
	if !ok {
		renderOAuthErrorHTML(w, http.StatusForbidden, "域名未授权", "当前访问域名未加入 OmniPulse MCP 白名单。")
		return
	}
	adminUser := ""
	authed := false
	if o.engine.hooks.AuthenticateAdmin != nil {
		adminUser, authed = o.engine.hooks.AuthenticateAdmin(r)
	}
	if !authed {
		if r.Method == http.MethodGet {
			renderOAuthLoginHTML(w)
			return
		}
		renderOAuthErrorHTML(w, http.StatusUnauthorized, "未验证管理员身份", "登录态已失效，请重新发起 OAuth 授权。")
		return
	}

	if r.Method == http.MethodPost {
		o.handleAuthorizePost(w, r, cfg, adminUser)
		return
	}
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	q := r.URL.Query()
	respType := q.Get("response_type")
	clientID := strings.TrimSpace(q.Get("client_id"))
	rawRedirect := strings.TrimSpace(q.Get("redirect_uri"))
	challenge := strings.TrimSpace(q.Get("code_challenge"))
	challengeMethod := strings.TrimSpace(q.Get("code_challenge_method"))
	state := q.Get("state")
	scope := strings.TrimSpace(q.Get("scope"))
	if scope == "" {
		scope = oauthDefaultScope
	}
	defaultResource := fmt.Sprintf("%s/omnipulse-ssh/%s/mcp", origin, cfg.PathPrefix)
	resource := strings.TrimSpace(q.Get("resource"))
	if resource == "" {
		resource = defaultResource
	}
	if clientID == "" {
		renderOAuthErrorHTML(w, http.StatusBadRequest, "授权请求无效", "缺少 client_id 参数。")
		return
	}
	redirectURI, rErr := validateRedirectURI(rawRedirect)
	if rErr != nil {
		renderOAuthErrorHTML(w, http.StatusBadRequest, "回调地址无效", rErr.Error())
		return
	}

	o.mu.Lock()
	st, sErr := o.loadStoreLocked()
	o.mu.Unlock()
	if sErr != nil {
		renderOAuthErrorHTML(w, http.StatusInternalServerError, "读取配置失败", sErr.Error())
		return
	}
	clientName := ""
	isStatic := false
	if subtle.ConstantTimeCompare([]byte(clientID), []byte(st.StaticClient.ClientID)) == 1 {
		clientName = "预注册 OAuth 客户端"
		isStatic = true
	} else {
		for _, c := range st.Clients {
			if c.ClientID == clientID {
				matchedURI := false
				for _, u := range c.RedirectURIs {
					if u == redirectURI {
						matchedURI = true
						break
					}
				}
				if !matchedURI {
					renderOAuthErrorHTML(w, http.StatusBadRequest, "回调地址未注册", "请求中的 redirect_uri 与客户端注册列表不一致。")
					return
				}
				clientName = c.ClientName
				break
			}
		}
	}
	if clientName == "" {
		renderOAuthErrorHTML(w, http.StatusBadRequest, "未知 OAuth 客户端", "未找到对应的 client_id，请重新从 AI 客户端发起连接。")
		return
	}

	redirectErr := func(code, desc string) {
		loc := appendQueryParams(redirectURI, map[string]string{"error": code, "error_description": desc, "state": state})
		w.Header().Set("Cache-Control", "no-store")
		http.Redirect(w, r, loc, http.StatusFound)
	}
	if respType != "code" {
		redirectErr("unsupported_response_type", "Only response_type=code is supported")
		return
	}
	if len(challenge) < 43 || len(challenge) > 128 || challengeMethod != "S256" {
		redirectErr("invalid_request", "PKCE S256 code_challenge is required")
		return
	}
	if !strings.HasPrefix(strings.ToLower(resource), strings.ToLower(origin)) {
		redirectErr("invalid_target", "Requested resource does not match this server")
		return
	}

	reqID := randomURLSafe(32)
	redOrigin := extractOrigin(redirectURI)
	o.mu.Lock()
	now := time.Now()
	for k, v := range o.pendings {
		if now.Sub(v.CreatedAt) > pendingAuthTTL {
			delete(o.pendings, k)
		}
	}
	if len(o.pendings) >= maxPendingAuths {
		for k := range o.pendings {
			delete(o.pendings, k)
			break
		}
	}
	o.pendings[reqID] = pendingOAuthAuth{
		ClientID: clientID, ClientName: clientName, IsStatic: isStatic,
		RedirectURI: redirectURI, RedirectOrigin: redOrigin,
		CodeChallenge: challenge, State: state, Scope: scope, Resource: resource,
		PathPrefix: cfg.PathPrefix, AdminUser: adminUser, CreatedAt: now,
	}
	o.mu.Unlock()

	settings := o.engine.GetSettingsRaw()
	modeLabel := "主窗口人工审批"
	if boolArg(settings, "mcpReadOnly", true) {
		modeLabel = "只读查询"
	} else {
		switch stringVal(settings["mcpApprovalMode"]) {
		case "auto":
			modeLabel = "自动执行（高风险仍拦截）"
		case "full":
			modeLabel = "完全托管"
		case "ai":
			modeLabel = "AI 审批"
		}
	}
	hostCount := 0
	if tc, err := o.engine.mcp.buildToolContext(); err == nil {
		hostCount = len(tc.Scope)
	}
	postAction := fmt.Sprintf("/omnipulse-ssh/%s/oauth/authorize", cfg.PathPrefix)

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprintf(w, `<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>授权 MCP 访问 — OmniPulse</title>
<style>*{box-sizing:border-box}body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:20px;background:#0a0b0d;color:#e6e8ec;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}
.card{width:100%%;max-width:480px;background:#13161b;border:1px solid rgba(255,255,255,.1);border-radius:14px;padding:24px;box-shadow:0 18px 48px rgba(0,0,0,.45)}
.badge{display:inline-block;padding:3px 9px;border-radius:999px;font-size:11.5px;background:rgba(226,168,92,.14);color:#e2a85c;margin-bottom:10px}
h1{margin:0 0 8px;font-size:19px;color:#fff}.sub{margin:0 0 18px;font-size:13px;color:#9aa3b2;line-height:1.6}
.info{background:#0c0e12;border:1px solid rgba(255,255,255,.08);border-radius:10px;padding:12px 14px;margin-bottom:16px;font-size:12.5px}
.row{display:flex;justify-content:space-between;gap:12px;padding:6px 0;border-bottom:1px solid rgba(255,255,255,.05)}.row:last-child{border-bottom:none}
.k{color:#8c95a6;flex-shrink:0}.v{color:#eef1f6;text-align:right;word-break:break-all;font-family:ui-monospace,Consolas,monospace}.v.accent{color:#e2a85c}
.warn{background:rgba(226,168,92,.08);border:1px solid rgba(226,168,92,.25);border-radius:8px;padding:10px 12px;font-size:12px;color:#d9c2a3;line-height:1.55;margin-bottom:18px}
.actions{display:flex;gap:10px}button{flex:1;padding:11px 14px;border-radius:8px;font-size:14px;font-weight:700;cursor:pointer;border:1px solid transparent}
.allow{background:#e2a85c;color:#111}.deny{background:transparent;color:#c9d0dc;border-color:rgba(255,255,255,.18)}</style></head>
<body><div class="card"><span class="badge">OAuth 2.1 · PKCE S256 · %s</span>
<h1>允许外部 AI 连接 OmniPulse MCP？</h1>
<p class="sub">当前已验证管理员身份（<strong>%s</strong>）。请核对下方客户端与回调地址后再决定是否授权。</p>
<div class="info">
<div class="row"><span class="k">客户端名称</span><span class="v">%s</span></div>
<div class="row"><span class="k">Client ID</span><span class="v">%s</span></div>
<div class="row"><span class="k">回调来源</span><span class="v accent">%s</span></div>
<div class="row"><span class="k">回调地址</span><span class="v">%s</span></div>
<div class="row"><span class="k">权限范围</span><span class="v">%s</span></div>
<div class="row"><span class="k">当前执行模式</span><span class="v">%s · %d 台已授权主机</span></div>
</div>
<div class="warn">授权后该应用可通过 MCP 调用已勾选主机的工具，并始终受 OmniPulse 执行模式与命令黑名单约束。你随时可以在「SSH 终端 → 外部 Agent 接口」中一键吊销授权。</div>
<form method="POST" action="%s"><input type="hidden" name="request_id" value="%s"><div class="actions">
<button type="submit" name="decision" value="deny" class="deny">拒绝</button>
<button type="submit" name="decision" value="approve" class="allow">允许授权</button>
</div></form></div></body></html>`,
		mcpServerName, html.EscapeString(adminUser), html.EscapeString(clientName), html.EscapeString(clientID),
		html.EscapeString(redOrigin), html.EscapeString(redirectURI), html.EscapeString(scope),
		html.EscapeString(modeLabel), hostCount, html.EscapeString(postAction), html.EscapeString(reqID))
}

func (o *oauthHub) handleAuthorizePost(w http.ResponseWriter, r *http.Request, cfg MCPAuthConfig, adminUser string) {
	if err := r.ParseForm(); err != nil {
		renderOAuthErrorHTML(w, http.StatusBadRequest, "表单无效", err.Error())
		return
	}
	reqID := r.FormValue("request_id")
	decision := r.FormValue("decision")

	o.mu.Lock()
	req, ok := o.pendings[reqID]
	delete(o.pendings, reqID)
	o.mu.Unlock()
	if !ok || time.Since(req.CreatedAt) > pendingAuthTTL {
		renderOAuthErrorHTML(w, http.StatusBadRequest, "授权请求已过期或已处理", "请返回 AI 客户端重新点击连接发起授权。")
		return
	}
	if subtle.ConstantTimeCompare([]byte(req.PathPrefix), []byte(cfg.PathPrefix)) != 1 || req.AdminUser != adminUser {
		renderOAuthErrorHTML(w, http.StatusBadRequest, "授权上下文不一致", "请重新发起 OAuth 授权。")
		return
	}
	if decision != "approve" {
		loc := appendQueryParams(req.RedirectURI, map[string]string{
			"error": "access_denied", "error_description": "Administrator denied MCP access", "state": req.State,
		})
		w.Header().Set("Cache-Control", "no-store")
		http.Redirect(w, r, loc, http.StatusFound)
		return
	}

	code := "opoc_" + randomURLSafe(32)
	o.mu.Lock()
	now := time.Now()
	for k, v := range o.codes {
		if now.Sub(v.CreatedAt) > authCodeTTL {
			delete(o.codes, k)
		}
	}
	if len(o.codes) >= maxAuthCodes {
		for k := range o.codes {
			delete(o.codes, k)
			break
		}
	}
	o.codes[code] = oauthCodeEntry{
		ClientID: req.ClientID, ClientName: req.ClientName, IsStatic: req.IsStatic,
		RedirectURI: req.RedirectURI, RedirectOrigin: req.RedirectOrigin,
		CodeChallenge: req.CodeChallenge, Scope: req.Scope, Resource: req.Resource,
		PathPrefix: req.PathPrefix, AdminUser: req.AdminUser, CreatedAt: now,
	}
	o.mu.Unlock()

	loc := appendQueryParams(req.RedirectURI, map[string]string{"code": code, "state": req.State})
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, loc, http.StatusFound)
}

// ---------- Token & Revoke Endpoints ----------

func (o *oauthHub) HandleToken(w http.ResponseWriter, r *http.Request, prefix string) {
	setOAuthCORS(w, "POST, OPTIONS")
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	cfg, err := o.engine.mcp.GetAuth()
	if err != nil || subtle.ConstantTimeCompare([]byte(prefix), []byte(cfg.PathPrefix)) != 1 {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "not found"})
		return
	}
	if _, ok := o.engine.mcp.resolvePublicOrigin(r, cfg.AllowedDomains); !ok {
		writeOAuthError(w, http.StatusForbidden, "access_denied", "Origin not allowed")
		return
	}

	params := parseOAuthBody(r)
	grantType := params["grant_type"]
	clientID, clientSecret := extractClientCreds(r, params)

	switch grantType {
	case "authorization_code":
		code := params["code"]
		redirectURI := params["redirect_uri"]
		verifier := params["code_verifier"]
		o.mu.Lock()
		entry, ok := o.codes[code]
		delete(o.codes, code)
		o.mu.Unlock()
		if !ok || time.Since(entry.CreatedAt) > authCodeTTL {
			writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "Authorization code expired or invalid")
			return
		}
		if clientID != "" && clientID != entry.ClientID {
			writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "client_id mismatch")
			return
		}
		if redirectURI != entry.RedirectURI {
			writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "redirect_uri mismatch")
			return
		}
		if !verifyPKCES256(verifier, entry.CodeChallenge) {
			writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "PKCE verification failed")
			return
		}

		o.mu.Lock()
		st, err := o.loadStoreLocked()
		if err != nil {
			o.mu.Unlock()
			writeOAuthError(w, http.StatusInternalServerError, "server_error", err.Error())
			return
		}
		if err := verifyClientSecretLocked(&st, entry.ClientID, clientSecret, entry.IsStatic); err != nil {
			o.mu.Unlock()
			writeOAuthError(w, http.StatusUnauthorized, "invalid_client", err.Error())
			return
		}
		accessTok := "opat_" + randomURLSafe(36)
		refreshTok := "oprt_" + randomURLSafe(36)
		now := time.Now().Unix()
		rec := OAuthTokenRecord{
			ID:               randomID("grant"),
			ClientID:         entry.ClientID,
			ClientName:       entry.ClientName,
			PathPrefix:       cfg.PathPrefix,
			Resource:         entry.Resource,
			Scope:            entry.Scope,
			AdminUser:        entry.AdminUser,
			AccessTokenHash:  sha256Hex([]byte(accessTok)),
			AccessExpiresAt:  now + oauthAccessTTLSec,
			RefreshTokenHash: sha256Hex([]byte(refreshTok)),
			RefreshExpiresAt: now + oauthRefreshTTLSec,
			CreatedAt:        now,
			LastUsedAt:       now,
			RedirectOrigin:   entry.RedirectOrigin,
		}
		st.Tokens = append(st.Tokens, rec)
		if len(st.Tokens) > maxOAuthTokens {
			st.Tokens = st.Tokens[len(st.Tokens)-maxOAuthTokens:]
		}
		_ = o.saveStoreLocked(st)
		o.mu.Unlock()

		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusOK, map[string]any{
			"access_token":  accessTok,
			"token_type":    "Bearer",
			"expires_in":    oauthAccessTTLSec,
			"refresh_token": refreshTok,
			"scope":         entry.Scope,
		})

	case "refresh_token":
		rt := params["refresh_token"]
		if rt == "" {
			writeOAuthError(w, http.StatusBadRequest, "invalid_request", "Missing refresh_token")
			return
		}
		rtHash := sha256Hex([]byte(rt))
		now := time.Now().Unix()

		o.mu.Lock()
		st, err := o.loadStoreLocked()
		if err != nil {
			o.mu.Unlock()
			writeOAuthError(w, http.StatusInternalServerError, "server_error", err.Error())
			return
		}
		idx := -1
		for i := range st.Tokens {
			if subtle.ConstantTimeCompare([]byte(st.Tokens[i].RefreshTokenHash), []byte(rtHash)) == 1 {
				idx = i
				break
			}
		}
		if idx < 0 || st.Tokens[idx].RefreshExpiresAt <= now || subtle.ConstantTimeCompare([]byte(st.Tokens[idx].PathPrefix), []byte(cfg.PathPrefix)) != 1 {
			o.mu.Unlock()
			writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "Refresh token invalid or expired")
			return
		}
		rec := &st.Tokens[idx]
		if clientID != "" && clientID != rec.ClientID {
			o.mu.Unlock()
			writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "client_id mismatch")
			return
		}
		isStatic := subtle.ConstantTimeCompare([]byte(rec.ClientID), []byte(st.StaticClient.ClientID)) == 1
		if err := verifyClientSecretLocked(&st, rec.ClientID, clientSecret, isStatic); err != nil {
			o.mu.Unlock()
			writeOAuthError(w, http.StatusUnauthorized, "invalid_client", err.Error())
			return
		}
		newAccess := "opat_" + randomURLSafe(36)
		newRefresh := "oprt_" + randomURLSafe(36)
		rec.AccessTokenHash = sha256Hex([]byte(newAccess))
		rec.AccessExpiresAt = now + oauthAccessTTLSec
		rec.RefreshTokenHash = sha256Hex([]byte(newRefresh))
		rec.RefreshExpiresAt = now + oauthRefreshTTLSec
		rec.LastUsedAt = now
		scope := rec.Scope
		_ = o.saveStoreLocked(st)
		o.mu.Unlock()

		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusOK, map[string]any{
			"access_token":  newAccess,
			"token_type":    "Bearer",
			"expires_in":    oauthAccessTTLSec,
			"refresh_token": newRefresh,
			"scope":         scope,
		})

	default:
		writeOAuthError(w, http.StatusBadRequest, "unsupported_grant_type", "Unsupported grant_type")
	}
}

func (o *oauthHub) HandleRevoke(w http.ResponseWriter, r *http.Request, prefix string) {
	setOAuthCORS(w, "POST, OPTIONS")
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	cfg, err := o.engine.mcp.GetAuth()
	if err != nil || subtle.ConstantTimeCompare([]byte(prefix), []byte(cfg.PathPrefix)) != 1 {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "not found"})
		return
	}
	params := parseOAuthBody(r)
	tok := params["token"]
	if tok != "" {
		h := sha256Hex([]byte(tok))
		o.mu.Lock()
		if st, err := o.loadStoreLocked(); err == nil {
			kept := make([]OAuthTokenRecord, 0, len(st.Tokens))
			for _, rec := range st.Tokens {
				if subtle.ConstantTimeCompare([]byte(rec.AccessTokenHash), []byte(h)) == 1 ||
					subtle.ConstantTimeCompare([]byte(rec.RefreshTokenHash), []byte(h)) == 1 {
					continue
				}
				kept = append(kept, rec)
			}
			st.Tokens = kept
			_ = o.saveStoreLocked(st)
		}
		o.mu.Unlock()
	}
	w.WriteHeader(http.StatusOK)
}

func parseOAuthBody(r *http.Request) map[string]string {
	out := map[string]string{}
	raw, _ := io.ReadAll(io.LimitReader(r.Body, 64*1024))
	ct := strings.ToLower(r.Header.Get("Content-Type"))
	if strings.Contains(ct, "application/json") {
		var m map[string]any
		if json.Unmarshal(raw, &m) == nil {
			for k, v := range m {
				if s, ok := v.(string); ok {
					out[k] = s
				}
			}
			return out
		}
	}
	if vals, err := url.ParseQuery(string(raw)); err == nil {
		for k, v := range vals {
			if len(v) > 0 {
				out[k] = v[0]
			}
		}
	}
	return out
}

func extractClientCreds(r *http.Request, params map[string]string) (string, string) {
	if u, p, ok := r.BasicAuth(); ok {
		return u, p
	}
	return params["client_id"], params["client_secret"]
}

func verifyClientSecretLocked(st *OAuthStore, clientID, secret string, isStatic bool) error {
	if isStatic {
		if secret != "" && subtle.ConstantTimeCompare([]byte(secret), []byte(st.StaticClient.ClientSecret)) != 1 {
			return errors.New("Invalid static client_secret")
		}
		return nil
	}
	for _, c := range st.Clients {
		if c.ClientID == clientID {
			if c.ClientSecretHash != "" {
				if secret == "" || subtle.ConstantTimeCompare([]byte(sha256Hex([]byte(secret))), []byte(c.ClientSecretHash)) != 1 {
					return errors.New("Invalid dynamic client_secret")
				}
			}
			return nil
		}
	}
	return errors.New("Unknown client")
}

// ---------- Admin Management APIs ----------

func (o *oauthHub) AdminStatus() (map[string]any, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	st, err := o.loadStoreLocked()
	if err != nil {
		return nil, err
	}
	grants := make([]map[string]any, 0, len(st.Tokens))
	for _, t := range st.Tokens {
		grants = append(grants, map[string]any{
			"id":               t.ID,
			"clientId":         t.ClientID,
			"clientName":       t.ClientName,
			"scope":            t.Scope,
			"adminUser":        t.AdminUser,
			"createdAt":        t.CreatedAt,
			"lastUsedAt":       t.LastUsedAt,
			"accessExpiresAt":  t.AccessExpiresAt,
			"refreshExpiresAt": t.RefreshExpiresAt,
			"redirectOrigin":   t.RedirectOrigin,
		})
	}
	return map[string]any{
		"staticClient": st.StaticClient,
		"grants":       grants,
		"dcrCount":     len(st.Clients),
	}, nil
}

func (o *oauthHub) RotateStaticClient() (map[string]any, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	st, err := o.loadStoreLocked()
	if err != nil {
		return nil, err
	}
	oldID := st.StaticClient.ClientID
	st.StaticClient = newStaticOAuthClient()
	kept := make([]OAuthTokenRecord, 0, len(st.Tokens))
	for _, t := range st.Tokens {
		if t.ClientID != oldID {
			kept = append(kept, t)
		}
	}
	st.Tokens = kept
	if err := o.saveStoreLocked(st); err != nil {
		return nil, err
	}
	return map[string]any{"ok": true, "staticClient": st.StaticClient}, nil
}

func (o *oauthHub) RevokeGrant(id string) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	st, err := o.loadStoreLocked()
	if err != nil {
		return err
	}
	kept := make([]OAuthTokenRecord, 0, len(st.Tokens))
	for _, t := range st.Tokens {
		if t.ID != id {
			kept = append(kept, t)
		}
	}
	st.Tokens = kept
	return o.saveStoreLocked(st)
}

func (o *oauthHub) RevokeAll() error {
	o.mu.Lock()
	defer o.mu.Unlock()
	st, err := o.loadStoreLocked()
	if err != nil {
		return err
	}
	st.Tokens = []OAuthTokenRecord{}
	o.pendings = map[string]pendingOAuthAuth{}
	o.codes = map[string]oauthCodeEntry{}
	return o.saveStoreLocked(st)
}
