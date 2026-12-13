//! Standard MCP OAuth 2.1 (with PKCE S256, RFC 9728 Protected Resource Metadata,
//! RFC 8414 Authorization Server Metadata, RFC 7591 Dynamic Client Registration,
//! RFC 7009 Token Revocation, and pre-registered static client support).
//!
//! Security model:
//! - All discovery & OAuth endpoints are bound to the secret 36-char URL prefix and manual Host allowlist.
//! - Unauthenticated `/mcp` requests return `401` with standard `WWW-Authenticate` `resource_metadata`.
//! - Interactive `/oauth/authorize` strictly requires verified OmniPulse admin auth (embedded mode)
//!   or ShellPilot admin session (standalone mode), plus CSRF-bound one-time consent submission.
//! - Access & refresh tokens are stored on disk ONLY as SHA-256 hashes (0600 file in data dir).
//! - Rotating the MCP path prefix immediately invalidates all issued OAuth tokens & auth codes.

use crate::auth_crypto::{constant_time_eq, random_hex, random_urlsafe, sha256_hex};
use crate::mcp_http::{self, McpAuthConfig};
use crate::web_auth::{self, unix_now, CallerAuth};
use axum::{
    body::Bytes,
    extract::{Path, Query, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{Html, IntoResponse, Response},
    Json,
};
use base64::Engine as _;
use percent_encoding::{percent_decode_str, utf8_percent_encode, NON_ALPHANUMERIC};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::Mutex;

type App = Arc<crate::AppState>;

pub const MCP_OAUTH_FILE: &str = "mcp-oauth.json";
const MAX_DCR_CLIENTS: usize = 64;
const MAX_OAUTH_TOKENS: usize = 128;
const MAX_PENDING_AUTHS: usize = 128;
const MAX_AUTH_CODES: usize = 128;
const PENDING_AUTH_TTL: Duration = Duration::from_secs(10 * 60);
const AUTH_CODE_TTL: Duration = Duration::from_secs(120);
const ACCESS_TOKEN_TTL_SECS: u64 = 3600;
const REFRESH_TOKEN_TTL_SECS: u64 = 30 * 24 * 3600;
const DEFAULT_SCOPE: &str = "mcp:tools";
const MCP_AUTHED_HEADER: &str = "x-shellpilot-mcp-authed";

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StaticOAuthClient {
    pub client_id: String,
    pub client_secret: String,
    pub created_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DynamicOAuthClient {
    pub client_id: String,
    #[serde(default)]
    pub client_secret_hash: Option<String>,
    pub client_name: String,
    pub redirect_uris: Vec<String>,
    pub token_endpoint_auth_method: String,
    pub created_at: u64,
    #[serde(default)]
    pub last_used_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OAuthTokenRecord {
    pub id: String,
    pub client_id: String,
    pub client_name: String,
    pub path_prefix: String,
    pub resource: String,
    pub scope: String,
    pub admin_user: String,
    pub access_token_hash: String,
    pub access_expires_at: u64,
    pub refresh_token_hash: String,
    pub refresh_expires_at: u64,
    pub created_at: u64,
    #[serde(default)]
    pub last_used_at: u64,
    #[serde(default)]
    pub redirect_origin: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OAuthStore {
    pub static_client: StaticOAuthClient,
    #[serde(default)]
    pub clients: Vec<DynamicOAuthClient>,
    #[serde(default)]
    pub tokens: Vec<OAuthTokenRecord>,
}

#[derive(Clone)]
struct PendingAuth {
    client_id: String,
    client_name: String,
    is_static: bool,
    redirect_uri: String,
    redirect_origin: String,
    code_challenge: String,
    state: Option<String>,
    scope: String,
    resource: String,
    path_prefix: String,
    admin_user: String,
    created_at: Instant,
}

#[derive(Clone)]
struct AuthCodeEntry {
    client_id: String,
    client_name: String,
    is_static: bool,
    redirect_uri: String,
    redirect_origin: String,
    code_challenge: String,
    scope: String,
    resource: String,
    path_prefix: String,
    admin_user: String,
    created_at: Instant,
}

pub struct OAuthHub {
    store_lock: Mutex<()>,
    pending_auths: Mutex<HashMap<String, PendingAuth>>,
    auth_codes: Mutex<HashMap<String, AuthCodeEntry>>,
}

impl OAuthHub {
    pub fn new() -> Self {
        Self {
            store_lock: Mutex::new(()),
            pending_auths: Mutex::new(HashMap::new()),
            auth_codes: Mutex::new(HashMap::new()),
        }
    }
}

fn new_static_client() -> StaticOAuthClient {
    StaticOAuthClient {
        client_id: format!("sp_client_{}", random_urlsafe(18)),
        client_secret: random_hex(24),
        created_at: unix_now(),
    }
}

fn load_store_unlocked() -> Result<OAuthStore, String> {
    if let Some(val) = crate::load_json(MCP_OAUTH_FILE) {
        if let Ok(mut parsed) = serde_json::from_value::<OAuthStore>(val) {
            let mut dirty = false;
            if parsed.static_client.client_id.trim().is_empty()
                || parsed.static_client.client_secret.trim().is_empty()
            {
                parsed.static_client = new_static_client();
                dirty = true;
            }
            let now = unix_now();
            let before = parsed.tokens.len();
            parsed.tokens.retain(|t| t.refresh_expires_at > now);
            if parsed.tokens.len() != before {
                dirty = true;
            }
            if dirty {
                save_store_unlocked(&parsed)?;
            }
            return Ok(parsed);
        }
    }
    let fresh = OAuthStore {
        static_client: new_static_client(),
        clients: Vec::new(),
        tokens: Vec::new(),
    };
    save_store_unlocked(&fresh)?;
    Ok(fresh)
}

fn save_store_unlocked(store: &OAuthStore) -> Result<(), String> {
    let val = serde_json::to_value(store).map_err(|e| e.to_string())?;
    crate::save_json(MCP_OAUTH_FILE, &val);
    if let Some(err) = crate::storage_fault() {
        return Err(err);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(
            crate::data_dir().join(MCP_OAUTH_FILE),
            std::fs::Permissions::from_mode(0o600),
        );
    }
    Ok(())
}

fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn mark_authed(mut resp: Response) -> Response {
    resp.headers_mut()
        .insert(MCP_AUTHED_HEADER, HeaderValue::from_static("1"));
    resp
}

fn redirect_302(location: &str) -> Response {
    let mut resp = StatusCode::FOUND.into_response();
    if let Ok(val) = HeaderValue::from_str(location) {
        resp.headers_mut().insert(header::LOCATION, val);
    }
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

fn with_cors(mut resp: Response, allow_methods: &'static str) -> Response {
    let headers = resp.headers_mut();
    headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static(allow_methods),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static("Authorization, Content-Type, Accept, MCP-Protocol-Version, Mcp-Session-Id"),
    );
    resp
}

fn oauth_error_json(status: StatusCode, error: &str, desc: &str) -> Response {
    let mut resp = (
        status,
        Json(json!({
            "error": error,
            "error_description": desc
        })),
    )
        .into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp.headers_mut()
        .insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    with_cors(resp, "GET, POST, OPTIONS")
}

fn validate_redirect_uri(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 2048 || trimmed.chars().any(char::is_control) {
        return Err("无效的 redirect_uri".into());
    }
    let u = reqwest::Url::parse(trimmed).map_err(|_| "redirect_uri 不是有效的 URL".to_string())?;
    if u.fragment().is_some() {
        return Err("redirect_uri 不能包含片段 (#)".into());
    }
    let scheme = u.scheme();
    let host = u.host_str().unwrap_or("").to_ascii_lowercase();
    let is_loopback = matches!(host.as_str(), "127.0.0.1" | "localhost" | "[::1]");
    if scheme == "https" && !host.is_empty() {
        return Ok(trimmed.to_string());
    }
    if scheme == "http" && is_loopback {
        return Ok(trimmed.to_string());
    }
    Err("redirect_uri 必须使用 https://（或本机 localhost / 127.0.0.1）".into())
}

fn extract_origin(raw_url: &str) -> String {
    let Ok(u) = reqwest::Url::parse(raw_url) else {
        return String::new();
    };
    let Some(host) = u.host_str() else {
        return String::new();
    };
    match u.port() {
        Some(p) => format!("{}://{}:{}", u.scheme(), host.to_ascii_lowercase(), p),
        None => format!("{}://{}", u.scheme(), host.to_ascii_lowercase()),
    }
}

fn verify_pkce_s256(verifier: &str, challenge: &str) -> bool {
    if verifier.len() < 43 || verifier.len() > 128 || challenge.len() < 43 || challenge.len() > 128 {
        return false;
    }
    if !verifier
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
    {
        return false;
    }
    let digest = Sha256::digest(verifier.as_bytes());
    let computed = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest);
    constant_time_eq(computed.as_bytes(), challenge.as_bytes())
}

fn append_query_params(base_uri: &str, pairs: &[(&str, &str)]) -> String {
    let mut out = base_uri.to_string();
    let mut sep = if out.contains('?') { '&' } else { '?' };
    for (k, v) in pairs {
        out.push(sep);
        out.push_str(k);
        out.push('=');
        out.push_str(&utf8_percent_encode(v, NON_ALPHANUMERIC).to_string());
        sep = '&';
    }
    out
}

fn parse_form_urlencoded(bytes: &[u8]) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let text = String::from_utf8_lossy(bytes);
    for pair in text.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        let dec_k = percent_decode_str(&k.replace('+', " "))
            .decode_utf8_lossy()
            .to_string();
        let dec_v = percent_decode_str(&v.replace('+', " "))
            .decode_utf8_lossy()
            .to_string();
        map.insert(dec_k, dec_v);
    }
    map
}

fn extract_basic_auth(headers: &HeaderMap) -> Option<(String, String)> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?.trim();
    let b64 = raw.strip_prefix("Basic ")?.trim();
    let decoded = base64::engine::general_purpose::STANDARD.decode(b64).ok()?;
    let text = String::from_utf8(decoded).ok()?;
    let (id, secret) = text.split_once(':')?;
    let dec_id = percent_decode_str(&id.replace('+', " "))
        .decode_utf8_lossy()
        .to_string();
    let dec_secret = percent_decode_str(&secret.replace('+', " "))
        .decode_utf8_lossy()
        .to_string();
    Some((dec_id, dec_secret))
}

fn verify_prefix_and_host(
    cfg: &McpAuthConfig,
    prefix: &str,
    headers: &HeaderMap,
) -> Result<String, Response> {
    if !constant_time_eq(prefix.as_bytes(), cfg.path_prefix.as_bytes()) {
        return Err((StatusCode::NOT_FOUND, Json(json!({ "error": "not found" }))).into_response());
    }
    let Some(origin) = mcp_http::resolve_public_origin(headers, &cfg.allowed_domains) else {
        return Err((
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "当前域名未加入 MCP 白名单" })),
        )
            .into_response());
    };
    if crate::get_settings()["mcpEnabled"] != true {
        return Err((
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "请先开启 MCP" })),
        )
            .into_response());
    }
    Ok(origin)
}

/// Builds the RFC 9728 `WWW-Authenticate` header value for unauthenticated `/mcp` responses.
pub fn www_authenticate_header(st: &App, headers: &HeaderMap, cfg: &McpAuthConfig, sse: bool) -> String {
    let origin = mcp_http::resolve_public_origin(headers, &cfg.allowed_domains)
        .unwrap_or_else(|| "https://localhost".to_string());
    let mount = st.auth.mcp_mount();
    let suffix = if sse { "/mcp/sse" } else { "/mcp" };
    let metadata_url = format!(
        "{origin}/.well-known/oauth-protected-resource{mount}/{}{suffix}",
        cfg.path_prefix
    );
    format!(
        "Bearer realm=\"shellpilot-mcp\", resource_metadata=\"{metadata_url}\", scope=\"{DEFAULT_SCOPE}\""
    )
}

/// Verify an OAuth Bearer access token for `/mcp`, `/mcp/sse`, `/mcp/messages`.
/// Returns `Some(redirect_origin)` if valid.
pub async fn verify_access_token(st: &App, token: &str, path_prefix: &str) -> Option<String> {
    if !token.starts_with("spoa_") || token.len() < 32 {
        return None;
    }
    let token_hash = sha256_hex(token.as_bytes());
    let now = unix_now();
    let _guard = st.mcp_oauth.store_lock.lock().await;
    let mut store = load_store_unlocked().ok()?;
    let mut matched_origin = None;
    let mut dirty = false;
    for rec in &mut store.tokens {
        if constant_time_eq(rec.access_token_hash.as_bytes(), token_hash.as_bytes()) {
            if rec.access_expires_at > now
                && constant_time_eq(rec.path_prefix.as_bytes(), path_prefix.as_bytes())
            {
                if now.saturating_sub(rec.last_used_at) >= 60 {
                    rec.last_used_at = now;
                    dirty = true;
                }
                matched_origin = Some(rec.redirect_origin.clone());
            }
            break;
        }
    }
    if dirty {
        let _ = save_store_unlocked(&store);
    }
    matched_origin
}

/// Invalidate all issued OAuth tokens, dynamic registrations, and pending codes (called on path prefix rotation).
pub async fn clear_all_grants(st: &App, clear_clients: bool) {
    st.mcp_oauth.pending_auths.lock().await.clear();
    st.mcp_oauth.auth_codes.lock().await.clear();
    let _guard = st.mcp_oauth.store_lock.lock().await;
    if let Ok(mut store) = load_store_unlocked() {
        store.tokens.clear();
        if clear_clients {
            store.clients.clear();
        }
        let _ = save_store_unlocked(&store);
    }
}

// ---------- Discovery Endpoints (RFC 9728 & RFC 8414) ----------

pub async fn protected_resource_metadata(
    State(st): State<App>,
    Path(prefix): Path<String>,
    headers: HeaderMap,
) -> Response {
    protected_resource_metadata_inner(st, prefix, headers, false).await
}

pub async fn protected_resource_metadata_sse(
    State(st): State<App>,
    Path(prefix): Path<String>,
    headers: HeaderMap,
) -> Response {
    protected_resource_metadata_inner(st, prefix, headers, true).await
}

async fn protected_resource_metadata_inner(
    st: App,
    prefix: String,
    headers: HeaderMap,
    sse: bool,
) -> Response {
    let cfg = match mcp_http::get_auth(&st).await {
        Ok(c) => c,
        Err(e) => return oauth_error_json(StatusCode::SERVICE_UNAVAILABLE, "server_error", &e),
    };
    let origin = match verify_prefix_and_host(&cfg, &prefix, &headers) {
        Ok(o) => o,
        Err(r) => return r,
    };
    let mount = st.auth.mcp_mount();
    let suffix = if sse { "/mcp/sse" } else { "/mcp" };
    let resource = format!("{origin}{mount}/{}{suffix}", cfg.path_prefix);
    let issuer = format!("{origin}{mount}/{}/oauth", cfg.path_prefix);
    let mut resp = Json(json!({
        "resource": resource,
        "authorization_servers": [issuer],
        "bearer_methods_supported": ["header"],
        "scopes_supported": [DEFAULT_SCOPE],
        "resource_name": "ShellPilot MCP"
    }))
    .into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    mark_authed(with_cors(resp, "GET, OPTIONS"))
}

pub async fn authorization_server_metadata(
    State(st): State<App>,
    Path(prefix): Path<String>,
    headers: HeaderMap,
) -> Response {
    let cfg = match mcp_http::get_auth(&st).await {
        Ok(c) => c,
        Err(e) => return oauth_error_json(StatusCode::SERVICE_UNAVAILABLE, "server_error", &e),
    };
    let origin = match verify_prefix_and_host(&cfg, &prefix, &headers) {
        Ok(o) => o,
        Err(r) => return r,
    };
    let mount = st.auth.mcp_mount();
    let base = format!("{origin}{mount}/{}/oauth", cfg.path_prefix);
    let mut resp = Json(json!({
        "issuer": base,
        "authorization_endpoint": format!("{base}/authorize"),
        "token_endpoint": format!("{base}/token"),
        "registration_endpoint": format!("{base}/register"),
        "revocation_endpoint": format!("{base}/revoke"),
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "token_endpoint_auth_methods_supported": ["none", "client_secret_post", "client_secret_basic"],
        "revocation_endpoint_auth_methods_supported": ["none", "client_secret_post", "client_secret_basic"],
        "code_challenge_methods_supported": ["S256"],
        "scopes_supported": [DEFAULT_SCOPE],
        "service_documentation": "https://github.com/HANLINGVABCN/omnipulse"
    }))
    .into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    mark_authed(with_cors(resp, "GET, OPTIONS"))
}

pub async fn cors_preflight(
    State(st): State<App>,
    Path(prefix): Path<String>,
    headers: HeaderMap,
) -> Response {
    let Ok(cfg) = mcp_http::get_auth(&st).await else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    if let Err(r) = verify_prefix_and_host(&cfg, &prefix, &headers) {
        return r;
    }
    mark_authed(with_cors(
        StatusCode::NO_CONTENT.into_response(),
        "GET, POST, DELETE, OPTIONS",
    ))
}

// ---------- Dynamic Client Registration (RFC 7591) ----------

pub async fn register_client(
    State(st): State<App>,
    Path(prefix): Path<String>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Response {
    let cfg = match mcp_http::get_auth(&st).await {
        Ok(c) => c,
        Err(e) => return oauth_error_json(StatusCode::SERVICE_UNAVAILABLE, "server_error", &e),
    };
    if let Err(r) = verify_prefix_and_host(&cfg, &prefix, &headers) {
        return r;
    }
    let body: Value = match serde_json::from_slice::<Value>(&bytes) {
        Ok(v) if v.is_object() => v,
        _ => {
            return mark_authed(oauth_error_json(
                StatusCode::BAD_REQUEST,
                "invalid_client_metadata",
                "请发送有效的 JSON 客户端注册元数据",
            ))
        }
    };

    let Some(raw_uris) = body.get("redirect_uris").and_then(Value::as_array) else {
        return mark_authed(oauth_error_json(
            StatusCode::BAD_REQUEST,
            "invalid_redirect_uri",
            "缺少 redirect_uris 数组",
        ));
    };
    if raw_uris.is_empty() || raw_uris.len() > 16 {
        return mark_authed(oauth_error_json(
            StatusCode::BAD_REQUEST,
            "invalid_redirect_uri",
            "redirect_uris 数量必须为 1–16 个",
        ));
    }
    let mut redirect_uris = Vec::with_capacity(raw_uris.len());
    for item in raw_uris {
        let Some(s) = item.as_str() else {
            return mark_authed(oauth_error_json(
                StatusCode::BAD_REQUEST,
                "invalid_redirect_uri",
                "redirect_uris 项必须为字符串",
            ));
        };
        match validate_redirect_uri(s) {
            Ok(valid) => {
                if !redirect_uris.contains(&valid) {
                    redirect_uris.push(valid);
                }
            }
            Err(msg) => {
                return mark_authed(oauth_error_json(
                    StatusCode::BAD_REQUEST,
                    "invalid_redirect_uri",
                    &msg,
                ))
            }
        }
    }

    let client_name = body
        .get("client_name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(120).collect::<String>())
        .unwrap_or_else(|| "MCP OAuth Client".to_string());

    let auth_method = body
        .get("token_endpoint_auth_method")
        .and_then(Value::as_str)
        .unwrap_or("none");
    if !matches!(auth_method, "none" | "client_secret_post" | "client_secret_basic") {
        return mark_authed(oauth_error_json(
            StatusCode::BAD_REQUEST,
            "invalid_client_metadata",
            "不支持的 token_endpoint_auth_method",
        ));
    }

    let now = unix_now();
    let client_id = format!("sp_dcr_{}", random_urlsafe(20));
    let plain_secret = if auth_method == "none" {
        None
    } else {
        Some(random_hex(24))
    };

    let record = DynamicOAuthClient {
        client_id: client_id.clone(),
        client_secret_hash: plain_secret.as_deref().map(|s| sha256_hex(s.as_bytes())),
        client_name: client_name.clone(),
        redirect_uris: redirect_uris.clone(),
        token_endpoint_auth_method: auth_method.to_string(),
        created_at: now,
        last_used_at: now,
    };

    {
        let _guard = st.mcp_oauth.store_lock.lock().await;
        let mut store = match load_store_unlocked() {
            Ok(s) => s,
            Err(e) => {
                return mark_authed(oauth_error_json(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "server_error",
                    &e,
                ))
            }
        };
        if store.clients.len() >= MAX_DCR_CLIENTS {
            store.clients.sort_by_key(|c| c.last_used_at);
            let remove_n = store.clients.len() + 1 - MAX_DCR_CLIENTS;
            let dropped: Vec<String> = store
                .clients
                .drain(0..remove_n)
                .map(|c| c.client_id)
                .collect();
            store.tokens.retain(|t| !dropped.contains(&t.client_id));
        }
        store.clients.push(record);
        if let Err(e) = save_store_unlocked(&store) {
            return mark_authed(oauth_error_json(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                &e,
            ));
        }
    }

    let mut out = json!({
        "client_id": client_id,
        "client_id_issued_at": now,
        "client_name": client_name,
        "redirect_uris": redirect_uris,
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": auth_method
    });
    if let Some(sec) = plain_secret {
        out["client_secret"] = json!(sec);
        out["client_secret_expires_at"] = json!(0);
    }
    let mut resp = (StatusCode::CREATED, Json(out)).into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    mark_authed(with_cors(resp, "POST, OPTIONS"))
}

// ---------- Authorization Endpoint (GET consent + POST approve/deny) ----------

async fn check_admin_caller(st: &App, headers: &HeaderMap) -> Option<String> {
    if st.auth.is_embedded() {
        if st.auth.check_embedded_secret(headers) {
            let user = headers
                .get("x-omnipulse-admin-user")
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("admin")
                .to_string();
            return Some(user);
        }
        return None;
    }
    match web_auth::inspect_caller(st, headers).await {
        CallerAuth::LocalApp => Some("local-admin".into()),
        CallerAuth::LocalDevBootstrap => Some("local-dev".into()),
        CallerAuth::RemoteSession(u) => Some(u),
        CallerAuth::RemoteDisabled | CallerAuth::Unauthenticated => None,
    }
}

fn render_standalone_login_html() -> Response {
    let html = r#"<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>ShellPilot 管理员登录 — OAuth 授权</title>
<style>
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:20px;background:#0a0b0d;color:#e6e8ec;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}
.card{width:100%;max-width:420px;background:#13161b;border:1px solid rgba(255,255,255,.1);border-radius:14px;padding:24px;box-shadow:0 18px 48px rgba(0,0,0,.45)}
h1{margin:0 0 6px;font-size:18px;color:#fff}
.sub{margin:0 0 18px;font-size:13px;color:#9aa3b2;line-height:1.5}
label{display:block;margin:0 0 12px;font-size:12.5px;color:#b4bac4}
input{width:100%;margin-top:6px;padding:10px 12px;border-radius:8px;border:1px solid rgba(255,255,255,.14);background:#0c0e12;color:#fff;font-size:14px}
button{width:100%;margin-top:8px;padding:11px 14px;border:none;border-radius:8px;background:#e2a85c;color:#111;font-weight:700;font-size:14px;cursor:pointer}
.err{margin:10px 0 0;font-size:12.5px;color:#f07178;min-height:18px}
.hidden{display:none}
</style>
</head>
<body>
<div class="card">
  <h1>管理员登录以继续 MCP 授权</h1>
  <p class="sub">请先验证 ShellPilot 管理员身份，登录完成后将自动回到 OAuth 授权确认页。</p>
  <form id="f">
    <label>管理员账号<input id="u" autocomplete="username" required></label>
    <label>密码<input id="p" type="password" autocomplete="current-password" required></label>
    <label id="totpWrap" class="hidden">两步验证码 (2FA)<input id="t" inputmode="numeric" autocomplete="one-time-code"></label>
    <button type="submit">登录并继续</button>
    <div id="err" class="err"></div>
  </form>
</div>
<script>
const f=document.getElementById('f'),err=document.getElementById('err'),tw=document.getElementById('totpWrap');
f.addEventListener('submit',async e=>{
  e.preventDefault(); err.textContent='';
  const body={username:document.getElementById('u').value.trim(),password:document.getElementById('p').value};
  const code=document.getElementById('t').value.trim();
  if(code) body.totpCode=code;
  try{
    const r=await fetch('/api/auth/login',{method:'POST',headers:{'Content-Type':'application/json'},credentials:'same-origin',body:JSON.stringify(body)});
    const d=await r.json().catch(()=>({}));
    if(!r.ok){
      if(d.totpRequired){tw.classList.remove('hidden');document.getElementById('t').focus();}
      err.textContent=d.error||'登录失败';
      return;
    }
    window.location.reload();
  }catch(ex){err.textContent='网络异常，请重试';}
});
</script>
</body>
</html>"#;
    let mut resp = (StatusCode::OK, Html(html)).into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

fn render_error_html(status: StatusCode, title: &str, detail: &str) -> Response {
    let html = format!(
        r#"<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{t}</title>
<style>body{{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:20px;background:#0a0b0d;color:#e6e8ec;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}}
.box{{max-width:460px;width:100%;background:#13161b;border:1px solid rgba(255,255,255,.1);border-radius:14px;padding:24px}}
h1{{margin:0 0 10px;font-size:18px;color:#f07178}}p{{margin:0;font-size:13.5px;color:#b4bac4;line-height:1.6}}</style>
</head><body><div class="box"><h1>{t}</h1><p>{d}</p></div></body></html>"#,
        t = html_escape(title),
        d = html_escape(detail)
    );
    let mut resp = (status, Html(html)).into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

pub async fn authorize_get(
    State(st): State<App>,
    Path(prefix): Path<String>,
    Query(query): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    let cfg = match mcp_http::get_auth(&st).await {
        Ok(c) => c,
        Err(e) => return render_error_html(StatusCode::SERVICE_UNAVAILABLE, "服务暂不可用", &e),
    };
    let origin = match verify_prefix_and_host(&cfg, &prefix, &headers) {
        Ok(o) => o,
        Err(r) => return r,
    };

    // Admin authentication check first (embedded: OmniPulse secret + admin header; standalone: ShellPilot session)
    let Some(admin_user) = check_admin_caller(&st, &headers).await else {
        if st.auth.is_embedded() {
            return render_error_html(
                StatusCode::UNAUTHORIZED,
                "需要管理员登录",
                "请先登录 OmniPulse 控制台后再完成 MCP OAuth 授权。",
            );
        }
        return mark_authed(render_standalone_login_html());
    };

    let response_type = query.get("response_type").map(String::as_str).unwrap_or("");
    let client_id = query.get("client_id").map(String::as_str).unwrap_or("").trim();
    let raw_redirect = query.get("redirect_uri").map(String::as_str).unwrap_or("").trim();
    let code_challenge = query
        .get("code_challenge")
        .map(String::as_str)
        .unwrap_or("")
        .trim();
    let code_challenge_method = query
        .get("code_challenge_method")
        .map(String::as_str)
        .unwrap_or("")
        .trim();
    let state = query.get("state").cloned().filter(|s| !s.is_empty());
    let scope = query
        .get("scope")
        .map(|s| s.trim().chars().take(256).collect::<String>())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_SCOPE.to_string());
    let mount = st.auth.mcp_mount();
    let default_resource = format!("{origin}{mount}/{}/mcp", cfg.path_prefix);
    let resource = query
        .get("resource")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| default_resource.clone());

    if client_id.is_empty() {
        return mark_authed(render_error_html(
            StatusCode::BAD_REQUEST,
            "授权请求无效",
            "缺少 client_id 参数。",
        ));
    }

    let redirect_uri = match validate_redirect_uri(raw_redirect) {
        Ok(u) => u,
        Err(msg) => {
            return mark_authed(render_error_html(
                StatusCode::BAD_REQUEST,
                "回调地址无效",
                &msg,
            ))
        }
    };

    // Look up client (static pre-registered OR dynamically registered)
    let (client_name, is_static) = {
        let _guard = st.mcp_oauth.store_lock.lock().await;
        let store = match load_store_unlocked() {
            Ok(s) => s,
            Err(e) => {
                return mark_authed(render_error_html(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "读取配置失败",
                    &e,
                ))
            }
        };
        if constant_time_eq(client_id.as_bytes(), store.static_client.client_id.as_bytes()) {
            ("预注册 OAuth 客户端".to_string(), true)
        } else if let Some(dcr) = store.clients.iter().find(|c| c.client_id == client_id) {
            if !dcr.redirect_uris.iter().any(|u| u == &redirect_uri) {
                return mark_authed(render_error_html(
                    StatusCode::BAD_REQUEST,
                    "回调地址未注册",
                    "请求中的 redirect_uri 与客户端注册列表不一致，已拒绝授权。",
                ));
            }
            (dcr.client_name.clone(), false)
        } else {
            return mark_authed(render_error_html(
                StatusCode::BAD_REQUEST,
                "未知 OAuth 客户端",
                "未找到对应的 client_id，请重新从 AI 客户端发起连接或核对预注册 Client ID。",
            ));
        }
    };

    // From here on, redirect_uri is validated & matched -> protocol errors redirect back per RFC 6749
    let redirect_err = |code: &str, desc: &str| {
        let mut params = vec![("error", code), ("error_description", desc)];
        if let Some(ref st_val) = state {
            params.push(("state", st_val.as_str()));
        }
        mark_authed(redirect_302(&append_query_params(&redirect_uri, &params)))
    };

    if response_type != "code" {
        return redirect_err("unsupported_response_type", "Only response_type=code is supported");
    }
    if code_challenge.len() < 43 || code_challenge.len() > 128 || code_challenge_method != "S256" {
        return redirect_err("invalid_request", "PKCE S256 code_challenge is required");
    }
    if !resource
        .to_ascii_lowercase()
        .starts_with(&origin.to_ascii_lowercase())
    {
        return redirect_err("invalid_target", "Requested resource does not match this server");
    }

    let request_id = random_urlsafe(32);
    let redirect_origin = extract_origin(&redirect_uri);

    {
        let mut pending = st.mcp_oauth.pending_auths.lock().await;
        pending.retain(|_, v| v.created_at.elapsed() < PENDING_AUTH_TTL);
        if pending.len() >= MAX_PENDING_AUTHS {
            if let Some(oldest) = pending
                .iter()
                .min_by_key(|(_, v)| v.created_at)
                .map(|(k, _)| k.clone())
            {
                pending.remove(&oldest);
            }
        }
        pending.insert(
            request_id.clone(),
            PendingAuth {
                client_id: client_id.to_string(),
                client_name: client_name.clone(),
                is_static,
                redirect_uri: redirect_uri.clone(),
                redirect_origin: redirect_origin.clone(),
                code_challenge: code_challenge.to_string(),
                state,
                scope: scope.clone(),
                resource: resource.clone(),
                path_prefix: cfg.path_prefix.clone(),
                admin_user: admin_user.clone(),
                created_at: Instant::now(),
            },
        );
    }

    let settings = crate::get_settings();
    let mode_label = if settings["mcpReadOnly"].as_bool().unwrap_or(true) {
        "只读查询"
    } else {
        match settings["mcpApprovalMode"].as_str().unwrap_or("ask") {
            "auto" => "自动执行（高风险仍拦截）",
            "full" => "完全托管",
            "ai" => "AI 审批",
            _ => "主窗口人工审批",
        }
    };
    let host_count = crate::mcp::context(st.clone())
        .map(|c| c.scope.len())
        .unwrap_or(0);
    let post_action = format!("{mount}/{}/oauth/authorize", cfg.path_prefix);

    let html = format!(
        r#"<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>授权 MCP 访问 — ShellPilot</title>
<style>
*{{box-sizing:border-box}}
body{{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:20px;background:#0a0b0d;color:#e6e8ec;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}}
.card{{width:100%;max-width:480px;background:#13161b;border:1px solid rgba(255,255,255,.1);border-radius:14px;padding:24px;box-shadow:0 18px 48px rgba(0,0,0,.45)}}
.badge{{display:inline-block;padding:3px 9px;border-radius:999px;font-size:11.5px;background:rgba(226,168,92,.14);color:#e2a85c;margin-bottom:10px}}
h1{{margin:0 0 8px;font-size:19px;color:#fff}}
.sub{{margin:0 0 18px;font-size:13px;color:#9aa3b2;line-height:1.6}}
.info{{background:#0c0e12;border:1px solid rgba(255,255,255,.08);border-radius:10px;padding:12px 14px;margin-bottom:16px;font-size:12.5px}}
.row{{display:flex;justify-content:space-between;gap:12px;padding:6px 0;border-bottom:1px solid rgba(255,255,255,.05)}}
.row:last-child{{border-bottom:none}}
.k{{color:#8c95a6;flex-shrink:0}}
.v{{color:#eef1f6;text-align:right;word-break:break-all;font-family:ui-monospace,SFMono-Regular,Consolas,monospace}}
.v.accent{{color:#e2a85c}}
.warn{{background:rgba(226,168,92,.08);border:1px solid rgba(226,168,92,.25);border-radius:8px;padding:10px 12px;font-size:12px;color:#d9c2a3;line-height:1.55;margin-bottom:18px}}
.actions{{display:flex;gap:10px}}
button{{flex:1;padding:11px 14px;border-radius:8px;font-size:14px;font-weight:700;cursor:pointer;border:1px solid transparent}}
.allow{{background:#e2a85c;color:#111}}
.deny{{background:transparent;color:#c9d0dc;border-color:rgba(255,255,255,.18)}}
.allow:hover{{filter:brightness(1.06)}}
.deny:hover{{background:rgba(255,255,255,.05)}}
</style>
</head>
<body>
<div class="card">
  <span class="badge">OAuth 2.1 · PKCE S256</span>
  <h1>允许外部 AI 连接 ShellPilot MCP？</h1>
  <p class="sub">当前已验证管理员身份（<strong>{admin}</strong>）。请核对下方客户端与回调地址后再决定是否授权。</p>
  <div class="info">
    <div class="row"><span class="k">客户端名称</span><span class="v">{cname}</span></div>
    <div class="row"><span class="k">Client ID</span><span class="v">{cid}</span></div>
    <div class="row"><span class="k">回调来源</span><span class="v accent">{rorigin}</span></div>
    <div class="row"><span class="k">回调地址</span><span class="v">{ruri}</span></div>
    <div class="row"><span class="k">权限范围</span><span class="v">{scope}</span></div>
    <div class="row"><span class="k">当前执行模式</span><span class="v">{mode} · {hosts} 台已授权主机</span></div>
  </div>
  <div class="warn">授权后该应用可通过 MCP 调用已勾选主机的工具，并始终受 ShellPilot 执行模式与命令黑名单约束。你随时可以在「外部 Agent 联动」设置中一键吊销该授权。</div>
  <form method="POST" action="{action}">
    <input type="hidden" name="request_id" value="{rid}">
    <div class="actions">
      <button type="submit" name="decision" value="deny" class="deny">拒绝</button>
      <button type="submit" name="decision" value="approve" class="allow">允许授权</button>
    </div>
  </form>
</div>
</body>
</html>"#,
        admin = html_escape(&admin_user),
        cname = html_escape(&client_name),
        cid = html_escape(client_id),
        rorigin = html_escape(&redirect_origin),
        ruri = html_escape(&redirect_uri),
        scope = html_escape(&scope),
        mode = html_escape(mode_label),
        hosts = host_count,
        action = html_escape(&post_action),
        rid = html_escape(&request_id),
    );
    let mut resp = (StatusCode::OK, Html(html)).into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    mark_authed(resp)
}

pub async fn authorize_post(
    State(st): State<App>,
    Path(prefix): Path<String>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Response {
    let cfg = match mcp_http::get_auth(&st).await {
        Ok(c) => c,
        Err(e) => return render_error_html(StatusCode::SERVICE_UNAVAILABLE, "服务暂不可用", &e),
    };
    if let Err(r) = verify_prefix_and_host(&cfg, &prefix, &headers) {
        return r;
    }
    let Some(admin_user) = check_admin_caller(&st, &headers).await else {
        return render_error_html(
            StatusCode::UNAUTHORIZED,
            "未验证管理员身份",
            "登录态已失效，请重新发起 OAuth 授权。",
        );
    };

    let form = parse_form_urlencoded(&bytes);
    let request_id = form.get("request_id").map(String::as_str).unwrap_or("");
    let decision = form.get("decision").map(String::as_str).unwrap_or("deny");

    let pending = {
        let mut map = st.mcp_oauth.pending_auths.lock().await;
        map.retain(|_, v| v.created_at.elapsed() < PENDING_AUTH_TTL);
        map.remove(request_id)
    };
    let Some(req) = pending else {
        return mark_authed(render_error_html(
            StatusCode::BAD_REQUEST,
            "授权请求已过期或已处理",
            "请返回 AI 客户端重新点击连接发起授权。",
        ));
    };
    if !constant_time_eq(req.path_prefix.as_bytes(), cfg.path_prefix.as_bytes())
        || req.admin_user != admin_user
    {
        return mark_authed(render_error_html(
            StatusCode::BAD_REQUEST,
            "授权上下文不一致",
            "请重新发起 OAuth 授权。",
        ));
    }

    if decision != "approve" {
        let mut params = vec![
            ("error", "access_denied"),
            ("error_description", "Administrator denied MCP access"),
        ];
        if let Some(ref st_val) = req.state {
            params.push(("state", st_val.as_str()));
        }
        return mark_authed(redirect_302(&append_query_params(&req.redirect_uri, &params)));
    }

    let code = format!("spoc_{}", random_urlsafe(32));
    {
        let mut codes = st.mcp_oauth.auth_codes.lock().await;
        codes.retain(|_, v| v.created_at.elapsed() < AUTH_CODE_TTL);
        if codes.len() >= MAX_AUTH_CODES {
            if let Some(oldest) = codes
                .iter()
                .min_by_key(|(_, v)| v.created_at)
                .map(|(k, _)| k.clone())
            {
                codes.remove(&oldest);
            }
        }
        codes.insert(
            code.clone(),
            AuthCodeEntry {
                client_id: req.client_id,
                client_name: req.client_name,
                is_static: req.is_static,
                redirect_uri: req.redirect_uri.clone(),
                redirect_origin: req.redirect_origin,
                code_challenge: req.code_challenge,
                scope: req.scope,
                resource: req.resource,
                path_prefix: req.path_prefix,
                admin_user: req.admin_user,
                created_at: Instant::now(),
            },
        );
    }

    let mut params = vec![("code", code.as_str())];
    if let Some(ref st_val) = req.state {
        params.push(("state", st_val.as_str()));
    }
    mark_authed(redirect_302(&append_query_params(&req.redirect_uri, &params)))
}

// ---------- Token Endpoint (authorization_code + refresh_token) ----------

fn parse_token_params(headers: &HeaderMap, bytes: &[u8]) -> HashMap<String, String> {
    let is_json = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.to_ascii_lowercase().starts_with("application/json"));
    if is_json {
        if let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(bytes) {
            return map
                .into_iter()
                .filter_map(|(k, v)| v.as_str().map(|s| (k, s.to_string())))
                .collect();
        }
    }
    parse_form_urlencoded(bytes)
}

fn verify_client_credentials(
    store: &OAuthStore,
    client_id: &str,
    client_secret: Option<&str>,
    pkce_verified: bool,
) -> Result<(String, bool), &'static str> {
    if constant_time_eq(client_id.as_bytes(), store.static_client.client_id.as_bytes()) {
        if let Some(sec) = client_secret.filter(|s| !s.is_empty()) {
            if !constant_time_eq(sec.as_bytes(), store.static_client.client_secret.as_bytes()) {
                return Err("invalid_client");
            }
            return Ok(("预注册 OAuth 客户端".into(), true));
        }
        // Static client allows PKCE-only public exchange if client_secret was not configured on client side
        if pkce_verified {
            return Ok(("预注册 OAuth 客户端".into(), true));
        }
        return Err("invalid_client");
    }

    let Some(dcr) = store.clients.iter().find(|c| c.client_id == client_id) else {
        return Err("invalid_client");
    };
    if dcr.token_endpoint_auth_method == "none" {
        return Ok((dcr.client_name.clone(), false));
    }
    let Some(expected_hash) = dcr.client_secret_hash.as_deref() else {
        return Err("invalid_client");
    };
    let Some(provided) = client_secret.filter(|s| !s.is_empty()) else {
        return Err("invalid_client");
    };
    let provided_hash = sha256_hex(provided.as_bytes());
    if !constant_time_eq(provided_hash.as_bytes(), expected_hash.as_bytes()) {
        return Err("invalid_client");
    }
    Ok((dcr.client_name.clone(), false))
}

pub async fn token_exchange(
    State(st): State<App>,
    Path(prefix): Path<String>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Response {
    let cfg = match mcp_http::get_auth(&st).await {
        Ok(c) => c,
        Err(e) => return oauth_error_json(StatusCode::SERVICE_UNAVAILABLE, "server_error", &e),
    };
    if let Err(r) = verify_prefix_and_host(&cfg, &prefix, &headers) {
        return r;
    }

    let params = parse_token_params(&headers, &bytes);
    let basic = extract_basic_auth(&headers);
    let client_id = basic
        .as_ref()
        .map(|(id, _)| id.clone())
        .or_else(|| params.get("client_id").cloned())
        .unwrap_or_default();
    let client_secret = basic
        .as_ref()
        .map(|(_, s)| s.clone())
        .or_else(|| params.get("client_secret").cloned());

    let grant_type = params.get("grant_type").map(String::as_str).unwrap_or("");

    match grant_type {
        "authorization_code" => {
            let code = params.get("code").map(String::as_str).unwrap_or("");
            let redirect_uri = params.get("redirect_uri").map(String::as_str).unwrap_or("");
            let code_verifier = params.get("code_verifier").map(String::as_str).unwrap_or("");
            if code.is_empty() || redirect_uri.is_empty() || code_verifier.is_empty() {
                return mark_authed(oauth_error_json(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "缺少 code、redirect_uri 或 code_verifier",
                ));
            }

            let entry = {
                let mut codes = st.mcp_oauth.auth_codes.lock().await;
                codes.retain(|_, v| v.created_at.elapsed() < AUTH_CODE_TTL);
                codes.remove(code)
            };
            let Some(entry) = entry else {
                return mark_authed(oauth_error_json(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "授权码无效、已使用或已过期",
                ));
            };

            let effective_client_id = if client_id.is_empty() {
                entry.client_id.clone()
            } else {
                client_id
            };
            if effective_client_id != entry.client_id
                || redirect_uri != entry.redirect_uri
                || !constant_time_eq(entry.path_prefix.as_bytes(), cfg.path_prefix.as_bytes())
            {
                return mark_authed(oauth_error_json(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "授权码绑定参数不匹配",
                ));
            }
            if !verify_pkce_s256(code_verifier, &entry.code_challenge) {
                return mark_authed(oauth_error_json(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "PKCE code_verifier 校验失败",
                ));
            }

            let now = unix_now();
            let access_token = format!("spoa_{}", random_hex(32));
            let refresh_token = format!("spor_{}", random_hex(32));

            let _guard = st.mcp_oauth.store_lock.lock().await;
            let mut store = match load_store_unlocked() {
                Ok(s) => s,
                Err(e) => {
                    return mark_authed(oauth_error_json(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "server_error",
                        &e,
                    ))
                }
            };
            if let Err(code_err) = verify_client_credentials(
                &store,
                &effective_client_id,
                client_secret.as_deref(),
                true,
            ) {
                return mark_authed(oauth_error_json(
                    StatusCode::UNAUTHORIZED,
                    code_err,
                    "客户端凭据验证失败",
                ));
            }
            if !entry.is_static {
                if let Some(c) = store
                    .clients
                    .iter_mut()
                    .find(|c| c.client_id == effective_client_id)
                {
                    c.last_used_at = now;
                }
            }

            if store.tokens.len() >= MAX_OAUTH_TOKENS {
                store.tokens.sort_by_key(|t| t.last_used_at);
                let remove_n = store.tokens.len() + 1 - MAX_OAUTH_TOKENS;
                store.tokens.drain(0..remove_n);
            }

            store.tokens.push(OAuthTokenRecord {
                id: format!("tok_{}", random_urlsafe(12)),
                client_id: entry.client_id,
                client_name: entry.client_name,
                path_prefix: cfg.path_prefix.clone(),
                resource: entry.resource,
                scope: entry.scope.clone(),
                admin_user: entry.admin_user,
                access_token_hash: sha256_hex(access_token.as_bytes()),
                access_expires_at: now + ACCESS_TOKEN_TTL_SECS,
                refresh_token_hash: sha256_hex(refresh_token.as_bytes()),
                refresh_expires_at: now + REFRESH_TOKEN_TTL_SECS,
                created_at: now,
                last_used_at: now,
                redirect_origin: entry.redirect_origin,
            });

            if let Err(e) = save_store_unlocked(&store) {
                return mark_authed(oauth_error_json(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "server_error",
                    &e,
                ));
            }

            let mut resp = Json(json!({
                "access_token": access_token,
                "token_type": "Bearer",
                "expires_in": ACCESS_TOKEN_TTL_SECS,
                "refresh_token": refresh_token,
                "scope": entry.scope
            }))
            .into_response();
            resp.headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            resp.headers_mut()
                .insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
            mark_authed(with_cors(resp, "POST, OPTIONS"))
        }
        "refresh_token" => {
            let provided_refresh = params.get("refresh_token").map(String::as_str).unwrap_or("");
            if !provided_refresh.starts_with("spor_") || provided_refresh.len() < 32 {
                return mark_authed(oauth_error_json(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "无效的 refresh_token",
                ));
            }
            let refresh_hash = sha256_hex(provided_refresh.as_bytes());
            let now = unix_now();
            let _guard = st.mcp_oauth.store_lock.lock().await;
            let mut store = match load_store_unlocked() {
                Ok(s) => s,
                Err(e) => {
                    return mark_authed(oauth_error_json(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "server_error",
                        &e,
                    ))
                }
            };

            let Some(pos) = store.tokens.iter().position(|t| {
                constant_time_eq(t.refresh_token_hash.as_bytes(), refresh_hash.as_bytes())
            }) else {
                return mark_authed(oauth_error_json(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "refresh_token 不存在或已吊销",
                ));
            };

            let rec_client_id = store.tokens[pos].client_id.clone();
            let rec_prefix = store.tokens[pos].path_prefix.clone();
            let rec_exp = store.tokens[pos].refresh_expires_at;
            if rec_exp <= now || !constant_time_eq(rec_prefix.as_bytes(), cfg.path_prefix.as_bytes()) {
                store.tokens.remove(pos);
                let _ = save_store_unlocked(&store);
                return mark_authed(oauth_error_json(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "refresh_token 已过期或失效",
                ));
            }
            if !client_id.is_empty() && client_id != rec_client_id {
                return mark_authed(oauth_error_json(
                    StatusCode::UNAUTHORIZED,
                    "invalid_client",
                    "client_id 与令牌不匹配",
                ));
            }
            // Verify confidential client secret if applicable (allow PKCE-issued public/static refresh)
            if let Err(code_err) = verify_client_credentials(
                &store,
                &rec_client_id,
                client_secret.as_deref(),
                true,
            ) {
                return mark_authed(oauth_error_json(
                    StatusCode::UNAUTHORIZED,
                    code_err,
                    "客户端凭据验证失败",
                ));
            }

            let new_access = format!("spoa_{}", random_hex(32));
            let new_refresh = format!("spor_{}", random_hex(32));
            let scope = store.tokens[pos].scope.clone();
            store.tokens[pos].access_token_hash = sha256_hex(new_access.as_bytes());
            store.tokens[pos].access_expires_at = now + ACCESS_TOKEN_TTL_SECS;
            store.tokens[pos].refresh_token_hash = sha256_hex(new_refresh.as_bytes());
            store.tokens[pos].refresh_expires_at = now + REFRESH_TOKEN_TTL_SECS;
            store.tokens[pos].last_used_at = now;

            if let Err(e) = save_store_unlocked(&store) {
                return mark_authed(oauth_error_json(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "server_error",
                    &e,
                ));
            }

            let mut resp = Json(json!({
                "access_token": new_access,
                "token_type": "Bearer",
                "expires_in": ACCESS_TOKEN_TTL_SECS,
                "refresh_token": new_refresh,
                "scope": scope
            }))
            .into_response();
            resp.headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            resp.headers_mut()
                .insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
            mark_authed(with_cors(resp, "POST, OPTIONS"))
        }
        _ => mark_authed(oauth_error_json(
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
            "仅支持 authorization_code 与 refresh_token",
        )),
    }
}

pub async fn revoke_token(
    State(st): State<App>,
    Path(prefix): Path<String>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Response {
    let cfg = match mcp_http::get_auth(&st).await {
        Ok(c) => c,
        Err(e) => return oauth_error_json(StatusCode::SERVICE_UNAVAILABLE, "server_error", &e),
    };
    if let Err(r) = verify_prefix_and_host(&cfg, &prefix, &headers) {
        return r;
    }
    let params = parse_token_params(&headers, &bytes);
    if let Some(tok) = params.get("token").filter(|s| !s.is_empty()) {
        let h = sha256_hex(tok.as_bytes());
        let _guard = st.mcp_oauth.store_lock.lock().await;
        if let Ok(mut store) = load_store_unlocked() {
            let before = store.tokens.len();
            store.tokens.retain(|t| {
                !constant_time_eq(t.access_token_hash.as_bytes(), h.as_bytes())
                    && !constant_time_eq(t.refresh_token_hash.as_bytes(), h.as_bytes())
            });
            if store.tokens.len() != before {
                let _ = save_store_unlocked(&store);
            }
        }
    }
    mark_authed(with_cors(StatusCode::OK.into_response(), "POST, OPTIONS"))
}

// ---------- Management APIs (Authenticated Admin Only) ----------

pub async fn admin_status(st: &App) -> Result<Value, String> {
    let cfg = mcp_http::get_auth(st).await?;
    let _guard = st.mcp_oauth.store_lock.lock().await;
    let store = load_store_unlocked()?;
    let now = unix_now();
    let grants: Vec<Value> = store
        .tokens
        .iter()
        .filter(|t| t.refresh_expires_at > now && t.path_prefix == cfg.path_prefix)
        .map(|t| {
            json!({
                "id": t.id,
                "clientId": t.client_id,
                "clientName": t.client_name,
                "redirectOrigin": t.redirect_origin,
                "scope": t.scope,
                "adminUser": t.admin_user,
                "createdAt": t.created_at,
                "lastUsedAt": t.last_used_at,
                "accessExpiresAt": t.access_expires_at,
                "refreshExpiresAt": t.refresh_expires_at
            })
        })
        .collect();
    let clients: Vec<Value> = store
        .clients
        .iter()
        .map(|c| {
            json!({
                "clientId": c.client_id,
                "clientName": c.client_name,
                "redirectUris": c.redirect_uris,
                "authMethod": c.token_endpoint_auth_method,
                "createdAt": c.created_at,
                "lastUsedAt": c.last_used_at
            })
        })
        .collect();
    Ok(json!({
        "enabled": true,
        "staticClient": {
            "clientId": store.static_client.client_id,
            "clientSecret": store.static_client.client_secret,
            "createdAt": store.static_client.created_at
        },
        "grants": grants,
        "clients": clients
    }))
}

pub async fn admin_rotate_static_client(st: &App) -> Result<Value, String> {
    let _guard = st.mcp_oauth.store_lock.lock().await;
    let mut store = load_store_unlocked()?;
    let old_id = store.static_client.client_id.clone();
    store.static_client = new_static_client();
    store.tokens.retain(|t| t.client_id != old_id);
    save_store_unlocked(&store)?;
    Ok(json!({
        "ok": true,
        "staticClient": {
            "clientId": store.static_client.client_id,
            "clientSecret": store.static_client.client_secret,
            "createdAt": store.static_client.created_at
        }
    }))
}

pub async fn admin_revoke_grant(st: &App, id: &str) -> Result<Value, String> {
    let _guard = st.mcp_oauth.store_lock.lock().await;
    let mut store = load_store_unlocked()?;
    let before = store.tokens.len();
    store.tokens.retain(|t| t.id != id && t.client_id != id);
    let removed_clients = store.clients.len();
    store.clients.retain(|c| c.client_id != id);
    let changed = store.tokens.len() != before || store.clients.len() != removed_clients;
    if changed {
        save_store_unlocked(&store)?;
    }
    Ok(json!({ "ok": true, "removed": changed }))
}

pub async fn admin_revoke_all(st: &App) -> Result<Value, String> {
    clear_all_grants(st, false).await;
    Ok(json!({ "ok": true }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_s256_verification_matches_rfc7636_vector() {
        // RFC 7636 Appendix B test vector
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        assert!(verify_pkce_s256(verifier, challenge));
        assert!(!verify_pkce_s256("wrong_verifier_of_sufficient_length_1234567890", challenge));
        assert!(!verify_pkce_s256("short", challenge));
    }

    #[test]
    fn redirect_uri_validation_blocks_unsafe_schemes() {
        assert!(validate_redirect_uri("https://gemini.google.com/oauth/callback").is_ok());
        assert!(validate_redirect_uri("https://vertexaisearch.cloud.google.com/oauth-redirect").is_ok());
        assert!(validate_redirect_uri("http://127.0.0.1:8080/callback").is_ok());
        assert!(validate_redirect_uri("http://localhost:3000/cb").is_ok());
        assert!(validate_redirect_uri("http://evil.example.com/cb").is_err());
        assert!(validate_redirect_uri("javascript:alert(1)").is_err());
        assert!(validate_redirect_uri("https://gemini.google.com/cb#frag").is_err());
    }

    #[tokio::test]
    async fn full_oauth_dcr_pkce_exchange_and_refresh_flow() {
        let _lock = crate::store::TEST_STORE_LOCK.lock().await;
        let dir = crate::store::ensure_test_data_dir();
        let _ = std::fs::remove_file(dir.join(MCP_OAUTH_FILE));
        crate::save_settings(&json!({ "mcpEnabled": true, "mcpReadOnly": true }));
        let st = crate::AppState::new();
        let cfg = mcp_http::set_allowed_domains(&st, vec!["https://vps.example.com".into()])
            .await
            .unwrap();

        let mut hdrs = HeaderMap::new();
        hdrs.insert(header::HOST, HeaderValue::from_static("vps.example.com"));

        // 1. Metadata discovery
        let prm = protected_resource_metadata(
            State(st.clone()),
            Path(cfg.path_prefix.clone()),
            hdrs.clone(),
        )
        .await;
        assert_eq!(prm.status(), StatusCode::OK);
        let prm_body = axum::body::to_bytes(prm.into_body(), 64 * 1024).await.unwrap();
        let prm_json: Value = serde_json::from_slice(&prm_body).unwrap();
        assert_eq!(
            prm_json["resource"],
            format!("https://vps.example.com/{}/mcp", cfg.path_prefix)
        );
        assert_eq!(
            prm_json["authorization_servers"][0],
            format!("https://vps.example.com/{}/oauth", cfg.path_prefix)
        );

        // Wrong prefix -> 404
        let bad_prm = protected_resource_metadata(
            State(st.clone()),
            Path("wrong-prefix-1234567890123456789012".into()),
            hdrs.clone(),
        )
        .await;
        assert_eq!(bad_prm.status(), StatusCode::NOT_FOUND);

        // 2. Dynamic Client Registration
        let reg_body = serde_json::to_vec(&json!({
            "client_name": "Gemini Web",
            "redirect_uris": ["https://oauth-redirect.googleusercontent.com/r/gemini"],
            "token_endpoint_auth_method": "none"
        }))
        .unwrap();
        let reg = register_client(
            State(st.clone()),
            Path(cfg.path_prefix.clone()),
            hdrs.clone(),
            Bytes::from(reg_body),
        )
        .await;
        assert_eq!(reg.status(), StatusCode::CREATED);
        let reg_json: Value = serde_json::from_slice(
            &axum::body::to_bytes(reg.into_body(), 64 * 1024).await.unwrap(),
        )
        .unwrap();
        let client_id = reg_json["client_id"].as_str().unwrap().to_string();

        // 3. Authorize GET (loopback dev admin) + POST approve
        let mut local_hdrs = HeaderMap::new();
        local_hdrs.insert(header::HOST, HeaderValue::from_static("127.0.0.1:3737"));
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        let mut q = HashMap::new();
        q.insert("response_type".into(), "code".into());
        q.insert("client_id".into(), client_id.clone());
        q.insert(
            "redirect_uri".into(),
            "https://oauth-redirect.googleusercontent.com/r/gemini".into(),
        );
        q.insert("code_challenge".into(), challenge.into());
        q.insert("code_challenge_method".into(), "S256".into());
        q.insert("state".into(), "xyz123".into());
        let get_resp = authorize_get(
            State(st.clone()),
            Path(cfg.path_prefix.clone()),
            Query(q),
            local_hdrs.clone(),
        )
        .await;
        assert_eq!(get_resp.status(), StatusCode::OK);
        let html = String::from_utf8(
            axum::body::to_bytes(get_resp.into_body(), 128 * 1024)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        let marker = "name=\"request_id\" value=\"";
        let start = html.find(marker).unwrap() + marker.len();
        let end = html[start..].find('"').unwrap() + start;
        let request_id = &html[start..end];

        let post_body = format!("request_id={request_id}&decision=approve");
        let post_resp = authorize_post(
            State(st.clone()),
            Path(cfg.path_prefix.clone()),
            local_hdrs.clone(),
            Bytes::from(post_body),
        )
        .await;
        assert_eq!(post_resp.status(), StatusCode::FOUND);
        let loc = post_resp
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(loc.starts_with("https://oauth-redirect.googleusercontent.com/r/gemini?"));
        let parsed = reqwest::Url::parse(loc).unwrap();
        let code = parsed
            .query_pairs()
            .find(|(k, _)| k == "code")
            .unwrap()
            .1
            .to_string();
        assert_eq!(
            parsed.query_pairs().find(|(k, _)| k == "state").unwrap().1,
            "xyz123"
        );

        // 4. Token exchange with PKCE
        let token_form = format!(
            "grant_type=authorization_code&code={code}&redirect_uri=https%3A%2F%2Foauth-redirect.googleusercontent.com%2Fr%2Fgemini&client_id={client_id}&code_verifier={verifier}"
        );
        let tok_resp = token_exchange(
            State(st.clone()),
            Path(cfg.path_prefix.clone()),
            hdrs.clone(),
            Bytes::from(token_form),
        )
        .await;
        assert_eq!(tok_resp.status(), StatusCode::OK);
        let tok_json: Value = serde_json::from_slice(
            &axum::body::to_bytes(tok_resp.into_body(), 64 * 1024).await.unwrap(),
        )
        .unwrap();
        let access_token = tok_json["access_token"].as_str().unwrap().to_string();
        let refresh_token = tok_json["refresh_token"].as_str().unwrap().to_string();
        assert!(access_token.starts_with("spoa_"));
        assert!(refresh_token.starts_with("spor_"));

        // 5. Verify access token
        let origin_ok = verify_access_token(&st, &access_token, &cfg.path_prefix).await;
        assert_eq!(
            origin_ok.as_deref(),
            Some("https://oauth-redirect.googleusercontent.com")
        );

        // 6. Refresh rotation invalidates old refresh token
        let refresh_form = format!(
            "grant_type=refresh_token&refresh_token={refresh_token}&client_id={client_id}"
        );
        let ref_resp = token_exchange(
            State(st.clone()),
            Path(cfg.path_prefix.clone()),
            hdrs.clone(),
            Bytes::from(refresh_form.clone()),
        )
        .await;
        assert_eq!(ref_resp.status(), StatusCode::OK);
        let replay = token_exchange(
            State(st.clone()),
            Path(cfg.path_prefix.clone()),
            hdrs,
            Bytes::from(refresh_form),
        )
        .await;
        assert_eq!(replay.status(), StatusCode::BAD_REQUEST);
    }
}
