//! Remote Web service authentication (Username/Password + optional TOTP 2FA),
//! single-port local-app pass-through, session & rate-limit management, and HTTP handlers.

use crate::auth_crypto::{
    constant_time_eq, generate_recovery_codes, generate_totp_secret, hash_password,
    hash_recovery_code, random_hex, totp_uri, verify_password, verify_totp_at,
};
use crate::qrcode;
use crate::AppState;
use axum::extract::{Query, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Redirect, Response};
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{Mutex, RwLock};

pub const AUTH_FILE: &str = "web-auth.json";
const SESSION_COOKIE: &str = "sp_session";
const LOCAL_APP_COOKIE: &str = "sp_app";
const SESSION_TTL_SECS: u64 = 7 * 24 * 3600;
const MAX_WEB_SESSIONS: usize = 256;
const MAX_RATE_LIMIT_BUCKETS: usize = 4096;
const RATE_LIMIT_MAX_FAILURES: u32 = 8;
const RATE_LIMIT_WINDOW_SECS: u64 = 15 * 60;
const RATE_LIMIT_LOCK_SECS: u64 = 5 * 60;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WebAuthFile {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_bind")]
    pub bind: String,
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password_salt: String,
    #[serde(default)]
    pub password_hash: String,
    #[serde(default)]
    pub totp_enabled: bool,
    #[serde(default)]
    pub totp_secret: String,
    #[serde(default)]
    pub recovery_hashes: Vec<String>,
    #[serde(default = "default_session_version")]
    pub session_version: u64,
    #[serde(default)]
    pub updated_at: i64,
}

fn default_bind() -> String {
    "127.0.0.1".into()
}
fn default_port() -> u16 {
    3737
}
fn default_session_version() -> u64 {
    1
}

impl Default for WebAuthFile {
    fn default() -> Self {
        Self {
            enabled: false,
            bind: default_bind(),
            port: default_port(),
            username: String::new(),
            password_salt: String::new(),
            password_hash: String::new(),
            totp_enabled: false,
            totp_secret: String::new(),
            recovery_hashes: Vec::new(),
            session_version: 1,
            updated_at: 0,
        }
    }
}

impl WebAuthFile {
    pub fn has_credentials(&self) -> bool {
        !self.username.trim().is_empty()
            && !self.password_salt.is_empty()
            && !self.password_hash.is_empty()
    }
}

#[derive(Clone)]
struct WebSession {
    username: String,
    version: u64,
    expires_at: u64,
}

#[derive(Clone)]
struct PendingTotp {
    secret: String,
    created_at: Instant,
}

#[derive(Clone)]
struct RateBucket {
    failures: u32,
    first_at: Instant,
    locked_until: Option<Instant>,
}

pub struct AuthHub {
    pub local_app_mode: AtomicBool,
    pub local_bootstrap_code: String,
    pub local_app_token: String,
    pub embedded_secret: Option<String>,
    pub mcp_mount: String,
    pub shared_base_url: Option<String>,
    sessions: RwLock<HashMap<String, WebSession>>,
    pending_totp: Mutex<Option<PendingTotp>>,
    last_totp_step: Mutex<u64>,
    rate_limits: Mutex<HashMap<String, RateBucket>>,
    pub actual_bind: RwLock<String>,
    pub actual_port: RwLock<u16>,
    pub last_rebind_error: RwLock<Option<String>>,
    pub reload_tx: RwLock<Option<tokio::sync::mpsc::UnboundedSender<(String, u16)>>>,
}

impl AuthHub {
    pub fn new() -> Self {
        let embedded_secret = std::env::var("SHELLPILOT_EMBEDDED_SECRET")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| s.len() >= 16);
        let mcp_mount = std::env::var("SHELLPILOT_MCP_MOUNT")
            .ok()
            .map(|s| s.trim().trim_end_matches('/').to_string())
            .filter(|s| !s.is_empty())
            .map(|s| if s.starts_with('/') { s } else { format!("/{s}") })
            .unwrap_or_else(|| if embedded_secret.is_some() { "/shellpilot".to_string() } else { String::new() });
        let shared_base_url = std::env::var("SHELLPILOT_SHARED_BASE_URL")
            .ok()
            .map(|s| s.trim().trim_end_matches('/').to_string())
            .filter(|s| s.starts_with("http://") || s.starts_with("https://"));
        Self {
            local_app_mode: AtomicBool::new(false),
            local_bootstrap_code: random_hex(32),
            local_app_token: random_hex(32),
            embedded_secret,
            mcp_mount,
            shared_base_url,
            sessions: RwLock::new(HashMap::new()),
            pending_totp: Mutex::new(None),
            last_totp_step: Mutex::new(0),
            rate_limits: Mutex::new(HashMap::new()),
            actual_bind: RwLock::new("127.0.0.1".into()),
            actual_port: RwLock::new(3737),
            last_rebind_error: RwLock::new(None),
            reload_tx: RwLock::new(None),
        }
    }

    pub fn enable_local_app_mode(&self) {
        self.local_app_mode.store(true, Ordering::SeqCst);
    }

    pub fn is_local_app_mode(&self) -> bool {
        self.local_app_mode.load(Ordering::SeqCst)
    }

    pub fn is_embedded(&self) -> bool {
        self.embedded_secret.is_some()
    }

    pub fn mcp_mount(&self) -> &str {
        &self.mcp_mount
    }

    pub fn shared_base_url(&self) -> Option<&str> {
        self.shared_base_url.as_deref()
    }

    pub fn check_embedded_secret(&self, headers: &HeaderMap) -> bool {
        let Some(ref secret) = self.embedded_secret else {
            return false;
        };
        headers
            .get("x-omnipulse-secret")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|got| constant_time_eq(got.as_bytes(), secret.as_bytes()))
    }

    pub async fn set_actual_listen(&self, bind: String, port: u16) {
        *self.actual_bind.write().await = bind;
        *self.actual_port.write().await = port;
        *self.last_rebind_error.write().await = None;
    }

    pub async fn set_rebind_error(&self, err: Option<String>) {
        *self.last_rebind_error.write().await = err;
    }

    pub async fn active_session_count(&self, version: u64) -> usize {
        let now = unix_now();
        let sessions = self.sessions.read().await;
        sessions
            .values()
            .filter(|s| s.version == version && s.expires_at > now)
            .count()
    }

    pub async fn revoke_all_sessions(&self) {
        self.sessions.write().await.clear();
    }
}

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn load_auth() -> WebAuthFile {
    let Some(val) = crate::load_json(AUTH_FILE) else {
        return WebAuthFile::default();
    };
    let mut cfg: WebAuthFile = serde_json::from_value(val).unwrap_or_default();
    if cfg.bind != "0.0.0.0" && cfg.bind != "127.0.0.1" {
        cfg.bind = "127.0.0.1".into();
    }
    if cfg.port == 0 {
        cfg.port = 3737;
    }
    if cfg.session_version == 0 {
        cfg.session_version = 1;
    }
    if cfg.enabled && !cfg.has_credentials() {
        cfg.enabled = false;
    }
    cfg
}

pub fn save_auth(cfg: &WebAuthFile) -> Result<(), String> {
    let value = serde_json::to_value(cfg).map_err(|e| e.to_string())?;
    crate::save_json(AUTH_FILE, &value);
    if let Some(err) = crate::storage_fault() {
        return Err(err);
    }
    Ok(())
}

pub fn validate_username(username: &str) -> Result<String, String> {
    let trimmed = username.trim();
    if trimmed.len() < 2 || trimmed.len() > 64 {
        return Err("管理员账号长度需为 2～64 个字符".into());
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("管理员账号不能包含空白或控制字符".into());
    }
    Ok(trimmed.to_string())
}

pub fn validate_password(password: &str) -> Result<(), String> {
    if password.len() < 8 {
        return Err("密码长度至少需要 8 位".into());
    }
    if password.len() > 128 {
        return Err("密码长度不能超过 128 位".into());
    }
    Ok(())
}

pub fn validate_bind(bind: &str) -> Result<String, String> {
    match bind.trim() {
        "127.0.0.1" => Ok("127.0.0.1".into()),
        "0.0.0.0" => Ok("0.0.0.0".into()),
        _ => Err("监听地址仅支持 127.0.0.1（本机/反代）或 0.0.0.0（局域网/直连）".into()),
    }
}

pub fn validate_port(port: u16) -> Result<u16, String> {
    if port < 1024 {
        // Allow privileged ports only on unix if user really wants, or keep 1..=65535
        if port == 0 {
            return Err("端口号必须在 1～65535 之间".into());
        }
    }
    Ok(port)
}

pub fn set_credentials_in_file(username: &str, password: &str) -> Result<WebAuthFile, String> {
    let user = validate_username(username)?;
    validate_password(password)?;
    let mut cfg = load_auth();
    let (salt, hash) = hash_password(password);
    cfg.username = user;
    cfg.password_salt = salt;
    cfg.password_hash = hash;
    cfg.session_version = cfg.session_version.saturating_add(1);
    cfg.updated_at = crate::now_ms();
    save_auth(&cfg)?;
    Ok(cfg)
}

pub fn set_remote_enabled_in_file(
    enabled: bool,
    bind: Option<&str>,
    port: Option<u16>,
) -> Result<WebAuthFile, String> {
    let mut cfg = load_auth();
    if let Some(b) = bind {
        cfg.bind = validate_bind(b)?;
    }
    if let Some(p) = port {
        cfg.port = validate_port(p)?;
    }
    if enabled && !cfg.has_credentials() {
        return Err("请先设置管理员账号和密码，再开启远程 Web 服务".into());
    }
    if !enabled && cfg.enabled {
        cfg.session_version = cfg.session_version.saturating_add(1);
    }
    cfg.enabled = enabled;
    cfg.updated_at = crate::now_ms();
    save_auth(&cfg)?;
    Ok(cfg)
}

/// CLI helper: persist a pending 2FA secret so headless setup + confirm works across invocations.
pub fn cli_2fa_setup() -> Result<(String, String, String), String> {
    let cfg = load_auth();
    if !cfg.has_credentials() {
        return Err("请先设置管理员账号和密码（web set-auth），再启用两步验证".into());
    }
    let secret = generate_totp_secret();
    let uri = totp_uri("ShellPilot", &cfg.username, &secret);
    let qr = qrcode::encode(&uri)?.to_terminal();
    crate::save_json(
        "web-auth-pending-2fa.json",
        &json!({ "secret": secret, "createdAt": unix_now() }),
    );
    Ok((secret, uri, qr))
}

pub fn cli_2fa_confirm(code: &str) -> Result<Vec<String>, String> {
    let pending = crate::load_json("web-auth-pending-2fa.json")
        .ok_or_else(|| "尚未初始化 2FA，请先执行 web 2fa setup".to_string())?;
    let secret = pending["secret"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "待确认的 2FA 密钥无效，请重新执行 web 2fa setup".to_string())?;
    let created = pending["createdAt"].as_u64().unwrap_or(0);
    if unix_now().saturating_sub(created) > 15 * 60 {
        return Err("2FA 设置已超时（超过 15 分钟），请重新执行 web 2fa setup".into());
    }
    if verify_totp_at(secret, code, unix_now(), 1).is_none() {
        return Err("6 位动态验证码不正确，请核对设备时间后重试".into());
    }
    let recovery = generate_recovery_codes(8);
    let mut cfg = load_auth();
    cfg.totp_enabled = true;
    cfg.totp_secret = secret.to_string();
    cfg.recovery_hashes = recovery.iter().map(|c| hash_recovery_code(c)).collect();
    cfg.session_version = cfg.session_version.saturating_add(1);
    cfg.updated_at = crate::now_ms();
    save_auth(&cfg)?;
    let _ = std::fs::remove_file(crate::data_dir().join("web-auth-pending-2fa.json"));
    Ok(recovery)
}

pub fn cli_2fa_disable() -> Result<(), String> {
    let mut cfg = load_auth();
    cfg.totp_enabled = false;
    cfg.totp_secret.clear();
    cfg.recovery_hashes.clear();
    cfg.session_version = cfg.session_version.saturating_add(1);
    cfg.updated_at = crate::now_ms();
    save_auth(&cfg)?;
    let _ = std::fs::remove_file(crate::data_dir().join("web-auth-pending-2fa.json"));
    Ok(())
}

// ---------- Cookie & Request Inspection Helpers ----------

fn extract_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    for raw in headers.get_all(header::COOKIE) {
        let Ok(text) = raw.to_str() else { continue };
        for part in text.split(';') {
            let trimmed = part.trim();
            if let Some((k, v)) = trimmed.split_once('=') {
                if k.trim() == name {
                    let val = v.trim();
                    if !val.is_empty() {
                        return Some(val.to_string());
                    }
                }
            }
        }
    }
    None
}

pub fn has_proxy_headers(headers: &HeaderMap) -> bool {
    headers.contains_key("x-forwarded-for")
        || headers.contains_key("x-forwarded-host")
        || headers.contains_key("x-forwarded-proto")
        || headers.contains_key("forwarded")
        || headers.contains_key("cf-connecting-ip")
        || headers.contains_key("x-real-ip")
}

pub fn is_loopback_host_header(headers: &HeaderMap) -> bool {
    headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .and_then(|h| reqwest::Url::parse(&format!("http://{h}")).ok())
        .is_some_and(|u| matches!(u.host_str(), Some("127.0.0.1" | "localhost" | "[::1]")))
}

/// Validates the `Origin` header on WebSocket upgrades to prevent Cross-Site WebSocket Hijacking (CSWSH).
/// - Non-browser callers without an `Origin` header are allowed (already gated by `auth_guard`).
/// - Browser callers MUST match the request `Host` (or `X-Forwarded-Host` in embedded/reverse-proxy mode).
/// - In local Tauri desktop/mobile app mode, Tauri's internal WebView origins are allowed.
pub fn check_ws_origin(st: &Arc<AppState>, headers: &HeaderMap) -> bool {
    let Some(raw_origin) = headers.get(header::ORIGIN) else {
        return true;
    };
    let Ok(origin_str) = raw_origin.to_str() else {
        return false;
    };
    let origin_trimmed = origin_str.trim();
    if origin_trimmed.is_empty() {
        return false;
    }
    if st.auth.is_local_app_mode()
        && matches!(
            origin_trimmed,
            "tauri://localhost" | "http://tauri.localhost" | "https://tauri.localhost"
        )
    {
        return true;
    }
    let Ok(origin_url) = reqwest::Url::parse(origin_trimmed) else {
        return false;
    };
    if !matches!(origin_url.scheme(), "http" | "https") {
        return false;
    }
    let Some(orig_host) = origin_url.host_str() else {
        return false;
    };
    let orig_port = origin_url.port_or_known_default();

    let matches_host_val = |host_hdr: &str| -> bool {
        let host_hdr = host_hdr.trim();
        if host_hdr.is_empty() {
            return false;
        }
        let Ok(parsed_host) = reqwest::Url::parse(&format!("{}://{host_hdr}", origin_url.scheme())) else {
            return false;
        };
        let Some(req_host) = parsed_host.host_str() else {
            return false;
        };
        req_host.eq_ignore_ascii_case(orig_host) && parsed_host.port_or_known_default() == orig_port
    };

    if headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .is_some_and(matches_host_val)
    {
        return true;
    }
    if let Some(xfh) = headers
        .get("x-forwarded-host")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(',').next())
    {
        if matches_host_val(xfh) {
            return true;
        }
    }
    false
}

fn prune_rate_limits(limits: &mut HashMap<String, RateBucket>) {
    let now = Instant::now();
    limits.retain(|_, b| {
        let locked = b.locked_until.is_some_and(|u| u > now);
        locked || b.first_at.elapsed() <= Duration::from_secs(RATE_LIMIT_WINDOW_SECS)
    });
    while limits.len() >= MAX_RATE_LIMIT_BUCKETS {
        let Some(oldest_key) = limits
            .iter()
            .min_by_key(|(_, b)| b.first_at)
            .map(|(k, _)| k.clone())
        else {
            break;
        };
        limits.remove(&oldest_key);
    }
}

fn is_https_request(headers: &HeaderMap) -> bool {
    headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|p| p.split(',').next().unwrap_or("").trim().eq_ignore_ascii_case("https"))
}

fn client_rate_key(headers: &HeaderMap) -> String {
    if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
        if let Some(first) = xff.split(',').next().map(str::trim).filter(|s| !s.is_empty()) {
            return format!("xff:{first}");
        }
    }
    if let Some(real) = headers.get("x-real-ip").and_then(|v| v.to_str().ok()) {
        if !real.trim().is_empty() {
            return format!("xri:{}", real.trim());
        }
    }
    headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(|h| format!("direct:{h}"))
        .unwrap_or_else(|| "direct:unknown".into())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallerAuth {
    LocalApp,
    LocalDevBootstrap,
    RemoteSession(String),
    RemoteDisabled,
    Unauthenticated,
}

pub async fn inspect_caller(st: &Arc<AppState>, headers: &HeaderMap) -> CallerAuth {
    if st.auth.is_embedded() {
        if st.auth.check_embedded_secret(headers) {
            return CallerAuth::LocalApp;
        }
        return CallerAuth::Unauthenticated;
    }
    // 1. In-process Tauri WebView cookie OR same-machine runtime.json Bearer token (never honored through reverse proxies)
    if !has_proxy_headers(headers) && is_loopback_host_header(headers) {
        if st.auth.is_local_app_mode() {
            if let Some(tok) = extract_cookie(headers, LOCAL_APP_COOKIE) {
                if constant_time_eq(tok.as_bytes(), st.auth.local_app_token.as_bytes()) {
                    return CallerAuth::LocalApp;
                }
            }
        }
        if let Some(auth_hdr) = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()) {
            if let Some(runtime_tok) = crate::load_json("runtime.json")
                .and_then(|v| v["token"].as_str().map(String::from))
                .filter(|s| !s.is_empty())
            {
                let expected = format!("Bearer {runtime_tok}");
                if constant_time_eq(auth_hdr.as_bytes(), expected.as_bytes()) {
                    return CallerAuth::LocalApp;
                }
            }
        }
    }

    let cfg = load_auth();

    // 2. Remote Web disabled
    if !cfg.enabled {
        // Headless CLI first-run/local-dev mode: ONLY allow direct loopback with no credentials configured yet
        if !st.auth.is_local_app_mode()
            && !cfg.has_credentials()
            && !has_proxy_headers(headers)
            && is_loopback_host_header(headers)
        {
            return CallerAuth::LocalDevBootstrap;
        }
        return CallerAuth::RemoteDisabled;
    }

    // 3. Remote Web enabled -> MUST validate sp_session cookie (NEVER trust 127.0.0.1 IP!)
    if let Some(sid) = extract_cookie(headers, SESSION_COOKIE) {
        let now = unix_now();
        let sessions = st.auth.sessions.read().await;
        if let Some(sess) = sessions.get(&sid) {
            if sess.version == cfg.session_version && sess.expires_at > now {
                return CallerAuth::RemoteSession(sess.username.clone());
            }
        }
    }

    CallerAuth::Unauthenticated
}

fn valid_prefix_seg(prefix: &str) -> bool {
    !prefix.is_empty() && !matches!(prefix, "api" | "shellpilot" | "ws" | "assets" | ".well-known")
}

fn is_mcp_path(path: &str) -> bool {
    let trimmed = path.trim_start_matches('/');
    let parts: Vec<&str> = trimmed.split('/').collect();
    let tail = match parts.as_slice() {
        [".well-known", "oauth-protected-resource", rest @ ..] => {
            return matches!(
                rest,
                [p, "mcp"]
                    | [p, "mcp", "sse"]
                    | ["shellpilot", p, "mcp"]
                    | ["shellpilot", p, "mcp", "sse"]
                    if valid_prefix_seg(p)
            );
        }
        [".well-known", "oauth-authorization-server" | "openid-configuration", rest @ ..] => {
            return matches!(
                rest,
                [p, "oauth"]
                    | [p, "mcp"]
                    | ["shellpilot", p, "oauth"]
                    | ["shellpilot", p, "mcp"]
                    if valid_prefix_seg(p)
            );
        }
        ["shellpilot", rest @ ..] => rest,
        other => other,
    };
    matches!(
        tail,
        [p, "mcp"]
            | [p, "mcp", "sse"]
            | [p, "mcp", "messages"]
            | [p, "mcp", ".well-known", "oauth-protected-resource"]
            | [p, "mcp", ".well-known", "oauth-authorization-server"]
            | [p, "oauth", "authorize"]
            | [p, "oauth", "token"]
            | [p, "oauth", "register"]
            | [p, "oauth", "revoke"]
            | [p, "oauth", ".well-known", "oauth-authorization-server"]
            | [p, "oauth", ".well-known", "openid-configuration"]
            | [p, "cli", "check" | "hosts" | "call" | "exec" | "batch" | "read" | "write" | "metrics" | "diagnose" | "logs" | "add-host"]
            if valid_prefix_seg(p)
    )
}

fn is_public_api(path: &str) -> bool {
    matches!(
        path,
        "/api/health"
            | "/api/auth/status"
            | "/api/auth/login"
            | "/api/auth/logout"
            | "/api/auth/local-enter"
            | "/api/mcp/call"
    )
}

fn is_static_shell_request(method: &axum::http::Method, path: &str) -> bool {
    if *method != axum::http::Method::GET {
        return false;
    }
    if path.starts_with("/api/") || path == "/api" || path == "/ws" || is_mcp_path(path) {
        return false;
    }
    true
}

pub async fn auth_guard(
    State(st): State<Arc<AppState>>,
    request: Request,
    next: Next,
) -> Response {
    let path = request.uri().path().to_string();
    let method = request.method().clone();

    // Bare legacy /mcp routes are completely disabled and return a neutral 404.
    if path == "/mcp" || path.starts_with("/mcp/") {
        return (StatusCode::NOT_FOUND, Json(json!({ "error": "not found" }))).into_response();
    }

    // In OmniPulse embedded mode, standalone remote-web auth/port & independent self-updater are unified under OmniPulse.
    if st.auth.is_embedded() {
        if path.starts_with("/api/update/") || path.starts_with("/api/web-service/") || path == "/api/auth/login" || path == "/api/auth/logout" {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({ "error": "此项由 OmniPulse 统一托管管理，无需单独配置" })),
            )
                .into_response();
        }
    }

    // MCP endpoints enforce their own 3-layer security (secret prefix + domain allowlist + Bearer token).
    if is_mcp_path(&path) || is_public_api(&path) || is_static_shell_request(&method, &path) {
        return next.run(request).await;
    }

    match inspect_caller(&st, request.headers()).await {
        CallerAuth::LocalApp | CallerAuth::LocalDevBootstrap | CallerAuth::RemoteSession(_) => {
            next.run(request).await
        }
        CallerAuth::RemoteDisabled => (
            StatusCode::FORBIDDEN,
            Json(json!({
                "error": "远程 Web 服务未开启，请在软件设置或服务器命令行中启用",
                "remoteDisabled": true
            })),
        )
            .into_response(),
        CallerAuth::Unauthenticated => (
            StatusCode::UNAUTHORIZED,
            Json(json!({
                "error": "请先登录 ShellPilot",
                "authRequired": true
            })),
        )
            .into_response(),
    }
}

// ---------- HTTP Auth & Web Service Management Routes ----------

pub async fn health() -> Response {
    Json(json!({ "ok": true, "app": "shellpilot", "version": crate::updater::APP_VERSION })).into_response()
}

pub async fn local_enter(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if !st.auth.is_local_app_mode()
        || has_proxy_headers(&headers)
        || !is_loopback_host_header(&headers)
    {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "仅允许本机桌面/移动应用窗口调用" })),
        )
            .into_response();
    }
    let code = query.get("code").map(String::as_str).unwrap_or("");
    if !constant_time_eq(code.as_bytes(), st.auth.local_bootstrap_code.as_bytes()) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "应用内部通行证无效" })),
        )
            .into_response();
    }
    let cookie = format!(
        "{}={}; HttpOnly; SameSite=Lax; Path=/",
        LOCAL_APP_COOKIE, st.auth.local_app_token
    );
    let mut response = Redirect::to("/").into_response();
    if let Ok(val) = HeaderValue::from_str(&cookie) {
        response.headers_mut().append(header::SET_COOKIE, val);
    }
    response
}

pub async fn auth_status(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let cfg = load_auth();
    let caller = inspect_caller(&st, &headers).await;
    let (authenticated, is_local_app, is_remote_session, remote_disabled, username) = match caller {
        CallerAuth::LocalApp => (true, true, false, false, cfg.username.clone()),
        CallerAuth::LocalDevBootstrap => (true, false, false, false, String::new()),
        CallerAuth::RemoteSession(u) => (true, false, true, false, u),
        CallerAuth::RemoteDisabled => (false, false, false, true, String::new()),
        CallerAuth::Unauthenticated => (false, false, false, false, String::new()),
    };
    Json(json!({
        "authenticated": authenticated,
        "authRequired": !authenticated && !remote_disabled,
        "remoteDisabled": remote_disabled,
        "remoteEnabled": cfg.enabled,
        "totpEnabled": cfg.totp_enabled,
        "hasCredentials": cfg.has_credentials(),
        "isLocalApp": is_local_app,
        "isRemoteSession": is_remote_session,
        "username": username,
        "embeddedMode": st.auth.is_embedded(),
        "mcpMount": st.auth.mcp_mount(),
        "sharedBaseUrl": st.auth.shared_base_url().unwrap_or("")
    }))
    .into_response()
}

pub async fn login(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let cfg = load_auth();
    if !cfg.enabled || !cfg.has_credentials() {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "远程 Web 服务未开启", "remoteDisabled": true })),
        )
            .into_response();
    }

    let rate_key = client_rate_key(&headers);
    {
        let mut limits = st.auth.rate_limits.lock().await;
        if let Some(bucket) = limits.get_mut(&rate_key) {
            if let Some(until) = bucket.locked_until {
                if Instant::now() < until {
                    let wait = until.saturating_duration_since(Instant::now()).as_secs().max(1);
                    return (
                        StatusCode::TOO_MANY_REQUESTS,
                        Json(json!({
                            "error": format!("登录尝试过于频繁，请 {wait} 秒后再试"),
                            "retryAfter": wait
                        })),
                    )
                        .into_response();
                } else {
                    bucket.failures = 0;
                    bucket.locked_until = None;
                    bucket.first_at = Instant::now();
                }
            }
            if bucket.first_at.elapsed() > Duration::from_secs(RATE_LIMIT_WINDOW_SECS) {
                bucket.failures = 0;
                bucket.first_at = Instant::now();
            }
        }
    }

    let record_failure = |st: Arc<AppState>, key: String| async move {
        let mut limits = st.auth.rate_limits.lock().await;
        if !limits.contains_key(&key) && limits.len() >= MAX_RATE_LIMIT_BUCKETS {
            prune_rate_limits(&mut limits);
        }
        let entry = limits.entry(key).or_insert_with(|| RateBucket {
            failures: 0,
            first_at: Instant::now(),
            locked_until: None,
        });
        if entry.first_at.elapsed() > Duration::from_secs(RATE_LIMIT_WINDOW_SECS) {
            entry.failures = 0;
            entry.first_at = Instant::now();
        }
        entry.failures += 1;
        if entry.failures >= RATE_LIMIT_MAX_FAILURES {
            entry.locked_until = Some(Instant::now() + Duration::from_secs(RATE_LIMIT_LOCK_SECS));
        }
        RATE_LIMIT_MAX_FAILURES.saturating_sub(entry.failures)
    };

    let username = body["username"].as_str().unwrap_or("").trim();
    let password = body["password"].as_str().unwrap_or("");
    let totp = body["totp"].as_str().unwrap_or("").trim();
    let recovery = body["recoveryCode"].as_str().unwrap_or("").trim();

    let user_ok = constant_time_eq(username.as_bytes(), cfg.username.as_bytes());
    let pass_ok = verify_password(password, &cfg.password_salt, &cfg.password_hash);
    if !user_ok || !pass_ok {
        let rem = record_failure(st.clone(), rate_key).await;
        let msg = if rem == 0 {
            format!("账号或密码错误，已触发保护锁定 {} 分钟", RATE_LIMIT_LOCK_SECS / 60)
        } else {
            format!("账号或密码错误（剩余 {rem} 次尝试）")
        };
        return (StatusCode::UNAUTHORIZED, Json(json!({ "error": msg }))).into_response();
    }

    if cfg.totp_enabled {
        if totp.is_empty() && recovery.is_empty() {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({
                    "error": "请输入 6 位两步验证码",
                    "needTotp": true
                })),
            )
                .into_response();
        }
        if !recovery.is_empty() {
            let hashed = hash_recovery_code(recovery);
            let mut next_cfg = cfg.clone();
            if let Some(pos) = next_cfg
                .recovery_hashes
                .iter()
                .position(|h| constant_time_eq(h.as_bytes(), hashed.as_bytes()))
            {
                next_cfg.recovery_hashes.remove(pos);
                next_cfg.updated_at = crate::now_ms();
                if let Err(e) = save_auth(&next_cfg) {
                    return (StatusCode::SERVICE_UNAVAILABLE, Json(json!({ "error": e })))
                        .into_response();
                }
            } else {
                let rem = record_failure(st.clone(), rate_key).await;
                return (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({
                        "error": format!("一次性恢复码无效（剩余 {rem} 次尝试）"),
                        "needTotp": true
                    })),
                )
                    .into_response();
            }
        } else {
            let Some(matched_step) = verify_totp_at(&cfg.totp_secret, totp, unix_now(), 1) else {
                let rem = record_failure(st.clone(), rate_key).await;
                return (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({
                        "error": format!("两步验证码错误（剩余 {rem} 次尝试）"),
                        "needTotp": true
                    })),
                )
                    .into_response();
            };
            let mut last = st.auth.last_totp_step.lock().await;
            if matched_step <= *last {
                return (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({
                        "error": "该验证码已被使用，请等待下一组 6 位动态码",
                        "needTotp": true
                    })),
                )
                    .into_response();
            }
            *last = matched_step;
        }
    }

    // Success: clear rate limit & create session
    st.auth.rate_limits.lock().await.remove(&rate_key);
    let sid = random_hex(32);
    let expires_at = unix_now() + SESSION_TTL_SECS;
    {
        let mut sessions = st.auth.sessions.write().await;
        let now = unix_now();
        sessions.retain(|_, s| s.expires_at > now && s.version == cfg.session_version);
        while sessions.len() >= MAX_WEB_SESSIONS {
            let Some(oldest_sid) = sessions
                .iter()
                .min_by_key(|(_, s)| s.expires_at)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            sessions.remove(&oldest_sid);
        }
        sessions.insert(
            sid.clone(),
            WebSession {
                username: cfg.username.clone(),
                version: cfg.session_version,
                expires_at,
            },
        );
    }

    let secure = if is_https_request(&headers) { "; Secure" } else { "" };
    let cookie = format!(
        "{SESSION_COOKIE}={sid}; HttpOnly; SameSite=Lax; Path=/; Max-Age={SESSION_TTL_SECS}{secure}"
    );
    let mut response = Json(json!({
        "ok": true,
        "username": cfg.username,
        "totpEnabled": cfg.totp_enabled
    }))
    .into_response();
    if let Ok(val) = HeaderValue::from_str(&cookie) {
        response.headers_mut().append(header::SET_COOKIE, val);
    }
    response
}

pub async fn logout(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Some(sid) = extract_cookie(&headers, SESSION_COOKIE) {
        st.auth.sessions.write().await.remove(&sid);
    }
    let cookie = format!("{SESSION_COOKIE}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0");
    let mut response = Json(json!({ "ok": true })).into_response();
    if let Ok(val) = HeaderValue::from_str(&cookie) {
        response.headers_mut().append(header::SET_COOKIE, val);
    }
    response
}

pub async fn web_service_get(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let cfg = load_auth();
    let actual_bind = st.auth.actual_bind.read().await.clone();
    let actual_port = *st.auth.actual_port.read().await;
    let rebind_error = st.auth.last_rebind_error.read().await.clone();
    let active_sessions = st.auth.active_session_count(cfg.session_version).await;
    let caller = inspect_caller(&st, &headers).await;
    Json(json!({
        "enabled": cfg.enabled,
        "bind": cfg.bind,
        "port": cfg.port,
        "actualBind": actual_bind,
        "actualPort": actual_port,
        "rebindError": rebind_error,
        "username": cfg.username,
        "hasCredentials": cfg.has_credentials(),
        "totpEnabled": cfg.totp_enabled,
        "recoveryCodesRemaining": cfg.recovery_hashes.len(),
        "activeSessions": active_sessions,
        "isLocalApp": matches!(caller, CallerAuth::LocalApp),
        "isRemoteSession": matches!(caller, CallerAuth::RemoteSession(_)),
        "backgroundActive": st.mcp_http.background_active(),
        "platform": std::env::consts::OS
    }))
    .into_response()
}

pub async fn web_service_put(
    State(st): State<Arc<AppState>>,
    Json(body): Json<Value>,
) -> Response {
    let prev = load_auth();
    let enabled = body["enabled"].as_bool().unwrap_or(prev.enabled);
    let bind = body["bind"]
        .as_str()
        .map(validate_bind)
        .transpose()
        .map_err(|e| (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response());
    let bind = match bind {
        Ok(v) => v.unwrap_or_else(|| prev.bind.clone()),
        Err(r) => return r,
    };
    let port = body["port"]
        .as_u64()
        .and_then(|p| u16::try_from(p).ok())
        .map(validate_port)
        .transpose()
        .map_err(|e| (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response());
    let port = match port {
        Ok(v) => v.unwrap_or(prev.port),
        Err(r) => return r,
    };

    let target_bind = if enabled {
        bind.clone()
    } else {
        "127.0.0.1".to_string()
    };

    let cur_bind = st.auth.actual_bind.read().await.clone();
    let cur_port = *st.auth.actual_port.read().await;
    let need_rebind = target_bind != cur_bind || port != cur_port;

    // If changing to a different port, preflight-check port availability before persisting.
    if need_rebind && port != cur_port {
        if let Err(e) = tokio::net::TcpListener::bind((target_bind.as_str(), port)).await {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("端口 {target_bind}:{port} 无法绑定：{e}") })),
            )
                .into_response();
        }
    }

    let next = match set_remote_enabled_in_file(enabled, Some(&bind), Some(port)) {
        Ok(cfg) => cfg,
        Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    };

    if !next.enabled {
        st.auth.revoke_all_sessions().await;
    }

    if let Err(e) = crate::mcp_http::sync_background(&st).await {
        let _ = save_auth(&prev);
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response();
    }

    if need_rebind {
        let tx = st.auth.reload_tx.read().await.clone();
        if let Some(tx) = tx {
            let b = target_bind.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(160)).await;
                let _ = tx.send((b, port));
            });
        }
    }

    Json(json!({
        "ok": true,
        "enabled": next.enabled,
        "bind": next.bind,
        "port": next.port,
        "rebindScheduled": need_rebind,
        "targetBind": target_bind,
        "targetPort": port
    }))
    .into_response()
}

pub async fn set_credentials(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let prev = load_auth();
    let caller = inspect_caller(&st, &headers).await;
    // If modifying existing credentials over a remote session, verify current password first.
    if prev.has_credentials() && matches!(caller, CallerAuth::RemoteSession(_)) {
        let cur_pwd = body["currentPassword"].as_str().unwrap_or("");
        if !verify_password(cur_pwd, &prev.password_salt, &prev.password_hash) {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "当前密码验证失败，无法修改管理员凭据" })),
            )
                .into_response();
        }
    }
    let username = body["username"].as_str().unwrap_or("");
    let password = body["password"].as_str().unwrap_or("");
    let next = match set_credentials_in_file(username, password) {
        Ok(cfg) => cfg,
        Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    };
    // Keep current remote session valid if user changed their own credentials remotely, revoke all others.
    let current_sid = extract_cookie(&headers, SESSION_COOKIE);
    {
        let mut sessions = st.auth.sessions.write().await;
        if let Some(sid) = current_sid.as_ref() {
            if let Some(mut mine) = sessions.remove(sid) {
                sessions.clear();
                mine.version = next.session_version;
                mine.username = next.username.clone();
                sessions.insert(sid.clone(), mine);
            } else {
                sessions.clear();
            }
        } else {
            sessions.clear();
        }
    }
    Json(json!({
        "ok": true,
        "username": next.username,
        "hasCredentials": true
    }))
    .into_response()
}

pub async fn totp_setup(State(st): State<Arc<AppState>>) -> Response {
    let cfg = load_auth();
    if !cfg.has_credentials() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "请先设置管理员账号和密码，再开启两步验证" })),
        )
            .into_response();
    }
    let secret = generate_totp_secret();
    let uri = totp_uri("ShellPilot", &cfg.username, &secret);
    let svg = match qrcode::encode(&uri) {
        Ok(m) => m.to_svg(),
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e }))).into_response(),
    };
    *st.auth.pending_totp.lock().await = Some(PendingTotp {
        secret: secret.clone(),
        created_at: Instant::now(),
    });
    Json(json!({
        "secret": secret,
        "otpauthUri": uri,
        "qrSvg": svg,
        "account": cfg.username,
        "issuer": "ShellPilot"
    }))
    .into_response()
}

pub async fn totp_confirm(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let code = body["code"].as_str().unwrap_or("");
    let pending = st.auth.pending_totp.lock().await.clone();
    let Some(pending) = pending else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "请先生成两步验证二维码后再确认" })),
        )
            .into_response();
    };
    if pending.created_at.elapsed() > Duration::from_secs(15 * 60) {
        *st.auth.pending_totp.lock().await = None;
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "二维码已过期，请重新生成" })),
        )
            .into_response();
    }
    let Some(step) = verify_totp_at(&pending.secret, code, unix_now(), 1) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "6 位动态验证码不正确，请检查验证器时间后重试" })),
        )
            .into_response();
    };
    let recovery_codes = generate_recovery_codes(8);
    let mut cfg = load_auth();
    cfg.totp_enabled = true;
    cfg.totp_secret = pending.secret;
    cfg.recovery_hashes = recovery_codes.iter().map(|c| hash_recovery_code(c)).collect();
    cfg.session_version = cfg.session_version.saturating_add(1);
    cfg.updated_at = crate::now_ms();
    if let Err(e) = save_auth(&cfg) {
        return (StatusCode::SERVICE_UNAVAILABLE, Json(json!({ "error": e }))).into_response();
    }
    *st.auth.pending_totp.lock().await = None;
    *st.auth.last_totp_step.lock().await = step;

    // Keep caller's current remote session if any, invalidate all other remote sessions.
    if let Some(sid) = extract_cookie(&headers, SESSION_COOKIE) {
        let mut sessions = st.auth.sessions.write().await;
        if let Some(mut mine) = sessions.remove(&sid) {
            sessions.clear();
            mine.version = cfg.session_version;
            sessions.insert(sid, mine);
        } else {
            sessions.clear();
        }
    } else {
        st.auth.revoke_all_sessions().await;
    }

    Json(json!({
        "ok": true,
        "totpEnabled": true,
        "recoveryCodes": recovery_codes
    }))
    .into_response()
}

pub async fn totp_disable(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let mut cfg = load_auth();
    if !cfg.totp_enabled {
        return Json(json!({ "ok": true, "totpEnabled": false })).into_response();
    }
    let caller = inspect_caller(&st, &headers).await;
    if matches!(caller, CallerAuth::RemoteSession(_)) {
        let pwd = body["currentPassword"].as_str().unwrap_or("");
        let code = body["code"].as_str().unwrap_or("");
        let ok = verify_password(pwd, &cfg.password_salt, &cfg.password_hash)
            || verify_totp_at(&cfg.totp_secret, code, unix_now(), 1).is_some();
        if !ok {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "远程会话关闭 2FA 需要输入当前密码或 6 位动态验证码" })),
            )
                .into_response();
        }
    }
    cfg.totp_enabled = false;
    cfg.totp_secret.clear();
    cfg.recovery_hashes.clear();
    cfg.session_version = cfg.session_version.saturating_add(1);
    cfg.updated_at = crate::now_ms();
    if let Err(e) = save_auth(&cfg) {
        return (StatusCode::SERVICE_UNAVAILABLE, Json(json!({ "error": e }))).into_response();
    }
    if let Some(sid) = extract_cookie(&headers, SESSION_COOKIE) {
        let mut sessions = st.auth.sessions.write().await;
        if let Some(mut mine) = sessions.remove(&sid) {
            sessions.clear();
            mine.version = cfg.session_version;
            sessions.insert(sid, mine);
        } else {
            sessions.clear();
        }
    } else {
        st.auth.revoke_all_sessions().await;
    }
    Json(json!({ "ok": true, "totpEnabled": false })).into_response()
}

pub async fn totp_regenerate_recovery(State(_st): State<Arc<AppState>>) -> Response {
    let mut cfg = load_auth();
    if !cfg.totp_enabled {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "尚未开启两步验证" })),
        )
            .into_response();
    }
    let recovery_codes = generate_recovery_codes(8);
    cfg.recovery_hashes = recovery_codes.iter().map(|c| hash_recovery_code(c)).collect();
    cfg.updated_at = crate::now_ms();
    if let Err(e) = save_auth(&cfg) {
        return (StatusCode::SERVICE_UNAVAILABLE, Json(json!({ "error": e }))).into_response();
    }
    Json(json!({ "ok": true, "recoveryCodes": recovery_codes })).into_response()
}

pub async fn revoke_sessions(State(st): State<Arc<AppState>>) -> Response {
    let mut cfg = load_auth();
    cfg.session_version = cfg.session_version.saturating_add(1);
    cfg.updated_at = crate::now_ms();
    if let Err(e) = save_auth(&cfg) {
        return (StatusCode::SERVICE_UNAVAILABLE, Json(json!({ "error": e }))).into_response();
    }
    st.auth.revoke_all_sessions().await;
    Json(json!({ "ok": true })).into_response()
}

#[cfg(test)]
mod ws_security_tests {
    use super::*;

    #[test]
    fn ws_origin_check_allows_same_origin_and_blocks_cross_origin() {
        let st = crate::AppState::new();

        // Missing Origin (non-browser / internal proxy) -> allowed
        let mut hdrs = HeaderMap::new();
        hdrs.insert(header::HOST, HeaderValue::from_static("127.0.0.1:3737"));
        assert!(check_ws_origin(&st, &hdrs));

        // Exact same-origin HTTP with port -> allowed
        hdrs.insert(header::ORIGIN, HeaderValue::from_static("http://127.0.0.1:3737"));
        assert!(check_ws_origin(&st, &hdrs));

        // Same-origin HTTPS with implicit default port 443 -> allowed
        let mut https_hdrs = HeaderMap::new();
        https_hdrs.insert(header::HOST, HeaderValue::from_static("panel.example.com"));
        https_hdrs.insert(header::ORIGIN, HeaderValue::from_static("https://panel.example.com"));
        assert!(check_ws_origin(&st, &https_hdrs));

        // Cross-origin attacker page targeting localhost -> blocked!
        let mut evil = HeaderMap::new();
        evil.insert(header::HOST, HeaderValue::from_static("127.0.0.1:3737"));
        evil.insert(header::ORIGIN, HeaderValue::from_static("https://evil.example"));
        assert!(!check_ws_origin(&st, &evil));

        // Different port on localhost -> blocked!
        evil.insert(header::ORIGIN, HeaderValue::from_static("http://127.0.0.1:9999"));
        assert!(!check_ws_origin(&st, &evil));

        // Null / malformed Origin -> blocked!
        evil.insert(header::ORIGIN, HeaderValue::from_static("null"));
        assert!(!check_ws_origin(&st, &evil));

        // Tauri origin rejected outside local app mode, allowed in local app mode
        evil.insert(header::ORIGIN, HeaderValue::from_static("tauri://localhost"));
        assert!(!check_ws_origin(&st, &evil));
        st.auth.enable_local_app_mode();
        assert!(check_ws_origin(&st, &evil));
    }

    #[test]
    fn rate_limit_map_prunes_and_stays_bounded() {
        let mut map = HashMap::new();
        for i in 0..(MAX_RATE_LIMIT_BUCKETS + 100) {
            map.insert(
                format!("xff:198.51.100.{i}"),
                RateBucket {
                    failures: 1,
                    first_at: Instant::now(),
                    locked_until: None,
                },
            );
        }
        prune_rate_limits(&mut map);
        assert!(map.len() < MAX_RATE_LIMIT_BUCKETS);
    }
}
