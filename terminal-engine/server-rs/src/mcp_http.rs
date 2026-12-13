//! Streamable HTTP and legacy HTTP+SSE MCP transports with:
//! 1. High-entropy random URL path prefix (`/{prefix}/mcp`, `/{prefix}/mcp/sse`, `/{prefix}/mcp/messages`)
//! 2. Explicit manual-only remote domain allowlist (zero automatic Host/URL scanning)
//! 3. Constant-time 64-hex Bearer token authentication

use crate::auth_crypto::{constant_time_eq, random_hex, random_urlsafe};
use axum::{
    body::Bytes,
    extract::{Path, Query, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{
        sse::{Event, KeepAlive},
        IntoResponse, Response, Sse,
    },
    Json,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{HashMap, VecDeque},
    convert::Infallible,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
use tokio::sync::{mpsc, oneshot, watch, Mutex, Semaphore};

type App = Arc<crate::AppState>;

pub const MCP_AUTH_FILE: &str = "mcp-http-auth.json";
pub const PATH_PREFIX_LEN: usize = 36;
const MAX_ALLOWED_DOMAINS: usize = 32;
const MCP_SESSION_IDLE_TTL: Duration = Duration::from_secs(24 * 3600);
const MAX_MCP_SESSIONS: usize = 64;
const MAX_REVOKED_SESSIONS: usize = 256;
const MCP_AUTHED_HEADER: &str = "x-shellpilot-mcp-authed";
const SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &[
    "2024-11-05",
    "2025-03-26",
    "2025-06-18",
    "2025-11-25",
];

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpAuthConfig {
    pub token: String,
    pub path_prefix: String,
    #[serde(default)]
    pub allowed_domains: Vec<String>,
}

pub struct Hub {
    sessions: Mutex<HashMap<String, Arc<Session>>>,
    revoked_sessions: Mutex<VecDeque<String>>,
    auth: Mutex<Option<McpAuthConfig>>,
    permits: Arc<Semaphore>,
    background: AtomicBool,
}

impl Hub {
    pub fn new() -> Self {
        Self {
            sessions: Mutex::new(HashMap::new()),
            revoked_sessions: Mutex::new(VecDeque::new()),
            auth: Mutex::new(None),
            permits: Arc::new(Semaphore::new(4)),
            background: AtomicBool::new(false),
        }
    }

    pub fn background_active(&self) -> bool {
        self.background.load(Ordering::SeqCst)
    }
}

struct Session {
    id: String,
    legacy: bool,
    hello: AtomicBool,
    initialized: AtomicBool,
    closed: AtomicBool,
    version: std::sync::Mutex<String>,
    touched: std::sync::Mutex<Instant>,
    output: Option<mpsc::Sender<Value>>,
    tasks: Mutex<HashMap<String, watch::Sender<bool>>>,
}

fn rpc_error(id: Value, code: i64, message: &str) -> Value {
    json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message}})
}

fn http_error(status: StatusCode, message: &str) -> Response {
    (status, Json(rpc_error(Value::Null, -32600, message))).into_response()
}

fn not_found_response() -> Response {
    (StatusCode::NOT_FOUND, Json(json!({ "error": "not found" }))).into_response()
}

fn valid_token(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn valid_prefix(s: &str) -> bool {
    s.len() >= 24
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        && !matches!(s, "api" | "ws" | "mcp" | "assets")
}

/// Strictly validate and normalize a manually configured remote domain origin.
/// Must be `http://host[:port]` or `https://host[:port]` without path, query, fragment, userinfo, or wildcard.
pub fn normalize_allowed_domain(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err("域名不能为空".into());
    }
    if trimmed.chars().any(char::is_whitespace) {
        return Err(format!("域名格式无效（不能包含空格）：{trimmed}"));
    }
    let lower = trimmed.to_ascii_lowercase();
    if !lower.starts_with("https://") && !lower.starts_with("http://") {
        return Err(format!("请填写包含协议的完整域名（如 https://sp.example.com）：{trimmed}"));
    }
    let url = reqwest::Url::parse(trimmed)
        .map_err(|_| format!("域名格式无效：{trimmed}"))?;
    let scheme = url.scheme();
    if scheme != "http" && scheme != "https" {
        return Err(format!("仅支持 http:// 或 https:// 协议：{trimmed}"));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(format!("域名中不能包含用户名或密码：{trimmed}"));
    }
    if url.path() != "/" && !url.path().is_empty() {
        return Err(format!("请只填写域名（不要附加路径，MCP 随机长路径会自动拼接）：{trimmed}"));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(format!("域名中不能包含查询参数或锚点：{trimmed}"));
    }
    let Some(host) = url.host_str() else {
        return Err(format!("缺少有效主机名：{trimmed}"));
    };
    let host_lower = host.to_ascii_lowercase();
    if host_lower.contains('*') {
        return Err(format!("不支持通配符域名：{trimmed}"));
    }
    if matches!(host_lower.as_str(), "127.0.0.1" | "localhost" | "[::1]" | "::1" | "0.0.0.0") {
        return Err("本机地址（127.0.0.1 / localhost）默认已支持，无需添加到远程域名列表".into());
    }
    let normalized = match url.port() {
        Some(port) => format!("{scheme}://{host_lower}:{port}"),
        None => format!("{scheme}://{host_lower}"),
    };
    Ok(normalized)
}

pub fn normalize_allowed_domains(items: &[String]) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for item in items {
        let norm = normalize_allowed_domain(item)?;
        if !out.iter().any(|existing| existing == &norm) {
            out.push(norm);
        }
    }
    if out.len() > MAX_ALLOWED_DOMAINS {
        return Err(format!("远程域名白名单最多支持 {MAX_ALLOWED_DOMAINS} 个"));
    }
    Ok(out)
}

pub fn load_or_init_auth_file() -> Result<McpAuthConfig, String> {
    let stored = crate::load_json(MCP_AUTH_FILE);
    let mut dirty = false;

    let token = stored
        .as_ref()
        .and_then(|v| v["token"].as_str())
        .filter(|s| valid_token(s))
        .map(str::to_string)
        .unwrap_or_else(|| {
            dirty = true;
            random_hex(32)
        });

    let path_prefix = stored
        .as_ref()
        .and_then(|v| v["pathPrefix"].as_str())
        .filter(|s| valid_prefix(s))
        .map(str::to_string)
        .unwrap_or_else(|| {
            dirty = true;
            random_urlsafe(PATH_PREFIX_LEN)
        });

    let mut allowed_domains = Vec::new();
    if let Some(arr) = stored
        .as_ref()
        .and_then(|v| v["allowedDomains"].as_array())
    {
        for item in arr {
            if let Some(raw) = item.as_str() {
                if let Ok(norm) = normalize_allowed_domain(raw) {
                    if !allowed_domains.contains(&norm) {
                        allowed_domains.push(norm);
                    }
                } else {
                    dirty = true;
                }
            }
        }
    } else if stored.is_none() {
        dirty = true;
    }

    let cfg = McpAuthConfig {
        token,
        path_prefix,
        allowed_domains,
    };
    if dirty {
        save_auth_file(&cfg)?;
    }
    Ok(cfg)
}

pub fn save_auth_file(cfg: &McpAuthConfig) -> Result<(), String> {
    let value = serde_json::to_value(cfg).map_err(|e| e.to_string())?;
    crate::save_json(MCP_AUTH_FILE, &value);
    if let Some(error) = crate::storage_fault() {
        return Err(error);
    }
    Ok(())
}

fn mark_authed(mut resp: Response) -> Response {
    resp.headers_mut()
        .insert(MCP_AUTHED_HEADER, HeaderValue::from_static("1"));
    resp
}

fn valid_session_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes().all(|b| b.is_ascii_graphic())
}

fn should_invalidate_sessions(prev: &McpAuthConfig, next: &McpAuthConfig) -> bool {
    prev.token != next.token
        || prev.path_prefix != next.path_prefix
        || prev
            .allowed_domains
            .iter()
            .any(|d| !next.allowed_domains.contains(d))
}

pub async fn get_auth(st: &App) -> Result<McpAuthConfig, String> {
    let disk_cfg = load_or_init_auth_file()?;
    let invalidate = {
        let mut cached = st.mcp_http.auth.lock().await;
        let should_clear = match cached.as_ref() {
            Some(prev) => should_invalidate_sessions(prev, &disk_cfg),
            None => false,
        };
        *cached = Some(disk_cfg.clone());
        should_clear
    };
    if invalidate {
        clear_sessions(st).await;
    }
    Ok(disk_cfg)
}

pub async fn clear_sessions(st: &App) {
    let mut sessions = st.mcp_http.sessions.lock().await;
    for session in sessions.values() {
        session.closed.store(true, Ordering::SeqCst);
        for cancel in session.tasks.lock().await.values() {
            cancel.send_replace(true);
        }
    }
    sessions.clear();
}

pub async fn set_allowed_domains(st: &App, raw_domains: Vec<String>) -> Result<McpAuthConfig, String> {
    let normalized = normalize_allowed_domains(&raw_domains)?;
    let mut cached = st.mcp_http.auth.lock().await;
    let prev = match cached.clone() {
        Some(c) => c,
        None => load_or_init_auth_file()?,
    };
    let mut cfg = prev.clone();
    cfg.allowed_domains = normalized;
    save_auth_file(&cfg)?;
    let invalidate = should_invalidate_sessions(&prev, &cfg);
    *cached = Some(cfg.clone());
    drop(cached);
    if invalidate {
        clear_sessions(st).await;
    }
    Ok(cfg)
}

pub async fn rotate(st: &App, rotate_prefix: bool, rotate_token: bool) -> Result<McpAuthConfig, String> {
    let mut cached = st.mcp_http.auth.lock().await;
    let mut cfg = match cached.clone() {
        Some(c) => c,
        None => load_or_init_auth_file()?,
    };
    if rotate_prefix {
        cfg.path_prefix = random_urlsafe(PATH_PREFIX_LEN);
    }
    if rotate_token {
        cfg.token = random_hex(32);
    }
    save_auth_file(&cfg)?;
    *cached = Some(cfg.clone());
    drop(cached);
    clear_sessions(st).await;
    if rotate_prefix {
        crate::mcp_oauth::clear_all_grants(st, true).await;
    }
    Ok(cfg)
}

fn loopback_url(text: &str) -> bool {
    reqwest::Url::parse(text).ok().is_some_and(|u| {
        matches!(u.host_str(), Some("127.0.0.1" | "localhost" | "[::1]"))
            && matches!(u.scheme(), "http" | "https")
    })
}

pub fn resolve_public_origin(headers: &HeaderMap, allowed_domains: &[String]) -> Option<String> {
    let host_val = headers.get(header::HOST).and_then(|v| v.to_str().ok())?;
    let parsed_host = reqwest::Url::parse(&format!("http://{host_val}")).ok()?;
    let req_host = parsed_host.host_str()?;
    let req_host_lower = req_host.to_ascii_lowercase();
    let req_port = parsed_host.port();

    for allowed in allowed_domains {
        let Ok(u) = reqwest::Url::parse(allowed) else {
            continue;
        };
        let Some(allowed_host) = u.host_str() else {
            continue;
        };
        if !allowed_host.eq_ignore_ascii_case(&req_host_lower) {
            continue;
        }
        let default_port = if u.scheme() == "https" { 443 } else { 80 };
        let allowed_effective_port = u.port().unwrap_or(default_port);
        let port_ok = match req_port {
            None => u.port().is_none(),
            Some(p) => p == allowed_effective_port,
        };
        if port_ok {
            return Some(allowed.clone());
        }
    }

    if matches!(req_host_lower.as_str(), "127.0.0.1" | "localhost" | "[::1]") {
        let scheme = headers
            .get("x-forwarded-proto")
            .and_then(|v| v.to_str().ok())
            .and_then(|p| p.split(',').next())
            .map(str::trim)
            .filter(|s| s.eq_ignore_ascii_case("https"))
            .map(|_| "https")
            .unwrap_or("http");
        return Some(match req_port {
            Some(p) => format!("{scheme}://{req_host_lower}:{p}"),
            None => format!("{scheme}://{req_host_lower}"),
        });
    }
    None
}

fn host_matches_allowed_domains(host_header: &str, allowed_domains: &[String]) -> bool {
    let Ok(parsed_host) = reqwest::Url::parse(&format!("http://{host_header}")) else {
        return false;
    };
    let Some(req_host) = parsed_host.host_str() else {
        return false;
    };
    let req_host_lower = req_host.to_ascii_lowercase();
    let req_port = parsed_host.port();

    for allowed in allowed_domains {
        let Ok(u) = reqwest::Url::parse(allowed) else {
            continue;
        };
        let Some(allowed_host) = u.host_str() else {
            continue;
        };
        if !allowed_host.eq_ignore_ascii_case(&req_host_lower) {
            continue;
        }
        let default_port = if u.scheme() == "https" { 443 } else { 80 };
        let allowed_effective_port = u.port().unwrap_or(default_port);
        match req_port {
            None => {
                // Standard reverse proxies omit default port in Host header (e.g. Host: sp.example.com)
                if u.port().is_none() {
                    return true;
                }
            }
            Some(p) => {
                if p == allowed_effective_port {
                    return true;
                }
            }
        }
    }
    false
}

fn origin_matches_allowed_domains(origin_header: &str, allowed_domains: &[String]) -> bool {
    let Ok(norm) = normalize_allowed_domain(origin_header) else {
        return false;
    };
    allowed_domains.iter().any(|d| d == &norm)
}

/// 3-layer MCP access gate:
/// 1. Secret random path prefix (mismatch -> generic 404 to hide MCP existence)
/// 2. Host allowlist (loopback OR strictly manual `allowedDomains`)
/// 3. Enabled flag + Bearer token (static 64-hex token OR OAuth 2.1 access token) + Origin + protocol version
async fn access(st: &App, prefix: &str, headers: &HeaderMap, is_sse: bool) -> Result<McpAuthConfig, Response> {
    if let Some(error) = crate::storage_fault() {
        return Err(http_error(StatusCode::SERVICE_UNAVAILABLE, &error));
    }
    let cfg = get_auth(st)
        .await
        .map_err(|e| http_error(StatusCode::SERVICE_UNAVAILABLE, &e))?;

    // Layer 1: Constant-time secret prefix verification -> generic 404 on mismatch
    if !constant_time_eq(prefix.as_bytes(), cfg.path_prefix.as_bytes()) {
        return Err(not_found_response());
    }

    // Layer 2: Host check (loopback OR explicitly added remote domains only)
    let Some(host_val) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) else {
        return Err(http_error(StatusCode::FORBIDDEN, "缺少 Host 请求头"));
    };
    let is_local_host = loopback_url(&format!("http://{host_val}"));
    if !is_local_host && !host_matches_allowed_domains(host_val, &cfg.allowed_domains) {
        return Err(http_error(
            StatusCode::FORBIDDEN,
            "当前域名未加入 MCP 白名单，仅允许本机或已手动添加的域名连接",
        ));
    }

    // Layer 3: Enabled check + Bearer token (Static Bearer OR OAuth 2.1 access_token)
    if crate::get_settings()["mcpEnabled"] != true {
        return Err(http_error(StatusCode::FORBIDDEN, "请先开启 MCP"));
    }
    let expected_auth = format!("Bearer {}", cfg.token);
    let provided = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let static_ok = constant_time_eq(provided.as_bytes(), expected_auth.as_bytes());
    let oauth_origin = if static_ok {
        None
    } else if let Some(raw_token) = provided.strip_prefix("Bearer ").map(str::trim) {
        crate::mcp_oauth::verify_access_token(st, raw_token, &cfg.path_prefix).await
    } else {
        None
    };

    if !static_ok && oauth_origin.is_none() {
        let mut resp = http_error(StatusCode::UNAUTHORIZED, "MCP 认证失败或需要 OAuth 授权");
        let www = crate::mcp_oauth::www_authenticate_header(st, headers, &cfg, is_sse);
        if let Ok(val) = HeaderValue::from_str(&www) {
            resp.headers_mut().insert(header::WWW_AUTHENTICATE, val);
        }
        resp.headers_mut().insert(
            header::ACCESS_CONTROL_EXPOSE_HEADERS,
            HeaderValue::from_static("WWW-Authenticate, Mcp-Session-Id"),
        );
        return Err(resp);
    }

    if let Some(origin) = headers.get(header::ORIGIN) {
        let ok = origin.to_str().ok().is_some_and(|val| {
            loopback_url(val)
                || origin_matches_allowed_domains(val, &cfg.allowed_domains)
                || oauth_origin
                    .as_deref()
                    .is_some_and(|granted| !granted.is_empty() && granted.eq_ignore_ascii_case(val.trim_end_matches('/')))
        });
        if !ok {
            return Err(http_error(StatusCode::FORBIDDEN, "不允许此来源访问 MCP"));
        }
    }

    if let Some(version) = headers.get("mcp-protocol-version") {
        if !version
            .to_str()
            .ok()
            .is_some_and(|v| SUPPORTED_PROTOCOL_VERSIONS.contains(&v))
        {
            return Err(http_error(StatusCode::BAD_REQUEST, "MCP 协议版本不支持"));
        }
    }
    Ok(cfg)
}

fn accepts(headers: &HeaderMap, kind: &str) -> bool {
    headers
        .get("accept")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            v.split(',')
                .any(|part| part.trim().split(';').next() == Some(kind))
        })
}

fn parse(bytes: &Bytes) -> Result<Value, Response> {
    let value: Value = serde_json::from_slice(bytes).map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            Json(rpc_error(Value::Null, -32700, "JSON parse error")),
        )
            .into_response()
    })?;
    let response = value.get("id").is_some()
        && (value.get("result").is_some() ^ value.get("error").is_some());
    if !value.is_object() || value["jsonrpc"] != "2.0" || (!value["method"].is_string() && !response)
    {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(rpc_error(Value::Null, -32600, "Invalid JSON-RPC request")),
        )
            .into_response());
    }
    if value
        .get("id")
        .is_some_and(|v| !v.is_string() && !v.is_number() && !v.is_null())
    {
        return Err(http_error(StatusCode::BAD_REQUEST, "Invalid request ID"));
    }
    if value.get("params").is_some_and(|v| !v.is_object()) {
        return Err(http_error(
            StatusCode::BAD_REQUEST,
            "params must be an object",
        ));
    }
    Ok(value)
}

async fn create(
    st: &App,
    legacy: bool,
    output: Option<mpsc::Sender<Value>>,
) -> Result<Arc<Session>, Response> {
    let mut sessions = st.mcp_http.sessions.lock().await;
    sessions.retain(|_, s| {
        !s.closed.load(Ordering::SeqCst)
            && s.output.as_ref().is_none_or(|tx| !tx.is_closed())
            && s.touched.lock().unwrap().elapsed() < MCP_SESSION_IDLE_TTL
    });
    if sessions.len() >= MAX_MCP_SESSIONS {
        if let Some(oldest_id) = sessions
            .iter()
            .min_by_key(|(_, s)| *s.touched.lock().unwrap())
            .map(|(k, _)| k.clone())
        {
            if let Some(old) = sessions.remove(&oldest_id) {
                old.closed.store(true, Ordering::SeqCst);
            }
        }
    }
    let s = Arc::new(Session {
        id: uuid::Uuid::new_v4().to_string(),
        legacy,
        hello: AtomicBool::new(false),
        initialized: AtomicBool::new(false),
        closed: AtomicBool::new(false),
        version: std::sync::Mutex::new("2024-11-05".into()),
        touched: std::sync::Mutex::new(Instant::now()),
        output,
        tasks: Mutex::new(HashMap::new()),
    });
    sessions.insert(s.id.clone(), s.clone());
    Ok(s)
}

async fn find(
    st: &App,
    id: Option<&str>,
    legacy: bool,
    headers: &HeaderMap,
) -> Result<Arc<Session>, Response> {
    let id = id.ok_or_else(|| http_error(StatusCode::BAD_REQUEST, "缺少 MCP 会话 ID"))?;
    let session = st
        .mcp_http
        .sessions
        .lock()
        .await
        .get(id)
        .cloned()
        .filter(|s| {
            s.legacy == legacy
                && !s.closed.load(Ordering::SeqCst)
                && s.touched.lock().unwrap().elapsed() < MCP_SESSION_IDLE_TTL
        })
        .ok_or_else(|| http_error(StatusCode::NOT_FOUND, "MCP 会话已结束，请重新连接"))?;
    if let Some(version) = headers
        .get("mcp-protocol-version")
        .and_then(|v| v.to_str().ok())
    {
        if session.hello.load(Ordering::SeqCst)
            && version != session.version.lock().unwrap().as_str()
        {
            return Err(http_error(
                StatusCode::BAD_REQUEST,
                "协议版本与会话不一致",
            ));
        }
    }
    *session.touched.lock().unwrap() = Instant::now();
    Ok(session)
}

async fn dispatch(st: App, session: Arc<Session>, request: Value) -> Option<Value> {
    if !request["method"].is_string() {
        return None;
    }
    let method = request["method"].as_str().unwrap_or("");
    let params = request.get("params").cloned().unwrap_or(json!({}));
    if method == "notifications/initialized" {
        if session.hello.load(Ordering::SeqCst) {
            session.initialized.store(true, Ordering::SeqCst);
        }
        return None;
    }
    if method == "notifications/cancelled" {
        if let Some(id) = params.get("requestId") {
            if let Some(cancel) = session.tasks.lock().await.get(&id.to_string()) {
                cancel.send_replace(true);
            }
        }
        return None;
    }
    let id = request.get("id")?.clone();
    let result = match method {
        "initialize" => {
            if session.hello.swap(true, Ordering::SeqCst) {
                return Some(rpc_error(id, -32600, "Already initialized"));
            }
            let result = crate::mcp::initialize_result(&params);
            *session.version.lock().unwrap() = result["protocolVersion"].as_str().unwrap().into();
            result
        }
        "ping" => json!({}),
        _ if !session.initialized.load(Ordering::SeqCst) => {
            return Some(rpc_error(id, -32600, "Client must initialize first"))
        }
        "tools/list" => crate::mcp::listed_tools(),
        "tools/call" => {
            let Some(name) = params["name"].as_str().map(str::to_string) else {
                return Some(rpc_error(id, -32602, "Missing tool name"));
            };
            let args = params.get("arguments").cloned().unwrap_or(json!({}));
            if !args.is_object() {
                return Some(rpc_error(id, -32602, "arguments must be an object"));
            }
            if !crate::operations::schemas()
                .iter()
                .any(|t| t["name"] == name)
            {
                return Some(crate::mcp::tool_response(
                    id,
                    Err(format!("未知 MCP 工具 {name}")),
                ));
            }
            let key = id.to_string();
            let (mut tasks, (cancel, mut stopped)) =
                (session.tasks.lock().await, watch::channel(false));
            if tasks.contains_key(&key) {
                return Some(rpc_error(id, -32600, "Duplicate active request ID"));
            }
            if tasks.len() >= 32 {
                return Some(rpc_error(id, -32000, "Too many pending calls"));
            }
            tasks.insert(key.clone(), cancel);
            drop(tasks);
            let (sender, receiver) = oneshot::channel();
            let own = session.clone();
            let response_id = id.clone();
            tokio::spawn(async move {
                let operation = async {
                    let _permit = st
                        .mcp_http
                        .permits
                        .clone()
                        .acquire_owned()
                        .await
                        .map_err(|_| "MCP 已关闭")?;
                    crate::mcp::context(st)?.call(&name, &args).await
                };
                let response = tokio::select! {
                    result = operation => crate::mcp::tool_response(id.clone(), result),
                    _ = stopped.changed() => rpc_error(id.clone(), -32800, "Request cancelled")
                };
                own.tasks.lock().await.remove(&key);
                let _ = sender.send(response);
            });
            return Some(
                receiver
                    .await
                    .unwrap_or_else(|_| rpc_error(response_id, -32603, "MCP task stopped")),
            );
        }
        _ => return Some(rpc_error(id, -32601, &format!("Method not found: {method}"))),
    };
    Some(json!({"jsonrpc":"2.0","id":id,"result":result}))
}

async fn remember_revoked(st: &App, id: &str) {
    let mut revoked = st.mcp_http.revoked_sessions.lock().await;
    if !revoked.iter().any(|existing| existing == id) {
        if revoked.len() >= MAX_REVOKED_SESSIONS {
            revoked.pop_front();
        }
        revoked.push_back(id.to_string());
    }
}

async fn is_revoked(st: &App, id: &str) -> bool {
    st.mcp_http
        .revoked_sessions
        .lock()
        .await
        .iter()
        .any(|existing| existing == id)
}

async fn find_or_resume_http(
    st: &App,
    id: Option<&str>,
    headers: &HeaderMap,
) -> Result<Arc<Session>, Response> {
    let id = id.ok_or_else(|| http_error(StatusCode::BAD_REQUEST, "缺少 MCP 会话 ID"))?;
    if !valid_session_id(id) {
        return Err(http_error(StatusCode::BAD_REQUEST, "MCP 会话 ID 格式无效"));
    }
    if let Ok(session) = find(st, Some(id), false, headers).await {
        return Ok(session);
    }
    if is_revoked(st, id).await {
        return Err(http_error(
            StatusCode::NOT_FOUND,
            "MCP 会话已关闭，请重新连接",
        ));
    }
    // Request has already passed all 3 security gates in access() (secret prefix + Host/Origin + Bearer token).
    // Transparently rehydrate Streamable HTTP session after server restart, upgrade, or idle eviction
    // so long-lived MCP clients never get stuck on "session not found".
    let protocol_version = headers
        .get("mcp-protocol-version")
        .and_then(|v| v.to_str().ok())
        .filter(|v| SUPPORTED_PROTOCOL_VERSIONS.contains(v))
        .unwrap_or("2025-06-18")
        .to_string();
    let mut sessions = st.mcp_http.sessions.lock().await;
    sessions.retain(|_, s| {
        !s.closed.load(Ordering::SeqCst)
            && s.output.as_ref().is_none_or(|tx| !tx.is_closed())
            && s.touched.lock().unwrap().elapsed() < MCP_SESSION_IDLE_TTL
    });
    if let Some(existing) = sessions.get(id).filter(|s| !s.legacy).cloned() {
        *existing.touched.lock().unwrap() = Instant::now();
        return Ok(existing);
    }
    if sessions.len() >= MAX_MCP_SESSIONS {
        if let Some(oldest_id) = sessions
            .iter()
            .min_by_key(|(_, s)| *s.touched.lock().unwrap())
            .map(|(k, _)| k.clone())
        {
            if let Some(old) = sessions.remove(&oldest_id) {
                old.closed.store(true, Ordering::SeqCst);
            }
        }
    }
    let resumed = Arc::new(Session {
        id: id.to_string(),
        legacy: false,
        hello: AtomicBool::new(true),
        initialized: AtomicBool::new(true),
        closed: AtomicBool::new(false),
        version: std::sync::Mutex::new(protocol_version),
        touched: std::sync::Mutex::new(Instant::now()),
        output: None,
        tasks: Mutex::new(HashMap::new()),
    });
    sessions.insert(resumed.id.clone(), resumed.clone());
    Ok(resumed)
}

pub async fn post(
    State(st): State<App>,
    Path(prefix): Path<String>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Response {
    if let Err(response) = access(&st, &prefix, &headers, false).await {
        return response;
    }
    if headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        != Some("application/json")
    {
        return mark_authed(http_error(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "请发送 application/json",
        ));
    }
    if headers.get("accept").is_some()
        && !accepts(&headers, "application/json")
        && !accepts(&headers, "*/*")
    {
        return mark_authed(http_error(
            StatusCode::NOT_ACCEPTABLE,
            "Accept 必须包含 application/json",
        ));
    }
    let request = match parse(&bytes) {
        Ok(v) => v,
        Err(r) => return mark_authed(r),
    };
    let initialize = request["method"] == "initialize" && request.get("id").is_some();
    let session = if initialize {
        create(&st, false, None).await
    } else {
        find_or_resume_http(
            &st,
            headers.get("mcp-session-id").and_then(|v| v.to_str().ok()),
            &headers,
        )
        .await
    };
    let session = match session {
        Ok(s) => s,
        Err(r) => return mark_authed(r),
    };
    let id = session.id.clone();
    let value = dispatch(st, session, request).await;
    let resp = match value {
        Some(value) => ([("mcp-session-id", id)], Json(value)).into_response(),
        None => StatusCode::ACCEPTED.into_response(),
    };
    mark_authed(resp)
}

pub async fn get(
    State(st): State<App>,
    Path(prefix): Path<String>,
    headers: HeaderMap,
) -> Response {
    if let Err(r) = access(&st, &prefix, &headers, false).await {
        return r;
    }
    mark_authed((StatusCode::METHOD_NOT_ALLOWED, [("allow", "POST, DELETE")]).into_response())
}

pub async fn delete(
    State(st): State<App>,
    Path(prefix): Path<String>,
    headers: HeaderMap,
) -> Response {
    if let Err(r) = access(&st, &prefix, &headers, false).await {
        return r;
    }
    let session = match find(
        &st,
        headers.get("mcp-session-id").and_then(|v| v.to_str().ok()),
        false,
        &headers,
    )
    .await
    {
        Ok(s) => s,
        Err(r) => return mark_authed(r),
    };
    session.closed.store(true, Ordering::SeqCst);
    for cancel in session.tasks.lock().await.values() {
        cancel.send_replace(true);
    }
    st.mcp_http.sessions.lock().await.remove(&session.id);
    remember_revoked(&st, &session.id).await;
    mark_authed(StatusCode::NO_CONTENT.into_response())
}

pub async fn sse(
    State(st): State<App>,
    Path(prefix): Path<String>,
    headers: HeaderMap,
) -> Response {
    let cfg = match access(&st, &prefix, &headers, true).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    if !accepts(&headers, "text/event-stream") {
        return http_error(
            StatusCode::NOT_ACCEPTABLE,
            "Accept 必须包含 text/event-stream",
        );
    }
    let (tx, rx) = mpsc::channel(64);
    let session = match create(&st, true, Some(tx)).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let mount = st.auth.mcp_mount();
    let endpoint = format!("{mount}/{}/mcp/messages?sessionId={}", cfg.path_prefix, session.id);
    let stream = futures_util::stream::unfold(
        (Some(endpoint), rx, session, st),
        |(mut first, mut rx, session, st)| async move {
            if let Some(endpoint) = first.take() {
                return Some((
                    Ok::<Event, Infallible>(Event::default().event("endpoint").data(endpoint)),
                    (first, rx, session, st),
                ));
            }
            loop {
                if session.closed.load(Ordering::SeqCst)
                    || crate::get_settings()["mcpEnabled"] != true
                {
                    return None;
                }
                tokio::select! {
                    value = rx.recv() => {
                        let value = value?;
                        return Some((Ok(Event::default().event("message").data(value.to_string())), (first, rx, session, st)));
                    },
                    _ = tokio::time::sleep(Duration::from_secs(10)) => {
                        *session.touched.lock().unwrap() = Instant::now();
                    }
                }
            }
        },
    );
    let mut response = Sse::new(stream)
        .keep_alive(KeepAlive::new().interval(Duration::from_secs(5)))
        .into_response();
    response
        .headers_mut()
        .insert("x-accel-buffering", HeaderValue::from_static("no"));
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-cache, no-transform"),
    );
    mark_authed(response)
}

pub async fn messages(
    State(st): State<App>,
    Path(prefix): Path<String>,
    Query(query): Query<HashMap<String, String>>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Response {
    if let Err(r) = access(&st, &prefix, &headers, true).await {
        return r;
    }
    if headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        != Some("application/json")
    {
        return mark_authed(http_error(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "请发送 application/json",
        ));
    }
    let session = match find(
        &st,
        query.get("sessionId").map(String::as_str),
        true,
        &headers,
    )
    .await
    {
        Ok(s) => s,
        Err(r) => return mark_authed(r),
    };
    let request = match parse(&bytes) {
        Ok(r) => r,
        Err(r) => return mark_authed(r),
    };
    let id = request.get("id").cloned();
    let key = id.as_ref().map(Value::to_string);
    if let Some(key) = key {
        if session.tasks.lock().await.contains_key(&key) {
            return mark_authed(
                (
                    StatusCode::BAD_REQUEST,
                    Json(rpc_error(id.unwrap(), -32600, "Duplicate active request ID")),
                )
                    .into_response(),
            );
        }
    }
    tokio::spawn(async move {
        if let Some(value) = dispatch(st, session.clone(), request).await {
            if let Some(output) = &session.output {
                let _ = output.send(value).await;
            }
        }
    });
    mark_authed(StatusCode::ACCEPTED.into_response())
}

pub fn endpoint_pair_with_mount(base: &str, mount: &str, prefix: &str, token: &str) -> (Value, Value) {
    let base = base.trim_end_matches('/');
    let mount = mount.trim_end_matches('/');
    let headers = json!({"Authorization": format!("Bearer {token}")});
    let http = json!({
        "type": "http",
        "url": format!("{base}{mount}/{prefix}/mcp"),
        "headers": headers
    });
    let sse = json!({
        "type": "sse",
        "url": format!("{base}{mount}/{prefix}/mcp/sse"),
        "headers": headers
    });
    (http, sse)
}

pub fn endpoint_pair(base: &str, prefix: &str, token: &str) -> (Value, Value) {
    endpoint_pair_with_mount(base, "", prefix, token)
}

/// Strictly generates MCP configurations using ONLY local loopback (`127.0.0.1:<port>`)
/// and explicitly user-added `allowedDomains`. Never inspects HTTP Host or browser URL.
pub async fn configuration(st: &App, transport: &str) -> Result<Value, String> {
    let port = crate::load_json("runtime.json")
        .and_then(|v| v["port"].as_u64())
        .filter(|p| *p > 0 && *p <= 65535)
        .unwrap_or_else(|| {
            let p = crate::web_auth::load_auth().port as u64;
            if p > 0 { p } else { 3737 }
        });
    let cfg = get_auth(st).await?;
    let mount = st.auth.mcp_mount();
    let local_base = st
        .auth
        .shared_base_url()
        .map(str::to_string)
        .unwrap_or_else(|| format!("http://127.0.0.1:{port}"));
    let (http, sse) = endpoint_pair_with_mount(&local_base, mount, &cfg.path_prefix, &cfg.token);
    let cli_local = json!({
        "type": "cli",
        "url": format!("{}{mount}/{}/cli", local_base.trim_end_matches('/'), cfg.path_prefix)
    });

    let remote_endpoints: Vec<Value> = cfg
        .allowed_domains
        .iter()
        .map(|origin| {
            let (r_http, r_sse) = endpoint_pair_with_mount(origin, mount, &cfg.path_prefix, &cfg.token);
            let r_cli = json!({
                "type": "cli",
                "url": format!("{}{mount}/{}/cli", origin.trim_end_matches('/'), cfg.path_prefix)
            });
            json!({
                "origin": origin,
                "http": r_http,
                "sse": r_sse,
                "cli": r_cli
            })
        })
        .collect();

    match transport {
        "http" => Ok(http),
        "sse" => Ok(sse),
        "cli" => Ok(cli_local),
        "all" => {
            let mut value = json!({
                "enabled": crate::get_settings()["mcpEnabled"] == true,
                "backgroundActive": st.mcp_http.background.load(Ordering::SeqCst),
                "supported": if cfg!(target_os = "android") { vec!["http", "sse", "cli"] } else { vec!["stdio", "http", "sse", "cli"] },
                "pathPrefix": cfg.path_prefix,
                "mcpMount": mount,
                "embeddedMode": st.auth.is_embedded(),
                "allowedDomains": cfg.allowed_domains,
                "localBaseUrl": local_base,
                "http": http,
                "sse": sse,
                "cli": cli_local,
                "remoteEndpoints": remote_endpoints
            });
            if !cfg!(target_os = "android") {
                value["stdio"] = crate::mcp_runtime::configuration()?;
            }
            Ok(value)
        }
        _ => Err("请选择 STDIO、HTTP 或 SSE".into()),
    }
}

pub async fn sync_background(st: &App) -> Result<(), String> {
    let mcp_enabled = crate::get_settings()["mcpEnabled"] == true;
    let web_enabled = crate::web_auth::load_auth().enabled;
    let _need_background = mcp_enabled || web_enabled;
    #[cfg(target_os = "android")]
    if _need_background != st.mcp_http.background.load(Ordering::SeqCst) || _need_background {
        crate::workspace::android::request(json!({
            "op": "mcp-service",
            "enabled": _need_background,
            "mcpEnabled": mcp_enabled,
            "webEnabled": web_enabled
        }))
        .await?;
        st.mcp_http
            .background
            .store(_need_background, Ordering::SeqCst);
    }
    if !mcp_enabled {
        clear_sessions(st).await;
    }
    Ok(())
}

async fn next_event(
    response: &mut reqwest::Response,
    buffer: &mut String,
) -> Result<(String, String), String> {
    loop {
        if let Some(end) = buffer.find("\n\n") {
            let block = buffer[..end].to_string();
            buffer.drain(..end + 2);
            let event = block
                .lines()
                .find_map(|line| line.strip_prefix("event:"))
                .unwrap_or("message")
                .trim()
                .to_string();
            let data = block
                .lines()
                .filter_map(|line| line.strip_prefix("data:"))
                .map(str::trim_start)
                .collect::<Vec<_>>()
                .join("\n");
            if !data.is_empty() {
                return Ok((event, data));
            }
            continue;
        }
        let bytes = response
            .chunk()
            .await
            .map_err(|e| e.to_string())?
            .ok_or("SSE 连接已关闭")?;
        buffer.push_str(&String::from_utf8_lossy(&bytes).replace('\r', ""));
    }
}

pub async fn test(st: &App, transport: &str) -> Result<Value, String> {
    let config = configuration(st, transport).await?;
    let url = config["url"].as_str().ok_or("MCP URL 不可用")?;
    let auth = config["headers"]["Authorization"]
        .as_str()
        .ok_or("缺少连接密钥")?;
    let client = reqwest::Client::builder()
        .no_proxy()
        .connect_timeout(Duration::from_secs(2))
        .build()
        .map_err(|e| e.to_string())?;
    let initialize = json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"shellpilot-connection-test","version":"1"}}});
    let notify = json!({"jsonrpc":"2.0","method":"notifications/initialized"});
    let list = json!({"jsonrpc":"2.0","id":2,"method":"tools/list"});
    let request = |url: &str, body: &Value| {
        client
            .post(url)
            .header("Authorization", auth)
            .header("Accept", "application/json, text/event-stream")
            .json(body)
    };
    let (init, tools) = if transport == "http" {
        let response = request(url, &initialize)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if !response.status().is_success() {
            return Err(format!("HTTP MCP 初始化失败：{}", response.status()));
        }
        let session = response
            .headers()
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok())
            .ok_or("未返回 MCP 会话")?
            .to_string();
        let init: Value = response.json().await.map_err(|e| e.to_string())?;
        let notify_response = request(url, &notify)
            .header("mcp-session-id", &session)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if notify_response.status() != reqwest::StatusCode::ACCEPTED {
            return Err("MCP 初始化通知未接受".into());
        }
        let tools: Value = request(url, &list)
            .header("mcp-session-id", &session)
            .send()
            .await
            .map_err(|e| e.to_string())?
            .json()
            .await
            .map_err(|e| e.to_string())?;
        let _ = client
            .delete(url)
            .header("Authorization", auth)
            .header("mcp-session-id", session)
            .send()
            .await;
        (init, tools)
    } else if transport == "sse" {
        let mut stream = client
            .get(url)
            .header("Authorization", auth)
            .header("Accept", "text/event-stream")
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if !stream.status().is_success() {
            return Err(format!("SSE MCP 连接失败：{}", stream.status()));
        }
        let mut buffer = String::new();
        let (event, endpoint) = next_event(&mut stream, &mut buffer).await?;
        if event != "endpoint" {
            return Err("SSE 未返回消息地址".into());
        }
        let endpoint = reqwest::Url::parse(url)
            .map_err(|e| e.to_string())?
            .join(&endpoint)
            .map_err(|e| e.to_string())?
            .to_string();
        if request(&endpoint, &initialize)
            .send()
            .await
            .map_err(|e| e.to_string())?
            .status()
            != reqwest::StatusCode::ACCEPTED
        {
            return Err("SSE 初始化未接受".into());
        }
        let (_, value) = next_event(&mut stream, &mut buffer).await?;
        let init: Value = serde_json::from_str(&value).map_err(|e| e.to_string())?;
        request(&endpoint, &notify)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        request(&endpoint, &list)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        let (_, value) = next_event(&mut stream, &mut buffer).await?;
        let tools: Value = serde_json::from_str(&value).map_err(|e| e.to_string())?;
        (init, tools)
    } else {
        return Err("不支持的网络传输类型".into());
    };
    if init.get("error").is_some() || tools.get("error").is_some() {
        return Err("MCP 初始化或工具发现失败".into());
    }
    let count = tools["result"]["tools"]
        .as_array()
        .ok_or("MCP 未返回工具列表")?
        .len();
    Ok(json!({
        "tools": count,
        "protocolVersion": init["result"]["protocolVersion"],
        "transport": transport
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_and_rejects_invalid_domains() {
        assert_eq!(
            normalize_allowed_domain("HTTPS://SP.Example.COM/").unwrap(),
            "https://sp.example.com"
        );
        assert_eq!(
            normalize_allowed_domain("https://sp.example.com:443").unwrap(),
            "https://sp.example.com"
        );
        assert_eq!(
            normalize_allowed_domain("https://sp.example.com:8443/").unwrap(),
            "https://sp.example.com:8443"
        );
        assert_eq!(
            normalize_allowed_domain("http://10.0.0.5:3737").unwrap(),
            "http://10.0.0.5:3737"
        );
        assert!(normalize_allowed_domain("sp.example.com").is_err());
        assert!(normalize_allowed_domain("https://sp.example.com/sub").is_err());
        assert!(normalize_allowed_domain("https://*.example.com").is_err());
        assert!(normalize_allowed_domain("http://127.0.0.1:3737").is_err());
        assert!(normalize_allowed_domain("http://localhost:3737").is_err());
    }

    #[test]
    fn host_allowlist_matching_is_exact() {
        let domains = vec![
            "https://sp.example.com".to_string(),
            "https://panel.example.com:8443".to_string(),
        ];
        assert!(host_matches_allowed_domains("sp.example.com", &domains));
        assert!(host_matches_allowed_domains("SP.EXAMPLE.COM:443", &domains));
        assert!(!host_matches_allowed_domains("sp.example.com:8443", &domains));
        assert!(host_matches_allowed_domains("panel.example.com:8443", &domains));
        assert!(!host_matches_allowed_domains("panel.example.com", &domains));
        assert!(!host_matches_allowed_domains("evil.example.com", &domains));
    }

    #[test]
    fn adding_domain_preserves_sessions_while_removing_or_rotating_invalidates() {
        let base = McpAuthConfig {
            token: "a".repeat(64),
            path_prefix: "p".repeat(36),
            allowed_domains: vec!["https://a.example.com".into()],
        };
        let added = McpAuthConfig {
            allowed_domains: vec!["https://a.example.com".into(), "https://b.example.com".into()],
            ..base.clone()
        };
        let removed = McpAuthConfig {
            allowed_domains: vec!["https://b.example.com".into()],
            ..base.clone()
        };
        let rotated = McpAuthConfig {
            token: "b".repeat(64),
            ..base.clone()
        };
        assert!(!should_invalidate_sessions(&base, &added));
        assert!(should_invalidate_sessions(&base, &removed));
        assert!(should_invalidate_sessions(&base, &rotated));
    }

    #[tokio::test]
    async fn streamable_http_session_auto_resumes_unless_revoked() {
        let st = crate::AppState::new();
        let headers = HeaderMap::new();
        let resumed = find_or_resume_http(&st, Some("sess-after-restart-123"), &headers)
            .await
            .expect("authenticated post-restart session should resume");
        assert_eq!(resumed.id, "sess-after-restart-123");
        assert!(resumed.hello.load(Ordering::SeqCst));
        assert!(resumed.initialized.load(Ordering::SeqCst));

        // Explicitly deleted sessions must not silently resume
        st.mcp_http.sessions.lock().await.remove("sess-after-restart-123");
        remember_revoked(&st, "sess-after-restart-123").await;
        let err = find_or_resume_http(&st, Some("sess-after-restart-123"), &headers).await;
        assert!(err.is_err());
    }
}
