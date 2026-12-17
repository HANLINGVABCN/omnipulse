//! Stateless CLI HTTP API & independent scoped CLI token management.
//!
//! Security model:
//! - Mounted under the same high-entropy 36-char path prefix (`/{prefix}/cli/...` and `/shellpilot/{prefix}/cli/...`).
//! - Uses dedicated `spcli_...` tokens stored ONLY as SHA-256 hashes in `cli-tokens.json` (0600).
//! - Strictly isolated from the static MCP Bearer token: revoking a CLI token never disrupts MCP clients,
//!   and CLI tokens can be individually scoped to read-only, a subset of authorized hosts, and a short TTL.
//! - Reuses `ToolContext::call`, enforcing ShellPilot's command safety blacklist, approval mode, and audit trail.

use crate::auth_crypto::{constant_time_eq, random_hex, random_urlsafe, sha256_hex};
use crate::mcp_http;
use crate::tool_runtime::ToolContext;
use crate::web_auth::unix_now;
use axum::{
    body::Bytes,
    extract::{Path, State},
    http::{HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::Arc;
use tokio::sync::{Mutex, Semaphore};

type App = Arc<crate::AppState>;

pub const CLI_TOKENS_FILE: &str = "cli-tokens.json";
const MAX_CLI_TOKENS: usize = 32;
const MCP_AUTHED_HEADER: &str = "x-shellpilot-mcp-authed";

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CliTokenRecord {
    pub id: String,
    pub name: String,
    pub token_hash: String,
    pub token_preview: String,
    #[serde(default)]
    pub read_only: bool,
    #[serde(default)]
    pub host_ids: Option<Vec<String>>,
    pub created_at: u64,
    #[serde(default)]
    pub expires_at: Option<u64>,
    #[serde(default)]
    pub last_used_at: Option<u64>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CliTokenStore {
    #[serde(default)]
    tokens: Vec<CliTokenRecord>,
}

pub struct CliHub {
    store_lock: Mutex<()>,
    permits: Arc<Semaphore>,
}

impl CliHub {
    pub fn new() -> Self {
        Self {
            store_lock: Mutex::new(()),
            permits: Arc::new(Semaphore::new(6)),
        }
    }
}

fn load_store_unlocked() -> Result<CliTokenStore, String> {
    if let Some(val) = crate::load_json(CLI_TOKENS_FILE) {
        if let Ok(parsed) = serde_json::from_value::<CliTokenStore>(val) {
            return Ok(parsed);
        }
    }
    Ok(CliTokenStore::default())
}

fn save_store_unlocked(store: &CliTokenStore) -> Result<(), String> {
    let val = serde_json::to_value(store).map_err(|e| e.to_string())?;
    crate::save_json(CLI_TOKENS_FILE, &val);
    if let Some(err) = crate::storage_fault() {
        return Err(err);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(
            crate::data_dir().join(CLI_TOKENS_FILE),
            std::fs::Permissions::from_mode(0o600),
        );
    }
    Ok(())
}

fn mark_authed(mut resp: Response) -> Response {
    resp.headers_mut()
        .insert(MCP_AUTHED_HEADER, HeaderValue::from_static("1"));
    resp
}

fn cli_error(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({ "ok": false, "error": message }))).into_response()
}

fn not_found() -> Response {
    (StatusCode::NOT_FOUND, Json(json!({ "error": "not found" }))).into_response()
}

fn public_record(rec: &CliTokenRecord, now: u64) -> Value {
    let expired = rec.expires_at.is_some_and(|exp| exp <= now);
    json!({
        "id": rec.id,
        "name": rec.name,
        "tokenPreview": rec.token_preview,
        "readOnly": rec.read_only,
        "hostIds": rec.host_ids,
        "createdAt": rec.created_at,
        "expiresAt": rec.expires_at,
        "lastUsedAt": rec.last_used_at,
        "expired": expired
    })
}

async fn verify_cli_access(
    st: &App,
    prefix: &str,
    headers: &HeaderMap,
) -> Result<(CliTokenRecord, ToolContext), Response> {
    if let Some(error) = crate::storage_fault() {
        return Err(cli_error(StatusCode::SERVICE_UNAVAILABLE, &error));
    }
    let cfg = mcp_http::get_auth(st)
        .await
        .map_err(|e| cli_error(StatusCode::SERVICE_UNAVAILABLE, &e))?;

    // Layer 1: Constant-time secret prefix -> generic 404 on mismatch
    if !constant_time_eq(prefix.as_bytes(), cfg.path_prefix.as_bytes()) {
        return Err(not_found());
    }

    // Layer 2: Host allowlist (loopback OR manual allowedDomains)
    if mcp_http::resolve_public_origin(headers, &cfg.allowed_domains).is_none() {
        return Err(cli_error(
            StatusCode::FORBIDDEN,
            "当前域名未加入白名单，仅允许本机或已手动添加的域名调用 CLI",
        ));
    }

    // Layer 3: Global MCP/Agent switch + dedicated CLI Bearer token (spcli_...)
    if crate::get_settings()["mcpEnabled"] != true {
        return Err(cli_error(StatusCode::FORBIDDEN, "请先在设置中开启外部 Agent 接口"));
    }

    let provided = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim)
        .unwrap_or("");
    if !provided.starts_with("spcli_") || provided.len() < 32 {
        return Err(cli_error(
            StatusCode::UNAUTHORIZED,
            "CLI 令牌无效（请使用在 CLI 页面签发的独立 spcli_ 令牌）",
        ));
    }
    let hash = sha256_hex(provided.as_bytes());
    let now = unix_now();

    let matched = {
        let _guard = st.mcp_cli.store_lock.lock().await;
        let mut store = load_store_unlocked()
            .map_err(|e| cli_error(StatusCode::SERVICE_UNAVAILABLE, &e))?;
        let mut found = None;
        let mut dirty = false;
        for rec in &mut store.tokens {
            if constant_time_eq(rec.token_hash.as_bytes(), hash.as_bytes()) {
                if rec.expires_at.is_some_and(|exp| exp <= now) {
                    return Err(cli_error(StatusCode::UNAUTHORIZED, "CLI 令牌已过期，请重新签发"));
                }
                if rec.last_used_at.map_or(true, |last| now.saturating_sub(last) >= 60) {
                    rec.last_used_at = Some(now);
                    dirty = true;
                }
                found = Some(rec.clone());
                break;
            }
        }
        if dirty {
            let _ = save_store_unlocked(&store);
        }
        found
    };

    let Some(record) = matched else {
        return Err(cli_error(StatusCode::UNAUTHORIZED, "CLI 令牌不存在或已吊销"));
    };

    let mut ctx = crate::mcp::context(st.clone())
        .map_err(|e| cli_error(StatusCode::FORBIDDEN, &e))?;
    if record.read_only {
        ctx.mode = "readonly".into();
    }
    if let Some(ref allowed_hosts) = record.host_ids {
        ctx.scope.retain(|id| allowed_hosts.iter().any(|h| h == id));
    }
    ctx.source = format!("cli:{}", record.name);

    Ok((record, ctx))
}

fn parse_json_obj(bytes: &Bytes) -> Result<Value, Response> {
    if bytes.is_empty() {
        return Ok(json!({}));
    }
    match serde_json::from_slice::<Value>(bytes) {
        Ok(v) if v.is_object() => Ok(v),
        _ => Err(cli_error(StatusCode::BAD_REQUEST, "请发送有效的 JSON 对象")),
    }
}

async fn run_tool(st: &App, ctx: &ToolContext, tool: &str, args: &Value) -> Response {
    if !crate::operations::schemas().iter().any(|t| t["name"] == tool) {
        return mark_authed(cli_error(StatusCode::BAD_REQUEST, &format!("未知工具：{tool}")));
    }
    let Ok(_permit) = st.mcp_cli.permits.clone().acquire_owned().await else {
        return mark_authed(cli_error(StatusCode::SERVICE_UNAVAILABLE, "CLI 服务已关闭"));
    };
    match ctx.call(tool, args).await {
        Ok(result) => mark_authed(Json(json!({ "ok": true, "result": result })).into_response()),
        Err(err) => mark_authed(cli_error(StatusCode::BAD_REQUEST, &err)),
    }
}

// ---------- Public Stateless CLI Endpoints ----------

pub async fn check(
    State(st): State<App>,
    Path(prefix): Path<String>,
    headers: HeaderMap,
) -> Response {
    let (record, ctx) = match verify_cli_access(&st, &prefix, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    mark_authed(
        Json(json!({
            "ok": true,
            "tokenId": record.id,
            "tokenName": record.name,
            "mode": ctx.mode,
            "readOnly": ctx.mode == "readonly",
            "hostsCount": ctx.scope.len(),
            "expiresAt": record.expires_at
        }))
        .into_response(),
    )
}

pub async fn hosts(
    State(st): State<App>,
    Path(prefix): Path<String>,
    headers: HeaderMap,
) -> Response {
    let (_record, ctx) = match verify_cli_access(&st, &prefix, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    match ctx.call("vps_list", &json!({})).await {
        Ok(list) => mark_authed(Json(json!({ "ok": true, "hosts": list })).into_response()),
        Err(err) => mark_authed(cli_error(StatusCode::BAD_REQUEST, &err)),
    }
}

pub async fn action(
    State(st): State<App>,
    Path((prefix, act)): Path<(String, String)>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Response {
    let (_record, ctx) = match verify_cli_access(&st, &prefix, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let body = match parse_json_obj(&bytes) {
        Ok(v) => v,
        Err(r) => return mark_authed(r),
    };
    if act == "call" {
        let Some(tool) = body["tool"].as_str().map(str::trim).filter(|s| !s.is_empty()) else {
            return mark_authed(cli_error(StatusCode::BAD_REQUEST, "缺少 tool 参数"));
        };
        let args = body.get("arguments").cloned().unwrap_or_else(|| json!({}));
        if !args.is_object() {
            return mark_authed(cli_error(StatusCode::BAD_REQUEST, "arguments 必须为对象"));
        }
        return run_tool(&st, &ctx, tool, &args).await;
    }
    let tool = match act.as_str() {
        "exec" => "vps_exec",
        "batch" => "vps_exec_batch",
        "read" => "vps_read_file",
        "write" => "vps_write_file",
        "diagnose" => "vps_diagnose",
        "logs" => "vps_logs",
        "add-host" => "vps_add_host",
        "metrics" => {
            if body.get("host").and_then(Value::as_str).is_some_and(|s| !s.trim().is_empty()) {
                "vps_metrics"
            } else {
                "vps_metrics_batch"
            }
        }
        _ => return mark_authed(cli_error(StatusCode::NOT_FOUND, "不支持的 CLI 操作")),
    };
    run_tool(&st, &ctx, tool, &body).await
}

// ---------- Admin Management APIs (Authenticated Admin Only) ----------

pub async fn admin_list_tokens(st: &App) -> Result<Value, String> {
    let _guard = st.mcp_cli.store_lock.lock().await;
    let store = load_store_unlocked()?;
    let now = unix_now();
    let mut items = store.tokens.clone();
    items.sort_by(|a, b| b.created_at.cmp(&a.created_at));
    let list: Vec<Value> = items.iter().map(|r| public_record(r, now)).collect();
    Ok(json!({ "tokens": list }))
}

pub async fn admin_create_token(st: &App, body: &Value) -> Result<Value, String> {
    let name = body
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(60).collect::<String>())
        .unwrap_or_else(|| "CLI 令牌".to_string());
    if name.chars().any(char::is_control) {
        return Err("令牌名称不能包含控制字符".into());
    }

    let read_only = body.get("readOnly").and_then(Value::as_bool).unwrap_or(false);

    let ttl_hours: Option<u64> = match body.get("ttlHours") {
        None | Some(Value::Null) => None,
        Some(v) => {
            let h = v.as_u64().ok_or("ttlHours 必须为正整数（小时）或留空表示长期")?;
            if h == 0 {
                None
            } else if h > 8760 {
                return Err("有效期最长为 8760 小时（1 年）".into());
            } else {
                Some(h)
            }
        }
    };

    let host_ids: Option<Vec<String>> = match body.get("hostIds") {
        None | Some(Value::Null) => None,
        Some(Value::Array(arr)) => {
            let mut out = Vec::new();
            for item in arr {
                let s = item
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or("hostIds 必须为非空字符串数组")?;
                if !out.iter().any(|e| e == s) {
                    out.push(s.to_string());
                }
            }
            if out.is_empty() {
                return Err("指定机器子集时至少选择一台机器，或留空表示跟随全局范围".into());
            }
            Some(out)
        }
        _ => return Err("hostIds 格式无效".into()),
    };

    let now = unix_now();
    let raw_token = format!("spcli_{}", random_hex(24));
    let preview = format!(
        "{}…{}",
        &raw_token[..12],
        &raw_token[raw_token.len() - 4..]
    );
    let record = CliTokenRecord {
        id: format!("cli_{}", random_urlsafe(12)),
        name,
        token_hash: sha256_hex(raw_token.as_bytes()),
        token_preview: preview,
        read_only,
        host_ids,
        created_at: now,
        expires_at: ttl_hours.map(|h| now + h * 3600),
        last_used_at: None,
    };

    let _guard = st.mcp_cli.store_lock.lock().await;
    let mut store = load_store_unlocked()?;
    // Purge expired tokens before enforcing cap
    store.tokens.retain(|t| t.expires_at.map_or(true, |exp| exp > now));
    if store.tokens.len() >= MAX_CLI_TOKENS {
        return Err(format!("最多同时保留 {MAX_CLI_TOKENS} 个有效 CLI 令牌，请先吊销不再使用的令牌"));
    }
    store.tokens.push(record.clone());
    save_store_unlocked(&store)?;

    Ok(json!({
        "ok": true,
        "token": raw_token,
        "record": public_record(&record, now)
    }))
}

pub async fn admin_revoke_token(st: &App, id: &str) -> Result<Value, String> {
    let _guard = st.mcp_cli.store_lock.lock().await;
    let mut store = load_store_unlocked()?;
    let before = store.tokens.len();
    store.tokens.retain(|t| t.id != id);
    let removed = store.tokens.len() != before;
    if removed {
        save_store_unlocked(&store)?;
    }
    Ok(json!({ "ok": true, "removed": removed }))
}

fn reconcile_store_token_host_ids(
    hosts: &[Value],
    replacements: &[(String, String)],
    inherit_pairs: &[(String, String)],
) -> Result<bool, String> {
    if crate::load_json(CLI_TOKENS_FILE).is_none() {
        return Ok(false);
    }
    let mut store = load_store_unlocked()?;
    let valid_ids: std::collections::HashSet<&str> = hosts
        .iter()
        .filter_map(|h| h.get("id").and_then(Value::as_str))
        .filter(|s| !s.is_empty())
        .collect();
    let mut dirty = false;
    for rec in &mut store.tokens {
        if let Some(ref mut ids) = rec.host_ids {
            if crate::mcp::reconcile_host_id_list(ids, &valid_ids, replacements, inherit_pairs) {
                dirty = true;
            }
        }
    }
    if dirty {
        save_store_unlocked(&store)?;
    }
    Ok(dirty)
}

pub async fn reconcile_token_host_ids(
    st: &App,
    hosts: &[Value],
    replacements: &[(String, String)],
    inherit_pairs: &[(String, String)],
) -> Result<bool, String> {
    let _guard = st.mcp_cli.store_lock.lock().await;
    reconcile_store_token_host_ids(hosts, replacements, inherit_pairs)
}

pub fn reconcile_token_host_ids_sync(
    hosts: &[Value],
    replacements: &[(String, String)],
    inherit_pairs: &[(String, String)],
) -> Result<bool, String> {
    reconcile_store_token_host_ids(hosts, replacements, inherit_pairs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::header;

    #[tokio::test]
    async fn cli_tokens_are_hashed_isolated_from_mcp_and_enforce_downgraded_scope() {
        let _lock = crate::store::TEST_STORE_LOCK.lock().await;
        let dir = crate::store::ensure_test_data_dir();
        let _ = std::fs::remove_file(dir.join(CLI_TOKENS_FILE));
        crate::save_settings(&json!({
            "mcpEnabled": true,
            "mcpReadOnly": false,
            "mcpApprovalMode": "auto",
            "mcpHostIds": ["h1", "h2"]
        }));
        let st = crate::AppState::new();
        *st.hosts.write().await = vec![
            json!({"id": "h1", "name": "node-a", "host": "10.0.0.1"}),
            json!({"id": "h2", "name": "node-b", "host": "10.0.0.2"}),
            json!({"id": "h3", "name": "node-c", "host": "10.0.0.3"}),
        ];
        crate::save_json("hosts.json", &json!([
            {"id": "h1", "name": "node-a", "host": "10.0.0.1"},
            {"id": "h2", "name": "node-b", "host": "10.0.0.2"},
            {"id": "h3", "name": "node-c", "host": "10.0.0.3"}
        ]));
        let cfg = mcp_http::get_auth(&st).await.unwrap();

        // Create read-only CLI token scoped to h1 and h3 (h3 is NOT in global mcpHostIds -> must intersect to only h1)
        let created = admin_create_token(
            &st,
            &json!({
                "name": "lab-readonly",
                "ttlHours": 1,
                "readOnly": true,
                "hostIds": ["h1", "h3"]
            }),
        )
        .await
        .unwrap();
        let raw_tok = created["token"].as_str().unwrap().to_string();
        let tok_id = created["record"]["id"].as_str().unwrap().to_string();
        assert!(raw_tok.starts_with("spcli_"));

        // Disk file must NOT contain plaintext token
        let on_disk = std::fs::read_to_string(dir.join(CLI_TOKENS_FILE)).unwrap();
        assert!(!on_disk.contains(&raw_tok));

        // Static MCP token MUST be rejected by CLI endpoint
        let mut mcp_hdrs = HeaderMap::new();
        mcp_hdrs.insert(header::HOST, HeaderValue::from_static("127.0.0.1:3737"));
        mcp_hdrs.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {}", cfg.token)).unwrap(),
        );
        let rejected = check(State(st.clone()), Path(cfg.path_prefix.clone()), mcp_hdrs).await;
        assert_eq!(rejected.status(), StatusCode::UNAUTHORIZED);

        // Valid CLI token passes check with downgraded mode=readonly and intersected scope=1 host
        let mut cli_hdrs = HeaderMap::new();
        cli_hdrs.insert(header::HOST, HeaderValue::from_static("127.0.0.1:3737"));
        cli_hdrs.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {raw_tok}")).unwrap(),
        );
        let ok_resp = check(State(st.clone()), Path(cfg.path_prefix.clone()), cli_hdrs.clone()).await;
        assert_eq!(ok_resp.status(), StatusCode::OK);
        let ok_json: Value = serde_json::from_slice(
            &axum::body::to_bytes(ok_resp.into_body(), 64 * 1024).await.unwrap(),
        )
        .unwrap();
        assert_eq!(ok_json["ok"], true);
        assert_eq!(ok_json["mode"], "readonly");
        assert_eq!(ok_json["hostsCount"], 1);

        // Hosts endpoint returns only h1
        let hosts_resp = hosts(State(st.clone()), Path(cfg.path_prefix.clone()), cli_hdrs.clone()).await;
        assert_eq!(hosts_resp.status(), StatusCode::OK);
        let hosts_json: Value = serde_json::from_slice(
            &axum::body::to_bytes(hosts_resp.into_body(), 64 * 1024).await.unwrap(),
        )
        .unwrap();
        assert_eq!(hosts_json["hosts"].as_array().unwrap().len(), 1);
        assert_eq!(hosts_json["hosts"][0]["id"], "h1");

        // Revoking token immediately blocks access
        admin_revoke_token(&st, &tok_id).await.unwrap();
        let after_revoke = check(State(st.clone()), Path(cfg.path_prefix.clone()), cli_hdrs).await;
        assert_eq!(after_revoke.status(), StatusCode::UNAUTHORIZED);
    }
}
