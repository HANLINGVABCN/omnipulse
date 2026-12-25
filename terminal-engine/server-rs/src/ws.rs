// WebSocket 协议层（对应 index.js 的 handleWs / wss.connection）
use crate::pool;
use crate::AppState;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

type Subs = Arc<tokio::sync::Mutex<HashMap<String, JoinHandle<()>>>>;

const WS_MAX_MESSAGE_BYTES: usize = 4 * 1024 * 1024;
const WS_OUTBOUND_CAPACITY: usize = 2048;
const WS_MAX_CONCURRENT_ATTACHES: usize = 16;
const WS_MAX_TERM_INPUT_BYTES: usize = 256 * 1024;

/// Non-blocking bounded enqueue: returns `false` only if the socket outbound task is closed.
/// When a slow client lags behind noisy terminal streams, drops excess messages instead of OOMing.
fn try_send_ws(tx: &mpsc::Sender<String>, msg: String) -> bool {
    match tx.try_send(msg) {
        Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => true,
        Err(mpsc::error::TrySendError::Closed(_)) => false,
    }
}

/// Validates and clamps PTY resize dimensions, rejecting negative/zero/non-integer inputs.
pub(crate) fn parse_resize_dims(m: &Value) -> Option<(u32, u32)> {
    let cols = m.get("cols").and_then(|v| v.as_i64())?;
    let rows = m.get("rows").and_then(|v| v.as_i64())?;
    if cols <= 0 || rows <= 0 {
        return None;
    }
    let cols = (cols.min(u32::MAX as i64) as u32).clamp(20, 400);
    let rows = (rows.min(u32::MAX as i64) as u32).clamp(6, 200);
    Some((cols, rows))
}

pub async fn ws_handler(
    ws: WebSocketUpgrade,
    headers: HeaderMap,
    State(st): State<Arc<AppState>>,
) -> Response {
    if !crate::web_auth::check_ws_origin(&st, &headers) {
        return (StatusCode::FORBIDDEN, "Cross-origin WebSocket rejected").into_response();
    }
    ws.max_message_size(WS_MAX_MESSAGE_BYTES)
        .max_frame_size(WS_MAX_MESSAGE_BYTES)
        .on_upgrade(move |socket| handle_socket(socket, st))
}

async fn handle_socket(socket: WebSocket, st: Arc<AppState>) {
    let (mut ws_tx, mut ws_rx) = socket.split();
    // Bounded per-connection outbound queue prevents OOM on stalled/slow clients.
    let (out_tx, mut out_rx) = mpsc::channel::<String>(WS_OUTBOUND_CAPACITY);
    let out_tx_handler = out_tx.clone();

    let mut all_rx = st.tx_all.subscribe();

    // 全局事件泵（Node: broadcastAll 的投递 + probe 转发）
    let global_pump = tokio::spawn(async move {
        loop {
            match all_rx.recv().await {
                Ok(msg) => {
                    if !try_send_ws(&out_tx, msg) {
                        break;
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(_) => break,
            }
        }
    });

    // 告诉新接入的页面当前进行中的对话（刷新后恢复用）
    {
        let chat_id = { st.agent.lock().await.chat_id.clone() };
        if let Some(chat_id) = chat_id {
            let title = crate::chats::get_chat(crate::CHAT_KEY, &chat_id)
                .map(|c| c.get("title").cloned().unwrap_or(json!("对话")))
                .unwrap_or(json!("对话"));
            let busy = st.agent.lock().await.busy;
            let _ = try_send_ws(
                &out_tx_handler,
                json!({ "type": "chat-meta", "chatId": chat_id, "title": title, "busy": busy }).to_string(),
            );
        }
    }

    // 会话级订阅：sessionId → 转发任务句柄（detach / 关闭时终止）
    let subs: Subs = Arc::new(tokio::sync::Mutex::new(HashMap::new()));
    // SSH handshakes must not hold up keystrokes already queued on this socket.
    let mut attaches: HashMap<String, (String, JoinHandle<()>)> = HashMap::new();

    // 出站泵：out_rx → WebSocket
    let outbound = tokio::spawn(async move {
        while let Some(msg) = out_rx.recv().await {
            if ws_tx.send(Message::Text(msg.into())).await.is_err() {
                break;
            }
        }
    });

    // 入站处理
    while let Some(Ok(msg)) = ws_rx.next().await {
        let text = match msg {
            Message::Text(t) => t.to_string(),
            Message::Binary(b) => String::from_utf8_lossy(&b).to_string(),
            Message::Close(_) => break,
            _ => continue,
        };
        let Ok(m) = serde_json::from_str::<Value>(&text) else { continue };
        let request_type = m["type"].as_str().unwrap_or("").to_string();
        if let Some(error) = crate::storage_fault() {
            if request_type != "chat-stop" {
                let _ = try_send_ws(
                    &out_tx_handler,
                    json!({"type":"storage-error","error":error}).to_string(),
                );
                continue;
            }
        }
        attaches.retain(|_, (_, task)| !task.is_finished());
        if request_type == "attach" {
            let sid = m["sessionId"].as_str().unwrap_or("").to_string();
            let host = m["hostId"].as_str().unwrap_or("").to_string();
            if sid.is_empty() || host.is_empty() || attaches.contains_key(&sid) {
                continue;
            }
            if attaches.len() >= WS_MAX_CONCURRENT_ATTACHES {
                let _ = try_send_ws(
                    &out_tx_handler,
                    json!({"type":"error","message":"同时建立的终端连接过多，请稍后重试","requestType":"attach"}).to_string(),
                );
                continue;
            }
            let state = st.clone();
            let output = out_tx_handler.clone();
            let subscriptions = subs.clone();
            attaches.insert(
                sid,
                (
                    host,
                    tokio::spawn(async move {
                        if let Err(error) = handle_ws(&state, &output, &subscriptions, m).await {
                            let _ = try_send_ws(
                                &output,
                                json!({"type":"error","message":error,"requestType":"attach"}).to_string(),
                            );
                        }
                    }),
                ),
            );
            continue;
        }
        if request_type == "detach" {
            if let Some((_, task)) = attaches.remove(m["sessionId"].as_str().unwrap_or("")) {
                task.abort();
                let _ = task.await;
            }
        } else if request_type == "close-host" {
            let host = m["hostId"].as_str().unwrap_or("");
            let ids: Vec<_> = attaches
                .iter()
                .filter(|(_, (id, _))| id == host)
                .map(|(id, _)| id.clone())
                .collect();
            for id in ids {
                if let Some((_, task)) = attaches.remove(&id) {
                    task.abort();
                    let _ = task.await;
                }
            }
        }
        if let Err(e) = handle_ws(&st, &out_tx_handler, &subs, m).await {
            let _ = try_send_ws(
                &out_tx_handler,
                json!({ "type": "error", "message": e, "requestType": request_type }).to_string(),
            );
        }
    }

    global_pump.abort();
    outbound.abort();
    for (_, (_, task)) in attaches {
        task.abort();
        let _ = task.await;
    }
    // Node: ws.close → 从所有会话的 clients 移除（终止全部订阅即等价）
    for (_, h) in subs.lock().await.drain() {
        h.abort();
    }
}

/// 订阅一个终端会话的输出（Node: s.clients.add(ws)）
async fn subscribe_session(st: &Arc<AppState>, subs: &Subs, sid: &str, out_tx: &mpsc::Sender<String>) {
    let Some(session) = st.sessions.lock().await.get(sid).cloned() else { return };
    let out = out_tx.clone();
    let mut rx = session.tx.subscribe();
    let handle = tokio::spawn(async move {
        loop {
            match rx.recv().await {
                Ok(m) => {
                    if !try_send_ws(&out, m) {
                        break;
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(_) => break,
            }
        }
    });
    let mut map = subs.lock().await;
    if let Some(old) = map.insert(sid.to_string(), handle) {
        old.abort();
    }
}

async fn unsubscribe_session(subs: &Subs, sid: &str) {
    if let Some(h) = subs.lock().await.remove(sid) {
        h.abort();
    }
}

async fn handle_ws(
    st: &Arc<AppState>,
    out_tx: &mpsc::Sender<String>,
    subs: &Subs,
    m: Value,
) -> Result<(), String> {
    let mtype = m.get("type").and_then(|v| v.as_str()).unwrap_or("").to_string();
    // 终端类消息优先按 sessionId 定位会话（兼容旧客户端只带 hostId）
    let skey = m
        .get("sessionId")
        .and_then(|v| v.as_str())
        .or_else(|| m.get("hostId").and_then(|v| v.as_str()))
        .unwrap_or("")
        .to_string();
    match mtype.as_str() {
        "attach" => {
            let sid = m.get("sessionId").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let host_id = m.get("hostId").and_then(|v| v.as_str()).unwrap_or("").to_string();
            if !sid.is_empty() && !host_id.is_empty() {
                let cwd = m.get("cwd").and_then(|v| v.as_str()).map(String::from);
                let (cols, rows) = parse_resize_dims(&m).unwrap_or((120, 30));
                crate::sessions::ensure_session(st, &sid, &host_id, out_tx, cwd.as_deref(), cols, rows).await;
                subscribe_session(st, subs, &sid, out_tx).await;
            }
            Ok(())
        }
        "term-input" => {
            let raw = m.get("data").and_then(|v| v.as_str()).unwrap_or("");
            if raw.len() > WS_MAX_TERM_INPUT_BYTES {
                return Err("单次终端输入过大，请分段粘贴".into());
            }
            let data = raw.as_bytes().to_vec();
            let s = st.sessions.lock().await.get(skey.as_str()).cloned();
            if let Some(s) = s {
                let _ = s.input_tx.try_send(crate::sessions::InputMsg::Data(data));
            }
            Ok(())
        }
        "term-resize" => {
            if let Some((cols, rows)) = parse_resize_dims(&m) {
                let s = st.sessions.lock().await.get(skey.as_str()).cloned();
                if let Some(s) = s {
                    let _ = s.input_tx.try_send(crate::sessions::InputMsg::Resize { cols, rows });
                }
            }
            Ok(())
        }
        "metrics-sub" => {
            let host_id = m.get("hostId").and_then(|v| v.as_str()).unwrap_or("");
            let samples = st.probes.history_tail(host_id, 180);
            let _ = try_send_ws(
                out_tx,
                json!({ "type": "metrics-batch", "hostId": host_id, "samples": samples }).to_string(),
            );
            Ok(())
        }
        "chat" => {
            let id = crate::jobs::submit(st, &m).await?;
            let _ = try_send_ws(out_tx, json!({"type":"chat-accepted","jobId":id}).to_string());
            Ok(())
        }
        "chat-pause" => {
            crate::jobs::pause(st, true).await;
            Ok(())
        }
        "chat-resume" => {
            crate::jobs::pause(st, false).await;
            Ok(())
        }
        "chat-queue-remove" => crate::jobs::edit(st, m["jobId"].as_str().unwrap_or(""), None).await,
        "chat-queue-take" => {
            let job = crate::jobs::take(st, m["jobId"].as_str().unwrap_or("")).await?;
            let _ = try_send_ws(
                out_tx,
                json!({"type":"chat-queue-taken","jobId":job.id,"text":job.text}).to_string(),
            );
            Ok(())
        }
        "chat-queue-edit" => {
            crate::jobs::edit(
                st,
                m["jobId"].as_str().unwrap_or(""),
                Some(m["text"].as_str().unwrap_or("")),
            )
            .await
        }
        "chat-queue-clear" => {
            let mut agent = st.agent.lock().await;
            agent.queue.clear();
            crate::jobs::persist(&agent);
            drop(agent);
            crate::jobs::broadcast(st).await;
            Ok(())
        }
        "chat-clear" => {
            let mut agent = st.agent.lock().await;
            if agent.busy || !agent.queue.is_empty() {
                return Err("请先结束任务并处理队列，再新建对话".into());
            }
            agent.messages.clear();
            agent.chat_id = None;
            agent.busy = false;
            drop(agent);
            st.broadcast_all(&json!({ "type": "chat-cleared" }));
            Ok(())
        }
        "chat-select" => {
            let chat_id = m.get("chatId").and_then(|v| v.as_str()).unwrap_or("");
            if let Some(chat) = crate::chats::get_chat(crate::CHAT_KEY, chat_id) {
                let mut agent = st.agent.lock().await;
                if agent.busy || !agent.queue.is_empty() {
                    return Err("请先停止当前任务并处理队列，再切换对话".into());
                }
                agent.chat_id = chat.get("id").and_then(|v| v.as_str()).map(String::from);
                agent.messages = chat
                    .get("messages")
                    .and_then(|mv| mv.as_array())
                    .cloned()
                    .unwrap_or_default();
            }
            Ok(())
        }
        "agent-scope" => {
            let requested = m
                .get("hostIds")
                .and_then(Value::as_array)
                .map(|ids| ids.iter().filter_map(Value::as_str).map(String::from).collect::<Vec<_>>())
                .unwrap_or_default();
            let scope = crate::operations::normalize_scope(&st.hosts.read().await, &requested);
            let mut agent = st.agent.lock().await;
            if agent.busy {
                return Err("任务执行中不能变更机器范围".into());
            }
            agent.scope = scope.clone();
            drop(agent);
            st.broadcast_all(&json!({"type":"agent-scope","hostIds":scope}));
            Ok(())
        }
        "chat-stop" => {
            let has_queue = {
                let agent = st.agent.lock().await;
                if let Some(cancel) = &agent.cancel {
                    cancel.send_replace(true);
                }
                !agent.queue.is_empty()
            };
            crate::jobs::pause(st, has_queue).await;
            Ok(())
        }
        "tool-approve" => {
            let req_id = m.get("reqId").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let remember = m.get("remember").and_then(|v| v.as_bool()).unwrap_or(false);
            if let Some(command) = crate::approvals::resolve_approval(&req_id, true) {
                if remember && !command.is_empty() {
                    st.agent.lock().await.allowed.insert(command);
                }
            }
            Ok(())
        }
        "tool-deny" => {
            let req_id = m.get("reqId").and_then(|v| v.as_str()).unwrap_or("");
            crate::approvals::resolve_approval(req_id, false);
            Ok(())
        }
        "detach" => {
            let sid = m.get("sessionId").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let host_id = m.get("hostId").and_then(|v| v.as_str()).unwrap_or("").to_string();
            if !sid.is_empty() {
                let existed = crate::sessions::destroy_session_with_cleanup(st, &sid, "已关闭终端", true).await;
                if !existed && !host_id.is_empty() {
                    crate::sessions::cleanup_remote_session_on_host(st.clone(), host_id, sid.clone());
                }
                unsubscribe_session(subs, &sid).await;
            }
            Ok(())
        }
        "close-host" => {
            let host_id = m.get("hostId").and_then(|v| v.as_str()).unwrap_or("").to_string();
            if !host_id.is_empty() {
                crate::sessions::destroy_sessions_of_host(st, &host_id, "已在侧栏断开").await;
                pool::close_exec_conn(st, &host_id).await;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
mod ws_tests {
    use super::*;

    #[test]
    fn parse_resize_dims_rejects_negative_zero_and_clamps_extremes() {
        assert_eq!(parse_resize_dims(&json!({"cols": -1, "rows": 30})), None);
        assert_eq!(parse_resize_dims(&json!({"cols": 80, "rows": 0})), None);
        assert_eq!(parse_resize_dims(&json!({"cols": "80", "rows": 24})), None);
        assert_eq!(parse_resize_dims(&json!({"cols": 5, "rows": 2})), Some((20, 6)));
        assert_eq!(parse_resize_dims(&json!({"cols": 99999, "rows": 9999})), Some((400, 200)));
        assert_eq!(parse_resize_dims(&json!({"cols": 120, "rows": 36})), Some((120, 36)));
    }

    #[test]
    fn try_send_ws_drops_on_full_without_blocking_and_reports_closed() {
        let (tx, rx) = mpsc::channel::<String>(1);
        assert!(try_send_ws(&tx, "first".into()));
        assert!(try_send_ws(&tx, "overflow".into()));
        drop(rx);
        assert!(!try_send_ws(&tx, "after-close".into()));
    }
}
