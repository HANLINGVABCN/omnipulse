pub mod util; pub use util::*;
pub mod store; pub use store::*;
pub mod storage;
pub mod crypt; pub use crypt::*;
pub mod auth_crypto;
pub mod qrcode;
pub mod web_auth;
pub mod service_ctl;
pub mod updater;
pub mod tui;
pub mod tui_hosts;
pub mod cli;
pub mod safety; pub use safety::*;
pub mod chats; pub use chats::*;
pub mod metrics; pub use metrics::*;
pub mod import; pub use import::*;
pub mod backup;
pub mod backup_save;
#[cfg(windows)]pub mod backup_save_windows;
pub mod ai; pub use ai::*;
pub mod ssh; pub use ssh::*;
pub mod pool; pub use pool::*;
pub mod sessions; pub use sessions::*;
pub mod terminal_history;
pub mod probe; pub use probe::*;
pub mod approvals; pub use approvals::*;
pub mod judge; pub use judge::*;
pub mod agent; pub use agent::*;
pub mod chat_stats;
pub mod workspace;
pub mod routes; pub use routes::*;
pub mod ws; pub use ws::*;
pub mod mcp; pub use mcp::*;
pub mod mcp_runtime;
pub mod mcp_http;
pub mod mcp_oauth;
pub mod mcp_cli;
pub mod operations;
pub mod memories;
pub mod jobs;
pub mod external;
pub mod tool_runtime;

use serde_json::Value;
use std::collections::{HashMap, HashSet};

use std::sync::Arc;
use tokio::sync::{Mutex, RwLock};

/// 全局 AI Agent 的可变状态（对应 Node 的 agent 对象）
pub struct AgentState {
    pub messages: Vec<Value>,
    pub chat_id: Option<String>,
    pub busy: bool,
    pub approval_mode: String,
    pub reasoning_effort: String,
    pub scope: Vec<String>,
    pub allowed: HashSet<String>,
    pub cancel: Option<tokio::sync::watch::Sender<bool>>,
    pub paused: bool,
    pub pause_ready: bool,
    pub pause_signal: tokio::sync::watch::Sender<bool>,
    pub queue: std::collections::VecDeque<crate::jobs::Job>,
    pub active_job: Option<crate::jobs::Job>,
    pub worker_running: bool,
}

impl Default for AgentState {
    fn default() -> Self {
        Self {
            messages: Vec::new(),
            chat_id: None,
            busy: false,
            approval_mode: "full".into(),
            reasoning_effort: "medium".into(),
            scope: Vec::new(),
            allowed: HashSet::new(),
            cancel: None,
            paused:false,pause_ready:false,pause_signal:tokio::sync::watch::channel(false).0,
            queue:std::collections::VecDeque::new(),active_job:None,worker_running:false,
        }
    }
}

pub const CHAT_KEY: &str = "__global__";

/// 文件管理 / 全局 AI 共用的专用 exec 连接（Node: execConns）
/// Handle 不可 Clone：用互斥锁独占；开通道在锁内完成，通道独立后即可并发执行
pub struct ExecConn {
    pub handle: Arc<Mutex<russh::client::Handle<crate::ssh::ClientHandler>>>,
}

impl ExecConn {
    pub fn new(handle: russh::client::Handle<crate::ssh::ClientHandler>) -> Self {
        Self { handle: Arc::new(Mutex::new(handle)) }
    }

    /// Node: conn._sock.destroyed/writable 检查的等价物
    pub async fn is_alive(&self) -> bool {
        !self.handle.lock().await.is_closed()
    }
}

pub struct AppState {
    pub auth: crate::web_auth::AuthHub,
    pub updater: crate::updater::UpdateHub,
    pub mcp_http:crate::mcp_http::Hub,
    pub mcp_oauth: crate::mcp_oauth::OAuthHub,
    pub mcp_cli: crate::mcp_cli::CliHub,
    pub workspace:crate::workspace::WorkspaceHub,
    pub folder_picker:std::sync::RwLock<Option<Arc<dyn Fn()->Result<Option<String>,String>+Send+Sync>>>,
    pub backup_saver:std::sync::RwLock<Option<crate::backup_save::Saver>>,
    pub external_opener:std::sync::RwLock<Option<Arc<dyn Fn(&str)->Result<(),String>+Send+Sync>>>,
    pub tool_operations: std::sync::atomic::AtomicUsize,
    pub hosts: RwLock<Vec<Value>>,
    pub settings_lock: Mutex<()>,
    pub agent: Mutex<AgentState>,
    /// 全量事件广播（Node: broadcastAll → wss.clients）
    pub tx_all: tokio::sync::broadcast::Sender<String>,
    /// 终端会话表（Node: sessions Map）
    pub sessions: Mutex<HashMap<String, Arc<crate::sessions::TermSession>>>,
    /// 会话创建去重锁
    pub session_creating: Mutex<HashMap<String, std::sync::Weak<Mutex<()>>>>,
    /// exec 连接池 + 建连去重锁（Node: execConns / pendingExecConns）
    pub exec_conns: Mutex<HashMap<String, Arc<ExecConn>>>,
    pub exec_connecting: Mutex<HashMap<String, Arc<Mutex<()>>>>,
    pub probes: crate::probe::ProbeHub,
}

impl AppState {
    pub fn new() -> Arc<Self> {
        let (tx_all, _) = tokio::sync::broadcast::channel(4096);
        Arc::new(Self {
            auth: crate::web_auth::AuthHub::new(),
            updater: crate::updater::UpdateHub::new(),
            mcp_http:crate::mcp_http::Hub::new(),
            mcp_oauth: crate::mcp_oauth::OAuthHub::new(),
            mcp_cli: crate::mcp_cli::CliHub::new(),
            workspace:crate::workspace::WorkspaceHub::new(),
            folder_picker:std::sync::RwLock::new(None),
            backup_saver:std::sync::RwLock::new({
                #[cfg(windows)] { Some(Arc::new(crate::backup_save::windows_save) as crate::backup_save::Saver) }
                #[cfg(not(windows))] { None }
            }),
            external_opener:std::sync::RwLock::new(None),
            tool_operations:std::sync::atomic::AtomicUsize::new(0),
            hosts: RwLock::new(Vec::new()),
            settings_lock: Mutex::new(()),
            agent: Mutex::new(AgentState::default()),
            tx_all,
            sessions: Mutex::new(HashMap::new()),
            session_creating: Mutex::new(HashMap::new()),
            exec_conns: Mutex::new(HashMap::new()),
            exec_connecting: Mutex::new(HashMap::new()),
            probes: crate::probe::ProbeHub::new(),
        })
    }

    /// Node: broadcastAll —— 发给所有已连接的页面
    pub fn broadcast_all(&self, msg: &Value) {
        let _ = self.tx_all.send(msg.to_string());
    }

    /// 把主机列表写回磁盘（Node: saveHosts）
    pub async fn save_hosts(&self) {
        let hosts = self.hosts.read().await;
        crate::save_json("hosts.json", &json_arr(&hosts));
        drop(hosts);
        self.notify_hosts_changed().await;
    }

    pub async fn notify_hosts_changed(&self) {
        let hosts=self.hosts.read().await;
        let mut agent=self.agent.lock().await;
        let scope=crate::operations::normalize_scope(&hosts,&agent.scope);
        let changed=scope!=agent.scope;
        agent.scope=scope.clone();
        drop(agent); drop(hosts);
        self.broadcast_all(&serde_json::json!({"type":"hosts-changed"}));
        if changed { self.broadcast_all(&serde_json::json!({"type":"agent-scope","hostIds":scope})); }
    }
}

/// 载入 hosts 并启动探针（bin 与 Tauri 壳共用）
pub async fn bootstrap(st: &Arc<AppState>) {
    if let Err(error)=crate::validate_storage(){crate::store::report_storage_error(error);return;}
    st.workspace.load().await;
    crate::workspace::linux_runtime::lifecycle(st);
    crate::jobs::restore(st).await;
    let hosts: Vec<Value> = load_json_or("hosts.json", serde_json::json!([]))
        .as_array()
        .cloned()
        .unwrap_or_default();
    *st.hosts.write().await = hosts.clone();
    crate::mcp::reconcile_host_scopes(st, &hosts, &[], &[]).await;
    st.probes.sync(st, &hosts).await;
    #[cfg(target_os="android")]
    {let st=st.clone();tokio::spawn(async move{if let Err(error)=crate::mcp_http::sync_background(&st).await{eprintln!("MCP background: {error}");}});}
}

/// 桌面/移动壳与 CLI 共用：支持运行时热切换单端口监听地址（127.0.0.1 <-> 0.0.0.0）与端口。
pub async fn serve_managed(
    st: Arc<AppState>,
    initial_listener: tokio::net::TcpListener,
    initial_bind: String,
    initial_port: u16,
    mut reload_rx: tokio::sync::mpsc::UnboundedReceiver<(String, u16)>,
    mut stop_rx: tokio::sync::oneshot::Receiver<()>,
) {
    let mut cur_listener = Some(initial_listener);
    let mut cur_bind = initial_bind;
    let mut cur_port = initial_port;

    loop {
        let Some(listener) = cur_listener.take() else { break };
        st.auth.set_actual_listen(cur_bind.clone(), cur_port).await;
        let runtime_token = crate::load_json("runtime.json")
            .and_then(|v| v["token"].as_str().map(String::from))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| crate::auth_crypto::random_hex(32));
        crate::save_json(
            "runtime.json",
            &serde_json::json!({
                "port": cur_port,
                "bind": cur_bind,
                "token": runtime_token
            }),
        );

        let app = crate::routes::router(st.clone());
        let (grace_tx, grace_rx) = tokio::sync::oneshot::channel::<()>();
        let mut serve_fut = Box::pin(std::future::IntoFuture::into_future(
            axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    let _ = grace_rx.await;
                }),
        ));

        let next_target: Option<(String, u16)> = tokio::select! {
            _ = &mut serve_fut => {
                break;
            }
            _ = &mut stop_rx => {
                let _ = grace_tx.send(());
                let _ = serve_fut.await;
                break;
            }
            req = reload_rx.recv() => {
                let _ = grace_tx.send(());
                let _ = tokio::time::timeout(std::time::Duration::from_secs(2), serve_fut).await;
                req
            }
        };

        let Some((want_bind, want_port)) = next_target else {
            break;
        };

        // Brief pause to ensure OS socket release before rebinding same port on new interface.
        tokio::time::sleep(std::time::Duration::from_millis(80)).await;
        let mut bound = None;
        let mut last_err = String::new();
        for _ in 0..8 {
            match tokio::net::TcpListener::bind((want_bind.as_str(), want_port)).await {
                Ok(l) => {
                    bound = Some(l);
                    break;
                }
                Err(e) => {
                    last_err = e.to_string();
                    tokio::time::sleep(std::time::Duration::from_millis(90)).await;
                }
            }
        }

        if let Some(new_listener) = bound {
            cur_port = new_listener
                .local_addr()
                .map(|a| a.port())
                .unwrap_or(want_port);
            cur_bind = want_bind;
            cur_listener = Some(new_listener);
            st.auth.set_rebind_error(None).await;
        } else {
            eprintln!("ShellPilot rebind {want_bind}:{want_port} failed: {last_err}; rolling back to {cur_bind}:{cur_port}");
            st.auth
                .set_rebind_error(Some(format!("切换监听地址 {want_bind}:{want_port} 失败：{last_err}")))
                .await;
            match tokio::net::TcpListener::bind((cur_bind.as_str(), cur_port)).await {
                Ok(rollback) => {
                    cur_listener = Some(rollback);
                }
                Err(_) => match tokio::net::TcpListener::bind(("127.0.0.1", 0)).await {
                    Ok(fallback) => {
                        cur_port = fallback.local_addr().map(|a| a.port()).unwrap_or(cur_port);
                        cur_bind = "127.0.0.1".into();
                        cur_listener = Some(fallback);
                    }
                    Err(e) => {
                        eprintln!("ShellPilot rollback bind failed: {e}");
                        break;
                    }
                },
            }
        }
    }
}

/// 桌面/移动壳用：绑定端口并启动服务。
/// 固定端口被占用时，若已有 ShellPilot 实例（/api/health 可达）则复用该端口，否则退回随机端口。
pub async fn start_server(st: Arc<AppState>, port_hint: u16) -> Result<u16, String> {
    let auth_cfg = crate::web_auth::load_auth();
    let initial_bind = if auth_cfg.enabled {
        auth_cfg.bind.clone()
    } else {
        "127.0.0.1".to_string()
    };
    let desired_port = if auth_cfg.port > 0 { auth_cfg.port } else { port_hint };

    let (listener, actual_bind) = match tokio::net::TcpListener::bind((initial_bind.as_str(), desired_port)).await {
        Ok(l) => (l, initial_bind),
        Err(_) => {
            let health_url = format!("http://127.0.0.1:{}/api/health", desired_port);
            let reuse = reqwest::Client::builder()
                .no_proxy()
                .timeout(std::time::Duration::from_secs(2))
                .build()
                .ok()
                .and_then(|c| Some(c.get(&health_url)));
            if let Some(req) = reuse {
                if req.send().await.map(|r| r.status().is_success()).unwrap_or(false) {
                    return Ok(desired_port);
                }
            }
            let l = tokio::net::TcpListener::bind(("127.0.0.1", 0))
                .await
                .map_err(|e| e.to_string())?;
            (l, "127.0.0.1".to_string())
        }
    };
    let port = listener.local_addr().map(|a| a.port()).unwrap_or(desired_port);
    let (reload_tx, reload_rx) = tokio::sync::mpsc::unbounded_channel();
    let (_stop_tx, stop_rx) = tokio::sync::oneshot::channel();
    *st.auth.reload_tx.write().await = Some(reload_tx);
    st.auth.set_actual_listen(actual_bind.clone(), port).await;
    crate::save_json(
        "runtime.json",
        &serde_json::json!({
            "port": port,
            "bind": actual_bind,
            "token": crate::auth_crypto::random_hex(32)
        }),
    );
    tokio::spawn(async move {
        let _keep_stop = _stop_tx;
        serve_managed(st, listener, actual_bind, port, reload_rx, stop_rx).await;
    });
    Ok(port)
}

#[cfg(unix)]
pub async fn serve_unix(
    st: Arc<AppState>,
    listener: tokio::net::UnixListener,
    stop_rx: tokio::sync::oneshot::Receiver<()>,
) {
    let app = crate::routes::router(st);
    let _ = axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            let _ = stop_rx.await;
        })
        .await;
}

pub fn json_arr(items: &[Value]) -> Value {
    Value::Array(items.to_vec())
}
