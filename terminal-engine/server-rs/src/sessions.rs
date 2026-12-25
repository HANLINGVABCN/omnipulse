// 终端会话：SSH 连接 + PTY 交互 + 远端 tmux/screen 断线保护 + scrollback 回放
use crate::ssh::{open_pty_command, open_shell};
use crate::AppState;
use russh::ChannelMsg;
use russh::{Channel, Disconnect};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use tokio::sync::mpsc;

pub enum InputMsg {
    Data(Vec<u8>),
    Resize { cols: u32, rows: u32 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PersistBackend {
    Direct,
    Tmux(String),
    Screen(String),
}

impl PersistBackend {
    pub fn mode_str(&self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Tmux(_) => "tmux",
            Self::Screen(_) => "screen",
        }
    }

    pub fn kill_command(&self) -> Option<String> {
        match self {
            Self::Direct => None,
            Self::Tmux(name) => Some(tmux_kill_command(name)),
            Self::Screen(name) => Some(screen_kill_command(name)),
        }
    }
}

/// 由前端 sessionId 生成固定 19 字符的安全远端会话名（sp_ + 16 位小写十六进制）
/// 固定长度保证在 tmux 与 GNU screen 中永不出现前缀/子串冲突，且零 Shell 注入面。
pub fn persist_session_name(sid: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"shellpilot-term-v1:");
    hasher.update(sid.as_bytes());
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(19);
    hex.push_str("sp_");
    for b in &digest[..8] {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RemoteEnvProbe {
    shell: String,
    backend: PersistBackend,
    existed: bool,
}

fn build_env_probe_command(remote_name: &str) -> String {
    format!(
        "printf 'SHELL=%s\\n' \"${{SHELL:-}}\"\n\
if command -v tmux >/dev/null 2>&1; then\n\
  printf 'MUX=tmux\\n'\n\
  tmux -L shellpilot has-session -t '={remote_name}' 2>/dev/null && printf 'EXIST=1\\n' || printf 'EXIST=0\\n'\n\
elif command -v screen >/dev/null 2>&1; then\n\
  printf 'MUX=screen\\n'\n\
  SD=\"/tmp/shellpilot-screen-$(id -u)\"\n\
  SCREENDIR=\"$SD\" screen -ls 2>/dev/null | grep -Eq '[.]{remote_name}([[:space:]]|$)' && printf 'EXIST=1\\n' || printf 'EXIST=0\\n'\n\
else\n\
  printf 'MUX=none\\n'\n\
fi"
    )
}

fn parse_env_probe(out: &str, remote_name: &str) -> RemoteEnvProbe {
    let mut shell = String::new();
    let mut mux = "none";
    let mut existed = false;
    for line in out.lines() {
        let line = line.trim();
        if let Some(v) = line.strip_prefix("SHELL=") {
            shell = v.trim().to_string();
        } else if let Some(v) = line.strip_prefix("MUX=") {
            mux = v.trim();
        } else if let Some(v) = line.strip_prefix("EXIST=") {
            existed = v.trim() == "1";
        }
    }
    let backend = match mux {
        "tmux" => PersistBackend::Tmux(remote_name.to_string()),
        "screen" => PersistBackend::Screen(remote_name.to_string()),
        _ => PersistBackend::Direct,
    };
    RemoteEnvProbe {
        shell,
        backend,
        existed,
    }
}

fn build_tmux_launch_command(remote_name: &str, cols: u32, rows: u32, cwd: Option<&str>) -> String {
    let cwd_step = cwd
        .filter(|p| crate::valid_path(p))
        .map(|p| {
            let q = crate::shq(p);
            format!("[ -d {q} ] && cd {q} 2>/dev/null || true\n")
        })
        .unwrap_or_default();
    format!(
        "if tmux -L shellpilot has-session -t '={remote_name}' 2>/dev/null; then\n\
  h=$(tmux -L shellpilot display-message -p -t '={remote_name}:' '#{{history_size}}' 2>/dev/null || echo 0)\n\
  case \"$h\" in ''|*[!0-9]*) h=0 ;; esac\n\
  [ \"$h\" -gt 0 ] && tmux -L shellpilot capture-pane -p -e -S -200 -E -1 -t '={remote_name}:' 2>/dev/null\n\
  exec tmux -L shellpilot attach-session -d -t '={remote_name}'\n\
fi\n\
{cwd_step}\
_sp_new() {{\n\
  tmux -L shellpilot -f /dev/null \\\n\
    start-server \\; \\\n\
    set-option -g status off \\; \\\n\
    set-option -g mouse off \\; \\\n\
    set-option -g prefix None \\; \\\n\
    set-option -g prefix2 None \\; \\\n\
    set-option -g history-limit 10000 \\; \\\n\
    set-option -sg escape-time 10 \\; \\\n\
    set-option -g default-terminal xterm-256color \\; \\\n\
    set-option -s terminal-overrides 'xterm*:smcup@:rmcup@:Tc' \\; \\\n\
    new-session -d -s '{remote_name}' -x {cols} -y {rows} -c \"$PWD\"\n\
}}\n\
_sp_new 2>/dev/null || {{ sleep 0.2 2>/dev/null || sleep 1; _sp_new 2>/dev/null; }}\n\
if tmux -L shellpilot has-session -t '={remote_name}' 2>/dev/null; then\n\
  exec tmux -L shellpilot attach-session -d -t '={remote_name}'\n\
fi\n\
exec \"${{SHELL:-/bin/sh}}\" -l"
    )
}

fn build_screen_launch_command(remote_name: &str, cwd: Option<&str>) -> String {
    let cwd_step = cwd
        .filter(|p| crate::valid_path(p))
        .map(|p| {
            let q = crate::shq(p);
            format!("[ -d {q} ] && cd {q} 2>/dev/null || true\n")
        })
        .unwrap_or_default();
    format!(
        "SD=\"/tmp/shellpilot-screen-$(id -u)\"\n\
if mkdir -p \"$SD\" 2>/dev/null && chmod 700 \"$SD\" 2>/dev/null; then\n\
  RC=\"$SD/screenrc\"\n\
  if [ ! -f \"$RC\" ]; then\n\
    (umask 077 && printf 'startup_message off\\nescape \"\"\\ndefscrollback 10000\\ndefutf8 on\\nshell -$SHELL\\nterm xterm-256color\\ntermcapinfo xterm* ti@:te@\\naltscreen on\\n' > \"$RC\") 2>/dev/null\n\
  fi\n\
  {cwd_step}\
  export SCREENDIR=\"$SD\"\n\
  exec screen -c \"$RC\" -T xterm-256color -U -D -R '{remote_name}'\n\
fi\n\
exec \"${{SHELL:-/bin/sh}}\" -l"
    )
}

fn tmux_kill_command(remote_name: &str) -> String {
    format!("tmux -L shellpilot kill-session -t '={remote_name}' 2>/dev/null || true")
}

fn screen_kill_command(remote_name: &str) -> String {
    format!(
        "SD=\"/tmp/shellpilot-screen-$(id -u)\"; \
if [ -d \"$SD\" ]; then \
  for sock in $(SCREENDIR=\"$SD\" screen -ls 2>/dev/null | awk '/^[[:space:]]+[0-9]+\\.{remote_name}([[:space:]]|$)/ {{print $1}}'); do \
    SCREENDIR=\"$SD\" screen -S \"$sock\" -X quit 2>/dev/null || true; \
  done; \
fi"
    )
}

fn combined_kill_command(remote_name: &str) -> String {
    format!(
        "{}; {}",
        tmux_kill_command(remote_name),
        screen_kill_command(remote_name)
    )
}

pub struct TermSession {
    pub id: String,
    pub host_id: String,
    pub cfg: Value,
    pub os_info: StdMutex<String>,
    pub ready: AtomicBool,
    pub scrollback: StdMutex<String>,
    /// 会话内广播（Node: session.clients）
    pub tx: tokio::sync::broadcast::Sender<String>,
    /// 写入 PTY 的有界命令通道（防止慢 SSH 连接下的内存无界增长）
    pub input_tx: mpsc::Sender<InputMsg>,
    pub handle: tokio::sync::Mutex<Option<russh::client::Handle<crate::ssh::ClientHandler>>>,
    pub dead: AtomicBool,
    pub integration: StdMutex<Option<String>>,
    pub persist: StdMutex<PersistBackend>,
    pub reattached: AtomicBool,
}

const MAX_TERM_SESSIONS: usize = 64;
const TERM_INPUT_QUEUE_CAPACITY: usize = 1024;

struct SetupGuard {
    state: Arc<AppState>,
    session: Arc<TermSession>,
    complete: bool,
}
impl Drop for SetupGuard {
    fn drop(&mut self) {
        if !self.complete {
            let state = self.state.clone();
            let session = self.session.clone();
            tokio::spawn(async move {
                destroy_owned_session(&state, &session, "终端连接已取消", false).await;
            });
        }
    }
}

pub fn session_broadcast(s: &TermSession, msg: &Value) {
    let _ = s.tx.send(msg.to_string());
}

fn push_scrollback(s: &TermSession, text: &str) {
    let mut sb = s.scrollback.lock().unwrap();
    sb.push_str(text);
    if sb.len() > 64 * 1024 {
        let mut start = sb.len() - 32 * 1024;
        while !sb.is_char_boundary(start) {
            start += 1;
        }
        sb.drain(..start);
    }
}

/// Node: createSession
async fn create_session(
    st: Arc<AppState>,
    sid: &str,
    host_id: &str,
    cols: u32,
    rows: u32,
    cwd: Option<&str>,
) -> Result<Arc<TermSession>, crate::ssh::SshError> {
    let cfg = {
        let hosts = st.hosts.read().await;
        hosts
            .iter()
            .find(|h| h.get("id").and_then(|v| v.as_str()) == Some(host_id))
            .cloned()
            .ok_or_else(|| crate::ssh::SshError::new("主机不存在", crate::ssh::ErrKind::Other))?
    };
    {
        let mut sessions = st.sessions.lock().await;
        sessions.retain(|_, s| !s.dead.load(Ordering::SeqCst));
        if sessions.len() >= MAX_TERM_SESSIONS {
            return Err(crate::ssh::SshError::new(
                "活动终端会话数已达上限，请关闭闲置终端后重试",
                crate::ssh::ErrKind::Other,
            ));
        }
    }
    let (tx, _) = tokio::sync::broadcast::channel(4096);
    let (input_tx, mut input_rx) = mpsc::channel::<InputMsg>(TERM_INPUT_QUEUE_CAPACITY);
    let session = Arc::new(TermSession {
        id: sid.to_string(),
        host_id: host_id.to_string(),
        cfg: cfg.clone(),
        os_info: StdMutex::new(String::new()),
        ready: AtomicBool::new(false),
        scrollback: StdMutex::new(String::new()),
        tx: tx.clone(),
        input_tx,
        handle: tokio::sync::Mutex::new(None),
        dead: AtomicBool::new(false),
        integration: StdMutex::new(None),
        persist: StdMutex::new(PersistBackend::Direct),
        reattached: AtomicBool::new(false),
    });
    st.sessions.lock().await.insert(sid.to_string(), session.clone());
    let mut setup_guard = SetupGuard {
        state: st.clone(),
        session: session.clone(),
        complete: false,
    };
    session_broadcast(
        &session,
        &json!({ "type": "status", "sessionId": sid, "hostId": host_id, "state": "connecting" }),
    );

    let st_spawn = st.clone();
    let cols = cols.clamp(20, 400);
    let rows = rows.clamp(6, 200);
    let init_cwd = cwd.map(String::from);
    let setup = async {
        let mut handle = crate::ssh::ssh_connect(&cfg).await?;
        let remote_name = persist_session_name(sid);
        let probe_raw = crate::ssh::ssh_exec(&mut handle, &build_env_probe_command(&remote_name), 3000)
            .await
            .unwrap_or_default();
        let probe = parse_env_probe(&probe_raw, &remote_name);

        let token = crate::rand_id("terminal");
        let mut actual_backend = probe.backend.clone();
        let mut bootstrap: Option<String> = None;

        let mut shell: Channel<russh::client::Msg> = match &probe.backend {
            PersistBackend::Tmux(name) => {
                let cmd = build_tmux_launch_command(
                    name,
                    cols,
                    rows,
                    if probe.existed { None } else { init_cwd.as_deref() },
                );
                match open_pty_command(&mut handle, cols, rows, &cmd).await {
                    Ok(ch) => ch,
                    Err(_) => {
                        actual_backend = PersistBackend::Direct;
                        open_shell(&mut handle, cols, rows).await?
                    }
                }
            }
            PersistBackend::Screen(name) => {
                let cmd = build_screen_launch_command(
                    name,
                    if probe.existed { None } else { init_cwd.as_deref() },
                );
                match open_pty_command(&mut handle, cols, rows, &cmd).await {
                    Ok(ch) => ch,
                    Err(_) => {
                        actual_backend = PersistBackend::Direct;
                        open_shell(&mut handle, cols, rows).await?
                    }
                }
            }
            PersistBackend::Direct => open_shell(&mut handle, cols, rows).await?,
        };

        let is_reattached = actual_backend != PersistBackend::Direct && probe.existed;
        *session.persist.lock().unwrap() = actual_backend.clone();
        session.reattached.store(is_reattached, Ordering::SeqCst);

        // 仅直连普通 Shell 注入 OSC 777 历史采集脚本；tmux/screen 模式下避免向运行中任务注入输入或阻塞 5s
        if actual_backend == PersistBackend::Direct {
            bootstrap = crate::terminal_history::bootstrap(probe.shell.trim(), &token);
            if let Some(ref script) = bootstrap {
                *session.integration.lock().unwrap() = Some(token.clone());
                shell
                    .data(script.as_bytes())
                    .await
                    .map_err(|error| crate::ssh::SshError::new(error.to_string(), crate::ssh::ErrKind::Other))?;
            }
        }
        *session.handle.lock().await = Some(handle);
        session.ready.store(true, Ordering::SeqCst);

        // History serialization and disk writes run independently of PTY input/output.
        let (history_tx, mut history_rx) = mpsc::channel::<String>(32);
        let history_state = st.clone();
        let history_host = host_id.to_string();
        tokio::spawn(async move {
            while let Some(history) = history_rx.recv().await {
                let host = history_host.clone();
                if let Ok(Ok(commands)) =
                    tokio::task::spawn_blocking(move || crate::terminal_history::merge(&host, &history)).await
                {
                    history_state.broadcast_all(
                        &json!({"type":"terminal-history","hostId":history_host,"commands":commands}),
                    );
                }
            }
        });

        // 输出泵：channel.wait() → scrollback + 会话广播；输入命令 → 写入/resize
        let s2 = session.clone();
        let sid2 = sid.to_string();
        let hid2 = host_id.to_string();
        tokio::spawn(async move {
            let mut decoder = crate::terminal_history::Stream::new(bootstrap.as_ref().map(|_| token.as_str()));
            let integration_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
            loop {
                tokio::select! {
                    _ = tokio::time::sleep_until(integration_deadline), if decoder.waiting => { decoder.waiting = false; },
                    input = input_rx.recv() => {
                        match input {
                            Some(InputMsg::Data(bytes)) => {
                                let _ = shell.data(&bytes[..]).await;
                            }
                            Some(InputMsg::Resize { cols, rows }) => {
                                let _ = shell.window_change(cols, rows, 0, 0).await;
                            }
                            None => break,
                        }
                    }
                    msg = shell.wait() => {
                        match msg {
                            Some(ChannelMsg::Data { ref data }) | Some(ChannelMsg::ExtendedData { ref data, .. }) => {
                                let (text, histories) = decoder.feed(data);
                                if !text.is_empty() {
                                    push_scrollback(&s2, &text);
                                    session_broadcast(&s2, &json!({ "type": "term-data", "sessionId": sid2, "hostId": hid2, "data": text }));
                                }
                                for history in histories {
                                    let _ = history_tx.try_send(history);
                                }
                            }
                            Some(ChannelMsg::ExitStatus { .. }) | Some(ChannelMsg::Eof) => {}
                            Some(ChannelMsg::Close) | None => break,
                            _ => {}
                        }
                    }
                }
            }
            // 仅销毁本地映射，绝不杀掉远端 tmux/screen（断网/隧道闪断后重连可无缝接回）
            let st2 = st_spawn.clone();
            tokio::spawn(async move {
                destroy_owned_session(&st2, &s2, "SSH 会话已结束", false).await;
            });
        });

        let persist_mode = actual_backend.mode_str();
        session_broadcast(
            &session,
            &json!({
                "type": "status",
                "sessionId": sid,
                "hostId": host_id,
                "state": "connected",
                "os": session.os_info.lock().unwrap().clone(),
                "shellIntegration": session.integration.lock().unwrap().clone(),
                "persistMode": persist_mode,
                "reattached": is_reattached
            }),
        );
        // OS metadata is optional and must not delay interactive input readiness.
        let metadata_session = session.clone();
        tokio::spawn(async move {
            let out = session_query(
                &metadata_session,
                "uname -srmo 2>/dev/null; grep PRETTY_NAME /etc/os-release 2>/dev/null | cut -d\\\" -f2",
                8000,
            )
            .await;
            let out = match out {
                Ok(text) => text,
                Err(_) => session_query(
                    &metadata_session,
                    &crate::metrics::powershell_command("(Get-CimInstance Win32_OperatingSystem).Caption"),
                    10000,
                )
                .await
                .unwrap_or_default(),
            };
            if !metadata_session.dead.load(Ordering::SeqCst) {
                *metadata_session.os_info.lock().unwrap() = out.trim().to_string();
                let persist_mode = metadata_session.persist.lock().unwrap().mode_str();
                session_broadcast(
                    &metadata_session,
                    &json!({
                        "type": "status",
                        "sessionId": metadata_session.id,
                        "hostId": metadata_session.host_id,
                        "state": "connected",
                        "os": out.trim(),
                        "shellIntegration": metadata_session.integration.lock().unwrap().clone(),
                        "persistMode": persist_mode,
                        "reattached": metadata_session.reattached.load(Ordering::SeqCst)
                    }),
                );
            }
        });
        crate::append_audit(json!({
            "ts": crate::now_ms(),
            "host": cfg.get("name").cloned().unwrap_or(Value::Null),
            "command": "(连接)",
            "action": "connect"
        }));
        Ok::<(), crate::ssh::SshError>(())
    }
    .await;

    if let Err(e) = setup {
        destroy_owned_session(&st, &session, "SSH 连接未完成", false).await;
        setup_guard.complete = true;
        return Err(e);
    }
    setup_guard.complete = true;
    Ok(session)
}

async fn session_query(session: &TermSession, command: &str, ms: u64) -> Result<String, String> {
    let mut channel = {
        let mut transport = session.handle.lock().await;
        let handle = transport.as_mut().ok_or("终端已关闭")?;
        tokio::time::timeout(std::time::Duration::from_secs(1), handle.channel_open_session())
            .await
            .map_err(|_| "终端信息通道超时")?
            .map_err(|error| error.to_string())?
    };
    let result = crate::ssh::exec_on_channel(&mut channel, command, None, ms)
        .await
        .map_err(|error| error.message);
    let _ = channel.close().await;
    result
}

/// Node: ensureSession —— 建连去重 + 回放 + metrics 批量
pub async fn ensure_session(
    st: &Arc<AppState>,
    sid: &str,
    host_id: &str,
    ws_tx: &mpsc::Sender<String>,
    cwd: Option<&str>,
    cols: u32,
    rows: u32,
) {
    let send = |m: Value| {
        let _ = ws_tx.try_send(m.to_string());
    };
    // Only duplicate requests for this session wait; other hosts connect independently.
    let lock = {
        let mut locks = st.session_creating.lock().await;
        locks.retain(|_, lock| lock.strong_count() > 0);
        match locks.get(sid).and_then(std::sync::Weak::upgrade) {
            Some(lock) => lock,
            None => {
                let lock = Arc::new(tokio::sync::Mutex::new(()));
                locks.insert(sid.into(), Arc::downgrade(&lock));
                lock
            }
        }
    };
    let _create_lock = lock.lock().await;
    let mut created_now = false;
    let exists = st.sessions.lock().await.get(sid).is_some();
    if !exists {
        let exists = st.sessions.lock().await.get(sid).is_some();
        if !exists {
            send(json!({"type":"status","sessionId":sid,"hostId":host_id,"state":"connecting"}));
            let r = create_session(st.clone(), sid, host_id, cols, rows, cwd).await;
            if let Err(error) = r {
                let needs_identity = error.host_key.is_some();
                send(json!({ "type": "status", "sessionId": sid, "hostId": host_id,
                    "state": if needs_identity {"host-key-required"} else {"error"}, "message": error.message }));
                if let Some(key) = error.host_key {
                    send(json!({"type":"ssh-host-key-required","key":key,"retryHostId":host_id}));
                }
                return;
            }
            created_now = true;
        }
    }
    let Some(s) = st.sessions.lock().await.get(sid).cloned() else { return };
    if s.host_id != host_id {
        send(json!({"type":"error","message":"终端会话与服务器不匹配","requestType":"attach"}));
        return;
    }
    let state = if s.ready.load(Ordering::SeqCst) {
        "connected"
    } else {
        "connecting"
    };
    let persist_backend = s.persist.lock().unwrap().clone();
    send(json!({
        "type": "status",
        "sessionId": sid,
        "hostId": host_id,
        "state": state,
        "os": s.os_info.lock().unwrap().clone(),
        "shellIntegration": s.integration.lock().unwrap().clone(),
        "persistMode": persist_backend.mode_str(),
        "reattached": s.reattached.load(Ordering::SeqCst)
    }));
    send(json!({ "type": "term-replay", "sessionId": sid, "hostId": host_id, "data": s.scrollback.lock().unwrap().clone() }));
    send(json!({
        "type": "metrics-batch",
        "sessionId": sid,
        "hostId": host_id,
        "samples": st.probes.history_tail(host_id, 180)
    }));
    // 新建 tmux/screen 会话已在启动命令内切入 cwd；直连模式或已有存活会话仍按旧逻辑发 cd
    let cwd_handled_on_spawn = created_now && persist_backend != PersistBackend::Direct;
    if !cwd_handled_on_spawn {
        if let Some(cwd) = cwd {
            if crate::valid_path(cwd) {
                let cmd = format!("cd {}\r", crate::shq(cwd));
                let tx = s.input_tx.clone();
                let scrollback_len = s.scrollback.lock().unwrap().chars().count();
                // Node: 已有输出 → 60ms 后 cd；否则等首帧/兜底 600ms 再 cd
                tokio::spawn(async move {
                    let delay = if scrollback_len > 0 { 60 } else { 600 };
                    tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
                    let _ = tx.try_send(InputMsg::Data(cmd.into_bytes()));
                });
            }
        }
    }
}

/// Node: destroySession（默认不杀远端持久化会话；显式关闭标签请用 destroy_session_with_cleanup）
pub async fn destroy_session(st: &Arc<AppState>, sid: &str, reason: &str) {
    destroy_session_with_cleanup(st, sid, reason, false).await;
}

pub async fn destroy_session_with_cleanup(st: &Arc<AppState>, sid: &str, reason: &str, kill_remote: bool) -> bool {
    let s = { st.sessions.lock().await.remove(sid) };
    let Some(s) = s else { return false };
    close_session(s, reason, kill_remote).await;
    true
}

/// 当用户关闭了一个当前未在内存中的已断线标签时，异步尝试清理远端残留的 tmux/screen 会话
pub fn cleanup_remote_session_on_host(st: Arc<AppState>, host_id: String, sid: String) {
    if host_id.is_empty() || sid.is_empty() {
        return;
    }
    let remote_name = persist_session_name(&sid);
    let cmd = combined_kill_command(&remote_name);
    tokio::spawn(async move {
        let _ = crate::pool::safe_ssh_exec(&st, &host_id, &cmd, 5000).await;
    });
}

async fn destroy_owned_session(st: &Arc<AppState>, s: &Arc<TermSession>, reason: &str, kill_remote: bool) {
    let owned = {
        let mut sessions = st.sessions.lock().await;
        if sessions.get(&s.id).is_some_and(|current| Arc::ptr_eq(current, s)) {
            sessions.remove(&s.id)
        } else {
            None
        }
    };
    if let Some(session) = owned {
        close_session(session, reason, kill_remote).await;
    }
}

async fn close_session(s: Arc<TermSession>, reason: &str, kill_remote: bool) {
    s.dead.store(true, Ordering::SeqCst);
    let cleanup_cmd = if kill_remote {
        s.persist.lock().unwrap().kill_command()
    } else {
        None
    };
    if let Some(mut h) = s.handle.lock().await.take() {
        tokio::spawn(async move {
            if let Some(cmd) = cleanup_cmd {
                let _ = crate::ssh::ssh_exec(&mut h, &cmd, 3000).await;
            }
            let _ = h.disconnect(Disconnect::ByApplication, "", "en").await;
        });
    }
    session_broadcast(
        &s,
        &json!({
            "type": "status",
            "sessionId": s.id,
            "hostId": s.host_id,
            "state": "closed",
            "message": if reason.is_empty() { "连接已断开" } else { reason }
        }),
    );
}

pub async fn sessions_of_host(st: &Arc<AppState>, host_id: &str) -> Vec<Arc<TermSession>> {
    st.sessions
        .lock()
        .await
        .values()
        .filter(|s| s.host_id == host_id)
        .cloned()
        .collect()
}

pub async fn destroy_sessions_of_host(st: &Arc<AppState>, host_id: &str, reason: &str) {
    destroy_sessions_of_host_with_cleanup(st, host_id, reason, false).await;
}

pub async fn destroy_sessions_of_host_with_cleanup(
    st: &Arc<AppState>,
    host_id: &str,
    reason: &str,
    kill_remote: bool,
) {
    for s in sessions_of_host(st, host_id).await {
        destroy_session_with_cleanup(st, &s.id, reason, kill_remote).await;
    }
}

/// Node: osOf —— 该主机任一会话的 os 信息
pub async fn os_of_host(st: &Arc<AppState>, host_id: &str) -> String {
    sessions_of_host(st, host_id)
        .await
        .iter()
        .find(|s| !s.os_info.lock().unwrap().is_empty())
        .map(|s| s.os_info.lock().unwrap().clone())
        .unwrap_or_default()
}

#[cfg(test)]
mod persist_tests {
    use super::*;

    #[test]
    fn session_name_is_fixed_length_deterministic_and_shell_safe() {
        let a = persist_session_name("s_m9k1abc1234");
        let a2 = persist_session_name("s_m9k1abc1234");
        let b = persist_session_name("s_m9k1abc12345");
        let evil = persist_session_name("'; rm -rf /; :. \n");
        assert_eq!(a, a2);
        assert_ne!(a, b);
        assert_eq!(a.len(), 19);
        assert_eq!(evil.len(), 19);
        assert!(a.starts_with("sp_"));
        assert!(evil.starts_with("sp_"));
        assert!(evil[3..].chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
    }

    #[test]
    fn parse_env_probe_handles_tmux_screen_and_windows_empty() {
        let name = "sp_0123456789abcdef";
        let t = parse_env_probe("SHELL=/bin/bash\nMUX=tmux\nEXIST=1\n", name);
        assert_eq!(t.shell, "/bin/bash");
        assert_eq!(t.backend, PersistBackend::Tmux(name.into()));
        assert!(t.existed);

        let s = parse_env_probe("SHELL=/bin/zsh\nMUX=screen\nEXIST=0\n", name);
        assert_eq!(s.shell, "/bin/zsh");
        assert_eq!(s.backend, PersistBackend::Screen(name.into()));
        assert!(!s.existed);

        let d = parse_env_probe("SHELL=/bin/ash\nMUX=none\n", name);
        assert_eq!(d.backend, PersistBackend::Direct);
        assert!(!d.existed);

        let win = parse_env_probe("", name);
        assert_eq!(win.backend, PersistBackend::Direct);
        assert!(!win.existed);
    }

    #[test]
    fn tmux_and_screen_commands_are_idempotent_and_isolated() {
        let name = "sp_0123456789abcdef";
        let tmux_cmd = build_tmux_launch_command(name, 140, 42, Some("/var/log"));
        assert!(tmux_cmd.contains("tmux -L shellpilot -f /dev/null"));
        assert!(tmux_cmd.contains("set-option -g prefix None"));
        assert!(tmux_cmd.contains("set-option -g prefix2 None"));
        assert!(!tmux_cmd.contains("unbind-key"));
        assert!(tmux_cmd.contains("set-option -s terminal-overrides 'xterm*:smcup@:rmcup@:Tc'"));
        assert!(tmux_cmd.contains("-x 140 -y 42 -c \"$PWD\""));
        assert!(tmux_cmd.contains("'/var/log'"));
        assert!(tmux_cmd.contains("exec \"${SHELL:-/bin/sh}\" -l"));

        let screen_cmd = build_screen_launch_command(name, Some("/opt/app"));
        assert!(screen_cmd.contains("/tmp/shellpilot-screen-$(id -u)"));
        assert!(screen_cmd.contains("escape \"\""));
        assert!(screen_cmd.contains("termcapinfo xterm* ti@:te@"));
        assert!(screen_cmd.contains("exec screen -c \"$RC\" -T xterm-256color -U -D -R 'sp_0123456789abcdef'"));
        assert!(screen_cmd.contains("'/opt/app'"));
        assert!(screen_cmd.contains("exec \"${SHELL:-/bin/sh}\" -l"));
    }

    #[test]
    fn push_scrollback_truncates_multibyte_utf8_safely_without_panic() {
        let (tx, _) = tokio::sync::broadcast::channel(4);
        let (input_tx, _rx) = mpsc::channel(4);
        let session = TermSession {
            id: "s_utf8".into(),
            host_id: "h1".into(),
            cfg: json!({}),
            os_info: StdMutex::new(String::new()),
            ready: AtomicBool::new(true),
            scrollback: StdMutex::new(String::new()),
            tx,
            input_tx,
            handle: tokio::sync::Mutex::new(None),
            dead: AtomicBool::new(false),
            integration: StdMutex::new(None),
            persist: StdMutex::new(PersistBackend::Direct),
            reattached: AtomicBool::new(false),
        };
        let chunk = "中文🚀日志输出测试！".repeat(200);
        for _ in 0..20 {
            push_scrollback(&session, &chunk);
        }
        let sb = session.scrollback.lock().unwrap();
        assert!(sb.len() <= 64 * 1024);
        assert!(sb.is_char_boundary(0));
        assert!(sb.ends_with('！'));
    }
}
