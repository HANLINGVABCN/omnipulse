//! Native Linux server workspace engine: real server directory browsing,
//! isolated /bin/sh command execution with process-group cleanup, and real interactive PTY terminal.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use serde_json::{json, Value};

#[cfg(target_os = "linux")]
pub fn default_workspace_dir() -> PathBuf {
    let dir = crate::data_dir().join("workspace");
    let _ = std::fs::create_dir_all(&dir);
    dir
}

#[cfg(not(target_os = "linux"))]
pub fn default_workspace_dir() -> PathBuf {
    crate::data_dir().join("workspace")
}

#[cfg(target_os = "linux")]
pub fn validate_linux_root(input: &Path) -> Result<PathBuf, String> {
    if !input.is_absolute() {
        return Err("请输入服务器上的绝对目录路径（例如 /var/lib/omnipulse-shellpilot/workspace）".into());
    }
    let clean = input.to_path_buf();
    let blocked_exact = [
        "/", "/bin", "/sbin", "/usr", "/lib", "/lib64", "/etc", "/proc", "/sys", "/dev",
        "/boot", "/run", "/var", "/var/lib", "/var/log",
    ];
    let blocked_prefix = ["/proc", "/sys", "/dev", "/etc", "/boot", "/usr", "/bin", "/sbin", "/lib", "/lib64"];

    if !clean.exists() {
        let s = clean.to_string_lossy();
        if blocked_exact.iter().any(|b| *b == s.as_ref())
            || blocked_prefix.iter().any(|p| s.as_ref() == *p || s.starts_with(&format!("{p}/")))
        {
            return Err("不能将系统目录作为工作区，请选择专门的工作文件夹".into());
        }
        std::fs::create_dir_all(&clean).map_err(|e| format!("无法创建工作区目录：{e}"))?;
    }

    let meta = std::fs::symlink_metadata(&clean).map_err(|e| format!("无法访问工作区目录：{e}"))?;
    if meta.file_type().is_symlink() {
        return Err("工作区目录不能是符号链接".into());
    }
    let root = clean.canonicalize().map_err(|e| format!("无法解析工作区路径：{e}"))?;
    if !root.is_dir() {
        return Err("工作区路径必须是文件夹".into());
    }
    let rs = root.to_string_lossy();
    if blocked_exact.iter().any(|b| *b == rs.as_ref())
        || blocked_prefix.iter().any(|p| rs.as_ref() == *p || rs.starts_with(&format!("{p}/")))
    {
        return Err("不能将系统核心目录作为工作区，请选择专门的工作文件夹".into());
    }

    // Protect ShellPilot's own config directory while explicitly permitting <data_dir>/workspace
    if let Ok(data) = crate::data_dir().canonicalize() {
        let allowed_ws = data.join("workspace");
        let in_allowed_ws = root == allowed_ws || root.starts_with(&allowed_ws);
        if !in_allowed_ws && (root == data || data.starts_with(&root) || root.starts_with(&data)) {
            return Err("不能直接选择 ShellPilot 配置目录，请使用其下的 workspace 子目录或其他专用目录".into());
        }
    }

    if let Ok(internal) = std::fs::symlink_metadata(root.join(".shellpilot")) {
        if internal.file_type().is_symlink() {
            return Err("工作区运行目录不能是符号链接".into());
        }
    }
    Ok(root)
}

#[cfg(target_os = "linux")]
pub fn browse_dirs(raw_path: &str) -> Result<Value, String> {
    let default_dir = default_workspace_dir();
    let target = if raw_path.trim().is_empty() {
        default_dir.clone()
    } else {
        PathBuf::from(raw_path.trim())
    };
    if !target.is_absolute() {
        return Err("目录路径必须是绝对路径".into());
    }
    let canon = target.canonicalize().map_err(|e| format!("无法打开目录：{e}"))?;
    if !canon.is_dir() {
        return Err("目标不是文件夹".into());
    }

    let mut dirs = Vec::new();
    let rd = std::fs::read_dir(&canon).map_err(|e| format!("无法读取目录内容：{e}"))?;
    for entry in rd.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with('.') {
            continue;
        }
        let path = entry.path();
        if let Ok(m) = std::fs::metadata(&path) {
            if m.is_dir() {
                dirs.push(json!({
                    "name": name,
                    "path": path.to_string_lossy(),
                }));
            }
        }
    }
    dirs.sort_by_key(|v| v["name"].as_str().unwrap_or("").to_lowercase());
    dirs.truncate(500);

    let parent = canon.parent().map(|p| p.to_string_lossy().to_string());
    let mut shortcuts = vec![json!({
        "label": "默认工作区",
        "path": default_dir.to_string_lossy(),
    })];
    for candidate in ["/opt", "/srv", "/root", "/home", "/tmp"] {
        let p = Path::new(candidate);
        if p.is_dir() {
            shortcuts.push(json!({ "label": candidate, "path": candidate }));
        }
    }

    Ok(json!({
        "path": canon.to_string_lossy(),
        "parent": parent,
        "defaultDirectory": default_dir.to_string_lossy(),
        "shortcuts": shortcuts,
        "dirs": dirs,
    }))
}

#[cfg(target_os = "linux")]
pub fn browse_mkdir(parent: &str, name: &str) -> Result<Value, String> {
    let name = name.trim();
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains(['/', '\\', '\0', '\r', '\n'])
    {
        return Err("文件夹名称无效".into());
    }
    let base = PathBuf::from(parent.trim())
        .canonicalize()
        .map_err(|e| format!("上级目录不存在：{e}"))?;
    if !base.is_dir() {
        return Err("上级路径不是目录".into());
    }
    let next = base.join(name);
    validate_linux_root(&next)?;
    Ok(json!({ "path": next.to_string_lossy() }))
}

#[cfg(target_os = "linux")]
pub async fn execute(
    root: &Path,
    command: &str,
    network: bool,
    timeout_ms: u64,
    mut cancel: Option<tokio::sync::watch::Receiver<bool>>,
    mut generation: tokio::sync::watch::Receiver<u64>,
) -> Result<Value, String> {
    use tokio::io::AsyncReadExt;

    let started = Instant::now();
    let mut cmd = tokio::process::Command::new("/bin/sh");
    cmd.arg("-c")
        .arg(command)
        .current_dir(root)
        .env_clear()
        .env("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
        .env("HOME", root)
        .env("PWD", root)
        .env("WORKSPACE_DIR", root)
        .env("TERM", "xterm-256color")
        .env("LANG", "C.UTF-8")
        .env("LC_ALL", "C.UTF-8")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());

    let isolate_net = !network;
    unsafe {
        cmd.pre_exec(move || {
            libc::setsid();
            if isolate_net {
                let _ = libc::unshare(libc::CLONE_NEWNET);
            }
            Ok(())
        });
    }

    let mut child = cmd.spawn().map_err(|e| format!("启动工作区命令失败：{e}"))?;
    let pid = child.id().unwrap_or(0) as libc::pid_t;

    let mut stdout = child.stdout.take().unwrap();
    let mut stderr = child.stderr.take().unwrap();

    const MAX_OUT: usize = 256 * 1024;
    let out_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        let mut truncated = false;
        while let Ok(n) = stdout.read(&mut chunk).await {
            if n == 0 {
                break;
            }
            let room = MAX_OUT.saturating_sub(buf.len());
            if room > 0 {
                buf.extend_from_slice(&chunk[..n.min(room)]);
            }
            if n > room {
                truncated = true;
            }
        }
        (String::from_utf8_lossy(&buf).into_owned(), truncated)
    });
    let err_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        let mut truncated = false;
        while let Ok(n) = stderr.read(&mut chunk).await {
            if n == 0 {
                break;
            }
            let room = MAX_OUT.saturating_sub(buf.len());
            if room > 0 {
                buf.extend_from_slice(&chunk[..n.min(room)]);
            }
            if n > room {
                truncated = true;
            }
        }
        (String::from_utf8_lossy(&buf).into_owned(), truncated)
    });

    let kill_pg = |p: libc::pid_t| {
        if p > 0 {
            unsafe {
                libc::kill(-p, libc::SIGKILL);
            }
        }
    };

    let deadline = tokio::time::sleep(Duration::from_millis(timeout_ms));
    tokio::pin!(deadline);

    let mut timed_out = false;
    let mut aborted: Option<&'static str> = None;
    let exit_code: i32;

    loop {
        tokio::select! {
            status = child.wait() => {
                exit_code = status.ok().and_then(|s| s.code()).unwrap_or(-1);
                break;
            }
            _ = &mut deadline => {
                timed_out = true;
                kill_pg(pid);
                let _ = child.wait().await;
                exit_code = -1;
                break;
            }
            res = generation.changed() => {
                let _ = res;
                aborted = Some("工作区配置已变更，命令已终止");
                kill_pg(pid);
                let _ = child.wait().await;
                exit_code = -1;
                break;
            }
            res = async {
                if let Some(rx) = cancel.as_mut() {
                    let _ = rx.changed().await;
                    *rx.borrow()
                } else {
                    std::future::pending::<bool>().await
                }
            } => {
                if res {
                    aborted = Some("任务已停止");
                    kill_pg(pid);
                    let _ = child.wait().await;
                    exit_code = -1;
                    break;
                }
            }
        }
    }

    let (out_str, out_trunc) = out_task.await.unwrap_or_default();
    let (err_str, err_trunc) = err_task.await.unwrap_or_default();
    if let Some(reason) = aborted {
        return Err(reason.into());
    }
    Ok(json!({
        "exitCode": exit_code,
        "stdout": out_str,
        "stderr": err_str,
        "truncated": out_trunc || err_trunc,
        "timedOut": timed_out,
        "durationMs": started.elapsed().as_millis() as u64,
        "engine": "linux-native",
    }))
}

#[cfg(target_os = "linux")]
fn set_pty_size(fd: libc::c_int, cols: u16, rows: u16) {
    let ws = libc::winsize {
        ws_row: rows.max(4),
        ws_col: cols.max(10),
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    unsafe {
        libc::ioctl(fd, libc::TIOCSWINSZ as _, &ws);
    }
}

#[cfg(target_os = "linux")]
pub async fn terminal(
    st: Arc<crate::AppState>,
    mut socket: axum::extract::ws::WebSocket,
    rel_path: String,
) -> Result<(), String> {
    use axum::extract::ws::Message;
    use std::ffi::CString;
    use std::os::unix::io::FromRawFd;
    use std::os::unix::process::CommandExt;

    let root = match st.workspace.root().await {
        Ok(r) => r,
        Err(e) => {
            let _ = socket.send(Message::Text(format!("\r\n{e}\r\n").into())).await;
            return Err(e);
        }
    };
    let cwd = if rel_path.is_empty() {
        root.clone()
    } else {
        match super::resolve(&root, &rel_path, false) {
            Ok(p) if p.is_dir() => p,
            Ok(p) => p.parent().unwrap_or(&root).to_path_buf(),
            Err(e) => {
                let _ = socket.send(Message::Text(format!("\r\n{e}\r\n").into())).await;
                return Err(e);
            }
        }
    };

    let ptmx = CString::new("/dev/ptmx").unwrap();
    let master_fd = unsafe { libc::open(ptmx.as_ptr(), libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC) };
    if master_fd < 0 {
        let msg = format!("无法分配 PTY 终端：{}", std::io::Error::last_os_error());
        let _ = socket.send(Message::Text(format!("\r\n{msg}\r\n").into())).await;
        return Err(msg);
    }
    let unlock: libc::c_int = 0;
    let mut ptn: libc::c_uint = 0;
    let setup_ok = unsafe {
        libc::ioctl(master_fd, libc::TIOCSPTLCK as _, &unlock) == 0
            && libc::ioctl(master_fd, libc::TIOCGPTN as _, &mut ptn) == 0
    };
    if !setup_ok {
        let err = std::io::Error::last_os_error();
        unsafe { libc::close(master_fd); }
        let msg = format!("PTY 初始化失败：{err}");
        let _ = socket.send(Message::Text(format!("\r\n{msg}\r\n").into())).await;
        return Err(msg);
    }
    set_pty_size(master_fd, 100, 30);

    let slave_path = CString::new(format!("/dev/pts/{ptn}")).unwrap();
    let slave_fd = unsafe { libc::open(slave_path.as_ptr(), libc::O_RDWR | libc::O_NOCTTY) };
    if slave_fd < 0 {
        let err = std::io::Error::last_os_error();
        unsafe { libc::close(master_fd); }
        let msg = format!("打开 PTY 从设备失败：{err}");
        let _ = socket.send(Message::Text(format!("\r\n{msg}\r\n").into())).await;
        return Err(msg);
    }

    let shell = if Path::new("/bin/bash").exists() { "/bin/bash" } else { "/bin/sh" };
    let slave_in = unsafe { std::process::Stdio::from_raw_fd(libc::dup(slave_fd)) };
    let slave_out = unsafe { std::process::Stdio::from_raw_fd(libc::dup(slave_fd)) };
    let slave_err = unsafe { std::process::Stdio::from_raw_fd(libc::dup(slave_fd)) };

    let mut cmd = std::process::Command::new(shell);
    if shell == "/bin/bash" {
        cmd.arg("--norc").arg("-i");
    } else {
        cmd.arg("-i");
    }
    cmd.current_dir(&cwd)
        .env_clear()
        .env("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
        .env("HOME", &root)
        .env("PWD", &cwd)
        .env("WORKSPACE_DIR", &root)
        .env("TERM", "xterm-256color")
        .env("COLORTERM", "truecolor")
        .env("LANG", "C.UTF-8")
        .env("LC_ALL", "C.UTF-8")
        .env("PS1", r"\[\e[1;33m\]workspace\[\e[0m\]:\[\e[1;34m\]\w\[\e[0m\]\$ ")
        .stdin(slave_in)
        .stdout(slave_out)
        .stderr(slave_err);

    unsafe {
        cmd.pre_exec(move || {
            libc::setsid();
            libc::ioctl(0, libc::TIOCSCTTY as _, 0 as libc::c_int);
            Ok(())
        });
    }

    let child = cmd.spawn();
    unsafe { libc::close(slave_fd); }
    let mut child = match child {
        Ok(c) => c,
        Err(e) => {
            unsafe { libc::close(master_fd); }
            let msg = format!("启动工作区终端失败：{e}");
            let _ = socket.send(Message::Text(format!("\r\n{msg}\r\n").into())).await;
            return Err(msg);
        }
    };
    let child_pid = child.id() as libc::pid_t;
    st.workspace.linux.terminals.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    st.workspace.linux.touch();

    let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
    let read_fd = unsafe { libc::dup(master_fd) };
    let reader_handle = std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        loop {
            let n = unsafe { libc::read(read_fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
            if n <= 0 {
                break;
            }
            if tx.blocking_send(buf[..n as usize].to_vec()).is_err() {
                break;
            }
        }
        unsafe { libc::close(read_fd); }
    });

    let mut generation = st.workspace.generation.subscribe();
    loop {
        tokio::select! {
            chunk = rx.recv() => {
                match chunk {
                    Some(bytes) => {
                        if socket.send(Message::Binary(bytes.into())).await.is_err() {
                            break;
                        }
                    }
                    None => break,
                }
            }
            ws_msg = socket.recv() => {
                match ws_msg {
                    Some(Ok(Message::Text(text))) => {
                        if let Ok(v) = serde_json::from_str::<Value>(&text) {
                            match v["type"].as_str() {
                                Some("input") => {
                                    if let Some(data) = v["data"].as_str() {
                                        let bytes = data.as_bytes();
                                        let mut off = 0;
                                        while off < bytes.len() {
                                            let w = unsafe { libc::write(master_fd, bytes[off..].as_ptr() as *const libc::c_void, bytes.len() - off) };
                                            if w <= 0 { break; }
                                            off += w as usize;
                                        }
                                    }
                                }
                                Some("resize") => {
                                    let cols = v["cols"].as_u64().unwrap_or(100).clamp(10, 400) as u16;
                                    let rows = v["rows"].as_u64().unwrap_or(30).clamp(4, 200) as u16;
                                    set_pty_size(master_fd, cols, rows);
                                }
                                _ => {}
                            }
                        }
                    }
                    Some(Ok(Message::Binary(bytes))) => {
                        let mut off = 0;
                        while off < bytes.len() {
                            let w = unsafe { libc::write(master_fd, bytes[off..].as_ptr() as *const libc::c_void, bytes.len() - off) };
                            if w <= 0 { break; }
                            off += w as usize;
                        }
                    }
                    Some(Ok(Message::Ping(p))) => {
                        let _ = socket.send(Message::Pong(p)).await;
                    }
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Err(_)) => break,
                    _ => {}
                }
            }
            _ = generation.changed() => {
                let _ = socket.send(Message::Text("\r\n工作区配置已变更，终端已关闭。\r\n".into())).await;
                break;
            }
        }
    }

    if child_pid > 0 {
        unsafe {
            libc::kill(-child_pid, libc::SIGHUP);
        }
    }
    unsafe { libc::close(master_fd); }
    let _ = tokio::task::spawn_blocking(move || {
        for _ in 0..10 {
            if let Ok(Some(_)) = child.try_wait() {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        if child_pid > 0 {
            unsafe { libc::kill(-child_pid, libc::SIGKILL); }
        }
        let _ = child.wait();
        let _ = reader_handle.join();
    })
    .await;

    st.workspace.linux.terminals.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    st.workspace.linux.touch();
    Ok(())
}
