// ShellPilot Rust 后端与无桌面 CLI 入口
use shellpilot_server::cli::{self, CliAction};
use shellpilot_server::AppState;
use std::path::PathBuf;

fn env_port() -> Option<u16> {
    std::env::var("SHELLPILOT_PORT")
        .ok()
        .and_then(|p| p.parse::<u16>().ok())
}

fn env_bind() -> Option<String> {
    std::env::var("SHELLPILOT_BIND")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| s == "127.0.0.1" || s == "0.0.0.0")
}

fn open_browser(url: &str) {
    #[cfg(target_os = "windows")]
    {
        let _ = std::process::Command::new("cmd")
            .args(["/c", "start", "", url])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn();
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = std::process::Command::new("xdg-open")
            .arg(url)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn();
    }
}

fn main_umask_guard() { #[cfg(unix)] unsafe { libc::umask(0o077); } }
fn main() { main_umask_guard();
    let args: Vec<String> = std::env::args().collect();
    match cli::dispatch(&args) {
        CliAction::RunMcpStdio => {
            shellpilot_server::run_mcp_cli();
        }
        CliAction::Exit(code) => {
            std::process::exit(code);
        }
        CliAction::RunServer {
            bind,
            port,
            data_dir,
            unix_socket,
        } => {
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .expect("server runtime")
                .block_on(run_server(bind, port, data_dir, unix_socket));
        }
    }
}

async fn run_server(cli_bind: Option<String>, cli_port: Option<u16>, cli_data: Option<PathBuf>, cli_unix: Option<PathBuf>) {
    let data_dir = cli_data.unwrap_or_else(cli::default_cli_data_dir);
    shellpilot_server::init_data_dir(data_dir.clone());

    #[cfg(unix)]
    if let Some(sock_path) = cli_unix {
        let st = AppState::new();
        shellpilot_server::bootstrap(&st).await;
        if let Some(parent) = sock_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = std::fs::remove_file(&sock_path);
        let listener = match tokio::net::UnixListener::bind(&sock_path) {
            Ok(l) => l,
            Err(e) => {
                eprintln!("unix socket listen error ({}): {e}", sock_path.display());
                std::process::exit(1);
            }
        };
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600));
        }
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = async {
                    if let Some(ref mut s) = sigterm {
                        let _ = s.recv().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {}
            }
            let _ = stop_tx.send(());
        });
        let mcp_auth = shellpilot_server::mcp_http::load_or_init_auth_file().ok();
        println!("  🚀 ShellPilot 内置引擎已启动 (Unix Socket: {} · 零独立端口)", sock_path.display());
        if let Some(m) = mcp_auth {
            println!("  🤖 MCP 共享路径: {}/{}/mcp", st.auth.mcp_mount(), m.path_prefix);
        }
        shellpilot_server::serve_unix(st, listener, stop_rx).await;
        let _ = std::fs::remove_file(&sock_path);
        return;
    }
    let _ = cli_unix;

    let auth_cfg = shellpilot_server::web_auth::load_auth();
    let bind = if let Some(b) = cli_bind.or_else(env_bind) {
        match shellpilot_server::web_auth::validate_bind(&b) {
            Ok(valid) => valid,
            Err(err) => {
                eprintln!("错误：{err}");
                std::process::exit(2);
            }
        }
    } else if auth_cfg.enabled {
        auth_cfg.bind.clone()
    } else {
        "127.0.0.1".to_string()
    };

    let port = cli_port
        .or_else(env_port)
        .unwrap_or(if auth_cfg.port > 0 { auth_cfg.port } else { 3737 });

    let st = AppState::new();
    shellpilot_server::bootstrap(&st).await;

    let listener = match tokio::net::TcpListener::bind((bind.as_str(), port)).await {
        Ok(l) => l,
        Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
            if std::env::var("SHELLPILOT_ELECTRON").as_deref() == Ok("1") {
                std::env::set_var("SHELLPILOT_PORT_BUSY", "1");
                println!("  ⚠️ 端口 {} 已被占用——ShellPilot 多半已经在运行了。", port);
                return;
            }
            println!();
            println!("  ⚠️ 端口 {} 已被占用——ShellPilot 多半已经在运行了。", port);
            println!("  📍 直接使用: http://127.0.0.1:{}", port);
            if std::env::var("SHELLPILOT_OPEN").as_deref() == Ok("1") {
                open_browser(&format!("http://127.0.0.1:{}", port));
            }
            std::process::exit(0);
        }
        Err(e) => {
            eprintln!("listen error ({bind}:{port}): {e}");
            std::process::exit(1);
        }
    };

    let actual_port = listener.local_addr().map(|a| a.port()).unwrap_or(port);
    let (reload_tx, reload_rx) = tokio::sync::mpsc::unbounded_channel();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
    *st.auth.reload_tx.write().await = Some(reload_tx);
    st.auth.set_actual_listen(bind.clone(), actual_port).await;
    shellpilot_server::save_json(
        "runtime.json",
        &serde_json::json!({
            "port": actual_port,
            "bind": bind,
            "token": shellpilot_server::auth_crypto::random_hex(32)
        }),
    );

    let mcp_enabled = shellpilot_server::get_settings()["mcpEnabled"] == true;
    let mcp_auth = shellpilot_server::mcp_http::load_or_init_auth_file().ok();

    println!();
    println!("  🚀 ShellPilot 已启动");
    println!("  📁 数据目录: {}", data_dir.display());
    println!("  📍 本机地址: http://127.0.0.1:{}", actual_port);
    if bind == "0.0.0.0" {
        println!("  🌐 监听网卡: 0.0.0.0:{}（支持局域网/公网及反向代理接入）", actual_port);
    } else {
        println!("  🔒 监听网卡: 127.0.0.1:{}（仅本机或本机反向代理可访问）", actual_port);
    }
    if auth_cfg.enabled {
        println!(
            "  🛡️ 远程 Web: 已开启（管理员：{} · 2FA：{}）",
            auth_cfg.username,
            if auth_cfg.totp_enabled { "已开启" } else { "未开启" }
        );
    } else if auth_cfg.has_credentials() {
        println!("  🛡️ 远程 Web: 已关闭（执行 `shellpilot-server web enable` 可重新开启）");
    } else {
        println!("  🛡️ 远程 Web: 未开启（请先执行 `shellpilot-server web set-auth` 与 `web enable`）");
    }
    if let Some(m) = mcp_auth {
        println!(
            "  🤖 MCP 接口: {}（本机路径: http://127.0.0.1:{}/{}/mcp）",
            if mcp_enabled { "已开启" } else { "已关闭" },
            actual_port,
            m.path_prefix
        );
    }
    println!();

    if std::env::var("SHELLPILOT_OPEN").as_deref() == Ok("1") {
        open_browser(&format!("http://127.0.0.1:{}", actual_port));
    }

    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        let _ = stop_tx.send(());
    });

    shellpilot_server::serve_managed(st, listener, bind, actual_port, reload_rx, stop_rx).await;
}
