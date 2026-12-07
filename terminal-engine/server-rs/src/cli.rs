//! Headless CLI subcommands for Linux / Windows servers:
//! Configure Web service (account/password, TOTP 2FA, bind/port, enable/disable),
//! manage MCP (enable/disable, mode, strict manual domain allowlist, prefix/token rotation, config output),
//! and start the server (`serve`).

use crate::mcp_http::{
    endpoint_pair, load_or_init_auth_file, normalize_allowed_domain, save_auth_file,
    PATH_PREFIX_LEN,
};
use crate::web_auth::{
    cli_2fa_confirm, cli_2fa_disable, cli_2fa_setup, load_auth, save_auth, set_credentials_in_file,
    set_remote_enabled_in_file,
};
use serde_json::json;
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::PathBuf;

pub enum CliAction {
    RunMcpStdio,
    RunServer {
        bind: Option<String>,
        port: Option<u16>,
        data_dir: Option<PathBuf>,
        unix_socket: Option<PathBuf>,
    },
    Exit(i32),
}

pub fn default_cli_data_dir() -> PathBuf {
    if let Some(env_dir) = std::env::var_os("SHELLPILOT_DATA").filter(|s| !s.is_empty()) {
        return PathBuf::from(env_dir);
    }
    if let Some(sys_dir) = crate::service_ctl::read_system_env_data_dir() {
        return sys_dir;
    }
    let cwd_data = PathBuf::from("data");
    if cwd_data.join("settings.json").is_file() || cwd_data.join("web-auth.json").is_file() {
        return cwd_data;
    }
    if let Some(base) = std::env::var_os("APPDATA") {
        return PathBuf::from(base).join("ShellPilot");
    }
    std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share")))
        .unwrap_or_else(|| PathBuf::from("data"))
        .join("ShellPilot")
}

fn take_opt(args: &mut Vec<String>, flag: &str) -> Option<String> {
    let pos = args.iter().position(|a| a == flag)?;
    if pos + 1 < args.len() {
        args.remove(pos);
        Some(args.remove(pos))
    } else {
        None
    }
}

fn take_flag(args: &mut Vec<String>, flag: &str) -> bool {
    if let Some(pos) = args.iter().position(|a| a == flag) {
        args.remove(pos);
        true
    } else {
        false
    }
}

fn read_secret_prompt(prompt: &str) -> Result<String, String> {
    eprint!("{prompt}");
    let _ = io::stderr().flush();
    #[cfg(unix)]
    let _ = std::process::Command::new("stty")
        .arg("-echo")
        .stdin(std::process::Stdio::inherit())
        .status();
    let mut line = String::new();
    let read_res = io::stdin().lock().read_line(&mut line);
    #[cfg(unix)]
    let _ = std::process::Command::new("stty")
        .arg("echo")
        .stdin(std::process::Stdio::inherit())
        .status();
    eprintln!();
    read_res.map_err(|e| e.to_string())?;
    Ok(line.trim_end_matches(&['\r', '\n'][..]).to_string())
}

fn print_help() {
    println!(
        r#"ShellPilot v{} 命令行与交互控制台（支持无桌面 Linux VPS / Windows）

最简单用法（推荐）:
  shellpilot                                          在交互终端中直接打开中文 TUI 管理菜单
  shellpilot menu | tui                               打开中文交互式管理菜单
  shellpilot setup                                    直接进入 5 步一键引导配置向导

常用快捷命令:
  shellpilot status                                   查看后台服务与监听状态
  shellpilot start | stop | restart                   后台启动 / 停止 / 重启服务
  shellpilot update [--check]                         检查最新版本并一键校验自更新
  shellpilot logs                                     查看最近 50 行运行日志
  shellpilot serve [--bind <地址>] [--port <端口>]     前台直接运行服务（供 systemd 或调试使用）
  shellpilot --mcp                                    以 STDIO 模式运行 MCP 服务端

进阶非交互子命令（脚本自动化）:
  shellpilot [--data <目录>] web status | set-auth | enable | disable | 2fa | logout-all
  shellpilot [--data <目录>] mcp status | enable | disable | domain | rotate | config

环境变量:
  SHELLPILOT_DATA   指定数据目录（默认读取 /etc/shellpilot/env 或 ~/.local/share/ShellPilot）
  SHELLPILOT_PORT   覆盖监听端口
  SHELLPILOT_BIND   覆盖监听地址（127.0.0.1 或 0.0.0.0）
  SHELLPILOT_SERVE  设为 1 时无参数启动直接运行服务，不进入交互菜单"#,
        crate::tui::APP_VERSION
    );
}

fn should_open_interactive_by_default() -> bool {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return false;
    }
    for key in [
        "SHELLPILOT_ELECTRON",
        "SHELLPILOT_SERVE",
        "SHELLPILOT_PORT",
        "SHELLPILOT_BIND",
        "SHELLPILOT_OPEN",
    ] {
        if std::env::var_os(key).is_some_and(|v| !v.is_empty()) {
            return false;
        }
    }
    true
}

pub fn dispatch(raw_args: &[String]) -> CliAction {
    let mut args: Vec<String> = raw_args.iter().skip(1).cloned().collect();

    if args.is_empty() {
        if should_open_interactive_by_default() {
            let resolved_data = default_cli_data_dir();
            crate::init_data_dir(resolved_data.clone());
            if let Err(err) = crate::validate_storage() {
                eprintln!("错误：{err}");
                return CliAction::Exit(1);
            }
            return CliAction::Exit(crate::tui::run_interactive(&resolved_data, false));
        }
        return CliAction::RunServer {
            bind: None,
            port: None,
            data_dir: None,
            unix_socket: std::env::var_os("SHELLPILOT_UNIX_SOCKET").filter(|v| !v.is_empty()).map(PathBuf::from),
        };
    }

    if args.len() == 1 && (args[0] == "--mcp" || args[0] == "mcp") {
        return CliAction::RunMcpStdio;
    }
    if args.iter().any(|a| a == "--mcp") {
        return CliAction::RunMcpStdio;
    }

    let data_dir = take_opt(&mut args, "--data").map(PathBuf::from);
    if args.is_empty() {
        if should_open_interactive_by_default() {
            let resolved_data = data_dir.unwrap_or_else(default_cli_data_dir);
            crate::init_data_dir(resolved_data.clone());
            if let Err(err) = crate::validate_storage() {
                eprintln!("错误：{err}");
                return CliAction::Exit(1);
            }
            return CliAction::Exit(crate::tui::run_interactive(&resolved_data, false));
        }
        return CliAction::RunServer {
            bind: None,
            port: None,
            data_dir,
            unix_socket: std::env::var_os("SHELLPILOT_UNIX_SOCKET").filter(|v| !v.is_empty()).map(PathBuf::from),
        };
    }

    if matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print_help();
        return CliAction::Exit(0);
    }

    if matches!(args[0].as_str(), "-v" | "--version" | "version") {
        println!("ShellPilot {}", crate::tui::APP_VERSION);
        return CliAction::Exit(0);
    }

    if args[0] == "serve" {
        args.remove(0);
        let bind = take_opt(&mut args, "--bind");
        let unix_socket = take_opt(&mut args, "--unix-socket")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("SHELLPILOT_UNIX_SOCKET").filter(|v| !v.is_empty()).map(PathBuf::from));
        let port = match take_opt(&mut args, "--port") {
            Some(p) => match p.parse::<u16>() {
                Ok(n) => Some(n),
                Err(_) => {
                    eprintln!("错误：无效端口号 {p}");
                    return CliAction::Exit(2);
                }
            },
            None => None,
        };
        return CliAction::RunServer {
            bind,
            port,
            data_dir,
            unix_socket,
        };
    }

    // Management & interactive TUI subcommands initialize data directory immediately
    let resolved_data = data_dir.unwrap_or_else(default_cli_data_dir);
    crate::init_data_dir(resolved_data.clone());
    if let Err(err) = crate::validate_storage() {
        eprintln!("错误：{err}");
        return CliAction::Exit(1);
    }

    if matches!(args[0].as_str(), "menu" | "tui" | "ui") {
        return CliAction::Exit(crate::tui::run_interactive(&resolved_data, false));
    }
    if args[0] == "setup" {
        return CliAction::Exit(crate::tui::run_interactive(&resolved_data, true));
    }

    let result = match args[0].as_str() {
        "start" => {
            let web = load_auth();
            crate::service_ctl::start_service(&resolved_data, web.port).map(|m| println!("✓ {m}"))
        }
        "stop" => crate::service_ctl::stop_service(&resolved_data).map(|m| println!("✓ {m}")),
        "restart" => {
            let web = load_auth();
            crate::service_ctl::restart_service(&resolved_data, web.port).map(|m| println!("✓ {m}"))
        }
        "status" => {
            let web = load_auth();
            let st = crate::service_ctl::query_status(&resolved_data, web.port);
            println!("服务状态    : {} ({})", if st.running { "运行中" } else { "未运行" }, st.detail);
            println!("数据目录    : {}", resolved_data.display());
            println!("远程 Web    : {}（监听 {}:{}）", if web.enabled { "已开启" } else { "未开启" }, web.bind, web.port);
            let settings = crate::get_settings();
            println!("MCP 联动    : {}", if settings["mcpEnabled"] == true { "已开启" } else { "未开启" });
            Ok(())
        }
        "logs" => {
            println!("{}", crate::service_ctl::read_recent_logs(&resolved_data, 50));
            Ok(())
        }
        "update" | "upgrade" => (|| -> Result<(), String> {
            let check_only = args.iter().any(|a| a == "--check");
            let info = crate::updater::check_latest_blocking()?;
            println!("当前版本 : v{}", info.current_version);
            println!("最新版本 : v{} ({})", info.latest_version, info.tag_name);
            if !info.has_update {
                println!("✓ 当前已是最新版本。");
                Ok(())
            } else if check_only {
                println!(
                    "发现新版本 v{}，可运行 `shellpilot update` 一键更新。",
                    info.latest_version
                );
                Ok(())
            } else {
                #[cfg(target_os = "linux")]
                {
                    let msg = crate::updater::apply_linux_update_from_tui(&info, &resolved_data)?;
                    println!("✓ {msg}");
                    Ok(())
                }
                #[cfg(not(target_os = "linux"))]
                {
                    println!(
                        "请打开应用「配置 -> 软件更新」或前往发布页更新：{}",
                        info.release_url
                    );
                    Ok(())
                }
            }
        })(),
        "web" => run_web_cmd(&mut args[1..].to_vec(), &resolved_data),
        "mcp" => run_mcp_cmd(&mut args[1..].to_vec(), &resolved_data),
        other => Err(format!("未知子命令：{other}（直接运行 shellpilot 进入交互菜单，或 --help 查看用法）")),
    };

    match result {
        Ok(()) => CliAction::Exit(0),
        Err(msg) => {
            eprintln!("错误：{msg}");
            CliAction::Exit(1)
        }
    }
}

fn run_web_cmd(args: &mut Vec<String>, data_dir: &PathBuf) -> Result<(), String> {
    let sub = args.first().map(String::as_str).unwrap_or("status").to_string();
    if !args.is_empty() {
        args.remove(0);
    }
    match sub.as_str() {
        "status" => {
            let cfg = load_auth();
            println!("数据目录    : {}", data_dir.display());
            println!("远程 Web    : {}", if cfg.enabled { "已开启" } else { "已关闭" });
            println!("监听地址    : {}:{}", cfg.bind, cfg.port);
            println!(
                "管理员账号  : {}",
                if cfg.has_credentials() {
                    cfg.username.as_str()
                } else {
                    "（未设置，开启前需先执行 web set-auth）"
                }
            );
            println!(
                "两步验证2FA : {}",
                if cfg.totp_enabled {
                    format!("已开启（剩余 {} 个恢复码）", cfg.recovery_hashes.len())
                } else {
                    "未开启".into()
                }
            );
            Ok(())
        }
        "set-auth" => {
            let username = take_opt(args, "--username")
                .or_else(|| take_opt(args, "-u"))
                .ok_or("请通过 --username <账号> 指定管理员账号")?;
            let password = if let Some(p) = take_opt(args, "--password").or_else(|| take_opt(args, "-p")) {
                p
            } else if take_flag(args, "--password-stdin") {
                let mut line = String::new();
                io::stdin().lock().read_line(&mut line).map_err(|e| e.to_string())?;
                line.trim_end_matches(&['\r', '\n'][..]).to_string()
            } else {
                let p1 = read_secret_prompt("请输入管理员密码（至少 8 位）: ")?;
                let p2 = read_secret_prompt("请再次输入密码确认: ")?;
                if p1 != p2 {
                    return Err("两次输入的密码不一致".into());
                }
                p1
            };
            let cfg = set_credentials_in_file(&username, &password)?;
            println!("✓ 已保存管理员凭据（账号：{}）。原有远程会话已全部失效。", cfg.username);
            if !cfg.enabled {
                println!("提示：接下来可执行 `shellpilot-server web enable` 开启远程 Web 服务。");
            }
            Ok(())
        }
        "enable" => {
            let bind = take_opt(args, "--bind");
            let port = match take_opt(args, "--port") {
                Some(p) => Some(p.parse::<u16>().map_err(|_| format!("无效端口号：{p}"))?),
                None => None,
            };
            let cfg = set_remote_enabled_in_file(true, bind.as_deref(), port)?;
            println!(
                "✓ 远程 Web 服务已开启：监听 {}:{}（管理员：{}，2FA：{}）",
                cfg.bind,
                cfg.port,
                cfg.username,
                if cfg.totp_enabled { "已开启" } else { "未开启" }
            );
            println!("提示：如果服务已在后台运行，重启服务或等待热加载生效；首次启动请执行 `shellpilot-server serve`。");
            Ok(())
        }
        "disable" => {
            set_remote_enabled_in_file(false, None, None)?;
            println!("✓ 远程 Web 服务已关闭，所有远程会话已吊销。");
            Ok(())
        }
        "logout-all" => {
            let mut cfg = load_auth();
            cfg.session_version = cfg.session_version.saturating_add(1);
            cfg.updated_at = crate::now_ms();
            save_auth(&cfg)?;
            println!("✓ 已吊销全部远程 Web 登录会话。");
            Ok(())
        }
        "2fa" => {
            let action = args.first().map(String::as_str).unwrap_or("").to_string();
            if !args.is_empty() {
                args.remove(0);
            }
            match action.as_str() {
                "setup" => {
                    let (secret, uri, qr) = cli_2fa_setup()?;
                    println!("请使用验证器 App（Google Authenticator / 1Password / Bitwarden 等）扫描下方二维码：\n");
                    println!("{qr}");
                    println!("手动密钥 : {secret}");
                    println!("URI      : {uri}\n");
                    println!("扫码后执行以下命令完成启用：");
                    println!("  shellpilot-server web 2fa confirm --code <6位动态验证码>");
                    Ok(())
                }
                "confirm" => {
                    let code = take_opt(args, "--code")
                        .or_else(|| args.first().cloned())
                        .ok_or("请通过 --code <6位验证码> 传入动态验证码")?;
                    let recovery = cli_2fa_confirm(&code)?;
                    println!("✓ 两步验证（2FA）已正式开启！\n");
                    println!("请妥善保存以下 8 个一次性恢复码（仅展示这一次，丢失验证器时可用于应急登录）：");
                    for (i, c) in recovery.iter().enumerate() {
                        println!("  {}. {}", i + 1, c);
                    }
                    Ok(())
                }
                "disable" => {
                    cli_2fa_disable()?;
                    println!("✓ 两步验证（2FA）已关闭。");
                    Ok(())
                }
                _ => Err("用法：web 2fa <setup | confirm --code <6位码> | disable>".into()),
            }
        }
        _ => Err(format!("未知 web 子命令：{sub}（运行 --help 查看用法）")),
    }
}

fn run_mcp_cmd(args: &mut Vec<String>, data_dir: &PathBuf) -> Result<(), String> {
    let sub = args.first().map(String::as_str).unwrap_or("status").to_string();
    if !args.is_empty() {
        args.remove(0);
    }
    match sub.as_str() {
        "status" => {
            let settings = crate::get_settings();
            let auth = load_or_init_auth_file()?;
            let web = load_auth();
            let port = crate::load_json("runtime.json")
                .and_then(|v| v["port"].as_u64())
                .filter(|p| *p > 0 && *p <= 65535)
                .unwrap_or(web.port as u64);
            let mode = if settings["mcpReadOnly"].as_bool().unwrap_or(true) {
                "readonly"
            } else {
                settings["mcpApprovalMode"].as_str().unwrap_or("ask")
            };
            println!("数据目录        : {}", data_dir.display());
            println!(
                "MCP 状态        : {}",
                if settings["mcpEnabled"] == true { "已开启" } else { "已关闭" }
            );
            println!("执行模式        : {mode}");
            println!("随机路径前缀    : {}", auth.path_prefix);
            println!("本机 HTTP 地址  : http://127.0.0.1:{port}/{}/mcp", auth.path_prefix);
            println!("本机 SSE 地址   : http://127.0.0.1:{port}/{}/mcp/sse", auth.path_prefix);
            println!("连接密钥(Bearer): {}", auth.token);
            if auth.allowed_domains.is_empty() {
                println!("远程域名白名单  : （空 —— 仅允许本机 127.0.0.1 访问）");
            } else {
                println!("远程域名白名单  :");
                for d in &auth.allowed_domains {
                    println!("  - {d}  ->  {d}/{}/mcp", auth.path_prefix);
                }
            }
            Ok(())
        }
        "enable" => {
            let mut settings = crate::get_settings();
            settings["mcpEnabled"] = json!(true);
            if let Some(mode) = take_opt(args, "--mode") {
                match mode.as_str() {
                    "readonly" => {
                        settings["mcpReadOnly"] = json!(true);
                        settings["mcpApprovalMode"] = json!("ask");
                    }
                    "ask" | "ai" | "auto" | "full" => {
                        settings["mcpReadOnly"] = json!(false);
                        settings["mcpApprovalMode"] = json!(mode);
                    }
                    _ => return Err("执行模式仅支持：readonly | ask | ai | auto | full".into()),
                }
            }
            crate::save_settings(&settings);
            let auth = load_or_init_auth_file()?;
            println!("✓ MCP 已开启（随机长路径前缀：/{}/mcp）。", auth.path_prefix);
            Ok(())
        }
        "disable" => {
            let mut settings = crate::get_settings();
            settings["mcpEnabled"] = json!(false);
            crate::save_settings(&settings);
            println!("✓ MCP 已关闭。");
            Ok(())
        }
        "domain" => {
            let action = args.first().map(String::as_str).unwrap_or("list").to_string();
            if !args.is_empty() {
                args.remove(0);
            }
            let mut auth = load_or_init_auth_file()?;
            match action.as_str() {
                "list" => {
                    if auth.allowed_domains.is_empty() {
                        println!("远程域名白名单为空（仅本机 127.0.0.1 可调用 MCP）。");
                    } else {
                        for d in &auth.allowed_domains {
                            println!("{d}");
                        }
                    }
                    Ok(())
                }
                "add" => {
                    let raw = args.first().ok_or("请指定要添加的完整域名，例如 https://sp.example.com")?;
                    let norm = normalize_allowed_domain(raw)?;
                    if !auth.allowed_domains.contains(&norm) {
                        auth.allowed_domains.push(norm.clone());
                        save_auth_file(&auth)?;
                    }
                    println!("✓ 已添加到 MCP 远程域名白名单：{norm}");
                    println!("  HTTP : {norm}/{}/mcp", auth.path_prefix);
                    println!("  SSE  : {norm}/{}/mcp/sse", auth.path_prefix);
                    Ok(())
                }
                "remove" | "rm" | "delete" => {
                    let raw = args.first().ok_or("请指定要移除的域名")?;
                    let norm = normalize_allowed_domain(raw).unwrap_or_else(|_| raw.trim().trim_end_matches('/').to_ascii_lowercase());
                    let before = auth.allowed_domains.len();
                    auth.allowed_domains.retain(|d| d != &norm);
                    if auth.allowed_domains.len() == before {
                        return Err(format!("白名单中不存在该域名：{raw}"));
                    }
                    save_auth_file(&auth)?;
                    println!("✓ 已从 MCP 远程域名白名单移除：{norm}");
                    Ok(())
                }
                _ => Err("用法：mcp domain <list | add <https://域名> | remove <https://域名>>".into()),
            }
        }
        "rotate" => {
            let rot_prefix = take_flag(args, "--prefix");
            let rot_token = take_flag(args, "--token");
            let rot_all = take_flag(args, "--all") || (!rot_prefix && !rot_token);
            let mut auth = load_or_init_auth_file()?;
            if rot_all || rot_prefix {
                auth.path_prefix = crate::auth_crypto::random_urlsafe(PATH_PREFIX_LEN);
            }
            if rot_all || rot_token {
                auth.token = crate::auth_crypto::random_hex(32);
            }
            save_auth_file(&auth)?;
            println!("✓ 已完成轮换：");
            println!("  新随机路径前缀 : {}", auth.path_prefix);
            println!("  新连接密钥     : {}", auth.token);
            println!("提示：如果服务端正在运行，请在 Web 界面点击轮换或重启服务端立即生效。");
            Ok(())
        }
        "config" => {
            let transport = take_opt(args, "--transport").unwrap_or_else(|| "http".into());
            let format = take_opt(args, "--format").unwrap_or_else(|| "json".into());
            let domain = take_opt(args, "--domain");
            let auth = load_or_init_auth_file()?;
            let web = load_auth();
            let port = crate::load_json("runtime.json")
                .and_then(|v| v["port"].as_u64())
                .filter(|p| *p > 0 && *p <= 65535)
                .unwrap_or(web.port as u64);

            if transport == "stdio" {
                let cfg = crate::mcp_runtime::configuration()?;
                if format == "toml" {
                    println!(
                        "[mcp_servers.shellpilot]\ncommand = {}\nargs = [\"--mcp\"]\n\n[mcp_servers.shellpilot.env]\nSHELLPILOT_DATA = {}",
                        serde_json::to_string(&cfg["command"]).unwrap_or_default(),
                        serde_json::to_string(&cfg["env"]["SHELLPILOT_DATA"]).unwrap_or_default()
                    );
                } else {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({ "mcpServers": { "shellpilot": cfg } }))
                            .unwrap()
                    );
                }
                return Ok(());
            }

            let base = if let Some(d) = domain {
                let norm = normalize_allowed_domain(&d)?;
                if !auth.allowed_domains.contains(&norm) {
                    return Err(format!(
                        "域名 {norm} 不在手动白名单中，请先执行 `shellpilot-server mcp domain add {norm}`"
                    ));
                }
                norm
            } else {
                format!("http://127.0.0.1:{port}")
            };

            let (http, sse) = endpoint_pair(&base, &auth.path_prefix, &auth.token);
            let entry = match transport.as_str() {
                "http" => http,
                "sse" => sse,
                _ => return Err("transport 仅支持 http | sse | stdio".into()),
            };
            if format == "toml" {
                println!(
                    "[mcp_servers.shellpilot]\nurl = {}\nhttp_headers = {{ Authorization = {} }}",
                    serde_json::to_string(&entry["url"]).unwrap_or_default(),
                    serde_json::to_string(&entry["headers"]["Authorization"]).unwrap_or_default()
                );
            } else {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({ "mcpServers": { "shellpilot": entry } }))
                        .unwrap()
                );
            }
            Ok(())
        }
        _ => Err(format!("未知 mcp 子命令：{sub}（运行 --help 查看用法）")),
    }
}

/// Headless server runner reusable from both `shellpilot-server` and `shellpilot-app` CLI modes.
pub fn run_headless_server(
    cli_bind: Option<String>,
    cli_port: Option<u16>,
    cli_data: Option<PathBuf>,
) {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("server runtime")
        .block_on(async move {
            let data_dir = cli_data.unwrap_or_else(default_cli_data_dir);
            crate::init_data_dir(data_dir);
            let auth_cfg = load_auth();
            let bind = cli_bind
                .and_then(|b| crate::web_auth::validate_bind(&b).ok())
                .unwrap_or_else(|| {
                    if auth_cfg.enabled {
                        auth_cfg.bind.clone()
                    } else {
                        "127.0.0.1".into()
                    }
                });
            let port = cli_port.unwrap_or(if auth_cfg.port > 0 { auth_cfg.port } else { 3737 });
            let st = crate::AppState::new();
            crate::bootstrap(&st).await;
            let Ok(listener) = tokio::net::TcpListener::bind((bind.as_str(), port)).await else {
                eprintln!("无法监听 {bind}:{port}");
                std::process::exit(1);
            };
            let actual_port = listener.local_addr().map(|a| a.port()).unwrap_or(port);
            let (reload_tx, reload_rx) = tokio::sync::mpsc::unbounded_channel();
            let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
            *st.auth.reload_tx.write().await = Some(reload_tx);
            st.auth.set_actual_listen(bind.clone(), actual_port).await;
            crate::save_json(
                "runtime.json",
                &json!({
                    "port": actual_port,
                    "bind": bind,
                    "token": crate::auth_crypto::random_hex(32)
                }),
            );
            tokio::spawn(async move {
                let _ = tokio::signal::ctrl_c().await;
                let _ = stop_tx.send(());
            });
            crate::serve_managed(st, listener, bind, actual_port, reload_rx, stop_rx).await;
        });
}
