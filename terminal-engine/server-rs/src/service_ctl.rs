//! Cross-platform background service management for headless Linux VPS and containers.
//! Supports:
//! 1. systemd system unit (`shellpilot.service`, typical root VPS)
//! 2. built-in detached daemon with PID file + log file (Docker / LXC / NAT containers / non-root)
//! 3. live `/api/health` loopback probe to detect externally managed instances (tmux/supervisor/manual)

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

pub const SYSTEM_ENV_FILE: &str = "/etc/shellpilot/env";
pub const SYSTEM_UNIT_FILE: &str = "/etc/systemd/system/shellpilot.service";
pub const DEFAULT_SYSTEM_DATA_DIR: &str = "/var/lib/shellpilot";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceBackend {
    Systemd,
    Daemon,
    External,
}

impl ServiceBackend {
    pub fn label(self) -> &'static str {
        match self {
            Self::Systemd => "systemd",
            Self::Daemon => "后台守护",
            Self::External => "外部进程",
        }
    }
}

#[derive(Clone, Debug)]
pub struct ServiceStatus {
    pub running: bool,
    pub healthy: bool,
    pub pid: Option<u32>,
    pub autostart: bool,
    pub backend: ServiceBackend,
    pub listen_bind: Option<String>,
    pub listen_port: Option<u16>,
    pub detail: String,
}

/// If `/etc/shellpilot/env` defines `SHELLPILOT_DATA` and this process can access it,
/// return it so `systemd` and interactive `shellpilot` always operate on the same data dir.
pub fn read_system_env_data_dir() -> Option<PathBuf> {
    #[cfg(unix)]
    {
        let content = std::fs::read_to_string(SYSTEM_ENV_FILE).ok()?;
        for raw_line in content.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some(rest) = line.strip_prefix("SHELLPILOT_DATA=") {
                let val = rest.trim().trim_matches('"').trim_matches('\'');
                if val.is_empty() {
                    continue;
                }
                let p = PathBuf::from(val);
                if is_root_user() || dir_is_writable(&p) {
                    return Some(p);
                }
            }
        }
        None
    }
    #[cfg(not(unix))]
    {
        None
    }
}

#[cfg(unix)]
pub fn is_root_user() -> bool {
    Command::new("id")
        .arg("-u")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim() == "0")
        .unwrap_or(false)
}

#[cfg(not(unix))]
pub fn is_root_user() -> bool {
    false
}

#[cfg(unix)]
fn dir_is_writable(dir: &Path) -> bool {
    if !dir.exists() {
        return false;
    }
    let probe = dir.join(format!(".sp-rw-{}", std::process::id()));
    if std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
        .is_ok()
    {
        let _ = std::fs::remove_file(&probe);
        true
    } else {
        false
    }
}

#[cfg(unix)]
pub fn has_systemd_runtime() -> bool {
    Path::new("/run/systemd/system").is_dir() && command_exists("systemctl")
}

#[cfg(not(unix))]
pub fn has_systemd_runtime() -> bool {
    false
}

#[cfg(unix)]
pub fn has_systemd_unit() -> bool {
    has_systemd_runtime() && Path::new(SYSTEM_UNIT_FILE).is_file()
}

#[cfg(not(unix))]
pub fn has_systemd_unit() -> bool {
    false
}

pub fn command_exists(name: &str) -> bool {
    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            let full = dir.join(name);
            if full.is_file() {
                return true;
            }
        }
    }
    false
}

pub fn pid_file(data_dir: &Path) -> PathBuf {
    data_dir.join("shellpilot.pid")
}

pub fn log_file(data_dir: &Path) -> PathBuf {
    data_dir.join("shellpilot.log")
}

pub fn probe_health(port: u16) -> Option<serde_json::Value> {
    if port == 0 {
        return None;
    }
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(450)).ok()?;
    let _ = stream.set_read_timeout(Some(Duration::from_millis(600)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(450)));
    let req = format!(
        "GET /api/health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).ok()?;
    let mut buf = Vec::new();
    let _ = stream.read_to_end(&mut buf);
    let text = String::from_utf8_lossy(&buf);
    if !text.starts_with("HTTP/1.1 200") && !text.starts_with("HTTP/1.0 200") {
        return None;
    }
    let body = text.split("\r\n\r\n").nth(1)?;
    serde_json::from_str::<serde_json::Value>(body).ok()
}

fn read_runtime_json(data_dir: &Path) -> Option<(String, u16)> {
    let raw = std::fs::read_to_string(data_dir.join("runtime.json")).ok()?;
    let val: serde_json::Value = serde_json::from_str(&raw).ok()?;
    let port = val["port"].as_u64().filter(|p| *p > 0 && *p <= 65535)? as u16;
    let bind = val["bind"].as_str().unwrap_or("127.0.0.1").to_string();
    Some((bind, port))
}

#[cfg(unix)]
fn pid_is_shellpilot(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    let proc_path = PathBuf::from(format!("/proc/{pid}/cmdline"));
    if let Ok(bytes) = std::fs::read(&proc_path) {
        if bytes.is_empty() {
            return false;
        }
        let lower = String::from_utf8_lossy(&bytes).to_ascii_lowercase();
        return lower.contains("shellpilot");
    }
    // Fallback for non-/proc Unix systems
    Command::new("kill")
        .args(["-0", &pid.to_string()])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

#[cfg(not(unix))]
fn pid_is_shellpilot(_pid: u32) -> bool {
    false
}

fn read_daemon_pid(data_dir: &Path) -> Option<u32> {
    let text = std::fs::read_to_string(pid_file(data_dir)).ok()?;
    let pid = text.trim().parse::<u32>().ok()?;
    if pid_is_shellpilot(pid) {
        Some(pid)
    } else {
        None
    }
}

#[cfg(unix)]
fn query_systemd_status() -> (bool, Option<u32>, bool) {
    let active = Command::new("systemctl")
        .args(["is-active", "--quiet", "shellpilot.service"])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    let enabled = Command::new("systemctl")
        .args(["is-enabled", "--quiet", "shellpilot.service"])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    let pid = if active {
        Command::new("systemctl")
            .args(["show", "-p", "MainPID", "--value", "shellpilot.service"])
            .output()
            .ok()
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .and_then(|s| s.trim().parse::<u32>().ok())
            .filter(|p| *p > 0)
    } else {
        None
    };
    (active, pid, enabled)
}

pub fn query_status(data_dir: &Path, configured_port: u16) -> ServiceStatus {
    let runtime = read_runtime_json(data_dir);
    let probe_port = runtime
        .as_ref()
        .map(|(_, p)| *p)
        .unwrap_or(if configured_port > 0 { configured_port } else { 3737 });

    #[cfg(unix)]
    if has_systemd_unit() {
        let (running, pid, autostart) = query_systemd_status();
        let health = if running { probe_health(probe_port) } else { None };
        let (listen_bind, listen_port) = if running {
            match runtime {
                Some((b, p)) => (Some(b), Some(p)),
                None => (None, Some(probe_port)),
            }
        } else {
            (None, None)
        };
        let detail = if running {
            match pid {
                Some(p) => format!("systemd · PID {p}"),
                None => "systemd".into(),
            }
        } else {
            "systemd · 未运行".into()
        };
        return ServiceStatus {
            running,
            healthy: health.is_some(),
            pid,
            autostart,
            backend: ServiceBackend::Systemd,
            listen_bind,
            listen_port,
            detail,
        };
    }

    if let Some(pid) = read_daemon_pid(data_dir) {
        let health = probe_health(probe_port);
        let (listen_bind, listen_port) = match runtime {
            Some((b, p)) => (Some(b), Some(p)),
            None => (None, Some(probe_port)),
        };
        return ServiceStatus {
            running: true,
            healthy: health.is_some(),
            pid: Some(pid),
            autostart: false,
            backend: ServiceBackend::Daemon,
            listen_bind,
            listen_port,
            detail: format!("后台守护 · PID {pid}"),
        };
    }

    if let Some(health) = probe_health(probe_port) {
        let is_sp = health["ok"] == true;
        if is_sp {
            let (listen_bind, listen_port) = match runtime {
                Some((b, p)) => (Some(b), Some(p)),
                None => (Some("127.0.0.1".into()), Some(probe_port)),
            };
            return ServiceStatus {
                running: true,
                healthy: true,
                pid: None,
                autostart: false,
                backend: ServiceBackend::External,
                listen_bind,
                listen_port,
                detail: "外部进程运行中".into(),
            };
        }
    }

    ServiceStatus {
        running: false,
        healthy: false,
        pid: None,
        autostart: false,
        backend: ServiceBackend::Daemon,
        listen_bind: None,
        listen_port: None,
        detail: "未运行".into(),
    }
}

fn wait_until_healthy(data_dir: &Path, fallback_port: u16, timeout_ms: u64) -> bool {
    let deadline = std::time::Instant::now() + Duration::from_millis(timeout_ms);
    while std::time::Instant::now() < deadline {
        let port = read_runtime_json(data_dir)
            .map(|(_, p)| p)
            .unwrap_or(fallback_port);
        if probe_health(port).is_some() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(120));
    }
    false
}

#[cfg(unix)]
pub fn install_systemd_service(data_dir: &Path) -> Result<String, String> {
    if !has_systemd_runtime() {
        return Err("当前系统未运行 systemd（常见于 Docker / LXC 容器），请直接使用内置后台守护启停即可。".into());
    }
    if !is_root_user() {
        return Err("安装系统级 systemd 开机自启需要 root 权限（请使用 sudo shellpilot）。".into());
    }

    std::fs::create_dir_all(data_dir)
        .map_err(|e| format!("无法创建数据目录 {}：{e}", data_dir.display()))?;
    if let Some(parent) = Path::new(SYSTEM_ENV_FILE).parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("无法创建 {}：{e}", parent.display()))?;
    }

    let env_content = format!("SHELLPILOT_DATA={}\n", data_dir.display());
    std::fs::write(SYSTEM_ENV_FILE, env_content)
        .map_err(|e| format!("写入 {SYSTEM_ENV_FILE} 失败：{e}"))?;

    let exe = std::env::current_exe()
        .ok()
        .and_then(|p| std::fs::canonicalize(p).ok())
        .unwrap_or_else(|| PathBuf::from("/usr/local/bin/shellpilot"));

    let unit = format!(
        "[Unit]\n\
         Description=ShellPilot Remote Web & MCP Server\n\
         After=network-online.target\n\
         Wants=network-online.target\n\
         \n\
         [Service]\n\
         Type=simple\n\
         EnvironmentFile=-{SYSTEM_ENV_FILE}\n\
         ExecStart={} serve\n\
         Restart=always\n\
         RestartSec=3\n\
         LimitNOFILE=65536\n\
         \n\
         [Install]\n\
         WantedBy=multi-user.target\n",
        exe.display()
    );
    std::fs::write(SYSTEM_UNIT_FILE, unit)
        .map_err(|e| format!("写入 {SYSTEM_UNIT_FILE} 失败：{e}"))?;

    let out1 = Command::new("systemctl")
        .arg("daemon-reload")
        .output()
        .map_err(|e| format!("执行 systemctl daemon-reload 失败：{e}"))?;
    if !out1.status.success() {
        return Err(format!(
            "systemctl daemon-reload 失败：{}",
            String::from_utf8_lossy(&out1.stderr).trim()
        ));
    }

    let out2 = Command::new("systemctl")
        .args(["enable", "shellpilot.service"])
        .output()
        .map_err(|e| format!("执行 systemctl enable 失败：{e}"))?;
    if !out2.status.success() {
        return Err(format!(
            "systemctl enable 失败：{}",
            String::from_utf8_lossy(&out2.stderr).trim()
        ));
    }

    Ok(format!(
        "已安装并开启 systemd 开机自启（{SYSTEM_UNIT_FILE}）"
    ))
}

#[cfg(not(unix))]
pub fn install_systemd_service(_data_dir: &Path) -> Result<String, String> {
    Err("systemd 服务仅适用于 Linux 系统。".into())
}

#[cfg(unix)]
pub fn start_service(data_dir: &Path, configured_port: u16) -> Result<String, String> {
    std::fs::create_dir_all(data_dir)
        .map_err(|e| format!("无法创建数据目录 {}：{e}", data_dir.display()))?;

    // If root on a systemd host without unit yet, install unit automatically for seamless experience.
    if has_systemd_unit() {
        let out = Command::new("systemctl")
            .args(["start", "shellpilot.service"])
            .output()
            .map_err(|e| format!("调用 systemctl start 失败：{e}"))?;
        if !out.status.success() {
            return Err(format!(
                "systemd 启动失败：{}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        let ok = wait_until_healthy(data_dir, configured_port, 5000);
        return if ok {
            Ok("已通过 systemd 启动服务，接口探活正常。".into())
        } else {
            Ok("已触发 systemd 启动（如端口冲突或启动异常，请查看运行日志）。".into())
        };
    }

    if let Some(pid) = read_daemon_pid(data_dir) {
        return Ok(format!("后台服务已在运行中（PID {pid}）。"));
    }

    let exe = std::env::current_exe().map_err(|e| format!("无法获取当前程序路径：{e}"))?;
    let log_path = log_file(data_dir);
    let out = Command::new("/bin/sh")
        .args([
            "-c",
            r#"(trap "" HUP; exec "$1" --data "$2" serve >> "$3" 2>&1 < /dev/null) & echo $!"#,
            "sh",
            &exe.to_string_lossy(),
            &data_dir.to_string_lossy(),
            &log_path.to_string_lossy(),
        ])
        .output()
        .map_err(|e| format!("启动后台进程失败：{e}"))?;

    if !out.status.success() {
        return Err(format!(
            "启动后台进程失败：{}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let pid_text = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let pid: u32 = pid_text
        .parse()
        .map_err(|_| format!("无法解析后台进程 PID：{pid_text}"))?;
    std::fs::write(pid_file(data_dir), format!("{pid}\n"))
        .map_err(|e| format!("写入 PID 文件失败：{e}"))?;

    let ok = wait_until_healthy(data_dir, configured_port, 5000);
    if !pid_is_shellpilot(pid) {
        let _ = std::fs::remove_file(pid_file(data_dir));
        let tail = read_recent_logs(data_dir, 12);
        return Err(format!("后台进程启动后立即退出。\n最近日志：\n{tail}"));
    }
    if ok {
        Ok(format!(
            "已在后台启动服务（PID {pid}），日志文件：{}",
            log_path.display()
        ))
    } else {
        Ok(format!(
            "已启动后台进程（PID {pid}），暂未收到健康响应，可查看日志：{}",
            log_path.display()
        ))
    }
}

#[cfg(not(unix))]
pub fn start_service(_data_dir: &Path, _configured_port: u16) -> Result<String, String> {
    Err("Windows 请直接运行 ShellPilot 桌面端或使用 `shellpilot-server serve` 启动。".into())
}

#[cfg(unix)]
pub fn stop_service(data_dir: &Path) -> Result<String, String> {
    if has_systemd_unit() {
        let out = Command::new("systemctl")
            .args(["stop", "shellpilot.service"])
            .output()
            .map_err(|e| format!("调用 systemctl stop 失败：{e}"))?;
        if !out.status.success() {
            return Err(format!(
                "systemd 停止失败：{}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        return Ok("已通过 systemd 停止服务。".into());
    }

    let Some(pid) = read_daemon_pid(data_dir) else {
        let _ = std::fs::remove_file(pid_file(data_dir));
        return Ok("后台守护进程未在运行。".into());
    };

    let _ = Command::new("kill").args(["-TERM", &pid.to_string()]).status();
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while std::time::Instant::now() < deadline {
        if !pid_is_shellpilot(pid) {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    if pid_is_shellpilot(pid) {
        let _ = Command::new("kill").args(["-KILL", &pid.to_string()]).status();
        std::thread::sleep(Duration::from_millis(150));
    }
    let _ = std::fs::remove_file(pid_file(data_dir));
    Ok(format!("已停止后台服务（原 PID {pid}）。"))
}

#[cfg(not(unix))]
pub fn stop_service(_data_dir: &Path) -> Result<String, String> {
    Err("当前平台不支持从控制台停止后台进程。".into())
}

#[cfg(unix)]
pub fn restart_service(data_dir: &Path, configured_port: u16) -> Result<String, String> {
    if has_systemd_unit() {
        let out = Command::new("systemctl")
            .args(["restart", "shellpilot.service"])
            .output()
            .map_err(|e| format!("调用 systemctl restart 失败：{e}"))?;
        if !out.status.success() {
            return Err(format!(
                "systemd 重启失败：{}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        let ok = wait_until_healthy(data_dir, configured_port, 5000);
        return if ok {
            Ok("已通过 systemd 重启服务并探活正常。".into())
        } else {
            Ok("已触发 systemd 重启（如端口变更失败，请查看运行日志）。".into())
        };
    }

    let _ = stop_service(data_dir);
    start_service(data_dir, configured_port)
}

#[cfg(not(unix))]
pub fn restart_service(_data_dir: &Path, _configured_port: u16) -> Result<String, String> {
    Err("当前平台不支持重启服务。".into())
}

#[cfg(unix)]
pub fn set_systemd_autostart(enable: bool) -> Result<String, String> {
    if !has_systemd_unit() {
        return Err("尚未安装 systemd 服务单元。".into());
    }
    let action = if enable { "enable" } else { "disable" };
    let out = Command::new("systemctl")
        .args([action, "shellpilot.service"])
        .output()
        .map_err(|e| format!("调用 systemctl {action} 失败：{e}"))?;
    if !out.status.success() {
        return Err(format!(
            "systemctl {action} 失败：{}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(if enable {
        "已开启开机自启。".into()
    } else {
        "已关闭开机自启。".into()
    })
}

#[cfg(not(unix))]
pub fn set_systemd_autostart(_enable: bool) -> Result<String, String> {
    Err("当前平台不支持 systemd 开机自启。".into())
}

pub fn read_recent_logs(data_dir: &Path, lines: usize) -> String {
    #[cfg(unix)]
    if has_systemd_unit() && command_exists("journalctl") {
        if let Ok(out) = Command::new("journalctl")
            .args([
                "-u",
                "shellpilot.service",
                "-n",
                &lines.to_string(),
                "--no-pager",
            ])
            .output()
        {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if !text.is_empty() {
                    return text;
                }
            }
        }
    }

    let path = log_file(data_dir);
    match std::fs::read_to_string(&path) {
        Ok(content) => {
            let all: Vec<&str> = content.lines().collect();
            let start = all.len().saturating_sub(lines);
            let joined = all[start..].join("\n");
            if joined.trim().is_empty() {
                "（暂无日志输出）".into()
            } else {
                joined
            }
        }
        Err(_) => format!("（尚未产生日志文件：{}）", path.display()),
    }
}

/// Automatically apply config changes when the service is already running.
pub fn sync_running_service(data_dir: &Path, configured_port: u16, needs_restart: bool) -> String {
    let st = query_status(data_dir, configured_port);
    if !st.running {
        return "服务当前未运行，返回主菜单选择「启动服务」即可生效。".into();
    }
    if !needs_restart {
        return "配置已保存，运行中的服务已自动热生效（无需重启）。".into();
    }
    if st.backend == ServiceBackend::External {
        return "配置已保存。检测到服务由外部进程管理，请重启该进程以应用新的监听地址/端口。".into();
    }
    match restart_service(data_dir, configured_port) {
        Ok(msg) => format!("配置已保存，{msg}"),
        Err(err) => format!("配置已保存，但自动重启服务失败：{err}"),
    }
}
