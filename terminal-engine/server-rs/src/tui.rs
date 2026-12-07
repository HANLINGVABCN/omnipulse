//! Native zero-dependency interactive Chinese TUI console for headless Linux VPS / CLI.
//! Features:
//! - CJK-width-accurate bordered status dashboard (auto-disables ANSI when non-TTY or NO_COLOR=1)
//! - Step-by-step quick setup wizard
//! - Background service control (systemd & container daemon fallback) + live logs
//! - Remote Web service config (mandatory username/password, bind 127.0.0.1/0.0.0.0, port, logout-all)
//! - Optional TOTP 2FA setup (terminal QR code + 8 recovery codes)
//! - MCP management (mode, strict manual-only domain allowlist, path prefix & token rotation)
//! - Copy-ready MCP client configs (JSON/TOML, HTTP/SSE/STDIO, local or manual domain)
//! - Copy-ready Nginx / Caddy reverse proxy templates
//! - Self-update and safe uninstall

use crate::mcp_http::{
    endpoint_pair, load_or_init_auth_file, normalize_allowed_domain, save_auth_file,
    PATH_PREFIX_LEN,
};
use crate::service_ctl::{self, ServiceBackend};
use crate::web_auth::{
    cli_2fa_confirm, cli_2fa_disable, cli_2fa_setup, load_auth, save_auth,
    set_credentials_in_file, set_remote_enabled_in_file, validate_bind, validate_port,
};
use serde_json::json;
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::PathBuf;

pub use crate::updater::APP_VERSION;
const BOX_INNER_WIDTH: usize = 66;

#[derive(Debug)]
pub(crate) enum InputErr {
    Eof,
    Io(String),
}

pub(crate) struct UiStyle {
    color: bool,
    tty_in: bool,
    tty_out: bool,
}

impl UiStyle {
    fn detect() -> Self {
        let tty_in = io::stdin().is_terminal();
        let tty_out = io::stdout().is_terminal();
        let no_color = std::env::var_os("NO_COLOR").is_some();
        Self {
            color: tty_out && !no_color,
            tty_in,
            tty_out,
        }
    }

    fn paint(&self, code: &str, text: &str) -> String {
        if self.color {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    }

    pub(crate) fn bold(&self, text: &str) -> String {
        self.paint("1", text)
    }
    pub(crate) fn dim(&self, text: &str) -> String {
        self.paint("2", text)
    }
    pub(crate) fn amber(&self, text: &str) -> String {
        self.paint("33;1", text)
    }
    pub(crate) fn green(&self, text: &str) -> String {
        self.paint("32;1", text)
    }
    pub(crate) fn red(&self, text: &str) -> String {
        self.paint("31;1", text)
    }
    pub(crate) fn cyan(&self, text: &str) -> String {
        self.paint("36", text)
    }

    pub(crate) fn clear(&self) {
        if self.tty_out {
            print!("\x1b[2J\x1b[H");
            let _ = io::stdout().flush();
        }
    }
}

/// Visible terminal column width of a string (strips ANSI SGR escapes, counts wide CJK chars as 2).
pub fn display_width(s: &str) -> usize {
    let mut width = 0usize;
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            for esc in chars.by_ref() {
                if ('@'..='~').contains(&esc) {
                    break;
                }
            }
            continue;
        }
        width += char_width(c);
    }
    width
}

fn char_width(c: char) -> usize {
    let cp = c as u32;
    if cp < 0x20 || cp == 0x7f {
        return 0;
    }
    // Combining diacritical marks
    if (0x0300..=0x036f).contains(&cp) || (0xfe00..=0xfe0f).contains(&cp) {
        return 0;
    }
    // East Asian Wide & Fullwidth blocks (CJK, Hangul, Kana, fullwidth punctuation)
    if (0x1100..=0x115f).contains(&cp)
        || (0x2e80..=0x303e).contains(&cp)
        || (0x3040..=0x33ff).contains(&cp)
        || (0x3400..=0x4dbf).contains(&cp)
        || (0x4e00..=0x9fff).contains(&cp)
        || (0xa000..=0xa4cf).contains(&cp)
        || (0xac00..=0xd7a3).contains(&cp)
        || (0xf900..=0xfaff).contains(&cp)
        || (0xfe10..=0xfe19).contains(&cp)
        || (0xfe30..=0xfe6f).contains(&cp)
        || (0xff01..=0xff60).contains(&cp)
        || (0xffe0..=0xffe6).contains(&cp)
        || (0x20000..=0x2fffd).contains(&cp)
    {
        return 2;
    }
    1
}

/// Truncate plain (non-ANSI) text so its visible terminal width fits `max_w`.
pub fn truncate_width(s: &str, max_w: usize) -> String {
    if display_width(s) <= max_w {
        return s.to_string();
    }
    if max_w <= 3 {
        return ".".repeat(max_w);
    }
    let limit = max_w - 3;
    let mut out = String::new();
    let mut w = 0;
    for c in s.chars() {
        let cw = char_width(c);
        if w + cw > limit {
            break;
        }
        out.push(c);
        w += cw;
    }
    out.push_str("...");
    out
}

fn box_top(ui: &UiStyle) -> String {
    ui.dim(&format!("╭{}╮", "─".repeat(BOX_INNER_WIDTH)))
}

fn box_mid(ui: &UiStyle) -> String {
    ui.dim(&format!("├{}┤", "─".repeat(BOX_INNER_WIDTH)))
}

fn box_bot(ui: &UiStyle) -> String {
    ui.dim(&format!("╰{}╯", "─".repeat(BOX_INNER_WIDTH)))
}

fn box_line(ui: &UiStyle, content: &str) -> String {
    let w = display_width(content);
    let pad = BOX_INNER_WIDTH.saturating_sub(w + 2);
    format!(
        "{} {}{} {}",
        ui.dim("│"),
        content,
        " ".repeat(pad),
        ui.dim("│")
    )
}

pub(crate) fn print_section_header(ui: &UiStyle, title: &str) {
    println!();
    println!("{}", box_top(ui));
    println!("{}", box_line(ui, &ui.amber(&format!("ShellPilot · {title}"))));
    println!("{}", box_bot(ui));
}

pub(crate) fn print_copy_banner(ui: &UiStyle, title: &str) {
    println!();
    println!("{}", ui.dim(&format!("──── {title} ────")));
}

pub(crate) fn print_copy_end(ui: &UiStyle) {
    println!("{}", ui.dim("────────────────────────────────────────"));
}

pub(crate) fn read_line_trimmed(prompt: &str) -> Result<String, InputErr> {
    print!("{prompt}");
    let _ = io::stdout().flush();
    let mut buf = String::new();
    let n = io::stdin()
        .lock()
        .read_line(&mut buf)
        .map_err(|e| InputErr::Io(e.to_string()))?;
    if n == 0 {
        return Err(InputErr::Eof);
    }
    Ok(buf.trim().to_string())
}

pub(crate) fn read_secret_line(ui: &UiStyle, prompt: &str) -> Result<String, InputErr> {
    print!("{prompt}");
    let _ = io::stdout().flush();
    #[cfg(unix)]
    let hide_echo = ui.tty_in;
    #[cfg(unix)]
    if hide_echo {
        let _ = std::process::Command::new("stty")
            .arg("-echo")
            .stdin(std::process::Stdio::inherit())
            .status();
    }
    let mut buf = String::new();
    let res = io::stdin().lock().read_line(&mut buf);
    #[cfg(unix)]
    if hide_echo {
        let _ = std::process::Command::new("stty")
            .arg("echo")
            .stdin(std::process::Stdio::inherit())
            .status();
        println!();
    }
    let n = res.map_err(|e| InputErr::Io(e.to_string()))?;
    if n == 0 {
        return Err(InputErr::Eof);
    }
    Ok(buf.trim_end_matches(&['\r', '\n'][..]).to_string())
}

pub(crate) fn prompt_confirm(ui: &UiStyle, question: &str, default_yes: bool) -> Result<bool, InputErr> {
    let hint = if default_yes { "[Y/n]" } else { "[y/N]" };
    let prompt = format!("{} {} : ", ui.amber("?"), format!("{question} {hint}"));
    loop {
        let raw = read_line_trimmed(&prompt)?;
        if raw.is_empty() {
            return Ok(default_yes);
        }
        match raw.to_ascii_lowercase().as_str() {
            "y" | "yes" | "1" | "是" => return Ok(true),
            "n" | "no" | "0" | "否" => return Ok(false),
            _ => println!("{}", ui.red("  请输入 y（是）或 n（否），或直接回车使用默认值。")),
        }
    }
}

pub(crate) fn pause(ui: &UiStyle) {
    if ui.tty_in {
        let _ = read_line_trimmed(&format!("\n{}", ui.dim("按回车键继续...")));
    }
}

fn mode_label(settings: &serde_json::Value) -> &'static str {
    if settings["mcpReadOnly"].as_bool().unwrap_or(true) {
        return "只读查询";
    }
    match settings["mcpApprovalMode"].as_str().unwrap_or("ask") {
        "ask" => "人工审批",
        "ai" => "AI 审批",
        "auto" => "自动执行（带高危拦截）",
        "full" => "完全托管",
        _ => "只读查询",
    }
}

fn mode_short_label(settings: &serde_json::Value) -> &'static str {
    if settings["mcpReadOnly"].as_bool().unwrap_or(true) {
        return "只读查询";
    }
    match settings["mcpApprovalMode"].as_str().unwrap_or("ask") {
        "ask" => "人工审批",
        "ai" => "AI 审批",
        "auto" => "自动执行",
        "full" => "完全托管",
        _ => "只读查询",
    }
}

fn bind_label(bind: &str) -> &'static str {
    if bind == "0.0.0.0" {
        "全部网卡 / IP 直连"
    } else {
        "仅本机 / 反代模式"
    }
}

fn effective_port(data_dir: &PathBuf, fallback: u16) -> u16 {
    let raw = std::fs::read_to_string(data_dir.join("runtime.json")).ok();
    if let Some(txt) = raw {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&txt) {
            if let Some(p) = v["port"].as_u64().filter(|p| *p > 0 && *p <= 65535) {
                return p as u16;
            }
        }
    }
    if fallback > 0 {
        fallback
    } else {
        3737
    }
}

fn mask_secret(s: &str) -> String {
    if s.len() <= 12 {
        return "********".into();
    }
    format!("{}...{}", &s[..6], &s[s.len() - 6..])
}

fn render_dashboard(ui: &UiStyle, data_dir: &PathBuf) {
    let web = load_auth();
    let settings = crate::get_settings();
    let mcp_auth = load_or_init_auth_file().ok();
    let svc = service_ctl::query_status(data_dir, web.port);

    let title_left = ui.amber(&format!("ShellPilot 控制台  v{APP_VERSION}"));
    let title_right = ui.dim("Linux 交互管理面板");
    let title_gap = BOX_INNER_WIDTH
        .saturating_sub(2 + display_width(&title_left) + display_width(&title_right));
    let header_row = format!("{title_left}{}{title_right}", " ".repeat(title_gap));

    let svc_badge = if svc.running {
        ui.green(&format!("● 运行中 ({})", svc.detail))
    } else if svc.detail == "未运行" {
        ui.red("○ 未运行")
    } else {
        ui.red(&format!("○ 未运行 ({})", svc.detail))
    };
    let auto_badge = if svc.backend == ServiceBackend::Systemd {
        if svc.autostart {
            format!("  开机自启: {}", ui.green("已开启"))
        } else {
            format!("  开机自启: {}", ui.dim("未开启"))
        }
    } else {
        String::new()
    };

    let show_bind = svc.listen_bind.as_deref().unwrap_or(web.bind.as_str());
    let show_port = svc.listen_port.unwrap_or(web.port);
    let listen_text = format!(
        "{}:{} ({})",
        ui.cyan(show_bind),
        ui.cyan(&show_port.to_string()),
        bind_label(show_bind)
    );

    let web_badge = if web.enabled {
        ui.green("● 已开启")
    } else {
        ui.dim("○ 未开启")
    };
    let admin_text = if web.has_credentials() {
        truncate_width(&web.username, 16)
    } else {
        "未设置".into()
    };
    let tfa_badge = if web.totp_enabled {
        ui.green("已开启")
    } else {
        ui.dim("未开启")
    };

    let mcp_enabled = settings["mcpEnabled"] == true;
    let mcp_badge = if mcp_enabled {
        ui.green("● 已开启")
    } else {
        ui.dim("○ 未开启")
    };
    let domain_count = mcp_auth.as_ref().map(|a| a.allowed_domains.len()).unwrap_or(0);
    let host_total = crate::tui_hosts::host_count();
    let data_text = truncate_width(&data_dir.display().to_string(), 32);

    println!("{}", box_top(ui));
    println!("{}", box_line(ui, &header_row));
    println!("{}", box_mid(ui));
    println!(
        "{}",
        box_line(ui, &format!("服务状态 : {svc_badge}{auto_badge}"))
    );
    println!("{}", box_line(ui, &format!("监听地址 : {listen_text}")));
    println!(
        "{}",
        box_line(
            ui,
            &format!("远程 Web : {web_badge}   管理员: {admin_text}   2FA: {tfa_badge}")
        )
    );
    println!(
        "{}",
        box_line(
            ui,
            &format!(
                "MCP 联动 : {mcp_badge}   模式: {}   白名单: {} 个",
                mode_short_label(&settings),
                domain_count
            )
        )
    );
    println!(
        "{}",
        box_line(
            ui,
            &format!(
                "服务器数 : {} 台   数据目录: {}",
                ui.bold(&host_total.to_string()),
                ui.dim(&data_text)
            )
        )
    );
    println!("{}", box_bot(ui));
}

fn print_main_menu(ui: &UiStyle) {
    println!();
    println!("  {}  {}", ui.amber("[1]"), ui.bold("一键引导配置（首次使用选这个，全程问答自动配好并启动）"));
    println!("  {}  {}", ui.amber("[2]"), "服务管理（启动 / 停止 / 重启 / 看日志 / 开机自启）");
    println!("  {}  {}", ui.amber("[3]"), "远程 Web 设置（开关、账号密码、反代/直连端口、踢下线）");
    println!("  {}  {}", ui.amber("[4]"), "两步验证 2FA 管理（终端扫码绑定 / 查看恢复码 / 关闭）");
    println!("  {}  {}", ui.amber("[5]"), "MCP 联动管理（开关、权限模式、手动域名白名单、轮换密钥）");
    println!("  {}  {}", ui.amber("[6]"), "查看 / 复制 MCP 连接配置（直接复制给 AI 客户端）");
    println!("  {}  {}", ui.amber("[7]"), "服务器与配置备份（添加/删除服务器、导入/导出 .spex/.json）");
    println!("  {}  {}", ui.amber("[8]"), "生成反代配置模板（Nginx / Caddy 一键复制）");
    println!("  {}  {}", ui.amber("[9]"), "检查更新与卸载");
    println!("  {}  {}", ui.dim("[0]"), "退出控制台（不影响后台服务运行）");
    println!();
}

pub fn run_interactive(data_dir: &PathBuf, start_wizard: bool) -> i32 {
    let ui = UiStyle::detect();
    if start_wizard {
        match flow_quick_wizard(&ui, data_dir) {
            Ok(()) | Err(InputErr::Eof) => return 0,
            Err(InputErr::Io(e)) => {
                eprintln!("读取输入失败：{e}");
                return 1;
            }
        }
    }

    loop {
        ui.clear();
        render_dashboard(&ui, data_dir);
        print_main_menu(&ui);
        let choice = match read_line_trimmed(&format!("{} 请输入编号 [0-9]: ", ui.amber("▸"))) {
            Ok(s) => s,
            Err(InputErr::Eof) => return 0,
            Err(InputErr::Io(e)) => {
                eprintln!("读取输入失败：{e}");
                return 1;
            }
        };

        let res = match choice.as_str() {
            "1" => flow_quick_wizard(&ui, data_dir),
            "2" => flow_service_menu(&ui, data_dir),
            "3" => flow_web_menu(&ui, data_dir),
            "4" => flow_2fa_menu(&ui, data_dir),
            "5" => flow_mcp_menu(&ui, data_dir),
            "6" => flow_mcp_config(&ui, data_dir),
            "7" => crate::tui_hosts::flow_hosts_and_backup_menu(&ui, data_dir),
            "8" => flow_reverse_proxy_template(&ui, data_dir),
            "9" => flow_upgrade_uninstall(&ui, data_dir),
            "0" | "q" | "quit" | "exit" => {
                let web = load_auth();
                let st = service_ctl::query_status(data_dir, web.port);
                println!();
                if st.running {
                    println!(
                        "{} 后台服务仍在正常运行（{}）。随时输入 {} 返回管理面板。",
                        ui.green("✓"),
                        st.detail,
                        ui.amber("shellpilot")
                    );
                } else {
                    println!("已退出 ShellPilot 控制台。随时输入 {} 重新进入。", ui.amber("shellpilot"));
                }
                return 0;
            }
            "" => Ok(()),
            _ => {
                println!("{}", ui.red("  无效选项，请输入 0 到 9 之间的数字。"));
                pause(&ui);
                Ok(())
            }
        };

        if let Err(err) = res {
            match err {
                InputErr::Eof => return 0,
                InputErr::Io(e) => {
                    eprintln!("读取输入失败：{e}");
                    return 1;
                }
            }
        }
    }
}

fn prompt_set_credentials(ui: &UiStyle, current_user: &str) -> Result<(), InputErr> {
    let default_user = if current_user.is_empty() {
        "admin"
    } else {
        current_user
    };
    loop {
        let user_raw = read_line_trimmed(&format!(
            "  管理员账号 [默认 {}]: ",
            ui.cyan(default_user)
        ))?;
        let username = if user_raw.is_empty() {
            default_user.to_string()
        } else {
            user_raw
        };
        let p1 = read_secret_line(ui, "  管理员密码（至少 8 位，输入不回显）: ")?;
        let p2 = read_secret_line(ui, "  请再次输入密码确认: ")?;
        if p1 != p2 {
            println!("{}", ui.red("  ✕ 两次输入的密码不一致，请重新输入。\n"));
            continue;
        }
        match set_credentials_in_file(&username, &p1) {
            Ok(cfg) => {
                println!(
                    "  {} 管理员账号已保存：{}（原浏览器登录会话已失效）",
                    ui.green("✓"),
                    ui.bold(&cfg.username)
                );
                return Ok(());
            }
            Err(err) => {
                println!("  {} {err}\n", ui.red("✕"));
            }
        }
    }
}

fn prompt_bind_and_port(ui: &UiStyle, cur_bind: &str, cur_port: u16) -> Result<(String, u16), InputErr> {
    println!("\n  选择监听方式：");
    println!(
        "    {} 仅本机 {}（配合 Nginx / Caddy 反代 + HTTPS，推荐）",
        ui.amber("[1]"),
        ui.cyan("127.0.0.1")
    );
    println!(
        "    {} 全部网卡 {}（直接通过 服务器IP:端口 访问）",
        ui.amber("[2]"),
        ui.cyan("0.0.0.0")
    );
    let default_idx = if cur_bind == "0.0.0.0" { "2" } else { "1" };
    let bind = loop {
        let pick = read_line_trimmed(&format!("  请选择 [1-2，默认 {default_idx}]: "))?;
        let sel = if pick.is_empty() { default_idx } else { pick.as_str() };
        match sel {
            "1" => break "127.0.0.1".to_string(),
            "2" => break "0.0.0.0".to_string(),
            _ => println!("{}", ui.red("  请输入 1 或 2。")),
        }
    };
    let default_port = if cur_port > 0 { cur_port } else { 3737 };
    let port = loop {
        let raw = read_line_trimmed(&format!(
            "  监听端口 [1-65535，默认 {}]: ",
            ui.cyan(&default_port.to_string())
        ))?;
        if raw.is_empty() {
            break default_port;
        }
        match raw.parse::<u16>().ok().and_then(|p| validate_port(p).ok()) {
            Some(p) => break p,
            None => println!("{}", ui.red("  端口号无效，请输入 1 到 65535 之间的整数。")),
        }
    };
    Ok((bind, port))
}

fn prompt_2fa_bind_flow(ui: &UiStyle) -> Result<(), InputErr> {
    match cli_2fa_setup() {
        Ok((secret, _uri, qr)) => {
            println!("\n请使用手机验证器（Google Authenticator / 1Password / Bitwarden 等）扫描下方二维码：\n");
            println!("{qr}");
            println!("  无法扫码时可手动输入密钥：{}", ui.amber(&secret));
            println!();
            loop {
                let code = read_line_trimmed("  请输入验证器上的 6 位动态码（输入 0 取消）: ")?;
                if code == "0" || code.eq_ignore_ascii_case("q") {
                    println!("  已取消开启 2FA。");
                    return Ok(());
                }
                match cli_2fa_confirm(&code) {
                    Ok(recovery) => {
                        println!("\n  {} 两步验证（2FA）已正式开启！", ui.green("✓"));
                        print_copy_banner(ui, "8 个一次性恢复码（仅显示这一次，请立即保存）");
                        for (i, c) in recovery.iter().enumerate() {
                            println!("  {}. {}", i + 1, c);
                        }
                        print_copy_end(ui);
                        return Ok(());
                    }
                    Err(err) => {
                        println!("  {} {err}，请重试。", ui.red("✕"));
                    }
                }
            }
        }
        Err(err) => {
            println!("  {} 无法生成 2FA：{err}", ui.red("✕"));
            Ok(())
        }
    }
}

fn prompt_select_mcp_mode(ui: &UiStyle, current: &str) -> Result<String, InputErr> {
    println!("\n  选择 AI 通过 MCP 执行命令时的权限策略：");
    println!("    {} 只读查询      — 仅允许查询类命令，禁止修改文件和执行高危操作", ui.amber("[1]"));
    println!("    {} 自动执行      — 自动运行常见运维命令，仍拦截高危命令（推荐）", ui.amber("[2]"));
    println!("    {} 完全托管      — 授权主机上的命令全部直接放行，不做拦截", ui.amber("[3]"));
    println!("    {} 人工审批      — 修改类命令需要在 Web 页面点击同意后执行", ui.amber("[4]"));
    println!("    {} AI 审批       — 由已配置的审批模型自动判断风险", ui.amber("[5]"));
    let default_idx = match current {
        "readonly" => "1",
        "auto" => "2",
        "full" => "3",
        "ask" => "4",
        "ai" => "5",
        _ => "2",
    };
    loop {
        let raw = read_line_trimmed(&format!("  请选择 [1-5，默认 {default_idx}]: "))?;
        let sel = if raw.is_empty() { default_idx } else { raw.as_str() };
        let mode = match sel {
            "1" => "readonly",
            "2" => "auto",
            "3" => "full",
            "4" => "ask",
            "5" => "ai",
            _ => {
                println!("{}", ui.red("  请输入 1 到 5 之间的数字。"));
                continue;
            }
        };
        return Ok(mode.to_string());
    }
}

fn apply_mcp_mode(settings: &mut serde_json::Value, mode: &str) {
    if mode == "readonly" {
        settings["mcpReadOnly"] = json!(true);
        settings["mcpApprovalMode"] = json!("ask");
    } else {
        settings["mcpReadOnly"] = json!(false);
        settings["mcpApprovalMode"] = json!(mode);
    }
}

fn flow_quick_wizard(ui: &UiStyle, data_dir: &PathBuf) -> Result<(), InputErr> {
    ui.clear();
    print_section_header(ui, "一键引导配置（共 5 步，一路按提示回车即可）");

    // Step 1: Admin account & password
    println!("\n{}", ui.bold("第 1 步 / 5：设置远程 Web 管理员账号密码"));
    let web = load_auth();
    if web.has_credentials() {
        println!("  当前已设置管理员账号：{}", ui.cyan(&web.username));
        if prompt_confirm(ui, "是否修改管理员账号或密码？", false)? {
            prompt_set_credentials(ui, &web.username)?;
        }
    } else {
        println!("  为保障安全，开启远程 Web 前必须设置管理员账号和密码。");
        prompt_set_credentials(ui, "admin")?;
    }

    // Step 2: Listen bind & port + enable Web
    println!("\n{}", ui.bold("第 2 步 / 5：选择监听方式与端口"));
    let cur = load_auth();
    let (bind, port) = prompt_bind_and_port(ui, &cur.bind, cur.port)?;
    match set_remote_enabled_in_file(true, Some(&bind), Some(port)) {
        Ok(saved) => {
            println!(
                "  {} 已开启远程 Web：监听 {}:{}",
                ui.green("✓"),
                saved.bind,
                saved.port
            );
        }
        Err(err) => {
            println!("  {} 开启远程 Web 失败：{err}", ui.red("✕"));
            pause(ui);
            return Ok(());
        }
    }

    // Step 3: Optional 2FA
    println!("\n{}", ui.bold("第 3 步 / 5：两步验证 2FA（可选，扫码增强登录安全）"));
    let cur = load_auth();
    if cur.totp_enabled {
        println!("  {} 两步验证（2FA）已处于开启状态。", ui.green("✓"));
    } else if prompt_confirm(ui, "是否现在开启两步验证（2FA）？", false)? {
        prompt_2fa_bind_flow(ui)?;
    } else {
        println!("  跳过 2FA（以后随时可在主菜单 [4] 开启）。");
    }

    // Step 4: MCP & manual domain allowlist
    println!("\n{}", ui.bold("第 4 步 / 5：配置 MCP（供外部 AI 客户端连接）"));
    let mut mcp_turned_on = false;
    let mut first_domain: Option<String> = None;
    if prompt_confirm(ui, "是否开启 MCP 服务？", true)? {
        let mut settings = crate::get_settings();
        let cur_mode = if settings["mcpReadOnly"].as_bool().unwrap_or(true) {
            "auto"
        } else {
            settings["mcpApprovalMode"].as_str().unwrap_or("auto")
        };
        let mode = prompt_select_mcp_mode(ui, cur_mode)?;
        settings["mcpEnabled"] = json!(true);
        apply_mcp_mode(&mut settings, &mode);
        crate::save_settings(&settings);
        mcp_turned_on = true;

        if let Ok(mut auth) = load_or_init_auth_file() {
            println!(
                "\n  {} 远程域名白名单（仅手动添加的域名可远程调用，绝不自动扫描）：",
                ui.cyan("说明：")
            );
            if !auth.allowed_domains.is_empty() {
                println!("  当前已登记域名：");
                for d in &auth.allowed_domains {
                    println!("    - {d}");
                }
                first_domain = auth.allowed_domains.first().cloned();
            }
            loop {
                let raw = read_line_trimmed(
                    "  添加远程访问域名（如 https://sp.example.com，直接回车跳过/结束）: ",
                )?;
                if raw.is_empty() {
                    break;
                }
                match normalize_allowed_domain(&raw) {
                    Ok(norm) => {
                        if !auth.allowed_domains.contains(&norm) {
                            auth.allowed_domains.push(norm.clone());
                            let _ = save_auth_file(&auth);
                        }
                        if first_domain.is_none() {
                            first_domain = Some(norm.clone());
                        }
                        println!("  {} 已添加到白名单：{norm}", ui.green("✓"));
                    }
                    Err(err) => println!("  {} {err}", ui.red("✕")),
                }
            }
        }
    }

    // Step 5: Auto-install systemd (if root + systemd) & start/restart service
    println!("\n{}", ui.bold("第 5 步 / 5：启动后台服务并校验"));
    if service_ctl::has_systemd_runtime()
        && service_ctl::is_root_user()
        && !service_ctl::has_systemd_unit()
    {
        if let Ok(msg) = service_ctl::install_systemd_service(data_dir) {
            println!("  {} {msg}", ui.green("✓"));
        }
    }
    let st = service_ctl::query_status(data_dir, port);
    let svc_res = if st.running {
        service_ctl::restart_service(data_dir, port)
    } else {
        service_ctl::start_service(data_dir, port)
    };
    match svc_res {
        Ok(msg) => println!("  {} {msg}", ui.green("✓")),
        Err(err) => println!("  {} 启动服务失败：{err}", ui.red("✕")),
    }

    // Final summary
    let final_web = load_auth();
    let final_port = effective_port(data_dir, final_web.port);
    println!();
    println!("{}", ui.green("══════════════ 配置完成 ══════════════"));
    println!("  管理员账号 : {}", ui.bold(&final_web.username));
    println!(
        "  本机 Web   : {}",
        ui.cyan(&format!("http://127.0.0.1:{final_port}"))
    );
    if final_web.bind == "0.0.0.0" {
        println!(
            "  直连 Web   : {}",
            ui.cyan(&format!("http://<你的服务器IP>:{final_port}"))
        );
    } else {
        println!("  反代提示   : 将你的域名反代到 127.0.0.1:{final_port}（主菜单 [8] 可一键生成配置）");
    }

    if mcp_turned_on {
        if let Ok(auth) = load_or_init_auth_file() {
            let base = first_domain
                .clone()
                .unwrap_or_else(|| format!("http://127.0.0.1:{final_port}"));
            let (http_entry, _) = endpoint_pair(&base, &auth.path_prefix, &auth.token);
            let snippet = serde_json::to_string_pretty(&json!({
                "mcpServers": { "shellpilot": http_entry }
            }))
            .unwrap_or_default();
            print_copy_banner(ui, "MCP 连接配置（Streamable HTTP · 直接复制给 AI 客户端）");
            println!("{snippet}");
            print_copy_end(ui);
        }
    }

    pause(ui);
    Ok(())
}

fn flow_service_menu(ui: &UiStyle, data_dir: &PathBuf) -> Result<(), InputErr> {
    loop {
        ui.clear();
        print_section_header(ui, "服务管理");
        let web = load_auth();
        let st = service_ctl::query_status(data_dir, web.port);
        println!(
            "\n  当前状态 : {}",
            if st.running {
                ui.green(&format!("● 运行中 ({})", st.detail))
            } else if st.detail == "未运行" {
                ui.red("○ 未运行")
            } else {
                ui.red(&format!("○ 未运行 ({})", st.detail))
            }
        );
        if st.backend == ServiceBackend::Systemd {
            println!(
                "  开机自启 : {}",
                if st.autostart { ui.green("已开启") } else { ui.dim("未开启") }
            );
        } else if service_ctl::has_systemd_runtime() {
            println!("  开机自启 : 未安装 systemd 单元（可选 [5] 一键安装）");
        } else {
            println!("  运行环境 : 容器/无 systemd，使用内置后台守护模式");
        }
        println!();
        println!("  {} 启动服务", ui.amber("[1]"));
        println!("  {} 停止服务", ui.amber("[2]"));
        println!("  {} 重启服务", ui.amber("[3]"));
        println!("  {} 查看最近 50 行运行日志", ui.amber("[4]"));
        println!("  {} 安装 / 开启 systemd 开机自启", ui.amber("[5]"));
        println!("  {} 关闭 systemd 开机自启", ui.amber("[6]"));
        println!("  {} 前台运行服务（调试看实时日志，Ctrl+C 退出）", ui.amber("[7]"));
        println!("  {} 返回主菜单", ui.dim("[0]"));
        println!();

        let pick = read_line_trimmed(&format!("{} 请选择 [0-7]: ", ui.amber("▸")))?;
        match pick.as_str() {
            "1" => {
                match service_ctl::start_service(data_dir, web.port) {
                    Ok(m) => println!("  {} {m}", ui.green("✓")),
                    Err(e) => println!("  {} {e}", ui.red("✕")),
                }
                pause(ui);
            }
            "2" => {
                match service_ctl::stop_service(data_dir) {
                    Ok(m) => println!("  {} {m}", ui.green("✓")),
                    Err(e) => println!("  {} {e}", ui.red("✕")),
                }
                pause(ui);
            }
            "3" => {
                match service_ctl::restart_service(data_dir, web.port) {
                    Ok(m) => println!("  {} {m}", ui.green("✓")),
                    Err(e) => println!("  {} {e}", ui.red("✕")),
                }
                pause(ui);
            }
            "4" => {
                print_copy_banner(ui, "最近 50 行运行日志");
                println!("{}", service_ctl::read_recent_logs(data_dir, 50));
                print_copy_end(ui);
                pause(ui);
            }
            "5" => {
                let res = if service_ctl::has_systemd_unit() {
                    service_ctl::set_systemd_autostart(true)
                } else {
                    service_ctl::install_systemd_service(data_dir)
                };
                match res {
                    Ok(m) => println!("  {} {m}", ui.green("✓")),
                    Err(e) => println!("  {} {e}", ui.red("✕")),
                }
                pause(ui);
            }
            "6" => {
                match service_ctl::set_systemd_autostart(false) {
                    Ok(m) => println!("  {} {m}", ui.green("✓")),
                    Err(e) => println!("  {} {e}", ui.red("✕")),
                }
                pause(ui);
            }
            "7" => {
                println!(
                    "\n  {} 正在前台启动服务，按 Ctrl+C 停止...",
                    ui.cyan("▸")
                );
                crate::cli::run_headless_server(None, None, Some(data_dir.clone()));
                pause(ui);
            }
            "0" | "q" => return Ok(()),
            _ => {}
        }
    }
}

fn flow_web_menu(ui: &UiStyle, data_dir: &PathBuf) -> Result<(), InputErr> {
    loop {
        ui.clear();
        print_section_header(ui, "远程 Web 服务设置");
        let web = load_auth();
        println!(
            "\n  远程 Web   : {}",
            if web.enabled { ui.green("● 已开启") } else { ui.dim("○ 未开启") }
        );
        println!(
            "  管理员账号 : {}",
            if web.has_credentials() {
                ui.bold(&web.username)
            } else {
                ui.red("未设置（开启前需先设置）")
            }
        );
        println!(
            "  监听地址   : {}:{}（{}）",
            ui.cyan(&web.bind),
            ui.cyan(&web.port.to_string()),
            bind_label(&web.bind)
        );
        println!();
        println!(
            "  {} {}",
            ui.amber("[1]"),
            if web.enabled {
                "关闭远程 Web 服务"
            } else {
                "开启远程 Web 服务"
            }
        );
        println!("  {} 设置 / 修改管理员账号与密码", ui.amber("[2]"));
        println!("  {} 修改监听方式（反代 127.0.0.1 / 直连 0.0.0.0）与端口", ui.amber("[3]"));
        println!("  {} 强制退出所有已登录的浏览器会话", ui.amber("[4]"));
        println!("  {} 返回主菜单", ui.dim("[0]"));
        println!();

        let pick = read_line_trimmed(&format!("{} 请选择 [0-4]: ", ui.amber("▸")))?;
        match pick.as_str() {
            "1" => {
                if web.enabled {
                    match set_remote_enabled_in_file(false, None, None) {
                        Ok(_) => {
                            let sync = service_ctl::sync_running_service(data_dir, web.port, true);
                            println!("  {} 远程 Web 服务已关闭，所有远程会话已失效。", ui.green("✓"));
                            println!("  {sync}");
                        }
                        Err(e) => println!("  {} {e}", ui.red("✕")),
                    }
                } else {
                    if !web.has_credentials() {
                        println!("\n  开启远程 Web 前请先设置管理员账号和密码：");
                        prompt_set_credentials(ui, "admin")?;
                    }
                    match set_remote_enabled_in_file(true, None, None) {
                        Ok(cfg) => {
                            let sync = service_ctl::sync_running_service(data_dir, cfg.port, true);
                            println!(
                                "  {} 远程 Web 已开启（监听 {}:{}）",
                                ui.green("✓"),
                                cfg.bind,
                                cfg.port
                            );
                            println!("  {sync}");
                        }
                        Err(e) => println!("  {} {e}", ui.red("✕")),
                    }
                }
                pause(ui);
            }
            "2" => {
                prompt_set_credentials(ui, &web.username)?;
                let sync = service_ctl::sync_running_service(data_dir, web.port, false);
                println!("  {sync}");
                pause(ui);
            }
            "3" => {
                let (bind, port) = prompt_bind_and_port(ui, &web.bind, web.port)?;
                let mut cfg = load_auth();
                if let Err(e) = validate_bind(&bind) {
                    println!("  {} {e}", ui.red("✕"));
                    pause(ui);
                    continue;
                }
                cfg.bind = bind;
                cfg.port = port;
                cfg.updated_at = crate::now_ms();
                match save_auth(&cfg) {
                    Ok(()) => {
                        let sync = service_ctl::sync_running_service(data_dir, cfg.port, true);
                        println!(
                            "  {} 已更新监听地址为 {}:{}",
                            ui.green("✓"),
                            cfg.bind,
                            cfg.port
                        );
                        println!("  {sync}");
                    }
                    Err(e) => println!("  {} 保存失败：{e}", ui.red("✕")),
                }
                pause(ui);
            }
            "4" => {
                let mut cfg = load_auth();
                cfg.session_version = cfg.session_version.saturating_add(1);
                cfg.updated_at = crate::now_ms();
                match save_auth(&cfg) {
                    Ok(()) => {
                        println!("  {} 已吊销全部浏览器登录会话，所有远程设备需重新登录。", ui.green("✓"));
                    }
                    Err(e) => println!("  {} 操作失败：{e}", ui.red("✕")),
                }
                pause(ui);
            }
            "0" | "q" => return Ok(()),
            _ => {}
        }
    }
}

fn flow_2fa_menu(ui: &UiStyle, _data_dir: &PathBuf) -> Result<(), InputErr> {
    loop {
        ui.clear();
        print_section_header(ui, "两步验证（2FA）管理");
        let web = load_auth();
        println!(
            "\n  当前状态 : {}",
            if web.totp_enabled {
                ui.green(&format!(
                    "● 已开启（剩余 {} 个一次性恢复码）",
                    web.recovery_hashes.len()
                ))
            } else {
                ui.dim("○ 未开启")
            }
        );
        if !web.has_credentials() {
            println!(
                "  {} 尚未设置管理员账号密码，请先在主菜单 [3] 设置账号密码。",
                ui.red("提示：")
            );
            pause(ui);
            return Ok(());
        }
        println!();
        if web.totp_enabled {
            println!("  {} 重新绑定两步验证（覆盖旧密钥和恢复码）", ui.amber("[1]"));
            println!("  {} 关闭两步验证", ui.amber("[2]"));
        } else {
            println!("  {} 开启两步验证（终端扫码 + 生成 8 个恢复码）", ui.amber("[1]"));
        }
        println!("  {} 返回主菜单", ui.dim("[0]"));
        println!();

        let pick = read_line_trimmed(&format!("{} 请选择: ", ui.amber("▸")))?;
        match pick.as_str() {
            "1" => {
                prompt_2fa_bind_flow(ui)?;
                pause(ui);
            }
            "2" if web.totp_enabled => {
                if prompt_confirm(ui, "确定要关闭两步验证吗？", false)? {
                    match cli_2fa_disable() {
                        Ok(()) => println!("  {} 两步验证（2FA）已关闭（即时生效）。", ui.green("✓")),
                        Err(e) => println!("  {} {e}", ui.red("✕")),
                    }
                }
                pause(ui);
            }
            "0" | "q" => return Ok(()),
            _ => {}
        }
    }
}

fn flow_mcp_menu(ui: &UiStyle, data_dir: &PathBuf) -> Result<(), InputErr> {
    loop {
        ui.clear();
        print_section_header(ui, "MCP 联动与安全管理");
        let settings = crate::get_settings();
        let auth = match load_or_init_auth_file() {
            Ok(a) => a,
            Err(e) => {
                println!("  {} 读取 MCP 配置失败：{e}", ui.red("✕"));
                pause(ui);
                return Ok(());
            }
        };
        let enabled = settings["mcpEnabled"] == true;
        println!(
            "\n  MCP 状态     : {}",
            if enabled { ui.green("● 已开启") } else { ui.dim("○ 未开启") }
        );
        println!("  权限模式     : {}", ui.bold(mode_label(&settings)));
        println!("  随机长路径   : /{}", ui.cyan(&auth.path_prefix));
        println!("  Bearer 密钥  : {}", ui.dim(&mask_secret(&auth.token)));
        if auth.allowed_domains.is_empty() {
            println!("  远程域名名单 : {}", ui.dim("（空 — 仅允许本机 127.0.0.1 访问）"));
        } else {
            println!("  远程域名名单（严格手动白名单，绝不自动扫描）：");
            for (i, d) in auth.allowed_domains.iter().enumerate() {
                println!("    {}. {}", i + 1, ui.cyan(d));
            }
        }
        println!();
        println!(
            "  {} {}",
            ui.amber("[1]"),
            if enabled { "关闭 MCP" } else { "开启 MCP" }
        );
        println!("  {} 切换 MCP 执行权限模式", ui.amber("[2]"));
        println!("  {} 手动添加允许远程调用的域名", ui.amber("[3]"));
        println!("  {} 删除已添加的远程域名", ui.amber("[4]"));
        println!("  {} 仅轮换 36 位随机长路径前缀", ui.amber("[5]"));
        println!("  {} 仅轮换 64 位 Bearer 连接密钥", ui.amber("[6]"));
        println!("  {} 同时轮换随机路径与连接密钥", ui.amber("[7]"));
        println!("  {} 返回主菜单", ui.dim("[0]"));
        println!();

        let pick = read_line_trimmed(&format!("{} 请选择 [0-7]: ", ui.amber("▸")))?;
        match pick.as_str() {
            "1" => {
                let mut s = crate::get_settings();
                s["mcpEnabled"] = json!(!enabled);
                crate::save_settings(&s);
                println!(
                    "  {} MCP 已{}（运行中服务自动热生效）。",
                    ui.green("✓"),
                    if !enabled { "开启" } else { "关闭" }
                );
                pause(ui);
            }
            "2" => {
                let cur = if settings["mcpReadOnly"].as_bool().unwrap_or(true) {
                    "readonly"
                } else {
                    settings["mcpApprovalMode"].as_str().unwrap_or("ask")
                };
                let mode = prompt_select_mcp_mode(ui, cur)?;
                let mut s = crate::get_settings();
                apply_mcp_mode(&mut s, &mode);
                crate::save_settings(&s);
                println!("  {} 已切换 MCP 权限模式为：{}。", ui.green("✓"), mode_label(&s));
                pause(ui);
            }
            "3" => {
                let raw = read_line_trimmed(
                    "  请输入允许远程调用的完整域名（如 https://sp.example.com，直接回车取消）: ",
                )?;
                if !raw.is_empty() {
                    match normalize_allowed_domain(&raw) {
                        Ok(norm) => {
                            let mut a = auth.clone();
                            if !a.allowed_domains.contains(&norm) {
                                a.allowed_domains.push(norm.clone());
                                match save_auth_file(&a) {
                                    Ok(()) => println!(
                                        "  {} 已添加到白名单：{norm}（即时生效，可在主菜单 [6] 复制远程配置）",
                                        ui.green("✓")
                                    ),
                                    Err(e) => println!("  {} 保存失败：{e}", ui.red("✕")),
                                }
                            } else {
                                println!("  该域名已在白名单中：{norm}");
                            }
                        }
                        Err(e) => println!("  {} {e}", ui.red("✕")),
                    }
                }
                pause(ui);
            }
            "4" => {
                if auth.allowed_domains.is_empty() {
                    println!("  当前没有可删除的远程域名。");
                    pause(ui);
                    continue;
                }
                let raw = read_line_trimmed(&format!(
                    "  请输入要删除的域名编号 [1-{}，直接回车取消]: ",
                    auth.allowed_domains.len()
                ))?;
                if let Ok(idx) = raw.parse::<usize>() {
                    if idx >= 1 && idx <= auth.allowed_domains.len() {
                        let mut a = auth.clone();
                        let removed = a.allowed_domains.remove(idx - 1);
                        match save_auth_file(&a) {
                            Ok(()) => println!("  {} 已移除域名：{removed}（即时生效）", ui.green("✓")),
                            Err(e) => println!("  {} 保存失败：{e}", ui.red("✕")),
                        }
                    } else {
                        println!("{}", ui.red("  编号超出范围。"));
                    }
                }
                pause(ui);
            }
            "5" | "6" | "7" => {
                let rot_prefix = pick == "5" || pick == "7";
                let rot_token = pick == "6" || pick == "7";
                if prompt_confirm(ui, "轮换后旧 AI 客户端需更新配置，确认继续？", false)? {
                    let mut a = auth.clone();
                    if rot_prefix {
                        a.path_prefix = crate::auth_crypto::random_urlsafe(PATH_PREFIX_LEN);
                    }
                    if rot_token {
                        a.token = crate::auth_crypto::random_hex(32);
                    }
                    match save_auth_file(&a) {
                        Ok(()) => {
                            let port = effective_port(data_dir, load_auth().port);
                            println!("  {} 轮换完成（运行中服务自动热生效）：", ui.green("✓"));
                            println!("  新随机路径 : /{}", a.path_prefix);
                            println!("  新本机地址 : http://127.0.0.1:{port}/{}/mcp", a.path_prefix);
                            println!("  新连接密钥 : {}", a.token);
                        }
                        Err(e) => println!("  {} 轮换失败：{e}", ui.red("✕")),
                    }
                }
                pause(ui);
            }
            "0" | "q" => return Ok(()),
            _ => {}
        }
    }
}

fn flow_mcp_config(ui: &UiStyle, data_dir: &PathBuf) -> Result<(), InputErr> {
    ui.clear();
    print_section_header(ui, "查看 / 复制 MCP 连接配置");
    let auth = match load_or_init_auth_file() {
        Ok(a) => a,
        Err(e) => {
            println!("  {} 读取 MCP 配置失败：{e}", ui.red("✕"));
            pause(ui);
            return Ok(());
        }
    };
    let web = load_auth();
    let port = effective_port(data_dir, web.port);

    println!("\n  第 1 步：选择访问地址");
    println!("    {} 本机地址 http://127.0.0.1:{port}", ui.amber("[0]"));
    for (i, d) in auth.allowed_domains.iter().enumerate() {
        println!("    {} 远程域名 {}", ui.amber(&format!("[{}]", i + 1)), ui.cyan(d));
    }
    if auth.allowed_domains.is_empty() {
        println!(
            "    {}",
            ui.dim("（提示：如需远程域名配置，请先在主菜单 [5] 手动添加域名）")
        );
    }

    let base = loop {
        let raw = read_line_trimmed("  请选择编号 [默认 0]: ")?;
        if raw.is_empty() || raw == "0" {
            break format!("http://127.0.0.1:{port}");
        }
        if let Ok(idx) = raw.parse::<usize>() {
            if idx >= 1 && idx <= auth.allowed_domains.len() {
                break auth.allowed_domains[idx - 1].clone();
            }
        }
        println!("{}", ui.red("  编号无效，请重新输入。"));
    };

    println!("\n  第 2 步：选择传输协议");
    println!("    {} Streamable HTTP（新版推荐：Claude / Cursor / Antigravity）", ui.amber("[1]"));
    println!("    {} 旧版 SSE（仅老客户端需要）", ui.amber("[2]"));
    println!("    {} 本机 STDIO（同机子进程模式）", ui.amber("[3]"));
    let transport = loop {
        let raw = read_line_trimmed("  请选择 [1-3，默认 1]: ")?;
        match if raw.is_empty() { "1" } else { raw.as_str() } {
            "1" => break "http",
            "2" => break "sse",
            "3" => break "stdio",
            _ => println!("{}", ui.red("  请输入 1、2 或 3。")),
        }
    };

    println!("\n  第 3 步：选择输出格式");
    println!("    {} JSON（通用）", ui.amber("[1]"));
    println!("    {} TOML（Codex 等）", ui.amber("[2]"));
    let format = loop {
        let raw = read_line_trimmed("  请选择 [1-2，默认 1]: ")?;
        match if raw.is_empty() { "1" } else { raw.as_str() } {
            "1" => break "json",
            "2" => break "toml",
            _ => println!("{}", ui.red("  请输入 1 或 2。")),
        }
    };

    if transport == "stdio" {
        match crate::mcp_runtime::configuration() {
            Ok(cfg) => {
                print_copy_banner(ui, "STDIO 配置（可直接整体复制）");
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
                            .unwrap_or_default()
                    );
                }
                print_copy_end(ui);
            }
            Err(e) => println!("  {} 生成 STDIO 配置失败：{e}", ui.red("✕")),
        }
    } else {
        let (http, sse) = endpoint_pair(&base, &auth.path_prefix, &auth.token);
        let entry = if transport == "sse" { sse } else { http };
        let url_str = entry["url"].as_str().unwrap_or("");
        let auth_hdr = entry["headers"]["Authorization"].as_str().unwrap_or("");

        println!();
        println!("  接入地址 : {}", ui.cyan(url_str));
        println!("  认证头   : Authorization: {auth_hdr}");
        print_copy_banner(ui, "完整 AI 客户端配置（可直接整体复制）");
        if format == "toml" {
            println!(
                "[mcp_servers.shellpilot]\nurl = {}\nhttp_headers = {{ Authorization = {} }}",
                serde_json::to_string(url_str).unwrap_or_default(),
                serde_json::to_string(auth_hdr).unwrap_or_default()
            );
        } else {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({ "mcpServers": { "shellpilot": entry } }))
                    .unwrap_or_default()
            );
        }
        print_copy_end(ui);
    }

    pause(ui);
    Ok(())
}

fn flow_reverse_proxy_template(ui: &UiStyle, data_dir: &PathBuf) -> Result<(), InputErr> {
    ui.clear();
    print_section_header(ui, "生成反向代理配置模板（Nginx / Caddy）");
    let web = load_auth();
    let port = effective_port(data_dir, web.port);
    let domains = load_or_init_auth_file()
        .map(|a| a.allowed_domains)
        .unwrap_or_default();

    println!("\n  第 1 步：选择反向代理软件");
    println!("    {} Nginx", ui.amber("[1]"));
    println!("    {} Caddy（自动申请 HTTPS 证书，最省心）", ui.amber("[2]"));
    let kind = loop {
        let raw = read_line_trimmed("  请选择 [1-2，默认 1]: ")?;
        match if raw.is_empty() { "1" } else { raw.as_str() } {
            "1" => break "nginx",
            "2" => break "caddy",
            _ => println!("{}", ui.red("  请输入 1 或 2。")),
        }
    };

    let default_host = domains
        .first()
        .and_then(|d| reqwest::Url::parse(d).ok())
        .and_then(|u| u.host_str().map(str::to_string))
        .unwrap_or_else(|| "sp.example.com".into());

    let raw_domain = read_line_trimmed(&format!(
        "\n  第 2 步：输入你的域名 [默认 {}]: ",
        ui.cyan(&default_host)
    ))?;
    let host = if raw_domain.is_empty() {
        default_host
    } else {
        raw_domain
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .trim_end_matches('/')
            .to_string()
    };

    if kind == "caddy" {
        print_copy_banner(ui, "Caddyfile 反代配置（直接追加到 /etc/caddy/Caddyfile）");
        println!(
            "{host} {{\n    reverse_proxy 127.0.0.1:{port} {{\n        flush_interval -1\n    }}\n}}"
        );
        print_copy_end(ui);
    } else {
        print_copy_banner(ui, "Nginx 反代配置（已含 WebSocket 与 MCP SSE 实时透传）");
        println!(
            "server {{\n\
             \x20   listen 443 ssl http2;\n\
             \x20   server_name {host};\n\
             \n\
             \x20   # ssl_certificate     /path/to/fullchain.pem;\n\
             \x20   # ssl_certificate_key /path/to/privkey.pem;\n\
             \n\
             \x20   location / {{\n\
             \x20       proxy_pass http://127.0.0.1:{port};\n\
             \x20       proxy_http_version 1.1;\n\
             \x20       proxy_set_header Host $host;\n\
             \x20       proxy_set_header X-Real-IP $remote_addr;\n\
             \x20       proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n\
             \x20       proxy_set_header X-Forwarded-Proto $scheme;\n\
             \x20       proxy_set_header Upgrade $http_upgrade;\n\
             \x20       proxy_set_header Connection \"upgrade\";\n\
             \x20       proxy_buffering off;\n\
             \x20       proxy_read_timeout 3600s;\n\
             \x20       proxy_send_timeout 3600s;\n\
             \x20   }}\n\
             }}"
        );
        print_copy_end(ui);
    }

    println!(
        "\n  {} 若希望 AI 也通过 https://{host} 调用 MCP，请在主菜单 [5] 将 https://{host} 加入白名单。",
        ui.dim("提示：")
    );
    pause(ui);
    Ok(())
}

fn flow_upgrade_uninstall(ui: &UiStyle, data_dir: &PathBuf) -> Result<(), InputErr> {
    ui.clear();
    print_section_header(ui, "检查更新与卸载");
    let exe = std::env::current_exe()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| "unknown".into());
    println!("\n  当前版本 : v{APP_VERSION}");
    println!("  程序路径 : {exe}");
    println!("  数据目录 : {}", data_dir.display());
    println!();
    println!("  {} 检查最新版本并在线更新（自动校验 SHA256，保留全部数据）", ui.amber("[1]"));
    println!("  {} 使用安装脚本强制重装最新版（install.sh --upgrade）", ui.amber("[2]"));
    println!("  {} 卸载 ShellPilot", ui.red("[3]"));
    println!("  {} 返回主菜单", ui.dim("[0]"));
    println!();

    let pick = read_line_trimmed(&format!("{} 请选择 [0-3]: ", ui.amber("▸")))?;
    match pick.as_str() {
        "1" => {
            println!("\n  {} 正在连接 GitHub Releases 检查最新版本…", ui.cyan("▸"));
            match crate::updater::check_latest_blocking() {
                Ok(info) => {
                    println!("  当前版本 : v{}", info.current_version);
                    println!("  最新版本 : v{} ({})", ui.bold(&info.latest_version), info.tag_name);
                    if !info.has_update {
                        println!("\n  {} 当前已是最新版本，无需更新。", ui.green("✓"));
                    } else {
                        println!(
                            "  安装包   : {}（{:.2} MB）",
                            info.asset_name,
                            info.asset_size as f64 / 1048576.0
                        );
                        if let Some(ref sha) = info.sha256 {
                            println!("  SHA256   : {}", ui.dim(sha));
                        }
                        if !info.notes.is_empty() {
                            print_copy_banner(ui, "更新说明");
                            for line in info.notes.lines().take(18) {
                                println!("  {line}");
                            }
                            print_copy_end(ui);
                        }
                        #[cfg(target_os = "linux")]
                        {
                            if prompt_confirm(
                                ui,
                                &format!("是否立即下载校验并更新到 v{}？", info.latest_version),
                                true,
                            )? {
                                match crate::updater::apply_linux_update_from_tui(&info, data_dir) {
                                    Ok(msg) => {
                                        println!("  {} {msg}", ui.green("✓"));
                                        println!(
                                            "  请重新输入 {} 进入新版控制台。",
                                            ui.amber("shellpilot")
                                        );
                                        return Err(InputErr::Eof);
                                    }
                                    Err(e) => println!("  {} 更新失败：{e}", ui.red("✕")),
                                }
                            }
                        }
                        #[cfg(not(target_os = "linux"))]
                        {
                            println!("  请前往发布页下载更新：{}", info.release_url);
                        }
                    }
                }
                Err(e) => {
                    println!("  {} 检查更新失败：{e}", ui.red("✕"));
                    println!("  可手动前往：https://github.com/HANLINGVABCN/shellpilot-public/releases/latest");
                }
            }
            pause(ui);
        }
        "2" => {
            #[cfg(unix)]
            {
                if prompt_confirm(ui, "将从 GitHub Releases 拉取最新版并平滑覆盖，继续？", true)? {
                    let status = std::process::Command::new("/bin/sh")
                        .args([
                            "-c",
                            "curl -fsSL https://raw.githubusercontent.com/HANLINGVABCN/shellpilot-public/main/install.sh | bash -s -- --upgrade",
                        ])
                        .status();
                    match status {
                        Ok(s) if s.success() => {
                            println!("  {} 更新完成！请重新输入 shellpilot 启动新版控制台。", ui.green("✓"));
                            return Err(InputErr::Eof);
                        }
                        Ok(s) => println!("  {} 更新脚本退出码：{}", ui.red("✕"), s.code().unwrap_or(1)),
                        Err(e) => println!("  {} 无法执行更新：{e}", ui.red("✕")),
                    }
                }
            }
            #[cfg(not(unix))]
            {
                println!("  请前往 GitHub Releases 下载最新安装包直接覆盖升级。");
            }
            pause(ui);
        }
        "3" => {
            #[cfg(unix)]
            {
                if !prompt_confirm(ui, "确认卸载 ShellPilot 服务与可执行程序吗？", false)? {
                    return Ok(());
                }
                let delete_data = prompt_confirm(
                    ui,
                    &format!("是否同时删除数据目录 {}？（默认保留以防误删）", data_dir.display()),
                    false,
                )?;
                let _ = service_ctl::stop_service(data_dir);
                if service_ctl::has_systemd_unit() {
                    let _ = service_ctl::set_systemd_autostart(false);
                    let _ = std::fs::remove_file(service_ctl::SYSTEM_UNIT_FILE);
                    let _ = std::process::Command::new("systemctl").arg("daemon-reload").status();
                }
                let _ = std::fs::remove_file(service_ctl::SYSTEM_ENV_FILE);
                if delete_data {
                    let _ = std::fs::remove_dir_all(data_dir);
                    println!("  {} 已删除数据目录：{}", ui.green("✓"), data_dir.display());
                } else {
                    println!("  已保留数据目录：{}", data_dir.display());
                }
                if let Ok(cur_exe) = std::env::current_exe() {
                    if std::fs::remove_file(&cur_exe).is_ok() {
                        println!("  {} 已移除程序：{}", ui.green("✓"), cur_exe.display());
                    } else {
                        println!("  提示：请手动删除 {}", cur_exe.display());
                    }
                }
                println!("  {} 卸载完成。", ui.green("✓"));
                return Err(InputErr::Eof);
            }
            #[cfg(not(unix))]
            {
                println!("  Windows 请通过系统「应用和功能」卸载 ShellPilot。");
                pause(ui);
            }
        }
        _ => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_width_counts_cjk_and_strips_ansi() {
        assert_eq!(display_width("hello"), 5);
        assert_eq!(display_width("中文"), 4);
        assert_eq!(display_width("A中B"), 4);
        assert_eq!(display_width("\x1b[32;1m● 运行中\x1b[0m"), 8);
        assert_eq!(truncate_width("一二三四五六七八", 10), "一二三...");
    }

    #[test]
    fn box_lines_have_identical_visible_width() {
        let ui = UiStyle {
            color: false,
            tty_in: false,
            tty_out: false,
        };
        let top = box_top(&ui);
        let row1 = box_line(&ui, "服务状态 : ● 运行中 (systemd · PID 1234567)  开机自启: 已开启");
        let row2 = box_line(&ui, "监听地址 : 127.0.0.1:3737 (仅本机 / 反代模式)");
        let row3 = box_line(&ui, "远程 Web : ● 已开启   管理员: administrator...   2FA: 已开启");
        let row4 = box_line(&ui, "MCP 联动 : ● 已开启   模式: 自动执行   白名单: 32 个");
        let row5 = box_line(&ui, "服务器数 : 999 台   数据目录: /var/lib/shellpilot");
        let bot = box_bot(&ui);
        assert_eq!(display_width(&top), BOX_INNER_WIDTH + 2);
        assert_eq!(display_width(&row1), BOX_INNER_WIDTH + 2);
        assert_eq!(display_width(&row2), BOX_INNER_WIDTH + 2);
        assert_eq!(display_width(&row3), BOX_INNER_WIDTH + 2);
        assert_eq!(display_width(&row4), BOX_INNER_WIDTH + 2);
        assert_eq!(display_width(&row5), BOX_INNER_WIDTH + 2);
        assert_eq!(display_width(&bot), BOX_INNER_WIDTH + 2);
    }
}
