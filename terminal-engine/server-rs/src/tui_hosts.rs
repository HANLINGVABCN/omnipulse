//! Interactive TUI flows for SSH host management (list / add / delete / MCP host scope)
//! and ShellPilot backup import/export (`.spex` AES-256-GCM encrypted & plain `.json`).

use crate::backup::{self, Sections};
use crate::import::ImportOptions;
use crate::service_ctl;
use crate::tui::{
    pause, print_copy_banner, print_copy_end, print_section_header, prompt_confirm,
    read_line_trimmed, read_secret_line, InputErr, UiStyle,
};
use crate::web_auth::load_auth;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

pub fn expand_user_path(raw: &str) -> PathBuf {
    let trimmed = raw
        .trim()
        .trim_matches('"')
        .trim_matches('\'')
        .trim();
    if let Some(rest) = trimmed.strip_prefix("~/") {
        if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
            return PathBuf::from(home).join(rest);
        }
    } else if trimmed == "~" {
        if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
            return PathBuf::from(home);
        }
    }
    PathBuf::from(trimmed)
}

pub fn load_hosts_vec() -> Vec<Value> {
    crate::load_json_or("hosts.json", json!([]))
        .as_array()
        .cloned()
        .unwrap_or_default()
}

pub fn host_count() -> usize {
    load_hosts_vec().len()
}

fn save_hosts_vec(hosts: &[Value]) -> Result<(), String> {
    crate::save_json("hosts.json", &Value::Array(hosts.to_vec()));
    if let Some(err) = crate::storage_fault() {
        return Err(err);
    }
    Ok(())
}

fn host_in_mcp_scope(host_id: &str, settings: &Value) -> bool {
    match settings.get("mcpHostIds") {
        Some(Value::Array(arr)) => arr.iter().any(|v| v.as_str() == Some(host_id)),
        _ => true,
    }
}

fn mcp_scope_summary(hosts: &[Value], settings: &Value) -> String {
    match settings.get("mcpHostIds") {
        Some(Value::Array(arr)) => {
            let valid = arr
                .iter()
                .filter_map(Value::as_str)
                .filter(|id| hosts.iter().any(|h| h["id"].as_str() == Some(*id)))
                .count();
            format!("仅指定 {valid} 台（共 {} 台）", hosts.len())
        }
        _ => format!("全部服务器（{} 台）", hosts.len()),
    }
}

pub fn add_host_record(mut rec: Value, grant_mcp_if_scoped: bool) -> Result<String, String> {
    let name = rec["name"].as_str().unwrap_or("").trim().to_string();
    let host = rec["host"].as_str().unwrap_or("").trim().to_string();
    let username = rec["username"].as_str().unwrap_or("").trim().to_string();
    if name.is_empty() || host.is_empty() || username.is_empty() {
        return Err("名称、IP/域名、用户名均不能为空".into());
    }
    let id = crate::rand_id("h");
    if let Some(obj) = rec.as_object_mut() {
        obj.insert("id".into(), json!(id));
        obj.insert("name".into(), json!(name));
        obj.insert("host".into(), json!(host));
        obj.insert("username".into(), json!(username));
    }
    let mut hosts = load_hosts_vec();
    hosts.push(rec);
    save_hosts_vec(&hosts)?;

    if grant_mcp_if_scoped {
        let mut settings = crate::get_settings();
        if let Some(arr) = settings.get_mut("mcpHostIds").and_then(Value::as_array_mut) {
            if !arr.iter().any(|v| v.as_str() == Some(id.as_str())) {
                arr.push(json!(id));
                crate::save_settings(&settings);
            }
        }
    }
    Ok(id)
}

pub fn delete_host_by_id(id: &str) -> Result<String, String> {
    let mut hosts = load_hosts_vec();
    let Some(pos) = hosts.iter().position(|h| h["id"].as_str() == Some(id)) else {
        return Err("找不到指定的服务器记录".into());
    };
    let removed = hosts.remove(pos);
    let label = format!(
        "{} ({}@{}:{})",
        removed["name"].as_str().unwrap_or(id),
        removed["username"].as_str().unwrap_or(""),
        removed["host"].as_str().unwrap_or(""),
        removed["port"].as_u64().unwrap_or(22)
    );
    save_hosts_vec(&hosts)?;

    let mut settings = crate::get_settings();
    if let Some(arr) = settings.get_mut("mcpHostIds").and_then(Value::as_array_mut) {
        let before = arr.len();
        arr.retain(|v| v.as_str() != Some(id));
        if arr.len() != before {
            crate::save_settings(&settings);
        }
    }
    Ok(label)
}

pub fn export_backup_to_file(
    sections: Sections,
    password: &str,
    dest_path: &Path,
) -> Result<(PathBuf, usize), String> {
    let all = crate::crypt::export_all();
    if let Some(err) = crate::storage_fault() {
        return Err(err);
    }
    let payload = backup::export_selected(&all, sections)?;
    let (bytes, ext) = backup::encode_file(&payload, password)?;

    let final_path = if dest_path.is_dir() {
        dest_path.join(format!("shellpilot-export-{}.{ext}", crate::now_ms()))
    } else {
        dest_path.to_path_buf()
    };
    if let Some(parent) = final_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("无法创建目标目录 {}：{e}", parent.display()))?;
        }
    }
    crate::backup_save::write_backup(&final_path, &bytes)?;
    let canonical = std::fs::canonicalize(&final_path).unwrap_or(final_path);
    Ok((canonical, bytes.len()))
}

pub fn import_backup_value(
    parsed: &Value,
    sections: Sections,
    overwrite: bool,
) -> Result<Value, String> {
    let current = crate::crypt::export_all();
    if let Some(err) = crate::storage_fault() {
        return Err(err);
    }
    let options = ImportOptions {
        host_ids: None,
        provider_ids: None,
        mode: Some(if overwrite { "overwrite" } else { "merge" }.into()),
    };
    let result = backup::prepare_selected(&current, parsed, sections, options)?;
    if sections.memories {
        if let Some(memories) = parsed.get("memories") {
            crate::memories::import_records(memories, overwrite)?;
        }
    }
    if sections.hosts {
        crate::save_json("hosts.json", result.get("hosts").unwrap_or(&json!([])));
    }
    if sections.providers {
        crate::save_json("settings.json", result.get("settings").unwrap_or(&json!({})));
    }
    if sections.chats {
        crate::save_json("chats.json", result.get("chats").unwrap_or(&json!({})));
    }
    if let Some(err) = crate::storage_fault() {
        return Err(err);
    }
    let final_all = crate::crypt::export_all();
    backup::counts(&final_all)
}

fn print_hosts_table(ui: &UiStyle, hosts: &[Value], settings: &Value) {
    if hosts.is_empty() {
        println!("  {}", ui.dim("（暂无已配置的服务器，可选择 [2] 添加或 [5] 导入备份）"));
        return;
    }
    println!();
    for (i, h) in hosts.iter().enumerate() {
        let id = h["id"].as_str().unwrap_or("");
        let name = h["name"].as_str().unwrap_or("未命名");
        let user = h["username"].as_str().unwrap_or("root");
        let addr = h["host"].as_str().unwrap_or("");
        let port = h["port"].as_u64().unwrap_or(22);
        let auth = if h["authType"].as_str() == Some("key") {
            if h["keyContent"].as_str().is_some_and(|s| !s.is_empty()) {
                "私钥(内置)"
            } else {
                "私钥(路径)"
            }
        } else {
            "密码"
        };
        let group = h["group"].as_str().unwrap_or("").trim();
        let group_tag = if group.is_empty() {
            String::new()
        } else {
            format!(" [{}]", group)
        };
        let mcp_tag = if host_in_mcp_scope(id, settings) {
            ui.green("MCP✓")
        } else {
            ui.dim("MCP-")
        };
        println!(
            "  {:>2}. {}{}  {}  {}  {}",
            i + 1,
            ui.bold(name),
            ui.dim(&group_tag),
            ui.cyan(&format!("{user}@{addr}:{port}")),
            ui.dim(&format!("[{auth}]")),
            mcp_tag
        );
    }
}

pub(crate) fn flow_hosts_and_backup_menu(ui: &UiStyle, data_dir: &PathBuf) -> Result<(), InputErr> {
    loop {
        ui.clear();
        print_section_header(ui, "服务器与配置备份管理");
        let hosts = load_hosts_vec();
        let settings = crate::get_settings();
        let all = crate::crypt::export_all();
        let counts = backup::counts(&all).unwrap_or_else(|_| json!({}));

        println!(
            "\n  已配服务器 : {} 台   AI 提供商: {} 个   对话: {} 个   记忆: {} 条",
            ui.bold(&counts["hosts"].as_u64().unwrap_or(hosts.len() as u64).to_string()),
            counts["providers"].as_u64().unwrap_or(0),
            counts["chats"].as_u64().unwrap_or(0),
            counts["memories"].as_u64().unwrap_or(0),
        );
        println!(
            "  MCP 授权范围: {}",
            ui.cyan(&mcp_scope_summary(&hosts, &settings))
        );
        println!();
        println!("  {} 查看服务器列表", ui.amber("[1]"));
        println!("  {} 添加新服务器（支持密码 / SSH 私钥）", ui.amber("[2]"));
        println!("  {} 删除服务器", ui.amber("[3]"));
        println!("  {} 设置 MCP 允许访问的服务器范围", ui.amber("[4]"));
        println!("  {} 导入配置备份（兼容 Windows / 安卓的 .spex 与 .json）", ui.amber("[5]"));
        println!("  {} 导出配置备份（可选密码加密为 .spex 或普通 .json）", ui.amber("[6]"));
        println!("  {} 返回主菜单", ui.dim("[0]"));
        println!();

        let pick = read_line_trimmed(&format!("{} 请选择 [0-6]: ", ui.amber("▸")))?;
        match pick.as_str() {
            "1" => {
                print_copy_banner(ui, "当前服务器列表");
                print_hosts_table(ui, &hosts, &settings);
                print_copy_end(ui);
                pause(ui);
            }
            "2" => flow_add_host(ui, data_dir)?,
            "3" => flow_delete_host(ui, data_dir)?,
            "4" => flow_mcp_host_scope(ui)?,
            "5" => flow_import_backup(ui, data_dir)?,
            "6" => flow_export_backup(ui)?,
            "0" | "q" => return Ok(()),
            _ => {}
        }
    }
}

fn flow_add_host(ui: &UiStyle, data_dir: &PathBuf) -> Result<(), InputErr> {
    println!("\n{}", ui.bold("── 添加新 SSH 服务器 ──"));
    let name = loop {
        let s = read_line_trimmed("  备注名称（如 东京主节点，输入 0 取消）: ")?;
        if s == "0" {
            return Ok(());
        }
        if !s.is_empty() {
            break s;
        }
        println!("{}", ui.red("  备注名称不能为空。"));
    };
    let host = loop {
        let s = read_line_trimmed("  服务器 IP 或域名: ")?;
        if !s.is_empty() {
            break s;
        }
        println!("{}", ui.red("  IP 或域名不能为空。"));
    };
    let port: u16 = loop {
        let raw = read_line_trimmed(&format!("  SSH 端口 [默认 {}]: ", ui.cyan("22")))?;
        if raw.is_empty() {
            break 22;
        }
        match raw.parse::<u16>().ok().filter(|p| *p > 0) {
            Some(p) => break p,
            None => println!("{}", ui.red("  请输入 1 到 65535 之间的端口号。")),
        }
    };
    let username = {
        let raw = read_line_trimmed(&format!("  SSH 用户名 [默认 {}]: ", ui.cyan("root")))?;
        if raw.is_empty() { "root".into() } else { raw }
    };

    println!("\n  选择登录认证方式：");
    println!("    {} 密码登录", ui.amber("[1]"));
    println!("    {} SSH 私钥登录", ui.amber("[2]"));
    let auth_pick = loop {
        let raw = read_line_trimmed("  请选择 [1-2，默认 1]: ")?;
        match if raw.is_empty() { "1" } else { raw.as_str() } {
            "1" => break "password",
            "2" => break "key",
            _ => println!("{}", ui.red("  请输入 1 或 2。")),
        }
    };

    let mut rec = json!({
        "name": name,
        "host": host,
        "port": port,
        "username": username,
        "authType": auth_pick,
        "group": "",
        "jumpHostId": ""
    });

    if auth_pick == "password" {
        let pwd = read_secret_line(ui, "  SSH 密码（输入不回显）: ")?;
        rec["password"] = json!(pwd);
    } else {
        let key_path = loop {
            let raw = read_line_trimmed("  私钥文件路径（如 ~/.ssh/id_ed25519）: ")?;
            let path = expand_user_path(&raw);
            if path.is_file() {
                break path;
            }
            println!("  {} 找不到私钥文件：{}", ui.red("✕"), path.display());
        };
        println!("  私钥保存方式：");
        println!("    {} 读入私钥内容保存到配置（导出备份时一并迁移，推荐）", ui.amber("[1]"));
        println!("    {} 仅引用本机文件路径（{}）", ui.amber("[2]"), key_path.display());
        let save_mode = read_line_trimmed("  请选择 [1-2，默认 1]: ")?;
        if save_mode == "2" {
            rec["keyPath"] = json!(key_path.display().to_string());
        } else {
            match std::fs::read_to_string(&key_path) {
                Ok(content) if !content.trim().is_empty() => {
                    rec["keyContent"] = json!(content);
                }
                Ok(_) => {
                    println!("{}", ui.red("  ✕ 私钥文件内容为空，取消添加。"));
                    pause(ui);
                    return Ok(());
                }
                Err(e) => {
                    println!("  {} 读取私钥失败：{e}", ui.red("✕"));
                    pause(ui);
                    return Ok(());
                }
            }
        }
        let pass = read_secret_line(ui, "  私钥口令 passphrase（无口令请直接回车）: ")?;
        if !pass.is_empty() {
            rec["passphrase"] = json!(pass);
        }
    }

    let group = read_line_trimmed("  分组名称（可选，直接回车跳过）: ")?;
    rec["group"] = json!(group);

    let settings = crate::get_settings();
    let grant_mcp = if settings.get("mcpHostIds").is_some_and(Value::is_array) {
        prompt_confirm(ui, "当前 MCP 仅授权部分主机，是否把这台新服务器加入 MCP 授权？", true)?
    } else {
        true
    };

    match add_host_record(rec, grant_mcp) {
        Ok(id) => {
            let web = load_auth();
            let sync = service_ctl::sync_running_service(data_dir, web.port, true);
            println!("  {} 已添加服务器（ID：{id}）。", ui.green("✓"));
            println!("  {sync}");
        }
        Err(err) => println!("  {} 添加失败：{err}", ui.red("✕")),
    }
    pause(ui);
    Ok(())
}

fn flow_delete_host(ui: &UiStyle, data_dir: &PathBuf) -> Result<(), InputErr> {
    let hosts = load_hosts_vec();
    let settings = crate::get_settings();
    if hosts.is_empty() {
        println!("\n  当前没有可删除的服务器。");
        pause(ui);
        return Ok(());
    }
    print_hosts_table(ui, &hosts, &settings);
    let raw = read_line_trimmed(&format!(
        "\n  请输入要删除的服务器编号 [1-{}，直接回车取消]: ",
        hosts.len()
    ))?;
    if raw.is_empty() {
        return Ok(());
    }
    let Ok(idx) = raw.parse::<usize>() else {
        println!("{}", ui.red("  无效编号。"));
        pause(ui);
        return Ok(());
    };
    if idx < 1 || idx > hosts.len() {
        println!("{}", ui.red("  编号超出范围。"));
        pause(ui);
        return Ok(());
    }
    let target = &hosts[idx - 1];
    let id = target["id"].as_str().unwrap_or("");
    let name = target["name"].as_str().unwrap_or(id);
    if !prompt_confirm(ui, &format!("确认删除服务器「{name}」吗？"), false)? {
        println!("  已取消删除。");
        pause(ui);
        return Ok(());
    }
    match delete_host_by_id(id) {
        Ok(label) => {
            let web = load_auth();
            let sync = service_ctl::sync_running_service(data_dir, web.port, true);
            println!("  {} 已删除：{label}", ui.green("✓"));
            println!("  {sync}");
        }
        Err(err) => println!("  {} 删除失败：{err}", ui.red("✕")),
    }
    pause(ui);
    Ok(())
}

fn flow_mcp_host_scope(ui: &UiStyle) -> Result<(), InputErr> {
    let hosts = load_hosts_vec();
    let settings = crate::get_settings();
    println!("\n  当前 MCP 主机授权范围：{}", ui.cyan(&mcp_scope_summary(&hosts, &settings)));
    println!("    {} 允许 MCP 访问全部服务器（默认）", ui.amber("[1]"));
    println!("    {} 仅允许指定编号的服务器", ui.amber("[2]"));
    println!("    {} 取消返回", ui.dim("[0]"));
    let pick = read_line_trimmed("  请选择 [0-2]: ")?;
    match pick.as_str() {
        "1" => {
            let mut s = crate::get_settings();
            s["mcpHostIds"] = Value::Null;
            crate::save_settings(&s);
            println!("  {} 已设置为允许 MCP 访问全部服务器（即时生效）。", ui.green("✓"));
        }
        "2" => {
            if hosts.is_empty() {
                println!("  当前还没有服务器，请先添加或导入服务器。");
                pause(ui);
                return Ok(());
            }
            print_hosts_table(ui, &hosts, &settings);
            let raw = read_line_trimmed("\n  输入允许授权的编号，用英文逗号分隔（如 1,2）: ")?;
            let mut ids = Vec::new();
            for part in raw.split(',').map(str::trim).filter(|p| !p.is_empty()) {
                match part.parse::<usize>() {
                    Ok(idx) if idx >= 1 && idx <= hosts.len() => {
                        if let Some(id) = hosts[idx - 1]["id"].as_str() {
                            if !ids.iter().any(|x| x == id) {
                                ids.push(id.to_string());
                            }
                        }
                    }
                    _ => {
                        println!("  {} 编号无效：{part}", ui.red("✕"));
                        pause(ui);
                        return Ok(());
                    }
                }
            }
            let mut s = crate::get_settings();
            s["mcpHostIds"] = json!(ids);
            crate::save_settings(&s);
            println!(
                "  {} 已更新 MCP 授权范围：仅允许 {} 台指定服务器（即时生效）。",
                ui.green("✓"),
                ids.len()
            );
        }
        _ => return Ok(()),
    }
    pause(ui);
    Ok(())
}

fn prompt_sections(ui: &UiStyle, counts: &Value, action: &str) -> Result<Option<Sections>, InputErr> {
    let has_h = counts["hosts"].as_u64().unwrap_or(0) > 0;
    let has_p = counts["providers"].as_u64().unwrap_or(0) > 0;
    let has_c = counts["chats"].as_u64().unwrap_or(0) > 0;
    let has_m = counts["memories"].as_u64().unwrap_or(0) > 0;
    if !has_h && !has_p && !has_c && !has_m {
        println!("  {} 没有可供{action}的内容。", ui.red("✕"));
        return Ok(None);
    }

    println!("\n  选择要{action}的内容：");
    println!("    {} 全部已有内容（推荐）", ui.amber("[1]"));
    println!("    {} 逐项勾选（服务器 / AI 提供商 / 对话 / 记忆）", ui.amber("[2]"));
    println!("    {} 取消", ui.dim("[0]"));
    let pick = read_line_trimmed("  请选择 [0-2，默认 1]: ")?;
    match if pick.is_empty() { "1" } else { pick.as_str() } {
        "0" => Ok(None),
        "1" => Ok(Some(Sections {
            hosts: has_h,
            providers: has_p,
            chats: has_c,
            memories: has_m,
        })),
        "2" => {
            let s = Sections {
                hosts: has_h && prompt_confirm(ui, &format!("{action}服务器（{} 台）？", counts["hosts"]), true)?,
                providers: has_p && prompt_confirm(ui, &format!("{action}AI 提供商与模型（{} 个）？", counts["providers"]), true)?,
                chats: has_c && prompt_confirm(ui, &format!("{action}对话记录（{} 个）？", counts["chats"]), false)?,
                memories: has_m && prompt_confirm(ui, &format!("{action}长期记忆（{} 条）？", counts["memories"]), false)?,
            };
            if !s.any() {
                println!("  未选择任何项，已取消。");
                return Ok(None);
            }
            Ok(Some(s))
        }
        _ => {
            println!("{}", ui.red("  无效选项，已取消。"));
            Ok(None)
        }
    }
}

fn flow_import_backup(ui: &UiStyle, data_dir: &PathBuf) -> Result<(), InputErr> {
    println!("\n{}", ui.bold("── 导入 ShellPilot 配置备份（.spex / .json）──"));
    let path = loop {
        let raw = read_line_trimmed("  请输入备份文件路径（直接回车取消）: ")?;
        if raw.is_empty() {
            return Ok(());
        }
        let p = expand_user_path(&raw);
        if p.is_file() {
            break p;
        }
        println!("  {} 找不到文件：{}", ui.red("✕"), p.display());
    };

    let bytes = match std::fs::read(&path) {
        Ok(b) => b,
        Err(e) => {
            println!("  {} 读取文件失败：{e}", ui.red("✕"));
            pause(ui);
            return Ok(());
        }
    };

    let encrypted = bytes.starts_with(crate::crypt::MAGIC);
    let parsed = if encrypted {
        println!("  检测到加密备份文件（.spex），需要解密密码。");
        loop {
            let pwd = read_secret_line(ui, "  请输入导入密码（直接回车取消）: ")?;
            if pwd.is_empty() {
                println!("  已取消导入。");
                pause(ui);
                return Ok(());
            }
            match backup::decode_file(&bytes, &pwd) {
                Ok(v) => break v,
                Err(e) => println!("  {} {e}，请重试。", ui.red("✕")),
            }
        }
    } else {
        match backup::decode_file(&bytes, "") {
            Ok(v) => v,
            Err(e) => {
                println!("  {} 解析失败：{e}", ui.red("✕"));
                pause(ui);
                return Ok(());
            }
        }
    };

    let counts = match backup::counts(&parsed) {
        Ok(c) => c,
        Err(e) => {
            println!("  {} 备份结构校验失败：{e}", ui.red("✕"));
            pause(ui);
            return Ok(());
        }
    };

    println!("\n  {} 备份文件校验通过！包含内容：", ui.green("✓"));
    println!("    服务器     : {} 台", ui.bold(&counts["hosts"].to_string()));
    println!("    AI 提供商  : {} 个", counts["providers"]);
    println!("    对话记录   : {} 个", counts["chats"]);
    println!("    长期记忆   : {} 条", counts["memories"]);

    if let Some(arr) = parsed["hosts"].as_array() {
        if !arr.is_empty() {
            println!("  包含服务器预览：");
            for h in arr.iter().take(8) {
                println!(
                    "    - {} ({}@{}:{})",
                    h["name"].as_str().unwrap_or("未命名"),
                    h["username"].as_str().unwrap_or("root"),
                    h["host"].as_str().unwrap_or(""),
                    h["port"].as_u64().unwrap_or(22)
                );
            }
            if arr.len() > 8 {
                println!("    ... 等共 {} 台", arr.len());
            }
        }
    }

    let Some(sections) = prompt_sections(ui, &counts, "导入")? else {
        pause(ui);
        return Ok(());
    };

    println!("\n  选择导入模式：");
    println!("    {} 合并导入（保留本机现有数据，推荐）", ui.amber("[1]"));
    println!("    {} 覆盖所选类别（未勾选的本机数据不受影响）", ui.amber("[2]"));
    let mode_pick = read_line_trimmed("  请选择 [1-2，默认 1]: ")?;
    let overwrite = mode_pick == "2";

    match import_backup_value(&parsed, sections, overwrite) {
        Ok(after_counts) => {
            let web = load_auth();
            let sync = service_ctl::sync_running_service(data_dir, web.port, true);
            println!(
                "\n  {} 导入成功！当前本机共 {} 台服务器、{} 个 AI 提供商、{} 个对话、{} 条记忆。",
                ui.green("✓"),
                after_counts["hosts"],
                after_counts["providers"],
                after_counts["chats"],
                after_counts["memories"]
            );
            println!("  {sync}");
        }
        Err(err) => println!("  {} 导入失败：{err}", ui.red("✕")),
    }
    pause(ui);
    Ok(())
}

fn flow_export_backup(ui: &UiStyle) -> Result<(), InputErr> {
    println!("\n{}", ui.bold("── 导出 ShellPilot 配置备份（.spex / .json）──"));
    let all = crate::crypt::export_all();
    let counts = match backup::counts(&all) {
        Ok(c) => c,
        Err(e) => {
            println!("  {} 读取本机数据失败：{e}", ui.red("✕"));
            pause(ui);
            return Ok(());
        }
    };
    println!(
        "  当前可导出：服务器 {} 台 · AI 提供商 {} 个 · 对话 {} 个 · 记忆 {} 条",
        counts["hosts"], counts["providers"], counts["chats"], counts["memories"]
    );

    let Some(sections) = prompt_sections(ui, &counts, "导出")? else {
        pause(ui);
        return Ok(());
    };

    let password = loop {
        let p1 = read_secret_line(
            ui,
            "\n  设置加密密码（留空回车导出明文 .json，输入密码加密为 .spex）: ",
        )?;
        if p1.is_empty() {
            break String::new();
        }
        let p2 = read_secret_line(ui, "  请再次输入导出密码确认: ")?;
        if p1 == p2 {
            break p1;
        }
        println!("{}", ui.red("  ✕ 两次密码不一致，请重新输入。"));
    };

    let ext = if password.is_empty() { "json" } else { "spex" };
    let default_file = format!("./shellpilot-export-{}.{ext}", crate::now_ms());
    let raw_dest = read_line_trimmed(&format!(
        "  保存路径 [默认 {}]: ",
        ui.cyan(&default_file)
    ))?;
    let dest = if raw_dest.is_empty() {
        PathBuf::from(&default_file)
    } else {
        expand_user_path(&raw_dest)
    };

    match export_backup_to_file(sections, &password, &dest) {
        Ok((saved_path, size)) => {
            println!(
                "\n  {} 导出成功！文件已保存至：{}（{} 字节）",
                ui.green("✓"),
                ui.cyan(&saved_path.display().to_string()),
                size
            );
            println!("  提示：该文件可直接传到 Windows / 安卓 ShellPilot 客户端导入。");
        }
        Err(err) => println!("  {} 导出失败：{err}", ui.red("✕")),
    }
    pause(ui);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expand_user_path_strips_quotes_and_spaces() {
        let p = expand_user_path("  '/tmp/test backup.spex'  ");
        assert_eq!(p, PathBuf::from("/tmp/test backup.spex"));
    }
}
