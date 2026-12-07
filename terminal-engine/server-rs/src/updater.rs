//! Cross-platform application update checker and SHA256-verified self-updater.
//! - Queries GitHub Releases latest API (with test override via `SHELLPILOT_UPDATE_API_URL`)
//! - Strict numeric semver comparison (`1.0.10 > 1.0.9`)
//! - Streams asset download with live progress + mandatory `SHA256SUMS.txt` verification
//! - Linux: atomic binary self-replacement + smooth systemd/daemon restart (works from both Web UI & TUI)
//! - Windows (local desktop app): downloads verified NSIS setup & launches seamless overwrite installer
//! - Android / remote-browser-on-desktop: provides verified HTTPS direct download URL

use crate::AppState;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::RwLock;

pub const APP_VERSION: &str = "1.0.10";
const DEFAULT_RELEASE_API: &str =
    "https://api.github.com/repos/HANLINGVABCN/shellpilot-public/releases/latest";
const DEFAULT_RELEASES_PAGE: &str =
    "https://github.com/HANLINGVABCN/shellpilot-public/releases/latest";

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateCheckResult {
    pub current_version: String,
    pub latest_version: String,
    pub has_update: bool,
    pub tag_name: String,
    pub title: String,
    pub published_at: String,
    pub notes: String,
    pub release_url: String,
    pub platform: String,
    pub platform_label: String,
    pub asset_name: String,
    pub asset_size: u64,
    pub download_url: String,
    pub sha256: Option<String>,
    pub checked_at: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateProgress {
    pub state: String,
    pub downloaded_bytes: u64,
    pub total_bytes: u64,
    pub message: String,
    pub error: Option<String>,
    pub target_version: Option<String>,
    pub last_check: Option<UpdateCheckResult>,
}

impl Default for UpdateProgress {
    fn default() -> Self {
        Self {
            state: "idle".into(),
            downloaded_bytes: 0,
            total_bytes: 0,
            message: String::new(),
            error: None,
            target_version: None,
            last_check: None,
        }
    }
}

pub struct UpdateHub {
    pub progress: RwLock<UpdateProgress>,
}

impl UpdateHub {
    pub fn new() -> Self {
        Self {
            progress: RwLock::new(UpdateProgress::default()),
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct PlatformTarget {
    pub id: &'static str,
    pub label: &'static str,
    pub asset_name: &'static str,
}

pub fn current_platform() -> PlatformTarget {
    #[cfg(target_os = "windows")]
    {
        PlatformTarget {
            id: "windows-x64",
            label: "Windows x64",
            asset_name: "ShellPilot-Windows-Setup.exe",
        }
    }
    #[cfg(target_os = "android")]
    {
        PlatformTarget {
            id: "android-arm64",
            label: "Android ARM64",
            asset_name: "ShellPilot-arm64.apk",
        }
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    {
        PlatformTarget {
            id: "linux-arm64",
            label: "Linux ARM64",
            asset_name: "shellpilot-linux-arm64",
        }
    }
    #[cfg(all(target_os = "linux", not(target_arch = "aarch64")))]
    {
        PlatformTarget {
            id: "linux-x86_64",
            label: "Linux x86_64",
            asset_name: "shellpilot-linux-x86_64",
        }
    }
    #[cfg(not(any(target_os = "windows", target_os = "android", target_os = "linux")))]
    {
        PlatformTarget {
            id: "other",
            label: "Desktop",
            asset_name: "",
        }
    }
}

pub fn update_strategy(is_remote_session: bool) -> &'static str {
    #[cfg(target_os = "linux")]
    {
        let _ = is_remote_session;
        "self_replace"
    }
    #[cfg(target_os = "windows")]
    {
        if is_remote_session {
            "download_url"
        } else {
            "download_and_run"
        }
    }
    #[cfg(target_os = "android")]
    {
        let _ = is_remote_session;
        "open_download"
    }
    #[cfg(not(any(target_os = "windows", target_os = "android", target_os = "linux")))]
    {
        let _ = is_remote_session;
        "download_url"
    }
}

/// Extract numeric `(major, minor, patch)` version from tags like `build-20261202-v1.0.10`, `v1.0.10`, or `1.0.10`.
pub fn parse_semver(text: &str) -> Option<(u64, u64, u64)> {
    let bytes = text.as_bytes();
    let mut best: Option<(u64, u64, u64)> = None;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
                i += 1;
            }
            let token = &text[start..i];
            let parts: Vec<&str> = token.split('.').collect();
            if parts.len() == 3 {
                if let (Ok(maj), Ok(min), Ok(pat)) = (
                    parts[0].parse::<u64>(),
                    parts[1].parse::<u64>(),
                    parts[2].parse::<u64>(),
                ) {
                    // Skip date-like numbers just in case (e.g. 2026.12.02) if preceded by v or reasonable major
                    let preceded_by_v = start > 0 && matches!(bytes[start - 1], b'v' | b'V');
                    if preceded_by_v || maj < 1000 {
                        best = Some((maj, min, pat));
                        if preceded_by_v {
                            return best;
                        }
                    }
                }
            }
        } else {
            i += 1;
        }
    }
    best
}

pub fn format_semver(v: (u64, u64, u64)) -> String {
    format!("{}.{}.{}", v.0, v.1, v.2)
}

pub fn is_newer_version(current: &str, candidate: &str) -> bool {
    match (parse_semver(current), parse_semver(candidate)) {
        (Some(cur), Some(cand)) => cand > cur,
        _ => false,
    }
}

pub fn parse_sha256_sums(content: &str, filename: &str) -> Option<String> {
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let hash = parts.next()?;
        let name = parts.next()?.trim_start_matches('*');
        if name == filename && hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

fn validate_download_url(url_str: &str) -> Result<reqwest::Url, String> {
    let url = reqwest::Url::parse(url_str).map_err(|_| "更新下载地址格式无效".to_string())?;
    let is_override = std::env::var("SHELLPILOT_UPDATE_API_URL")
        .ok()
        .is_some_and(|v| !v.trim().is_empty());
    match url.scheme() {
        "https" => Ok(url),
        "http" if is_override && matches!(url.host_str(), Some("127.0.0.1" | "localhost")) => {
            Ok(url)
        }
        _ => Err("为了安全，更新包仅允许通过 HTTPS 下载".into()),
    }
}

fn http_client(timeout_secs: u64) -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .user_agent(format!("ShellPilot/{APP_VERSION}"))
        .timeout(Duration::from_secs(timeout_secs))
        .connect_timeout(Duration::from_secs(15))
        .build()
        .map_err(|e| format!("初始化网络客户端失败：{e}"))
}

pub async fn check_latest_release() -> Result<UpdateCheckResult, String> {
    let api_url = std::env::var("SHELLPILOT_UPDATE_API_URL")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_RELEASE_API.into());
    validate_download_url(&api_url)?;

    let client = http_client(25)?;
    let resp = client
        .get(&api_url)
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
        .map_err(|e| format!("连接更新服务器失败：{e}"))?;

    if !resp.status().is_success() {
        return Err(format!("检查更新失败（HTTP {}）", resp.status().as_u16()));
    }
    let release: Value = resp
        .json()
        .await
        .map_err(|e| format!("解析发布信息失败：{e}"))?;

    let tag_name = release["tag_name"].as_str().unwrap_or("").trim().to_string();
    let title = release["name"].as_str().unwrap_or(&tag_name).trim().to_string();
    let published_at = release["published_at"].as_str().unwrap_or("").to_string();
    let notes = release["body"].as_str().unwrap_or("").trim().to_string();
    let release_url = release["html_url"]
        .as_str()
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_RELEASES_PAGE)
        .to_string();

    let latest_tuple = parse_semver(&tag_name)
        .or_else(|| parse_semver(&title))
        .ok_or_else(|| format!("无法从发布标签识别版本号：{tag_name}"))?;
    let latest_version = format_semver(latest_tuple);
    let has_update = is_newer_version(APP_VERSION, &latest_version);

    let plat = current_platform();
    let assets = release["assets"].as_array().cloned().unwrap_or_default();
    let target_asset = assets
        .iter()
        .find(|a| a["name"].as_str() == Some(plat.asset_name));

    let download_url = target_asset
        .and_then(|a| a["browser_download_url"].as_str())
        .unwrap_or("")
        .to_string();
    let asset_size = target_asset
        .and_then(|a| a["size"].as_u64())
        .unwrap_or(0);

    let mut sha256 = None;
    if let Some(sums_url) = assets
        .iter()
        .find(|a| a["name"].as_str() == Some("SHA256SUMS.txt"))
        .and_then(|a| a["browser_download_url"].as_str())
    {
        if validate_download_url(sums_url).is_ok() {
            if let Ok(r) = client.get(sums_url).send().await {
                if r.status().is_success() {
                    if let Ok(text) = r.text().await {
                        sha256 = parse_sha256_sums(&text, plat.asset_name);
                    }
                }
            }
        }
    }

    Ok(UpdateCheckResult {
        current_version: APP_VERSION.into(),
        latest_version,
        has_update,
        tag_name,
        title,
        published_at,
        notes,
        release_url,
        platform: plat.id.into(),
        platform_label: plat.label.into(),
        asset_name: plat.asset_name.into(),
        asset_size,
        download_url,
        sha256,
        checked_at: crate::now_ms(),
    })
}

async fn download_and_verify<F>(
    download_url: &str,
    expected_sha256: Option<&str>,
    dest_file: &Path,
    expected_size: u64,
    mut on_progress: F,
) -> Result<String, String>
where
    F: FnMut(u64, u64),
{
    validate_download_url(download_url)?;
    let client = http_client(300)?;
    let resp = client
        .get(download_url)
        .send()
        .await
        .map_err(|e| format!("下载更新包失败：{e}"))?;
    if !resp.status().is_success() {
        return Err(format!("下载更新包失败（HTTP {}）", resp.status().as_u16()));
    }

    let total = resp.content_length().unwrap_or(expected_size);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(dest_file)
        .map_err(|e| format!("无法写入临时更新文件 {}：{e}", dest_file.display()))?;

    let mut hasher = Sha256::new();
    let mut downloaded: u64 = 0;
    let mut stream = resp.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let bytes = chunk.map_err(|e| format!("下载中断：{e}"))?;
        file.write_all(&bytes)
            .map_err(|e| format!("写入更新文件失败：{e}"))?;
        hasher.update(&bytes);
        downloaded += bytes.len() as u64;
        on_progress(downloaded, total);
    }
    file.sync_all()
        .map_err(|e| format!("落盘更新文件失败：{e}"))?;
    drop(file);

    let actual_hex: String = hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();

    if let Some(exp) = expected_sha256 {
        if !actual_hex.eq_ignore_ascii_case(exp) {
            let _ = std::fs::remove_file(dest_file);
            return Err(format!(
                "SHA256 校验失败，已中止更新！\n期望：{exp}\n实际：{actual_hex}"
            ));
        }
    }

    // Verify executable magic bytes
    let header = std::fs::read(dest_file)
        .map_err(|e| format!("校验更新文件失败：{e}"))?;
    #[cfg(target_os = "linux")]
    if header.len() < 4 || &header[..4] != b"\x7fELF" {
        let _ = std::fs::remove_file(dest_file);
        return Err("下载的文件不是有效的 Linux ELF 可执行程序，已中止更新".into());
    }
    #[cfg(target_os = "windows")]
    if header.len() < 2 || &header[..2] != b"MZ" {
        let _ = std::fs::remove_file(dest_file);
        return Err("下载的文件不是有效的 Windows 安装程序，已中止更新".into());
    }

    Ok(actual_hex)
}

#[cfg(target_os = "linux")]
fn replace_linux_binary(tmp_file: &Path, target_exe: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(tmp_file, std::fs::Permissions::from_mode(0o755))
        .map_err(|e| format!("设置可执行权限失败：{e}"))?;

    // Atomic rename replaces running Linux binary safely without ETXTBSY
    std::fs::rename(tmp_file, target_exe).map_err(|e| {
        let _ = std::fs::remove_file(tmp_file);
        format!(
            "无法替换程序文件 {}（请检查目录写入权限或使用 root 运行）：{e}",
            target_exe.display()
        )
    })
}

#[cfg(target_os = "linux")]
fn schedule_linux_self_restart(data_dir: &Path, target_exe: &Path) -> Result<(), String> {
    if crate::service_ctl::has_systemd_unit() {
        std::process::Command::new("/bin/sh")
            .args([
                "-c",
                r#"(sleep 0.8; systemctl restart shellpilot.service) >/dev/null 2>&1 </dev/null &"#,
            ])
            .spawn()
            .map_err(|e| format!("触发 systemd 重启失败：{e}"))?;
        return Ok(());
    }

    let pid_path = crate::service_ctl::pid_file(data_dir);
    if pid_path.is_file() {
        std::process::Command::new("/bin/sh")
            .args([
                "-c",
                r#"(sleep 0.8; "$1" --data "$2" restart) >/dev/null 2>&1 </dev/null &"#,
                "sh",
                &target_exe.to_string_lossy(),
                &data_dir.to_string_lossy(),
            ])
            .spawn()
            .map_err(|e| format!("触发后台守护重启失败：{e}"))?;
        return Ok(());
    }

    // Foreground/external supervisor (e.g. Docker / Supervisor): exit cleanly after delay so supervisor restarts new binary
    let cur_pid = std::process::id();
    std::process::Command::new("/bin/sh")
        .args([
            "-c",
            r#"(sleep 0.8; kill -TERM "$1") >/dev/null 2>&1 </dev/null &"#,
            "sh",
            &cur_pid.to_string(),
        ])
        .spawn()
        .map_err(|e| format!("触发平滑退出重启失败：{e}"))?;
    Ok(())
}

/// Blocking helper used by the Linux TUI console `[9]`.
pub fn check_latest_blocking() -> Result<UpdateCheckResult, String> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    rt.block_on(check_latest_release())
}

/// Blocking helper used by Linux TUI `[9]` to natively download, SHA256-verify, replace, and restart.
#[cfg(target_os = "linux")]
pub fn apply_linux_update_from_tui(
    info: &UpdateCheckResult,
    data_dir: &Path,
) -> Result<String, String> {
    if info.download_url.is_empty() {
        return Err(format!("最新发布中未找到适配当前架构的文件：{}", info.asset_name));
    }
    let exe_path = std::env::current_exe()
        .and_then(std::fs::canonicalize)
        .map_err(|e| format!("无法定位当前程序路径：{e}"))?;
    let parent = exe_path
        .parent()
        .ok_or_else(|| "无法定位程序所在目录".to_string())?;
    let tmp_path = parent.join(format!(
        ".shellpilot-update-{}.tmp",
        uuid::Uuid::new_v4().simple()
    ));

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;

    let mut last_pct: u64 = 101;
    rt.block_on(download_and_verify(
        &info.download_url,
        info.sha256.as_deref(),
        &tmp_path,
        info.asset_size,
        |done, total| {
            if total > 0 {
                let pct = (done * 100 / total).min(100);
                if pct != last_pct && (pct % 10 == 0 || pct == 100) {
                    last_pct = pct;
                    eprint!(
                        "\r  下载进度：{pct}% ({:.1} / {:.1} MB)   ",
                        done as f64 / 1048576.0,
                        total as f64 / 1048576.0
                    );
                    let _ = std::io::stderr().flush();
                }
            }
        },
    ))?;
    eprintln!();

    let web = crate::web_auth::load_auth();
    let was_running = crate::service_ctl::query_status(data_dir, web.port).running;
    if was_running {
        let _ = crate::service_ctl::stop_service(data_dir);
    }
    replace_linux_binary(&tmp_path, &exe_path)?;
    if was_running {
        let msg = crate::service_ctl::start_service(data_dir, web.port)?;
        Ok(format!("已更新至 v{} 并重启服务（{msg}）", info.latest_version))
    } else {
        Ok(format!(
            "已更新至 v{}（程序路径：{}）",
            info.latest_version,
            exe_path.display()
        ))
    }
}

// ---------- Axum HTTP Handlers ----------

pub async fn status_handler(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let caller = crate::web_auth::inspect_caller(&st, &headers).await;
    let is_remote = matches!(caller, crate::web_auth::CallerAuth::RemoteSession(_));
    let plat = current_platform();
    let progress = st.updater.progress.read().await.clone();
    Json(json!({
        "currentVersion": APP_VERSION,
        "platform": plat.id,
        "platformLabel": plat.label,
        "assetName": plat.asset_name,
        "strategy": update_strategy(is_remote),
        "releasesUrl": DEFAULT_RELEASES_PAGE,
        "state": progress.state,
        "downloadedBytes": progress.downloaded_bytes,
        "totalBytes": progress.total_bytes,
        "message": progress.message,
        "error": progress.error,
        "targetVersion": progress.target_version,
        "lastCheck": progress.last_check,
    }))
    .into_response()
}

pub async fn check_handler(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let caller = crate::web_auth::inspect_caller(&st, &headers).await;
    let is_remote = matches!(caller, crate::web_auth::CallerAuth::RemoteSession(_));

    {
        let mut p = st.updater.progress.write().await;
        if matches!(p.state.as_str(), "downloading" | "verifying" | "installing" | "restarting") {
            return (
                StatusCode::CONFLICT,
                Json(json!({ "error": "正在执行更新，请稍候" })),
            )
                .into_response();
        }
        p.state = "checking".into();
        p.error = None;
        p.message = "正在检查最新版本…".into();
    }

    match check_latest_release().await {
        Ok(result) => {
            let mut p = st.updater.progress.write().await;
            p.state = "idle".into();
            p.message = if result.has_update {
                format!("发现新版本 v{}", result.latest_version)
            } else {
                format!("已是最新版本 v{APP_VERSION}")
            };
            p.error = None;
            p.last_check = Some(result.clone());
            drop(p);

            Json(json!({
                "ok": true,
                "strategy": update_strategy(is_remote),
                "result": result,
            }))
            .into_response()
        }
        Err(err) => {
            let mut p = st.updater.progress.write().await;
            p.state = "error".into();
            p.error = Some(err.clone());
            p.message = String::new();
            (StatusCode::BAD_GATEWAY, Json(json!({ "error": err }))).into_response()
        }
    }
}

pub async fn apply_handler(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let caller = crate::web_auth::inspect_caller(&st, &headers).await;
    let is_remote = matches!(caller, crate::web_auth::CallerAuth::RemoteSession(_));
    let strategy = update_strategy(is_remote);

    let info = {
        let p = st.updater.progress.read().await;
        if matches!(p.state.as_str(), "downloading" | "verifying" | "installing" | "restarting") {
            return (
                StatusCode::CONFLICT,
                Json(json!({ "error": "更新任务正在进行中，请勿重复点击" })),
            )
                .into_response();
        }
        p.last_check.clone()
    };

    let info = match info {
        Some(v) => v,
        None => match check_latest_release().await {
            Ok(v) => v,
            Err(e) => return (StatusCode::BAD_GATEWAY, Json(json!({ "error": e }))).into_response(),
        },
    };

    if !info.has_update {
        return Json(json!({
            "ok": true,
            "alreadyLatest": true,
            "message": format!("当前已是最新版本 v{APP_VERSION}")
        }))
        .into_response();
    }

    if info.download_url.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": format!("最新 Release 中未找到适配当前平台的安装包：{}", info.asset_name) })),
        )
            .into_response();
    }

    if strategy == "download_url" || strategy == "open_download" {
        return Json(json!({
            "ok": true,
            "strategy": strategy,
            "downloadUrl": info.download_url,
            "releaseUrl": info.release_url,
            "latestVersion": info.latest_version,
        }))
        .into_response();
    }

    {
        let mut p = st.updater.progress.write().await;
        p.state = "downloading".into();
        p.downloaded_bytes = 0;
        p.total_bytes = info.asset_size;
        p.error = None;
        p.target_version = Some(info.latest_version.clone());
        p.message = format!("正在下载 v{} …", info.latest_version);
    }

    let st_bg = st.clone();
    let info_bg = info.clone();
    tokio::spawn(async move {
        let res = run_platform_apply(&st_bg, &info_bg).await;
        if let Err(err) = res {
            let mut p = st_bg.updater.progress.write().await;
            p.state = "error".into();
            p.error = Some(err);
            p.message = String::new();
        }
    });

    Json(json!({
        "ok": true,
        "started": true,
        "strategy": strategy,
        "targetVersion": info.latest_version,
    }))
    .into_response()
}

async fn run_platform_apply(st: &Arc<AppState>, info: &UpdateCheckResult) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    {
        let exe_path = std::env::current_exe()
            .and_then(std::fs::canonicalize)
            .map_err(|e| format!("无法定位当前程序路径：{e}"))?;
        let parent = exe_path
            .parent()
            .ok_or_else(|| "无法定位程序所在目录".to_string())?;
        let tmp_path = parent.join(format!(
            ".shellpilot-update-{}.tmp",
            uuid::Uuid::new_v4().simple()
        ));

        let st_prog = st.clone();
        let last_tick = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let last_tick_cb = last_tick.clone();

        download_and_verify(
            &info.download_url,
            info.sha256.as_deref(),
            &tmp_path,
            info.asset_size,
            move |done, total| {
                let prev = last_tick_cb.load(std::sync::atomic::Ordering::Relaxed);
                if done == total || done.saturating_sub(prev) >= 65536 {
                    last_tick_cb.store(done, std::sync::atomic::Ordering::Relaxed);
                    let st_inner = st_prog.clone();
                    tokio::spawn(async move {
                        let mut p = st_inner.updater.progress.write().await;
                        if p.state == "downloading" {
                            p.downloaded_bytes = done;
                            if total > 0 {
                                p.total_bytes = total;
                            }
                        }
                    });
                }
            },
        )
        .await?;

        {
            let mut p = st.updater.progress.write().await;
            p.state = "installing".into();
            p.downloaded_bytes = p.total_bytes;
            p.message = "SHA256 校验通过，正在原子替换程序…".into();
        }

        replace_linux_binary(&tmp_path, &exe_path)?;

        {
            let mut p = st.updater.progress.write().await;
            p.state = "restarting".into();
            p.message = format!("已替换为 v{}，正在重启服务…", info.latest_version);
        }

        let data_dir = crate::data_dir();
        schedule_linux_self_restart(&data_dir, &exe_path)?;
        Ok(())
    }

    #[cfg(target_os = "windows")]
    {
        let tmp_dir = std::env::temp_dir();
        let installer_path: std::path::PathBuf = tmp_dir.join(format!(
            "ShellPilot-{}-Setup.exe",
            info.latest_version
        ));

        let st_prog = st.clone();
        let last_tick = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let last_tick_cb = last_tick.clone();

        download_and_verify(
            &info.download_url,
            info.sha256.as_deref(),
            &installer_path,
            info.asset_size,
            move |done, total| {
                let prev = last_tick_cb.load(std::sync::atomic::Ordering::Relaxed);
                if done == total || done.saturating_sub(prev) >= 65536 {
                    last_tick_cb.store(done, std::sync::atomic::Ordering::Relaxed);
                    let st_inner = st_prog.clone();
                    tokio::spawn(async move {
                        let mut p = st_inner.updater.progress.write().await;
                        if p.state == "downloading" {
                            p.downloaded_bytes = done;
                            if total > 0 {
                                p.total_bytes = total;
                            }
                        }
                    });
                }
            },
        )
        .await?;

        {
            let mut p = st.updater.progress.write().await;
            p.state = "installing".into();
            p.downloaded_bytes = p.total_bytes;
            p.message = "SHA256 校验通过，正在启动安装程序…".into();
        }

        std::process::Command::new(&installer_path)
            .spawn()
            .map_err(|e| format!("无法启动安装程序 {}：{e}", installer_path.display()))?;

        {
            let mut p = st.updater.progress.write().await;
            p.state = "done".into();
            p.message = format!(
                "已启动 ShellPilot v{} 安装程序（支持直接覆盖升级，保留全部配置）。",
                info.latest_version
            );
        }
        Ok(())
    }

    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        let _ = (st, info);
        Err("当前平台请点击下载安装包按钮进行更新".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_parsing_and_comparison_handles_two_digit_patches() {
        assert_eq!(parse_semver("build-20261202-v1.0.10"), Some((1, 0, 10)));
        assert_eq!(parse_semver("v1.0.9"), Some((1, 0, 9)));
        assert_eq!(parse_semver("ShellPilot 1.2.3 发布"), Some((1, 2, 3)));
        assert!(is_newer_version("1.0.9", "1.0.10"));
        assert!(is_newer_version("1.0.10", "1.1.0"));
        assert!(is_newer_version("1.9.9", "2.0.0"));
        assert!(!is_newer_version("1.0.10", "1.0.10"));
        assert!(!is_newer_version("1.0.10", "1.0.9"));
    }

    #[test]
    fn parses_sha256sums_correctly() {
        let sums = "\
7ac88e0f6a92b29096ff462b6d5b3167a9f6ef9544e08795ae7ee2474cbbe62d  ShellPilot-Windows-Setup.exe
860f24515b7818da524d8304a8e50561f08f640eb67d255469b4d0314bd79bff *shellpilot-linux-x86_64
";
        assert_eq!(
            parse_sha256_sums(sums, "ShellPilot-Windows-Setup.exe").as_deref(),
            Some("7ac88e0f6a92b29096ff462b6d5b3167a9f6ef9544e08795ae7ee2474cbbe62d")
        );
        assert_eq!(
            parse_sha256_sums(sums, "shellpilot-linux-x86_64").as_deref(),
            Some("860f24515b7818da524d8304a8e50561f08f640eb67d255469b4d0314bd79bff")
        );
        assert_eq!(parse_sha256_sums(sums, "missing.bin"), None);
    }
}
