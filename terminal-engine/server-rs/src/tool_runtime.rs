use crate::{operations as op, AppState};
use futures_util::{stream, StreamExt};
use serde_json::{json, Value};
use std::sync::Arc;

#[derive(Clone)]
pub struct ToolContext {
    pub st: Arc<AppState>,
    pub scope: Vec<String>,
    pub mode: String,
    pub source: String,
}

impl ToolContext {
    pub async fn host(&self, query: &str) -> Result<Value, String> {
        op::resolve_host(&self.st.hosts.read().await, &self.scope, query)
    }

    fn check_command_policy(&self, host: &Value, command: &str) -> Result<crate::safety::Check, String> {
        let check = crate::safety::safety_check(command);
        let reason = if check.mode == "block" && self.mode != "full" {
            Some(format!("命令被本地策略拦截：{}", check.reason))
        } else if self.mode == "readonly" && check.mode != "auto" {
            Some("只读模式禁止修改操作".into())
        } else { None };
        if let Some(reason) = reason {
            crate::append_audit(json!({"ts":crate::now_ms(),"source":self.source,"hostId":host["id"],
                "host":host["name"],"command":command,"action":"blocked","reason":reason}));
            return Err(reason);
        }
        Ok(check)
    }

    async fn authorize(&self, host: &Value, command: &str, preview: Option<Value>) -> Result<Value, String> {
        let check = self.check_command_policy(host, command)?;
        let hid = host["id"].as_str().unwrap_or("");
        let name = host["name"].as_str().unwrap_or(hid);
        let audit = |action: &str, reason: &str| crate::append_audit(json!({
            "ts": crate::now_ms(), "source": self.source, "hostId": hid, "host": name,
            "command": command, "action": action, "reason": reason }));
        let key = format!("{hid}\n{command}");
        let remembered = self.st.agent.lock().await.allowed.contains(&key);
        if check.mode == "auto" || remembered || self.mode == "auto" || self.mode == "full" {
            audit("allowed", &self.mode);
            return Ok(json!({"decision":"allow","by":"policy"}));
        }
        if self.mode == "ai" && preview.is_none() {
            let st = self.st.clone();
            let id = hid.to_string();
            let exec_on: Arc<dyn Fn(String, u64) -> crate::judge::ExecFuture + Send + Sync> = Arc::new(move |command, timeout| {
                let st = st.clone(); let id = id.clone();
                Box::pin(async move { crate::pool::exec_on_host(&st, &id, &command, timeout).await })
            });
            self.st.broadcast_all(&json!({"type":"chat-ai-judging","command":command,"host":name}));
            let verdict = crate::judge::ai_judge(crate::judge::JudgeInput {
                cmd: command.into(), host_id: hid.into(), host_name: name.into(),
                os_info: crate::sessions::os_of_host(&self.st, hid).await,
                metrics: crate::agent::metrics_summary(self.st.probes.last(hid).await.as_ref()),
                agent_messages: self.st.agent.lock().await.messages.clone(), exec_on,
            }).await.ok().flatten();
            if let Some((decision, reason)) = verdict {
                audit(if decision == "allow" { "ai-allowed" } else { "ai-denied" }, &reason);
                self.st.broadcast_all(&json!({"type":"chat-ai-verdict","command":command,"host":name,"decision":decision,"reason":reason}));
                if decision == "deny" { return Err(format!("AI 审批拒绝：{reason}")); }
                return Ok(json!({"decision":decision,"reason":reason,"by":"ai"}));
            }
        }
        audit("asked", "人工确认");
        let allowed = crate::approvals::request_approval_details(
            &|event| self.st.broadcast_all(event), command, name, hid, preview, &self.source,if self.source=="ai"{Some(self.st.clone())}else{None},
        ).await.unwrap_or(false);
        if !allowed { audit("denied", "拒绝或审批超时"); return Err("用户拒绝执行或审批已超时".into()); }
        if self.source=="ai"{crate::jobs::checkpoint_with(&self.st,1).await?;}
        Ok(json!({"decision":"allow","by":"user"}))
    }

    async fn exec_authorized(&self, host: &Value, args: &Value, approval: Value) -> Result<Value, String> {
        let hid = host["id"].as_str().unwrap_or("");
        let command = op::text_arg(args, "command")?;
        let timeout = args.get("timeout").and_then(Value::as_u64).unwrap_or(60).clamp(1, 600);
        let limit = args.get("maxOutput").and_then(Value::as_u64).unwrap_or(16*1024) as usize;
        let mut result = serde_json::to_value(crate::pool::exec_result(&self.st, hid, command, timeout * 1000, limit).await?).map_err(|e|e.to_string())?;
        result["approval"] = approval;
        result["hostId"] = host["id"].clone();
        result["host"] = host["name"].clone();
        crate::append_audit(json!({"ts":crate::now_ms(),"source":self.source,"hostId":hid,"host":host["name"],
            "tool":"vps_exec","action":"exec","exitCode":result["exitCode"],"durationMs":result["durationMs"],"command":command}));
        Ok(result)
    }

    pub async fn call(&self, name: &str, args: &Value) -> Result<Value, String> {
        if name.starts_with("workspace_"){
            if self.source!="ai"{return Err("工作区目前只供本机应用协作，未授权给外部MCP".into());}
            if ["workspace_upload_to_server","workspace_download_from_server"].contains(&name){
                let host=self.host(op::text_arg(args,"host")?).await?;
                if name=="workspace_upload_to_server"{let command=format!("从本机工作区上传文件到 {}",op::text_arg(args,"remotePath")?);self.authorize(&host,&command,None).await?;}
                return crate::workspace::transfer::transfer(&self.st,name,host["id"].as_str().unwrap_or(""),args).await;
            }
            return crate::workspace::call(&self.st,name,args).await;
        }
        match name {
            "vps_list" => {
                let hosts = self.st.hosts.read().await;
                return Ok(json!(hosts.iter().filter(|h| self.scope.iter().any(|id| h["id"].as_str() == Some(id))).map(|h| {
                    let mut out = json!({});
                    for key in ["id","name","host","port","username","group","tags"] {
                        if let Some(value) = h.get(key) { out[key] = value.clone(); }
                    }
                    out
                }).collect::<Vec<_>>()));
            }
            "vps_exec_batch" => {
                let commands = args.get("commands").and_then(Value::as_array).ok_or("缺少 commands 数组")?;
                if commands.is_empty() || commands.len() > 16 { return Err("批量命令数量应为 1–16".into()); }
                // Use the single-command policy. Validate every target and policy
                // first, then authorize the whole batch before executing its commands.
                let mut validated = Vec::with_capacity(commands.len());
                for args in commands {
                    let command = op::text_arg(args, "command")?;
                    let host = self.host(op::text_arg(args, "host")?).await?;
                    self.check_command_policy(&host, command)?;
                    validated.push((host, args.clone()));
                }
                let mut authorized = Vec::with_capacity(validated.len());
                for (host, args) in validated {
                    let approval = self.authorize(&host, op::text_arg(&args, "command")?, None).await?;
                    authorized.push((host, args, approval));
                }
                let mut results = stream::iter(authorized.into_iter().enumerate().map(|(index, (host, args, approval))| async move {
                    let result = self.exec_authorized(&host, &args, approval).await;
                    (index, match result {
                        Ok(mut value) => { value["command"] = args["command"].clone(); value },
                        Err(error) => json!({"hostId":host["id"],"host":host["name"],"command":args["command"],"error":error})
                    })
                })).buffer_unordered(4).collect::<Vec<_>>().await;
                results.sort_by_key(|(i, _)| *i);
                return Ok(json!({"results":results.into_iter().map(|(_,v)|v).collect::<Vec<_>>()}));
            }
            "vps_metrics_batch" => {
                let queries: Vec<String> = match args.get("hosts") {
                    Some(value) => value.as_array().ok_or("hosts 应为数组")?.iter().map(|v| v.as_str().map(String::from).ok_or("hosts 必须包含字符串")).collect::<Result<_,_>>()?,
                    None => self.scope.clone(),
                };
                if queries.is_empty() || queries.len() > 16 { return Err("批量指标查询应选择 1–16 台机器".into()); }
                for query in &queries { self.host(query).await?; }
                let values = stream::iter(queries.into_iter().map(|host| async move {
                    match Box::pin(self.call("vps_metrics", &json!({"host":host}))).await {
                        Ok(value) => value, Err(error) => json!({"host":host,"error":error}),
                    }
                })).buffer_unordered(4).collect::<Vec<_>>().await;
                return Ok(json!({"results":values}));
            }
            "vps_add_host" => {
                return self.add_host(args).await;
            }
            _ => {}
        }
        let host = self.host(args.get("host").and_then(Value::as_str).unwrap_or("")).await?;
        let hid = host["id"].as_str().unwrap_or("");
        let mut value = match name {
            "vps_exec" | "exec_command" => {
                let command = op::text_arg(args, "command")?;
                let approval = self.authorize(&host, command, None).await?;
                return self.exec_authorized(&host, args, approval).await;
            }
            "vps_read_file" => op::read_file(&self.st, hid, args).await?,
            "vps_write_file" => {
                if args.get("preview").and_then(Value::as_bool).unwrap_or(true) {
                    op::file_preview(&self.st, hid, args).await?
                } else {
                    if self.mode == "readonly" { return Err("只读模式禁止写入文件".into()); }
                    let preview = op::file_preview(&self.st, hid, args).await?;
                    let expected = op::text_arg(args, "expectedHash")?;
                    if preview["expectedHash"].as_str() != Some(expected) { return Err("文件已变化，请重新预览".into()); }
                    let command = format!("写入文件 {}（SHA256 {}）", op::text_arg(args, "path")?, preview["newHash"].as_str().unwrap_or(""));
                    let approval = self.authorize(&host, &command, Some(preview)).await?;
                    let mut result = op::write_file(&self.st, hid, args).await?;
                    result["approval"] = approval;
                    result
                }
            }
            "vps_diagnose" | "vps_logs" => {
                let command = if name == "vps_logs" { op::logs_command(args)? } else { op::diagnose_command(args)? };
                serde_json::to_value(crate::pool::exec_result(&self.st, hid, &command, 30000, 24*1024).await?).map_err(|e|e.to_string())?
            }
            "vps_metrics" | "get_metrics" => {
                let cached = self.st.probes.last(hid).await;
                if let Some(cached) = cached {
                    if cached.get("t").and_then(Value::as_i64).map(|ts| crate::now_ms() - ts < 10000).unwrap_or(false) { return Ok(json!({"hostId":hid,"metrics":cached,"cached":true})); }
                }
                let command=format!("{}; printf '\\n===SECOND_SAMPLE===\\n'; sleep 0.25; {}",crate::metrics::COLLECT,crate::metrics::COLLECT);
                let output = crate::pool::exec_result(&self.st, hid, &command, 15000, op::OUTPUT_LIMIT).await?;
                if output.exit_code != 0 || !output.stdout.contains("===SECOND_SAMPLE===") {
                    let output=crate::pool::exec_result(&self.st,hid,&crate::metrics::powershell_command(crate::metrics::WINDOWS_SCRIPT),15000,op::OUTPUT_LIMIT).await?;
                    if output.exit_code!=0 {return Err(output.stderr);}
                    let sample=crate::metrics::parse_windows_sample(&output.stdout,None).ok_or("Windows 指标解析失败")?;
                    let mut metrics=sample.to_json();metrics["platform"]=json!("windows");
                    if let Ok(value)=serde_json::from_str::<Value>(&output.stdout) {metrics["os"]=value["os"].clone();}
                    return Ok(json!({"hostId":hid,"host":host["name"],"metrics":metrics,"cached":false}));
                }
                let (first,second)=output.stdout.split_once("===SECOND_SAMPLE===").ok_or("指标采样不完整")?;
                let sample=crate::metrics::parse_sample(first,None).ok_or("指标解析失败")?;
                let previous=crate::metrics::PrevSample { t:sample.t-250,cpu:sample.cpu,cpu_total:sample.cpu_total,cpu_idle:sample.cpu_idle,rx_sum:sample.rx_sum,tx_sum:sample.tx_sum };
                let sample = crate::metrics::parse_sample(second, Some(&previous)).ok_or("指标解析失败")?;
                json!({"metrics":sample.to_json(),"cached":false})
            }
            _ => return Err(format!("未知工具 {name}")),
        };
        value["hostId"] = json!(hid);
        value["host"] = host["name"].clone();
        crate::append_audit(json!({"ts":crate::now_ms(),"source":self.source,"hostId":hid,"host":host["name"],
            "tool":name,"action":"exec","exitCode":value["exitCode"],"durationMs":value["durationMs"],
            "path":args["path"],"command":args["command"]}));
        Ok(value)
    }

    async fn add_host(&self, args: &Value) -> Result<Value, String> {
        if self.mode == "readonly" {
            return Err("只读模式禁止添加主机".into());
        }
        let name = op::text_arg(args, "name")?.trim().to_string();
        let host = op::text_arg(args, "host")?.trim().to_string();
        if name.len() > 64 || name.contains(['\r', '\n', '\0']) {
            return Err("主机名称格式无效".into());
        }
        if host.len() > 255 || host.chars().any(|c| c.is_whitespace() || c == '\0') {
            return Err("主机地址格式无效".into());
        }
        let username = args
            .get("username")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("root")
            .to_string();
        if username.len() > 64 || username.chars().any(|c| c.is_whitespace() || c == '\0') {
            return Err("SSH 用户名格式无效".into());
        }
        let port = match args.get("port").and_then(Value::as_u64) {
            Some(p) if (1..=65535).contains(&p) => p,
            Some(_) => return Err("端口必须在 1–65535 之间".into()),
            None => 22,
        };
        let key_path = args
            .get("keyPath")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("")
            .to_string();
        let key_content = args
            .get("keyContent")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let password = args
            .get("password")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let passphrase = args
            .get("passphrase")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();

        let auth_type = match args.get("authType").and_then(Value::as_str) {
            Some("key") => "key",
            Some("password") => "password",
            Some(_) => return Err("authType 仅支持 password 或 key".into()),
            None => {
                if !key_path.is_empty() || !key_content.trim().is_empty() {
                    "key"
                } else {
                    "password"
                }
            }
        };
        if auth_type == "password" && password.is_empty() {
            return Err("密码认证必须提供 password 参数".into());
        }
        if auth_type == "key" && key_path.is_empty() && key_content.trim().is_empty() {
            return Err("密钥认证必须提供 keyPath 或 keyContent".into());
        }

        let group = args
            .get("group")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("")
            .to_string();
        let jump_host_id = args
            .get("jumpHostId")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("")
            .to_string();

        // Check duplicate name and validate optional jumpHostId
        {
            let existing = self.st.hosts.read().await;
            if existing.iter().any(|h| {
                h.get("name")
                    .and_then(Value::as_str)
                    .map(|n| n.eq_ignore_ascii_case(&name))
                    .unwrap_or(false)
            }) {
                return Err(format!("已存在名为「{name}」的主机，请使用唯一名称"));
            }
            if !jump_host_id.is_empty()
                && !existing
                    .iter()
                    .any(|h| h.get("id").and_then(Value::as_str) == Some(jump_host_id.as_str()))
            {
                return Err(format!("跳板机 ID「{jump_host_id}」不存在"));
            }
        }

        // Require user approval when mode is ask / ai (auto & full allow immediately)
        if self.mode != "auto" && self.mode != "full" {
            let summary = format!("添加 SSH 主机「{name}」({username}@{host}:{port}, {auth_type})");
            let allowed = crate::approvals::request_approval_details(
                &|event| self.st.broadcast_all(event),
                &summary,
                &name,
                "",
                None,
                &self.source,
                if self.source == "ai" {
                    Some(self.st.clone())
                } else {
                    None
                },
            )
            .await
            .unwrap_or(false);
            if !allowed {
                crate::append_audit(json!({
                    "ts": crate::now_ms(), "source": self.source, "tool": "vps_add_host",
                    "host": name, "action": "denied", "reason": "拒绝或审批超时"
                }));
                return Err("用户拒绝添加主机或审批已超时".into());
            }
        }

        let id = crate::rand_id("h");
        let mut rec = json!({
            "id": id,
            "name": name,
            "host": host,
            "port": port,
            "username": username,
            "authType": auth_type,
            "group": group,
            "jumpHostId": jump_host_id
        });
        if let Some(obj) = rec.as_object_mut() {
            if auth_type == "password" {
                obj.insert("password".into(), json!(password));
            } else {
                if !key_path.is_empty() {
                    obj.insert("keyPath".into(), json!(key_path));
                }
                if !key_content.trim().is_empty() {
                    obj.insert("keyContent".into(), json!(key_content));
                }
                if !passphrase.is_empty() {
                    obj.insert("passphrase".into(), json!(passphrase));
                }
            }
        }

        let snapshot = {
            let mut hosts = self.st.hosts.write().await;
            // Re-check uniqueness under write lock
            if hosts.iter().any(|h| {
                h.get("name")
                    .and_then(Value::as_str)
                    .map(|n| n.eq_ignore_ascii_case(&name))
                    .unwrap_or(false)
            }) {
                return Err(format!("已存在名为「{name}」的主机，请使用唯一名称"));
            }
            hosts.push(rec);
            hosts.clone()
        };
        self.st.save_hosts().await;
        self.st.probes.sync(&self.st, &snapshot).await;

        crate::append_audit(json!({
            "ts": crate::now_ms(),
            "source": self.source,
            "tool": "vps_add_host",
            "hostId": id,
            "host": name,
            "action": "allowed",
            "command": format!("add host {username}@{host}:{port} ({auth_type})")
        }));

        Ok(json!({
            "ok": true,
            "id": id,
            "name": name,
            "host": host,
            "port": port,
            "username": username,
            "authType": auth_type,
            "group": group,
            "jumpHostId": jump_host_id
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn vps_add_host_validates_and_respects_readonly() {
        let tmp = std::env::temp_dir().join(format!("sp_add_host_test_{}", crate::rand_id("t")));
        crate::init_data_dir(tmp.clone());
        let st = crate::AppState::new();
        let ro_ctx = ToolContext {
            st: st.clone(),
            scope: vec![],
            mode: "readonly".into(),
            source: "mcp".into(),
        };
        assert!(ro_ctx
            .call(
                "vps_add_host",
                &json!({"name": "demo", "host": "1.2.3.4", "password": "secret"})
            )
            .await
            .is_err());

        let auto_ctx = ToolContext {
            st: st.clone(),
            scope: vec![],
            mode: "auto".into(),
            source: "mcp".into(),
        };
        // Missing password/key rejected
        assert!(auto_ctx
            .call("vps_add_host", &json!({"name": "demo", "host": "1.2.3.4"}))
            .await
            .is_err());
        // Valid key-auth host succeeds and never leaks secrets
        let res = auto_ctx
            .call(
                "vps_add_host",
                &json!({
                    "name": "test-box-1",
                    "host": "198.51.100.10",
                    "port": 2222,
                    "username": "ubuntu",
                    "keyPath": "/root/.ssh/id_ed25519",
                    "group": "lab"
                }),
            )
            .await
            .expect("vps_add_host should succeed");
        assert_eq!(res["ok"], true);
        assert_eq!(res["authType"], "key");
        assert_eq!(res["port"], 2222);
        assert!(res.get("password").is_none());
        assert!(res.get("keyContent").is_none());
        assert!(res.get("passphrase").is_none());

        // Duplicate name rejected
        assert!(auto_ctx
            .call(
                "vps_add_host",
                &json!({
                    "name": "TEST-BOX-1",
                    "host": "198.51.100.11",
                    "password": "secret"
                })
            )
            .await
            .is_err());
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
