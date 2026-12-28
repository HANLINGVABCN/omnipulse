package sshengine

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

type ToolContext struct {
	Engine *Engine
	Scope  []string
	Mode   string // "readonly" | "ask" | "ai" | "auto" | "full"
	Source string // "ai" | "mcp" | "cli:<name>"
	ChatID string // associated AI chat ID when Source == "ai"
}

func ToolSchemas() []map[string]any {
	hostProp := map[string]any{"type": "string", "description": "授权范围内的主机 ID 或唯一名称"}
	add := func(name, desc string, props map[string]any, req []string) map[string]any {
		return map[string]any{
			"name":        name,
			"description": desc,
			"inputSchema": map[string]any{
				"type":                 "object",
				"properties":           props,
				"required":             req,
				"additionalProperties": false,
			},
		}
	}
	return []map[string]any{
		add("vps_list", "列出已授权主机（含实时在线状态、Mesh IP、当前路由及 WSS/Mesh RTT 延迟，不包含凭据）；优先使用返回的 ID", map[string]any{}, []string{}),
		add("vps_exec", "执行命令，返回退出码、stdout、stderr和截断状态。修改操作受权限策略控制", map[string]any{
			"host":      hostProp,
			"command":   map[string]any{"type": "string"},
			"timeout":   map[string]any{"type": "integer", "minimum": 1, "maximum": 600},
			"maxOutput": map[string]any{"type": "integer", "minimum": 1024, "maximum": 65536},
		}, []string{"host", "command"}),
		add("vps_exec_batch", "并行执行独立命令，最多64条、8个并发；与单条执行共用当前权限和命令黑名单，无额外白名单。支持组合命令和修改操作，依赖前一步结果的操作应分开执行；结果保持输入顺序", map[string]any{
			"commands": map[string]any{
				"type": "array", "maxItems": 64, "minItems": 1,
				"items": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"host":      hostProp,
						"command":   map[string]any{"type": "string"},
						"timeout":   map[string]any{"type": "integer", "minimum": 1, "maximum": 600},
						"maxOutput": map[string]any{"type": "integer", "minimum": 1024, "maximum": 65536},
					},
					"required":             []string{"host", "command"},
					"additionalProperties": false,
				},
			},
		}, []string{"commands"}),
		add("vps_read_file", "分页读取文本文件，返回内容、偏移、截断标记及完整文件哈希；不要读取凭据", map[string]any{
			"host":   hostProp,
			"path":   map[string]any{"type": "string"},
			"offset": map[string]any{"type": "integer", "minimum": 0},
			"limit":  map[string]any{"type": "integer", "minimum": 1, "maximum": 65536},
		}, []string{"host", "path"}),
		add("vps_write_file", "先预览 before/after 和 expectedHash；确认后传 preview=false、expectedHash。自动备份、原子替换并校验", map[string]any{
			"host":         hostProp,
			"path":         map[string]any{"type": "string"},
			"content":      map[string]any{"type": "string", "maxLength": 65536},
			"preview":      map[string]any{"type": "boolean", "default": true},
			"expectedHash": map[string]any{"type": "string"},
		}, []string{"host", "path", "content"}),
		add("vps_metrics", "获取指定主机的实时性能指标", map[string]any{"host": hostProp}, []string{"host"}),
		add("vps_metrics_batch", "一次并行获取多台主机指标（最多64台）；省略 hosts 则查询本次授权范围全部主机", map[string]any{
			"hosts": map[string]any{"type": "array", "maxItems": 64, "items": map[string]any{"type": "string"}},
		}, []string{}),
		add("vps_diagnose", "一次收集完整诊断证据；CPU/内存/磁盘/网络/服务故障优先使用此工具，减少逐条执行命令", map[string]any{
			"host": hostProp,
			"area": map[string]any{"type": "string", "enum": []string{"overview", "cpu", "memory", "disk", "network", "service"}},
			"unit": map[string]any{"type": "string"},
		}, []string{"host"}),
		add("vps_logs", "按服务和时间窗口查询日志，最多500行", map[string]any{
			"host":  hostProp,
			"unit":  map[string]any{"type": "string"},
			"since": map[string]any{"type": "string"},
			"lines": map[string]any{"type": "integer", "minimum": 1, "maximum": 500},
		}, []string{"host", "unit"}),
		add("vps_add_host", "添加一台手动管理的外部 SSH 主机到 OmniPulse（不影响已接入的托管节点）。支持密码或私钥路径/内容认证；只读模式禁止。返回值不包含任何明文凭证", map[string]any{
			"name":       map[string]any{"type": "string", "description": "唯一的机器显示名称"},
			"host":       map[string]any{"type": "string", "description": "IP 地址或域名"},
			"port":       map[string]any{"type": "integer", "minimum": 1, "maximum": 65535, "default": 22},
			"username":   map[string]any{"type": "string", "default": "root"},
			"authType":   map[string]any{"type": "string", "enum": []string{"password", "key"}},
			"password":   map[string]any{"type": "string"},
			"keyPath":    map[string]any{"type": "string"},
			"keyContent": map[string]any{"type": "string"},
			"passphrase": map[string]any{"type": "string"},
			"group":      map[string]any{"type": "string"},
			"jumpHostId": map[string]any{"type": "string"},
		}, []string{"name", "host"}),
	}
}

func isKnownToolName(name string) bool {
	for _, s := range ToolSchemas() {
		if s["name"] == name {
			return true
		}
	}
	return false
}

func textArg(args map[string]any, key string) (string, error) {
	v, ok := args[key].(string)
	if !ok || strings.TrimSpace(v) == "" {
		return "", fmt.Errorf("缺少或无效的 %s 参数", key)
	}
	return v, nil
}

func intArg(args map[string]any, key string, def, minV, maxV int) int {
	v := def
	if raw, ok := args[key]; ok {
		switch n := raw.(type) {
		case float64:
			v = int(n)
		case int:
			v = n
		case int64:
			v = int(n)
		}
	}
	if v < minV {
		v = minV
	}
	if v > maxV {
		v = maxV
	}
	return v
}

func boolArg(args map[string]any, key string, def bool) bool {
	if raw, ok := args[key]; ok {
		if b, ok := raw.(bool); ok {
			return b
		}
	}
	return def
}

func normalizeScope(hosts []HostConfig, ids []string) []string {
	valid := make(map[string]bool, len(hosts))
	for _, h := range hosts {
		if h.ID != "" {
			valid[h.ID] = true
		}
	}
	seen := make(map[string]bool)
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id != "" && valid[id] && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}

func resolveHostInScope(hosts []HostConfig, scope []string, query string) (HostConfig, error) {
	allowed := make(map[string]bool, len(scope))
	for _, id := range scope {
		allowed[id] = true
	}
	var permitted []HostConfig
	for _, h := range hosts {
		if allowed[h.ID] {
			permitted = append(permitted, h)
		}
	}
	if len(permitted) == 0 {
		return HostConfig{}, errors.New("没有已授权的服务器，请先选择机器范围")
	}
	q := strings.TrimSpace(query)
	if q == "" {
		if len(permitted) == 1 {
			return permitted[0], nil
		}
		return HostConfig{}, errors.New("多台机器在授权范围内，请明确指定唯一主机 ID")
	}
	// Exact ID match always wins
	for _, h := range permitted {
		if h.ID == q {
			return h, nil
		}
	}
	var matches []HostConfig
	for _, h := range permitted {
		if strings.EqualFold(h.Name, q) || strings.EqualFold(h.Host, q) {
			matches = append(matches, h)
		}
	}
	switch len(matches) {
	case 1:
		return matches[0], nil
	case 0:
		return HostConfig{}, fmt.Errorf("目标「%s」不存在或不在授权范围，请使用主机 ID", q)
	default:
		return HostConfig{}, fmt.Errorf("目标「%s」匹配多台机器，请使用唯一主机 ID", q)
	}
}

func validUnitName(unit string) error {
	if unit == "" || strings.HasPrefix(unit, "-") {
		return errors.New("无效的服务名称")
	}
	for i := 0; i < len(unit); i++ {
		c := unit[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || strings.ContainsRune("._@:-", rune(c))
		if !ok {
			return errors.New("无效的服务名称")
		}
	}
	return nil
}

func buildDiagnoseCommand(args map[string]any) (string, error) {
	area := "overview"
	if s, ok := args["area"].(string); ok && strings.TrimSpace(s) != "" {
		area = strings.TrimSpace(s)
	}
	switch area {
	case "overview":
		return `printf '\n=== SYSTEM ===\n'; uname -a; uptime; printf '\n=== MEMORY ===\n'; free -m; printf '\n=== DISK ===\n'; df -h; printf '\n=== FAILED SERVICES ===\n'; systemctl --failed --no-pager 2>/dev/null; printf '\n=== TOP PROCESSES ===\n'; ps -eo pid,ppid,user,%cpu,%mem,stat,comm --sort=-%cpu | head -21`, nil
	case "cpu":
		return `uptime; getconf _NPROCESSORS_ONLN; ps -eo pid,ppid,user,%cpu,%mem,stat,comm --sort=-%cpu | head -31; vmstat 1 3`, nil
	case "memory":
		return `free -m; cat /proc/meminfo; ps -eo pid,user,rss,%mem,comm --sort=-rss | head -31; vmstat 1 3`, nil
	case "disk":
		return `df -h; df -i; lsblk; cat /proc/diskstats`, nil
	case "network":
		return `ip -brief address; ip route show; ss -s; ss -tuln; cat /proc/net/dev`, nil
	case "service":
		unit, err := textArg(args, "unit")
		if err != nil {
			return "", err
		}
		if err := validUnitName(unit); err != nil {
			return "", err
		}
		qu := shq(unit)
		return fmt.Sprintf("systemctl status --no-pager -- %s; journalctl --no-pager -n 60 -u %s", qu, qu), nil
	default:
		return "", errors.New("area 应为 overview、cpu、memory、disk、network 或 service")
	}
}

func buildLogsCommand(args map[string]any) (string, error) {
	unit, err := textArg(args, "unit")
	if err != nil {
		return "", err
	}
	if err := validUnitName(unit); err != nil {
		return "", err
	}
	lines := intArg(args, "lines", 100, 1, 500)
	since := "1 hour ago"
	if s, ok := args["since"].(string); ok && strings.TrimSpace(s) != "" {
		since = strings.TrimSpace(s)
	}
	if len(since) > 80 || strings.ContainsAny(since, "\x00\r\n") {
		return "", errors.New("无效的 since 参数")
	}
	return fmt.Sprintf("journalctl --no-pager -n %d -u %s --since %s", lines, shq(unit), shq(since)), nil
}

func (tc *ToolContext) checkPolicy(host HostConfig, command string) (SafetyCheckResult, error) {
	chk := CheckCommandSafety(command)
	var reason string
	if chk.Mode == "block" && tc.Mode != "full" {
		reason = "命令被本地策略拦截：" + chk.Reason
	} else if tc.Mode == "readonly" && chk.Mode != "auto" {
		reason = "只读模式禁止修改操作"
	}
	if reason != "" {
		tc.Engine.store.appendAudit(map[string]any{
			"source": tc.Source, "hostId": host.ID, "host": host.Name,
			"command": command, "action": "blocked", "reason": reason,
		})
		return chk, errors.New(reason)
	}
	return chk, nil
}

func (tc *ToolContext) authorize(ctx context.Context, host HostConfig, command string, preview map[string]any) (map[string]any, error) {
	chk, err := tc.checkPolicy(host, command)
	if err != nil {
		return nil, err
	}
	audit := func(action, reason string) {
		tc.Engine.store.appendAudit(map[string]any{
			"source": tc.Source, "hostId": host.ID, "host": host.Name,
			"command": command, "action": action, "reason": reason,
		})
	}
	rememberKey := host.ID + "\n" + command
	remembered := tc.Engine.isCommandRemembered(rememberKey)
	if chk.Mode == "auto" || remembered || tc.Mode == "auto" || tc.Mode == "full" {
		audit("allowed", tc.Mode)
		return map[string]any{"decision": "allow", "by": "policy"}, nil
	}
	if tc.Mode == "ai" && preview == nil {
		tc.Engine.BroadcastAll(map[string]any{"type": "chat-ai-judging", "chatId": tc.ChatID, "command": command, "host": host.Name})
		decision, reason, ok := tc.Engine.runAIJudge(ctx, host, command)
		if ok {
			act := "ai-denied"
			if decision == "allow" {
				act = "ai-allowed"
			}
			audit(act, reason)
			tc.Engine.BroadcastAll(map[string]any{
				"type": "chat-ai-verdict", "chatId": tc.ChatID, "command": command, "host": host.Name,
				"decision": decision, "reason": reason,
			})
			if decision == "deny" {
				return nil, fmt.Errorf("AI 审批拒绝：%s", reason)
			}
			return map[string]any{"decision": decision, "reason": reason, "by": "ai"}, nil
		}
	}
	audit("asked", "人工确认")
	allowed := tc.Engine.requestApproval(ctx, host, command, preview, tc.Source, tc.ChatID)
	if !allowed {
		audit("denied", "拒绝或审批超时")
		return nil, errors.New("用户拒绝执行或审批已超时")
	}
	return map[string]any{"decision": "allow", "by": "user"}, nil
}

func (tc *ToolContext) Call(ctx context.Context, name string, args map[string]any) (map[string]any, error) {
	if args == nil {
		args = map[string]any{}
	}
	if strings.HasPrefix(name, "workspace_") {
		if tc.Source != "ai" {
			return nil, errors.New("工作区仅限内置 AI 助手使用，未对外部 MCP 开放")
		}
		return tc.Engine.callWorkspaceTool(ctx, tc, name, args)
	}
	switch name {
	case "vps_list":
		hosts := tc.Engine.ListHosts()
		probeSnap := tc.Engine.probes.Snapshot()
		probeByID := make(map[string]map[string]any, len(probeSnap))
		for _, ps := range probeSnap {
			if hid := stringVal(ps["hostId"]); hid != "" {
				probeByID[hid] = ps
			}
		}
		allowed := make(map[string]bool, len(tc.Scope))
		for _, id := range tc.Scope {
			allowed[id] = true
		}
		list := make([]map[string]any, 0)
		for _, h := range hosts {
			if !allowed[h.ID] {
				continue
			}
			access := "direct-ssh"
			if h.Managed {
				access = "omnipulse-agent"
			}
			item := map[string]any{
				"id":       h.ID,
				"name":     h.Name,
				"host":     h.Host,
				"port":     h.Port,
				"username": h.Username,
				"group":    h.Group,
				"access":   access,
			}
			if len(h.Tags) > 0 {
				item["tags"] = h.Tags
			}
			online := h.Online != nil && *h.Online
			if ps := probeByID[h.ID]; ps != nil && stringVal(ps["state"]) == "online" {
				online = true
			}
			item["online"] = online
			if h.IsSelf {
				item["isSelf"] = true
			}
			if h.PublicIPv6 != "" && h.PublicIPv6 != h.Host {
				item["publicIpv6"] = h.PublicIPv6
			}
			if h.MeshIP != "" {
				item["meshIp"] = h.MeshIP
			}
			if h.ActiveRoute != "" {
				item["activeRoute"] = h.ActiveRoute
			}
			if h.WSSRTTMs > 0 {
				item["wssRttMs"] = h.WSSRTTMs
			}
			if h.MeshRTTMs > 0 {
				item["meshRttMs"] = h.MeshRTTMs
			}
			if h.MeshConnType != "" {
				item["meshConnType"] = h.MeshConnType
			}
			if last := tc.Engine.probes.Last(h.ID); last != nil {
				if last.OS != "" {
					item["os"] = last.OS
				}
				if last.Platform != "" {
					item["platform"] = last.Platform
				}
			}
			list = append(list, item)
		}
		return map[string]any{"hosts": list, "_rawArray": list}, nil

	case "vps_exec_batch":
		rawCmds, ok := args["commands"].([]any)
		if !ok || len(rawCmds) == 0 || len(rawCmds) > 64 {
			return nil, errors.New("批量命令数量应为 1–64")
		}
		type itemSpec struct {
			host     HostConfig
			args     map[string]any
			approval map[string]any
		}
		hosts := tc.Engine.ListHosts()
		validated := make([]itemSpec, 0, len(rawCmds))
		for _, raw := range rawCmds {
			m, ok := raw.(map[string]any)
			if !ok {
				return nil, errors.New("commands 每项必须为对象")
			}
			cmd, err := textArg(m, "command")
			if err != nil {
				return nil, err
			}
			hq, err := textArg(m, "host")
			if err != nil {
				return nil, err
			}
			h, err := resolveHostInScope(hosts, tc.Scope, hq)
			if err != nil {
				return nil, err
			}
			if _, err := tc.checkPolicy(h, cmd); err != nil {
				return nil, err
			}
			validated = append(validated, itemSpec{host: h, args: m})
		}
		for i := range validated {
			cmd, _ := textArg(validated[i].args, "command")
			appr, err := tc.authorize(ctx, validated[i].host, cmd, nil)
			if err != nil {
				return nil, err
			}
			validated[i].approval = appr
		}
		results := make([]map[string]any, len(validated))
		sem := make(chan struct{}, 8)
		var wg sync.WaitGroup
		for i, spec := range validated {
			wg.Add(1)
			go func(idx int, s itemSpec) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				res, err := tc.execAuthorized(ctx, s.host, s.args, s.approval)
				if err != nil {
					results[idx] = map[string]any{
						"hostId": s.host.ID, "host": s.host.Name,
						"command": s.args["command"], "error": err.Error(),
					}
					return
				}
				res["command"] = s.args["command"]
				results[idx] = res
			}(i, spec)
		}
		wg.Wait()
		return map[string]any{"results": results}, nil

	case "vps_metrics_batch":
		var queries []string
		if rawHosts, ok := args["hosts"]; ok && rawHosts != nil {
			arr, ok := rawHosts.([]any)
			if !ok {
				return nil, errors.New("hosts 应为数组")
			}
			for _, v := range arr {
				s, ok := v.(string)
				if !ok {
					return nil, errors.New("hosts 必须包含字符串")
				}
				queries = append(queries, s)
			}
		} else {
			queries = append([]string(nil), tc.Scope...)
		}
		if len(queries) == 0 || len(queries) > 64 {
			return nil, errors.New("批量指标查询应选择 1–64 台机器")
		}
		hosts := tc.Engine.ListHosts()
		for _, q := range queries {
			if _, err := resolveHostInScope(hosts, tc.Scope, q); err != nil {
				return nil, err
			}
		}
		results := make([]map[string]any, len(queries))
		sem := make(chan struct{}, 8)
		var wg sync.WaitGroup
		for i, q := range queries {
			wg.Add(1)
			go func(idx int, hq string) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				res, err := tc.Call(ctx, "vps_metrics", map[string]any{"host": hq})
				if err != nil {
					results[idx] = map[string]any{"host": hq, "error": err.Error()}
					return
				}
				results[idx] = res
			}(i, q)
		}
		wg.Wait()
		return map[string]any{"results": results}, nil

	case "vps_add_host":
		return tc.addHost(args)
	}

	hq, _ := args["host"].(string)
	host, err := resolveHostInScope(tc.Engine.ListHosts(), tc.Scope, hq)
	if err != nil {
		return nil, err
	}

	var out map[string]any
	switch name {
	case "vps_exec", "exec_command":
		cmd, err := textArg(args, "command")
		if err != nil {
			return nil, err
		}
		appr, err := tc.authorize(ctx, host, cmd, nil)
		if err != nil {
			return nil, err
		}
		return tc.execAuthorized(ctx, host, args, appr)

	case "vps_read_file":
		out, err = tc.readFile(ctx, host, args)
	case "vps_write_file":
		out, err = tc.writeFile(ctx, host, args)
	case "vps_diagnose":
		cmd, cErr := buildDiagnoseCommand(args)
		if cErr != nil {
			return nil, cErr
		}
		res, eErr := tc.Engine.pool.ExecResult(ctx, host.ID, cmd, 30*time.Second, 24*1024)
		if eErr != nil {
			return nil, eErr
		}
		out = execResultMap(res)
	case "vps_logs":
		cmd, cErr := buildLogsCommand(args)
		if cErr != nil {
			return nil, cErr
		}
		res, eErr := tc.Engine.pool.ExecResult(ctx, host.ID, cmd, 30*time.Second, 24*1024)
		if eErr != nil {
			return nil, eErr
		}
		out = execResultMap(res)
	case "vps_metrics", "get_metrics":
		sample, cached, mErr := tc.Engine.CollectFreshMetrics(ctx, host.ID)
		if mErr != nil {
			return nil, mErr
		}
		out = map[string]any{"metrics": sample, "cached": cached}
	default:
		return nil, fmt.Errorf("未知工具 %s", name)
	}
	if err != nil {
		return nil, err
	}
	out["hostId"] = host.ID
	out["host"] = host.Name
	tc.Engine.store.appendAudit(map[string]any{
		"source": tc.Source, "hostId": host.ID, "host": host.Name,
		"tool": name, "action": "exec", "exitCode": out["exitCode"], "durationMs": out["durationMs"],
		"path": args["path"], "command": args["command"],
	})
	return out, nil
}

func execResultMap(r ExecResult) map[string]any {
	return map[string]any{
		"exitCode":   r.ExitCode,
		"stdout":     r.Stdout,
		"stderr":     r.Stderr,
		"truncated":  r.Truncated,
		"durationMs": r.DurationMs,
	}
}

func (tc *ToolContext) execAuthorized(ctx context.Context, host HostConfig, args map[string]any, approval map[string]any) (map[string]any, error) {
	cmd, err := textArg(args, "command")
	if err != nil {
		return nil, err
	}
	timeoutSec := intArg(args, "timeout", 60, 1, 600)
	limit := intArg(args, "maxOutput", 16*1024, 1024, maxOutputLimit)
	res, err := tc.Engine.pool.ExecResult(ctx, host.ID, cmd, time.Duration(timeoutSec)*time.Second, limit)
	if err != nil {
		return nil, err
	}
	out := execResultMap(res)
	out["approval"] = approval
	out["hostId"] = host.ID
	out["host"] = host.Name
	tc.Engine.store.appendAudit(map[string]any{
		"source": tc.Source, "hostId": host.ID, "host": host.Name,
		"tool": "vps_exec", "action": "exec", "exitCode": res.ExitCode, "durationMs": res.DurationMs, "command": cmd,
	})
	return out, nil
}

func (tc *ToolContext) readFile(ctx context.Context, host HostConfig, args map[string]any) (map[string]any, error) {
	p, err := textArg(args, "path")
	if err != nil {
		return nil, err
	}
	if !validRemotePath(p) {
		return nil, errors.New("请提供有效的远程绝对路径")
	}
	if tc.Source == "ai" && IsBlockedSecretFilePath(p) {
		return nil, errors.New("安全策略禁止 AI 直接读取私钥或系统口令等敏感凭据文件")
	}
	offset := intArg(args, "offset", 0, 0, 1<<30)
	limit := intArg(args, "limit", 16*1024, 1, maxOutputLimit)
	qp := shq(p)
	cmd := fmt.Sprintf("test -f %s && test -r %s && dd if=%s bs=1 skip=%d count=%d 2>/dev/null", qp, qp, qp, offset, limit+1)
	res, err := tc.Engine.pool.ExecResult(ctx, host.ID, cmd, 30*time.Second, min(limit+4, maxOutputLimit))
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 {
		return nil, fmt.Errorf("读取失败（退出码 %d）：%s", res.ExitCode, strings.TrimSpace(res.Stderr))
	}
	truncated := res.Truncated || len(res.Stdout) > limit
	content := res.Stdout
	if len(content) > limit {
		end := limit
		for end > 0 && !utf8.RuneStart(content[end]) {
			end--
		}
		content = content[:end]
	}
	var sum any
	if offset == 0 && !truncated {
		sum = sha256Hex([]byte(content))
	}
	return map[string]any{
		"path":       p,
		"offset":     offset,
		"content":    content,
		"truncated":  truncated,
		"nextOffset": offset + len(content),
		"sha256":     sum,
	}, nil
}

func (tc *ToolContext) previewFile(ctx context.Context, host HostConfig, args map[string]any) (map[string]any, error) {
	p, err := textArg(args, "path")
	if err != nil {
		return nil, err
	}
	if !validRemotePath(p) {
		return nil, errors.New("请提供有效的远程绝对路径")
	}
	if tc.Source == "ai" && IsBlockedSecretFilePath(p) {
		return nil, errors.New("安全策略禁止 AI 直接读取私钥或系统口令等敏感凭据文件")
	}
	content, ok := args["content"].(string)
	if !ok {
		return nil, errors.New("缺少 content 参数")
	}
	if len(content) > maxOutputLimit {
		return nil, errors.New("单次写入最多 64 KiB，请缩小文件")
	}
	qp := shq(p)
	exOut, err := tc.Engine.pool.ExecString(ctx, host.ID, fmt.Sprintf("if test -e %s; then test -f %s && test ! -L %s && printf exists; else printf missing; fi", qp, qp, qp), 10*time.Second)
	if err != nil {
		return nil, err
	}
	exists := strings.TrimSpace(exOut) == "exists"
	before := ""
	if exists {
		rd, err := tc.readFile(ctx, host, map[string]any{"path": p, "limit": maxOutputLimit})
		if err != nil {
			return nil, err
		}
		if rd["truncated"] == true {
			return nil, errors.New("原文件超过 64 KiB，无法安全预览")
		}
		before, _ = rd["content"].(string)
	}
	expectedHash := "missing"
	if exists {
		expectedHash = sha256Hex([]byte(before))
	}
	return map[string]any{
		"path":         p,
		"exists":       exists,
		"before":       before,
		"after":        content,
		"expectedHash": expectedHash,
		"newHash":      sha256Hex([]byte(content)),
		"changed":      !exists || before != content,
		"preview":      true,
	}, nil
}

func (tc *ToolContext) writeFile(ctx context.Context, host HostConfig, args map[string]any) (map[string]any, error) {
	preview, err := tc.previewFile(ctx, host, args)
	if err != nil {
		return nil, err
	}
	if boolArg(args, "preview", true) {
		return preview, nil
	}
	if tc.Mode == "readonly" {
		return nil, errors.New("只读模式禁止写入文件")
	}
	expected, err := textArg(args, "expectedHash")
	if err != nil {
		return nil, err
	}
	if preview["expectedHash"] != expected {
		return nil, errors.New("文件已变化，请重新预览后再修改")
	}
	if preview["changed"] == false {
		return map[string]any{"path": preview["path"], "changed": false}, nil
	}
	p, _ := textArg(args, "path")
	content, _ := args["content"].(string)
	newHash := sha256Hex([]byte(content))
	cmdDesc := fmt.Sprintf("写入文件 %s（SHA256 %s）", p, newHash)
	appr, err := tc.authorize(ctx, host, cmdDesc, preview)
	if err != nil {
		return nil, err
	}

	tok := randomID("op")
	tmpPath := fmt.Sprintf("%s.%s.tmp", p, tok)
	bakPath := fmt.Sprintf("%s.%s.bak", p, tok)
	qp, qt, qb := shq(p), shq(tmpPath), shq(bakPath)
	cleanup := shq("rm -f -- " + qt)
	check := fmt.Sprintf("test ! -e %s", qp)
	if expected != "missing" {
		check = fmt.Sprintf(`test -f %s && test ! -L %s && test "$(sha256sum -- %s | cut -d ' ' -f 1)" = %s`, qp, qp, qp, shq(expected))
	}
	cmd := fmt.Sprintf("set -eu; %s; umask 077; trap %s EXIT; cat > %s; if test -e %s; then cp -p -- %s %s; chmod --reference=%s -- %s; chown --reference=%s -- %s 2>/dev/null || true; fi; %s; mv -- %s %s; sha256sum -- %s",
		check, cleanup, qt, qp, qp, qb, qp, qt, qp, qt, check, qt, qp, qp)
	out, err := tc.Engine.pool.ExecStdin(ctx, host.ID, cmd, []byte(content), 60*time.Second)
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(strings.TrimSpace(out), newHash) {
		return nil, errors.New("写入后的校验失败，请检查备份")
	}
	var backup any
	if preview["exists"] == true {
		backup = bakPath
	}
	return map[string]any{
		"path":     p,
		"changed":  true,
		"sha256":   newHash,
		"backup":   backup,
		"verified": true,
		"approval": appr,
	}, nil
}

func (tc *ToolContext) addHost(args map[string]any) (map[string]any, error) {
	if tc.Mode == "readonly" {
		return nil, errors.New("只读模式禁止添加主机")
	}
	name, err := textArg(args, "name")
	if err != nil {
		return nil, err
	}
	hostAddr, err := textArg(args, "host")
	if err != nil {
		return nil, err
	}
	user := "root"
	if s, ok := args["username"].(string); ok && strings.TrimSpace(s) != "" {
		user = strings.TrimSpace(s)
	}
	port := intArg(args, "port", 22, 1, 65535)
	hc := HostConfig{
		Name:       strings.TrimSpace(name),
		Host:       strings.TrimSpace(hostAddr),
		Port:       port,
		Username:   user,
		AuthType:   strings.TrimSpace(stringVal(args["authType"])),
		Password:   stringVal(args["password"]),
		KeyPath:    strings.TrimSpace(stringVal(args["keyPath"])),
		KeyContent: stringVal(args["keyContent"]),
		Passphrase: stringVal(args["passphrase"]),
		Group:      strings.TrimSpace(stringVal(args["group"])),
		JumpHostID: strings.TrimSpace(stringVal(args["jumpHostId"])),
	}
	if hc.AuthType == "" {
		if hc.KeyContent != "" || hc.KeyPath != "" {
			hc.AuthType = "key"
		} else {
			hc.AuthType = "password"
		}
	}
	created, err := tc.Engine.CreateManualHost(hc)
	if err != nil {
		return nil, err
	}
	return created.PublicHost(), nil
}

func stringVal(v any) string {
	s, _ := v.(string)
	return s
}
