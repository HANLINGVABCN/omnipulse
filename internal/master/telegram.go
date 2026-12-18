package master

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/config"
	"github.com/HANLINGVABCN/omnipulse/internal/egress"
	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
	"github.com/HANLINGVABCN/omnipulse/internal/storage"
)

// TelegramBot provides a full-featured, asynchronous, strictly allowlisted Telegram control plane.
// Matches the Web Dashboard model: 🟢 机器节点 (first/default) & 🟡 代理节点,
// state/city-level regions (66 regions), proxy connectivity test, and 5 independent feature toggle buttons.
type TelegramBot struct {
	cfg     *config.MasterConfig
	srv     *Server
	hub     *Hub
	store   *storage.Store
	logger  *slog.Logger
	client  *http.Client
	allowed map[int64]bool
	offset  int64
}

func NewTelegramBot(cfg *config.MasterConfig, srv *Server, hub *Hub, store *storage.Store, logger *slog.Logger) *TelegramBot {
	allowed := make(map[int64]bool, len(cfg.Telegram.AdminChatIDs))
	for _, cid := range cfg.Telegram.AdminChatIDs {
		allowed[cid] = true
	}
	return &TelegramBot{
		cfg:     cfg,
		srv:     srv,
		hub:     hub,
		store:   store,
		logger:  logger,
		client:  &http.Client{Timeout: 40 * time.Second},
		allowed: allowed,
	}
}

func (b *TelegramBot) IsAuthorized(chatID int64) bool {
	return b.allowed[chatID]
}

func (b *TelegramBot) Run(ctx context.Context) {
	if !b.cfg.Telegram.Enabled {
		return
	}
	b.logger.Info("telegram control bot started", "admins", len(b.allowed))
	go b.registerCommands(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		default:
			if err := b.pollOnce(ctx); err != nil {
				if ctx.Err() != nil {
					return
				}
				b.logger.Warn("telegram poll error", "error", err)
				select {
				case <-ctx.Done():
					return
				case <-time.After(3 * time.Second):
				}
			}
		}
	}
}

type tgUpdatesResp struct {
	OK     bool       `json:"ok"`
	Result []tgUpdate `json:"result"`
}

type tgUpdate struct {
	UpdateID      int64            `json:"update_id"`
	Message       *tgMessage       `json:"message,omitempty"`
	CallbackQuery *tgCallbackQuery `json:"callback_query,omitempty"`
}

type tgMessage struct {
	MessageID int64  `json:"message_id"`
	Chat      tgChat `json:"chat"`
	Text      string `json:"text"`
}

type tgChat struct {
	ID int64 `json:"id"`
}

type tgCallbackQuery struct {
	ID      string     `json:"id"`
	Message *tgMessage `json:"message,omitempty"`
	Data    string     `json:"data"`
}

func (b *TelegramBot) pollOnce(ctx context.Context) error {
	base := strings.TrimRight(b.cfg.Telegram.APIBaseURL, "/")
	u := fmt.Sprintf("%s/bot%s/getUpdates?offset=%d&timeout=25", base, b.cfg.Telegram.BotToken, b.offset)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	resp, err := b.client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()

	var parsed tgUpdatesResp
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return err
	}
	for _, upd := range parsed.Result {
		b.offset = upd.UpdateID + 1
		go b.handleUpdate(ctx, upd)
	}
	return nil
}

func (b *TelegramBot) registerCommands(ctx context.Context) {
	cmds := []map[string]string{
		{"command": "start", "description": "打开 OmniPulse 控制主菜单"},
		{"command": "report", "description": "查看今日战绩（可加日期如 /report 2026-11-26）"},
		{"command": "yesterday", "description": "查看昨日永久战报"},
		{"command": "nodes", "description": "查看全部节点列表与状态"},
		{"command": "add", "description": "添加机器节点或代理节点"},
		{"command": "rank", "description": "查看全局出口风险排行"},
		{"command": "alerts", "description": "查看最近差异告警"},
		{"command": "update", "description": "批量热更新全部在线子机"},
		{"command": "web", "description": "开关 Web 面板 (/web on | /web off)"},
	}
	// Register on default, all_private_chats, and each admin's direct chat scope
	// plus explicitly setChatMenuButton=commands to bust stale Telegram client caches on reused bots.
	b.callTG(ctx, "setMyCommands", map[string]any{"commands": cmds})
	b.callTG(ctx, "setMyCommands", map[string]any{
		"commands": cmds,
		"scope":    map[string]any{"type": "all_private_chats"},
	})
	b.callTG(ctx, "setChatMenuButton", map[string]any{
		"menu_button": map[string]any{"type": "commands"},
	})
	for cid := range b.allowed {
		b.callTG(ctx, "setMyCommands", map[string]any{
			"commands": cmds,
			"scope":    map[string]any{"type": "chat", "chat_id": cid},
		})
		b.callTG(ctx, "setChatMenuButton", map[string]any{
			"chat_id":     cid,
			"menu_button": map[string]any{"type": "commands"},
		})
	}
}

func normalizeSlashCmd(text string) string {
	if !strings.HasPrefix(text, "/") {
		return text
	}
	// Strip @BotUsername suffix from slash command token (e.g. /report@mybot 2026-11-26 -> /report 2026-11-26)
	parts := strings.SplitN(text, " ", 2)
	if idx := strings.Index(parts[0], "@"); idx > 0 {
		parts[0] = parts[0][:idx]
	}
	if len(parts) == 2 {
		return parts[0] + " " + parts[1]
	}
	return parts[0]
}

func (b *TelegramBot) handleUpdate(ctx context.Context, upd tgUpdate) {
	var chatID int64
	var text string
	var cbID string

	if upd.CallbackQuery != nil && upd.CallbackQuery.Message != nil {
		chatID = upd.CallbackQuery.Message.Chat.ID
		text = strings.TrimSpace(upd.CallbackQuery.Data)
		cbID = upd.CallbackQuery.ID
	} else if upd.Message != nil {
		chatID = upd.Message.Chat.ID
		text = normalizeSlashCmd(strings.TrimSpace(upd.Message.Text))
	} else {
		return
	}

	if !b.IsAuthorized(chatID) {
		b.logger.Warn("unauthorized telegram message dropped", "chat_id", chatID)
		return
	}

	if cbID != "" {
		b.answerCallback(ctx, cbID, "")
	}

	switch {
	case text == "/start" || text == "/menu" || text == "menu":
		b.renderMainMenu(ctx, chatID)

	case text == "/web on" || text == "web:on":
		b.toggleWeb(ctx, chatID, true)
	case text == "/web off" || text == "web:off":
		b.toggleWeb(ctx, chatID, false)
	case text == "/web":
		webOn := b.srv != nil && b.srv.IsWebEnabled()
		stText := "已关闭"
		if webOn {
			stText = "已开启"
		}
		b.sendHTML(ctx, chatID, fmt.Sprintf("🌐 当前 Web 控制台状态: <b>%s</b>\n可直接点击下方按钮切换，或发送 <code>/web on</code> / <code>/web off</code>。", stText), [][]map[string]string{
			{{"text": "✅ 开启 Web", "callback_data": "web:on"}, {"text": "🔒 隐身关闭 Web", "callback_data": "web:off"}},
		})

	case text == "add_menu" || text == "/add":
		b.renderAddMenu(ctx, chatID)
	case text == "add_type:agent":
		b.renderAddAgentMenu(ctx, chatID)
	case text == "add_type:proxy":
		b.renderAddProxyMenu(ctx, chatID)
	case strings.HasPrefix(text, "add_quick:"):
		// add_quick:<agent|proxy>:<regionID_or_empty>:<mode>
		parts := strings.Split(strings.TrimPrefix(text, "add_quick:"), ":")
		nodeType, regID, mode := "agent", "", "adaptive"
		if len(parts) >= 1 && parts[0] != "" {
			nodeType = parts[0]
		}
		if len(parts) >= 2 {
			regID = parts[1]
		}
		if len(parts) >= 3 && parts[2] != "" {
			mode = parts[2]
		}
		alias := "待配置机器"
		if nodeType == "proxy" {
			alias = "待配置代理"
		}
		var tags []string
		if regID != "" {
			if e := config.LookupRegionEntry(regID); e != nil {
				alias = e.Label
				tags = []string{strings.ToLower(e.CountryCode)}
			} else {
				alias = regID
			}
		}
		feats := config.DefaultFeatureToggles()
		if mode == "monitor_only" {
			feats.GoogleRemediation = false
			feats.IPMaintenance = false
		}
		b.provisionAndReply(ctx, chatID, "", nodeType, alias, tags, regID, mode, "", &feats)

	case strings.HasPrefix(text, "/add "):
		b.handleAddCmd(ctx, chatID, text)
	case strings.HasPrefix(text, "/setproxy"):
		b.handleSetProxyCmd(ctx, chatID, text)
	case strings.HasPrefix(text, "/testproxy"):
		b.handleTestProxyCmd(ctx, chatID, text)
	case strings.HasPrefix(text, "/addprofile"):
		b.handleAddProfileCmd(ctx, chatID, text)
	case strings.HasPrefix(text, "/delprofile"):
		b.handleDelProfileCmd(ctx, chatID, text)

	case text == "nodes" || text == "/nodes" || strings.HasPrefix(text, "tag:"):
		tag := ""
		if strings.HasPrefix(text, "tag:") {
			tag = strings.TrimPrefix(text, "tag:")
		}
		b.renderNodes(ctx, chatID, tag)

	case text == "rank" || text == "/rank":
		b.renderRiskRank(ctx, chatID)
	case text == "alerts" || text == "/alerts":
		b.renderAlerts(ctx, chatID)
	case text == "report:today" || text == "/report" || text == "/today":
		b.renderDailyReport(ctx, chatID, "today", "", "")
	case text == "report:yesterday" || text == "/yesterday":
		b.renderDailyReport(ctx, chatID, "yesterday", "", "")
	case strings.HasPrefix(text, "/report "):
		arg := strings.TrimSpace(strings.TrimPrefix(text, "/report "))
		b.renderDailyReport(ctx, chatID, arg, "", "")
	case strings.HasPrefix(text, "report_node:"):
		nodeID := strings.TrimPrefix(text, "report_node:")
		b.renderDailyReport(ctx, chatID, "today", nodeID, "")
	case strings.HasPrefix(text, "report_prof:"):
		nodeID, profID := splitPair(strings.TrimPrefix(text, "report_prof:"))
		b.renderDailyReport(ctx, chatID, "today", nodeID, profID)
	case text == "batch_probe" || strings.HasPrefix(text, "batch_probe:"):
		tag := strings.TrimPrefix(text, "batch_probe:")
		if text == "batch_probe" {
			tag = ""
		}
		sent, failed, _ := b.hub.BatchCommand(tag, protocol.CommandPayload{Action: protocol.CmdTriggerProbe})
		b.sendHTML(ctx, chatID, fmt.Sprintf("🔍 批量体检指令已下发: 成功 <b>%d</b> 个，未配置/离线 <b>%d</b> 个。", sent, len(failed)), nil)

	case strings.HasPrefix(text, "node:"):
		b.renderNodeDetail(ctx, chatID, strings.TrimPrefix(text, "node:"))

	case strings.HasPrefix(text, "feat:"):
		// feat:<nodeID>:<profID>:<feature>:<0|1>
		parts := strings.Split(strings.TrimPrefix(text, "feat:"), ":")
		if len(parts) == 4 {
			b.toggleFeature(ctx, chatID, parts[0], parts[1], parts[2], parts[3] == "1")
		}

	case text == "batch_update" || text == "/update":
		if b.srv == nil {
			b.sendHTML(ctx, chatID, "❌ 中枢服务不可用", nil)
			return
		}
		sent, failed, err := b.srv.TriggerAgentsSelfUpdate("")
		if err != nil {
			b.sendHTML(ctx, chatID, "❌ 下发更新失败: "+tgEscape(err.Error()), nil)
		} else {
			b.sendHTML(ctx, chatID, fmt.Sprintf("⬆️ <b>批量子机 OTA 热更新已下发</b>\n目标版本: <code>%s</code>\n已下发: <b>%d</b> 台 | 离线跳过: <b>%d</b> 台\n<i>子机校验 SHA256 后自动原地重启并重连。</i>", tgEscape(b.srv.BuildVersion()), sent, len(failed)), nil)
		}

	case strings.HasPrefix(text, "update:"):
		nodeID := strings.TrimPrefix(text, "update:")
		if b.srv == nil {
			b.sendHTML(ctx, chatID, "❌ 中枢服务不可用", nil)
			return
		}
		_, _, err := b.srv.TriggerAgentsSelfUpdate(nodeID)
		if err != nil {
			b.sendHTML(ctx, chatID, "❌ 下发更新失败: "+tgEscape(err.Error()), nil)
		} else {
			b.sendHTML(ctx, chatID, fmt.Sprintf("⬆️ 已向子机 <code>%s</code> 下发 OTA 热更新（目标 <code>%s</code>），校验 SHA256 后约 3~8 秒自动重连。", tgEscape(nodeID), tgEscape(b.srv.BuildVersion())), nil)
		}

	case strings.HasPrefix(text, "install:"):
		nodeID := strings.TrimPrefix(text, "install:")
		res, err := b.srv.ReissueInstall(nodeID, "")
		if err != nil {
			b.sendHTML(ctx, chatID, "❌ 签发失败: "+tgEscape(err.Error()), nil)
			return
		}
		b.sendHTML(ctx, chatID, fmt.Sprintf("🟢 <b>机器节点 [%s] 一次性免 root 安装命令：</b>\n<pre><code>%s</code></pre>\n<i>令牌 24h 有效，拉取一次即毁。</i>", tgEscape(nodeID), tgEscape(res.InstallCommand)), nil)

	case strings.HasPrefix(text, "del_ask:"):
		nodeID := strings.TrimPrefix(text, "del_ask:")
		b.sendHTML(ctx, chatID, fmt.Sprintf("⚠️ 确定要删除节点 <code>%s</code> 吗？\n<i>若子机在线将同时下发远程彻底卸载指令；历史每日战报永久保留。</i>", tgEscape(nodeID)), [][]map[string]string{
			{{"text": "🚨 确认删除并卸载", "callback_data": "del_do:" + nodeID}, {"text": "取消", "callback_data": "node:" + nodeID}},
		})
	case strings.HasPrefix(text, "del_do:"):
		nodeID := strings.TrimPrefix(text, "del_do:")
		var uninstSent bool
		var delErr error
		if b.srv != nil {
			uninstSent, delErr = b.srv.DeleteNodeWithUninstall(nodeID, true)
		} else {
			delErr = b.store.DeleteNode(b.cfg.TenantID, nodeID)
		}
		if delErr != nil {
			b.sendHTML(ctx, chatID, "❌ 删除失败: "+tgEscape(delErr.Error()), nil)
		} else if uninstSent {
			b.sendHTML(ctx, chatID, fmt.Sprintf("🗑️ 节点 <code>%s</code> 已删除，并已向子机下发远程彻底卸载指令（服务与文件将自动清零）。", tgEscape(nodeID)), [][]map[string]string{{{"text": "🏠 返回主菜单", "callback_data": "menu"}}})
		} else {
			b.sendHTML(ctx, chatID, fmt.Sprintf("🗑️ 节点 <code>%s</code> 已删除。", tgEscape(nodeID)), [][]map[string]string{{{"text": "🏠 返回主菜单", "callback_data": "menu"}}})
		}

	case strings.HasPrefix(text, "probe:"):
		nodeID, profID := splitPair(strings.TrimPrefix(text, "probe:"))
		if err := b.hub.SendCommand(nodeID, protocol.CommandPayload{Action: protocol.CmdTriggerProbe, ProfileID: profID}); err != nil {
			b.sendHTML(ctx, chatID, "❌ 触发失败: "+tgEscape(err.Error()), nil)
		} else {
			b.sendHTML(ctx, chatID, fmt.Sprintf("✅ 已向 <code>%s/%s</code> 下发体检，完成后自动入库并触发 Diff 告警。", tgEscape(nodeID), tgEscape(profID)), nil)
		}

	case strings.HasPrefix(text, "maint:"):
		nodeID, profID := splitPair(strings.TrimPrefix(text, "maint:"))
		if err := b.hub.SendCommand(nodeID, protocol.CommandPayload{Action: protocol.CmdTriggerMaintenance, ProfileID: profID}); err != nil {
			b.sendHTML(ctx, chatID, "❌ 触发失败: "+tgEscape(err.Error()), nil)
		} else {
			b.sendHTML(ctx, chatID, fmt.Sprintf("✅ 已向 <code>%s/%s</code> 下发 Google 区域纠偏会话，完成后实时计入今日战绩。", tgEscape(nodeID), tgEscape(profID)), nil)
		}

	case strings.HasPrefix(text, "ipmaint:"):
		nodeID, profID := splitPair(strings.TrimPrefix(text, "ipmaint:"))
		if err := b.hub.SendCommand(nodeID, protocol.CommandPayload{Action: protocol.CmdTriggerIPMaintenance, ProfileID: profID}); err != nil {
			b.sendHTML(ctx, chatID, "❌ 触发失败: "+tgEscape(err.Error()), nil)
		} else {
			b.sendHTML(ctx, chatID, fmt.Sprintf("✅ 已向 <code>%s/%s</code> 下发 IP 信用养护会话，完成后实时计入今日战绩。", tgEscape(nodeID), tgEscape(profID)), nil)
		}

	case strings.HasPrefix(text, "trend:"):
		nodeID, profID := splitPair(strings.TrimPrefix(text, "trend:"))
		b.renderTimeline(ctx, chatID, nodeID, profID)
	}
}

func (b *TelegramBot) handleAddCmd(ctx context.Context, chatID int64, text string) {
	fields := strings.Fields(text)
	if len(fields) < 2 {
		b.renderAddMenu(ctx, chatID)
		return
	}
	nodeType := strings.ToLower(fields[1])
	if nodeType != "agent" && nodeType != "proxy" {
		b.sendHTML(ctx, chatID, "请先指定节点类型（<code>agent</code> 机器节点 或 <code>proxy</code> 代理节点）：\n\n"+
			"🟢 <b>机器节点</b>：\n"+
			"<code>/add agent 节点名 [区域如US-CA-Los_Angeles]</code>\n\n"+
			"🟡 <b>代理节点</b>：\n"+
			"<code>/add proxy 节点名 [代理URL] [区域如US-CA-Irvine]</code>\n"+
			"<i>代理URL可先不填，创建后再用 /setproxy 补填</i>", nil)
		return
	}

	alias := ""
	regionID := ""
	proxyURL := ""
	mode := "adaptive"
	if len(fields) >= 3 {
		alias = fields[2]
	}
	for _, arg := range fields[3:] {
		lower := strings.ToLower(arg)
		switch {
		case strings.Contains(arg, "://"):
			proxyURL = arg
		case lower == "adaptive" || lower == "monitor_only":
			mode = lower
		default:
			if e := config.LookupRegionEntry(arg); e != nil {
				regionID = e.ID
			}
		}
	}
	var tags []string
	if e := config.LookupRegionEntry(regionID); e != nil {
		tags = []string{strings.ToLower(e.CountryCode)}
	}
	feats := config.DefaultFeatureToggles()
	if mode == "monitor_only" {
		feats.GoogleRemediation = false
		feats.IPMaintenance = false
	}
	b.provisionAndReply(ctx, chatID, "", nodeType, alias, tags, regionID, mode, proxyURL, &feats)
}

func (b *TelegramBot) handleTestProxyCmd(ctx context.Context, chatID int64, text string) {
	f := strings.Fields(text)
	if len(f) < 2 || !strings.Contains(f[1], "://") {
		b.sendHTML(ctx, chatID, "用法：<code>/testproxy socks5h://user:pass@ip:port</code>", nil)
		return
	}
	proxyURL := f[1]
	dialer := egress.NewDialer(config.EgressConfig{Mode: "proxy", ProxyURL: proxyURL}, 9*time.Second)
	client := dialer.HTTPClient(9 * time.Second)
	tCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	t0 := time.Now()
	req, _ := http.NewRequestWithContext(tCtx, http.MethodGet, "https://ipinfo.io/json", nil)
	resp, err := client.Do(req)
	if err != nil {
		b.sendHTML(ctx, chatID, "❌ <b>代理检测失败</b>\n"+tgEscape(err.Error()), nil)
		return
	}
	var parsed map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&parsed)
	_ = resp.Body.Close()
	rtt := time.Since(t0).Milliseconds()
	b.sendHTML(ctx, chatID, fmt.Sprintf("✅ <b>代理连通正常 (%dms)</b>\n出口 IP: <code>%v</code>\n归属: <code>%v · %v</code> (%v)",
		rtt, parsed["ip"], parsed["country"], parsed["city"], parsed["org"]), nil)
}

func (b *TelegramBot) handleSetProxyCmd(ctx context.Context, chatID int64, text string) {
	// /setproxy <node_id> <proxy_url> [regionID]
	f := strings.Fields(text)
	if len(f) < 3 {
		b.sendHTML(ctx, chatID, "🟡 <b>填写/修改代理节点信息</b>\n用法：<code>/setproxy 节点ID 代理URL [区域如US-CA-Los_Angeles]</code>", nil)
		return
	}
	nodeID, proxyURL := f[1], f[2]
	regionID := ""
	if len(f) >= 4 {
		if e := config.LookupRegionEntry(f[3]); e != nil {
			regionID = e.ID
		}
	}

	nt, err := b.store.GetNodeType(b.cfg.TenantID, nodeID)
	if err != nil {
		b.sendHTML(ctx, chatID, "❌ 未找到节点: <code>"+tgEscape(nodeID)+"</code>", nil)
		return
	}
	if nt != "proxy" {
		b.sendHTML(ctx, chatID, "❌ 该节点是 🟢 机器节点，请用 <code>/addprofile</code> 添加出口。", nil)
		return
	}

	alias, tags, _, profs, err := b.store.GetNodeConfig(b.cfg.TenantID, nodeID)
	if err != nil {
		b.sendHTML(ctx, chatID, "❌ 读取节点配置失败: "+tgEscape(err.Error()), nil)
		return
	}
	if len(profs) == 0 {
		np := config.DefaultInitialProfile(nonEmpty(regionID, "US-CA-Los_Angeles"), "adaptive")
		np.ID = "proxy-1"
		np.Name = alias
		np.Egress.Mode = "proxy"
		np.Egress.ProxyURL = proxyURL
		profs = []config.ProfileConfig{np}
	} else {
		profs[0].Egress.Mode = "proxy"
		profs[0].Egress.ProxyURL = proxyURL
		if regionID != "" {
			profs[0].Region.ID = regionID
			profs[0].Region.Name = ""
			profs[0].Region.Lat = 0
			profs[0].Region.Lon = 0
			profs[0].Region.Timezone = ""
		}
	}
	if err := config.ValidateProfiles(profs); err != nil {
		b.sendHTML(ctx, chatID, "❌ 代理参数无效: "+tgEscape(err.Error()), nil)
		return
	}
	rev, err := b.store.UpdateNodeConfig(b.cfg.TenantID, nodeID, alias, tags, profs)
	if err != nil {
		b.sendHTML(ctx, chatID, "❌ 保存失败: "+tgEscape(err.Error()), nil)
		return
	}
	_ = b.hub.PushConfigSync(nodeID)
	b.sendHTML(ctx, chatID, fmt.Sprintf("🟡 <b>代理节点 [%s] 已配置并立即启动！</b> (Rev #%d)\n区域: <code>%s</code>", tgEscape(alias), rev, tgEscape(profs[0].Region.Name)), [][]map[string]string{
		{{"text": "🔍 立即体检", "callback_data": "probe:" + nodeID + ":" + profs[0].ID}, {"text": "🛡️ 立即纠偏", "callback_data": "maint:" + nodeID + ":" + profs[0].ID}},
		{{"text": "⚙️ 管理节点与功能开关", "callback_data": "node:" + nodeID}},
	})
}

func (b *TelegramBot) toggleFeature(ctx context.Context, chatID int64, nodeID, profID, feature string, enabled bool) {
	alias, tags, _, profs, err := b.store.GetNodeConfig(b.cfg.TenantID, nodeID)
	if err != nil {
		b.sendHTML(ctx, chatID, "❌ 未找到节点", nil)
		return
	}
	if len(profs) == 0 {
		nt, _ := b.store.GetNodeType(b.cfg.TenantID, nodeID)
		np := config.DefaultInitialProfile("US-CA-Los_Angeles", "adaptive")
		if nt == "proxy" {
			np.ID = "proxy-1"
			np.Name = alias
			np.Egress.Mode = "proxy"
		}
		profs = []config.ProfileConfig{np}
	}
	idx := 0
	for i := range profs {
		if profs[i].ID == profID {
			idx = i
			break
		}
	}
	p := &profs[idx]
	switch feature {
	case "google_remediation":
		p.Maintenance.GoogleRemediation = config.BoolPtr(enabled)
		p.Maintenance.Enabled = p.Maintenance.AnyActive()
		if p.Maintenance.Enabled {
			p.Maintenance.Mode = "adaptive"
		} else {
			p.Maintenance.Mode = "monitor_only"
		}
	case "ip_maintenance":
		p.Maintenance.IPMaintenance = config.BoolPtr(enabled)
		p.Maintenance.Enabled = p.Maintenance.AnyActive()
		if p.Maintenance.Enabled {
			p.Maintenance.Mode = "adaptive"
		} else {
			p.Maintenance.Mode = "monitor_only"
		}
	case "scheduled_probe":
		p.Probe.Enabled = enabled
	case "dns_check":
		p.Probe.EnableDNSCheck = enabled
	case "watch_ip_change":
		p.Probe.WatchIPChange = enabled
	}
	_, _ = b.store.UpdateNodeConfig(b.cfg.TenantID, nodeID, alias, tags, profs)
	_ = b.hub.PushConfigSync(nodeID)
	b.renderNodeDetail(ctx, chatID, nodeID)
}

func (b *TelegramBot) toggleWeb(ctx context.Context, chatID int64, enable bool) {
	if b.srv == nil {
		return
	}
	if err := b.srv.SetWebEnabled(enable); err != nil {
		b.sendHTML(ctx, chatID, "❌ 切换失败: "+tgEscape(err.Error()), nil)
		return
	}
	if enable {
		b.sendHTML(ctx, chatID, fmt.Sprintf("🌐 <b>Web 控制台已实时开启！</b>\n地址: <code>%s</code>\n用完可随时点按钮或发 <code>/web off</code> 隐身关闭。", tgEscape(b.srv.DefaultInstallBaseURL())), [][]map[string]string{
			{{"text": "🏠 返回主菜单", "callback_data": "menu"}},
		})
	} else {
		b.sendHTML(ctx, chatID, "🔒 <b>Web 控制台已实时关闭（访问返回 404 隐身）</b>\n所有机器通信与 Telegram Bot 操控不受任何影响。", [][]map[string]string{
			{{"text": "🏠 返回主菜单", "callback_data": "menu"}},
		})
	}
}

func (b *TelegramBot) provisionAndReply(ctx context.Context, chatID int64, nodeID, nodeType, alias string, tags []string, regionID, mode, proxyURL string, feats *config.FeatureToggles) {
	if b.srv == nil {
		return
	}
	res, err := b.srv.ProvisionNode(nodeID, nodeType, alias, tags, regionID, mode, proxyURL, feats, nil, "")
	if err != nil {
		b.sendHTML(ctx, chatID, "❌ 添加节点失败: "+tgEscape(err.Error()), nil)
		return
	}
	if res.NodeType == "proxy" {
		if strings.TrimSpace(proxyURL) == "" {
			msg := fmt.Sprintf("🟡 <b>已创建代理节点：%s</b> (<code>%s</code>)\n状态: <b>待配置</b>（稍后补填代理）\n\n补填指令：\n<code>/setproxy %s socks5h://user:pass@ip:port %s</code>",
				tgEscape(res.Alias), tgEscape(res.NodeID), tgEscape(res.NodeID), nonEmpty(regionID, "US-CA-Los_Angeles"))
			b.sendHTML(ctx, chatID, msg, [][]map[string]string{
				{{"text": "⚙️ 开关功能模块", "callback_data": "node:" + res.NodeID}, {"text": "🏠 主菜单", "callback_data": "menu"}},
			})
			return
		}
		msg := fmt.Sprintf("🟡 <b>代理节点已创建并启动：%s</b> (<code>%s</code>)\n无需安装命令，中枢已直接接管运行。",
			tgEscape(res.Alias), tgEscape(res.NodeID))
		b.sendHTML(ctx, chatID, msg, [][]map[string]string{
			{{"text": "🔍 立即体检", "callback_data": "probe:" + res.NodeID + ":proxy-1"}, {"text": "🛡️ 立即纠偏", "callback_data": "maint:" + res.NodeID + ":proxy-1"}},
			{{"text": "⚙️ 开关功能模块", "callback_data": "node:" + res.NodeID}, {"text": "🏠 主菜单", "callback_data": "menu"}},
		})
		return
	}

	msg := fmt.Sprintf("🟢 <b>已创建机器节点：%s</b> (<code>%s</code>)\n复制下方一键命令到目标机器运行（自动降权免 root，零入站端口）：\n<pre><code>%s</code></pre>\n<i>令牌 24h 有效，拉取一次即毁；点下方按钮可独立开关各功能模块。</i>",
		tgEscape(res.Alias), tgEscape(res.NodeID), tgEscape(res.InstallCommand))
	b.sendHTML(ctx, chatID, msg, [][]map[string]string{
		{{"text": "⚙️ 开关功能模块", "callback_data": "node:" + res.NodeID}, {"text": "🏠 主菜单", "callback_data": "menu"}},
	})
}

func (b *TelegramBot) renderAddMenu(ctx context.Context, chatID int64) {
	msg := "➕ <b>添加节点 — 请选择节点类型</b>\n\n" +
		"🟢 <b>机器节点</b>（默认）：签发一键安装命令部署到目标 VPS\n" +
		"🟡 <b>代理节点</b>：填写 SOCKS5/HTTP 代理（可先建后填，支持 <code>/testproxy</code> 检测连通）"
	rows := [][]map[string]string{
		{{"text": "🟢 机器节点", "callback_data": "add_type:agent"}, {"text": "🟡 代理节点", "callback_data": "add_type:proxy"}},
		{{"text": "🏠 返回主菜单", "callback_data": "menu"}},
	}
	b.sendHTML(ctx, chatID, msg, rows)
}

func (b *TelegramBot) renderAddAgentMenu(ctx context.Context, chatID int64) {
	msg := "🟢 <b>添加机器节点 — 选择目标州/城市</b>\n或发指令自定义（支持全部 66 个州/城市 ID）：\n<code>/add agent 节点名 US-CA-Irvine</code>"
	rows := [][]map[string]string{
		{{"text": "🟢 🇺🇸 加州·洛杉矶", "callback_data": "add_quick:agent:US-CA-Los_Angeles:adaptive"}, {"text": "🟢 🇺🇸 加州·圣何塞", "callback_data": "add_quick:agent:US-CA-San_Jose:adaptive"}},
		{{"text": "🟢 🇺🇸 加州·尔湾", "callback_data": "add_quick:agent:US-CA-Irvine:adaptive"}, {"text": "🟢 🇺🇸 纽约·纽约市", "callback_data": "add_quick:agent:US-NY-New_York:adaptive"}},
		{{"text": "🟢 🇺🇸 得州·达拉斯", "callback_data": "add_quick:agent:US-TX-Dallas:adaptive"}, {"text": "🟢 🇺🇸 华盛顿·西雅图", "callback_data": "add_quick:agent:US-WA-Seattle:adaptive"}},
		{{"text": "🟢 🇯🇵 日本·东京", "callback_data": "add_quick:agent:JP-Tokyo:adaptive"}, {"text": "🟢 🇹🇼 台湾·台北(仅监控)", "callback_data": "add_quick:agent:TW-Taipei:monitor_only"}},
		{{"text": "🟢 🇭🇰 香港", "callback_data": "add_quick:agent:HK-HongKong:adaptive"}, {"text": "🟢 🇸🇬 新加坡", "callback_data": "add_quick:agent:SG-Singapore:adaptive"}},
		{{"text": "🟢 空白机器(稍后配)", "callback_data": "add_quick:agent::adaptive"}, {"text": "⬅️ 重选类型", "callback_data": "add_menu"}},
	}
	b.sendHTML(ctx, chatID, msg, rows)
}

func (b *TelegramBot) renderAddProxyMenu(ctx context.Context, chatID int64) {
	msg := "🟡 <b>添加代理节点 — 选择目标州/城市</b>\n点下方按钮可先建节点、稍后用 <code>/setproxy</code> 补填；也可发指令立即创建：\n" +
		"• 测代理：<code>/testproxy socks5h://user:pass@ip:port</code>\n" +
		"• 立即建：<code>/add proxy 节点名 socks5h://... US-CA-Los_Angeles</code>"
	rows := [][]map[string]string{
		{{"text": "🟡 🇺🇸 加州·洛杉矶", "callback_data": "add_quick:proxy:US-CA-Los_Angeles:adaptive"}, {"text": "🟡 🇺🇸 加州·圣何塞", "callback_data": "add_quick:proxy:US-CA-San_Jose:adaptive"}},
		{{"text": "🟡 🇺🇸 加州·尔湾", "callback_data": "add_quick:proxy:US-CA-Irvine:adaptive"}, {"text": "🟡 🇺🇸 纽约·纽约市", "callback_data": "add_quick:proxy:US-NY-New_York:adaptive"}},
		{{"text": "🟡 🇺🇸 得州·达拉斯", "callback_data": "add_quick:proxy:US-TX-Dallas:adaptive"}, {"text": "🟡 🇯🇵 日本·东京", "callback_data": "add_quick:proxy:JP-Tokyo:adaptive"}},
		{{"text": "🟡 🇹🇼 台湾·台北(仅监控)", "callback_data": "add_quick:proxy:TW-Taipei:monitor_only"}, {"text": "🟡 🇭🇰 香港", "callback_data": "add_quick:proxy:HK-HongKong:adaptive"}},
		{{"text": "🟡 空白代理(稍后填)", "callback_data": "add_quick:proxy::adaptive"}, {"text": "⬅️ 重选类型", "callback_data": "add_menu"}},
	}
	b.sendHTML(ctx, chatID, msg, rows)
}

func (b *TelegramBot) handleAddProfileCmd(ctx context.Context, chatID int64, text string) {
	f := strings.Fields(text)
	if len(f) < 5 {
		b.sendHTML(ctx, chatID, "用法：<code>/addprofile 节点ID 出口ID direct|proxy 区域(如US-CA-Los_Angeles) [绑定IP或代理URL]</code>", nil)
		return
	}
	nodeID, profID, mode, region := f[1], f[2], f[3], f[4]
	extra := ""
	if len(f) >= 6 {
		extra = f[5]
	}
	alias, tags, _, profs, err := b.store.GetNodeConfig(b.cfg.TenantID, nodeID)
	if err != nil {
		b.sendHTML(ctx, chatID, "❌ 未找到节点: "+tgEscape(nodeID), nil)
		return
	}
	np := config.DefaultInitialProfile(region, "adaptive")
	np.ID = profID
	np.Name = profID
	np.Egress.Mode = mode
	if mode == "proxy" {
		np.Egress.ProxyURL = extra
	} else if extra != "" {
		np.Egress.BindIP = extra
		np.Egress.StrictBind = true
		if strings.Contains(extra, ":") {
			np.Egress.IPVersion = 6
		}
	}
	profs = append(profs, np)
	if err := config.ValidateProfiles(profs); err != nil {
		b.sendHTML(ctx, chatID, "❌ 出口参数无效: "+tgEscape(err.Error()), nil)
		return
	}
	rev, err := b.store.UpdateNodeConfig(b.cfg.TenantID, nodeID, alias, tags, profs)
	if err != nil {
		b.sendHTML(ctx, chatID, "❌ 保存失败: "+tgEscape(err.Error()), nil)
		return
	}
	_ = b.hub.PushConfigSync(nodeID)
	b.sendHTML(ctx, chatID, fmt.Sprintf("✅ 已为 <code>%s</code> 新增出口 <code>%s</code> (Rev #%d)", tgEscape(nodeID), tgEscape(profID), rev), nil)
}

func (b *TelegramBot) handleDelProfileCmd(ctx context.Context, chatID int64, text string) {
	f := strings.Fields(text)
	if len(f) < 3 {
		b.sendHTML(ctx, chatID, "用法：<code>/delprofile 节点ID 出口ID</code>", nil)
		return
	}
	nodeID, profID := f[1], f[2]
	alias, tags, _, profs, err := b.store.GetNodeConfig(b.cfg.TenantID, nodeID)
	if err != nil {
		b.sendHTML(ctx, chatID, "❌ 未找到节点", nil)
		return
	}
	var kept []config.ProfileConfig
	for _, p := range profs {
		if p.ID != profID {
			kept = append(kept, p)
		}
	}
	rev, err := b.store.UpdateNodeConfig(b.cfg.TenantID, nodeID, alias, tags, kept)
	if err != nil {
		b.sendHTML(ctx, chatID, "❌ 删除失败: "+tgEscape(err.Error()), nil)
		return
	}
	_ = b.hub.PushConfigSync(nodeID)
	b.sendHTML(ctx, chatID, fmt.Sprintf("🗑️ 已移除出口 <code>%s/%s</code> (Rev #%d)。", tgEscape(nodeID), tgEscape(profID), rev), nil)
}

func (b *TelegramBot) renderTimeline(ctx context.Context, chatID int64, nodeID, profID string) {
	pts, _ := b.store.GetAttributionTimeline(b.cfg.TenantID, nodeID, profID, 12)
	var sb strings.Builder
	fmt.Fprintf(&sb, "📈 <b>[%s/%s] 最近 12 条风险与归因轨迹</b>\n\n", tgEscape(nodeID), tgEscape(profID))
	if len(pts) == 0 {
		sb.WriteString("暂无记录，请先触发一次体检。")
	}
	for _, pt := range pts {
		icon := "🔍"
		if pt.Kind == "maintenance" {
			icon = "🛡️"
		}
		fmt.Fprintf(&sb, "%s <code>%s</code>\n%s\n", icon, pt.Timestamp.Format("01-02 15:04"), tgEscape(pt.Summary))
	}
	b.sendHTML(ctx, chatID, sb.String(), [][]map[string]string{{{"text": "⬅️ 返回节点", "callback_data": "node:" + nodeID}}})
}

func (b *TelegramBot) renderMainMenu(ctx context.Context, chatID int64) {
	allNodes, _ := b.store.ListNodes(b.cfg.TenantID, "")
	nodes := filterIPCareNodes(allNodes)
	online := 0
	profiles := 0
	tagSet := make(map[string]bool)
	for _, n := range nodes {
		if n.Status == "online" {
			online++
		}
		profiles += len(n.Profiles)
		for _, t := range n.Tags {
			tagSet[t] = true
		}
	}

	webOn := b.srv != nil && b.srv.IsWebEnabled()
	webBtnText := "🌐 Web 面板: 已关 (点此开启)"
	webBtnCB := "web:on"
	if webOn {
		webBtnText = "🌐 Web 面板: 已开 (点此隐身)"
		webBtnCB = "web:off"
	}

	var rows [][]map[string]string
	rows = append(rows, []map[string]string{
		{"text": "➕ 添加节点", "callback_data": "add_menu"},
		{"text": fmt.Sprintf("🌍 全部节点 (%d/%d)", online, len(nodes)), "callback_data": "nodes"},
	})
	rows = append(rows, []map[string]string{
		{"text": "📊 今日简报", "callback_data": "report:today"},
		{"text": "📅 昨日战报", "callback_data": "report:yesterday"},
	})
	rows = append(rows, []map[string]string{
		{"text": "🔍 全局体检", "callback_data": "batch_probe"},
		{"text": "⬆️ 更新子机", "callback_data": "batch_update"},
		{"text": "📈 风险排行", "callback_data": "rank"},
		{"text": "🚨 告警", "callback_data": "alerts"},
	})
	rows = append(rows, []map[string]string{
		{"text": webBtnText, "callback_data": webBtnCB},
	})

	var tagRow []map[string]string
	for t := range tagSet {
		tagRow = append(tagRow, map[string]string{"text": "🏷️ " + t, "callback_data": "tag:" + t})
		if len(tagRow) == 3 {
			rows = append(rows, tagRow)
			tagRow = nil
		}
	}
	if len(tagRow) > 0 {
		rows = append(rows, tagRow)
	}

	msg := fmt.Sprintf("🛡️ <b>OmniPulse 控制中枢</b>\n在线节点: <code>%d/%d</code> | 纳管出口: <code>%d</code>\n图例: 🟢 机器节点 · 🟡 代理节点\n指令: <code>/report [YYYY-MM-DD]</code> 查永久战报 · <code>/add</code> 添加 · <code>/web on|off</code>", online, len(nodes), profiles)
	b.sendHTML(ctx, chatID, msg, rows)
}

func (b *TelegramBot) renderDailyReport(ctx context.Context, chatID int64, dateArg, nodeID, profileID string) {
	loc := time.FixedZone("CST", 8*3600)
	if b.srv != nil {
		loc = b.srv.reportLocation()
	}
	now := time.Now().In(loc)
	targetDate := now.Format("2006-01-02")
	switch strings.ToLower(strings.TrimSpace(dateArg)) {
	case "", "today":
		targetDate = now.Format("2006-01-02")
	case "yesterday":
		targetDate = now.AddDate(0, 0, -1).Format("2006-01-02")
	default:
		targetDate = strings.TrimSpace(dateArg)
	}

	if targetDate == now.Format("2006-01-02") {
		_, _ = b.store.BuildAndSaveDailyReports(b.cfg.TenantID, targetDate, loc)
	}
	recs, err := b.store.ListDailyReports(b.cfg.TenantID, targetDate, nodeID, profileID, 30)
	if err != nil {
		b.sendHTML(ctx, chatID, "❌ 查询战报失败: "+tgEscape(err.Error()), nil)
		return
	}
	if len(recs) == 0 && targetDate != now.Format("2006-01-02") {
		// Try aggregating historical date on-demand if raw events exist
		_, _ = b.store.BuildAndSaveDailyReports(b.cfg.TenantID, targetDate, loc)
		recs, _ = b.store.ListDailyReports(b.cfg.TenantID, targetDate, nodeID, profileID, 30)
	}
	// Filter out deleted nodes & removed/replaced profiles (e.g. legacy default-v4 after switching to dual-stack)
	// unless the caller explicitly asked for a specific profileID.
	if profileID == "" && b.srv != nil {
		recs = b.srv.filterActiveDailyReports(recs)
	}
	if len(recs) == 0 {
		b.sendHTML(ctx, chatID, fmt.Sprintf("📊 <code>%s</code> 暂无战报归档记录。\n<i>可发 <code>/report YYYY-MM-DD</code> 查询其他日期。</i>", tgEscape(targetDate)), [][]map[string]string{
			{{"text": "📊 今日简报", "callback_data": "report:today"}, {"text": "🏠 主菜单", "callback_data": "menu"}},
		})
		return
	}
	for i, r := range recs {
		var btns [][]map[string]string
		if i == len(recs)-1 {
			btns = [][]map[string]string{
				{{"text": "📊 今日简报", "callback_data": "report:today"}, {"text": "📅 昨日战报", "callback_data": "report:yesterday"}},
				{{"text": "🏠 返回主菜单", "callback_data": "menu"}},
			}
		}
		b.sendHTML(ctx, chatID, FormatDailyReportHTML(r, loc), btns)
	}
}

func nodeBadge(nodeType, status string) string {
	if status != "online" {
		return "⚪"
	}
	if nodeType == "proxy" {
		return "🟡"
	}
	return "🟢"
}

func nodeTypeEmoji(nodeType string) string {
	if nodeType == "proxy" {
		return "🟡"
	}
	return "🟢"
}

func nodeTypeLabel(nodeType, status string) string {
	b := nodeBadge(nodeType, status)
	if nodeType == "proxy" {
		return b + " 代理节点"
	}
	return b + " 机器节点"
}

func nodeStatusLabel(status, nodeType string) string {
	switch status {
	case "online":
		return "在线"
	case "unconfigured":
		return "待配置"
	case "pending":
		if nodeType == "proxy" {
			return "检测中"
		}
		return "未接入"
	default:
		if nodeType == "proxy" {
			return "连不上"
		}
		return "已离线"
	}
}

func featMark(on bool) string {
	if on {
		return "✅"
	}
	return "⬜"
}

func featSummary(dp config.ProfileConfig) string {
	var parts []string
	if dp.Maintenance.GoogleRemediationEnabled() {
		parts = append(parts, "纠偏")
	}
	if dp.Maintenance.IPMaintenanceEnabled() {
		parts = append(parts, "养护")
	}
	if dp.Probe.Enabled {
		parts = append(parts, "体检")
	}
	if dp.Probe.EnableDNSCheck {
		parts = append(parts, "DNS")
	}
	if dp.Probe.WatchIPChange {
		parts = append(parts, "监控")
	}
	if len(parts) == 0 {
		return "全关"
	}
	return strings.Join(parts, "·")
}

func (b *TelegramBot) renderNodes(ctx context.Context, chatID int64, tag string) {
	allNodes, _ := b.store.ListNodes(b.cfg.TenantID, tag)
	nodes := filterIPCareNodes(allNodes)
	var rows [][]map[string]string
	for _, n := range nodes {
		badge := nodeBadge(n.NodeType, n.Status)
		st := nodeStatusLabel(n.Status, n.NodeType)
		extra := ""
		if len(n.DesiredProfiles) > 0 {
			extra = " | " + featSummary(n.DesiredProfiles[0])
		}
		rows = append(rows, []map[string]string{
			{"text": fmt.Sprintf("%s %s [%s%s]", badge, n.Alias, st, extra), "callback_data": "node:" + n.ID},
		})
	}
	if tag != "" {
		rows = append(rows, []map[string]string{{"text": "🔍 批量体检本标签", "callback_data": "batch_probe:" + tag}})
	}
	rows = append(rows, []map[string]string{{"text": "➕ 添加节点", "callback_data": "add_menu"}, {"text": "🏠 主菜单", "callback_data": "menu"}})
	title := "🌍 <b>全部节点列表</b>\n<i>🟢 在线机器 · 🟡 在线代理 · ⚪ 未接入/连不上</i>"
	if tag != "" {
		title = fmt.Sprintf("🏷️ <b>标签 [%s] 节点列表</b>\n<i>🟢 在线机器 · 🟡 在线代理 · ⚪ 未接入/连不上</i>", tgEscape(tag))
	}
	if len(nodes) == 0 {
		title += "\n\n暂无节点，点击下方「➕ 添加节点」开始添加。"
	}
	b.sendHTML(ctx, chatID, title, rows)
}

func (b *TelegramBot) renderNodeDetail(ctx context.Context, chatID int64, nodeID string) {
	nodes, _ := b.store.ListNodes(b.cfg.TenantID, "")
	for _, n := range nodes {
		if n.ID != nodeID {
			continue
		}
		var sb strings.Builder
		fmt.Fprintf(&sb, "%s <b>%s</b> (<code>%s</code>)\n状态: <b>%s</b> | Rev #%d\n",
			nodeTypeLabel(n.NodeType, n.Status), tgEscape(n.Alias), tgEscape(n.ID), nodeStatusLabel(n.Status, n.NodeType), n.ConfigRevision)
		if n.NodeType == "agent" && len(n.DetectedIPs) > 0 {
			cleanIPs := make([]string, 0, len(n.DetectedIPs))
			for _, raw := range n.DetectedIPs {
				pub, _, _ := strings.Cut(raw, "@")
				if pub != "" {
					cleanIPs = append(cleanIPs, pub)
				}
			}
			if len(cleanIPs) > 0 {
				fmt.Fprintf(&sb, "公网出口 IP: <code>%s</code>\n", tgEscape(strings.Join(cleanIPs, ", ")))
			}
		}

		var rows [][]map[string]string
		// Show independent feature toggle buttons directly from DesiredProfiles!
		if len(n.DesiredProfiles) > 0 {
			dp := n.DesiredProfiles[0]
			regName := dp.Region.Name
			if regName == "" {
				regName = dp.Region.ID
			}
			if regName == "" {
				regName = dp.Region.Code
			}
			fmt.Fprintf(&sb, "目标区域: <code>%s</code>\n", tgEscape(regName))
			if n.NodeType == "proxy" && strings.TrimSpace(dp.Egress.ProxyURL) == "" {
				fmt.Fprintf(&sb, "\n⚠️ <b>尚未填写代理地址</b>，发送补填：\n<code>/setproxy %s socks5h://user:pass@ip:port</code>\n", tgEscape(n.ID))
			}

			gOn := dp.Maintenance.GoogleRemediationEnabled()
			ipOn := dp.Maintenance.IPMaintenanceEnabled()
			prOn := dp.Probe.Enabled
			dnsOn := dp.Probe.EnableDNSCheck
			wOn := dp.Probe.WatchIPChange
			nextBit := func(cur bool) string {
				if cur {
					return "0"
				}
				return "1"
			}
			rows = append(rows, []map[string]string{
				{"text": featMark(gOn) + " 谷歌纠偏", "callback_data": fmt.Sprintf("feat:%s:%s:google_remediation:%s", n.ID, dp.ID, nextBit(gOn))},
				{"text": featMark(ipOn) + " IP养护", "callback_data": fmt.Sprintf("feat:%s:%s:ip_maintenance:%s", n.ID, dp.ID, nextBit(ipOn))},
				{"text": featMark(prOn) + " 定时体检", "callback_data": fmt.Sprintf("feat:%s:%s:scheduled_probe:%s", n.ID, dp.ID, nextBit(prOn))},
			})
			rows = append(rows, []map[string]string{
				{"text": featMark(dnsOn) + " DNS检测", "callback_data": fmt.Sprintf("feat:%s:%s:dns_check:%s", n.ID, dp.ID, nextBit(dnsOn))},
				{"text": featMark(wOn) + " IP监控", "callback_data": fmt.Sprintf("feat:%s:%s:watch_ip_change:%s", n.ID, dp.ID, nextBit(wOn))},
			})
		} else if n.NodeType == "proxy" {
			fmt.Fprintf(&sb, "\n⚠️ <b>尚未填写代理信息</b>，发送补填：\n<code>/setproxy %s socks5h://user:pass@ip:port US-CA-Los_Angeles</code>\n", tgEscape(n.ID))
		}

		sb.WriteString("\n")
		for _, p := range n.Profiles {
			ipTag := p.ID
			if strings.Contains(p.CurrentIP, ":") {
				ipTag = "IPv6"
			} else if strings.Contains(p.CurrentIP, ".") {
				ipTag = "IPv4"
			}
			fmt.Fprintf(&sb, "• <b>%s</b> [<code>%s</code>] IP: <code>%s</code>\n  状态机: <code>%s</code> | 风险: <code>%d</code> | Google: <code>%s</code>\n",
				tgEscape(p.Name), tgEscape(p.EgressMode), tgEscape(p.CurrentIP), tgEscape(p.State), p.LatestRiskScore, tgEscape(p.LatestGoogleRegion))
			rows = append(rows, []map[string]string{
				{"text": "🔍 体检 " + ipTag, "callback_data": "probe:" + n.ID + ":" + p.ID},
				{"text": "🛡️ 纠偏 " + ipTag, "callback_data": "maint:" + n.ID + ":" + p.ID},
				{"text": "🌱 养护 " + ipTag, "callback_data": "ipmaint:" + n.ID + ":" + p.ID},
				{"text": "📊 战绩 " + ipTag, "callback_data": "report_prof:" + n.ID + ":" + p.ID},
			})
		}
		if n.NodeType == "agent" {
			rows = append(rows, []map[string]string{
				{"text": "⬆️ 更新子机", "callback_data": "update:" + n.ID},
				{"text": "📊 节点战报", "callback_data": "report_node:" + n.ID},
				{"text": "📋 安装命令", "callback_data": "install:" + n.ID},
				{"text": "🗑️ 删除", "callback_data": "del_ask:" + n.ID},
			})
		} else {
			rows = append(rows, []map[string]string{
				{"text": "📊 节点战报", "callback_data": "report_node:" + n.ID},
				{"text": "🗑️ 删除节点", "callback_data": "del_ask:" + n.ID},
			})
		}
		rows = append(rows, []map[string]string{{"text": "⬅️ 返回列表", "callback_data": "nodes"}, {"text": "🏠 主菜单", "callback_data": "menu"}})
		b.sendHTML(ctx, chatID, sb.String(), rows)
		return
	}
	b.sendHTML(ctx, chatID, "❌ 未找到该节点。", nil)
}

func (b *TelegramBot) renderRiskRank(ctx context.Context, chatID int64) {
	nodes, _ := b.store.ListNodes(b.cfg.TenantID, "")
	type item struct {
		badge string
		label string
		score int
		greg  string
	}
	var list []item
	for _, n := range nodes {
		for _, p := range n.Profiles {
			list = append(list, item{badge: nodeTypeEmoji(n.NodeType), label: n.Alias + "/" + p.ID, score: p.LatestRiskScore, greg: p.LatestGoogleRegion})
		}
	}
	sort.Slice(list, func(i, j int) bool { return list[i].score > list[j].score })
	var sb strings.Builder
	sb.WriteString("📊 <b>全局出口风险分排行 (高危在前)</b>\n\n")
	if len(list) == 0 {
		sb.WriteString("暂无已配置出口。")
	}
	for i, it := range list {
		if i >= 15 {
			break
		}
		fmt.Fprintf(&sb, "%d. %s <b>%s</b> — 风险 <code>%d</code> | Google <code>%s</code>\n", i+1, it.badge, tgEscape(it.label), it.score, tgEscape(it.greg))
	}
	b.sendHTML(ctx, chatID, sb.String(), [][]map[string]string{{{"text": "🏠 返回主菜单", "callback_data": "menu"}}})
}

func (b *TelegramBot) renderAlerts(ctx context.Context, chatID int64) {
	alerts, _ := b.store.ListAlerts(b.cfg.TenantID, 10)
	var sb strings.Builder
	sb.WriteString("🚨 <b>最近 10 条差异告警</b>\n\n")
	if len(alerts) == 0 {
		sb.WriteString("暂无告警，全网出口健康。")
	}
	for _, a := range alerts {
		fmt.Fprintf(&sb, "• [%s] <b>%s</b>\n  %s\n", tgEscape(a.Severity), tgEscape(a.Title), tgEscape(a.Message))
	}
	b.sendHTML(ctx, chatID, sb.String(), [][]map[string]string{{{"text": "🏠 返回主菜单", "callback_data": "menu"}}})
}

func (b *TelegramBot) sendHTML(ctx context.Context, chatID int64, htmlText string, buttons [][]map[string]string) {
	payload := map[string]any{
		"chat_id":                  chatID,
		"text":                     htmlText,
		"parse_mode":               "HTML",
		"disable_web_page_preview": true,
	}
	if len(buttons) > 0 {
		payload["reply_markup"] = map[string]any{"inline_keyboard": buttons}
	}
	b.callTG(ctx, "sendMessage", payload)
}

func (b *TelegramBot) answerCallback(ctx context.Context, cbID, text string) {
	b.callTG(ctx, "answerCallbackQuery", map[string]any{"callback_query_id": cbID, "text": text})
}

func (b *TelegramBot) callTG(ctx context.Context, method string, payload any) {
	raw, _ := json.Marshal(payload)
	base := strings.TrimRight(b.cfg.Telegram.APIBaseURL, "/")
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, fmt.Sprintf("%s/bot%s/%s", base, b.cfg.Telegram.BotToken, method), bytes.NewReader(raw))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := b.client.Do(req)
	if err != nil {
		return
	}
	_ = resp.Body.Close()
}

func splitPair(s string) (string, string) {
	a, b, _ := strings.Cut(s, ":")
	return a, b
}

func nonEmpty(v, fallback string) string {
	if strings.TrimSpace(v) == "" {
		return fallback
	}
	return v
}

func tgEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}
