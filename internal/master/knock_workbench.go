package master

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/security"
)

// knockWorkbenchCSP is applied ONLY to the authenticated 2FA self-service knock workbench page.
// It keeps zero Google / telemetry / font / frame leakage while permitting read-only, credential-less
// CORS requests to curated domestic & international IPv4/IPv6 echo probes.
const knockWorkbenchCSP = "default-src 'none'; " +
	"script-src 'unsafe-inline'; " +
	"style-src 'unsafe-inline'; " +
	"img-src 'self' data:; " +
	"font-src 'none'; " +
	"frame-src 'none'; " +
	"frame-ancestors 'none'; " +
	"base-uri 'self'; " +
	"form-action 'self'; " +
	"connect-src 'self' " +
	"https://v4.yinghualuo.cn https://v6.yinghualuo.cn " +
	"https://v4.ip.zxinc.org https://v6.ip.zxinc.org " +
	"https://ipv4.ddnspod.com " +
	"https://ipv4.ip.mir6.com https://ipv6.ip.mir6.com " +
	"https://4.ipw.cn https://6.ipw.cn " +
	"https://mesh.if.iqiyi.com " +
	"https://api4.ipify.org https://api6.ipify.org " +
	"https://api-ipv4.ip.sb https://api-ipv6.ip.sb https://api.ip.sb " +
	"https://ipv4.icanhazip.com https://ipv6.icanhazip.com " +
	"https://v4.ident.me https://v6.ident.me " +
	"https://v4.myip.la https://v6.myip.la " +
	"https://1.1.1.1 https://www.cloudflare.com " +
	"https://ipinfo.io https://ifconfig.me;"

type knockWorkbenchBootstrap struct {
	Token         string `json:"token"`
	Slug          string `json:"slug"`
	SessionAPI    string `json:"session_api"`
	BaseOrigin    string `json:"base_origin"`
	ServerIP      string `json:"server_ip"`
	WasBanned     bool   `json:"was_banned"`
	DefaultTTL    int    `json:"default_ttl"`
	MaxKeepIPs    int    `json:"max_keep_ips"`
	ExpiresAtUnix int64  `json:"expires_at_unix"`
	TTLSeconds    int    `json:"ttl_seconds"`
}

func (s *Server) serveKnockWorkbenchHTML(w http.ResponseWriter, r *http.Request, cfg StealthKnockConfig, sess *knockSession, client security.ClientInfo) {
	base := strings.TrimRight(s.resolvePublicBaseURL(r), "/")
	ttlSec := int(time.Until(sess.ExpiresAt).Seconds())
	if ttlSec < 1 {
		ttlSec = 60
	}
	boot := knockWorkbenchBootstrap{
		Token:         sess.Token,
		Slug:          cfg.PathSlug,
		SessionAPI:    fmt.Sprintf("/api/%s/_session", cfg.PathSlug),
		BaseOrigin:    base,
		ServerIP:      client.IP,
		WasBanned:     sess.WasBanned,
		DefaultTTL:    cfg.TTLHours,
		MaxKeepIPs:    cfg.MaxKeepIPs,
		ExpiresAtUnix: sess.ExpiresAt.Unix(),
		TTLSeconds:    ttlSec,
	}
	rawJSON, _ := json.Marshal(boot)
	// Prevent closing </script> breakout
	safeJSON := strings.ReplaceAll(string(rawJSON), "</", `<\/`)

	w.Header().Set("Content-Security-Policy", knockWorkbenchCSP)
	w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)

	html := strings.Replace(knockWorkbenchHTMLTemplate, "__KNOCK_BOOTSTRAP_JSON__", safeJSON, 1)
	_, _ = w.Write([]byte(html))
}

const knockWorkbenchHTMLTemplate = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0, viewport-fit=cover">
<meta name="referrer" content="no-referrer">
<title>OmniPulse · 2FA 自助 IP 扫描与加白工作台</title>
<style>
:root {
  --bg: #0b0f17;
  --surface: #121826;
  --surface-2: #182132;
  --border: rgba(148, 163, 184, 0.16);
  --border-strong: rgba(148, 163, 184, 0.28);
  --text: #e8edf5;
  --muted: #94a3b8;
  --accent: #e2a85c;
  --accent-bg: rgba(226, 168, 92, 0.14);
  --ok: #10b981;
  --ok-bg: rgba(16, 185, 129, 0.14);
  --danger: #f43f5e;
  --danger-bg: rgba(244, 63, 94, 0.14);
  --warn: #f59e0b;
  --warn-bg: rgba(245, 158, 11, 0.14);
  --info: #38bdf8;
  --info-bg: rgba(56, 189, 248, 0.14);
  --radius: 12px;
  --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  background: radial-gradient(circle at 12% 0%, rgba(226,168,92,0.09), transparent 36%), var(--bg);
  color: var(--text);
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "PingFang SC", "Microsoft YaHei", sans-serif;
  line-height: 1.5;
  min-height: 100vh;
  padding-bottom: 92px;
}
.wrap {
  max-width: 960px;
  margin: 0 auto;
  padding: 20px 16px 32px;
}
.topbar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  margin-bottom: 16px;
}
.brand {
  display: flex;
  align-items: center;
  gap: 12px;
}
.logo {
  width: 40px;
  height: 40px;
  border-radius: 10px;
  background: linear-gradient(135deg, #e2a85c, #b77729);
  color: #111;
  font-weight: 800;
  display: flex;
  align-items: center;
  justify-content: center;
  letter-spacing: -0.03em;
  flex-shrink: 0;
}
.brand h1 {
  margin: 0;
  font-size: 18px;
  font-weight: 700;
}
.brand .sub {
  font-size: 12.5px;
  color: var(--muted);
}
.btn-row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}
.btn {
  appearance: none;
  border: 1px solid var(--border-strong);
  background: var(--surface-2);
  color: var(--text);
  border-radius: 8px;
  padding: 7px 12px;
  font-size: 13px;
  font-weight: 500;
  cursor: pointer;
  display: inline-flex;
  align-items: center;
  gap: 6px;
  text-decoration: none;
  transition: border-color .15s, background .15s, opacity .15s;
}
.btn:hover:not(:disabled) { border-color: var(--accent); background: #1e293d; }
.btn:disabled { opacity: 0.45; cursor: not-allowed; }
.btn.primary {
  background: var(--accent);
  border-color: var(--accent);
  color: #111317;
  font-weight: 700;
}
.btn.primary:hover:not(:disabled) { filter: brightness(1.06); }
.btn.ok { background: var(--ok-bg); border-color: rgba(16,185,129,0.45); color: #6ee7b7; }
.btn.accent { background: var(--accent-bg); border-color: rgba(226,168,92,0.45); color: #f6cf92; }
.btn.danger { background: var(--danger-bg); border-color: rgba(244,63,94,0.45); color: #fda4af; }
.btn.sm { padding: 5px 10px; font-size: 12px; }
.badge {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  padding: 2px 8px;
  border-radius: 999px;
  font-size: 11.5px;
  font-weight: 600;
  background: rgba(148,163,184,0.14);
  color: var(--muted);
  white-space: nowrap;
}
.badge.ok { background: var(--ok-bg); color: #6ee7b7; }
.badge.danger { background: var(--danger-bg); color: #fda4af; }
.badge.warn { background: var(--warn-bg); color: #fcd34d; }
.badge.info { background: var(--info-bg); color: #7dd3fc; }
.badge.accent { background: var(--accent-bg); color: #f6cf92; }
.mono { font-family: var(--mono); }
.banner {
  border-radius: var(--radius);
  padding: 12px 14px;
  margin-bottom: 14px;
  font-size: 13px;
  border: 1px solid var(--border);
  background: var(--surface);
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 12px;
}
.banner.rescue {
  border-color: rgba(244, 63, 94, 0.45);
  background: linear-gradient(90deg, rgba(244, 63, 94, 0.14), rgba(18, 24, 38, 0.95));
}
.banner.expired {
  border-color: rgba(245, 158, 11, 0.5);
  background: rgba(245, 158, 11, 0.12);
}
.panel {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  margin-bottom: 14px;
  overflow: hidden;
}
.panel-head {
  padding: 11px 14px;
  border-bottom: 1px solid var(--border);
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  background: rgba(255,255,255,0.015);
}
.panel-title {
  font-size: 14px;
  font-weight: 700;
  display: flex;
  align-items: center;
  gap: 8px;
}
.panel-body {
  padding: 14px;
}
.opts-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
  gap: 12px;
  align-items: end;
}
.field label {
  display: block;
  font-size: 12px;
  color: var(--muted);
  margin-bottom: 5px;
}
.input, select, textarea {
  width: 100%;
  background: var(--bg);
  border: 1px solid var(--border-strong);
  color: var(--text);
  border-radius: 8px;
  padding: 8px 10px;
  font-size: 13px;
  outline: none;
}
.input:focus, select:focus, textarea:focus {
  border-color: var(--accent);
}
.check-line {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  font-size: 13px;
  cursor: pointer;
  user-select: none;
  padding: 8px 0;
}
.check-line input { width: 16px; height: 16px; accent-color: var(--accent); cursor: pointer; }
.scan-bar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  font-size: 12.5px;
  color: var(--muted);
  margin-bottom: 10px;
}
.progress-track {
  height: 4px;
  background: rgba(148,163,184,0.14);
  border-radius: 999px;
  overflow: hidden;
  margin-bottom: 12px;
}
.progress-fill {
  height: 100%;
  width: 0%;
  background: linear-gradient(90deg, var(--accent), #38bdf8);
  transition: width .2s ease;
}
.ip-list {
  display: flex;
  flex-direction: column;
  gap: 10px;
}
.ip-card {
  border: 1px solid var(--border);
  border-left: 3px solid var(--border-strong);
  border-radius: 10px;
  background: var(--surface-2);
  padding: 12px 14px;
  display: flex;
  flex-wrap: wrap;
  align-items: flex-start;
  justify-content: space-between;
  gap: 12px;
  transition: border-color .15s, background .15s;
}
.ip-card.selected {
  border-color: rgba(226,168,92,0.55);
  background: rgba(226,168,92,0.06);
}
.ip-card.is-banned {
  border-left-color: var(--danger);
}
.ip-card.is-whitelisted {
  border-left-color: var(--ok);
}
.ip-left {
  display: flex;
  align-items: flex-start;
  gap: 11px;
  min-width: 0;
  flex: 1 1 320px;
}
.ip-cb {
  width: 18px;
  height: 18px;
  margin-top: 3px;
  accent-color: var(--accent);
  cursor: pointer;
  flex-shrink: 0;
}
.ip-main { min-width: 0; flex: 1; }
.ip-addr-row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  margin-bottom: 6px;
}
.ip-addr {
  font-family: var(--mono);
  font-size: 15.5px;
  font-weight: 700;
  word-break: break-all;
}
.tags-row {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  margin-bottom: 6px;
}
.meta-line {
  font-size: 12px;
  color: var(--muted);
}
.cidr-pills {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
  margin-top: 8px;
}
.pill {
  border: 1px solid var(--border-strong);
  background: var(--bg);
  color: var(--muted);
  border-radius: 6px;
  padding: 3px 8px;
  font-size: 11.5px;
  font-family: var(--mono);
  cursor: pointer;
}
.pill.active {
  border-color: var(--accent);
  color: #f6cf92;
  background: var(--accent-bg);
  font-weight: 600;
}
.ip-actions {
  display: flex;
  flex-direction: column;
  align-items: flex-end;
  gap: 6px;
  flex-shrink: 0;
}
.probe-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(210px, 1fr));
  gap: 6px;
  margin-top: 10px;
}
.probe-chip {
  font-size: 11.5px;
  padding: 5px 8px;
  border-radius: 7px;
  background: rgba(11,15,23,0.65);
  border: 1px solid var(--border);
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 6px;
}
.probe-chip .st-ok { color: #6ee7b7; font-family: var(--mono); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; max-width: 120px; }
.probe-chip .st-fail { color: var(--muted); }
.probe-chip .st-run { color: #fcd34d; }
details summary {
  cursor: pointer;
  color: var(--muted);
  font-size: 12.5px;
  user-select: none;
}
pre.codebox {
  margin: 8px 0 0;
  padding: 10px 12px;
  border-radius: 8px;
  background: var(--bg);
  border: 1px solid var(--border);
  font-family: var(--mono);
  font-size: 12px;
  color: #cbd5e1;
  overflow-x: auto;
  white-space: pre-wrap;
  word-break: break-all;
}
.sticky-bar {
  position: fixed;
  left: 0;
  right: 0;
  bottom: 0;
  background: rgba(11, 15, 23, 0.94);
  backdrop-filter: blur(10px);
  border-top: 1px solid var(--border-strong);
  padding: 11px 16px;
  z-index: 50;
}
.sticky-inner {
  max-width: 960px;
  margin: 0 auto;
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
}
.toast-wrap {
  position: fixed;
  top: 14px;
  right: 14px;
  z-index: 99;
  display: flex;
  flex-direction: column;
  gap: 8px;
  max-width: 360px;
}
.toast {
  padding: 10px 13px;
  border-radius: 9px;
  font-size: 13px;
  border: 1px solid var(--border-strong);
  background: #162033;
  color: var(--text);
  box-shadow: 0 8px 24px rgba(0,0,0,0.45);
}
.toast.ok { border-color: rgba(16,185,129,0.55); background: #0f2922; color: #a7f3d0; }
.toast.err { border-color: rgba(244,63,94,0.55); background: #2c121a; color: #fecdd3; }
.toast.warn { border-color: rgba(245,158,11,0.55); background: #2b210e; color: #fde68a; }
.empty-box {
  text-align: center;
  padding: 28px 16px;
  color: var(--muted);
  font-size: 13px;
}
@media (max-width: 640px) {
  .ip-actions { width: 100%; flex-direction: row; justify-content: flex-end; }
  .sticky-inner { justify-content: space-between; }
}
</style>
</head>
<body>
<div id="toastWrap" class="toast-wrap" aria-live="polite"></div>
<div class="wrap">
  <div class="topbar">
    <div class="brand">
      <div class="logo">OP</div>
      <div>
        <h1>🔐 2FA 自助 IP 扫描与加白工作台</h1>
        <div class="sub">
          2FA 校验已通过 · <span id="countdownBadge" class="badge accent">⏳ 剩余 --:--</span>
          <span class="badge" style="margin-left:4px">动态保留上限 <span id="maxKeepLabel">10</span> 条</span>
        </div>
      </div>
    </div>
    <div class="btn-row">
      <button type="button" id="btnRescan" class="btn">🔄 重新扫描全部 IP</button>
      <a href="/" class="btn ok">🌐 进入面板</a>
      <button type="button" id="btnRevoke" class="btn danger">🔒 销毁会话</button>
    </div>
  </div>

  <div id="rescueBanner" class="banner rescue" style="display:none">
    <div>
      <strong>🛡️ 黑名单自救模式已触发</strong><br>
      <span style="color:#fecdd3">检测到你当前访问来源 IP（<code class="mono" id="rescueIP"></code>）处于黑名单封禁中，已凭有效 2FA 临时放行进入本工作台。勾选下方需要放行的 IP 点击添加，将立即加白并同步全网解封。</span>
    </div>
  </div>

  <div id="expiredBanner" class="banner expired" style="display:none">
    <div>
      <strong>⏳ 当前临时会话已结束</strong><br>
      <span style="color:#fde68a">请使用新的 6 位 2FA 验证码重新访问敲门链接以开启新会话。</span>
    </div>
  </div>

  <div class="panel">
    <div class="panel-head">
      <div class="panel-title">⚙️ 加白参数设置</div>
      <span class="badge info">全网防火墙实时同步</span>
    </div>
    <div class="panel-body">
      <div class="opts-grid">
        <div class="field">
          <label for="optMode">白名单类型</label>
          <select id="optMode">
            <option value="knock">🔐 2FA 动态敲门（受有效期与上限管理）</option>
            <option value="static">🛡️ 永久静态白名单（永不过期、不自动淘汰）</option>
          </select>
        </div>
        <div class="field" id="ttlWrap">
          <label for="optTTL">动态敲门有效期</label>
          <select id="optTTL">
            <option value="default">沿用系统默认</option>
            <option value="1">1 小时</option>
            <option value="6">6 小时</option>
            <option value="24">24 小时（1 天）</option>
            <option value="168">7 天（168 小时）</option>
            <option value="720">30 天（720 小时）</option>
            <option value="0">永久有效（仅随上限滚动）</option>
          </select>
        </div>
        <div class="field">
          <label for="optRemark">统一备注（可选，留空自动按通道标注）</label>
          <input id="optRemark" class="input" placeholder="如：家里宽带 / 台湾住宅 / 手机5G">
        </div>
      </div>
      <div style="margin-top:8px;display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:8px">
        <label class="check-line">
          <input type="checkbox" id="optUnban" checked>
          <span>🔓 加白同时自动移出全局黑名单（立即刷新全网节点 nftables，秒级恢复连通）</span>
        </label>
      </div>
    </div>
  </div>

  <div class="panel">
    <div class="panel-head">
      <div class="panel-title">
        📡 自动扫描到的所有出口 IP
        <span id="foundCountBadge" class="badge accent">0 个</span>
      </div>
      <div class="btn-row">
        <button type="button" id="btnSelectAll" class="btn sm accent">全选</button>
        <button type="button" id="btnSelectBanned" class="btn sm danger">勾选被封 IP</button>
        <button type="button" id="btnSelectUnwhitelisted" class="btn sm">勾选未加白</button>
        <button type="button" id="btnSelectClear" class="btn sm">清空勾选</button>
      </div>
    </div>
    <div class="panel-body">
      <div class="scan-bar">
        <span id="scanStatusText">正在并发扫描国内直连 IPv4/IPv6、海外代理/住宅 IPv4/IPv6、Cloudflare 与 WebRTC 出口…</span>
        <span id="scanProgressText" class="mono">探测源 0 / 0</span>
      </div>
      <div class="progress-track"><div id="scanProgressFill" class="progress-fill"></div></div>
      <div id="ipCards" class="ip-list">
        <div class="empty-box">正在探测中，请稍候…</div>
      </div>
      <details style="margin-top:14px">
        <summary>查看各探测通道明细（无 Cookie / 无 Referer，纯只读检测）</summary>
        <div id="probeDetails" class="probe-grid"></div>
      </details>
    </div>
  </div>

  <div class="panel">
    <div class="panel-head">
      <div class="panel-title">✍️ 手动补充添加 IP / CIDR</div>
      <span class="badge">支持 IPv4 / IPv6 / 网段（如 /24、/64、/56）</span>
    </div>
    <div class="panel-body">
      <div class="field" style="margin-bottom:10px">
        <label for="manualIPs">输入一个或多个 IP / 网段（逗号、空格或换行分隔，例如其他浏览器的住宅 IP 或宽带前缀）</label>
        <textarea id="manualIPs" rows="2" class="mono" placeholder="例：2001:db8:abcd:100::/56, 203.0.113.10"></textarea>
      </div>
      <div style="display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:8px">
        <span class="meta-line">提示：按上方已选的白名单类型、有效期和自动解封选项提交。</span>
        <button type="button" id="btnManualAdd" class="btn primary">＋ 手动加入白名单</button>
      </div>
    </div>
  </div>

  <div class="panel">
    <div class="panel-head">
      <div class="panel-title">⚡ 完整敲门链接与本地自动敲门助手</div>
      <span class="badge info">Win / Linux / Termux</span>
    </div>
    <div class="panel-body" style="display:flex;flex-direction:column;gap:10px">
      <div style="display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:8px;padding:10px 12px;border-radius:8px;background:var(--bg);border:1px solid var(--border)">
        <div style="font-size:12.5px;min-width:0;word-break:break-all">
          <span class="meta-line">完整敲门链接：</span>
          <code id="fullKnockUrlText" class="mono" style="color:var(--accent)"></code>
        </div>
        <div class="btn-row">
          <button type="button" id="btnCopyKnockFull" class="btn sm">📋 复制完整链接</button>
        </div>
      </div>
      <div style="display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:8px;padding:10px 12px;border-radius:8px;background:var(--bg);border:1px solid var(--border)">
        <div style="font-size:12.5px;min-width:0;word-break:break-all">
          <span class="meta-line">本地 Web 定时助手（安全加密存密钥 · 含脚本与文档）：</span><br>
          <a id="helperRepoLink" href="https://github.com/HANLINGVABCN/omnipulse/tree/main/tools/knock-helper" target="_blank" rel="noopener noreferrer" class="mono" style="color:var(--info);text-decoration:underline">https://github.com/HANLINGVABCN/omnipulse/tree/main/tools/knock-helper</a>
        </div>
        <div class="btn-row">
          <button type="button" id="btnCopyHelperRepo" class="btn sm">📋 复制仓库链接</button>
          <a href="https://github.com/HANLINGVABCN/omnipulse/tree/main/tools/knock-helper" target="_blank" rel="noopener noreferrer" class="btn sm accent">打开 GitHub ↗</a>
        </div>
      </div>
    </div>
  </div>
</div>

<div class="sticky-bar">
  <div class="sticky-inner">
    <div style="font-size:13px">
      已勾选 <strong id="selectedCount" style="color:var(--accent)">0</strong> 项
      <span id="selectedHint" class="meta-line" style="margin-left:6px">请手动勾选要放行的 IP 或直接点单卡右侧按钮</span>
    </div>
    <div class="btn-row">
      <button type="button" id="btnApplySelected" class="btn primary" disabled>✅ 将勾选 IP 加入白名单</button>
    </div>
  </div>
</div>

<script>
(() => {
  const BOOT = __KNOCK_BOOTSTRAP_JSON__;
  const state = {
    sessionAlive: true,
    ipMap: new Map(),      // ip -> { ip, family, channels: Set, geo: string, inspect: obj|null, selectedCidr: ip, checked: bool, busy: bool }
    probeStates: [],
    inspectTimer: null,
    scanning: false,
  };

  function esc(s) {
    return String(s == null ? '' : s)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  }

  function toast(msg, kind = 'info') {
    const box = document.getElementById('toastWrap');
    const el = document.createElement('div');
    el.className = 'toast ' + (kind || '');
    el.textContent = msg;
    box.appendChild(el);
    setTimeout(() => { el.style.opacity = '0'; setTimeout(() => el.remove(), 220); }, 3600);
  }

  function isValidIPv4(s) {
    if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(s)) return false;
    return s.split('.').every(n => Number(n) >= 0 && Number(n) <= 255);
  }
  function isValidIPv6(s) {
    if (!s || !s.includes(':') || /[^0-9a-fA-F:]/.test(s)) return false;
    if ((s.match(/::/g) || []).length > 1) return false;
    const parts = s.split(':').filter(Boolean);
    return parts.length >= 1 && parts.length <= 8 && parts.every(p => p.length <= 4);
  }
  function isNonRoutable(ip) {
    if (isValidIPv4(ip)) {
      const p = ip.split('.').map(Number);
      if (p[0] === 0 || p[0] === 127) return true;
      if (p[0] === 169 && p[1] === 254) return true;
      if (p[0] >= 224) return true;
      return false;
    }
    const low = ip.toLowerCase();
    return low === '::' || low === '::1' || low.startsWith('fe80:') || low.startsWith('ff');
  }
  function isPrivateLAN(ip) {
    if (isNonRoutable(ip)) return true;
    if (isValidIPv4(ip)) {
      const p = ip.split('.').map(Number);
      if (p[0] === 10) return true;
      if (p[0] === 172 && p[1] >= 16 && p[1] <= 31) return true;
      if (p[0] === 192 && p[1] === 168) return true;
      if (p[0] === 100 && p[1] >= 64 && p[1] <= 127) return true;
      return false;
    }
    const low = ip.toLowerCase();
    return low.startsWith('fc') || low.startsWith('fd');
  }
  function normalizeIP(raw) {
    const s = String(raw || '').trim().replace(/^\[|\]$/g, '');
    if (isValidIPv4(s)) return { ip: s, family: 'v4' };
    if (isValidIPv6(s)) return { ip: s.toLowerCase(), family: 'v6' };
    return null;
  }

  function channelBadgeClass(ch) {
    if (ch.includes('国内直连')) return 'ok';
    if (ch.includes('海外') || ch.includes('代理') || ch.includes('住宅')) return 'info';
    if (ch.includes('面板来源')) return 'accent';
    if (ch.includes('WebRTC')) return 'warn';
    return '';
  }

  function recordDiscoveredIP(rawIP, channelLabel, geoHint) {
    const norm = normalizeIP(rawIP);
    if (!norm || isNonRoutable(norm.ip)) return false;
    let entry = state.ipMap.get(norm.ip);
    if (!entry) {
      entry = {
        ip: norm.ip,
        family: norm.family,
        channels: new Set(),
        geo: '',
        inspect: null,
        selectedCidr: norm.ip,
        checked: false,
        busy: false,
      };
      state.ipMap.set(norm.ip, entry);
    }
    if (channelLabel) entry.channels.add(channelLabel);
    if (geoHint && (!entry.geo || geoHint.length > entry.geo.length)) {
      entry.geo = geoHint;
    }
    renderIPCards();
    scheduleInspect();
    return true;
  }

  async function fetchProbeText(url, timeoutMs = 5000) {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), timeoutMs);
    try {
      const resp = await fetch(url, {
        method: 'GET',
        mode: 'cors',
        credentials: 'omit',
        cache: 'no-store',
        referrerPolicy: 'no-referrer',
        signal: ctrl.signal,
      });
      if (!resp.ok) throw new Error('HTTP ' + resp.status);
      return await resp.text();
    } finally {
      clearTimeout(timer);
    }
  }

  function parseTrace(text) {
    const mIP = text.match(/^ip=(.+)$/m);
    const mLoc = text.match(/^loc=(.+)$/m);
    return {
      ip: mIP ? mIP[1].trim() : '',
      geo: mLoc ? 'CF · ' + mLoc[1].trim() : '',
    };
  }

  function parsePlainIP(text) {
    const first = String(text || '').trim().split(/\s+/)[0] || '';
    return { ip: first, geo: '' };
  }

  const PROBES = [
    // Domestic Direct IPv4
    { id: 'cn_v4_yhl', label: '国内直连 IPv4 (樱花落)', channel: '国内直连 IPv4', url: 'https://v4.yinghualuo.cn/bejson', parse: t => { const d = JSON.parse(t); return { ip: d.ip, geo: d.location || '' }; } },
    { id: 'cn_v4_ddns', label: '国内直连 IPv4 (DNSPod)', channel: '国内直连 IPv4', url: 'https://ipv4.ddnspod.com/', parse: parsePlainIP },
    { id: 'cn_v4_zx', label: '国内直连 IPv4 (ZXInc)', channel: '国内直连 IPv4', url: 'https://v4.ip.zxinc.org/getip', parse: parsePlainIP },
    { id: 'cn_v4_iqiyi', label: '国内直连 IPv4 (爱奇艺)', channel: '国内直连 IPv4', url: 'https://mesh.if.iqiyi.com/aid/ip/info?version=1.1.1', parse: t => { const d = (JSON.parse(t) || {}).data || {}; const geo = [d.country, d.province, d.city, d.isp].filter(Boolean).join(' '); return { ip: d.ip || '', geo }; } },
    { id: 'cn_v4_mir6', label: '国内直连 IPv4 (Mir6)', channel: '国内直连 IPv4', url: 'https://ipv4.ip.mir6.com/', parse: parsePlainIP },
    { id: 'cn_v4_ipw', label: '国内直连 IPv4 (IPW)', channel: '国内直连 IPv4', url: 'https://4.ipw.cn/', parse: parsePlainIP },

    // Domestic Direct IPv6
    { id: 'cn_v6_yhl', label: '国内直连 IPv6 (樱花落)', channel: '国内直连 IPv6', url: 'https://v6.yinghualuo.cn/bejson', parse: t => { const d = JSON.parse(t); return { ip: d.ip, geo: d.location || '' }; } },
    { id: 'cn_v6_zx', label: '国内直连 IPv6 (ZXInc)', channel: '国内直连 IPv6', url: 'https://v6.ip.zxinc.org/getip', parse: parsePlainIP },
    { id: 'cn_v6_mir6', label: '国内直连 IPv6 (Mir6)', channel: '国内直连 IPv6', url: 'https://ipv6.ip.mir6.com/', parse: parsePlainIP },
    { id: 'cn_v6_ipw', label: '国内直连 IPv6 (IPW)', channel: '国内直连 IPv6', url: 'https://6.ipw.cn/', parse: parsePlainIP },

    // Overseas / Proxy / Residential IPv4
    { id: 'px_v4_ipify', label: '海外/代理 IPv4 (ipify)', channel: '海外/代理 IPv4', url: 'https://api4.ipify.org?format=json', parse: t => ({ ip: (JSON.parse(t) || {}).ip || '', geo: '' }) },
    { id: 'px_v4_ipsb', label: '海外/代理 IPv4 (ip.sb)', channel: '海外/代理 IPv4', url: 'https://api-ipv4.ip.sb/ip', parse: parsePlainIP },
    { id: 'px_v4_ican', label: '海外/代理 IPv4 (icanhazip)', channel: '海外/代理 IPv4', url: 'https://ipv4.icanhazip.com/', parse: parsePlainIP },
    { id: 'px_v4_ident', label: '海外/代理 IPv4 (ident.me)', channel: '海外/代理 IPv4', url: 'https://v4.ident.me/', parse: parsePlainIP },
    { id: 'px_v4_cf', label: 'Cloudflare IPv4 (1.1.1.1)', channel: '海外/代理 IPv4', url: 'https://1.1.1.1/cdn-cgi/trace', parse: parseTrace },
    { id: 'px_v4_ipinfo', label: '海外/代理 IPv4 (ipinfo)', channel: '海外/代理 IPv4', url: 'https://ipinfo.io/ip', parse: parsePlainIP },
    { id: 'px_v4_myip', label: '海外/代理 IPv4 (myip.la)', channel: '海外/代理 IPv4', url: 'https://v4.myip.la/', parse: parsePlainIP },

    // Overseas / Proxy / Residential IPv6
    { id: 'px_v6_ipify', label: '海外/代理 IPv6 (ipify)', channel: '海外/代理 IPv6', url: 'https://api6.ipify.org?format=json', parse: t => ({ ip: (JSON.parse(t) || {}).ip || '', geo: '' }) },
    { id: 'px_v6_ipsb', label: '海外/代理 IPv6 (ip.sb)', channel: '海外/代理 IPv6', url: 'https://api-ipv6.ip.sb/ip', parse: parsePlainIP },
    { id: 'px_v6_ican', label: '海外/代理 IPv6 (icanhazip)', channel: '海外/代理 IPv6', url: 'https://ipv6.icanhazip.com/', parse: parsePlainIP },
    { id: 'px_v6_ident', label: '海外/代理 IPv6 (ident.me)', channel: '海外/代理 IPv6', url: 'https://v6.ident.me/', parse: parsePlainIP },
    { id: 'px_v6_myip', label: '海外/代理 IPv6 (myip.la)', channel: '海外/代理 IPv6', url: 'https://v6.myip.la/', parse: parsePlainIP },

    // Overseas GeoIP & Dual-stack enrichment
    { id: 'geo_ipsb', label: '海外 GeoIP (ip.sb)', channel: '海外/代理出口', url: 'https://api.ip.sb/geoip', parse: t => { const d = JSON.parse(t) || {}; const geo = [d.country_code || d.country, d.city || d.region, d.organization || d.isp].filter(Boolean).join(' · '); return { ip: d.ip || '', geo }; } },
    { id: 'geo_cf', label: 'Cloudflare 双栈', channel: '海外/代理出口', url: 'https://www.cloudflare.com/cdn-cgi/trace', parse: parseTrace },
    { id: 'geo_ifcfg', label: '海外双栈 (ifconfig.me)', channel: '海外/代理出口', url: 'https://ifconfig.me/ip', parse: parsePlainIP },
  ];

  async function probeWebRTC() {
    if (typeof RTCPeerConnection === 'undefined') return [];
    return new Promise((resolve) => {
      const found = new Set();
      let done = false;
      let pc = null;
      const finish = () => {
        if (done) return;
        done = true;
        try { if (pc) pc.close(); } catch {}
        resolve(Array.from(found));
      };
      const timer = setTimeout(finish, 3200);
      try {
        pc = new RTCPeerConnection({
          iceServers: [
            { urls: 'stun:stun.cloudflare.com:3478' },
            { urls: 'stun:stun.miwifi.com:3478' },
          ],
        });
        pc.createDataChannel('op-probe');
        pc.onicecandidate = (ev) => {
          if (!ev || !ev.candidate || !ev.candidate.candidate) {
            clearTimeout(timer);
            finish();
            return;
          }
          const cand = ev.candidate.candidate;
          const parts = cand.split(' ');
          if (parts.length >= 5) {
            const addr = parts[4];
            if (addr && !addr.endsWith('.local')) {
              const norm = normalizeIP(addr);
              if (norm && !isPrivateLAN(norm.ip)) {
                found.add(norm.ip);
              }
            }
          }
        };
        pc.createOffer().then(o => pc.setLocalDescription(o)).catch(() => { clearTimeout(timer); finish(); });
      } catch {
        clearTimeout(timer);
        finish();
      }
    });
  }

  function renderProbeDetails() {
    const host = document.getElementById('probeDetails');
    host.innerHTML = state.probeStates.map(p => {
      let cls = 'st-run', txt = '探测中…';
      if (p.status === 'ok') { cls = 'st-ok'; txt = p.ip || 'OK'; }
      else if (p.status === 'fail') { cls = 'st-fail'; txt = '无响应/不支持'; }
      return '<div class="probe-chip"><span>' + esc(p.label) + '</span><span class="' + cls + '" title="' + esc(txt) + '">' + esc(txt) + '</span></div>';
    }).join('');
  }

  function updateScanProgress() {
    const total = state.probeStates.length;
    const finished = state.probeStates.filter(p => p.status !== 'running').length;
    document.getElementById('scanProgressText').textContent = '探测源 ' + finished + ' / ' + total;
    document.getElementById('scanProgressFill').style.width = total ? Math.round((finished / total) * 100) + '%' : '0%';
    if (finished >= total && total > 0) {
      document.getElementById('scanStatusText').textContent = '扫描完成 · 共识别到 ' + state.ipMap.size + ' 个不重复公网出口 IP（请按需手动勾选或点击单卡按钮添加）';
    }
  }

  async function runAllScans() {
    if (state.scanning) return;
    state.scanning = true;
    document.getElementById('btnRescan').disabled = true;
    document.getElementById('scanStatusText').textContent = '正在并发扫描国内直连 IPv4/IPv6、海外代理/住宅 IPv4/IPv6、Cloudflare 与 WebRTC 出口…';

    // Always seed the server-seen source IP first
    if (BOOT.server_ip) {
      recordDiscoveredIP(BOOT.server_ip, '面板来源', '');
    }

    state.probeStates = PROBES.map(p => ({ id: p.id, label: p.label, status: 'running', ip: '' }));
    state.probeStates.push({ id: 'webrtc', label: 'WebRTC UDP 辅助', status: 'running', ip: '' });
    renderProbeDetails();
    updateScanProgress();

    const tasks = PROBES.map(async (p, idx) => {
      try {
        const text = await fetchProbeText(p.url, 5000);
        const parsed = p.parse(text) || {};
        const norm = normalizeIP(parsed.ip);
        if (norm && !isNonRoutable(norm.ip)) {
          state.probeStates[idx].status = 'ok';
          state.probeStates[idx].ip = norm.ip;
          recordDiscoveredIP(norm.ip, p.channel, parsed.geo || '');
        } else {
          state.probeStates[idx].status = 'fail';
        }
      } catch {
        state.probeStates[idx].status = 'fail';
      }
      renderProbeDetails();
      updateScanProgress();
    });

    const rtcIdx = state.probeStates.length - 1;
    tasks.push(probeWebRTC().then(ips => {
      if (ips.length > 0) {
        state.probeStates[rtcIdx].status = 'ok';
        state.probeStates[rtcIdx].ip = ips.join(', ');
        ips.forEach(ip => recordDiscoveredIP(ip, 'WebRTC 探测', ''));
      } else {
        state.probeStates[rtcIdx].status = 'fail';
      }
      renderProbeDetails();
      updateScanProgress();
    }));

    await Promise.allSettled(tasks);
    state.scanning = false;
    document.getElementById('btnRescan').disabled = !state.sessionAlive;
    await inspectAllDiscovered();
  }

  function scheduleInspect() {
    if (state.inspectTimer) clearTimeout(state.inspectTimer);
    state.inspectTimer = setTimeout(() => { inspectAllDiscovered(); }, 280);
  }

  async function callSessionAPI(action, payload) {
    if (!state.sessionAlive) {
      throw new Error('会话已结束，请用新的 2FA 码重新打开链接');
    }
    const resp = await fetch(BOOT.session_api + '/' + action, {
      method: 'POST',
      credentials: 'omit',
      cache: 'no-store',
      headers: {
        'Content-Type': 'application/json',
        'X-Knock-Token': BOOT.token,
      },
      body: JSON.stringify(payload || {}),
    });
    if (!resp.ok) {
      if (resp.status === 403 || resp.status === 404) {
        markSessionExpired();
        throw new Error('本次 2FA 临时会话已过期或被销毁，请用新的 2FA 码重新打开链接');
      }
      let msg = 'HTTP ' + resp.status;
      try { const j = await resp.json(); if (j && j.error) msg = j.error; } catch {}
      throw new Error(msg);
    }
    return resp.json();
  }

  async function inspectAllDiscovered() {
    const ips = Array.from(state.ipMap.keys());
    if (!ips.length || !state.sessionAlive) return;
    try {
      const data = await callSessionAPI('inspect', { ips });
      if (data && Array.isArray(data.items)) {
        for (const it of data.items) {
          const entry = state.ipMap.get(it.ip);
          if (entry) {
            entry.inspect = it;
          }
        }
        renderIPCards();
      }
    } catch {
      // ignore transient errors during background inspect
    }
  }

  function getSelectedApplyOptions() {
    const mode = document.getElementById('optMode').value || 'knock';
    const ttlVal = document.getElementById('optTTL').value;
    const remark = document.getElementById('optRemark').value.trim();
    const unban = !!document.getElementById('optUnban').checked;
    const opts = { mode, unban };
    if (mode === 'knock' && ttlVal !== 'default') {
      opts.ttl_hours = Number(ttlVal);
    }
    if (remark) opts.remark = remark;
    return opts;
  }

  function buildAutoRemark(entry, cidr) {
    const manual = document.getElementById('optRemark').value.trim();
    if (manual) return manual;
    const chs = Array.from(entry.channels);
    const base = chs.length ? chs.slice(0, 2).join('+') : (entry.family === 'v6' ? 'IPv6' : 'IPv4');
    const suffix = cidr.includes('/') ? ' [' + cidr.split('/')[1] + '段]' : '';
    const geo = entry.geo ? ' · ' + entry.geo : '';
    return ('2FA自助: ' + base + suffix + geo).slice(0, 120);
  }

  function cidrPillLabel(cidr, family) {
    if (!cidr.includes('/')) return family === 'v6' ? '单 IP (/128)' : '单 IP (/32)';
    return '/' + cidr.split('/')[1] + ' 网段';
  }

  function renderIPCards() {
    const host = document.getElementById('ipCards');
    const list = Array.from(state.ipMap.values());
    document.getElementById('foundCountBadge').textContent = list.length + ' 个';

    // Sort priority: banned first -> unwhitelisted -> whitelisted; v6/v4 clear grouping
    list.sort((a, b) => {
      const aBan = a.inspect && a.inspect.banned ? 1 : 0;
      const bBan = b.inspect && b.inspect.banned ? 1 : 0;
      if (aBan !== bBan) return bBan - aBan;
      const aWL = a.inspect && a.inspect.whitelisted ? 1 : 0;
      const bWL = b.inspect && b.inspect.whitelisted ? 1 : 0;
      if (aWL !== bWL) return aWL - bWL;
      const aSrv = a.channels.has('面板来源') ? 1 : 0;
      const bSrv = b.channels.has('面板来源') ? 1 : 0;
      if (aSrv !== bSrv) return bSrv - aSrv;
      return a.ip.localeCompare(b.ip);
    });

    if (!list.length) {
      host.innerHTML = '<div class="empty-box">暂未扫到公网出口 IP，可点击上方「重新扫描」或在下方手动输入。</div>';
      updateStickyBar();
      return;
    }

    host.innerHTML = list.map(entry => {
      const ins = entry.inspect;
      const isBanned = !!(ins && ins.banned);
      const isWL = !!(ins && ins.whitelisted);
      const cardCls = ['ip-card'];
      if (entry.checked) cardCls.push('selected');
      if (isBanned) cardCls.push('is-banned');
      else if (isWL) cardCls.push('is-whitelisted');

      let statusBadges = '<span class="badge">状态检测中…</span>';
      if (ins) {
        const parts = [];
        if (isBanned) {
          parts.push('<span class="badge danger" title="' + esc(ins.ban_reason || '') + '">🚫 黑名单封禁中' + (ins.ban_reason ? '：' + esc(ins.ban_reason) : '') + '</span>');
        }
        if (isWL) {
          const wlLabelMap = { static: '永久白名单', knock: '2FA 敲门白名单', ddns: 'DDNS 白名单', mesh: '组内互信节点' };
          const wlText = wlLabelMap[ins.whitelist_type] || '已在白名单';
          const matchTxt = ins.whitelist_match && ins.whitelist_match !== entry.ip ? ' (' + ins.whitelist_match + ')' : '';
          parts.push('<span class="badge ok">✅ ' + esc(wlText + matchTxt) + '</span>');
        } else if (!isBanned) {
          parts.push('<span class="badge warn">⚪ 未在白名单</span>');
        }
        statusBadges = parts.join(' ');
      }

      const channelBadges = Array.from(entry.channels).map(ch =>
        '<span class="badge ' + channelBadgeClass(ch) + '">' + esc(ch) + '</span>'
      ).join('');
      const famBadge = '<span class="badge">' + (entry.family === 'v6' ? 'IPv6' : 'IPv4') + '</span>';

      const suggestions = (ins && Array.isArray(ins.suggested_cidrs) && ins.suggested_cidrs.length)
        ? ins.suggested_cidrs
        : [entry.ip];
      if (!suggestions.includes(entry.selectedCidr)) {
        entry.selectedCidr = suggestions[0];
      }

      const pillsHTML = suggestions.length > 1
        ? '<div class="cidr-pills"><span class="meta-line">放行范围：</span>' + suggestions.map(c =>
            '<button type="button" class="pill ' + (entry.selectedCidr === c ? 'active' : '') + '" data-pick-ip="' + esc(entry.ip) + '" data-cidr="' + esc(c) + '">' + esc(cidrPillLabel(c, entry.family)) + '</button>'
          ).join('') +
          (entry.selectedCidr.includes('/') ? '<span class="meta-line mono" style="color:var(--accent)">→ ' + esc(entry.selectedCidr) + '</span>' : '') +
          (entry.family === 'v6' ? '<span class="meta-line">（家宽 IPv6 后缀常变，推荐选 /64 或 /56）</span>' : '') +
          '</div>'
        : '';

      const actionBtnText = entry.busy
        ? '处理中…'
        : (isBanned ? '🔓 加白并解封' : (isWL && entry.selectedCidr === entry.ip ? '↻ 续期/覆盖' : '＋ 添加白名单'));
      const actionBtnCls = isBanned ? 'btn sm danger' : (isWL && entry.selectedCidr === entry.ip ? 'btn sm' : 'btn sm primary');

      return '<div class="' + cardCls.join(' ') + '">' +
        '<div class="ip-left">' +
          '<input type="checkbox" class="ip-cb" data-cb-ip="' + esc(entry.ip) + '" ' + (entry.checked ? 'checked' : '') + ' ' + (!state.sessionAlive ? 'disabled' : '') + '>' +
          '<div class="ip-main">' +
            '<div class="ip-addr-row"><span class="ip-addr">' + esc(entry.ip) + '</span>' + famBadge + statusBadges + '</div>' +
            '<div class="tags-row">' + channelBadges + (entry.geo ? '<span class="badge">📍 ' + esc(entry.geo) + '</span>' : '') + '</div>' +
            pillsHTML +
          '</div>' +
        '</div>' +
        '<div class="ip-actions">' +
          '<button type="button" class="' + actionBtnCls + '" data-add-one="' + esc(entry.ip) + '" ' + (entry.busy || !state.sessionAlive ? 'disabled' : '') + '>' + actionBtnText + '</button>' +
        '</div>' +
      '</div>';
    }).join('');

    host.querySelectorAll('[data-cb-ip]').forEach(cb => {
      cb.onchange = () => {
        const entry = state.ipMap.get(cb.dataset.cbIp);
        if (entry) {
          entry.checked = cb.checked;
          renderIPCards();
        }
      };
    });
    host.querySelectorAll('[data-pick-ip]').forEach(btn => {
      btn.onclick = () => {
        const entry = state.ipMap.get(btn.dataset.pickIp);
        if (entry) {
          entry.selectedCidr = btn.dataset.cidr;
          renderIPCards();
        }
      };
    });
    host.querySelectorAll('[data-add-one]').forEach(btn => {
      btn.onclick = () => addSingleEntry(btn.dataset.addOne);
    });
    updateStickyBar();
  }

  function updateStickyBar() {
    const selected = Array.from(state.ipMap.values()).filter(e => e.checked);
    document.getElementById('selectedCount').textContent = String(selected.length);
    const btn = document.getElementById('btnApplySelected');
    btn.disabled = !state.sessionAlive || selected.length === 0;
    document.getElementById('selectedHint').textContent = selected.length > 0
      ? '目标：' + selected.map(e => e.selectedCidr).join(', ')
      : '请手动勾选要放行的 IP 或直接点单卡右侧按钮';
  }

  async function submitItems(items, onDone) {
    const opts = getSelectedApplyOptions();
    const payload = Object.assign({}, opts, { items });
    const res = await callSessionAPI('apply', payload);
    const okCnt = (res.added_count || 0) + (res.preserved_count || 0);
    const unbanCnt = Array.isArray(res.unbanned_cidrs) ? res.unbanned_cidrs.length : 0;
    const errs = (res.results || []).filter(r => !r.ok);
    if (okCnt > 0) {
      let msg = '✅ 已同步全集群白名单 ' + okCnt + ' 项';
      if (unbanCnt > 0) msg += '，并立即解封黑名单 ' + unbanCnt + ' 项';
      if (Array.isArray(res.pruned_cidrs) && res.pruned_cidrs.length > 0) {
        msg += '（超上限自动淘汰旧敲门 ' + res.pruned_cidrs.length + ' 项）';
      }
      toast(msg, 'ok');
    }
    if (errs.length > 0) {
      toast('⚠️ 部分项未添加：' + errs.map(e => e.input + ' (' + e.error + ')').join('；'), 'warn');
    }
    await inspectAllDiscovered();
    if (onDone) onDone(res);
  }

  async function addSingleEntry(ip) {
    const entry = state.ipMap.get(ip);
    if (!entry || entry.busy) return;
    entry.busy = true;
    renderIPCards();
    try {
      await submitItems([{ cidr: entry.selectedCidr, remark: buildAutoRemark(entry, entry.selectedCidr) }]);
      entry.checked = false;
    } catch (err) {
      toast(err.message || '提交失败', 'err');
    } finally {
      entry.busy = false;
      renderIPCards();
    }
  }

  async function addSelectedEntries() {
    const selected = Array.from(state.ipMap.values()).filter(e => e.checked);
    if (!selected.length) return;
    const btn = document.getElementById('btnApplySelected');
    btn.disabled = true;
    btn.textContent = '正在同步全网防火墙…';
    try {
      const items = selected.map(e => ({ cidr: e.selectedCidr, remark: buildAutoRemark(e, e.selectedCidr) }));
      await submitItems(items);
      selected.forEach(e => { e.checked = false; });
      renderIPCards();
    } catch (err) {
      toast(err.message || '批量提交失败', 'err');
    } finally {
      btn.textContent = '✅ 将勾选 IP 加入白名单';
      updateStickyBar();
    }
  }

  async function addManualEntries() {
    const raw = document.getElementById('manualIPs').value.trim();
    if (!raw) {
      toast('请先输入 IP 或 CIDR 网段', 'warn');
      return;
    }
    const tokens = raw.split(/[\s,;]+/).map(s => s.trim()).filter(Boolean);
    if (!tokens.length) return;
    const btn = document.getElementById('btnManualAdd');
    btn.disabled = true;
    try {
      const remark = document.getElementById('optRemark').value.trim() || '2FA 自助工作台手动添加';
      const items = tokens.map(cidr => ({ cidr, remark }));
      await submitItems(items, (res) => {
        if (res && res.ok) {
          document.getElementById('manualIPs').value = '';
          tokens.forEach(t => { if (!t.includes('/')) recordDiscoveredIP(t, '手动输入', ''); });
        }
      });
    } catch (err) {
      toast(err.message || '手动添加失败', 'err');
    } finally {
      btn.disabled = !state.sessionAlive;
    }
  }

  function markSessionExpired() {
    state.sessionAlive = false;
    document.getElementById('expiredBanner').style.display = '';
    document.getElementById('countdownBadge').textContent = '⏳ 会话已结束';
    document.getElementById('countdownBadge').className = 'badge warn';
    document.getElementById('btnRescan').disabled = true;
    document.getElementById('btnRevoke').disabled = true;
    document.getElementById('btnManualAdd').disabled = true;
    renderIPCards();
  }

  function startCountdown() {
    const el = document.getElementById('countdownBadge');
    let remain = Math.max(0, Number(BOOT.ttl_seconds) || 600);
    const tick = () => {
      if (!state.sessionAlive) return;
      if (remain <= 0) {
        markSessionExpired();
        return;
      }
      const m = Math.floor(remain / 60);
      const s = remain % 60;
      el.textContent = '⏳ 会话剩余 ' + m + ':' + String(s).padStart(2, '0');
      remain--;
      setTimeout(tick, 1000);
    };
    tick();
  }

  // Bootstrap UI
  document.getElementById('maxKeepLabel').textContent = String(BOOT.max_keep_ips || 10);
  const ttlDefOpt = document.querySelector('#optTTL option[value="default"]');
  if (ttlDefOpt) {
    const d = Number(BOOT.default_ttl);
    ttlDefOpt.textContent = d <= 0 ? '沿用系统默认（永久有效）' : '沿用系统默认（' + d + ' 小时）';
  }
  if (BOOT.was_banned) {
    document.getElementById('rescueBanner').style.display = '';
    document.getElementById('rescueIP').textContent = BOOT.server_ip || '';
  }

  const knockBaseUrl = (BOOT.base_origin || window.location.origin) + '/api/' + BOOT.slug;
  const knockFullTemplate = knockBaseUrl + '/<6位2FA>';
  const helperRepoUrl = 'https://github.com/HANLINGVABCN/omnipulse/tree/main/tools/knock-helper';
  document.getElementById('fullKnockUrlText').textContent = knockFullTemplate;

  document.getElementById('optMode').onchange = (e) => {
    document.getElementById('ttlWrap').style.display = e.target.value === 'static' ? 'none' : '';
  };
  document.getElementById('btnRescan').onclick = () => runAllScans();
  document.getElementById('btnApplySelected').onclick = () => addSelectedEntries();
  document.getElementById('btnManualAdd').onclick = () => addManualEntries();
  document.getElementById('btnSelectAll').onclick = () => {
    state.ipMap.forEach(e => { e.checked = true; });
    renderIPCards();
    if (!state.ipMap.size) toast('暂未扫描到可勾选的 IP', 'info');
  };
  document.getElementById('btnSelectBanned').onclick = () => {
    let n = 0;
    state.ipMap.forEach(e => { e.checked = !!(e.inspect && e.inspect.banned); if (e.checked) n++; });
    renderIPCards();
    if (!n) toast('当前没有检测到处于黑名单封禁状态的 IP', 'info');
  };
  document.getElementById('btnSelectUnwhitelisted').onclick = () => {
    state.ipMap.forEach(e => { e.checked = !(e.inspect && e.inspect.whitelisted); });
    renderIPCards();
  };
  document.getElementById('btnSelectClear').onclick = () => {
    state.ipMap.forEach(e => { e.checked = false; });
    renderIPCards();
  };
  document.getElementById('btnCopyKnockFull').onclick = async () => {
    try { await navigator.clipboard.writeText(knockFullTemplate); toast('已复制完整敲门链接模板', 'ok'); }
    catch { toast(knockFullTemplate, 'info'); }
  };
  document.getElementById('btnCopyHelperRepo').onclick = async () => {
    try { await navigator.clipboard.writeText(helperRepoUrl); toast('已复制配套本地助手 GitHub 文件夹链接', 'ok'); }
    catch { toast(helperRepoUrl, 'info'); }
  };
  document.getElementById('btnRevoke').onclick = async () => {
    try { await callSessionAPI('revoke', {}); } catch {}
    markSessionExpired();
    toast('已销毁本次 2FA 临时会话', 'ok');
  };

  startCountdown();
  runAllScans();
})();
</script>
</body>
</html>`
