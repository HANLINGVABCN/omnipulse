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
<title>OmniPulse · 2FA 加白工作台</title>
<style>
:root {
  --bg: #0b0f17;
  --surface: #111827;
  --surface-2: #172033;
  --surface-3: #1c273d;
  --border: rgba(148, 163, 184, 0.14);
  --border-strong: rgba(148, 163, 184, 0.26);
  --text: #e8edf5;
  --muted: #8b9bb4;
  --accent: #e2a85c;
  --accent-bg: rgba(226, 168, 92, 0.13);
  --ok: #10b981;
  --ok-bg: rgba(16, 185, 129, 0.13);
  --danger: #f43f5e;
  --danger-bg: rgba(244, 63, 94, 0.14);
  --warn: #f59e0b;
  --warn-bg: rgba(245, 158, 11, 0.13);
  --info: #38bdf8;
  --info-bg: rgba(56, 189, 248, 0.12);
  --radius: 12px;
  --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  background: radial-gradient(circle at 12% 0%, rgba(226,168,92,0.07), transparent 34%), var(--bg);
  color: var(--text);
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "PingFang SC", "Microsoft YaHei", sans-serif;
  line-height: 1.45;
  min-height: 100vh;
  padding-bottom: 84px;
}
.wrap {
  max-width: 920px;
  margin: 0 auto;
  padding: 14px 14px 28px;
}
.topbar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  margin-bottom: 12px;
}
.brand {
  display: flex;
  align-items: center;
  gap: 10px;
  min-width: 0;
}
.logo {
  width: 34px;
  height: 34px;
  border-radius: 9px;
  background: linear-gradient(135deg, #e2a85c, #b77729);
  color: #111;
  font-weight: 800;
  font-size: 13px;
  display: flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
}
.brand h1 {
  margin: 0;
  font-size: 16px;
  font-weight: 700;
  line-height: 1.25;
}
.brand .sub {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
  margin-top: 2px;
  font-size: 11.5px;
  color: var(--muted);
}
.btn-row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
}
.btn {
  appearance: none;
  border: 1px solid var(--border-strong);
  background: var(--surface-2);
  color: var(--text);
  border-radius: 8px;
  padding: 6px 11px;
  font-size: 12.5px;
  font-weight: 500;
  cursor: pointer;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 5px;
  text-decoration: none;
  white-space: nowrap;
  transition: border-color .15s, background .15s, opacity .15s;
}
.btn:hover:not(:disabled) { border-color: var(--accent); background: var(--surface-3); }
.btn:disabled { opacity: 0.45; cursor: not-allowed; }
.btn.primary {
  background: var(--accent);
  border-color: var(--accent);
  color: #111317;
  font-weight: 700;
}
.btn.primary:hover:not(:disabled) { filter: brightness(1.06); }
.btn.ok { background: var(--ok-bg); border-color: rgba(16,185,129,0.4); color: #6ee7b7; }
.btn.accent { background: var(--accent-bg); border-color: rgba(226,168,92,0.4); color: #f6cf92; }
.btn.danger { background: var(--danger-bg); border-color: rgba(244,63,94,0.42); color: #fda4af; }
.btn.ghost { background: transparent; border-color: var(--border); color: var(--muted); }
.btn.ghost:hover:not(:disabled) { color: var(--text); border-color: var(--border-strong); background: rgba(255,255,255,0.03); }
.btn.sm { padding: 4px 9px; font-size: 12px; border-radius: 7px; }
.btn.xs { padding: 3px 8px; font-size: 11.5px; border-radius: 6px; }
.badge {
  display: inline-flex;
  align-items: center;
  gap: 3px;
  padding: 2px 7px;
  border-radius: 6px;
  font-size: 11px;
  font-weight: 600;
  background: rgba(148,163,184,0.12);
  color: var(--muted);
  white-space: nowrap;
  line-height: 1.35;
}
.badge.ok { background: var(--ok-bg); color: #6ee7b7; }
.badge.danger { background: var(--danger-bg); color: #fda4af; }
.badge.warn { background: var(--warn-bg); color: #fcd34d; }
.badge.info { background: var(--info-bg); color: #7dd3fc; }
.badge.accent { background: var(--accent-bg); color: #f6cf92; }
.tag-ch {
  display: inline-flex;
  align-items: center;
  padding: 1px 6px;
  border-radius: 5px;
  font-size: 11px;
  font-weight: 500;
  border: 1px solid var(--border);
  background: rgba(11,15,23,0.55);
  color: #cbd5e1;
  white-space: nowrap;
}
.tag-ch.ok { border-color: rgba(16,185,129,0.28); color: #86efac; }
.tag-ch.info { border-color: rgba(56,189,248,0.28); color: #7dd3fc; }
.tag-ch.accent { border-color: rgba(226,168,92,0.34); color: #f6cf92; }
.tag-ch.warn { border-color: rgba(245,158,11,0.3); color: #fcd34d; }
.mono { font-family: var(--mono); }
.banner {
  border-radius: 10px;
  padding: 10px 13px;
  margin-bottom: 12px;
  font-size: 12.5px;
  border: 1px solid var(--border);
  background: var(--surface);
}
.banner.rescue {
  border-color: rgba(244, 63, 94, 0.42);
  background: linear-gradient(90deg, rgba(244, 63, 94, 0.14), rgba(17, 24, 39, 0.96));
}
.banner.expired {
  border-color: rgba(245, 158, 11, 0.45);
  background: rgba(245, 158, 11, 0.11);
}
.panel {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  margin-bottom: 12px;
  overflow: hidden;
}
.panel-head {
  padding: 10px 13px;
  border-bottom: 1px solid var(--border);
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  background: rgba(255,255,255,0.015);
}
.panel-title {
  font-size: 13.5px;
  font-weight: 700;
  display: flex;
  align-items: center;
  gap: 7px;
}
.panel-body {
  padding: 12px 13px;
}

/* Compact options bar */
.opts-strip {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 10px 13px;
  margin-bottom: 12px;
}
.opts-grid {
  display: grid;
  grid-template-columns: 1fr 1fr 1.25fr;
  gap: 8px 10px;
  align-items: end;
}
.field label {
  display: block;
  font-size: 11px;
  color: var(--muted);
  margin-bottom: 4px;
}
.input, select, textarea {
  width: 100%;
  background: var(--bg);
  border: 1px solid var(--border-strong);
  color: var(--text);
  border-radius: 7px;
  padding: 6px 9px;
  font-size: 12.5px;
  outline: none;
}
.input:focus, select:focus, textarea:focus {
  border-color: var(--accent);
}
.opts-foot {
  margin-top: 8px;
  padding-top: 7px;
  border-top: 1px solid var(--border);
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}
.check-line {
  display: inline-flex;
  align-items: center;
  gap: 7px;
  font-size: 12px;
  color: #cbd5e1;
  cursor: pointer;
  user-select: none;
}
.check-line input { width: 15px; height: 15px; accent-color: var(--accent); cursor: pointer; }

/* Scan status */
.scan-bar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 6px;
  font-size: 12px;
  color: var(--muted);
  margin-bottom: 8px;
}
.progress-track {
  height: 3px;
  background: rgba(148,163,184,0.14);
  border-radius: 999px;
  overflow: hidden;
  margin-bottom: 10px;
}
.progress-fill {
  height: 100%;
  width: 0%;
  background: linear-gradient(90deg, var(--accent), #38bdf8);
  transition: width .2s ease;
}

/* Subnet grouped list (always expanded, uncollapsed) */
.group-list {
  display: flex;
  flex-direction: column;
  gap: 10px;
}
.subnet-group {
  border: 1px solid var(--border-strong);
  border-radius: 10px;
  background: var(--surface-2);
  overflow: hidden;
  transition: border-color .15s;
}
.subnet-group.has-banned {
  border-color: rgba(244, 63, 94, 0.36);
}
.subnet-group.subnet-checked {
  border-color: rgba(226, 168, 92, 0.65);
}
.subnet-head {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px 10px;
  padding: 9px 12px;
  background: rgba(11, 15, 23, 0.52);
  border-bottom: 1px solid var(--border);
  border-left: 3px solid var(--info);
}
.subnet-group.has-banned .subnet-head { border-left-color: var(--danger); }
.subnet-group.subnet-wl .subnet-head { border-left-color: var(--ok); }
.subnet-group.subnet-checked .subnet-head {
  background: rgba(226, 168, 92, 0.09);
  border-left-color: var(--accent);
}
.subnet-left {
  display: flex;
  align-items: center;
  gap: 9px;
  min-width: 0;
  flex: 1 1 260px;
}
.subnet-info {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
  min-width: 0;
}
.subnet-cidr {
  font-family: var(--mono);
  font-size: 13.5px;
  font-weight: 700;
  color: #f8fafc;
  word-break: break-all;
}
.prefix-seg {
  display: inline-flex;
  border: 1px solid var(--border-strong);
  border-radius: 6px;
  overflow: hidden;
  background: var(--bg);
}
.prefix-seg button {
  appearance: none;
  border: 0;
  background: transparent;
  color: var(--muted);
  font-family: var(--mono);
  font-size: 11px;
  font-weight: 600;
  padding: 2px 6px;
  cursor: pointer;
}
.prefix-seg button.active {
  background: var(--accent-bg);
  color: #f6cf92;
}
.subnet-members {
  display: flex;
  flex-direction: column;
}
.ip-row {
  display: flex;
  flex-wrap: wrap;
  align-items: flex-start;
  justify-content: space-between;
  gap: 8px 10px;
  padding: 10px 12px 10px 18px;
  border-top: 1px solid rgba(148, 163, 184, 0.09);
  transition: background .12s;
}
.ip-row:first-child { border-top: 0; }
.ip-row.selected {
  background: rgba(226, 168, 92, 0.08);
}
.ip-row.is-banned {
  background: rgba(244, 63, 94, 0.05);
}
.ip-row.is-banned.selected {
  background: rgba(226, 168, 92, 0.11);
}
.ip-left {
  display: flex;
  align-items: flex-start;
  gap: 9px;
  min-width: 0;
  flex: 1 1 260px;
}
.row-cb {
  width: 17px;
  height: 17px;
  margin-top: 2px;
  accent-color: var(--accent);
  cursor: pointer;
  flex-shrink: 0;
}
.ip-body {
  min-width: 0;
  flex: 1;
}
.ip-main-line {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
}
.ip-addr {
  font-family: var(--mono);
  font-size: 14px;
  font-weight: 700;
  color: var(--text);
  word-break: break-all;
}
.ip-meta-line {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 5px;
  margin-top: 5px;
}
.row-actions {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-shrink: 0;
}
.meta-line {
  font-size: 11.5px;
  color: var(--muted);
}

/* Probe details & bottom tools */
.probe-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(200px, 1fr));
  gap: 6px;
  margin-top: 8px;
}
.probe-chip {
  font-size: 11px;
  padding: 4px 8px;
  border-radius: 6px;
  background: rgba(11,15,23,0.65);
  border: 1px solid var(--border);
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 6px;
}
.probe-chip .st-ok { color: #6ee7b7; font-family: var(--mono); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; max-width: 115px; }
.probe-chip .st-fail { color: var(--muted); }
.probe-chip .st-run { color: #fcd34d; }
details summary {
  cursor: pointer;
  color: var(--muted);
  font-size: 12px;
  user-select: none;
}
.manual-row {
  display: flex;
  gap: 8px;
  align-items: stretch;
}
.manual-row textarea {
  flex: 1;
  min-height: 36px;
  resize: vertical;
}
.link-row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 8px 10px;
  border-radius: 8px;
  background: var(--bg);
  border: 1px solid var(--border);
}
.link-row + .link-row { margin-top: 8px; }
.link-val {
  font-size: 12px;
  min-width: 0;
  flex: 1 1 220px;
  word-break: break-all;
}
.link-lbl {
  font-size: 11px;
  color: var(--muted);
  display: block;
  margin-bottom: 2px;
}

/* Sticky bar */
.sticky-bar {
  position: fixed;
  left: 0;
  right: 0;
  bottom: 0;
  background: rgba(11, 15, 23, 0.95);
  backdrop-filter: blur(10px);
  border-top: 1px solid var(--border-strong);
  padding: 10px 14px;
  z-index: 50;
}
.sticky-inner {
  max-width: 920px;
  margin: 0 auto;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
}
.sticky-summary {
  min-width: 0;
  flex: 1;
  font-size: 12.5px;
}
.sticky-targets {
  display: block;
  font-size: 11.5px;
  color: var(--muted);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.toast-wrap {
  position: fixed;
  top: 12px;
  right: 12px;
  z-index: 99;
  display: flex;
  flex-direction: column;
  gap: 8px;
  max-width: min(360px, calc(100vw - 24px));
}
.toast {
  padding: 9px 12px;
  border-radius: 9px;
  font-size: 12.5px;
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
  padding: 24px 14px;
  color: var(--muted);
  font-size: 12.5px;
}
@media (max-width: 640px) {
  .wrap { padding: 12px 10px 24px; }
  .opts-grid { grid-template-columns: 1fr 1fr; }
  .opts-grid .field-remark { grid-column: 1 / -1; }
  .subnet-head { padding: 9px 10px; }
  .ip-row { padding: 9px 10px 9px 14px; }
  .row-actions { width: 100%; justify-content: flex-end; }
  .manual-row { flex-direction: column; }
  .sticky-inner { gap: 8px; }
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
        <h1>🔐 2FA IP 加白工作台</h1>
        <div class="sub">
          <span id="countdownBadge" class="badge accent">⏳ 剩余 --:--</span>
          <span class="badge">上限 <span id="maxKeepLabel">10</span> 条</span>
        </div>
      </div>
    </div>
    <div class="btn-row">
      <button type="button" id="btnRescan" class="btn sm">🔄 重扫</button>
      <a href="/" class="btn sm ok">🌐 面板</a>
      <button type="button" id="btnRevoke" class="btn sm danger">🔒 销毁</button>
    </div>
  </div>

  <div id="rescueBanner" class="banner rescue" style="display:none">
    <strong>🛡️ 黑名单自救模式：</strong>
    <span style="color:#fecdd3">来源 IP <code class="mono" id="rescueIP"></code> 处于封禁中，已凭 2FA 临时放行。勾选下方网段或单 IP 加白即可同步解封。</span>
  </div>

  <div id="expiredBanner" class="banner expired" style="display:none">
    <strong>⏳ 临时会话已结束：</strong>
    <span style="color:#fde68a">请使用新的 6 位 2FA 验证码重新打开敲门链接。</span>
  </div>

  <div class="opts-strip">
    <div class="opts-grid">
      <div class="field">
        <label for="optMode">白名单类型</label>
        <select id="optMode">
          <option value="knock">2FA 动态敲门</option>
          <option value="static">永久静态白名单</option>
        </select>
      </div>
      <div class="field" id="ttlWrap">
        <label for="optTTL">有效期</label>
        <select id="optTTL">
          <option value="default">默认</option>
          <option value="1">1 小时</option>
          <option value="6">6 小时</option>
          <option value="24">24 小时</option>
          <option value="168">7 天</option>
          <option value="720">30 天</option>
          <option value="0">永久（滚动上限）</option>
        </select>
      </div>
      <div class="field field-remark">
        <label for="optRemark">统一备注（可选）</label>
        <input id="optRemark" class="input" placeholder="留空自动按来源标注">
      </div>
    </div>
    <div class="opts-foot">
      <label class="check-line">
        <input type="checkbox" id="optUnban" checked>
        <span>🔓 加白同时自动移出黑名单（实时同步全网防火墙）</span>
      </label>
      <span class="meta-line">同网段仅分组展示 · 入库保持独立不合并</span>
    </div>
  </div>

  <div class="panel">
    <div class="panel-head">
      <div class="panel-title">
        📡 扫描到的出口 IP
        <span id="foundCountBadge" class="badge accent">0 IP</span>
      </div>
      <div class="btn-row">
        <button type="button" id="btnSelectAllIPs" class="btn xs accent">全选单IP</button>
        <button type="button" id="btnSelectAllSubnets" class="btn xs">全选网段</button>
        <button type="button" id="btnSelectBanned" class="btn xs danger">仅被封</button>
        <button type="button" id="btnSelectUnwhitelisted" class="btn xs">未加白</button>
        <button type="button" id="btnSelectClear" class="btn xs ghost">清空</button>
      </div>
    </div>
    <div class="panel-body">
      <div class="scan-bar">
        <span id="scanStatusText">正在并发探测国内直连、海外代理/住宅与 WebRTC 出口…</span>
        <span id="scanProgressText" class="mono">0 / 0</span>
      </div>
      <div id="scanProgressTrack" class="progress-track"><div id="scanProgressFill" class="progress-fill"></div></div>
      <div id="ipCards" class="group-list">
        <div class="empty-box">正在探测中，请稍候…</div>
      </div>
      <details style="margin-top:12px">
        <summary>查看探测源明细（纯只读 · 无 Cookie / Referer）</summary>
        <div id="probeDetails" class="probe-grid"></div>
      </details>
    </div>
  </div>

  <div class="panel">
    <div class="panel-head">
      <div class="panel-title">✍️ 手动补充添加</div>
      <span class="badge">IPv4 / IPv6 / CIDR</span>
    </div>
    <div class="panel-body">
      <div class="manual-row">
        <textarea id="manualIPs" rows="1" class="mono" placeholder="输入 IP 或网段（逗号/空格/换行分隔），如 2001:db8:abcd:100::/56, 203.0.113.10"></textarea>
        <button type="button" id="btnManualAdd" class="btn primary">＋ 加入</button>
      </div>
    </div>
  </div>

  <div class="panel">
    <div class="panel-head">
      <div class="panel-title">🔗 完整链接与本地定时助手</div>
      <span class="badge info">Win / Linux / Termux</span>
    </div>
    <div class="panel-body">
      <div class="link-row">
        <div class="link-val">
          <span class="link-lbl">完整敲门链接</span>
          <code id="fullKnockUrlText" class="mono" style="color:var(--accent)"></code>
        </div>
        <div class="btn-row">
          <button type="button" id="btnCopyKnockFull" class="btn xs">复制链接</button>
        </div>
      </div>
      <div class="link-row">
        <div class="link-val">
          <span class="link-lbl">本地定时助手（脚本 + 说明文档）</span>
          <a id="helperRepoLink" href="https://github.com/HANLINGVABCN/omnipulse/tree/main/tools/knock-helper" target="_blank" rel="noopener noreferrer" class="mono" style="color:var(--info);text-decoration:underline">https://github.com/HANLINGVABCN/omnipulse/tree/main/tools/knock-helper</a>
        </div>
        <div class="btn-row">
          <button type="button" id="btnCopyHelperRepo" class="btn xs">复制</button>
          <a href="https://github.com/HANLINGVABCN/omnipulse/tree/main/tools/knock-helper" target="_blank" rel="noopener noreferrer" class="btn xs accent">GitHub ↗</a>
        </div>
      </div>
    </div>
  </div>
</div>

<div class="sticky-bar">
  <div class="sticky-inner">
    <div class="sticky-summary">
      <div>已选 <strong id="selectedCount" style="color:var(--accent)">0</strong> 项 <span id="selectedBreakdown" class="meta-line"></span></div>
      <span id="selectedHint" class="sticky-targets">勾选网段或单个 IP，或点击右侧按钮单独添加</span>
    </div>
    <button type="button" id="btnApplySelected" class="btn primary" disabled>✅ 加入白名单</button>
  </div>
</div>

<script>
(() => {
  const BOOT = __KNOCK_BOOTSTRAP_JSON__;
  const state = {
    sessionAlive: true,
    ipMap: new Map(),         // ip -> { ip, family, groupKey, channels: Set, geo, inspect, checked, busy }
    subnetMap: new Map(),     // groupKey -> { key, family, prefixBits, checked, busy }
    subnetInspect: new Map(), // cidr -> { cidr, family, whitelisted, whitelist_type, whitelist_match, banned, ban_reason }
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
    setTimeout(() => { el.style.opacity = '0'; setTimeout(() => el.remove(), 220); }, 3400);
  }

  function isValidIPv4(s) {
    if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(s)) return false;
    return s.split('.').every(n => Number(n) >= 0 && Number(n) <= 255);
  }

  function expandIPv6(raw) {
    if (!raw || !raw.includes(':') || /[^0-9a-fA-F:]/.test(raw)) return null;
    const halves = raw.split('::');
    if (halves.length > 2) return null;
    const left = halves[0] ? halves[0].split(':') : [];
    const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
    const validatePart = p => p.length >= 1 && p.length <= 4 && /^[0-9a-fA-F]+$/.test(p);
    if (!left.every(validatePart) || !right.every(validatePart)) return null;
    let groups;
    if (halves.length === 1) {
      if (left.length !== 8) return null;
      groups = left;
    } else {
      const missing = 8 - (left.length + right.length);
      if (missing < 1) return null;
      groups = left.concat(Array(missing).fill('0'), right);
    }
    return groups.map(h => parseInt(h, 16));
  }

  // RFC 5952 canonical IPv6 compression
  function compressIPv6(groups) {
    let bestStart = -1, bestLen = 0, curStart = -1, curLen = 0;
    for (let i = 0; i < 8; i++) {
      if (groups[i] === 0) {
        if (curStart === -1) { curStart = i; curLen = 1; }
        else curLen++;
        if (curLen > bestLen) { bestStart = curStart; bestLen = curLen; }
      } else {
        curStart = -1; curLen = 0;
      }
    }
    const hex = groups.map(g => g.toString(16));
    if (bestLen < 2) return hex.join(':');
    const pre = hex.slice(0, bestStart).join(':');
    const post = hex.slice(bestStart + bestLen).join(':');
    return pre + '::' + post;
  }

  function maskIPv6Groups(groups, bits) {
    const out = groups.slice();
    for (let i = 0; i < 8; i++) {
      const bitStart = i * 16;
      if (bits <= bitStart) {
        out[i] = 0;
      } else if (bits < bitStart + 16) {
        const keep = bits - bitStart;
        const mask = (0xffff << (16 - keep)) & 0xffff;
        out[i] = out[i] & mask;
      }
    }
    return out;
  }

  function computeSubnetCIDR(ip, family, prefixBits) {
    if (family === 'v4') {
      const p = ip.split('.').map(Number);
      if (p.length !== 4) return ip + '/32';
      if (prefixBits === 24) return p[0] + '.' + p[1] + '.' + p[2] + '.0/24';
      return ip + '/32';
    }
    const groups = expandIPv6(ip);
    if (!groups) return ip + '/128';
    const masked = maskIPv6Groups(groups, prefixBits);
    return compressIPv6(masked) + '/' + prefixBits;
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
    if (isValidIPv4(s)) {
      return { ip: s.split('.').map(n => String(Number(n))).join('.'), family: 'v4' };
    }
    const g6 = expandIPv6(s);
    if (g6) {
      return { ip: compressIPv6(g6), family: 'v6' };
    }
    return null;
  }

  function ensureSubnetState(groupKey, family) {
    let sub = state.subnetMap.get(groupKey);
    if (!sub) {
      sub = {
        key: groupKey,
        family,
        prefixBits: family === 'v6' ? 64 : 24,
        checked: false,
        busy: false,
      };
      state.subnetMap.set(groupKey, sub);
    }
    return sub;
  }

  function getSubnetTargetCIDR(sub, sampleIP) {
    if (sub.family === 'v4') return sub.key;
    if (sub.prefixBits === 64) return sub.key;
    if (sampleIP) return computeSubnetCIDR(sampleIP, 'v6', sub.prefixBits);
    const baseAddr = sub.key.split('/')[0];
    return computeSubnetCIDR(baseAddr, 'v6', sub.prefixBits);
  }

  function channelTagClass(ch) {
    if (ch.includes('国内直连')) return 'ok';
    if (ch.includes('海外') || ch.includes('代理') || ch.includes('住宅')) return 'info';
    if (ch.includes('面板来源')) return 'accent';
    if (ch.includes('WebRTC')) return 'warn';
    return '';
  }

  function recordDiscoveredIP(rawIP, channelLabel, geoHint) {
    const norm = normalizeIP(rawIP);
    if (!norm || isNonRoutable(norm.ip)) return false;
    const baseBits = norm.family === 'v6' ? 64 : 24;
    const groupKey = computeSubnetCIDR(norm.ip, norm.family, baseBits);
    ensureSubnetState(groupKey, norm.family);

    let entry = state.ipMap.get(norm.ip);
    if (!entry) {
      entry = {
        ip: norm.ip,
        family: norm.family,
        groupKey,
        channels: new Set(),
        geo: '',
        inspect: null,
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
    { id: 'cn_v4_yhl', label: '国内直连 IPv4 (樱花落)', channel: '国内直连 IPv4', url: 'https://v4.yinghualuo.cn/bejson', parse: t => { const d = JSON.parse(t); return { ip: d.ip, geo: d.location || '' }; } },
    { id: 'cn_v4_ddns', label: '国内直连 IPv4 (DNSPod)', channel: '国内直连 IPv4', url: 'https://ipv4.ddnspod.com/', parse: parsePlainIP },
    { id: 'cn_v4_zx', label: '国内直连 IPv4 (ZXInc)', channel: '国内直连 IPv4', url: 'https://v4.ip.zxinc.org/getip', parse: parsePlainIP },
    { id: 'cn_v4_iqiyi', label: '国内直连 IPv4 (爱奇艺)', channel: '国内直连 IPv4', url: 'https://mesh.if.iqiyi.com/aid/ip/info?version=1.1.1', parse: t => { const d = (JSON.parse(t) || {}).data || {}; const geo = [d.country, d.province, d.city, d.isp].filter(Boolean).join(' '); return { ip: d.ip || '', geo }; } },
    { id: 'cn_v4_mir6', label: '国内直连 IPv4 (Mir6)', channel: '国内直连 IPv4', url: 'https://ipv4.ip.mir6.com/', parse: parsePlainIP },
    { id: 'cn_v4_ipw', label: '国内直连 IPv4 (IPW)', channel: '国内直连 IPv4', url: 'https://4.ipw.cn/', parse: parsePlainIP },

    { id: 'cn_v6_yhl', label: '国内直连 IPv6 (樱花落)', channel: '国内直连 IPv6', url: 'https://v6.yinghualuo.cn/bejson', parse: t => { const d = JSON.parse(t); return { ip: d.ip, geo: d.location || '' }; } },
    { id: 'cn_v6_zx', label: '国内直连 IPv6 (ZXInc)', channel: '国内直连 IPv6', url: 'https://v6.ip.zxinc.org/getip', parse: parsePlainIP },
    { id: 'cn_v6_mir6', label: '国内直连 IPv6 (Mir6)', channel: '国内直连 IPv6', url: 'https://ipv6.ip.mir6.com/', parse: parsePlainIP },
    { id: 'cn_v6_ipw', label: '国内直连 IPv6 (IPW)', channel: '国内直连 IPv6', url: 'https://6.ipw.cn/', parse: parsePlainIP },

    { id: 'px_v4_ipify', label: '海外/代理 IPv4 (ipify)', channel: '海外/代理 IPv4', url: 'https://api4.ipify.org?format=json', parse: t => ({ ip: (JSON.parse(t) || {}).ip || '', geo: '' }) },
    { id: 'px_v4_ipsb', label: '海外/代理 IPv4 (ip.sb)', channel: '海外/代理 IPv4', url: 'https://api-ipv4.ip.sb/ip', parse: parsePlainIP },
    { id: 'px_v4_ican', label: '海外/代理 IPv4 (icanhazip)', channel: '海外/代理 IPv4', url: 'https://ipv4.icanhazip.com/', parse: parsePlainIP },
    { id: 'px_v4_ident', label: '海外/代理 IPv4 (ident.me)', channel: '海外/代理 IPv4', url: 'https://v4.ident.me/', parse: parsePlainIP },
    { id: 'px_v4_cf', label: 'Cloudflare IPv4 (1.1.1.1)', channel: '海外/代理 IPv4', url: 'https://1.1.1.1/cdn-cgi/trace', parse: parseTrace },
    { id: 'px_v4_ipinfo', label: '海外/代理 IPv4 (ipinfo)', channel: '海外/代理 IPv4', url: 'https://ipinfo.io/ip', parse: parsePlainIP },
    { id: 'px_v4_myip', label: '海外/代理 IPv4 (myip.la)', channel: '海外/代理 IPv4', url: 'https://v4.myip.la/', parse: parsePlainIP },

    { id: 'px_v6_ipify', label: '海外/代理 IPv6 (ipify)', channel: '海外/代理 IPv6', url: 'https://api6.ipify.org?format=json', parse: t => ({ ip: (JSON.parse(t) || {}).ip || '', geo: '' }) },
    { id: 'px_v6_ipsb', label: '海外/代理 IPv6 (ip.sb)', channel: '海外/代理 IPv6', url: 'https://api-ipv6.ip.sb/ip', parse: parsePlainIP },
    { id: 'px_v6_ican', label: '海外/代理 IPv6 (icanhazip)', channel: '海外/代理 IPv6', url: 'https://ipv6.icanhazip.com/', parse: parsePlainIP },
    { id: 'px_v6_ident', label: '海外/代理 IPv6 (ident.me)', channel: '海外/代理 IPv6', url: 'https://v6.ident.me/', parse: parsePlainIP },
    { id: 'px_v6_myip', label: '海外/代理 IPv6 (myip.la)', channel: '海外/代理 IPv6', url: 'https://v6.myip.la/', parse: parsePlainIP },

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
          const parts = ev.candidate.candidate.split(' ');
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
      else if (p.status === 'fail') { cls = 'st-fail'; txt = '无响应'; }
      return '<div class="probe-chip"><span>' + esc(p.label) + '</span><span class="' + cls + '" title="' + esc(txt) + '">' + esc(txt) + '</span></div>';
    }).join('');
  }

  function updateScanProgress() {
    const total = state.probeStates.length;
    const finished = state.probeStates.filter(p => p.status !== 'running').length;
    document.getElementById('scanProgressText').textContent = finished + ' / ' + total;
    document.getElementById('scanProgressFill').style.width = total ? Math.round((finished / total) * 100) + '%' : '0%';
    const track = document.getElementById('scanProgressTrack');
    if (finished >= total && total > 0) {
      track.style.display = 'none';
      const groups = buildSubnetGroups();
      document.getElementById('scanStatusText').textContent =
        '扫描完成 · 共 ' + state.ipMap.size + ' 个 IP，归属 ' + groups.length + ' 个网段（可单独选网段或单 IP，也可同时选）';
    } else {
      track.style.display = '';
    }
  }

  async function runAllScans() {
    if (state.scanning) return;
    state.scanning = true;
    document.getElementById('btnRescan').disabled = true;
    document.getElementById('scanProgressTrack').style.display = '';
    document.getElementById('scanStatusText').textContent = '正在并发探测国内直连、海外代理/住宅与 WebRTC 出口…';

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
    const extraCidrs = [];
    state.subnetMap.forEach(sub => {
      extraCidrs.push(getSubnetTargetCIDR(sub, ''));
    });
    try {
      const data = await callSessionAPI('inspect', { ips, cidrs: extraCidrs });
      if (data && Array.isArray(data.items)) {
        for (const it of data.items) {
          const entry = state.ipMap.get(it.ip);
          if (entry) entry.inspect = it;
        }
      }
      if (data && data.subnets && typeof data.subnets === 'object') {
        Object.keys(data.subnets).forEach(k => {
          state.subnetInspect.set(k, data.subnets[k]);
        });
      }
      renderIPCards();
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

  function buildIPAutoRemark(entry) {
    const manual = document.getElementById('optRemark').value.trim();
    if (manual) return manual;
    const chs = Array.from(entry.channels);
    const base = chs.length ? chs.slice(0, 2).join('+') : (entry.family === 'v6' ? 'IPv6' : 'IPv4');
    const geo = entry.geo ? ' · ' + entry.geo : '';
    return ('2FA自助: ' + base + geo).slice(0, 120);
  }

  function buildSubnetAutoRemark(group, targetCidr) {
    const manual = document.getElementById('optRemark').value.trim();
    if (manual) return manual;
    const chSet = new Set();
    let geo = '';
    group.members.forEach(m => {
      m.channels.forEach(c => chSet.add(c));
      if (!geo && m.geo) geo = m.geo;
    });
    const chs = Array.from(chSet);
    const base = chs.length ? chs.slice(0, 2).join('+') : (group.sub.family === 'v6' ? 'IPv6' : 'IPv4');
    const suffix = ' [/' + targetCidr.split('/')[1] + '段]';
    const geoPart = geo ? ' · ' + geo : '';
    return ('2FA自助: ' + base + suffix + geoPart).slice(0, 120);
  }

  function sortMembers(members) {
    return members.sort((a, b) => {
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
  }

  function buildSubnetGroups() {
    const buckets = new Map();
    state.ipMap.forEach(entry => {
      let arr = buckets.get(entry.groupKey);
      if (!arr) {
        arr = [];
        buckets.set(entry.groupKey, arr);
      }
      arr.push(entry);
    });

    const groups = [];
    buckets.forEach((members, key) => {
      sortMembers(members);
      const sub = ensureSubnetState(key, members[0].family);
      const targetCidr = getSubnetTargetCIDR(sub, members[0].ip);
      const subIns = state.subnetInspect.get(targetCidr) || null;
      const bannedMemberCount = members.filter(m => m.inspect && m.inspect.banned).length;
      const unwhitelistedMemberCount = members.filter(m => !(m.inspect && m.inspect.whitelisted)).length;
      const hasServerIP = members.some(m => m.channels.has('面板来源'));
      groups.push({
        key,
        sub,
        targetCidr,
        subIns,
        members,
        bannedMemberCount,
        unwhitelistedMemberCount,
        hasServerIP,
      });
    });

    groups.sort((a, b) => {
      const aBan = (a.subIns && a.subIns.banned ? 1 : 0) + a.bannedMemberCount;
      const bBan = (b.subIns && b.subIns.banned ? 1 : 0) + b.bannedMemberCount;
      if ((aBan > 0) !== (bBan > 0)) return bBan - aBan;
      const aUnwl = a.unwhitelistedMemberCount > 0 ? 1 : 0;
      const bUnwl = b.unwhitelistedMemberCount > 0 ? 1 : 0;
      if (aUnwl !== bUnwl) return bUnwl - aUnwl;
      if (a.hasServerIP !== b.hasServerIP) return (b.hasServerIP ? 1 : 0) - (a.hasServerIP ? 1 : 0);
      if (a.members.length !== b.members.length) return b.members.length - a.members.length;
      return a.key.localeCompare(b.key);
    });
    return groups;
  }

  function wlTypeText(t) {
    return ({ static: '永久白名单', knock: '2FA 敲门', ddns: 'DDNS 白名单', mesh: '组内互信' })[t] || '已加白';
  }

  function renderIPCards() {
    const host = document.getElementById('ipCards');
    const groups = buildSubnetGroups();
    const totalIPs = state.ipMap.size;
    document.getElementById('foundCountBadge').textContent =
      groups.length > 0 ? (totalIPs + ' IP · ' + groups.length + ' 网段') : '0 IP';

    if (!groups.length) {
      host.innerHTML = '<div class="empty-box">暂未扫到公网出口 IP，可点击上方「重扫」或在下方手动补充。</div>';
      updateStickyBar();
      return;
    }

    host.innerHTML = groups.map(g => {
      const { sub, targetCidr, subIns, members, bannedMemberCount } = g;
      const subBanned = !!(subIns && subIns.banned);
      const subWL = !!(subIns && subIns.whitelisted);
      const grpCls = ['subnet-group'];
      if (subBanned || bannedMemberCount > 0) grpCls.push('has-banned');
      if (subWL) grpCls.push('subnet-wl');
      if (sub.checked) grpCls.push('subnet-checked');

      const famBadge = '<span class="badge">' + (sub.family === 'v6' ? 'IPv6 网段' : 'IPv4 网段') + '</span>';
      const cntBadge = members.length > 1
        ? '<span class="badge info">同段 ' + members.length + ' IP</span>'
        : '<span class="badge">1 IP</span>';

      const prefixToggle = sub.family === 'v6'
        ? '<span class="prefix-seg" title="切换该网段放行掩码">' +
            '<button type="button" data-sub-prefix="' + esc(sub.key) + '" data-bits="64" class="' + (sub.prefixBits === 64 ? 'active' : '') + '">/64</button>' +
            '<button type="button" data-sub-prefix="' + esc(sub.key) + '" data-bits="56" class="' + (sub.prefixBits === 56 ? 'active' : '') + '">/56</button>' +
          '</span>'
        : '';

      const subStatusParts = [];
      if (subBanned) {
        subStatusParts.push('<span class="badge danger" title="' + esc(subIns.ban_reason || '') + '">🚫 网段封禁</span>');
      } else if (bannedMemberCount > 0) {
        subStatusParts.push('<span class="badge danger">⚠️ 含 ' + bannedMemberCount + ' 个被封</span>');
      }
      if (subIns) {
        if (subWL) {
          const matchTxt = subIns.whitelist_match && subIns.whitelist_match !== targetCidr ? ' (' + subIns.whitelist_match + ')' : '';
          subStatusParts.push('<span class="badge ok">✅ ' + esc(wlTypeText(subIns.whitelist_type) + matchTxt) + '</span>');
        } else if (!subBanned) {
          subStatusParts.push('<span class="badge warn">网段未加白</span>');
        }
      }

      const subBtnText = sub.busy
        ? '处理中…'
        : (subBanned || bannedMemberCount > 0 ? '🔓 加白网段' : (subWL ? '↻ 续期网段' : '＋ 加白网段'));
      const subBtnCls = (subBanned || bannedMemberCount > 0)
        ? 'btn xs danger'
        : (subWL ? 'btn xs' : 'btn xs accent');

      const membersHTML = members.map(entry => {
        const ins = entry.inspect;
        const isBanned = !!(ins && ins.banned);
        const isWL = !!(ins && ins.whitelisted);
        const rowCls = ['ip-row'];
        if (entry.checked) rowCls.push('selected');
        if (isBanned) rowCls.push('is-banned');

        let statusHTML = '<span class="badge">检测中…</span>';
        if (ins) {
          const parts = [];
          if (isBanned) {
            parts.push('<span class="badge danger" title="' + esc(ins.ban_reason || '') + '">🚫 封禁' + (ins.ban_reason ? '：' + esc(ins.ban_reason) : '') + '</span>');
          }
          if (isWL) {
            const matchTxt = ins.whitelist_match && ins.whitelist_match !== entry.ip ? ' (' + ins.whitelist_match + ')' : '';
            parts.push('<span class="badge ok">✅ ' + esc(wlTypeText(ins.whitelist_type) + matchTxt) + '</span>');
          } else if (!isBanned) {
            parts.push('<span class="badge warn">未加白</span>');
          }
          statusHTML = parts.join('');
        }

        const chTags = Array.from(entry.channels).map(ch =>
          '<span class="tag-ch ' + channelTagClass(ch) + '">' + esc(ch) + '</span>'
        ).join('');
        const geoTag = entry.geo ? '<span class="tag-ch">📍 ' + esc(entry.geo) + '</span>' : '';

        const ipBtnText = entry.busy
          ? '处理中…'
          : (isBanned ? '🔓 加白解封' : (isWL ? '↻ 续期' : '＋ 加白'));
        const ipBtnCls = isBanned ? 'btn xs danger' : (isWL ? 'btn xs' : 'btn xs primary');

        return '<div class="' + rowCls.join(' ') + '">' +
          '<div class="ip-left">' +
            '<input type="checkbox" class="row-cb" data-cb-ip="' + esc(entry.ip) + '" ' + (entry.checked ? 'checked' : '') + ' ' + (!state.sessionAlive ? 'disabled' : '') + '>' +
            '<div class="ip-body">' +
              '<div class="ip-main-line"><span class="ip-addr">' + esc(entry.ip) + '</span>' + statusHTML + '</div>' +
              '<div class="ip-meta-line">' + chTags + geoTag + '</div>' +
            '</div>' +
          '</div>' +
          '<div class="row-actions">' +
            '<button type="button" class="' + ipBtnCls + '" data-add-ip="' + esc(entry.ip) + '" ' + (entry.busy || !state.sessionAlive ? 'disabled' : '') + '>' + ipBtnText + '</button>' +
          '</div>' +
        '</div>';
      }).join('');

      return '<div class="' + grpCls.join(' ') + '">' +
        '<div class="subnet-head">' +
          '<div class="subnet-left">' +
            '<input type="checkbox" class="row-cb" data-cb-subnet="' + esc(sub.key) + '" ' + (sub.checked ? 'checked' : '') + ' ' + (!state.sessionAlive ? 'disabled' : '') + '>' +
            '<div class="subnet-info">' +
              '<span class="subnet-cidr">' + esc(targetCidr) + '</span>' +
              prefixToggle + famBadge + cntBadge + subStatusParts.join('') +
            '</div>' +
          '</div>' +
          '<div class="row-actions">' +
            '<button type="button" class="' + subBtnCls + '" data-add-subnet="' + esc(sub.key) + '" ' + (sub.busy || !state.sessionAlive ? 'disabled' : '') + '>' + subBtnText + '</button>' +
          '</div>' +
        '</div>' +
        '<div class="subnet-members">' + membersHTML + '</div>' +
      '</div>';
    }).join('');

    host.querySelectorAll('[data-cb-subnet]').forEach(cb => {
      cb.onchange = () => {
        const sub = state.subnetMap.get(cb.dataset.cbSubnet);
        if (sub) {
          sub.checked = cb.checked;
          renderIPCards();
        }
      };
    });
    host.querySelectorAll('[data-sub-prefix]').forEach(btn => {
      btn.onclick = () => {
        const sub = state.subnetMap.get(btn.dataset.subPrefix);
        const bits = Number(btn.dataset.bits);
        if (sub && (bits === 64 || bits === 56) && sub.prefixBits !== bits) {
          sub.prefixBits = bits;
          renderIPCards();
          scheduleInspect();
        }
      };
    });
    host.querySelectorAll('[data-add-subnet]').forEach(btn => {
      btn.onclick = () => addSingleSubnet(btn.dataset.addSubnet);
    });
    host.querySelectorAll('[data-cb-ip]').forEach(cb => {
      cb.onchange = () => {
        const entry = state.ipMap.get(cb.dataset.cbIp);
        if (entry) {
          entry.checked = cb.checked;
          renderIPCards();
        }
      };
    });
    host.querySelectorAll('[data-add-ip]').forEach(btn => {
      btn.onclick = () => addSingleIP(btn.dataset.addIp);
    });
    updateStickyBar();
  }

  // Collect selected subnets + selected single IPs independently (NEVER merge single IPs into subnets!)
  function collectSelectedTargets() {
    const groups = buildSubnetGroups();
    const out = [];
    let subnetCount = 0;
    let ipCount = 0;
    const seenExact = new Set();

    groups.forEach(g => {
      if (g.sub.checked) {
        if (!seenExact.has(g.targetCidr)) {
          seenExact.add(g.targetCidr);
          out.push({
            kind: 'subnet',
            key: g.key,
            cidr: g.targetCidr,
            remark: buildSubnetAutoRemark(g, g.targetCidr),
          });
          subnetCount++;
        }
      }
      g.members.forEach(entry => {
        if (entry.checked) {
          if (!seenExact.has(entry.ip)) {
            seenExact.add(entry.ip);
            out.push({
              kind: 'ip',
              key: entry.ip,
              cidr: entry.ip,
              remark: buildIPAutoRemark(entry),
            });
            ipCount++;
          }
        }
      });
    });

    return { items: out, subnetCount, ipCount };
  }

  function updateStickyBar() {
    const sel = collectSelectedTargets();
    const total = sel.items.length;
    document.getElementById('selectedCount').textContent = String(total);
    const parts = [];
    if (sel.subnetCount > 0) parts.push(sel.subnetCount + ' 网段');
    if (sel.ipCount > 0) parts.push(sel.ipCount + ' 单IP');
    document.getElementById('selectedBreakdown').textContent = parts.length ? '（' + parts.join(' · ') + '）' : '';
    const btn = document.getElementById('btnApplySelected');
    btn.disabled = !state.sessionAlive || total === 0;
    document.getElementById('selectedHint').textContent = total > 0
      ? sel.items.map(x => x.cidr).join(', ')
      : '勾选网段或单个 IP，或点击右侧按钮单独添加';
  }

  async function submitItems(items, onDone) {
    const opts = getSelectedApplyOptions();
    const payload = Object.assign({}, opts, { items });
    const res = await callSessionAPI('apply', payload);
    const okCnt = (res.added_count || 0) + (res.preserved_count || 0);
    const unbanCnt = Array.isArray(res.unbanned_cidrs) ? res.unbanned_cidrs.length : 0;
    const errs = (res.results || []).filter(r => !r.ok);
    if (okCnt > 0) {
      let msg = '✅ 已同步全网白名单 ' + okCnt + ' 项（独立保存）';
      if (unbanCnt > 0) msg += '，并解封 ' + unbanCnt + ' 项';
      if (Array.isArray(res.pruned_cidrs) && res.pruned_cidrs.length > 0) {
        msg += '（淘汰旧敲门 ' + res.pruned_cidrs.length + ' 项）';
      }
      toast(msg, 'ok');
    }
    if (errs.length > 0) {
      toast('⚠️ 部分项未添加：' + errs.map(e => e.input + ' (' + e.error + ')').join('；'), 'warn');
    }
    await inspectAllDiscovered();
    if (onDone) onDone(res);
  }

  async function addSingleIP(ip) {
    const entry = state.ipMap.get(ip);
    if (!entry || entry.busy) return;
    entry.busy = true;
    renderIPCards();
    try {
      await submitItems([{ cidr: entry.ip, remark: buildIPAutoRemark(entry) }]);
      entry.checked = false;
    } catch (err) {
      toast(err.message || '提交失败', 'err');
    } finally {
      entry.busy = false;
      renderIPCards();
    }
  }

  async function addSingleSubnet(groupKey) {
    const group = buildSubnetGroups().find(g => g.key === groupKey);
    if (!group || group.sub.busy) return;
    group.sub.busy = true;
    renderIPCards();
    try {
      await submitItems([{ cidr: group.targetCidr, remark: buildSubnetAutoRemark(group, group.targetCidr) }]);
      group.sub.checked = false;
    } catch (err) {
      toast(err.message || '提交失败', 'err');
    } finally {
      group.sub.busy = false;
      renderIPCards();
    }
  }

  async function addSelectedEntries() {
    const sel = collectSelectedTargets();
    if (!sel.items.length) return;
    const btn = document.getElementById('btnApplySelected');
    btn.disabled = true;
    btn.textContent = '同步中…';
    try {
      await submitItems(sel.items.map(x => ({ cidr: x.cidr, remark: x.remark })));
      state.subnetMap.forEach(s => { s.checked = false; });
      state.ipMap.forEach(e => { e.checked = false; });
      renderIPCards();
    } catch (err) {
      toast(err.message || '批量提交失败', 'err');
    } finally {
      btn.textContent = '✅ 加入白名单';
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
      el.textContent = '⏳ 剩余 ' + m + ':' + String(s).padStart(2, '0');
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
    ttlDefOpt.textContent = d <= 0 ? '默认（永久）' : '默认（' + d + '小时）';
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

  document.getElementById('btnSelectAllIPs').onclick = () => {
    if (!state.ipMap.size) { toast('暂未扫描到可勾选的 IP', 'info'); return; }
    state.ipMap.forEach(e => { e.checked = true; });
    renderIPCards();
  };
  document.getElementById('btnSelectAllSubnets').onclick = () => {
    if (!state.subnetMap.size) { toast('暂未扫描到可勾选的网段', 'info'); return; }
    state.subnetMap.forEach(s => { s.checked = true; });
    renderIPCards();
  };
  document.getElementById('btnSelectBanned').onclick = () => {
    let n = 0;
    state.subnetMap.forEach(s => { s.checked = false; });
    state.ipMap.forEach(e => {
      e.checked = !!(e.inspect && e.inspect.banned);
      if (e.checked) n++;
    });
    renderIPCards();
    if (!n) toast('当前没有检测到处于黑名单封禁状态的 IP', 'info');
  };
  document.getElementById('btnSelectUnwhitelisted').onclick = () => {
    state.subnetMap.forEach(s => { s.checked = false; });
    state.ipMap.forEach(e => { e.checked = !(e.inspect && e.inspect.whitelisted); });
    renderIPCards();
  };
  document.getElementById('btnSelectClear').onclick = () => {
    state.subnetMap.forEach(s => { s.checked = false; });
    state.ipMap.forEach(e => { e.checked = false; });
    renderIPCards();
  };

  document.getElementById('btnCopyKnockFull').onclick = async () => {
    try { await navigator.clipboard.writeText(knockFullTemplate); toast('已复制完整敲门链接模板', 'ok'); }
    catch { toast(knockFullTemplate, 'info'); }
  };
  document.getElementById('btnCopyHelperRepo').onclick = async () => {
    try { await navigator.clipboard.writeText(helperRepoUrl); toast('已复制本地助手 GitHub 链接', 'ok'); }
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
