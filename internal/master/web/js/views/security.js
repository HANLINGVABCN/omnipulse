import { api, closeModal, esc, showModal, syncRoutePath, toast } from '../api.js?v=79';

let activeTab = 'policy';
let secContainer = null;
let secEmbedded = false;
let lastData = null;

let evCategory = 'all';
let evSeverity = 'all';
let evQuery = '';
let banSearch = '';
let banKindFilter = 'all';
let banFilters = new Set();
let banShowAll = false;
let secWlSearch = '';
let secWlFilter = 'all';

export function setSecurityTab(tab) {
  if (['policy', 'bans', 'whitelist', 'events'].includes(tab)) {
    activeTab = tab;
  }
}

function fmtTime(iso) {
  if (!iso) return '-';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso);
  const pad = n => String(n).padStart(2, '0');
  return `${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

function fmtRemaining(b) {
  if (b.permanent || !b.expires_at) return '<span class="badge danger">♾️ 永久</span>';
  const diffMs = new Date(b.expires_at).getTime() - Date.now();
  if (diffMs <= 0) return '<span class="badge">已过期</span>';
  const mins = Math.ceil(diffMs / 60000);
  if (mins < 60) return `<span class="badge warn">剩 ${mins}分</span>`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 48) return `<span class="badge warn">剩 ${hrs}时${mins % 60}分</span>`;
  return `<span class="badge warn">剩 ${Math.floor(hrs / 24)}天</span>`;
}

function sevBadge(sev) {
  if (sev === 'critical') return '<span class="badge danger">严重</span>';
  if (sev === 'high') return '<span class="badge danger">高危</span>';
  if (sev === 'warn') return '<span class="badge warn">警告</span>';
  return '<span class="badge">记录</span>';
}

function catLabel(cat) {
  return {
    login: '登录', '2fa': '2FA', webdav: 'WebDAV', api: 'API/Token',
    scanner: '恶意扫描', bad_ua: '恶意UA', flood: 'CC洪泛',
    notfound: '404枚举', subnet: 'C段联动', firewall: '防火墙联动', strict_whitelist: '严格白名单',
    ban: '拦截', ssrf: 'SSRF', admin: '管理', agent: '节点',
  }[cat] || cat || '-';
}

function actionBadge(act) {
  if (act === 'banned') return '<span class="badge danger">已封禁</span>';
  if (act === 'blocked') return '<span class="badge warn">已拦截</span>';
  if (act === 'failed') return '<span class="badge warn">失败</span>';
  if (act === 'unbanned') return '<span class="badge ok">已解封</span>';
  return '<span class="badge ok">放行</span>';
}

function banInline(id, val) {
  const num = Number.isFinite(Number(val)) ? Math.max(0, Math.floor(Number(val))) : 0;
  const isPerm = num === 0;
  return `
    <span class="inline-field">封禁
      <input id="${id}" data-ban-min="1" type="number" min="0" max="525600" class="input mono" value="${num}">分
      <span class="badge ${isPerm ? 'danger' : ''}" data-ban-badge="${id}" style="font-size:10.5px;padding:1px 5px">${isPerm ? '♾️永久' : '0=永久'}</span>
    </span>
  `;
}

const POLICY_PRESETS = {
  balanced: {
    label: '标准·纯临时', enabled: true,
    login_max_fails: 5, login_window_sec: 300, login_ban_minutes: 60,
    totp_max_fails: 3, totp_window_sec: 300, totp_ban_minutes: 1440,
    webdav_max_fails: 5, webdav_window_sec: 300, webdav_ban_minutes: 120,
    api_unauth_max_fails: 15, api_window_sec: 300, api_ban_minutes: 60,
    scanner_auto_ban: true, scanner_max_hits: 3, scanner_window_sec: 300, scanner_ban_minutes: 1440,
    flood_auto_ban: true, flood_max_reqs: 120, flood_window_sec: 10, flood_ban_minutes: 60,
    notfound_auto_ban: true, notfound_max_hits: 20, notfound_window_sec: 60, notfound_ban_minutes: 180,
    bad_ua_auto_ban: true, bad_ua_ban_minutes: 1440, block_empty_ua: false,
    subnet_auto_ban: true, subnet_ban_ip_threshold: 3, subnet_ban_minutes: 1440,
    device_ban_enabled: true, device_ban_with_ip: false, auto_escalate: true, repeat_perm_threshold: 0, sync_to_cluster_firewall: true,
  },
  strict: {
    label: '零容忍·临时长封', enabled: true,
    login_max_fails: 3, login_window_sec: 300, login_ban_minutes: 1440,
    totp_max_fails: 2, totp_window_sec: 300, totp_ban_minutes: 10080,
    webdav_max_fails: 3, webdav_window_sec: 300, webdav_ban_minutes: 1440,
    api_unauth_max_fails: 6, api_window_sec: 300, api_ban_minutes: 1440,
    scanner_auto_ban: true, scanner_max_hits: 1, scanner_window_sec: 300, scanner_ban_minutes: 10080,
    flood_auto_ban: true, flood_max_reqs: 60, flood_window_sec: 10, flood_ban_minutes: 1440,
    notfound_auto_ban: true, notfound_max_hits: 10, notfound_window_sec: 60, notfound_ban_minutes: 1440,
    bad_ua_auto_ban: true, bad_ua_ban_minutes: 10080, block_empty_ua: true,
    subnet_auto_ban: true, subnet_ban_ip_threshold: 2, subnet_ban_minutes: 10080,
    device_ban_enabled: true, device_ban_with_ip: true, auto_escalate: true, repeat_perm_threshold: 0, sync_to_cluster_firewall: true,
  },
  perm_all: {
    label: '极端·全永久(0)', enabled: true,
    login_max_fails: 3, login_window_sec: 300, login_ban_minutes: 0,
    totp_max_fails: 2, totp_window_sec: 300, totp_ban_minutes: 0,
    webdav_max_fails: 3, webdav_window_sec: 300, webdav_ban_minutes: 0,
    api_unauth_max_fails: 6, api_window_sec: 300, api_ban_minutes: 0,
    scanner_auto_ban: true, scanner_max_hits: 1, scanner_window_sec: 300, scanner_ban_minutes: 0,
    flood_auto_ban: true, flood_max_reqs: 60, flood_window_sec: 10, flood_ban_minutes: 0,
    notfound_auto_ban: true, notfound_max_hits: 10, notfound_window_sec: 60, notfound_ban_minutes: 0,
    bad_ua_auto_ban: true, bad_ua_ban_minutes: 0, block_empty_ua: true,
    subnet_auto_ban: true, subnet_ban_ip_threshold: 2, subnet_ban_minutes: 0,
    device_ban_enabled: true, device_ban_with_ip: true, auto_escalate: true, repeat_perm_threshold: 1, sync_to_cluster_firewall: true,
  },
};

export async function renderSecurityView(container, opts = null) {
  secContainer = container;
  if (opts && typeof opts.embedded === 'boolean') secEmbedded = opts.embedded;
  if (opts && opts.tab) setSecurityTab(opts.tab);
  const routeBase = secEmbedded ? 'settings/security' : 'security';
  syncRoutePath(activeTab === 'policy' ? routeBase : `${routeBase}/${activeTab}`);

  container.innerHTML = `<div class="muted" style="padding:12px">正在加载网站安全防护...</div>`;
  try {
    const data = await api(`/api/security/overview?all=${banShowAll ? '1' : '0'}`);
    lastData = data;
    paintSecurityView(container, data);
  } catch (err) {
    container.innerHTML = `<div style="color:var(--ui-danger);padding:12px">加载失败：${esc(err.message)}</div>`;
  }
}

function paintSecurityView(container, data) {
  const st = data.stats || {};
  const cur = data.current_client || {};
  const activeBanCount = (st.active_ip_bans || 0) + (st.active_device_bans || 0);
  const routeBase = secEmbedded ? 'settings/security' : 'security';

  container.innerHTML = `
    <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;margin-bottom:10px">
      <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
        <span class="badge ${st.enabled ? 'ok' : 'danger'}">${st.enabled ? '● 网站防护运行中' : '○ 防护已停用'}</span>
        <span class="badge ${st.strict_whitelist ? 'ok' : ''}">${st.strict_whitelist ? '🛡️ 网站严格白名单已开启' : '🌐 网站严格白名单未开'}</span>
        <span class="badge accent">🔗 黑/白名单与防火墙联防双向同步</span>
        <span class="badge mono">当前 IP: ${esc(cur.ip || '-')} · ${esc(cur.device_label || '')}</span>
      </div>
      <div class="btn-row" style="flex-wrap:wrap">
        <button class="btn sm ${st.strict_whitelist ? 'danger' : 'primary'}" id="btnToggleWebStrict">${st.strict_whitelist ? '🛡️ 关闭严格白名单' : '🛡️ 开启严格白名单'}</button>
        ${data.current_is_wl ? `<span class="badge ok">✓ 本机已加白</span>` : `<button class="btn sm" id="btnWhitelistSelf">🛡️ 本机加白</button>`}
        <button class="btn sm primary" id="btnQuickManualBan">＋ 手动封禁</button>
        <button class="btn sm danger" id="btnRevokeSessions">⚡ 吊销其他会话 (#${data.session_epoch || 0})</button>
        <button class="btn sm" id="btnSecRefresh">↻</button>
      </div>
    </div>

    <div class="kpi-strip" style="margin-bottom:10px">
      <div class="kpi-cell"><span class="kpi-k">当前封禁 (IP/设备)</span><span class="kpi-v" style="color:${activeBanCount > 0 ? 'var(--ui-danger)' : 'var(--ui-ok)'}">${st.active_ip_bans || 0} / ${st.active_device_bans || 0}</span></div>
      <div class="kpi-cell"><span class="kpi-k">24h 拦截与封禁</span><span class="kpi-v" style="color:${(st.blocked_24h || 0) > 0 ? 'var(--ui-warn)' : 'var(--ui-text)'}">${st.blocked_24h || 0}</span></div>
      <div class="kpi-cell"><span class="kpi-k">24h 认证失败</span><span class="kpi-v">${st.auth_fails_24h || 0}</span></div>
      <div class="kpi-cell"><span class="kpi-k">24h 扫描/CC/404</span><span class="kpi-v">${st.scanner_hits_24h || 0}</span></div>
      <div class="kpi-cell"><span class="kpi-k">白名单保护</span><span class="kpi-v" style="color:var(--ui-ok)">${st.whitelist_count || 0}</span></div>
    </div>

    <div class="sub-tabs" style="margin-bottom:10px">
      <button class="tab-btn ${activeTab === 'policy' ? 'active' : ''}" data-sec-tab="policy">⚙️ 封禁策略 (10项)</button>
      <button class="tab-btn ${activeTab === 'bans' ? 'active' : ''}" data-sec-tab="bans">🚫 黑名单 (${activeBanCount})</button>
      <button class="tab-btn ${activeTab === 'whitelist' ? 'active' : ''}" data-sec-tab="whitelist">🛡️ 白名单 (${getUnifiedSecWhitelist(data).length})</button>
      <button class="tab-btn ${activeTab === 'events' ? 'active' : ''}" data-sec-tab="events">📜 安全日志 (${st.total_events || 0})</button>
    </div>

    <div id="secTabBody"></div>
  `;

  container.querySelectorAll('[data-sec-tab]').forEach(btn => {
    btn.onclick = () => {
      activeTab = btn.dataset.secTab;
      syncRoutePath(activeTab === 'policy' ? routeBase : `${routeBase}/${activeTab}`);
      paintSecurityView(container, data);
    };
  });
  const btnSelf = container.querySelector('#btnWhitelistSelf');
  if (btnSelf) {
    btnSelf.onclick = async () => {
      try {
        await api('/api/security/whitelist', { method: 'POST', json: { cidr: 'self', remark: '管理员当前 IP' } });
        toast('已将当前 IP 加入白名单并同步至防火墙联防', 'ok');
        renderSecurityView(container);
      } catch (e) { toast(e.message, 'err'); }
    };
  }
  const btnWebStrict = container.querySelector('#btnToggleWebStrict');
  if (btnWebStrict) {
    btnWebStrict.onclick = async () => {
      const next = !st.strict_whitelist;
      if (next && !confirm('确认开启「网站/隧道严格白名单」？\n开启后，除白名单 IP 外，所有其他机器（含通过 Cloudflare 隧道/反代访问）将被直接 403 拦截；系统会自动将你当前 IP 加白防止锁死。')) return;
      try {
        await api('/api/security/strict', { method: 'POST', json: { enabled: next } });
        toast(next ? '已开启网站严格白名单（仅放行白名单 IP）' : '已关闭网站严格白名单', 'ok');
        renderSecurityView(container);
      } catch (e) { toast(e.message, 'err'); }
    };
  }
  container.querySelector('#btnQuickManualBan').onclick = () => openManualBanModal();
  container.querySelector('#btnSecRefresh').onclick = () => renderSecurityView(container);
  container.querySelector('#btnRevokeSessions').onclick = async () => {
    if (!confirm('确认立即吊销其他所有浏览器和设备上的登录会话？当前页面会自动保持登录。')) return;
    try {
      const res = await api('/api/security/sessions/revoke', { method: 'POST' });
      if (res.token) { try { localStorage.setItem('omnipulse_token', res.token); localStorage.setItem('geopulse_session', res.token); } catch {} }
      toast('已强制吊销全部旧会话令牌', 'ok');
      renderSecurityView(container);
    } catch (e) { toast(e.message, 'err'); }
  };

  const body = container.querySelector('#secTabBody');
  if (activeTab === 'policy') renderPolicyTab(body, data);
  else if (activeTab === 'bans') renderBansTab(body, data);
  else if (activeTab === 'whitelist') renderWhitelistTab(body, data);
  else if (activeTab === 'events') renderEventsTab(body, data);
}

const SEC_PRESET_META = {
  balanced: { label: '🟢 标准·纯临时', badgeCls: 'ok', toneCls: 'tone-ok' },
  strict:   { label: '🟠 零容忍·临时长封', badgeCls: 'warn', toneCls: 'tone-warn' },
  perm_all: { label: '🔴 极端·全永久(0)', badgeCls: 'danger', toneCls: 'tone-danger' },
  custom:   { label: '🛠️ 自定义', badgeCls: '', toneCls: '' },
};

const SEC_PRESET_KEYS = [
  'enabled',
  'login_max_fails', 'login_window_sec', 'login_ban_minutes',
  'totp_max_fails', 'totp_window_sec', 'totp_ban_minutes',
  'webdav_max_fails', 'webdav_window_sec', 'webdav_ban_minutes',
  'api_unauth_max_fails', 'api_window_sec', 'api_ban_minutes',
  'scanner_auto_ban', 'scanner_max_hits', 'scanner_window_sec', 'scanner_ban_minutes',
  'flood_auto_ban', 'flood_max_reqs', 'flood_window_sec', 'flood_ban_minutes',
  'notfound_auto_ban', 'notfound_max_hits', 'notfound_window_sec', 'notfound_ban_minutes',
  'bad_ua_auto_ban', 'bad_ua_ban_minutes', 'block_empty_ua',
  'subnet_auto_ban', 'subnet_ban_ip_threshold', 'subnet_ban_minutes',
  'device_ban_enabled', 'device_ban_with_ip', 'auto_escalate', 'repeat_perm_threshold', 'sync_to_cluster_firewall',
];

function detectSecurityPreset(cur) {
  for (const [k, pre] of Object.entries(POLICY_PRESETS)) {
    let ok = true;
    for (const f of SEC_PRESET_KEYS) {
      if (typeof pre[f] === 'boolean') {
        if (Boolean(cur[f]) !== Boolean(pre[f])) { ok = false; break; }
      } else if (Number(cur[f] ?? 0) !== Number(pre[f] ?? 0)) {
        ok = false; break;
      }
    }
    if (ok) return k;
  }
  return 'custom';
}

function renderPolicyTab(host, data) {
  const p = data.policy || {};
  const initPre = detectSecurityPreset(p);
  const initMeta = SEC_PRESET_META[initPre] || SEC_PRESET_META.custom;
  const pCls = (k) => k === initPre ? `btn sm bp-preset-active ${SEC_PRESET_META[k].toneCls}` : 'btn sm';
  host.innerHTML = `
    <div class="rule-list">
      <div class="compact-toolbar">
        <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
          <label style="display:inline-flex;align-items:center;gap:6px;font-size:12.5px;cursor:pointer">
            <input type="checkbox" id="polEnabled" ${p.enabled ? 'checked' : ''}><strong>启用全局防护引擎</strong>
          </label>
          <span id="secPresetBadge" class="badge ${initMeta.badgeCls}" style="font-size:11px">当前：${initMeta.label}</span>
          <span id="secDirtyBadge" class="badge warn hidden" style="font-size:11px">● 有未保存修改</span>
          <span class="badge warn" style="font-size:11px">💡 封禁时长填 0 = ♾️ 永久封禁</span>
        </div>
        <div class="btn-row" style="flex-wrap:wrap">
          <button type="button" class="${pCls('balanced')}" data-preset="balanced" title="均衡阈值 · 纯临时不无限转永久">🟢 标准·纯临时</button>
          <button type="button" class="${pCls('strict')}" data-preset="strict" title="零容忍最严阈值 · 1~7天临时长封 · 累犯翻倍不无限膨胀">🟠 零容忍·临时长封</button>
          <button type="button" class="${pCls('perm_all')}" data-preset="perm_all" title="极端场景 · 命中即永久封禁（黑名单会持续增长）">🔴 极端·全永久(0)</button>
          <button type="button" class="btn sm primary" id="btnSavePolicyTop">💾 保存策略</button>
        </div>
      </div>

      <div class="rule-row" style="background:${p.strict_whitelist ? 'rgba(16,185,129,0.08)' : 'transparent'}">
        <div>
          <div class="rule-meta-title"><input type="checkbox" id="polStrictWL" ${p.strict_whitelist ? 'checked' : ''}> 🛡️ 0. 网站 / Cloudflare 隧道严格白名单模式</div>
          <div class="rule-meta-desc">开启后，除「白名单」列表内的 IP 外，所有其他机器访问面板、API、WebDAV、隧道入口均直接 403 拦截（自动加白当前 IP 防锁死）。</div>
        </div>
        <div class="rule-controls">
          <span class="badge ${p.strict_whitelist ? 'ok' : ''}">${p.strict_whitelist ? '已开启 · 仅白名单可访问' : '已关闭 · 按黑名单拦截'}</span>
        </div>
      </div>

      <div class="rule-section-head">入口防爆破与异常流量（1 - 6）</div>

      <div class="rule-row">
        <div><div class="rule-meta-title">🔑 1. 控制台账号密码防爆破</div><div class="rule-meta-desc">限制错误密码尝试频率，超限自动封禁来源 IP。</div></div>
        <div class="rule-controls">
          <span class="inline-field">失败 <input id="polLoginMax" type="number" min="1" max="100" class="input mono" value="${p.login_max_fails ?? 5}">次</span>
          <span class="inline-field">时间窗 <input id="polLoginWin" type="number" min="10" max="86400" class="input mono" value="${p.login_window_sec ?? 300}">秒</span>
          ${banInline('polLoginBan', p.login_ban_minutes ?? 60)}
        </div>
      </div>

      <div class="rule-row">
        <div><div class="rule-meta-title">🛡️ 2. 2FA 动态码 / 恢复码独立防爆破</div><div class="rule-meta-desc">与普通密码拆分，可单独设更严阈值或直接 0 永久封禁。</div></div>
        <div class="rule-controls">
          <span class="inline-field">失败 <input id="polTotpMax" type="number" min="1" max="50" class="input mono" value="${p.totp_max_fails ?? 3}">次</span>
          <span class="inline-field">时间窗 <input id="polTotpWin" type="number" min="10" max="86400" class="input mono" value="${p.totp_window_sec ?? 300}">秒</span>
          ${banInline('polTotpBan', p.totp_ban_minutes ?? 1440)}
        </div>
      </div>

      <div class="rule-row">
        <div><div class="rule-meta-title">📁 3. WebDAV 严格 IP / 设备防爆破</div><div class="rule-meta-desc">保留 WebDAV 原有认证与挂载方式不变，仅对爆破 IP/设备严格封禁。</div></div>
        <div class="rule-controls">
          <span class="inline-field">失败 <input id="polDavMax" type="number" min="1" max="100" class="input mono" value="${p.webdav_max_fails ?? 5}">次</span>
          <span class="inline-field">时间窗 <input id="polDavWin" type="number" min="10" max="86400" class="input mono" value="${p.webdav_window_sec ?? 300}">秒</span>
          ${banInline('polDavBan', p.webdav_ban_minutes ?? 120)}
        </div>
      </div>

      <div class="rule-row">
        <div><div class="rule-meta-title">🌐 4. 未授权 API / MCP / 订阅 / 外链探测</div><div class="rule-meta-desc">监控 401/403 与无效 Token 探测行为。</div></div>
        <div class="rule-controls">
          <span class="inline-field">失败 <input id="polApiMax" type="number" min="1" max="500" class="input mono" value="${p.api_unauth_max_fails ?? 15}">次</span>
          <span class="inline-field">时间窗 <input id="polApiWin" type="number" min="10" max="86400" class="input mono" value="${p.api_window_sec ?? 300}">秒</span>
          ${banInline('polApiBan', p.api_ban_minutes ?? 60)}
        </div>
      </div>

      <div class="rule-row">
        <div>
          <div class="rule-meta-title"><input type="checkbox" id="polFloodOn" ${p.flood_auto_ban ? 'checked' : ''}> 🌊 5. 高频 CC / 洪泛请求限速</div>
          <div class="rule-meta-desc">未认证突刺流量超限返 429 并拉黑（豁免已登录与正常 WebDAV）。</div>
        </div>
        <div class="rule-controls">
          <span class="inline-field">上限 <input id="polFloodMax" type="number" min="10" max="10000" class="input mono" value="${p.flood_max_reqs ?? 120}">次</span>
          <span class="inline-field">时间窗 <input id="polFloodWin" type="number" min="5" max="3600" class="input mono" value="${p.flood_window_sec ?? 10}">秒</span>
          ${banInline('polFloodBan', p.flood_ban_minutes ?? 60)}
        </div>
      </div>

      <div class="rule-row">
        <div>
          <div class="rule-meta-title"><input type="checkbox" id="polNfOn" ${p.notfound_auto_ban ? 'checked' : ''}> 🔍 6. 批量 404 路径枚举 / 目录爆破</div>
          <div class="rule-meta-desc">捕捉盲猜安装 Token、下载路径、隐藏接口的高频 404 扫描。</div>
        </div>
        <div class="rule-controls">
          <span class="inline-field">次数 <input id="polNfMax" type="number" min="3" max="500" class="input mono" value="${p.notfound_max_hits ?? 20}">次</span>
          <span class="inline-field">时间窗 <input id="polNfWin" type="number" min="10" max="86400" class="input mono" value="${p.notfound_window_sec ?? 60}">秒</span>
          ${banInline('polNfBan', p.notfound_ban_minutes ?? 180)}
        </div>
      </div>

      <div id="polRowsMore"></div>
    </div>
  `;
  renderPolicyRowsMore(host, p);
}

function renderPolicyRowsMore(host, p) {
  host.querySelector('#polRowsMore').innerHTML = `
    <div class="rule-section-head">特征扫描、恶意工具、C段与设备联动（7 - 10）</div>

    <div class="rule-row">
      <div>
        <div class="rule-meta-title"><input type="checkbox" id="polScanOn" ${p.scanner_auto_ban ? 'checked' : ''}> 🕷️ 7. 漏洞路径扫描器 &amp; 自定义诱饵</div>
        <div class="rule-meta-desc">内置 /.env、/.git、/wp-login.php、目录穿越、SQL/JNDI；支持自定义诱饵路径。</div>
      </div>
      <div class="rule-controls">
        <span class="inline-field">命中 <input id="polScanMax" type="number" min="1" max="50" class="input mono" value="${p.scanner_max_hits ?? 3}">次</span>
        <span class="inline-field">时间窗 <input id="polScanWin" type="number" min="10" max="86400" class="input mono" value="${p.scanner_window_sec ?? 300}">秒</span>
        ${banInline('polScanBan', p.scanner_ban_minutes ?? 1440)}
        <span class="inline-field">诱饵 <input id="polTrapPaths" class="input mono wide" value="${esc((p.custom_trap_paths || []).join(', '))}" placeholder="/admin, /backup.zip"></span>
      </div>
    </div>

    <div class="rule-row">
      <div>
        <div class="rule-meta-title"><input type="checkbox" id="polBadUAOn" ${p.bad_ua_auto_ban ? 'checked' : ''}> 🤖 8. 恶意 UA / 攻击扫描工具秒封</div>
        <div class="rule-meta-desc">命中 sqlmap/nikto/nmap/masscan/nuclei/hydra/gobuster/ffuf 等直接拦截（默认 0=永久）。</div>
      </div>
      <div class="rule-controls">
        ${banInline('polBadUABan', p.bad_ua_ban_minutes ?? 0)}
        <label class="inline-field" style="cursor:pointer"><input type="checkbox" id="polBlockEmptyUA" ${p.block_empty_ua ? 'checked' : ''}> 拦截空 UA</label>
        <span class="inline-field">自定义 UA <input id="polCustomUAs" class="input mono wide" value="${esc((p.custom_bad_uas || []).join(', '))}" placeholder="zmeu, scrapy"></span>
      </div>
    </div>

    <div class="rule-row">
      <div>
        <div class="rule-meta-title"><input type="checkbox" id="polSubnetOn" ${p.subnet_auto_ban ? 'checked' : ''}> 🌍 9. 同网段 C段 (/24 或 /64) 联动</div>
        <div class="rule-meta-desc">同 /24 内多个公网 IP 连续被封时自动整段拉黑（自动避开白名单与管理员网段）。</div>
      </div>
      <div class="rule-controls">
        <span class="inline-field">触发 IP 数 <input id="polSubnetThresh" type="number" min="2" max="50" class="input mono" value="${p.subnet_ban_ip_threshold ?? 3}"></span>
        ${banInline('polSubnetBan', p.subnet_ban_minutes ?? 1440)}
      </div>
    </div>

    <div class="rule-row">
      <div>
        <div class="rule-meta-title">🔗 10. 设备指纹、累犯升级、防火墙联防与反代信任</div>
        <div class="rule-meta-desc">IP 黑白名单默认与侧边栏「防火墙联防」实时双向同步；仅信任配置反代发来的真实客户端 IP 头。</div>
      </div>
      <div class="rule-controls">
        <label class="inline-field" style="cursor:pointer"><input type="checkbox" id="polDevBan" ${p.device_ban_enabled ? 'checked' : ''}> 设备指纹联动</label>
        <label class="inline-field" style="cursor:pointer"><input type="checkbox" id="polDevWithIP" ${p.device_ban_with_ip ? 'checked' : ''}> 封IP同步封设备</label>
        <label class="inline-field" style="cursor:pointer"><input type="checkbox" id="polEscalate" ${p.auto_escalate ? 'checked' : ''}> 累犯翻倍</label>
        <span class="inline-field">累犯转永久 <input id="polPermThresh" type="number" min="0" max="20" class="input mono" value="${p.repeat_perm_threshold ?? 3}">次</span>
        <label class="inline-field" style="cursor:pointer"><input type="checkbox" id="polSyncFW" ${p.sync_to_cluster_firewall !== false ? 'checked' : ''}> 同步集群防火墙</label>
        <span class="inline-field">受信任反代 <input id="polProxies" class="input mono wide" value="${esc((p.trusted_proxies || ['127.0.0.1/32', '::1/128']).join(', '))}"></span>
      </div>
    </div>

    <div class="compact-toolbar" style="border-bottom:0;border-top:1px solid var(--ui-border);justify-content:flex-end">
      <button class="btn sm primary" id="btnSavePolicy">💾 保存全部封禁策略（立即生效）</button>
    </div>
  `;
  bindPolicyEvents(host, p);
}

function bindPolicyEvents(host, savedPolicy) {
  const syncBanBadge = (input) => {
    const b = host.querySelector(`[data-ban-badge="${input.id}"]`);
    if (!b) return;
    const isPerm = String(input.value).trim() === '0';
    b.textContent = isPerm ? '♾️永久' : '0=永久';
    b.className = isPerm ? 'badge danger' : 'badge';
  };
  host.querySelectorAll('input[data-ban-min="1"]').forEach(inp => { inp.oninput = () => syncBanBadge(inp); });

  const numInt = (id, def) => {
    const raw = host.querySelector('#' + id).value.trim();
    if (raw === '') return def;
    const n = Number(raw);
    return Number.isFinite(n) ? Math.max(0, Math.floor(n)) : def;
  };
  const splitCSV = (id) => host.querySelector('#' + id).value.split(/[,，\n]/).map(s => s.trim()).filter(Boolean);

  const collectSecPayload = () => ({
    enabled: host.querySelector('#polEnabled').checked,
    strict_whitelist: host.querySelector('#polStrictWL').checked,
    login_max_fails: numInt('polLoginMax', 5), login_window_sec: numInt('polLoginWin', 300), login_ban_minutes: numInt('polLoginBan', 60),
    totp_max_fails: numInt('polTotpMax', 3), totp_window_sec: numInt('polTotpWin', 300), totp_ban_minutes: numInt('polTotpBan', 1440),
    webdav_max_fails: numInt('polDavMax', 5), webdav_window_sec: numInt('polDavWin', 300), webdav_ban_minutes: numInt('polDavBan', 120),
    api_unauth_max_fails: numInt('polApiMax', 15), api_window_sec: numInt('polApiWin', 300), api_ban_minutes: numInt('polApiBan', 60),
    scanner_auto_ban: host.querySelector('#polScanOn').checked, scanner_max_hits: numInt('polScanMax', 3), scanner_window_sec: numInt('polScanWin', 300), scanner_ban_minutes: numInt('polScanBan', 1440), custom_trap_paths: splitCSV('polTrapPaths'),
    flood_auto_ban: host.querySelector('#polFloodOn').checked, flood_max_reqs: numInt('polFloodMax', 120), flood_window_sec: numInt('polFloodWin', 10), flood_ban_minutes: numInt('polFloodBan', 60),
    notfound_auto_ban: host.querySelector('#polNfOn').checked, notfound_max_hits: numInt('polNfMax', 20), notfound_window_sec: numInt('polNfWin', 60), notfound_ban_minutes: numInt('polNfBan', 180),
    bad_ua_auto_ban: host.querySelector('#polBadUAOn').checked, bad_ua_ban_minutes: numInt('polBadUABan', 0), block_empty_ua: host.querySelector('#polBlockEmptyUA').checked, custom_bad_uas: splitCSV('polCustomUAs'),
    subnet_auto_ban: host.querySelector('#polSubnetOn').checked, subnet_ban_ip_threshold: numInt('polSubnetThresh', 3), subnet_ban_minutes: numInt('polSubnetBan', 1440),
    device_ban_enabled: host.querySelector('#polDevBan').checked, device_ban_with_ip: host.querySelector('#polDevWithIP').checked,
    auto_escalate: host.querySelector('#polEscalate').checked, repeat_perm_threshold: numInt('polPermThresh', 3),
    sync_to_cluster_firewall: host.querySelector('#polSyncFW').checked, trusted_proxies: splitCSV('polProxies'),
  });

  const syncSecPresetUI = () => {
    const cur = collectSecPayload();
    const matched = detectSecurityPreset(cur);
    const meta = SEC_PRESET_META[matched] || SEC_PRESET_META.custom;
    const badge = host.querySelector('#secPresetBadge');
    if (badge) {
      badge.className = `badge ${meta.badgeCls}`.trim();
      badge.textContent = `当前：${meta.label}`;
    }
    host.querySelectorAll('[data-preset]').forEach(b => {
      const k = b.dataset.preset;
      const m = SEC_PRESET_META[k];
      b.className = k === matched ? `btn sm bp-preset-active ${m ? m.toneCls : ''}` : 'btn sm';
    });
    let dirty = false;
    if (savedPolicy) {
      for (const f of SEC_PRESET_KEYS) {
        if (typeof cur[f] === 'boolean') {
          if (Boolean(cur[f]) !== Boolean(savedPolicy[f])) { dirty = true; break; }
        } else if (Number(cur[f] ?? 0) !== Number(savedPolicy[f] ?? 0)) {
          dirty = true; break;
        }
      }
      if (!dirty && Boolean(cur.strict_whitelist) !== Boolean(savedPolicy.strict_whitelist)) dirty = true;
    }
    const db = host.querySelector('#secDirtyBadge');
    if (db) db.classList.toggle('hidden', !dirty);
    host.querySelector('#btnSavePolicyTop')?.classList.toggle('bp-save-dirty', dirty);
    host.querySelector('#btnSavePolicy')?.classList.toggle('bp-save-dirty', dirty);
  };

  host.querySelectorAll('.rule-list input').forEach(el => {
    el.addEventListener('input', syncSecPresetUI);
    el.addEventListener('change', syncSecPresetUI);
  });

  host.querySelectorAll('[data-preset]').forEach(btn => {
    btn.onclick = () => {
      const pre = POLICY_PRESETS[btn.dataset.preset];
      if (!pre) return;
      const setV = (id, v) => { const el = host.querySelector('#' + id); if (el) { el.value = v; syncBanBadge(el); } };
      const setC = (id, v) => { const el = host.querySelector('#' + id); if (el) el.checked = !!v; };
      setC('polEnabled', pre.enabled);
      setV('polLoginMax', pre.login_max_fails); setV('polLoginWin', pre.login_window_sec); setV('polLoginBan', pre.login_ban_minutes);
      setV('polTotpMax', pre.totp_max_fails); setV('polTotpWin', pre.totp_window_sec); setV('polTotpBan', pre.totp_ban_minutes);
      setV('polDavMax', pre.webdav_max_fails); setV('polDavWin', pre.webdav_window_sec); setV('polDavBan', pre.webdav_ban_minutes);
      setV('polApiMax', pre.api_unauth_max_fails); setV('polApiWin', pre.api_window_sec); setV('polApiBan', pre.api_ban_minutes);
      setC('polScanOn', pre.scanner_auto_ban); setV('polScanMax', pre.scanner_max_hits); setV('polScanWin', pre.scanner_window_sec); setV('polScanBan', pre.scanner_ban_minutes);
      setC('polFloodOn', pre.flood_auto_ban); setV('polFloodMax', pre.flood_max_reqs); setV('polFloodWin', pre.flood_window_sec); setV('polFloodBan', pre.flood_ban_minutes);
      setC('polNfOn', pre.notfound_auto_ban); setV('polNfMax', pre.notfound_max_hits); setV('polNfWin', pre.notfound_window_sec); setV('polNfBan', pre.notfound_ban_minutes);
      setC('polBadUAOn', pre.bad_ua_auto_ban); setV('polBadUABan', pre.bad_ua_ban_minutes); setC('polBlockEmptyUA', pre.block_empty_ua);
      setC('polSubnetOn', pre.subnet_auto_ban); setV('polSubnetThresh', pre.subnet_ban_ip_threshold); setV('polSubnetBan', pre.subnet_ban_minutes);
      setC('polDevBan', pre.device_ban_enabled); setC('polDevWithIP', pre.device_ban_with_ip);
      setC('polEscalate', pre.auto_escalate); setV('polPermThresh', pre.repeat_perm_threshold); setC('polSyncFW', pre.sync_to_cluster_firewall);
      syncSecPresetUI();
      toast(`已载入【${pre.label}】模板，点击保存即可生效`, 'ok');
    };
  });

  const savePolicy = async () => {
    const payload = collectSecPayload();
    try {
      await api('/api/security/policy', { method: 'PUT', json: payload });
      toast('安全封禁策略已保存并生效', 'ok');
      renderSecurityView(secContainer);
    } catch (e) { toast(e.message, 'err'); }
  };
  host.querySelector('#btnSavePolicy').onclick = savePolicy;
  host.querySelector('#btnSavePolicyTop').onclick = savePolicy;
}

let banPage = 1;
let banPageSize = 50;
let evPage = 1;
let evPageSize = 50;

function renderBansTab(host, data) {
  const allBans = Array.isArray(data.bans) ? data.bans : [];
  const fwSynced = Number(data.fw_blacklist_synced || 0);
  const dynNodeCnt = Number(data.dynamic_node_wl_count || 0);
  const selectedIds = new Set();

  host.innerHTML = `
    <div class="compact-panel">
      ${(fwSynced > 0 || dynNodeCnt > 0) ? `
      <div style="padding:7px 12px;font-size:12px;color:var(--ui-muted);border-bottom:1px solid var(--ui-border);background:color-mix(in srgb,var(--ui-accent) 4%,transparent);display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:6px">
        <span>🛡️ 已实时联动拦截防火墙全局黑名单 <strong class="mono" style="color:var(--ui-text)">${fwSynced}</strong> 条（威胁订阅与批量导入在内存中直接生效，下表仅展示 Web 防护与精选联动记录）</span>
        ${dynNodeCnt > 0 ? `<span class="mono" style="color:var(--ui-ok)">✓ ${dynNodeCnt} 个已接入节点 IP 自动免疫</span>` : ''}
      </div>` : ''}
      <div class="compact-toolbar" style="flex-wrap:wrap;gap:6px">
        <div class="btn-row" style="flex-wrap:wrap;flex:1">
          <input id="banSearchInput" class="input" style="max-width:210px;height:28px;padding:4px 8px;font-size:12px" placeholder="搜索 IP / CIDR / 设备 / 原因..." value="${esc(banSearch)}">
          <button class="btn sm ${banFilters.size === 0 ? 'primary' : ''}" data-bf="all">全部 <span id="secBanAllCnt" class="mono">(${allBans.length})</span></button>
          <button class="btn sm ${banFilters.has('ip') ? 'primary' : ''}" data-bf="ip">IP/CIDR</button>
          <button class="btn sm ${banFilters.has('device') ? 'primary' : ''}" data-bf="device">设备指纹</button>
          <button class="btn sm ${banFilters.has('perm') ? 'primary' : ''}" data-bf="perm">永久</button>
          <button class="btn sm ${banFilters.has('temp') ? 'primary' : ''}" data-bf="temp">临时</button>
          <label class="inline-field" style="cursor:pointer;font-size:12px"><input type="checkbox" id="chkBanAll" ${banShowAll ? 'checked' : ''}> 含已过期</label>
        </div>
        <div class="btn-row" style="flex-wrap:wrap">
          <label class="inline-field" style="cursor:pointer;font-size:12px;font-weight:600"><input type="checkbox" id="secBanChkAll"> 全选 <span id="secBanChkAllLbl" class="mono muted"></span></label>
          <select id="secBanSizeSel" class="input" style="width:86px;padding:3px 6px;font-size:11.5px">
            <option value="50" ${banPageSize === 50 ? 'selected' : ''}>50/页</option>
            <option value="100" ${banPageSize === 100 ? 'selected' : ''}>100/页</option>
            <option value="200" ${banPageSize === 200 ? 'selected' : ''}>200/页</option>
          </select>
          <button class="btn sm primary" id="btnAddBan">＋ 手动封禁</button>
        </div>
      </div>
      <div class="bl-batch-bar hidden" id="secBanBatchBar">
        <span>已勾选 <strong id="secBanSelCnt" class="mono">0</strong> 项 <button id="secBanSelAllFiltered" class="btn sm hidden" style="margin-left:6px"></button></span>
        <div class="btn-row">
          <button id="secBatchPerm" class="btn sm primary">批量转永久</button>
          <button id="secBatch24h" class="btn sm">批量改24h</button>
          <button id="secBatchDel" class="btn sm danger">批量解封</button>
          <button id="secBatchCancel" class="btn sm">取消</button>
        </div>
      </div>
      <div class="bl-scroll-box" style="padding:0" id="secBanScroll"></div>
      <div class="compact-toolbar" id="secBanPager" style="border-top:1px solid var(--ui-border);border-bottom:none;padding:7px 12px;flex-wrap:wrap;gap:6px"></div>
    </div>
  `;

  const scrollBox = host.querySelector('#secBanScroll');
  const pagerEl = host.querySelector('#secBanPager');
  const batchBar = host.querySelector('#secBanBatchBar');
  const selCntEl = host.querySelector('#secBanSelCnt');
  const selAllFiltBtn = host.querySelector('#secBanSelAllFiltered');
  const chkAll = host.querySelector('#secBanChkAll');

  const getFiltered = () => (Array.isArray(data.bans) ? data.bans : []).filter(b => {
    const wantIP = banFilters.has('ip'), wantDev = banFilters.has('device');
    if (wantIP && !wantDev && b.kind !== 'ip') return false;
    if (wantDev && !wantIP && b.kind !== 'device') return false;
    const wantPerm = banFilters.has('perm'), wantTemp = banFilters.has('temp');
    const isPerm = !!(b.permanent || !b.expires_at);
    if (wantPerm && !wantTemp && !isPerm) return false;
    if (wantTemp && !wantPerm && isPerm) return false;
    if (banSearch) {
      const q = banSearch.toLowerCase();
      if (!`${b.value} ${b.device_label || ''} ${b.reason || ''} ${b.category || ''}`.toLowerCase().includes(q)) return false;
    }
    return true;
  });

  const syncCountsAndSel = (filtered) => {
    const cntSpan = host.querySelector('#secBanAllCnt');
    if (cntSpan) cntSpan.textContent = `(${(data.bans || []).length})`;
    const lblSpan = host.querySelector('#secBanChkAllLbl');
    if (lblSpan && filtered) lblSpan.textContent = `(全部 ${filtered.length} 条)`;
    const tabBtn = secContainer && secContainer.querySelector('[data-sec-tab="bans"]');
    if (tabBtn) tabBtn.textContent = `🚫 黑名单 (${(data.bans || []).length})`;
    selCntEl.textContent = String(selectedIds.size);
    batchBar.classList.toggle('hidden', selectedIds.size === 0);
    if (filtered && filtered.length > 0 && selectedIds.size === filtered.length) {
      selAllFiltBtn.textContent = `✓ 已全选全部 ${filtered.length} 条`;
      selAllFiltBtn.classList.remove('hidden');
      selAllFiltBtn.onclick = null;
    } else if (filtered && filtered.length > selectedIds.size && selectedIds.size > 0) {
      selAllFiltBtn.textContent = `☑ 全选全部 ${filtered.length} 条`;
      selAllFiltBtn.classList.remove('hidden');
      selAllFiltBtn.onclick = () => { filtered.forEach(b => selectedIds.add(b.id)); chkAll.checked = true; host.querySelectorAll('.sec-ban-chk').forEach(c => { c.checked = true; }); syncCountsAndSel(filtered); };
    } else {
      selAllFiltBtn.classList.add('hidden');
    }
  };

  const paintPage = () => {
    const filtered = getFiltered();
    const totalPages = Math.max(1, Math.ceil(filtered.length / banPageSize));
    if (banPage > totalPages) banPage = totalPages;
    const slice = filtered.slice((banPage - 1) * banPageSize, banPage * banPageSize);
    chkAll.checked = filtered.length > 0 && filtered.every(b => selectedIds.has(b.id));

    if (slice.length === 0) {
      scrollBox.innerHTML = `<div class="muted" style="padding:24px;text-align:center;font-size:12.5px">暂无匹配的黑名单记录（IP/CIDR 封禁与防火墙联防实时双向同步）</div>`;
    } else {
      scrollBox.innerHTML = `<table class="table bl-compact-table">
        <thead><tr><th style="width:28px"></th><th>类型</th><th>目标 IP / 设备</th><th>封禁原因</th><th>来源</th><th>拦截</th><th>剩余</th><th>操作</th></tr></thead>
        <tbody>${slice.map(b => `
          <tr data-ban-id="${b.id}">
            <td><input type="checkbox" class="sec-ban-chk" value="${b.id}" ${selectedIds.has(b.id) ? 'checked' : ''}></td>
            <td><span class="badge ${b.kind === 'device' ? 'warn' : 'danger'}">${b.kind === 'device' ? '设备' : 'IP'}</span></td>
            <td><span class="mono" style="font-weight:600">${esc(b.value)}</span>${b.device_label ? ` <span class="muted" style="font-size:11px">${esc(b.device_label)}</span>` : ''}</td>
            <td style="max-width:240px;word-break:break-word">${esc(b.reason)}</td>
            <td><span class="badge">${b.source === 'manual' ? '手动' : b.source === 'firewall' ? '防火墙' : '自动'}</span> <span class="muted" style="font-size:11px">×${b.ban_count || 1}</span></td>
            <td class="mono">${b.hit_count || 0}</td>
            <td class="sec-rem-cell">${fmtRemaining(b)} <span class="muted" style="font-size:10.5px">${fmtTime(b.updated_at)}</span></td>
            <td><div class="btn-row">
              <button class="btn sm sec-perm-btn" data-perm-id="${b.id}" data-perm-next="${b.permanent ? '0' : '1'}">${b.permanent ? '改24h' : '转永久'}</button>
              <button class="btn danger sm sec-unban-btn" data-unban-id="${b.id}">解封</button>
            </div></td>
          </tr>`).join('')}
        </tbody>
      </table>`;
    }

    pagerEl.innerHTML = `
      <span class="muted" style="font-size:11.5px">共 <strong class="mono">${filtered.length}</strong> 条 · 第 ${banPage} / ${totalPages} 页</span>
      <div class="btn-row" style="gap:4px">
        <button class="btn sm" id="sbFirst" ${banPage <= 1 ? 'disabled' : ''}>首页</button>
        <button class="btn sm" id="sbPrev" ${banPage <= 1 ? 'disabled' : ''}>‹ 上一页</button>
        <span class="muted" style="font-size:11.5px;display:inline-flex;align-items:center;gap:4px">
          第 <input id="sbJump" class="input mono" type="number" min="1" max="${totalPages}" value="${banPage}" style="width:52px;padding:2px 5px;font-size:11.5px;text-align:center"> / ${totalPages} 页
        </span>
        <button class="btn sm" id="sbNext" ${banPage >= totalPages ? 'disabled' : ''}>下一页 ›</button>
        <button class="btn sm" id="sbLast" ${banPage >= totalPages ? 'disabled' : ''}>末页</button>
      </div>`;

    pagerEl.querySelector('#sbFirst').onclick = () => { banPage = 1; paintPage(); };
    pagerEl.querySelector('#sbPrev').onclick = () => { banPage = Math.max(1, banPage - 1); paintPage(); };
    pagerEl.querySelector('#sbNext').onclick = () => { banPage = Math.min(totalPages, banPage + 1); paintPage(); };
    pagerEl.querySelector('#sbLast').onclick = () => { banPage = totalPages; paintPage(); };
    pagerEl.querySelector('#sbJump').onchange = (e) => { banPage = Math.min(totalPages, Math.max(1, parseInt(e.target.value, 10) || 1)); paintPage(); };

    scrollBox.querySelectorAll('.sec-ban-chk').forEach(c => {
      c.onchange = () => {
        const id = Number(c.value);
        if (c.checked) selectedIds.add(id); else selectedIds.delete(id);
        chkAll.checked = filtered.length > 0 && filtered.every(b => selectedIds.has(b.id));
        syncCountsAndSel(filtered);
      };
    });
    // ZERO-RELOAD in-place permanent toggle & unban!
    scrollBox.querySelectorAll('.sec-perm-btn').forEach(btn => {
      btn.onclick = async () => {
        if (btn.disabled) return;
        const id = Number(btn.dataset.permId);
        const nextPerm = btn.dataset.permNext === '1';
        btn.disabled = true; btn.textContent = '...';
        try {
          await api(`/api/security/bans/${id}/permanent`, { method: 'POST', json: { permanent: nextPerm } });
          const item = (data.bans || []).find(x => x.id === id);
          if (item) { item.permanent = nextPerm; item.expires_at = nextPerm ? null : new Date(Date.now() + 86400000).toISOString(); }
          const tr = btn.closest('tr');
          if (tr && item) { tr.querySelector('.sec-rem-cell').innerHTML = `${fmtRemaining(item)} <span class="muted" style="font-size:10.5px">${fmtTime(item.updated_at)}</span>`; }
          btn.dataset.permNext = nextPerm ? '0' : '1';
          btn.textContent = nextPerm ? '改24h' : '转永久';
          toast(nextPerm ? '已原地转为永久封禁' : '已改为 24h', 'ok');
        } catch (e) { btn.textContent = nextPerm ? '转永久' : '改24h'; toast(e.message, 'err'); } finally { btn.disabled = false; }
      };
    });
    scrollBox.querySelectorAll('.sec-unban-btn').forEach(btn => {
      btn.onclick = async () => {
        if (btn.disabled) return;
        const id = Number(btn.dataset.unbanId);
        btn.disabled = true;
        try {
          await api(`/api/security/bans/${id}`, { method: 'DELETE' });
          data.bans = (data.bans || []).filter(x => x.id !== id);
          selectedIds.delete(id);
          const tr = btn.closest('tr'); if (tr) tr.remove();
          syncCountsAndSel(getFiltered());
          toast('已原地解封并同步防火墙', 'ok');
        } catch (e) { btn.disabled = false; toast(e.message, 'err'); }
      };
    });
    syncCountsAndSel(filtered);
  };

  let searchTimer = null;
  host.querySelector('#banSearchInput').oninput = (e) => {
    banSearch = e.target.value; banPage = 1;
    clearTimeout(searchTimer); searchTimer = setTimeout(paintPage, 120);
  };
  host.querySelectorAll('[data-bf]').forEach(btn => {
    btn.onclick = () => {
      const k = btn.dataset.bf;
      if (k === 'all') { banFilters.clear(); }
      else {
        if (banFilters.has(k)) banFilters.delete(k);
        else {
          if (k === 'perm') banFilters.delete('temp');
          if (k === 'temp') banFilters.delete('perm');
          banFilters.add(k);
        }
      }
      banPage = 1;
      host.querySelectorAll('[data-bf]').forEach(x => {
        const xk = x.dataset.bf;
        x.classList.toggle('primary', xk === 'all' ? banFilters.size === 0 : banFilters.has(xk));
      });
      paintPage();
    };
  });
  host.querySelector('#chkBanAll').onchange = (e) => { banShowAll = e.target.checked; renderSecurityView(secContainer); };
  host.querySelector('#secBanSizeSel').onchange = (e) => { banPageSize = Number(e.target.value) || 50; banPage = 1; paintPage(); };
  host.querySelector('#btnAddBan').onclick = () => openManualBanModal();
  chkAll.onchange = () => {
    const filtered = getFiltered();
    if (chkAll.checked) filtered.forEach(b => selectedIds.add(b.id));
    else filtered.forEach(b => selectedIds.delete(b.id));
    scrollBox.querySelectorAll('.sec-ban-chk').forEach(c => { c.checked = chkAll.checked; });
    syncCountsAndSel(filtered);
  };
  host.querySelector('#secBatchCancel').onclick = () => { selectedIds.clear(); chkAll.checked = false; scrollBox.querySelectorAll('.sec-ban-chk').forEach(c => { c.checked = false; }); syncCountsAndSel(getFiltered()); };

  const batchBtns = [host.querySelector('#secBatchPerm'), host.querySelector('#secBatch24h'), host.querySelector('#secBatchDel')];
  let batchBusy = false;
  const runBatch = async (action, label, triggerBtn) => {
    const ids = Array.from(selectedIds);
    if (!ids.length || batchBusy) return;
    batchBusy = true;
    const origText = triggerBtn ? triggerBtn.textContent : '';
    batchBtns.forEach(b => { if (b) b.disabled = true; });
    if (triggerBtn) triggerBtn.textContent = '处理中...';
    try {
      const res = await api('/api/security/bans/batch', { method: 'POST', json: { action, ids } });
      if (action === 'unban') {
        const rm = new Set(ids);
        data.bans = (data.bans || []).filter(x => !rm.has(x.id));
      } else {
        const perm = action === 'permanent';
        const idSet = new Set(ids);
        (data.bans || []).forEach(x => { if (idSet.has(x.id)) { x.permanent = perm; x.expires_at = perm ? null : new Date(Date.now() + 86400000).toISOString(); } });
      }
      selectedIds.clear();
      chkAll.checked = false;
      toast(`已${label} ${res.count ?? ids.length} 条记录（已同步防火墙）`, 'ok');
      paintPage();
    } catch (e) { toast(e.message, 'err'); }
    finally {
      batchBusy = false;
      batchBtns.forEach(b => { if (b) b.disabled = false; });
      if (triggerBtn) triggerBtn.textContent = origText;
    }
  };
  host.querySelector('#secBatchPerm').onclick = (e) => runBatch('permanent', '批量转为永久', e.currentTarget);
  host.querySelector('#secBatch24h').onclick = (e) => runBatch('temp24h', '批量改为 24h', e.currentTarget);
  host.querySelector('#secBatchDel').onclick = (e) => runBatch('unban', '批量解封', e.currentTarget);

  paintPage();
}

function getUnifiedSecWhitelist(data) {
  const fw = Array.isArray(data.firewall_whitelist) ? data.firewall_whitelist : [];
  const sec = Array.isArray(data.whitelist) ? data.whitelist : [];
  const out = [];
  const seen = new Set();
  for (const w of fw) {
    if (w.scope && w.scope !== 'global') continue;
    seen.add(String(w.cidr || '').trim().toLowerCase());
    out.push({ ...w, _src: 'fw' });
  }
  for (const w of sec) {
    const key = String(w.cidr || '').trim().toLowerCase();
    if (!key || seen.has(key)) continue;
    seen.add(key);
    out.push({
      id: w.id,
      cidr: w.cidr,
      remark: w.remark,
      entry_type: 'static',
      is_protected: true,
      expires_at: null,
      created_at: w.created_at,
      _src: 'sec',
    });
  }
  return out;
}

function fmtWlRemainingText(iso) {
  if (!iso) return '永久有效';
  const ms = new Date(iso).getTime() - Date.now();
  if (!Number.isFinite(ms)) return '永久有效';
  if (ms <= 0) return '即将过期';
  const mins = Math.ceil(ms / 60000);
  if (mins < 60) return `剩 ${mins}分`;
  const hrs = Math.floor(mins / 60);
  const remM = mins % 60;
  if (hrs < 48) return remM > 0 ? `剩 ${hrs}时${remM}分` : `剩 ${hrs}小时`;
  const days = Math.floor(hrs / 24);
  const remH = hrs % 24;
  return remH > 0 ? `剩 ${days}天${remH}时` : `剩 ${days}天`;
}

function secWlOriginBadge(w) {
  const et = w.entry_type || 'static';
  if (et === 'knock') return '<span class="badge accent">🔐 2FA 敲门</span>';
  if (et === 'ddns') return '<span class="badge info">🌐 DDNS 动态</span>';
  return '<span class="badge ok">🛡️ 静态白名单</span>';
}

function secWlRemarkDisplayHTML(remark) {
  const txt = String(remark || '').trim();
  return txt
    ? `<span>${esc(txt)}</span><span class="wl-remark-pen" aria-hidden="true">✎</span>`
    : `<span class="wl-remark-empty">点击添加备注</span>`;
}

function bindSecInlineRemarkEditors(rootEl, records) {
  if (!rootEl) return;
  const openEditor = (span) => {
    if (!span || span.dataset.editing === '1') return;
    const id = span.dataset.wlRemarkId;
    const rec = records.find(x => x._src === 'fw' && String(x.id) === String(id));
    if (!rec) return;
    span.dataset.editing = '1';
    const orig = String(rec.remark || '').trim();
    const inp = document.createElement('input');
    inp.type = 'text';
    inp.className = 'input wl-remark-inline-input';
    inp.maxLength = 120;
    inp.value = orig;
    inp.placeholder = '输入备注，回车保存';
    span.innerHTML = '';
    span.classList.remove('wl-remark-editable');
    span.appendChild(inp);
    inp.focus();
    try { inp.setSelectionRange(inp.value.length, inp.value.length); } catch {}

    let finished = false;
    const restore = (val) => {
      span.dataset.editing = '0';
      span.classList.add('wl-remark-editable');
      span.innerHTML = secWlRemarkDisplayHTML(val);
    };
    const commit = async () => {
      if (finished) return;
      finished = true;
      const next = inp.value.trim();
      if (next === orig) {
        restore(orig);
        return;
      }
      inp.disabled = true;
      try {
        await api('/api/firewall/whitelist', { method: 'PUT', json: { id: rec.id, remark: next } });
        rec.remark = next;
        restore(next);
        toast('已更新备注', 'ok');
      } catch (err) {
        restore(orig);
        toast(err.message || '备注保存失败', 'err');
      }
    };
    const cancel = () => {
      if (finished) return;
      finished = true;
      restore(orig);
    };
    inp.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') { e.preventDefault(); commit(); }
      else if (e.key === 'Escape') { e.preventDefault(); cancel(); }
    });
    inp.addEventListener('blur', () => commit());
  };

  rootEl.querySelectorAll('.wl-remark-editable').forEach(span => {
    span.onclick = (e) => { e.stopPropagation(); openEditor(span); };
    span.onkeydown = (e) => {
      if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); openEditor(span); }
    };
  });
}

function openSecEditWhitelistExpiryModal(rec, onDone) {
  const curHours = (() => {
    if (!rec.expires_at) return 0;
    const diffMs = new Date(rec.expires_at).getTime() - Date.now();
    if (!Number.isFinite(diffMs) || diffMs <= 0) return 1;
    return Math.max(1, Math.ceil(diffMs / 3600000));
  })();
  let ttlTouched = false;
  const origRemText = rec.expires_at ? fmtWlRemainingText(rec.expires_at) : '♾️ 永久有效';
  const card = showModal(`
    <h3>✏️ 编辑白名单</h3>
    <div style="padding:9px 11px;border-radius:8px;background:var(--ui-surface-2);border:1px solid var(--ui-border);margin-bottom:12px;display:flex;flex-direction:column;gap:5px">
      <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:6px">
        <span class="mono" style="font-weight:700;font-size:13.5px;word-break:break-all">${esc(rec.cidr)}</span>
        <span>${secWlOriginBadge(rec)}</span>
      </div>
      <div class="muted" style="font-size:11.5px;display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:6px">
        <span>当前：${esc(origRemText)}</span>
        <span>仅改备注与剩余时长 · 原标识不变</span>
      </div>
    </div>
    <div class="form-row">
      <label>备注说明</label>
      <input id="swlEditRemark" class="input" maxlength="120" value="${esc(rec.remark || '')}" placeholder="如：家里宽带 / 办公室 / 手机5G">
    </div>
    <div class="form-row">
      <label>快捷修改剩余时长（不点则保留原到期时间）</label>
      <div class="btn-row" style="flex-wrap:wrap;gap:6px">
        <button type="button" class="btn sm" data-swl-hrs="1">1 小时</button>
        <button type="button" class="btn sm" data-swl-hrs="6">6 小时</button>
        <button type="button" class="btn sm" data-swl-hrs="24">24 小时</button>
        <button type="button" class="btn sm" data-swl-hrs="168">7 天</button>
        <button type="button" class="btn sm" data-swl-hrs="720">30 天</button>
        <button type="button" class="btn sm ok" data-swl-hrs="0">♾️ 永久</button>
      </div>
    </div>
    <div class="form-row">
      <label>自定义剩余时长（小时，填 0 = ♾️ 永久）</label>
      <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
        <input id="swlEditHrs" type="number" min="0" max="8760" class="input mono" style="max-width:140px" value="${curHours}">
        <span id="swlEditPreview" class="badge"></span>
      </div>
    </div>
    <div class="btn-row" style="justify-content:flex-end;margin-top:12px">
      <button type="button" class="btn" id="swlEditCancel">取消</button>
      <button type="button" class="btn primary" id="swlEditSave">💾 保存修改</button>
    </div>
  `);
  const remarkInp = card.querySelector('#swlEditRemark');
  const inp = card.querySelector('#swlEditHrs');
  const prev = card.querySelector('#swlEditPreview');
  const syncPrev = () => {
    const h = Math.max(0, Math.min(8760, Math.floor(Number(inp.value) || 0)));
    card.querySelectorAll('[data-swl-hrs]').forEach(b => b.classList.toggle('primary', ttlTouched && Number(b.dataset.swlHrs) === h));
    if (!ttlTouched) {
      prev.className = 'badge';
      prev.textContent = `保持原到期（${origRemText}）`;
    } else if (h === 0) {
      prev.className = 'badge ok';
      prev.textContent = '♾️ 改为永久有效';
    } else {
      prev.className = 'badge warn';
      prev.textContent = `将于 ${fmtTime(new Date(Date.now() + h * 3600000).toISOString())} 到期`;
    }
  };
  syncPrev();
  inp.oninput = () => { ttlTouched = true; syncPrev(); };
  card.querySelectorAll('[data-swl-hrs]').forEach(b => { b.onclick = () => { ttlTouched = true; inp.value = b.dataset.swlHrs; syncPrev(); }; });
  card.querySelector('#swlEditCancel').onclick = closeModal;
  card.querySelector('#swlEditSave').onclick = async () => {
    const remark = remarkInp.value.trim();
    const payload = { id: rec.id, remark };
    if (ttlTouched) {
      const h = Math.max(0, Math.min(8760, Math.floor(Number(inp.value) || 0)));
      payload.permanent = h === 0;
      payload.ttl_hours = h;
    }
    try {
      await api('/api/firewall/whitelist', { method: 'PUT', json: payload });
      closeModal();
      if (!ttlTouched) {
        toast(`已更新 ${rec.cidr} 备注（原标识与到期时间不变）`, 'ok');
      } else {
        const h = payload.ttl_hours;
        toast(h === 0 ? `已保存 ${rec.cidr}（永久有效，原标识不变）` : `已保存 ${rec.cidr}（剩余 ${h} 小时，原标识不变）`, 'ok');
      }
      onDone();
    } catch (e) { toast(e.message, 'err'); }
  };
}

function renderWhitelistTab(host, data) {
  const wl = getUnifiedSecWhitelist(data);
  const cur = data.current_client || {};
  const cntStatic = wl.filter(w => !w.entry_type || w.entry_type === 'static').length;
  const cntKnock = wl.filter(w => w.entry_type === 'knock').length;
  const cntDDNS = wl.filter(w => w.entry_type === 'ddns').length;
  const cntCIDR = wl.filter(w => String(w.cidr || '').includes('/')).length;

  host.innerHTML = `
    <div class="compact-panel">
      <div class="compact-toolbar" style="flex-wrap:wrap;gap:6px">
        <div style="display:flex;gap:6px;flex:1;flex-wrap:wrap;align-items:center">
          <input id="wlCidrInput" class="input mono" style="max-width:210px;height:28px;padding:4px 8px;font-size:12px" placeholder="IP 或 CIDR (如 203.0.113.10)">
          <input id="wlRemarkInput" class="input" style="max-width:190px;height:28px;padding:4px 8px;font-size:12px" placeholder="备注（家庭 / 公司）">
          <button class="btn sm primary" id="btnWlAdd">＋ 添加白名单</button>
        </div>
        <button class="btn sm" id="btnWlAddSelf">🛡️ 加白本机 (${esc(cur.ip || '-')})</button>
      </div>
      <div class="compact-toolbar" style="flex-wrap:wrap;gap:6px;background:transparent">
        <div class="btn-row" style="flex-wrap:wrap;flex:1">
          <input id="secWlSearch" class="input" style="max-width:200px;height:26px;padding:3px 8px;font-size:12px" placeholder="搜索 IP / 网段 / 备注..." value="${esc(secWlSearch)}">
          <button class="btn sm ${secWlFilter === 'all' ? 'primary' : ''}" data-swlf="all">全部 (${wl.length})</button>
          <button class="btn sm ${secWlFilter === 'static' ? 'primary' : ''}" data-swlf="static">静态 (${cntStatic})</button>
          ${cntKnock > 0 ? `<button class="btn sm ${secWlFilter === 'knock' ? 'primary' : ''}" data-swlf="knock">2FA敲门 (${cntKnock})</button>` : ''}
          ${cntDDNS > 0 ? `<button class="btn sm ${secWlFilter === 'ddns' ? 'primary' : ''}" data-swlf="ddns">DDNS (${cntDDNS})</button>` : ''}
          ${cntCIDR > 0 ? `<button class="btn sm ${secWlFilter === 'cidr' ? 'primary' : ''}" data-swlf="cidr">仅网段 (${cntCIDR})</button>` : ''}
        </div>
        <span class="muted" style="font-size:11.5px">独立保存不合并 · 支持编辑备注与剩余时长</span>
      </div>
      <div class="table-wrap" id="secWlTableWrap"></div>
    </div>
  `;

  const paintRows = () => {
    const list = wl.filter(w => {
      const et = w.entry_type || 'static';
      if (secWlFilter === 'static' && et !== 'static') return false;
      if (secWlFilter === 'knock' && et !== 'knock') return false;
      if (secWlFilter === 'ddns' && et !== 'ddns') return false;
      if (secWlFilter === 'cidr' && !String(w.cidr || '').includes('/')) return false;
      if (secWlSearch) {
        const q = secWlSearch.toLowerCase();
        if (!`${w.cidr || ''} ${w.remark || ''} ${(w.resolved_ips || []).join(' ')}`.toLowerCase().includes(q)) return false;
      }
      return true;
    });
    const wrap = host.querySelector('#secWlTableWrap');
    if (!list.length) {
      wrap.innerHTML = `<div class="muted" style="padding:20px;text-align:center;font-size:12.5px">${wl.length === 0 ? '暂无白名单（添加后自动同步至防火墙联防全局白名单，永不误封）' : '暂无匹配当前筛选的白名单记录'}</div>`;
      return;
    }
    wrap.innerHTML = `<table class="table bl-compact-table">
      <thead><tr><th>IP / 网段 / 域名</th><th>原有标识</th><th>剩余时长</th><th>备注</th><th style="width:136px">操作</th></tr></thead>
      <tbody>${list.map(w => {
        const et = w.entry_type || 'static';
        const s = String(w.cidr || '');
        const kindTag = et === 'ddns'
          ? '<span class="badge">域名</span>'
          : `<span class="badge">${s.includes(':') ? 'IPv6' : 'IPv4'}</span>${s.includes('/') ? ' <span class="badge info">网段</span>' : ''}`;
        const ddnsSub = et === 'ddns' && Array.isArray(w.resolved_ips) && w.resolved_ips.length
          ? `<div class="mono" style="font-size:11px;color:var(--ui-ok);margin-top:2px">→ ${esc(w.resolved_ips.join(', '))}</div>`
          : '';
        return `<tr>
          <td><div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap"><span class="mono" style="font-weight:600;word-break:break-all">${esc(w.cidr)}</span>${kindTag}</div>${ddnsSub}</td>
          <td>${secWlOriginBadge(w)}</td>
          <td>${w.expires_at ? `<span class="badge warn">⏳ ${esc(fmtWlRemainingText(w.expires_at))}</span>` : '<span class="badge ok">♾️ 永久</span>'}</td>
          <td style="max-width:220px;word-break:break-word">${w._src === 'fw' ? `<span class="wl-remark-editable" data-wl-remark-id="${w.id}" role="button" tabindex="0" title="点击直接修改备注">${secWlRemarkDisplayHTML(w.remark)}</span>` : `<span class="muted">${esc(w.remark || '-')}</span>`}</td>
          <td><div class="btn-row" style="gap:5px">
            ${w._src === 'fw' ? `<button class="btn sm" data-swl-edit="${w.id}">编辑</button>` : ''}
            <button class="btn danger sm" data-wl-del="${w.id}" data-wl-src="${w._src}">移出</button>
          </div></td>
        </tr>`;
      }).join('')}</tbody>
    </table>`;

    bindSecInlineRemarkEditors(wrap, wl);
    wrap.querySelectorAll('[data-swl-edit]').forEach(btn => {
      btn.onclick = () => {
        const rec = wl.find(x => x._src === 'fw' && String(x.id) === String(btn.dataset.swlEdit));
        if (rec) openSecEditWhitelistExpiryModal(rec, () => renderSecurityView(secContainer));
      };
    });
    wrap.querySelectorAll('[data-wl-del]').forEach(btn => {
      btn.onclick = async () => {
        try {
          if (btn.dataset.wlSrc === 'fw') {
            await api(`/api/firewall/whitelist?id=${btn.dataset.wlDel}`, { method: 'DELETE' });
          } else {
            await api(`/api/security/whitelist/${btn.dataset.wlDel}`, { method: 'DELETE' });
          }
          toast('已移出白名单并同步防火墙', 'ok');
          renderSecurityView(secContainer);
        } catch (e) { toast(e.message, 'err'); }
      };
    });
  };

  let st = null;
  host.querySelector('#secWlSearch').oninput = (e) => {
    secWlSearch = e.target.value;
    clearTimeout(st);
    st = setTimeout(paintRows, 100);
  };
  host.querySelectorAll('[data-swlf]').forEach(btn => {
    btn.onclick = () => {
      secWlFilter = btn.dataset.swlf;
      host.querySelectorAll('[data-swlf]').forEach(x => x.classList.toggle('primary', x.dataset.swlf === secWlFilter));
      paintRows();
    };
  });

  host.querySelector('#btnWlAddSelf').onclick = async () => {
    try { await api('/api/security/whitelist', { method: 'POST', json: { cidr: 'self', remark: '管理员当前 IP' } }); toast('已加入白名单并同步防火墙', 'ok'); renderSecurityView(secContainer); }
    catch (e) { toast(e.message, 'err'); }
  };
  host.querySelector('#btnWlAdd').onclick = async () => {
    const cidr = host.querySelector('#wlCidrInput').value.trim();
    const remark = host.querySelector('#wlRemarkInput').value.trim();
    if (!cidr) { toast('请输入 IP 或 CIDR', 'err'); return; }
    try { await api('/api/security/whitelist', { method: 'POST', json: { cidr, remark } }); toast('已加入白名单并同步防火墙', 'ok'); renderSecurityView(secContainer); }
    catch (e) { toast(e.message, 'err'); }
  };
  paintRows();
}

function renderEventsTab(host, data) {
  let allEvs = Array.isArray(data.recent_events) ? data.recent_events : [];
  const selIPs = new Set();
  const cats = [['all','全部分类'],['login','登录'],['2fa','2FA'],['webdav','WebDAV'],['api','API/Token'],['scanner','恶意扫描'],['bad_ua','恶意UA'],['flood','CC洪泛'],['notfound','404枚举'],['subnet','C段联动'],['firewall','防火墙联动'],['strict_whitelist','严格白名单'],['ban','拦截'],['admin','管理']];
  const sevs = [['all','全部级别'],['critical','严重'],['high','高危'],['warn','警告'],['info','记录']];
  host.innerHTML = `
    <div class="compact-panel">
      <div class="compact-toolbar" style="flex-wrap:wrap;gap:6px">
        <div style="display:flex;gap:6px;flex:1;flex-wrap:wrap;align-items:center">
          <select id="evCatSel" class="input" style="max-width:120px;height:28px;padding:3px 8px;font-size:12px">
            ${cats.map(([v,l]) => `<option value="${v}" ${evCategory === v ? 'selected' : ''}>${l}</option>`).join('')}
          </select>
          <select id="evSevSel" class="input" style="max-width:96px;height:28px;padding:3px 8px;font-size:12px">
            ${sevs.map(([v,l]) => `<option value="${v}" ${evSeverity === v ? 'selected' : ''}>${l}</option>`).join('')}
          </select>
          <input id="evQueryInp" class="input" style="max-width:190px;height:28px;padding:4px 8px;font-size:12px" placeholder="搜索 IP / 路径 / 详情..." value="${esc(evQuery)}">
          <button class="btn sm primary" id="btnEvSearch">筛选</button>
        </div>
        <div class="btn-row" style="flex-wrap:wrap">
          <label class="inline-field" style="cursor:pointer;font-size:12px"><input type="checkbox" id="secEvChkAll"> 全选 <span id="secEvChkAllLbl" class="mono muted"></span></label>
          <a class="btn sm" href="/api/security/events/export" target="_blank">⬇ CSV</a>
          <button class="btn sm danger" id="btnEvClear">清空</button>
        </div>
      </div>
      <div class="bl-batch-bar hidden" id="secEvBatchBar">
        <span>已勾选 <strong id="secEvSelCnt" class="mono">0</strong> 个不同 IP</span>
        <div class="btn-row">
          <button class="btn sm danger" id="secEvBatchBan">批量拉黑 (7天)</button>
          <button class="btn sm danger" id="secEvBatchPerm">批量永久拉黑</button>
          <button class="btn sm" id="secEvBatchWL">批量加白</button>
          <button class="btn sm" id="secEvBatchCancel">取消</button>
        </div>
      </div>
      <div class="bl-scroll-box" style="padding:0" id="evTableHost"></div>
      <div class="compact-toolbar" id="secEvPager" style="border-top:1px solid var(--ui-border);border-bottom:none;padding:7px 12px;flex-wrap:wrap;gap:6px"></div>
    </div>
  `;
  const tblHost = host.querySelector('#evTableHost');
  const pagerEl = host.querySelector('#secEvPager');
  const batchBar = host.querySelector('#secEvBatchBar');
  const selCntEl = host.querySelector('#secEvSelCnt');
  const chkAll = host.querySelector('#secEvChkAll');
  const syncSel = () => { selCntEl.textContent = String(selIPs.size); batchBar.classList.toggle('hidden', selIPs.size === 0); };

  const paintRows = () => {
    const totalPages = Math.max(1, Math.ceil(allEvs.length / evPageSize));
    if (evPage > totalPages) evPage = totalPages;
    const slice = allEvs.slice((evPage - 1) * evPageSize, evPage * evPageSize);
    const lbl = host.querySelector('#secEvChkAllLbl'); if (lbl) lbl.textContent = `(全部 ${allEvs.length} 条)`;
    chkAll.checked = allEvs.length > 0 && allEvs.some(e => e.ip) && allEvs.filter(e => e.ip).every(e => selIPs.has(e.ip));
    if (!slice.length) {
      tblHost.innerHTML = `<div class="muted" style="padding:20px;text-align:center;font-size:12.5px">暂无匹配的安全日志</div>`;
    } else {
      tblHost.innerHTML = `<table class="table bl-compact-table">
        <thead><tr><th style="width:28px"></th><th>时间</th><th>级别</th><th>分类</th><th>动作</th><th>来源 IP</th><th>设备</th><th>路径 / 说明</th></tr></thead>
        <tbody>${slice.map(e => `<tr>
          <td>${e.ip ? `<input type="checkbox" class="sec-ev-chk" value="${esc(e.ip)}" ${selIPs.has(e.ip) ? 'checked' : ''}>` : ''}</td>
          <td class="mono muted" style="white-space:nowrap">${fmtTime(e.created_at)}</td>
          <td>${sevBadge(e.severity)}</td>
          <td><span class="badge">${esc(catLabel(e.category))}</span></td>
          <td>${actionBadge(e.action)}</td>
          <td class="mono">${esc(e.ip || '-')}</td>
          <td class="mono muted" title="${esc(e.device_label || '')}">${e.device_id ? esc(e.device_id.slice(0, 10)) : '-'}</td>
          <td style="max-width:320px;word-break:break-word"><span class="mono" style="font-size:11px">${esc(e.path || '')}</span> ${esc(e.detail || '')}</td>
        </tr>`).join('')}</tbody>
      </table>`;
    }
    pagerEl.innerHTML = `
      <span class="muted" style="font-size:11.5px">共 <strong class="mono">${allEvs.length}</strong> 条 · 第 ${evPage} / ${totalPages} 页</span>
      <div class="btn-row" style="gap:4px">
        <button class="btn sm" id="seFirst" ${evPage <= 1 ? 'disabled' : ''}>首页</button>
        <button class="btn sm" id="sePrev" ${evPage <= 1 ? 'disabled' : ''}>‹ 上一页</button>
        <button class="btn sm" id="seNext" ${evPage >= totalPages ? 'disabled' : ''}>下一页 ›</button>
        <button class="btn sm" id="seLast" ${evPage >= totalPages ? 'disabled' : ''}>末页</button>
      </div>`;
    pagerEl.querySelector('#seFirst').onclick = () => { evPage = 1; paintRows(); };
    pagerEl.querySelector('#sePrev').onclick = () => { evPage = Math.max(1, evPage - 1); paintRows(); };
    pagerEl.querySelector('#seNext').onclick = () => { evPage = Math.min(totalPages, evPage + 1); paintRows(); };
    pagerEl.querySelector('#seLast').onclick = () => { evPage = totalPages; paintRows(); };
    tblHost.querySelectorAll('.sec-ev-chk').forEach(c => {
      c.onchange = () => { if (c.checked) selIPs.add(c.value); else selIPs.delete(c.value); syncSel(); };
    });
    syncSel();
  };

  const fetchFiltered = async () => {
    const qs = new URLSearchParams({ category: evCategory, severity: evSeverity, q: evQuery, limit: '300' });
    try { const res = await api(`/api/security/events?${qs.toString()}`); allEvs = res.events || []; evPage = 1; paintRows(); }
    catch (e) { toast(e.message, 'err'); }
  };
  if (evCategory === 'all' && evSeverity === 'all' && !evQuery) paintRows();
  else fetchFiltered();

  chkAll.onchange = () => {
    allEvs.forEach(e => { if (e.ip) { if (chkAll.checked) selIPs.add(e.ip); else selIPs.delete(e.ip); } });
    tblHost.querySelectorAll('.sec-ev-chk').forEach(c => { c.checked = chkAll.checked; });
    syncSel();
  };
  host.querySelector('#secEvBatchCancel').onclick = () => { selIPs.clear(); chkAll.checked = false; tblHost.querySelectorAll('.sec-ev-chk').forEach(c => { c.checked = false; }); syncSel(); };
  const batchBanEv = async (ttlHours) => {
    const ips = Array.from(selIPs); if (!ips.length) return;
    try {
      const res = await api('/api/firewall/blacklist/batch', { method: 'POST', json: { mode: 'import', cidrs: ips, ttl_hours: ttlHours, reason: 'manual' } });
      toast(`已批量拉黑 ${res.imported || 0} 个 IP（跳过保护池 ${res.skipped_protected || 0} 个）`, 'ok');
      selIPs.clear(); chkAll.checked = false; tblHost.querySelectorAll('.sec-ev-chk').forEach(c => { c.checked = false; }); syncSel();
    } catch (e) { toast(e.message, 'err'); }
  };
  host.querySelector('#secEvBatchBan').onclick = () => batchBanEv(168);
  host.querySelector('#secEvBatchPerm').onclick = () => batchBanEv(0);
  host.querySelector('#secEvBatchWL').onclick = async () => {
    const ips = Array.from(selIPs); if (!ips.length) return;
    let ok = 0;
    for (const ip of ips) { try { await api('/api/security/whitelist', { method: 'POST', json: { cidr: ip, remark: '安全日志批量加白' } }); ok++; } catch {} }
    toast(`已批量加白 ${ok} 个 IP`, 'ok');
    selIPs.clear(); chkAll.checked = false; tblHost.querySelectorAll('.sec-ev-chk').forEach(c => { c.checked = false; }); syncSel();
  };
  host.querySelector('#btnEvSearch').onclick = () => {
    evCategory = host.querySelector('#evCatSel').value;
    evSeverity = host.querySelector('#evSevSel').value;
    evQuery = host.querySelector('#evQueryInp').value.trim();
    fetchFiltered();
  };
  host.querySelector('#evQueryInp').onkeydown = (e) => { if (e.key === 'Enter') host.querySelector('#btnEvSearch').click(); };
  host.querySelector('#btnEvClear').onclick = async () => {
    if (!confirm('确认清空所有历史安全日志？')) return;
    try { await api('/api/security/events', { method: 'DELETE' }); toast('日志已清空', 'ok'); allEvs = []; paintRows(); }
    catch (e) { toast(e.message, 'err'); }
  };
}

function openManualBanModal() {
  const card = showModal(`
    <h3>手动封禁 IP / CIDR / 设备</h3>
    <div class="muted" style="font-size:12px;margin-bottom:10px">封禁公网 IP / CIDR 会实时同步写入防火墙联防全局黑名单；封禁时长填 <strong>0</strong> 表示永久封禁。</div>
    <div class="form-row"><label>封禁类型</label>
      <select id="mbKind" class="input"><option value="ip">IP 或 CIDR 网段（同步全集群防火墙）</option><option value="device">设备指纹 (Device ID)</option></select>
    </div>
    <div class="form-row"><label>目标值</label><input id="mbValue" class="input mono" placeholder="如 1.2.3.4 或 1.2.3.0/24"></div>
    <div class="form-row"><label>封禁时长（分钟，0 = 永久封禁）</label>
      <div style="display:flex;gap:6px;flex-wrap:wrap;align-items:center">
        <input id="mbMinutes" type="number" min="0" max="5256000" class="input mono" style="max-width:130px" value="1440">
        <button class="btn sm" type="button" data-mb-min="60">1h</button>
        <button class="btn sm" type="button" data-mb-min="1440">24h</button>
        <button class="btn sm" type="button" data-mb-min="10080">7天</button>
        <button class="btn sm danger" type="button" data-mb-min="0">∞ 永久</button>
      </div>
    </div>
    <div class="form-row"><label>封禁原因</label><input id="mbReason" class="input" placeholder="如 恶意扫描 WebDAV / 爆破"></div>
    <div class="btn-row" style="justify-content:flex-end;margin-top:12px">
      <button class="btn" id="mbCancel">取消</button>
      <button class="btn danger" id="mbSubmit">确认封禁</button>
    </div>
  `);
  card.querySelectorAll('[data-mb-min]').forEach(b => { b.onclick = () => { card.querySelector('#mbMinutes').value = b.dataset.mbMin; }; });
  card.querySelector('#mbCancel').onclick = closeModal;
  card.querySelector('#mbSubmit').onclick = async () => {
    const kind = card.querySelector('#mbKind').value;
    const value = card.querySelector('#mbValue').value.trim();
    const min = Math.max(0, parseInt(card.querySelector('#mbMinutes').value, 10) || 0);
    const reason = card.querySelector('#mbReason').value.trim() || '管理员手动封禁';
    if (!value) { toast('请输入封禁目标', 'err'); return; }
    try {
      await api('/api/security/bans', { method: 'POST', json: { kind, value, duration_minutes: min, reason } });
      closeModal();
      toast(min === 0 ? '已添加永久封禁并同步防火墙' : `已封禁 ${min} 分钟并同步防火墙`, 'ok');
      renderSecurityView(secContainer);
    } catch (e) { toast(e.message, 'err'); }
  };
}
