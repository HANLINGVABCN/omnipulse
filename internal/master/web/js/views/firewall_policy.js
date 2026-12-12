import { api, closeModal, esc, showModal, toast } from '../api.js?v=79';

let bpEditorMode = 'form'; // 'form' | 'config'
let bpConfigFmt = 'yaml';  // 'yaml' | 'json'

export const BAN_POLICY_PRESETS = {
  relaxed: {
    enabled: true, port_scan_enabled: true, port_scan_window_sec: 300, port_scan_distinct_ports: 6, port_scan_single_port_hits: 20,
    honeypot_enabled: true, honeypot_ports: [23, 445, 1433, 3389, 5900, 6379, 27017], honeypot_hits: 2,
    ssh_brute_enabled: true, ssh_brute_window_sec: 300, ssh_brute_threshold: 8,
    web_probe_enabled: true, web_probe_threshold: 5,
    strict_drop_ban_enabled: false, strict_drop_threshold: 10,
    cblock_enabled: true, cblock_window_min: 30, cblock_unique_ips: 5, cblock_ban_hours: 24,
    cross_node_enabled: true, cross_node_window_min: 30, cross_node_min_nodes: 2, cross_node_ban_hours: 72,
    base_ban_hours: 12, repeat_ban_enabled: true, repeat_second_hours: 72, repeat_perm_at: 0,
  },
  standard: {
    enabled: true, port_scan_enabled: true, port_scan_window_sec: 300, port_scan_distinct_ports: 4, port_scan_single_port_hits: 12,
    honeypot_enabled: true, honeypot_ports: [23, 445, 1433, 3389, 5900, 6379, 27017], honeypot_hits: 1,
    ssh_brute_enabled: true, ssh_brute_window_sec: 300, ssh_brute_threshold: 5,
    web_probe_enabled: true, web_probe_threshold: 3,
    strict_drop_ban_enabled: true, strict_drop_threshold: 6,
    cblock_enabled: true, cblock_window_min: 30, cblock_unique_ips: 3, cblock_ban_hours: 72,
    cross_node_enabled: true, cross_node_window_min: 30, cross_node_min_nodes: 2, cross_node_ban_hours: 168,
    base_ban_hours: 24, repeat_ban_enabled: true, repeat_second_hours: 168, repeat_perm_at: 0,
  },
  strict: {
    enabled: true, port_scan_enabled: true, port_scan_window_sec: 600, port_scan_distinct_ports: 2, port_scan_single_port_hits: 3,
    honeypot_enabled: true, honeypot_ports: [21, 22, 23, 135, 139, 445, 1433, 3306, 3389, 5432, 5900, 6379, 27017], honeypot_hits: 1,
    ssh_brute_enabled: true, ssh_brute_window_sec: 600, ssh_brute_threshold: 2,
    web_probe_enabled: true, web_probe_threshold: 1,
    strict_drop_ban_enabled: true, strict_drop_threshold: 2,
    cblock_enabled: true, cblock_window_min: 60, cblock_unique_ips: 2, cblock_ban_hours: 168,
    cross_node_enabled: true, cross_node_window_min: 60, cross_node_min_nodes: 2, cross_node_ban_hours: 720,
    base_ban_hours: 168, repeat_ban_enabled: true, repeat_second_hours: 720, repeat_perm_at: 0,
  },
  perm_all: {
    enabled: true, port_scan_enabled: true, port_scan_window_sec: 600, port_scan_distinct_ports: 2, port_scan_single_port_hits: 3,
    honeypot_enabled: true, honeypot_ports: [21, 22, 23, 135, 139, 445, 1433, 3306, 3389, 5432, 5900, 6379, 27017], honeypot_hits: 1,
    ssh_brute_enabled: true, ssh_brute_window_sec: 600, ssh_brute_threshold: 2,
    web_probe_enabled: true, web_probe_threshold: 1,
    strict_drop_ban_enabled: true, strict_drop_threshold: 2,
    cblock_enabled: true, cblock_window_min: 60, cblock_unique_ips: 2, cblock_ban_hours: 0,
    cross_node_enabled: true, cross_node_window_min: 60, cross_node_min_nodes: 2, cross_node_ban_hours: 0,
    base_ban_hours: 0, repeat_ban_enabled: true, repeat_second_hours: 0, repeat_perm_at: 1,
  },
};

const BAN_PRESET_META = {
  relaxed:  { label: '🟢 宽松·纯临时', badgeCls: 'ok', toneCls: 'tone-ok' },
  standard: { label: '🔵 标准·纯临时', badgeCls: 'accent', toneCls: 'tone-accent' },
  strict:   { label: '🟠 零容忍·临时长封', badgeCls: 'warn', toneCls: 'tone-warn' },
  perm_all: { label: '⛔ 极端·全永久(0)', badgeCls: 'danger', toneCls: 'tone-danger' },
  custom:   { label: '🛠️ 自定义', badgeCls: '', toneCls: '' },
};

const BAN_PRESET_COMPARE_KEYS = [
  'enabled', 'port_scan_enabled', 'port_scan_window_sec', 'port_scan_distinct_ports', 'port_scan_single_port_hits',
  'honeypot_enabled', 'honeypot_hits',
  'ssh_brute_enabled', 'ssh_brute_window_sec', 'ssh_brute_threshold',
  'web_probe_enabled', 'web_probe_threshold',
  'strict_drop_ban_enabled', 'strict_drop_threshold',
  'cblock_enabled', 'cblock_window_min', 'cblock_unique_ips', 'cblock_ban_hours',
  'cross_node_enabled', 'cross_node_window_min', 'cross_node_min_nodes', 'cross_node_ban_hours',
  'base_ban_hours', 'repeat_ban_enabled', 'repeat_second_hours', 'repeat_perm_at',
];

function normPortsList(arr) {
  const seen = new Set();
  const out = [];
  for (const x of (Array.isArray(arr) ? arr : [])) {
    const n = parseInt(x, 10);
    if (n > 0 && n <= 65535 && !seen.has(n)) {
      seen.add(n);
      out.push(n);
    }
  }
  out.sort((a, b) => a - b);
  return out.join(',');
}

function sameBanPolicyCore(a, b) {
  if (!a || !b) return false;
  for (const k of BAN_PRESET_COMPARE_KEYS) {
    if (typeof b[k] === 'boolean') {
      if (Boolean(a[k]) !== Boolean(b[k])) return false;
    } else if (Number(a[k] ?? 0) !== Number(b[k] ?? 0)) {
      return false;
    }
  }
  return normPortsList(a.honeypot_ports) === normPortsList(b.honeypot_ports);
}

function detectBanPolicyPreset(cur) {
  for (const [key, preset] of Object.entries(BAN_POLICY_PRESETS)) {
    if (sameBanPolicyCore(cur, preset)) return key;
  }
  return 'custom';
}

const CUSTOM_JAIL_TEMPLATES = {
  nginx_probe: {
    name: 'nginx-probe',
    enabled: true,
    nodes: [],
    source: '/var/log/nginx/access.log',
    pattern: '^(?P<ip>[0-9a-fA-F:.]+)\\s+.*"(?:GET|POST|HEAD)\\s+[^"]*(?:/\\.env|/wp-login\\.php|/xmlrpc\\.php|/phpmyadmin|/\\.git/|/actuator|\\.\\./)',
    ignore_regex: '',
    window_sec: 300,
    threshold: 2,
    ban_hours: 72,
    remark: 'Nginx 敏感路径/目录穿越探测秒封',
  },
  nginx_404: {
    name: 'nginx-404-flood',
    enabled: true,
    nodes: [],
    source: '/var/log/nginx/access.log',
    pattern: '^(?P<ip>[0-9a-fA-F:.]+)\\s+.*"[^"]*HTTP/[0-9.]+"\\s+(?:403|404|444)\\b',
    ignore_regex: 'Googlebot|bingbot|UptimeRobot',
    window_sec: 60,
    threshold: 30,
    ban_hours: 24,
    remark: 'Nginx 高频 403/404 扫描防刷',
  },
  login_brute: {
    name: 'web-login-brute',
    enabled: true,
    nodes: [],
    source: '/var/log/nginx/access.log',
    pattern: '^(?P<ip>[0-9a-fA-F:.]+)\\s+.*"POST\\s+/(?:login|admin|api/auth)[^"]*"\\s+(?:401|403)\\b',
    ignore_regex: '',
    window_sec: 300,
    threshold: 8,
    ban_hours: 168,
    remark: '网站登录接口暴力破解防护',
  },
  docker_web: {
    name: 'docker-nginx-abuse',
    enabled: true,
    nodes: [],
    source: 'docker:nginx',
    pattern: '(?P<ip>[0-9a-fA-F:.]+)\\s+.*"[^"]*HTTP/[0-9.]+"\\s+(?:401|403|404|429)\\b',
    ignore_regex: '',
    window_sec: 60,
    threshold: 20,
    ban_hours: 24,
    remark: 'Docker 容器日志高频异常拦截',
  },
};

function fmtJailBanHours(h) {
  if (h === 0) return '<span class="badge danger" style="font-size:10.5px">♾️ 永久</span>';
  if (h > 0) return `<span class="badge warn" style="font-size:10.5px">${h}h</span>`;
  return '<span class="badge" style="font-size:10.5px">跟随全局</span>';
}

function openCustomJailModal(initial, onConfirm) {
  const j = Object.assign({
    name: '', enabled: true, nodes: [], source: '/var/log/nginx/access.log',
    pattern: '^(?P<ip>[0-9a-fA-F:.]+)\\s+.*"[^"]*HTTP/[0-9.]+"\\s+(?:401|403|404)\\b',
    ignore_regex: '', window_sec: 300, threshold: 5, ban_hours: -1, remark: '',
  }, initial || {});
  const nodesTxt = Array.isArray(j.nodes) ? j.nodes.join(', ') : '';
  const card = showModal(`
    <h3>🧩 ${initial && initial.name ? '编辑自定义日志规则' : '新建自定义日志防扫规则'}</h3>
    <div class="muted" style="font-size:12px">实时追踪本机日志文件、Docker 容器日志或 systemd 日志，命中正则达阈值后自动全网封禁源 IP。</div>
    <div class="form-grid">
      <label class="form-row"><span>规则名称 (英文/数字/-/_)</span>
        <input id="cjName" class="input mono" value="${esc(j.name)}" placeholder="如 nginx-probe">
      </label>
      <label class="form-row"><span>生效节点（留空=全网所有节点）</span>
        <input id="cjNodes" class="input mono" value="${esc(nodesTxt)}" placeholder="* 或节点别名/ID，逗号分隔">
      </label>
    </div>
    <label class="form-row"><span>日志源（支持 3 种：<code>/var/log/...</code> · <code>docker:容器名</code> · <code>journal:服务名</code>）</span>
      <input id="cjSource" class="input mono" value="${esc(j.source)}" placeholder="/var/log/nginx/access.log 或 docker:nginx 或 journal:caddy.service">
    </label>
    <label class="form-row"><span>匹配正则（Go RE2 语法，必须含 <code>(?P&lt;ip&gt;...)</code> 或第 1 个捕获组提取 IP）</span>
      <input id="cjPattern" class="input mono" value="${esc(j.pattern)}" placeholder="^(?P<ip>[0-9a-fA-F:.]+)\\s+.*">
    </label>
    <label class="form-row"><span>忽略正则（可选，命中的日志行将跳过，如搜索引擎白名单）</span>
      <input id="cjIgnore" class="input mono" value="${esc(j.ignore_regex || '')}" placeholder="例如 Googlebot|UptimeRobot">
    </label>
    <div class="form-grid" style="grid-template-columns:1fr 1fr 1fr">
      <label class="form-row"><span>统计窗口 (秒)</span>
        <input id="cjWin" type="number" class="input mono" value="${j.window_sec || 300}">
      </label>
      <label class="form-row"><span>触发次数</span>
        <input id="cjThr" type="number" class="input mono" value="${j.threshold || 5}">
      </label>
      <label class="form-row"><span>封禁时长 (-1跟随全局 · 0永久)</span>
        <input id="cjBanH" type="number" class="input mono" value="${j.ban_hours ?? -1}">
      </label>
    </div>
    <div class="form-grid">
      <label class="form-row"><span>备注说明</span>
        <input id="cjRemark" class="input" value="${esc(j.remark || '')}" placeholder="如：保护主站 Nginx 防爆破">
      </label>
      <label class="check-item" style="align-self:end">
        <input type="checkbox" id="cjEnabled" ${j.enabled !== false ? 'checked' : ''}><span>启用该规则</span>
      </label>
    </div>

    <div style="border-top:1px solid var(--ui-border);padding-top:10px;display:flex;flex-direction:column;gap:6px">
      <div style="display:flex;align-items:center;justify-content:space-between;gap:8px">
        <span style="font-size:12px;font-weight:600">🧪 在线正则测试（粘贴真实日志验证能否准确抓出公网 IP）</span>
        <button class="btn sm" id="cjTestBtn" type="button">▶ 测试正则</button>
      </div>
      <textarea id="cjSample" class="input mono" rows="3" style="font-size:11.5px;resize:vertical" placeholder='例如：198.51.100.23 - - [05/Dec/2026:12:00:01 +0000] "GET /.env HTTP/1.1" 404 153'></textarea>
      <div id="cjTestOut" class="muted" style="font-size:11.5px"></div>
    </div>

    <div class="btn-row" style="justify-content:flex-end;margin-top:6px">
      <button class="btn sm" id="cjCancel" type="button">取消</button>
      <button class="btn sm primary" id="cjSave" type="button">✓ 确认保存此规则</button>
    </div>
  `);
  card.style.maxWidth = '680px';
  card.querySelector('#cjCancel').onclick = closeModal;

  card.querySelector('#cjTestBtn').onclick = async () => {
    const out = card.querySelector('#cjTestOut');
    out.textContent = '测试中...';
    try {
      const res = await api('/api/firewall/ban-policy/test-jail', {
        method: 'POST',
        json: {
          pattern: card.querySelector('#cjPattern').value,
          ignore_regex: card.querySelector('#cjIgnore').value,
          sample_log: card.querySelector('#cjSample').value,
        },
      });
      const ips = res.matched_ips || [];
      const lines = res.matched_lines || [];
      if (ips.length === 0) {
        out.innerHTML = `<span style="color:var(--ui-warn)">⚠ 正则语法有效，但在样例日志中未提取到公网 IP（注意：私网/127.0.0.1 会被自动跳过）。</span>`;
      } else {
        out.innerHTML = `<span style="color:var(--ui-ok)">✓ 命中 ${lines.length} 行，提取公网 IP：<code>${esc(ips.join(', '))}</code></span>` +
          `<pre class="code-box" style="margin:6px 0 0;max-height:110px;overflow:auto;font-size:11px;white-space:pre">${esc(lines.join('\n'))}</pre>`;
      }
    } catch (err) {
      out.innerHTML = `<span style="color:var(--ui-danger)">✕ ${esc(err.message)}</span>`;
    }
  };

  card.querySelector('#cjSave').onclick = () => {
    const name = card.querySelector('#cjName').value.trim();
    const source = card.querySelector('#cjSource').value.trim();
    const pattern = card.querySelector('#cjPattern').value.trim();
    if (!name || !source || !pattern) {
      toast('请填写规则名称、日志源和匹配正则', 'err');
      return;
    }
    const nodes = card.querySelector('#cjNodes').value.split(/[,\s]+/).map(s => s.trim()).filter(Boolean);
    const banRaw = card.querySelector('#cjBanH').value.trim();
    const banHours = banRaw === '' ? -1 : Number(banRaw);
    const next = {
      name,
      enabled: card.querySelector('#cjEnabled').checked,
      nodes,
      source,
      pattern,
      ignore_regex: card.querySelector('#cjIgnore').value.trim(),
      window_sec: Math.max(5, Number(card.querySelector('#cjWin').value) || 300),
      threshold: Math.max(1, Number(card.querySelector('#cjThr').value) || 5),
      ban_hours: Number.isFinite(banHours) ? Math.max(-1, banHours) : -1,
      remark: card.querySelector('#cjRemark').value.trim(),
    };
    closeModal();
    onConfirm(next);
  };
}

export function renderBanPolicyRuleList(host, p, onSaved) {
  let workingJails = Array.isArray(p.custom_jails) ? p.custom_jails.map(x => ({ ...x, nodes: Array.isArray(x.nodes) ? [...x.nodes] : [] })) : [];
  const hpTxt = (Array.isArray(p.honeypot_ports) ? p.honeypot_ports : []).join(', ');

  const renderModeBar = () => `
    <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;margin-bottom:10px">
      <div class="sub-tabs" style="margin:0">
        <button class="tab-btn ${bpEditorMode === 'form' ? 'active' : ''}" data-bp-mode="form">📋 可视化表单（6项内置 + ${workingJails.length}条自定义）</button>
        <button class="tab-btn ${bpEditorMode === 'config' ? 'active' : ''}" data-bp-mode="config">📝 配置文件模式 (YAML / JSON · AI 友好)</button>
      </div>
      <span class="muted" style="font-size:11.5px">双模式互通：可一键复制给 AI 写好日志防扫规则再粘贴回来校验生效</span>
    </div>
  `;

  const paintFormMode = () => {
    const jailRows = workingJails.length === 0
      ? `<div class="muted" style="font-size:12px;padding:10px 12px;background:var(--ui-surface-2);border:1px dashed var(--ui-border);border-radius:var(--ui-radius-sm)">
           暂无自定义日志规则。部署 Nginx / Caddy / Docker 网站或任意服务后，可直接点上方模板添加，或切到「📝 配置文件模式」交给 AI 编写 YAML 规则。
         </div>`
      : workingJails.map((j, idx) => `
          <div style="display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;padding:8px 10px;background:var(--ui-surface-2);border:1px solid var(--ui-border);border-radius:var(--ui-radius-sm)">
            <div style="min-width:220px;flex:1">
              <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap">
                <span class="badge ${j.enabled ? 'ok' : ''}" style="font-size:10.5px">${j.enabled ? '启用中' : '停用中'}</span>
                <strong class="mono" style="font-size:12.5px">${esc(j.name)}</strong>
                <span class="badge accent mono" style="font-size:10.5px">${esc(j.source)}</span>
                <span class="badge mono" style="font-size:10.5px">${j.threshold}次 / ${j.window_sec}秒</span>
                ${fmtJailBanHours(j.ban_hours ?? -1)}
                <span class="badge" style="font-size:10.5px">节点: ${j.nodes && j.nodes.length ? esc(j.nodes.join(',')) : '全网'}</span>
              </div>
              <div class="muted mono" style="font-size:11px;margin-top:4px;word-break:break-all">${esc(j.pattern)}</div>
              ${j.remark ? `<div class="muted" style="font-size:11.5px;margin-top:2px">${esc(j.remark)}</div>` : ''}
            </div>
            <div class="btn-row">
              <button class="btn sm cj-edit" data-idx="${idx}">✏️ 编辑/测试</button>
              <button class="btn sm danger cj-del" data-idx="${idx}">🗑</button>
            </div>
          </div>
        `).join('');

    const initPreset = detectBanPolicyPreset(p);
    const initMeta = BAN_PRESET_META[initPreset] || BAN_PRESET_META.custom;
    const presetBtnCls = (k) => {
      if (k !== initPreset) return 'btn sm bp-preset';
      const m = BAN_PRESET_META[k];
      return `btn sm bp-preset bp-preset-active ${m ? m.toneCls : ''}`;
    };

    host.innerHTML = `
      ${renderModeBar()}
      <div class="rule-list">
        <div class="compact-toolbar" style="flex-wrap:wrap;gap:8px">
          <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
            <label style="display:inline-flex;align-items:center;gap:6px;font-size:12.5px;cursor:pointer">
              <input type="checkbox" id="bpEnabled" ${p.enabled ? 'checked' : ''}><strong>启用全网自动封禁规则引擎</strong>
            </label>
            <span id="bpPresetBadge" class="badge ${initMeta.badgeCls}" style="font-size:11px">当前：${initMeta.label}</span>
            <span id="bpDirtyBadge" class="badge warn hidden" style="font-size:11px">● 有未保存修改</span>
            <span class="badge ok" style="font-size:11px" title="白名单 / DDNS / 节点 IP 自动豁免；自动封禁遵循就长不就短原则；高危事件 2 秒内极速广播全网">🛡️ 白名单/DDNS 豁免 · 就长不就短 · 0=永久</span>
          </div>
          <div class="btn-row" style="flex-wrap:wrap">
            <button type="button" class="${presetBtnCls('relaxed')}" data-preset="relaxed" title="温和阈值 · 首次12h/累犯72h · 不自动转永久">🟢 宽松·纯临时</button>
            <button type="button" class="${presetBtnCls('standard')}" data-preset="standard" title="均衡阈值 · 首次24h/累犯7天 · 不自动转永久（推荐）">🔵 标准·纯临时</button>
            <button type="button" class="${presetBtnCls('strict')}" data-preset="strict" title="零容忍最严触发阈值 · 首次7天/累犯30天 · 到期自动瘦身不无限膨胀（主力推荐）">🟠 零容忍·临时长封</button>
            <button type="button" class="${presetBtnCls('perm_all')}" data-preset="perm_all" title="零容忍最严阈值 + 全部永久封禁（黑名单会持续增长，慎选）">⛔ 极端·全永久(0)</button>
            <button type="button" class="btn sm hidden" id="btnResetBanPolicy" title="放弃当前未保存改动并恢复为已生效策略">↺ 还原</button>
            <button type="button" class="btn sm primary" id="btnSaveBanPolicyTop">💾 保存并下发全网</button>
          </div>
        </div>

        <div class="bp-ip-check-bar">
          <span class="muted" style="font-size:12px;font-weight:600">🔍 IP 策略自检</span>
          <input id="bpIpCheckInput" class="input sm mono" placeholder="输入 IPv4 / IPv6 检查豁免、封禁与累犯惩罚..." autocomplete="off">
          <button type="button" class="btn sm" id="btnBpIpCheck">检测</button>
          <div id="bpIpCheckOut" class="bp-ip-check-out muted">输入任意公网 IP，一键查看是否受白名单/DDNS保护、当前封禁及累犯惩罚阶梯</div>
        </div>

        <div class="rule-row">
          <div>
            <div class="rule-meta-title"><input type="checkbox" id="bpPortScan" ${p.port_scan_enabled ? 'checked' : ''}> 🔍 1. 未开放端口扫描 & 单端口高频撞击</div>
            <div class="rule-meta-desc">窗口内扫描不同未开放端口数或单端口连续撞击次数达阈值即全网封禁（低危扫描与高危事件独立限流）。</div>
          </div>
          <div class="rule-controls">
            <span class="inline-field">窗口 <input id="bpPSWin" type="number" class="input mono" value="${p.port_scan_window_sec || 300}">秒</span>
            <span class="inline-field">不同端口 <input id="bpPSPorts" type="number" class="input mono" value="${p.port_scan_distinct_ports || 4}">个</span>
            <span class="inline-field">单口撞击 <input id="bpPSHits" type="number" class="input mono" value="${p.port_scan_single_port_hits || 12}">次</span>
          </div>
        </div>

        <div class="rule-row">
          <div>
            <div class="rule-meta-title"><input type="checkbox" id="bpHoneypot" ${p.honeypot_enabled ? 'checked' : ''}> 🍯 2. 高危诱饵端口（触碰即秒封）</div>
            <div class="rule-meta-desc">外部 IP 探测下列未开放高危端口（Telnet/SMB/RDP/Redis/MongoDB 等）2 秒内极速全网拉黑。</div>
          </div>
          <div class="rule-controls">
            <span class="inline-field">命中 <input id="bpHPHits" type="number" class="input mono" value="${p.honeypot_hits || 1}">次</span>
            <span class="inline-field">端口 <input id="bpHPPorts" class="input mono wide" value="${esc(hpTxt)}" placeholder="23, 445, 1433, 3389, 5900, 6379, 27017"></span>
          </div>
        </div>

        <div class="rule-row">
          <div>
            <div class="rule-meta-title"><input type="checkbox" id="bpSSH" ${p.ssh_brute_enabled ? 'checked' : ''}> 🔑 3. SSH 密码爆破 & 内置 Web 探测</div>
            <div class="rule-meta-desc">检测 SSH 失败/preauth 爆破与无识别串扫描；自动追踪本机 Nginx/OpenResty/Caddy/Apache 敏感路径扫描。</div>
          </div>
          <div class="rule-controls">
            <span class="inline-field">SSH窗口 <input id="bpSSHWin" type="number" class="input mono" value="${p.ssh_brute_window_sec || 300}">秒</span>
            <span class="inline-field">SSH失败 <input id="bpSSHThr" type="number" class="input mono" value="${p.ssh_brute_threshold || 5}">次</span>
            <label class="inline-field" style="cursor:pointer"><input type="checkbox" id="bpWeb" ${p.web_probe_enabled ? 'checked' : ''}> Web探测</label>
            <span class="inline-field">阈值 <input id="bpWebThr" type="number" class="input mono" value="${p.web_probe_threshold || 3}">次</span>
          </div>
        </div>

        <div class="rule-row">
          <div>
            <div class="rule-meta-title"><input type="checkbox" id="bpStrictDrop" ${p.strict_drop_ban_enabled ? 'checked' : ''}> 🛡️ 4. 严格白名单陌生连接撞击反制</div>
            <div class="rule-meta-desc">开启严格白名单后，非白名单 IP 持续尝试连接非例外端口，达阈值自动加入黑名单。</div>
          </div>
          <div class="rule-controls">
            <span class="inline-field">拦截达 <input id="bpStrictThr" type="number" class="input mono" value="${p.strict_drop_threshold || 6}">次封禁</span>
          </div>
        </div>

        <div class="rule-row">
          <div>
            <div class="rule-meta-title"><input type="checkbox" id="bpCBlock" ${p.cblock_enabled ? 'checked' : ''}> 🕸️ 5. 双栈网段聚合 (IPv4 /24 · IPv6 /64) & 跨节点漫游联防</div>
            <div class="rule-meta-desc">同 /24 或 IPv6 /64 内多台肉鸡轮流扫端口直接封整段（自动避开白名单/DDNS/节点段）；跨节点扫多台机器自动重封。</div>
          </div>
          <div class="rule-controls">
            <span class="inline-field">段窗口 <input id="bpCBWin" type="number" class="input mono" value="${p.cblock_window_min || 30}">分</span>
            <span class="inline-field">不同IP <input id="bpCBIPs" type="number" class="input mono" value="${p.cblock_unique_ips || 3}">个</span>
            <span class="inline-field">封 <input id="bpCBHours" data-perm-badge="bpCBPerm" type="number" min="0" class="input mono" value="${p.cblock_ban_hours ?? 72}">h<span id="bpCBPerm" class="badge danger ${(p.cblock_ban_hours ?? 72) === 0 ? '' : 'hidden'}" style="font-size:10px;padding:0 4px">♾️永久</span></span>
            <label class="inline-field" style="cursor:pointer"><input type="checkbox" id="bpCross" ${p.cross_node_enabled ? 'checked' : ''}> 跨节点</label>
            <span class="inline-field"><input id="bpCNWin" type="number" min="5" class="input mono" value="${p.cross_node_window_min || 30}">分≥<input id="bpCNNodes" type="number" min="2" class="input mono" value="${p.cross_node_min_nodes || 2}">机封<input id="bpCNHours" data-perm-badge="bpCNPerm" type="number" min="0" class="input mono" value="${p.cross_node_ban_hours ?? 168}">h<span id="bpCNPerm" class="badge danger ${(p.cross_node_ban_hours ?? 168) === 0 ? '' : 'hidden'}" style="font-size:10px;padding:0 4px">♾️永久</span></span>
          </div>
        </div>

        <div class="rule-row">
          <div>
            <div class="rule-meta-title"><input type="checkbox" id="bpRepeat" ${p.repeat_ban_enabled ? 'checked' : ''}> 📈 6. 基础封禁时长与累犯递增惩罚</div>
            <div class="rule-meta-desc">首次短封 → 二次重封 → 达标转永久（0=禁用）；自动封禁遵循「就长不就短」，已永久/更长封禁不会被短规则降级。</div>
          </div>
          <div class="rule-controls">
            <span class="inline-field">首次 <input id="bpBaseH" data-perm-badge="bpBasePerm" type="number" min="0" class="input mono" value="${p.base_ban_hours ?? 24}">h<span id="bpBasePerm" class="badge danger ${(p.base_ban_hours ?? 24) === 0 ? '' : 'hidden'}" style="font-size:10px;padding:0 4px">♾️永久</span></span>
            <span class="inline-field">二次 <input id="bpRep2H" data-perm-badge="bpRep2Perm" type="number" min="0" class="input mono" value="${p.repeat_second_hours ?? 168}">h<span id="bpRep2Perm" class="badge danger ${(p.repeat_second_hours ?? 168) === 0 ? '' : 'hidden'}" style="font-size:10px;padding:0 4px">♾️永久</span></span>
            <span class="inline-field">第 <input id="bpRepPerm" type="number" min="0" class="input mono" value="${p.repeat_perm_at ?? 3}">次转永久</span>
          </div>
        </div>

        <div class="rule-row" style="flex-direction:column;align-items:stretch;gap:10px">
          <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px">
            <div>
              <div class="rule-meta-title">🧩 7. 自定义日志防扫规则（网站 / Docker / 任意服务）</div>
              <div class="rule-meta-desc">支持任意本机日志路径、<code>docker:容器名</code>、<code>journal:服务名</code> + Go RE2 正则提取攻击 IP，命中即全网封禁。</div>
            </div>
            <div class="btn-row" style="flex-wrap:wrap">
              <button class="btn sm primary" id="btnAddCustomJail">＋ 新建规则</button>
              <button class="btn sm cj-tpl" data-tpl="nginx_probe">模板: Nginx探测</button>
              <button class="btn sm cj-tpl" data-tpl="nginx_404">模板: 404防刷</button>
              <button class="btn sm cj-tpl" data-tpl="login_brute">模板: 登录爆破</button>
              <button class="btn sm cj-tpl" data-tpl="docker_web">模板: Docker日志</button>
            </div>
          </div>
          <div style="display:flex;flex-direction:column;gap:8px" id="cjListHost">${jailRows}</div>
        </div>

        <div class="compact-toolbar" style="border-bottom:0;border-top:1px solid var(--ui-border);justify-content:flex-end">
          <button type="button" class="btn sm primary" id="btnSaveBanPolicy">💾 保存全部封禁策略并下发全网</button>
        </div>
      </div>
    `;

    bindModeButtons();
    const numVal = (sel, def) => {
      const raw = String(host.querySelector(sel)?.value ?? '').trim();
      if (raw === '') return def;
      const n = Number(raw);
      return Number.isFinite(n) ? Math.max(0, Math.floor(n)) : def;
    };
    const collectFormPayload = () => {
      const hpPorts = host.querySelector('#bpHPPorts').value.split(/[,\s]+/).map(s => parseInt(s, 10)).filter(n => n > 0 && n <= 65535);
      return {
        enabled: host.querySelector('#bpEnabled').checked,
        port_scan_enabled: host.querySelector('#bpPortScan').checked,
        port_scan_window_sec: numVal('#bpPSWin', 300) || 300,
        port_scan_distinct_ports: numVal('#bpPSPorts', 4) || 4,
        port_scan_single_port_hits: numVal('#bpPSHits', 12) || 12,
        honeypot_enabled: host.querySelector('#bpHoneypot').checked,
        honeypot_ports: hpPorts,
        honeypot_hits: numVal('#bpHPHits', 1) || 1,
        ssh_brute_enabled: host.querySelector('#bpSSH').checked,
        ssh_brute_window_sec: numVal('#bpSSHWin', 300) || 300,
        ssh_brute_threshold: numVal('#bpSSHThr', 5) || 5,
        web_probe_enabled: host.querySelector('#bpWeb').checked,
        web_probe_threshold: numVal('#bpWebThr', 3) || 3,
        strict_drop_ban_enabled: host.querySelector('#bpStrictDrop').checked,
        strict_drop_threshold: numVal('#bpStrictThr', 6) || 6,
        cblock_enabled: host.querySelector('#bpCBlock').checked,
        cblock_window_min: numVal('#bpCBWin', 30) || 30,
        cblock_unique_ips: numVal('#bpCBIPs', 3) || 3,
        cblock_ban_hours: numVal('#bpCBHours', 72),
        cross_node_enabled: host.querySelector('#bpCross').checked,
        cross_node_window_min: numVal('#bpCNWin', 30) || 30,
        cross_node_min_nodes: numVal('#bpCNNodes', 2) || 2,
        cross_node_ban_hours: numVal('#bpCNHours', 168),
        base_ban_hours: numVal('#bpBaseH', 24),
        repeat_ban_enabled: host.querySelector('#bpRepeat').checked,
        repeat_second_hours: numVal('#bpRep2H', 168),
        repeat_perm_at: numVal('#bpRepPerm', 3),
        custom_jails: workingJails,
      };
    };

    const syncFormStateUI = () => {
      const cur = collectFormPayload();
      const matched = detectBanPolicyPreset(cur);
      const meta = BAN_PRESET_META[matched] || BAN_PRESET_META.custom;
      const badge = host.querySelector('#bpPresetBadge');
      if (badge) {
        badge.className = `badge ${meta.badgeCls}`.trim();
        badge.textContent = `当前：${meta.label}`;
      }
      host.querySelectorAll('.bp-preset').forEach(b => {
        const k = b.dataset.preset;
        const m = BAN_PRESET_META[k];
        b.className = k === matched
          ? `btn sm bp-preset bp-preset-active ${m ? m.toneCls : ''}`
          : 'btn sm bp-preset';
      });
      host.querySelectorAll('input[data-perm-badge]').forEach(inp => {
        const pb = host.querySelector('#' + inp.dataset.permBadge);
        if (pb) pb.classList.toggle('hidden', String(inp.value).trim() !== '0');
      });
      const dirty = !sameBanPolicyCore(cur, p);
      const dirtyBadge = host.querySelector('#bpDirtyBadge');
      const resetBtn = host.querySelector('#btnResetBanPolicy');
      const saveTop = host.querySelector('#btnSaveBanPolicyTop');
      const saveBot = host.querySelector('#btnSaveBanPolicy');
      if (dirtyBadge) dirtyBadge.classList.toggle('hidden', !dirty);
      if (resetBtn) resetBtn.classList.toggle('hidden', !dirty);
      if (saveTop) saveTop.classList.toggle('bp-save-dirty', dirty);
      if (saveBot) saveBot.classList.toggle('bp-save-dirty', dirty);
    };

    const fillFormFromPolicy = (src) => {
      const setC = (sel, v) => { const el = host.querySelector(sel); if (el) el.checked = !!v; };
      const setV = (sel, v) => { const el = host.querySelector(sel); if (el) el.value = String(v ?? ''); };
      setC('#bpEnabled', src.enabled);
      setC('#bpPortScan', src.port_scan_enabled);
      setV('#bpPSWin', src.port_scan_window_sec || 300);
      setV('#bpPSPorts', src.port_scan_distinct_ports || 4);
      setV('#bpPSHits', src.port_scan_single_port_hits || 12);
      setC('#bpHoneypot', src.honeypot_enabled);
      setV('#bpHPHits', src.honeypot_hits || 1);
      setV('#bpHPPorts', (Array.isArray(src.honeypot_ports) ? src.honeypot_ports : []).join(', '));
      setC('#bpSSH', src.ssh_brute_enabled);
      setV('#bpSSHWin', src.ssh_brute_window_sec || 300);
      setV('#bpSSHThr', src.ssh_brute_threshold || 5);
      setC('#bpWeb', src.web_probe_enabled);
      setV('#bpWebThr', src.web_probe_threshold || 3);
      setC('#bpStrictDrop', src.strict_drop_ban_enabled);
      setV('#bpStrictThr', src.strict_drop_threshold || 6);
      setC('#bpCBlock', src.cblock_enabled);
      setV('#bpCBWin', src.cblock_window_min || 30);
      setV('#bpCBIPs', src.cblock_unique_ips || 3);
      setV('#bpCBHours', src.cblock_ban_hours ?? 72);
      setC('#bpCross', src.cross_node_enabled);
      setV('#bpCNWin', src.cross_node_window_min || 30);
      setV('#bpCNNodes', src.cross_node_min_nodes || 2);
      setV('#bpCNHours', src.cross_node_ban_hours ?? 168);
      setV('#bpBaseH', src.base_ban_hours ?? 24);
      setC('#bpRepeat', src.repeat_ban_enabled);
      setV('#bpRep2H', src.repeat_second_hours ?? 168);
      setV('#bpRepPerm', src.repeat_perm_at ?? 3);
      syncFormStateUI();
    };

    host.querySelectorAll('.rule-list input').forEach(el => {
      if (el.id === 'bpIpCheckInput') return;
      el.addEventListener('input', syncFormStateUI);
      el.addEventListener('change', syncFormStateUI);
    });

    const runIpCheck = async () => {
      const inp = host.querySelector('#bpIpCheckInput');
      const out = host.querySelector('#bpIpCheckOut');
      const ip = (inp?.value || '').trim();
      if (!ip) {
        toast('请输入要检测的 IP 或 CIDR', 'err');
        return;
      }
      out.innerHTML = `<span class="muted">检测中...</span>`;
      try {
        const r = await api(`/api/firewall/ip-check?ip=${encodeURIComponent(ip)}`);
        const chips = [];
        if (r.protected) {
          chips.push(`<span class="badge ok">🛡️ 永不误封保护${r.whitelist_source ? ' · ' + esc(r.whitelist_source) : '（保护池/节点 IP）'}</span>`);
        } else {
          chips.push(`<span class="badge">常规公网 IP</span>`);
        }
        if (r.banned) {
          const expTxt = r.ban_permanent ? '♾️ 永久' : (r.ban_expires_at ? `到期 ${new Date(r.ban_expires_at).toLocaleString()}` : '临时');
          chips.push(`<span class="badge danger">⛔ 当前封禁中（${esc(r.ban_reason || 'blacklist')}${r.ban_cidr && r.ban_cidr !== r.ip ? ' · 命中 ' + esc(r.ban_cidr) : ''} · ${esc(expTxt)}）</span>`);
        } else {
          chips.push(`<span class="badge ok">✓ 当前未被封禁</span>`);
        }
        const nextTxt = r.next_ban_permanent ? '♾️ 永久封禁' : `${r.next_ban_hours}h`;
        chips.push(`<span class="badge accent">历史累犯 ${Number(r.offense_count || 0)} 次 · 再触发将处以 ${nextTxt}</span>`);
        if (r.archived) {
          chips.push(`<span class="badge">🗄️ 留档记录：累计封禁 ${Number(r.archive_ban_count || 1)} 次 / ${Number(r.archive_total_hits || 1)} 击${r.archive_last_reason ? ' · 最近 ' + esc(r.archive_last_reason) : ''}</span>`);
        }
        out.innerHTML = chips.join('');
      } catch (err) {
        out.innerHTML = `<span class="badge danger">✕ ${esc(err.message)}</span>`;
      }
    };
    host.querySelector('#btnBpIpCheck').onclick = runIpCheck;
    host.querySelector('#bpIpCheckInput').onkeydown = (e) => { if (e.key === 'Enter') { e.preventDefault(); runIpCheck(); } };

    const savePolicy = async (payload) => {
      try {
        const saved = await api('/api/firewall/ban-policy', { method: 'POST', json: payload });
        p = saved || payload;
        workingJails = Array.isArray(p.custom_jails) ? p.custom_jails : [];
        toast('自动封禁策略（含自定义规则）已保存并实时下发全网', 'ok');
        if (onSaved) onSaved(p);
      } catch (err) { toast(err.message, 'err'); }
    };

    host.querySelectorAll('.bp-preset').forEach(btn => {
      btn.onclick = () => {
        const key = btn.dataset.preset;
        const pre = BAN_POLICY_PRESETS[key];
        if (!pre) return;
        fillFormFromPolicy(pre);
        const meta = BAN_PRESET_META[key] || { label: key };
        toast(`已载入「${meta.label}」预设，核对参数后点击「保存并下发全网」生效`, 'ok');
      };
    });
    host.querySelector('#btnResetBanPolicy').onclick = () => {
      fillFormFromPolicy(p);
      toast('已还原为当前生效策略', 'ok');
    };
    host.querySelector('#btnSaveBanPolicyTop').onclick = () => savePolicy(collectFormPayload());
    host.querySelector('#btnSaveBanPolicy').onclick = () => savePolicy(collectFormPayload());

    const upsertJail = (next, replaceIdx) => {
      const nextJails = workingJails.map(x => ({ ...x }));
      const idx = replaceIdx >= 0 ? replaceIdx : nextJails.findIndex(x => x.name === next.name);
      if (idx >= 0) nextJails[idx] = next;
      else nextJails.push(next);
      savePolicy({ ...collectFormPayload(), custom_jails: nextJails });
    };
    host.querySelector('#btnAddCustomJail').onclick = () => openCustomJailModal(null, (next) => upsertJail(next, -1));
    host.querySelectorAll('.cj-tpl').forEach(btn => {
      btn.onclick = () => {
        const tpl = CUSTOM_JAIL_TEMPLATES[btn.dataset.tpl];
        if (tpl) openCustomJailModal({ ...tpl }, (next) => upsertJail(next, -1));
      };
    });
    host.querySelectorAll('.cj-edit').forEach(btn => {
      btn.onclick = () => {
        const idx = Number(btn.dataset.idx);
        if (workingJails[idx]) openCustomJailModal(workingJails[idx], (next) => upsertJail(next, idx));
      };
    });
    host.querySelectorAll('.cj-del').forEach(btn => {
      btn.onclick = () => {
        const idx = Number(btn.dataset.idx);
        const name = workingJails[idx]?.name || '';
        if (!confirm(`确定删除自定义规则「${name}」并同步全网吗？`)) return;
        const nextJails = workingJails.filter((_, i) => i !== idx);
        savePolicy({ ...collectFormPayload(), custom_jails: nextJails });
      };
    });
  };

  const paintConfigMode = async () => {
    host.innerHTML = `${renderModeBar()}<div class="muted" style="padding:16px">正在加载配置文件...</div>`;
    bindModeButtons();
    let cfgData;
    try {
      cfgData = await api('/api/firewall/ban-policy/config');
    } catch (err) {
      host.innerHTML = `${renderModeBar()}<div class="badge danger">加载配置失败: ${esc(err.message)}</div>`;
      bindModeButtons();
      return;
    }
    const textVal = bpConfigFmt === 'json' ? (cfgData.json || '') : (cfgData.yaml || '');
    host.innerHTML = `
      ${renderModeBar()}
      <div class="compact-panel" style="padding:12px;display:flex;flex-direction:column;gap:10px">
        <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px">
          <div class="btn-row" style="flex-wrap:wrap">
            <button class="btn sm ${bpConfigFmt === 'yaml' ? 'primary' : ''}" data-cfg-fmt="yaml">YAML（推荐 · 带注释）</button>
            <button class="btn sm ${bpConfigFmt === 'json' ? 'primary' : ''}" data-cfg-fmt="json">JSON</button>
            <button class="btn sm" id="btnCfgCopy">📋 复制配置</button>
            <button class="btn sm" id="btnCfgCopyAI">🤖 复制给 AI（带规则说明）</button>
            <button class="btn sm" id="btnCfgInsertTpl">＋ 插入 Nginx 规则示例</button>
          </div>
          <div class="btn-row" style="flex-wrap:wrap">
            <button class="btn sm" id="btnCfgReset">↺ 还原当前生效</button>
            <button class="btn sm" id="btnCfgValidate">🧪 校验语法与正则</button>
            <button class="btn sm primary" id="btnCfgApply">💾 应用配置并下发全网</button>
          </div>
        </div>

        <textarea id="bpCfgEditor" class="code-box" spellcheck="false" style="width:100%;min-height:430px;resize:vertical;line-height:1.5;font-size:12px;white-space:pre;word-break:normal;overflow:auto">${esc(textVal)}</textarea>

        <div id="bpCfgResult" style="display:none;padding:8px 12px;border-radius:var(--ui-radius-sm);font-size:12px"></div>

        <details style="border-top:1px solid var(--ui-border);padding-top:8px">
          <summary style="cursor:pointer;font-size:12px;font-weight:600">🧪 快捷正则测试器（把 AI 写的正则和真实日志贴进来立刻验证）</summary>
          <div style="display:flex;flex-direction:column;gap:8px;margin-top:8px">
            <div class="form-grid">
              <input id="qtPattern" class="input mono" placeholder='匹配正则，如 ^(?P<ip>[0-9a-fA-F:.]+)\\s+.*"[^"]*HTTP/[0-9.]+"\\s+(?:403|404)\\b'>
              <input id="qtIgnore" class="input mono" placeholder="忽略正则（可选），如 Googlebot|UptimeRobot">
            </div>
            <textarea id="qtSample" class="input mono" rows="3" style="font-size:11.5px;resize:vertical" placeholder="粘贴 1~5 行真实日志，点击下方测试"></textarea>
            <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap">
              <button class="btn sm" id="qtRun">▶ 测试匹配</button>
              <div id="qtOut" class="muted" style="font-size:11.5px"></div>
            </div>
          </div>
        </details>
      </div>
    `;
    bindModeButtons();

    const editor = host.querySelector('#bpCfgEditor');
    const resultBox = host.querySelector('#bpCfgResult');
    const showRes = (ok, msg) => {
      resultBox.style.display = 'block';
      resultBox.style.background = ok ? 'rgba(34, 197, 94, 0.12)' : 'rgba(239, 68, 68, 0.12)';
      resultBox.style.border = ok ? '1px solid rgba(34, 197, 94, 0.35)' : '1px solid rgba(239, 68, 68, 0.4)';
      resultBox.style.color = ok ? 'var(--ui-ok)' : 'var(--ui-danger)';
      resultBox.textContent = msg;
    };

    host.querySelectorAll('[data-cfg-fmt]').forEach(btn => {
      btn.onclick = () => {
        bpConfigFmt = btn.dataset.cfgFmt;
        paintConfigMode();
      };
    });
    host.querySelector('#btnCfgReset').onclick = () => paintConfigMode();
    host.querySelector('#btnCfgCopy').onclick = async () => {
      try { await navigator.clipboard.writeText(editor.value); toast('已复制配置文件', 'ok'); }
      catch { toast('复制失败，请手动全选复制', 'err'); }
    };
    host.querySelector('#btnCfgCopyAI').onclick = async () => {
      const prompt = [
        '请帮我修改下面这份 OmniPulse 防火墙自动封禁策略配置（' + bpConfigFmt.toUpperCase() + ' 格式），不要改动未提及的字段名。',
        '说明：',
        '- custom_jails[].source 支持本机路径（/var/log/...）、Docker 容器日志（docker:容器名）、systemd 日志（journal:服务名）。',
        '- custom_jails[].pattern 使用 Go RE2 正则，必须包含命名捕获组 (?P<ip>[0-9a-fA-F:.]+) 或第 1 个捕获组来提取源 IP。',
        '- ban_hours: -1 表示跟随全局 base_ban_hours，0 表示永久封禁，正整数表示封禁小时数。',
        '- 请只返回完整的 ' + bpConfigFmt.toUpperCase() + ' 配置内容，方便我直接粘贴回面板校验生效。',
        '',
        '```' + bpConfigFmt,
        editor.value,
        '```',
      ].join('\n');
      try { await navigator.clipboard.writeText(prompt); toast('已复制配置 + AI 协作提示词，直接粘贴给 AI 即可', 'ok'); }
      catch { toast('复制失败', 'err'); }
    };
    host.querySelector('#btnCfgInsertTpl').onclick = () => {
      if (bpConfigFmt === 'json') {
        try {
          const obj = JSON.parse(editor.value);
          obj.custom_jails = Array.isArray(obj.custom_jails) ? obj.custom_jails : [];
          obj.custom_jails.push({ ...CUSTOM_JAIL_TEMPLATES.nginx_probe });
          editor.value = JSON.stringify(obj, null, 2);
          showRes(true, '已向 JSON 的 custom_jails 插入 Nginx 探测示例，请按需修改日志路径后校验并应用。');
        } catch (err) { showRes(false, '当前 JSON 无法解析，请先修正语法: ' + err.message); }
        return;
      }
      const snippet = [
        '  - name: nginx-probe',
        '    enabled: true',
        '    source: /var/log/nginx/access.log',
        `    pattern: '^(?P<ip>[0-9a-fA-F:.]+)\\s+.*"(?:GET|POST|HEAD)\\s+[^"]*(?:/\\.env|/wp-login\\.php|/xmlrpc\\.php|/phpmyadmin|/\\.git/|\\.\\./)'`,
        '    window_sec: 300',
        '    threshold: 2',
        '    ban_hours: 72',
        '    remark: Nginx 敏感路径扫描秒封',
      ].join('\n');
      if (/\ncustom_jails:\s*\[\]\s*$/m.test(editor.value)) {
        editor.value = editor.value.replace(/\ncustom_jails:\s*\[\]\s*$/m, '\ncustom_jails:\n' + snippet + '\n');
      } else if (/\ncustom_jails:\s*\n/m.test(editor.value)) {
        editor.value = editor.value.trimEnd() + '\n' + snippet + '\n';
      } else {
        editor.value = editor.value.trimEnd() + '\ncustom_jails:\n' + snippet + '\n';
      }
      showRes(true, '已插入 Nginx 自定义规则模板，请点「校验语法与正则」确认无误后应用。');
    };

    const submitConfig = async (dryRun) => {
      try {
        const res = await api('/api/firewall/ban-policy/config', {
          method: 'POST',
          json: { format: bpConfigFmt, text: editor.value, dry_run: dryRun },
        });
        if (dryRun) {
          showRes(true, `✓ 校验通过！配置格式、字段名与 ${res.custom_jail_count || 0} 条自定义规则的 Go RE2 正则全部有效，可放心应用。`);
        } else {
          p = res.policy || p;
          workingJails = Array.isArray(p.custom_jails) ? p.custom_jails : [];
          editor.value = bpConfigFmt === 'json' ? (res.json || editor.value) : (res.yaml || editor.value);
          showRes(true, `✓ 已生效并下发全网节点！当前自定义日志规则：${res.custom_jail_count || 0} 条。`);
          toast('配置文件已校验保存并实时下发全网', 'ok');
          if (onSaved) onSaved(p);
        }
      } catch (err) {
        showRes(false, '✕ 校验失败：' + err.message);
      }
    };
    host.querySelector('#btnCfgValidate').onclick = () => submitConfig(true);
    host.querySelector('#btnCfgApply').onclick = () => submitConfig(false);

    host.querySelector('#qtRun').onclick = async () => {
      const out = host.querySelector('#qtOut');
      out.textContent = '测试中...';
      try {
        const res = await api('/api/firewall/ban-policy/test-jail', {
          method: 'POST',
          json: {
            pattern: host.querySelector('#qtPattern').value,
            ignore_regex: host.querySelector('#qtIgnore').value,
            sample_log: host.querySelector('#qtSample').value,
          },
        });
        const ips = res.matched_ips || [];
        out.innerHTML = ips.length
          ? `<span style="color:var(--ui-ok)">✓ 命中 ${res.match_count} 行，提取 IP: <code>${esc(ips.join(', '))}</code></span>`
          : `<span style="color:var(--ui-warn)">⚠ 语法有效，但样例日志未命中公网 IP</span>`;
      } catch (err) {
        out.innerHTML = `<span style="color:var(--ui-danger)">✕ ${esc(err.message)}</span>`;
      }
    };
  };

  function bindModeButtons() {
    host.querySelectorAll('[data-bp-mode]').forEach(btn => {
      btn.onclick = () => {
        bpEditorMode = btn.dataset.bpMode;
        if (bpEditorMode === 'config') paintConfigMode();
        else paintFormMode();
      };
    });
  }

  if (bpEditorMode === 'config') paintConfigMode();
  else paintFormMode();
}
