import { api, bindSecretReveal, closeModal, copyText, esc, navigateTo, scheduleFollowUpRefresh, showModal, syncHashRoute, toast } from '../api.js';
import { bindModuleNodesDrawer, partitionNodesForModule, renderModuleNodesDrawer } from '../capabilities.js';
import { openRuntimeKernelModal } from '../kernel_modal.js';
import { bindHealthHoverPopover, renderAllSitesMonitorPage } from './health_popover.js';

let sitesNodeID = '';
let sitesMonitorMode = false;
let sitesViewTab = 'list'; // 'list' | 'caddyfile' | 'certs' | 'settings' | 'logs'
let editingSiteState = null; // null | { isNew, nodeId, tab: 'form'|'config', draft: {...}, blockText: '' }
let pendingSitePrefill = null;
let cachedCFTokenMeta = { configured: false, masked: '' };
let cachedCerts = [];

export function setSitesSelectedNode(id, prefill = null) {
  sitesMonitorMode = false;
  if (sitesNodeID !== (id || '')) {
    editingSiteState = null;
  }
  sitesNodeID = id || '';
  if (prefill) pendingSitePrefill = prefill;
}

export function setSitesMonitorMode(enabled) {
  sitesMonitorMode = !!enabled;
  if (sitesMonitorMode) {
    sitesNodeID = '';
    editingSiteState = null;
  }
}

function fmtSiteType(t) {
  if (t === 'static') return '<span class="badge accent">📂 静态网站</span>';
  if (t === 'redirect') return '<span class="badge warn">↪ 域名跳转</span>';
  return '<span class="badge ok">🔄 反向代理</span>';
}

function fmtNodeTarget(nodeView) {
  const name = nodeView.alias || nodeView.node_id;
  const ip = nodeView.public_ipv4 || nodeView.public_ipv6 || '';
  return ip ? `${name} (${ip})` : name;
}

function getSiteRuntimeStatus(nv, site) {
  if (!site || !site.enabled) {
    return {
      state: 'disabled',
      badgeCls: '',
      label: '○ 停用中',
      reason: '',
      title: '当前停用中，点击勾选即可启用',
    };
  }
  const rt = (nv && nv.runtime) || {};
  const healthMap = rt.site_health || {};
  const h = site.id ? healthMap[site.id] : null;
  if (nv && nv.online && rt.caddy_installed && rt.running === false) {
    const reason = rt.port_conflict || rt.last_err || 'Caddy 引擎当前未运行';
    return {
      state: 'error',
      badgeCls: 'danger',
      label: '⚠ 异常',
      reason,
      title: `站点异常：${reason}`,
    };
  }
  if (h && h.status === 'error') {
    const reason = h.reason || '上游目标或站点配置不可达';
    return {
      state: 'error',
      badgeCls: 'danger',
      label: '⚠ 异常',
      reason,
      title: `站点异常：${reason}（点击可立即体检）`,
    };
  }
  const lat = h && Number(h.latency_ms) > 0 ? `（上游连通 ${Number(h.latency_ms).toFixed(1)} ms）` : '';
  return {
    state: 'ok',
    badgeCls: 'ok',
    label: '● 运行中',
    reason: '',
    title: `当前运行中${lat}，点击取消勾选即可停用`,
  };
}

function countNodeAbnormalSites(nv) {
  const list = Array.isArray(nv && nv.sites) ? nv.sites : [];
  let cnt = 0;
  for (const s of list) {
    if (s.enabled && getSiteRuntimeStatus(nv, s).state === 'error') cnt++;
  }
  return cnt;
}

function getEffectiveTLSMode(s) {
  const m = (s.tls_mode || '').toLowerCase().trim();
  if (m === 'cert_ref' || m === 'cf_dns' || m === 'custom' || m === 'custom_raw' || m === 'off' || m === 'auto') return m;
  if (s.cert_id) return 'cert_ref';
  return s.auto_https === false ? 'off' : 'auto';
}

function pad2(n) {
  return String(n).padStart(2, '0');
}

function formatLogLineLocalTime(line) {
  return String(line || '').replace(/^\[(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})Z?\]/, (_, d, t) => {
    const dt = new Date(`${d}T${t}Z`);
    if (Number.isNaN(dt.getTime())) return `[${d} ${t}]`;
    return `[${dt.getFullYear()}-${pad2(dt.getMonth() + 1)}-${pad2(dt.getDate())} ${pad2(dt.getHours())}:${pad2(dt.getMinutes())}:${pad2(dt.getSeconds())}]`;
  });
}

function makeDefaultSiteDraft(prefill = null) {
  const hasCerts = cachedCerts.length > 0;
  return Object.assign({
    id: '',
    domain: '',
    type: 'proxy',
    upstream: '',
    root_dir: '/var/www/html',
    enabled: true,
    auto_https: !hasCerts,
    tls_mode: hasCerts ? 'cert_ref' : 'auto',
    cert_id: hasCerts ? cachedCerts[0].id : '',
    cert_name: hasCerts ? cachedCerts[0].name : '',
    custom_cert_pem: '',
    has_custom_cert: false,
    custom_cert_info: '',
    encode_gzip: true,
    auto_fail2ban: true,
    upstream_insecure: false,
    max_body_mb: 0,
    spa_fallback: false,
    dir_browse: false,
    basic_auth_user: '',
    basic_auth_pass: '',
    has_basic_auth: false,
    extra_directives: '',
    custom_block_mode: false,
    custom_block: '',
    rendered_block: '',
    form_meta: null,
    remark: '',
  }, prefill || {});
}

function openSiteLogsModal(nodeView, domain) {
  const targetLabel = fmtNodeTarget(nodeView);
  const tzName = Intl.DateTimeFormat().resolvedOptions().timeZone || '本地时间';
  const card = showModal(`
    <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap">
      <h3 style="margin:0">📋 网站实时访问日志${domain ? ' · ' + esc(domain) : ''}</h3>
      <div class="btn-row">
        <button class="btn sm" id="slRef">↻ 刷新</button>
        <button class="btn sm primary" id="slClose">关闭</button>
      </div>
    </div>
    <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
      <span class="badge accent mono">🖥️ 目标机器：${esc(targetLabel)}</span>
      <span class="badge">🕒 本地时间 (${esc(tzName)})</span>
      <span id="slPath" class="muted mono" style="font-size:11px"></span>
    </div>
    <pre id="slPre" class="code-box" style="margin:0;min-height:260px;max-height:62vh;overflow:auto;font-size:11.5px;white-space:pre-wrap">加载中...</pre>
  `);
  card.style.maxWidth = '880px';
  const pre = card.querySelector('#slPre');
  const pathEl = card.querySelector('#slPath');
  const load = async () => {
    pre.textContent = '加载中...';
    try {
      const r = await api(`/api/sites/nodes/${encodeURIComponent(nodeView.node_id)}/logs?domain=${encodeURIComponent(domain || '')}&tail=200`);
      pathEl.textContent = r.path ? `日志文件: ${r.path}` : '';
      const lines = Array.isArray(r.lines) ? r.lines.map(formatLogLineLocalTime) : [];
      pre.textContent = lines.length ? lines.join('\n') : '暂无访问日志（请先确保已开启站点访问日志并有访问流量）。';
      pre.scrollTop = pre.scrollHeight;
    } catch (err) {
      pre.textContent = '读取失败: ' + err.message;
    }
  };
  card.querySelector('#slClose').onclick = closeModal;
  card.querySelector('#slRef').onclick = load;
  load();
}

function openSiteDiagnoseModal(nodeView, site) {
  const targetLabel = fmtNodeTarget(nodeView);
  const card = showModal(`
    <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap">
      <h3 style="margin:0">🩺 网站健康体检 · <span class="mono">${esc(site.domain)}</span></h3>
      <div class="btn-row">
        <button class="btn sm" id="sdRef">↻ 重新检测</button>
        <button class="btn sm primary" id="sdClose">关闭</button>
      </div>
    </div>
    <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
      <span class="badge accent mono">🖥️ 目标机器：${esc(targetLabel)}</span>
      <span id="sdOverall" class="badge">检测中...</span>
    </div>
    <div id="sdBody" style="display:flex;flex-direction:column;gap:8px;min-height:160px">
      <div class="muted" style="padding:18px 0">正在远程检测 DNS 解析、上游连通性、Caddy 状态、HTTPS 证书有效期与本机实测访问...</div>
    </div>
  `);
  card.style.maxWidth = '720px';
  const body = card.querySelector('#sdBody');
  const overallEl = card.querySelector('#sdOverall');

  const statusMeta = (st) => {
    if (st === 'ok') return { cls: 'ok', icon: '✅', label: '正常' };
    if (st === 'warn') return { cls: 'warn', icon: '⚠️', label: '需注意' };
    if (st === 'err') return { cls: 'danger', icon: '❌', label: '异常' };
    return { cls: '', icon: 'ℹ️', label: '提示' };
  };

  const run = async () => {
    overallEl.className = 'badge';
    overallEl.textContent = '检测中...';
    body.innerHTML = `<div class="muted" style="padding:18px 0">正在远程检测 DNS 解析、上游连通性、Caddy 状态、HTTPS 证书有效期与本机实测访问...</div>`;
    try {
      const r = await api(`/api/sites/nodes/${encodeURIComponent(nodeView.node_id)}/diagnose?id=${encodeURIComponent(site.id)}`);
      const ov = statusMeta(r.overall);
      overallEl.className = `badge ${ov.cls}`;
      overallEl.textContent = `${ov.icon} 总体结果：${ov.label}`;
      const checks = Array.isArray(r.checks) ? r.checks : [];
      body.innerHTML = checks.length === 0 ? `<div class="muted">未返回检测项</div>` : checks.map(c => {
        const m = statusMeta(c.status);
        return `
          <div style="padding:10px 12px;border-radius:var(--ui-radius-sm);background:var(--ui-surface-2);border:1px solid var(--ui-border)">
            <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap">
              <strong>${m.icon} ${esc(c.title)}</strong>
              <span class="badge ${m.cls}">${m.label}</span>
            </div>
            <div style="font-size:12.5px;margin-top:5px;word-break:break-word">${esc(c.detail)}</div>
            ${c.hint ? `<div class="muted" style="font-size:11.5px;margin-top:4px;line-height:1.5">💡 建议：${esc(c.hint)}</div>` : ''}
          </div>
        `;
      }).join('');
    } catch (err) {
      overallEl.className = 'badge danger';
      overallEl.textContent = '❌ 检测失败';
      body.innerHTML = `<div class="callout-danger" style="font-size:12.5px">${esc(err.message)}</div>`;
    }
  };

  card.querySelector('#sdClose').onclick = closeModal;
  card.querySelector('#sdRef').onclick = run;
  run();
}

function openInstallCaddyModal(nodeView, onInstalled) {
  const st = nodeView.settings || { http_port: 80, https_port: 443, acme_email: '', auto_open_firewall: true, auto_fail2ban: true };
  const rt = nodeView.runtime || {};
  const targetLabel = fmtNodeTarget(nodeView);
  const occ = (Array.isArray(rt.port_occupancy) ? rt.port_occupancy : []).filter(o => !o.is_self);
  const occ80 = occ.find(o => o.port === 80);
  const occ443 = occ.find(o => o.port === 443);
  const defHttp = (st.http_port && st.http_port !== 80) ? st.http_port : (occ80 ? 8080 : 80);
  const defHttps = (st.https_port && st.https_port !== 443) ? st.https_port : (occ443 ? 8443 : 443);
  const conflictLines = [occ80, occ443].filter(Boolean).map(o => `端口 ${o.port} 已被 ${o.process} 占用`);
  const existingCount = Array.isArray(nodeView.sites) ? nodeView.sites.length : 0;

  const card = showModal(`
    <h3>⬇ 安装 Caddy 网站引擎（先配置基础端口）</h3>
    <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
      <span class="badge accent mono">🖥️ 目标机器：${esc(targetLabel)}</span>
      <span class="muted" style="font-size:12px">先确认端口再安装，装完后即可新建或启用网站</span>
    </div>
    ${conflictLines.length ? `
      <div class="callout-warn" style="font-size:12px">
        ⚠️ 检测到本机已有服务占用了默认端口：<strong>${esc(conflictLines.join('；'))}</strong>。<br>
        已为你避开冲突预填了其他端口（你也可以改成任意空闲端口），绝不会影响现有服务。
      </div>` : ''}
    ${existingCount > 0 ? `
      <div class="muted" style="font-size:12px;padding:8px 10px;background:var(--ui-surface-2);border-radius:var(--ui-radius-sm)">
        📌 检测到该机器之前保存过 <strong>${existingCount}</strong> 个网站配置，安装完成后它们会以「○ 停用中」状态保留在列表中，按需手动勾选即可重新启用。
      </div>` : ''}
    <div class="form-grid">
      <label class="form-row"><span>HTTP 端口（默认 80）</span>
        <input id="icHttp" type="number" min="1" max="65535" class="input mono" value="${defHttp}">
      </label>
      <label class="form-row"><span>HTTPS 端口（默认 443）</span>
        <input id="icHttps" type="number" min="1" max="65535" class="input mono" value="${defHttps}">
      </label>
    </div>
    <label class="form-row"><span>证书通知邮箱（可选，用于 Let's Encrypt 免费证书）</span>
      <input id="icEmail" class="input mono" value="${esc(st.acme_email || '')}" placeholder="例如 you@example.com（可留空）">
    </label>
    <div class="check-grid">
      <label class="check-item">
        <input type="checkbox" id="icAutoFW" ${st.auto_open_firewall !== false ? 'checked' : ''}>
        <span>🛡️ 普通模式建站时自动放行端口</span>
      </label>
      <label class="check-item">
        <input type="checkbox" id="icAutoF2B" ${st.auto_fail2ban !== false ? 'checked' : ''}>
        <span>🛡️ 自动联动防火墙日志防扫</span>
      </label>
    </div>
    <div id="icErr" style="color:var(--ui-danger);font-size:12px"></div>
    <div class="btn-row" style="justify-content:flex-end;margin-top:6px">
      <button class="btn sm" id="icCancel" type="button">取消</button>
      <button class="btn sm primary" id="icInstall" type="button">⬇ 确认并安装 Caddy</button>
    </div>
  `);
  card.style.maxWidth = '560px';
  card.querySelector('#icCancel').onclick = closeModal;
  card.querySelector('#icInstall').onclick = async () => {
    const errEl = card.querySelector('#icErr');
    errEl.textContent = '';
    const httpPort = Number(card.querySelector('#icHttp').value) || 0;
    const httpsPort = Number(card.querySelector('#icHttps').value) || 0;
    if (httpPort < 1 || httpPort > 65535 || httpsPort < 1 || httpsPort > 65535) {
      errEl.textContent = '端口必须在 1 ~ 65535 之间';
      return;
    }
    const btn = card.querySelector('#icInstall');
    btn.disabled = true; btn.textContent = '正在保存配置并安装 Caddy...';
    try {
      await api(`/api/sites/nodes/${encodeURIComponent(nodeView.node_id)}/settings`, {
        method: 'POST',
        json: {
          ...st,
          enabled: false,
          http_port: httpPort,
          https_port: httpsPort,
          acme_email: card.querySelector('#icEmail').value.trim(),
          auto_open_firewall: card.querySelector('#icAutoFW').checked,
          auto_fail2ban: card.querySelector('#icAutoF2B').checked,
          disable_http3: !!st.disable_http3,
          pass_real_ip: st.pass_real_ip !== false,
          global_directives: st.global_directives || '',
        },
      });
      const r = await api(`/api/sites/nodes/${encodeURIComponent(nodeView.node_id)}/install`, { method: 'POST' });
      closeModal();
      toast(`已在 ${nodeView.alias || nodeView.node_id} 安装 Caddy ${r.version || ''}（端口 ${httpPort}/${httpsPort}）！`, 'ok');
      if (onInstalled) {
        await onInstalled();
        scheduleFollowUpRefresh('sites-install', onInstalled, [2000, 5500]);
      }
    } catch (err) {
      btn.disabled = false; btn.textContent = '⬇ 确认并安装 Caddy';
      errEl.textContent = '✕ ' + err.message;
    }
  };
}

function openSiteSettingsModal(nodeView, onSaved) {
  const st = nodeView.settings || { enabled: true, http_port: 80, https_port: 443, acme_email: '', auto_open_firewall: true, auto_fail2ban: true, disable_http3: false, pass_real_ip: true, global_directives: '' };
  const targetLabel = fmtNodeTarget(nodeView);
  const card = showModal(`
    <h3>⚙️ 站点引擎设置</h3>
    <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
      <span class="badge accent mono">🖥️ 目标机器：${esc(targetLabel)}</span>
      <span class="muted" style="font-size:12px">以下设置仅作用于这台机器的 Caddy 网站引擎</span>
    </div>
    <div class="form-grid">
      <label class="form-row"><span>HTTP 端口（默认 80）</span>
        <input id="ssHttp" type="number" min="1" max="65535" class="input mono" value="${st.http_port || 80}">
      </label>
      <label class="form-row"><span>HTTPS 端口（默认 443）</span>
        <input id="ssHttps" type="number" min="1" max="65535" class="input mono" value="${st.https_port || 443}">
      </label>
    </div>
    <label class="form-row"><span>证书通知邮箱（可选，用于 Let's Encrypt 免费证书）</span>
      <input id="ssEmail" class="input mono" value="${esc(st.acme_email || '')}" placeholder="例如 you@example.com（可留空）">
    </label>
    <div class="check-grid">
      <label class="check-item">
        <input type="checkbox" id="ssAutoFW" ${st.auto_open_firewall !== false ? 'checked' : ''}>
        <span>🛡️ 普通模式建站时自动放行端口</span>
      </label>
      <label class="check-item">
        <input type="checkbox" id="ssAutoF2B" ${st.auto_fail2ban !== false ? 'checked' : ''}>
        <span>🛡️ 自动联动防火墙日志防扫</span>
      </label>
    </div>
    <div class="btn-row" style="justify-content:flex-end;margin-top:6px">
      <button class="btn sm" id="ssCancel" type="button">取消</button>
      <button class="btn sm primary" id="ssSave" type="button">💾 保存并同步到 ${esc(nodeView.alias || nodeView.node_id)}</button>
    </div>
  `);
  card.querySelector('#ssCancel').onclick = closeModal;
  card.querySelector('#ssSave').onclick = async () => {
    const btn = card.querySelector('#ssSave');
    btn.disabled = true; btn.textContent = '同步中...';
    try {
      const payload = {
        ...st,
        enabled: true,
        http_port: Number(card.querySelector('#ssHttp').value) || 80,
        https_port: Number(card.querySelector('#ssHttps').value) || 443,
        acme_email: card.querySelector('#ssEmail').value.trim(),
        auto_open_firewall: card.querySelector('#ssAutoFW').checked,
        auto_fail2ban: card.querySelector('#ssAutoF2B').checked,
      };
      const res = await api(`/api/sites/nodes/${encodeURIComponent(nodeView.node_id)}/settings`, { method: 'POST', json: payload });
      closeModal();
      if (res.warn) toast('已保存（节点提示: ' + res.warn + '）', 'info');
      else toast('站点设置已生效并同步', 'ok');
      if (onSaved) onSaved();
    } catch (err) {
      btn.disabled = false; btn.textContent = `💾 保存并同步到 ${nodeView.alias || nodeView.node_id}`;
      toast(err.message, 'err');
    }
  };
}

function openCreateCertModal(onCreated) {
  let src = 'cf_dns';
  const card = showModal(`
    <h3>🔐 申请 / 导入证书（存入证书库，建站下拉复用）</h3>
    <div class="btn-row" id="ccSrcBtns" style="flex-wrap:wrap">
      <button type="button" class="btn sm primary" data-csrc="cf_dns">☁️ Cloudflare Token 自动申请（推荐·支持泛域名）</button>
      <button type="button" class="btn sm" data-csrc="manual">📜 手动导入已有证书 (PEM / CF 15年源站证书)</button>
    </div>

    <div class="form-grid">
      <label class="form-row"><span>证书备注名（方便建站时下拉辨认）</span>
        <input id="ccName" class="input" placeholder="例如：主域泛域名证书">
      </label>
      <label class="form-row" id="ccDomRow"><span>覆盖域名（逗号隔开，强烈推荐泛域名）</span>
        <input id="ccDomains" class="input mono" placeholder="*.example.com, example.com">
      </label>
    </div>

    <div id="ccCFHint" style="display:flex;flex-direction:column;gap:8px;padding:10px 12px;background:var(--ui-surface-2);border:1px solid var(--ui-border);border-radius:var(--ui-radius-sm)">
      <div class="badge ${cachedCFTokenMeta.configured ? 'ok' : 'warn'}" style="align-self:flex-start">
        ${cachedCFTokenMeta.configured ? `✓ 已使用全局 Cloudflare Token (${esc(cachedCFTokenMeta.masked)})` : '⚠️ 请先在「证书管理」页面上方填入并保存 Cloudflare API Token'}
      </div>
      <div class="muted" style="font-size:12px;line-height:1.5">
        填写 <code>*.你的域名, 你的域名</code> 一次即可覆盖全部子域名；全程走 Cloudflare DNS-01 主动验证，<strong>无需开放 80/443 端口</strong>，到期前 30 天后台自动续期并热更新所有使用该证书的网站。
      </div>
      <label class="form-row"><span>证书通知邮箱（可选）</span>
        <input id="ccEmail" class="input mono" placeholder="可留空">
      </label>
    </div>

    <div id="ccManualBox" style="display:none;flex-direction:column;gap:8px">
      <label class="form-row"><span>证书公钥 PEM（以 <code>-----BEGIN CERTIFICATE-----</code> 开头）</span>
        <textarea id="ccCertPEM" class="input mono" rows="4" spellcheck="false" style="font-size:11px" placeholder="-----BEGIN CERTIFICATE-----&#10;...&#10;-----END CERTIFICATE-----"></textarea>
      </label>
      <label class="form-row"><span>证书私钥 KEY（以 <code>-----BEGIN PRIVATE KEY-----</code> 开头）</span>
        <textarea id="ccKeyPEM" class="input mono" rows="4" spellcheck="false" style="font-size:11px" placeholder="-----BEGIN PRIVATE KEY-----&#10;...&#10;-----END PRIVATE KEY-----"></textarea>
      </label>
    </div>

    <div id="ccOut" style="display:none;padding:8px 10px;border-radius:var(--ui-radius-sm);font-size:12px;white-space:pre-wrap"></div>

    <div class="btn-row" style="justify-content:flex-end;margin-top:4px">
      <button class="btn sm" id="ccCancel" type="button">取消</button>
      <button class="btn sm primary" id="ccSubmit" type="button">☁️ 立即申请并存入证书库</button>
    </div>
  `);
  card.style.maxWidth = '680px';
  const outBox = card.querySelector('#ccOut');
  const showOut = (ok, msg) => {
    outBox.style.display = 'block';
    outBox.style.background = ok ? 'rgba(34,197,94,0.12)' : 'rgba(239,68,68,0.12)';
    outBox.style.border = ok ? '1px solid rgba(34,197,94,0.35)' : '1px solid rgba(239,68,68,0.4)';
    outBox.style.color = ok ? 'var(--ui-ok)' : 'var(--ui-danger)';
    outBox.textContent = msg;
  };

  card.querySelectorAll('[data-csrc]').forEach(btn => {
    btn.onclick = () => {
      src = btn.dataset.csrc;
      card.querySelectorAll('[data-csrc]').forEach(b => b.classList.toggle('primary', b.dataset.csrc === src));
      card.querySelector('#ccCFHint').style.display = src === 'cf_dns' ? 'flex' : 'none';
      card.querySelector('#ccManualBox').style.display = src === 'manual' ? 'flex' : 'none';
      card.querySelector('#ccSubmit').textContent = src === 'cf_dns' ? '☁️ 立即申请并存入证书库' : '💾 校验并导入证书库';
    };
  });

  card.querySelector('#ccCancel').onclick = closeModal;
  card.querySelector('#ccSubmit').onclick = async () => {
    const name = card.querySelector('#ccName').value.trim();
    const domains = card.querySelector('#ccDomains').value.trim();
    const btn = card.querySelector('#ccSubmit');
    if (src === 'cf_dns' && !domains) {
      showOut(false, '请填写需要申请证书的域名（如 *.example.com, example.com）');
      return;
    }
    btn.disabled = true;
    showOut(true, src === 'cf_dns' ? '正在通过 Cloudflare DNS-01 向 Let\'s Encrypt 申请证书（约 10~30 秒，请勿关闭窗口）...' : '正在校验公私钥并导入...');
    try {
      const r = await api('/api/sites/certs', {
        method: 'POST',
        json: {
          name,
          domains,
          source: src,
          email: card.querySelector('#ccEmail').value.trim(),
          cert_pem: src === 'manual' ? card.querySelector('#ccCertPEM').value.trim() : '',
          key_pem: src === 'manual' ? card.querySelector('#ccKeyPEM').value.trim() : '',
        },
      });
      toast(`✓ 证书「${r.cert?.name || domains}」已存入证书库！`, 'ok');
      closeModal();
      if (onCreated) onCreated(r.cert);
    } catch (err) {
      btn.disabled = false;
      showOut(false, '✕ ' + err.message);
    }
  };
}

export async function renderSitesView(container) {
  if (sitesMonitorMode) {
    syncHashRoute('sites/monitor');
    await renderAllSitesMonitorPage(container, {
      onBack: () => {
        sitesMonitorMode = false;
        navigateTo('sites');
      },
    });
    return;
  }
  const ov = await api('/api/sites/overview');
  const nodes = Array.isArray(ov.nodes) ? ov.nodes : [];
  cachedCFTokenMeta = {
    configured: !!ov.cf_token_configured,
    masked: ov.cf_token_masked || '',
  };
  cachedCerts = Array.isArray(ov.certs) ? ov.certs : [];

  if (sitesNodeID) {
    const nv = nodes.find(n => n.node_id === sitesNodeID);
    if (nv) {
      syncHashRoute(`sites/${encodeURIComponent(sitesNodeID)}`);
      if (pendingSitePrefill) {
        const pre = pendingSitePrefill;
        pendingSitePrefill = null;
        if (nv.runtime?.caddy_installed) {
          const draft = makeDefaultSiteDraft({
            type: 'proxy',
            upstream: pre.prefillUpstream || '',
            remark: pre.prefillRemark || '',
          });
          editingSiteState = { isNew: true, nodeId: nv.node_id, tab: 'form', draft, blockText: '', caps: {} };
        } else {
          toast(`请先在 ${nv.alias || nv.node_id} 点击「⬇ 安装 Caddy」，安装后再绑定域名`, 'info');
        }
      }
      if (editingSiteState && editingSiteState.nodeId === nv.node_id) {
        renderSingleSiteEditorPage(container, nv, () => renderSitesView(container));
        return;
      }
      editingSiteState = null;
      renderSitesNodeDetail(container, nv);
      return;
    }
    sitesNodeID = '';
    editingSiteState = null;
  }

  syncHashRoute('sites');
  renderSitesNodeList(container, nodes);
}

function caddyInstalledLabel(rt) {
  return rt.caddy_installed
    ? `<span class="badge">Caddy 已装（未运行）</span>`
    : `<span class="badge">Caddy 未安装（0 占用）</span>`;
}

function renderSitesNodeList(container, rawNodes) {
  const sitesPart = partitionNodesForModule(rawNodes, 'sites');
  const nodes = sitesPart.active;
  const installedNodes = nodes.filter(n => n.runtime?.caddy_installed).length;
  const runningNodes = nodes.filter(n => n.runtime?.running).length;
  const totalSites = nodes.reduce((s, n) => s + (Array.isArray(n.sites) ? n.sites.length : 0), 0);
  const activeSites = nodes.reduce((s, n) => s + (Array.isArray(n.sites) ? n.sites.filter(x => x.enabled).length : 0), 0);
  const abnormalSites = nodes.reduce((s, n) => s + countNodeAbnormalSites(n), 0);

  container.innerHTML = `
    <div class="page-head">
      <div>
        <div class="page-title">🌐 多机网站托管</div>
        <div class="page-desc">点击具体机器进入管理该机站点、全局/单站独立 Caddyfile 配置以及全集群共享的 Cloudflare 泛域名证书库</div>
      </div>
      <div class="btn-row">
        <span class="badge ${cachedCerts.length ? 'ok' : ''}">🔐 证书库 ${cachedCerts.length} 张</span>
        <button class="btn sm" id="btnOpenCaddyMgr" title="检查 caddyserver/caddy 最新稳定版、SHA256 校验缓存并滚动热更新全部节点">⚡ Caddy 内核</button>
        <button class="btn sm" id="btnSitesListRef">↻ 刷新</button>
      </div>
    </div>

    <div class="grid-stats">
      <div class="stat-card"><div class="stat-label">可建站机器</div><div class="stat-val">${nodes.length}</div></div>
      <div class="stat-card"><div class="stat-label">已安装 Caddy 节点</div><div class="stat-val" style="color:var(--ui-accent)">${installedNodes}</div></div>
      <div class="stat-card"><div class="stat-label">运行中引擎</div><div class="stat-val" style="color:var(--ui-ok)">${runningNodes}</div></div>
      <div class="stat-card stat-health-entry" id="sitesAllHealthCard" role="button" tabindex="0" title="悬停预览全网站点绿/红点状态，点击查看完整可用性监控">
        <div class="stat-health-head">
          <div class="stat-label">全网托管站点</div>
          <div class="stat-health-actions">
            <button type="button" class="stat-peek-btn" data-hp-peek title="预览全网站点状态">👁</button>
            <span class="stat-entry-pill">监控详情 ↗</span>
          </div>
        </div>
        <div class="stat-val">${activeSites} <span class="muted" style="font-size:12px">/ 共 ${totalSites}</span></div>
        <div class="stat-health-foot mono" id="sitesAllHealthSummary">
          ${abnormalSites > 0
            ? `<span class="hp-cnt-err">● ${abnormalSites} 异常</span> <span class="muted">· 检测中…</span>`
            : `<span class="muted">⏳ 正在获取可用性状态…</span>`}
        </div>
      </div>
    </div>

    ${nodes.length === 0 ? `<div class="card muted">暂无服务器节点，请先在「📊 节点」中添加机器。</div>` : `
      <div class="grid-cards">
        ${nodes.map(n => {
          const rt = n.runtime || {};
          const st = n.settings || {};
          const list = Array.isArray(n.sites) ? n.sites : [];
          const actCnt = list.filter(x => x.enabled).length;
          const errCnt = countNodeAbnormalSites(n);
          const stCls = n.online ? 'ok' : 'danger';
          const stTxt = n.online ? '在线' : '离线';
          const occ = Array.isArray(rt.port_occupancy) ? rt.port_occupancy.filter(o => !o.is_self && (o.port === (st.http_port || 80) || o.port === (st.https_port || 443))) : [];
          const caddyBadge = rt.running
            ? `<span class="badge ok">Caddy 运行中</span>`
            : (rt.port_conflict ? `<span class="badge danger">端口冲突</span>` : caddyInstalledLabel(rt));
          const sampleDomains = list.slice(0, 2).map(x => x.domain).filter(Boolean).join(', ');
          return `
            <a class="card clickable-card card-link" data-nav href="/sites/${encodeURIComponent(n.node_id)}">
              <div class="card-head">
                <div>
                  <div class="card-title">🖥️ ${esc(n.alias || n.node_id)}</div>
                  <div class="muted mono" style="font-size:11px">${esc(n.public_ipv4 || n.public_ipv6 || n.node_id)}</div>
                </div>
                <div class="btn-row"><span class="badge ${stCls}">${stTxt}</span></div>
              </div>
              <div style="display:flex;flex-wrap:wrap;gap:6px;margin-bottom:8px">
                ${caddyBadge}
                <span class="badge ${actCnt > 0 ? 'accent' : ''} mono">${list.length} 个站点${actCnt > 0 ? ` (${actCnt} 启用)` : ''}</span>
                ${errCnt > 0 ? `<span class="badge danger">⚠ ${errCnt} 异常</span>` : ''}
                ${occ.length ? `<span class="badge warn">${esc(occ[0].port)} 端口被 ${esc(occ[0].process)} 占用</span>` : ''}
                ${n.strict_whitelist ? `<span class="badge warn">严格白名单</span>` : ''}
              </div>
              <div class="muted mono" style="font-size:11px;min-height:16px;margin-bottom:8px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">
                ${sampleDomains ? esc(sampleDomains) + (list.length > 2 ? ` 等 ${list.length} 个` : '') : '尚未在该机器配置网站'}
              </div>
              <div style="display:flex;justify-content:space-between;align-items:center;font-size:12px">
                <span class="muted">进入管理该机器网站与证书</span>
                <span style="color:var(--ui-accent);font-weight:600">进入管理 ›</span>
              </div>
            </a>
          `;
        }).join('')}
      </div>
    `}
    ${renderModuleNodesDrawer(sitesPart, 'sites', '网站托管')}
  `;
  bindModuleNodesDrawer(container, 'sites', () => renderSitesView(container));
  container.querySelector('#btnSitesListRef').onclick = () => renderSitesView(container);
  const caddyMgrBtn = container.querySelector('#btnOpenCaddyMgr');
  if (caddyMgrBtn) {
    caddyMgrBtn.onclick = () => openRuntimeKernelModal({
      title: '⚡ Caddy 内核版本管理与热更新',
      componentLabel: 'Caddy',
      repoName: 'caddyserver/caddy',
      versionEndpoint: '/api/sites/caddy/version',
      upgradeEndpoint: '/api/sites/caddy/upgrade',
      defaultFallback: '2.11.9',
      onDone: () => renderSitesView(container),
    });
  }

  // Wire hover/touch-hold green/red dot popover + click-through to all-sites availability monitor
  const healthCard = container.querySelector('#sitesAllHealthCard');
  const sumEl = container.querySelector('#sitesAllHealthSummary');
  if (healthCard) {
    let healthState = { items: [], summary: {}, refreshing: false };
    // Pre-populate rows from overview immediately so hover works before /api/sites/health responds
    healthState.items = rawNodes.flatMap(n => (Array.isArray(n.sites) ? n.sites : []).map(st => {
      const rtSt = getSiteRuntimeStatus(n, st);
      return {
        site_id: st.id,
        node_id: n.node_id,
        node_alias: n.alias || n.node_id,
        domain: st.domain,
        enabled: !!st.enabled,
        status: !st.enabled ? 'disabled' : (rtSt.state === 'error' ? 'error' : 'pending'),
        latency_ms: 0,
        status_code: 0,
        error_msg: rtSt.reason || '',
      };
    }));

    const paintSummary = () => {
      if (!sumEl || !document.body.contains(sumEl)) return;
      const s = healthState.summary || {};
      const okCnt = Number(s.ok || 0);
      const errCnt = Number(s.error || 0);
      const pendCnt = Number(s.pending || 0);
      if (healthState.items.length === 0) {
        sumEl.innerHTML = `<span class="muted">暂无托管站点</span>`;
      } else if (pendCnt > 0 && okCnt === 0 && errCnt === 0) {
        sumEl.innerHTML = `<span class="muted">⏳ 正在检测 ${pendCnt} 个站点…</span>`;
      } else {
        sumEl.innerHTML = `<span class="hp-cnt-ok">● ${okCnt} 正常</span>${errCnt > 0 ? ` <span class="hp-cnt-err">● ${errCnt} 异常</span>` : ''}${pendCnt > 0 ? ` <span class="muted">· ${pendCnt} 检测中</span>` : ''}`;
      }
    };

    const popCtrl = bindHealthHoverPopover(healthCard, {
      title: '全网托管站点可用性',
      getItems: () => healthState.items,
      getSummary: () => healthState.summary,
      getRefreshing: () => healthState.refreshing,
      renderRow: (it) => ({
        name: it.domain || '(未命名)',
        sub: it.node_alias || it.node_id,
        meta: it.status === 'disabled'
          ? '停用'
          : it.status === 'pending'
            ? '检测中'
            : it.status === 'error'
              ? (it.status_code >= 500 ? `HTTP ${it.status_code}` : '异常')
              : (it.latency_ms > 0 ? `${it.latency_ms}ms` : '正常'),
        href: `/sites/${encodeURIComponent(it.node_id)}`,
        tip: it.status === 'error' ? (it.error_msg || '站点不可达') : `${it.domain} (${it.node_alias || it.node_id})${it.ssl_days_left >= 0 ? ` · SSL 剩 ${it.ssl_days_left} 天` : ''}`,
      }),
      onRecheckAll: async () => {
        healthState.refreshing = true;
        const res = await api('/api/sites/health/check', { method: 'POST', json: {}, timeoutMs: 60000 });
        healthState = { items: res.items || [], summary: res.summary || {}, refreshing: false };
        paintSummary();
      },
      onOpenFull: () => navigateTo('sites/monitor'),
    });

    const loadHealth = async (retryIfWarming = true) => {
      try {
        const res = await api('/api/sites/health', { skipNavAbort: true });
        healthState = { items: res.items || [], summary: res.summary || {}, refreshing: !!res.refreshing };
        paintSummary();
        popCtrl.refreshIfOpen();
        if (retryIfWarming && (res.refreshing || (res.summary && res.summary.pending > 0))) {
          setTimeout(() => { if (document.body.contains(healthCard)) loadHealth(false); }, 3500);
        }
      } catch {}
    };
    loadHealth(true);
  }
}

function renderSitesNodeDetail(container, nv) {
  const st = nv.settings || {};
  const rt = nv.runtime || {};
  const sitesList = Array.isArray(nv.sites) ? nv.sites : [];
  const activeSites = sitesList.filter(s => s.enabled);
  const abnormalCount = countNodeAbnormalSites(nv);
  const hasActiveWork = activeSites.length > 0 || (st.custom_caddyfile_mode && (st.custom_caddyfile || '').trim() !== '');
  const caddyInstalled = !!rt.caddy_installed;
  const targetLabel = fmtNodeTarget(nv);

  const httpPort = st.http_port || 80;
  const httpsPort = st.https_port || 443;
  const externalOcc = (Array.isArray(rt.port_occupancy) ? rt.port_occupancy : [])
    .filter(o => !o.is_self && (o.port === httpPort || o.port === httpsPort));

  const strictExempt = Array.isArray(nv.strict_exempt_ports) ? nv.strict_exempt_ports : [];
  const isStrictPortOpen = (port) => strictExempt.some(r => r.port <= port && (r.port_end >= port || (!r.port_end && r.port === port)));
  const missingStrictPorts = [];
  if (nv.strict_whitelist && hasActiveWork) {
    if (!isStrictPortOpen(httpPort)) missingStrictPorts.push(httpPort);
    const needHTTPS = st.custom_caddyfile_mode || activeSites.some(s => getEffectiveTLSMode(s) !== 'off');
    if (needHTTPS && httpsPort !== httpPort && !isStrictPortOpen(httpsPort)) missingStrictPorts.push(httpsPort);
  }

  const caddyBadge = rt.running
    ? `<span class="badge ok">● Caddy 运行中 ${esc(rt.caddy_version || '')} (:${rt.http_port || httpPort}/:${rt.https_port || httpsPort})</span>`
    : (rt.port_conflict
      ? `<span class="badge danger">⚠ 端口冲突暂停</span>`
      : (caddyInstalled
        ? `<span class="badge">○ Caddy 已安装 ${esc(rt.caddy_version || '')}（未建站 · 0 内存运行）</span>`
        : `<span class="badge">○ Caddy 未安装（零内存/硬盘占用）</span>`));

  let fwBadge = '';
  if (nv.strict_whitelist) {
    fwBadge = missingStrictPorts.length > 0
      ? `<span class="badge warn">🛡️ 严格白名单：${missingStrictPorts.join('/')} 尚未手动放行</span>`
      : `<span class="badge accent">🛡️ 严格白名单模式（端口由你亲手管理）</span>`;
  } else if (nv.firewall_takeover) {
    fwBadge = hasActiveWork && st.auto_open_firewall !== false
      ? `<span class="badge ok">🛡️ 普通防火墙：${httpPort}/${httpsPort} 已随网站放行</span>`
      : `<span class="badge">🛡️ 防火墙：未建站，未开放 ${httpPort}/${httpsPort}</span>`;
  }

  const occDesc = externalOcc.map(o => `端口 ${o.port} 被 ${o.process}${o.pid ? ` (PID ${o.pid})` : ''} 占用`).join('；');

  container.innerHTML = `
    <div class="breadcrumb-bar" style="margin-bottom:10px">
      <div class="crumb-left">
        <a class="btn sm" data-nav href="/sites">← 返回机器列表</a>
        <div class="crumb-trail">
          <a class="crumb-link" data-nav href="/sites">网站托管</a>
          <span class="muted">/</span>
          <span>🖥️ ${esc(targetLabel)}</span>
        </div>
      </div>
      <div class="btn-row" style="flex-wrap:wrap">
        <a class="btn sm" data-nav href="/docker/${encodeURIComponent(nv.node_id)}">🐳 该机容器</a>
        <a class="btn sm" data-nav href="/firewall/${encodeURIComponent(nv.node_id)}/ports">🛡️ 该机防火墙</a>
        ${caddyInstalled ? `<button class="btn sm primary" id="btnNewSite">＋ 新建网站</button>` : ''}
        ${nv.online && !caddyInstalled ? `<button class="btn sm primary" id="btnInstallCaddy">⬇ 安装 Caddy</button>` : ''}
        ${nv.online && caddyInstalled ? `<button class="btn sm" id="btnUpgradeCaddy" title="从中枢 / 官方 checksums.txt 校验热更新 Caddy（自动备份 .bak 并通过 caddy validate，失败自动回滚）">⬆️ 热更 Caddy</button>` : ''}
        ${nv.online && caddyInstalled ? `<button class="btn sm" id="btnRollbackCaddy" title="恢复上次备份的 caddy.bak 并重启">↩️ 回滚</button>` : ''}
        ${nv.online && caddyInstalled ? `<button class="btn sm danger" id="btnUninstallCaddy" title="停止 Caddy 并删除程序文件释放硬盘空间">🗑 卸载 Caddy</button>` : ''}
        <button class="btn sm" id="btnSiteRefresh">↻ 刷新</button>
      </div>
    </div>

    <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:10px">
      ${caddyBadge}
      ${fwBadge}
      ${st.custom_caddyfile_mode ? `<span class="badge warn">📝 存在待同步的旧版总配置</span>` : ''}
      ${nv.public_ipv4 ? `<span class="badge mono" style="cursor:pointer" id="btnCopyNodeIP" title="点击复制此机器公网 IP">📌 此机器 IP: ${esc(nv.public_ipv4)} 📋</span>` : ''}
    </div>

    ${missingStrictPorts.length > 0 ? `
      <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;padding:10px 12px;margin-bottom:10px;border-radius:var(--ui-radius-sm);background:rgba(245,158,11,0.12);border:1px solid rgba(245,158,11,0.4);color:var(--ui-warn);font-size:12.5px">
        <span><strong>⚠️ 严格白名单模式提示：</strong>端口 <code class="mono">${missingStrictPorts.join(' / ')}</code> 尚未对外放行。如只需白名单 IP 访问，去「🔐 证书管理」申请 Cloudflare 泛域名证书即可免开 80 端口拿 HTTPS。</span>
        <button class="btn sm primary" id="btnGoManualStrictFW">🛡️ 去防火墙手动放行</button>
      </div>` : ''}

    ${(rt.port_conflict || externalOcc.length > 0) ? `
      <div style="padding:10px 12px;margin-bottom:10px;border-radius:var(--ui-radius-sm);background:rgba(245,158,11,0.12);border:1px solid rgba(245,158,11,0.45);color:var(--ui-warn);font-size:12.5px">
        <strong>⚠️ 探测到端口占用（绝不强杀原服务）：</strong>
        <span>${esc(rt.port_conflict || occDesc)}</span>
        <div class="muted" style="font-size:11.5px;margin-top:3px">💡 安装或在「⚙️ 引擎设置」中将 HTTP / HTTPS 改为其他空闲端口即可避开冲突。</div>
      </div>` : ''}

    ${!rt.port_conflict && rt.last_err ? `
      <div style="padding:10px 12px;margin-bottom:10px;border-radius:var(--ui-radius-sm);background:rgba(239,68,68,0.12);border:1px solid rgba(239,68,68,0.4);color:var(--ui-danger);font-size:12.5px">
        <strong>⚠ 引擎提示：</strong>${esc(rt.last_err)}
      </div>` : ''}

    <div class="sub-tabs" style="margin-bottom:10px">
      <button class="tab-btn ${sitesViewTab === 'list' ? 'active' : ''}" data-sv-tab="list">📋 站点列表 (${sitesList.length})${abnormalCount > 0 ? ` · <span style="color:var(--ui-danger)">⚠ ${abnormalCount} 异常</span>` : ''}</button>
      <button class="tab-btn ${sitesViewTab === 'caddyfile' ? 'active' : ''}" data-sv-tab="caddyfile">📝 全局总配置 (Caddyfile)${st.custom_caddyfile_mode ? ' · 待同步' : ''}</button>
      <button class="tab-btn ${sitesViewTab === 'certs' ? 'active' : ''}" data-sv-tab="certs">🔐 证书管理 (CF / 泛域名 · ${cachedCerts.length})</button>
      ${caddyInstalled ? `<button class="tab-btn ${sitesViewTab === 'settings' ? 'active' : ''}" data-sv-tab="settings">⚙️ 引擎设置</button>` : ''}
      ${caddyInstalled ? `<button class="tab-btn ${sitesViewTab === 'logs' ? 'active' : ''}" data-sv-tab="logs">📋 访问日志</button>` : ''}
    </div>

    <div id="svBody"></div>
  `;

  if (!caddyInstalled && (sitesViewTab === 'settings' || sitesViewTab === 'logs')) {
    sitesViewTab = 'list';
  }
  container.querySelector('#btnSiteRefresh').onclick = () => renderSitesView(container);
  const openNewSite = () => {
    editingSiteState = { isNew: true, nodeId: nv.node_id, tab: 'form', draft: makeDefaultSiteDraft(), blockText: '', caps: {} };
    renderSingleSiteEditorPage(container, nv, () => renderSitesView(container));
  };
  const newBtn = container.querySelector('#btnNewSite');
  if (newBtn) newBtn.onclick = openNewSite;
  const cpBtn = container.querySelector('#btnCopyNodeIP');
  if (cpBtn) cpBtn.onclick = () => copyText(nv.public_ipv4);
  const goFWBtn = container.querySelector('#btnGoManualStrictFW');
  if (goFWBtn) goFWBtn.onclick = () => navigateTo(`/firewall/${encodeURIComponent(nv.node_id)}/ports`);

  const doInstallCaddy = () => openInstallCaddyModal(nv, () => renderSitesView(container));
  const instBtn = container.querySelector('#btnInstallCaddy');
  if (instBtn) instBtn.onclick = doInstallCaddy;

  const upCaddyBtn = container.querySelector('#btnUpgradeCaddy');
  if (upCaddyBtn) {
    upCaddyBtn.onclick = async () => {
      const orig = upCaddyBtn.textContent;
      upCaddyBtn.disabled = true; upCaddyBtn.textContent = '⏳ 热更自检中...';
      try {
        const res = await api(`/api/sites/nodes/${encodeURIComponent(nv.node_id)}/upgrade`, { method: 'POST', timeoutMs: 180000 });
        toast(`Caddy 已热更至 ${res?.version || '最新版本'} 并通过配置校验`, 'ok');
        await renderSitesView(container);
        scheduleFollowUpRefresh('sites-upgrade', () => renderSitesView(container), [2000, 5000]);
      } catch (err) {
        upCaddyBtn.disabled = false; upCaddyBtn.textContent = orig;
        toast(err.message, 'err');
      }
    };
  }
  const rbCaddyBtn = container.querySelector('#btnRollbackCaddy');
  if (rbCaddyBtn) {
    rbCaddyBtn.onclick = async () => {
      if (!confirm('确定将该节点的 Caddy 回滚到上次备份的 caddy.bak 版本吗？')) return;
      const orig = rbCaddyBtn.textContent;
      rbCaddyBtn.disabled = true; rbCaddyBtn.textContent = '⏳ 回滚中...';
      try {
        const res = await api(`/api/sites/nodes/${encodeURIComponent(nv.node_id)}/rollback`, { method: 'POST' });
        toast(`已回滚至 Caddy ${res?.version || ''}`, 'ok');
        await renderSitesView(container);
      } catch (err) {
        rbCaddyBtn.disabled = false; rbCaddyBtn.textContent = orig;
        toast(err.message, 'err');
      }
    };
  }

  const uninstBtn = container.querySelector('#btnUninstallCaddy');
  if (uninstBtn) {
    uninstBtn.onclick = async () => {
      const msg = `确定卸载机器「${nv.alias || nv.node_id}」上的 Caddy 程序吗？\n\n• 仅停止 Caddy 并删除本机程序文件（释放约 39MB）\n• 你的所有网站配置与证书都会完整保留在中枢数据库\n• 之后重新安装 Caddy 时，这些网站会以「○ 停用中」状态保留在列表中，按需手动勾选即可重新启用`;
      if (!confirm(msg)) return;
      uninstBtn.disabled = true; uninstBtn.textContent = '卸载中...';
      try {
        await api(`/api/sites/nodes/${encodeURIComponent(nv.node_id)}/uninstall`, { method: 'POST' });
        toast('Caddy 已彻底停止并卸载清理', 'ok');
        await renderSitesView(container);
        scheduleFollowUpRefresh('sites-uninstall', () => renderSitesView(container), [2000, 5000]);
      } catch (err) {
        uninstBtn.disabled = false; uninstBtn.textContent = '🗑 卸载 Caddy';
        toast(err.message, 'err');
      }
    };
  }

  const svBody = container.querySelector('#svBody');
  const paintTab = () => {
    container.querySelectorAll('[data-sv-tab]').forEach(b => b.classList.toggle('active', b.dataset.svTab === sitesViewTab));
    if (sitesViewTab === 'certs') {
      paintCertsPane(svBody, () => renderSitesView(container));
    } else if (!caddyInstalled) {
      svBody.innerHTML = `
        <div class="compact-panel" style="padding:26px 20px;text-align:center;display:flex;flex-direction:column;align-items:center;gap:10px">
          <div style="font-size:15px;font-weight:600">机器 <strong>${esc(targetLabel)}</strong> 尚未安装 Caddy 网站引擎</div>
          <div class="muted" style="font-size:12.5px;max-width:560px;line-height:1.6">
            未安装时不占任何 CPU / 内存 / 硬盘空间；点击下方按需安装后即可在此机器建站和编辑 Caddyfile（证书管理页可提前配置 Cloudflare Token 和泛域名证书）。
          </div>
          <button class="btn primary" id="btnInstallCaddyHero" ${!nv.online ? 'disabled' : ''}>⬇ 在 ${esc(nv.alias || nv.node_id)} 安装 Caddy (v2.11.9)</button>
        </div>
      `;
      const hero = svBody.querySelector('#btnInstallCaddyHero');
      if (hero) hero.onclick = doInstallCaddy;
    } else if (sitesViewTab === 'caddyfile') {
      paintGlobalCaddyfilePane(svBody, nv, () => renderSitesView(container));
    } else if (sitesViewTab === 'settings') {
      paintSiteSettingsPane(svBody, nv, () => renderSitesView(container));
    } else if (sitesViewTab === 'logs') {
      paintSiteLogsPane(svBody, nv);
    } else {
      paintSitesListPane(svBody, nv, container, openNewSite, () => renderSitesView(container));
    }
  };
  container.querySelectorAll('[data-sv-tab]').forEach(b => {
    b.onclick = () => { sitesViewTab = b.dataset.svTab; paintTab(); };
  });
  paintTab();
}

function paintSitesListPane(host, nv, rootContainer, openNewSite, onReload) {
  const list = Array.isArray(nv.sites) ? nv.sites : [];
  const st = nv.settings || {};
  if (list.length === 0) {
    host.innerHTML = `
      <div class="compact-panel" style="padding:28px;text-align:center;display:flex;flex-direction:column;align-items:center;gap:10px">
        <div class="muted">机器 <strong>${esc(nv.alias || nv.node_id)}</strong> 还没有创建网站（建议先去右边「🔐 证书管理」填好 Cloudflare Token 申请一张泛域名证书，建站直接下拉选用）。</div>
        <div class="btn-row">
          <button class="btn primary" id="btnEmptyNewSite">＋ 在此机器新建第一个网站</button>
          <button class="btn" id="btnEmptyGoCerts">🔐 去申请泛域名证书</button>
        </div>
      </div>
    `;
    host.querySelector('#btnEmptyNewSite').onclick = openNewSite;
    host.querySelector('#btnEmptyGoCerts').onclick = () => { sitesViewTab = 'certs'; renderSitesNodeDetail(rootContainer, nv); };
    return;
  }

  host.innerHTML = `
    ${st.custom_caddyfile_mode ? `
      <div class="callout-warn" style="margin-bottom:10px;font-size:12px">
        📝 检测到旧版独立总配置：请前往上方「📝 全局总配置」点击「🚀 保存并生效」，即可自动拆解并同步到站点列表与引擎设置。
      </div>` : ''}
    <div class="compact-panel">
      <div class="table-wrap"><table class="table">
        <thead><tr><th>域名</th><th>类型</th><th>转发目标 / 目录</th><th>HTTPS 证书 & 策略</th><th>状态</th><th>操作</th></tr></thead>
        <tbody>${list.map((s, idx) => {
          const firstDom = (s.domain || '').split(/[,\s]+/).filter(Boolean)[0] || '';
          const tlsMode = getEffectiveTLSMode(s);
          const meta = s.form_meta || {};
          const advItems = Array.isArray(meta.advanced_items) ? meta.advanced_items : [];
          const href = firstDom.startsWith('http://') || firstDom.startsWith('https://')
            ? firstDom
            : (firstDom.startsWith(':') || firstDom.startsWith('*.') ? '' : `${tlsMode !== 'off' ? 'https' : 'http'}://${firstDom}`);
          const target = s.type === 'static' ? s.root_dir : s.upstream;
          const tlsBadge = tlsMode === 'cert_ref'
            ? `<span class="badge ok" style="font-size:10.5px" title="${esc(s.custom_cert_info || '')}">🔐 ${esc(s.cert_name || '证书库')}</span>`
            : (tlsMode === 'cf_dns'
              ? `<span class="badge ok" style="font-size:10.5px" title="${esc(s.custom_cert_info || '')}">☁️ CF自动证书</span>`
              : (tlsMode === 'custom'
                ? `<span class="badge accent" style="font-size:10.5px" title="${esc(s.custom_cert_info || '')}">📜 自备证书</span>`
                : (tlsMode === 'custom_raw'
                  ? `<span class="badge accent" style="font-size:10.5px">🔧 自定义 TLS</span>`
                  : (tlsMode === 'auto'
                    ? `<span class="badge ok" style="font-size:10.5px">🔒 自动 HTTPS</span>`
                    : `<span class="badge" style="font-size:10.5px">🔓 仅 HTTP</span>`))));
          const stInfo = getSiteRuntimeStatus(nv, s);
          return `<tr>
            <td>
              <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap">
                ${href ? `<a href="${esc(href)}" target="_blank" rel="noopener noreferrer" class="mono" style="font-weight:600;color:var(--ui-accent)">${esc(s.domain)} ↗</a>` : `<strong class="mono">${esc(s.domain)}</strong>`}
                ${meta.has_advanced ? `<span class="badge accent" style="font-size:10px" title="包含自定义指令：${esc(advItems.join('、'))}">✨ 含自定义配置</span>` : ''}
              </div>
              ${s.remark ? `<div class="muted" style="font-size:11.5px;margin-top:2px">${esc(s.remark)}</div>` : ''}
            </td>
            <td>${meta.routing_locked ? '<span class="badge accent">🧩 自定义路由</span>' : fmtSiteType(s.type)}</td>
            <td class="mono" style="font-size:12px;max-width:240px;word-break:break-all">
              ${esc(target || (meta.routing_locked ? '多路由 / 自定义配置' : '-'))}
              ${meta.routing_locked && target ? '<div class="muted" style="font-size:10.5px">含多路由/自定义路由</div>' : ''}
              ${!meta.routing_locked && s.upstream_insecure ? '<div class="muted" style="font-size:10.5px">跳过上游自签校验</div>' : ''}
              ${!meta.routing_locked && s.spa_fallback ? '<div class="muted" style="font-size:10.5px">SPA 单页路由</div>' : ''}
            </td>
            <td>
              <div style="display:flex;gap:4px;flex-wrap:wrap">
                ${tlsBadge}
                ${s.has_basic_auth ? '<span class="badge warn" style="font-size:10.5px">🔑 密码锁</span>' : ''}
                ${s.max_body_mb > 0 ? `<span class="badge" style="font-size:10.5px">📤 ≤${s.max_body_mb}MB</span>` : ''}
                ${s.auto_fail2ban ? '<span class="badge accent" style="font-size:10.5px">🛡️ 日志防扫</span>' : ''}
              </div>
              ${s.custom_cert_info ? `<div class="muted" style="font-size:10.5px;margin-top:2px">${esc(s.custom_cert_info)}</div>` : ''}
            </td>
            <td>
              <div style="display:flex;flex-direction:column;align-items:flex-start;gap:4px">
                <div style="display:inline-flex;align-items:center;gap:6px">
                  <input type="checkbox" class="st-toggle" data-idx="${idx}" ${s.enabled ? 'checked' : ''} title="${esc(stInfo.title)}">
                  ${stInfo.state === 'error' && nv.online
                    ? `<button type="button" class="badge ${stInfo.badgeCls} st-diag" data-idx="${idx}" style="font-size:11px;cursor:pointer" title="${esc(stInfo.title)}">${stInfo.label}</button>`
                    : `<span class="badge ${stInfo.badgeCls}" style="font-size:11px" title="${esc(stInfo.title)}">${stInfo.label}</span>`}
                </div>
                ${stInfo.state === 'error' && stInfo.reason
                  ? `<div style="font-size:11px;color:var(--ui-danger);max-width:220px;line-height:1.35;word-break:break-word">${esc(stInfo.reason)}</div>`
                  : ''}
              </div>
            </td>
            <td>
              <div class="btn-row" style="flex-wrap:wrap">
                <button class="btn sm primary st-edit" data-idx="${idx}" title="编辑该站点（表单与配置文件实时同步）">✏️ 编辑</button>
                <button class="btn sm st-diag" data-idx="${idx}" ${!nv.online ? 'disabled' : ''}>🩺 体检</button>
                <button class="btn sm st-log" data-dom="${esc(firstDom)}" ${!nv.online ? 'disabled' : ''}>📋 日志</button>
                <button class="btn sm danger st-del" data-id="${esc(s.id)}" data-dom="${esc(s.domain)}">🗑 删除</button>
              </div>
            </td>
          </tr>`;
        }).join('')}</tbody>
      </table></div>
    </div>
  `;

  host.querySelectorAll('.st-edit').forEach(btn => {
    btn.onclick = () => {
      const s = list[Number(btn.dataset.idx)];
      editingSiteState = {
        isNew: false,
        nodeId: nv.node_id,
        tab: 'form',
        draft: { ...s, basic_auth_pass: '' },
        blockText: s.rendered_block || s.custom_block || '',
        caps: s.form_meta || {},
      };
      renderSingleSiteEditorPage(rootContainer, nv, onReload);
    };
  });
  host.querySelectorAll('.st-diag').forEach(btn => {
    btn.onclick = () => openSiteDiagnoseModal(nv, list[Number(btn.dataset.idx)]);
  });
  host.querySelectorAll('.st-log').forEach(btn => {
    btn.onclick = () => openSiteLogsModal(nv, btn.dataset.dom);
  });
  host.querySelectorAll('.st-toggle').forEach(el => {
    el.onchange = async () => {
      const s = { ...list[Number(el.dataset.idx)], enabled: el.checked };
      try {
        await api(`/api/sites/nodes/${encodeURIComponent(nv.node_id)}/sites`, { method: 'POST', json: s });
        toast(el.checked ? '站点已启用' : '站点已停用', 'ok');
        await onReload();
        scheduleFollowUpRefresh('sites-toggle', onReload, [1800, 4500, 9000]);
      } catch (err) { toast(err.message, 'err'); onReload(); }
    };
  });
  host.querySelectorAll('.st-del').forEach(btn => {
    btn.onclick = async () => {
      if (!confirm(`确定删除机器「${nv.alias || nv.node_id}」上的网站「${btn.dataset.dom}」吗？\n（仅删除这一个网站，绝不影响同机其他网站）`)) return;
      try {
        await api(`/api/sites/nodes/${encodeURIComponent(nv.node_id)}/sites?id=${encodeURIComponent(btn.dataset.id)}`, { method: 'DELETE' });
        toast('网站已删除', 'ok');
        onReload();
      } catch (err) { toast(err.message, 'err'); }
    };
  });
}

// =========================================================================
// Level 3: Unified Single-Site Editor (Config as Single Source of Truth)
// =========================================================================
function renderSingleSiteEditorPage(container, nv, onReloadAll) {
  const es = editingSiteState;
  const s = es.draft;
  const caps = es.caps || s.form_meta || {};
  const advItems = Array.isArray(caps.advanced_items) ? caps.advanced_items : [];
  const targetLabel = fmtNodeTarget(nv);
  const titleName = es.isNew ? '新建网站' : (s.domain || s.id);
  const curTLS = getEffectiveTLSMode(s);

  container.innerHTML = `
    <div class="breadcrumb-bar" style="margin-bottom:10px">
      <div class="crumb-left">
        <button class="btn sm" id="seBack" type="button">← 返回站点列表</button>
        <div class="crumb-trail">
          <a class="crumb-link" data-nav href="/sites">网站托管</a>
          <span class="muted">/</span>
          <a class="crumb-link" id="seCrumbNode" href="/sites/${encodeURIComponent(nv.node_id)}">${esc(nv.alias || nv.node_id)}</a>
          <span class="muted">/</span>
          <span class="mono">${esc(titleName)}</span>
        </div>
      </div>
      <div class="btn-row" style="flex-wrap:wrap">
        ${!es.isNew ? `<button class="btn sm" id="seDiag" ${!nv.online ? 'disabled' : ''}>🩺 体检</button>` : ''}
        ${!es.isNew ? `<button class="btn sm" id="seLogs" ${!nv.online ? 'disabled' : ''}>📋 该站日志</button>` : ''}
      </div>
    </div>

    <div style="display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;padding:10px 14px;margin-bottom:10px;border-radius:var(--ui-radius-sm);background:var(--ui-surface-2);border:1px solid var(--ui-border)">
      <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
        <span class="badge accent mono">🖥️ ${esc(targetLabel)}</span>
        <span class="badge ok">🔗 表单与配置文件实时同步（以配置文件为标准）</span>
        ${caps.has_advanced
          ? `<span class="badge accent" title="${esc(advItems.join('、'))}">✨ 已保留 ${advItems.length} 处源码高级指令（表单修改不覆盖）</span>`
          : `<span class="muted" style="font-size:11.5px">表单只局部更新对应字段，不覆盖手写高级配置与注释</span>`}
      </div>
    </div>

    <div class="sub-tabs" style="margin-bottom:10px">
      <button class="tab-btn ${es.tab === 'form' ? 'active' : ''}" data-se-tab="form">🎛️ 表单配置（可视化快捷编辑）</button>
      <button class="tab-btn ${es.tab === 'config' ? 'active' : ''}" data-se-tab="config">📄 配置文件（该站 Caddyfile 源码）${caps.has_advanced ? ' · 含高级指令' : ''}</button>
    </div>

    <div id="seBody"></div>
  `;

  const goBack = () => {
    editingSiteState = null;
    renderSitesNodeDetail(container, nv);
  };
  container.querySelector('#seBack').onclick = goBack;
  container.querySelector('#seCrumbNode').onclick = (e) => { e.preventDefault(); goBack(); };
  const diagBtn = container.querySelector('#seDiag');
  if (diagBtn) diagBtn.onclick = () => openSiteDiagnoseModal(nv, s);
  const logBtn = container.querySelector('#seLogs');
  if (logBtn) logBtn.onclick = () => {
    const firstDom = (s.domain || '').split(/[,\s]+/).filter(Boolean)[0] || '';
    openSiteLogsModal(nv, firstDom);
  };

  const seBody = container.querySelector('#seBody');

  const collectFormIntoDraft = () => {
    const domEl = seBody.querySelector('#sfDomain');
    if (!domEl) return; // Currently on config tab
    s.domain = domEl.value.trim();
    s.enabled = !!seBody.querySelector('#sfEnabled')?.checked;
    s.remark = seBody.querySelector('#sfRemark')?.value.trim() || '';
    if (!caps.routing_locked) {
      const curType = seBody.querySelector('#sfTypeBtns .btn.primary')?.dataset.st || s.type || 'proxy';
      s.type = curType;
      s.upstream = curType === 'redirect'
        ? (seBody.querySelector('#sfRedirURL')?.value.trim() || '')
        : (curType === 'proxy' ? (seBody.querySelector('#sfUpstream')?.value.trim() || '') : '');
      s.root_dir = curType === 'static' ? (seBody.querySelector('#sfRootDir')?.value.trim() || '') : s.root_dir;
      s.upstream_insecure = curType === 'proxy' ? !!seBody.querySelector('#sfUpInsecure')?.checked : false;
      s.spa_fallback = curType === 'static' ? !!seBody.querySelector('#sfSPA')?.checked : false;
      s.dir_browse = curType === 'static' ? !!seBody.querySelector('#sfBrowse')?.checked : false;
    }
    const tlsMode = seBody.querySelector('#sfTLSBtns .btn.primary')?.dataset.tls || curTLS;
    s.tls_mode = tlsMode;
    s.auto_https = tlsMode === 'auto';
    s.cert_id = tlsMode === 'cert_ref' ? (seBody.querySelector('#sfCertPick')?.value || '') : '';
    if (tlsMode === 'custom') {
      s.custom_cert_pem = seBody.querySelector('#sfCertPEM')?.value.trim() || '';
      s.custom_key_pem = seBody.querySelector('#sfKeyPEM')?.value.trim() || '';
    }
    s.encode_gzip = !!seBody.querySelector('#sfGzip')?.checked;
    s.auto_fail2ban = !!seBody.querySelector('#sfAutoF2B')?.checked;
    s.max_body_mb = Number(seBody.querySelector('#sfMaxBody')?.value) || 0;
    if (!caps.basic_auth_locked) {
      s.basic_auth_user = seBody.querySelector('#sfAuthUser')?.value.trim() || '';
      s.basic_auth_pass = seBody.querySelector('#sfAuthPass')?.value || '';
    }
    const extraEl = seBody.querySelector('#sfExtra');
    if (extraEl) s.extra_directives = extraEl.value;
  };

  const collectConfigIntoState = () => {
    const ed = seBody.querySelector('#seBlockEditor');
    if (ed) es.blockText = ed.value;
  };

  const switchToTab = async (nextTab) => {
    if (nextTab === es.tab) return;
    if (es.tab === 'form') {
      collectFormIntoDraft();
      // Surgically patch form edits into live blockText before showing Config tab
      if (s.domain || es.blockText.trim()) {
        try {
          const r = await api('/api/sites/patch-block', {
            method: 'POST',
            json: { node_id: nv.node_id, existing_block: es.blockText || '', site: s },
          });
          if (r.block !== undefined) es.blockText = r.block;
          if (r.capabilities) es.caps = r.capabilities;
        } catch (err) {
          toast('同步到配置文件提示：' + err.message, 'warn');
        }
      }
      es.tab = 'config';
      renderSingleSiteEditorPage(container, nv, onReloadAll);
      return;
    }
    // Config -> Form: inspect live blockText to extract basic fields & locks
    collectConfigIntoState();
    if (es.blockText.trim()) {
      try {
        const r = await api('/api/sites/inspect-block', {
          method: 'POST',
          json: { block: es.blockText, base: s },
        });
        if (r.site) {
          const prevCert = s.custom_cert_pem || '';
          const prevKey = s.custom_key_pem || '';
          Object.assign(s, {
            upstream: '', root_dir: '', cert_id: '', cert_name: '',
            basic_auth_user: '', extra_directives: '', remark: '',
            max_body_mb: 0, upstream_insecure: false, spa_fallback: false, dir_browse: false,
            has_basic_auth: false, has_custom_cert: false,
          }, r.site, { basic_auth_pass: '' });
          if (s.tls_mode === 'custom') {
            if (!s.custom_cert_pem && prevCert) s.custom_cert_pem = prevCert;
            if (!s.custom_key_pem && prevKey) s.custom_key_pem = prevKey;
          }
        }
        es.caps = r.capabilities || {};
      } catch (err) {
        toast('配置文件有语法问题，请修正后再切回表单：' + err.message, 'err');
        const outBox = seBody.querySelector('#scOut');
        if (outBox) {
          outBox.style.display = 'block';
          outBox.style.background = 'rgba(239,68,68,0.12)';
          outBox.style.border = '1px solid rgba(239,68,68,0.4)';
          outBox.style.color = 'var(--ui-danger)';
          outBox.textContent = '✕ 无法解析配置文件：' + err.message;
        }
        return;
      }
    }
    es.tab = 'form';
    renderSingleSiteEditorPage(container, nv, onReloadAll);
  };

  container.querySelectorAll('[data-se-tab]').forEach(btn => {
    btn.onclick = () => switchToTab(btn.dataset.seTab);
  });

  if (es.tab === 'config') {
    paintSingleSiteConfigTab(seBody, nv, es, onReloadAll, () => renderSingleSiteEditorPage(container, nv, onReloadAll));
  } else {
    paintSingleSiteFormTab(seBody, nv, es, container, collectFormIntoDraft, switchToTab, onReloadAll, () => renderSingleSiteEditorPage(container, nv, onReloadAll));
  }
}

function paintSingleSiteFormTab(host, nv, es, rootContainer, collectFormIntoDraft, switchToTab, onReloadAll, rerenderSelf) {
  const s = es.draft;
  const caps = es.caps || s.form_meta || {};
  const advItems = Array.isArray(caps.advanced_items) ? caps.advanced_items : [];
  const curType = s.type || 'proxy';
  const curTLS = getEffectiveTLSMode(s);
  const stdBodyOpts = [0, 50, 100, 500, 1024, 5120];
  const curMaxBody = Number(s.max_body_mb) || 0;
  const hasProxySub = advItems.includes('reverse_proxy 高级子指令');
  const sfEnabled = s.enabled !== false;
  const sfStatusInfo = !es.isNew && s.id ? getSiteRuntimeStatus(nv, { ...s, enabled: sfEnabled }) : {
    state: sfEnabled ? 'ok' : 'disabled',
    badgeCls: sfEnabled ? 'ok' : '',
    label: sfEnabled ? '● 运行中' : '○ 停用中',
    reason: '',
  };

  host.innerHTML = `
    <div style="display:flex;flex-direction:column;gap:12px">
      <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap">
        <div class="muted" style="font-size:12px">
          ${caps.has_advanced ? '修改下方基础选项时，仅定向更新配置文件对应行，手写的高级配置会完整保留。' : '表单与「📄 配置文件」实时同步，可直接填写基础配置或切去源码编写高级规则。'}
        </div>
        <div class="btn-row" style="flex-wrap:wrap">
          <button class="btn sm primary" id="sfSaveForm" type="button">🚀 保存并生效</button>
        </div>
      </div>

      <div id="sfMsgBox" style="display:none;padding:9px 12px;border-radius:var(--ui-radius-sm);font-size:12px;white-space:pre-wrap"></div>

      <div class="card" style="margin:0">
        <div class="card-head">
          <div class="card-title">📌 1. 基础信息与转发路由</div>
          <label style="display:inline-flex;align-items:center;gap:6px;cursor:pointer;font-size:12px" title="${esc(sfStatusInfo.reason || '')}">
            <input type="checkbox" id="sfEnabled" ${sfEnabled ? 'checked' : ''}>
            <span id="sfEnabledBadge" class="badge ${sfStatusInfo.badgeCls}">${sfStatusInfo.label}</span>
          </label>
        </div>
        <div style="display:flex;flex-direction:column;gap:10px">
          <div class="form-grid">
            <label class="form-row"><span>绑定域名（多个用逗号隔开，A 记录指向 <code class="mono">${esc(nv.public_ipv4 || '本机IP')}</code>）</span>
              <input id="sfDomain" class="input mono" value="${esc(s.domain || '')}" placeholder="例如 blog.example.com">
            </label>
            <label class="form-row"><span>站点备注（方便记忆）</span>
              <input id="sfRemark" class="input" value="${esc(s.remark || '')}" placeholder="例如：个人博客 / 监控面板">
            </label>
          </div>

          ${caps.routing_locked ? `
            <div style="display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;padding:10px 12px;background:var(--ui-surface-2);border:1px solid var(--ui-border);border-radius:var(--ui-radius-sm)">
              <div style="font-size:12px;line-height:1.55">
                <strong>🧩 复杂 / 多路径路由由配置文件保留</strong>
                <div class="muted" style="font-size:11.5px;margin-top:2px">${esc(caps.routing_reason || '检测到高级路由指令，转发路由将原样保留；域名、证书、压缩、防扫日志、上传限制与密码仍可在本表单安全修改。')}</div>
                ${s.upstream ? `<div class="muted mono" style="font-size:11px;margin-top:3px">已提取到首个上游参考：${esc(s.upstream)}</div>` : ''}
              </div>
              <button class="btn sm" id="sfGoConfigRoute" type="button">📄 去配置文件编辑路由</button>
            </div>
          ` : `
          <div class="form-row">
            <span>网站类型</span>
            <div class="btn-row" id="sfTypeBtns" style="flex-wrap:wrap">
              <button type="button" class="btn sm ${curType === 'proxy' ? 'primary' : ''}" data-st="proxy">🔄 反向代理（转发容器/端口）</button>
              <button type="button" class="btn sm ${curType === 'static' ? 'primary' : ''}" data-st="static">📂 静态网站（HTML 目录）</button>
              <button type="button" class="btn sm ${curType === 'redirect' ? 'primary' : ''}" data-st="redirect">↪ 域名跳转</button>
            </div>
          </div>

          <div id="sfProxyBox" style="display:${curType === 'proxy' ? 'flex' : 'none'};flex-direction:column;gap:8px">
            <div class="form-grid">
              <label class="form-row"><span>⚡ 一键选择本机运行的容器或端口</span>
                <select id="sfUpPicker" class="input mono"><option value="">正在扫描本机容器与监听端口...</option></select>
              </label>
              <label class="form-row"><span>上游目标地址（如 <code>127.0.0.1:3000</code> 或 <code>https://...</code>）</span>
                <input id="sfUpstream" class="input mono" value="${esc(s.upstream || '')}" placeholder="127.0.0.1:3000">
              </label>
            </div>
            ${hasProxySub ? `<div class="muted" style="font-size:11.5px;color:var(--ui-ok)">✓ 检测到 <code>reverse_proxy</code> 内含自定义子指令（如 <code>header_up</code> / <code>lb_policy</code>），改上游地址时会自动保留它们。</div>` : ''}
            <label class="check-item">
              <input type="checkbox" id="sfUpInsecure" ${s.upstream_insecure ? 'checked' : ''}>
              <span>🔓 跳过上游自签 HTTPS 证书校验（反代内部 HTTPS 服务时勾选）</span>
            </label>
          </div>

          <div id="sfStaticBox" style="display:${curType === 'static' ? 'flex' : 'none'};flex-direction:column;gap:8px">
            <label class="form-row"><span>静态网页文件夹绝对路径（只填文件夹，不要填到 index.html）</span>
              <input id="sfRootDir" class="input mono" value="${esc(s.root_dir || '/var/www/html')}" placeholder="/var/www/demo">
            </label>
            <div class="check-grid">
              <label class="check-item">
                <input type="checkbox" id="sfSPA" ${s.spa_fallback ? 'checked' : ''}>
                <span>⚛️ SPA 单页路由（Vue / React 刷新不 404）</span>
              </label>
              <label class="check-item">
                <input type="checkbox" id="sfBrowse" ${s.dir_browse ? 'checked' : ''}>
                <span>📂 开启目录文件浏览</span>
              </label>
            </div>
          </div>

          <div id="sfRedirBox" style="display:${curType === 'redirect' ? 'flex' : 'none'};flex-direction:column;gap:8px">
            <label class="form-row"><span>301 跳转目标网址（需含 https:// 或 http://）</span>
              <input id="sfRedirURL" class="input mono" value="${curType === 'redirect' ? esc(s.upstream || '') : ''}" placeholder="https://new.example.com">
            </label>
          </div>
          `}
        </div>
      </div>

      <div class="card" style="margin:0">
        <div class="card-head">
          <div class="card-title">🔐 2. HTTPS 证书配置</div>
          <button class="btn sm" id="sfGoCertTab" type="button">🔐 去「证书管理」申请泛域名证书</button>
        </div>
        <div style="display:flex;flex-direction:column;gap:10px">
          <div class="btn-row" id="sfTLSBtns" style="flex-wrap:wrap">
            ${curTLS === 'custom_raw' ? `<button type="button" class="btn sm primary" data-tls="custom_raw">🔧 保留源码自定义 tls</button>` : ''}
            <button type="button" class="btn sm ${curTLS === 'cert_ref' ? 'primary' : ''}" data-tls="cert_ref">🔐 从证书库下拉选择（推荐·泛域名复用）</button>
            <button type="button" class="btn sm ${curTLS === 'auto' ? 'primary' : ''}" data-tls="auto">🔒 自动免费证书 (需开放 80/443)</button>
            <button type="button" class="btn sm ${curTLS === 'custom' ? 'primary' : ''}" data-tls="custom">📜 单站手动贴 PEM</button>
            <button type="button" class="btn sm ${curTLS === 'off' ? 'primary' : ''}" data-tls="off">🔓 仅 HTTP</button>
          </div>
          ${curTLS === 'custom_raw' && caps.tls_reason ? `<div class="muted" style="font-size:11.5px">${esc(caps.tls_reason)}</div>` : ''}

          <div id="sfCertRefBox" style="display:${curTLS === 'cert_ref' ? 'flex' : 'none'};flex-direction:column;gap:8px;padding:10px 12px;background:var(--ui-surface-2);border:1px solid var(--ui-border);border-radius:var(--ui-radius-sm)">
            ${cachedCerts.length === 0 ? `
              <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap">
                <span class="muted" style="font-size:12px">证书库还是空的：去申请一张 Cloudflare 泛域名证书（如 <code>*.example.com</code>），以后建站直接下拉秒选！</span>
                <button class="btn sm primary" id="sfQuickApplyCert" type="button">＋ 立即申请 / 导入证书</button>
              </div>
            ` : `
              <div style="display:flex;align-items:end;gap:8px;flex-wrap:wrap">
                <label class="form-row" style="flex:1;min-width:260px">
                  <span>选择证书库中的证书（到期前 30 天自动续期并热重载）</span>
                  <select id="sfCertPick" class="input mono">
                    ${cachedCerts.map(c => `<option value="${esc(c.id)}" ${c.id === s.cert_id ? 'selected' : ''}>${c.source === 'cf_dns' ? '☁️ ' : '📜 '}${esc(c.name)} — ${esc(c.domains)}（剩 ${c.days_left} 天）</option>`).join('')}
                  </select>
                </label>
                <button class="btn sm" id="sfQuickApplyCert" type="button">＋ 申请新证书</button>
              </div>
            `}
          </div>

          <div id="sfCustomCertBox" style="display:${curTLS === 'custom' ? 'flex' : 'none'};flex-direction:column;gap:8px;padding:10px 12px;background:var(--ui-surface-2);border:1px solid var(--ui-border);border-radius:var(--ui-radius-sm)">
            ${s.has_custom_cert ? `<div class="badge ok" style="align-self:flex-start">✓ 已保存证书：${esc(s.custom_cert_info || '有效')}（留空保留原私钥）</div>` : ''}
            <label class="form-row"><span>证书公钥 PEM</span>
              <textarea id="sfCertPEM" class="input mono" rows="3" spellcheck="false" style="font-size:11px" placeholder="-----BEGIN CERTIFICATE-----">${esc(s.custom_cert_pem || '')}</textarea>
            </label>
            <label class="form-row"><span>证书私钥 KEY</span>
              <textarea id="sfKeyPEM" class="input mono" rows="3" spellcheck="false" style="font-size:11px" placeholder="${s.has_custom_cert ? '不更换请留空' : '-----BEGIN PRIVATE KEY-----'}"></textarea>
            </label>
          </div>
        </div>
      </div>

      <div class="card" style="margin:0">
        <div class="card-head"><div class="card-title">🛡️ 3. 安全防护与性能选项</div></div>
        <div style="display:flex;flex-direction:column;gap:10px">
          <div class="check-grid">
            <label class="check-item">
              <input type="checkbox" id="sfAutoF2B" ${s.auto_fail2ban !== false ? 'checked' : ''}>
              <span>🛡️ 防火墙日志防扫（命中自动全网封禁）</span>
            </label>
            <label class="check-item">
              <input type="checkbox" id="sfGzip" ${s.encode_gzip !== false ? 'checked' : ''}>
              <span>⚡ 开启 Zstd / Gzip 提速压缩</span>
            </label>
          </div>

          <div class="form-grid">
            <label class="form-row"><span>📤 最大上传体积限制</span>
              <select id="sfMaxBody" class="input">
                <option value="0" ${curMaxBody === 0 ? 'selected' : ''}>不限制（默认）</option>
                <option value="50" ${curMaxBody === 50 ? 'selected' : ''}>50 MB</option>
                <option value="100" ${curMaxBody === 100 ? 'selected' : ''}>100 MB</option>
                <option value="500" ${curMaxBody === 500 ? 'selected' : ''}>500 MB</option>
                <option value="1024" ${curMaxBody === 1024 ? 'selected' : ''}>1024 MB (1 GB)</option>
                <option value="5120" ${curMaxBody === 5120 ? 'selected' : ''}>5120 MB (5 GB)</option>
                ${!stdBodyOpts.includes(curMaxBody) ? `<option value="${curMaxBody}" selected>${curMaxBody} MB（当前值）</option>` : ''}
              </select>
            </label>
            <div class="form-row">
              <span>🔑 站点访问密码保护（HTTP Basic Auth）${s.has_basic_auth ? ' · <strong style="color:var(--ui-ok)">已开启</strong>' : ''}</span>
              ${caps.basic_auth_locked ? `
                <div class="muted" style="font-size:11.5px;padding:7px 10px;background:var(--ui-surface-2);border-radius:var(--ui-radius-sm)">检测到路径级或多用户 basic_auth 规则，已由配置文件保留，修改上方其他项不会覆盖。</div>
              ` : `
                <div style="display:flex;gap:6px">
                  <input id="sfAuthUser" class="input mono" value="${esc(s.basic_auth_user || '')}" placeholder="用户名（清空=关闭）">
                  <input id="sfAuthPass" type="text" class="input mono masked-secret" autocomplete="off" spellcheck="false" data-lpignore="true" data-1p-ignore="true" value="" placeholder="${s.has_basic_auth ? '留空保留原密码' : '密码'}">
                </div>
              `}
            </div>
          </div>

          <details ${s.extra_directives ? 'open' : ''}>
            <summary style="cursor:pointer;font-size:12px;color:var(--ui-text-2)">🔧 附加 Caddyfile 指令（与「📄 配置文件」双向同步，可快速增改 <code>header</code> / <code>request_header</code> / 路径 <code>redir</code> 等指令）</summary>
            <textarea id="sfExtra" class="input mono" rows="3" spellcheck="false" style="margin-top:6px;font-size:11.5px;white-space:pre" placeholder="例如：&#10;header X-Robots-Tag noindex&#10;redir / /management.html permanent">${esc(s.extra_directives || '')}</textarea>
          </details>

          ${caps.has_advanced ? `
            <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;padding:8px 10px;background:var(--ui-surface-2);border:1px solid var(--ui-border);border-radius:var(--ui-radius-sm);font-size:12px">
              <span>✨ 配置文件含高级指令：<strong>${esc(advItems.join('、'))}</strong>（表单修改仅更新对应字段，不覆盖手写配置）</span>
              <button class="btn sm" id="sfOpenConfigAdv" type="button">📄 查看 / 编辑完整源码</button>
            </div>
          ` : `
            <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;font-size:12px">
              <span class="muted">复杂的多路径分流或 <code>reverse_proxy</code> 子指令也可以直接去「📄 配置文件」编写，表单不会覆盖。</span>
              <button class="btn sm" id="sfOpenConfigAdv" type="button">📄 切换到配置文件</button>
            </div>
          `}
        </div>
      </div>

      <div class="btn-row" style="justify-content:flex-end">
        <button class="btn primary" id="sfSaveFormBottom" type="button">🚀 保存并生效</button>
      </div>
    </div>
  `;

  const msgBox = host.querySelector('#sfMsgBox');
  const showMsg = (kind, msg) => {
    msgBox.style.display = 'block';
    const styles = {
      ok: ['rgba(34,197,94,0.12)', 'rgba(34,197,94,0.35)', 'var(--ui-ok)'],
      warn: ['rgba(245,158,11,0.12)', 'rgba(245,158,11,0.4)', 'var(--ui-warn)'],
      err: ['rgba(239,68,68,0.12)', 'rgba(239,68,68,0.4)', 'var(--ui-danger)'],
    }[kind] || ['var(--ui-surface-2)', 'var(--ui-border)', 'var(--ui-text)'];
    msgBox.style.background = styles[0];
    msgBox.style.border = `1px solid ${styles[1]}`;
    msgBox.style.color = styles[2];
    msgBox.textContent = msg;
  };

  const sfEnChk = host.querySelector('#sfEnabled');
  const sfEnBadge = host.querySelector('#sfEnabledBadge');
  if (sfEnChk && sfEnBadge) {
    sfEnChk.onchange = () => {
      const checked = !!sfEnChk.checked;
      s.enabled = checked;
      const nxt = !es.isNew && s.id
        ? getSiteRuntimeStatus(nv, { ...s, enabled: checked })
        : { badgeCls: checked ? 'ok' : '', label: checked ? '● 运行中' : '○ 停用中' };
      sfEnBadge.className = `badge ${nxt.badgeCls}`;
      sfEnBadge.textContent = nxt.label;
    };
  }

  const goCfgRoute = host.querySelector('#sfGoConfigRoute');
  if (goCfgRoute) goCfgRoute.onclick = () => switchToTab('config');
  const goCfgAdv = host.querySelector('#sfOpenConfigAdv');
  if (goCfgAdv) goCfgAdv.onclick = () => switchToTab('config');

  host.querySelectorAll('[data-st]').forEach(btn => {
    btn.onclick = () => {
      const t = btn.dataset.st;
      host.querySelectorAll('[data-st]').forEach(b => b.classList.toggle('primary', b.dataset.st === t));
      const pBox = host.querySelector('#sfProxyBox');
      const sBox = host.querySelector('#sfStaticBox');
      const rBox = host.querySelector('#sfRedirBox');
      if (pBox) pBox.style.display = t === 'proxy' ? 'flex' : 'none';
      if (sBox) sBox.style.display = t === 'static' ? 'flex' : 'none';
      if (rBox) rBox.style.display = t === 'redirect' ? 'flex' : 'none';
    };
  });

  host.querySelectorAll('[data-tls]').forEach(btn => {
    btn.onclick = () => {
      const m = btn.dataset.tls;
      host.querySelectorAll('[data-tls]').forEach(b => b.classList.toggle('primary', b.dataset.tls === m));
      host.querySelector('#sfCertRefBox').style.display = m === 'cert_ref' ? 'flex' : 'none';
      host.querySelector('#sfCustomCertBox').style.display = m === 'custom' ? 'flex' : 'none';
    };
  });

  host.querySelector('#sfGoCertTab').onclick = () => {
    editingSiteState = null;
    sitesViewTab = 'certs';
    renderSitesNodeDetail(rootContainer, nv);
  };
  const quickApply = host.querySelector('#sfQuickApplyCert');
  if (quickApply) {
    quickApply.onclick = () => {
      collectFormIntoDraft();
      openCreateCertModal(async (createdCert) => {
        const res = await api('/api/sites/certs');
        cachedCerts = Array.isArray(res.items) ? res.items : [];
        if (createdCert && createdCert.id) {
          s.tls_mode = 'cert_ref';
          s.cert_id = createdCert.id;
          s.cert_name = createdCert.name;
        }
        rerenderSelf();
      });
    };
  }

  const picker = host.querySelector('#sfUpPicker');
  if (picker) {
    if (nv.online) {
      api(`/api/sites/nodes/${encodeURIComponent(nv.node_id)}/upstreams`).then(res => {
        const items = Array.isArray(res.items) ? res.items : [];
        picker.innerHTML = items.length === 0
          ? `<option value="">未发现可反代的本地容器/端口（请手动填写）</option>`
          : `<option value="">— 直接选该机运行中的容器/服务 (${items.length}个) —</option>` +
            items.map(it => `<option value="${esc(it.target)}" ${it.target === s.upstream ? 'selected' : ''}>${esc(it.label)}</option>`).join('');
      }).catch(() => {
        picker.innerHTML = `<option value="">扫描端口失败，请手动输入</option>`;
      });
    } else {
      picker.innerHTML = `<option value="">节点离线，请手动填写目标地址</option>`;
    }
    picker.onchange = () => {
      if (picker.value) host.querySelector('#sfUpstream').value = picker.value;
    };
  }

  const doSaveForm = async (btn) => {
    collectFormIntoDraft();
    if (!s.domain) {
      showMsg('err', '请填写绑定域名');
      return;
    }
    const origTxt = btn.textContent;
    btn.disabled = true; btn.textContent = '同步校验并生效中...';
    try {
      const payload = {
        ...s,
        custom_block: es.blockText || s.custom_block || '',
        patch_from_form: true,
      };
      const res = await api(`/api/sites/nodes/${encodeURIComponent(nv.node_id)}/sites`, {
        method: 'POST', json: payload,
      });
      if (res.warn) toast('网站已保存（节点提示：' + res.warn + '）', 'info');
      else toast(`✓ 网站 ${s.domain} 已同步配置并校验生效！`, 'ok');
      editingSiteState = null;
      await onReloadAll();
      scheduleFollowUpRefresh('sites-save', onReloadAll, [1800, 4500, 9000]);
    } catch (err) {
      btn.disabled = false; btn.textContent = origTxt;
      showMsg('err', '✕ ' + err.message);
    }
  };

  host.querySelector('#sfSaveForm').onclick = (e) => doSaveForm(e.currentTarget);
  host.querySelector('#sfSaveFormBottom').onclick = (e) => doSaveForm(e.currentTarget);
}

function paintSingleSiteConfigTab(host, nv, es, onReloadAll, rerenderSelf) {
  const s = es.draft;
  const certObj = s.cert_id ? cachedCerts.find(c => c.id === s.cert_id) : null;
  const safeCertID = s.cert_id ? s.cert_id.replace(/[^a-zA-Z0-9_-]+/g, '_') : '';
  const certDirective = safeCertID ? `tls /var/lib/omnipulse/caddy/certs/cert_${safeCertID}.crt /var/lib/omnipulse/caddy/certs/cert_${safeCertID}.key` : '';

  host.innerHTML = `
    <div class="compact-panel" style="padding:14px;display:flex;flex-direction:column;gap:10px">
      <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px">
        <div class="btn-row" style="flex-wrap:wrap">
          <button class="btn sm primary" id="scApplyPriority" type="button">🚀 保存并生效</button>
          <button class="btn sm" id="scValidate" type="button" ${!nv.online ? 'disabled' : ''}>🧪 校验语法</button>
          <button class="btn sm" id="scGenFromForm" type="button" title="丢弃手写指令，按基础表单重新生成干净标准模板">🧹 重置为标准模板</button>
        </div>
        <div class="btn-row" style="flex-wrap:wrap">
          <button class="btn sm" id="scCopy" type="button">📋 复制</button>
          <button class="btn sm" id="scCopyAI" type="button">🤖 复制给 AI 修改</button>
        </div>
      </div>

      <div class="muted" style="font-size:12px">
        此配置文件是 <strong>${esc(s.domain || '当前网站')}</strong> 的唯一标准（不会影响同机其他网站）。切换回「🎛️ 表单配置」时会自动提取基础项，在表单中修改基础项也只会局部改行、不覆盖你手写的高级配置。
      </div>

      ${certDirective ? `
        <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;padding:8px 10px;background:var(--ui-surface-2);border-radius:var(--ui-radius-sm);font-size:11.5px">
          <div>🔐 当前已选证书库「<strong>${esc(certObj?.name || s.cert_id)}</strong>」，手写配置可直接加一行：<code class="mono">${esc(certDirective)}</code></div>
          <button class="btn sm" id="scCopyTlsLine" type="button">📋 复制 tls 指令</button>
        </div>` : ''}

      <textarea id="seBlockEditor" class="code-box" spellcheck="false" style="width:100%;min-height:360px;resize:vertical;line-height:1.55;font-size:12px;white-space:pre;word-break:normal">${esc(es.blockText || '')}</textarea>
      <div id="scRealIPHint" class="muted" style="display:none;font-size:11.5px;padding:7px 10px;background:var(--ui-surface-2);border:1px dashed var(--ui-border);border-radius:var(--ui-radius-sm)">🌐 引擎设置已开启「反代站点默认透传真实 IP」：生效时会自动在本站末尾追加 <code class="mono">request_header X-Real-IP {client_ip}</code>（此处不显示，无需手写；若自己写了任意 X-Real-IP 指令则以你的为准）。</div>
      <div id="scOut" style="display:none;padding:8px 12px;border-radius:var(--ui-radius-sm);font-size:12px;white-space:pre-wrap"></div>
    </div>
  `;

  const editor = host.querySelector('#seBlockEditor');
  const realIPHint = host.querySelector('#scRealIPHint');
  const passRealIP = (nv.settings || {}).pass_real_ip !== false;
  const refreshRealIPHint = () => {
    if (!realIPHint) return;
    const code = (editor.value || '').split('\n').map(l => l.replace(/(^|\s)#.*$/, '')).join('\n');
    const show = passRealIP && /^\s*reverse_proxy\b/m.test(code) && !/x-real-ip/i.test(code);
    realIPHint.style.display = show ? 'block' : 'none';
  };
  refreshRealIPHint();
  editor.oninput = () => { es.blockText = editor.value; refreshRealIPHint(); };
  const outBox = host.querySelector('#scOut');
  const showOut = (ok, msg) => {
    outBox.style.display = 'block';
    outBox.style.background = ok ? 'rgba(34,197,94,0.12)' : 'rgba(239,68,68,0.12)';
    outBox.style.border = ok ? '1px solid rgba(34,197,94,0.35)' : '1px solid rgba(239,68,68,0.4)';
    outBox.style.color = ok ? 'var(--ui-ok)' : 'var(--ui-danger)';
    outBox.textContent = msg;
  };

  const copyTls = host.querySelector('#scCopyTlsLine');
  if (copyTls) copyTls.onclick = () => copyText(certDirective);
  host.querySelector('#scCopy').onclick = () => copyText(editor.value);
  host.querySelector('#scCopyAI').onclick = () => {
    const prompt = [
      `请帮我修改单个网站的 Caddyfile 配置块（域名：${s.domain || '未填'}，Caddy v2 语法）：`,
      '- 只需要返回这一个网站的 `域名 { ... }` 配置块，不要包含全局 `{ admin ... }` 块。',
      '- 如需自动联动 OmniPulse 防火墙防扫，请保留里面的 `log { output file /var/log/omnipulse-sites/access.log ... }`。',
      '',
      '```caddyfile',
      editor.value,
      '```',
    ].join('\n');
    copyText(prompt);
  };

  // Reset editor FROM current form (clean template)
  host.querySelector('#scGenFromForm').onclick = async () => {
    if (!s.domain) {
      showOut(false, '请先在「🎛️ 表单配置」里填好域名，再生成标准模板。');
      return;
    }
    if (es.caps?.has_advanced && !confirm('确定按基础表单重置为标准模板吗？未保存的自定义指令会被替换。')) {
      return;
    }
    try {
      const r = await api('/api/sites/render-block', {
        method: 'POST', json: { node_id: nv.node_id, site: { ...s, extra_directives: '' } },
      });
      es.blockText = r.block || '';
      editor.value = es.blockText;
      es.caps = {};
      showOut(true, '✓ 已重新生成标准单站 Caddyfile 模板！（尚未保存，你可以继续微调或点击「🚀 保存并生效」）');
    } catch (err) {
      showOut(false, '✕ 生成失败：' + err.message);
    }
  };

  host.querySelector('#scValidate').onclick = async () => {
    const blk = editor.value.trim();
    if (!blk) { showOut(false, '配置内容不能为空'); return; }
    showOut(true, `正在 ${nv.alias || nv.node_id} 上执行 caddy validate 校验本网站语法...`);
    try {
      const r = await api(`/api/sites/nodes/${encodeURIComponent(nv.node_id)}/validate`, {
        method: 'POST', json: { caddyfile: blk },
      });
      showOut(true, '✓ ' + (r.message || '该站 Caddyfile 语法完全正确！'));
    } catch (err) {
      showOut(false, '✕ ' + err.message);
    }
  };

  // Save canonical block directly (backend automatically extracts structured fields to stay synced)
  host.querySelector('#scApplyPriority').onclick = async (e) => {
    const blk = editor.value.trim();
    if (!blk) { showOut(false, '配置文件内容不能为空'); return; }
    const btn = e.currentTarget;
    btn.disabled = true; btn.textContent = '校验并生效中...';
    try {
      const payload = {
        ...s,
        custom_block_mode: true,
        custom_block: blk,
      };
      const res = await api(`/api/sites/nodes/${encodeURIComponent(nv.node_id)}/sites`, {
        method: 'POST', json: payload,
      });
      const dom = res.site?.domain || s.domain || '';
      if (res.warn) toast('已保存（节点提示：' + res.warn + '）', 'info');
      else toast(`✓ 网站「${dom}」配置文件已校验并同步生效！`, 'ok');
      editingSiteState = null;
      await onReloadAll();
      scheduleFollowUpRefresh('sites-save', onReloadAll, [1800, 4500, 9000]);
    } catch (err) {
      btn.disabled = false; btn.textContent = '🚀 保存并生效';
      showOut(false, '✕ ' + err.message);
    }
  };
}

// =========================================================================
// Tab 2: Global Caddyfile Pane (Editable & Bidirectionally Synced)
// =========================================================================
function paintGlobalCaddyfilePane(host, nv, onReload) {
  const st = nv.settings || {};
  const generatedAll = nv.generated_caddyfile || nv.rendered_caddyfile || '';
  const initText = (st.custom_caddyfile_mode && st.custom_caddyfile) ? st.custom_caddyfile : generatedAll;

  host.innerHTML = `
    <div class="compact-panel" style="padding:14px;display:flex;flex-direction:column;gap:10px">
      <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;padding:8px 12px;background:var(--ui-surface-2);border-radius:var(--ui-radius-sm);border:1px solid ${st.custom_caddyfile_mode ? 'rgba(245,158,11,0.45)' : 'var(--ui-border)'}">
        <div>
          ${st.custom_caddyfile_mode
            ? `<span class="badge warn">📝 检测到旧版独立总配置：点击「🚀 保存并生效」将自动拆解同步到站点列表与引擎设置</span>`
            : `<span class="badge ok">🔗 与「📋 站点列表」及「⚙️ 引擎设置」实时双向同步（以配置文件为标准）</span>`}
        </div>
      </div>

      <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px">
        <div class="btn-row" style="flex-wrap:wrap">
          <button class="btn sm primary" id="cfSaveSync" type="button">🚀 保存并生效</button>
          <button class="btn sm" id="cfValidate" type="button" ${!nv.online ? 'disabled' : ''}>🧪 校验语法 (caddy validate)</button>
        </div>
        <div class="btn-row" style="flex-wrap:wrap">
          <button class="btn sm" id="cfCopy" type="button">📋 复制</button>
          <button class="btn sm" id="cfCopyAI" type="button">🤖 复制给 AI 修改</button>
        </div>
      </div>

      <div class="muted" style="font-size:12px">
        可直接编辑或让 AI 修改后粘贴保存：全局块（端口、邮箱、HTTP/3、附加全局指令）会自动同步回「⚙️ 引擎设置」，各个站点块会自动同步回「📋 站点列表」及各站表单；已停用站点不会出现在此处且会被保留。
      </div>

      <textarea id="cfEditor" class="code-box" spellcheck="false" style="width:100%;min-height:420px;resize:vertical;line-height:1.55;font-size:12px;white-space:pre;word-break:normal">${esc(initText)}</textarea>
      <div id="cfOut" style="display:none;padding:8px 12px;border-radius:var(--ui-radius-sm);font-size:12px;white-space:pre-wrap"></div>
    </div>
  `;

  const editor = host.querySelector('#cfEditor');
  const outBox = host.querySelector('#cfOut');
  const showOut = (ok, msg) => {
    outBox.style.display = 'block';
    outBox.style.background = ok ? 'rgba(34,197,94,0.12)' : 'rgba(239,68,68,0.12)';
    outBox.style.border = ok ? '1px solid rgba(34,197,94,0.35)' : '1px solid rgba(239,68,68,0.4)';
    outBox.style.color = ok ? 'var(--ui-ok)' : 'var(--ui-danger)';
    outBox.textContent = msg;
  };

  host.querySelector('#cfCopy').onclick = () => copyText(editor.value);
  host.querySelector('#cfCopyAI').onclick = () => {
    const prompt = [
      '请帮我修改下面这份 OmniPulse 的全局 Caddyfile 配置（Caddy v2 语法）：',
      '- 保留全局块里的 admin 和 storage 配置不要删。',
      '- 如需自动联动 OmniPulse 防火墙日志防扫，请保留 log { output file /var/log/omnipulse-sites/access.log ... format json }。',
      '- 直接返回完整 Caddyfile 内容即可。',
      '',
      '```caddyfile',
      editor.value,
      '```',
    ].join('\n');
    copyText(prompt);
  };

  host.querySelector('#cfValidate').onclick = async () => {
    showOut(true, `正在 ${nv.alias || nv.node_id} 上执行 caddy validate 校验语法...`);
    try {
      const r = await api(`/api/sites/nodes/${encodeURIComponent(nv.node_id)}/validate`, {
        method: 'POST', json: { caddyfile: editor.value },
      });
      showOut(true, '✓ ' + (r.message || 'Caddyfile 语法完全正确！'));
    } catch (err) {
      showOut(false, '✕ ' + err.message);
    }
  };

  host.querySelector('#cfSaveSync').onclick = async (e) => {
    const btn = e.currentTarget;
    btn.disabled = true; btn.textContent = '校验并同步生效中...';
    try {
      const res = await api(`/api/sites/nodes/${encodeURIComponent(nv.node_id)}/global-sync`, {
        method: 'POST',
        json: { caddyfile: editor.value },
      });
      const summary = `共同步 ${res.sites_count ?? 0} 个启用站点`
        + (res.deleted_count ? `，移除 ${res.deleted_count} 个` : '')
        + (res.kept_disabled_count ? `，保留 ${res.kept_disabled_count} 个已停用站点` : '');
      showOut(true, res.warn ? (`已同步保存（${summary}；节点提示：${res.warn}）`) : `✓ 已校验并双向同步生效（${summary}）！`);
      toast(`全局总配置已校验并同步（${summary}）`, 'ok');
      await onReload();
      scheduleFollowUpRefresh('sites-global-sync', onReload, [1800, 4500, 9000]);
    } catch (err) {
      btn.disabled = false; btn.textContent = '🚀 保存并生效';
      showOut(false, '✕ ' + err.message);
    }
  };
}

// =========================================================================
// Tab 3: Certificate Management (Cloudflare Token + Shared Wildcard Library)
// =========================================================================
function paintCertsPane(host, onReload) {
  host.innerHTML = `
    <div style="display:flex;flex-direction:column;gap:12px">
      <div class="card" style="margin:0">
        <div class="card-head">
          <div>
            <div class="card-title">☁️ Cloudflare API Token（全集群共享 · DNS-01 自动申请）</div>
            <div class="muted" style="font-size:11.5px;margin-top:2px">配置一次即可申请任意托管在 Cloudflare 的域名或泛域名（如 <code>*.example.com</code>）正式证书，免开 80 端口，到期前 30 天自动续期</div>
          </div>
          <span class="badge ${cachedCFTokenMeta.configured ? 'ok' : 'warn'}">${cachedCFTokenMeta.configured ? `✓ 已配置 (${esc(cachedCFTokenMeta.masked)})` : '未配置'}</span>
        </div>
        <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
          <input id="cmTokInp" type="text" class="input mono masked-secret" autocomplete="off" spellcheck="false" data-lpignore="true" data-1p-ignore="true" style="flex:1;min-width:260px" placeholder="${cachedCFTokenMeta.configured ? '已安全保存 Token；如需更换请粘贴新 Token' : '粘贴 Cloudflare API Token（权限：Zone:Zone:Read + Zone:DNS:Edit）'}">
          ${cachedCFTokenMeta.configured ? `<button class="btn sm secret-eye-btn" id="cmTokReveal" type="button" title="查看已保存的 Token">👁 查看</button>` : ''}
          <button class="btn sm" id="cmTokTest" type="button">🧪 测试 Token</button>
          <button class="btn sm primary" id="cmTokSave" type="button">💾 验证并保存</button>
          ${cachedCFTokenMeta.configured ? `<button class="btn sm danger" id="cmTokClear" type="button">🗑 清除</button>` : ''}
        </div>
        <div id="cmTokRevealBox" class="secret-reveal-box hidden"></div>
        <div id="cmTokOut" style="display:none;margin-top:8px;padding:8px 10px;border-radius:var(--ui-radius-sm);font-size:12px;white-space:pre-wrap"></div>
      </div>

      <div class="card" style="margin:0">
        <div class="card-head">
          <div>
            <div class="card-title">🔐 共享证书库（${cachedCerts.length} 张 · 建站时直接下拉选用）</div>
            <div class="muted" style="font-size:11.5px;margin-top:2px">推荐直接申请一张泛域名证书（如 <code>*.example.com, example.com</code>），同主域下所有网站直接下拉选中即可复用，续期时自动热重载所有关联机器</div>
          </div>
          <button class="btn sm primary" id="cmAddCert" type="button">＋ 申请 / 导入证书</button>
        </div>

        ${cachedCerts.length === 0 ? `
          <div class="empty" style="padding:22px">
            证书库暂无证书。在上方保存 Cloudflare API Token 后，点击「＋ 申请 / 导入证书」即可 20 秒拿到全球信任的泛域名证书。
          </div>
        ` : `
          <div class="table-wrap"><table class="table">
            <thead><tr><th>名称</th><th>覆盖域名</th><th>来源</th><th>签发者 / 有效期</th><th>关联站点</th><th>操作</th></tr></thead>
            <tbody>${cachedCerts.map(c => {
              const dayCls = c.days_left < 0 ? 'danger' : (c.days_left < 20 ? 'warn' : 'ok');
              const expDate = c.not_after && !String(c.not_after).startsWith('0001') ? String(c.not_after).slice(0, 10) : '-';
              return `
                <tr>
                  <td><strong>${esc(c.name)}</strong><div class="muted mono" style="font-size:10.5px">cert_${esc(c.id)}</div></td>
                  <td class="mono" style="font-size:12px;max-width:240px;word-break:break-all">${esc(c.domains)}</td>
                  <td><span class="badge ${c.source === 'cf_dns' ? 'ok' : 'accent'}">${c.source === 'cf_dns' ? '☁️ CF 自动续期' : '📜 手动导入'}</span></td>
                  <td>
                    <span class="badge ${dayCls}">${c.days_left < 0 ? `已过期 ${-c.days_left} 天` : `剩余 ${c.days_left} 天`}</span>
                    <div class="muted mono" style="font-size:11px;margin-top:2px">${esc(c.issuer || '-')} · 至 ${esc(expDate)}</div>
                  </td>
                  <td class="mono">${c.used_by || 0} 个网站</td>
                  <td>
                    <div class="btn-row" style="flex-wrap:wrap">
                      ${c.source === 'cf_dns' ? `<button class="btn sm cm-renew" data-id="${esc(c.id)}" data-name="${esc(c.name)}">🔄 立即续期</button>` : ''}
                      <button class="btn sm danger cm-del" data-id="${esc(c.id)}" data-name="${esc(c.name)}">🗑 删除</button>
                    </div>
                  </td>
                </tr>
              `;
            }).join('')}</tbody>
          </table></div>
        `}
      </div>
    </div>
  `;

  const tokOut = host.querySelector('#cmTokOut');
  const showTokOut = (ok, msg) => {
    tokOut.style.display = 'block';
    tokOut.style.background = ok ? 'rgba(34,197,94,0.12)' : 'rgba(239,68,68,0.12)';
    tokOut.style.border = ok ? '1px solid rgba(34,197,94,0.35)' : '1px solid rgba(239,68,68,0.4)';
    tokOut.style.color = ok ? 'var(--ui-ok)' : 'var(--ui-danger)';
    tokOut.textContent = msg;
  };

  const tokRevealBtn = host.querySelector('#cmTokReveal');
  const tokRevealBox = host.querySelector('#cmTokRevealBox');
  if (tokRevealBtn && tokRevealBox) {
    bindSecretReveal({
      button: tokRevealBtn,
      panel: tokRevealBox,
      idleLabel: '👁 查看',
      activeLabel: '🙈 隐藏',
      fetchValue: async () => {
        const r = await api('/api/sites/cf-token/reveal', { method: 'POST' });
        return r && r.token ? r.token : '';
      },
    });
  }

  host.querySelector('#cmTokTest').onclick = async (e) => {
    const btn = e.currentTarget; btn.disabled = true;
    showTokOut(true, '正在验证 Cloudflare API Token 权限...');
    try {
      const r = await api('/api/sites/cf-token/test', {
        method: 'POST', json: { token: host.querySelector('#cmTokInp').value.trim() },
      });
      const z = Array.isArray(r.zones) && r.zones.length ? r.zones.join('、') : '(未列出域名)';
      showTokOut(true, `✓ Token 有效（状态: ${r.status || 'active'}）！可自动签发证书的域名：${z}`);
    } catch (err) {
      showTokOut(false, '✕ 验证失败：' + err.message);
    } finally { btn.disabled = false; }
  };

  host.querySelector('#cmTokSave').onclick = async (e) => {
    const tok = host.querySelector('#cmTokInp').value.trim();
    if (!tok) { showTokOut(false, '请粘贴 Cloudflare API Token'); return; }
    const btn = e.currentTarget; btn.disabled = true; btn.textContent = '验证并保存中...';
    try {
      const r = await api('/api/sites/cf-token', { method: 'POST', json: { token: tok } });
      cachedCFTokenMeta = { configured: !!r.configured, masked: r.masked || '' };
      const z = Array.isArray(r.zones) && r.zones.length ? `（已识别域名：${r.zones.join('、')}）` : '';
      toast(`Cloudflare API Token 验证通过并已保存${z}`, 'ok');
      onReload();
    } catch (err) {
      btn.disabled = false; btn.textContent = '💾 验证并保存';
      showTokOut(false, '✕ ' + err.message);
    }
  };

  const clr = host.querySelector('#cmTokClear');
  if (clr) {
    clr.onclick = async () => {
      if (!confirm('确定清除已保存的 Cloudflare API Token 吗？')) return;
      try {
        await api('/api/sites/cf-token', { method: 'POST', json: { clear: true } });
        toast('已清除 Cloudflare API Token', 'ok');
        onReload();
      } catch (err) { toast(err.message, 'err'); }
    };
  }

  host.querySelector('#cmAddCert').onclick = () => openCreateCertModal(() => onReload());

  host.querySelectorAll('.cm-renew').forEach(btn => {
    btn.onclick = async () => {
      const orig = btn.textContent;
      btn.disabled = true; btn.textContent = '续期中...';
      try {
        const r = await api('/api/sites/certs/renew', { method: 'POST', json: { id: btn.dataset.id } });
        toast(`✓ 证书「${btn.dataset.name}」续期成功（已热重载 ${r.reloaded_nodes || 0} 台节点）！`, 'ok');
        onReload();
      } catch (err) {
        btn.disabled = false; btn.textContent = orig;
        toast('续期失败：' + err.message, 'err');
      }
    };
  });

  host.querySelectorAll('.cm-del').forEach(btn => {
    btn.onclick = async () => {
      if (!confirm(`确定删除证书「${btn.dataset.name}」吗？`)) return;
      try {
        await api(`/api/sites/certs?id=${encodeURIComponent(btn.dataset.id)}`, { method: 'DELETE' });
        toast('证书已删除', 'ok');
        onReload();
      } catch (err) { toast(err.message, 'err'); }
    };
  });
}

// =========================================================================
// Tab 4: Engine Settings Pane (inline, parallel to Sites / Global / Certs)
// =========================================================================
function paintSiteSettingsPane(host, nv, onSaved) {
  const st = nv.settings || {
    enabled: true, http_port: 80, https_port: 443, acme_email: '',
    auto_open_firewall: true, auto_fail2ban: true,
    disable_http3: false, pass_real_ip: true, global_directives: '',
  };
  const targetLabel = fmtNodeTarget(nv);

  host.innerHTML = `
    <div class="card" style="margin:0;max-width:780px">
      <div class="card-head">
        <div>
          <div class="card-title">⚙️ Caddy 引擎设置</div>
          <div class="muted" style="font-size:11.5px;margin-top:2px">以下全局端口、协议与默认代理策略仅作用于机器 <strong>${esc(targetLabel)}</strong>，与「📝 全局总配置」双向同步</div>
        </div>
        <div class="btn-row" style="flex-wrap:wrap">
          <span class="badge accent mono">HTTP :${st.http_port || 80} / HTTPS :${st.https_port || 443}</span>
          <span class="badge ${st.disable_http3 ? 'ok' : ''}">${st.disable_http3 ? '仅 HTTP/1.1 + HTTP/2' : 'HTTP/1.1 + H2 + H3'}</span>
        </div>
      </div>

      <div style="display:flex;flex-direction:column;gap:12px">
        <div class="form-grid">
          <label class="form-row"><span>HTTP 端口（默认 80）</span>
            <input id="spHttp" type="number" min="1" max="65535" class="input mono" value="${st.http_port || 80}">
          </label>
          <label class="form-row"><span>HTTPS 端口（默认 443）</span>
            <input id="spHttps" type="number" min="1" max="65535" class="input mono" value="${st.https_port || 443}">
          </label>
        </div>

        <label class="form-row"><span>证书通知邮箱（可选，用于 Let's Encrypt 免费证书）</span>
          <input id="spEmail" class="input mono" value="${esc(st.acme_email || '')}" placeholder="例如 you@example.com（可留空）">
        </label>

        <div class="check-grid">
          <label class="check-item">
            <input type="checkbox" id="spAutoFW" ${st.auto_open_firewall !== false ? 'checked' : ''}>
            <span>🛡️ 普通模式建站时自动放行端口</span>
          </label>
          <label class="check-item">
            <input type="checkbox" id="spAutoF2B" ${st.auto_fail2ban !== false ? 'checked' : ''}>
            <span>🛡️ 自动联动防火墙日志防扫</span>
          </label>
          <label class="check-item" title="关闭 QUIC / UDP 443，只使用 TCP HTTP/1.1 与 HTTP/2；可彻底避免重载 Caddy 时浏览器/代理卡在旧 QUIC 连接池">
            <input type="checkbox" id="spDisableH3" ${st.disable_http3 ? 'checked' : ''}>
            <span>🚫 关闭 HTTP/3（仅用 HTTP/1.1 + HTTP/2，重载更稳防卡死）</span>
          </label>
          <label class="check-item" title="自动为该机器所有包含 reverse_proxy 的站点注入 request_header X-Real-IP {client_ip}（已手写 X-Real-IP 的站点不重复添加；在全局 servers 里配置 trusted_proxies 后可自动穿透 CDN/代理取真实访客 IP）">
            <input type="checkbox" id="spPassRealIP" ${st.pass_real_ip !== false ? 'checked' : ''}>
            <span>🌐 反代站点默认透传真实 IP（<code>X-Real-IP</code>）</span>
          </label>
        </div>

        <details ${st.global_directives ? 'open' : ''}>
          <summary style="cursor:pointer;font-size:12px;color:var(--ui-text-2)">🔧 附加全局块 <code>{ ... }</code> 指令（高级，自动写入 Caddy 全局块且不影响站点列表管理）</summary>
          <textarea id="spGlobalDirs" class="input mono" rows="4" spellcheck="false" style="margin-top:6px;font-size:11.5px;white-space:pre" placeholder="例如：&#10;grace_period 5s&#10;servers {&#10;&#9;trusted_proxies static 10.66.0.0/16&#10;}">${esc(st.global_directives || '')}</textarea>
        </details>

        <div id="spOut" style="display:none;padding:8px 10px;border-radius:var(--ui-radius-sm);font-size:12px;white-space:pre-wrap"></div>

        <div class="btn-row" style="justify-content:flex-end">
          <button class="btn sm primary" id="spSave" type="button">💾 校验并同步到 ${esc(nv.alias || nv.node_id)}</button>
        </div>
      </div>
    </div>
  `;

  const outEl = host.querySelector('#spOut');
  const showSpErr = (msg) => {
    outEl.style.display = 'block';
    outEl.style.background = 'rgba(239,68,68,0.12)';
    outEl.style.border = '1px solid rgba(239,68,68,0.4)';
    outEl.style.color = 'var(--ui-danger)';
    outEl.textContent = msg;
  };
  host.querySelector('#spSave').onclick = async (e) => {
    outEl.style.display = 'none';
    const btn = e.currentTarget;
    const httpPort = Number(host.querySelector('#spHttp').value) || 0;
    const httpsPort = Number(host.querySelector('#spHttps').value) || 0;
    if (httpPort < 1 || httpPort > 65535 || httpsPort < 1 || httpsPort > 65535) {
      showSpErr('端口必须在 1 ~ 65535 之间');
      return;
    }
    const orig = btn.textContent;
    btn.disabled = true; btn.textContent = '校验并同步中...';
    try {
      const payload = {
        ...st,
        enabled: true,
        http_port: httpPort,
        https_port: httpsPort,
        acme_email: host.querySelector('#spEmail').value.trim(),
        auto_open_firewall: host.querySelector('#spAutoFW').checked,
        auto_fail2ban: host.querySelector('#spAutoF2B').checked,
        disable_http3: host.querySelector('#spDisableH3').checked,
        pass_real_ip: host.querySelector('#spPassRealIP').checked,
        global_directives: host.querySelector('#spGlobalDirs').value,
      };
      const res = await api(`/api/sites/nodes/${encodeURIComponent(nv.node_id)}/settings`, { method: 'POST', json: payload });
      if (res.warn) toast('已保存（节点提示: ' + res.warn + '）', 'info');
      else toast('引擎设置已校验并同步生效', 'ok');
      if (onSaved) onSaved();
    } catch (err) {
      btn.disabled = false; btn.textContent = orig;
      showSpErr('✕ ' + err.message);
      toast(err.message, 'err');
    }
  };
}

// =========================================================================
// Tab 5: Site Access Logs Pane (inline, right of Engine Settings)
// =========================================================================
function paintSiteLogsPane(host, nv) {
  const sitesList = Array.isArray(nv.sites) ? nv.sites : [];
  const domains = [...new Set(sitesList.flatMap(s => (s.domain || '').split(/[,\s]+/).map(x => x.trim()).filter(Boolean)))];
  const tzName = Intl.DateTimeFormat().resolvedOptions().timeZone || '本地时间';

  host.innerHTML = `
    <div class="compact-panel" style="padding:12px;display:flex;flex-direction:column;gap:10px">
      <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap">
        <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
          <select id="lgDomSel" class="input sm mono" style="min-width:190px">
            <option value="">全部站点域名</option>
            ${domains.map(d => `<option value="${esc(d)}">${esc(d)}</option>`).join('')}
          </select>
          <select id="lgTailSel" class="input sm mono" style="width:110px">
            <option value="100">最近 100 条</option>
            <option value="200" selected>最近 200 条</option>
            <option value="500">最近 500 条</option>
          </select>
          <span class="badge">🕒 本地时间 (${esc(tzName)})</span>
          <span id="lgPath" class="muted mono" style="font-size:11px"></span>
        </div>
        <div class="btn-row">
          <button class="btn sm" id="lgCopy" type="button">📋 复制</button>
          <button class="btn sm primary" id="lgRefresh" type="button" ${!nv.online ? 'disabled' : ''}>↻ 刷新日志</button>
        </div>
      </div>
      <pre id="lgPre" class="code-box" style="margin:0;min-height:340px;max-height:66vh;overflow:auto;font-size:11.5px;white-space:pre-wrap">加载中...</pre>
    </div>
  `;

  const pre = host.querySelector('#lgPre');
  const pathEl = host.querySelector('#lgPath');
  const load = async () => {
    if (!nv.online) {
      pre.textContent = '当前节点离线，无法读取实时日志。';
      return;
    }
    pre.textContent = '加载中...';
    try {
      const dom = host.querySelector('#lgDomSel').value;
      const tail = Number(host.querySelector('#lgTailSel').value) || 200;
      const r = await api(`/api/sites/nodes/${encodeURIComponent(nv.node_id)}/logs?domain=${encodeURIComponent(dom)}&tail=${tail}`);
      pathEl.textContent = r.path ? `文件: ${r.path}` : '';
      const lines = Array.isArray(r.lines) ? r.lines.map(formatLogLineLocalTime) : [];
      pre.textContent = lines.length ? lines.join('\n') : '暂无访问日志（请确保站点已开启访问日志并有访问流量）。';
      pre.scrollTop = pre.scrollHeight;
    } catch (err) {
      pre.textContent = '读取失败: ' + err.message;
    }
  };
  host.querySelector('#lgDomSel').onchange = load;
  host.querySelector('#lgTailSel').onchange = load;
  host.querySelector('#lgRefresh').onclick = load;
  host.querySelector('#lgCopy').onclick = () => copyText(pre.textContent || '');
  load();
}
