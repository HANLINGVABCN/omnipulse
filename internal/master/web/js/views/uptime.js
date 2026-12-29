import { api, closeModal, esc, showModal, syncHashRoute, toast } from '../api.js';

let uptimeSearch = '';
let uptimeFilter = 'all'; // 'all' | 'up' | 'partial' | 'down'

function fmtRelTime(iso) {
  if (!iso) return '-';
  const t = new Date(iso).getTime();
  if (!Number.isFinite(t)) return '-';
  const diff = Math.max(0, Math.floor((Date.now() - t) / 1000));
  if (diff < 60) return `${diff}秒前`;
  if (diff < 3600) return `${Math.floor(diff / 60)}分前`;
  if (diff < 86400) return `${Math.floor(diff / 3600)}小时前`;
  return `${Math.floor(diff / 86400)}天前`;
}

function statusPill(status) {
  switch (status) {
    case 'up': return '<span class="badge ok">● 全网可达</span>';
    case 'partial': return '<span class="badge warn">⚠ 部分阻断</span>';
    case 'down': return '<span class="badge danger">✕ 不可达</span>';
    default: return '<span class="badge">⏳ 待首测</span>';
  }
}

function sslBadge(days, exp) {
  if (days == null || days < 0) return '';
  const cls = days <= 3 ? 'danger' : days <= 14 ? 'warn' : 'ok';
  const tip = exp ? `过期时间: ${exp}` : '';
  return `<span class="badge ${cls} mono" title="${esc(tip)}">🔒 SSL ${days}天</span>`;
}

function renderLatencySparkline(points) {
  const okPts = (points || []).filter(p => p.ok && p.latency_ms > 0).slice(0, 60).reverse();
  if (okPts.length < 2) return '<div class="muted" style="font-size:12px;padding:12px 0">暂无足够延迟采样点</div>';
  const W = 520, H = 110, pad = 12;
  const maxY = Math.max(...okPts.map(p => p.latency_ms), 50) * 1.15;
  const coords = okPts.map((p, i) => {
    const x = pad + (i / (okPts.length - 1)) * (W - pad * 2);
    const y = pad + (1 - Math.min(1, p.latency_ms / maxY)) * (H - pad * 2);
    return [x, y];
  });
  const line = coords.map(([x, y], i) => `${i === 0 ? 'M' : 'L'}${x.toFixed(1)},${y.toFixed(1)}`).join(' ');
  const area = `${line} L${coords[coords.length - 1][0].toFixed(1)},${(H - pad).toFixed(1)} L${coords[0][0].toFixed(1)},${(H - pad).toFixed(1)} Z`;
  return `
    <svg class="probe-chart-svg" viewBox="0 0 ${W} ${H}" preserveAspectRatio="none" style="height:110px">
      <line x1="${pad}" y1="${H - pad}" x2="${W - pad}" y2="${H - pad}" stroke="var(--ui-border)" stroke-width="1" />
      <text x="${pad + 2}" y="${pad + 8}" fill="var(--ui-muted)" font-size="9.5" font-family="var(--ui-mono)">${Math.round(maxY)}ms</text>
      <path d="${area}" fill="var(--ui-accent-soft)" />
      <path d="${line}" fill="none" stroke="var(--ui-accent)" stroke-width="2" stroke-linejoin="round" />
    </svg>
  `;
}

export async function renderUptimeView(container) {
  syncHashRoute('uptime');
  const data = await api('/api/uptime/matrix');
  const rows = Array.isArray(data.monitors) ? data.monitors : [];
  const sources = Array.isArray(data.probe_sources) ? data.probe_sources : [];
  const aliasMap = Object.fromEntries(sources.map(s => [s.node_id, s.alias || s.node_id]));

  const upCount = rows.filter(r => r.status === 'up').length;
  const partialCount = rows.filter(r => r.status === 'partial').length;
  const downCount = rows.filter(r => r.status === 'down').length;
  const sslWarnCount = rows.filter(r => r.ssl_days_left >= 0 && r.ssl_days_left <= (r.monitor?.ssl_warn_days || 14)).length;

  container.innerHTML = `
    <div class="page-head">
      <div>
        <div class="page-title">站点与端口监测</div>
        <div class="page-desc">使用集群多地域节点定时检测网站可访问性、SSL 证书到期天数与 TCP 端口连通性；支持一键导入已有「网站托管」站点与「代理协议」端口</div>
      </div>
      <div class="btn-row">
        <button id="btnUptimeRef" class="btn sm">↻ 刷新</button>
        <button id="btnUptimeDiscover" class="btn sm">⚡ 一键导入站点/端口</button>
        <button id="btnUptimeAdd" class="btn primary">+ 新建监测项</button>
      </div>
    </div>

    <div class="kpi-strip">
      <div class="kpi-cell"><span class="kpi-k">监测目标</span><span class="kpi-v">${rows.length}</span></div>
      <div class="kpi-cell"><span class="kpi-k">全网可达</span><span class="kpi-v" style="color:var(--ui-ok)">${upCount}</span></div>
      <div class="kpi-cell"><span class="kpi-k">部分阻断</span><span class="kpi-v" style="color:${partialCount > 0 ? 'var(--ui-warn)' : 'var(--ui-muted)'}">${partialCount}</span></div>
      <div class="kpi-cell"><span class="kpi-k">全局失联</span><span class="kpi-v" style="color:${downCount > 0 ? 'var(--ui-danger)' : 'var(--ui-muted)'}">${downCount}</span></div>
      <div class="kpi-cell"><span class="kpi-k">SSL 临期</span><span class="kpi-v" style="color:${sslWarnCount > 0 ? 'var(--ui-warn)' : 'var(--ui-ok)'}">${sslWarnCount}</span></div>
    </div>

    <div class="nodes-toolbar" style="margin-top:12px">
      <div class="nodes-toolbar-left">
        <div class="nodes-search-box">
          <svg width="13.5" height="13.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/></svg>
          <input id="uptimeSearchInput" class="input" placeholder="筛选名称或目标地址..." value="${esc(uptimeSearch)}" />
        </div>
        <div class="filter-pills">
          <button type="button" class="filter-pill ${uptimeFilter === 'all' ? 'active' : ''}" data-uf="all">全部 <span class="pill-cnt">${rows.length}</span></button>
          <button type="button" class="filter-pill ${uptimeFilter === 'up' ? 'active' : ''}" data-uf="up">正常 <span class="pill-cnt">${upCount}</span></button>
          <button type="button" class="filter-pill ${uptimeFilter === 'partial' ? 'active' : ''}" data-uf="partial">部分阻断 <span class="pill-cnt">${partialCount}</span></button>
          <button type="button" class="filter-pill ${uptimeFilter === 'down' ? 'active' : ''}" data-uf="down">失联 <span class="pill-cnt">${downCount}</span></button>
        </div>
      </div>
      <div class="nodes-toolbar-right">
        <span class="muted" style="font-size:12px">可用探针源：<strong>${sources.filter(s => s.online).length}</strong> / ${sources.length}</span>
      </div>
    </div>

    <div id="uptimeListHost"></div>
  `;

  const listHost = container.querySelector('#uptimeListHost');

  const openDiscoverModal = async () => {
    const card = showModal(`
      <div style="display:flex;align-items:center;justify-content:space-between;gap:8px">
        <h3 style="margin:0">⚡ 一键导入已有站点与代理端口</h3>
        <button type="button" class="btn sm" id="udClose">✕</button>
      </div>
      <div class="muted" style="font-size:12px;margin-top:4px">自动扫描「网站托管」中的在线站点与「代理协议」中的 TCP 端口，导入后默认由全网在线节点多点监测。</div>
      <div id="udBody" class="muted" style="padding:18px 0">正在扫描集群站点与代理端口…</div>
    `);
    card.style.maxWidth = '680px';
    card.querySelector('#udClose').onclick = closeModal;
    const body = card.querySelector('#udBody');
    try {
      const res = await api('/api/uptime/discover');
      const items = Array.isArray(res.items) ? res.items : [];
      if (items.length === 0) {
        body.innerHTML = `<div class="empty-state" style="padding:16px">暂未发现可导入的托管站点或 TCP 代理端口；可先前往「网站托管」/「代理协议」配置，或点击「+ 新建监测项」手动添加。</div>`;
        return;
      }
      const siteItems = items.filter(x => x.source === 'site');
      const proxyItems = items.filter(x => x.source === 'proxy');
      const renderGroup = (title, list) => {
        if (!list.length) return '';
        return `
          <div style="margin-top:10px">
            <div style="font-size:12px;font-weight:600;margin-bottom:6px">${title} (${list.length})</div>
            <div style="display:flex;flex-direction:column;gap:6px;max-height:210px;overflow:auto">
              ${list.map(it => {
                const idx = items.indexOf(it);
                return `
                  <label class="check-item" style="justify-content:space-between;opacity:${it.already_monitored ? '0.6' : '1'}">
                    <span style="display:inline-flex;align-items:center;gap:8px;min-width:0">
                      <input type="checkbox" class="ud-chk" data-idx="${idx}" ${it.already_monitored ? '' : 'checked'} />
                      <span style="min-width:0">
                        <strong style="font-size:12.5px">${esc(it.name)}</strong>
                        <span class="muted mono" style="font-size:11px;margin-left:6px">${esc(it.target)}</span>
                      </span>
                    </span>
                    <span style="display:inline-flex;gap:5px;flex-shrink:0">
                      <span class="badge mono">${esc(it.kind.toUpperCase())}</span>
                      ${it.already_monitored ? '<span class="badge ok">已监测</span>' : ''}
                    </span>
                  </label>
                `;
              }).join('')}
            </div>
          </div>
        `;
      };
      body.style.padding = '0';
      body.style.color = '';
      body.innerHTML = `
        ${renderGroup('🌐 来自「网站托管」（HTTPS + SSL 证书）', siteItems)}
        ${renderGroup('🚀 来自「代理协议」（TCP 多地连通性）', proxyItems)}
        <div class="btn-row" style="justify-content:space-between;margin-top:14px">
          <div class="btn-row" style="gap:6px">
            <button type="button" class="btn sm" id="udSelNew">全选未导入</button>
            <button type="button" class="btn sm" id="udSelNone">取消全选</button>
          </div>
          <div class="btn-row" style="gap:6px">
            <button type="button" class="btn sm" id="udCancel">取消</button>
            <button type="button" class="btn sm primary" id="udSubmit">⚡ 导入选中项并探测</button>
          </div>
        </div>
      `;
      body.querySelector('#udCancel').onclick = closeModal;
      body.querySelector('#udSelNew').onclick = () => {
        body.querySelectorAll('.ud-chk').forEach(c => {
          const it = items[Number(c.dataset.idx)];
          c.checked = !!(it && !it.already_monitored);
        });
      };
      body.querySelector('#udSelNone').onclick = () => {
        body.querySelectorAll('.ud-chk').forEach(c => { c.checked = false; });
      };
      body.querySelector('#udSubmit').onclick = async () => {
        const picked = Array.from(body.querySelectorAll('.ud-chk:checked')).map(c => items[Number(c.dataset.idx)]).filter(Boolean);
        if (picked.length === 0) {
          toast('请至少勾选一项要导入的目标', 'err');
          return;
        }
        const btn = body.querySelector('#udSubmit');
        btn.disabled = true;
        btn.textContent = '导入中…';
        try {
          const out = await api('/api/uptime/import', {
            method: 'POST',
            json: {
              items: picked.map(it => ({ name: it.name, kind: it.kind, target: it.target, probe_nodes: ['all'] })),
            },
          });
          toast(`已导入 ${out.created || 0} 项监测目标${out.skipped ? `（跳过 ${out.skipped} 项重复）` : ''}，正在执行首次多点探测`, 'ok');
          closeModal();
          await renderUptimeView(container);
        } catch (err) {
          btn.disabled = false;
          btn.textContent = '⚡ 导入选中项并探测';
          toast(err.message || '导入失败', 'err');
        }
      };
    } catch (err) {
      body.innerHTML = `<div class="callout-danger">${esc(err.message || '扫描失败')}</div>`;
    }
  };

  const openMonitorModal = (existing = null) => {
    const m = existing || {
      name: '',
      kind: 'https',
      target: '',
      method: 'GET',
      expected_status: 0,
      keyword: '',
      insecure_skip_verify: false,
      timeout_sec: 8,
      interval_sec: 60,
      ssl_warn_days: 14,
      probe_nodes: ['all'],
      enabled: true,
      fail_threshold: 2,
      notify_recovery: true,
    };
    const isAll = Array.isArray(m.probe_nodes) && m.probe_nodes.length === 1 && m.probe_nodes[0] === 'all';
    const picked = new Set(Array.isArray(m.probe_nodes) ? m.probe_nodes : ['master']);

    const card = showModal(`
      <div style="display:flex;align-items:center;justify-content:space-between;gap:8px">
        <h3 style="margin:0">${existing ? '编辑监测项' : '新建站点 / 端口监测项'}</h3>
        <button type="button" class="btn sm" id="umCloseTop">✕</button>
      </div>
      <div class="form-grid" style="margin-top:6px">
        <div class="form-row">
          <label>名称</label>
          <input id="umName" class="input" placeholder="例：反代主站 / 台湾家宽端口" value="${esc(m.name)}" />
        </div>
        <div class="form-row">
          <label>协议类型</label>
          <select id="umKind" class="input">
            <option value="https" ${m.kind === 'https' ? 'selected' : ''}>HTTPS（含 SSL 证书监测）</option>
            <option value="http" ${m.kind === 'http' ? 'selected' : ''}>HTTP 网页监测</option>
            <option value="tcp" ${m.kind === 'tcp' ? 'selected' : ''}>TCP 端口连通性监测</option>
          </select>
        </div>
      </div>
      <div class="form-row">
        <label>目标地址（HTTP(S) 填 URL，TCP 填 host:port）</label>
        <input id="umTarget" class="input mono" placeholder="https://example.com 或 1.2.3.4:443" value="${esc(m.target)}" />
      </div>
      <div class="form-grid" id="umHttpFields" style="${m.kind === 'tcp' ? 'display:none' : ''}">
        <div class="form-row">
          <label>请求方法 / 期望状态码 (0=2xx~3xx)</label>
          <div style="display:flex;gap:8px">
            <select id="umMethod" class="input" style="width:110px">
              <option value="GET" ${m.method !== 'HEAD' ? 'selected' : ''}>GET</option>
              <option value="HEAD" ${m.method === 'HEAD' ? 'selected' : ''}>HEAD</option>
            </select>
            <input id="umStatus" class="input mono" type="number" min="0" max="599" value="${m.expected_status || 0}" placeholder="0" />
          </div>
        </div>
        <div class="form-row">
          <label>响应关键字（可选）</label>
          <input id="umKeyword" class="input" placeholder="响应正文需包含的文本" value="${esc(m.keyword || '')}" />
        </div>
      </div>
      <div class="form-grid">
        <div class="form-row">
          <label>探测间隔（秒） / 超时（秒）</label>
          <div style="display:flex;gap:8px">
            <input id="umInterval" class="input mono" type="number" min="30" max="86400" value="${m.interval_sec || 60}" />
            <input id="umTimeout" class="input mono" type="number" min="2" max="15" value="${m.timeout_sec || 8}" />
          </div>
        </div>
        <div class="form-row">
          <label>连续失败告警次数 / SSL 临期提醒(天)</label>
          <div style="display:flex;gap:8px">
            <input id="umFailTh" class="input mono" type="number" min="1" max="10" value="${m.fail_threshold || 2}" />
            <input id="umSslDays" class="input mono" type="number" min="0" max="90" value="${m.ssl_warn_days ?? 14}" />
          </div>
        </div>
      </div>
      <div class="form-row">
        <label>探测节点（多地同时检测可快速发现单线异常）</label>
        <div class="op-check-grid">
          <label class="op-check-chip"><input type="checkbox" id="umAllNodes" ${isAll ? 'checked' : ''} /> <span>🌐 全部在线节点</span></label>
          ${sources.map(s => `
            <label class="op-check-chip">
              <input type="checkbox" class="um-node-chk" value="${esc(s.node_id)}" ${(!isAll && picked.has(s.node_id)) ? 'checked' : ''} ${isAll ? 'disabled' : ''} />
              <span class="status-dot ${s.online ? 'online' : 'danger'}"></span>
              <span>${esc(s.alias || s.node_id)}</span>
            </label>
          `).join('')}
        </div>
      </div>
      <div style="display:flex;flex-wrap:wrap;gap:14px;font-size:12.5px">
        <label style="display:inline-flex;align-items:center;gap:6px;cursor:pointer"><input type="checkbox" id="umEnabled" ${m.enabled ? 'checked' : ''} /> 启用定时拨测</label>
        <label style="display:inline-flex;align-items:center;gap:6px;cursor:pointer"><input type="checkbox" id="umNotifyRec" ${m.notify_recovery !== false ? 'checked' : ''} /> 故障恢复后通知</label>
        <label style="display:inline-flex;align-items:center;gap:6px;cursor:pointer"><input type="checkbox" id="umInsecure" ${m.insecure_skip_verify ? 'checked' : ''} /> 忽略自签 TLS 证书校验</label>
      </div>
      <div class="btn-row" style="justify-content:flex-end;margin-top:8px">
        <button type="button" class="btn sm" id="umCancel">取消</button>
        <button type="button" class="btn sm primary" id="umSave">保存监测项</button>
      </div>
    `);
    card.style.maxWidth = '640px';
    card.querySelector('#umCloseTop').onclick = closeModal;
    card.querySelector('#umCancel').onclick = closeModal;
    const kindSel = card.querySelector('#umKind');
    const httpBox = card.querySelector('#umHttpFields');
    kindSel.onchange = () => {
      httpBox.style.display = kindSel.value === 'tcp' ? 'none' : '';
    };
    const allChk = card.querySelector('#umAllNodes');
    allChk.onchange = () => {
      card.querySelectorAll('.um-node-chk').forEach(c => { c.disabled = allChk.checked; });
    };
    card.querySelector('#umSave').onclick = async () => {
      const name = card.querySelector('#umName').value.trim();
      const target = card.querySelector('#umTarget').value.trim();
      if (!name || !target) {
        toast('请填写名称和目标地址', 'err');
        return;
      }
      const probeNodes = allChk.checked
        ? ['all']
        : Array.from(card.querySelectorAll('.um-node-chk:checked')).map(c => c.value);
      if (probeNodes.length === 0) {
        toast('请至少选择一个探针源节点', 'err');
        return;
      }
      const payload = {
        name,
        kind: kindSel.value,
        target,
        method: card.querySelector('#umMethod').value,
        expected_status: Number(card.querySelector('#umStatus').value) || 0,
        keyword: card.querySelector('#umKeyword').value.trim(),
        insecure_skip_verify: !!card.querySelector('#umInsecure').checked,
        timeout_sec: Number(card.querySelector('#umTimeout').value) || 8,
        interval_sec: Number(card.querySelector('#umInterval').value) || 60,
        ssl_warn_days: Number(card.querySelector('#umSslDays').value) || 0,
        fail_threshold: Number(card.querySelector('#umFailTh').value) || 2,
        probe_nodes: probeNodes,
        enabled: !!card.querySelector('#umEnabled').checked,
        notify_recovery: !!card.querySelector('#umNotifyRec').checked,
      };
      try {
        if (existing) {
          await api(`/api/uptime/monitors/${encodeURIComponent(existing.id)}`, { method: 'PUT', json: payload });
          toast('拨测项已更新', 'ok');
        } else {
          await api('/api/uptime/monitors', { method: 'POST', json: payload });
          toast('拨测项已创建，正在执行首次多点探测…', 'ok');
        }
        closeModal();
        await renderUptimeView(container);
      } catch (err) {
        toast(err.message || '保存失败', 'err');
      }
    };
  };

  const openHistoryModal = async (mon) => {
    const card = showModal(`
      <div style="display:flex;align-items:center;justify-content:space-between;gap:8px">
        <h3 style="margin:0">📈 拨测历史 · ${esc(mon.name)}</h3>
        <button type="button" class="btn sm" id="uhClose">✕</button>
      </div>
      <div class="muted mono" style="font-size:12px">${esc(mon.kind.toUpperCase())} · ${esc(mon.target)}</div>
      <div id="uhBody" class="muted" style="padding:18px 0">正在加载最近 24 小时记录…</div>
    `);
    card.style.maxWidth = '760px';
    card.querySelector('#uhClose').onclick = closeModal;
    const body = card.querySelector('#uhBody');
    try {
      const res = await api(`/api/uptime/monitors/${encodeURIComponent(mon.id)}/history?range=24h`);
      const hist = Array.isArray(res.history) ? res.history : [];
      body.style.padding = '0';
      body.style.color = '';
      body.innerHTML = `
        <div class="card" style="margin:8px 0">${renderLatencySparkline(hist)}</div>
        <div class="table-wrap" style="max-height:340px;overflow:auto">
          <table class="nodes-table">
            <thead><tr><th>时间</th><th>探针源</th><th>结果</th><th>耗时</th><th>状态/详情</th></tr></thead>
            <tbody>
              ${hist.slice(0, 80).map(h => `
                <tr>
                  <td class="mono muted" style="font-size:11.5px;white-space:nowrap">${esc(new Date(h.checked_at).toLocaleString('zh-CN', { hour12: false }))}</td>
                  <td>${esc(aliasMap[h.node_id] || h.node_id)}</td>
                  <td>${h.ok ? '<span class="badge ok">可达</span>' : '<span class="badge danger">失败</span>'}</td>
                  <td class="mono">${h.latency_ms}ms</td>
                  <td class="mono" style="font-size:11.5px">${h.ok ? (h.status_code ? `HTTP ${h.status_code}` : 'TCP OK') : esc(h.error_msg || '失败')}</td>
                </tr>
              `).join('')}
            </tbody>
          </table>
        </div>
      `;
    } catch (err) {
      body.innerHTML = `<div class="callout-danger">${esc(err.message || '加载失败')}</div>`;
    }
  };

  const paintList = () => {
    const q = uptimeSearch.trim().toLowerCase();
    const filtered = rows.filter(r => {
      if (uptimeFilter !== 'all' && r.status !== uptimeFilter) return false;
      if (q) {
        const hay = `${r.monitor?.name || ''} ${r.monitor?.target || ''} ${r.monitor?.kind || ''}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    if (filtered.length === 0) {
      listHost.innerHTML = `
        <div class="card empty-state">
          <div>${rows.length === 0 ? '暂无监测目标；可直接一键导入已有「网站托管」站点与「代理协议」端口，或手动新建。' : '没有匹配的监测项'}</div>
          ${rows.length === 0 ? `<div class="btn-row" style="margin-top:8px"><button type="button" class="btn sm primary" id="btnUptimeEmptyDiscover">⚡ 一键导入已有站点 / 代理端口</button><button type="button" class="btn sm" id="btnUptimeEmptyAdd">+ 手动新建</button></div>` : ''}
        </div>`;
      const b1 = listHost.querySelector('#btnUptimeEmptyDiscover');
      if (b1) b1.onclick = () => openDiscoverModal();
      const b2 = listHost.querySelector('#btnUptimeEmptyAdd');
      if (b2) b2.onclick = () => openMonitorModal(null);
      return;
    }

    listHost.innerHTML = `
      <div class="uptime-grid">
        ${filtered.map(r => {
          const m = r.monitor;
          const cells = r.cells || {};
          const cellEntries = Object.entries(cells);
          const avail = r.avail_24h_pct >= 0 ? `${r.avail_24h_pct.toFixed(1)}%` : '-';
          const availCls = r.avail_24h_pct >= 99 ? 'ok' : r.avail_24h_pct >= 90 ? 'warn' : (r.avail_24h_pct >= 0 ? 'danger' : '');
          return `
            <div class="card uptime-card ${r.status === 'partial' ? 'is-partial' : r.status === 'down' ? 'is-down' : ''}">
              <div class="card-head" style="align-items:flex-start">
                <div style="min-width:0">
                  <div style="display:flex;align-items:center;gap:7px;flex-wrap:wrap">
                    <strong style="font-size:14px">${esc(m.name)}</strong>
                    <span class="badge mono">${esc(m.kind.toUpperCase())}</span>
                    ${statusPill(r.status)}
                    ${!m.enabled ? '<span class="badge">已暂停</span>' : ''}
                    ${sslBadge(r.ssl_days_left, r.ssl_expires)}
                  </div>
                  <div class="muted mono" style="font-size:12px;margin-top:3px;word-break:break-all">${esc(m.target)}</div>
                </div>
                <div class="btn-row" style="flex-shrink:0">
                  <button type="button" class="btn sm primary" data-uact="check" data-id="${esc(m.id)}">⚡ 立即测</button>
                  <button type="button" class="btn sm" data-uact="history" data-id="${esc(m.id)}">📈 历史</button>
                  <button type="button" class="btn sm" data-uact="edit" data-id="${esc(m.id)}">编辑</button>
                  <button type="button" class="btn sm danger" data-uact="del" data-id="${esc(m.id)}">删除</button>
                </div>
              </div>

              <div class="uptime-summary-bar">
                <span>24h 可用率 <strong class="mono ${availCls ? 'tone-' + availCls : ''}">${avail}</strong></span>
                <span>平均耗时 <strong class="mono">${r.avg_latency > 0 ? r.avg_latency + 'ms' : '-'}</strong></span>
                <span>探针可达 <strong class="mono">${r.ok_nodes}/${r.ok_nodes + r.fail_nodes}</strong></span>
                <span>周期 <strong class="mono">${m.interval_sec}s</strong></span>
              </div>

              <div class="uptime-matrix-cells">
                ${cellEntries.length === 0 ? `<div class="muted" style="font-size:12px">等待首次探测结果…</div>` : cellEntries.map(([nid, c]) => {
                  const nName = aliasMap[nid] || nid;
                  const tip = c.ok
                    ? `${nName}: 可达 · ${c.latency_ms}ms · ${fmtRelTime(c.checked_at)}`
                    : `${nName}: 失败 (${c.error_msg || '超时'}) · ${fmtRelTime(c.checked_at)}`;
                  return `
                    <div class="uptime-cell ${c.ok ? 'is-ok' : 'is-fail'}" title="${esc(tip)}">
                      <span class="status-dot ${c.ok ? 'online' : 'danger'}"></span>
                      <span class="uc-name">${esc(nName)}</span>
                      <span class="uc-val mono">${c.ok ? `${c.latency_ms}ms` : '阻断/超时'}</span>
                    </div>
                  `;
                }).join('')}
              </div>
            </div>
          `;
        }).join('')}
      </div>
    `;

    listHost.querySelectorAll('[data-uact]').forEach(btn => {
      btn.onclick = async () => {
        const id = btn.dataset.id;
        const act = btn.dataset.uact;
        const row = rows.find(x => x.monitor && x.monitor.id === id);
        if (!row) return;
        if (act === 'check') {
          btn.disabled = true;
          btn.textContent = '探测中…';
          try {
            await api(`/api/uptime/monitors/${encodeURIComponent(id)}/check`, { method: 'POST' });
            toast('多点探测已完成', 'ok');
            await renderUptimeView(container);
          } catch (err) {
            toast(err.message || '探测失败', 'err');
            btn.disabled = false;
            btn.textContent = '⚡ 立即测';
          }
        } else if (act === 'history') {
          openHistoryModal(row.monitor);
        } else if (act === 'edit') {
          openMonitorModal(row.monitor);
        } else if (act === 'del') {
          if (!confirm(`确定删除拨测项「${row.monitor.name}」及其历史记录？`)) return;
          await api(`/api/uptime/monitors/${encodeURIComponent(id)}`, { method: 'DELETE' });
          toast('拨测项已删除', 'ok');
          await renderUptimeView(container);
        }
      };
    });
  };

  paintList();

  container.querySelector('#btnUptimeRef').onclick = () => renderUptimeView(container);
  container.querySelector('#btnUptimeDiscover').onclick = () => openDiscoverModal();
  container.querySelector('#btnUptimeAdd').onclick = () => openMonitorModal(null);
  container.querySelector('#uptimeSearchInput').oninput = (e) => {
    uptimeSearch = e.target.value;
    paintList();
  };
  container.querySelectorAll('[data-uf]').forEach(btn => {
    btn.onclick = () => {
      uptimeFilter = btn.dataset.uf;
      container.querySelectorAll('[data-uf]').forEach(b => b.classList.toggle('active', b.dataset.uf === uptimeFilter));
      paintList();
    };
  });
}
