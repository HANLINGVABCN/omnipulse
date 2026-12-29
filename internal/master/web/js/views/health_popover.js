import { api, copyText, esc, navigateTo, toast } from '../api.js';

function fmtRelShort(iso) {
  if (!iso) return '未检测';
  const t = new Date(iso).getTime();
  if (!Number.isFinite(t) || t <= 0) return '未检测';
  const sec = Math.max(0, Math.floor((Date.now() - t) / 1000));
  if (sec < 5) return '刚刚';
  if (sec < 60) return `${sec}秒前`;
  if (sec < 3600) return `${Math.floor(sec / 60)}分前`;
  return `${Math.floor(sec / 3600)}小时前`;
}

function dotClass(status) {
  if (status === 'ok') return 'is-green';
  if (status === 'error') return 'is-red';
  if (status === 'pending') return 'is-amber';
  return 'is-muted';
}

function statusPillHTML(status, okLabel = '可用') {
  if (status === 'ok') return `<span class="badge ok">● ${okLabel}</span>`;
  if (status === 'error') return '<span class="badge danger">● 异常</span>';
  if (status === 'pending') return '<span class="badge warn">⏳ 检测中</span>';
  return '<span class="badge">○ 停用</span>';
}

let activePopoverEl = null;
let activePopoverCleanup = null;

export function closeHealthPopover() {
  if (activePopoverCleanup) {
    try { activePopoverCleanup(); } catch {}
    activePopoverCleanup = null;
  }
  if (activePopoverEl) {
    activePopoverEl.remove();
    activePopoverEl = null;
  }
}

/**
 * Attaches an interactive hover / touch-hold availability popover to a stat-card entry.
 * - Hovering (or touch long-press / tapping the preview icon) reveals a crisp row-by-row list
 *   with glowing green/red dots on the right side without leaving the current page.
 * - Clicking the stat card enters the full availability monitor view.
 */
export function bindHealthHoverPopover(cardEl, {
  title,
  getItems,
  getSummary,
  getRefreshing,
  renderRow,
  onRecheckAll,
  onOpenFull,
}) {
  if (!cardEl) return;

  let closeTimer = null;
  let holdTimer = null;
  let holdOpened = false;

  const cancelClose = () => {
    if (closeTimer) {
      clearTimeout(closeTimer);
      closeTimer = null;
    }
  };

  const scheduleClose = () => {
    cancelClose();
    closeTimer = setTimeout(() => closeHealthPopover(), 210);
  };

  const positionPopover = (pop) => {
    const rect = cardEl.getBoundingClientRect();
    const vw = window.innerWidth || 1280;
    const vh = window.innerHeight || 800;
    const width = Math.min(390, Math.max(300, vw - 24));
    pop.style.width = `${width}px`;

    let left = rect.right - width;
    if (left < 12) left = Math.max(12, rect.left);
    if (left + width > vw - 12) left = Math.max(12, vw - width - 12);

    const spaceBelow = vh - rect.bottom - 14;
    const spaceAbove = rect.top - 14;
    if (spaceBelow >= 220 || spaceBelow >= spaceAbove) {
      pop.style.top = `${Math.round(rect.bottom + 8)}px`;
      pop.style.bottom = 'auto';
      pop.style.maxHeight = `${Math.max(200, Math.min(440, spaceBelow))}px`;
    } else {
      pop.style.bottom = `${Math.round(vh - rect.top + 8)}px`;
      pop.style.top = 'auto';
      pop.style.maxHeight = `${Math.max(200, Math.min(440, spaceAbove))}px`;
    }
    pop.style.left = `${Math.round(left)}px`;
  };

  const paintPopoverInner = (pop) => {
    const items = getItems() || [];
    const sum = getSummary() || {};
    const refreshing = !!getRefreshing();
    const okCnt = Number(sum.ok || 0);
    const errCnt = Number(sum.error || 0);
    const totalCnt = items.length;

    pop.innerHTML = `
      <div class="hp-head">
        <div class="hp-title-wrap">
          <span class="hp-title">${esc(title)}</span>
          <span class="hp-counts mono">
            <span class="hp-cnt-ok">● ${okCnt}</span>
            ${errCnt > 0 ? `<span class="hp-cnt-err">● ${errCnt}</span>` : ''}
            <span class="muted">/ ${totalCnt}</span>
          </span>
        </div>
        <button type="button" class="btn sm hp-recheck-btn" title="立即重新检测全部">${refreshing ? '⏳' : '↻ 复测'}</button>
      </div>
      <div class="hp-list">
        ${totalCnt === 0 ? `<div class="hp-empty muted">暂无已配置项目</div>` : items.map(it => {
          const row = renderRow(it);
          return `
            <div class="hp-row ${it.status === 'error' ? 'is-error' : ''}" data-hp-href="${esc(row.href || '')}" title="${esc(row.tip || '')}">
              <div class="hp-row-main">
                <span class="hp-row-name mono">${esc(row.name)}</span>
                ${row.sub ? `<span class="hp-row-sub">${esc(row.sub)}</span>` : ''}
              </div>
              <div class="hp-row-right">
                <span class="hp-row-meta mono ${it.status === 'error' ? 'is-err' : ''}">${esc(row.meta || '')}</span>
                <span class="hp-dot ${dotClass(it.status)}" aria-label="${esc(it.status)}"></span>
              </div>
            </div>
          `;
        }).join('')}
      </div>
      <div class="hp-foot">
        <button type="button" class="hp-foot-btn">点击查看详细监控数据 →</button>
      </div>
    `;

    const recheckBtn = pop.querySelector('.hp-recheck-btn');
    if (recheckBtn) {
      recheckBtn.onclick = async (e) => {
        e.stopPropagation();
        recheckBtn.disabled = true;
        recheckBtn.textContent = '⏳ 检测中';
        try {
          await onRecheckAll();
          if (activePopoverEl === pop) paintPopoverInner(pop);
        } catch (err) {
          toast(err.message || '检测失败', 'err');
          if (activePopoverEl === pop) paintPopoverInner(pop);
        }
      };
    }

    pop.querySelectorAll('.hp-row').forEach(rowEl => {
      rowEl.onclick = (e) => {
        e.stopPropagation();
        const href = rowEl.dataset.hpHref;
        closeHealthPopover();
        if (href) navigateTo(href.replace(/^\/+/, ''));
        else if (onOpenFull) onOpenFull();
      };
    });

    const footBtn = pop.querySelector('.hp-foot-btn');
    if (footBtn) {
      footBtn.onclick = (e) => {
        e.stopPropagation();
        closeHealthPopover();
        if (onOpenFull) onOpenFull();
      };
    }
  };

  const openPopover = () => {
    cancelClose();
    if (activePopoverEl && activePopoverEl._owner === cardEl) {
      paintPopoverInner(activePopoverEl);
      positionPopover(activePopoverEl);
      return;
    }
    closeHealthPopover();

    const pop = document.createElement('div');
    pop.className = 'health-popover';
    pop._owner = cardEl;
    paintPopoverInner(pop);
    document.body.appendChild(pop);
    positionPopover(pop);
    activePopoverEl = pop;

    pop.addEventListener('mouseenter', cancelClose);
    pop.addEventListener('mouseleave', scheduleClose);

    const onOutside = (e) => {
      if (!pop.contains(e.target) && !cardEl.contains(e.target)) {
        closeHealthPopover();
      }
    };
    const onResize = () => {
      if (activePopoverEl === pop) positionPopover(pop);
    };
    document.addEventListener('pointerdown', onOutside, true);
    window.addEventListener('resize', onResize);
    window.addEventListener('scroll', onResize, true);
    activePopoverCleanup = () => {
      cancelClose();
      document.removeEventListener('pointerdown', onOutside, true);
      window.removeEventListener('resize', onResize);
      window.removeEventListener('scroll', onResize, true);
    };
  };

  cardEl.addEventListener('mouseenter', () => openPopover());
  cardEl.addEventListener('mouseleave', () => scheduleClose());

  // Touch long-press support ("手指放在入口不点击") without triggering click navigation
  cardEl.addEventListener('touchstart', (e) => {
    if (e.target.closest('[data-hp-peek]')) return;
    holdOpened = false;
    holdTimer = setTimeout(() => {
      holdOpened = true;
      openPopover();
    }, 230);
  }, { passive: true });
  cardEl.addEventListener('touchmove', () => {
    if (holdTimer) { clearTimeout(holdTimer); holdTimer = null; }
  }, { passive: true });
  cardEl.addEventListener('touchend', () => {
    if (holdTimer) { clearTimeout(holdTimer); holdTimer = null; }
  }, { passive: true });

  const peekBtn = cardEl.querySelector('[data-hp-peek]');
  if (peekBtn) {
    peekBtn.onclick = (e) => {
      e.stopPropagation();
      e.preventDefault();
      if (activePopoverEl && activePopoverEl._owner === cardEl) closeHealthPopover();
      else openPopover();
    };
  }

  cardEl.onclick = (e) => {
    if (e.target.closest('[data-hp-peek]')) return;
    if (holdOpened) {
      holdOpened = false;
      return;
    }
    closeHealthPopover();
    if (onOpenFull) onOpenFull();
  };
  cardEl.onkeydown = (e) => {
    if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      closeHealthPopover();
      if (onOpenFull) onOpenFull();
    }
  };

  return {
    refreshIfOpen: () => {
      if (activePopoverEl && activePopoverEl._owner === cardEl) {
        paintPopoverInner(activePopoverEl);
      }
    },
  };
}

let allSitesSearch = '';
let allSitesFilter = 'all';

export async function renderAllSitesMonitorPage(container, { onBack }) {
  closeHealthPopover();
  const data = await api('/api/sites/health');
  let items = Array.isArray(data.items) ? data.items : [];
  let sum = data.summary || {};
  let checkedAt = data.checked_at || '';

  const paint = () => {
    const sslWarnCnt = items.filter(x => x.enabled && x.ssl_days_left >= 0 && x.ssl_days_left <= 14).length;
    const q = allSitesSearch.trim().toLowerCase();
    const filtered = items.filter(it => {
      if (allSitesFilter === 'ok' && it.status !== 'ok') return false;
      if (allSitesFilter === 'error' && it.status !== 'error') return false;
      if (allSitesFilter === 'disabled' && it.status !== 'disabled') return false;
      if (q) {
        const hay = `${it.domain || ''} ${it.node_alias || ''} ${it.node_id || ''} ${it.error_msg || ''}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    container.innerHTML = `
      <div class="breadcrumb-bar">
        <div class="crumb-left">
          <button type="button" class="btn sm" id="btnAllSitesBack">← 返回网站托管</button>
          <div class="crumb-trail">
            <a class="crumb-link" data-nav href="/sites">网站托管</a>
            <span class="muted">/</span>
            <span>全网站点可用性监控</span>
          </div>
        </div>
        <div class="btn-row">
          <span class="muted mono" style="font-size:11.5px">最近检测：${esc(fmtRelShort(checkedAt))}</span>
          <button type="button" class="btn sm primary" id="btnAllSitesCheckNow">⚡ 立即检测全部</button>
        </div>
      </div>

      <div class="kpi-strip">
        <div class="kpi-cell"><span class="kpi-k">全网托管站点</span><span class="kpi-v">${sum.total || items.length}</span></div>
        <div class="kpi-cell"><span class="kpi-k">正常可达</span><span class="kpi-v" style="color:var(--ui-ok)">${sum.ok || 0}</span></div>
        <div class="kpi-cell"><span class="kpi-k">异常不可达</span><span class="kpi-v" style="color:${(sum.error || 0) > 0 ? 'var(--ui-danger)' : 'var(--ui-muted)'}">${sum.error || 0}</span></div>
        <div class="kpi-cell"><span class="kpi-k">SSL ≤14天临期</span><span class="kpi-v" style="color:${sslWarnCnt > 0 ? 'var(--ui-warn)' : 'var(--ui-ok)'}">${sslWarnCnt}</span></div>
      </div>

      <div class="nodes-toolbar" style="margin-top:12px">
        <div class="nodes-toolbar-left">
          <div class="nodes-search-box">
            <svg width="13.5" height="13.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/></svg>
            <input id="allSitesSearchInput" class="input" placeholder="筛选域名 / 节点 / 报错..." value="${esc(allSitesSearch)}" />
          </div>
          <div class="filter-pills">
            <button type="button" class="filter-pill ${allSitesFilter === 'all' ? 'active' : ''}" data-sf="all">全部 <span class="pill-cnt">${items.length}</span></button>
            <button type="button" class="filter-pill ${allSitesFilter === 'ok' ? 'active' : ''}" data-sf="ok">正常 <span class="pill-cnt">${sum.ok || 0}</span></button>
            <button type="button" class="filter-pill ${allSitesFilter === 'error' ? 'active' : ''}" data-sf="error">异常 <span class="pill-cnt">${sum.error || 0}</span></button>
            <button type="button" class="filter-pill ${allSitesFilter === 'disabled' ? 'active' : ''}" data-sf="disabled">停用 <span class="pill-cnt">${sum.disabled || 0}</span></button>
          </div>
        </div>
      </div>

      ${filtered.length === 0 ? `<div class="card empty-state">暂无匹配的托管站点</div>` : `
        <div class="compact-panel">
          <div class="table-wrap">
            <table class="nodes-table">
              <thead>
                <tr>
                  <th>状态</th>
                  <th>站点域名</th>
                  <th>所属机器</th>
                  <th>HTTP / 响应延迟</th>
                  <th>SSL 证书</th>
                  <th>最近检测</th>
                  <th style="text-align:right">操作</th>
                </tr>
              </thead>
              <tbody>
                ${filtered.map(it => {
                  const sslHtml = it.ssl_days_left >= 0
                    ? `<span class="badge ${it.ssl_days_left <= 3 ? 'danger' : it.ssl_days_left <= 14 ? 'warn' : 'ok'} mono">🔒 剩 ${it.ssl_days_left} 天</span>`
                    : '<span class="muted">-</span>';
                  const detailTxt = it.status === 'disabled'
                    ? '<span class="muted">已停用</span>'
                    : it.status === 'pending'
                      ? '<span class="muted">等待检测…</span>'
                      : it.status === 'error'
                        ? `<span style="color:var(--ui-danger)">${esc(it.error_msg || (it.status_code ? `HTTP ${it.status_code}` : '不可达'))}</span>`
                        : `<span class="mono">${it.status_code ? `HTTP ${it.status_code} · ` : ''}<strong>${it.latency_ms}ms</strong></span>`;
                  return `
                    <tr>
                      <td style="white-space:nowrap">${statusPillHTML(it.status, '正常')}</td>
                      <td>
                        <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap">
                          <strong class="mono">${esc(it.domain)}</strong>
                          ${it.url && it.url.startsWith('http') ? `<a href="${esc(it.url)}" target="_blank" rel="noopener noreferrer" class="muted" title="新窗口打开" style="text-decoration:none;font-size:12px">↗</a>` : ''}
                        </div>
                      </td>
                      <td><a class="row-link" data-nav href="/sites/${encodeURIComponent(it.node_id)}">${esc(it.node_alias || it.node_id)}</a></td>
                      <td style="font-size:12px">${detailTxt}</td>
                      <td>${sslHtml}</td>
                      <td class="mono muted" style="font-size:11.5px;white-space:nowrap">${esc(fmtRelShort(it.checked_at))}</td>
                      <td style="text-align:right;white-space:nowrap">
                        <div class="btn-row" style="justify-content:flex-end;gap:5px">
                          ${it.enabled ? `<button type="button" class="btn sm" data-srecheck="${esc(it.node_id)}|${esc(it.site_id)}">⚡ 测</button>` : ''}
                          <a class="btn sm" data-nav href="/sites/${encodeURIComponent(it.node_id)}">管理</a>
                        </div>
                      </td>
                    </tr>
                  `;
                }).join('')}
              </tbody>
            </table>
          </div>
        </div>
      `}
    `;

    container.querySelector('#btnAllSitesBack').onclick = () => { if (onBack) onBack(); };
    const searchInp = container.querySelector('#allSitesSearchInput');
    if (searchInp) {
      searchInp.oninput = (e) => { allSitesSearch = e.target.value; paint(); };
    }
    container.querySelectorAll('[data-sf]').forEach(btn => {
      btn.onclick = () => { allSitesFilter = btn.dataset.sf; paint(); };
    });
    const btnCheckAll = container.querySelector('#btnAllSitesCheckNow');
    if (btnCheckAll) {
      btnCheckAll.onclick = async () => {
        btnCheckAll.disabled = true;
        btnCheckAll.textContent = '⏳ 正在检测全部站点…';
        try {
          const res = await api('/api/sites/health/check', { method: 'POST', json: {}, timeoutMs: 60000 });
          items = Array.isArray(res.items) ? res.items : items;
          sum = res.summary || sum;
          checkedAt = res.checked_at || new Date().toISOString();
          toast(`全部 ${sum.enabled || 0} 个启用站点检测完成（${sum.ok || 0} 正常 / ${sum.error || 0} 异常）`, (sum.error || 0) > 0 ? 'warn' : 'ok');
          paint();
        } catch (err) {
          toast(err.message || '检测失败', 'err');
          paint();
        }
      };
    }
    container.querySelectorAll('[data-srecheck]').forEach(btn => {
      btn.onclick = async () => {
        const [nid, sid] = btn.dataset.srecheck.split('|');
        btn.disabled = true;
        btn.textContent = '…';
        try {
          const res = await api('/api/sites/health/check', { method: 'POST', json: { node_id: nid, site_id: sid }, timeoutMs: 20000 });
          items = Array.isArray(res.items) ? res.items : items;
          sum = res.summary || sum;
          checkedAt = res.checked_at || checkedAt;
          paint();
        } catch (err) {
          toast(err.message || '检测失败', 'err');
          paint();
        }
      };
    });
  };

  paint();
}

let allProxiesSearch = '';
let allProxiesFilter = 'all';

export async function renderAllProxiesMonitorPage(container, { onBack }) {
  closeHealthPopover();
  const data = await api('/api/proxy/health');
  let items = Array.isArray(data.items) ? data.items : [];
  let sum = data.summary || {};
  let checkedAt = data.checked_at || '';

  const paint = () => {
    const q = allProxiesSearch.trim().toLowerCase();
    const filtered = items.filter(it => {
      if (allProxiesFilter === 'ok' && it.status !== 'ok') return false;
      if (allProxiesFilter === 'error' && it.status !== 'error') return false;
      if (q) {
        const hay = `${it.node_alias || ''} ${it.node_id || ''} ${it.protocol_label || ''} ${it.protocol || ''} ${it.target || ''} ${it.error_msg || ''}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    container.innerHTML = `
      <div class="breadcrumb-bar">
        <div class="crumb-left">
          <button type="button" class="btn sm" id="btnAllProxiesBack">← 返回代理部署</button>
          <div class="crumb-trail">
            <a class="crumb-link" data-nav href="/proxy">代理协议</a>
            <span class="muted">/</span>
            <span>全网代理可用性监控</span>
          </div>
        </div>
        <div class="btn-row">
          <span class="muted mono" style="font-size:11.5px">最近检测：${esc(fmtRelShort(checkedAt))}</span>
          <button type="button" class="btn sm primary" id="btnAllProxiesCheckNow">⚡ 立即检测全部</button>
        </div>
      </div>

      <div class="kpi-strip">
        <div class="kpi-cell"><span class="kpi-k">已开启协议总数</span><span class="kpi-v">${sum.total || items.length}</span></div>
        <div class="kpi-cell"><span class="kpi-k">正常可用</span><span class="kpi-v" style="color:var(--ui-ok)">${sum.ok || 0}</span></div>
        <div class="kpi-cell"><span class="kpi-k">异常 / 不可达</span><span class="kpi-v" style="color:${(sum.error || 0) > 0 ? 'var(--ui-danger)' : 'var(--ui-muted)'}">${sum.error || 0}</span></div>
        <div class="kpi-cell"><span class="kpi-k">待检测</span><span class="kpi-v">${sum.pending || 0}</span></div>
      </div>

      <div class="nodes-toolbar" style="margin-top:12px">
        <div class="nodes-toolbar-left">
          <div class="nodes-search-box">
            <svg width="13.5" height="13.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/></svg>
            <input id="allProxiesSearchInput" class="input" placeholder="筛选节点 / 协议 / 地址端口..." value="${esc(allProxiesSearch)}" />
          </div>
          <div class="filter-pills">
            <button type="button" class="filter-pill ${allProxiesFilter === 'all' ? 'active' : ''}" data-pf="all">全部 <span class="pill-cnt">${items.length}</span></button>
            <button type="button" class="filter-pill ${allProxiesFilter === 'ok' ? 'active' : ''}" data-pf="ok">可用 <span class="pill-cnt">${sum.ok || 0}</span></button>
            <button type="button" class="filter-pill ${allProxiesFilter === 'error' ? 'active' : ''}" data-pf="error">异常 <span class="pill-cnt">${sum.error || 0}</span></button>
          </div>
        </div>
      </div>

      ${filtered.length === 0 ? `<div class="card empty-state">暂无匹配的已开启代理协议</div>` : `
        <div class="compact-panel">
          <div class="table-wrap">
            <table class="nodes-table">
              <thead>
                <tr>
                  <th>状态</th>
                  <th>所属机器</th>
                  <th>协议</th>
                  <th>公网连接目标</th>
                  <th>检测结果 / 延迟</th>
                  <th>最近检测</th>
                  <th style="text-align:right">操作</th>
                </tr>
              </thead>
              <tbody>
                ${filtered.map(it => {
                  const modeBadge = it.probe_mode === 'udp_runtime'
                    ? '<span class="badge" style="font-size:10.5px">UDP 进程</span>'
                    : '<span class="badge accent" style="font-size:10.5px">TCP 实测</span>';
                  const detailTxt = it.status === 'pending'
                    ? '<span class="muted">等待检测…</span>'
                    : it.status === 'error'
                      ? `<span style="color:var(--ui-danger)">${esc(it.error_msg || '不可达')}</span>`
                      : `${modeBadge} <span class="mono" style="margin-left:4px">${it.latency_ms > 0 ? `<strong>${it.latency_ms}ms</strong>` : '运行正常'}</span>`;
                  return `
                    <tr>
                      <td style="white-space:nowrap">${statusPillHTML(it.status, '可用')}</td>
                      <td>
                        <div style="display:flex;align-items:center;gap:6px">
                          <span class="status-dot ${it.node_online ? 'online' : 'danger'}"></span>
                          <a class="row-link" data-nav href="/proxy/${encodeURIComponent(it.node_id)}">${esc(it.node_alias || it.node_id)}</a>
                        </div>
                      </td>
                      <td><span class="badge mono">${esc(it.protocol_label || it.protocol)}</span></td>
                      <td>
                        ${it.target
                          ? `<span class="badge mono copyable-badge" data-copy-target="${esc(it.target)}" title="点击复制连接地址">${esc(it.target)}</span>`
                          : '<span class="muted">-</span>'}
                      </td>
                      <td style="font-size:12px">${detailTxt}</td>
                      <td class="mono muted" style="font-size:11.5px;white-space:nowrap">${esc(fmtRelShort(it.checked_at))}</td>
                      <td style="text-align:right;white-space:nowrap">
                        <div class="btn-row" style="justify-content:flex-end;gap:5px">
                          <button type="button" class="btn sm" data-precheck="${esc(it.key)}">⚡ 测</button>
                          <a class="btn sm" data-nav href="/proxy/${encodeURIComponent(it.node_id)}">配置</a>
                        </div>
                      </td>
                    </tr>
                  `;
                }).join('')}
              </tbody>
            </table>
          </div>
        </div>
      `}
    `;

    container.querySelector('#btnAllProxiesBack').onclick = () => { if (onBack) onBack(); };
    const searchInp = container.querySelector('#allProxiesSearchInput');
    if (searchInp) {
      searchInp.oninput = (e) => { allProxiesSearch = e.target.value; paint(); };
    }
    container.querySelectorAll('[data-pf]').forEach(btn => {
      btn.onclick = () => { allProxiesFilter = btn.dataset.pf; paint(); };
    });
    container.querySelectorAll('[data-copy-target]').forEach(el => {
      el.onclick = () => copyText(el.dataset.copyTarget);
    });
    const btnCheckAll = container.querySelector('#btnAllProxiesCheckNow');
    if (btnCheckAll) {
      btnCheckAll.onclick = async () => {
        btnCheckAll.disabled = true;
        btnCheckAll.textContent = '⏳ 正在检测全部代理…';
        try {
          const res = await api('/api/proxy/health/check', { method: 'POST', json: {}, timeoutMs: 60000 });
          items = Array.isArray(res.items) ? res.items : items;
          sum = res.summary || sum;
          checkedAt = res.checked_at || new Date().toISOString();
          toast(`全部 ${sum.total || 0} 个代理实例检测完成（${sum.ok || 0} 可用 / ${sum.error || 0} 异常）`, (sum.error || 0) > 0 ? 'warn' : 'ok');
          paint();
        } catch (err) {
          toast(err.message || '检测失败', 'err');
          paint();
        }
      };
    }
    container.querySelectorAll('[data-precheck]').forEach(btn => {
      btn.onclick = async () => {
        const key = btn.dataset.precheck;
        btn.disabled = true;
        btn.textContent = '…';
        try {
          const res = await api('/api/proxy/health/check', { method: 'POST', json: { key }, timeoutMs: 20000 });
          items = Array.isArray(res.items) ? res.items : items;
          sum = res.summary || sum;
          checkedAt = res.checked_at || checkedAt;
          paint();
        } catch (err) {
          toast(err.message || '检测失败', 'err');
          paint();
        }
      };
    });
  };

  paint();
}
