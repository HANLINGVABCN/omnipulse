import { api, copyText, esc, fmtBytes, navigateTo } from '../api.js';

const NODE_PROCS_CACHE_TTL_MS = 8000;
const PROC_DETAIL_CACHE_TTL_MS = 10000;
const MAX_CACHE_ENTRIES = 60;

const nodeStatusCache = new Map(); // nodeId -> { ts, data }
const nodeStatusInFlight = new Map(); // nodeId -> Promise
const procDetailCache = new Map(); // `${nodeId}:${pid}` -> { ts, data }
const procDetailInFlight = new Map(); // `${nodeId}:${pid}` -> Promise

let activePopEl = null;
let activePopState = null;
let activePopCleanup = null;

function pruneCache(map) {
  if (map.size <= MAX_CACHE_ENTRIES) return;
  const oldestKey = map.keys().next().value;
  if (oldestKey !== undefined) map.delete(oldestKey);
}

function fmtDurationShort(sec) {
  const s = Math.max(0, Math.floor(Number(sec || 0)));
  if (!s) return '-';
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  const r = s % 60;
  if (d > 0) return `${d}d ${h}h`;
  if (h > 0) return `${h}h ${m}m`;
  if (m > 0) return `${m}m ${r}s`;
  return `${r}s`;
}

function fmtUnixShort(ts) {
  if (!ts) return '-';
  try {
    return new Date(ts * 1000).toLocaleString('zh-CN', { hour12: false });
  } catch {
    return '-';
  }
}

function procStateMeta(st) {
  switch (st) {
    case 'R': return { cls: 'ok', dot: 'is-green', label: '运行 (R)' };
    case 'D': return { cls: 'warn', dot: 'is-amber', label: 'IO阻塞 (D)' };
    case 'Z': return { cls: 'danger', dot: 'is-red', label: '僵尸 (Z)' };
    case 'T':
    case 't': return { cls: 'warn', dot: 'is-amber', label: '暂停 (T)' };
    default: return { cls: '', dot: 'is-muted', label: `休眠 (${st || 'S'})` };
  }
}

async function fetchNodeProcsSnapshot(nodeId, force = false) {
  const now = Date.now();
  if (!force) {
    const cached = nodeStatusCache.get(nodeId);
    if (cached && now - cached.ts < NODE_PROCS_CACHE_TTL_MS) {
      return cached.data;
    }
  }
  if (!force && nodeStatusInFlight.has(nodeId)) {
    return nodeStatusInFlight.get(nodeId);
  }
  const req = api(`/api/nodes/${encodeURIComponent(nodeId)}/status`, {
    skipNavAbort: true,
    timeoutMs: 6000,
  }).then((data) => {
    nodeStatusCache.set(nodeId, { ts: Date.now(), data });
    pruneCache(nodeStatusCache);
    return data;
  }).finally(() => {
    nodeStatusInFlight.delete(nodeId);
  });
  nodeStatusInFlight.set(nodeId, req);
  return req;
}

async function fetchProcessDetailCached(nodeId, pid) {
  const key = `${nodeId}:${pid}`;
  const now = Date.now();
  const cached = procDetailCache.get(key);
  if (cached && now - cached.ts < PROC_DETAIL_CACHE_TTL_MS) {
    return cached.data;
  }
  if (procDetailInFlight.has(key)) {
    return procDetailInFlight.get(key);
  }
  const req = api(`/api/processes/nodes/${encodeURIComponent(nodeId)}/detail?pid=${encodeURIComponent(pid)}`, {
    skipNavAbort: true,
    timeoutMs: 4500,
  }).then((data) => {
    procDetailCache.set(key, { ts: Date.now(), data });
    pruneCache(procDetailCache);
    return data;
  }).finally(() => {
    procDetailInFlight.delete(key);
  });
  procDetailInFlight.set(key, req);
  return req;
}

export function isProcessPopoverOpen() {
  return !!(activePopEl && document.body.contains(activePopEl));
}

export function closeProcessPopover() {
  if (activePopCleanup) {
    try { activePopCleanup(); } catch {}
    activePopCleanup = null;
  }
  if (activePopEl) {
    activePopEl.remove();
    activePopEl = null;
  }
  activePopState = null;
}

function positionPopoverNearRect(pop, rect, opts = {}) {
  if (!pop || !rect) return;
  const vw = window.innerWidth || 1280;
  const vh = window.innerHeight || 800;
  const maxW = opts.width || 410;
  const width = Math.min(maxW, Math.max(300, vw - 24));
  pop.style.width = `${width}px`;

  let left;
  if (opts.align === 'right') {
    left = rect.right - width;
    if (left < 12) left = Math.max(12, rect.left);
  } else {
    left = rect.left;
  }
  if (left + width > vw - 12) left = Math.max(12, vw - width - 12);
  if (left < 12) left = 12;

  const gap = opts.gap ?? 8;
  const spaceBelow = vh - rect.bottom - gap - 10;
  const spaceAbove = rect.top - gap - 10;
  const preferH = opts.preferHeight || 260;

  if (spaceBelow >= preferH || spaceBelow >= spaceAbove) {
    pop.style.top = `${Math.round(rect.bottom + gap)}px`;
    pop.style.bottom = 'auto';
    pop.style.maxHeight = `${Math.max(180, Math.min(460, spaceBelow))}px`;
  } else {
    pop.style.bottom = `${Math.round(vh - rect.top + gap)}px`;
    pop.style.top = 'auto';
    pop.style.maxHeight = `${Math.max(180, Math.min(460, spaceAbove))}px`;
  }
  pop.style.left = `${Math.round(left)}px`;
}

/**
 * Attaches a hover / touch-hold popover to a node's "进程 N" indicator
 * (on the Nodes overview card or Processes machine overview card).
 * Shows real-time Top CPU / Top Memory processes without leaving the page.
 */
export function bindNodeProcsHoverPopover(triggerEl, {
  nodeId,
  alias,
  online = true,
  procsTotal = 0,
  procsRunning = 0,
  onOpenAll,
  onOpenPid,
}) {
  if (!triggerEl || !nodeId) return;

  let openTimer = null;
  let closeTimer = null;
  let holdTimer = null;
  let holdOpened = false;
  let rankBy = 'cpu'; // 'cpu' | 'mem'

  const clearOpen = () => {
    if (openTimer) { clearTimeout(openTimer); openTimer = null; }
  };
  const cancelClose = () => {
    if (closeTimer) { clearTimeout(closeTimer); closeTimer = null; }
  };
  const scheduleClose = () => {
    clearOpen();
    cancelClose();
    closeTimer = setTimeout(() => {
      if (activePopState && activePopState.owner === triggerEl) {
        closeProcessPopover();
      }
    }, 220);
  };

  const paintNodePopover = (pop, { loading = false, data = null, errorMsg = '' } = {}) => {
    const live = (data && data.live) || {};
    const procSum = live.proc_summary || {};
    const topCPU = Array.isArray(live.top_cpu) ? live.top_cpu : [];
    const topMem = Array.isArray(live.top_mem) ? live.top_mem : [];
    const rankList = rankBy === 'mem' ? topMem : topCPU;
    const isOnline = data ? !!data.online : !!online;
    const isLegacy = !!(data && data.agent_legacy);
    const total = procSum.total || procsTotal || 0;
    const running = procSum.running || procsRunning || 0;
    const threads = procSum.threads_total || 0;

    let bodyHTML = '';
    if (!isOnline) {
      bodyHTML = `<div class="hp-empty muted">节点当前离线，暂无法拉取实时进程排行。</div>`;
    } else if (loading && !data) {
      bodyHTML = `<div class="hp-empty muted">正在读取实时进程占用排行…</div>`;
    } else if (errorMsg) {
      bodyHTML = `<div class="hp-empty" style="color:var(--ui-danger)">读取失败：${esc(errorMsg)}</div>`;
    } else if (isLegacy) {
      bodyHTML = `<div class="hp-empty muted">该节点 Agent 版本较旧，升级子机后可查看实时进程排行。</div>`;
    } else if (rankList.length === 0) {
      bodyHTML = `<div class="hp-empty muted">暂无实时进程排行数据</div>`;
    } else {
      bodyHTML = rankList.slice(0, 8).map((p, idx) => {
        const st = procStateMeta(p.state);
        const cmdSub = p.cmdline && p.cmdline !== p.name ? p.cmdline : '';
        return `
          <div class="pp-node-row" data-pp-pid="${p.pid}">
            <span class="pp-rank ${idx < 3 ? `is-top-${idx + 1}` : ''}">${idx + 1}</span>
            <div class="pp-node-main">
              <div class="pp-node-top">
                <strong class="mono pp-node-name">${esc(p.name)}</strong>
                <span class="mono muted pp-node-pid">#${p.pid}</span>
                ${p.user ? `<span class="mono muted pp-node-user">${esc(p.user)}</span>` : ''}
              </div>
              ${cmdSub ? `<div class="mono muted pp-node-cmd">${esc(cmdSub)}</div>` : ''}
            </div>
            <div class="pp-node-metrics mono">
              <span class="${rankBy === 'cpu' ? 'pp-metric-hi' : ''}">CPU ${Number(p.cpu_percent || 0).toFixed(1)}%</span>
              <span class="${rankBy === 'mem' ? 'pp-metric-hi' : 'muted'}">${fmtBytes(p.rss)}</span>
            </div>
            <span class="hp-dot ${st.dot}" title="${esc(st.label)}"></span>
          </div>
        `;
      }).join('');
    }

    pop.innerHTML = `
      <div class="hp-head">
        <div class="hp-title-wrap">
          <span class="hp-title">⚙️ ${esc(alias || nodeId)}</span>
          <span class="hp-counts mono">
            <span class="hp-cnt-ok">${running} 运行</span>
            <span class="muted">/ ${total} 总${threads ? ` · ${threads} 线程` : ''}</span>
          </span>
        </div>
        <div class="pp-head-acts">
          <div class="pp-sort-seg" role="group" aria-label="排序维度">
            <button type="button" class="pp-sort-btn ${rankBy === 'cpu' ? 'active' : ''}" data-pp-rank="cpu">CPU</button>
            <button type="button" class="pp-sort-btn ${rankBy === 'mem' ? 'active' : ''}" data-pp-rank="mem">内存</button>
          </div>
          <button type="button" class="btn sm hp-recheck-btn" data-pp-refresh title="刷新实时进程排行">${loading ? '⏳' : '↻'}</button>
        </div>
      </div>
      <div class="hp-list pp-node-list">
        ${bodyHTML}
      </div>
      <div class="hp-foot">
        <button type="button" class="hp-foot-btn" data-pp-open-all>点击进入完整进程与服务管理 →</button>
      </div>
    `;

    pop.querySelectorAll('[data-pp-rank]').forEach((btn) => {
      btn.onclick = (e) => {
        e.stopPropagation();
        rankBy = btn.dataset.ppRank === 'mem' ? 'mem' : 'cpu';
        if (activePopEl === pop) {
          paintNodePopover(pop, { loading: false, data: activePopState?.data || data });
        }
      };
    });

    const refBtn = pop.querySelector('[data-pp-refresh]');
    if (refBtn) {
      refBtn.onclick = (e) => {
        e.stopPropagation();
        loadData(pop, true);
      };
    }

    pop.querySelectorAll('[data-pp-pid]').forEach((row) => {
      row.onclick = (e) => {
        e.stopPropagation();
        const pid = Number(row.dataset.ppPid);
        closeProcessPopover();
        if (onOpenPid) onOpenPid(pid);
        else navigateTo(`/processes/${encodeURIComponent(nodeId)}?pid=${encodeURIComponent(pid)}`);
      };
    });

    const footBtn = pop.querySelector('[data-pp-open-all]');
    if (footBtn) {
      footBtn.onclick = (e) => {
        e.stopPropagation();
        closeProcessPopover();
        if (onOpenAll) onOpenAll();
        else navigateTo(`/processes/${encodeURIComponent(nodeId)}`);
      };
    }
  };

  const loadData = async (pop, force = false) => {
    if (!online) {
      paintNodePopover(pop, { loading: false, data: null });
      return;
    }
    const cached = !force ? nodeStatusCache.get(nodeId) : null;
    if (cached && Date.now() - cached.ts < NODE_PROCS_CACHE_TTL_MS) {
      if (activePopState) activePopState.data = cached.data;
      paintNodePopover(pop, { loading: false, data: cached.data });
      return;
    }
    paintNodePopover(pop, { loading: true, data: activePopState?.data || null });
    try {
      const data = await fetchNodeProcsSnapshot(nodeId, force);
      if (activePopEl !== pop || !activePopState || activePopState.owner !== triggerEl) return;
      activePopState.data = data;
      paintNodePopover(pop, { loading: false, data });
      if (document.body.contains(triggerEl)) {
        positionPopoverNearRect(pop, triggerEl.getBoundingClientRect(), { width: 420, align: 'right', preferHeight: 280 });
      }
    } catch (err) {
      if (activePopEl !== pop || !activePopState || activePopState.owner !== triggerEl) return;
      paintNodePopover(pop, { loading: false, data: activePopState?.data || null, errorMsg: err?.message || '网络请求失败' });
    }
  };

  const openPopover = () => {
    cancelClose();
    if (activePopEl && activePopState && activePopState.owner === triggerEl) {
      if (document.body.contains(triggerEl)) {
        positionPopoverNearRect(activePopEl, triggerEl.getBoundingClientRect(), { width: 420, align: 'right', preferHeight: 280 });
      }
      return;
    }
    closeProcessPopover();

    const pop = document.createElement('div');
    pop.className = 'health-popover proc-popover';
    activePopEl = pop;
    activePopState = { kind: 'node', owner: triggerEl, nodeId, data: null };
    document.body.appendChild(pop);
    positionPopoverNearRect(pop, triggerEl.getBoundingClientRect(), { width: 420, align: 'right', preferHeight: 280 });

    pop.addEventListener('mouseenter', cancelClose);
    pop.addEventListener('mouseleave', scheduleClose);

    const onOutside = (e) => {
      if (!pop.contains(e.target) && !triggerEl.contains(e.target)) {
        closeProcessPopover();
      }
    };
    const onKeyDown = (e) => {
      if (e.key === 'Escape') closeProcessPopover();
    };
    const onReposition = (e) => {
      if (e && e.target && pop.contains(e.target)) return;
      if (activePopEl === pop && document.body.contains(triggerEl)) {
        positionPopoverNearRect(pop, triggerEl.getBoundingClientRect(), { width: 420, align: 'right', preferHeight: 280 });
      } else {
        closeProcessPopover();
      }
    };
    document.addEventListener('pointerdown', onOutside, true);
    document.addEventListener('keydown', onKeyDown, true);
    window.addEventListener('resize', onReposition);
    window.addEventListener('scroll', onReposition, true);
    activePopCleanup = () => {
      clearOpen();
      cancelClose();
      document.removeEventListener('pointerdown', onOutside, true);
      document.removeEventListener('keydown', onKeyDown, true);
      window.removeEventListener('resize', onReposition);
      window.removeEventListener('scroll', onReposition, true);
    };

    loadData(pop, false);
  };

  triggerEl.addEventListener('mouseenter', () => {
    cancelClose();
    clearOpen();
    openTimer = setTimeout(openPopover, 150);
  });
  triggerEl.addEventListener('mouseleave', () => {
    scheduleClose();
  });

  triggerEl.addEventListener('touchstart', () => {
    holdOpened = false;
    holdTimer = setTimeout(() => {
      holdOpened = true;
      openPopover();
    }, 230);
  }, { passive: true });
  triggerEl.addEventListener('touchmove', () => {
    if (holdTimer) { clearTimeout(holdTimer); holdTimer = null; }
  }, { passive: true });
  triggerEl.addEventListener('touchend', () => {
    if (holdTimer) { clearTimeout(holdTimer); holdTimer = null; }
  }, { passive: true });

  triggerEl.addEventListener('click', (e) => {
    if (holdOpened) {
      e.preventDefault();
      e.stopPropagation();
      holdOpened = false;
      return;
    }
    closeProcessPopover();
    if (onOpenAll) {
      e.preventDefault();
      e.stopPropagation();
      onOpenAll();
    }
  });
}

/**
 * Attaches a delegated hover popover onto a persistent process table host element.
 * Survives 3-second innerHTML table refreshes cleanly without dismissing or flickering:
 * call `ctrl.syncItems(latestItems)` after every table re-render.
 */
export function bindProcessRowHoverPopover(hostEl, {
  nodeId,
  rowSelector = 'tr.proc-row',
  ignoreSelector = 'button, a',
  getPidFromRow = (row) => Number(row.dataset.pid),
  getProcessByPid,
  getSelfPid = () => 0,
  onOpenDetail,
  fetchDetailEnabled = true,
}) {
  if (!hostEl || !nodeId) {
    return { syncItems() {}, destroy() {} };
  }

  let openTimer = null;
  let closeTimer = null;
  let detailTimer = null;
  let hoveredPid = 0;
  let pointerInsidePop = false;
  let lastAnchorRect = null;

  const clearTimers = () => {
    if (openTimer) { clearTimeout(openTimer); openTimer = null; }
    if (closeTimer) { clearTimeout(closeTimer); closeTimer = null; }
    if (detailTimer) { clearTimeout(detailTimer); detailTimer = null; }
  };

  const cancelClose = () => {
    if (closeTimer) { clearTimeout(closeTimer); closeTimer = null; }
  };

  const scheduleClose = () => {
    if (openTimer) { clearTimeout(openTimer); openTimer = null; }
    if (detailTimer) { clearTimeout(detailTimer); detailTimer = null; }
    cancelClose();
    closeTimer = setTimeout(() => {
      if (pointerInsidePop) return;
      hoveredPid = 0;
      if (activePopState && activePopState.host === hostEl) {
        closeProcessPopover();
      }
    }, 210);
  };

  const paintDetailCard = (pop, proc, extraDetail = null, exited = false) => {
    if (!pop || !proc) return;
    const st = procStateMeta(proc.state);
    const selfPid = Number(getSelfPid ? getSelfPid() : 0) || 0;
    const isSelf = selfPid > 0 && proc.pid === selfPid;
    const cmdText = proc.cmdline || `[${proc.name || '-'}]`;
    const ioRate = (proc.io_read_rate || 0) + (proc.io_write_rate || 0);
    const ioTotal = (proc.io_read_bytes || 0) + (proc.io_write_bytes || 0);
    const ioText = ioRate > 0
      ? `R ${fmtBytes(proc.io_read_rate)}/s · W ${fmtBytes(proc.io_write_rate)}/s`
      : (ioTotal > 0 ? `累计 读 ${fmtBytes(proc.io_read_bytes)} / 写 ${fmtBytes(proc.io_write_bytes)}` : '无活跃读写');

    const ports = extraDetail && Array.isArray(extraDetail.listening_ports) ? extraDetail.listening_ports : [];
    const children = extraDetail && Array.isArray(extraDetail.children) ? extraDetail.children : [];
    const hasExtra = !!(extraDetail && (extraDetail.exe || extraDetail.cwd || extraDetail.parent_name || ports.length > 0 || children.length > 0));

    pop.innerHTML = `
      <div class="hp-head pp-proc-head">
        <div class="pp-proc-title-block">
          <div class="pp-proc-title-row">
            <strong class="mono pp-proc-name">${esc(proc.name || '-')}</strong>
            <span class="badge ${st.cls}">${esc(st.label)}</span>
            ${exited ? `<span class="badge danger">已退出</span>` : ''}
            ${isSelf ? `<span class="badge ok">Agent</span>` : ''}
            ${proc.is_kernel ? `<span class="badge">内核线程</span>` : ''}
          </div>
          <div class="pp-proc-sub-row mono muted">
            <span>PID ${proc.pid}</span>
            ${proc.ppid > 0 ? `<span>· PPID ${proc.ppid}${extraDetail?.parent_name ? ` (${esc(extraDetail.parent_name)})` : ''}</span>` : ''}
            <span>· 用户 ${esc(proc.user || '-')}</span>
            ${proc.cgroup ? `<span class="pp-cgroup-tag">${esc(proc.cgroup)}</span>` : ''}
          </div>
        </div>
      </div>

      <div class="pp-proc-body">
        <div class="pp-kv-grid mono">
          <div class="pp-kv-cell">
            <span class="pp-kv-k">CPU 占用</span>
            <span class="pp-kv-v">${Number(proc.cpu_percent || 0).toFixed(2)}%</span>
          </div>
          <div class="pp-kv-cell">
            <span class="pp-kv-k">物理内存 RSS</span>
            <span class="pp-kv-v">${fmtBytes(proc.rss)} <span class="muted">(${Number(proc.mem_percent || 0).toFixed(1)}%)</span></span>
          </div>
          <div class="pp-kv-cell">
            <span class="pp-kv-k">线程 / FD</span>
            <span class="pp-kv-v">${proc.threads || 1} / ${proc.fd_count || 0}</span>
          </div>
          <div class="pp-kv-cell">
            <span class="pp-kv-k">运行时长</span>
            <span class="pp-kv-v">${esc(fmtDurationShort(proc.uptime_sec))}</span>
          </div>
        </div>

        <div class="pp-cmd-section">
          <div class="pp-section-head">
            <span class="muted">完整命令行</span>
            ${proc.cmdline ? `<button type="button" class="btn sm pp-copy-btn" data-pp-copy>📋 复制</button>` : ''}
          </div>
          <div class="pp-cmd-box mono">${esc(cmdText)}</div>
        </div>

        <div class="pp-meta-lines mono">
          <div><span class="muted">磁盘 I/O：</span><span>${esc(ioText)}</span></div>
          ${proc.vsize || proc.swap ? `<div><span class="muted">虚拟 / Swap：</span><span>VSize ${fmtBytes(proc.vsize)}${proc.swap ? ` · Swap ${fmtBytes(proc.swap)}` : ''}${extraDetail?.pss ? ` · PSS ${fmtBytes(extraDetail.pss)}` : ''}</span></div>` : ''}
          ${proc.start_time ? `<div><span class="muted">启动时间：</span><span>${esc(fmtUnixShort(proc.start_time))}${proc.nice !== undefined && proc.nice !== 0 ? ` · Nice ${proc.nice}` : ''}</span></div>` : ''}
          ${hasExtra && extraDetail.exe ? `<div class="pp-ellipsis" title="${esc(extraDetail.exe)}"><span class="muted">程序路径：</span><span>${esc(extraDetail.exe)}</span></div>` : ''}
          ${hasExtra && extraDetail.cwd ? `<div class="pp-ellipsis" title="${esc(extraDetail.cwd)}"><span class="muted">工作目录：</span><span>${esc(extraDetail.cwd)}</span></div>` : ''}
          ${hasExtra && children.length > 0 ? `<div><span class="muted">子进程数：</span><span>${children.length} 个</span></div>` : ''}
        </div>

        ${ports.length > 0 ? `
          <div class="pp-ports-wrap">
            <span class="muted" style="font-size:11px">监听端口：</span>
            <div class="pp-ports-list">
              ${ports.slice(0, 8).map(pt => `<span class="badge ok mono">${esc(pt.proto)}://${esc(pt.addr)}:${pt.port}</span>`).join('')}
              ${ports.length > 8 ? `<span class="badge mono">+${ports.length - 8}</span>` : ''}
            </div>
          </div>
        ` : ''}
      </div>

      <div class="hp-foot pp-proc-foot">
        <span class="muted" style="font-size:11px">悬停实时同步 · 点击行打开操作面板</span>
        <button type="button" class="pp-foot-link" data-pp-detail>完整详情 →</button>
      </div>
    `;

    const copyBtn = pop.querySelector('[data-pp-copy]');
    if (copyBtn) {
      copyBtn.onclick = (e) => {
        e.stopPropagation();
        copyText(proc.cmdline || '');
      };
    }
    const detBtn = pop.querySelector('[data-pp-detail]');
    if (detBtn) {
      detBtn.onclick = (e) => {
        e.stopPropagation();
        const pid = proc.pid;
        closeProcessPopover();
        if (onOpenDetail) onOpenDetail(pid);
      };
    }
  };

  const openForRow = (row, pid) => {
    cancelClose();
    const proc = getProcessByPid ? getProcessByPid(pid) : null;
    if (!proc) return;

    const rowRect = row.getBoundingClientRect();
    const anchorCell = row.querySelector('.proc-name-line') || row.children[1] || row;
    const cellRect = anchorCell.getBoundingClientRect();
    lastAnchorRect = {
      left: cellRect.left,
      right: rowRect.right,
      top: rowRect.top,
      bottom: rowRect.bottom,
    };

    const cacheKey = `${nodeId}:${pid}`;
    const cachedDetail = procDetailCache.get(cacheKey);
    const validDetail = cachedDetail && Date.now() - cachedDetail.ts < PROC_DETAIL_CACHE_TTL_MS ? cachedDetail.data : null;

    if (activePopEl && activePopState && activePopState.host === hostEl && activePopState.pid === pid) {
      activePopState.proc = proc;
      paintDetailCard(activePopEl, proc, activePopState.extraDetail || validDetail, false);
      positionPopoverNearRect(activePopEl, lastAnchorRect, { width: 430, align: 'left', preferHeight: 270, gap: 6 });
      return;
    }

    closeProcessPopover();
    const pop = document.createElement('div');
    pop.className = 'health-popover proc-popover proc-detail-popover';
    activePopEl = pop;
    activePopState = { kind: 'proc', host: hostEl, nodeId, pid, proc, extraDetail: validDetail };
    paintDetailCard(pop, proc, validDetail, false);
    document.body.appendChild(pop);
    positionPopoverNearRect(pop, lastAnchorRect, { width: 430, align: 'left', preferHeight: 270, gap: 6 });

    pop.addEventListener('mouseenter', () => {
      pointerInsidePop = true;
      cancelClose();
    });
    pop.addEventListener('mouseleave', () => {
      pointerInsidePop = false;
      scheduleClose();
    });

    const onOutside = (e) => {
      if (!pop.contains(e.target) && !hostEl.contains(e.target)) {
        closeProcessPopover();
      }
    };
    const onKeyDown = (e) => {
      if (e.key === 'Escape') closeProcessPopover();
    };
    const onScrollOrResize = (e) => {
      if (e && e.target && pop.contains(e.target)) return;
      if (activePopEl !== pop) return;
      if (!document.body.contains(hostEl)) {
        closeProcessPopover();
        return;
      }
      const liveRow = findLiveRowByPid(pid);
      if (liveRow) {
        const rr = liveRow.getBoundingClientRect();
        const ac = liveRow.querySelector('.proc-name-line') || liveRow.children[1] || liveRow;
        const cr = ac.getBoundingClientRect();
        lastAnchorRect = { left: cr.left, right: rr.right, top: rr.top, bottom: rr.bottom };
        positionPopoverNearRect(pop, lastAnchorRect, { width: 430, align: 'left', preferHeight: 270, gap: 6 });
      } else if (!pointerInsidePop) {
        closeProcessPopover();
      }
    };
    document.addEventListener('pointerdown', onOutside, true);
    document.addEventListener('keydown', onKeyDown, true);
    window.addEventListener('resize', onScrollOrResize);
    window.addEventListener('scroll', onScrollOrResize, true);
    activePopCleanup = () => {
      pointerInsidePop = false;
      clearTimers();
      document.removeEventListener('pointerdown', onOutside, true);
      document.removeEventListener('keydown', onKeyDown, true);
      window.removeEventListener('resize', onScrollOrResize);
      window.removeEventListener('scroll', onScrollOrResize, true);
    };

    if (fetchDetailEnabled && !validDetail && !proc.is_kernel) {
      detailTimer = setTimeout(async () => {
        try {
          const detail = await fetchProcessDetailCached(nodeId, pid);
          if (activePopEl !== pop || !activePopState || activePopState.pid !== pid || activePopState.host !== hostEl) return;
          activePopState.extraDetail = detail;
          const mergedProc = (detail && detail.process) ? { ...activePopState.proc, ...detail.process } : activePopState.proc;
          activePopState.proc = mergedProc;
          paintDetailCard(pop, mergedProc, detail, false);
          if (lastAnchorRect) {
            positionPopoverNearRect(pop, lastAnchorRect, { width: 430, align: 'left', preferHeight: 270, gap: 6 });
          }
        } catch {
          // Non-fatal: base process telemetry is already shown cleanly
        }
      }, 120);
    }
  };

  const findLiveRowByPid = (pid) => {
    const rows = hostEl.querySelectorAll(rowSelector);
    for (const r of rows) {
      if (getPidFromRow(r) === pid) return r;
    }
    return null;
  };

  const onMouseOver = (e) => {
    const row = e.target && e.target.closest ? e.target.closest(rowSelector) : null;
    if (!row || !hostEl.contains(row)) {
      if (!pointerInsidePop) scheduleClose();
      return;
    }
    if (ignoreSelector && e.target.closest(ignoreSelector)) {
      if (!pointerInsidePop) scheduleClose();
      return;
    }
    const pid = getPidFromRow(row);
    if (!pid || !Number.isFinite(pid)) return;

    cancelClose();
    if (activePopState && activePopState.host === hostEl && activePopState.pid === pid) {
      hoveredPid = pid;
      return;
    }
    if (hoveredPid === pid && openTimer) return;
    hoveredPid = pid;
    if (openTimer) clearTimeout(openTimer);
    openTimer = setTimeout(() => {
      openTimer = null;
      if (hoveredPid !== pid) return;
      const liveRow = findLiveRowByPid(pid) || row;
      if (liveRow && hostEl.contains(liveRow)) {
        openForRow(liveRow, pid);
      }
    }, 160);
  };

  const onMouseLeave = () => {
    if (!pointerInsidePop) scheduleClose();
  };

  hostEl.addEventListener('mouseover', onMouseOver);
  hostEl.addEventListener('mouseleave', onMouseLeave);

  return {
    syncItems(items) {
      if (!activePopEl || !activePopState || activePopState.host !== hostEl) return;
      const pid = activePopState.pid;
      const list = Array.isArray(items) ? items : [];
      const fresh = list.find(x => x && x.pid === pid) || (getProcessByPid ? getProcessByPid(pid) : null);
      if (fresh) {
        activePopState.proc = fresh;
        // Avoid disrupting text selection or button clicks while cursor is inside the popover
        if (!pointerInsidePop) {
          paintDetailCard(activePopEl, fresh, activePopState.extraDetail, false);
          const liveRow = findLiveRowByPid(pid);
          if (liveRow) {
            const rr = liveRow.getBoundingClientRect();
            const ac = liveRow.querySelector('.proc-name-line') || liveRow.children[1] || liveRow;
            const cr = ac.getBoundingClientRect();
            lastAnchorRect = { left: cr.left, right: rr.right, top: rr.top, bottom: rr.bottom };
            positionPopoverNearRect(activePopEl, lastAnchorRect, { width: 430, align: 'left', preferHeight: 270, gap: 6 });
          }
        }
      } else if (!pointerInsidePop) {
        paintDetailCard(activePopEl, activePopState.proc, activePopState.extraDetail, true);
      }
    },
    destroy() {
      clearTimers();
      hostEl.removeEventListener('mouseover', onMouseOver);
      hostEl.removeEventListener('mouseleave', onMouseLeave);
      if (activePopState && activePopState.host === hostEl) {
        closeProcessPopover();
      }
    },
  };
}
