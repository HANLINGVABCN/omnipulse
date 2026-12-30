import { api, closeModal, copyText, esc, fmtBytes, navigateTo, showModal, syncHashRoute, toast } from '../api.js';
import { bindNodeProcsHoverPopover, bindProcessRowHoverPopover, closeProcessPopover } from './process_popover.js';

let procNodeID = '';
let pendingOpenPID = 0;
let procSubTab = 'procs'; // 'procs' | 'systemd'
let sysdSearch = '';
let sysdFilter = 'all'; // 'all' | 'active' | 'failed' | 'enabled'
let procSearch = '';
let procFilter = 'all'; // 'all' | 'running' | 'hot' | 'zombie'
let procShowKernel = false;
let procViewMode = 'list'; // 'list' | 'tree'
let procSortBy = 'cpu'; // 'cpu' | 'mem' | 'pid' | 'io' | 'threads' | 'uptime'
let procSortAsc = false;
let procAutoRefresh = true;
let procPollTimer = null;
let procPollInFlight = false;
let procActiveNodeID = '';
let activeProcHoverCtrl = null;

export function setProcessesSelectedNode(id, openPid = 0, subTab = '') {
  if (!id || id !== procNodeID) {
    stopProcessesAutoRefresh();
  }
  procNodeID = id || '';
  pendingOpenPID = Number(openPid) || 0;
  if (subTab === 'systemd' || subTab === 'procs') {
    procSubTab = subTab;
  }
}

export function stopProcessesAutoRefresh() {
  if (procPollTimer) {
    clearInterval(procPollTimer);
    procPollTimer = null;
  }
  if (activeProcHoverCtrl) {
    try { activeProcHoverCtrl.destroy(); } catch {}
    activeProcHoverCtrl = null;
  }
  closeProcessPopover();
  procPollInFlight = false;
  procActiveNodeID = '';
}

function fmtDuration(sec) {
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

function fmtUnixTime(ts) {
  if (!ts) return '-';
  try {
    return new Date(ts * 1000).toLocaleString('zh-CN', { hour12: false });
  } catch {
    return '-';
  }
}

function barTone(pct) {
  if (pct >= 90) return ' is-danger';
  if (pct >= 75) return ' is-warn';
  return '';
}

function stateBadgeHTML(st) {
  switch (st) {
    case 'R': return '<span class="badge ok">运行 (R)</span>';
    case 'D': return '<span class="badge warn">IO阻塞 (D)</span>';
    case 'Z': return '<span class="badge danger">僵尸 (Z)</span>';
    case 'T':
    case 't': return '<span class="badge warn">暂停 (T)</span>';
    default: return `<span class="badge">休眠 (${esc(st || 'S')})</span>`;
  }
}

function signalLabel(sig) {
  switch (sig) {
    case 'TERM': return '优雅终止 (SIGTERM)';
    case 'KILL': return '强制杀死 (SIGKILL)';
    case 'HUP': return '重载配置 (SIGHUP)';
    case 'STOP': return '暂停挂起 (SIGSTOP)';
    case 'CONT': return '恢复运行 (SIGCONT)';
    default: return `SIG${sig}`;
  }
}

export async function renderProcessesView(container, ctx = {}) {
  if (procNodeID) {
    syncHashRoute(`processes/${encodeURIComponent(procNodeID)}`);
    try {
      await renderProcessNodeDetail(container, procNodeID, ctx);
      return;
    } catch (err) {
      if (err && err.status === 404) {
        stopProcessesAutoRefresh();
        procNodeID = '';
        toast('该节点已不存在，已返回机器列表', 'info');
      } else {
        throw err;
      }
    }
  }
  stopProcessesAutoRefresh();
  syncHashRoute(ctx && ctx.bypassFocus ? 'processes?all=1' : 'processes');
  await renderProcessNodeList(container);
}

async function renderProcessNodeList(container) {
  const ov = await api('/api/processes/overview');
  const nodes = Array.isArray(ov.nodes) ? ov.nodes : [];
  const onlineCount = nodes.filter(n => n.online).length;
  const totalProcs = nodes.reduce((s, n) => s + ((n.sys_metrics && n.sys_metrics.procs_total) || 0), 0);
  const lockCount = nodes.filter(n => n.protected_lock).length;

  container.innerHTML = `
    <div class="page-head">
      <div>
        <div class="page-title">⚙️ 多机进程管理</div>
        <div class="page-desc">实时查看任意节点的进程列表、进程树、CPU / 内存 / 磁盘 I/O 与监听端口详情，并支持安全信号控制</div>
      </div>
      <div class="btn-row">
        <button class="btn sm" id="btnProcListRef">↻ 刷新</button>
      </div>
    </div>

    <div class="grid-stats">
      <div class="stat-card"><div class="stat-label">可管理机器</div><div class="stat-val">${nodes.length}</div></div>
      <div class="stat-card"><div class="stat-label">在线节点</div><div class="stat-val" style="color:var(--ui-ok)">${onlineCount}</div></div>
      <div class="stat-card"><div class="stat-label">已上报总进程</div><div class="stat-val" style="color:var(--ui-accent)">${totalProcs || '-'}</div></div>
      <div class="stat-card"><div class="stat-label">高敏保护锁 (只读)</div><div class="stat-val">${lockCount}</div></div>
    </div>

    ${nodes.length === 0 ? `<div class="card muted">暂无服务器节点，请先在「节点」中添加机器。</div>` : `
      <div class="grid-cards">
        ${nodes.map(n => {
          const sm = n.sys_metrics || {};
          const cpuPct = Math.round(sm.cpu_percent || 0);
          const memPct = sm.mem_total ? Math.round((sm.mem_used / sm.mem_total) * 100) : 0;
          const stCls = n.online ? 'ok' : 'danger';
          const stTxt = n.online ? '在线' : '离线';
          return `
            <a class="card clickable-card card-link" data-nav href="/processes/${encodeURIComponent(n.node_id)}">
              <div class="card-head">
                <div>
                  <div class="card-title">🖥️ ${n.protected_lock ? '🔒 ' : ''}${esc(n.alias || n.node_id)}</div>
                  <div class="muted mono" style="font-size:11px">${esc(n.public_ipv4 || n.public_ipv6 || n.node_id)}</div>
                </div>
                <div class="btn-row">
                  <span class="badge ${stCls}">${stTxt}</span>
                </div>
              </div>
              <div style="display:flex;flex-wrap:wrap;gap:6px;margin-bottom:10px">
                <span class="badge mono">Load ${(sm.load1 || 0).toFixed(2)}</span>
                ${sm.procs_total ? `<span class="badge accent mono probe-procs-badge" data-procs-node="${esc(n.node_id)}" data-procs-alias="${esc(n.alias || n.node_id)}" data-procs-online="${n.online ? '1' : '0'}" data-procs-total="${sm.procs_total}" data-procs-running="${sm.procs_running || 0}">进程 ${sm.procs_running || 0} 运行 / ${sm.procs_total} 总</span>` : `<span class="badge">进程待采样</span>`}
                ${n.protected_lock ? `<span class="badge warn">🔒 仅只读</span>` : ''}
              </div>
              <div style="display:grid;gap:6px;font-size:12px;margin-bottom:10px">
                <div>
                  <div class="node-metric-row"><span>CPU</span><span class="mono">${cpuPct}%</span></div>
                  <div class="bar-track"><div class="bar-fill${barTone(cpuPct)}" style="width:${Math.min(100, cpuPct)}%"></div></div>
                </div>
                <div>
                  <div class="node-metric-row"><span>内存</span><span class="mono">${fmtBytes(sm.mem_used)} / ${fmtBytes(sm.mem_total)} (${memPct}%)</span></div>
                  <div class="bar-track"><div class="bar-fill${barTone(memPct)}" style="width:${Math.min(100, memPct)}%"></div></div>
                </div>
              </div>
              <div style="display:flex;justify-content:space-between;align-items:center;font-size:12px">
                <span class="muted">管理实时进程、进程树与信号控制</span>
                <span style="color:var(--ui-accent);font-weight:600">进入管理 ›</span>
              </div>
            </a>
          `;
        }).join('')}
      </div>
    `}
  `;
  container.querySelector('#btnProcListRef').onclick = () => renderProcessesView(container);
  container.querySelectorAll('[data-procs-node]').forEach(el => {
    bindNodeProcsHoverPopover(el, {
      nodeId: el.dataset.procsNode,
      alias: el.dataset.procsAlias || el.dataset.procsNode,
      online: el.dataset.procsOnline === '1',
      procsTotal: Number(el.dataset.procsTotal) || 0,
      procsRunning: Number(el.dataset.procsRunning) || 0,
      onOpenPid: (pid) => navigateTo(`/processes/${encodeURIComponent(el.dataset.procsNode)}?pid=${encodeURIComponent(pid)}`),
    });
  });
}

function buildProcessTreeRows(items) {
  const byPID = new Map();
  const childrenMap = new Map();
  for (const p of items) {
    byPID.set(p.pid, p);
  }
  const roots = [];
  for (const p of items) {
    if (p.ppid > 0 && p.ppid !== p.pid && byPID.has(p.ppid)) {
      if (!childrenMap.has(p.ppid)) childrenMap.set(p.ppid, []);
      childrenMap.get(p.ppid).push(p);
    } else {
      roots.push(p);
    }
  }
  const sortFn = (a, b) => a.pid - b.pid;
  roots.sort(sortFn);
  for (const arr of childrenMap.values()) arr.sort(sortFn);

  const out = [];
  const visited = new Set();
  const walk = (node, depth, isLast) => {
    if (visited.has(node.pid)) return;
    visited.add(node.pid);
    out.push({ proc: node, depth, isLast });
    const kids = childrenMap.get(node.pid) || [];
    kids.forEach((k, idx) => walk(k, depth + 1, idx === kids.length - 1));
  };
  roots.forEach((r, idx) => walk(r, 0, idx === roots.length - 1));
  for (const p of items) {
    if (!visited.has(p.pid)) out.push({ proc: p, depth: 0, isLast: true });
  }
  return out;
}

async function renderProcessNodeDetail(container, nodeID, ctx) {
  stopProcessesAutoRefresh();
  procActiveNodeID = nodeID;

  let initialResp = null;
  let initialErr = null;
  try {
    initialResp = await api(`/api/processes/nodes/${encodeURIComponent(nodeID)}/list`, { timeoutMs: 10000 });
  } catch (err) {
    if (err && err.status === 404) throw err;
    initialErr = err;
  }

  let nodeMeta = (initialResp && initialResp.node) || { node_id: nodeID, alias: nodeID, protected_lock: false };
  if (initialErr) {
    try {
      const ov = await api('/api/processes/overview');
      const found = (ov.nodes || []).find(x => x.node_id === nodeID);
      if (found) nodeMeta = found;
    } catch {}
  }

  container.innerHTML = `
    <div class="breadcrumb-bar">
      <div class="crumb-left">
        <a class="btn sm" data-nav href="/processes?all=1">← 返回机器列表</a>
        <div class="crumb-trail"><a class="crumb-link" data-nav href="/processes?all=1">进程管理</a><span class="muted">/</span><span>${esc(nodeMeta.alias || nodeID)}</span></div>
      </div>
      <div class="btn-row" style="flex-wrap:wrap">
        <a class="btn sm" data-nav href="/nodes/${encodeURIComponent(nodeID)}/status">📊 节点状态</a>
        <a class="btn sm" data-nav href="/docker/${encodeURIComponent(nodeID)}">🐳 容器</a>
        <a class="btn sm" data-nav href="/terminal?hostName=${encodeURIComponent(nodeMeta.alias || nodeID)}">💻 SSH</a>
        <button type="button" class="btn sm ${procAutoRefresh ? 'primary' : ''}" id="btnProcAutoToggle" style="${procSubTab === 'systemd' ? 'display:none' : ''}">${procAutoRefresh ? '● 实时 3s' : '⏸ 已暂停'}</button>
        <button type="button" class="btn sm" id="btnProcRefNow">↻ 刷新</button>
      </div>
    </div>

    <div class="tab-bar" style="margin-bottom:10px">
      <button type="button" class="tab-btn ${procSubTab === 'procs' ? 'active' : ''}" data-ptab="procs">⚙️ 实时进程与进程树</button>
      <button type="button" class="tab-btn ${procSubTab === 'systemd' ? 'active' : ''}" data-ptab="systemd">🧩 Systemd 系统服务</button>
    </div>

    ${nodeMeta.protected_lock ? `
      <div class="callout-warn" style="margin-bottom:10px">
        🔒 <strong>高敏保护锁已开启</strong>：当前可完整查看进程、服务状态与日志，但已禁止通过面板终止进程或启停 Systemd 服务。
      </div>
    ` : ''}

    <div id="procMainWrap" class="${procSubTab === 'systemd' ? 'hidden' : ''}">
    <div id="procKpiHost"></div>

    <div class="nodes-toolbar" style="margin-bottom:10px">
      <div class="nodes-toolbar-left">
        <div class="nodes-search-box">
          <svg width="13.5" height="13.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/></svg>
          <input id="procSearchInput" class="input" placeholder="筛选 PID / 进程名 / 命令行 / 用户 / 服务..." value="${esc(procSearch)}" />
          <button id="btnProcSearchClear" type="button" class="nodes-search-clear ${procSearch ? '' : 'hidden'}" title="清空搜索">✕</button>
        </div>
        <div class="filter-pills" id="procFilterPills">
          <button type="button" class="filter-pill ${procFilter === 'all' ? 'active' : ''}" data-pf="all">全部 <span class="pill-cnt" id="pfCntAll">0</span></button>
          <button type="button" class="filter-pill ${procFilter === 'running' ? 'active' : ''}" data-pf="running">运行中 <span class="pill-cnt" id="pfCntRun">0</span></button>
          <button type="button" class="filter-pill ${procFilter === 'hot' ? 'active' : ''}" data-pf="hot">高占用 <span class="pill-cnt" id="pfCntHot">0</span></button>
          <button type="button" class="filter-pill ${procFilter === 'zombie' ? 'active' : ''}" data-pf="zombie">僵尸 <span class="pill-cnt" id="pfCntZom">0</span></button>
        </div>
      </div>
      <div class="nodes-toolbar-right">
        <label class="inline-field" style="font-size:12px;cursor:pointer;white-space:nowrap" title="显示内核线程（如 kworker / ksoftirqd）">
          <input type="checkbox" id="chkProcKernel" ${procShowKernel ? 'checked' : ''}> 含内核线程
        </label>
        <div class="view-seg" role="group" aria-label="进程视图">
          <button type="button" class="view-seg-btn ${procViewMode === 'list' ? 'active' : ''}" data-pvm="list">☰ 列表</button>
          <button type="button" class="view-seg-btn ${procViewMode === 'tree' ? 'active' : ''}" data-pvm="tree">🌳 进程树</button>
        </div>
      </div>
    </div>

    <div id="procTableHost"></div>
    </div>
    <div id="systemdWrap" class="${procSubTab === 'systemd' ? '' : 'hidden'}"></div>
  `;

  let latestData = initialResp;
  const kpiHost = container.querySelector('#procKpiHost');
  const tableHost = container.querySelector('#procTableHost');

  const sendSignalAction = async (proc, signal) => {
    const label = signalLabel(signal);
    const isDestructive = signal === 'TERM' || signal === 'KILL';
    const warnLine = signal === 'KILL'
      ? '⚠️ SIGKILL 会立刻强制结束进程，不会给程序保存数据或清理临时文件的机会。'
      : (signal === 'TERM' ? 'ℹ️ SIGTERM 会请求进程优雅退出。' : `ℹ️ 将向目标进程发送 ${label} 信号。`);
    const ok = await new Promise((resolve) => {
      const card = showModal(`
        <h3>${isDestructive ? '⚠️ 确认进程操作' : '确认发送进程信号'}</h3>
        <div class="callout-${signal === 'KILL' ? 'danger' : 'warn'}" style="font-size:12.5px">${warnLine}</div>
        <div class="code-box" style="font-size:12px;line-height:1.6">
          <div>目标机器：${esc(nodeMeta.alias || nodeID)}</div>
          <div>进程 PID：${proc.pid}（用户：${esc(proc.user || '-')}）</div>
          <div>进程名称：${esc(proc.name)}</div>
          ${proc.cmdline ? `<div style="word-break:break-all">完整命令：${esc(proc.cmdline)}</div>` : ''}
          <div>执行动作：${esc(label)}</div>
        </div>
        <div class="btn-row" style="justify-content:flex-end">
          <button type="button" class="btn" id="psCancel">取消</button>
          <button type="button" class="btn ${isDestructive ? 'danger' : 'primary'}" id="psConfirm">确认发送 ${esc(signal)}</button>
        </div>
      `);
      card.querySelector('#psCancel').onclick = () => { closeModal(); resolve(false); };
      card.querySelector('#psConfirm').onclick = () => { closeModal(); resolve(true); };
    });
    if (!ok) return false;
    try {
      await api(`/api/processes/nodes/${encodeURIComponent(nodeID)}/signal`, {
        method: 'POST',
        json: { pid: proc.pid, signal },
      });
      toast(`已向 PID ${proc.pid} (${proc.name}) 发送 SIG${signal}`, 'ok');
      setTimeout(() => fetchAndPaint(true), 350);
      return true;
    } catch (err) {
      toast(err.message || '发送信号失败', 'err');
      return false;
    }
  };

  const openProcessDetailModal = async (pid) => {
    const card = showModal(`
      <div style="display:flex;align-items:center;justify-content:space-between;gap:8px">
        <h3 style="margin:0">🔍 进程深度详情 · PID <span class="mono">${esc(pid)}</span></h3>
        <button type="button" class="btn sm" id="pdCloseTop">关闭</button>
      </div>
      <div id="pdBody" class="muted" style="padding:18px 0">正在读取 ${esc(nodeMeta.alias || nodeID)} 上 PID ${esc(pid)} 的实时详情...</div>
    `);
    card.style.maxWidth = '860px';
    card.querySelector('#pdCloseTop').onclick = closeModal;
    const body = card.querySelector('#pdBody');

    try {
      const d = await api(`/api/processes/nodes/${encodeURIComponent(nodeID)}/detail?pid=${encodeURIComponent(pid)}`);
      const p = d.process || {};
      const selfPID = d.self_pid || 0;
      const isProtected = p.pid <= 1 || p.pid === selfPID || p.is_kernel || !!nodeMeta.protected_lock;
      const protectReason = nodeMeta.protected_lock
        ? '节点已开启高敏保护锁'
        : (p.pid <= 1 ? '系统初始化进程受保护' : (p.pid === selfPID ? 'OmniPulse Agent 自身进程受保护' : (p.is_kernel ? '内核线程受保护' : '')));
      const children = Array.isArray(d.children) ? d.children : [];
      const ports = Array.isArray(d.listening_ports) ? d.listening_ports : [];
      const envs = Array.isArray(d.env_preview) ? d.env_preview : [];

      body.style.padding = '0';
      body.style.color = '';
      body.innerHTML = `
        <div style="display:flex;flex-direction:column;gap:12px;max-height:74vh;overflow:auto;padding-right:2px">
          <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;padding:10px 12px;background:var(--ui-surface-2);border:1px solid var(--ui-border);border-radius:var(--ui-radius-sm)">
            <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap">
              <strong class="mono" style="font-size:14px">${esc(p.name)}</strong>
              ${stateBadgeHTML(p.state)}
              <span class="badge mono">PID ${p.pid}</span>
              ${p.ppid > 0 ? `<button type="button" class="badge mono" id="pdJumpParent" style="cursor:pointer" title="点击查看父进程详情">PPID ${p.ppid}${d.parent_name ? ' · ' + esc(d.parent_name) : ''}</button>` : ''}
              ${p.cgroup ? `<span class="badge accent mono">${esc(p.cgroup)}</span>` : ''}
              ${p.pid === selfPID ? `<span class="badge ok">OmniPulse Agent</span>` : ''}
            </div>
            <div class="btn-row" style="flex-wrap:wrap">
              <button type="button" class="btn sm" id="pdRef">↻ 刷新</button>
              <button type="button" class="btn sm pd-sig" data-sig="HUP" ${isProtected ? `disabled title="${esc(protectReason)}"` : ''}>重载 HUP</button>
              ${p.state === 'T' || p.state === 't'
                ? `<button type="button" class="btn sm primary pd-sig" data-sig="CONT" ${isProtected ? `disabled title="${esc(protectReason)}"` : ''}>▶ 恢复 CONT</button>`
                : `<button type="button" class="btn sm pd-sig" data-sig="STOP" ${isProtected ? `disabled title="${esc(protectReason)}"` : ''}>⏸ 暂停 STOP</button>`}
              <button type="button" class="btn sm warn pd-sig" data-sig="TERM" ${isProtected ? `disabled title="${esc(protectReason)}"` : ''}>⏹ 终止 TERM</button>
              <button type="button" class="btn sm danger pd-sig" data-sig="KILL" ${isProtected ? `disabled title="${esc(protectReason)}"` : ''}>⚡ 强杀 KILL</button>
            </div>
          </div>

          <div class="kpi-strip" style="margin:0">
            <div class="kpi-cell"><span class="kpi-k">CPU 占用</span><span class="kpi-v mono" style="font-size:15px">${Number(p.cpu_percent || 0).toFixed(2)}%</span></div>
            <div class="kpi-cell"><span class="kpi-k">物理内存 RSS</span><span class="kpi-v mono" style="font-size:15px">${fmtBytes(p.rss)} <span class="muted" style="font-size:11px">(${Number(p.mem_percent || 0).toFixed(1)}%)</span></span></div>
            <div class="kpi-cell"><span class="kpi-k">线程 / FD</span><span class="kpi-v mono" style="font-size:15px">${p.threads || 1} / ${p.fd_count || 0}</span></div>
            <div class="kpi-cell"><span class="kpi-k">运行时长</span><span class="kpi-v mono" style="font-size:14px">${fmtDuration(p.uptime_sec)}</span></div>
            <div class="kpi-cell"><span class="kpi-k">用户 / Nice</span><span class="kpi-v mono" style="font-size:14px">${esc(p.user || '-')} (${p.nice ?? 0})</span></div>
          </div>

          <div class="card" style="margin:0">
            <div class="card-head">
              <div class="card-title">命令行与路径信息</div>
              ${p.cmdline ? `<button type="button" class="btn sm" id="pdCopyCmd">📋 复制命令</button>` : ''}
            </div>
            <div style="display:grid;gap:7px;font-size:12.5px">
              <div><span class="muted">完整命令行：</span><div class="code-box" style="margin-top:4px;font-size:11.5px;word-break:break-all">${esc(p.cmdline || `[${p.name}]`)}</div></div>
              <div><span class="muted">可执行文件：</span><span class="mono">${esc(d.exe || '-')}</span></div>
              <div><span class="muted">工作目录：</span><span class="mono">${esc(d.cwd || '-')}</span></div>
              <div><span class="muted">启动时间：</span><span class="mono">${esc(fmtUnixTime(p.start_time))}</span></div>
              <div><span class="muted">内存明细：</span><span class="mono">RSS ${fmtBytes(p.rss)} · VSize ${fmtBytes(p.vsize)}${d.pss ? ` · PSS ${fmtBytes(d.pss)}` : ''}${p.swap ? ` · Swap ${fmtBytes(p.swap)}` : ''}</span></div>
              <div><span class="muted">磁盘 I/O：</span><span class="mono">累计读 ${fmtBytes(p.io_read_bytes)} · 累计写 ${fmtBytes(p.io_write_bytes)}${(p.io_read_rate || p.io_write_rate) ? `（实时 R ${fmtBytes(p.io_read_rate)}/s · W ${fmtBytes(p.io_write_rate)}/s）` : ''}</span></div>
            </div>
          </div>

          <div class="form-grid">
            <div class="card" style="margin:0">
              <div class="card-head"><div class="card-title">🌐 监听网络端口 (${ports.length})</div></div>
              ${ports.length === 0 ? `<div class="muted" style="font-size:12px">该进程当前未监听网络端口</div>` : `
                <div style="display:flex;flex-wrap:wrap;gap:6px">
                  ${ports.map(pt => `<span class="badge ok mono">${esc(pt.proto)}://${esc(pt.addr)}:${pt.port}</span>`).join('')}
                </div>
              `}
            </div>
            <div class="card" style="margin:0">
              <div class="card-head"><div class="card-title">🌳 直接子进程 (${children.length})</div></div>
              ${children.length === 0 ? `<div class="muted" style="font-size:12px">无直接子进程</div>` : `
                <div style="display:flex;flex-wrap:wrap;gap:6px;max-height:110px;overflow:auto">
                  ${children.map(ch => `<button type="button" class="badge mono pd-child-jump" data-pid="${ch.pid}" style="cursor:pointer" title="查看子进程 PID ${ch.pid}">${ch.pid} · ${esc(ch.name)} (${fmtBytes(ch.rss)})</button>`).join('')}
                </div>
              `}
            </div>
          </div>

          ${envs.length > 0 ? `
            <details class="card" style="margin:0">
              <summary style="cursor:pointer;font-size:12.5px;font-weight:600">🔑 进程环境变量预览 (${envs.length} 项 · 敏感字段已自动脱敏)</summary>
              <pre class="code-box" style="margin-top:8px;max-height:180px;overflow:auto;font-size:11px">${esc(envs.join('\n'))}</pre>
            </details>
          ` : ''}
        </div>
      `;

      const copyBtn = body.querySelector('#pdCopyCmd');
      if (copyBtn) copyBtn.onclick = () => copyText(p.cmdline || '');
      const refBtn = body.querySelector('#pdRef');
      if (refBtn) refBtn.onclick = () => openProcessDetailModal(pid);
      const jumpParent = body.querySelector('#pdJumpParent');
      if (jumpParent && p.ppid > 0) jumpParent.onclick = () => openProcessDetailModal(p.ppid);
      body.querySelectorAll('.pd-child-jump').forEach(btn => {
        btn.onclick = () => openProcessDetailModal(Number(btn.dataset.pid));
      });
      body.querySelectorAll('.pd-sig').forEach(btn => {
        btn.onclick = async () => {
          const sent = await sendSignalAction(p, btn.dataset.sig);
          if (sent && (btn.dataset.sig === 'TERM' || btn.dataset.sig === 'KILL')) {
            closeModal();
          } else if (sent) {
            setTimeout(() => openProcessDetailModal(pid), 400);
          }
        };
      });
    } catch (err) {
      body.innerHTML = `<div class="callout-danger">读取进程 PID ${esc(pid)} 详情失败：${esc(err.message)}</div>`;
    }
  };

  const paintData = () => {
    if (!tableHost || !document.body.contains(tableHost)) return;
    if (!latestData) {
      kpiHost.innerHTML = '';
      const isLegacy = initialErr && initialErr.data && initialErr.data.agent_legacy;
      tableHost.innerHTML = `
        <div class="card">
          <div class="callout-${isLegacy ? 'warn' : 'danger'}" style="margin:0">
            ${esc((initialErr && initialErr.message) || '无法加载实时进程列表')}
          </div>
          ${isLegacy ? `<div class="btn-row" style="margin-top:10px"><a class="btn sm primary" data-nav href="/nodes/${encodeURIComponent(nodeID)}/status">前往节点详情更新子机</a></div>` : ''}
        </div>
      `;
      return;
    }

    const sum = latestData.summary || {};
    const allItems = Array.isArray(latestData.items) ? latestData.items : [];
    const selfPID = latestData.self_pid || 0;
    const memPct = sum.mem_total ? Math.round((sum.mem_used / sum.mem_total) * 100) : 0;

    kpiHost.innerHTML = `
      <div class="kpi-strip">
        <div class="kpi-cell"><span class="kpi-k">总进程 / 运行中</span><span class="kpi-v mono">${sum.total || allItems.length} / <span style="color:var(--ui-ok)">${sum.running || 0}</span></span></div>
        <div class="kpi-cell"><span class="kpi-k">休眠 / 僵尸</span><span class="kpi-v mono">${sum.sleeping || 0} / <span style="color:${(sum.zombie || 0) > 0 ? 'var(--ui-danger)' : 'var(--ui-muted)'}">${sum.zombie || 0}</span></span></div>
        <div class="kpi-cell"><span class="kpi-k">总线程数</span><span class="kpi-v mono">${sum.threads_total || 0}</span></div>
        <div class="kpi-cell"><span class="kpi-k">内存使用</span><span class="kpi-v mono" style="font-size:14px">${fmtBytes(sum.mem_used)} / ${fmtBytes(sum.mem_total)} (${memPct}%)</span></div>
        <div class="kpi-cell"><span class="kpi-k">系统负载</span><span class="kpi-v mono" style="font-size:14px">${(sum.load1 || 0).toFixed(2)} · ${(sum.load5 || 0).toFixed(2)} · ${(sum.load15 || 0).toFixed(2)}</span></div>
      </div>
    `;

    const baseList = procShowKernel ? allItems : allItems.filter(p => !p.is_kernel);
    const runCnt = baseList.filter(p => p.state === 'R').length;
    const hotCnt = baseList.filter(p => (p.cpu_percent || 0) >= 5 || (p.mem_percent || 0) >= 5).length;
    const zomCnt = baseList.filter(p => p.state === 'Z').length;

    const setTxt = (id, v) => { const el = container.querySelector(id); if (el) el.textContent = String(v); };
    setTxt('#pfCntAll', baseList.length);
    setTxt('#pfCntRun', runCnt);
    setTxt('#pfCntHot', hotCnt);
    setTxt('#pfCntZom', zomCnt);

    const q = procSearch.trim().toLowerCase();
    let filtered = baseList.filter(p => {
      if (procFilter === 'running' && p.state !== 'R') return false;
      if (procFilter === 'hot' && !((p.cpu_percent || 0) >= 5 || (p.mem_percent || 0) >= 5)) return false;
      if (procFilter === 'zombie' && p.state !== 'Z') return false;
      if (q) {
        const hay = `${p.pid} ${p.ppid} ${p.name || ''} ${p.cmdline || ''} ${p.user || ''} ${p.cgroup || ''}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    let rowsToRender;
    if (procViewMode === 'tree') {
      rowsToRender = buildProcessTreeRows(filtered);
    } else {
      filtered.sort((a, b) => {
        let diff = 0;
        switch (procSortBy) {
          case 'mem': diff = (b.rss || 0) - (a.rss || 0); break;
          case 'pid': diff = (a.pid || 0) - (b.pid || 0); break;
          case 'io': diff = ((b.io_read_rate || 0) + (b.io_write_rate || 0)) - ((a.io_read_rate || 0) + (a.io_write_rate || 0)); break;
          case 'threads': diff = (b.threads || 0) - (a.threads || 0); break;
          case 'uptime': diff = (b.uptime_sec || 0) - (a.uptime_sec || 0); break;
          default: diff = (b.cpu_percent || 0) - (a.cpu_percent || 0); break;
        }
        if (diff === 0) diff = (b.rss || 0) - (a.rss || 0);
        return procSortAsc ? -diff : diff;
      });
      rowsToRender = filtered.map(p => ({ proc: p, depth: 0, isLast: false }));
    }

    const sortArrow = (col) => {
      if (procViewMode === 'tree') return '';
      if (procSortBy !== col) return '<span class="sort-ind">⇅</span>';
      return `<span class="sort-ind active">${procSortAsc ? '↑' : '↓'}</span>`;
    };

    if (rowsToRender.length === 0) {
      tableHost.innerHTML = `<div class="card empty-state"><div>当前筛选条件下没有匹配的进程</div></div>`;
      return;
    }

    tableHost.innerHTML = `
      <div class="compact-panel">
        <div class="table-wrap">
          <table class="nodes-table proc-table">
            <thead>
              <tr>
                <th class="sortable-th" data-psort="pid" style="width:76px">PID ${sortArrow('pid')}</th>
                <th>进程名 / 完整命令</th>
                <th style="width:88px">用户</th>
                <th style="width:88px">状态</th>
                <th class="sortable-th" data-psort="cpu" style="width:125px">CPU ${sortArrow('cpu')}</th>
                <th class="sortable-th" data-psort="mem" style="width:155px">内存 ${sortArrow('mem')}</th>
                <th class="sortable-th" data-psort="io" style="width:128px">磁盘 I/O ${sortArrow('io')}</th>
                <th class="sortable-th" data-psort="threads" style="width:86px">线程/FD ${sortArrow('threads')}</th>
                <th class="sortable-th" data-psort="uptime" style="width:80px">运行 ${sortArrow('uptime')}</th>
                <th style="width:162px;text-align:right">操作</th>
              </tr>
            </thead>
            <tbody>
              ${rowsToRender.map(({ proc: p, depth }) => {
                const isSelf = p.pid === selfPID;
                const noAct = p.pid <= 1 || isSelf || p.is_kernel || !!nodeMeta.protected_lock;
                const treePad = procViewMode === 'tree' && depth > 0
                  ? `<span class="proc-tree-indent" style="padding-left:${Math.min(depth, 7) * 14}px">${'└─ '}</span>`
                  : '';
                const ioRate = (p.io_read_rate || 0) + (p.io_write_rate || 0);
                const ioHtml = ioRate > 0
                  ? `<span class="mono" style="font-size:11px">R ${fmtBytes(p.io_read_rate)}/s<br>W ${fmtBytes(p.io_write_rate)}/s</span>`
                  : ((p.io_read_bytes || p.io_write_bytes)
                    ? `<span class="mono muted" style="font-size:10.5px">累 ${fmtBytes((p.io_read_bytes || 0) + (p.io_write_bytes || 0))}</span>`
                    : `<span class="muted">-</span>`);
                const cmdSub = p.cmdline && p.cmdline !== p.name ? p.cmdline : '';
                return `
                  <tr class="proc-row" data-pid="${p.pid}">
                    <td class="mono muted">${p.pid}</td>
                    <td>
                      <div class="proc-name-line">
                        ${treePad}<strong class="mono">${esc(p.name)}</strong>
                        ${isSelf ? `<span class="badge ok" style="font-size:10px;padding:0 5px">Agent</span>` : ''}
                        ${p.is_kernel ? `<span class="badge" style="font-size:10px;padding:0 5px">内核</span>` : ''}
                        ${p.cgroup ? `<span class="badge accent mono" style="font-size:10px;padding:0 5px">${esc(p.cgroup)}</span>` : ''}
                      </div>
                      ${cmdSub ? `<div class="muted mono proc-cmd-sub">${esc(cmdSub)}</div>` : ''}
                    </td>
                    <td class="mono muted" style="font-size:12px">${esc(p.user || '-')}</td>
                    <td>${stateBadgeHTML(p.state)}</td>
                    <td>
                      <div class="node-table-bar">
                        <div class="bar-track"><div class="bar-fill${barTone(p.cpu_percent)}" style="width:${Math.min(100, p.cpu_percent || 0).toFixed(1)}%"></div></div>
                        <span class="mono">${Number(p.cpu_percent || 0).toFixed(1)}%</span>
                      </div>
                    </td>
                    <td>
                      <div class="node-table-bar">
                        <div class="bar-track"><div class="bar-fill${barTone(p.mem_percent)}" style="width:${Math.min(100, p.mem_percent || 0).toFixed(1)}%"></div></div>
                        <span class="mono" style="min-width:68px">${fmtBytes(p.rss)}</span>
                      </div>
                    </td>
                    <td>${ioHtml}</td>
                    <td class="mono muted" style="font-size:11.5px">${p.threads || 1} / ${p.fd_count || 0}</td>
                    <td class="mono muted" style="font-size:11.5px;white-space:nowrap">${fmtDuration(p.uptime_sec)}</td>
                    <td style="text-align:right;white-space:nowrap">
                      <div class="btn-row" style="justify-content:flex-end;gap:4px">
                        <button type="button" class="btn sm p-act-det" data-pid="${p.pid}">详情</button>
                        <button type="button" class="btn sm warn p-act-sig" data-pid="${p.pid}" data-sig="TERM" ${noAct ? 'disabled' : ''} title="${noAct ? '系统/Agent/内核线程或保护锁禁止操作' : '发送 SIGTERM 优雅终止'}">终止</button>
                        <button type="button" class="btn sm danger p-act-sig" data-pid="${p.pid}" data-sig="KILL" ${noAct ? 'disabled' : ''} title="${noAct ? '系统/Agent/内核线程或保护锁禁止操作' : '发送 SIGKILL 强制杀死'}">强杀</button>
                      </div>
                    </td>
                  </tr>
                `;
              }).join('')}
            </tbody>
          </table>
        </div>
      </div>
    `;

    tableHost.querySelectorAll('[data-psort]').forEach(th => {
      th.onclick = () => {
        if (procViewMode === 'tree') return;
        const col = th.dataset.psort;
        if (procSortBy === col) procSortAsc = !procSortAsc;
        else { procSortBy = col; procSortAsc = col === 'pid'; }
        paintData();
      };
    });
    tableHost.querySelectorAll('.p-act-det').forEach(btn => {
      btn.onclick = (e) => {
        e.stopPropagation();
        openProcessDetailModal(Number(btn.dataset.pid));
      };
    });
    tableHost.querySelectorAll('.p-act-sig').forEach(btn => {
      btn.onclick = (e) => {
        e.stopPropagation();
        const pid = Number(btn.dataset.pid);
        const proc = allItems.find(x => x.pid === pid);
        if (proc) sendSignalAction(proc, btn.dataset.sig);
      };
    });
    tableHost.querySelectorAll('.proc-row').forEach(tr => {
      tr.onclick = (e) => {
        if (e.target.closest('button, a')) return;
        closeProcessPopover();
        openProcessDetailModal(Number(tr.dataset.pid));
      };
    });
    if (activeProcHoverCtrl) {
      activeProcHoverCtrl.syncItems(allItems);
    }
  };

  const fetchAndPaint = async (silent = false) => {
    if (procPollInFlight || procActiveNodeID !== nodeID) return;
    if (!tableHost || !document.body.contains(tableHost)) {
      stopProcessesAutoRefresh();
      return;
    }
    procPollInFlight = true;
    try {
      latestData = await api(`/api/processes/nodes/${encodeURIComponent(nodeID)}/list`, {
        skipNavAbort: silent,
        timeoutMs: 9000,
      });
      initialErr = null;
      if (latestData && latestData.node) nodeMeta = latestData.node;
      paintData();
    } catch (err) {
      if (!silent) {
        initialErr = err;
        toast(err?.message || '刷新进程列表失败', 'err');
      }
    } finally {
      procPollInFlight = false;
    }
  };

  activeProcHoverCtrl = bindProcessRowHoverPopover(tableHost, {
    nodeId: nodeID,
    rowSelector: 'tr.proc-row',
    ignoreSelector: 'button, a, td:last-child',
    getPidFromRow: (row) => Number(row.dataset.pid),
    getProcessByPid: (pid) => {
      const items = latestData && Array.isArray(latestData.items) ? latestData.items : [];
      return items.find(x => x.pid === pid) || null;
    },
    getSelfPid: () => (latestData && latestData.self_pid) || 0,
    onOpenDetail: (pid) => openProcessDetailModal(pid),
    fetchDetailEnabled: true,
  });

  paintData();

  // Bind static toolbar controls once
  const searchInp = container.querySelector('#procSearchInput');
  const clearBtn = container.querySelector('#btnProcSearchClear');
  if (searchInp) {
    searchInp.oninput = () => {
      procSearch = searchInp.value;
      if (clearBtn) clearBtn.classList.toggle('hidden', !procSearch);
      paintData();
    };
  }
  if (clearBtn && searchInp) {
    clearBtn.onclick = () => {
      procSearch = '';
      searchInp.value = '';
      clearBtn.classList.add('hidden');
      paintData();
      searchInp.focus();
    };
  }
  container.querySelectorAll('[data-pf]').forEach(pill => {
    pill.onclick = () => {
      procFilter = pill.dataset.pf;
      container.querySelectorAll('[data-pf]').forEach(p => p.classList.toggle('active', p === pill));
      paintData();
    };
  });
  const chkKernel = container.querySelector('#chkProcKernel');
  if (chkKernel) {
    chkKernel.onchange = () => {
      procShowKernel = chkKernel.checked;
      paintData();
    };
  }
  container.querySelectorAll('[data-pvm]').forEach(btn => {
    btn.onclick = () => {
      procViewMode = btn.dataset.pvm === 'tree' ? 'tree' : 'list';
      container.querySelectorAll('[data-pvm]').forEach(b => b.classList.toggle('active', b === btn));
      paintData();
    };
  });
  const btnAuto = container.querySelector('#btnProcAutoToggle');
  if (btnAuto) {
    btnAuto.onclick = () => {
      procAutoRefresh = !procAutoRefresh;
      btnAuto.classList.toggle('primary', procAutoRefresh);
      btnAuto.textContent = procAutoRefresh ? '● 实时 3s' : '⏸ 已暂停';
    };
  }
  const btnRef = container.querySelector('#btnProcRefNow');
  const procMainWrap = container.querySelector('#procMainWrap');
  const systemdWrap = container.querySelector('#systemdWrap');
  let sysdItems = [];
  let sysdLoaded = false;

  const openSystemdLogsModal = async (unit, lines = 150) => {
    const card = showModal(`
      <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap">
        <h3 style="margin:0">📜 Systemd 日志 · <span class="mono">${esc(unit)}</span></h3>
        <div class="btn-row">
          <select id="sdLogLines" class="input sm" style="width:95px">
            <option value="80" ${lines === 80 ? 'selected' : ''}>最近 80 行</option>
            <option value="150" ${lines === 150 ? 'selected' : ''}>最近 150 行</option>
            <option value="400" ${lines === 400 ? 'selected' : ''}>最近 400 行</option>
            <option value="800" ${lines === 800 ? 'selected' : ''}>最近 800 行</option>
          </select>
          <button type="button" class="btn sm" id="sdLogCopy">📋 复制</button>
          <button type="button" class="btn sm" id="sdLogClose">关闭</button>
        </div>
      </div>
      <pre id="sdLogPre" class="code-box" style="margin-top:8px;max-height:66vh;overflow:auto;font-size:11.5px;white-space:pre-wrap;word-break:break-word">正在读取 journalctl 日志…</pre>
    `);
    card.style.maxWidth = '920px';
    card.querySelector('#sdLogClose').onclick = closeModal;
    const pre = card.querySelector('#sdLogPre');
    const sel = card.querySelector('#sdLogLines');
    let latestLogs = '';
    const loadLogs = async (n) => {
      pre.textContent = '正在读取 journalctl 日志…';
      try {
        const res = await api(`/api/systemd/nodes/${encodeURIComponent(nodeID)}/logs?unit=${encodeURIComponent(unit)}&lines=${n}`, { timeoutMs: 12000 });
        latestLogs = res.logs || '（暂无日志输出）';
        pre.textContent = latestLogs;
        pre.scrollTop = pre.scrollHeight;
      } catch (err) {
        pre.textContent = '读取失败: ' + (err.message || '');
      }
    };
    sel.onchange = () => loadLogs(Number(sel.value) || 150);
    card.querySelector('#sdLogCopy').onclick = () => copyText(latestLogs);
    await loadLogs(lines);
  };

  const paintSystemd = () => {
    const activeCnt = sysdItems.filter(x => x.active_state === 'active').length;
    const failedCnt = sysdItems.filter(x => x.active_state === 'failed').length;
    const enabledCnt = sysdItems.filter(x => x.unit_file === 'enabled').length;
    const q = sysdSearch.trim().toLowerCase();
    const list = sysdItems.filter(x => {
      if (sysdFilter === 'active' && x.active_state !== 'active') return false;
      if (sysdFilter === 'failed' && x.active_state !== 'failed') return false;
      if (sysdFilter === 'enabled' && x.unit_file !== 'enabled') return false;
      if (q && !`${x.unit} ${x.description} ${x.active_state} ${x.unit_file}`.toLowerCase().includes(q)) return false;
      return true;
    });
    const readonly = !!nodeMeta.protected_lock || nodeMeta.is_root === false;
    const roTip = nodeMeta.protected_lock ? '节点已开启高敏保护锁' : (nodeMeta.is_root === false ? '非 root 节点无法控制 systemd' : '');

    systemdWrap.innerHTML = `
      <div class="kpi-strip" style="margin-bottom:10px">
        <div class="kpi-cell"><span class="kpi-k">服务总数</span><span class="kpi-v">${sysdItems.length}</span></div>
        <div class="kpi-cell"><span class="kpi-k">运行中 (active)</span><span class="kpi-v" style="color:var(--ui-ok)">${activeCnt}</span></div>
        <div class="kpi-cell"><span class="kpi-k">异常 (failed)</span><span class="kpi-v" style="color:${failedCnt > 0 ? 'var(--ui-danger)' : 'var(--ui-muted)'}">${failedCnt}</span></div>
        <div class="kpi-cell"><span class="kpi-k">开机自启</span><span class="kpi-v" style="color:var(--ui-accent)">${enabledCnt}</span></div>
      </div>
      <div class="nodes-toolbar" style="margin-bottom:10px">
        <div class="nodes-toolbar-left">
          <div class="nodes-search-box">
            <svg width="13.5" height="13.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/></svg>
            <input id="sysdSearchInput" class="input" placeholder="筛选服务名 / 描述..." value="${esc(sysdSearch)}" />
          </div>
          <div class="filter-pills">
            <button type="button" class="filter-pill ${sysdFilter === 'all' ? 'active' : ''}" data-sf="all">全部 <span class="pill-cnt">${sysdItems.length}</span></button>
            <button type="button" class="filter-pill ${sysdFilter === 'active' ? 'active' : ''}" data-sf="active">运行中 <span class="pill-cnt">${activeCnt}</span></button>
            <button type="button" class="filter-pill ${sysdFilter === 'failed' ? 'active' : ''}" data-sf="failed">异常 <span class="pill-cnt">${failedCnt}</span></button>
            <button type="button" class="filter-pill ${sysdFilter === 'enabled' ? 'active' : ''}" data-sf="enabled">开机自启 <span class="pill-cnt">${enabledCnt}</span></button>
          </div>
        </div>
      </div>
      <div class="compact-panel">
        <div class="table-wrap">
          <table class="nodes-table">
            <thead><tr><th>服务名称 (Unit)</th><th>运行状态</th><th>自启状态</th><th>描述</th><th style="text-align:right">控制操作</th></tr></thead>
            <tbody>
              ${list.length === 0 ? `<tr><td colspan="5" class="muted" style="text-align:center;padding:22px">暂无匹配的系统服务</td></tr>` : list.map(u => {
                const stCls = u.active_state === 'active' ? 'ok' : (u.active_state === 'failed' ? 'danger' : '');
                const enCls = u.unit_file === 'enabled' ? 'accent' : '';
                const isRun = u.active_state === 'active';
                const isEn = u.unit_file === 'enabled';
                return `
                  <tr>
                    <td>
                      <div style="display:flex;align-items:center;gap:6px">
                        <strong class="mono">${esc(u.unit)}</strong>
                        ${u.critical ? '<span class="badge warn" title="核心基础设施服务，请谨慎停止">核心</span>' : ''}
                      </div>
                    </td>
                    <td><span class="badge ${stCls} mono">${esc(u.active_state)}${u.sub_state ? ` (${esc(u.sub_state)})` : ''}</span></td>
                    <td><span class="badge ${enCls} mono">${esc(u.unit_file || '-')}</span></td>
                    <td class="muted" style="font-size:12px;max-width:300px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${esc(u.description)}">${esc(u.description || '-')}</td>
                    <td style="text-align:right;white-space:nowrap">
                      <div class="btn-row" style="justify-content:flex-end;gap:4px">
                        <button type="button" class="btn sm" data-sdlog="${esc(u.unit)}">📜 日志</button>
                        ${isRun
                          ? `<button type="button" class="btn sm" data-sdact="restart" data-unit="${esc(u.unit)}" ${readonly ? `disabled title="${esc(roTip)}"` : ''}>↻ 重启</button>
                             <button type="button" class="btn sm danger" data-sdact="stop" data-unit="${esc(u.unit)}" data-crit="${u.critical ? '1' : '0'}" ${readonly ? `disabled title="${esc(roTip)}"` : ''}>⏹ 停止</button>`
                          : `<button type="button" class="btn sm primary" data-sdact="start" data-unit="${esc(u.unit)}" ${readonly ? `disabled title="${esc(roTip)}"` : ''}>▶ 启动</button>`}
                        <button type="button" class="btn sm" data-sdact="${isEn ? 'disable' : 'enable'}" data-unit="${esc(u.unit)}" ${readonly ? `disabled title="${esc(roTip)}"` : ''}>${isEn ? '禁自启' : '设自启'}</button>
                      </div>
                    </td>
                  </tr>
                `;
              }).join('')}
            </tbody>
          </table>
        </div>
      </div>
    `;

    const sInp = systemdWrap.querySelector('#sysdSearchInput');
    if (sInp) sInp.oninput = () => { sysdSearch = sInp.value; paintSystemd(); };
    systemdWrap.querySelectorAll('[data-sf]').forEach(b => {
      b.onclick = () => { sysdFilter = b.dataset.sf; paintSystemd(); };
    });
    systemdWrap.querySelectorAll('[data-sdlog]').forEach(b => {
      b.onclick = () => openSystemdLogsModal(b.dataset.sdlog);
    });
    systemdWrap.querySelectorAll('[data-sdact]').forEach(b => {
      b.onclick = async () => {
        const unit = b.dataset.unit;
        const act = b.dataset.sdact;
        const crit = b.dataset.crit === '1';
        if (act === 'stop' && crit) {
          if (!confirm(`⚠️ 警告：${unit} 是核心基础设施服务，停止它可能导致节点失联或无法 SSH！确定继续？`)) return;
        } else if (act === 'stop' || act === 'disable') {
          if (!confirm(`确定对 ${unit} 执行 ${act}？`)) return;
        }
        b.disabled = true;
        try {
          const res = await api(`/api/systemd/nodes/${encodeURIComponent(nodeID)}/action`, { method: 'POST', json: { unit, action: act } });
          toast(res.message || `已执行 ${act} ${unit}`, 'ok');
          await loadSystemd();
        } catch (err) {
          toast(err.message || '操作失败', 'err');
          b.disabled = false;
        }
      };
    });
  };

  const loadSystemd = async () => {
    systemdWrap.innerHTML = `<div class="card muted" style="padding:20px;text-align:center">正在拉取节点 Systemd 服务列表…</div>`;
    try {
      const res = await api(`/api/systemd/nodes/${encodeURIComponent(nodeID)}/list`, { timeoutMs: 12000 });
      sysdItems = Array.isArray(res.items) ? res.items : [];
      sysdLoaded = true;
      paintSystemd();
    } catch (err) {
      const msg = err?.message || '加载 Systemd 服务列表失败';
      systemdWrap.innerHTML = `<div class="callout-warn">${esc(msg)}</div>`;
    }
  };

  container.querySelectorAll('[data-ptab]').forEach(btn => {
    btn.onclick = async () => {
      closeProcessPopover();
      procSubTab = btn.dataset.ptab === 'systemd' ? 'systemd' : 'procs';
      container.querySelectorAll('[data-ptab]').forEach(b => b.classList.toggle('active', b.dataset.ptab === procSubTab));
      procMainWrap.classList.toggle('hidden', procSubTab === 'systemd');
      systemdWrap.classList.toggle('hidden', procSubTab !== 'systemd');
      if (btnAuto) btnAuto.style.display = procSubTab === 'systemd' ? 'none' : '';
      if (procSubTab === 'systemd' && !sysdLoaded) {
        await loadSystemd();
      }
    };
  });

  if (btnRef) {
    btnRef.onclick = () => {
      if (procSubTab === 'systemd') loadSystemd();
      else fetchAndPaint(false);
    };
  }
  if (procSubTab === 'systemd') {
    loadSystemd();
  }

  if (pendingOpenPID > 0 && latestData) {
    const targetPID = pendingOpenPID;
    pendingOpenPID = 0;
    openProcessDetailModal(targetPID);
  }

  procPollTimer = setInterval(() => {
    if (!procAutoRefresh || document.hidden || procActiveNodeID !== nodeID) return;
    if (!tableHost || !document.body.contains(tableHost)) {
      stopProcessesAutoRefresh();
      return;
    }
    const modal = document.getElementById('modalRoot');
    if (modal && !modal.classList.contains('hidden')) return;
    fetchAndPaint(true);
  }, 3000);
}
