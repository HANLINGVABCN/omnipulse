import { api, copyText, esc, fmtBytes, navigateTo, toast } from '../api.js';
import { openQuotaConfigModal, QUOTA_DIR_SHORT } from './alerts.js';
import { bindProcessRowHoverPopover, closeProcessPopover } from './process_popover.js';

let statusPollTimer = null;
let statusPollInFlight = false;
let statusAutoOn = true;
let statusRankBy = 'cpu'; // 'cpu' | 'mem'
let statusChartRange = 'realtime'; // 'realtime' | '1h' | '6h' | '24h' | '7d' | '30d'
let statusRangeCache = {}; // { [nodeID + '|' + range]: { points, summary } }
let statusActiveNodeID = '';
let statusProcHoverCtrl = null;

export function stopNodeStatusAutoRefresh() {
  if (statusPollTimer) {
    clearInterval(statusPollTimer);
    statusPollTimer = null;
  }
  if (statusProcHoverCtrl) {
    try { statusProcHoverCtrl.destroy(); } catch {}
    statusProcHoverCtrl = null;
  }
  closeProcessPopover();
  statusPollInFlight = false;
  statusActiveNodeID = '';
}

function fmtUptime(sec) {
  const s = Math.max(0, Math.floor(Number(sec || 0)));
  if (!s) return '-';
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  const r = s % 60;
  if (d > 0) return `${d}天 ${h}时 ${m}分`;
  if (h > 0) return `${h}时 ${m}分`;
  if (m > 0) return `${m}分 ${r}秒`;
  return `${r}秒`;
}

function fmtRate(bps) {
  return `${fmtBytes(bps || 0)}/s`;
}

function fmtNum(n) {
  const v = Number(n || 0);
  if (!Number.isFinite(v)) return '0';
  return v.toLocaleString('en-US');
}

function pctTone(pct) {
  if (pct >= 90) return 'danger';
  if (pct >= 75) return 'warn';
  return 'ok';
}

function barTone(pct) {
  if (pct >= 90) return ' is-danger';
  if (pct >= 75) return ' is-warn';
  return '';
}

function fmtProcStateBadge(st) {
  switch (st) {
    case 'R': return '<span class="badge ok">运行</span>';
    case 'D': return '<span class="badge warn">IO阻塞</span>';
    case 'Z': return '<span class="badge danger">僵尸</span>';
    case 'T':
    case 't': return '<span class="badge warn">暂停</span>';
    default: return '<span class="badge">休眠</span>';
  }
}

function renderGaugeSVG(pct, label, colorVar = '', displayText = '') {
  const clamped = Math.max(0, Math.min(100, Number(pct || 0)));
  const r = 34;
  const c = 2 * Math.PI * r;
  const offset = c * (1 - clamped / 100);
  const tone = colorVar || (clamped >= 90 ? 'var(--ui-danger)' : clamped >= 75 ? 'var(--ui-warn)' : 'var(--ui-accent)');
  const pctStr = displayText || (clamped >= 10 || clamped === 0 ? `${Math.round(clamped)}%` : `${clamped.toFixed(1)}%`);
  return `
    <div class="probe-gauge" aria-label="${esc(label)} ${esc(pctStr)}">
      <svg viewBox="0 0 88 88" width="84" height="84">
        <circle class="probe-gauge-track" cx="44" cy="44" r="${r}" fill="none" stroke-width="7.5" />
        <circle class="probe-gauge-arc" cx="44" cy="44" r="${r}" fill="none" stroke="${tone}" stroke-width="7.5"
          stroke-linecap="round"
          stroke-dasharray="${c.toFixed(2)}"
          stroke-dashoffset="${offset.toFixed(2)}"
          transform="rotate(-90 44 44)" />
      </svg>
      <div class="probe-gauge-center">
        <span class="probe-gauge-val mono">${esc(pctStr)}</span>
        <span class="probe-gauge-lbl">${esc(label)}</span>
      </div>
    </div>
  `;
}

function renderDualChartSVG(idSuffix, history, seriesDefs, opts = {}) {
  const pts = Array.isArray(history) ? history : [];
  const W = 520;
  const H = 148;
  const padL = 6;
  const padR = 6;
  const padT = 12;
  const padB = 18;
  const plotW = W - padL - padR;
  const plotH = H - padT - padB;

  let maxY = opts.fixedMax || 0;
  if (!maxY) {
    for (const p of pts) {
      for (const s of seriesDefs) {
        const v = Number(s.get(p) || 0);
        if (v > maxY) maxY = v;
      }
    }
    if (maxY <= 0) maxY = opts.minScale || 1024;
    else maxY = maxY * 1.18;
  }

  const xAt = (i, len) => {
    if (len <= 1) return padL + plotW;
    return padL + (i / (len - 1)) * plotW;
  };
  const yAt = (v) => {
    const ratio = Math.max(0, Math.min(1, Number(v || 0) / maxY));
    return padT + plotH * (1 - ratio);
  };

  const makePath = (getter) => {
    if (pts.length === 0) return { line: '', area: '', lastX: 0, lastY: 0, has: false };
    const coords = pts.length === 1
      ? [
          [padL, yAt(getter(pts[0]))],
          [padL + plotW, yAt(getter(pts[0]))],
        ]
      : pts.map((p, i) => [xAt(i, pts.length), yAt(getter(p))]);
    const line = coords.map(([x, y], i) => `${i === 0 ? 'M' : 'L'}${x.toFixed(1)},${y.toFixed(1)}`).join(' ');
    const baseY = (padT + plotH).toFixed(1);
    const area = `${line} L${coords[coords.length - 1][0].toFixed(1)},${baseY} L${coords[0][0].toFixed(1)},${baseY} Z`;
    const last = coords[coords.length - 1];
    return { line, area, lastX: last[0], lastY: last[1], has: true };
  };

  const fmtTick = opts.fmtTick || ((v) => `${Math.round(v)}%`);
  const firstTs = pts.length > 0 ? pts[0].ts : 0;
  const lastTs = pts.length > 0 ? pts[pts.length - 1].ts : 0;
  const fmtClock = (ts) => {
    if (!ts) return '';
    const d = new Date(ts * 1000);
    const pad = (n) => String(n).padStart(2, '0');
    if (opts.longRange) {
      return `${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
    }
    return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  };

  const defsHTML = seriesDefs.map((s, idx) => `
    <linearGradient id="pg_${esc(idSuffix)}_${idx}" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0%" stop-color="${s.color}" stop-opacity="0.28" />
      <stop offset="100%" stop-color="${s.color}" stop-opacity="0.01" />
    </linearGradient>
  `).join('');

  const pathsHTML = seriesDefs.map((s, idx) => {
    const p = makePath(s.get);
    if (!p.has) return '';
    return `
      <path d="${p.area}" fill="url(#pg_${esc(idSuffix)}_${idx})" />
      <path d="${p.line}" fill="none" stroke="${s.color}" stroke-width="2" stroke-linejoin="round" stroke-linecap="round" />
      <circle cx="${p.lastX.toFixed(1)}" cy="${p.lastY.toFixed(1)}" r="3.2" fill="${s.color}" stroke="var(--ui-surface)" stroke-width="1.5" />
    `;
  }).join('');

  const gridYs = [0, 0.5, 1];
  const gridHTML = gridYs.map(frac => {
    const y = padT + plotH * frac;
    const val = maxY * (1 - frac);
    return `
      <line x1="${padL}" y1="${y.toFixed(1)}" x2="${W - padR}" y2="${y.toFixed(1)}" stroke="var(--ui-border)" stroke-dasharray="${frac === 1 ? '' : '3 4'}" stroke-width="1" />
      <text x="${padL + 3}" y="${(y - 3).toFixed(1)}" fill="var(--ui-muted)" font-size="9.5" font-family="var(--ui-mono)">${esc(fmtTick(val))}</text>
    `;
  }).join('');

  const timeAxis = pts.length > 0 ? `
    <text x="${padL + 2}" y="${H - 3}" fill="var(--ui-muted)" font-size="9.5" font-family="var(--ui-mono)">${esc(fmtClock(firstTs))}</text>
    <text x="${W - padR - 2}" y="${H - 3}" text-anchor="end" fill="var(--ui-muted)" font-size="9.5" font-family="var(--ui-mono)">${esc(fmtClock(lastTs))}</text>
  ` : `<text x="${W / 2}" y="${H / 2}" text-anchor="middle" fill="var(--ui-muted)" font-size="11.5">等待探针心跳采样...</text>`;

  return `
    <svg class="probe-chart-svg" viewBox="0 0 ${W} ${H}" preserveAspectRatio="none">
      <defs>${defsHTML}</defs>
      ${gridHTML}
      ${pathsHTML}
      ${timeAxis}
    </svg>
  `;
}

function buildStatusBodyHTML(nodeID, data) {
  const n = data.node || {};
  const live = data.live || {};
  const sm = live.metrics || n.sys_metrics || {};
  const rangeEntry = statusChartRange !== 'realtime' ? statusRangeCache[nodeID + '|' + statusChartRange] : null;
  const history = rangeEntry && Array.isArray(rangeEntry.points) ? rangeEntry.points : (Array.isArray(data.history) ? data.history : []);
  const isLongRange = statusChartRange === '7d' || statusChartRange === '30d';
  const quota = data.quota || null;
  const transport = data.transport || {};
  const disks = Array.isArray(live.disks) ? live.disks : [];
  const ifaces = Array.isArray(live.interfaces) ? live.interfaces : [];
  const tcpStates = (live.tcp_states && typeof live.tcp_states === 'object') ? live.tcp_states : {};
  const topCPU = Array.isArray(live.top_cpu) ? live.top_cpu : [];
  const topMem = Array.isArray(live.top_mem) ? live.top_mem : [];
  const procSum = live.proc_summary || {};
  const online = !!data.online || n.status === 'online';
  const legacy = !!data.agent_legacy;

  const cpuPct = Number(sm.cpu_percent || 0);
  const cpuUser = Number(sm.cpu_user || 0);
  const cpuSys = Number(sm.cpu_sys || 0);
  const cpuIOWait = Number(sm.cpu_iowait || 0);
  const memPct = sm.mem_total ? (sm.mem_used / sm.mem_total) * 100 : 0;
  const swapPct = sm.swap_total ? (sm.swap_used / sm.swap_total) * 100 : 0;
  const diskPct = sm.disk_total ? (sm.disk_used / sm.disk_total) * 100 : 0;
  const diskAvail = sm.disk_total >= sm.disk_used ? (sm.disk_total - sm.disk_used) : 0;
  const quotaOn = !!(quota && quota.enabled);
  const qPct = quotaOn ? Number(quota.usage_pct || 0) : 0;
  const qWarn = quotaOn ? Number(quota.warn_pct || 80) : 80;
  const qCrit = quotaOn ? Number(quota.crit_pct || 95) : 95;
  const qGaugeColor = qPct >= qCrit ? 'var(--ui-danger)' : qPct >= qWarn ? 'var(--ui-warn)' : 'var(--ui-accent)';
  const qRem = quotaOn && quota.limit_bytes > quota.used_bytes ? (quota.limit_bytes - quota.used_bytes) : 0;
  const qPausePct = quotaOn && Number(quota.auto_pause_pct) > 0 ? Number(quota.auto_pause_pct) : 100;

  const procsRunning = sm.procs_running || procSum.running || 0;
  const procsTotal = sm.procs_total || procSum.total || 0;
  const bootUp = sm.boot_uptime_sec || procSum.boot_uptime_sec || n.uptime_sec || 0;

  const peakNet = history.reduce((mx, p) => Math.max(mx, Number(p.net_rx_rate || 0), Number(p.net_tx_rate || 0)), Math.max(Number(sm.net_rx_rate || 0), Number(sm.net_tx_rate || 0)));
  const peakCPU = history.reduce((mx, p) => Math.max(mx, Number(p.cpu || 0)), cpuPct);

  const rankList = statusRankBy === 'mem' ? topMem : topCPU;

  const tcpOrder = ['ESTABLISHED', 'LISTEN', 'TIME_WAIT', 'CLOSE_WAIT', 'SYN_SENT', 'SYN_RECV', 'FIN_WAIT1', 'FIN_WAIT2'];
  const tcpEntries = tcpOrder.filter(k => tcpStates[k] > 0).map(k => [k, tcpStates[k]]);

  return `
    ${legacy ? `
      <div class="callout-warn" style="margin-bottom:12px">
        ℹ️ 该节点 Agent 版本较旧，当前展示心跳基础探针指标；点击右上角「⬆️ 更新子机」升级后即可解锁<strong>实时进程排行、分区挂载、网卡吞吐与 TCP 状态明细</strong>。
      </div>
    ` : ''}

    ${!online ? `
      <div class="callout-danger" style="margin-bottom:12px">
        🔴 节点当前离线，下方展示的是离线前最后一次记录的系统快照。
      </div>
    ` : ''}

    <!-- Hero 探针身份横幅 -->
    <div class="probe-hero">
      <div class="probe-hero-main">
        <div class="probe-hero-title-row">
          <span class="status-dot ${online ? 'online' : 'danger'}"></span>
          <h2 class="probe-hero-name">${esc(n.alias || nodeID)}</h2>
          <span class="badge ${online ? 'ok' : 'danger'}">${online ? '探针在线' : '已离线'}</span>
          ${sm.virtualization ? `<span class="badge accent">${esc(sm.virtualization)}</span>` : ''}
          ${sm.is_nat ? `<span class="badge warn">NAT</span>` : `<span class="badge">独立公网</span>`}
          ${sm.temperature_c > 0 ? `<span class="badge ${sm.temperature_c >= 80 ? 'danger' : (sm.temperature_c >= 65 ? 'warn' : '')}">🌡 ${sm.temperature_c.toFixed(1)}°C</span>` : ''}
        </div>
        <div class="probe-hero-specs">
          <span><strong>系统</strong> ${esc(sm.os || '-')}</span>
          ${sm.kernel ? `<span class="probe-sep">·</span><span class="mono">内核 ${esc(sm.kernel)}</span>` : ''}
          <span class="probe-sep">·</span>
          <span class="mono">${esc(sm.arch || '-')}</span>
          ${sm.cpu_model ? `<span class="probe-sep">·</span><span title="${esc(sm.cpu_model)}">${esc(sm.cpu_model)} (${sm.cpu_cores || '-'}核)</span>` : `<span>(${sm.cpu_cores || '-'} 核)</span>`}
        </div>
      </div>
      <div class="probe-hero-right">
        <div class="probe-hero-meta-pills">
          <span class="badge mono" title="系统开机已持续运行时长">⏱ 已运行 ${esc(fmtUptime(bootUp))}</span>
          ${transport.wss_rtt_ms > 0 ? `<span class="badge ${transport.wss_rtt_ms < 80 ? 'ok' : transport.wss_rtt_ms < 200 ? 'warn' : 'danger'} mono" title="中枢 WSS 实测延迟">⚡ WSS ${Math.round(transport.wss_rtt_ms)}ms</span>` : ''}
          ${transport.mesh_rtt_ms > 0 ? `<span class="badge accent mono" title="EasyTier 私有组网实测延迟">🕸 Mesh ${Math.round(transport.mesh_rtt_ms)}ms</span>` : ''}
          ${n.public_ipv4 ? `<span class="badge mono copyable-badge" data-copy-ip="${esc(n.public_ipv4)}" title="点击复制 IPv4">${esc(n.public_ipv4)}</span>` : ''}
          ${n.public_ipv6 ? `<span class="badge mono copyable-badge" data-copy-ip="${esc(n.public_ipv6)}" title="点击复制 IPv6">IPv6</span>` : ''}
        </div>
        <div class="btn-row">
          <button type="button" class="btn sm ${statusAutoOn ? 'primary' : ''}" id="btnProbeAutoToggle" title="每 3 秒静默更新探针数据">
            ${statusAutoOn ? '● 实时刷新 3s' : '⏸ 已暂停刷新'}
          </button>
          <button type="button" class="btn sm" id="btnProbeRefreshNow">↻ 刷新</button>
        </div>
      </div>
    </div>

    <!-- 核心四大指标仪表盘 -->
    <div class="probe-gauge-grid">
      <!-- CPU -->
      <div class="card probe-stat-card">
        <div class="probe-stat-top">
          ${renderGaugeSVG(cpuPct, 'CPU')}
          <div class="probe-stat-info">
            <div class="probe-stat-title">处理器负载</div>
            <div class="probe-kv-line"><span class="muted">核心规格</span><strong class="mono">${sm.cpu_cores || '-'} vCPU</strong></div>
            <div class="probe-kv-line"><span class="muted">Load 1/5/15</span><strong class="mono">${sm.cpu_restricted ? '受限 (Android)' : `${(sm.load1 || 0).toFixed(2)} / ${(sm.load5 || 0).toFixed(2)} / ${(sm.load15 || 0).toFixed(2)}`}</strong></div>
            <div class="probe-kv-line"><span class="muted">活跃进程</span><strong class="mono">${sm.cpu_restricted ? '受限 (SELinux)' : `${procsRunning} 运行 / ${procsTotal || '-'} 总`}</strong></div>
          </div>
        </div>
        <div class="probe-sub-strip">
          <div class="probe-seg-bar" title="用户态 ${cpuUser.toFixed(1)}% · 内核态 ${cpuSys.toFixed(1)}% · IO等待 ${cpuIOWait.toFixed(1)}%">
            <span class="pseg-user" style="width:${Math.min(100, cpuUser).toFixed(1)}%"></span>
            <span class="pseg-sys" style="width:${Math.min(100 - Math.min(100, cpuUser), cpuSys).toFixed(1)}%"></span>
            <span class="pseg-io" style="width:${Math.min(100, cpuIOWait).toFixed(1)}%"></span>
          </div>
          <div class="probe-micro-legend mono">
            <span><i class="dot-user"></i>用户 ${cpuUser.toFixed(1)}%</span>
            <span><i class="dot-sys"></i>内核 ${cpuSys.toFixed(1)}%</span>
            <span><i class="dot-io"></i>IO ${cpuIOWait.toFixed(1)}%</span>
          </div>
        </div>
      </div>

      <!-- 内存 & Swap -->
      <div class="card probe-stat-card">
        <div class="probe-stat-top">
          ${renderGaugeSVG(memPct, '内存', memPct >= 90 ? 'var(--ui-danger)' : memPct >= 75 ? 'var(--ui-warn)' : 'var(--ui-ok)')}
          <div class="probe-stat-info">
            <div class="probe-stat-title">物理内存与缓存</div>
            <div class="probe-kv-line"><span class="muted">已用 / 总量</span><strong class="mono">${fmtBytes(sm.mem_used)} / ${fmtBytes(sm.mem_total)}</strong></div>
            <div class="probe-kv-line"><span class="muted">缓存 / 缓冲</span><span class="mono">${fmtBytes(sm.mem_cached)} / ${fmtBytes(sm.mem_buffers)}</span></div>
            <div class="probe-kv-line"><span class="muted">Swap 交换</span><span class="mono">${sm.swap_total ? `${fmtBytes(sm.swap_used)} / ${fmtBytes(sm.swap_total)}` : '未启用'}</span></div>
          </div>
        </div>
        <div class="probe-sub-strip">
          <div class="probe-mini-row">
            <span class="muted">Swap 占用</span>
            <span class="mono">${sm.swap_total ? `${Math.round(swapPct)}%` : '0%'}</span>
          </div>
          <div class="bar-track"><div class="bar-fill${barTone(swapPct)}" style="width:${Math.min(100, swapPct).toFixed(1)}%"></div></div>
        </div>
      </div>

      <!-- 存储与磁盘 I/O -->
      <div class="card probe-stat-card">
        <div class="probe-stat-top">
          ${renderGaugeSVG(diskPct, '总磁盘')}
          <div class="probe-stat-info">
            <div class="probe-stat-title">磁盘与 I/O 吞吐</div>
            <div class="probe-kv-line"><span class="muted">已用 / 总量</span><strong class="mono">${fmtBytes(sm.disk_used)} / ${fmtBytes(sm.disk_total)}</strong></div>
            <div class="probe-kv-line"><span class="muted">剩余可用</span><span class="mono">${fmtBytes(diskAvail)}</span></div>
            <div class="probe-kv-line"><span class="muted">磁盘读写</span><strong class="mono">R ${fmtRate(sm.disk_read_rate)} · W ${fmtRate(sm.disk_write_rate)}</strong></div>
          </div>
        </div>
        <div class="probe-sub-strip">
          <div class="probe-kv-line">
            <span class="muted">系统文件句柄 (FD)</span>
            <span class="mono">${sm.fd_allocated ? `${fmtNum(sm.fd_allocated)}${sm.fd_max ? ' / ' + fmtNum(sm.fd_max) : ''}` : '-'}</span>
          </div>
        </div>
      </div>

      <!-- 流量配额与网络实时吞吐 -->
      <div class="card probe-stat-card">
        <div class="probe-stat-top">
          <div class="probe-gauge-clickable" data-probe-quota-cfg title="点击${quotaOn ? '调整' : '配置'}月流量配额">
            ${quotaOn
              ? renderGaugeSVG(qPct, '月流量', qGaugeColor)
              : renderGaugeSVG(0, '月流量', 'var(--ui-muted)', '未设')}
          </div>
          <div class="probe-stat-info">
            <div class="probe-stat-title probe-stat-title-row">
              <span>流量与网络吞吐</span>
              <span class="probe-title-acts">
                ${quotaOn && quota.auto_paused ? `<button type="button" class="btn sm primary probe-mini-btn" id="btnProbeQuotaResume">▶ 恢复</button>` : ''}
                <button type="button" class="btn sm probe-mini-btn" data-probe-quota-cfg title="设置月流量配额与超限自动停代理">⚙️ 配额</button>
              </span>
            </div>
            <div class="probe-kv-line">
              <span class="muted">${quotaOn ? '已用 / 限额' : '月流量配额'}</span>
              ${quotaOn
                ? `<strong class="mono">${fmtBytes(quota.used_bytes)} / ${fmtBytes(quota.limit_bytes)}</strong>`
                : `<button type="button" class="probe-inline-cta mono" data-probe-quota-cfg>未设 · 点击配置 →</button>`}
            </div>
            <div class="probe-kv-line">
              <span class="muted">实时吞吐</span>
              <strong class="mono"><span style="color:var(--ui-ok)">↓ ${fmtRate(sm.net_rx_rate)}</span> · <span style="color:var(--ui-accent)">↑ ${fmtRate(sm.net_tx_rate)}</span></strong>
            </div>
            <div class="probe-kv-line">
              <span class="muted">累计上下行</span>
              <span class="mono">↓ ${fmtBytes(sm.net_rx_bytes)} · ↑ ${fmtBytes(sm.net_tx_bytes)}</span>
            </div>
          </div>
        </div>
        <div class="probe-sub-strip">
          <div class="probe-kv-line">
            <span class="muted">网络连接</span>
            <span class="mono">${fmtNum(sm.tcp_conns)} TCP · ${fmtNum(sm.udp_conns)} UDP</span>
          </div>
          <div class="probe-micro-legend mono">
            ${quotaOn ? `
              <span>${esc(QUOTA_DIR_SHORT[quota.direction] || '双向')} · 每月 ${quota.reset_day} 日重置</span>
              <span>${quota.auto_paused
                ? `<span style="color:var(--ui-danger);font-weight:600">已停代理</span>`
                : (quota.auto_pause_proxy
                  ? `达 ${qPausePct}% 停代理`
                  : `剩余 ${fmtBytes(qRem)}`)}</span>
            ` : `
              <span>支持双向/单向计费</span>
              <span>超限自动停代理</span>
            `}
          </div>
        </div>
      </div>
    </div>

    <!-- 历史时间范围选择 -->
    <div class="probe-history-toolbar">
      <div class="probe-range-bar">
        <div style="display:flex;align-items:center;flex-wrap:wrap;gap:8px">
          <span class="muted" style="font-size:12px">趋势时间跨度：</span>
          <div class="view-seg" role="group" aria-label="历史趋势范围">
            ${[
              ['realtime', '实时'],
              ['1h', '1小时'],
              ['6h', '6小时'],
              ['24h', '24小时'],
              ['7d', '7天'],
              ['30d', '30天'],
            ].map(([k, lbl]) => `<button type="button" class="view-seg-btn ${statusChartRange === k ? 'active' : ''}" data-chart-range="${k}">${lbl}</button>`).join('')}
          </div>
        </div>
        <a class="btn sm" data-nav href="/processes/${encodeURIComponent(nodeID)}">🧩 进程 / Systemd</a>
      </div>
    </div>

    <!-- 历史与实时趋势图组 -->
    <div class="probe-charts-grid">
      <div class="card probe-chart-card">
        <div class="probe-chart-head">
          <div>
            <div class="card-title">CPU & 内存使用率趋势</div>
            <div class="muted" style="font-size:11.5px">最近 ${history.length} 个采样点 · 峰值 CPU ${peakCPU.toFixed(1)}%</div>
          </div>
          <div class="probe-chart-legend mono">
            <span><i style="background:var(--ui-accent)"></i>CPU ${cpuPct.toFixed(1)}%</span>
            <span><i style="background:var(--ui-ok)"></i>内存 ${memPct.toFixed(1)}%</span>
          </div>
        </div>
        ${renderDualChartSVG('cpumem', history, [
          { color: 'var(--ui-accent)', get: p => p.cpu || 0 },
          { color: 'var(--ui-ok)', get: p => p.mem_pct || 0 },
        ], { fixedMax: 100, longRange: isLongRange, fmtTick: v => `${Math.round(v)}%` })}
      </div>

      <div class="card probe-chart-card">
        <div class="probe-chart-head">
          <div>
            <div class="card-title">网络流量速率趋势</div>
            <div class="muted" style="font-size:11.5px">窗口峰值 ${fmtRate(peakNet)} · 自动动态量程</div>
          </div>
          <div class="probe-chart-legend mono">
            <span><i style="background:var(--ui-ok)"></i>↓ ${fmtRate(sm.net_rx_rate)}</span>
            <span><i style="background:var(--ui-accent)"></i>↑ ${fmtRate(sm.net_tx_rate)}</span>
          </div>
        </div>
        ${renderDualChartSVG('net', history, [
          { color: 'var(--ui-ok)', get: p => p.net_rx_rate || 0 },
          { color: 'var(--ui-accent)', get: p => p.net_tx_rate || 0 },
        ], { minScale: 4096, longRange: isLongRange, fmtTick: v => fmtRate(v) })}
      </div>

      ${statusChartRange !== 'realtime' ? `
      <div class="card probe-chart-card" style="grid-column:1 / -1">
        <div class="probe-chart-head">
          <div>
            <div class="card-title">网络延迟 (Mesh / WSS RTT) 历史趋势</div>
            <div class="muted" style="font-size:11.5px">${rangeEntry?.summary?.rtt_avg_ms > 0 ? `窗口平均延迟 ${rangeEntry.summary.rtt_avg_ms.toFixed(1)}ms` : '自动记录探针心跳期间的中枢与组网往返延迟'}</div>
          </div>
          <div class="probe-chart-legend mono">
            <span><i style="background:var(--ui-accent)"></i>Mesh RTT</span>
            <span><i style="background:var(--ui-warn)"></i>WSS RTT</span>
          </div>
        </div>
        ${renderDualChartSVG('rtt', history, [
          { color: 'var(--ui-accent)', get: p => p.mesh_rtt_ms || 0 },
          { color: 'var(--ui-warn)', get: p => p.wss_rtt_ms || 0 },
        ], { minScale: 50, longRange: isLongRange, fmtTick: v => `${Math.round(v)}ms` })}
      </div>
      ` : ''}
    </div>

    <!-- 分区与网卡明细 -->
    <div class="probe-detail-grid">
      <div class="card">
        <div class="card-head">
          <div class="card-title">💾 磁盘分区挂载 (${disks.length || (sm.disk_total ? 1 : 0)})</div>
          <span class="muted mono" style="font-size:11.5px">实时 R ${fmtRate(sm.disk_read_rate)} · W ${fmtRate(sm.disk_write_rate)}</span>
        </div>
        ${disks.length > 0 ? `
          <div class="probe-disk-list">
            ${disks.map(d => {
              const p = Number(d.used_percent || 0);
              return `
                <div class="probe-disk-item">
                  <div class="probe-disk-head">
                    <div style="display:flex;align-items:center;gap:6px;min-width:0">
                      <strong class="mono">${esc(d.mount)}</strong>
                      <span class="badge mono">${esc(d.fs_type)}</span>
                      <span class="muted mono" style="font-size:11px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(d.device)}</span>
                    </div>
                    <span class="mono" style="font-size:12px;white-space:nowrap">
                      <strong>${fmtBytes(d.used)}</strong> / ${fmtBytes(d.total)} <span class="badge ${pctTone(p)}">${p.toFixed(1)}%</span>
                    </span>
                  </div>
                  <div class="bar-track"><div class="bar-fill${barTone(p)}" style="width:${Math.min(100, p).toFixed(1)}%"></div></div>
                </div>
              `;
            }).join('')}
          </div>
        ` : `
          <div class="probe-disk-list">
            <div class="probe-disk-item">
              <div class="probe-disk-head">
                <strong class="mono">/</strong>
                <span class="mono">${fmtBytes(sm.disk_used)} / ${fmtBytes(sm.disk_total)} (${diskPct.toFixed(1)}%)</span>
              </div>
              <div class="bar-track"><div class="bar-fill${barTone(diskPct)}" style="width:${Math.min(100, diskPct).toFixed(1)}%"></div></div>
            </div>
          </div>
        `}
      </div>

      <div class="card">
        <div class="card-head">
          <div class="card-title">🌐 网卡流量与连接态</div>
          <span class="muted mono" style="font-size:11.5px">${ifaces.length} 个活跃接口</span>
        </div>
        ${ifaces.length > 0 ? `
          <div class="probe-iface-list">
            ${ifaces.slice(0, 6).map(ifc => {
              const ips = [...(ifc.ipv4s || []), ...(ifc.ipv6s || [])].slice(0, 2);
              return `
                <div class="probe-iface-row">
                  <div class="probe-iface-left">
                    <div style="display:flex;align-items:center;gap:6px">
                      <span class="status-dot ${ifc.up ? 'online' : 'danger'}"></span>
                      <strong class="mono">${esc(ifc.name)}</strong>
                      ${ifc.mtu ? `<span class="muted mono" style="font-size:10.5px">MTU ${ifc.mtu}</span>` : ''}
                    </div>
                    <div class="muted mono" style="font-size:11px;margin-top:2px">${ips.length ? esc(ips.join(' · ')) : esc(ifc.mac || '-')}</div>
                  </div>
                  <div class="probe-iface-right mono">
                    <div style="font-size:12px">
                      <span style="color:var(--ui-ok)">↓ ${fmtRate(ifc.rx_rate)}</span>
                      <span class="muted"> · </span>
                      <span style="color:var(--ui-accent)">↑ ${fmtRate(ifc.tx_rate)}</span>
                    </div>
                    <div class="muted" style="font-size:10.5px">累计 ↓ ${fmtBytes(ifc.rx_bytes)} / ↑ ${fmtBytes(ifc.tx_bytes)}</div>
                  </div>
                </div>
              `;
            }).join('')}
          </div>
        ` : `<div class="muted" style="font-size:12px;padding:6px 0">累计下行 ${fmtBytes(sm.net_rx_bytes)} · 累计上行 ${fmtBytes(sm.net_tx_bytes)}</div>`}

        ${tcpEntries.length > 0 ? `
          <div class="probe-tcp-strip">
            <span class="muted" style="font-size:11.5px">TCP 状态分布：</span>
            ${tcpEntries.map(([st, cnt]) => `<span class="badge mono ${st === 'ESTABLISHED' ? 'ok' : st === 'CLOSE_WAIT' ? 'warn' : ''}">${esc(st)} ${cnt}</span>`).join('')}
          </div>
        ` : ''}
      </div>
    </div>

    <!-- 简略进程排行 -->
    <div class="compact-panel probe-top-procs">
      <div class="compact-toolbar" style="justify-content:space-between;flex-wrap:wrap;gap:8px">
        <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap">
          <span class="title">🔥 进程资源排行 (Top ${rankList.length || 8})</span>
          <div class="view-seg" role="group" aria-label="进程排行维度">
            <button type="button" class="view-seg-btn ${statusRankBy === 'cpu' ? 'active' : ''}" data-probe-rank="cpu">按 CPU 排行</button>
            <button type="button" class="view-seg-btn ${statusRankBy === 'mem' ? 'active' : ''}" data-probe-rank="mem">按内存排行</button>
          </div>
          ${procSum.total ? `<span class="muted mono" style="font-size:11.5px">共 ${procSum.total} 进程 · ${procSum.running || 0} 运行 · ${procSum.threads_total || 0} 线程${procSum.zombie ? ` · <span style="color:var(--ui-danger)">${procSum.zombie} 僵尸</span>` : ''}</span>` : ''}
        </div>
        <a class="btn sm primary" data-nav href="/processes/${encodeURIComponent(nodeID)}">⚙️ 进入完整进程管理 →</a>
      </div>

      ${rankList.length === 0 ? `
        <div class="muted" style="padding:18px;text-align:center;font-size:12.5px">
          ${!online ? '节点离线，暂无法获取实时进程排行。' : (legacy ? '请升级子机 Agent 以启用实时进程排行。' : '暂无进程排行数据。')}
        </div>
      ` : `
        <div class="table-wrap">
          <table class="nodes-table probe-proc-table">
            <thead>
              <tr>
                <th style="width:44px">#</th>
                <th style="width:74px">PID</th>
                <th>进程名称与命令</th>
                <th style="width:92px">用户</th>
                <th style="width:76px">状态</th>
                <th style="width:130px">CPU 占用</th>
                <th style="width:160px">内存占用</th>
                <th style="width:66px;text-align:right">线程</th>
              </tr>
            </thead>
            <tbody>
              ${rankList.map((p, idx) => {
                const rankCls = idx === 0 ? 'rank-1' : idx === 1 ? 'rank-2' : idx === 2 ? 'rank-3' : '';
                const cmdSub = p.cmdline && p.cmdline !== p.name ? p.cmdline : '';
                return `
                  <tr class="probe-proc-row" data-open-proc-pid="${p.pid}">
                    <td><span class="rank-pill ${rankCls}">${idx + 1}</span></td>
                    <td class="mono muted">${p.pid}</td>
                    <td>
                      <div class="proc-name-line">
                        <strong class="mono">${esc(p.name)}</strong>
                        ${p.cgroup ? `<span class="badge mono" style="font-size:10px;padding:0 5px">${esc(p.cgroup)}</span>` : ''}
                      </div>
                      ${cmdSub ? `<div class="muted mono proc-cmd-sub">${esc(cmdSub)}</div>` : ''}
                    </td>
                    <td class="mono muted" style="font-size:12px">${esc(p.user || '-')}</td>
                    <td>${fmtProcStateBadge(p.state)}</td>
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
                    <td class="mono muted" style="text-align:right">${p.threads || 1}</td>
                  </tr>
                `;
              }).join('')}
            </tbody>
          </table>
        </div>
      `}
    </div>
  `;
}

export async function mountNodeStatusTab(hostEl, nodeID, initialData = null) {
  stopNodeStatusAutoRefresh();
  statusActiveNodeID = nodeID;
  let currentData = initialData;

  const collectStatusProcs = (data) => {
    const live = (data && data.live) || {};
    const merged = [];
    const seen = new Set();
    for (const arr of [live.top_cpu, live.top_mem]) {
      if (!Array.isArray(arr)) continue;
      for (const p of arr) {
        if (p && p.pid && !seen.has(p.pid)) {
          seen.add(p.pid);
          merged.push(p);
        }
      }
    }
    return merged;
  };

  statusProcHoverCtrl = bindProcessRowHoverPopover(hostEl, {
    nodeId: nodeID,
    rowSelector: 'tr.probe-proc-row',
    ignoreSelector: 'button, a',
    getPidFromRow: (row) => Number(row.dataset.openProcPid),
    getProcessByPid: (pid) => collectStatusProcs(currentData).find(x => x.pid === pid) || null,
    onOpenDetail: (pid) => navigateTo(`/processes/${encodeURIComponent(nodeID)}?pid=${encodeURIComponent(pid)}`),
    fetchDetailEnabled: true,
  });

  const paint = (data) => {
    if (!hostEl || !document.body.contains(hostEl) || statusActiveNodeID !== nodeID) return;
    currentData = data;
    hostEl.innerHTML = buildStatusBodyHTML(nodeID, data);
    bindEvents();
    if (statusProcHoverCtrl) {
      statusProcHoverCtrl.syncItems(collectStatusProcs(data));
    }
  };

  const fetchAndPaint = async (silent = false) => {
    if (statusPollInFlight || statusActiveNodeID !== nodeID) return;
    if (!hostEl || !document.body.contains(hostEl)) {
      stopNodeStatusAutoRefresh();
      return;
    }
    statusPollInFlight = true;
    try {
      const data = await api(`/api/nodes/${encodeURIComponent(nodeID)}/status`, {
        skipNavAbort: silent,
        timeoutMs: 7000,
      });
      paint(data);
    } catch (err) {
      if (!silent) toast(err?.message || '刷新探针状态失败', 'err');
    } finally {
      statusPollInFlight = false;
    }
  };

  const bindEvents = () => {
    hostEl.querySelectorAll('[data-copy-ip]').forEach(el => {
      el.onclick = () => copyText(el.dataset.copyIp);
    });
    const btnAuto = hostEl.querySelector('#btnProbeAutoToggle');
    if (btnAuto) {
      btnAuto.onclick = () => {
        statusAutoOn = !statusAutoOn;
        if (currentData) paint(currentData);
      };
    }
    const btnRef = hostEl.querySelector('#btnProbeRefreshNow');
    if (btnRef) {
      btnRef.onclick = async () => {
        if (statusChartRange !== 'realtime') await loadHistoryRange(statusChartRange);
        await fetchAndPaint(false);
      };
    }
    hostEl.querySelectorAll('[data-probe-quota-cfg]').forEach(el => {
      el.onclick = () => {
        const alias = currentData?.node?.alias || nodeID;
        openQuotaConfigModal(nodeID, alias, currentData?.quota || null, () => fetchAndPaint(false));
      };
    });
    const btnQuotaRes = hostEl.querySelector('#btnProbeQuotaResume');
    if (btnQuotaRes) {
      btnQuotaRes.onclick = async () => {
        await api(`/api/nodes/${encodeURIComponent(nodeID)}/quota/resume-proxy`, { method: 'POST' });
        toast('已恢复该节点被暂停的代理协议', 'ok');
        fetchAndPaint(false);
      };
    }
    hostEl.querySelectorAll('[data-chart-range]').forEach(btn => {
      btn.onclick = async () => {
        const nextRange = btn.dataset.chartRange;
        statusChartRange = nextRange;
        if (nextRange !== 'realtime') {
          await loadHistoryRange(nextRange);
        }
        if (currentData) paint(currentData);
      };
    });
    hostEl.querySelectorAll('[data-probe-rank]').forEach(btn => {
      btn.onclick = () => {
        statusRankBy = btn.dataset.probeRank === 'mem' ? 'mem' : 'cpu';
        if (currentData) paint(currentData);
      };
    });
    hostEl.querySelectorAll('[data-open-proc-pid]').forEach(tr => {
      tr.onclick = () => {
        closeProcessPopover();
        const pid = tr.dataset.openProcPid;
        navigateTo(`/processes/${encodeURIComponent(nodeID)}?pid=${encodeURIComponent(pid)}`);
      };
    });
  };

  const loadHistoryRange = async (rangeKey) => {
    try {
      const res = await api(`/api/nodes/${encodeURIComponent(nodeID)}/metrics-history?range=${encodeURIComponent(rangeKey)}`, { timeoutMs: 8000 });
      statusRangeCache[nodeID + '|' + rangeKey] = res;
    } catch (err) {
      toast(err?.message || '拉取历史趋势失败', 'err');
    }
  };

  if (currentData) {
    if (statusChartRange !== 'realtime') {
      await loadHistoryRange(statusChartRange);
    }
    paint(currentData);
  } else {
    if (statusChartRange !== 'realtime') {
      await loadHistoryRange(statusChartRange);
    }
    await fetchAndPaint(false);
  }

  statusPollTimer = setInterval(() => {
    if (!statusAutoOn || document.hidden || statusActiveNodeID !== nodeID) return;
    if (!hostEl || !document.body.contains(hostEl)) {
      stopNodeStatusAutoRefresh();
      return;
    }
    const modal = document.getElementById('modalRoot');
    if (modal && !modal.classList.contains('hidden')) return;
    fetchAndPaint(true);
  }, 3000);
}
