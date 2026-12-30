import { api, closeModal, copyText, esc, fmtBytes, navigateTo, renderIPHealthBadges, renderListeningPortsPanel, scheduleFollowUpRefresh, showModal, summarizeProfilesHealth, syncHashRoute, toast } from '../api.js';
import { renderPlatformRoleBadges } from '../capabilities.js';
import { mountNodeStatusTab, stopNodeStatusAutoRefresh } from './node_status.js';
import { openQuotaConfigModal, QUOTA_DIR_SHORT } from './alerts.js';
import { formatNatBadgeSummary, formatNatEntryBadge, normalizeNatConfig, openNatConfigModal } from './nat_config.js';
import { bindNodeProcsHoverPopover, closeProcessPopover } from './process_popover.js';

function fmtHWSpec(sm) {
  if (!sm) return '';
  const parts = [];
  if (sm.cpu_cores) parts.push(`${sm.cpu_cores}C`);
  if (sm.mem_total) {
    const g = sm.mem_total / (1024 ** 3);
    parts.push(g >= 1 ? `${g >= 10 ? Math.round(g) : g.toFixed(1)}G` : `${Math.round(sm.mem_total / (1024 ** 2))}M`);
  }
  if (sm.disk_total) {
    const d = sm.disk_total / (1024 ** 3);
    parts.push(d >= 1024 ? `${(d / 1024).toFixed(1)}T` : `${Math.round(d)}G`);
  }
  return parts.join(' · ');
}

function fmtUptimeShort(sec) {
  const s = Math.max(0, Math.floor(Number(sec || 0)));
  if (!s) return '-';
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  if (d > 0) return `${d}d ${h}h`;
  if (h > 0) return `${h}h ${m}m`;
  return `${m}m`;
}

function fmtShortOS(osStr) {
  const s = String(osStr || '').trim();
  if (!s) return '';
  return s.replace(/GNU\/Linux/gi, '').replace(/\s+/g, ' ').trim();
}

function rttPillHTML(n, ssh) {
  const meshRtt = Number(n.mesh_rtt_ms || ssh?.mesh_rtt_ms || 0);
  const wssRtt = Number(n.wss_rtt_ms || ssh?.wss_rtt_ms || 0);
  const best = meshRtt > 0 ? meshRtt : wssRtt;
  if (best <= 0 || n.status !== 'online') return '';
  const cls = best < 80 ? 'ok' : best < 200 ? 'warn' : 'danger';
  const kind = meshRtt > 0 ? 'Mesh' : 'WSS';
  const tip = `WSS: ${wssRtt > 0 ? Math.round(wssRtt) + 'ms' : '-'} · Mesh: ${meshRtt > 0 ? Math.round(meshRtt) + 'ms' : '-'}`;
  return `<span class="badge ${cls} mono probe-rtt-pill" title="${esc(tip)}">⚡ ${Math.round(best)}ms</span>`;
}

let selectedNodeDetailID = '';
let nodeDetailTab = 'status'; // 'status' | 'overview' | 'config'
let nodeSearchQuery = '';
let nodeStatusFilter = 'all'; // 'all' | 'online' | 'offline' | 'alert'
let nodeSortBy = 'default'; // 'default' | 'cpu' | 'mem' | 'disk' | 'net' | 'name'
let nodeLayoutMode = (() => {
  try { return localStorage.getItem('omnipulse_nodes_layout') === 'table' ? 'table' : 'cards'; } catch { return 'cards'; }
})();

function barTone(pct) {
  if (pct >= 90) return ' is-danger';
  if (pct >= 75) return ' is-warn';
  return '';
}

async function confirmAndDeleteNode(nodeID, onDeleted) {
  let refs = [];
  try {
    const chk = await api(`/api/nodes/${encodeURIComponent(nodeID)}/delete-check`);
    refs = Array.isArray(chk?.cross_site_refs) ? chk.cross_site_refs : [];
  } catch {}

  if (refs.length === 0) {
    if (!confirm(`确定删除节点 ${nodeID}？（在线子机将自动触发远程卸载，并自动清理内置 SSH 托管主机）`)) return;
    const res = await api(`/api/nodes/${encodeURIComponent(nodeID)}?uninstall=1`, { method: 'DELETE' });
    window.dispatchEvent(new Event('omnipulse-ssh-hosts-changed'));
    toast('节点已删除', 'ok');
    if (onDeleted) await onDeleted(res);
    return;
  }

  const card = showModal(`
    <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap">
      <h3 style="margin:0">⚠️ 删除节点确认 · <span class="mono">${esc(nodeID)}</span></h3>
      <button type="button" class="btn sm" id="ndDelCancelTop">关闭</button>
    </div>
    <div style="padding:10px 12px;border-radius:var(--ui-radius-sm);background:rgba(245,158,11,0.12);border:1px solid rgba(245,158,11,0.4);font-size:12.5px;line-height:1.6">
      <strong>检测到还有 ${refs.length} 条跨机反向代理规则仍指向此节点的 IP：</strong>
      <div style="margin-top:6px;display:flex;flex-direction:column;gap:4px;max-height:180px;overflow:auto">
        ${refs.map(r => `
          <div class="mono" style="font-size:11.5px;padding:4px 8px;border-radius:6px;background:var(--ui-surface-2);border:1px solid var(--ui-border)">
            [${esc(r.host_node_alias || r.host_node_id)}] <strong>${esc(r.domain)}</strong> → ${esc(r.upstream)} ${r.enabled ? '(运行中)' : '(已停用)'}
          </div>
        `).join('')}
      </div>
    </div>
    <label style="display:flex;align-items:center;gap:8px;cursor:pointer;font-size:12.5px;margin-top:4px">
      <input type="checkbox" id="ndDelCleanupRefs" checked>
      <span>同时删除以上 ${refs.length} 条跨机反向代理规则并重载对应机器的 Caddy（不勾选则保留并在「网站托管」标为异常）</span>
    </label>
    <div class="muted" style="font-size:12px">在线子机还将自动触发远程卸载，并清理内置 SSH 托管主机。</div>
    <div class="btn-row" style="justify-content:flex-end;margin-top:6px">
      <button type="button" class="btn sm" id="ndDelCancel">取消</button>
      <button type="button" class="btn sm danger" id="ndDelConfirm">确认删除节点</button>
    </div>
  `);
  card.style.maxWidth = '620px';
  card.querySelector('#ndDelCancelTop').onclick = closeModal;
  card.querySelector('#ndDelCancel').onclick = closeModal;
  const confirmBtn = card.querySelector('#ndDelConfirm');
  confirmBtn.onclick = async () => {
    const cleanup = !!card.querySelector('#ndDelCleanupRefs')?.checked;
    confirmBtn.disabled = true;
    confirmBtn.textContent = '删除中...';
    try {
      const res = await api(`/api/nodes/${encodeURIComponent(nodeID)}?uninstall=1&cleanup_refs=${cleanup ? '1' : '0'}`, { method: 'DELETE' });
      closeModal();
      window.dispatchEvent(new Event('omnipulse-ssh-hosts-changed'));
      const cleaned = Number(res?.cleaned_site_refs) || 0;
      toast(cleaned > 0 ? `节点已删除，并清理了 ${cleaned} 条跨机反向代理` : '节点已删除', 'ok');
      if (onDeleted) await onDeleted(res);
    } catch (err) {
      confirmBtn.disabled = false;
      confirmBtn.textContent = '确认删除节点';
      toast(err.message, 'err');
    }
  };
}

function getNodeMetrics(n) {
  const sm = n.sys_metrics || {};
  const cpuPct = Math.round(sm.cpu_percent || 0);
  const memPct = sm.mem_total ? Math.round((sm.mem_used / sm.mem_total) * 100) : 0;
  const diskPct = sm.disk_total ? Math.round((sm.disk_used / sm.disk_total) * 100) : 0;
  const netRate = (sm.net_rx_rate || 0) + (sm.net_tx_rate || 0);
  return { sm, cpuPct, memPct, diskPct, netRate };
}

function isNodeAlert(n, ipHealth, ssh, fw, ota, m) {
  if (ipHealth?.cn_locked || ipHealth?.high_risk) return true;
  if (fw.state === 'rolled_back' || fw.state === 'pending_confirm') return true;
  if (ota && ota.update_available && n.status === 'online') return true;
  if (n.capabilities?.ssh && ssh.state && !['online', 'connecting', 'pending', 'disabled'].includes(ssh.state)) return true;
  if (n.status === 'online' && (m.cpuPct >= 85 || m.memPct >= 85 || m.diskPct >= 85)) return true;
  return false;
}

export function isNodeDetailOpen() {
  return !!selectedNodeDetailID;
}

export function getNodeDetailTab() {
  return nodeDetailTab;
}

export { stopNodeStatusAutoRefresh };

export function openNodeDetail(nodeID, tab = 'status') {
  if (!nodeID || nodeID !== selectedNodeDetailID || tab !== 'status') {
    stopNodeStatusAutoRefresh();
  }
  selectedNodeDetailID = nodeID || '';
  nodeDetailTab = ['status', 'overview', 'config'].includes(tab) ? tab : 'status';
}

export async function renderNodesView(container, ctx = {}) {
  if (selectedNodeDetailID) {
    syncHashRoute(`nodes/${encodeURIComponent(selectedNodeDetailID)}/${nodeDetailTab}`);
    try {
      await renderNodeDetailPage(container, selectedNodeDetailID, ctx);
      return;
    } catch (err) {
      if (err && err.status === 404) {
        stopNodeStatusAutoRefresh();
        selectedNodeDetailID = '';
        toast('该节点已不存在，已返回机器列表', 'info');
      } else {
        throw err;
      }
    }
  }
  stopNodeStatusAutoRefresh();
  syncHashRoute(ctx && ctx.bypassFocus ? 'nodes?all=1' : 'nodes');
  await renderNodeListPage(container, ctx);
}

function envBadgesHTML(sm, n = null) {
  const list = [];
  if (n) {
    const pr = renderPlatformRoleBadges(n);
    if (pr) list.push(pr);
  }
  if (!sm) return list.join('');
  if (sm.is_nat) list.push(`<span class="badge warn">NAT 小鸡</span>`);
  else list.push(`<span class="badge ok">独立公网</span>`);
  if (sm.has_public_ipv6) list.push(`<span class="badge accent">IPv6</span>`);
  if (sm.low_memory) list.push(`<span class="badge danger">低内存</span>`);
  if (sm.is_root === false) list.push(`<span class="badge warn" title="非 root 节点：探针、IP 养护、网盘与代理(>1024)可用；组网 TUN 与防火墙 nft 需 root">非 root</span>`);
  if (sm.has_tsubasa && sm.tsubasa_fec) {
    list.push(`<span class="badge accent mono" title="Tsubasa ${esc(sm.tsubasa_version || '')} (wire v${sm.tsubasa_wire_proto || '?'})">Tsubasa · ${esc(sm.tsubasa_fec)}</span>`);
  }
  return list.join('');
}

async function renderNodeListPage(container, ctx) {
  const [nodesRaw, meshData, fwData, sshMap, otaData, quotaData] = await Promise.all([
    api('/api/nodes'),
    api('/api/mesh/overview').catch(() => ({ nodes: [] })),
    api('/api/firewall/overview').catch(() => ({ nodes: [] })),
    api('/api/ssh/summary').catch(() => ({})),
    api('/api/ota/status').catch(() => ({ nodes: {}, outdated_count: 0 })),
    api('/api/quotas').catch(() => ({ by_node: {} })),
  ]);
  const otaByID = (otaData && otaData.nodes) || {};
  const quotaByID = (quotaData && quotaData.by_node) || {};
  const nodes = Array.isArray(nodesRaw) ? nodesRaw : [];

  const meshByID = Object.fromEntries((meshData.nodes || []).map(m => [m.node_id, m]));
  const fwByID = Object.fromEntries((fwData.nodes || []).map(f => [f.node_id, f]));

  const onlineCount = nodes.filter(n => n.status === 'online').length;
  const offlineCount = nodes.length - onlineCount;
  const meshCount = (meshData.nodes || []).filter(m => m.enabled).length;
  const fwCount = (fwData.nodes || []).filter(f => f.takeover_enabled).length;
  const lockCount = nodes.filter(n => n.protected_lock).length;

  const enriched = nodes.map((n, idx) => {
    const m = getNodeMetrics(n);
    const mn = meshByID[n.id] || {};
    const fw = fwByID[n.id] || {};
    const ssh = (sshMap && sshMap[n.id]) || {};
    const ota = otaByID[n.id] || null;
    const quota = quotaByID[n.id] || null;
    const ipHealth = summarizeProfilesHealth(n.profiles);
    const bestRtt = Number(n.mesh_rtt_ms || ssh?.mesh_rtt_ms || 0) || Number(n.wss_rtt_ms || ssh?.wss_rtt_ms || 0);
    const bootUp = Number(m.sm.boot_uptime_sec || n.uptime_sec || 0);
    const hasAlert = isNodeAlert(n, ipHealth, ssh, fw, ota, m) || !!(quota && quota.enabled && quota.usage_pct >= (quota.warn_pct || 80));
    return { n, idx, m, mn, fw, ssh, ota, quota, ipHealth, bestRtt, bootUp, hasAlert };
  });
  const alertCount = enriched.filter(x => x.hasAlert).length;
  const totalRxRate = enriched.reduce((s, x) => s + (x.n.status === 'online' ? Number(x.m.sm.net_rx_rate || 0) : 0), 0);
  const totalTxRate = enriched.reduce((s, x) => s + (x.n.status === 'online' ? Number(x.m.sm.net_tx_rate || 0) : 0), 0);
  const totalCores = enriched.reduce((s, x) => s + Number(x.m.sm.cpu_cores || 0), 0);
  const totalMemUsed = enriched.reduce((s, x) => s + Number(x.m.sm.mem_used || 0), 0);
  const totalMemAll = enriched.reduce((s, x) => s + Number(x.m.sm.mem_total || 0), 0);
  const quotaEnabledCnt = enriched.filter(x => x.quota && x.quota.enabled).length;
  const quotaHotCnt = enriched.filter(x => x.quota && x.quota.enabled && x.quota.usage_pct >= (x.quota.warn_pct || 80)).length;

  container.innerHTML = `
    <div class="page-head">
      <div>
        <div class="page-title">节点</div>
        <div class="page-desc">全网 VPS 实时探针、硬件资源、月流量配额、SSH 免密托管与一键 OTA 更新；点击卡片查看趋势，点击 IP 快捷复制</div>
      </div>
      <div class="btn-row">
        <button id="btnCheckOTAAll" class="btn sm">🔍 检测更新</button>
        ${otaData.outdated_count > 0 ? `<button id="btnBatchOTAAll" class="btn sm primary">⬆️ 批量更新 (${otaData.outdated_count})</button>` : ''}
        <button id="btnAddMachine" class="btn primary">+ 添加机器</button>
      </div>
    </div>

    <div class="kpi-strip">
      <div class="kpi-cell"><span class="kpi-k">在线 / 总节点</span><span class="kpi-v"><span style="color:var(--ui-ok)">${onlineCount}</span> / ${nodes.length}${offlineCount > 0 ? ` <span style="font-size:12px;color:var(--ui-danger)">(${offlineCount}离线)</span>` : ''}</span></div>
      <div class="kpi-cell"><span class="kpi-k">集群实时总带宽</span><span class="kpi-v mono" style="font-size:14px"><span style="color:var(--ui-ok)">↓${fmtBytes(totalRxRate)}/s</span> · <span style="color:var(--ui-accent)">↑${fmtBytes(totalTxRate)}/s</span></span></div>
      <div class="kpi-cell" title="已接入私有网 ${meshCount} 台 · 防火墙接管 ${fwCount} 台 · 保护锁 ${lockCount} 台"><span class="kpi-k">集群算力 / 内存</span><span class="kpi-v mono" style="font-size:14px">${totalCores}C · ${fmtBytes(totalMemUsed)} / ${fmtBytes(totalMemAll)}</span></div>
      <a class="kpi-cell kpi-cell-clickable" data-nav href="/alerts" style="text-decoration:none;color:inherit" title="点击进入流量配额与告警监控页"><span class="kpi-k">月流量配额 / 预警</span><span class="kpi-v">${quotaEnabledCnt} 台${quotaHotCnt > 0 ? ` · <span style="color:var(--ui-warn)">${quotaHotCnt} 预警</span>` : ''}</span></a>
      <div class="kpi-cell"><span class="kpi-k">待更新子机</span><span class="kpi-v" style="color:${otaData.outdated_count > 0 ? 'var(--ui-warn)' : 'var(--ui-ok)'}">${otaData.outdated_count || 0}</span></div>
    </div>

    ${nodes.length > 0 ? `
      <div class="nodes-toolbar">
        <div class="nodes-toolbar-left">
          <div class="nodes-search-box">
            <svg width="13.5" height="13.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/></svg>
            <input id="nodeSearchInput" class="input" placeholder="筛选名称 / ID / IP / 系统..." value="${esc(nodeSearchQuery)}" />
            <button id="btnNodeSearchClear" type="button" class="nodes-search-clear ${nodeSearchQuery ? '' : 'hidden'}" title="清空搜索">✕</button>
          </div>
          <div class="filter-pills" id="nodeFilterPills">
            <button type="button" class="filter-pill ${nodeStatusFilter === 'all' ? 'active' : ''}" data-nf="all">全部 <span class="pill-cnt">${nodes.length}</span></button>
            <button type="button" class="filter-pill ${nodeStatusFilter === 'online' ? 'active' : ''}" data-nf="online">在线 <span class="pill-cnt">${onlineCount}</span></button>
            <button type="button" class="filter-pill ${nodeStatusFilter === 'offline' ? 'active' : ''}" data-nf="offline">离线/待装 <span class="pill-cnt">${offlineCount}</span></button>
            <button type="button" class="filter-pill ${nodeStatusFilter === 'alert' ? 'active' : ''}" data-nf="alert">需关注 <span class="pill-cnt">${alertCount}</span></button>
          </div>
        </div>
        <div class="nodes-toolbar-right">
          <select id="nodeSortSelect" class="input nodes-sort-select" aria-label="排序方式">
            <option value="default" ${nodeSortBy === 'default' ? 'selected' : ''}>默认排序</option>
            <option value="cpu" ${nodeSortBy === 'cpu' ? 'selected' : ''}>CPU 降序</option>
            <option value="mem" ${nodeSortBy === 'mem' ? 'selected' : ''}>内存降序</option>
            <option value="disk" ${nodeSortBy === 'disk' ? 'selected' : ''}>磁盘降序</option>
            <option value="net" ${nodeSortBy === 'net' ? 'selected' : ''}>实时网速降序</option>
            <option value="quota" ${nodeSortBy === 'quota' ? 'selected' : ''}>月流量占比降序</option>
            <option value="rtt" ${nodeSortBy === 'rtt' ? 'selected' : ''}>延迟升序</option>
            <option value="uptime" ${nodeSortBy === 'uptime' ? 'selected' : ''}>在线时长降序</option>
            <option value="name" ${nodeSortBy === 'name' ? 'selected' : ''}>名称 A-Z</option>
          </select>
          <div class="view-seg" role="group" aria-label="视图模式">
            <button type="button" class="view-seg-btn ${nodeLayoutMode === 'cards' ? 'active' : ''}" data-nl="cards" title="卡片视图">⊞ 卡片</button>
            <button type="button" class="view-seg-btn ${nodeLayoutMode === 'table' ? 'active' : ''}" data-nl="table" title="紧凑列表视图">☰ 列表</button>
          </div>
        </div>
      </div>
    ` : ''}

    <div id="nodesListBody"></div>
  `;

  const listBody = container.querySelector('#nodesListBody');

  const bindListEvents = () => {
    listBody.querySelectorAll('[data-copy-ip]').forEach(el => {
      el.onclick = (e) => {
        e.stopPropagation();
        e.preventDefault();
        copyText(el.dataset.copyIp);
      };
    });

    listBody.querySelectorAll('.node-card-actions').forEach(row => {
      row.onclick = (e) => e.stopPropagation();
    });

    listBody.querySelectorAll('.node-open-card').forEach(card => {
      card.onclick = (e) => {
        if (e.target.closest('a, button, input, select, label, [data-copy-ip], [data-act="quota"]')) return;
        navigateTo(`nodes/${encodeURIComponent(card.dataset.nodeCard)}/status`);
      };
    });

    listBody.querySelectorAll('[data-procs-node]').forEach(btn => {
      bindNodeProcsHoverPopover(btn, {
        nodeId: btn.dataset.procsNode,
        alias: btn.dataset.procsAlias || btn.dataset.procsNode,
        online: btn.dataset.procsOnline === '1',
        procsTotal: Number(btn.dataset.procsTotal) || 0,
        procsRunning: Number(btn.dataset.procsRunning) || 0,
        onOpenAll: () => navigateTo(`/processes/${encodeURIComponent(btn.dataset.procsNode)}`),
        onOpenPid: (pid) => navigateTo(`/processes/${encodeURIComponent(btn.dataset.procsNode)}?pid=${encodeURIComponent(pid)}`),
      });
    });

    const btnReset = listBody.querySelector('#btnResetNodeFilter');
    if (btnReset) {
      btnReset.onclick = () => {
        nodeSearchQuery = '';
        nodeStatusFilter = 'all';
        const inp = container.querySelector('#nodeSearchInput');
        if (inp) inp.value = '';
        const clr = container.querySelector('#btnNodeSearchClear');
        if (clr) clr.classList.add('hidden');
        container.querySelectorAll('[data-nf]').forEach(p => p.classList.toggle('active', p.dataset.nf === 'all'));
        paintNodesBody();
      };
    }

    listBody.querySelectorAll('[data-act]').forEach(btn => {
      btn.onclick = async (e) => {
        e.stopPropagation();
        const id = btn.dataset.id;
        const act = btn.dataset.act;
        if (act === 'detail') {
          selectedNodeDetailID = id;
          nodeDetailTab = 'status';
          renderNodesView(container, ctx);
        } else if (act === 'reissue') {
          const res = await api('/api/nodes/reissue-install', { method: 'POST', json: { node_id: id } });
          showInstallScriptModal(res);
        } else if (act === 'ssh' && ctx.switchView) {
          ctx.switchView('terminal', {
            openHostId: btn.dataset.hostId || '',
            openHostName: btn.dataset.hostName || '',
          });
        } else if (act === 'ota-node') {
          try {
            const res = await api('/api/ota/update', { method: 'POST', json: { node_id: id } });
            toast(`已向节点下发热更新（目标 v${res.target_version || ''}），约 3~10 秒后自动刷新状态`, 'ok');
            renderNodesView(container, ctx);
            scheduleFollowUpRefresh('nodes-ota-' + id, async () => {
              await renderNodesView(container, ctx);
              const st = await api('/api/ota/status').catch(() => null);
              const info = st && st.nodes && st.nodes[id];
              return !!(info && !info.updating && !info.update_available);
            }, [2000, 5000, 9000, 14000, 20000]);
          } catch (err) { toast(err.message, 'err'); }
        } else if (act === 'resync-ssh') {
          await api(`/api/nodes/${encodeURIComponent(id)}/capability-toggle`, { method: 'POST', json: { module: 'ssh', enabled: true } });
          toast('已重新下发免密公钥并刷新 SSH 连接状态', 'ok');
          scheduleFollowUpRefresh('nodes-ssh', () => renderNodesView(container, ctx), [1500, 4500]);
        } else if (act === 'quota') {
          const found = enriched.find(x => x.n.id === id);
          openQuotaConfigModal(id, found?.n?.alias || id, found?.quota || null, () => renderNodesView(container, ctx));
        } else if (act === 'del') {
          await confirmAndDeleteNode(id, async () => {
            await renderNodesView(container, ctx);
          });
        }
      };
    });
  };

  const paintNodesBody = () => {
    closeProcessPopover();
    if (nodes.length === 0) {
      listBody.innerHTML = `<div class="card empty-state"><div>暂无节点，点击右上角「+ 添加机器」即可生成带功能开关的一键安装脚本。</div></div>`;
      return;
    }
    const q = nodeSearchQuery.trim().toLowerCase();
    let list = enriched.filter(item => {
      const { n, m, mn, hasAlert } = item;
      if (nodeStatusFilter === 'online' && n.status !== 'online') return false;
      if (nodeStatusFilter === 'offline' && n.status === 'online') return false;
      if (nodeStatusFilter === 'alert' && !hasAlert) return false;
      if (q) {
        const hay = `${n.alias || ''} ${n.id || ''} ${n.public_ipv4 || ''} ${n.public_ipv6 || ''} ${mn.mesh_ip || ''} ${m.sm.os || ''}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    if (nodeSortBy === 'cpu') list.sort((a, b) => b.m.cpuPct - a.m.cpuPct);
    else if (nodeSortBy === 'mem') list.sort((a, b) => b.m.memPct - a.m.memPct);
    else if (nodeSortBy === 'disk') list.sort((a, b) => b.m.diskPct - a.m.diskPct);
    else if (nodeSortBy === 'net') list.sort((a, b) => b.m.netRate - a.m.netRate);
    else if (nodeSortBy === 'quota') list.sort((a, b) => Number(b.quota?.enabled ? b.quota.usage_pct : -1) - Number(a.quota?.enabled ? a.quota.usage_pct : -1));
    else if (nodeSortBy === 'rtt') list.sort((a, b) => (a.bestRtt > 0 ? a.bestRtt : 999999) - (b.bestRtt > 0 ? b.bestRtt : 999999));
    else if (nodeSortBy === 'uptime') list.sort((a, b) => b.bootUp - a.bootUp);
    else if (nodeSortBy === 'name') list.sort((a, b) => (a.n.alias || a.n.id).localeCompare(b.n.alias || b.n.id, 'zh-CN'));
    else list.sort((a, b) => a.idx - b.idx);

    if (list.length === 0) {
      listBody.innerHTML = `
        <div class="card empty-state">
          <div>没有符合当前筛选条件的机器</div>
          <button id="btnResetNodeFilter" class="btn sm">清除筛选条件</button>
        </div>`;
      bindListEvents();
      return;
    }

    if (nodeLayoutMode === 'table') {
      listBody.innerHTML = `
        <div class="compact-panel">
          <div class="table-wrap">
            <table class="nodes-table">
              <thead>
                <tr>
                  <th>节点</th>
                  <th>公网 / 私网 IP</th>
                  <th>CPU / 负载</th>
                  <th>内存</th>
                  <th>磁盘</th>
                  <th>实时流量 / 配额</th>
                  <th>延迟 / 在线时长</th>
                  <th>状态与标签</th>
                  <th style="text-align:right">快捷操作</th>
                </tr>
              </thead>
              <tbody>
                ${list.map(({ n, m, mn, fw, ssh, ota, quota, ipHealth }) => {
                  const stDot = n.status === 'online' ? 'online' : (n.status === 'pending' ? 'warn' : 'danger');
                  const stBadge = n.status === 'online' ? 'ok' : (n.status === 'pending' ? 'warn' : 'danger');
                  const stText = n.status === 'online' ? '在线' : (n.status === 'pending' ? '待安装' : '离线');
                  const bootUp = m.sm.boot_uptime_sec || n.uptime_sec || 0;
                  return `
                    <tr class="node-open-card" data-node-card="${esc(n.id)}" style="cursor:pointer">
                      <td>
                        <div style="display:flex;align-items:center;gap:7px">
                          <span class="status-dot ${stDot}"></span>
                          <div>
                            <div style="display:flex;align-items:center;gap:5px;flex-wrap:wrap"><a class="row-link" data-nav href="/nodes/${encodeURIComponent(n.id)}/status">${n.protected_lock ? '🔒 ' : ''}${esc(n.alias || n.id)}</a>${fmtHWSpec(m.sm) ? `<span class="probe-hw-pill mono">${esc(fmtHWSpec(m.sm))}</span>` : ''}${renderPlatformRoleBadges(n)}</div>
                            <div class="muted mono" style="font-size:11px">${esc(fmtShortOS(m.sm.os) || n.id)}${m.sm.arch ? ` · ${esc(m.sm.arch)}` : ''}${m.sm.virtualization ? ` · ${esc(m.sm.virtualization)}` : ''}</div>
                          </div>
                        </div>
                      </td>
                      <td>
                        <div style="display:flex;flex-wrap:wrap;gap:4px">
                          ${n.public_ipv4 ? `<span class="badge mono copyable-badge" data-copy-ip="${esc(n.public_ipv4)}" title="点击复制公网 IP">${esc(n.public_ipv4)}</span>` : '<span class="muted">-</span>'}
                          ${mn.enabled && mn.mesh_ip ? `<span class="badge accent mono copyable-badge" data-copy-ip="${esc(mn.mesh_ip)}" title="点击复制私网 IP">${esc(mn.mesh_ip)}</span>` : ''}
                        </div>
                      </td>
                      <td>
                        ${m.sm.cpu_restricted ? `<span class="muted mono" style="font-size:11.5px" title="Android 非 root 沙箱禁止读取 /proc/stat">受限</span>` : `
                        <div class="node-table-bar">
                          <div class="bar-track"><div class="bar-fill${barTone(m.cpuPct)}" style="width:${Math.min(100, m.cpuPct)}%"></div></div>
                          <span>${m.cpuPct}%</span>
                        </div>
                        <div class="muted mono" style="font-size:10.5px">Load ${(m.sm.load1 || 0).toFixed(2)}</div>`}
                      </td>
                      <td>
                        <div class="node-table-bar">
                          <div class="bar-track"><div class="bar-fill${barTone(m.memPct)}" style="width:${Math.min(100, m.memPct)}%"></div></div>
                          <span>${m.memPct}%</span>
                        </div>
                      </td>
                      <td>
                        <div class="node-table-bar">
                          <div class="bar-track"><div class="bar-fill${barTone(m.diskPct)}" style="width:${Math.min(100, m.diskPct)}%"></div></div>
                          <span>${m.diskPct}%</span>
                        </div>
                      </td>
                      <td class="mono muted" style="font-size:11.5px;white-space:nowrap">
                        <div><span style="color:var(--ui-ok)">↓${fmtBytes(m.sm.net_rx_rate)}/s</span> · <span style="color:var(--ui-accent)">↑${fmtBytes(m.sm.net_tx_rate)}/s</span></div>
                        <div style="font-size:10.5px;margin-top:1px">总 ↓${fmtBytes(m.sm.net_rx_bytes)} · ↑${fmtBytes(m.sm.net_tx_bytes)}</div>
                        ${quota && quota.enabled
                          ? `<div data-act="quota" data-id="${esc(n.id)}" style="margin-top:2px;cursor:pointer;color:${quota.usage_pct >= (quota.crit_pct || 95) ? 'var(--ui-danger)' : quota.usage_pct >= (quota.warn_pct || 80) ? 'var(--ui-warn)' : 'var(--ui-text-2)'}" title="点击修改月流量配额">📶 ${esc(QUOTA_DIR_SHORT[quota.direction] || '双向')} ${fmtBytes(quota.used_bytes)}/${fmtBytes(quota.limit_bytes)} (${Number(quota.usage_pct || 0).toFixed(0)}%)</div>`
                          : `<div data-act="quota" data-id="${esc(n.id)}" style="margin-top:2px;cursor:pointer;color:var(--ui-accent);font-size:10.5px">+ 配月流量</div>`}
                      </td>
                      <td class="mono" style="font-size:11.5px;white-space:nowrap">
                        <div style="display:flex;align-items:center;gap:4px;flex-wrap:wrap">
                          ${rttPillHTML(n, ssh) || '<span class="muted">-</span>'}
                        </div>
                        <div class="muted" style="font-size:10.5px;margin-top:2px">⏱ ${esc(fmtUptimeShort(bootUp))}</div>
                      </td>
                      <td>
                        <div style="display:flex;flex-wrap:wrap;gap:4px">
                          <span class="badge ${stBadge}">${stText}</span>
                          ${ota && ota.update_available && n.status === 'online' ? `<button class="btn sm primary" data-act="ota-node" data-id="${esc(n.id)}" style="padding:1px 7px;font-size:11px">⬆️ 更新</button>` : ''}
                          ${renderIPHealthBadges(ipHealth)}
                          ${fw.takeover_enabled ? `<span class="badge ${fw.state === 'pending_confirm' || fw.strict_whitelist ? 'warn' : 'ok'}">🛡️</span>` : ''}
                        </div>
                      </td>
                      <td style="text-align:right;white-space:nowrap">
                        <div class="btn-row node-card-actions" style="justify-content:flex-end;gap:5px">
                          <a class="btn sm primary" data-nav href="/terminal?hostId=${encodeURIComponent(ssh.host_id || '')}&hostName=${encodeURIComponent(n.alias || n.id)}">SSH</a>
                          <a class="btn sm" data-nav href="/nodes/${encodeURIComponent(n.id)}/status">详情</a>
                          <a class="btn sm" data-nav href="/nodes/${encodeURIComponent(n.id)}/config">配置</a>
                          <button class="btn sm danger" data-act="del" data-id="${esc(n.id)}">删除</button>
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
      bindListEvents();
      return;
    }

    listBody.innerHTML = `
      <div class="grid-cards">
        ${list.map(({ n, m, mn, fw, ssh, ota, quota, ipHealth }) => {
          const { sm, cpuPct, memPct, diskPct } = m;
          const stDot = n.status === 'online' ? 'online' : (n.status === 'pending' ? 'warn' : 'danger');
          const stBadge = n.status === 'online' ? 'ok' : (n.status === 'pending' ? 'warn' : 'danger');
          const stText = n.status === 'online' ? '在线' : (n.status === 'pending' ? '待安装' : '离线');
          const bootUp = sm.boot_uptime_sec || n.uptime_sec || 0;
          const shortOS = fmtShortOS(sm.os);
          const specParts = [
            shortOS,
            sm.arch || '',
            sm.virtualization || '',
          ].filter(Boolean);

          const sshViaTunnel = !!ssh.via_tunnel || ssh.synced_addr === 'agent-tunnel';
          const sshMeshActive = sshViaTunnel && !!ssh.via_mesh;
          const sshTunnelLabel = sshMeshActive ? 'EasyTier 组网直连' : 'Agent 加密专线';
          const sshRttMs = sshMeshActive ? Number(ssh.mesh_rtt_ms || 0) : Number(ssh.wss_rtt_ms || 0);
          const sshRttBadge = sshRttMs > 0 ? ` · ${Math.round(sshRttMs)}ms` : '';
          const sshRttTitle = (ssh.wss_rtt_ms > 0 || ssh.mesh_rtt_ms > 0)
            ? `WSS ${ssh.wss_rtt_ms > 0 ? Math.round(ssh.wss_rtt_ms) + 'ms' : '-'} / EasyTier ${ssh.mesh_rtt_ms > 0 ? Math.round(ssh.mesh_rtt_ms) + 'ms' : '-'}`
            : '';
          const sshAddr = sshViaTunnel ? '' : (ssh.synced_addr || (mn.enabled && mn.status === 'running' && mn.mesh_ip ? mn.mesh_ip : (n.public_ipv4 || n.public_ipv6 || '')));
          const sshUser = ssh.ssh_user || n.ssh_user || '';
          const sshPort = ssh.ssh_port || n.ssh_port || 0;
          const linkKind = sshViaTunnel ? sshTunnelLabel : (ssh.via_mesh ? '私网' : '公网');
          let sshStrip = '';
          if (ssh.state === 'disabled' || (!n.capabilities?.ssh)) {
            sshStrip = `<span class="muted">SSH 自动托管未开启</span>`;
          } else if (ssh.auto_pending && !ssh.host_id) {
            sshStrip = `<span>⏳ SSH 等待上线自动探测端口与用户</span>`;
          } else if (ssh.state === 'online') {
            sshStrip = sshViaTunnel
              ? `<span title="${esc(sshRttTitle)}">🟢 SSH <strong>${sshTunnelLabel}</strong> <span class="mono muted">(${esc(sshUser || 'root')} :${sshPort}${sshRttBadge})</span> · 免密</span>`
              : `<span>🟢 SSH <strong class="mono">${esc(sshUser)}@${esc(sshAddr)}:${sshPort}</strong> · ${linkKind} · 公钥免密</span>`;
          } else if (ssh.state === 'connecting' || ssh.state === 'pending') {
            sshStrip = sshViaTunnel
              ? `<span>🟡 SSH <strong>${sshTunnelLabel}</strong> · 正在探测...</span>`
              : `<span>🟡 SSH ${sshAddr ? `<span class="mono">${esc(sshUser || 'auto')}@${esc(sshAddr)}:${sshPort || '?'}</span> · ` : ''}正在探测...</span>`;
          } else {
            let errTxt = String(ssh.error_zh || ssh.error || '连接失败');
            if (ssh.state === 'host-key-required' || errTxt.includes('当前页面的服务器身份提示')) {
              errTxt = errTxt.replace('请在当前页面的服务器身份提示中处理后连接', '请点击下方「打开 SSH」核对并确认新指纹后连接');
            }
            sshStrip = `<span style="color:var(--ui-danger)">🔴 SSH 离线 · ${esc(errTxt)}</span><button class="btn sm" data-act="resync-ssh" data-id="${esc(n.id)}" style="margin-left:auto">重同步</button>`;
          }

          return `
            <div class="card clickable-card node-open-card node-probe-card ${n.status === 'online' ? 'is-online' : 'is-offline'}" data-node-card="${esc(n.id)}" style="${ipHealth?.cn_locked ? 'border-color:var(--ui-danger)' : ''}">
              <div class="card-head">
                <div style="min-width:0">
                  <div class="card-title" style="display:flex;align-items:center;gap:6px;flex-wrap:wrap">
                    <span class="status-dot ${stDot}"></span>
                    <a class="row-link" data-nav href="/nodes/${encodeURIComponent(n.id)}/status">${n.protected_lock ? '🔒 ' : ''}${esc(n.alias || n.id)}</a>
                    ${fmtHWSpec(sm) ? `<span class="probe-hw-pill mono" title="${esc(sm.cpu_model || '硬件规格')}">${esc(fmtHWSpec(sm))}</span>` : ''}
                  </div>
                  <div class="probe-spec-line muted mono">
                    <span>${esc(specParts.join(' · ') || n.id)}</span>
                    ${bootUp > 0 ? `<span title="系统连续运行时长">· ⏱ ${esc(fmtUptimeShort(bootUp))}</span>` : ''}
                    ${sm.temperature_c > 0 ? `<span style="color:${sm.temperature_c >= 75 ? 'var(--ui-warn)' : 'inherit'}">· 🌡${sm.temperature_c.toFixed(0)}°C</span>` : ''}
                  </div>
                </div>
                <div class="btn-row" style="gap:5px;flex-shrink:0">
                  ${rttPillHTML(n, ssh)}
                  ${ota && ota.updating
                    ? `<span class="badge accent">⏳ 更新中</span>`
                    : (ota && ota.update_available && n.status === 'online'
                      ? `<button class="btn sm primary" data-act="ota-node" data-id="${esc(n.id)}" title="发现新版本，点击立即热更新" style="padding:2px 8px;font-size:11.5px">⬆️ 更新</button>`
                      : '')}
                  <span class="badge ${stBadge}">${stText}</span>
                </div>
              </div>

              <div class="probe-badge-strip">
                ${n.public_ipv4 ? `<span class="badge mono copyable-badge" data-copy-ip="${esc(n.public_ipv4)}" title="点击复制公网 IPv4">${esc(n.public_ipv4)}</span>` : ''}
                ${n.public_ipv6 ? `<span class="badge mono copyable-badge" data-copy-ip="${esc(n.public_ipv6)}" title="点击复制公网 IPv6">IPv6</span>` : ''}
                ${mn.enabled && mn.mesh_ip ? `<span class="badge accent mono copyable-badge" data-copy-ip="${esc(mn.mesh_ip)}" title="点击复制私网 Mesh IP">Mesh ${esc(mn.mesh_ip)}</span>` : ''}
                ${renderIPHealthBadges(ipHealth)}
                ${envBadgesHTML(n.sys_metrics, n)}
                ${fw.takeover_enabled ? `<span class="badge ${fw.state === 'pending_confirm' ? 'warn' : fw.strict_whitelist ? 'warn' : 'ok'}">${fw.state === 'pending_confirm' ? '⏳ 防火墙待确认' : fw.strict_whitelist ? '🛡️ 严格白名单' : '🛡️ 防火墙'}</span>` : ''}
                ${fw.state === 'rolled_back' ? `<span class="badge danger">↩️ 防火墙已回滚</span>` : ''}
              </div>

              <div class="probe-meter-grid">
                <div>
                  <div class="node-metric-row"><span>CPU · ${sm.cpu_cores || '-'}C</span>${sm.cpu_restricted ? `<span class="mono muted" title="Android SELinux 禁止非 root 应用读取 /proc/stat 与 /proc/loadavg">受限</span>` : `<span class="mono"><strong>${cpuPct}%</strong> · Load ${(sm.load1 || 0).toFixed(2)}${sm.load5 ? `/${(sm.load5 || 0).toFixed(2)}` : ''}</span>`}</div>
                  <div class="bar-track"><div class="bar-fill${sm.cpu_restricted ? '' : barTone(cpuPct)}" style="width:${sm.cpu_restricted ? 0 : Math.min(100, cpuPct)}%"></div></div>
                </div>
                <div>
                  <div class="node-metric-row"><span>内存${sm.swap_total ? ` <span class="muted mono" style="font-size:10.5px">Swap ${fmtBytes(sm.swap_used || 0)}/${fmtBytes(sm.swap_total)}</span>` : ''}</span><span class="mono">${fmtBytes(sm.mem_used)} / ${fmtBytes(sm.mem_total)} (<strong>${memPct}%</strong>)</span></div>
                  <div class="bar-track"><div class="bar-fill${barTone(memPct)}" style="width:${Math.min(100, memPct)}%"></div></div>
                </div>
                <div>
                  <div class="node-metric-row"><span>磁盘${(sm.disk_read_rate || sm.disk_write_rate) ? ` <span class="muted mono" style="font-size:10.5px">R ${fmtBytes(sm.disk_read_rate || 0)}/s · W ${fmtBytes(sm.disk_write_rate || 0)}/s</span>` : ''}</span><span class="mono">${fmtBytes(sm.disk_used)} / ${fmtBytes(sm.disk_total)} (<strong>${diskPct}%</strong>)</span></div>
                  <div class="bar-track"><div class="bar-fill${barTone(diskPct)}" style="width:${Math.min(100, diskPct)}%"></div></div>
                </div>
                ${quota && quota.enabled ? (() => {
                  const qPct = Number(quota.usage_pct || 0);
                  const qWarn = Number(quota.warn_pct || 80);
                  const qCrit = Number(quota.crit_pct || 95);
                  const qTone = qPct >= qCrit ? ' is-danger' : qPct >= qWarn ? ' is-warn' : '';
                  const qRem = quota.limit_bytes > quota.used_bytes ? (quota.limit_bytes - quota.used_bytes) : 0;
                  const pPct = Number(quota.auto_pause_pct) > 0 ? Number(quota.auto_pause_pct) : 100;
                  const qPctStr = qPct === 0 ? '0' : (qPct < 10 ? qPct.toFixed(1) : String(Math.round(qPct)));
                  return `
                    <div class="probe-quota-row" data-act="quota" data-id="${esc(n.id)}" title="点击调整月流量配额 · 剩余 ${fmtBytes(qRem)} · 每月 ${quota.reset_day} 日重置">
                      <div class="node-metric-row">
                        <span>流量 <span class="muted mono" style="font-size:10.5px">${esc(QUOTA_DIR_SHORT[quota.direction] || '双向')} · ${quota.reset_day}日重置</span>${quota.auto_paused ? ' <span class="badge danger" style="font-size:9.5px;padding:0 4px">已停代理</span>' : (quota.auto_pause_proxy ? ` <span class="badge warn" style="font-size:9.5px;padding:0 4px">≥${pPct}%停代理</span>` : '')}</span>
                        <span class="mono">${fmtBytes(quota.used_bytes)} / ${fmtBytes(quota.limit_bytes)} (<strong>${qPctStr}%</strong>)</span>
                      </div>
                      <div class="bar-track"><div class="bar-fill${qTone}" style="width:${Math.min(100, qPct)}%"></div></div>
                    </div>
                  `;
                })() : `
                  <div class="probe-quota-row is-unset" data-act="quota" data-id="${esc(n.id)}" title="点击配置该节点的月流量限额（支持双向/单向及超限自动停代理）">
                    <div class="node-metric-row">
                      <span>流量 <span class="muted mono" style="font-size:10.5px">未设限额</span></span>
                      <span class="mono probe-quota-setup-cta">+ 设置上限 →</span>
                    </div>
                    <div class="bar-track"><div class="bar-fill" style="width:0%"></div></div>
                  </div>
                `}
                <div class="probe-net-box mono">
                  <div class="probe-net-line">
                    <span><span style="color:var(--ui-ok)">↓ ${fmtBytes(sm.net_rx_rate)}/s</span> · <span style="color:var(--ui-accent)">↑ ${fmtBytes(sm.net_tx_rate)}/s</span></span>
                    <span class="muted">TCP ${sm.tcp_conns || 0} · UDP ${sm.udp_conns || 0}</span>
                  </div>
                  <div class="probe-net-line muted" style="font-size:10.8px">
                    <span>累计 ↓ ${fmtBytes(sm.net_rx_bytes)} · ↑ ${fmtBytes(sm.net_tx_bytes)}</span>
                    ${sm.procs_total ? `<button type="button" class="probe-procs-trigger mono" data-procs-node="${esc(n.id)}" data-procs-alias="${esc(n.alias || n.id)}" data-procs-online="${n.status === 'online' ? '1' : '0'}" data-procs-total="${sm.procs_total}" data-procs-running="${sm.procs_running || 0}" aria-label="悬停查看进程占用排行，点击进入进程管理">进程 ${sm.procs_total}</button>` : ''}
                  </div>
                </div>
                <div class="node-ssh-strip">
                  ${sshStrip}
                </div>
              </div>

              <div class="btn-row node-card-actions">
                <a class="btn sm primary" data-nav href="/terminal?hostId=${encodeURIComponent(ssh.host_id || '')}&hostName=${encodeURIComponent(n.alias || n.id)}">SSH</a>
                <a class="btn sm" data-nav href="/nodes/${encodeURIComponent(n.id)}/status">详情</a>
                <a class="btn sm" data-nav href="/nodes/${encodeURIComponent(n.id)}/config">配置</a>
                <a class="btn sm" data-nav href="/processes/${encodeURIComponent(n.id)}">进程/服务</a>
                <button class="btn sm" data-act="reissue" data-id="${esc(n.id)}">重签</button>
                <button class="btn sm danger" data-act="del" data-id="${esc(n.id)}" style="margin-left:auto">删除</button>
              </div>
            </div>
          `;
        }).join('')}
      </div>
    `;
    bindListEvents();
  };

  paintNodesBody();

  const searchInput = container.querySelector('#nodeSearchInput');
  const clearBtn = container.querySelector('#btnNodeSearchClear');
  if (searchInput) {
    searchInput.oninput = () => {
      nodeSearchQuery = searchInput.value;
      if (clearBtn) clearBtn.classList.toggle('hidden', !nodeSearchQuery);
      paintNodesBody();
    };
  }
  if (clearBtn && searchInput) {
    clearBtn.onclick = () => {
      nodeSearchQuery = '';
      searchInput.value = '';
      clearBtn.classList.add('hidden');
      paintNodesBody();
      searchInput.focus();
    };
  }
  container.querySelectorAll('[data-nf]').forEach(pill => {
    pill.onclick = () => {
      nodeStatusFilter = pill.dataset.nf;
      container.querySelectorAll('[data-nf]').forEach(p => p.classList.toggle('active', p === pill));
      paintNodesBody();
    };
  });
  const sortSel = container.querySelector('#nodeSortSelect');
  if (sortSel) {
    sortSel.onchange = () => {
      nodeSortBy = sortSel.value;
      paintNodesBody();
    };
  }
  container.querySelectorAll('[data-nl]').forEach(btn => {
    btn.onclick = () => {
      nodeLayoutMode = btn.dataset.nl;
      try { localStorage.setItem('omnipulse_nodes_layout', nodeLayoutMode); } catch {}
      container.querySelectorAll('[data-nl]').forEach(b => b.classList.toggle('active', b === btn));
      paintNodesBody();
    };
  });

  document.getElementById('btnAddMachine').onclick = () => openProvisionModal(container, ctx);
  document.getElementById('btnCheckOTAAll').onclick = async () => {
    try {
      const st = await api('/api/ota/status?check_remote=1');
      if (st.master_update_available && st.master_latest_tag) {
        toast(`发现中枢新版本 ${st.master_latest_tag}（可前往「系统设置」一键升级）${st.outdated_count > 0 ? `，另有 ${st.outdated_count} 台子机可更新` : ''}`, 'warn');
      } else {
        toast(st.outdated_count > 0 ? `中枢已是最新，检测到 ${st.outdated_count} 台在线子机有新版本可更新（目标 v${st.master_version}）` : `中枢与全部在线子机均为最新版本（v${st.master_version}）`, st.outdated_count > 0 ? 'warn' : 'ok');
      }
      renderNodesView(container, ctx);
    } catch (e) { toast(e.message, 'err'); }
  };
  const btnBatchOTA = document.getElementById('btnBatchOTAAll');
  if (btnBatchOTA) {
    btnBatchOTA.onclick = async () => {
      try {
        const res = await api('/api/ota/update', { method: 'POST', json: {} });
        toast(`已向 ${res.sent || 0} 台在线子机下发 OTA 热更新（v${res.target_version || ''}），完成后将自动刷新`, 'ok');
        renderNodesView(container, ctx);
        scheduleFollowUpRefresh('nodes-ota', async () => {
          await renderNodesView(container, ctx);
          const st = await api('/api/ota/status').catch(() => null);
          return !!(st && (st.outdated_count || 0) === 0 && !Object.values(st.nodes || {}).some(x => x && x.updating));
        }, [2000, 5000, 9000, 14000, 20000]);
      } catch (e) { toast(e.message, 'err'); }
    };
  }
}

async function renderNodeDetailPage(container, nodeID, ctx) {
  const isStatusTab = nodeDetailTab === 'status';
  const [d, sshMap, otaData] = await Promise.all([
    isStatusTab
      ? api(`/api/nodes/${encodeURIComponent(nodeID)}/status`)
      : api(`/api/nodes/${encodeURIComponent(nodeID)}/detail`),
    api('/api/ssh/summary').catch(() => ({})),
    api('/api/ota/status').catch(() => ({ nodes: {} })),
  ]);
  const nodeOTA = (otaData && otaData.nodes && otaData.nodes[nodeID]) || null;
  const n = d.node || {};
  const sm = (d.live && d.live.metrics) || n.sys_metrics || null;
  const mn = d.mesh || {};
  const fp = d.firewall || {};
  const di = d.drive || {};
  const rt = d.runtime || {};
  const iph = d.ip_health || summarizeProfilesHealth(n.profiles);
  const inbs = Array.isArray(d.proxy_inbounds) ? d.proxy_inbounds : [];
  const listening = Array.isArray(d.listening_ports) ? d.listening_ports : [];
  const ssh = (sshMap && sshMap[nodeID]) || {};
  const caps = n.capabilities || {};

  const permLabel = !sm ? '待上报' : (sm.is_root === true ? 'root (完整托管)' : '普通用户 (非 root)');
  const driveEffective = (rt.drive && rt.drive.root_dir) || di.root_dir || '/srv/omnipulse-drive';

  container.innerHTML = `
    <div class="breadcrumb-bar">
      <div class="crumb-left">
        <a class="btn sm" data-nav href="/nodes?all=1">← 返回机器列表</a>
        <div class="crumb-trail">
          <a class="crumb-link" data-nav href="/nodes?all=1">节点</a>
          <span class="muted">/</span>
          <span>${esc(n.alias || nodeID)}</span>
          <a class="crumb-edit-btn" data-nav href="/nodes/${encodeURIComponent(nodeID)}/config" title="编辑名称、角色与配置">✏️</a>
        </div>
      </div>
      <div class="btn-row" style="flex-wrap:wrap">
        <button id="btnNodeCheckOTA" class="btn sm">🔍 检测更新</button>
        ${n.node_type !== 'proxy' ? `<button id="btnNodeRunOTA" class="btn sm ${nodeOTA && nodeOTA.update_available ? 'primary' : ''}" ${n.status !== 'online' ? 'disabled' : ''}>${nodeOTA && nodeOTA.updating ? '⏳ 更新中...' : (nodeOTA && nodeOTA.update_available ? '⬆️ 立即更新' : '⬆️ 更新子机')}</button>` : ''}
        <a class="btn sm primary" data-nav href="/terminal?hostId=${encodeURIComponent(ssh.host_id || '')}&hostName=${encodeURIComponent(n.alias || nodeID)}">💻 打开 SSH</a>
        <a class="btn sm" data-nav href="/processes/${encodeURIComponent(nodeID)}">⚙️ 进程</a>
        <a class="btn sm" data-nav href="/docker/${encodeURIComponent(nodeID)}">🐳 容器</a>
        <a class="btn sm" data-nav href="/sites/${encodeURIComponent(nodeID)}">🌐 网站</a>
        <a class="btn sm" data-nav href="/mesh/${encodeURIComponent(nodeID)}">🕸️ 组网</a>
        <a class="btn sm" data-nav href="/firewall/${encodeURIComponent(nodeID)}/ports">🛡️ 防火墙</a>
        <a class="btn sm" data-nav href="/proxy/${encodeURIComponent(nodeID)}">🚀 代理</a>
        <a class="btn sm" data-nav href="/drive/${encodeURIComponent(nodeID)}">📁 网盘</a>
        <a class="btn sm" data-nav href="/ipcare">${caps.ip_care ? '🌍 IP 养护' : '🌍 IP 养护（未开启）'}</a>
      </div>
    </div>

    ${sm && sm.is_root === false ? `
      <div class="callout-warn">
        ℹ️ <strong>非 root 权限运行说明</strong>：当前节点以普通用户运行（<code>${esc(n.privilege_tier || 'nonroot')}</code>）。<br>
        ✅ <strong>完整支持</strong>：系统探针、SSH 免密同步、IP 养护、多机网盘（自动回退可写目录）、代理协议（自动下载 sing-box，监听 >1024 端口）。<br>
        ⚠️ <strong>受限模块</strong>：EasyTier 私有组网（创建 TUN 虚拟网卡）与 nftables 防火墙接管需 root 或 <code>CAP_NET_ADMIN</code> 权限。
      </div>
    ` : ''}

    ${iph?.cn_locked ? `
      <div class="callout-danger">
        🚨 <strong>IP 养护告警</strong>：该节点出口 IP 当前为 <strong>Google 送中 (CN_LOCKED)</strong>（风险分 ${iph.risk_score || 0}），请前往「IP 养护」处理或使用纯净订阅自动过滤。
      </div>
    ` : ''}

    <div class="sub-tabs node-detail-tabs" role="tablist">
      <a class="tab-btn ${nodeDetailTab === 'status' ? 'active' : ''}" role="tab" aria-selected="${nodeDetailTab === 'status' ? 'true' : 'false'}" data-nav href="/nodes/${encodeURIComponent(nodeID)}/status" title="实时 CPU、内存、磁盘、网络与进程探针">📊 实时状态</a>
      <a class="tab-btn ${nodeDetailTab === 'overview' ? 'active' : ''}" role="tab" aria-selected="${nodeDetailTab === 'overview' ? 'true' : 'false'}" data-nav href="/nodes/${encodeURIComponent(nodeID)}/overview" title="环境诊断、组件状态与本机监听端口">🔍 环境诊断</a>
      <a class="tab-btn ${nodeDetailTab === 'config' ? 'active' : ''}" role="tab" aria-selected="${nodeDetailTab === 'config' ? 'true' : 'false'}" data-nav href="/nodes/${encodeURIComponent(nodeID)}/config" title="修改机器名称、角色、SSH、NAT 与能力开关">✏️ 编辑配置</a>
    </div>

    ${nodeDetailTab === 'status' ? `
      <div id="nodeStatusMount"></div>
    ` : nodeDetailTab === 'overview' ? `
      <div class="kpi-strip">
        <div class="kpi-cell"><span class="kpi-k">在线状态</span><span class="kpi-v" style="font-size:14px;color:${n.status === 'online' ? 'var(--ui-ok)' : 'var(--ui-danger)'}">${n.status === 'online' ? '在线' : esc(n.status)}</span></div>
        <div class="kpi-cell"><span class="kpi-k">版本 / 校验</span><span class="kpi-v" style="font-size:13px">${nodeOTA ? (nodeOTA.updating ? '<span style="color:var(--ui-accent)">⏳ 更新中</span>' : (nodeOTA.update_available ? `<span style="color:var(--ui-warn)">v${esc(nodeOTA.agent_version || '?')} → 有更新</span>` : `<span style="color:var(--ui-ok)">✓ 最新 v${esc(nodeOTA.agent_version || '')}</span>`)) : esc(n.agent_version || '-')}</span></div>
        <div class="kpi-cell"><span class="kpi-k">网络环境</span><span class="kpi-v" style="font-size:14px">${!sm ? '待上报' : (sm.is_nat ? 'NAT 小鸡' : '独立公网')}</span></div>
        <div class="kpi-cell"><span class="kpi-k">内存规格</span><span class="kpi-v" style="font-size:14px">${sm ? fmtBytes(sm.mem_total) : '-'}</span></div>
        <div class="kpi-cell"><span class="kpi-k">运行权限</span><span class="kpi-v" style="font-size:13px">${esc(permLabel)}</span></div>
      </div>

      <div class="form-grid">
        <div class="card">
          <div class="card-head"><div class="card-title">系统、组件与 IP 健康诊断</div></div>
          <div style="display:grid;gap:8px;font-size:12.5px">
            <div><span class="muted">系统版本：</span><strong>${esc(sm?.os || '-')} (${esc(sm?.arch || '-')})</strong></div>
            <div><span class="muted">主机名 / 核数：</span><span class="mono">${esc(sm?.hostname || '-')} · ${sm?.cpu_cores || '-'} vCPU</span></div>
            <div><span class="muted">公网 IPv4 / IPv6：</span>${n.public_ipv4 ? `<span class="badge mono copyable-badge" data-copy-ip="${esc(n.public_ipv4)}" title="点击复制 IPv4">${esc(n.public_ipv4)}</span>` : '<span class="mono">-</span>'} / ${n.public_ipv6 ? `<span class="badge mono copyable-badge" data-copy-ip="${esc(n.public_ipv6)}" title="点击复制 IPv6">${esc(n.public_ipv6)}</span>` : `<span class="mono">${esc(sm?.has_public_ipv6 ? '有 IPv6' : '无')}</span>`}</div>
            <div><span class="muted">本机网卡 IPv4：</span><span class="mono">${esc((sm?.local_ipv4s || []).join(', ') || '-')}</span></div>
            <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap">
              <span class="muted">NAT 入口与端口：</span>
              ${(() => {
                const nc = normalizeNatConfig(d.nat_config, d.nat_port_range);
                const eb = formatNatEntryBadge(nc, n.public_ipv6);
                const ps = formatNatBadgeSummary(nc, d.nat_port_range);
                const parts = [];
                if (eb) parts.push(`<span class="badge accent">${esc(eb)}</span>`);
                if (ps.short) parts.push(`<span class="mono" title="${esc(ps.full)}">${esc(ps.short)}</span>`);
                return parts.length ? parts.join(' ') : `<span class="mono">自动识别 · 未限制端口</span>`;
              })()}
              <button type="button" class="btn sm" id="btnNdOpenNatOverview" style="padding:2px 7px;font-size:11px">⚙️ 配置</button>
            </div>
            <div><span class="muted">IP 养护状态：</span>${renderIPHealthBadges(iph) || '<span class="muted">暂无巡检记录</span>'}</div>
            <div style="display:flex;flex-wrap:wrap;gap:6px;align-items:center"><span class="muted">运行组件：</span>
              <span class="badge ${sm?.has_easytier ? 'ok' : ''}">EasyTier: ${sm?.has_easytier ? '已就绪' : '按需自动拉取'}</span>
              <span class="badge ${sm?.has_singbox ? 'ok' : ''}">sing-box: ${sm?.has_singbox ? '已就绪' : '按需自动拉取'}</span>
              <span class="badge ${sm?.has_nft ? 'ok' : 'warn'}">nftables: ${sm?.has_nft ? '已装' : '未装'}</span>
              <span class="badge ${sm?.has_python3 ? 'ok' : 'warn'}">Python3(网盘): ${sm?.has_python3 ? '已装' : '未装'}</span>
            </div>
          </div>
        </div>

        <div class="card">
          <div class="card-head"><div class="card-title">各模块实时挂载状态</div></div>
          <div style="display:grid;gap:8px;font-size:12.5px">
            <div><span class="muted">统一连接通道：</span><span class="badge ${n.status === 'online' ? 'ok' : 'warn'}">${n.status === 'online' ? '⚡ Agent 加密专线（在线）' : '离线'}</span> <span class="muted" style="font-size:11.5px">监控 · 防火墙 · 网盘 · WebDAV · SSH 均默认走专线（断联时自动切组网/公网兜底）</span></div>
            <div><span class="muted">SSH 终端托管：</span>${(ssh.via_tunnel || ssh.synced_addr === 'agent-tunnel') ? `<strong>${ssh.via_mesh ? 'EasyTier 组网直连' : 'Agent 加密专线'}</strong> <span class="mono muted">(${esc(ssh.ssh_user || n.ssh_user || 'root')} · :${ssh.ssh_port || n.ssh_port || '?'}${(ssh.wss_rtt_ms > 0 || ssh.mesh_rtt_ms > 0) ? ` · WSS ${ssh.wss_rtt_ms > 0 ? Math.round(ssh.wss_rtt_ms) + 'ms' : '-'} / 组网 ${ssh.mesh_rtt_ms > 0 ? Math.round(ssh.mesh_rtt_ms) + 'ms' : '-'}` : ''})</span>` : `<strong class="mono">${esc(ssh.ssh_user || n.ssh_user || '自动')}@${esc(ssh.synced_addr || n.public_ipv4 || '-')}:${ssh.ssh_port || n.ssh_port || '?'}</strong>`} <span class="badge ${ssh.state === 'online' ? 'ok' : 'warn'}">${esc(ssh.state || 'pending')}</span></div>
            <div><span class="muted">防火墙联防：</span><span>${fp.takeover_enabled ? `${fp.strict_whitelist ? '严格白名单' : '接管中'} (${(fp.public_ports || []).length} 端口 · ${esc(fp.state || 'active')})` : (fp.state === 'rolled_back' ? '已自动回滚' : '未接管')}</span>${rt.firewall?.last_err ? ` <span style="color:var(--ui-danger)">· ${esc(rt.firewall.last_err)}</span>` : ''}</div>
            <div><span class="muted">代理协议：</span><span>${inbs.filter(x => x.enabled).length} 个已开启</span>${rt.proxy?.last_err ? ` <span style="color:var(--ui-danger)">· ${esc(rt.proxy.last_err)}</span>` : ''}</div>
            <div><span class="muted">多机网盘：</span><span class="mono">${di.enabled ? esc(driveEffective) : '未开启'}</span>${di.enabled ? ` <span class="badge ok">网页与域名 WebDAV 走专线</span>` : ''}${rt.drive?.webdav_on ? ` <span class="badge mono" title="仅加入 EasyTier 局域网的机器可内网直连">内网直连 ${esc(rt.drive.webdav_addr || '')}</span>` : ''}</div>
            <div><span class="muted">多机私有组网（可选）：</span><span class="mono">${mn.enabled ? `${esc(mn.mesh_ip || 'DHCP')} (${esc(mn.status || 'stopped')})` : '未启用'}</span> <span class="muted" style="font-size:11.5px">${mn.enabled ? '· 仅多机内网互访需要' : '· 不影响面板 / SSH / 网盘'}</span>${rt.mesh?.last_err ? ` <span style="color:var(--ui-danger)">· ${esc(rt.mesh.last_err)}</span>` : ''}</div>
            <div><span class="muted">月流量配额：</span>${d.quota && d.quota.enabled
              ? `<span class="mono"><strong>${fmtBytes(d.quota.used_bytes)}</strong> / ${fmtBytes(d.quota.limit_bytes)} (${Number(d.quota.usage_pct || 0).toFixed(1)}%)</span> <span class="badge">${esc(QUOTA_DIR_SHORT[d.quota.direction] || '双向')}</span> ${d.quota.auto_pause_proxy ? `<span class="badge warn">达 ${Number(d.quota.auto_pause_pct) || 100}% 停代理</span>` : ''}`
              : `<span class="muted">未启用</span>`} <a class="btn sm" data-nav href="/nodes/${encodeURIComponent(nodeID)}/config" style="padding:1px 7px;font-size:11px;margin-left:4px">配置</a></div>
          </div>
        </div>
      </div>

      ${renderListeningPortsPanel(listening, { publicPorts: fp.public_ports || [], strictExemptPorts: fp.strict_exempt_ports || [], sshPort: n.ssh_port || 22, takeover: !!fp.takeover_enabled, strictWhitelist: !!fp.strict_whitelist })}
    ` : (() => {
      const nq = d.quota || null;
      const nqEnabled = !!(nq && nq.enabled);
      const nqLimitGB = nq && nq.limit_bytes ? Math.round((nq.limit_bytes / (1024 ** 3)) * 100) / 100 : 1000;
      const nqDir = (nq && nq.direction) || 'both';
      const nqReset = (nq && nq.reset_day) || 1;
      const nqWarn = (nq && nq.warn_pct) || 80;
      const nqCrit = (nq && nq.crit_pct) || 95;
      const nqAutoPause = !!(nq && nq.auto_pause_proxy);
      const nqPausePct = (nq && Number(nq.auto_pause_pct) > 0) ? Number(nq.auto_pause_pct) : 100;
      return `
      <div class="card">
        <div class="card-head"><div class="card-title">基础信息、角色定位、SSH 与 NAT 环境配置</div></div>
        <div class="form-grid">
          <div class="form-row"><label>机器备注名称（同步更新 SSH 终端主机名）</label><input id="ndAlias" class="input" value="${esc(n.alias || '')}"></div>
          <div class="form-row"><label>节点角色（决定告警与模块归属）</label>
            <select id="ndRole" class="input">
              <option value="server" ${(n.node_role || 'server') === 'server' ? 'selected' : ''}>🖥️ 生产服务器 (server) — 开启离线告警与全部服务端模块</option>
              <option value="device" ${n.node_role === 'device' ? 'selected' : ''}>💻 个人终端 (device) — 手机/Mac/WSL（免离线告警打扰，仅显兼容模块）</option>
              <option value="auto" ${n.node_role === 'auto' ? 'selected' : ''}>🤖 自动识别 (auto) — 按系统环境自动归类</option>
            </select>
          </div>
          <div class="form-row">
            <label>NAT 入口与端口映射（入口 IP/DDNS、单端口/多段、外网→内网）</label>
            <div class="node-nat-inline">
              <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;font-size:12px">
                ${(() => {
                  const nc = normalizeNatConfig(d.nat_config, d.nat_port_range);
                  const eb = formatNatEntryBadge(nc, n.public_ipv6);
                  const ps = formatNatBadgeSummary(nc, d.nat_port_range);
                  const parts = [];
                  if (eb) parts.push(`<span class="badge accent">${esc(eb)}</span>`);
                  if (ps.short) parts.push(`<span class="mono" title="${esc(ps.full)}">${esc(ps.short)}</span>`);
                  return parts.length ? parts.join(' ') : `<span class="muted">自动识别 · 未限制端口</span>`;
                })()}
              </div>
              <button type="button" id="btnNdOpenNatConfig" class="btn sm">⚙️ 配置 NAT 映射</button>
            </div>
          </div>
          <div class="form-row"><label>SSH 用户名（留空自动识别）</label><input id="ndSSHUser" class="input mono" value="${esc(n.ssh_user || '')}" placeholder="留空自动识别"></div>
          <div class="form-row"><label>SSH 端口（留空自动探测）</label><input id="ndSSHPort" class="input mono" type="number" value="${n.ssh_port || ''}" placeholder="留空自动探测"></div>
          <div class="form-row"><label>网盘根目录</label><input id="ndDriveRoot" class="input mono" value="${esc(di.root_dir || '/srv/omnipulse-drive')}"></div>
        </div>
        <div class="btn-row" style="margin-top:12px">
          <button id="btnNdSaveMeta" class="btn primary sm">保存信息并同步</button>
          <button id="btnNdReissue" class="btn sm">重签安装命令</button>
        </div>
      </div>

      <div class="card">
        <div class="card-head">
          <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
            <div class="card-title">📶 月流量配额与超限停机保护</div>
            ${nqEnabled ? `<span class="badge ok">计费中 · 已用 ${fmtBytes(nq.used_bytes)} (${Number(nq.usage_pct || 0).toFixed(1)}%)</span>` : '<span class="badge">未启用</span>'}
            ${nq && nq.auto_paused ? '<span class="badge danger">代理已自动暂停</span>' : ''}
          </div>
          <a class="btn sm" data-nav href="/alerts">前往流量监控总览 →</a>
        </div>
        <div style="margin-bottom:10px;font-size:12.5px">
          <label style="display:inline-flex;align-items:center;gap:7px;cursor:pointer;font-weight:500">
            <input type="checkbox" id="ndQuotaEnabled" ${nqEnabled ? 'checked' : ''} />
            <span>启用本节点月流量统计（与首页探针卡片和「告警与配额」实时同步）</span>
          </label>
        </div>
        <div class="form-grid">
          <div class="form-row">
            <label style="display:flex;justify-content:space-between;align-items:center">
              <span>月总流量限额 (GB)</span>
              <span id="ndQuotaGBHint" class="mono muted" style="font-size:11px">${nqLimitGB >= 1024 ? `≈ ${(nqLimitGB / 1024).toFixed(2)} TB` : `${nqLimitGB} GB`}</span>
            </label>
            <input id="ndQuotaLimitGB" class="input mono" type="number" step="any" min="1" value="${nqLimitGB}" />
            <div class="pct-quick-chips" style="margin-top:5px">
              ${[[500, '500G'], [1000, '1000G'], [1024, '1TB'], [2048, '2TB'], [4096, '4TB'], [10240, '10TB']].map(([v, lbl]) =>
                `<button type="button" class="pct-chip" data-ndq-gb="${v}">${lbl}</button>`
              ).join('')}
            </div>
          </div>
          <div class="form-row">
            <label>计费方向（双向 / 单向）</label>
            <select id="ndQuotaDir" class="input">
              <option value="both" ${nqDir === 'both' ? 'selected' : ''}>双向累计 (上行 + 下行)</option>
              <option value="tx" ${nqDir === 'tx' ? 'selected' : ''}>仅计出站单向 (↑ TX)</option>
              <option value="rx" ${nqDir === 'rx' ? 'selected' : ''}>仅计入站单向 (↓ RX)</option>
              <option value="max" ${nqDir === 'max' ? 'selected' : ''}>取单向最大值 (MAX)</option>
            </select>
          </div>
          <div class="form-row">
            <label>每月账单重置日 (1–28 号)</label>
            <input id="ndQuotaResetDay" class="input mono" type="number" min="1" max="28" value="${nqReset}" />
          </div>
          <div class="form-row">
            <label>通知预警 / 紧急阈值 (%)</label>
            <div style="display:flex;gap:8px;align-items:center">
              <span class="inline-pct-editor" style="flex:1">
                <span class="inline-pct-prefix">预警</span>
                <input id="ndQuotaWarnPct" class="inline-pct-input mono" type="number" min="1" max="100" value="${nqWarn}" />
                <span class="inline-pct-unit">%</span>
              </span>
              <span class="inline-pct-editor is-warn" style="flex:1">
                <span class="inline-pct-prefix">紧急</span>
                <input id="ndQuotaCritPct" class="inline-pct-input mono" type="number" min="1" max="100" value="${nqCrit}" />
                <span class="inline-pct-unit">%</span>
              </span>
            </div>
          </div>
        </div>
        <div class="quota-autopause-box" style="margin-top:10px">
          <div class="quota-autopause-row">
            <label style="display:inline-flex;align-items:center;gap:7px;cursor:pointer">
              <input type="checkbox" id="ndQuotaAutoPause" ${nqAutoPause ? 'checked' : ''} />
              <span>达到</span>
            </label>
            <span class="inline-pct-editor is-highlight" title="点击修改自动暂停代理的流量百分比阈值">
              <input id="ndQuotaPausePct" class="inline-pct-input mono" type="number" min="1" max="200" step="1" value="${nqPausePct}" aria-label="自动暂停百分比" />
              <span class="inline-pct-unit">%</span>
            </span>
            <span>时自动暂停该节点代理协议</span>
          </div>
          <div class="pct-quick-chips" style="margin-top:6px">
            <span class="muted" style="font-size:11px;margin-right:2px">快捷修改：</span>
            ${[80, 85, 90, 95, 98, 100].map(v =>
              `<button type="button" class="pct-chip ${nqPausePct === v ? 'active' : ''}" data-ndq-pause="${v}">${v}%</button>`
            ).join('')}
          </div>
          <div class="muted" style="font-size:11.5px;margin-top:5px">下月账单重置日自动恢复；高敏保护锁节点不会被自动暂停。</div>
        </div>
        <div class="btn-row" style="margin-top:12px">
          <button id="btnNdSaveQuota" class="btn primary sm">💾 保存月流量配额</button>
          ${nqEnabled ? `<button id="btnNdResetQuota" class="btn sm">↺ 清零本周期流量</button>` : ''}
          ${nq && nq.auto_paused ? `<button id="btnNdResumeProxy" class="btn sm primary">▶ 恢复已暂停代理</button>` : ''}
        </div>
      </div>

      <div class="card">
        <div class="card-head"><div class="card-title">能力开关与高敏保护锁</div></div>
        ${(() => {
          const ms = n.module_support || {};
          const modNames = { mesh: '私有组网', firewall: '防火墙', proxy_deploy: '代理协议', tsubasa: 'Tsubasa', sites: '网站托管', docker: 'Docker' };
          const unsup = Object.entries(modNames).filter(([k]) => ms[k] && ms[k].supported === false);
          if (!unsup.length) return '';
          return `<div class="callout-warn" style="margin-bottom:10px;font-size:12px">
            <strong>当前环境 / 角色模块支持说明：</strong>
            <div style="margin-top:4px;display:flex;flex-direction:column;gap:3px">
              ${unsup.map(([k, label]) => `<div>• <strong>${esc(label)}</strong>：${esc(ms[k].reason || '不支持')}</div>`).join('')}
            </div>
          </div>`;
        })()}
        <div class="check-grid">
          <label class="check-item"><input type="checkbox" id="capMesh" ${caps.mesh ? 'checked' : ''}> 🕸️ EasyTier 私有组网</label>
          <label class="check-item"><input type="checkbox" id="capFW" ${caps.firewall ? 'checked' : ''}> 🛡️ 防火墙接管与联防</label>
          <label class="check-item"><input type="checkbox" id="capDrive" ${caps.drive ? 'checked' : ''}> 📁 多机网盘托管</label>
          <label class="check-item"><input type="checkbox" id="capIPCare" ${caps.ip_care ? 'checked' : ''}> 🌍 IP 养护与送中纠偏</label>
          <label class="check-item"><input type="checkbox" id="capProxy" ${caps.proxy_deploy ? 'checked' : ''}> 🚀 一键代理协议部署</label>
          <label class="check-item"><input type="checkbox" id="capSites" ${caps.sites !== false ? 'checked' : ''}> 🌐 多机网站托管</label>
          <label class="check-item"><input type="checkbox" id="capDocker" ${caps.docker !== false ? 'checked' : ''}> 🐳 Docker 容器管理</label>
          <label class="check-item"><input type="checkbox" id="capSSH" ${caps.ssh ? 'checked' : ''}> 💻 内置 SSH 终端免密托管</label>
        </div>
        <label class="check-item" style="margin-top:10px;border-color:var(--ui-warn)">
          <input type="checkbox" id="capLock" ${n.protected_lock ? 'checked' : ''}> 🔒 高敏保护锁（硬锁定禁止改写组网 / 防火墙 / 代理协议）
        </label>
        <div class="btn-row" style="margin-top:12px;justify-content:space-between">
          <button id="btnNdSaveCaps" class="btn primary sm">保存能力开关</button>
          <button id="btnNdDelete" class="btn danger sm">删除节点并远程卸载</button>
        </div>
      </div>
    `;
    })()}
  `;

  // Navigation links, breadcrumbs, and tabs use real <a data-nav href="/..."> elements.
  if (isStatusTab) {
    const mountEl = container.querySelector('#nodeStatusMount');
    if (mountEl) {
      await mountNodeStatusTab(mountEl, nodeID, d);
    }
  } else {
    stopNodeStatusAutoRefresh();
  }
  container.querySelectorAll('[data-copy-ip]').forEach(el => {
    el.onclick = () => copyText(el.dataset.copyIp);
  });
  const btnDetailCheckOTA = document.getElementById('btnNodeCheckOTA');
  if (btnDetailCheckOTA) {
    btnDetailCheckOTA.onclick = async () => {
      btnDetailCheckOTA.disabled = true; btnDetailCheckOTA.textContent = '⏳ 检测中...';
      try {
        const st = await api('/api/ota/status');
        const info = st && st.nodes && st.nodes[nodeID];
        if (info && info.update_available) {
          toast(`发现新版本（当前 ${info.binary_sha256 || info.agent_version || '?'} → 目标 ${info.target_sha256 || info.target_version}）`, 'warn');
        } else {
          toast(`该节点已是最新版本（v${(info && info.agent_version) || st.master_version || ''}）`, 'ok');
        }
        await renderNodesView(container, ctx);
      } catch (err) {
        btnDetailCheckOTA.disabled = false; btnDetailCheckOTA.textContent = '🔍 检测更新';
        toast(err.message, 'err');
      }
    };
  }
  const btnDetailRunOTA = document.getElementById('btnNodeRunOTA');
  if (btnDetailRunOTA) {
    btnDetailRunOTA.onclick = async () => {
      const orig = btnDetailRunOTA.textContent;
      btnDetailRunOTA.disabled = true; btnDetailRunOTA.textContent = '⏳ 下发中...';
      try {
        const res = await api('/api/ota/update', { method: 'POST', json: { node_id: nodeID } });
        toast(`已向「${n.alias || nodeID}」下发热更新（v${res.target_version || ''}），完成后自动刷新`, 'ok');
        await renderNodesView(container, ctx);
        scheduleFollowUpRefresh('node-detail-ota-' + nodeID, async () => {
          await renderNodesView(container, ctx);
          const st = await api('/api/ota/status').catch(() => null);
          const info = st && st.nodes && st.nodes[nodeID];
          if (info && !info.updating && !info.update_available) {
            toast(`✓ 节点「${n.alias || nodeID}」已更新至最新版本`, 'ok');
            return true;
          }
          return false;
        }, [2500, 5500, 9500, 14500, 20000]);
      } catch (err) {
        btnDetailRunOTA.disabled = false; btnDetailRunOTA.textContent = orig;
        toast(err.message, 'err');
      }
    };
  }

  const openNodeNatModal = () => {
    const protoTr = {
      vless_reality: 'tcp',
      hysteria2: 'udp',
      tuic: 'udp',
      ss2022: 'both',
      vmess_ws: 'tcp',
      trojan: 'tcp',
      socks5: 'both',
    };
    const activeInbounds = inbs
      .filter(x => x && x.enabled && x.listen_port > 0)
      .map(x => ({
        protocol: x.protocol,
        name: x.protocol,
        transport: protoTr[x.protocol] || 'tcp',
        listenPort: x.listen_port,
      }));
    openNatConfigModal({
      nodeID,
      alias: n.alias || nodeID,
      isNAT: !!sm?.is_nat,
      publicIPv4: n.public_ipv4 || '',
      publicIPv6: n.public_ipv6 || '',
      sshPort: Number(n.ssh_port || 0),
      activeInbounds,
      natConfig: d.nat_config || null,
      natPortRange: d.nat_port_range || '',
      onSaved: () => renderNodesView(container, ctx),
    });
  };
  const btnOpenNatOv = document.getElementById('btnNdOpenNatOverview');
  if (btnOpenNatOv) btnOpenNatOv.onclick = openNodeNatModal;
  const btnOpenNatCfg = document.getElementById('btnNdOpenNatConfig');
  if (btnOpenNatCfg) btnOpenNatCfg.onclick = openNodeNatModal;

  const btnSaveMeta = document.getElementById('btnNdSaveMeta');
  if (btnSaveMeta) {
    btnSaveMeta.onclick = async () => {
      try {
        const inputPort = Number(document.getElementById('ndSSHPort').value) || 0;
        const res = await api(`/api/nodes/${encodeURIComponent(nodeID)}/meta`, {
          method: 'PUT',
          json: {
            alias: document.getElementById('ndAlias').value.trim(),
            node_role: document.getElementById('ndRole')?.value || 'server',
            ssh_user: document.getElementById('ndSSHUser').value.trim(),
            ssh_port: inputPort,
            drive_root_dir: document.getElementById('ndDriveRoot').value.trim(),
          },
        });
        if (inputPort === 0 && res && res.ssh_port > 0) {
          toast(`节点信息已保存，SSH 端口已自动识别为 :${res.ssh_port}`, 'ok');
        } else if (inputPort === 0) {
          toast('节点信息已保存，将在下次心跳自动探测 SSH 端口', 'ok');
        } else {
          toast('节点信息已保存并热推送', 'ok');
        }
        renderNodesView(container, ctx);
      } catch (err) {
        toast(err.message, 'err');
      }
    };
  }

  const btnReissue = document.getElementById('btnNdReissue');
  if (btnReissue) {
    btnReissue.onclick = async () => {
      const res = await api('/api/nodes/reissue-install', { method: 'POST', json: { node_id: nodeID } });
      showInstallScriptModal(res);
    };
  }

  const ndQuotaLimit = document.getElementById('ndQuotaLimitGB');
  const ndQuotaHint = document.getElementById('ndQuotaGBHint');
  const ndQuotaEnabled = document.getElementById('ndQuotaEnabled');
  const ndQuotaAutoPause = document.getElementById('ndQuotaAutoPause');
  const ndQuotaPausePct = document.getElementById('ndQuotaPausePct');
  if (ndQuotaLimit && ndQuotaHint) {
    const syncNdGB = () => {
      const v = Number(ndQuotaLimit.value || 0);
      ndQuotaHint.textContent = v >= 1024 ? `≈ ${(v / 1024).toFixed(2)} TB` : `${v} GB`;
    };
    ndQuotaLimit.oninput = () => {
      syncNdGB();
      if (ndQuotaEnabled && Number(ndQuotaLimit.value) > 0) ndQuotaEnabled.checked = true;
    };
    container.querySelectorAll('[data-ndq-gb]').forEach(b => {
      b.onclick = () => {
        ndQuotaLimit.value = b.dataset.ndqGb;
        if (ndQuotaEnabled) ndQuotaEnabled.checked = true;
        syncNdGB();
      };
    });
  }
  if (ndQuotaPausePct && ndQuotaAutoPause) {
    const syncNdPause = () => {
      const val = Number(ndQuotaPausePct.value);
      container.querySelectorAll('[data-ndq-pause]').forEach(b => b.classList.toggle('active', Number(b.dataset.ndqPause) === val));
    };
    ndQuotaPausePct.oninput = () => {
      ndQuotaAutoPause.checked = true;
      if (ndQuotaEnabled) ndQuotaEnabled.checked = true;
      syncNdPause();
    };
    container.querySelectorAll('[data-ndq-pause]').forEach(b => {
      b.onclick = () => {
        ndQuotaPausePct.value = b.dataset.ndqPause;
        ndQuotaAutoPause.checked = true;
        if (ndQuotaEnabled) ndQuotaEnabled.checked = true;
        syncNdPause();
      };
    });
  }
  const btnSaveQuota = document.getElementById('btnNdSaveQuota');
  if (btnSaveQuota) {
    btnSaveQuota.onclick = async () => {
      try {
        await api(`/api/nodes/${encodeURIComponent(nodeID)}/quota`, {
          method: 'PUT',
          json: {
            enabled: !!document.getElementById('ndQuotaEnabled')?.checked,
            limit_gb: Number(document.getElementById('ndQuotaLimitGB')?.value) || 1000,
            direction: document.getElementById('ndQuotaDir')?.value || 'both',
            reset_day: Number(document.getElementById('ndQuotaResetDay')?.value) || 1,
            warn_pct: Number(document.getElementById('ndQuotaWarnPct')?.value) || 80,
            crit_pct: Number(document.getElementById('ndQuotaCritPct')?.value) || 95,
            auto_pause_proxy: !!document.getElementById('ndQuotaAutoPause')?.checked,
            auto_pause_pct: Math.max(1, Math.min(200, Number(document.getElementById('ndQuotaPausePct')?.value) || 100)),
          },
        });
        toast('月流量配额已保存并同步', 'ok');
        await renderNodesView(container, ctx);
      } catch (err) {
        toast(err.message || '保存失败', 'err');
      }
    };
  }
  const btnResetQuota = document.getElementById('btnNdResetQuota');
  if (btnResetQuota) {
    btnResetQuota.onclick = async () => {
      if (!confirm(`确定清零节点「${n.alias || nodeID}」当前计费周期的累计流量？`)) return;
      await api(`/api/nodes/${encodeURIComponent(nodeID)}/quota/reset`, { method: 'POST' });
      toast('本周期流量统计已重置', 'ok');
      await renderNodesView(container, ctx);
    };
  }
  const btnResumeProxy = document.getElementById('btnNdResumeProxy');
  if (btnResumeProxy) {
    btnResumeProxy.onclick = async () => {
      await api(`/api/nodes/${encodeURIComponent(nodeID)}/quota/resume-proxy`, { method: 'POST' });
      toast('已恢复该节点被自动暂停的代理协议', 'ok');
      await renderNodesView(container, ctx);
    };
  }

  const btnSaveCaps = document.getElementById('btnNdSaveCaps');
  if (btnSaveCaps) {
    btnSaveCaps.onclick = async () => {
      await api(`/api/nodes/${encodeURIComponent(nodeID)}/capabilities`, {
        method: 'PUT',
        json: {
          protected_lock: document.getElementById('capLock').checked,
          ssh_port: n.ssh_port || 0,
          ssh_user: n.ssh_user || '',
          capabilities: {
            mesh: document.getElementById('capMesh').checked,
            firewall: document.getElementById('capFW').checked,
            drive: document.getElementById('capDrive').checked,
            ip_care: document.getElementById('capIPCare').checked,
            proxy_deploy: document.getElementById('capProxy').checked,
            sites: document.getElementById('capSites').checked,
            docker: document.getElementById('capDocker').checked,
            ssh: document.getElementById('capSSH').checked,
          },
        },
      });
      toast('能力开关已更新', 'ok');
      renderNodesView(container, ctx);
    };
  }

  const btnDel = document.getElementById('btnNdDelete');
  if (btnDel) {
    btnDel.onclick = async () => {
      await confirmAndDeleteNode(nodeID, async () => {
        selectedNodeDetailID = '';
        await renderNodesView(container, ctx);
      });
    };
  }
}

function buildRegionOptionsHTML(data) {
  if (!data || !Array.isArray(data.continents)) {
    return '<option value="US-CA-Los_Angeles">美国 · 洛杉矶</option><option value="JP-Tokyo">日本 · 东京</option><option value="TW-Taipei">台湾 · 台北</option><option value="HK-Hong_Kong">中国香港</option>';
  }
  const groups = [];
  for (const cont of data.continents) {
    for (const c of (cont.countries || [])) {
      const opts = [];
      for (const st of (c.states || [])) {
        for (const city of (st.cities || [])) {
          opts.push(`<option value="${esc(city.id)}">${esc(city.label || city.name || city.id)}</option>`);
        }
      }
      if (opts.length) {
        groups.push(`<optgroup label="${esc(cont.name)} · ${esc(c.name)}">${opts.join('')}</optgroup>`);
      }
    }
  }
  return groups.join('') || '<option value="US-CA-Los_Angeles">美国 · 洛杉矶</option>';
}

async function openProvisionModal(container, ctx) {
  let regionOptionsHTML = '';
  try {
    const data = await api('/api/regions');
    regionOptionsHTML = buildRegionOptionsHTML(data);
  } catch {
    regionOptionsHTML = buildRegionOptionsHTML(null);
  }

  const card = showModal(`
    <div style="display:flex;justify-content:space-between;align-items:center">
      <h3>添加机器（带功能开关生成命令）</h3>
      <button class="btn sm" id="mClose">✕</button>
    </div>
    <div class="form-grid">
      <div class="form-row"><label>机器备注名称</label><input id="pAlias" class="input" placeholder="例如：日本ARM跳板 / 我的手机Termux"></div>
      <div class="form-row"><label>节点 ID（留空自动生成）</label><input id="pNodeID" class="input mono" placeholder="如 jp-arm-01"></div>
    </div>
    <div class="form-row">
      <label>节点角色（自动适配 VPS / Termux / WSL2 / macOS）</label>
      <select id="pNodeRole" class="input">
        <option value="auto" selected>🤖 自动识别（推荐：VPS 归类服务器，Termux / macOS / WSL2 自动设为个人终端）</option>
        <option value="server">🖥️ 生产服务器 (server) — 24h 在线告警 + 防火墙/代理/网站全功能</option>
        <option value="device">💻 个人终端 (device) — 手机/笔记本/WSL（免离线告警，聚焦 SSH/网盘/探针）</option>
      </select>
    </div>
    <div class="form-row" id="pRegionRow"><label>目标地区（<span id="pRegionHint">仅开启 IP 养护时生效，上线后可在 IP 养护配多出口</span>）</label>
      <select id="pRegion">${regionOptionsHTML}</select>
    </div>

    <div class="quota-autopause-box" style="margin-top:4px">
      <label style="display:inline-flex;align-items:center;gap:7px;cursor:pointer;font-size:12.5px;font-weight:600">
        <input type="checkbox" id="pQuotaEnabled"> 📶 同时设置月流量配额（总流量 / 双向单向 / 超限自动停代理）
      </label>
      <div id="pQuotaFields" class="hidden" style="margin-top:8px">
        <div class="form-grid">
          <div class="form-row">
            <label>月总流量 (GB)</label>
            <input id="pQuotaLimitGB" class="input mono" type="number" step="any" min="1" value="1000" placeholder="例如 1000">
          </div>
          <div class="form-row">
            <label>计费方向（双向 / 单向）</label>
            <select id="pQuotaDir" class="input">
              <option value="both" selected>双向累计 (上行 + 下行)</option>
              <option value="tx">仅计出站单向 (↑ TX)</option>
              <option value="rx">仅计入站单向 (↓ RX)</option>
              <option value="max">取单向最大值 (MAX)</option>
            </select>
          </div>
          <div class="form-row">
            <label>每月账单重置日 (1–28)</label>
            <input id="pQuotaResetDay" class="input mono" type="number" min="1" max="28" value="1">
          </div>
          <div class="form-row">
            <label>预警 / 紧急阈值 (%)</label>
            <div style="display:flex;gap:6px">
              <span class="inline-pct-editor" style="flex:1"><span class="inline-pct-prefix">预警</span><input id="pQuotaWarn" class="inline-pct-input mono" type="number" min="1" max="100" value="80"><span class="inline-pct-unit">%</span></span>
              <span class="inline-pct-editor is-warn" style="flex:1"><span class="inline-pct-prefix">紧急</span><input id="pQuotaCrit" class="inline-pct-input mono" type="number" min="1" max="100" value="95"><span class="inline-pct-unit">%</span></span>
            </div>
          </div>
        </div>
        <div class="quota-autopause-row" style="margin-top:8px">
          <label style="display:inline-flex;align-items:center;gap:6px;cursor:pointer">
            <input type="checkbox" id="pQuotaAutoPause">
            <span>达到</span>
          </label>
          <span class="inline-pct-editor is-highlight" title="点击修改自动暂停代理的流量百分比">
            <input id="pQuotaPausePct" class="inline-pct-input mono" type="number" min="1" max="200" step="1" value="95">
            <span class="inline-pct-unit">%</span>
          </span>
          <span>时自动暂停代理协议（重置日自动恢复）</span>
        </div>
      </div>
    </div>

    <details style="background:var(--ui-surface-2);border:1px solid var(--ui-border);border-radius:var(--ui-radius-sm);padding:8px 10px">
      <summary style="cursor:pointer;font-size:12px;color:var(--ui-text-2)">⚙️ 高级选项（SSH 端口/用户默认上线自动探测，无需手填）</summary>
      <div class="form-grid" style="margin-top:8px">
        <div class="form-row"><label>SSH 用户名（留空自动识别）</label><input id="pSSHUser" class="input mono" value="" placeholder="上线自动识别"></div>
        <div class="form-row"><label>SSH 端口（留空自动探测）</label><input id="pSSHPort" class="input mono" type="number" value="" placeholder="上线自动探测"></div>
      </div>
      <div class="form-row" style="margin-top:8px"><label>网盘根目录</label><input id="pDriveRoot" class="input mono" value="/srv/omnipulse-drive"></div>
    </details>

    <div class="form-row">
      <label>安装后自动启用的能力开关（未勾选的模块会折叠收起，后续可随时一键开启）</label>
      <div class="check-grid">
        <label class="check-item"><input type="checkbox" id="cMesh"> 🕸️ 多机私有组网 EasyTier（可选 · 仅机器间内网直连需要）</label>
        <label class="check-item"><input type="checkbox" id="cFW"> 🛡️ 接管防火墙 + 全局联防（上线自动扫描放行已有公网端口）</label>
        <label class="check-item"><input type="checkbox" id="cProxy" checked> 🚀 一键代理协议部署</label>
        <label class="check-item"><input type="checkbox" id="cSites" checked> 🌐 多机网站托管</label>
        <label class="check-item"><input type="checkbox" id="cDocker" checked> 🐳 Docker 容器管理</label>
        <label class="check-item"><input type="checkbox" id="cDrive" checked> 📁 自动扫描创建多机网盘</label>
        <label class="check-item"><input type="checkbox" id="cIPCare" checked> 🌍 开启 IP 质量与送中养护</label>
        <label class="check-item"><input type="checkbox" id="cSSH" checked> 💻 注入 SSH 公钥（自动同步至 SSH 终端）</label>
      </div>
    </div>
    <label class="check-item" style="border-color:var(--ui-warn)">
      <input type="checkbox" id="cLock"> ⚠️ 设为【高敏保护机】（仅做监控，硬锁定禁止改写组网/防火墙/梯子）
    </label>

    <div class="btn-row" style="justify-content:flex-end">
      <button class="btn" id="mCancel">取消</button>
      <button class="btn primary" id="mSubmit">生成一键安装命令</button>
    </div>
  `);

  card.querySelector('#mClose').onclick = closeModal;
  card.querySelector('#mCancel').onclick = closeModal;
  const roleSel = card.querySelector('#pNodeRole');
  if (roleSel) {
    roleSel.onchange = () => {
      if (roleSel.value === 'device') {
        ['#cFW', '#cMesh', '#cProxy', '#cSites', '#cDocker'].forEach(sel => {
          const el = card.querySelector(sel);
          if (el) el.checked = false;
        });
      }
    };
  }
  card.querySelector('#cLock').onchange = (e) => {
    const dis = e.target.checked;
    ['#cMesh', '#cFW', '#cProxy'].forEach(sel => {
      const el = card.querySelector(sel);
      if (!el) return;
      if (dis) el.checked = false;
      el.disabled = dis;
    });
  };
  const syncIPCareRegionRow = () => {
    const on = !!card.querySelector('#cIPCare').checked;
    const row = card.querySelector('#pRegionRow');
    const sel = card.querySelector('#pRegion');
    const hint = card.querySelector('#pRegionHint');
    if (sel) sel.disabled = !on;
    if (row) row.style.opacity = on ? '1' : '0.5';
    if (hint) hint.textContent = on
      ? '仅开启 IP 养护时生效，上线后可在 IP 养护配多出口'
      : '已取消勾选 IP 养护，部署后不会创建默认养护任务，也不会出现在 IP 养护列表';
  };
  card.querySelector('#cIPCare').onchange = syncIPCareRegionRow;
  syncIPCareRegionRow();

  const pQuotaChk = card.querySelector('#pQuotaEnabled');
  const pQuotaFields = card.querySelector('#pQuotaFields');
  if (pQuotaChk && pQuotaFields) {
    pQuotaChk.onchange = () => pQuotaFields.classList.toggle('hidden', !pQuotaChk.checked);
  }
  const pQuotaPausePct = card.querySelector('#pQuotaPausePct');
  const pQuotaAutoPause = card.querySelector('#pQuotaAutoPause');
  if (pQuotaPausePct && pQuotaAutoPause) {
    pQuotaPausePct.oninput = () => { pQuotaAutoPause.checked = true; };
  }

  card.querySelector('#mSubmit').onclick = async () => {
    const ipCareOn = card.querySelector('#cIPCare').checked;
    const roleVal = card.querySelector('#pNodeRole')?.value || 'auto';
    const quotaOn = !!card.querySelector('#pQuotaEnabled')?.checked;
    const res = await api('/api/nodes/provision', {
      method: 'POST',
      json: {
        node_id: card.querySelector('#pNodeID').value.trim(),
        node_type: 'agent',
        node_role: roleVal,
        alias: card.querySelector('#pAlias').value.trim(),
        region_id: ipCareOn ? card.querySelector('#pRegion').value : '',
        drive_root_dir: card.querySelector('#pDriveRoot').value.trim(),
        ssh_user: card.querySelector('#pSSHUser').value.trim(),
        ssh_port: Number(card.querySelector('#pSSHPort').value) || 0,
        protected_lock: card.querySelector('#cLock').checked,
        strict_whitelist: false,
        traffic_quota: quotaOn ? {
          enabled: true,
          limit_gb: Number(card.querySelector('#pQuotaLimitGB')?.value) || 1000,
          direction: card.querySelector('#pQuotaDir')?.value || 'both',
          reset_day: Number(card.querySelector('#pQuotaResetDay')?.value) || 1,
          warn_pct: Number(card.querySelector('#pQuotaWarn')?.value) || 80,
          crit_pct: Number(card.querySelector('#pQuotaCrit')?.value) || 95,
          auto_pause_proxy: !!card.querySelector('#pQuotaAutoPause')?.checked,
          auto_pause_pct: Math.max(1, Math.min(200, Number(card.querySelector('#pQuotaPausePct')?.value) || 95)),
        } : undefined,
        capabilities: {
          mesh: card.querySelector('#cMesh').checked,
          firewall: card.querySelector('#cFW').checked,
          drive: card.querySelector('#cDrive').checked,
          ip_care: ipCareOn,
          proxy_deploy: card.querySelector('#cProxy').checked,
          sites: card.querySelector('#cSites').checked,
          docker: card.querySelector('#cDocker').checked,
          ssh: card.querySelector('#cSSH').checked,
        },
      },
    });
    closeModal();
    showInstallScriptModal(res);
    renderNodesView(container, ctx);
  };
}

function showInstallScriptModal(res) {
  const card = showModal(`
    <h3>一键部署命令已生成</h3>
    <div class="muted" style="font-size:12px">
      节点 ID：<span class="mono">${esc(res.node_id)}</span>
      ${res.mesh_ip ? ` · 已分配私网 IP：<span class="mono">${esc(res.mesh_ip)}</span>` : ''}
      ${res.privilege_tier ? ` · 权限分级：<span class="mono">${esc(res.privilege_tier)}</span>` : ''}
    </div>
    <div class="code-box">${esc(res.install_command)}</div>
    <div class="muted" style="font-size:11.5px;margin-top:6px">
      💡 该命令原生兼容 <strong>Linux (VPS / WSL2)</strong>、<strong>macOS (launchd)</strong> 与 <strong>Android Termux（免 root，自动装 openssh + 启动 8022 隧道）</strong>，运行后自动匹配平台与架构。
    </div>
    <div class="btn-row" style="justify-content:flex-end">
      <button class="btn primary" id="mCopy">复制命令</button>
      <button class="btn" id="mDone">关闭</button>
    </div>
  `);
  card.querySelector('#mCopy').onclick = () => copyText(res.install_command);
  card.querySelector('#mDone').onclick = closeModal;
}
