import { api, closeModal, copyText, esc, navigateTo, scheduleFollowUpRefresh, showModal, syncHashRoute, toast } from '../api.js';
import { bindModuleNodesDrawer, partitionNodesForModule, renderModuleNodesDrawer, renderPlatformRoleBadges } from '../capabilities.js';
import { openRuntimeKernelModal } from '../kernel_modal.js';

let selectedMeshNodeID = '';

export function openMeshNodeDetail(nodeID) {
  selectedMeshNodeID = nodeID || '';
}

function ipModeLabel(mode) {
  if (mode === 'dhcp') return '动态 DHCP (-d)';
  if (mode === 'manual') return '固定 IP (手改)';
  return '固定 IP';
}

export async function renderMeshView(container) {
  const data = await api('/api/mesh/overview');
  const nodes = Array.isArray(data.nodes) ? data.nodes : [];

  if (selectedMeshNodeID) {
    const node = nodes.find(n => n.node_id === selectedMeshNodeID);
    if (node) {
      syncHashRoute(`mesh/${encodeURIComponent(node.node_id)}`);
      renderMeshNodeDetail(container, data, node);
      return;
    }
    selectedMeshNodeID = '';
  }

  syncHashRoute('mesh');
  renderMeshOverview(container, data, nodes);
}

function openCIDRMigrationWizard(container, formPayload, previewRes) {
  const plan = previewRes.plan || {};
  const aliases = previewRes.aliases || {};
  const migrated = Array.isArray(plan.migrated) ? plan.migrated : [];
  const manualOut = Array.isArray(plan.out_of_subnet_manual) ? plan.out_of_subnet_manual : [];

  const renderPlanTable = (rows, emptyMsg) => {
    if (!rows.length) return `<div class="muted" style="font-size:12px">${emptyMsg}</div>`;
    return `
      <div style="overflow-x:auto;max-height:200px;overflow-y:auto">
        <table>
          <thead><tr><th>机器</th><th>模式</th><th>原私网 IP</th><th>新私网 IP</th></tr></thead>
          <tbody>
            ${rows.map(r => `
              <tr>
                <td><strong>${esc(aliases[r.node_id] || r.node_id)}</strong></td>
                <td><span class="badge">${esc(ipModeLabel(r.ip_mode))}</span></td>
                <td class="mono muted">${esc(r.old_ip || '-')}</td>
                <td class="mono" style="color:var(--ui-accent);font-weight:600">${esc(r.new_ip || '保留原值（越界）')}</td>
              </tr>
            `).join('')}
          </tbody>
        </table>
      </div>
    `;
  };

  const card = showModal(`
    <h3>🌐 变更私有组网网段迁移向导</h3>
    <div class="callout-warn">
      网段将从 <strong class="mono">${esc(plan.old_subnet || '-')}</strong> 变更为 <strong class="mono">${esc(plan.new_subnet || formPayload.subnet)}</strong>。<br>
      变更将在 SQLite 单事务内原子重分配私网 IP，并同步刷新所有在线节点的 EasyTier 配置、防火墙自动互信白名单与 SSH 终端主机地址。
    </div>
    <div style="display:flex;flex-direction:column;gap:8px">
      <label class="check-item"><input type="checkbox" id="migIPAM" checked> 批量迁移所有「中枢 IPAM 自动」节点至新网段（${migrated.length} 台）</label>
      <label class="check-item"><input type="checkbox" id="migManual"> 同时将超出新网段的「手动指定 IP」节点一并迁入新网段（${manualOut.length} 台）</label>
    </div>
    <div>
      <div style="font-size:12px;font-weight:600;margin-bottom:4px">预计变更明细（不受影响节点：${plan.unchanged_count || 0} 台）</div>
      <div id="migPreviewBody">${renderPlanTable(migrated, '当前没有需要重分配的 IPAM 节点')}</div>
      ${manualOut.length ? `
        <div id="migManualWarn" style="margin-top:8px" class="callout-danger">
          ⚠️ 有 ${manualOut.length} 台「手动指定 IP」节点不在新网段内：${manualOut.map(r => `<span class="mono">${esc(aliases[r.node_id] || r.node_id)}(${esc(r.old_ip)})</span>`).join('、')}。勾选上方选项可一并自动迁移。
        </div>
      ` : ''}
    </div>
    <div class="btn-row" style="justify-content:flex-end">
      <button class="btn" id="migCancel">取消</button>
      <button class="btn primary" id="migApply">确认事务迁移并推送全网</button>
    </div>
  `);

  const refreshPreview = async () => {
    try {
      const p2 = await api('/api/mesh/config/preview', {
        method: 'POST',
        json: {
          subnet: formPayload.subnet,
          migrate_ipam: card.querySelector('#migIPAM').checked,
          migrate_manual: card.querySelector('#migManual').checked,
        },
      });
      const pl = p2.plan || {};
      card.querySelector('#migPreviewBody').innerHTML = renderPlanTable(pl.migrated || [], '无节点需要重新分配 IP');
      const warnEl = card.querySelector('#migManualWarn');
      if (warnEl) warnEl.style.display = (pl.out_of_subnet_manual || []).length ? '' : 'none';
    } catch (err) {
      toast(err.message, 'err');
    }
  };

  card.querySelector('#migIPAM').onchange = refreshPreview;
  card.querySelector('#migManual').onchange = refreshPreview;
  card.querySelector('#migCancel').onclick = closeModal;
  card.querySelector('#migApply').onclick = async () => {
    try {
      await api('/api/mesh/config', {
        method: 'PUT',
        json: {
          ...formPayload,
          migrate_ipam: card.querySelector('#migIPAM').checked,
          migrate_manual: card.querySelector('#migManual').checked,
        },
      });
      closeModal();
      toast('新网段迁移已完成并热推送全网节点', 'ok');
      renderMeshView(container);
    } catch (err) {
      toast(err.message, 'err');
    }
  };
}

function summarizeMeshConn(n, allNodes) {
  const peers = (Array.isArray(n.peers) ? n.peers : []).filter(p => p && p.hostname !== n.node_id && String(p.conn_type || '').toLowerCase() !== 'local');
  const relays = (Array.isArray(allNodes) ? allNodes : []).filter(x => x.enabled && x.role === 'relay' && !x.stealth_relay && !(x.module_support?.mesh?.supported === false));
  let bestPeer = null;
  for (const p of peers) {
    if (!bestPeer || ((p.latency_ms || 99999) < (bestPeer.latency_ms || 99999))) bestPeer = p;
  }
  if (!n.enabled) {
    return { state: 'off', badgeCls: '', label: '○ 未入网', sub: '未开启组网', peers, bestPeer, relays };
  }
  if (n.status === 'offline' || (n.node_status && n.node_status !== 'online' && !n.peer_observed)) {
    return { state: 'offline', badgeCls: 'danger', label: '○ 节点离线', sub: '探针与组网均已离线', peers: [], bestPeer: null, relays };
  }
  if (n.peer_observed && peers.length > 0) {
    const latTxt = bestPeer ? `${bestPeer.conn_type || 'p2p'} · ${(bestPeer.latency_ms || 0).toFixed(1)} ms` : '在线';
    return { state: 'connected', badgeCls: 'warn', label: `● 组网仍连 (${peers.length} 台)`, sub: `探针离线 · ${latTxt}`, peers, bestPeer, relays };
  }
  if (n.status === 'degraded' || n.last_err) {
    return { state: 'err', badgeCls: 'danger', label: '✕ 运行异常', sub: n.last_err || '启动失败', peers, bestPeer, relays };
  }
  if (n.status !== 'running') {
    return { state: 'starting', badgeCls: 'warn', label: `⏳ ${n.status || '启动中'}`, sub: '等待 EasyTier 就绪', peers, bestPeer, relays };
  }
  if (peers.length > 0) {
    const latTxt = bestPeer ? `${bestPeer.conn_type || 'p2p'} · ${(bestPeer.latency_ms || 0).toFixed(1)} ms` : '在线';
    return { state: 'connected', badgeCls: 'ok', label: `● 已连通 (${peers.length} 台)`, sub: latTxt, peers, bestPeer, relays };
  }
  const reason = relays.length === 0
    ? '未指定中继网关'
    : (relays.length === 1 && relays[0].node_id === n.node_id ? '本机为中继·等待其他机连入' : '未连上对端·检查中继/端口');
  return { state: 'isolated', badgeCls: 'warn', label: '⚠️ 仅本机运行', sub: reason, peers, bestPeer, relays };
}

function renderMeshOverview(container, data, allNodes) {
  const meshPart = partitionNodesForModule(allNodes, 'mesh');
  const nodes = meshPart.active;
  const defMode = data.default_ip_mode || 'ipam';
  const curSubnet = data.subnet || '10.66.0.0/16';
  const curNetName = data.network_name || 'omnipulse-net';
  const relays = nodes.filter(x => x.enabled && x.role === 'relay' && !x.stealth_relay);
  const wssRelayReady = !!data.wss_relay_ready;
  const wssRelayNodes = Array.isArray(data.wss_relay_nodes) ? data.wss_relay_nodes : [];
  const wssCustomURL = data.wss_custom_url || '';
  const enableUDPFEC = !!data.enable_udp_fec;
  const wssAutoHint = data.wss_relay_url ? String(data.wss_relay_url).replace(/(\/ws\/mesh\/[a-f0-9]{6})[a-f0-9]+/i, '$1…') : 'wss://<当前域名>/ws/mesh/<随机路径>';

  container.innerHTML = `
    <div class="page-head">
      <div>
        <div class="page-title">多机私有组网 (EasyTier · 可选)</div>
        <div class="page-desc">监控、防火墙、网盘、WebDAV、网页 SSH 均已统一走 Agent 加密专线；此处仅用于多台机器之间点对点内网直连（跨机互拷、数据库内网互访、本地电脑直连内网），单机可保持关闭</div>
      </div>
      <div class="btn-row">
        <button class="btn sm" id="btnOpenEasyTierMgr" title="检查 EasyTier/EasyTier 最新稳定版、SHA256SUMS 校验缓存并滚动热更新全部节点">⚡ EasyTier 内核</button>
      </div>
    </div>

    <div class="card">
      <div class="card-head">
        <div class="card-title">全局组网与局域网段配置</div>
        <div class="btn-row">
          <span class="badge ${wssRelayReady ? 'ok' : 'warn'}" title="${wssRelayReady ? `在线中继：${esc(wssRelayNodes.join('、'))}` : '需至少启用 1 台海外中继网关'}">${wssRelayReady ? '🛡️ WSS 443 伪装中继已就绪' : '🛡️ WSS 伪装中继待启用中继网关'}</span>
          <span class="badge ok">默认路由隔离 (--enable-exit-node=false)</span>
        </div>
      </div>
      <div class="form-grid">
        <div class="form-row"><label>网络名称 (Network Name)</label><input id="meshNetName" class="input mono" value="${esc(data.network_name || '')}"></div>
        <div class="form-row"><label>共享密钥 (Network Secret)</label>
          <div style="display:flex;gap:6px">
            <input id="meshSecret" class="input mono" value="${esc(data.network_secret || '')}">
            <button id="btnCopyMeshSec" class="btn sm">复制</button>
          </div>
        </div>
        <div class="form-row"><label>局域网段 CIDR（变更将弹出事务迁移向导，如 10.126.126.0/24）</label><input id="meshSubnet" class="input mono" value="${esc(curSubnet)}" placeholder="10.66.0.0/16"></div>
        <div class="form-row"><label>新节点默认局域网 IP 分配方式</label>
          <select id="meshDefIPMode">
            <option value="ipam" ${defMode === 'ipam' ? 'selected' : ''}>固定 IP（中枢自动分配，永久不变）</option>
            <option value="dhcp" ${defMode === 'dhcp' ? 'selected' : ''}>动态 IP（EasyTier 原生 DHCP -d）</option>
          </select>
        </div>
        <div class="form-row" style="grid-column:1 / -1">
          <label>国内普通节点 WSS 443 伪装接入入口（可选；中继网关已自动就绪无需配置，留空即自动复用中枢 443 通道）</label>
          <input id="meshWssCustomUrl" class="input mono" value="${esc(wssCustomURL)}" placeholder="留空自动使用：${esc(wssAutoHint)}（高级用户也可填自建 Caddy 反代的 wss:// 地址）">
        </div>
        <div class="form-row" style="grid-column:1 / -1">
          <label class="check-item" style="font-weight:600">
            <input type="checkbox" id="meshEnableUDPFEC" ${enableUDPFEC ? 'checked' : ''}>
            <span>⚡ 开启 UDP FEC 前向纠错抗丢包（<code>--enable-udp-fec</code> · 需全网节点升级至 EasyTier v2.7.1+）</span>
          </label>
          <div class="muted" style="font-size:11.5px;margin-top:3px">适合跨国/晚高峰高丢包 UDP 链路，通过补充冗余纠错包减少重传抖动（会略微增加带宽开销，默认关闭）。</div>
        </div>
      </div>
      <div class="btn-row" style="margin-top:10px">
        <button id="btnSaveMeshCfg" class="btn primary sm">保存并热推送全网节点</button>
      </div>
    </div>

    <div class="card" style="padding:0;overflow:hidden">
      <div style="padding:14px 16px;border-bottom:1px solid var(--ui-border);display:flex;justify-content:space-between;align-items:center">
        <div>
          <div class="card-title">组网机器列表（点击机器修改固定 IP / 角色 / 端口）</div>
          <div class="muted" style="font-size:11.5px">支持每台机器单独选择「固定 IP（自动分配并可直接手改）」或「动态 DHCP (-d)」；非 root 节点无法创建 TUN 网卡</div>
        </div>
        <div class="btn-row" style="flex-wrap:wrap">
          <span class="badge ${relays.length > 0 ? 'ok' : 'warn'}">${relays.length > 0 ? `中继网关：${relays.map(r => esc(r.alias || r.node_id)).join('、')}` : '⚠️ 尚未指定中继网关'}</span>
          <span class="badge">${nodes.filter(n => n.enabled).length} / ${nodes.length} 已入网</span>
        </div>
      </div>
      <div style="overflow-x:auto">
        <table>
          <thead>
            <tr>
              <th>机器</th>
              <th>局域网 IP / 模式</th>
              <th>节点角色</th>
              <th>入网开关</th>
              <th>组网连通状态</th>
              <th>实时网络信息</th>
              <th>详情</th>
            </tr>
          </thead>
          <tbody>
            ${nodes.length === 0 ? `<tr><td colspan="7" class="muted">暂无可用服务器节点</td></tr>` : nodes.map(n => {
              const sm = n.sys_metrics || null;
              const nonRoot = sm && sm.is_root === false;
              const cs = summarizeMeshConn(n, nodes);
              const sp = n.self_peer || null;
              return `
              <tr class="mesh-node-row" data-open-node="${esc(n.node_id)}" style="cursor:pointer${n.node_status && n.node_status !== 'online' && !n.peer_observed ? ';opacity:0.78' : ''}">
                <td>
                  <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap">
                    <span class="status-dot ${n.node_status === 'online' ? 'online' : (n.node_status === 'pending' ? 'warn' : 'danger')}" title="${n.node_status === 'online' ? '节点在线' : '节点离线'}"></span>
                    <a class="row-link" data-nav href="/mesh/${encodeURIComponent(n.node_id)}">${n.protected_lock ? '🔒 ' : ''}${esc(n.alias || n.node_id)}</a>
                    ${renderPlatformRoleBadges(n)}
                  </div>
                  <div class="muted mono" style="font-size:11px">
                    ${(() => {
                      const v4 = n.public_ipv4 || '';
                      const v6 = n.public_ipv6 || '';
                      const port = n.listen_port || 11010;
                      const entryHost = n.entry_host || '';
                      const entryPort = n.entry_port || port;
                      const entryEP = n.entry_endpoint || '';
                      const entryIsAlsoEgress = !!entryHost && entryPort === port &&
                        (entryHost.toLowerCase() === v4.toLowerCase() || entryHost.toLowerCase() === v6.toLowerCase());
                      if (n.entry_diff_egress && entryEP) {
                        const eg = [v4, v6].filter(x => x && x.toLowerCase() !== entryHost.toLowerCase()).join(' / ') || v4 || v6 || '-';
                        return `<div>${entryIsAlsoEgress ? '' : '入口: '}${esc(entryEP)}</div><div style="font-size:10.5px;opacity:0.78;margin-top:1px">出口: ${esc(eg)}</div>`;
                      }
                      if (n.role === 'relay' && n.entry_reachable === false && (v4 || v6)) {
                        return `<div>${esc(entryEP || `${v4 || v6}:${port}`)}</div><div style="font-size:10.5px;color:var(--ui-warn);margin-top:1px">出口: ${esc(v4 || v6)} · 入口不可达</div>`;
                      }
                      return esc(entryEP || ((v4 || v6) ? `${v4 || v6}:${port}` : n.node_id));
                    })()}
                    ${nonRoot ? ' · <span style="color:var(--ui-warn)">非 root（需 TUN 权限）</span>' : ''}
                  </div>
                </td>
                <td>
                  <div class="mono" style="color:var(--ui-accent);font-weight:600">${n.ip_mode === 'dhcp' ? esc(sp?.mesh_ip || 'DHCP 动态') : esc(n.mesh_ip || '未分配')}</div>
                  <span class="badge" style="margin-top:3px">${ipModeLabel(n.ip_mode)}</span>
                </td>
                <td>
                  <span class="badge ${n.role === 'relay' ? 'accent' : ''}">${n.role === 'relay' ? '中继网关' : '普通节点'}</span>
                  ${n.stealth_relay ? '<div style="margin-top:3px"><span class="badge ok" title="仅走 HTTPS 443 WebSocket 伪装中继，禁用 P2P/UDP 打洞与本地监听">🛡️ WSS 443 伪装</span></div>' : ''}
                </td>
                <td class="mesh-stop-prop">
                  <label class="switch">
                    <input type="checkbox" class="mesh-toggle" data-id="${esc(n.node_id)}" ${n.enabled ? 'checked' : ''} ${n.protected_lock ? 'disabled' : ''}>
                    <span class="slider"></span>
                  </label>
                </td>
                <td>
                  <span class="badge ${cs.badgeCls}">${esc(cs.label)}</span>
                  <div class="muted" style="font-size:11px;margin-top:2px;max-width:220px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${esc(cs.sub)}">${esc(cs.sub)}</div>
                </td>
                <td style="font-size:11.5px">
                  <div class="mono">${n.stealth_relay ? 'WSS 443 · 无监听/禁P2P' : `${esc(curNetName)} · :${n.listen_port || 11010}`}</div>
                  <div class="muted mono" style="font-size:11px;margin-top:2px">
                    ${sp?.nat_type ? `NAT: ${esc(sp.nat_type)}` : (n.enabled ? '🔒 私有隔离' : '-')}
                    ${sp?.version ? ` · v${esc(sp.version.split('-')[0])}` : ''}
                  </div>
                </td>
                <td><a data-nav href="/mesh/${encodeURIComponent(n.node_id)}" style="color:var(--ui-accent);font-weight:600;font-size:12.5px;text-decoration:none">配置 ›</a></td>
              </tr>
            `;
            }).join('')}
          </tbody>
        </table>
      </div>
    </div>
    ${renderModuleNodesDrawer(meshPart, 'mesh', '私有组网')}
  `;
  bindModuleNodesDrawer(container, 'mesh', () => renderMeshView(container));

  document.getElementById('btnOpenEasyTierMgr').onclick = () => openRuntimeKernelModal({
    title: '⚡ EasyTier 内核版本管理与热更新',
    componentLabel: 'EasyTier',
    repoName: 'EasyTier/EasyTier',
    versionEndpoint: '/api/mesh/easytier/version',
    upgradeEndpoint: '/api/mesh/easytier/upgrade',
    defaultFallback: '2.7.2',
    onDone: () => renderMeshView(container),
  });
  document.getElementById('btnCopyMeshSec').onclick = () => copyText(document.getElementById('meshSecret').value);
  document.getElementById('btnSaveMeshCfg').onclick = async () => {
    const formPayload = {
      network_name: document.getElementById('meshNetName').value.trim(),
      network_secret: document.getElementById('meshSecret').value.trim(),
      subnet: document.getElementById('meshSubnet').value.trim(),
      default_ip_mode: document.getElementById('meshDefIPMode').value,
      enable_udp_fec: !!document.getElementById('meshEnableUDPFEC')?.checked,
      wss_custom_url: (document.getElementById('meshWssCustomUrl')?.value || '').trim(),
    };
    try {
      if (formPayload.subnet && formPayload.subnet !== curSubnet) {
        const previewRes = await api('/api/mesh/config/preview', {
          method: 'POST',
          json: { subnet: formPayload.subnet, migrate_ipam: true, migrate_manual: false },
        });
        openCIDRMigrationWizard(container, formPayload, previewRes);
        return;
      }
      await api('/api/mesh/config', { method: 'PUT', json: formPayload });
      toast('组网参数与局域网段已保存并推送全网', 'ok');
      await renderMeshView(container);
      scheduleFollowUpRefresh('mesh-cfg', () => renderMeshView(container), [2500, 6000, 12000]);
    } catch (err) {
      toast(err.message, 'err');
    }
  };

  container.querySelectorAll('.mesh-stop-prop').forEach(td => {
    td.onclick = (e) => e.stopPropagation();
  });

  container.querySelectorAll('.mesh-node-row').forEach(row => {
    row.onclick = (e) => {
      if (e.target.closest('a, button, input, label')) return;
      navigateTo(`mesh/${encodeURIComponent(row.dataset.openNode)}`);
    };
  });

  container.querySelectorAll('.mesh-toggle').forEach(el => {
    el.onchange = async () => {
      try {
        await api(`/api/mesh/nodes/${encodeURIComponent(el.dataset.id)}/toggle`, {
          method: 'POST', json: { enabled: el.checked },
        });
        toast(el.checked ? '已下发入网指令，正在自动同步连通状态...' : '已退出组网', 'ok');
        await renderMeshView(container);
        scheduleFollowUpRefresh('mesh-toggle', () => renderMeshView(container), el.checked ? [2000, 5000, 10000, 16000] : [1500, 4000]);
      } catch (err) {
        el.checked = !el.checked;
        toast(err.message, 'err');
      }
    };
  });
}

function renderMeshEndpointCell(nodeObj) {
  if (!nodeObj) return '<span class="muted">-</span>';
  const v4 = nodeObj.public_ipv4 || '';
  const v6 = nodeObj.public_ipv6 || '';
  const port = nodeObj.listen_port || 11010;
  const entryEP = nodeObj.entry_endpoint || '';
  const entryHost = nodeObj.entry_host || '';
  const reachable = nodeObj.entry_reachable;
  const diff = !!nodeObj.entry_diff_egress;

  const lines = [];
  if (diff && entryEP) {
    const entryPort = nodeObj.entry_port || port;
    const entryIsAlsoEgress = !!entryHost && entryPort === port &&
      (entryHost.toLowerCase() === v4.toLowerCase() || entryHost.toLowerCase() === v6.toLowerCase());
    const entryText = (entryIsAlsoEgress ? '' : '入口: ') + entryEP;
    lines.push(`<div class="mono" style="font-size:12px;max-width:240px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${esc(entryText)}">${esc(entryText)}</div>`);
    const egressParts = [];
    if (v4 && v4.toLowerCase() !== entryHost.toLowerCase()) egressParts.push(v4);
    if (v6 && v6.toLowerCase() !== entryHost.toLowerCase()) egressParts.push(v6);
    if (!egressParts.length && (v4 || v6)) egressParts.push(v4 || v6);
    const egressTxt = egressParts.join(' / ');
    lines.push(`<div class="mono muted" style="font-size:11px;margin-top:2px;max-width:240px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${esc('出口: ' + egressTxt)}">出口: ${esc(egressTxt)}</div>`);
    return lines.join('');
  }

  if (entryEP && nodeObj.role === 'relay' && reachable === false && !diff) {
    const egressTxt = [v4, v6].filter(Boolean).join(' / ') || entryHost;
    lines.push(`<div class="mono" style="font-size:12px;max-width:240px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${esc(entryEP)}">${esc(entryEP)}</div>`);
    lines.push(`<div class="mono" style="font-size:11px;margin-top:2px;color:var(--ui-warn);max-width:240px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${esc('出口: ' + egressTxt + '（中继入口端口不可达）')}">出口: ${esc(egressTxt)} · 不可达</div>`);
    return lines.join('');
  }

  if (entryEP) {
    lines.push(`<div class="mono" style="font-size:12px;max-width:240px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${esc(entryEP)}">${esc(entryEP)}</div>`);
    if (v6 && v6.toLowerCase() !== entryHost.toLowerCase()) {
      lines.push(`<div class="mono muted" style="font-size:11px;max-width:240px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${esc(v6)}">[${esc(v6)}]:${port}</div>`);
    }
    return lines.join('');
  }

  if (v4) lines.push(`<div class="mono" style="font-size:12px">${esc(v4)}:${port}</div>`);
  if (v6) lines.push(`<div class="mono muted" style="font-size:11px;max-width:210px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${esc(v6)}">[${esc(v6)}]:${port}</div>`);
  if (!v4 && !v6) lines.push(`<div class="muted mono" style="font-size:11.5px">无公网 IP · 端口 ${port}</div>`);
  return lines.join('');
}

function renderMeshNodeDetail(container, data, n) {
  const locked = !!n.protected_lock;
  const allNodes = Array.isArray(data.nodes) ? data.nodes : [];
  const eligibleNodes = partitionNodesForModule(allNodes, 'mesh').active;
  const nodeByID = {};
  allNodes.forEach(x => { nodeByID[x.node_id] = x; });
  const rawPeers = Array.isArray(n.peers) ? n.peers : [];
  const peers = rawPeers.filter(p => p && p.hostname !== n.node_id && String(p.conn_type || '').toLowerCase() !== 'local');
  const connectedSet = new Set(peers.map(p => p.hostname));
  const disconnected = eligibleNodes.filter(x => x.node_id !== n.node_id && x.enabled && !connectedSet.has(x.node_id));
  const selfPeer = n.self_peer || null;
  const selfOnlineInMesh = !!(n.enabled && n.status === 'running' && (n.node_status === 'online' || n.peer_observed));
  const statusBadgeCls = n.status === 'offline' ? 'danger' : (n.peer_observed ? 'warn' : (n.status === 'running' ? 'ok' : (n.status === 'degraded' ? 'warn' : '')));
  const statusBadgeTxt = n.status === 'offline' ? '已离线' : (n.peer_observed ? '探针离线 · 组网仍连' : (n.status || 'stopped'));
  const forwards = Array.isArray(n.port_forwards) ? n.port_forwards : [];
  const fwdStatusByID = {};
  (Array.isArray(n.forward_statuses) ? n.forward_statuses : []).forEach(fs => { if (fs && fs.id) fwdStatusByID[fs.id] = fs; });
  const effMeshIP = selfPeer?.mesh_ip || n.mesh_ip || '';
  const curMode = n.ip_mode || 'ipam';
  const curStealth = !!n.stealth_relay;
  const sm = n.sys_metrics || null;
  const nonRoot = sm && sm.is_root === false;

  container.innerHTML = `
    <div class="breadcrumb-bar">
      <div class="crumb-left">
        <a class="btn sm" data-nav href="/mesh">← 返回组网总览</a>
        <div class="crumb-trail"><a class="crumb-link" data-nav href="/mesh">私有组网</a><span class="muted">/</span><span>${esc(n.alias || n.node_id)}</span></div>
        <a class="btn sm" data-nav href="/nodes/${encodeURIComponent(n.node_id)}/overview">📊 节点详情</a>
      </div>
      <div class="btn-row">
        <span class="badge ${statusBadgeCls}">状态: ${esc(statusBadgeTxt)}</span>
        <label class="check-item" style="padding:4px 8px">
          <input type="checkbox" id="mdEnabled" ${n.enabled ? 'checked' : ''} ${locked ? 'disabled' : ''}> 启用组网
        </label>
      </div>
    </div>

    ${n.peer_observed ? `<div class="callout-warn" style="margin-bottom:12px">ℹ️ 当前节点探针已离线，但其他在线组网机器仍可实时连通该节点；下方连通状态与延迟由在线对端节点实测提供。</div>` : ''}

    ${(() => {
      const cs = summarizeMeshConn(n, eligibleNodes);
      const relayMain = cs.relays.length > 0
        ? cs.relays.map(r => r.alias || r.node_id).join('、')
        : '未指定中继';
      const relaySub = cs.relays.length > 0
        ? `端口 ${cs.relays.map(r => ':' + (r.listen_port || 11010)).join(' / ')} · 网段 ${data.subnet || '10.66.0.0/16'}`
        : `请至少设 1 台公网机为中继`;
      const delayMain = cs.bestPeer
        ? `${(cs.bestPeer.latency_ms || 0).toFixed(1)} ms`
        : (selfOnlineInMesh ? '暂无对端' : '-');
      const protoPart = cs.bestPeer
        ? `${cs.bestPeer.conn_type || 'p2p'}${cs.bestPeer.tunnel_proto ? '/' + cs.bestPeer.tunnel_proto : ''}`
        : '';
      const natPart = [protoPart, selfPeer?.nat_type || '', selfPeer?.version ? 'v' + selfPeer.version.split('-')[0] : ''].filter(Boolean).join(' · ') || '-';
      const netColor = cs.state === 'connected' ? (n.peer_observed ? 'var(--ui-warn)' : 'var(--ui-ok)') : (cs.state === 'err' || cs.state === 'offline' ? 'var(--ui-danger)' : (cs.state === 'isolated' ? 'var(--ui-warn)' : 'var(--ui-text-2)'));
      const cardValStyle = 'font-size:15px;font-weight:700;margin-top:5px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis';
      const cardSubStyle = 'font-size:11.5px;margin-top:4px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis';
      return `
      <div class="grid-stats" style="grid-template-columns:repeat(auto-fit,minmax(175px,1fr));margin-bottom:12px">
        <div class="stat-card" style="padding:12px 14px">
          <div class="stat-label">组网连通状态</div>
          <div style="${cardValStyle};color:${netColor}" title="${esc(cs.label)}">${esc(cs.label)}</div>
          <div class="muted" style="${cardSubStyle}" title="${esc(cs.sub)}">${esc(cs.sub)}</div>
        </div>
        <div class="stat-card" style="padding:12px 14px">
          <div class="stat-label">本机私网 IP</div>
          <div class="mono" style="${cardValStyle};color:var(--ui-accent)">${esc(selfPeer?.mesh_ip || n.mesh_ip || (n.ip_mode === 'dhcp' ? 'DHCP 动态' : '未分配'))}</div>
          <div class="muted mono" style="${cardSubStyle}" title="${esc(data.network_name || 'omnipulse-net')}">${esc(data.network_name || 'omnipulse-net')} · 🔒 私有</div>
        </div>
        <div class="stat-card" style="padding:12px 14px">
          <div class="stat-label">节点角色与入口</div>
          <div style="${cardValStyle}">${curStealth ? '🛡️ 伪装中继客户端' : `${n.role === 'relay' ? '中继网关' : '普通节点'} <span class="mono" style="color:var(--ui-accent)">:${n.entry_port || n.listen_port || 11010}</span>`}</div>
          ${curStealth
            ? `<div class="muted mono" style="${cardSubStyle}" title="仅走 HTTPS 443 WebSocket 隧道，无本地监听端口、不发 UDP/P2P 打洞包">HTTPS 443 WSS · 无监听/禁P2P</div>`
            : (() => {
            const v4 = n.public_ipv4 || '';
            const v6 = n.public_ipv6 || '';
            const port = n.listen_port || 11010;
            const entryHost = n.entry_host || '';
            const entryPort = n.entry_port || port;
            const entryEP = n.entry_endpoint || '';
            const entryIsAlsoEgress = !!entryHost && entryPort === port &&
              (entryHost.toLowerCase() === v4.toLowerCase() || entryHost.toLowerCase() === v6.toLowerCase());
            if (n.entry_diff_egress && entryEP) {
              const eg = [v4, v6].filter(x => x && x.toLowerCase() !== entryHost.toLowerCase()).join(' / ') || v4 || v6 || '-';
              const line1 = (entryIsAlsoEgress ? '' : '入口: ') + entryEP;
              return `<div class="muted mono" style="font-size:11px;margin-top:4px;line-height:1.45" title="${esc(line1)} · 出口: ${esc(eg)}"><div style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(line1)}</div><div style="font-size:10.5px;opacity:0.78;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">出口: ${esc(eg)}</div></div>`;
            }
            if (n.role === 'relay' && n.entry_reachable === false && (v4 || v6)) {
              return `<div class="muted mono" style="font-size:11px;margin-top:4px;line-height:1.45"><div>${esc(entryEP || `${v4 || v6}:${port}`)}</div><div style="font-size:10.5px;color:var(--ui-warn)">出口: ${esc(v4 || v6)} · 不可达</div></div>`;
            }
            return `<div class="muted mono" style="${cardSubStyle}" title="${esc(entryEP || v4 || v6 || '')}">${esc(entryEP || v4 || v6 || '无公网 IP')}</div>`;
          })()}
        </div>
        <div class="stat-card" style="padding:12px 14px">
          <div class="stat-label">全网中继网关</div>
          <div style="${cardValStyle};color:${cs.relays.length > 0 ? 'var(--ui-text)' : 'var(--ui-warn)'}" title="${esc(relayMain)}">${esc(relayMain)}</div>
          <div class="muted mono" style="${cardSubStyle}" title="${esc(relaySub)}">${esc(relaySub)}</div>
        </div>
        <div class="stat-card" style="padding:12px 14px">
          <div class="stat-label">隧道延迟 / NAT</div>
          <div class="mono" style="${cardValStyle}">${esc(delayMain)}</div>
          <div class="muted mono" style="${cardSubStyle}" title="${esc(natPart)}">${esc(natPart)}</div>
        </div>
      </div>`;
    })()}

    ${locked ? `<div class="callout-warn">🔒 当前节点已启用【高敏保护锁】，禁止修改组网配置。</div>` : ''}
    ${nonRoot ? `<div class="callout-warn">⚠️ <strong>非 root 权限受限提示</strong>：该节点以普通用户运行（<code>${esc(n.privilege_tier || 'nonroot')}</code>），默认无权打开 <code>/dev/net/tun</code> 创建虚拟网卡。如需加入 EasyTier 私有组网，请以 root 重装托管模式 Agent 或为二进制授予 <code>CAP_NET_ADMIN</code>。</div>` : ''}
    ${n.last_err ? `<div class="callout-danger">⚠️ <strong>EasyTier 运行诊断报错</strong>：<div class="code-box" style="margin-top:6px;font-size:11.5px">${esc(n.last_err)}</div></div>` : ''}

    <div class="card">
      <div class="card-head">
        <div class="card-title">局域网 IP 分配模式与监听配置</div>
        <div class="btn-row">
          ${sm ? `<span class="badge ${sm.has_easytier ? 'ok' : ''} mono">easytier-core: ${sm.has_easytier ? (sm.easytier_version ? 'v' + esc(sm.easytier_version) : '已安装') : '未安装 (0占用，开启时按需拉取)'}</span>` : ''}
          ${sm?.has_easytier && !locked ? `<button id="btnUpgradeMesh" class="btn sm" title="从中枢 / 官方 SHA256SUMS 校验热更新 EasyTier（自动备份 .bak，启动失败自动回滚）">⬆️ 热更内核</button>` : ''}
          ${sm?.has_easytier && !locked ? `<button id="btnRollbackMesh" class="btn sm" title="恢复上次备份的 easytier-core.bak 并重启">↩️ 回滚</button>` : ''}
          ${sm?.has_easytier && !locked ? `<button id="btnUninstallMesh" class="btn sm danger" title="退出组网并删除 easytier 程序文件">🗑 卸载 EasyTier</button>` : ''}
          <span class="badge mono">当前网段 ${esc(data.subnet || '10.66.0.0/16')}</span>
        </div>
      </div>

      <div class="form-grid">
        <div class="form-row">
          <label>局域网 IP 分配方式</label>
          <select id="mdIPMode" ${locked ? 'disabled' : ''}>
            <option value="fixed" ${curMode !== 'dhcp' ? 'selected' : ''}>固定 IP（中枢自动分配，可直接手改）</option>
            <option value="dhcp" ${curMode === 'dhcp' ? 'selected' : ''}>动态 IP（EasyTier 原生 DHCP -d）</option>
          </select>
        </div>
        <div class="form-row">
          <label>固定局域网 IPv4（可直接手改；留空则自动分配）</label>
          <input id="mdMeshIP" class="input mono" value="${esc(n.mesh_ip || '')}" placeholder="留空自动分配，或手填网段内 IP（如 10.66.0.10）" ${locked || curMode === 'dhcp' ? 'disabled' : ''}>
        </div>
        <div class="form-row">
          <label>节点角色</label>
          <select id="mdRole" ${locked || curStealth ? 'disabled' : ''}>
            <option value="peer" ${n.role === 'peer' || curStealth ? 'selected' : ''}>普通节点 (Peer)</option>
            <option value="relay" ${n.role === 'relay' && !curStealth ? 'selected' : ''}>中继网关 (Relay · 协助 NAT/IPv6 节点穿透)</option>
          </select>
        </div>
        <div class="form-row">
          <label>EasyTier 监听端口 (TCP/UDP)</label>
          <input id="mdListenPort" class="input mono" type="number" min="1" max="65535" value="${n.listen_port || 11010}" ${locked || curStealth ? 'disabled' : ''}>
        </div>
        <div class="form-row" style="grid-column:1 / -1">
          <label>中继入口地址（留空自动探测可达 IPv4/IPv6 入口；支持填入口 IP、IPv6、域名或 NAT 映射 <code>host:port</code>）</label>
          <input id="mdCustomEndpoint" class="input mono" value="${esc(n.custom_endpoint || '')}" placeholder="${curStealth ? '伪装中继模式下不对外暴露监听入口' : `留空自动识别（当前生效：${esc(n.entry_endpoint || '无公网地址')}）`}" ${locked || curStealth ? 'disabled' : ''}>
        </div>
        <div class="form-row" style="grid-column:1 / -1;padding:10px 12px;border-radius:var(--ui-radius-sm);background:var(--ui-surface-2);border:1px solid var(--ui-border)">
          ${n.stealth_blocked_reason ? `
            <div style="font-weight:600;color:${n.role === 'relay' ? 'var(--ui-ok)' : 'var(--ui-warn)'}">
              ${n.role === 'relay' ? '🛡️ WSS 443 伪装中继服务端已自动就绪（中继网关无需开启客户端伪装）' : '🛡️ 当前节点禁止开启客户端 WSS 伪装接入（防自环保护）'}
            </div>
            <div class="muted" style="font-size:11.5px;margin-top:4px;line-height:1.5">
              ${esc(n.stealth_blocked_reason)}
            </div>
          ` : `
            <label class="check-item" style="font-weight:600">
              <input type="checkbox" id="mdStealthRelay" ${curStealth ? 'checked' : ''} ${locked ? 'disabled' : ''}>
              <span>🛡️ 国内/受限客户端 WSS 443 伪装接入（仅用于国内普通节点，中继机已自动就绪无需开启）</span>
            </label>
            <div class="muted" style="font-size:11.5px;margin-top:4px;line-height:1.5">
              专为国内家宽 / WSL / 严苛防火墙普通节点设计：自动复用中枢已有的 <strong>HTTPS 443 WebSocket 隐藏路径</strong>接入海外中继，<strong>不开本地监听端口、禁止 P2P 与 UDP/TCP 打洞及 STUN 探测</strong>，彻底避免跨境裸 TCP/UDP 丢包与封端口；<strong>完全不影响其他海外节点继续 P2P 满速直连</strong>。
              ${!data.wss_relay_ready ? ' <span style="color:var(--ui-warn)">（⚠️ 当前暂无在线中继网关，请先将至少 1 台海外机器设为中继网关）</span>' : ''}
            </div>
          `}
        </div>
      </div>

      <div class="btn-row" style="margin-top:12px">
        <button id="btnSaveMeshNode" class="btn primary sm" ${locked ? 'disabled' : ''}>保存并热推送到该节点</button>
      </div>
    </div>

    <div class="card">
      <div class="card-head">
        <div>
          <div class="card-title">🔀 本机内网端口转发（组网共享 · ${forwards.length} 条）</div>
          <div class="muted" style="font-size:11.5px;margin-top:2px">将本机任意地址（如 <code>127.0.0.1:3000</code>、Docker 内网地址等）映射到本机组网 IP（<code class="mono">${esc(effMeshIP || '未分配')}</code>），供其他组网机器反代或你本地电脑直连，公网 0 暴露</div>
        </div>
        <button id="btnAddMeshFwd" class="btn sm primary" ${locked ? 'disabled' : ''}>＋ 添加内网转发</button>
      </div>
      ${forwards.length === 0 ? `
        <div class="muted" style="font-size:12px;padding:10px 2px">暂无内网转发规则。点击右上角「＋ 添加内网转发」，即可把本机的 <code>127.0.0.1</code> 服务暴露到私有组网 <code>${esc(effMeshIP || '10.66.0.x')}:端口</code>，再由其他机器网站托管直接反代或本地电脑访问。</div>
      ` : `
        <div style="overflow-x:auto">
          <table>
            <thead>
              <tr>
                <th>组网访问地址（仅内网可见）</th>
                <th>协议</th>
                <th>本机转发目标</th>
                <th>运行状态</th>
                <th>备注</th>
                <th>开关</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody>
              ${forwards.map((fw, idx) => {
                const fst = fwdStatusByID[fw.id] || null;
                const listenTxt = effMeshIP ? `${effMeshIP}:${fw.listen_port}` : `:${fw.listen_port}`;
                const stBadge = !fw.enabled
                  ? '<span class="badge">○ 已停用</span>'
                  : (!selfOnlineInMesh
                    ? '<span class="badge warn">⏳ 待组网启动</span>'
                    : (fst && fst.active
                      ? '<span class="badge ok">● 转发中</span>'
                      : (fst && fst.last_err
                        ? `<span class="badge danger" title="${esc(fst.last_err)}">✕ 异常</span>`
                        : '<span class="badge warn">⏳ 同步中</span>')));
                return `
                  <tr>
                    <td class="mono">
                      <strong style="color:var(--ui-accent)">${esc(listenTxt)}</strong>
                      <button type="button" class="btn sm mf-copy" data-txt="${esc(listenTxt)}" style="padding:1px 6px;font-size:10.5px;margin-left:4px" title="复制组网地址">复制</button>
                    </td>
                    <td><span class="badge mono">${esc(String(fw.proto || 'tcp').toUpperCase())}</span></td>
                    <td class="mono" style="font-size:12px">${esc(fw.target_addr)}</td>
                    <td>
                      ${stBadge}
                      ${fst && fst.last_err ? `<div style="color:var(--ui-danger);font-size:11px;max-width:220px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${esc(fst.last_err)}">${esc(fst.last_err)}</div>` : ''}
                    </td>
                    <td class="muted" style="font-size:12px">${esc(fw.remark || '-')}</td>
                    <td>
                      <label class="switch">
                        <input type="checkbox" class="mf-toggle" data-idx="${idx}" ${fw.enabled ? 'checked' : ''} ${locked ? 'disabled' : ''}>
                        <span class="slider"></span>
                      </label>
                    </td>
                    <td>
                      <div class="btn-row">
                        <button type="button" class="btn sm mf-edit" data-idx="${idx}" ${locked ? 'disabled' : ''}>✏️ 编辑</button>
                        <button type="button" class="btn sm danger mf-del" data-idx="${idx}" ${locked ? 'disabled' : ''}>🗑</button>
                      </div>
                    </td>
                  </tr>
                `;
              }).join('')}
            </tbody>
          </table>
        </div>
      `}
    </div>

    <div class="card">
      <div class="card-head">
        <div class="card-title">实时组网拓扑（${selfOnlineInMesh ? `含本机共 ${peers.length + 1} 台已连通` : `已连通 ${peers.length} 台`}${disconnected.length ? ` · ${disconnected.length} 台未连通` : ''}）</div>
        <span class="badge ok">已强制 --enable-exit-node=false 绝不劫持公网出口</span>
      </div>
      <div style="overflow-x:auto">
        <table>
          <thead>
            <tr>
              <th>节点主机</th>
              <th>公网地址 / 端口</th>
              <th>组网私网 IP</th>
              <th>隧道方式 / 协议</th>
              <th>延迟 / 丢包</th>
              <th>隧道流量</th>
              <th>NAT 类型 / 版本</th>
            </tr>
          </thead>
          <tbody>
            <tr style="background:var(--ui-surface-2)">
              <td>
                <strong>${esc(n.alias || n.node_id)}</strong>
                <span class="badge accent" style="margin-left:6px">本机</span>
                <span class="badge ${n.role === 'relay' ? 'ok' : ''}" style="margin-left:4px">${n.role === 'relay' ? '中继网关' : '普通节点'}</span>
                <div class="muted mono" style="font-size:11px">${esc(n.node_id)}${selfPeer?.peer_id ? ` · ID ${esc(selfPeer.peer_id)}` : ''}</div>
              </td>
              <td>${renderMeshEndpointCell(n)}</td>
              <td>
                <div class="mono" style="color:var(--ui-accent);font-weight:600">${esc(selfPeer?.mesh_ip || n.mesh_ip || (n.ip_mode === 'dhcp' ? 'DHCP 自动' : '-'))}</div>
                <span class="badge" style="margin-top:2px">${ipModeLabel(n.ip_mode)}</span>
              </td>
              <td>
                <span class="badge ${selfOnlineInMesh ? 'ok' : (n.status === 'offline' ? 'danger' : '')}">${selfOnlineInMesh ? '本机 (Local)' : (n.status === 'offline' ? '本机已离线' : esc(n.status || '未启动'))}</span>
              </td>
              <td class="mono">
                ${selfOnlineInMesh ? `<div>0.0 ms</div><div class="muted" style="font-size:11px">丢包 0.0%</div>` : '<span class="muted">-</span>'}
              </td>
              <td class="mono muted" style="font-size:11.5px">本地环回</td>
              <td>
                <div class="mono" style="font-size:12px">${esc(selfPeer?.nat_type || '-')}</div>
                ${selfPeer?.version ? `<div class="muted mono" style="font-size:11px">v${esc(selfPeer.version)}</div>` : ''}
              </td>
            </tr>
            ${peers.map(p => {
              const peerNode = nodeByID[p.hostname];
              const friendly = peerNode?.alias;
              const costLabel = p.cost || p.conn_type || '-';
              const proto = p.tunnel_proto || '';
              return `
              <tr>
                <td>
                  ${peerNode
                    ? `<a class="row-link" data-nav href="/mesh/${encodeURIComponent(p.hostname)}">${esc(friendly || p.hostname)}</a>`
                    : `<strong>${esc(p.hostname)}</strong>`}
                  ${peerNode ? `<span class="badge ${peerNode.role === 'relay' ? 'ok' : ''}" style="margin-left:6px">${peerNode.role === 'relay' ? '中继网关' : '普通节点'}</span>` : ''}
                  <div class="muted mono" style="font-size:11px">${esc(p.hostname)}${p.peer_id ? ` · ID ${esc(p.peer_id)}` : ''}</div>
                </td>
                <td>${renderMeshEndpointCell(peerNode)}</td>
                <td>
                  <div class="mono" style="font-weight:600">${esc(p.mesh_ip || '-')}</div>
                  ${peerNode ? `<span class="badge" style="margin-top:2px">${ipModeLabel(peerNode.ip_mode)}</span>` : ''}
                </td>
                <td>
                  <span class="badge ${p.conn_type === 'p2p' ? 'ok' : 'warn'}">${esc(costLabel)}</span>
                  ${proto ? `<span class="badge mono" style="margin-left:4px">${esc(proto)}</span>` : ''}
                </td>
                <td class="mono">
                  <div>${(p.latency_ms || 0).toFixed(1)} ms</div>
                  <div class="muted" style="font-size:11px">丢包 ${((p.loss_rate || 0) * 100).toFixed(1)}%</div>
                </td>
                <td class="mono" style="font-size:11.5px">
                  ${p.rx_bytes || p.tx_bytes
                    ? `<div>↓ ${esc(p.rx_bytes || '0 B')}</div><div class="muted">↑ ${esc(p.tx_bytes || '0 B')}</div>`
                    : '<span class="muted">-</span>'}
                </td>
                <td>
                  <div class="mono" style="font-size:12px">${esc(p.nat_type || '-')}</div>
                  ${p.version ? `<div class="muted mono" style="font-size:11px">v${esc(p.version)}</div>` : ''}
                </td>
              </tr>
            `;
            }).join('')}
            ${disconnected.map(d => {
              const reason = d.node_status !== 'online' ? '节点离线' : d.status !== 'running' ? `组网 ${d.status || '未启动'}` : '等待握手';
              return `
              <tr style="opacity:0.76">
                <td>
                  <a class="row-link" data-nav href="/mesh/${encodeURIComponent(d.node_id)}">${esc(d.alias || d.node_id)}</a>
                  <span class="badge ${d.role === 'relay' ? 'ok' : ''}" style="margin-left:6px">${d.role === 'relay' ? '中继网关' : '普通节点'}</span>
                  <div class="muted mono" style="font-size:11px">${esc(d.node_id)}</div>
                </td>
                <td>${renderMeshEndpointCell(d)}</td>
                <td>
                  <div class="mono muted">${esc(d.mesh_ip || (d.ip_mode === 'dhcp' ? 'DHCP 自动' : '-'))}</div>
                  <span class="badge" style="margin-top:2px">${ipModeLabel(d.ip_mode)}</span>
                </td>
                <td>
                  <span class="badge ${d.node_status !== 'online' ? 'danger' : 'warn'}">未连通</span>
                  <div class="muted" style="font-size:11px;margin-top:2px">${esc(reason)}</div>
                </td>
                <td class="mono muted">-</td>
                <td class="mono muted">-</td>
                <td class="mono muted">-</td>
              </tr>
            `;
            }).join('')}
            ${peers.length === 0 && disconnected.length === 0 ? `<tr><td colspan="7" class="muted">暂无其他已开启组网的节点（在组网总览中开启其他机器，并将至少一台公网可达节点设为「中继网关」后会自动直连显示）</td></tr>` : ''}
          </tbody>
        </table>
      </div>
    </div>
  `;

  // Back link uses real <a data-nav href="/mesh">.

  const modeSel = document.getElementById('mdIPMode');
  const ipInp = document.getElementById('mdMeshIP');
  if (modeSel && ipInp) {
    modeSel.onchange = () => {
      ipInp.disabled = locked || modeSel.value === 'dhcp';
    };
  }
  const stealthChk = document.getElementById('mdStealthRelay');
  const roleSel = document.getElementById('mdRole');
  const portInp = document.getElementById('mdListenPort');
  const customEPInp = document.getElementById('mdCustomEndpoint');
  if (stealthChk) {
    stealthChk.onchange = () => {
      const on = stealthChk.checked;
      if (roleSel) {
        if (on) roleSel.value = 'peer';
        roleSel.disabled = locked || on;
      }
      if (portInp) portInp.disabled = locked || on;
      if (customEPInp) customEPInp.disabled = locked || on;
    };
  }
  if (roleSel && stealthChk) {
    roleSel.onchange = () => {
      const isRel = roleSel.value === 'relay';
      if (isRel) stealthChk.checked = false;
      stealthChk.disabled = locked || isRel;
    };
  }

  document.getElementById('mdEnabled').onchange = async (e) => {
    try {
      await api(`/api/mesh/nodes/${encodeURIComponent(n.node_id)}/toggle`, { method: 'POST', json: { enabled: e.target.checked } });
      toast(e.target.checked ? '已下发入网指令，正在自动同步连通状态...' : '已退出组网', 'ok');
      await renderMeshView(container);
      scheduleFollowUpRefresh('mesh-detail-toggle', () => renderMeshView(container), e.target.checked ? [2000, 5000, 10000, 16000] : [1500, 4000]);
    } catch (err) {
      e.target.checked = !e.target.checked;
      toast(err.message, 'err');
    }
  };

  const btnUpMesh = document.getElementById('btnUpgradeMesh');
  if (btnUpMesh) {
    btnUpMesh.onclick = async () => {
      const orig = btnUpMesh.textContent;
      btnUpMesh.disabled = true; btnUpMesh.textContent = '⏳ 热更自检中...';
      try {
        const res = await api(`/api/mesh/nodes/${encodeURIComponent(n.node_id)}/upgrade`, { method: 'POST', timeoutMs: 180000 });
        const inf = res?.info || {};
        toast(`EasyTier 已热更至 v${inf.version || '?'} 并通过启动自检`, 'ok');
        await renderMeshView(container);
        scheduleFollowUpRefresh('mesh-up', () => renderMeshView(container), [2500, 6000]);
      } catch (err) {
        btnUpMesh.disabled = false; btnUpMesh.textContent = orig;
        toast(err.message, 'err');
      }
    };
  }
  const btnRbMesh = document.getElementById('btnRollbackMesh');
  if (btnRbMesh) {
    btnRbMesh.onclick = async () => {
      if (!confirm('确定将该节点的 EasyTier 回滚到上次备份的 .bak 版本吗？')) return;
      const orig = btnRbMesh.textContent;
      btnRbMesh.disabled = true; btnRbMesh.textContent = '⏳ 回滚中...';
      try {
        const res = await api(`/api/mesh/nodes/${encodeURIComponent(n.node_id)}/rollback`, { method: 'POST' });
        const inf = res?.info || {};
        toast(`已回滚至 EasyTier v${inf.version || '?'}`, 'ok');
        await renderMeshView(container);
      } catch (err) {
        btnRbMesh.disabled = false; btnRbMesh.textContent = orig;
        toast(err.message, 'err');
      }
    };
  }

  const btnUninstMesh = document.getElementById('btnUninstallMesh');
  if (btnUninstMesh) {
    btnUninstMesh.onclick = async () => {
      if (!confirm('确定关闭该节点组网并删除 easytier-core 程序文件吗？以后开启组网时可随时重新拉取。')) return;
      btnUninstMesh.disabled = true; btnUninstMesh.textContent = '卸载中...';
      try {
        await api(`/api/mesh/nodes/${encodeURIComponent(n.node_id)}/uninstall`, { method: 'POST' });
        toast('EasyTier 已停止并卸载清理', 'ok');
        await renderMeshView(container);
        scheduleFollowUpRefresh('mesh-uninst', () => renderMeshView(container), [2000, 5000]);
      } catch (err) {
        btnUninstMesh.disabled = false; btnUninstMesh.textContent = '🗑 卸载 EasyTier';
        toast(err.message, 'err');
      }
    };
  }

  document.getElementById('btnSaveMeshNode').onclick = async () => {
    try {
      const typedIP = ipInp.value.trim();
      const origIP = String(n.mesh_ip || '').trim();
      let submitMode = 'ipam';
      let submitIP = typedIP;
      if (modeSel.value === 'dhcp') {
        submitMode = 'dhcp';
        submitIP = '';
      } else if (!typedIP) {
        submitMode = 'ipam';
        submitIP = '';
      } else if (typedIP !== origIP) {
        submitMode = 'manual';
        submitIP = typedIP;
      } else {
        submitMode = curMode === 'manual' ? 'manual' : 'ipam';
        submitIP = typedIP;
      }
      await api(`/api/mesh/nodes/${encodeURIComponent(n.node_id)}/config`, {
        method: 'PUT',
        json: {
          ip_mode: submitMode,
          mesh_ip: submitIP,
          role: document.getElementById('mdStealthRelay')?.checked ? 'peer' : document.getElementById('mdRole').value,
          listen_port: Number(document.getElementById('mdListenPort').value) || 11010,
          custom_endpoint: (document.getElementById('mdCustomEndpoint')?.value || '').trim(),
          stealth_relay: !!document.getElementById('mdStealthRelay')?.checked,
        },
      });
      toast('单机 EasyTier 配置已保存并推送生效，正在自动刷新连通状态...', 'ok');
      await renderMeshView(container);
      scheduleFollowUpRefresh('mesh-node-cfg', () => renderMeshView(container), [2000, 5000, 10000, 16000]);
    } catch (err) {
      toast(err.message, 'err');
    }
  };

  const saveForwards = async (nextList, msg) => {
    await api(`/api/mesh/nodes/${encodeURIComponent(n.node_id)}/forwards`, {
      method: 'PUT',
      json: { forwards: nextList },
    });
    toast(msg || '内网转发规则已热推送生效（组网不断连）', 'ok');
    await renderMeshView(container);
    scheduleFollowUpRefresh('mesh-fwd', () => renderMeshView(container), [1500, 4000, 8000]);
  };

  const openFwdModal = (editIdx) => {
    const isEdit = editIdx >= 0;
    const init = isEdit ? { ...forwards[editIdx] } : { id: '', listen_port: 18080, proto: 'tcp', target_addr: '127.0.0.1:', enabled: true, remark: '' };
    const card = showModal(`
      <h3>🔀 ${isEdit ? '编辑' : '添加'}本机内网端口转发</h3>
      <div class="muted" style="font-size:12px">只绑定在本机私有组网网卡 <code class="mono">${esc(effMeshIP || '10.66.0.x')}</code> 上，绝不暴露公网端口；支持把任意本地地址转发到组网供其他机器反代或本机直连。</div>
      <div class="form-grid">
        <label class="form-row"><span>组网监听端口（对外暴露为 <code class="mono">${esc(effMeshIP || '10.66.0.x')}:端口</code>）</span>
          <input id="mfPort" type="number" min="1" max="65535" class="input mono" value="${init.listen_port || ''}" placeholder="如 18080">
        </label>
        <label class="form-row"><span>协议</span>
          <select id="mfProto" class="input">
            <option value="tcp" ${init.proto === 'tcp' ? 'selected' : ''}>TCP（网站/SSH/数据库等）</option>
            <option value="udp" ${init.proto === 'udp' ? 'selected' : ''}>UDP</option>
            <option value="both" ${init.proto === 'both' ? 'selected' : ''}>TCP + UDP</option>
          </select>
        </label>
      </div>
      <label class="form-row"><span>⚡ 快速选择本机正在监听的端口（可选）</span>
        <select id="mfPicker" class="input mono"><option value="">正在扫描本机监听端口...</option></select>
      </label>
      <label class="form-row"><span>本机转发目标地址（自由填写任意本地可达地址，如 <code>127.0.0.1:3000</code> / <code>127.0.0.2:8080</code> / <code>172.18.0.5:80</code>）</span>
        <input id="mfTarget" class="input mono" value="${esc(init.target_addr || '')}" placeholder="127.0.0.1:3000">
      </label>
      <label class="form-row"><span>备注（可选，跨机建网站下拉时会显示此备注）</span>
        <input id="mfRemark" class="input" value="${esc(init.remark || '')}" placeholder="例如：主控面板 / 虚拟桌面 / 数据库">
      </label>
      <label class="check-item"><input type="checkbox" id="mfEnabled" ${init.enabled !== false ? 'checked' : ''}> <span>立即启用该条内网转发</span></label>
      <div id="mfErr" style="color:var(--ui-danger);font-size:12px"></div>
      <div class="btn-row" style="justify-content:flex-end;margin-top:4px">
        <button type="button" class="btn sm" id="mfCancel">取消</button>
        <button type="button" class="btn sm primary" id="mfSave">💾 保存并热生效</button>
      </div>
    `);
    card.style.maxWidth = '560px';
    const picker = card.querySelector('#mfPicker');
    api(`/api/nodes/${encodeURIComponent(n.node_id)}/detail`).then(d => {
      const lps = Array.isArray(d.listening_ports) ? d.listening_ports : [];
      if (lps.length === 0) {
        picker.innerHTML = '<option value="">未扫描到监听端口（请在下方手动填写）</option>';
      } else {
        picker.innerHTML = '<option value="">— 点选本机监听端口自动填入下方 —</option>' +
          lps.map(lp => {
            const hostAddr = (!lp.addr || lp.addr === '0.0.0.0' || lp.addr === '::' || lp.addr === '*') ? '127.0.0.1' : lp.addr;
            const val = hostAddr.includes(':') ? `[${hostAddr}]:${lp.port}` : `${hostAddr}:${lp.port}`;
            return `<option value="${esc(val)}">${esc(lp.proto.toUpperCase())} ${esc(val)}${lp.process ? ' · ' + esc(lp.process) : ''} (${esc(lp.scope)})</option>`;
          }).join('');
      }
    }).catch(() => {
      picker.innerHTML = '<option value="">扫描端口失败（请手动填写）</option>';
    });
    picker.onchange = () => {
      if (picker.value) card.querySelector('#mfTarget').value = picker.value;
    };
    card.querySelector('#mfCancel').onclick = closeModal;
    card.querySelector('#mfSave').onclick = async () => {
      const errEl = card.querySelector('#mfErr');
      errEl.textContent = '';
      const listen_port = Number(card.querySelector('#mfPort').value) || 0;
      const proto = card.querySelector('#mfProto').value;
      const target_addr = card.querySelector('#mfTarget').value.trim();
      const remark = card.querySelector('#mfRemark').value.trim();
      const enabled = card.querySelector('#mfEnabled').checked;
      if (listen_port < 1 || listen_port > 65535) { errEl.textContent = '组网监听端口需在 1~65535 之间'; return; }
      if (!target_addr || !target_addr.includes(':')) { errEl.textContent = '请填写合法的目标地址（如 127.0.0.1:3000）'; return; }
      const nextList = forwards.map(x => ({ ...x }));
      const item = { id: init.id || '', listen_port, proto, target_addr, remark, enabled };
      if (isEdit) nextList[editIdx] = item;
      else nextList.push(item);
      const btn = card.querySelector('#mfSave');
      btn.disabled = true; btn.textContent = '保存中...';
      try {
        closeModal();
        await saveForwards(nextList, isEdit ? '内网转发已更新并热生效' : '已添加内网转发并热生效');
      } catch (err) {
        toast(err.message, 'err');
      }
    };
  };

  const btnAddFwd = document.getElementById('btnAddMeshFwd');
  if (btnAddFwd) btnAddFwd.onclick = () => openFwdModal(-1);
  container.querySelectorAll('.mf-copy').forEach(b => { b.onclick = () => copyText(b.dataset.txt || ''); });
  container.querySelectorAll('.mf-edit').forEach(b => { b.onclick = () => openFwdModal(Number(b.dataset.idx)); });
  container.querySelectorAll('.mf-toggle').forEach(el => {
    el.onchange = async () => {
      const idx = Number(el.dataset.idx);
      const nextList = forwards.map((x, i) => i === idx ? { ...x, enabled: el.checked } : { ...x });
      try {
        await saveForwards(nextList, el.checked ? '已开启该条内网转发' : '已停用该条内网转发');
      } catch (err) {
        el.checked = !el.checked;
        toast(err.message, 'err');
      }
    };
  });
  container.querySelectorAll('.mf-del').forEach(b => {
    b.onclick = async () => {
      const idx = Number(b.dataset.idx);
      const fw = forwards[idx];
      if (!confirm(`确定删除内网转发规则（:${fw.listen_port} → ${fw.target_addr}）吗？删除后立即释放该内网端口。`)) return;
      const nextList = forwards.filter((_, i) => i !== idx);
      try {
        await saveForwards(nextList, '已删除内网转发规则');
      } catch (err) {
        toast(err.message, 'err');
      }
    };
  });
}
