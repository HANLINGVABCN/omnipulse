import { api, esc, navigateTo, toast } from '../../api.js';
import { bindModuleNodesDrawer, partitionNodesForModule, renderModuleNodesDrawer } from '../../capabilities.js';
import { BAN_POLICY_PRESETS, renderBanPolicyRuleList } from '../firewall_policy.js';
import { fwState, fwStateBadge } from './state.js';
import { openAddWhitelistModal } from './whitelist.js';
import { openAddBlacklistModal } from './blacklist.js';
import { classifyFirewallPorts } from './port_health.js';

export async function renderFirewallOverviewPage(container, onReload = null) {
  const reload = onReload || (() => renderFirewallOverviewPage(container));
  const data = await api('/api/firewall/overview');
  const rawNodes = Array.isArray(data.nodes) ? data.nodes : [];
  const fwPart = partitionNodesForModule(rawNodes, 'firewall');
  const nodes = fwPart.active;
  const allWL = Array.isArray(data.whitelist) ? data.whitelist : [];
  const globalWL = allWL.filter(w => !w.scope || w.scope === 'global');
  const meshNodes = Array.isArray(data.dynamic_mesh_nodes) ? data.dynamic_mesh_nodes : [];
  const bl = Array.isArray(data.blacklist) ? data.blacklist : [];
  const blTotal = Number(data.blacklist_total ?? bl.length);
  const events = Array.isArray(data.events) ? data.events : [];
  const takenOver = nodes.filter(n => n.takeover_enabled).length;

  container.innerHTML = `
    <div class="page-head" style="margin-bottom:10px">
      <div>
        <div class="page-title">防火墙联防</div>
        <div class="page-desc">全集群 nftables 接管与威胁联动（含 60s 看门狗防误锁） · <span class="badge accent">🔗 全局黑/白名单与网站安全防护双向同步</span></div>
      </div>
      <div class="btn-row" style="flex-wrap:wrap">
        <a class="btn sm" data-nav href="/firewall/policy">⚙️ 自动封禁策略</a>
        <button id="btnQuickAddGlobalWL" class="btn sm primary">＋ 全局白名单</button>
        <button id="btnQuickAddBL" class="btn sm danger">＋ 全网拉黑</button>
        <a class="btn sm" data-nav href="/settings/security">🔒 网站防护</a>
      </div>
    </div>

    <div class="kpi-strip" style="margin-bottom:10px">
      <div class="kpi-cell" style="cursor:pointer" id="cellOpenGlobalWL">
        <span class="kpi-k">全局白名单 (互信 ${meshNodes.length} + 手动 ${globalWL.length})</span>
        <span class="kpi-v" style="color:var(--ui-ok)">${meshNodes.length + globalWL.length} <span style="font-size:11px;font-weight:500;color:var(--ui-accent)">管理 ›</span></span>
      </div>
      <div class="kpi-cell" style="cursor:pointer" id="cellOpenBlacklist">
        <span class="kpi-k">全网黑名单池 (v${data.blacklist_version || 0})</span>
        <span class="kpi-v" style="color:${blTotal ? 'var(--ui-danger)' : 'var(--ui-text)'}">${blTotal.toLocaleString()} <span style="font-size:11px;font-weight:500;color:var(--ui-accent)">管理 ›</span></span>
      </div>
      <div class="kpi-cell">
        <span class="kpi-k">已接管防火墙机器</span>
        <span class="kpi-v">${takenOver} / ${nodes.length}</span>
      </div>
      <div class="kpi-cell" style="cursor:pointer" id="cellOpenEvents">
        <span class="kpi-k">威胁联防记录</span>
        <span class="kpi-v">${events.length} <span style="font-size:11px;font-weight:500;color:var(--ui-accent)">查看 ›</span></span>
      </div>
    </div>
    <div class="compact-panel">
      <div class="compact-toolbar">
        <div>
          <span class="title">机器防火墙状态</span>
          <span class="muted" style="font-size:11.5px;margin-left:8px">点击任意行进入端口管理、严格白名单与规则日志</span>
        </div>
        <div class="btn-row">
          <a class="btn sm" data-nav href="/firewall/whitelist">🛡️ 全局白名单 (${meshNodes.length + globalWL.length})</a>
          <a class="btn sm" data-nav href="/firewall/blacklist">🚫 黑名单池 (${blTotal.toLocaleString()})</a>
        </div>
      </div>
      <div class="table-wrap"><table class="table">
        <thead><tr><th>机器</th><th>接管</th><th>严格白名单</th><th>状态与拦截</th><th>端口规则</th><th>操作</th></tr></thead>
        <tbody>
          ${nodes.length === 0 ? `<tr><td colspan="6" class="muted" style="text-align:center;padding:18px">暂无机器节点</td></tr>` : nodes.map(n => {
            const sm = n.sys_metrics || null;
            const nonRoot = sm && sm.is_root === false;
            const noNft = sm && sm.has_nft === false;
            const ports = Array.isArray(n.public_ports) ? n.public_ports : [];
            const ph = classifyFirewallPorts(ports, [], { nodeOnline: false });
            const dupCnt = ph.duplicateIndices.length;
            return `<tr class="fw-node-row" data-open-node="${esc(n.node_id)}" style="cursor:pointer">
              <td><a class="row-link" data-nav href="/firewall/${encodeURIComponent(n.node_id)}/ports">${n.protected_lock ? '🔒 ' : ''}${esc(n.alias || n.node_id)}</a>
                <span class="muted mono" style="font-size:11px;margin-left:6px">${esc(n.public_ipv4 || n.node_id)}${nonRoot ? ' · 非root' : ''}${noNft ? ' · 无nft' : ''}</span></td>
              <td class="fw-stop-prop"><label class="switch"><input type="checkbox" class="fw-takeover" data-id="${esc(n.node_id)}" ${n.takeover_enabled ? 'checked' : ''} ${n.protected_lock ? 'disabled' : ''}><span class="slider"></span></label></td>
              <td class="fw-stop-prop"><label class="switch"><input type="checkbox" class="fw-strict" data-id="${esc(n.node_id)}" ${n.strict_whitelist ? 'checked' : ''} ${n.protected_lock ? 'disabled' : ''}><span class="slider"></span></label></td>
              <td>${fwStateBadge(n.state)}${n.blocked_packets ? `<span class="muted mono" style="font-size:11px;margin-left:4px">${n.blocked_packets} 包</span>` : ''}${n.last_err ? `<span style="color:var(--ui-danger);font-size:11px;margin-left:4px" title="${esc(n.last_err)}">⚠️</span>` : ''}</td>
              <td><div style="display:flex;flex-wrap:wrap;gap:4px">${ports.slice(0, 5).map((p, idx) => {
                const pe = (p.port_end && p.port_end > p.port) ? `${p.port}-${p.port_end}` : `${p.port}`;
                const isDup = !!(ph.statuses[idx] && ph.statuses[idx].isDuplicate);
                const cls = isDup ? "fw-chip-muted" : (p.action === "drop" ? "danger" : (p.allow_ips ? "warn" : "ok"));
                const pfx = p.action === "drop" ? "✕ " : (p.allow_ips ? "🔒 " : "");
                const pr = p.proto === "both" ? "TCP+UDP" : (p.proto || "tcp").toUpperCase();
                return `<span class="badge ${cls} mono"${isDup ? ' title="重复手动规则（可清理）"' : ''}>${pfx}${esc(pr)}/${pe}</span>`;
              }).join("")}${ports.length > 5 ? `<span class="badge">+${ports.length - 5}</span>` : ""}${dupCnt > 0 ? `<span class="badge fw-muted-badge" title="存在 ${dupCnt} 条重复手动规则，进入详情可一键清理">可清理 ${dupCnt}</span>` : ""}${ports.length === 0 ? `<span class="muted" style="font-size:11px">无自定义规则</span>` : ""}</div></td>
              <td><a data-nav href="/firewall/${encodeURIComponent(n.node_id)}/ports" style="color:var(--ui-accent);font-weight:600;font-size:12px;text-decoration:none">管理 ›</a></td>
            </tr>`;
          }).join('')}
        </tbody>
      </table></div>
    </div>
    ${renderModuleNodesDrawer(fwPart, 'firewall', '防火墙联防')}
  `;
  bindModuleNodesDrawer(container, 'firewall', () => reload());
  document.getElementById('btnQuickAddGlobalWL').onclick = () => openAddWhitelistModal('global', '全局', () => reload());
  document.getElementById('btnQuickAddBL').onclick = () => openAddBlacklistModal(() => reload());
  document.getElementById('cellOpenGlobalWL').onclick = () => navigateTo('firewall/whitelist');
  document.getElementById('cellOpenBlacklist').onclick = () => { fwState.blSubTab = 'pool'; navigateTo('firewall/blacklist'); };
  document.getElementById('cellOpenEvents').onclick = () => { fwState.blSubTab = 'events'; navigateTo('firewall/blacklist'); };
  container.querySelectorAll('.fw-stop-prop').forEach(td => { td.onclick = (e) => e.stopPropagation(); });
  container.querySelectorAll('.fw-node-row').forEach(row => {
    row.onclick = (e) => { if (!e.target.closest('a, button, input, label')) navigateTo(`firewall/${encodeURIComponent(row.dataset.openNode)}/ports`); };
  });
  container.querySelectorAll('.fw-takeover').forEach(el => {
    el.onchange = async () => {
      try { await api(`/api/firewall/nodes/${encodeURIComponent(el.dataset.id)}/takeover`, { method: 'POST', json: { enabled: el.checked } }); toast(el.checked ? '已下发防火墙接管规则' : '已解除接管', 'ok'); reload(); }
      catch (err) { el.checked = !el.checked; toast(err.message, 'err'); }
    };
  });
  container.querySelectorAll('.fw-strict').forEach(el => {
    el.onchange = async () => {
      try { await api(`/api/firewall/nodes/${encodeURIComponent(el.dataset.id)}/strict`, { method: 'POST', json: { enabled: el.checked } }); toast(el.checked ? '已开启严格白名单（需在详情确认）' : '已关闭严格白名单', 'ok'); reload(); }
      catch (err) { el.checked = !el.checked; toast(err.message, 'err'); }
    };
  });
}


export async function renderBanPolicyPage(container) {
  const res = await api('/api/firewall/ban-policy');
  const p = (res && res.policy) ? res.policy : (res && typeof res.enabled === 'boolean' ? res : BAN_POLICY_PRESETS.standard);
  container.innerHTML = `
    <div class="breadcrumb-bar" style="margin-bottom:10px">
      <div class="crumb-left">
        <a class="btn sm" data-nav href="/firewall">← 返回</a>
        <div class="crumb-trail"><a class="crumb-link" data-nav href="/firewall">防火墙联防</a><span class="muted">/</span><span>自动封禁策略</span></div>
      </div>
      <div class="btn-row">
        <a class="btn sm" data-nav href="/firewall/blacklist">🚫 黑名单池</a>
      </div>
    </div>
    <div id="bpRuleHost"></div>
  `;
  renderBanPolicyRuleList(document.getElementById('bpRuleHost'), p, () => renderBanPolicyPage(container));
}

