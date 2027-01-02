import { api, closeModal, esc, navigateTo, renderListeningPortsPanel, scheduleFollowUpRefresh, showModal, toast } from '../../api.js';
import { fwState, fwStateBadge, setCountdownTimer, stopCountdown } from './state.js';
import { bindInlineRemarkEditors, openAddWhitelistModal, openEditWhitelistExpiryModal, renderEditableRemarkCell, wlEntryKindTags, wlExpiryBadge, wlOriginBadge } from './whitelist.js';
import { openAddBlacklistModal, renderBLPoolPane } from './blacklist.js';
import { bindThreatQuickActions, renderThreatEventsWorkbench } from './blacklist_events.js';
import { classifyFirewallPorts, detectAnomalousPublicListeners } from './port_health.js';

let fwRulesSubTab = 'events'; // 'events' | 'policy' | 'blacklist'


export function openRulesetPreviewModal(nodeAlias, rulesetText) {
  const txt = rulesetText || '暂无规则';
  const card = showModal(`
    <h3>📄 内核 nftables 规则集预览 (table inet meshguard · ${esc(nodeAlias || '')})</h3>
    <div class="muted" style="font-size:11.5px;margin-bottom:8px">这是本机 Linux 内核实际执行的底层防火墙脚本；黑名单仅展示前 15 条摘要以保持极速打开，内核实际全量生效。</div>
    <pre class="code-box" style="margin:0;max-height:60vh;overflow:auto;font-size:11.5px;white-space:pre;word-break:normal">${esc(txt)}</pre>
    <div class="btn-row" style="justify-content:flex-end;margin-top:10px">
      <button class="btn sm" id="rsCopy">📋 复制规则</button>
      <button class="btn sm primary" id="rsClose">关闭</button>
    </div>
  `);
  card.querySelector('#rsClose').onclick = closeModal;
  card.querySelector('#rsCopy').onclick = async () => {
    try { await navigator.clipboard.writeText(txt); toast('已复制规则文本', 'ok'); }
    catch { toast('复制失败，请手动选中复制', 'err'); }
  };
}


export async function renderNodeRulesSecurityStyle(host, { nodeID, node, fp, fwRt, rulesetText, runPreflight }) {
  const nodeEvState = { page: 1, pageSize: 50, cats: new Set(), q: '' };
  const [polRes, blRes, evMetaRes] = await Promise.all([
    api('/api/firewall/ban-policy').catch(() => BAN_POLICY_PRESETS.standard),
    api('/api/firewall/blacklist?page=1&page_size=10').catch(() => ({ total: 0, stats: {} })),
    api(`/api/firewall/events?node_id=${encodeURIComponent(nodeID)}&page=1&page_size=10`).catch(() => ({ total: 0, stats: {} })),
  ]);
  const pol = (polRes && polRes.policy) ? polRes.policy : (polRes && typeof polRes.enabled === 'boolean' ? polRes : BAN_POLICY_PRESETS.standard);
  const blTotal = Number(blRes.stats?.total ?? blRes.total) || 0;
  const evStats = evMetaRes.stats || {};
  const evTotal = Number(evStats.total ?? evMetaRes.total) || 0;
  const blockedPkts = Number(fwRt?.blocked_packets) || 0;
  const hpAndCBlock = (evStats.honeypot || 0) + (evStats.cblock || 0);

  host.innerHTML = `
    <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;margin-bottom:10px">
      <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
        <span class="badge ${pol.enabled ? 'ok' : 'danger'}">${pol.enabled ? '● 自动封禁引擎运行中' : '○ 自动封禁已暂停'}</span>
        <span class="badge accent">🔗 与全网黑名单池及网站防护实时同步</span>
        <span class="badge mono">${esc(node.alias || nodeID)} · ${esc(node.public_ipv4 || '')}</span>
      </div>
      <div class="btn-row" style="flex-wrap:wrap">
        <button class="btn sm" id="btnNrViewRuleset">📄 查看 nftables 规则集</button>
        <button class="btn sm" id="btnNrPreflight">🧪 预检 (nft -c)</button>
        <button class="btn sm danger" id="btnNrManualBan">＋ 手动拉黑</button>
        <button class="btn sm" id="btnNrRefresh">↻</button>
      </div>
    </div>

    <div class="kpi-strip" style="margin-bottom:10px">
      <div class="kpi-cell"><span class="kpi-k">内核拦截包数</span><span class="kpi-v" style="color:${blockedPkts > 0 ? 'var(--ui-warn)' : 'var(--ui-text)'}">${blockedPkts.toLocaleString()}</span></div>
      <div class="kpi-cell"><span class="kpi-k">全网黑名单池</span><span class="kpi-v" style="color:${blTotal > 0 ? 'var(--ui-danger)' : 'var(--ui-ok)'}">${blTotal.toLocaleString()}</span></div>
      <div class="kpi-cell"><span class="kpi-k">本机威胁拦截记录</span><span class="kpi-v">${evTotal.toLocaleString()}</span></div>
      <div class="kpi-cell"><span class="kpi-k">自动触发全网封禁</span><span class="kpi-v" style="color:var(--ui-danger)">${(evStats.banned || 0).toLocaleString()}</span></div>
      <div class="kpi-cell"><span class="kpi-k">高危诱饵 / C段命中</span><span class="kpi-v" style="color:var(--ui-warn)">${hpAndCBlock.toLocaleString()}</span></div>
    </div>

    <div class="sub-tabs" style="margin-bottom:10px">
      <button class="tab-btn ${fwRulesSubTab === 'events' ? 'active' : ''}" data-nr-tab="events">⚡ 本机拦截日志 (<span id="nrEvTabCnt">${evTotal.toLocaleString()}</span>)</button>
      <button class="tab-btn ${fwRulesSubTab === 'policy' ? 'active' : ''}" data-nr-tab="policy">⚙️ 自动封禁策略 & 日志防扫</button>
      <button class="tab-btn ${fwRulesSubTab === 'blacklist' ? 'active' : ''}" data-nr-tab="blacklist">🚫 全网黑名单池 (${blTotal.toLocaleString()})</button>
    </div>

    <div id="nrTabBody"></div>
  `;

  const body = host.querySelector('#nrTabBody');
  const paintSubTab = async () => {
    host.querySelectorAll('[data-nr-tab]').forEach(b => b.classList.toggle('active', b.dataset.nrTab === fwRulesSubTab));
    if (fwRulesSubTab === 'policy') {
      renderBanPolicyRuleList(body, pol, () => renderNodeRulesSecurityStyle(host, { nodeID, node, fp, fwRt, rulesetText, runPreflight }));
    } else if (fwRulesSubTab === 'blacklist') {
      await renderBLPoolPane(body);
    } else {
      await renderThreatEventsWorkbench(body, {
        nodeID,
        state: nodeEvState,
        onMeta: ({ total }) => { const el = host.querySelector('#nrEvTabCnt'); if (el) el.textContent = total.toLocaleString(); },
      });
    }
  };
  host.querySelectorAll('[data-nr-tab]').forEach(b => {
    b.onclick = () => { fwRulesSubTab = b.dataset.nrTab; paintSubTab(); };
  });
  host.querySelector('#btnNrViewRuleset').onclick = () => openRulesetPreviewModal(node.alias || nodeID, rulesetText);
  host.querySelector('#btnNrPreflight').onclick = runPreflight;
  host.querySelector('#btnNrManualBan').onclick = () => openAddBlacklistModal(() => paintSubTab());
  host.querySelector('#btnNrRefresh').onclick = () => renderNodeRulesSecurityStyle(host, { nodeID, node, fp, fwRt, rulesetText, runPreflight });
  await paintSubTab();
}


function fmtPortLabel(p) {
  const proto = p.proto === 'both' ? 'TCP+UDP' : String(p.proto || 'tcp').toUpperCase();
  const portTxt = p.port_end > p.port ? `${p.port}-${p.port_end}` : String(p.port);
  return { proto, portTxt };
}

function fmtIPFamilyBadge(ipFamily) {
  const f = String(ipFamily || '').toLowerCase();
  if (f === 'ipv4') return `<span class="badge mono" style="font-size:10.5px;margin-left:5px" title="仅对 IPv4 生效">仅 IPv4</span>`;
  if (f === 'ipv6') return `<span class="badge accent mono" style="font-size:10.5px;margin-left:5px" title="仅对 IPv6 生效">仅 IPv6</span>`;
  return `<span class="badge mono" style="font-size:10.5px;margin-left:5px;opacity:.78" title="IPv4 与 IPv6 双栈同时生效">v4+v6</span>`;
}

function fmtPortPolicyBadge(p) {
  if (p.action === 'drop') {
    return p.allow_ips
      ? `<span class="badge danger">✕ 拦截指定 IP</span>`
      : `<span class="badge danger">✕ 禁止公网访问</span>`;
  }
  if (p.allow_ips) return `<span class="badge accent">🔒 仅限指定 IP</span>`;
  return `<span class="badge ok">✓ 允许访问</span>`;
}

function parsePortInput(raw) {
  const s = String(raw || '').trim();
  const m = /^(\d{1,5})(?:\s*-\s*(\d{1,5}))?$/.exec(s);
  if (!m) return null;
  const start = parseInt(m[1], 10);
  const end = m[2] ? parseInt(m[2], 10) : 0;
  if (start < 1 || start > 65535) return null;
  if (end && (end < start || end > 65535)) return null;
  return { port: start, port_end: end === start ? 0 : end };
}

function openPortRuleModal(nodeAlias, nodeID, allPorts, editIdx, prefill, onSaved) {
  const rawTarget = (editIdx >= 0 && editIdx < allPorts.length) ? allPorts[editIdx] : null;
  const isSystemOverride = !!(rawTarget && rawTarget.source === 'system');
  const isEdit = !!(rawTarget && rawTarget.source !== 'system' && rawTarget.source !== 'proxy');
  const cur = rawTarget || (prefill || {});
  const initPort = cur.port ? (cur.port_end > cur.port ? `${cur.port}-${cur.port_end}` : String(cur.port)) : '';
  const initProto = cur.proto || 'tcp';
  const initIPFamily = (cur.ip_family === 'ipv4' || cur.ip_family === 'ipv6') ? cur.ip_family : '';
  const initMode = cur.action === 'drop' ? 'drop' : (cur.allow_ips ? 'allow_ips' : 'allow_all');
  const initIPs = (cur.allow_ips || '').trim();
  const initRemark = cur.remark || '';

  const card = showModal(`
    <h3>${isSystemOverride ? '自定义系统端口策略' : (isEdit ? '编辑端口规则' : '放行 / 管理端口')}（${esc(nodeAlias || nodeID)}）</h3>
    <div class="muted" style="font-size:12px;margin-bottom:10px">${isSystemOverride ? '保存后将覆盖此端口的默认放行策略（删除自定义规则后会自动恢复系统保护）。' : '安全组模式默认拦截未列出的公网端口；在此添加放行、限 IP 或拦截规则并实时写入 nftables。'}</div>
    <div class="form-grid">
      <div class="form-row">
        <label>传输协议</label>
        <select id="prProto" class="input">
          <option value="tcp" ${initProto === 'tcp' ? 'selected' : ''}>TCP</option>
          <option value="udp" ${initProto === 'udp' ? 'selected' : ''}>UDP</option>
          <option value="both" ${initProto === 'both' ? 'selected' : ''}>TCP + UDP</option>
        </select>
      </div>
      <div class="form-row">
        <label>端口或端口段</label>
        <input id="prPort" class="input mono" value="${esc(initPort)}" placeholder="如 443 或 8000-8010">
      </div>
    </div>
    <div class="form-row">
      <label>IP 协议栈</label>
      <select id="prIPFamily" class="input">
        <option value="" ${initIPFamily === '' ? 'selected' : ''}>IPv4 + IPv6 双栈（默认）</option>
        <option value="ipv4" ${initIPFamily === 'ipv4' ? 'selected' : ''}>仅 IPv4</option>
        <option value="ipv6" ${initIPFamily === 'ipv6' ? 'selected' : ''}>仅 IPv6</option>
      </select>
    </div>
    <div class="form-row">
      <label>访问策略</label>
      <select id="prMode" class="input">
        <option value="allow_all" ${initMode === 'allow_all' ? 'selected' : ''}>✓ 允许访问（对公网放行此端口）</option>
        <option value="allow_ips" ${initMode === 'allow_ips' ? 'selected' : ''}>🔒 仅允许指定 IP 访问（其余公网来源一律拦截）</option>
        <option value="drop" ${initMode === 'drop' ? 'selected' : ''}>✕ 明确拦截（从端口段排除此端口，或拦截指定来源 IP）</option>
      </select>
    </div>
    <div class="form-row ${initMode === 'allow_all' ? 'hidden' : ''}" id="prIPsRow">
      <label id="prIPsLabel">${initMode === 'drop' ? '仅拦截以下来源 IP/网段（留空 = 拦截全部非白名单公网来源）' : '允许访问的来源 IP 或 CIDR（多个用逗号分隔，必填）'}</label>
      <input id="prIPs" class="input mono" value="${esc(initIPs)}" placeholder="如 1.2.3.4, 5.6.7.0/24">
    </div>
    <div class="form-row">
      <label>备注说明（可选）</label>
      <input id="prRemark" class="input" value="${esc(initRemark)}" placeholder="如 网站 HTTPS / 禁止外网连数据库 / 屏蔽 5355">
    </div>
    <div class="btn-row" style="justify-content:flex-end;margin-top:12px">
      <button class="btn" id="prCancel">取消</button>
      <button class="btn primary" id="prSave">保存并生效</button>
    </div>
  `);

  const modeSel = card.querySelector('#prMode');
  const ipsRow = card.querySelector('#prIPsRow');
  const ipsLbl = card.querySelector('#prIPsLabel');
  modeSel.onchange = () => {
    const m = modeSel.value;
    ipsRow.classList.toggle('hidden', m === 'allow_all');
    ipsLbl.textContent = m === 'drop'
      ? '仅拦截以下来源 IP/网段（留空 = 拦截全部非白名单公网来源）'
      : '允许访问的来源 IP 或 CIDR（多个用逗号分隔，必填）';
  };
  card.querySelector('#prCancel').onclick = closeModal;
  card.querySelector('#prSave').onclick = async () => {
    const parsed = parsePortInput(card.querySelector('#prPort').value);
    if (!parsed) { toast('请输入有效端口（1-65535）或端口段（如 8000-8010）', 'err'); return; }
    const mode = modeSel.value;
    const ips = card.querySelector('#prIPs').value.trim();
    if (mode === 'allow_ips' && !ips) { toast('「仅允许指定 IP」模式必须填写至少一个 IP 或 CIDR', 'err'); return; }
    const rule = {
      proto: card.querySelector('#prProto').value,
      port: parsed.port,
      port_end: parsed.port_end,
      ip_family: card.querySelector('#prIPFamily').value,
      action: mode === 'drop' ? 'drop' : 'accept',
      allow_ips: mode === 'allow_all' ? '' : ips,
      source: 'manual',
      remark: card.querySelector('#prRemark').value.trim(),
    };
    const nextManual = [];
    allPorts.forEach((p, idx) => {
      if (p.source === 'proxy' || p.source === 'system' || p.source === 'site') return;
      if (isEdit && idx === editIdx) nextManual.push(rule);
      else nextManual.push(p);
    });
    if (!isEdit) nextManual.push(rule);
    try {
      await api(`/api/firewall/nodes/${encodeURIComponent(nodeID)}/ports`, { method: 'POST', json: { ports: nextManual } });
      closeModal();
      toast(isEdit ? '端口规则已更新' : '端口规则已添加并下发', 'ok');
      onSaved();
    } catch (err) { toast(err.message, 'err'); }
  };
}

const QUICK_PORT_PRESETS = [
  { label: 'HTTP 80 (TCP)', proto: 'tcp', port: 80, action: 'accept', remark: 'Web HTTP' },
  { label: 'HTTPS 443 (TCP)', proto: 'tcp', port: 443, action: 'accept', remark: 'Web HTTPS' },
  { label: 'HTTP/3 443 (UDP)', proto: 'udp', port: 443, action: 'accept', remark: 'QUIC / HTTP3' },
  { label: 'Web 8080 (TCP)', proto: 'tcp', port: 8080, action: 'accept', remark: 'Web 服务' },
  { label: 'MySQL 3306（仅限指定 IP）', proto: 'tcp', port: 3306, action: 'accept', needIPs: true, remark: 'MySQL 仅限指定 IP' },
  { label: 'Redis 6379（仅限指定 IP）', proto: 'tcp', port: 6379, action: 'accept', needIPs: true, remark: 'Redis 仅限指定 IP' },
];

function openQuickPortPresetsModal(nodeAlias, nodeID, allPorts, onSaved) {
  const card = showModal(`
    <h3>⚡ 常用端口快捷规则</h3>
    <div class="muted" style="font-size:12px;margin-bottom:10px">点击任意预设即可直接加入本机端口规则并同步生效：</div>
    <div style="display:grid;gap:6px">
      ${QUICK_PORT_PRESETS.map((pr, i) => `
        <button class="btn" style="justify-content:space-between" data-qp="${i}">
          <span><strong>${esc(pr.label)}</strong> <span class="muted" style="font-size:11.5px">· ${esc(pr.remark)}</span></span>
          <span class="badge ${pr.needIPs ? 'accent' : 'ok'}">${pr.needIPs ? '需填 IP' : '一键放行'}</span>
        </button>`).join('')}
    </div>
    <div class="btn-row" style="justify-content:flex-end;margin-top:12px"><button class="btn" id="qpClose">关闭</button></div>
  `);
  card.querySelector('#qpClose').onclick = closeModal;
  card.querySelectorAll('[data-qp]').forEach(btn => {
    btn.onclick = async () => {
      const pr = QUICK_PORT_PRESETS[Number(btn.dataset.qp)];
      if (pr.needIPs) {
        closeModal();
        openPortRuleModal(nodeAlias, nodeID, allPorts, -1, { proto: pr.proto, port: pr.port, action: 'accept', allow_ips: ' ', remark: pr.remark }, onSaved);
        return;
      }
      const manual = allPorts.filter(p => p.source !== 'proxy' && p.source !== 'system');
      manual.push({ proto: pr.proto, port: pr.port, action: pr.action, source: 'manual', remark: pr.remark });
      try {
        await api(`/api/firewall/nodes/${encodeURIComponent(nodeID)}/ports`, { method: 'POST', json: { ports: manual } });
        closeModal();
        toast(`已添加规则：${pr.label}`, 'ok');
        onSaved();
      } catch (err) { toast(err.message, 'err'); }
    };
  });
}

function openStrictPortModal(nodeAlias, nodeID, allStrictPorts, editIdx, onSaved) {
  const isEdit = editIdx >= 0 && editIdx < allStrictPorts.length && allStrictPorts[editIdx].source !== 'proxy';
  const cur = isEdit ? allStrictPorts[editIdx] : {};
  const initPort = cur.port ? (cur.port_end > cur.port ? `${cur.port}-${cur.port_end}` : String(cur.port)) : '';
  const initProto = cur.proto || 'tcp';
  const initIPFamily = (cur.ip_family === 'ipv4' || cur.ip_family === 'ipv6') ? cur.ip_family : '';
  const initRemark = cur.remark || '';

  const card = showModal(`
    <h3>${isEdit ? '编辑任意 IP 例外端口' : '添加任意 IP 例外端口'}（${esc(nodeAlias || nodeID)}）</h3>
    <div class="muted" style="font-size:12px;margin-bottom:10px">在开启严格白名单时，对该端口放行任意外部 IP（黑名单封禁的 IP 依然拦截）。适合梯子代理、公开网站等需要任意 IP 连接的端口。</div>
    <div class="form-grid">
      <div class="form-row">
        <label>传输协议</label>
        <select id="spProto" class="input">
          <option value="tcp" ${initProto === 'tcp' ? 'selected' : ''}>TCP</option>
          <option value="udp" ${initProto === 'udp' ? 'selected' : ''}>UDP</option>
          <option value="both" ${initProto === 'both' ? 'selected' : ''}>TCP + UDP</option>
        </select>
      </div>
      <div class="form-row">
        <label>端口或端口段</label>
        <input id="spPort" class="input mono" value="${esc(initPort)}" placeholder="如 443 或 20000-20010">
      </div>
    </div>
    <div class="form-row">
      <label>IP 协议栈</label>
      <select id="spIPFamily" class="input">
        <option value="" ${initIPFamily === '' ? 'selected' : ''}>IPv4 + IPv6 双栈（默认）</option>
        <option value="ipv4" ${initIPFamily === 'ipv4' ? 'selected' : ''}>仅 IPv4</option>
        <option value="ipv6" ${initIPFamily === 'ipv6' ? 'selected' : ''}>仅 IPv6</option>
      </select>
    </div>
    <div class="form-row">
      <label>备注说明（可选）</label>
      <input id="spRemark" class="input" value="${esc(initRemark)}" placeholder="如 自建代理 / 对外网站">
    </div>
    <div class="btn-row" style="justify-content:flex-end;margin-top:12px">
      <button class="btn" id="spCancel">取消</button>
      <button class="btn primary" id="spSave">保存并生效</button>
    </div>
  `);

  card.querySelector('#spCancel').onclick = closeModal;
  card.querySelector('#spSave').onclick = async () => {
    const parsed = parsePortInput(card.querySelector('#spPort').value);
    if (!parsed) { toast('请输入有效端口（1-65535）或端口段（如 20000-20010）', 'err'); return; }
    const rule = {
      proto: card.querySelector('#spProto').value,
      port: parsed.port,
      port_end: parsed.port_end,
      ip_family: card.querySelector('#spIPFamily').value,
      action: 'accept',
      source: 'manual',
      remark: card.querySelector('#spRemark').value.trim(),
    };
    const nextManual = [];
    allStrictPorts.forEach((p, idx) => {
      if (p.source === 'proxy' || p.source === 'site') return;
      if (isEdit && idx === editIdx) nextManual.push(rule);
      else nextManual.push(p);
    });
    if (!isEdit) nextManual.push(rule);
    try {
      await api(`/api/firewall/nodes/${encodeURIComponent(nodeID)}/strict-ports`, { method: 'POST', json: { ports: nextManual } });
      closeModal();
      toast(isEdit ? '已更新严格白名单例外端口' : '已添加任意 IP 例外端口并生效', 'ok');
      onSaved();
    } catch (err) { toast(err.message, 'err'); }
  };
}


function openCleanMutedPortsModal(nodeAlias, nodeID, allPorts, portHealth, onSaved) {
  const dupList = portHealth.duplicateIndices || [];
  const unlList = portHealth.unlistenedOnlyIndices || [];
  const renderItems = (indices, defaultChecked) => indices.map((idx) => {
    const p = allPorts[idx];
    const st = portHealth.statuses[idx] || {};
    const { proto, portTxt } = fmtPortLabel(p);
    const reason = st.isDuplicate
      ? (st.dupLabel + (st.isUnlistened ? ' · 当前未监听' : ''))
      : '当前公网无进程监听';
    return `
      <label class="fw-clean-item">
        <input type="checkbox" class="fw-clean-chk" value="${idx}" ${defaultChecked ? 'checked' : ''}>
        <span class="mono" style="font-weight:600;min-width:110px">${esc(proto)}/${esc(portTxt)}</span>
        <span class="muted" style="flex:1;font-size:11.5px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(p.remark || '-')}</span>
        <span class="badge fw-muted-badge">${esc(reason)}</span>
      </label>`;
  }).join('');

  const card = showModal(`
    <h3>🧹 清理置灰手动规则（${esc(nodeAlias || nodeID)}）</h3>
    <div class="muted" style="font-size:12px;margin-bottom:10px">以下仅列出未限 IP、非拦截的普通手动放行规则；确认后将一次性提交变更（绝不触碰系统保护与代理自动规则）。</div>
    ${dupList.length > 0 ? `
      <div class="fw-clean-group">
        <div class="fw-clean-group-head">
          <strong>重复手动规则 (${dupList.length})</strong>
          <span class="muted" style="font-size:11px">已由自动规则完全放行，默认勾选</span>
        </div>
        ${renderItems(dupList, true)}
      </div>` : ''}
    ${unlList.length > 0 ? `
      <div class="fw-clean-group">
        <div class="fw-clean-group-head">
          <strong>当前未监听手动规则 (${unlList.length})</strong>
          <span class="muted" style="font-size:11px">可能为旧服务残留或服务暂未启动，默认不勾选</span>
        </div>
        ${renderItems(unlList, false)}
      </div>` : ''}
    <div class="btn-row" style="justify-content:space-between;margin-top:12px">
      <div class="btn-row">
        <button class="btn sm" id="cmSelectAll">全选</button>
        <button class="btn sm" id="cmSelectNone">全不选</button>
      </div>
      <div class="btn-row">
        <button class="btn" id="cmCancel">取消</button>
        <button class="btn danger" id="cmConfirm">删除所选</button>
      </div>
    </div>
  `);

  const chks = () => Array.from(card.querySelectorAll('.fw-clean-chk'));
  const btnConfirm = card.querySelector('#cmConfirm');
  const syncCount = () => {
    const cnt = chks().filter((c) => c.checked).length;
    btnConfirm.textContent = cnt > 0 ? `删除所选 (${cnt})` : '请先勾选规则';
    btnConfirm.disabled = cnt === 0;
  };
  chks().forEach((c) => { c.onchange = syncCount; });
  syncCount();
  card.querySelector('#cmSelectAll').onclick = () => { chks().forEach((c) => { c.checked = true; }); syncCount(); };
  card.querySelector('#cmSelectNone').onclick = () => { chks().forEach((c) => { c.checked = false; }); syncCount(); };
  card.querySelector('#cmCancel').onclick = closeModal;
  btnConfirm.onclick = async () => {
    const removeSet = new Set(chks().filter((c) => c.checked).map((c) => Number(c.value)));
    if (removeSet.size === 0) return;
    btnConfirm.disabled = true;
    const nextManual = allPorts.filter((p, i) => p.source !== 'proxy' && p.source !== 'system' && p.source !== 'site' && !removeSet.has(i));
    try {
      await api(`/api/firewall/nodes/${encodeURIComponent(nodeID)}/ports`, { method: 'POST', json: { ports: nextManual } });
      closeModal();
      toast(`已一次性清理 ${removeSet.size} 条置灰规则并同步生效`, 'ok');
      onSaved();
    } catch (err) {
      btnConfirm.disabled = false;
      syncCount();
      toast(err.message, 'err');
    }
  };
}

function renderSecurityBaselineBanner(baseline, anomalies) {
  const hasBaseline = baseline && typeof baseline === 'object' && (baseline.ssh_checked || baseline.syslog_checked);
  const hasAnomalies = Array.isArray(anomalies) && anomalies.length > 0;
  if (!hasBaseline && !hasAnomalies) return '';

  const pills = [];
  if (hasBaseline && baseline.ssh_checked) {
    if (baseline.ssh_password_auth) {
      pills.push(`<span class="badge warn" title="sshd -T 显示 PasswordAuthentication yes，建议关闭密码登录仅保留密钥">⚠️ SSH 开启密码登录</span>`);
    } else {
      pills.push(`<span class="badge ok" title="sshd -T 已关闭密码登录">✓ SSH 仅密钥登录</span>`);
    }
    if (baseline.ssh_permit_root === 'yes') {
      pills.push(`<span class="badge warn" title="PermitRootLogin 为 yes，建议改为 prohibit-password">⚠️ Root 允许密码登录</span>`);
    }
  }
  if (hasBaseline && baseline.syslog_checked) {
    if (baseline.syslog_running) {
      pills.push(`<span class="badge ok" title="检测到活跃日志守护进程：${esc(baseline.syslog_daemon || 'running')}">✓ 日志守护 (${esc(baseline.syslog_daemon || '正常')})</span>`);
    } else {
      pills.push(`<span class="badge warn" title="未检测到运行中的 journald / rsyslogd / syslogd，可能缺少登录审计日志">⚠️ 缺少日志守护进程</span>`);
    }
  }
  const hasWarn = (hasBaseline && (baseline.ssh_password_auth || baseline.ssh_permit_root === 'yes' || (baseline.syslog_checked && !baseline.syslog_running))) || hasAnomalies;
  return `
    <div class="fw-baseline-strip ${hasWarn ? 'has-warn' : ''}" style="margin-bottom:10px">
      <div class="fw-baseline-head">
        <span style="font-weight:600;font-size:12px">🛡️ 本机安全基线巡检</span>
        <div class="btn-row" style="flex-wrap:wrap;gap:5px">${pills.join('')}${hasAnomalies ? `<span class="badge warn">⚠️ ${anomalies.length} 项异常公网监听</span>` : ''}</div>
      </div>
      ${hasAnomalies ? `<div class="fw-anomaly-list">${anomalies.map((a) => `
        <div class="fw-anomaly-row"><span class="mono" style="font-weight:600">${esc(a.proto.toUpperCase())}/${a.port} (${esc(a.process)})</span><span class="muted">${esc(a.reason)}</span></div>
      `).join('')}</div>` : ''}
    </div>`;
}

export async function renderFirewallNodePage(container, nodeID, onReload = null) {
  const reload = onReload || (() => renderFirewallNodePage(container, nodeID));
  const d = await api(`/api/firewall/nodes/${encodeURIComponent(nodeID)}/detail`);
  const node = d.node || {};
  const fp = d.policy || {};
  const fwRt = d.firewall_runtime || null;
  const sm = node.sys_metrics || null;
  const locked = !!node.protected_lock;
  const ports = Array.isArray(fp.public_ports) ? fp.public_ports : [];
  const strictPorts = Array.isArray(fp.strict_exempt_ports) ? fp.strict_exempt_ports : [];
  const globalWL = Array.isArray(d.global_whitelist) ? d.global_whitelist : [];
  const nodeWL = Array.isArray(d.node_whitelist) ? d.node_whitelist : [];
  const meshNodes = Array.isArray(d.dynamic_mesh_nodes) ? d.dynamic_mesh_nodes : [];
  const events = Array.isArray(d.events) ? d.events : [];
  const listening = Array.isArray(d.listening_ports) ? d.listening_ports : [];
  const securityBaseline = d.security_baseline || null;
  const nodeOnline = String(node.status || '').toLowerCase() !== 'offline';
  const portHealth = classifyFirewallPorts(ports, listening, { nodeOnline });
  const anomalies = detectAnomalousPublicListeners(listening, ports);
  const mutedCount = portHealth.mutedIndices.length;
  const curIP = d.current_client_ip || '';
  const curIsWL = !!d.current_is_wl;

  const effState = (fwRt && fwRt.state) ? fwRt.state : (fp.state || 'inactive');
  const isPending = effState === 'pending_confirm';
  const deadlineMs = (fwRt && fwRt.confirm_deadline) ? Date.parse(fwRt.confirm_deadline) : 0;
  const nonRoot = sm && sm.is_root === false;
  const noNft = sm && sm.has_nft === false;

  container.innerHTML = `
    <div class="breadcrumb-bar" style="margin-bottom:10px">
      <div class="crumb-left">
        <a class="btn sm" data-nav href="/firewall">← 返回</a>
        <div class="crumb-trail">
          <a class="crumb-link" data-nav href="/firewall">防火墙联防</a>
          <span class="muted">/</span>
          <span>${esc(node.alias || nodeID)}</span>
        </div>
      </div>
      <div class="btn-row" style="flex-wrap:wrap">
        ${fwStateBadge(effState)}
        ${fwRt && fwRt.blocked_packets ? `<span class="badge mono">拦截 ${fwRt.blocked_packets} 包</span>` : ''}
        <button id="btnFWPreflight" class="btn sm" title="在目标机执行 nft -c -f - 干跑预检，不改动现有规则">🧪 预检规则</button>
        <label class="inline-field" style="cursor:pointer;padding:3px 8px;border:1px solid var(--ui-border);border-radius:var(--ui-radius-sm)">
          <input type="checkbox" id="ndTakeover" ${fp.takeover_enabled ? 'checked' : ''} ${locked ? 'disabled' : ''}> 防火墙接管
        </label>
      </div>
    </div>

    ${isPending ? `
      <div class="callout-warn" style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;margin-bottom:10px">
        <div>
          <strong>⏳ 60 秒防误锁确认倒计时</strong> · 新规则已临时生效（Revision #${fwRt?.pending_revision || fp.applied_revision || 0}），若 <strong id="fwCountdownVal" class="mono">60s</strong> 内未点击确认将自动回滚！
        </div>
        <div class="btn-row">
          <button id="btnFWCommit" class="btn sm primary">✅ 确认正常并锁定</button>
          <button id="btnFWRollback" class="btn sm danger">↩️ 立即回滚</button>
        </div>
      </div>` : ''}

    ${effState === 'rolled_back' ? `<div class="callout-danger" style="margin-bottom:10px">↩️ 看门狗已自动回滚：超时未确认或手动触发回滚，已清空 <code>inet meshguard</code> 规则表，确保不会失联。</div>` : ''}
    ${nonRoot || noNft ? `<div class="callout-warn" style="margin-bottom:10px">⚠️ 环境受限：${nonRoot ? '非 root 权限无法写入 nftables；' : ''}${noNft ? '目标机未安装 nftables（请先安装 apt install -y nftables）。' : ''}</div>` : ''}
    ${fwRt && fwRt.last_err ? `<div class="callout-danger" style="margin-bottom:10px">⚠️ nftables 报错：<span class="mono">${esc(fwRt.last_err)}</span></div>` : ''}
    ${locked ? `<div class="callout-warn" style="margin-bottom:10px">🔒 该节点已开启【高敏保护锁】，禁止修改防火墙规则。</div>` : ''}
    <div id="fwPreflightResult" class="hidden" style="margin-bottom:10px"></div>

    <div class="sub-tabs" style="margin-bottom:12px">
      <a class="tab-btn ${fwState.nodeTab === 'ports' ? 'active' : ''}" data-nav href="/firewall/${encodeURIComponent(nodeID)}/ports">🔌 端口管理 (${ports.length})</a>
      <a class="tab-btn ${fwState.nodeTab === 'whitelist' ? 'active' : ''}" data-nav href="/firewall/${encodeURIComponent(nodeID)}/whitelist">🛡️ 严格白名单 ${fp.strict_whitelist ? '<span class="badge ok" style="margin-left:4px;padding:0 5px;font-size:10px">已开</span>' : ''}</a>
      <a class="tab-btn ${fwState.nodeTab === 'rules' ? 'active' : ''}" data-nav href="/firewall/${encodeURIComponent(nodeID)}/rules">📜 生效规则与日志</a>
    </div>
    ${fwState.nodeTab === 'ports' ? `
      ${!fp.takeover_enabled ? `<div class="callout-warn" style="margin-bottom:10px;font-size:12px">💡 当前尚未开启「防火墙接管」，以下端口策略暂未写入内核；开启右上角「防火墙接管」后按安全组模式立即生效。</div>` : ''}
      ${fp.strict_whitelist ? `<div class="callout-warn" style="margin-bottom:10px;font-size:12px">🛡️ 当前已开启「严格白名单」：陌生 IP 仅能访问 <a data-nav href="/firewall/${encodeURIComponent(nodeID)}/whitelist" style="color:var(--ui-accent);font-weight:600">严格白名单</a> 中设置的任意 IP 例外端口（含梯子），其余端口仅限白名单 IP。</div>` : ''}
      ${renderSecurityBaselineBanner(securityBaseline, anomalies)}
      <div class="compact-panel" style="margin-bottom:12px">
        <div class="compact-toolbar">
          <div>
            <span class="title">已放行与自定义端口 (${ports.length})</span>
            <span class="muted" style="font-size:11.5px;margin-left:8px">安全组模式：默认拦截所有未列出的公网端口，仅放行下方列表中的端口</span>
          </div>
          ${!locked ? `<div class="btn-row" style="flex-wrap:wrap">
            ${mutedCount > 0 ? `<button id="btnCleanMutedPorts" class="btn sm" title="批量清理已置灰的重复或未监听手动规则（弹窗确认后一次性提交）">🧹 清理置灰 (${mutedCount})</button>` : ''}
            <button id="btnScanImportPorts" class="btn sm" title="自动扫描本机正在公网监听的业务端口（如 sing-box、Nginx、Docker 端口）并一键加入放行列表">🔍 扫描导入本机端口</button>
            <button id="btnQuickPortPreset" class="btn sm">⚡ 常用端口</button>
            <button id="btnNodeAddPort" class="btn sm primary">＋ 放行/管理端口</button>
          </div>` : ''}
        </div>
        ${ports.length === 0 ? `<div class="muted" style="padding:14px;font-size:12px;text-align:center">暂无自定义端口规则（点击「＋ 添加端口规则」或直接点击下方任意公网监听端口即可快速配置）</div>` : `
        <div class="table-wrap"><table class="table">
          <thead><tr><th>协议 / IP 栈</th><th>端口</th><th>策略</th><th>限定来源 IP</th><th>管理方式</th><th>备注</th><th>操作</th></tr></thead>
          <tbody>${ports.map((p, idx) => {
            const { proto, portTxt } = fmtPortLabel(p);
            const st = portHealth.statuses[idx] || {};
            const rowCls = st.isMuted ? ' class="fw-row-muted"' : '';
            const statusBadges = [
              st.isDuplicate ? `<span class="badge fw-muted-badge" title="${esc(st.dupLabel)}（删除不影响业务）">重复</span>` : '',
              st.isUnlistened ? `<span class="badge fw-muted-badge" title="当前公网无进程监听此端口，可能是旧服务残留或服务暂未启动">未监听</span>` : '',
              st.partialHint ? `<span class="badge fw-hint-badge" title="${esc(st.partialHint)}">${esc(st.partialHint)}</span>` : '',
            ].filter(Boolean).join(' ');
            return `<tr${rowCls}>
              <td class="mono">${esc(proto)}${fmtIPFamilyBadge(p.ip_family)}</td>
              <td class="mono"><strong>${esc(portTxt)}</strong></td>
              <td>${fmtPortPolicyBadge(p)}</td>
              <td class="mono muted" style="font-size:11.5px">${p.allow_ips ? esc(p.allow_ips) : '全部来源'}</td>
              <td><span class="badge ${p.source === 'system' || p.source === 'proxy' || p.source === 'site' ? 'accent' : ''}">${p.source === 'system' ? '系统保护' : (p.source === 'proxy' ? '代理自动' : (p.source === 'site' ? '🌐 网站自动' : '手动规则'))}</span></td>
              <td class="muted">${esc(p.remark || '-')}${statusBadges ? ` <span class="fw-status-badges">${statusBadges}</span>` : ''}</td>
              <td>${(p.source === 'proxy' || p.source === 'site')
                ? `<span class="muted" style="font-size:11.5px">${p.source === 'site' ? '随网站启停' : '随代理启停'}</span>`
                : (p.source === 'system'
                  ? `<button class="btn sm nd-port-edit" data-pidx="${idx}" ${locked ? 'disabled' : ''} title="可改为仅限指定 IP 或自定义策略">限 IP / 编辑</button>`
                  : `<div class="btn-row">
                      <button class="btn sm nd-port-edit" data-pidx="${idx}" ${locked ? 'disabled' : ''}>编辑</button>
                      <button class="btn sm danger nd-port-del" data-pidx="${idx}" ${locked ? 'disabled' : ''}>删除</button>
                    </div>`)}</td>
            </tr>`;
          }).join('')}</tbody>
        </table></div>`}
      </div>

      ${renderListeningPortsPanel(listening, { publicPorts: ports, strictExemptPorts: strictPorts, sshPort: node.ssh_port || 22, takeover: !!fp.takeover_enabled, strictWhitelist: !!fp.strict_whitelist, interactive: !locked })}
    ` : fwState.nodeTab === 'whitelist' ? `
      <div class="strict-hero ${fp.strict_whitelist ? 'is-on' : ''}">
        <div style="flex:1;min-width:240px">
          <div class="strict-hero-title">
            <span>🛡️ 严格白名单模式</span>
            <span class="badge ${fp.strict_whitelist ? 'ok' : ''}">${fp.strict_whitelist ? '已开启 · 仅放行白名单 IP' : '已关闭'}</span>
            ${d.is_master_host ? `<span class="badge ${d.web_strict_whitelist ? 'ok' : 'warn'}">${d.web_strict_whitelist ? '🌐 隧道/面板已同步封锁' : '🌐 隧道/面板未同步'}</span>` : ''}
          </div>
          <div class="strict-hero-desc">
            <strong style="color:var(--ui-danger)">⚠️ 高风险操作警告：</strong>开启严格白名单后，<strong>凡是未在下方「白名单 IP」中、且未在「例外端口」单独放行的所有连接与端口，内核 nftables 将一律直接拦截切断</strong>（包括已建立的连接、梯子代理、Docker 映射端口与 Ping）${d.is_master_host ? '，并同步封锁非白名单访问本网站面板与 Cloudflare 隧道' : ''}。<br>
            <strong>开启前请务必清楚自己在做什么</strong>：确认你当前 IP 已在白名单内，且始终保有独立可访问本面板/网站的通道（切勿仅依赖会被拦截的主力梯子），否则存在彻底失联风险！
          </div>
        </div>
        <div class="strict-switch-box">
          <strong style="font-size:12.5px;color:${fp.strict_whitelist ? 'var(--ui-ok)' : 'var(--ui-text-2)'}">${fp.strict_whitelist ? '已开启' : '已关闭'}</strong>
          <label class="switch">
            <input type="checkbox" id="ndStrict" ${fp.strict_whitelist ? 'checked' : ''} ${locked ? 'disabled' : ''}>
            <span class="slider"></span>
          </label>
        </div>
      </div>
      ${d.is_master_host ? `
      <div class="compact-panel" style="margin-bottom:10px">
        <div class="compact-toolbar" style="padding:8px 12px">
          <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
            <span class="title">🌐 网站面板 / Cloudflare 隧道严格白名单</span>
            <span class="badge ${d.web_strict_whitelist ? 'ok' : 'warn'}">${d.web_strict_whitelist ? '已开启 · 隧道/反代仅放行白名单 IP' : '未开启 · 隧道入口暂不拦截非白名单 IP'}</span>
          </div>
          <label class="switch" title="控制 Cloudflare 隧道与反代访问的严格白名单拦截">
            <input type="checkbox" id="ndWebStrict" ${d.web_strict_whitelist ? 'checked' : ''}>
            <span class="slider"></span>
          </label>
        </div>
      </div>` : ''}
      <div class="strict-lock-wrap">
        <div class="strict-lock-body ${fp.strict_whitelist ? '' : 'is-locked'}">
          <div class="compact-panel">
            <div class="compact-toolbar">
              <div>
                <span class="title">🌐 允许任意 IP 访问的端口 (${strictPorts.length})</span>
                <span class="muted" style="font-size:11.5px;margin-left:8px">100% 由你亲手管理：仅列表中的端口允许任意非黑名单 IP 访问（开网站/开梯子均不会自动写入此处）</span>
              </div>
              ${!locked ? `<button id="btnAddStrictPort" class="btn sm primary" ${fp.strict_whitelist ? '' : 'disabled'}>＋ 添加任意 IP 端口</button>` : ''}
            </div>
            ${strictPorts.length === 0 ? `<div class="muted" style="padding:12px 14px;font-size:12px;text-align:center">暂无任意 IP 例外端口（严格白名单模式下，网站与梯子均不会自动放行，全部由你在此亲手添加和管理）</div>` : `
            <div class="table-wrap"><table class="table">
              <thead><tr><th>协议 / IP 栈</th><th>端口</th><th>放行范围</th><th>来源</th><th>备注</th><th>操作</th></tr></thead>
              <tbody>${strictPorts.map((p, idx) => {
                const { proto, portTxt } = fmtPortLabel(p);
                return `<tr>
                  <td class="mono">${esc(proto)}${fmtIPFamilyBadge(p.ip_family)}</td>
                  <td class="mono"><strong>${esc(portTxt)}</strong></td>
                  <td><span class="badge ok">任意 IP（黑名单除外）</span></td>
                  <td><span class="badge ${(p.source === 'proxy' || p.source === 'site') ? 'accent' : ''}">${p.source === 'proxy' ? '代理自动（梯子）' : (p.source === 'site' ? '🌐 网站自动（Caddy）' : '手动添加')}</span></td>
                  <td class="muted">${esc(p.remark || '-')}</td>
                  <td>${(p.source === 'proxy' || p.source === 'site')
                    ? `<span class="muted" style="font-size:11.5px">${p.source === 'site' ? '随网站启停' : '随代理启停'}</span>`
                    : `<div class="btn-row">
                        <button class="btn sm nd-sp-edit" data-spidx="${idx}" ${locked || !fp.strict_whitelist ? 'disabled' : ''}>编辑</button>
                        <button class="btn sm danger nd-sp-del" data-spidx="${idx}" ${locked || !fp.strict_whitelist ? 'disabled' : ''}>删除</button>
                      </div>`}</td>
                </tr>`;
              }).join('')}</tbody>
            </table></div>`}
          </div>

          <div class="compact-panel">
            <div class="compact-toolbar">
              <div>
                <span class="title">本机专属白名单 (${nodeWL.length})</span>
                <span class="muted" style="font-size:11.5px;margin-left:8px">仅对当前机器「${esc(node.alias || nodeID)}」生效</span>
              </div>
              ${!locked ? `<div class="btn-row">
                ${curIP ? `<button id="btnAddSelfNodeWL" class="btn sm" ${fp.strict_whitelist ? '' : 'disabled'}>🛡️ 加白当前 IP</button>` : ''}
                <button id="btnAddNodeWL" class="btn sm primary" ${fp.strict_whitelist ? '' : 'disabled'}>＋ 添加本机白名单</button>
              </div>` : ''}
            </div>
            <div class="table-wrap"><table class="table">
              <thead><tr><th>允许的 IP / 网段</th><th>原有标识</th><th>剩余时长</th><th>备注</th><th>操作</th></tr></thead>
              <tbody>${nodeWL.length === 0 ? `<tr><td colspan="5" class="muted" style="text-align:center;padding:14px">暂无本机专属白名单（已自动继承下方全局白名单）</td></tr>` : nodeWL.map(w => `
                <tr>
                  <td class="mono" style="font-weight:600">${esc(w.cidr)} ${wlEntryKindTags(w.cidr, w.entry_type || 'static')}</td>
                  <td>${wlOriginBadge(w)}</td>
                  <td>${wlExpiryBadge(w.expires_at)}</td>
                  <td>${renderEditableRemarkCell(w, locked || !fp.strict_whitelist)}</td>
                  <td><div class="btn-row" style="gap:5px">
                    <button class="btn sm nd-wl-edit" data-id="${w.id}" ${locked || !fp.strict_whitelist ? 'disabled' : ''}>编辑</button>
                    <button class="btn sm danger nd-wl-del" data-id="${w.id}" ${locked || !fp.strict_whitelist ? 'disabled' : ''}>删除</button>
                  </div></td>
                </tr>`).join('')}
              </tbody>
            </table></div>
          </div>

          <div class="compact-panel">
            <div class="compact-toolbar">
              <div>
                <span class="title">自动继承的全局白名单（组内互信 ${meshNodes.length} + 全局手动 ${globalWL.length}）</span>
                <span class="muted" style="font-size:11.5px;margin-left:8px">与网站安全防护及全集群共享</span>
              </div>
              <button id="btnJumpGlobalWL" class="btn sm" ${fp.strict_whitelist ? '' : 'disabled'}>前往全局白名单 ›</button>
            </div>
            <div class="table-wrap"><table class="table">
              <thead><tr><th>类型</th><th>IP / 网段</th><th>剩余时长</th><th>说明</th></tr></thead>
              <tbody>
                ${meshNodes.map(m => `<tr><td><span class="badge accent">组内机器</span></td><td class="mono">${esc([m.public_ipv4, m.mesh_ip].filter(Boolean).join(' · ') || '-')}</td><td><span class="badge ok">自动互信</span></td><td class="muted">${esc(m.alias || m.node_id)}</td></tr>`).join('')}
                ${globalWL.map(w => `<tr><td>${wlOriginBadge(w)}</td><td class="mono">${esc(w.cidr)}</td><td>${wlExpiryBadge(w.expires_at)}</td><td class="muted">${esc(w.remark || '-')}</td></tr>`).join('')}
                ${meshNodes.length === 0 && globalWL.length === 0 ? `<tr><td colspan="4" class="muted" style="text-align:center;padding:12px">暂无全局白名单</td></tr>` : ''}
              </tbody>
            </table></div>
          </div>
        </div>

        ${!fp.strict_whitelist ? `
          <div class="strict-lock-overlay">
            <div class="strict-lock-card">
              <h4>🔒 严格白名单已关闭（高风险功能）</h4>
              <p>关闭状态下，本机按「端口管理」的安全组规则放行已登记业务端口并拦截黑名单 IP；下方白名单与例外端口锁定保护中。</p>
              <p style="color:var(--ui-danger);font-weight:600">⚠️ 请务必了解你在做什么：开启后，不在白名单的 IP 和未在「例外端口」明确放行的端口（含梯子/网站/Docker）将一律直接拦截！</p>
              <p>开启前请确保：① 你自己已位于白名单中；② 你始终拥有对本面板/网站的备用访问通道（切勿仅靠这台机器的梯子访问面板），否则有彻底失联风险。</p>
              ${curIP ? `<div style="margin-bottom:12px"><span class="badge ${curIsWL ? 'ok' : 'warn'}">${curIsWL ? `✓ 你当前 IP (${esc(curIP)}) 已在白名单中，可安全开启` : `⚠️ 你当前 IP (${esc(curIP)}) 尚未加白，建议先加白再开启`}</span></div>` : ''}
              <div class="btn-row" style="justify-content:center">
                ${curIP && !curIsWL && !locked ? `<button id="btnOverlayWhitelistSelf" class="btn sm">🛡️ 先加白当前 IP</button>` : ''}
                ${!locked ? `<button id="btnOverlayEnableStrict" class="btn sm primary">立即开启严格白名单</button>` : ''}
              </div>
            </div>
          </div>` : ''}
      </div>
    ` : `
      <div id="fwNodeRulesHost"><div class="muted" style="padding:12px">正在加载规则与安全日志...</div></div>
    `}
  `;

  if (isPending) {
    const cdEl = document.getElementById('fwCountdownVal');
    const targetEnd = deadlineMs > Date.now() ? deadlineMs : (Date.now() + 60000);
    const tick = () => {
      const rem = Math.max(0, Math.ceil((targetEnd - Date.now()) / 1000));
      if (cdEl) cdEl.textContent = `${rem}s`;
      if (rem <= 0) { stopCountdown(); setTimeout(() => reload(), 1500); }
    };
    tick();
    setCountdownTimer(setInterval(tick, 1000));
    const btnCommit = document.getElementById('btnFWCommit');
    if (btnCommit) btnCommit.onclick = async () => {
      try { await api(`/api/firewall/nodes/${encodeURIComponent(nodeID)}/commit`, { method: 'POST' }); toast('已确认规则生效，看门狗已解除', 'ok'); reload(); }
      catch (err) { toast(err.message, 'err'); }
    };
    const btnRB = document.getElementById('btnFWRollback');
    if (btnRB) btnRB.onclick = async () => {
      try { await api(`/api/firewall/nodes/${encodeURIComponent(nodeID)}/rollback`, { method: 'POST' }); toast('已立即回滚', 'ok'); reload(); }
      catch (err) { toast(err.message, 'err'); }
    };
  }

  const runPreflight = async () => {
    const outBox = document.getElementById('fwPreflightResult');
    if (outBox) { outBox.className = 'callout-warn'; outBox.innerHTML = '⏳ 正在执行 <code>nft -c -f -</code> 语法预检...'; }
    try {
      const res = await api(`/api/firewall/nodes/${encodeURIComponent(nodeID)}/preflight`, { method: 'POST' });
      if (outBox) {
        outBox.className = res.ok ? 'callout-ok' : 'callout-danger';
        outBox.innerHTML = res.ok
          ? '✅ <strong>预检通过 (nft -c 返回 0)</strong>：规则语法与内核 nftables 完全兼容。'
          : `❌ <strong>预检未通过</strong>：<div class="code-box" style="margin-top:6px;font-size:11.5px">${esc(res.error || '未知错误')}</div>`;
      }
    } catch (err) {
      if (outBox) { outBox.className = 'callout-danger'; outBox.innerHTML = `❌ 预检失败：${esc(err.message)}`; }
    }
  };
  document.getElementById('btnFWPreflight').onclick = runPreflight;
  const rulesHost = document.getElementById('fwNodeRulesHost');
  if (rulesHost) { await renderNodeRulesSecurityStyle(rulesHost, { nodeID, node, fp, fwRt, rulesetText: d.rendered_ruleset, runPreflight }); }

  document.getElementById('ndTakeover').onchange = async (e) => {
    try {
      const res = await api(`/api/firewall/nodes/${encodeURIComponent(nodeID)}/takeover`, { method: 'POST', json: { enabled: e.target.checked } });
      const imp = res && res.auto_imported ? `（已自动扫描并放行本机 ${res.auto_imported} 个已有公网端口）` : '';
      toast(e.target.checked ? `已开启防火墙接管${imp}` : '已解除接管', 'ok');
      await reload();
      scheduleFollowUpRefresh('fw-takeover', () => reload(), [1500, 4500]);
    } catch (err) { e.target.checked = !e.target.checked; toast(err.message, 'err'); }
  };

  const setStrictMode = async (enabled, revertEl) => {
    if (enabled) {
      const ok = confirm(
        `⚠️ 高风险确认：确定要对「${node.alias || nodeID}」开启严格白名单模式吗？\n\n` +
        `开启后，凡是不在白名单的 IP 和未在「例外端口」放行的所有端口（含梯子代理、网站、Docker）都将一律立即拦截！\n` +
        `请确认你已了解自己在做什么，并确保自己位于白名单或始终拥有访问本面板的备用通道，否则存在失联风险。\n` +
        `（开启后有 60 秒二次确认防失联回滚保护）`
      );
      if (!ok) {
        if (revertEl) revertEl.checked = false;
        return;
      }
    }
    try {
      await api(`/api/firewall/nodes/${encodeURIComponent(nodeID)}/strict`, { method: 'POST', json: { enabled } });
      toast(enabled ? '已开启严格白名单（请点击确认生效，60 秒未确认自动回滚）' : '已关闭严格白名单', 'ok');
      await reload();
      scheduleFollowUpRefresh('fw-strict', () => reload(), [1500, 4500]);
    } catch (err) {
      if (revertEl) revertEl.checked = !enabled;
      toast(err.message, 'err');
    }
  };
  const ndStrictEl = document.getElementById('ndStrict');
  if (ndStrictEl) ndStrictEl.onchange = (e) => setStrictMode(e.target.checked, e.target);
  const ndWebStrictEl = document.getElementById('ndWebStrict');
  if (ndWebStrictEl) ndWebStrictEl.onchange = async (e) => {
    try {
      await api('/api/security/strict', { method: 'POST', json: { enabled: e.target.checked } });
      toast(e.target.checked ? '已开启网站/隧道严格白名单（仅白名单 IP 可访问）' : '已关闭网站/隧道严格白名单', 'ok');
      reload();
    } catch (err) { e.target.checked = !e.target.checked; toast(err.message, 'err'); }
  };
  const btnOverlayEn = document.getElementById('btnOverlayEnableStrict');
  if (btnOverlayEn) btnOverlayEn.onclick = () => setStrictMode(true, null);
  const btnOverlayWL = document.getElementById('btnOverlayWhitelistSelf');
  if (btnOverlayWL && curIP) btnOverlayWL.onclick = async () => {
    try {
      await api('/api/firewall/whitelist', { method: 'POST', json: { scope: 'global', cidr: curIP, remark: '管理员当前 IP', is_protected: true } });
      toast(`已将 ${curIP} 加入全局白名单`, 'ok');
      reload();
    } catch (err) { toast(err.message, 'err'); }
  };

  const btnScanImp = document.getElementById('btnScanImportPorts');
  if (btnScanImp) {
    btnScanImp.onclick = async () => {
      const orig = btnScanImp.textContent;
      btnScanImp.disabled = true; btnScanImp.textContent = '扫描中...';
      try {
        const res = await api(`/api/firewall/nodes/${encodeURIComponent(nodeID)}/scan-import-ports`, { method: 'POST' });
        const cnt = res.added_count || 0;
        toast(cnt > 0 ? `✓ 已自动发现并导入 ${cnt} 个本机公网业务端口${fp.takeover_enabled ? '并热生效' : ''}` : '本机公网业务端口已全部在放行列表中，无需新增', 'ok');
        await reload();
        if (cnt > 0) scheduleFollowUpRefresh('fw-scan', () => reload(), [1800, 4500]);
      } catch (err) {
        btnScanImp.disabled = false; btnScanImp.textContent = orig;
        toast(err.message, 'err');
      }
    };
  }
  const btnCleanMuted = document.getElementById('btnCleanMutedPorts');
  if (btnCleanMuted) btnCleanMuted.onclick = () => openCleanMutedPortsModal(node.alias, nodeID, ports, portHealth, () => reload());
  const btnAddPort = document.getElementById('btnNodeAddPort');
  if (btnAddPort) btnAddPort.onclick = () => openPortRuleModal(node.alias, nodeID, ports, -1, null, () => reload());
  const btnQuickPreset = document.getElementById('btnQuickPortPreset');
  if (btnQuickPreset) btnQuickPreset.onclick = () => openQuickPortPresetsModal(node.alias, nodeID, ports, () => reload());

  container.querySelectorAll('.nd-port-edit').forEach(btn => {
    btn.onclick = () => openPortRuleModal(node.alias, nodeID, ports, Number(btn.dataset.pidx), null, () => reload());
  });
  container.querySelectorAll('.nd-port-del').forEach(btn => {
    btn.onclick = async () => {
      const idx = Number(btn.dataset.pidx);
      const nextManual = ports.filter((p, i) => p.source !== 'proxy' && p.source !== 'system' && p.source !== 'site' && i !== idx);
      try {
        await api(`/api/firewall/nodes/${encodeURIComponent(nodeID)}/ports`, { method: 'POST', json: { ports: nextManual } });
        toast('已删除端口规则并同步生效', 'ok');
        reload();
      } catch (err) { toast(err.message, 'err'); }
    };
  });
  container.querySelectorAll('[data-lp-port]').forEach(badge => {
    badge.onclick = () => {
      const proto = badge.dataset.lpProto || 'tcp';
      const port = Number(badge.dataset.lpPort);
      const proc = badge.dataset.lpProc || '';
      const ip_family = badge.dataset.lpFamily || '';
      const existingIdx = ports.findIndex(p => p.source !== 'proxy' && p.source !== 'site' && (p.proto === proto || p.proto === 'both') && p.port === port && !p.port_end && (!ip_family || !p.ip_family || p.ip_family === ip_family));
      const isOpen = badge.dataset.lpOpen === '1';
      openPortRuleModal(node.alias, nodeID, ports, existingIdx, { proto, port, ip_family, action: isOpen ? 'drop' : 'accept', remark: proc ? `${proc}` : '' }, () => reload());
    };
  });

  const btnAddSP = document.getElementById('btnAddStrictPort');
  if (btnAddSP) btnAddSP.onclick = () => openStrictPortModal(node.alias, nodeID, strictPorts, -1, () => reload());
  container.querySelectorAll('.nd-sp-edit').forEach(btn => {
    btn.onclick = () => openStrictPortModal(node.alias, nodeID, strictPorts, Number(btn.dataset.spidx), () => reload());
  });
  container.querySelectorAll('.nd-sp-del').forEach(btn => {
    btn.onclick = async () => {
      const idx = Number(btn.dataset.spidx);
      const nextManual = strictPorts.filter((p, i) => p.source !== 'proxy' && i !== idx);
      try {
        await api(`/api/firewall/nodes/${encodeURIComponent(nodeID)}/strict-ports`, { method: 'POST', json: { ports: nextManual } });
        toast('已移除严格白名单例外端口', 'ok');
        reload();
      } catch (err) { toast(err.message, 'err'); }
    };
  });

  const btnAddNodeWL = document.getElementById('btnAddNodeWL');
  if (btnAddNodeWL) btnAddNodeWL.onclick = () => openAddWhitelistModal(nodeID, '本机专属', () => reload());
  const btnAddSelfNodeWL = document.getElementById('btnAddSelfNodeWL');
  if (btnAddSelfNodeWL && curIP) btnAddSelfNodeWL.onclick = async () => {
    try {
      await api('/api/firewall/whitelist', { method: 'POST', json: { scope: nodeID, cidr: curIP, remark: '当前访问 IP', is_protected: true } });
      toast(`已将 ${curIP} 加入本机白名单`, 'ok');
      reload();
    } catch (err) { toast(err.message, 'err'); }
  };
  const btnJumpGlobalWL = document.getElementById('btnJumpGlobalWL');
  if (btnJumpGlobalWL) btnJumpGlobalWL.onclick = () => navigateTo('firewall/whitelist');
  bindInlineRemarkEditors(container, nodeWL);
  container.querySelectorAll('.nd-wl-edit').forEach(b => {
    b.onclick = () => {
      const rec = nodeWL.find(x => String(x.id) === String(b.dataset.id));
      if (rec) openEditWhitelistExpiryModal(rec, () => reload());
    };
  });
  container.querySelectorAll('.nd-wl-del').forEach(b => {
    b.onclick = async () => {
      try { await api(`/api/firewall/whitelist?id=${b.dataset.id}`, { method: 'DELETE' }); toast('已删除本机白名单', 'ok'); reload(); }
      catch (err) { toast(err.message, 'err'); }
    };
  });
  bindThreatQuickActions(container);
}
