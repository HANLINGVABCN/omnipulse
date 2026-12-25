import { api, closeModal, esc, showModal, toast } from '../../api.js?v=81';
import { fmtArchiveTime, fmtBLReasonShort } from './state.js?v=108';

let archPage = 1;
let archPageSize = 60;
let archQuery = '';
let archGroup = ''; // '' | 'auto' | 'manual'
let archStatus = ''; // '' | 'active' | 'inactive' | 'repeat'
let archReasons = new Set();


export function openArchiveRebanModal({ title, scopeDesc, initialTTL = 168, onSubmit }) {
  const card = showModal(`
    <h3>🚫 ${esc(title || '从历史留档重新拉黑')}</h3>
    <div class="muted" style="font-size:12px;margin-bottom:10px">${scopeDesc}</div>
    <div class="form-row">
      <label>重新封禁时长</label>
      <select id="archRebanTTL" class="input">
        <option value="24" ${initialTTL === 24 ? 'selected' : ''}>⏱️ 临时 · 24 小时 (1 天)</option>
        <option value="72" ${initialTTL === 72 ? 'selected' : ''}>⏱️ 临时 · 72 小时 (3 天)</option>
        <option value="168" ${initialTTL === 168 ? 'selected' : ''}>⏱️ 临时 · 168 小时 (7 天 · 推荐)</option>
        <option value="720" ${initialTTL === 720 ? 'selected' : ''}>⏱️ 临时 · 720 小时 (30 天)</option>
        <option value="custom">⏱️ 自定义小时数...</option>
        <option value="0" ${initialTTL === 0 ? 'selected' : ''}>♾️ 永久封禁</option>
      </select>
    </div>
    <div class="form-row hidden" id="archRebanCustomRow">
      <label>自定义临时封禁小时数（1 ~ 8760）</label>
      <input id="archRebanCustomH" type="number" min="1" max="8760" class="input mono" value="168">
    </div>
    <div class="form-row">
      <label>归类标签</label>
      <select id="archRebanReasonSel" class="input">
        <option value="manual">✍️ 手动封禁 · 单个拉黑</option>
        <option value="batch_import">📥 手动封禁 · 批量导入</option>
        <option value="custom">🏷️ 自定义手动标签...</option>
      </select>
    </div>
    <div class="form-row hidden" id="archRebanReasonRow">
      <label>自定义手动标签</label>
      <input id="archRebanReasonInp" class="input mono" placeholder="如 repeat_offender / archive_reban">
    </div>
    <div class="muted" style="font-size:11.5px;margin-top:6px">提示：重新拉黑会自动跳过白名单、DDNS 与本机/节点保护池，并同步至全网节点防火墙。</div>
    <div class="btn-row" style="justify-content:flex-end;margin-top:12px">
      <button type="button" class="btn" id="archRebanCancel">取消</button>
      <button type="button" class="btn danger" id="archRebanRun">确认重新拉黑</button>
    </div>
  `);
  const ttlSel = card.querySelector('#archRebanTTL');
  const customRow = card.querySelector('#archRebanCustomRow');
  const rsnSel = card.querySelector('#archRebanReasonSel');
  const rsnRow = card.querySelector('#archRebanReasonRow');
  ttlSel.onchange = () => customRow.classList.toggle('hidden', ttlSel.value !== 'custom');
  rsnSel.onchange = () => rsnRow.classList.toggle('hidden', rsnSel.value !== 'custom');
  card.querySelector('#archRebanCancel').onclick = closeModal;
  card.querySelector('#archRebanRun').onclick = async () => {
    let ttlHours = 0;
    if (ttlSel.value === 'custom') {
      ttlHours = parseInt(card.querySelector('#archRebanCustomH').value, 10);
      if (!Number.isFinite(ttlHours) || ttlHours < 1 || ttlHours > 8760) {
        toast('请输入 1 ~ 8760 之间的有效小时数', 'err');
        return;
      }
    } else {
      ttlHours = parseInt(ttlSel.value, 10) || 0;
    }
    let newReason = rsnSel.value;
    if (newReason === 'custom') {
      newReason = card.querySelector('#archRebanReasonInp').value.trim();
      if (!newReason) {
        toast('请输入自定义标签名', 'err');
        return;
      }
    }
    const btn = card.querySelector('#archRebanRun');
    btn.disabled = true;
    btn.textContent = '正在重新拉黑并同步...';
    try {
      await onSubmit({ ttlHours, newReason });
      closeModal();
    } catch (err) {
      btn.disabled = false;
      btn.textContent = '确认重新拉黑';
      toast(err.message, 'err');
    }
  };
}


export async function renderBLArchivePane(host) {
  const reasonParam = Array.from(archReasons).join(',');
  const qs = new URLSearchParams({
    q: archQuery,
    group: archGroup,
    status: archStatus,
    reason: reasonParam,
    page: String(archPage),
    page_size: String(archPageSize),
  });
  const res = await api(`/api/firewall/blacklist/archive?${qs.toString()}`);
  const items = Array.isArray(res.items) ? res.items : [];
  const total = Number(res.total) || 0;
  const totalPages = Math.max(1, Math.ceil(total / archPageSize));
  if (archPage > totalPages) { archPage = totalPages; return renderBLArchivePane(host); }

  const st = res.stats || {
    total, active: 0, inactive: 0, repeat_offender: 0, by_reason: {},
    auto: { total: 0, permanent: 0, temp: 0, by_reason: {} },
    manual: { total: 0, permanent: 0, temp: 0, by_reason: {} },
  };
  const autoSt = st.auto || { total: 0, permanent: 0, temp: 0, by_reason: {} };
  const manualSt = st.manual || { total: 0, permanent: 0, temp: 0, by_reason: {} };
  const curGroupSt = archGroup === 'auto' ? autoSt : (archGroup === 'manual' ? manualSt : st);
  const byR = curGroupSt.by_reason || {};

  const tabArchEl = document.getElementById('blTabArchCnt');
  if (tabArchEl) tabArchEl.textContent = `(${(st.total ?? total).toLocaleString()})`;
  const tabPoolEl = document.getElementById('blTabPoolCnt');
  if (tabPoolEl && typeof st.active === 'number') tabPoolEl.textContent = `(${st.active.toLocaleString()})`;

  const expQs = new URLSearchParams();
  if (archGroup) expQs.set('group', archGroup);
  if (archStatus) expQs.set('status', archStatus);
  if (reasonParam) expQs.set('reason', reasonParam);
  if (archQuery) expQs.set('q', archQuery);
  const archiveExportHref = `/api/firewall/blacklist/archive/export${expQs.toString() ? '?' + expQs.toString() : ''}`;
  const topExportLink = document.querySelector('a[href^="/api/firewall/blacklist/"]');
  if (topExportLink) {
    topExportLink.href = archiveExportHref;
    topExportLink.download = archGroup === 'auto' ? 'omnipulse-blacklist-archive-auto.txt' : (archGroup === 'manual' ? 'omnipulse-blacklist-archive-manual.txt' : 'omnipulse-blacklist-archive.txt');
  }

  let sourcePills = [];
  if (archGroup === 'auto') {
    sourcePills = [
      { key: 'honeypot_hit', label: '🍯 高危诱饵', cnt: byR.honeypot_hit || 0 },
      { key: 'port_scan', label: '🔍 高频扫端口', cnt: byR.port_scan || 0 },
      { key: 'cblock_auto', label: '🕸️ 网段聚合', cnt: byR.cblock_auto || 0 },
      { key: 'ssh_brute', label: '🔑 SSH爆破', cnt: byR.ssh_brute || 0 },
      { key: 'web_probe', label: '🌐 Web探测', cnt: byR.web_probe || 0 },
      { key: 'strict_drop', label: '🛡️ 严格撞击', cnt: byR.strict_drop || 0 },
      { key: 'cross_node', label: '🔁 跨节点', cnt: byR.cross_node || 0 },
      { key: 'jail', label: '🧩 自定义规则', cnt: byR.jail || 0 },
      { key: 'feed', label: '📡 威胁订阅', cnt: byR.feed || 0 },
      { key: 'web_security', label: '🔐 Web安全联动', cnt: byR.web_security || 0 },
    ].filter(p => p.cnt > 0 || archReasons.has(p.key));
  } else if (archGroup === 'manual') {
    const knownManual = new Set(['manual', 'batch_import']);
    sourcePills = [
      { key: 'manual', label: '✍️ 单个拉黑', cnt: byR.manual || 0 },
      { key: 'batch_import', label: '📥 批量导入', cnt: byR.batch_import || 0 },
    ];
    for (const [k, v] of Object.entries(byR)) {
      if (!knownManual.has(k) && v > 0) sourcePills.push({ key: k, label: `🏷️ ${k}`, cnt: v });
    }
    sourcePills = sourcePills.filter(p => p.key === 'manual' || p.key === 'batch_import' || p.cnt > 0 || archReasons.has(p.key));
  } else {
    sourcePills = [
      { key: 'honeypot_hit', label: '高危诱饵', cnt: byR.honeypot_hit || 0 },
      { key: 'port_scan', label: '高频扫端口', cnt: byR.port_scan || 0 },
      { key: 'cblock_auto', label: '网段聚合', cnt: byR.cblock_auto || 0 },
      { key: 'ssh_brute', label: 'SSH爆破', cnt: byR.ssh_brute || 0 },
      { key: 'web_probe', label: 'Web探测', cnt: byR.web_probe || 0 },
      { key: 'strict_drop', label: '严格撞击', cnt: byR.strict_drop || 0 },
      { key: 'cross_node', label: '跨节点', cnt: byR.cross_node || 0 },
      { key: 'jail', label: '自定义规则', cnt: byR.jail || 0 },
      { key: 'feed', label: '威胁订阅', cnt: byR.feed || 0 },
      { key: 'web_security', label: 'Web安全联动', cnt: byR.web_security || 0 },
      { key: 'manual', label: '单个拉黑', cnt: byR.manual || 0 },
      { key: 'batch_import', label: '批量导入', cnt: byR.batch_import || 0 },
    ].filter(p => p.cnt > 0 || archReasons.has(p.key));
  }

  const statusPills = [
    { key: '', label: '全部状态', cnt: st.total || 0 },
    { key: 'active', label: '🔴 当前在封', cnt: st.active || 0 },
    { key: 'inactive', label: '📦 已释放留档', cnt: st.inactive || 0 },
    { key: 'repeat', label: '🔥 惯犯 (≥2次)', cnt: st.repeat_offender || 0 },
  ];

  const groupLabel = archGroup === 'auto' ? '🤖 自动封禁' : (archGroup === 'manual' ? '✍️ 手动封禁' : '🌐 全部留档');
  const statusLabel = archStatus === 'active' ? '当前在封' : (archStatus === 'inactive' ? '已释放留档' : (archStatus === 'repeat' ? '惯犯≥2次' : ''));
  const descParts = [groupLabel];
  if (statusLabel) descParts.push(statusLabel);
  if (archReasons.size > 0) descParts.push(Array.from(archReasons).map(k => fmtBLReasonShort(k)).join(' + '));
  if (archQuery) descParts.push(`搜索 "${archQuery}"`);
  const filterSummary = descParts.join(' · ');

  host.innerHTML = `
    <div class="compact-panel">
      <div style="padding:8px 12px;border-bottom:1px solid var(--ui-border);font-size:12px;color:var(--ui-muted);display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;background:var(--ui-surface-2)">
        <span>🗄️ <strong>自动去重永久留档</strong>：凡被自动或手动封禁过的 IP / 网段均自动写入历史留档库（过期释放或手动解封不清除留档，不占用节点防火墙内存，百万级记录亦可极速检索与流式导出）。</span>
        <span class="mono" style="font-size:11.5px">累计留档 ${(st.total || 0).toLocaleString()} · 在封 ${(st.active || 0).toLocaleString()} · 已释放 ${(st.inactive || 0).toLocaleString()} · 惯犯 ${(st.repeat_offender || 0).toLocaleString()}</span>
      </div>
      <div class="bl-group-bar">
        <div class="bl-group-tabs">
          <button type="button" class="bl-group-tab ${archGroup === '' ? 'active' : ''}" data-arch-group="">
            <span>🌐 全部留档</span>
            <strong class="mono">${(st.total || 0).toLocaleString()}</strong>
            <span class="bl-group-sub">在封 ${(st.active || 0).toLocaleString()} · 已释放 ${(st.inactive || 0).toLocaleString()}</span>
          </button>
          <button type="button" class="bl-group-tab ${archGroup === 'auto' ? 'active' : ''}" data-arch-group="auto">
            <span>🤖 自动封禁</span>
            <strong class="mono">${(autoSt.total || 0).toLocaleString()}</strong>
            <span class="bl-group-sub">含曾永久 ${(autoSt.permanent || 0).toLocaleString()}</span>
          </button>
          <button type="button" class="bl-group-tab ${archGroup === 'manual' ? 'active' : ''}" data-arch-group="manual">
            <span>✍️ 手动封禁</span>
            <strong class="mono">${(manualSt.total || 0).toLocaleString()}</strong>
            <span class="bl-group-sub">含曾永久 ${(manualSt.permanent || 0).toLocaleString()}</span>
          </button>
        </div>
        ${total > 0 ? `
        <div class="btn-row" style="gap:6px;flex-wrap:wrap">
          <a class="btn sm" href="${archiveExportHref}" download>📤 导出当前筛选</a>
          <button type="button" id="btnArchRebanFiltered" class="btn sm primary" title="将当前筛选命中的所有历史留档 IP 重新加入生效黑名单（自动跳过白名单与保护池）">🚫 重新拉黑当前筛选 (${total.toLocaleString()} 条)</button>
          ${(archGroup || archStatus || archReasons.size > 0 || archQuery) ? `<button type="button" id="btnArchDelFiltered" class="btn sm danger" title="仅从历史留档库中移除当前筛选记录，不影响生效中黑名单">🗑️ 清除当前筛选留档</button>` : ''}
        </div>` : ''}
      </div>
      <div class="bl-filter-pills" style="border-bottom:1px dashed var(--ui-border)">
        ${statusPills.map(p => `<button type="button" class="bl-pill arch-status-pill ${archStatus === p.key ? 'active' : ''}" data-status="${esc(p.key)}">${esc(p.label)} <span class="cnt">${p.cnt.toLocaleString()}</span></button>`).join('')}
        ${sourcePills.length > 0 ? `<span style="width:1px;height:18px;background:var(--ui-border);margin:0 4px;align-self:center"></span>` : ''}
        ${sourcePills.map(p => `<button type="button" class="bl-pill arch-reason-pill ${archReasons.has(p.key) ? 'active' : ''}" data-reason="${esc(p.key)}">${esc(p.label)} <span class="cnt">${p.cnt.toLocaleString()}</span></button>`).join('')}
      </div>
      <div class="compact-toolbar" style="flex-wrap:wrap;gap:6px;padding:8px 12px">
        <div class="btn-row" style="flex-wrap:wrap;gap:6px">
          <input id="archSearchInp" class="input mono" style="width:220px;padding:4px 8px;font-size:12px" value="${esc(archQuery)}" placeholder="搜索历史 IP / CIDR / 原因 (回车)...">
          <button type="button" id="btnArchSearch" class="btn sm">查</button>
          ${(archQuery || archStatus || archReasons.size > 0 || archGroup) ? `<button type="button" id="btnArchReset" class="btn sm">重置筛选</button>` : ''}
        </div>
        <div class="btn-row" style="flex-wrap:wrap;gap:6px">
          <label class="inline-field" style="font-size:12px;cursor:pointer;font-weight:600"><input type="checkbox" id="archCheckAll"> 全选 <span class="mono muted">(命中 ${total.toLocaleString()} 条)</span></label>
          <select id="archPageSizeSel" class="input" style="width:auto;padding:3px 6px;font-size:12px">
            ${[60, 120, 240, 500].map(n => `<option value="${n}" ${archPageSize === n ? 'selected' : ''}>${n} 条/页</option>`).join('')}
          </select>
        </div>
      </div>

      <div id="archBatchBar" class="bl-batch-bar hidden">
        <span>已选中 <strong id="archSelCnt" class="mono">0</strong> 项</span>
        <button type="button" id="btnArchSelectAllFiltered" class="btn sm hidden">☑ 勾选当前筛选全部 ${total.toLocaleString()} 条</button>
        <button type="button" id="btnArchBatchReban" class="btn sm primary">🚫 批量重新拉黑</button>
        <button type="button" id="btnArchBatchDel" class="btn sm danger">🗑️ 批量删留档</button>
        <button type="button" id="btnArchBatchClear" class="btn sm">取消</button>
      </div>

      ${items.length === 0
        ? `<div class="muted" style="padding:28px;text-align:center">暂无匹配的历史黑名单留档</div>`
        : `<div class="table-wrap"><table class="compact-table">
            <thead><tr>
              <th style="width:28px"></th>
              <th>IP / 网段</th>
              <th>留档状态</th>
              <th>最近原因</th>
              <th>封禁 / 命中</th>
              <th>首次封禁</th>
              <th>最近封禁 / 释放</th>
              <th style="width:126px">操作</th>
            </tr></thead>
            <tbody>
              ${items.map(it => {
                const statusBadge = it.currently_active
                  ? `<span class="badge danger">🔴 生效中</span>`
                  : (it.last_removed_reason === 'expired'
                    ? `<span class="badge">📦 已过期释放</span>`
                    : `<span class="badge">📦 已解封留档</span>`);
                const permTag = it.was_permanent ? ` <span class="badge warn" title="该 IP 曾被设为永久封禁">曾永久</span>` : '';
                const repeatBadge = (it.ban_count || 1) >= 2
                  ? `<span class="badge accent" title="历史被封禁 ${it.ban_count} 次，累计触发 ${it.total_hits || 1} 次">${it.ban_count} 次 · ${it.total_hits || 1} 击</span>`
                  : `<span class="mono muted">${it.ban_count || 1} 次 / ${it.total_hits || 1} 击</span>`;
                return `
                  <tr data-cidr="${esc(it.cidr)}">
                    <td><input type="checkbox" class="arch-chk" value="${esc(it.cidr)}"></td>
                    <td class="mono" style="font-weight:600">${esc(it.cidr)}</td>
                    <td>${statusBadge}${permTag}</td>
                    <td>${esc(fmtBLReasonShort(it.last_reason))}</td>
                    <td>${repeatBadge}</td>
                    <td class="mono muted" style="font-size:11.5px">${esc(fmtArchiveTime(it.first_banned_at))}</td>
                    <td class="mono muted" style="font-size:11.5px">
                      <div>封：${esc(fmtArchiveTime(it.last_banned_at))}</div>
                      ${!it.currently_active && it.last_removed_at ? `<div>释：${esc(fmtArchiveTime(it.last_removed_at))}</div>` : ''}
                    </td>
                    <td>
                      <div class="btn-row" style="gap:4px">
                        <button type="button" class="btn sm primary arch-reban" title="重新拉黑并下发全网">${it.currently_active ? '续封' : '重拉黑'}</button>
                        <button type="button" class="btn sm danger arch-del" title="仅从历史留档中删除，不解封生效中规则">删档</button>
                      </div>
                    </td>
                  </tr>`;
              }).join('')}
            </tbody>
          </table></div>`}

      <div class="compact-toolbar" style="justify-content:space-between;padding:8px 12px;border-top:1px solid var(--ui-border)">
        <span class="muted" style="font-size:12px">当前筛选共 <strong class="mono">${total.toLocaleString()}</strong> 条留档 · 第 <strong class="mono">${archPage} / ${totalPages}</strong> 页</span>
        <div class="btn-row" style="gap:5px">
          <button type="button" id="btnArchFirst" class="btn sm" ${archPage <= 1 ? 'disabled' : ''}>首页</button>
          <button type="button" id="btnArchPrev" class="btn sm" ${archPage <= 1 ? 'disabled' : ''}>上一页</button>
          <input id="archPageJump" type="number" min="1" max="${totalPages}" value="${archPage}" class="input mono" style="width:62px;padding:3px 6px;font-size:12px;text-align:center">
          <button type="button" id="btnArchNext" class="btn sm" ${archPage >= totalPages ? 'disabled' : ''}>下一页</button>
          <button type="button" id="btnArchLast" class="btn sm" ${archPage >= totalPages ? 'disabled' : ''}>末页</button>
        </div>
      </div>
    </div>
  `;

  const selected = new Set();
  let selectAllFiltered = false;
  const batchBar = host.querySelector('#archBatchBar');
  const selCntEl = host.querySelector('#archSelCnt');
  const selAllFiltBtn = host.querySelector('#btnArchSelectAllFiltered');
  const chkAll = host.querySelector('#archCheckAll');

  const syncSelUI = () => {
    const cnt = selectAllFiltered ? total : selected.size;
    selCntEl.textContent = cnt.toLocaleString();
    batchBar.classList.toggle('hidden', cnt === 0);
    if (selAllFiltBtn) {
      if (!selectAllFiltered && selected.size > 0 && total > items.length) {
        selAllFiltBtn.textContent = `☑ 勾选当前筛选全部 ${total.toLocaleString()} 条`;
        selAllFiltBtn.classList.remove('hidden');
      } else if (selectAllFiltered) {
        selAllFiltBtn.textContent = `✓ 已全选全部 ${total.toLocaleString()} 条（改为仅选本页）`;
        selAllFiltBtn.classList.remove('hidden');
      } else {
        selAllFiltBtn.classList.add('hidden');
      }
    }
  };
  if (selAllFiltBtn) selAllFiltBtn.onclick = () => { selectAllFiltered = !selectAllFiltered; syncSelUI(); };

  host.querySelectorAll('[data-arch-group]').forEach(btn => {
    btn.onclick = () => {
      const next = btn.dataset.archGroup || '';
      if (next === archGroup) return;
      archGroup = next;
      archReasons.clear();
      archPage = 1;
      renderBLArchivePane(host);
    };
  });
  host.querySelectorAll('.arch-status-pill').forEach(btn => {
    btn.onclick = () => {
      const next = btn.dataset.status || '';
      archStatus = archStatus === next ? '' : next;
      archPage = 1;
      renderBLArchivePane(host);
    };
  });
  host.querySelectorAll('.arch-reason-pill').forEach(btn => {
    btn.onclick = () => {
      const k = btn.dataset.reason || '';
      if (!k) archReasons.clear();
      else if (archReasons.has(k)) archReasons.delete(k);
      else archReasons.add(k);
      archPage = 1;
      renderBLArchivePane(host);
    };
  });

  const runSearch = () => { archQuery = host.querySelector('#archSearchInp').value.trim(); archPage = 1; renderBLArchivePane(host); };
  host.querySelector('#btnArchSearch').onclick = runSearch;
  host.querySelector('#archSearchInp').onkeydown = (e) => { if (e.key === 'Enter') runSearch(); };
  const btnReset = host.querySelector('#btnArchReset');
  if (btnReset) btnReset.onclick = () => { archQuery = ''; archGroup = ''; archStatus = ''; archReasons.clear(); archPage = 1; renderBLArchivePane(host); };
  host.querySelector('#archPageSizeSel').onchange = (e) => { archPageSize = Number(e.target.value) || 60; archPage = 1; renderBLArchivePane(host); };
  host.querySelector('#btnArchFirst').onclick = () => { archPage = 1; renderBLArchivePane(host); };
  host.querySelector('#btnArchPrev').onclick = () => { archPage = Math.max(1, archPage - 1); renderBLArchivePane(host); };
  host.querySelector('#btnArchNext').onclick = () => { archPage = Math.min(totalPages, archPage + 1); renderBLArchivePane(host); };
  host.querySelector('#btnArchLast').onclick = () => { archPage = totalPages; renderBLArchivePane(host); };
  host.querySelector('#archPageJump').onchange = (e) => {
    archPage = Math.min(totalPages, Math.max(1, parseInt(e.target.value, 10) || 1));
    renderBLArchivePane(host);
  };

  host.querySelectorAll('.arch-chk').forEach(chk => {
    chk.onchange = () => {
      if (chk.checked) selected.add(chk.value);
      else { selected.delete(chk.value); selectAllFiltered = false; }
      syncSelUI();
    };
  });
  chkAll.onchange = () => {
    selectAllFiltered = chkAll.checked && total > 0;
    host.querySelectorAll('.arch-chk').forEach(chk => {
      chk.checked = chkAll.checked;
      if (chk.checked) selected.add(chk.value);
      else selected.delete(chk.value);
    });
    syncSelUI();
  };
  host.querySelector('#btnArchBatchClear').onclick = () => { selectAllFiltered = false; chkAll.checked = false; chkAll.onchange(); };

  const btnRebanFilt = host.querySelector('#btnArchRebanFiltered');
  if (btnRebanFilt) {
    btnRebanFilt.onclick = () => {
      openArchiveRebanModal({
        title: `重新拉黑当前筛选（${total.toLocaleString()} 条）`,
        scopeDesc: `作用范围：<strong>${esc(filterSummary)}</strong> 共 <strong class="mono">${total.toLocaleString()}</strong> 条历史留档。`,
        initialTTL: 168,
        onSubmit: async ({ ttlHours, newReason }) => {
          const r = await api('/api/firewall/blacklist/archive/batch', {
            method: 'POST',
            json: { mode: 'reban_filter', q: archQuery, group: archGroup, status: archStatus, reason: reasonParam, ttl_hours: ttlHours, new_reason: newReason },
          });
          toast(`已重新拉黑 ${r.reban_count || 0} 条${r.skipped_protected ? `（跳过白名单/保护池 ${r.skipped_protected} 条）` : ''}`, 'ok');
          renderBLArchivePane(host);
        },
      });
    };
  }
  const btnDelFilt = host.querySelector('#btnArchDelFiltered');
  if (btnDelFilt) {
    btnDelFilt.onclick = async () => {
      if (!confirm(`⚠️ 确认仅从历史留档中清除「${filterSummary}」共 ${total.toLocaleString()} 条记录？（不会解封当前生效中的黑名单）`)) return;
      btnDelFilt.disabled = true;
      try {
        const r = await api('/api/firewall/blacklist/archive/batch', {
          method: 'POST',
          json: { mode: 'delete_filter', q: archQuery, group: archGroup, status: archStatus, reason: reasonParam },
        });
        toast(`已清理留档 ${r.deleted || 0} 条`, 'ok');
        archPage = 1;
        renderBLArchivePane(host);
      } catch (err) { btnDelFilt.disabled = false; toast(err.message, 'err'); }
    };
  }

  host.querySelector('#btnArchBatchReban').onclick = () => {
    const cnt = selectAllFiltered ? total : selected.size;
    if (!cnt) return;
    openArchiveRebanModal({
      title: selectAllFiltered ? `批量重新拉黑筛选全部 ${total.toLocaleString()} 条` : `批量重新拉黑已勾选的 ${selected.size} 条`,
      scopeDesc: selectAllFiltered
        ? `作用范围：<strong>${esc(filterSummary)}</strong> 全部 <strong class="mono">${total.toLocaleString()}</strong> 条记录。`
        : `作用范围：本页已勾选的 <strong class="mono">${selected.size}</strong> 条留档 IP / 网段。`,
      initialTTL: 168,
      onSubmit: async ({ ttlHours, newReason }) => {
        const payload = selectAllFiltered
          ? { mode: 'reban_filter', q: archQuery, group: archGroup, status: archStatus, reason: reasonParam, ttl_hours: ttlHours, new_reason: newReason }
          : { mode: 'reban_cidrs', cidrs: Array.from(selected), ttl_hours: ttlHours, new_reason: newReason };
        const r = await api('/api/firewall/blacklist/archive/batch', { method: 'POST', json: payload });
        toast(`已重新拉黑 ${r.reban_count || 0} 条${r.skipped_protected ? `（跳过保护池 ${r.skipped_protected} 条）` : ''}`, 'ok');
        renderBLArchivePane(host);
      },
    });
  };
  host.querySelector('#btnArchBatchDel').onclick = async () => {
    const cnt = selectAllFiltered ? total : selected.size;
    if (!cnt) return;
    if (!confirm(`⚠️ 确认从历史留档中删除这 ${cnt.toLocaleString()} 条记录？（不会影响当前生效中的封禁）`)) return;
    const payload = selectAllFiltered
      ? { mode: 'delete_filter', q: archQuery, group: archGroup, status: archStatus, reason: reasonParam }
      : { mode: 'delete_cidrs', cidrs: Array.from(selected) };
    try {
      const r = await api('/api/firewall/blacklist/archive/batch', { method: 'POST', json: payload });
      toast(`已从留档删除 ${r.deleted || 0} 条`, 'ok');
      renderBLArchivePane(host);
    } catch (err) { toast(err.message, 'err'); }
  };

  host.querySelectorAll('.arch-reban').forEach(b => {
    b.onclick = () => {
      const tr = b.closest('tr[data-cidr]');
      if (!tr) return;
      const cidr = tr.dataset.cidr;
      openArchiveRebanModal({
        title: `重新拉黑 · ${cidr}`,
        scopeDesc: `将历史留档 <strong class="mono">${esc(cidr)}</strong> 重新加入全网生效黑名单。`,
        initialTTL: 168,
        onSubmit: async ({ ttlHours, newReason }) => {
          const r = await api('/api/firewall/blacklist/archive/batch', {
            method: 'POST',
            json: { mode: 'reban_cidrs', cidrs: [cidr], ttl_hours: ttlHours, new_reason: newReason },
          });
          if (r.skipped_protected > 0 && !r.reban_count) {
            toast(`${cidr} 当前受白名单或保护池保护，已跳过拉黑`, 'err');
          } else {
            toast(`已重新拉黑 ${cidr} 并同步全网`, 'ok');
          }
          renderBLArchivePane(host);
        },
      });
    };
  });
  host.querySelectorAll('.arch-del').forEach(b => {
    b.onclick = async () => {
      const tr = b.closest('tr[data-cidr]');
      if (!tr || b.disabled) return;
      const cidr = tr.dataset.cidr;
      if (!confirm(`确认从历史留档中删除 ${cidr}？（仅删留档记录，不会解封当前生效规则）`)) return;
      b.disabled = true;
      try {
        await api('/api/firewall/blacklist/archive/batch', { method: 'POST', json: { mode: 'delete_cidrs', cidrs: [cidr] } });
        toast(`已从留档删除 ${cidr}`, 'ok');
        renderBLArchivePane(host);
      } catch (err) { b.disabled = false; toast(err.message, 'err'); }
    };
  });
}

