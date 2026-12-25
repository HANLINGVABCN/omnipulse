import { api, esc, toast } from '../../api.js?v=81';
import { fmtShortTime, fmtThreatAction, fmtThreatCat, ipv4ToCBlock } from './state.js?v=108';

let fwEvState = { page: 1, pageSize: 50, cats: new Set(), q: '' };

export function bindThreatQuickActions(container) {
  container.querySelectorAll('.ev-ban-ip').forEach(b => {
    b.onclick = async () => {
      if (b.disabled) return;
      b.disabled = true; b.textContent = '...';
      try {
        await api('/api/firewall/blacklist', { method: 'POST', json: { cidr: b.dataset.ip, ttl_hours: 168, reason: 'manual' } });
        b.textContent = '✓ 已拉黑'; b.classList.remove('danger');
        toast(`已全网拉黑 ${b.dataset.ip} (7天)`, 'ok');
      } catch (err) { b.disabled = false; b.textContent = '拉黑'; toast(err.message, 'err'); }
    };
  });
  container.querySelectorAll('.ev-ban-24').forEach(b => {
    b.onclick = async () => {
      if (b.disabled) return;
      b.disabled = true; b.textContent = '...';
      try {
        await api('/api/firewall/blacklist', { method: 'POST', json: { cidr: b.dataset.cidr, ttl_hours: 168, reason: 'cblock_auto' } });
        b.textContent = '✓ 已封/24';
        toast(`已整段封禁 ${b.dataset.cidr} (7天)`, 'ok');
      } catch (err) { b.disabled = false; b.textContent = '封/24'; toast(err.message, 'err'); }
    };
  });
  container.querySelectorAll('.ev-wl-ip').forEach(b => {
    b.onclick = async () => {
      if (b.disabled) return;
      b.disabled = true; b.textContent = '...';
      try {
        await api('/api/firewall/whitelist', { method: 'POST', json: { scope: 'global', cidr: b.dataset.ip, remark: '威胁日志加白', is_protected: true } });
        b.textContent = '✓ 已加白';
        toast(`已将 ${b.dataset.ip} 加入永不封禁白名单`, 'ok');
      } catch (err) { b.disabled = false; b.textContent = '加白'; toast(err.message, 'err'); }
    };
  });
}


export async function renderThreatEventsWorkbench(host, opts = {}) {
  const nodeID = opts.nodeID || '';
  const st = opts.state || fwEvState;
  if (!(st.cats instanceof Set)) st.cats = new Set();
  const catParam = st.cats.size > 0 ? Array.from(st.cats).join(',') : 'all';
  const qs = new URLSearchParams({
    page: String(st.page || 1),
    page_size: String(st.pageSize || 50),
    category: catParam,
    q: st.q || '',
  });
  if (nodeID) qs.set('node_id', nodeID);
  const evRes = await api(`/api/firewall/events?${qs.toString()}`);
  const events = Array.isArray(evRes.items) ? evRes.items : [];
  const total = Number(evRes.total) || 0;
  const stats = evRes.stats || {};
  const pageSize = Number(st.pageSize) || 50;
  const totalPages = Math.max(1, Math.ceil(total / pageSize));
  if (st.page > totalPages) { st.page = totalPages; return renderThreatEventsWorkbench(host, opts); }
  if (opts.onMeta) opts.onMeta({ total, stats });

  const cats = [
    ['all', '全部分类'], ['port_scan', '端口扫描'], ['honeypot_hit', '高危诱饵'],
    ['cblock_auto', 'C段扫段'], ['strict_drop', '严格撞击'], ['ssh_brute', 'SSH 爆破'],
    ['web_probe', 'Web 探测'], ['cross_node', '跨节点漫游'], ['custom_jail', '自定义规则'],
  ];

  host.innerHTML = `
    <div class="compact-panel">
      <div class="bl-filter-pills" id="fwEvCatPills" title="点击可多选分类筛选">
        ${cats.map(([v, l]) => {
          const isAct = v === 'all' ? st.cats.size === 0 : st.cats.has(v);
          return `<button class="bl-pill ${isAct ? 'active' : ''}" data-ev-cat="${esc(v)}">${esc(l)}</button>`;
        }).join('')}
        <span class="muted" style="font-size:11px;align-self:center;margin-left:auto">支持多选筛选</span>
      </div>
      <div class="compact-toolbar" style="flex-wrap:wrap;gap:6px;padding:8px 12px">
        <div class="btn-row" style="flex-wrap:wrap;flex:1;gap:6px">
          <input id="fwEvQInp" class="input mono" style="max-width:210px;height:28px;padding:4px 8px;font-size:12px" value="${esc(st.q || '')}" placeholder="搜索 IP / 端口 / 详情...">
          <button id="btnFwEvSearch" class="btn sm primary">筛选</button>
          ${st.cats.size > 0 || st.q ? `<button id="btnFwEvReset" class="btn sm">重置</button>` : ''}
        </div>
        <div class="btn-row" style="flex-wrap:wrap;gap:6px">
          <label class="inline-field" style="cursor:pointer;font-size:12px;font-weight:600"><input type="checkbox" id="fwEvChkAll"> 全选 <span class="mono muted">(全部 ${total.toLocaleString()} 条)</span></label>
          <select id="fwEvSizeSel" class="input" style="width:86px;padding:3px 6px;font-size:11.5px">
            <option value="50" ${pageSize === 50 ? 'selected' : ''}>50/页</option>
            <option value="100" ${pageSize === 100 ? 'selected' : ''}>100/页</option>
            <option value="200" ${pageSize === 200 ? 'selected' : ''}>200/页</option>
          </select>
          <button id="btnFwEvRefresh" class="btn sm" title="刷新列表">↻</button>
        </div>
      </div>
      <div class="bl-batch-bar hidden" id="fwEvBatchBar">
        <span id="fwEvSelSummary">已勾选 <strong id="fwEvSelRowCnt" class="mono">0</strong> 条（<strong id="fwEvSelIPCnt" class="mono">0</strong> 个独立 IP）</span>
        <div class="btn-row" style="flex-wrap:wrap">
          <button id="btnFwEvBatchBan7" class="btn sm danger">批量拉黑 (7天)</button>
          <button id="btnFwEvBatchBanPerm" class="btn sm danger">批量永久拉黑</button>
          <button id="btnFwEvBatchBan24" class="btn sm">批量封 /24</button>
          <button id="btnFwEvBatchWL" class="btn sm">批量加白</button>
          <button id="btnFwEvBatchCancel" class="btn sm">取消</button>
        </div>
      </div>
      <div class="bl-scroll-box" style="padding:0">
        <table class="table bl-compact-table">
          <thead><tr>
            <th style="width:28px"></th>
            <th>时间</th><th>来源 IP</th><th>分类</th>${nodeID ? '' : '<th>节点</th>'}<th>详情</th><th>处置</th><th>快捷操作</th>
          </tr></thead>
          <tbody>${events.length === 0 ? `<tr><td colspan="${nodeID ? 7 : 8}" class="muted" style="text-align:center;padding:24px">暂无匹配的威胁拦截记录</td></tr>` : events.map((e, idx) => {
            const c24 = ipv4ToCBlock(e.source_ip);
            return `<tr data-ev-idx="${idx}" data-ip="${esc(e.source_ip)}">
              <td><input type="checkbox" class="fw-ev-chk" data-ip="${esc(e.source_ip)}" data-c24="${esc(c24)}"></td>
              <td class="mono muted" style="font-size:11px;white-space:nowrap">${esc(fmtShortTime(e.occurred_at))}</td>
              <td class="mono" style="font-weight:600">${esc(e.source_ip)}</td>
              <td>${fmtThreatCat(e.category)}</td>
              ${nodeID ? '' : `<td class="mono muted" style="font-size:11px">${esc(e.node_id)}</td>`}
              <td style="max-width:300px;word-break:break-word">${esc(e.detail || '-')}</td>
              <td>${fmtThreatAction(e.action_taken)}</td>
              <td><div class="btn-row">
                <button class="btn sm danger ev-ban-ip" data-ip="${esc(e.source_ip)}">拉黑</button>
                ${c24 ? `<button class="btn sm ev-ban-24" data-cidr="${esc(c24)}">封/24</button>` : ''}
                <button class="btn sm ev-wl-ip" data-ip="${esc(e.source_ip)}">加白</button>
              </div></td>
            </tr>`;
          }).join('')}</tbody>
        </table>
      </div>
      <div class="compact-toolbar" style="border-top:1px solid var(--ui-border);border-bottom:none;padding:7px 12px;flex-wrap:wrap;gap:6px">
        <span class="muted" style="font-size:11.5px">共 <strong class="mono">${total.toLocaleString()}</strong> 条拦截记录 · 第 ${st.page} / ${totalPages} 页</span>
        <div class="btn-row" style="gap:4px">
          <button id="btnFwEvFirst" class="btn sm" ${st.page <= 1 ? 'disabled' : ''}>首页</button>
          <button id="btnFwEvPrev" class="btn sm" ${st.page <= 1 ? 'disabled' : ''}>‹ 上一页</button>
          <span class="muted" style="font-size:11.5px;display:inline-flex;align-items:center;gap:4px">
            第 <input id="fwEvPageJump" class="input mono" type="number" min="1" max="${totalPages}" value="${st.page}" style="width:52px;padding:2px 5px;font-size:11.5px;text-align:center"> / ${totalPages} 页
          </span>
          <button id="btnFwEvNext" class="btn sm" ${st.page >= totalPages ? 'disabled' : ''}>下一页 ›</button>
          <button id="btnFwEvLast" class="btn sm" ${st.page >= totalPages ? 'disabled' : ''}>末页</button>
        </div>
      </div>
    </div>
  `;

  const chkAll = host.querySelector('#fwEvChkAll');
  const batchBar = host.querySelector('#fwEvBatchBar');
  const summaryEl = host.querySelector('#fwEvSelSummary');
  let selectAllEvents = false;
  const getChecked = () => Array.from(host.querySelectorAll('.fw-ev-chk:checked'));
  const syncSel = () => {
    const chks = getChecked();
    if (selectAllEvents) {
      summaryEl.innerHTML = `✓ 已全选全部 <strong class="mono">${total.toLocaleString()}</strong> 条拦截记录（跨全部页）`;
      batchBar.classList.remove('hidden');
      return;
    }
    const uniqIPs = new Set(chks.map(c => c.dataset.ip).filter(Boolean));
    summaryEl.innerHTML = `已勾选 <strong class="mono">${chks.length}</strong> 条（<strong class="mono">${uniqIPs.size}</strong> 个独立 IP）`;
    batchBar.classList.toggle('hidden', chks.length === 0);
  };
  host.querySelectorAll('.fw-ev-chk').forEach(c => {
    c.onchange = () => {
      selectAllEvents = false;
      const all = host.querySelectorAll('.fw-ev-chk');
      chkAll.checked = all.length > 0 && Array.from(all).every(x => x.checked) && total <= events.length;
      syncSel();
    };
  });
  chkAll.onchange = () => {
    selectAllEvents = chkAll.checked && total > 0;
    host.querySelectorAll('.fw-ev-chk').forEach(c => { c.checked = chkAll.checked; });
    syncSel();
  };
  host.querySelector('#btnFwEvBatchCancel').onclick = () => { selectAllEvents = false; chkAll.checked = false; chkAll.onchange(); };

  const runEvBatchAction = async (action, label, btnSel) => {
    try {
      if (selectAllEvents) {
        const res = await api('/api/firewall/events/batch', { method: 'POST', json: { action, node_id: nodeID, category: catParam, q: st.q || '' } });
        getChecked().forEach(c => {
          const btn = c.closest('tr')?.querySelector(btnSel);
          if (btn) { btn.disabled = true; btn.textContent = label; btn.classList.remove('danger'); }
        });
        toast(action === 'whitelist'
          ? `已全选加白 ${res.count || 0} 个独立 IP`
          : `已全选处理 ${res.imported || 0} 项（跳过保护池 ${res.skipped_protected || 0} 项）`, 'ok');
        selectAllEvents = false; chkAll.checked = false; chkAll.onchange();
        return;
      }
      if (action === 'whitelist') {
        const ips = Array.from(new Set(getChecked().map(c => c.dataset.ip).filter(Boolean)));
        if (!ips.length) return;
        let ok = 0;
        for (const ip of ips) { try { await api('/api/firewall/whitelist', { method: 'POST', json: { scope: 'global', cidr: ip, remark: '威胁日志批量加白', is_protected: true } }); ok++; } catch {} }
        getChecked().forEach(c => { const btn = c.closest('tr')?.querySelector(btnSel); if (btn) { btn.disabled = true; btn.textContent = label; } });
        toast(`已批量加白 ${ok} 个 IP`, 'ok');
        chkAll.checked = false; chkAll.onchange();
        return;
      }
      const cidrs = Array.from(new Set(getChecked().map(c => action === 'ban_24' ? c.dataset.c24 : c.dataset.ip).filter(Boolean)));
      if (!cidrs.length) return;
      const ttlHours = action === 'ban_perm' ? 0 : 168;
      const res = await api('/api/firewall/blacklist/batch', { method: 'POST', json: { mode: 'import', cidrs, ttl_hours: ttlHours, reason: action === 'ban_24' ? 'cblock_auto' : 'manual' } });
      getChecked().forEach(c => {
        const btn = c.closest('tr')?.querySelector(btnSel);
        if (btn) { btn.disabled = true; btn.textContent = label; btn.classList.remove('danger'); }
      });
      toast(`已批量操作 ${res.imported || 0} 项（跳过保护池 ${res.skipped_protected || 0} 项）`, 'ok');
      chkAll.checked = false; chkAll.onchange();
    } catch (e) { toast(e.message, 'err'); }
  };
  host.querySelector('#btnFwEvBatchBan7').onclick = () => runEvBatchAction('ban_7d', '✓ 已拉黑', '.ev-ban-ip');
  host.querySelector('#btnFwEvBatchBanPerm').onclick = () => runEvBatchAction('ban_perm', '✓ 永久', '.ev-ban-ip');
  host.querySelector('#btnFwEvBatchBan24').onclick = () => runEvBatchAction('ban_24', '✓ 已封/24', '.ev-ban-24');
  host.querySelector('#btnFwEvBatchWL').onclick = () => runEvBatchAction('whitelist', '✓ 已加白', '.ev-wl-ip');

  host.querySelectorAll('[data-ev-cat]').forEach(btn => {
    btn.onclick = () => {
      const v = btn.dataset.evCat;
      if (v === 'all') st.cats.clear();
      else if (st.cats.has(v)) st.cats.delete(v);
      else st.cats.add(v);
      st.page = 1;
      renderThreatEventsWorkbench(host, opts);
    };
  });
  const applyFilter = () => {
    st.q = host.querySelector('#fwEvQInp').value.trim();
    st.page = 1;
    renderThreatEventsWorkbench(host, opts);
  };
  host.querySelector('#btnFwEvSearch').onclick = applyFilter;
  host.querySelector('#fwEvQInp').onkeydown = (e) => { if (e.key === 'Enter') applyFilter(); };
  const resetBtn = host.querySelector('#btnFwEvReset');
  if (resetBtn) resetBtn.onclick = () => { st.cats.clear(); st.q = ''; st.page = 1; renderThreatEventsWorkbench(host, opts); };
  host.querySelector('#fwEvSizeSel').onchange = (e) => { st.pageSize = Number(e.target.value) || 50; st.page = 1; renderThreatEventsWorkbench(host, opts); };
  host.querySelector('#btnFwEvRefresh').onclick = () => renderThreatEventsWorkbench(host, opts);
  host.querySelector('#btnFwEvFirst').onclick = () => { st.page = 1; renderThreatEventsWorkbench(host, opts); };
  host.querySelector('#btnFwEvPrev').onclick = () => { st.page = Math.max(1, st.page - 1); renderThreatEventsWorkbench(host, opts); };
  host.querySelector('#btnFwEvNext').onclick = () => { st.page = Math.min(totalPages, st.page + 1); renderThreatEventsWorkbench(host, opts); };
  host.querySelector('#btnFwEvLast').onclick = () => { st.page = totalPages; renderThreatEventsWorkbench(host, opts); };
  host.querySelector('#fwEvPageJump').onchange = (e) => { st.page = Math.min(totalPages, Math.max(1, parseInt(e.target.value, 10) || 1)); renderThreatEventsWorkbench(host, opts); };

  bindThreatQuickActions(host);
}


export async function renderBLEventsPane(host) {
  await renderThreatEventsWorkbench(host, {
    nodeID: '',
    state: fwEvState,
    onMeta: ({ total }) => {
      const el = document.getElementById('blTabEvCnt');
      if (el) el.textContent = `(${total.toLocaleString()})`;
    },
  });
}

