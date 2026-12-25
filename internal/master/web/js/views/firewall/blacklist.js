import { api, closeModal, esc, showModal, toast } from '../../api.js?v=81';
import { fmtBLReasonShort, fmtExpiryShort, fwState } from './state.js?v=108';
import { renderBLArchivePane } from './blacklist_archive.js?v=108';
import { renderBLEventsPane } from './blacklist_events.js?v=108';

let blPage = 1;
let blQuery = '';
let blGroup = 'auto'; // 'auto' | 'manual' | ''
let blReasons = new Set();
let blViewMode = 'grid';
let blPageSize = 60;


export function openAddBlacklistModal(onDone) {
  const card = showModal(`
    <h3>全网拉黑恶意 IP / CIDR</h3>
    <div class="form-row"><label>恶意 IP 或网段</label><input id="blCIDR" class="input mono" placeholder="如 45.33.32.156"></div>
    <div class="form-row"><label>封禁时长（小时，0 为永久）</label><input id="blTTL" class="input mono" type="number" value="24"></div>
    <div class="form-row"><label>封禁原因</label><input id="blReason" class="input" value="manual"></div>
    <div class="btn-row" style="justify-content:flex-end">
      <button class="btn" id="bCancel">取消</button>
      <button class="btn danger" id="bSave">立即全网封禁</button>
    </div>
  `);
  card.querySelector('#bCancel').onclick = closeModal;
  card.querySelector('#bSave').onclick = async () => {
    try {
      await api('/api/firewall/blacklist', {
        method: 'POST',
        json: {
          cidr: card.querySelector('#blCIDR').value.trim(),
          ttl_hours: Number(card.querySelector('#blTTL').value) || 0,
          reason: card.querySelector('#blReason').value.trim(),
        },
      });
      closeModal();
      toast('已推送全网封禁', 'ok');
      onDone();
    } catch (err) {
      toast(err.message, 'err');
    }
  };
}


export function openBatchBlacklistModal(onDone) {
  const card = showModal(`
    <h3>📥 批量导入 / 解封 IP 与 CIDR（支持上万条）</h3>
    <div class="muted" style="font-size:12px;margin-bottom:10px">支持粘贴或上传 <code>.txt</code> / <code>.netset</code> / <code>.csv</code> 文件（每行一个 IP 或 CIDR，自动忽略 <code>#</code> 注释、去重并过滤白名单保护池，单事务高速写入全集群 nftables）。</div>
    <div class="form-grid">
      <div class="form-row">
        <label>操作模式</label>
        <select id="bbMode" class="input">
          <option value="import">批量拉黑导入</option>
          <option value="delete">批量解封移除</option>
        </select>
      </div>
      <div class="form-row" id="bbTTLRow">
        <label>封禁时长</label>
        <select id="bbTTL" class="input">
          <option value="0">永久封禁</option>
          <option value="24">24 小时</option>
          <option value="168">7 天</option>
          <option value="720" selected>30 天</option>
        </select>
      </div>
    </div>
    <div class="form-row" id="bbReasonRow">
      <label>来源标签（便于后续按标签筛选或批量清理）</label>
      <input id="bbReason" class="input" value="batch_import" placeholder="如 batch_import / cn_block / botnet_list">
    </div>
    <div class="form-row">
      <div style="display:flex;justify-content:space-between;align-items:center">
        <label>IP / CIDR 列表</label>
        <label class="btn sm" style="cursor:pointer;margin-bottom:4px">📂 选择本地文件<input id="bbFile" type="file" accept=".txt,.csv,.netset,.list,text/plain" style="display:none"></label>
      </div>
      <textarea id="bbText" class="input mono" rows="8" placeholder="支持 IPv4 / IPv6 / CIDR，例如：&#10;203.0.113.0/24&#10;45.33.32.156&#10;2001:db8::/32"></textarea>
    </div>
    <div id="bbStat" class="muted" style="font-size:11.5px;margin-top:4px"></div>
    <div class="btn-row" style="justify-content:flex-end;margin-top:12px">
      <button class="btn" id="bbCancel">取消</button>
      <button class="btn primary" id="bbRun">开始批量执行</button>
    </div>
  `);
  const modeEl = card.querySelector('#bbMode');
  modeEl.onchange = () => {
    const isDel = modeEl.value === 'delete';
    card.querySelector('#bbTTLRow').classList.toggle('hidden', isDel);
    card.querySelector('#bbReasonRow').classList.toggle('hidden', isDel);
  };
  card.querySelector('#bbFile').onchange = async (e) => {
    const f = e.target.files && e.target.files[0];
    if (!f) return;
    const txt = await f.text();
    card.querySelector('#bbText').value = txt;
    const lines = txt.split(/\r?\n/).filter(l => l.trim() && !l.trim().startsWith('#')).length;
    card.querySelector('#bbStat').textContent = `已加载文件 ${f.name}（约 ${lines.toLocaleString()} 行）`;
  };
  card.querySelector('#bbCancel').onclick = closeModal;
  card.querySelector('#bbRun').onclick = async () => {
    const text = card.querySelector('#bbText').value;
    if (!text.trim()) { toast('请粘贴或上传 IP/CIDR 列表', 'err'); return; }
    const btn = card.querySelector('#bbRun');
    btn.disabled = true; btn.textContent = '正在写入并同步全网...';
    try {
      const mode = modeEl.value;
      const res = await api('/api/firewall/blacklist/batch', {
        method: 'POST',
        json: {
          mode,
          text,
          ttl_hours: Number(card.querySelector('#bbTTL').value) || 0,
          reason: card.querySelector('#bbReason').value.trim() || 'batch_import',
        },
      });
      closeModal();
      if (mode === 'delete') {
        toast(`已批量解封 ${res.deleted || 0} 条，当前黑名单共 ${res.total || 0} 条`, 'ok');
      } else {
        toast(`已批量拉黑 ${res.imported || 0} 条（跳过保护池 ${res.skipped_protected || 0} 条、无效 ${res.skipped_invalid || 0} 条）`, 'ok');
      }
      onDone();
    } catch (err) {
      btn.disabled = false; btn.textContent = '开始批量执行';
      toast(err.message, 'err');
    }
  };
}


export async function openThreatFeedsModal(onDone) {
  const data = await api('/api/firewall/feeds');
  const feeds = Array.isArray(data.items) ? data.items : [];
  const card = showModal(`
    <h3>🌐 外部威胁情报黑名单订阅（自动拉取上万恶意网段）</h3>
    <div class="muted" style="font-size:12px;margin-bottom:10px">开启后每 12 小时自动同步至全网 nftables，自动跳过本机与白名单保护池。</div>
    <div style="display:flex;flex-direction:column;gap:8px;max-height:280px;overflow:auto;margin-bottom:12px">
      ${feeds.map(f => `
        <div class="wl-item-row" style="align-items:flex-start;gap:10px">
          <div style="flex:1;min-width:0">
            <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap">
              <strong>${esc(f.name)}</strong>
              ${f.enabled ? `<span class="badge ok">已启用 · ${f.last_count || 0} 条</span>` : `<span class="badge">未启用</span>`}
              ${f.last_err ? `<span class="badge danger" title="${esc(f.last_err)}">同步失败</span>` : ''}
            </div>
            <div class="mono muted" style="font-size:11px;word-break:break-all;margin-top:2px">${esc(f.url)}</div>
          </div>
          <div class="btn-row" style="flex-shrink:0">
            <label class="switch"><input type="checkbox" class="tf-toggle" data-id="${esc(f.id)}" ${f.enabled ? 'checked' : ''}><span class="slider"></span></label>
            ${f.enabled ? `<button class="btn sm tf-sync" data-id="${esc(f.id)}">🔄</button>` : ''}
            ${!f.builtin ? `<button class="btn sm danger tf-del" data-id="${esc(f.id)}">删</button>` : ''}
          </div>
        </div>`).join('')}
    </div>
    <div style="border-top:1px solid var(--ui-border);padding-top:10px">
      <div style="font-size:12px;font-weight:600;margin-bottom:6px">＋ 添加自定义订阅源 URL（.txt / .netset）</div>
      <div class="form-grid">
        <div class="form-row"><input id="tfName" class="input" placeholder="名称，如 自定义恶意段"></div>
        <div class="form-row"><input id="tfURL" class="input mono" placeholder="https://.../blocklist.txt"></div>
      </div>
      <div class="btn-row" style="justify-content:space-between;margin-top:8px">
        <button class="btn sm primary" id="tfAdd">添加并立即同步</button>
        <button class="btn sm" id="tfClose">关闭</button>
      </div>
    </div>
  `);
  card.querySelector('#tfClose').onclick = () => { closeModal(); onDone(); };
  card.querySelectorAll('.tf-toggle').forEach(el => {
    el.onchange = async () => {
      const enabled = el.checked;
      toast(enabled ? '正在拉取威胁库并写入全网...' : '正在关闭并清理该订阅源...', 'ok');
      try {
        const res = await api('/api/firewall/feeds', { method: 'POST', json: { id: el.dataset.id, enabled, sync_now: enabled } });
        if (enabled && res.ok === false) toast(`拉取失败：${res.error}`, 'err');
        else toast(enabled ? `订阅生效，已同步 ${res.synced || 0} 条` : '已关闭并移除对应黑名单', 'ok');
        closeModal(); openThreatFeedsModal(onDone); onDone();
      } catch (err) { el.checked = !enabled; toast(err.message, 'err'); }
    };
  });
  card.querySelectorAll('.tf-sync').forEach(b => {
    b.onclick = async () => {
      b.disabled = true;
      try {
        const res = await api('/api/firewall/feeds/sync', { method: 'POST', json: { id: b.dataset.id } });
        toast(`同步完成：${res.synced || 0} 条`, 'ok');
        closeModal(); openThreatFeedsModal(onDone); onDone();
      } catch (err) { b.disabled = false; toast(err.message, 'err'); }
    };
  });
  card.querySelectorAll('.tf-del').forEach(b => {
    b.onclick = async () => {
      await api(`/api/firewall/feeds?id=${encodeURIComponent(b.dataset.id)}`, { method: 'DELETE' });
      toast('已删除订阅源', 'ok'); closeModal(); openThreatFeedsModal(onDone); onDone();
    };
  });
  card.querySelector('#tfAdd').onclick = async () => {
    const url = card.querySelector('#tfURL').value.trim();
    const name = card.querySelector('#tfName').value.trim();
    if (!url) { toast('请输入订阅 URL', 'err'); return; }
    try {
      const res = await api('/api/firewall/feeds', { method: 'POST', json: { name, url, enabled: true, interval_hours: 12, sync_now: true } });
      if (res.ok === false) toast(`已添加但拉取失败：${res.error}`, 'err');
      else toast(`订阅添加成功，已导入 ${res.synced || 0} 条`, 'ok');
      closeModal(); openThreatFeedsModal(onDone); onDone();
    } catch (err) { toast(err.message, 'err'); }
  };
}


export async function renderBlacklistPage(container) {
  const feedRes = await api('/api/firewall/feeds').catch(() => ({ items: [] }));
  const activeFeeds = (feedRes.items || []).filter(f => f.enabled).length;

  container.innerHTML = `
    <div class="breadcrumb-bar" style="margin-bottom:8px">
      <div class="crumb-left">
        <a class="btn sm" data-nav href="/firewall">← 返回</a>
        <div class="crumb-trail"><a class="crumb-link" data-nav href="/firewall">防火墙联防</a><span class="muted">/</span><span>全网黑名单池</span></div>
      </div>
      <div class="btn-row" style="flex-wrap:wrap">
        <a class="btn sm" data-nav href="/firewall/policy">⚙️ 封禁策略</a>
        <button id="btnThreatFeeds" class="btn sm">🌐 威胁库订阅${activeFeeds ? ` (${activeFeeds})` : ''}</button>
        <button id="btnBatchBL" class="btn sm primary">📥 批量导入 / 上传</button>
        <a class="btn sm" href="/api/firewall/blacklist/export" download="omnipulse-blacklist.txt">📤 导出</a>
        <button id="btnPurgeExpBL" class="btn sm">🧹 清理过期</button>
        <button id="btnAddBLPage" class="btn sm danger">＋ 拉黑</button>
      </div>
    </div>

    <div class="sub-tabs" style="margin-bottom:10px">
      <button class="tab-btn ${fwState.blSubTab === 'pool' ? 'active' : ''}" id="tabBLPool">🚫 生效中黑名单 <span id="blTabPoolCnt" class="mono"></span></button>
      <button class="tab-btn ${fwState.blSubTab === 'archive' ? 'active' : ''}" id="tabBLArchive">🗄️ 历史留档 <span id="blTabArchCnt" class="mono"></span></button>
      <button class="tab-btn ${fwState.blSubTab === 'events' ? 'active' : ''}" id="tabBLEvents">⚡ 全网威胁拦截记录 <span id="blTabEvCnt" class="mono"></span></button>
    </div>

    <div id="blWorkHost"></div>
  `;

  const host = document.getElementById('blWorkHost');
  const setActiveTabBtn = (tab) => {
    document.getElementById('tabBLPool').classList.toggle('active', tab === 'pool');
    document.getElementById('tabBLArchive').classList.toggle('active', tab === 'archive');
    document.getElementById('tabBLEvents').classList.toggle('active', tab === 'events');
  };
  const reloadActive = () => {
    if (fwState.blSubTab === 'archive') return renderBLArchivePane(host);
    if (fwState.blSubTab === 'events') return renderBLEventsPane(host);
    return renderBLPoolPane(host);
  };
  document.getElementById('tabBLPool').onclick = () => {
    if (fwState.blSubTab === 'pool') return;
    fwState.blSubTab = 'pool';
    setActiveTabBtn('pool');
    renderBLPoolPane(host);
  };
  document.getElementById('tabBLArchive').onclick = () => {
    if (fwState.blSubTab === 'archive') return;
    fwState.blSubTab = 'archive';
    setActiveTabBtn('archive');
    renderBLArchivePane(host);
  };
  document.getElementById('tabBLEvents').onclick = () => {
    if (fwState.blSubTab === 'events') return;
    fwState.blSubTab = 'events';
    setActiveTabBtn('events');
    renderBLEventsPane(host);
  };
  document.getElementById('btnAddBLPage').onclick = () => openAddBlacklistModal(reloadActive);
  document.getElementById('btnBatchBL').onclick = () => openBatchBlacklistModal(reloadActive);
  document.getElementById('btnThreatFeeds').onclick = () => openThreatFeedsModal(reloadActive);
  document.getElementById('btnPurgeExpBL').onclick = async () => {
    const res = await api('/api/firewall/blacklist/batch', { method: 'POST', json: { mode: 'purge_expired' } });
    toast(`已清理 ${res.purged || 0} 条过期封禁`, 'ok');
    reloadActive();
  };

  await reloadActive();
}


export function openBlacklistModifyModal({ title, scopeDesc, initialTTL = 168, initialReason = '', showKeepTTL = true, onSubmit }) {
  const card = showModal(`
    <h3>✏️ ${esc(title || '修改封禁记录')}</h3>
    <div class="muted" style="font-size:12px;margin-bottom:10px">${scopeDesc}</div>
    <div class="form-row">
      <label>封禁时长调整</label>
      <select id="blModTTLMode" class="input">
        ${showKeepTTL ? '<option value="keep">保持原封禁时长不变</option>' : ''}
        <option value="24" ${initialTTL === 24 ? 'selected' : ''}>⏱️ 临时 · 24 小时 (1 天)</option>
        <option value="72" ${initialTTL === 72 ? 'selected' : ''}>⏱️ 临时 · 72 小时 (3 天)</option>
        <option value="168" ${initialTTL === 168 ? 'selected' : ''}>⏱️ 临时 · 168 小时 (7 天 · 推荐瘦身)</option>
        <option value="720" ${initialTTL === 720 ? 'selected' : ''}>⏱️ 临时 · 720 小时 (30 天)</option>
        <option value="custom">⏱️ 自定义小时数...</option>
        <option value="0" ${initialTTL === 0 ? 'selected' : ''}>♾️ 设为永久封禁</option>
      </select>
    </div>
    <div class="form-row hidden" id="blModCustomRow">
      <label>自定义临时封禁小时数（1 ~ 8760）</label>
      <input id="blModCustomH" type="number" min="1" max="8760" class="input mono" value="168" placeholder="例如 48 或 360">
    </div>
    <div class="form-row">
      <label>分类 / 来源标签调整（可选）</label>
      <select id="blModReasonMode" class="input">
        <option value="">保持原分类标签不变</option>
        <option value="manual" ${initialReason === 'manual' ? 'selected' : ''}>✍️ 归入「手动封禁 · 单个拉黑」</option>
        <option value="batch_import" ${initialReason === 'batch_import' ? 'selected' : ''}>📥 归入「手动封禁 · 批量导入」</option>
        <option value="custom">🏷️ 设为自定义手动标签...</option>
      </select>
    </div>
    <div class="form-row hidden" id="blModReasonCustomRow">
      <label>自定义手动标签（将自动归入「手动封禁」大类）</label>
      <input id="blModReasonCustom" class="input mono" placeholder="如 vip_block / abuse_list">
    </div>
    <div class="btn-row" style="justify-content:flex-end;margin-top:12px">
      <button type="button" class="btn" id="blModCancel">取消</button>
      <button type="button" class="btn primary" id="blModRun">确认修改并同步全网</button>
    </div>
  `);
  const ttlSel = card.querySelector('#blModTTLMode');
  const customRow = card.querySelector('#blModCustomRow');
  const rsnSel = card.querySelector('#blModReasonMode');
  const rsnRow = card.querySelector('#blModReasonCustomRow');
  ttlSel.onchange = () => customRow.classList.toggle('hidden', ttlSel.value !== 'custom');
  rsnSel.onchange = () => rsnRow.classList.toggle('hidden', rsnSel.value !== 'custom');
  card.querySelector('#blModCancel').onclick = closeModal;
  card.querySelector('#blModRun').onclick = async () => {
    let updateExpiry = ttlSel.value !== 'keep';
    let ttlHours = 0;
    if (updateExpiry) {
      if (ttlSel.value === 'custom') {
        ttlHours = parseInt(card.querySelector('#blModCustomH').value, 10);
        if (!Number.isFinite(ttlHours) || ttlHours < 1 || ttlHours > 8760) {
          toast('请输入 1 ~ 8760 之间的有效小时数', 'err');
          return;
        }
      } else {
        ttlHours = parseInt(ttlSel.value, 10) || 0;
      }
    }
    let newReason = rsnSel.value;
    if (newReason === 'custom') {
      newReason = card.querySelector('#blModReasonCustom').value.trim();
      if (!newReason) {
        toast('请输入自定义标签名', 'err');
        return;
      }
    }
    if (!updateExpiry && !newReason) {
      toast('请至少选择一项要修改的内容（时长或分类标签）', 'err');
      return;
    }
    const btn = card.querySelector('#blModRun');
    btn.disabled = true;
    btn.textContent = '正在更新并同步全网...';
    try {
      await onSubmit({ updateExpiry, ttlHours, newReason });
      closeModal();
    } catch (err) {
      btn.disabled = false;
      btn.textContent = '确认修改并同步全网';
      toast(err.message, 'err');
    }
  };
}


export async function renderBLPoolPane(host) {
  const reasonParam = Array.from(blReasons).join(',');
  const qs = new URLSearchParams({ q: blQuery, group: blGroup, reason: reasonParam, page: String(blPage), page_size: String(blPageSize) });
  const blRes = await api(`/api/firewall/blacklist?${qs.toString()}`);
  const items = Array.isArray(blRes.items) ? blRes.items : [];
  let total = Number(blRes.total) || 0;
  const totalPages = Math.max(1, Math.ceil(total / blPageSize));
  if (blPage > totalPages) { blPage = totalPages; return renderBLPoolPane(host); }
  const st = blRes.stats || { total, permanent: 0, temp: total, by_reason: {}, auto: { total: 0, permanent: 0, temp: 0, by_reason: {} }, manual: { total: 0, permanent: 0, temp: 0, by_reason: {} } };
  const autoSt = st.auto || { total: 0, permanent: 0, temp: 0, by_reason: {} };
  const manualSt = st.manual || { total: 0, permanent: 0, temp: 0, by_reason: {} };
  const curGroupSt = blGroup === 'auto' ? autoSt : (blGroup === 'manual' ? manualSt : st);
  const byR = curGroupSt.by_reason || {};
  const tabCntEl = document.getElementById('blTabPoolCnt');
  if (tabCntEl) tabCntEl.textContent = `(${(st.total ?? total).toLocaleString()})`;
  const archCntEl = document.getElementById('blTabArchCnt');
  if (archCntEl && typeof blRes.archive_total === 'number') {
    archCntEl.textContent = `(${blRes.archive_total.toLocaleString()})`;
  }

  const exportLink = document.querySelector('a[href^="/api/firewall/blacklist/"]');
  if (exportLink) {
    const expQs = new URLSearchParams();
    if (blGroup) expQs.set('group', blGroup);
    if (reasonParam) expQs.set('reason', reasonParam);
    if (blQuery) expQs.set('q', blQuery);
    exportLink.href = `/api/firewall/blacklist/export${expQs.toString() ? '?' + expQs.toString() : ''}`;
    exportLink.download = blGroup === 'auto' ? 'omnipulse-blacklist-auto.txt' : (blGroup === 'manual' ? 'omnipulse-blacklist-manual.txt' : 'omnipulse-blacklist.txt');
  }

  let sourcePills = [];
  if (blGroup === 'auto') {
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
    ].filter(p => p.cnt > 0 || blReasons.has(p.key));
  } else if (blGroup === 'manual') {
    const knownManual = new Set(['manual', 'batch_import']);
    sourcePills = [
      { key: 'manual', label: '✍️ 单个拉黑', cnt: byR.manual || 0 },
      { key: 'batch_import', label: '📥 批量导入', cnt: byR.batch_import || 0 },
    ];
    for (const [k, v] of Object.entries(byR)) {
      if (!knownManual.has(k) && v > 0) {
        sourcePills.push({ key: k, label: `🏷️ ${k}`, cnt: v });
      }
    }
    sourcePills = sourcePills.filter(p => p.key === 'manual' || p.key === 'batch_import' || p.cnt > 0 || blReasons.has(p.key));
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
    ].filter(p => p.cnt > 0 || blReasons.has(p.key));
  }

  const pills = [
    { key: '', label: '本类全部', cnt: curGroupSt.total ?? 0 },
    { key: 'permanent', label: '♾️ 永久', cnt: curGroupSt.permanent || 0 },
    { key: 'temp', label: '⏱️ 临时', cnt: curGroupSt.temp || 0 },
    ...sourcePills,
  ];

  const groupLabel = blGroup === 'auto' ? '🤖 自动封禁' : (blGroup === 'manual' ? '✍️ 手动封禁' : '🌐 全部黑名单');
  const filterDescParts = [groupLabel];
  if (blReasons.size > 0) filterDescParts.push(Array.from(blReasons).map(k => (k === 'permanent' ? '永久' : (k === 'temp' ? '临时' : fmtBLReasonShort(k)))).join(' + '));
  if (blQuery) filterDescParts.push(`搜索 "${blQuery}"`);
  const filterSummary = filterDescParts.join(' · ');

  host.innerHTML = `
    <div class="compact-panel">
      <div class="bl-group-bar" id="blGroupBar">
        <div class="bl-group-tabs">
          <button type="button" class="bl-group-tab ${blGroup === 'auto' ? 'active' : ''}" data-bl-group="auto">
            <span>🤖 自动封禁</span>
            <strong class="mono">${(autoSt.total || 0).toLocaleString()}</strong>
            <span class="bl-group-sub">永久 ${(autoSt.permanent || 0).toLocaleString()} · 临时 ${(autoSt.temp || 0).toLocaleString()}</span>
          </button>
          <button type="button" class="bl-group-tab ${blGroup === 'manual' ? 'active' : ''}" data-bl-group="manual">
            <span>✍️ 手动封禁</span>
            <strong class="mono">${(manualSt.total || 0).toLocaleString()}</strong>
            <span class="bl-group-sub">永久 ${(manualSt.permanent || 0).toLocaleString()} · 临时 ${(manualSt.temp || 0).toLocaleString()}</span>
          </button>
          <button type="button" class="bl-group-tab compact ${blGroup === '' ? 'active' : ''}" data-bl-group="">
            <span>🌐 全部</span>
            <strong class="mono">${(st.total ?? total).toLocaleString()}</strong>
          </button>
        </div>
        ${total > 0 ? `
        <div class="btn-row" style="gap:6px;flex-wrap:wrap">
          <button type="button" id="btnBLModifyFiltered" class="btn sm primary" title="对当前筛选出的全部记录批量调整封禁时长（如把自动永久改为 7天/30天临时）或修改归类">✏️ 修改当前筛选 (${total.toLocaleString()} 条)</button>
          ${(blGroup || blReasons.size > 0 || blQuery) ? `<button type="button" id="btnBLDeleteFiltered" class="btn sm danger" title="一键解封当前筛选出的全部记录">🗑️ 解封当前筛选</button>` : ''}
        </div>` : ''}
      </div>
      <div class="bl-filter-pills" id="blPills" title="点击标签可多选组合筛选（如：永久 + 高频扫端口 + 高危诱饵）">
        ${pills.map(p => {
          const isAct = p.key === '' ? blReasons.size === 0 : blReasons.has(p.key);
          return `<button type="button" class="bl-pill ${isAct ? 'active' : ''}" data-reason="${esc(p.key)}">${esc(p.label)} <span class="cnt" data-pill-cnt="${esc(p.key)}">${p.cnt.toLocaleString()}</span></button>`;
        }).join('')}
        <span class="muted" style="font-size:11px;align-self:center;margin-left:auto">支持多选筛选，筛选后可直接批量改期或解封</span>
      </div>
      <div class="compact-toolbar" style="flex-wrap:wrap;gap:6px;padding:8px 12px">
        <div class="btn-row" style="flex-wrap:wrap;gap:6px">
          <input id="blSearchInp" class="input mono" style="width:195px;padding:4px 8px;font-size:12px" value="${esc(blQuery)}" placeholder="搜索 IP / CIDR / 标签 (回车)...">
          <button type="button" id="btnBLSearch" class="btn sm">查</button>
          ${blQuery || blReasons.size > 0 ? `<button type="button" id="btnBLReset" class="btn sm">重置筛选</button>` : ''}
        </div>
        <div class="btn-row" style="flex-wrap:wrap;gap:6px">
          <label class="inline-field" style="font-size:12px;cursor:pointer;font-weight:600"><input type="checkbox" id="blCheckAll"> 全选 <span class="mono muted">(当前筛选 ${total.toLocaleString()} 条)</span></label>
          <select id="blPageSizeSel" class="input" style="width:88px;padding:3px 6px;font-size:11.5px">
            <option value="60" ${blPageSize === 60 ? 'selected' : ''}>60/页</option>
            <option value="120" ${blPageSize === 120 ? 'selected' : ''}>120/页</option>
            <option value="240" ${blPageSize === 240 ? 'selected' : ''}>240/页</option>
          </select>
          <button type="button" id="btnBLViewGrid" class="btn sm ${blViewMode === 'grid' ? 'primary' : ''}" title="多列紧凑网格">⊞ 网格</button>
          <button type="button" id="btnBLViewTable" class="btn sm ${blViewMode === 'table' ? 'primary' : ''}" title="紧凑列表">☰ 列表</button>
        </div>
      </div>
      <div class="bl-batch-bar hidden" id="blBatchBar">
        <span>已勾选 <strong id="blSelCount" class="mono">0</strong> 个 IP / 网段 <button type="button" id="btnBLSelectAllFilt" class="btn sm hidden" style="margin-left:6px"></button></span>
        <div class="btn-row">
          <button type="button" id="btnBatchEdit" class="btn sm primary">✏️ 改时长 / 归类</button>
          <button type="button" id="btnBatchPerm" class="btn sm">♾️ 设为永久</button>
          <button type="button" id="btnBatchDel" class="btn sm danger">🔓 批量解封</button>
          <button type="button" id="btnBatchClearSel" class="btn sm">取消</button>
        </div>
      </div>
      <div class="bl-scroll-box" id="blScrollBox">
        ${items.length === 0 ? `<div class="muted" style="text-align:center;padding:36px 12px">${blQuery || blReasons.size > 0 ? `在「${esc(filterSummary)}」下没有匹配的黑名单记录` : `当前「${esc(groupLabel)}」分类下暂无黑名单记录`}</div>` : (blViewMode === 'grid' ? `
          <div class="bl-grid" id="blItemsWrap">
            ${items.map(b => `
              <div class="bl-chip" data-cidr="${esc(b.cidr)}" data-reason="${esc(b.reason || 'manual')}" data-perm="${b.expires_at ? '0' : '1'}">
                <input type="checkbox" class="bl-chk" value="${esc(b.cidr)}">
                <div class="bl-chip-main" title="${esc(b.cidr)} · ${esc(fmtBLReasonShort(b.reason))} · 累犯 ${b.hit_count || 1}">
                  <div class="bl-chip-ip">${esc(b.cidr)}</div>
                  <div class="bl-chip-meta">
                    <span>${esc(fmtBLReasonShort(b.reason))}</span>
                    <span>·</span>
                    <span class="bl-exp-txt">${fmtExpiryShort(b.expires_at)}</span>
                    ${(b.hit_count || 1) > 1 ? `<span>· ${b.hit_count}次</span>` : ''}
                  </div>
                </div>
                <div class="bl-chip-acts">
                  <button type="button" class="bl-mini-btn bl-edit" title="修改封禁时长或归类">改</button>
                  ${b.expires_at ? `<button type="button" class="bl-mini-btn bl-perm" title="升级为永久封禁">永</button>` : ''}
                  <button type="button" class="bl-mini-btn danger bl-del" title="立即解封">✕</button>
                </div>
              </div>`).join('')}
          </div>` : `
          <table class="table bl-compact-table" id="blItemsWrap">
            <thead><tr><th style="width:28px"></th><th>恶意 IP / CIDR</th><th>来源</th><th>累犯</th><th>剩余时长</th><th>操作</th></tr></thead>
            <tbody>${items.map(b => `
              <tr data-cidr="${esc(b.cidr)}" data-reason="${esc(b.reason || 'manual')}" data-perm="${b.expires_at ? '0' : '1'}">
                <td><input type="checkbox" class="bl-chk" value="${esc(b.cidr)}"></td>
                <td class="mono" style="color:var(--ui-danger);font-weight:600">${esc(b.cidr)}</td>
                <td>${esc(fmtBLReasonShort(b.reason))}</td>
                <td class="mono">${b.hit_count || 1}</td>
                <td class="bl-exp-txt">${fmtExpiryShort(b.expires_at)}</td>
                <td><div class="btn-row">
                  <button type="button" class="bl-mini-btn bl-edit">改期</button>
                  ${b.expires_at ? `<button type="button" class="bl-mini-btn bl-perm">永久</button>` : ''}
                  <button type="button" class="bl-mini-btn danger bl-del">解封</button>
                </div></td>
              </tr>`).join('')}
            </tbody>
          </table>`)}
      </div>
      <div class="compact-toolbar" style="border-top:1px solid var(--ui-border);border-bottom:none;padding:7px 12px;flex-wrap:wrap;gap:6px">
        <span class="muted" style="font-size:11.5px">${esc(filterSummary)}：共 <strong id="blShownTotal" class="mono">${total.toLocaleString()}</strong> 条 · 版本 v${blRes.version || 0}</span>
        <div class="btn-row" style="gap:4px">
          <button type="button" id="btnBLFirst" class="btn sm" ${blPage <= 1 ? 'disabled' : ''}>首页</button>
          <button type="button" id="btnBLPrev" class="btn sm" ${blPage <= 1 ? 'disabled' : ''}>‹ 上一页</button>
          <span class="muted" style="font-size:11.5px;display:inline-flex;align-items:center;gap:4px">
            第 <input id="blPageJump" class="input mono" type="number" min="1" max="${totalPages}" value="${blPage}" style="width:54px;padding:2px 5px;font-size:11.5px;text-align:center"> / ${totalPages} 页
          </span>
          <button type="button" id="btnBLNext" class="btn sm" ${blPage >= totalPages ? 'disabled' : ''}>下一页 ›</button>
          <button type="button" id="btnBLLast" class="btn sm" ${blPage >= totalPages ? 'disabled' : ''}>末页</button>
        </div>
      </div>
    </div>
  `;

  const selected = new Set();
  let selectAllFiltered = false;
  const batchBar = host.querySelector('#blBatchBar');
  const selCntEl = host.querySelector('#blSelCount');
  const selAllFiltBtn = host.querySelector('#btnBLSelectAllFilt');
  const chkAll = host.querySelector('#blCheckAll');
  const shownTotalEl = host.querySelector('#blShownTotal');

  const adjustPillCnt = (key, delta) => {
    const el = host.querySelector(`[data-pill-cnt="${CSS.escape(key)}"]`);
    if (!el) return;
    const cur = parseInt(el.textContent.replace(/,/g, ''), 10) || 0;
    el.textContent = Math.max(0, cur + delta).toLocaleString();
  };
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
  const markNodePermanent = (el) => {
    if (!el || el.dataset.perm === '1') return;
    el.dataset.perm = '1';
    const expEl = el.querySelector('.bl-exp-txt');
    if (expEl) expEl.innerHTML = '<span style="color:var(--ui-danger);font-weight:600">永久</span>';
    const permBtn = el.querySelector('.bl-perm');
    if (permBtn) permBtn.remove();
    adjustPillCnt('permanent', 1);
    adjustPillCnt('temp', -1);
  };
  const removeNodeInPlace = (el) => {
    if (!el) return;
    const isPerm = el.dataset.perm === '1';
    const rsn = el.dataset.reason || '';
    const cidr = el.dataset.cidr || '';
    selected.delete(cidr);
    el.remove();
    total = Math.max(0, total - 1);
    if (shownTotalEl) shownTotalEl.textContent = total.toLocaleString();
    adjustPillCnt('', -1);
    adjustPillCnt(isPerm ? 'permanent' : 'temp', -1);
    if (rsn.startsWith('feed:')) adjustPillCnt('feed', -1);
    else if (rsn.startsWith('jail:') || rsn === 'custom_jail') adjustPillCnt('jail', -1);
    else if (rsn === 'web_security' || rsn === 'master-guard') adjustPillCnt('web_security', -1);
    else if (rsn) adjustPillCnt(rsn, -1);
    syncSelUI();
  };

  host.querySelectorAll('[data-bl-group]').forEach(btn => {
    btn.onclick = () => {
      const next = btn.dataset.blGroup || '';
      if (next === blGroup) return;
      blGroup = next;
      blReasons.clear();
      blPage = 1;
      renderBLPoolPane(host);
    };
  });

  const btnModFilt = host.querySelector('#btnBLModifyFiltered');
  if (btnModFilt) {
    btnModFilt.onclick = () => {
      const defaultTTL = blReasons.has('permanent') ? 168 : (blGroup === 'manual' ? 0 : 168);
      openBlacklistModifyModal({
        title: `批量修改当前筛选（${total.toLocaleString()} 条）`,
        scopeDesc: `作用范围：<strong>${esc(filterSummary)}</strong>（共 <strong class="mono">${total.toLocaleString()}</strong> 条活跃封禁）。修改后会立即同步至全网节点防火墙。`,
        initialTTL: defaultTTL,
        showKeepTTL: true,
        onSubmit: async ({ updateExpiry, ttlHours, newReason }) => {
          const res = await api('/api/firewall/blacklist/batch', {
            method: 'POST',
            json: { mode: 'update_filter', q: blQuery, group: blGroup, reason: reasonParam, update_expiry: updateExpiry, ttl_hours: ttlHours, new_reason: newReason },
          });
          toast(`已批量修改 ${res.updated || 0} 条黑名单并同步全网`, 'ok');
          renderBLPoolPane(host);
        },
      });
    };
  }
  const btnDelFilt = host.querySelector('#btnBLDeleteFiltered');
  if (btnDelFilt) {
    btnDelFilt.onclick = async () => {
      if (!confirm(`⚠️ 确认一键解封「${filterSummary}」筛选下的全部 ${total.toLocaleString()} 条黑名单并同步全网？`)) return;
      btnDelFilt.disabled = true;
      try {
        const res = await api('/api/firewall/blacklist/batch', {
          method: 'POST',
          json: { mode: 'delete_filter', q: blQuery, group: blGroup, reason: reasonParam },
        });
        toast(`已解封 ${res.deleted || 0} 条记录`, 'ok');
        blPage = 1;
        renderBLPoolPane(host);
      } catch (err) {
        btnDelFilt.disabled = false;
        toast(err.message, 'err');
      }
    };
  }

  host.querySelectorAll('.bl-pill').forEach(btn => {
    btn.onclick = () => {
      const k = btn.dataset.reason || '';
      if (!k) { blReasons.clear(); }
      else if (blReasons.has(k)) { blReasons.delete(k); }
      else {
        if (k === 'permanent') blReasons.delete('temp');
        if (k === 'temp') blReasons.delete('permanent');
        blReasons.add(k);
      }
      blPage = 1;
      renderBLPoolPane(host);
    };
  });
  const runSearch = () => { blQuery = document.getElementById('blSearchInp').value.trim(); blPage = 1; renderBLPoolPane(host); };
  document.getElementById('btnBLSearch').onclick = runSearch;
  document.getElementById('blSearchInp').onkeydown = (e) => { if (e.key === 'Enter') runSearch(); };
  const btnReset = document.getElementById('btnBLReset');
  if (btnReset) btnReset.onclick = () => { blQuery = ''; blReasons.clear(); blPage = 1; renderBLPoolPane(host); };
  document.getElementById('blPageSizeSel').onchange = (e) => { blPageSize = Number(e.target.value) || 60; blPage = 1; renderBLPoolPane(host); };
  document.getElementById('btnBLViewGrid').onclick = () => { if (blViewMode !== 'grid') { blViewMode = 'grid'; renderBLPoolPane(host); } };
  document.getElementById('btnBLViewTable').onclick = () => { if (blViewMode !== 'table') { blViewMode = 'table'; renderBLPoolPane(host); } };
  document.getElementById('btnBLFirst').onclick = () => { blPage = 1; renderBLPoolPane(host); };
  document.getElementById('btnBLPrev').onclick = () => { blPage = Math.max(1, blPage - 1); renderBLPoolPane(host); };
  document.getElementById('btnBLNext').onclick = () => { blPage = Math.min(totalPages, blPage + 1); renderBLPoolPane(host); };
  document.getElementById('btnBLLast').onclick = () => { blPage = totalPages; renderBLPoolPane(host); };
  document.getElementById('blPageJump').onchange = (e) => {
    const p = Math.min(totalPages, Math.max(1, parseInt(e.target.value, 10) || 1));
    blPage = p; renderBLPoolPane(host);
  };

  host.querySelectorAll('.bl-chk').forEach(chk => {
    chk.onchange = () => {
      const card = chk.closest('[data-cidr]');
      if (chk.checked) { selected.add(chk.value); if (card) card.classList.add('is-selected'); }
      else { selected.delete(chk.value); selectAllFiltered = false; if (card) card.classList.remove('is-selected'); }
      syncSelUI();
    };
  });
  chkAll.onchange = () => {
    selectAllFiltered = chkAll.checked && total > 0;
    host.querySelectorAll('.bl-chk').forEach(chk => {
      chk.checked = chkAll.checked;
      const card = chk.closest('[data-cidr]');
      if (chk.checked) { selected.add(chk.value); if (card) card.classList.add('is-selected'); }
      else { selected.delete(chk.value); if (card) card.classList.remove('is-selected'); }
    });
    syncSelUI();
  };
  host.querySelector('#btnBatchClearSel').onclick = () => { selectAllFiltered = false; chkAll.checked = false; chkAll.onchange(); };
  host.querySelector('#btnBatchEdit').onclick = () => {
    const cnt = selectAllFiltered ? total : selected.size;
    if (!cnt) return;
    openBlacklistModifyModal({
      title: selectAllFiltered ? `批量修改当前筛选全部 ${total.toLocaleString()} 条` : `批量修改已勾选的 ${selected.size} 条`,
      scopeDesc: selectAllFiltered
        ? `作用范围：<strong>${esc(filterSummary)}</strong> 全部 <strong class="mono">${total.toLocaleString()}</strong> 条记录。`
        : `作用范围：本页已勾选的 <strong class="mono">${selected.size}</strong> 个 IP / 网段。`,
      initialTTL: 168,
      showKeepTTL: true,
      onSubmit: async ({ updateExpiry, ttlHours, newReason }) => {
        if (selectAllFiltered) {
          const res = await api('/api/firewall/blacklist/batch', {
            method: 'POST',
            json: { mode: 'update_filter', q: blQuery, group: blGroup, reason: reasonParam, update_expiry: updateExpiry, ttl_hours: ttlHours, new_reason: newReason },
          });
          toast(`已批量修改 ${res.updated || 0} 条记录并同步全网`, 'ok');
          selectAllFiltered = false;
          renderBLPoolPane(host);
          return;
        }
        const cidrs = Array.from(selected);
        const res = await api('/api/firewall/blacklist/batch', {
          method: 'POST',
          json: { mode: 'update_cidrs', cidrs, update_expiry: updateExpiry, ttl_hours: ttlHours, new_reason: newReason },
        });
        toast(`已修改 ${res.updated || cidrs.length} 条记录并同步全网`, 'ok');
        renderBLPoolPane(host);
      },
    });
  };
  host.querySelector('#btnBatchPerm').onclick = async () => {
    const btn = host.querySelector('#btnBatchPerm'); btn.disabled = true;
    try {
      if (selectAllFiltered) {
        if (!confirm(`确认将「${filterSummary}」全部 ${total.toLocaleString()} 条设为永久封禁？`)) return;
        const res = await api('/api/firewall/blacklist/batch', { method: 'POST', json: { mode: 'set_permanent_filter', q: blQuery, group: blGroup, reason: reasonParam } });
        toast(`已将筛选全部 ${res.updated || 0} 条设为永久封禁`, 'ok');
        selectAllFiltered = false; renderBLPoolPane(host); return;
      }
      const cidrs = Array.from(selected); if (!cidrs.length) return;
      await api('/api/firewall/blacklist/batch', { method: 'POST', json: { mode: 'set_permanent', cidrs } });
      cidrs.forEach(c => markNodePermanent(host.querySelector(`[data-cidr="${CSS.escape(c)}"]`)));
      toast(`已将 ${cidrs.length} 条设为永久封禁`, 'ok');
      chkAll.checked = false; chkAll.onchange();
    } catch (err) { toast(err.message, 'err'); } finally { btn.disabled = false; }
  };
  host.querySelector('#btnBatchDel').onclick = async () => {
    const btn = host.querySelector('#btnBatchDel'); btn.disabled = true;
    try {
      if (selectAllFiltered) {
        if (!confirm(`⚠️ 确认批量解封「${filterSummary}」全部 ${total.toLocaleString()} 条？`)) return;
        const res = await api('/api/firewall/blacklist/batch', { method: 'POST', json: { mode: 'delete_filter', q: blQuery, group: blGroup, reason: reasonParam } });
        toast(`已批量解封 ${res.deleted || 0} 条`, 'ok');
        selectAllFiltered = false; blPage = 1; renderBLPoolPane(host); return;
      }
      const cidrs = Array.from(selected); if (!cidrs.length) return;
      await api('/api/firewall/blacklist/batch', { method: 'POST', json: { mode: 'delete', cidrs } });
      cidrs.forEach(c => removeNodeInPlace(host.querySelector(`[data-cidr="${CSS.escape(c)}"]`)));
      toast(`已批量解封 ${cidrs.length} 条`, 'ok');
      chkAll.checked = false;
    } catch (err) { toast(err.message, 'err'); } finally { btn.disabled = false; }
  };

  // Single-item edit (expiry / category)
  host.querySelectorAll('.bl-edit').forEach(b => {
    b.onclick = () => {
      const row = b.closest('[data-cidr]');
      if (!row) return;
      const cidr = row.dataset.cidr;
      const isPerm = row.dataset.perm === '1';
      openBlacklistModifyModal({
        title: `修改封禁 · ${cidr}`,
        scopeDesc: `当前来源：<strong>${esc(fmtBLReasonShort(row.dataset.reason || 'manual'))}</strong> · 当前状态：<strong>${isPerm ? '永久封禁' : '临时封禁'}</strong>`,
        initialTTL: isPerm ? 168 : 0,
        showKeepTTL: true,
        onSubmit: async ({ updateExpiry, ttlHours, newReason }) => {
          await api('/api/firewall/blacklist/batch', {
            method: 'POST',
            json: { mode: 'update_cidrs', cidrs: [cidr], update_expiry: updateExpiry, ttl_hours: ttlHours, new_reason: newReason },
          });
          toast(`已更新 ${cidr} 并同步全网`, 'ok');
          renderBLPoolPane(host);
        },
      });
    };
  });

  // Single-item ZERO-RELOAD in-place Permanent & Unban
  host.querySelectorAll('.bl-perm').forEach(b => {
    b.onclick = async () => {
      const row = b.closest('[data-cidr]');
      if (!row || b.disabled) return;
      b.disabled = true; b.textContent = '...';
      try {
        await api('/api/firewall/blacklist/batch', { method: 'POST', json: { mode: 'set_permanent', cidrs: [row.dataset.cidr] } });
        markNodePermanent(row);
        toast(`已设为永久：${row.dataset.cidr}`, 'ok');
      } catch (err) { b.disabled = false; b.textContent = blViewMode === 'grid' ? '永' : '永久'; toast(err.message, 'err'); }
    };
  });
  host.querySelectorAll('.bl-del').forEach(b => {
    b.onclick = async () => {
      const row = b.closest('[data-cidr]');
      if (!row || b.disabled) return;
      b.disabled = true;
      try {
        await api(`/api/firewall/blacklist?cidr=${encodeURIComponent(row.dataset.cidr)}`, { method: 'DELETE' });
        const cidr = row.dataset.cidr;
        removeNodeInPlace(row);
        toast(`已解封：${cidr}`, 'ok');
      } catch (err) { b.disabled = false; toast(err.message, 'err'); }
    };
  });
}

