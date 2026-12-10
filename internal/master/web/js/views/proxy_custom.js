import { api, closeModal, copyText, esc, showModal, syncHashRoute, toast } from '../api.js?v=79';

const TESTER_STORAGE_KEY = 'op_proxy_tester_node_id';
const MIN_BLANK_ROWS = 10;

let testerNodesCache = [];
let selectedTesterNodeID = '';
try {
  selectedTesterNodeID = localStorage.getItem(TESTER_STORAGE_KEY) || '';
} catch {}

function saveTesterNodeID(id) {
  selectedTesterNodeID = id || '';
  try {
    if (selectedTesterNodeID) localStorage.setItem(TESTER_STORAGE_KEY, selectedTesterNodeID);
    else localStorage.removeItem(TESTER_STORAGE_KEY);
  } catch {}
}

function getEffectiveTesterNode(testers) {
  const list = Array.isArray(testers) ? testers : testerNodesCache;
  if (!list.length) return null;
  let found = list.find(t => t.node_id === selectedTesterNodeID);
  if (found) return found;
  const onlineFirst = list.find(t => t.online) || list[0];
  if (onlineFirst) {
    saveTesterNodeID(onlineFirst.node_id);
    return onlineFirst;
  }
  return null;
}

function testerBtnLabel(testers) {
  const cur = getEffectiveTesterNode(testers);
  if (!cur) return '🖥️ 选择测速机器（无 sing-box 节点）';
  return `🖥️ 测速机器：${cur.alias}${cur.online ? '' : ' (离线)'}`;
}

function openTesterNodePickerModal(testers, onPicked) {
  const list = Array.isArray(testers) ? testers : testerNodesCache;
  const card = showModal(`
    <h3>🖥️ 选择测速机器（已通过项目安装 sing-box）</h3>
    <div class="muted" style="font-size:12px;margin-bottom:10px">测速会在所选机器上临时拉起本地 <code>sing-box</code> 测试单节点或整条链式代理到 Cloudflare 204 的真实延迟（不触碰 Google、不影响该机线上代理端口）。</div>
    ${list.length === 0 ? `
      <div style="padding:18px;text-align:center;border-radius:8px;background:var(--ui-surface-2);border:1px solid var(--ui-border);font-size:12.5px" class="muted">
        当前还没有通过本项目安装 <code>sing-box</code> 的在线机器。<br>请先在「代理协议部署」里任选一台机器开启任意代理协议，系统会自动安装 <code>sing-box</code>。
      </div>
    ` : `
      <div style="display:flex;flex-direction:column;gap:8px;max-height:360px;overflow-y:auto">
        ${list.map(t => {
          const active = t.node_id === selectedTesterNodeID;
          const ip = t.public_ipv4 || t.public_ipv6 || '-';
          const protos = Array.isArray(t.active_protocols) && t.active_protocols.length
            ? t.active_protocols.join(', ')
            : 'sing-box 已安装';
          return `
            <div style="display:flex;align-items:center;justify-content:space-between;gap:10px;padding:9px 11px;border-radius:8px;background:var(--ui-surface-2);border:1px solid ${active ? 'var(--ui-accent)' : 'var(--ui-border)'}">
              <div style="min-width:0;flex:1">
                <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap">
                  <strong>${esc(t.alias || t.node_id)}</strong>
                  <span class="badge ${t.online ? 'ok' : 'danger'}">${t.online ? '在线' : '离线'}</span>
                  ${active ? '<span class="badge accent">当前已选</span>' : ''}
                </div>
                <div class="muted mono" style="font-size:11px;margin-top:3px;word-break:break-all">${esc(ip)} · ${esc(protos)}</div>
              </div>
              <button type="button" class="btn sm ${active ? 'primary' : ''}" data-pick-tester="${esc(t.node_id)}" ${t.online ? '' : 'disabled'}>${active ? '已选中' : '用此机测速'}</button>
            </div>
          `;
        }).join('')}
      </div>
    `}
    <div class="btn-row" style="justify-content:flex-end;margin-top:12px">
      <button type="button" class="btn" id="testerPickerClose">关闭</button>
    </div>
  `);
  card.querySelector('#testerPickerClose').onclick = closeModal;
  card.querySelectorAll('[data-pick-tester]').forEach(btn => {
    btn.onclick = () => {
      saveTesterNodeID(btn.dataset.pickTester);
      closeModal();
      const picked = list.find(x => x.node_id === selectedTesterNodeID);
      if (picked) toast(`已切换测速机器：${picked.alias}`, 'ok');
      if (onPicked) onPicked(picked);
    };
  });
}

function deepClone(obj) {
  return JSON.parse(JSON.stringify(obj));
}

function fmtShortDate(iso) {
  if (!iso) return '-';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso);
  const p = n => String(n).padStart(2, '0');
  return `${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`;
}

function protoLabel(p) {
  const map = {
    vless: 'VLESS', vless_reality: 'VLESS',
    vmess: 'VMess', vmess_ws: 'VMess',
    trojan: 'Trojan',
    ss: 'SS', ss2022: 'SS2022',
    hysteria2: 'Hy2',
    tuic: 'TUIC',
    socks5: 'SOCKS5',
    http: 'HTTP',
    anytls: 'AnyTLS',
    wireguard: 'WG',
  };
  return map[String(p || '').toLowerCase()] || String(p || '-').toUpperCase();
}

function computeClientHopFP(h) {
  if (h && h.fingerprint) return h.fingerprint;
  return `${String(h.protocol || '').toLowerCase()}|${String(h.server || '').toLowerCase()}|${h.port || 0}|${h.name || ''}`;
}

function buildChainDisplayName(hops) {
  if (!Array.isArray(hops) || !hops.length) return '';
  return hops.map(h => h.name || `${protoLabel(h.protocol)}-${h.server}`).join(' → ');
}

function openTestErrorModal(res) {
  if (!res) return;
  const card = showModal(`
    <h3>❌ 测速诊断详情</h3>
    <div style="display:flex;flex-direction:column;gap:8px;font-size:12.5px">
      <div style="padding:9px 11px;border-radius:8px;background:var(--ui-surface-2);border:1px solid var(--ui-border)">
        <div><strong>结论：</strong><span style="color:var(--ui-danger)">${esc(res.error || '测速失败')}</span></div>
        ${res.tester_node_alias ? `<div class="muted" style="margin-top:4px"><strong>测速机器：</strong>${esc(res.tester_node_alias)}</div>` : ''}
        ${res.tested_target ? `<div class="muted mono" style="margin-top:4px;word-break:break-all"><strong>测试链路：</strong>${esc(res.tested_target)}</div>` : ''}
      </div>
      ${res.detail ? `
        <div>
          <div class="muted" style="font-size:11.5px;margin-bottom:4px">sing-box / 底层错误详情：</div>
          <pre class="code-box" style="margin:0;max-height:220px;overflow:auto;font-size:11.5px;white-space:pre-wrap;word-break:break-all">${esc(res.detail)}</pre>
        </div>
      ` : ''}
    </div>
    <div class="btn-row" style="justify-content:flex-end;margin-top:12px">
      <button type="button" class="btn primary" id="testErrClose">知道了</button>
    </div>
  `);
  card.querySelector('#testErrClose').onclick = closeModal;
}

function renderLatencyBadge(res, rowKey = '') {
  if (!res) return '<span class="muted" style="font-size:11.5px">-</span>';
  if (res.testing) return '<span class="badge warn">⏳ 测速…</span>';
  if (res.ok) {
    const ms = Number(res.latency_ms) || 1;
    const cls = ms <= 180 ? 'ok' : (ms <= 450 ? 'warn' : 'danger');
    return `<span class="badge ${cls}" title="经 ${esc(res.tester_node_alias || '')} 实测 HTTP ${res.status_code || 204}">${ms}ms</span>`;
  }
  const shortTxt = String(res.error || '失败').replace(/^Get\s+"[^"]+":\s*/i, '');
  const disp = shortTxt.length > 10 ? shortTxt.slice(0, 10) + '…' : shortTxt;
  return `<button type="button" class="badge danger pc-err-badge" data-err-key="${esc(rowKey)}" style="border:0;cursor:pointer" title="点击查看完整错误：${esc(res.detail || res.error || '')}">✗ ${esc(disp)}</button>`;
}

async function runProxyTest(hops, testers, onNeedPicker) {
  const cur = getEffectiveTesterNode(testers);
  if (!cur || !cur.online) {
    toast('请先选择一台在线且安装了 sing-box 的测速机器', 'warn');
    if (onNeedPicker) onNeedPicker();
    return null;
  }
  try {
    return await api('/api/proxy/custom/test', {
      method: 'POST',
      json: { tester_node_id: cur.node_id, hops },
    });
  } catch (err) {
    return { ok: false, error: err.message || '请求失败' };
  }
}

// ==================== Paste Import & Smart Dedup Modal ====================

function openPasteImportModal(onImported) {
  let scannedItems = [];
  let checkedIdx = new Set();

  const card = showModal(`
    <h3>📥 粘贴导入外部代理配置</h3>
    <div id="impStep1">
      <div class="muted" style="font-size:12px;margin-bottom:8px">
        随便粘贴可用配置即可：支持 <strong>Clash / Mihomo YAML</strong>（自动识别单节点与 <code>dialer-proxy</code> 链式代理）、<strong>sing-box JSON</strong>（支持 <code>detour</code> 链式）、<strong>Base64 订阅</strong> 或 <strong>明文多行节点链接</strong>（vless / vmess / trojan / ss / hy2 / tuic / socks5 / http）。
      </div>
      <textarea id="impRawText" rows="8" class="input mono" style="font-size:12px;resize:vertical" placeholder="粘贴 Clash YAML、sing-box JSON、Base64 订阅或节点分享链接…"></textarea>
      <div class="btn-row" style="justify-content:flex-end;margin-top:10px">
        <button type="button" class="btn" id="impCancel1">取消</button>
        <button type="button" class="btn primary" id="impScanBtn">🔍 自动扫描节点与去重</button>
      </div>
    </div>
    <div id="impStep2" class="hidden">
      <div id="impSummaryBar" style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;margin-bottom:8px"></div>
      <div class="btn-row" style="margin-bottom:8px;flex-wrap:wrap">
        <button type="button" class="btn sm accent" id="impSelUnique">仅选非重复（去重）</button>
        <button type="button" class="btn sm" id="impSelAll">全选（含重复）</button>
        <button type="button" class="btn sm" id="impSelNone">清空勾选</button>
        <button type="button" class="btn sm" id="impBackStep1">← 重新粘贴</button>
      </div>
      <div id="impPreviewList" style="max-height:330px;overflow-y:auto;border:1px solid var(--ui-border);border-radius:8px"></div>
      <div class="btn-row" style="justify-content:space-between;margin-top:12px;flex-wrap:wrap;gap:8px">
        <span id="impPickedHint" class="muted" style="font-size:12px"></span>
        <div class="btn-row">
          <button type="button" class="btn" id="impCancel2">取消</button>
          <button type="button" class="btn ok" id="impDoSkipDup">⏭️ 跳过重复并导入</button>
          <button type="button" class="btn primary" id="impDoAllChecked">导入已勾选</button>
        </div>
      </div>
    </div>
  `);
  card.style.maxWidth = '760px';

  const step1 = card.querySelector('#impStep1');
  const step2 = card.querySelector('#impStep2');
  const rawEl = card.querySelector('#impRawText');
  const scanBtn = card.querySelector('#impScanBtn');

  card.querySelector('#impCancel1').onclick = closeModal;
  card.querySelector('#impCancel2').onclick = closeModal;
  card.querySelector('#impBackStep1').onclick = () => {
    step2.classList.add('hidden');
    step1.classList.remove('hidden');
  };

  const paintPreview = () => {
    const host = card.querySelector('#impPreviewList');
    const hint = card.querySelector('#impPickedHint');
    hint.textContent = `已勾选 ${checkedIdx.size} / ${scannedItems.length} 条`;
    host.innerHTML = `<table class="table bl-compact-table">
      <thead><tr><th style="width:30px"></th><th>节点名称 / 链路</th><th>类型</th><th>服务器</th><th>去重检测</th></tr></thead>
      <tbody>${scannedItems.map((it, i) => {
        const isChain = it.kind === 'chain' || (it.hops && it.hops.length > 1);
        const lastHop = (it.hops && it.hops.length) ? it.hops[it.hops.length - 1] : {};
        const routeTxt = isChain
          ? `<div class="muted" style="font-size:11px;margin-top:2px">${it.hops.map(h => esc(h.name)).join(' → ')}</div>`
          : '';
        let dupBadge = '<span class="badge ok">🆕 新节点</span>';
        if (it.duplicate) {
          if (it.dup_source === 'project') {
            dupBadge = `<span class="badge warn" title="与项目节点「${esc(it.dup_match_name || '')}」相同">♻️ 重复(项目节点)</span>`;
          } else if (it.dup_source === 'existing') {
            dupBadge = `<span class="badge warn" title="与已添加节点「${esc(it.dup_match_name || '')}」相同">♻️ 重复(已添加)</span>`;
          } else {
            dupBadge = `<span class="badge" title="与本次导入前文重复">♻️ 重复(本次)</span>`;
          }
        }
        return `<tr>
          <td><input type="checkbox" class="imp-row-cb" data-idx="${i}" ${checkedIdx.has(i) ? 'checked' : ''}></td>
          <td><strong>${esc(it.name)}</strong>${routeTxt}</td>
          <td>${isChain ? `<span class="badge accent">链式 ${it.hops.length}跳</span>` : `<span class="badge">${esc(protoLabel(lastHop.protocol))}</span>`}</td>
          <td class="mono muted" style="font-size:11.5px">${esc(lastHop.server || '-')}:${lastHop.port || '-'}</td>
          <td>${dupBadge}</td>
        </tr>`;
      }).join('')}</tbody>
    </table>`;
    host.querySelectorAll('.imp-row-cb').forEach(cb => {
      cb.onchange = () => {
        const idx = Number(cb.dataset.idx);
        if (cb.checked) checkedIdx.add(idx); else checkedIdx.delete(idx);
        hint.textContent = `已勾选 ${checkedIdx.size} / ${scannedItems.length} 条`;
      };
    });
  };

  scanBtn.onclick = async () => {
    const raw = rawEl.value.trim();
    if (!raw) { toast('请先粘贴配置或节点链接', 'warn'); return; }
    scanBtn.disabled = true;
    scanBtn.textContent = '扫描解析中…';
    try {
      const res = await api('/api/proxy/custom/import/scan', { method: 'POST', json: { raw } });
      scannedItems = Array.isArray(res.items) ? res.items : [];
      if (!scannedItems.length) {
        toast('未扫描到可用节点', 'warn');
        return;
      }
      checkedIdx = new Set();
      scannedItems.forEach((it, idx) => { if (!it.duplicate) checkedIdx.add(idx); });
      const fmtMap = { clash_yaml: 'Clash / Mihomo YAML', singbox_json: 'sing-box JSON', base64: 'Base64 订阅', raw_uri: '节点分享链接' };
      card.querySelector('#impSummaryBar').innerHTML = `
        <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap">
          <span class="badge info">识别格式：${esc(fmtMap[res.format] || res.format)}</span>
          <span class="badge ok">新节点 ${res.new_count || 0}</span>
          ${res.dup_count ? `<span class="badge warn">重复 ${res.dup_count}</span>` : ''}
          ${res.chain_count ? `<span class="badge accent">含链式 ${res.chain_count}</span>` : ''}
        </div>
      `;
      step1.classList.add('hidden');
      step2.classList.remove('hidden');
      paintPreview();
    } catch (err) {
      toast(err.message || '解析失败', 'err');
    } finally {
      scanBtn.disabled = false;
      scanBtn.textContent = '🔍 自动扫描节点与去重';
    }
  };

  card.querySelector('#impSelUnique').onclick = () => {
    checkedIdx = new Set();
    scannedItems.forEach((it, idx) => { if (!it.duplicate) checkedIdx.add(idx); });
    paintPreview();
  };
  card.querySelector('#impSelAll').onclick = () => {
    checkedIdx = new Set(scannedItems.map((_, i) => i));
    paintPreview();
  };
  card.querySelector('#impSelNone').onclick = () => {
    checkedIdx.clear();
    paintPreview();
  };

  const doCommit = async (skipDup) => {
    const items = Array.from(checkedIdx)
      .sort((a, b) => a - b)
      .map(i => scannedItems[i])
      .filter(it => it && (!skipDup || !it.duplicate));
    if (!items.length) {
      toast(skipDup ? '没有可导入的非重复节点' : '请至少勾选 1 个节点', 'warn');
      return;
    }
    try {
      const res = await api('/api/proxy/custom/nodes', {
        method: 'POST',
        json: { items, skip_duplicates: skipDup },
      });
      closeModal();
      toast(`成功导入 ${res.imported || 0} 个节点${res.skipped ? `（已自动跳过重复 ${res.skipped} 个）` : ''}`, 'ok');
      if (onImported) onImported(res);
    } catch (err) {
      toast(err.message || '导入失败', 'err');
    }
  };
  card.querySelector('#impDoSkipDup').onclick = () => doCommit(true);
  card.querySelector('#impDoAllChecked').onclick = () => doCommit(false);
}

// ==================== Manager View (/proxy/custom) ====================

let mgrSearch = '';
let mgrKindFilter = 'all';
const mgrTestResults = new Map();

export async function renderCustomProxyManagerView(container, nav) {
  syncHashRoute('proxy/custom');
  container.innerHTML = `<div class="muted" style="padding:14px">正在加载自定义节点链接管理…</div>`;
  const data = await api('/api/proxy/custom/overview');
  const subs = Array.isArray(data.subs) ? data.subs : [];
  const customNodes = Array.isArray(data.custom_nodes) ? data.custom_nodes : [];
  const projNodes = Array.isArray(data.project_nodes) ? data.project_nodes : [];
  testerNodesCache = Array.isArray(data.tester_nodes) ? data.tester_nodes : [];

  const refreshTesterBtn = () => {
    const b = container.querySelector('#btnMgrPickTester');
    if (b) b.textContent = testerBtnLabel(testerNodesCache);
  };

  container.innerHTML = `
    <div class="breadcrumb-bar" style="margin-bottom:10px">
      <div class="crumb-left">
        <button type="button" class="btn sm" id="btnBackToProxy">← 返回代理部署</button>
        <div class="crumb-trail">
          <a class="crumb-link" data-nav href="/proxy">代理协议部署</a>
          <span class="muted">/</span>
          <span>自定义节点链接</span>
        </div>
      </div>
      <div class="btn-row" style="flex-wrap:wrap">
        <button type="button" class="btn sm" id="btnMgrPickTester">${esc(testerBtnLabel(testerNodesCache))}</button>
        <button type="button" class="btn sm accent" id="btnMgrImport">📥 粘贴导入外部节点</button>
        <button type="button" class="btn sm primary" id="btnMgrNewSub">＋ 新建自定义订阅</button>
      </div>
    </div>

    <div class="compact-panel" style="margin-bottom:14px">
      <div class="compact-toolbar">
        <div>
          <span class="title">📑 我保存的自定义订阅配置 (${subs.length})</span>
          <span class="muted" style="font-size:11.5px;margin-left:8px">支持多套独立订阅 · Clash 订阅原生支持单节点与链式代理</span>
        </div>
        <span class="badge">项目节点 ${projNodes.length} · 外部节点 ${customNodes.length}</span>
      </div>
      ${subs.length === 0 ? `
        <div class="muted" style="text-align:center;padding:24px;font-size:12.5px">
          暂无保存的自定义订阅配置。点击右上角「＋ 新建自定义订阅」进入左右拖拽编排画布，自由挑选节点并搭建链式代理。
        </div>
      ` : `
        <div class="table-wrap"><table class="table bl-compact-table">
          <thead><tr><th>订阅名称</th><th>包含内容</th><th>更新时间</th><th>订阅链接与操作</th></tr></thead>
          <tbody>${subs.map(s => `
            <tr>
              <td>
                <strong>${esc(s.name)}</strong>
                ${s.remark ? `<div class="muted" style="font-size:11px">${esc(s.remark)}</div>` : ''}
              </td>
              <td>
                <span class="badge">${s.single_count || 0} 单节点</span>
                ${(s.chain_count || 0) > 0 ? `<span class="badge accent" style="margin-left:4px">${s.chain_count} 链式代理</span>` : ''}
              </td>
              <td class="mono muted" style="font-size:11.5px">${fmtShortDate(s.updated_at)}</td>
              <td>
                <div class="btn-row" style="flex-wrap:wrap;gap:5px">
                  <button type="button" class="btn sm primary sub-open-btn" data-sub-id="${esc(s.id)}">✏️ 编排详情</button>
                  <button type="button" class="btn sm ok sub-copy-btn" data-url="${esc(s.urls?.clash || '')}" data-kind="clash" data-chains="${s.chain_count || 0}">📋 Clash 订阅</button>
                  <button type="button" class="btn sm sub-copy-btn" data-url="${esc(s.urls?.base64 || '')}" data-kind="base64" data-chains="${s.chain_count || 0}">Base64</button>
                  <button type="button" class="btn sm sub-copy-btn" data-url="${esc(s.urls?.raw || '')}" data-kind="raw" data-chains="${s.chain_count || 0}">Raw</button>
                  <button type="button" class="btn sm danger sub-del-btn" data-sub-id="${esc(s.id)}" data-sub-name="${esc(s.name)}">删除</button>
                </div>
              </td>
            </tr>
          `).join('')}</tbody>
        </table></div>
      `}
    </div>

    <div class="compact-panel">
      <div class="compact-toolbar" style="flex-wrap:wrap;gap:8px">
        <div class="btn-row" style="flex-wrap:wrap;flex:1">
          <span class="title" style="margin-right:6px">🔌 我添加的外部节点 (${customNodes.length})</span>
          <input id="mgrNodeSearch" class="input" style="max-width:190px;height:27px;padding:3px 8px;font-size:12px" placeholder="搜索名称 / 服务器..." value="${esc(mgrSearch)}">
          <button type="button" class="btn sm ${mgrKindFilter === 'all' ? 'primary' : ''}" data-mkf="all">全部</button>
          <button type="button" class="btn sm ${mgrKindFilter === 'single' ? 'primary' : ''}" data-mkf="single">单节点</button>
          <button type="button" class="btn sm ${mgrKindFilter === 'chain' ? 'primary' : ''}" data-mkf="chain">链式代理</button>
        </div>
        <div class="btn-row">
          <button type="button" class="btn sm" id="btnMgrTestAll" ${customNodes.length ? '' : 'disabled'}>⚡ 批量测速</button>
          <button type="button" class="btn sm accent" id="btnMgrImport2">📥 粘贴导入</button>
        </div>
      </div>
      <div class="table-wrap" id="mgrNodesTableWrap"></div>
    </div>
  `;

  const paintCustomNodes = () => {
    const wrap = container.querySelector('#mgrNodesTableWrap');
    const list = customNodes.filter(n => {
      const isChain = n.kind === 'chain' || (n.hops && n.hops.length > 1);
      if (mgrKindFilter === 'single' && isChain) return false;
      if (mgrKindFilter === 'chain' && !isChain) return false;
      if (mgrSearch) {
        const q = mgrSearch.toLowerCase();
        const hay = `${n.name} ${n.server} ${n.protocol} ${(n.hops || []).map(h => h.name).join(' ')}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
    if (!list.length) {
      wrap.innerHTML = `<div class="muted" style="text-align:center;padding:22px;font-size:12.5px">${customNodes.length === 0 ? '尚未添加额外代理节点。点击「📥 粘贴导入」可自动扫描 Clash / sing-box / Base64 / 节点链接并智能去重。' : '没有匹配筛选条件的外部节点'}</div>`;
      return;
    }
    wrap.innerHTML = `<table class="table bl-compact-table">
      <thead><tr><th>节点名称（点击改名）</th><th>协议 / 链式路径</th><th>出口地址</th><th style="width:110px">测速结果</th><th style="width:130px">操作</th></tr></thead>
      <tbody>${list.map(n => {
        const isChain = n.kind === 'chain' || (n.hops && n.hops.length > 1);
        const chainHTML = isChain
          ? `<div class="pc-chain-flow">${n.hops.map((h, idx) => `<span class="pc-hop-pill">${esc(h.name)}</span>${idx < n.hops.length - 1 ? '<span class="pc-arrow">→</span>' : ''}`).join('')}</div>`
          : `<span class="badge">${esc(protoLabel(n.protocol))}</span>`;
        return `<tr>
          <td><span class="wl-remark-editable ext-rename-span" data-id="${esc(n.id)}" title="点击修改名称"><span>${esc(n.name)}</span><span class="wl-remark-pen">✎</span></span></td>
          <td>${chainHTML}</td>
          <td class="mono muted" style="font-size:11.5px">${esc(n.server || '-')}:${n.port || '-'}</td>
          <td data-mgr-lat="${esc(n.id)}">${renderLatencyBadge(mgrTestResults.get(n.id), n.id)}</td>
          <td>
            <div class="btn-row" style="gap:5px">
              <button type="button" class="btn sm mgr-test-one" data-id="${esc(n.id)}">⚡ 测速</button>
              <button type="button" class="btn sm danger mgr-del-one" data-id="${esc(n.id)}">删除</button>
            </div>
          </td>
        </tr>`;
      }).join('')}</tbody>
    </table>`;

    wrap.querySelectorAll('.ext-rename-span').forEach(span => {
      span.onclick = () => {
        if (span.dataset.editing === '1') return;
        const rec = customNodes.find(x => x.id === span.dataset.id);
        if (!rec) return;
        span.dataset.editing = '1';
        const orig = rec.name;
        const inp = document.createElement('input');
        inp.type = 'text';
        inp.className = 'input wl-remark-inline-input';
        inp.value = orig;
        span.innerHTML = '';
        span.classList.remove('wl-remark-editable');
        span.appendChild(inp);
        inp.focus();
        let done = false;
        const restore = (val) => {
          span.dataset.editing = '0';
          span.classList.add('wl-remark-editable');
          span.innerHTML = `<span>${esc(val)}</span><span class="wl-remark-pen">✎</span>`;
        };
        const commit = async () => {
          if (done) return;
          done = true;
          const next = inp.value.trim();
          if (!next || next === orig) { restore(orig); return; }
          try {
            await api(`/api/proxy/custom/nodes/${encodeURIComponent(rec.id)}`, { method: 'PUT', json: { name: next } });
            rec.name = next;
            restore(next);
            toast('已更新节点名称', 'ok');
          } catch (e) { restore(orig); toast(e.message, 'err'); }
        };
        inp.onkeydown = (e) => { if (e.key === 'Enter') { e.preventDefault(); commit(); } else if (e.key === 'Escape') { done = true; restore(orig); } };
        inp.onblur = commit;
      };
    });

    wrap.querySelectorAll('.mgr-test-one').forEach(btn => {
      btn.onclick = async () => {
        const rec = customNodes.find(x => x.id === btn.dataset.id);
        if (!rec) return;
        const cell = wrap.querySelector(`[data-mgr-lat="${CSS.escape(rec.id)}"]`);
        mgrTestResults.set(rec.id, { testing: true });
        if (cell) cell.innerHTML = renderLatencyBadge({ testing: true });
        const res = await runProxyTest(rec.hops, testerNodesCache, () => openTesterNodePickerModal(testerNodesCache, refreshTesterBtn));
        if (!res) { mgrTestResults.delete(rec.id); if (cell) cell.innerHTML = renderLatencyBadge(null); return; }
        mgrTestResults.set(rec.id, res);
        if (cell) {
          cell.innerHTML = renderLatencyBadge(res, rec.id);
          const eb = cell.querySelector('.pc-err-badge');
          if (eb) eb.onclick = () => openTestErrorModal(res);
        }
      };
    });
    wrap.querySelectorAll('.pc-err-badge').forEach(eb => {
      eb.onclick = () => {
        const res = mgrTestResults.get(eb.dataset.errKey);
        if (res) openTestErrorModal(res);
      };
    });

    wrap.querySelectorAll('.mgr-del-one').forEach(btn => {
      btn.onclick = async () => {
        try {
          await api(`/api/proxy/custom/nodes/${encodeURIComponent(btn.dataset.id)}`, { method: 'DELETE' });
          toast('已删除外部节点', 'ok');
          renderCustomProxyManagerView(container, nav);
        } catch (e) { toast(e.message, 'err'); }
      };
    });
  };

  container.querySelector('#btnBackToProxy').onclick = () => nav.goProxyOverview();
  container.querySelector('#btnMgrPickTester').onclick = () => openTesterNodePickerModal(testerNodesCache, refreshTesterBtn);
  const doImport = () => openPasteImportModal(() => renderCustomProxyManagerView(container, nav));
  container.querySelector('#btnMgrImport').onclick = doImport;
  container.querySelector('#btnMgrImport2').onclick = doImport;

  container.querySelector('#btnMgrNewSub').onclick = () => {
    const card = showModal(`
      <h3>＋ 新建自定义订阅配置</h3>
      <div class="form-row"><label>订阅名称</label><input id="newSubName" class="input" placeholder="如：主力日常 / 养号专线 / 链式优选"></div>
      <div class="form-row"><label>备注（可选）</label><input id="newSubRemark" class="input" placeholder="简单记录用途"></div>
      <div class="btn-row" style="justify-content:flex-end;margin-top:12px">
        <button type="button" class="btn" id="nsCancel">取消</button>
        <button type="button" class="btn primary" id="nsCreate">创建并进入编排 →</button>
      </div>
    `);
    card.querySelector('#nsCancel').onclick = closeModal;
    card.querySelector('#nsCreate').onclick = async () => {
      const name = card.querySelector('#newSubName').value.trim() || '自定义订阅';
      const remark = card.querySelector('#newSubRemark').value.trim();
      try {
        const res = await api('/api/proxy/custom/subs', { method: 'POST', json: { name, remark, items: [] } });
        closeModal();
        if (res && res.sub && res.sub.id) {
          nav.openCustomSubEditor(res.sub.id);
        } else {
          renderCustomProxyManagerView(container, nav);
        }
      } catch (e) { toast(e.message, 'err'); }
    };
  };

  container.querySelectorAll('.sub-open-btn').forEach(btn => {
    btn.onclick = () => nav.openCustomSubEditor(btn.dataset.subId);
  });
  container.querySelectorAll('.sub-copy-btn').forEach(btn => {
    btn.onclick = () => {
      const url = btn.dataset.url || '';
      const chains = Number(btn.dataset.chains || 0);
      copyText(url);
      if (chains > 0 && btn.dataset.kind !== 'clash') {
        toast('已复制链接（提示：链式代理仅 Clash 订阅生效，Base64/Raw 仅导出单节点）', 'warn');
      }
    };
  });
  container.querySelectorAll('.sub-del-btn').forEach(btn => {
    btn.onclick = async () => {
      if (!confirm(`确定删除自定义订阅「${btn.dataset.subName}」吗？其对应订阅链接将立即失效。`)) return;
      try {
        await api(`/api/proxy/custom/subs/${encodeURIComponent(btn.dataset.subId)}`, { method: 'DELETE' });
        toast('已删除自定义订阅', 'ok');
        renderCustomProxyManagerView(container, nav);
      } catch (e) { toast(e.message, 'err'); }
    };
  });

  container.querySelector('#btnMgrTestAll').onclick = async () => {
    const cur = getEffectiveTesterNode(testerNodesCache);
    if (!cur || !cur.online) {
      openTesterNodePickerModal(testerNodesCache, refreshTesterBtn);
      return;
    }
    toast(`正在使用「${cur.alias}」批量测试 ${customNodes.length} 个外部节点…`, 'info');
    const queue = [...customNodes];
    const worker = async () => {
      while (queue.length) {
        const rec = queue.shift();
        const cell = container.querySelector(`[data-mgr-lat="${CSS.escape(rec.id)}"]`);
        mgrTestResults.set(rec.id, { testing: true });
        if (cell) cell.innerHTML = renderLatencyBadge({ testing: true });
        const res = await runProxyTest(rec.hops, testerNodesCache);
        if (res) {
          mgrTestResults.set(rec.id, res);
          if (cell) {
            cell.innerHTML = renderLatencyBadge(res, rec.id);
            const eb = cell.querySelector('.pc-err-badge');
            if (eb) eb.onclick = () => openTestErrorModal(res);
          }
        }
      }
    };
    await Promise.all([worker(), worker(), worker()]);
    toast('外部节点批量测速完成', 'ok');
  };

  let st = null;
  container.querySelector('#mgrNodeSearch').oninput = (e) => {
    mgrSearch = e.target.value;
    clearTimeout(st);
    st = setTimeout(paintCustomNodes, 100);
  };
  container.querySelectorAll('[data-mkf]').forEach(btn => {
    btn.onclick = () => {
      mgrKindFilter = btn.dataset.mkf;
      container.querySelectorAll('[data-mkf]').forEach(x => x.classList.toggle('primary', x.dataset.mkf === mgrKindFilter));
      paintCustomNodes();
    };
  });

  paintCustomNodes();
}

// ==================== Dual-Table Symmetric Drag-and-Drop Chain Editor (/proxy/custom/<id>) ====================

export async function renderCustomProxyEditorView(container, subID, nav) {
  syncHashRoute(`proxy/custom/${encodeURIComponent(subID)}`);
  container.innerHTML = `<div class="muted" style="padding:14px">正在加载自定义订阅编排器…</div>`;

  const [ov, subResp] = await Promise.all([
    api('/api/proxy/custom/overview'),
    api(`/api/proxy/custom/subs/${encodeURIComponent(subID)}`),
  ]);
  const sub = subResp.sub;
  if (!sub) {
    toast('该自定义订阅不存在', 'err');
    nav.openCustomManager();
    return;
  }

  testerNodesCache = Array.isArray(ov.tester_nodes) ? ov.tester_nodes : [];
  const projNodes = Array.isArray(ov.project_nodes) ? ov.project_nodes : [];
  const customNodes = Array.isArray(ov.custom_nodes) ? ov.custom_nodes : [];

  let rowSeq = 1;
  const nextRowKey = () => `r_${rowSeq++}`;

  const makeRow = (entry, meta = {}) => ({
    rowKey: nextRowKey(),
    section: meta.section || 'scratch', // 'project' | 'custom' | 'scratch' | 'right'
    cn_locked: !!meta.cn_locked,
    node_status: meta.node_status || '',
    alt_server: meta.alt_server || '',
    entry: entry ? {
      name: entry.name || buildChainDisplayName(entry.hops),
      kind: (entry.hops && entry.hops.length > 1) ? 'chain' : 'single',
      hops: deepClone(entry.hops || []),
    } : null,
  });

  // Left table slots: project rows + custom external rows + at least 10 blank rows
  let leftSlots = [
    ...projNodes.map(p => makeRow({ name: p.name, kind: 'single', hops: p.hops }, { section: 'project', cn_locked: p.cn_locked, node_status: p.node_status, alt_server: p.alt_server || '' })),
    ...customNodes.map(c => makeRow({ name: c.name, kind: c.kind, hops: c.hops }, { section: 'custom' })),
  ];
  // Right table slots: saved subscription items + at least 10 blank rows
  let rightSlots = (Array.isArray(sub.items) ? sub.items : []).map(it => makeRow(it, { section: 'right' }));

  const ensureMinBlanks = (slots, defaultSection) => {
    const blankCount = slots.filter(s => !s.entry).length;
    if (blankCount < MIN_BLANK_ROWS) {
      for (let i = 0; i < MIN_BLANK_ROWS - blankCount; i++) {
        slots.push(makeRow(null, { section: defaultSection }));
      }
    }
  };
  ensureMinBlanks(leftSlots, 'scratch');
  ensureMinBlanks(rightSlots, 'right');

  let dirty = false;
  let leftSearch = '';
  let leftHideCN = false;
  let dragPayload = null; // { side, rowKey, entry }
  const testResults = new Map(); // rowKey -> ProxyTestResult

  const markDirty = (val = true) => {
    dirty = val;
    const badge = container.querySelector('#edDirtyBadge');
    if (badge) badge.classList.toggle('hidden', !dirty);
  };

  const refreshTesterBtn = () => {
    const b = container.querySelector('#btnEdPickTester');
    if (b) b.textContent = testerBtnLabel(testerNodesCache);
  };

  const findSlot = (side, rowKey) => {
    const arr = side === 'left' ? leftSlots : rightSlots;
    return arr.find(s => s.rowKey === rowKey) || null;
  };

  // Apply drag-copy or drag-chain onto ANY target slot (left or right, blank or occupied — 100% symmetric!)
  const applyDropOntoSlot = (srcEntry, targetSide, targetRowKey) => {
    if (!srcEntry || !srcEntry.hops || !srcEntry.hops.length) return;
    const target = findSlot(targetSide, targetRowKey);
    if (!target) return;

    if (!target.entry) {
      // Drop onto blank row -> COPY node (or full chain) into this blank row
      target.entry = {
        name: srcEntry.name || buildChainDisplayName(srcEntry.hops),
        kind: srcEntry.hops.length > 1 ? 'chain' : 'single',
        hops: deepClone(srcEntry.hops),
      };
      ensureMinBlanks(targetSide === 'left' ? leftSlots : rightSlots, targetSide === 'left' ? 'scratch' : 'right');
      if (targetSide === 'right') markDirty(true);
      paintBothTables();
      return;
    }

    // Drop onto occupied row -> CHAIN srcEntry behind target.entry (target -> src)
    const existingFPs = new Set(target.entry.hops.map(computeClientHopFP));
    const incomingHops = deepClone(srcEntry.hops);
    const dupHop = incomingHops.find(h => existingFPs.has(computeClientHopFP(h)));
    if (dupHop) {
      toast(`不能将相同节点「${dupHop.name}」重复串联在同一条链式代理中`, 'warn');
      return;
    }
    if (target.entry.hops.length + incomingHops.length > 6) {
      toast('单条链式代理最多支持 6 跳', 'warn');
      return;
    }
    const mergedHops = target.entry.hops.concat(incomingHops);
    target.entry = {
      name: buildChainDisplayName(mergedHops),
      kind: 'chain',
      hops: mergedHops,
    };
    testResults.delete(target.rowKey);
    if (targetSide === 'right') markDirty(true);
    paintBothTables();
    toast(`已串联链式代理：${target.entry.name}`, 'ok');
  };

  const quickCopyToRight = (srcEntry) => {
    const firstBlank = rightSlots.find(s => !s.entry);
    if (firstBlank) {
      applyDropOntoSlot(srcEntry, 'right', firstBlank.rowKey);
    }
  };

  const openQuickChainModal = (srcEntry) => {
    const rightOccupied = rightSlots.filter(s => s.entry);
    const leftOccupied = leftSlots.filter(s => s.entry);
    const card = showModal(`
      <h3>🔗 将「${esc(srcEntry.name)}」串联到指定节点后面</h3>
      <div class="muted" style="font-size:12px;margin-bottom:10px">点击下方任意已有节点，即可把「${esc(srcEntry.name)}」接到它的箭头后面（形成 <strong>目标节点 → ${esc(srcEntry.name)}</strong> 链式代理），原节点保留不变。</div>
      <div style="font-size:12px;font-weight:700;margin-bottom:6px">右侧（当前订阅配置）</div>
      ${rightOccupied.length === 0 ? `<div class="muted" style="font-size:12px;margin-bottom:10px">右侧暂无已有节点，可先点「复制到右侧空白行」。</div>` : `
        <div style="display:flex;flex-direction:column;gap:6px;max-height:200px;overflow-y:auto;margin-bottom:10px">
          ${rightOccupied.map(s => `
            <button type="button" class="btn sm" style="justify-content:space-between" data-qc-side="right" data-qc-key="${esc(s.rowKey)}">
              <span>${esc(s.entry.name)}</span>
              <span class="muted">→ 接在其后</span>
            </button>
          `).join('')}
        </div>
      `}
      <details>
        <summary style="font-size:12px;cursor:pointer;color:var(--ui-muted)">或串联到左侧临时草稿节点后面 (${leftOccupied.length})</summary>
        <div style="display:flex;flex-direction:column;gap:6px;max-height:170px;overflow-y:auto;margin-top:6px">
          ${leftOccupied.map(s => `
            <button type="button" class="btn sm" style="justify-content:space-between" data-qc-side="left" data-qc-key="${esc(s.rowKey)}">
              <span>${esc(s.entry.name)}</span>
              <span class="muted">→ 接在其后</span>
            </button>
          `).join('')}
        </div>
      </details>
      <div class="btn-row" style="justify-content:space-between;margin-top:12px">
        <button type="button" class="btn sm accent" id="qcCopyBlank">＋ 直接复制到右侧空白行</button>
        <button type="button" class="btn" id="qcClose">关闭</button>
      </div>
    `);
    card.querySelector('#qcClose').onclick = closeModal;
    card.querySelector('#qcCopyBlank').onclick = () => { closeModal(); quickCopyToRight(srcEntry); };
    card.querySelectorAll('[data-qc-key]').forEach(btn => {
      btn.onclick = () => {
        closeModal();
        applyDropOntoSlot(srcEntry, btn.dataset.qcSide, btn.dataset.qcKey);
      };
    });
  };

  container.innerHTML = `
    <div class="breadcrumb-bar" style="margin-bottom:10px">
      <div class="crumb-left">
        <button type="button" class="btn sm" id="btnEdBack">← 返回管理</button>
        <input id="edSubName" class="input" style="max-width:220px;height:30px;padding:4px 9px;font-weight:700;font-size:13px" value="${esc(sub.name)}" placeholder="自定义订阅名称">
        <span id="edDirtyBadge" class="badge warn hidden">未保存</span>
      </div>
      <div class="btn-row" style="flex-wrap:wrap">
        <button type="button" class="btn sm" id="btnEdPickTester">${esc(testerBtnLabel(testerNodesCache))}</button>
        <button type="button" class="btn sm ok" id="btnEdCopyClash">📋 复制 Clash 订阅</button>
        <button type="button" class="btn sm" id="btnEdCopyB64">Base64</button>
        <button type="button" class="btn sm primary" id="btnEdSave">💾 保存配置</button>
      </div>
    </div>

    <div class="pc-tip-bar">
      <span>💡 <strong>操作规则（左右两侧完全一致）</strong>：拖拽永远是<strong>复制</strong>（原位置保留，只能手动删除）；拖到<strong>空白行</strong> = 复制节点；拖到<strong>已有节点行上</strong> = 自动串联到其箭头后形成<strong>链式代理</strong>（支持同侧拼链）；右侧内容点「保存配置」后正式生效。</span>
    </div>

    <div class="pc-split">
      <!-- LEFT PANEL -->
      <div class="compact-panel pc-pane">
        <div class="compact-toolbar" style="flex-wrap:wrap;gap:6px">
          <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap">
            <span class="title">📦 全部节点池（左）</span>
            <span id="edLeftCount" class="badge">0</span>
          </div>
          <div class="btn-row" style="flex-wrap:wrap;gap:5px">
            <input id="edLeftSearch" class="input" style="width:140px;height:26px;padding:3px 7px;font-size:11.5px" placeholder="搜索节点...">
            <label class="inline-field" style="font-size:11.5px;cursor:pointer"><input type="checkbox" id="edLeftHideCN"> 隐藏送中</label>
            <button type="button" class="btn sm" id="btnEdImport">📥 导入</button>
            <button type="button" class="btn sm" id="btnEdTestLeft">⚡ 测左侧</button>
          </div>
        </div>
        <div class="table-wrap pc-table-scroll" id="edLeftTableHost"></div>
      </div>

      <!-- RIGHT PANEL -->
      <div class="compact-panel pc-pane pc-pane-right">
        <div class="compact-toolbar" style="flex-wrap:wrap;gap:6px">
          <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap">
            <span class="title">🎯 当前订阅配置（右 · 保存生效）</span>
            <span id="edRightCount" class="badge accent">0</span>
          </div>
          <div class="btn-row" style="flex-wrap:wrap;gap:5px">
            <button type="button" class="btn sm" id="btnEdTestRight">⚡ 测右侧</button>
            <button type="button" class="btn sm danger" id="btnEdClearRight">清空右侧</button>
          </div>
        </div>
        <div class="table-wrap pc-table-scroll" id="edRightTableHost"></div>
      </div>
    </div>
  `;

  const renderSlotRow = (slot, side, displayIdx) => {
    if (!slot.entry) {
      return `<tr class="pc-row pc-row-blank" data-side="${side}" data-row-key="${esc(slot.rowKey)}">
        <td class="mono muted" style="width:32px;text-align:center;font-size:11px">${displayIdx}</td>
        <td colspan="3" class="pc-blank-cell">空白行 — 拖拽任意节点到此处复制</td>
      </tr>`;
    }
    const e = slot.entry;
    const isChain = e.hops.length > 1;
    const lastHop = e.hops[e.hops.length - 1] || {};
    const lat = testResults.get(slot.rowKey);

    const canSwapFamily = !isChain && !!slot.alt_server;
    const curIsV6 = String(lastHop.server || '').includes(':');
    const familyToggleBtn = canSwapFamily
      ? `<button type="button" class="btn xs pc-btn-ipfam" data-side="${side}" data-row-key="${esc(slot.rowKey)}" title="切换此节点使用 IPv4 / IPv6 地址（备用：${esc(slot.alt_server)}）">${curIsV6 ? 'IPv6⇄v4' : 'IPv4⇄v6'}</button>`
      : '';

    const chainDetail = isChain
      ? `<div class="pc-chain-flow">${e.hops.map((h, i) => `
          <span class="pc-hop-pill">
            <span>${esc(h.name)}</span>
            <button type="button" class="pc-hop-x" data-rm-hop="${i}" data-side="${side}" data-row-key="${esc(slot.rowKey)}" title="移除此跳">×</button>
          </span>
          ${i < e.hops.length - 1 ? '<span class="pc-arrow">→</span>' : ''}
        `).join('')}</div>`
      : `<div class="mono muted" style="font-size:11px;margin-top:2px;display:flex;align-items:center;gap:6px;flex-wrap:wrap"><span>${esc(protoLabel(lastHop.protocol))} · ${esc(lastHop.server || '-')}:${lastHop.port || '-'}</span>${familyToggleBtn}</div>`;

    const badges = [];
    if (isChain) badges.push(`<span class="badge accent">链式 ${e.hops.length}跳</span>`);
    if (slot.cn_locked) badges.push('<span class="badge danger">送中</span>');

    return `<tr class="pc-row pc-row-filled" draggable="true" data-side="${side}" data-row-key="${esc(slot.rowKey)}">
      <td style="width:32px;text-align:center;cursor:grab" title="按住拖拽复制到任意行或叠放成链式代理"><span class="pc-drag-grip">⋮⋮</span></td>
      <td style="min-width:170px">
        <div style="display:flex;align-items:center;gap:5px;flex-wrap:wrap">
          <span class="wl-remark-editable pc-row-name" data-side="${side}" data-row-key="${esc(slot.rowKey)}" title="点击改名"><span>${esc(e.name)}</span><span class="wl-remark-pen">✎</span></span>
          ${badges.join('')}
        </div>
        ${chainDetail}
      </td>
      <td style="width:94px;text-align:center" data-lat-key="${esc(slot.rowKey)}">${renderLatencyBadge(lat, slot.rowKey)}</td>
      <td style="width:128px">
        <div class="btn-row" style="gap:4px;justify-content:flex-end">
          <button type="button" class="btn xs pc-btn-test" data-side="${side}" data-row-key="${esc(slot.rowKey)}" title="使用所选 sing-box 机器测试">⚡</button>
          <button type="button" class="btn xs pc-btn-chain" data-side="${side}" data-row-key="${esc(slot.rowKey)}" title="复制到右侧或串联为链式">🔗</button>
          ${isChain ? `<button type="button" class="btn xs pc-btn-rev" data-side="${side}" data-row-key="${esc(slot.rowKey)}" title="反转链路前后跳顺序">⇄</button>` : ''}
          <button type="button" class="btn xs danger pc-btn-del" data-side="${side}" data-row-key="${esc(slot.rowKey)}" title="手动删除此行">🗑</button>
        </div>
      </td>
    </tr>`;
  };

  const bindTableInteractions = (hostEl, side) => {
    // Drag start (ALWAYS copy!)
    hostEl.querySelectorAll('tr.pc-row-filled').forEach(tr => {
      tr.addEventListener('dragstart', (ev) => {
        const slot = findSlot(side, tr.dataset.rowKey);
        if (!slot || !slot.entry) { ev.preventDefault(); return; }
        dragPayload = { side, rowKey: slot.rowKey, entry: deepClone(slot.entry) };
        tr.classList.add('pc-dragging');
        try {
          ev.dataTransfer.effectAllowed = 'copy';
          ev.dataTransfer.setData('text/plain', slot.entry.name || 'proxy');
        } catch {}
      });
      tr.addEventListener('dragend', () => {
        tr.classList.remove('pc-dragging');
        container.querySelectorAll('.pc-drop-blank, .pc-drop-chain').forEach(el => {
          el.classList.remove('pc-drop-blank', 'pc-drop-chain');
          el.removeAttribute('data-drop-hint');
        });
        dragPayload = null;
      });
    });

    // Drop target on EVERY row (blank or filled!)
    hostEl.querySelectorAll('tr.pc-row').forEach(tr => {
      tr.addEventListener('dragover', (ev) => {
        if (!dragPayload) return;
        ev.preventDefault();
        try { ev.dataTransfer.dropEffect = 'copy'; } catch {}
        const isBlank = tr.classList.contains('pc-row-blank');
        tr.classList.toggle('pc-drop-blank', isBlank);
        tr.classList.toggle('pc-drop-chain', !isBlank);
      });
      tr.addEventListener('dragleave', (ev) => {
        if (!tr.contains(ev.relatedTarget)) {
          tr.classList.remove('pc-drop-blank', 'pc-drop-chain');
        }
      });
      tr.addEventListener('drop', (ev) => {
        ev.preventDefault();
        tr.classList.remove('pc-drop-blank', 'pc-drop-chain');
        if (!dragPayload) return;
        const src = dragPayload.entry;
        dragPayload = null;
        applyDropOntoSlot(src, side, tr.dataset.rowKey);
      });
    });

    // Inline rename
    hostEl.querySelectorAll('.pc-row-name').forEach(span => {
      span.onclick = (e) => {
        e.stopPropagation();
        if (span.dataset.editing === '1') return;
        const slot = findSlot(side, span.dataset.rowKey);
        if (!slot || !slot.entry) return;
        span.dataset.editing = '1';
        const orig = slot.entry.name;
        const inp = document.createElement('input');
        inp.type = 'text';
        inp.className = 'input wl-remark-inline-input';
        inp.value = orig;
        span.innerHTML = '';
        span.classList.remove('wl-remark-editable');
        span.appendChild(inp);
        inp.focus();
        let done = false;
        const finish = (val, changed) => {
          span.dataset.editing = '0';
          span.classList.add('wl-remark-editable');
          span.innerHTML = `<span>${esc(val)}</span><span class="wl-remark-pen">✎</span>`;
          if (changed && side === 'right') markDirty(true);
        };
        const commit = () => {
          if (done) return;
          done = true;
          const next = inp.value.trim();
          if (next && next !== orig) {
            slot.entry.name = next;
            if (slot.entry.hops.length === 1) slot.entry.hops[0].name = next;
            finish(next, true);
          } else {
            finish(orig, false);
          }
        };
        inp.onkeydown = (ev) => {
          if (ev.key === 'Enter') { ev.preventDefault(); commit(); }
          else if (ev.key === 'Escape') { done = true; finish(orig, false); }
        };
        inp.onblur = commit;
      };
    });

    // Remove individual hop from chain
    hostEl.querySelectorAll('.pc-hop-x').forEach(btn => {
      btn.onclick = (e) => {
        e.stopPropagation();
        const slot = findSlot(side, btn.dataset.rowKey);
        if (!slot || !slot.entry) return;
        const idx = Number(btn.dataset.rmHop);
        slot.entry.hops.splice(idx, 1);
        if (slot.entry.hops.length === 0) {
          slot.entry = null;
        } else {
          slot.entry.kind = slot.entry.hops.length > 1 ? 'chain' : 'single';
          slot.entry.name = buildChainDisplayName(slot.entry.hops);
        }
        testResults.delete(slot.rowKey);
        ensureMinBlanks(side === 'left' ? leftSlots : rightSlots, side === 'left' ? 'scratch' : 'right');
        if (side === 'right') markDirty(true);
        paintBothTables();
      };
    });

    // Reverse chain hop order
    hostEl.querySelectorAll('.pc-btn-rev').forEach(btn => {
      btn.onclick = (e) => {
        e.stopPropagation();
        const slot = findSlot(side, btn.dataset.rowKey);
        if (!slot || !slot.entry || slot.entry.hops.length < 2) return;
        slot.entry.hops.reverse();
        slot.entry.name = buildChainDisplayName(slot.entry.hops);
        testResults.delete(slot.rowKey);
        if (side === 'right') markDirty(true);
        paintBothTables();
      };
    });

    // Manual delete row
    hostEl.querySelectorAll('.pc-btn-del').forEach(btn => {
      btn.onclick = (e) => {
        e.stopPropagation();
        const arr = side === 'left' ? leftSlots : rightSlots;
        const idx = arr.findIndex(s => s.rowKey === btn.dataset.rowKey);
        if (idx >= 0) {
          testResults.delete(arr[idx].rowKey);
          arr.splice(idx, 1);
          ensureMinBlanks(arr, side === 'left' ? 'scratch' : 'right');
          if (side === 'right') markDirty(true);
          paintBothTables();
        }
      };
    });

    // Quick chain / copy modal (great on mobile & quick clicks)
    hostEl.querySelectorAll('.pc-btn-chain').forEach(btn => {
      btn.onclick = (e) => {
        e.stopPropagation();
        const slot = findSlot(side, btn.dataset.rowKey);
        if (slot && slot.entry) openQuickChainModal(slot.entry);
      };
    });

    // Switch dual-stack project node between IPv4 and IPv6
    hostEl.querySelectorAll('.pc-btn-ipfam').forEach(btn => {
      btn.onclick = (e) => {
        e.stopPropagation();
        const slot = findSlot(side, btn.dataset.rowKey);
        if (!slot || !slot.entry || slot.entry.hops.length !== 1 || !slot.alt_server) return;
        const hop = slot.entry.hops[0];
        const prev = hop.server;
        hop.server = slot.alt_server;
        hop.server_pinned = true;
        slot.alt_server = prev;
        if (hop.clash_proxy) hop.clash_proxy.server = hop.server;
        testResults.delete(slot.rowKey);
        if (side === 'right') markDirty(true);
        paintBothTables();
        toast(`已切换「${slot.entry.name}」地址为 ${hop.server}`, 'ok');
      };
    });

    // Click failed latency badge to view full error diagnostic
    hostEl.querySelectorAll('.pc-err-badge').forEach(eb => {
      eb.onclick = (e) => {
        e.stopPropagation();
        const res = testResults.get(eb.dataset.errKey);
        if (res) openTestErrorModal(res);
      };
    });

    // Test single row via selected sing-box machine
    hostEl.querySelectorAll('.pc-btn-test').forEach(btn => {
      btn.onclick = async (e) => {
        e.stopPropagation();
        const slot = findSlot(side, btn.dataset.rowKey);
        if (!slot || !slot.entry) return;
        const cell = hostEl.querySelector(`[data-lat-key="${CSS.escape(slot.rowKey)}"]`);
        testResults.set(slot.rowKey, { testing: true });
        if (cell) cell.innerHTML = renderLatencyBadge({ testing: true });
        const res = await runProxyTest(slot.entry.hops, testerNodesCache, () => openTesterNodePickerModal(testerNodesCache, refreshTesterBtn));
        if (!res) {
          testResults.delete(slot.rowKey);
          if (cell) cell.innerHTML = renderLatencyBadge(null);
          return;
        }
        testResults.set(slot.rowKey, res);
        if (cell) {
          cell.innerHTML = renderLatencyBadge(res, slot.rowKey);
          const eb = cell.querySelector('.pc-err-badge');
          if (eb) eb.onclick = (ev) => { ev.stopPropagation(); openTestErrorModal(res); };
        }
      };
    });
  };

  const paintBothTables = () => {
    // Filter left rows by search / hideCN (keep blank rows always visible!)
    const matchLeft = (s) => {
      if (!s.entry) return true;
      if (leftHideCN && s.cn_locked) return false;
      if (leftSearch) {
        const q = leftSearch.toLowerCase();
        const hay = `${s.entry.name} ${s.entry.hops.map(h => `${h.name} ${h.server} ${h.protocol}`).join(' ')}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    };

    const leftProj = leftSlots.filter(s => s.section === 'project' && s.entry && matchLeft(s));
    const leftCustom = leftSlots.filter(s => s.section === 'custom' && s.entry && matchLeft(s));
    const leftScratch = leftSlots.filter(s => s.section === 'scratch' && s.entry && matchLeft(s));
    const leftBlanks = leftSlots.filter(s => !s.entry);

    const leftFilledTotal = leftSlots.filter(s => s.entry).length;
    container.querySelector('#edLeftCount').textContent = `${leftFilledTotal} 节点`;

    let lIdx = 1;
    const leftRowsHTML = [
      `<tr class="pc-sec-row"><td colspan="4">🌐 项目搭建的节点 (${leftProj.length})</td></tr>`,
      ...(leftProj.length ? leftProj.map(s => renderSlotRow(s, 'left', lIdx++)) : [`<tr><td colspan="4" class="muted" style="text-align:center;font-size:11.5px;padding:8px">暂无项目搭建的节点</td></tr>`]),
      `<tr class="pc-sec-row"><td colspan="4">🔌 我添加的外部节点 (${leftCustom.length})</td></tr>`,
      ...(leftCustom.length ? leftCustom.map(s => renderSlotRow(s, 'left', lIdx++)) : [`<tr><td colspan="4" class="muted" style="text-align:center;font-size:11.5px;padding:8px">暂无外部节点（可点上方「📥 导入」）</td></tr>`]),
      ...(leftScratch.length ? [`<tr class="pc-sec-row"><td colspan="4">🧪 左侧临时草稿（不自动保存，拖到右侧保存）</td></tr>`, ...leftScratch.map(s => renderSlotRow(s, 'left', lIdx++))] : []),
      `<tr class="pc-sec-row"><td colspan="4">⬜ 空白表格区（恒保留 ≥${MIN_BLANK_ROWS} 行 · 可拖入复制或同侧拼链）</td></tr>`,
      ...leftBlanks.map(s => renderSlotRow(s, 'left', lIdx++)),
    ].join('');

    const leftHost = container.querySelector('#edLeftTableHost');
    leftHost.innerHTML = `<table class="table bl-compact-table pc-table">
      <thead><tr><th style="width:32px">#</th><th>节点 / 链式路径</th><th style="width:82px;text-align:center">延迟</th><th style="width:128px;text-align:right">操作</th></tr></thead>
      <tbody>${leftRowsHTML}</tbody>
    </table>`;
    bindTableInteractions(leftHost, 'left');

    // Right table
    const rightFilled = rightSlots.filter(s => s.entry);
    const rightChains = rightFilled.filter(s => s.entry.hops.length > 1).length;
    container.querySelector('#edRightCount').textContent = `${rightFilled.length - rightChains} 单 · ${rightChains} 链`;

    const rightHost = container.querySelector('#edRightTableHost');
    rightHost.innerHTML = `<table class="table bl-compact-table pc-table">
      <thead><tr><th style="width:32px">#</th><th>节点 / 链式路径</th><th style="width:82px;text-align:center">延迟</th><th style="width:128px;text-align:right">操作</th></tr></thead>
      <tbody>${rightSlots.map((s, idx) => renderSlotRow(s, 'right', idx + 1)).join('')}</tbody>
    </table>`;
    bindTableInteractions(rightHost, 'right');
  };

  const batchTestSide = async (side) => {
    const cur = getEffectiveTesterNode(testerNodesCache);
    if (!cur || !cur.online) {
      openTesterNodePickerModal(testerNodesCache, refreshTesterBtn);
      return;
    }
    const slots = (side === 'left' ? leftSlots : rightSlots).filter(s => s.entry);
    if (!slots.length) { toast('该侧暂无可测试的节点', 'info'); return; }
    const hostEl = container.querySelector(side === 'left' ? '#edLeftTableHost' : '#edRightTableHost');
    toast(`正在通过「${cur.alias}」测试${side === 'left' ? '左侧' : '右侧'} ${slots.length} 个节点…`, 'info');
    const queue = [...slots];
    const worker = async () => {
      while (queue.length) {
        const slot = queue.shift();
        const cell = hostEl.querySelector(`[data-lat-key="${CSS.escape(slot.rowKey)}"]`);
        testResults.set(slot.rowKey, { testing: true });
        if (cell) cell.innerHTML = renderLatencyBadge({ testing: true });
        const res = await runProxyTest(slot.entry.hops, testerNodesCache);
        if (res) {
          testResults.set(slot.rowKey, res);
          if (cell) {
            cell.innerHTML = renderLatencyBadge(res, slot.rowKey);
            const eb = cell.querySelector('.pc-err-badge');
            if (eb) eb.onclick = (ev) => { ev.stopPropagation(); openTestErrorModal(res); };
          }
        }
      }
    };
    await Promise.all([worker(), worker(), worker()]);
    toast(`${side === 'left' ? '左侧' : '右侧'}批量测速完成`, 'ok');
  };

  // Top bar bindings
  container.querySelector('#btnEdBack').onclick = () => {
    if (dirty && !confirm('右侧配置尚未保存，确定放弃修改并返回管理页吗？')) return;
    nav.openCustomManager();
  };
  container.querySelector('#edSubName').oninput = () => markDirty(true);
  container.querySelector('#btnEdPickTester').onclick = () => openTesterNodePickerModal(testerNodesCache, refreshTesterBtn);
  container.querySelector('#btnEdCopyClash').onclick = () => {
    if (dirty) toast('提示：请先点「保存配置」让最新改动写入订阅', 'warn');
    copyText(sub.urls?.clash || '');
  };
  container.querySelector('#btnEdCopyB64').onclick = () => {
    const hasChain = rightSlots.some(s => s.entry && s.entry.hops.length > 1);
    copyText(sub.urls?.base64 || '');
    if (hasChain) toast('已复制 Base64（注：链式代理仅 Clash 订阅生效）', 'warn');
  };
  container.querySelector('#btnEdSave').onclick = async () => {
    const saveBtn = container.querySelector('#btnEdSave');
    const name = container.querySelector('#edSubName').value.trim() || sub.name || '自定义订阅';
    const items = rightSlots
      .filter(s => s.entry && s.entry.hops && s.entry.hops.length > 0)
      .map(s => ({
        name: s.entry.name,
        kind: s.entry.hops.length > 1 ? 'chain' : 'single',
        hops: s.entry.hops,
      }));
    saveBtn.disabled = true;
    saveBtn.textContent = '保存中…';
    try {
      const res = await api(`/api/proxy/custom/subs/${encodeURIComponent(sub.id)}`, {
        method: 'PUT',
        json: { name, items },
      });
      if (res && res.sub) {
        sub.name = res.sub.name;
        sub.urls = res.sub.urls;
      }
      markDirty(false);
      toast(`已保存「${name}」（共 ${items.length} 条，订阅链接即时生效）`, 'ok');
    } catch (e) {
      toast(e.message || '保存失败', 'err');
    } finally {
      saveBtn.disabled = false;
      saveBtn.textContent = '💾 保存配置';
    }
  };

  container.querySelector('#btnEdTestLeft').onclick = () => batchTestSide('left');
  container.querySelector('#btnEdTestRight').onclick = () => batchTestSide('right');
  container.querySelector('#btnEdClearRight').onclick = () => {
    if (!rightSlots.some(s => s.entry)) return;
    if (!confirm('确定清空右侧所有已编排的节点吗？（未保存前可放弃）')) return;
    rightSlots = [];
    ensureMinBlanks(rightSlots, 'right');
    markDirty(true);
    paintBothTables();
  };
  container.querySelector('#btnEdImport').onclick = () => openPasteImportModal(async () => {
    // Refresh external nodes in leftSlots without losing rightSlots draft!
    try {
      const fresh = await api('/api/proxy/custom/overview');
      const freshCustom = Array.isArray(fresh.custom_nodes) ? fresh.custom_nodes : [];
      const existingCustomFPs = new Set(leftSlots.filter(s => s.section === 'custom' && s.entry).map(s => s.entry.hops.map(computeClientHopFP).join('->')));
      freshCustom.forEach(c => {
        const fp = (c.hops || []).map(computeClientHopFP).join('->');
        if (!existingCustomFPs.has(fp)) {
          // Insert right after last custom row
          const insertIdx = leftSlots.findIndex(s => s.section === 'scratch' || !s.entry);
          const newRow = makeRow({ name: c.name, kind: c.kind, hops: c.hops }, { section: 'custom' });
          if (insertIdx >= 0) leftSlots.splice(insertIdx, 0, newRow);
          else leftSlots.push(newRow);
        }
      });
      paintBothTables();
    } catch {}
  });

  let lsTimer = null;
  container.querySelector('#edLeftSearch').oninput = (e) => {
    leftSearch = e.target.value;
    clearTimeout(lsTimer);
    lsTimer = setTimeout(paintBothTables, 100);
  };
  container.querySelector('#edLeftHideCN').onchange = (e) => {
    leftHideCN = e.target.checked;
    paintBothTables();
  };

  paintBothTables();
}
