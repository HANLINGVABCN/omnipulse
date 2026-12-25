import { api, closeModal, esc, showModal, toast } from '../../api.js?v=81';
import { fmtKnockRemaining, fmtShortTime } from './state.js?v=108';

let wlSubTab = 'list'; // 'list' | 'knock' | 'mesh'
let wlSearch = '';
let wlFilter = 'all'; // 'all' | 'static' | 'knock' | 'ddns' | 'cidr'

export function wlEntryKindTags(cidr, entryType) {
  const s = String(cidr || '').trim();
  const tags = [];
  if (entryType === 'ddns') {
    tags.push('<span class="badge">域名</span>');
  } else {
    tags.push(`<span class="badge">${s.includes(':') ? 'IPv6' : 'IPv4'}</span>`);
    if (s.includes('/')) tags.push('<span class="badge info">网段</span>');
  }
  return tags.join(' ');
}


export function wlOriginBadge(w) {
  const et = w.entry_type || 'static';
  if (et === 'knock') return '<span class="badge accent">🔐 2FA 敲门</span>';
  if (et === 'ddns') return '<span class="badge info">🌐 DDNS 动态</span>';
  return w.is_protected
    ? '<span class="badge ok" title="联防算法永不封禁救援池">🛡️ 静态白名单</span>'
    : '<span class="badge">🛡️ 静态放行</span>';
}


export function wlExpiryBadge(expiresAt) {
  if (!expiresAt) return '<span class="badge ok">♾️ 永久</span>';
  return `<span class="badge warn">⏳ ${esc(fmtKnockRemaining(expiresAt))}</span>`;
}


export function wlRemarkDisplayHTML(remark) {
  const txt = String(remark || '').trim();
  return txt
    ? `<span>${esc(txt)}</span><span class="wl-remark-pen" aria-hidden="true">✎</span>`
    : `<span class="wl-remark-empty">点击添加备注</span>`;
}


export function renderEditableRemarkCell(w, disabled = false) {
  if (disabled) return `<span class="muted">${esc(w.remark || '-')}</span>`;
  return `<span class="wl-remark-editable" data-wl-remark-id="${w.id}" role="button" tabindex="0" title="点击直接修改备注">${wlRemarkDisplayHTML(w.remark)}</span>`;
}


export function bindInlineRemarkEditors(rootEl, records) {
  if (!rootEl) return;
  const openEditor = (span) => {
    if (!span || span.dataset.editing === '1') return;
    const id = span.dataset.wlRemarkId;
    const rec = records.find(x => String(x.id) === String(id));
    if (!rec) return;
    span.dataset.editing = '1';
    const orig = String(rec.remark || '').trim();
    const inp = document.createElement('input');
    inp.type = 'text';
    inp.className = 'input wl-remark-inline-input';
    inp.maxLength = 120;
    inp.value = orig;
    inp.placeholder = '输入备注，回车保存';
    span.innerHTML = '';
    span.classList.remove('wl-remark-editable');
    span.appendChild(inp);
    inp.focus();
    try { inp.setSelectionRange(inp.value.length, inp.value.length); } catch {}

    let finished = false;
    const restore = (val) => {
      span.dataset.editing = '0';
      span.classList.add('wl-remark-editable');
      span.innerHTML = wlRemarkDisplayHTML(val);
    };
    const commit = async () => {
      if (finished) return;
      finished = true;
      const next = inp.value.trim();
      if (next === orig) {
        restore(orig);
        return;
      }
      inp.disabled = true;
      try {
        await api('/api/firewall/whitelist', { method: 'PUT', json: { id: rec.id, remark: next } });
        rec.remark = next;
        restore(next);
        toast('已更新备注', 'ok');
      } catch (err) {
        restore(orig);
        toast(err.message || '备注保存失败', 'err');
      }
    };
    const cancel = () => {
      if (finished) return;
      finished = true;
      restore(orig);
    };
    inp.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') { e.preventDefault(); commit(); }
      else if (e.key === 'Escape') { e.preventDefault(); cancel(); }
    });
    inp.addEventListener('blur', () => commit());
  };

  rootEl.querySelectorAll('.wl-remark-editable').forEach(span => {
    span.onclick = (e) => { e.stopPropagation(); openEditor(span); };
    span.onkeydown = (e) => {
      if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); openEditor(span); }
    };
  });
}


export function openEditWhitelistExpiryModal(rec, onDone) {
  const curHours = (() => {
    if (!rec.expires_at) return 0;
    const diffMs = new Date(rec.expires_at).getTime() - Date.now();
    if (!Number.isFinite(diffMs) || diffMs <= 0) return 1;
    return Math.max(1, Math.ceil(diffMs / 3600000));
  })();
  let ttlTouched = false;
  const origRemText = rec.expires_at ? fmtKnockRemaining(rec.expires_at) : '♾️ 永久有效';
  const card = showModal(`
    <h3>✏️ 编辑白名单</h3>
    <div style="padding:9px 11px;border-radius:8px;background:var(--ui-surface-2);border:1px solid var(--ui-border);margin-bottom:12px;display:flex;flex-direction:column;gap:5px">
      <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:6px">
        <span class="mono" style="font-weight:700;font-size:13.5px;word-break:break-all">${esc(rec.cidr)}</span>
        <span>${wlOriginBadge(rec)}</span>
      </div>
      <div class="muted" style="font-size:11.5px;display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:6px">
        <span>当前：${esc(origRemText)}</span>
        <span>仅改备注与剩余时长 · 原标识不变</span>
      </div>
    </div>
    <div class="form-row">
      <label>备注说明</label>
      <input id="wlEditRemark" class="input" maxlength="120" value="${esc(rec.remark || '')}" placeholder="如：家里宽带 / 办公室 / 手机5G">
    </div>
    <div class="form-row">
      <label>快捷修改剩余时长（不点则保留原到期时间）</label>
      <div class="btn-row" style="flex-wrap:wrap;gap:6px">
        <button type="button" class="btn sm" data-wl-hrs="1">1 小时</button>
        <button type="button" class="btn sm" data-wl-hrs="6">6 小时</button>
        <button type="button" class="btn sm" data-wl-hrs="24">24 小时</button>
        <button type="button" class="btn sm" data-wl-hrs="168">7 天</button>
        <button type="button" class="btn sm" data-wl-hrs="720">30 天</button>
        <button type="button" class="btn sm ok" data-wl-hrs="0">♾️ 永久</button>
      </div>
    </div>
    <div class="form-row">
      <label>自定义剩余时长（小时，填 0 = ♾️ 永久）</label>
      <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
        <input id="wlEditHrs" type="number" min="0" max="8760" class="input mono" style="max-width:140px" value="${curHours}">
        <span id="wlEditPreview" class="badge"></span>
      </div>
    </div>
    <div class="btn-row" style="justify-content:flex-end;margin-top:12px">
      <button type="button" class="btn" id="wlEditCancel">取消</button>
      <button type="button" class="btn primary" id="wlEditSave">💾 保存修改</button>
    </div>
  `);
  const remarkInp = card.querySelector('#wlEditRemark');
  const inp = card.querySelector('#wlEditHrs');
  const prev = card.querySelector('#wlEditPreview');
  const syncPreview = () => {
    const h = Math.max(0, Math.min(8760, Math.floor(Number(inp.value) || 0)));
    card.querySelectorAll('[data-wl-hrs]').forEach(b => {
      b.classList.toggle('primary', ttlTouched && Number(b.dataset.wlHrs) === h);
    });
    if (!ttlTouched) {
      prev.className = 'badge';
      prev.textContent = `保持原到期（${origRemText}）`;
    } else if (h === 0) {
      prev.className = 'badge ok';
      prev.textContent = '♾️ 改为永久有效';
    } else {
      const target = new Date(Date.now() + h * 3600000);
      prev.className = 'badge warn';
      prev.textContent = `将于 ${fmtShortTime(target.toISOString())} 到期`;
    }
  };
  syncPreview();
  inp.oninput = () => { ttlTouched = true; syncPreview(); };
  card.querySelectorAll('[data-wl-hrs]').forEach(b => {
    b.onclick = () => { ttlTouched = true; inp.value = b.dataset.wlHrs; syncPreview(); };
  });
  card.querySelector('#wlEditCancel').onclick = closeModal;
  card.querySelector('#wlEditSave').onclick = async () => {
    const remark = remarkInp.value.trim();
    const payload = { id: rec.id, remark };
    if (ttlTouched) {
      const h = Math.max(0, Math.min(8760, Math.floor(Number(inp.value) || 0)));
      payload.permanent = h === 0;
      payload.ttl_hours = h;
    }
    try {
      await api('/api/firewall/whitelist', { method: 'PUT', json: payload });
      closeModal();
      if (!ttlTouched) {
        toast(`已更新 ${rec.cidr} 备注（原标识与到期时间不变）`, 'ok');
      } else {
        const h = payload.ttl_hours;
        toast(h === 0 ? `已保存 ${rec.cidr}（永久有效，原标识不变）` : `已保存 ${rec.cidr}（剩余 ${h} 小时，原标识不变）`, 'ok');
      }
      onDone();
    } catch (err) {
      toast(err.message, 'err');
    }
  };
}


export function openAddWhitelistModal(scope, scopeLabel, onDone) {
  const card = showModal(`
    <h3>添加${esc(scopeLabel)}白名单</h3>
    <div class="form-row">
      <label>IP、CIDR 网段或 DDNS 动态域名</label>
      <input id="wlCIDR" class="input mono" placeholder="例如 203.0.113.10、203.0.113.0/24 或 home.example.com">
      <div class="muted" style="font-size:11.5px;margin-top:4px">填写域名时系统自动识别为 <strong>DDNS 动态白名单</strong>，每 2 分钟自动解析 IPv4/IPv6 并同步全集群防火墙。</div>
    </div>
    <div class="form-row"><label>备注说明</label><input id="wlRemark" class="input" placeholder="例如：家里宽带 DDNS / 办公室 / 应急救援机"></div>
    <label class="check-item"><input type="checkbox" id="wlProt" checked> 设为【永不封禁救援池】（联防算法绝对豁免）</label>
    <div class="btn-row" style="justify-content:flex-end">
      <button class="btn" id="wCancel">取消</button>
      <button class="btn primary" id="wSave">确认添加并下发</button>
    </div>
  `);
  card.querySelector('#wCancel').onclick = closeModal;
  card.querySelector('#wSave').onclick = async () => {
    const cidr = card.querySelector('#wlCIDR').value.trim();
    if (!cidr) { toast('请输入 IP、CIDR 或 DDNS 域名', 'err'); return; }
    try {
      const res = await api('/api/firewall/whitelist', {
        method: 'POST',
        json: {
          scope,
          cidr,
          remark: card.querySelector('#wlRemark').value.trim(),
          is_protected: card.querySelector('#wlProt').checked,
        },
      });
      closeModal();
      if (res && res.entry_type === 'ddns') {
        const ips = Array.isArray(res.resolved_ips) ? res.resolved_ips : [];
        if (ips.length > 0) {
          toast(`DDNS 白名单已生效，当前解析：${ips.join(', ')}`, 'ok');
        } else {
          toast(`DDNS 已添加，暂未解析到 IP${res.last_error ? '（' + res.last_error + '）' : ''}，后台每 2 分钟自动重试`, 'warn');
        }
      } else {
        toast('白名单已生效并下发', 'ok');
      }
      onDone();
    } catch (err) {
      toast(err.message, 'err');
    }
  };
}


export async function renderGlobalWhitelistPage(container, onReload = null) {
  const reload = onReload || (() => renderGlobalWhitelistPage(container));
  const [data, knockResp] = await Promise.all([
    api('/api/firewall/overview'),
    api('/api/firewall/knock-config').catch(() => ({ config: { enabled: false, path_slug: 'knock', ttl_hours: 24, max_keep_ips: 10, allow_banned: true }, totp_enabled: false, example_url: '' })),
  ]);
  const allWL = Array.isArray(data.whitelist) ? data.whitelist : [];
  const globalWL = allWL.filter(w => !w.scope || w.scope === 'global');
  const meshNodes = Array.isArray(data.dynamic_mesh_nodes) ? data.dynamic_mesh_nodes : [];
  const hasDDNS = globalWL.some(w => w.entry_type === 'ddns');
  const kcfg = (knockResp && knockResp.config) || { enabled: false, path_slug: 'knock', ttl_hours: 24, max_keep_ips: 10, allow_banned: true };
  if (typeof kcfg.allow_banned !== 'boolean') kcfg.allow_banned = true;
  const totpOn = !!(knockResp && knockResp.totp_enabled);
  const baseOrigin = (knockResp && knockResp.example_url)
    ? knockResp.example_url.replace(/\/api\/[^/]+\/.*$/, '')
    : window.location.origin;

  const presetTTLValues = [1, 6, 24, 168, 0];
  const isPresetTTL = presetTTLValues.includes(Number(kcfg.ttl_hours));

  const cntStatic = globalWL.filter(w => !w.entry_type || w.entry_type === 'static').length;
  const cntKnock = globalWL.filter(w => w.entry_type === 'knock').length;
  const cntDDNS = globalWL.filter(w => w.entry_type === 'ddns').length;
  const cntCIDR = globalWL.filter(w => String(w.cidr || '').includes('/')).length;

  container.innerHTML = `
    <div class="breadcrumb-bar" style="margin-bottom:10px">
      <div class="crumb-left">
        <a class="btn sm" data-nav href="/firewall">← 返回</a>
        <div class="crumb-trail"><a class="crumb-link" data-nav href="/firewall">防火墙联防</a><span class="muted">/</span><span>全局白名单</span></div>
      </div>
      <div class="btn-row">
        ${hasDDNS ? `<button id="btnRefreshDDNS" class="btn sm">🔄 刷新 DDNS</button>` : ''}
        <button id="btnAddGlobalWL" class="btn sm primary">＋ 添加白名单 / DDNS</button>
      </div>
    </div>

    <div class="sub-tabs" style="margin-bottom:10px">
      <button class="tab-btn ${wlSubTab === 'list' ? 'active' : ''}" data-wl-tab="list">🛡️ 白名单列表 (${globalWL.length})</button>
      <button class="tab-btn ${wlSubTab === 'knock' ? 'active' : ''}" data-wl-tab="knock">🔐 2FA 敲门链接 ${kcfg.enabled ? '<span class="badge ok" style="margin-left:4px;font-size:10px">开</span>' : '<span class="badge" style="margin-left:4px;font-size:10px">关</span>'}</button>
      <button class="tab-btn ${wlSubTab === 'mesh' ? 'active' : ''}" data-wl-tab="mesh">🕸️ 组内节点互信 (${meshNodes.length})</button>
    </div>

    <div id="wlTabBody"></div>
  `;

  const paintWLTab = () => {
    const body = document.getElementById('wlTabBody');
    if (!body) return;
    container.querySelectorAll('[data-wl-tab]').forEach(btn => {
      btn.classList.toggle('active', btn.dataset.wlTab === wlSubTab);
    });

    if (wlSubTab === 'list') {
      const getFiltered = () => globalWL.filter(w => {
        const et = w.entry_type || 'static';
        if (wlFilter === 'static' && et !== 'static') return false;
        if (wlFilter === 'knock' && et !== 'knock') return false;
        if (wlFilter === 'ddns' && et !== 'ddns') return false;
        if (wlFilter === 'cidr' && !String(w.cidr || '').includes('/')) return false;
        if (wlSearch) {
          const q = wlSearch.toLowerCase();
          const hay = `${w.cidr || ''} ${w.remark || ''} ${(w.resolved_ips || []).join(' ')}`.toLowerCase();
          if (!hay.includes(q)) return false;
        }
        return true;
      });

      body.innerHTML = `
        <div class="compact-panel">
          <div class="compact-toolbar" style="flex-wrap:wrap;gap:6px">
            <div class="btn-row" style="flex-wrap:wrap;flex:1">
              <input id="wlSearchInput" class="input" style="max-width:210px;height:28px;padding:4px 8px;font-size:12px" placeholder="搜索 IP / 网段 / 域名 / 备注..." value="${esc(wlSearch)}">
              <button class="btn sm ${wlFilter === 'all' ? 'primary' : ''}" data-wlf="all">全部 (${globalWL.length})</button>
              <button class="btn sm ${wlFilter === 'static' ? 'primary' : ''}" data-wlf="static">静态 (${cntStatic})</button>
              <button class="btn sm ${wlFilter === 'knock' ? 'primary' : ''}" data-wlf="knock">2FA敲门 (${cntKnock})</button>
              ${cntDDNS > 0 ? `<button class="btn sm ${wlFilter === 'ddns' ? 'primary' : ''}" data-wlf="ddns">DDNS (${cntDDNS})</button>` : ''}
              ${cntCIDR > 0 ? `<button class="btn sm ${wlFilter === 'cidr' ? 'primary' : ''}" data-wlf="cidr">仅网段 (${cntCIDR})</button>` : ''}
            </div>
            <span class="muted" style="font-size:11.5px">🔗 与网站防护双向同步 · 独立保存不合并</span>
          </div>
          <div class="table-wrap" id="wlTableWrap"></div>
        </div>
      `;

      const paintRows = () => {
        const list = getFiltered();
        const wrap = body.querySelector('#wlTableWrap');
        if (!list.length) {
          wrap.innerHTML = `<div class="muted" style="text-align:center;padding:22px;font-size:12.5px">${globalWL.length === 0 ? '暂无全局白名单，可点击右上角添加或通过 2FA 敲门链接加入' : '没有匹配当前筛选条件的白名单记录'}</div>`;
          return;
        }
        wrap.innerHTML = `<table class="table bl-compact-table">
          <thead><tr><th>IP / 网段 / 域名</th><th>原有标识</th><th>剩余时长</th><th>备注</th><th style="width:136px">操作</th></tr></thead>
          <tbody>${list.map(w => {
            const et = w.entry_type || 'static';
            let ddnsExtra = '';
            if (et === 'ddns') {
              const ips = Array.isArray(w.resolved_ips) ? w.resolved_ips : [];
              ddnsExtra = ips.length
                ? `<div class="mono" style="font-size:11px;color:var(--ui-ok);margin-top:2px">→ ${esc(ips.join(', '))}</div>`
                : `<div style="font-size:11px;color:var(--ui-warn);margin-top:2px">等待解析${w.last_error ? ` · ${esc(w.last_error)}` : ''}</div>`;
            }
            return `<tr>
              <td>
                <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap">
                  <span class="mono" style="font-weight:600;word-break:break-all">${esc(w.cidr)}</span>
                  ${wlEntryKindTags(w.cidr, et)}
                </div>
                ${ddnsExtra}
              </td>
              <td>${wlOriginBadge(w)}</td>
              <td>${wlExpiryBadge(w.expires_at)}</td>
              <td style="max-width:240px;word-break:break-word">${renderEditableRemarkCell(w)}</td>
              <td>
                <div class="btn-row" style="gap:5px">
                  <button class="btn sm wl-edit-ttl" data-id="${w.id}">编辑</button>
                  <button class="btn sm danger wl-del" data-id="${w.id}">删除</button>
                </div>
              </td>
            </tr>`;
          }).join('')}</tbody>
        </table>`;

        bindInlineRemarkEditors(wrap, globalWL);
        wrap.querySelectorAll('.wl-edit-ttl').forEach(b => {
          b.onclick = () => {
            const rec = globalWL.find(x => String(x.id) === String(b.dataset.id));
            if (rec) openEditWhitelistExpiryModal(rec, () => reload());
          };
        });
        wrap.querySelectorAll('.wl-del').forEach(b => {
          b.onclick = async () => {
            try {
              await api(`/api/firewall/whitelist?id=${b.dataset.id}`, { method: 'DELETE' });
              toast('已移除白名单并同步全网及网站防护', 'ok');
              reload();
            } catch (err) { toast(err.message, 'err'); }
          };
        });
      };

      let timer = null;
      body.querySelector('#wlSearchInput').oninput = (e) => {
        wlSearch = e.target.value;
        clearTimeout(timer);
        timer = setTimeout(paintRows, 100);
      };
      body.querySelectorAll('[data-wlf]').forEach(btn => {
        btn.onclick = () => {
          wlFilter = btn.dataset.wlf;
          body.querySelectorAll('[data-wlf]').forEach(x => x.classList.toggle('primary', x.dataset.wlf === wlFilter));
          paintRows();
        };
      });
      paintRows();
      return;
    }

    if (wlSubTab === 'knock') {
      body.innerHTML = `
        <div class="compact-panel">
          <div class="compact-toolbar">
            <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
              <span class="title">🔐 2FA 隐身敲门动态加白</span>
              ${totpOn
                ? (kcfg.enabled ? `<span class="badge ok">已启用</span>` : `<span class="badge">未启用</span>`)
                : `<span class="badge warn">需先在「系统设置」开启 2FA</span>`}
            </div>
            <div class="btn-row" style="gap:10px">
              <label class="switch" title="${totpOn ? '开启或关闭 2FA 隐身敲门加白' : '请先在系统设置中开启 2FA'}">
                <input type="checkbox" id="knockEnabled" ${kcfg.enabled ? 'checked' : ''} ${totpOn ? '' : 'disabled'}>
                <span class="slider"></span>
              </label>
              <button type="button" id="btnSaveKnockCfg" class="btn sm primary">💾 保存设置</button>
            </div>
          </div>
          <div style="padding:12px 14px;display:flex;flex-direction:column;gap:10px">
            <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:10px;align-items:end">
              <div class="form-row" style="margin:0">
                <label>路径暗号（2～32 位字母/数字）</label>
                <input id="knockSlug" class="input mono" value="${esc(kcfg.path_slug || 'knock')}" placeholder="knock">
              </div>
              <div class="form-row" style="margin:0">
                <label>默认有效期</label>
                <select id="knockTTLPreset" class="input">
                  <option value="1" ${Number(kcfg.ttl_hours) === 1 ? 'selected' : ''}>1 小时</option>
                  <option value="6" ${Number(kcfg.ttl_hours) === 6 ? 'selected' : ''}>6 小时</option>
                  <option value="24" ${Number(kcfg.ttl_hours) === 24 ? 'selected' : ''}>24 小时（默认）</option>
                  <option value="168" ${Number(kcfg.ttl_hours) === 168 ? 'selected' : ''}>7 天（168 小时）</option>
                  <option value="0" ${Number(kcfg.ttl_hours) === 0 ? 'selected' : ''}>永久（滚动上限）</option>
                  <option value="custom" ${!isPresetTTL ? 'selected' : ''}>自定义小时…</option>
                </select>
              </div>
              <div class="form-row" id="knockTTLCustomWrap" style="margin:0;${isPresetTTL ? 'display:none' : ''}">
                <label>自定义小时（0=永久）</label>
                <input id="knockTTLCustom" class="input mono" type="number" min="0" max="8760" value="${Number(kcfg.ttl_hours) || 24}">
              </div>
              <div class="form-row" style="margin:0">
                <label>滚动保留上限（1～100）</label>
                <input id="knockMaxKeep" class="input mono" type="number" min="1" max="100" value="${Number(kcfg.max_keep_ips) || 10}">
              </div>
            </div>
            <label style="display:inline-flex;align-items:center;gap:8px;font-size:12px;cursor:pointer;user-select:none">
              <input type="checkbox" id="knockAllowBanned" ${kcfg.allow_banned ? 'checked' : ''}>
              <span>🔓 允许被黑名单封禁的 IP 凭有效 2FA 敲门自救并解封（输错 2 次锁 30 分钟）</span>
            </label>
            <div style="display:flex;flex-direction:column;gap:8px;padding:10px 12px;border-radius:8px;background:var(--ui-surface-2);border:1px solid var(--ui-border)">
              <div style="display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:8px">
                <div style="font-size:12px;min-width:0;word-break:break-all">
                  <span class="muted">完整链接：</span>
                  <code id="knockPreviewUrl" class="mono" style="color:var(--ui-accent)">${esc(baseOrigin)}/api/${esc(kcfg.path_slug || 'knock')}/&lt;6位2FA&gt;</code>
                </div>
                <div class="btn-row">
                  <button type="button" id="btnCopyKnockPrefix" class="btn sm">复制前缀</button>
                  <button type="button" id="btnCopyKnockFull" class="btn sm">复制链接</button>
                </div>
              </div>
              <div style="display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:8px;padding-top:8px;border-top:1px solid var(--ui-border)">
                <div style="font-size:12px;min-width:0;word-break:break-all">
                  <span class="muted">本地定时助手（Win / Linux / Termux）：</span>
                  <a href="https://github.com/HANLINGVABCN/omnipulse/tree/main/tools/knock-helper" target="_blank" rel="noopener noreferrer" class="mono" style="color:var(--ui-info, #38bdf8);text-decoration:underline">https://github.com/HANLINGVABCN/omnipulse/tree/main/tools/knock-helper</a>
                </div>
                <div class="btn-row">
                  <button type="button" id="btnCopyKnockHelperRepo" class="btn sm">复制</button>
                  <a href="https://github.com/HANLINGVABCN/omnipulse/tree/main/tools/knock-helper" target="_blank" rel="noopener noreferrer" class="btn sm">GitHub ↗</a>
                </div>
              </div>
            </div>
          </div>
        </div>
      `;

      const slugInput = body.querySelector('#knockSlug');
      const previewEl = body.querySelector('#knockPreviewUrl');
      const ttlPreset = body.querySelector('#knockTTLPreset');
      const ttlCustomWrap = body.querySelector('#knockTTLCustomWrap');
      const ttlCustom = body.querySelector('#knockTTLCustom');
      const knockEnabledEl = body.querySelector('#knockEnabled');
      const knockAllowBannedEl = body.querySelector('#knockAllowBanned');

      if (slugInput && previewEl) {
        slugInput.oninput = () => {
          const s = slugInput.value.trim() || 'knock';
          previewEl.textContent = `${baseOrigin}/api/${s}/<6位2FA>`;
        };
      }
      if (ttlPreset && ttlCustomWrap) {
        ttlPreset.onchange = () => { ttlCustomWrap.style.display = ttlPreset.value === 'custom' ? '' : 'none'; };
      }
      body.querySelector('#btnCopyKnockPrefix').onclick = async () => {
        const s = (slugInput ? slugInput.value.trim() : '') || 'knock';
        const pfx = `${baseOrigin}/api/${s}/`;
        try { await navigator.clipboard.writeText(pfx); toast(`已复制敲门前缀：${pfx}`, 'ok'); }
        catch { toast(`请手动复制：${pfx}`, 'info'); }
      };
      body.querySelector('#btnCopyKnockFull').onclick = async () => {
        const s = (slugInput ? slugInput.value.trim() : '') || 'knock';
        const full = `${baseOrigin}/api/${s}/<6位2FA>`;
        try { await navigator.clipboard.writeText(full); toast(`已复制完整敲门链接模板：${full}`, 'ok'); }
        catch { toast(`请手动复制：${full}`, 'info'); }
      };
      body.querySelector('#btnCopyKnockHelperRepo').onclick = async () => {
        const repoUrl = 'https://github.com/HANLINGVABCN/omnipulse/tree/main/tools/knock-helper';
        try { await navigator.clipboard.writeText(repoUrl); toast('已复制本地助手 GitHub 链接', 'ok'); }
        catch { toast(repoUrl, 'info'); }
      };

      const persistKnockCfg = async (fromToggle = false) => {
        const enabled = !!knockEnabledEl?.checked;
        const path_slug = (slugInput ? slugInput.value.trim() : '') || 'knock';
        const ttl_hours = ttlPreset && ttlPreset.value === 'custom'
          ? Math.max(0, Number(ttlCustom?.value || 0))
          : Number(ttlPreset?.value ?? 24);
        const max_keep_ips = Math.max(1, Math.min(100, Number(body.querySelector('#knockMaxKeep')?.value || 10)));
        const allow_banned = knockAllowBannedEl ? !!knockAllowBannedEl.checked : true;
        try {
          await api('/api/firewall/knock-config', {
            method: 'POST',
            json: { enabled, path_slug, ttl_hours, max_keep_ips, allow_banned },
          });
          if (fromToggle) {
            toast(enabled ? '2FA 隐身敲门已启用并保存' : '2FA 隐身敲门已关闭', enabled ? 'ok' : 'info');
          } else if (!enabled) {
            toast('敲门参数已保存（当前仍为未启用，请打开开关生效）', 'warn');
          } else {
            toast('2FA 隐身敲门设置已保存', 'ok');
          }
          reload();
        } catch (err) {
          if (fromToggle && knockEnabledEl) knockEnabledEl.checked = !enabled;
          toast(err.message, 'err');
        }
      };
      if (knockEnabledEl) knockEnabledEl.onchange = () => persistKnockCfg(true);
      body.querySelector('#btnSaveKnockCfg').onclick = () => persistKnockCfg(false);
      return;
    }

    // Mesh trusted nodes tab
    body.innerHTML = `
      <div class="compact-panel">
        <div class="compact-toolbar">
          <span class="title">🕸️ 组内机器自动互信 (${meshNodes.length})</span>
          <span class="badge ok">系统自动维护 · 永不封禁</span>
        </div>
        <div class="table-wrap"><table class="table bl-compact-table">
          <thead><tr><th>机器</th><th>公网 IPv4</th><th>IPv6</th><th>私网 Mesh IP</th><th>状态</th></tr></thead>
          <tbody>${meshNodes.length === 0 ? `<tr><td colspan="5" class="muted" style="text-align:center;padding:18px">暂无在线机器</td></tr>` : meshNodes.map(m => `
            <tr>
              <td><strong>${esc(m.alias || m.node_id)}</strong></td>
              <td class="mono">${esc(m.public_ipv4 || '-')}</td>
              <td class="mono muted">${esc(m.public_ipv6 || '-')}</td>
              <td class="mono">${esc(m.mesh_ip || '-')}</td>
              <td><span class="badge ok">自动同步</span></td>
            </tr>`).join('')}
          </tbody>
        </table></div>
      </div>
    `;
  };

  container.querySelectorAll('[data-wl-tab]').forEach(btn => {
    btn.onclick = () => {
      wlSubTab = btn.dataset.wlTab;
      paintWLTab();
    };
  });

  const refreshDDNSBtn = document.getElementById('btnRefreshDDNS');
  if (refreshDDNSBtn) {
    refreshDDNSBtn.onclick = async () => {
      refreshDDNSBtn.disabled = true;
      try {
        const res = await api('/api/firewall/whitelist/refresh-ddns', { method: 'POST' });
        toast(`DDNS 解析完成：检查 ${res.resolved || 0} 条，更新 ${res.changed || 0} 条`, 'ok');
        reload();
      } catch (err) {
        toast(err.message, 'err');
      } finally {
        refreshDDNSBtn.disabled = false;
      }
    };
  }
  document.getElementById('btnAddGlobalWL').onclick = () => openAddWhitelistModal('global', '全局', () => reload());
  paintWLTab();
}

