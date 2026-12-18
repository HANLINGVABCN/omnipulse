import { api, closeModal, esc, navigateTo, renderListeningPortsPanel, scheduleFollowUpRefresh, showModal, syncHashRoute, toast } from '../api.js?v=80';
import { BAN_POLICY_PRESETS, renderBanPolicyRuleList } from './firewall_policy.js?v=105';

let fwViewMode = 'overview'; // 'overview' | 'whitelist' | 'blacklist' | 'node'
let fwNodeID = '';
let fwNodeTab = 'ports'; // 'ports' | 'whitelist' | 'rules'
let wlSubTab = 'list'; // 'list' | 'knock' | 'mesh'
let wlSearch = '';
let wlFilter = 'all'; // 'all' | 'static' | 'knock' | 'ddns' | 'cidr'
let countdownTimer = null;

function stopCountdown() {
  if (countdownTimer) {
    clearInterval(countdownTimer);
    countdownTimer = null;
  }
}

export function openFirewallSubView(mode = 'overview') {
  stopCountdown();
  fwViewMode = ['overview', 'whitelist', 'blacklist', 'policy'].includes(mode) ? mode : 'overview';
  if (fwViewMode !== 'node') fwNodeID = '';
}

export function openFirewallNodeDetail(nodeID, tab = 'ports') {
  stopCountdown();
  fwViewMode = 'node';
  fwNodeID = nodeID || '';
  fwNodeTab = ['ports', 'whitelist', 'rules'].includes(tab) ? tab : 'ports';
}

export async function renderFirewallView(container) {
  stopCountdown();
  if (fwViewMode === 'whitelist') {
    syncHashRoute('firewall/whitelist');
    await renderGlobalWhitelistPage(container);
    return;
  }
  if (fwViewMode === 'blacklist') {
    syncHashRoute('firewall/blacklist');
    await renderBlacklistPage(container);
    return;
  }
  if (fwViewMode === 'policy') {
    syncHashRoute('firewall/policy');
    await renderBanPolicyPage(container);
    return;
  }
  if (fwViewMode === 'node' && fwNodeID) {
    syncHashRoute(`firewall/${encodeURIComponent(fwNodeID)}/${fwNodeTab}`);
    try {
      await renderFirewallNodePage(container, fwNodeID);
      return;
    } catch (err) {
      if (err && err.status === 404) {
        fwViewMode = 'overview';
        fwNodeID = '';
        toast('该节点已不存在，已返回防火墙总览', 'info');
      } else {
        throw err;
      }
    }
  }
  fwViewMode = 'overview';
  syncHashRoute('firewall');
  await renderFirewallOverviewPage(container);
}

function fmtThreatCat(cat) {
  if (cat === 'port_scan') return '<span class="badge warn">端口扫描</span>';
  if (cat === 'honeypot_hit') return '<span class="badge danger">高危诱饵</span>';
  if (cat === 'cblock_auto') return '<span class="badge danger">C段扫段</span>';
  if (cat === 'strict_drop') return '<span class="badge danger">严格撞击</span>';
  if (cat === 'ssh_brute') return '<span class="badge danger">SSH 爆破</span>';
  if (cat === 'web_probe') return '<span class="badge warn">Web 探测</span>';
  if (cat === 'cross_node') return '<span class="badge danger">跨节点漫游</span>';
  if (cat === 'custom_jail') return '<span class="badge accent">自定义规则</span>';
  return `<span class="badge">${esc(cat || '-')}</span>`;
}

function fmtThreatAction(act) {
  if (!act) return '<span class="muted">-</span>';
  if (act === 'global_ban_permanent') return '<span class="badge danger">已永久封禁</span>';
  if (act === 'global_ban_cblock_permanent') return '<span class="badge danger">封整段 /24 (永久)</span>';
  if (act.startsWith('global_ban_cblock_')) return `<span class="badge danger">封整段 /24 (${esc(act.replace('global_ban_cblock_', ''))})</span>`;
  if (act.startsWith('global_ban_')) return `<span class="badge danger">已全网封禁 ${esc(act.replace('global_ban_', ''))}</span>`;
  if (act === 'recorded_watching') return '<span class="badge">已拦截 · 观察中</span>';
  if (act === 'ignored_protected') return '<span class="badge ok">白名单豁免</span>';
  return `<span class="badge mono">${esc(act)}</span>`;
}

function fmtShortTime(ts) {
  if (!ts) return '-';
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return String(ts).slice(0, 19).replace('T', ' ');
  const p = (n) => String(n).padStart(2, '0');
  return `${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}

function fwStateBadge(state) {
  const st = state || 'inactive';
  if (st === 'active') return `<span class="badge ok">已生效</span>`;
  if (st === 'pending_confirm') return `<span class="badge warn">⏳ 等待确认</span>`;
  if (st === 'rolled_back') return `<span class="badge danger">↩️ 已自动回滚</span>`;
  return `<span class="badge">${esc(st)}</span>`;
}

function fmtKnockRemaining(iso) {
  if (!iso) return '永久有效';
  const ms = new Date(iso).getTime() - Date.now();
  if (!Number.isFinite(ms)) return '永久有效';
  if (ms <= 0) return '即将过期';
  const mins = Math.ceil(ms / 60000);
  if (mins < 60) return `剩余 ${mins} 分钟`;
  const hrs = Math.floor(mins / 60);
  const remM = mins % 60;
  if (hrs < 48) return remM > 0 ? `剩余 ${hrs}小时${remM}分` : `剩余 ${hrs} 小时`;
  const days = Math.floor(hrs / 24);
  const remH = hrs % 24;
  return remH > 0 ? `剩余 ${days}天${remH}小时` : `剩余 ${days} 天`;
}

function wlEntryKindTags(cidr, entryType) {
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

function wlOriginBadge(w) {
  const et = w.entry_type || 'static';
  if (et === 'knock') return '<span class="badge accent">🔐 2FA 敲门</span>';
  if (et === 'ddns') return '<span class="badge info">🌐 DDNS 动态</span>';
  return w.is_protected
    ? '<span class="badge ok" title="联防算法永不封禁救援池">🛡️ 静态白名单</span>'
    : '<span class="badge">🛡️ 静态放行</span>';
}

function wlExpiryBadge(expiresAt) {
  if (!expiresAt) return '<span class="badge ok">♾️ 永久</span>';
  return `<span class="badge warn">⏳ ${esc(fmtKnockRemaining(expiresAt))}</span>`;
}

function wlRemarkDisplayHTML(remark) {
  const txt = String(remark || '').trim();
  return txt
    ? `<span>${esc(txt)}</span><span class="wl-remark-pen" aria-hidden="true">✎</span>`
    : `<span class="wl-remark-empty">点击添加备注</span>`;
}

function renderEditableRemarkCell(w, disabled = false) {
  if (disabled) return `<span class="muted">${esc(w.remark || '-')}</span>`;
  return `<span class="wl-remark-editable" data-wl-remark-id="${w.id}" role="button" tabindex="0" title="点击直接修改备注">${wlRemarkDisplayHTML(w.remark)}</span>`;
}

function bindInlineRemarkEditors(rootEl, records) {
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

function openEditWhitelistExpiryModal(rec, onDone) {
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

function openAddWhitelistModal(scope, scopeLabel, onDone) {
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

function openAddBlacklistModal(onDone) {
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

async function renderFirewallOverviewPage(container) {
  const data = await api('/api/firewall/overview');
  const nodes = Array.isArray(data.nodes) ? data.nodes : [];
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
            return `<tr class="fw-node-row" data-open-node="${esc(n.node_id)}" style="cursor:pointer">
              <td><a class="row-link" data-nav href="/firewall/${encodeURIComponent(n.node_id)}/ports">${n.protected_lock ? '🔒 ' : ''}${esc(n.alias || n.node_id)}</a>
                <span class="muted mono" style="font-size:11px;margin-left:6px">${esc(n.public_ipv4 || n.node_id)}${nonRoot ? ' · 非root' : ''}${noNft ? ' · 无nft' : ''}</span></td>
              <td class="fw-stop-prop"><label class="switch"><input type="checkbox" class="fw-takeover" data-id="${esc(n.node_id)}" ${n.takeover_enabled ? 'checked' : ''} ${n.protected_lock ? 'disabled' : ''}><span class="slider"></span></label></td>
              <td class="fw-stop-prop"><label class="switch"><input type="checkbox" class="fw-strict" data-id="${esc(n.node_id)}" ${n.strict_whitelist ? 'checked' : ''} ${n.protected_lock ? 'disabled' : ''}><span class="slider"></span></label></td>
              <td>${fwStateBadge(n.state)}${n.blocked_packets ? `<span class="muted mono" style="font-size:11px;margin-left:4px">${n.blocked_packets} 包</span>` : ''}${n.last_err ? `<span style="color:var(--ui-danger);font-size:11px;margin-left:4px" title="${esc(n.last_err)}">⚠️</span>` : ''}</td>
              <td><div style="display:flex;flex-wrap:wrap;gap:4px">${(n.public_ports || []).slice(0, 5).map(p => {
                const pe = (p.port_end && p.port_end > p.port) ? `${p.port}-${p.port_end}` : `${p.port}`;
                const cls = p.action === "drop" ? "danger" : (p.allow_ips ? "warn" : "ok");
                const pfx = p.action === "drop" ? "✕ " : (p.allow_ips ? "🔒 " : "");
                const pr = p.proto === "both" ? "TCP+UDP" : (p.proto || "tcp").toUpperCase();
                return `<span class="badge ${cls} mono">${pfx}${esc(pr)}/${pe}</span>`;
              }).join("")}${(n.public_ports || []).length > 5 ? `<span class="badge">+${(n.public_ports || []).length - 5}</span>` : ""}${(n.public_ports || []).length === 0 ? `<span class="muted" style="font-size:11px">无自定义规则</span>` : ""}</div></td>
              <td><a data-nav href="/firewall/${encodeURIComponent(n.node_id)}/ports" style="color:var(--ui-accent);font-weight:600;font-size:12px;text-decoration:none">管理 ›</a></td>
            </tr>`;
          }).join('')}
        </tbody>
      </table></div>
    </div>
  `;
  document.getElementById('btnQuickAddGlobalWL').onclick = () => openAddWhitelistModal('global', '全局', () => renderFirewallView(container));
  document.getElementById('btnQuickAddBL').onclick = () => openAddBlacklistModal(() => renderFirewallView(container));
  document.getElementById('cellOpenGlobalWL').onclick = () => navigateTo('firewall/whitelist');
  document.getElementById('cellOpenBlacklist').onclick = () => { blSubTab = 'pool'; navigateTo('firewall/blacklist'); };
  document.getElementById('cellOpenEvents').onclick = () => { blSubTab = 'events'; navigateTo('firewall/blacklist'); };
  container.querySelectorAll('.fw-stop-prop').forEach(td => { td.onclick = (e) => e.stopPropagation(); });
  container.querySelectorAll('.fw-node-row').forEach(row => {
    row.onclick = (e) => { if (!e.target.closest('a, button, input, label')) navigateTo(`firewall/${encodeURIComponent(row.dataset.openNode)}/ports`); };
  });
  container.querySelectorAll('.fw-takeover').forEach(el => {
    el.onchange = async () => {
      try { await api(`/api/firewall/nodes/${encodeURIComponent(el.dataset.id)}/takeover`, { method: 'POST', json: { enabled: el.checked } }); toast(el.checked ? '已下发防火墙接管规则' : '已解除接管', 'ok'); renderFirewallView(container); }
      catch (err) { el.checked = !el.checked; toast(err.message, 'err'); }
    };
  });
  container.querySelectorAll('.fw-strict').forEach(el => {
    el.onchange = async () => {
      try { await api(`/api/firewall/nodes/${encodeURIComponent(el.dataset.id)}/strict`, { method: 'POST', json: { enabled: el.checked } }); toast(el.checked ? '已开启严格白名单（需在详情确认）' : '已关闭严格白名单', 'ok'); renderFirewallView(container); }
      catch (err) { el.checked = !el.checked; toast(err.message, 'err'); }
    };
  });
}

async function renderGlobalWhitelistPage(container) {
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
            if (rec) openEditWhitelistExpiryModal(rec, () => renderFirewallView(container));
          };
        });
        wrap.querySelectorAll('.wl-del').forEach(b => {
          b.onclick = async () => {
            try {
              await api(`/api/firewall/whitelist?id=${b.dataset.id}`, { method: 'DELETE' });
              toast('已移除白名单并同步全网及网站防护', 'ok');
              renderFirewallView(container);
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
          renderFirewallView(container);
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
        renderFirewallView(container);
      } catch (err) {
        toast(err.message, 'err');
      } finally {
        refreshDDNSBtn.disabled = false;
      }
    };
  }
  document.getElementById('btnAddGlobalWL').onclick = () => openAddWhitelistModal('global', '全局', () => renderFirewallView(container));
  paintWLTab();
}

let blPage = 1;
let blQuery = '';
let blGroup = 'auto'; // 'auto' | 'manual' | ''
let blReasons = new Set();
let archPage = 1;
let archPageSize = 60;
let archQuery = '';
let archGroup = ''; // '' | 'auto' | 'manual'
let archStatus = ''; // '' | 'active' | 'inactive' | 'repeat'
let archReasons = new Set();

function ipv4ToCBlock(ip) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.\d{1,3}$/.exec(String(ip || '').trim());
  return m ? `${m[1]}.${m[2]}.${m[3]}.0/24` : '';
}

function fmtBLReason(r) {
  if (!r) return '<span class="badge">-</span>';
  if (r.startsWith('feed:')) return `<span class="badge accent">订阅 · ${esc(r.slice(5))}</span>`;
  if (r.startsWith('jail:')) return `<span class="badge accent">规则 · ${esc(r.slice(5))}</span>`;
  const map = {
    port_scan: ['warn', '高频扫端口'],
    honeypot_hit: ['danger', '高危诱饵端口'],
    cblock_auto: ['danger', 'C段集群扫段'],
    ssh_brute: ['danger', 'SSH 爆破'],
    web_probe: ['warn', 'Web 探测'],
    strict_drop: ['danger', '严格模式撞击'],
    cross_node: ['danger', '跨节点漫游'],
    batch_import: ['accent', '批量导入'],
    manual: ['', '手动封禁'],
    web_security: ['accent', '网站防护同步'],
  };
  const hit = map[r];
  return hit ? `<span class="badge ${hit[0]}">${hit[1]}</span>` : `<span class="badge">${esc(r)}</span>`;
}

function fmtExpiry(exp) {
  if (!exp) return '<span class="badge danger">永久</span>';
  const rem = Math.floor((Date.parse(exp) - Date.now()) / 1000);
  if (rem <= 0) return '<span class="muted">已过期</span>';
  if (rem >= 86400) return `<span class="mono muted">${Math.floor(rem / 86400)}天${Math.floor((rem % 86400) / 3600)}时</span>`;
  if (rem >= 3600) return `<span class="mono muted">${Math.floor(rem / 3600)}时${Math.floor((rem % 3600) / 60)}分</span>`;
  return `<span class="mono muted">${Math.max(1, Math.floor(rem / 60))}分钟</span>`;
}

function openBatchBlacklistModal(onDone) {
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

let blSubTab = 'pool';
let blViewMode = 'grid';
let blPageSize = 60;

function fmtBLReasonShort(r) {
  if (!r) return '未知';
  if (r.startsWith('feed:')) return `订阅:${r.slice(5)}`;
  if (r.startsWith('jail:')) return `规则:${r.slice(5)}`;
  const m = {
    port_scan: '扫端口', honeypot_hit: '诱饵', cblock_auto: '网段聚合',
    ssh_brute: 'SSH爆破', web_probe: 'Web探测', strict_drop: '严格撞击',
    cross_node: '跨节点', batch_import: '批量导入', manual: '单个拉黑', web_security: 'Web安全联动', jail: '自定义规则', feed: '威胁订阅',
  };
  return m[r] || r;
}

function fmtExpiryShort(exp) {
  if (!exp) return '<span style="color:var(--ui-danger);font-weight:600">永久</span>';
  const rem = Math.floor((Date.parse(exp) - Date.now()) / 1000);
  if (rem <= 0) return '已过期';
  if (rem >= 86400) return `${Math.floor(rem / 86400)}天${Math.floor((rem % 86400) / 3600)}时`;
  if (rem >= 3600) return `${Math.floor(rem / 3600)}时${Math.floor((rem % 3600) / 60)}分`;
  return `${Math.max(1, Math.floor(rem / 60))}分`;
}

function bindThreatQuickActions(container) {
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

function openRulesetPreviewModal(nodeAlias, rulesetText) {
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

async function openThreatFeedsModal(onDone) {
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

async function renderBlacklistPage(container) {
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
      <button class="tab-btn ${blSubTab === 'pool' ? 'active' : ''}" id="tabBLPool">🚫 生效中黑名单 <span id="blTabPoolCnt" class="mono"></span></button>
      <button class="tab-btn ${blSubTab === 'archive' ? 'active' : ''}" id="tabBLArchive">🗄️ 历史留档 <span id="blTabArchCnt" class="mono"></span></button>
      <button class="tab-btn ${blSubTab === 'events' ? 'active' : ''}" id="tabBLEvents">⚡ 全网威胁拦截记录 <span id="blTabEvCnt" class="mono"></span></button>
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
    if (blSubTab === 'archive') return renderBLArchivePane(host);
    if (blSubTab === 'events') return renderBLEventsPane(host);
    return renderBLPoolPane(host);
  };
  document.getElementById('tabBLPool').onclick = () => {
    if (blSubTab === 'pool') return;
    blSubTab = 'pool';
    setActiveTabBtn('pool');
    renderBLPoolPane(host);
  };
  document.getElementById('tabBLArchive').onclick = () => {
    if (blSubTab === 'archive') return;
    blSubTab = 'archive';
    setActiveTabBtn('archive');
    renderBLArchivePane(host);
  };
  document.getElementById('tabBLEvents').onclick = () => {
    if (blSubTab === 'events') return;
    blSubTab = 'events';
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

function openBlacklistModifyModal({ title, scopeDesc, initialTTL = 168, initialReason = '', showKeepTTL = true, onSubmit }) {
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

async function renderBLPoolPane(host) {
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

function fmtArchiveTime(ts) {
  if (!ts) return '-';
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return String(ts);
  const pad = n => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

function openArchiveRebanModal({ title, scopeDesc, initialTTL = 168, onSubmit }) {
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

async function renderBLArchivePane(host) {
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

let fwEvState = { page: 1, pageSize: 50, cats: new Set(), q: '' };
let fwRulesSubTab = 'events'; // 'events' | 'policy' | 'blacklist'

async function renderThreatEventsWorkbench(host, opts = {}) {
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

async function renderBLEventsPane(host) {
  await renderThreatEventsWorkbench(host, {
    nodeID: '',
    state: fwEvState,
    onMeta: ({ total }) => {
      const el = document.getElementById('blTabEvCnt');
      if (el) el.textContent = `(${total.toLocaleString()})`;
    },
  });
}

async function renderBanPolicyPage(container) {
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

async function renderNodeRulesSecurityStyle(host, { nodeID, node, fp, fwRt, rulesetText, runPreflight }) {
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

async function renderFirewallNodePage(container, nodeID) {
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
      <a class="tab-btn ${fwNodeTab === 'ports' ? 'active' : ''}" data-nav href="/firewall/${encodeURIComponent(nodeID)}/ports">🔌 端口管理 (${ports.length})</a>
      <a class="tab-btn ${fwNodeTab === 'whitelist' ? 'active' : ''}" data-nav href="/firewall/${encodeURIComponent(nodeID)}/whitelist">🛡️ 严格白名单 ${fp.strict_whitelist ? '<span class="badge ok" style="margin-left:4px;padding:0 5px;font-size:10px">已开</span>' : ''}</a>
      <a class="tab-btn ${fwNodeTab === 'rules' ? 'active' : ''}" data-nav href="/firewall/${encodeURIComponent(nodeID)}/rules">📜 生效规则与日志</a>
    </div>
    ${fwNodeTab === 'ports' ? `
      ${!fp.takeover_enabled ? `<div class="callout-warn" style="margin-bottom:10px;font-size:12px">💡 当前尚未开启「防火墙接管」，以下端口策略暂未写入内核；开启右上角「防火墙接管」后按安全组模式立即生效。</div>` : ''}
      ${fp.strict_whitelist ? `<div class="callout-warn" style="margin-bottom:10px;font-size:12px">🛡️ 当前已开启「严格白名单」：陌生 IP 仅能访问 <a data-nav href="/firewall/${encodeURIComponent(nodeID)}/whitelist" style="color:var(--ui-accent);font-weight:600">严格白名单</a> 中设置的任意 IP 例外端口（含梯子），其余端口仅限白名单 IP。</div>` : ''}
      <div class="compact-panel" style="margin-bottom:12px">
        <div class="compact-toolbar">
          <div>
            <span class="title">已放行与自定义端口 (${ports.length})</span>
            <span class="muted" style="font-size:11.5px;margin-left:8px">安全组模式：默认拦截所有未列出的公网端口，仅放行下方列表中的端口</span>
          </div>
          ${!locked ? `<div class="btn-row" style="flex-wrap:wrap">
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
            return `<tr>
              <td class="mono">${esc(proto)}${fmtIPFamilyBadge(p.ip_family)}</td>
              <td class="mono"><strong>${esc(portTxt)}</strong></td>
              <td>${fmtPortPolicyBadge(p)}</td>
              <td class="mono muted" style="font-size:11.5px">${p.allow_ips ? esc(p.allow_ips) : '全部来源'}</td>
              <td><span class="badge ${p.source === 'system' || p.source === 'proxy' || p.source === 'site' ? 'accent' : ''}">${p.source === 'system' ? '系统保护' : (p.source === 'proxy' ? '代理自动' : (p.source === 'site' ? '🌐 网站自动' : '手动规则'))}</span></td>
              <td class="muted">${esc(p.remark || '-')}</td>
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
    ` : fwNodeTab === 'whitelist' ? `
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
      if (rem <= 0) { stopCountdown(); setTimeout(() => renderFirewallView(container), 1500); }
    };
    tick();
    countdownTimer = setInterval(tick, 1000);
    const btnCommit = document.getElementById('btnFWCommit');
    if (btnCommit) btnCommit.onclick = async () => {
      try { await api(`/api/firewall/nodes/${encodeURIComponent(nodeID)}/commit`, { method: 'POST' }); toast('已确认规则生效，看门狗已解除', 'ok'); renderFirewallView(container); }
      catch (err) { toast(err.message, 'err'); }
    };
    const btnRB = document.getElementById('btnFWRollback');
    if (btnRB) btnRB.onclick = async () => {
      try { await api(`/api/firewall/nodes/${encodeURIComponent(nodeID)}/rollback`, { method: 'POST' }); toast('已立即回滚', 'ok'); renderFirewallView(container); }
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
      await renderFirewallView(container);
      scheduleFollowUpRefresh('fw-takeover', () => renderFirewallView(container), [1500, 4500]);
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
      await renderFirewallView(container);
      scheduleFollowUpRefresh('fw-strict', () => renderFirewallView(container), [1500, 4500]);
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
      renderFirewallView(container);
    } catch (err) { e.target.checked = !e.target.checked; toast(err.message, 'err'); }
  };
  const btnOverlayEn = document.getElementById('btnOverlayEnableStrict');
  if (btnOverlayEn) btnOverlayEn.onclick = () => setStrictMode(true, null);
  const btnOverlayWL = document.getElementById('btnOverlayWhitelistSelf');
  if (btnOverlayWL && curIP) btnOverlayWL.onclick = async () => {
    try {
      await api('/api/firewall/whitelist', { method: 'POST', json: { scope: 'global', cidr: curIP, remark: '管理员当前 IP', is_protected: true } });
      toast(`已将 ${curIP} 加入全局白名单`, 'ok');
      renderFirewallView(container);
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
        await renderFirewallView(container);
        if (cnt > 0) scheduleFollowUpRefresh('fw-scan', () => renderFirewallView(container), [1800, 4500]);
      } catch (err) {
        btnScanImp.disabled = false; btnScanImp.textContent = orig;
        toast(err.message, 'err');
      }
    };
  }
  const btnAddPort = document.getElementById('btnNodeAddPort');
  if (btnAddPort) btnAddPort.onclick = () => openPortRuleModal(node.alias, nodeID, ports, -1, null, () => renderFirewallView(container));
  const btnQuickPreset = document.getElementById('btnQuickPortPreset');
  if (btnQuickPreset) btnQuickPreset.onclick = () => openQuickPortPresetsModal(node.alias, nodeID, ports, () => renderFirewallView(container));

  container.querySelectorAll('.nd-port-edit').forEach(btn => {
    btn.onclick = () => openPortRuleModal(node.alias, nodeID, ports, Number(btn.dataset.pidx), null, () => renderFirewallView(container));
  });
  container.querySelectorAll('.nd-port-del').forEach(btn => {
    btn.onclick = async () => {
      const idx = Number(btn.dataset.pidx);
      const nextManual = ports.filter((p, i) => p.source !== 'proxy' && p.source !== 'system' && p.source !== 'site' && i !== idx);
      try {
        await api(`/api/firewall/nodes/${encodeURIComponent(nodeID)}/ports`, { method: 'POST', json: { ports: nextManual } });
        toast('已删除端口规则并同步生效', 'ok');
        renderFirewallView(container);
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
      openPortRuleModal(node.alias, nodeID, ports, existingIdx, { proto, port, ip_family, action: isOpen ? 'drop' : 'accept', remark: proc ? `${proc}` : '' }, () => renderFirewallView(container));
    };
  });

  const btnAddSP = document.getElementById('btnAddStrictPort');
  if (btnAddSP) btnAddSP.onclick = () => openStrictPortModal(node.alias, nodeID, strictPorts, -1, () => renderFirewallView(container));
  container.querySelectorAll('.nd-sp-edit').forEach(btn => {
    btn.onclick = () => openStrictPortModal(node.alias, nodeID, strictPorts, Number(btn.dataset.spidx), () => renderFirewallView(container));
  });
  container.querySelectorAll('.nd-sp-del').forEach(btn => {
    btn.onclick = async () => {
      const idx = Number(btn.dataset.spidx);
      const nextManual = strictPorts.filter((p, i) => p.source !== 'proxy' && i !== idx);
      try {
        await api(`/api/firewall/nodes/${encodeURIComponent(nodeID)}/strict-ports`, { method: 'POST', json: { ports: nextManual } });
        toast('已移除严格白名单例外端口', 'ok');
        renderFirewallView(container);
      } catch (err) { toast(err.message, 'err'); }
    };
  });

  const btnAddNodeWL = document.getElementById('btnAddNodeWL');
  if (btnAddNodeWL) btnAddNodeWL.onclick = () => openAddWhitelistModal(nodeID, '本机专属', () => renderFirewallView(container));
  const btnAddSelfNodeWL = document.getElementById('btnAddSelfNodeWL');
  if (btnAddSelfNodeWL && curIP) btnAddSelfNodeWL.onclick = async () => {
    try {
      await api('/api/firewall/whitelist', { method: 'POST', json: { scope: nodeID, cidr: curIP, remark: '当前访问 IP', is_protected: true } });
      toast(`已将 ${curIP} 加入本机白名单`, 'ok');
      renderFirewallView(container);
    } catch (err) { toast(err.message, 'err'); }
  };
  const btnJumpGlobalWL = document.getElementById('btnJumpGlobalWL');
  if (btnJumpGlobalWL) btnJumpGlobalWL.onclick = () => navigateTo('firewall/whitelist');
  bindInlineRemarkEditors(container, nodeWL);
  container.querySelectorAll('.nd-wl-edit').forEach(b => {
    b.onclick = () => {
      const rec = nodeWL.find(x => String(x.id) === String(b.dataset.id));
      if (rec) openEditWhitelistExpiryModal(rec, () => renderFirewallView(container));
    };
  });
  container.querySelectorAll('.nd-wl-del').forEach(b => {
    b.onclick = async () => {
      try { await api(`/api/firewall/whitelist?id=${b.dataset.id}`, { method: 'DELETE' }); toast('已删除本机白名单', 'ok'); renderFirewallView(container); }
      catch (err) { toast(err.message, 'err'); }
    };
  });
  bindThreatQuickActions(container);
}
