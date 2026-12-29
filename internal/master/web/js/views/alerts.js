import { api, closeModal, esc, fmtBytes, showModal, syncHashRoute, toast } from '../api.js';

let alertsTab = 'quotas'; // 'quotas' | 'rules' | 'history'

const METRIC_META = {
  cpu: { label: 'CPU 使用率', unit: '%', placeholder: '85' },
  mem: { label: '内存使用率', unit: '%', placeholder: '90' },
  disk: { label: '磁盘使用率', unit: '%', placeholder: '90' },
  load1: { label: '1 分钟负载 Load1', unit: '', placeholder: '4' },
  net_rate: { label: '实时总带宽', unit: 'MB/s', placeholder: '50' },
  mesh_rtt: { label: 'Mesh 延迟', unit: 'ms', placeholder: '180' },
  wss_rtt: { label: 'WSS 延迟', unit: 'ms', placeholder: '250' },
  offline: { label: '节点离线时长', unit: '秒', placeholder: '120' },
};

const DIR_LABELS = {
  both: '双向累计 (↑+↓)',
  tx: '仅出站单向 (↑)',
  rx: '仅入站单向 (↓)',
  max: '取单向最大值',
};

export const QUOTA_DIR_SHORT = {
  both: '双向',
  tx: '仅出站',
  rx: '仅入站',
  max: '单向最大',
};

function fmtGBPreview(gb) {
  const n = Number(gb || 0);
  if (!Number.isFinite(n) || n <= 0) return '';
  if (n >= 1024) return `≈ ${(n / 1024).toFixed(2)} TB`;
  return `${n} GB`;
}

function daysUntilReset(iso) {
  if (!iso) return null;
  const diff = new Date(iso).getTime() - Date.now();
  if (!Number.isFinite(diff)) return null;
  return Math.max(0, Math.ceil(diff / 86400000));
}

function barTone(pct, warnPct = 80, critPct = 95) {
  if (pct >= critPct) return ' is-danger';
  if (pct >= warnPct) return ' is-warn';
  return '';
}

function sevBadge(sev) {
  const s = String(sev || 'INFO').toUpperCase();
  if (s === 'CRITICAL') return '<span class="badge danger">CRITICAL</span>';
  if (s === 'WARN') return '<span class="badge warn">WARN</span>';
  return '<span class="badge ok">INFO</span>';
}

export function openQuotaConfigModal(nodeID, nodeAlias, existing, onSaved) {
  const q = existing || {
    enabled: true,
    reset_day: 1,
    direction: 'both',
    limit_bytes: 1024 * 1024 * 1024 * 1024,
    warn_pct: 80,
    crit_pct: 95,
    auto_pause_proxy: false,
    auto_pause_pct: 100,
  };
  const limitGB = q.limit_bytes ? Math.round((q.limit_bytes / (1024 ** 3)) * 100) / 100 : 1000;
  const pausePct = Number(q.auto_pause_pct) > 0 ? Number(q.auto_pause_pct) : 100;
  const card = showModal(`
    <div style="display:flex;align-items:center;justify-content:space-between;gap:8px">
      <h3 style="margin:0">📶 月流量配额配置 · ${esc(nodeAlias || nodeID)}</h3>
      <button type="button" class="btn sm" id="qmClose">✕</button>
    </div>
    <div class="form-grid" style="margin-top:6px">
      <div class="form-row">
        <label style="display:flex;justify-content:space-between;align-items:center">
          <span>月总流量限额 (GB)</span>
          <span id="qmLimitHint" class="mono muted" style="font-size:11px">${esc(fmtGBPreview(limitGB))}</span>
        </label>
        <input id="qmLimitGB" class="input mono" type="number" step="any" min="1" value="${limitGB}" />
        <div class="pct-quick-chips" style="margin-top:5px">
          ${[[500, '500G'], [1000, '1000G'], [1024, '1TB'], [2048, '2TB'], [4096, '4TB'], [10240, '10TB']].map(([v, lbl]) =>
            `<button type="button" class="pct-chip" data-set-gb="${v}">${lbl}</button>`
          ).join('')}
        </div>
      </div>
      <div class="form-row">
        <label>计费统计方向（双向 / 单向）</label>
        <select id="qmDir" class="input">
          <option value="both" ${q.direction === 'both' ? 'selected' : ''}>双向累计 (上行 + 下行)</option>
          <option value="tx" ${q.direction === 'tx' ? 'selected' : ''}>仅计出站单向 (↑ TX)</option>
          <option value="rx" ${q.direction === 'rx' ? 'selected' : ''}>仅计入站单向 (↓ RX)</option>
          <option value="max" ${q.direction === 'max' ? 'selected' : ''}>取单向最大值 (MAX)</option>
        </select>
      </div>
    </div>
    <div class="form-grid">
      <div class="form-row">
        <label>每月账单重置日 (1–28 号)</label>
        <input id="qmResetDay" class="input mono" type="number" min="1" max="28" value="${q.reset_day || 1}" />
      </div>
      <div class="form-row">
        <label>通知预警 / 紧急阈值 (%)</label>
        <div style="display:flex;gap:8px;align-items:center">
          <span class="inline-pct-editor" style="flex:1">
            <span class="inline-pct-prefix">预警</span>
            <input id="qmWarn" class="inline-pct-input mono" type="number" min="1" max="100" value="${q.warn_pct || 80}" />
            <span class="inline-pct-unit">%</span>
          </span>
          <span class="inline-pct-editor is-warn" style="flex:1">
            <span class="inline-pct-prefix">紧急</span>
            <input id="qmCrit" class="inline-pct-input mono" type="number" min="1" max="100" value="${q.crit_pct || 95}" />
            <span class="inline-pct-unit">%</span>
          </span>
        </div>
      </div>
    </div>
    <div style="display:flex;flex-direction:column;gap:10px;font-size:12.5px;margin-top:4px">
      <label style="display:inline-flex;align-items:center;gap:7px;cursor:pointer">
        <input type="checkbox" id="qmEnabled" ${q.enabled !== false ? 'checked' : ''} />
        <span>启用月流量计费追踪与 Telegram / 通知预警</span>
      </label>
      <div class="quota-autopause-box">
        <div class="quota-autopause-row">
          <label style="display:inline-flex;align-items:center;gap:7px;cursor:pointer">
            <input type="checkbox" id="qmAutoPause" ${q.auto_pause_proxy ? 'checked' : ''} />
            <span>达到</span>
          </label>
          <span class="inline-pct-editor is-highlight" title="点击直接修改自动暂停代理的百分比阈值">
            <input id="qmPausePct" class="inline-pct-input mono" type="number" min="1" max="200" step="1" value="${pausePct}" aria-label="自动暂停流量百分比" />
            <span class="inline-pct-unit">%</span>
          </span>
          <span>时自动暂停该节点代理协议</span>
        </div>
        <div class="pct-quick-chips" style="margin-top:6px">
          <span class="muted" style="font-size:11px;margin-right:2px">快捷修改：</span>
          ${[80, 85, 90, 95, 98, 100].map(v =>
            `<button type="button" class="pct-chip ${pausePct === v ? 'active' : ''}" data-set-pause="${v}">${v}%</button>`
          ).join('')}
        </div>
        <div class="muted" style="font-size:11.5px;margin-top:5px">下月账单重置日自动恢复；高敏保护锁节点不会被自动暂停。</div>
      </div>
    </div>
    <div class="btn-row" style="justify-content:flex-end;margin-top:10px">
      <button type="button" class="btn sm" id="qmCancel">取消</button>
      <button type="button" class="btn sm primary" id="qmSave">保存配额</button>
    </div>
  `);
  card.style.maxWidth = '590px';
  card.querySelector('#qmClose').onclick = closeModal;
  card.querySelector('#qmCancel').onclick = closeModal;

  const limitInput = card.querySelector('#qmLimitGB');
  const limitHint = card.querySelector('#qmLimitHint');
  const syncLimitHint = () => { limitHint.textContent = fmtGBPreview(limitInput.value); };
  limitInput.oninput = syncLimitHint;
  card.querySelectorAll('[data-set-gb]').forEach(btn => {
    btn.onclick = () => {
      limitInput.value = btn.dataset.setGb;
      syncLimitHint();
    };
  });

  const pauseInput = card.querySelector('#qmPausePct');
  const autoPauseChk = card.querySelector('#qmAutoPause');
  const syncPauseChips = () => {
    const val = Number(pauseInput.value);
    card.querySelectorAll('[data-set-pause]').forEach(b => b.classList.toggle('active', Number(b.dataset.setPause) === val));
  };
  pauseInput.oninput = () => {
    if (!autoPauseChk.checked) autoPauseChk.checked = true;
    syncPauseChips();
  };
  card.querySelectorAll('[data-set-pause]').forEach(btn => {
    btn.onclick = () => {
      pauseInput.value = btn.dataset.setPause;
      autoPauseChk.checked = true;
      syncPauseChips();
    };
  });

  card.querySelector('#qmSave').onclick = async () => {
    const pVal = Math.max(1, Math.min(200, Number(pauseInput.value) || 100));
    const payload = {
      enabled: !!card.querySelector('#qmEnabled').checked,
      limit_gb: Number(limitInput.value) || 1000,
      direction: card.querySelector('#qmDir').value,
      reset_day: Number(card.querySelector('#qmResetDay').value) || 1,
      warn_pct: Number(card.querySelector('#qmWarn').value) || 80,
      crit_pct: Number(card.querySelector('#qmCrit').value) || 95,
      auto_pause_proxy: !!autoPauseChk.checked,
      auto_pause_pct: pVal,
    };
    try {
      await api(`/api/nodes/${encodeURIComponent(nodeID)}/quota`, { method: 'PUT', json: payload });
      toast('月流量配额已保存', 'ok');
      closeModal();
      if (onSaved) await onSaved();
    } catch (err) {
      toast(err.message || '保存失败', 'err');
    }
  };
}

export async function renderAlertsView(container) {
  syncHashRoute('alerts');
  const data = await api('/api/alerts/overview');
  const rules = Array.isArray(data.rules) ? data.rules : [];
  const firing = Array.isArray(data.firing) ? data.firing : [];
  const alerts = Array.isArray(data.alerts) ? data.alerts : [];
  const quotas = Array.isArray(data.quotas) ? data.quotas : [];
  const nodes = Array.isArray(data.nodes) ? data.nodes : [];
  const quotaByNode = Object.fromEntries(quotas.map(q => [q.node_id, q]));
  const aliasByID = Object.fromEntries(nodes.map(n => [n.node_id, n.alias || n.node_id]));

  const enabledQuotas = quotas.filter(q => q.enabled).length;
  const hotQuotas = quotas.filter(q => q.enabled && q.usage_pct >= (q.warn_pct || 80)).length;

  container.innerHTML = `
    <div class="page-head">
      <div>
        <div class="page-title">告警规则 & 月流量配额</div>
        <div class="page-desc">按节点设置月流量计费上限与超限停机保护，并配置 CPU / 内存 / 磁盘 / 延迟 / 离线等自定义阈值告警规则</div>
      </div>
      <div class="btn-row">
        <button id="btnAlertsRef" class="btn sm">↻ 刷新</button>
        <button id="btnAddAlertRule" class="btn primary">+ 新建告警规则</button>
      </div>
    </div>

    <div class="kpi-strip">
      <div class="kpi-cell"><span class="kpi-k">正在触发</span><span class="kpi-v" style="color:${firing.length > 0 ? 'var(--ui-danger)' : 'var(--ui-ok)'}">${firing.length}</span></div>
      <div class="kpi-cell"><span class="kpi-k">自定义规则</span><span class="kpi-v">${rules.filter(r => r.enabled).length} / ${rules.length}</span></div>
      <div class="kpi-cell"><span class="kpi-k">月流量配额</span><span class="kpi-v">${enabledQuotas} 台</span></div>
      <div class="kpi-cell"><span class="kpi-k">流量预警节点</span><span class="kpi-v" style="color:${hotQuotas > 0 ? 'var(--ui-warn)' : 'var(--ui-ok)'}">${hotQuotas}</span></div>
      <div class="kpi-cell"><span class="kpi-k">最近告警日志</span><span class="kpi-v">${alerts.length}</span></div>
    </div>

    ${firing.length > 0 ? `
      <div class="callout-danger" style="margin-top:12px">
        <strong>🔥 当前有 ${firing.length} 条告警正在持续触发：</strong>
        ${firing.map(f => `<span class="badge danger" style="margin-left:6px">${esc(f.rule_name)} · ${esc(f.node_alias)}</span>`).join('')}
      </div>
    ` : ''}

    <div class="tab-bar" style="margin:12px 0">
      <button type="button" class="tab-btn ${alertsTab === 'quotas' ? 'active' : ''}" data-atab="quotas">📶 月流量配额 (${enabledQuotas}/${nodes.length})</button>
      <button type="button" class="tab-btn ${alertsTab === 'rules' ? 'active' : ''}" data-atab="rules">🔔 自定义告警规则 (${rules.length})</button>
      <button type="button" class="tab-btn ${alertsTab === 'history' ? 'active' : ''}" data-atab="history">📜 告警事件日志 (${alerts.length})</button>
    </div>

    <div id="alertsBodyHost"></div>
  `;

  const bodyHost = container.querySelector('#alertsBodyHost');

  const openRuleModal = (existing = null) => {
    const r = existing || {
      name: '',
      enabled: true,
      scope_nodes: [],
      metric: 'cpu',
      operator: '>',
      threshold: 85,
      duration_sec: 60,
      severity: 'WARN',
      cooldown_min: 30,
      notify_recovery: true,
    };
    const picked = new Set(Array.isArray(r.scope_nodes) ? r.scope_nodes : []);
    const allNodes = picked.size === 0;
    const card = showModal(`
      <div style="display:flex;align-items:center;justify-content:space-between;gap:8px">
        <h3 style="margin:0">${existing ? '编辑告警规则' : '新建自定义告警规则'}</h3>
        <button type="button" class="btn sm" id="arClose">✕</button>
      </div>
      <div class="form-grid" style="margin-top:6px">
        <div class="form-row">
          <label>规则名称</label>
          <input id="arName" class="input" placeholder="例：CPU 持续高负载 / 磁盘爆满预警" value="${esc(r.name)}" />
        </div>
        <div class="form-row">
          <label>告警级别</label>
          <select id="arSev" class="input">
            <option value="WARN" ${r.severity === 'WARN' ? 'selected' : ''}>WARN（警告）</option>
            <option value="CRITICAL" ${r.severity === 'CRITICAL' ? 'selected' : ''}>CRITICAL（严重）</option>
            <option value="INFO" ${r.severity === 'INFO' ? 'selected' : ''}>INFO（通知）</option>
          </select>
        </div>
      </div>
      <div class="form-grid">
        <div class="form-row">
          <label>监控指标</label>
          <select id="arMetric" class="input">
            ${Object.entries(METRIC_META).map(([k, v]) => `<option value="${k}" ${r.metric === k ? 'selected' : ''}>${esc(v.label)}${v.unit ? ` (${v.unit})` : ''}</option>`).join('')}
          </select>
        </div>
        <div class="form-row">
          <label>触发条件（运算符 + 阈值）</label>
          <div style="display:flex;gap:8px">
            <select id="arOp" class="input mono" style="width:90px">
              <option value=">" ${r.operator === '>' ? 'selected' : ''}>&gt;</option>
              <option value=">=" ${r.operator === '>=' ? 'selected' : ''}>&gt;=</option>
              <option value="<" ${r.operator === '<' ? 'selected' : ''}>&lt;</option>
              <option value="<=" ${r.operator === '<=' ? 'selected' : ''}>&lt;=</option>
            </select>
            <input id="arThresh" class="input mono" type="number" step="any" value="${r.threshold}" />
          </div>
        </div>
      </div>
      <div class="form-grid">
        <div class="form-row">
          <label>持续时间（秒，防瞬时毛刺）</label>
          <input id="arDur" class="input mono" type="number" min="0" max="3600" value="${r.duration_sec ?? 60}" />
        </div>
        <div class="form-row">
          <label>通知静默冷却（分钟）</label>
          <input id="arCool" class="input mono" type="number" min="1" max="1440" value="${r.cooldown_min ?? 30}" />
        </div>
      </div>
      <div class="form-row">
        <label>作用范围</label>
        <div class="op-check-grid">
          <label class="op-check-chip"><input type="checkbox" id="arAllNodes" ${allNodes ? 'checked' : ''} /> <span>🌐 全部节点</span></label>
          ${nodes.map(n => `
            <label class="op-check-chip">
              <input type="checkbox" class="ar-node-chk" value="${esc(n.node_id)}" ${(!allNodes && picked.has(n.node_id)) ? 'checked' : ''} ${allNodes ? 'disabled' : ''} />
              <span>${esc(n.alias || n.node_id)}</span>
            </label>
          `).join('')}
        </div>
      </div>
      <div style="display:flex;gap:16px;font-size:12.5px">
        <label style="display:inline-flex;align-items:center;gap:6px;cursor:pointer"><input type="checkbox" id="arEnabled" ${r.enabled ? 'checked' : ''} /> 启用规则</label>
        <label style="display:inline-flex;align-items:center;gap:6px;cursor:pointer"><input type="checkbox" id="arNotifyRec" ${r.notify_recovery !== false ? 'checked' : ''} /> 指标恢复后推送恢复通知</label>
      </div>
      <div class="btn-row" style="justify-content:flex-end;margin-top:10px">
        <button type="button" class="btn sm" id="arCancel">取消</button>
        <button type="button" class="btn sm primary" id="arSave">保存规则</button>
      </div>
    `);
    card.style.maxWidth = '620px';
    card.querySelector('#arClose').onclick = closeModal;
    card.querySelector('#arCancel').onclick = closeModal;
    const allChk = card.querySelector('#arAllNodes');
    allChk.onchange = () => {
      card.querySelectorAll('.ar-node-chk').forEach(c => { c.disabled = allChk.checked; });
    };
    card.querySelector('#arSave').onclick = async () => {
      const name = card.querySelector('#arName').value.trim();
      if (!name) { toast('请填写规则名称', 'err'); return; }
      const payload = {
        name,
        enabled: !!card.querySelector('#arEnabled').checked,
        scope_nodes: allChk.checked ? [] : Array.from(card.querySelectorAll('.ar-node-chk:checked')).map(c => c.value),
        metric: card.querySelector('#arMetric').value,
        operator: card.querySelector('#arOp').value,
        threshold: Number(card.querySelector('#arThresh').value) || 0,
        duration_sec: Number(card.querySelector('#arDur').value) || 0,
        severity: card.querySelector('#arSev').value,
        cooldown_min: Number(card.querySelector('#arCool').value) || 30,
        notify_recovery: !!card.querySelector('#arNotifyRec').checked,
      };
      try {
        if (existing) {
          await api(`/api/alerts/rules/${encodeURIComponent(existing.id)}`, { method: 'PUT', json: payload });
          toast('告警规则已更新', 'ok');
        } else {
          await api('/api/alerts/rules', { method: 'POST', json: payload });
          toast('告警规则已创建', 'ok');
        }
        closeModal();
        alertsTab = 'rules';
        await renderAlertsView(container);
      } catch (err) {
        toast(err.message || '保存失败', 'err');
      }
    };
  };

  if (alertsTab === 'quotas') {
    bodyHost.innerHTML = nodes.length === 0
      ? `<div class="card empty-state">暂无托管节点</div>`
      : `
        <div class="grid-cards">
          ${nodes.map(n => {
            const q = quotaByNode[n.node_id];
            const enabled = !!(q && q.enabled);
            const pct = q ? Number(q.usage_pct || 0) : 0;
            const limitGB = q && q.limit_bytes ? Math.round((q.limit_bytes / (1024 ** 3)) * 100) / 100 : 1000;
            const dir = (q && q.direction) || 'both';
            const resetDay = (q && q.reset_day) || 1;
            const warnPct = (q && q.warn_pct) || 80;
            const critPct = (q && q.crit_pct) || 95;
            const autoPause = !!(q && q.auto_pause_proxy);
            const pausePct = (q && Number(q.auto_pause_pct) > 0) ? Number(q.auto_pause_pct) : 100;
            const nextReset = q && q.next_reset_at ? new Date(q.next_reset_at).toLocaleDateString('zh-CN') : '-';
            const leftDays = q && q.next_reset_at ? daysUntilReset(q.next_reset_at) : null;
            const remBytes = q && q.limit_bytes > q.used_bytes ? (q.limit_bytes - q.used_bytes) : 0;
            return `
              <div class="card quota-inline-card" data-qcard="${esc(n.node_id)}">
                <div class="card-head">
                  <div style="display:flex;align-items:center;gap:7px;flex-wrap:wrap;min-width:0">
                    <span class="status-dot ${n.online ? 'online' : 'danger'}"></span>
                    <a class="row-link" data-nav href="/nodes/${encodeURIComponent(n.node_id)}/config"><strong>${esc(n.alias || n.node_id)}</strong></a>
                    ${enabled ? '<span class="badge ok">计费中</span>' : '<span class="badge">未启用</span>'}
                    ${q && q.auto_paused ? '<span class="badge danger">代理已自动暂停</span>' : ''}
                  </div>
                  <div class="btn-row" style="gap:5px;flex-shrink:0">
                    <a class="btn sm" data-nav href="/nodes/${encodeURIComponent(n.node_id)}/config" title="前往该节点配置页">节点配置</a>
                    <button type="button" class="btn sm primary" data-qsave="${esc(n.node_id)}">💾 保存</button>
                  </div>
                </div>

                ${enabled ? `
                  <div style="margin:8px 0 4px">
                    <div class="node-metric-row" style="font-size:12.5px">
                      <span>已用 <strong class="mono">${fmtBytes(q.used_bytes)}</strong> / ${fmtBytes(q.limit_bytes)} <span class="muted">(余 ${fmtBytes(remBytes)})</span></span>
                      <span class="mono" style="font-weight:700">${pct.toFixed(1)}%</span>
                    </div>
                    <div class="bar-track" style="height:7px"><div class="bar-fill${barTone(pct, warnPct, critPct)}" style="width:${Math.min(100, pct)}%"></div></div>
                    <div class="muted mono" style="font-size:11px;display:flex;flex-wrap:wrap;gap:8px;margin-top:5px">
                      <span>↑ ${fmtBytes(q.acc_tx)} · ↓ ${fmtBytes(q.acc_rx)}</span>
                      <span>重置: ${esc(nextReset)}${leftDays !== null ? ` (${leftDays}天后)` : ''}</span>
                    </div>
                  </div>
                ` : ''}

                <div class="quota-inline-grid">
                  <div class="quota-inline-field">
                    <label>月总流量 (GB)</label>
                    <input type="number" step="any" min="1" class="input mono" data-qf="limit_gb" value="${limitGB}" />
                  </div>
                  <div class="quota-inline-field">
                    <label>计费方向</label>
                    <select class="input" data-qf="direction">
                      <option value="both" ${dir === 'both' ? 'selected' : ''}>双向累计 (↑+↓)</option>
                      <option value="tx" ${dir === 'tx' ? 'selected' : ''}>仅出站 (↑ TX)</option>
                      <option value="rx" ${dir === 'rx' ? 'selected' : ''}>仅入站 (↓ RX)</option>
                      <option value="max" ${dir === 'max' ? 'selected' : ''}>单向最大 (MAX)</option>
                    </select>
                  </div>
                  <div class="quota-inline-field">
                    <label>重置日 (1–28)</label>
                    <input type="number" min="1" max="28" class="input mono" data-qf="reset_day" value="${resetDay}" />
                  </div>
                </div>

                <div class="quota-pct-strip">
                  <label style="display:inline-flex;align-items:center;gap:5px;cursor:pointer;font-weight:500">
                    <input type="checkbox" data-qf="enabled" ${enabled ? 'checked' : ''} />
                    <span>启用</span>
                  </label>
                  <span class="inline-pct-editor" title="预警通知百分比">
                    <span class="inline-pct-prefix">预警</span>
                    <input type="number" min="1" max="100" class="inline-pct-input mono" data-qf="warn_pct" value="${warnPct}" />
                    <span class="inline-pct-unit">%</span>
                  </span>
                  <span class="inline-pct-editor is-warn" title="紧急告警百分比">
                    <span class="inline-pct-prefix">紧急</span>
                    <input type="number" min="1" max="100" class="inline-pct-input mono" data-qf="crit_pct" value="${critPct}" />
                    <span class="inline-pct-unit">%</span>
                  </span>
                  <div class="quota-autopause-row" style="width:100%;margin-top:2px">
                    <label style="display:inline-flex;align-items:center;gap:6px;cursor:pointer">
                      <input type="checkbox" data-qf="auto_pause_proxy" ${autoPause ? 'checked' : ''} />
                      <span>达到</span>
                    </label>
                    <span class="inline-pct-editor is-highlight" title="点击直接修改自动暂停代理的百分比阈值">
                      <input type="number" min="1" max="200" step="1" class="inline-pct-input mono" data-qf="auto_pause_pct" value="${pausePct}" />
                      <span class="inline-pct-unit">%</span>
                    </span>
                    <span style="font-size:12px">时自动暂停代理（重置日自动恢复；保护锁除外）</span>
                  </div>
                </div>

                ${enabled ? `
                  <div class="btn-row" style="margin-top:8px">
                    <button type="button" class="btn sm" data-qreset="${esc(n.node_id)}">↺ 清零本周期</button>
                    ${q.auto_paused ? `<button type="button" class="btn sm primary" data-qresume="${esc(n.node_id)}">▶ 恢复代理</button>` : ''}
                    <button type="button" class="btn sm" data-qedit="${esc(n.node_id)}" style="margin-left:auto">弹窗精调</button>
                  </div>
                ` : ''}
              </div>
            `;
          }).join('')}
        </div>
      `;

    bodyHost.querySelectorAll('[data-qcard]').forEach(cardEl => {
      const pauseInp = cardEl.querySelector('[data-qf="auto_pause_pct"]');
      const pauseChk = cardEl.querySelector('[data-qf="auto_pause_proxy"]');
      const enChk = cardEl.querySelector('[data-qf="enabled"]');
      const limInp = cardEl.querySelector('[data-qf="limit_gb"]');
      if (pauseInp && pauseChk) {
        pauseInp.oninput = () => { pauseChk.checked = true; if (enChk) enChk.checked = true; };
      }
      if (limInp && enChk) {
        limInp.oninput = () => { if (Number(limInp.value) > 0) enChk.checked = true; };
      }
    });

    bodyHost.querySelectorAll('[data-qsave]').forEach(btn => {
      btn.onclick = async () => {
        const nid = btn.dataset.qsave;
        const cardEl = btn.closest('[data-qcard]');
        if (!cardEl) return;
        const payload = {
          enabled: !!cardEl.querySelector('[data-qf="enabled"]')?.checked,
          limit_gb: Number(cardEl.querySelector('[data-qf="limit_gb"]')?.value) || 1000,
          direction: cardEl.querySelector('[data-qf="direction"]')?.value || 'both',
          reset_day: Number(cardEl.querySelector('[data-qf="reset_day"]')?.value) || 1,
          warn_pct: Number(cardEl.querySelector('[data-qf="warn_pct"]')?.value) || 80,
          crit_pct: Number(cardEl.querySelector('[data-qf="crit_pct"]')?.value) || 95,
          auto_pause_proxy: !!cardEl.querySelector('[data-qf="auto_pause_proxy"]')?.checked,
          auto_pause_pct: Math.max(1, Math.min(200, Number(cardEl.querySelector('[data-qf="auto_pause_pct"]')?.value) || 100)),
        };
        const orig = btn.textContent;
        btn.disabled = true;
        btn.textContent = '保存中…';
        try {
          await api(`/api/nodes/${encodeURIComponent(nid)}/quota`, { method: 'PUT', json: payload });
          toast(`已保存「${aliasByID[nid] || nid}」月流量配额`, 'ok');
          await renderAlertsView(container);
        } catch (err) {
          btn.disabled = false;
          btn.textContent = orig;
          toast(err.message || '保存失败', 'err');
        }
      };
    });

    bodyHost.querySelectorAll('[data-qedit]').forEach(btn => {
      btn.onclick = () => {
        const nid = btn.dataset.qedit;
        openQuotaConfigModal(nid, aliasByID[nid], quotaByNode[nid] || null, () => renderAlertsView(container));
      };
    });
    bodyHost.querySelectorAll('[data-qreset]').forEach(btn => {
      btn.onclick = async () => {
        const nid = btn.dataset.qreset;
        if (!confirm(`确定清零节点「${aliasByID[nid] || nid}」当前计费周期的累计流量？`)) return;
        await api(`/api/nodes/${encodeURIComponent(nid)}/quota/reset`, { method: 'POST' });
        toast('本周期流量统计已重置', 'ok');
        await renderAlertsView(container);
      };
    });
    bodyHost.querySelectorAll('[data-qresume]').forEach(btn => {
      btn.onclick = async () => {
        const nid = btn.dataset.qresume;
        await api(`/api/nodes/${encodeURIComponent(nid)}/quota/resume-proxy`, { method: 'POST' });
        toast('已恢复该节点被自动暂停的代理协议', 'ok');
        await renderAlertsView(container);
      };
    });
  } else if (alertsTab === 'rules') {
    bodyHost.innerHTML = rules.length === 0
      ? `<div class="card empty-state"><div>暂无自定义告警规则，点击右上角「+ 新建告警规则」创建 CPU / 磁盘 / 延迟 / 离线监控规则。</div></div>`
      : `
        <div class="compact-panel">
          <div class="table-wrap">
            <table class="nodes-table">
              <thead><tr><th>规则名称</th><th>条件</th><th>持续 / 冷却</th><th>范围</th><th>状态</th><th style="text-align:right">操作</th></tr></thead>
              <tbody>
                ${rules.map(r => {
                  const meta = METRIC_META[r.metric] || { label: r.metric, unit: '' };
                  const scopeTxt = (!r.scope_nodes || r.scope_nodes.length === 0)
                    ? '全部节点'
                    : r.scope_nodes.map(id => aliasByID[id] || id).join(', ');
                  return `
                    <tr>
                      <td>
                        <div style="display:flex;align-items:center;gap:6px">
                          ${sevBadge(r.severity)}
                          <strong>${esc(r.name)}</strong>
                        </div>
                      </td>
                      <td class="mono">${esc(meta.label)} ${esc(r.operator)} <strong>${r.threshold}${esc(meta.unit)}</strong></td>
                      <td class="mono muted">${r.duration_sec}s / 静默 ${r.cooldown_min}m</td>
                      <td style="font-size:12px">${esc(scopeTxt)}</td>
                      <td>${r.enabled ? '<span class="badge ok">启用</span>' : '<span class="badge">停用</span>'}</td>
                      <td style="text-align:right;white-space:nowrap">
                        <div class="btn-row" style="justify-content:flex-end">
                          <button type="button" class="btn sm" data-ract="test" data-id="${esc(r.id)}">📨 测试</button>
                          <button type="button" class="btn sm" data-ract="edit" data-id="${esc(r.id)}">编辑</button>
                          <button type="button" class="btn sm danger" data-ract="del" data-id="${esc(r.id)}">删除</button>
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

    bodyHost.querySelectorAll('[data-ract]').forEach(btn => {
      btn.onclick = async () => {
        const id = btn.dataset.id;
        const act = btn.dataset.ract;
        const rule = rules.find(x => x.id === id);
        if (!rule) return;
        if (act === 'test') {
          await api(`/api/alerts/rules/${encodeURIComponent(id)}/test`, { method: 'POST' });
          toast('测试告警已发送到配置的通知通道', 'ok');
          await renderAlertsView(container);
        } else if (act === 'edit') {
          openRuleModal(rule);
        } else if (act === 'del') {
          if (!confirm(`确定删除告警规则「${rule.name}」？`)) return;
          await api(`/api/alerts/rules/${encodeURIComponent(id)}`, { method: 'DELETE' });
          toast('规则已删除', 'ok');
          await renderAlertsView(container);
        }
      };
    });
  } else {
    bodyHost.innerHTML = alerts.length === 0
      ? `<div class="card empty-state">暂无告警历史记录</div>`
      : `
        <div class="compact-panel">
          <div class="table-wrap">
            <table class="nodes-table">
              <thead><tr><th>时间</th><th>级别</th><th>节点</th><th>标题与详情</th></tr></thead>
              <tbody>
                ${alerts.map(a => `
                  <tr>
                    <td class="mono muted" style="font-size:11.5px;white-space:nowrap">${esc(a.created_at ? new Date(a.created_at).toLocaleString('zh-CN', { hour12: false }) : '-')}</td>
                    <td>${sevBadge(a.severity)}</td>
                    <td class="mono" style="font-size:12px">${esc(aliasByID[a.node_id] || a.node_id || 'Master')}</td>
                    <td>
                      <div style="font-weight:600;font-size:12.5px">${esc(a.title || a.kind)}</div>
                      <div class="muted" style="font-size:12px">${esc(a.message || '')}</div>
                    </td>
                  </tr>
                `).join('')}
              </tbody>
            </table>
          </div>
        </div>
      `;
  }

  container.querySelector('#btnAlertsRef').onclick = () => renderAlertsView(container);
  container.querySelector('#btnAddAlertRule').onclick = () => openRuleModal(null);
  container.querySelectorAll('[data-atab]').forEach(btn => {
    btn.onclick = () => {
      alertsTab = btn.dataset.atab;
      renderAlertsView(container);
    };
  });
}
