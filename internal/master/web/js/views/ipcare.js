import { api, closeModal, esc, showModal, toast } from '../api.js?v=81';

export async function renderIPCareView(container) {
  const [ov, nodesRaw, alertsRaw] = await Promise.all([
    api('/api/overview?scope=ipcare'),
    api('/api/nodes?scope=ipcare'),
    api('/api/alerts?scope=ipcare').catch(() => []),
  ]);
  const nodes = Array.isArray(nodesRaw) ? nodesRaw : [];
  const alerts = Array.isArray(alertsRaw) ? alertsRaw : [];

  container.innerHTML = `
    <div class="page-head">
      <div>
        <div class="page-title">IP 质量与送中纠偏 (GeoPulse 引擎)</div>
        <div class="page-desc">原生融合 utls 浏览器指纹纠偏与本土信任养护，共用统一探针心跳，去除了独立外框与重复配置</div>
      </div>
      <div class="btn-row">
        <button id="btnBatchProbeAll" class="btn sm primary">全局立即体检</button>
        <button id="btnAddProxyCare" class="btn sm">+ 添加纯代理出口</button>
        <button id="btnViewReports" class="btn sm">每日战报</button>
      </div>
    </div>

    <div class="grid-stats">
      <div class="stat-card"><div class="stat-label">监控出口数</div><div class="stat-val">${ov.profiles_total || 0}</div></div>
      <div class="stat-card"><div class="stat-label">送中 (CN) 出口</div><div class="stat-val" style="color:var(--ui-danger)">${ov.cn_locked_profiles || 0}</div></div>
      <div class="stat-card"><div class="stat-label">高风险出口</div><div class="stat-val" style="color:var(--ui-warn)">${ov.high_risk_profiles || 0}</div></div>
      <div class="stat-card"><div class="stat-label">累计成功纠偏 / 阻断</div><div class="stat-val">${ov.maintenance_ok || 0} / ${ov.maintenance_blocked || 0}</div></div>
    </div>

    <div class="grid-cards">
      ${nodes.map(n => `
        <div class="card">
          <div class="card-head">
            <div>
              <div class="card-title">${esc(n.alias || n.id)}</div>
              <div class="muted mono" style="font-size:11px">${esc(n.id)} · ${n.node_type === 'proxy' ? '🟡 代理节点' : '🟢 探针节点'}</div>
            </div>
            <div class="btn-row">
              <button class="btn sm ip-cfg-btn" data-id="${esc(n.id)}">出口配置</button>
              <button class="btn sm ip-probe-btn" data-id="${esc(n.id)}">体检</button>
            </div>
          </div>

          ${(n.profiles || []).length === 0 ? `<div class="muted" style="font-size:12px">暂无出口档案（点击「出口配置」新增）</div>` : (n.profiles || []).map(p => {
            const stateCls = p.state === 'HEALTHY' ? 'ok' : (p.state === 'CN_LOCKED' ? 'danger' : 'warn');
            return `
              <div style="padding:8px 10px;background:var(--ui-surface-2);border:1px solid var(--ui-border);border-radius:6px;margin-top:6px">
                <div style="display:flex;justify-content:space-between;align-items:center">
                  <strong>${esc(p.name || p.id)} <span class="muted mono" style="font-size:11px">(${esc(p.region_code)})</span></strong>
                  <span class="badge ${stateCls}">${esc(p.state)} · Google: ${esc(p.latest_google_region)}</span>
                </div>
                <div class="muted mono" style="font-size:11.5px;margin:4px 0">
                  IP: ${esc(p.current_ip || '-')} · 风险分: ${p.latest_risk_score} · DNS对齐: ${p.latest_dns_aligned ? '✓' : '✗'}
                </div>
                <div class="btn-row" style="margin-top:6px">
                  <button class="btn sm ip-rem-btn" data-nid="${esc(n.id)}" data-pid="${esc(p.id)}">Google 纠偏</button>
                  <button class="btn sm ip-maint-btn" data-nid="${esc(n.id)}" data-pid="${esc(p.id)}">IP 养护</button>
                  <button class="btn sm ip-mode-btn" data-nid="${esc(n.id)}" data-pid="${esc(p.id)}" data-mode="${p.maintenance_mode === 'adaptive' ? 'monitor_only' : 'adaptive'}">
                    ${p.maintenance_mode === 'adaptive' ? '切仅监控' : '切自动纠偏'}
                  </button>
                </div>
              </div>
            `;
          }).join('')}
        </div>
      `).join('')}
    </div>

    <div class="card">
      <div class="card-head"><div class="card-title">最近异动与风控告警 (${alerts.length})</div></div>
      <div style="max-height:180px;overflow-y:auto;font-size:12px">
        ${alerts.length === 0 ? `<div class="muted">暂无异动告警</div>` : alerts.slice(0, 20).map(a => `
          <div style="padding:4px 0;border-bottom:1px solid var(--ui-border)">
            <span class="badge ${a.severity === 'critical' ? 'danger' : 'warn'}">${esc(a.severity)}</span>
            <strong style="margin-left:6px">${esc(a.title)}</strong> — <span class="muted">${esc(a.message)}</span>
          </div>
        `).join('')}
      </div>
    </div>
  `;

  document.getElementById('btnBatchProbeAll').onclick = async () => {
    await api('/api/command', { method: 'POST', json: { action: 'trigger_probe' } });
    toast('已向所有在线出口派发体检任务', 'ok');
  };

  document.getElementById('btnAddProxyCare').onclick = () => {
    const card = showModal(`
      <h3>添加纯代理出口（免装探针，中枢直连检测）</h3>
      <div class="form-row"><label>名称</label><input id="pcAlias" class="input" placeholder="如：台湾 HiNet 家宽"></div>
      <div class="form-row"><label>代理地址</label><input id="pcURL" class="input mono" placeholder="socks5h://user:pass@ip:port"></div>
      <div class="form-row"><label>地区代码</label><input id="pcReg" class="input mono" value="TW-Taipei"></div>
      <div class="btn-row" style="justify-content:flex-end">
        <button class="btn" id="pcCancel">取消</button>
        <button class="btn primary" id="pcSave">添加</button>
      </div>
    `);
    card.querySelector('#pcCancel').onclick = closeModal;
    card.querySelector('#pcSave').onclick = async () => {
      await api('/api/nodes/provision', {
        method: 'POST',
        json: {
          node_type: 'proxy',
          alias: card.querySelector('#pcAlias').value.trim(),
          proxy_url: card.querySelector('#pcURL').value.trim(),
          region_id: card.querySelector('#pcReg').value.trim(),
          maintenance_mode: 'adaptive',
        },
      });
      closeModal();
      toast('代理出口已添加', 'ok');
      renderIPCareView(container);
    };
  };

  document.getElementById('btnViewReports').onclick = async () => {
    const reps = await api('/api/reports?days=7').catch(() => []);
    const list = Array.isArray(reps) ? reps : (reps.reports || []);
    const card = showModal(`
      <div style="display:flex;justify-content:space-between;align-items:center">
        <h3>最近每日战报 (${list.length})</h3>
        <button class="btn sm" id="rClose">✕</button>
      </div>
      <div style="max-height:380px;overflow-y:auto;font-size:12px">
        ${list.length === 0 ? `<div class="muted">暂无战报记录</div>` : list.map(r => `
          <div style="padding:8px;background:var(--ui-surface-2);border-radius:6px;margin-bottom:6px">
            <strong>${esc(r.report_date)} · ${esc(r.node_alias)} (${esc(r.public_ip)})</strong>
            <div class="muted">Google 胜率: ${(r.google_win_rate || 0).toFixed(0)}% (${r.google_ok}/${r.google_runs}) · 风险均分: ${r.avg_risk_score} · 结论: ${esc(r.last_conclusion)}</div>
          </div>
        `).join('')}
      </div>
    `);
    card.querySelector('#rClose').onclick = closeModal;
  };

  container.querySelectorAll('.ip-probe-btn').forEach(b => {
    b.onclick = async () => {
      await api('/api/command', { method: 'POST', json: { node_id: b.dataset.id, action: 'trigger_probe' } });
      toast('已派发体检任务', 'ok');
    };
  });
  container.querySelectorAll('.ip-rem-btn').forEach(b => {
    b.onclick = async () => {
      await api('/api/command', { method: 'POST', json: { node_id: b.dataset.nid, profile_id: b.dataset.pid, action: 'trigger_maintenance' } });
      toast('已触发 Google 送中纠偏', 'ok');
    };
  });
  container.querySelectorAll('.ip-maint-btn').forEach(b => {
    b.onclick = async () => {
      await api('/api/command', { method: 'POST', json: { node_id: b.dataset.nid, profile_id: b.dataset.pid, action: 'trigger_ip_maintenance' } });
      toast('已触发本土 IP 信任养护', 'ok');
    };
  });
  container.querySelectorAll('.ip-mode-btn').forEach(b => {
    b.onclick = async () => {
      await api('/api/command', {
        method: 'POST',
        json: { node_id: b.dataset.nid, profile_id: b.dataset.pid, action: 'set_maintenance_mode', params: { mode: b.dataset.mode } },
      });
      toast('养护模式已切换', 'ok');
      renderIPCareView(container);
    };
  });
  container.querySelectorAll('.ip-cfg-btn').forEach(b => {
    b.onclick = async () => {
      const cfg = await api(`/api/nodes/config?node_id=${encodeURIComponent(b.dataset.id)}`);
      const card = showModal(`
        <h3>出口档案配置 (${esc(cfg.alias)})</h3>
        <div class="muted" style="font-size:12px">编辑 JSON profiles（支持多出口直连 bind_ip 或 proxy_url）</div>
        <textarea id="cfgJson" rows="14" class="input mono">${esc(JSON.stringify(cfg.profiles || [], null, 2))}</textarea>
        <div class="btn-row" style="justify-content:flex-end">
          <button class="btn" id="cCancel">取消</button>
          <button class="btn primary" id="cSave">保存并热推送</button>
        </div>
      `);
      card.querySelector('#cCancel').onclick = closeModal;
      card.querySelector('#cSave').onclick = async () => {
        const profiles = JSON.parse(card.querySelector('#cfgJson').value);
        await api('/api/nodes/config', {
          method: 'PUT',
          json: { node_id: b.dataset.id, alias: cfg.alias, tags: cfg.tags || [], profiles },
        });
        closeModal();
        toast('出口配置已热推送', 'ok');
        renderIPCareView(container);
      };
    };
  });
}
