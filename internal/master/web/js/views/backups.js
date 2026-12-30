import { api, closeModal, esc, fmtBytes, showModal, syncHashRoute, toast } from '../api.js';

const WEEKDAYS = ['周日', '周一', '周二', '周三', '周四', '周五', '周六'];

function scheduleLabel(j) {
  switch (j.schedule_kind) {
    case 'daily': return `每日 ${j.schedule_time || '03:00'}`;
    case 'weekly': return `每${WEEKDAYS[j.schedule_weekday || 0]} ${j.schedule_time || '03:00'}`;
    case 'interval': return `每 ${j.interval_hours || 24} 小时`;
    default: return '仅手动执行';
  }
}

function runStatusBadge(st) {
  if (st === 'ok') return '<span class="badge ok">成功</span>';
  if (st === 'running') return '<span class="badge accent">⏳ 执行中</span>';
  if (st === 'failed') return '<span class="badge danger">失败</span>';
  return '<span class="badge">未执行</span>';
}

export async function renderBackupsView(container, opts = null) {
  const embedded = !!(opts && opts.embedded);
  syncHashRoute(embedded ? 'settings/backups' : 'backups');
  if (embedded) {
    container.innerHTML = `<div class="muted" style="padding:12px">正在加载自动定时备份中心...</div>`;
  }
  let data;
  try {
    data = await api('/api/backups/overview');
  } catch (err) {
    if (!document.body.contains(container)) return;
    if (embedded) {
      container.innerHTML = `<div style="color:var(--ui-danger);padding:12px">加载失败：${esc(err?.message || '网络请求失败')}</div>`;
      return;
    }
    throw err;
  }
  if (!document.body.contains(container)) return;
  const jobs = Array.isArray(data.jobs) ? data.jobs : [];
  const runs = Array.isArray(data.runs) ? data.runs : [];
  const mounts = Array.isArray(data.mounts) ? data.mounts : [];
  const nodes = Array.isArray(data.nodes) ? data.nodes : [];

  const mountMap = Object.fromEntries(mounts.map(m => [m.id, m.mount_name || m.id]));
  const nodeMap = Object.fromEntries(nodes.map(n => [n.node_id, n.alias || n.node_id]));

  const okRuns = runs.filter(r => r.status === 'ok').length;
  const totalBytes = runs.filter(r => r.status === 'ok').reduce((s, r) => s + Number(r.size_bytes || 0), 0);

  container.innerHTML = `
    ${embedded ? `
      <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;margin-bottom:10px">
        <div class="muted" style="font-size:12.5px">复用「多机网盘」已挂载的 WebDAV / 云存储 / 远程节点，定时对中枢数据库或任意节点目录做热快照归档并自动滚动清理旧备份</div>
        <div class="btn-row">
          <button id="btnBkRef" class="btn sm">↻ 刷新</button>
          <button id="btnBkAdd" class="btn sm primary">+ 新建备份任务</button>
        </div>
      </div>
    ` : `
      <div class="page-head">
        <div>
          <div class="page-title">自动定时备份与灾备中心</div>
          <div class="page-desc">复用「多机网盘」已挂载的 WebDAV / 云存储 / 远程节点，定时对中枢数据库或任意节点目录做热快照归档并自动滚动清理旧备份</div>
        </div>
        <div class="btn-row">
          <button id="btnBkRef" class="btn sm">↻ 刷新</button>
          <button id="btnBkAdd" class="btn primary">+ 新建备份任务</button>
        </div>
      </div>
    `}

    <div class="kpi-strip">
      <div class="kpi-cell"><span class="kpi-k">备份任务</span><span class="kpi-v">${jobs.length}</span></div>
      <div class="kpi-cell"><span class="kpi-k">已启定时</span><span class="kpi-v" style="color:var(--ui-ok)">${jobs.filter(j => j.enabled && j.schedule_kind !== 'manual').length}</span></div>
      <div class="kpi-cell"><span class="kpi-k">可用存储挂载</span><span class="kpi-v">${mounts.length}</span></div>
      <div class="kpi-cell"><span class="kpi-k">历史成功次数</span><span class="kpi-v" style="color:var(--ui-accent)">${okRuns}</span></div>
      <div class="kpi-cell"><span class="kpi-k">近期归档总计</span><span class="kpi-v">${fmtBytes(totalBytes)}</span></div>
    </div>

    ${mounts.length === 0 ? `
      <div class="callout-warn" style="margin-top:12px">
        ℹ️ 尚未检测到可用的存储挂载目标。请先在「多机网盘」挂载 WebDAV / Google Drive / OneDrive / S3 或启用任一节点网盘后再创建备份任务。
      </div>
    ` : ''}

    <div style="margin-top:14px">
      <div class="rule-section-head" style="border-radius:var(--ui-radius) var(--ui-radius) 0 0;border:1px solid var(--ui-border);border-bottom:0">定时备份计划 (${jobs.length})</div>
      ${jobs.length === 0 ? `
        <div class="card empty-state" style="border-top-left-radius:0;border-top-right-radius:0">
          <div>暂无备份任务，推荐先建一个「中枢完整热快照」每日自动备份至你的云盘/WebDAV。</div>
        </div>
      ` : `
        <div class="grid-cards" style="margin-top:10px">
          ${jobs.map(j => `
            <div class="card">
              <div class="card-head">
                <div style="min-width:0">
                  <div style="display:flex;align-items:center;gap:7px;flex-wrap:wrap">
                    <strong>${esc(j.name)}</strong>
                    <span class="badge accent">${j.source_kind === 'master_full' ? '🏛️ 中枢完整快照' : '🖥️ 节点目录'}</span>
                    ${runStatusBadge(j.last_status)}
                    ${!j.enabled ? '<span class="badge">已暂停</span>' : ''}
                  </div>
                  <div class="muted" style="font-size:12px;margin-top:4px">
                    ${j.source_kind === 'master_full'
                      ? 'SQLite 热快照 + master.yaml + SSH 密钥'
                      : `源节点: ${esc(nodeMap[j.source_node_id] || j.source_node_id)} · ${(j.source_paths || []).map(p => esc(p)).join(', ')}`}
                  </div>
                </div>
                <div class="btn-row" style="flex-shrink:0">
                  <button type="button" class="btn sm primary" data-bkact="run" data-id="${esc(j.id)}">▶ 立即备份</button>
                  <button type="button" class="btn sm" data-bkact="edit" data-id="${esc(j.id)}">编辑</button>
                  <button type="button" class="btn sm danger" data-bkact="del" data-id="${esc(j.id)}">删除</button>
                </div>
              </div>
              <div style="display:flex;flex-wrap:wrap;gap:8px;font-size:11.5px;margin-top:8px" class="muted">
                <span class="badge mono">☁️ ${esc(mountMap[j.target_mount_id] || j.target_mount_id)}:${esc(j.target_dir)}</span>
                <span class="badge">⏰ ${esc(scheduleLabel(j))}</span>
                <span class="badge">保留最新 ${j.retention_count} 份</span>
                ${j.last_run_at ? `<span>上次运行: ${esc(new Date(j.last_run_at).toLocaleString('zh-CN', { hour12: false }))}</span>` : ''}
              </div>
              ${j.last_error ? `<div class="callout-danger" style="margin-top:8px;font-size:12px">${esc(j.last_error)}</div>` : ''}
            </div>
          `).join('')}
        </div>
      `}
    </div>

    <div class="compact-panel" style="margin-top:16px">
      <div class="compact-toolbar">
        <span class="title">📦 最近备份执行与归档记录 (${runs.length})</span>
      </div>
      ${runs.length === 0 ? `<div class="muted" style="padding:18px;text-align:center;font-size:12.5px">暂无执行记录</div>` : `
        <div class="table-wrap">
          <table class="nodes-table">
            <thead><tr><th>时间</th><th>任务</th><th>状态</th><th>归档路径</th><th>大小 / 耗时</th><th style="text-align:right">操作</th></tr></thead>
            <tbody>
              ${runs.map(r => `
                <tr>
                  <td class="mono muted" style="font-size:11.5px;white-space:nowrap">${esc(new Date(r.started_at).toLocaleString('zh-CN', { hour12: false }))}</td>
                  <td><strong>${esc(r.job_name || r.job_id)}</strong></td>
                  <td>${runStatusBadge(r.status)}</td>
                  <td class="mono" style="font-size:11.5px;max-width:280px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${esc(r.file_path || r.error_msg || '')}">
                    ${r.status === 'failed' ? `<span style="color:var(--ui-danger)">${esc(r.error_msg || '失败')}</span>` : esc(r.file_path || '-')}
                  </td>
                  <td class="mono muted" style="font-size:12px;white-space:nowrap">${r.size_bytes > 0 ? fmtBytes(r.size_bytes) : '-'} · ${(Number(r.duration_ms || 0) / 1000).toFixed(1)}s</td>
                  <td style="text-align:right;white-space:nowrap">
                    <div class="btn-row" style="justify-content:flex-end">
                      ${r.status === 'ok' && r.file_path ? `<a class="btn sm primary" href="/api/backups/runs/${encodeURIComponent(r.id)}/download" target="_blank" rel="noopener">⬇ 下载</a>` : ''}
                      <button type="button" class="btn sm danger" data-bkdelrun="${esc(r.id)}">删除</button>
                    </div>
                  </td>
                </tr>
              `).join('')}
            </tbody>
          </table>
        </div>
      `}
    </div>
  `;

  const openJobModal = (existing = null) => {
    const j = existing || {
      name: '',
      enabled: true,
      source_kind: 'master_full',
      source_node_id: nodes[0]?.node_id || '',
      source_paths: ['/etc/caddy'],
      target_mount_id: mounts[0]?.id || '',
      target_dir: '/omnipulse-backups',
      schedule_kind: 'daily',
      schedule_time: '03:00',
      schedule_weekday: 0,
      interval_hours: 24,
      retention_count: 7,
      notify_on_fail: true,
      notify_on_ok: false,
    };
    const card = showModal(`
      <div style="display:flex;align-items:center;justify-content:space-between;gap:8px">
        <h3 style="margin:0">${existing ? '编辑备份任务' : '新建定时备份任务'}</h3>
        <button type="button" class="btn sm" id="bkClose">✕</button>
      </div>
      <div class="form-grid" style="margin-top:6px">
        <div class="form-row">
          <label>任务名称</label>
          <input id="bkName" class="input" placeholder="例：每日中枢全量快照 / 网站配置备份" value="${esc(j.name)}" />
        </div>
        <div class="form-row">
          <label>备份来源</label>
          <select id="bkSourceKind" class="input">
            <option value="master_full" ${j.source_kind === 'master_full' ? 'selected' : ''}>🏛️ 中枢完整热快照（SQLite + master.yaml + SSH 密钥）</option>
            <option value="node_paths" ${j.source_kind === 'node_paths' ? 'selected' : ''}>🖥️ 指定节点目录 / 配置文件</option>
          </select>
        </div>
      </div>
      <div id="bkNodeFields" style="${j.source_kind === 'node_paths' ? '' : 'display:none'}">
        <div class="form-row">
          <label>源节点</label>
          <select id="bkSourceNode" class="input">
            ${nodes.map(n => `<option value="${esc(n.node_id)}" ${j.source_node_id === n.node_id ? 'selected' : ''}>${esc(n.alias || n.node_id)} (${n.online ? '在线' : '离线'})</option>`).join('')}
          </select>
        </div>
        <div class="form-row">
          <label>待备份绝对路径（每行一个，单次打包上限 512MB）</label>
          <textarea id="bkSourcePaths" class="input mono" rows="3" placeholder="/etc/caddy&#10;/opt/docker-compose">${esc((j.source_paths || []).join('\n'))}</textarea>
        </div>
      </div>
      <div class="form-grid">
        <div class="form-row">
          <label>目标网盘 / 云存储挂载</label>
          <select id="bkTargetMount" class="input">
            ${mounts.map(m => `<option value="${esc(m.id)}" ${j.target_mount_id === m.id ? 'selected' : ''}>${esc(m.mount_name || m.id)} (${esc(m.kind)})</option>`).join('')}
          </select>
        </div>
        <div class="form-row">
          <label>目标存储目录</label>
          <input id="bkTargetDir" class="input mono" value="${esc(j.target_dir || '/omnipulse-backups')}" />
        </div>
      </div>
      <div class="form-grid">
        <div class="form-row">
          <label>调度周期</label>
          <select id="bkSchedKind" class="input">
            <option value="daily" ${j.schedule_kind === 'daily' ? 'selected' : ''}>每天定时</option>
            <option value="weekly" ${j.schedule_kind === 'weekly' ? 'selected' : ''}>每周定时</option>
            <option value="interval" ${j.schedule_kind === 'interval' ? 'selected' : ''}>按固定小时间隔</option>
            <option value="manual" ${j.schedule_kind === 'manual' ? 'selected' : ''}>仅手动触发</option>
          </select>
        </div>
        <div class="form-row">
          <label>时间 / 间隔 / 保留份数</label>
          <div style="display:flex;gap:6px">
            <input id="bkSchedTime" class="input mono" type="time" value="${esc(j.schedule_time || '03:00')}" style="${j.schedule_kind === 'daily' || j.schedule_kind === 'weekly' ? '' : 'display:none'}" />
            <select id="bkSchedDay" class="input" style="width:92px;${j.schedule_kind === 'weekly' ? '' : 'display:none'}">
              ${WEEKDAYS.map((w, idx) => `<option value="${idx}" ${j.schedule_weekday === idx ? 'selected' : ''}>${w}</option>`).join('')}
            </select>
            <input id="bkIntervalHrs" class="input mono" type="number" min="1" max="168" value="${j.interval_hours || 24}" title="间隔小时数" style="width:82px;${j.schedule_kind === 'interval' ? '' : 'display:none'}" />
            <input id="bkRetention" class="input mono" type="number" min="1" max="90" value="${j.retention_count || 7}" title="最多保留份数" style="width:84px" />
          </div>
        </div>
      </div>
      <div style="display:flex;flex-wrap:wrap;gap:14px;font-size:12.5px">
        <label style="display:inline-flex;align-items:center;gap:6px;cursor:pointer"><input type="checkbox" id="bkEnabled" ${j.enabled ? 'checked' : ''} /> 启用定时计划</label>
        <label style="display:inline-flex;align-items:center;gap:6px;cursor:pointer"><input type="checkbox" id="bkNotifyFail" ${j.notify_on_fail !== false ? 'checked' : ''} /> 失败告警</label>
        <label style="display:inline-flex;align-items:center;gap:6px;cursor:pointer"><input type="checkbox" id="bkNotifyOK" ${j.notify_on_ok ? 'checked' : ''} /> 成功也推送通知</label>
      </div>
      <div class="btn-row" style="justify-content:flex-end;margin-top:10px">
        <button type="button" class="btn sm" id="bkCancel">取消</button>
        <button type="button" class="btn sm primary" id="bkSave">保存任务</button>
      </div>
    `);
    card.style.maxWidth = '640px';
    card.querySelector('#bkClose').onclick = closeModal;
    card.querySelector('#bkCancel').onclick = closeModal;

    const srcKind = card.querySelector('#bkSourceKind');
    const nodeFields = card.querySelector('#bkNodeFields');
    srcKind.onchange = () => { nodeFields.style.display = srcKind.value === 'node_paths' ? '' : 'none'; };

    const sk = card.querySelector('#bkSchedKind');
    const st = card.querySelector('#bkSchedTime');
    const sd = card.querySelector('#bkSchedDay');
    const ih = card.querySelector('#bkIntervalHrs');
    sk.onchange = () => {
      st.style.display = (sk.value === 'daily' || sk.value === 'weekly') ? '' : 'none';
      sd.style.display = sk.value === 'weekly' ? '' : 'none';
      ih.style.display = sk.value === 'interval' ? '' : 'none';
    };

    card.querySelector('#bkSave').onclick = async () => {
      const name = card.querySelector('#bkName').value.trim();
      const targetMount = card.querySelector('#bkTargetMount').value;
      if (!name || !targetMount) {
        toast('请填写任务名称并选择目标存储挂载', 'err');
        return;
      }
      const paths = card.querySelector('#bkSourcePaths').value.split('\n').map(s => s.trim()).filter(Boolean);
      const payload = {
        name,
        enabled: !!card.querySelector('#bkEnabled').checked,
        source_kind: srcKind.value,
        source_node_id: srcKind.value === 'node_paths' ? card.querySelector('#bkSourceNode').value : '',
        source_paths: srcKind.value === 'node_paths' ? paths : [],
        target_mount_id: targetMount,
        target_dir: card.querySelector('#bkTargetDir').value.trim() || '/omnipulse-backups',
        schedule_kind: sk.value,
        schedule_time: st.value || '03:00',
        schedule_weekday: Number(sd.value) || 0,
        interval_hours: Number(ih.value) || 24,
        retention_count: Number(card.querySelector('#bkRetention').value) || 7,
        notify_on_fail: !!card.querySelector('#bkNotifyFail').checked,
        notify_on_ok: !!card.querySelector('#bkNotifyOK').checked,
      };
      try {
        if (existing) {
          await api(`/api/backups/jobs/${encodeURIComponent(existing.id)}`, { method: 'PUT', json: payload });
          toast('备份任务已更新', 'ok');
        } else {
          await api('/api/backups/jobs', { method: 'POST', json: payload });
          toast('备份任务已创建', 'ok');
        }
        closeModal();
        await renderBackupsView(container, opts);
      } catch (err) {
        toast(err.message || '保存失败', 'err');
      }
    };
  };

  container.querySelector('#btnBkRef').onclick = () => renderBackupsView(container, opts);
  container.querySelector('#btnBkAdd').onclick = () => openJobModal(null);

  container.querySelectorAll('[data-bkact]').forEach(btn => {
    btn.onclick = async () => {
      const id = btn.dataset.id;
      const act = btn.dataset.bkact;
      const job = jobs.find(j => j.id === id);
      if (!job) return;
      if (act === 'run') {
        btn.disabled = true;
        btn.textContent = '备份中…';
        try {
          const res = await api(`/api/backups/jobs/${encodeURIComponent(id)}/run`, { method: 'POST', timeoutMs: 120000 });
          if (res.ok) toast('备份完成并已上传至目标存储', 'ok');
          else toast(res.error || '备份失败', 'err');
          await renderBackupsView(container, opts);
        } catch (err) {
          toast(err.message || '备份失败', 'err');
          await renderBackupsView(container, opts);
        }
      } else if (act === 'edit') {
        openJobModal(job);
      } else if (act === 'del') {
        if (!confirm(`确定删除备份任务「${job.name}」？（已上传到网盘的历史文件不会被删除）`)) return;
        await api(`/api/backups/jobs/${encodeURIComponent(id)}`, { method: 'DELETE' });
        toast('备份任务已删除', 'ok');
        await renderBackupsView(container, opts);
      }
    };
  });

  container.querySelectorAll('[data-bkdelrun]').forEach(btn => {
    btn.onclick = async () => {
      const id = btn.dataset.bkdelrun;
      const alsoFile = confirm('是否同时删除网盘/云存储中的远程归档文件？（点击“确定”连同远端文件删除，点击“取消”仅删记录）');
      await api(`/api/backups/runs/${encodeURIComponent(id)}?delete_file=${alsoFile ? '1' : '0'}`, { method: 'DELETE' });
      toast('备份记录已删除', 'ok');
      await renderBackupsView(container, opts);
    };
  });
}
