import { esc, fmtBytes } from '../api.js';
import {
  SPEED_UNIT_KEY,
  fmtDuration,
  fmtSpeed,
  jobProgressPct,
  jobStatusMeta,
  jumpToDriveLocation,
  saveJSON,
  shelfHooks,
  shelfState,
} from './state.js';
import { fetchTransferJobs, runTransferAction } from './jobs.js';

export function ensureTransferModal() {
  if (shelfState.transferModalEl && shelfState.transferModalEl.isConnected) return shelfState.transferModalEl;
  shelfState.transferModalEl = document.createElement('div');
  shelfState.transferModalEl.id = 'opTransferCenterOverlay';
  shelfState.transferModalEl.className = 'xfr-modal-overlay hidden';
  shelfState.transferModalEl.addEventListener('click', (e) => {
    if (e.target === shelfState.transferModalEl) closeTransferCenterModal();
  });
  document.body.appendChild(shelfState.transferModalEl);
  return shelfState.transferModalEl;
}

export function drawJobSpeedChart(canvas, job) {
  if (!canvas) return;
  const rect = canvas.getBoundingClientRect();
  const dpr = Math.max(1, Math.min(2, window.devicePixelRatio || 1));
  canvas.width = Math.max(300, Math.floor((rect.width || 420) * dpr));
  canvas.height = Math.floor(136 * dpr);
  const ctx = canvas.getContext('2d');
  const w = canvas.width;
  const h = canvas.height;
  ctx.clearRect(0, 0, w, h);
  ctx.fillStyle = 'rgba(0, 0, 0, 0.16)';
  ctx.fillRect(0, 0, w, h);

  const samples = Array.isArray(job?.samples) ? job.samples : [];
  const unitDiv = shelfState.transferUnit === 'Mbps' ? 125000 : 1048576;
  const unitLbl = shelfState.transferUnit === 'Mbps' ? 'Mbps' : 'MB/s';
  const padL = 52 * dpr;
  const padR = 12 * dpr;
  const padT = 14 * dpr;
  const padB = 22 * dpr;
  const gw = w - padL - padR;
  const gh = h - padT - padB;
  const maxVal = Math.max(1, ...samples.map((s) => (Number(s.bps) || 0) / unitDiv)) * 1.2;
  const maxT = Math.max(10, ...samples.map((s) => Number(s.t) || 0));

  ctx.strokeStyle = 'rgba(148, 163, 184, 0.16)';
  ctx.fillStyle = '#94a3b8';
  ctx.font = `${10.5 * dpr}px system-ui`;
  for (let i = 0; i <= 3; i++) {
    const y = padT + (gh * i) / 3;
    const v = maxVal * (1 - i / 3);
    ctx.beginPath();
    ctx.moveTo(padL, y);
    ctx.lineTo(w - padR, y);
    ctx.stroke();
    ctx.fillText(v.toFixed(v >= 10 ? 0 : 1), 6 * dpr, y + 4 * dpr);
  }
  ctx.fillText(unitLbl, 6 * dpr, 11 * dpr);
  ctx.fillText(`${Math.round(maxT)}s`, w - 34 * dpr, h - 6 * dpr);

  if (samples.length > 0) {
    ctx.beginPath();
    samples.forEach((s, i) => {
      const x = padL + ((Number(s.t) || 0) / maxT) * gw;
      const y = padT + gh - ((Number(s.bps) || 0) / unitDiv / maxVal) * gh;
      if (i === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    });
    ctx.strokeStyle = '#60a5fa';
    ctx.lineWidth = 2 * dpr;
    ctx.stroke();

    const lastX = padL + ((Number(samples[samples.length - 1].t) || 0) / maxT) * gw;
    const firstX = padL + ((Number(samples[0].t) || 0) / maxT) * gw;
    ctx.lineTo(lastX, padT + gh);
    ctx.lineTo(firstX, padT + gh);
    ctx.closePath();
    ctx.fillStyle = 'rgba(96, 165, 250, 0.18)';
    ctx.fill();
  }
}

let modalTouchActive = false;
let modalTouchTimer = null;
let modalRenderDeferred = false;
let modalTouchBound = false;

function bindTransferModalTouchGuard(el) {
  if (!el || modalTouchBound) return;
  modalTouchBound = true;
  const markTouchStart = () => {
    modalTouchActive = true;
    if (modalTouchTimer) {
      clearTimeout(modalTouchTimer);
      modalTouchTimer = null;
    }
  };
  const markTouchEnd = () => {
    if (modalTouchTimer) clearTimeout(modalTouchTimer);
    modalTouchTimer = setTimeout(() => {
      modalTouchTimer = null;
      modalTouchActive = false;
      if (modalRenderDeferred) {
        modalRenderDeferred = false;
        renderTransferModal();
      }
    }, 260);
  };
  el.addEventListener('touchstart', markTouchStart, { passive: true, capture: true });
  el.addEventListener('touchmove', markTouchStart, { passive: true, capture: true });
  el.addEventListener('touchend', markTouchEnd, { passive: true, capture: true });
  el.addEventListener('touchcancel', markTouchEnd, { passive: true, capture: true });
}

const MODAL_SCROLL_SELECTORS = [
  '.xfr-modal-card',
  '.xfr-modal-body',
  '.xfr-job-col',
  '.xfr-detail-col',
  '.xfr-files-table-wrap',
];

function captureModalScroll(root) {
  const snap = { root: root.scrollTop || 0, map: {} };
  for (const sel of MODAL_SCROLL_SELECTORS) {
    const el = root.querySelector(sel);
    if (el) snap.map[sel] = el.scrollTop || 0;
  }
  return snap;
}

function restoreModalScroll(root, snap, resetDetail = false) {
  if (!snap) return;
  root.scrollTop = snap.root || 0;
  for (const sel of MODAL_SCROLL_SELECTORS) {
    if (resetDetail && (sel === '.xfr-detail-col' || sel === '.xfr-files-table-wrap')) continue;
    const el = root.querySelector(sel);
    if (el && snap.map[sel]) el.scrollTop = snap.map[sel];
  }
}

export function renderTransferModal(opts = {}) {
  if (!shelfState.transferModalOpen || !shelfState.transferModalEl) return;
  bindTransferModalTouchGuard(shelfState.transferModalEl);
  if (modalTouchActive && !opts.force) {
    modalRenderDeferred = true;
    return;
  }
  modalRenderDeferred = false;
  const scrollSnap = captureModalScroll(shelfState.transferModalEl);
  const filtered = shelfState.transferJobs.filter((j) => {
    if (shelfState.modalTransferFilter === 'active') return j.status === 'running';
    if (shelfState.modalTransferFilter === 'paused') return j.status === 'paused';
    if (shelfState.modalTransferFilter === 'done') return j.status === 'done';
    if (shelfState.modalTransferFilter === 'error') return j.status === 'error' || j.status === 'canceled';
    return true;
  });

  if (!filtered.some((j) => j.id === shelfState.selectedModalJobId)) {
    shelfState.selectedModalJobId = filtered[0]?.id || '';
  }
  const selJob = filtered.find((j) => j.id === shelfState.selectedModalJobId) || null;
  const totalSpeed = shelfState.transferJobs
    .filter((j) => j.status === 'running')
    .reduce((s, j) => s + (Number(j.current_bps) || 0), 0);
  const cntRunning = shelfState.transferJobs.filter((j) => j.status === 'running').length;
  const cntPaused = shelfState.transferJobs.filter((j) => j.status === 'paused').length;
  const cntDone = shelfState.transferJobs.filter((j) => j.status === 'done').length;
  const cntErr = shelfState.transferJobs.filter((j) => j.status === 'error' || j.status === 'canceled').length;

  shelfState.transferModalEl.innerHTML = `
    <div class="xfr-modal-card">
      <div class="xfr-modal-head">
        <div class="xfr-modal-title-wrap">
          <span style="font-size:20px;">⇅</span>
          <div>
            <h3 style="margin:0;font-size:15.5px;">跨盘文件传输中心</h3>
            <div class="muted" style="font-size:11.5px;">与中转篮完全独立运行，清空中转篮或切换页面均不会中断任何传输</div>
          </div>
        </div>
        <div class="xfr-modal-head-right">
          ${cntRunning > 0 ? `<span class="xfr-live-pill">⚡ 实时总速 ${esc(fmtSpeed(totalSpeed))}</span>` : ''}
          <button type="button" class="btn sm" id="xmUnitBtn">${shelfState.transferUnit === 'MB' ? 'MB/s' : 'Mbps'}</button>
          <button type="button" class="btn sm" id="xmPauseAll" ${cntRunning === 0 ? 'disabled' : ''}>⏸ 全部暂停</button>
          <button type="button" class="btn sm" id="xmResumeAll" ${cntPaused === 0 ? 'disabled' : ''}>▶ 全部继续</button>
          <button type="button" class="btn sm danger" id="xmClearDone" ${(cntDone + cntErr) === 0 ? 'disabled' : ''}>🧹 清除已结束</button>
          <button type="button" class="btn sm" id="xmClose">✕ 关闭</button>
        </div>
      </div>

      <div class="xfr-modal-filters">
        <button type="button" class="xfr-filter-btn ${shelfState.modalTransferFilter === 'all' ? 'active' : ''}" data-xm-filter="all">全部 (${shelfState.transferJobs.length})</button>
        <button type="button" class="xfr-filter-btn ${shelfState.modalTransferFilter === 'active' ? 'active' : ''}" data-xm-filter="active">传输中 (${cntRunning})</button>
        <button type="button" class="xfr-filter-btn ${shelfState.modalTransferFilter === 'paused' ? 'active' : ''}" data-xm-filter="paused">已暂停 (${cntPaused})</button>
        <button type="button" class="xfr-filter-btn ${shelfState.modalTransferFilter === 'done' ? 'active' : ''}" data-xm-filter="done">已完成 (${cntDone})</button>
        <button type="button" class="xfr-filter-btn ${shelfState.modalTransferFilter === 'error' ? 'active' : ''}" data-xm-filter="error">失败/取消 (${cntErr})</button>
      </div>

      <div class="xfr-modal-body">
        <div class="xfr-job-col">
          ${filtered.length === 0 ? `
            <div class="opfm-empty" style="padding:48px 16px;">
              <div style="font-size:32px;opacity:0.4;">⇅</div>
              <div style="font-weight:600;color:var(--ui-text-2)">当前筛选下暂无传输任务</div>
              <div style="font-size:12px;">在中转篮中拖出文件或点击「复制到此目录」即可创建跨盘传输任务</div>
            </div>
          ` : filtered.map((job) => {
            const pct = jobProgressPct(job);
            const sm = jobStatusMeta(job.status);
            const active = job.id === shelfState.selectedModalJobId ? ' active' : '';
            return `
              <div class="xfr-job-row${active}" data-xm-select="${esc(job.id)}">
                <div class="dock-xfr-head">
                  <div class="dock-xfr-route">
                    <span class="dock-xfr-mode">${job.mode === 'move' ? '移动' : '复制'}</span>
                    <span class="dock-xfr-title">${esc(job.source_summary || '来源')} → ${esc(job.dest_name)}:${esc(job.dest_dir)}</span>
                  </div>
                  <span class="dock-xfr-badge st-${sm.cls}">${sm.label}</span>
                </div>
                <div class="dock-xfr-track"><div class="dock-xfr-fill st-${sm.cls}" style="width:${pct.toFixed(1)}%"></div></div>
                <div class="dock-xfr-metrics">
                  <span>${job.status === 'running' ? `⚡ ${esc(fmtSpeed(job.current_bps))}` : `${pct.toFixed(1)}%`}</span>
                  <span>${fmtBytes(job.bytes_done || 0)}${job.bytes_total > 0 ? ' / ' + fmtBytes(job.bytes_total) : ''}</span>
                  <span>${job.done_files || 0}/${job.total_files || 0} 项</span>
                </div>
                <div class="dock-xfr-actions">
                  ${job.status === 'running' ? `<button type="button" class="shelf-icon-btn" data-xm-act="pause" data-jid="${esc(job.id)}" title="暂停（之后可继续）">⏸ 暂停</button>` : ''}
                  ${job.status === 'paused' ? `<button type="button" class="shelf-icon-btn primary-text" data-xm-act="resume" data-jid="${esc(job.id)}" title="继续传输">▶ 继续</button>` : ''}
                  ${(job.status === 'running' || job.status === 'paused') ? `<button type="button" class="shelf-icon-btn danger" data-xm-act="cancel" data-jid="${esc(job.id)}" title="取消（删除未完成文件，保留记录）">✕ 取消</button>` : ''}
                  ${job.status === 'error' ? `<button type="button" class="shelf-icon-btn" data-xm-act="retry" data-jid="${esc(job.id)}">🔄 重试</button>` : ''}
                  <button type="button" class="shelf-icon-btn danger" data-xm-act="delete" data-jid="${esc(job.id)}" title="彻底删除">🗑 删除</button>
                </div>
              </div>
            `;
          }).join('')}
        </div>

        <div class="xfr-detail-col">
          ${!selJob ? `
            <div class="opfm-empty" style="padding:60px 20px;">
              <div style="font-size:32px;opacity:0.4;">📈</div>
              <div>选择左侧任意传输任务，查看实时速率曲线与逐文件进度明细</div>
            </div>
          ` : (() => {
            const pct = jobProgressPct(selJob);
            const sm = jobStatusMeta(selJob.status);
            const filesArr = Array.isArray(selJob.files) ? selJob.files : [];
            return `
              <div class="xfr-detail-head">
                <div style="min-width:0;">
                  <div style="display:flex;align-items:center;gap:7px;flex-wrap:wrap;">
                    <span class="dock-xfr-mode">${selJob.mode === 'move' ? '移动' : '复制'}</span>
                    <span style="font-weight:700;font-size:14px;">${esc(selJob.source_summary || '跨盘传输')} → ${esc(selJob.dest_name)}:${esc(selJob.dest_dir)}</span>
                    <span class="dock-xfr-badge st-${sm.cls}">${sm.label}</span>
                  </div>
                  <div class="muted mono" style="font-size:11px;margin-top:3px;">任务 ID: ${esc(selJob.id)}${selJob.current_item ? ` · 当前文件: ${esc(selJob.current_item)}` : ''}</div>
                </div>
                <div style="display:flex;gap:6px;flex-wrap:wrap;flex-shrink:0;">
                  ${selJob.status === 'running' ? `<button type="button" class="btn sm" data-xm-act="pause" data-jid="${esc(selJob.id)}">⏸ 暂停</button>` : ''}
                  ${selJob.status === 'paused' ? `<button type="button" class="btn primary sm" data-xm-act="resume" data-jid="${esc(selJob.id)}">▶ 继续</button>` : ''}
                  ${(selJob.status === 'running' || selJob.status === 'paused') ? `<button type="button" class="btn danger sm" data-xm-act="cancel" data-jid="${esc(selJob.id)}">✕ 取消任务</button>` : ''}
                  ${(selJob.status === 'error' || selJob.status === 'canceled') ? `<button type="button" class="btn primary sm" data-xm-act="retry" data-jid="${esc(selJob.id)}">🔄 重试</button>` : ''}
                  <button type="button" class="btn sm" id="xmJumpDest" data-dest-mount="${esc(selJob.dest_mount_id)}" data-dest-dir="${esc(selJob.dest_dir)}">📂 打开目标目录</button>
                </div>
              </div>

              <div class="xfr-metrics-grid">
                <div class="xfr-mcell"><div class="xfr-mlbl">实时速度</div><div class="xfr-mval">${esc(fmtSpeed(selJob.status === 'running' ? selJob.current_bps : 0))}</div></div>
                <div class="xfr-mcell"><div class="xfr-mlbl">平均速度</div><div class="xfr-mval">${esc(fmtSpeed(selJob.avg_bps || 0))}</div></div>
                <div class="xfr-mcell"><div class="xfr-mlbl">峰值速度</div><div class="xfr-mval">${esc(fmtSpeed(selJob.max_bps || 0))}</div></div>
                <div class="xfr-mcell"><div class="xfr-mlbl">总进度</div><div class="xfr-mval">${pct.toFixed(1)}%</div></div>
                <div class="xfr-mcell"><div class="xfr-mlbl">已传输 / 总大小</div><div class="xfr-mval">${fmtBytes(selJob.bytes_done || 0)} / ${selJob.bytes_total > 0 ? fmtBytes(selJob.bytes_total) : '--'}</div></div>
                <div class="xfr-mcell"><div class="xfr-mlbl">完成文件数</div><div class="xfr-mval">${selJob.done_files || 0} / ${selJob.total_files || 0}</div></div>
                <div class="xfr-mcell"><div class="xfr-mlbl">已耗时</div><div class="xfr-mval">${fmtDuration(selJob.elapsed_sec || 0)}</div></div>
                <div class="xfr-mcell"><div class="xfr-mlbl">预计剩余</div><div class="xfr-mval">${selJob.status === 'running' && selJob.eta_sec > 0 ? fmtDuration(selJob.eta_sec) : '--'}</div></div>
              </div>

              <div class="dock-xfr-track" style="height:7px;margin:8px 0;"><div class="dock-xfr-fill st-${sm.cls}" style="width:${pct.toFixed(1)}%"></div></div>
              <canvas class="xfr-speed-canvas" id="xmSpeedCanvas"></canvas>

              ${selJob.errors && selJob.errors.length ? `
                <div class="callout-warn" style="font-size:11.5px;margin-top:8px;">
                  <strong>传输异常 (${selJob.errors.length})：</strong> ${esc(selJob.errors.slice(0, 3).join('；'))}
                </div>
              ` : ''}

              <div class="xfr-files-head">
                <span>文件传输明细 (${filesArr.length} 项)</span>
                <span class="muted" style="font-size:11.5px;">逐文件实时状态</span>
              </div>
              <div class="xfr-files-table-wrap">
                ${filesArr.length === 0 ? `<div class="muted" style="padding:18px;text-align:center;font-size:12px;">正在扫描目录清单...</div>` : filesArr.map((f) => {
                  const fs = jobStatusMeta(f.status);
                  const fpct = f.status === 'done' ? 100 : (f.size > 0 ? Math.min(100, Math.round(((f.done || 0) / f.size) * 100)) : 0);
                  return `
                    <div class="xfr-file-item">
                      <span class="xfr-file-st" title="${esc(fs.label)}">${fs.icon}</span>
                      <div class="xfr-file-main">
                        <div class="xfr-file-name" title="${esc(f.src_mount_name + ':' + f.src_path)}">${f.is_dir ? '📁 ' : ''}${esc(f.name)}</div>
                        <div class="xfr-file-sub">${esc(f.src_mount_name)}:${esc(f.src_path)}${f.error ? ` · <span style="color:var(--ui-danger)">${esc(f.error)}</span>` : ''}</div>
                      </div>
                      <div class="xfr-file-prog">
                        <div class="dock-xfr-track" style="height:4px;"><div class="dock-xfr-fill st-${fs.cls}" style="width:${fpct}%"></div></div>
                        <div class="xfr-file-bytes">${f.is_dir ? fs.label : `${fmtBytes(f.done || 0)} / ${f.size > 0 ? fmtBytes(f.size) : '--'}`}</div>
                      </div>
                    </div>
                  `;
                }).join('')}
              </div>
            `;
          })()}
        </div>
      </div>
    </div>
  `;

  restoreModalScroll(shelfState.transferModalEl, scrollSnap, !!opts.resetDetailScroll);
  drawJobSpeedChart(shelfState.transferModalEl.querySelector('#xmSpeedCanvas'), selJob);

  shelfState.transferModalEl.querySelector('#xmClose').onclick = closeTransferCenterModal;
  shelfState.transferModalEl.querySelector('#xmUnitBtn').onclick = () => {
    shelfState.transferUnit = shelfState.transferUnit === 'MB' ? 'Mbps' : 'MB';
    saveJSON(SPEED_UNIT_KEY, shelfState.transferUnit);
    renderTransferModal({ force: true });
    shelfHooks.renderShelf({ force: true });
  };
  shelfState.transferModalEl.querySelector('#xmPauseAll').onclick = () => runTransferAction('', 'pause_all');
  shelfState.transferModalEl.querySelector('#xmResumeAll').onclick = () => runTransferAction('', 'resume_all');
  shelfState.transferModalEl.querySelector('#xmClearDone').onclick = () => runTransferAction('', 'clear_finished');

  shelfState.transferModalEl.querySelectorAll('[data-xm-filter]').forEach((btn) => {
    btn.onclick = () => {
      shelfState.modalTransferFilter = btn.dataset.xmFilter;
      renderTransferModal({ force: true, resetDetailScroll: true });
    };
  });
  shelfState.transferModalEl.querySelectorAll('[data-xm-select]').forEach((row) => {
    row.onclick = (e) => {
      if (e.target.closest('button')) return;
      shelfState.selectedModalJobId = row.dataset.xmSelect;
      renderTransferModal({ force: true, resetDetailScroll: true });
    };
  });
  shelfState.transferModalEl.querySelectorAll('[data-xm-act]').forEach((btn) => {
    btn.onclick = (e) => {
      e.stopPropagation();
      runTransferAction(btn.dataset.jid, btn.dataset.xmAct);
    };
  });
  const jumpBtn = shelfState.transferModalEl.querySelector('#xmJumpDest');
  if (jumpBtn) {
    jumpBtn.onclick = () => {
      closeTransferCenterModal();
      jumpToDriveLocation(jumpBtn.dataset.destMount, jumpBtn.dataset.destDir || '/');
    };
  }
}

export function openTransferCenterModal(selectJobId = '') {
  if (selectJobId) shelfState.selectedModalJobId = selectJobId;
  shelfState.transferModalOpen = true;
  ensureTransferModal();
  shelfState.transferModalEl.classList.remove('hidden');
  fetchTransferJobs(true);
  renderTransferModal({ force: true });
}

export function closeTransferCenterModal() {
  shelfState.transferModalOpen = false;
  if (shelfState.transferModalEl) shelfState.transferModalEl.classList.add('hidden');
}

shelfHooks.renderTransferModal = renderTransferModal;
shelfHooks.openTransferCenterModal = openTransferCenterModal;
shelfHooks.closeTransferCenterModal = closeTransferCenterModal;
