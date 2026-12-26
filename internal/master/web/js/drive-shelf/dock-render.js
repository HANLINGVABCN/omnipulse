import { esc, fmtBytes } from '../api.js';
import {
  clampDockSize,
  fmtDuration,
  fmtSpeed,
  getActiveProgressCount,
  getActiveProgressItems,
  itemKey,
  jobProgressPct,
  jobStatusMeta,
  shelfHooks,
  shelfState,
} from './state.js';

export function updateShelfTabBadges() {
  if (!shelfState.shelfEl) return;
  const runningCnt = shelfState.transferJobs.filter((j) => j.status === 'running' || j.status === 'paused').length;
  const tBadge = shelfState.shelfEl.querySelector('#dockTabTransferBadge');
  if (tBadge) {
    tBadge.textContent = String(runningCnt);
    tBadge.classList.toggle('has-xfr', runningCnt > 0);
  }
  const progCnt = getActiveProgressCount();
  const pBadge = shelfState.shelfEl.querySelector('#dockTabProgressBadge');
  if (pBadge) {
    pBadge.textContent = String(progCnt);
    pBadge.classList.toggle('has-xfr', progCnt > 0);
  }
}

export function syncShelfSelectionDOM() {
  if (!shelfState.shelfEl) return;
  shelfState.shelfEl.querySelectorAll('.shelf-item').forEach((el) => {
    const on = shelfState.selectedKeys.has(el.dataset.key);
    el.classList.toggle('selected', on);
    const cb = el.querySelector('.shelf-item-check');
    if (cb) cb.textContent = on ? '✓' : '';
  });
  const selBadge = shelfState.shelfEl.querySelector('#shelfSelCount');
  if (selBadge) {
    selBadge.textContent = shelfState.selectedKeys.size > 0 ? `已选 ${shelfState.selectedKeys.size}` : '';
    selBadge.classList.toggle('hidden', shelfState.selectedKeys.size === 0);
  }
  const pasteHereBtn = shelfState.shelfEl.querySelector('#shelfPasteHere');
  if (pasteHereBtn) {
    const verb = shelfState.transferMode === 'move' ? '移动' : '复制';
    pasteHereBtn.textContent = shelfState.selectedKeys.size > 0
      ? `📥 ${verb}已选 (${shelfState.selectedKeys.size})`
      : `📥 ${verb}到此目录`;
  }
  const selAllBtn = shelfState.shelfEl.querySelector('#shelfSelectAll');
  if (selAllBtn) {
    selAllBtn.textContent = (shelfState.items.length > 0 && shelfState.selectedKeys.size === shelfState.items.length) ? '全不选' : '全选';
  }
}

export function renderDockBasketTabHTML() {
  const totalStagedSize = shelfState.items.reduce((s, x) => s + (x.is_dir ? 0 : (Number(x.size) || 0)), 0);
  const verb = shelfState.transferMode === 'move' ? '移动' : '复制';
  return `
    <div class="dock-subbar">
      <div class="dock-mode-pills">
        <button type="button" class="dock-mini-pill ${shelfState.transferMode === 'copy' ? 'active' : ''}" data-xfr-mode="copy" title="拖出或粘贴时保留源文件">📋 复制</button>
        <button type="button" class="dock-mini-pill ${shelfState.transferMode === 'move' ? 'active' : ''}" data-xfr-mode="move" title="传输完成后自动移走源文件">✂️ 移动</button>
      </div>
      <div class="dock-subbar-right">
        <span class="shelf-sel-chip ${shelfState.selectedKeys.size > 0 ? '' : 'hidden'}" id="shelfSelCount">${shelfState.selectedKeys.size > 0 ? `已选 ${shelfState.selectedKeys.size}` : ''}</span>
        ${shelfState.items.length > 0 ? `<button type="button" class="shelf-icon-btn" id="shelfSelectAll">${shelfState.selectedKeys.size === shelfState.items.length ? '全不选' : '全选'}</button>` : ''}
        ${shelfState.items.length > 0 ? `<button type="button" class="shelf-icon-btn danger" id="shelfClearAll" title="仅清空暂存清单，绝不中断正在进行的传输">清空</button>` : ''}
      </div>
    </div>
    <div class="shelf-tip">
      支持网盘、节点磁盘与 SSH 远程主机互传；清空中转篮<strong>不会</strong>中断后台队列${totalStagedSize > 0 ? ` · 共 ${fmtBytes(totalStagedSize)}` : ''}。
    </div>
    <div class="shelf-body" id="shelfBody">
      ${shelfState.items.length === 0 ? `
        <div class="shelf-empty">
          <div style="font-size:28px;opacity:0.45">🧺</div>
          <div style="font-weight:600;color:var(--ui-text-2)">中转篮为空</div>
          <div>把任意网盘、节点或 SSH 主机的文件/文件夹放入暂存，切换目录后一键复制或拖拽传输</div>
        </div>
      ` : shelfState.items.map((it, idx) => {
        const k = itemKey(it);
        const sel = shelfState.selectedKeys.has(k) ? ' selected' : '';
        const icon = it.is_dir ? '📁' : '📄';
        const isSSH = String(it.mount_id || '').startsWith('ssh:');
        const metaText = `${it.path}${!it.is_dir && it.size > 0 ? ' · ' + fmtBytes(it.size) : ''}`;
        return `
          <div class="shelf-item${sel}" data-key="${esc(k)}" data-idx="${idx}" title="${esc(it.mount_name + ':' + it.path)}">
            <span class="shelf-item-check" data-check-key="${esc(k)}">${sel ? '✓' : ''}</span>
            <span class="shelf-item-icon">${icon}</span>
            <div class="shelf-item-info">
              <div class="shelf-item-name">${esc(it.name)}</div>
              <div class="shelf-item-meta">
                <span class="shelf-source-chip" data-jump-mount="${esc(it.mount_id)}" data-jump-dir="${esc(it.is_dir ? it.path : (it.path.slice(0, it.path.lastIndexOf('/')) || '/'))}" title="点击跳转到来源目录">${isSSH ? '💻 ' : ''}${esc(it.mount_name)}</span>
                <span class="shelf-item-path">${esc(metaText)}</span>
              </div>
            </div>
            <button type="button" class="shelf-item-del" data-del-key="${esc(k)}" title="从中转篮移除">×</button>
          </div>
        `;
      }).join('')}
    </div>
    <div class="shelf-foot-actions">
      <button type="button" class="shelf-foot-btn" id="shelfCollectSelected" title="收入当前网盘或 SSH 文件管理中已选中的项目">＋ 收入选中</button>
      <button type="button" class="shelf-foot-btn primary" id="shelfPasteHere" ${shelfState.items.length === 0 ? 'disabled' : ''}>${shelfState.selectedKeys.size > 0 ? `📥 ${verb}已选 (${shelfState.selectedKeys.size})` : `📥 ${verb}到此目录`}</button>
    </div>
  `;
}

export function renderDockTransfersTabHTML() {
  const list = shelfState.transferJobs.filter((j) => {
    if (shelfState.dockTransferFilter === 'active') return j.status === 'running' || j.status === 'paused';
    if (shelfState.dockTransferFilter === 'done') return j.status === 'done' || j.status === 'canceled' || j.status === 'error';
    return true;
  });
  const totalSpeed = shelfState.transferJobs
    .filter((j) => j.status === 'running')
    .reduce((s, j) => s + (Number(j.current_bps) || 0), 0);

  return `
    <div class="dock-subbar">
      <div class="dock-mode-pills">
        <button type="button" class="dock-mini-pill ${shelfState.dockTransferFilter === 'all' ? 'active' : ''}" data-dt-filter="all">全部 (${shelfState.transferJobs.length})</button>
        <button type="button" class="dock-mini-pill ${shelfState.dockTransferFilter === 'active' ? 'active' : ''}" data-dt-filter="active">进行中</button>
        <button type="button" class="dock-mini-pill ${shelfState.dockTransferFilter === 'done' ? 'active' : ''}" data-dt-filter="done">已结束</button>
      </div>
      <div class="dock-subbar-right">
        <button type="button" class="shelf-icon-btn" id="dockToggleUnit" title="切换速度单位">${shelfState.transferUnit === 'MB' ? 'MB/s' : 'Mbps'}</button>
        <button type="button" class="shelf-icon-btn" id="dockExpandTransferModal" title="展开完整跨盘传输大屏">⤢ 详情</button>
      </div>
    </div>
    ${totalSpeed > 0 ? `<div class="dock-live-speed-strip">⚡ 总实时速率 <strong>${esc(fmtSpeed(totalSpeed))}</strong> · 独立于中转篮运行</div>` : ''}
    <div class="shelf-body dock-transfer-list" id="dockTransferList">
      ${list.length === 0 ? `
        <div class="shelf-empty">
          <div style="font-size:28px;opacity:0.45">⇅</div>
          <div style="font-weight:600;color:var(--ui-text-2)">暂无跨盘传输任务</div>
          <div>跨盘复制/移动任务会独立在此展示实时速度、暂停与取消控制</div>
        </div>
      ` : list.map((job) => {
        const pct = jobProgressPct(job);
        const sm = jobStatusMeta(job.status);
        const exp = shelfState.expandedJobIds.has(job.id);
        const modeTag = job.mode === 'move' ? '移动' : '复制';
        const filesArr = Array.isArray(job.files) ? job.files : [];
        return `
          <div class="dock-xfr-card st-${sm.cls}" data-job-id="${esc(job.id)}">
            <div class="dock-xfr-head">
              <div class="dock-xfr-route" title="${esc((job.source_summary || '') + ' → ' + job.dest_name + ':' + job.dest_dir)}">
                <span class="dock-xfr-mode">${modeTag}</span>
                <span class="dock-xfr-title">${esc(job.source_summary || '来源')} → ${esc(job.dest_name)}:${esc(job.dest_dir)}</span>
              </div>
              <span class="dock-xfr-badge st-${sm.cls}">${sm.label}</span>
            </div>
            <div class="dock-xfr-track"><div class="dock-xfr-fill st-${sm.cls}" style="width:${pct.toFixed(1)}%"></div></div>
            <div class="dock-xfr-metrics">
              <span>${job.status === 'running' ? `⚡ ${esc(fmtSpeed(job.current_bps))}` : (job.avg_bps > 0 ? `均速 ${esc(fmtSpeed(job.avg_bps))}` : `${pct.toFixed(1)}%`)}</span>
              <span>${fmtBytes(job.bytes_done || 0)}${job.bytes_total > 0 ? ' / ' + fmtBytes(job.bytes_total) : ''}</span>
              <span>${job.done_files || 0}/${job.total_files || 0} 项${job.eta_sec > 0 && job.status === 'running' ? ' · 剩 ' + fmtDuration(job.eta_sec) : ''}</span>
            </div>
            ${job.current_item ? `<div class="dock-xfr-current" title="${esc(job.current_item)}">当前：${esc(job.current_item)}</div>` : ''}
            ${job.errors && job.errors.length ? `<div class="dock-xfr-err" title="${esc(job.errors.join('\n'))}">⚠️ ${esc(job.errors[0])}</div>` : ''}
            <div class="dock-xfr-actions">
              ${job.status === 'running' ? `<button type="button" class="shelf-icon-btn" data-job-act="pause" data-jid="${esc(job.id)}" title="暂停（保留暂存，之后可继续）">⏸ 暂停</button>` : ''}
              ${job.status === 'paused' ? `<button type="button" class="shelf-icon-btn primary-text" data-job-act="resume" data-jid="${esc(job.id)}" title="继续传输">▶ 继续</button>` : ''}
              ${(job.status === 'running' || job.status === 'paused') ? `<button type="button" class="shelf-icon-btn danger" data-job-act="cancel" data-jid="${esc(job.id)}" title="取消（清理未完成文件，保留已取消记录）">✕ 取消</button>` : ''}
              ${job.status === 'error' ? `<button type="button" class="shelf-icon-btn" data-job-act="retry" data-jid="${esc(job.id)}">🔄 重试</button>` : ''}
              ${job.status === 'done' ? `<button type="button" class="shelf-icon-btn" data-job-open-dest="${esc(job.dest_mount_id)}" data-job-dest-dir="${esc(job.dest_dir)}">📂 打开</button>` : ''}
              <button type="button" class="shelf-icon-btn" data-job-expand="${esc(job.id)}">${exp ? '▴ 收起' : `▾ 明细 (${filesArr.length})`}</button>
              <button type="button" class="shelf-icon-btn" data-job-inspect="${esc(job.id)}" title="在传输大屏中查看速度曲线">📈</button>
              <button type="button" class="shelf-icon-btn danger" data-job-act="delete" data-jid="${esc(job.id)}" title="${(job.status === 'running' || job.status === 'paused') ? '彻底删除（中止并清除未完成文件与记录）' : '删除记录'}">🗑</button>
            </div>
            ${exp && filesArr.length > 0 ? `
              <div class="dock-xfr-files">
                ${filesArr.slice(0, 40).map((f) => {
                  const fs = jobStatusMeta(f.status);
                  const fpct = f.size > 0 ? Math.min(100, Math.round(((f.done || 0) / f.size) * 100)) : (f.status === 'done' ? 100 : 0);
                  return `<div class="dock-xfr-file-row">
                    <span class="dock-xfr-file-ic">${fs.icon}</span>
                    <span class="dock-xfr-file-name" title="${esc(f.src_path)}">${esc(f.name)}</span>
                    <span class="dock-xfr-file-sz">${f.is_dir ? '目录' : (f.size > 0 ? `${fpct}% · ${fmtBytes(f.size)}` : fs.label)}</span>
                  </div>`;
                }).join('')}
                ${filesArr.length > 40 ? `<div class="dock-xfr-file-more">还有 ${filesArr.length - 40} 项，请点 📈 查看全部</div>` : ''}
              </div>
            ` : ''}
          </div>
        `;
      }).join('')}
    </div>
    ${shelfState.activeDriveContext.activeLocalCount > 0 ? `
      <div class="dock-local-xfr-banner" id="dockOpenLocalTransfers">
        <span>📤 当前盘有 <strong>${shelfState.activeDriveContext.activeLocalCount}</strong> 个上传/下载任务${shelfState.activeDriveContext.localBps > 0 ? ` (${esc(fmtSpeed(shelfState.activeDriveContext.localBps))})` : ''}</span>
        <span style="color:var(--ui-accent);font-weight:600">查看 →</span>
      </div>
    ` : ''}
    <div class="shelf-foot-actions">
      <button type="button" class="shelf-foot-btn" id="dockClearFinishedTransfers" ${shelfState.transferJobs.some((j) => j.status === 'done' || j.status === 'canceled' || j.status === 'error') ? '' : 'disabled'}>🧹 清除已结束</button>
      <button type="button" class="shelf-foot-btn primary" id="dockOpenFullTransferCenter">⤢ 打开传输中心大屏</button>
    </div>
  `;
}

export function renderDockProgressTabHTML() {
  const rows = getActiveProgressItems();
  const activeRows = rows.filter((r) => r.status === 'running' || r.status === 'queued' || r.status === 'paused');
  const hasFinishedArchive = shelfState.archiveJobs.some((j) => j.status !== 'running');

  return `
    <div class="dock-subbar">
      <div class="dock-prog-summary">
        <span>进行中 <strong>${activeRows.length}</strong></span>
        <span class="muted">· 共 ${rows.length} 项</span>
      </div>
      <div class="dock-subbar-right">
        <button type="button" class="shelf-icon-btn" id="dockRefreshProgress" title="刷新全部进度">↻ 刷新</button>
        ${hasFinishedArchive ? `<button type="button" class="shelf-icon-btn" id="dockClearArchiveJobs" title="清除已结束的压缩/解压记录">🧹 清归档</button>` : ''}
      </div>
    </div>
    <div class="shelf-body dock-progress-body">
      ${rows.length === 0 ? `
        <div class="shelf-empty">
          <div style="font-size:26px;opacity:0.45">📊</div>
          <div style="font-weight:600;color:var(--ui-text-2)">暂无进行中的任务</div>
          <div>下载、上传、离线下载、压缩、解压与跨盘移动的简略进度都会实时汇总在此</div>
        </div>
      ` : rows.map((r) => {
        const isRun = r.status === 'running';
        const isPaused = r.status === 'paused';
        const isDone = r.status === 'done';
        const isErr = r.status === 'error';
        const isCancel = r.status === 'canceled';
        const rightTxt = isDone
          ? '完成'
          : (isErr ? '失败' : (isCancel ? '已取消' : (isPaused ? '暂停' : (r.indeterminate ? '处理中' : `${r.percent.toFixed(0)}%`))));
        const fillCls = isDone ? 'done' : (isErr ? 'error' : (isPaused ? 'paused' : (r.indeterminate ? 'indeterminate' : '')));
        return `
          <div class="dock-prog-row ${isErr ? 'is-err' : (isDone ? 'is-done' : '')}"
            data-prog-source="${esc(r.source)}"
            data-prog-id="${esc(r.id)}"
            data-prog-tab="${esc(r.tabHint || '')}">
            <div class="dock-prog-top">
              <span class="dock-prog-ic">${r.icon}</span>
              <span class="dock-prog-tag">${esc(r.tag)}</span>
              <span class="dock-prog-name" title="${esc(r.name)}">${esc(r.name)}</span>
              <span class="dock-prog-pct ${isErr ? 'err' : (isDone ? 'done' : '')}">${esc(rightTxt)}</span>
              ${r.source === 'cloud-archive' && isRun ? `<button type="button" class="dock-prog-mini-btn danger" data-arc-act="cancel" data-arc-id="${esc(r.id)}" title="取消任务">✕</button>` : ''}
              ${r.source === 'cloud-archive' && isDone && r.mountId ? `<button type="button" class="dock-prog-mini-btn" data-arc-open-mount="${esc(r.mountId)}" data-arc-open-dir="${esc(r.destDir || '/')}" title="打开目标目录">📂</button>` : ''}
              ${r.source === 'cloud-archive' && !isRun ? `<button type="button" class="dock-prog-mini-btn" data-arc-act="delete" data-arc-id="${esc(r.id)}" title="移除记录">×</button>` : ''}
            </div>
            <div class="dock-prog-bar">
              <div class="dock-prog-fill ${fillCls}" style="width:${r.indeterminate ? 40 : r.percent.toFixed(1)}%"></div>
            </div>
            ${r.sub ? `<div class="dock-prog-sub" title="${esc(r.sub)}">${esc(r.sub)}</div>` : ''}
          </div>
        `;
      }).join('')}
    </div>
    <div class="shelf-foot-actions">
      <button type="button" class="shelf-foot-btn" id="dockProgOpenLocal">📤 本盘传输明细</button>
      <button type="button" class="shelf-foot-btn primary" id="dockProgOpenCross">⇄ 移动中队列</button>
    </div>
  `;
}

export function renderDockToolsTabHTML() {
  const curMount = shelfState.mountsCache.find((m) => m.id === shelfState.activeDriveContext.mountId || m.node_id === shelfState.activeDriveContext.mountId);
  const sshCtx = shelfState.sshContext;
  const locText = shelfState.activeDriveContext.mountName
    ? `💽 ${esc(shelfState.activeDriveContext.mountName)}:${esc(shelfState.activeDriveContext.curPath || '/')}`
    : (sshCtx && sshCtx.hostId
      ? `💻 SSH · ${esc(sshCtx.hostName || sshCtx.hostId)}:${esc(sshCtx.curPath || '/')}`
      : '🏠 网盘根目录（请打开任意驱动器或 SSH 文件管理）');
  return `
    <div class="shelf-body dock-tools-body">
      <div class="dock-cur-ctx-card">
        <div style="font-size:11px;color:var(--ui-muted)">当前所在位置</div>
        <div style="font-size:12.5px;font-weight:700;color:var(--ui-text);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">
          ${locText}
        </div>
      </div>
      <div class="dock-tools-grid">
        <button type="button" class="dock-tool-card" data-dock-tool="upload">
          <span class="dock-tool-ic">📤</span>
          <span class="dock-tool-name">上传文件/文件夹</span>
        </button>
        <button type="button" class="dock-tool-card" data-dock-tool="upload-url">
          <span class="dock-tool-ic">🌐</span>
          <span class="dock-tool-name">链接离线下载</span>
        </button>
        <button type="button" class="dock-tool-card" data-dock-tool="create">
          <span class="dock-tool-ic">➕</span>
          <span class="dock-tool-name">新建文件夹/文本</span>
        </button>
        <button type="button" class="dock-tool-card" data-dock-tool="transfer-center">
          <span class="dock-tool-ic">⇅</span>
          <span class="dock-tool-name">跨盘传输大屏</span>
        </button>
        <button type="button" class="dock-tool-card" data-dock-tool="local-transfers">
          <span class="dock-tool-ic">📊</span>
          <span class="dock-tool-name">本盘上传/下载</span>
        </button>
        <button type="button" class="dock-tool-card" data-dock-tool="links">
          <span class="dock-tool-ic">🔗</span>
          <span class="dock-tool-name">分享链接管理</span>
        </button>
        <button type="button" class="dock-tool-card" data-dock-tool="trash">
          <span class="dock-tool-ic">🗑️</span>
          <span class="dock-tool-name">文件回收站</span>
        </button>
        <button type="button" class="dock-tool-card" data-dock-tool="copy-webdav" ${curMount ? '' : 'disabled'}>
          <span class="dock-tool-ic">📋</span>
          <span class="dock-tool-name">复制 WebDAV 地址</span>
        </button>
      </div>
      <div style="margin-top:8px;">
        <button type="button" class="shelf-foot-btn" id="dockOpenSettings" style="width:100%;">⚙ 打开网盘与 WebDAV 设置</button>
      </div>
    </div>
  `;
}

export function buildCollapsedDockHTML() {
  const runningJobs = shelfState.transferJobs.filter((j) => j.status === 'running');
  const pausedJobs = shelfState.transferJobs.filter((j) => j.status === 'paused');
  const activeCount = runningJobs.length + pausedJobs.length;
  const totalBps = runningJobs.reduce((s, j) => s + (Number(j.current_bps) || 0), 0);
  const progressActiveCount = getActiveProgressCount();
  const runningArchiveJob = shelfState.archiveJobs.find((j) => j.status === 'running') || null;
  const leadJob = runningJobs[0] || pausedJobs[0] || null;
  const leadPct = leadJob
    ? jobProgressPct(leadJob)
    : (runningArchiveJob ? Math.max(0, Math.min(100, Number(runningArchiveJob.percent) || 0)) : 0);
  const showCapProgress = !!(leadJob || runningArchiveJob);

  return `
    <div class="dock-capsule" id="shelfPill" title="网盘悬浮助手（可拖拽移动位置；拖入文件直接放入中转篮）">
      <button type="button" class="dock-cap-seg" id="dockCapBasket" title="打开中转篮">
        <span>🧺</span>
        <span class="dock-cap-txt">中转篮</span>
        <span class="shelf-pill-badge ${shelfState.items.length > 0 ? 'has' : ''}">${shelfState.items.length}</span>
      </button>
      <span class="dock-cap-sep"></span>
      <button type="button" class="dock-cap-seg ${activeCount > 0 ? 'active-xfr' : ''}" id="dockCapTransfers" title="查看跨盘移动/复制列表（实时速度/暂停/取消）">
        <span>⇅</span>
        <span class="dock-cap-txt">${runningJobs.length > 0 ? esc(fmtSpeed(totalBps)) : (pausedJobs.length > 0 ? '已暂停' : '移动中')}</span>
        <span class="shelf-pill-badge ${activeCount > 0 ? 'has-xfr' : ''}">${activeCount}</span>
      </button>
      <span class="dock-cap-sep"></span>
      <button type="button" class="dock-cap-seg ${progressActiveCount > 0 ? 'active-xfr' : ''}" id="dockCapProgress" title="查看下载、上传、压缩等全部进度">
        <span>📊</span>
        <span class="dock-cap-txt">进度</span>
        <span class="shelf-pill-badge ${progressActiveCount > 0 ? 'has-xfr' : ''}">${progressActiveCount}</span>
      </button>
      ${showCapProgress ? `<div class="dock-cap-progress"><div class="dock-cap-progress-fill ${leadJob && leadJob.status === 'paused' ? 'paused' : ''}" style="width:${leadPct.toFixed(1)}%"></div></div>` : ''}
    </div>
  `;
}

export function buildExpandedDockHTML() {
  const runningJobs = shelfState.transferJobs.filter((j) => j.status === 'running');
  const pausedJobs = shelfState.transferJobs.filter((j) => j.status === 'paused');
  const activeCount = runningJobs.length + pausedJobs.length;
  const progressActiveCount = getActiveProgressCount();

  let bodyHTML = '';
  if (shelfState.activeTab === 'basket') bodyHTML = renderDockBasketTabHTML();
  else if (shelfState.activeTab === 'transfers') bodyHTML = renderDockTransfersTabHTML();
  else if (shelfState.activeTab === 'progress') bodyHTML = renderDockProgressTabHTML();
  else bodyHTML = renderDockToolsTabHTML();

  const sz = clampDockSize(shelfState.dockSize.width, shelfState.dockSize.height);
  return `
    <div class="shelf-panel dock-panel" style="width:${sz.width}px;height:${sz.height}px;">
      <div class="dock-resize-handle dir-w" data-resize-dir="w" title="按住拖动调整宽度（双击重置）"></div>
      <div class="dock-resize-handle dir-e" data-resize-dir="e" title="按住拖动调整宽度（双击重置）"></div>
      <div class="dock-resize-handle dir-n" data-resize-dir="n" title="按住拖动调整高度（双击重置）"></div>
      <div class="dock-resize-handle dir-s" data-resize-dir="s" title="按住拖动调整高度（双击重置）"></div>
      <div class="dock-resize-handle dir-nw" data-resize-dir="nw" title="按住拖动调整大小（双击重置）"></div>
      <div class="dock-resize-handle dir-ne" data-resize-dir="ne" title="按住拖动调整大小（双击重置）"></div>
      <div class="dock-resize-handle dir-sw" data-resize-dir="sw" title="按住拖动调整大小（双击重置）"></div>
      <div class="dock-resize-handle dir-se" data-resize-dir="se" title="按住拖动调整大小（双击重置）"></div>
      <div class="shelf-head" id="shelfDragHandle" title="按住此处拖动悬浮窗位置">
        <div class="shelf-head-left">
          <span>✨</span>
          <span class="shelf-head-title">网盘悬浮助手</span>
        </div>
        <div class="shelf-head-actions">
          <button type="button" class="shelf-icon-btn" id="dockHeaderOpenModal" title="打开跨盘传输中心大屏">⤢ 传输大屏</button>
          <button type="button" class="shelf-icon-btn" id="shelfCollapse" title="收起悬浮窗">▾</button>
        </div>
      </div>
      <div class="dock-tabs">
        <button type="button" class="dock-tab ${shelfState.activeTab === 'basket' ? 'active' : ''}" data-dock-tab="basket">
          <span>🧺 中转篮</span>
          <span class="dock-tab-cnt ${shelfState.items.length > 0 ? 'has' : ''}">${shelfState.items.length}</span>
        </button>
        <button type="button" class="dock-tab ${shelfState.activeTab === 'transfers' ? 'active' : ''}" data-dock-tab="transfers">
          <span>⇅ 移动中</span>
          <span class="dock-tab-cnt ${activeCount > 0 ? 'has-xfr' : ''}" id="dockTabTransferBadge">${activeCount}</span>
        </button>
        <button type="button" class="dock-tab ${shelfState.activeTab === 'progress' ? 'active' : ''}" data-dock-tab="progress">
          <span>📊 进度</span>
          <span class="dock-tab-cnt ${progressActiveCount > 0 ? 'has-xfr' : ''}" id="dockTabProgressBadge">${progressActiveCount}</span>
        </button>
        <button type="button" class="dock-tab ${shelfState.activeTab === 'tools' ? 'active' : ''}" data-dock-tab="tools">
          <span>🛠️ 工具</span>
        </button>
      </div>
      ${bodyHTML}
    </div>
  `;
}

shelfHooks.updateShelfTabBadges = updateShelfTabBadges;
