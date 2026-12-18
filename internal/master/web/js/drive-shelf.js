import { api, copyText, esc, fmtBytes, navigateTo, toast } from './api.js?v=80';

const STORAGE_KEY = 'omnipulse_drive_shelf_v1';
const SHELF_META_KEY = 'omnipulse_drive_shelf_meta_v1';
const POS_STORAGE_KEY = 'omnipulse_drive_shelf_pos_v1';
const SIZE_STORAGE_KEY = 'omnipulse_drive_shelf_size_v1';
const BOOKMARKS_KEY = 'omnipulse_drive_bookmarks_v1';
const RECENT_KEY = 'omnipulse_drive_recent_v1';
const SPEED_UNIT_KEY = 'omnipulse_drive_xfr_unit_v1';
const SYNC_CHANNEL_NAME = 'omnipulse_drive_sync_v1';

const DEFAULT_DOCK_WIDTH = 400;
const DEFAULT_DOCK_HEIGHT = 468;
const MIN_DOCK_WIDTH = 310;
const MIN_DOCK_HEIGHT = 300;

let shelfEl = null;
let transferModalEl = null;
let ghostEl = null;
let captureEl = null;
let marqueeEl = null;

let visible = false;
let expanded = false;
let activeTab = 'basket'; // 'basket' | 'transfers' | 'progress' | 'tools'
let transferMode = 'copy'; // 'copy' | 'move'
function loadTransferUnit() {
  try {
    const raw = localStorage.getItem(SPEED_UNIT_KEY);
    return (raw === 'Mbps' || raw === '"Mbps"') ? 'Mbps' : 'MB';
  } catch {
    return 'MB';
  }
}
let transferUnit = loadTransferUnit();

// Basket staged items (100% decoupled from transferJobs!)
let items = loadJSON(STORAGE_KEY, []).filter((x) => x && x.mount_id && x.path && x.name);
let selectedKeys = new Set();
let lastClickedIdx = -1;

// Bookmarks & Recent folders across all drives
let bookmarks = loadJSON(BOOKMARKS_KEY, []).filter((x) => x && x.mount_id && x.path);
let recentDirs = loadJSON(RECENT_KEY, []).filter((x) => x && x.mount_id && x.path);

// Multi-tab + cross-device sync state
let shelfUpdatedAt = Number(loadJSON(SHELF_META_KEY, {})?.updated_at || 0) || 0;
let shelfSyncChannel = null;
let shelfPushTimer = null;
let shelfPullInFlight = false;
let shelfRemotePollTimer = null;
let shelfRemotePollMs = 0;
let shelfGlobalListenersBound = false;

// Independent Cross-Drive Transfer Jobs (synced with backend /api/drive/transfer)
let transferJobs = [];
let expandedJobIds = new Set();
let dockTransferFilter = 'all'; // all | active | done
let modalTransferFilter = 'all'; // all | active | paused | done | error
let selectedModalJobId = '';
let transferModalOpen = false;
let embedCrossTabOpen = false;
let transferPollTimer = null;
let transferPollIntervalMs = 0;
let prevRunningJobIds = new Set();

// Unified Archive (Compress / Extract) Jobs across all cloud drives
let archiveJobs = [];
let archivePollTimer = null;
let archivePollIntervalMs = 0;
let prevRunningArchiveIds = new Set();

// Live context reported by active drive view / iframe
let mountsCache = [];
let activeDriveContext = {
  mountId: '',
  mountName: '',
  curPath: '/',
  selectedCount: 0,
  activeLocalCount: 0,
  localBps: 0,
  localTasks: [],
};
let driveActionsHook = {
  openMountAtPath: null,
  openSettings: null,
};

// Active drag state (inbound from iframe OR outbound from shelf)
let inboundDrag = null;
let outboundDropTarget = null;
let lastHotRootEl = null;
let pendingPasteReqId = '';
let pendingPasteItems = null;
let pendingPasteMode = 'copy';
let lastTouchHandledAt = 0;

function loadJSON(key, fallback) {
  try {
    const raw = localStorage.getItem(key);
    const val = JSON.parse(raw || 'null');
    return val !== null && val !== undefined ? val : fallback;
  } catch {
    return fallback;
  }
}

function saveJSON(key, val) {
  try {
    localStorage.setItem(key, JSON.stringify(val));
  } catch {}
}

function itemKey(it) {
  return `${it.mount_id}::${it.path}`;
}

function normalizeShelfItems(rawList) {
  if (!Array.isArray(rawList)) return [];
  const out = [];
  const seen = new Set();
  for (const raw of rawList) {
    if (!raw || !raw.mount_id || !raw.path) continue;
    const it = {
      mount_id: String(raw.mount_id),
      mount_name: String(raw.mount_name || raw.mount_id),
      kind: String(raw.kind || 'node'),
      path: String(raw.path),
      name: String(raw.name || String(raw.path).split('/').filter(Boolean).pop() || raw.path),
      is_dir: !!raw.is_dir,
      size: Math.max(0, Number(raw.size) || 0),
    };
    const k = itemKey(it);
    if (seen.has(k)) continue;
    seen.add(k);
    out.push(it);
  }
  return out;
}

function normalizeShelfBookmarks(rawList) {
  if (!Array.isArray(rawList)) return [];
  const out = [];
  const seen = new Set();
  for (const b of rawList) {
    if (!b || !b.mount_id) continue;
    const p = String(b.path || '/');
    const k = `${b.mount_id}::${p}`;
    if (seen.has(k)) continue;
    seen.add(k);
    out.push({
      mount_id: String(b.mount_id),
      mount_name: String(b.mount_name || b.mount_id),
      path: p,
      created_at: Number(b.created_at) || 0,
    });
  }
  return out;
}

function broadcastShelfSync(msg) {
  if (!shelfSyncChannel) return;
  try {
    shelfSyncChannel.postMessage(msg);
  } catch {}
}

function pruneSelectionForItems() {
  const valid = new Set(items.map(itemKey));
  for (const k of [...selectedKeys]) {
    if (!valid.has(k)) selectedKeys.delete(k);
  }
  if (lastClickedIdx >= items.length) lastClickedIdx = items.length - 1;
}

function applyExternalShelfState(nextItems, nextBookmarks, nextUpdatedAt, persistLocal = false) {
  const prevSig = JSON.stringify({ items, bookmarks });
  if (Array.isArray(nextItems)) {
    items = normalizeShelfItems(nextItems);
    pruneSelectionForItems();
  }
  if (Array.isArray(nextBookmarks)) {
    bookmarks = normalizeShelfBookmarks(nextBookmarks);
  }
  const ts = Number(nextUpdatedAt) || 0;
  if (ts > shelfUpdatedAt) {
    shelfUpdatedAt = ts;
  }
  if (persistLocal) {
    saveJSON(STORAGE_KEY, items);
    saveJSON(BOOKMARKS_KEY, bookmarks);
    saveJSON(SHELF_META_KEY, { updated_at: shelfUpdatedAt });
  }
  const nextSig = JSON.stringify({ items, bookmarks });
  if (nextSig !== prevSig) {
    renderShelf();
  }
}

function schedulePushShelfToServer() {
  if (shelfPushTimer) clearTimeout(shelfPushTimer);
  shelfPushTimer = setTimeout(() => {
    shelfPushTimer = null;
    pushShelfToServer();
  }, 140);
}

async function pushShelfToServer() {
  try {
    const res = await api('/api/drive/shelf', {
      method: 'PUT',
      json: {
        items,
        bookmarks,
        updated_at: shelfUpdatedAt,
      },
      skipNavAbort: true,
    });
    if (!res || !res.ok) return;
    if (res.stale) {
      applyExternalShelfState(res.items, res.bookmarks, res.updated_at, true);
      broadcastShelfSync({
        type: 'shelf-updated',
        items,
        bookmarks,
        updated_at: shelfUpdatedAt,
      });
      return;
    }
    const srvTs = Number(res.updated_at) || 0;
    if (srvTs > shelfUpdatedAt) {
      shelfUpdatedAt = srvTs;
      saveJSON(SHELF_META_KEY, { updated_at: shelfUpdatedAt });
    }
  } catch {}
}

async function pullShelfFromServer(initial = false) {
  if (shelfPullInFlight) return;
  shelfPullInFlight = true;
  try {
    const qs = (!initial && shelfUpdatedAt > 0) ? `?since=${encodeURIComponent(String(shelfUpdatedAt))}` : '';
    const res = await api(`/api/drive/shelf${qs}`, { skipNavAbort: true, timeoutMs: 8000 });
    if (!res || !res.ok || res.unchanged) return;
    const srvTs = Number(res.updated_at) || 0;
    if (srvTs > shelfUpdatedAt) {
      applyExternalShelfState(res.items, res.bookmarks, srvTs, true);
      broadcastShelfSync({
        type: 'shelf-updated',
        items,
        bookmarks,
        updated_at: shelfUpdatedAt,
      });
    } else if (initial && srvTs === 0 && (items.length > 0 || bookmarks.length > 0)) {
      if (shelfUpdatedAt <= 0) {
        shelfUpdatedAt = Date.now();
        saveJSON(SHELF_META_KEY, { updated_at: shelfUpdatedAt });
      }
      schedulePushShelfToServer();
    }
  } catch {} finally {
    shelfPullInFlight = false;
  }
}

function reloadLocalShelfFromStorage() {
  const prevUnit = transferUnit;
  const prevRecentSig = JSON.stringify(recentDirs);
  const localMetaTs = Number(loadJSON(SHELF_META_KEY, {})?.updated_at || 0) || 0;
  const nextItems = normalizeShelfItems(loadJSON(STORAGE_KEY, []));
  const nextBookmarks = normalizeShelfBookmarks(loadJSON(BOOKMARKS_KEY, []));
  recentDirs = loadJSON(RECENT_KEY, []).filter((x) => x && x.mount_id && x.path);
  transferUnit = loadTransferUnit();
  const prevShelfSig = JSON.stringify({ items, bookmarks });
  applyExternalShelfState(nextItems, nextBookmarks, localMetaTs, false);
  if (JSON.stringify({ items, bookmarks }) === prevShelfSig && (transferUnit !== prevUnit || JSON.stringify(recentDirs) !== prevRecentSig)) {
    renderShelf();
  }
}

function scheduleShelfRemotePoll() {
  const hidden = typeof document !== 'undefined' && document.hidden;
  const wantMs = (!visible || hidden)
    ? 0
    : (expanded && (activeTab === 'basket' || activeTab === 'tools' || activeTab === 'transfers') ? 3500 : 7000);
  if (wantMs === shelfRemotePollMs && shelfRemotePollTimer) return;
  if (shelfRemotePollTimer) {
    clearInterval(shelfRemotePollTimer);
    shelfRemotePollTimer = null;
  }
  shelfRemotePollMs = wantMs;
  if (wantMs > 0) {
    shelfRemotePollTimer = setInterval(() => {
      if (typeof document !== 'undefined' && document.hidden) {
        scheduleShelfRemotePoll();
        return;
      }
      pullShelfFromServer(false);
      // When no fast transfer poll is running, also lightly sync cross-device transfers
      if (transferPollIntervalMs === 0) {
        fetchTransferJobs(true);
      }
    }, wantMs);
  }
}

function saveItems() {
  shelfUpdatedAt = Math.max(Date.now(), shelfUpdatedAt + 1);
  saveJSON(STORAGE_KEY, items);
  saveJSON(BOOKMARKS_KEY, bookmarks);
  saveJSON(SHELF_META_KEY, { updated_at: shelfUpdatedAt });
  broadcastShelfSync({
    type: 'shelf-updated',
    items,
    bookmarks,
    updated_at: shelfUpdatedAt,
  });
  schedulePushShelfToServer();
}

function saveBookmarks() {
  shelfUpdatedAt = Math.max(Date.now(), shelfUpdatedAt + 1);
  saveJSON(BOOKMARKS_KEY, bookmarks);
  saveJSON(SHELF_META_KEY, { updated_at: shelfUpdatedAt });
  broadcastShelfSync({
    type: 'shelf-updated',
    items,
    bookmarks,
    updated_at: shelfUpdatedAt,
  });
  schedulePushShelfToServer();
}

function loadPosition() {
  const p = loadJSON(POS_STORAGE_KEY, null);
  if (p && typeof p.right === 'number' && typeof p.bottom === 'number') return p;
  return { right: 20, bottom: 20 };
}

function savePosition(right, bottom) {
  saveJSON(POS_STORAGE_KEY, { right, bottom });
}

function loadDockSize() {
  const s = loadJSON(SIZE_STORAGE_KEY, null);
  const w = s && typeof s.width === 'number' ? s.width : DEFAULT_DOCK_WIDTH;
  const h = s && typeof s.height === 'number' ? s.height : DEFAULT_DOCK_HEIGHT;
  return clampDockSize(w, h);
}

function clampDockSize(width, height) {
  const maxW = Math.max(MIN_DOCK_WIDTH, window.innerWidth - 16);
  const maxH = Math.max(MIN_DOCK_HEIGHT, window.innerHeight - 24);
  return {
    width: Math.round(Math.max(MIN_DOCK_WIDTH, Math.min(width, maxW))),
    height: Math.round(Math.max(MIN_DOCK_HEIGHT, Math.min(height, maxH))),
  };
}

let dockSize = loadDockSize();

function saveDockSize(width, height) {
  dockSize = clampDockSize(width, height);
  saveJSON(SIZE_STORAGE_KEY, dockSize);
}

function fmtSpeed(bps) {
  const v = Number(bps) || 0;
  if (transferUnit === 'Mbps') {
    const mbps = (v * 8) / 1000000;
    return `${mbps >= 100 ? mbps.toFixed(1) : mbps.toFixed(2)} Mbps`;
  }
  if (v < 1024) return `${Math.round(v)} B/s`;
  if (v < 1024 * 1024) return `${(v / 1024).toFixed(1)} KB/s`;
  const mb = v / 1048576;
  return `${mb >= 100 ? mb.toFixed(1) : mb.toFixed(2)} MB/s`;
}

function fmtDuration(sec) {
  const s = Math.max(0, Math.round(Number(sec) || 0));
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  const rem = s % 60;
  if (m < 60) return `${m}m ${rem}s`;
  const h = Math.floor(m / 60);
  return `${h}h ${m % 60}m`;
}

function jobProgressPct(job) {
  if (!job) return 0;
  if (job.status === 'done') return 100;
  if (job.bytes_total > 0) {
    return Math.min(99.9, Math.max(0, (job.bytes_done / job.bytes_total) * 100));
  }
  if (job.total_files > 0) {
    return Math.min(99, Math.max(0, (job.done_files / job.total_files) * 100));
  }
  return job.status === 'running' ? 4 : 0;
}

function jobStatusMeta(status) {
  switch (status) {
    case 'running': return { label: '传输中', cls: 'running', icon: '⚡' };
    case 'paused': return { label: '已暂停', cls: 'paused', icon: '⏸' };
    case 'done': return { label: '已完成', cls: 'done', icon: '✅' };
    case 'canceled': return { label: '已取消', cls: 'canceled', icon: '⊘' };
    case 'error': return { label: '失败', cls: 'error', icon: '⚠️' };
    default: return { label: status || '排队中', cls: 'queued', icon: '⏳' };
  }
}

export function registerDriveDockHooks(hooks = {}) {
  driveActionsHook = { ...driveActionsHook, ...hooks };
}

export function updateDriveDockMounts(mounts) {
  if (Array.isArray(mounts)) {
    mountsCache = mounts;
    if (expanded && (activeTab === 'progress' || activeTab === 'tools')) {
      renderShelf();
    }
  }
}

export function openTransferCenterModal(selectJobId = '') {
  if (selectJobId) selectedModalJobId = selectJobId;
  transferModalOpen = true;
  ensureTransferModal();
  transferModalEl.classList.remove('hidden');
  fetchTransferJobs(true);
  renderTransferModal();
}

export function closeTransferCenterModal() {
  transferModalOpen = false;
  if (transferModalEl) transferModalEl.classList.add('hidden');
}

export function getActiveTransferCount() {
  return transferJobs.filter((j) => j.status === 'running' || j.status === 'paused').length;
}

function broadcastCrossTransfersToEmbed() {
  const fr = document.querySelector('iframe[data-embed-frame="drive"]');
  if (!fr || !fr.contentWindow) return;
  try {
    fr.contentWindow.postMessage({
      type: 'omnipulse-cross-transfers-sync',
      jobs: transferJobs,
      unit: transferUnit,
    }, window.location.origin);
  } catch {}
}

function notifyTransferCountChanged() {
  broadcastCrossTransfersToEmbed();
  try {
    window.dispatchEvent(new CustomEvent('omnipulse-transfers-updated', {
      detail: {
        jobs: transferJobs,
        activeCount: transferJobs.filter((j) => j.status === 'running').length,
        totalPending: getActiveTransferCount(),
      },
    }));
  } catch {}
}

// ==================== Independent Backend Transfer Polling & Controls ====================

async function fetchTransferJobs(silent = true) {
  try {
    const res = await api('/api/drive/transfer');
    const jobs = Array.isArray(res?.jobs) ? res.jobs : [];
    const nowRunning = new Set();
    let justCompleted = false;
    const completedDestMountIds = new Set();

    for (const j of jobs) {
      if (j.status === 'running') nowRunning.add(j.id);
      if (prevRunningJobIds.has(j.id) && j.status === 'done') {
        justCompleted = true;
        if (j.dest_mount_id) completedDestMountIds.add(j.dest_mount_id);
      }
    }
    prevRunningJobIds = nowRunning;
    transferJobs = jobs;
    notifyTransferCountChanged();

    if (justCompleted) {
      const fr = document.querySelector('iframe[data-embed-frame="drive"]');
      if (fr && fr.contentWindow) {
        try {
          fr.contentWindow.postMessage({ type: 'omnipulse-drive-reload' }, window.location.origin);
        } catch {}
      }
      broadcastShelfSync({
        type: 'transfer-completed',
        destMountIds: [...completedDestMountIds],
      });
    }

    scheduleTransferPoll();
    if (visible) {
      if (!expanded || activeTab === 'transfers' || activeTab === 'progress') renderShelf();
      else updateShelfTabBadges();
    }
    if (transferModalOpen) renderTransferModal();
  } catch (err) {
    if (!silent) toast(`刷新移动列表失败：${err.message}`, 'err');
  }
}

async function fetchArchiveJobs(silent = true) {
  try {
    const res = await api('/api/drive/archive-jobs');
    const jobs = Array.isArray(res?.jobs) ? res.jobs : [];
    const nowRunning = new Set();
    let reloadMountId = '';

    for (const j of jobs) {
      if (j.status === 'running') {
        nowRunning.add(j.id);
      } else if (prevRunningArchiveIds.has(j.id)) {
        const label = j.kind === 'extract' ? '解压' : '压缩';
        if (j.status === 'done') {
          if (activeDriveContext.mountId !== j.mount_id) {
            toast(`${j.mount_name || '云盘'} ${label}完成：${j.message || j.name}`, 'ok');
          }
          reloadMountId = j.mount_id || '';
        } else if (j.status === 'error') {
          if (activeDriveContext.mountId !== j.mount_id) {
            toast(`${j.mount_name || '云盘'} ${label}失败：${j.error || j.name}`, 'err');
          }
        }
      }
    }
    prevRunningArchiveIds = nowRunning;
    archiveJobs = jobs;

    if (reloadMountId && activeDriveContext.mountId === reloadMountId) {
      const fr = document.querySelector('iframe[data-embed-frame="drive"]');
      if (fr && fr.contentWindow) {
        try {
          fr.contentWindow.postMessage({ type: 'omnipulse-drive-reload' }, window.location.origin);
        } catch {}
      }
    }
    if (reloadMountId) {
      broadcastShelfSync({ type: 'archive-completed', mountId: reloadMountId });
    }

    scheduleArchivePoll();
    if (visible) {
      if (!expanded || activeTab === 'progress') renderShelf();
      else updateShelfTabBadges();
    }
  } catch (err) {
    if (!silent) toast(`刷新压缩/解压进度失败：${err.message}`, 'err');
  }
}

function scheduleArchivePoll() {
  const hasRunning = archiveJobs.some((j) => j.status === 'running');
  const wantMs = hasRunning ? 850 : ((expanded && activeTab === 'progress') ? 4000 : 0);
  if (wantMs === archivePollIntervalMs && archivePollTimer) return;
  if (archivePollTimer) {
    clearInterval(archivePollTimer);
    archivePollTimer = null;
  }
  archivePollIntervalMs = wantMs;
  if (wantMs > 0) {
    archivePollTimer = setInterval(() => fetchArchiveJobs(true), wantMs);
  }
}

async function runArchiveJobAction(id, action) {
  try {
    const res = await api('/api/drive/archive-jobs/action', {
      method: 'POST',
      json: { id, action },
    });
    if (Array.isArray(res?.jobs)) {
      archiveJobs = res.jobs;
    } else {
      await fetchArchiveJobs(true);
      return;
    }
    prevRunningArchiveIds = new Set(archiveJobs.filter((j) => j.status === 'running').map((j) => j.id));
    if (action === 'cancel') toast('已取消归档任务', 'info');
    else if (action === 'clear_finished') toast('已清除已结束的压缩/解压记录', 'ok');
    scheduleArchivePoll();
    broadcastShelfSync({ type: 'archive-updated' });
    renderShelf();
  } catch (err) {
    toast(err.message || '操作失败', 'err');
  }
}

function scheduleTransferPoll() {
  const hasRunning = transferJobs.some((j) => j.status === 'running');
  const hasPaused = transferJobs.some((j) => j.status === 'paused');
  const watchingCross = transferModalOpen || embedCrossTabOpen || (expanded && activeTab === 'transfers');
  const wantMs = hasRunning ? 500 : ((hasPaused && watchingCross) ? 2000 : (embedCrossTabOpen ? 3000 : 0));

  if (wantMs === transferPollIntervalMs && transferPollTimer) return;
  if (transferPollTimer) {
    clearInterval(transferPollTimer);
    transferPollTimer = null;
  }
  transferPollIntervalMs = wantMs;
  if (wantMs > 0) {
    transferPollTimer = setInterval(() => fetchTransferJobs(true), wantMs);
  }
}

async function runTransferAction(id, action) {
  try {
    const res = await api('/api/drive/transfer/action', {
      method: 'POST',
      json: { id, action },
    });
    if (Array.isArray(res?.jobs)) {
      transferJobs = res.jobs;
    } else if (res?.job) {
      const idx = transferJobs.findIndex((j) => j.id === res.job.id);
      if (idx >= 0) transferJobs[idx] = res.job;
      else transferJobs.unshift(res.job);
      if (action === 'retry') selectedModalJobId = res.job.id;
    }
    if (action === 'pause') toast('传输已暂停（未完成文件已隐藏暂存，继续后可打开）', 'info');
    else if (action === 'resume') toast('传输任务已继续', 'ok');
    else if (action === 'cancel') toast('传输已取消（未完成文件已清除，已保留记录）', 'info');
    else if (action === 'delete') toast('传输记录与未完成文件已彻底删除', 'info');
    else if (action === 'retry') toast('已重新启动传输任务', 'ok');
    else if (action === 'clear_finished') toast('已清除已结束的传输记录', 'ok');
    prevRunningJobIds = new Set(transferJobs.filter((j) => j.status === 'running').map((j) => j.id));
    notifyTransferCountChanged();
    scheduleTransferPoll();
    broadcastShelfSync({ type: 'transfer-updated' });
    renderShelf();
    if (transferModalOpen) renderTransferModal();
  } catch (err) {
    toast(`操作失败：${err.message}`, 'err');
  }
}

async function startCrossDriveTransfer(dragItems, target, mode = 'copy') {
  if (!dragItems || !dragItems.length || !target || !target.mountId) return;
  try {
    const res = await api('/api/drive/transfer', {
      method: 'POST',
      json: {
        items: dragItems.map((it) => ({
          mount_id: it.mount_id,
          path: it.path,
          name: it.name,
          is_dir: !!it.is_dir,
          size: Number(it.size) || 0,
        })),
        dest_mount_id: target.mountId,
        dest_dir: target.destDir || '/',
        mode: mode === 'move' ? 'move' : 'copy',
      },
    });
    const job = res && res.job;
    if (!job || !job.id) {
      toast('跨盘传输任务启动失败', 'err');
      return;
    }
    transferJobs.unshift(job);
    prevRunningJobIds.add(job.id);
    selectedModalJobId = job.id;
    notifyTransferCountChanged();
    scheduleTransferPoll();
    broadcastShelfSync({ type: 'transfer-updated' });
    const verb = mode === 'move' ? '移动' : '复制';
    toast(`开始${verb} ${dragItems.length} 项到「${target.mountName}:${target.destDir || '/'}」（与中转篮独立运行）`, 'ok');
    renderShelf();
    if (transferModalOpen) renderTransferModal();
  } catch (err) {
    toast(`跨盘传输失败：${err.message}`, 'err');
  }
}

// ==================== Viewport, Ghost & Capture Helpers ====================

function clampShelfIntoViewport() {
  if (!shelfEl) return;
  const panel = shelfEl.querySelector('.dock-panel');
  if (panel && expanded) {
    const clamped = clampDockSize(dockSize.width, dockSize.height);
    panel.style.width = `${clamped.width}px`;
    panel.style.height = `${clamped.height}px`;
  }
  const rect = shelfEl.getBoundingClientRect();
  const maxRight = Math.max(8, window.innerWidth - rect.width - 8);
  const maxBottom = Math.max(8, window.innerHeight - rect.height - 8);
  const curRight = parseFloat(shelfEl.style.right) || 20;
  const curBottom = parseFloat(shelfEl.style.bottom) || 20;
  shelfEl.style.right = `${Math.max(8, Math.min(curRight, maxRight))}px`;
  shelfEl.style.bottom = `${Math.max(8, Math.min(curBottom, maxBottom))}px`;
}

function ensureGhostEl() {
  if (ghostEl && ghostEl.isConnected) return ghostEl;
  ghostEl = document.createElement('div');
  ghostEl.className = 'drive-shelf-ghost hidden';
  document.body.appendChild(ghostEl);
  return ghostEl;
}

function ensureCaptureEl() {
  if (captureEl && captureEl.isConnected) return captureEl;
  captureEl = document.createElement('div');
  captureEl.className = 'drive-shelf-capture hidden';
  document.body.appendChild(captureEl);
  return captureEl;
}

function showGhost(text, x, y, isTouch = false) {
  const g = ensureGhostEl();
  g.textContent = text;
  if (isTouch) {
    g.style.left = `${Math.max(8, Math.min(window.innerWidth - 220, x - 72))}px`;
    g.style.top = `${Math.max(8, y - 54)}px`;
  } else {
    g.style.left = `${x + 14}px`;
    g.style.top = `${y + 14}px`;
  }
  g.classList.remove('hidden');
}

function hideGhost() {
  if (ghostEl) ghostEl.classList.add('hidden');
}

// ==================== Basket Item Operations (100% Decoupled!) ====================

function addItemsToShelf(incoming) {
  if (!Array.isArray(incoming) || incoming.length === 0) return 0;
  const existing = new Set(items.map(itemKey));
  let added = 0;
  for (const raw of incoming) {
    if (!raw || !raw.mount_id || !raw.path) continue;
    const it = {
      mount_id: String(raw.mount_id),
      mount_name: String(raw.mount_name || raw.mount_id),
      kind: String(raw.kind || 'node'),
      path: String(raw.path),
      name: String(raw.name || raw.path.split('/').filter(Boolean).pop() || raw.path),
      is_dir: !!raw.is_dir,
      size: Number(raw.size || 0),
    };
    const k = itemKey(it);
    if (!existing.has(k)) {
      items.unshift(it);
      existing.add(k);
      added++;
    }
  }
  if (added > 0) {
    saveItems();
    renderShelf();
  }
  if (shelfEl) {
    shelfEl.classList.remove('shelf-pulse');
    void shelfEl.offsetWidth;
    shelfEl.classList.add('shelf-pulse');
  }
  return added;
}

function removeItemByKey(key) {
  items = items.filter((it) => itemKey(it) !== key);
  selectedKeys.delete(key);
  saveItems();
  renderShelf();
}

function clearAllItems() {
  // Strictly clears staged basket references ONLY — never interrupts any running transfer!
  items = [];
  selectedKeys.clear();
  lastClickedIdx = -1;
  saveItems();
  renderShelf();
  const running = transferJobs.filter((j) => j.status === 'running' || j.status === 'paused').length;
  toast(running > 0 ? `中转篮已清空（${running} 个进行中的传输不受影响）` : '中转篮已清空', 'info');
}

function addBookmark(mountId, mountName, dirPath) {
  if (!mountId) return toast('请先打开一台机器或云盘目录', 'info');
  const p = dirPath || '/';
  const key = `${mountId}::${p}`;
  if (bookmarks.some((b) => `${b.mount_id}::${b.path}` === key)) {
    toast('当前目录已在收藏夹中', 'info');
    return;
  }
  bookmarks.unshift({ mount_id: mountId, mount_name: mountName || mountId, path: p, created_at: Date.now() });
  if (bookmarks.length > 24) bookmarks = bookmarks.slice(0, 24);
  saveBookmarks();
  toast(`已收藏「${mountName}:${p}」`, 'ok');
  renderShelf();
}

function removeBookmark(idx) {
  bookmarks.splice(idx, 1);
  saveBookmarks();
  renderShelf();
}

function recordRecentDir(mountId, mountName, dirPath) {
  if (!mountId || !dirPath) return;
  const key = `${mountId}::${dirPath}`;
  recentDirs = recentDirs.filter((r) => `${r.mount_id}::${r.path}` !== key);
  recentDirs.unshift({ mount_id: mountId, mount_name: mountName || mountId, path: dirPath, visited_at: Date.now() });
  if (recentDirs.length > 8) recentDirs = recentDirs.slice(0, 8);
  saveJSON(RECENT_KEY, recentDirs);
}

function jumpToDriveLocation(mountKey, dirPath = '/') {
  if (typeof driveActionsHook.openMountAtPath === 'function') {
    driveActionsHook.openMountAtPath(mountKey, dirPath);
    return;
  }
  const m = mountsCache.find((x) => x.id === mountKey || x.mount_name === mountKey || x.node_id === mountKey);
  const base = `drive/${encodeURIComponent(m ? m.mount_name : mountKey)}`;
  const target = (dirPath && dirPath !== '/') ? `${base}?path=${encodeURIComponent(dirPath)}` : base;
  navigateTo(target);
}

function sendDriveIframeAction(action, extra = {}) {
  const fr = document.querySelector('iframe[data-embed-frame="drive"]');
  if (!fr || !fr.contentWindow) {
    toast('请先打开一台机器或外部云盘再执行此操作', 'info');
    return false;
  }
  try {
    fr.contentWindow.postMessage({ type: 'omnipulse-drive-action', action, ...extra }, window.location.origin);
    return true;
  } catch {
    return false;
  }
}

// ==================== Floating Dock Rendering ====================

function getActiveProgressItems() {
  const rows = [];
  const runningArchiveIds = new Set();

  // 1. Cloud archive (compress/extract) jobs across all cloud drives
  for (const j of archiveJobs) {
    runningArchiveIds.add(j.id);
    const isExt = j.kind === 'extract';
    const pct = j.status === 'done' ? 100 : Math.max(0, Math.min(100, Number(j.percent) || 0));
    const subParts = [];
    if (j.mount_name) subParts.push(j.mount_name);
    if (j.status === 'running') {
      if (j.phase_text) subParts.push(j.phase_text);
      if (j.total_files > 0 && j.phase === 'packing') subParts.push(`${j.done_files || 0}/${j.total_files}`);
      if (j.phase === 'uploading' && j.archive_bytes > 0) subParts.push(`${fmtBytes(j.uploaded_bytes || 0)}/${fmtBytes(j.archive_bytes)}`);
      else if (j.done_bytes > 0 && j.total_bytes > 0) subParts.push(`${fmtBytes(j.done_bytes)}/${fmtBytes(j.total_bytes)}`);
    } else if (j.status === 'done') {
      subParts.push(j.message || (isExt ? '解压完成' : '压缩完成'));
    } else if (j.status === 'error') {
      subParts.push(j.error || '失败');
    } else if (j.status === 'canceled') {
      subParts.push('已取消');
    }
    rows.push({
      id: j.id,
      source: 'cloud-archive',
      kind: isExt ? 'extract' : 'compress',
      icon: isExt ? '🗂️' : '📦',
      tag: isExt ? '解压' : '压缩',
      name: j.name || (isExt ? '解压任务' : '压缩任务'),
      status: j.status,
      percent: pct,
      sub: subParts.join(' · '),
      mountId: j.mount_id || '',
      destDir: j.dest || '/',
      indeterminate: false,
    });
  }

  // 2. Current opened drive local tasks (upload / remote download / browser download / local node compress & extract)
  const localList = Array.isArray(activeDriveContext.localTasks) ? activeDriveContext.localTasks : [];
  for (const t of localList) {
    if (runningArchiveIds.has(t.id)) continue;
    let icon = '📥';
    let tag = '下载';
    let tabHint = 'download';
    if (t.kind === 'upload') { icon = '📤'; tag = '上传'; tabHint = 'upload'; }
    else if (t.kind === 'remote') { icon = '🌐'; tag = '离线'; tabHint = 'upload'; }
    else if (t.kind === 'compress') { icon = '📦'; tag = '压缩'; tabHint = ''; }
    else if (t.kind === 'extract') { icon = '🗂️'; tag = '解压'; tabHint = ''; }
    const st = t.status === 'downloading' ? 'running' : (t.status || 'queued');
    const pct = st === 'done' ? 100 : Math.max(0, Math.min(100, Number(t.percent) || 0));
    const subParts = [];
    if (activeDriveContext.mountName) subParts.push(activeDriveContext.mountName);
    if (t.phaseText) subParts.push(t.phaseText);
    if (t.size > 0) subParts.push(`${fmtBytes(t.loaded || 0)}/${fmtBytes(t.size)}`);
    else if (t.loaded > 0) subParts.push(fmtBytes(t.loaded));
    if (st === 'running' && t.bps > 0) subParts.push(fmtSpeed(t.bps));
    if (st === 'paused') subParts.push('已暂停');
    if (st === 'error' && t.error) subParts.push(t.error);
    rows.push({
      id: t.id,
      source: 'local',
      kind: t.kind,
      icon,
      tag,
      name: t.name || '未命名任务',
      status: st,
      percent: pct,
      sub: subParts.join(' · '),
      tabHint,
      indeterminate: !!t.indeterminate,
    });
  }

  // 3. Cross-drive move/copy summary entries
  for (const j of transferJobs.slice(0, 8)) {
    const pct = jobProgressPct(j);
    const verb = j.mode === 'move' ? '移动' : '复制';
    const subParts = [`→ ${j.dest_name || ''}:${j.dest_dir || '/'}`];
    if (j.status === 'running' && j.current_bps > 0) subParts.push(fmtSpeed(j.current_bps));
    else if (j.status === 'paused') subParts.push('已暂停');
    else if (j.status === 'done') subParts.push('已完成');
    else if (j.status === 'error') subParts.push(j.errors?.[0] || '异常');
    rows.push({
      id: j.id,
      source: 'cross',
      kind: 'cross',
      icon: '⇄',
      tag: verb,
      name: j.source_summary || `跨盘${verb}`,
      status: j.status,
      percent: pct,
      sub: subParts.join(' · '),
      indeterminate: false,
    });
  }

  const weight = (s) => (s === 'running' ? 0 : (s === 'queued' || s === 'paused' ? 1 : 2));
  rows.sort((a, b) => weight(a.status) - weight(b.status));
  return rows;
}

function getActiveProgressCount() {
  const archiveActive = archiveJobs.filter((j) => j.status === 'running').length;
  const localActive = Number(activeDriveContext.activeLocalCount || 0);
  const crossActive = transferJobs.filter((j) => j.status === 'running' || j.status === 'paused').length;
  return archiveActive + localActive + crossActive;
}

function updateShelfTabBadges() {
  if (!shelfEl) return;
  const runningCnt = transferJobs.filter((j) => j.status === 'running' || j.status === 'paused').length;
  const tBadge = shelfEl.querySelector('#dockTabTransferBadge');
  if (tBadge) {
    tBadge.textContent = String(runningCnt);
    tBadge.classList.toggle('has-xfr', runningCnt > 0);
  }
  const progCnt = getActiveProgressCount();
  const pBadge = shelfEl.querySelector('#dockTabProgressBadge');
  if (pBadge) {
    pBadge.textContent = String(progCnt);
    pBadge.classList.toggle('has-xfr', progCnt > 0);
  }
}

function syncShelfSelectionDOM() {
  if (!shelfEl) return;
  shelfEl.querySelectorAll('.shelf-item').forEach((el) => {
    const on = selectedKeys.has(el.dataset.key);
    el.classList.toggle('selected', on);
    const cb = el.querySelector('.shelf-item-check');
    if (cb) cb.textContent = on ? '✓' : '';
  });
  const selBadge = shelfEl.querySelector('#shelfSelCount');
  if (selBadge) {
    selBadge.textContent = selectedKeys.size > 0 ? `已选 ${selectedKeys.size}` : '';
    selBadge.classList.toggle('hidden', selectedKeys.size === 0);
  }
  const pasteHereBtn = shelfEl.querySelector('#shelfPasteHere');
  if (pasteHereBtn) {
    const verb = transferMode === 'move' ? '移动' : '复制';
    pasteHereBtn.textContent = selectedKeys.size > 0
      ? `📥 ${verb}已选 (${selectedKeys.size})`
      : `📥 ${verb}到此目录`;
  }
  const selAllBtn = shelfEl.querySelector('#shelfSelectAll');
  if (selAllBtn) {
    selAllBtn.textContent = (items.length > 0 && selectedKeys.size === items.length) ? '全不选' : '全选';
  }
}

function renderDockBasketTabHTML() {
  const totalStagedSize = items.reduce((s, x) => s + (x.is_dir ? 0 : (Number(x.size) || 0)), 0);
  const verb = transferMode === 'move' ? '移动' : '复制';
  return `
    <div class="dock-subbar">
      <div class="dock-mode-pills">
        <button type="button" class="dock-mini-pill ${transferMode === 'copy' ? 'active' : ''}" data-xfr-mode="copy" title="拖出或粘贴时保留源文件">📋 复制</button>
        <button type="button" class="dock-mini-pill ${transferMode === 'move' ? 'active' : ''}" data-xfr-mode="move" title="传输完成后自动移走源文件">✂️ 移动</button>
      </div>
      <div class="dock-subbar-right">
        <span class="shelf-sel-chip ${selectedKeys.size > 0 ? '' : 'hidden'}" id="shelfSelCount">${selectedKeys.size > 0 ? `已选 ${selectedKeys.size}` : ''}</span>
        ${items.length > 0 ? `<button type="button" class="shelf-icon-btn" id="shelfSelectAll">${selectedKeys.size === items.length ? '全不选' : '全选'}</button>` : ''}
        ${items.length > 0 ? `<button type="button" class="shelf-icon-btn danger" id="shelfClearAll" title="仅清空暂存清单，绝不中断正在进行的传输">清空</button>` : ''}
      </div>
    </div>
    <div class="shelf-tip">
      拖拽文件进/出篮子跨盘传输；清空中转篮<strong>不会</strong>中断后台传输队列${totalStagedSize > 0 ? ` · 共 ${fmtBytes(totalStagedSize)}` : ''}。
    </div>
    <div class="shelf-body" id="shelfBody">
      ${items.length === 0 ? `
        <div class="shelf-empty">
          <div style="font-size:28px;opacity:0.45">🧺</div>
          <div style="font-weight:600;color:var(--ui-text-2)">中转篮为空</div>
          <div>把任意机器或云盘的文件/文件夹拖进来暂存，切盘后拖出即跨盘传输</div>
        </div>
      ` : items.map((it, idx) => {
        const k = itemKey(it);
        const sel = selectedKeys.has(k) ? ' selected' : '';
        const icon = it.is_dir ? '📁' : '📄';
        const metaText = `${it.path}${!it.is_dir && it.size > 0 ? ' · ' + fmtBytes(it.size) : ''}`;
        return `
          <div class="shelf-item${sel}" data-key="${esc(k)}" data-idx="${idx}" title="${esc(it.mount_name + ':' + it.path)}">
            <span class="shelf-item-check" data-check-key="${esc(k)}">${sel ? '✓' : ''}</span>
            <span class="shelf-item-icon">${icon}</span>
            <div class="shelf-item-info">
              <div class="shelf-item-name">${esc(it.name)}</div>
              <div class="shelf-item-meta">
                <span class="shelf-source-chip" data-jump-mount="${esc(it.mount_id)}" title="点击跳转到来源盘">${esc(it.mount_name)}</span>
                <span class="shelf-item-path">${esc(metaText)}</span>
              </div>
            </div>
            <button type="button" class="shelf-item-del" data-del-key="${esc(k)}" title="从中转篮移除">×</button>
          </div>
        `;
      }).join('')}
    </div>
    <div class="shelf-foot-actions">
      <button type="button" class="shelf-foot-btn" id="shelfCollectSelected" title="收入当前网盘已选中的项目">＋ 收入选中</button>
      <button type="button" class="shelf-foot-btn primary" id="shelfPasteHere" ${items.length === 0 ? 'disabled' : ''}>${selectedKeys.size > 0 ? `📥 ${verb}已选 (${selectedKeys.size})` : `📥 ${verb}到此目录`}</button>
    </div>
  `;
}

function renderDockTransfersTabHTML() {
  const list = transferJobs.filter((j) => {
    if (dockTransferFilter === 'active') return j.status === 'running' || j.status === 'paused';
    if (dockTransferFilter === 'done') return j.status === 'done' || j.status === 'canceled' || j.status === 'error';
    return true;
  });
  const totalSpeed = transferJobs
    .filter((j) => j.status === 'running')
    .reduce((s, j) => s + (Number(j.current_bps) || 0), 0);

  return `
    <div class="dock-subbar">
      <div class="dock-mode-pills">
        <button type="button" class="dock-mini-pill ${dockTransferFilter === 'all' ? 'active' : ''}" data-dt-filter="all">全部 (${transferJobs.length})</button>
        <button type="button" class="dock-mini-pill ${dockTransferFilter === 'active' ? 'active' : ''}" data-dt-filter="active">进行中</button>
        <button type="button" class="dock-mini-pill ${dockTransferFilter === 'done' ? 'active' : ''}" data-dt-filter="done">已结束</button>
      </div>
      <div class="dock-subbar-right">
        <button type="button" class="shelf-icon-btn" id="dockToggleUnit" title="切换速度单位">${transferUnit === 'MB' ? 'MB/s' : 'Mbps'}</button>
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
        const exp = expandedJobIds.has(job.id);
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
    ${activeDriveContext.activeLocalCount > 0 ? `
      <div class="dock-local-xfr-banner" id="dockOpenLocalTransfers">
        <span>📤 当前盘有 <strong>${activeDriveContext.activeLocalCount}</strong> 个上传/下载任务${activeDriveContext.localBps > 0 ? ` (${esc(fmtSpeed(activeDriveContext.localBps))})` : ''}</span>
        <span style="color:var(--ui-accent);font-weight:600">查看 →</span>
      </div>
    ` : ''}
    <div class="shelf-foot-actions">
      <button type="button" class="shelf-foot-btn" id="dockClearFinishedTransfers" ${transferJobs.some((j) => j.status === 'done' || j.status === 'canceled' || j.status === 'error') ? '' : 'disabled'}>🧹 清除已结束</button>
      <button type="button" class="shelf-foot-btn primary" id="dockOpenFullTransferCenter">⤢ 打开传输中心大屏</button>
    </div>
  `;
}

function renderDockProgressTabHTML() {
  const rows = getActiveProgressItems();
  const activeRows = rows.filter((r) => r.status === 'running' || r.status === 'queued' || r.status === 'paused');
  const hasFinishedArchive = archiveJobs.some((j) => j.status !== 'running');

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

function renderDockToolsTabHTML() {
  const curMount = mountsCache.find((m) => m.id === activeDriveContext.mountId || m.node_id === activeDriveContext.mountId);
  return `
    <div class="shelf-body dock-tools-body">
      <div class="dock-cur-ctx-card">
        <div style="font-size:11px;color:var(--ui-muted)">当前所在位置</div>
        <div style="font-size:12.5px;font-weight:700;color:var(--ui-text);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">
          ${activeDriveContext.mountName ? `💽 ${esc(activeDriveContext.mountName)}:${esc(activeDriveContext.curPath || '/')}` : '🏠 网盘根目录（请打开任意驱动器使用目录工具）'}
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

function renderShelf() {
  if (!shelfEl) return;
  shelfEl.classList.toggle('hidden', !visible);
  shelfEl.classList.toggle('expanded', expanded);
  shelfEl.classList.toggle('collapsed', !expanded);

  const valid = new Set(items.map(itemKey));
  for (const k of [...selectedKeys]) {
    if (!valid.has(k)) selectedKeys.delete(k);
  }

  const runningJobs = transferJobs.filter((j) => j.status === 'running');
  const pausedJobs = transferJobs.filter((j) => j.status === 'paused');
  const activeCount = runningJobs.length + pausedJobs.length;
  const totalBps = runningJobs.reduce((s, j) => s + (Number(j.current_bps) || 0), 0);
  const progressActiveCount = getActiveProgressCount();
  const runningArchiveJob = archiveJobs.find((j) => j.status === 'running') || null;
  const leadJob = runningJobs[0] || pausedJobs[0] || null;
  const leadPct = leadJob
    ? jobProgressPct(leadJob)
    : (runningArchiveJob ? Math.max(0, Math.min(100, Number(runningArchiveJob.percent) || 0)) : 0);
  const showCapProgress = !!(leadJob || runningArchiveJob);

  if (!expanded) {
    shelfEl.innerHTML = `
      <div class="dock-capsule" id="shelfPill" title="网盘悬浮助手（可拖拽移动位置；拖入文件直接放入中转篮）">
        <button type="button" class="dock-cap-seg" id="dockCapBasket" title="打开中转篮">
          <span>🧺</span>
          <span class="dock-cap-txt">中转篮</span>
          <span class="shelf-pill-badge ${items.length > 0 ? 'has' : ''}">${items.length}</span>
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
    bindCollapsedEvents();
    clampShelfIntoViewport();
    return;
  }

  let bodyHTML = '';
  if (activeTab === 'basket') bodyHTML = renderDockBasketTabHTML();
  else if (activeTab === 'transfers') bodyHTML = renderDockTransfersTabHTML();
  else if (activeTab === 'progress') bodyHTML = renderDockProgressTabHTML();
  else bodyHTML = renderDockToolsTabHTML();

  const sz = clampDockSize(dockSize.width, dockSize.height);
  shelfEl.innerHTML = `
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
        <button type="button" class="dock-tab ${activeTab === 'basket' ? 'active' : ''}" data-dock-tab="basket">
          <span>🧺 中转篮</span>
          <span class="dock-tab-cnt ${items.length > 0 ? 'has' : ''}">${items.length}</span>
        </button>
        <button type="button" class="dock-tab ${activeTab === 'transfers' ? 'active' : ''}" data-dock-tab="transfers">
          <span>⇅ 移动中</span>
          <span class="dock-tab-cnt ${activeCount > 0 ? 'has-xfr' : ''}" id="dockTabTransferBadge">${activeCount}</span>
        </button>
        <button type="button" class="dock-tab ${activeTab === 'progress' ? 'active' : ''}" data-dock-tab="progress">
          <span>📊 进度</span>
          <span class="dock-tab-cnt ${progressActiveCount > 0 ? 'has-xfr' : ''}" id="dockTabProgressBadge">${progressActiveCount}</span>
        </button>
        <button type="button" class="dock-tab ${activeTab === 'tools' ? 'active' : ''}" data-dock-tab="tools">
          <span>🛠️ 工具</span>
        </button>
      </div>
      ${bodyHTML}
    </div>
  `;

  bindExpandedEvents();
  clampShelfIntoViewport();
}

// ==================== Full-Screen Transfer Center Modal ====================

function ensureTransferModal() {
  if (transferModalEl && transferModalEl.isConnected) return transferModalEl;
  transferModalEl = document.createElement('div');
  transferModalEl.id = 'opTransferCenterOverlay';
  transferModalEl.className = 'xfr-modal-overlay hidden';
  transferModalEl.addEventListener('click', (e) => {
    if (e.target === transferModalEl) closeTransferCenterModal();
  });
  document.body.appendChild(transferModalEl);
  return transferModalEl;
}

function drawJobSpeedChart(canvas, job) {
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
  const unitDiv = transferUnit === 'Mbps' ? 125000 : 1048576;
  const unitLbl = transferUnit === 'Mbps' ? 'Mbps' : 'MB/s';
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

function renderTransferModal() {
  if (!transferModalOpen || !transferModalEl) return;
  const filtered = transferJobs.filter((j) => {
    if (modalTransferFilter === 'active') return j.status === 'running';
    if (modalTransferFilter === 'paused') return j.status === 'paused';
    if (modalTransferFilter === 'done') return j.status === 'done';
    if (modalTransferFilter === 'error') return j.status === 'error' || j.status === 'canceled';
    return true;
  });

  if (!filtered.some((j) => j.id === selectedModalJobId)) {
    selectedModalJobId = filtered[0]?.id || '';
  }
  const selJob = filtered.find((j) => j.id === selectedModalJobId) || null;
  const totalSpeed = transferJobs
    .filter((j) => j.status === 'running')
    .reduce((s, j) => s + (Number(j.current_bps) || 0), 0);
  const cntRunning = transferJobs.filter((j) => j.status === 'running').length;
  const cntPaused = transferJobs.filter((j) => j.status === 'paused').length;
  const cntDone = transferJobs.filter((j) => j.status === 'done').length;
  const cntErr = transferJobs.filter((j) => j.status === 'error' || j.status === 'canceled').length;

  transferModalEl.innerHTML = `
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
          <button type="button" class="btn sm" id="xmUnitBtn">${transferUnit === 'MB' ? 'MB/s' : 'Mbps'}</button>
          <button type="button" class="btn sm" id="xmPauseAll" ${cntRunning === 0 ? 'disabled' : ''}>⏸ 全部暂停</button>
          <button type="button" class="btn sm" id="xmResumeAll" ${cntPaused === 0 ? 'disabled' : ''}>▶ 全部继续</button>
          <button type="button" class="btn sm danger" id="xmClearDone" ${(cntDone + cntErr) === 0 ? 'disabled' : ''}>🧹 清除已结束</button>
          <button type="button" class="btn sm" id="xmClose">✕ 关闭</button>
        </div>
      </div>

      <div class="xfr-modal-filters">
        <button type="button" class="xfr-filter-btn ${modalTransferFilter === 'all' ? 'active' : ''}" data-xm-filter="all">全部 (${transferJobs.length})</button>
        <button type="button" class="xfr-filter-btn ${modalTransferFilter === 'active' ? 'active' : ''}" data-xm-filter="active">传输中 (${cntRunning})</button>
        <button type="button" class="xfr-filter-btn ${modalTransferFilter === 'paused' ? 'active' : ''}" data-xm-filter="paused">已暂停 (${cntPaused})</button>
        <button type="button" class="xfr-filter-btn ${modalTransferFilter === 'done' ? 'active' : ''}" data-xm-filter="done">已完成 (${cntDone})</button>
        <button type="button" class="xfr-filter-btn ${modalTransferFilter === 'error' ? 'active' : ''}" data-xm-filter="error">失败/取消 (${cntErr})</button>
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
            const active = job.id === selectedModalJobId ? ' active' : '';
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

  drawJobSpeedChart(transferModalEl.querySelector('#xmSpeedCanvas'), selJob);

  transferModalEl.querySelector('#xmClose').onclick = closeTransferCenterModal;
  transferModalEl.querySelector('#xmUnitBtn').onclick = () => {
    transferUnit = transferUnit === 'MB' ? 'Mbps' : 'MB';
    saveJSON(SPEED_UNIT_KEY, transferUnit);
    renderTransferModal();
    renderShelf();
  };
  transferModalEl.querySelector('#xmPauseAll').onclick = () => runTransferAction('', 'pause_all');
  transferModalEl.querySelector('#xmResumeAll').onclick = () => runTransferAction('', 'resume_all');
  transferModalEl.querySelector('#xmClearDone').onclick = () => runTransferAction('', 'clear_finished');

  transferModalEl.querySelectorAll('[data-xm-filter]').forEach((btn) => {
    btn.onclick = () => {
      modalTransferFilter = btn.dataset.xmFilter;
      renderTransferModal();
    };
  });
  transferModalEl.querySelectorAll('[data-xm-select]').forEach((row) => {
    row.onclick = (e) => {
      if (e.target.closest('button')) return;
      selectedModalJobId = row.dataset.xmSelect;
      renderTransferModal();
    };
  });
  transferModalEl.querySelectorAll('[data-xm-act]').forEach((btn) => {
    btn.onclick = (e) => {
      e.stopPropagation();
      runTransferAction(btn.dataset.jid, btn.dataset.xmAct);
    };
  });
  const jumpBtn = transferModalEl.querySelector('#xmJumpDest');
  if (jumpBtn) {
    jumpBtn.onclick = () => {
      closeTransferCenterModal();
      jumpToDriveLocation(jumpBtn.dataset.destMount, jumpBtn.dataset.destDir || '/');
    };
  }
}

// ==================== Floating Dock Event Binding ====================

function attachWindowRepositionDrag(handleEl, onPureClick) {
  if (!handleEl) return;

  const beginDrag = (startX, startY, isTouch, pureClickTarget) => {
    const initRight = parseFloat(shelfEl.style.right) || 20;
    const initBottom = parseFloat(shelfEl.style.bottom) || 20;
    let moved = false;

    const applyMove = (cx, cy) => {
      const dx = cx - startX;
      const dy = cy - startY;
      if (!moved && Math.hypot(dx, dy) < (isTouch ? 8 : 6)) return false;
      moved = true;
      const rect = shelfEl.getBoundingClientRect();
      const maxRight = Math.max(8, window.innerWidth - rect.width - 8);
      const maxBottom = Math.max(8, window.innerHeight - rect.height - 8);
      shelfEl.style.right = `${Math.max(8, Math.min(initRight - dx, maxRight))}px`;
      shelfEl.style.bottom = `${Math.max(8, Math.min(initBottom - dy, maxBottom))}px`;
      return true;
    };

    const finish = () => {
      if (moved) {
        savePosition(parseFloat(shelfEl.style.right) || 20, parseFloat(shelfEl.style.bottom) || 20);
      } else if (typeof onPureClick === 'function') {
        onPureClick(pureClickTarget);
      }
    };

    if (!isTouch) {
      const onMove = (ev) => applyMove(ev.clientX, ev.clientY);
      const onUp = () => {
        window.removeEventListener('mousemove', onMove, true);
        window.removeEventListener('mouseup', onUp, true);
        finish();
      };
      window.addEventListener('mousemove', onMove, true);
      window.addEventListener('mouseup', onUp, true);
      return;
    }

    const onTouchMove = (ev) => {
      if (!ev.touches || ev.touches.length !== 1) return;
      const t = ev.touches[0];
      if (applyMove(t.clientX, t.clientY) || moved) ev.preventDefault();
    };
    const onTouchEnd = (ev) => {
      window.removeEventListener('touchmove', onTouchMove, true);
      window.removeEventListener('touchend', onTouchEnd, true);
      window.removeEventListener('touchcancel', onTouchEnd, true);
      lastTouchHandledAt = Date.now();
      if (moved) ev.preventDefault();
      finish();
    };
    window.addEventListener('touchmove', onTouchMove, { capture: true, passive: false });
    window.addEventListener('touchend', onTouchEnd, { capture: true, passive: false });
    window.addEventListener('touchcancel', onTouchEnd, true);
  };

  handleEl.addEventListener('mousedown', (e) => {
    if (Date.now() - lastTouchHandledAt < 500) return;
    if (e.button !== 0) return;
    if (handleEl.id === 'shelfDragHandle' && e.target.closest('button')) return;
    e.preventDefault();
    beginDrag(e.clientX, e.clientY, false, e.target);
  });

  handleEl.addEventListener('touchstart', (e) => {
    if (e.touches.length !== 1) return;
    if (handleEl.id === 'shelfDragHandle' && e.target.closest('button')) return;
    const t = e.touches[0];
    beginDrag(t.clientX, t.clientY, true, e.target);
  }, { passive: true });
}

function bindCollapsedEvents() {
  const pill = shelfEl.querySelector('#shelfPill');
  attachWindowRepositionDrag(pill, (target) => {
    if (target && target.closest('#dockCapTransfers')) {
      activeTab = 'transfers';
      fetchTransferJobs(true);
    } else if (target && target.closest('#dockCapProgress')) {
      activeTab = 'progress';
      fetchArchiveJobs(true);
      fetchTransferJobs(true);
    } else {
      activeTab = 'basket';
      pullShelfFromServer(false);
    }
    expanded = true;
    scheduleShelfRemotePoll();
    renderShelf();
  });
}

function bindDockResizeHandles() {
  const panel = shelfEl?.querySelector('.dock-panel');
  if (!panel) return;
  const cursorMap = {
    w: 'ew-resize', e: 'ew-resize',
    n: 'ns-resize', s: 'ns-resize',
    nw: 'nwse-resize', se: 'nwse-resize',
    ne: 'nesw-resize', sw: 'nesw-resize',
  };

  panel.querySelectorAll('[data-resize-dir]').forEach((handle) => {
    const dir = handle.dataset.resizeDir;
    handle.ondblclick = (e) => {
      e.preventDefault();
      e.stopPropagation();
      saveDockSize(DEFAULT_DOCK_WIDTH, DEFAULT_DOCK_HEIGHT);
      panel.style.width = `${dockSize.width}px`;
      panel.style.height = `${dockSize.height}px`;
      clampShelfIntoViewport();
    };

    const startResize = (startX, startY, isTouch) => {
      const rect = panel.getBoundingClientRect();
      const initW = rect.width;
      const initH = rect.height;
      const initRight = parseFloat(shelfEl.style.right) || 20;
      const initBottom = parseFloat(shelfEl.style.bottom) || 20;
      const cap = ensureCaptureEl();
      cap.style.cursor = cursorMap[dir] || 'nwse-resize';
      cap.classList.remove('hidden');
      panel.classList.add('resizing');

      const applyResize = (cx, cy) => {
        const dx = cx - startX;
        const dy = cy - startY;
        const vw = window.innerWidth;
        const vh = window.innerHeight;
        let nextW = initW;
        let nextH = initH;
        let nextRight = initRight;
        let nextBottom = initBottom;

        if (dir.includes('w')) {
          const maxW = Math.max(MIN_DOCK_WIDTH, vw - initRight - 8);
          nextW = Math.max(MIN_DOCK_WIDTH, Math.min(initW - dx, maxW));
        } else if (dir.includes('e')) {
          const maxW = Math.max(MIN_DOCK_WIDTH, initW + initRight - 8);
          nextW = Math.max(MIN_DOCK_WIDTH, Math.min(initW + dx, maxW));
          nextRight = Math.max(8, initRight - (nextW - initW));
        }

        if (dir.includes('n')) {
          const maxH = Math.max(MIN_DOCK_HEIGHT, vh - initBottom - 8);
          nextH = Math.max(MIN_DOCK_HEIGHT, Math.min(initH - dy, maxH));
        } else if (dir.includes('s')) {
          const maxH = Math.max(MIN_DOCK_HEIGHT, initH + initBottom - 8);
          nextH = Math.max(MIN_DOCK_HEIGHT, Math.min(initH + dy, maxH));
          nextBottom = Math.max(8, initBottom - (nextH - initH));
        }

        panel.style.width = `${Math.round(nextW)}px`;
        panel.style.height = `${Math.round(nextH)}px`;
        shelfEl.style.right = `${Math.round(nextRight)}px`;
        shelfEl.style.bottom = `${Math.round(nextBottom)}px`;
      };

      const endResize = () => {
        cap.classList.add('hidden');
        cap.style.cursor = '';
        panel.classList.remove('resizing');
        const finalRect = panel.getBoundingClientRect();
        saveDockSize(finalRect.width, finalRect.height);
        savePosition(parseFloat(shelfEl.style.right) || 20, parseFloat(shelfEl.style.bottom) || 20);
      };

      if (!isTouch) {
        const onMove = (ev) => applyResize(ev.clientX, ev.clientY);
        const onUp = () => {
          window.removeEventListener('mousemove', onMove, true);
          window.removeEventListener('mouseup', onUp, true);
          endResize();
        };
        window.addEventListener('mousemove', onMove, true);
        window.addEventListener('mouseup', onUp, true);
      } else {
        const onTouchMove = (ev) => {
          if (!ev.touches || ev.touches.length !== 1) return;
          ev.preventDefault();
          applyResize(ev.touches[0].clientX, ev.touches[0].clientY);
        };
        const onTouchEnd = () => {
          window.removeEventListener('touchmove', onTouchMove, true);
          window.removeEventListener('touchend', onTouchEnd, true);
          window.removeEventListener('touchcancel', onTouchEnd, true);
          endResize();
        };
        window.addEventListener('touchmove', onTouchMove, { capture: true, passive: false });
        window.addEventListener('touchend', onTouchEnd, true);
        window.addEventListener('touchcancel', onTouchEnd, true);
      }
    };

    handle.addEventListener('mousedown', (e) => {
      if (e.button !== 0) return;
      e.preventDefault();
      e.stopPropagation();
      startResize(e.clientX, e.clientY, false);
    });
    handle.addEventListener('touchstart', (e) => {
      if (e.touches.length !== 1) return;
      e.stopPropagation();
      startResize(e.touches[0].clientX, e.touches[0].clientY, true);
    }, { passive: true });
  });
}

function bindExpandedEvents() {
  attachWindowRepositionDrag(shelfEl.querySelector('#shelfDragHandle'), null);
  bindDockResizeHandles();

  const collapseBtn = shelfEl.querySelector('#shelfCollapse');
  if (collapseBtn) {
    collapseBtn.onclick = () => {
      expanded = false;
      scheduleShelfRemotePoll();
      renderShelf();
    };
  }
  const openModalHdr = shelfEl.querySelector('#dockHeaderOpenModal');
  if (openModalHdr) openModalHdr.onclick = () => openTransferCenterModal();

  shelfEl.querySelectorAll('[data-dock-tab]').forEach((btn) => {
    btn.onclick = () => {
      activeTab = btn.dataset.dockTab;
      if (activeTab === 'transfers') fetchTransferJobs(true);
      else if (activeTab === 'progress') {
        fetchArchiveJobs(true);
        fetchTransferJobs(true);
      } else if (activeTab === 'basket' || activeTab === 'tools') {
        pullShelfFromServer(false);
      }
      scheduleArchivePoll();
      scheduleShelfRemotePoll();
      renderShelf();
    };
  });

  if (activeTab === 'basket') bindBasketTabEvents();
  else if (activeTab === 'transfers') bindTransfersTabEvents();
  else if (activeTab === 'progress') bindProgressTabEvents();
  else if (activeTab === 'tools') bindToolsTabEvents();
}

function bindTransfersTabEvents() {
  shelfEl.querySelectorAll('[data-dt-filter]').forEach((btn) => {
    btn.onclick = () => {
      dockTransferFilter = btn.dataset.dtFilter;
      renderShelf();
    };
  });
  const unitBtn = shelfEl.querySelector('#dockToggleUnit');
  if (unitBtn) {
    unitBtn.onclick = () => {
      transferUnit = transferUnit === 'MB' ? 'Mbps' : 'MB';
      saveJSON(SPEED_UNIT_KEY, transferUnit);
      broadcastCrossTransfersToEmbed();
      renderShelf();
    };
  }
  const expModal = shelfEl.querySelector('#dockExpandTransferModal');
  if (expModal) expModal.onclick = () => openTransferCenterModal();
  const fullBtn = shelfEl.querySelector('#dockOpenFullTransferCenter');
  if (fullBtn) fullBtn.onclick = () => openTransferCenterModal();
  const clearBtn = shelfEl.querySelector('#dockClearFinishedTransfers');
  if (clearBtn) clearBtn.onclick = () => runTransferAction('', 'clear_finished');

  const localBanner = shelfEl.querySelector('#dockOpenLocalTransfers');
  if (localBanner) {
    localBanner.onclick = () => sendDriveIframeAction('transfers', { tab: 'upload' });
  }

  shelfEl.querySelectorAll('[data-job-act]').forEach((btn) => {
    btn.onclick = (e) => {
      e.stopPropagation();
      runTransferAction(btn.dataset.jid, btn.dataset.jobAct);
    };
  });
  shelfEl.querySelectorAll('[data-job-expand]').forEach((btn) => {
    btn.onclick = (e) => {
      e.stopPropagation();
      const jid = btn.dataset.jobExpand;
      if (expandedJobIds.has(jid)) expandedJobIds.delete(jid);
      else expandedJobIds.add(jid);
      renderShelf();
    };
  });
  shelfEl.querySelectorAll('[data-job-inspect]').forEach((btn) => {
    btn.onclick = (e) => {
      e.stopPropagation();
      openTransferCenterModal(btn.dataset.jobInspect);
    };
  });
  shelfEl.querySelectorAll('[data-job-open-dest]').forEach((btn) => {
    btn.onclick = (e) => {
      e.stopPropagation();
      jumpToDriveLocation(btn.dataset.jobOpenDest, btn.dataset.jobDestDir || '/');
    };
  });
}

function bindProgressTabEvents() {
  const refBtn = shelfEl.querySelector('#dockRefreshProgress');
  if (refBtn) {
    refBtn.onclick = () => {
      fetchArchiveJobs(false);
      fetchTransferJobs(true);
    };
  }
  const clrBtn = shelfEl.querySelector('#dockClearArchiveJobs');
  if (clrBtn) {
    clrBtn.onclick = () => runArchiveJobAction('', 'clear_finished');
  }
  const openLocal = shelfEl.querySelector('#dockProgOpenLocal');
  if (openLocal) {
    openLocal.onclick = () => sendDriveIframeAction('transfers', { tab: 'upload' });
  }
  const openCross = shelfEl.querySelector('#dockProgOpenCross');
  if (openCross) {
    openCross.onclick = () => {
      activeTab = 'transfers';
      fetchTransferJobs(true);
      renderShelf();
    };
  }
  shelfEl.querySelectorAll('[data-arc-act]').forEach((btn) => {
    btn.onclick = (e) => {
      e.stopPropagation();
      runArchiveJobAction(btn.dataset.arcId || '', btn.dataset.arcAct || 'cancel');
    };
  });
  shelfEl.querySelectorAll('[data-arc-open-mount]').forEach((btn) => {
    btn.onclick = (e) => {
      e.stopPropagation();
      jumpToDriveLocation(btn.dataset.arcOpenMount, btn.dataset.arcOpenDir || '/');
    };
  });
  shelfEl.querySelectorAll('.dock-prog-row').forEach((row) => {
    row.onclick = (e) => {
      if (e.target.closest('button')) return;
      const src = row.dataset.progSource;
      if (src === 'cross') {
        activeTab = 'transfers';
        fetchTransferJobs(true);
        renderShelf();
      } else if (src === 'local' && row.dataset.progTab) {
        sendDriveIframeAction('transfers', { tab: row.dataset.progTab });
      }
    };
  });
}

function bindToolsTabEvents() {
  shelfEl.querySelectorAll('[data-dock-tool]').forEach((btn) => {
    btn.onclick = () => {
      const tool = btn.dataset.dockTool;
      if (tool === 'transfer-center') return openTransferCenterModal();
      if (tool === 'upload') return sendDriveIframeAction('upload');
      if (tool === 'upload-url') return sendDriveIframeAction('upload-url');
      if (tool === 'create') return sendDriveIframeAction('create');
      if (tool === 'local-transfers') return sendDriveIframeAction('transfers', { tab: 'upload' });
      if (tool === 'links') return sendDriveIframeAction('links');
      if (tool === 'trash') return sendDriveIframeAction('trash');
      if (tool === 'copy-webdav') {
        const curMount = mountsCache.find((m) => m.id === activeDriveContext.mountId || m.node_id === activeDriveContext.mountId);
        if (curMount) {
          const url = curMount.webdav_url || `${window.location.origin}/${encodeURIComponent(curMount.mount_name)}/webdav/`;
          copyText(url);
        }
      }
    };
  });
  const setBtn = shelfEl.querySelector('#dockOpenSettings');
  if (setBtn) {
    setBtn.onclick = () => {
      if (typeof driveActionsHook.openSettings === 'function') {
        driveActionsHook.openSettings(activeDriveContext.mountId);
      }
    };
  }
}

function bindBasketTabEvents() {
  shelfEl.querySelectorAll('[data-xfr-mode]').forEach((btn) => {
    btn.onclick = () => {
      transferMode = btn.dataset.xfrMode === 'move' ? 'move' : 'copy';
      renderShelf();
    };
  });

  const clearBtn = shelfEl.querySelector('#shelfClearAll');
  if (clearBtn) clearBtn.onclick = () => clearAllItems();

  const selAllBtn = shelfEl.querySelector('#shelfSelectAll');
  if (selAllBtn) {
    selAllBtn.onclick = () => {
      if (selectedKeys.size === items.length) selectedKeys.clear();
      else items.forEach((it) => selectedKeys.add(itemKey(it)));
      syncShelfSelectionDOM();
    };
  }
  const collectBtn = shelfEl.querySelector('#shelfCollectSelected');
  if (collectBtn) {
    collectBtn.onclick = () => {
      const fr = document.querySelector('iframe[data-embed-frame="drive"]');
      if (!fr || !fr.contentWindow) {
        toast('请先打开一台机器或云盘，再点击「收入选中」', 'info');
        return;
      }
      try {
        fr.contentWindow.postMessage({ type: 'omnipulse-shelf-collect-selected' }, window.location.origin);
      } catch {}
    };
  }
  const pasteHereBtn = shelfEl.querySelector('#shelfPasteHere');
  if (pasteHereBtn) {
    pasteHereBtn.onclick = () => {
      if (!items.length) return;
      const fr = document.querySelector('iframe[data-embed-frame="drive"]');
      if (!fr || !fr.contentWindow) {
        toast('请先打开目标机器或云盘，再点「复制到此目录」（或直接拖到驱动器标签/卡片上）', 'info');
        return;
      }
      const chosen = selectedKeys.size > 0
        ? items.filter((it) => selectedKeys.has(itemKey(it)))
        : [...items];
      if (!chosen.length) return;
      pendingPasteReqId = `p_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`;
      pendingPasteItems = chosen;
      pendingPasteMode = transferMode;
      try {
        fr.contentWindow.postMessage({
          type: 'omnipulse-shelf-query-current-dir',
          reqId: pendingPasteReqId,
        }, window.location.origin);
      } catch {}
    };
  }

  shelfEl.querySelectorAll('.shelf-source-chip[data-jump-mount]').forEach((chip) => {
    chip.onclick = (e) => {
      e.stopPropagation();
      jumpToDriveLocation(chip.dataset.jumpMount, '/');
    };
  });

  shelfEl.querySelectorAll('.shelf-item-del[data-del-key]').forEach((btn) => {
    btn.addEventListener('touchstart', (e) => e.stopPropagation(), { passive: true });
    btn.addEventListener('mousedown', (e) => e.stopPropagation());
    btn.onclick = (e) => {
      e.preventDefault();
      e.stopPropagation();
      lastTouchHandledAt = Date.now();
      removeItemByKey(btn.dataset.delKey);
    };
  });

  shelfEl.querySelectorAll('.shelf-item-check[data-check-key]').forEach((cb) => {
    cb.onclick = (e) => {
      e.stopPropagation();
      if (Date.now() - lastTouchHandledAt < 500) return;
      const k = cb.dataset.checkKey;
      if (selectedKeys.has(k)) selectedKeys.delete(k);
      else selectedKeys.add(k);
      syncShelfSelectionDOM();
    };
  });

  const body = shelfEl.querySelector('#shelfBody');
  if (!body) return;

  body.addEventListener('mousedown', (e) => {
    if (Date.now() - lastTouchHandledAt < 500) return;
    if (e.button !== 0) return;
    if (e.target.closest('.shelf-item-del, .shelf-source-chip')) return;

    const itemEl = e.target.closest('.shelf-item');
    const onCheckRail = !!e.target.closest('.shelf-item-check');

    if (!itemEl || onCheckRail || e.altKey) {
      if (!itemEl && items.length === 0) return;
      e.preventDefault();
      const startX = e.clientX;
      const startY = e.clientY;
      const additive = e.ctrlKey || e.metaKey || onCheckRail;
      const initial = new Set(selectedKeys);
      let moved = false;

      if (!marqueeEl) {
        marqueeEl = document.createElement('div');
        marqueeEl.className = 'drive-shelf-marquee hidden';
        document.body.appendChild(marqueeEl);
      }

      const onMove = (ev) => {
        if (!moved && Math.hypot(ev.clientX - startX, ev.clientY - startY) < 5) return;
        moved = true;
        const left = Math.min(startX, ev.clientX);
        const top = Math.min(startY, ev.clientY);
        const right = Math.max(startX, ev.clientX);
        const bottom = Math.max(startY, ev.clientY);
        marqueeEl.style.left = `${left}px`;
        marqueeEl.style.top = `${top}px`;
        marqueeEl.style.width = `${right - left}px`;
        marqueeEl.style.height = `${bottom - top}px`;
        marqueeEl.classList.remove('hidden');

        const next = additive ? new Set(initial) : new Set();
        body.querySelectorAll('.shelf-item').forEach((row) => {
          const r = row.getBoundingClientRect();
          if (left <= r.right && right >= r.left && top <= r.bottom && bottom >= r.top) {
            next.add(row.dataset.key);
          }
        });
        selectedKeys = next;
        syncShelfSelectionDOM();
      };

      const onUp = () => {
        window.removeEventListener('mousemove', onMove, true);
        window.removeEventListener('mouseup', onUp, true);
        if (marqueeEl) marqueeEl.classList.add('hidden');
        if (!moved && !itemEl && !additive) {
          selectedKeys.clear();
          syncShelfSelectionDOM();
        }
      };

      window.addEventListener('mousemove', onMove, true);
      window.addEventListener('mouseup', onUp, true);
      return;
    }

    const key = itemEl.dataset.key;
    const idx = Number(itemEl.dataset.idx);
    const startX = e.clientX;
    const startY = e.clientY;
    let draggingOut = false;
    let dragPayload = [];

    const onMove = (ev) => {
      if (!draggingOut) {
        if (Math.hypot(ev.clientX - startX, ev.clientY - startY) < 7) return;
        draggingOut = true;
        if (!selectedKeys.has(key)) {
          selectedKeys.clear();
          selectedKeys.add(key);
          lastClickedIdx = idx;
          syncShelfSelectionDOM();
        }
        dragPayload = items.filter((it) => selectedKeys.has(itemKey(it)));
        if (!dragPayload.length) return;
        ensureCaptureEl().classList.remove('hidden');
        document.body.style.userSelect = 'none';
      }
      const verb = transferMode === 'move' ? '移动' : '复制';
      const label = dragPayload.length === 1
        ? `📤 ${verb} ${dragPayload[0].is_dir ? '📁' : '📄'} ${dragPayload[0].name}`
        : `📤 ${verb} ${dragPayload.length} 个项目`;
      showGhost(label, ev.clientX, ev.clientY);
      updateOutboundHover(ev.clientX, ev.clientY, dragPayload.length);
    };

    const onUp = (ev) => {
      window.removeEventListener('mousemove', onMove, true);
      window.removeEventListener('mouseup', onUp, true);
      document.body.style.userSelect = '';
      if (captureEl) captureEl.classList.add('hidden');
      hideGhost();

      if (!draggingOut) {
        if (e.shiftKey && lastClickedIdx >= 0) {
          const lo = Math.min(lastClickedIdx, idx);
          const hi = Math.max(lastClickedIdx, idx);
          for (let i = lo; i <= hi; i++) {
            if (items[i]) selectedKeys.add(itemKey(items[i]));
          }
        } else {
          if (selectedKeys.has(key)) selectedKeys.delete(key);
          else selectedKeys.add(key);
        }
        lastClickedIdx = idx;
        syncShelfSelectionDOM();
        return;
      }

      const dropTarget = outboundDropTarget;
      clearOutboundHover();
      if (dropTarget && !isPointOverShelf(ev.clientX, ev.clientY, 0)) {
        startCrossDriveTransfer(dragPayload, dropTarget, transferMode);
      }
    };

    window.addEventListener('mousemove', onMove, true);
    window.addEventListener('mouseup', onUp, true);
  });

  // Mobile touch support inside basket list
  body.addEventListener('touchstart', (e) => {
    if (e.touches.length !== 1) return;
    if (e.target.closest('.shelf-item-del, .shelf-source-chip')) return;
    const itemEl = e.target.closest('.shelf-item');
    const onCheckRail = !!e.target.closest('.shelf-item-check');
    if (!itemEl) return;

    const t0 = e.touches[0];
    const startX = t0.clientX;
    const startY = t0.clientY;
    let lastX = startX;
    let lastY = startY;

    if (onCheckRail) {
      const startKey = itemEl.dataset.key;
      const targetState = !selectedKeys.has(startKey);
      let swept = false;
      const touched = new Set();
      const applyKey = (k) => {
        if (!k || touched.has(k)) return;
        touched.add(k);
        if (targetState) selectedKeys.add(k);
        else selectedKeys.delete(k);
        syncShelfSelectionDOM();
      };
      const onRailMove = (ev) => {
        if (!ev.touches || ev.touches.length !== 1) return;
        const t = ev.touches[0];
        if (!swept && Math.hypot(t.clientX - startX, t.clientY - startY) < 8) return;
        swept = true;
        ev.preventDefault();
        applyKey(startKey);
        const hit = document.elementFromPoint(t.clientX, t.clientY);
        const row = hit && hit.closest ? hit.closest('.shelf-item') : null;
        if (row) applyKey(row.dataset.key);
      };
      const onRailEnd = (ev) => {
        window.removeEventListener('touchmove', onRailMove, true);
        window.removeEventListener('touchend', onRailEnd, true);
        window.removeEventListener('touchcancel', onRailEnd, true);
        lastTouchHandledAt = Date.now();
        if (swept) ev.preventDefault();
        else applyKey(startKey);
      };
      window.addEventListener('touchmove', onRailMove, { capture: true, passive: false });
      window.addEventListener('touchend', onRailEnd, { capture: true, passive: false });
      window.addEventListener('touchcancel', onRailEnd, true);
      return;
    }

    const key = itemEl.dataset.key;
    const idx = Number(itemEl.dataset.idx);
    let draggingOut = false;
    let scrollLocked = false;
    let dragPayload = [];
    let timer = null;

    const cleanup = () => {
      if (timer) { clearTimeout(timer); timer = null; }
      window.removeEventListener('touchmove', onTouchMove, true);
      window.removeEventListener('touchend', onTouchEnd, true);
      window.removeEventListener('touchcancel', onTouchCancel, true);
      document.body.style.userSelect = '';
      if (shelfEl) shelfEl.classList.remove('shelf-dragging-out');
      if (captureEl) captureEl.classList.add('hidden');
      hideGhost();
    };

    const activateOutboundTouchDrag = () => {
      if (draggingOut || scrollLocked) return;
      if (timer) { clearTimeout(timer); timer = null; }
      draggingOut = true;
      if (!selectedKeys.has(key)) {
        selectedKeys.clear();
        selectedKeys.add(key);
        lastClickedIdx = idx;
        syncShelfSelectionDOM();
      }
      dragPayload = items.filter((it) => selectedKeys.has(itemKey(it)));
      if (!dragPayload.length) { cleanup(); return; }
      try { if (navigator.vibrate) navigator.vibrate(24); } catch {}
      document.body.style.userSelect = 'none';
      if (shelfEl) shelfEl.classList.add('shelf-dragging-out');
      ensureCaptureEl().classList.remove('hidden');
      const verb = transferMode === 'move' ? '移动' : '复制';
      const label = dragPayload.length === 1
        ? `📤 ${verb} ${dragPayload[0].is_dir ? '📁' : '📄'} ${dragPayload[0].name}`
        : `📤 ${verb} ${dragPayload.length} 个项目`;
      showGhost(label, lastX, lastY, true);
      updateOutboundHover(lastX, lastY, dragPayload.length, false);
    };

    timer = setTimeout(activateOutboundTouchDrag, 360);

    const onTouchMove = (ev) => {
      if (!ev.touches || ev.touches.length !== 1) { onTouchCancel(); return; }
      const t = ev.touches[0];
      lastX = t.clientX;
      lastY = t.clientY;
      if (!draggingOut) {
        const dx = lastX - startX;
        const dy = lastY - startY;
        if (Math.hypot(dx, dy) < 10) return;
        if (Math.abs(dx) > 32 && Math.abs(dx) > Math.abs(dy) * 1.8) {
          ev.preventDefault();
          activateOutboundTouchDrag();
          return;
        }
        scrollLocked = true;
        if (timer) { clearTimeout(timer); timer = null; }
        return;
      }
      ev.preventDefault();
      const verb = transferMode === 'move' ? '移动' : '复制';
      const label = dragPayload.length === 1
        ? `📤 ${verb} ${dragPayload[0].is_dir ? '📁' : '📄'} ${dragPayload[0].name}`
        : `📤 ${verb} ${dragPayload.length} 个项目`;
      showGhost(label, lastX, lastY, true);
      updateOutboundHover(lastX, lastY, dragPayload.length, false);
    };

    const onTouchEnd = (ev) => {
      const wasDragging = draggingOut;
      const wasScroll = scrollLocked;
      const ct = (ev.changedTouches && ev.changedTouches[0]) || null;
      if (ct) { lastX = ct.clientX; lastY = ct.clientY; }
      const dropTarget = outboundDropTarget;
      const releasedOutsideShelf = !isPointOverShelf(lastX, lastY, 0);
      cleanup();
      clearOutboundHover();
      lastTouchHandledAt = Date.now();
      if (wasDragging) {
        ev.preventDefault();
        if (dropTarget && releasedOutsideShelf) startCrossDriveTransfer(dragPayload, dropTarget, transferMode);
        return;
      }
      if (!wasScroll && Math.hypot(lastX - startX, lastY - startY) < 10) {
        if (selectedKeys.has(key)) selectedKeys.delete(key);
        else selectedKeys.add(key);
        lastClickedIdx = idx;
        syncShelfSelectionDOM();
      }
    };

    const onTouchCancel = () => { cleanup(); clearOutboundHover(); };
    window.addEventListener('touchmove', onTouchMove, { capture: true, passive: false });
    window.addEventListener('touchend', onTouchEnd, { capture: true, passive: false });
    window.addEventListener('touchcancel', onTouchCancel, true);
  }, { passive: true });
}

// ==================== Drag Drop Targeting ====================

function isPointOverShelf(x, y, pad = 16) {
  if (!shelfEl || shelfEl.classList.contains('hidden')) return false;
  const r = shelfEl.getBoundingClientRect();
  return x >= r.left - pad && x <= r.right + pad && y >= r.top - pad && y <= r.bottom + pad;
}

function clearOutboundHover() {
  outboundDropTarget = null;
  if (lastHotRootEl) {
    lastHotRootEl.classList.remove('drive-drop-hot');
    lastHotRootEl = null;
  }
  const fr = document.querySelector('iframe[data-embed-frame="drive"]');
  if (fr && fr.contentWindow) {
    try {
      fr.contentWindow.postMessage({ type: 'omnipulse-shelf-drop-hover', active: false }, window.location.origin);
    } catch {}
  }
}

function updateOutboundHover(px, py, count, allowOverShelf = false, mode = transferMode) {
  if (!allowOverShelf && isPointOverShelf(px, py, 0)) {
    clearOutboundHover();
    return;
  }

  // Case A: Quick-Switcher Drive Tab OR Root directory drive tile/row
  if (captureEl) captureEl.classList.add('hidden');
  const hit = document.elementFromPoint(px, py);
  if (captureEl) captureEl.classList.remove('hidden');
  const mountEl = hit && hit.closest ? hit.closest('[data-mount-id]') : null;
  if (mountEl) {
    const fr = document.querySelector('iframe[data-embed-frame="drive"]');
    if (fr && fr.contentWindow) {
      try { fr.contentWindow.postMessage({ type: 'omnipulse-shelf-drop-hover', active: false }, window.location.origin); } catch {}
    }
    if (lastHotRootEl && lastHotRootEl !== mountEl) lastHotRootEl.classList.remove('drive-drop-hot');
    lastHotRootEl = mountEl;
    mountEl.classList.add('drive-drop-hot');
    outboundDropTarget = {
      mountId: mountEl.dataset.mountId,
      mountName: mountEl.dataset.mountName || mountEl.dataset.mountId,
      destDir: '/',
      isRootTile: true,
    };
    return;
  }

  if (lastHotRootEl) {
    lastHotRootEl.classList.remove('drive-drop-hot');
    lastHotRootEl = null;
  }

  // Case B: Open drive iframe
  const fr = document.querySelector('iframe[data-embed-frame="drive"]');
  if (fr && fr.contentWindow) {
    const r = fr.getBoundingClientRect();
    if (px >= r.left && px <= r.right && py >= r.top && py <= r.bottom) {
      try {
        fr.contentWindow.postMessage({
          type: 'omnipulse-shelf-drop-hover',
          active: true,
          x: px - r.left,
          y: py - r.top,
          count,
          mode,
        }, window.location.origin);
      } catch {}
      return;
    }
    try {
      fr.contentWindow.postMessage({ type: 'omnipulse-shelf-drop-hover', active: false }, window.location.origin);
    } catch {}
  }
  outboundDropTarget = null;
}

// ==================== Window Bridge Messaging ====================

function handleWindowMessage(e) {
  if (e.origin !== window.location.origin || !e.data) return;
  const msg = e.data;
  const fr = document.querySelector('iframe[data-embed-frame="drive"]');

  if (msg.type === 'omnipulse-open-transfer-center') {
    openTransferCenterModal();
    return;
  }

  if (msg.type === 'omnipulse-cross-transfers-request') {
    embedCrossTabOpen = msg.open !== undefined ? !!msg.open : embedCrossTabOpen;
    broadcastCrossTransfersToEmbed();
    if (msg.refresh || embedCrossTabOpen) {
      fetchTransferJobs(true);
    } else {
      scheduleTransferPoll();
    }
    return;
  }

  if (msg.type === 'omnipulse-cross-transfer-action') {
    if (msg.action) {
      runTransferAction(msg.id || '', msg.action);
    }
    return;
  }

  if (msg.type === 'omnipulse-cross-jump-dest') {
    if (msg.mountId) {
      jumpToDriveLocation(msg.mountId, msg.destDir || '/');
    }
    return;
  }

  if (msg.type === 'omnipulse-cross-unit-sync') {
    const nextUnit = msg.unit === 'Mbps' ? 'Mbps' : 'MB';
    if (nextUnit !== transferUnit) {
      transferUnit = nextUnit;
      saveJSON(SPEED_UNIT_KEY, transferUnit);
      if (expanded && activeTab === 'transfers') renderShelf();
      if (transferModalOpen) renderTransferModal();
    }
    return;
  }

  if (msg.type === 'omnipulse-archive-job-update') {
    if (msg.job && msg.job.id) {
      const idx = archiveJobs.findIndex((j) => j.id === msg.job.id);
      if (idx >= 0) archiveJobs[idx] = msg.job;
      else archiveJobs.unshift(msg.job);
      if (msg.job.status === 'running') prevRunningArchiveIds.add(msg.job.id);
    }
    fetchArchiveJobs(true);
    scheduleArchivePoll();
    broadcastShelfSync({ type: 'archive-updated' });
    if (visible) {
      if (!expanded || activeTab === 'progress') renderShelf();
      else updateShelfTabBadges();
    }
    return;
  }

  if (msg.type === 'omnipulse-drive-state') {
    const prevKey = `${activeDriveContext.mountId}::${activeDriveContext.curPath}`;
    activeDriveContext = {
      mountId: msg.mountId || activeDriveContext.mountId,
      mountName: msg.mountName || activeDriveContext.mountName,
      curPath: msg.curPath || '/',
      selectedCount: Number(msg.selectedCount) || 0,
      activeLocalCount: Number(msg.activeLocalCount) || 0,
      localBps: Number(msg.localBps) || 0,
      localTasks: Array.isArray(msg.localTasks) ? msg.localTasks : (activeDriveContext.localTasks || []),
    };
    const nextKey = `${activeDriveContext.mountId}::${activeDriveContext.curPath}`;
    if (activeDriveContext.mountId && nextKey !== prevKey) {
      recordRecentDir(activeDriveContext.mountId, activeDriveContext.mountName, activeDriveContext.curPath);
    }
    if (!expanded || activeTab === 'transfers' || activeTab === 'tools' || activeTab === 'progress') {
      renderShelf();
    } else {
      updateShelfTabBadges();
    }
    return;
  }

  if (msg.type === 'omnipulse-shelf-drop-target') {
    outboundDropTarget = {
      mountId: msg.mountId,
      mountName: msg.mountName,
      destDir: msg.destDir || '/',
    };
    return;
  }

  if (msg.type === 'omnipulse-shelf-collected') {
    const collected = Array.isArray(msg.items) ? msg.items : [];
    if (!collected.length) {
      toast('当前网盘未选中任何文件或文件夹（勾选后再点「收入选中」）', 'info');
      return;
    }
    const added = addItemsToShelf(collected);
    if (added > 0) toast(`已收入中转篮（+${added} 项）`, 'ok');
    else toast('所选项目已在中转篮中', 'info');
    return;
  }

  if (msg.type === 'omnipulse-shelf-current-dir') {
    if (!pendingPasteItems || !pendingPasteItems.length) return;
    if (msg.reqId && pendingPasteReqId && msg.reqId !== pendingPasteReqId) return;
    const toCopy = pendingPasteItems;
    const mode = pendingPasteMode || 'copy';
    pendingPasteItems = null;
    pendingPasteReqId = '';
    if (!msg.mountId) return;
    startCrossDriveTransfer(toCopy, {
      mountId: msg.mountId,
      mountName: msg.mountName || msg.mountId,
      destDir: msg.destDir || '/',
    }, mode);
    return;
  }

  if (msg.type === 'omnipulse-shelf-drag-start') {
    if (!fr || !Array.isArray(msg.items) || !msg.items.length) return;
    const isTouch = !!msg.isTouch;
    inboundDrag = { items: msg.items, isTouch };
    const r = fr.getBoundingClientRect();
    const px = r.left + Number(msg.clientX || 0);
    const py = r.top + Number(msg.clientY || 0);
    const shelfPad = msg.localDropDest ? 0 : (isTouch ? 34 : 20);
    const overShelf = isPointOverShelf(px, py, shelfPad);
    const baseLbl = msg.items.length === 1
      ? `${msg.items[0].is_dir ? '📁' : '📄'} ${msg.items[0].name}`
      : `📦 ${msg.items.length} 个项目`;
    const lbl = overShelf
      ? `🧺 放入中转篮 · ${baseLbl}`
      : (msg.localDropLabel ? `📁 移动到「${msg.localDropLabel}」· ${baseLbl}` : baseLbl);
    showGhost(lbl, px, py, isTouch);
    if (overShelf && fr.contentWindow) {
      try { fr.contentWindow.postMessage({ type: 'omnipulse-local-drop-clear' }, window.location.origin); } catch {}
    }
    if (shelfEl) {
      shelfEl.classList.add('shelf-drop-ready');
      shelfEl.classList.toggle('shelf-drop-hot', overShelf);
    }
    return;
  }

  if (msg.type === 'omnipulse-shelf-drag-move') {
    if (!inboundDrag || !fr) return;
    const isTouch = !!msg.isTouch || !!inboundDrag.isTouch;
    const r = fr.getBoundingClientRect();
    const px = r.left + Number(msg.clientX || 0);
    const py = r.top + Number(msg.clientY || 0);
    const shelfPad = msg.localDropDest ? 0 : (isTouch ? 34 : 20);
    const overShelf = isPointOverShelf(px, py, shelfPad);
    const baseLbl = inboundDrag.items.length === 1
      ? `${inboundDrag.items[0].is_dir ? '📁' : '📄'} ${inboundDrag.items[0].name}`
      : `📦 ${inboundDrag.items.length} 个项目`;
    const lbl = overShelf
      ? `🧺 放入中转篮 · ${baseLbl}`
      : (msg.localDropLabel ? `📁 移动到「${msg.localDropLabel}」· ${baseLbl}` : baseLbl);
    showGhost(lbl, px, py, isTouch);
    if (overShelf && fr.contentWindow) {
      try { fr.contentWindow.postMessage({ type: 'omnipulse-local-drop-clear' }, window.location.origin); } catch {}
    }
    if (shelfEl) {
      shelfEl.classList.toggle('shelf-drop-hot', overShelf);
    }
    return;
  }

  if (msg.type === 'omnipulse-shelf-drag-end') {
    if (!inboundDrag || !fr) return;
    const isTouch = !!msg.isTouch || !!inboundDrag.isTouch;
    const dragged = inboundDrag.items;
    inboundDrag = null;
    hideGhost();
    const r = fr.getBoundingClientRect();
    const px = r.left + Number(msg.clientX || 0);
    const py = r.top + Number(msg.clientY || 0);
    const shelfPad = msg.localDropDest ? 0 : (isTouch ? 34 : 20);
    const hit = isPointOverShelf(px, py, shelfPad);
    if (shelfEl) shelfEl.classList.remove('shelf-drop-ready', 'shelf-drop-hot');
    if (hit) {
      const added = addItemsToShelf(dragged);
      if (added > 0) toast(`已放入中转篮（+${added} 项）`, 'ok');
      else toast('所选项目已在中转篮中', 'info');
      setUnderlyingHoverSuppressed(true);
    } else if (msg.localDropDest && fr.contentWindow) {
      setUnderlyingHoverSuppressed(false);
      try {
        fr.contentWindow.postMessage({
          type: 'omnipulse-local-move-execute',
          sources: dragged.map((it) => it.path).filter(Boolean),
          dest: msg.localDropDest,
        }, window.location.origin);
      } catch {}
    } else {
      setUnderlyingHoverSuppressed(false);
    }
    return;
  }

  if (msg.type === 'omnipulse-shelf-drag-cancel') {
    inboundDrag = null;
    hideGhost();
    if (shelfEl) shelfEl.classList.remove('shelf-drop-ready', 'shelf-drop-hot');
  }
}

function setUnderlyingHoverSuppressed(suppressed) {
  document.documentElement.classList.toggle('op-shelf-hovered', !!suppressed);
  const fr = document.querySelector('iframe[data-embed-frame="drive"]');
  if (fr && fr.contentWindow) {
    try {
      fr.contentWindow.postMessage({
        type: 'omnipulse-shelf-hover-suppress',
        suppressed: !!suppressed,
      }, window.location.origin);
    } catch {}
  }
}

export function clearActiveDriveContext() {
  activeDriveContext = {
    mountId: '',
    mountName: '',
    curPath: '/',
    selectedCount: 0,
    activeLocalCount: 0,
    localBps: 0,
    localTasks: [],
  };
  if (!expanded || activeTab === 'progress' || activeTab === 'tools') renderShelf();
  else updateShelfTabBadges();
}

function bindCrossTabSyncListeners() {
  if (shelfGlobalListenersBound) return;
  shelfGlobalListenersBound = true;

  // 1. Native localStorage 'storage' event: instant zero-latency sync across all tabs in the same browser
  window.addEventListener('storage', (ev) => {
    if (!ev || !ev.key) return;
    if (
      ev.key === STORAGE_KEY ||
      ev.key === BOOKMARKS_KEY ||
      ev.key === RECENT_KEY ||
      ev.key === SPEED_UNIT_KEY ||
      ev.key === SHELF_META_KEY
    ) {
      reloadLocalShelfFromStorage();
      broadcastCrossTransfersToEmbed();
      if (transferModalOpen) renderTransferModal();
    }
  });

  // 2. BroadcastChannel: instant sync for basket, transfer progress wake-ups, and destination folder auto-reload
  if (typeof BroadcastChannel !== 'undefined') {
    try {
      shelfSyncChannel = new BroadcastChannel(SYNC_CHANNEL_NAME);
      shelfSyncChannel.onmessage = (ev) => {
        const msg = ev && ev.data;
        if (!msg || typeof msg !== 'object') return;
        if (msg.type === 'shelf-updated') {
          applyExternalShelfState(msg.items, msg.bookmarks, msg.updated_at, false);
        } else if (msg.type === 'transfer-updated') {
          fetchTransferJobs(true);
        } else if (msg.type === 'transfer-completed') {
          fetchTransferJobs(true);
          const ids = Array.isArray(msg.destMountIds) ? msg.destMountIds : [];
          if (activeDriveContext.mountId && ids.includes(activeDriveContext.mountId)) {
            const fr = document.querySelector('iframe[data-embed-frame="drive"]');
            if (fr && fr.contentWindow) {
              try {
                fr.contentWindow.postMessage({ type: 'omnipulse-drive-reload' }, window.location.origin);
              } catch {}
            }
          }
        } else if (msg.type === 'archive-updated') {
          fetchArchiveJobs(true);
        } else if (msg.type === 'archive-completed') {
          fetchArchiveJobs(true);
          if (msg.mountId && activeDriveContext.mountId === msg.mountId) {
            const fr = document.querySelector('iframe[data-embed-frame="drive"]');
            if (fr && fr.contentWindow) {
              try {
                fr.contentWindow.postMessage({ type: 'omnipulse-drive-reload' }, window.location.origin);
              } catch {}
            }
          }
        }
      };
    } catch {}
  }

  // 3. Tab activation / focus reconciliation (catches cross-device updates & suspended tabs immediately)
  const onResume = () => {
    if (typeof document !== 'undefined' && document.hidden) {
      scheduleShelfRemotePoll();
      return;
    }
    reloadLocalShelfFromStorage();
    if (visible) {
      pullShelfFromServer(false);
      fetchTransferJobs(true);
      fetchArchiveJobs(true);
    }
    scheduleShelfRemotePoll();
  };
  document.addEventListener('visibilitychange', onResume);
  window.addEventListener('focus', onResume);
}

export function initDriveShelf() {
  bindCrossTabSyncListeners();
  if (shelfEl && shelfEl.isConnected) return;
  shelfEl = document.createElement('div');
  shelfEl.id = 'opDriveShelf';
  shelfEl.className = 'drive-shelf collapsed hidden';
  const pos = loadPosition();
  shelfEl.style.right = `${pos.right}px`;
  shelfEl.style.bottom = `${pos.bottom}px`;
  document.body.appendChild(shelfEl);

  shelfEl.addEventListener('mouseenter', () => setUnderlyingHoverSuppressed(true));
  shelfEl.addEventListener('mouseleave', () => {
    if (!inboundDrag) setUnderlyingHoverSuppressed(false);
  });
  shelfEl.addEventListener('mousedown', () => setUnderlyingHoverSuppressed(true), true);

  window.addEventListener('message', handleWindowMessage);
  window.addEventListener('resize', clampShelfIntoViewport);
  window.addEventListener('keydown', (ev) => {
    if (ev.key === 'Escape' && transferModalOpen) closeTransferCenterModal();
  });

  window.addEventListener('mousemove', (ev) => {
    if (!inboundDrag) return;
    const overShelf = isPointOverShelf(ev.clientX, ev.clientY, 20);
    const baseLbl = inboundDrag.items.length === 1
      ? `${inboundDrag.items[0].is_dir ? '📁' : '📄'} ${inboundDrag.items[0].name}`
      : `📦 ${inboundDrag.items.length} 个项目`;
    showGhost(overShelf ? `🧺 放入中转篮 · ${baseLbl}` : baseLbl, ev.clientX, ev.clientY);
    const fr = document.querySelector('iframe[data-embed-frame="drive"]');
    if (fr && fr.contentWindow) {
      try { fr.contentWindow.postMessage({ type: 'omnipulse-local-drop-clear' }, window.location.origin); } catch {}
    }
    if (shelfEl) {
      shelfEl.classList.toggle('shelf-drop-hot', overShelf);
    }
  }, true);
  window.addEventListener('mouseup', (ev) => {
    if (!inboundDrag) return;
    const dragged = inboundDrag.items;
    inboundDrag = null;
    hideGhost();
    const fr = document.querySelector('iframe[data-embed-frame="drive"]');
    if (fr && fr.contentWindow) {
      try { fr.contentWindow.postMessage({ type: 'omnipulse-local-drop-clear' }, window.location.origin); } catch {}
    }
    const hit = isPointOverShelf(ev.clientX, ev.clientY, 20);
    if (shelfEl) shelfEl.classList.remove('shelf-drop-ready', 'shelf-drop-hot');
    if (hit) {
      const added = addItemsToShelf(dragged);
      if (added > 0) toast(`已放入中转篮（+${added} 项）`, 'ok');
      else toast('所选项目已在中转篮中', 'info');
      setUnderlyingHoverSuppressed(true);
    } else {
      setUnderlyingHoverSuppressed(false);
    }
  }, true);

  renderShelf();
  pullShelfFromServer(true);
  fetchTransferJobs(true);
  fetchArchiveJobs(true);
  scheduleShelfRemotePoll();
}

export function setDriveShelfVisible(show) {
  initDriveShelf();
  visible = !!show;
  if (shelfEl) {
    shelfEl.classList.toggle('hidden', !visible);
    if (visible) {
      clampShelfIntoViewport();
      reloadLocalShelfFromStorage();
      pullShelfFromServer(false);
      fetchTransferJobs(true);
      fetchArchiveJobs(true);
    }
  }
  scheduleShelfRemotePoll();
}
