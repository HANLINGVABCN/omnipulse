import { fmtBytes, navigateTo, toast } from '../api.js';

export const STORAGE_KEY = 'omnipulse_drive_shelf_v1';
export const SHELF_META_KEY = 'omnipulse_drive_shelf_meta_v1';
export const POS_STORAGE_KEY = 'omnipulse_drive_shelf_pos_v1';
export const SIZE_STORAGE_KEY = 'omnipulse_drive_shelf_size_v1';
export const BOOKMARKS_KEY = 'omnipulse_drive_bookmarks_v1';
export const RECENT_KEY = 'omnipulse_drive_recent_v1';
export const SPEED_UNIT_KEY = 'omnipulse_drive_xfr_unit_v1';
export const SYNC_CHANNEL_NAME = 'omnipulse_drive_sync_v1';

export const DEFAULT_DOCK_WIDTH = 400;
export const DEFAULT_DOCK_HEIGHT = 468;
export const MIN_DOCK_WIDTH = 310;
export const MIN_DOCK_HEIGHT = 300;

export function loadJSON(key, fallback) {
  try {
    const raw = localStorage.getItem(key);
    const val = JSON.parse(raw || 'null');
    return val !== null && val !== undefined ? val : fallback;
  } catch {
    return fallback;
  }
}

export function saveJSON(key, val) {
  try {
    localStorage.setItem(key, JSON.stringify(val));
  } catch {}
}

export function loadTransferUnit() {
  try {
    const raw = localStorage.getItem(SPEED_UNIT_KEY);
    return (raw === 'Mbps' || raw === '"Mbps"') ? 'Mbps' : 'MB';
  } catch {
    return 'MB';
  }
}

export function itemKey(it) {
  return `${it.mount_id}::${it.path}`;
}

export function normalizeShelfItems(rawList) {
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

export function normalizeShelfBookmarks(rawList) {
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

export function loadPosition() {
  const p = loadJSON(POS_STORAGE_KEY, null);
  if (p && typeof p.right === 'number' && typeof p.bottom === 'number') return p;
  return { right: 12, bottom: 148 };
}

export function savePosition(right, bottom) {
  saveJSON(POS_STORAGE_KEY, { right, bottom });
}

export function clampDockSize(width, height) {
  const vw = typeof window !== 'undefined' ? window.innerWidth : 1280;
  const vh = typeof window !== 'undefined' ? window.innerHeight : 800;
  const maxW = Math.max(MIN_DOCK_WIDTH, vw - 16);
  const maxH = Math.max(MIN_DOCK_HEIGHT, vh - 24);
  return {
    width: Math.round(Math.max(MIN_DOCK_WIDTH, Math.min(width, maxW))),
    height: Math.round(Math.max(MIN_DOCK_HEIGHT, Math.min(height, maxH))),
  };
}

export function loadDockSize() {
  const s = loadJSON(SIZE_STORAGE_KEY, null);
  const w = s && typeof s.width === 'number' ? s.width : DEFAULT_DOCK_WIDTH;
  const h = s && typeof s.height === 'number' ? s.height : DEFAULT_DOCK_HEIGHT;
  return clampDockSize(w, h);
}

// Shared mutable state across drive-shelf submodules (acyclic leaf module)
export const shelfState = {
  shelfEl: null,
  transferModalEl: null,
  ghostEl: null,
  captureEl: null,
  marqueeEl: null,

  visible: false,
  expanded: false,
  activeTab: 'basket', // 'basket' | 'transfers' | 'progress' | 'tools'
  transferMode: 'copy', // 'copy' | 'move'
  transferUnit: loadTransferUnit(),
  dockSize: loadDockSize(),

  // Basket staged items (100% decoupled from transferJobs!)
  items: loadJSON(STORAGE_KEY, []).filter((x) => x && x.mount_id && x.path && x.name),
  selectedKeys: new Set(),
  lastClickedIdx: -1,

  // Bookmarks & Recent folders across all drives
  bookmarks: loadJSON(BOOKMARKS_KEY, []).filter((x) => x && x.mount_id && x.path),
  recentDirs: loadJSON(RECENT_KEY, []).filter((x) => x && x.mount_id && x.path),

  // Multi-tab + cross-device sync state
  shelfUpdatedAt: Number(loadJSON(SHELF_META_KEY, {})?.updated_at || 0) || 0,
  shelfSyncChannel: null,
  shelfPushTimer: null,
  shelfPullInFlight: false,
  shelfRemotePollTimer: null,
  shelfRemotePollMs: 0,
  shelfGlobalListenersBound: false,

  // Independent Cross-Drive Transfer Jobs (synced with backend /api/drive/transfer)
  transferJobs: [],
  expandedJobIds: new Set(),
  dockTransferFilter: 'all', // all | active | done
  modalTransferFilter: 'all', // all | active | paused | done | error
  selectedModalJobId: '',
  transferModalOpen: false,
  embedCrossTabOpen: false,
  transferPollTimer: null,
  transferPollIntervalMs: 0,
  prevRunningJobIds: new Set(),
  lastTransferSig: '',

  // Unified Archive (Compress / Extract) Jobs across all cloud drives
  archiveJobs: [],
  archivePollTimer: null,
  archivePollIntervalMs: 0,
  prevRunningArchiveIds: new Set(),
  lastArchiveSig: '',

  // Live context reported by active drive view / iframe OR native SSH File Manager
  mountsCache: [],
  activeDriveContext: {
    mountId: '',
    mountName: '',
    curPath: '/',
    selectedCount: 0,
    activeLocalCount: 0,
    localBps: 0,
    localTasks: [],
  },
  sshContext: null, // { hostId, hostName, curPath, getSelectedItems }
  subscribers: new Set(),
  driveActionsHook: {
    openMountAtPath: null,
    openSettings: null,
  },

  // Active drag state (inbound from iframe OR outbound from shelf)
  inboundDrag: null,
  outboundDropTarget: null,
  lastHotRootEl: null,
  pendingPasteReqId: '',
  pendingPasteItems: null,
  pendingPasteMode: 'copy',
  lastTouchHandledAt: 0,
};

// Late-bound UI callbacks registered by higher-level view modules to avoid circular imports
export const shelfHooks = {
  renderShelf: () => {},
  updateShelfTabBadges: () => {},
  renderTransferModal: () => {},
  openTransferCenterModal: () => {},
  closeTransferCenterModal: () => {},
  syncMovedBasketItems: () => {},
};

export function saveDockSize(width, height) {
  shelfState.dockSize = clampDockSize(width, height);
  saveJSON(SIZE_STORAGE_KEY, shelfState.dockSize);
}

export function pruneSelectionForItems() {
  const valid = new Set(shelfState.items.map(itemKey));
  for (const k of [...shelfState.selectedKeys]) {
    if (!valid.has(k)) shelfState.selectedKeys.delete(k);
  }
  if (shelfState.lastClickedIdx >= shelfState.items.length) {
    shelfState.lastClickedIdx = shelfState.items.length - 1;
  }
}

export function fmtSpeed(bps) {
  const v = Number(bps) || 0;
  if (shelfState.transferUnit === 'Mbps') {
    const mbps = (v * 8) / 1000000;
    return `${mbps >= 100 ? mbps.toFixed(1) : mbps.toFixed(2)} Mbps`;
  }
  if (v < 1024) return `${Math.round(v)} B/s`;
  if (v < 1024 * 1024) return `${(v / 1024).toFixed(1)} KB/s`;
  const mb = v / 1048576;
  return `${mb >= 100 ? mb.toFixed(1) : mb.toFixed(2)} MB/s`;
}

export function fmtDuration(sec) {
  const s = Math.max(0, Math.round(Number(sec) || 0));
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  const rem = s % 60;
  if (m < 60) return `${m}m ${rem}s`;
  const h = Math.floor(m / 60);
  return `${h}h ${m % 60}m`;
}

export function jobProgressPct(job) {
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

export function jobStatusMeta(status) {
  switch (status) {
    case 'running': return { label: '传输中', cls: 'running', icon: '⚡' };
    case 'paused': return { label: '已暂停', cls: 'paused', icon: '⏸' };
    case 'done': return { label: '已完成', cls: 'done', icon: '✅' };
    case 'canceled': return { label: '已取消', cls: 'canceled', icon: '⊘' };
    case 'error': return { label: '失败', cls: 'error', icon: '⚠️' };
    default: return { label: status || '排队中', cls: 'queued', icon: '⏳' };
  }
}

export function getActiveTransferCount() {
  return shelfState.transferJobs.filter((j) => j.status === 'running' || j.status === 'paused').length;
}

export function getActiveProgressItems() {
  const rows = [];
  const runningArchiveIds = new Set();

  // 1. Cloud archive (compress/extract) jobs across all cloud drives
  for (const j of shelfState.archiveJobs) {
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
  const localList = Array.isArray(shelfState.activeDriveContext.localTasks) ? shelfState.activeDriveContext.localTasks : [];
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
    if (shelfState.activeDriveContext.mountName) subParts.push(shelfState.activeDriveContext.mountName);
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
  for (const j of shelfState.transferJobs.slice(0, 8)) {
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

export function getActiveProgressCount() {
  const archiveActive = shelfState.archiveJobs.filter((j) => j.status === 'running').length;
  const localActive = Number(shelfState.activeDriveContext.activeLocalCount || 0);
  const crossActive = shelfState.transferJobs.filter((j) => j.status === 'running' || j.status === 'paused').length;
  return archiveActive + localActive + crossActive;
}

export function clampShelfIntoViewport() {
  if (!shelfState.shelfEl) return;
  const panel = shelfState.shelfEl.querySelector('.dock-panel');
  if (panel && shelfState.expanded) {
    const clamped = clampDockSize(shelfState.dockSize.width, shelfState.dockSize.height);
    panel.style.width = `${clamped.width}px`;
    panel.style.height = `${clamped.height}px`;
  }
  const rect = shelfState.shelfEl.getBoundingClientRect();
  if (!shelfState.expanded) {
    // 收起状态始终吸附在右侧边缘，纵向留出底部虚拟键盘与顶栏安全间距
    const minBottom = window.innerWidth <= 820 ? 108 : 24;
    const maxBottom = Math.max(minBottom, window.innerHeight - rect.height - 60);
    const saved = loadPosition();
    const rawBottom = parseFloat(shelfState.shelfEl.style.bottom);
    const curBottom = Number.isFinite(rawBottom) ? rawBottom : saved.bottom;
    shelfState.shelfEl.style.right = '0px';
    shelfState.shelfEl.style.bottom = `${Math.max(minBottom, Math.min(curBottom, maxBottom))}px`;
    return;
  }
  const maxRight = Math.max(8, window.innerWidth - rect.width - 8);
  const maxBottom = Math.max(8, window.innerHeight - rect.height - 8);
  const saved = loadPosition();
  const rawRight = parseFloat(shelfState.shelfEl.style.right);
  const curRight = (Number.isFinite(rawRight) && rawRight >= 8) ? rawRight : Math.max(8, saved.right || 12);
  const rawBottom = parseFloat(shelfState.shelfEl.style.bottom);
  const curBottom = Number.isFinite(rawBottom) ? rawBottom : (saved.bottom || 148);
  shelfState.shelfEl.style.right = `${Math.max(8, Math.min(curRight, maxRight))}px`;
  shelfState.shelfEl.style.bottom = `${Math.max(8, Math.min(curBottom, maxBottom))}px`;
}

export function ensureGhostEl() {
  if (shelfState.ghostEl && shelfState.ghostEl.isConnected) return shelfState.ghostEl;
  shelfState.ghostEl = document.createElement('div');
  shelfState.ghostEl.className = 'drive-shelf-ghost hidden';
  document.body.appendChild(shelfState.ghostEl);
  return shelfState.ghostEl;
}

export function ensureCaptureEl() {
  if (shelfState.captureEl && shelfState.captureEl.isConnected) return shelfState.captureEl;
  shelfState.captureEl = document.createElement('div');
  shelfState.captureEl.className = 'drive-shelf-capture hidden';
  document.body.appendChild(shelfState.captureEl);
  return shelfState.captureEl;
}

export function showGhost(text, x, y, isTouch = false) {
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

export function hideGhost() {
  if (shelfState.ghostEl) shelfState.ghostEl.classList.add('hidden');
}

export function jumpToDriveLocation(mountKey, dirPath = '/') {
  if (typeof mountKey === 'string' && mountKey.startsWith('ssh:')) {
    const hostId = mountKey.slice(4);
    try {
      window.dispatchEvent(new CustomEvent('omnipulse-open-ssh-files', {
        detail: { hostId, dirPath: dirPath || '/' },
      }));
    } catch {}
    navigateTo('terminal');
    return;
  }
  if (typeof shelfState.driveActionsHook.openMountAtPath === 'function') {
    shelfState.driveActionsHook.openMountAtPath(mountKey, dirPath);
    return;
  }
  const m = shelfState.mountsCache.find((x) => x.id === mountKey || x.mount_name === mountKey || x.node_id === mountKey);
  const base = `drive/${encodeURIComponent(m ? m.mount_name : mountKey)}`;
  const target = (dirPath && dirPath !== '/') ? `${base}?path=${encodeURIComponent(dirPath)}` : base;
  navigateTo(target);
}

export function notifyShelfSubscribers() {
  if (!shelfState.subscribers || shelfState.subscribers.size === 0) return;
  const snap = {
    items: shelfState.items,
    selectedKeys: [...shelfState.selectedKeys],
    transferMode: shelfState.transferMode,
    activeTransfers: getActiveTransferCount(),
    visible: shelfState.visible,
    expanded: shelfState.expanded,
  };
  for (const fn of shelfState.subscribers) {
    try { fn(snap); } catch {}
  }
}

export function sendDriveIframeAction(action, extra = {}) {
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

export function setUnderlyingHoverSuppressed(suppressed) {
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
