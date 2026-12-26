import { api, toast } from '../api.js';
import {
  BOOKMARKS_KEY,
  RECENT_KEY,
  SHELF_META_KEY,
  SPEED_UNIT_KEY,
  STORAGE_KEY,
  SYNC_CHANNEL_NAME,
  itemKey,
  loadJSON,
  loadTransferUnit,
  normalizeShelfBookmarks,
  normalizeShelfItems,
  pruneSelectionForItems,
  saveJSON,
  shelfHooks,
  shelfState,
} from './state.js';
import {
  broadcastCrossTransfersToEmbed,
  broadcastShelfSync,
  fetchArchiveJobs,
  fetchTransferJobs,
} from './jobs.js';

export function applyExternalShelfState(nextItems, nextBookmarks, nextUpdatedAt, persistLocal = false) {
  const prevSig = JSON.stringify({ items: shelfState.items, bookmarks: shelfState.bookmarks });
  if (Array.isArray(nextItems)) {
    shelfState.items = normalizeShelfItems(nextItems);
    pruneSelectionForItems();
  }
  if (Array.isArray(nextBookmarks)) {
    shelfState.bookmarks = normalizeShelfBookmarks(nextBookmarks);
  }
  const ts = Number(nextUpdatedAt) || 0;
  if (ts > shelfState.shelfUpdatedAt) {
    shelfState.shelfUpdatedAt = ts;
  }
  if (persistLocal) {
    saveJSON(STORAGE_KEY, shelfState.items);
    saveJSON(BOOKMARKS_KEY, shelfState.bookmarks);
    saveJSON(SHELF_META_KEY, { updated_at: shelfState.shelfUpdatedAt });
  }
  const nextSig = JSON.stringify({ items: shelfState.items, bookmarks: shelfState.bookmarks });
  if (nextSig !== prevSig) {
    shelfHooks.renderShelf();
  }
}

export function schedulePushShelfToServer() {
  if (shelfState.shelfPushTimer) clearTimeout(shelfState.shelfPushTimer);
  shelfState.shelfPushTimer = setTimeout(() => {
    shelfState.shelfPushTimer = null;
    pushShelfToServer();
  }, 140);
}

export async function pushShelfToServer() {
  try {
    const res = await api('/api/drive/shelf', {
      method: 'PUT',
      json: {
        items: shelfState.items,
        bookmarks: shelfState.bookmarks,
        updated_at: shelfState.shelfUpdatedAt,
      },
      skipNavAbort: true,
    });
    if (!res || !res.ok) return;
    if (res.stale) {
      applyExternalShelfState(res.items, res.bookmarks, res.updated_at, true);
      broadcastShelfSync({
        type: 'shelf-updated',
        items: shelfState.items,
        bookmarks: shelfState.bookmarks,
        updated_at: shelfState.shelfUpdatedAt,
      });
      return;
    }
    const srvTs = Number(res.updated_at) || 0;
    if (srvTs > shelfState.shelfUpdatedAt) {
      shelfState.shelfUpdatedAt = srvTs;
      saveJSON(SHELF_META_KEY, { updated_at: shelfState.shelfUpdatedAt });
    }
  } catch {}
}

export async function pullShelfFromServer(initial = false) {
  if (shelfState.shelfPullInFlight) return;
  shelfState.shelfPullInFlight = true;
  try {
    const qs = (!initial && shelfState.shelfUpdatedAt > 0)
      ? `?since=${encodeURIComponent(String(shelfState.shelfUpdatedAt))}`
      : '';
    const res = await api(`/api/drive/shelf${qs}`, { skipNavAbort: true, timeoutMs: 8000 });
    if (!res || !res.ok || res.unchanged) return;
    const srvTs = Number(res.updated_at) || 0;
    if (srvTs > shelfState.shelfUpdatedAt) {
      applyExternalShelfState(res.items, res.bookmarks, srvTs, true);
      broadcastShelfSync({
        type: 'shelf-updated',
        items: shelfState.items,
        bookmarks: shelfState.bookmarks,
        updated_at: shelfState.shelfUpdatedAt,
      });
    } else if (initial && srvTs === 0 && (shelfState.items.length > 0 || shelfState.bookmarks.length > 0)) {
      if (shelfState.shelfUpdatedAt <= 0) {
        shelfState.shelfUpdatedAt = Date.now();
        saveJSON(SHELF_META_KEY, { updated_at: shelfState.shelfUpdatedAt });
      }
      schedulePushShelfToServer();
    }
  } catch {} finally {
    shelfState.shelfPullInFlight = false;
  }
}

export function reloadLocalShelfFromStorage() {
  const prevUnit = shelfState.transferUnit;
  const prevRecentSig = JSON.stringify(shelfState.recentDirs);
  const localMetaTs = Number(loadJSON(SHELF_META_KEY, {})?.updated_at || 0) || 0;
  const nextItems = normalizeShelfItems(loadJSON(STORAGE_KEY, []));
  const nextBookmarks = normalizeShelfBookmarks(loadJSON(BOOKMARKS_KEY, []));
  shelfState.recentDirs = loadJSON(RECENT_KEY, []).filter((x) => x && x.mount_id && x.path);
  shelfState.transferUnit = loadTransferUnit();
  const prevShelfSig = JSON.stringify({ items: shelfState.items, bookmarks: shelfState.bookmarks });
  applyExternalShelfState(nextItems, nextBookmarks, localMetaTs, false);
  if (
    JSON.stringify({ items: shelfState.items, bookmarks: shelfState.bookmarks }) === prevShelfSig &&
    (shelfState.transferUnit !== prevUnit || JSON.stringify(shelfState.recentDirs) !== prevRecentSig)
  ) {
    shelfHooks.renderShelf();
  }
}

export function scheduleShelfRemotePoll() {
  const hidden = typeof document !== 'undefined' && document.hidden;
  const wantMs = (!shelfState.visible || hidden)
    ? 0
    : (shelfState.expanded ? 15000 : 30000);
  if (wantMs === shelfState.shelfRemotePollMs && shelfState.shelfRemotePollTimer) return;
  if (shelfState.shelfRemotePollTimer) {
    clearInterval(shelfState.shelfRemotePollTimer);
    shelfState.shelfRemotePollTimer = null;
  }
  shelfState.shelfRemotePollMs = wantMs;
  if (wantMs > 0) {
    let pollTick = 0;
    shelfState.shelfRemotePollTimer = setInterval(() => {
      if (typeof document !== 'undefined' && document.hidden) {
        scheduleShelfRemotePoll();
        return;
      }
      pollTick += 1;
      pullShelfFromServer(false);
      // When no fast transfer poll is running, lightly check cross-device transfers
      // every tick on active transfers/progress tabs or every 2nd tick in background.
      if (shelfState.transferPollIntervalMs === 0) {
        const watchingTransfers = shelfState.expanded && (shelfState.activeTab === 'transfers' || shelfState.activeTab === 'progress');
        if (watchingTransfers || pollTick % 2 === 0) {
          fetchTransferJobs(true);
        }
      }
    }, wantMs);
  }
}

export function saveItems() {
  shelfState.shelfUpdatedAt = Math.max(Date.now(), shelfState.shelfUpdatedAt + 1);
  saveJSON(STORAGE_KEY, shelfState.items);
  saveJSON(BOOKMARKS_KEY, shelfState.bookmarks);
  saveJSON(SHELF_META_KEY, { updated_at: shelfState.shelfUpdatedAt });
  broadcastShelfSync({
    type: 'shelf-updated',
    items: shelfState.items,
    bookmarks: shelfState.bookmarks,
    updated_at: shelfState.shelfUpdatedAt,
  });
  schedulePushShelfToServer();
}

export function saveBookmarks() {
  shelfState.shelfUpdatedAt = Math.max(Date.now(), shelfState.shelfUpdatedAt + 1);
  saveJSON(BOOKMARKS_KEY, shelfState.bookmarks);
  saveJSON(SHELF_META_KEY, { updated_at: shelfState.shelfUpdatedAt });
  broadcastShelfSync({
    type: 'shelf-updated',
    items: shelfState.items,
    bookmarks: shelfState.bookmarks,
    updated_at: shelfState.shelfUpdatedAt,
  });
  schedulePushShelfToServer();
}

export function addItemsToShelf(incoming) {
  if (!Array.isArray(incoming) || incoming.length === 0) return 0;
  const existing = new Set(shelfState.items.map(itemKey));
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
      shelfState.items.unshift(it);
      existing.add(k);
      added++;
    }
  }
  if (added > 0) {
    saveItems();
    shelfHooks.renderShelf();
  }
  if (shelfState.shelfEl) {
    shelfState.shelfEl.classList.remove('shelf-pulse');
    void shelfState.shelfEl.offsetWidth;
    shelfState.shelfEl.classList.add('shelf-pulse');
  }
  return added;
}

export function syncMovedBasketItems(job) {
  if (!job || job.mode !== 'move' || job.status !== 'done' || !Array.isArray(job.files) || !job.files.length) {
    return;
  }
  const norm = (p) => '/' + String(p || '').replace(/^\/+/, '').replace(/\/+$/, '');
  const movedMap = new Map();
  for (const f of job.files) {
    if (!f || f.status !== 'done' || !f.src_mount_id || !f.src_path || !f.dst_path) continue;
    movedMap.set(`${f.src_mount_id}::${norm(f.src_path)}`, {
      destMountId: job.dest_mount_id || f.src_mount_id,
      destMountName: job.dest_name || job.dest_mount_id || f.src_mount_id,
      dstPath: norm(f.dst_path),
      name: String(f.dst_path).replace(/\/+$/, '').split('/').filter(Boolean).pop() || f.name,
    });
  }
  if (!movedMap.size) return;

  let changed = false;
  const nextItems = [];
  const seen = new Set();
  for (const it of shelfState.items) {
    const oldKey = itemKey(it);
    const lookup = `${it.mount_id}::${norm(it.path)}`;
    const mv = movedMap.get(lookup);
    let updated = it;
    if (mv) {
      changed = true;
      updated = {
        ...it,
        mount_id: mv.destMountId,
        mount_name: mv.destMountName,
        kind: mv.destMountId.startsWith('ssh:') ? 'ssh' : it.kind,
        path: mv.dstPath,
        name: mv.name || it.name,
      };
      if (shelfState.selectedKeys.has(oldKey)) {
        shelfState.selectedKeys.delete(oldKey);
        shelfState.selectedKeys.add(itemKey(updated));
      }
    }
    const nk = itemKey(updated);
    if (!seen.has(nk)) {
      seen.add(nk);
      nextItems.push(updated);
    }
  }
  if (changed) {
    shelfState.items = nextItems;
    saveItems();
    shelfHooks.renderShelf();
  }
}

export function removeItemByKey(key) {
  shelfState.items = shelfState.items.filter((it) => itemKey(it) !== key);
  shelfState.selectedKeys.delete(key);
  saveItems();
  shelfHooks.renderShelf();
}

export function clearAllItems() {
  // Strictly clears staged basket references ONLY — never interrupts any running transfer!
  shelfState.items = [];
  shelfState.selectedKeys.clear();
  shelfState.lastClickedIdx = -1;
  saveItems();
  shelfHooks.renderShelf();
  const running = shelfState.transferJobs.filter((j) => j.status === 'running' || j.status === 'paused').length;
  toast(running > 0 ? `中转篮已清空（${running} 个进行中的传输不受影响）` : '中转篮已清空', 'info');
}

export function addBookmark(mountId, mountName, dirPath) {
  if (!mountId) return toast('请先打开一台机器或云盘目录', 'info');
  const p = dirPath || '/';
  const key = `${mountId}::${p}`;
  if (shelfState.bookmarks.some((b) => `${b.mount_id}::${b.path}` === key)) {
    toast('当前目录已在收藏夹中', 'info');
    return;
  }
  shelfState.bookmarks.unshift({ mount_id: mountId, mount_name: mountName || mountId, path: p, created_at: Date.now() });
  if (shelfState.bookmarks.length > 24) shelfState.bookmarks = shelfState.bookmarks.slice(0, 24);
  saveBookmarks();
  toast(`已收藏「${mountName}:${p}」`, 'ok');
  shelfHooks.renderShelf();
}

export function removeBookmark(idx) {
  shelfState.bookmarks.splice(idx, 1);
  saveBookmarks();
  shelfHooks.renderShelf();
}

export function recordRecentDir(mountId, mountName, dirPath) {
  if (!mountId || !dirPath) return;
  const key = `${mountId}::${dirPath}`;
  shelfState.recentDirs = shelfState.recentDirs.filter((r) => `${r.mount_id}::${r.path}` !== key);
  shelfState.recentDirs.unshift({ mount_id: mountId, mount_name: mountName || mountId, path: dirPath, visited_at: Date.now() });
  if (shelfState.recentDirs.length > 8) shelfState.recentDirs = shelfState.recentDirs.slice(0, 8);
  saveJSON(RECENT_KEY, shelfState.recentDirs);
}

export function bindCrossTabSyncListeners() {
  if (shelfState.shelfGlobalListenersBound) return;
  shelfState.shelfGlobalListenersBound = true;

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
      if (shelfState.transferModalOpen) shelfHooks.renderTransferModal();
    }
  });

  // 2. BroadcastChannel: instant sync for basket, transfer progress wake-ups, and destination folder auto-reload
  if (typeof BroadcastChannel !== 'undefined') {
    try {
      shelfState.shelfSyncChannel = new BroadcastChannel(SYNC_CHANNEL_NAME);
      shelfState.shelfSyncChannel.onmessage = (ev) => {
        const msg = ev && ev.data;
        if (!msg || typeof msg !== 'object') return;
        if (msg.type === 'shelf-updated') {
          applyExternalShelfState(msg.items, msg.bookmarks, msg.updated_at, false);
        } else if (msg.type === 'transfer-updated') {
          fetchTransferJobs(true);
        } else if (msg.type === 'transfer-completed') {
          fetchTransferJobs(true);
          const ids = Array.isArray(msg.destMountIds) ? msg.destMountIds : [];
          if (shelfState.activeDriveContext.mountId && ids.includes(shelfState.activeDriveContext.mountId)) {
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
          if (msg.mountId && shelfState.activeDriveContext.mountId === msg.mountId) {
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
    if (shelfState.visible) {
      pullShelfFromServer(false);
      fetchTransferJobs(true);
      fetchArchiveJobs(true);
    }
    scheduleShelfRemotePoll();
  };
  document.addEventListener('visibilitychange', onResume);
  window.addEventListener('focus', onResume);
}
