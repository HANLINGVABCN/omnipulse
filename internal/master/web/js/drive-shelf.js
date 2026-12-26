import { toast } from './api.js';
import {
  clampShelfIntoViewport,
  getActiveTransferCount,
  hideGhost,
  itemKey,
  loadPosition,
  notifyShelfSubscribers,
  setUnderlyingHoverSuppressed,
  shelfHooks,
  shelfState,
  showGhost,
} from './drive-shelf/state.js';
import { fetchArchiveJobs, fetchTransferJobs, startCrossDriveTransfer } from './drive-shelf/jobs.js';
import {
  addBookmark,
  addItemsToShelf,
  bindCrossTabSyncListeners,
  pullShelfFromServer,
  reloadLocalShelfFromStorage,
  scheduleShelfRemotePoll,
  syncMovedBasketItems,
} from './drive-shelf/sync.js';
import {
  closeTransferCenterModal,
  openTransferCenterModal,
  renderTransferModal,
} from './drive-shelf/transfer-modal.js';
import { handleWindowMessage, isPointOverShelf } from './drive-shelf/drag-bridge.js';
import { updateShelfTabBadges } from './drive-shelf/dock-render.js';
import { renderShelf } from './drive-shelf/dock-events.js';

shelfHooks.renderShelf = renderShelf;
shelfHooks.updateShelfTabBadges = updateShelfTabBadges;
shelfHooks.renderTransferModal = renderTransferModal;
shelfHooks.openTransferCenterModal = openTransferCenterModal;
shelfHooks.closeTransferCenterModal = closeTransferCenterModal;
shelfHooks.syncMovedBasketItems = syncMovedBasketItems;

export { closeTransferCenterModal, getActiveTransferCount, openTransferCenterModal };

export function registerDriveDockHooks(hooks = {}) {
  shelfState.driveActionsHook = { ...shelfState.driveActionsHook, ...hooks };
}

export function updateDriveDockMounts(mounts) {
  if (Array.isArray(mounts)) {
    shelfState.mountsCache = mounts;
    if (shelfState.expanded && (shelfState.activeTab === 'progress' || shelfState.activeTab === 'tools')) {
      renderShelf();
    }
  }
}

export function clearActiveDriveContext() {
  shelfState.activeDriveContext = {
    mountId: '',
    mountName: '',
    curPath: '/',
    selectedCount: 0,
    activeLocalCount: 0,
    localBps: 0,
    localTasks: [],
  };
  if (!shelfState.expanded || shelfState.activeTab === 'progress' || shelfState.activeTab === 'tools') renderShelf();
  else updateShelfTabBadges();
}

export function initDriveShelf() {
  bindCrossTabSyncListeners();
  if (shelfState.shelfEl && shelfState.shelfEl.isConnected) return;
  shelfState.shelfEl = document.createElement('div');
  shelfState.shelfEl.id = 'opDriveShelf';
  shelfState.shelfEl.className = 'drive-shelf collapsed hidden';
  const pos = loadPosition();
  shelfState.shelfEl.style.right = `${pos.right}px`;
  shelfState.shelfEl.style.bottom = `${pos.bottom}px`;
  document.body.appendChild(shelfState.shelfEl);

  shelfState.shelfEl.addEventListener('mouseenter', () => setUnderlyingHoverSuppressed(true));
  shelfState.shelfEl.addEventListener('mouseleave', () => {
    if (!shelfState.inboundDrag) setUnderlyingHoverSuppressed(false);
  });
  shelfState.shelfEl.addEventListener('mousedown', () => setUnderlyingHoverSuppressed(true), true);

  // Native HTML5 Drag-and-Drop receiver on #opDriveShelf (accepts files dragged from SSH FileManager rows & clipboard)
  const isNativeShelfDrag = (dt) => {
    if (!dt || !dt.types) return false;
    const types = Array.from(dt.types);
    return (
      types.includes('application/x-omnipulse-shelf-items') ||
      types.includes('application/x-sp-fm-rows') ||
      types.includes('application/x-sp-clip-item') ||
      types.includes('application/x-sp-clip-items')
    );
  };
  const extractNativeShelfItems = (dt) => {
    if (!dt) return [];
    const direct = dt.getData('application/x-omnipulse-shelf-items');
    if (direct) {
      try {
        const arr = JSON.parse(direct);
        if (Array.isArray(arr) && arr.length) return arr;
      } catch {}
    }
    const mapSSH = (arr, fallbackHost = '') =>
      (arr || [])
        .filter((x) => x && (x.host || fallbackHost) && x.path)
        .map((x) => {
          const hid = x.host || fallbackHost;
          return {
            mount_id: `ssh:${hid}`,
            mount_name: `SSH:${x.hostName || hid}`,
            kind: 'ssh',
            path: x.path,
            name: x.name || String(x.path).replace(/\/+$/, '').split('/').pop() || x.path,
            is_dir: x.type === 'd' || !!x.is_dir,
            size: Number(x.size) || 0,
          };
        });
    const rowsRaw = dt.getData('application/x-sp-fm-rows');
    if (rowsRaw) {
      try {
        const payload = JSON.parse(rowsRaw);
        if (payload && Array.isArray(payload.items)) return mapSSH(payload.items, payload.host || '');
      } catch {}
    }
    const clipBatchRaw = dt.getData('application/x-sp-clip-items');
    if (clipBatchRaw) {
      try {
        const arr = JSON.parse(clipBatchRaw);
        if (Array.isArray(arr)) return mapSSH(arr);
      } catch {}
    }
    const clipRaw = dt.getData('application/x-sp-clip-item');
    if (clipRaw) {
      try {
        const it = JSON.parse(clipRaw);
        if (it && it.host && it.path) return mapSSH([it]);
      } catch {}
    }
    return [];
  };

  let htmlDragDepth = 0;
  window.addEventListener('omnipulse-shelf-native-drag', (ev) => {
    if (!shelfState.shelfEl || !shelfState.visible) return;
    if (ev.detail?.active) {
      shelfState.shelfEl.classList.add('shelf-drop-ready');
    } else {
      htmlDragDepth = 0;
      shelfState.shelfEl.classList.remove('shelf-drop-ready', 'shelf-drop-hot');
    }
  });
  window.addEventListener('dragstart', (ev) => {
    if (!shelfState.shelfEl || !shelfState.visible) return;
    if (isNativeShelfDrag(ev.dataTransfer)) {
      shelfState.shelfEl.classList.add('shelf-drop-ready');
    }
  }, false);
  window.addEventListener('dragend', () => {
    htmlDragDepth = 0;
    if (shelfState.shelfEl) {
      shelfState.shelfEl.classList.remove('shelf-drop-ready', 'shelf-drop-hot');
    }
  }, true);

  shelfState.shelfEl.addEventListener('dragenter', (ev) => {
    if (!isNativeShelfDrag(ev.dataTransfer)) return;
    ev.preventDefault();
    htmlDragDepth += 1;
    shelfState.shelfEl.classList.add('shelf-drop-ready', 'shelf-drop-hot');
  });
  shelfState.shelfEl.addEventListener('dragover', (ev) => {
    if (!isNativeShelfDrag(ev.dataTransfer)) return;
    ev.preventDefault();
    ev.dataTransfer.dropEffect = 'copy';
    shelfState.shelfEl.classList.add('shelf-drop-ready', 'shelf-drop-hot');
  });
  shelfState.shelfEl.addEventListener('dragleave', (ev) => {
    if (!isNativeShelfDrag(ev.dataTransfer)) return;
    htmlDragDepth = Math.max(0, htmlDragDepth - 1);
    if (htmlDragDepth === 0 || !shelfState.shelfEl.contains(ev.relatedTarget)) {
      htmlDragDepth = 0;
      shelfState.shelfEl.classList.remove('shelf-drop-hot');
    }
  });
  shelfState.shelfEl.addEventListener('drop', (ev) => {
    if (!isNativeShelfDrag(ev.dataTransfer)) return;
    ev.preventDefault();
    ev.stopPropagation();
    htmlDragDepth = 0;
    shelfState.shelfEl.classList.remove('shelf-drop-ready', 'shelf-drop-hot');
    const items = extractNativeShelfItems(ev.dataTransfer);
    if (!items.length) return;
    const added = addItemsToShelf(items);
    if (shelfState.expanded && shelfState.activeTab !== 'basket') {
      shelfState.activeTab = 'basket';
      renderShelf();
    }
    if (added > 0) toast(`🧺 已放入中转篮（+${added} 项）`, 'ok');
    else toast('所选项目已在中转篮中', 'info');
  });

  window.addEventListener('message', handleWindowMessage);
  window.addEventListener('resize', clampShelfIntoViewport);
  window.addEventListener('keydown', (ev) => {
    if (ev.key === 'Escape' && shelfState.transferModalOpen) closeTransferCenterModal();
  });

  window.addEventListener('mousemove', (ev) => {
    if (!shelfState.inboundDrag) return;
    const overShelf = isPointOverShelf(ev.clientX, ev.clientY, 20);
    const baseLbl = shelfState.inboundDrag.items.length === 1
      ? `${shelfState.inboundDrag.items[0].is_dir ? '📁' : '📄'} ${shelfState.inboundDrag.items[0].name}`
      : `📦 ${shelfState.inboundDrag.items.length} 个项目`;
    showGhost(overShelf ? `🧺 放入中转篮 · ${baseLbl}` : baseLbl, ev.clientX, ev.clientY);
    const fr = document.querySelector('iframe[data-embed-frame="drive"]');
    if (fr && fr.contentWindow) {
      try { fr.contentWindow.postMessage({ type: 'omnipulse-local-drop-clear' }, window.location.origin); } catch {}
    }
    if (shelfState.shelfEl) {
      shelfState.shelfEl.classList.toggle('shelf-drop-hot', overShelf);
    }
  }, true);
  window.addEventListener('mouseup', (ev) => {
    if (!shelfState.inboundDrag) return;
    const dragged = shelfState.inboundDrag.items;
    shelfState.inboundDrag = null;
    hideGhost();
    const fr = document.querySelector('iframe[data-embed-frame="drive"]');
    if (fr && fr.contentWindow) {
      try { fr.contentWindow.postMessage({ type: 'omnipulse-local-drop-clear' }, window.location.origin); } catch {}
    }
    const hit = isPointOverShelf(ev.clientX, ev.clientY, 20);
    if (shelfState.shelfEl) shelfState.shelfEl.classList.remove('shelf-drop-ready', 'shelf-drop-hot');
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
  shelfState.visible = !!show;
  if (shelfState.shelfEl) {
    shelfState.shelfEl.classList.toggle('hidden', !shelfState.visible);
    if (shelfState.visible) {
      clampShelfIntoViewport();
      reloadLocalShelfFromStorage();
      pullShelfFromServer(false);
      fetchTransferJobs(true);
      fetchArchiveJobs(true);
    }
  }
  scheduleShelfRemotePoll();
  notifyShelfSubscribers();
}

export function setSSHDriveContext(ctx) {
  shelfState.sshContext = ctx && ctx.hostId ? ctx : null;
  if (shelfState.expanded && shelfState.activeTab === 'tools') {
    renderShelf();
  }
}

export function clearSSHDriveContext() {
  shelfState.sshContext = null;
  if (shelfState.expanded && shelfState.activeTab === 'tools') {
    renderShelf();
  }
}

// Unified browser-level bridge so the native SSH Workbench (File Manager) can interact with Drive Shelf seamlessly
if (typeof window !== 'undefined') {
  window.__omnipulseDriveShelf = {
    getState() {
      return {
        items: shelfState.items,
        selectedKeys: [...shelfState.selectedKeys],
        transferMode: shelfState.transferMode,
        activeTransfers: getActiveTransferCount(),
        visible: shelfState.visible,
        expanded: shelfState.expanded,
      };
    },
    subscribe(fn) {
      if (typeof fn !== 'function') return () => {};
      shelfState.subscribers.add(fn);
      return () => shelfState.subscribers.delete(fn);
    },
    addItems(items) {
      initDriveShelf();
      const added = addItemsToShelf(items);
      return added;
    },
    transferFromShelf(target, mode) {
      initDriveShelf();
      if (!shelfState.items.length) {
        toast('中转篮为空，请先从网盘或 SSH 主机放入文件', 'info');
        return Promise.resolve();
      }
      const chosen = shelfState.selectedKeys.size > 0
        ? shelfState.items.filter((it) => shelfState.selectedKeys.has(itemKey(it)))
        : [...shelfState.items];
      if (!chosen.length) return Promise.resolve();
      return startCrossDriveTransfer(chosen, target, mode || shelfState.transferMode);
    },
    transferItems(items, target, mode = 'copy') {
      initDriveShelf();
      return startCrossDriveTransfer(items, target, mode);
    },
    addBookmark(mountId, mountName, dirPath) {
      initDriveShelf();
      addBookmark(mountId, mountName, dirPath);
    },
    setSSHContext(ctx) {
      setSSHDriveContext(ctx);
    },
    clearSSHContext() {
      clearSSHDriveContext();
    },
    openShelf(tab = 'basket') {
      initDriveShelf();
      shelfState.visible = true;
      shelfState.expanded = true;
      shelfState.activeTab = tab;
      if (tab === 'transfers') fetchTransferJobs(true);
      else if (tab === 'progress') { fetchArchiveJobs(true); fetchTransferJobs(true); }
      else pullShelfFromServer(false);
      renderShelf();
    },
    openTransferCenter() {
      initDriveShelf();
      openTransferCenterModal();
    },
    beginNativeDragToShelf(items, px, py) {
      initDriveShelf();
      if (!Array.isArray(items) || !items.length) return;
      shelfState.inboundDrag = { items, isTouch: false, native: true };
      const overShelf = isPointOverShelf(px, py, 24);
      const baseLbl = items.length === 1
        ? `${items[0].is_dir ? '📁' : '📄'} ${items[0].name}`
        : `📦 ${items.length} 个项目`;
      showGhost(overShelf ? `🧺 放入中转篮 · ${baseLbl}` : baseLbl, px, py);
      if (shelfState.shelfEl) {
        shelfState.shelfEl.classList.add('shelf-drop-ready');
        shelfState.shelfEl.classList.toggle('shelf-drop-hot', overShelf);
      }
    },
  };
}
