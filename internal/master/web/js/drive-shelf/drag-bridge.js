import { toast } from '../api.js';
import {
  SPEED_UNIT_KEY,
  hideGhost,
  jumpToDriveLocation,
  saveJSON,
  setUnderlyingHoverSuppressed,
  shelfHooks,
  shelfState,
  showGhost,
} from './state.js';
import {
  broadcastCrossTransfersToEmbed,
  broadcastShelfSync,
  fetchArchiveJobs,
  fetchTransferJobs,
  runTransferAction,
  scheduleArchivePoll,
  scheduleTransferPoll,
  startCrossDriveTransfer,
} from './jobs.js';
import { addItemsToShelf, recordRecentDir } from './sync.js';
import { openTransferCenterModal, renderTransferModal } from './transfer-modal.js';

export function isPointOverShelf(x, y, pad = 16) {
  if (!shelfState.shelfEl || shelfState.shelfEl.classList.contains('hidden')) return false;
  const r = shelfState.shelfEl.getBoundingClientRect();
  return x >= r.left - pad && x <= r.right + pad && y >= r.top - pad && y <= r.bottom + pad;
}

export function clearOutboundHover() {
  shelfState.outboundDropTarget = null;
  if (shelfState.lastHotRootEl) {
    shelfState.lastHotRootEl.classList.remove('drive-drop-hot');
    shelfState.lastHotRootEl = null;
  }
  const fr = document.querySelector('iframe[data-embed-frame="drive"]');
  if (fr && fr.contentWindow) {
    try {
      fr.contentWindow.postMessage({ type: 'omnipulse-shelf-drop-hover', active: false }, window.location.origin);
    } catch {}
  }
}

export function updateOutboundHover(px, py, count, allowOverShelf = false, mode = shelfState.transferMode) {
  if (!allowOverShelf && isPointOverShelf(px, py, 0)) {
    clearOutboundHover();
    return;
  }

  // Case A: Quick-Switcher Drive Tab, Root directory drive tile/row, OR Native SSH File Manager drop zone / folder row
  if (shelfState.captureEl) shelfState.captureEl.classList.add('hidden');
  const hit = document.elementFromPoint(px, py);
  if (shelfState.captureEl) shelfState.captureEl.classList.remove('hidden');
  const mountEl = hit && hit.closest ? hit.closest('[data-mount-id]') : null;
  if (mountEl) {
    const fr = document.querySelector('iframe[data-embed-frame="drive"]');
    if (fr && fr.contentWindow) {
      try { fr.contentWindow.postMessage({ type: 'omnipulse-shelf-drop-hover', active: false }, window.location.origin); } catch {}
    }
    if (shelfState.lastHotRootEl && shelfState.lastHotRootEl !== mountEl) {
      shelfState.lastHotRootEl.classList.remove('drive-drop-hot');
    }
    shelfState.lastHotRootEl = mountEl;
    mountEl.classList.add('drive-drop-hot');
    const destDir = mountEl.dataset.destDir || '/';
    shelfState.outboundDropTarget = {
      mountId: mountEl.dataset.mountId,
      mountName: mountEl.dataset.mountName || mountEl.dataset.mountId,
      destDir,
      isRootTile: !mountEl.dataset.destDir,
    };
    return;
  }

  if (shelfState.lastHotRootEl) {
    shelfState.lastHotRootEl.classList.remove('drive-drop-hot');
    shelfState.lastHotRootEl = null;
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
  shelfState.outboundDropTarget = null;
}

export function handleWindowMessage(e) {
  if (e.origin !== window.location.origin || !e.data) return;
  const msg = e.data;
  const fr = document.querySelector('iframe[data-embed-frame="drive"]');

  if (msg.type === 'omnipulse-open-transfer-center') {
    openTransferCenterModal();
    return;
  }

  if (msg.type === 'omnipulse-cross-transfers-request') {
    shelfState.embedCrossTabOpen = msg.open !== undefined ? !!msg.open : shelfState.embedCrossTabOpen;
    broadcastCrossTransfersToEmbed();
    if (msg.refresh || shelfState.embedCrossTabOpen) {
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
    if (nextUnit !== shelfState.transferUnit) {
      shelfState.transferUnit = nextUnit;
      saveJSON(SPEED_UNIT_KEY, shelfState.transferUnit);
      if (shelfState.expanded && shelfState.activeTab === 'transfers') shelfHooks.renderShelf();
      if (shelfState.transferModalOpen) renderTransferModal();
    }
    return;
  }

  if (msg.type === 'omnipulse-archive-job-update') {
    if (msg.job && msg.job.id) {
      const idx = shelfState.archiveJobs.findIndex((j) => j.id === msg.job.id);
      if (idx >= 0) shelfState.archiveJobs[idx] = msg.job;
      else shelfState.archiveJobs.unshift(msg.job);
      if (msg.job.status === 'running') shelfState.prevRunningArchiveIds.add(msg.job.id);
    }
    fetchArchiveJobs(true);
    scheduleArchivePoll();
    broadcastShelfSync({ type: 'archive-updated' });
    if (shelfState.visible) {
      if (!shelfState.expanded || shelfState.activeTab === 'progress') shelfHooks.renderShelf();
      else shelfHooks.updateShelfTabBadges();
    }
    return;
  }

  if (msg.type === 'omnipulse-drive-state') {
    const prevKey = `${shelfState.activeDriveContext.mountId}::${shelfState.activeDriveContext.curPath}`;
    shelfState.activeDriveContext = {
      mountId: msg.mountId || shelfState.activeDriveContext.mountId,
      mountName: msg.mountName || shelfState.activeDriveContext.mountName,
      curPath: msg.curPath || '/',
      selectedCount: Number(msg.selectedCount) || 0,
      activeLocalCount: Number(msg.activeLocalCount) || 0,
      localBps: Number(msg.localBps) || 0,
      localTasks: Array.isArray(msg.localTasks) ? msg.localTasks : (shelfState.activeDriveContext.localTasks || []),
    };
    const nextKey = `${shelfState.activeDriveContext.mountId}::${shelfState.activeDriveContext.curPath}`;
    if (shelfState.activeDriveContext.mountId && nextKey !== prevKey) {
      recordRecentDir(shelfState.activeDriveContext.mountId, shelfState.activeDriveContext.mountName, shelfState.activeDriveContext.curPath);
    }
    if (!shelfState.expanded || shelfState.activeTab === 'transfers' || shelfState.activeTab === 'tools' || shelfState.activeTab === 'progress') {
      shelfHooks.renderShelf();
    } else {
      shelfHooks.updateShelfTabBadges();
    }
    return;
  }

  if (msg.type === 'omnipulse-shelf-drop-target') {
    shelfState.outboundDropTarget = {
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
    if (!shelfState.pendingPasteItems || !shelfState.pendingPasteItems.length) return;
    if (msg.reqId && shelfState.pendingPasteReqId && msg.reqId !== shelfState.pendingPasteReqId) return;
    const toCopy = shelfState.pendingPasteItems;
    const mode = shelfState.pendingPasteMode || 'copy';
    shelfState.pendingPasteItems = null;
    shelfState.pendingPasteReqId = '';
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
    shelfState.inboundDrag = { items: msg.items, isTouch };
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
    if (shelfState.shelfEl) {
      shelfState.shelfEl.classList.add('shelf-drop-ready');
      shelfState.shelfEl.classList.toggle('shelf-drop-hot', overShelf);
    }
    return;
  }

  if (msg.type === 'omnipulse-shelf-drag-move') {
    if (!shelfState.inboundDrag || !fr) return;
    const isTouch = !!msg.isTouch || !!shelfState.inboundDrag.isTouch;
    const r = fr.getBoundingClientRect();
    const px = r.left + Number(msg.clientX || 0);
    const py = r.top + Number(msg.clientY || 0);
    const shelfPad = msg.localDropDest ? 0 : (isTouch ? 34 : 20);
    const overShelf = isPointOverShelf(px, py, shelfPad);
    const baseLbl = shelfState.inboundDrag.items.length === 1
      ? `${shelfState.inboundDrag.items[0].is_dir ? '📁' : '📄'} ${shelfState.inboundDrag.items[0].name}`
      : `📦 ${shelfState.inboundDrag.items.length} 个项目`;
    const lbl = overShelf
      ? `🧺 放入中转篮 · ${baseLbl}`
      : (msg.localDropLabel ? `📁 移动到「${msg.localDropLabel}」· ${baseLbl}` : baseLbl);
    showGhost(lbl, px, py, isTouch);
    if (overShelf && fr.contentWindow) {
      try { fr.contentWindow.postMessage({ type: 'omnipulse-local-drop-clear' }, window.location.origin); } catch {}
    }
    if (shelfState.shelfEl) {
      shelfState.shelfEl.classList.toggle('shelf-drop-hot', overShelf);
    }
    return;
  }

  if (msg.type === 'omnipulse-shelf-drag-end') {
    if (!shelfState.inboundDrag || !fr) return;
    const isTouch = !!msg.isTouch || !!shelfState.inboundDrag.isTouch;
    const dragged = shelfState.inboundDrag.items;
    shelfState.inboundDrag = null;
    hideGhost();
    const r = fr.getBoundingClientRect();
    const px = r.left + Number(msg.clientX || 0);
    const py = r.top + Number(msg.clientY || 0);
    const shelfPad = msg.localDropDest ? 0 : (isTouch ? 34 : 20);
    const hit = isPointOverShelf(px, py, shelfPad);
    if (shelfState.shelfEl) shelfState.shelfEl.classList.remove('shelf-drop-ready', 'shelf-drop-hot');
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
    shelfState.inboundDrag = null;
    hideGhost();
    if (shelfState.shelfEl) shelfState.shelfEl.classList.remove('shelf-drop-ready', 'shelf-drop-hot');
  }
}
