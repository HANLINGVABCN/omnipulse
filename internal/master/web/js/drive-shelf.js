import { toast } from './api.js?v=81';
import {
  clampShelfIntoViewport,
  getActiveTransferCount,
  hideGhost,
  loadPosition,
  setUnderlyingHoverSuppressed,
  shelfHooks,
  shelfState,
  showGhost,
} from './drive-shelf/state.js?v=113';
import { fetchArchiveJobs, fetchTransferJobs } from './drive-shelf/jobs.js?v=113';
import {
  addItemsToShelf,
  bindCrossTabSyncListeners,
  pullShelfFromServer,
  reloadLocalShelfFromStorage,
  scheduleShelfRemotePoll,
} from './drive-shelf/sync.js?v=113';
import {
  closeTransferCenterModal,
  openTransferCenterModal,
  renderTransferModal,
} from './drive-shelf/transfer-modal.js?v=113';
import { handleWindowMessage, isPointOverShelf } from './drive-shelf/drag-bridge.js?v=113';
import { updateShelfTabBadges } from './drive-shelf/dock-render.js?v=113';
import { renderShelf } from './drive-shelf/dock-events.js?v=113';

shelfHooks.renderShelf = renderShelf;
shelfHooks.updateShelfTabBadges = updateShelfTabBadges;
shelfHooks.renderTransferModal = renderTransferModal;
shelfHooks.openTransferCenterModal = openTransferCenterModal;
shelfHooks.closeTransferCenterModal = closeTransferCenterModal;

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
}
