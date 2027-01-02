import { copyText, toast } from '../api.js';
import {
  DEFAULT_DOCK_HEIGHT,
  DEFAULT_DOCK_WIDTH,
  MIN_DOCK_HEIGHT,
  MIN_DOCK_WIDTH,
  SPEED_UNIT_KEY,
  clampShelfIntoViewport,
  ensureCaptureEl,
  hideGhost,
  itemKey,
  jumpToDriveLocation,
  loadPosition,
  notifyShelfSubscribers,
  saveDockSize,
  saveJSON,
  savePosition,
  sendDriveIframeAction,
  shelfHooks,
  shelfState,
  showGhost,
} from './state.js';
import {
  broadcastCrossTransfersToEmbed,
  fetchArchiveJobs,
  fetchTransferJobs,
  runArchiveJobAction,
  runTransferAction,
  scheduleArchivePoll,
  startCrossDriveTransfer,
} from './jobs.js';
import {
  addItemsToShelf,
  clearAllItems,
  pullShelfFromServer,
  removeItemByKey,
  scheduleShelfRemotePoll,
} from './sync.js';
import { openTransferCenterModal } from './transfer-modal.js';
import { clearOutboundHover, isPointOverShelf, updateOutboundHover } from './drag-bridge.js';
import { buildCollapsedDockHTML, buildExpandedDockHTML, syncShelfSelectionDOM } from './dock-render.js';

export function attachWindowRepositionDrag(handleEl, onPureClick) {
  if (!handleEl) return;

  const beginDrag = (startX, startY, isTouch, pureClickTarget) => {
    const isEdgeDock = !shelfState.expanded;
    const savedPos = loadPosition();
    const initRight = parseFloat(shelfState.shelfEl.style.right) || savedPos.right || 12;
    const initBottom = parseFloat(shelfState.shelfEl.style.bottom) || savedPos.bottom || 148;
    let moved = false;

    const applyMove = (cx, cy) => {
      const dx = cx - startX;
      const dy = cy - startY;
      if (!moved && Math.hypot(dx, dy) < (isTouch ? 8 : 6)) return false;
      moved = true;
      const rect = shelfState.shelfEl.getBoundingClientRect();
      if (isEdgeDock) {
        const minBottom = window.innerWidth <= 820 ? 24 : 20;
        const maxBottom = Math.max(minBottom, window.innerHeight - rect.height - 56);
        shelfState.shelfEl.style.right = '0px';
        shelfState.shelfEl.style.bottom = `${Math.max(minBottom, Math.min(initBottom - dy, maxBottom))}px`;
      } else {
        const maxRight = Math.max(8, window.innerWidth - rect.width - 8);
        const maxBottom = Math.max(8, window.innerHeight - rect.height - 8);
        shelfState.shelfEl.style.right = `${Math.max(8, Math.min(initRight - dx, maxRight))}px`;
        shelfState.shelfEl.style.bottom = `${Math.max(8, Math.min(initBottom - dy, maxBottom))}px`;
      }
      return true;
    };

    const finish = () => {
      if (moved) {
        const nextBottom = parseFloat(shelfState.shelfEl.style.bottom) || 148;
        const nextRight = isEdgeDock ? (savedPos.right || 12) : (parseFloat(shelfState.shelfEl.style.right) || 12);
        savePosition(nextRight, nextBottom);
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
      shelfState.lastTouchHandledAt = Date.now();
      if (moved) ev.preventDefault();
      finish();
    };
    window.addEventListener('touchmove', onTouchMove, { capture: true, passive: false });
    window.addEventListener('touchend', onTouchEnd, { capture: true, passive: false });
    window.addEventListener('touchcancel', onTouchEnd, true);
  };

  handleEl.addEventListener('mousedown', (e) => {
    if (Date.now() - shelfState.lastTouchHandledAt < 500) return;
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

export function bindCollapsedEvents() {
  const pill = shelfState.shelfEl.querySelector('#shelfPill');
  attachWindowRepositionDrag(pill, () => {
    const hasRunning = shelfState.transferJobs.some((j) => j.status === 'running' || j.status === 'paused');
    if (hasRunning && shelfState.items.length === 0) {
      shelfState.activeTab = 'transfers';
      fetchTransferJobs(true);
    } else {
      shelfState.activeTab = 'basket';
      pullShelfFromServer(false);
    }
    shelfState.expanded = true;
    scheduleShelfRemotePoll();
    renderShelf();
  });
}

export function bindDockResizeHandles() {
  const panel = shelfState.shelfEl?.querySelector('.dock-panel');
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
      panel.style.width = `${shelfState.dockSize.width}px`;
      panel.style.height = `${shelfState.dockSize.height}px`;
      clampShelfIntoViewport();
    };

    const startResize = (startX, startY, isTouch) => {
      const rect = panel.getBoundingClientRect();
      const initW = rect.width;
      const initH = rect.height;
      const initRight = parseFloat(shelfState.shelfEl.style.right) || 20;
      const initBottom = parseFloat(shelfState.shelfEl.style.bottom) || 20;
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
        shelfState.shelfEl.style.right = `${Math.round(nextRight)}px`;
        shelfState.shelfEl.style.bottom = `${Math.round(nextBottom)}px`;
      };

      const endResize = () => {
        cap.classList.add('hidden');
        cap.style.cursor = '';
        panel.classList.remove('resizing');
        const finalRect = panel.getBoundingClientRect();
        saveDockSize(finalRect.width, finalRect.height);
        savePosition(parseFloat(shelfState.shelfEl.style.right) || 20, parseFloat(shelfState.shelfEl.style.bottom) || 20);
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

function bindTransfersTabEvents() {
  shelfState.shelfEl.querySelectorAll('[data-dt-filter]').forEach((btn) => {
    btn.onclick = () => {
      shelfState.dockTransferFilter = btn.dataset.dtFilter;
      renderShelf();
    };
  });
  const unitBtn = shelfState.shelfEl.querySelector('#dockToggleUnit');
  if (unitBtn) {
    unitBtn.onclick = () => {
      shelfState.transferUnit = shelfState.transferUnit === 'MB' ? 'Mbps' : 'MB';
      saveJSON(SPEED_UNIT_KEY, shelfState.transferUnit);
      broadcastCrossTransfersToEmbed();
      renderShelf();
    };
  }
  const expModal = shelfState.shelfEl.querySelector('#dockExpandTransferModal');
  if (expModal) expModal.onclick = () => openTransferCenterModal();
  const fullBtn = shelfState.shelfEl.querySelector('#dockOpenFullTransferCenter');
  if (fullBtn) fullBtn.onclick = () => openTransferCenterModal();
  const clearBtn = shelfState.shelfEl.querySelector('#dockClearFinishedTransfers');
  if (clearBtn) clearBtn.onclick = () => runTransferAction('', 'clear_finished');

  const localBanner = shelfState.shelfEl.querySelector('#dockOpenLocalTransfers');
  if (localBanner) {
    localBanner.onclick = () => sendDriveIframeAction('transfers', { tab: 'upload' });
  }

  shelfState.shelfEl.querySelectorAll('[data-job-act]').forEach((btn) => {
    btn.onclick = (e) => {
      e.stopPropagation();
      runTransferAction(btn.dataset.jid, btn.dataset.jobAct);
    };
  });
  shelfState.shelfEl.querySelectorAll('[data-job-expand]').forEach((btn) => {
    btn.onclick = (e) => {
      e.stopPropagation();
      const jid = btn.dataset.jobExpand;
      if (shelfState.expandedJobIds.has(jid)) shelfState.expandedJobIds.delete(jid);
      else shelfState.expandedJobIds.add(jid);
      renderShelf();
    };
  });
  shelfState.shelfEl.querySelectorAll('[data-job-inspect]').forEach((btn) => {
    btn.onclick = (e) => {
      e.stopPropagation();
      openTransferCenterModal(btn.dataset.jobInspect);
    };
  });
  shelfState.shelfEl.querySelectorAll('[data-job-open-dest]').forEach((btn) => {
    btn.onclick = (e) => {
      e.stopPropagation();
      jumpToDriveLocation(btn.dataset.jobOpenDest, btn.dataset.jobDestDir || '/');
    };
  });
}

function bindProgressTabEvents() {
  const refBtn = shelfState.shelfEl.querySelector('#dockRefreshProgress');
  if (refBtn) {
    refBtn.onclick = () => {
      fetchArchiveJobs(false);
      fetchTransferJobs(true);
    };
  }
  const clrBtn = shelfState.shelfEl.querySelector('#dockClearArchiveJobs');
  if (clrBtn) {
    clrBtn.onclick = () => runArchiveJobAction('', 'clear_finished');
  }
  const openLocal = shelfState.shelfEl.querySelector('#dockProgOpenLocal');
  if (openLocal) {
    openLocal.onclick = () => sendDriveIframeAction('transfers', { tab: 'upload' });
  }
  const openCross = shelfState.shelfEl.querySelector('#dockProgOpenCross');
  if (openCross) {
    openCross.onclick = () => {
      shelfState.activeTab = 'transfers';
      fetchTransferJobs(true);
      renderShelf();
    };
  }
  shelfState.shelfEl.querySelectorAll('[data-arc-act]').forEach((btn) => {
    btn.onclick = (e) => {
      e.stopPropagation();
      runArchiveJobAction(btn.dataset.arcId || '', btn.dataset.arcAct || 'cancel');
    };
  });
  shelfState.shelfEl.querySelectorAll('[data-arc-open-mount]').forEach((btn) => {
    btn.onclick = (e) => {
      e.stopPropagation();
      jumpToDriveLocation(btn.dataset.arcOpenMount, btn.dataset.arcOpenDir || '/');
    };
  });
  shelfState.shelfEl.querySelectorAll('.dock-prog-row').forEach((row) => {
    row.onclick = (e) => {
      if (e.target.closest('button')) return;
      const src = row.dataset.progSource;
      if (src === 'cross') {
        shelfState.activeTab = 'transfers';
        fetchTransferJobs(true);
        renderShelf();
      } else if (src === 'local' && row.dataset.progTab) {
        sendDriveIframeAction('transfers', { tab: row.dataset.progTab });
      }
    };
  });
}

function bindToolsTabEvents() {
  shelfState.shelfEl.querySelectorAll('[data-dock-tool]').forEach((btn) => {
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
        const curMount = shelfState.mountsCache.find((m) => m.id === shelfState.activeDriveContext.mountId || m.node_id === shelfState.activeDriveContext.mountId);
        if (curMount) {
          const url = curMount.webdav_url || `${window.location.origin}/${encodeURIComponent(curMount.mount_name)}/webdav/`;
          copyText(url);
        }
      }
    };
  });
  const setBtn = shelfState.shelfEl.querySelector('#dockOpenSettings');
  if (setBtn) {
    setBtn.onclick = () => {
      if (typeof shelfState.driveActionsHook.openSettings === 'function') {
        shelfState.driveActionsHook.openSettings(shelfState.activeDriveContext.mountId);
      }
    };
  }
}

function bindBasketTabEvents() {
  shelfState.shelfEl.querySelectorAll('[data-xfr-mode]').forEach((btn) => {
    btn.onclick = () => {
      shelfState.transferMode = btn.dataset.xfrMode === 'move' ? 'move' : 'copy';
      renderShelf();
    };
  });

  const clearBtn = shelfState.shelfEl.querySelector('#shelfClearAll');
  if (clearBtn) clearBtn.onclick = () => clearAllItems();

  const selAllBtn = shelfState.shelfEl.querySelector('#shelfSelectAll');
  if (selAllBtn) {
    selAllBtn.onclick = () => {
      if (shelfState.selectedKeys.size === shelfState.items.length) shelfState.selectedKeys.clear();
      else shelfState.items.forEach((it) => shelfState.selectedKeys.add(itemKey(it)));
      syncShelfSelectionDOM();
    };
  }
  const collectBtn = shelfState.shelfEl.querySelector('#shelfCollectSelected');
  if (collectBtn) {
    collectBtn.onclick = () => {
      const fr = document.querySelector('iframe[data-embed-frame="drive"]');
      const frVisible = fr && fr.contentWindow && !fr.closest('.hidden');
      if (frVisible) {
        try {
          fr.contentWindow.postMessage({ type: 'omnipulse-shelf-collect-selected' }, window.location.origin);
        } catch {}
        return;
      }
      if (shelfState.sshContext && typeof shelfState.sshContext.getSelectedItems === 'function') {
        const items = shelfState.sshContext.getSelectedItems() || [];
        if (!items.length) {
          toast('当前 SSH 文件管理未选中任何文件或文件夹', 'info');
          return;
        }
        const added = addItemsToShelf(items);
        if (added > 0) toast(`已收入中转篮（+${added} 项）`, 'ok');
        else toast('所选项目已在中转篮中', 'info');
        return;
      }
      toast('请先打开网盘或 SSH 文件管理并选中文件', 'info');
    };
  }
  const pasteHereBtn = shelfState.shelfEl.querySelector('#shelfPasteHere');
  if (pasteHereBtn) {
    pasteHereBtn.onclick = () => {
      if (!shelfState.items.length) return;
      const chosen = shelfState.selectedKeys.size > 0
        ? shelfState.items.filter((it) => shelfState.selectedKeys.has(itemKey(it)))
        : [...shelfState.items];
      if (!chosen.length) return;

      const fr = document.querySelector('iframe[data-embed-frame="drive"]');
      const frVisible = fr && fr.contentWindow && !fr.closest('.hidden');
      if (frVisible) {
        shelfState.pendingPasteReqId = `p_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`;
        shelfState.pendingPasteItems = chosen;
        shelfState.pendingPasteMode = shelfState.transferMode;
        try {
          fr.contentWindow.postMessage({
            type: 'omnipulse-shelf-query-current-dir',
            reqId: shelfState.pendingPasteReqId,
          }, window.location.origin);
        } catch {}
        return;
      }

      if (shelfState.sshContext && shelfState.sshContext.hostId) {
        startCrossDriveTransfer(chosen, {
          mountId: `ssh:${shelfState.sshContext.hostId}`,
          mountName: `SSH:${shelfState.sshContext.hostName || shelfState.sshContext.hostId}`,
          destDir: shelfState.sshContext.curPath || '/',
        }, shelfState.transferMode);
        return;
      }

      toast('请先打开目标网盘或 SSH 文件管理目录，再点「复制到此目录」', 'info');
    };
  }

  shelfState.shelfEl.querySelectorAll('.shelf-source-chip[data-jump-mount]').forEach((chip) => {
    chip.onclick = (e) => {
      e.stopPropagation();
      jumpToDriveLocation(chip.dataset.jumpMount, chip.dataset.jumpDir || '/');
    };
  });

  shelfState.shelfEl.querySelectorAll('.shelf-item-del[data-del-key]').forEach((btn) => {
    btn.addEventListener('touchstart', (e) => e.stopPropagation(), { passive: true });
    btn.addEventListener('mousedown', (e) => e.stopPropagation());
    btn.onclick = (e) => {
      e.preventDefault();
      e.stopPropagation();
      shelfState.lastTouchHandledAt = Date.now();
      removeItemByKey(btn.dataset.delKey);
    };
  });

  shelfState.shelfEl.querySelectorAll('.shelf-item-check[data-check-key]').forEach((cb) => {
    cb.onclick = (e) => {
      e.stopPropagation();
      if (Date.now() - shelfState.lastTouchHandledAt < 500) return;
      const k = cb.dataset.checkKey;
      if (shelfState.selectedKeys.has(k)) shelfState.selectedKeys.delete(k);
      else shelfState.selectedKeys.add(k);
      syncShelfSelectionDOM();
    };
  });

  const body = shelfState.shelfEl.querySelector('#shelfBody');
  if (!body) return;

  body.addEventListener('mousedown', (e) => {
    if (Date.now() - shelfState.lastTouchHandledAt < 500) return;
    if (e.button !== 0) return;
    if (e.target.closest('.shelf-item-del, .shelf-source-chip')) return;

    const itemEl = e.target.closest('.shelf-item');
    const onCheckRail = !!e.target.closest('.shelf-item-check');

    if (!itemEl || onCheckRail || e.altKey) {
      if (!itemEl && shelfState.items.length === 0) return;
      e.preventDefault();
      const startX = e.clientX;
      const startY = e.clientY;
      const additive = e.ctrlKey || e.metaKey || onCheckRail;
      const initial = new Set(shelfState.selectedKeys);
      let moved = false;

      if (!shelfState.marqueeEl) {
        shelfState.marqueeEl = document.createElement('div');
        shelfState.marqueeEl.className = 'drive-shelf-marquee hidden';
        document.body.appendChild(shelfState.marqueeEl);
      }

      const onMove = (ev) => {
        if (!moved && Math.hypot(ev.clientX - startX, ev.clientY - startY) < 5) return;
        moved = true;
        const left = Math.min(startX, ev.clientX);
        const top = Math.min(startY, ev.clientY);
        const right = Math.max(startX, ev.clientX);
        const bottom = Math.max(startY, ev.clientY);
        shelfState.marqueeEl.style.left = `${left}px`;
        shelfState.marqueeEl.style.top = `${top}px`;
        shelfState.marqueeEl.style.width = `${right - left}px`;
        shelfState.marqueeEl.style.height = `${bottom - top}px`;
        shelfState.marqueeEl.classList.remove('hidden');

        const next = additive ? new Set(initial) : new Set();
        body.querySelectorAll('.shelf-item').forEach((row) => {
          const r = row.getBoundingClientRect();
          if (left <= r.right && right >= r.left && top <= r.bottom && bottom >= r.top) {
            next.add(row.dataset.key);
          }
        });
        shelfState.selectedKeys = next;
        syncShelfSelectionDOM();
      };

      const onUp = () => {
        window.removeEventListener('mousemove', onMove, true);
        window.removeEventListener('mouseup', onUp, true);
        if (shelfState.marqueeEl) shelfState.marqueeEl.classList.add('hidden');
        if (!moved && !itemEl && !additive) {
          shelfState.selectedKeys.clear();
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
        if (!shelfState.selectedKeys.has(key)) {
          shelfState.selectedKeys.clear();
          shelfState.selectedKeys.add(key);
          shelfState.lastClickedIdx = idx;
          syncShelfSelectionDOM();
        }
        dragPayload = shelfState.items.filter((it) => shelfState.selectedKeys.has(itemKey(it)));
        if (!dragPayload.length) return;
        ensureCaptureEl().classList.remove('hidden');
        document.body.style.userSelect = 'none';
      }
      const verb = shelfState.transferMode === 'move' ? '移动' : '复制';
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
      if (shelfState.captureEl) shelfState.captureEl.classList.add('hidden');
      hideGhost();

      if (!draggingOut) {
        if (e.shiftKey && shelfState.lastClickedIdx >= 0) {
          const lo = Math.min(shelfState.lastClickedIdx, idx);
          const hi = Math.max(shelfState.lastClickedIdx, idx);
          for (let i = lo; i <= hi; i++) {
            if (shelfState.items[i]) shelfState.selectedKeys.add(itemKey(shelfState.items[i]));
          }
        } else {
          if (shelfState.selectedKeys.has(key)) shelfState.selectedKeys.delete(key);
          else shelfState.selectedKeys.add(key);
        }
        shelfState.lastClickedIdx = idx;
        syncShelfSelectionDOM();
        return;
      }

      const dropTarget = shelfState.outboundDropTarget;
      clearOutboundHover();
      if (dropTarget && !isPointOverShelf(ev.clientX, ev.clientY, 0)) {
        startCrossDriveTransfer(dragPayload, dropTarget, shelfState.transferMode);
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
      const targetState = !shelfState.selectedKeys.has(startKey);
      let swept = false;
      const touched = new Set();
      const applyKey = (k) => {
        if (!k || touched.has(k)) return;
        touched.add(k);
        if (targetState) shelfState.selectedKeys.add(k);
        else shelfState.selectedKeys.delete(k);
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
        shelfState.lastTouchHandledAt = Date.now();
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
    let movedOutsideShelf = false;
    let scrollLocked = false;
    let dragPayload = [];
    let timer = null;

    const cleanup = () => {
      if (timer) { clearTimeout(timer); timer = null; }
      window.removeEventListener('touchmove', onTouchMove, true);
      window.removeEventListener('touchend', onTouchEnd, true);
      window.removeEventListener('touchcancel', onTouchCancel, true);
      document.body.style.userSelect = '';
      if (shelfState.shelfEl) shelfState.shelfEl.classList.remove('shelf-dragging-out');
      if (shelfState.captureEl) shelfState.captureEl.classList.add('hidden');
      hideGhost();
    };

    const activateOutboundTouchDrag = () => {
      if (draggingOut || scrollLocked) return;
      if (timer) { clearTimeout(timer); timer = null; }
      draggingOut = true;
      movedOutsideShelf = false;
      if (!shelfState.selectedKeys.has(key)) {
        shelfState.selectedKeys.clear();
        shelfState.selectedKeys.add(key);
        shelfState.lastClickedIdx = idx;
        syncShelfSelectionDOM();
      }
      dragPayload = shelfState.items.filter((it) => shelfState.selectedKeys.has(itemKey(it)));
      if (!dragPayload.length) { cleanup(); return; }
      try { if (navigator.vibrate) navigator.vibrate(24); } catch {}
      document.body.style.userSelect = 'none';
      if (shelfState.shelfEl) shelfState.shelfEl.classList.add('shelf-dragging-out');
      ensureCaptureEl().classList.remove('hidden');
      const verb = shelfState.transferMode === 'move' ? '移动' : '复制';
      const label = dragPayload.length === 1
        ? `📤 拖到浮窗外${verb} · ${dragPayload[0].name}`
        : `📤 拖到浮窗外${verb} ${dragPayload.length} 项`;
      showGhost(label, lastX, lastY, true);
    };

    timer = setTimeout(activateOutboundTouchDrag, 550);

    const onTouchMove = (ev) => {
      if (!ev.touches || ev.touches.length !== 1) { onTouchCancel(); return; }
      const t = ev.touches[0];
      lastX = t.clientX;
      lastY = t.clientY;
      if (!draggingOut) {
        const dx = lastX - startX;
        const dy = lastY - startY;
        if (Math.hypot(dx, dy) < 10) return;
        scrollLocked = true;
        if (timer) { clearTimeout(timer); timer = null; }
        return;
      }
      ev.preventDefault();
      if (!isPointOverShelf(lastX, lastY, 8) && Math.hypot(lastX - startX, lastY - startY) >= 24) {
        movedOutsideShelf = true;
      }
      const verb = shelfState.transferMode === 'move' ? '移动' : '复制';
      const label = dragPayload.length === 1
        ? `📤 ${verb} ${dragPayload[0].is_dir ? '📁' : '📄'} ${dragPayload[0].name}`
        : `📤 ${verb} ${dragPayload.length} 个项目`;
      showGhost(label, lastX, lastY, true);
      if (movedOutsideShelf) {
        updateOutboundHover(lastX, lastY, dragPayload.length, false);
      } else {
        clearOutboundHover();
      }
    };

    const onTouchEnd = (ev) => {
      const wasDragging = draggingOut;
      const didDragOutside = movedOutsideShelf;
      const wasScroll = scrollLocked;
      const ct = (ev.changedTouches && ev.changedTouches[0]) || null;
      if (ct) { lastX = ct.clientX; lastY = ct.clientY; }
      const dropTarget = shelfState.outboundDropTarget;
      const releasedOutsideShelf = !isPointOverShelf(lastX, lastY, 0);
      cleanup();
      clearOutboundHover();
      shelfState.lastTouchHandledAt = Date.now();
      if (wasDragging) {
        ev.preventDefault();
        if (didDragOutside && dropTarget && releasedOutsideShelf) startCrossDriveTransfer(dragPayload, dropTarget, shelfState.transferMode);
        return;
      }
      if (!wasScroll && Math.hypot(lastX - startX, lastY - startY) < 10) {
        if (shelfState.selectedKeys.has(key)) shelfState.selectedKeys.delete(key);
        else shelfState.selectedKeys.add(key);
        shelfState.lastClickedIdx = idx;
        syncShelfSelectionDOM();
      }
    };

    const onTouchCancel = () => { cleanup(); clearOutboundHover(); };
    window.addEventListener('touchmove', onTouchMove, { capture: true, passive: false });
    window.addEventListener('touchend', onTouchEnd, { capture: true, passive: false });
    window.addEventListener('touchcancel', onTouchCancel, true);
  }, { passive: true });
}

export function bindExpandedEvents() {
  attachWindowRepositionDrag(shelfState.shelfEl.querySelector('#shelfDragHandle'), null);
  bindDockResizeHandles();

  const collapseBtn = shelfState.shelfEl.querySelector('#shelfCollapse');
  if (collapseBtn) {
    collapseBtn.onclick = () => {
      shelfState.expanded = false;
      scheduleShelfRemotePoll();
      renderShelf({ force: true });
    };
  }
  const openModalHdr = shelfState.shelfEl.querySelector('#dockHeaderOpenModal');
  if (openModalHdr) openModalHdr.onclick = () => openTransferCenterModal();

  shelfState.shelfEl.querySelectorAll('[data-dock-tab]').forEach((btn) => {
    btn.onclick = () => {
      shelfState.activeTab = btn.dataset.dockTab;
      if (shelfState.activeTab === 'transfers') fetchTransferJobs(true);
      else if (shelfState.activeTab === 'progress') {
        fetchArchiveJobs(true);
        fetchTransferJobs(true);
      } else if (shelfState.activeTab === 'basket' || shelfState.activeTab === 'tools') {
        pullShelfFromServer(false);
      }
      scheduleArchivePoll();
      scheduleShelfRemotePoll();
      renderShelf({ force: true });
    };
  });

  if (shelfState.activeTab === 'basket') bindBasketTabEvents();
  else if (shelfState.activeTab === 'transfers') bindTransfersTabEvents();
  else if (shelfState.activeTab === 'progress') bindProgressTabEvents();
  else if (shelfState.activeTab === 'tools') bindToolsTabEvents();
}

let shelfTouchActive = false;
let shelfTouchTimer = null;
let shelfRenderDeferred = false;
let shelfTouchBound = false;

function bindShelfTouchGuard(el) {
  if (!el || shelfTouchBound) return;
  shelfTouchBound = true;
  const markStart = (ev) => {
    if (!ev.target || !ev.target.closest('.shelf-body, .dock-tools-body')) return;
    shelfTouchActive = true;
    if (shelfTouchTimer) {
      clearTimeout(shelfTouchTimer);
      shelfTouchTimer = null;
    }
  };
  const markEnd = () => {
    if (!shelfTouchActive) return;
    if (shelfTouchTimer) clearTimeout(shelfTouchTimer);
    shelfTouchTimer = setTimeout(() => {
      shelfTouchTimer = null;
      shelfTouchActive = false;
      if (shelfRenderDeferred) {
        shelfRenderDeferred = false;
        renderShelf();
      }
    }, 260);
  };
  el.addEventListener('touchstart', markStart, { passive: true, capture: true });
  el.addEventListener('touchmove', markStart, { passive: true, capture: true });
  el.addEventListener('touchend', markEnd, { passive: true, capture: true });
  el.addEventListener('touchcancel', markEnd, { passive: true, capture: true });
}

export function renderShelf(opts = {}) {
  if (!shelfState.shelfEl) return;
  bindShelfTouchGuard(shelfState.shelfEl);
  if (shelfState.expanded && shelfTouchActive && !opts.force) {
    shelfRenderDeferred = true;
    return;
  }
  shelfRenderDeferred = false;

  shelfState.shelfEl.classList.toggle('hidden', !shelfState.visible);
  shelfState.shelfEl.classList.toggle('expanded', shelfState.expanded);
  shelfState.shelfEl.classList.toggle('collapsed', !shelfState.expanded);

  const valid = new Set(shelfState.items.map(itemKey));
  for (const k of [...shelfState.selectedKeys]) {
    if (!valid.has(k)) shelfState.selectedKeys.delete(k);
  }

  if (!shelfState.expanded) {
    shelfState.shelfEl.innerHTML = buildCollapsedDockHTML();
    bindCollapsedEvents();
    clampShelfIntoViewport();
    notifyShelfSubscribers();
    return;
  }

  const prevScrolls = {};
  shelfState.shelfEl.querySelectorAll('.shelf-body, .dock-tools-body').forEach((el, idx) => {
    const key = el.id || `idx_${idx}`;
    prevScrolls[key] = el.scrollTop || 0;
  });

  shelfState.shelfEl.innerHTML = buildExpandedDockHTML();
  bindExpandedEvents();
  shelfState.shelfEl.querySelectorAll('.shelf-body, .dock-tools-body').forEach((el, idx) => {
    const key = el.id || `idx_${idx}`;
    if (prevScrolls[key]) el.scrollTop = prevScrolls[key];
  });
  clampShelfIntoViewport();
  notifyShelfSubscribers();
}

shelfHooks.renderShelf = renderShelf;
