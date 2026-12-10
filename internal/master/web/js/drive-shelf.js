import { api, esc, fmtBytes, toast } from './api.js?v=79';

const STORAGE_KEY = 'omnipulse_drive_shelf_v1';
const POS_STORAGE_KEY = 'omnipulse_drive_shelf_pos_v1';

let shelfEl = null;
let ghostEl = null;
let captureEl = null;
let marqueeEl = null;
let visible = false;
let expanded = false;
let items = loadItems();
let selectedKeys = new Set();
let lastClickedIdx = -1;
let activeTransfer = null; // { id, status, done_files, total_files, current_item, dest_name, dest_dir, errors }

// Active drag state (either dragging IN from iframe, or dragging OUT from shelf)
let inboundDrag = null; // { items: [...], isTouch?: boolean }
let outboundDropTarget = null; // { mountId, mountName, destDir, isRootTile }
let lastHotRootEl = null;
let pendingPasteReqId = '';
let pendingPasteItems = null;
let lastTouchHandledAt = 0;

function itemKey(it) {
  return `${it.mount_id}::${it.path}`;
}

function loadItems() {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    const arr = JSON.parse(raw || '[]');
    if (Array.isArray(arr)) {
      return arr.filter((x) => x && x.mount_id && x.path && x.name);
    }
  } catch {}
  return [];
}

function saveItems() {
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(items));
  } catch {}
}

function loadPosition() {
  try {
    const raw = localStorage.getItem(POS_STORAGE_KEY);
    const p = JSON.parse(raw || 'null');
    if (p && typeof p.right === 'number' && typeof p.bottom === 'number') {
      return p;
    }
  } catch {}
  return { right: 20, bottom: 20 };
}

function savePosition(right, bottom) {
  try {
    localStorage.setItem(POS_STORAGE_KEY, JSON.stringify({ right, bottom }));
  } catch {}
}

function clampShelfIntoViewport() {
  if (!shelfEl) return;
  const rect = shelfEl.getBoundingClientRect();
  const maxRight = Math.max(8, window.innerWidth - rect.width - 8);
  const maxBottom = Math.max(8, window.innerHeight - rect.height - 8);
  const curRight = parseFloat(shelfEl.style.right) || 20;
  const curBottom = parseFloat(shelfEl.style.bottom) || 20;
  const nr = Math.max(8, Math.min(curRight, maxRight));
  const nb = Math.max(8, Math.min(curBottom, maxBottom));
  shelfEl.style.right = `${nr}px`;
  shelfEl.style.bottom = `${nb}px`;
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
    const left = Math.max(8, Math.min(window.innerWidth - 220, x - 72));
    const top = Math.max(8, y - 54);
    g.style.left = `${left}px`;
    g.style.top = `${top}px`;
  } else {
    g.style.left = `${x + 14}px`;
    g.style.top = `${y + 14}px`;
  }
  g.classList.remove('hidden');
}

function hideGhost() {
  if (ghostEl) ghostEl.classList.add('hidden');
}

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
  saveItems();
  renderShelf();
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
  items = [];
  selectedKeys.clear();
  lastClickedIdx = -1;
  saveItems();
  renderShelf();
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
    pasteHereBtn.textContent = selectedKeys.size > 0 ? `📥 复制已选 (${selectedKeys.size})` : '📥 复制到此目录';
  }
}

function kindBadgeLabel(kind) {
  if (kind === 'gdrive') return '谷歌';
  if (kind === 'onedrive') return 'OneDrive';
  if (kind === 's3') return 'S3';
  if (kind === 'webdav') return 'WebDAV';
  return '机器';
}

function renderShelf() {
  if (!shelfEl) return;
  shelfEl.classList.toggle('hidden', !visible);
  shelfEl.classList.toggle('expanded', expanded);
  shelfEl.classList.toggle('collapsed', !expanded);

  // Prune stale selection keys
  const valid = new Set(items.map(itemKey));
  for (const k of [...selectedKeys]) {
    if (!valid.has(k)) selectedKeys.delete(k);
  }

  const transferHTML = activeTransfer ? (() => {
    const done = activeTransfer.status === 'done';
    const err = activeTransfer.status === 'error';
    const total = Math.max(1, activeTransfer.total_files || 1);
    const cur = Math.min(total, activeTransfer.done_files || 0);
    const pct = done ? 100 : Math.min(96, Math.max(8, Math.round((cur / total) * 100)));
    const label = done
      ? `✅ 已复制到 ${activeTransfer.dest_name}:${activeTransfer.dest_dir}`
      : err
        ? `⚠️ 传输失败：${(activeTransfer.errors && activeTransfer.errors[0]) || '请重试'}`
        : `正在复制到 ${activeTransfer.dest_name}:${activeTransfer.dest_dir} (${cur}/${total})${activeTransfer.current_item ? ' · ' + activeTransfer.current_item : ''}`;
    return `
      <div class="shelf-transfer-bar ${done ? 'done' : err ? 'err' : ''}">
        <div class="shelf-transfer-text" title="${esc(label)}">${esc(label)}</div>
        <div class="shelf-transfer-track"><div class="shelf-transfer-fill" style="width:${pct}%"></div></div>
      </div>
    `;
  })() : '';

  if (!expanded) {
    shelfEl.innerHTML = `
      <div class="shelf-pill" id="shelfPill" title="点击展开跨盘中转篮；拖入文件/文件夹可暂存">
        <span class="shelf-pill-icon">🧺</span>
        <span class="shelf-pill-label">中转篮</span>
        <span class="shelf-pill-badge ${items.length > 0 ? 'has' : ''}">${items.length}</span>
      </div>
      ${transferHTML}
    `;
    bindCollapsedEvents();
    clampShelfIntoViewport();
    return;
  }

  shelfEl.innerHTML = `
    <div class="shelf-panel">
      <div class="shelf-head" id="shelfDragHandle" title="按住此处可拖动悬浮窗位置">
        <div class="shelf-head-left">
          <span>🧺</span>
          <span class="shelf-head-title">跨盘中转篮</span>
          <span class="shelf-pill-badge ${items.length > 0 ? 'has' : ''}">${items.length}</span>
          <span class="shelf-sel-chip ${selectedKeys.size > 0 ? '' : 'hidden'}" id="shelfSelCount">${selectedKeys.size > 0 ? `已选 ${selectedKeys.size}` : ''}</span>
        </div>
        <div class="shelf-head-actions">
          ${items.length > 0 ? `<button type="button" class="shelf-icon-btn" id="shelfSelectAll" title="全选 / 取消全选">全选</button>` : ''}
          ${items.length > 0 ? `<button type="button" class="shelf-icon-btn danger" id="shelfClearAll" title="清空全部">清空</button>` : ''}
          <button type="button" class="shelf-icon-btn" id="shelfCollapse" title="收起悬浮窗">▾</button>
        </div>
      </div>
      <div class="shelf-tip">
        桌面拖拽；手机长按 800ms 出右键菜单或按住拖入，拖出篮外松手即复制（篮内松手取消，条目不会自动减少）。
      </div>
      <div class="shelf-body" id="shelfBody">
        ${items.length === 0 ? `
          <div class="shelf-empty">
            <div style="font-size:26px;opacity:0.45">📥</div>
            <div>将任意机器或云盘的文件/文件夹拖到这里</div>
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
                  <span class="shelf-source-chip">${esc(it.mount_name)}</span>
                  <span class="shelf-item-path">${esc(metaText)}</span>
                </div>
              </div>
              <button type="button" class="shelf-item-del" data-del-key="${esc(k)}" title="从中转篮移除">×</button>
            </div>
          `;
        }).join('')}
      </div>
      <div class="shelf-foot-actions">
        <button type="button" class="shelf-foot-btn" id="shelfCollectSelected" title="将当前打开网盘里已选中的文件/文件夹收入中转篮">＋ 收入选中</button>
        <button type="button" class="shelf-foot-btn primary" id="shelfPasteHere" ${items.length === 0 ? 'disabled' : ''} title="将中转篮选中项（未选则全部）复制到当前打开的目录">${selectedKeys.size > 0 ? `📥 复制已选 (${selectedKeys.size})` : '📥 复制到此目录'}</button>
      </div>
      ${transferHTML}
    </div>
  `;

  bindExpandedEvents();
  clampShelfIntoViewport();
}

function attachWindowRepositionDrag(handleEl, onPureClick) {
  if (!handleEl) return;

  const beginDrag = (startX, startY, isTouch) => {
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
      const nr = Math.max(8, Math.min(initRight - dx, maxRight));
      const nb = Math.max(8, Math.min(initBottom - dy, maxBottom));
      shelfEl.style.right = `${nr}px`;
      shelfEl.style.bottom = `${nb}px`;
      return true;
    };

    const finish = () => {
      if (moved) {
        savePosition(parseFloat(shelfEl.style.right) || 20, parseFloat(shelfEl.style.bottom) || 20);
      } else if (typeof onPureClick === 'function') {
        onPureClick();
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
      if (applyMove(t.clientX, t.clientY) || moved) {
        ev.preventDefault();
      }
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
    if (e.target.closest('button')) return;
    e.preventDefault();
    beginDrag(e.clientX, e.clientY, false);
  });

  handleEl.addEventListener('touchstart', (e) => {
    if (e.touches.length !== 1) return;
    if (e.target.closest('button')) return;
    const t = e.touches[0];
    beginDrag(t.clientX, t.clientY, true);
  }, { passive: true });
}

function bindCollapsedEvents() {
  const pill = shelfEl.querySelector('#shelfPill');
  attachWindowRepositionDrag(pill, () => {
    expanded = true;
    renderShelf();
  });
}

function bindExpandedEvents() {
  attachWindowRepositionDrag(shelfEl.querySelector('#shelfDragHandle'), null);

  const collapseBtn = shelfEl.querySelector('#shelfCollapse');
  if (collapseBtn) {
    collapseBtn.onclick = () => {
      expanded = false;
      renderShelf();
    };
  }
  const clearBtn = shelfEl.querySelector('#shelfClearAll');
  if (clearBtn) {
    clearBtn.onclick = () => clearAllItems();
  }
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
        toast('请先双击打开目标机器或云盘，再点「复制到此目录」（或直接拖到盘卡片上）', 'info');
        return;
      }
      const chosen = selectedKeys.size > 0
        ? items.filter((it) => selectedKeys.has(itemKey(it)))
        : [...items];
      if (!chosen.length) return;
      pendingPasteReqId = `p_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`;
      pendingPasteItems = chosen;
      try {
        fr.contentWindow.postMessage({
          type: 'omnipulse-shelf-query-current-dir',
          reqId: pendingPasteReqId,
        }, window.location.origin);
      } catch {}
    };
  }

  shelfEl.querySelectorAll('.shelf-item-del[data-del-key]').forEach((btn) => {
    btn.addEventListener('touchstart', (e) => {
      e.stopPropagation();
    }, { passive: true });
    btn.addEventListener('mousedown', (e) => {
      e.stopPropagation();
    });
    btn.onclick = (e) => {
      e.preventDefault();
      e.stopPropagation();
      lastTouchHandledAt = Date.now();
      removeItemByKey(btn.dataset.delKey);
    };
  });

  // Clicking checkmarks toggles selection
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

  // Marquee drag-selection inside shelf (hold & drag on blank space or with Alt, or drag across check column)
  body.addEventListener('mousedown', (e) => {
    if (Date.now() - lastTouchHandledAt < 500) return;
    if (e.button !== 0) return;
    if (e.target.closest('.shelf-item-del')) return;

    const itemEl = e.target.closest('.shelf-item');
    const onCheckRail = !!e.target.closest('.shelf-item-check');

    // Case 1: Hold & drag starting on blank area OR on the checkbox rail -> marquee multi-select inside shelf!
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
        const dx = ev.clientX - startX;
        const dy = ev.clientY - startY;
        if (!moved && Math.hypot(dx, dy) < 5) return;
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

    // Case 2: Pressed on a shelf item -> click selects, hold & drag drags item(s) OUT to open drive!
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
      const label = dragPayload.length === 1
        ? `📤 ${dragPayload[0].is_dir ? '📁' : '📄'} ${dragPayload[0].name}`
        : `📤 复制 ${dragPayload.length} 个项目`;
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
        // Pure click inside shelf -> update selection cleanly
        if (e.ctrlKey || e.metaKey) {
          if (selectedKeys.has(key)) selectedKeys.delete(key);
          else selectedKeys.add(key);
        } else if (e.shiftKey && lastClickedIdx >= 0) {
          const lo = Math.min(lastClickedIdx, idx);
          const hi = Math.max(lastClickedIdx, idx);
          for (let i = lo; i <= hi; i++) {
            if (items[i]) selectedKeys.add(itemKey(items[i]));
          }
        } else {
          selectedKeys.clear();
          selectedKeys.add(key);
        }
        lastClickedIdx = idx;
        syncShelfSelectionDOM();
        return;
      }

      const dropTarget = outboundDropTarget;
      clearOutboundHover();

      // Only trigger transfer if dropped OUTSIDE the shelf onto a valid drive target
      if (dropTarget && !isPointOverShelf(ev.clientX, ev.clientY, 0)) {
        startCrossDriveTransfer(dragPayload, dropTarget);
      }
    };

    window.addEventListener('mousemove', onMove, true);
    window.addEventListener('mouseup', onUp, true);
  });

  // Mobile touch support inside shelf body:
  // - Touch & slide on checkbox rail -> smooth multi-select
  // - Long-press (260ms) or horizontal swipe on item -> drag item(s) OUT to any drive/folder (shelf peeks translucent)
  // - Quick vertical swipe -> scrolls shelf list naturally
  // - Tap on item -> toggles selection cleanly
  body.addEventListener('touchstart', (e) => {
    if (e.touches.length !== 1) return;
    if (e.target.closest('.shelf-item-del')) return;

    const itemEl = e.target.closest('.shelf-item');
    const onCheckRail = !!e.target.closest('.shelf-item-check');
    if (!itemEl) return;

    const t0 = e.touches[0];
    const startX = t0.clientX;
    const startY = t0.clientY;
    let lastX = startX;
    let lastY = startY;

    // Touch slide along checkbox rail -> multi-select sweep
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
        if (swept) {
          ev.preventDefault();
        } else {
          applyKey(startKey);
        }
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
      if (timer) {
        clearTimeout(timer);
        timer = null;
      }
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
      if (timer) {
        clearTimeout(timer);
        timer = null;
      }
      draggingOut = true;
      if (!selectedKeys.has(key)) {
        selectedKeys.clear();
        selectedKeys.add(key);
        lastClickedIdx = idx;
        syncShelfSelectionDOM();
      }
      dragPayload = items.filter((it) => selectedKeys.has(itemKey(it)));
      if (!dragPayload.length) {
        cleanup();
        return;
      }
      try {
        if (navigator.vibrate) navigator.vibrate(24);
      } catch {}
      document.body.style.userSelect = 'none';
      if (shelfEl) shelfEl.classList.add('shelf-dragging-out');
      ensureCaptureEl().classList.remove('hidden');
      const label = dragPayload.length === 1
        ? `📤 ${dragPayload[0].is_dir ? '📁' : '📄'} ${dragPayload[0].name}`
        : `📤 复制 ${dragPayload.length} 个项目`;
      showGhost(label, lastX, lastY, true);
      // Do NOT penetrate the shelf panel itself: user must drag OUTSIDE the shelf to target a drive/folder
      updateOutboundHover(lastX, lastY, dragPayload.length, false);
    };

    timer = setTimeout(activateOutboundTouchDrag, 360);

    const onTouchMove = (ev) => {
      if (!ev.touches || ev.touches.length !== 1) {
        onTouchCancel();
        return;
      }
      const t = ev.touches[0];
      lastX = t.clientX;
      lastY = t.clientY;
      if (!draggingOut) {
        const dx = lastX - startX;
        const dy = lastY - startY;
        const dist = Math.hypot(dx, dy);
        if (dist < 10) return;
        // Require deliberate wide horizontal swipe (>32px) to grab out, preventing accidental triggers near delete button
        if (Math.abs(dx) > 32 && Math.abs(dx) > Math.abs(dy) * 1.8) {
          ev.preventDefault();
          activateOutboundTouchDrag();
          return;
        }
        scrollLocked = true;
        if (timer) {
          clearTimeout(timer);
          timer = null;
        }
        return;
      }
      ev.preventDefault();
      const label = dragPayload.length === 1
        ? `📤 ${dragPayload[0].is_dir ? '📁' : '📄'} ${dragPayload[0].name}`
        : `📤 复制 ${dragPayload.length} 个项目`;
      showGhost(label, lastX, lastY, true);
      updateOutboundHover(lastX, lastY, dragPayload.length, false);
    };

    const onTouchEnd = (ev) => {
      const wasDragging = draggingOut;
      const wasScroll = scrollLocked;
      const ct = (ev.changedTouches && ev.changedTouches[0]) || null;
      if (ct) {
        lastX = ct.clientX;
        lastY = ct.clientY;
      }
      const dropTarget = outboundDropTarget;
      const releasedOutsideShelf = !isPointOverShelf(lastX, lastY, 0);
      cleanup();
      clearOutboundHover();
      lastTouchHandledAt = Date.now();

      if (wasDragging) {
        ev.preventDefault();
        // Only trigger copy when explicitly released OUTSIDE the shelf panel onto a valid target
        if (dropTarget && releasedOutsideShelf) {
          startCrossDriveTransfer(dragPayload, dropTarget);
        }
        return;
      }
      if (!wasScroll && Math.hypot(lastX - startX, lastY - startY) < 10) {
        // Pure touch tap -> toggle selection cleanly for easy one-finger multi-select
        if (selectedKeys.has(key)) selectedKeys.delete(key);
        else selectedKeys.add(key);
        lastClickedIdx = idx;
        syncShelfSelectionDOM();
      }
    };

    const onTouchCancel = () => {
      cleanup();
      clearOutboundHover();
    };

    window.addEventListener('touchmove', onTouchMove, { capture: true, passive: false });
    window.addEventListener('touchend', onTouchEnd, { capture: true, passive: false });
    window.addEventListener('touchcancel', onTouchCancel, true);
  }, { passive: true });
}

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

function updateOutboundHover(px, py, count, allowOverShelf = false) {
  if (!allowOverShelf && isPointOverShelf(px, py, 0)) {
    clearOutboundHover();
    return;
  }

  // Case A: Open drive iframe
  const fr = document.querySelector('iframe[data-embed-frame="drive"]');
  if (fr && fr.contentWindow) {
    const r = fr.getBoundingClientRect();
    if (px >= r.left && px <= r.right && py >= r.top && py <= r.bottom) {
      if (lastHotRootEl) {
        lastHotRootEl.classList.remove('drive-drop-hot');
        lastHotRootEl = null;
      }
      try {
        fr.contentWindow.postMessage({
          type: 'omnipulse-shelf-drop-hover',
          active: true,
          x: px - r.left,
          y: py - r.top,
          count,
        }, window.location.origin);
      } catch {}
      return;
    }
    try {
      fr.contentWindow.postMessage({ type: 'omnipulse-shelf-drop-hover', active: false }, window.location.origin);
    } catch {}
  }

  // Case B: Root directory drive tiles/rows
  if (captureEl) captureEl.classList.add('hidden');
  const hit = document.elementFromPoint(px, py);
  if (captureEl) captureEl.classList.remove('hidden');
  const mountEl = hit && hit.closest ? hit.closest('[data-mount-id]') : null;
  if (lastHotRootEl && lastHotRootEl !== mountEl) {
    lastHotRootEl.classList.remove('drive-drop-hot');
  }
  lastHotRootEl = mountEl || null;
  if (mountEl) {
    mountEl.classList.add('drive-drop-hot');
    outboundDropTarget = {
      mountId: mountEl.dataset.mountId,
      mountName: mountEl.dataset.mountName || mountEl.dataset.mountId,
      destDir: '/',
      isRootTile: true,
    };
  } else {
    outboundDropTarget = null;
  }
}

async function startCrossDriveTransfer(dragItems, target) {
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
        })),
        dest_mount_id: target.mountId,
        dest_dir: target.destDir || '/',
      },
    });
    const job = res && res.job;
    if (!job || !job.id) {
      toast('跨盘传输任务启动失败', 'err');
      return;
    }
    activeTransfer = job;
    renderShelf();
    toast(`开始复制 ${dragItems.length} 项到「${target.mountName}:${target.destDir || '/'}」`, 'info');
    pollTransferJob(job.id);
  } catch (err) {
    toast(`跨盘复制失败：${err.message}`, 'err');
  }
}

async function pollTransferJob(jobId) {
  const timer = setInterval(async () => {
    try {
      const res = await api(`/api/drive/transfer?id=${encodeURIComponent(jobId)}`);
      const job = res && res.job;
      if (!job) {
        clearInterval(timer);
        return;
      }
      activeTransfer = job;
      renderShelf();
      if (job.status !== 'running') {
        clearInterval(timer);
        if (job.status === 'done') {
          if (job.errors && job.errors.length > 0) {
            toast(`已复制 ${job.done_files} 项（部分失败：${job.errors[0]}）`, 'warn');
          } else {
            toast(`已复制到「${job.dest_name}:${job.dest_dir}」（中转篮条目保持不变）`, 'ok');
          }
          // Auto-reload open drive iframe so newly copied files appear immediately
          const fr = document.querySelector('iframe[data-embed-frame="drive"]');
          if (fr && fr.contentWindow) {
            try {
              fr.contentWindow.postMessage({ type: 'omnipulse-drive-reload' }, window.location.origin);
            } catch {}
          }
        } else {
          toast(`复制失败：${(job.errors && job.errors[0]) || '请检查目标网盘状态'}`, 'err');
        }
        setTimeout(() => {
          if (activeTransfer && activeTransfer.id === jobId) {
            activeTransfer = null;
            renderShelf();
          }
        }, 4200);
      }
    } catch {
      clearInterval(timer);
    }
  }, 380);
}

function handleWindowMessage(e) {
  if (e.origin !== window.location.origin || !e.data) return;
  const msg = e.data;
  const fr = document.querySelector('iframe[data-embed-frame="drive"]');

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
      toast('当前网盘未选中任何文件或文件夹（单击勾选后再点「收入选中」）', 'info');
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
    pendingPasteItems = null;
    pendingPasteReqId = '';
    if (!msg.mountId) return;
    startCrossDriveTransfer(toCopy, {
      mountId: msg.mountId,
      mountName: msg.mountName || msg.mountId,
      destDir: msg.destDir || '/',
    });
    return;
  }

  if (msg.type === 'omnipulse-shelf-drag-start') {
    if (!fr || !Array.isArray(msg.items) || !msg.items.length) return;
    const isTouch = !!msg.isTouch;
    inboundDrag = { items: msg.items, isTouch };
    const r = fr.getBoundingClientRect();
    const px = r.left + Number(msg.clientX || 0);
    const py = r.top + Number(msg.clientY || 0);
    const lbl = msg.items.length === 1
      ? `${msg.items[0].is_dir ? '📁' : '📄'} ${msg.items[0].name}`
      : `📦 ${msg.items.length} 个项目`;
    showGhost(lbl, px, py, isTouch);
    if (shelfEl) {
      shelfEl.classList.add('shelf-drop-ready');
      shelfEl.classList.toggle('shelf-drop-hot', isPointOverShelf(px, py, isTouch ? 34 : 20));
    }
    return;
  }

  if (msg.type === 'omnipulse-shelf-drag-move') {
    if (!inboundDrag || !fr) return;
    const isTouch = !!msg.isTouch || !!inboundDrag.isTouch;
    const r = fr.getBoundingClientRect();
    const px = r.left + Number(msg.clientX || 0);
    const py = r.top + Number(msg.clientY || 0);
    const lbl = inboundDrag.items.length === 1
      ? `${inboundDrag.items[0].is_dir ? '📁' : '📄'} ${inboundDrag.items[0].name}`
      : `📦 ${inboundDrag.items.length} 个项目`;
    showGhost(lbl, px, py, isTouch);
    if (shelfEl) {
      shelfEl.classList.toggle('shelf-drop-hot', isPointOverShelf(px, py, isTouch ? 34 : 20));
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
    const hit = isPointOverShelf(px, py, isTouch ? 34 : 20);
    if (shelfEl) {
      shelfEl.classList.remove('shelf-drop-ready', 'shelf-drop-hot');
    }
    if (hit) {
      const added = addItemsToShelf(dragged);
      if (added > 0) {
        toast(`已放入中转篮（+${added} 项）`, 'ok');
      } else {
        toast('所选项目已在中转篮中', 'info');
      }
      setUnderlyingHoverSuppressed(true);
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

export function initDriveShelf() {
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
  // Fallback listeners on parent window so moving/releasing over the floating shelf itself
  // always completes cleanly even if the browser stops firing iframe mouse events outside iframe bounds.
  window.addEventListener('mousemove', (ev) => {
    if (!inboundDrag) return;
    const lbl = inboundDrag.items.length === 1
      ? `${inboundDrag.items[0].is_dir ? '📁' : '📄'} ${inboundDrag.items[0].name}`
      : `📦 ${inboundDrag.items.length} 个项目`;
    showGhost(lbl, ev.clientX, ev.clientY);
    if (shelfEl) {
      shelfEl.classList.toggle('shelf-drop-hot', isPointOverShelf(ev.clientX, ev.clientY, 20));
    }
  }, true);
  window.addEventListener('mouseup', (ev) => {
    if (!inboundDrag) return;
    const dragged = inboundDrag.items;
    inboundDrag = null;
    hideGhost();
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
}

export function setDriveShelfVisible(show) {
  initDriveShelf();
  visible = !!show;
  if (shelfEl) {
    shelfEl.classList.toggle('hidden', !visible);
    if (visible) clampShelfIntoViewport();
  }
}
