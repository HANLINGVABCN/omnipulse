(() => {
  const BASE = (window.__OP_DRIVE_BASE || '').replace(/\/+$/, '');
  const MOUNT_NAME = window.__OP_DRIVE_MOUNT_NAME || '';
  const MOUNT_ID = window.__OP_DRIVE_MOUNT_ID || '';
  const DRIVE_KIND = window.__OP_DRIVE_KIND || 'node';
  const PREFIXES = ['/api/', '/dav/', '/s/', '/download/', '/speedtest/'];
  if (!window.__OP_INIT_PATH) {
    try {
      const qs = new URLSearchParams(window.location.search || '');
      const ip = (qs.get('initPath') || qs.get('path') || '').trim();
      if (ip && ip.startsWith('/')) window.__OP_INIT_PATH = ip;
    } catch {}
  }
  if (DRIVE_KIND && DRIVE_KIND !== 'node') {
    document.documentElement.setAttribute('data-op-drive-cloud', '1');
  }

  function applyThemeVars(resolvedMode, vars) {
    const mode = resolvedMode === 'light' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-resolved-mode', mode);
    const s = document.documentElement.style;
    if (!vars) return;
    if (vars['--ui-bg']) s.setProperty('--bg', vars['--ui-bg']);
    if (vars['--ui-surface']) s.setProperty('--glass-bg', vars['--ui-surface']);
    if (vars['--ui-border']) s.setProperty('--glass-border', vars['--ui-border']);
    if (vars['--ui-hover']) s.setProperty('--glass-hover', vars['--ui-hover']);
    if (vars['--ui-text']) s.setProperty('--text-primary', vars['--ui-text']);
    if (vars['--ui-text-2']) s.setProperty('--text-secondary', vars['--ui-text-2']);
    if (vars['--ui-muted']) s.setProperty('--text-muted', vars['--ui-muted']);
    if (vars['--ui-accent']) s.setProperty('--accent', vars['--ui-accent']);
    if (vars['--ui-accent-soft']) {
      s.setProperty('--accent-dim', vars['--ui-accent-soft']);
      s.setProperty('--accent-glow', vars['--ui-accent-soft']);
    }
    if (vars['--ui-danger']) s.setProperty('--danger', vars['--ui-danger']);
    if (vars['--ui-ok']) s.setProperty('--success', vars['--ui-ok']);
    if (vars['--ui-warn']) s.setProperty('--warning', vars['--ui-warn']);
  }

  // Synchronously pull parent theme variables on frame 0 to prevent any color flash
  try {
    if (window.parent && window.parent !== window && window.parent.document) {
      const pe = window.parent.document.documentElement;
      const cs = window.parent.getComputedStyle(pe);
      const keys = [
        '--ui-bg', '--ui-surface', '--ui-border', '--ui-hover',
        '--ui-text', '--ui-text-2', '--ui-muted', '--ui-accent',
        '--ui-accent-soft', '--ui-danger', '--ui-ok', '--ui-warn',
      ];
      const vars = {};
      keys.forEach(k => {
        const v = cs.getPropertyValue(k).trim();
        if (v) vars[k] = v;
      });
      applyThemeVars(pe.getAttribute('data-resolved-mode') || 'dark', vars);
    }
  } catch {}

  function rewriteUrl(u) {
    if (typeof u !== 'string' || !BASE) return u;
    if (u.startsWith(BASE + '/')) return u;
    for (const p of PREFIXES) {
      if (u.startsWith(p)) return BASE + u;
    }
    return u;
  }
  window.__OP_REWRITE_URL = rewriteUrl;

  const PRELOAD = (window.__OP_PRELOAD && typeof window.__OP_PRELOAD === 'object') ? window.__OP_PRELOAD : null;

  function consumePreload(rawUrl, init) {
    if (!PRELOAD) return null;
    const method = ((init && init.method) || (rawUrl instanceof Request ? rawUrl.method : 'GET')).toUpperCase();
    if (method !== 'GET') return null;
    try {
      const urlStr = typeof rawUrl === 'string' ? rawUrl : (rawUrl instanceof Request ? rawUrl.url : '');
      const u = new URL(urlStr, location.origin);
      let p = u.pathname;
      if (BASE && p.startsWith(BASE + '/')) p = p.slice(BASE.length);
      let key = '';
      if (p === '/api/auth/status') key = '/api/auth/status';
      else if (p === '/api/disk') key = '/api/disk';
      else if (p === '/api/pinned') key = '/api/pinned';
      else if (p === '/api/tasks') key = '/api/tasks';
      else if (p === '/api/list') {
        const lp = u.searchParams.get('path') || '/';
        key = '/api/list?path=' + (lp || '/');
      }
      if (key && Object.prototype.hasOwnProperty.call(PRELOAD, key)) {
        const hit = PRELOAD[key];
        delete PRELOAD[key];
        return new Response(hit.body, {
          status: hit.status || 200,
          headers: { 'Content-Type': 'application/json; charset=utf-8' },
        });
      }
    } catch {}
    return null;
  }

  const origFetch = window.fetch;
  if (origFetch) {
    window.fetch = function (input, init) {
      const pre = consumePreload(input, init);
      if (pre) return Promise.resolve(pre);
      if (typeof input === 'string') {
        input = rewriteUrl(input);
      } else if (input instanceof Request) {
        const u = new URL(input.url, location.origin);
        if (u.origin === location.origin) {
          const nw = rewriteUrl(u.pathname + u.search);
          if (nw !== u.pathname + u.search) {
            input = new Request(nw, input);
          }
        }
      }
      return origFetch.call(this, input, init);
    };
  }

  const origXHROpen = XMLHttpRequest.prototype.open;
  XMLHttpRequest.prototype.open = function (method, url, ...rest) {
    return origXHROpen.call(this, method, rewriteUrl(url), ...rest);
  };

  const origWindowOpen = window.open;
  window.open = function (url, ...rest) {
    return origWindowOpen.call(this, rewriteUrl(url), ...rest);
  };

  const origSetAttr = Element.prototype.setAttribute;
  Element.prototype.setAttribute = function (name, val) {
    if ((name === 'src' || name === 'href') && typeof val === 'string') {
      val = rewriteUrl(val);
    }
    return origSetAttr.call(this, name, val);
  };

  document.addEventListener('click', (e) => {
    const a = e.target && e.target.closest ? e.target.closest('a[href]') : null;
    if (a) {
      const href = a.getAttribute('href') || '';
      const rw = rewriteUrl(href);
      if (rw !== href) a.setAttribute('href', rw);
    }
  }, true);

  // Seamlessly transform webdav-filemanager's #breadcrumb into:
  //   🏠 › [hostdzire]: / [sub1] / [sub2]
  // - Click 🏠 -> return to OmniPulse all-drives home (/drive)
  // - Click [hostdzire] or / -> navigate to this drive's root (/)
  function enhanceBreadcrumb() {
    const bc = document.getElementById('breadcrumb');
    if (!bc || !MOUNT_NAME) return;
    if (bc.querySelector('[data-op-root-crumb="1"]')) return;
    const nodeRootBtn = bc.querySelector('.crumb[data-nav-path="/"]');
    if (!nodeRootBtn) return;

    const subCrumbs = bc.querySelectorAll('.crumb[data-nav-path]:not([data-nav-path="/"])');
    const isAtRoot = subCrumbs.length === 0;

    // Remove the original separator directly after the root crumb (replaced by explicit "/" root crumb)
    // and convert remaining path separators to "/"
    const origSeps = Array.from(bc.querySelectorAll('.crumb-sep'));
    origSeps.forEach((sepEl, idx) => {
      if (idx === 0 && sepEl.previousElementSibling === nodeRootBtn) {
        sepEl.remove();
      } else {
        sepEl.textContent = '/';
        sepEl.classList.add('op-crumb-path-sep');
      }
    });

    // Special highlighted host/drive badge:
    // - Left click -> return to this drive's root (/)
    // - Right click -> open machine / drive switcher menu in parent
    nodeRootBtn.className = 'crumb op-crumb-host';
    nodeRootBtn.textContent = MOUNT_NAME;
    nodeRootBtn.title = `左键返回「${MOUNT_NAME}」根目录 (/) · 右键切换机器/云盘`;
    nodeRootBtn.addEventListener('contextmenu', (e) => {
      e.preventDefault();
      e.stopPropagation();
      const rect = nodeRootBtn.getBoundingClientRect();
      try {
        window.parent.postMessage({
          type: 'omnipulse-drive-host-menu',
          mountId: MOUNT_ID,
          mountName: MOUNT_NAME,
          clientX: e.clientX,
          clientY: e.clientY,
          rect: { left: rect.left, top: rect.top, right: rect.right, bottom: rect.bottom },
        }, window.location.origin);
      } catch {}
    });

    // Compact 🏠 button before host badge -> returns to all-drives home (/drive)
    const homeBtn = document.createElement('button');
    homeBtn.type = 'button';
    homeBtn.className = 'crumb op-crumb-home';
    homeBtn.setAttribute('data-op-root-crumb', '1');
    homeBtn.textContent = '🏠';
    homeBtn.title = '返回全部存储首页';
    homeBtn.setAttribute('aria-label', '返回全部存储首页');
    homeBtn.addEventListener('click', (e) => {
      e.preventDefault();
      e.stopPropagation();
      try {
        window.parent.postMessage({ type: 'omnipulse-drive-root' }, window.location.origin);
      } catch {}
    });

    const homeSep = document.createElement('span');
    homeSep.className = 'crumb-sep op-crumb-home-sep';
    homeSep.textContent = '›';

    const colon = document.createElement('span');
    colon.className = 'op-crumb-colon';
    colon.textContent = ':';

    const slashBtn = document.createElement('button');
    slashBtn.type = 'button';
    slashBtn.className = 'crumb op-crumb-slash' + (isAtRoot ? ' active' : '');
    slashBtn.setAttribute('data-nav-path', '/');
    slashBtn.textContent = '/';
    slashBtn.title = `当前驱动器根目录 (${MOUNT_NAME}:/)`;

    bc.insertBefore(homeSep, nodeRootBtn);
    bc.insertBefore(homeBtn, homeSep);
    nodeRootBtn.insertAdjacentElement('afterend', colon);
    colon.insertAdjacentElement('afterend', slashBtn);
  }

  function wireHeaderControls() {
    const settingsBtn = document.getElementById('settingsBtn');
    if (settingsBtn) {
      settingsBtn.removeAttribute('onclick');
      settingsBtn.style.display = 'inline-flex';
      settingsBtn.title = '网盘与 WebDAV 设置';
      settingsBtn.addEventListener('click', (e) => {
        e.preventDefault();
        e.stopPropagation();
        try {
          window.parent.postMessage({
            type: 'omnipulse-drive-settings',
            mountId: MOUNT_ID,
          }, window.location.origin);
        } catch {}
      }, true);
    }

    const titleEl = document.querySelector('.header-title');
    if (titleEl) {
      titleEl.style.cursor = 'pointer';
      titleEl.title = '返回网盘根目录';
      titleEl.addEventListener('click', () => {
        try {
          window.parent.postMessage({ type: 'omnipulse-drive-root' }, window.location.origin);
        } catch {}
      });
    }
  }

  function formatWithMount(val) {
    if (!MOUNT_NAME || !val) return val;
    const trimmed = val.trim();
    if (!trimmed) return val;
    if (trimmed === '获取中...' || trimmed === '不可用' || trimmed === '获取失败' || trimmed === '--') {
      return val;
    }
    const prefix = MOUNT_NAME + ':';
    if (trimmed.startsWith(prefix)) return trimmed;
    return prefix + trimmed;
  }

  function enhancePropPaths() {
    if (!MOUNT_NAME) return;
    ['propPath', 'propRealPath'].forEach((id) => {
      const el = document.getElementById(id);
      if (!el) return;
      const cur = el.textContent || '';
      const next = formatWithMount(cur);
      if (next !== cur) {
        el.textContent = next;
      }
      if (id === 'propRealPath') {
        const t = el.title || '';
        if (t) {
          const nt = formatWithMount(t);
          if (nt !== t) el.title = nt;
        }
      }
    });
  }

  window.addEventListener('message', (e) => {
    if (e.origin !== window.location.origin || !e.data) return;
    if (e.data.type === 'omnipulse-theme') {
      applyThemeVars(e.data.resolvedMode, e.data.vars);
    } else if (e.data.type === 'omnipulse-drive-reload') {
      try {
        if (window.__OP_FM && typeof window.__OP_FM.reload === 'function') {
          window.__OP_FM.reload();
        }
      } catch {}
    } else if (e.data.type === 'omnipulse-drive-navigate') {
      try {
        if (window.__OP_FM && typeof window.__OP_FM.loadFiles === 'function') {
          if (typeof window.__OP_FM.showBrowserPage === 'function') window.__OP_FM.showBrowserPage();
          window.__OP_FM.loadFiles(e.data.path || '/');
        }
      } catch {}
    } else if (e.data.type === 'omnipulse-drive-action') {
      try {
        const fm = window.__OP_FM;
        if (!fm) return;
        const act = e.data.action || '';
        if (act === 'upload' && fm.openUploadModal) fm.openUploadModal('files');
        else if (act === 'upload-url' && fm.openUploadModal) fm.openUploadModal('url');
        else if (act === 'create' && fm.openCreateModal) fm.openCreateModal();
        else if (act === 'transfers' && fm.openDownloadPage) fm.openDownloadPage(e.data.tab || 'upload');
        else if (act === 'links' && fm.openLinksPage) fm.openLinksPage();
        else if (act === 'trash' && fm.openFileTrashPage) fm.openFileTrashPage();
        else if (act === 'reload' && fm.reload) fm.reload();
      } catch {}
    } else if (e.data.type === 'omnipulse-cross-transfers-sync') {
      try {
        if (window.__OP_FM && typeof window.__OP_FM.onCrossTransfersSync === 'function') {
          window.__OP_FM.onCrossTransfersSync(e.data.jobs || [], e.data.unit || '');
        }
      } catch {}
    } else if (e.data.type === 'omnipulse-shelf-drop-hover') {
      handleShelfDropHover(e.data);
    } else if (e.data.type === 'omnipulse-local-drop-clear') {
      clearLocalDropVisuals();
    } else if (e.data.type === 'omnipulse-local-move-execute') {
      clearLocalDropVisuals();
      const fm = window.__OP_FM;
      if (fm && typeof fm.movePathsToDir === 'function' && Array.isArray(e.data.sources) && e.data.dest) {
        fm.movePathsToDir(e.data.sources, e.data.dest);
      }
    } else if (e.data.type === 'omnipulse-shelf-hover-suppress') {
      shelfPointerActive = !!e.data.suppressed;
      document.documentElement.classList.toggle('op-shelf-suppress-hover', shelfPointerActive || activeIframeDrag);
    } else if (e.data.type === 'omnipulse-shelf-collect-selected') {
      const items = collectSelectedItems();
      try {
        window.parent.postMessage({
          type: 'omnipulse-shelf-collected',
          mountId: MOUNT_ID,
          mountName: MOUNT_NAME,
          items,
        }, window.location.origin);
      } catch {}
    } else if (e.data.type === 'omnipulse-shelf-query-current-dir') {
      const fm = window.__OP_FM;
      const curPath = (fm && typeof fm.getCurPath === 'function') ? (fm.getCurPath() || '/') : '/';
      try {
        window.parent.postMessage({
          type: 'omnipulse-shelf-current-dir',
          reqId: e.data.reqId || '',
          mountId: MOUNT_ID,
          mountName: MOUNT_NAME,
          destDir: curPath,
        }, window.location.origin);
      } catch {}
    }
  });

  // ==================== Cross-Drive Floating Shelf & Local Folder Drag Bridge ====================
  let dropBannerEl = null;
  let lastHotFolderEl = null;
  let lastHotCrumbEl = null;
  let activeLocalDropEl = null;
  let activeLocalDropTarget = null;
  let shelfPointerActive = false;
  let activeIframeDrag = false;

  function normalizeDrivePath(p) {
    const clean = ('/' + String(p || '/').replace(/^\/+|\/+$/g, '')).replace(/\/+$/, '');
    return clean || '/';
  }

  function parentDrivePath(p) {
    const clean = normalizeDrivePath(p);
    if (clean === '/') return '/';
    const idx = clean.lastIndexOf('/');
    return idx <= 0 ? '/' : clean.slice(0, idx);
  }

  function isValidLocalMoveTarget(srcPaths, destDir) {
    if (!Array.isArray(srcPaths) || !srcPaths.length || !destDir) return false;
    const dst = normalizeDrivePath(destDir);
    return srcPaths.every((raw) => {
      const src = normalizeDrivePath(raw);
      if (!src || src === '/') return false;
      if (dst === src || dst.startsWith(src + '/')) return false;
      if (parentDrivePath(src) === dst) return false;
      return true;
    });
  }

  document.addEventListener('mousemove', () => {
    if (!shelfPointerActive && !activeIframeDrag && document.documentElement.classList.contains('op-shelf-suppress-hover')) {
      document.documentElement.classList.remove('op-shelf-suppress-hover');
    }
  }, true);

  function ensureDropBanner() {
    if (dropBannerEl && dropBannerEl.isConnected) return dropBannerEl;
    dropBannerEl = document.createElement('div');
    dropBannerEl.className = 'op-shelf-drop-banner';
    document.body.appendChild(dropBannerEl);
    return dropBannerEl;
  }

  function clearShelfDropVisuals() {
    if (lastHotFolderEl) {
      lastHotFolderEl.classList.remove('op-drop-folder-hot');
      lastHotFolderEl = null;
    }
    if (lastHotCrumbEl) {
      lastHotCrumbEl.classList.remove('op-drop-crumb-hot');
      lastHotCrumbEl = null;
    }
    const browser = document.getElementById('browserPage');
    if (browser) browser.classList.remove('op-drop-area-hot');
    if (dropBannerEl) dropBannerEl.classList.remove('show');
  }

  function clearLocalDropVisuals() {
    if (activeLocalDropEl) {
      activeLocalDropEl.classList.remove('op-drop-folder-hot', 'op-drop-crumb-hot');
      activeLocalDropEl = null;
    }
    activeLocalDropTarget = null;
    if (dropBannerEl && !lastHotFolderEl && !lastHotCrumbEl) {
      dropBannerEl.classList.remove('show');
    }
  }

  function resolveLocalDropTarget(x, y, draggedPaths) {
    const fm = window.__OP_FM;
    const allFiles = (fm && typeof fm.getFiles === 'function') ? (fm.getFiles() || []) : [];
    try {
      const hit = document.elementFromPoint(x, y);
      if (!hit || !hit.closest) return null;
      const itemEl = hit.closest('#fileList .file-item');
      if (itemEl && itemEl.dataset.path) {
        const meta = allFiles.find((f) => f && f.path === itemEl.dataset.path);
        if (meta && meta.isDir && isValidLocalMoveTarget(draggedPaths, meta.path)) {
          return {
            el: itemEl,
            destDir: normalizeDrivePath(meta.path),
            label: meta.name || meta.path,
            isCrumb: false,
          };
        }
        return null;
      }
      const crumbEl = hit.closest('#breadcrumb .crumb[data-nav-path]');
      if (crumbEl) {
        const navPath = normalizeDrivePath(crumbEl.getAttribute('data-nav-path') || '/');
        if (isValidLocalMoveTarget(draggedPaths, navPath)) {
          return {
            el: crumbEl,
            destDir: navPath,
            label: navPath === '/' ? `${MOUNT_NAME || ''}:/` : navPath,
            isCrumb: true,
          };
        }
      }
    } catch {}
    return null;
  }

  function updateLocalDropHover(x, y, draggedItems) {
    const srcPaths = (draggedItems || []).map((it) => it && it.path).filter(Boolean);
    const hit = resolveLocalDropTarget(x, y, srcPaths);
    if (activeLocalDropEl && activeLocalDropEl !== (hit && hit.el)) {
      activeLocalDropEl.classList.remove('op-drop-folder-hot', 'op-drop-crumb-hot');
    }
    if (!hit) {
      activeLocalDropEl = null;
      activeLocalDropTarget = null;
      if (dropBannerEl) dropBannerEl.classList.remove('show');
      return null;
    }
    activeLocalDropEl = hit.el;
    activeLocalDropTarget = hit;
    hit.el.classList.add(hit.isCrumb ? 'op-drop-crumb-hot' : 'op-drop-folder-hot');
    const banner = ensureDropBanner();
    const cnt = srcPaths.length || 1;
    banner.textContent = hit.isCrumb
      ? `松手移动 ${cnt} 项到目录「${hit.label}」`
      : `松手移动 ${cnt} 项到文件夹「${hit.label}」`;
    banner.classList.add('show');
    return hit;
  }

  function handleShelfDropHover(msg) {
    if (!msg.active) {
      clearShelfDropVisuals();
      return;
    }
    const fm = window.__OP_FM;
    const curPath = (fm && typeof fm.getCurPath === 'function') ? (fm.getCurPath() || '/') : '/';
    const allFiles = (fm && typeof fm.getFiles === 'function') ? (fm.getFiles() || []) : [];

    let destDir = curPath;
    let folderEl = null;
    let crumbEl = null;
    try {
      const hit = document.elementFromPoint(msg.x, msg.y);
      const itemEl = hit && hit.closest ? hit.closest('#fileList .file-item') : null;
      if (itemEl && itemEl.dataset.path) {
        const meta = allFiles.find((f) => f && f.path === itemEl.dataset.path);
        if (meta && meta.isDir) {
          folderEl = itemEl;
          destDir = meta.path;
        }
      } else {
        const cEl = hit && hit.closest ? hit.closest('#breadcrumb .crumb[data-nav-path]') : null;
        if (cEl) {
          crumbEl = cEl;
          destDir = normalizeDrivePath(cEl.getAttribute('data-nav-path') || '/');
        }
      }
    } catch {}

    if (lastHotFolderEl && lastHotFolderEl !== folderEl) {
      lastHotFolderEl.classList.remove('op-drop-folder-hot');
    }
    if (lastHotCrumbEl && lastHotCrumbEl !== crumbEl) {
      lastHotCrumbEl.classList.remove('op-drop-crumb-hot');
    }
    lastHotFolderEl = folderEl;
    lastHotCrumbEl = crumbEl;
    const browser = document.getElementById('browserPage');
    if (folderEl) {
      folderEl.classList.add('op-drop-folder-hot');
      if (browser) browser.classList.remove('op-drop-area-hot');
    } else if (crumbEl) {
      crumbEl.classList.add('op-drop-crumb-hot');
      if (browser) browser.classList.remove('op-drop-area-hot');
    } else if (browser) {
      browser.classList.add('op-drop-area-hot');
    }

    const banner = ensureDropBanner();
    const cnt = Number(msg.count || 1);
    const verb = msg.mode === 'move' ? '移动' : '复制';
    const labelDir = destDir === '/' ? '/' : destDir;
    banner.textContent = (folderEl || crumbEl)
      ? `松手${verb} ${cnt} 项到文件夹「${MOUNT_NAME}:${labelDir}」`
      : `松手${verb} ${cnt} 项到当前目录「${MOUNT_NAME}:${labelDir}」`;
    banner.classList.add('show');

    try {
      window.parent.postMessage({
        type: 'omnipulse-shelf-drop-target',
        mountId: MOUNT_ID,
        mountName: MOUNT_NAME,
        destDir,
      }, window.location.origin);
    } catch {}
  }

  let suppressNextClickUntil = 0;
  let suppressNextCtxUntil = 0;
  document.addEventListener('click', (e) => {
    if (Date.now() < suppressNextClickUntil) {
      e.preventDefault();
      e.stopPropagation();
    }
    try {
      window.parent.postMessage({ type: 'omnipulse-drive-close-menus' }, window.location.origin);
    } catch {}
  }, true);
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') {
      try {
        window.parent.postMessage({ type: 'omnipulse-drive-close-menus' }, window.location.origin);
      } catch {}
    }
  });
  document.addEventListener('contextmenu', (e) => {
    if (activeIframeDrag || Date.now() < suppressNextCtxUntil) {
      e.preventDefault();
      e.stopPropagation();
    }
  }, true);

  window.addEventListener('omnipulse-add-selected-to-shelf', () => {
    const items = collectSelectedItems();
    try {
      window.parent.postMessage({
        type: 'omnipulse-shelf-collected',
        mountId: MOUNT_ID,
        mountName: MOUNT_NAME,
        items,
      }, window.location.origin);
    } catch {}
  });

  function mapPathsToShelfItems(selPaths) {
    const fm = window.__OP_FM;
    const allFiles = (fm && typeof fm.getFiles === 'function') ? (fm.getFiles() || []) : [];
    return (selPaths || []).map((p) => {
      const meta = allFiles.find((f) => f && f.path === p);
      const name = (meta && meta.name) || p.split('/').filter(Boolean).pop() || p;
      return {
        mount_id: MOUNT_ID,
        mount_name: MOUNT_NAME,
        kind: DRIVE_KIND,
        path: p,
        name,
        is_dir: !!(meta && meta.isDir),
        size: (meta && meta.size) || 0,
      };
    }).filter((it) => it.path && it.path !== '/');
  }

  function collectSelectedItems() {
    if (!MOUNT_ID) return [];
    const fm = window.__OP_FM;
    const selPaths = (fm && typeof fm.getSelected === 'function') ? fm.getSelected() : [];
    return mapPathsToShelfItems(selPaths);
  }

  function buildItemsForPressedPath(pressedPath) {
    const fm = window.__OP_FM;
    let selPaths = (fm && typeof fm.getSelected === 'function') ? fm.getSelected() : [];
    if (!selPaths.includes(pressedPath)) {
      if (fm && typeof fm.selectOnly === 'function') fm.selectOnly(pressedPath);
      selPaths = [pressedPath];
    }
    return mapPathsToShelfItems(selPaths);
  }

  document.addEventListener('mousedown', (e) => {
    if (e.button !== 0 || !MOUNT_ID) return;
    if (e.target.closest('button, input, textarea, select, a, .ctx-menu, .modal, .file-check-wrap, .preview-overlay')) return;
    const itemEl = e.target.closest('#fileList .file-item');
    if (!itemEl || !itemEl.dataset.path) return;

    const pressedPath = itemEl.dataset.path;
    const startX = e.clientX;
    const startY = e.clientY;
    let dragging = false;
    let draggedItems = [];

    const onMove = (ev) => {
      if (!dragging) {
        if (Math.hypot(ev.clientX - startX, ev.clientY - startY) < 7) return;
        dragging = true;
        draggedItems = buildItemsForPressedPath(pressedPath);
        if (!draggedItems.length) {
          cleanup();
          return;
        }
        document.body.style.userSelect = 'none';
        activeIframeDrag = true;
        document.documentElement.classList.add('op-shelf-suppress-hover');
        const localHit = updateLocalDropHover(ev.clientX, ev.clientY, draggedItems);
        try {
          window.parent.postMessage({
            type: 'omnipulse-shelf-drag-start',
            items: draggedItems,
            clientX: ev.clientX,
            clientY: ev.clientY,
            localDropDest: localHit ? localHit.destDir : '',
            localDropLabel: localHit ? localHit.label : '',
          }, window.location.origin);
        } catch {}
      } else {
        const localHit = updateLocalDropHover(ev.clientX, ev.clientY, draggedItems);
        try {
          window.parent.postMessage({
            type: 'omnipulse-shelf-drag-move',
            clientX: ev.clientX,
            clientY: ev.clientY,
            localDropDest: localHit ? localHit.destDir : '',
            localDropLabel: localHit ? localHit.label : '',
          }, window.location.origin);
        } catch {}
      }
    };

    const cleanup = () => {
      window.removeEventListener('mousemove', onMove, true);
      window.removeEventListener('mouseup', onUp, true);
      window.removeEventListener('blur', onCancel);
      window.removeEventListener('keydown', onKey, true);
      document.body.style.userSelect = '';
      activeIframeDrag = false;
    };

    const onUp = (ev) => {
      const localHit = dragging ? (updateLocalDropHover(ev.clientX, ev.clientY, draggedItems) || activeLocalDropTarget) : null;
      const finalLocalDest = localHit ? localHit.destDir : '';
      clearLocalDropVisuals();
      cleanup();
      if (!dragging) return;
      // Keep hover suppressed until mouse actually moves back into iframe outside the shelf
      document.documentElement.classList.add('op-shelf-suppress-hover');
      suppressNextClickUntil = Date.now() + 180;
      try {
        window.parent.postMessage({
          type: 'omnipulse-shelf-drag-end',
          clientX: ev.clientX,
          clientY: ev.clientY,
          localDropDest: finalLocalDest,
        }, window.location.origin);
      } catch {}
    };

    const onCancel = () => {
      clearLocalDropVisuals();
      cleanup();
      if (!dragging) return;
      try {
        window.parent.postMessage({ type: 'omnipulse-shelf-drag-cancel' }, window.location.origin);
      } catch {}
    };

    const onKey = (ev) => {
      if (ev.key === 'Escape') onCancel();
    };

    window.addEventListener('mousemove', onMove, true);
    window.addEventListener('mouseup', onUp, true);
    window.addEventListener('blur', onCancel);
    window.addEventListener('keydown', onKey, true);
  });

  // Mobile touch gesture coordination:
  // - Quick vertical swipe -> native list scrolling
  // - Hold still for 800ms -> opens file context menu (handled by drive setupTouch, NOT hijacked here)
  // - Hold >= 280ms then move finger (>10px), OR deliberate horizontal swipe (>22px) -> drag into floating shelf
  document.addEventListener('touchstart', (e) => {
    if (!MOUNT_ID || e.touches.length !== 1) return;
    if (e.target.closest('button, input, textarea, select, a, .ctx-menu, .modal, .file-check-wrap, .preview-overlay')) return;
    const itemEl = e.target.closest('#fileList .file-item');
    if (!itemEl || !itemEl.dataset.path) return;

    const pressedPath = itemEl.dataset.path;
    const t0 = e.touches[0];
    const startX = t0.clientX;
    const startY = t0.clientY;
    let lastX = startX;
    let lastY = startY;
    let dragArmed = false;
    let dragging = false;
    let draggedItems = [];
    let armTimer = null;
    let ctxGuardTimer = null;
    let scrollAborted = false;

    // Suppress native browser ~500ms touch callout/contextmenu while holding so our 800ms menu & drag work cleanly
    const ctxMenuEl = document.getElementById('ctxMenu');
    let suppressNativeCtx = true;
    const onNativeCtx = (ev) => {
      if (suppressNativeCtx && ev.target && ev.target.closest && ev.target.closest('#fileList .file-item')) {
        ev.preventDefault();
        ev.stopPropagation();
      }
    };
    window.addEventListener('contextmenu', onNativeCtx, true);

    const cleanup = () => {
      suppressNativeCtx = false;
      window.removeEventListener('contextmenu', onNativeCtx, true);
      if (armTimer) {
        clearTimeout(armTimer);
        armTimer = null;
      }
      if (ctxGuardTimer) {
        clearTimeout(ctxGuardTimer);
        ctxGuardTimer = null;
      }
      window.removeEventListener('touchmove', onTouchMove, true);
      window.removeEventListener('touchend', onTouchEnd, true);
      window.removeEventListener('touchcancel', onTouchCancel, true);
      document.body.style.userSelect = '';
      activeIframeDrag = false;
      window.__OP_SHELF_DRAGGING = false;
    };

    const startTouchDrag = () => {
      if (dragging || scrollAborted) return;
      if (ctxMenuEl && ctxMenuEl.classList.contains('show')) {
        cleanup();
        return;
      }
      const items = buildItemsForPressedPath(pressedPath);
      if (!items.length) {
        cleanup();
        return;
      }
      draggedItems = items;
      dragging = true;
      activeIframeDrag = true;
      window.__OP_SHELF_DRAGGING = true;
      suppressNextClickUntil = Date.now() + 700;
      suppressNextCtxUntil = Date.now() + 900;
      document.body.style.userSelect = 'none';
      document.documentElement.classList.add('op-shelf-suppress-hover');
      try {
        if (navigator.vibrate) navigator.vibrate(20);
      } catch {}
      const localHit = updateLocalDropHover(lastX, lastY, draggedItems);
      try {
        window.parent.postMessage({
          type: 'omnipulse-shelf-drag-start',
          items,
          clientX: lastX,
          clientY: lastY,
          isTouch: true,
          localDropDest: localHit ? localHit.destDir : '',
          localDropLabel: localHit ? localHit.label : '',
        }, window.location.origin);
      } catch {}
    };

    // Arm drag after 280ms WITHOUT triggering drag yet — if user keeps holding still until 800ms, context menu opens!
    armTimer = setTimeout(() => {
      armTimer = null;
      if (!scrollAborted && !(ctxMenuEl && ctxMenuEl.classList.contains('show'))) {
        dragArmed = true;
      }
    }, 280);

    // At 780ms, if still not dragging, yield cleanly to the 800ms context menu
    ctxGuardTimer = setTimeout(() => {
      ctxGuardTimer = null;
      if (!dragging) {
        dragArmed = false;
        scrollAborted = true;
        cleanup();
      }
    }, 780);

    const onTouchMove = (ev) => {
      if (!ev.touches || ev.touches.length !== 1) {
        onTouchCancel();
        return;
      }
      const t = ev.touches[0];
      lastX = t.clientX;
      lastY = t.clientY;
      if (!dragging) {
        if (ctxMenuEl && ctxMenuEl.classList.contains('show')) {
          cleanup();
          return;
        }
        const dx = lastX - startX;
        const dy = lastY - startY;
        const dist = Math.hypot(dx, dy);
        if (dist <= 10) return;

        // If user already held >= 280ms and now moves, OR performs deliberate horizontal swipe -> start drag to shelf
        const deliberateHorizontal = Math.abs(dx) > 22 && Math.abs(dx) > Math.abs(dy) * 1.6;
        if (dragArmed || deliberateHorizontal) {
          ev.preventDefault();
          startTouchDrag();
          return;
        }
        // Quick vertical movement -> native list scroll, abort drag cleanly
        scrollAborted = true;
        cleanup();
        return;
      }
      ev.preventDefault();
      const localHit = updateLocalDropHover(lastX, lastY, draggedItems);
      try {
        window.parent.postMessage({
          type: 'omnipulse-shelf-drag-move',
          clientX: lastX,
          clientY: lastY,
          isTouch: true,
          localDropDest: localHit ? localHit.destDir : '',
          localDropLabel: localHit ? localHit.label : '',
        }, window.location.origin);
      } catch {}
    };

    const onTouchEnd = (ev) => {
      const wasDragging = dragging;
      const ct = (ev.changedTouches && ev.changedTouches[0]) || null;
      if (ct) {
        lastX = ct.clientX;
        lastY = ct.clientY;
      }
      const localHit = wasDragging ? (updateLocalDropHover(lastX, lastY, draggedItems) || activeLocalDropTarget) : null;
      const finalLocalDest = localHit ? localHit.destDir : '';
      clearLocalDropVisuals();
      cleanup();
      if (!wasDragging) return;
      ev.preventDefault();
      suppressNextClickUntil = Date.now() + 450;
      suppressNextCtxUntil = Date.now() + 500;
      try {
        window.parent.postMessage({
          type: 'omnipulse-shelf-drag-end',
          clientX: lastX,
          clientY: lastY,
          isTouch: true,
          localDropDest: finalLocalDest,
        }, window.location.origin);
      } catch {}
    };

    const onTouchCancel = () => {
      const wasDragging = dragging;
      clearLocalDropVisuals();
      cleanup();
      if (!wasDragging) return;
      try {
        window.parent.postMessage({ type: 'omnipulse-shelf-drag-cancel' }, window.location.origin);
      } catch {}
    };

    window.addEventListener('touchmove', onTouchMove, { capture: true, passive: false });
    window.addEventListener('touchend', onTouchEnd, { capture: true, passive: false });
    window.addEventListener('touchcancel', onTouchCancel, true);
  }, { passive: true });

  window.addEventListener('DOMContentLoaded', () => {
    wireHeaderControls();
    enhanceBreadcrumb();
    enhancePropPaths();
    const bc = document.getElementById('breadcrumb');
    if (bc && typeof MutationObserver !== 'undefined') {
      const obs = new MutationObserver(() => enhanceBreadcrumb());
      obs.observe(bc, { childList: true });
    }
    if (MOUNT_NAME && typeof MutationObserver !== 'undefined') {
      ['propPath', 'propRealPath'].forEach((id) => {
        const el = document.getElementById(id);
        if (!el) return;
        const pObs = new MutationObserver(() => enhancePropPaths());
        pObs.observe(el, { childList: true, characterData: true, subtree: true });
      });
    }
    const appEl = document.getElementById('appContainer');
    const notifyVisible = () => {
      const fire = () => {
        enhanceBreadcrumb();
        wireHeaderControls();
        try {
          window.parent.postMessage({ type: 'omnipulse-drive-visible' }, window.location.origin);
        } catch {}
      };
      if (typeof requestAnimationFrame === 'function') requestAnimationFrame(() => requestAnimationFrame(fire));
      else fire();
    };
    if (appEl && !appEl.classList.contains('app-hidden')) {
      notifyVisible();
    } else if (appEl && typeof MutationObserver !== 'undefined') {
      const aObs = new MutationObserver(() => {
        if (!appEl.classList.contains('app-hidden')) {
          aObs.disconnect();
          notifyVisible();
        }
      });
      aObs.observe(appEl, { attributes: true, attributeFilter: ['class'] });
    }
    try {
      window.parent.postMessage({ type: 'omnipulse-embed-ready', module: 'drive' }, window.location.origin);
    } catch {}

    // Forward top-of-list pull-to-refresh gesture to OmniPulse parent shell on touch/PWA devices
    (function wireEmbedPullToRefresh() {
      if (window.parent === window) return;
      const isTouchLike = () => window.matchMedia && window.matchMedia('(max-width: 820px), (hover: none) and (pointer: coarse)').matches;
      let active = false;
      let pulling = false;
      let startX = 0;
      let startY = 0;
      let lastPull = 0;

      const atTop = (target) => {
        if ((window.scrollY || window.pageYOffset || 0) > 2) return false;
        if (document.documentElement && document.documentElement.scrollTop > 2) return false;
        if (document.body && document.body.scrollTop > 2) return false;
        const se = document.scrollingElement;
        if (se && se.scrollTop > 2) return false;
        let el = target && target.nodeType === 1 ? target : target?.parentElement;
        while (el) {
          if (el.scrollTop > 2) return false;
          el = el.parentElement;
        }
        return true;
      };

      const hasOpenModal = () => !!document.querySelector('.modal.show, .modal-backdrop:not(.hidden), [role="dialog"]:not(.hidden)');

      document.addEventListener('touchstart', (e) => {
        active = false;
        pulling = false;
        lastPull = 0;
        if (!isTouchLike() || !e.touches || e.touches.length !== 1 || hasOpenModal()) return;
        const t = e.target && e.target.nodeType === 1 ? e.target : e.target?.parentElement;
        if (t && t.closest && t.closest('input, textarea, select, [contenteditable="true"], .cm-editor')) return;
        if (!atTop(t)) return;
        startX = e.touches[0].clientX;
        startY = e.touches[0].clientY;
        active = true;
      }, { passive: true });

      document.addEventListener('touchmove', (e) => {
        if (!active || !e.touches || e.touches.length !== 1) return;
        if (!atTop(e.target)) {
          if (pulling) {
            try { window.parent.postMessage({ type: 'omnipulse-drive-ptr', phase: 'cancel' }, window.location.origin); } catch {}
          }
          active = false;
          pulling = false;
          lastPull = 0;
          return;
        }
        const dx = e.touches[0].clientX - startX;
        const dy = e.touches[0].clientY - startY;
        if (!pulling) {
          if (dy < -10) {
            active = false;
            return;
          }
          if (Math.abs(dx) > 16 && Math.abs(dx) > Math.max(0, dy) * 1.15) {
            active = false;
            return;
          }
          if (dy < 12) return;
          if (Math.abs(dx) > dy * 1.15) {
            active = false;
            return;
          }
          pulling = true;
        }
        if (dy <= 4) {
          lastPull = 0;
          pulling = false;
          try { window.parent.postMessage({ type: 'omnipulse-drive-ptr', phase: 'cancel' }, window.location.origin); } catch {}
          return;
        }
        lastPull = Math.min(88, (dy - 8) * 0.65);
        try { window.parent.postMessage({ type: 'omnipulse-drive-ptr', phase: 'move', pull: lastPull }, window.location.origin); } catch {}
      }, { passive: true });

      const finish = () => {
        if (!active) return;
        const wasPulling = pulling;
        const pull = lastPull;
        active = false;
        pulling = false;
        lastPull = 0;
        if (wasPulling) {
          try { window.parent.postMessage({ type: 'omnipulse-drive-ptr', phase: 'release', pull }, window.location.origin); } catch {}
        }
      };
      document.addEventListener('touchend', finish, { passive: true });
      document.addEventListener('touchcancel', () => {
        if (pulling) {
          try { window.parent.postMessage({ type: 'omnipulse-drive-ptr', phase: 'cancel' }, window.location.origin); } catch {}
        }
        active = false;
        pulling = false;
        lastPull = 0;
      }, { passive: true });
    })();
  });
})();
