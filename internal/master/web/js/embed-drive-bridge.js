(() => {
  const BASE = (window.__OP_DRIVE_BASE || '').replace(/\/+$/, '');
  const MOUNT_NAME = window.__OP_DRIVE_MOUNT_NAME || '';
  const MOUNT_ID = window.__OP_DRIVE_MOUNT_ID || '';
  const DRIVE_KIND = window.__OP_DRIVE_KIND || 'node';
  const PREFIXES = ['/api/', '/dav/', '/s/', '/download/', '/speedtest/'];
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
        if (lp === '/' || lp === '') key = '/api/list?path=/';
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

  // Seamlessly prepend OmniPulse unified "🏠 根目录" before this machine's root crumb
  // inside webdav-filemanager's OWN #breadcrumb bar (zero duplicate path bars!).
  function enhanceBreadcrumb() {
    const bc = document.getElementById('breadcrumb');
    if (!bc || !MOUNT_NAME) return;
    if (bc.querySelector('[data-op-root-crumb="1"]')) return;
    const nodeRootBtn = bc.querySelector('.crumb[data-nav-path="/"]');
    if (!nodeRootBtn) return;

    nodeRootBtn.textContent = MOUNT_NAME;

    const rootBtn = document.createElement('button');
    rootBtn.type = 'button';
    rootBtn.className = 'crumb';
    rootBtn.setAttribute('data-op-root-crumb', '1');
    rootBtn.textContent = '🏠 根目录';
    rootBtn.addEventListener('click', (e) => {
      e.preventDefault();
      e.stopPropagation();
      try {
        window.parent.postMessage({ type: 'omnipulse-drive-root' }, window.location.origin);
      } catch {}
    });

    const sep = document.createElement('span');
    sep.className = 'crumb-sep';
    sep.textContent = '›';

    bc.insertBefore(sep, nodeRootBtn);
    bc.insertBefore(rootBtn, sep);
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
    if (e.origin === window.location.origin && e.data && e.data.type === 'omnipulse-theme') {
      applyThemeVars(e.data.resolvedMode, e.data.vars);
    }
  });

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
  });
})();
