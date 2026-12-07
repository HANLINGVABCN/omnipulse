(() => {
  const BASE = '/embed/shellpilot';

  function applyThemeVars(resolvedMode, vars) {
    const mode = resolvedMode === 'light' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-resolved-mode', mode);
    if (!vars) return;
    const s = document.documentElement.style;
    if (vars['--ui-bg']) s.setProperty('--bg', vars['--ui-bg']);
    if (vars['--ui-sidebar']) s.setProperty('--panel', vars['--ui-sidebar']);
    if (vars['--ui-surface-2']) s.setProperty('--panel2', vars['--ui-surface-2']);
    if (vars['--ui-surface']) s.setProperty('--card', vars['--ui-surface']);
    if (vars['--ui-border']) s.setProperty('--border', vars['--ui-border']);
    if (vars['--ui-border-hi']) s.setProperty('--border2', vars['--ui-border-hi']);
    if (vars['--ui-text']) s.setProperty('--text', vars['--ui-text']);
    if (vars['--ui-muted']) {
      s.setProperty('--muted', vars['--ui-muted']);
      s.setProperty('--faint', vars['--ui-muted']);
    }
    if (vars['--ui-accent']) s.setProperty('--accent', vars['--ui-accent']);
    if (vars['--ui-accent-soft']) s.setProperty('--accent-dim', vars['--ui-accent-soft']);
    if (vars['--ui-ok']) s.setProperty('--green', vars['--ui-ok']);
    if (vars['--ui-danger']) s.setProperty('--red', vars['--ui-danger']);
    if (vars['--ui-warn']) s.setProperty('--amber', vars['--ui-warn']);
    try {
      window.dispatchEvent(new CustomEvent('omnipulse-theme-changed', { detail: { mode, vars } }));
    } catch {}
  }

  // Synchronously pull parent OmniPulse theme tokens on Frame 0 (zero color flash!)
  try {
    if (window.parent && window.parent !== window && window.parent.document) {
      const pe = window.parent.document.documentElement;
      const cs = window.parent.getComputedStyle(pe);
      const keys = [
        '--ui-bg', '--ui-sidebar', '--ui-surface-2', '--ui-surface',
        '--ui-border', '--ui-border-hi', '--ui-text', '--ui-muted',
        '--ui-accent', '--ui-accent-soft', '--ui-ok', '--ui-danger', '--ui-warn',
      ];
      const vars = {};
      keys.forEach((k) => {
        const v = cs.getPropertyValue(k).trim();
        if (v) vars[k] = v;
      });
      applyThemeVars(pe.getAttribute('data-resolved-mode') || 'dark', vars);
    }
  } catch {}

  function rewriteHttpUrl(u) {
    if (typeof u !== 'string') return u;
    if (u.startsWith(BASE + '/')) return u;
    if (u.startsWith('/api/integrations/shellpilot/')) return u;
    if (u.startsWith('/api/') || u === '/api' || u.startsWith('/mcp/') || u === '/shellpilot.svg') {
      return BASE + u;
    }
    return u;
  }

  function rewriteWsUrl(u) {
    if (typeof u !== 'string') return u;
    try {
      const parsed = new URL(u, window.location.href);
      if (parsed.host === window.location.host && !parsed.pathname.startsWith(BASE + '/')) {
        if (parsed.pathname === '/ws' || parsed.pathname.startsWith('/ws/') || parsed.pathname.startsWith('/api/')) {
          parsed.pathname = BASE + parsed.pathname;
          return parsed.toString();
        }
      }
    } catch {}
    return u;
  }

  const origFetch = window.fetch;
  if (origFetch) {
    window.fetch = function (input, init) {
      if (typeof input === 'string') {
        input = rewriteHttpUrl(input);
      } else if (input instanceof Request) {
        const u = new URL(input.url, location.origin);
        if (u.origin === location.origin) {
          const nw = rewriteHttpUrl(u.pathname) + u.search;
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
    return origXHROpen.call(this, method, rewriteHttpUrl(url), ...rest);
  };

  if (window.EventSource) {
    const OrigES = window.EventSource;
    window.EventSource = function (url, cfg) {
      return new OrigES(rewriteHttpUrl(url), cfg);
    };
    window.EventSource.prototype = OrigES.prototype;
  }

  const OrigWS = window.WebSocket;
  window.WebSocket = function (url, protocols) {
    const rw = rewriteWsUrl(url);
    return protocols !== undefined ? new OrigWS(rw, protocols) : new OrigWS(rw);
  };
  window.WebSocket.prototype = OrigWS.prototype;
  window.WebSocket.CONNECTING = OrigWS.CONNECTING;
  window.WebSocket.OPEN = OrigWS.OPEN;
  window.WebSocket.CLOSING = OrigWS.CLOSING;
  window.WebSocket.CLOSED = OrigWS.CLOSED;

  const origSetAttr = Element.prototype.setAttribute;
  Element.prototype.setAttribute = function (name, val) {
    if ((name === 'src' || name === 'href') && typeof val === 'string') {
      val = rewriteHttpUrl(val);
    }
    return origSetAttr.call(this, name, val);
  };

  window.addEventListener('DOMContentLoaded', () => {
    try {
      window.parent.postMessage({ type: 'omnipulse-embed-ready', module: 'shellpilot' }, window.location.origin);
    } catch {}
  });

  window.addEventListener('message', (e) => {
    if (e.origin !== window.location.origin || !e.data) return;
    if (e.data.type === 'omnipulse-theme') {
      applyThemeVars(e.data.resolvedMode, e.data.vars);
    }
  });
})();
