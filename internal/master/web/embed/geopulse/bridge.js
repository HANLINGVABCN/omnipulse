(() => {
  try {
    const opToken = localStorage.getItem('omnipulse_token') || '';
    if (opToken) {
      localStorage.setItem('geopulse_session', opToken);
    }
    const opMode = localStorage.getItem('omnipulse_mode') || 'dark';
    const resolved = opMode === 'system'
      ? (window.matchMedia && !window.matchMedia('(prefers-color-scheme: dark)').matches ? 'light' : 'dark')
      : (opMode === 'light' ? 'light' : 'dark');
    localStorage.setItem('geopulse_theme', resolved);
    document.documentElement.setAttribute('data-theme', resolved);
  } catch {}

  const VAR_MAP = {
    '--ui-bg': '--bg',
    '--ui-surface': '--surface',
    '--ui-surface-2': '--surface-2',
    '--ui-hover': '--surface-hover',
    '--ui-border': '--border',
    '--ui-border-hi': '--border-hi',
    '--ui-text': '--text',
    '--ui-text-2': '--text-2',
    '--ui-muted': '--muted',
    '--ui-accent': '--accent',
    '--ui-accent-soft': '--accent-soft',
    '--ui-ok': '--ok',
    '--ui-ok-soft': '--ok-soft',
    '--ui-warn': '--warn',
    '--ui-warn-soft': '--warn-soft',
    '--ui-danger': '--danger',
    '--ui-danger-soft': '--danger-soft',
    '--ui-shadow': '--shadow',
  };

  function applyThemeMsg(msg) {
    if (!msg || msg.type !== 'omnipulse-theme') return;
    const mode = msg.resolvedMode === 'light' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', mode);
    try { localStorage.setItem('geopulse_theme', mode); } catch {}
    const vars = msg.vars || {};
    const rootStyle = document.documentElement.style;
    for (const [src, dst] of Object.entries(VAR_MAP)) {
      if (vars[src]) rootStyle.setProperty(dst, vars[src]);
    }
    if (vars['--ui-surface']) {
      rootStyle.setProperty('--glass', vars['--ui-surface']);
    }
    if (vars['--ui-ok']) rootStyle.setProperty('--agent', vars['--ui-ok']);
    if (vars['--ui-ok-soft']) rootStyle.setProperty('--agent-bg', vars['--ui-ok-soft']);
    if (vars['--ui-warn']) rootStyle.setProperty('--proxy', vars['--ui-warn']);
    if (vars['--ui-warn-soft']) rootStyle.setProperty('--proxy-bg', vars['--ui-warn-soft']);
  }

  function dispatchFocusState(mode, nodeId, nodeAlias) {
    const state = {
      mode: mode === 'single' && nodeId ? 'single' : 'multi',
      nodeId: mode === 'single' ? String(nodeId || '').trim() : '',
      nodeAlias: mode === 'single' ? String(nodeAlias || '').trim() : '',
    };
    window.__omnipulseFocusState = state;
    window.dispatchEvent(new CustomEvent('omnipulse:focus-node', { detail: state }));
  }

  try {
    const initMode = localStorage.getItem('omnipulse_work_mode') || 'multi';
    const initNode = localStorage.getItem('omnipulse_focus_node') || '';
    const initAlias = localStorage.getItem('omnipulse_focus_node_alias') || '';
    window.__omnipulseFocusState = {
      mode: initMode === 'single' && initNode ? 'single' : 'multi',
      nodeId: initMode === 'single' ? initNode : '',
      nodeAlias: initMode === 'single' ? initAlias : '',
    };
  } catch {}

  window.addEventListener('message', (e) => {
    if (e.origin === window.location.origin) {
      if (e.data && e.data.type === 'omnipulse-theme') {
        applyThemeMsg(e.data);
      } else if (e.data && e.data.type === 'omnipulse-focus-node') {
        dispatchFocusState(e.data.mode, e.data.nodeId, e.data.nodeAlias);
      }
    }
  });

  window.addEventListener('DOMContentLoaded', () => {
    if (window.self !== window.top) {
      ['btnToggleTheme', 'btnLogout'].forEach(id => {
        const el = document.getElementById(id);
        if (el) el.style.display = 'none';
      });
    }
    try {
      window.parent.postMessage({ type: 'omnipulse-embed-ready', module: 'geopulse' }, window.location.origin);
    } catch {}
  });
})();
