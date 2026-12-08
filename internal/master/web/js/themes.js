import { api } from './api.js?v=66';

export const THEMES = [
  { id: 'amber', name: '琥珀炭黑', color: '#e2a85c' },
  { id: 'cobalt', name: '深空钴蓝', color: '#3b82f6' },
  { id: 'emerald', name: '翡翠极光', color: '#10b981' },
  { id: 'violet', name: '星云紫灰', color: '#818cf8' },
  { id: 'mono', name: '纯粹黑白', color: '#888888' },
];

export const MODES = [
  { id: 'dark', name: '深色' },
  { id: 'light', name: '浅色' },
  { id: 'system', name: '跟随系统' },
];

const mq = window.matchMedia ? window.matchMedia('(prefers-color-scheme: dark)') : null;

export function getThemeState() {
  const root = document.documentElement;
  const ssrTheme = root.getAttribute('data-theme') || 'amber';
  const ssrMode = root.getAttribute('data-mode') || 'dark';
  return {
    theme: localStorage.getItem('omnipulse_theme') || ssrTheme,
    mode: localStorage.getItem('omnipulse_mode') || ssrMode,
  };
}

export function resolveMode(mode) {
  if (mode === 'system') {
    return mq && !mq.matches ? 'light' : 'dark';
  }
  return mode === 'light' ? 'light' : 'dark';
}

export function broadcastThemeToEmbeds(targetWin = null) {
  const st = getThemeState();
  const resolvedMode = resolveMode(st.mode);
  const cs = getComputedStyle(document.documentElement);
  const keys = [
    '--ui-bg', '--ui-sidebar', '--ui-surface', '--ui-surface-2', '--ui-hover',
    '--ui-border', '--ui-border-hi', '--ui-text', '--ui-text-2', '--ui-muted',
    '--ui-accent', '--ui-accent-fg', '--ui-accent-soft',
    '--ui-ok', '--ui-ok-soft', '--ui-warn', '--ui-warn-soft',
    '--ui-danger', '--ui-danger-soft', '--ui-term-bg', '--ui-term-fg', '--ui-shadow',
  ];
  const vars = {};
  for (const k of keys) {
    const v = cs.getPropertyValue(k).trim();
    if (v) vars[k] = v;
  }
  const msg = { type: 'omnipulse-theme', theme: st.theme, mode: st.mode, resolvedMode, vars };
  if (targetWin && typeof targetWin.postMessage === 'function') {
    try { targetWin.postMessage(msg, window.location.origin); } catch {}
    return;
  }
  document.querySelectorAll('iframe[data-embed-frame]').forEach(fr => {
    try {
      if (fr.contentWindow) fr.contentWindow.postMessage(msg, window.location.origin);
    } catch {}
  });
}

export function applyTheme(theme, mode, persistServer = false) {
  const t = THEMES.some(x => x.id === theme) ? theme : 'amber';
  const m = MODES.some(x => x.id === mode) ? mode : 'dark';
  localStorage.setItem('omnipulse_theme', t);
  localStorage.setItem('omnipulse_mode', m);

  const root = document.documentElement;
  root.setAttribute('data-theme', t);
  root.setAttribute('data-mode', m);
  root.setAttribute('data-resolved-mode', resolveMode(m));

  document.querySelectorAll('[data-theme-pick]').forEach(btn => {
    btn.classList.toggle('active', btn.dataset.themePick === t);
  });

  broadcastThemeToEmbeds();

  if (persistServer) {
    api('/api/ui/prefs', { method: 'PUT', json: { theme: t, mode: m }, skipAuth: true }).catch(() => {});
  }
}

export function initThemeEngine() {
  const st = getThemeState();
  applyTheme(st.theme, st.mode, false);
  window.addEventListener('message', (e) => {
    if (e.origin === window.location.origin && e.data && e.data.type === 'omnipulse-embed-ready' && e.source) {
      broadcastThemeToEmbeds(e.source);
    }
  });
  if (mq && mq.addEventListener) {
    mq.addEventListener('change', () => {
      const cur = getThemeState();
      if (cur.mode === 'system') applyTheme(cur.theme, 'system', false);
    });
  }
}

export function cycleMode() {
  const cur = getThemeState();
  const next = cur.mode === 'dark' ? 'light' : cur.mode === 'light' ? 'system' : 'dark';
  applyTheme(cur.theme, next, true);
  return next;
}
