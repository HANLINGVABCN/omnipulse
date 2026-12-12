import { api } from './api.js?v=79';

export const WORK_MODES = [
  {
    id: 'multi',
    name: '集群视图（多机）',
    short: '集群视图',
    desc: '先进入全网机器总览与列表，按需点选目标机器操作',
  },
  {
    id: 'single',
    name: '单机聚焦（单机）',
    short: '单机聚焦',
    desc: '在侧边栏选定目标机器后，打开节点、进程管理、容器管理、网站托管、私有组网、防火墙联防、代理协议自动进入该机器页面，IP 养护与多机网盘高亮置顶该机器',
  },
];

export const FOCUS_LINKED_VIEWS = new Set([
  'nodes',
  'processes',
  'docker',
  'sites',
  'mesh',
  'firewall',
  'proxy',
  'ipcare',
]);

const LS_MODE = 'omnipulse_work_mode';
const LS_NODE = 'omnipulse_focus_node';
const LS_ALIAS = 'omnipulse_focus_node_alias';

const listeners = new Set();

export function getWorkModeState() {
  let workMode = 'multi';
  let focusNode = '';
  let focusAlias = '';
  try {
    const savedMode = localStorage.getItem(LS_MODE);
    if (savedMode === 'single') workMode = 'single';
    focusNode = localStorage.getItem(LS_NODE) || '';
    focusAlias = localStorage.getItem(LS_ALIAS) || '';
  } catch {}
  return { workMode, focusNode, focusAlias };
}

export function onWorkModeChange(fn) {
  if (typeof fn === 'function') listeners.add(fn);
  return () => listeners.delete(fn);
}

function notifyListeners(detail) {
  for (const fn of listeners) {
    try { fn(detail); } catch {}
  }
}

export function broadcastFocusToEmbeds(targetWin = null) {
  const st = getWorkModeState();
  const msg = {
    type: 'omnipulse-focus-node',
    mode: st.workMode,
    nodeId: st.workMode === 'single' ? st.focusNode : '',
    nodeAlias: st.workMode === 'single' ? st.focusAlias : '',
  };
  if (targetWin && typeof targetWin.postMessage === 'function') {
    try { targetWin.postMessage(msg, window.location.origin); } catch {}
    return;
  }
  document.querySelectorAll('iframe[data-embed-frame="geopulse"]').forEach(fr => {
    try {
      if (fr.contentWindow) fr.contentWindow.postMessage(msg, window.location.origin);
    } catch {}
  });
}

export function setWorkMode(mode, { persistServer = true, silent = false } = {}) {
  const wm = mode === 'single' ? 'single' : 'multi';
  try { localStorage.setItem(LS_MODE, wm); } catch {}
  document.documentElement.setAttribute('data-work-mode', wm);
  broadcastFocusToEmbeds();
  if (persistServer) {
    api('/api/ui/prefs', { method: 'PUT', json: { work_mode: wm }, skipAuth: true, skipNavAbort: true }).catch(() => {});
  }
  if (!silent) {
    notifyListeners({ kind: 'mode', ...getWorkModeState() });
  }
}

export function setFocusNode(nodeId, { alias = '', persistServer = true, silent = false } = {}) {
  const id = String(nodeId || '').trim();
  const al = String(alias || '').trim();
  try {
    if (id) localStorage.setItem(LS_NODE, id);
    else localStorage.removeItem(LS_NODE);
    if (al) localStorage.setItem(LS_ALIAS, al);
    else if (!id) localStorage.removeItem(LS_ALIAS);
  } catch {}
  broadcastFocusToEmbeds();
  if (persistServer) {
    api('/api/ui/prefs', { method: 'PUT', json: { focus_node: id }, skipAuth: true, skipNavAbort: true }).catch(() => {});
  }
  if (!silent) {
    notifyListeners({ kind: 'node', ...getWorkModeState() });
  }
}

export function syncServerWorkPrefs(prefs) {
  if (!prefs || typeof prefs !== 'object') return false;
  const cur = getWorkModeState();
  let changed = false;
  const srvMode = prefs.work_mode === 'single' ? 'single' : 'multi';
  const srvNode = String(prefs.focus_node || '').trim();
  if (prefs.work_mode && srvMode !== cur.workMode) {
    setWorkMode(srvMode, { persistServer: false, silent: true });
    changed = true;
  }
  if (srvNode && srvNode !== cur.focusNode) {
    setFocusNode(srvNode, { persistServer: false, silent: true });
    changed = true;
  }
  if (changed) {
    notifyListeners({ kind: 'sync', ...getWorkModeState() });
  }
  return changed;
}

export function pickDefaultFocusNode(nodes) {
  const list = Array.isArray(nodes) ? nodes.filter(n => n && n.node_type !== 'proxy') : [];
  if (!list.length) return null;
  return list.find(n => n.status === 'online') || list[0];
}
