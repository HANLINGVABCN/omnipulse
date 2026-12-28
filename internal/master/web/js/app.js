import { api, cancelAllFollowUpRefreshes, closeModal, esc, getToken, isNavAbortedError, markAuthenticated, markUnauthenticated, onAuthRequired, registerNavigator, resetNavAbort, setToken, showModal, syncRoutePath, toast } from './api.js';
import { applyTheme, broadcastThemeToEmbeds, cycleMode, getThemeState, initThemeEngine, THEMES } from './themes.js';
import { broadcastFocusToEmbeds, FOCUS_LINKED_VIEWS, getWorkModeState, onWorkModeChange, pickDefaultFocusNode, setFocusNode, setWorkMode, syncServerWorkPrefs } from './workmode.js';
import { getNodeDetailTab, isNodeDetailOpen, openNodeDetail, renderNodesView, stopNodeStatusAutoRefresh } from './views/nodes.js';
import { renderProcessesView, setProcessesSelectedNode, stopProcessesAutoRefresh } from './views/processes.js';
import { openMeshNodeDetail, renderMeshView } from './views/mesh.js';
import { openFirewallNodeDetail, openFirewallSubView, renderFirewallView } from './views/firewall.js';
import { setSecurityTab } from './views/security.js';
import { renderProxyView, setProxyCustomRoute, setProxySelectedNode } from './views/proxy.js';
import { renderDockerView, setDockerSelectedNode } from './views/docker.js';
import { renderSitesView, setSitesSelectedNode } from './views/sites.js';
import { initDriveView, openDriveSettingsFromEmbed, refreshDriveView, selectDriveNode } from './views/drive.js';
import { setDriveShelfVisible } from './drive-shelf.js';
import { renderSettingsView, setSettingsSection } from './views/settings.js';
import { mountIPCareView, refreshIPCareView, syncIPCareFocus, unmountIPCareView } from './views/ipcare.js';
import { dispatchOpenSSHToFrame, refreshTerminalPane, renderTerminalPane, resetTerminalPane, setPendingSSHOpen, setTerminalSubTab } from './views/terminal.js';

const VIEW_TITLES = {
  nodes: '节点',
  processes: '进程管理',
  docker: '容器管理',
  sites: '网站托管',
  mesh: '私有组网',
  firewall: '防火墙联防',
  proxy: '代理协议',
  drive: '多机网盘',
  ipcare: 'IP 养护',
  terminal: 'SSH 终端',
  settings: '系统设置',
};

let activeView = 'nodes';
let lastRenderedDynamicView = '';
let pollTimer = null;
let pollInFlight = false;
let navBusy = false;
let hiddenAt = 0;
let driveInited = false;
let booted = false;
let lastAuthCheckAt = 0;
let navSeq = 0;
let topBarEl = null;
let refreshInFlight = null;

function renderViewLoadingSkeleton(container, title) {
  if (!container) return;
  container.innerHTML = `
    <div class="view-loading-skeleton" data-view-skeleton="1">
      <div class="vls-head">
        <span class="vls-dot"></span>
        <span>正在加载「${esc(title || '页面')}」…</span>
      </div>
      <div class="vls-bar lg"></div>
      <div class="vls-grid">
        <div class="vls-card"></div>
        <div class="vls-card"></div>
        <div class="vls-card"></div>
      </div>
    </div>
  `;
}

function renderViewErrorCard(container, title, errMsg) {
  if (!container) return;
  container.innerHTML = `
    <div class="view-error-card">
      <div class="vec-title">加载「${esc(title || '页面')}」失败</div>
      <div class="vec-msg">${esc(errMsg || '网络连接超时或暂时不可达')}</div>
      <button type="button" class="btn primary sm" id="btnRetryCurrentView">🔄 重新加载</button>
    </div>
  `;
  const btn = container.querySelector('#btnRetryCurrentView');
  if (btn) btn.onclick = () => switchView(activeView, { fromRouter: true, forceReload: true });
}

function setTopLoading(on, viewForBtn = '') {
  if (!topBarEl) {
    topBarEl = document.createElement('div');
    topBarEl.className = 'top-nav-progress';
    document.body.appendChild(topBarEl);
  }
  topBarEl.classList.toggle('active', !!on);
  document.querySelectorAll('.nav-btn[data-view]').forEach(btn => {
    btn.classList.toggle('nav-loading', !!on && viewForBtn && btn.dataset.view === viewForBtn);
  });
}

const viewHost = document.getElementById('viewHost');
const paneDynamic = document.getElementById('paneDynamic');
const paneDrive = document.getElementById('paneDrive');
const paneIPCare = document.getElementById('paneIPCare');
const paneTerminal = document.getElementById('paneTerminal');

function resetEmbedPanes() {
  driveInited = false;
  unmountIPCareView();
  if (paneDrive) paneDrive.innerHTML = '';
  if (paneIPCare) paneIPCare.innerHTML = '';
  resetTerminalPane();
}

function isMobileViewport() {
  return window.matchMedia && window.matchMedia('(max-width: 820px)').matches;
}

function closeMobileSidebar() {
  document.getElementById('sidebar').classList.remove('open');
  const bd = document.getElementById('sideBackdrop');
  if (bd) bd.classList.add('hidden');
}

function openMobileSidebar() {
  const sb = document.getElementById('sidebar');
  sb.classList.remove('collapsed');
  sb.classList.add('open');
  const bd = document.getElementById('sideBackdrop');
  if (bd) bd.classList.remove('hidden');
}

function setDesktopCollapsed(collapsed) {
  document.documentElement.classList.remove('op-side-collapsed');
  const sb = document.getElementById('sidebar');
  const mainArea = document.getElementById('mainArea');
  const toggleBtn = document.getElementById('btnCollapseSide');
  sb.classList.toggle('collapsed', collapsed);
  if (mainArea) mainArea.classList.toggle('sidebar-collapsed', collapsed);
  if (toggleBtn) {
    const lbl = collapsed ? '展开菜单' : '收起菜单';
    toggleBtn.setAttribute('aria-label', lbl);
    toggleBtn.setAttribute('aria-expanded', collapsed ? 'false' : 'true');
  }
  hideRailTip();
  localStorage.setItem('omnipulse_side_collapsed', collapsed ? '1' : '0');
}

let railTipEl = null;
function hideRailTip() {
  if (railTipEl) railTipEl.classList.remove('show');
}
function initSidebarRailTooltips() {
  const sb = document.getElementById('sidebar');
  if (!sb) return;
  if (!railTipEl) {
    railTipEl = document.createElement('div');
    railTipEl.className = 'side-rail-tip';
    document.body.appendChild(railTipEl);
  }
  const showFor = (el) => {
    if (isMobileViewport()) return;
    const isCollapsed = sb.classList.contains('collapsed') || document.documentElement.classList.contains('op-side-collapsed');
    const isToggle = el.id === 'btnCollapseSide';
    if (!isCollapsed && !isToggle) return;
    const txt = isToggle
      ? (isCollapsed ? '展开' : '收起')
      : (el.id === 'btnSideFocusNode'
        ? (document.getElementById('sideFocusName')?.textContent?.trim() || '切换机器')
        : (el.getAttribute('data-rail-tip') || ''));
    if (!txt) return;
    const r = el.getBoundingClientRect();
    railTipEl.textContent = txt;
    railTipEl.style.left = `${Math.round(r.right + 10)}px`;
    railTipEl.style.top = `${Math.round(r.top + r.height / 2)}px`;
    railTipEl.classList.add('show');
  };
  sb.addEventListener('mouseover', (e) => {
    const t = e.target.closest('#btnCollapseSide, [data-rail-tip], #btnSideFocusNode');
    if (t) showFor(t);
    else hideRailTip();
  });
  sb.addEventListener('mouseout', (e) => {
    if (!e.relatedTarget || !sb.contains(e.relatedTarget)) hideRailTip();
  });
  sb.addEventListener('click', hideRailTip);
  const navEl = document.getElementById('sideNav');
  if (navEl) navEl.addEventListener('scroll', hideRailTip, { passive: true });
}

function stopPolling() {
  if (pollTimer) { clearInterval(pollTimer); pollTimer = null; }
}

async function ensureAuthAlive(maxAgeMs = 15000) {
  if (maxAgeMs > 0 && Date.now() - lastAuthCheckAt < maxAgeMs) return true;
  try {
    const st = await api('/api/auth/status', { skipAuth: true, skipNavAbort: true, timeoutMs: 5000 });
    if (st && st.authenticated) {
      if (st.token) { setToken(st.token); }
      lastAuthCheckAt = Date.now();
      return true;
    }
    if (st && st.authenticated === false) {
      markUnauthenticated();
      return false;
    }
    return true;
  } catch {
    // Transient network / 502 error during Master OTA restart: never wipe session or pop up login modal
    return true;
  }
}

function showLogin(needTotp = false, errMsg = '') {
  stopPolling();
  resetEmbedPanes();
  document.getElementById('loginModal').classList.remove('hidden');
  document.getElementById('loginTotpRow').classList.toggle('hidden', !needTotp);
  document.getElementById('loginErr').textContent = errMsg;
}

function hideLogin() {
  document.getElementById('loginModal').classList.add('hidden');
  document.getElementById('loginErr').textContent = '';
}

function parseRouteURL(rawInput) {
  let pathname = '/';
  let search = '';
  if (typeof rawInput === 'string' && rawInput) {
    try {
      const u = new URL(rawInput, window.location.origin);
      pathname = u.pathname;
      search = u.search;
    } catch {
      pathname = rawInput;
    }
  } else {
    const hash = (window.location.hash || '').replace(/^#?\/+/, '').trim();
    if (hash) {
      pathname = '/' + hash;
    } else {
      pathname = window.location.pathname || '/';
      search = window.location.search || '';
    }
  }

  const trimmed = pathname.replace(/^\/+|\/+$/g, '');
  const queryParams = search ? new URLSearchParams(search) : null;
  const bypassFocus = !!(queryParams && queryParams.get('all') === '1');
  if (!trimmed) return { view: 'nodes', opts: { resetSub: true, bypassFocus } };

  const parts = trimmed.split('/').map(p => {
    try { return decodeURIComponent(p); } catch { return p; }
  }).filter(Boolean);
  if (parts[0] === 'security') return { view: 'settings', opts: { section: 'security', secTab: parts[1] || 'policy' } };
  const view = VIEW_TITLES[parts[0]] ? parts[0] : 'nodes';
  const opts = {};
  if (bypassFocus) opts.bypassFocus = true;

  if (view === 'nodes') {
    if (parts[1]) {
      opts.nodeId = parts[1];
      opts.tab = ['status', 'overview', 'config'].includes(parts[2]) ? parts[2] : 'status';
    } else {
      opts.resetSub = true;
    }
  } else if (view === 'processes') {
    if (parts[1]) {
      opts.nodeId = parts[1];
      if (queryParams && queryParams.get('pid')) {
        opts.openPid = Number(queryParams.get('pid')) || 0;
      }
    } else {
      opts.resetSub = true;
    }
  } else if (view === 'mesh') {
    if (parts[1]) opts.nodeId = parts[1];
    else opts.resetSub = true;
  } else if (view === 'firewall') {
    if (parts[1] === 'whitelist' || parts[1] === 'blacklist' || parts[1] === 'policy') {
      opts.subView = parts[1];
    } else if (parts[1]) {
      opts.nodeId = parts[1];
      opts.tab = ['ports', 'whitelist', 'rules'].includes(parts[2]) ? parts[2] : 'ports';
    } else {
      opts.resetSub = true;
    }
  } else if (parts[0] === 'security') {
    return { view: 'settings', opts: { section: 'security', secTab: parts[1] || 'policy' } };
  } else if (view === 'docker' || view === 'sites') {
    if (parts[1]) opts.nodeId = parts[1];
    else opts.resetSub = true;
  } else if (view === 'proxy') {
    if (parts[1] === 'custom') {
      opts.customView = true;
      if (parts[2]) opts.subId = parts[2];
    } else if (parts[1]) {
      opts.nodeId = parts[1];
    } else {
      opts.resetSub = true;
    }
  } else if (view === 'drive') {
    if (parts[1]) {
      opts.nodeId = parts[1];
      const dp = queryParams ? (queryParams.get('path') || '').trim() : '';
      if (dp && dp !== '/') opts.drivePath = dp;
    } else {
      opts.resetSub = true;
    }
  } else if (view === 'settings') {
    if (parts[1] === 'ssh') {
      return { view: 'terminal', opts: { subTab: 'settings' } };
    }
    if (parts[1] === 'notifications' || parts[1] === 'telegram') {
      return { view: 'ipcare', opts: {} };
    }
    if (parts[1]) opts.section = parts[1];
    if (parts[1] === 'security' && parts[2]) opts.secTab = parts[2];
  } else if (view === 'terminal') {
    if (parts[1] === 'settings') {
      opts.subTab = 'settings';
    } else {
      opts.subTab = 'workspace';
    }
    if (search) {
      const qs = new URLSearchParams(search);
      const hid = qs.get('hostId') || '';
      const hname = qs.get('hostName') || '';
      if (hid || hname) {
        opts.openHostId = hid;
        opts.openHostName = hname;
      }
    }
  }
  return { view, opts };
}

function buildRoutePath(view, opts = null) {
  if (view === 'nodes' && opts && opts.nodeId) {
    return `nodes/${encodeURIComponent(opts.nodeId)}/${opts.tab || 'status'}`;
  }
  if (view === 'processes' && opts && opts.nodeId) {
    return `processes/${encodeURIComponent(opts.nodeId)}`;
  }
  if (view === 'mesh' && opts && opts.nodeId) {
    return `mesh/${encodeURIComponent(opts.nodeId)}`;
  }
  if (view === 'firewall') {
    if (opts && opts.nodeId) return `firewall/${encodeURIComponent(opts.nodeId)}/${opts.tab || 'ports'}`;
    if (opts && (opts.subView === 'whitelist' || opts.subView === 'blacklist' || opts.subView === 'policy')) return `firewall/${opts.subView}`;
  }
  if (view === 'security' && opts && opts.tab && opts.tab !== 'policy') {
    return `security/${encodeURIComponent(opts.tab)}`;
  }
  if ((view === 'docker' || view === 'sites') && opts && opts.nodeId) {
    return `${view}/${encodeURIComponent(opts.nodeId)}`;
  }
  if (view === 'proxy') {
    if (opts && opts.customView) {
      return opts.subId ? `proxy/custom/${encodeURIComponent(opts.subId)}` : 'proxy/custom';
    }
    if (opts && opts.nodeId) return `proxy/${encodeURIComponent(opts.nodeId)}`;
  }
  if (view === 'drive' && opts && opts.nodeId) {
    const base = `drive/${encodeURIComponent(opts.nodeId)}`;
    if (opts.drivePath && opts.drivePath !== '/') {
      return `${base}?path=${encodeURIComponent(opts.drivePath)}`;
    }
    return base;
  }
  if (view === 'settings' && opts && opts.section) {
    return `settings/${encodeURIComponent(opts.section)}`;
  }
  if (view === 'terminal') {
    if (opts && opts.subTab === 'settings') return 'terminal/settings';
    if (opts && (opts.openHostId || opts.openHostName)) {
      const qs = new URLSearchParams();
      if (opts.openHostId) qs.set('hostId', opts.openHostId);
      if (opts.openHostName) qs.set('hostName', opts.openHostName);
      return `terminal?${qs.toString()}`;
    }
  }
  if (opts && opts.bypassFocus && FOCUS_LINKED_VIEWS.has(view)) {
    return `${view}?all=1`;
  }
  return view;
}

export async function navigatePath(href, push = true, extraOpts = null) {
  const target = parseRouteURL(href);
  const mergedOpts = { ...target.opts, ...(extraOpts || {}), fromRouter: true };
  if (push) {
    const clean = href.startsWith('/') ? href : '/' + href.replace(/^#?\/+/, '');
    if (window.location.pathname + window.location.search !== clean || window.location.hash) {
      try { window.history.pushState(null, '', clean); } catch {}
    }
  }
  await switchView(target.view, mergedOpts);
}

async function doLogin() {
  const btn = document.getElementById('btnLoginSubmit');
  const username = document.getElementById('loginUser').value.trim();
  const password = document.getElementById('loginPass').value;
  const totp_code = document.getElementById('loginTotp').value.trim();
  if (!username || !password) {
    document.getElementById('loginErr').textContent = '请输入管理员账号与密码';
    return;
  }
  if (btn) { btn.disabled = true; btn.textContent = '正在登录...'; }
  try {
    const res = await api('/api/login', {
      method: 'POST',
      json: { username, password, totp_code },
      skipAuth: true,
    });
    setToken(res.token);
    markAuthenticated();
    lastAuthCheckAt = Date.now();
    hideLogin();
    await bootAfterAuth();
  } catch (err) {
    const needTotp = !!(err.data && err.data.totp_required);
    showLogin(needTotp, err.message);
    if (needTotp) setTimeout(() => document.getElementById('loginTotp')?.focus(), 40);
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = '登录控制台'; }
  }
}

/* ===== Single-Node Focus Workspace Switcher ===== */
let focusNodesCache = [];
let focusNodesFetchedAt = 0;
let focusDropdownOpen = false;
let lastViewBypassFocus = false;

async function refreshFocusNodesCache(force = false) {
  if (!force && focusNodesCache.length > 0 && Date.now() - focusNodesFetchedAt < 15000) {
    return focusNodesCache;
  }
  try {
    const arr = await api('/api/nodes', { skipNavAbort: true, timeoutMs: 6000 });
    if (Array.isArray(arr)) {
      cmdNodesCache = arr;
      cmdNodesFetchedAt = Date.now();
      focusNodesCache = arr.filter(n => n && n.node_type !== 'proxy');
      focusNodesFetchedAt = Date.now();
    }
  } catch {}
  return focusNodesCache;
}

async function ensureValidFocusNodeId() {
  const st = getWorkModeState();
  if (st.workMode !== 'single') return '';
  const nodes = await refreshFocusNodesCache(false);
  if (!nodes.length) return st.focusNode || '';
  const found = nodes.find(n => n.id === st.focusNode);
  if (found) {
    if ((found.alias || found.id) !== st.focusAlias) {
      setFocusNode(found.id, { alias: found.alias || found.id, persistServer: false, silent: true });
    }
    return found.id;
  }
  const def = pickDefaultFocusNode(nodes);
  if (def) {
    setFocusNode(def.id, { alias: def.alias || def.id, persistServer: true, silent: true });
    return def.id;
  }
  return '';
}

function closeFocusDropdown() {
  focusDropdownOpen = false;
  const dd = document.getElementById('sideFocusDropdown');
  if (dd) {
    dd.classList.add('hidden');
    dd.innerHTML = '';
  }
}

function renderFocusSwitcherChrome() {
  const st = getWorkModeState();
  const isSingle = st.workMode === 'single';
  const box = document.getElementById('sideFocusNodeBox');
  const mobBtn = document.getElementById('btnMobileFocusNode');
  if (box) box.classList.toggle('hidden', !isSingle);
  if (mobBtn) mobBtn.classList.toggle('hidden', !isSingle);
  if (!isSingle) {
    closeFocusDropdown();
    return;
  }
  const cur = focusNodesCache.find(n => n.id === st.focusNode) || null;
  const label = (cur && (cur.alias || cur.id)) || st.focusAlias || st.focusNode || '选择目标机器';
  const dotCls = !cur ? '' : (cur.status === 'online' ? 'online' : (cur.status === 'pending' ? 'warn' : 'danger'));

  const nameEl = document.getElementById('sideFocusName');
  const dotEl = document.getElementById('sideFocusDot');
  if (nameEl) nameEl.textContent = label;
  if (dotEl) dotEl.className = `status-dot ${dotCls}`;

  const mobName = document.getElementById('mobileFocusName');
  const mobDot = document.getElementById('mobileFocusDot');
  if (mobName) mobName.textContent = label;
  if (mobDot) mobDot.className = `status-dot ${dotCls}`;
}

async function applyFocusNodeSelection(node) {
  if (!node || !node.id) return;
  closeFocusDropdown();
  setFocusNode(node.id, { alias: node.alias || node.id, persistServer: true });
  renderFocusSwitcherChrome();

  // Immediately follow the newly selected machine if currently on any focus-linked view
  if (FOCUS_LINKED_VIEWS.has(activeView)) {
    if (activeView === 'ipcare') {
      syncIPCareFocus();
      toast(`已聚焦机器：${node.alias || node.id}`, 'ok');
      return;
    }
    if (activeView === 'nodes') {
      const tab = isNodeDetailOpen() ? getNodeDetailTab() : 'status';
      await switchView('nodes', { nodeId: node.id, tab });
      return;
    }
    if (activeView === 'firewall') {
      await switchView('firewall', { nodeId: node.id, tab: 'ports' });
      return;
    }
    await switchView(activeView, { nodeId: node.id });
    return;
  }
  toast(`当前聚焦机器已切换为「${node.alias || node.id}」`, 'ok');
}

function buildFocusPickerListHTML(nodes, activeId, query = '') {
  const q = query.trim().toLowerCase();
  const list = q
    ? nodes.filter(n => `${n.alias || ''} ${n.id || ''} ${n.public_ipv4 || ''} ${n.public_ipv6 || ''}`.toLowerCase().includes(q))
    : nodes;
  if (!list.length) {
    return `<div class="sfd-empty">${nodes.length ? '无匹配机器' : '暂无服务器节点'}</div>`;
  }
  return list.map(n => {
    const sm = n.sys_metrics || {};
    const cpuPct = Math.round(sm.cpu_percent || 0);
    const memPct = sm.mem_total ? Math.round((sm.mem_used / sm.mem_total) * 100) : 0;
    const dotCls = n.status === 'online' ? 'online' : (n.status === 'pending' ? 'warn' : 'danger');
    const ip = n.public_ipv4 || n.public_ipv6 || n.id;
    const isAct = n.id === activeId;
    return `
      <button type="button" class="sfd-item ${isAct ? 'active' : ''}" data-pick-focus-id="${esc(n.id)}">
        <span class="status-dot ${dotCls}"></span>
        <span class="sfd-item-info">
          <span class="sfd-item-name">${n.protected_lock ? '🔒 ' : ''}${esc(n.alias || n.id)}</span>
          <span class="sfd-item-sub mono">${esc(ip)}${n.status === 'online' ? ` · C:${cpuPct}% M:${memPct}%` : ' · 离线'}</span>
        </span>
        ${isAct ? '<span class="sfd-check">✓</span>' : ''}
      </button>
    `;
  }).join('');
}

async function openSideFocusDropdown() {
  const dd = document.getElementById('sideFocusDropdown');
  if (!dd) return;
  if (focusDropdownOpen) {
    closeFocusDropdown();
    return;
  }
  focusDropdownOpen = true;
  dd.classList.remove('hidden');
  dd.innerHTML = `<div class="sfd-empty">正在加载机器列表...</div>`;
  const nodes = await refreshFocusNodesCache(true);
  if (!focusDropdownOpen) return;
  renderFocusSwitcherChrome();

  const st = getWorkModeState();
  dd.innerHTML = `
    <div class="sfd-search">
      <input id="sfdSearchInput" class="input sm" placeholder="搜索机器名称或 IP..." autocomplete="off" />
    </div>
    <div id="sfdList" class="sfd-list">${buildFocusPickerListHTML(nodes, st.focusNode, '')}</div>
    <div class="sfd-footer">
      <button type="button" class="sfd-foot-btn" id="sfdSwitchMulti">🌐 切回集群</button>
    </div>
  `;

  const listEl = dd.querySelector('#sfdList');
  const inp = dd.querySelector('#sfdSearchInput');
  const bindItems = () => {
    listEl.querySelectorAll('[data-pick-focus-id]').forEach(btn => {
      btn.onclick = () => {
        const picked = nodes.find(x => x.id === btn.dataset.pickFocusId);
        if (picked) applyFocusNodeSelection(picked);
      };
    });
  };
  bindItems();
  if (inp) {
    inp.oninput = () => {
      listEl.innerHTML = buildFocusPickerListHTML(nodes, getWorkModeState().focusNode, inp.value);
      bindItems();
    };
    setTimeout(() => inp.focus(), 10);
  }
  const btnMulti = dd.querySelector('#sfdSwitchMulti');
  if (btnMulti) {
    btnMulti.onclick = () => {
      closeFocusDropdown();
      setWorkMode('multi', { persistServer: true });
      toast('已切换为「集群视图（多机）」模式', 'ok');
    };
  }
}

async function openMobileFocusPickerModal() {
  const nodes = await refreshFocusNodesCache(true);
  const st = getWorkModeState();
  const card = showModal(`
    <div style="display:flex;align-items:center;justify-content:space-between;gap:8px">
      <h3 style="margin:0">🎯 切换机器</h3>
      <button type="button" class="btn sm" id="mfClose">✕</button>
    </div>
    <input id="mfSearch" class="input" placeholder="搜索机器名称或 IP..." autocomplete="off" />
    <div id="mfList" class="sfd-list" style="max-height:52vh">${buildFocusPickerListHTML(nodes, st.focusNode, '')}</div>
    <div class="btn-row" style="justify-content:flex-end">
      <button type="button" class="btn sm" id="mfToMulti">🌐 切回集群</button>
    </div>
  `);
  card.querySelector('#mfClose').onclick = closeModal;
  const listEl = card.querySelector('#mfList');
  const inp = card.querySelector('#mfSearch');
  const bind = () => {
    listEl.querySelectorAll('[data-pick-focus-id]').forEach(btn => {
      btn.onclick = () => {
        const picked = nodes.find(x => x.id === btn.dataset.pickFocusId);
        closeModal();
        if (picked) applyFocusNodeSelection(picked);
      };
    });
  };
  bind();
  inp.oninput = () => {
    listEl.innerHTML = buildFocusPickerListHTML(nodes, getWorkModeState().focusNode, inp.value);
    bind();
  };
  card.querySelector('#mfToMulti').onclick = () => {
    closeModal();
    setWorkMode('multi', { persistServer: true });
    toast('已切换为「集群视图（多机）」模式', 'ok');
  };
}

export async function switchView(view, opts = null) {
  cancelAllFollowUpRefreshes();
  resetNavAbort();
  stopNodeStatusAutoRefresh();
  stopProcessesAutoRefresh();
  if (!VIEW_TITLES[view]) view = 'nodes';

  const effOpts = opts ? { ...opts } : {};
  let autoFocusedRedirect = false;

  const wmState = getWorkModeState();
  if (wmState.workMode === 'single' && FOCUS_LINKED_VIEWS.has(view)) {
    const hasExplicitTarget = !!(effOpts.nodeId || effOpts.subView || effOpts.customView || effOpts.bypassFocus);
    if (!hasExplicitTarget) {
      const targetId = await ensureValidFocusNodeId();
      if (targetId) {
        if (view !== 'ipcare') {
          effOpts.nodeId = targetId;
          effOpts.resetSub = false;
          if (view === 'nodes' && !effOpts.tab) effOpts.tab = 'status';
          if (view === 'firewall' && !effOpts.tab) effOpts.tab = 'ports';
          autoFocusedRedirect = true;
        }
      }
    } else if (effOpts.nodeId && view !== 'ipcare') {
      const matched = focusNodesCache.find(n => n.id === effOpts.nodeId);
      if (effOpts.nodeId !== wmState.focusNode) {
        setFocusNode(effOpts.nodeId, {
          alias: (matched && (matched.alias || matched.id)) || effOpts.nodeId,
          persistServer: true,
          silent: true,
        });
      }
      renderFocusSwitcherChrome();
    }
  }

  lastViewBypassFocus = !!effOpts.bypassFocus;
  const prevView = activeView;
  activeView = view;

  if (view === 'nodes') {
    if (effOpts.nodeId) openNodeDetail(effOpts.nodeId, effOpts.tab || 'status');
    else if (effOpts.resetSub) openNodeDetail('', 'status');
  } else if (view === 'processes') {
    if (effOpts.nodeId) setProcessesSelectedNode(effOpts.nodeId, effOpts.openPid || 0);
    else if (effOpts.resetSub) setProcessesSelectedNode('', 0);
  } else if (view === 'mesh') {
    if (effOpts.nodeId) openMeshNodeDetail(effOpts.nodeId);
    else if (effOpts.resetSub) openMeshNodeDetail('');
  } else if (view === 'firewall') {
    if (effOpts.nodeId) openFirewallNodeDetail(effOpts.nodeId, effOpts.tab || 'ports');
    else if (effOpts.subView) openFirewallSubView(effOpts.subView);
    else if (effOpts.resetSub) openFirewallSubView('overview');
  } else if (view === 'docker') {
    if (effOpts.nodeId) setDockerSelectedNode(effOpts.nodeId);
    else if (effOpts.resetSub) setDockerSelectedNode('');
  } else if (view === 'sites') {
    if (effOpts.nodeId || effOpts.prefillUpstream) setSitesSelectedNode(effOpts.nodeId || '', effOpts.prefillUpstream ? effOpts : null);
    else if (effOpts.resetSub) setSitesSelectedNode('');
  } else if (view === 'proxy') {
    if (effOpts.customView) setProxyCustomRoute(true, effOpts.subId || '');
    else if (effOpts.nodeId) setProxySelectedNode(effOpts.nodeId);
    else if (effOpts.resetSub) setProxySelectedNode('');
  } else if (view === 'drive') {
    if (effOpts.nodeId) selectDriveNode(effOpts.nodeId, effOpts.drivePath || '');
    else if (effOpts.resetSub) selectDriveNode('', '');
  } else if (view === 'settings') {
    if (effOpts.section) setSettingsSection(effOpts.section);
    if (effOpts.secTab) setSecurityTab(effOpts.secTab);
  } else if (view === 'terminal') {
    if (effOpts.subTab) setTerminalSubTab(effOpts.subTab);
    else if (!effOpts.fromRouter) setTerminalSubTab('workspace');
    if (effOpts.openHostName || effOpts.openHostId) {
      setTerminalSubTab('workspace');
      setPendingSSHOpen(effOpts);
    }
  }

  if (!effOpts.fromRouter) {
    syncRoutePath(buildRoutePath(view, effOpts), true);
  } else if (autoFocusedRedirect || view === 'ipcare' || view === 'terminal') {
    syncRoutePath(buildRoutePath(view, effOpts), false);
  }

  document.querySelectorAll('.nav-btn[data-view]').forEach(btn => {
    btn.classList.toggle('active', btn.dataset.view === view);
  });
  document.getElementById('mobileViewTitle').textContent = VIEW_TITLES[view];
  document.title = `OmniPulse — ${VIEW_TITLES[view]}`;
  closeMobileSidebar();
  closeFocusDropdown();
  renderFocusSwitcherChrome();

  const isEmbed = view === 'drive' || view === 'ipcare' || view === 'terminal';
  document.documentElement.classList.toggle('op-embed-active', isEmbed);
  document.body.classList.toggle('embed-active', isEmbed);
  if (viewHost) viewHost.classList.toggle('embed-active', isEmbed);
  paneDynamic.classList.toggle('hidden', isEmbed);
  paneDrive.classList.toggle('hidden', view !== 'drive');
  setDriveShelfVisible(view === 'drive' || view === 'terminal');
  paneIPCare.classList.toggle('hidden', view !== 'ipcare');
  paneTerminal.classList.toggle('hidden', view !== 'terminal');

  const mySeq = ++navSeq;
  navBusy = true;
  if (!isEmbed && (lastRenderedDynamicView !== view || prevView !== view || effOpts.forceReload || effOpts.nodeId || effOpts.subView || effOpts.section)) {
    renderViewLoadingSkeleton(paneDynamic, VIEW_TITLES[view]);
  }
  setTopLoading(true, view);
  try {
    await renderCurrentView(mySeq);
  } finally {
    if (mySeq === navSeq) {
      navBusy = false;
      setTopLoading(false);
    }
  }
}

function mountEmbedIframe(container, moduleName, src) {
  container.innerHTML = '';
  const fr = document.createElement('iframe');
  fr.className = 'embed-frame';
  fr.setAttribute('data-embed-frame', moduleName);
  fr.src = src;
  fr.onload = () => {
    broadcastThemeToEmbeds(fr.contentWindow);
  };
  container.appendChild(fr);
}

export async function renderCurrentView(expectedSeq = navSeq) {
  const viewAtStart = activeView;
  try {
    if (expectedSeq !== navSeq) return;
    switch (viewAtStart) {
      case 'nodes':
        await renderNodesView(paneDynamic, { switchView, bypassFocus: lastViewBypassFocus });
        break;
      case 'processes':
        await renderProcessesView(paneDynamic, { switchView, bypassFocus: lastViewBypassFocus });
        break;
      case 'mesh':
        await renderMeshView(paneDynamic);
        break;
      case 'firewall':
        await renderFirewallView(paneDynamic);
        break;
      case 'docker':
        await renderDockerView(paneDynamic, { switchView });
        break;
      case 'sites':
        await renderSitesView(paneDynamic);
        break;
      case 'proxy':
        await renderProxyView(paneDynamic, { switchView });
        break;
      case 'drive':
        if (!driveInited) {
          driveInited = true;
          await initDriveView(paneDrive);
        } else {
          await refreshDriveView();
        }
        break;
      case 'ipcare':
        await mountIPCareView(paneIPCare);
        break;
      case 'terminal':
        await renderTerminalPane(paneTerminal);
        break;
      case 'settings':
        await renderSettingsView(paneDynamic);
        break;
    }
    if (expectedSeq === navSeq && viewAtStart !== 'drive' && viewAtStart !== 'ipcare' && viewAtStart !== 'terminal') {
      lastRenderedDynamicView = viewAtStart;
    }
  } catch (err) {
    if (expectedSeq !== navSeq || isNavAbortedError(err)) return;
    if (err && err.status === 401) return;
    const isEmbed = viewAtStart === 'drive' || viewAtStart === 'ipcare' || viewAtStart === 'terminal';
    if (!isEmbed && paneDynamic && paneDynamic.querySelector('[data-view-skeleton]')) {
      renderViewErrorCard(paneDynamic, VIEW_TITLES[viewAtStart], err?.message);
    } else {
      toast(err?.message || '加载失败，请重试', 'err');
    }
  }
}

export async function refreshCurrentPage({ source = 'manual' } = {}) {
  if (!booted) return;
  const loginOpen = !document.getElementById('loginModal').classList.contains('hidden');
  if (loginOpen) return;
  if (refreshInFlight) return refreshInFlight;

  const btnMobRefresh = document.getElementById('btnMobileRefresh');
  const myView = activeView;
  const mySeq = navSeq;
  if (btnMobRefresh) btnMobRefresh.classList.add('is-spinning');
  setTopLoading(true, myView);

  refreshInFlight = (async () => {
    try {
      const sideJobs = [
        api('/api/overview', { skipNavAbort: true, timeoutMs: 6000 }).then(renderMasterStatusLabel).catch(() => {}),
      ];
      if (getWorkModeState().workMode === 'single') {
        sideJobs.push(refreshFocusNodesCache(true).then(renderFocusSwitcherChrome).catch(() => {}));
      }

      if (myView === 'drive') {
        if (!driveInited) {
          driveInited = true;
          await initDriveView(paneDrive);
        } else {
          await refreshDriveView(true);
        }
      } else if (myView === 'ipcare') {
        await mountIPCareView(paneIPCare);
        await refreshIPCareView();
      } else if (myView === 'terminal') {
        await renderTerminalPane(paneTerminal);
        await refreshTerminalPane();
      } else {
        await renderCurrentView(mySeq);
      }

      await Promise.allSettled(sideJobs);
    } catch (err) {
      if (mySeq === navSeq && !isNavAbortedError(err) && (!err || err.status !== 401)) {
        toast(err?.message || '刷新失败，请重试', 'err');
      }
    } finally {
      refreshInFlight = null;
      if (btnMobRefresh) btnMobRefresh.classList.remove('is-spinning');
      if (mySeq === navSeq && !navBusy) {
        setTopLoading(false);
      }
    }
  })();

  return refreshInFlight;
}

function initPullToRefresh() {
  const pill = document.getElementById('opPtrIndicator');
  if (!pill) return { handleExternal: () => {} };
  const ic = pill.querySelector('.op-ptr-ic');
  const label = pill.querySelector('.op-ptr-label');
  const THRESHOLD = 42;
  const REST_Y = 56;
  const HIDE_Y = -48;

  let active = false;
  let pulling = false;
  let refreshing = false;
  let startX = 0;
  let startY = 0;
  let currentPull = 0;
  let hideTimer = null;

  const isEnabledViewport = () =>
    window.matchMedia && window.matchMedia('(max-width: 820px), (hover: none) and (pointer: coarse), (display-mode: standalone)').matches;

  const toElement = (node) => (node && node.nodeType === 1 ? node : node?.parentElement || null);

  const isOverlayOpen = () => {
    const ids = ['loginModal', 'modalRoot', 'cmdPaletteRoot', 'sideBackdrop', 'sideFocusDropdown'];
    for (const id of ids) {
      const el = document.getElementById(id);
      if (el && !el.classList.contains('hidden')) return true;
    }
    const sb = document.getElementById('sidebar');
    if (sb && sb.classList.contains('open')) return true;
    if (document.querySelector('.modal-backdrop:not(.hidden), .op-ssh-wb .overlay, .op-ssh-wb .android-app.mobile-sidebar-open, .drive-ctx-menu, .ipcare-view .modal:not(.hidden)')) {
      return true;
    }
    return false;
  };

  const isScrolledToTop = (target) => {
    if ((window.scrollY || window.pageYOffset || 0) > 2) return false;
    if (document.documentElement && document.documentElement.scrollTop > 2) return false;
    if (document.body && document.body.scrollTop > 2) return false;
    const se = document.scrollingElement;
    if (se && se.scrollTop > 2) return false;
    if (viewHost && viewHost.scrollTop > 2) return false;
    if (activeView === 'ipcare') {
      const iv = paneIPCare?.querySelector('.ipcare-view');
      if (iv && iv.scrollTop > 2) return false;
    }
    let el = toElement(target);
    while (el) {
      if (el.scrollTop > 2) return false;
      el = el.parentElement;
    }
    return true;
  };

  const canStartPull = (target) => {
    if (!booted || refreshing || !isEnabledViewport() || isOverlayOpen()) return false;
    const el = toElement(target);
    if (!el || typeof el.closest !== 'function') return false;
    // Top mobile header bar always acts as a reliable pull handle even over SSH terminal / Drive iframe
    if (el.closest('.mobile-bar')) {
      return !el.closest('button, a, input, select');
    }
    if (el.closest('.xterm, .terminal-el, .terminal-keyboard, .workspace-terminal, .fm-editor, .cm-editor, .uplot, input, textarea, select, [contenteditable="true"], [data-no-ptr], iframe')) {
      return false;
    }
    return isScrolledToTop(el);
  };

  const setPillVisual = (pull, state) => {
    clearTimeout(hideTimer);
    pill.classList.toggle('is-dragging', state === 'drag');
    pill.classList.toggle('is-armed', state === 'armed');
    pill.classList.toggle('is-refreshing', state === 'refreshing');
    pill.classList.toggle('is-done', state === 'done');

    if (state === 'hidden') {
      pill.style.opacity = '0';
      pill.style.transform = `translate3d(-50%, ${HIDE_Y}px, 0)`;
      if (ic) ic.style.transform = '';
      pill.setAttribute('aria-hidden', 'true');
      return;
    }
    pill.setAttribute('aria-hidden', 'false');
    if (state === 'refreshing') {
      pill.style.opacity = '1';
      pill.style.transform = `translate3d(-50%, ${REST_Y}px, 0)`;
      if (ic) ic.style.transform = '';
      if (label) label.textContent = '正在刷新…';
      return;
    }
    if (state === 'done') {
      pill.style.opacity = '1';
      pill.style.transform = `translate3d(-50%, ${REST_Y}px, 0)`;
      if (ic) ic.style.transform = '';
      if (label) label.textContent = '已刷新';
      hideTimer = setTimeout(() => setPillVisual(0, 'hidden'), 420);
      return;
    }
    const clamped = Math.max(0, Math.min(88, pull));
    const progress = Math.min(1, clamped / THRESHOLD);
    const y = HIDE_Y + progress * (REST_Y - HIDE_Y) + Math.max(0, clamped - THRESHOLD) * 0.45;
    const opacity = Math.min(1, clamped / 16);
    pill.style.opacity = String(opacity);
    pill.style.transform = `translate3d(-50%, ${y.toFixed(1)}px, 0)`;
    if (ic) ic.style.transform = `rotate(${Math.round(clamped * 5)}deg)`;
    if (label) label.textContent = state === 'armed' ? '松手立即刷新' : '下拉刷新';
  };

  const triggerRefresh = async () => {
    if (refreshing) return;
    refreshing = true;
    try { if (navigator.vibrate) navigator.vibrate(10); } catch {}
    setPillVisual(THRESHOLD, 'refreshing');
    const started = Date.now();
    try {
      await refreshCurrentPage({ source: 'ptr' });
    } finally {
      const elapsed = Date.now() - started;
      if (elapsed < 280) {
        await new Promise((r) => setTimeout(r, 280 - elapsed));
      }
      refreshing = false;
      setPillVisual(0, 'done');
    }
  };

  let fromMobileBar = false;

  document.addEventListener('touchstart', (e) => {
    active = false;
    pulling = false;
    fromMobileBar = false;
    currentPull = 0;
    if (!e.touches || e.touches.length !== 1) return;
    if (!canStartPull(e.target)) return;
    const el = toElement(e.target);
    fromMobileBar = !!(el && el.closest && el.closest('.mobile-bar'));
    startX = e.touches[0].clientX;
    startY = e.touches[0].clientY;
    active = true;
  }, { passive: true });

  document.addEventListener('touchmove', (e) => {
    if (!active || refreshing || !e.touches || e.touches.length !== 1) return;
    const dx = e.touches[0].clientX - startX;
    const dy = e.touches[0].clientY - startY;
    if (!fromMobileBar && !isScrolledToTop(e.target)) {
      if (pulling) setPillVisual(0, 'hidden');
      active = false;
      pulling = false;
      currentPull = 0;
      return;
    }
    if (!pulling) {
      // Wait past micro-jitter deadzone before judging gesture direction on high-Hz touchscreens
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
      currentPull = 0;
      pulling = false;
      setPillVisual(0, 'hidden');
      return;
    }
    currentPull = Math.min(88, (dy - 8) * 0.65);
    setPillVisual(currentPull, currentPull >= THRESHOLD ? 'armed' : 'drag');
  }, { passive: true });

  const endPull = () => {
    if (!active) return;
    const wasPulling = pulling;
    const pull = currentPull;
    active = false;
    pulling = false;
    currentPull = 0;
    if (!wasPulling) return;
    if (pull >= THRESHOLD) {
      triggerRefresh();
    } else {
      setPillVisual(0, 'hidden');
    }
  };

  document.addEventListener('touchend', endPull, { passive: true });
  document.addEventListener('touchcancel', () => {
    if (pulling) setPillVisual(0, 'hidden');
    active = false;
    pulling = false;
    currentPull = 0;
  }, { passive: true });

  return {
    handleExternal(data) {
      if (!data || refreshing || !booted || isOverlayOpen()) return;
      if (data.phase === 'move') {
        const p = Number(data.pull) || 0;
        setPillVisual(p, p >= THRESHOLD ? 'armed' : 'drag');
      } else if (data.phase === 'release') {
        const p = Number(data.pull) || 0;
        if (p >= THRESHOLD) triggerRefresh();
        else setPillVisual(0, 'hidden');
      } else if (data.phase === 'cancel') {
        setPillVisual(0, 'hidden');
      }
    },
  };
}

function renderMasterStatusLabel(ov) {
  const el = document.getElementById('masterVerLabel');
  if (!el || !ov || !ov.master_version) return;
  const fullVer = String(ov.master_version).trim();
  const shortVer = fullVer.split('-')[0] || fullVer;
  const dotCls = ov.nodes_total === 0 ? 'online' : (ov.nodes_online > 0 ? 'online' : 'warn');
  el.title = `v${fullVer} · 在线 ${ov.nodes_online}/${ov.nodes_total}`;
  el.innerHTML = `<span class="status-dot ${dotCls}"></span><span class="brand-sub-text">v${esc(shortVer)} · 在线 ${ov.nodes_online}/${ov.nodes_total}</span>`;
}

/* ===== Global Command Palette (Ctrl+K / Cmd+K) ===== */
let cmdNodesCache = [];
let cmdNodesFetchedAt = 0;

function closeCommandPalette() {
  const root = document.getElementById('cmdPaletteRoot');
  if (!root) return;
  root.classList.add('hidden');
  root.innerHTML = '';
}

function buildCommandItems(nodes) {
  const items = [
    { group: '导航页面', title: '节点总览', sub: '/nodes', kw: 'nodes 机器 服务器 探针', run: () => navigatePath('/nodes', true) },
    { group: '导航页面', title: '进程管理', sub: '/processes', kw: 'processes top ps 进程 cpu 内存 杀进程', run: () => navigatePath('/processes', true) },
    { group: '导航页面', title: '容器管理 (Docker)', sub: '/docker', kw: 'docker compose 容器 镜像', run: () => navigatePath('/docker', true) },
    { group: '导航页面', title: '网站托管 (Caddy)', sub: '/sites', kw: 'sites caddy 网站 反代 证书 https', run: () => navigatePath('/sites', true) },
    { group: '导航页面', title: '私有组网 (EasyTier)', sub: '/mesh', kw: 'mesh easytier 组网 内网 转发', run: () => navigatePath('/mesh', true) },
    { group: '导航页面', title: '防火墙联防', sub: '/firewall', kw: 'firewall nftables 防火墙 端口', run: () => navigatePath('/firewall', true) },
    { group: '导航页面', title: '防火墙 · 黑名单工作台', sub: '/firewall/blacklist', kw: 'blacklist ban 封禁 黑名单', run: () => navigatePath('/firewall/blacklist', true) },
    { group: '导航页面', title: '防火墙 · 全局白名单', sub: '/firewall/whitelist', kw: 'whitelist 白名单 放行', run: () => navigatePath('/firewall/whitelist', true) },
    { group: '导航页面', title: '防火墙 · 联防策略', sub: '/firewall/policy', kw: 'policy 策略 扫描 诱饵', run: () => navigatePath('/firewall/policy', true) },
    { group: '导航页面', title: '代理协议 (sing-box)', sub: '/proxy', kw: 'proxy singbox 代理 订阅 节点', run: () => navigatePath('/proxy', true) },
    { group: '导航页面', title: 'IP 养护', sub: '/ipcare', kw: 'ipcare ip 养护 送中 风险', run: () => navigatePath('/ipcare', true) },
    { group: '导航页面', title: '多机网盘 (WebDAV)', sub: '/drive', kw: 'drive webdav 网盘 文件', run: () => navigatePath('/drive', true) },
    { group: '导航页面', title: 'SSH 终端', sub: '/terminal', kw: 'ssh terminal 终端 控制台 文件管理', run: () => navigatePath('/terminal', true) },
    { group: '导航页面', title: 'SSH 引擎与密钥设置', sub: '/terminal/settings', kw: 'ssh key 密钥 设置', run: () => navigatePath('/terminal/settings', true) },
    { group: '导航页面', title: '系统设置 · 外观与 OTA', sub: '/settings', kw: 'settings theme ota 主题 更新', run: () => navigatePath('/settings', true) },
    { group: '导航页面', title: '系统设置 · 账号与 2FA', sub: '/settings/account', kw: 'account password 2fa totp 密码', run: () => navigatePath('/settings/account', true) },
    { group: '导航页面', title: '系统设置 · 网站安全防护', sub: '/settings/security', kw: 'security 安全 防护 防爆破', run: () => navigatePath('/settings/security', true) },
  ];

  for (const n of nodes) {
    const label = n.alias || n.id;
    const ip = n.public_ipv4 || n.public_ipv6 || '';
    const stDot = n.status === 'online' ? '🟢' : (n.status === 'pending' ? '🟡' : '🔴');
    const kwBase = `${label} ${n.id} ${ip} ${(n.sys_metrics && n.sys_metrics.os) || ''}`;
    items.push({
      group: '在线与托管节点',
      title: `${stDot} ${label}`,
      sub: ip ? `${ip} · 探针状态` : `${n.id} · 探针状态`,
      kw: `${kwBase} detail 详情 状态 探针`,
      run: () => navigatePath(`/nodes/${encodeURIComponent(n.id)}/status`, true),
    });
    if (n.node_type !== 'proxy') {
      items.push({
        group: '在线与托管节点',
        title: `⚙️ 进程管理 → ${label}`,
        sub: ip || n.id,
        kw: `${kwBase} process top 进程`,
        run: () => navigatePath(`/processes/${encodeURIComponent(n.id)}`, true),
      });
    }
    items.push({
      group: '在线与托管节点',
      title: `💻 SSH → ${label}`,
      sub: ip || n.id,
      kw: `${kwBase} ssh 终端 连接`,
      run: () => navigatePath(`/terminal?hostName=${encodeURIComponent(label)}`, true),
    });
  }

  const curWM = getWorkModeState();
  items.push({
    group: '快捷操作',
    title: '🔄 刷新当前页面数据',
    sub: `刷新「${VIEW_TITLES[activeView] || '当前页面'}」`,
    kw: 'refresh reload sync 刷新 更新 同步',
    run: () => refreshCurrentPage({ source: 'cmd' }),
  });
  items.push({
    group: '快捷操作',
    title: '♻️ 强制重载整个应用 (PWA)',
    sub: '等同浏览器 F5 硬刷新',
    kw: 'reload hard f5 pwa 重载 强刷 刷新',
    run: () => {
      toast('正在重新加载应用…');
      setTimeout(() => window.location.reload(), 120);
    },
  });
  items.push({
    group: '快捷操作',
    title: curWM.workMode === 'single' ? '🌐 切换为集群视图（多机模式）' : '🎯 切换为单机聚焦（单机模式）',
    sub: curWM.workMode === 'single' ? '当前：单机聚焦' : '当前：集群视图',
    kw: 'workmode single multi 单机 多机 集群 聚焦 模式',
    run: async () => {
      const next = curWM.workMode === 'single' ? 'multi' : 'single';
      if (next === 'single') await ensureValidFocusNodeId();
      setWorkMode(next, { persistServer: true });
      toast(next === 'single' ? '已切换为「单机聚焦」模式' : '已切换为「集群视图」模式', 'ok');
    },
  });

  items.push({
    group: '快捷操作',
    title: '🌓 切换明暗外观模式',
    sub: '深色 / 浅色 / 跟随系统',
    kw: 'dark light mode theme 深色 浅色 主题',
    run: () => {
      const next = cycleMode();
      toast(`已切换为 ${next === 'dark' ? '深色' : next === 'light' ? '浅色' : '跟随系统'} 模式`);
    },
  });
  for (const t of THEMES) {
    items.push({
      group: '快捷操作',
      title: `🎨 切换主题：${t.name}`,
      sub: t.id,
      kw: `theme color 配色 主题 ${t.name} ${t.id}`,
      run: () => {
        applyTheme(t.id, getThemeState().mode, true);
        toast(`已切换主题：${t.name}`, 'ok');
      },
    });
  }
  if (!isMobileViewport()) {
    items.push({
      group: '快捷操作',
      title: '⇄ 折叠 / 展开左侧导航栏',
      sub: '切换宽屏工作区',
      kw: 'sidebar collapse expand 侧栏 折叠',
      run: () => setDesktopCollapsed(!document.getElementById('sidebar').classList.contains('collapsed')),
    });
  }
  return items;
}

function openCommandPalette() {
  const loginOpen = !document.getElementById('loginModal').classList.contains('hidden');
  if (loginOpen || !booted) return;
  const root = document.getElementById('cmdPaletteRoot');
  if (!root) return;

  root.innerHTML = `
    <div class="cmd-card" role="dialog" aria-label="快速跳转">
      <div class="cmd-input-row">
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/></svg>
        <input id="cmdSearchInput" class="cmd-input" placeholder="搜索页面、节点名称 / IP 或快捷操作..." autocomplete="off" />
        <kbd class="cmd-kbd">ESC</kbd>
      </div>
      <div id="cmdList" class="cmd-list"></div>
      <div class="cmd-footer">
        <span>↑↓ 选择 · Enter 打开 · Esc 关闭</span>
        <span id="cmdCount" class="mono"></span>
      </div>
    </div>
  `;
  root.classList.remove('hidden');
  root.onclick = (e) => { if (e.target === root) closeCommandPalette(); };

  const input = root.querySelector('#cmdSearchInput');
  const listEl = root.querySelector('#cmdList');
  const countEl = root.querySelector('#cmdCount');
  let activeIdx = 0;
  let filtered = [];

  const renderList = () => {
    const q = input.value.trim().toLowerCase();
    const all = buildCommandItems(cmdNodesCache);
    filtered = q
      ? all.filter(it => `${it.title} ${it.sub} ${it.kw}`.toLowerCase().includes(q))
      : all;
    if (activeIdx >= filtered.length) activeIdx = 0;
    if (countEl) countEl.textContent = `${filtered.length} 项`;
    if (!filtered.length) {
      listEl.innerHTML = `<div class="cmd-empty">没有匹配「${esc(input.value.trim())}」的结果</div>`;
      return;
    }
    let lastGroup = '';
    const html = [];
    filtered.forEach((it, idx) => {
      if (it.group !== lastGroup) {
        lastGroup = it.group;
        html.push(`<div class="cmd-group">${esc(it.group)}</div>`);
      }
      html.push(`
        <button type="button" class="cmd-item ${idx === activeIdx ? 'active' : ''}" data-cmd-idx="${idx}">
          <span class="cmd-item-main">
            <span class="cmd-item-title">${esc(it.title)}</span>
          </span>
          <span class="cmd-item-sub">${esc(it.sub)}</span>
        </button>
      `);
    });
    listEl.innerHTML = html.join('');
    listEl.querySelectorAll('[data-cmd-idx]').forEach(btn => {
      btn.onclick = () => {
        const item = filtered[Number(btn.dataset.cmdIdx)];
        closeCommandPalette();
        if (item && item.run) item.run();
      };
    });
    const actEl = listEl.querySelector('.cmd-item.active');
    if (actEl) actEl.scrollIntoView({ block: 'nearest' });
  };

  input.oninput = () => { activeIdx = 0; renderList(); };
  input.onkeydown = (e) => {
    if (e.key === 'Escape') {
      e.preventDefault();
      closeCommandPalette();
    } else if (e.key === 'ArrowDown') {
      e.preventDefault();
      if (filtered.length) { activeIdx = (activeIdx + 1) % filtered.length; renderList(); }
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      if (filtered.length) { activeIdx = (activeIdx - 1 + filtered.length) % filtered.length; renderList(); }
    } else if (e.key === 'Enter') {
      e.preventDefault();
      const item = filtered[activeIdx];
      closeCommandPalette();
      if (item && item.run) item.run();
    }
  };

  renderList();
  input.focus();

  if (Date.now() - cmdNodesFetchedAt > 20000) {
    api('/api/nodes').then(arr => {
      if (Array.isArray(arr)) {
        cmdNodesCache = arr;
        cmdNodesFetchedAt = Date.now();
        if (!root.classList.contains('hidden')) renderList();
      }
    }).catch(() => {});
  }
}

async function bootAfterAuth() {
  markAuthenticated();
  lastAuthCheckAt = Date.now();
  booted = true;

  // Sync saved server theme, work mode & header stats in parallel without blocking initial route render
  api('/api/ui/prefs').then(async prefs => {
    if (!prefs) return;
    if (prefs.theme) {
      const cur = getThemeState();
      const srvMode = prefs.mode || 'dark';
      if (prefs.theme !== cur.theme || srvMode !== cur.mode) {
        applyTheme(prefs.theme, srvMode, false);
      }
    }
    const wmChanged = syncServerWorkPrefs(prefs);
    if (getWorkModeState().workMode === 'single') {
      await refreshFocusNodesCache(false);
      await ensureValidFocusNodeId();
      renderFocusSwitcherChrome();
      broadcastFocusToEmbeds();
      if (wmChanged && FOCUS_LINKED_VIEWS.has(activeView) && !lastViewBypassFocus) {
        const curRoute = parseRouteURL();
        if (!curRoute.opts.nodeId && !curRoute.opts.subView && !curRoute.opts.customView) {
          switchView(activeView, { fromRouter: true });
        }
      }
    }
  }).catch(() => {});
  api('/api/overview').then(renderMasterStatusLabel).catch(() => {});
  refreshFocusNodesCache(false).then(renderFocusSwitcherChrome).catch(() => {});

  const initial = parseRouteURL();
  await switchView(initial.view, { ...initial.opts, fromRouter: true });
  if (getWorkModeState().workMode !== 'single' || !FOCUS_LINKED_VIEWS.has(initial.view) || initial.opts.bypassFocus) {
    syncRoutePath(buildRoutePath(initial.view, initial.opts), false);
  }

  stopPolling();
  let lastOverviewPollAt = Date.now();
  pollTimer = setInterval(async () => {
    const loginOpen = !document.getElementById('loginModal').classList.contains('hidden');
    if (loginOpen || document.hidden || navBusy || pollInFlight) return;
    pollInFlight = true;
    try {
      const modalOpen = !document.getElementById('modalRoot').classList.contains('hidden');
      const cmdOpen = !document.getElementById('cmdPaletteRoot')?.classList.contains('hidden');
      const typing = document.activeElement && ['INPUT', 'TEXTAREA', 'SELECT'].includes(document.activeElement.tagName);
      const onNodesOverview = activeView === 'nodes' && !isNodeDetailOpen();
      if (!modalOpen && !cmdOpen && !typing && onNodesOverview) {
        await renderCurrentView(navSeq);
      }
      const now = Date.now();
      const overviewGapMs = onNodesOverview ? 4500 : 14500;
      if (!navBusy && now - lastOverviewPollAt >= overviewGapMs) {
        lastOverviewPollAt = now;
        api('/api/overview', { skipNavAbort: true, timeoutMs: 6000 }).then(renderMasterStatusLabel).catch(() => {});
      }
    } finally {
      pollInFlight = false;
    }
  }, 5000);
}

async function main() {
  initThemeEngine();
  // Lock nav highlight & title to the actual URL immediately before auth/network settles
  const preRoute = parseRouteURL();
  document.querySelectorAll('.nav-btn[data-view]').forEach(btn => {
    btn.classList.toggle('active', btn.dataset.view === preRoute.view);
  });
  const preTitle = VIEW_TITLES[preRoute.view] || '节点';
  const mobTitleEl = document.getElementById('mobileViewTitle');
  if (mobTitleEl) mobTitleEl.textContent = preTitle;
  document.title = `OmniPulse — ${preTitle}`;
  onAuthRequired(() => showLogin(false, ''));
  registerNavigator((path, push) => navigatePath(path, push));

  // Global clean-URL anchor link interceptor: unmodified left-click uses SPA pushState;
  // Ctrl/Cmd/Shift/middle-click & right-click "Open in new tab" open the real URL natively!
  document.addEventListener('click', (e) => {
    const a = e.target.closest('a[data-nav]');
    if (!a) return;
    if (e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey || a.target === '_blank') {
      return;
    }
    const href = a.getAttribute('href');
    if (!href || !href.startsWith('/')) return;
    e.preventDefault();
    // Clicking "← 返回..." inside a detail page's breadcrumb bar intentionally visits the cluster list even in single-focus mode.
    const inBreadcrumb = !!a.closest('.breadcrumb-bar');
    const cleanPath = href.split('?')[0].replace(/^\/+|\/+$/g, '');
    const extra = inBreadcrumb && FOCUS_LINKED_VIEWS.has(cleanPath) ? { bypassFocus: true } : null;
    navigatePath(href, true, extra);
  });

  // Single-node focus switcher bindings
  onWorkModeChange(() => {
    renderFocusSwitcherChrome();
    if (getWorkModeState().workMode === 'single') {
      refreshFocusNodesCache(false).then(async () => {
        await ensureValidFocusNodeId();
        renderFocusSwitcherChrome();
        broadcastFocusToEmbeds();
      });
    } else {
      broadcastFocusToEmbeds();
    }
  });
  const btnSideFocus = document.getElementById('btnSideFocusNode');
  if (btnSideFocus) {
    btnSideFocus.onclick = (e) => {
      e.stopPropagation();
      openSideFocusDropdown();
    };
  }
  const btnMobFocus = document.getElementById('btnMobileFocusNode');
  if (btnMobFocus) {
    btnMobFocus.onclick = (e) => {
      e.stopPropagation();
      openMobileFocusPickerModal();
    };
  }
  document.addEventListener('click', (e) => {
    if (focusDropdownOpen && !e.target.closest('#sideFocusNodeBox')) {
      closeFocusDropdown();
    }
  });
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && focusDropdownOpen) closeFocusDropdown();
  });
  renderFocusSwitcherChrome();

  window.addEventListener('popstate', () => {
    if (!booted) return;
    const loginOpen = !document.getElementById('loginModal').classList.contains('hidden');
    if (loginOpen) return;
    const target = parseRouteURL();
    switchView(target.view, { ...target.opts, fromRouter: true });
  });

  window.addEventListener('hashchange', () => {
    if (!booted) return;
    const loginOpen = !document.getElementById('loginModal').classList.contains('hidden');
    if (loginOpen || !window.location.hash) return;
    const target = parseRouteURL();
    const cleanPath = '/' + buildRoutePath(target.view, target.opts);
    navigatePath(cleanPath, true);
  });

  // Mobile wake-up recovery: abort stale pre-sleep GETs after returning from background
  document.addEventListener('visibilitychange', () => {
    if (document.hidden) {
      hiddenAt = Date.now();
      return;
    }
    if (!booted || !hiddenAt) return;
    const awayMs = Date.now() - hiddenAt;
    hiddenAt = 0;
    if (awayMs < 15000) return;
    const loginOpen = !document.getElementById('loginModal').classList.contains('hidden');
    if (loginOpen) return;
    if (navBusy) {
      // Previous navigation hung across sleep — abort dead socket and retry cleanly
      switchView(activeView, { fromRouter: true, forceReload: true });
    }
  });

  const ptrController = initPullToRefresh();

  window.addEventListener('message', (e) => {
    if (e.origin !== window.location.origin || !e.data) return;
    if (e.data.type === 'omnipulse-navigate' && e.data.view) {
      switchView(e.data.view, { section: e.data.section || '', nodeId: e.data.nodeId || '' });
    } else if (e.data.type === 'omnipulse-drive-root') {
      navigatePath('/drive', true);
    } else if (e.data.type === 'omnipulse-drive-settings') {
      openDriveSettingsFromEmbed(e.data.mountId || '');
    } else if (e.data.type === 'omnipulse-drive-ptr') {
      ptrController.handleExternal(e.data);
    } else if (e.data.type === 'omnipulse-auth-expired') {
      markUnauthenticated();
    }
  });

  document.getElementById('btnLoginSubmit').onclick = doLogin;
  document.getElementById('loginUser').onkeydown = (e) => { if (e.key === 'Enter') document.getElementById('loginPass').focus(); };
  document.getElementById('loginPass').onkeydown = (e) => { if (e.key === 'Enter') doLogin(); };
  document.getElementById('loginTotp').onkeydown = (e) => { if (e.key === 'Enter') doLogin(); };
  const btnTogglePass = document.getElementById('btnLoginTogglePass');
  if (btnTogglePass) {
    btnTogglePass.onclick = () => {
      const inp = document.getElementById('loginPass');
      if (!inp) return;
      const show = inp.type === 'password';
      inp.type = show ? 'text' : 'password';
      btnTogglePass.style.color = show ? 'var(--ui-accent)' : '';
    };
  }

  const btnCmd = document.getElementById('btnCmdPalette');
  if (btnCmd) btnCmd.onclick = openCommandPalette;
  const btnMobRefresh = document.getElementById('btnMobileRefresh');
  if (btnMobRefresh) {
    let lpTimer = null;
    let lpTriggered = false;
    let lpStartX = 0;
    let lpStartY = 0;
    const cancelLongPress = () => {
      if (lpTimer) { clearTimeout(lpTimer); lpTimer = null; }
    };
    btnMobRefresh.addEventListener('pointerdown', (e) => {
      if (e.button && e.button !== 0) return;
      lpTriggered = false;
      lpStartX = e.clientX;
      lpStartY = e.clientY;
      cancelLongPress();
      lpTimer = setTimeout(() => {
        lpTimer = null;
        lpTriggered = true;
        try { if (navigator.vibrate) navigator.vibrate(18); } catch {}
        toast('正在重新加载整个应用…');
        setTimeout(() => window.location.reload(), 120);
      }, 650);
    });
    btnMobRefresh.addEventListener('pointermove', (e) => {
      if (lpTimer && (Math.abs(e.clientX - lpStartX) > 10 || Math.abs(e.clientY - lpStartY) > 10)) {
        cancelLongPress();
      }
    });
    btnMobRefresh.addEventListener('pointerup', cancelLongPress);
    btnMobRefresh.addEventListener('pointercancel', cancelLongPress);
    btnMobRefresh.addEventListener('pointerleave', cancelLongPress);
    btnMobRefresh.addEventListener('contextmenu', (e) => { e.preventDefault(); });
    btnMobRefresh.onclick = () => {
      if (lpTriggered) {
        lpTriggered = false;
        return;
      }
      refreshCurrentPage({ source: 'button' });
    };
  }
  const btnMobSearch = document.getElementById('btnMobileSearch');
  if (btnMobSearch) btnMobSearch.onclick = openCommandPalette;
  document.addEventListener('keydown', (e) => {
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
      e.preventDefault();
      const root = document.getElementById('cmdPaletteRoot');
      if (root && !root.classList.contains('hidden')) closeCommandPalette();
      else openCommandPalette();
    }
  });

  if (!isMobileViewport() && localStorage.getItem('omnipulse_side_collapsed') === '1') {
    setDesktopCollapsed(true);
  }
  initSidebarRailTooltips();
  document.getElementById('btnCollapseSide').onclick = () => {
    if (isMobileViewport()) {
      closeMobileSidebar();
    } else {
      const next = !document.getElementById('sidebar').classList.contains('collapsed');
      setDesktopCollapsed(next);
    }
  };
  const brandLink = document.getElementById('brandHomeLink');
  if (brandLink) {
    brandLink.addEventListener('click', (e) => {
      const sb = document.getElementById('sidebar');
      if (!isMobileViewport() && sb && sb.classList.contains('collapsed')) {
        e.preventDefault();
        e.stopPropagation();
        setDesktopCollapsed(false);
      }
    });
  }
  document.getElementById('btnMobileMenu').onclick = () => {
    if (document.getElementById('sidebar').classList.contains('open')) {
      closeMobileSidebar();
    } else {
      openMobileSidebar();
    }
  };
  document.getElementById('sideBackdrop').onclick = closeMobileSidebar;
  document.getElementById('quickSwatches').onclick = (e) => {
    const b = e.target.closest('[data-theme-pick]');
    if (b) {
      const mode = localStorage.getItem('omnipulse_mode') || 'dark';
      applyTheme(b.dataset.themePick, mode, true);
    }
  };
  const toggleMode = () => {
    const next = cycleMode();
    toast(`已切换为 ${next === 'dark' ? '深色' : next === 'light' ? '浅色' : '跟随系统'} 模式`);
  };
  document.getElementById('btnQuickMode').onclick = toggleMode;
  document.getElementById('btnMobileMode').onclick = toggleMode;

  document.getElementById('btnLogout').onclick = async () => {
    await api('/api/logout', { method: 'POST', skipAuth: true }).catch(() => {});
    markUnauthenticated();
    resetEmbedPanes();
    showLogin(false, '');
  };

  const probeAuthAndBoot = async (attempt = 0) => {
    let st = null;
    try {
      st = await api('/api/auth/status', { skipAuth: true, skipNavAbort: true, timeoutMs: 4500 });
    } catch {
      // Transient 502/503/network error (e.g. Master restarting right after OTA upgrade)
    }
    if (st && st.authenticated) {
      if (st.token) setToken(st.token);
      await bootAfterAuth();
      return;
    }
    if (st && st.authenticated === false) {
      showLogin(false, '');
      return;
    }
    const maxRetries = 15;
    if (paneDynamic) {
      paneDynamic.classList.remove('hidden');
      paneDynamic.innerHTML = `
        <div class="view-error-card">
          <div class="vec-title">${attempt < maxRetries ? '🔄 中枢正在重启或网络重连中…' : '⚠️ 暂时无法连接到中枢'}</div>
          <div class="vec-msg">${attempt < maxRetries ? `正在自动重连（第 ${attempt + 1}/${maxRetries} 次），恢复后将保持当前登录状态自动进入控制台` : '中枢可能仍在启动或当前网络不可达，点击下方按钮重试'}</div>
          <button type="button" class="btn primary sm" id="btnRetryBootAuth">立即重试</button>
        </div>
      `;
      const retryBtn = paneDynamic.querySelector('#btnRetryBootAuth');
      if (retryBtn) retryBtn.onclick = () => probeAuthAndBoot(0);
    }
    if (attempt < maxRetries) {
      setTimeout(() => probeAuthAndBoot(attempt + 1), 1500);
    }
  };
  await probeAuthAndBoot(0);
}

main();
