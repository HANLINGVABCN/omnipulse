import { api, cancelAllFollowUpRefreshes, getToken, markAuthenticated, markUnauthenticated, onAuthRequired, registerNavigator, setToken, syncRoutePath, toast } from './api.js?v=60';
import { applyTheme, broadcastThemeToEmbeds, cycleMode, getThemeState, initThemeEngine } from './themes.js?v=60';
import { isNodeDetailOpen, openNodeDetail, renderNodesView } from './views/nodes.js?v=60';
import { openMeshNodeDetail, renderMeshView } from './views/mesh.js?v=60';
import { openFirewallNodeDetail, openFirewallSubView, renderFirewallView } from './views/firewall.js?v=60';
import { setSecurityTab } from './views/security.js?v=60';
import { renderProxyView, setProxySelectedNode } from './views/proxy.js?v=60';
import { renderDockerView, setDockerSelectedNode } from './views/docker.js?v=60';
import { renderSitesView, setSitesSelectedNode } from './views/sites.js?v=60';
import { initDriveView, openDriveSettingsFromEmbed, refreshDriveView, selectDriveNode } from './views/drive.js?v=60';
import { renderSettingsView, setSettingsSection } from './views/settings.js?v=60';
import { dispatchOpenSSHToFrame, renderTerminalPane, resetTerminalPane, setPendingSSHOpen, setTerminalSubTab } from './views/terminal.js?v=60';

const VIEW_TITLES = {
  nodes: '节点',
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
let pollTimer = null;
let driveInited = false;
let ipCareMounted = false;
let booted = false;
let lastAuthCheckAt = 0;
let navSeq = 0;
let topBarEl = null;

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

function syncEmbedSession() {
  const tok = getToken();
  if (tok) {
    localStorage.setItem('geopulse_session', tok);
  } else {
    localStorage.removeItem('geopulse_session');
  }
}

function resetEmbedPanes() {
  driveInited = false;
  ipCareMounted = false;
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
  const expBtn = document.getElementById('btnDesktopExpand');
  sb.classList.toggle('collapsed', collapsed);
  if (mainArea) mainArea.classList.toggle('sidebar-collapsed', collapsed);
  if (expBtn) expBtn.classList.toggle('hidden', !collapsed);
  localStorage.setItem('omnipulse_side_collapsed', collapsed ? '1' : '0');
}

function stopPolling() {
  if (pollTimer) { clearInterval(pollTimer); pollTimer = null; }
}

async function ensureAuthAlive(maxAgeMs = 15000) {
  if (maxAgeMs > 0 && Date.now() - lastAuthCheckAt < maxAgeMs) return true;
  try {
    const st = await api('/api/auth/status', { skipAuth: true });
    if (st && st.authenticated) { lastAuthCheckAt = Date.now(); return true; }
  } catch {}
  markUnauthenticated();
  return false;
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
  if (!trimmed) return { view: 'nodes', opts: { resetSub: true } };

  const parts = trimmed.split('/').map(p => {
    try { return decodeURIComponent(p); } catch { return p; }
  }).filter(Boolean);
  if (parts[0] === 'security') return { view: 'settings', opts: { section: 'security', secTab: parts[1] || 'policy' } };
  const view = VIEW_TITLES[parts[0]] ? parts[0] : 'nodes';
  const opts = {};

  if (view === 'nodes') {
    if (parts[1]) {
      opts.nodeId = parts[1];
      opts.tab = parts[2] === 'config' ? 'config' : 'overview';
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
    if (parts[1]) opts.nodeId = parts[1];
    else opts.resetSub = true;
  } else if (view === 'drive') {
    if (parts[1]) opts.nodeId = parts[1];
    else opts.resetSub = true;
  } else if (view === 'settings') {
    if (parts[1] === 'shellpilot') {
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
    return `nodes/${encodeURIComponent(opts.nodeId)}/${opts.tab || 'overview'}`;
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
  if (view === 'proxy' && opts && opts.nodeId) {
    return `proxy/${encodeURIComponent(opts.nodeId)}`;
  }
  if (view === 'drive' && opts && opts.nodeId) {
    return `drive/${encodeURIComponent(opts.nodeId)}`;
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
  return view;
}

export async function navigatePath(href, push = true) {
  const target = parseRouteURL(href);
  if (push) {
    const clean = href.startsWith('/') ? href : '/' + href.replace(/^#?\/+/, '');
    if (window.location.pathname + window.location.search !== clean || window.location.hash) {
      try { window.history.pushState(null, '', clean); } catch {}
    }
  }
  await switchView(target.view, { ...target.opts, fromRouter: true });
}

async function doLogin() {
  const username = document.getElementById('loginUser').value.trim();
  const password = document.getElementById('loginPass').value;
  const totp_code = document.getElementById('loginTotp').value.trim();
  try {
    const res = await api('/api/login', {
      method: 'POST',
      json: { username, password, totp_code },
      skipAuth: true,
    });
    setToken(res.token);
    markAuthenticated();
    lastAuthCheckAt = Date.now();
    syncEmbedSession();
    hideLogin();
    await bootAfterAuth();
  } catch (err) {
    const needTotp = !!(err.data && err.data.totp_required);
    showLogin(needTotp, err.message);
  }
}

export async function switchView(view, opts = null) {
  cancelAllFollowUpRefreshes();
  if (!VIEW_TITLES[view]) view = 'nodes';
  activeView = view;

  if (view === 'nodes') {
    if (opts && opts.nodeId) openNodeDetail(opts.nodeId, opts.tab || 'overview');
    else if (opts && opts.resetSub) openNodeDetail('', 'overview');
  } else if (view === 'mesh') {
    if (opts && opts.nodeId) openMeshNodeDetail(opts.nodeId);
    else if (opts && opts.resetSub) openMeshNodeDetail('');
  } else if (view === 'firewall') {
    if (opts && opts.nodeId) openFirewallNodeDetail(opts.nodeId, opts.tab || 'ports');
    else if (opts && opts.subView) openFirewallSubView(opts.subView);
    else if (opts && opts.resetSub) openFirewallSubView('overview');

  } else if (view === 'docker') {
    if (opts && opts.nodeId) setDockerSelectedNode(opts.nodeId);
    else if (opts && opts.resetSub) setDockerSelectedNode('');
  } else if (view === 'sites') {
    if (opts && (opts.nodeId || opts.prefillUpstream)) setSitesSelectedNode(opts.nodeId || '', opts.prefillUpstream ? opts : null);
    else if (opts && opts.resetSub) setSitesSelectedNode('');
  } else if (view === 'proxy') {
    if (opts && opts.nodeId) setProxySelectedNode(opts.nodeId);
    else if (opts && opts.resetSub) setProxySelectedNode('');
  } else if (view === 'drive') {
    if (opts && opts.nodeId) selectDriveNode(opts.nodeId);
    else if (opts && opts.resetSub) selectDriveNode('');
  } else if (view === 'settings') {
    if (opts && opts.section) setSettingsSection(opts.section);
    if (opts && opts.secTab) setSecurityTab(opts.secTab);
  } else if (view === 'terminal') {
    if (opts && opts.subTab) setTerminalSubTab(opts.subTab);
    else if (!opts || !opts.fromRouter) setTerminalSubTab('workspace');
    if (opts && (opts.openHostName || opts.openHostId)) {
      setTerminalSubTab('workspace');
      setPendingSSHOpen(opts);
    }
  }

  if (!opts || !opts.fromRouter) {
    syncRoutePath(buildRoutePath(view, opts), true);
  } else if (view === 'ipcare' || view === 'terminal') {
    syncRoutePath(buildRoutePath(view, opts), false);
  }

  document.querySelectorAll('.nav-btn[data-view]').forEach(btn => {
    btn.classList.toggle('active', btn.dataset.view === view);
  });
  document.getElementById('mobileViewTitle').textContent = VIEW_TITLES[view];
  document.title = `OmniPulse — ${VIEW_TITLES[view]}`;
  closeMobileSidebar();

  const isEmbed = view === 'drive' || view === 'ipcare' || view === 'terminal';
  if (viewHost) viewHost.classList.toggle('embed-active', isEmbed);
  paneDynamic.classList.toggle('hidden', isEmbed);
  paneDrive.classList.toggle('hidden', view !== 'drive');
  paneIPCare.classList.toggle('hidden', view !== 'ipcare');
  paneTerminal.classList.toggle('hidden', view !== 'terminal');

  const mySeq = ++navSeq;
  setTopLoading(true, view);
  try {
    await renderCurrentView(mySeq);
  } finally {
    if (mySeq === navSeq) setTopLoading(false);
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
    if (moduleName === 'shellpilot') dispatchOpenSSHToFrame();
  };
  container.appendChild(fr);
}

export async function renderCurrentView(expectedSeq = navSeq) {
  try {
    if (!(await ensureAuthAlive(15000))) return;
    if (expectedSeq !== navSeq) return;
    switch (activeView) {
      case 'nodes':
        await renderNodesView(paneDynamic, { switchView });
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
        syncEmbedSession();
        if (!ipCareMounted) {
          ipCareMounted = true;
          mountEmbedIframe(paneIPCare, 'geopulse', '/embed/geopulse/index.html?v=60');
        }
        break;
      case 'terminal':
        await renderTerminalPane(paneTerminal);
        break;
      case 'settings':
        await renderSettingsView(paneDynamic);
        break;
    }
  } catch (err) {
    if (expectedSeq !== navSeq) return;
    if (err && err.status !== 401) toast(err.message || '加载失败，请重试', 'err');
  }
}

async function bootAfterAuth() {
  markAuthenticated();
  lastAuthCheckAt = Date.now();
  booted = true;
  syncEmbedSession();

  // Sync saved server theme & header stats in parallel without blocking initial route render
  api('/api/ui/prefs').then(prefs => {
    if (!prefs || !prefs.theme) return;
    const cur = getThemeState();
    const srvMode = prefs.mode || 'dark';
    if (prefs.theme !== cur.theme || srvMode !== cur.mode) {
      applyTheme(prefs.theme, srvMode, false);
    }
  }).catch(() => {});
  api('/api/overview').then(ov => {
    if (ov && ov.master_version) {
      document.getElementById('masterVerLabel').textContent = `v${ov.master_version} · 在线 ${ov.nodes_online}/${ov.nodes_total}`;
    }
  }).catch(() => {});

  const initial = parseRouteURL();
  await switchView(initial.view, { ...initial.opts, fromRouter: true });
  syncRoutePath(buildRoutePath(initial.view, initial.opts), false);

  stopPolling();
  pollTimer = setInterval(async () => {
    const loginOpen = !document.getElementById('loginModal').classList.contains('hidden');
    if (loginOpen || document.hidden) return;
    if (!(await ensureAuthAlive(0))) return;
    const modalOpen = !document.getElementById('modalRoot').classList.contains('hidden');
    const typing = document.activeElement && ['INPUT', 'TEXTAREA', 'SELECT'].includes(document.activeElement.tagName);
    if (!modalOpen && !typing && activeView === 'nodes' && !isNodeDetailOpen()) {
      renderCurrentView();
    }
    api('/api/overview').then(ov => {
      if (ov && ov.master_version) {
        document.getElementById('masterVerLabel').textContent = `v${ov.master_version} · 在线 ${ov.nodes_online}/${ov.nodes_total}`;
      }
    }).catch(() => {});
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
    navigatePath(href, true);
  });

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

  window.addEventListener('message', (e) => {
    if (e.origin !== window.location.origin || !e.data) return;
    if (e.data.type === 'omnipulse-embed-ready' && e.data.module === 'shellpilot') {
      dispatchOpenSSHToFrame();
    } else if (e.data.type === 'omnipulse-navigate' && e.data.view) {
      switchView(e.data.view, { section: e.data.section || '', nodeId: e.data.nodeId || '' });
    } else if (e.data.type === 'omnipulse-drive-root') {
      navigatePath('/drive', true);
    } else if (e.data.type === 'omnipulse-drive-settings') {
      openDriveSettingsFromEmbed(e.data.mountId || '');
    } else if (e.data.type === 'omnipulse-auth-expired') {
      markUnauthenticated();
    }
  });

  document.getElementById('btnLoginSubmit').onclick = doLogin;
  document.getElementById('loginPass').onkeydown = (e) => { if (e.key === 'Enter') doLogin(); };
  document.getElementById('loginTotp').onkeydown = (e) => { if (e.key === 'Enter') doLogin(); };

  if (!isMobileViewport() && localStorage.getItem('omnipulse_side_collapsed') === '1') {
    setDesktopCollapsed(true);
  }
  document.getElementById('btnCollapseSide').onclick = () => {
    if (isMobileViewport()) {
      closeMobileSidebar();
    } else {
      const next = !document.getElementById('sidebar').classList.contains('collapsed');
      setDesktopCollapsed(next);
    }
  };
  document.getElementById('btnDesktopExpand').onclick = () => {
    setDesktopCollapsed(false);
  };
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
    syncEmbedSession();
    resetEmbedPanes();
    showLogin(false, '');
  };

  try {
    const st = await api('/api/auth/status', { skipAuth: true });
    if (st && st.authenticated) {
      await bootAfterAuth();
    } else {
      showLogin(false, '');
    }
  } catch {
    showLogin(false, '');
  }
}

main();
