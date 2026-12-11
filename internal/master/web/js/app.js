import { api, cancelAllFollowUpRefreshes, esc, getToken, isNavAbortedError, markAuthenticated, markUnauthenticated, onAuthRequired, registerNavigator, resetNavAbort, setToken, syncRoutePath, toast } from './api.js?v=79';
import { applyTheme, broadcastThemeToEmbeds, cycleMode, getThemeState, initThemeEngine, THEMES } from './themes.js?v=79';
import { isNodeDetailOpen, openNodeDetail, renderNodesView } from './views/nodes.js?v=79';
import { openMeshNodeDetail, renderMeshView } from './views/mesh.js?v=85';
import { openFirewallNodeDetail, openFirewallSubView, renderFirewallView } from './views/firewall.js?v=91';
import { setSecurityTab } from './views/security.js?v=91';
import { renderProxyView, setProxyCustomRoute, setProxySelectedNode } from './views/proxy.js?v=93';
import { renderDockerView, setDockerSelectedNode } from './views/docker.js?v=79';
import { renderSitesView, setSitesSelectedNode } from './views/sites.js?v=96';
import { initDriveView, openDriveSettingsFromEmbed, refreshDriveView, selectDriveNode } from './views/drive.js?v=100';
import { setDriveShelfVisible } from './drive-shelf.js?v=100';
import { renderSettingsView, setSettingsSection } from './views/settings.js?v=91';
import { dispatchOpenSSHToFrame, renderTerminalPane, resetTerminalPane, setPendingSSHOpen, setTerminalSubTab } from './views/terminal.js?v=79';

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
let lastRenderedDynamicView = '';
let pollTimer = null;
let pollInFlight = false;
let navBusy = false;
let hiddenAt = 0;
let driveInited = false;
let ipCareMounted = false;
let booted = false;
let lastAuthCheckAt = 0;
let navSeq = 0;
let topBarEl = null;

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
    const st = await api('/api/auth/status', { skipAuth: true, skipNavAbort: true, timeoutMs: 5000 });
    if (st && st.authenticated) { lastAuthCheckAt = Date.now(); return true; }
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
    if (parts[1] === 'custom') {
      opts.customView = true;
      if (parts[2]) opts.subId = parts[2];
    } else if (parts[1]) {
      opts.nodeId = parts[1];
    } else {
      opts.resetSub = true;
    }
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
  if (view === 'proxy') {
    if (opts && opts.customView) {
      return opts.subId ? `proxy/custom/${encodeURIComponent(opts.subId)}` : 'proxy/custom';
    }
    if (opts && opts.nodeId) return `proxy/${encodeURIComponent(opts.nodeId)}`;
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
    syncEmbedSession();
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

export async function switchView(view, opts = null) {
  cancelAllFollowUpRefreshes();
  resetNavAbort();
  if (!VIEW_TITLES[view]) view = 'nodes';
  const prevView = activeView;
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
    if (opts && opts.customView) setProxyCustomRoute(true, opts.subId || '');
    else if (opts && opts.nodeId) setProxySelectedNode(opts.nodeId);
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
  document.documentElement.classList.toggle('op-embed-active', isEmbed);
  document.body.classList.toggle('embed-active', isEmbed);
  if (viewHost) viewHost.classList.toggle('embed-active', isEmbed);
  paneDynamic.classList.toggle('hidden', isEmbed);
  paneDrive.classList.toggle('hidden', view !== 'drive');
  setDriveShelfVisible(view === 'drive');
  paneIPCare.classList.toggle('hidden', view !== 'ipcare');
  paneTerminal.classList.toggle('hidden', view !== 'terminal');

  const mySeq = ++navSeq;
  navBusy = true;
  if (!isEmbed && (lastRenderedDynamicView !== view || prevView !== view || (opts && (opts.forceReload || opts.nodeId || opts.subView || opts.section)))) {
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
    if (moduleName === 'shellpilot') dispatchOpenSSHToFrame();
  };
  container.appendChild(fr);
}

export async function renderCurrentView(expectedSeq = navSeq) {
  const viewAtStart = activeView;
  try {
    if (expectedSeq !== navSeq) return;
    switch (viewAtStart) {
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
          mountEmbedIframe(paneIPCare, 'geopulse', '/embed/geopulse/index.html?v=71');
        }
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
    { group: '导航页面', title: '容器管理 (Docker)', sub: '/docker', kw: 'docker compose 容器 镜像', run: () => navigatePath('/docker', true) },
    { group: '导航页面', title: '网站托管 (Caddy)', sub: '/sites', kw: 'sites caddy 网站 反代 证书 https', run: () => navigatePath('/sites', true) },
    { group: '导航页面', title: '私有组网 (EasyTier)', sub: '/mesh', kw: 'mesh easytier 组网 内网 转发', run: () => navigatePath('/mesh', true) },
    { group: '导航页面', title: '防火墙联防', sub: '/firewall', kw: 'firewall nftables 防火墙 端口', run: () => navigatePath('/firewall', true) },
    { group: '导航页面', title: '防火墙 · 黑名单工作台', sub: '/firewall/blacklist', kw: 'blacklist ban 封禁 黑名单', run: () => navigatePath('/firewall/blacklist', true) },
    { group: '导航页面', title: '防火墙 · 全局白名单', sub: '/firewall/whitelist', kw: 'whitelist 白名单 放行', run: () => navigatePath('/firewall/whitelist', true) },
    { group: '导航页面', title: '防火墙 · 联防策略', sub: '/firewall/policy', kw: 'policy 策略 扫描 诱饵', run: () => navigatePath('/firewall/policy', true) },
    { group: '导航页面', title: '代理协议 (sing-box)', sub: '/proxy', kw: 'proxy singbox 代理 订阅 节点', run: () => navigatePath('/proxy', true) },
    { group: '导航页面', title: 'IP 养护 (GeoPulse)', sub: '/ipcare', kw: 'ipcare geopulse 送中 风险 ip', run: () => navigatePath('/ipcare', true) },
    { group: '导航页面', title: '多机网盘 (WebDAV)', sub: '/drive', kw: 'drive webdav 网盘 文件', run: () => navigatePath('/drive', true) },
    { group: '导航页面', title: 'SSH 终端', sub: '/terminal', kw: 'ssh terminal shellpilot 终端', run: () => navigatePath('/terminal', true) },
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
      sub: ip ? `${ip} · 节点详情` : `${n.id} · 节点详情`,
      kw: `${kwBase} detail 详情`,
      run: () => navigatePath(`/nodes/${encodeURIComponent(n.id)}/overview`, true),
    });
    items.push({
      group: '在线与托管节点',
      title: `💻 SSH → ${label}`,
      sub: ip || n.id,
      kw: `${kwBase} ssh 终端 连接`,
      run: () => navigatePath(`/terminal?hostName=${encodeURIComponent(label)}`, true),
    });
  }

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
  api('/api/overview').then(renderMasterStatusLabel).catch(() => {});

  const initial = parseRouteURL();
  await switchView(initial.view, { ...initial.opts, fromRouter: true });
  syncRoutePath(buildRoutePath(initial.view, initial.opts), false);

  stopPolling();
  pollTimer = setInterval(async () => {
    const loginOpen = !document.getElementById('loginModal').classList.contains('hidden');
    if (loginOpen || document.hidden || navBusy || pollInFlight) return;
    pollInFlight = true;
    try {
      const modalOpen = !document.getElementById('modalRoot').classList.contains('hidden');
      const cmdOpen = !document.getElementById('cmdPaletteRoot')?.classList.contains('hidden');
      const typing = document.activeElement && ['INPUT', 'TEXTAREA', 'SELECT'].includes(document.activeElement.tagName);
      if (!modalOpen && !cmdOpen && !typing && activeView === 'nodes' && !isNodeDetailOpen()) {
        await renderCurrentView(navSeq);
      }
      if (!navBusy) {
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

  const probeAuthAndBoot = async (attempt = 0) => {
    try {
      const st = await api('/api/auth/status', { skipAuth: true, skipNavAbort: true, timeoutMs: 4500 });
      if (st && st.authenticated) {
        await bootAfterAuth();
        return;
      }
      if (st && st.authenticated === false) {
        showLogin(false, '');
        return;
      }
    } catch {
      // Transient 502/503/network error (e.g. Master restarting right after OTA upgrade)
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
