(function () {
  var THEMES = { amber: 1, cobalt: 1, emerald: 1, violet: 1, mono: 1 };
  var MODES = { dark: 1, light: 1, system: 1 };
  var TITLES = {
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

  var root = document.documentElement;
  var savedTheme = '';
  var savedMode = '';
  var sideCollapsed = false;
  var savedWorkMode = 'multi';
  try {
    savedTheme = localStorage.getItem('omnipulse_theme') || '';
    savedMode = localStorage.getItem('omnipulse_mode') || '';
    sideCollapsed = localStorage.getItem('omnipulse_side_collapsed') === '1';
    if (localStorage.getItem('omnipulse_work_mode') === 'single') savedWorkMode = 'single';
  } catch (e) {}

  var ssrTheme = root.getAttribute('data-theme') || 'amber';
  var ssrMode = root.getAttribute('data-mode') || 'dark';
  var theme = THEMES[savedTheme] ? savedTheme : (THEMES[ssrTheme] ? ssrTheme : 'amber');
  var mode = MODES[savedMode] ? savedMode : (MODES[ssrMode] ? ssrMode : 'dark');

  var resolved = mode;
  if (mode === 'system') {
    try {
      resolved = window.matchMedia && !window.matchMedia('(prefers-color-scheme: dark)').matches ? 'light' : 'dark';
    } catch (e) {
      resolved = 'dark';
    }
  } else if (mode !== 'light') {
    resolved = 'dark';
  }

  root.setAttribute('data-theme', theme);
  root.setAttribute('data-mode', mode);
  root.setAttribute('data-resolved-mode', resolved);
  root.setAttribute('data-work-mode', savedWorkMode);

  try {
    var isMobile = window.matchMedia && window.matchMedia('(max-width: 820px)').matches;
    if (sideCollapsed && !isMobile) {
      root.classList.add('op-side-collapsed');
    }
  } catch (e) {}

  function resolveViewFromLocation() {
    var path = window.location.pathname || '/';
    var h = (window.location.hash || '').replace(/^#\/?/, '').trim();
    if (h) path = '/' + h.split('?')[0];
    var trimmed = path.replace(/^\/+|\/+$/g, '');
    if (!trimmed) return 'nodes';
    var parts = trimmed.split('/');
    var p0 = parts[0] || '';
    var p1 = parts[1] || '';
    if (p0 === 'security' || p0 === 'backups') return 'settings';
    if (p0 === 'settings') {
      if (p1 === 'ssh') return 'terminal';
      if (p1 === 'notifications' || p1 === 'telegram') return 'ipcare';
      return 'settings';
    }
    return TITLES[p0] ? p0 : 'nodes';
  }

  function syncChrome() {
    var view = resolveViewFromLocation();
    var navs = document.querySelectorAll('.nav-btn[data-view]');
    for (var i = 0; i < navs.length; i++) {
      navs[i].classList.toggle('active', navs[i].getAttribute('data-view') === view);
    }
    var swatches = document.querySelectorAll('[data-theme-pick]');
    for (var j = 0; j < swatches.length; j++) {
      swatches[j].classList.toggle('active', swatches[j].getAttribute('data-theme-pick') === theme);
    }
    var titleEl = document.getElementById('mobileViewTitle');
    if (titleEl && TITLES[view]) titleEl.textContent = TITLES[view];
    if (TITLES[view]) document.title = 'OmniPulse — ' + TITLES[view];
    var tc = document.querySelector('meta[name="theme-color"]');
    if (tc) tc.setAttribute('content', resolved === 'light' ? '#f6f7f9' : '#0b0f17');
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', syncChrome, { once: true });
  } else {
    syncChrome();
  }

  try {
    if ('serviceWorker' in navigator && (window.isSecureContext || location.hostname === 'localhost')) {
      window.addEventListener('load', function () {
        navigator.serviceWorker.register('/sw.js', { scope: '/' }).catch(function () {});
      }, { once: true });
    }
  } catch (e) {}
})();
