(() => {
  const loginOverlay = document.getElementById('loginOverlay');
  const tagFilter = document.getElementById('tagFilter');

  const FEATURES = [
    { key: 'google_remediation', label: '纠偏', icon: '🛡️', title: '谷歌送中纠偏' },
    { key: 'ip_maintenance',     label: '养护', icon: '🌱', title: 'IP 信用养护' },
    { key: 'scheduled_probe',    label: '体检', icon: '🔍', title: '定时体检' },
    { key: 'dns_check',          label: 'DNS',  icon: '🌐', title: 'DNS 对齐检测' },
    { key: 'watch_ip_change',    label: '监控', icon: '📡', title: 'IP 变动监控' }
  ];

  let sessionToken = localStorage.getItem('geopulse_session') || '';
  let cookieAuthed = false;
  let allMasterNodes = [];
  let cachedNodes = []; // IP-Care-enabled nodes only (proxy nodes + agent nodes with capabilities.ip_care)
  let unenrolledAgentNodes = []; // Existing agent nodes without capabilities.ip_care
  let typeFilter = ''; // '' | 'agent' | 'proxy'

  function isIPCareNode(n) {
    if (!n) return false;
    if (n.node_type === 'proxy') return true;
    return !!(n.capabilities && n.capabilities.ip_care);
  }
  let masterVersion = '';
  let regionCatalog = null;
  let regionById = {};
  let selectedAddType = 'agent';
  let editingNodeId = '';
  let editingNodeType = 'agent';
  let editingBaseProfiles = [];
  let reportNodeId = '';
  let reportProfId = '';
  let reportView = 'live';
  let autoRefreshOn = localStorage.getItem('geopulse_auto_refresh') !== '0';
  let autoRefreshTimer = null;
  let fastPollTimer = null;
  let prevActiveTaskSig = {}; // nodeId -> comma-joined active_tasks to detect completion transitions
  let opFocusMode = (window.__omnipulseFocusState && window.__omnipulseFocusState.mode) || 'multi';
  let opFocusNodeId = (window.__omnipulseFocusState && window.__omnipulseFocusState.nodeId) || '';

  window.addEventListener('omnipulse:focus-node', (e) => {
    const d = (e && e.detail) || {};
    const prevId = opFocusNodeId;
    opFocusMode = d.mode === 'single' && d.nodeId ? 'single' : 'multi';
    opFocusNodeId = opFocusMode === 'single' ? String(d.nodeId || '') : '';
    renderFleet(cachedNodes);
    const repModal = document.getElementById('modalReport');
    if (repModal && !repModal.classList.contains('hidden') && opFocusMode === 'single' && opFocusNodeId && opFocusNodeId !== prevId) {
      const targetNode = (cachedNodes || []).find(n => n.id === opFocusNodeId);
      const firstProf = targetNode && Array.isArray(targetNode.profiles) && targetNode.profiles[0] ? targetNode.profiles[0].id : '';
      if (targetNode && firstProf) {
        openNodeReport(targetNode.id, firstProf);
      }
    }
  });

  // ===== 主题切换 =====
  function applyTheme(theme) {
    const t = theme === 'light' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', t);
    localStorage.setItem('geopulse_theme', t);
    const btn = document.getElementById('btnToggleTheme');
    if (btn) btn.textContent = t === 'light' ? '🌙 切换到暗夜主题' : '☀️ 切换到亮色主题';
  }
  applyTheme(localStorage.getItem('geopulse_theme') || 'dark');

  // ===== 通用工具 =====
  function showToast(msg, kind = 'info', durationMs = 4500) {
    const box = document.getElementById('toastBox');
    if (!box) return;
    const el = document.createElement('div');
    el.className = `toast ${kind}`;
    el.textContent = msg;
    box.appendChild(el);
    setTimeout(() => el.remove(), durationMs);
  }

  function fmtTime(ts) {
    if (!ts) return '-';
    const d = new Date(ts);
    if (isNaN(d.getTime())) return String(ts);
    const pad = n => String(n).padStart(2, '0');
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  }

  function fmtClock(d) {
    const pad = n => String(n).padStart(2, '0');
    return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  }

  function escapeHtml(s) {
    return String(s || '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  }

  function showLogin(msg = '') {
    document.getElementById('loginErr').textContent = msg;
    loginOverlay.classList.remove('hidden');
  }
  function hideLogin() {
    loginOverlay.classList.add('hidden');
  }

  function syncRenewedSession(tok) {
    const clean = String(tok || '').trim();
    if (!clean) return;
    sessionToken = clean;
    try {
      localStorage.setItem('geopulse_session', clean);
      localStorage.setItem('omnipulse_token', clean);
    } catch {}
  }

  function syncRenewedTokenFromResponse(res) {
    if (!res || !res.headers) return;
    const renewed = (res.headers.get('X-OmniPulse-Session-Token') || '').trim();
    if (renewed) syncRenewedSession(renewed);
  }

  async function apiFetch(path, opts = {}) {
    const headers = Object.assign({}, opts.headers || {}, {
      'X-Requested-With': 'OmniPulse-UI'
    });
    if (sessionToken) headers['Authorization'] = 'Bearer ' + sessionToken;
    const res = await fetch(path, Object.assign({ credentials: 'same-origin' }, opts, { headers }));
    if (res.status === 401) {
      sessionToken = '';
      cookieAuthed = false;
      localStorage.removeItem('geopulse_session');
      if (autoRefreshTimer) { clearInterval(autoRefreshTimer); autoRefreshTimer = null; }
      if (window.parent && window.parent !== window) {
        try { window.parent.postMessage({ type: 'omnipulse-auth-expired' }, window.location.origin); } catch {}
      } else {
        showLogin('登录已失效，请重新输入账号密码');
      }
      throw new Error('401 Unauthorized');
    }
    syncRenewedTokenFromResponse(res);
    if (!res.ok) {
      const txt = await res.text().catch(() => '');
      let msg = txt.trim();
      try {
        const j = JSON.parse(msg);
        if (j && j.error) msg = j.error;
      } catch {}
      if (msg.startsWith('<')) msg = '后端暂未就绪或正在重连，请几秒后重试';
      throw new Error(`HTTP ${res.status} ${msg}`);
    }
    return res.json();
  }

  function statePill(st) {
    if (!st || st === '-') return '';
    if (st === 'HEALTHY') return '<span class="pill ok">HEALTHY</span>';
    if (st === 'MONITOR_ONLY') return '<span class="pill muted">仅监控</span>';
    if (st === 'CN_LOCKED') return '<span class="pill danger">送中 CN</span>';
    return `<span class="pill warn">${escapeHtml(st)}</span>`;
  }

  function statusPill(st, isProxy) {
    if (st === 'online') return '<span class="pill ok">在线</span>';
    if (st === 'unconfigured') return '<span class="pill muted">待配置</span>';
    if (st === 'pending') return isProxy ? '<span class="pill muted">检测中</span>' : '<span class="pill muted">未接入</span>';
    return isProxy ? '<span class="pill muted">连不上</span>' : '<span class="pill muted">已离线</span>';
  }

  // ===== 弹窗与全局下拉菜单控制（fixed 浮层定位 + 自动避边） =====
  function closeAllDropdowns() {
    document.querySelectorAll('.dropdown-menu').forEach(m => m.classList.add('hidden'));
  }

  function toggleFloatingMenu(btn, menu) {
    const willOpen = menu.classList.contains('hidden');
    closeAllDropdowns();
    if (!willOpen) return;
    menu.style.visibility = 'hidden';
    menu.classList.remove('hidden');
    const br = btn.getBoundingClientRect();
    const mr = menu.getBoundingClientRect();
    const vw = window.innerWidth;
    const vh = window.innerHeight;
    let left = br.right - mr.width;
    if (left < 8) left = 8;
    if (left + mr.width > vw - 8) left = Math.max(8, vw - mr.width - 8);
    let top = br.bottom + 6;
    if (top + mr.height > vh - 10 && br.top - mr.height - 6 > 8) {
      top = br.top - mr.height - 6;
    }
    menu.style.left = `${Math.round(left)}px`;
    menu.style.top = `${Math.round(top)}px`;
    menu.style.visibility = '';
  }

  window.addEventListener('scroll', closeAllDropdowns, true);
  window.addEventListener('resize', closeAllDropdowns);

  function openModal(id) {
    closeAllDropdowns();
    document.getElementById(id).classList.remove('hidden');
  }
  function closeModal(id) {
    document.getElementById(id).classList.add('hidden');
  }

  document.querySelectorAll('[data-close]').forEach(btn => {
    btn.addEventListener('click', () => closeModal(btn.dataset.close));
  });

  // 点击背景遮罩或按 ESC 关闭弹窗
  document.querySelectorAll('.modal:not(#loginOverlay)').forEach(m => {
    m.addEventListener('click', e => {
      if (e.target === m) m.classList.add('hidden');
    });
  });
  document.addEventListener('keydown', e => {
    if (e.key === 'Escape') {
      closeAllDropdowns();
      document.querySelectorAll('.modal:not(#loginOverlay):not(.hidden)').forEach(m => m.classList.add('hidden'));
    }
  });
  document.addEventListener('click', e => {
    if (!e.target.closest('.dropdown')) closeAllDropdowns();
  });

  // 顶栏「更多」菜单
  document.getElementById('btnTopMore').addEventListener('click', e => {
    e.stopPropagation();
    toggleFloatingMenu(e.currentTarget, document.getElementById('topMoreMenu'));
  });

  document.getElementById('btnToggleTheme').addEventListener('click', () => {
    const cur = document.documentElement.getAttribute('data-theme');
    applyTheme(cur === 'light' ? 'dark' : 'light');
    closeAllDropdowns();
  });

  // 自动刷新开关
  function syncAutoRefreshUI() {
    const btn = document.getElementById('btnAutoRefresh');
    if (btn) btn.classList.toggle('active', autoRefreshOn);
    if (autoRefreshTimer) {
      clearInterval(autoRefreshTimer);
      autoRefreshTimer = null;
    }
    if (autoRefreshOn) {
      autoRefreshTimer = setInterval(async () => {
        if (document.hidden || !(sessionToken || cookieAuthed) || !loginOverlay.classList.contains('hidden')) return;
        try {
          const authHeaders = { 'X-Requested-With': 'OmniPulse-UI' };
          if (sessionToken) authHeaders['Authorization'] = 'Bearer ' + sessionToken;
          const r = await fetch('/api/auth/status', { credentials: 'same-origin', headers: authHeaders });
          if (!r.ok) return; // Transient 502/503 during Master restart: never falsely log out parent shell
          syncRenewedTokenFromResponse(r);
          const st = await r.json().catch(() => null);
          if (!st || typeof st.authenticated !== 'boolean') return;
          if (st.authenticated) {
            if (st.token) syncRenewedSession(st.token);
          } else {
            sessionToken = ''; cookieAuthed = false;
            clearInterval(autoRefreshTimer); autoRefreshTimer = null;
            if (window.parent && window.parent !== window) {
              try { window.parent.postMessage({ type: 'omnipulse-auth-expired' }, window.location.origin); } catch {}
            } else { showLogin('登录已失效，请重新输入账号密码'); }
            return;
          }
        } catch { return; }
        refreshAll(true);
      }, 30000);
    }
  }
  document.getElementById('btnAutoRefresh').addEventListener('click', () => {
    autoRefreshOn = !autoRefreshOn;
    localStorage.setItem('geopulse_auto_refresh', autoRefreshOn ? '1' : '0');
    syncAutoRefreshUI();
    showToast(autoRefreshOn ? '已开启每 30 秒自动刷新' : '已暂停自动刷新', 'info', 2200);
  });

  // ===== 3 级区域选择器 =====
  function createRegionPicker(countryId, stateId, cityId, hintId) {
    const countrySel = document.getElementById(countryId);
    const stateSel = document.getElementById(stateId);
    const citySel = document.getElementById(cityId);
    const hintEl = document.getElementById(hintId);

    function findCountry(cc) {
      if (!regionCatalog) return null;
      for (const cont of (regionCatalog.continents || [])) {
        for (const co of (cont.countries || [])) {
          if (co.id === cc) return co;
        }
      }
      return null;
    }

    function updateHint() {
      const rid = getValue();
      if (!rid) {
        hintEl.textContent = '暂不指定区域，可稍后再选。';
        return;
      }
      const e = regionById[rid];
      hintEl.textContent = e ? `📍 ${e.label} (${e.lat}, ${e.lon} · ${e.timezone})` : '';
    }

    function onState(preferId = '') {
      const co = findCountry(countrySel.value);
      if (!co) return;
      const st = co.states.find(s => s.id === stateSel.value) || co.states[0];
      if (!st || !st.cities || !st.cities.length) {
        citySel.classList.add('hidden');
        return;
      }
      citySel.innerHTML = st.cities.map(c => `<option value="${escapeHtml(c.id)}">${escapeHtml(c.name)}</option>`).join('');
      if (preferId && st.cities.some(c => c.id === preferId)) citySel.value = preferId;
      citySel.classList.remove('hidden');
      updateHint();
    }

    function onCountry(preferId = '') {
      const cc = countrySel.value;
      if (!cc) {
        stateSel.classList.add('hidden');
        citySel.classList.add('hidden');
        stateSel.innerHTML = '';
        citySel.innerHTML = '';
        updateHint();
        return;
      }
      const co = findCountry(cc);
      if (!co || !co.states || !co.states.length) {
        stateSel.classList.add('hidden');
        citySel.classList.add('hidden');
        return;
      }
      const hasRealStates = co.states.length > 1 || (co.states[0].id !== 'Default');
      if (hasRealStates) {
        stateSel.innerHTML = co.states.map(s => `<option value="${escapeHtml(s.id)}">${escapeHtml(s.name)}</option>`).join('');
        stateSel.classList.remove('hidden');
        if (preferId) {
          const ms = co.states.find(s => s.cities.some(c => c.id === preferId));
          if (ms) stateSel.value = ms.id;
        } else if (cc === 'US' && co.states.some(s => s.id === 'CA')) {
          stateSel.value = 'CA';
        }
      } else {
        stateSel.innerHTML = `<option value="${escapeHtml(co.states[0].id)}">${escapeHtml(co.states[0].name)}</option>`;
        stateSel.value = co.states[0].id;
        stateSel.classList.add('hidden');
      }
      onState(preferId);
    }

    function populate() {
      if (!regionCatalog) return;
      const html = ['<option value="">暂不选择（稍后再填）</option>'];
      for (const cont of (regionCatalog.continents || [])) {
        html.push(`<optgroup label="${escapeHtml(cont.name)}">`);
        for (const co of (cont.countries || [])) {
          html.push(`<option value="${escapeHtml(co.id)}">${escapeHtml(co.name)}</option>`);
        }
        html.push('</optgroup>');
      }
      countrySel.innerHTML = html.join('');
    }

    function setValue(regionIdOrCode) {
      if (!regionCatalog) return;
      if (!regionIdOrCode) {
        countrySel.value = '';
        onCountry('');
        return;
      }
      const entry = regionById[regionIdOrCode];
      if (entry) {
        countrySel.value = entry.country_code;
        onCountry(entry.id);
        return;
      }
      countrySel.value = String(regionIdOrCode).toUpperCase().split('-')[0];
      onCountry('');
    }

    function getValue() {
      if (!countrySel.value) return '';
      return citySel.value || countrySel.value;
    }

    countrySel.addEventListener('change', () => onCountry());
    stateSel.addEventListener('change', () => onState());
    citySel.addEventListener('change', updateHint);
    return { populate, setValue, getValue };
  }

  const addRegionPicker = createRegionPicker('regCountry', 'regState', 'regCity', 'regGeoHint');
  const cfgRegionPicker = createRegionPicker('cfgRegCountry', 'cfgRegState', 'cfgRegCity', 'cfgRegGeoHint');
  const enrollRegionPicker = createRegionPicker('enrollRegCountry', 'enrollRegState', 'enrollRegCity', 'enrollRegGeoHint');

  async function ensureRegions() {
    if (regionCatalog) return regionCatalog;
    regionCatalog = await apiFetch('/api/regions');
    regionById = {};
    for (const e of (regionCatalog.entries || [])) regionById[e.id] = e;
    addRegionPicker.populate();
    addRegionPicker.setValue('US-CA-Los_Angeles');
    cfgRegionPicker.populate();
    enrollRegionPicker.populate();
    enrollRegionPicker.setValue('US-CA-Los_Angeles');
    return regionCatalog;
  }

  // ===== 代理连通检测 =====
  async function runProxyTest(inputEl, btnEl, outEl) {
    const url = inputEl.value.trim();
    if (!url) {
      outEl.className = 'test-result err';
      outEl.textContent = '请先输入代理地址（如 socks5h://user:pass@ip:port）';
      return;
    }
    btnEl.disabled = true;
    outEl.className = 'test-result muted';
    outEl.textContent = '⏳ 正在检测代理连通性与出口 IP...';
    try {
      const res = await apiFetch('/api/proxy/test', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ proxy_url: url })
      });
      if (res.ok) {
        outEl.className = 'test-result ok';
        const loc = [res.country, res.city].filter(Boolean).join(' · ');
        outEl.textContent = `✅ 连通 ${res.latency_ms}ms · IP: ${res.ip} (${loc || 'Unknown'}) ${res.org ? '· ' + res.org : ''}`;
      } else {
        outEl.className = 'test-result err';
        outEl.textContent = '❌ 连接失败: ' + (res.error || '无法连通');
      }
    } catch (e) {
      outEl.className = 'test-result err';
      outEl.textContent = '❌ 检测异常: ' + e.message;
    } finally {
      btnEl.disabled = false;
    }
  }

  // ===== 登录与退出 =====
  async function doLogin() {
    const username = document.getElementById('loginUser').value.trim();
    const password = document.getElementById('loginPass').value;
    const btn = document.getElementById('btnLogin');
    btn.disabled = true;
    try {
      const res = await fetch('/api/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username, password })
      });
      if (!res.ok) {
        document.getElementById('loginErr').textContent = '账号或密码错误，请重试';
        return;
      }
      const data = await res.json();
      sessionToken = data.token;
      localStorage.setItem('geopulse_session', sessionToken);
      document.getElementById('loginPass').value = '';
      hideLogin();
      await ensureRegions();
      await refreshAll();
    } catch (e) {
      document.getElementById('loginErr').textContent = '连接失败: ' + e.message;
    } finally {
      btn.disabled = false;
    }
  }

  document.getElementById('btnLogin').addEventListener('click', doLogin);
  document.getElementById('loginPass').addEventListener('keydown', e => { if (e.key === 'Enter') doLogin(); });
  document.getElementById('btnLogout').addEventListener('click', () => {
    closeAllDropdowns();
    sessionToken = '';
    localStorage.removeItem('geopulse_session');
    showLogin('已安全退出');
  });

  function syncFastPolling(nodes) {
    const anyBusy = (nodes || []).some(n => Array.isArray(n.active_tasks) && n.active_tasks.length > 0);
    if (anyBusy && !fastPollTimer) {
      fastPollTimer = setInterval(() => {
        if (!document.hidden && (sessionToken || cookieAuthed) && loginOverlay.classList.contains('hidden')) {
          refreshAll(true);
        }
      }, 2500);
    } else if (!anyBusy && fastPollTimer) {
      clearInterval(fastPollTimer);
      fastPollTimer = null;
    }
  }

  function syncReportModalButtons() {
    if (!reportNodeId || document.getElementById('modalReport').classList.contains('hidden')) return;
    const node = cachedNodes.find(n => n.id === reportNodeId);
    const prof = node && (node.profiles || []).find(p => p.id === reportProfId);
    const tasks = new Set([...((node && node.active_tasks) || []), ...((prof && prof.active_tasks) || [])]);

    const applyBtn = (id, busy, idleLabel, busyLabel) => {
      const el = document.getElementById(id);
      if (!el) return;
      el.disabled = busy;
      el.classList.toggle('btn-busy', busy);
      el.innerHTML = busy ? `<span class="spin-dot"></span>${busyLabel}` : idleLabel;
    };
    applyBtn('btnRepTriggerProbe', tasks.has('probe'), '体检', '体检中');
    applyBtn('btnRepTriggerMaint', tasks.has('google_remediate'), '纠偏', '纠偏中');
    applyBtn('btnRepTriggerIPMaint', tasks.has('ip_maintenance'), '养护', '养护中');
  }

  // ===== 主刷新逻辑 =====
  async function refreshAll(silent = false) {
    if (!sessionToken && !cookieAuthed) {
      showLogin();
      return;
    }
    try {
      await ensureRegions();
      const [ov, nodes, alerts] = await Promise.all([
        apiFetch('/api/overview?scope=ipcare'),
        apiFetch('/api/nodes'),
        apiFetch('/api/alerts?scope=ipcare')
      ]);
      hideLogin();
      masterVersion = ov.master_version || '';
      allMasterNodes = nodes || [];
      cachedNodes = allMasterNodes.filter(isIPCareNode);
      unenrolledAgentNodes = allMasterNodes.filter(n => n.node_type !== 'proxy' && !isIPCareNode(n));
      syncEnrollButtonUI();

      // Detect any node whose active task just finished (including OTA or manual/auto probe/maint)
      let completedOpenReport = false;
      const nextSig = {};
      for (const n of cachedNodes) {
        const curTasks = Array.isArray(n.active_tasks) ? n.active_tasks : [];
        const sig = curTasks.join(',');
        nextSig[n.id] = sig;
        const prev = prevActiveTaskSig[n.id] || '';
        if (prev && prev !== sig) {
          const prevSet = new Set(prev.split(',').filter(Boolean));
          const curSet = new Set(curTasks);
          if (prevSet.has('updating') && !curSet.has('updating')) {
            showToast(`✅ 子机 ${n.alias} 已完成热更新（v${n.agent_version || masterVersion}）`, 'ok', 4500);
          }
          if (reportNodeId === n.id && !document.getElementById('modalReport').classList.contains('hidden')) {
            if ((prevSet.has('probe') && !curSet.has('probe')) ||
                (prevSet.has('google_remediate') && !curSet.has('google_remediate')) ||
                (prevSet.has('ip_maintenance') && !curSet.has('ip_maintenance'))) {
              completedOpenReport = true;
            }
          }
        }
      }
      prevActiveTaskSig = nextSig;

      const verEl = document.getElementById('masterVerBadge');
      if (verEl && masterVersion) verEl.textContent = 'v' + masterVersion;
      const syncEl = document.getElementById('lastSyncText');
      if (syncEl) syncEl.textContent = '已同步 ' + fmtClock(new Date());

      document.getElementById('kpiOnline').textContent = `${ov.nodes_online} / ${ov.nodes_total}`;
      document.getElementById('kpiProfiles').textContent = ov.profiles_total;

      const cnEl = document.getElementById('kpiCN');
      cnEl.textContent = ov.cn_locked_profiles;
      cnEl.className = 'kpi-val' + (ov.cn_locked_profiles > 0 ? ' danger' : '');
      document.getElementById('kpiCNCard').classList.toggle('alert-hot', ov.cn_locked_profiles > 0);

      const riskEl = document.getElementById('kpiHighRisk');
      riskEl.textContent = ov.high_risk_profiles;
      riskEl.className = 'kpi-val' + (ov.high_risk_profiles > 0 ? ' warn' : '');
      document.getElementById('kpiRiskCard').classList.toggle('warn-hot', ov.high_risk_profiles > 0);

      document.getElementById('kpiAlerts').textContent = ov.alerts_total;

      renderFleet(cachedNodes);
      renderAlerts(alerts || []);
      syncReportModalButtons();
      syncFastPolling(cachedNodes);

      if (completedOpenReport) {
        if (reportView === 'daily') await loadNodeDailyArchive(reportNodeId, reportProfId);
        else await loadReportProfile(reportNodeId, reportProfId);
      }
    } catch (e) {
      if (!silent && !String(e.message).includes('401')) {
        document.getElementById('fleetBody').innerHTML =
          `<tr><td colspan="4" class="empty-cell">加载失败：${escapeHtml(e.message)}</td></tr>`;
      }
    }
  }

  // ===== 类型筛选 Tab 与搜索 =====
  document.querySelectorAll('#typeTabs .seg-tab').forEach(btn => {
    btn.addEventListener('click', () => {
      typeFilter = btn.dataset.type || '';
      document.querySelectorAll('#typeTabs .seg-tab').forEach(b => b.classList.toggle('active', (b.dataset.type || '') === typeFilter));
      renderFleet(cachedNodes);
    });
  });

  tagFilter.addEventListener('input', () => renderFleet(cachedNodes));

  document.getElementById('kpiAlertsCard').addEventListener('click', () => {
    const sec = document.getElementById('alertsSection');
    document.getElementById('alertList').classList.remove('hidden');
    document.getElementById('btnToggleAlerts').textContent = '收起';
    sec.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  });

  document.getElementById('btnToggleAlerts').addEventListener('click', e => {
    const ul = document.getElementById('alertList');
    const hidden = ul.classList.toggle('hidden');
    e.currentTarget.textContent = hidden ? '展开' : '收起';
  });

  function readProfileFeatures(dp) {
    if (!dp) return { google_remediation: false, ip_maintenance: false, scheduled_probe: false, dns_check: false, watch_ip_change: false };
    const m = dp.maintenance || {};
    const pr = dp.probe || {};
    const baseMaint = !!m.enabled && m.mode !== 'monitor_only';
    return {
      google_remediation: m.google_remediation !== undefined && m.google_remediation !== null ? !!m.google_remediation : baseMaint,
      ip_maintenance: m.ip_maintenance !== undefined && m.ip_maintenance !== null ? !!m.ip_maintenance : baseMaint,
      scheduled_probe: !!pr.enabled,
      dns_check: !!pr.enable_dns_check,
      watch_ip_change: !!pr.watch_ip_change
    };
  }

  function renderFeatureChipsHTML(nodeId, dp) {
    const f = readProfileFeatures(dp);
    return `<div class="feat-row-nowrap">${FEATURES.map(ft => {
      const on = !!f[ft.key];
      return `<button type="button" class="feat-chip xs ${on ? 'active' : ''}" data-toggle-feat="${ft.key}" data-node="${escapeHtml(nodeId)}" data-prof="" data-next="${!on}" title="${ft.title}（点击切换）"><span class="feat-ic">${ft.icon}</span>${ft.label}</button>`;
    }).join('')}</div>`;
  }

  function matchesSearch(n, q) {
    if (!q) return true;
    const low = q.toLowerCase();
    if ((n.alias || '').toLowerCase().includes(low)) return true;
    if ((n.id || '').toLowerCase().includes(low)) return true;
    if ((n.tags || []).some(t => t.toLowerCase().includes(low))) return true;
    if ((n.profiles || []).some(p => (p.current_ip || '').toLowerCase().includes(low) || (p.region_code || '').toLowerCase().includes(low))) return true;
    if ((n.desired_profiles || []).some(p => ((p.egress && p.egress.bind_ip) || '').toLowerCase().includes(low))) return true;
    return false;
  }

  function syncEnrollButtonUI() {
    const btn = document.getElementById('btnEnrollMachine');
    const cnt = document.getElementById('enrollAvailCount');
    if (!btn) return;
    const n = unenrolledAgentNodes.length;
    btn.classList.toggle('hidden', n === 0);
    if (cnt) cnt.textContent = String(n);
  }

  function renderFocusUnenrolledBanner() {
    const el = document.getElementById('ipcareFocusBanner');
    if (!el) return;
    if (opFocusMode === 'single' && opFocusNodeId) {
      const target = unenrolledAgentNodes.find(n => n.id === opFocusNodeId);
      if (target) {
        el.innerHTML = `
          <span>ℹ️ 当前聚焦机器 <strong>${escapeHtml(target.alias || target.id)}</strong> (<code>${escapeHtml(target.id)}</code>) 尚未开启 IP 养护，因此未列在下方列表。</span>
          <button type="button" class="btn sm btn-agent" id="btnEnrollFocusedNode">+ 立即纳入 IP 养护</button>
        `;
        el.classList.remove('hidden');
        const btn = document.getElementById('btnEnrollFocusedNode');
        if (btn) btn.addEventListener('click', () => openEnrollModal([target.id]));
        return;
      }
    }
    el.classList.add('hidden');
    el.innerHTML = '';
  }

  // ===== 节点列表渲染（桌面表格 + 手机卡片自适应） =====
  function renderFleet(nodes) {
    renderFocusUnenrolledBanner();
    const tbody = document.getElementById('fleetBody');
    const allList = (nodes || []).filter(isIPCareNode);
    const agentCnt = allList.filter(n => n.node_type !== 'proxy').length;
    const proxyCnt = allList.filter(n => n.node_type === 'proxy').length;
    document.getElementById('cntAll').textContent = allList.length;
    document.getElementById('cntAgent').textContent = agentCnt;
    document.getElementById('cntProxy').textContent = proxyCnt;

    const q = tagFilter.value.trim();
    const list = allList.filter(n => {
      const nt = n.node_type === 'proxy' ? 'proxy' : 'agent';
      if (typeFilter && nt !== typeFilter) return false;
      return matchesSearch(n, q);
    });

    if (opFocusMode === 'single' && opFocusNodeId) {
      const idx = list.findIndex(n => n.id === opFocusNodeId);
      if (idx > 0) {
        const [focused] = list.splice(idx, 1);
        list.unshift(focused);
      }
    }

    if (!list.length) {
      const tip = allList.length
        ? '当前筛选条件下没有匹配节点，试试清空搜索词或切换分类。'
        : (unenrolledAgentNodes.length > 0
          ? `当前暂无开启 IP 养护的节点（已有 ${unenrolledAgentNodes.length} 台机器未纳入），点击右上角「纳入机器」可一键启用，或点「+ 添加节点」新建。`
          : '还没有开启 IP 养护的节点，点击右上角「+ 添加节点」即可接入机器节点或代理节点。');
      tbody.innerHTML = `<tr><td colspan="4" class="empty-cell">${tip}</td></tr>`;
      return;
    }

    const rows = list.map(n => {
      const isProxy = n.node_type === 'proxy';
      const isOnline = n.status === 'online';
      const isFocused = opFocusMode === 'single' && !!opFocusNodeId && n.id === opFocusNodeId;
      const dotCls = !isOnline ? 'inactive' : (isProxy ? 'proxy' : 'agent');
      const cellCls = !isOnline ? 'node-cell-inactive' : (isProxy ? 'node-cell-proxy' : 'node-cell-agent');
      const rowCls = [isOnline ? '' : 'row-inactive', isFocused ? 'row-op-focused' : ''].filter(Boolean).join(' ');
      const focusBadge = isFocused ? '<span class="pill op-focus-pill">当前选中</span>' : '';
      const tags = (n.tags || []).map(t => `<span class="pill muted">${escapeHtml(t)}</span>`).join('');

      const activeTasks = new Set(Array.isArray(n.active_tasks) ? n.active_tasks : []);
      const isUpdating = activeTasks.has('updating');
      const isProbing = activeTasks.has('probe');
      const isRemediating = activeTasks.has('google_remediate');
      const isIPMaint = activeTasks.has('ip_maintenance');

      let verBadge = '';
      if (!isProxy && (n.agent_version || isUpdating)) {
        const shortVer = (n.agent_version || '').includes('-') ? n.agent_version.split('-').pop() : (n.agent_version || '');
        const outdated = masterVersion && n.agent_version !== masterVersion;
        if (isUpdating) {
          verBadge = `<button type="button" class="ver-update-btn btn-busy" disabled title="正在拉取并校验新版本，完成后自动刷新"><span class="spin-dot"></span>更新中</button>`;
        } else if (outdated && isOnline) {
          verBadge = `<button type="button" class="ver-update-btn" data-act="self_update" data-node="${escapeHtml(n.id)}" data-prof="" title="当前 v${escapeHtml(n.agent_version)} → 点击热更新到 v${escapeHtml(masterVersion)}">↑ 更新</button>`;
        } else if (outdated) {
          verBadge = `<span class="pill warn" title="当前 v${escapeHtml(n.agent_version)}，上线后可更新">${escapeHtml(shortVer)} ↑</span>`;
        } else {
          verBadge = `<span class="pill muted" title="v${escapeHtml(n.agent_version)}">${escapeHtml(shortVer)}</span>`;
        }
      }

      const desiredList = n.desired_profiles || [];
      const runtimeList = n.profiles || [];
      const runtimeMap = {};
      for (const rp of runtimeList) runtimeMap[rp.id] = rp;

      const ipItems = [];
      if (desiredList.length > 0) {
        for (const dp of desiredList) ipItems.push({ dp, rp: runtimeMap[dp.id] || null });
      } else {
        for (const rp of runtimeList) ipItems.push({ dp: null, rp });
      }

      const nodeCell = `<td class="${cellCls}">
        <div class="node-head-row">
          <div class="node-title-line">
            <span class="dot-sm ${dotCls}"></span>
            <span class="node-name">${escapeHtml(n.alias)}</span>
            ${focusBadge}
            ${statusPill(n.status, isProxy)}
            <span class="pill ${isProxy ? 'type-proxy' : 'type-agent'}">${isProxy ? '代理' : '机器'}</span>
          </div>
          <div class="node-head-right">${verBadge}</div>
        </div>
        <div class="sub-meta"><code>${escapeHtml(n.id)}</code>${tags}</div>
      </td>`;

      let ipCellHTML = '<span class="muted">等待检测</span>';
      if (!isOnline) {
        const msg = n.status === 'unconfigured'
          ? '尚未填写代理地址，请点右侧「配置」'
          : (n.status === 'offline' ? (isProxy ? '代理连接失败，请检查地址' : '机器已离线') : '等待运行安装命令上线');
        ipCellHTML = `<span class="muted">${msg}</span>`;
      } else if (ipItems.length > 0) {
        ipCellHTML = `<div class="ip-lines">${ipItems.map(({ dp, rp }) => {
          const ip = (rp && rp.current_ip) || (dp && dp.egress && dp.egress.bind_ip) || '检测中...';
          const verTag = ip.includes(':') ? 'v6' : (ip.includes('.') ? 'v4' : 'IP');
          if (!rp) {
            return `<div class="ip-line"><span class="ip-tag">${verTag}</span><span class="ip-addr">${escapeHtml(ip)}</span><span class="muted">同步中</span></div>`;
          }
          const gReg = rp.latest_google_region || '';
          const gPill = (gReg && gReg !== 'UNKNOWN')
            ? `<span class="pill ${gReg === 'CN' ? 'danger' : 'ok'}">G:${escapeHtml(gReg)}</span>`
            : '';
          const dnsPill = rp.latest_dns_aligned ? '<span class="pill ok">DNS✓</span>' : '<span class="pill danger">DNS✗</span>';
          const risk = rp.latest_risk_score || 0;
          const riskCls = risk >= 60 ? 'danger' : (risk >= 30 ? 'warn' : 'ok');
          return `<div class="ip-line clickable" data-open-report="${escapeHtml(n.id)}" data-prof="${escapeHtml(rp.id)}" title="点击查看体检报告与每日战绩">
            <span class="ip-tag">${verTag}</span>
            <span class="ip-addr">${escapeHtml(ip)}</span>
            ${gPill}
            ${dnsPill}
            <span class="pill ${riskCls}">风险 ${risk}</span>
            ${statePill(rp.state)}
            <span class="ip-arrow">→</span>
          </div>`;
        }).join('')}</div>`;
      }

      const firstDP = desiredList[0] || null;
      const featCell = `<td>${renderFeatureChipsHTML(n.id, firstDP)}</td>`;

      const firstRPId = (runtimeList[0] && runtimeList[0].id) || (desiredList[0] && desiredList[0].id) || '';
      const primaryOps = [];
      const moreItems = [];

      if (isOnline && firstRPId) {
        primaryOps.push(isProbing
          ? `<button class="btn sm btn-busy" disabled><span class="spin-dot"></span>体检中</button>`
          : `<button class="btn sm" data-act="probe" data-node="${escapeHtml(n.id)}" data-prof="">体检</button>`);
        primaryOps.push(isRemediating
          ? `<button class="btn sm btn-busy" disabled><span class="spin-dot"></span>纠偏中</button>`
          : `<button class="btn sm" data-act="maint" data-node="${escapeHtml(n.id)}" data-prof="">纠偏</button>`);
        primaryOps.push(isIPMaint
          ? `<button class="btn sm btn-busy" disabled><span class="spin-dot"></span>养护中</button>`
          : `<button class="btn sm" data-act="ip_maint" data-node="${escapeHtml(n.id)}" data-prof="">养护</button>`);
        moreItems.push(`<button type="button" class="dd-item" data-act="timeline" data-node="${escapeHtml(n.id)}" data-prof="${escapeHtml(firstRPId)}">📊 体检报告与每日战绩</button>`);
        if (!isProxy && !isUpdating) {
          moreItems.push(`<button type="button" class="dd-item" data-act="self_update" data-node="${escapeHtml(n.id)}" data-prof="">⬆️ 热更新此子机</button>`);
        }
      } else {
        if (!isProxy) {
          primaryOps.push(`<button class="btn sm btn-agent" data-node-act="install" data-node="${escapeHtml(n.id)}">安装命令</button>`);
        }
        primaryOps.push(`<button class="btn sm primary" data-node-act="config" data-node="${escapeHtml(n.id)}">配置</button>`);
      }

      if (isOnline) {
        moreItems.push(`<button type="button" class="dd-item" data-node-act="config" data-node="${escapeHtml(n.id)}">⚙️ 节点配置</button>`);
        if (!isProxy) {
          moreItems.push(`<button type="button" class="dd-item" data-node-act="install" data-node="${escapeHtml(n.id)}">📋 查看安装命令</button>`);
        }
      }
      if (moreItems.length > 0) moreItems.push('<div class="dd-sep"></div>');
      if (isProxy) {
        moreItems.push(`<button type="button" class="dd-item danger" data-node-act="delete" data-node="${escapeHtml(n.id)}">🗑️ 删除代理节点</button>`);
      } else {
        moreItems.push(`<button type="button" class="dd-item warn" data-node-act="remove_ipcare" data-node="${escapeHtml(n.id)}" title="仅关闭该机的 IP 养护能力，不卸载 Agent，也不影响其它模块">🚫 移出 IP 养护</button>`);
      }

      const moreDropdown = `<div class="dropdown">
        <button type="button" class="btn sm icon-btn ghost" data-row-menu-btn title="更多操作">⋯</button>
        <div class="dropdown-menu right hidden">${moreItems.join('')}</div>
      </div>`;

      const opCell = `<td class="op-cell"><div class="op-group">${primaryOps.join('')}${moreDropdown}</div></td>`;

      return `<tr class="${rowCls}">${nodeCell}<td>${ipCellHTML}</td>${featCell}${opCell}</tr>`;
    });

    tbody.innerHTML = rows.join('');

    tbody.querySelectorAll('[data-row-menu-btn]').forEach(btn => {
      btn.addEventListener('click', e => {
        e.stopPropagation();
        toggleFloatingMenu(btn, btn.nextElementSibling);
      });
    });

    tbody.querySelectorAll('[data-act]').forEach(btn => {
      btn.addEventListener('click', () => {
        closeAllDropdowns();
        onProfileAction(btn.dataset.act, btn.dataset.node, btn.dataset.prof, btn.classList.contains('dd-item') ? null : btn);
      });
    });

    tbody.querySelectorAll('[data-open-report]').forEach(el => {
      el.addEventListener('click', () => openNodeReport(el.dataset.openReport, el.dataset.prof));
    });

    tbody.querySelectorAll('[data-node-act]').forEach(btn => {
      btn.addEventListener('click', () => {
        closeAllDropdowns();
        onNodeAction(btn.dataset.nodeAct, btn.dataset.node);
      });
    });

    tbody.querySelectorAll('button[data-toggle-feat]').forEach(btn => {
      btn.addEventListener('click', async () => {
        const nextVal = btn.dataset.next === 'true';
        btn.disabled = true;
        try {
          await apiFetch('/api/nodes/features', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              node_id: btn.dataset.node,
              profile_id: btn.dataset.prof,
              feature: btn.dataset.toggleFeat,
              enabled: nextVal
            })
          });
          await refreshAll(true);
        } catch (e) {
          showToast('❌ 切换失败: ' + e.message, 'err');
          btn.disabled = false;
        }
      });
    });
  }

  // ===== 节点管理操作 =====
  async function onNodeAction(act, nodeId) {
    try {
      if (act === 'install') {
        const res = await apiFetch('/api/nodes/reissue-install', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ node_id: nodeId })
        });
        showInstallCommand(nodeId, res.install_command);
      } else if (act === 'config') {
        await openConfigEditor(nodeId);
      } else if (act === 'remove_ipcare') {
        const nodeObj = cachedNodes.find(n => n.id === nodeId);
        const label = nodeObj ? `${nodeObj.alias} (${nodeId})` : nodeId;
        const tip = `确定将机器 ${label} 移出 IP 养护吗？\n仅关闭该机的 IP 养护能力并停止后台体检/纠偏/养护任务，绝不卸载子机 Agent，也不会影响代理、防火墙、组网、网盘与 SSH（历史每日战报仍永久保留）。`;
        if (!confirm(tip)) return;
        await apiFetch('/api/nodes/' + encodeURIComponent(nodeId) + '/ipcare', {
          method: 'PUT',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ enabled: false })
        });
        showToast(`✅ 已将 ${label} 移出 IP 养护（机器与其它服务保持运行）`, 'ok', 4200);
        await refreshAll();
      } else if (act === 'delete') {
        const nodeObj = cachedNodes.find(n => n.id === nodeId);
        const label = nodeObj ? `${nodeObj.alias} (${nodeId})` : nodeId;
        const isProxy = !!nodeObj && nodeObj.node_type === 'proxy';
        if (!isProxy) {
          showToast('⚠️ 机器节点请在「机器列表」执行整机删除；IP 养护页仅支持「移出 IP 养护」', 'err', 4500);
          return;
        }
        const tip = `确定删除纯代理节点 ${label} 吗？（仅删除该代理监测配置，历史每日战报仍永久保留）`;
        if (!confirm(tip)) return;
        await apiFetch('/api/nodes?node_id=' + encodeURIComponent(nodeId) + '&uninstall=0', { method: 'DELETE' });
        showToast(`🗑️ 已删除代理节点 ${label}`, 'ok', 3000);
        await refreshAll();
      }
    } catch (e) {
      showToast('❌ 操作失败: ' + e.message, 'err');
    }
  }

  function showInstallCommand(nodeId, cmd) {
    document.getElementById('installCmdTitle').textContent = `机器节点 [${nodeId}] 一键安装命令`;
    document.getElementById('installCmdBox').textContent = cmd;
    document.getElementById('installCopyTip').textContent = '24 小时有效，未上线前支持断网重跑，子机成功上线后自动销毁。';
    openModal('modalInstallCmd');
  }

  document.getElementById('btnCopyInstall').addEventListener('click', async () => {
    const cmd = document.getElementById('installCmdBox').textContent;
    try {
      await navigator.clipboard.writeText(cmd);
      document.getElementById('installCopyTip').textContent = '✅ 已复制到剪贴板，去目标机器粘贴回车即可。';
      showToast('✅ 安装命令已复制', 'ok', 2500);
    } catch {
      document.getElementById('installCopyTip').textContent = '请手动选中上方命令复制。';
    }
  });

  // ===== 添加节点弹窗 =====
  function setAddNodeType(t) {
    selectedAddType = t;
    document.querySelectorAll('#nodeTypePicker .seg-btn').forEach(btn => {
      btn.classList.toggle('active', btn.dataset.type === t);
    });
    const proxyWrap = document.getElementById('addProxyWrap');
    const submitBtn = document.getElementById('btnSubmitAddNode');
    if (t === 'proxy') {
      proxyWrap.classList.remove('hidden');
      submitBtn.className = 'btn btn-proxy';
      submitBtn.textContent = '创建代理节点';
      document.getElementById('addNodeTip').textContent = '代理可先留空，稍后随时点「配置」填写。';
    } else {
      proxyWrap.classList.add('hidden');
      submitBtn.className = 'btn btn-agent';
      submitBtn.textContent = '创建机器节点';
      document.getElementById('addNodeTip').textContent = '创建后立即生成一次性免 root 安装命令。';
    }
  }

  document.querySelectorAll('#nodeTypePicker .seg-btn').forEach(btn => {
    btn.addEventListener('click', () => setAddNodeType(btn.dataset.type));
  });
  document.querySelectorAll('#addFeatureChips .feat-chip, #cfgFeatureChips .feat-chip, #enrollFeatureChips .feat-chip').forEach(btn => {
    btn.addEventListener('click', () => btn.classList.toggle('active'));
  });

  // ===== 纳入已有机器到 IP 养护弹窗 =====
  async function openEnrollModal(preselectIds = []) {
    await ensureRegions();
    const listEl = document.getElementById('enrollMachineList');
    const tipEl = document.getElementById('enrollTip');
    const submitBtn = document.getElementById('btnSubmitEnroll');
    if (tipEl) tipEl.textContent = '';
    if (!unenrolledAgentNodes.length) {
      if (listEl) listEl.innerHTML = '<div class="muted" style="padding:12px;text-align:center;">所有已接入的机器均已开启 IP 养护。</div>';
      if (submitBtn) submitBtn.disabled = true;
      openModal('modalEnrollMachine');
      return;
    }
    const preSet = new Set(preselectIds || []);
    if (preSet.size === 0 && unenrolledAgentNodes.length === 1) {
      preSet.add(unenrolledAgentNodes[0].id);
    }
    listEl.innerHTML = unenrolledAgentNodes.map(n => {
      const ipText = n.public_ipv4 || n.public_ipv6 || '-';
      const onlineCls = n.status === 'online' ? 'agent' : 'inactive';
      const checked = preSet.has(n.id) ? 'checked' : '';
      return `<label class="enroll-item">
        <span class="enroll-item-left">
          <input type="checkbox" class="enroll-node-cb" value="${escapeHtml(n.id)}" ${checked} />
          <span class="dot-sm ${onlineCls}"></span>
          <strong>${escapeHtml(n.alias || n.id)}</strong>
        </span>
        <span class="enroll-item-meta">${escapeHtml(ipText)} · ${escapeHtml(n.id)}</span>
      </label>`;
    }).join('');
    document.querySelectorAll('#enrollFeatureChips .feat-chip').forEach(b => b.classList.add('active'));
    if (submitBtn) submitBtn.disabled = false;
    openModal('modalEnrollMachine');
  }

  const btnEnrollMachineEl = document.getElementById('btnEnrollMachine');
  if (btnEnrollMachineEl) {
    btnEnrollMachineEl.addEventListener('click', () => openEnrollModal([]));
  }

  const btnSubmitEnrollEl = document.getElementById('btnSubmitEnroll');
  if (btnSubmitEnrollEl) {
    btnSubmitEnrollEl.addEventListener('click', async () => {
      const selected = Array.from(document.querySelectorAll('#enrollMachineList .enroll-node-cb:checked')).map(el => el.value);
      const tipEl = document.getElementById('enrollTip');
      if (!selected.length) {
        if (tipEl) tipEl.textContent = '请至少选择 1 台机器';
        return;
      }
      const region_id = enrollRegionPicker.getValue();
      const features = collectFeatureChips('enrollFeatureChips');
      btnSubmitEnrollEl.disabled = true;
      if (tipEl) tipEl.textContent = `正在纳入 ${selected.length} 台机器...`;
      let okCnt = 0;
      let lastErr = '';
      for (const nid of selected) {
        try {
          await apiFetch('/api/nodes/' + encodeURIComponent(nid) + '/ipcare', {
            method: 'PUT',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ enabled: true, region_id, features })
          });
          okCnt++;
        } catch (e) {
          lastErr = e.message || String(e);
        }
      }
      btnSubmitEnrollEl.disabled = false;
      if (okCnt > 0) {
        closeModal('modalEnrollMachine');
        showToast(lastErr ? `✅ 已纳入 ${okCnt} 台（部分失败: ${lastErr}）` : `✅ 已将 ${okCnt} 台机器纳入 IP 养护`, 'ok', 4000);
        await refreshAll();
      } else if (tipEl) {
        tipEl.textContent = '❌ 纳入失败: ' + (lastErr || '未知错误');
      }
    });
  }

  document.getElementById('btnTestProxy').addEventListener('click', () => {
    runProxyTest(document.getElementById('newProxyUrl'), document.getElementById('btnTestProxy'), document.getElementById('proxyTestResult'));
  });
  document.getElementById('btnCfgTestProxy').addEventListener('click', () => {
    runProxyTest(document.getElementById('cfgProxyUrl'), document.getElementById('btnCfgTestProxy'), document.getElementById('cfgProxyTestResult'));
  });

  document.getElementById('btnAddNode').addEventListener('click', async () => {
    await ensureRegions();
    document.getElementById('newAlias').value = '';
    document.getElementById('newTags').value = '';
    document.getElementById('newProxyUrl').value = '';
    document.getElementById('proxyTestResult').textContent = '';
    document.getElementById('proxyTestResult').className = 'test-result muted';
    document.querySelectorAll('#addFeatureChips .feat-chip').forEach(b => b.classList.add('active'));
    setAddNodeType('agent');
    openModal('modalAddNode');
    document.getElementById('newAlias').focus();
  });

  function collectFeatureChips(containerId) {
    const res = {};
    document.querySelectorAll(`#${containerId} .feat-chip`).forEach(btn => {
      res[btn.dataset.feat] = btn.classList.contains('active');
    });
    return res;
  }

  document.getElementById('btnSubmitAddNode').addEventListener('click', async () => {
    const alias = document.getElementById('newAlias').value.trim();
    const tags = document.getElementById('newTags').value.split(',').map(s => s.trim()).filter(Boolean);
    const region_id = addRegionPicker.getValue();
    const proxy_url = selectedAddType === 'proxy' ? document.getElementById('newProxyUrl').value.trim() : '';
    const features = collectFeatureChips('addFeatureChips');

    try {
      const payload = { node_type: selectedAddType, alias, tags, region_id, proxy_url, features };
      if (selectedAddType === 'agent') {
        payload.capabilities = { ip_care: true, shellpilot: true };
      }
      const res = await apiFetch('/api/nodes/provision', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });
      closeModal('modalAddNode');
      showToast(`✅ 已创建节点 ${res.alias || res.node_id}`, 'ok', 3500);
      if (res.node_type === 'agent' && res.install_command) {
        showInstallCommand(res.node_id, res.install_command);
      }
      await refreshAll();
    } catch (e) {
      document.getElementById('addNodeTip').textContent = '❌ 创建失败: ' + e.message;
    }
  });

  // ===== 节点配置弹窗 =====
  function parseDetectedIP(raw) {
    const s = String(raw || '').trim();
    if (!s) return null;
    const at = s.indexOf('@');
    if (at >= 0) {
      return { pub: s.slice(0, at), bind: s.slice(at + 1) };
    }
    return { pub: s, bind: s };
  }

  function renderAgentIPChips(detectedIPs, baseProfiles) {
    const box = document.getElementById('cfgIPChips');
    const hint = document.getElementById('cfgIPHint');
    const entries = [];
    const seenPub = new Set();

    for (const raw of (detectedIPs || [])) {
      const p = parseDetectedIP(raw);
      if (p && p.pub && !seenPub.has(p.pub)) {
        seenPub.add(p.pub);
        entries.push(p);
      }
    }
    // Merge any previously selected profiles so existing bindings aren't lost
    const selectedPubs = new Set();
    const selectedBinds = new Set();
    for (const bp of (baseProfiles || [])) {
      const b = (bp.egress && bp.egress.bind_ip) || '';
      const nm = (bp.name || '').trim();
      if (b) selectedBinds.add(b);
      if (nm && (nm.includes('.') || nm.includes(':'))) selectedPubs.add(nm);
      if (b && !entries.some(e => e.bind === b || e.pub === nm)) {
        const pub = (nm && (nm.includes('.') || nm.includes(':'))) ? nm : b;
        if (!seenPub.has(pub)) {
          seenPub.add(pub);
          entries.push({ pub, bind: b });
        }
      }
    }

    if (!entries.length) {
      box.innerHTML = '<button type="button" class="ip-chip active" data-pub="" data-bind="">✨ 自动使用主出口 IP</button>';
      hint.textContent = '机器上线后会自动探测本机真实公网 IPv4 / IPv6（自动穿透云厂商 NAT），届时可直接勾选。';
      return;
    }

    const isSelected = e => selectedPubs.has(e.pub) || (e.bind && selectedBinds.has(e.bind));
    const useAuto = !entries.some(isSelected);
    const chips = [`<button type="button" class="ip-chip ${useAuto ? 'active' : ''}" data-pub="" data-bind="">✨ 自动</button>`];
    for (const e of entries) {
      const ver = e.pub.includes(':') ? 'IPv6' : 'IPv4';
      const natTitle = (e.bind && e.bind !== e.pub) ? `云 VPC NAT 映射：内网 ${e.bind} → 公网 ${e.pub}` : `直连出口 ${e.pub}`;
      chips.push(`<button type="button" class="ip-chip ${isSelected(e) ? 'active' : ''}" data-pub="${escapeHtml(e.pub)}" data-bind="${escapeHtml(e.bind)}" title="${escapeHtml(natTitle)}">${ver}: ${escapeHtml(e.pub)}</button>`);
    }
    box.innerHTML = chips.join('');
    hint.textContent = entries.length > 1
      ? '已自动识别全部真实公网出口 IP（支持 IPv4/IPv6 多选，已过滤 Docker 虚拟网卡）。'
      : '已自动识别本机真实公网出口 IP，选「自动」或直接勾选该 IP 均可。';

    box.querySelectorAll('.ip-chip').forEach(btn => {
      btn.addEventListener('click', () => {
        const pub = btn.dataset.pub;
        if (!pub) {
          box.querySelectorAll('.ip-chip').forEach(b => b.classList.toggle('active', !b.dataset.pub));
        } else {
          const autoBtn = box.querySelector('.ip-chip[data-pub=""]');
          if (autoBtn) autoBtn.classList.remove('active');
          btn.classList.toggle('active');
          const anySpecific = Array.from(box.querySelectorAll('.ip-chip')).some(b => b.dataset.pub && b.classList.contains('active'));
          if (!anySpecific && autoBtn) autoBtn.classList.add('active');
        }
      });
    });
  }

  async function openConfigEditor(nodeId) {
    await ensureRegions();
    editingNodeId = nodeId;
    const cfg = await apiFetch('/api/nodes/config?node_id=' + encodeURIComponent(nodeId));
    editingNodeType = cfg.node_type || 'agent';
    editingBaseProfiles = JSON.parse(JSON.stringify(cfg.profiles || []));
    const isProxy = editingNodeType === 'proxy';

    document.getElementById('cfgModalTitle').textContent = (isProxy ? '配置代理节点 ' : '配置机器节点 ') + `[${nodeId}]`;
    document.getElementById('cfgAlias').value = cfg.alias || nodeId;
    document.getElementById('cfgTags').value = (cfg.tags || []).join(',');
    document.getElementById('cfgSaveTip').textContent = '';

    const first = editingBaseProfiles[0] || null;
    const regVal = first && first.region ? (first.region.id || first.region.code || '') : '';
    cfgRegionPicker.setValue(regVal);
    document.getElementById('cfgProbeMin').value = (first && first.probe && first.probe.interval_minutes) || 360;
    document.getElementById('cfgDriftedMin').value = (first && first.maintenance && first.maintenance.drifted_interval_minutes) || 20;
    document.getElementById('cfgHealthyMin').value = (first && first.maintenance && first.maintenance.healthy_interval_minutes) || 90;
    document.getElementById('cfgIPMaintMin').value = (first && first.maintenance && (first.maintenance.ip_maint_interval_minutes || first.maintenance.healthy_interval_minutes)) || 90;
    document.getElementById('cfgCircadian').value = String(first && first.maintenance && first.maintenance.circadian !== undefined ? !!first.maintenance.circadian : true);

    const feats = first ? readProfileFeatures(first) : {
      google_remediation: true, ip_maintenance: true, scheduled_probe: true, dns_check: true, watch_ip_change: true
    };
    document.querySelectorAll('#cfgFeatureChips .feat-chip').forEach(btn => {
      btn.classList.toggle('active', !!feats[btn.dataset.feat]);
    });

    const agentWrap = document.getElementById('cfgAgentIPWrap');
    const proxyWrap = document.getElementById('cfgProxyWrap');
    const saveBtn = document.getElementById('btnSaveConfig');

    if (isProxy) {
      agentWrap.classList.add('hidden');
      proxyWrap.classList.remove('hidden');
      document.getElementById('cfgProxyUrl').value = (first && first.egress && first.egress.proxy_url) || '';
      document.getElementById('cfgProxyTestResult').textContent = '';
      document.getElementById('cfgProxyTestResult').className = 'test-result muted';
      saveBtn.className = 'btn btn-proxy';
      saveBtn.textContent = '保存并立即生效';
    } else {
      proxyWrap.classList.add('hidden');
      agentWrap.classList.remove('hidden');
      const nodeObj = cachedNodes.find(n => n.id === nodeId);
      const detectedIPs = (nodeObj && nodeObj.detected_ips) || [];
      renderAgentIPChips(detectedIPs, editingBaseProfiles);
      saveBtn.className = 'btn btn-agent';
      saveBtn.textContent = '保存并热下发';
    }
    openModal('modalConfig');
  }

  function ipToProfileID(ip, idx) {
    const safe = String(ip).replace(/[^a-zA-Z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 28);
    return safe ? `ip-${safe}` : `ip-${idx + 1}`;
  }

  document.getElementById('btnSaveConfig').addEventListener('click', async () => {
    const alias = document.getElementById('cfgAlias').value.trim();
    const tags = document.getElementById('cfgTags').value.split(',').map(s => s.trim()).filter(Boolean);
    const regionId = cfgRegionPicker.getValue();
    const entry = regionById[regionId];
    const probeMin = Math.max(5, Number(document.getElementById('cfgProbeMin').value) || 360);
    const driftedMin = Math.max(5, Number(document.getElementById('cfgDriftedMin').value) || 20);
    const healthyMin = Math.max(15, Number(document.getElementById('cfgHealthyMin').value) || 90);
    const ipMaintMin = Math.max(15, Number(document.getElementById('cfgIPMaintMin').value) || 90);
    const circadianOn = document.getElementById('cfgCircadian').value !== 'false';
    const f = collectFeatureChips('cfgFeatureChips');
    const anyMaint = !!(f.google_remediation || f.ip_maintenance);

    const commonRegion = { id: regionId || '', code: (entry && entry.country_code) || 'US', name: (entry && entry.label) || '' };
    const commonProbe = {
      enabled: !!f.scheduled_probe, interval_minutes: probeMin,
      watch_ip_change: !!f.watch_ip_change, ip_watch_interval_minutes: 10,
      enable_dns_check: !!f.dns_check, enable_ai_check: true, enable_media_check: true, enable_captcha_check: true
    };
    const commonMaint = {
      enabled: anyMaint, mode: anyMaint ? 'adaptive' : 'monitor_only',
      google_remediation: !!f.google_remediation, ip_maintenance: !!f.ip_maintenance,
      circadian: circadianOn, device_slots: 3,
      drifted_interval_minutes: driftedMin,
      healthy_interval_minutes: healthyMin,
      ip_maint_interval_minutes: ipMaintMin
    };

    let profiles = [];
    if (editingNodeType === 'proxy') {
      const proxyUrl = document.getElementById('cfgProxyUrl').value.trim();
      const base = editingBaseProfiles[0] || {};
      profiles = [Object.assign({}, base, {
        id: base.id || 'proxy-1', name: alias || '代理出口',
        egress: { mode: 'proxy', proxy_url: proxyUrl },
        region: commonRegion,
        probe: Object.assign({}, base.probe || {}, commonProbe),
        maintenance: Object.assign({}, base.maintenance || {}, commonMaint)
      })];
    } else {
      const pickedBtns = Array.from(document.querySelectorAll('#cfgIPChips .ip-chip.active')).filter(b => b.dataset.pub);
      if (pickedBtns.length === 0) {
        const base = editingBaseProfiles[0] || {};
        profiles = [Object.assign({}, base, {
          id: base.id || 'default-v4', name: alias || '默认出口',
          egress: { mode: 'direct', bind_ip: '', ip_version: 0, strict_bind: false },
          region: commonRegion,
          probe: Object.assign({}, base.probe || {}, commonProbe),
          maintenance: Object.assign({}, base.maintenance || {}, commonMaint)
        })];
      } else {
        profiles = pickedBtns.map((btn, idx) => {
          const pub = btn.dataset.pub;
          const bind = btn.dataset.bind || '';
          const prev = editingBaseProfiles.find(p => (p.name === pub) || (bind && p.egress && p.egress.bind_ip === bind)) || {};
          return Object.assign({}, prev, {
            id: prev.id || ipToProfileID(pub, idx), name: pub,
            egress: { mode: 'direct', bind_ip: bind, ip_version: pub.includes(':') ? 6 : 4, strict_bind: bind !== '' },
            region: commonRegion,
            probe: Object.assign({}, prev.probe || {}, commonProbe),
            maintenance: Object.assign({}, prev.maintenance || {}, commonMaint)
          });
        });
      }
    }

    try {
      const res = await apiFetch('/api/nodes/config', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ node_id: editingNodeId, alias, tags, profiles })
      });
      const tip = editingNodeType === 'proxy'
        ? '✅ 已保存并立即生效'
        : (res.pushed_live ? '✅ 已保存并实时热下发至机器' : '✅ 已保存，机器上线后自动同步');
      showToast(tip, 'ok', 3500);
      closeModal('modalConfig');
      await refreshAll();
    } catch (e) {
      document.getElementById('cfgSaveTip').textContent = '❌ 保存失败: ' + e.message;
    }
  });

  // ===== IP 养护设置（Telegram Bot 与每日巡检日报） =====
  async function openIPCareSettings() {
    closeAllDropdowns();
    try {
      const st = await apiFetch('/api/settings');
      document.getElementById('setTgEnabled').value = String(!!st.telegram_enabled);
      document.getElementById('setTgToken').value = '';
      document.getElementById('setTgToken').placeholder = st.bot_token_set ? '已配置 (留空保持原 Token)' : '123456:AAH...';
      document.getElementById('setTgAdmins').value = (st.admin_chat_ids || []).join(',');
      document.getElementById('setDrEnabled').value = String(st.daily_report_enabled !== false);
      document.getElementById('setDrHour').value = st.daily_report_hour ?? 9;
      document.getElementById('setSaveTip').textContent = '';
      openModal('modalSettings');
    } catch (e) {
      showToast('❌ 加载 IP 养护设置失败: ' + e.message, 'err');
    }
  }
  document.getElementById('btnSettings').addEventListener('click', openIPCareSettings);
  const btnTopSet = document.getElementById('btnIPCareSettings');
  if (btnTopSet) btnTopSet.addEventListener('click', openIPCareSettings);

  document.getElementById('btnSaveSettings').addEventListener('click', async () => {
    const telegram_enabled = document.getElementById('setTgEnabled').value === 'true';
    const bot_token = document.getElementById('setTgToken').value.trim();
    const admin_chat_ids = document.getElementById('setTgAdmins').value
      .split(',').map(s => Number(s.trim())).filter(n => Number.isFinite(n) && n !== 0);
    const daily_report_enabled = document.getElementById('setDrEnabled').value === 'true';
    const daily_report_hour = Math.max(0, Math.min(23, Number(document.getElementById('setDrHour').value) || 0));
    try {
      await apiFetch('/api/settings', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ telegram_enabled, bot_token, admin_chat_ids, daily_report_enabled, daily_report_hour })
      });
      document.getElementById('setSaveTip').textContent = '✅ IP 养护（Bot 与巡检日报）设置已保存并实时热生效';
      showToast('✅ IP 养护设置已更新', 'ok', 3000);
    } catch (e) {
      document.getElementById('setSaveTip').textContent = '❌ ' + e.message;
    }
  });

  // ===== 指令下发（完全由后端真实运行态驱动按钮「xx中...」，绝不提前消失） =====
  async function onProfileAction(act, nodeId, profId, btnEl) {
    if (act === 'timeline') {
      await openNodeReport(nodeId, profId);
      return;
    }
    const action = act === 'probe'
      ? 'trigger_probe'
      : (act === 'ip_maint' ? 'trigger_ip_maintenance' : (act === 'self_update' ? 'self_update' : 'trigger_maintenance'));
    const busyText = act === 'probe' ? '体检中' : (act === 'ip_maint' ? '养护中' : (act === 'self_update' ? '更新中' : '纠偏中'));
    const origHTML = btnEl ? btnEl.innerHTML : '';
    if (btnEl) {
      btnEl.disabled = true;
      btnEl.classList.add('btn-busy');
      btnEl.innerHTML = `<span class="spin-dot"></span>${busyText}`;
    }
    try {
      const res = await apiFetch('/api/command', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ node_id: nodeId, profile_id: profId, action })
      });
      if (act === 'self_update') {
        showToast(`⬆️ 已下发子机热更新（目标 v${res.target_version || masterVersion}），更新完成后页面自动刷新`, 'ok', 5000);
      } else if (act === 'probe') {
        showToast('🔍 已下发体检指令，完成后自动刷新结果', 'ok', 3500);
      } else if (act === 'ip_maint') {
        showToast('🌱 已启动 IP 信用养护，完成后自动计入今日战绩', 'ok', 4500);
      } else {
        showToast('🛡️ 已启动 Google 区域纠偏，完成后自动计入今日战绩', 'warn', 5000);
      }
      // Immediately pull live active_tasks from Master & enter 2.5s fast polling until truly finished!
      await refreshAll(true);
    } catch (e) {
      showToast('❌ 指令下发失败: ' + e.message, 'err', 5000);
      if (btnEl) {
        btnEl.disabled = false;
        btnEl.classList.remove('btn-busy');
        btnEl.innerHTML = origHTML;
      }
    }
  }

  // ===== 风险趋势 SVG 图 =====
  function unlockPill(v) {
    if (!v) return '<span class="pill muted">-</span>';
    if (v === 'Unlocked' || v === 'Full') return `<span class="pill ok">${escapeHtml(v)}</span>`;
    if (v === 'OriginalsOnly') return '<span class="pill warn">仅自制剧</span>';
    if (v === 'Blocked') return '<span class="pill danger">Blocked</span>';
    return `<span class="pill muted">${escapeHtml(v)}</span>`;
  }

  function renderSVGChart(probePts) {
    if (!probePts || probePts.length < 1) return '<div class="muted" style="padding:18px;text-align:center;">暂无体检风险分数据点</div>';
    const w = 700, h = 136, padX = 24, padY = 18;
    const coords = probePts.map((pt, i) => {
      const x = probePts.length === 1 ? w / 2 : padX + (i * (w - 2 * padX)) / (probePts.length - 1);
      const v = Math.max(0, Math.min(100, pt.risk_score || 0));
      const y = h - padY - (v / 100) * (h - 2 * padY);
      return { x, y, v, ts: pt.timestamp };
    });
    const poly = coords.map(c => `${c.x.toFixed(1)},${c.y.toFixed(1)}`).join(' ');
    const area = `${coords[0].x.toFixed(1)},${h - padY} ${poly} ${coords[coords.length - 1].x.toFixed(1)},${h - padY}`;
    const dots = coords.map(c => {
      const col = c.v >= 60 ? '#ef4444' : (c.v >= 30 ? '#f59e0b' : '#22c55e');
      return `<circle cx="${c.x.toFixed(1)}" cy="${c.y.toFixed(1)}" r="4" fill="${col}" stroke="var(--bg)" stroke-width="1.5"><title>风险分: ${c.v} (${fmtTime(c.ts)})</title></circle>`;
    }).join('');
    return `<svg viewBox="0 0 ${w} ${h}" width="100%" height="136">
      <defs>
        <linearGradient id="gpArea" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stop-color="#3b82f6" stop-opacity="0.32"/>
          <stop offset="100%" stop-color="#3b82f6" stop-opacity="0"/>
        </linearGradient>
      </defs>
      <line x1="${padX}" y1="${h - padY}" x2="${w - padX}" y2="${h - padY}" stroke="currentColor" stroke-opacity="0.14"/>
      <line x1="${padX}" y1="${h / 2}" x2="${w - padX}" y2="${h / 2}" stroke="currentColor" stroke-opacity="0.1" stroke-dasharray="3,4"/>
      <line x1="${padX}" y1="${padY}" x2="${w - padX}" y2="${padY}" stroke="currentColor" stroke-opacity="0.1" stroke-dasharray="3,4"/>
      <polygon points="${area}" fill="url(#gpArea)"/>
      <polyline fill="none" stroke="#3b82f6" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" points="${poly}"/>
      ${dots}
    </svg>`;
  }

  // ===== 每日战绩卡片 =====
  function renderDailyReportCards(reports) {
    if (!reports || !reports.length) {
      return '<div class="muted" style="padding:24px 0;text-align:center;">暂无战报记录（每次手动/自动体检、纠偏与养护都会实时计入当日永久战绩）。</div>';
    }
    return reports.map(r => {
      const isDeleted = !!(r.node_deleted || r.profile_deleted);
      const dotCls = isDeleted ? 'deleted' : (r.node_type === 'proxy' ? 'proxy' : 'agent');
      const cardCls = `dr-card${r.node_type === 'proxy' ? ' is-proxy' : ''}${isDeleted ? ' is-deleted' : ''}`;
      const deletedBadge = r.node_deleted
        ? '<span class="pill deleted-pill">节点已删除</span>'
        : (r.profile_deleted ? '<span class="pill deleted-pill">IP 已移除</span>' : '');
      const ipStr = r.public_ip || r.profile_id || '-';
      const ipVer = ipStr.includes(':') ? 'IPv6' : (ipStr.includes('.') ? 'IPv4' : 'IP');
      const typeLabel = r.ip_type === 'residential' ? '🏠 家宽' : (r.ip_type === 'hosting' ? '🏢 机房' : (r.ip_type || '-'));
      const gWin = Number(r.google_win_rate || 0);
      const ipWin = Number(r.ip_maint_rate || 0);
      const snapStr = r.snapshot_time ? fmtTime(r.snapshot_time) : '-';
      const totalAct = Number(r.total_actions || 0);
      const autoAct = Number(r.auto_actions || 0);
      const manAct = Number(r.manual_actions || 0);
      const logs = Array.isArray(r.action_logs) ? r.action_logs : [];
      const logHtml = logs.length
        ? `<details class="dr-log">
            <summary>📋 展开当日全部 ${logs.length} 条行为明细（自动 ${autoAct} · 手动 ${manAct}）</summary>
            <ul class="dr-log-list">
              ${logs.map(it => {
                const srcPill = it.source === 'manual' ? '<span class="pill warn">手动</span>' : '<span class="pill ok">自动</span>';
                return `<li><code>${escapeHtml(it.time || '')}</code> ${srcPill} <span>${escapeHtml(it.detail || '')}</span></li>`;
              }).join('')}
            </ul>
          </details>`
        : '';

      return `<div class="${cardCls}">
        <div class="dr-head">
          <div class="dr-head-left">
            <span class="pill dr-date-pill">${escapeHtml(r.report_date)}</span>
            <span class="dot-sm ${dotCls}"></span>
            <strong class="${isDeleted ? 'muted' : ''}">${escapeHtml(r.node_alias || r.node_id)}</strong>
            ${deletedBadge}
            <span class="pill ${isDeleted ? 'muted' : 'ok'}">${ipVer}</span>
            <code>${escapeHtml(ipStr)}</code>
            <span class="muted">${escapeHtml(r.org || '')} ${escapeHtml(typeLabel)}</span>
          </div>
          <div class="dr-head-right">
            <span class="pill muted">⚡ 总行为 ${totalAct}（自动 ${autoAct} · 手动 ${manAct}）</span>
            <span class="muted">${escapeHtml(r.target_region || '')}</span>
          </div>
        </div>
        <div class="dr-body">
          <div class="dr-metrics">
            <div class="dr-stat">
              <span class="rep-title">🎯 Google 区域纠偏</span>
              <div><strong>${r.google_runs}</strong> 轮 <span class="muted">(自动 ${r.google_auto_runs || 0} · 手动 ${r.google_manual_runs || 0})</span> · <strong>${gWin.toFixed(1)}%</strong></div>
              <div class="dr-bar"><div class="dr-bar-fill" style="width:${Math.min(100, Math.max(0, gWin))}%"></div></div>
              <div class="muted">成功 ${r.google_ok} ｜ 送中 ${r.google_cn} ｜ 受阻 ${r.google_blocked}</div>
            </div>
            <div class="dr-stat">
              <span class="rep-title">🌱 IP 信用养护</span>
              <div><strong>${r.ip_maint_runs}</strong> 轮 <span class="muted">(自动 ${r.ip_maint_auto_runs || 0} · 手动 ${r.ip_maint_manual_runs || 0})</span> · <strong>${ipWin.toFixed(1)}%</strong></div>
              <div class="dr-bar"><div class="dr-bar-fill accent" style="width:${Math.min(100, Math.max(0, ipWin))}%"></div></div>
              <div class="muted">成功注入 ${r.ip_maint_ok} ｜ 受阻 ${r.ip_maint_blocked}</div>
            </div>
            <div class="dr-stat">
              <span class="rep-title">🔍 体检与监控</span>
              <div><strong>${r.probe_runs}</strong> 次 <span class="muted">(自动 ${r.probe_auto_runs || 0} · 手动 ${r.probe_manual_runs || 0})</span> · 均分 <strong>${r.avg_risk_score}</strong></div>
              <div class="muted">Google <code>${escapeHtml(r.last_google_region || '-')}</code> · DNS异常 ${r.dns_leak_count || 0} · IP变动 ${r.ip_change_count || 0}</div>
              <div class="muted">最近：${snapStr}</div>
            </div>
          </div>
          <div class="dr-conclusion">${escapeHtml(r.last_conclusion || '-')}</div>
          ${logHtml}
        </div>
      </div>`;
    }).join('');
  }

  // ===== 单节点报告弹窗 =====
  function setReportModalView(view) {
    reportView = view;
    document.querySelectorAll('#repViewSwitch .seg-tab').forEach(b => {
      b.classList.toggle('active', b.dataset.repView === view);
    });
    document.getElementById('repLivePane').classList.toggle('hidden', view !== 'live');
    document.getElementById('repDailyPane').classList.toggle('hidden', view !== 'daily');
    if (view === 'daily' && reportNodeId) {
      loadNodeDailyArchive(reportNodeId, reportProfId);
    } else if (view === 'live' && reportNodeId && reportProfId) {
      loadReportProfile(reportNodeId, reportProfId);
    }
  }

  document.querySelectorAll('#repViewSwitch .seg-tab').forEach(btn => {
    btn.addEventListener('click', () => setReportModalView(btn.dataset.repView));
  });

  async function loadNodeDailyArchive(nodeId, profId) {
    const box = document.getElementById('repNodeDailyList');
    box.innerHTML = '<div class="muted" style="padding:18px;text-align:center;">正在加载该 IP 的永久每日战绩...</div>';
    try {
      const qs = new URLSearchParams({ node_id: nodeId, refresh: '1' });
      if (profId) qs.set('profile_id', profId);
      const data = await apiFetch('/api/reports?' + qs.toString());
      box.innerHTML = renderDailyReportCards(data.reports || []);
    } catch (e) {
      box.innerHTML = `<div class="muted" style="padding:18px;text-align:center;">加载失败: ${escapeHtml(e.message)}</div>`;
    }
  }

  async function openNodeReport(nodeId, preferProfId) {
    reportView = 'live';
    document.querySelectorAll('#repViewSwitch .seg-tab').forEach(b => b.classList.toggle('active', b.dataset.repView === 'live'));
    document.getElementById('repLivePane').classList.remove('hidden');
    document.getElementById('repDailyPane').classList.add('hidden');

    const node = cachedNodes.find(n => n.id === nodeId);
    reportNodeId = nodeId;
    const profs = (node && node.profiles && node.profiles.length) ? node.profiles : [];
    const tabsEl = document.getElementById('repIpTabs');
    document.getElementById('repModalTitle').textContent = `${node ? node.alias : nodeId} — 体检报告与战绩`;

    if (!profs.length) {
      reportProfId = preferProfId || '';
      tabsEl.innerHTML = '';
      document.getElementById('repSummaryGrid').innerHTML = '<div class="muted">该节点尚未上报体检数据，请先点右上角「体检」。</div>';
      document.getElementById('repChartBox').innerHTML = '<div class="muted">暂无数据</div>';
      document.getElementById('repTimelineList').innerHTML = '';
      openModal('modalReport');
      return;
    }

    reportProfId = (preferProfId && profs.some(p => p.id === preferProfId)) ? preferProfId : profs[0].id;
    tabsEl.innerHTML = profs.map(p => {
      const ip = p.current_ip || p.id;
      const ver = ip.includes(':') ? 'IPv6' : (ip.includes('.') ? 'IPv4' : 'IP');
      return `<button type="button" class="ip-chip ${p.id === reportProfId ? 'active' : ''}" data-rep-prof="${escapeHtml(p.id)}">${ver}: ${escapeHtml(ip)}</button>`;
    }).join('');
    tabsEl.querySelectorAll('[data-rep-prof]').forEach(btn => {
      btn.addEventListener('click', () => {
        reportProfId = btn.dataset.repProf;
        tabsEl.querySelectorAll('[data-rep-prof]').forEach(b => b.classList.toggle('active', b.dataset.repProf === reportProfId));
        if (reportView === 'daily') loadNodeDailyArchive(reportNodeId, reportProfId);
        else loadReportProfile(reportNodeId, reportProfId);
      });
    });

    openModal('modalReport');
    syncReportModalButtons();
    await loadReportProfile(reportNodeId, reportProfId);
  }

  async function loadReportProfile(nodeId, profId) {
    if (!profId) return;
    const [snaps, pts] = await Promise.all([
      apiFetch(`/api/snapshots?node_id=${encodeURIComponent(nodeId)}&profile_id=${encodeURIComponent(profId)}`),
      apiFetch(`/api/timeline?node_id=${encodeURIComponent(nodeId)}&profile_id=${encodeURIComponent(profId)}`)
    ]);

    const grid = document.getElementById('repSummaryGrid');
    const latest = (snaps && snaps[0]) || null;
    if (!latest) {
      grid.innerHTML = '<div class="muted">该 IP 暂无体检快照，点右上角「体检」获取完整报告。</div>';
    } else {
      const typeMap = { residential: '家宽 (residential)', hosting: '机房 (hosting)', isp: 'ISP', proxy: '代理', unknown: '未知' };
      const dnsblText = (latest.dnsbl_hits && latest.dnsbl_hits.length)
        ? `<span class="pill danger">${escapeHtml(latest.dnsbl_hits.join(', '))}</span>`
        : '<span class="pill ok">纯净无命中</span>';
      const gCls = latest.google_region === 'CN' ? 'danger' : (latest.google_region === 'UNKNOWN' ? 'muted' : 'ok');
      const riskCls = latest.risk_score >= 60 ? 'danger' : (latest.risk_score >= 30 ? 'warn' : 'ok');
      const ai = latest.ai_services || {};
      const med = latest.media_services || {};

      grid.innerHTML = `
        <div class="rep-box">
          <div class="rep-title">基础与 IP 画像 (${fmtTime(latest.checked_at)})</div>
          <div class="rep-row"><span class="muted">公网 IP</span><code>${escapeHtml(latest.public_ip || '-')}</code></div>
          <div class="rep-row"><span class="muted">归属地</span><strong>${escapeHtml([latest.country, latest.city].filter(Boolean).join(' · ') || '-')}</strong></div>
          <div class="rep-row"><span class="muted">ASN / 组织</span><span>${escapeHtml([latest.asn, latest.org].filter(Boolean).join(' ') || '-')}</span></div>
          <div class="rep-row"><span class="muted">属性 / 风险分</span><span><span class="pill muted">${escapeHtml(typeMap[latest.ip_type] || latest.ip_type)}</span> <span class="pill ${riskCls}">风险 ${latest.risk_score}</span></span></div>
        </div>
        <div class="rep-box">
          <div class="rep-title">Google 送中与验证码</div>
          <div class="rep-row"><span class="muted">Google 归属</span><span class="pill ${gCls}">${escapeHtml(latest.google_region || 'UNKNOWN')}</span></div>
          <div class="rep-row"><span class="muted">YouTube Premium</span><code>${escapeHtml(latest.yt_premium || '-')}</code></div>
          <div class="rep-row"><span class="muted">YouTube Music</span><code>${escapeHtml(latest.yt_music || '-')}</code></div>
          <div class="rep-row"><span class="muted">Google 验证码</span>${latest.google_captcha ? '<span class="pill danger">触发 /sorry/</span>' : '<span class="pill ok">正常免验证</span>'}</div>
        </div>
        <div class="rep-box">
          <div class="rep-title">AI 与流媒体解锁</div>
          <div class="rep-row"><span class="muted">OpenAI / ChatGPT</span>${unlockPill(ai.openai)}</div>
          <div class="rep-row"><span class="muted">Claude / Gemini</span><span>${unlockPill(ai.claude)} ${unlockPill(ai.gemini)}</span></div>
          <div class="rep-row"><span class="muted">Netflix / Disney+</span><span>${unlockPill(med.netflix)} ${unlockPill(med.disney)}</span></div>
          <div class="rep-row"><span class="muted">Cloudflare Trace</span><code>${escapeHtml(med.cf_trace || '-')}</code></div>
        </div>
        <div class="rep-box">
          <div class="rep-title">DNS 出口与黑名单</div>
          <div class="rep-row"><span class="muted">DNS 对齐</span>${latest.dns_aligned ? '<span class="pill ok">已对齐</span>' : '<span class="pill danger">DNS 失配</span>'}</div>
          <div class="rep-row"><span class="muted">DNS 出口</span><code>${escapeHtml(latest.dns_exit_info || '-')}</code></div>
          <div class="rep-row"><span class="muted">DNSBL 黑名单</span>${dnsblText}</div>
          <div class="rep-row"><span class="muted">耗时 / 触发源</span><span class="muted">${latest.duration_ms || 0}ms · ${escapeHtml(latest.trigger || '-')}</span></div>
        </div>
      `;
    }

    const probePts = (pts || []).filter(p => p.kind === 'probe' && p.risk_score !== undefined).reverse();
    document.getElementById('repChartBox').innerHTML = renderSVGChart(probePts);
    document.getElementById('repTimelineList').innerHTML = (pts || []).map(pt => {
      const label = pt.kind === 'probe' ? '体检' : '维护';
      return `<li><span class="pill ${pt.kind === 'probe' ? 'ok' : 'warn'}">${label}</span> <code>${fmtTime(pt.timestamp)}</code><div style="margin-top:3px;">${escapeHtml(pt.summary)}</div></li>`;
    }).join('') || '<li class="muted">暂无历史记录</li>';
  }

  document.getElementById('btnRepTriggerProbe').addEventListener('click', e => { if (reportNodeId) onProfileAction('probe', reportNodeId, reportProfId, e.currentTarget); });
  document.getElementById('btnRepTriggerMaint').addEventListener('click', e => { if (reportNodeId) onProfileAction('maint', reportNodeId, reportProfId, e.currentTarget); });
  document.getElementById('btnRepTriggerIPMaint').addEventListener('click', e => { if (reportNodeId) onProfileAction('ip_maint', reportNodeId, reportProfId, e.currentTarget); });

  // ===== 全局永久历史战报 =====
  let cachedReportNodes = [];
  let cachedReportProfiles = [];
  let cachedDailyReports = [];
  let drShowDeleted = false;

  function isExplicitDeletedFilterSelected() {
    const nodeSel = document.getElementById('drNodeSelect');
    const profSel = document.getElementById('drProfileSelect');
    const nOpt = nodeSel.options[nodeSel.selectedIndex];
    const pOpt = profSel.options[profSel.selectedIndex];
    return !!(nOpt && nOpt.dataset.deleted === '1') || !!(pOpt && pOpt.dataset.deleted === '1');
  }

  function renderFilteredDailyReports() {
    const box = document.getElementById('drCardList');
    const btnDel = document.getElementById('btnDrShowDeleted');
    const all = cachedDailyReports || [];
    const deletedCount = all.filter(r => r.node_deleted || r.profile_deleted).length;
    const explicitDel = isExplicitDeletedFilterSelected();
    const allowDeleted = drShowDeleted || explicitDel;

    if (btnDel) {
      btnDel.classList.toggle('active', drShowDeleted);
      btnDel.setAttribute('aria-pressed', drShowDeleted ? 'true' : 'false');
      const countSuffix = deletedCount > 0 ? ` (${deletedCount})` : '';
      btnDel.textContent = (drShowDeleted ? '✓ 含已删' : '含已删') + countSuffix;
    }

    const visible = allowDeleted ? all : all.filter(r => !(r.node_deleted || r.profile_deleted));
    if (!visible.length && deletedCount > 0 && !allowDeleted) {
      box.innerHTML = `<div class="muted" style="padding:26px 0;text-align:center;">暂无活跃节点战报（已默认隐藏 ${deletedCount} 条已删除节点的历史记录，点上方「含已删」可查看）。</div>`;
      return;
    }
    box.innerHTML = renderDailyReportCards(visible);
  }

  function parseDailyFilterSelection() {
    const dateVal = document.getElementById('drDateSelect').value;
    let nodeVal = document.getElementById('drNodeSelect').value;
    let profRaw = document.getElementById('drProfileSelect').value;
    let profVal = profRaw;
    if (profRaw && profRaw.includes('::')) {
      const idx = profRaw.indexOf('::');
      const pNode = profRaw.slice(0, idx);
      profVal = profRaw.slice(idx + 2);
      if (!nodeVal) nodeVal = pNode;
    }
    return { dateVal, nodeVal, profVal };
  }

  function syncDailySelectMutedState() {
    const nodeSel = document.getElementById('drNodeSelect');
    const profSel = document.getElementById('drProfileSelect');
    const nOpt = nodeSel.options[nodeSel.selectedIndex];
    const pOpt = profSel.options[profSel.selectedIndex];
    nodeSel.classList.toggle('is-deleted-sel', !!(nOpt && nOpt.dataset.deleted === '1'));
    profSel.classList.toggle('is-deleted-sel', !!(pOpt && pOpt.dataset.deleted === '1'));
  }

  function syncDailyNodeSelect() {
    const nodeSel = document.getElementById('drNodeSelect');
    const prevNode = nodeSel.value;
    const list = cachedReportNodes.length
      ? cachedReportNodes
      : (cachedNodes || []).map(n => ({ node_id: n.id, alias: n.alias, node_type: n.node_type, deleted: false }));

    const active = list.filter(n => !n.deleted);
    const deleted = list.filter(n => n.deleted);
    let html = '<option value="">全部节点</option>';
    html += active.map(n =>
      `<option value="${escapeHtml(n.node_id)}">${n.node_type === 'proxy' ? '🟡' : '🟢'} ${escapeHtml(n.alias || n.node_id)}</option>`
    ).join('');
    if (deleted.length) {
      html += '<optgroup class="optgroup-deleted" label="已删除节点（历史归档）">' + deleted.map(n =>
        `<option class="opt-deleted" data-deleted="1" value="${escapeHtml(n.node_id)}">⚪ ${escapeHtml(n.alias || n.node_id)}（已删除）</option>`
      ).join('') + '</optgroup>';
    }
    nodeSel.innerHTML = html;
    if (prevNode && list.some(n => n.node_id === prevNode)) nodeSel.value = prevNode;
    syncDailySelectMutedState();
  }

  function syncDailyProfileSelect() {
    const nodeVal = document.getElementById('drNodeSelect').value;
    const profSel = document.getElementById('drProfileSelect');
    const prevProf = profSel.value;
    const source = cachedReportProfiles.length
      ? cachedReportProfiles
      : (cachedNodes || []).flatMap(n => (n.profiles || []).map(p => ({
          node_id: n.id, node_alias: n.alias, node_type: n.node_type,
          profile_id: p.id, public_ip: p.current_ip || '', deleted: false
        })));

    const opts = [];
    const seen = new Set();
    for (const p of source) {
      if (nodeVal && p.node_id !== nodeVal) continue;
      const val = `${p.node_id}::${p.profile_id}`;
      if (seen.has(val)) continue;
      seen.add(val);
      const ip = p.public_ip || p.profile_id;
      const ver = ip.includes(':') ? 'IPv6' : (ip.includes('.') ? 'IPv4' : 'IP');
      const base = nodeVal ? `${ver}: ${ip}` : `${p.node_alias || p.node_id} · ${ver}: ${ip}`;
      opts.push({
        val,
        deleted: !!p.deleted,
        label: p.deleted ? `⚪ ${base}（已删除）` : base
      });
    }
    const active = opts.filter(o => !o.deleted);
    const deleted = opts.filter(o => o.deleted);
    let html = '<option value="">全部 IP</option>';
    html += active.map(o => `<option value="${escapeHtml(o.val)}">${escapeHtml(o.label)}</option>`).join('');
    if (deleted.length) {
      html += '<optgroup class="optgroup-deleted" label="已删除 IP（历史归档）">' + deleted.map(o =>
        `<option class="opt-deleted" data-deleted="1" value="${escapeHtml(o.val)}">${escapeHtml(o.label)}</option>`
      ).join('') + '</optgroup>';
    }
    profSel.innerHTML = html;
    if (prevProf && opts.some(o => o.val === prevProf)) profSel.value = prevProf;
    syncDailySelectMutedState();
  }

  async function loadGlobalDailyReports(refresh = false) {
    const { dateVal, nodeVal, profVal } = parseDailyFilterSelection();
    const qs = new URLSearchParams();
    if (dateVal) qs.set('date', dateVal);
    if (nodeVal) qs.set('node_id', nodeVal);
    if (profVal) qs.set('profile_id', profVal);
    if (refresh) qs.set('refresh', '1');

    const box = document.getElementById('drCardList');
    box.innerHTML = '<div class="muted" style="padding:20px;text-align:center;">正在加载永久战报档案...</div>';
    try {
      const data = await apiFetch('/api/reports?' + qs.toString());
      if (Array.isArray(data.nodes)) cachedReportNodes = data.nodes;
      if (Array.isArray(data.profiles)) cachedReportProfiles = data.profiles;
      syncDailyNodeSelect();
      syncDailyProfileSelect();
      const dateSel = document.getElementById('drDateSelect');
      const prevDate = dateSel.value;
      const dates = data.dates || [];
      dateSel.innerHTML = '<option value="">全部历史日期</option>' + dates.map(d =>
        `<option value="${escapeHtml(d)}">${escapeHtml(d)}${d === data.today ? ' (今日实时)' : ''}</option>`
      ).join('');
      if (prevDate && dates.includes(prevDate)) dateSel.value = prevDate;
      cachedDailyReports = data.reports || [];
      renderFilteredDailyReports();
    } catch (e) {
      box.innerHTML = `<div class="muted" style="padding:20px;text-align:center;">加载失败: ${escapeHtml(e.message)}</div>`;
    }
  }

  document.getElementById('btnDailyReports').addEventListener('click', async () => {
    cachedReportNodes = [];
    cachedReportProfiles = [];
    cachedDailyReports = [];
    drShowDeleted = false;
    document.getElementById('drNodeSelect').value = '';
    document.getElementById('drProfileSelect').value = '';
    syncDailyNodeSelect();
    document.getElementById('drDateSelect').innerHTML = '<option value="">全部历史日期</option>';
    syncDailyProfileSelect();
    openModal('modalDailyReports');
    await loadGlobalDailyReports(true);
  });
  document.getElementById('btnDrShowDeleted').addEventListener('click', () => {
    drShowDeleted = !drShowDeleted;
    renderFilteredDailyReports();
  });
  document.getElementById('drDateSelect').addEventListener('change', () => loadGlobalDailyReports(false));
  document.getElementById('drNodeSelect').addEventListener('change', () => { syncDailyProfileSelect(); loadGlobalDailyReports(false); });
  document.getElementById('drProfileSelect').addEventListener('change', () => { syncDailySelectMutedState(); loadGlobalDailyReports(false); });
  document.getElementById('btnDrRefresh').addEventListener('click', () => loadGlobalDailyReports(true));
  document.getElementById('btnDrExportCSV').addEventListener('click', () => {
    const { dateVal, nodeVal, profVal } = parseDailyFilterSelection();
    const incDel = (drShowDeleted || isExplicitDeletedFilterSelected()) ? '1' : '0';
    window.open(`/api/reports/export?format=csv&date=${encodeURIComponent(dateVal)}&node_id=${encodeURIComponent(nodeVal)}&profile_id=${encodeURIComponent(profVal)}&include_deleted=${incDel}&token=${encodeURIComponent(sessionToken)}`, '_blank');
  });
  document.getElementById('btnDrExportJSON').addEventListener('click', () => {
    const { dateVal, nodeVal, profVal } = parseDailyFilterSelection();
    const incDel = (drShowDeleted || isExplicitDeletedFilterSelected()) ? '1' : '0';
    window.open(`/api/reports/export?format=json&date=${encodeURIComponent(dateVal)}&node_id=${encodeURIComponent(nodeVal)}&profile_id=${encodeURIComponent(profVal)}&include_deleted=${incDel}&token=${encodeURIComponent(sessionToken)}`, '_blank');
  });

  // ===== 告警流 =====
  function renderAlerts(alerts) {
    const ul = document.getElementById('alertList');
    const badge = document.getElementById('alertCountBadge');
    if (badge) badge.textContent = String((alerts || []).length);
    if (!alerts || !alerts.length) {
      ul.innerHTML = '<li class="alert-empty">✨ 全网运行正常，暂无差异告警</li>';
      return;
    }
    ul.innerHTML = alerts.slice(0, 12).map(a => {
      const cls = a.severity === 'CRITICAL' ? 'danger' : (a.severity === 'WARN' ? 'warn' : 'ok');
      return `<li class="alert-item">
        <div class="alert-item-head">
          <span><span class="pill ${cls}">${escapeHtml(a.severity)}</span> <strong>${escapeHtml(a.title)}</strong></span>
          <span class="muted" style="font-size:11px;">${fmtTime(a.created_at)}</span>
        </div>
        <div class="muted">${escapeHtml(a.message)}</div>
      </li>`;
    }).join('');
  }

  // ===== 顶栏批量动作 =====
  async function runBatchProbe() {
    closeAllDropdowns();
    try {
      await apiFetch('/api/command', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'trigger_probe' })
      });
      showToast('🔍 已向全部已开启 IP 养护的在线节点下发体检指令', 'ok', 4000);
      await refreshAll(true);
    } catch (e) {
      showToast('❌ 全局体检下发失败: ' + e.message, 'err');
    }
  }

  document.getElementById('btnRefresh').addEventListener('click', () => refreshAll(false));
  document.getElementById('btnBatchProbe').addEventListener('click', runBatchProbe);
  document.getElementById('btnBatchProbeMobile').addEventListener('click', runBatchProbe);
  const btnBatchUpdEl = document.getElementById('btnBatchUpdate');
  if (btnBatchUpdEl) btnBatchUpdEl.addEventListener('click', async () => {
    closeAllDropdowns();
    try {
      const res = await apiFetch('/api/command', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'self_update' })
      });
      showToast(`⬆️ 批量 OTA 更新已下发：成功 ${res.sent || 0} 台，离线跳过 ${(res.failed || []).length} 台（目标 v${res.target_version || masterVersion}）`, 'ok', 6500);
      await refreshAll(true);
    } catch (err) {
      showToast('❌ 批量更新失败: ' + err.message, 'err', 5000);
    }
  });
  document.getElementById('btnExportCSV').addEventListener('click', () => {
    closeAllDropdowns();
    window.open(`/api/export?format=csv&scope=ipcare&token=${encodeURIComponent(sessionToken)}`, '_blank');
  });
  document.getElementById('btnExportJSON').addEventListener('click', () => {
    closeAllDropdowns();
    window.open(`/api/export?format=json&scope=ipcare&token=${encodeURIComponent(sessionToken)}`, '_blank');
  });

  syncAutoRefreshUI();
  if (sessionToken) {
    refreshAll();
  } else {
    fetch('/api/auth/status', { credentials: 'same-origin' })
      .then(async r => {
        if (!r.ok) return null;
        syncRenewedTokenFromResponse(r);
        return r.json().catch(() => null);
      })
      .then(st => {
        if (!st) return;
        if (st.authenticated) {
          if (st.token) syncRenewedSession(st.token);
          cookieAuthed = true;
          hideLogin();
          refreshAll();
        } else {
          showLogin();
        }
      })
      .catch(() => {});
  }
})();
