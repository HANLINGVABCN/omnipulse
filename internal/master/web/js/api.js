let authRequiredCb = null;
let authExpired = false;
let authAbortCtrl = new AbortController();
let navAbortCtrl = new AbortController();

export function onAuthRequired(cb) {
  authRequiredCb = cb;
}

export function resetNavAbort() {
  try { navAbortCtrl.abort(); } catch {}
  navAbortCtrl = new AbortController();
  return navAbortCtrl.signal;
}

export function isNavAbortedError(err) {
  return !!(err && (err.navAborted || err.name === "AbortError"));
}

export function markAuthenticated() {
  authExpired = false;
  authAbortCtrl = new AbortController();
}

export function markUnauthenticated() {
  const firstTrip = !authExpired;
  authExpired = true;
  try { authAbortCtrl.abort(); } catch {}
  authAbortCtrl = new AbortController();
  try { navAbortCtrl.abort(); } catch {}
  navAbortCtrl = new AbortController();
  setToken("");
  if (firstTrip && authRequiredCb) authRequiredCb();
}

export function getToken() {
  return localStorage.getItem("omnipulse_token") || "";
}

export function setToken(t) {
  if (t) localStorage.setItem("omnipulse_token", t);
  else localStorage.removeItem("omnipulse_token");
}

function syncRenewedTokenFromResponse(res) {
  if (!res || !res.headers) return;
  const renewed = (res.headers.get("X-OmniPulse-Session-Token") || "").trim();
  if (!renewed) return;
  if (getToken() !== renewed) {
    setToken(renewed);
  }
}

function make401Error() {
  const err = new Error("登录已失效，请重新登录");
  err.status = 401;
  return err;
}

export async function api(path, opts = {}) {
  if (!opts.skipAuth && authExpired) {
    throw make401Error();
  }
  const headers = { "X-Requested-With": "OmniPulse-UI", ...(opts.headers || {}) };
  const tok = getToken();
  if (tok) headers["Authorization"] = "Bearer " + tok;
  const fetchOpts = { credentials: "same-origin", ...opts, headers };
  if (opts.json !== undefined) {
    headers["Content-Type"] = "application/json";
    fetchOpts.body = JSON.stringify(opts.json);
  }
  const method = String(fetchOpts.method || "GET").toUpperCase();
  const isLongOp = /\/(install|uninstall|pull|action|certs|issue-cert|validate|ota\/update|speedtest|probe)/.test(path);
  const isMediumOp = /\/(logs|inspect|diagnose)|check_remote=1/.test(path);
  const firstTimeoutMs = Number(opts.timeoutMs) || (isLongOp ? 300000 : (isMediumOp ? 18000 : (method === "GET" ? 5500 : 18000)));
  const retryTimeoutMs = Number(opts.timeoutMs) || (isLongOp ? 300000 : (isMediumOp ? 22000 : 10000));
  const maxAttempts = method === "GET" && !isLongOp ? 2 : 1;
  const boundNavSignal = (method === "GET" && !opts.skipNavAbort && !opts.skipAuth && !opts.signal) ? navAbortCtrl.signal : null;

  let res;
  for (let attempt = 0; attempt < maxAttempts; attempt++) {
    const reqCtrl = new AbortController();
    let timedOut = false;
    let navAborted = false;
    const onAuthAbort = () => reqCtrl.abort();
    if (!opts.skipAuth) {
      if (authAbortCtrl.signal.aborted) throw make401Error();
      authAbortCtrl.signal.addEventListener("abort", onAuthAbort, { once: true });
    }
    const onNavAbort = () => { navAborted = true; reqCtrl.abort(); };
    if (boundNavSignal) {
      if (boundNavSignal.aborted) {
        if (!opts.skipAuth) authAbortCtrl.signal.removeEventListener("abort", onAuthAbort);
        const abErr = new Error("navigation aborted");
        abErr.name = "AbortError";
        abErr.navAborted = true;
        throw abErr;
      }
      boundNavSignal.addEventListener("abort", onNavAbort, { once: true });
    }
    const externalSig = opts.signal;
    const onExtAbort = () => reqCtrl.abort();
    if (externalSig) {
      if (externalSig.aborted) reqCtrl.abort();
      else externalSig.addEventListener("abort", onExtAbort, { once: true });
    }
    const attemptTimeout = attempt === 0 ? firstTimeoutMs : retryTimeoutMs;
    const timer = setTimeout(() => { timedOut = true; reqCtrl.abort(); }, attemptTimeout);
    const attemptFetchOpts = attempt > 0
      ? { ...fetchOpts, cache: "no-store", signal: reqCtrl.signal }
      : { ...fetchOpts, signal: reqCtrl.signal };
    try {
      res = await fetch(path, attemptFetchOpts);
      clearTimeout(timer);
      if (!opts.skipAuth) authAbortCtrl.signal.removeEventListener("abort", onAuthAbort);
      if (boundNavSignal) boundNavSignal.removeEventListener("abort", onNavAbort);
      if (externalSig) externalSig.removeEventListener("abort", onExtAbort);
      break;
    } catch (e) {
      clearTimeout(timer);
      if (!opts.skipAuth) authAbortCtrl.signal.removeEventListener("abort", onAuthAbort);
      if (boundNavSignal) boundNavSignal.removeEventListener("abort", onNavAbort);
      if (externalSig) externalSig.removeEventListener("abort", onExtAbort);
      if (!opts.skipAuth && authExpired) throw make401Error();
      if (navAborted || (boundNavSignal && boundNavSignal.aborted)) {
        const abErr = new Error("navigation aborted");
        abErr.name = "AbortError";
        abErr.navAborted = true;
        throw abErr;
      }
      if (externalSig && externalSig.aborted) throw e;
      if (attempt + 1 < maxAttempts) {
        await new Promise(r => setTimeout(r, 150));
        continue;
      }
      if (timedOut) {
        throw new Error("请求超时（网络波动或旧连接中断），请点击重试");
      }
      throw e;
    }
  }
  if (res.status === 401 && !opts.skipAuth) {
    markUnauthenticated();
    throw make401Error();
  }
  if (res.status !== 401) {
    syncRenewedTokenFromResponse(res);
  }
  const text = await res.text();
  let data = null;
  try {
    data = text ? JSON.parse(text) : {};
  } catch {
    data = { raw: text };
  }
  if (!res.ok) {
    const err = new Error((data && (data.error || data.message)) || text || `HTTP ${res.status}`);
    err.status = res.status;
    err.data = data;
    throw err;
  }
  return data;
}

export function toast(msg, kind = 'info') {
  const box = document.getElementById('toastBox');
  if (!box) return;
  while (box.children.length >= 4) {
    box.firstElementChild.remove();
  }
  const el = document.createElement('div');
  const cls = kind === 'err' ? ' err' : kind === 'ok' ? ' ok' : kind === 'warn' ? ' warn' : '';
  const icon = kind === 'err' ? '✕' : kind === 'ok' ? '✓' : kind === 'warn' ? '!' : 'i';
  el.className = 'toast' + cls;
  el.title = '点击关闭';
  const ic = document.createElement('span');
  ic.style.cssText = 'font-weight:700;flex-shrink:0;line-height:1.4';
  ic.textContent = icon;
  const txt = document.createElement('span');
  txt.textContent = String(msg ?? '');
  el.append(ic, txt);
  const dismiss = () => {
    if (el.dataset.leaving) return;
    el.dataset.leaving = '1';
    el.classList.add('is-leaving');
    setTimeout(() => el.remove(), 200);
  };
  el.onclick = dismiss;
  box.appendChild(el);
  setTimeout(dismiss, kind === 'err' ? 4600 : 3400);
}

export async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
    toast('已复制到剪贴板', 'ok');
  } catch {
    const ta = document.createElement('textarea');
    ta.value = text;
    document.body.appendChild(ta);
    ta.select();
    document.execCommand('copy');
    ta.remove();
    toast('已复制到剪贴板', 'ok');
  }
}

export function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
  }[c]));
}

export function fmtBytes(bytes) {
  const b = Number(bytes || 0);
  if (b < 1024) return `${b} B`;
  const units = ['KB', 'MB', 'GB', 'TB'];
  let v = b / 1024;
  let idx = 0;
  while (v >= 1024 && idx < units.length - 1) { v /= 1024; idx++; }
  return `${v.toFixed(v >= 10 ? 1 : 2)} ${units[idx]}`;
}

let modalEscHandler = null;

export function showModal(html) {
  const root = document.getElementById('modalRoot');
  root.innerHTML = `<div class="modal-card">${html}</div>`;
  root.classList.remove('hidden');
  root.onclick = (e) => { if (e.target === root) closeModal(); };
  if (modalEscHandler) document.removeEventListener('keydown', modalEscHandler);
  modalEscHandler = (e) => {
    if (e.key === 'Escape') {
      e.preventDefault();
      closeModal();
    }
  };
  document.addEventListener('keydown', modalEscHandler);
  return root.querySelector('.modal-card');
}

export function closeModal() {
  const root = document.getElementById('modalRoot');
  root.classList.add('hidden');
  root.innerHTML = '';
  if (modalEscHandler) {
    document.removeEventListener('keydown', modalEscHandler);
    modalEscHandler = null;
  }
}

let routeNavigator = null;

export function registerNavigator(fn) {
  routeNavigator = fn;
}

export function routeHref(path) {
  const clean = String(path || 'nodes').replace(/^#?\/+/, '');
  return '/' + clean;
}

export function syncRoutePath(path, push = false) {
  const clean = routeHref(path);
  const current = window.location.pathname + window.location.search;
  if (current !== clean || window.location.hash) {
    try {
      if (push) window.history.pushState(null, '', clean);
      else window.history.replaceState(null, '', clean);
    } catch {}
  }
}

export function syncHashRoute(path, push = false) {
  syncRoutePath(path, push);
}

export function navigateTo(path) {
  const clean = routeHref(path);
  if (routeNavigator) {
    routeNavigator(clean, true);
  } else {
    window.location.assign(clean);
  }
}

export function summarizeProfilesHealth(profiles) {
  if (!Array.isArray(profiles) || profiles.length === 0) return null;
  let cnLocked = false;
  let highRisk = false;
  let drifted = false;
  let riskScore = 0;
  let googleRegion = '';
  let captcha = false;
  let checked = 0;
  for (const p of profiles) {
    if (!p) continue;
    const st = String(p.state || p.last_state || '').toUpperCase();
    const rs = Number(p.risk_score || p.last_risk_score || 0);
    const gr = String(p.google_region || p.last_google_region || '');
    if (st || rs > 0 || gr) checked++;
    if (st === 'CN_LOCKED' || gr.toUpperCase() === 'CN') cnLocked = true;
    if (st === 'DRIFT' || st === 'DRIFTED') drifted = true;
    if (rs >= 60) highRisk = true;
    if (rs > riskScore) riskScore = rs;
    if (gr && !googleRegion) googleRegion = gr;
    if (p.captcha || p.last_captcha) captcha = true;
  }
  if (!checked) return null;
  return {
    profile_count: profiles.length,
    state: cnLocked ? 'CN_LOCKED' : (highRisk ? 'HIGH_RISK' : (drifted ? 'DRIFT' : 'HEALTHY')),
    cn_locked: cnLocked,
    high_risk: highRisk,
    risk_score: riskScore,
    google_region: googleRegion,
    captcha,
  };
}

export function renderIPHealthBadges(h) {
  if (!h || !h.profile_count) return '';
  const st = String(h.state || '').toUpperCase();
  const out = [];
  if (h.cn_locked || st === 'CN_LOCKED') {
    out.push(`<span class="badge danger" title="检测到 Google 送中/CN 锁定，请前往 IP 养护纠偏">🚨 送中 (${esc(h.google_region || 'CN')})</span>`);
  }
  if (h.high_risk || h.risk_score >= 60) {
    out.push(`<span class="badge warn" title="IP 欺诈风险分偏高">⚠️ 风险 ${h.risk_score}分</span>`);
  }
  if (!h.cn_locked && (st === 'DRIFT' || st === 'DRIFTED')) {
    out.push(`<span class="badge warn" title="Google 归属地与目标地区不一致">🧭 定位偏移${h.google_region ? ' (' + esc(h.google_region) + ')' : ''}</span>`);
  }
  if (h.captcha) {
    out.push(`<span class="badge warn">🧩 触发验证</span>`);
  }
  if (!h.cn_locked && !h.high_risk && st !== 'DRIFT' && st !== 'DRIFTED' && st !== 'UNKNOWN') {
    const regTxt = h.google_region ? ` · ${esc(h.google_region)}` : '';
    const scoreTxt = h.risk_score > 0 ? ` (${h.risk_score}分)` : '';
    out.push(`<span class="badge ok" title="IP 定位健康">✅ IP 正常${regTxt}${scoreTxt}</span>`);
  }
  return out.join('');
}

export function renderListeningPortsPanel(listening, opts = {}) {
  const list = Array.isArray(listening) ? listening : [];
  const rules = Array.isArray(opts.publicPorts) ? opts.publicPorts : [];
  const strictExempt = Array.isArray(opts.strictExemptPorts) ? opts.strictExemptPorts : [];
  const sshPort = Number(opts.sshPort) || 0;
  const takeover = opts.takeover !== false;
  const strictWL = !!opts.strictWhitelist;
  const interactive = !!opts.interactive;

  if (list.length === 0) {
    return `
      <div class="compact-panel">
        <div class="compact-toolbar"><span class="title">本机当前实际监听中的端口 (0)</span></div>
        <div class="muted" style="padding:14px;font-size:12px">节点离线或暂无监听端口信息</div>
      </div>`;
  }

  const pub = [], mesh = [], local = [];
  for (const lp of list) {
    const sc = lp.scope || 'public';
    if (sc === 'local') local.push(lp);
    else if (sc === 'mesh') mesh.push(lp);
    else pub.push(lp);
  }

  const listenFamily = (lp) => {
    const f = String(lp.ip_family || '').toLowerCase();
    if (f === 'ipv4' || f === 'ipv6' || f === 'both') return f;
    const addr = String(lp.addr || '').trim();
    if (!addr || addr === '*' || addr === '::') return 'both';
    return addr.includes(':') ? 'ipv6' : 'ipv4';
  };
  const listenFamilyTag = (fam) => fam === 'ipv4' ? 'v4' : (fam === 'ipv6' ? 'v6' : 'v4+v6');

  const matchRules = (lp, arr) => arr.filter(r => {
    const pMatch = r.proto === 'both' || r.proto === lp.proto;
    const end = r.port_end > r.port ? r.port_end : r.port;
    return pMatch && lp.port >= r.port && lp.port <= end;
  });

  const analyzeRules = (lp, arr) => {
    const matched = matchRules(lp, arr);
    if (matched.length === 0) return null;
    const fam = listenFamily(lp);
    const ruleFam = (r) => {
      const f = String(r.ip_family || '').toLowerCase();
      return (f === 'ipv4' || f === 'ipv6') ? f : 'both';
    };
    const covers = (r, want) => {
      const rf = ruleFam(r);
      return rf === 'both' || rf === want;
    };
    const active = matched.filter(r => fam === 'both' || covers(r, fam));
    if (active.length === 0) return null;
    const dropAll = active.find(r => r.action === 'drop' && (fam !== 'both' || ruleFam(r) === 'both'));
    if (dropAll) return { rule: dropAll, status: 'drop', partialStack: '' };
    const accepts = active.filter(r => r.action !== 'drop');
    if (accepts.length === 0) return { rule: active[0], status: 'drop', partialStack: '' };
    const allowAllIPs = accepts.some(r => !r.allow_ips);
    const hasV4 = accepts.some(r => covers(r, 'ipv4'));
    const hasV6 = accepts.some(r => covers(r, 'ipv6'));
    let partialStack = '';
    if (fam === 'both' && !(hasV4 && hasV6)) {
      partialStack = hasV4 ? 'v4' : (hasV6 ? 'v6' : '');
    }
    return {
      rule: accepts[0],
      status: allowAllIPs ? 'accept' : 'allow_ips',
      partialStack,
    };
  };

  const badgeHtml = (lp, cls) => {
    const fam = listenFamily(lp);
    const famTag = listenFamilyTag(fam);
    const ruleInfo = cls === 'pub' ? analyzeRules(lp, rules) : null;
    const strictInfo = cls === 'pub' ? analyzeRules(lp, strictExempt) : null;
    const isSSH = (sshPort > 0 && lp.proto === 'tcp' && lp.port === sshPort) || (lp.process === 'sshd');
    let tone = cls === 'mesh' ? 'ok' : '';
    let extra = cls === 'mesh' && lp.addr ? ` · ${esc(lp.addr)}` : '';
    let isAllowed = false;
    if (cls === 'pub') {
      if (!takeover) {
        tone = 'warn';
        extra = isSSH ? ' · SSH' : ' · 未接管';
      } else if (strictWL) {
        if (strictInfo && strictInfo.status !== 'drop') {
          tone = strictInfo.partialStack ? 'accent' : 'ok';
          extra = strictInfo.partialStack ? ` · ✓仅${strictInfo.partialStack}任意IP` : ' · ✓任意IP放行';
          isAllowed = true;
        } else if (ruleInfo && ruleInfo.status === 'drop') {
          tone = 'danger';
          extra = ' · ✕已拦截';
        } else if (ruleInfo) {
          tone = 'accent';
          extra = isSSH ? ' · 🛡️SSH仅白名单' : ' · 🛡️仅白名单IP';
          isAllowed = true;
        } else {
          tone = '';
          extra = ' · 🔒未放行';
        }
      } else {
        if (ruleInfo && ruleInfo.status === 'drop') {
          tone = 'danger';
          extra = ' · ✕已拦截';
        } else if (ruleInfo && ruleInfo.status === 'allow_ips') {
          tone = 'accent';
          extra = ruleInfo.partialStack ? ` · 🔒仅${ruleInfo.partialStack}限IP` : ' · 🔒限IP';
          isAllowed = true;
        } else if (ruleInfo) {
          tone = ruleInfo.partialStack ? 'accent' : 'ok';
          extra = ruleInfo.partialStack
            ? ` · ✓仅${ruleInfo.partialStack}放行`
            : (isSSH ? ' · SSH 已放行' : ' · ✓已放行');
          isAllowed = true;
        } else {
          tone = '';
          extra = ' · 🔒未放行';
        }
      }
    }
    const stackSpan = cls === 'pub' ? ` <span style="opacity:.78">[${famTag}]</span>` : '';
    const proc = lp.process ? ` <span style="opacity:.82">${esc(lp.process)}</span>` : '';
    const actionTip = interactive && cls === 'pub'
      ? (isAllowed ? '（点击编辑或限制来源 IP）' : '（当前未放行，点击可快速放行）')
      : '';
    const tip = `${lp.proto}://${lp.addr || '*'}:${lp.port} [${famTag}]${lp.process ? ' · ' + lp.process : ''}${actionTip}`;
    const clickFam = (fam === 'ipv4' || fam === 'ipv6') ? fam : '';
    const clickAttrs = interactive && cls === 'pub'
      ? ` data-lp-proto="${esc(lp.proto)}" data-lp-port="${lp.port}" data-lp-proc="${esc(lp.process || '')}" data-lp-family="${esc(clickFam)}" data-lp-open="${isAllowed ? '1' : '0'}"`
      : '';
    const extraCls = interactive && cls === 'pub' ? ' port-badge-btn' : '';
    return `<span class="badge ${tone} mono${extraCls}"${clickAttrs} title="${esc(tip)}">${esc(lp.proto)}/${lp.port}${stackSpan}${proc}${extra}</span>`;
  };

  const row = (label, desc, items, cls) => `
    <div class="rule-row" style="align-items:flex-start">
      <div class="rule-meta" style="min-width:185px;flex:0 0 205px">
        <div class="rule-name">${label} (${items.length})</div>
        <div class="rule-desc">${desc}</div>
      </div>
      <div style="display:flex;flex-wrap:wrap;gap:6px;flex:1;justify-content:flex-start">
        ${items.length === 0 ? `<span class="muted" style="font-size:11.5px">无</span>` : items.map(lp => badgeHtml(lp, cls)).join('')}
      </div>
    </div>`;

  return `
    <div class="rule-list">
      <div class="compact-toolbar">
        <span class="title">本机当前实际监听中的端口 (${list.length})</span>
        <span class="muted" style="font-size:11.5px">${interactive ? '绿标已放行，灰标未放行；点击任意公网监听端口可一键配置' : '按绑定范围区分公网、私有内网与仅本机回环'}</span>
      </div>
      ${row('🌐 公网监听', '程序绑定在 0.0.0.0 / ::（是否放行由防火墙规则决定）', pub, 'pub')}
      ${row('🕸️ 私有内网', '仅绑定组网内网 IP，公网不可达', mesh, 'mesh')}
      ${row('🔒 仅本机回环', '仅监听 127.0.0.1 / ::1，外网不可达', local, 'local')}
    </div>`;
}


const followUpTimers = new Map();

export function cancelFollowUpRefresh(key) {
  const list = followUpTimers.get(key);
  if (list) {
    list.forEach(id => clearTimeout(id));
    followUpTimers.delete(key);
  }
}

export function cancelAllFollowUpRefreshes() {
  for (const list of followUpTimers.values()) {
    list.forEach(id => clearTimeout(id));
  }
  followUpTimers.clear();
}

export function bindSecretReveal({ button, panel, fetchValue, timeoutSec = 30, idleLabel = '👁', activeLabel = '🙈' }) {
  if (!button || !panel || typeof fetchValue !== 'function') {
    return { hide: () => {} };
  }
  let timer = null;
  let open = false;
  let currentValue = '';
  let leftSec = timeoutSec;

  const stopTimer = () => {
    if (timer) {
      clearInterval(timer);
      timer = null;
    }
  };

  const hide = () => {
    stopTimer();
    open = false;
    currentValue = '';
    if (panel) {
      panel.textContent = '';
      panel.classList.add('hidden');
    }
    if (button) {
      button.disabled = false;
      button.textContent = idleLabel;
      button.title = '查看已保存的密钥';
      button.setAttribute('aria-pressed', 'false');
    }
  };

  const renderOpen = (val) => {
    currentValue = String(val ?? '');
    leftSec = timeoutSec;
    panel.textContent = '';

    const code = document.createElement('code');
    code.className = 'mono secret-reveal-value';
    code.textContent = currentValue;

    const meta = document.createElement('span');
    meta.className = 'secret-reveal-meta';

    const timerEl = document.createElement('span');
    timerEl.className = 'secret-reveal-timer mono';
    timerEl.textContent = `${leftSec}s 后隐藏`;

    const copyBtn = document.createElement('button');
    copyBtn.type = 'button';
    copyBtn.className = 'btn sm';
    copyBtn.textContent = '📋 复制';
    copyBtn.onclick = () => copyText(currentValue);

    meta.appendChild(timerEl);
    meta.appendChild(copyBtn);
    panel.appendChild(code);
    panel.appendChild(meta);
    panel.classList.remove('hidden');

    open = true;
    button.textContent = activeLabel;
    button.title = '隐藏密钥';
    button.setAttribute('aria-pressed', 'true');

    stopTimer();
    timer = setInterval(() => {
      if (!button.isConnected || !panel.isConnected) {
        hide();
        return;
      }
      leftSec -= 1;
      if (leftSec <= 0) {
        hide();
        return;
      }
      timerEl.textContent = `${leftSec}s 后隐藏`;
    }, 1000);
  };

  button.setAttribute('aria-pressed', 'false');
  button.onclick = async () => {
    if (open) {
      hide();
      return;
    }
    button.disabled = true;
    try {
      const val = await fetchValue();
      if (!button.isConnected || !panel.isConnected) {
        return;
      }
      if (!val) {
        toast('未找到已保存的密钥', 'err');
        return;
      }
      renderOpen(val);
    } catch (err) {
      toast((err && err.message) || '读取密钥失败', 'err');
    } finally {
      if (button.isConnected) button.disabled = false;
    }
  };

  return { hide };
}

// scheduleFollowUpRefresh runs gentle staggered refreshes after async node actions
// (OTA update, Caddy install/reload, EasyTier start, firewall apply) so the user never
// has to manually press F5. Automatically pauses if modal is open or user is typing,
// and stops early when fn() returns true (settled).
export function scheduleFollowUpRefresh(key, fn, delays = [1500, 4000, 8500, 14000]) {
  cancelFollowUpRefresh(key);
  let stopped = false;
  const ids = [];
  delays.forEach((ms) => {
    const id = setTimeout(async () => {
      if (stopped || document.hidden) return;
      const modal = document.getElementById('modalRoot');
      if (modal && !modal.classList.contains('hidden')) return;
      const ae = document.activeElement;
      if (ae && ['INPUT', 'TEXTAREA', 'SELECT'].includes(ae.tagName)) return;
      try {
        const done = await fn();
        if (done === true) {
          stopped = true;
          cancelFollowUpRefresh(key);
        }
      } catch {}
    }, ms);
    ids.push(id);
  });
  followUpTimers.set(key, ids);
}
