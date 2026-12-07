import { api, closeModal, esc, scheduleFollowUpRefresh, showModal, syncRoutePath, toast } from '../api.js?v=64';
import { renderQRSvg } from '../qrcode.js?v=64';
import { applyTheme, getThemeState, MODES, THEMES } from '../themes.js?v=64';
import { renderSecurityView } from './security.js?v=64';

const VALID_TABS = ['theme', 'account', 'access', 'security'];
let activeTab = 'theme';
let cachedOTA = null;

export function setSettingsSection(section) {
  const s = String(section || '').trim().toLowerCase();
  if (s === 'ota') { activeTab = 'theme'; return; }
  if (VALID_TABS.includes(s)) { activeTab = s; return; }
  if (!s) activeTab = 'theme';
}

export async function renderSettingsView(container) {
  if (activeTab !== 'security') {
    syncRoutePath(activeTab === 'theme' ? 'settings' : `settings/${activeTab}`);
  }
  const [settings, authSt] = await Promise.all([
    api('/api/settings'),
    api('/api/auth/status'),
  ]);
  paintSettingsView(container, settings, authSt);
}

function paintSettingsView(container, settings, authSt) {
  container.innerHTML = `
    <div class="page-head" style="margin-bottom:10px">
      <div>
        <div class="page-title">系统设置</div>
        <div class="page-desc">外观与版本更新、管理员账号与 2FA、公网访问入口与网站自身安全防护</div>
      </div>
    </div>
    <div class="sub-tabs" style="margin-bottom:12px" role="tablist">
      <button class="tab-btn ${activeTab === 'theme' ? 'active' : ''}" data-set-tab="theme">🎨 外观与主题</button>
      <button class="tab-btn ${activeTab === 'account' ? 'active' : ''}" data-set-tab="account">🔐 账号与 2FA</button>
      <button class="tab-btn ${activeTab === 'access' ? 'active' : ''}" data-set-tab="access">🌐 公网入口</button>
      <button class="tab-btn ${activeTab === 'security' ? 'active' : ''}" data-set-tab="security">🔒 网站安全防护</button>
    </div>
    <div id="settingsTabBody"></div>
  `;
  container.querySelectorAll('[data-set-tab]').forEach(btn => {
    btn.onclick = () => {
      activeTab = btn.dataset.setTab;
      syncRoutePath(activeTab === 'theme' ? 'settings' : `settings/${activeTab}`, true);
      paintSettingsView(container, settings, authSt);
    };
  });
  const body = container.querySelector('#settingsTabBody');
  if (activeTab === 'theme') renderThemeTab(body, container, settings, authSt);
  else if (activeTab === 'account') renderAccountTab(body, container, settings, authSt);
  else if (activeTab === 'access') renderAccessTab(body, container, settings);
  else if (activeTab === 'security') renderSecurityView(body, { embedded: true });
}

function renderThemeTab(host, rootContainer, settings, authSt) {
  const cur = getThemeState();
  host.innerHTML = `
    <div style="max-width:860px;display:grid;gap:12px">
      <div class="rule-list">
        <div class="compact-toolbar">
          <span class="title">外观与主题配色</span>
          <span class="badge ok">全站含嵌入模块同步</span>
        </div>
        <div class="rule-row">
          <div class="rule-meta"><div class="rule-name">主题配色方案</div><div class="rule-desc">同步至网盘、IP 养护、SSH 终端等所有页面</div></div>
          <div class="rule-ctrl">
            ${THEMES.map(t => `<button class="btn sm ${cur.theme === t.id ? 'primary' : ''}" data-set-theme="${t.id}"><span style="width:10px;height:10px;border-radius:50%;background:${t.color};display:inline-block"></span>${esc(t.name)}</button>`).join('')}
          </div>
        </div>
        <div class="rule-row">
          <div class="rule-meta"><div class="rule-name">明暗外观模式</div><div class="rule-desc">跟随系统或手动固定深色/浅色</div></div>
          <div class="rule-ctrl">
            ${MODES.map(m => `<button class="btn sm ${cur.mode === m.id ? 'primary' : ''}" data-set-mode="${m.id}">${esc(m.name)}</button>`).join('')}
          </div>
        </div>
      </div>

      <div class="rule-list" id="themeOtaBox">
        <div class="compact-toolbar">
          <span class="title">系统版本与集群更新 (OTA)</span>
          <div class="btn-row">
            <button class="btn sm" id="btnThemeCheckOTA">🔍 检测更新</button>
            <button class="btn sm primary" id="btnThemeRunOTA">⬆️ 更新</button>
          </div>
        </div>
        <div id="themeOtaStatus" style="padding:10px 14px;font-size:12.5px" class="muted">正在检测中枢版本与在线子机构建指纹...</div>
      </div>
    </div>
  `;
  host.querySelectorAll('[data-set-theme]').forEach(b => {
    b.onclick = () => { applyTheme(b.dataset.setTheme, getThemeState().mode, true); paintSettingsView(rootContainer, settings, authSt); };
  });
  host.querySelectorAll('[data-set-mode]').forEach(b => {
    b.onclick = () => { applyTheme(getThemeState().theme, b.dataset.setMode, true); paintSettingsView(rootContainer, settings, authSt); };
  });

  const paintOTAStatus = (st) => {
    const el = host.querySelector('#themeOtaStatus');
    const runBtn = host.querySelector('#btnThemeRunOTA');
    if (!el || !st) return;
    const online = st.online_agents || 0;
    const rels = Object.entries(st.releases || {}).filter(([, r]) => r && r.available).map(([arch, r]) => `${arch}:${String(r.short_sha || r.sha256 || '').slice(0, 8)}`).join(' · ');
    const onlineList = Object.values(st.nodes || {}).filter(n => n && n.status === 'online');
    const updatingNames = onlineList.filter(n => n.updating).map(n => n.alias || n.node_id);
    const outdatedNames = onlineList.filter(n => n.update_available && !n.updating).map(n => n.alias || n.node_id);
    const outdated = outdatedNames.length;
    if (runBtn) runBtn.textContent = outdated > 0 ? `⬆️ 更新 (${outdated})` : '⬆️ 更新';
    const summaryClass = outdated > 0 ? 'warn' : (updatingNames.length > 0 ? 'accent' : 'ok');
    const summaryText = outdated > 0
      ? `发现 ${outdated} 台在线子机可更新`
      : (updatingNames.length > 0 ? `正在更新 ${updatingNames.length} 台子机` : `在线 ${online} 台子机均为最新`);
    el.className = '';
    el.innerHTML = `
      <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
        <span class="badge accent">中枢 v${esc(st.master_version || '1.0.0')}</span>
        <span class="badge ${summaryClass}">${summaryText}</span>
        ${rels ? `<span class="mono muted" style="font-size:11px">分发包 ${esc(rels)}</span>` : `<span class="badge warn">未检测到分发包</span>`}
      </div>
      ${updatingNames.length ? `<div class="muted" style="font-size:11.5px;margin-top:6px">⏳ 更新中：${updatingNames.map(n => `<span class="badge accent" style="margin-right:4px">${esc(n)}</span>`).join('')}</div>` : ''}
      ${outdatedNames.length ? `<div class="muted" style="font-size:11.5px;margin-top:6px">待更新：${outdatedNames.map(n => `<span class="badge warn" style="margin-right:4px">${esc(n)}</span>`).join('')}</div>` : ''}
    `;
  };

  const checkOTA = async (showToast) => {
    const btn = host.querySelector('#btnThemeCheckOTA');
    if (btn) { btn.disabled = true; btn.textContent = '⏳ 检测中...'; }
    try {
      cachedOTA = await api('/api/ota/status');
      paintOTAStatus(cachedOTA);
      if (showToast) {
        const n = cachedOTA.outdated_count || 0;
        toast(n > 0 ? `检测到 ${n} 台在线子机有新版本可更新` : '当前全部在线子机均为最新版本', n > 0 ? 'warn' : 'ok');
      }
    } catch (e) {
      const el = host.querySelector('#themeOtaStatus');
      if (el) el.textContent = `检测失败：${e.message}`;
    } finally {
      if (btn) { btn.disabled = false; btn.textContent = '🔍 检测更新'; }
    }
  };

  host.querySelector('#btnThemeCheckOTA').onclick = () => checkOTA(true);
  host.querySelector('#btnThemeRunOTA').onclick = async () => {
    const outdated = Object.values((cachedOTA && cachedOTA.nodes) || {}).filter(n => n && n.update_available && n.status === 'online').map(n => n.node_id);
    if (outdated.length === 0 && !confirm('当前所有在线子机指纹均已最新，仍要向全部在线子机重新派发更新吗？')) return;
    try {
      const res = await api('/api/ota/update', { method: 'POST', json: {} });
      toast(`已向 ${res.sent || 0} 台在线子机派发更新，正在自动追踪更新进度...`, 'ok');
      checkOTA(false);
      scheduleFollowUpRefresh('settings-ota', async () => {
        await checkOTA(false);
        const stillUpdating = Object.values((cachedOTA && cachedOTA.nodes) || {}).some(n => n && n.updating);
        if (cachedOTA && (cachedOTA.outdated_count || 0) === 0 && !stillUpdating) {
          toast('✓ 全部在线子机已更新至最新版本', 'ok');
          return true;
        }
        return false;
      }, [2500, 5500, 9500, 14500, 21000]);
    } catch (e) { toast(e.message, 'err'); }
  };
  if (cachedOTA) paintOTAStatus(cachedOTA);
  checkOTA(false);
}

function renderAccountTab(host, rootContainer, settings, authSt) {
  host.innerHTML = `
    <div class="rule-list" style="max-width:780px">
      <div class="compact-toolbar">
        <span class="title">管理员账号密码与 2FA 两步验证</span>
        <span class="badge ${authSt.totp_enabled ? 'ok' : 'warn'}">${authSt.totp_enabled ? '✓ 2FA 已开启' : '2FA 未开启'}</span>
      </div>
      <div class="rule-row">
        <div class="rule-meta"><div class="rule-name">管理员账号</div><div class="rule-desc">登录控制台及 WebDAV 主账号名</div></div>
        <div class="rule-ctrl"><input id="setWebUser" class="input" style="width:260px;height:30px;padding:4px 10px" value="${esc(settings.web_username || 'admin')}"></div>
      </div>
      <div class="rule-row">
        <div class="rule-meta"><div class="rule-name">修改登录密码</div><div class="rule-desc">留空不改；修改后会自动轮换 Session Epoch 使旧设备失效</div></div>
        <div class="rule-ctrl"><input id="setWebPass" type="password" class="input" style="width:260px;height:30px;padding:4px 10px" autocomplete="new-password" placeholder="输入新密码（至少 4 位）"></div>
      </div>
      <div class="rule-row">
        <div class="rule-meta"><div class="rule-name">两步验证 (TOTP 2FA)</div><div class="rule-desc">登录时校验 6 位动态码，支持一次性恢复码</div></div>
        <div class="rule-ctrl">
          ${authSt.totp_enabled
            ? `<button id="btnDisable2FA" class="btn sm danger">关闭 2FA</button>`
            : `<button id="btnSetup2FA" class="btn sm">🔐 绑定 2FA 验证器</button>`}
          <button id="btnSaveAccount" class="btn sm primary">💾 保存账号密码</button>
        </div>
      </div>
    </div>
  `;

  host.querySelector('#btnSaveAccount').onclick = async () => {
    try {
      const res = await api('/api/settings', {
        method: 'PUT',
        json: { web_username: host.querySelector('#setWebUser').value.trim(), web_password: host.querySelector('#setWebPass').value },
      });
      if (res && res.token) { try { localStorage.setItem('omnipulse_token', res.token); localStorage.setItem('geopulse_session', res.token); } catch {} }
      toast('管理员账号密码已保存', 'ok');
      renderSettingsView(rootContainer);
    } catch (err) { toast(err.message, 'err'); }
  };

  const btnSetup2FA = host.querySelector('#btnSetup2FA');
  if (btnSetup2FA) {
    btnSetup2FA.onclick = async () => {
      const res = await api('/api/settings/2fa/setup', { method: 'POST' });
      const card = showModal(`
        <h3>绑定 2FA 两步验证器</h3>
        <div style="display:flex;justify-content:center"><div class="qr-box">${renderQRSvg(res.otpauth_uri, 168)}</div></div>
        <div class="code-box">密钥：${esc(res.secret)}</div>
        <div class="form-row"><label>输入验证器显示的 6 位数字确认</label><input id="totpConfirmCode" class="input mono" placeholder="000000"></div>
        <div class="btn-row" style="justify-content:flex-end"><button class="btn" id="tCancel">取消</button><button class="btn primary" id="tConfirm">确认启用</button></div>
      `);
      card.querySelector('#tCancel').onclick = closeModal;
      card.querySelector('#tConfirm').onclick = async () => {
        try {
          const out = await api('/api/settings/2fa/confirm', { method: 'POST', json: { code: card.querySelector('#totpConfirmCode').value.trim() } });
          closeModal();
          showModal(`
            <h3>2FA 已启用 — 请妥善保存一次性恢复码</h3>
            <div class="code-box">${esc((out.recovery_codes || []).join('\n'))}</div>
            <div class="btn-row" style="justify-content:flex-end"><button class="btn primary" id="rcDone">我已保存</button></div>
          `).querySelector('#rcDone').onclick = () => { closeModal(); renderSettingsView(rootContainer); };
        } catch (err) { toast(err.message, 'err'); }
      };
    };
  }

  const btnDis2FA = host.querySelector('#btnDisable2FA');
  if (btnDis2FA) {
    btnDis2FA.onclick = () => {
      const card = showModal(`
        <h3>关闭 2FA 两步验证（安全二次确认）</h3>
        <div class="muted" style="font-size:12px;margin-bottom:10px">需要验证当前管理员密码及有效 2FA 动态码。</div>
        <div class="form-row"><label>当前管理员密码</label><input id="dis2faPass" type="password" class="input" autocomplete="current-password"></div>
        <div class="form-row"><label>当前 6 位 2FA 验证码（或恢复码）</label><input id="dis2faCode" class="input mono" placeholder="000000"></div>
        <div class="btn-row" style="justify-content:flex-end"><button class="btn" id="disCancel">取消</button><button class="btn danger" id="disConfirm">确认关闭 2FA</button></div>
      `);
      card.querySelector('#disCancel').onclick = closeModal;
      card.querySelector('#disConfirm').onclick = async () => {
        try {
          const out = await api('/api/settings/2fa/disable', { method: 'POST', json: { password: card.querySelector('#dis2faPass').value, code: card.querySelector('#dis2faCode').value.trim() } });
          if (out && out.token) { try { localStorage.setItem('omnipulse_token', out.token); localStorage.setItem('geopulse_session', out.token); } catch {} }
          closeModal();
          toast('2FA 已关闭并刷新当前会话', 'ok');
          renderSettingsView(rootContainer);
        } catch (err) { toast(err.message, 'err'); }
      };
    };
  }
}

function renderAccessTab(host, rootContainer, settings) {
  host.innerHTML = `
    <div class="rule-list" style="max-width:780px">
      <div class="compact-toolbar">
        <span class="title">公网访问入口与隐身模式</span>
        <span class="badge ${settings.web_enabled !== false ? 'ok' : 'warn'}">${settings.web_enabled !== false ? 'Web 控制台已开启' : '隐身模式 (404)'}</span>
      </div>
      <div class="rule-row">
        <div class="rule-meta">
          <div class="rule-name">对外访问基准 URL</div>
          <div class="rule-desc">用于一键安装命令、代理订阅与分享外链；留空自动探测：<span class="mono">${esc(settings.auto_public_base || settings.listen || '-')}</span></div>
        </div>
        <div class="rule-ctrl">
          <input id="setPublicURL" class="input mono" style="width:280px;height:30px;padding:4px 10px" value="${esc(settings.public_url || '')}" placeholder="https://panel.example.com">
        </div>
      </div>
      <div class="rule-row">
        <div class="rule-meta">
          <div class="rule-name">启用 Web 控制台</div>
          <div class="rule-desc">关闭后 Web 与管理 API 立即返回 404 隐身，仅保留 Bot 与 Agent 通道</div>
        </div>
        <div class="rule-ctrl">
          <label class="inline-field" style="cursor:pointer"><input type="checkbox" id="setWebEnabled" ${settings.web_enabled !== false ? 'checked' : ''}> 开启 Web</label>
          <button id="btnSaveAccess" class="btn sm primary">💾 保存</button>
        </div>
      </div>
    </div>
  `;

  host.querySelector('#btnSaveAccess').onclick = async () => {
    const webOn = host.querySelector('#setWebEnabled').checked;
    if (!webOn && !confirm('关闭 Web 控制台后当前网页将立刻返回 404，需通过 Telegram Bot (/web on) 或改配置文件重新打开，确定关闭吗？')) {
      host.querySelector('#setWebEnabled').checked = true;
      return;
    }
    try {
      await api('/api/settings', { method: 'PUT', json: { public_url: host.querySelector('#setPublicURL').value.trim(), web_enabled: webOn } });
      toast('公网入口设置已保存', 'ok');
      renderSettingsView(rootContainer);
    } catch (err) { toast(err.message, 'err'); }
  };
}
