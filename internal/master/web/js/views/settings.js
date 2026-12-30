import { api, closeModal, esc, scheduleFollowUpRefresh, showModal, syncRoutePath, toast } from '../api.js';
import { renderQRSvg } from '../qrcode.js';
import { applyTheme, getThemeState, MODES, THEMES } from '../themes.js';
import { getWorkModeState, pickDefaultFocusNode, setFocusNode, setWorkMode, WORK_MODES } from '../workmode.js';
import { renderSecurityView } from './security.js';
import { renderBackupsView } from './backups.js';

const VALID_TABS = ['theme', 'account', 'access', 'security', 'backups'];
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
        <div class="page-desc">外观与传输通道策略、版本更新、管理员账号与 2FA、公网访问入口、网站安全防护与自动定时备份</div>
      </div>
    </div>
    <div class="sub-tabs" style="margin-bottom:12px" role="tablist">
      <button class="tab-btn ${activeTab === 'theme' ? 'active' : ''}" data-set-tab="theme">⚙️ 常规与外观</button>
      <button class="tab-btn ${activeTab === 'account' ? 'active' : ''}" data-set-tab="account">🔐 账号与 2FA</button>
      <button class="tab-btn ${activeTab === 'access' ? 'active' : ''}" data-set-tab="access">🌐 公网入口</button>
      <button class="tab-btn ${activeTab === 'security' ? 'active' : ''}" data-set-tab="security">🔒 网站安全防护</button>
      <button class="tab-btn ${activeTab === 'backups' ? 'active' : ''}" data-set-tab="backups">💾 备份中心</button>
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
  else if (activeTab === 'backups') renderBackupsView(body, { embedded: true });
}

const TRANSPORT_MODES = [
  {
    id: 'smart',
    icon: '🧠',
    name: '智能自动',
    shortLabel: '🧠 智能自动',
    badgeClass: 'accent',
    title: '智能自动（按每台机器实时延迟与业务类型自动择优）',
    bullets: [
      '网页 SSH 终端：实时对比每台机器的 WSS 与 EasyTier 延迟，谁更快自动走谁（内置防抖迟滞，不会来回乱跳，也绝不踢断已连上的终端）。',
      '多机网盘与跨机传文件：只要组网健康且未严重绕路，自动走 EasyTier 独立连接池高速传输，避免大文件堵住 WSS 控制通道。',
      '全自动兜底：未开组网的机器（如 WSL、纯探针机）直接走 WSS；任意通道故障或超时后秒级切回备用通道。',
    ],
  },
  {
    id: 'wss_first',
    icon: '🟢',
    name: 'WSS 隧道优先',
    shortLabel: '🟢 WSS 隧道优先',
    badgeClass: 'ok',
    title: 'WSS 隧道优先（固定顺序 · 零配置最稳）',
    bullets: [
      '不论延迟快慢，网页 SSH 终端与多机网盘固定优先走 Agent 主动出站的加密 WSS 专线。',
      '无需开放任何公网端口、不依赖组网，仅在 WSS 断线时自动回退 EasyTier 组网或公网兜底。',
    ],
  },
  {
    id: 'mesh_first',
    icon: '🚀',
    name: 'EasyTier 组网优先',
    shortLabel: '🚀 EasyTier 组网优先',
    badgeClass: 'accent',
    title: 'EasyTier 组网优先（固定顺序 · 优先私网直连）',
    bullets: [
      '不比对延迟快慢，只要机器已加入运行中的 EasyTier 组网，网页 SSH 终端与多机网盘固定优先走组网独立 TCP 直连。',
      '未开组网或组网不可达时，仍会自动无感回退到 WSS 隧道，不会断连（需中枢也加入同一 EasyTier 组网）。',
    ],
  },
];

function normalizeTransportMode(v) {
  if (v === 'smart' || v === 'mesh_first' || v === 'wss_first') return v;
  return 'wss_first';
}

function getTransportModeMeta(id) {
  return TRANSPORT_MODES.find(m => m.id === id) || TRANSPORT_MODES[1];
}

function renderThemeTab(host, rootContainer, settings, authSt) {
  const cur = getThemeState();
  const wm = getWorkModeState();
  const savedTP = normalizeTransportMode(settings.transport_priority);
  let draftTP = savedTP;
  const savedMeta = getTransportModeMeta(savedTP);
  host.innerHTML = `
    <div style="max-width:860px;display:grid;gap:12px">
      <div class="rule-list">
        <div class="compact-toolbar">
          <span class="title">外观、主题与工作区模式</span>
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
        <div class="rule-row">
          <div class="rule-meta">
            <div class="rule-name">工作区操作模式</div>
            <div class="rule-desc">${esc((WORK_MODES.find(x => x.id === wm.workMode) || WORK_MODES[0]).desc)}</div>
          </div>
          <div class="rule-ctrl">
            ${WORK_MODES.map(m => `<button class="btn sm ${wm.workMode === m.id ? 'primary' : ''}" data-set-workmode="${m.id}">${m.id === 'single' ? '🎯 ' : '🌐 '}${esc(m.name)}</button>`).join('')}
          </div>
        </div>
        ${wm.workMode === 'single' ? `
          <div class="rule-row" id="workModeFocusNodeRow">
            <div class="rule-meta">
              <div class="rule-name">当前聚焦机器</div>
              <div class="rule-desc">亦可在左侧边栏顶部随时切换机器；切换后打开各运维模块自动直达该机器</div>
            </div>
            <div class="rule-ctrl">
              <select id="selSettingsFocusNode" class="input sm" style="min-width:220px">
                <option value="">正在加载机器列表...</option>
              </select>
            </div>
          </div>
        ` : ''}
      </div>

      <div class="rule-list" id="transportPriorityBox">
        <div class="compact-toolbar">
          <span class="title">节点传输通道策略（SSH 终端与多机网盘）</span>
          <span class="badge ${savedMeta.badgeClass}" id="tpActiveBadge">当前生效：${esc(savedMeta.shortLabel)}</span>
        </div>
        <div style="padding:12px 14px;display:grid;gap:10px">
          <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px">
            <div style="font-size:12.5px" class="muted">点击下方模式先查看详细说明，确认后再点「保存配置」生效：</div>
            <div class="btn-row" id="tpBtnRow"></div>
          </div>
          <div id="tpPreviewPanel" style="background:var(--ui-surface-2);border:1px solid var(--ui-border);border-radius:var(--ui-radius-sm);padding:10px 12px;font-size:12.5px;line-height:1.65"></div>
          <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px">
            <div id="tpActionHint" style="font-size:12px"></div>
            <div class="btn-row">
              <button class="btn sm" id="btnCancelTransport" style="display:none">撤销选择</button>
              <button class="btn sm" id="btnSaveTransport" disabled>💾 保存配置</button>
            </div>
          </div>
        </div>
      </div>

      <div class="rule-list" id="themeOtaBox">
        <div class="compact-toolbar">
          <span class="title">系统版本与集群更新 (OTA)</span>
          <div class="btn-row">
            <button class="btn sm" id="btnThemeCheckOTA">🔍 检测更新</button>
            <button class="btn sm primary" id="btnThemeUpgradeMaster" style="display:none">🚀 升级中枢</button>
            <button class="btn sm" id="btnThemeRunOTA">⬆️ 更新子机</button>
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

  const paintTransportPreview = () => {
    const btnRow = host.querySelector('#tpBtnRow');
    const previewEl = host.querySelector('#tpPreviewPanel');
    const hintEl = host.querySelector('#tpActionHint');
    const saveBtn = host.querySelector('#btnSaveTransport');
    const cancelBtn = host.querySelector('#btnCancelTransport');
    if (!btnRow || !previewEl || !hintEl || !saveBtn || !cancelBtn) return;

    const curSaved = normalizeTransportMode(settings.transport_priority);
    const meta = getTransportModeMeta(draftTP);
    const dirty = draftTP !== curSaved;

    btnRow.innerHTML = TRANSPORT_MODES.map(m => {
      const selected = m.id === draftTP;
      const isLive = m.id === curSaved;
      return `<button class="btn sm ${selected ? 'primary' : ''}" data-preview-transport="${m.id}">${esc(m.icon)} ${esc(m.name)}${isLive ? ' · 当前' : ''}</button>`;
    }).join('');

    btnRow.querySelectorAll('[data-preview-transport]').forEach(b => {
      b.onclick = () => {
        draftTP = normalizeTransportMode(b.dataset.previewTransport);
        paintTransportPreview();
      };
    });

    previewEl.innerHTML = `
      <div style="font-weight:600;margin-bottom:6px">${esc(meta.icon)} ${esc(meta.title)}</div>
      <ul style="margin:0;padding-left:18px;display:grid;gap:4px">
        ${meta.bullets.map(line => `<li>${esc(line)}</li>`).join('')}
      </ul>
      <div class="muted" style="font-size:11.5px;margin-top:8px">注：5 秒实时探针心跳与防火墙联防控制始终走 WSS 长连接，不受此配置影响。</div>
    `;

    if (dirty) {
      hintEl.innerHTML = `<span class="badge warn">待保存：将切换为「${esc(meta.name)}」</span>`;
      cancelBtn.style.display = '';
      saveBtn.disabled = false;
      saveBtn.className = 'btn sm primary';
    } else {
      hintEl.innerHTML = `<span class="muted">当前正在查看已生效的配置；点击上方其他模式可预览说明</span>`;
      cancelBtn.style.display = 'none';
      saveBtn.disabled = true;
      saveBtn.className = 'btn sm';
    }
  };

  paintTransportPreview();

  const btnCancelTP = host.querySelector('#btnCancelTransport');
  if (btnCancelTP) {
    btnCancelTP.onclick = () => {
      draftTP = normalizeTransportMode(settings.transport_priority);
      paintTransportPreview();
    };
  }
  const btnSaveTP = host.querySelector('#btnSaveTransport');
  if (btnSaveTP) {
    btnSaveTP.onclick = async () => {
      const curSaved = normalizeTransportMode(settings.transport_priority);
      if (draftTP === curSaved) return;
      btnSaveTP.disabled = true;
      btnSaveTP.textContent = '⏳ 保存中...';
      try {
        await api('/api/settings', { method: 'PUT', json: { transport_priority: draftTP } });
        settings.transport_priority = draftTP;
        const m = getTransportModeMeta(draftTP);
        toast(`传输通道策略已保存并生效：${m.shortLabel}`, 'ok');
        paintSettingsView(rootContainer, settings, authSt);
      } catch (err) {
        toast(err.message || '保存配置失败', 'err');
        btnSaveTP.textContent = '💾 保存配置';
        paintTransportPreview();
      }
    };
  }
  host.querySelectorAll('[data-set-workmode]').forEach(b => {
    b.onclick = async () => {
      const targetMode = b.dataset.setWorkmode;
      if (targetMode === 'single') {
        try {
          const nodesRaw = await api('/api/nodes');
          const agentNodes = Array.isArray(nodesRaw) ? nodesRaw.filter(n => n && n.node_type !== 'proxy') : [];
          const curSt = getWorkModeState();
          const existing = agentNodes.find(n => n.id === curSt.focusNode);
          if (!existing && agentNodes.length > 0) {
            const def = pickDefaultFocusNode(agentNodes);
            if (def) setFocusNode(def.id, { alias: def.alias || def.id, persistServer: true, silent: true });
          } else if (existing) {
            setFocusNode(existing.id, { alias: existing.alias || existing.id, persistServer: false, silent: true });
          }
        } catch {}
      }
      setWorkMode(targetMode, { persistServer: true });
      toast(
        targetMode === 'single'
          ? '已切换为「单机聚焦」模式：可在侧边栏顶部随时切换机器，打开各模块将自动直达该机器'
          : '已切换为「集群视图」模式：恢复默认全网多机总览',
        'ok'
      );
      paintSettingsView(rootContainer, settings, authSt);
    };
  });

  const focusSel = host.querySelector('#selSettingsFocusNode');
  if (focusSel) {
    api('/api/nodes').then(nodesRaw => {
      const agentNodes = Array.isArray(nodesRaw) ? nodesRaw.filter(n => n && n.node_type !== 'proxy') : [];
      if (!agentNodes.length) {
        focusSel.innerHTML = `<option value="">暂无可用服务器节点</option>`;
        return;
      }
      const st = getWorkModeState();
      let activeId = st.focusNode;
      if (!agentNodes.some(n => n.id === activeId)) {
        const def = pickDefaultFocusNode(agentNodes);
        if (def) {
          activeId = def.id;
          setFocusNode(def.id, { alias: def.alias || def.id, persistServer: true });
        }
      }
      focusSel.innerHTML = agentNodes.map(n => {
        const dot = n.status === 'online' ? '🟢' : (n.status === 'pending' ? '🟡' : '🔴');
        const ip = n.public_ipv4 || n.public_ipv6 || '';
        const label = `${dot} ${n.alias || n.id}${ip ? ' (' + ip + ')' : ''}`;
        return `<option value="${esc(n.id)}" ${n.id === activeId ? 'selected' : ''}>${esc(label)}</option>`;
      }).join('');
      focusSel.onchange = () => {
        const picked = agentNodes.find(n => n.id === focusSel.value);
        if (picked) {
          setFocusNode(picked.id, { alias: picked.alias || picked.id, persistServer: true });
          toast(`当前聚焦机器已切换为「${picked.alias || picked.id}」`, 'ok');
        }
      };
    }).catch(() => {
      focusSel.innerHTML = `<option value="">加载机器列表失败</option>`;
    });
  }

  const paintOTAStatus = (st) => {
    const el = host.querySelector('#themeOtaStatus');
    const runBtn = host.querySelector('#btnThemeRunOTA');
    const masterBtn = host.querySelector('#btnThemeUpgradeMaster');
    if (!el || !st) return;
    const online = st.online_agents || 0;
    const rels = Object.entries(st.releases || {}).filter(([, r]) => r && r.available).map(([arch, r]) => `${arch}:${String(r.short_sha || r.sha256 || '').slice(0, 8)}`).join(' · ');
    const onlineList = Object.values(st.nodes || {}).filter(n => n && n.status === 'online');
    const updatingNames = onlineList.filter(n => n.updating).map(n => n.alias || n.node_id);
    const outdatedNames = onlineList.filter(n => n.update_available && !n.updating).map(n => n.alias || n.node_id);
    const outdated = outdatedNames.length;
    const masterAvail = !!st.master_update_available;
    const masterLatest = st.master_latest_version || '';
    const masterTag = st.master_latest_tag || (masterLatest ? `v${masterLatest}` : '');
    const masterErr = st.master_check_error || '';

    if (masterBtn) {
      if (masterAvail && masterTag) {
        masterBtn.style.display = '';
        masterBtn.textContent = st.master_upgrading ? '⏳ 升级中枢中...' : `🚀 升级中枢 (${masterTag})`;
        masterBtn.disabled = !!st.master_upgrading;
      } else {
        masterBtn.style.display = 'none';
      }
    }
    if (runBtn) {
      runBtn.textContent = outdated > 0 ? `⬆️ 更新子机 (${outdated})` : '⬆️ 更新子机';
      runBtn.className = outdated > 0 && !masterAvail ? 'btn sm primary' : 'btn sm';
    }
    const summaryClass = outdated > 0 ? 'warn' : (updatingNames.length > 0 ? 'accent' : 'ok');
    const summaryText = outdated > 0
      ? `发现 ${outdated} 台在线子机可更新`
      : (updatingNames.length > 0 ? `正在更新 ${updatingNames.length} 台子机` : `在线 ${online} 台子机均为最新`);
    let masterBadge = '';
    if (masterAvail && masterTag) {
      const linkHtml = st.master_release_url
        ? `<a href="${esc(st.master_release_url)}" target="_blank" rel="noopener noreferrer" style="color:inherit;text-decoration:underline">${esc(masterTag)}</a>`
        : esc(masterTag);
      masterBadge = `<span class="badge warn">发现中枢新版本 ${linkHtml}</span>`;
    } else if (masterLatest) {
      masterBadge = `<span class="badge ok">中枢已是最新 (${esc(masterTag)})</span>`;
    } else if (masterErr) {
      masterBadge = `<span class="badge" title="${esc(masterErr)}">中枢远程检查失败</span>`;
    }
    el.className = '';
    el.innerHTML = `
      <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
        <span class="badge accent">中枢 v${esc(st.master_version || '1.0.0')}</span>
        ${masterBadge}
        <span class="badge ${summaryClass}">${summaryText}</span>
        ${rels ? `<span class="mono muted" style="font-size:11px">分发包 ${esc(rels)}</span>` : `<span class="badge warn">未检测到分发包</span>`}
      </div>
      ${masterErr ? `<div class="muted" style="font-size:11.5px;margin-top:6px">⚠️ 中枢远程版本检测：${esc(masterErr)}</div>` : ''}
      ${updatingNames.length ? `<div class="muted" style="font-size:11.5px;margin-top:6px">⏳ 更新中：${updatingNames.map(n => `<span class="badge accent" style="margin-right:4px">${esc(n)}</span>`).join('')}</div>` : ''}
      ${outdatedNames.length ? `<div class="muted" style="font-size:11.5px;margin-top:6px">待更新：${outdatedNames.map(n => `<span class="badge warn" style="margin-right:4px">${esc(n)}</span>`).join('')}</div>` : ''}
    `;
  };

  const checkOTA = async (showToast, forceRemote = false) => {
    const btn = host.querySelector('#btnThemeCheckOTA');
    if (btn) { btn.disabled = true; btn.textContent = '⏳ 检测中...'; }
    try {
      cachedOTA = await api(forceRemote ? '/api/ota/status?check_remote=1' : '/api/ota/status');
      paintOTAStatus(cachedOTA);
      if (showToast) {
        const n = cachedOTA.outdated_count || 0;
        const mAvail = !!cachedOTA.master_update_available;
        const mTag = cachedOTA.master_latest_tag || '';
        const mErr = cachedOTA.master_check_error || '';
        if (mAvail && n > 0) {
          toast(`发现中枢新版本 ${mTag}，且有 ${n} 台在线子机可更新`, 'warn');
        } else if (mAvail) {
          toast(`发现中枢新版本 ${mTag}（当前 v${cachedOTA.master_version || ''}），可点击「升级中枢」一键更新`, 'warn');
        } else if (n > 0) {
          toast(`中枢已是最新，检测到 ${n} 台在线子机有新版本可更新`, 'warn');
        } else if (mErr) {
          toast(`在线子机均为最新；中枢远程检测失败：${mErr}`, 'warn');
        } else {
          toast(`中枢（v${cachedOTA.master_version || ''}）与全部在线子机均为最新版本`, 'ok');
        }
      }
    } catch (e) {
      const el = host.querySelector('#themeOtaStatus');
      if (el) el.textContent = `检测失败：${e.message}`;
    } finally {
      if (btn) { btn.disabled = false; btn.textContent = '🔍 检测更新'; }
    }
  };

  host.querySelector('#btnThemeCheckOTA').onclick = () => checkOTA(true, true);
  host.querySelector('#btnThemeUpgradeMaster').onclick = async () => {
    const tag = (cachedOTA && cachedOTA.master_latest_tag) || '';
    const prevVer = (cachedOTA && cachedOTA.master_version) || '';
    if (!confirm(`确认将中枢在线升级至 ${tag || '最新版本'}？\n升级将自动校验 SHA256、更新子机分发包并重启中枢服务（约 5~15 秒后自动恢复）。`)) return;
    const btn = host.querySelector('#btnThemeUpgradeMaster');
    if (btn) { btn.disabled = true; btn.textContent = '⏳ 正在下载并升级...'; }
    try {
      const res = await api('/api/ota/master-upgrade', { method: 'POST', json: tag ? { tag } : {} });
      toast(`✓ 中枢已安装 ${res.target_tag || tag}，正在重启生效，稍后自动刷新...`, 'ok');
      scheduleFollowUpRefresh('settings-master-upgrade', async () => {
        try {
          const st = await api('/api/ota/status', { skipNavAbort: true, timeoutMs: 4000 });
          if (st && st.master_version && st.master_version !== prevVer) {
            toast(`✓ 中枢已成功升级至 v${st.master_version}，正在刷新页面...`, 'ok');
            setTimeout(() => window.location.reload(), 600);
            return true;
          }
        } catch {}
        return false;
      }, [1500, 3000, 4800, 7000, 9500, 12500, 16000, 20000, 26000]);
    } catch (e) {
      toast(`中枢升级失败：${e.message}`, 'err');
      if (btn) { btn.disabled = false; btn.textContent = tag ? `🚀 升级中枢 (${tag})` : '🚀 升级中枢'; }
    }
  };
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
        <div class="rule-ctrl"><input id="setWebPass" type="text" class="input masked-secret" style="width:260px;height:30px;padding:4px 10px" autocomplete="off" spellcheck="false" data-lpignore="true" data-1p-ignore="true" placeholder="输入新密码（至少 4 位）"></div>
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
      if (res && res.token) { try { localStorage.setItem('omnipulse_token', res.token); } catch {} }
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
          if (out && out.token) { try { localStorage.setItem('omnipulse_token', out.token); } catch {} }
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
