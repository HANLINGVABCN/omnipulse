import { api, copyText, esc, syncRoutePath, toast } from '../api.js?v=81';
import { broadcastThemeToEmbeds } from '../themes.js?v=80';

let termPane = null;
let termSubTab = 'workspace'; // 'workspace' | 'settings'
let spMounted = false;
let pendingSSH = null;

export function setTerminalSubTab(tab) {
  termSubTab = tab === 'settings' ? 'settings' : 'workspace';
}

export function setPendingSSHOpen(opts) {
  pendingSSH = opts || null;
}

export function resetTerminalPane() {
  spMounted = false;
  termSubTab = 'workspace';
  pendingSSH = null;
  if (termPane) termPane.innerHTML = '';
}

export function dispatchOpenSSHToFrame() {
  if (!pendingSSH || !termPane) return;
  const fr = termPane.querySelector('iframe[data-embed-frame="shellpilot"]');
  if (!fr || !fr.contentWindow) return;
  try {
    fr.contentWindow.postMessage({
      type: 'omnipulse-open-ssh',
      hostId: pendingSSH.openHostId || '',
      hostName: pendingSSH.openHostName || '',
    }, window.location.origin);
    pendingSSH = null;
  } catch {}
}

export async function renderTerminalPane(container) {
  termPane = container;
  if (!spMounted) {
    spMounted = true;
    container.innerHTML = `
      <div class="term-subbar" style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;padding:6px 14px;background:var(--ui-surface);border-bottom:1px solid var(--ui-border);flex-shrink:0">
        <div style="display:flex;align-items:center;gap:6px">
          <button class="tab-btn active" data-term-tab="workspace">💻 SSH 工作台</button>
          <button class="tab-btn" data-term-tab="settings">⚙️ SSH 引擎与密钥设置</button>
        </div>
        <div style="display:flex;align-items:center;gap:8px" id="termQuickStatus">
          <span class="badge muted" id="termStatusPill">SSH 引擎加载中...</span>
          <button class="btn sm" id="btnTermQuickSync">↻ 同步托管主机</button>
        </div>
      </div>
      <div id="termWorkspaceWrap" style="flex:1;min-height:0;display:flex;flex-direction:column"></div>
      <div id="termSettingsWrap" class="hidden" style="flex:1;min-height:0;overflow-y:auto;padding:18px 22px"></div>
    `;

    const wsWrap = container.querySelector('#termWorkspaceWrap');
    const fr = document.createElement('iframe');
    fr.className = 'embed-frame';
    fr.setAttribute('data-embed-frame', 'shellpilot');
    fr.allow = 'clipboard-read; clipboard-write';
    fr.src = '/embed/shellpilot/';
    fr.onload = () => {
      broadcastThemeToEmbeds(fr.contentWindow);
      dispatchOpenSSHToFrame();
    };
    wsWrap.appendChild(fr);

    container.querySelectorAll('[data-term-tab]').forEach(btn => {
      btn.onclick = () => {
        termSubTab = btn.dataset.termTab;
        applyTerminalTabState(true);
      };
    });
    container.querySelector('#btnTermQuickSync').onclick = async () => {
      try {
        const res = await api('/api/integrations/shellpilot/sync', { method: 'POST' });
        toast(`已触发 ${res.queued || 0} 台主机同步`, 'ok');
        refreshTermQuickBadge();
        if (termSubTab === 'settings') renderTerminalSettingsPanel();
      } catch (e) { toast(e.message, 'err'); }
    };
  } else {
    dispatchOpenSSHToFrame();
  }

  refreshTermQuickBadge();
  await applyTerminalTabState(false);
}

async function refreshTermQuickBadge() {
  if (!termPane) return;
  const pill = termPane.querySelector('#termStatusPill');
  if (!pill) return;
  try {
    const [spCfg, spManaged] = await Promise.all([
      api('/api/integrations/shellpilot').catch(() => ({})),
      api('/api/integrations/shellpilot/managed-ids').catch(() => ({ managed: {} })),
    ]);
    const eng = spCfg.engine || {};
    const mode = spCfg.mode || (eng.running ? 'embedded' : 'external');
    const cnt = Object.keys((spManaged && spManaged.managed) || {}).length;
    const ok = mode === 'embedded' ? !!eng.running : !!spCfg.enabled;
    pill.className = `badge ${ok ? 'ok' : 'warn'}`;
    pill.textContent = `${mode === 'embedded' ? (eng.running ? '内置引擎运行中' : '内置引擎未启动') : '外部模式'} · ${cnt} 台托管`;
  } catch {}
}

async function applyTerminalTabState(pushUrl) {
  if (!termPane) return;
  const wsWrap = termPane.querySelector('#termWorkspaceWrap');
  const setWrap = termPane.querySelector('#termSettingsWrap');
  termPane.querySelectorAll('[data-term-tab]').forEach(btn => {
    btn.classList.toggle('active', btn.dataset.termTab === termSubTab);
  });
  wsWrap.classList.toggle('hidden', termSubTab !== 'workspace');
  setWrap.classList.toggle('hidden', termSubTab !== 'settings');
  if (pushUrl) {
    syncRoutePath(termSubTab === 'settings' ? 'terminal/settings' : 'terminal', true);
  }
  if (termSubTab === 'settings') {
    await renderTerminalSettingsPanel();
  }
}

async function renderTerminalSettingsPanel() {
  if (!termPane) return;
  const host = termPane.querySelector('#termSettingsWrap');
  host.innerHTML = `<div class="muted" style="padding:16px">正在加载 SSH 引擎与密钥配置...</div>`;

  const [spCfg, spManaged, sshPub] = await Promise.all([
    api('/api/integrations/shellpilot').catch(() => ({})),
    api('/api/integrations/shellpilot/managed-ids').catch(() => ({ managed: {} })),
    api('/api/ssh/pubkey').catch(() => ({ public_key: '' })),
  ]);

  const managedCount = Object.keys((spManaged && spManaged.managed) || {}).length;
  const spEng = spCfg.engine || {};
  const spMCPUrl = spEng.mcp_prefix ? `${window.location.origin}${spEng.mcp_mount || '/shellpilot'}/${spEng.mcp_prefix}/mcp` : '';

  host.innerHTML = `
    <div style="max-width:1100px;margin:0 auto;display:grid;gap:16px">
      <div class="page-head" style="margin-bottom:0">
        <div>
          <div class="page-title">SSH 引擎与免密公钥</div>
          <div class="page-desc">内置 SSH 终端自动通过 Agent 加密专线免密连接所有托管节点（不额外开放任何公网端口）</div>
        </div>
        <button class="btn sm" id="btnBackToWS">← 返回终端工作台</button>
      </div>

      <div class="form-grid">
        <div class="card">
          <div class="card-head">
            <div class="card-title">内置 SSH 终端引擎</div>
            <div class="btn-row">
              <span class="badge accent">${managedCount} 台托管主机</span>
              <span class="badge ${spEng.running ? 'ok' : 'warn'}">${spEng.running ? '● 运行中' : '未启动'}</span>
            </div>
          </div>
          <div class="muted" style="font-size:12px;margin-bottom:10px">
            与面板共用同一入口，全部节点通过 Agent 加密专线直连本机 SSH（NAT 小鸡与严格白名单机器均免开公网 SSH 端口）。
          </div>
          <div style="font-size:12px;display:grid;gap:6px;margin-bottom:12px;padding:10px 12px;border-radius:var(--ui-radius-sm);background:var(--ui-surface-2);border:1px solid var(--ui-border)">
            <div><span class="muted">数据目录：</span><span class="mono">${esc(spEng.data_dir || '-')}</span>${spEng.pid ? ` <span class="muted">(PID ${spEng.pid})</span>` : ''}</div>
            <div><span class="muted">AI MCP 入口：</span>${spMCPUrl ? `<span class="mono" style="word-break:break-all">${esc(spMCPUrl)}</span> <span class="badge ${spEng.mcp_enabled ? 'ok' : ''}">${spEng.mcp_enabled ? '已开启' : '未开启'}</span>` : `<span class="muted">未启用</span>`}</div>
            ${spEng.last_err ? `<div style="color:var(--ui-danger)">⚠️ ${esc(spEng.last_err)}</div>` : ''}
          </div>
          <label class="check-item" style="margin-bottom:12px">
            <input type="checkbox" id="spEn" ${spCfg.enabled !== false ? 'checked' : ''}>
            <span>节点新增、改名或删除时自动同步到 SSH 主机列表</span>
          </label>
          <div class="btn-row" style="flex-wrap:wrap">
            <button id="btnSyncSPNow" class="btn primary sm">↻ 立即同步全部主机</button>
            ${spMCPUrl ? `<button id="btnCopySPMCP" class="btn sm">📋 复制 MCP 地址</button>` : ''}
          </div>
        </div>

        <div class="card">
          <div class="card-head"><div class="card-title">中枢统一免密公钥 (ED25519)</div></div>
          <div class="muted" style="font-size:12px;margin-bottom:8px">
            添加新机器时系统会自动把这把钥匙写入目标机实现免密登录；若需在工作台手动添加未装 Agent 的服务器，复制下方公钥贴入对方 <code>~/.ssh/authorized_keys</code> 即可。
          </div>
          <div class="code-box" style="font-size:11.5px;max-height:130px;overflow-y:auto;word-break:break-all">${esc(sshPub.public_key || '未生成')}</div>
          <div class="btn-row" style="margin-top:10px">
            <button id="btnCopyPub" class="btn primary sm">📋 复制 ED25519 公钥</button>
          </div>
        </div>
      </div>
    </div>
  `;

  host.querySelector('#btnBackToWS').onclick = () => { termSubTab = 'workspace'; applyTerminalTabState(true); };
  host.querySelector('#btnSyncSPNow').onclick = async () => {
    try {
      const res = await api('/api/integrations/shellpilot/sync', { method: 'POST' });
      toast(`已触发 ${res.queued || 0} 台主机同步`, 'ok');
      refreshTermQuickBadge();
      renderTerminalSettingsPanel();
    } catch (e) { toast(e.message, 'err'); }
  };
  const btnCopyMCP = host.querySelector('#btnCopySPMCP');
  if (btnCopyMCP && spMCPUrl) btnCopyMCP.onclick = () => copyText(spMCPUrl);
  host.querySelector('#btnCopyPub').onclick = () => copyText(sshPub.public_key || '');
  host.querySelector('#spEn').onchange = async (e) => {
    try {
      await api('/api/integrations/shellpilot', {
        method: 'PUT',
        json: {
          enabled: e.target.checked,
          mode: 'embedded',
          base_url: '',
          username: '',
          password: '',
          prefer_mesh_ip: true,
        },
      });
      toast(e.target.checked ? '已开启 SSH 主机自动同步' : '已关闭 SSH 主机自动同步', 'ok');
      refreshTermQuickBadge();
    } catch (err) {
      e.target.checked = !e.target.checked;
      toast(err.message, 'err');
    }
  };
}
