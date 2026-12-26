import { api, esc, toast } from './api.js?v=81';

const openModuleDrawers = new Set();

/**
 * Returns the canonical platform environment string ("linux" | "wsl" | "darwin" | "termux" | "").
 */
export function getNodePlatformEnv(node) {
  if (!node) return '';
  const direct = String(node.platform_env || node.sys_metrics?.platform_env || '').toLowerCase().trim();
  if (direct) return direct;
  const osStr = String(node.sys_metrics?.os || '').toLowerCase();
  const kern = String(node.sys_metrics?.kernel || '').toLowerCase();
  if (osStr.includes('termux') || osStr.includes('android')) return 'termux';
  if (osStr.includes('macos') || osStr.includes('darwin')) return 'darwin';
  if (osStr.includes('wsl') || kern.includes('microsoft')) return 'wsl';
  return osStr ? 'linux' : '';
}

/**
 * Renders compact platform & node-role badges for Nodes overview and module drawers.
 */
export function renderPlatformRoleBadges(node, opts = {}) {
  if (!node) return '';
  const env = getNodePlatformEnv(node);
  const role = String(node.node_role || 'server').toLowerCase();
  const sm = node.sys_metrics || null;
  const badges = [];

  if (env === 'termux') {
    badges.push(`<span class="badge warn" title="Android Termux 移动端环境（非 root）">📱 Termux</span>`);
  } else if (env === 'wsl') {
    badges.push(`<span class="badge accent" title="Windows Subsystem for Linux (WSL2)">🪟 WSL2</span>`);
  } else if (env === 'darwin') {
    badges.push(`<span class="badge accent" title="macOS 终端">🍎 macOS</span>`);
  } else if (opts.showVPS && env === 'linux') {
    badges.push(`<span class="badge">🐧 Linux</span>`);
  }

  if (role === 'device') {
    badges.push(`<span class="badge" title="个人终端角色：免离线告警打扰，不参与集群防火墙与公网建站">💻 终端设备</span>`);
  } else if (role === 'auto') {
    badges.push(`<span class="badge" title="首次心跳后将按系统环境自动识别为服务器或终端设备">🤖 自动角色</span>`);
  }

  if (opts.includeRoot && sm && sm.is_root === false && env !== 'termux') {
    badges.push(`<span class="badge warn">非 root</span>`);
  }
  return badges.join('');
}

function isNodeCapabilityEnabled(node, moduleKey, supported) {
  const caps = node && node.capabilities;
  if (caps && typeof caps[moduleKey] === 'boolean') {
    if (caps[moduleKey]) return true;
    // Preserve actively running services on supported nodes so live workloads never vanish.
    if (supported) {
      if (moduleKey === 'mesh' && node.enabled === true) return true;
      if (moduleKey === 'firewall' && node.takeover_enabled === true) return true;
      if (moduleKey === 'proxy_deploy' && Number(node.active_count || 0) > 0) return true;
    }
    return false;
  }
  return true;
}

/**
 * Partitions nodes for a specialized module ("mesh" | "firewall" | "proxy_deploy" | "sites" | "docker")
 * into:
 *   - active:              enabled && supported  (main list)
 *   - disabledSupported:   !enabled && supported (drawer: "未开启" + [开启])
 *   - enabledUnsupported:  enabled && !supported (drawer: "不支持" + reason + [关闭])
 *   - disabledUnsupported: !enabled && !supported (drawer: "未开启" + [不支持] tag + [开启] -> warns & enters unsupported-open state)
 */
export function partitionNodesForModule(nodes, moduleKey) {
  const active = [];
  const disabledSupported = [];
  const enabledUnsupported = [];
  const disabledUnsupported = [];

  for (const n of (Array.isArray(nodes) ? nodes : [])) {
    const ms = n && n.module_support && n.module_support[moduleKey];
    const supported = !(ms && ms.supported === false);
    const reason = (ms && ms.reason) || '当前节点环境或角色不支持此模块';
    const enabled = isNodeCapabilityEnabled(n, moduleKey, supported);

    if (supported && enabled) {
      active.push(n);
    } else if (supported && !enabled) {
      disabledSupported.push({ node: n, supported: true, enabled: false, reason: '' });
    } else if (!supported && enabled) {
      enabledUnsupported.push({ node: n, supported: false, enabled: true, reason });
    } else {
      disabledUnsupported.push({ node: n, supported: false, enabled: false, reason });
    }
  }

  return {
    active,
    disabledSupported,
    enabledUnsupported,
    disabledUnsupported,
    totalDrawer: disabledSupported.length + enabledUnsupported.length + disabledUnsupported.length,
  };
}

/**
 * Legacy helper kept for backwards compatibility.
 */
export function splitNodesByModuleSupport(nodes, moduleKey) {
  const p = partitionNodesForModule(nodes, moduleKey);
  return {
    supported: p.active,
    unsupported: [...p.disabledSupported, ...p.enabledUnsupported, ...p.disabledUnsupported],
  };
}

/**
 * Renders the unified collapsible drawer for disabled & unsupported nodes in a module view.
 */
export function renderModuleNodesDrawer(part, moduleKey, moduleLabel) {
  if (!part || !part.totalDrawer) return '';
  const notEnabledCount = part.disabledSupported.length + part.disabledUnsupported.length;
  const unsupportedCount = part.enabledUnsupported.length + part.disabledUnsupported.length;
  const summaryParts = [];
  if (part.disabledSupported.length > 0) {
    summaryParts.push(`<strong>${part.disabledSupported.length}</strong> 台未开启`);
  }
  if (unsupportedCount > 0) {
    summaryParts.push(`<strong>${unsupportedCount}</strong> 台不支持`);
  }
  if (summaryParts.length === 0 && notEnabledCount > 0) {
    summaryParts.push(`<strong>${notEnabledCount}</strong> 台未开启`);
  }

  const isOpen = openModuleDrawers.has(moduleKey);
  const rows = [
    ...part.disabledSupported,
    ...part.enabledUnsupported,
    ...part.disabledUnsupported,
  ];

  return `
    <details class="card mod-nodes-drawer" data-mod-drawer="${esc(moduleKey)}" ${isOpen ? 'open' : ''} style="margin-top:12px;padding:10px 14px;background:var(--ui-surface-2)">
      <summary style="cursor:pointer;font-size:12.5px;color:var(--ui-text-2);user-select:none">
        ▸ 更多节点（${esc(moduleLabel)}）：${summaryParts.join(' · ')}（点击展开管理）
      </summary>
      <div style="margin-top:10px;display:flex;flex-direction:column;gap:7px">
        ${rows.map(({ node, supported, enabled, reason }) => {
          const nid = node.node_id || node.id || '';
          const alias = node.alias || nid;
          const locked = !!node.protected_lock;

          let statusHTML = '';
          let hintHTML = '';
          let btnHTML = '';

          if (supported && !enabled) {
            statusHTML = `<span class="badge">未开启</span>`;
            hintHTML = locked
              ? `<span class="muted" style="font-size:11.5px">🔒 已开启高敏保护锁，需先解锁后开启</span>`
              : `<span class="muted" style="font-size:11.5px">支持「${esc(moduleLabel)}」，可随时一键开启</span>`;
            btnHTML = `<button type="button" class="btn sm primary mod-cap-btn" data-cap-node="${esc(nid)}" data-cap-mod="${esc(moduleKey)}" data-cap-next="1" data-cap-sup="1"${locked ? ' title="节点已开启高敏保护锁"' : ''}>开启</button>`;
          } else if (!supported && enabled) {
            statusHTML = `<span class="badge warn">不支持</span>`;
            hintHTML = `<span class="muted" style="font-size:11.5px">${esc(reason)}</span>`;
            btnHTML = `<button type="button" class="btn sm mod-cap-btn" data-cap-node="${esc(nid)}" data-cap-mod="${esc(moduleKey)}" data-cap-next="0" data-cap-sup="0" title="关闭该节点的模块开关">关闭</button>`;
          } else {
            statusHTML = `<span class="badge">未开启</span><span class="badge warn" title="${esc(reason)}">不支持</span>`;
            hintHTML = `<span class="muted" style="font-size:11.5px">${esc(reason)}</span>`;
            btnHTML = `<button type="button" class="btn sm mod-cap-btn" style="opacity:0.82" data-cap-node="${esc(nid)}" data-cap-mod="${esc(moduleKey)}" data-cap-next="1" data-cap-sup="0" data-cap-reason="${esc(reason)}" title="该节点暂不支持此模块，点击开启将提示原因">开启</button>`;
          }

          return `
            <div style="display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;padding:8px 10px;border-radius:var(--ui-radius-sm);background:var(--ui-surface);border:1px solid var(--ui-border);font-size:12px">
              <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;min-width:0">
                <a class="row-link" data-nav href="/nodes/${encodeURIComponent(nid)}/config">${locked ? '🔒 ' : ''}${esc(alias)}</a>
                ${renderPlatformRoleBadges(node, { includeRoot: true })}
                ${statusHTML}
              </div>
              <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin-left:auto">
                ${hintHTML}
                ${btnHTML}
              </div>
            </div>
          `;
        }).join('')}
      </div>
    </details>
  `;
}

/**
 * Binds expand persistence and enable/disable buttons inside renderModuleNodesDrawer.
 */
export function bindModuleNodesDrawer(container, moduleKey, onReload) {
  if (!container) return;
  const drawer = container.querySelector(`details.mod-nodes-drawer[data-mod-drawer="${moduleKey}"]`);
  if (!drawer) return;
  drawer.addEventListener('toggle', () => {
    if (drawer.open) openModuleDrawers.add(moduleKey);
    else openModuleDrawers.delete(moduleKey);
  });

  drawer.querySelectorAll('.mod-cap-btn').forEach((btn) => {
    btn.onclick = async (e) => {
      e.preventDefault();
      e.stopPropagation();
      const nid = btn.dataset.capNode || '';
      const mod = btn.dataset.capMod || moduleKey;
      const nextOn = btn.dataset.capNext === '1';
      const fallbackReason = btn.dataset.capReason || '当前节点环境或角色不支持此模块';
      const origText = btn.textContent;
      btn.disabled = true;
      btn.textContent = nextOn ? '开启中...' : '关闭中...';
      try {
        const res = await api(`/api/nodes/${encodeURIComponent(nid)}/capability-toggle`, {
          method: 'POST',
          json: { module: mod, enabled: nextOn },
        });
        if (!nextOn) {
          toast('已关闭该节点的模块开关', 'ok');
        } else if (res && res.supported === false) {
          openModuleDrawers.add(moduleKey);
          toast(`不支持：${res.reason || fallbackReason}`, 'warn');
        } else {
          toast('已开启，节点已显示在上方列表中', 'ok');
        }
        if (typeof onReload === 'function') onReload();
      } catch (err) {
        btn.disabled = false;
        btn.textContent = origText;
        toast(err.message || '操作失败', 'err');
      }
    };
  });
}

export function renderUnsupportedNodesDrawer(unsupported, moduleLabel) {
  if (!Array.isArray(unsupported) || unsupported.length === 0) return '';
  return renderModuleNodesDrawer({
    active: [],
    disabledSupported: [],
    enabledUnsupported: unsupported.map((u) => ({
      node: u.node,
      supported: false,
      enabled: true,
      reason: u.reason || '当前节点环境或角色不支持此模块',
    })),
    disabledUnsupported: [],
    totalDrawer: unsupported.length,
  }, moduleLabel, moduleLabel);
}
