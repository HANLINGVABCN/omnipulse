import { esc } from './api.js?v=81';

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
 * Renders compact platform & node-role badges for Nodes overview and hidden-node drawers.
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

/**
 * Splits a list of nodes into { supported, unsupported } for a specialized module key
 * ("mesh" | "firewall" | "proxy_deploy" | "tsubasa" | "sites" | "docker").
 */
export function splitNodesByModuleSupport(nodes, moduleKey) {
  const supported = [];
  const unsupported = [];
  for (const n of (Array.isArray(nodes) ? nodes : [])) {
    const ms = n && n.module_support && n.module_support[moduleKey];
    if (ms && ms.supported === false) {
      unsupported.push({
        node: n,
        reason: ms.reason || '当前节点环境或角色不支持此模块',
      });
    } else {
      supported.push(n);
    }
  }
  return { supported, unsupported };
}

/**
 * Renders a collapsed footer drawer listing nodes hidden in a specialized module
 * together with platform/role badges and the exact reason each node is unsupported.
 */
export function renderUnsupportedNodesDrawer(unsupported, moduleLabel) {
  if (!Array.isArray(unsupported) || unsupported.length === 0) return '';
  return `
    <details class="card" style="margin-top:12px;padding:10px 14px;background:var(--ui-surface-2)">
      <summary style="cursor:pointer;font-size:12.5px;color:var(--ui-text-2);user-select:none">
        ▸ 已隐藏 <strong>${unsupported.length}</strong> 台不支持「${esc(moduleLabel)}」的节点（点击展开查看原因）
      </summary>
      <div style="margin-top:10px;display:flex;flex-direction:column;gap:6px">
        ${unsupported.map(({ node, reason }) => {
          const nid = node.node_id || node.id || '';
          const alias = node.alias || nid;
          return `
            <div style="display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;padding:7px 10px;border-radius:var(--ui-radius-sm);background:var(--ui-surface);border:1px solid var(--ui-border);font-size:12px">
              <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;min-width:0">
                <a class="row-link" data-nav href="/nodes/${encodeURIComponent(nid)}/config">${esc(alias)}</a>
                ${renderPlatformRoleBadges(node, { includeRoot: true })}
              </div>
              <div class="muted" style="font-size:11.5px;flex:1;min-width:200px;text-align:right">
                ${esc(reason)}
              </div>
            </div>
          `;
        }).join('')}
      </div>
    </details>
  `;
}
