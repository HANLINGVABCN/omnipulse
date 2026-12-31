import { api, bindSecretReveal, closeModal, copyText, esc, fmtBytes, navigateTo, showModal, syncRoutePath, toast } from '../api.js';
import { broadcastThemeToEmbeds } from '../themes.js';
import { getWorkModeState, onWorkModeChange } from '../workmode.js';
import {
  clearActiveDriveContext,
  getActiveTransferCount,
  initDriveShelf,
  openTransferCenterModal,
  registerDriveDockHooks,
  setDriveShelfVisible,
  updateDriveDockMounts,
} from '../drive-shelf.js';

let driveContainer = null;
let driveMounts = [];
let selectedMountKey = ''; // '' => Root directory (/); otherwise mount_name | id | node_id
let selectedRootMountId = '';
let mountedIframeKey = '';
let pendingNavigatePath = '';
let currentDriveSubPath = '/';
let activeCloudPath = '';
let activeCtxMenu = null;
let searchQuery = '';
let kindFilter = 'all'; // 'all' | 'node' | 'cloud'
const ROOT_VIEW_STORAGE_KEY = 'omnipulse_drive_root_view';
let viewMode = (() => {
  try { return localStorage.getItem(ROOT_VIEW_STORAGE_KEY) === 'list' ? 'list' : 'grid'; } catch { return 'grid'; }
})();

window.addEventListener('omnipulse-transfers-updated', (e) => {
  const cnt = Number(e?.detail?.totalPending || 0);
  document.querySelectorAll('.opfm-xfr-badge').forEach((el) => {
    el.textContent = String(cnt);
    el.classList.toggle('show', cnt > 0);
  });
});

onWorkModeChange(() => {
  if (driveContainer && !selectedMountKey && driveMounts.length > 0) {
    renderDriveRootDirectory();
  }
});

function normalizeDriveSubPath(p) {
  let s = String(p || '/').trim().replace(/\\+/g, '/');
  if (!s || s === '/') return '/';
  if (!s.startsWith('/')) s = '/' + s;
  s = s.replace(/\/+/g, '/').replace(/\/+$/, '');
  return s || '/';
}

function buildDriveRoute(mountName, subPath = '/') {
  const base = `drive/${encodeURIComponent(mountName)}`;
  const norm = normalizeDriveSubPath(subPath);
  if (norm !== '/') {
    return `${base}?path=${encodeURIComponent(norm)}`;
  }
  return base;
}

export function selectDriveNode(key, initPath = '') {
  selectedMountKey = key || '';
  activeCloudPath = '';
  const norm = key ? normalizeDriveSubPath(initPath || '/') : '/';
  currentDriveSubPath = norm;
  pendingNavigatePath = norm !== '/' ? norm : '';
}

function openMountAtPath(mountKey, targetPath = '/') {
  const m = findMountByKey(mountKey);
  if (!m) {
    navigateTo('drive');
    return;
  }
  const cleanTarget = normalizeDriveSubPath(targetPath || '/');
  const expectedKey = m.kind === 'node' ? `node:${m.node_id}:${m.mount_name}` : `cloud:${m.id}:${m.mount_name}`;
  if (mountedIframeKey === expectedKey) {
    currentDriveSubPath = cleanTarget;
    syncRoutePath(buildDriveRoute(m.mount_name, cleanTarget), false);
    const fr = driveContainer?.querySelector('iframe[data-embed-frame="drive"]');
    if (fr && fr.contentWindow) {
      try {
        fr.contentWindow.postMessage({ type: 'omnipulse-drive-navigate', path: cleanTarget }, window.location.origin);
        return;
      } catch {}
    }
  }
  currentDriveSubPath = cleanTarget;
  pendingNavigatePath = cleanTarget !== '/' ? cleanTarget : '';
  navigateTo(buildDriveRoute(m.mount_name, cleanTarget));
}

export async function initDriveView(container) {
  driveContainer = container;
  mountedIframeKey = '';
  initDriveShelf();
  registerDriveDockHooks({
    openMountAtPath,
    openSettings: (mountId) => openDriveSettingsFromEmbed(mountId),
  });
  setDriveShelfVisible(true);
  await refreshDriveView();
}

export async function refreshDriveView(forceFetch = false) {
  if (!driveContainer) return;
  if (!forceFetch && driveMounts.length > 0) {
    updateDriveDockMounts(driveMounts);
    if (selectedMountKey && findMountByKey(selectedMountKey)) {
      renderDriveView();
      return;
    }
    if (!selectedMountKey) {
      const prevSig = JSON.stringify(driveMounts);
      renderDriveView();
      api('/api/drive/mounts').then(res => {
        const next = Array.isArray(res?.mounts) ? res.mounts : [];
        updateDriveDockMounts(next);
        if (JSON.stringify(next) !== prevSig) {
          driveMounts = next;
          if (!selectedMountKey && driveContainer) renderDriveView();
        }
      }).catch(() => {});
      return;
    }
  }
  const res = await api(forceFetch ? '/api/drive/mounts?refresh=1' : '/api/drive/mounts');
  driveMounts = Array.isArray(res?.mounts) ? res.mounts : [];
  updateDriveDockMounts(driveMounts);
  renderDriveView();
  if (forceFetch && selectedMountKey) {
    const fr = driveContainer.querySelector('iframe[data-embed-frame="drive"]');
    if (fr && fr.contentWindow) {
      try {
        fr.contentWindow.postMessage({ type: 'omnipulse-drive-reload' }, window.location.origin);
      } catch {}
    }
  }
}

export function openDriveSettingsFromEmbed(mountId) {
  const m = mountId ? driveMounts.find(x => x.id === mountId) : (selectedMountKey ? findMountByKey(selectedMountKey) : null);
  openPerDriveWebDAVSettingsModal(m || driveMounts[0] || null, false);
}

function closeContextMenu() {
  if (activeCtxMenu) {
    activeCtxMenu.remove();
    activeCtxMenu = null;
  }
}

function openDriveSwitcherMenu(currentMountId, x, y) {
  closeContextMenu();
  const menu = document.createElement('div');
  menu.className = 'drive-ctx-menu drive-switcher-menu';
  const cur = currentMountId
    ? driveMounts.find((m) => m.id === currentMountId || m.node_id === currentMountId)
    : (selectedMountKey ? findMountByKey(selectedMountKey) : null);

  menu.innerHTML = `
    <div class="drive-switcher-head">切换机器 / 云盘</div>
    <button type="button" class="drive-ctx-item" data-sw-root="1">
      <span>🏠</span>
      <span class="drive-sw-name">全部存储（首页）</span>
    </button>
    <div class="drive-ctx-sep"></div>
    <div class="drive-switcher-list">
      ${driveMounts.length === 0 ? `<div class="muted" style="padding:8px 10px;font-size:12px;">暂无驱动器</div>` : driveMounts.map((item) => {
        const st = driveStatusInfo(item);
        const km = kindMeta(item.kind);
        const isCur = cur && item.id === cur.id;
        return `
          <button type="button" class="drive-ctx-item ${isCur ? 'active' : ''}" data-sw-mount="${esc(item.mount_name)}">
            <span class="drive-dot ${st.led === 'online' ? 'on' : (st.led === 'offline' ? 'err' : 'off')}"></span>
            <span class="drive-sw-name" title="${esc(item.mount_name)}">${esc(item.mount_name)}</span>
            <span class="drive-sw-kind">${esc(km.short)}</span>
            ${isCur ? '<span class="drive-sw-check">✓</span>' : ''}
          </button>
        `;
      }).join('')}
    </div>
  `;

  positionMenu(menu, x, y);
  menu.onclick = (e) => {
    e.stopPropagation();
    const rootBtn = e.target.closest('[data-sw-root]');
    if (rootBtn) {
      closeContextMenu();
      navigateTo('drive');
      return;
    }
    const itemBtn = e.target.closest('[data-sw-mount]');
    if (itemBtn) {
      const target = itemBtn.dataset.swMount;
      closeContextMenu();
      if (target) navigateTo(`drive/${encodeURIComponent(target)}`);
    }
  };
}

document.addEventListener('click', () => closeContextMenu());
document.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeContextMenu(); });
window.addEventListener('message', (e) => {
  if (e.origin !== window.location.origin || !e.data) return;
  if (e.data.type === 'omnipulse-drive-close-menus') {
    closeContextMenu();
    return;
  }
  if (e.data.type === 'omnipulse-drive-state') {
    const fr = driveContainer?.querySelector('iframe[data-embed-frame="drive"]');
    if (!fr || e.source !== fr.contentWindow) return;
    const cur = selectedMountKey ? findMountByKey(selectedMountKey) : null;
    if (!cur) return;
    const nextSub = normalizeDriveSubPath(e.data.curPath || '/');
    if (nextSub !== currentDriveSubPath) {
      currentDriveSubPath = nextSub;
      syncRoutePath(buildDriveRoute(cur.mount_name, currentDriveSubPath), false);
    }
    return;
  }
  if (e.data.type === 'omnipulse-drive-host-menu') {
    const fr = driveContainer?.querySelector('iframe[data-embed-frame="drive"]');
    if (!fr) return;
    const frRect = fr.getBoundingClientRect();
    const r = e.data.rect || null;
    const px = r ? (frRect.left + Number(r.left || 0)) : (frRect.left + Number(e.data.clientX || 0));
    const py = r ? (frRect.top + Number(r.bottom || 0) + 4) : (frRect.top + Number(e.data.clientY || 0));
    openDriveSwitcherMenu(e.data.mountId || '', px, py);
  }
});

// ==================== Crisp Drive & Cloud SVG Icons ====================

const ICONS = {
  more: `<svg width="15" height="15" viewBox="0 0 24 24" fill="currentColor"><circle cx="12" cy="5" r="1.7"/><circle cx="12" cy="12" r="1.7"/><circle cx="12" cy="19" r="1.7"/></svg>`,
  folder: `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"/></svg>`,
  file: `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M13 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9z"/><polyline points="13 2 13 9 20 9"/></svg>`,
  node: `<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><line x1="22" y1="12" x2="2" y2="12"/><path d="M5.45 5.11 2 12v6a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-6l-3.45-6.89A2 2 0 0 0 16.76 4H7.24a2 2 0 0 0-1.79 1.11z"/><line x1="6" y1="16" x2="6.01" y2="16"/><line x1="10" y1="16" x2="10.01" y2="16"/></svg>`,
  node_dir: `<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="18" height="7" rx="2"/><rect x="3" y="13" width="18" height="7" rx="2"/><line x1="7" y1="7.5" x2="7.01" y2="7.5"/><line x1="7" y1="16.5" x2="7.01" y2="16.5"/><line x1="11" y1="16.5" x2="17" y2="16.5"/></svg>`,
  gdrive: `<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M8.5 3.5h7l6 10.5-3.5 6h-12L2.5 14z"/><line x1="8.5" y1="3.5" x2="14.5" y2="14"/><line x1="2.5" y1="14" x2="21.5" y2="14"/><line x1="12" y1="9.5" x2="6" y2="20"/></svg>`,
  onedrive: `<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M18 10h-1.26A8 8 0 1 0 9 20h9a5 5 0 0 0 0-10z"/></svg>`,
  webdav: `<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><line x1="3" y1="12" x2="21" y2="12"/><path d="M12 3a14 14 0 0 1 0 18 14 14 0 0 1 0-18z"/></svg>`,
  s3: `<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M21 12c0 1.66-4 3-9 3s-9-1.34-9-3"/><path d="M3 5v14c0 1.66 4 3 9 3s9-1.34 9-3V5"/></svg>`,
};

function kindMeta(kind) {
  switch (kind) {
    case 'node_dir':
      return { svg: ICONS.node_dir, cls: 'kind-node-dir', short: '附加硬盘', label: '节点硬盘' };
    case 'gdrive':
      return { svg: ICONS.gdrive, cls: 'kind-gdrive', short: 'Google Drive', label: 'Google Drive' };
    case 'onedrive':
      return { svg: ICONS.onedrive, cls: 'kind-onedrive', short: 'OneDrive', label: 'Microsoft OneDrive' };
    case 'webdav':
      return { svg: ICONS.webdav, cls: 'kind-webdav', short: 'WebDAV', label: '外部 WebDAV' };
    case 's3':
      return { svg: ICONS.s3, cls: 'kind-s3', short: 'S3 / R2', label: 'S3 / R2 存储' };
    default:
      return { svg: ICONS.node, cls: 'kind-node', short: '服务器', label: '服务器磁盘' };
  }
}

function isServerDriveKind(kind) {
  return kind === 'node' || kind === 'node_dir';
}

function findMountByKey(key) {
  if (!key) return null;
  const low = key.toLowerCase();
  return driveMounts.find(m =>
    m.mount_name === key ||
    m.mount_name.toLowerCase() === low ||
    m.id === key ||
    (m.kind === 'node' && m.node_id && m.node_id === key)
  ) || null;
}

function getDriveWebDAVURL(m) {
  return m.webdav_url || `${window.location.origin}/${encodeURIComponent(m.mount_name)}/webdav/`;
}

function generateStrongPassword(len = 20) {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789-_!@#';
  const arr = new Uint8Array(len);
  crypto.getRandomValues(arr);
  return Array.from(arr, b => chars[b % chars.length]).join('');
}

function driveStatusInfo(m) {
  const isNode = m.kind === 'node';
  if (isNode) {
    if (!m.enabled) return { led: 'idle', label: '未启用', online: false };
    if (m.node_status === 'online') return { led: 'online', label: '在线', online: true };
    if (m.mesh_fallback_reachable) return { led: 'online', label: '在线（组网兜底）', online: true };
    return { led: 'offline', label: '离线', online: false };
  }
  if (m.kind === 'node_dir') {
    if (!m.enabled) return { led: 'idle', label: '已停用', online: false };
    if (m.node_status === 'online') return { led: 'online', label: '在线', online: true };
    if (m.mesh_fallback_reachable) return { led: 'online', label: '在线（组网兜底）', online: true };
    return { led: 'offline', label: '节点离线', online: false };
  }
  return m.enabled
    ? { led: 'online', label: '已挂载', online: true }
    : { led: 'idle', label: '已停用', online: false };
}

function renderUnifiedHeaderHTML(diskUsed, diskTotal, extraLabel = '') {
  const hasCap = diskTotal > 0;
  const avail = hasCap && diskTotal > diskUsed ? (diskTotal - diskUsed) : 0;
  const usedPct = hasCap ? Math.min(100, Math.round((diskUsed / diskTotal) * 100)) : 0;
  const freePct = hasCap ? Math.max(0, 100 - usedPct) : 0;
  const summaryText = hasCap
    ? `已用 ${fmtBytes(diskUsed)} / 可用 ${fmtBytes(avail)} / 总 ${fmtBytes(diskTotal)}`
    : (extraLabel || `共 ${driveMounts.length} 个驱动器`);

  return `
    <header class="opfm-header">
      <a class="opfm-header-title" data-nav href="/drive" title="返回网盘根目录">
        <span class="opfm-header-logo">📂</span>
        <h1>云盘文件管理器</h1>
      </a>
      <div class="opfm-header-right">
        <div class="opfm-disk-info">
          <div class="opfm-disk-bar">
            <div class="opfm-disk-used" style="width:${usedPct}%"></div>
            <div class="opfm-disk-free" style="width:${freePct}%"></div>
          </div>
          <span class="opfm-disk-text">${esc(summaryText)}</span>
        </div>
        <button type="button" class="opfm-gear-btn" id="opfmSettingsBtn" title="网盘与 WebDAV 设置">⚙</button>
      </div>
    </header>
  `;
}

function renderDriveView() {
  if (!driveContainer) return;
  closeContextMenu();

  const cur = selectedMountKey ? findMountByKey(selectedMountKey) : null;
  if (selectedMountKey && !cur && driveMounts.length > 0) {
    selectedMountKey = '';
  }

  if (!cur) {
    mountedIframeKey = '';
    currentDriveSubPath = '/';
    pendingNavigatePath = '';
    clearActiveDriveContext();
    syncRoutePath('drive', false);
    renderDriveRootDirectory();
    return;
  }

  syncRoutePath(buildDriveRoute(cur.mount_name, currentDriveSubPath), false);
  renderDriveOpened(cur);
}

// ==================== 1. Outermost Root Directory (🏠 根目录 inside 📂 云盘文件管理器) ====================

function isFocusedDriveMount(m) {
  if (!m || !isServerDriveKind(m.kind) || !m.node_id) return false;
  const st = getWorkModeState();
  return st.workMode === 'single' && !!st.focusNode && m.node_id === st.focusNode;
}

function filteredMounts() {
  let list = driveMounts;
  if (kindFilter === 'node') list = list.filter((m) => isServerDriveKind(m.kind));
  else if (kindFilter === 'cloud') list = list.filter((m) => !isServerDriveKind(m.kind));
  const q = searchQuery.trim().toLowerCase();
  if (q) {
    list = list.filter(m => {
      const hay = `${m.mount_name} ${m.kind_label || ''} ${m.node_alias || ''} ${m.root_dir || ''} ${m.public_ip || ''} ${m.origin_name || ''}`.toLowerCase();
      return hay.includes(q);
    });
  }
  const st = getWorkModeState();
  if (st.workMode === 'single' && st.focusNode) {
    list = list.slice();
    const idx = list.findIndex(isFocusedDriveMount);
    if (idx > 0) {
      const [focused] = list.splice(idx, 1);
      list.unshift(focused);
    }
  }
  return list;
}

function renderDriveTileHTML(m) {
  const km = kindMeta(m.kind);
  const st = driveStatusInfo(m);
  const isNode = m.kind === 'node';
  const isFocused = isFocusedDriveMount(m);
  const hasQuota = m.disk_total > 0;
  const isFreeTier = !!(m.quota_is_free_tier || (m.kind === 's3' && hasQuota));
  const pct = hasQuota ? Math.min(100, Math.round((m.disk_used / m.disk_total) * 100)) : 0;
  const avail = hasQuota && m.disk_total > m.disk_used ? (m.disk_total - m.disk_used) : 0;

  let footLeft = '';
  let footRight = '';
  if (hasQuota) {
    if (m.disk_used > m.disk_total) {
      footLeft = isFreeTier
        ? `已存 ${fmtBytes(m.disk_used)} / 免费 ${fmtBytes(m.disk_total)}（超额）`
        : `已用 ${fmtBytes(m.disk_used)} / ${fmtBytes(m.disk_total)}（已超额）`;
    } else if (isFreeTier) {
      footLeft = `已存 ${fmtBytes(m.disk_used || 0)} / 免费 ${fmtBytes(m.disk_total)}`;
    } else {
      footLeft = `${fmtBytes(avail)} 可用，共 ${fmtBytes(m.disk_total)}`;
    }
    footRight = `${pct}%`;
  } else if (isNode) {
    footLeft = m.enabled
      ? ((m.node_status === 'online' || m.mesh_fallback_reachable) ? `已用 ${fmtBytes(m.disk_used || 0)}` : '节点离线')
      : '网盘未开启 · 点击配置';
    footRight = m.public_ip || '';
  } else if (m.kind === 'node_dir') {
    footLeft = m.enabled
      ? ((m.node_status === 'online' || m.mesh_fallback_reachable) ? `${m.node_alias || m.node_id || '节点'}:${m.root_dir || ''}` : '节点离线')
      : `${km.label} · 已停用`;
    footRight = m.root_dir || '';
  } else if (m.kind === 's3') {
    footLeft = m.enabled ? '按量计费 · 无固定容量' : `${km.label} · 已停用`;
  } else {
    footLeft = m.enabled ? `${km.label} · 已挂载` : `${km.label} · 已停用`;
  }

  const barWidth = hasQuota ? pct : (st.online ? 100 : 0);
  const barCls = hasQuota ? (pct >= 85 ? 'high' : '') : 'cloud-soft';

  return `
    <div class="drive-tile ${selectedRootMountId === m.id ? 'selected' : ''} ${isFocused ? 'op-drive-focused' : ''}" data-mount-id="${esc(m.id)}" data-mount-name="${esc(m.mount_name)}" tabindex="0" title="单击选中，双击打开「${esc(m.mount_name)}」">
      <div class="drive-tile-icon ${km.cls} ${st.online ? '' : 'dimmed'}">
        ${km.svg}
        <span class="drive-tile-led ${st.led}" title="${esc(st.label)}"></span>
      </div>
      <div class="drive-tile-info">
        <div class="drive-tile-head">
          <div class="drive-tile-title" title="${esc(m.mount_name)}">${esc(m.mount_name)}</div>
          <div class="drive-tile-right-meta">
            ${isFocused ? '<span class="drive-focus-chip">当前选中</span>' : ''}
            <span class="drive-kind-chip">${esc(km.short)}</span>
            <button type="button" class="drive-more-btn" data-more-id="${esc(m.id)}" title="更多 / 属性">${ICONS.more}</button>
          </div>
        </div>
        <div class="drive-meter-bar">
          <div class="drive-meter-fill ${barCls}" style="width:${barWidth}%"></div>
        </div>
        <div class="drive-tile-foot">
          <span title="${esc(footLeft)}">${esc(footLeft)}</span>
          ${footRight ? `<span class="mono">${esc(footRight)}</span>` : ''}
        </div>
      </div>
    </div>
  `;
}

function renderDriveListHTML(list) {
  return `
    <div class="opfm-list-head">
      <span>名称</span>
      <span>类型</span>
      <span>可用空间 / 总容量</span>
      <span>状态</span>
      <span style="text-align:right">操作</span>
    </div>
    <div class="opfm-list-body">
      ${list.map(m => {
        const km = kindMeta(m.kind);
        const st = driveStatusInfo(m);
        const isFocused = isFocusedDriveMount(m);
        const isFreeTier = !!(m.quota_is_free_tier || (m.kind === 's3' && m.disk_total > 0));
        const avail = m.disk_total > m.disk_used ? (m.disk_total - m.disk_used) : 0;
        const spaceText = m.disk_total > 0
          ? (m.disk_used > m.disk_total
            ? (isFreeTier
              ? `已存 ${fmtBytes(m.disk_used)} / 免费 ${fmtBytes(m.disk_total)}（超额）`
              : `已用 ${fmtBytes(m.disk_used)} / ${fmtBytes(m.disk_total)}（超额）`)
            : (isFreeTier
              ? `已存 ${fmtBytes(m.disk_used || 0)} / 免费 ${fmtBytes(m.disk_total)}`
              : `${fmtBytes(avail)} / ${fmtBytes(m.disk_total)}`))
          : (m.kind === 'node'
            ? (m.enabled ? `已用 ${fmtBytes(m.disk_used || 0)}` : '-')
            : (m.kind === 'node_dir'
              ? (m.root_dir || '-')
              : (m.kind === 's3' ? '按量计费（无上限）' : '云端动态容量')));
        return `
          <div class="opfm-list-row ${selectedRootMountId === m.id ? 'selected' : ''} ${isFocused ? 'op-drive-focused' : ''}" data-mount-id="${esc(m.id)}" data-mount-name="${esc(m.mount_name)}" tabindex="0" title="单击选中，双击打开「${esc(m.mount_name)}」">
            <div class="opfm-list-name">
              <span class="drive-tile-icon ${km.cls} ${st.online ? '' : 'dimmed'}" style="width:24px;height:24px;border-radius:6px">${km.svg}</span>
              <span>${esc(m.mount_name)}</span>
              ${isFocused ? '<span class="drive-focus-chip">当前选中</span>' : ''}
            </div>
            <span class="muted" style="font-size:12px">${esc(km.label)}</span>
            <span class="muted mono" style="font-size:11.5px">${esc(spaceText)}</span>
            <span style="display:inline-flex;align-items:center;gap:6px;font-size:12px">
              <span class="drive-dot ${st.led === 'online' ? 'on' : (st.led === 'offline' ? 'err' : 'off')}"></span>
              ${esc(st.label)}
            </span>
            <div class="opfm-list-actions">
              <button type="button" class="opfm-row-act-btn" data-open-id="${esc(m.id)}" title="打开「${esc(m.mount_name)}」">📂</button>
              <button type="button" class="opfm-row-act-btn drive-more-btn" data-more-id="${esc(m.id)}" title="更多 / 属性">${ICONS.more}</button>
            </div>
          </div>
        `;
      }).join('')}
    </div>
  `;
}

function renderDriveRootDirectory() {
  const list = filteredMounts();
  let totalUsed = 0;
  let totalCap = 0;
  let nodeCount = 0;
  let cloudCount = 0;
  let onlineCount = 0;
  for (const m of driveMounts) {
    if (isServerDriveKind(m.kind)) nodeCount++;
    else cloudCount++;
    if (driveStatusInfo(m).online) onlineCount++;
    if (m.disk_total > 0 && !(m.quota_is_free_tier || m.kind === 's3')) {
      totalUsed += m.disk_used;
      totalCap += m.disk_total;
    }
  }
  const activeXfr = getActiveTransferCount();
  const isFiltered = kindFilter !== 'all' || !!searchQuery.trim();
  const footerSummary = `共 ${driveMounts.length} 个驱动器（${onlineCount} 个在线）${isFiltered ? ` · 筛选显示 ${list.length} 个` : ''}`;

  driveContainer.innerHTML = `
    <div class="opfm-container">
      ${renderUnifiedHeaderHTML(totalUsed, totalCap)}

      <div class="opfm-toolbar">
        <div class="opfm-nav-cluster">
          <button type="button" class="opfm-nav-mini-btn" disabled title="已在全部存储首页">⬆</button>
          <button type="button" class="opfm-nav-mini-btn" id="btnRootRefresh" title="刷新驱动器列表">↻</button>
          <div class="opfm-breadcrumb">
            <span class="opfm-crumb opfm-crumb-home active">🏠 全部</span>
          </div>
        </div>
        <div class="opfm-actions">
          <button type="button" class="opfm-btn primary" id="btnMountExternal">➕ 挂载网盘</button>
          <button type="button" class="opfm-btn opfm-xfr-btn" id="btnRootTransfers" title="跨盘传输中心（与中转篮独立运行）">
            ⇅ 跨盘传输<span class="opfm-xfr-badge ${activeXfr > 0 ? 'show' : ''}">${activeXfr}</span>
          </button>
        </div>
      </div>

      <div class="opfm-browser" id="driveRootBrowser">
        <div class="opfm-subbar">
          <div class="opfm-subbar-left">
            <div class="opfm-kind-pills">
              <button type="button" class="opfm-kind-pill ${kindFilter === 'all' ? 'active' : ''}" data-kfilter="all">全部 (${driveMounts.length})</button>
              <button type="button" class="opfm-kind-pill ${kindFilter === 'node' ? 'active' : ''}" data-kfilter="node">🖥️ 服务器 (${nodeCount})</button>
              <button type="button" class="opfm-kind-pill ${kindFilter === 'cloud' ? 'active' : ''}" data-kfilter="cloud">☁️ 云盘 (${cloudCount})</button>
            </div>
          </div>
          <div class="opfm-subbar-controls">
            <div class="opfm-search-wrap">
              <span class="opfm-search-icon">🔍</span>
              <input type="text" class="opfm-search-input" id="driveSearchInput" value="${esc(searchQuery)}" placeholder="搜索驱动器..." autocomplete="off">
            </div>
            <div class="opfm-view-toggle">
              <button type="button" class="opfm-view-btn ${viewMode === 'list' ? 'active' : ''}" data-vmode="list" title="列表视图">☰</button>
              <button type="button" class="opfm-view-btn ${viewMode === 'grid' ? 'active' : ''}" data-vmode="grid" title="网格视图">⊞</button>
            </div>
          </div>
        </div>

        ${list.length === 0 ? `
          <div class="opfm-empty">
            <div style="font-size:34px;opacity:0.45">📂</div>
            <div style="font-size:14px;font-weight:600;color:var(--ui-text)">
              ${driveMounts.length === 0 ? '暂无已挂载驱动器' : '未找到匹配的驱动器'}
            </div>
            <div style="font-size:12.5px">
              ${driveMounts.length === 0
                ? '接入服务器节点后会自动显示对应磁盘，也可点击右上角挂载 Google Drive / OneDrive / WebDAV / S3。'
                : '切换筛选分类或清空搜索关键词即可查看全部驱动器。'}
            </div>
            ${driveMounts.length === 0 ? `
              <div class="btn-row" style="margin-top:6px">
                <button type="button" id="btnEmptyMount" class="btn primary sm">➕ 挂载外部网盘</button>
                <a class="btn sm" data-nav href="/nodes">前往节点</a>
              </div>
            ` : ''}
          </div>
        ` : (viewMode === 'list' ? renderDriveListHTML(list) : `
          <div class="opfm-drive-scroll">
            <div class="drive-tile-grid">
              ${list.map(m => renderDriveTileHTML(m)).join('')}
            </div>
          </div>
        `)}

        <div class="opfm-footer">
          <span>${esc(footerSummary)}</span>
          <span>双击打开驱动器 · 右键配置与管理</span>
        </div>
      </div>
    </div>
  `;

  driveContainer.querySelector('#opfmSettingsBtn').onclick = () => openPerDriveWebDAVSettingsModal(driveMounts[0] || null, true);
  driveContainer.querySelector('#btnRootRefresh').onclick = () => refreshDriveView(true);
  driveContainer.querySelector('#btnMountExternal').onclick = () => openExternalMountModal(null);
  driveContainer.querySelector('#btnRootTransfers').onclick = () => openTransferCenterModal();
  const emptyMount = driveContainer.querySelector('#btnEmptyMount');
  if (emptyMount) emptyMount.onclick = () => openExternalMountModal(null);

  driveContainer.querySelectorAll('[data-kfilter]').forEach(btn => {
    btn.onclick = () => {
      kindFilter = btn.dataset.kfilter;
      renderDriveRootDirectory();
    };
  });

  driveContainer.querySelectorAll('[data-vmode]').forEach(btn => {
    btn.onclick = () => {
      viewMode = btn.dataset.vmode === 'list' ? 'list' : 'grid';
      try { localStorage.setItem(ROOT_VIEW_STORAGE_KEY, viewMode); } catch {}
      renderDriveRootDirectory();
    };
  });

  const searchInput = driveContainer.querySelector('#driveSearchInput');
  if (searchInput) {
    searchInput.oninput = () => {
      searchQuery = searchInput.value;
      const pos = searchInput.selectionStart;
      renderDriveRootDirectory();
      const next = driveContainer.querySelector('#driveSearchInput');
      if (next) {
        next.focus();
        try { next.setSelectionRange(pos, pos); } catch {}
      }
    };
  }

  driveContainer.querySelectorAll('[data-open-id]').forEach(btn => {
    btn.onclick = (e) => {
      e.preventDefault();
      e.stopPropagation();
      const m = driveMounts.find(x => x.id === btn.dataset.openId);
      if (m) navigateTo(`drive/${encodeURIComponent(m.mount_name)}`);
    };
  });

  driveContainer.querySelectorAll('.drive-more-btn[data-more-id]').forEach(btn => {
    btn.onclick = (e) => {
      e.preventDefault();
      e.stopPropagation();
      const m = driveMounts.find(x => x.id === btn.dataset.moreId);
      if (m) {
        const rect = btn.getBoundingClientRect();
        openDriveContextMenu(m, rect.left - 150, rect.bottom + 4);
      }
    };
  });

  const syncRootSelection = (nextId) => {
    selectedRootMountId = nextId || '';
    driveContainer.querySelectorAll('[data-mount-id]').forEach(node => {
      node.classList.toggle('selected', node.dataset.mountId === selectedRootMountId);
    });
  };

  let lastRootTapId = '';
  let lastRootTapAt = 0;
  let suppressRootDblUntil = 0;

  driveContainer.querySelectorAll('[data-mount-id]').forEach(el => {
    el.onclick = (e) => {
      if (e.target.closest('button')) return;
      e.preventDefault();
      e.stopPropagation();
      const id = el.dataset.mountId;
      const now = Date.now();
      if (lastRootTapId === id && (now - lastRootTapAt) <= 350) {
        lastRootTapId = '';
        lastRootTapAt = 0;
        suppressRootDblUntil = now + 480;
        const m = driveMounts.find(x => x.id === id);
        if (m) navigateTo(`drive/${encodeURIComponent(m.mount_name)}`);
        return;
      }
      lastRootTapId = id;
      lastRootTapAt = now;
      syncRootSelection(id);
    };
    el.ondblclick = (e) => {
      if (e.target.closest('button')) return;
      e.preventDefault();
      e.stopPropagation();
      if (Date.now() < suppressRootDblUntil) return;
      lastRootTapId = '';
      lastRootTapAt = 0;
      suppressRootDblUntil = Date.now() + 480;
      const m = driveMounts.find(x => x.id === el.dataset.mountId);
      if (m) navigateTo(`drive/${encodeURIComponent(m.mount_name)}`);
    };
    el.onkeydown = (e) => {
      if (e.key === 'Enter') {
        const m = driveMounts.find(x => x.id === el.dataset.mountId);
        if (m) navigateTo(`drive/${encodeURIComponent(m.mount_name)}`);
      }
    };
    el.oncontextmenu = (e) => {
      e.preventDefault();
      e.stopPropagation();
      syncRootSelection(el.dataset.mountId);
      const m = driveMounts.find(x => x.id === el.dataset.mountId);
      if (m) openDriveContextMenu(m, e.clientX, e.clientY);
    };
  });

  const browser = driveContainer.querySelector('#driveRootBrowser');
  if (browser) {
    browser.onclick = (e) => {
      if (e.target.closest('[data-mount-id]') || e.target.closest('button')) return;
      syncRootSelection('');
    };
    browser.oncontextmenu = (e) => {
      if (e.target.closest('[data-mount-id]')) return;
      e.preventDefault();
      openRootBackgroundMenu(e.clientX, e.clientY);
    };
  }
}

// ==================== 2. Context Menus, Properties & Unified Settings Modal ====================

function positionMenu(menu, x, y) {
  document.body.appendChild(menu);
  const vw = window.innerWidth;
  const vh = window.innerHeight;
  const mw = menu.offsetWidth || 206;
  const mh = menu.offsetHeight || 220;
  menu.style.left = Math.max(8, Math.min(x, vw - mw - 8)) + 'px';
  menu.style.top = Math.max(8, Math.min(y, vh - mh - 8)) + 'px';
  activeCtxMenu = menu;
}

function openRootBackgroundMenu(x, y) {
  closeContextMenu();
  const menu = document.createElement('div');
  menu.className = 'drive-ctx-menu';
  menu.innerHTML = `
    <button type="button" class="drive-ctx-item" data-act="mount">➕ 挂载硬盘 / 网盘</button>
    <button type="button" class="drive-ctx-item" data-act="webdav">⚙ WebDAV 账号与服务设置</button>
    <div class="drive-ctx-sep"></div>
    <button type="button" class="drive-ctx-item" data-act="refresh">↻ 刷新根目录</button>
  `;
  positionMenu(menu, x, y);
  menu.onclick = (e) => {
    e.stopPropagation();
    const btn = e.target.closest('[data-act]');
    if (!btn) return;
    const act = btn.dataset.act;
    closeContextMenu();
    if (act === 'mount') openExternalMountModal(null);
    else if (act === 'webdav') openPerDriveWebDAVSettingsModal(driveMounts[0] || null, true);
    else if (act === 'refresh') refreshDriveView(true);
  };
}

function openDriveContextMenu(m, x, y) {
  closeContextMenu();
  const isNode = m.kind === 'node';
  const menu = document.createElement('div');
  menu.className = 'drive-ctx-menu';
  menu.innerHTML = `
    <button type="button" class="drive-ctx-item" data-act="open">打开</button>
    <button type="button" class="drive-ctx-item" data-act="rename">重命名</button>
    <button type="button" class="drive-ctx-item" data-act="webdav">WebDAV 设置</button>
    <button type="button" class="drive-ctx-item" data-act="settings">${isNode ? '存储目录' : '挂载配置'}</button>
    ${!isNode ? `<button type="button" class="drive-ctx-item" data-act="test">测试连接</button>` : ''}
    <div class="drive-ctx-sep"></div>
    ${!isNode ? `<button type="button" class="drive-ctx-item danger" data-act="unmount">卸载</button>` : ''}
    <button type="button" class="drive-ctx-item" data-act="props">属性</button>
  `;
  positionMenu(menu, x, y);

  menu.onclick = async (e) => {
    e.stopPropagation();
    const btn = e.target.closest('[data-act]');
    if (!btn) return;
    const act = btn.dataset.act;
    closeContextMenu();
    if (act === 'open') {
      navigateTo(`drive/${encodeURIComponent(m.mount_name)}`);
    } else if (act === 'rename') {
      openRenameDriveModal(m);
    } else if (act === 'webdav') {
      openPerDriveWebDAVSettingsModal(m, false);
    } else if (act === 'settings') {
      if (isNode) openNodeDriveCfgModal(m);
      else openExternalMountModal(m);
    } else if (act === 'test') {
      try {
        toast('正在测试网盘连通性...', 'info');
        const r = await api(`/api/drive/mounts/${encodeURIComponent(m.id)}/test`, { method: 'POST' });
        if (r.quota_error) {
          toast(`连接正常（共 ${r.item_count ?? 0} 项），但额度查询失败：${r.quota_error}`, 'warn');
        } else {
          const quotaText = r.disk_total
            ? (r.quota_is_free_tier
              ? `（已存 ${fmtBytes(r.disk_used)} / 月免费额度 ${fmtBytes(r.disk_total)}）`
              : `（已用 ${fmtBytes(r.disk_used)} / ${fmtBytes(r.disk_total)}）`)
            : '';
          toast(`连接正常：共 ${r.item_count ?? 0} 项${quotaText}`, 'ok');
        }
        if (r.disk_total > 0) await refreshDriveView(true);
      } catch (err) {
        toast(err.message, 'err');
      }
    } else if (act === 'props') {
      openDrivePropertiesModal(m);
    } else if (act === 'unmount') {
      const unmountMsg = m.kind === 'node_dir'
        ? `确定卸载节点硬盘「${m.mount_name}」（${m.root_dir || ''}，固定 ID: ${m.id}）吗？仅移除网盘挂载，不会删除服务器上的真实文件。`
        : `确定卸载外部网盘「${m.mount_name}」（固定 ID: ${m.id}）吗？仅移除挂载，不会删除云端真实文件。`;
      if (!confirm(unmountMsg)) return;
      try {
        await api(`/api/drive/mounts/${encodeURIComponent(m.id)}`, { method: 'DELETE' });
        toast(m.kind === 'node_dir' ? '节点硬盘挂载已移除' : '外部网盘已卸载', 'ok');
        if (selectedMountKey && findMountByKey(selectedMountKey)?.id === m.id) {
          selectedMountKey = '';
        }
        await refreshDriveView(true);
      } catch (err) {
        toast(err.message, 'err');
      }
    }
  };
}

function openDrivePropertiesModal(m) {
  const km = kindMeta(m.kind);
  const isNode = m.kind === 'node';
  const isNodeDir = m.kind === 'node_dir';
  const created = m.created_at ? new Date(m.created_at).toLocaleString() : '-';

  const card = showModal(`
    <div style="display:flex;align-items:center;gap:11px;margin-bottom:4px">
      <div class="drive-tile-icon ${km.cls}" style="width:38px;height:38px;border-radius:9px">${km.svg}</div>
      <div style="min-width:0">
        <h3 style="margin:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(m.mount_name)} — 属性</h3>
        <div class="muted" style="font-size:12px">${esc(km.label)} · 根目录位置 <code class="mono">/${esc(m.mount_name)}</code></div>
      </div>
    </div>

    <div class="prop-id-banner">
      <div style="min-width:0">
        <div class="muted" style="font-size:11px">固定 ID（不可变 · 由来源机器名与 IP 等指纹锁定）</div>
        <div class="mono" style="font-size:14px;font-weight:700;color:var(--ui-accent);margin-top:2px">${esc(m.id)}</div>
      </div>
      <button type="button" class="btn sm" id="pCopyID">复制 ID</button>
    </div>

    <table class="prop-table">
      <tr>
        <th>当前名称</th>
        <td><strong>${esc(m.mount_name)}</strong> <span class="muted" style="font-size:11.5px">（可随时重命名，不影响固定 ID）</span></td>
      </tr>
      <tr>
        <th>${isNode ? '原始机器名' : '初始挂载名'}</th>
        <td>${esc(m.origin_name || '-')}</td>
      </tr>
      ${isNode ? `
        <tr><th>来源 IP</th><td class="mono">${esc(m.origin_ip || m.public_ip || '-')}</td></tr>
        <tr><th>节点 ID</th><td class="mono">${esc(m.node_id || '-')}</td></tr>
        <tr><th>机器物理目录</th><td class="mono">${esc(m.effective_root_dir || m.root_dir || '/srv/omnipulse-drive')}</td></tr>
      ` : isNodeDir ? `
        <tr><th>所属服务器</th><td><strong>${esc(m.node_alias || m.node_id || '-')}</strong> <span class="muted mono" style="font-size:11px">${esc(m.node_id || '')}</span></td></tr>
        <tr><th>来源 IP</th><td class="mono">${esc(m.public_ip || '-')}</td></tr>
        <tr><th>机器物理目录</th><td class="mono">${esc(m.effective_root_dir || m.root_dir || '-')}</td></tr>
      ` : `
        <tr><th>远端来源</th><td class="mono">${esc(m.origin_ip || '-')}</td></tr>
      `}
      <tr>
        <th>来源指纹</th>
        <td class="mono" style="font-size:11.5px;color:var(--ui-text-2)">${esc(m.origin_fingerprint || '-')}</td>
      </tr>
      <tr>
        <th>${(m.quota_is_free_tier || (m.kind === 's3' && m.disk_total > 0)) ? '月免费存储额度' : '容量统计'}</th>
        <td>${(m.quota_is_free_tier || (m.kind === 's3' && m.disk_total > 0))
          ? `已存 ${fmtBytes(m.disk_used || 0)} / 月免费额度 ${fmtBytes(m.disk_total)}（${m.disk_used > m.disk_total ? `已超出 ${fmtBytes(m.disk_used - m.disk_total)}，超额按量计费` : `剩余免费额度 ${fmtBytes(m.disk_total - m.disk_used)}，无固定容量上限`}）`
          : (m.disk_total > 0
            ? `已用 ${fmtBytes(m.disk_used)} / 共 ${fmtBytes(m.disk_total)}（可用 ${fmtBytes(Math.max(0, m.disk_total - m.disk_used))}）`
            : (isNode ? `已用 ${fmtBytes(m.disk_used || 0)}` : (m.kind === 's3' ? '对象存储按量计费（S3 协议无固定总容量）' : '外部网盘动态容量')))}</td>
      </tr>
      <tr>
        <th>创建时间</th>
        <td>${esc(created)}</td>
      </tr>
    </table>

    <div class="btn-row" style="justify-content:flex-end;margin-top:12px">
      <button type="button" class="btn primary sm" id="pClose">关闭</button>
    </div>
  `);

  card.querySelector('#pCopyID').onclick = () => copyText(m.id);
  card.querySelector('#pClose').onclick = closeModal;
}

async function openPerDriveWebDAVSettingsModal(initialMount = null, allowSwitchDrive = false) {
  if (!driveMounts.length) {
    try {
      const res = await api('/api/drive/mounts');
      driveMounts = Array.isArray(res?.mounts) ? res.mounts : [];
    } catch {}
  }
  let m = initialMount ? (driveMounts.find(x => x.id === initialMount.id) || initialMount) : (driveMounts[0] || null);
  if (!m) {
    const card = showModal(`
      <h3>⚙ 网盘设置</h3>
      <div class="muted" style="font-size:13px">当前暂无已挂载的驱动器，请先接入服务器节点或挂载外部网盘。</div>
      <div class="btn-row" style="justify-content:flex-end;margin-top:12px">
        <button type="button" class="btn primary sm" id="wdEmptyClose">关闭</button>
      </div>
    `);
    card.querySelector('#wdEmptyClose').onclick = closeModal;
    return;
  }

  // Fetch freshest single-mount state
  try {
    const fresh = await api(`/api/drive/mounts/${encodeURIComponent(m.id)}`);
    if (fresh && fresh.id) {
      m = fresh;
      const idx = driveMounts.findIndex(x => x.id === m.id);
      if (idx >= 0) driveMounts[idx] = m;
    }
  } catch {}

  let mode = m.webdav_auth_mode === 'custom' ? 'custom' : 'system';
  const davURL = getDriveWebDAVURL(m);
  const km = kindMeta(m.kind);
  const sysUser = m.system_username || 'admin';

  const card = showModal(`
    <div style="display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap">
      <div style="display:flex;align-items:center;gap:10px;min-width:0">
        <div class="drive-tile-icon ${km.cls}" style="width:34px;height:34px;border-radius:8px">${km.svg}</div>
        <div style="min-width:0">
          <h3 style="margin:0;font-size:15.5px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(m.mount_name)} — WebDAV 设置</h3>
          <div class="muted" style="font-size:11.5px">${esc(km.label)} · 每个驱动器独立 WebDAV 与认证</div>
        </div>
      </div>
      ${allowSwitchDrive && driveMounts.length > 1 ? `
        <select id="wdPickDrive" style="max-width:170px;height:32px;font-size:12.5px">
          ${driveMounts.map(x => `<option value="${esc(x.id)}" ${x.id === m.id ? 'selected' : ''}>${esc(x.mount_name)}</option>`).join('')}
        </select>
      ` : ''}
    </div>

    <div style="display:flex;align-items:center;justify-content:space-between;padding:10px 12px;border-radius:var(--ui-radius-sm);background:var(--ui-surface-2);border:1px solid var(--ui-border)">
      <div>
        <div style="font-size:13px;font-weight:600">启用本盘 WebDAV 服务</div>
        <div class="muted" style="font-size:11.5px">独立控制「${esc(m.mount_name)}」的 WebDAV 访问开关</div>
      </div>
      <label class="switch">
        <input type="checkbox" id="wdEnabled" ${m.webdav_enabled !== false ? 'checked' : ''}>
        <span class="slider"></span>
      </label>
    </div>

    <div class="form-row">
      <label>本盘独立 WebDAV 地址</label>
      <div class="webdav-addr-row">
        <input id="wdDriveUrl" class="input mono" readonly value="${esc(davURL)}">
        <button type="button" id="wdCopyUrl" class="btn sm">复制</button>
      </div>
    </div>

    <div class="form-row">
      <label>本盘 WebDAV 账号密码认证</label>
      <div class="auth-mode-grid">
        <div class="auth-mode-card ${mode === 'system' ? 'active' : ''}" data-wd-mode="system">
          <div class="auth-mode-card-head">
            <input type="radio" name="wdAuthMode" value="system" ${mode === 'system' ? 'checked' : ''}>
            <span>沿用系统账号密码</span>
          </div>
          <div class="auth-mode-card-desc">
            直接使用主面板账号（<code class="mono">${esc(sysUser)}</code>）与登录密码，改密自动同步。
          </div>
        </div>
        <div class="auth-mode-card ${mode === 'custom' ? 'active' : ''}" data-wd-mode="custom">
          <div class="auth-mode-card-head">
            <input type="radio" name="wdAuthMode" value="custom" ${mode === 'custom' ? 'checked' : ''}>
            <span>自定义本盘账号密码</span>
          </div>
          <div class="auth-mode-card-desc">
            仅为「${esc(m.mount_name)}」设置独立账号密码，与其他盘及面板密码完全隔离。
          </div>
        </div>
      </div>
    </div>

    <div id="wdCustomBox" class="${mode === 'custom' ? '' : 'hidden'}" style="display:flex;flex-direction:column;gap:10px;padding:12px;border-radius:var(--ui-radius-sm);background:var(--ui-surface-2);border:1px solid var(--ui-border)">
      <div class="form-row">
        <label>本盘 WebDAV 账号</label>
        <input id="wdCustomUser" class="input mono" value="${esc(m.webdav_username || '')}" placeholder="例如 webdav">
      </div>
      <div class="form-row">
        <label>本盘 WebDAV 密码</label>
        <div class="webdav-addr-row">
          <input id="wdCustomPass" type="text" class="input mono masked-secret" autocomplete="off" spellcheck="false" data-lpignore="true" data-1p-ignore="true" placeholder="${m.webdav_password_set ? '已设置密码（留空保持不变）' : '输入不少于 4 位的密码'}">
          <button type="button" id="wdTogglePass" class="btn sm">显示</button>
          <button type="button" id="wdGenPass" class="btn sm">随机生成</button>
        </div>
      </div>
    </div>

    <div class="btn-row" style="justify-content:flex-end;margin-top:6px;padding-top:8px;border-top:1px solid var(--ui-border)">
      <button type="button" class="btn sm" id="wdCancel">取消</button>
      <button type="button" class="btn primary sm" id="wdSave">保存设置</button>
    </div>
  `);

  const pickSel = card.querySelector('#wdPickDrive');
  if (pickSel) {
    pickSel.onchange = () => {
      const next = driveMounts.find(x => x.id === pickSel.value);
      if (next) openPerDriveWebDAVSettingsModal(next, true);
    };
  }

  const customBox = card.querySelector('#wdCustomBox');
  const setMode = (next) => {
    mode = next;
    card.querySelectorAll('[data-wd-mode]').forEach(el => {
      const active = el.dataset.wdMode === mode;
      el.classList.toggle('active', active);
      const radio = el.querySelector('input[type="radio"]');
      if (radio) radio.checked = active;
    });
    customBox.classList.toggle('hidden', mode !== 'custom');
  };
  card.querySelectorAll('[data-wd-mode]').forEach(el => {
    el.onclick = () => setMode(el.dataset.wdMode);
  });

  card.querySelector('#wdCopyUrl').onclick = () => copyText(davURL);
  card.querySelector('#wdCancel').onclick = closeModal;

  const passInput = card.querySelector('#wdCustomPass');
  const toggleBtn = card.querySelector('#wdTogglePass');
  toggleBtn.onclick = () => {
    const isPwd = passInput.type === 'password';
    passInput.type = isPwd ? 'text' : 'password';
    toggleBtn.textContent = isPwd ? '隐藏' : '显示';
  };
  card.querySelector('#wdGenPass').onclick = () => {
    passInput.value = generateStrongPassword(20);
    passInput.type = 'text';
    toggleBtn.textContent = '隐藏';
    copyText(passInput.value);
    toast('已生成高强度随机密码并复制到剪贴板', 'ok');
  };

  card.querySelector('#wdSave').onclick = async () => {
    try {
      const payload = {
        webdav_enabled: card.querySelector('#wdEnabled').checked,
        webdav_auth_mode: mode,
      };
      if (mode === 'custom') {
        payload.webdav_username = card.querySelector('#wdCustomUser').value.trim();
        payload.webdav_password = passInput.value;
      }
      const res = await api(`/api/drive/mounts/${encodeURIComponent(m.id)}/webdav`, { method: 'PUT', json: payload });
      if (res && res.mount) {
        const idx = driveMounts.findIndex(x => x.id === res.mount.id);
        if (idx >= 0) driveMounts[idx] = res.mount;
      }
      closeModal();
      toast(`「${m.mount_name}」的 WebDAV 设置已保存并即时生效`, 'ok');
    } catch (err) {
      toast(err.message, 'err');
    }
  };

}

function openRenameDriveModal(m) {
  const card = showModal(`
    <h3>重命名驱动器</h3>
    <div class="muted" style="font-size:12px">
      修改驱动器名称后，根目录下的名称与 WebDAV 子目录将同步更新；右键「属性」中的固定 ID（<code class="mono">${esc(m.id)}</code>）永久不变。
    </div>
    <div class="form-row">
      <label>新的驱动器名称</label>
      <input id="rnName" class="input" value="${esc(m.mount_name)}" maxlength="48" placeholder="例如：西雅图节点、Google盘">
    </div>
    <div class="btn-row" style="justify-content:flex-end;margin-top:8px">
      <button type="button" class="btn sm" id="rnCancel">取消</button>
      <button type="button" class="btn primary sm" id="rnSave">确认重命名</button>
    </div>
  `);
  const inp = card.querySelector('#rnName');
  inp.focus();
  inp.select();
  card.querySelector('#rnCancel').onclick = closeModal;
  const submit = async () => {
    const next = inp.value.trim();
    if (!next) return toast('名称不能为空', 'err');
    try {
      await api(`/api/drive/mounts/${encodeURIComponent(m.id)}`, {
        method: 'PUT',
        json: { mount_name: next },
      });
      if (selectedMountKey && (selectedMountKey === m.mount_name || selectedMountKey === m.id)) {
        selectedMountKey = next;
        mountedIframeKey = '';
      }
      closeModal();
      toast(`已重命名为「${next}」`, 'ok');
      await refreshDriveView(true);
    } catch (err) {
      toast(err.message, 'err');
    }
  };
  card.querySelector('#rnSave').onclick = submit;
  inp.onkeydown = (e) => { if (e.key === 'Enter') submit(); };
}

function openNodeDriveCfgModal(m) {
  const card = showModal(`
    <h3>存储目录 — ${esc(m.mount_name)}</h3>
    <div class="muted" style="font-size:12px">
      设置此机器上网盘文件的保存目录与启停状态（无目录写权限时会自动回退到用户数据目录）。
    </div>
    <label class="check-item" style="margin-top:6px">
      <input type="checkbox" id="dCfgEn" ${m.enabled ? 'checked' : ''}>
      <span>启用本机网盘</span>
    </label>
    <div class="form-row">
      <label>存储目录</label>
      <input id="dCfgRoot" class="input mono" value="${esc(m.root_dir || '/srv/omnipulse-drive')}" placeholder="/srv/omnipulse-drive">
    </div>
    ${m.last_err ? `<div class="callout-warn" style="font-size:12px">最近告警：${esc(m.last_err)}</div>` : ''}
    <div class="btn-row" style="justify-content:flex-end;margin-top:8px">
      <button type="button" class="btn sm" id="dCfgCancel">取消</button>
      <button type="button" class="btn primary sm" id="dCfgSave">保存</button>
    </div>
  `);
  card.querySelector('#dCfgCancel').onclick = closeModal;
  card.querySelector('#dCfgSave').onclick = async () => {
    try {
      await api(`/api/drive/nodes/${encodeURIComponent(m.node_id)}/toggle`, {
        method: 'POST',
        json: {
          enabled: card.querySelector('#dCfgEn').checked,
          root_dir: card.querySelector('#dCfgRoot').value.trim() || '/srv/omnipulse-drive',
          webdav_enabled: m.node_lan_webdav !== false,
        },
      });
      closeModal();
      toast('存储目录设置已保存', 'ok');
      mountedIframeKey = '';
      await refreshDriveView(true);
    } catch (err) {
      toast(err.message, 'err');
    }
  };
}

function openExternalMountModal(existing) {
  const isEdit = !!existing;
  const initKind = existing ? existing.kind : 'node_dir';
  const c = (existing && existing.config) || {};
  const serverNodes = driveMounts.filter(x => x.kind === 'node' && x.node_id);

  const card = showModal(`
    <h3>${isEdit ? `编辑挂载配置 — ${esc(existing.mount_name)}` : '挂载节点硬盘 / 外部网盘到根目录'}</h3>
    <div class="muted" style="font-size:12px">
      支持挂载服务器附加硬盘目录（如 <code class="mono">/data</code>）及外部云盘，并列显示在网盘根目录并自动纳入统一 WebDAV 访问。
    </div>
    <div class="form-grid" style="margin-top:4px">
      <div class="form-row">
        <label>存储类型</label>
        <select id="emKind" ${isEdit ? 'disabled' : ''}>
          <option value="node_dir" ${initKind === 'node_dir' ? 'selected' : ''}>节点本地硬盘 / 目录（附加盘）</option>
          <option value="gdrive" ${initKind === 'gdrive' ? 'selected' : ''}>Google Drive</option>
          <option value="onedrive" ${initKind === 'onedrive' ? 'selected' : ''}>Microsoft OneDrive</option>
          <option value="webdav" ${initKind === 'webdav' ? 'selected' : ''}>外部 WebDAV (Alist / Nextcloud / NAS)</option>
          <option value="s3" ${initKind === 's3' ? 'selected' : ''}>S3 / Cloudflare R2 / MinIO</option>
        </select>
      </div>
      <div class="form-row">
        <label>驱动器名称（可随时重命名）</label>
        <input id="emName" class="input" value="${esc(existing ? existing.mount_name : '')}" placeholder="例如：Azure东京-data、GoogleDrive">
      </div>
    </div>

    <div id="emFields" style="display:flex;flex-direction:column;gap:10px;margin-top:4px"></div>

    ${isEdit ? `
      <label class="check-item" style="margin-top:4px">
        <input type="checkbox" id="emEnabled" ${existing.enabled !== false ? 'checked' : ''}>
        <span>启用此挂载</span>
      </label>
    ` : ''}

    <div class="btn-row" style="justify-content:flex-end;margin-top:10px">
      <button type="button" class="btn sm" id="emCancel">取消</button>
      <button type="button" class="btn primary sm" id="emSave">${isEdit ? '保存配置' : '确认挂载'}</button>
    </div>
  `);

  const kindSel = card.querySelector('#emKind');
  const fieldsHost = card.querySelector('#emFields');
  const nameInput = card.querySelector('#emName');
  let autoSuggestedName = '';
  let diskFetchSeq = 0;

  async function loadNodeDiskChips(nodeId) {
    const chipBox = card.querySelector('#fNodeDiskChips');
    if (!chipBox) return;
    if (!nodeId) {
      chipBox.innerHTML = '<span class="muted" style="font-size:11.5px">请先选择目标服务器节点</span>';
      return;
    }
    const seq = ++diskFetchSeq;
    chipBox.innerHTML = '<span class="muted" style="font-size:11.5px">正在探测该节点已挂载的硬盘分区...</span>';
    try {
      const res = await api(`/api/nodes/${encodeURIComponent(nodeId)}/status`);
      if (seq !== diskFetchSeq || !chipBox.isConnected) return;
      const disks = Array.isArray(res?.live?.disks) ? res.live.disks : [];
      const extraDisks = disks.filter(d => d && d.mount && d.mount !== '/' && d.mount !== '/boot' && !String(d.mount).startsWith('/boot/'));
      if (extraDisks.length === 0) {
        chipBox.innerHTML = '<span class="muted" style="font-size:11.5px">未检测到额外数据分区（可直接手动输入服务器上的任意目录路径，如 <code class="mono">/data</code>）</span>';
        return;
      }
      const nodeMeta = serverNodes.find(n => n.node_id === nodeId);
      const nodeLabel = (nodeMeta && (nodeMeta.node_alias || nodeMeta.mount_name)) || nodeId;
      chipBox.innerHTML = extraDisks.map(d => `
        <button type="button" class="drive-disk-chip" data-pick-mount="${esc(d.mount)}" title="${esc(d.device || '')} (${esc(d.fs_type || '')})">
          <span>💾 <strong class="mono">${esc(d.mount)}</strong></span>
          <span class="muted mono">${fmtBytes(d.total || 0)}</span>
        </button>
      `).join('');
      chipBox.querySelectorAll('[data-pick-mount]').forEach(btn => {
        btn.onclick = () => {
          const mp = btn.dataset.pickMount || '';
          const rootEl = card.querySelector('#fRoot');
          if (rootEl) rootEl.value = mp;
          const leaf = mp.replace(/^\/+/, '').replace(/\//g, '-') || 'disk';
          const suggested = `${nodeLabel}-${leaf}`;
          if (!isEdit && nameInput && (!nameInput.value.trim() || nameInput.value.trim() === autoSuggestedName)) {
            nameInput.value = suggested;
            autoSuggestedName = suggested;
          }
          chipBox.querySelectorAll('.drive-disk-chip').forEach(b => b.classList.toggle('active', b === btn));
        };
      });
    } catch {
      if (seq !== diskFetchSeq || !chipBox.isConnected) return;
      chipBox.innerHTML = '<span class="muted" style="font-size:11.5px">节点离线或暂无法读取分区列表，可直接在下方手动输入路径</span>';
    }
  }

  function secretRowHtml({ id, field, label, isSet, placeholder = '', mono = true }) {
    const canReveal = isEdit && isSet;
    const inputCls = mono ? 'input mono masked-secret' : 'input masked-secret';
    return `
      <div class="form-row">
        <label>${esc(label)}</label>
        <div class="secret-input-row">
          <input id="${id}" type="text" class="${inputCls}" autocomplete="off" spellcheck="false" data-lpignore="true" data-1p-ignore="true" placeholder="${esc(isSet ? '已配置（留空不变）' : placeholder)}">
          ${canReveal ? `<button type="button" class="btn sm secret-eye-btn" data-reveal-field="${esc(field)}" data-reveal-target="rev_${id}" title="查看已保存的密钥">👁</button>` : ''}
        </div>
        ${canReveal ? `<div id="rev_${id}" class="secret-reveal-box hidden"></div>` : ''}
      </div>
    `;
  }

  function bindSecretRevealFields() {
    if (!isEdit || !existing) return;
    fieldsHost.querySelectorAll('[data-reveal-field]').forEach((btn) => {
      const field = btn.dataset.revealField;
      const panel = fieldsHost.querySelector('#' + btn.dataset.revealTarget);
      if (!field || !panel) return;
      bindSecretReveal({
        button: btn,
        panel,
        fetchValue: async () => {
          const r = await api(`/api/drive/mounts/${encodeURIComponent(existing.id)}/reveal`, {
            method: 'POST',
            json: { field },
          });
          return r && r.value ? r.value : '';
        },
      });
    });
  }

  function renderFields() {
    const k = kindSel.value;
    if (k === 'node_dir') {
      const st = getWorkModeState();
      const defaultNodeId = c.node_id || (st.workMode === 'single' && st.focusNode && serverNodes.some(n => n.node_id === st.focusNode) ? st.focusNode : (serverNodes[0]?.node_id || ''));
      const nodeOptions = serverNodes.length
        ? serverNodes.map(n => {
            const label = n.node_alias || n.mount_name || n.node_id;
            const onlineTxt = (n.node_status === 'online' || n.mesh_fallback_reachable) ? '在线' : '离线';
            return `<option value="${esc(n.node_id)}" ${n.node_id === defaultNodeId ? 'selected' : ''}>${esc(label)} (${esc(n.public_ip || n.node_id)} · ${onlineTxt})</option>`;
          }).join('')
        : '<option value="">暂无可用服务器节点</option>';
      fieldsHost.innerHTML = `
        <div class="form-row">
          <label>所属服务器节点</label>
          <select id="fNodeId">${nodeOptions}</select>
        </div>
        <div class="form-row">
          <label>快捷选择该节点已挂载的附加硬盘</label>
          <div id="fNodeDiskChips" class="drive-disk-chips"></div>
        </div>
        <div class="form-row">
          <label>节点物理目录（绝对路径）</label>
          <input id="fRoot" class="input mono" value="${esc(c.root_path || '')}" placeholder="例如：/data 或 /mnt/disk2">
        </div>
        <div class="muted" style="font-size:11.5px">
          提示：目录须已在目标服务器上存在（如刚挂载的 64GB 盘 <code class="mono">/data</code>）。为安全起见不允许挂载 <code class="mono">/</code> 或 <code class="mono">/proc</code>、<code class="mono">/sys</code>、<code class="mono">/dev</code>、<code class="mono">/boot</code>；卸载仅移除网盘入口，不会删除真实文件。
        </div>
      `;
      const nodeSel = card.querySelector('#fNodeId');
      if (nodeSel) {
        loadNodeDiskChips(nodeSel.value);
        nodeSel.onchange = () => loadNodeDiskChips(nodeSel.value);
      }
    } else if (k === 'webdav') {
      fieldsHost.innerHTML = `
        <div class="form-row"><label>远端 WebDAV URL</label><input id="fUrl" class="input mono" value="${esc(c.url || '')}" placeholder="https://dav.example.com/dav/"></div>
        <div class="form-grid">
          <div class="form-row"><label>账号</label><input id="fUser" class="input" value="${esc(c.username || '')}"></div>
          ${secretRowHtml({ id: 'fPass', field: 'password', label: `密码${c.has_password ? '（留空保持不变）' : ''}`, isSet: !!c.has_password, mono: false })}
        </div>
        <div class="form-row"><label>子目录前缀（可选）</label><input id="fRoot" class="input mono" value="${esc(c.root_path || '')}" placeholder="例如：backup"></div>
      `;
    } else if (k === 'gdrive') {
      fieldsHost.innerHTML = `
        ${secretRowHtml({ id: 'fAccess', field: 'access_token', label: 'Access Token（直接测试用，或留空改用下方 OAuth2 自动续期）', isSet: !!c.has_access_token, placeholder: 'ya29....' })}
        <div class="form-grid">
          <div class="form-row"><label>OAuth Client ID</label><input id="fCid" class="input mono" value="${esc(c.client_id || '')}"></div>
          ${secretRowHtml({ id: 'fCsec', field: 'client_secret', label: 'OAuth Client Secret', isSet: !!c.has_client_secret })}
        </div>
        ${secretRowHtml({ id: 'fRef', field: 'refresh_token', label: 'Refresh Token（推荐，长期自动刷新）', isSet: !!c.has_refresh_token, placeholder: '1//0...' })}
        <div class="form-row"><label>根目录 Folder ID（留空为我的云端硬盘 root）</label><input id="fRootId" class="input mono" value="${esc(c.root_folder_id || '')}" placeholder="root"></div>
      `;
    } else if (k === 'onedrive') {
      fieldsHost.innerHTML = `
        ${secretRowHtml({ id: 'fAccess', field: 'access_token', label: 'Access Token（直接测试用，或留空改用下方 OAuth2 自动续期）', isSet: !!c.has_access_token })}
        <div class="form-grid">
          <div class="form-row"><label>Azure App Client ID</label><input id="fCid" class="input mono" value="${esc(c.client_id || '')}"></div>
          <div class="form-row"><label>Tenant ID（默认 common）</label><input id="fTenant" class="input mono" value="${esc(c.tenant_id || 'common')}"></div>
        </div>
        <div class="form-grid">
          ${secretRowHtml({ id: 'fCsec', field: 'client_secret', label: 'Client Secret（可选）', isSet: !!c.has_client_secret })}
          ${secretRowHtml({ id: 'fRef', field: 'refresh_token', label: 'Refresh Token', isSet: !!c.has_refresh_token })}
        </div>
        <div class="form-row"><label>根子目录（可选）</label><input id="fRoot" class="input mono" value="${esc(c.root_path || '')}" placeholder="例如：Documents"></div>
      `;
    } else if (k === 's3') {
      fieldsHost.innerHTML = `
        <div class="form-grid">
          <div class="form-row"><label>Endpoint URL</label><input id="fEp" class="input mono" value="${esc(c.endpoint || '')}" placeholder="https://<account>.r2.cloudflarestorage.com"></div>
          <div class="form-row"><label>Bucket 名称</label><input id="fBucket" class="input mono" value="${esc(c.bucket || '')}"></div>
        </div>
        <div class="form-grid">
          <div class="form-row"><label>Access Key ID</label><input id="fAk" class="input mono" value="${esc(c.access_key || '')}"></div>
          ${secretRowHtml({ id: 'fSk', field: 'secret_key', label: 'Secret Access Key', isSet: !!c.has_secret_key })}
        </div>
        <div class="form-grid">
          <div class="form-row"><label>Region（R2 填 auto）</label><input id="fRegion" class="input mono" value="${esc(c.region || 'auto')}"></div>
          <div class="form-row"><label>前缀目录（可选）</label><input id="fRoot" class="input mono" value="${esc(c.root_path || '')}"></div>
        </div>
        ${secretRowHtml({ id: 'fCfToken', field: 'cf_api_token', label: 'Cloudflare API Token（可选 · 用于在外层显示 R2 10GB 免费额度）', isSet: !!c.has_cf_api_token, placeholder: '仅 CF R2 需填，权限：Account → Workers R2 Storage: Read' })}
      `;
    }
    bindSecretRevealFields();
  }

  renderFields();
  kindSel.onchange = renderFields;
  card.querySelector('#emCancel').onclick = closeModal;

  card.querySelector('#emSave').onclick = async () => {
    const k = kindSel.value;
    const mountName = card.querySelector('#emName').value.trim();
    if (!mountName) return toast('请填写驱动器名称', 'err');
    const cfg = {};
    const val = (id) => {
      const el = card.querySelector('#' + id);
      return el ? el.value.trim() : '';
    };
    if (k === 'node_dir') {
      cfg.node_id = val('fNodeId');
      cfg.root_path = val('fRoot');
      if (!cfg.node_id) return toast('请选择所属服务器节点', 'err');
      if (!cfg.root_path || !cfg.root_path.startsWith('/')) return toast('请填写以 / 开头的绝对目录路径（如 /data）', 'err');
    } else if (k === 'webdav') {
      cfg.url = val('fUrl');
      cfg.username = val('fUser');
      cfg.password = val('fPass');
      cfg.root_path = val('fRoot');
    } else if (k === 'gdrive') {
      cfg.access_token = val('fAccess');
      cfg.client_id = val('fCid');
      cfg.client_secret = val('fCsec');
      cfg.refresh_token = val('fRef');
      cfg.root_folder_id = val('fRootId');
    } else if (k === 'onedrive') {
      cfg.access_token = val('fAccess');
      cfg.client_id = val('fCid');
      cfg.tenant_id = val('fTenant') || 'common';
      cfg.client_secret = val('fCsec');
      cfg.refresh_token = val('fRef');
      cfg.root_path = val('fRoot');
    } else if (k === 's3') {
      cfg.endpoint = val('fEp');
      cfg.bucket = val('fBucket');
      cfg.access_key = val('fAk');
      cfg.secret_key = val('fSk');
      cfg.region = val('fRegion') || 'auto';
      cfg.root_path = val('fRoot');
      cfg.cf_api_token = val('fCfToken');
    }

    try {
      if (isEdit) {
        await api(`/api/drive/mounts/${encodeURIComponent(existing.id)}`, {
          method: 'PUT',
          json: {
            mount_name: mountName,
            enabled: card.querySelector('#emEnabled').checked,
            config: cfg,
          },
        });
        toast(k === 'node_dir' ? '节点硬盘配置已保存' : '外部网盘配置已保存', 'ok');
        mountedIframeKey = '';
      } else {
        await api('/api/drive/mounts', {
          method: 'POST',
          json: { kind: k, mount_name: mountName, config: cfg },
        });
        toast(k === 'node_dir' ? `已挂载节点硬盘「${mountName}」到根目录` : `已挂载外部网盘「${mountName}」到根目录`, 'ok');
      }
      closeModal();
      await refreshDriveView(true);
    } catch (err) {
      toast(err.message, 'err');
    }
  };
}

// ==================== 3. Seamless Opened Drive View (Unified webdav-filemanager for Nodes & Cloud) ====================

function mountFullDriveIframe(m, iframeKey, iframeSrc) {
  if (mountedIframeKey === iframeKey && driveContainer.querySelector('iframe[data-embed-frame="drive"]')) {
    if (pendingNavigatePath) {
      const targetPath = pendingNavigatePath;
      pendingNavigatePath = '';
      const fr = driveContainer.querySelector('iframe[data-embed-frame="drive"]');
      if (fr && fr.contentWindow) {
        try {
          fr.contentWindow.postMessage({ type: 'omnipulse-drive-navigate', path: targetPath }, window.location.origin);
        } catch {}
      }
    }
    return;
  }
  mountedIframeKey = iframeKey;
  driveContainer.innerHTML = `
    <div class="drive-opened-shell">
      <div class="drive-iframe-host">
        <div id="driveIframeLoader" class="drive-iframe-loader">
          <div class="drive-iframe-loader-inner">
            <span class="drive-iframe-spinner"></span>
            <span>正在载入「${esc(m.mount_name)}」...</span>
          </div>
        </div>
      </div>
    </div>
  `;
  const host = driveContainer.querySelector('.drive-iframe-host');
  const loader = host.querySelector('#driveIframeLoader');
  const fr = document.createElement('iframe');
  fr.className = 'embed-frame';
  fr.setAttribute('data-embed-frame', 'drive');
  fr.style.cssText = 'position:relative;z-index:1;opacity:0;transition:opacity 0.12s ease';
  const initSub = normalizeDriveSubPath(pendingNavigatePath || currentDriveSubPath || '/');
  currentDriveSubPath = initSub;
  pendingNavigatePath = '';
  const effectiveSrc = initSub !== '/'
    ? `${iframeSrc}${iframeSrc.includes('?') ? '&' : '?'}initPath=${encodeURIComponent(initSub)}`
    : iframeSrc;

  const reveal = () => {
    fr.style.opacity = '1';
    if (loader && loader.parentNode) loader.remove();
    if (pendingNavigatePath && fr.contentWindow) {
      const targetPath = pendingNavigatePath;
      pendingNavigatePath = '';
      try {
        fr.contentWindow.postMessage({ type: 'omnipulse-drive-navigate', path: targetPath }, window.location.origin);
      } catch {}
    }
  };
  const onVis = (e) => {
    if (e.origin === window.location.origin && e.source === fr.contentWindow && e.data?.type === 'omnipulse-drive-visible') {
      window.removeEventListener('message', onVis);
      reveal();
    }
  };
  window.addEventListener('message', onVis);
  fr.src = effectiveSrc;
  fr.onload = () => {
    broadcastThemeToEmbeds(fr.contentWindow);
    setTimeout(() => {
      window.removeEventListener('message', onVis);
      reveal();
    }, 8000);
  };
  host.appendChild(fr);
}

function renderDriveOpened(m) {
  const km = kindMeta(m.kind);

  // Server disk: mount webdav-filemanager DIRECTLY at 100% viewport (ZERO duplicate bar!)
  if (m.kind === 'node') {
    if (m.enabled && (m.node_status === 'online' || m.mesh_fallback_reachable)) {
      mountFullDriveIframe(
        m,
        `node:${m.node_id}:${m.mount_name}`,
        `/embed/drive/${encodeURIComponent(m.node_id)}/`,
      );
      return;
    }

    // Disabled or offline node: render inside the exact same 📂 云盘文件管理器 shell
    mountedIframeKey = '';
    driveContainer.innerHTML = `
      <div class="opfm-container">
        ${renderUnifiedHeaderHTML(m.disk_used || 0, m.disk_total || 0, m.mount_name)}
        <div class="opfm-toolbar">
          <div class="opfm-nav-cluster">
            <button type="button" class="opfm-nav-mini-btn" disabled title="已在根目录">⬆</button>
            <button type="button" class="opfm-nav-mini-btn" id="btnOpenedRefresh" title="刷新状态">↻</button>
            <div class="opfm-breadcrumb">
              <a class="opfm-crumb opfm-crumb-home" data-nav href="/drive" title="返回全部存储首页">🏠</a>
              <span class="opfm-crumb-sep">›</span>
              <span class="opfm-crumb-host" id="opfmOpenedHostCrumb" title="右键切换机器/云盘">${esc(m.mount_name)}</span>
              <span class="opfm-crumb-colon">:</span>
              <span class="opfm-crumb opfm-crumb-slash active">/</span>
            </div>
          </div>
          <div class="opfm-actions">
            <button type="button" class="opfm-btn" id="btnNodeCfg">存储目录</button>
          </div>
        </div>
        <div class="opfm-browser">
          <div class="opfm-empty">
            <div class="drive-tile-icon ${km.cls} dimmed">${km.svg}</div>
            <div style="font-size:15px;font-weight:600;color:var(--ui-text)">
              ${!m.enabled ? `「${esc(m.mount_name)}」尚未启用网盘` : `节点「${esc(m.mount_name)}」当前离线`}
            </div>
            <div style="font-size:12.5px">
              ${!m.enabled ? '启用后即可在此直接管理文件，并自动出现在统一 WebDAV 根目录中。' : '节点恢复上线后即可正常读写文件。'}
            </div>
            ${!m.enabled ? `<button type="button" id="btnQuickEnable" class="btn primary sm" style="margin-top:4px">立即启用此机器网盘</button>` : ''}
          </div>
          <div class="opfm-footer">
            <span>${esc(m.mount_name)}:/</span>
            <span>点击左上角 🏠 返回全部存储</span>
          </div>
        </div>
      </div>
    `;
    driveContainer.querySelector('#opfmSettingsBtn').onclick = () => openPerDriveWebDAVSettingsModal(m, false);
    driveContainer.querySelector('#btnOpenedRefresh').onclick = () => refreshDriveView(true);
    driveContainer.querySelector('#btnNodeCfg').onclick = () => openNodeDriveCfgModal(m);
    const hostCrumbNode = driveContainer.querySelector('#opfmOpenedHostCrumb');
    if (hostCrumbNode) {
      hostCrumbNode.oncontextmenu = (e) => {
        e.preventDefault();
        e.stopPropagation();
        const r = hostCrumbNode.getBoundingClientRect();
        openDriveSwitcherMenu(m.id, r.left, r.bottom + 4);
      };
    }
    const qBtn = driveContainer.querySelector('#btnQuickEnable');
    if (qBtn) qBtn.onclick = () => openNodeDriveCfgModal(m);
    return;
  }

  // Node extra disk (node_dir) or External cloud drive (Google Drive / OneDrive / S3 / External WebDAV):
  // Uses the exact same full webdav-filemanager UI (grid/list, context menu, drag-upload, preview/edit, rename/move/copy)!
  const nodeDirOffline = m.kind === 'node_dir' && m.enabled !== false && m.node_status !== 'online' && !m.mesh_fallback_reachable;
  if (m.enabled !== false && !nodeDirOffline) {
    mountFullDriveIframe(
      m,
      `cloud:${m.id}:${m.mount_name}`,
      `/embed/drive/mount/${encodeURIComponent(m.id)}/`,
    );
    return;
  }

  // Disabled mount or offline node_dir: unified shell with quick config button
  mountedIframeKey = '';
  driveContainer.innerHTML = `
    <div class="opfm-container">
      ${renderUnifiedHeaderHTML(m.disk_used || 0, m.disk_total || 0, `${km.label} · ${m.mount_name}`)}
      <div class="opfm-toolbar">
        <div class="opfm-nav-cluster">
          <button type="button" class="opfm-nav-mini-btn" disabled title="已在根目录">⬆</button>
          <button type="button" class="opfm-nav-mini-btn" id="btnOpenedRefresh" title="刷新状态">↻</button>
          <div class="opfm-breadcrumb">
            <a class="opfm-crumb opfm-crumb-home" data-nav href="/drive" title="返回全部存储首页">🏠</a>
            <span class="opfm-crumb-sep">›</span>
            <span class="opfm-crumb-host" id="opfmOpenedHostCrumb">${esc(m.mount_name)}</span>
            <span class="opfm-crumb-colon">:</span>
            <span class="opfm-crumb opfm-crumb-slash active">/</span>
          </div>
        </div>
        <div class="opfm-actions">
          <button type="button" class="opfm-btn" id="btnCloudCfg">挂载配置</button>
        </div>
      </div>
      <div class="opfm-browser">
        <div class="opfm-empty">
          <div class="drive-tile-icon ${km.cls} dimmed">${km.svg}</div>
          <div style="font-size:15px;font-weight:600;color:var(--ui-text)">
            ${nodeDirOffline ? `所属节点「${esc(m.node_alias || m.node_id || m.mount_name)}」当前离线` : `「${esc(m.mount_name)}」已停用`}
          </div>
          <div style="font-size:12.5px">
            ${nodeDirOffline ? `节点恢复上线后即可访问目录 <code class="mono">${esc(m.root_dir || '')}</code>。` : '重新启用后即可使用完整网盘界面与 WebDAV 访问。'}
          </div>
          ${!nodeDirOffline ? '<button type="button" id="btnQuickCloudCfg" class="btn primary sm" style="margin-top:4px">编辑挂载配置</button>' : ''}
        </div>
        <div class="opfm-footer">
          <span>${esc(m.mount_name)}:/</span>
          <span>点击左上角 🏠 返回全部存储</span>
        </div>
      </div>
    </div>
  `;
  driveContainer.querySelector('#opfmSettingsBtn').onclick = () => openPerDriveWebDAVSettingsModal(m, false);
  driveContainer.querySelector('#btnOpenedRefresh').onclick = () => refreshDriveView(true);
  driveContainer.querySelector('#btnCloudCfg').onclick = () => openExternalMountModal(m);
  const quickCloudCfgBtn = driveContainer.querySelector('#btnQuickCloudCfg');
  if (quickCloudCfgBtn) quickCloudCfgBtn.onclick = () => openExternalMountModal(m);
  const hostCrumbCloud = driveContainer.querySelector('#opfmOpenedHostCrumb');
  if (hostCrumbCloud) {
    hostCrumbCloud.oncontextmenu = (e) => {
      e.preventDefault();
      e.stopPropagation();
      const r = hostCrumbCloud.getBoundingClientRect();
      openDriveSwitcherMenu(m.id, r.left, r.bottom + 4);
    };
  }
}
