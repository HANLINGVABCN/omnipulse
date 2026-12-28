import { esc, syncRoutePath, toast } from '../api.js';

let termPane = null;
let termSubTab = 'workspace'; // 'workspace' | 'settings'
let workbenchCtrl = null;
let workbenchLoading = null;
let pendingSSH = null;
let pendingSSHFiles = null;

export function setTerminalSubTab(tab) {
  termSubTab = tab === 'settings' ? 'settings' : 'workspace';
}

export function setPendingSSHOpen(opts) {
  pendingSSH = opts || null;
}

export function setPendingSSHFilesOpen(opts) {
  pendingSSHFiles = opts || null;
}

export function resetTerminalPane() {
  if (workbenchCtrl) {
    try { workbenchCtrl.unmount(); } catch {}
    workbenchCtrl = null;
  }
  workbenchLoading = null;
  termSubTab = 'workspace';
  pendingSSH = null;
  pendingSSHFiles = null;
  if (termPane) termPane.innerHTML = '';
}

export function dispatchOpenSSHToFrame() {
  if (!workbenchCtrl) return;
  if (pendingSSH) {
    workbenchCtrl.openTerminal(pendingSSH.openHostId || '', pendingSSH.openHostName || '');
    pendingSSH = null;
  }
  if (pendingSSHFiles) {
    workbenchCtrl.openFiles(pendingSSHFiles.hostId || '', pendingSSHFiles.dirPath || '/');
    pendingSSHFiles = null;
  }
}

async function ensureWorkbenchMounted(container) {
  if (workbenchCtrl && container.querySelector('.op-ssh-wb')) {
    return workbenchCtrl;
  }
  if (workbenchLoading) {
    return workbenchLoading;
  }
  workbenchLoading = (async () => {
    container.innerHTML = '<div style="display:flex;align-items:center;justify-content:center;height:100%;color:var(--ui-muted);font-size:13px">正在加载 SSH 终端工作台…</div>';
    const mod = await import('/terminal/workbench.js');
    if (!mod || typeof mod.mountSSHWorkbench !== 'function') {
      throw new Error('SSH 工作台模块初始化失败');
    }
    const initialView = termSubTab === 'settings' ? 'settings' : '';
    const ctrl = mod.mountSSHWorkbench(container, {
      view: initialView,
      onViewChange: (v) => {
        const nextSub = v === 'settings' ? 'settings' : 'workspace';
        if (nextSub !== termSubTab) {
          termSubTab = nextSub;
          if (!container.classList.contains('hidden')) {
            syncRoutePath(nextSub === 'settings' ? 'terminal/settings' : 'terminal', false);
          }
        }
      },
    });
    workbenchCtrl = ctrl;
    return ctrl;
  })();
  try {
    return await workbenchLoading;
  } catch (err) {
    workbenchLoading = null;
    throw err;
  }
}

export async function refreshTerminalPane() {
  if (workbenchCtrl && typeof workbenchCtrl.refresh === 'function') {
    await workbenchCtrl.refresh();
  } else {
    window.dispatchEvent(new Event('omnipulse-ssh-hosts-changed'));
    window.dispatchEvent(new Event('omnipulse-ssh-refresh'));
  }
}

export async function renderTerminalPane(container) {
  termPane = container;
  try {
    const alreadyMounted = !!(workbenchCtrl && container.querySelector('.op-ssh-wb'));
    const ctrl = await ensureWorkbenchMounted(container);
    if (alreadyMounted && typeof ctrl.refresh === 'function') {
      ctrl.refresh();
    }
    if (termSubTab === 'settings') {
      ctrl.setView('settings');
    } else if (pendingSSH || pendingSSHFiles) {
      dispatchOpenSSHToFrame();
    } else if (termSubTab === 'workspace') {
      // If user explicitly navigated back to /terminal from /terminal/settings, return to workbench
      if (window.location.pathname === '/terminal') {
        ctrl.setView('work');
      }
    }
  } catch (err) {
    toast(err?.message || 'SSH 工作台加载失败', 'err');
    container.innerHTML = `<div style="padding:28px;color:var(--ui-danger)">SSH 工作台加载失败：${esc(err?.message || String(err))}</div>`;
  }
}

if (typeof window !== 'undefined') {
  window.addEventListener('omnipulse-open-ssh-files', (e) => {
    const d = e.detail || {};
    if (!d.hostId) return;
    if (workbenchCtrl) {
      workbenchCtrl.openFiles(d.hostId, d.dirPath || '/');
    } else {
      pendingSSHFiles = { hostId: d.hostId, dirPath: d.dirPath || '/' };
    }
  });
}
