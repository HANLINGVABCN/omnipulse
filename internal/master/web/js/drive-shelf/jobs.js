import { api, toast } from '../api.js';
import { getActiveTransferCount, notifyShelfSubscribers, shelfHooks, shelfState } from './state.js';

export function broadcastShelfSync(msg) {
  if (!shelfState.shelfSyncChannel) return;
  try {
    shelfState.shelfSyncChannel.postMessage(msg);
  } catch {}
}

export function broadcastCrossTransfersToEmbed() {
  const fr = document.querySelector('iframe[data-embed-frame="drive"]');
  if (!fr || !fr.contentWindow) return;
  try {
    fr.contentWindow.postMessage({
      type: 'omnipulse-cross-transfers-sync',
      jobs: shelfState.transferJobs,
      unit: shelfState.transferUnit,
    }, window.location.origin);
  } catch {}
}

export function notifyTransferCountChanged() {
  broadcastCrossTransfersToEmbed();
  notifyShelfSubscribers();
  try {
    window.dispatchEvent(new CustomEvent('omnipulse-transfers-updated', {
      detail: {
        jobs: shelfState.transferJobs,
        activeCount: shelfState.transferJobs.filter((j) => j.status === 'running').length,
        totalPending: getActiveTransferCount(),
      },
    }));
  } catch {}
}

function dispatchTransferCompletionEffects(completedJobs, erroredJobs) {
  const completedDestMountIds = new Set();
  const reloadSSHHostIds = new Set();
  for (const j of completedJobs) {
    if (j.dest_mount_id) {
      completedDestMountIds.add(j.dest_mount_id);
      if (j.dest_mount_id.startsWith('ssh:')) {
        reloadSSHHostIds.add(j.dest_mount_id.slice(4));
      }
    }
    if (j.mode === 'move' && Array.isArray(j.files)) {
      for (const f of j.files) {
        if (f && typeof f.src_mount_id === 'string' && f.src_mount_id.startsWith('ssh:')) {
          reloadSSHHostIds.add(f.src_mount_id.slice(4));
        }
      }
      if (typeof shelfHooks.syncMovedBasketItems === 'function') {
        shelfHooks.syncMovedBasketItems(j);
      }
    }
    if (Array.isArray(j.errors) && j.errors.length > 0) {
      toast(`传输部分异常：${j.errors[0]}`, 'info');
    }
  }
  for (const j of erroredJobs) {
    const firstErr = (Array.isArray(j.errors) && j.errors[0]) || '传输失败';
    if (firstErr.includes('无需移动')) {
      toast(firstErr, 'info');
    } else if (/no such file or directory|not found|不存在/i.test(firstErr)) {
      toast(`源文件已不存在（可能已被改名、移动或删除），请移除中转篮中的失效条目：${firstErr}`, 'err');
    } else {
      toast(firstErr, 'err');
    }
  }
  if (completedJobs.length > 0) {
    const fr = document.querySelector('iframe[data-embed-frame="drive"]');
    if (fr && fr.contentWindow) {
      try {
        fr.contentWindow.postMessage({ type: 'omnipulse-drive-reload' }, window.location.origin);
      } catch {}
    }
    for (const hid of reloadSSHHostIds) {
      try {
        window.dispatchEvent(new CustomEvent('omnipulse-ssh-fs-reload', { detail: { hostId: hid } }));
      } catch {}
    }
    broadcastShelfSync({
      type: 'transfer-completed',
      destMountIds: [...completedDestMountIds],
    });
  }
}

function transferJobsSignature(jobs) {
  if (!Array.isArray(jobs) || jobs.length === 0) return '0';
  return jobs.map((j) =>
    `${j.id}|${j.status}|${j.done_files || 0}/${j.total_files || 0}|${j.failed_files || 0}|${j.bytes_done || 0}/${j.bytes_total || 0}|${Math.round(j.current_bps || 0)}|${j.current_item || ''}|${Array.isArray(j.errors) ? j.errors.length : 0}`
  ).join(';');
}

function archiveJobsSignature(jobs) {
  if (!Array.isArray(jobs) || jobs.length === 0) return '0';
  return jobs.map((j) =>
    `${j.id}|${j.status}|${Math.round(Number(j.percent) || 0)}|${j.message || ''}|${j.error || ''}`
  ).join(';');
}

export async function fetchTransferJobs(silent = true) {
  try {
    const res = await api('/api/drive/transfer');
    const jobs = Array.isArray(res?.jobs) ? res.jobs : [];
    const nowRunning = new Set();
    const completedJobs = [];
    const erroredJobs = [];

    for (const j of jobs) {
      if (j.status === 'running') {
        nowRunning.add(j.id);
      } else if (shelfState.prevRunningJobIds.has(j.id)) {
        if (j.status === 'done') completedJobs.push(j);
        else if (j.status === 'error') erroredJobs.push(j);
      }
    }
    const nextSig = transferJobsSignature(jobs);
    const changed = nextSig !== shelfState.lastTransferSig || completedJobs.length > 0 || erroredJobs.length > 0;
    shelfState.prevRunningJobIds = nowRunning;
    shelfState.transferJobs = jobs;
    shelfState.lastTransferSig = nextSig;

    scheduleTransferPoll();
    if (!changed) return;

    notifyTransferCountChanged();
    if (completedJobs.length > 0 || erroredJobs.length > 0) {
      dispatchTransferCompletionEffects(completedJobs, erroredJobs);
    }

    if (shelfState.visible) {
      if (!shelfState.expanded || shelfState.activeTab === 'transfers' || shelfState.activeTab === 'progress') {
        shelfHooks.renderShelf();
      } else {
        shelfHooks.updateShelfTabBadges();
      }
    }
    if (shelfState.transferModalOpen) shelfHooks.renderTransferModal();
  } catch (err) {
    if (!silent) toast(`刷新移动列表失败：${err.message}`, 'err');
  }
}

export async function fetchArchiveJobs(silent = true) {
  try {
    const res = await api('/api/drive/archive-jobs');
    const jobs = Array.isArray(res?.jobs) ? res.jobs : [];
    const nowRunning = new Set();
    let reloadMountId = '';

    for (const j of jobs) {
      if (j.status === 'running') {
        nowRunning.add(j.id);
      } else if (shelfState.prevRunningArchiveIds.has(j.id)) {
        const label = j.kind === 'extract' ? '解压' : '压缩';
        if (j.status === 'done') {
          if (shelfState.activeDriveContext.mountId !== j.mount_id) {
            toast(`${j.mount_name || '云盘'} ${label}完成：${j.message || j.name}`, 'ok');
          }
          reloadMountId = j.mount_id || '';
        } else if (j.status === 'error') {
          if (shelfState.activeDriveContext.mountId !== j.mount_id) {
            toast(`${j.mount_name || '云盘'} ${label}失败：${j.error || j.name}`, 'err');
          }
        }
      }
    }
    const nextSig = archiveJobsSignature(jobs);
    const changed = nextSig !== shelfState.lastArchiveSig || !!reloadMountId;
    shelfState.prevRunningArchiveIds = nowRunning;
    shelfState.archiveJobs = jobs;
    shelfState.lastArchiveSig = nextSig;

    scheduleArchivePoll();
    if (!changed) return;

    if (reloadMountId && shelfState.activeDriveContext.mountId === reloadMountId) {
      const fr = document.querySelector('iframe[data-embed-frame="drive"]');
      if (fr && fr.contentWindow) {
        try {
          fr.contentWindow.postMessage({ type: 'omnipulse-drive-reload' }, window.location.origin);
        } catch {}
      }
    }
    if (reloadMountId) {
      broadcastShelfSync({ type: 'archive-completed', mountId: reloadMountId });
    }

    if (shelfState.visible) {
      if (!shelfState.expanded || shelfState.activeTab === 'progress') shelfHooks.renderShelf();
      else shelfHooks.updateShelfTabBadges();
    }
  } catch (err) {
    if (!silent) toast(`刷新压缩/解压进度失败：${err.message}`, 'err');
  }
}

export function scheduleArchivePoll() {
  const hasRunning = shelfState.archiveJobs.some((j) => j.status === 'running');
  const wantMs = hasRunning ? 900 : 0;
  if (wantMs === shelfState.archivePollIntervalMs && shelfState.archivePollTimer) return;
  if (shelfState.archivePollTimer) {
    clearInterval(shelfState.archivePollTimer);
    shelfState.archivePollTimer = null;
  }
  shelfState.archivePollIntervalMs = wantMs;
  if (wantMs > 0) {
    shelfState.archivePollTimer = setInterval(() => fetchArchiveJobs(true), wantMs);
  }
}

export async function runArchiveJobAction(id, action) {
  try {
    const res = await api('/api/drive/archive-jobs/action', {
      method: 'POST',
      json: { id, action },
    });
    if (Array.isArray(res?.jobs)) {
      shelfState.archiveJobs = res.jobs;
    } else {
      await fetchArchiveJobs(true);
      return;
    }
    shelfState.prevRunningArchiveIds = new Set(shelfState.archiveJobs.filter((j) => j.status === 'running').map((j) => j.id));
    shelfState.lastArchiveSig = archiveJobsSignature(shelfState.archiveJobs);
    if (action === 'cancel') toast('已取消归档任务', 'info');
    else if (action === 'clear_finished') toast('已清除已结束的压缩/解压记录', 'ok');
    scheduleArchivePoll();
    broadcastShelfSync({ type: 'archive-updated' });
    shelfHooks.renderShelf();
  } catch (err) {
    toast(err.message || '操作失败', 'err');
  }
}

export function scheduleTransferPoll() {
  const hasRunning = shelfState.transferJobs.some((j) => j.status === 'running');
  const hasPaused = shelfState.transferJobs.some((j) => j.status === 'paused');
  const watchingCross = shelfState.transferModalOpen || shelfState.embedCrossTabOpen || (shelfState.expanded && shelfState.activeTab === 'transfers');
  const wantMs = hasRunning ? 650 : ((hasPaused && watchingCross) ? 3000 : (shelfState.embedCrossTabOpen ? 5000 : 0));

  if (wantMs === shelfState.transferPollIntervalMs && shelfState.transferPollTimer) return;
  if (shelfState.transferPollTimer) {
    clearInterval(shelfState.transferPollTimer);
    shelfState.transferPollTimer = null;
  }
  shelfState.transferPollIntervalMs = wantMs;
  if (wantMs > 0) {
    shelfState.transferPollTimer = setInterval(() => fetchTransferJobs(true), wantMs);
  }
}

export async function runTransferAction(id, action) {
  try {
    const res = await api('/api/drive/transfer/action', {
      method: 'POST',
      json: { id, action },
    });
    if (Array.isArray(res?.jobs)) {
      shelfState.transferJobs = res.jobs;
    } else if (res?.job) {
      const idx = shelfState.transferJobs.findIndex((j) => j.id === res.job.id);
      if (idx >= 0) shelfState.transferJobs[idx] = res.job;
      else shelfState.transferJobs.unshift(res.job);
      if (action === 'retry') shelfState.selectedModalJobId = res.job.id;
    }
    if (action === 'pause') toast('传输已暂停（未完成文件已隐藏暂存，继续后可打开）', 'info');
    else if (action === 'resume') toast('传输任务已继续', 'ok');
    else if (action === 'cancel') toast('传输已取消（未完成文件已清除，已保留记录）', 'info');
    else if (action === 'delete') toast('传输记录与未完成文件已彻底删除', 'info');
    else if (action === 'retry') toast('已重新启动传输任务', 'ok');
    else if (action === 'clear_finished') toast('已清除已结束的传输记录', 'ok');
    shelfState.prevRunningJobIds = new Set(shelfState.transferJobs.filter((j) => j.status === 'running').map((j) => j.id));
    shelfState.lastTransferSig = transferJobsSignature(shelfState.transferJobs);
    notifyTransferCountChanged();
    scheduleTransferPoll();
    broadcastShelfSync({ type: 'transfer-updated' });
    shelfHooks.renderShelf();
    if (shelfState.transferModalOpen) shelfHooks.renderTransferModal();
  } catch (err) {
    toast(`操作失败：${err.message}`, 'err');
  }
}

function normTransferDir(p) {
  const cleaned = String(p || '/').replace(/\/+/g, '/');
  return cleaned.length > 1 ? cleaned.replace(/\/+$/, '') : (cleaned || '/');
}

export async function startCrossDriveTransfer(dragItems, target, mode = 'copy') {
  if (!dragItems || !dragItems.length || !target || !target.mountId) return;
  const destDirNorm = normTransferDir(target.destDir || '/');
  const effectiveItems = dragItems.filter((it) => {
    if (it.mount_id !== target.mountId) return true;
    const itemPathNorm = normTransferDir(it.path || '/');
    const parentNorm = itemPathNorm === '/' ? '/' : normTransferDir(itemPathNorm.slice(0, itemPathNorm.lastIndexOf('/')) || '/');
    if (parentNorm === destDirNorm) return false;
    if (it.is_dir && (destDirNorm === itemPathNorm || destDirNorm.startsWith(itemPathNorm + '/'))) return false;
    return true;
  });
  if (!effectiveItems.length) {
    toast('目标目录与源位置相同（或为其子目录），已取消本次传输', 'info');
    return;
  }
  dragItems = effectiveItems;
  try {
    const res = await api('/api/drive/transfer', {
      method: 'POST',
      json: {
        items: dragItems.map((it) => ({
          mount_id: it.mount_id,
          path: it.path,
          name: it.name,
          is_dir: !!it.is_dir,
          size: Number(it.size) || 0,
        })),
        dest_mount_id: target.mountId,
        dest_dir: target.destDir || '/',
        mode: mode === 'move' ? 'move' : 'copy',
      },
    });
    const job = res && res.job;
    if (!job || !job.id) {
      toast('跨盘传输任务启动失败', 'err');
      return;
    }
    shelfState.transferJobs.unshift(job);
    shelfState.lastTransferSig = transferJobsSignature(shelfState.transferJobs);
    shelfState.selectedModalJobId = job.id;
    const verb = mode === 'move' ? '移动' : '复制';
    if (job.status === 'done') {
      dispatchTransferCompletionEffects([job], []);
      toast(`已完成${verb} ${dragItems.length} 项到「${target.mountName}:${target.destDir || '/'}」`, 'ok');
    } else if (job.status === 'error') {
      dispatchTransferCompletionEffects([], [job]);
    } else {
      shelfState.prevRunningJobIds.add(job.id);
      toast(`开始${verb} ${dragItems.length} 项到「${target.mountName}:${target.destDir || '/'}」（与中转篮独立运行）`, 'ok');
      setTimeout(() => fetchTransferJobs(true), 180);
    }
    notifyTransferCountChanged();
    scheduleTransferPoll();
    broadcastShelfSync({ type: 'transfer-updated' });
    shelfHooks.renderShelf();
    if (shelfState.transferModalOpen) shelfHooks.renderTransferModal();
  } catch (err) {
    toast(`跨盘传输失败：${err.message}`, 'err');
  }
}
