import { api, closeModal, esc, showModal, toast } from './api.js';

/**
 * Shared Master & Fleet Kernel Version Manager modal for runtime binaries
 * (sing-box / EasyTier / Caddy), matching the Tsubasa hot-upgrade experience.
 */
export function openRuntimeKernelModal({
  title,
  componentLabel,
  repoName,
  versionEndpoint,
  upgradeEndpoint,
  defaultFallback,
  onDone,
}) {
  const card = showModal(`
    <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap">
      <h3 style="margin:0">${esc(title)}</h3>
      <div class="btn-row">
        <button type="button" class="btn sm" id="rkCheckRemote">🔍 检查上游最新</button>
        <button type="button" class="btn sm" id="rkClose">关闭</button>
      </div>
    </div>
    <div id="rkBody" class="muted" style="padding:16px 0">正在读取中枢与全网节点 ${esc(componentLabel)} 版本...</div>
  `);
  card.style.maxWidth = '760px';
  card.querySelector('#rkClose').onclick = closeModal;

  const load = async (checkRemote = false) => {
    const body = card.querySelector('#rkBody');
    body.innerHTML = `<div class="muted" style="padding:14px 0">${
      checkRemote
        ? `正在连接 GitHub (${esc(repoName)}) 检查最新稳定 Release...`
        : `正在读取 ${esc(componentLabel)} 内核信息...`
    }</div>`;
    try {
      const st = await api(`${versionEndpoint}${checkRemote ? '?check_remote=1' : ''}`);
      const remote = st.remote || null;
      const defaultVer = remote?.version || st.cached_version || st.default_version || defaultFallback || '';
      const nodesList = Array.isArray(st.nodes) ? st.nodes : [];
      const b64 = st.binaries?.amd64 || {};
      const barm = st.binaries?.arm64 || {};

      body.innerHTML = `
        <div style="display:flex;flex-direction:column;gap:10px">
          <div style="display:flex;flex-wrap:wrap;gap:6px;align-items:center;font-size:12px">
            <span class="badge ${st.cached_version ? 'ok' : ''}">中枢已缓存：${esc(st.cached_version ? 'v' + st.cached_version : '未缓存（按需直连官方校验拉取）')}</span>
            <span class="badge mono">默认目标：v${esc(st.default_version || defaultFallback || '-')}</span>
            <span class="badge mono">amd64: ${b64.available ? '✓ ' + esc(b64.short_sha || '') : '未缓存'}</span>
            <span class="badge mono">arm64: ${barm.available ? '✓ ' + esc(barm.short_sha || '') : '未缓存'}</span>
            ${remote ? `<span class="badge ok">上游最新：${esc(remote.tag)}</span>` : ''}
          </div>
          ${st.remote_error ? `<div class="callout-warn" style="margin:0;font-size:12px">检查上游失败：${esc(st.remote_error)}</div>` : ''}

          <div style="padding:10px 12px;border-radius:var(--ui-radius-sm);background:var(--ui-surface-2);border:1px solid var(--ui-border);display:flex;flex-direction:column;gap:8px">
            <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
              <label style="font-size:12px;white-space:nowrap">目标版本号：</label>
              <input id="rkTargetVer" class="input mono sm" style="width:160px" value="${esc(defaultVer)}" placeholder="留空自动拉取最新">
              <label style="display:flex;align-items:center;gap:6px;font-size:12px;cursor:pointer">
                <input type="checkbox" id="rkPushNodes" checked>
                <span>下载并校验 SHA256 后，自动滚动热更所有在线节点（自动备份 .bak，启动/校验失败自动回滚）</span>
              </label>
            </div>
            <div class="btn-row" style="justify-content:flex-end">
              <button type="button" class="btn sm primary" id="rkDoUpgrade">⬆️ 下载校验并热更新</button>
            </div>
            <div id="rkUpgradeOut" style="display:none;font-size:12px;padding:7px 10px;border-radius:6px;white-space:pre-wrap"></div>
          </div>

          <div>
            <div style="font-size:12px;font-weight:600;margin-bottom:6px">全网 ${esc(componentLabel)} 节点运行状态 (${nodesList.length})</div>
            ${nodesList.length === 0 ? `<div class="muted" style="font-size:12px">暂无已安装 ${esc(componentLabel)} 的节点</div>` : `
              <div class="table-wrap"><table class="table">
                <thead><tr><th>节点</th><th>在线</th><th>运行状态</th><th>当前版本</th><th>诊断</th></tr></thead>
                <tbody>
                  ${nodesList.map(n => `
                    <tr>
                      <td><strong>${esc(n.alias || n.node_id)}</strong></td>
                      <td>${n.online ? `<span class="badge ok">在线</span>` : `<span class="badge danger">离线</span>`}</td>
                      <td>${n.running ? `<span class="badge ok">● 运行中</span>` : (n.installed ? `<span class="badge">○ 已安装未运行</span>` : `<span class="badge">未安装</span>`)}</td>
                      <td class="mono">${n.version ? `v${esc(n.version)}` : '-'}</td>
                      <td style="font-size:11.5px;max-width:220px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${esc(n.last_err || '')}">${n.last_err ? `<span style="color:var(--ui-danger)">${esc(n.last_err)}</span>` : '<span class="muted">正常</span>'}</td>
                    </tr>
                  `).join('')}
                </tbody>
              </table></div>
            `}
          </div>
        </div>
      `;

      const upBtn = body.querySelector('#rkDoUpgrade');
      const upOut = body.querySelector('#rkUpgradeOut');
      if (upBtn) {
        upBtn.onclick = async () => {
          const ver = (body.querySelector('#rkTargetVer')?.value || '').trim();
          const push = !!body.querySelector('#rkPushNodes')?.checked;
          upBtn.disabled = true;
          upBtn.textContent = '⏳ 正在下载、SHA256 校验并推送...';
          upOut.style.display = 'block';
          upOut.style.background = 'var(--ui-surface)';
          upOut.style.color = 'var(--ui-text)';
          upOut.textContent = `正在从 GitHub (${repoName}) 下载 amd64 & arm64 发行包并校验 SHA256，请稍候...`;
          try {
            const res = await api(upgradeEndpoint, {
              method: 'POST',
              json: { version: ver, push_nodes: push },
              timeoutMs: 300000,
            });
            const lines = [`✓ 中枢已缓存并校验 ${componentLabel} v${res.version}`];
            for (const nr of (res.node_results || [])) {
              const label = nr.alias || nr.node_id;
              lines.push(nr.ok ? `  ✓ ${label}: 热更新并通过自检${nr.version ? ' (' + nr.version + ')' : ''}` : `  ✕ ${label}: ${nr.error}`);
            }
            upOut.style.color = 'var(--ui-ok)';
            upOut.textContent = lines.join('\n');
            toast(`${componentLabel} v${res.version} 热更新流程完成`, 'ok');
            if (onDone) onDone();
          } catch (err) {
            upOut.style.color = 'var(--ui-danger)';
            upOut.textContent = '✕ ' + err.message;
            upBtn.disabled = false;
            upBtn.textContent = '⬆️ 下载校验并热更新';
          }
        };
      }
    } catch (err) {
      body.innerHTML = `<div class="callout-danger">${esc(err.message)}</div>`;
    }
  };
  card.querySelector('#rkCheckRemote').onclick = () => load(true);
  load(false);
}
