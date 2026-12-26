import { api, closeModal, copyText, esc, navigateTo, showModal, syncHashRoute, toast } from '../api.js?v=81';
import { bindModuleNodesDrawer, partitionNodesForModule, renderModuleNodesDrawer, renderPlatformRoleBadges } from '../capabilities.js?v=2';

let dockerNodeID = '';
let dockerSubTab = 'containers'; // 'containers' | 'stacks' | 'images'
let dockerFilter = '';

export function setDockerSelectedNode(id) {
  dockerNodeID = id || '';
}

const COMPOSE_TEMPLATES = {
  web_app: {
    name: 'my-web',
    yaml: `services:
  web:
    image: nginx:alpine
    restart: unless-stopped
    ports:
      - "127.0.0.1:8080:80"
    volumes:
      - ./html:/usr/share/nginx/html:ro
`,
    env: '',
  },
  uptime_kuma: {
    name: 'uptime-kuma',
    yaml: `services:
  uptime-kuma:
    image: louislam/uptime-kuma:1
    restart: unless-stopped
    ports:
      - "127.0.0.1:3001:3001"
    volumes:
      - ./data:/app/data
`,
    env: '',
  },
  memos: {
    name: 'memos',
    yaml: `services:
  memos:
    image: neosmemo/memos:stable
    restart: unless-stopped
    ports:
      - "127.0.0.1:5230:5230"
    volumes:
      - ./data:/var/opt/memos
`,
    env: '',
  },
};

function fmtContainerState(st) {
  if (st === 'running') return '<span class="badge ok">● 运行中</span>';
  if (st === 'restarting') return '<span class="badge warn">↻ 重启中</span>';
  if (st === 'paused') return '<span class="badge warn">⏸ 已暂停</span>';
  return `<span class="badge">${esc(st || '已停止')}</span>`;
}

function fmtNodeTarget(node) {
  const name = node.alias || node.node_id;
  const ip = node.public_ipv4 || node.public_ipv6 || '';
  return ip ? `${name} (${ip})` : name;
}

function fmtIsoShort(iso) {
  if (!iso || iso.startsWith('0001-')) return '-';
  try {
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return iso;
    return d.toLocaleString('zh-CN', { hour12: false });
  } catch {
    return iso;
  }
}

function fmtRestartPolicy(rp) {
  if (rp === 'unless-stopped') return 'unless-stopped（推荐·开机自启）';
  if (rp === 'always') return 'always（总是自动重启）';
  if (rp === 'no' || !rp) return 'no（不自动重启）';
  if (rp.startsWith('on-failure')) return `${rp}（异常退出自动重试）`;
  return rp;
}

function openLogsModal(title, fetchLogs) {
  const card = showModal(`
    <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap">
      <h3 style="margin:0">📋 ${esc(title)}</h3>
      <div class="btn-row">
        <select id="dlTail" class="input sm mono" style="width:92px">
          <option value="100">最近 100 行</option>
          <option value="300" selected>最近 300 行</option>
          <option value="1000">最近 1000 行</option>
        </select>
        <button class="btn sm" id="dlRefresh">↻ 刷新</button>
        <button class="btn sm" id="dlCopy">📋 复制</button>
        <button class="btn sm primary" id="dlClose">关闭</button>
      </div>
    </div>
    <pre id="dlPre" class="code-box" style="margin:0;min-height:280px;max-height:64vh;overflow:auto;font-size:11.5px;white-space:pre-wrap;word-break:break-word">正在读取日志...</pre>
  `);
  card.style.maxWidth = '860px';
  const pre = card.querySelector('#dlPre');
  const load = async () => {
    pre.textContent = '正在读取日志...';
    try {
      const txt = await fetchLogs(Number(card.querySelector('#dlTail').value) || 300);
      pre.textContent = txt || '(暂无日志输出)';
      pre.scrollTop = pre.scrollHeight;
    } catch (err) {
      pre.textContent = '读取失败: ' + err.message;
    }
  };
  card.querySelector('#dlClose').onclick = closeModal;
  card.querySelector('#dlRefresh').onclick = load;
  card.querySelector('#dlTail').onchange = load;
  card.querySelector('#dlCopy').onclick = () => copyText(pre.textContent || '');
  load();
}

async function openStackByRef(node, projectName, composeFile, onDone) {
  const nodeID = node.node_id;
  try {
    const qs = new URLSearchParams({ name: projectName || '' });
    if (composeFile) qs.set('compose_file', composeFile);
    const st = await api(`/api/docker/nodes/${encodeURIComponent(nodeID)}/stacks/get?${qs.toString()}`);
    openComposeModal(node, st, onDone);
  } catch (err) {
    toast('读取编排文件失败: ' + err.message, 'err');
  }
}

function openComposeModal(node, initial, onDone) {
  const nodeID = node.node_id;
  const targetLabel = fmtNodeTarget(node);
  const isEdit = !!(initial && initial.name);
  const isExternal = !!(initial && initial.external);
  const st = Object.assign({ name: '', compose_file: '', compose_yaml: COMPOSE_TEMPLATES.web_app.yaml, env_text: '' }, initial || {});
  const card = showModal(`
    <h3>🧩 ${isEdit ? '编辑 Compose 项目: ' + esc(st.name) : '新建 Docker Compose 项目（AI 友好）'}</h3>
    <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
      <span class="badge accent mono">🖥️ 目标机器：${esc(targetLabel)}</span>
      ${isExternal
        ? `<span class="badge warn">外部已有 · ${esc(st.source_hint || '外部编排')}</span>`
        : `<span class="badge ok">OmniPulse 托管</span>`}
    </div>
    ${st.compose_file ? `<div class="muted mono" style="font-size:11.5px;word-break:break-all">📄 编排文件：${esc(st.compose_file)}</div>` : ''}
    ${isExternal
      ? `<div class="callout-warn" style="font-size:12px">🛡️ 这是机器原有的外部编排文件（如 1Panel / 手动部署）：保存前系统会自动做 <code>docker compose config</code> 语法校验，并在同目录自动备份原文件为 <code>.omnipulse.bak</code>，放心修改。</div>`
      : `<div class="muted" style="font-size:12px">把 AI 写好的 <code>docker-compose.yml</code> 贴进来，建议端口绑定到 <code>127.0.0.1:端口:容器端口</code>，再交给该机器的「🌐 网站托管」反代并自动配 HTTPS，最安全。</div>`}
    <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px">
      <label class="form-row" style="flex:1;min-width:180px">
        <span>项目名称 (英文/数字/-/_)</span>
        <input id="csName" class="input mono" value="${esc(st.name)}" ${isEdit ? 'readonly' : ''} placeholder="例如 my-blog">
      </label>
      ${!isEdit ? `
      <div class="btn-row" style="align-self:end;flex-wrap:wrap">
        <button class="btn sm cs-tpl" data-tpl="web_app" type="button">模板: Nginx</button>
        <button class="btn sm cs-tpl" data-tpl="uptime_kuma" type="button">模板: UptimeKuma</button>
        <button class="btn sm cs-tpl" data-tpl="memos" type="button">模板: Memos笔记</button>
      </div>` : ''}
    </div>

    <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap">
      <span style="font-size:12px;font-weight:600">docker-compose.yml</span>
      <div class="btn-row">
        <button class="btn sm" id="csCopyAI" type="button">🤖 复制给 AI 修改</button>
        <button class="btn sm" id="csValidate" type="button">🧪 校验配置</button>
      </div>
    </div>
    <textarea id="csYaml" class="code-box" spellcheck="false" style="width:100%;min-height:260px;resize:vertical;line-height:1.5;font-size:12px;white-space:pre;word-break:normal">${esc(st.compose_yaml || '')}</textarea>

    <details ${st.env_text ? 'open' : ''}>
      <summary style="cursor:pointer;font-size:12px;font-weight:600">🔑 .env 环境变量文件（${st.env_text ? '已加载' : '可选，权限自动设为 0600'}）</summary>
      <textarea id="csEnv" class="input mono" rows="4" spellcheck="false" style="margin-top:6px;font-size:11.5px;resize:vertical" placeholder="DB_PASS=secret123&#10;APP_PORT=3000">${esc(st.env_text || '')}</textarea>
    </details>

    <div id="csOut" style="display:none;padding:8px 10px;border-radius:var(--ui-radius-sm);font-size:12px;white-space:pre-wrap;max-height:140px;overflow:auto"></div>

    <div class="btn-row" style="justify-content:flex-end;margin-top:4px;flex-wrap:wrap">
      <button class="btn sm" id="csCancel" type="button">取消</button>
      <button class="btn sm" id="csSaveOnly" type="button">💾 仅保存文件</button>
      <button class="btn sm primary" id="csDeploy" type="button">🚀 保存并应用部署</button>
    </div>
  `);
  card.style.maxWidth = '820px';
  const outBox = card.querySelector('#csOut');
  const showOut = (ok, msg) => {
    outBox.style.display = 'block';
    outBox.style.background = ok ? 'rgba(34,197,94,0.12)' : 'rgba(239,68,68,0.12)';
    outBox.style.border = ok ? '1px solid rgba(34,197,94,0.35)' : '1px solid rgba(239,68,68,0.4)';
    outBox.style.color = ok ? 'var(--ui-ok)' : 'var(--ui-danger)';
    outBox.textContent = msg;
  };

  card.querySelector('#csCancel').onclick = closeModal;
  card.querySelectorAll('.cs-tpl').forEach(btn => {
    btn.onclick = () => {
      const tpl = COMPOSE_TEMPLATES[btn.dataset.tpl];
      if (!tpl) return;
      if (!card.querySelector('#csName').value.trim()) card.querySelector('#csName').value = tpl.name;
      card.querySelector('#csYaml').value = tpl.yaml;
      card.querySelector('#csEnv').value = tpl.env;
    };
  });

  card.querySelector('#csCopyAI').onclick = () => {
    const prompt = [
      `请帮我查看或修改机器「${targetLabel}」上的这份 docker-compose.yml（项目名：${card.querySelector('#csName').value.trim() || '未命名'}）：`,
      st.compose_file ? `文件路径：${st.compose_file}` : '',
      '要求：',
      '1) 保持原有挂载卷与数据目录不丢失；如有新增服务尽量将端口绑定在 127.0.0.1:<端口>:<容器端口>。',
      '2) 直接输出完整可直接粘贴使用的 docker-compose.yml 内容。',
      '',
      '```yaml',
      card.querySelector('#csYaml').value,
      '```',
    ].filter(Boolean).join('\n');
    copyText(prompt);
  };

  const submitSave = async (dryRun, andDeploy) => {
    const name = card.querySelector('#csName').value.trim();
    const compose_yaml = card.querySelector('#csYaml').value;
    const env_text = card.querySelector('#csEnv').value;
    if (!name || !compose_yaml.trim()) {
      showOut(false, '请填写项目名称和 docker-compose.yml 内容');
      return;
    }
    const deployBtn = card.querySelector('#csDeploy');
    const saveBtn = card.querySelector('#csSaveOnly');
    deployBtn.disabled = true;
    saveBtn.disabled = true;
    showOut(true, dryRun ? '正在校验语法...' : (andDeploy ? `正在应用部署到 ${targetLabel}（首次拉取镜像可能需要 10~60 秒）...` : '正在校验并保存...'));
    try {
      const saveRes = await api(`/api/docker/nodes/${encodeURIComponent(nodeID)}/stacks/save`, {
        method: 'POST',
        json: { name, compose_file: st.compose_file || '', compose_yaml, env_text, dry_run: dryRun },
      });
      if (dryRun) {
        showOut(true, '✓ docker-compose.yml 语法校验通过，可以放心保存或部署！');
        deployBtn.disabled = false;
        saveBtn.disabled = false;
        return;
      }
      if (andDeploy) {
        const res = await api(`/api/docker/nodes/${encodeURIComponent(nodeID)}/stacks/action`, {
          method: 'POST',
          json: { name, compose_file: saveRes.compose_file || st.compose_file || '', action: 'up' },
        });
        toast(`项目「${name}」已在 ${node.alias || nodeID} 部署生效${saveRes.backed_up ? '（原配置已备份为 .omnipulse.bak）' : ''}`, 'ok');
        closeModal();
        if (onDone) onDone(res);
      } else {
        toast(`项目「${name}」配置已保存${saveRes.backed_up ? '（已自动备份 .omnipulse.bak）' : ''}`, 'ok');
        closeModal();
        if (onDone) onDone();
      }
    } catch (err) {
      showOut(false, '✕ ' + err.message);
      deployBtn.disabled = false;
      saveBtn.disabled = false;
    }
  };

  card.querySelector('#csValidate').onclick = () => submitSave(true, false);
  card.querySelector('#csSaveOnly').onclick = () => submitSave(false, false);
  card.querySelector('#csDeploy').onclick = () => submitSave(false, true);
}

async function openContainerDetailModal(node, containerID, containerName, ctx, onChanged) {
  const nodeID = node.node_id;
  const targetLabel = fmtNodeTarget(node);
  const card = showModal(`
    <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap">
      <h3 style="margin:0">🔍 容器详情 · <span class="mono">${esc(containerName || containerID)}</span></h3>
      <button class="btn sm" id="cdCloseTop">关闭</button>
    </div>
    <div id="cdBody" class="muted" style="padding:18px 0">正在读取 ${esc(targetLabel)} 上的容器完整配置 (docker inspect)...</div>
  `);
  card.style.maxWidth = '920px';
  card.querySelector('#cdCloseTop').onclick = closeModal;
  const body = card.querySelector('#cdBody');

  const loadDetail = async () => {
    let d;
    try {
      d = await api(`/api/docker/nodes/${encodeURIComponent(nodeID)}/containers/inspect?id=${encodeURIComponent(containerID)}`);
    } catch (err) {
      body.innerHTML = `<div class="badge danger">读取容器详情失败：${esc(err.message)}</div>`;
      return;
    }

    const mounts = Array.isArray(d.mounts) ? d.mounts : [];
    const envs = Array.isArray(d.env) ? d.env : [];
    const nets = Array.isArray(d.networks) ? d.networks : [];
    const ports = Array.isArray(d.ports) ? d.ports : [];
    const labels = d.labels && typeof d.labels === 'object' ? Object.entries(d.labels) : [];
    const isHostNet = d.network_mode === 'host';
    const rpVal = ['no', 'unless-stopped', 'always', 'on-failure:5'].includes(d.restart_policy)
      ? d.restart_policy
      : (d.restart_policy || 'no');

    body.style.padding = '0';
    body.style.color = '';
    body.innerHTML = `
      <div style="display:flex;flex-direction:column;gap:12px;max-height:74vh;overflow:auto;padding-right:2px">
        <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;padding:10px 12px;background:var(--ui-surface-2);border:1px solid var(--ui-border);border-radius:var(--ui-radius-sm)">
          <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap">
            ${fmtContainerState(d.state)}
            ${d.health ? `<span class="badge ${d.health === 'healthy' ? 'ok' : 'warn'}">健康: ${esc(d.health)}</span>` : ''}
            <span class="badge accent mono">🖥️ ${esc(node.alias || nodeID)}</span>
            ${d.compose ? `<span class="badge ${d.compose.managed ? 'ok' : 'warn'}">编排: ${esc(d.compose.project)} (${esc(d.compose.source_hint || '')})</span>` : ''}
          </div>
          <div class="btn-row" style="flex-wrap:wrap">
            ${d.compose && d.compose.file_exists ? `<button class="btn sm primary" id="cdEditCompose">📝 编辑编排文件</button>` : ''}
            ${d.running
              ? `<button class="btn sm cd-act" data-act="restart">↻ 重启</button>
                 <button class="btn sm cd-act" data-act="stop">⏹ 停止</button>`
              : `<button class="btn sm primary cd-act" data-act="start">▶ 启动</button>`}
            <button class="btn sm" id="cdOpenLogs">📋 日志</button>
            <button class="btn sm" id="cdCopyAI">🤖 复制给 AI 排障</button>
          </div>
        </div>

        <div class="card" style="margin:0;padding:12px">
          <div style="font-size:13px;font-weight:700;margin-bottom:8px">📌 基础信息与开机自启策略</div>
          <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:8px;font-size:12px">
            <div><span class="muted">容器名称：</span><strong class="mono">${esc(d.name)}</strong></div>
            <div><span class="muted">容器 ID：</span><span class="mono">${esc(d.short_id)}</span> <button class="btn sm" id="cdCopyID" style="padding:1px 6px;font-size:10.5px">复制全长</button></div>
            <div><span class="muted">使用镜像：</span><span class="mono" style="word-break:break-all">${esc(d.image)}</span></div>
            <div><span class="muted">进程 PID / 重启次数：</span><span class="mono">${d.pid || '-'} / ${d.restart_count || 0} 次</span></div>
            <div><span class="muted">创建时间：</span><span class="mono">${esc(fmtIsoShort(d.created_at))}</span></div>
            <div><span class="muted">最近启动：</span><span class="mono">${esc(fmtIsoShort(d.started_at))}</span></div>
          </div>

          ${d.compose ? `
            <div style="margin-top:10px;padding:8px 10px;background:var(--ui-surface-2);border-radius:var(--ui-radius-sm);font-size:12px;display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap">
              <div>
                <div><strong>🧩 所属 Compose 编排</strong>：<span class="mono">${esc(d.compose.project)}</span>${d.compose.service ? ` · 服务 <span class="mono">${esc(d.compose.service)}</span>` : ''}</div>
                <div class="muted mono" style="font-size:11px;margin-top:2px;word-break:break-all">${esc(d.compose.compose_file || d.compose.working_dir || '(未记录路径)')}</div>
              </div>
              ${d.compose.file_exists ? `<button class="btn sm primary" id="cdEditCompose2">✏️ 查看 / 编辑编排 YAML</button>` : '<span class="badge">编排文件不存在于本机</span>'}
            </div>
          ` : ''}

          <div style="margin-top:10px;padding-top:10px;border-top:1px solid var(--ui-border);display:flex;align-items:center;gap:8px;flex-wrap:wrap;font-size:12px">
            <span class="muted">重启策略（开机自启）：</span>
            <select id="cdRestartSel" class="input sm" style="max-width:260px">
              <option value="unless-stopped" ${rpVal === 'unless-stopped' ? 'selected' : ''}>unless-stopped（推荐·开机自启，手动停除外）</option>
              <option value="always" ${rpVal === 'always' ? 'selected' : ''}>always（总是自动重启）</option>
              <option value="on-failure:5" ${rpVal === 'on-failure:5' || rpVal.startsWith('on-failure') ? 'selected' : ''}>on-failure:5（异常崩溃最多重试 5 次）</option>
              <option value="no" ${rpVal === 'no' ? 'selected' : ''}>no（不自动重启）</option>
            </select>
            <button class="btn sm primary" id="cdSaveRestart">💾 保存重启策略</button>
            <span class="muted" style="font-size:11px">当前：${esc(fmtRestartPolicy(d.restart_policy))}（无需重建容器，立即生效）</span>
          </div>
        </div>

        <div class="card" style="margin:0;padding:12px">
          <div style="font-size:13px;font-weight:700;margin-bottom:8px">🌐 网络与端口映射</div>
          ${isHostNet ? `
            <div class="callout-warn" style="font-size:12px;margin-bottom:6px">
              <strong>宿主机网络模式 (host)</strong>：该容器直接共用宿主机网卡，容器里的服务监听什么端口（如 80 / 443），宿主机就直接使用该端口，因此不需要在 Docker 里单独配置端口映射。
            </div>
          ` : `
            <div style="margin-bottom:8px;font-size:12px">
              <span class="muted">网络模式：</span><span class="badge mono">${esc(d.network_mode || 'default')}</span>
              ${nets.map(nw => `<span class="badge mono" style="margin-left:4px">${esc(nw.name)}${nw.ip_address ? ': ' + esc(nw.ip_address) : ''}</span>`).join('')}
            </div>
            ${ports.length === 0
              ? `<div class="muted" style="font-size:12px">该容器未对外映射宿主机端口（仅容器内网互访）</div>`
              : `<div class="table-wrap"><table class="table">
                  <thead><tr><th>容器内部端口</th><th>宿主机监听地址</th><th>操作</th></tr></thead>
                  <tbody>${ports.map(pt => `
                    <tr>
                      <td class="mono">${esc(pt.container_port)}</td>
                      <td class="mono">${pt.host_port ? `${esc(pt.host_ip || '0.0.0.0')}:${esc(pt.host_port)}` : '<span class="muted">未映射到宿主机</span>'}</td>
                      <td>${pt.published_tcp ? `<button class="btn sm cd-bind-site" data-port="${pt.published_tcp}">🌐 一键绑域名</button>` : '<span class="muted">-</span>'}</td>
                    </tr>
                  `).join('')}</tbody>
                </table></div>`}
          `}
        </div>

        <div class="card" style="margin:0;padding:12px">
          <div style="font-size:13px;font-weight:700;margin-bottom:8px">📁 目录挂载 / 数据卷（${mounts.length} 项 · 宿主机文件存在哪）</div>
          ${mounts.length === 0
            ? `<div class="muted" style="font-size:12px">未挂载任何宿主机目录或数据卷</div>`
            : `<div class="table-wrap"><table class="table">
                <thead><tr><th>类型</th><th>宿主机路径（本机实际位置）</th><th>容器内路径</th><th>权限</th></tr></thead>
                <tbody>${mounts.map(mt => `
                  <tr>
                    <td><span class="badge">${mt.type === 'bind' ? '宿主机目录' : mt.type === 'volume' ? '数据卷' : esc(mt.type)}</span></td>
                    <td class="mono" style="font-size:11.5px;word-break:break-all">
                      ${esc(mt.source || mt.name || '-')}
                      ${mt.source ? ` <button class="btn sm cd-copy-txt" data-txt="${esc(mt.source)}" style="padding:1px 5px;font-size:10px">复制</button>` : ''}
                    </td>
                    <td class="mono" style="font-size:11.5px;word-break:break-all">${esc(mt.destination)}</td>
                    <td><span class="badge ${mt.rw ? 'ok' : ''}">${mt.rw ? '读写 (rw)' : '只读 (ro)'}</span></td>
                  </tr>
                `).join('')}</tbody>
              </table></div>`}
        </div>

        <div class="card" style="margin:0;padding:12px">
          <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;margin-bottom:8px">
            <div style="font-size:13px;font-weight:700">🔑 环境变量（${envs.length} 项）</div>
            <div class="btn-row">
              <input id="cdEnvFilter" class="input sm" style="width:180px" placeholder="搜索变量名/值...">
              <button class="btn sm" id="cdToggleSecrets">👁 显示敏感值</button>
            </div>
          </div>
          <div id="cdEnvWrap"></div>
        </div>

        <details class="card" style="margin:0;padding:12px">
          <summary style="cursor:pointer;font-size:12.5px;font-weight:600">⚙️ 启动命令、工作目录与标签（${labels.length} 个 Labels）</summary>
          <div style="margin-top:8px;display:flex;flex-direction:column;gap:6px;font-size:12px">
            <div><span class="muted">工作目录：</span><span class="mono">${esc(d.working_dir || '-')}</span></div>
            <div><span class="muted">运行用户：</span><span class="mono">${esc(d.user || '默认 (root)')}</span></div>
            <div><span class="muted">Entrypoint：</span><code class="mono">${esc((d.entrypoint || []).join(' ') || '-')}</code></div>
            <div><span class="muted">Cmd：</span><code class="mono">${esc((d.cmd || []).join(' ') || '-')}</code></div>
            ${labels.length ? `
              <div style="margin-top:4px"><span class="muted">容器 Labels：</span></div>
              <div class="table-wrap"><table class="table">
                <tbody>${labels.sort((a, b) => a[0].localeCompare(b[0])).map(([k, v]) => `
                  <tr><td class="mono" style="font-size:11px;word-break:break-all">${esc(k)}</td><td class="mono" style="font-size:11px;word-break:break-all">${esc(v)}</td></tr>
                `).join('')}</tbody>
              </table></div>` : ''}
          </div>
        </details>

        <details class="card" style="margin:0;padding:12px">
          <summary style="cursor:pointer;font-size:12.5px;font-weight:600">🧾 原始 docker inspect JSON（排障/发给 AI 用）</summary>
          <div class="btn-row" style="margin:8px 0">
            <button class="btn sm" id="cdCopyRaw">📋 复制原始 JSON</button>
          </div>
          <pre class="code-box" style="margin:0;max-height:320px;overflow:auto;font-size:11px;white-space:pre-wrap;word-break:break-word">${esc(d.raw_json || '')}</pre>
        </details>
      </div>
    `;

    // Env table renderer with secret masking
    let showSecrets = false;
    const envWrap = body.querySelector('#cdEnvWrap');
    const envFilterEl = body.querySelector('#cdEnvFilter');
    const renderEnvTable = () => {
      const q = (envFilterEl.value || '').trim().toLowerCase();
      const filtered = q ? envs.filter(e => (e.key + ' ' + (e.sensitive && !showSecrets ? '' : e.value)).toLowerCase().includes(q)) : envs;
      if (filtered.length === 0) {
        envWrap.innerHTML = `<div class="muted" style="font-size:12px">没有匹配的环境变量</div>`;
        return;
      }
      envWrap.innerHTML = `<div class="table-wrap" style="max-height:240px;overflow:auto"><table class="table">
        <thead><tr><th>变量名</th><th>值</th><th style="width:76px">复制</th></tr></thead>
        <tbody>${filtered.map((e, i) => `
          <tr>
            <td class="mono" style="font-size:11.5px;word-break:break-all">${esc(e.key)}${e.sensitive ? ' <span class="badge warn" style="font-size:10px">敏感</span>' : ''}</td>
            <td class="mono" style="font-size:11.5px;word-break:break-all">${e.sensitive && !showSecrets ? '<span class="muted">••••••••</span>' : esc(e.value)}</td>
            <td><button class="btn sm cd-copy-env" data-i="${i}" style="padding:1px 6px;font-size:10.5px">复制</button></td>
          </tr>
        `).join('')}</tbody>
      </table></div>`;
      envWrap.querySelectorAll('.cd-copy-env').forEach(b => {
        b.onclick = () => {
          const item = filtered[Number(b.dataset.i)];
          if (item) copyText(`${item.key}=${item.value}`);
        };
      });
    };
    renderEnvTable();
    envFilterEl.oninput = renderEnvTable;
    const toggleBtn = body.querySelector('#cdToggleSecrets');
    toggleBtn.onclick = () => {
      showSecrets = !showSecrets;
      toggleBtn.textContent = showSecrets ? '🙈 隐藏敏感值' : '👁 显示敏感值';
      renderEnvTable();
    };

    body.querySelector('#cdCopyID').onclick = () => copyText(d.id);
    body.querySelector('#cdCopyRaw').onclick = () => copyText(d.raw_json || '');
    body.querySelectorAll('.cd-copy-txt').forEach(b => {
      b.onclick = () => copyText(b.dataset.txt || '');
    });
    body.querySelector('#cdOpenLogs').onclick = () => openLogsModal(`${node.alias || nodeID} · 容器日志 · ${d.name}`, async (tail) => {
      const r = await api(`/api/docker/nodes/${encodeURIComponent(nodeID)}/containers/logs?id=${encodeURIComponent(d.id)}&tail=${tail}`);
      return r.logs || '';
    });

    const editComposeFn = () => {
      if (!d.compose) return;
      openStackByRef(node, d.compose.project, d.compose.compose_file, () => {
        if (onChanged) onChanged();
      });
    };
    const btnEC1 = body.querySelector('#cdEditCompose');
    const btnEC2 = body.querySelector('#cdEditCompose2');
    if (btnEC1) btnEC1.onclick = editComposeFn;
    if (btnEC2) btnEC2.onclick = editComposeFn;

    body.querySelector('#cdCopyAI').onclick = () => {
      const summary = [
        `这是我服务器上运行的一个 Docker 容器信息，请用通俗易懂的语言帮我分析/排障：`,
        `- 所在机器：${targetLabel}`,
        `- 容器名称：${d.name} (${d.short_id})`,
        `- 镜像：${d.image}`,
        `- 状态：${d.state}，重启策略：${d.restart_policy}，网络模式：${d.network_mode}`,
        d.compose ? `- 所属 Compose 编排：${d.compose.project} (${d.compose.compose_file || d.compose.working_dir})` : '',
        `- 挂载目录：\n${mounts.map(m => `  * ${m.source} -> ${m.destination} (${m.rw ? 'rw' : 'ro'})`).join('\n') || '  (无)'}`,
        `- 端口映射：\n${ports.map(p => `  * ${p.host_ip || '0.0.0.0'}:${p.host_port || '-'} -> ${p.container_port}`).join('\n') || '  (无/host网络)'}`,
      ].filter(Boolean).join('\n');
      copyText(summary);
    };

    body.querySelector('#cdSaveRestart').onclick = async (e) => {
      const btn = e.currentTarget;
      const policy = body.querySelector('#cdRestartSel').value;
      btn.disabled = true;
      try {
        await api(`/api/docker/nodes/${encodeURIComponent(nodeID)}/containers/update`, {
          method: 'POST',
          json: { id: d.id, restart_policy: policy },
        });
        toast(`重启策略已更新为 ${policy}`, 'ok');
        await loadDetail();
      } catch (err) {
        btn.disabled = false;
        toast(err.message, 'err');
      }
    };

    body.querySelectorAll('.cd-act').forEach(btn => {
      btn.onclick = async () => {
        const act = btn.dataset.act;
        btn.disabled = true;
        try {
          await api(`/api/docker/nodes/${encodeURIComponent(nodeID)}/containers/action`, {
            method: 'POST',
            json: { id: d.id, action: act, force: false },
          });
          toast(`操作成功 (${act})`, 'ok');
          if (onChanged) onChanged();
          await loadDetail();
        } catch (err) {
          btn.disabled = false;
          toast(err.message, 'err');
        }
      };
    });

    body.querySelectorAll('.cd-bind-site').forEach(btn => {
      btn.onclick = () => {
        const port = btn.dataset.port;
        closeModal();
        if (ctx.switchView) {
          ctx.switchView('sites', { nodeId: nodeID, prefillUpstream: `127.0.0.1:${port}`, prefillRemark: `反代容器 ${d.name}` });
        } else {
          navigateTo(`/sites/${encodeURIComponent(nodeID)}`);
        }
      };
    });
  };

  await loadDetail();
}

export async function renderDockerView(container, ctx = {}) {
  const ov = await api('/api/docker/overview');
  const nodes = Array.isArray(ov.nodes) ? ov.nodes : [];

  if (dockerNodeID) {
    const curNode = nodes.find(n => n.node_id === dockerNodeID);
    if (curNode) {
      syncHashRoute(`docker/${encodeURIComponent(dockerNodeID)}`);
      await renderDockerNodeDetail(container, curNode, ctx);
      return;
    }
    dockerNodeID = '';
  }

  syncHashRoute('docker');
  renderDockerNodeList(container, nodes);
}

function renderDockerNodeList(container, rawNodes) {
  const dockerPart = partitionNodesForModule(rawNodes, 'docker');
  const nodes = dockerPart.active;
  const readyNodes = nodes.filter(n => n.docker_status?.daemon_running).length;
  const totalRunning = nodes.reduce((s, n) => s + (n.docker_status?.running_count || 0), 0);
  const totalContainers = nodes.reduce((s, n) => s + (n.docker_status?.total_count || 0), 0);

  container.innerHTML = `
    <div class="page-head">
      <div>
        <div class="page-title">🐳 多机容器管理</div>
        <div class="page-desc">先点击下方具体哪台机器，再进入管理该机器本机的 Docker 容器、Compose 编排项目（含机器原有外部编排）和镜像</div>
      </div>
      <div class="btn-row">
        <button class="btn sm" id="btnDkListRef">↻ 刷新</button>
      </div>
    </div>

    <div class="grid-stats">
      <div class="stat-card"><div class="stat-label">可管理机器</div><div class="stat-val">${nodes.length}</div></div>
      <div class="stat-card"><div class="stat-label">Docker 已运行节点</div><div class="stat-val" style="color:var(--ui-ok)">${readyNodes}</div></div>
      <div class="stat-card"><div class="stat-label">全网运行中容器</div><div class="stat-val" style="color:var(--ui-accent)">${totalRunning}</div></div>
      <div class="stat-card"><div class="stat-label">全网容器总数</div><div class="stat-val">${totalContainers}</div></div>
    </div>

    ${nodes.length === 0 ? `<div class="card muted">暂无服务器节点，请先在「📊 节点」中添加机器。</div>` : `
      <div class="grid-cards">
        ${nodes.map(n => {
          const ds = n.docker_status || null;
          const stCls = n.online ? 'ok' : 'danger';
          const stTxt = n.online ? '在线' : '离线';
          const dkBadge = !n.online
            ? `<span class="badge">节点离线</span>`
            : (ds?.daemon_running
              ? `<span class="badge ok">Docker ${esc(ds.version || '运行中')}</span>`
              : (ds?.installed ? `<span class="badge warn">Docker 未启动</span>` : `<span class="badge">未安装 Docker</span>`));
          return `
            <a class="card clickable-card card-link" data-nav href="/docker/${encodeURIComponent(n.node_id)}">
              <div class="card-head">
                <div>
                  <div class="card-title">🖥️ ${esc(n.alias || n.node_id)}</div>
                  <div class="muted mono" style="font-size:11px">${esc(n.public_ipv4 || n.public_ipv6 || n.node_id)}</div>
                </div>
                <div class="btn-row">
                  <span class="badge ${stCls}">${stTxt}</span>
                </div>
              </div>
              <div style="display:flex;flex-wrap:wrap;gap:6px;margin-bottom:10px">
                ${renderPlatformRoleBadges(n)}
                ${dkBadge}
                ${ds?.compose_available ? `<span class="badge accent">Compose 可用</span>` : ''}
                ${ds?.daemon_running ? `<span class="badge mono">容器 ${ds.running_count || 0} 运行 / 共 ${ds.total_count || 0}</span>` : ''}
              </div>
              <div style="display:flex;justify-content:space-between;align-items:center;font-size:12px">
                <span class="muted">管理该机器本机的容器、编排与镜像</span>
                <span style="color:var(--ui-accent);font-weight:600">进入管理 ›</span>
              </div>
            </a>
          `;
        }).join('')}
      </div>
    `}
    ${renderModuleNodesDrawer(dockerPart, 'docker', '容器管理')}
  `;
  bindModuleNodesDrawer(container, 'docker', () => renderDockerView(container));
  container.querySelector('#btnDkListRef').onclick = () => renderDockerView(container);
}

async function renderDockerNodeDetail(container, curNode, ctx) {
  const nodeID = curNode.node_id;
  const targetLabel = fmtNodeTarget(curNode);

  container.innerHTML = `
    <div class="breadcrumb-bar" style="margin-bottom:10px">
      <div class="crumb-left">
        <a class="btn sm" data-nav href="/docker">← 返回机器列表</a>
        <div class="crumb-trail">
          <a class="crumb-link" data-nav href="/docker">容器管理</a>
          <span class="muted">/</span>
          <span>🖥️ ${esc(targetLabel)}</span>
        </div>
      </div>
      <div class="btn-row" style="flex-wrap:wrap">
        <a class="btn sm" data-nav href="/nodes/${encodeURIComponent(nodeID)}/overview">📊 节点详情</a>
        <a class="btn sm" data-nav href="/sites/${encodeURIComponent(nodeID)}">🌐 该机网站</a>
        <button class="btn sm primary" id="btnDkNewStack" ${!curNode.online ? 'disabled' : ''}>＋ 新建 Compose 项目</button>
        <button class="btn sm" id="btnDkRefresh">↻ 刷新</button>
      </div>
    </div>
    <div id="dkBody"><div class="muted" style="padding:18px">正在通过 Agent 专线读取 ${esc(curNode.alias || nodeID)} 的 Docker 状态...</div></div>
  `;

  container.querySelector('#btnDkRefresh').onclick = () => renderDockerView(container, ctx);
  container.querySelector('#btnDkNewStack').onclick = () => openComposeModal(curNode, null, () => {
    dockerSubTab = 'stacks';
    renderDockerView(container, ctx);
  });

  const body = container.querySelector('#dkBody');
  if (!curNode.online) {
    body.innerHTML = `<div class="panel"><div class="panel-body"><div class="empty">机器 <strong>${esc(targetLabel)}</strong> 当前离线，待 Agent 重连后即可管理容器。</div></div></div>`;
    return;
  }

  let info;
  try {
    info = await api(`/api/docker/nodes/${encodeURIComponent(nodeID)}/info`);
  } catch (err) {
    body.innerHTML = `<div class="panel"><div class="panel-body"><div class="badge danger">读取 Docker 信息失败: ${esc(err.message)}</div></div></div>`;
    return;
  }

  if (!info.installed || !info.daemon_running) {
    const installCmd = 'curl -fsSL https://get.docker.com | sh && systemctl enable --now docker';
    body.innerHTML = `
      <div class="panel">
        <div class="panel-body" style="display:flex;flex-direction:column;gap:12px">
          <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
            <span class="badge warn">${info.installed ? 'Docker 服务未运行' : '该机器尚未安装 Docker'}</span>
            <span class="muted" style="font-size:12px">${esc(info.error || '')}</span>
          </div>
          <div style="font-size:13px">如需在 <strong>${esc(targetLabel)}</strong> 安装 Docker，可复制下方命令到该机器的 SSH 终端执行，装完刷新本页即刻可用：</div>
          <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
            <code class="code-box" style="flex:1;padding:8px 12px">${esc(installCmd)}</code>
            <button class="btn sm primary" id="btnCopyDockerCmd">📋 复制安装命令</button>
            <button class="btn sm" id="btnGoSSH">💻 去 SSH 终端</button>
          </div>
        </div>
      </div>
    `;
    body.querySelector('#btnCopyDockerCmd').onclick = () => copyText(installCmd);
    body.querySelector('#btnGoSSH').onclick = () => navigateTo(`/terminal?hostName=${encodeURIComponent(curNode.alias || nodeID)}`);
    return;
  }

  body.innerHTML = `
    <div class="kpi-strip" style="margin-bottom:10px">
      <div class="kpi-cell"><span class="kpi-k">当前操作机器</span><span class="kpi-v" style="font-size:14px;color:var(--ui-accent)">${esc(curNode.alias || nodeID)}</span></div>
      <div class="kpi-cell"><span class="kpi-k">Docker / Compose</span><span class="kpi-v mono" style="font-size:13px">${esc(info.version || 'OK')} / ${info.compose_available ? esc(info.compose_version || '可用') : '无'}</span></div>
      <div class="kpi-cell"><span class="kpi-k">运行中容器</span><span class="kpi-v" style="color:var(--ui-ok)">${info.running_count || 0}</span></div>
      <div class="kpi-cell"><span class="kpi-k">全部容器</span><span class="kpi-v">${info.total_count || 0}</span></div>
      <div class="kpi-cell"><span class="kpi-k">本地镜像</span><span class="kpi-v">${info.image_count || 0}</span></div>
    </div>

    <div class="sub-tabs" style="margin-bottom:10px">
      <button class="tab-btn ${dockerSubTab === 'containers' ? 'active' : ''}" data-dk-tab="containers">📦 容器列表 (${info.total_count || 0})</button>
      <button class="tab-btn ${dockerSubTab === 'stacks' ? 'active' : ''}" data-dk-tab="stacks">🧩 Compose 编排 (含外部已有)</button>
      <button class="tab-btn ${dockerSubTab === 'images' ? 'active' : ''}" data-dk-tab="images">💿 镜像管理 (${info.image_count || 0})</button>
    </div>

    <div id="dkPane"></div>
  `;

  const pane = body.querySelector('#dkPane');
  const paintSub = async () => {
    body.querySelectorAll('[data-dk-tab]').forEach(b => b.classList.toggle('active', b.dataset.dkTab === dockerSubTab));
    pane.innerHTML = `<div class="muted" style="padding:14px">加载中...</div>`;
    if (dockerSubTab === 'stacks') await paintStacksPane(pane, curNode, info.stacks_dir);
    else if (dockerSubTab === 'images') await paintImagesPane(pane, curNode);
    else await paintContainersPane(pane, curNode, ctx);
  };
  body.querySelectorAll('[data-dk-tab]').forEach(b => {
    b.onclick = () => { dockerSubTab = b.dataset.dkTab; paintSub(); };
  });
  await paintSub();
}

async function paintContainersPane(pane, curNode, ctx) {
  const nodeID = curNode.node_id;
  let res;
  try {
    res = await api(`/api/docker/nodes/${encodeURIComponent(nodeID)}/containers`);
  } catch (err) {
    pane.innerHTML = `<div class="badge danger">获取容器列表失败: ${esc(err.message)}</div>`;
    return;
  }
  const all = Array.isArray(res.items) ? res.items : [];
  const q = dockerFilter.trim().toLowerCase();
  const items = q ? all.filter(c => (c.name + ' ' + c.image + ' ' + c.compose_project + ' ' + c.ports + ' ' + c.networks).toLowerCase().includes(q)) : all;

  pane.innerHTML = `
    <div class="compact-panel">
      <div class="compact-toolbar" style="gap:8px;flex-wrap:wrap">
        <input id="dkSearch" class="input sm" style="max-width:260px" value="${esc(dockerFilter)}" placeholder="搜索容器名 / 镜像 / 端口...">
        <span class="muted" style="font-size:11.5px">${esc(curNode.alias || nodeID)} 共 ${items.length} 个容器（点击容器名或「🔍 详情」查看挂载目录、环境变量与网络明细）</span>
      </div>
      ${items.length === 0
        ? `<div class="empty" style="padding:24px">机器 <strong>${esc(curNode.alias || nodeID)}</strong> 暂无容器。点击右上角「＋ 新建 Compose 项目」即可在该机器一键部署应用。</div>`
        : `<div class="table-wrap"><table class="table">
            <thead><tr><th>容器名称</th><th>状态</th><th>镜像</th><th>网络 / 端口</th><th>CPU / 内存</th><th>操作</th></tr></thead>
            <tbody>${items.map(c => {
              const firstPort = Array.isArray(c.published_tcp) && c.published_tcp.length ? c.published_tcp[0] : 0;
              const isHost = (c.networks || '').trim() === 'host';
              const netCell = c.ports
                ? `<div class="mono" style="font-size:11px;max-width:210px;word-break:break-all">${esc(c.ports)}</div>`
                : (isHost
                  ? `<span class="badge accent">宿主机网络 (host)</span><div class="muted" style="font-size:10.5px;margin-top:2px">共用宿主机端口</div>`
                  : (c.networks ? `<span class="badge mono">${esc(c.networks)}</span>` : '<span class="muted">-</span>'));
              return `<tr>
                <td>
                  <div><button type="button" class="row-link dk-inspect" data-id="${esc(c.id)}" data-name="${esc(c.name)}" style="background:none;border:none;padding:0;cursor:pointer;text-align:left;font-weight:700" title="点击查看容器完整详情"><span class="mono">${esc(c.name)}</span></button></div>
                  <div class="muted mono" style="font-size:11px">${esc(c.short_id)}${c.compose_project ? ` · 编排: ${esc(c.compose_project)}` : ''}</div>
                </td>
                <td>
                  ${fmtContainerState(c.state)}
                  <div class="muted" style="font-size:11px;margin-top:2px">${esc(c.status)}</div>
                </td>
                <td class="mono" style="font-size:11.5px;max-width:220px;word-break:break-all">${esc(c.image)}</td>
                <td>${netCell}</td>
                <td class="mono" style="font-size:11.5px">${c.state === 'running' ? `${esc(c.cpu_perc || '-')} / ${esc(c.mem_usage || '-')}` : '<span class="muted">-</span>'}</td>
                <td>
                  <div class="btn-row" style="flex-wrap:wrap">
                    <button class="btn sm dk-inspect" data-id="${esc(c.id)}" data-name="${esc(c.name)}" title="查看挂载目录、环境变量、网络与重启策略">🔍 详情</button>
                    ${c.compose_project ? `<button class="btn sm dk-compose" data-proj="${esc(c.compose_project)}" data-file="${esc(c.compose_file || '')}" title="查看并编辑该容器所属的 docker-compose.yml">📝 编排</button>` : ''}
                    ${c.state === 'running'
                      ? `<button class="btn sm dk-act" data-id="${esc(c.id)}" data-act="restart" title="重启">↻</button>
                         <button class="btn sm dk-act" data-id="${esc(c.id)}" data-act="stop" title="停止">⏹</button>`
                      : `<button class="btn sm primary dk-act" data-id="${esc(c.id)}" data-act="start" title="启动">▶ 启动</button>`}
                    <button class="btn sm dk-logs" data-id="${esc(c.id)}" data-name="${esc(c.name)}">📋 日志</button>
                    ${firstPort ? `<button class="btn sm dk-site" data-port="${firstPort}" data-name="${esc(c.name)}" title="前往该机器的网站托管页面为该容器绑定域名">🌐 绑域名</button>` : ''}
                    <button class="btn sm danger dk-act" data-id="${esc(c.id)}" data-name="${esc(c.name)}" data-act="remove" title="删除容器">🗑</button>
                  </div>
                </td>
              </tr>`;
            }).join('')}</tbody>
          </table></div>`}
    </div>
  `;

  pane.querySelector('#dkSearch').oninput = (e) => {
    dockerFilter = e.target.value;
    paintContainersPane(pane, curNode, ctx);
  };
  pane.querySelectorAll('.dk-inspect').forEach(btn => {
    btn.onclick = () => openContainerDetailModal(curNode, btn.dataset.id, btn.dataset.name, ctx, () => paintContainersPane(pane, curNode, ctx));
  });
  pane.querySelectorAll('.dk-compose').forEach(btn => {
    btn.onclick = () => openStackByRef(curNode, btn.dataset.proj, btn.dataset.file, () => paintContainersPane(pane, curNode, ctx));
  });
  pane.querySelectorAll('.dk-act').forEach(btn => {
    btn.onclick = async () => {
      const id = btn.dataset.id;
      const act = btn.dataset.act;
      const name = btn.dataset.name || id;
      let force = false;
      if (act === 'remove') {
        if (!confirm(`确定删除 ${curNode.alias || nodeID} 上的容器「${name}」吗？（不会删除挂载的数据目录/数据卷）`)) return;
        force = true;
      }
      btn.disabled = true;
      try {
        await api(`/api/docker/nodes/${encodeURIComponent(nodeID)}/containers/action`, {
          method: 'POST', json: { id, action: act, force },
        });
        toast(`操作成功 (${act})`, 'ok');
        await paintContainersPane(pane, curNode, ctx);
      } catch (err) {
        btn.disabled = false;
        toast(err.message, 'err');
      }
    };
  });
  pane.querySelectorAll('.dk-logs').forEach(btn => {
    btn.onclick = () => openLogsModal(`${curNode.alias || nodeID} · 容器日志 · ${btn.dataset.name}`, async (tail) => {
      const r = await api(`/api/docker/nodes/${encodeURIComponent(nodeID)}/containers/logs?id=${encodeURIComponent(btn.dataset.id)}&tail=${tail}`);
      return r.logs || '';
    });
  });
  pane.querySelectorAll('.dk-site').forEach(btn => {
    btn.onclick = () => {
      const port = btn.dataset.port;
      const name = btn.dataset.name || '';
      if (ctx.switchView) {
        ctx.switchView('sites', { nodeId: nodeID, prefillUpstream: `127.0.0.1:${port}`, prefillRemark: `反代容器 ${name}` });
      } else {
        navigateTo(`/sites/${encodeURIComponent(nodeID)}`);
      }
    };
  });
}

async function paintStacksPane(pane, curNode, stacksDir) {
  const nodeID = curNode.node_id;
  let res;
  try {
    res = await api(`/api/docker/nodes/${encodeURIComponent(nodeID)}/stacks`);
  } catch (err) {
    pane.innerHTML = `<div class="badge danger">获取 Compose 项目失败: ${esc(err.message)}</div>`;
    return;
  }
  const items = Array.isArray(res.items) ? res.items : [];
  pane.innerHTML = `
    <div class="compact-panel" style="padding:12px;display:flex;flex-direction:column;gap:10px">
      <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px">
        <div class="muted" style="font-size:12px">托管编排目录（${esc(curNode.alias || nodeID)}）：<code class="mono">${esc(res.stacks_dir || stacksDir || '')}</code> · 同时自动识别本机 1Panel / 手动部署的外部编排</div>
        <button class="btn sm primary" id="btnAddStackInline">＋ 在本机新建 Compose 项目</button>
      </div>
      ${items.length === 0
        ? `<div class="empty" style="padding:20px">机器 <strong>${esc(curNode.alias || nodeID)}</strong> 暂无 Compose 编排项目。点击「＋ 在本机新建 Compose 项目」，贴入 AI 写的 <code>docker-compose.yml</code> 即可部署。</div>`
        : items.map((st, idx) => `
          <div style="display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;padding:10px 12px;background:var(--ui-surface-2);border:1px solid var(--ui-border);border-radius:var(--ui-radius-sm)">
            <div>
              <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap">
                <strong class="mono" style="font-size:13.5px">${esc(st.name)}</strong>
                ${st.external
                  ? `<span class="badge warn">外部已有 · ${esc(st.source_hint || '外部')}</span>`
                  : `<span class="badge ok">OmniPulse 托管</span>`}
                <span class="badge ${st.running_count > 0 ? 'ok' : ''}">${st.running_count}/${st.total_count} 运行中</span>
                ${st.env_text ? '<span class="badge accent">含 .env</span>' : ''}
              </div>
              <div class="muted mono" style="font-size:11px;margin-top:3px;word-break:break-all">${esc(st.compose_file || st.path)}</div>
              ${Array.isArray(st.containers) && st.containers.length ? `<div class="muted mono" style="font-size:11px;margin-top:2px">包含容器：${st.containers.map(c => esc(c)).join('、')}</div>` : ''}
            </div>
            <div class="btn-row" style="flex-wrap:wrap">
              <button class="btn sm primary st-act" data-idx="${idx}" data-act="up">🚀 部署/启动</button>
              <button class="btn sm st-act" data-idx="${idx}" data-act="pull_up" title="拉取最新镜像并重建容器">⬇ 拉新更新</button>
              <button class="btn sm st-act" data-idx="${idx}" data-act="restart">↻ 重启</button>
              <button class="btn sm st-logs" data-idx="${idx}">📋 日志</button>
              <button class="btn sm st-edit" data-idx="${idx}">✏️ 编辑 YAML</button>
              <button class="btn sm st-act" data-idx="${idx}" data-act="stop">⏹ 停止</button>
              ${st.external
                ? `<button class="btn sm warn st-act" data-idx="${idx}" data-act="down" title="仅停止并移除容器，绝不删除宿主机文件与目录">⏹ 销毁容器</button>`
                : `<button class="btn sm danger st-act" data-idx="${idx}" data-act="delete">🗑 删除</button>`}
            </div>
          </div>
        `).join('')}
    </div>
  `;

  pane.querySelector('#btnAddStackInline').onclick = () => openComposeModal(curNode, null, () => paintStacksPane(pane, curNode, stacksDir));
  pane.querySelectorAll('.st-edit').forEach(btn => {
    btn.onclick = () => openComposeModal(curNode, items[Number(btn.dataset.idx)], () => paintStacksPane(pane, curNode, stacksDir));
  });
  pane.querySelectorAll('.st-logs').forEach(btn => {
    const st = items[Number(btn.dataset.idx)];
    btn.onclick = () => openLogsModal(`${curNode.alias || nodeID} · Compose 日志 · ${st.name}`, async (tail) => {
      const r = await api(`/api/docker/nodes/${encodeURIComponent(nodeID)}/stacks/action`, {
        method: 'POST', json: { name: st.name, compose_file: st.compose_file || '', action: 'logs', tail },
      });
      return r.logs || '';
    });
  });
  pane.querySelectorAll('.st-act').forEach(btn => {
    btn.onclick = async () => {
      const st = items[Number(btn.dataset.idx)];
      const act = btn.dataset.act;
      if (act === 'delete' && !confirm(`确定销毁并删除 ${curNode.alias || nodeID} 上的托管 Compose 项目「${st.name}」及其配置文件吗？`)) return;
      if (act === 'down' && !confirm(`确定停止并移除「${st.name}」的容器吗？（不会删除宿主机目录和挂载数据，随时可重新部署启动）`)) return;
      const orig = btn.textContent;
      btn.disabled = true;
      btn.textContent = '执行中...';
      try {
        await api(`/api/docker/nodes/${encodeURIComponent(nodeID)}/stacks/action`, {
          method: 'POST', json: { name: st.name, compose_file: st.compose_file || '', action: act },
        });
        toast(`项目「${st.name}」执行 ${act} 成功`, 'ok');
        await paintStacksPane(pane, curNode, stacksDir);
      } catch (err) {
        btn.disabled = false;
        btn.textContent = orig;
        toast(err.message, 'err');
      }
    };
  });
}

async function paintImagesPane(pane, curNode) {
  const nodeID = curNode.node_id;
  let res;
  try {
    res = await api(`/api/docker/nodes/${encodeURIComponent(nodeID)}/images`);
  } catch (err) {
    pane.innerHTML = `<div class="badge danger">获取镜像列表失败: ${esc(err.message)}</div>`;
    return;
  }
  const items = Array.isArray(res.items) ? res.items : [];
  pane.innerHTML = `
    <div class="compact-panel">
      <div class="compact-toolbar" style="justify-content:space-between;flex-wrap:wrap;gap:8px">
        <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap">
          <input id="imgPullInput" class="input sm mono" style="width:240px" placeholder="拉取镜像，如 nginx:alpine">
          <button class="btn sm primary" id="btnPullImage">⬇ 拉取镜像</button>
          <span class="muted" style="font-size:12px">共 ${items.length} 个本地镜像</span>
        </div>
        <button class="btn sm warn" id="btnPruneImages">🧹 一键清理本机悬空镜像</button>
      </div>
      ${items.length === 0
        ? `<div class="empty" style="padding:20px">暂无镜像</div>`
        : `<div class="table-wrap"><table class="table">
            <thead><tr><th>镜像仓库</th><th>标签</th><th>使用状态</th><th>镜像 ID</th><th>大小</th><th>创建时间</th><th>操作</th></tr></thead>
            <tbody>${items.map(im => {
              const usedBy = Array.isArray(im.used_by) ? im.used_by : [];
              return `
              <tr>
                <td class="mono"><strong>${esc(im.repository)}</strong></td>
                <td><span class="badge mono">${esc(im.tag)}</span></td>
                <td>${usedBy.length
                  ? usedBy.map(u => `<span class="badge ok mono" style="margin:1px 2px">使用中: ${esc(u)}</span>`).join('')
                  : '<span class="badge">未使用</span>'}</td>
                <td class="mono muted" style="font-size:11.5px">${esc(im.id)}</td>
                <td class="mono">${esc(im.size)}</td>
                <td class="muted" style="font-size:11.5px">${esc(im.created)}</td>
                <td><button class="btn sm danger img-del" data-id="${esc(im.id)}" data-used="${usedBy.length ? '1' : '0'}" data-name="${esc(im.repository + ':' + im.tag)}">🗑 删除</button></td>
              </tr>
            `;
            }).join('')}</tbody>
          </table></div>`}
    </div>
  `;

  pane.querySelector('#btnPullImage').onclick = async (e) => {
    const inp = pane.querySelector('#imgPullInput');
    const img = (inp.value || '').trim();
    if (!img) {
      toast('请先输入镜像名称（如 nginx:alpine）', 'warn');
      return;
    }
    const btn = e.currentTarget;
    btn.disabled = true;
    btn.textContent = '拉取中...';
    try {
      await api(`/api/docker/nodes/${encodeURIComponent(nodeID)}/images/pull`, {
        method: 'POST', json: { image: img },
      });
      toast(`镜像 ${img} 拉取成功`, 'ok');
      await paintImagesPane(pane, curNode);
    } catch (err) {
      btn.disabled = false;
      btn.textContent = '⬇ 拉取镜像';
      toast(err.message, 'err');
    }
  };

  pane.querySelector('#btnPruneImages').onclick = async () => {
    if (!confirm(`将安全清理 ${curNode.alias || nodeID} 上未被容器使用的悬空旧镜像层，继续吗？`)) return;
    try {
      const r = await api(`/api/docker/nodes/${encodeURIComponent(nodeID)}/images/prune`, { method: 'POST' });
      toast(r.output || '已清理无用镜像', 'ok');
      await paintImagesPane(pane, curNode);
    } catch (err) { toast(err.message, 'err'); }
  };

  pane.querySelectorAll('.img-del').forEach(btn => {
    btn.onclick = async () => {
      const inUse = btn.dataset.used === '1';
      if (inUse) {
        toast('该镜像正被容器使用，请先停止并删除对应容器后再删除镜像', 'warn');
        return;
      }
      if (!confirm(`确定删除镜像 ${btn.dataset.name} 吗？`)) return;
      btn.disabled = true;
      try {
        await api(`/api/docker/nodes/${encodeURIComponent(nodeID)}/images/remove`, {
          method: 'POST', json: { id: btn.dataset.id, force: false },
        });
        toast('镜像已删除', 'ok');
        await paintImagesPane(pane, curNode);
      } catch (err) {
        btn.disabled = false;
        toast(err.message, 'err');
      }
    };
  });
}
