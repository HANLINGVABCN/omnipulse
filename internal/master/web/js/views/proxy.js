import { api, closeModal, copyText, esc, fmtBytes, renderIPHealthBadges, showModal, syncHashRoute, toast } from '../api.js?v=67';
import { renderQRSvg } from '../qrcode.js?v=67';

let selectedNodeID = '';

export function setProxySelectedNode(nodeID) {
  selectedNodeID = nodeID || '';
}

function renderEnvBadges(sm, natRange) {
  const badges = [];
  if (sm) {
    if (sm.is_nat) {
      badges.push(`<span class="badge warn">NAT 小鸡${natRange ? ' · ' + esc(natRange) : ''}</span>`);
    } else {
      badges.push(`<span class="badge ok">独立公网</span>`);
    }
    if (sm.has_public_ipv6) {
      badges.push(`<span class="badge accent">IPv6</span>`);
    }
    if (sm.low_memory) {
      badges.push(`<span class="badge danger">⚠️ 低内存 (${fmtBytes(sm.mem_total)})</span>`);
    }
    if (sm.is_root === false) {
      badges.push(`<span class="badge">非 root (端口 >1024)</span>`);
    }
    if (sm.has_singbox) {
      badges.push(`<span class="badge ok">sing-box 已安装</span>`);
    } else {
      badges.push(`<span class="badge">sing-box 未安装 (0占用)</span>`);
    }
  }
  return badges.join('');
}

function pickRandomPort(natRange) {
  let lo = 20000;
  let hi = 55000;
  if (natRange && natRange.includes('-')) {
    const [a, b] = natRange.split('-').map(x => Number(x.trim()));
    if (a > 0 && b <= 65535 && a <= b) {
      lo = a;
      hi = b;
    }
  }
  return Math.floor(Math.random() * (hi - lo + 1)) + lo;
}

export async function renderProxyView(container, ctx = {}) {
  if (selectedNodeID) {
    syncHashRoute(`proxy/${encodeURIComponent(selectedNodeID)}`);
    try {
      await renderProxyNodeDetail(container, selectedNodeID, ctx);
      return;
    } catch (err) {
      if (err && err.status === 404) {
        selectedNodeID = '';
        toast('该节点已不存在，已返回机器列表', 'info');
      } else {
        throw err;
      }
    }
  }
  syncHashRoute('proxy');
  await renderProxyNodeList(container, ctx);
}

async function renderProxyNodeList(container, ctx) {
  const ov = await api('/api/proxy/overview');
  const nodes = Array.isArray(ov.nodes) ? ov.nodes : [];
  const sub = ov.sub_urls || {};
  const totalActive = nodes.reduce((s, n) => s + (n.active_count || 0), 0);
  const cnLockedCount = nodes.filter(n => n.ip_health && n.ip_health.cn_locked).length;

  container.innerHTML = `
    <div class="page-head">
      <div>
        <div class="page-title">代理协议部署（节点列表）</div>
        <div class="page-desc">已联动 IP 养护风险评估；支持一键复制「纯净订阅」（自动剔除 Google 送中节点），sing-box 缺失时自动从中枢 /dl/ 校验下载</div>
      </div>
      <div class="btn-row" style="flex-wrap:wrap">
        <button class="btn sm primary" id="btnSubCleanB64" title="自动过滤 Google 送中/CN 锁定节点">复制纯净 Base64 订阅</button>
        <button class="btn sm primary" id="btnSubCleanClash" title="自动过滤 Google 送中/CN 锁定节点">复制纯净 Clash 订阅</button>
        <button class="btn sm" id="btnSubB64">全量 Base64</button>
        <button class="btn sm" id="btnSubClash">全量 Clash</button>
        <button class="btn sm" id="btnSubRaw">Raw 链接池</button>
      </div>
    </div>

    <div class="grid-stats">
      <div class="stat-card"><div class="stat-label">可部署机器</div><div class="stat-val">${nodes.length}</div></div>
      <div class="stat-card"><div class="stat-label">已开启协议实例</div><div class="stat-val" style="color:var(--ui-accent)">${totalActive}</div></div>
      <div class="stat-card"><div class="stat-label">送中 / 异常节点</div><div class="stat-val" style="color:${cnLockedCount ? 'var(--ui-danger)' : 'var(--ui-ok)'}">${cnLockedCount}</div></div>
      <div class="stat-card"><div class="stat-label">高敏保护锁</div><div class="stat-val">${nodes.filter(n => n.protected_lock).length}</div></div>
    </div>

    ${nodes.length === 0 ? `<div class="card muted">暂无服务器节点，请先在「节点」中添加机器。</div>` : `
      <div class="grid-cards">
        ${nodes.map(n => {
          const stCls = n.status === 'online' ? 'ok' : (n.status === 'pending' ? 'warn' : 'danger');
          const stTxt = n.status === 'online' ? '在线' : (n.status === 'pending' ? '待安装' : '离线');
          const ports = Array.isArray(n.active_ports) ? n.active_ports : [];
          const prt = n.proxy_runtime || null;
          return `
            <a class="card clickable-card card-link proxy-node-card" data-nav href="/proxy/${encodeURIComponent(n.node_id)}" style="${n.ip_health?.cn_locked ? 'border-color:var(--ui-danger)' : ''}">
              <div class="card-head">
                <div>
                  <div class="card-title">${n.protected_lock ? '🔒 ' : ''}${esc(n.alias || n.node_id)}</div>
                  <div class="muted mono" style="font-size:11px">${esc(n.public_ipv4 || n.public_ipv6 || n.node_id)}</div>
                </div>
                <div class="btn-row">
                  <span class="badge ${stCls}">${stTxt}</span>
                  <span class="badge accent">${n.active_count || 0} 个已开</span>
                </div>
              </div>

              <div style="display:flex;flex-wrap:wrap;gap:6px;margin-bottom:10px">
                ${renderIPHealthBadges(n.ip_health)}
                ${renderEnvBadges(n.sys_metrics, n.nat_port_range)}
                ${n.firewall_takeover ? `<span class="badge ${n.firewall_strict ? 'warn' : 'ok'}">🛡️ ${n.firewall_strict ? '严格白名单' : '防火墙接管'}</span>` : ''}
                ${n.protected_lock ? `<span class="badge warn">高敏禁操</span>` : ''}
              </div>

              ${prt && prt.last_err ? `<div style="color:var(--ui-danger);font-size:11.5px;margin-bottom:8px">⚠️ sing-box: ${esc(prt.last_err)}</div>` : ''}

              <div style="display:flex;justify-content:space-between;align-items:center;font-size:12px;color:var(--ui-muted)">
                <span class="mono">${ports.length ? '监听端口: ' + ports.join(', ') : '未开启任何代理协议'}</span>
                <span style="color:var(--ui-accent);font-weight:600">进入配置 ›</span>
              </div>
            </a>
          `;
        }).join('')}
      </div>
    `}
  `;

  document.getElementById('btnSubCleanB64').onclick = () => copyText(sub.clean_base64 || sub.base64 || '');
  document.getElementById('btnSubCleanClash').onclick = () => copyText(sub.clean_clash || sub.clash || '');
  document.getElementById('btnSubB64').onclick = () => copyText(sub.base64 || '');
  document.getElementById('btnSubClash').onclick = () => copyText(sub.clash || '');
  document.getElementById('btnSubRaw').onclick = () => copyText(sub.raw || '');

  // Proxy node cards use real <a data-nav href="/proxy/..."> links.
}

async function renderProxyNodeDetail(container, nodeID, ctx) {
  const [cat, nodeData] = await Promise.all([
    api('/api/proxy/catalog'),
    api(`/api/proxy/nodes/${encodeURIComponent(nodeID)}`),
  ]);

  const inbs = nodeData.inbounds || {};
  const locked = !!nodeData.protected_lock;
  const sm = nodeData.sys_metrics || null;
  const natRange = nodeData.nat_port_range || '';
  const fwTakeover = !!nodeData.firewall_takeover;
  const fwStrict = !!nodeData.firewall_strict;
  const pubPorts = Array.isArray(nodeData.public_ports) ? nodeData.public_ports : [];
  const strictExemptPorts = Array.isArray(nodeData.strict_exempt_ports) ? nodeData.strict_exempt_ports : [];
  const isPortInList = (list, port, tr) => list.some(fp => fp.port <= port && (fp.port_end >= port || (!fp.port_end && fp.port === port)) && (!tr || fp.proto === tr || fp.proto === 'both' || tr === 'both'));
  const missingStrictProxyPorts = fwStrict ? Object.values(inbs).filter(r => r && r.enabled && r.listen_port > 0 && !isPortInList(strictExemptPorts, r.listen_port, '')).map(r => r.listen_port) : [];
  const iph = nodeData.ip_health || null;
  const prt = nodeData.proxy_runtime || null;

  container.innerHTML = `
    <div class="breadcrumb-bar">
      <div class="crumb-left">
        <a class="btn sm" data-nav href="/proxy">← 返回机器列表</a>
        <div class="crumb-trail">
          <a class="crumb-link" data-nav href="/proxy">代理协议</a>
          <span class="muted">/</span>
          <span>${esc(nodeData.alias || nodeID)}</span>
        </div>
      </div>
      <div class="btn-row">
        <span class="badge mono">${esc(nodeData.public_ipv4 || nodeData.public_ipv6 || '无公网IP')}</span>
        ${fwTakeover ? `<span class="badge ${fwStrict ? 'warn' : 'ok'}">🛡️ ${fwStrict ? '严格白名单（端口由你手动管）' : '防火墙已接管'}</span>` : `<span class="badge">防火墙未接管</span>`}
        <a class="btn sm" data-nav href="/nodes/${encodeURIComponent(nodeID)}/overview">📊 节点详情</a>
        <a class="btn sm" data-nav href="/ipcare">🌍 前往 IP 养护</a>
      </div>
    </div>

    <div class="env-strip">
      <strong>环境与 IP 健康：</strong>
      ${renderIPHealthBadges(iph)}
      ${renderEnvBadges(sm, natRange) || '<span class="muted">等待节点上报环境信息</span>'}
      ${sm && sm.mem_total ? `<span class="muted mono">内存 ${fmtBytes(sm.mem_used)} / ${fmtBytes(sm.mem_total)} · ${sm.cpu_cores || 1} 核</span>` : ''}
      <div class="btn-row" style="margin-left:auto">
        ${sm?.has_singbox && !locked ? `<button id="btnUninstallSingbox" class="btn sm danger" title="停止代理并删除 sing-box 程序文件释放约 79MB 硬盘">🗑 卸载 sing-box</button>` : ''}
        <button id="btnEditNatRange" class="btn sm">${sm?.is_nat ? '⚙️ 配置 NAT 可用端口段' : '⚙️ NAT / 端口段设置'}</button>
      </div>
    </div>
    ${missingStrictProxyPorts.length > 0 ? `
      <div class="callout-warn" style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px">
        <span>⚠️ <strong>严格白名单模式提示：</strong>系统不会自动在严格白名单里放行梯子端口 <code class="mono">${missingStrictProxyPorts.join(', ')}</code>。如需外网连接，请亲手前往放行。</span>
        <a class="btn sm primary" data-nav href="/firewall/${encodeURIComponent(nodeID)}/ports">🛡️ 去防火墙手动放行</a>
      </div>` : ''}

    ${iph?.cn_locked ? `
      <div class="callout-danger">
        🚨 <strong>IP 养护警告：该节点当前处于 Google 送中 (CN_LOCKED) 状态</strong>（Google 判定地区：<code>${esc(iph.google_region || 'CN')}</code>，风险分：<code>${iph.risk_score || 0}</code>）。使用顶部「纯净订阅」会自动跳过此节点；建议先前往「IP 养护」触发纠偏或更换出口。
      </div>
    ` : iph?.high_risk ? `
      <div class="callout-warn">
        ⚠️ <strong>IP 高风险提示</strong>：当前出口 IP 欺诈风险分偏高（<code>${iph.risk_score}</code> 分${iph.captcha ? ' · 触发验证码' : ''}），可能影响流媒体与 Google/AI 服务体验。
      </div>
    ` : ''}

    ${prt && prt.last_err ? `
      <div class="callout-danger">
        ⚠️ <strong>sing-box 运行异常</strong>：<div class="code-box" style="margin-top:6px;font-size:11.5px">${esc(prt.last_err)}</div>
      </div>
    ` : ''}

    ${sm?.low_memory ? `
      <div class="callout-warn">
        ⚠️ <strong>低内存小鸡提示</strong>：当前机器总内存 ${fmtBytes(sm.mem_total)}。<code>sing-box</code> 仅在至少开启 1 个协议时才按需启动（关闭全部协议后自动释放内存），建议仅开启 1~2 个常用协议以防 OOM。
      </div>
    ` : ''}

    ${locked ? `
      <div class="callout-warn">
        🔒 当前节点 <strong>${esc(nodeData.alias)}</strong> 已启用【高敏保护锁】，已禁止部署或更改任何代理协议，保障 IP 纯净度。
      </div>
    ` : ''}

    <div class="grid-cards">
      ${(cat.protocols || []).map(p => {
        const rec = inbs[p.id];
        const isOn = !!(rec && rec.enabled);
        const curPort = (rec && rec.listen_port) ? rec.listen_port : '';
        const transport = (p.transport || 'tcp').toLowerCase();
        const fwOpened = curPort && (fwStrict ? isPortInList(strictExemptPorts, curPort, transport) : isPortInList(pubPorts, curPort, transport));

        return `
          <div class="card" style="${isOn ? 'border-color:var(--ui-border-hi)' : ''}" data-proto-card="${esc(p.id)}">
            <div class="card-head">
              <div>
                <div class="card-title">${esc(p.name)}</div>
                <div class="muted" style="font-size:11.5px">${esc(p.description)} · <span class="mono">${esc(transport.toUpperCase())}</span></div>
              </div>
              <label class="switch">
                <input type="checkbox" class="proto-toggle" data-proto="${esc(p.id)}" data-transport="${esc(transport)}" ${isOn ? 'checked' : ''} ${locked ? 'disabled' : ''}>
                <span class="slider"></span>
              </label>
            </div>

            <div class="form-grid" style="margin-top:8px">
              <div class="form-row">
                <label>监听端口（自选或随机）</label>
                <div style="display:flex;gap:6px">
                  <input class="input mono proto-port-input" data-proto="${esc(p.id)}" type="number" min="1" max="65535" value="${curPort}" placeholder="${natRange ? esc(natRange) : '留空随机'}" ${locked ? 'disabled' : ''}>
                  <button class="btn sm proto-rand-port" data-proto="${esc(p.id)}" title="随机可用端口" ${locked ? 'disabled' : ''}>🎲</button>
                </div>
              </div>
              <div class="form-row">
                <label>伪装域名 SNI（可选）</label>
                <input class="input mono proto-sni-input" data-proto="${esc(p.id)}" placeholder="默认自动配置" ${locked ? 'disabled' : ''}>
              </div>
            </div>

            ${isOn ? `
              <div style="display:flex;flex-direction:column;gap:10px;margin-top:10px;padding-top:10px;border-top:1px solid var(--ui-border)">
                <div style="display:flex;justify-content:space-between;align-items:center;font-size:12px;flex-wrap:wrap;gap:6px">
                  <span>
                    监听端口：<strong class="mono" style="color:var(--ui-accent)">${rec.listen_port}</strong>
                    ${fwTakeover ? (fwOpened ? `<span class="badge ok" style="margin-left:6px">${fwStrict ? '严格白名单已手动放行' : '防火墙已放行'}</span>` : `<span class="badge warn" style="margin-left:6px">${fwStrict ? '严格白名单未放行' : '待放行'}</span>`) : ''}
                  </span>
                  <div class="btn-row">
                    <button class="btn sm primary proto-copy" data-uri="${esc(rec.share_uri)}">复制链接</button>
                    <button class="btn sm proto-apply-port" data-proto="${esc(p.id)}" data-transport="${esc(transport)}" ${locked ? 'disabled' : ''}>应用新端口</button>
                    <button class="btn sm proto-regen" data-proto="${esc(p.id)}" ${locked ? 'disabled' : ''}>重置密钥</button>
                  </div>
                </div>
                <div class="code-box" style="font-size:11px;max-height:78px;overflow-y:auto">${esc(rec.share_uri)}</div>
                <div style="display:flex;justify-content:center">
                  <div class="qr-box">${renderQRSvg(rec.share_uri, 136)}</div>
                </div>
              </div>
            ` : `
              <div style="display:flex;justify-content:space-between;align-items:center;margin-top:10px">
                <span class="muted" style="font-size:11.5px">开启前将自动检测端口占用与防火墙放行状态</span>
                <button class="btn sm primary proto-open-btn" data-proto="${esc(p.id)}" data-transport="${esc(transport)}" ${locked ? 'disabled' : ''}>检测并开启</button>
              </div>
            `}
          </div>
        `;
      }).join('')}
    </div>
  `;

  // Back and IP Care jump buttons use real <a data-nav href="/..."> links.

  document.getElementById('btnEditNatRange').onclick = () => {
    const card = showModal(`
      <h3>配置 NAT 可用端口段 (${esc(nodeData.alias || nodeID)})</h3>
      <div class="muted" style="font-size:12px">适用于 NAT 共享 IP 小鸡（商家只映射了一段固定端口，如 <code>20000-20050</code>）。留空表示无限制。</div>
      <div class="form-row"><label>可用端口范围</label><input id="natRangeIn" class="input mono" value="${esc(natRange)}" placeholder="例如 20000-20050"></div>
      <div class="btn-row" style="justify-content:flex-end">
        <button class="btn" id="nrCancel">取消</button>
        <button class="btn primary" id="nrSave">保存</button>
      </div>
    `);
    card.querySelector('#nrCancel').onclick = closeModal;
    card.querySelector('#nrSave').onclick = async () => {
      try {
        await api(`/api/proxy/nodes/${encodeURIComponent(nodeID)}/env`, {
          method: 'PUT',
          json: { nat_port_range: card.querySelector('#natRangeIn').value.trim() },
        });
        closeModal();
        toast('NAT 端口段已保存', 'ok');
        renderProxyView(container, ctx);
      } catch (err) {
        toast(err.message, 'err');
      }
    };
  };

  const btnUninstSB = document.getElementById('btnUninstallSingbox');
  if (btnUninstSB) {
    btnUninstSB.onclick = async () => {
      if (!confirm('确定停止该节点全部代理协议并删除 sing-box 程序文件（释放约 79MB 硬盘）吗？以后启用协议时可随时按需重新下载。')) return;
      btnUninstSB.disabled = true; btnUninstSB.textContent = '卸载中...';
      try {
        await api(`/api/proxy/nodes/${encodeURIComponent(nodeID)}/uninstall`, { method: 'POST' });
        toast('sing-box 已停止并卸载清理', 'ok');
        setTimeout(() => renderProxyView(container, ctx), 400);
      } catch (err) {
        btnUninstSB.disabled = false; btnUninstSB.textContent = '🗑 卸载 sing-box';
        toast(err.message, 'err');
      }
    };
  }

  container.querySelectorAll('.proto-rand-port').forEach(btn => {
    btn.onclick = () => {
      const inp = container.querySelector(`.proto-port-input[data-proto="${btn.dataset.proto}"]`);
      if (inp) inp.value = String(pickRandomPort(natRange));
    };
  });

  const enableWithPreflight = async (proto, transport, checkboxEl = null) => {
    const portInp = container.querySelector(`.proto-port-input[data-proto="${proto}"]`);
    const sniInp = container.querySelector(`.proto-sni-input[data-proto="${proto}"]`);
    let port = Number(portInp?.value || 0);
    if (!port || port <= 0 || port > 65535) {
      port = pickRandomPort(natRange);
      if (portInp) portInp.value = String(port);
    }
    const sni = (sniInp?.value || '').trim();

    try {
      const chk = await api(`/api/proxy/nodes/${encodeURIComponent(nodeID)}/check-port?port=${port}&proto=${encodeURIComponent(transport === 'both' ? 'tcp' : transport)}`);
      if (chk.in_use) {
        if (checkboxEl) checkboxEl.checked = false;
        toast(`端口 ${port} 已被本机占用 (${chk.detail || 'in use'})，请更换其他端口`, 'err');
        return;
      }
      if (chk.needs_root_port) {
        if (checkboxEl) checkboxEl.checked = false;
        toast(`当前节点为非 root 权限，无法监听 ≤1024 端口 (${port})，请改用高位端口`, 'err');
        return;
      }

      const warnings = [];
      if (iph && iph.cn_locked) {
        warnings.push(`🚨 该节点当前 IP 已被检测为 <strong>Google 送中 (CN_LOCKED)</strong>，仍要部署代理协议吗？（纯净订阅会自动过滤该节点）`);
      }
      if (chk.is_nat && chk.nat_port_range && !chk.in_nat_range) {
        warnings.push(`⚠️ 该机为 NAT 小鸡，端口 <strong>${port}</strong> 不在已配置的可用端口段 <code>${esc(chk.nat_port_range)}</code> 内，公网可能无法连入。`);
      } else if (chk.is_nat && !chk.nat_port_range) {
        warnings.push(`⚠️ 检测到该机为 NAT 小鸡，请确认商家已将公网端口 <strong>${port}</strong> 映射到本机。`);
      }
      if (chk.firewall_takeover && fwStrict && !isPortInList(strictExemptPorts, port, transport)) {
        warnings.push(`🛡️ 当前节点处于<strong>严格白名单模式</strong>，系统<strong>不会自动</strong>在严格白名单里放行端口 <strong>${port}</strong>；启动后如需外网连接，请亲手前往「防火墙联防」放行该端口。`);
      } else if (chk.firewall_takeover && !fwStrict && !chk.firewall_open) {
        warnings.push(`🛡️ 端口 <strong>${port} (${esc(transport.toUpperCase())})</strong> 当前未在普通防火墙开放，确认后将自动打开该端口并启动协议。`);
      }

      const doEnable = async () => {
        await api(`/api/proxy/nodes/${encodeURIComponent(nodeID)}/toggle`, {
          method: 'POST',
          json: { protocol: proto, enabled: true, port, sni },
        });
        toast(`协议已开启（端口 ${port}${chk.firewall_takeover && !chk.firewall_open ? '，已自动通过防火墙放行' : ''}）`, 'ok');
        renderProxyView(container, ctx);
      };

      if (warnings.length > 0) {
        const card = showModal(`
          <h3>开启前环境与端口确认</h3>
          <div style="display:flex;flex-direction:column;gap:8px;font-size:13px;line-height:1.55">
            ${warnings.map(w => `<div style="padding:8px 10px;border-radius:6px;background:var(--ui-surface-2);border:1px solid var(--ui-border-hi)">${w}</div>`).join('')}
          </div>
          <div class="btn-row" style="justify-content:flex-end">
            <button class="btn" id="pfCancel">取消</button>
            <button class="btn primary" id="pfConfirm">确认自动放行并开启</button>
          </div>
        `);
        card.querySelector('#pfCancel').onclick = () => {
          closeModal();
          if (checkboxEl) checkboxEl.checked = false;
        };
        card.querySelector('#pfConfirm').onclick = async () => {
          closeModal();
          try {
            await doEnable();
          } catch (e) {
            if (checkboxEl) checkboxEl.checked = false;
            toast(e.message, 'err');
          }
        };
      } else {
        await doEnable();
      }
    } catch (err) {
      if (checkboxEl) checkboxEl.checked = false;
      toast(err.message, 'err');
    }
  };

  container.querySelectorAll('.proto-toggle').forEach(el => {
    el.onchange = async () => {
      if (el.checked) {
        await enableWithPreflight(el.dataset.proto, el.dataset.transport, el);
      } else {
        try {
          await api(`/api/proxy/nodes/${encodeURIComponent(nodeID)}/toggle`, {
            method: 'POST',
            json: { protocol: el.dataset.proto, enabled: false },
          });
          toast('协议已关闭，对应防火墙联动端口已自动回收', 'ok');
          renderProxyView(container, ctx);
        } catch (err) {
          el.checked = true;
          toast(err.message, 'err');
        }
      }
    };
  });

  container.querySelectorAll('.proto-open-btn').forEach(btn => {
    btn.onclick = () => enableWithPreflight(btn.dataset.proto, btn.dataset.transport, null);
  });

  container.querySelectorAll('.proto-apply-port').forEach(btn => {
    btn.onclick = () => enableWithPreflight(btn.dataset.proto, btn.dataset.transport, null);
  });

  container.querySelectorAll('.proto-regen').forEach(btn => {
    btn.onclick = async () => {
      const portInp = container.querySelector(`.proto-port-input[data-proto="${btn.dataset.proto}"]`);
      const port = Number(portInp?.value || 0);
      await api(`/api/proxy/nodes/${encodeURIComponent(nodeID)}/toggle`, {
        method: 'POST',
        json: { protocol: btn.dataset.proto, enabled: true, port, regenerate: true },
      });
      toast('已重新生成密钥并刷新分享链接', 'ok');
      renderProxyView(container, ctx);
    };
  });

  container.querySelectorAll('.proto-copy').forEach(btn => {
    btn.onclick = () => copyText(btn.dataset.uri);
  });
}
