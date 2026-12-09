import { api, closeModal, copyText, esc, fmtBytes, renderIPHealthBadges, showModal, syncHashRoute, toast } from '../api.js?v=71';
import { renderQRSvg } from '../qrcode.js?v=71';

let selectedNodeID = '';

export function setProxySelectedNode(nodeID) {
  selectedNodeID = nodeID || '';
}

function fmtTransport(tr) {
  const t = (tr || 'tcp').toLowerCase();
  if (t === 'both') return 'TCP + UDP';
  return t.toUpperCase();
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

function isPortCovered(list, port, tr) {
  if (!port || !Array.isArray(list)) return false;
  const matchRange = fp => fp.port <= port && (fp.port_end >= port || (!fp.port_end && fp.port === port));
  const t = (tr || '').toLowerCase();
  if (!t) return list.some(matchRange);
  let hasTCP = false;
  let hasUDP = false;
  for (const fp of list) {
    if (!matchRange(fp)) continue;
    const p = (fp.proto || '').toLowerCase();
    if (p === 'both') {
      hasTCP = true;
      hasUDP = true;
    } else if (p === 'tcp') {
      hasTCP = true;
    } else if (p === 'udp') {
      hasUDP = true;
    }
  }
  if (t === 'both') return hasTCP && hasUDP;
  if (t === 'udp') return hasUDP;
  return hasTCP;
}

function deriveHintSNI(domainsRaw, proto) {
  if (!domainsRaw) return '';
  const parts = String(domainsRaw).split(/[,;\s]+/).map(s => s.trim().toLowerCase()).filter(Boolean);
  let wildcardBase = '';
  for (const d of parts) {
    if (!d.startsWith('*.')) return d;
    if (!wildcardBase) wildcardBase = d.slice(2);
  }
  if (!wildcardBase) return '';
  const subMap = { hysteria2: 'hy2', tuic: 'tuic', trojan: 'tr', vmess_ws: 'ws' };
  return `${subMap[proto] || 'proxy'}.${wildcardBase}`;
}

function renderCertOptions(siteCerts, selectedID) {
  const opts = [`<option value="" ${!selectedID ? 'selected' : ''}>自签证书（客户端需跳过校验）</option>`];
  for (const c of siteCerts) {
    const label = c.name && c.name !== c.domains ? `${c.name} (${c.domains})` : (c.domains || c.id);
    opts.push(`<option value="${esc(c.id)}" data-domains="${esc(c.domains || '')}" ${selectedID === c.id ? 'selected' : ''}>🔒 ${esc(label)}</option>`);
  }
  return opts.join('');
}

function renderProtocolForm(p, spec, curPort, natRange, siteCerts, locked) {
  const dis = locked ? 'disabled' : '';
  const portField = `
    <div class="form-row">
      <label>监听端口（自选或随机）</label>
      <div style="display:flex;gap:6px">
        <input class="input mono proto-port-input" data-proto="${esc(p.id)}" type="number" min="1" max="65535" value="${curPort}" placeholder="${natRange ? esc(natRange) : '留空随机'}" ${dis}>
        <button type="button" class="btn sm proto-rand-port" data-proto="${esc(p.id)}" title="随机可用端口" ${dis}>🎲</button>
      </div>
    </div>
  `;

  switch (p.id) {
    case 'vless_reality': {
      const fp = spec.fingerprint || 'chrome';
      return `
        <div class="form-grid" style="margin-top:8px">
          ${portField}
          <div class="form-row">
            <label>Reality 偷取目标 SNI</label>
            <input class="input mono proto-sni-input" data-proto="${esc(p.id)}" value="${esc(spec.sni || '')}" placeholder="默认 www.apple.com" ${dis}>
          </div>
          <div class="form-row">
            <label>客户端 uTLS 指纹</label>
            <select class="input proto-fp-select" data-proto="${esc(p.id)}" ${dis}>
              <option value="chrome" ${fp === 'chrome' ? 'selected' : ''}>Chrome（推荐）</option>
              <option value="firefox" ${fp === 'firefox' ? 'selected' : ''}>Firefox</option>
              <option value="safari" ${fp === 'safari' ? 'selected' : ''}>Safari</option>
              <option value="ios" ${fp === 'ios' ? 'selected' : ''}>iOS</option>
              <option value="edge" ${fp === 'edge' ? 'selected' : ''}>Edge</option>
              <option value="random" ${fp === 'random' ? 'selected' : ''}>Random 随机</option>
            </select>
          </div>
        </div>
      `;
    }

    case 'hysteria2': {
      const ignoreBW = spec.ignore_client_bandwidth !== false;
      const masq = spec.masquerade !== undefined ? spec.masquerade : 'https://www.bing.com';
      const upVal = spec.up_mbps > 0 ? spec.up_mbps : '';
      const downVal = spec.down_mbps > 0 ? spec.down_mbps : '';
      return `
        <div class="form-grid" style="margin-top:8px">
          ${portField}
          <div class="form-row">
            <label>TLS 证书来源</label>
            <select class="input proto-cert-select" data-proto="${esc(p.id)}" ${dis}>
              ${renderCertOptions(siteCerts, spec.cert_id || '')}
            </select>
          </div>
          <div class="form-row">
            <label>TLS 域名 SNI</label>
            <input class="input mono proto-sni-input" data-proto="${esc(p.id)}" value="${esc(spec.sni || '')}" placeholder="默认 www.bing.com 或所选证书域名" ${dis}>
          </div>
          <div class="form-row" style="display:flex;align-items:flex-end">
            <label style="display:flex;align-items:center;gap:6px;cursor:pointer;font-size:12px;margin-bottom:6px">
              <input type="checkbox" class="proto-hy2-bbr" data-proto="${esc(p.id)}" ${ignoreBW ? 'checked' : ''} ${dis}>
              <span>启用 BBR 拥塞控制（忽略暴力带宽，防打爆 NAT）</span>
            </label>
          </div>
        </div>
        <div class="form-grid proto-hy2-bw-wrap ${ignoreBW ? 'hidden' : ''}" data-proto="${esc(p.id)}" style="margin-top:6px">
          <div class="form-row">
            <label>服务端上行限速 Mbps（0 不限，仅限 10~2000）</label>
            <input class="input mono proto-hy2-up" data-proto="${esc(p.id)}" type="number" min="0" max="2000" value="${upVal}" placeholder="留空或 0 不限（严禁填 1 或 10000）" ${dis}>
          </div>
          <div class="form-row">
            <label>服务端下行限速 Mbps（0 不限，仅限 10~2000）</label>
            <input class="input mono proto-hy2-down" data-proto="${esc(p.id)}" type="number" min="0" max="2000" value="${downVal}" placeholder="留空或 0 不限（严禁填 1 或 10000）" ${dis}>
          </div>
        </div>
        <details style="margin-top:8px;font-size:12px">
          <summary class="muted" style="cursor:pointer;user-select:none">高级伪装配置（网页回落 Masquerade / Salamander 混淆）</summary>
          <div class="form-grid" style="margin-top:8px">
            <div class="form-row">
              <label>HTTP/3 回落伪装站点 (Masquerade)</label>
              <input class="input mono proto-hy2-masq" data-proto="${esc(p.id)}" value="${esc(masq)}" placeholder="https://www.bing.com（留空关闭）" ${dis}>
            </div>
            <div class="form-row">
              <label>Salamander 混淆密码（可选）</label>
              <input class="input mono proto-hy2-obfs" data-proto="${esc(p.id)}" value="${esc(spec.obfs_password || '')}" placeholder="留空不启用混淆" ${dis}>
            </div>
          </div>
        </details>
      `;
    }

    case 'tuic': {
      const cc = spec.congestion_control || 'bbr';
      return `
        <div class="form-grid" style="margin-top:8px">
          ${portField}
          <div class="form-row">
            <label>TLS 证书来源</label>
            <select class="input proto-cert-select" data-proto="${esc(p.id)}" ${dis}>
              ${renderCertOptions(siteCerts, spec.cert_id || '')}
            </select>
          </div>
          <div class="form-row">
            <label>TLS 域名 SNI</label>
            <input class="input mono proto-sni-input" data-proto="${esc(p.id)}" value="${esc(spec.sni || '')}" placeholder="默认 www.bing.com 或所选证书域名" ${dis}>
          </div>
          <div class="form-row">
            <label>拥塞控制算法</label>
            <select class="input proto-cc-select" data-proto="${esc(p.id)}" ${dis}>
              <option value="bbr" ${cc === 'bbr' ? 'selected' : ''}>BBR（推荐 · 温和抗丢包）</option>
              <option value="cubic" ${cc === 'cubic' ? 'selected' : ''}>Cubic</option>
              <option value="new_reno" ${cc === 'new_reno' ? 'selected' : ''}>NewReno</option>
            </select>
          </div>
        </div>
      `;
    }

    case 'ss2022': {
      const m = spec.method || '2022-blake3-aes-128-gcm';
      return `
        <div class="form-grid" style="margin-top:8px">
          ${portField}
          <div class="form-row">
            <label>AEAD-2022 加密套件</label>
            <select class="input mono proto-method-select" data-proto="${esc(p.id)}" ${dis}>
              <option value="2022-blake3-aes-128-gcm" ${m === '2022-blake3-aes-128-gcm' ? 'selected' : ''}>2022-blake3-aes-128-gcm（极速推荐）</option>
              <option value="2022-blake3-aes-256-gcm" ${m === '2022-blake3-aes-256-gcm' ? 'selected' : ''}>2022-blake3-aes-256-gcm（高强度）</option>
              <option value="2022-blake3-chacha20-poly1305" ${m === '2022-blake3-chacha20-poly1305' ? 'selected' : ''}>2022-blake3-chacha20-poly1305（无AES-NI推荐）</option>
            </select>
          </div>
        </div>
      `;
    }

    case 'vmess_ws': {
      const tlsOn = !!spec.tls_enabled;
      return `
        <div class="form-grid" style="margin-top:8px">
          ${portField}
          <div class="form-row">
            <label>WebSocket 路径 (Path)</label>
            <input class="input mono proto-wspath-input" data-proto="${esc(p.id)}" value="${esc(spec.ws_path || '')}" placeholder="留空自动生成，如 /ws/xxxxxx" ${dis}>
          </div>
          <div class="form-row">
            <label>CDN Host 域名（可选）</label>
            <input class="input mono proto-wshost-input" data-proto="${esc(p.id)}" value="${esc(spec.ws_host || '')}" placeholder="套 Cloudflare 时填写域名" ${dis}>
          </div>
          <div class="form-row" style="display:flex;align-items:flex-end">
            <label style="display:flex;align-items:center;gap:6px;cursor:pointer;font-size:12px;margin-bottom:6px">
              <input type="checkbox" class="proto-vmess-tls" data-proto="${esc(p.id)}" ${tlsOn ? 'checked' : ''} ${dis}>
              <span>启用服务端 TLS 加密（直连或 CF Full 模式）</span>
            </label>
          </div>
        </div>
        <div class="form-grid proto-vmess-tls-wrap ${tlsOn ? '' : 'hidden'}" data-proto="${esc(p.id)}" style="margin-top:6px">
          <div class="form-row">
            <label>TLS 证书来源</label>
            <select class="input proto-cert-select" data-proto="${esc(p.id)}" ${dis}>
              ${renderCertOptions(siteCerts, spec.cert_id || '')}
            </select>
          </div>
          <div class="form-row">
            <label>TLS 域名 SNI</label>
            <input class="input mono proto-sni-input" data-proto="${esc(p.id)}" value="${esc(spec.sni || '')}" placeholder="留空复用 Host 或证书域名" ${dis}>
          </div>
        </div>
      `;
    }

    case 'trojan': {
      return `
        <div class="form-grid" style="margin-top:8px">
          ${portField}
          <div class="form-row">
            <label>TLS 证书来源</label>
            <select class="input proto-cert-select" data-proto="${esc(p.id)}" ${dis}>
              ${renderCertOptions(siteCerts, spec.cert_id || '')}
            </select>
          </div>
          <div class="form-row">
            <label>TLS 域名 SNI</label>
            <input class="input mono proto-sni-input" data-proto="${esc(p.id)}" value="${esc(spec.sni || '')}" placeholder="默认 www.bing.com 或所选证书域名" ${dis}>
          </div>
        </div>
      `;
    }

    case 'socks5': {
      return `
        <div class="form-grid" style="margin-top:8px">
          ${portField}
        </div>
      `;
    }

    default:
      return `<div class="form-grid" style="margin-top:8px">${portField}</div>`;
  }
}

function collectProtocolPayload(container, proto, natRange) {
  const portInp = container.querySelector(`.proto-port-input[data-proto="${proto}"]`);
  let port = Number(portInp?.value || 0);
  if (!port || port <= 0 || port > 65535) {
    port = pickRandomPort(natRange);
    if (portInp) portInp.value = String(port);
  }
  const payload = { protocol: proto, enabled: true, port };

  const sniInp = container.querySelector(`.proto-sni-input[data-proto="${proto}"]`);
  if (sniInp) payload.sni = sniInp.value.trim();

  const certSel = container.querySelector(`.proto-cert-select[data-proto="${proto}"]`);
  if (certSel) payload.cert_id = certSel.value;

  if (proto === 'vless_reality') {
    const fpSel = container.querySelector(`.proto-fp-select[data-proto="${proto}"]`);
    if (fpSel) payload.fingerprint = fpSel.value;
  } else if (proto === 'hysteria2') {
    const bbrEl = container.querySelector(`.proto-hy2-bbr[data-proto="${proto}"]`);
    const ignoreBW = bbrEl ? !!bbrEl.checked : true;
    payload.ignore_client_bandwidth = ignoreBW;
    if (!ignoreBW) {
      const upRaw = (container.querySelector(`.proto-hy2-up[data-proto="${proto}"]`)?.value || '').trim();
      const downRaw = (container.querySelector(`.proto-hy2-down[data-proto="${proto}"]`)?.value || '').trim();
      const up = upRaw === '' ? 0 : Number(upRaw);
      const down = downRaw === '' ? 0 : Number(downRaw);
      if ((up !== 0 && (up < 10 || up > 2000)) || (down !== 0 && (down < 10 || down > 2000))) {
        throw new Error('Hysteria2 带宽上限仅允许填 0（不限）或 10~2000 Mbps，严禁填 1 或 10000 等极端值');
      }
      payload.up_mbps = up;
      payload.down_mbps = down;
    } else {
      payload.up_mbps = 0;
      payload.down_mbps = 0;
    }
    const masqEl = container.querySelector(`.proto-hy2-masq[data-proto="${proto}"]`);
    if (masqEl) payload.masquerade = masqEl.value.trim();
    const obfsEl = container.querySelector(`.proto-hy2-obfs[data-proto="${proto}"]`);
    if (obfsEl) payload.obfs_password = obfsEl.value.trim();
  } else if (proto === 'tuic') {
    const ccSel = container.querySelector(`.proto-cc-select[data-proto="${proto}"]`);
    if (ccSel) payload.congestion_control = ccSel.value;
  } else if (proto === 'ss2022') {
    const mSel = container.querySelector(`.proto-method-select[data-proto="${proto}"]`);
    if (mSel) payload.method = mSel.value;
  } else if (proto === 'vmess_ws') {
    const wpEl = container.querySelector(`.proto-wspath-input[data-proto="${proto}"]`);
    if (wpEl) payload.ws_path = wpEl.value.trim();
    const whEl = container.querySelector(`.proto-wshost-input[data-proto="${proto}"]`);
    if (whEl) payload.ws_host = whEl.value.trim();
    const tlsEl = container.querySelector(`.proto-vmess-tls[data-proto="${proto}"]`);
    payload.tls_enabled = tlsEl ? !!tlsEl.checked : false;
    if (!payload.tls_enabled) {
      payload.cert_id = '';
    }
  }

  return payload;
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
        <div class="page-desc">已联动 IP 养护风险评估与主控证书库；内置防 BT / 内网隔离安全路由，支持一键复制「纯净订阅」（自动剔除 Google 送中节点）</div>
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
}

async function renderProxyNodeDetail(container, nodeID, ctx) {
  const [cat, nodeData] = await Promise.all([
    api('/api/proxy/catalog'),
    api(`/api/proxy/nodes/${encodeURIComponent(nodeID)}`),
  ]);

  const inbs = nodeData.inbounds || {};
  const parsedSpecs = nodeData.parsed_specs || {};
  const siteCerts = Array.isArray(nodeData.site_certs) ? nodeData.site_certs : [];
  const locked = !!nodeData.protected_lock;
  const sm = nodeData.sys_metrics || null;
  const natRange = nodeData.nat_port_range || '';
  const fwTakeover = !!nodeData.firewall_takeover;
  const fwStrict = !!nodeData.firewall_strict;
  const pubPorts = Array.isArray(nodeData.public_ports) ? nodeData.public_ports : [];
  const strictExemptPorts = Array.isArray(nodeData.strict_exempt_ports) ? nodeData.strict_exempt_ports : [];
  const missingStrictProxyPorts = fwStrict ? Object.values(inbs).filter(r => r && r.enabled && r.listen_port > 0 && !isPortCovered(strictExemptPorts, r.listen_port, '')).map(r => r.listen_port) : [];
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
      <span class="badge ok" title="sing-box 已内置拦截内网/EasyTier(10.66.0.0/16)/云元数据与 BitTorrent 流量">🛡️ 内网隔离 + 防 BT 路由</span>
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
        const spec = parsedSpecs[p.id] || {};
        const isOn = !!(rec && rec.enabled);
        const curPort = (rec && rec.listen_port) ? rec.listen_port : '';
        const transport = (p.transport || 'tcp').toLowerCase();
        const fwOpened = curPort && (fwStrict ? isPortCovered(strictExemptPorts, curPort, transport) : isPortCovered(pubPorts, curPort, transport));

        return `
          <div class="card" style="${isOn ? 'border-color:var(--ui-border-hi)' : ''}" data-proto-card="${esc(p.id)}">
            <div class="card-head">
              <div>
                <div class="card-title">${esc(p.name)}</div>
                <div class="muted" style="font-size:11.5px">${esc(p.description)} · <span class="mono">${esc(fmtTransport(transport))}</span></div>
              </div>
              <label class="switch">
                <input type="checkbox" class="proto-toggle" data-proto="${esc(p.id)}" data-transport="${esc(transport)}" ${isOn ? 'checked' : ''} ${locked ? 'disabled' : ''}>
                <span class="slider"></span>
              </label>
            </div>

            ${p.id === 'socks5' && p.security_note ? `
              <div class="callout-warn" style="margin:8px 0 4px;padding:7px 10px;font-size:11.5px">${esc(p.security_note)}</div>
            ` : (p.security_note ? `
              <div class="muted" style="font-size:11px;margin-top:6px;line-height:1.45">${esc(p.security_note)}</div>
            ` : '')}

            ${renderProtocolForm(p, spec, curPort, natRange, siteCerts, locked)}

            ${isOn ? `
              <div style="display:flex;flex-direction:column;gap:10px;margin-top:10px;padding-top:10px;border-top:1px solid var(--ui-border)">
                <div style="display:flex;justify-content:space-between;align-items:center;font-size:12px;flex-wrap:wrap;gap:6px">
                  <span style="display:flex;align-items:center;flex-wrap:wrap;gap:6px">
                    <span>监听端口：<strong class="mono" style="color:var(--ui-accent)">${rec.listen_port}</strong></span>
                    ${spec.cert_trusted ? `<span class="badge ok">🔒 真实证书</span>` : ''}
                    ${p.id === 'hysteria2' && spec.ignore_client_bandwidth !== false ? `<span class="badge ok">BBR 合规</span>` : ''}
                    ${fwTakeover ? (fwOpened ? `<span class="badge ok">${fwStrict ? '严格白名单已放行' : '防火墙已放行'}</span>` : `<span class="badge warn">${fwStrict ? '严格白名单未放行' : '待放行'}</span>`) : ''}
                  </span>
                  <div class="btn-row">
                    <button class="btn sm primary proto-copy" data-uri="${esc(rec.share_uri)}">复制链接</button>
                    <button class="btn sm proto-apply-cfg" data-proto="${esc(p.id)}" data-transport="${esc(transport)}" title="保存端口与协议参数（保留现有 UUID / 密码 / 密钥）" ${locked ? 'disabled' : ''}>保存配置</button>
                    <button class="btn sm proto-regen" data-proto="${esc(p.id)}" title="重新随机生成 UUID / 密码 / Reality 密钥" ${locked ? 'disabled' : ''}>重置密钥</button>
                  </div>
                </div>
                <div class="code-box" style="font-size:11px;max-height:78px;overflow-y:auto">${esc(rec.share_uri)}</div>
                <div style="display:flex;justify-content:center">
                  <div class="qr-box">${renderQRSvg(rec.share_uri, 136)}</div>
                </div>
              </div>
            ` : `
              <div style="display:flex;justify-content:space-between;align-items:center;margin-top:10px">
                <span class="muted" style="font-size:11.5px">开启前将自动检测 ${esc(fmtTransport(transport))} 端口占用与防火墙状态</span>
                <button class="btn sm primary proto-open-btn" data-proto="${esc(p.id)}" data-transport="${esc(transport)}" ${locked ? 'disabled' : ''}>检测并开启</button>
              </div>
            `}
          </div>
        `;
      }).join('')}
    </div>
  `;

  // Dynamic UI bindings inside protocol cards
  container.querySelectorAll('.proto-hy2-bbr').forEach(cb => {
    cb.onchange = () => {
      const wrap = container.querySelector(`.proto-hy2-bw-wrap[data-proto="${cb.dataset.proto}"]`);
      if (wrap) wrap.classList.toggle('hidden', !!cb.checked);
    };
  });

  container.querySelectorAll('.proto-vmess-tls').forEach(cb => {
    cb.onchange = () => {
      const wrap = container.querySelector(`.proto-vmess-tls-wrap[data-proto="${cb.dataset.proto}"]`);
      if (wrap) wrap.classList.toggle('hidden', !cb.checked);
    };
  });

  container.querySelectorAll('.proto-cert-select').forEach(sel => {
    sel.onchange = () => {
      const opt = sel.selectedOptions && sel.selectedOptions[0];
      const domains = opt ? (opt.dataset.domains || '') : '';
      const sniInp = container.querySelector(`.proto-sni-input[data-proto="${sel.dataset.proto}"]`);
      if (sniInp && domains) {
        const cur = sniInp.value.trim();
        if (!cur || cur === 'www.bing.com') {
          const hint = deriveHintSNI(domains, sel.dataset.proto);
          if (hint) sniInp.value = hint;
        }
      }
    };
  });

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

  const enableWithPreflight = async (proto, transport, checkboxEl = null, isApplyExisting = false) => {
    let payload;
    try {
      payload = collectProtocolPayload(container, proto, natRange);
    } catch (vErr) {
      if (checkboxEl) checkboxEl.checked = false;
      toast(vErr.message, 'err');
      return;
    }

    const port = payload.port;
    const prevRec = inbs[proto];
    const isSameActivePort = !!(isApplyExisting && prevRec && prevRec.enabled && prevRec.listen_port === port);

    try {
      const chk = await api(`/api/proxy/nodes/${encodeURIComponent(nodeID)}/check-port?port=${port}&proto=${encodeURIComponent(transport)}`);
      if (chk.in_use && !isSameActivePort) {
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
      if (iph && iph.cn_locked && !isApplyExisting) {
        warnings.push(`🚨 该节点当前 IP 已被检测为 <strong>Google 送中 (CN_LOCKED)</strong>，仍要部署代理协议吗？（纯净订阅会自动过滤该节点）`);
      }
      if (chk.is_nat && chk.nat_port_range && !chk.in_nat_range) {
        warnings.push(`⚠️ 该机为 NAT 小鸡，端口 <strong>${port}</strong> 不在已配置的可用端口段 <code>${esc(chk.nat_port_range)}</code> 内，公网可能无法连入。`);
      } else if (chk.is_nat && !chk.nat_port_range && !isSameActivePort) {
        warnings.push(`⚠️ 检测到该机为 NAT 小鸡，请确认商家已将公网端口 <strong>${port}</strong> 映射到本机。`);
      }
      if (chk.firewall_takeover && fwStrict && !isPortCovered(strictExemptPorts, port, transport)) {
        warnings.push(`🛡️ 当前节点处于<strong>严格白名单模式</strong>，系统<strong>不会自动</strong>在严格白名单里放行端口 <strong>${port} (${esc(fmtTransport(transport))})</strong>；启动后如需外网连接，请亲手前往「防火墙联防」放行该端口。`);
      } else if (chk.firewall_takeover && !fwStrict && !chk.firewall_open) {
        warnings.push(`🛡️ 端口 <strong>${port} (${esc(fmtTransport(transport))})</strong> 当前未在普通防火墙开放，确认后将自动放行并应用。`);
      }

      const doEnable = async () => {
        await api(`/api/proxy/nodes/${encodeURIComponent(nodeID)}/toggle`, {
          method: 'POST',
          json: payload,
        });
        toast(
          isApplyExisting
            ? `配置已保存并热重载（端口 ${port}，现有密钥已保留）`
            : `协议已开启（端口 ${port}${chk.firewall_takeover && !fwStrict && !chk.firewall_open ? '，已自动通过防火墙放行' : ''}）`,
          'ok'
        );
        renderProxyView(container, ctx);
      };

      if (warnings.length > 0) {
        const card = showModal(`
          <h3>${isApplyExisting ? '配置更新确认' : '开启前环境与端口确认'}</h3>
          <div style="display:flex;flex-direction:column;gap:8px;font-size:13px;line-height:1.55">
            ${warnings.map(w => `<div style="padding:8px 10px;border-radius:6px;background:var(--ui-surface-2);border:1px solid var(--ui-border-hi)">${w}</div>`).join('')}
          </div>
          <div class="btn-row" style="justify-content:flex-end">
            <button class="btn" id="pfCancel">取消</button>
            <button class="btn primary" id="pfConfirm">${isApplyExisting ? '确认保存并应用' : '确认并开启'}</button>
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
        await enableWithPreflight(el.dataset.proto, el.dataset.transport, el, false);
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
    btn.onclick = () => enableWithPreflight(btn.dataset.proto, btn.dataset.transport, null, false);
  });

  container.querySelectorAll('.proto-apply-cfg').forEach(btn => {
    btn.onclick = () => enableWithPreflight(btn.dataset.proto, btn.dataset.transport, null, true);
  });

  container.querySelectorAll('.proto-regen').forEach(btn => {
    btn.onclick = async () => {
      let payload;
      try {
        payload = collectProtocolPayload(container, btn.dataset.proto, natRange);
      } catch (vErr) {
        toast(vErr.message, 'err');
        return;
      }
      payload.regenerate = true;
      try {
        await api(`/api/proxy/nodes/${encodeURIComponent(nodeID)}/toggle`, {
          method: 'POST',
          json: payload,
        });
        toast('已重新生成密钥并刷新分享链接', 'ok');
        renderProxyView(container, ctx);
      } catch (err) {
        toast(err.message, 'err');
      }
    };
  });

  container.querySelectorAll('.proto-copy').forEach(btn => {
    btn.onclick = () => copyText(btn.dataset.uri);
  });
}
