import { api, closeModal, copyText, esc, fmtBytes, navigateTo, renderIPHealthBadges, showModal, syncHashRoute, toast } from '../api.js';
import { bindModuleNodesDrawer, partitionNodesForModule, renderModuleNodesDrawer } from '../capabilities.js';
import { openRuntimeKernelModal } from '../kernel_modal.js';
import { renderQRSvg } from '../qrcode.js';
import { renderCustomProxyEditorView, renderCustomProxyManagerView } from './proxy_custom.js';
import { bindHealthHoverPopover, renderAllProxiesMonitorPage } from './health_popover.js';
import {
  formatNatBadgeSummary,
  formatNatEntryBadge,
  listNatPortCandidates,
  matchInternalPortLocal,
  normalizeNatConfig,
  openNatConfigModal,
  pickSmartNatPort,
  resolveEffectiveHostLocal,
} from './nat_config.js';

let selectedNodeID = '';
let proxyCustomMode = false;
let proxyCustomSubID = '';
let proxyMonitorMode = false;

function getProxyViewMode() {
  try {
    return localStorage.getItem('op_proxy_view_mode') === 'card' ? 'card' : 'list';
  } catch {
    return 'list';
  }
}

function setProxyViewMode(mode) {
  try {
    localStorage.setItem('op_proxy_view_mode', mode === 'card' ? 'card' : 'list');
  } catch {}
}

function showQRModal(title, port, uri) {
  if (!uri) return;
  const card = showModal(`
    <h3>📱 ${esc(title)}${port ? ` · 端口 <span class="mono">${esc(port)}</span>` : ''}</h3>
    <div style="display:flex;justify-content:center;padding:8px 0">
      <div class="qr-box" style="padding:12px;background:#fff;border-radius:10px">${renderQRSvg(uri, 232)}</div>
    </div>
    <div class="code-box" style="font-size:11.5px;max-height:96px;overflow-y:auto;word-break:break-all">${esc(uri)}</div>
    <div class="btn-row" style="justify-content:flex-end">
      <button type="button" class="btn" id="qrModalClose">关闭</button>
      <button type="button" class="btn primary" id="qrModalCopy">📋 复制分享链接</button>
    </div>
  `);
  card.querySelector('#qrModalClose').onclick = closeModal;
  card.querySelector('#qrModalCopy').onclick = () => copyText(uri);
}

export function setProxySelectedNode(nodeID) {
  proxyCustomMode = false;
  proxyCustomSubID = '';
  proxyMonitorMode = false;
  selectedNodeID = nodeID || '';
}

export function setProxyCustomRoute(enabled, subID = '') {
  proxyCustomMode = !!enabled;
  proxyCustomSubID = subID || '';
  if (proxyCustomMode) {
    selectedNodeID = '';
    proxyMonitorMode = false;
  }
}

export function setProxyMonitorMode(enabled) {
  proxyMonitorMode = !!enabled;
  if (proxyMonitorMode) {
    selectedNodeID = '';
    proxyCustomMode = false;
    proxyCustomSubID = '';
  }
}

function fmtTransport(tr) {
  const t = (tr || 'tcp').toLowerCase();
  if (t === 'both') return 'TCP + UDP';
  return t.toUpperCase();
}

function fmtHostPort(host, port) {
  if (!host) return `:${port}`;
  if (host.includes(':') && !host.startsWith('[')) return `[${host}]:${port}`;
  return `${host}:${port}`;
}

function transportsOverlap(a, b) {
  const x = (a || 'tcp').toLowerCase();
  const y = (b || 'tcp').toLowerCase();
  return x === 'both' || y === 'both' || x === y;
}

function buildOccupiedForProto(inbs, protocols, sshPort, excludeProto, targetTransport) {
  const set = new Set();
  const map = new Map();
  const ssh = Number(sshPort || 0);
  if (ssh > 0 && transportsOverlap(targetTransport, 'tcp')) {
    set.add(ssh);
    map.set(ssh, 'SSH');
  }
  const metaByID = new Map((protocols || []).map(p => [p.id, p]));
  for (const [pid, rec] of Object.entries(inbs || {})) {
    if (!rec || !rec.enabled || !rec.listen_port || pid === excludeProto) continue;
    const meta = metaByID.get(pid);
    const tr = (meta?.transport || 'tcp').toLowerCase();
    if (!transportsOverlap(targetTransport, tr)) continue;
    set.add(rec.listen_port);
    map.set(rec.listen_port, meta?.name ? meta.name.split(/\s+/)[0] : pid);
  }
  return { set, map };
}

function renderEnvBadges(sm, natRange, natCfg = null, publicIPv6 = '') {
  const badges = [];
  const norm = normalizeNatConfig(natCfg, natRange);
  const natSum = formatNatBadgeSummary(norm, natRange);
  const entryBadge = formatNatEntryBadge(norm, publicIPv6);

  if (sm) {
    if (sm.is_nat) {
      badges.push(`<span class="badge warn" title="${esc(natSum.full || '未配置 NAT 可用端口限制')}">NAT 小鸡${natSum.short ? ' · ' + esc(natSum.short) : ''}</span>`);
    } else {
      badges.push(`<span class="badge ok">独立公网</span>`);
      if (natSum.short) {
        badges.push(`<span class="badge accent" title="${esc(natSum.full)}">端口规则 · ${esc(natSum.short)}</span>`);
      }
    }
    if (entryBadge) {
      badges.push(`<span class="badge accent" title="自定义代理公网连接入口">${esc(entryBadge)}</span>`);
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
      const sbVer = sm.singbox_version ? ` (v${sm.singbox_version})` : '';
      badges.push(`<span class="badge ok mono">sing-box 已安装${esc(sbVer)}</span>`);
    } else {
      badges.push(`<span class="badge">sing-box 未安装 (0占用)</span>`);
    }
    if (sm.has_tsubasa) {
      const tVer = sm.tsubasa_version ? ` (v${sm.tsubasa_version}${sm.tsubasa_fec ? ' · ' + sm.tsubasa_fec : ''})` : '';
      badges.push(`<span class="badge ok mono" title="wire protocol v${sm.tsubasa_wire_proto || '?'}">Tsubasa 已安装${esc(tVer)}</span>`);
    } else {
      badges.push(`<span class="badge">Tsubasa 未安装 (0占用)</span>`);
    }
  } else {
    if (natSum.short) {
      badges.push(`<span class="badge warn" title="${esc(natSum.full)}">NAT · ${esc(natSum.short)}</span>`);
    }
    if (entryBadge) {
      badges.push(`<span class="badge accent">${esc(entryBadge)}</span>`);
    }
  }
  return badges.join('');
}

function buildNatLiveHintHTML(port, transport, natCtx) {
  const p = Number(port || 0);
  if (!Number.isInteger(p) || p < 1 || p > 65535) return { cls: '', html: '' };
  const hasIPv6 = !!natCtx.publicIPv6;
  const m = matchInternalPortLocal(natCtx.natCfg, p, transport, hasIPv6);
  const host = resolveEffectiveHostLocal(natCtx.natCfg, natCtx.publicIPv4, natCtx.publicIPv6, natCtx.effectiveHost);

  if (m.ipv6Direct) {
    return { cls: 'is-ok', html: `✓ IPv6 直连入口：<code>${esc(fmtHostPort(host, p))}</code>` };
  }
  if (!m.hasRules) {
    if (natCtx.natCfg.entry_mode === 'custom' && natCtx.natCfg.entry_host) {
      return { cls: 'is-ok', html: `✓ 公网入口：<code>${esc(fmtHostPort(host, p))}</code>` };
    }
    return { cls: '', html: '' };
  }
  if (m.ambiguousExternal) {
    return { cls: 'is-danger', html: `⚠️ 端口 ${p} 的 TCP 与 UDP 映射到不同外网端口，双协议无法共用` };
  }
  if (m.protoMismatch) {
    return { cls: 'is-warn', html: `⚠️ NAT 规则仅开放 ${(m.allowedProto || '').toUpperCase()}，当前协议需 ${esc(fmtTransport(transport))}` };
  }
  if (!m.covered) {
    return { cls: 'is-warn', html: `⚠️ 端口 ${p} 不在已配 NAT 规则内，公网可能无法连入` };
  }
  if (m.isMapped) {
    return { cls: 'is-mapped', html: `✓ NAT 映射生效：公网 <code>${esc(fmtHostPort(host, m.externalPort))}</code> ← 本机 <code>:${p}</code>${m.remark ? ` (${esc(m.remark)})` : ''}` };
  }
  return { cls: 'is-ok', html: `✓ 已匹配 NAT 规则：公网 <code>${esc(fmtHostPort(host, p))}</code>${m.remark ? ` (${esc(m.remark)})` : ''}` };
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

function parseCertDomains(domainsRaw) {
  if (!domainsRaw) return [];
  return String(domainsRaw).split(/[,;\s]+/).map(s => s.trim().toLowerCase()).filter(Boolean);
}

function deriveHintSNI(domainsRaw, proto) {
  const parts = parseCertDomains(domainsRaw);
  let wildcardBase = '';
  for (const d of parts) {
    if (!d.startsWith('*.')) return d;
    if (!wildcardBase) wildcardBase = d.slice(2);
  }
  if (!wildcardBase) return '';
  const subMap = { hysteria2: 'hy2', tuic: 'tuic', trojan: 'tr', vmess_ws: 'ws' };
  return `${subMap[proto] || 'proxy'}.${wildcardBase}`;
}

function domainMatchesCert(sni, domainsRaw) {
  const host = (sni || '').trim().toLowerCase();
  if (!host) return false;
  const parts = parseCertDomains(domainsRaw);
  if (parts.length === 0) return true;
  for (const d of parts) {
    if (d === host) return true;
    if (d.startsWith('*.')) {
      const base = d.slice(2);
      if (host.endsWith('.' + base) && host.length > base.length + 1) {
        const prefix = host.slice(0, host.length - base.length - 1);
        if (!prefix.includes('.')) return true;
      }
    }
  }
  return false;
}

function renderCertOptions(siteCerts, selectedID) {
  const opts = [`<option value="" ${!selectedID ? 'selected' : ''}>自签证书（免配置）</option>`];
  for (const c of siteCerts) {
    const label = c.name && c.name !== c.domains ? `${c.name} · ${c.domains}` : (c.domains || c.id);
    opts.push(`<option value="${esc(c.id)}" data-domains="${esc(c.domains || '')}" ${selectedID === c.id ? 'selected' : ''}>🔒 ${esc(label)}</option>`);
  }
  return opts.join('');
}

function certPairHintText(certDomains) {
  if (certDomains) {
    return `已绑定证书 ${certDomains}：右侧域名须与证书一致，客户端自动校验证书（免跳过校验）`;
  }
  return '自签默认伪装 www.bing.com（可改其他正常大站如 www.apple.com，不懂保持默认即可）';
}

function renderCertDomainPair(proto, spec, siteCerts, locked) {
  const dis = locked ? 'disabled' : '';
  const certID = spec.cert_id || '';
  const selectedCert = certID ? siteCerts.find(c => c.id === certID) : null;
  const certDomains = selectedCert ? (selectedCert.domains || '') : '';
  const isTrusted = !!selectedCert;
  const sniVal = spec.sni || (certDomains ? deriveHintSNI(certDomains, proto) : 'www.bing.com');

  return `
    <div class="proxy-cert-pair ${isTrusted ? 'is-trusted' : ''}" data-proto="${esc(proto)}">
      <div class="proxy-pair-head">
        <span>🔐 证书 ⇄ 对应域名</span>
        <span class="badge ${isTrusted ? 'ok' : ''} proto-pair-badge" data-proto="${esc(proto)}">${isTrusted ? '✓ 真实证书' : '自签伪装'}</span>
      </div>
      <div class="proxy-pair-inputs">
        <select class="input proxy-mini-input proto-cert-select" data-proto="${esc(proto)}" title="选择自签证书或复用主控证书库中的真实域名证书" ${dis}>
          ${renderCertOptions(siteCerts, certID)}
        </select>
        <span class="proxy-pair-link" title="证书与右侧域名一一绑定">⇄</span>
        <input class="input mono proxy-mini-input proto-sni-input" data-proto="${esc(proto)}" value="${esc(sniVal)}" placeholder="www.bing.com" title="TLS 握手域名 (SNI)，需与左侧证书匹配" ${dis}>
      </div>
      <div class="proxy-hint proto-pair-hint" data-proto="${esc(proto)}">${esc(certPairHintText(certDomains))}</div>
    </div>
  `;
}

function getProtoBadge(protoID) {
  switch (protoID) {
    case 'vless_reality': return `<span class="badge ok">新手首选</span>`;
    case 'hysteria2': return `<span class="badge accent">高速抗丢包</span>`;
    case 'tuic': return `<span class="badge accent">低延迟 UDP</span>`;
    case 'ss2022': return `<span class="badge">轻量极速</span>`;
    case 'vmess_ws': return `<span class="badge">可套 CDN</span>`;
    case 'trojan': return `<span class="badge">兼容性好</span>`;
    case 'anytls': return `<span class="badge accent">动态填充抗指纹</span>`;
    case 'socks5': return `<span class="badge warn">无加密</span>`;
    case 'tsubasa': return `<span class="badge accent">FEC 抗丢包</span>`;
    default: return '';
  }
}

function getProtoPlainDesc(p) {
  switch (p.id) {
    case 'vless_reality': return '不用买域名也不用配证书，抗封锁最稳';
    case 'hysteria2': return '晚高峰丢包克星，默认温和 BBR 防打爆 NAT';
    case 'tuic': return '新一代 QUIC 协议，看视频/游戏延迟低';
    case 'ss2022': return '纯加密高速隧道，无需填任何域名或证书';
    case 'vmess_ws': return '兼容老客户端，支持套 Cloudflare CDN 中转';
    case 'trojan': return '标准 HTTPS 伪装，全平台客户端兼容性最好';
    case 'anytls': return 'sing-box 原生动态填充 TLS 代理，抗 TLS-in-TLS 长度特征（支持 Mihomo / sing-box）';
    case 'socks5': return '标准带账号密码的代理入口（无 TLS 加密）';
    case 'tsubasa': return '独立进程 FEC 抗丢包 + 多路径 UDP 隧道（需 root + TUN，适配 Yamabiko 客户端）';
    default: return p.description || '';
  }
}

function renderPortField(p, curPort, natCtx, locked, labelOverride = '') {
  const dis = locked ? 'disabled' : '';
  const protoID = p.id;
  const transport = (p.transport || 'tcp').toLowerCase();
  const hasIPv6 = !!natCtx.publicIPv6;
  const tagText = (natCtx.natCfg.entry_mode === 'ipv6' && hasIPv6)
    ? 'IPv6 直连'
    : (natCtx.natSummary.short || '留空随机');
  const live = buildNatLiveHintHTML(curPort, transport, natCtx);
  const occ = buildOccupiedForProto(natCtx.inbs, natCtx.protocols, natCtx.sshPort, protoID, transport);
  const cands = listNatPortCandidates(natCtx.natCfg, transport, occ.map, hasIPv6, 8);

  return `
    <div class="proxy-field">
      <label>
        <span>${esc(labelOverride || '本机监听端口')}</span>
        <span class="proxy-field-tag" title="${esc(natCtx.natSummary.full || '')}">${esc(tagText)}</span>
      </label>
      <div class="proxy-port-wrap">
        <input class="input mono proxy-mini-input proto-port-input" data-proto="${esc(protoID)}" data-transport="${esc(transport)}" type="number" min="1" max="65535" value="${curPort}" placeholder="留空随机" ${dis}>
        <button type="button" class="btn sm proto-rand-port" data-proto="${esc(protoID)}" data-transport="${esc(transport)}" title="从可用端口池智能选取空闲端口（自动避开 SSH 与已用端口）" ${dis}>🎲</button>
      </div>
      <div class="proxy-nat-live ${live.cls}" data-proto="${esc(protoID)}">${live.html}</div>
      ${cands.items.length > 0 ? `
        <div class="proxy-nat-chips" data-proto="${esc(protoID)}">
          ${cands.items.map(c => {
            const busy = !!c.occupiedBy || !c.compatible;
            const active = Number(curPort) === c.internalPort;
            const label = c.isMapped ? `${c.externalPort}→${c.internalPort}` : String(c.internalPort);
            const suffix = c.occupiedBy ? ` (${c.occupiedBy})` : (!c.compatible ? ` (仅${(c.allowedProto || '').toUpperCase()})` : '');
            const title = busy
              ? (c.occupiedBy ? `端口 ${c.internalPort} 已被 ${c.occupiedBy} 占用` : `该规则仅支持 ${(c.allowedProto || '').toUpperCase()}`)
              : (c.isMapped ? `点击使用：本机监听 ${c.internalPort}，公网映射 ${c.externalPort}${c.remark ? ' · ' + c.remark : ''}` : `点击使用端口 ${c.internalPort}${c.remark ? ' · ' + c.remark : ''}`);
            return `<button type="button" class="proxy-nat-chip ${active ? 'is-active' : ''} ${busy ? 'is-busy' : ''}" data-pick-proto="${esc(protoID)}" data-pick-port="${c.internalPort}" title="${esc(title)}" ${dis || busy ? 'disabled' : ''}>${esc(label + suffix)}</button>`;
          }).join('')}
          ${cands.hasMore ? `<span class="muted" style="font-size:10.5px;align-self:center">共 ${cands.totalSlots} 个 · 点 🎲 随机</span>` : ''}
        </div>
      ` : ''}
    </div>
  `;
}

function buildTsubasaPortRangeHintHTML(startRaw, endRaw) {
  const s = Number(startRaw || 0);
  if (!Number.isInteger(s) || s < 1 || s > 65535) {
    return {
      cls: '',
      html: 'UDP 端口范围：起始端口留空将自动随机分配，并默认连续开 <strong>8 个端口</strong>（例：<code>34606 ~ 34613</code>，多端口自动抗丢包）',
    };
  }
  const eStr = String(endRaw ?? '').trim();
  if (eStr === '') {
    const autoEnd = Math.min(s + 7, 65535);
    const cnt = autoEnd - s + 1;
    return {
      cls: 'is-ok',
      html: `UDP 端口范围：<code>${s} ~ ${autoEnd}</code>（共 ${cnt} 个连续端口，多端口抗丢包；只开单端口请把结束端口也填 <code>${s}</code>）`,
    };
  }
  const e = Number(eStr);
  const maxEnd = Math.min(s + 63, 65535);
  if (!Number.isInteger(e) || e < s || e > maxEnd) {
    return {
      cls: 'is-danger',
      html: `⚠️ 结束端口须在 <code>${s} ~ ${maxEnd}</code> 之间（最多 64 个连续端口）`,
    };
  }
  if (e === s) {
    return {
      cls: 'is-ok',
      html: `UDP 端口范围：仅 <code>${s}</code>（单端口模式）`,
    };
  }
  const cnt = e - s + 1;
  return {
    cls: 'is-ok',
    html: `UDP 端口范围：<code>${s} ~ ${e}</code>（共 ${cnt} 个连续端口，多端口抗丢包；只开单端口请将起止填相同）`,
  };
}

function renderProtocolForm(p, spec, curPort, natCtx, siteCerts, locked) {
  const dis = locked ? 'disabled' : '';
  const portField = renderPortField(p, curPort, natCtx, locked);

  switch (p.id) {
    case 'vless_reality': {
      const fp = spec.fingerprint || 'chrome';
      const sniVal = spec.sni || 'www.apple.com';
      return `
        <div class="proxy-row-2">
          ${portField}
          <div class="proxy-field">
            <label><span>伪装大站域名</span><span class="proxy-field-tag">借壳目标</span></label>
            <input class="input mono proxy-mini-input proto-sni-input" data-proto="${esc(p.id)}" value="${esc(sniVal)}" placeholder="www.apple.com" ${dis}>
          </div>
        </div>
        <div class="proxy-field">
          <label><span>浏览器指纹模拟</span><span class="proxy-field-tag">默认 Chrome 即可</span></label>
          <select class="input proxy-mini-input proto-fp-select" data-proto="${esc(p.id)}" ${dis}>
            <option value="chrome" ${fp === 'chrome' ? 'selected' : ''}>Chrome（推荐默认）</option>
            <option value="firefox" ${fp === 'firefox' ? 'selected' : ''}>Firefox</option>
            <option value="safari" ${fp === 'safari' ? 'selected' : ''}>Safari</option>
            <option value="ios" ${fp === 'ios' ? 'selected' : ''}>iOS</option>
            <option value="edge" ${fp === 'edge' ? 'selected' : ''}>Edge</option>
            <option value="random" ${fp === 'random' ? 'selected' : ''}>Random 随机</option>
          </select>
        </div>
        <div class="proxy-hint">💡 新手最推荐：直接点「检测并开启」就能用，不用配证书。</div>
      `;
    }

    case 'hysteria2': {
      const ignoreBW = spec.ignore_client_bandwidth !== false;
      const masq = spec.masquerade !== undefined ? spec.masquerade : 'https://www.bing.com';
      const upVal = spec.up_mbps > 0 ? spec.up_mbps : '';
      const downVal = spec.down_mbps > 0 ? spec.down_mbps : '';
      return `
        <div class="proxy-row-2">
          ${portField}
          <div class="proxy-field">
            <label><span>拥塞控速</span><span class="proxy-field-tag">NAT 必开</span></label>
            <label class="proxy-toggle-tile" title="忽略客户端暴力带宽，改走温和 BBR，避免触发 NAT 商家风控">
              <input type="checkbox" class="proto-hy2-bbr" data-proto="${esc(p.id)}" ${ignoreBW ? 'checked' : ''} ${dis}>
              <span>BBR 温和防打爆</span>
            </label>
          </div>
        </div>
        ${renderCertDomainPair(p.id, spec, siteCerts, locked)}
        <div class="proto-hy2-bw-wrap ${ignoreBW ? 'hidden' : ''}" data-proto="${esc(p.id)}">
          <div class="proxy-row-2">
            <div class="proxy-field">
              <label><span>上行限速 Mbps</span><span class="proxy-field-tag">10~2000</span></label>
              <input class="input mono proxy-mini-input proto-hy2-up" data-proto="${esc(p.id)}" type="number" min="0" max="2000" value="${upVal}" placeholder="0 不限" ${dis}>
            </div>
            <div class="proxy-field">
              <label><span>下行限速 Mbps</span><span class="proxy-field-tag">10~2000</span></label>
              <input class="input mono proxy-mini-input proto-hy2-down" data-proto="${esc(p.id)}" type="number" min="0" max="2000" value="${downVal}" placeholder="0 不限" ${dis}>
            </div>
          </div>
          <div class="proxy-hint">仅允许填 0（不限）或 10~2000，系统已禁止填 1 或 10000 等极端值。</div>
        </div>
        <details class="proxy-adv-box">
          <summary>高级伪装设置（网页回落 / 混淆 · 新手不用动）</summary>
          <div class="proxy-adv-body">
            <div class="proxy-field">
              <label><span>HTTP/3 网页回落伪装</span><span class="proxy-field-tag">防探测</span></label>
              <input class="input mono proxy-mini-input proto-hy2-masq" data-proto="${esc(p.id)}" value="${esc(masq)}" placeholder="https://www.bing.com" ${dis}>
              <div class="proxy-hint">别人扫描端口时伪装成该网站，留空则关闭回落。</div>
            </div>
            <div class="proxy-field">
              <label><span>Salamander 混淆密码</span><span class="proxy-field-tag">可选</span></label>
              <input class="input mono proxy-mini-input proto-hy2-obfs" data-proto="${esc(p.id)}" value="${esc(spec.obfs_password || '')}" placeholder="留空不启用" ${dis}>
            </div>
          </div>
        </details>
      `;
    }

    case 'tuic': {
      const cc = spec.congestion_control || 'bbr';
      return `
        <div class="proxy-row-2">
          ${portField}
          <div class="proxy-field">
            <label><span>拥塞控制算法</span><span class="proxy-field-tag">推荐 BBR</span></label>
            <select class="input proxy-mini-input proto-cc-select" data-proto="${esc(p.id)}" ${dis}>
              <option value="bbr" ${cc === 'bbr' ? 'selected' : ''}>BBR（推荐 · 温和抗丢包）</option>
              <option value="cubic" ${cc === 'cubic' ? 'selected' : ''}>Cubic</option>
              <option value="new_reno" ${cc === 'new_reno' ? 'selected' : ''}>NewReno</option>
            </select>
          </div>
        </div>
        ${renderCertDomainPair(p.id, spec, siteCerts, locked)}
      `;
    }

    case 'ss2022': {
      const m = spec.method || '2022-blake3-aes-128-gcm';
      return `
        <div class="proxy-row-2">
          ${portField}
          <div class="proxy-field">
            <label><span>加密算法</span><span class="proxy-field-tag">AEAD-2022</span></label>
            <select class="input mono proxy-mini-input proto-method-select" data-proto="${esc(p.id)}" ${dis}>
              <option value="2022-blake3-aes-128-gcm" ${m === '2022-blake3-aes-128-gcm' ? 'selected' : ''}>AES-128-GCM（极速推荐）</option>
              <option value="2022-blake3-aes-256-gcm" ${m === '2022-blake3-aes-256-gcm' ? 'selected' : ''}>AES-256-GCM（高强度）</option>
              <option value="2022-blake3-chacha20-poly1305" ${m === '2022-blake3-chacha20-poly1305' ? 'selected' : ''}>ChaCha20（无AES-NI推荐）</option>
            </select>
          </div>
        </div>
        <div class="proxy-hint">💡 无需填任何域名或证书；防火墙自动同时放行 TCP 与 UDP。</div>
      `;
    }

    case 'vmess_ws': {
      const tlsOn = !!spec.tls_enabled;
      return `
        <div class="proxy-row-2">
          ${portField}
          <div class="proxy-field">
            <label><span>WS 路径</span><span class="proxy-field-tag">可留空</span></label>
            <input class="input mono proxy-mini-input proto-wspath-input" data-proto="${esc(p.id)}" value="${esc(spec.ws_path || '')}" placeholder="留空自动生成" ${dis}>
          </div>
        </div>
        <div class="proxy-row-2">
          <div class="proxy-field">
            <label><span>CDN 域名</span><span class="proxy-field-tag">套 CF 才填</span></label>
            <input class="input mono proxy-mini-input proto-wshost-input" data-proto="${esc(p.id)}" value="${esc(spec.ws_host || '')}" placeholder="不套 CDN 留空" ${dis}>
          </div>
          <div class="proxy-field">
            <label><span>加密传输</span><span class="proxy-field-tag">直连建议开</span></label>
            <label class="proxy-toggle-tile">
              <input type="checkbox" class="proto-vmess-tls" data-proto="${esc(p.id)}" ${tlsOn ? 'checked' : ''} ${dis}>
              <span>启用服务端 TLS</span>
            </label>
          </div>
        </div>
        <div class="proto-vmess-tls-wrap ${tlsOn ? '' : 'hidden'}" data-proto="${esc(p.id)}">
          ${renderCertDomainPair(p.id, spec, siteCerts, locked)}
        </div>
      `;
    }

    case 'trojan': {
      return `
        ${portField}
        ${renderCertDomainPair(p.id, spec, siteCerts, locked)}
      `;
    }

    case 'anytls': {
      const fp = spec.fingerprint || 'chrome';
      return `
        <div class="proxy-row-2">
          ${portField}
          <div class="proxy-field">
            <label><span>客户端指纹</span><span class="proxy-field-tag">默认 Chrome</span></label>
            <select class="input proxy-mini-input proto-fp-select" data-proto="${esc(p.id)}" ${dis}>
              <option value="chrome" ${fp === 'chrome' ? 'selected' : ''}>Chrome（推荐默认）</option>
              <option value="firefox" ${fp === 'firefox' ? 'selected' : ''}>Firefox</option>
              <option value="safari" ${fp === 'safari' ? 'selected' : ''}>Safari</option>
              <option value="ios" ${fp === 'ios' ? 'selected' : ''}>iOS</option>
              <option value="edge" ${fp === 'edge' ? 'selected' : ''}>Edge</option>
              <option value="random" ${fp === 'random' ? 'selected' : ''}>Random 随机</option>
            </select>
          </div>
        </div>
        ${renderCertDomainPair(p.id, spec, siteCerts, locked)}
        <div class="proxy-hint">💡 sing-box 1.12+ 原生 AnyTLS 协议，默认启用官方动态 Padding 策略；支持 Mihomo / sing-box 客户端。</div>
      `;
    }

    case 'socks5': {
      return `
        <div class="callout-warn" style="margin:0;padding:7px 10px;font-size:11.5px">
          ⚠️ <strong>无加密明文协议</strong>：不具备抗审查能力，请勿直接暴露公网裸奔，仅建议配合防火墙严格白名单或内网中转使用。
        </div>
        ${portField}
      `;
    }

    case 'tsubasa': {
      const tsubSup = natCtx.moduleSupport?.tsubasa;
      const tsubUnsupported = tsubSup && tsubSup.supported === false;
      const tDis = (locked || tsubUnsupported) ? 'disabled' : '';
      const portEndVal = spec.port_end > 0 ? spec.port_end : (curPort ? Math.min(Number(curPort) + 7, 65535) : '');
      const tunAddr = spec.tun_addr || '10.99.0.1/24';
      const connWin = spec.conn_window || '64M';
      const obfsPref = spec.obfs_prefix || 'tls';
      const tsubTr = spec.tsubasa_transport || 'udp';
      const lookSite = spec.look_site || '';
      const manageFW = !!spec.manage_firewall;
      const maxRate = spec.max_rate || '';
      const extraArgs = spec.extra_args || '';
      const prt = natCtx.proxyRuntime || {};
      const verBadge = prt.tsubasa_version
        ? `<span class="badge ok mono">v${esc(prt.tsubasa_version)}</span>`
        : `<span class="badge">首次开启自动下载校验</span>`;
      const wireBadge = prt.tsubasa_wire_proto
        ? `<span class="badge accent mono" title="客户端 Yamabiko 需与服务端 wire protocol 兼容">wire v${prt.tsubasa_wire_proto}</span>`
        : '';
      const fecBadge = prt.tsubasa_fec
        ? `<span class="badge mono" title="当前 CPU 硬件 FEC 加速指令集">FEC ${esc(prt.tsubasa_fec)}</span>`
        : '';

      const tsubStartField = renderPortField(p, curPort, natCtx, locked, 'UDP 起始端口');
      const tsubRangeHint = buildTsubasaPortRangeHintHTML(curPort, portEndVal);
      return `
        ${tsubUnsupported ? `
          <div class="callout-danger" style="margin:0;padding:7px 10px;font-size:11.5px">
            🚫 <strong>当前节点不支持 Tsubasa：</strong>${esc(tsubSup.reason || '缺少 root 或 /dev/net/tun 权限')}
          </div>
        ` : ''}
        <div style="display:flex;align-items:center;justify-content:space-between;gap:6px;flex-wrap:wrap;padding:6px 9px;border-radius:var(--ui-radius-sm);background:var(--ui-surface-2);border:1px solid var(--ui-border);font-size:11.5px">
          <div style="display:flex;align-items:center;gap:5px;flex-wrap:wrap">
            <span>内核状态：</span>${verBadge}${wireBadge}${fecBadge}
          </div>
          <div class="btn-row">
            <button type="button" class="btn sm btn-node-tsubasa-upgrade" ${tDis} title="从控制中枢 / 上游热更新 tsubasa-tun（自动备份 .bak 并启动自检，失败自动回滚）">⬆️ 热更内核</button>
            <button type="button" class="btn sm btn-node-tsubasa-rollback" ${tDis} title="恢复上次备份的 tsubasa-tun.bak 并重启">↩️ 回滚</button>
          </div>
        </div>
        <div class="proxy-row-2">
          ${tsubStartField}
          <div class="proxy-field">
            <label><span>UDP 结束端口</span><span class="proxy-field-tag">连续端口段 · 默认 +7</span></label>
            <input class="input mono proxy-mini-input proto-tsubasa-portend" data-proto="${esc(p.id)}" type="number" min="1" max="65535" value="${portEndVal}" placeholder="留空自动 +7（共 8 个）" ${tDis}>
          </div>
        </div>
        <div class="proxy-nat-live proto-tsubasa-range-live ${tsubRangeHint.cls}" data-proto="${esc(p.id)}" style="margin-top:-4px">${tsubRangeHint.html}</div>
        <div class="proxy-row-2">
          <div class="proxy-field">
            <label><span>混淆伪装模式</span><span class="proxy-field-tag">推荐 TLS 前缀</span></label>
            <select class="input proxy-mini-input proto-tsubasa-obfs" data-proto="${esc(p.id)}" ${tDis}>
              <option value="tls" ${obfsPref === 'tls' ? 'selected' : ''}>TLS 前缀混淆 (-obfs -obfs-prefix tls)</option>
              <option value="quic" ${obfsPref === 'quic' ? 'selected' : ''}>QUIC 浏览器伪装 (分享链接带 look=quic)</option>
              <option value="none" ${obfsPref === 'none' ? 'selected' : ''}>关闭混淆 (none)</option>
            </select>
          </div>
          <div class="proxy-field">
            <label><span>连接窗口 (-conn-window)</span><span class="proxy-field-tag">推荐 64M</span></label>
            <select class="input mono proxy-mini-input proto-tsubasa-window" data-proto="${esc(p.id)}" ${tDis}>
              <option value="32M" ${connWin === '32M' ? 'selected' : ''}>32M (低内存 512M 机)</option>
              <option value="64M" ${connWin === '64M' ? 'selected' : ''}>64M (推荐默认)</option>
              <option value="128M" ${connWin === '128M' ? 'selected' : ''}>128M (高延迟大带宽)</option>
              <option value="256M" ${connWin === '256M' ? 'selected' : ''}>256M (超大带宽)</option>
            </select>
          </div>
        </div>
        <details class="proxy-adv-box">
          <summary>高级参数（Fake-TCP 传输 / QUIC 回落 / 防火墙模式 / TUN / 限速 / 参数透传）</summary>
          <div class="proxy-adv-body">
            <div class="proxy-row-2">
              <div class="proxy-field">
                <label><span>底层传输模式 (-transport)</span><span class="proxy-field-tag">v314+</span></label>
                <select class="input proxy-mini-input proto-tsubasa-transport" data-proto="${esc(p.id)}" ${tDis}>
                  <option value="udp" ${tsubTr === 'udp' ? 'selected' : ''}>纯 UDP（默认 · 最高性能）</option>
                  <option value="auto" ${tsubTr === 'auto' ? 'selected' : ''}>UDP + Fake-TCP 自动择优 (auto · 防 UDP 限速)</option>
                  <option value="faketcp" ${tsubTr === 'faketcp' ? 'selected' : ''}>纯 Fake-TCP (faketcp · 仅限阻断 UDP 环境)</option>
                </select>
              </div>
              <div class="proxy-field">
                <label><span>QUIC 主动探测回落 (-look-site)</span><span class="proxy-field-tag">可选</span></label>
                <input class="input mono proxy-mini-input proto-tsubasa-looksite" data-proto="${esc(p.id)}" value="${esc(lookSite)}" placeholder="例如 www.bing.com:443（留空默认）" ${tDis}>
              </div>
            </div>
            <div class="proxy-row-2">
              <div class="proxy-field">
                <label><span>TUN 虚拟网段 (-tun-addr)</span><span class="proxy-field-tag">tsub0</span></label>
                <input class="input mono proxy-mini-input proto-tsubasa-tunaddr" data-proto="${esc(p.id)}" value="${esc(tunAddr)}" placeholder="10.99.0.1/24" ${tDis}>
              </div>
              <div class="proxy-field">
                <label><span>限速上限 (-max-rate)</span><span class="proxy-field-tag">可选</span></label>
                <input class="input mono proxy-mini-input proto-tsubasa-maxrate" data-proto="${esc(p.id)}" value="${esc(maxRate)}" placeholder="例如 500M，留空不限" ${tDis}>
              </div>
            </div>
            <div class="proxy-field">
              <label class="proxy-toggle-tile" title="默认关闭 (-firewall=false)：由 OmniPulse 防火墙严格按端口段管控；开启后允许 tsubasa-tun v313+ 自建 nftables 规则并动态借用 64 个空闲 UDP 端口（10000-32767）">
                <input type="checkbox" class="proto-tsubasa-managefw" data-proto="${esc(p.id)}" ${manageFW ? 'checked' : ''} ${tDis}>
                <span>允许 Tsubasa 自管 nftables 规则与空闲 UDP 端口导流（默认关闭，推荐保持由 OmniPulse 防火墙管控）</span>
              </label>
            </div>
            <div class="proxy-field">
              <label><span>透传附加 CLI 参数</span><span class="proxy-field-tag">兼容上游高频更新</span></label>
              <input class="input mono proxy-mini-input proto-tsubasa-extra" data-proto="${esc(p.id)}" value="${esc(extraArgs)}" placeholder="例如：-mtu 1380 -fec-min 1（直接透传给 tsubasa-tun）" ${tDis}>
              <div class="proxy-hint">上游新增参数无需等面板发版，可在此直接透传；防火墙已按所选传输模式自动放行对应端口段。</div>
            </div>
          </div>
        </details>
      `;
    }

    default:
      return portField;
  }
}

function collectProtocolPayload(container, proto, transport, natCtx) {
  const portInp = container.querySelector(`.proto-port-input[data-proto="${proto}"]`);
  let port = Number(portInp?.value || 0);
  if (!port || port <= 0 || port > 65535) {
    const occ = buildOccupiedForProto(natCtx.inbs, natCtx.protocols, natCtx.sshPort, proto, transport);
    const picked = pickSmartNatPort(natCtx.natCfg, transport, occ.set, !!natCtx.publicIPv6);
    if (!picked.port) {
      if (picked.reason === 'no_proto') {
        throw new Error(`已配置的 NAT 规则中没有支持 ${fmtTransport(transport)} 的端口，请先在「NAT 入口与端口映射」中补充规则或手动输入端口`);
      }
      throw new Error('已配置的 NAT 可用端口已被全部占用，请在「NAT 入口与端口映射」中扩展规则或手动输入端口');
    }
    port = picked.port;
    if (portInp) portInp.value = String(port);
  }
  const payload = { protocol: proto, enabled: true, port };

  const sniInp = container.querySelector(`.proto-sni-input[data-proto="${proto}"]`);
  if (sniInp) payload.sni = sniInp.value.trim();

  const certSel = container.querySelector(`.proto-cert-select[data-proto="${proto}"]`);
  if (certSel) {
    payload.cert_id = certSel.value;
    const opt = certSel.selectedOptions && certSel.selectedOptions[0];
    const certDomains = opt ? (opt.dataset.domains || '') : '';
    const needsCertCheck = proto !== 'vmess_ws' || !!container.querySelector(`.proto-vmess-tls[data-proto="${proto}"]`)?.checked;
    if (needsCertCheck && payload.cert_id && certDomains) {
      if (!payload.sni) {
        payload.sni = deriveHintSNI(certDomains, proto);
        if (sniInp) sniInp.value = payload.sni;
      } else if (!domainMatchesCert(payload.sni, certDomains)) {
        const suggestion = deriveHintSNI(certDomains, proto);
        throw new Error(`绑定域名「${payload.sni}」与所选证书「${certDomains}」不一致！请改为匹配域名${suggestion ? `（例如 ${suggestion}）` : ''}，或切回自签证书`);
      }
    }
  }

  if (proto === 'vless_reality' || proto === 'anytls') {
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
  } else if (proto === 'tsubasa') {
    const peRaw = (container.querySelector(`.proto-tsubasa-portend[data-proto="${proto}"]`)?.value || '').trim();
    if (peRaw !== '') {
      const pe = Number(peRaw);
      if (!Number.isInteger(pe) || pe < port || pe > 65535 || (pe - port + 1) > 64) {
        throw new Error(`Tsubasa UDP 结束端口须在 ${port}~${Math.min(port + 63, 65535)} 之间（最多 64 个连续端口）`);
      }
      payload.port_end = pe;
    }
    const tunEl = container.querySelector(`.proto-tsubasa-tunaddr[data-proto="${proto}"]`);
    if (tunEl && tunEl.value.trim()) payload.tun_addr = tunEl.value.trim();
    const winEl = container.querySelector(`.proto-tsubasa-window[data-proto="${proto}"]`);
    if (winEl && winEl.value.trim()) payload.conn_window = winEl.value.trim();
    const obfsEl = container.querySelector(`.proto-tsubasa-obfs[data-proto="${proto}"]`);
    if (obfsEl) payload.obfs_prefix = obfsEl.value;
    const trEl = container.querySelector(`.proto-tsubasa-transport[data-proto="${proto}"]`);
    if (trEl && trEl.value.trim()) payload.tsubasa_transport = trEl.value.trim();
    const lsEl = container.querySelector(`.proto-tsubasa-looksite[data-proto="${proto}"]`);
    if (lsEl) payload.look_site = lsEl.value.trim();
    const mfwEl = container.querySelector(`.proto-tsubasa-managefw[data-proto="${proto}"]`);
    if (mfwEl) payload.manage_firewall = !!mfwEl.checked;
    const mrEl = container.querySelector(`.proto-tsubasa-maxrate[data-proto="${proto}"]`);
    if (mrEl) payload.max_rate = mrEl.value.trim();
    const exEl = container.querySelector(`.proto-tsubasa-extra[data-proto="${proto}"]`);
    if (exEl) payload.extra_args = exEl.value.trim();
  }

  return payload;
}

async function openTsubasaKernelModal(onDone) {
  const card = showModal(`
    <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap">
      <h3 style="margin:0">⚡ Tsubasa 内核版本管理与热更新</h3>
      <div class="btn-row">
        <button type="button" class="btn sm" id="tkCheckRemote">🔍 检查上游最新</button>
        <button type="button" class="btn sm" id="tkClose">关闭</button>
      </div>
    </div>
    <div id="tkBody" class="muted" style="padding:16px 0">正在读取中枢与全网节点 Tsubasa 内核版本...</div>
  `);
  card.style.maxWidth = '740px';
  card.querySelector('#tkClose').onclick = closeModal;

  const load = async (checkRemote = false) => {
    const body = card.querySelector('#tkBody');
    body.innerHTML = `<div class="muted" style="padding:14px 0">${checkRemote ? '正在连接 GitHub (AFK-in-RL/tsubasa) 检查最新 Release...' : '正在读取内核信息...'}</div>`;
    try {
      const st = await api(`/api/proxy/tsubasa/version${checkRemote ? '?check_remote=1' : ''}`);
      const remote = st.remote || null;
      const defaultVer = remote?.version || st.cached_version || st.default_version || '314.67';
      const nodesList = Array.isArray(st.nodes) ? st.nodes : [];
      const b64 = st.binaries?.amd64 || {};
      const barm = st.binaries?.arm64 || {};

      body.innerHTML = `
        <div style="display:flex;flex-direction:column;gap:10px">
          <div style="display:flex;flex-wrap:wrap;gap:6px;align-items:center;font-size:12px">
            <span class="badge ${st.cached_version ? 'ok' : ''}">中枢已缓存：${esc(st.cached_version ? 'v' + st.cached_version : '未缓存（节点按需拉取）')}</span>
            ${st.cached_wire_proto ? `<span class="badge accent mono">wire protocol v${st.cached_wire_proto}</span>` : ''}
            <span class="badge mono">amd64: ${b64.available ? '✓ ' + esc(b64.short_sha || '') : '未缓存'}</span>
            <span class="badge mono">arm64: ${barm.available ? '✓ ' + esc(barm.short_sha || '') : '未缓存'}</span>
            ${remote ? `<span class="badge ok">上游最新：${esc(remote.tag)}</span>` : ''}
          </div>
          ${st.remote_error ? `<div class="callout-warn" style="margin:0;font-size:12px">检查上游失败：${esc(st.remote_error)}</div>` : ''}
          ${st.wire_mismatch ? `<div class="callout-danger" style="margin:0;font-size:12px">⚠️ 检测到不同节点的 <strong>wire protocol</strong> 版本不一致！协议主版本变更时需同步升级 Yamabiko 客户端。</div>` : ''}

          <div style="padding:10px 12px;border-radius:var(--ui-radius-sm);background:var(--ui-surface-2);border:1px solid var(--ui-border);display:flex;flex-direction:column;gap:8px">
            <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
              <label style="font-size:12px;white-space:nowrap">目标版本号：</label>
              <input id="tkTargetVer" class="input mono sm" style="width:150px" value="${esc(defaultVer)}" placeholder="留空拉取最新">
              <label style="display:flex;align-items:center;gap:6px;font-size:12px;cursor:pointer">
                <input type="checkbox" id="tkPushNodes" checked>
                <span>下载并 SHA256 校验后，自动滚动热更所有在线 Tsubasa 节点（带 .bak 自检回滚）</span>
              </label>
            </div>
            <div class="btn-row" style="justify-content:flex-end">
              <button type="button" class="btn sm primary" id="tkDoUpgrade">⬆️ 下载校验并热更新</button>
            </div>
            <div id="tkUpgradeOut" style="display:none;font-size:12px;padding:7px 10px;border-radius:6px;white-space:pre-wrap"></div>
          </div>

          <div>
            <div style="font-size:12px;font-weight:600;margin-bottom:6px">全网 Tsubasa 节点运行状态 (${nodesList.length})</div>
            ${nodesList.length === 0 ? `<div class="muted" style="font-size:12px">暂无已安装或已启用 Tsubasa 的节点</div>` : `
              <div class="table-wrap"><table class="table">
                <thead><tr><th>节点</th><th>状态</th><th>版本 / Wire</th><th>硬件 FEC</th><th>UDP 端口段</th></tr></thead>
                <tbody>
                  ${nodesList.map(n => `
                    <tr>
                      <td><strong>${esc(n.alias || n.node_id)}</strong></td>
                      <td>${n.running ? `<span class="badge ok">● 运行中</span>` : (n.enabled ? `<span class="badge warn">未运行</span>` : `<span class="badge">已停用</span>`)}</td>
                      <td class="mono">${n.version ? `v${esc(n.version)}` : '-'}${n.wire_proto ? ` <span class="badge accent">wire v${n.wire_proto}</span>` : ''}</td>
                      <td class="mono">${n.fec ? `<span class="badge">${esc(n.fec)}</span>` : '-'}</td>
                      <td class="mono">${esc(n.port_range || '-')}</td>
                    </tr>
                  `).join('')}
                </tbody>
              </table></div>
            `}
          </div>
        </div>
      `;

      const upBtn = body.querySelector('#tkDoUpgrade');
      const upOut = body.querySelector('#tkUpgradeOut');
      if (upBtn) {
        upBtn.onclick = async () => {
          const ver = (body.querySelector('#tkTargetVer')?.value || '').trim();
          const push = !!body.querySelector('#tkPushNodes')?.checked;
          upBtn.disabled = true;
          upBtn.textContent = '⏳ 正在下载、SHA256 校验并推送...';
          upOut.style.display = 'block';
          upOut.style.background = 'var(--ui-surface)';
          upOut.style.color = 'var(--ui-text)';
          upOut.textContent = '正在从 GitHub 下载 amd64 & arm64 发行包并校验 SHA256SUMS，请稍候...';
          try {
            const res = await api('/api/proxy/tsubasa/upgrade', {
              method: 'POST',
              json: { version: ver, push_nodes: push },
              timeoutMs: 240000,
            });
            const lines = [`✓ 中枢已缓存并校验 Tsubasa v${res.version}${res.wire_proto ? ` (wire v${res.wire_proto})` : ''}`];
            if (res.wire_changed) {
              lines.push('⚠️ 注意：Wire Protocol 主版本发生变化，请同步更新客户端 Yamabiko！');
            }
            for (const nr of (res.node_results || [])) {
              lines.push(nr.ok ? `  ✓ ${nr.node_id}: 热更新并通过启动自检` : `  ✕ ${nr.node_id}: ${nr.error}`);
            }
            upOut.style.color = 'var(--ui-ok)';
            upOut.textContent = lines.join('\n');
            toast(`Tsubasa v${res.version} 热更新流程完成`, 'ok');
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
  card.querySelector('#tkCheckRemote').onclick = () => load(true);
  load(false);
}

export async function renderProxyView(container, ctx = {}) {
  const customNav = {
    goProxyOverview: () => {
      proxyCustomMode = false;
      proxyCustomSubID = '';
      selectedNodeID = '';
      renderProxyView(container, ctx);
    },
    openCustomManager: () => {
      proxyCustomMode = true;
      proxyCustomSubID = '';
      selectedNodeID = '';
      renderProxyView(container, ctx);
    },
    openCustomSubEditor: (subID) => {
      proxyCustomMode = true;
      proxyCustomSubID = subID || '';
      selectedNodeID = '';
      renderProxyView(container, ctx);
    },
  };
  if (proxyMonitorMode) {
    syncHashRoute('proxy/monitor');
    await renderAllProxiesMonitorPage(container, {
      onBack: () => {
        proxyMonitorMode = false;
        customNav.goProxyOverview();
      },
    });
    return;
  }
  if (proxyCustomMode) {
    if (proxyCustomSubID) {
      await renderCustomProxyEditorView(container, proxyCustomSubID, customNav);
    } else {
      await renderCustomProxyManagerView(container, customNav);
    }
    return;
  }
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
  await renderProxyNodeList(container, ctx, customNav);
}

async function renderProxyNodeList(container, ctx, customNav) {
  const ov = await api('/api/proxy/overview');
  const rawNodes = Array.isArray(ov.nodes) ? ov.nodes : [];
  const proxyPart = partitionNodesForModule(rawNodes, 'proxy_deploy');
  const nodes = proxyPart.active;
  const sub = ov.sub_urls || {};
  const totalActive = nodes.reduce((s, n) => s + (n.active_count || 0), 0);
  const cnLockedCount = nodes.filter(n => n.ip_health && n.ip_health.cn_locked).length;

  container.innerHTML = `
    <div class="page-head">
      <div>
        <div class="page-title">代理协议部署（节点列表）</div>
        <div class="page-desc">已联动 IP 养护风险评估与主控证书库；内置防 BT / 内网隔离安全路由，支持一键复制「纯净订阅」与独立 Tsubasa (Yamabiko) 抗丢包订阅</div>
      </div>
      <div class="btn-row" style="flex-wrap:wrap">
        <button class="btn sm accent" id="btnOpenCustomProxy" title="自由拖拽编排多套自定义订阅、导入外部代理、搭建链式代理并选机测速">🧩 自定义节点链接</button>
        <button class="btn sm" id="btnOpenSingBoxMgr" title="检查 SagerNet/sing-box 最新稳定版、SHA256 校验缓存并滚动热更新全部节点">⚡ sing-box 内核</button>
        <button class="btn sm" id="btnOpenTsubasaMgr" title="检查 AFK-in-RL/tsubasa 最新版、SHA256 校验缓存并滚动热更新全部节点">⚡ Tsubasa 内核</button>
        <button class="btn sm primary" id="btnSubCleanB64" title="自动过滤 Google 送中/CN 锁定节点">复制纯净 Base64 订阅</button>
        <button class="btn sm primary" id="btnSubCleanClash" title="自动过滤 Google 送中/CN 锁定节点">复制纯净 Clash 订阅</button>
        <button class="btn sm" id="btnSubTsubasa" title="复制独立 tsubasa:// 订阅（专供 Yamabiko 客户端导入，不污染 Clash）">Tsubasa 订阅</button>
        <button class="btn sm" id="btnSubB64">全量 Base64</button>
        <button class="btn sm" id="btnSubClash">全量 Clash</button>
        <button class="btn sm" id="btnSubRaw">Raw 链接池</button>
      </div>
    </div>

    <div class="grid-stats">
      <div class="stat-card"><div class="stat-label">可部署机器</div><div class="stat-val">${nodes.length}</div></div>
      <div class="stat-card"><div class="stat-label">送中 / 异常节点</div><div class="stat-val" style="color:${cnLockedCount ? 'var(--ui-danger)' : 'var(--ui-ok)'}">${cnLockedCount}</div></div>
      <div class="stat-card"><div class="stat-label">高敏保护锁</div><div class="stat-val">${nodes.filter(n => n.protected_lock).length}</div></div>
      <div class="stat-card stat-health-entry" id="proxyAllHealthCard" role="button" tabindex="0" title="悬停预览全网代理协议绿/红点状态，点击查看完整可用性监控">
        <div class="stat-health-head">
          <div class="stat-label">已开启协议实例</div>
          <div class="stat-health-actions">
            <button type="button" class="stat-peek-btn" data-hp-peek title="预览全网代理状态">👁</button>
            <span class="stat-entry-pill">监控详情 ↗</span>
          </div>
        </div>
        <div class="stat-val" style="color:var(--ui-accent)">${totalActive}</div>
        <div class="stat-health-foot mono" id="proxyAllHealthSummary">
          <span class="muted">${totalActive > 0 ? '⏳ 正在获取可用性状态…' : '暂未开启代理协议'}</span>
        </div>
      </div>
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
                ${renderEnvBadges(n.sys_metrics, n.nat_port_range, n.nat_config, n.public_ipv6)}
                ${n.firewall_takeover ? `<span class="badge ${n.firewall_strict ? 'warn' : 'ok'}">🛡️ ${n.firewall_strict ? '严格白名单' : '防火墙接管'}</span>` : ''}
                ${n.protected_lock ? `<span class="badge warn">高敏禁操</span>` : ''}
              </div>

              ${prt && prt.last_err ? `<div style="color:var(--ui-danger);font-size:11.5px;margin-bottom:8px">⚠️ sing-box: ${esc(prt.last_err)}</div>` : ''}
              ${prt && prt.tsubasa_last_err ? `<div style="color:var(--ui-danger);font-size:11.5px;margin-bottom:8px">⚠️ tsubasa: ${esc(prt.tsubasa_last_err)}</div>` : ''}

              <div style="display:flex;justify-content:space-between;align-items:center;font-size:12px;color:var(--ui-muted)">
                <span class="mono">${ports.length ? '监听端口: ' + ports.join(', ') : '未开启任何代理协议'}</span>
                <span style="color:var(--ui-accent);font-weight:600">进入配置 ›</span>
              </div>
            </a>
          `;
        }).join('')}
      </div>
    `}
    ${renderModuleNodesDrawer(proxyPart, 'proxy_deploy', '代理协议')}
  `;
  bindModuleNodesDrawer(container, 'proxy_deploy', () => renderProxyNodeList(container, ctx, customNav));

  document.getElementById('btnOpenCustomProxy').onclick = () => customNav.openCustomManager();
  document.getElementById('btnOpenSingBoxMgr').onclick = () => openRuntimeKernelModal({
    title: '⚡ sing-box 内核版本管理与热更新',
    componentLabel: 'sing-box',
    repoName: 'SagerNet/sing-box',
    versionEndpoint: '/api/proxy/singbox/version',
    upgradeEndpoint: '/api/proxy/singbox/upgrade',
    defaultFallback: '1.14.13',
    onDone: () => renderProxyNodeList(container, ctx, customNav),
  });
  document.getElementById('btnOpenTsubasaMgr').onclick = () => openTsubasaKernelModal(() => renderProxyNodeList(container, ctx, customNav));
  document.getElementById('btnSubCleanB64').onclick = () => copyText(sub.clean_base64 || sub.base64 || '');
  document.getElementById('btnSubCleanClash').onclick = () => copyText(sub.clean_clash || sub.clash || '');
  document.getElementById('btnSubTsubasa').onclick = () => copyText(sub.tsubasa || '');
  document.getElementById('btnSubB64').onclick = () => copyText(sub.base64 || '');
  document.getElementById('btnSubClash').onclick = () => copyText(sub.clash || '');
  document.getElementById('btnSubRaw').onclick = () => copyText(sub.raw || '');

  // Wire hover/touch-hold green/red dot popover + click-through to all-proxies availability monitor
  const proxyHealthCard = container.querySelector('#proxyAllHealthCard');
  const proxySumEl = container.querySelector('#proxyAllHealthSummary');
  if (proxyHealthCard) {
    let healthState = { items: [], summary: {}, refreshing: false };
    const paintSummary = () => {
      if (!proxySumEl || !document.body.contains(proxySumEl)) return;
      const s = healthState.summary || {};
      const okCnt = Number(s.ok || 0);
      const errCnt = Number(s.error || 0);
      const pendCnt = Number(s.pending || 0);
      if (healthState.items.length === 0) {
        proxySumEl.innerHTML = `<span class="muted">暂未开启代理协议</span>`;
      } else if (pendCnt > 0 && okCnt === 0 && errCnt === 0) {
        proxySumEl.innerHTML = `<span class="muted">⏳ 正在检测 ${pendCnt} 个代理…</span>`;
      } else {
        proxySumEl.innerHTML = `<span class="hp-cnt-ok">● ${okCnt} 可用</span>${errCnt > 0 ? ` <span class="hp-cnt-err">● ${errCnt} 异常</span>` : ''}${pendCnt > 0 ? ` <span class="muted">· ${pendCnt} 检测中</span>` : ''}`;
      }
    };

    const popCtrl = bindHealthHoverPopover(proxyHealthCard, {
      title: '全网代理协议可用性',
      getItems: () => healthState.items,
      getSummary: () => healthState.summary,
      getRefreshing: () => healthState.refreshing,
      renderRow: (it) => ({
        name: `${it.node_alias || it.node_id} · ${it.protocol_label || it.protocol}`,
        sub: it.listen_port ? `:${it.listen_port}` : (it.target || ''),
        meta: it.status === 'pending'
          ? '检测中'
          : it.status === 'error'
            ? (it.node_online ? '异常' : '离线')
            : (it.latency_ms > 0 ? `${it.latency_ms}ms` : '<1ms'),
        href: `/proxy/${encodeURIComponent(it.node_id)}`,
        tip: it.status === 'error' ? `${it.node_alias} · ${it.protocol_label}: ${it.error_msg || '不可达'}` : `${it.node_alias} · ${it.protocol_label} (${it.target || ''})`,
      }),
      onRecheckAll: async () => {
        healthState.refreshing = true;
        const res = await api('/api/proxy/health/check', { method: 'POST', json: {}, timeoutMs: 60000 });
        healthState = { items: res.items || [], summary: res.summary || {}, refreshing: false };
        paintSummary();
      },
      onOpenFull: () => navigateTo('proxy/monitor'),
    });

    const loadHealth = async (retryIfWarming = true) => {
      try {
        const res = await api('/api/proxy/health', { skipNavAbort: true });
        healthState = { items: res.items || [], summary: res.summary || {}, refreshing: !!res.refreshing };
        paintSummary();
        popCtrl.refreshIfOpen();
        if (retryIfWarming && (res.refreshing || (res.summary && res.summary.pending > 0))) {
          setTimeout(() => { if (document.body.contains(proxyHealthCard)) loadHealth(false); }, 3500);
        }
      } catch {}
    };
    loadHealth(true);
  }
}

async function renderProxyNodeDetail(container, nodeID, ctx) {
  const [cat, nodeData] = await Promise.all([
    api('/api/proxy/catalog'),
    api(`/api/proxy/nodes/${encodeURIComponent(nodeID)}`),
  ]);

  const inbs = nodeData.inbounds || {};
  const parsedSpecs = nodeData.parsed_specs || {};
  const siteCerts = Array.isArray(nodeData.site_certs) ? nodeData.site_certs : [];
  const warp = nodeData.warp || { enabled: false, mode: 'ai_media', configured: false, endpoint: '162.159.192.1:2408', custom_domains: [] };
  const warpOn = !!(warp.enabled && warp.configured);
  const warpMode = warp.mode || 'ai_media';
  const warpCustomStr = Array.isArray(warp.custom_domains) ? warp.custom_domains.join(', ') : '';
  const locked = !!nodeData.protected_lock;
  const sm = nodeData.sys_metrics || null;
  const natRange = nodeData.nat_port_range || '';
  const natCfg = normalizeNatConfig(nodeData.nat_config, natRange);
  const natSummary = formatNatBadgeSummary(natCfg, natRange);
  const effectiveEndpoints = nodeData.effective_endpoints || {};
  const natCtx = {
    natCfg,
    natSummary,
    publicIPv4: nodeData.public_ipv4 || '',
    publicIPv6: nodeData.public_ipv6 || '',
    effectiveHost: nodeData.effective_host || '',
    sshPort: Number(nodeData.ssh_port || 0),
    inbs,
    protocols: cat.protocols || [],
    moduleSupport: nodeData.module_support || {},
    proxyRuntime: nodeData.proxy_runtime || null,
  };
  const renderActiveEndpointSummary = (rec, ep, spec = null) => {
    const connHost = ep?.connect_host || resolveEffectiveHostLocal(natCfg, natCtx.publicIPv4, natCtx.publicIPv6, natCtx.effectiveHost);
    const connPort = ep?.connect_port || rec.listen_port;
    const rangeCount = (spec && spec.port_end > rec.listen_port) ? (spec.port_end - rec.listen_port + 1) : 0;
    const rangeSuffix = rangeCount > 0 ? `~${spec.port_end}` : '';
    const rangeCountNote = rangeCount > 0 ? ` <span class="muted">(${rangeCount}端口)</span>` : '';
    let html = '';
    if (ep?.is_mapped) {
      html += `<span title="本机监听端口 ${rec.listen_port}${rangeSuffix}，公网客户端连接 ${esc(fmtHostPort(connHost, connPort))}">内网 <strong class="mono">:${rec.listen_port}${rangeSuffix}</strong>${rangeCountNote} → 公网 <strong class="mono" style="color:var(--ui-accent)">${esc(fmtHostPort(connHost, connPort))}</strong></span>`;
    } else if (ep && (ep.entry_source === 'nat_custom' || ep.entry_source === 'nat_ipv6')) {
      html += `<span>公网 <strong class="mono" style="color:var(--ui-accent)">${esc(fmtHostPort(connHost, connPort))}${rangeSuffix}</strong>${rangeCountNote}</span>`;
    } else {
      html += `<span>端口 <strong class="mono" style="color:var(--ui-accent)">${rec.listen_port}${rangeSuffix}</strong>${rangeCountNote}</span>`;
    }
    if (ep?.nat_conflict) {
      html += `<span class="badge danger" title="该内网端口的 TCP 与 UDP 映射到了不同外网端口">⚠️ 映射冲突</span>`;
    } else if (ep?.nat_proto_mismatch) {
      html += `<span class="badge warn" title="NAT 规则仅映射了 ${(ep.nat_allowed_proto || '').toUpperCase()}，可能与协议所需传输层不匹配">⚠️ NAT仅${esc((ep.nat_allowed_proto || '').toUpperCase())}</span>`;
    } else if (ep?.has_rules && !ep.nat_covered) {
      html += `<span class="badge warn" title="监听端口不在已配置的 NAT 可用端口规则中">⚠️ NAT未映射</span>`;
    }
    return html;
  };
  const fwTakeover = !!nodeData.firewall_takeover;
  const fwStrict = !!nodeData.firewall_strict;
  const pubPorts = Array.isArray(nodeData.public_ports) ? nodeData.public_ports : [];
  const strictExemptPorts = Array.isArray(nodeData.strict_exempt_ports) ? nodeData.strict_exempt_ports : [];
  const missingStrictProxyPorts = fwStrict ? Object.values(inbs).filter(r => r && r.enabled && r.listen_port > 0 && !isPortCovered(strictExemptPorts, r.listen_port, '')).map(r => r.listen_port) : [];
  const iph = nodeData.ip_health || null;
  const prt = nodeData.proxy_runtime || null;
  const viewMode = getProxyViewMode();

  const renderWarpFormFields = () => `
    <div class="proxy-row-2">
      <div class="proxy-field">
        <label><span>分流模式</span><span class="proxy-field-tag">推荐智能</span></label>
        <select class="input proxy-mini-input" id="warpModeSel" ${locked ? 'disabled' : ''}>
          <option value="ai_media" ${warpMode === 'ai_media' ? 'selected' : ''}>智能解锁 AI / 流媒体</option>
          <option value="global" ${warpMode === 'global' ? 'selected' : ''}>全局走 WARP</option>
        </select>
      </div>
      <div class="proxy-field">
        <label><span>接入点 Endpoint</span><span class="proxy-field-tag">默认即可</span></label>
        <input class="input mono proxy-mini-input" id="warpEndpointIn" value="${esc(warp.endpoint || '162.159.192.1:2408')}" placeholder="162.159.192.1:2408" ${locked ? 'disabled' : ''}>
      </div>
    </div>
    <div class="proxy-hint">
      ${warp.configured
        ? `✓ 凭证已就绪 · IPv4 <code class="mono">${esc(warp.address_v4 || '172.16.0.2/32')}</code>${warp.address_v6 ? ` · IPv6 <code class="mono">${esc(warp.address_v6)}</code>` : ''}`
        : '💡 智能解锁仅让 OpenAI / Claude / Gemini / Google / Netflix 等走 WARP，其他直连不降速；直接开开关即可自动免费申请。'}
    </div>
    <details class="proxy-adv-box">
      <summary>高级选项（自定义域名 / 导入 warp_wg.json）</summary>
      <div class="proxy-adv-body">
        <div class="proxy-field">
          <label><span>附加走 WARP 的域名</span><span class="proxy-field-tag">逗号分隔</span></label>
          <input class="input mono proxy-mini-input" id="warpDomainsIn" value="${esc(warpCustomStr)}" placeholder="reddit.com, midjourney.com" ${locked ? 'disabled' : ''}>
        </div>
        <div class="proxy-field">
          <label><span>手动导入 JSON 凭证</span><span class="proxy-field-tag">可选</span></label>
          <textarea class="input mono" id="warpImportIn" rows="2" style="font-size:11.5px" placeholder='粘贴 warp_wg.json 内容' ${locked ? 'disabled' : ''}></textarea>
          <div style="display:flex;justify-content:flex-end;margin-top:4px">
            <button type="button" class="btn sm" id="btnWarpImport" ${locked ? 'disabled' : ''}>导入凭证</button>
          </div>
        </div>
      </div>
    </details>
    <div style="display:flex;justify-content:space-between;align-items:center;gap:6px;flex-wrap:wrap;margin-top:auto;padding-top:6px">
      <button type="button" class="btn sm ${warp.configured ? '' : 'primary'}" id="btnWarpRegister" ${locked ? 'disabled' : ''}>${warp.configured ? '重新申请凭证' : '⚡ 一键申请免费 WARP'}</button>
      <div class="btn-row">
        ${warp.configured ? `<button type="button" class="btn sm primary" id="btnWarpSave" ${locked ? 'disabled' : ''}>保存配置</button>` : ''}
        ${warp.configured ? `<button type="button" class="btn sm danger" id="btnWarpClear" ${locked ? 'disabled' : ''}>清除</button>` : ''}
      </div>
    </div>
  `;

  const protocolsHTML = viewMode === 'list' ? `
    <div class="proxy-list">
      ${(cat.protocols || []).map(p => {
        const rec = inbs[p.id];
        const spec = parsedSpecs[p.id] || {};
        const ep = effectiveEndpoints[p.id] || null;
        const isOn = !!(rec && rec.enabled);
        const curPort = (rec && rec.listen_port) ? rec.listen_port : '';
        const transport = (p.transport || 'tcp').toLowerCase();
        const fwOpened = curPort && (fwStrict ? isPortCovered(strictExemptPorts, curPort, transport) : isPortCovered(pubPorts, curPort, transport));
        const protoUnsup = p.id === 'tsubasa' && natCtx.moduleSupport?.tsubasa?.supported === false;
        const protoUnsupReason = protoUnsup ? (natCtx.moduleSupport.tsubasa.reason || '当前节点不支持 Tsubasa') : '';
        const protoDis = (locked || protoUnsup) ? 'disabled' : '';

        return `
          <div class="proxy-list-row ${isOn ? 'is-on' : ''}" data-proto-card="${esc(p.id)}" ${protoUnsup ? `title="${esc(protoUnsupReason)}"` : ''}>
            <div class="proxy-list-main">
              <div class="proxy-list-left">
                <label class="switch" style="flex-shrink:0" ${protoUnsup ? `title="${esc(protoUnsupReason)}"` : ''}>
                  <input type="checkbox" class="proto-toggle" data-proto="${esc(p.id)}" data-transport="${esc(transport)}" ${isOn ? 'checked' : ''} ${protoDis}>
                  <span class="slider"></span>
                </label>
                <div class="proxy-list-meta">
                  <div class="proxy-title-row">
                    <span class="card-title">${esc(p.name)}</span>
                    ${getProtoBadge(p.id)}
                    <span class="badge mono" style="font-size:10.5px">${esc(fmtTransport(transport))}</span>
                  </div>
                  <div class="proxy-list-summary">
                    ${isOn ? `
                      ${renderActiveEndpointSummary(rec, ep, spec)}
                      ${spec.sni ? `<span>· SNI <code class="mono">${esc(spec.sni)}</code></span>` : ''}
                      ${spec.cert_trusted ? `<span class="badge ok">🔒 真证书</span>` : ''}
                      ${p.id === 'hysteria2' && spec.ignore_client_bandwidth !== false ? `<span class="badge ok">BBR</span>` : ''}
                      ${p.id === 'tsubasa' && prt?.tsubasa_fec ? `<span class="badge accent mono">${esc(prt.tsubasa_fec)}</span>` : ''}
                      ${p.id === 'tsubasa' && prt?.tsubasa_wire_proto ? `<span class="badge mono">wire v${prt.tsubasa_wire_proto}</span>` : ''}
                      ${fwTakeover ? (fwOpened ? `<span class="badge ok">${fwStrict ? '白名单已放行' : '防火墙已放行'}</span>` : `<span class="badge warn">${fwStrict ? '白名单未放行' : '待放行'}</span>`) : ''}
                    ` : `
                      <span>${esc(getProtoPlainDesc(p))}</span>
                    `}
                  </div>
                </div>
              </div>

              <div class="proxy-list-actions">
                ${isOn ? `
                  <button type="button" class="proxy-qr-thumb proto-qr-zoom" data-uri="${esc(rec.share_uri)}" data-title="${esc(p.name)}" data-port="${esc(ep?.connect_port || rec.listen_port)}" title="点击放大二维码">
                    ${renderQRSvg(rec.share_uri, 34)}
                  </button>
                  <button type="button" class="btn sm primary proto-copy" data-uri="${esc(rec.share_uri)}">复制链接</button>
                ` : `
                  <button type="button" class="btn sm primary proto-open-btn" data-proto="${esc(p.id)}" data-transport="${esc(transport)}" ${protoDis} ${protoUnsup ? `title="${esc(protoUnsupReason)}"` : ''}>${protoUnsup ? '不支持' : '检测并开启'}</button>
                `}
                <button type="button" class="btn sm proxy-row-expand-btn" data-drawer="proto:${esc(p.id)}">⚙️ 配置</button>
              </div>
            </div>

            <div class="proxy-list-drawer hidden" data-drawer-panel="proto:${esc(p.id)}">
              ${renderProtocolForm(p, spec, curPort, natCtx, siteCerts, locked)}
              ${isOn ? `
                <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;padding-top:6px;border-top:1px solid var(--ui-border)">
                  <div class="code-box" style="flex:1;min-width:200px;font-size:11px;max-height:56px;overflow-y:auto;margin:0">${esc(rec.share_uri)}</div>
                  <div class="btn-row">
                    <button type="button" class="btn sm primary proto-apply-cfg" data-proto="${esc(p.id)}" data-transport="${esc(transport)}" title="保存端口与协议参数（保留现有 UUID / 密码 / 密钥）" ${locked ? 'disabled' : ''}>保存配置</button>
                    <button type="button" class="btn sm proto-regen" data-proto="${esc(p.id)}" data-transport="${esc(transport)}" title="重新随机生成 UUID / 密码 / Reality 密钥" ${locked ? 'disabled' : ''}>重置密钥</button>
                  </div>
                </div>
              ` : `
                <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap">
                  <span class="proxy-hint" style="margin:0">开启前自动检测 ${esc(fmtTransport(transport))} 端口与防火墙</span>
                  <button type="button" class="btn sm primary proto-open-btn" data-proto="${esc(p.id)}" data-transport="${esc(transport)}" ${locked ? 'disabled' : ''}>检测并开启</button>
                </div>
              `}
            </div>
          </div>
        `;
      }).join('')}

      <div class="proxy-list-row ${warpOn ? 'is-warp-on' : ''}" id="warpCard">
        <div class="proxy-list-main">
          <div class="proxy-list-left">
            <label class="switch" style="flex-shrink:0" title="${warp.configured ? '开启或关闭 WARP 出口' : '打开将自动申请免费 WARP 凭证并启用'}">
              <input type="checkbox" id="warpToggle" ${warpOn ? 'checked' : ''} ${locked ? 'disabled' : ''}>
              <span class="slider"></span>
            </label>
            <div class="proxy-list-meta">
              <div class="proxy-title-row">
                <span class="card-title">Cloudflare WARP 出口</span>
                ${warpOn
                  ? `<span class="badge ok">${warpMode === 'global' ? '全局生效' : '智能解锁'}</span>`
                  : (warp.configured ? `<span class="badge">凭证就绪</span>` : `<span class="badge">出站解锁</span>`)}
                <span class="badge mono" style="font-size:10.5px">WG</span>
              </div>
              <div class="proxy-list-summary">
                ${warpOn
                  ? `<span>${warpMode === 'global' ? '全局走 WARP' : '智能解锁 AI / 流媒体'}</span><span>· <code class="mono">${esc(warp.address_v4 || '172.16.0.2/32')}</code></span><span>· ${esc(warp.endpoint || '162.159.192.1:2408')}</span>`
                  : `<span>套一层 CF 干净出口，专治 Google 送中、AI 拒访与流媒体锁区</span>`}
              </div>
            </div>
          </div>
          <div class="proxy-list-actions">
            ${!warp.configured ? `<button type="button" class="btn sm primary" id="btnWarpQuickReg" ${locked ? 'disabled' : ''}>⚡ 一键申请</button>` : ''}
            <button type="button" class="btn sm proxy-row-expand-btn" data-drawer="warp">⚙️ 配置</button>
          </div>
        </div>
        <div class="proxy-list-drawer hidden" data-drawer-panel="warp">
          ${renderWarpFormFields()}
        </div>
      </div>
    </div>
  ` : `
    <div class="proxy-proto-grid">
      ${(cat.protocols || []).map(p => {
        const rec = inbs[p.id];
        const spec = parsedSpecs[p.id] || {};
        const ep = effectiveEndpoints[p.id] || null;
        const isOn = !!(rec && rec.enabled);
        const curPort = (rec && rec.listen_port) ? rec.listen_port : '';
        const transport = (p.transport || 'tcp').toLowerCase();
        const fwOpened = curPort && (fwStrict ? isPortCovered(strictExemptPorts, curPort, transport) : isPortCovered(pubPorts, curPort, transport));

        return `
          <div class="card proxy-card" style="${isOn ? 'border-color:var(--ui-border-hi)' : ''}" data-proto-card="${esc(p.id)}">
            <div class="card-head">
              <div style="min-width:0">
                <div class="proxy-title-row">
                  <span class="card-title">${esc(p.name)}</span>
                  ${getProtoBadge(p.id)}
                  <span class="badge mono" style="font-size:10.5px">${esc(fmtTransport(transport))}</span>
                </div>
                <div class="proxy-sub">${esc(getProtoPlainDesc(p))}</div>
              </div>
              <label class="switch" style="flex-shrink:0">
                <input type="checkbox" class="proto-toggle" data-proto="${esc(p.id)}" data-transport="${esc(transport)}" ${isOn ? 'checked' : ''} ${locked ? 'disabled' : ''}>
                <span class="slider"></span>
              </label>
            </div>

            ${renderProtocolForm(p, spec, curPort, natCtx, siteCerts, locked)}

            ${isOn ? `
              <div style="display:flex;flex-direction:column;gap:8px;margin-top:auto;padding-top:10px;border-top:1px solid var(--ui-border)">
                <div style="display:flex;justify-content:space-between;align-items:center;font-size:12px;flex-wrap:wrap;gap:6px">
                  <span style="display:flex;align-items:center;flex-wrap:wrap;gap:5px">
                    ${renderActiveEndpointSummary(rec, ep, spec)}
                    ${spec.cert_trusted ? `<span class="badge ok">🔒 真证书</span>` : ''}
                    ${p.id === 'hysteria2' && spec.ignore_client_bandwidth !== false ? `<span class="badge ok">BBR</span>` : ''}
                    ${p.id === 'tsubasa' && prt?.tsubasa_fec ? `<span class="badge accent mono">${esc(prt.tsubasa_fec)}</span>` : ''}
                    ${p.id === 'tsubasa' && prt?.tsubasa_wire_proto ? `<span class="badge mono">wire v${prt.tsubasa_wire_proto}</span>` : ''}
                    ${fwTakeover ? (fwOpened ? `<span class="badge ok">${fwStrict ? '白名单已放行' : '防火墙已放行'}</span>` : `<span class="badge warn">${fwStrict ? '白名单未放行' : '待放行'}</span>`) : ''}
                  </span>
                  <div class="btn-row">
                    <button class="btn sm primary proto-copy" data-uri="${esc(rec.share_uri)}">复制链接</button>
                    <button class="btn sm proto-apply-cfg" data-proto="${esc(p.id)}" data-transport="${esc(transport)}" title="保存端口与协议参数（保留现有 UUID / 密码 / 密钥）" ${locked ? 'disabled' : ''}>保存配置</button>
                    <button class="btn sm proto-regen" data-proto="${esc(p.id)}" data-transport="${esc(transport)}" title="重新随机生成 UUID / 密码 / Reality 密钥" ${locked ? 'disabled' : ''}>重置密钥</button>
                  </div>
                </div>
                <div class="code-box" style="font-size:11px;max-height:74px;overflow-y:auto">${esc(rec.share_uri)}</div>
                <div style="display:flex;justify-content:center">
                  <div class="qr-box clickable proto-qr-zoom" data-uri="${esc(rec.share_uri)}" data-title="${esc(p.name)}" data-port="${esc(ep?.connect_port || rec.listen_port)}" title="点击放大二维码">${renderQRSvg(rec.share_uri, 132)}</div>
                </div>
              </div>
            ` : `
              <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;margin-top:auto;padding-top:6px">
                <span class="proxy-hint" style="margin:0">开启前自动检测 ${esc(fmtTransport(transport))} 端口与防火墙</span>
                <button class="btn sm primary proto-open-btn" data-proto="${esc(p.id)}" data-transport="${esc(transport)}" style="flex-shrink:0" ${locked ? 'disabled' : ''}>检测并开启</button>
              </div>
            `}
          </div>
        `;
      }).join('')}

      <div class="card proxy-card" style="${warpOn ? 'border-color:color-mix(in srgb, var(--ui-ok) 55%, var(--ui-border))' : ''}" id="warpCard">
        <div class="card-head">
          <div style="min-width:0">
            <div class="proxy-title-row">
              <span class="card-title">Cloudflare WARP 出口</span>
              ${warpOn
                ? `<span class="badge ok">${warpMode === 'global' ? '全局生效' : '智能解锁'}</span>`
                : (warp.configured ? `<span class="badge">凭证就绪</span>` : `<span class="badge">出站解锁</span>`)}
              <span class="badge mono" style="font-size:10.5px">WG</span>
            </div>
            <div class="proxy-sub">套一层 CF 干净出口，专治 Google 送中、AI 拒访与流媒体锁区</div>
          </div>
          <label class="switch" style="flex-shrink:0" title="${warp.configured ? '开启或关闭 WARP 出口' : '打开将自动申请免费 WARP 凭证并启用'}">
            <input type="checkbox" id="warpToggle" ${warpOn ? 'checked' : ''} ${locked ? 'disabled' : ''}>
            <span class="slider"></span>
          </label>
        </div>
        ${renderWarpFormFields()}
      </div>
    </div>
  `;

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
        <div class="view-seg" role="group" aria-label="视图切换">
          <button type="button" class="view-seg-btn ${viewMode === 'list' ? 'active' : ''}" data-proxy-mode="list" title="列表视图（一行一个，点击二维码放大）">☰ 列表</button>
          <button type="button" class="view-seg-btn ${viewMode === 'card' ? 'active' : ''}" data-proxy-mode="card" title="卡片视图（展开全部表单与二维码）">⊞ 卡片</button>
        </div>
        <span class="badge mono">${esc(nodeData.public_ipv4 || nodeData.public_ipv6 || '无公网IP')}</span>
        ${fwTakeover ? `<span class="badge ${fwStrict ? 'warn' : 'ok'}">🛡️ ${fwStrict ? '严格白名单（端口由你手动管）' : '防火墙已接管'}</span>` : `<span class="badge">防火墙未接管</span>`}
        <a class="btn sm" data-nav href="/nodes/${encodeURIComponent(nodeID)}/overview">📊 节点详情</a>
        <a class="btn sm" data-nav href="/ipcare">🌍 前往 IP 养护</a>
      </div>
    </div>

    <div class="env-strip">
      <strong>环境与 IP 健康：</strong>
      ${renderIPHealthBadges(iph)}
      ${renderEnvBadges(sm, natRange, natCfg, nodeData.public_ipv6) || '<span class="muted">等待节点上报环境信息</span>'}
      <span class="badge ok" title="sing-box 已内置拦截内网/EasyTier(10.66.0.0/16)/云元数据与 BitTorrent 流量">🛡️ 内网隔离 + 防 BT 路由</span>
      ${sm && sm.mem_total ? `<span class="muted mono">内存 ${fmtBytes(sm.mem_used)} / ${fmtBytes(sm.mem_total)} · ${sm.cpu_cores || 1} 核</span>` : ''}
      <div class="btn-row" style="margin-left:auto">
        ${(sm?.has_singbox || prt?.singbox_version) && !locked ? `<button id="btnNodeSingboxUpgrade" class="btn sm" title="从中枢 / 官方拉取最新 sing-box（自动备份 .bak 并运行 sing-box check，失败自动回滚）">⬆️ 热更 sing-box</button>` : ''}
        ${(sm?.has_singbox || prt?.singbox_version) && !locked ? `<button id="btnNodeSingboxRollback" class="btn sm" title="恢复 sing-box.bak 并重启">↩️ 回滚 sing-box</button>` : ''}
        ${(sm?.has_singbox || prt?.singbox_version) && !locked ? `<button id="btnUninstallSingbox" class="btn sm danger" title="停止 sing-box 代理并删除程序文件释放约 79MB 硬盘">🗑 卸载 sing-box</button>` : ''}
        ${(sm?.has_tsubasa || prt?.tsubasa_version) && !locked ? `<button class="btn sm btn-node-tsubasa-upgrade" title="从中枢 / 官方热更新 tsubasa-tun（v313.05+ 自动 -check 预检与 SIGHUP 零中断热交接，失败自动回滚 .bak）">⬆️ 热更 Tsubasa</button>` : ''}
        ${(sm?.has_tsubasa || prt?.tsubasa_version) && !locked ? `<button class="btn sm btn-node-tsubasa-rollback" title="恢复 tsubasa-tun.bak 并重启">↩️ 回滚 Tsubasa</button>` : ''}
        ${(sm?.has_tsubasa || prt?.tsubasa_version) && !locked ? `<button id="btnUninstallTsubasa" class="btn sm danger" title="停止 Tsubasa 隧道并删除 tsubasa-tun 程序与备份文件，同步撤销防火墙 UDP 端口段">🗑 卸载 Tsubasa</button>` : ''}
        <button id="btnEditNatRange" class="btn sm">⚙️ NAT 入口与端口映射</button>
      </div>
    </div>

    <div class="proxy-guide-strip">
      <span>💡 <strong>新手速选：</strong>不懂参数不用改，全部已有最优默认值！最稳选 <strong>VLESS + Reality</strong>，晚高峰提速选 <strong>Hysteria2</strong>，直接点「检测并开启」即可生成扫码链接。</span>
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

    ${prt && prt.tsubasa_last_err ? `
      <div class="callout-danger">
        ⚠️ <strong>Tsubasa 隧道运行异常</strong>：<div class="code-box" style="margin-top:6px;font-size:11.5px">${esc(prt.tsubasa_last_err)}</div>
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

    ${protocolsHTML}
  `;

  // View mode toggle (list / card)
  container.querySelectorAll('[data-proxy-mode]').forEach(btn => {
    btn.onclick = () => {
      const next = btn.dataset.proxyMode;
      if (next !== viewMode) {
        setProxyViewMode(next);
        renderProxyNodeDetail(container, nodeID, ctx);
      }
    };
  });

  // Expandable config drawers in list view
  container.querySelectorAll('.proxy-row-expand-btn').forEach(btn => {
    btn.onclick = () => {
      const panel = container.querySelector(`.proxy-list-drawer[data-drawer-panel="${btn.dataset.drawer}"]`);
      if (!panel) return;
      const opening = panel.classList.contains('hidden');
      panel.classList.toggle('hidden', !opening);
      btn.classList.toggle('active', opening);
    };
  });

  // Clickable QR thumbnail / QR box zoom modal
  container.querySelectorAll('.proto-qr-zoom').forEach(el => {
    el.onclick = () => showQRModal(el.dataset.title || '代理节点', el.dataset.port || '', el.dataset.uri || '');
  });

  const btnWarpQuickReg = document.getElementById('btnWarpQuickReg');
  if (btnWarpQuickReg) {
    btnWarpQuickReg.onclick = () => document.getElementById('btnWarpRegister')?.click();
  }

  // WARP egress controls
  const parseCustomDomains = () => {
    const raw = (document.getElementById('warpDomainsIn')?.value || '').trim();
    if (!raw) return [];
    return raw.split(/[,;\n\r\s]+/).map(s => s.trim().toLowerCase().replace(/^\.+/, '')).filter(Boolean);
  };

  const callWarpAPI = async (body, okMsg) => {
    await api(`/api/proxy/nodes/${encodeURIComponent(nodeID)}/warp`, {
      method: 'POST',
      json: body,
    });
    if (okMsg) toast(okMsg, 'ok');
    renderProxyView(container, ctx);
  };

  const btnWarpReg = document.getElementById('btnWarpRegister');
  if (btnWarpReg) {
    btnWarpReg.onclick = async () => {
      if (warp.configured && !confirm('确定重新向 Cloudflare 申请一套新的免费 WARP 凭证并替换现有凭证吗？')) return;
      const oldTxt = btnWarpReg.textContent;
      btnWarpReg.disabled = true;
      btnWarpReg.textContent = '申请中...';
      try {
        await callWarpAPI({
          action: 'register',
          enabled: true,
          mode: document.getElementById('warpModeSel')?.value || 'ai_media',
          endpoint: (document.getElementById('warpEndpointIn')?.value || '').trim(),
          custom_domains: parseCustomDomains(),
        }, '免费 WARP 凭证申请成功并已热重载应用');
      } catch (err) {
        btnWarpReg.disabled = false;
        btnWarpReg.textContent = oldTxt;
        toast(err.message, 'err');
      }
    };
  }

  const warpToggleEl = document.getElementById('warpToggle');
  if (warpToggleEl) {
    warpToggleEl.onchange = async () => {
      const wantOn = !!warpToggleEl.checked;
      const mode = document.getElementById('warpModeSel')?.value || 'ai_media';
      const endpoint = (document.getElementById('warpEndpointIn')?.value || '').trim();
      try {
        if (wantOn && !warp.configured) {
          toast('正在自动向 Cloudflare 申请免费 WARP 凭证...', 'info');
          await callWarpAPI({
            action: 'register',
            enabled: true,
            mode,
            endpoint,
            custom_domains: parseCustomDomains(),
          }, 'WARP 凭证已自动申请并开启');
        } else {
          await callWarpAPI({
            action: 'save',
            enabled: wantOn,
            mode,
            endpoint,
            custom_domains: parseCustomDomains(),
          }, wantOn ? 'WARP 出口已开启并热重载' : 'WARP 出口已关闭（已恢复原生直连）');
        }
      } catch (err) {
        warpToggleEl.checked = !wantOn;
        toast(err.message, 'err');
      }
    };
  }

  const btnWarpSave = document.getElementById('btnWarpSave');
  if (btnWarpSave) {
    btnWarpSave.onclick = async () => {
      try {
        await callWarpAPI({
          action: 'save',
          enabled: !!document.getElementById('warpToggle')?.checked,
          mode: document.getElementById('warpModeSel')?.value || 'ai_media',
          endpoint: (document.getElementById('warpEndpointIn')?.value || '').trim(),
          custom_domains: parseCustomDomains(),
        }, 'WARP 出口配置已保存并热重载');
      } catch (err) {
        toast(err.message, 'err');
      }
    };
  }

  const btnWarpImport = document.getElementById('btnWarpImport');
  if (btnWarpImport) {
    btnWarpImport.onclick = async () => {
      const imp = (document.getElementById('warpImportIn')?.value || '').trim();
      if (!imp) {
        toast('请先粘贴 WARP JSON 凭证内容', 'err');
        return;
      }
      try {
        await callWarpAPI({
          action: 'save',
          import_json: imp,
          enabled: true,
          mode: document.getElementById('warpModeSel')?.value || 'ai_media',
          endpoint: (document.getElementById('warpEndpointIn')?.value || '').trim(),
          custom_domains: parseCustomDomains(),
        }, 'WARP 凭证导入成功并已开启');
      } catch (err) {
        toast(err.message, 'err');
      }
    };
  }

  const btnWarpClear = document.getElementById('btnWarpClear');
  if (btnWarpClear) {
    btnWarpClear.onclick = async () => {
      if (!confirm('确定清除该节点的 WARP 凭证并关闭 WARP 出口吗？')) return;
      try {
        await callWarpAPI({ action: 'clear' }, 'WARP 凭证已清除，节点已恢复原生直连');
      } catch (err) {
        toast(err.message, 'err');
      }
    };
  }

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

  // Live 1-to-1 Cert ⇄ Domain binding
  container.querySelectorAll('.proto-cert-select').forEach(sel => {
    sel.onchange = () => {
      const proto = sel.dataset.proto;
      const opt = sel.selectedOptions && sel.selectedOptions[0];
      const domains = opt ? (opt.dataset.domains || '') : '';
      const isTrusted = !!sel.value && !!domains;

      const pairBox = container.querySelector(`.proxy-cert-pair[data-proto="${proto}"]`);
      if (pairBox) pairBox.classList.toggle('is-trusted', isTrusted);

      const badge = container.querySelector(`.proto-pair-badge[data-proto="${proto}"]`);
      if (badge) {
        badge.textContent = isTrusted ? '✓ 真实证书' : '自签伪装';
        badge.classList.toggle('ok', isTrusted);
      }

      const hintEl = container.querySelector(`.proto-pair-hint[data-proto="${proto}"]`);
      if (hintEl) hintEl.textContent = certPairHintText(isTrusted ? domains : '');

      const sniInp = container.querySelector(`.proto-sni-input[data-proto="${proto}"]`);
      if (sniInp) {
        const cur = sniInp.value.trim();
        if (isTrusted) {
          // Auto-fill matching domain unless user already typed a domain matching this cert
          if (!cur || !domainMatchesCert(cur, domains)) {
            const hint = deriveHintSNI(domains, proto);
            if (hint) sniInp.value = hint;
          }
        } else {
          // Switched back to self-signed: restore www.bing.com if current value belonged to a real cert or was empty
          const matchedAnyCert = siteCerts.some(c => domainMatchesCert(cur, c.domains));
          if (!cur || matchedAnyCert) {
            sniInp.value = 'www.bing.com';
          }
        }
      }
    };
  });

  const activeInboundPreview = (cat.protocols || [])
    .filter(p => inbs[p.id] && inbs[p.id].enabled && inbs[p.id].listen_port > 0)
    .map(p => ({
      protocol: p.id,
      name: p.name,
      transport: (p.transport || 'tcp').toLowerCase(),
      listenPort: inbs[p.id].listen_port,
    }));

  document.getElementById('btnEditNatRange').onclick = () => {
    openNatConfigModal({
      nodeID,
      alias: nodeData.alias || nodeID,
      isNAT: !!sm?.is_nat,
      publicIPv4: nodeData.public_ipv4 || '',
      publicIPv6: nodeData.public_ipv6 || '',
      sshPort: Number(nodeData.ssh_port || 0),
      activeInbounds: activeInboundPreview,
      natConfig: natCfg,
      natPortRange: natRange,
      onSaved: () => renderProxyView(container, ctx),
    });
  };

  const syncTsubasaRangeUI = (proto, autoAlignEnd = false) => {
    if (proto !== 'tsubasa') return;
    const startInp = container.querySelector(`.proto-port-input[data-proto="${proto}"]`);
    const endInp = container.querySelector(`.proto-tsubasa-portend[data-proto="${proto}"]`);
    const hintEl = container.querySelector(`.proto-tsubasa-range-live[data-proto="${proto}"]`);
    if (!startInp || !hintEl) return;
    const sNum = Number(startInp.value || 0);
    if (autoAlignEnd && endInp && Number.isInteger(sNum) && sNum >= 1 && sNum <= 65535) {
      endInp.value = String(Math.min(sNum + 7, 65535));
    }
    const hint = buildTsubasaPortRangeHintHTML(startInp.value, endInp ? endInp.value : '');
    hintEl.className = `proxy-nat-live proto-tsubasa-range-live ${hint.cls}`;
    hintEl.innerHTML = hint.html;
  };

  const syncPortLiveUI = (proto, portVal, transport, autoAlignRange = false) => {
    const liveEl = container.querySelector(`.proxy-nat-live[data-proto="${proto}"]:not(.proto-tsubasa-range-live)`);
    if (liveEl) {
      const live = buildNatLiveHintHTML(portVal, transport, natCtx);
      liveEl.className = `proxy-nat-live ${live.cls}`;
      liveEl.innerHTML = live.html;
    }
    const pNum = Number(portVal || 0);
    container.querySelectorAll(`.proxy-nat-chip[data-pick-proto="${proto}"]`).forEach(ch => {
      ch.classList.toggle('is-active', Number(ch.dataset.pickPort) === pNum);
    });
    syncTsubasaRangeUI(proto, autoAlignRange);
  };

  container.querySelectorAll('.proto-port-input').forEach(inp => {
    inp.oninput = () => syncPortLiveUI(inp.dataset.proto, inp.value, inp.dataset.transport || 'tcp');
  });

  container.querySelectorAll('.proto-tsubasa-portend').forEach(inp => {
    inp.oninput = () => syncTsubasaRangeUI(inp.dataset.proto, false);
  });

  container.querySelectorAll('.proxy-nat-chip').forEach(ch => {
    ch.onclick = () => {
      const proto = ch.dataset.pickProto;
      const portVal = ch.dataset.pickPort;
      const inp = container.querySelector(`.proto-port-input[data-proto="${proto}"]`);
      if (inp) {
        inp.value = String(portVal);
        syncPortLiveUI(proto, portVal, inp.dataset.transport || 'tcp', proto === 'tsubasa');
      }
    };
  });

  const btnUninstSB = document.getElementById('btnUninstallSingbox');
  if (btnUninstSB) {
    btnUninstSB.onclick = async () => {
      if (!confirm('确定停止该节点 sing-box 代理协议并删除 sing-box 程序文件（释放约 79MB 硬盘，不影响 Tsubasa）吗？以后启用协议时可随时按需重新下载。')) return;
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

  const btnUninstTsub = document.getElementById('btnUninstallTsubasa');
  if (btnUninstTsub) {
    btnUninstTsub.onclick = async () => {
      if (!confirm('确定停止该节点的 Tsubasa 隧道并删除 tsubasa-tun 程序及备份文件吗？对应防火墙 UDP 端口段也将自动撤回，以后启用时可随时按需重新下载。')) return;
      btnUninstTsub.disabled = true; btnUninstTsub.textContent = '卸载中...';
      try {
        await api(`/api/proxy/nodes/${encodeURIComponent(nodeID)}/tsubasa/uninstall`, { method: 'POST' });
        toast('Tsubasa 已停止并卸载清理', 'ok');
        setTimeout(() => renderProxyView(container, ctx), 500);
      } catch (err) {
        btnUninstTsub.disabled = false; btnUninstTsub.textContent = '🗑 卸载 Tsubasa';
        toast(err.message, 'err');
      }
    };
  }

  container.querySelectorAll('.proto-rand-port').forEach(btn => {
    btn.onclick = () => {
      const proto = btn.dataset.proto;
      const tr = btn.dataset.transport || 'tcp';
      const occ = buildOccupiedForProto(natCtx.inbs, natCtx.protocols, natCtx.sshPort, proto, tr);
      const picked = pickSmartNatPort(natCtx.natCfg, tr, occ.set, !!natCtx.publicIPv6);
      if (!picked.port) {
        toast(
          picked.reason === 'no_proto'
            ? `已配置的 NAT 规则中没有支持 ${fmtTransport(tr)} 的端口`
            : '已配置的 NAT 可用端口已被全部占用',
          'warn'
        );
        return;
      }
      const inp = container.querySelector(`.proto-port-input[data-proto="${proto}"]`);
      if (inp) {
        inp.value = String(picked.port);
        syncPortLiveUI(proto, picked.port, tr, proto === 'tsubasa');
      }
    };
  });

  const enableWithPreflight = async (proto, transport, checkboxEl = null, isApplyExisting = false) => {
    let payload;
    try {
      payload = collectProtocolPayload(container, proto, transport, natCtx);
    } catch (vErr) {
      if (checkboxEl) checkboxEl.checked = false;
      toast(vErr.message, 'err');
      return;
    }

    const port = payload.port;
    const prevRec = inbs[proto];
    const isSameActivePort = !!(isApplyExisting && prevRec && prevRec.enabled && prevRec.listen_port === port);

    try {
      const peParam = payload.port_end > port ? `&port_end=${payload.port_end}` : '';
      const chk = await api(`/api/proxy/nodes/${encodeURIComponent(nodeID)}/check-port?port=${port}${peParam}&proto=${encodeURIComponent(transport)}&exclude_proto=${encodeURIComponent(proto)}`);
      if (chk.in_use && !isSameActivePort) {
        if (chk.occupied_by_proxy && chk.occupied_protocol) {
          const occProto = chk.occupied_protocol;
          const occName = chk.occupied_protocol_name || occProto;
          const occTrans = chk.occupied_transport || 'tcp';
          const curMeta = (cat.protocols || []).find(p => p.id === proto);
          const curName = (curMeta && curMeta.name) || proto;
          const overlapTrans = (a, b) => a === 'both' || b === 'both' || a === b;
          const card = showModal(`
            <h3>⚠️ 端口 ${port} 已被「${esc(occName)}」占用</h3>
            <div class="muted" style="font-size:12.5px;margin-bottom:12px">可直接修改下方任意一方的端口后保存并应用（修改已占用协议端口会保留原有密钥与证书）。</div>
            <div style="display:flex;flex-direction:column;gap:10px;margin-bottom:10px">
              <div style="padding:10px 12px;border-radius:8px;background:var(--ui-surface-2);border:1px solid var(--ui-border)">
                <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:6px">
                  <span style="font-weight:600;font-size:13px">已占用协议：${esc(occName)}</span>
                  <span class="badge warn">${esc(fmtTransport(occTrans))}</span>
                </div>
                <div style="display:flex;align-items:center;gap:6px">
                  <span class="muted" style="font-size:12px;white-space:nowrap">端口</span>
                  <input id="pcOccPort" type="number" min="1" max="65535" class="input mono" value="${chk.occupied_port || port}">
                  <button type="button" class="btn sm" id="pcOccRand" title="随机端口">🎲 随机</button>
                </div>
              </div>
              <div style="padding:10px 12px;border-radius:8px;background:var(--ui-surface-2);border:1px solid var(--ui-accent)">
                <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:6px">
                  <span style="font-weight:600;font-size:13px">正在创建：${esc(curName)}</span>
                  <span class="badge accent">${esc(fmtTransport(transport))}</span>
                </div>
                <div style="display:flex;align-items:center;gap:6px">
                  <span class="muted" style="font-size:12px;white-space:nowrap">端口</span>
                  <input id="pcCurPort" type="number" min="1" max="65535" class="input mono" value="${port}">
                  <button type="button" class="btn sm" id="pcCurRand" title="随机端口">🎲 随机</button>
                </div>
              </div>
            </div>
            <div id="pcErrHint" style="color:var(--ui-danger);font-size:12px;min-height:18px;margin-bottom:8px"></div>
            <div class="btn-row" style="justify-content:flex-end">
              <button type="button" class="btn" id="pcCancel">取消</button>
              <button type="button" class="btn primary" id="pcApply">保存并应用</button>
            </div>
          `);
          const modalRoot = document.getElementById('modalRoot');
          const restoreToggle = () => { if (checkboxEl && !isApplyExisting) checkboxEl.checked = false; };
          if (modalRoot) {
            const origBackdropClick = modalRoot.onclick;
            modalRoot.onclick = (ev) => {
              if (ev.target === modalRoot) { restoreToggle(); closeModal(); }
              else if (origBackdropClick) origBackdropClick(ev);
            };
          }
          const occInp = card.querySelector('#pcOccPort');
          const curInp = card.querySelector('#pcCurPort');
          const errHint = card.querySelector('#pcErrHint');
          const applyBtn = card.querySelector('#pcApply');
          const validateBoth = () => {
            const p1 = Number(occInp.value);
            const p2 = Number(curInp.value);
            if (!Number.isInteger(p1) || p1 < 1 || p1 > 65535 || !Number.isInteger(p2) || p2 < 1 || p2 > 65535) {
              errHint.textContent = '端口必须在 1～65535 之间';
              applyBtn.disabled = true;
              return false;
            }
            if (p1 === p2 && overlapTrans(occTrans, transport)) {
              errHint.textContent = '两个协议端口仍然相同，请至少修改其中一个端口';
              applyBtn.disabled = true;
              return false;
            }
            errHint.textContent = '';
            applyBtn.disabled = false;
            return true;
          };
          occInp.oninput = validateBoth;
          curInp.oninput = validateBoth;
          card.querySelector('#pcOccRand').onclick = () => {
            const occ = buildOccupiedForProto(natCtx.inbs, natCtx.protocols, natCtx.sshPort, occProto, occTrans);
            occ.set.add(Number(curInp.value));
            const picked = pickSmartNatPort(natCtx.natCfg, occTrans, occ.set, !!natCtx.publicIPv6);
            if (picked.port) { occInp.value = String(picked.port); validateBoth(); }
            else toast('已配置的 NAT 规则中暂无可用空闲端口', 'warn');
          };
          card.querySelector('#pcCurRand').onclick = () => {
            const occ = buildOccupiedForProto(natCtx.inbs, natCtx.protocols, natCtx.sshPort, proto, transport);
            occ.set.add(Number(occInp.value));
            const picked = pickSmartNatPort(natCtx.natCfg, transport, occ.set, !!natCtx.publicIPv6);
            if (picked.port) { curInp.value = String(picked.port); validateBoth(); }
            else toast('已配置的 NAT 规则中暂无可用空闲端口', 'warn');
          };
          validateBoth();
          card.querySelector('#pcCancel').onclick = () => { restoreToggle(); closeModal(); };
          applyBtn.onclick = async () => {
            if (!validateBoth()) return;
            const newOccPort = Number(occInp.value);
            const newCurPort = Number(curInp.value);
            applyBtn.disabled = true;
            applyBtn.textContent = '应用中…';
            try {
              if (newOccPort !== (chk.occupied_port || port)) {
                const occChk = await api(`/api/proxy/nodes/${encodeURIComponent(nodeID)}/check-port?port=${newOccPort}&proto=${encodeURIComponent(occTrans)}&exclude_proto=${encodeURIComponent(occProto)}`);
                if (occChk.in_use) {
                  errHint.textContent = `原协议新端口 ${newOccPort} 已被占用（${occChk.detail || 'in use'}），请换一个`;
                  applyBtn.disabled = false;
                  applyBtn.textContent = '保存并应用';
                  return;
                }
                await api(`/api/proxy/nodes/${encodeURIComponent(nodeID)}/toggle`, {
                  method: 'POST',
                  json: { protocol: occProto, enabled: true, port: newOccPort },
                });
                const domOccInp = container.querySelector(`.proto-port-input[data-proto="${occProto}"]`);
                if (domOccInp) domOccInp.value = String(newOccPort);
                if (inbs[occProto]) inbs[occProto].listen_port = newOccPort;
                toast(`已将「${occName}」切换至端口 ${newOccPort}`, 'ok');
              }
              const domCurInp = container.querySelector(`.proto-port-input[data-proto="${proto}"]`);
              if (domCurInp) domCurInp.value = String(newCurPort);
              closeModal();
              await enableWithPreflight(proto, transport, checkboxEl, isApplyExisting);
            } catch (e) {
              errHint.textContent = e.message || '修改失败';
              applyBtn.disabled = false;
              applyBtn.textContent = '保存并应用';
            }
          };
          return;
        }

        // Occupied by a non-proxy service: modal alert, close on Confirm or clicking outside
        if (checkboxEl && !isApplyExisting) checkboxEl.checked = false;
        const card = showModal(`
          <h3>⚠️ 端口 ${port} 已被其他服务占用</h3>
          <div style="padding:10px 12px;border-radius:8px;background:var(--ui-surface-2);border:1px solid var(--ui-border);font-size:13px;line-height:1.6;margin-bottom:12px">
            <div>该端口当前并非由本面板代理协议占用，已被宿主机其他进程监听：</div>
            <div class="mono" style="margin-top:6px;color:var(--ui-danger);word-break:break-all">${esc(chk.detail || '端口已被其他服务占用')}</div>
            <div class="muted" style="font-size:12px;margin-top:6px">请更换一个空闲端口后再开启（点击「确认」或点击弹窗外部关闭）。</div>
          </div>
          <div class="btn-row" style="justify-content:flex-end">
            <button type="button" class="btn primary" id="pcNonProxyOk">确认</button>
          </div>
        `);
        card.querySelector('#pcNonProxyOk').onclick = closeModal;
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
      if (chk.nat_conflict) {
        warnings.push(`⚠️ 端口 <strong>${port}</strong> 的 TCP 与 UDP 分别映射到了不同的外网端口，无法用于同时需要 TCP+UDP 的协议，请改选其他端口或调整 NAT 映射规则。`);
      } else if (chk.nat_proto_mismatch) {
        warnings.push(`⚠️ 监听端口 <strong>${port}</strong> 在 NAT 规则中仅开放了 <code>${esc((chk.nat_allowed_proto || '').toUpperCase())}</code>，而当前协议需要 <strong>${esc(fmtTransport(transport))}</strong>，公网可能无法连入。`);
      } else if (chk.nat_has_rules && !chk.in_nat_range) {
        warnings.push(`⚠️ 监听端口 <strong>${port}</strong> 不在已配置的 NAT 可用端口/映射规则内（<code>${esc(chk.nat_port_range)}</code>），公网可能无法连入。`);
      } else if (chk.is_nat && !chk.nat_has_rules && !chk.nat_ipv6_direct && !isSameActivePort) {
        warnings.push(`⚠️ 检测到该机为 NAT 小鸡且未配置可用端口规则，请确认商家已将公网端口 <strong>${port}</strong> 映射到本机。`);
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
        const portDesc = chk.nat_is_mapped && chk.nat_external_port
          ? `本机 :${port} → 公网 :${chk.nat_external_port}`
          : `端口 ${port}`;
        toast(
          isApplyExisting
            ? `配置已保存并热重载（${portDesc}，现有密钥已保留）`
            : `协议已开启（${portDesc}${chk.firewall_takeover && !fwStrict && !chk.firewall_open ? '，已自动通过防火墙放行' : ''}）`,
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
        payload = collectProtocolPayload(container, btn.dataset.proto, btn.dataset.transport || 'tcp', natCtx);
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

  const btnSBUp = document.getElementById('btnNodeSingboxUpgrade');
  if (btnSBUp) {
    btnSBUp.onclick = async () => {
      const orig = btnSBUp.textContent;
      btnSBUp.disabled = true;
      btnSBUp.textContent = '⏳ 热更自检中...';
      try {
        const res = await api(`/api/proxy/nodes/${encodeURIComponent(nodeID)}/singbox/upgrade`, {
          method: 'POST',
          timeoutMs: 180000,
        });
        const inf = res?.info || {};
        toast(`sing-box 内核已热更至 v${inf.version || '?'} 并通过配置自检`, 'ok');
        renderProxyView(container, ctx);
      } catch (err) {
        btnSBUp.disabled = false;
        btnSBUp.textContent = orig;
        toast(err.message, 'err');
      }
    };
  }
  const btnSBRb = document.getElementById('btnNodeSingboxRollback');
  if (btnSBRb) {
    btnSBRb.onclick = async () => {
      if (!confirm('确定将该节点的 sing-box 回滚到上次备份的 .bak 版本吗？')) return;
      const orig = btnSBRb.textContent;
      btnSBRb.disabled = true;
      btnSBRb.textContent = '⏳ 回滚中...';
      try {
        const res = await api(`/api/proxy/nodes/${encodeURIComponent(nodeID)}/singbox/rollback`, {
          method: 'POST',
        });
        const inf = res?.info || {};
        toast(`已回滚至 sing-box v${inf.version || '?'}`, 'ok');
        renderProxyView(container, ctx);
      } catch (err) {
        btnSBRb.disabled = false;
        btnSBRb.textContent = orig;
        toast(err.message, 'err');
      }
    };
  }

  container.querySelectorAll('.btn-node-tsubasa-upgrade').forEach(btnTsubUp => {
    btnTsubUp.onclick = async () => {
      const orig = btnTsubUp.textContent;
      btnTsubUp.disabled = true;
      btnTsubUp.textContent = '⏳ 热更自检中...';
      try {
        const res = await api(`/api/proxy/nodes/${encodeURIComponent(nodeID)}/tsubasa/upgrade`, {
          method: 'POST',
          timeoutMs: 180000,
        });
        const inf = res?.info || {};
        toast(`Tsubasa 内核已热更至 v${inf.version || '?'}${inf.fec ? ' (' + inf.fec + ')' : ''} 并通过自检`, 'ok');
        renderProxyView(container, ctx);
      } catch (err) {
        btnTsubUp.disabled = false;
        btnTsubUp.textContent = orig;
        toast(err.message, 'err');
      }
    };
  });
  container.querySelectorAll('.btn-node-tsubasa-rollback').forEach(btnTsubRb => {
    btnTsubRb.onclick = async () => {
      if (!confirm('确定将该节点的 tsubasa-tun 回滚到上次备份的 .bak 版本吗？')) return;
      const orig = btnTsubRb.textContent;
      btnTsubRb.disabled = true;
      btnTsubRb.textContent = '⏳ 回滚中...';
      try {
        const res = await api(`/api/proxy/nodes/${encodeURIComponent(nodeID)}/tsubasa/rollback`, {
          method: 'POST',
        });
        const inf = res?.info || {};
        toast(`已回滚至 Tsubasa v${inf.version || '?'}`, 'ok');
        renderProxyView(container, ctx);
      } catch (err) {
        btnTsubRb.disabled = false;
        btnTsubRb.textContent = orig;
        toast(err.message, 'err');
      }
    };
  });
}
