import { api, closeModal, esc, showModal, toast } from '../api.js?v=80';

function normProto(raw) {
  const s = String(raw || '').trim().toLowerCase();
  if (s === 'tcp') return 'tcp';
  if (s === 'udp') return 'udp';
  if (s === '' || s === 'both' || s === 'all' || s === 'tcp+udp' || s === 'tcp/udp' || s === 'udp+tcp') return 'both';
  return '';
}

function parseSingleOrRangeJS(raw) {
  const s = String(raw || '').trim();
  if (!s) return { error: '端口不能为空' };
  if (s.includes('-')) {
    const parts = s.split('-');
    if (parts.length !== 2) return { error: `端口段 "${raw}" 格式错误` };
    const lo = Number(parts[0].trim());
    const hi = Number(parts[1].trim());
    if (!Number.isInteger(lo) || !Number.isInteger(hi) || lo < 1 || hi > 65535 || lo > hi) {
      return { error: `端口段 "${raw}" 无效（需满足 1 ≤ 起始 ≤ 结束 ≤ 65535）` };
    }
    return { lo, hi };
  }
  const p = Number(s);
  if (!Number.isInteger(p) || p < 1 || p > 65535) {
    return { error: `端口 "${raw}" 无效（需在 1～65535 之间）` };
  }
  return { lo: p, hi: p };
}

export function parseNatRulesExpr(raw) {
  let s = String(raw || '').trim();
  if (!s) return { rules: [], error: '' };
  s = s
    .replace(/，/g, ',')
    .replace(/；/g, ';')
    .replace(/：/g, ':')
    .replace(/→|=>/g, '->')
    .replace(/[～~—–]/g, '-');
  s = s
    .replace(/\s*->\s*/g, '->')
    .replace(/\s*:\s*/g, ':')
    .replace(/\s*-\s*/g, '-')
    .replace(/\s*\/\s*/g, '/');

  const tokens = s.split(/[,;\n\r\t\s]+/).map(t => t.trim()).filter(Boolean);
  const rules = [];
  for (const tok of tokens) {
    let proto = 'both';
    let body = tok;
    const slashIdx = tok.lastIndexOf('/');
    if (slashIdx >= 0) {
      const pNorm = normProto(tok.slice(slashIdx + 1));
      if (!pNorm) return { rules: [], error: `规则 "${tok}" 协议无效（仅支持 tcp / udp / both）` };
      proto = pNorm;
      body = tok.slice(0, slashIdx).trim();
    }
    let extPart = body;
    let intPart = '';
    let hasMap = false;
    if (body.includes('->')) {
      const sp = body.split('->');
      if (sp.length !== 2) return { rules: [], error: `映射规则 "${tok}" 格式错误` };
      [extPart, intPart] = sp;
      hasMap = true;
    } else if (body.includes(':')) {
      const sp = body.split(':');
      if (sp.length !== 2) return { rules: [], error: `映射规则 "${tok}" 格式错误` };
      [extPart, intPart] = sp;
      hasMap = true;
    }

    const ext = parseSingleOrRangeJS(extPart);
    if (ext.error) return { rules: [], error: `规则 "${tok}"：${ext.error}` };
    let intStart = ext.lo;
    if (hasMap) {
      const intr = parseSingleOrRangeJS(intPart);
      if (intr.error) return { rules: [], error: `规则 "${tok}" 内网部分：${intr.error}` };
      const extSpan = ext.hi - ext.lo;
      const intSpan = intr.hi - intr.lo;
      if (intSpan > 0 && intSpan !== extSpan) {
        return { rules: [], error: `规则 "${tok}" 外网端口段长度(${extSpan + 1})与内网长度(${intSpan + 1})不一致` };
      }
      if (intr.lo + extSpan > 65535) {
        return { rules: [], error: `规则 "${tok}" 内网映射端口超出 65535 上限` };
      }
      intStart = intr.lo;
    }
    rules.push({
      external_start: ext.lo,
      external_end: ext.hi,
      internal_start: intStart,
      proto,
      remark: '',
    });
  }
  return { rules, error: '' };
}

export function normalizeNatConfig(rawCfg, legacyRange = '') {
  const out = { entry_mode: 'auto', entry_host: '', rules: [] };
  if (rawCfg && typeof rawCfg === 'object') {
    const host = String(rawCfg.entry_host || '').trim();
    let mode = String(rawCfg.entry_mode || '').trim().toLowerCase();
    if (!mode) mode = host ? 'custom' : 'auto';
    if (mode !== 'auto' && mode !== 'custom' && mode !== 'ipv6') mode = 'auto';
    out.entry_mode = mode;
    out.entry_host = mode === 'custom' ? host : '';
    if (Array.isArray(rawCfg.rules)) {
      for (const r of rawCfg.rules) {
        const extStart = Number(r.external_start || 0);
        if (!Number.isInteger(extStart) || extStart < 1 || extStart > 65535) continue;
        const extEnd = Number(r.external_end || extStart);
        const intStart = Number(r.internal_start || extStart);
        out.rules.push({
          external_start: extStart,
          external_end: extEnd >= extStart ? extEnd : extStart,
          internal_start: intStart >= 1 ? intStart : extStart,
          proto: normProto(r.proto) || 'both',
          remark: String(r.remark || '').trim(),
        });
      }
    }
    return out;
  }
  if (legacyRange) {
    const parsed = parseNatRulesExpr(legacyRange);
    if (!parsed.error) out.rules = parsed.rules;
  }
  return out;
}

export function ruleEffectiveExtEnd(r) {
  return r.external_end && r.external_end >= r.external_start ? r.external_end : r.external_start;
}

export function ruleEffectiveIntStart(r) {
  return r.internal_start && r.internal_start > 0 ? r.internal_start : r.external_start;
}

export function ruleEffectiveIntEnd(r) {
  return ruleEffectiveIntStart(r) + (ruleEffectiveExtEnd(r) - r.external_start);
}

export function ruleCoversTCP(r) {
  const p = normProto(r.proto) || 'both';
  return p === 'both' || p === 'tcp';
}

export function ruleCoversUDP(r) {
  const p = normProto(r.proto) || 'both';
  return p === 'both' || p === 'udp';
}

export function formatNatRule(r, prettyArrow = false) {
  const extStart = r.external_start;
  const extEnd = ruleEffectiveExtEnd(r);
  const intStart = ruleEffectiveIntStart(r);
  const intEnd = ruleEffectiveIntEnd(r);
  const extStr = extEnd > extStart ? `${extStart}-${extEnd}` : `${extStart}`;
  let out = extStr;
  if (intStart !== extStart) {
    const intStr = intEnd > intStart ? `${intStart}-${intEnd}` : `${intStart}`;
    out = prettyArrow ? `${extStr} → ${intStr}` : `${extStr}->${intStr}`;
  }
  const p = normProto(r.proto) || 'both';
  if (p !== 'both') out += `/${p}`;
  return out;
}

export function countNatPortSlots(rules) {
  if (!Array.isArray(rules) || rules.length === 0) return 0;
  let total = 0;
  for (const r of rules) {
    total += (ruleEffectiveExtEnd(r) - r.external_start + 1);
  }
  return total;
}

export function formatNatBadgeSummary(cfg, legacyRange = '') {
  const norm = normalizeNatConfig(cfg, legacyRange);
  if (!norm.rules.length) return { short: '', full: '' };
  const formatted = norm.rules.map(r => formatNatRule(r, true));
  const full = formatted.join(', ');
  if (formatted.length <= 2 && full.length <= 30) {
    return { short: full, full };
  }
  const slots = countNatPortSlots(norm.rules);
  return {
    short: `${norm.rules.length} 条规则 · ${slots} 端口`,
    full,
  };
}

export function formatNatEntryBadge(cfg, publicIPv6 = '') {
  const norm = normalizeNatConfig(cfg);
  if (norm.entry_mode === 'custom' && norm.entry_host) {
    return `入口 ${norm.entry_host}`;
  }
  if (norm.entry_mode === 'ipv6') {
    return publicIPv6 ? 'IPv6 直连' : 'IPv6 直连（未检测到 IPv6）';
  }
  return '';
}

export function resolveEffectiveHostLocal(cfg, publicIPv4, publicIPv6, fallbackHost = '') {
  const norm = normalizeNatConfig(cfg);
  if (norm.entry_mode === 'custom' && norm.entry_host) return norm.entry_host;
  if (norm.entry_mode === 'ipv6' && publicIPv6) return publicIPv6;
  return fallbackHost || publicIPv4 || publicIPv6 || '';
}

export function matchInternalPortLocal(cfg, internalPort, transport = 'tcp', hasPublicIPv6 = false) {
  const norm = normalizeNatConfig(cfg);
  const port = Number(internalPort || 0);
  if (norm.entry_mode === 'ipv6' && hasPublicIPv6) {
    return {
      hasRules: norm.rules.length > 0,
      ipv6Direct: true,
      covered: true,
      portMatched: true,
      protoMismatch: false,
      allowedProto: 'both',
      ambiguousExternal: false,
      externalPort: port,
      isMapped: false,
      remark: '',
    };
  }
  if (!norm.rules.length || !Number.isInteger(port) || port < 1 || port > 65535) {
    return {
      hasRules: norm.rules.length > 0,
      ipv6Direct: false,
      covered: !norm.rules.length,
      portMatched: false,
      protoMismatch: false,
      allowedProto: '',
      ambiguousExternal: false,
      externalPort: port,
      isMapped: false,
      remark: '',
    };
  }

  const tr = String(transport || 'tcp').toLowerCase();
  let tcpMatched = false;
  let udpMatched = false;
  let tcpExt = 0;
  let udpExt = 0;
  let remark = '';

  for (const r of norm.rules) {
    const iStart = ruleEffectiveIntStart(r);
    const iEnd = ruleEffectiveIntEnd(r);
    if (port < iStart || port > iEnd) continue;
    const ext = r.external_start + (port - iStart);
    if (ruleCoversTCP(r) && !tcpMatched) {
      tcpMatched = true;
      tcpExt = ext;
      if (!remark && r.remark) remark = r.remark;
    }
    if (ruleCoversUDP(r) && !udpMatched) {
      udpMatched = true;
      udpExt = ext;
      if (!remark && r.remark) remark = r.remark;
    }
  }

  if (!tcpMatched && !udpMatched) {
    return {
      hasRules: true,
      ipv6Direct: false,
      covered: false,
      portMatched: false,
      protoMismatch: false,
      allowedProto: '',
      ambiguousExternal: false,
      externalPort: port,
      isMapped: false,
      remark: '',
    };
  }

  const allowedProto = (tcpMatched && udpMatched) ? 'both' : (tcpMatched ? 'tcp' : 'udp');
  let covered = false;
  let protoMismatch = false;
  let ambiguousExternal = false;
  let externalPort = port;

  if (tr === 'tcp') {
    if (tcpMatched) {
      covered = true;
      externalPort = tcpExt;
    } else {
      protoMismatch = true;
      externalPort = udpExt;
    }
  } else if (tr === 'udp') {
    if (udpMatched) {
      covered = true;
      externalPort = udpExt;
    } else {
      protoMismatch = true;
      externalPort = tcpExt;
    }
  } else if (tr === 'both') {
    if (tcpMatched && udpMatched) {
      if (tcpExt === udpExt) {
        covered = true;
        externalPort = tcpExt;
      } else {
        ambiguousExternal = true;
        externalPort = tcpExt;
      }
    } else {
      protoMismatch = true;
      externalPort = tcpMatched ? tcpExt : udpExt;
    }
  } else {
    covered = true;
    externalPort = tcpMatched ? tcpExt : udpExt;
  }

  return {
    hasRules: true,
    ipv6Direct: false,
    covered,
    portMatched: true,
    protoMismatch,
    allowedProto,
    ambiguousExternal,
    externalPort,
    isMapped: externalPort > 0 && externalPort !== port,
    remark,
  };
}

export function pickSmartNatPort(cfg, transport = 'tcp', occupiedSet = new Set(), hasPublicIPv6 = false) {
  const norm = normalizeNatConfig(cfg);
  const tr = String(transport || 'tcp').toLowerCase();
  const isOccupied = p => occupiedSet instanceof Set ? occupiedSet.has(p) : false;

  // Unlimited or IPv6 direct: random high port avoiding occupied ports
  if (!norm.rules.length || (norm.entry_mode === 'ipv6' && hasPublicIPv6)) {
    for (let i = 0; i < 200; i++) {
      const p = Math.floor(Math.random() * (55000 - 20000 + 1)) + 20000;
      if (!isOccupied(p)) return { port: p, reason: '' };
    }
    return { port: Math.floor(Math.random() * (55000 - 20000 + 1)) + 20000, reason: '' };
  }

  // Collect candidate internal ranges compatible with requested transport
  const ranges = [];
  for (const r of norm.rules) {
    const iStart = ruleEffectiveIntStart(r);
    const iEnd = ruleEffectiveIntEnd(r);
    if (tr === 'tcp' && ruleCoversTCP(r)) {
      ranges.push({ lo: iStart, hi: iEnd });
    } else if (tr === 'udp' && ruleCoversUDP(r)) {
      ranges.push({ lo: iStart, hi: iEnd });
    } else if (tr === 'both') {
      if (ruleCoversTCP(r) && ruleCoversUDP(r)) {
        ranges.push({ lo: iStart, hi: iEnd });
      } else if (iEnd - iStart <= 64) {
        // Check small separate tcp+udp rules that together cover the same external port
        for (let p = iStart; p <= iEnd; p++) {
          const m = matchInternalPortLocal(norm, p, 'both', hasPublicIPv6);
          if (m.covered) ranges.push({ lo: p, hi: p });
        }
      }
    }
  }

  if (ranges.length === 0) {
    return { port: 0, reason: 'no_proto' };
  }

  let totalSlots = 0;
  for (const rg of ranges) totalSlots += (rg.hi - rg.lo + 1);

  if (totalSlots <= 2048) {
    const free = [];
    const seen = new Set();
    for (const rg of ranges) {
      for (let p = rg.lo; p <= rg.hi; p++) {
        if (seen.has(p)) continue;
        seen.add(p);
        if (!isOccupied(p)) free.push(p);
      }
    }
    if (free.length === 0) return { port: 0, reason: 'all_occupied' };
    return { port: free[Math.floor(Math.random() * free.length)], reason: '' };
  }

  // Large pool: weighted random sampling avoiding occupied ports
  for (let attempt = 0; attempt < 240; attempt++) {
    let pick = Math.floor(Math.random() * totalSlots);
    for (const rg of ranges) {
      const span = rg.hi - rg.lo + 1;
      if (pick < span) {
        const candidate = rg.lo + pick;
        if (!isOccupied(candidate)) return { port: candidate, reason: '' };
        break;
      }
      pick -= span;
    }
  }
  return { port: 0, reason: 'all_occupied' };
}

// Lists compact candidate NAT ports for quick-select chips inside a protocol card.
export function listNatPortCandidates(cfg, transport = 'tcp', occupiedMap = new Map(), hasPublicIPv6 = false, maxItems = 8) {
  const norm = normalizeNatConfig(cfg);
  if (!norm.rules.length || (norm.entry_mode === 'ipv6' && hasPublicIPv6)) {
    return { items: [], totalSlots: 0, hasMore: false };
  }
  const tr = String(transport || 'tcp').toLowerCase();
  const seen = new Set();
  const freeItems = [];
  const busyItems = [];
  let totalSlots = 0;

  for (const r of norm.rules) {
    const iStart = ruleEffectiveIntStart(r);
    const iEnd = ruleEffectiveIntEnd(r);
    const span = iEnd - iStart + 1;
    totalSlots += span;

    // Limit scan per huge range so UI stays instant
    const scanCap = Math.min(span, 64);
    let addedFromRule = 0;
    for (let i = 0; i < scanCap && addedFromRule < maxItems + 4; i++) {
      const intPort = iStart + i;
      if (seen.has(intPort)) continue;
      seen.add(intPort);
      const m = matchInternalPortLocal(norm, intPort, tr, hasPublicIPv6);
      const occLabel = occupiedMap instanceof Map ? (occupiedMap.get(intPort) || '') : '';
      const entry = {
        internalPort: intPort,
        externalPort: m.externalPort || intPort,
        isMapped: m.isMapped,
        compatible: m.covered,
        protoMismatch: m.protoMismatch,
        allowedProto: m.allowedProto,
        occupiedBy: occLabel,
        remark: r.remark || '',
      };
      if (m.covered && !occLabel) {
        freeItems.push(entry);
        addedFromRule++;
      } else if (span <= 16) {
        // Keep busy/incompatible chips visible for small discrete pools so user sees the whole pool
        busyItems.push(entry);
      }
    }
  }

  const combined = [...freeItems.slice(0, maxItems)];
  if (combined.length < maxItems) {
    combined.push(...busyItems.slice(0, maxItems - combined.length));
  }
  return {
    items: combined,
    totalSlots,
    hasMore: totalSlots > combined.length,
  };
}

function fmtHostPort(host, port) {
  if (!host) return `:${port}`;
  if (host.includes(':') && !host.startsWith('[')) return `[${host}]:${port}`;
  return `${host}:${port}`;
}

function validateAndCollectModalConfig(entryMode, entryHost, rows) {
  const host = String(entryHost || '').trim();
  if (entryMode === 'custom' && !host) {
    return { error: '选择「自定义入口」时，请填写公网入口 IP 或 DDNS 域名' };
  }
  const rules = [];
  for (let i = 0; i < rows.length; i++) {
    const row = rows[i];
    const extRaw = String(row.extExpr || '').trim();
    const intRaw = String(row.intExpr || '').trim();
    if (!extRaw && !intRaw) continue; // ignore blank row
    const ext = parseSingleOrRangeJS(extRaw);
    if (ext.error) return { error: `第 ${i + 1} 条规则外网端口：${ext.error}` };
    let intStart = ext.lo;
    if (row.mode === 'map') {
      if (!intRaw) return { error: `第 ${i + 1} 条规则：请填写对应的本机内网端口` };
      const intr = parseSingleOrRangeJS(intRaw);
      if (intr.error) return { error: `第 ${i + 1} 条规则内网端口：${intr.error}` };
      const extSpan = ext.hi - ext.lo;
      const intSpan = intr.hi - intr.lo;
      if (intSpan > 0 && intSpan !== extSpan) {
        return { error: `第 ${i + 1} 条规则：外网端口段长度(${extSpan + 1})与内网长度(${intSpan + 1})不一致` };
      }
      if (intr.lo + extSpan > 65535) {
        return { error: `第 ${i + 1} 条规则：内网端口段超出 65535 上限` };
      }
      intStart = intr.lo;
    }
    rules.push({
      external_start: ext.lo,
      external_end: ext.hi,
      internal_start: intStart,
      proto: normProto(row.proto) || 'both',
      remark: String(row.remark || '').trim(),
    });
  }

  // Client-side conflict check matching backend Validate
  for (let i = 0; i < rules.length; i++) {
    const a = rules[i];
    const aIntS = ruleEffectiveIntStart(a);
    const aIntE = ruleEffectiveIntEnd(a);
    const aOff = a.external_start - aIntS;
    for (let j = i + 1; j < rules.length; j++) {
      const b = rules[j];
      const bIntS = ruleEffectiveIntStart(b);
      const bIntE = ruleEffectiveIntEnd(b);
      const lo = Math.max(aIntS, bIntS);
      const hi = Math.min(aIntE, bIntE);
      if (lo > hi) continue;
      const bOff = b.external_start - bIntS;
      if (aOff === bOff) continue;
      let cp = '';
      if (ruleCoversTCP(a) && ruleCoversTCP(b)) cp = 'TCP';
      else if (ruleCoversUDP(a) && ruleCoversUDP(b)) cp = 'UDP';
      if (cp) {
        return { error: `端口映射冲突：内网端口 ${lo} (${cp}) 同时映射到了外网 ${lo + aOff} 与 ${lo + bOff}` };
      }
    }
  }

  return {
    error: '',
    config: {
      entry_mode: entryMode,
      entry_host: entryMode === 'custom' ? host : '',
      rules,
    },
  };
}

function rulesToRows(rules) {
  if (!Array.isArray(rules) || !rules.length) return [];
  return rules.map(r => {
    const extEnd = ruleEffectiveExtEnd(r);
    const intStart = ruleEffectiveIntStart(r);
    const intEnd = ruleEffectiveIntEnd(r);
    const mapped = intStart !== r.external_start;
    return {
      mode: mapped ? 'map' : 'same',
      extExpr: extEnd > r.external_start ? `${r.external_start}-${extEnd}` : String(r.external_start),
      intExpr: mapped ? (intEnd > intStart ? `${intStart}-${intEnd}` : String(intStart)) : '',
      proto: normProto(r.proto) || 'both',
      remark: String(r.remark || ''),
    };
  });
}

/**
 * Opens the unified NAT entry address & flexible port mapping modal.
 */
export function openNatConfigModal({
  nodeID,
  alias = '',
  isNAT = false,
  publicIPv4 = '',
  publicIPv6 = '',
  sshPort = 0,
  activeInbounds = [],
  natConfig = null,
  natPortRange = '',
  onSaved = null,
}) {
  const init = normalizeNatConfig(natConfig, natPortRange);
  let entryMode = init.entry_mode;
  let entryHost = init.entry_host;
  let rows = rulesToRows(init.rules);
  let quickOpen = false;
  const hasIPv6 = !!String(publicIPv6 || '').trim();

  const card = showModal(`
    <div class="nat-modal-head">
      <div>
        <h3 style="margin:0">NAT 入口与端口映射配置 (${esc(alias || nodeID)})</h3>
        <div class="nat-env-chips">
          <span class="badge ${isNAT ? 'warn' : 'ok'}">${isNAT ? 'NAT 小鸡' : '独立公网'}</span>
          <span class="badge mono">出口 IPv4: ${esc(publicIPv4 || '无')}</span>
          ${hasIPv6 ? `<span class="badge accent mono">IPv6: ${esc(publicIPv6)}</span>` : `<span class="badge">无公网 IPv6</span>`}
          ${sshPort ? `<span class="badge mono" title="随机端口将自动避开 SSH 端口">SSH :${esc(sshPort)}</span>` : ''}
        </div>
      </div>
    </div>

    <div class="nat-section">
      <div class="nat-section-head">
        <span class="nat-section-title">1. 公网连接入口地址</span>
        <span class="muted" style="font-size:11.5px">用于生成分享链接、二维码与订阅</span>
      </div>
      <div class="nat-mode-grid" id="natEntryModes">
        <label class="nat-mode-opt ${entryMode === 'auto' ? 'active' : ''}" data-mode="auto">
          <input type="radio" name="natEntryMode" value="auto" ${entryMode === 'auto' ? 'checked' : ''}>
          <div>
            <div class="nat-mode-name">自动识别</div>
            <div class="nat-mode-desc">自动探测可达公网 IPv4 / IPv6</div>
          </div>
        </label>
        <label class="nat-mode-opt ${entryMode === 'custom' ? 'active' : ''}" data-mode="custom">
          <input type="radio" name="natEntryMode" value="custom" ${entryMode === 'custom' ? 'checked' : ''}>
          <div>
            <div class="nat-mode-name">自定义入口 IP / DDNS</div>
            <div class="nat-mode-desc">入口 ≠ 出口 IP 或动态家宽域名时必选</div>
          </div>
        </label>
        <label class="nat-mode-opt ${entryMode === 'ipv6' ? 'active' : ''} ${!hasIPv6 ? 'is-muted' : ''}" data-mode="ipv6">
          <input type="radio" name="natEntryMode" value="ipv6" ${entryMode === 'ipv6' ? 'checked' : ''} ${!hasIPv6 ? 'disabled' : ''}>
          <div>
            <div class="nat-mode-name">优先 IPv6 直连</div>
            <div class="nat-mode-desc">${hasIPv6 ? '全端口直连，免受 IPv4 NAT 限制' : '当前节点未检测到公网 IPv6'}</div>
          </div>
        </label>
      </div>

      <div id="natCustomHostWrap" class="${entryMode === 'custom' ? '' : 'hidden'}" style="margin-top:8px">
        <input id="natEntryHostIn" class="input mono" value="${esc(entryHost)}" placeholder="例如 hk1.tamago.example.com 或 103.240.198.204（仅填 IP 或域名，不含端口）">
      </div>
      <div id="natIPv6Hint" class="callout-ok ${entryMode === 'ipv6' ? '' : 'hidden'}" style="margin-top:8px;padding:7px 10px;font-size:12px">
        ✓ 已启用 IPv6 直连入口（<code class="mono">${esc(publicIPv6 || '-')}</code>）。客户端将直连 IPv6 且不受下方 IPv4 NAT 端口映射限制；下方规则仍会保留，切回 IPv4/自定义入口时立即生效。
      </div>
    </div>

    <div class="nat-section" id="natRulesSection">
      <div class="nat-section-head">
        <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
          <span class="nat-section-title">2. 可用端口池与映射规则</span>
          <span id="natRuleStats" class="badge mono">未限制</span>
        </div>
        <div class="btn-row" style="gap:5px;flex-wrap:wrap">
          <button type="button" class="btn sm" id="btnAddSameRule">+ 端口 / 段</button>
          <button type="button" class="btn sm accent" id="btnAddMapRule">+ 外网→内网映射</button>
          <button type="button" class="btn sm" id="btnToggleQuickImport">⚡ 快捷粘贴</button>
        </div>
      </div>

      <div id="natQuickImportBox" class="nat-quick-box hidden">
        <div class="muted" style="font-size:11.5px">支持逗号或换行分隔：单端口 <code>20001</code>、端口段 <code>20000-20050</code>、非对称映射 <code>35000-&gt;8443</code> 或 <code>30000-30009-&gt;10000-10009</code>，均可加 <code>/tcp</code> 或 <code>/udp</code>。</div>
        <textarea id="natQuickText" class="input mono" rows="2" style="font-size:12px" placeholder="例如：20000-20010, 27651/tcp, 35000->8443/udp"></textarea>
        <div class="btn-row" style="justify-content:flex-end;gap:6px">
          <button type="button" class="btn sm" id="btnQuickAppend">解析并追加</button>
          <button type="button" class="btn sm primary" id="btnQuickReplace">解析并替换全部</button>
        </div>
      </div>

      <div id="natRulesList" class="nat-rules-list"></div>
    </div>

    <div id="natPreviewWrap" class="nat-preview-box hidden"></div>
    <div id="natModalErr" class="nat-modal-err"></div>

    <div class="nat-modal-foot">
      <button type="button" class="btn sm" id="btnNatReset" title="清空自定义入口与全部端口规则，恢复默认自动无限制">清空恢复默认</button>
      <div class="btn-row">
        <button type="button" class="btn" id="nrCancel">取消</button>
        <button type="button" class="btn primary" id="nrSave">保存并同步链接</button>
      </div>
    </div>
  `);
  card.classList.add('nat-modal-card');

  const rulesListEl = card.querySelector('#natRulesList');
  const ruleStatsEl = card.querySelector('#natRuleStats');
  const previewWrapEl = card.querySelector('#natPreviewWrap');
  const errEl = card.querySelector('#natModalErr');
  const customWrapEl = card.querySelector('#natCustomHostWrap');
  const ipv6HintEl = card.querySelector('#natIPv6Hint');
  const entryHostIn = card.querySelector('#natEntryHostIn');
  const quickBoxEl = card.querySelector('#natQuickImportBox');
  const quickTextEl = card.querySelector('#natQuickText');
  const rulesSectionEl = card.querySelector('#natRulesSection');
  const saveBtn = card.querySelector('#nrSave');

  const updatePreviewAndStats = () => {
    const validated = validateAndCollectModalConfig(entryMode, entryHost, rows);
    errEl.textContent = validated.error || '';
    const validRules = validated.error ? [] : validated.config.rules;
    if (validRules.length === 0) {
      ruleStatsEl.textContent = rows.length > 0 && validated.error ? '规则待修正' : '未限制端口';
      ruleStatsEl.className = `badge mono ${validated.error ? 'danger' : ''}`;
    } else {
      const slots = countNatPortSlots(validRules);
      ruleStatsEl.textContent = `${validRules.length} 条规则 · ${slots} 端口`;
      ruleStatsEl.className = 'badge mono accent';
    }

    rulesSectionEl.classList.toggle('is-bypassed', entryMode === 'ipv6' && hasIPv6);

    if (!activeInbounds.length) {
      previewWrapEl.classList.add('hidden');
      return;
    }

    const previewCfg = validated.error
      ? { entry_mode: entryMode, entry_host: entryMode === 'custom' ? entryHost : '', rules: [] }
      : validated.config;
    const effHost = resolveEffectiveHostLocal(previewCfg, publicIPv4, publicIPv6);
    previewWrapEl.classList.remove('hidden');
    previewWrapEl.innerHTML = `
      <div class="nat-preview-title">已开启协议生效预览（保存后自动刷新分享链接与订阅）</div>
      <div class="nat-preview-items">
        ${activeInbounds.map(inb => {
          const m = matchInternalPortLocal(previewCfg, inb.listenPort, inb.transport, hasIPv6);
          const extPort = m.externalPort || inb.listenPort;
          let statusHTML = '';
          if (validated.error) {
            statusHTML = `<span class="badge">等待修正</span>`;
          } else if (m.ipv6Direct) {
            statusHTML = `<span class="badge accent">✓ IPv6 直连</span>`;
          } else if (!m.hasRules) {
            statusHTML = `<span class="badge ok">✓ 不限端口</span>`;
          } else if (m.ambiguousExternal) {
            statusHTML = `<span class="badge danger">⚠️ TCP/UDP 外网端口冲突</span>`;
          } else if (m.protoMismatch) {
            statusHTML = `<span class="badge warn">⚠️ 仅映射 ${(m.allowedProto || '').toUpperCase()}</span>`;
          } else if (!m.covered) {
            statusHTML = `<span class="badge warn">⚠️ 不在规则内</span>`;
          } else if (m.isMapped) {
            statusHTML = `<span class="badge ok">✓ 映射生效</span>`;
          } else {
            statusHTML = `<span class="badge ok">✓ 已匹配</span>`;
          }
          const endpointText = m.isMapped
            ? `本机 :${inb.listenPort} → 公网 ${fmtHostPort(effHost, extPort)}`
            : `公网 ${fmtHostPort(effHost, extPort)}`;
          return `
            <div class="nat-preview-row">
              <span class="nat-preview-name">${esc(inb.name)} <span class="muted mono">(${esc((inb.transport || 'tcp').toUpperCase())})</span></span>
              <span class="mono nat-preview-ep">${esc(endpointText)}</span>
              ${statusHTML}
            </div>
          `;
        }).join('')}
      </div>
    `;
  };

  const renderRows = () => {
    if (rows.length === 0) {
      rulesListEl.innerHTML = `
        <div class="nat-empty-rules">
          <div>当前未设置端口限制（留空表示不限制端口）。</div>
          <div class="muted" style="font-size:11.5px;margin-top:3px">点击上方按钮可添加商家分配的单端口、多个离散端口段，或「公网端口 → 本机内网端口」转发规则。</div>
        </div>
      `;
      updatePreviewAndStats();
      return;
    }

    rulesListEl.innerHTML = rows.map((row, idx) => {
      const isMap = row.mode === 'map';
      return `
        <div class="nat-rule-row" data-idx="${idx}">
          <button type="button" class="btn sm nat-mode-pill ${isMap ? 'is-map' : ''}" data-act="toggle-mode" data-idx="${idx}" title="点击切换：同端口 (1:1) ⇄ 外网→内网非对称映射">
            ${isMap ? '外网→内网' : '同端口'}
          </button>
          <div class="nat-rule-ports ${isMap ? 'is-map' : ''}">
            <input class="input mono nat-in-ext" data-idx="${idx}" value="${esc(row.extExpr)}" placeholder="${isMap ? '外网端口/段 如 35000' : '端口或段 如 20000-20050 或 20001'}">
            ${isMap ? `<span class="nat-arrow" title="公网端口转发到本机监听端口">→</span><input class="input mono nat-in-int" data-idx="${idx}" value="${esc(row.intExpr)}" placeholder="内网端口 如 8443">` : ''}
          </div>
          <select class="input nat-in-proto" data-idx="${idx}" title="该 NAT 转发规则支持的传输协议">
            <option value="both" ${row.proto === 'both' ? 'selected' : ''}>TCP+UDP</option>
            <option value="tcp" ${row.proto === 'tcp' ? 'selected' : ''}>仅 TCP</option>
            <option value="udp" ${row.proto === 'udp' ? 'selected' : ''}>仅 UDP</option>
          </select>
          <input class="input nat-in-remark" data-idx="${idx}" value="${esc(row.remark)}" placeholder="备注(选填)">
          <button type="button" class="btn sm icon danger nat-del-btn" data-act="del" data-idx="${idx}" title="删除规则" aria-label="删除规则">✕</button>
        </div>
      `;
    }).join('');

    rulesListEl.querySelectorAll('.nat-in-ext').forEach(inp => {
      inp.oninput = () => {
        rows[Number(inp.dataset.idx)].extExpr = inp.value;
        updatePreviewAndStats();
      };
    });
    rulesListEl.querySelectorAll('.nat-in-int').forEach(inp => {
      inp.oninput = () => {
        rows[Number(inp.dataset.idx)].intExpr = inp.value;
        updatePreviewAndStats();
      };
    });
    rulesListEl.querySelectorAll('.nat-in-proto').forEach(sel => {
      sel.onchange = () => {
        rows[Number(sel.dataset.idx)].proto = sel.value;
        updatePreviewAndStats();
      };
    });
    rulesListEl.querySelectorAll('.nat-in-remark').forEach(inp => {
      inp.oninput = () => {
        rows[Number(inp.dataset.idx)].remark = inp.value;
      };
    });
    rulesListEl.querySelectorAll('[data-act="toggle-mode"]').forEach(btn => {
      btn.onclick = () => {
        const i = Number(btn.dataset.idx);
        rows[i].mode = rows[i].mode === 'map' ? 'same' : 'map';
        if (rows[i].mode === 'same') rows[i].intExpr = '';
        renderRows();
      };
    });
    rulesListEl.querySelectorAll('[data-act="del"]').forEach(btn => {
      btn.onclick = () => {
        rows.splice(Number(btn.dataset.idx), 1);
        renderRows();
      };
    });

    updatePreviewAndStats();
  };

  // Entry mode switcher
  card.querySelectorAll('input[name="natEntryMode"]').forEach(rad => {
    rad.onchange = () => {
      entryMode = rad.value;
      card.querySelectorAll('.nat-mode-opt').forEach(el => {
        el.classList.toggle('active', el.dataset.mode === entryMode);
      });
      customWrapEl.classList.toggle('hidden', entryMode !== 'custom');
      ipv6HintEl.classList.toggle('hidden', entryMode !== 'ipv6');
      if (entryMode === 'custom') entryHostIn.focus();
      updatePreviewAndStats();
    };
  });

  entryHostIn.oninput = () => {
    entryHost = entryHostIn.value;
    updatePreviewAndStats();
  };

  card.querySelector('#btnAddSameRule').onclick = () => {
    rows.push({ mode: 'same', extExpr: '', intExpr: '', proto: 'both', remark: '' });
    renderRows();
    const lastInp = rulesListEl.querySelector(`.nat-in-ext[data-idx="${rows.length - 1}"]`);
    if (lastInp) lastInp.focus();
  };

  card.querySelector('#btnAddMapRule').onclick = () => {
    rows.push({ mode: 'map', extExpr: '', intExpr: '', proto: 'both', remark: '' });
    renderRows();
    const lastInp = rulesListEl.querySelector(`.nat-in-ext[data-idx="${rows.length - 1}"]`);
    if (lastInp) lastInp.focus();
  };

  card.querySelector('#btnToggleQuickImport').onclick = () => {
    quickOpen = !quickOpen;
    quickBoxEl.classList.toggle('hidden', !quickOpen);
    if (quickOpen) quickTextEl.focus();
  };

  const applyQuickImport = (replace) => {
    const raw = quickTextEl.value.trim();
    if (!raw) {
      toast('请先粘贴端口或映射表达式', 'err');
      return;
    }
    const parsed = parseNatRulesExpr(raw);
    if (parsed.error) {
      errEl.textContent = parsed.error;
      toast(parsed.error, 'err');
      return;
    }
    const newRows = rulesToRows(parsed.rules);
    rows = replace ? newRows : [...rows.filter(r => r.extExpr.trim() || r.intExpr.trim()), ...newRows];
    quickTextEl.value = '';
    quickOpen = false;
    quickBoxEl.classList.add('hidden');
    renderRows();
    toast(`已解析 ${newRows.length} 条规则`, 'ok');
  };
  card.querySelector('#btnQuickAppend').onclick = () => applyQuickImport(false);
  card.querySelector('#btnQuickReplace').onclick = () => applyQuickImport(true);

  card.querySelector('#btnNatReset').onclick = () => {
    entryMode = 'auto';
    entryHost = '';
    entryHostIn.value = '';
    rows = [];
    card.querySelectorAll('input[name="natEntryMode"]').forEach(r => { r.checked = r.value === 'auto'; });
    card.querySelectorAll('.nat-mode-opt').forEach(el => { el.classList.toggle('active', el.dataset.mode === 'auto'); });
    customWrapEl.classList.add('hidden');
    ipv6HintEl.classList.add('hidden');
    renderRows();
  };

  card.querySelector('#nrCancel').onclick = closeModal;

  saveBtn.onclick = async () => {
    const validated = validateAndCollectModalConfig(entryMode, entryHost, rows);
    if (validated.error) {
      errEl.textContent = validated.error;
      toast(validated.error, 'err');
      return;
    }
    saveBtn.disabled = true;
    const origTxt = saveBtn.textContent;
    saveBtn.textContent = '保存中…';
    try {
      const res = await api(`/api/proxy/nodes/${encodeURIComponent(nodeID)}/env`, {
        method: 'PUT',
        json: { nat_config: validated.config },
      });
      closeModal();
      const refreshed = Number(res?.refreshed_inbounds || 0);
      toast(
        refreshed > 0
          ? `NAT 配置已保存，已同步更新 ${refreshed} 个代理协议的分享链接`
          : 'NAT 入口与端口映射已保存',
        'ok'
      );
      if (typeof onSaved === 'function') onSaved(res);
    } catch (err) {
      saveBtn.disabled = false;
      saveBtn.textContent = origTxt;
      errEl.textContent = err.message || '保存失败';
      toast(err.message, 'err');
    }
  };

  renderRows();
}
