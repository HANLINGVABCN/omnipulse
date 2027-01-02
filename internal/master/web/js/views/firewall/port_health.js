// Pure firewall port rule health & anomaly classifier (shared by overview & node detail views).

export function isAutoSource(src) {
  return src === 'proxy' || src === 'site' || src === 'system';
}

export function autoSourceLabel(src) {
  if (src === 'proxy') return '代理自动';
  if (src === 'site') return '网站自动';
  if (src === 'system') return '系统保护';
  return '手动规则';
}

function normalizeProtoList(proto) {
  const p = String(proto || 'tcp').toLowerCase();
  if (p === 'both') return ['tcp', 'udp'];
  if (p === 'udp') return ['udp'];
  return ['tcp'];
}

function normalizeFamilyList(ipFamily) {
  const f = String(ipFamily || '').toLowerCase();
  if (f === 'ipv4' || f === 'v4') return ['ipv4'];
  if (f === 'ipv6' || f === 'v6') return ['ipv6'];
  return ['ipv4', 'ipv6'];
}

export function inferListenFamily(lp) {
  const f = String(lp?.ip_family || '').toLowerCase();
  if (f === 'ipv4' || f === 'v4') return 'ipv4';
  if (f === 'ipv6' || f === 'v6') return 'ipv6';
  if (f === 'both' || f === 'dual') return 'both';
  const addr = String(lp?.addr || '').trim();
  if (!addr || addr === '*' || addr === '::') return 'both';
  return addr.includes(':') ? 'ipv6' : 'ipv4';
}

function ruleRange(r) {
  const start = Number(r?.port) || 0;
  const rawEnd = Number(r?.port_end) || 0;
  const end = rawEnd > start ? rawEnd : start;
  return [start, end];
}

// Returns true iff [start, end] is completely covered by the union of intervals [[s, e], ...].
export function isPortIntervalCovered(start, end, intervals) {
  if (start <= 0 || end < start || !Array.isArray(intervals) || intervals.length === 0) return false;
  const clipped = [];
  for (const [s, e] of intervals) {
    if (e < start || s > end) continue;
    clipped.push([Math.max(start, s), Math.min(end, e)]);
  }
  if (clipped.length === 0) return false;
  clipped.sort((a, b) => a[0] - b[0] || a[1] - b[1]);
  let coveredUntil = start - 1;
  for (const [s, e] of clipped) {
    if (s > coveredUntil + 1) return false;
    if (e > coveredUntil) coveredUntil = e;
    if (coveredUntil >= end) return true;
  }
  return coveredUntil >= end;
}

function checkAutoCoverageForSlice(start, end, proto, fam, autoRules) {
  const intervals = [];
  const sources = new Set();
  for (const a of autoRules) {
    const aProtos = normalizeProtoList(a.proto);
    if (!aProtos.includes(proto)) continue;
    const aFams = normalizeFamilyList(a.ip_family);
    if (!aFams.includes(fam)) continue;
    const [as, ae] = ruleRange(a);
    if (ae < start || as > end) continue;
    intervals.push([as, ae]);
    sources.add(autoSourceLabel(a.source));
  }
  const covered = isPortIntervalCovered(start, end, intervals);
  return { covered, sources: covered ? Array.from(sources) : [] };
}

export function classifyManualPort(rule, allPorts, listening = [], opts = {}) {
  const base = {
    isManual: false,
    isProtectedStrategy: false,
    isDuplicate: false,
    dupSources: [],
    dupLabel: '',
    partialHint: '',
    isUnlistened: false,
    isMuted: false,
  };
  if (!rule || isAutoSource(rule.source)) return base;

  const res = { ...base, isManual: true };

  // Drop rules and IP-restricted rules are intentional fine-grained overrides: never grey out.
  if (rule.action === 'drop' || String(rule.allow_ips || '').trim() !== '') {
    res.isProtectedStrategy = true;
    return res;
  }

  const [start, end] = ruleRange(rule);
  if (start <= 0) return res;

  const reqProtos = normalizeProtoList(rule.proto);
  const reqFams = normalizeFamilyList(rule.ip_family);

  const autoRules = (Array.isArray(allPorts) ? allPorts : []).filter(
    (a) => a && isAutoSource(a.source) && a.action !== 'drop' && !String(a.allow_ips || '').trim()
  );

  // 1. Duplicate check against auto-managed (proxy / site / system) open rules
  const protoCovered = {};
  const allDupSources = new Set();
  for (const pr of reqProtos) {
    let okAllFams = true;
    const sliceSources = [];
    for (const fam of reqFams) {
      const c = checkAutoCoverageForSlice(start, end, pr, fam, autoRules);
      if (!c.covered) {
        okAllFams = false;
        break;
      }
      sliceSources.push(...c.sources);
    }
    protoCovered[pr] = okAllFams;
    if (okAllFams) {
      sliceSources.forEach((s) => allDupSources.add(s));
    }
  }

  if (reqProtos.every((pr) => protoCovered[pr])) {
    res.isDuplicate = true;
    res.dupSources = Array.from(allDupSources);
    res.dupLabel = `已由${res.dupSources.join('/')}放行`;
  } else if (reqProtos.length === 2) {
    if (protoCovered.udp && !protoCovered.tcp) {
      res.partialHint = 'UDP 已重复，可改仅 TCP';
    } else if (protoCovered.tcp && !protoCovered.udp) {
      res.partialHint = 'TCP 已重复，可改仅 UDP';
    }
  }

  // 2. Unlistened check (only when node is online and listening_ports telemetry is present)
  const canCheckListening = opts.nodeOnline !== false && Array.isArray(listening) && listening.length > 0;
  if (canCheckListening) {
    const pubListeners = listening.filter((lp) => lp && (lp.scope || 'public') === 'public');
    const hasMatch = pubListeners.some((lp) => {
      const lpPort = Number(lp.port) || 0;
      if (lpPort < start || lpPort > end) return false;
      const lpProto = String(lp.proto || '').toLowerCase();
      if (!reqProtos.includes(lpProto)) return false;
      const lpFam = inferListenFamily(lp);
      return reqFams.some((f) => lpFam === 'both' || lpFam === f);
    });
    if (!hasMatch) {
      res.isUnlistened = true;
    }
  }

  res.isMuted = res.isDuplicate || res.isUnlistened;
  return res;
}

export function classifyFirewallPorts(allPorts, listening = [], opts = {}) {
  const ports = Array.isArray(allPorts) ? allPorts : [];
  const statuses = ports.map((p) => classifyManualPort(p, ports, listening, opts));
  const duplicateIndices = [];
  const unlistenedIndices = [];
  const unlistenedOnlyIndices = [];
  const mutedIndices = [];
  const partialIndices = [];

  statuses.forEach((st, idx) => {
    if (st.isDuplicate) duplicateIndices.push(idx);
    if (st.isUnlistened) {
      unlistenedIndices.push(idx);
      if (!st.isDuplicate) unlistenedOnlyIndices.push(idx);
    }
    if (st.isMuted) mutedIndices.push(idx);
    if (st.partialHint) partialIndices.push(idx);
  });

  return {
    statuses,
    duplicateIndices,
    unlistenedIndices,
    unlistenedOnlyIndices,
    mutedIndices,
    partialIndices,
  };
}

// Detect unexpected/risky public-facing listeners from Agent listening_ports + current firewall rules.
export function detectAnomalousPublicListeners(listening = [], allPorts = []) {
  if (!Array.isArray(listening) || listening.length === 0) return [];
  const ports = Array.isArray(allPorts) ? allPorts : [];
  const proxyRules = ports.filter((p) => p && p.source === 'proxy' && p.action !== 'drop');
  const openAcceptRules = ports.filter((p) => p && p.action !== 'drop');

  const isCoveredBy = (lp, ruleList) => {
    const lpPort = Number(lp.port) || 0;
    const lpProto = String(lp.proto || '').toLowerCase();
    return ruleList.some((r) => {
      const [s, e] = ruleRange(r);
      return lpPort >= s && lpPort <= e && (r.proto === 'both' || r.proto === lpProto);
    });
  };

  const seen = new Set();
  const alerts = [];
  for (const lp of listening) {
    if (!lp || (lp.scope || 'public') !== 'public') continue;
    const port = Number(lp.port) || 0;
    const proto = String(lp.proto || '').toLowerCase();
    const proc = String(lp.process || '').trim();
    const procLow = proc.toLowerCase();
    if (!port || !proto) continue;

    let reason = '';
    if (procLow === 'rpcbind' || port === 111) {
      reason = 'rpcbind 端口映射服务暴露在公网监听（建议禁用 rpcbind）';
    } else if (procLow === 'python' || procLow === 'python3') {
      reason = 'Python 进程直接监听公网端口（请确认是否为遗忘的临时服务）';
    } else if ((procLow === 'systemd-resolve' || procLow === 'systemd-resolved' || port === 5355) && isCoveredBy(lp, openAcceptRules)) {
      reason = 'LLMNR 系统服务端口 5355 已被防火墙放行到公网';
    } else if ((procLow === 'sing-box' || procLow === 'xray') && !isCoveredBy(lp, proxyRules)) {
      reason = `存在未由 OmniPulse 代理模块纳管的 ${proc} 公网监听（可能是旧版残留进程）`;
    }
    if (!reason) continue;
    const key = `${proto}:${port}:${procLow}`;
    if (seen.has(key)) continue;
    seen.add(key);
    alerts.push({ proto, port, process: proc || '-', reason });
  }
  return alerts;
}
