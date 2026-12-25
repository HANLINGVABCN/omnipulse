import { esc } from '../../api.js?v=81';

export const fwState = {
  viewMode: 'overview', // 'overview' | 'whitelist' | 'blacklist' | 'policy' | 'node'
  nodeID: '',
  nodeTab: 'ports', // 'ports' | 'whitelist' | 'rules'
  blSubTab: 'pool', // 'pool' | 'archive' | 'events'
  countdownTimer: null,
};

export function stopCountdown() {
  if (fwState.countdownTimer) {
    clearInterval(fwState.countdownTimer);
    fwState.countdownTimer = null;
  }
}

export function setCountdownTimer(timer) {
  stopCountdown();
  fwState.countdownTimer = timer;
}

export function fmtThreatCat(cat) {
  if (cat === 'port_scan') return '<span class="badge warn">端口扫描</span>';
  if (cat === 'honeypot_hit') return '<span class="badge danger">高危诱饵</span>';
  if (cat === 'cblock_auto') return '<span class="badge danger">C段扫段</span>';
  if (cat === 'strict_drop') return '<span class="badge danger">严格撞击</span>';
  if (cat === 'ssh_brute') return '<span class="badge danger">SSH 爆破</span>';
  if (cat === 'web_probe') return '<span class="badge warn">Web 探测</span>';
  if (cat === 'cross_node') return '<span class="badge danger">跨节点漫游</span>';
  if (cat === 'custom_jail') return '<span class="badge accent">自定义规则</span>';
  return `<span class="badge">${esc(cat || '-')}</span>`;
}


export function fmtThreatAction(act) {
  if (!act) return '<span class="muted">-</span>';
  if (act === 'global_ban_permanent') return '<span class="badge danger">已永久封禁</span>';
  if (act === 'global_ban_cblock_permanent') return '<span class="badge danger">封整段 /24 (永久)</span>';
  if (act.startsWith('global_ban_cblock_')) return `<span class="badge danger">封整段 /24 (${esc(act.replace('global_ban_cblock_', ''))})</span>`;
  if (act.startsWith('global_ban_')) return `<span class="badge danger">已全网封禁 ${esc(act.replace('global_ban_', ''))}</span>`;
  if (act === 'recorded_watching') return '<span class="badge">已拦截 · 观察中</span>';
  if (act === 'ignored_protected') return '<span class="badge ok">白名单豁免</span>';
  return `<span class="badge mono">${esc(act)}</span>`;
}


export function fmtShortTime(ts) {
  if (!ts) return '-';
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return String(ts).slice(0, 19).replace('T', ' ');
  const p = (n) => String(n).padStart(2, '0');
  return `${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}


export function fwStateBadge(state) {
  const st = state || 'inactive';
  if (st === 'active') return `<span class="badge ok">已生效</span>`;
  if (st === 'pending_confirm') return `<span class="badge warn">⏳ 等待确认</span>`;
  if (st === 'rolled_back') return `<span class="badge danger">↩️ 已自动回滚</span>`;
  return `<span class="badge">${esc(st)}</span>`;
}


export function fmtKnockRemaining(iso) {
  if (!iso) return '永久有效';
  const ms = new Date(iso).getTime() - Date.now();
  if (!Number.isFinite(ms)) return '永久有效';
  if (ms <= 0) return '即将过期';
  const mins = Math.ceil(ms / 60000);
  if (mins < 60) return `剩余 ${mins} 分钟`;
  const hrs = Math.floor(mins / 60);
  const remM = mins % 60;
  if (hrs < 48) return remM > 0 ? `剩余 ${hrs}小时${remM}分` : `剩余 ${hrs} 小时`;
  const days = Math.floor(hrs / 24);
  const remH = hrs % 24;
  return remH > 0 ? `剩余 ${days}天${remH}小时` : `剩余 ${days} 天`;
}


export function ipv4ToCBlock(ip) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.\d{1,3}$/.exec(String(ip || '').trim());
  return m ? `${m[1]}.${m[2]}.${m[3]}.0/24` : '';
}


export function fmtBLReason(r) {
  if (!r) return '<span class="badge">-</span>';
  if (r.startsWith('feed:')) return `<span class="badge accent">订阅 · ${esc(r.slice(5))}</span>`;
  if (r.startsWith('jail:')) return `<span class="badge accent">规则 · ${esc(r.slice(5))}</span>`;
  const map = {
    port_scan: ['warn', '高频扫端口'],
    honeypot_hit: ['danger', '高危诱饵端口'],
    cblock_auto: ['danger', 'C段集群扫段'],
    ssh_brute: ['danger', 'SSH 爆破'],
    web_probe: ['warn', 'Web 探测'],
    strict_drop: ['danger', '严格模式撞击'],
    cross_node: ['danger', '跨节点漫游'],
    batch_import: ['accent', '批量导入'],
    manual: ['', '手动封禁'],
    web_security: ['accent', '网站防护同步'],
  };
  const hit = map[r];
  return hit ? `<span class="badge ${hit[0]}">${hit[1]}</span>` : `<span class="badge">${esc(r)}</span>`;
}


export function fmtExpiry(exp) {
  if (!exp) return '<span class="badge danger">永久</span>';
  const rem = Math.floor((Date.parse(exp) - Date.now()) / 1000);
  if (rem <= 0) return '<span class="muted">已过期</span>';
  if (rem >= 86400) return `<span class="mono muted">${Math.floor(rem / 86400)}天${Math.floor((rem % 86400) / 3600)}时</span>`;
  if (rem >= 3600) return `<span class="mono muted">${Math.floor(rem / 3600)}时${Math.floor((rem % 3600) / 60)}分</span>`;
  return `<span class="mono muted">${Math.max(1, Math.floor(rem / 60))}分钟</span>`;
}


export function fmtBLReasonShort(r) {
  if (!r) return '未知';
  if (r.startsWith('feed:')) return `订阅:${r.slice(5)}`;
  if (r.startsWith('jail:')) return `规则:${r.slice(5)}`;
  const m = {
    port_scan: '扫端口', honeypot_hit: '诱饵', cblock_auto: '网段聚合',
    ssh_brute: 'SSH爆破', web_probe: 'Web探测', strict_drop: '严格撞击',
    cross_node: '跨节点', batch_import: '批量导入', manual: '单个拉黑', web_security: 'Web安全联动', jail: '自定义规则', feed: '威胁订阅',
  };
  return m[r] || r;
}


export function fmtExpiryShort(exp) {
  if (!exp) return '<span style="color:var(--ui-danger);font-weight:600">永久</span>';
  const rem = Math.floor((Date.parse(exp) - Date.now()) / 1000);
  if (rem <= 0) return '已过期';
  if (rem >= 86400) return `${Math.floor(rem / 86400)}天${Math.floor((rem % 86400) / 3600)}时`;
  if (rem >= 3600) return `${Math.floor(rem / 3600)}时${Math.floor((rem % 3600) / 60)}分`;
  return `${Math.max(1, Math.floor(rem / 60))}分`;
}


export function fmtArchiveTime(ts) {
  if (!ts) return '-';
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return String(ts);
  const pad = n => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

