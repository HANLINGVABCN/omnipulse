import React, { useRef, useState } from 'react';
import EdgeHandle from './EdgeHandle.jsx';
import { loadOrder, createSortable, makeClickSuppressor } from '../sortable.js';
import { GridIcon, PromptIcon, ChartIcon, SlidersIcon, EditIcon, TrashIcon, FolderIcon } from '../icons.jsx';

const NAV = [
  { id: 'home', icon: <GridIcon />, label: '机器总览' },
  { id: 'work', icon: <PromptIcon />, label: '工作台' },
  { id: 'settings', icon: <SlidersIcon />, label: '配置与密钥' },
];

function Sidebar({
  width, view, setView, onHide, hosts, probeMap, termHostIds, dataUnavailable = false, mobile = false, mobileOpen = true,
  onOpenTerminal, onOpenMonitor, onOpenFiles, onAdd, onEdit, onDelete, onCloseHost,
}) {
  const [order, setOrder] = useState(() => loadOrder('omnipulse-ssh-nav-order', NAV.map((n) => n.id)));
  const orderRef = useRef(order);
  const navRef = useRef(null);
  const [dragId, setDragId] = useState(null);
  const suppress = useRef(makeClickSuppressor());
  const [kw, setKw] = useState('');
  const [hostMenu, setHostMenu] = useState(null);
  const [collapsedGroups, setCollapsedGroups] = useState(() => {
    try {
      return JSON.parse(localStorage.getItem('omnipulse-ssh-collapsed-groups') || '{}') || {};
    } catch { return {}; }
  });

  const toggleGroup = (g) => {
    setCollapsedGroups((prev) => {
      const next = { ...prev, [g]: !prev[g] };
      try { localStorage.setItem('omnipulse-ssh-collapsed-groups', JSON.stringify(next)); } catch {}
      return next;
    });
  };

  const setOrderBoth = (o) => {
    orderRef.current = o;
    setOrder(o);
    try { localStorage.setItem('omnipulse-ssh-nav-order', JSON.stringify(o)); } catch {}
  };

  const startNavDrag = createSortable({
    getOrder: () => orderRef.current,
    setOrder: setOrderBoth,
    containerRef: navRef,
    itemSelector: '.nav-item',
    onDragStart: (id) => setDragId(id),
    onDragEnd: (dragged) => { setDragId(null); if (dragged) suppress.current.suppress(); },
  });

  const dotOf = (h) => {
    const p = (probeMap || {})[h.id] || {};
    return p.state === 'online' ? 'green' : ['connecting', 'host-key-required'].includes(p.state) ? 'amber' : ['error', 'offline'].includes(p.state) ? 'red' : 'gray';
  };

  const q = kw.trim().toLowerCase();
  const filteredHosts = q
    ? hosts.filter((h) =>
        (h.name || '').toLowerCase().includes(q) ||
        (h.host || '').toLowerCase().includes(q) ||
        (h.username || '').toLowerCase().includes(q) ||
        (h.group || '').toLowerCase().includes(q)
      )
    : hosts;

  const managedCount = hosts.filter((h) => h.managed || h.managedBy === 'omnipulse').length;
  const hasAnyGroup = hosts.some((h) => (h.group || '').trim());
  const groups = [];
  if (hasAnyGroup) {
    const map = new Map();
    for (const h of filteredHosts) {
      const g = (h.group || '').trim() || '默认分组';
      if (!map.has(g)) map.set(g, []);
      map.get(g).push(h);
    }
    for (const [g, list] of map.entries()) groups.push({ name: g, list });
  } else {
    groups.push({ name: null, list: filteredHosts });
  }

  const renderHostItem = (h) => {
    const isManaged = !!(h.managed || h.managedBy === 'omnipulse');
    const jumpHost = h.jumpHostId ? hosts.find((x) => x.id === h.jumpHostId) : null;
    return (
      <div
        key={h.id}
        className={'host-item' + (mobile && hostMenu === h.id ? ' menu-open' : '')}
        draggable={!mobile}
        onDragStart={(e) => {
          e.dataTransfer.setData('text/op-ssh-host', h.id);
          e.dataTransfer.effectAllowed = 'copy';
        }}
        onClick={() => onOpenTerminal(h.id)}
        title={
          `点击打开终端 · 拖到右侧工作区可新开一个标签` +
          (jumpHost ? `\n跳板机: ${jumpHost.name} (${jumpHost.host})` : '')
        }
      >
        <span className={'dot ' + dotOf(h)} title={(probeMap[h.id] || {}).state === 'online' ? 'SSH 已连接' : (probeMap[h.id] || {}).error || '尚未连接'} />
        <div className="host-info">
          <div className="host-name">
            {h.name}
            {isManaged && <span className="op-managed-tag" title="由 OmniPulse 节点管理自动托管（经 Agent 加密专线直连）">托管</span>}
            {jumpHost && <span className="host-jump-badge" title={`经跳板机: ${jumpHost.name}`}>跳</span>}
          </div>
          <div className="host-addr">{h.username}@{h.host}</div>
          {probeMap[h.id]?.state === 'host-key-required' && (
            <button className="host-identity-action" onClick={(event) => { event.stopPropagation(); onOpenTerminal(h.id); }}>
              身份变化 · 查看并连接
            </button>
          )}
        </div>
        {mobile && (
          <button
            className="mobile-host-more"
            aria-label={'更多操作：' + h.name}
            aria-expanded={hostMenu === h.id}
            onClick={(event) => { event.stopPropagation(); setHostMenu(hostMenu === h.id ? null : h.id); }}
          >
            ⋯
          </button>
        )}
        <div className="host-ops" onClick={(e) => e.stopPropagation()}>
          <button title="新开终端标签" onClick={() => onOpenTerminal(h.id, true)}><PromptIcon size={12} /></button>
          <button title="新开性能监控标签" onClick={() => onOpenMonitor(h.id, true)}><ChartIcon size={12} /></button>
          <button title="新开文件管理标签" onClick={() => onOpenFiles(h.id, true)}><FolderIcon size={12} /></button>
          {termHostIds?.has?.(h.id) && (
            <button title="断开连接" onClick={() => onCloseHost(h.id)}>⏏</button>
          )}
          {!isManaged && (
            <>
              <button type="button" title="编辑" aria-label={`编辑机器 ${h.name}`} onClick={() => onEdit(h)}><EditIcon size={12} /></button>
              <button title="删除" className="danger" onClick={() => onDelete(h)}><TrashIcon size={12} /></button>
            </>
          )}
        </div>
      </div>
    );
  };

  return (
    <div
      id="sidebar-panel"
      className="sidebar"
      style={{ width, minWidth: width }}
      role={mobile ? 'dialog' : undefined}
      aria-label={mobile ? '导航与服务器' : undefined}
      aria-modal={mobile && mobileOpen ? true : undefined}
      inert={mobile && !mobileOpen ? '' : undefined}
    >
      {mobile ? (
        <div className="mobile-side-head">
          <div className="mobile-side-title">
            <strong>SSH 机器与导航</strong>
            <span>{hosts.length} 台</span>
          </div>
          <button type="button" className="mob-wb-btn mob-wb-close" aria-label="收起侧栏" onClick={onHide}>
            ✕ 收起
          </button>
        </div>
      ) : (
        <>
          <EdgeHandle panel="sidebar" expanded={true} placement="edge-corner-left" className="side-edge-hide" onClick={onHide} />
          <EdgeHandle panel="sidebar" expanded={true} placement="edge-corner-right" direct label="从右侧收起侧栏" onClick={onHide} />
        </>
      )}

      <div className="nav" ref={navRef} title="长按拖动可调整顺序">
        {order.map((id) => {
          const n = NAV.find((x) => x.id === id);
          if (!n) return null;
          return (
            <button
              key={id}
              className={'nav-item' + (view === id ? ' on' : '') + (dragId === id ? ' dragging' : '')}
              onMouseDown={mobile ? undefined : startNavDrag(id)}
              onClick={() => { if (!suppress.current.isSuppressed()) setView(id); }}
            >
              <span>{n.icon}</span> {n.label}
            </button>
          );
        })}
      </div>

      <div className="side-summary-bar">
        <div className="side-label">服务器（{hosts.length}）</div>
        {managedCount > 0 && <span className="side-summary-pill">{managedCount} 托管</span>}
      </div>
      {hosts.some((host) => probeMap[host.id]?.state === 'host-key-required') && (
        <div className="identity-summary">
          <span>{hosts.filter((host) => probeMap[host.id]?.state === 'host-key-required').length} 台服务器身份待处理</span>
          <button onClick={() => onOpenTerminal(hosts.find((host) => probeMap[host.id]?.state === 'host-key-required').id)}>查看</button>
        </div>
      )}
      {hosts.length > 0 && (
        <div className="side-search-wrap">
          <input
            className="side-search"
            value={kw}
            onChange={(e) => setKw(e.target.value)}
            placeholder="搜索机器名称 / IP / 分组…"
          />
          {kw && <button className="side-search-clear" onClick={() => setKw('')} title="清空搜索">×</button>}
        </div>
      )}
      <div className="host-list">
        {hosts.length === 0 && !dataUnavailable && (
          <div className="empty-tip">还没有服务器<br />托管节点会自动同步，或点下方手动添加</div>
        )}
        {hosts.length > 0 && filteredHosts.length === 0 && (
          <div className="empty-tip">未找到匹配的服务器</div>
        )}
        {groups.map((grp) => {
          if (!grp.name) return grp.list.map(renderHostItem);
          const collapsed = !!collapsedGroups[grp.name] && !q;
          return (
            <div key={grp.name} className="host-group">
              <div className="host-group-hdr" onClick={() => toggleGroup(grp.name)}>
                <span className="host-group-arrow">{collapsed ? '▸' : '▾'}</span>
                <span className="host-group-name">{grp.name}</span>
                <span className="host-group-cnt">{grp.list.length}</span>
              </div>
              {!collapsed && grp.list.map(renderHostItem)}
            </div>
          );
        })}
      </div>

      <button className="btn add-host" disabled={dataUnavailable} onClick={onAdd}>＋ 添加外部 SSH 主机</button>
    </div>
  );
}

export default React.memo(Sidebar);
