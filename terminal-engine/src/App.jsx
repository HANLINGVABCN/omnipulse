import React, { useEffect, useRef, useState } from 'react';
import { api } from './api.js';
import StorageIssue from './components/StorageIssue.jsx';
import { ws } from './ws.js';
import Sidebar from './components/Sidebar.jsx';
import HostModal from './components/HostModal.jsx';
import TerminalView from './components/TerminalView.jsx';
import MonitorView from './components/MonitorView.jsx';
import ChatPanel from './components/ChatPanel.jsx';
import SettingsView from './components/SettingsView.jsx';
import HomeView from './components/HomeView.jsx';
import { loadOrder, createSortable, makeClickSuppressor } from './sortable.js';
import { PromptIcon, ChartIcon, PinIcon, FolderIcon } from './icons.jsx';
import { useAndroidViewport } from './android.js';
import usePanelLayout from './usePanelLayout.js';
import { MobileHeader } from './components/MobileHeader.jsx';
import EdgeHandle from './components/EdgeHandle.jsx';
import FileManager from './components/FileManager.jsx';
import HostIdentityPrompt from './components/HostIdentityPrompt.jsx';
import WorkspacePanel from './components/WorkspacePanel.jsx';

// 工作台一级标签：终端 / 性能监控 / 文件管理；二级标签是机器（逻辑完全一致：多开、×关闭、图钉固定、拖拽）
const L1S = [
  { id: 'terminal', label: '终端' },
  { id: 'monitor', label: '性能监控' },
  { id: 'files', label: '文件管理' },
  { id: 'workspace', label: '📁 工作区' }
];

const newSessionId = () => 's_' + Date.now().toString(36) + Math.random().toString(36).slice(2, 8);

// 会话状态持久化：刷新网页时完整保留所有打开的终端/监控/文件管理标签及当前选中项；重启软件保留固定标签或上次未关闭标签
const PINNED_TERM_KEY = 'shellpilot-pinned-term';
const PINNED_MON_KEY = 'shellpilot-pinned-mon';
const PINNED_FILE_KEY = 'shellpilot-pinned-file';
const SESS_TERM_KEY = 'shellpilot-sess-term';
const SESS_MON_KEY = 'shellpilot-sess-mon';
const SESS_FILE_KEY = 'shellpilot-sess-file';
const ACTIVE_TERM_KEY = 'shellpilot-active-term';
const ACTIVE_MON_KEY = 'shellpilot-active-mon';
const ACTIVE_FILE_KEY = 'shellpilot-active-file';

const loadSessions = (sessKey, pinnedKey) => {
  try {
    // 优先从 sessionStorage 恢复刷新前的所有标签；若无则从 localStorage 恢复
    const rawSess = sessionStorage.getItem(sessKey) || localStorage.getItem(sessKey) || localStorage.getItem(pinnedKey) || '[]';
    const arr = JSON.parse(rawSess);
    return Array.isArray(arr) ? arr.filter((t) => t && t.id && t.hostId) : [];
  } catch { return []; }
};

const loadActiveId = (activeKey, list) => {
  try {
    const saved = sessionStorage.getItem(activeKey) || localStorage.getItem(activeKey);
    if (saved && list.some((s) => s.id === saved)) return saved;
  } catch {}
  return list[0]?.id || null;
};

export default function App() {
  const [auth, setAuth] = useState(null);

  const checkAuth = async () => {
    try {
      const data = await api('/auth/status', 'GET', undefined, { timeoutMs: 8000, skipAuthEvent: true });
      if (typeof data?.authenticated !== 'boolean') {
        setAuth({ authenticated: true, isLocalApp: false, isRemoteSession: false, remoteDisabled: false });
      } else {
        setAuth(data);
      }
    } catch {
      setAuth({ authenticated: true, isLocalApp: false, isRemoteSession: false, remoteDisabled: false });
    }
  };

  useEffect(() => {
    checkAuth();
    const onAuthRequired = () => {
      ws.stop();
      setAuth((prev) => ({ ...(prev || {}), authenticated: false, authRequired: true, remoteDisabled: false }));
      checkAuth();
    };
    const onRemoteDisabled = () => {
      ws.stop();
      setAuth((prev) => ({ ...(prev || {}), authenticated: false, authRequired: false, remoteDisabled: true }));
    };
    window.addEventListener('shellpilot-auth-required', onAuthRequired);
    window.addEventListener('shellpilot-remote-disabled', onRemoteDisabled);
    return () => {
      window.removeEventListener('shellpilot-auth-required', onAuthRequired);
      window.removeEventListener('shellpilot-remote-disabled', onRemoteDisabled);
    };
  }, []);

  useEffect(() => {
    if (auth?.authenticated) ws.start();
    else ws.stop();
  }, [auth?.authenticated]);

  const handleLogout = async () => {
    try { await api('/auth/logout', 'POST', {}, { skipAuthEvent: true }); } catch {}
    ws.stop();
    await checkAuth();
  };

  if (!auth) {
    return (
      <div className="sp-auth-screen">
        <div className="sp-auth-loading">正在连接 ShellPilot…</div>
      </div>
    );
  }

  if (!auth.authenticated) {
    return (
      <div className="sp-auth-screen">
        <div className="sp-auth-loading">
          会话已过期，请刷新 OmniPulse 控制台重新认证
          <div style={{ marginTop: 12 }}><button className="btn primary" onClick={checkAuth}>重新连接</button></div>
        </div>
      </div>
    );
  }

  return <Workbench auth={auth} onLogout={handleLogout} />;
}

function Workbench({ auth, onLogout }) {
  const { android, keyboardOpen } = useAndroidViewport();
  const [mobileSidebarOpen, setMobileSidebarOpen] = useState(false);
  const [mobileChatOpen, setMobileChatOpen] = useState(false);
  useEffect(() => {
    if (!android || !mobileSidebarOpen) return;
    const close = (event) => {
      if (event.key === 'Escape') { event.preventDefault(); setMobileSidebarOpen(false); }
    };
    window.addEventListener('keydown', close);
    return () => window.removeEventListener('keydown', close);
  }, [android, mobileSidebarOpen]);
  const [hosts, setHosts] = useState([]);
  const [hostsLoaded, setHostsLoaded] = useState(false);
  const [storageError,setStorageError]=useState('');
  useEffect(()=>{
    const failed=event=>setStorageError(event.detail);
    window.addEventListener('shellpilot-storage-error',failed);
    api('/storage/status').then(status=>{if(status.error)setStorageError(status.error);}).catch(()=>{});
    const off=ws.on('storage-error',m=>setStorageError(m.error));
    return()=>{window.removeEventListener('shellpilot-storage-error',failed);off();};
  },[]);
  const [probeMap, setProbeMap] = useState({});               // hostId → 探针状态（侧栏圆点 / 监控状态）
  const [statusBySession, setStatusBySession] = useState({}); // sessionId → 终端连接状态
  // 默认页 = 上次停留的页面（嵌入模式下首次直达工作台）
  const [view, setView] = useState(() => {
    const saved = localStorage.getItem('shellpilot-last-view');
    if (['home', 'work', 'settings'].includes(saved)) return saved;
    if (auth?.embeddedMode) return 'work';
    return loadOrder('shellpilot-nav-order', ['home', 'work', 'settings'])[0];
  });
  const viewRef = useRef(view);
  viewRef.current = view;
  useEffect(() => { try { localStorage.setItem('shellpilot-last-view', view); } catch {} }, [view]);
  const [l1, setL1] = useState(() => {
    const saved = localStorage.getItem('shellpilot-l1');
    return L1S.some((t) => t.id === saved) ? saved : loadOrder('shellpilot-tab-order', L1S.map((t) => t.id))[0];
  });
  useEffect(() => { try { localStorage.setItem('shellpilot-l1', l1); } catch {} }, [l1]);
  const [workspaceOpened,setWorkspaceOpened]=useState(l1==='workspace');
  useEffect(()=>{if(l1==='workspace')setWorkspaceOpened(true);},[l1]);
  const [l1Order, setL1Order] = useState(() => loadOrder('shellpilot-tab-order', L1S.map((t) => t.id)));
  const l1OrderRef = useRef(l1Order);
  const l1TabsRef = useRef(null);
  const [l1DragId, setL1DragId] = useState(null);
  const l1Suppress = useRef(makeClickSuppressor());

  const setL1OrderBoth = (o) => {
    l1OrderRef.current = o;
    setL1Order(o);
    try { localStorage.setItem('shellpilot-tab-order', JSON.stringify(o)); } catch {}
  };

  const startL1Drag = createSortable({
    getOrder: () => l1OrderRef.current,
    setOrder: setL1OrderBoth,
    containerRef: l1TabsRef,
    itemSelector: '.tab',
    onDragStart: (id) => setL1DragId(id),
    onDragEnd: (dragged) => { setL1DragId(null); if (dragged) l1Suppress.current.suppress(); }
  });

  const [chatOpen, setChatOpen] = useState(() => localStorage.getItem('shellpilot-chat-open') !== 'hidden');
  useEffect(() => {
    try { localStorage.setItem('shellpilot-chat-open', chatOpen ? 'open' : 'hidden'); } catch {}
  }, [chatOpen]);
  const [hostModal, setHostModal] = useState(null);
  // 二级标签：终端会话、监控页、文件管理（刷新网页时全部保留）
  const [termSessions, setTermSessions] = useState(() => loadSessions(SESS_TERM_KEY, PINNED_TERM_KEY));
  const [activeTerm, setActiveTerm] = useState(() => loadActiveId(ACTIVE_TERM_KEY, loadSessions(SESS_TERM_KEY, PINNED_TERM_KEY)));
  const [monSessions, setMonSessions] = useState(() => loadSessions(SESS_MON_KEY, PINNED_MON_KEY));
  const [activeMon, setActiveMon] = useState(() => loadActiveId(ACTIVE_MON_KEY, loadSessions(SESS_MON_KEY, PINNED_MON_KEY)));
  const [fileSessions, setFileSessions] = useState(() => loadSessions(SESS_FILE_KEY, PINNED_FILE_KEY));
  const [activeFile, setActiveFile] = useState(() => loadActiveId(ACTIVE_FILE_KEY, loadSessions(SESS_FILE_KEY, PINNED_FILE_KEY)));
  const [dragOver, setDragOver] = useState(false);
  useEffect(() => {
    const clearDrag = () => setDragOver(false);
    window.addEventListener('dragend', clearDrag);
    window.addEventListener('drop', clearDrag);
    return () => {
      window.removeEventListener('dragend', clearDrag);
      window.removeEventListener('drop', clearDrag);
    };
  }, []);
  const [toast, setToast] = useState(null); // 底部提示条（连接反馈）

  // 标签与当前选中项持久化：sessionStorage + localStorage 同步保存所有打开的会话，刷新网页完全保留
  useEffect(() => {
    try {
      sessionStorage.setItem(SESS_TERM_KEY, JSON.stringify(termSessions));
      localStorage.setItem(SESS_TERM_KEY, JSON.stringify(termSessions));
      localStorage.setItem(PINNED_TERM_KEY, JSON.stringify(termSessions.filter((s) => s.pinned)));
    } catch {}
  }, [termSessions]);
  useEffect(() => {
    try {
      sessionStorage.setItem(SESS_MON_KEY, JSON.stringify(monSessions));
      localStorage.setItem(SESS_MON_KEY, JSON.stringify(monSessions));
      localStorage.setItem(PINNED_MON_KEY, JSON.stringify(monSessions.filter((s) => s.pinned)));
    } catch {}
  }, [monSessions]);
  useEffect(() => {
    try {
      sessionStorage.setItem(SESS_FILE_KEY, JSON.stringify(fileSessions));
      localStorage.setItem(SESS_FILE_KEY, JSON.stringify(fileSessions));
      localStorage.setItem(PINNED_FILE_KEY, JSON.stringify(fileSessions.filter((s) => s.pinned)));
    } catch {}
  }, [fileSessions]);
  useEffect(() => {
    try {
      sessionStorage.setItem(ACTIVE_TERM_KEY, activeTerm || '');
      localStorage.setItem(ACTIVE_TERM_KEY, activeTerm || '');
    } catch {}
  }, [activeTerm]);
  useEffect(() => {
    try {
      sessionStorage.setItem(ACTIVE_MON_KEY, activeMon || '');
      localStorage.setItem(ACTIVE_MON_KEY, activeMon || '');
    } catch {}
  }, [activeMon]);
  useEffect(() => {
    try {
      sessionStorage.setItem(ACTIVE_FILE_KEY, activeFile || '');
      localStorage.setItem(ACTIVE_FILE_KEY, activeFile || '');
    } catch {}
  }, [activeFile]);

  const fileRef = useRef(fileSessions);
  fileRef.current = fileSessions;

  const termRef = useRef(termSessions);
  const monRef = useRef(monSessions);
  const hostsRef = useRef(hosts);
  termRef.current = termSessions;
  monRef.current = monSessions;
  hostsRef.current = hosts;

  // 打开或刷新网页：所有已打开的终端标签自动连接恢复、监控标签自动拉取历史曲线
  const bootAt = useRef(Date.now());
  useEffect(() => {
    termRef.current.forEach((s, i) => {
      setTimeout(() => ws.send({ type: 'attach', sessionId: s.id, hostId: s.hostId }), 120 * i);
    });
    monRef.current.forEach((s, i) => {
      setTimeout(() => ws.send({ type: 'metrics-sub', hostId: s.hostId }), 100 * i);
    });
  }, []);

  const togglePin = (kind, id) => {
    const upd = (list) => list.map((s) => (s.id === id ? { ...s, pinned: !s.pinned } : s));
    if (kind === 'term') setTermSessions(upd(termRef.current));
    else if (kind === 'mon') setMonSessions(upd(monRef.current));
    else setFileSessions(upd(fileRef.current));
  };

  // 二级标签条拖拽排序与横向滚动（终端 / 监控 / 文件同一套逻辑）
  const subtabsStripRef = useRef(null);
  const [termDragId, setTermDragId] = useState(null);
  const [monDragId, setMonDragId] = useState(null);
  const [fileDragId, setFileDragId] = useState(null);
  const termSuppress = useRef(makeClickSuppressor());
  const monSuppress = useRef(makeClickSuppressor());
  const fileSuppress = useRef(makeClickSuppressor());
  const [subtabsScroll, setSubtabsScroll] = useState({ left: false, right: false });

  const startTermStripDrag = createSortable({
    getOrder: () => termRef.current.map((s) => s.id),
    setOrder: (o) => setTermSessions(o.map((id) => termRef.current.find((s) => s.id === id)).filter(Boolean)),
    containerRef: subtabsStripRef,
    itemSelector: '.subtab',
    onDragStart: (id) => setTermDragId(id),
    onDragEnd: (dragged) => { setTermDragId(null); if (dragged) termSuppress.current.suppress(); }
  });

  const startMonStripDrag = createSortable({
    getOrder: () => monRef.current.map((s) => s.id),
    setOrder: (o) => setMonSessions(o.map((id) => monRef.current.find((s) => s.id === id)).filter(Boolean)),
    containerRef: subtabsStripRef,
    itemSelector: '.subtab',
    onDragStart: (id) => setMonDragId(id),
    onDragEnd: (dragged) => { setMonDragId(null); if (dragged) monSuppress.current.suppress(); }
  });

  const startFileStripDrag = createSortable({
    getOrder: () => fileRef.current.map((s) => s.id),
    setOrder: (o) => setFileSessions(o.map((id) => fileRef.current.find((s) => s.id === id)).filter(Boolean)),
    containerRef: subtabsStripRef,
    itemSelector: '.subtab',
    onDragStart: (id) => setFileDragId(id),
    onDragEnd: (dragged) => { setFileDragId(null); if (dragged) fileSuppress.current.suppress(); }
  });

  useEffect(() => {
    const el = subtabsStripRef.current;
    if (!el) {
      setSubtabsScroll({ left: false, right: false });
      return;
    }
    const updateScroll = () => {
      const left = el.scrollLeft > 2;
      const right = el.scrollLeft + el.clientWidth < el.scrollWidth - 2;
      setSubtabsScroll((prev) => (prev.left === left && prev.right === right ? prev : { left, right }));
    };
    const onWheel = (e) => {
      if (el.scrollWidth <= el.clientWidth) return;
      const delta = Math.abs(e.deltaX) > Math.abs(e.deltaY) ? e.deltaX : e.deltaY;
      if (!delta) return;
      e.preventDefault();
      el.scrollLeft += delta;
    };
    updateScroll();
    el.addEventListener('scroll', updateScroll, { passive: true });
    el.addEventListener('wheel', onWheel, { passive: false });
    const ro = typeof ResizeObserver !== 'undefined' ? new ResizeObserver(updateScroll) : null;
    ro?.observe(el);
    window.addEventListener('resize', updateScroll);
    return () => {
      el.removeEventListener('scroll', updateScroll);
      el.removeEventListener('wheel', onWheel);
      ro?.disconnect();
      window.removeEventListener('resize', updateScroll);
    };
  }, [l1, view, termSessions.length, monSessions.length, fileSessions.length]);

  useEffect(() => {
    const el = subtabsStripRef.current;
    if (!el) return;
    const activeEl = el.querySelector('.subtab.on');
    if (activeEl) activeEl.scrollIntoView({ block: 'nearest', inline: 'nearest' });
  }, [l1, activeTerm, activeMon, activeFile]);

  const scrollSubtabs = (delta) => {
    const el = subtabsStripRef.current;
    if (!el) return;
    el.scrollBy({ left: delta, behavior: 'smooth' });
  };

  const scrollSubtabsStart = () => {
    requestAnimationFrame(() => {
      if (subtabsStripRef.current) subtabsStripRef.current.scrollLeft = 0;
    });
  };

  const [sidebarOpen, setSidebarOpen] = useState(() => localStorage.getItem('shellpilot-sidebar') !== 'hidden');
  const toggleSidebar = () => setSidebarOpen((v) => {
    try { localStorage.setItem('shellpilot-sidebar', v ? 'hidden' : 'open'); } catch {}
    return !v;
  });
  const { sideW, chatW, beginResize } = usePanelLayout({ android, sidebarOpen, chatOpen: chatOpen && !storageError });

  const loadHosts = () => api('/hosts').then((list) => { setHosts(list); setHostsLoaded(true); }).catch(() => {});
  useEffect(() => { loadHosts(); }, []);
  useEffect(() => ws.on('hosts-changed', loadHosts), []);

  // 桌面视口高度继续跟随窗口；安卓软键盘高度由 useAndroidViewport 管理。
  useEffect(() => {
    if (android) return;
    const viewport = window.visualViewport;
    const fitHeight = () => document.documentElement.style.setProperty('--sp-viewport-height', `${viewport?.height || window.innerHeight}px`);
    fitHeight();
    viewport?.addEventListener('resize', fitHeight);
    window.addEventListener('resize', fitHeight);
    return () => {
      viewport?.removeEventListener('resize', fitHeight);
      window.removeEventListener('resize', fitHeight);
    };
  }, [android]);

  // 导入配置后刷新机器列表
  useEffect(() => {
    const reload = () => loadHosts();
    window.addEventListener('shellpilot-hosts-changed', reload);
    return () => window.removeEventListener('shellpilot-hosts-changed', reload);
  }, []);

  // 探针状态（每 3 秒广播）：侧栏圆点、监控页头部
  useEffect(() => {
    api('/probe').then((list) => {
      const m = {};
      for (const p of list) m[p.hostId] = p;
      setProbeMap(m);
    }).catch(() => {});
    return ws.on('probe', (m) => setProbeMap((prev) => ({ ...prev, [m.hostId]: m })));
  }, []);

  // 终端连接状态（按 sessionId）；状态变化弹底部提示条（重连反馈）
  const toastTimer = useRef(null);
  const lastToast = useRef({ text: '', ts: 0 });
  const showToast = (text) => {
    const now = Date.now();
    if (lastToast.current.text === text && now - lastToast.current.ts < 15000) return; // 自动重连反复失败时不刷屏
    lastToast.current = { text, ts: now };
    setToast(text);
    clearTimeout(toastTimer.current);
    toastTimer.current = setTimeout(() => setToast(null), 2400);
  };
  const openWebLink = (event) => {
    if(event.type==='auxclick' && event.button!==1)return;
    const anchor=event.target.closest?.('a[href]');if(!anchor)return;
    const href=anchor.getAttribute('href');
    if(!href || href.startsWith('#'))return;
    event.preventDefault();
    let url;try{url=new URL(href,location.href);}catch{showToast('链接格式不正确');return;}
    if(!['http:','https:'].includes(url.protocol)){showToast('仅支持网页链接');return;}
    api('/open-external-url','POST',{url:url.href}).catch((error)=>showToast(error.message));
  };
  // 断开后自动重连（8 秒一次；关掉的标签不再重连；打开软件头 3 秒的批量连接不弹提示）
  const retryTimers = useRef({});
  const autoRetrying = useRef({});
  const identityDependents = useRef(new Map());
  const trustedEvents = useRef(new Map());
  const requestIdentity = (hostId) => window.dispatchEvent(new CustomEvent('shellpilot-ssh-identity', {detail:{hostId}}));
  useEffect(() => {
    const retry = (hostId) => {
      if (Date.now() - (trustedEvents.current.get(hostId) || 0) < 1000) return;
      trustedEvents.current.set(hostId, Date.now());
      const targets = new Set([hostId, ...(identityDependents.current.get(hostId) || [])]);
      identityDependents.current.delete(hostId);
      for (const session of termRef.current.filter((session) => targets.has(session.hostId))) {
        clearTimeout(retryTimers.current[session.id]);
        autoRetrying.current[session.id] = false;
        ws.send({type:'attach',sessionId:session.id,hostId:session.hostId});
      }
      for (const id of targets) window.dispatchEvent(new CustomEvent('shellpilot-ssh-reconnected',{detail:{hostId:id}}));
    };
    const offRequired = ws.on('ssh-host-key-required', (message) => {
      const id = message.key?.hostId;
      if (!id) return;
      const targets = identityDependents.current.get(id) || new Set();
      targets.add(message.retryHostId || id);
      identityDependents.current.set(id, targets);
    });
    const offTrusted = ws.on('ssh-host-key-trusted', (message) => retry(message.hostId));
    const localTrusted = (event) => retry(event.detail.hostId);
    window.addEventListener('shellpilot-ssh-identity-trusted', localTrusted);
    return () => { offRequired(); offTrusted(); window.removeEventListener('shellpilot-ssh-identity-trusted', localTrusted); };
  }, []);
  useEffect(() => ws.on('status', (m) => {
    if (!m.sessionId) return;
    setStatusBySession((prev) => ({ ...prev, [m.sessionId]: { state: m.state, message: m.message, os: m.os } }));
    const t = termRef.current.find((s) => s.id === m.sessionId);
    if (!t) return;
    if (m.state === 'host-key-required') {
      clearTimeout(retryTimers.current[m.sessionId]);
      autoRetrying.current[m.sessionId] = false;
      return;
    }
    if ((m.state === 'error' || m.state === 'closed')) {
      clearTimeout(retryTimers.current[m.sessionId]);
      retryTimers.current[m.sessionId] = setTimeout(() => {
        if (termRef.current.some((s) => s.id === m.sessionId)) {
          autoRetrying.current[m.sessionId] = true;
          ws.send({ type: 'attach', sessionId: m.sessionId, hostId: m.hostId });
        }
      }, 8000);
    }
    if (m.state === 'connected') {
      clearTimeout(retryTimers.current[m.sessionId]);
      autoRetrying.current[m.sessionId] = false;
      if (Date.now() - bootAt.current > 3000) showToast((m.reattached ? '✓ 已恢复会话 ' : '✓ 已连接 ') + t.title);
    } else if (m.state === 'error' && !autoRetrying.current[m.sessionId]) {
      if (Date.now() - bootAt.current > 3000) showToast('✗ ' + (m.message || '连接失败'));
    }
  }), []);

  // AI 请求执行命令 → 审批条在对话面板内展示；若面板被收起则自动展开
  useEffect(() => ws.on('tool-request', () => { setChatOpen(true); setMobilePage('chat'); }), []);

  // ---- 打开 / 关闭终端与监控（同一套逻辑） ----
  // 点机器 = 复用已有标签，没有才新建；＋按钮 / 拖机器进来 = 强制新开
  const makeTab = (list, hid) => {
    const h = hostsRef.current.find((x) => x.id === hid) || {};
    const count = list.filter((s) => s.hostId === hid).length;
    return { id: newSessionId(), hostId: hid, title: (h.name || '机器') + (count ? ' ·' + (count + 1) : ''), pinned: false };
  };

  const [pendingCwds, setPendingCwds] = useState({});

  const openTerminalAt = (hostId, dirPath) => {
    const list = termRef.current;
    const target = makeTab(list, hostId);
    setTermSessions([target, ...list]);
    const sid = target.id;
    if (dirPath) {
      setPendingCwds((prev) => ({ ...prev, [sid]: dirPath }));
    }
    setActiveTerm(sid);
    setView('work');
    setL1('terminal');
    scrollSubtabsStart();
  };

  const openTerminal = (hostId, forceNew = false) => {
    requestIdentity(hostId);
    const list = termRef.current;
    const existing = !forceNew && list.find((s) => s.hostId === hostId);
    if (existing) {
      setActiveTerm(existing.id);
    } else {
      const s = makeTab(list, hostId);
      setTermSessions([s, ...list]);
      setActiveTerm(s.id);
      scrollSubtabsStart();
    }
    setView('work');
    setL1('terminal');
  };

  const openMonitor = (hostId, forceNew = false) => {
    requestIdentity(hostId);
    const list = monRef.current;
    const existing = !forceNew && list.find((s) => s.hostId === hostId);
    if (existing) {
      setActiveMon(existing.id);
    } else {
      const s = makeTab(list, hostId);
      setMonSessions([s, ...list]);
      setActiveMon(s.id);
      scrollSubtabsStart();
    }
    setView('work');
    setL1('monitor');
  };

  const openFiles = (hostId, forceNew = false) => {
    requestIdentity(hostId);
    const list = fileRef.current;
    const existing = !forceNew && list.find((s) => s.hostId === hostId);
    if (existing) {
      setActiveFile(existing.id);
    } else {
      const s = makeTab(list, hostId);
      setFileSessions([s, ...list]);
      setActiveFile(s.id);
      scrollSubtabsStart();
    }
    setView('work');
    setL1('files');
  };

  const closeFile = (sid) => {
    try { localStorage.removeItem('shellpilot-fm-cwd-' + sid); } catch {}
    const list = fileRef.current;
    const idx = list.findIndex((s) => s.id === sid);
    const next = list.filter((s) => s.id !== sid);
    setFileSessions(next);
    if (activeFile === sid) setActiveFile(next[Math.min(idx, next.length - 1)]?.id || null);
  };

  const closeTerm = (sid) => {
    const list = termRef.current;
    const idx = list.findIndex((s) => s.id === sid);
    const closing = idx >= 0 ? list[idx] : null;
    const next = list.filter((s) => s.id !== sid);
    setTermSessions(next);
    setStatusBySession((prev) => {
      const cp = { ...prev };
      delete cp[sid];
      return cp;
    });
    if (activeTerm === sid) setActiveTerm(next[Math.min(idx, next.length - 1)]?.id || null);
    clearTimeout(retryTimers.current[sid]);
    ws.send({ type: 'detach', sessionId: sid, hostId: closing?.hostId || '' });
  };

  const closeMon = (sid) => {
    const list = monRef.current;
    const idx = list.findIndex((s) => s.id === sid);
    const next = list.filter((s) => s.id !== sid);
    setMonSessions(next);
    if (activeMon === sid) setActiveMon(next[Math.min(idx, next.length - 1)]?.id || null);
  };

  const delHost = async (h) => {
    if (!confirm(`确定删除「${h.name}」？（只删记录，不影响服务器）`)) return;
    await api('/hosts/' + h.id, 'DELETE').catch(() => {});
    ws.send({ type: 'close-host', hostId: h.id });
    termRef.current.filter((s) => s.hostId === h.id).forEach((s) => closeTerm(s.id));
    monRef.current.filter((s) => s.hostId === h.id).forEach((s) => closeMon(s.id));
    fileRef.current.filter((s) => s.hostId === h.id).forEach((s) => closeFile(s.id));
    loadHosts();
  };

  const activeTermSession = termSessions.find((s) => s.id === activeTerm);
  const activeMonSession = monSessions.find((s) => s.id === activeMon);
  const activeFileSession = fileSessions.find((s) => s.id === activeFile);
  const activeWorkHost = (l1 === 'terminal' ? activeTermSession : l1 === 'monitor' ? activeMonSession : l1 === 'files' ? activeFileSession : null)?.hostId;
  const connectionMap = {...probeMap};
  for (const session of termSessions) {
    const status = statusBySession[session.id];
    if (status?.state === 'connected') {
      connectionMap[session.hostId] = {...connectionMap[session.hostId], hostId:session.hostId, name:hosts.find((host)=>host.id===session.hostId)?.name, state:'online', error:null, terminalConnected:true};
    } else if (status?.state === 'host-key-required' && !connectionMap[session.hostId]?.terminalConnected) {
      connectionMap[session.hostId] = {...connectionMap[session.hostId], state:'host-key-required', error:status.message};
    }
  }

  const mobileWorkActive = !android || (!mobileChatOpen && !mobileSidebarOpen && !hostModal);
  const navigate = (next) => {
    setView(next);
    if (android) { setMobileSidebarOpen(false); setMobileChatOpen(false); }
  };
  useEffect(() => {
    const onMsg = (e) => {
      if (e.origin !== window.location.origin || !e.data || e.data.type !== 'omnipulse-open-ssh') return;
      const hid = String(e.data.hostId || '').trim();
      const name = String(e.data.hostName || '').trim();
      const target = hosts.find((h) => (hid && h.id === hid) || (name && h.name === name));
      if (target) {
        openTerminal(target.id);
      }
    };
    window.addEventListener('message', onMsg);
    return () => window.removeEventListener('message', onMsg);
  }, [hosts]);

  const openFromSidebar = (open) => (...args) => {
    open(...args);
    if (android) { setMobileSidebarOpen(false); setMobileChatOpen(false); }
  };

  const sidebarShown = android ? mobileSidebarOpen : sidebarOpen;
  const aiShown = android ? mobileChatOpen : chatOpen;
  const openSidebar = android ? () => setMobileSidebarOpen(true) : toggleSidebar;
  const toggleAI = () => android ? setMobileChatOpen((value) => !value) : setChatOpen((value) => !value);
  const showSideEntry = !sidebarShown;
  const showAIEntry = !aiShown && !storageError;

  return (
    <div id="app" className={android ? 'android-app' + (mobileSidebarOpen ? ' mobile-sidebar-open' : '') + (mobileChatOpen ? ' mobile-chat-open' : '') + (keyboardOpen ? ' keyboard-open' : '') : undefined} onClickCapture={openWebLink} onAuxClickCapture={openWebLink}>
      {android && (view !== 'work' || mobileChatOpen) && (
        <MobileHeader title={mobileChatOpen ? 'AI 助手' : 'ShellPilot'} serversOpen={mobileSidebarOpen}
          onServers={openSidebar} chatOpen={mobileChatOpen} onChat={toggleAI} showChat={!storageError} />
      )}
      {android && mobileSidebarOpen && <button className="mobile-scrim" aria-label="关闭侧栏" tabIndex={-1} onClick={() => setMobileSidebarOpen(false)} />}
      {(sidebarOpen || android) && (
        <>
          <Sidebar
            width={sideW}
            view={view} setView={navigate} onHide={android ? () => setMobileSidebarOpen(false) : toggleSidebar}
            mobile={android} mobileOpen={mobileSidebarOpen}
            hosts={hosts} probeMap={connectionMap} dataUnavailable={!!storageError}
            termHostIds={new Set([...termSessions.map((s) => s.hostId), ...monSessions.map((s) => s.hostId), ...fileSessions.map((s) => s.hostId)])}
            remoteUser={auth?.isRemoteSession ? auth.username : ''}
            onLogout={auth?.isRemoteSession ? onLogout : null}
            embeddedMode={!!auth?.embeddedMode}
            onOpenTerminal={openFromSidebar(openTerminal)}
            onOpenMonitor={openFromSidebar(openMonitor)}
            onOpenFiles={openFromSidebar(openFiles)}
            onAdd={() => setHostModal({})}
            onEdit={(h) => setHostModal(h)}
            onDelete={delHost}
            onCloseHost={(id) => {
              ws.send({ type: 'close-host', hostId: id });
              termRef.current.filter((s) => s.hostId === id).forEach((s) => {
                setStatusBySession((prev) => ({ ...prev, [s.id]: { state: 'closed', message: '已在侧栏断开' } }));
              });
            }}
          />
          {!android && <div className="drag-handle-v" onPointerDown={(e) => beginResize(e, 'side')} title="拖拽调整侧栏宽度" />}
        </>
      )}

      <div className="main" inert={android && mobileSidebarOpen ? '' : undefined}>
        {!android && view !== 'work' && <div className="page-fold-controls">
          {showSideEntry && <EdgeHandle panel="sidebar" expanded={false} placement="edge-corner-left" onClick={openSidebar} />}
          {showAIEntry && <EdgeHandle panel="ai" expanded={false} placement="edge-corner-right" onClick={toggleAI} />}
        </div>}

        {storageError ? <StorageIssue error={storageError} onRecovered={()=>{setStorageError('');loadHosts();window.dispatchEvent(new Event('shellpilot-hosts-changed'));}}/> : view === 'home' ? (
          <HomeView onOpenHost={openMonitor} onOpenIdentity={openFromSidebar(openTerminal)} connectionMap={connectionMap} />
        ) : view === 'work' ? (
          <>
            {/* 两端入口各留 8px，标签在剩余空间内滚动。 */}
            <div className={'tabbar fold-toolbar' + (showSideEntry ? ' has-side-entry' : '') + (showAIEntry ? ' has-ai-entry' : '')}>
              {showSideEntry && <EdgeHandle panel="sidebar" expanded={false} placement="edge-inline-left" onClick={openSidebar} />}
              <div className="tab-left">
                <div className="tabs" ref={l1TabsRef} title="长按拖动可调整顺序，第一位的为进入工作台时的默认页">
                  {l1Order.map((id) => {
                    const t = L1S.find((x) => x.id === id);
                    const n = id === 'terminal' ? termSessions.length : id === 'monitor' ? monSessions.length : id === 'files' ? fileSessions.length : 0;
                  return (
                  <button
                    key={id}
                    className={'tab' + (l1 === id ? ' on' : '') + (l1DragId === id ? ' dragging' : '')}
                    onMouseDown={startL1Drag(id)}
                    onClick={() => { if (!l1Suppress.current.isSuppressed()) setL1(id); }}
                  >
                    {t.label}{n > 0 ? ` (${n})` : ''}
                  </button>
                  );
                  })}
                </div>
              </div>
              {showAIEntry && <EdgeHandle panel="ai" expanded={false} placement="edge-inline-right" onClick={toggleAI} />}
            </div>

            {/* 二级标签条：终端 / 监控 / 文件同一套交互（新标签生成在最左侧、滚轮/按钮横向滑动、拖拽排序） */}
            {l1!=='workspace'&&<div
              className="subtabs-bar"
              onDragOver={(e) => {
                if (e.dataTransfer.types && Array.from(e.dataTransfer.types).includes('text/sp-host')) {
                  e.preventDefault();
                  e.dataTransfer.dropEffect = 'copy';
                  if (!dragOver) setDragOver(true);
                }
              }}
              onDragLeave={(e) => {
                if (!e.currentTarget.contains(e.relatedTarget) && !e.relatedTarget?.closest?.('.stage')) {
                  setDragOver(false);
                }
              }}
              onDrop={(e) => {
                if (!(e.dataTransfer.types && Array.from(e.dataTransfer.types).includes('text/sp-host'))) return;
                e.preventDefault();
                setDragOver(false);
                const hid = e.dataTransfer.getData('text/sp-host');
                if (!hid) return;
                if (l1 === 'monitor') openMonitor(hid, true);
                else if (l1 === 'files') openFiles(hid, true);
                else openTerminal(hid, true);
              }}
            >
              {subtabsScroll.left && (
                <button className="subtabs-scroll-btn" type="button" title="向左滚动标签" aria-label="向左滚动标签" onClick={() => scrollSubtabs(-220)}>‹</button>
              )}
              <div className="subtabs" ref={subtabsStripRef}>
                {l1 === 'terminal' ? (
                  <>
                    {termSessions.map((s) => {
                      const h = hosts.find((x) => x.id === s.hostId);
                      const st = statusBySession[s.id]?.state;
                      const dot = st === 'connected' ? 'green' : ['connecting','host-key-required'].includes(st) ? 'amber' : 'red';
                      return (
                        <div
                          key={s.id}
                          className={'subtab' + (activeTerm === s.id ? ' on' : '') + (termDragId === s.id ? ' dragging' : '')}
                          onMouseDown={startTermStripDrag(s.id)}
                          onClick={() => { if (!termSuppress.current.isSuppressed()) setActiveTerm(s.id); }}
                          onDoubleClick={() => {
                            // 双击标签 = 重连
                            showToast('正在重连 ' + s.title + ' …');
                            setStatusBySession((prev) => ({ ...prev, [s.id]: { state: 'connecting' } }));
                            ws.send({ type: 'attach', sessionId: s.id, hostId: s.hostId });
                          }}
                          title={(h ? `${s.title} (${h.username}@${h.host})\n` : `${s.title}\n`) + '双击重连'}
                        >
                          <span className={'dot ' + dot} /><span className="subtab-title" title={s.title}>{s.title}</span>
                          <button
                            className={'st-pin' + (s.pinned ? ' on' : '')}
                            title={s.pinned ? '取消固定（刷新后不再保留）' : '固定标签（刷新后自动恢复并连接）'}
                            onClick={(e) => { e.stopPropagation(); togglePin('term', s.id); }}
                          ><PinIcon size={11} filled={s.pinned} /></button>
                          <button className="st-close" title="关闭此终端" onClick={(e) => { e.stopPropagation(); closeTerm(s.id); }}>×</button>
                        </div>
                      );
                    })}
                    {termSessions.length === 0 && <span className="subtab-hint">点左侧一台机器开始，或把它拖到下面区域</span>}
                  </>
                ) : l1 === 'monitor' ? (
                  <>
                    {monSessions.map((s) => {
                      const h = hosts.find((x) => x.id === s.hostId);
                      const ps = (connectionMap[s.hostId] || {}).state;
                      const dot = ps === 'online' ? 'green' : ps === 'connecting' ? 'amber' : 'red';
                      return (
                        <div
                          key={s.id}
                          className={'subtab' + (activeMon === s.id ? ' on' : '') + (monDragId === s.id ? ' dragging' : '')}
                          onMouseDown={startMonStripDrag(s.id)}
                          onClick={() => { if (!monSuppress.current.isSuppressed()) setActiveMon(s.id); }}
                          onDoubleClick={() => { showToast('正在刷新 ' + s.title + ' …'); ws.send({ type: 'metrics-sub', hostId: s.hostId }); }}
                          title={(h ? `${s.title} (${h.username}@${h.host})\n` : `${s.title}\n`) + '双击刷新数据'}
                        >
                          <span className={'dot ' + dot} /><span className="subtab-title" title={s.title}>{s.title}</span>
                          <button
                            className={'st-pin' + (s.pinned ? ' on' : '')}
                            title={s.pinned ? '取消固定（刷新后不再保留）' : '固定标签（刷新后自动恢复）'}
                            onClick={(e) => { e.stopPropagation(); togglePin('mon', s.id); }}
                          ><PinIcon size={11} filled={s.pinned} /></button>
                          <button className="st-close" title="关闭此页" onClick={(e) => { e.stopPropagation(); closeMon(s.id); }}>×</button>
                        </div>
                      );
                    })}
                    {monSessions.length === 0 && <span className="subtab-hint">点左侧机器的「监控」，或把它拖到下面区域</span>}
                  </>
                ) : (
                  <>
                    {fileSessions.map((s) => {
                      const h = hosts.find((x) => x.id === s.hostId);
                      const ps = (connectionMap[s.hostId] || {}).state;
                      const dot = ps === 'online' ? 'green' : ps === 'connecting' ? 'amber' : 'red';
                      return (
                        <div
                          key={s.id}
                          className={'subtab' + (activeFile === s.id ? ' on' : '') + (fileDragId === s.id ? ' dragging' : '')}
                          onMouseDown={startFileStripDrag(s.id)}
                          onClick={() => { if (!fileSuppress.current.isSuppressed()) setActiveFile(s.id); }}
                          title={(h ? `${s.title} (${h.username}@${h.host})\n` : `${s.title}\n`) + '点击打开'}
                        >
                          <span className={'dot ' + dot} /><span className="subtab-title" title={s.title}>{s.title}</span>
                          <button
                            className={'st-pin' + (s.pinned ? ' on' : '')}
                            title={s.pinned ? '取消固定（刷新后不再保留）' : '固定标签（刷新后自动恢复）'}
                            onClick={(e) => { e.stopPropagation(); togglePin('files', s.id); }}
                          ><PinIcon size={11} filled={s.pinned} /></button>
                          <button className="st-close" title="关闭此页" onClick={(e) => { e.stopPropagation(); closeFile(s.id); }}>×</button>
                        </div>
                      );
                    })}
                    {fileSessions.length === 0 && <span className="subtab-hint">点左侧机器的「文件」，或把它拖到下面区域</span>}
                  </>
                )}
              </div>
              {subtabsScroll.right && (
                <button className="subtabs-scroll-btn" type="button" title="向右滚动标签" aria-label="向右滚动标签" onClick={() => scrollSubtabs(220)}>›</button>
              )}
            </div>}

            <div className="work">
              <div
                className={'stage' + (dragOver ? ' drop-ok' : '')}
                onDragOver={(e) => {
                  if (l1!=='workspace'&&e.dataTransfer.types && Array.from(e.dataTransfer.types).includes('text/sp-host')) {
                    e.preventDefault();
                    e.dataTransfer.dropEffect = 'copy';
                    if (!dragOver) setDragOver(true);
                  }
                }}
                onDragLeave={(e) => {
                  if (!e.currentTarget.contains(e.relatedTarget) && !e.relatedTarget?.closest?.('.subtabs-bar')) {
                    setDragOver(false);
                  }
                }}
                onDrop={(e) => {
                  if (l1==='workspace') return;
                  if (!(e.dataTransfer.types && Array.from(e.dataTransfer.types).includes('text/sp-host'))) return;
                  e.preventDefault();
                  setDragOver(false);
                  const hid = e.dataTransfer.getData('text/sp-host');
                  if (!hid) return;
                  // 拖到哪个页就开哪个：终端 = 新开终端；监控 = 新开监控；文件管理 = 新开文件管理
                  if (l1 === 'monitor') openMonitor(hid, true);
                  else if (l1 === 'files') openFiles(hid, true);
                  else openTerminal(hid, true);
                }}
              >
                {dragOver && (
                  <div className="drop-hint">
                    {l1 === 'monitor' ? '松手为这台机器新开一个监控' : l1 === 'files' ? '松手打开这台机器的文件管理' : '松手为这台机器新开一个终端'}
                  </div>
                )}
                <HostIdentityPrompt hostId={activeWorkHost} hosts={hosts} />
                <div className="stage-content">
                {(workspaceOpened||l1==='workspace')&&<div className={'stage-pane'+(l1==='workspace'?' show':'')}><WorkspacePanel fullPage active={l1==='workspace'&&mobileWorkActive} keyboardOpen={keyboardOpen}/></div>}
                {l1 === 'terminal' && termSessions.map((s) => (
                  <div key={s.id} className={'stage-pane' + (activeTerm === s.id ? ' show' : '')}>
                    <TerminalView
                      session={s}
                      host={hosts.find((x) => x.id === s.hostId)}
                      active={activeTerm === s.id && mobileWorkActive}
                      mobile={android} keyboardOpen={keyboardOpen}
                      onToast={showToast}
                      pendingCwd={pendingCwds[s.id]}
                      onClearPendingCwd={() => setPendingCwds((prev) => {
                        if (!prev[s.id]) return prev;
                        const cp = { ...prev };
                        delete cp[s.id];
                        return cp;
                      })}
                    />
                  </div>
                ))}
                {l1 === 'terminal' && termSessions.length === 0 && (
                  <div className="stage-pane show"><div className="empty-center">点左侧一台机器开始，或把它拖到这里新开终端</div></div>
                )}
                {l1 === 'monitor' && monSessions.map((s) => (
                  <div key={s.id} className={'stage-pane' + (activeMon === s.id ? ' show' : '')}>
                    <MonitorView hostId={s.hostId} active={activeMon === s.id && mobileWorkActive} connection={connectionMap[s.hostId]} />
                  </div>
                ))}
                {l1 === 'monitor' && monSessions.length === 0 && (
                  <div className="stage-pane show"><div className="empty-center">点左侧机器上的「监控」图标，或把机器拖到这里</div></div>
                )}
                {l1 === 'files' && fileSessions.map((s) => (
                  <div key={s.id} className={'stage-pane' + (activeFile === s.id ? ' show' : '')}>
                    <FileManager session={s} active={activeFile === s.id && mobileWorkActive} hosts={hosts} onOpenTerminalAt={openTerminalAt} />
                  </div>
                ))}
                {l1 === 'files' && fileSessions.length === 0 && (
                  <div className="stage-pane show"><div className="empty-center">点左侧机器上的「文件」图标，或把机器拖到这里</div></div>
                )}
                </div>
              </div>
            </div>
          </>
        ) : (
          <SettingsView auth={auth} onLogout={onLogout} />
        )}
      </div>

      {/* AI 对话：所有页面都挂右侧（总览 / 工作台 / 配置） */}
      {(chatOpen || android) && !storageError && (
        <>
          {!android && <div className="drag-handle-v" onPointerDown={(e) => beginResize(e, 'chat')} title="拖拽调整 AI 宽度" />}
          <ChatPanel hosts={hosts} hostsLoaded={hostsLoaded} probeMap={connectionMap} width={chatW} onOpenSettings={() => navigate('settings')}
            inert={android && mobileSidebarOpen ? '' : undefined} onCollapse={android ? undefined : () => setChatOpen(false)}
            active={android ? mobileChatOpen && !mobileSidebarOpen : chatOpen} keyboardOpen={keyboardOpen} />
        </>
      )}

      {hostModal && (
        <HostModal
          host={hostModal.id ? hostModal : null}
          hosts={hosts}
          onClose={() => setHostModal(null)}
          onSaved={() => { setHostModal(null); loadHosts(); }}
        />
      )}

      {toast && <div className="toast">{toast}</div>}
    </div>
  );
}
