import React, { useEffect, useMemo, useRef, useState } from 'react';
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
import { PinIcon, PanelLeftIcon, PanelRightIcon } from './icons.jsx';
import { useAndroidViewport } from './android.js';
import usePanelLayout from './usePanelLayout.js';
import { MobileHeader } from './components/MobileHeader.jsx';
import FileManager from './components/FileManager.jsx';
import HostIdentityPrompt from './components/HostIdentityPrompt.jsx';
import WorkspacePanel from './components/WorkspacePanel.jsx';

// 工作台一级标签：终端 / 性能监控 / 文件管理 / 工作区；二级标签是机器（多开、×关闭、图钉固定、拖拽排序）
const L1S = [
  { id: 'terminal', label: '终端', mobileLabel: '终端' },
  { id: 'monitor', label: '性能监控', mobileLabel: '监控' },
  { id: 'files', label: '文件管理', mobileLabel: '文件' },
  { id: 'workspace', label: '📁 工作区', mobileLabel: '工作区' },
];

const newSessionId = () => 's_' + Date.now().toString(36) + Math.random().toString(36).slice(2, 8);

const PINNED_TERM_KEY = 'omnipulse-ssh-pinned-term';
const PINNED_MON_KEY = 'omnipulse-ssh-pinned-mon';
const PINNED_FILE_KEY = 'omnipulse-ssh-pinned-file';
const SESS_TERM_KEY = 'omnipulse-ssh-sess-term';
const SESS_MON_KEY = 'omnipulse-ssh-sess-mon';
const SESS_FILE_KEY = 'omnipulse-ssh-sess-file';
const ACTIVE_TERM_KEY = 'omnipulse-ssh-active-term';
const ACTIVE_MON_KEY = 'omnipulse-ssh-active-mon';
const ACTIVE_FILE_KEY = 'omnipulse-ssh-active-file';

const loadSessions = (sessKey, pinnedKey) => {
  try {
    const rawSess =
      sessionStorage.getItem(sessKey) ||
      localStorage.getItem(sessKey) ||
      localStorage.getItem(pinnedKey) ||
      '[]';
    const arr = JSON.parse(rawSess);
    return Array.isArray(arr) ? arr.filter((t) => t && t.id && t.hostId) : [];
  } catch {
    return [];
  }
};

const loadActiveId = (activeKey, list) => {
  try {
    const saved = sessionStorage.getItem(activeKey) || localStorage.getItem(activeKey);
    if (saved && list.some((s) => s.id === saved)) return saved;
  } catch {}
  return list[0]?.id || null;
};

export default function App({ controller = null, initialView = '', onViewChange = null }) {
  useEffect(() => {
    ws.start();
    const onAuthReq = () => ws.stop();
    window.addEventListener('omnipulse-ssh-auth-required', onAuthReq);
    return () => {
      window.removeEventListener('omnipulse-ssh-auth-required', onAuthReq);
      ws.stop();
    };
  }, []);

  return <Workbench controller={controller} initialView={initialView} onViewChange={onViewChange} />;
}

function Workbench({ controller, initialView, onViewChange }) {
  const { android, keyboardOpen } = useAndroidViewport();
  const rootRef = useRef(null);
  const [mobileSidebarOpen, setMobileSidebarOpen] = useState(false);
  const [mobileChatOpen, setMobileChatOpen] = useState(false);

  useEffect(() => {
    if (!android || !mobileSidebarOpen) return;
    const close = (event) => {
      if (event.key === 'Escape') {
        event.preventDefault();
        setMobileSidebarOpen(false);
      }
    };
    window.addEventListener('keydown', close);
    return () => window.removeEventListener('keydown', close);
  }, [android, mobileSidebarOpen]);

  const [hosts, setHosts] = useState([]);
  const [hostsLoaded, setHostsLoaded] = useState(false);
  const [storageError, setStorageError] = useState('');
  useEffect(() => {
    const failed = (event) => setStorageError(event.detail);
    window.addEventListener('omnipulse-ssh-storage-error', failed);
    api('/storage/status').then((status) => { if (status.error) setStorageError(status.error); }).catch(() => {});
    const off = ws.on('storage-error', (m) => setStorageError(m.error));
    return () => {
      window.removeEventListener('omnipulse-ssh-storage-error', failed);
      off();
    };
  }, []);

  const [probeMap, setProbeMap] = useState({});
  const [statusBySession, setStatusBySession] = useState({});
  const [view, setView] = useState(() => {
    if (initialView && ['home', 'work', 'settings'].includes(initialView)) return initialView;
    const saved = localStorage.getItem('omnipulse-ssh-last-view');
    if (['home', 'work', 'settings'].includes(saved)) return saved;
    return 'work';
  });
  const viewRef = useRef(view);
  viewRef.current = view;
  useEffect(() => {
    try { localStorage.setItem('omnipulse-ssh-last-view', view); } catch {}
    if (typeof onViewChange === 'function') onViewChange(view);
  }, [view]);

  const [l1, setL1] = useState(() => {
    const saved = localStorage.getItem('omnipulse-ssh-l1');
    return L1S.some((t) => t.id === saved) ? saved : loadOrder('omnipulse-ssh-tab-order', L1S.map((t) => t.id))[0];
  });
  useEffect(() => { try { localStorage.setItem('omnipulse-ssh-l1', l1); } catch {} }, [l1]);

  const [workspaceOpened, setWorkspaceOpened] = useState(l1 === 'workspace');
  useEffect(() => { if (l1 === 'workspace') setWorkspaceOpened(true); }, [l1]);

  const [l1Order, setL1Order] = useState(() => loadOrder('omnipulse-ssh-tab-order', L1S.map((t) => t.id)));
  const l1OrderRef = useRef(l1Order);
  const l1TabsRef = useRef(null);
  const [l1DragId, setL1DragId] = useState(null);
  const l1Suppress = useRef(makeClickSuppressor());

  const setL1OrderBoth = (o) => {
    l1OrderRef.current = o;
    setL1Order(o);
    try { localStorage.setItem('omnipulse-ssh-tab-order', JSON.stringify(o)); } catch {}
  };

  const startL1Drag = createSortable({
    getOrder: () => l1OrderRef.current,
    setOrder: setL1OrderBoth,
    containerRef: l1TabsRef,
    itemSelector: '.tab',
    onDragStart: (id) => setL1DragId(id),
    onDragEnd: (dragged) => { setL1DragId(null); if (dragged) l1Suppress.current.suppress(); },
  });

  const [chatOpen, setChatOpen] = useState(() => localStorage.getItem('omnipulse-ssh-chat-open') !== 'hidden');
  useEffect(() => {
    try { localStorage.setItem('omnipulse-ssh-chat-open', chatOpen ? 'open' : 'hidden'); } catch {}
  }, [chatOpen]);
  const [hostModal, setHostModal] = useState(null);

  const [termSessions, setTermSessions] = useState(() => loadSessions(SESS_TERM_KEY, PINNED_TERM_KEY));
  const [activeTerm, setActiveTerm] = useState(() => loadActiveId(ACTIVE_TERM_KEY, loadSessions(SESS_TERM_KEY, PINNED_TERM_KEY)));
  const [monSessions, setMonSessions] = useState(() => loadSessions(SESS_MON_KEY, PINNED_MON_KEY));
  const [activeMon, setActiveMon] = useState(() => loadActiveId(ACTIVE_MON_KEY, loadSessions(SESS_MON_KEY, PINNED_MON_KEY)));
  const [fileSessions, setFileSessions] = useState(() => loadSessions(SESS_FILE_KEY, PINNED_FILE_KEY));
  const [activeFile, setActiveFile] = useState(() => loadActiveId(ACTIVE_FILE_KEY, loadSessions(SESS_FILE_KEY, PINNED_FILE_KEY)));
  const [pendingFilePaths, setPendingFilePaths] = useState({}); // sessionId -> dirPath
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
  const [toast, setToast] = useState(null);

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

  // 二级标签条拖拽排序与横向滚动（完整保留）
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
    onDragEnd: (dragged) => { setTermDragId(null); if (dragged) termSuppress.current.suppress(); },
  });

  const startMonStripDrag = createSortable({
    getOrder: () => monRef.current.map((s) => s.id),
    setOrder: (o) => setMonSessions(o.map((id) => monRef.current.find((s) => s.id === id)).filter(Boolean)),
    containerRef: subtabsStripRef,
    itemSelector: '.subtab',
    onDragStart: (id) => setMonDragId(id),
    onDragEnd: (dragged) => { setMonDragId(null); if (dragged) monSuppress.current.suppress(); },
  });

  const startFileStripDrag = createSortable({
    getOrder: () => fileRef.current.map((s) => s.id),
    setOrder: (o) => setFileSessions(o.map((id) => fileRef.current.find((s) => s.id === id)).filter(Boolean)),
    containerRef: subtabsStripRef,
    itemSelector: '.subtab',
    onDragStart: (id) => setFileDragId(id),
    onDragEnd: (dragged) => { setFileDragId(null); if (dragged) fileSuppress.current.suppress(); },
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

  const [sidebarOpen, setSidebarOpen] = useState(() => localStorage.getItem('omnipulse-ssh-sidebar') !== 'hidden');
  const toggleSidebar = () => setSidebarOpen((v) => {
    try { localStorage.setItem('omnipulse-ssh-sidebar', v ? 'hidden' : 'open'); } catch {}
    return !v;
  });
  const { sideW, chatW, beginResize } = usePanelLayout({ android, sidebarOpen, chatOpen: chatOpen && !storageError, rootRef });

  const loadProbes = () => api('/probe').then((list) => {
    if (!Array.isArray(list)) return;
    const next = {};
    for (const m of list) {
      if (!m || !m.hostId) continue;
      next[m.hostId] = { hostId: m.hostId, name: m.name || '', state: m.state || 'idle', error: m.error || null };
    }
    setProbeMap(next);
  }).catch(() => {});

  const loadHosts = () => api('/hosts').then((list) => {
    const arr = Array.isArray(list) ? list : [];
    setHosts(arr);
    setHostsLoaded(true);
    const validIds = new Set(arr.map((h) => h.id));
    setProbeMap((prev) => {
      let dirty = false;
      for (const k of Object.keys(prev)) {
        if (!validIds.has(k)) { dirty = true; break; }
      }
      if (!dirty) return prev;
      const next = {};
      for (const [k, v] of Object.entries(prev)) {
        if (validIds.has(k)) next[k] = v;
      }
      return next;
    });
    return arr;
  }).catch(() => {});

  const refreshWorkbenchData = () => {
    window.dispatchEvent(new Event('omnipulse-ssh-refresh'));
    return Promise.all([loadHosts(), loadProbes()]);
  };

  useEffect(() => { loadHosts(); }, []);
  useEffect(() => ws.on('hosts-changed', () => { loadHosts(); loadProbes(); }), []);
  useEffect(() => ws.on('_open', () => { loadHosts(); loadProbes(); }), []);

  useEffect(() => {
    const reload = () => { loadHosts(); loadProbes(); };
    window.addEventListener('omnipulse-ssh-hosts-changed', reload);
    return () => window.removeEventListener('omnipulse-ssh-hosts-changed', reload);
  }, []);

  useEffect(() => {
    const applyProbes = (items) => {
      if (!Array.isArray(items) || !items.length) return;
      setProbeMap((prev) => {
        let next = null;
        for (const m of items) {
          if (!m || !m.hostId) continue;
          const state = m.state || 'idle';
          const error = m.error || null;
          const name = m.name || '';
          const cur = prev[m.hostId];
          if (cur && cur.state === state && cur.error === error && cur.name === name) continue;
          if (!next) next = { ...prev };
          next[m.hostId] = { hostId: m.hostId, name, state, error };
        }
        return next || prev;
      });
    };
    loadProbes();
    const offSingle = ws.on('probe', (m) => applyProbes([m]));
    const offBatch = ws.on('probe-batch', (m) => applyProbes(m?.items));
    return () => {
      offSingle();
      offBatch();
    };
  }, []);

  const toastTimer = useRef(null);
  const lastToast = useRef({ text: '', ts: 0 });
  const showToast = (text) => {
    const now = Date.now();
    if (lastToast.current.text === text && now - lastToast.current.ts < 15000) return;
    lastToast.current = { text, ts: now };
    setToast(text);
    clearTimeout(toastTimer.current);
    toastTimer.current = setTimeout(() => setToast(null), 2400);
  };

  const retryTimers = useRef({});
  const autoRetrying = useRef({});
  const identityDependents = useRef(new Map());
  const trustedEvents = useRef(new Map());
  const requestIdentity = (hostId) => window.dispatchEvent(new CustomEvent('omnipulse-ssh-identity', { detail: { hostId } }));

  useEffect(() => {
    const retry = (hostId) => {
      if (Date.now() - (trustedEvents.current.get(hostId) || 0) < 1000) return;
      trustedEvents.current.set(hostId, Date.now());
      const targets = new Set([hostId, ...(identityDependents.current.get(hostId) || [])]);
      identityDependents.current.delete(hostId);
      for (const session of termRef.current.filter((session) => targets.has(session.hostId))) {
        clearTimeout(retryTimers.current[session.id]);
        autoRetrying.current[session.id] = false;
        ws.send({ type: 'attach', sessionId: session.id, hostId: session.hostId });
      }
      for (const id of targets) window.dispatchEvent(new CustomEvent('omnipulse-ssh-reconnected', { detail: { hostId: id } }));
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
    window.addEventListener('omnipulse-ssh-identity-trusted', localTrusted);
    return () => {
      offRequired();
      offTrusted();
      window.removeEventListener('omnipulse-ssh-identity-trusted', localTrusted);
    };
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
    if (m.state === 'error' || m.state === 'closed') {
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

  useEffect(() => ws.on('tool-request', () => { setChatOpen(true); if (android) setMobileChatOpen(true); }), [android]);
  useEffect(() => {
    const onAttach = (ev) => {
      const items = Array.isArray(ev?.detail) ? ev.detail : [];
      if (!items.length) return;
      setChatOpen(true);
      if (android) setMobileChatOpen(true);
      showToast(`已将 ${items.length} 个工作区项目加入 AI 对话`);
    };
    window.addEventListener('omnipulse-ssh-chat-attach', onAttach);
    return () => window.removeEventListener('omnipulse-ssh-chat-attach', onAttach);
  }, [android]);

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

  const openFiles = (hostId, forceNew = false, targetDir = '') => {
    requestIdentity(hostId);
    const list = fileRef.current;
    const existing = !forceNew && list.find((s) => s.hostId === hostId);
    let sid = '';
    if (existing) {
      sid = existing.id;
      setActiveFile(existing.id);
    } else {
      const s = makeTab(list, hostId);
      sid = s.id;
      setFileSessions([s, ...list]);
      setActiveFile(s.id);
      scrollSubtabsStart();
    }
    if (targetDir && sid) {
      setPendingFilePaths((prev) => ({ ...prev, [sid]: targetDir }));
    }
    setView('work');
    setL1('files');
  };

  // Expose native controller bridge to OmniPulse shell & Drive Shelf
  useEffect(() => {
    const resolveHost = (hid, name) => {
      const list = hostsRef.current;
      return list.find((h) => (hid && (h.id === hid || h.managedNodeId === hid)) || (name && h.name === name));
    };
    const bridge = {
      setView: (v) => {
        if (['home', 'work', 'settings'].includes(v)) setView(v);
      },
      openTerminal: (hid, name) => {
        const target = resolveHost(hid, name);
        if (target) openTerminal(target.id);
        else if (hid) openTerminal(hid);
      },
      openFiles: (hid, dirPath) => {
        const target = resolveHost(hid, '');
        openFiles(target ? target.id : hid, false, dirPath || '/');
      },
      refresh: () => refreshWorkbenchData(),
    };
    controller?._register(bridge);

    const onOpenFilesEvt = (e) => {
      const d = e.detail || {};
      if (d.hostId) bridge.openFiles(d.hostId, d.dirPath || '/');
    };
    window.addEventListener('omnipulse-open-ssh-files', onOpenFilesEvt);
    return () => window.removeEventListener('omnipulse-open-ssh-files', onOpenFilesEvt);
  }, [controller]);

  const closeFile = (sid) => {
    try { localStorage.removeItem('omnipulse-ssh-fm-cwd-' + sid); } catch {}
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

  const connectionMap = useMemo(() => {
    const map = { ...probeMap };
    for (const session of termSessions) {
      const status = statusBySession[session.id];
      if (status?.state === 'connected') {
        map[session.hostId] = {
          ...map[session.hostId],
          hostId: session.hostId,
          name: hosts.find((host) => host.id === session.hostId)?.name,
          state: 'online',
          error: null,
          terminalConnected: true,
        };
      } else if (status?.state === 'host-key-required' && !map[session.hostId]?.terminalConnected) {
        map[session.hostId] = { ...map[session.hostId], state: 'host-key-required', error: status.message };
      }
    }
    return map;
  }, [probeMap, termSessions, statusBySession, hosts]);

  const termHostIds = useMemo(
    () => new Set([...termSessions.map((s) => s.hostId), ...monSessions.map((s) => s.hostId), ...fileSessions.map((s) => s.hostId)]),
    [termSessions, monSessions, fileSessions]
  );

  const mobileWorkActive = !android || (!mobileChatOpen && !mobileSidebarOpen && !hostModal);
  const navigate = (next) => {
    setView(next);
    if (android) {
      setMobileSidebarOpen(false);
      setMobileChatOpen(false);
    }
  };

  const openFromSidebar = (open) => (...args) => {
    open(...args);
    if (android) {
      setMobileSidebarOpen(false);
      setMobileChatOpen(false);
    }
  };

  const sidebarShown = android ? mobileSidebarOpen : sidebarOpen;
  const aiShown = android ? mobileChatOpen : chatOpen;
  const openSidebar = android ? () => setMobileSidebarOpen(true) : toggleSidebar;
  const toggleAI = () => (android ? setMobileChatOpen((value) => !value) : setChatOpen((value) => !value));
  const showSideEntry = !sidebarShown;
  const showAIEntry = !aiShown && !storageError;
  const isHostTransfer = (dt) => dt?.types && Array.from(dt.types).includes('text/op-ssh-host');

  return (
    <div
      id="app"
      ref={rootRef}
      className={android ? 'android-app' + (mobileSidebarOpen ? ' mobile-sidebar-open' : '') + (mobileChatOpen ? ' mobile-chat-open' : '') + (keyboardOpen ? ' keyboard-open' : '') : undefined}
    >
      {android && (view !== 'work' || mobileChatOpen) && (
        <MobileHeader
          title={mobileChatOpen ? 'AI 助手' : view === 'home' ? '机器总览' : view === 'settings' ? '配置与密钥' : 'SSH 工作台'}
          hostCount={hosts.length}
          serversOpen={mobileSidebarOpen}
          onServers={openSidebar}
          chatOpen={mobileChatOpen}
          onChat={toggleAI}
          showChat={!storageError}
        />
      )}
      {android && mobileSidebarOpen && (
        <button className="mobile-scrim" aria-label="关闭侧栏" tabIndex={-1} onClick={() => setMobileSidebarOpen(false)} />
      )}
      {(sidebarOpen || android) && (
        <>
          <Sidebar
            width={sideW}
            view={view}
            setView={navigate}
            onHide={android ? () => setMobileSidebarOpen(false) : toggleSidebar}
            mobile={android}
            mobileOpen={mobileSidebarOpen}
            hosts={hosts}
            probeMap={connectionMap}
            dataUnavailable={!!storageError}
            termHostIds={termHostIds}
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
        {!android && view !== 'work' && (showSideEntry || showAIEntry) && (
          <div className="desktop-page-bar">
            {showSideEntry ? (
              <button
                type="button"
                className="mob-wb-btn mob-wb-servers"
                aria-label="展开 SSH 机器列表"
                aria-expanded={false}
                aria-controls="sidebar-panel"
                onClick={openSidebar}
                title="展开左侧机器列表"
              >
                <PanelLeftIcon size={13} />
                <span>机器</span>
                {hosts.length > 0 && <span className="mob-wb-cnt">{hosts.length}</span>}
              </button>
            ) : <span />}
            {showAIEntry ? (
              <button
                type="button"
                className="mob-wb-btn mob-wb-ai"
                aria-label="展开 AI 助手"
                aria-expanded={false}
                aria-controls="ai-panel"
                onClick={toggleAI}
                title="展开右侧 AI 助手"
              >
                <PanelRightIcon size={13} />
                <span>AI</span>
              </button>
            ) : <span />}
          </div>
        )}

        {storageError ? (
          <StorageIssue
            error={storageError}
            onRecovered={() => {
              setStorageError('');
              loadHosts();
              window.dispatchEvent(new Event('omnipulse-ssh-hosts-changed'));
            }}
          />
        ) : view === 'home' ? (
          <HomeView
            hosts={hosts}
            hostsLoaded={hostsLoaded}
            onOpenHost={openMonitor}
            onOpenIdentity={openFromSidebar(openTerminal)}
            connectionMap={connectionMap}
          />
        ) : view === 'work' ? (
          <>
            <div className={'tabbar wb-toolbar' + (android ? ' mobile-toolbar' : ' desktop-toolbar')}>
              {showSideEntry && (
                <button
                  type="button"
                  className="mob-wb-btn mob-wb-servers"
                  aria-label="展开 SSH 机器与导航"
                  aria-expanded={false}
                  aria-controls="sidebar-panel"
                  onClick={openSidebar}
                  title="展开左侧机器列表"
                >
                  <PanelLeftIcon size={13} />
                  <span>机器</span>
                  {hosts.length > 0 && <span className="mob-wb-cnt">{hosts.length}</span>}
                </button>
              )}
              <div className="tab-left">
                <div className="tabs" ref={l1TabsRef} title="长按拖动可调整顺序，第一位的为进入工作台时的默认页">
                  {l1Order.map((id) => {
                    const t = L1S.find((x) => x.id === id);
                    if (!t) return null;
                    const n = id === 'terminal' ? termSessions.length : id === 'monitor' ? monSessions.length : id === 'files' ? fileSessions.length : 0;
                    const lbl = android ? t.mobileLabel : t.label;
                    return (
                      <button
                        key={id}
                        className={'tab' + (l1 === id ? ' on' : '') + (l1DragId === id ? ' dragging' : '')}
                        onMouseDown={android ? undefined : startL1Drag(id)}
                        onClick={() => { if (!l1Suppress.current.isSuppressed()) setL1(id); }}
                      >
                        {lbl}{n > 0 ? (android ? `(${n})` : ` (${n})`) : ''}
                      </button>
                    );
                  })}
                </div>
              </div>
              {showAIEntry && (
                <button
                  type="button"
                  className="mob-wb-btn mob-wb-ai"
                  aria-label="打开 AI 助手"
                  aria-expanded={false}
                  aria-controls="ai-panel"
                  onClick={toggleAI}
                  title="展开右侧 AI 助手"
                >
                  <PanelRightIcon size={13} />
                  <span>AI</span>
                </button>
              )}
            </div>

            {l1 !== 'workspace' && (
              <div
                className="subtabs-bar"
                onDragOver={(e) => {
                  if (isHostTransfer(e.dataTransfer)) {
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
                  if (!isHostTransfer(e.dataTransfer)) return;
                  e.preventDefault();
                  setDragOver(false);
                  const hid = e.dataTransfer.getData('text/op-ssh-host');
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
                        const dot = st === 'connected' ? 'green' : ['connecting', 'host-key-required'].includes(st) ? 'amber' : 'red';
                        return (
                          <div
                            key={s.id}
                            className={'subtab' + (activeTerm === s.id ? ' on' : '') + (termDragId === s.id ? ' dragging' : '')}
                            onMouseDown={startTermStripDrag(s.id)}
                            onClick={() => { if (!termSuppress.current.isSuppressed()) setActiveTerm(s.id); }}
                            onDoubleClick={() => {
                              showToast('正在重连 ' + s.title + ' …');
                              setStatusBySession((prev) => ({ ...prev, [s.id]: { state: 'connecting' } }));
                              ws.send({ type: 'attach', sessionId: s.id, hostId: s.hostId });
                            }}
                            title={(h ? `${s.title} (${h.username}@${h.host})\n` : `${s.title}\n`) + '双击重连 · 拖动排序'}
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
                      {termSessions.length === 0 && <span className="subtab-hint">{android ? '点左上角「☰ 机器」选择一台服务器' : '点左侧一台机器开始，或把它拖到下面区域'}</span>}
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
                            title={(h ? `${s.title} (${h.username}@${h.host})\n` : `${s.title}\n`) + '双击刷新数据 · 拖动排序'}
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
                      {monSessions.length === 0 && <span className="subtab-hint">{android ? '点左上角「☰ 机器」展开后选「监控」' : '点左侧机器的「监控」，或把它拖到下面区域'}</span>}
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
                            title={(h ? `${s.title} (${h.username}@${h.host})\n` : `${s.title}\n`) + '点击打开 · 拖动排序'}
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
                      {fileSessions.length === 0 && <span className="subtab-hint">{android ? '点左上角「☰ 机器」展开后选「文件」' : '点左侧机器的「文件」，或把它拖到下面区域'}</span>}
                    </>
                  )}
                </div>
                {subtabsScroll.right && (
                  <button className="subtabs-scroll-btn" type="button" title="向右滚动标签" aria-label="向右滚动标签" onClick={() => scrollSubtabs(220)}>›</button>
                )}
              </div>
            )}

            <div className="work">
              <div
                className={'stage' + (dragOver ? ' drop-ok' : '')}
                onDragOver={(e) => {
                  if (l1 !== 'workspace' && isHostTransfer(e.dataTransfer)) {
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
                  if (l1 === 'workspace' || !isHostTransfer(e.dataTransfer)) return;
                  e.preventDefault();
                  setDragOver(false);
                  const hid = e.dataTransfer.getData('text/op-ssh-host');
                  if (!hid) return;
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
                  {(workspaceOpened || l1 === 'workspace') && (
                    <div className={'stage-pane' + (l1 === 'workspace' ? ' show' : '')}>
                      <WorkspacePanel fullPage active={l1 === 'workspace' && mobileWorkActive} mobile={android} keyboardOpen={keyboardOpen} />
                    </div>
                  )}
                  {l1 === 'terminal' && termSessions.map((s) => (
                    <div key={s.id} className={'stage-pane' + (activeTerm === s.id ? ' show' : '')}>
                      <TerminalView
                        session={s}
                        host={hosts.find((x) => x.id === s.hostId)}
                        active={activeTerm === s.id && mobileWorkActive}
                        mobile={android}
                        keyboardOpen={keyboardOpen}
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
                    <div className="stage-pane show">
                      {android ? (
                        <div className="empty-center mobile-empty-center">
                          <div className="mobile-empty-title">还没有打开的 SSH 终端</div>
                          <div className="mobile-empty-desc">点击下方按钮或左上角「☰ 机器」选择服务器开始</div>
                          <button type="button" className="btn primary mobile-empty-cta" onClick={openSidebar}>
                            ☰ 选择机器（{hosts.length} 台）
                          </button>
                        </div>
                      ) : (
                        <div className="empty-center">点左侧一台机器开始，或把它拖到这里新开终端</div>
                      )}
                    </div>
                  )}
                  {l1 === 'monitor' && monSessions.map((s) => (
                    <div key={s.id} className={'stage-pane' + (activeMon === s.id ? ' show' : '')}>
                      <MonitorView hostId={s.hostId} active={activeMon === s.id && mobileWorkActive} connection={connectionMap[s.hostId]} />
                    </div>
                  ))}
                  {l1 === 'monitor' && monSessions.length === 0 && (
                    <div className="stage-pane show">
                      {android ? (
                        <div className="empty-center mobile-empty-center">
                          <div className="mobile-empty-title">还没有打开的性能监控</div>
                          <div className="mobile-empty-desc">打开机器列表后，点击机器右侧「⋯」选择性能监控</div>
                          <button type="button" className="btn primary mobile-empty-cta" onClick={openSidebar}>
                            ☰ 打开机器列表（{hosts.length} 台）
                          </button>
                        </div>
                      ) : (
                        <div className="empty-center">点左侧机器上的「监控」图标，或把机器拖到这里</div>
                      )}
                    </div>
                  )}
                  {l1 === 'files' && fileSessions.map((s) => (
                    <div key={s.id} className={'stage-pane' + (activeFile === s.id ? ' show' : '')}>
                      <FileManager
                        session={s}
                        active={activeFile === s.id && mobileWorkActive}
                        mobile={android}
                        hosts={hosts}
                        onOpenTerminalAt={openTerminalAt}
                        onToast={showToast}
                        pendingPath={pendingFilePaths[s.id] || ''}
                        onClearPendingPath={() => setPendingFilePaths((prev) => {
                          if (!prev[s.id]) return prev;
                          const cp = { ...prev };
                          delete cp[s.id];
                          return cp;
                        })}
                      />
                    </div>
                  ))}
                  {l1 === 'files' && fileSessions.length === 0 && (
                    <div className="stage-pane show">
                      {android ? (
                        <div className="empty-center mobile-empty-center">
                          <div className="mobile-empty-title">还没有打开的文件管理</div>
                          <div className="mobile-empty-desc">打开机器列表后，点击机器右侧「⋯」选择文件管理</div>
                          <button type="button" className="btn primary mobile-empty-cta" onClick={openSidebar}>
                            ☰ 打开机器列表（{hosts.length} 台）
                          </button>
                        </div>
                      ) : (
                        <div className="empty-center">点左侧机器上的「文件」图标，或把机器拖到这里</div>
                      )}
                    </div>
                  )}
                </div>
              </div>
            </div>
          </>
        ) : (
          <SettingsView />
        )}
      </div>

      {(chatOpen || android) && !storageError && (
        <>
          {!android && <div className="drag-handle-v" onPointerDown={(e) => beginResize(e, 'chat')} title="拖拽调整 AI 宽度" />}
          <ChatPanel
            hosts={hosts}
            hostsLoaded={hostsLoaded}
            probeMap={connectionMap}
            width={chatW}
            onOpenSettings={() => navigate('settings')}
            inert={android && mobileSidebarOpen ? '' : undefined}
            onCollapse={android ? undefined : () => setChatOpen(false)}
            active={android ? mobileChatOpen && !mobileSidebarOpen : chatOpen}
            keyboardOpen={keyboardOpen}
          />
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
