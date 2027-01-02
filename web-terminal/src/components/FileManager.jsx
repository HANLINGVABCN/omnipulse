import React, { useEffect, useMemo, useRef, useState } from 'react';
import { api, getAuthToken, sshApiUrl } from '../api.js';
import {
  fsClipboard,
  addFsClipboard,
  removeFsClipboardItem,
  clearFsClipboard,
  setFsClipboard,
  subscribeFsClipboard,
} from '../fsclip.js';

const pad2 = (n) => String(n).padStart(2, '0');
const fmtSize = (n, isDir) => {
  if (isDir) return '—';
  if (n < 1024) return n + ' B';
  if (n < 1048576) return (n / 1024).toFixed(1) + ' KB';
  if (n < 1073741824) return (n / 1048576).toFixed(1) + ' MB';
  return (n / 1073741824).toFixed(2) + ' GB';
};
const fmtTime = (ms) => {
  if (!ms) return '—';
  const d = new Date(ms);
  return `${pad2(d.getMonth() + 1)}-${pad2(d.getDate())} ${pad2(d.getHours())}:${pad2(d.getMinutes())}`;
};

const bufToB64 = (buf) => {
  const bytes = new Uint8Array(buf);
  let bin = '';
  for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(bin);
};

const b64ToUtf8 = (b64) => {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return new TextDecoder('utf-8', { fatal: false }).decode(bytes);
};

const SKELETON_WIDTHS = ['38%', '54%', '28%', '46%', '62%', '34%', '44%'];
const INIT_NAV_SENTINEL = '__init__';
const DBL_TAP_MS = 380;

const normalizePath = (raw) => {
  if (!raw) return '/';
  const cleaned = String(raw).replace(/\/+/g, '/');
  return cleaned.length > 1 ? cleaned.replace(/\/+$/, '') : cleaned;
};

const baseNameOf = (p) => {
  if (!p || p === '/') return '/';
  const clean = normalizePath(p);
  return clean.split('/').filter(Boolean).pop() || '/';
};

function getDriveShelf() {
  return typeof window !== 'undefined' ? window.__omnipulseDriveShelf || null : null;
}

function FileManager({
  session,
  active,
  mobile = false,
  hosts = [],
  onOpenTerminalAt,
  onToast = null,
  pendingPath = '',
  onClearPendingPath = null,
}) {
  const [cwd, setCwd] = useState('');
  const [pathInput, setPathInput] = useState('');
  const [editingPath, setEditingPath] = useState(false);
  const [filterKw, setFilterKw] = useState('');
  const [mobileFilterOpen, setMobileFilterOpen] = useState(false);
  const [entries, setEntries] = useState([]);
  const [sel, setSel] = useState(new Set());
  const [navTarget, setNavTarget] = useState('');
  const [refreshing, setRefreshing] = useState(false);
  const [busyLabel, setBusyLabel] = useState('');
  const [lastFailedPath, setLastFailedPath] = useState('');
  const [err, setErr] = useState('');
  const [menu, setMenu] = useState(null);
  const [editing, setEditing] = useState(null);
  const [propsInfo, setPropsInfo] = useState(null);
  const [chmodVal, setChmodVal] = useState('');
  const [chmodRec, setChmodRec] = useState(false);
  const [chmodBusy, setChmodBusy] = useState(false);
  const [clipState, setClipState] = useState({ op: fsClipboard.op, items: fsClipboard.items || [] });
  const [clipPop, setClipPop] = useState(false);
  const [clipDragging, setClipDragging] = useState(false);
  const [fmDrag, setFmDrag] = useState(false);
  const [dropFolder, setDropFolder] = useState(null);
  const [lasso, setLasso] = useState(null);
  const [newMenu, setNewMenu] = useState(false);
  const [trashOpen, setTrashOpen] = useState(false);
  const [trashItems, setTrashItems] = useState([]);
  const [trashLoading, setTrashLoading] = useState(false);
  const [transfer, setTransfer] = useState(null);

  const uploadRef = useRef(null);
  const clipWrapRef = useRef(null);
  const listRef = useRef(null);
  const breadcrumbRef = useRef(null);
  const pathInputRef = useRef(null);
  const editorGutterRef = useRef(null);
  const editorTextareaRef = useRef(null);
  const abortUploadRef = useRef(false);
  const justLassoedRef = useRef(false);
  const lastTapRef = useRef({ name: '', at: 0 });
  const suppressDblUntilRef = useRef(0);
  const cwdRef = useRef(cwd);
  cwdRef.current = cwd;
  const navTargetRef = useRef(navTarget);
  navTargetRef.current = navTarget;
  const listReqRef = useRef(0);
  const listAbortRef = useRef(null);
  const prevScrollTopRef = useRef(0);

  const isNavigating = Boolean(navTarget);
  const isBusy = Boolean(busyLabel);
  const isWorking = isNavigating || refreshing || isBusy;
  const displayPath = (navTarget && navTarget !== INIT_NAV_SENTINEL) ? navTarget : (cwd || '');

  const hostId = session?.hostId;
  const hostObj = hosts.find((h) => h.id === hostId);
  const hostName = hostObj?.name || session?.title || hostId || '';
  const sshMountId = `ssh:${hostId}`;
  const sshMountName = `SSH:${hostName}`;

  useEffect(() => {
    return subscribeFsClipboard((clip) => {
      setClipState({ op: clip.op, items: [...(clip.items || [])] });
    });
  }, []);

  const cwdStorageKey = session?.id ? `omnipulse-ssh-fm-cwd-${session.id}` : null;
  const [sortBy, setSortBy] = useState(() => {
    try { return localStorage.getItem('omnipulse-ssh-fm-sortby') || 'name'; } catch { return 'name'; }
  });
  const [sortOrder, setSortOrder] = useState(() => {
    try { return localStorage.getItem('omnipulse-ssh-fm-sortorder') || 'asc'; } catch { return 'asc'; }
  });

  const toggleSort = (col) => {
    if (sortBy === col) {
      const next = sortOrder === 'asc' ? 'desc' : 'asc';
      setSortOrder(next);
      try { localStorage.setItem('omnipulse-ssh-fm-sortorder', next); } catch {}
    } else {
      setSortBy(col);
      const next = col === 'name' ? 'asc' : 'desc';
      setSortOrder(next);
      try {
        localStorage.setItem('omnipulse-ssh-fm-sortby', col);
        localStorage.setItem('omnipulse-ssh-fm-sortorder', next);
      } catch {}
    }
  };

  const q = filterKw.trim().toLowerCase();
  const sorted = useMemo(() => {
    const filteredEntries = q ? entries.filter((e) => (e.name || '').toLowerCase().includes(q)) : entries;
    return [...filteredEntries].sort((a, b) => {
      if (a.type !== b.type) return a.type === 'd' ? -1 : 1;
      let diff = 0;
      if (sortBy === 'name') {
        diff = a.name.localeCompare(b.name, undefined, { numeric: true, sensitivity: 'base' });
      } else if (sortBy === 'size') {
        diff = (a.size || 0) - (b.size || 0);
      } else if (sortBy === 'mtime') {
        diff = (a.mtime || 0) - (b.mtime || 0);
      }
      return sortOrder === 'asc' ? diff : -diff;
    });
  }, [entries, q, sortBy, sortOrder]);

  const restorePrevScroll = () => {
    const savedTop = prevScrollTopRef.current;
    requestAnimationFrame(() => {
      if (listRef.current) listRef.current.scrollTop = savedTop;
    });
  };

  const cancelNavigation = () => {
    lastTapRef.current = { name: '', at: 0 };
    listAbortRef.current?.abort();
    listAbortRef.current = null;
    listReqRef.current += 1;
    setNavTarget('');
    setRefreshing(false);
    restorePrevScroll();
  };

  const list = async (rawPath, opts = {}) => {
    if (!rawPath) return;
    lastTapRef.current = { name: '', at: 0 };
    const p = normalizePath(rawPath);
    const prevCwd = cwdRef.current;
    const changingDir = !prevCwd || p !== prevCwd;

    listAbortRef.current?.abort();
    const controller = new AbortController();
    listAbortRef.current = controller;
    const reqId = ++listReqRef.current;

    setErr('');
    setLastFailedPath('');
    setEditingPath(false);
    setMenu(null);
    if (changingDir) {
      if (!navTargetRef.current && listRef.current) {
        prevScrollTopRef.current = listRef.current.scrollTop;
      }
      setNavTarget(p);
      setRefreshing(false);
      setSel(new Set());
      setDropFolder(null);
      setLasso(null);
      if (listRef.current) listRef.current.scrollTop = 0;
    } else {
      setNavTarget('');
      setRefreshing(true);
    }

    try {
      const r = await api(
        `/fs/list?host=${encodeURIComponent(hostId)}&path=${encodeURIComponent(p)}`,
        'GET',
        undefined,
        { signal: controller.signal }
      );
      if (reqId !== listReqRef.current) return;
      setEntries(r.entries || []);
      setCwd(p);
      cwdRef.current = p;
      setPathInput(p);
      setEditingPath(false);
      setSel(new Set());
      if (changingDir && opts.clearFilter !== false) {
        setFilterKw('');
        setMobileFilterOpen(false);
      }
      if (changingDir) {
        prevScrollTopRef.current = 0;
        requestAnimationFrame(() => {
          if (listRef.current) listRef.current.scrollTop = 0;
        });
      }
      if (cwdStorageKey) {
        try { localStorage.setItem(cwdStorageKey, p); } catch {}
      }
    } catch (e) {
      if (e?.name === 'AbortError' || reqId !== listReqRef.current) return;
      setErr(e.message);
      setLastFailedPath(p);
      if (changingDir && prevCwd) restorePrevScroll();
    } finally {
      if (reqId === listReqRef.current) {
        setNavTarget('');
        setRefreshing(false);
      }
    }
  };

  useEffect(() => () => {
    listAbortRef.current?.abort();
  }, []);

  useEffect(() => {
    if (breadcrumbRef.current) {
      breadcrumbRef.current.scrollLeft = breadcrumbRef.current.scrollWidth;
    }
  }, [displayPath]);

  const [connectionVersion, setConnectionVersion] = useState(0);
  useEffect(() => {
    const restored = (event) => {
      if (event.detail?.hostId === hostId) {
        if (cwd) list(cwd);
        else setConnectionVersion((v) => v + 1);
      }
    };
    const onShelfReload = (event) => {
      if (event.detail?.hostId === hostId && cwd) {
        list(cwd);
      }
    };
    const onGlobalRefresh = () => {
      if (active && cwd) list(cwd);
    };
    window.addEventListener('omnipulse-ssh-reconnected', restored);
    window.addEventListener('omnipulse-ssh-fs-reload', onShelfReload);
    window.addEventListener('omnipulse-ssh-refresh', onGlobalRefresh);
    return () => {
      window.removeEventListener('omnipulse-ssh-reconnected', restored);
      window.removeEventListener('omnipulse-ssh-fs-reload', onShelfReload);
      window.removeEventListener('omnipulse-ssh-refresh', onGlobalRefresh);
    };
  }, [hostId, cwd, active]);

  // Navigate immediately if Drive Shelf requested jumping to a specific SSH directory
  useEffect(() => {
    if (active && hostId && pendingPath) {
      const target = pendingPath;
      onClearPendingPath?.();
      list(target);
    }
  }, [active, hostId, pendingPath]);

  useEffect(() => {
    if (!active || !hostId || cwdRef.current || navTargetRef.current || pendingPath) return;
    let cancelled = false;
    listAbortRef.current?.abort();
    const controller = new AbortController();
    listAbortRef.current = controller;
    const reqId = ++listReqRef.current;

    const savedPath = cwdStorageKey ? localStorage.getItem(cwdStorageKey) : null;
    const hasSaved = Boolean(savedPath && savedPath.startsWith('/'));
    setErr('');
    setLastFailedPath('');
    setNavTarget(hasSaved ? normalizePath(savedPath) : INIT_NAV_SENTINEL);

    (async () => {
      if (hasSaved) {
        const target = normalizePath(savedPath);
        try {
          const r = await api(
            `/fs/list?host=${encodeURIComponent(hostId)}&path=${encodeURIComponent(target)}`,
            'GET',
            undefined,
            { signal: controller.signal }
          );
          if (cancelled || reqId !== listReqRef.current) return;
          setEntries(r.entries || []);
          setCwd(target);
          cwdRef.current = target;
          setPathInput(target);
          setNavTarget('');
          return;
        } catch (e) {
          if (cancelled || e?.name === 'AbortError' || reqId !== listReqRef.current) return;
        }
      }
      try {
        const r = await api(
          `/fs/home?host=${encodeURIComponent(hostId)}`,
          'GET',
          undefined,
          { signal: controller.signal }
        );
        if (cancelled || reqId !== listReqRef.current) return;
        list(r.home || '/');
      } catch (e) {
        if (cancelled || e?.name === 'AbortError' || reqId !== listReqRef.current) return;
        setNavTarget('');
        setErr(e.message);
      }
    })();

    return () => {
      cancelled = true;
      if (listAbortRef.current === controller) {
        controller.abort();
      }
    };
  }, [active, hostId, connectionVersion, pendingPath]);

  // Keep global Drive Shelf informed of our active SSH File Manager context (so shelf's "收入选中" / "复制到此目录" works seamlessly)
  const full = (name) => (cwd === '/' ? '/' + name : (cwd || '').replace(/\/+$/, '') + '/' + name);
  const toShelfItems = (names) => {
    const nameSet = new Set(names && names.length ? names : Array.from(sel));
    return entries
      .filter((e) => nameSet.has(e.name))
      .map((e) => ({
        mount_id: sshMountId,
        mount_name: sshMountName,
        kind: 'ssh',
        path: full(e.name),
        name: e.name,
        is_dir: e.type === 'd',
        size: e.type === 'd' ? 0 : (Number(e.size) || 0),
      }));
  };

  const selRef = useRef(sel);
  selRef.current = sel;
  const entriesRef = useRef(entries);
  entriesRef.current = entries;

  useEffect(() => {
    const ds = getDriveShelf();
    if (!ds || !active || !hostId || !cwd) return;
    ds.setSSHContext({
      hostId,
      hostName,
      curPath: cwd,
      getSelectedItems: () => {
        const curSel = selRef.current;
        return entriesRef.current
          .filter((e) => curSel.has(e.name))
          .map((e) => ({
            mount_id: `ssh:${hostId}`,
            mount_name: `SSH:${hostName}`,
            kind: 'ssh',
            path: cwd === '/' ? '/' + e.name : cwd.replace(/\/+$/, '') + '/' + e.name,
            name: e.name,
            is_dir: e.type === 'd',
            size: e.type === 'd' ? 0 : (Number(e.size) || 0),
          }));
      },
    });
    return () => {
      ds.clearSSHContext();
    };
  }, [active, hostId, hostName, cwd]);

  useEffect(() => {
    const onDocClick = (e) => {
      if (!e.target.closest('.fm-menu')) setMenu(null);
      if (!e.target.closest('.fm-new-wrap')) setNewMenu(false);
      if (clipWrapRef.current && !clipWrapRef.current.contains(e.target)) setClipPop(false);
    };
    document.addEventListener('mousedown', onDocClick);
    return () => document.removeEventListener('mousedown', onDocClick);
  }, []);

  useEffect(() => {
    const clearDrag = () => {
      setFmDrag(false);
      setDropFolder(null);
      setClipDragging(false);
    };
    window.addEventListener('dragend', clearDrag);
    return () => window.removeEventListener('dragend', clearDrag);
  }, []);

  if (!session) return null;

  const selPaths = () => sorted.filter((e) => sel.has(e.name)).map((e) => ({ path: full(e.name), name: e.name, type: e.type }));
  const one = () => (sel.size === 1 ? selPaths()[0] : null);

  const act = async (fn, done, label = '处理中…') => {
    setErr('');
    setBusyLabel(label);
    try {
      await fn();
      if (done) await done();
    } catch (e) {
      setErr(e.message);
    } finally {
      setBusyLabel('');
    }
  };

  // Drive Shelf actions
  const pushToDriveShelf = (names = null) => {
    const ds = getDriveShelf();
    if (!ds) return;
    const items = toShelfItems(names);
    if (!items.length) {
      onToast?.('请先选中要放入网盘中转站的文件或文件夹');
      return;
    }
    const added = ds.addItems(items);
    if (added > 0) onToast?.(`🧺 已放入网盘中转站（+${added} 项），可切换到任意云盘或节点直接拖放`);
    else onToast?.('所选项目已在网盘中转站中');
  };

  const pullFromDriveShelf = (destDir = cwd, mode = 'copy', specificItems = null) => {
    const ds = getDriveShelf();
    if (!ds) return;
    const target = {
      mountId: sshMountId,
      mountName: sshMountName,
      destDir: destDir || '/',
    };
    if (specificItems && specificItems.length) {
      ds.transferItems(specificItems, target, mode);
    } else {
      ds.transferFromShelf(target, mode);
    }
  };

  const bookmarkCurrentDir = () => {
    const ds = getDriveShelf();
    if (!ds || !cwd) return;
    ds.addBookmark(sshMountId, sshMountName, cwd);
  };

  const doDelete = (names) => act(async () => {
    if (!names || !names.length) return;
    if (!confirm(`删除 ${names.length} 项？（移入回收站，可在回收站恢复或彻底删除）`)) return;
    await api('/fs/delete', 'POST', { host: hostId, paths: names.map(full) });
    await list(cwd);
  }, null, '正在删除…');

  const doNewDir = () => {
    const name = prompt('新文件夹名称：');
    if (!name) return;
    act(async () => {
      await api('/fs/mkdir', 'POST', { host: hostId, path: full(name) });
      await list(cwd);
    }, null, '正在新建文件夹…');
  };

  const doNewFile = () => {
    const name = prompt('新文件名称：');
    if (!name) return;
    act(async () => {
      await api('/fs/newfile', 'POST', { host: hostId, path: full(name) });
      await list(cwd);
    }, null, '正在新建文件…');
  };

  const doRename = (name) => {
    const to = prompt('重命名为：', name);
    if (!to || to === name) return;
    act(async () => {
      await api('/fs/rename', 'POST', { host: hostId, from: full(name), to: full(to) });
      await list(cwd);
    }, null, '正在重命名…');
  };

  const openPropsModal = (name) => act(async () => {
    const r = await api(`/fs/stat?host=${encodeURIComponent(hostId)}&path=${encodeURIComponent(full(name))}`);
    setPropsInfo(r);
    setChmodVal(r.permsOctal || '');
    setChmodRec(false);
  }, null, '正在读取属性…');

  const applyChmod = async () => {
    if (!propsInfo || !/^[0-7]{3,4}$/.test(chmodVal.trim())) {
      alert('请输入 3~4 位八进制权限，例如 755、644、600');
      return;
    }
    setChmodBusy(true);
    try {
      await api('/fs/chmod', 'POST', {
        host: hostId,
        path: propsInfo.path,
        mode: chmodVal.trim(),
        recursive: chmodRec,
      });
      const r = await api(`/fs/stat?host=${encodeURIComponent(hostId)}&path=${encodeURIComponent(propsInfo.path)}`);
      setPropsInfo(r);
      setChmodVal(r.permsOctal || chmodVal.trim());
      onToast?.(`✓ 权限已修改为 ${chmodVal.trim()}`);
      list(cwd);
    } catch (e) {
      alert('修改权限失败: ' + e.message);
    } finally {
      setChmodBusy(false);
    }
  };

  const hostNameOf = (hid) => (hosts.find((h) => h.id === hid) || {}).name || hid;

  const doCopyOrCut = (op, names) => {
    const targetNames = names && names.length ? names : Array.from(sel);
    if (!targetNames.length) return;
    const targetSet = new Set(targetNames);
    const items = sorted
      .filter((e) => targetSet.has(e.name))
      .map((s) => ({
        host: hostId,
        path: full(s.name),
        name: s.name,
        type: s.type,
        size: Number(s.size) || 0,
        op,
      }));
    if (!items.length) return;
    setSel(new Set(targetNames));
    if (op === 'copy') addFsClipboard('copy', items);
    else setFsClipboard('cut', items);
  };

  const clipItemsToShelfPayload = (items) =>
    (items || [])
      .filter((it) => it && it.host && it.path)
      .map((it) => ({
        mount_id: `ssh:${it.host}`,
        mount_name: `SSH:${hostNameOf(it.host)}`,
        kind: 'ssh',
        path: it.path,
        name: it.name || it.path.replace(/\/+$/, '').split('/').pop() || it.path,
        is_dir: it.type === 'd',
        size: Number(it.size) || 0,
      }));

  const startRowDrag = (ev, e) => {
    const dragNames = sel.has(e.name) ? Array.from(sel) : [e.name];
    if (!sel.has(e.name)) requestAnimationFrame(() => setSel(new Set([e.name])));
    const dragItems = sorted
      .filter((x) => dragNames.includes(x.name))
      .map((x) => ({ host: hostId, path: full(x.name), name: x.name, type: x.type, size: Number(x.size) || 0, op: 'copy' }));
    ev.dataTransfer.setData('application/x-sp-fm-rows', JSON.stringify({ host: hostId, cwd, items: dragItems }));
    ev.dataTransfer.setData('application/x-omnipulse-shelf-items', JSON.stringify(clipItemsToShelfPayload(dragItems)));
    if (e.type !== 'd' && dragItems.length === 1) {
      const url = `${location.origin}${downloadUrlFor(e.name)}`;
      ev.dataTransfer.setData('DownloadURL', `application/octet-stream:${e.name}:${url}`);
      ev.dataTransfer.setData('text/uri-list', url);
    }
    ev.dataTransfer.setData('text/sp-fm-name', e.name);
    ev.dataTransfer.effectAllowed = 'copyMove';
    window.dispatchEvent(new CustomEvent('omnipulse-shelf-native-drag', { detail: { active: true } }));
  };

  const startClipBatchDrag = (ev) => {
    if (!clipState.items.length) return;
    ev.stopPropagation();
    ev.dataTransfer.setData('application/x-sp-clip-items', JSON.stringify(clipState.items));
    ev.dataTransfer.setData('application/x-omnipulse-shelf-items', JSON.stringify(clipItemsToShelfPayload(clipState.items)));
    ev.dataTransfer.setData('text/plain', clipState.items.map((x) => x.path).join('\n'));
    ev.dataTransfer.effectAllowed = 'copy';
    window.dispatchEvent(new CustomEvent('omnipulse-shelf-native-drag', { detail: { active: true } }));
  };

  const cancelClip = () => {
    clearFsClipboard();
    setClipPop(false);
  };

  const cancelClipItem = (itemHost, itemPath, ev) => {
    if (ev) ev.stopPropagation();
    removeFsClipboardItem(itemHost, itemPath);
  };

  const pasteItems = (rawItems, targetDir = cwd, forceKind = null) => act(async () => {
    if (!rawItems || !rawItems.length || !targetDir) return;
    const isCurrentDir = targetDir === cwd;
    const exist = isCurrentDir ? new Set(entries.map((e) => e.name)) : new Set();
    const items = rawItems.map((it) => {
      const base = it.name || it.path.replace(/\/+$/, '').split('/').pop();
      let asName = base;
      let i = 2;
      while (exist.has(asName) && !(forceKind === 'cut' && it.host === hostId && it.path === targetDir.replace(/\/+$/, '') + '/' + asName)) {
        asName = `${base} (${i++})`;
      }
      exist.add(asName);
      return {
        host: it.host,
        path: it.path,
        kind: forceKind || it.op || fsClipboard.op || 'copy',
        asName,
        orig: it,
      };
    });

    try {
      for (let i = 0; i < items.length; i++) {
        const it = items[i];
        const srcHostName = hostNameOf(it.host);
        setTransfer({
          title: `正在粘贴 (${i + 1}/${items.length}): ${it.asName}`,
          detail: `${srcHostName}:${it.path} → ${targetDir}`,
          pct: Math.round(((i + 0.2) / items.length) * 100),
          speed: it.host === hostId ? '本机快拷' : '跨机流式中转…',
          canCancel: false,
        });
        await api('/fs/paste', 'POST', {
          host: hostId,
          destDir: targetDir,
          items: [{ host: it.host, path: it.path, kind: it.kind, asName: it.asName }],
        });
        if (it.kind === 'cut') removeFsClipboardItem(it.host, it.path);
      }
    } finally {
      setTransfer(null);
    }
    setClipPop(false);
    await list(cwd);
  }, null, '正在粘贴…');

  const paste = () => {
    if (!fsClipboard.items.length) return;
    pasteItems(fsClipboard.items, cwd);
  };

  useEffect(() => {
    if (!active) return;
    const onDocMouseDown = (e) => {
      if (e.button !== 0) return;
      if (e.target.closest('.fm-list, .fm-menu, .overlay, .fm-drag-handle, .fm-shelf-pop-wrap, button, input, textarea, select, label, a, [contenteditable]')) return;
      setSel(new Set());
    };
    document.addEventListener('mousedown', onDocMouseDown);
    return () => document.removeEventListener('mousedown', onDocMouseDown);
  }, [active]);

  useEffect(() => {
    if (!active) return;
    const onKeyDown = (e) => {
      if (editing || editingPath || propsInfo || trashOpen || e.target.tagName === 'INPUT' || e.target.tagName === 'TEXTAREA' || e.target.isContentEditable) return;
      if ((e.ctrlKey || e.metaKey) && (e.key === 'c' || e.key === 'C')) {
        if (sel.size > 0) { e.preventDefault(); doCopyOrCut('copy'); }
      } else if ((e.ctrlKey || e.metaKey) && (e.key === 'x' || e.key === 'X')) {
        if (sel.size > 0) { e.preventDefault(); doCopyOrCut('cut'); }
      } else if ((e.ctrlKey || e.metaKey) && (e.key === 'v' || e.key === 'V')) {
        if (fsClipboard.items.length > 0) { e.preventDefault(); paste(); }
      } else if ((e.ctrlKey || e.metaKey) && (e.key === 'a' || e.key === 'A')) {
        if (!isNavigating) {
          e.preventDefault();
          setSel(new Set(sorted.map((x) => x.name)));
        }
      } else if (e.key === 'Delete' && sel.size > 0 && !isNavigating) {
        e.preventDefault();
        doDelete(Array.from(sel));
      } else if (e.key === 'Enter' && sel.size === 1 && !isNavigating) {
        const target = one();
        if (target) {
          e.preventDefault();
          target.type === 'd' ? list(full(target.name)) : openEditor(target.name);
        }
      } else if (e.key === 'Backspace' && !e.ctrlKey && !e.metaKey && !e.altKey) {
        const base = displayPath || cwd || '/';
        if (base !== '/') {
          e.preventDefault();
          const parent = base.replace(/\/[^/]*\/?$/, '') || '/';
          if (isNavigating && parent === cwd) cancelNavigation();
          else list(parent);
        }
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [active, sel, editing, editingPath, propsInfo, trashOpen, isNavigating, displayPath, sorted, hostId, cwd]);

  const doCompress = () => {
    const items = selPaths();
    if (!items.length) return;
    const name = prompt('压缩包名称（.tar.gz）：', items[0].name + '.tar.gz');
    if (!name) return;
    act(async () => {
      await api('/fs/compress', 'POST', { host: hostId, paths: items.map((s) => s.path), destFile: full(name) });
      await list(cwd);
    }, null, '正在压缩…');
  };

  const doExtract = (name) => act(async () => {
    await api('/fs/extract', 'POST', { host: hostId, path: full(name), destDir: cwd });
    await list(cwd);
  }, null, '正在解压…');

  const downloadUrlFor = (name) => {
    const qs = new URLSearchParams({ host: hostId, path: full(name) });
    const tok = getAuthToken();
    if (tok) qs.set('token', tok);
    return sshApiUrl(`/fs/download?${qs.toString()}`);
  };

  const download = (name) => {
    const a = document.createElement('a');
    a.href = downloadUrlFor(name);
    a.download = name;
    a.click();
  };

  const openEditor = (name) => act(async () => {
    const r = await api(`/fs/read?host=${encodeURIComponent(hostId)}&path=${encodeURIComponent(full(name))}`);
    const rawBin = atob(r.data);
    if (rawBin.includes('\u0000')) {
      alert('这是二进制文件，不能直接文本编辑，请下载后处理。');
      return;
    }
    const text = b64ToUtf8(r.data);
    setEditing({ path: full(name), content: text, origContent: text, saving: false, savedTip: '' });
  }, null, `正在读取 ${name}…`);

  const saveEditor = async (closeAfter = false) => {
    if (!editing) return;
    setEditing((prev) => (prev ? { ...prev, saving: true, savedTip: '' } : null));
    setErr('');
    try {
      const b64 = bufToB64(new TextEncoder().encode(editing.content));
      await api('/fs/write', 'POST', { host: hostId, path: editing.path, data: b64 });
      if (closeAfter) {
        setEditing(null);
        await list(cwd);
      } else {
        const now = new Date();
        const tStr = `${pad2(now.getHours())}:${pad2(now.getMinutes())}:${pad2(now.getSeconds())}`;
        setEditing((prev) => (prev ? {
          ...prev,
          origContent: prev.content,
          saving: false,
          savedTip: `✓ 已保存 (${tStr})`,
        } : null));
        list(cwd);
      }
    } catch (e) {
      setEditing((prev) => (prev ? { ...prev, saving: false } : null));
      alert('保存失败: ' + e.message);
    }
  };

  const doUpload = async (files, targetDir = cwd) => {
    if (!files || !files.length) return;
    const fileList = Array.from(files);
    const totalBytes = fileList.reduce((acc, f) => acc + f.size, 0);
    let uploadedBytes = 0;
    const startTs = Date.now();
    abortUploadRef.current = false;

    setErr('');
    setBusyLabel('正在上传…');
    const CHUNK_SIZE = 1024 * 1024;

    const fmtSpeed = (bytes, ms) => {
      const sec = Math.max(0.1, ms / 1000);
      const bps = bytes / sec;
      if (bps >= 1048576) return (bps / 1048576).toFixed(1) + ' MB/s';
      if (bps >= 1024) return (bps / 1024).toFixed(0) + ' KB/s';
      return Math.round(bps) + ' B/s';
    };

    try {
      for (let fIdx = 0; fIdx < fileList.length; fIdx++) {
        const f = fileList[fIdx];
        if (abortUploadRef.current) break;
        if (f.size > 500 * 1024 * 1024) {
          alert(`「${f.name}」超过 500MB，网页端单文件上限 500MB。大文件建议先存入网盘中转站再流式传输。`);
          continue;
        }
        if (f.size === 0) {
          setTransfer({
            title: `正在上传 (${fIdx + 1}/${fileList.length}): ${f.name}`,
            detail: `0 B / ${fmtSize(totalBytes, false)}`,
            pct: totalBytes ? Math.round((uploadedBytes / totalBytes) * 100) : 100,
            speed: fmtSpeed(uploadedBytes, Date.now() - startTs),
            canCancel: true,
          });
          await api('/fs/upload-chunk', 'POST', { host: hostId, dir: targetDir, name: f.name, data: '', append: false });
          continue;
        }

        let offset = 0;
        let chunkIdx = 0;
        while (offset < f.size) {
          if (abortUploadRef.current) break;
          const end = Math.min(offset + CHUNK_SIZE, f.size);
          const slice = f.slice(offset, end);
          const buf = await slice.arrayBuffer();
          const b64 = bufToB64(buf);

          const pct = totalBytes > 0 ? Math.min(99, Math.round(((uploadedBytes + (end - offset) * 0.5) / totalBytes) * 100)) : 50;
          setTransfer({
            title: `正在上传 (${fIdx + 1}/${fileList.length}): ${f.name}`,
            detail: `${fmtSize(uploadedBytes, false)} / ${fmtSize(totalBytes, false)}`,
            pct,
            speed: fmtSpeed(uploadedBytes, Date.now() - startTs),
            canCancel: true,
          });

          await api('/fs/upload-chunk', 'POST', {
            host: hostId,
            dir: targetDir,
            name: f.name,
            data: b64,
            append: chunkIdx > 0,
          });

          offset = end;
          chunkIdx++;
          uploadedBytes += slice.size;

          setTransfer({
            title: `正在上传 (${fIdx + 1}/${fileList.length}): ${f.name}`,
            detail: `${fmtSize(uploadedBytes, false)} / ${fmtSize(totalBytes, false)}`,
            pct: totalBytes > 0 ? Math.min(100, Math.round((uploadedBytes / totalBytes) * 100)) : 100,
            speed: fmtSpeed(uploadedBytes, Date.now() - startTs),
            canCancel: true,
          });
        }
      }
      await list(cwd);
    } catch (e) {
      setErr(e.message);
    } finally {
      setTransfer(null);
      setBusyLabel('');
    }
  };

  const openTrash = async () => {
    setErr('');
    setTrashOpen(true);
    setTrashLoading(true);
    try {
      const r = await api(`/fs/trash?host=${encodeURIComponent(hostId)}`);
      setTrashItems(r.items || []);
    } catch (e) {
      setErr(e.message);
    } finally {
      setTrashLoading(false);
    }
  };

  const trashRestore = async (it) => {
    setErr('');
    setTrashLoading(true);
    try {
      await api('/fs/trash/restore', 'POST', { host: hostId, trashPath: it.trashPath, origPath: it.origPath });
      const r = await api(`/fs/trash?host=${encodeURIComponent(hostId)}`);
      setTrashItems(r.items || []);
      await list(cwd);
    } catch (e) {
      setErr(e.message);
    } finally {
      setTrashLoading(false);
    }
  };

  const trashPurge = async (it) => {
    setErr('');
    setTrashLoading(true);
    try {
      await api('/fs/trash/purge', 'POST', { host: hostId, ...(it ? { trashPath: it.trashPath } : {}) });
      const r = await api(`/fs/trash?host=${encodeURIComponent(hostId)}`);
      setTrashItems(r.items || []);
    } catch (e) {
      setErr(e.message);
    } finally {
      setTrashLoading(false);
    }
  };

  const isHostDrag = (ev) => {
    const types = ev?.dataTransfer?.types;
    return Boolean(types && Array.from(types).includes('text/op-ssh-host'));
  };

  const handleDropToTarget = (ev, targetDir, targetFolderName = null) => {
    if (isHostDrag(ev)) {
      setFmDrag(false);
      setDropFolder(null);
      setClipDragging(false);
      return;
    }
    ev.preventDefault();
    ev.stopPropagation();
    setFmDrag(false);
    setDropFolder(null);
    setClipDragging(false);

    const clipRaw = ev.dataTransfer.getData('application/x-sp-clip-item');
    if (clipRaw) {
      try {
        const item = JSON.parse(clipRaw);
        if (item && item.host && item.path) {
          pasteItems([item], targetDir, 'copy');
          return;
        }
      } catch {}
    }

    const clipBatchRaw = ev.dataTransfer.getData('application/x-sp-clip-items');
    if (clipBatchRaw) {
      try {
        const items = JSON.parse(clipBatchRaw);
        if (Array.isArray(items) && items.length) {
          pasteItems(items, targetDir, fsClipboard.op || 'copy');
          return;
        }
      } catch {}
    }

    const rowsRaw = ev.dataTransfer.getData('application/x-sp-fm-rows');
    if (rowsRaw) {
      try {
        const payload = JSON.parse(rowsRaw);
        if (payload && Array.isArray(payload.items) && payload.items.length) {
          if (payload.host === hostId && payload.cwd === targetDir) return;
          if (targetFolderName && payload.host === hostId && payload.cwd === cwd && payload.items.some((x) => x.name === targetFolderName)) {
            return;
          }
          const kind = payload.host === hostId ? 'cut' : 'copy';
          pasteItems(payload.items, targetDir, kind);
          return;
        }
      } catch {}
    }

    if (ev.dataTransfer.files && ev.dataTransfer.files.length) {
      doUpload(ev.dataTransfer.files, targetDir);
    }
  };

  const onListMouseDown = (ev) => {
    if (mobile || ev.button !== 0 || isNavigating) return;
    if (ev.target.closest('.fm-header-bar, .fm-toolbar, .fm-clip-wrap, .fm-clip-paths-dropdown, .fm-shelf-pop-wrap, .fm-new-wrap, .fm-menu, .fm-nav-loading, .overlay, .modal, button, input')) {
      return;
    }
    const container = listRef.current;
    if (!container) return;

    const wbEl = container.closest('.op-ssh-wb');
    const zoom = parseFloat(wbEl?.style.zoom || '1') || 1;
    const rect = container.getBoundingClientRect();
    const inList = ev.clientX >= rect.left && ev.clientX <= rect.right && ev.clientY >= rect.top && ev.clientY <= rect.bottom;
    if (inList) {
      if (ev.clientX > rect.right - 14 * zoom || ev.clientY > rect.bottom - 14 * zoom) return;
      if (ev.target.closest('.fm-head')) return;
    } else {
      if (ev.clientX >= rect.left || ev.clientY < rect.top || ev.clientY > rect.bottom) return;
    }

    const rowEl = ev.target.closest('.fm-row[data-name]');
    const rowName = rowEl ? rowEl.getAttribute('data-name') : null;
    if (ev.target.closest('.fm-drag-handle, .fm-row-shelf-drag') || (rowName && sel.has(rowName) && !ev.ctrlKey && !ev.metaKey)) {
      return;
    }
    ev.preventDefault();

    const startClientY = ev.clientY;
    const startScrollTop = container.scrollTop;
    const baseSel = ev.ctrlKey || ev.metaKey ? new Set(sel) : new Set();
    let isLassoing = false;
    let lastX = ev.clientX;
    let lastY = ev.clientY;
    let scrollTimer = null;

    const stopAutoScroll = () => {
      if (scrollTimer) { clearInterval(scrollTimer); scrollTimer = null; }
    };
    const autoScrollTick = () => {
      const z = parseFloat(wbEl?.style.zoom || '1') || 1;
      const r = container.getBoundingClientRect();
      const zone = 28 * z;
      let dy = 0;
      if (lastY < r.top + zone) dy = -Math.max(2, Math.ceil((r.top + zone - lastY) / (5 * z)));
      else if (lastY > r.bottom - zone) dy = Math.max(2, Math.ceil((lastY - (r.bottom - zone)) / (5 * z)));
      if (!dy) return;
      container.scrollTop += dy;
      onMouseMove({ clientX: lastX, clientY: lastY });
    };
    const maybeAutoScroll = () => {
      stopAutoScroll();
      const z = parseFloat(wbEl?.style.zoom || '1') || 1;
      const r = container.getBoundingClientRect();
      const zone = 28 * z;
      if (lastY < r.top + zone || lastY > r.bottom - zone) scrollTimer = setInterval(autoScrollTick, 16);
    };

    const onMouseMove = (moveEv) => {
      lastX = moveEv.clientX;
      lastY = moveEv.clientY;
      const dy = lastY - startClientY;
      if (!isLassoing && Math.abs(dy) < 5) return;
      isLassoing = true;
      maybeAutoScroll();

      const z = parseFloat(wbEl?.style.zoom || '1') || 1;
      const curRect = container.getBoundingClientRect();
      const y1 = (startClientY - curRect.top) / z + startScrollTop;
      const y2 = (lastY - curRect.top) / z + container.scrollTop;

      const left = 0;
      const top = Math.min(y1, y2);
      const width = container.clientWidth;
      const height = Math.abs(y2 - y1);
      setLasso({ left, top, width, height });

      const boxTop = Math.min(y1, y2);
      const boxBottom = Math.max(y1, y2);

      const nextSel = new Set(baseSel);
      const rows = container.querySelectorAll('.fm-row[data-name]');
      rows.forEach((r) => {
        const rTop = r.offsetTop;
        const rBottom = rTop + r.offsetHeight;
        if (rTop < boxBottom && rBottom > boxTop) {
          const n = r.getAttribute('data-name');
          if (n) nextSel.add(n);
        }
      });
      setSel(nextSel);
    };

    const onMouseUp = () => {
      window.removeEventListener('mousemove', onMouseMove);
      window.removeEventListener('mouseup', onMouseUp);
      stopAutoScroll();
      if (isLassoing) {
        justLassoedRef.current = true;
        setLasso(null);
        setTimeout(() => { justLassoedRef.current = false; }, 80);
      } else if (!rowName && !ev.ctrlKey && !ev.metaKey) {
        setSel(new Set());
      }
    };

    window.addEventListener('mousemove', onMouseMove);
    window.addEventListener('mouseup', onMouseUp);
  };

  const clipN = clipState.items.length;
  const pasteDisabled = clipN === 0;

  // Breadcrumb segments (reflects target directory immediately during navigation)
  const breadcrumbs = (() => {
    const p = displayPath || '/';
    const parts = p.split('/').filter(Boolean);
    const out = [{ label: '/', path: '/' }];
    let acc = '';
    for (const seg of parts) {
      acc += '/' + seg;
      out.push({ label: seg, path: acc });
    }
    return out;
  })();

  const menuItems = () => {
    const m = [];
    const curShelfSnap = getDriveShelf()?.getState();
    const shelfCount = Array.isArray(curShelfSnap?.items) ? curShelfSnap.items.length : 0;
    if (menu?.name) {
      const e = entries.find((x) => x.name === menu.name);
      const targetNames = sel.has(menu.name) && sel.size > 1 ? Array.from(sel) : [menu.name];
      if (e?.type === 'd') {
        m.push({ label: '打开文件夹', fn: () => list(full(e.name)) });
        if (onOpenTerminalAt) m.push({ label: '在此文件夹打开终端', fn: () => onOpenTerminalAt(hostId, full(e.name)) });
        if (shelfCount > 0) {
          m.push({ label: `📥 从网盘中转站复制到此文件夹 (${shelfCount})`, fn: () => pullFromDriveShelf(full(e.name), 'copy') });
        }
      } else if (e) {
        m.push({ label: '在线编辑', fn: () => openEditor(e.name) });
        if (onOpenTerminalAt) m.push({ label: '在当前目录打开终端', fn: () => onOpenTerminalAt(hostId, cwd) });
      }
      m.push({
        label: targetNames.length > 1 ? `🧺 放入网盘中转站（${targetNames.length} 项）` : '🧺 放入网盘中转站',
        fn: () => pushToDriveShelf(targetNames),
      });
      if (e && /\.(tar\.gz|tgz|tar\.bz2|tbz2|tar\.xz|txz|tar|zip)$/i.test(e.name)) m.push({ label: '解压到当前目录', fn: () => doExtract(e.name) });
      if (e && e.type !== 'd') m.push({ label: '下载到本地', fn: () => download(e.name) });
      m.push({ label: '重命名', fn: () => doRename(menu.name) });
      m.push({
        label: targetNames.length > 1 ? `复制（已选 ${targetNames.length} 项）` : '复制',
        fn: () => doCopyOrCut('copy', targetNames),
      });
      m.push({
        label: targetNames.length > 1 ? `剪切（已选 ${targetNames.length} 项）` : '剪切',
        fn: () => doCopyOrCut('cut', targetNames),
      });
      m.push({ label: '属性与权限 (chmod)', fn: () => openPropsModal(menu.name) });
      m.push({
        label: targetNames.length > 1 ? `删除（已选 ${targetNames.length} 项）` : '删除',
        fn: () => doDelete(targetNames),
      });
    } else {
      if (onOpenTerminalAt) m.push({ label: '在当前目录打开终端', fn: () => onOpenTerminalAt(hostId, cwd) });
      if (shelfCount > 0) {
        m.push({ label: `📥 从网盘中转站复制到此目录 (${shelfCount})`, fn: () => pullFromDriveShelf(cwd, 'copy') });
        m.push({ label: `✂️ 从网盘中转站移动到此目录 (${shelfCount})`, fn: () => pullFromDriveShelf(cwd, 'move') });
      }
      m.push({ label: '⭐ 收藏当前目录到中转站', fn: bookmarkCurrentDir });
      m.push({ label: '新建文件夹', fn: doNewDir });
      m.push({ label: '新建文件', fn: doNewFile });
      if (clipN > 0) m.push({ label: `粘贴（${clipN} 项）`, fn: paste });
      m.push({ label: '上传文件', fn: () => uploadRef.current?.click() });
      m.push({ label: '刷新', fn: () => list(cwd) });
    }
    return m;
  };

  const dirCount = entries.filter((e) => e.type === 'd').length;
  const fileCount = entries.length - dirCount;
  const selBytes = entries.filter((e) => sel.has(e.name) && e.type !== 'd').reduce((sum, e) => sum + (Number(e.size) || 0), 0);

  return (
    <div className="fm-wrap" onMouseDown={onListMouseDown}>
      <div className="fm-header-bar">
        {/* Row 1: Navigation, Clickable Breadcrumbs / Path Input, Quick Filter & Terminal */}
        <div className="fm-nav-row">
          <button
            className="btn btn-sm fm-icon-btn"
            title="返回上一级"
            disabled={(displayPath || cwd || '/') === '/'}
            onClick={() => {
              const base = displayPath || cwd || '/';
              const parent = base.replace(/\/[^/]*\/?$/, '') || '/';
              if (isNavigating && parent === cwd) cancelNavigation();
              else list(parent);
            }}
          >
            ↑
          </button>
          {!mobile && (
            <button
              className={'btn btn-sm fm-refresh-btn' + (isNavigating || refreshing ? ' spinning' : '')}
              title={isNavigating ? '正在加载目录…' : '刷新目录'}
              onClick={() => list(displayPath || cwd || '/')}
            >
              <span className="fm-refresh-icon" aria-hidden="true">↻</span>
            </button>
          )}

          {editingPath ? (
            <input
              ref={pathInputRef}
              className="fm-path"
              value={pathInput}
              autoFocus
              onChange={(e) => setPathInput(e.target.value)}
              onBlur={() => setEditingPath(false)}
              onKeyDown={(e) => {
                if (e.key === 'Enter' && pathInput.startsWith('/')) list(pathInput.replace(/\/+$/, '') || '/');
                else if (e.key === 'Escape') { setPathInput(displayPath || cwd); setEditingPath(false); }
              }}
              title="输入绝对路径回车跳转，Esc 取消"
            />
          ) : (
            <div
              ref={breadcrumbRef}
              className={'fm-breadcrumbs' + (isNavigating ? ' loading' : '')}
              title="点击路径层级快速跳转；点击空白处手动编辑路径"
              onClick={(e) => {
                if (e.target.closest('.fm-crumb-btn')) return;
                setPathInput(displayPath || '/');
                setEditingPath(true);
              }}
            >
              {breadcrumbs.map((bc, idx) => {
                const isLast = idx === breadcrumbs.length - 1;
                const isPendingCrumb = isLast && isNavigating && navTarget !== INIT_NAV_SENTINEL;
                return (
                  <React.Fragment key={bc.path}>
                    {idx > 1 && <span className="fm-crumb-sep">/</span>}
                    <button
                      type="button"
                      className={'fm-crumb-btn' + (isLast ? ' cur' : '') + (isPendingCrumb ? ' pending' : '')}
                      onClick={() => {
                        if (isNavigating && bc.path === cwd) cancelNavigation();
                        else list(bc.path);
                      }}
                    >
                      {bc.label}
                      {isPendingCrumb && <span className="spinner-dot fm-crumb-spin" aria-hidden="true" />}
                    </button>
                  </React.Fragment>
                );
              })}
            </div>
          )}

          {mobile ? (
            <>
              <button
                type="button"
                className={'btn btn-sm fm-icon-btn' + (mobileFilterOpen || filterKw ? ' active' : '')}
                title="过滤当前目录"
                onClick={() => {
                  if (mobileFilterOpen && !filterKw) setMobileFilterOpen(false);
                  else setMobileFilterOpen((v) => !v);
                }}
              >
                🔍
              </button>
              <button
                className={'btn btn-sm fm-icon-btn fm-refresh-btn' + (isNavigating || refreshing ? ' spinning' : '')}
                title={isNavigating ? '正在加载目录…' : '刷新目录'}
                onClick={() => list(displayPath || cwd || '/')}
              >
                <span className="fm-refresh-icon" aria-hidden="true">↻</span>
              </button>
              {onOpenTerminalAt && (
                <button
                  className="btn btn-sm fm-icon-btn"
                  title={`在当前目录 (${cwd || '/'}) 打开终端`}
                  onClick={() => onOpenTerminalAt(hostId, cwd || '/')}
                >
                  &gt;_
                </button>
              )}
            </>
          ) : (
            <>
              <input
                className="fm-filter-input"
                value={filterKw}
                onChange={(e) => setFilterKw(e.target.value)}
                placeholder="过滤文件名…"
                title="快速过滤当前目录内的文件与文件夹"
              />
              {onOpenTerminalAt && (
                <button
                  className="btn btn-sm"
                  title={`在当前目录 (${cwd || '/'}) 打开终端`}
                  onClick={() => onOpenTerminalAt(hostId, cwd || '/')}
                >
                  &gt;_ 终端
                </button>
              )}
            </>
          )}
        </div>

        {mobile && (mobileFilterOpen || filterKw) && (
          <div className="fm-mobile-filter-row">
            <input
              className="fm-filter-input"
              value={filterKw}
              autoFocus={mobileFilterOpen && !filterKw}
              onChange={(e) => setFilterKw(e.target.value)}
              placeholder="过滤当前目录文件名…"
            />
            {filterKw && (
              <button type="button" className="btn btn-sm fm-icon-btn" title="清空过滤" onClick={() => setFilterKw('')}>×</button>
            )}
          </div>
        )}

        {/* Row 2: Desktop full toolbar / Mobile clean contextual single row */}
        <input ref={uploadRef} type="file" multiple style={{ display: 'none' }} onChange={(e) => { doUpload(e.target.files); e.target.value = ''; }} />
        {mobile ? (
          <div className={'fm-actions-row fm-mobile-actions' + (sel.size > 0 ? ' has-sel' : '')}>
            {sel.size > 0 ? (
              <>
                <button
                  type="button"
                  className="btn btn-sm fm-sel-clear-btn"
                  title="取消选中"
                  onClick={() => setSel(new Set())}
                >
                  ✕ 已选 {sel.size}
                </button>
                <div className="fm-mobile-act-scroll">
                  <button className="btn btn-sm" onClick={() => doCopyOrCut('copy')}>复制</button>
                  <button className="btn btn-sm" onClick={() => doCopyOrCut('cut')}>剪切</button>
                  {sel.size === 1 && one()?.type !== 'd' && (
                    <button className="btn btn-sm" onClick={() => { const o = one(); o && download(o.name); }}>下载</button>
                  )}
                  <button className="btn btn-sm" onClick={() => pushToDriveShelf(Array.from(sel))}>🧺 中转篮</button>
                  <button className="btn btn-sm" onClick={doCompress}>压缩</button>
                  <button className="btn btn-sm danger" onClick={() => doDelete(Array.from(sel))}>删除</button>
                </div>
              </>
            ) : (
              <>
                <div className="fm-new-wrap">
                  <button className="btn btn-sm" onClick={() => setNewMenu(!newMenu)}>＋ 新建</button>
                  {newMenu && (
                    <div className="fm-new-menu" onMouseDown={(e) => e.stopPropagation()}>
                      <button className="fm-menu-item" onClick={() => { setNewMenu(false); doNewDir(); }}>📁 文件夹</button>
                      <button className="fm-menu-item" onClick={() => { setNewMenu(false); doNewFile(); }}>📄 文件</button>
                    </div>
                  )}
                </div>
                <button className="btn btn-sm" onClick={() => uploadRef.current?.click()}>上传</button>
                {clipN > 0 && (
                  <>
                    <button className="btn btn-sm primary" onClick={paste}>粘贴 ({clipN})</button>
                    <button className="btn btn-sm" title="清空剪贴板" onClick={cancelClip}>清空剪贴板</button>
                  </>
                )}
                <button className="btn btn-sm" style={{ marginLeft: 'auto' }} onClick={openTrash}>回收站</button>
              </>
            )}
          </div>
        ) : (
        <div className="fm-actions-row">
          <div className="fm-new-wrap">
            <button className="btn btn-sm" onClick={() => setNewMenu(!newMenu)}>＋ 新建</button>
            {newMenu && (
              <div className="fm-new-menu" onMouseDown={(e) => e.stopPropagation()}>
                <button className="fm-menu-item" onClick={() => { setNewMenu(false); doNewDir(); }}>📁 文件夹</button>
                <button className="fm-menu-item" onClick={() => { setNewMenu(false); doNewFile(); }}>📄 文件</button>
              </div>
            )}
          </div>
          <button className="btn btn-sm" onClick={() => uploadRef.current?.click()}>上传</button>
          <button
            className="btn btn-sm"
            disabled={!sel.size}
            onClick={() => doCopyOrCut('copy')}
            onDragOver={(ev) => { if (!isHostDrag(ev)) ev.preventDefault(); }}
            onDrop={(ev) => {
              if (isHostDrag(ev)) return;
              ev.preventDefault();
              ev.stopPropagation();
              const rowsRaw = ev.dataTransfer.getData('application/x-sp-fm-rows');
              if (rowsRaw) {
                try {
                  const payload = JSON.parse(rowsRaw);
                  if (payload?.items?.length) addFsClipboard('copy', payload.items);
                } catch {}
              }
            }}
            title="复制选中（支持同机/跨机 SSH 粘贴）"
          >
            复制
          </button>
          <button className="btn btn-sm" disabled={!sel.size} onClick={() => doCopyOrCut('cut')}>剪切</button>
          <button className="btn btn-sm" disabled={pasteDisabled} onClick={paste}>粘贴{clipN > 0 ? ` (${clipN})` : ''}</button>
          <button className="btn btn-sm" disabled={!sel.size} onClick={doCompress}>压缩</button>
          <button className="btn btn-sm" disabled={sel.size !== 1 || one()?.type === 'd'} onClick={() => { const o = one(); o && download(o.name); }}>下载</button>
          <button className="btn btn-sm" onClick={openTrash}>回收站</button>
          <button className="btn btn-sm" disabled={!sel.size} onClick={() => doDelete(Array.from(sel))}>删除</button>

          {clipN > 0 && (() => {
            const hostSet = new Set(clipState.items.map((it) => it.host));
            const firstIt = clipState.items[0];
            const firstHostName = firstIt ? hostNameOf(firstIt.host) : '';
            return (
              <div
                className="fm-clip-wrap"
                ref={clipWrapRef}
                draggable
                onDragStart={(ev) => {
                  if (ev.target.closest('.fm-clip-paths-dropdown, .fm-clip-cancel')) return;
                  startClipBatchDrag(ev);
                }}
                onDragOver={(ev) => { if (!isHostDrag(ev)) ev.preventDefault(); }}
                onDrop={(ev) => {
                  if (isHostDrag(ev)) return;
                  ev.preventDefault();
                  ev.stopPropagation();
                  const rowsRaw = ev.dataTransfer.getData('application/x-sp-fm-rows');
                  if (rowsRaw) {
                    try {
                      const payload = JSON.parse(rowsRaw);
                      if (payload?.items?.length) addFsClipboard('copy', payload.items);
                    } catch {}
                  }
                }}
                title="可按住直接拖入右侧中转篮，或点击展开逐条拖拽"
              >
                <span className="fm-clip-tag">
                  {clipState.op === 'cut' ? '已剪切' : '已复制'} {clipN} 项{hostSet.size > 1 ? `（跨 ${hostSet.size} 台）` : ` · ${firstHostName}`}:
                </span>
                <button
                  type="button"
                  className="fm-clip-path-btn"
                  draggable
                  onDragStart={startClipBatchDrag}
                  onClick={() => setClipPop(!clipPop)}
                  title="展开/折叠跨机剪贴板列表（也可直接拖入右侧中转篮）"
                >
                  <span className="fm-clip-single-path">
                    {hostSet.size > 1 ? `[${firstHostName}] ${firstIt?.path}` : firstIt?.path}
                  </span>
                  <span className="fm-clip-arrow">{clipPop ? '▴' : '▾'}</span>
                </button>
                <button type="button" className="fm-clip-cancel" title="清空剪贴板" onClick={cancelClip}>取消</button>

                {clipPop && (
                  <div
                    className={'fm-clip-paths-dropdown' + (clipDragging ? ' dragging' : '')}
                    onClick={(e) => e.stopPropagation()}
                    onMouseDown={(e) => e.stopPropagation()}
                  >
                    {clipState.items.map((it, i) => (
                      <div
                        key={`${it.host}:${it.path}`}
                        className="fm-clip-path-line"
                        draggable
                        onMouseDown={(e) => e.stopPropagation()}
                        onDragStart={(ev) => {
                          ev.stopPropagation();
                          ev.dataTransfer.setData('application/x-sp-clip-item', JSON.stringify(it));
                          ev.dataTransfer.setData('application/x-omnipulse-shelf-items', JSON.stringify(clipItemsToShelfPayload([it])));
                          ev.dataTransfer.setData('text/plain', it.path);
                          ev.dataTransfer.effectAllowed = 'copy';
                          setClipDragging(true);
                          window.dispatchEvent(new CustomEvent('omnipulse-shelf-native-drag', { detail: { active: true } }));
                        }}
                        onDragEnd={(ev) => { ev.stopPropagation(); setClipDragging(false); }}
                        title={`按住拖到文件列表直接复制，或拖入右侧中转篮 · [${hostNameOf(it.host)}] ${it.path}`}
                      >
                        <span className="fm-clip-path-idx">{i + 1}.</span>
                        <span className="fm-clip-path-host">{hostNameOf(it.host)}</span>
                        <span className="fm-clip-path-text">{it.path}</span>
                        <button
                          type="button"
                          className="fm-clip-item-del"
                          title="移除"
                          onMouseDown={(e) => e.stopPropagation()}
                          onClick={(e) => cancelClipItem(it.host, it.path, e)}
                        >
                          ×
                        </button>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            );
          })()}
        </div>
        )}
      </div>

      {transfer && (
        <div className="fm-transfer-bar">
          <div className="fm-transfer-info">
            <span className="fm-transfer-title">{transfer.title}</span>
            <span className="fm-transfer-detail">{transfer.detail}</span>
            <span className="fm-transfer-speed">{transfer.speed} · {transfer.pct}%</span>
            {transfer.canCancel && (
              <button className="btn btn-sm danger" onClick={() => { abortUploadRef.current = true; }}>取消</button>
            )}
          </div>
          <div className="fm-transfer-track">
            <div className="fm-transfer-fill" style={{ width: `${transfer.pct}%` }} />
          </div>
        </div>
      )}

      {err && (
        <div className="fm-err" style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
          <span style={{ minWidth: 0, flex: 1 }}>{err}</span>
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6, flexShrink: 0 }}>
            <button
              className="btn btn-sm"
              onClick={() => {
                const retryPath = lastFailedPath || cwd;
                setErr('');
                setLastFailedPath('');
                if (!retryPath) {
                  setConnectionVersion((v) => v + 1);
                } else {
                  list(retryPath);
                }
              }}
            >
              {lastFailedPath && lastFailedPath !== cwd ? '重试打开' : '重试连接'}
            </button>
            <button
              type="button"
              className="btn btn-sm"
              title="关闭提示"
              onClick={() => { setErr(''); setLastFailedPath(''); }}
            >
              ×
            </button>
          </span>
        </div>
      )}

      {/* File List — natively registered as a Drive Shelf drop target for ssh:<hostId> at cwd */}
      <div
        ref={listRef}
        className={'fm-list' + (fmDrag ? ' drag' : '') + (isNavigating ? ' fm-navigating' : '') + (!isNavigating && refreshing ? ' fm-refreshing' : '')}
        data-mount-id={sshMountId}
        data-mount-name={sshMountName}
        data-dest-dir={cwd || '/'}
        onDragOver={(ev) => {
          if (isHostDrag(ev)) {
            if (fmDrag) setFmDrag(false);
            if (dropFolder) setDropFolder(null);
            return;
          }
          ev.preventDefault();
          ev.dataTransfer.dropEffect = 'copy';
          if (!fmDrag) setFmDrag(true);
        }}
        onDragLeave={(ev) => {
          if (ev.currentTarget === ev.target || !ev.currentTarget.contains(ev.relatedTarget)) {
            setFmDrag(false);
            setDropFolder(null);
          }
        }}
        onDrop={(ev) => handleDropToTarget(ev, cwd, null)}
        onContextMenu={(e) => {
          e.preventDefault();
          setMenu({ x: e.clientX, y: e.clientY, name: null });
        }}
      >
        <div className="fm-row fm-head">
          <span className="fm-name fm-sortable" onClick={() => toggleSort('name')} title="点击按名称排序">
            名称 {sortBy === 'name' && <span className="sort-arrow">{sortOrder === 'asc' ? '▲' : '▼'}</span>}
          </span>
          <span className="fm-size fm-sortable" onClick={() => toggleSort('size')} title="点击按大小排序">
            大小 {sortBy === 'size' && <span className="sort-arrow">{sortOrder === 'asc' ? '▲' : '▼'}</span>}
          </span>
          <span className="fm-time fm-sortable" onClick={() => toggleSort('mtime')} title="点击按修改时间排序">
            修改时间 {sortBy === 'mtime' && <span className="sort-arrow">{sortOrder === 'asc' ? '▲' : '▼'}</span>}
          </span>
          {mobile && <span className="fm-head-mob-ops">操作</span>}
          {isWorking && !transfer && <div className="fm-progress-bar" aria-hidden="true" />}
        </div>
        {isNavigating ? (
          <div className="fm-nav-loading" role="status" aria-live="polite">
            <div className="fm-skeleton-list" aria-hidden="true">
              {SKELETON_WIDTHS.map((w, idx) => (
                <div key={idx} className="fm-row fm-skeleton-row">
                  <span className="fm-name">
                    <span className="fm-skel fm-skel-icon" />
                    <span className="fm-skel fm-skel-name" style={{ width: w, animationDelay: `${idx * 70}ms` }} />
                  </span>
                  <span className="fm-size">
                    <span className="fm-skel fm-skel-size" style={{ animationDelay: `${idx * 70}ms` }} />
                  </span>
                  <span className="fm-time">
                    <span className="fm-skel fm-skel-time" style={{ animationDelay: `${idx * 70}ms` }} />
                  </span>
                </div>
              ))}
            </div>
            <div className="fm-nav-pill">
              <span className="spinner-dot" />
              <span className="fm-nav-pill-text">
                {navTarget === INIT_NAV_SENTINEL
                  ? '正在加载目录…'
                  : `正在打开 ${baseNameOf(navTarget)}…`}
              </span>
              {cwd && (
                <button
                  type="button"
                  className="fm-nav-cancel"
                  onClick={cancelNavigation}
                  title="取消加载并返回上一目录"
                >
                  取消
                </button>
              )}
            </div>
          </div>
        ) : (
          <>
            {sorted.length === 0 && (
              <div className="fm-empty">
                {q ? `没有匹配「${filterKw}」的项目` : '空目录（可从桌面拖入上传，或直接从右下角网盘中转站拖入文件）'}
              </div>
            )}
            {sorted.map((e) => {
          const isSelected = sel.has(e.name);
          const isDropTarget = dropFolder === e.name && e.type === 'd';
          return (
            <div
              key={e.name}
              data-name={e.name}
              data-mount-id={e.type === 'd' ? sshMountId : undefined}
              data-mount-name={e.type === 'd' ? sshMountName : undefined}
              data-dest-dir={e.type === 'd' ? full(e.name) : undefined}
              className={'fm-row' + (isSelected ? ' on' : '') + (isDropTarget ? ' drop-target' : '')}
              draggable={!mobile && isSelected}
              onDragStart={(ev) => { if (!mobile) startRowDrag(ev, e); }}
              onDragOver={(ev) => {
                if (isHostDrag(ev)) {
                  if (dropFolder) setDropFolder(null);
                  return;
                }
                ev.preventDefault();
                ev.stopPropagation();
                if (e.type === 'd') {
                  if (dropFolder !== e.name) setDropFolder(e.name);
                } else if (dropFolder) {
                  setDropFolder(null);
                }
              }}
              onDragLeave={(ev) => {
                if (e.type === 'd' && !ev.currentTarget.contains(ev.relatedTarget)) {
                  if (dropFolder === e.name) setDropFolder(null);
                }
              }}
              onDrop={(ev) => {
                if (isHostDrag(ev)) return;
                if (e.type === 'd') handleDropToTarget(ev, full(e.name), e.name);
                else handleDropToTarget(ev, cwd, null);
              }}
              onClick={(ev) => {
                if (justLassoedRef.current) return;
                const now = Date.now();
                if (!ev.ctrlKey && !ev.metaKey && lastTapRef.current.name === e.name && (now - lastTapRef.current.at) <= DBL_TAP_MS) {
                  lastTapRef.current = { name: '', at: 0 };
                  suppressDblUntilRef.current = now + 500;
                  e.type === 'd' ? list(full(e.name)) : openEditor(e.name);
                  return;
                }
                lastTapRef.current = { name: e.name, at: now };
                setSel((prev) => {
                  const next = ev.ctrlKey || ev.metaKey ? new Set(prev) : new Set();
                  next.has(e.name) && (ev.ctrlKey || ev.metaKey) ? next.delete(e.name) : next.add(e.name);
                  return next;
                });
              }}
              onDoubleClick={() => {
                const now = Date.now();
                if (now < suppressDblUntilRef.current) return;
                lastTapRef.current = { name: '', at: 0 };
                suppressDblUntilRef.current = now + 500;
                e.type === 'd' ? list(full(e.name)) : openEditor(e.name);
              }}
              onContextMenu={(ev) => {
                ev.preventDefault();
                ev.stopPropagation();
                lastTapRef.current = { name: '', at: 0 };
                if (!sel.has(e.name)) setSel(new Set([e.name]));
                setMenu({ x: ev.clientX, y: ev.clientY, name: e.name });
              }}
            >
              <span className="fm-name" style={{ display: 'flex', alignItems: 'center', gap: 4 }}>
                <span
                  className="fm-drag-handle"
                  style={{ flex: 1, minWidth: 0, overflow: 'hidden', textOverflow: 'ellipsis' }}
                  draggable={!mobile}
                  onDragStart={(ev) => {
                    if (mobile) return;
                    ev.stopPropagation();
                    startRowDrag(ev, e);
                  }}
                >
                  <svg width="13" height="13" viewBox="0 0 16 16" style={{ display: 'inline-block', verticalAlign: '-2px', marginRight: 6 }}>
                    {e.type === 'd'
                      ? <path d="M1.5 3.5h4.6l1.4 1.8h7v7.2a1.3 1.3 0 0 1-1.3 1.3H2.8a1.3 1.3 0 0 1-1.3-1.3V3.5z" fill="none" stroke="var(--accent)" strokeWidth="1.4" strokeLinejoin="round" />
                      : <g><path d="M3.5 1.5h6l3 3v10h-9z" fill="none" stroke="var(--muted)" strokeWidth="1.4" strokeLinejoin="round" /><path d="M9.5 1.5v3h3" fill="none" stroke="var(--muted)" strokeWidth="1.2" /></g>}
                  </svg>
                  {e.name}
                </span>
                {!mobile && (
                <button
                  type="button"
                  className="fm-row-shelf-drag"
                  title="放入全局网盘中转站（或按住拖到右下角悬浮篮）"
                  onMouseDown={(ev) => {
                    ev.stopPropagation();
                    const startX = ev.clientX;
                    const startY = ev.clientY;
                    const dragNames = sel.has(e.name) ? Array.from(sel) : [e.name];
                    const items = toShelfItems(dragNames);
                    let started = false;
                    const onMove = (mv) => {
                      if (!started && Math.hypot(mv.clientX - startX, mv.clientY - startY) >= 6) {
                        started = true;
                        getDriveShelf()?.beginNativeDragToShelf(items, mv.clientX, mv.clientY);
                      }
                    };
                    const onUp = () => {
                      window.removeEventListener('mousemove', onMove, true);
                      window.removeEventListener('mouseup', onUp, true);
                    };
                    window.addEventListener('mousemove', onMove, true);
                    window.addEventListener('mouseup', onUp, true);
                  }}
                  onClick={(ev) => {
                    ev.stopPropagation();
                    lastTapRef.current = { name: '', at: 0 };
                    const targetNames = sel.has(e.name) && sel.size > 1 ? Array.from(sel) : [e.name];
                    pushToDriveShelf(targetNames);
                  }}
                  onDoubleClick={(ev) => ev.stopPropagation()}
                >
                  🧺
                </button>
                )}
              </span>
              <span className="fm-size">{mobile && e.type === 'd' ? '' : fmtSize(e.size, e.type === 'd')}</span>
              <span className="fm-time">{fmtTime(e.mtime)}</span>
              {mobile && (
                <span className="fm-row-mob-ops" onClick={(ev) => ev.stopPropagation()} onDoubleClick={(ev) => ev.stopPropagation()}>
                  <button
                    type="button"
                    className="fm-mob-op-btn"
                    title="放入网盘中转篮"
                    onClick={(ev) => {
                      ev.stopPropagation();
                      lastTapRef.current = { name: '', at: 0 };
                      const targetNames = sel.has(e.name) && sel.size > 1 ? Array.from(sel) : [e.name];
                      pushToDriveShelf(targetNames);
                    }}
                  >
                    🧺
                  </button>
                  <button
                    type="button"
                    className="fm-mob-op-btn"
                    title="更多操作"
                    onClick={(ev) => {
                      ev.stopPropagation();
                      lastTapRef.current = { name: '', at: 0 };
                      if (!sel.has(e.name)) setSel(new Set([e.name]));
                      const rect = ev.currentTarget.getBoundingClientRect();
                      setMenu({ x: rect.right - 160, y: rect.bottom + 4, name: e.name });
                    }}
                  >
                    ⋯
                  </button>
                </span>
              )}
            </div>
          );
        })}
          </>
        )}
        {lasso && (
          <div className="fm-lasso" style={{ left: lasso.left, top: lasso.top, width: lasso.width, height: lasso.height }} />
        )}
      </div>

      {/* Bottom Status Bar */}
      <div className="fm-status-bar">
        <span>
          {isNavigating ? (
            <span className="fm-status-busy">
              <span className="spinner-dot fm-status-spin" />
              {navTarget === INIT_NAV_SENTINEL ? '正在连接并加载目录…' : `正在加载 ${navTarget}…`}
            </span>
          ) : (
            <>
              共 {entries.length} 项（{dirCount} 文件夹 · {fileCount} 文件）
              {sel.size > 0 ? ` · 已选 ${sel.size} 项${selBytes > 0 ? ` (${fmtSize(selBytes, false)})` : ''}` : ''}
              {refreshing && (
                <span className="fm-status-busy" style={{ marginLeft: 10 }}>
                  <span className="spinner-dot fm-status-spin" />
                  正在刷新…
                </span>
              )}
              {!refreshing && isBusy && (
                <span className="fm-status-busy" style={{ marginLeft: 10 }}>
                  <span className="spinner-dot fm-status-spin" />
                  {busyLabel}
                </span>
              )}
            </>
          )}
        </span>
        <span className="fm-status-hint" style={{ display: 'inline-flex', alignItems: 'center', gap: 10 }}>
          <span>支持与右下角网盘中转篮双向拖拽互传</span>
        </span>
      </div>

      {trashOpen && (
        <div className="overlay" onMouseDown={(e) => e.target === e.currentTarget && setTrashOpen(false)}>
          <div className="modal fm-trash-modal">
            <div className="modal-title">回收站（删除的文件在这里，可恢复）</div>
            <div className="fm-trash-list">
              {trashLoading && <div className="fm-loading fm-loading-inline"><span className="spinner-dot" /><span>加载中…</span></div>}
              {!trashLoading && trashItems.length === 0 && <div className="fm-loading">回收站是空的</div>}
              {trashItems.map((it) => (
                <div key={it.trashPath} className="fm-trash-row">
                  <div className="fm-trash-info">
                    <div className="fm-trash-name">{it.name}</div>
                    <div className="fm-trash-orig">{it.origPath}</div>
                  </div>
                  <button className="btn btn-sm" onClick={() => trashRestore(it)}>恢复</button>
                  <button className="btn btn-sm danger" onClick={() => { if (confirm('彻底删除「' + it.name + '」？不可恢复')) trashPurge(it); }}>彻底删除</button>
                </div>
              ))}
            </div>
            <div className="modal-actions">
              {trashItems.length > 0 && <button className="btn danger" onClick={() => { if (confirm('清空回收站？全部彻底删除，不可恢复')) trashPurge(null); }}>清空回收站</button>}
              <button className="btn" onClick={() => setTrashOpen(false)}>关闭</button>
            </div>
          </div>
        </div>
      )}

      {menu && (
        <div className="fm-menu" style={{ left: Math.max(8, Math.min(menu.x, window.innerWidth - 230)), top: Math.max(8, Math.min(menu.y, window.innerHeight - 320)) }} onMouseDown={(ev) => ev.stopPropagation()}>
          {menuItems().map((it) => (
            <button
              key={it.label}
              className="fm-menu-item"
              onMouseDown={(ev) => ev.stopPropagation()}
              onClick={(ev) => {
                ev.stopPropagation();
                setMenu(null);
                it.fn();
              }}
            >
              {it.label}
            </button>
          ))}
        </div>
      )}

      {propsInfo && (
        <div className="overlay" onMouseDown={(e) => e.target === e.currentTarget && setPropsInfo(null)}>
          <div className="modal fm-props">
            <div className="modal-title">属性与权限</div>
            <div className="fm-props-grid">
              <span>名称</span><span>{propsInfo.name}</span>
              <span>路径</span><span>{propsInfo.path}</span>
              <span>大小</span><span>{fmtSize(propsInfo.size, false)}</span>
              <span>权限</span><span>{propsInfo.perms}（{propsInfo.permsOctal}）</span>
              <span>所有者</span><span>{propsInfo.owner} : {propsInfo.group}</span>
              <span>修改时间</span><span>{new Date(propsInfo.mtime).toLocaleString()}</span>
            </div>
            <div className="fm-chmod-row">
              <span style={{ fontSize: 12, color: 'var(--muted)' }}>chmod：</span>
              <input
                className="fm-chmod-input"
                value={chmodVal}
                onChange={(e) => setChmodVal(e.target.value)}
                placeholder="755"
              />
              {['600', '644', '755'].map((p) => (
                <button key={p} type="button" className="btn btn-sm" onClick={() => setChmodVal(p)}>{p}</button>
              ))}
              <label style={{ fontSize: 12, display: 'inline-flex', alignItems: 'center', gap: 4, marginLeft: 'auto' }}>
                <input type="checkbox" checked={chmodRec} onChange={(e) => setChmodRec(e.target.checked)} />
                递归
              </label>
              <button type="button" className="btn btn-sm primary" disabled={chmodBusy} onClick={applyChmod}>
                {chmodBusy ? '应用中…' : '应用'}
              </button>
            </div>
            <div className="modal-actions">
              <button className="btn" onClick={() => setPropsInfo(null)}>关闭</button>
            </div>
          </div>
        </div>
      )}

      {editing && (() => {
        const isDirty = editing.content !== editing.origContent;
        const lineCount = Math.max(1, editing.content.split('\n').length);
        const hasCrlf = editing.content.includes('\r\n');
        const closeEditor = () => {
          if (isDirty && !confirm('文件有未保存的修改，确定放弃修改并关闭吗？')) return;
          setEditing(null);
        };
        return (
          <div className="overlay" onMouseDown={(e) => e.target === e.currentTarget && closeEditor()}>
            <div className="modal fm-editor">
              <div className="fm-editor-hdr">
                <div className="fm-editor-title">
                  <span>{editing.path}</span>
                  {isDirty && <span className="fm-editor-dirty">● 未保存</span>}
                  {!isDirty && editing.savedTip && <span className="fm-editor-saved">{editing.savedTip}</span>}
                </div>
                <div className="fm-editor-meta">
                  <span>{lineCount} 行 · {editing.content.length} 字符</span>
                  <button
                    type="button"
                    className="btn btn-sm"
                    title="切换 LF / CRLF 换行符"
                    onClick={() => {
                      const nextContent = hasCrlf
                        ? editing.content.replace(/\r\n/g, '\n')
                        : editing.content.replace(/\r?\n/g, '\r\n');
                      setEditing({ ...editing, content: nextContent, savedTip: '' });
                    }}
                  >
                    换行: {hasCrlf ? 'CRLF (点此转LF)' : 'LF'}
                  </button>
                </div>
              </div>

              <div className="fm-editor-body">
                <div className="fm-editor-gutter" ref={editorGutterRef}>
                  {Array.from({ length: lineCount }, (_, i) => <div key={i + 1}>{i + 1}</div>)}
                </div>
                <textarea
                  ref={editorTextareaRef}
                  className="fm-editor-text"
                  value={editing.content}
                  onChange={(e) => setEditing({ ...editing, content: e.target.value, savedTip: '' })}
                  onScroll={(e) => {
                    if (editorGutterRef.current) editorGutterRef.current.scrollTop = e.target.scrollTop;
                  }}
                  onKeyDown={(e) => {
                    if ((e.ctrlKey || e.metaKey) && (e.key === 's' || e.key === 'S')) {
                      e.preventDefault();
                      saveEditor(false);
                    } else if (e.key === 'Tab') {
                      e.preventDefault();
                      const ta = e.target;
                      const start = ta.selectionStart;
                      const end = ta.selectionEnd;
                      const next = editing.content.slice(0, start) + '  ' + editing.content.slice(end);
                      setEditing({ ...editing, content: next, savedTip: '' });
                      requestAnimationFrame(() => { ta.selectionStart = ta.selectionEnd = start + 2; });
                    }
                  }}
                  spellCheck={false}
                />
              </div>

              <div className="modal-actions">
                <button className="btn" onClick={closeEditor}>关闭</button>
                <button className="btn" disabled={editing.saving} onClick={() => saveEditor(false)}>
                  {editing.saving ? '保存中…' : '保存 (Ctrl+S)'}
                </button>
                <button className="btn primary" disabled={editing.saving} onClick={() => saveEditor(true)}>
                  保存并关闭
                </button>
              </div>
            </div>
          </div>
        );
      })()}
    </div>
  );
}

export default React.memo(FileManager);
