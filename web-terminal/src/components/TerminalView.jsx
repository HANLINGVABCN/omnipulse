import React, { useEffect, useRef, useState } from 'react';
import { Terminal } from '@xterm/xterm';
import { FitAddon } from '@xterm/addon-fit';
import '@xterm/xterm/css/xterm.css';
import { ws } from '../ws.js';
import {api} from '../api.js';
import {attachTerminalHistory} from '../terminal-history.js';
import TerminalKeyboard from './TerminalKeyboard.jsx';
import TerminalSnippetsBar from './TerminalSnippetsBar.jsx';
import { terminalKey, modifiedTerminalInput } from '../terminalKeys.js';

// 每个终端会话一个实例；session = { id, hostId, title }
const connectedPrinted = new Set();

function TerminalView({ session, host=null, active, pendingCwd, onClearPendingCwd, mobile=false, keyboardOpen=false, onToast=null }) {
  const ref = useRef(null);
  const termRef = useRef(null);
  const fitRef = useRef(null);
  const fitFrame = useRef(null);
  const historyRef=useRef(null);
  const scheduleFitRef=useRef(null);
  const [persistMode, setPersistMode] = useState('');
  const [remoteOs, setRemoteOs] = useState('');
  const [installingTmux, setInstallingTmux] = useState(false);
  const [modifiers, setModifiers] = useState({ ctrl:false, alt:false });
  const modifierRef=useRef(modifiers);
  const [fontSize,setFontSize]=useState(() => {
    try {
      const saved = Number(localStorage.getItem(mobile ? 'omnipulse-ssh-android-font' : 'omnipulse-ssh-term-font'));
      if (saved >= 10 && saved <= 22) return saved;
    } catch {}
    return mobile ? 14 : 13;
  });
  const adjustFont = (delta) => setFontSize((prev) => {
    const next = Math.min(22, Math.max(10, prev + delta));
    try { localStorage.setItem(mobile ? 'omnipulse-ssh-android-font' : 'omnipulse-ssh-term-font', String(next)); } catch {}
    return next;
  });
  const fontRef=useRef(fontSize);
  fontRef.current=fontSize;
  const changeModifiers=next => {modifierRef.current=next;setModifiers(next);};

  // 右键菜单
  const [menu, setMenu] = useState(null);

  // 终端内搜索 (Ctrl+F)
  const [searchOpen, setSearchOpen] = useState(false);
  const [searchKw, setSearchKw] = useState('');
  const [matches, setMatches] = useState([]);
  const [matchIdx, setMatchIdx] = useState(0);
  const searchInputRef = useRef(null);

  const sendInput = (data) => {
    if (!session?.id) return;
    if (mobile && (modifierRef.current.ctrl || modifierRef.current.alt)) {
      data=modifiedTerminalInput(data,modifierRef.current);
      changeModifiers({ctrl:false,alt:false});
    }
    historyRef.current?.input(data);
    ws.send({ type: 'term-input', sessionId: session.id, data });
  };

  const sendKey=(key,overrides) => {
    if (!session?.id) return;
    const modifiers={...modifierRef.current,...overrides};
    if (historyRef.current?.key({type:'keydown',key,ctrlKey:modifiers.ctrl,altKey:modifiers.alt,metaKey:false,shiftKey:false,preventDefault(){}}) === false) {
      changeModifiers({ctrl:false,alt:false});return;
    }
    const data=terminalKey(key,{...modifiers,applicationCursor:termRef.current?.modes.applicationCursorKeysMode || false});
    historyRef.current?.input(data);
    ws.send({type:'term-input',sessionId:session.id,data});
    changeModifiers({ctrl:false,alt:false});
  };

  useEffect(() => {
    if (!session?.id) return;
    const sid = session.id;
    const hostId = session.hostId;
    const computeTheme = () => {
      const cs = getComputedStyle(document.documentElement);
      const isLight = document.documentElement.getAttribute('data-resolved-mode') === 'light';
      const bg = cs.getPropertyValue('--ui-bg').trim() || cs.getPropertyValue('--bg').trim() || (isLight ? '#f8fafc' : '#0a0d13');
      const fg = cs.getPropertyValue('--ui-text').trim() || cs.getPropertyValue('--text').trim() || (isLight ? '#1e293b' : '#dfe4ee');
      const acc = cs.getPropertyValue('--ui-accent').trim() || cs.getPropertyValue('--accent').trim() || '#e2a85c';
      return isLight
        ? { background: bg, foreground: fg, cursor: acc, selectionBackground: 'rgba(59,130,246,0.22)', black: '#1e293b', red: '#dc2626', green: '#16a34a', yellow: '#ca8a04', blue: '#2563eb', magenta: '#9333ea', cyan: '#0891b2', white: '#475569' }
        : { background: bg, foreground: fg, cursor: acc, selectionBackground: 'rgba(79,140,255,0.35)', black: '#1b2030', red: '#ff6b6b', green: '#3dd68c', yellow: '#fbbf24', blue: '#4f8cff', magenta: '#c792ea', cyan: '#4dd0e1', white: '#dfe4ee' };
    };
    const term = new Terminal({
      allowProposedApi: true,
      fontSize,
      fontFamily: 'Consolas, "Courier New", monospace',
      cursorBlink: true,
      scrollback: 5000,
      theme: computeTheme(),
    });
    const fit = new FitAddon();
    term.loadAddon(fit);
    term.open(ref.current);
    termRef.current = term;
    fitRef.current = fit;
    const onThemeSync = () => { term.options.theme = computeTheme(); };
    window.addEventListener('omnipulse-theme-changed', onThemeSync);
    const themeMo = new MutationObserver(onThemeSync);
    themeMo.observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme', 'data-resolved-mode', 'data-mode'] });
    if (mobile) {
      const input=ref.current.querySelector('.xterm-helper-textarea');
      input?.setAttribute('autocapitalize','off');
      input?.setAttribute('autocorrect','off');
      input?.setAttribute('spellcheck','false');
      input?.setAttribute('inputmode','text');
    }
    const history=attachTerminalHistory(term,ref.current);historyRef.current=history;
    let historyLive=true;api('/terminal/history?host='+encodeURIComponent(hostId)).then(value=>{if(historyLive)history.setCommands(value.commands);}).catch(()=>{});

    // 选中即自动复制到系统剪贴板
    term.onSelectionChange(() => {
      const sel = term.getSelection();
      if (sel && sel.length > 0) {
        navigator.clipboard?.writeText(sel).catch(() => {});
      }
    });

    // 快捷键：Ctrl+V / Cmd+V / Ctrl+Shift+V 粘贴，Ctrl+C 选区复制 / 无选区发 ^C，Ctrl+Shift+C 复制，Ctrl+F 搜索
    const containerEl = ref.current;
    let lastNativePasteAt = 0;
    const onNativePaste = () => {
      lastNativePasteAt = performance.now();
    };
    containerEl?.addEventListener('paste', onNativePaste, true);

    term.attachCustomKeyEventHandler((ev) => {
      if (ev.isComposing) return true;
      if (ev.key === 'Escape' && document.body.classList.contains('dragging')) return false;
      const key = ev.key?.toLowerCase();
      const mod = ev.ctrlKey || ev.metaKey;
      // Ctrl+V / Cmd+V / Ctrl+Shift+V：交给浏览器原生 paste（兼容 HTTP/HTTPS/iframe 且无权限弹窗），未触发原生 paste 再回退 Clipboard API
      if (mod && !ev.altKey && key === 'v') {
        if (ev.type === 'keydown' && !ev.repeat) {
          const before = lastNativePasteAt;
          setTimeout(() => {
            if (live && lastNativePasteAt === before) {
              pasteClipboard(true);
            }
          }, 60);
        }
        return false;
      }
      // Ctrl+C 有选区时复制并清除选区，无选区时正常发 ^C (SIGINT)；Ctrl+Shift+C / Cmd+C 复制
      if (mod && !ev.altKey && key === 'c') {
        const sel = term.getSelection();
        if (ev.shiftKey || (ev.metaKey && !ev.ctrlKey) || sel) {
          if (ev.type === 'keydown') {
            ev.preventDefault();
            if (sel) {
              navigator.clipboard?.writeText(sel).catch(() => {});
              if (!ev.shiftKey && !ev.metaKey) term.clearSelection();
            }
          }
          return false;
        }
      }
      if (ev.type === 'keydown' && mod && !ev.shiftKey && !ev.altKey && key === 'f') {
        ev.preventDefault();
        setSearchOpen(true);
        setTimeout(() => searchInputRef.current?.focus(), 20);
        return false;
      }
      return history.key(ev);
    });

    try {
      if (containerEl && containerEl.clientWidth > 0 && containerEl.clientHeight > 0) fit.fit();
    } catch {}
    const initCwd = pendingCwd;
    if (initCwd && onClearPendingCwd) onClearPendingCwd();
    const attach = (cwdToUse) => ws.send({
      type: 'attach',
      sessionId: sid,
      hostId,
      cols: term.cols || 120,
      rows: term.rows || 30,
      ...(cwdToUse ? { cwd: cwdToUse } : {})
    });
    attach(initCwd);

    let lastErr = '';
    let needReset = false;
    const offs = [
      ws.on('term-data', (m) => { if (m.sessionId === sid) term.write(m.data); }),
      ws.on('term-replay', (m) => {
        if (m.sessionId === sid && m.data) { history.reset();term.reset(); term.write(m.data); }
      }),
      ws.on('terminal-history',m=>{if(m.hostId===hostId)history.setCommands(m.commands);}),
      ws.on('_close',()=>history.reset()),
      ws.on('status', (m) => {
        if (m.sessionId !== sid) return;
        if (m.persistMode) setPersistMode(m.persistMode);
        if (m.os) setRemoteOs(String(m.os));
        if (m.state === 'connected') {
          history.setToken(m.shellIntegration);
          lastErr = '';
          if (needReset) {
            needReset = false;
            term.reset();
          }
          const isPersisted = m.persistMode === 'tmux' || m.persistMode === 'screen';
          if (!connectedPrinted.has(sid)) {
            connectedPrinted.add(sid);
            if (!isPersisted && !m.reattached) {
              term.write('\x1b[32m✓ 已连接\x1b[0m' + (m.os ? '  ' + String(m.os).replace(/\n/g, ' · ') : '') + '\r\n\r\n');
            }
          }
          scheduleFitRef.current?.();
        } else if (m.state === 'error') {
          history.reset();
          needReset = true;
          if (m.message !== lastErr) {
            lastErr = m.message;
            term.write('\r\n\x1b[31m✗ ' + (m.message || '连接失败') + '\x1b[0m\r\n\r\n');
          }
        } else if (m.state === 'host-key-required') {
          history.reset();
          needReset = true;
          if (m.message !== lastErr) {
            lastErr = m.message;
            term.write('\r\n\x1b[33m● ' + m.message + '\x1b[0m\r\n\r\n');
          }
        } else if (m.state === 'closed') {
          history.reset();
          needReset = true;
          if (m.message !== lastErr) {
            lastErr = m.message;
            term.write('\r\n\x1b[33m⛔ ' + (m.message || '连接已断开') + '\x1b[0m\r\n\r\n');
          }
        }
      }),
      ws.on('_open', () => attach())
    ];
    term.onData((d) => sendInput(d));

    const fitNow = () => {
      try {
        if (ref.current && ref.current.clientWidth > 0 && ref.current.clientHeight > 0) {
          // The terminal itself has neutral CSS zoom, so mouse coordinates and
          // xterm's cell measurements use the same coordinate system.
          const wbEl = ref.current.closest('.op-ssh-wb');
          const uiZoom = parseFloat(wbEl?.style.getPropertyValue('--sp-ui-zoom')) || 1;
          const size = Math.round(fontRef.current * uiZoom * 10) / 10;
          if (term.options.fontSize !== size) term.options.fontSize = size;
          fit.fit();
          if (mobile) {
            try {
              term.refresh(0, Math.max(0, term.rows - 1));
              term.scrollToBottom();
            } catch {}
          }
          ws.send({ type: 'term-resize', sessionId: sid, cols: term.cols, rows: term.rows });
        }
      } catch {}
    };
    const scheduleFit = () => {
      cancelAnimationFrame(fitFrame.current);
      fitFrame.current = requestAnimationFrame(() => { fitFrame.current = null; fitNow(); });
    };
    scheduleFitRef.current=scheduleFit;
    scheduleFit();
    const ro = new ResizeObserver(scheduleFit);
    ro.observe(ref.current);
    window.addEventListener('resize', scheduleFit);
    window.addEventListener('omnipulse-ssh-zoom', scheduleFit);
    window.addEventListener('omnipulse-viewport-settled', scheduleFit);
    document.fonts?.addEventListener('loadingdone', scheduleFit);
    let live = true;
    document.fonts?.ready.then(() => { if (live) scheduleFit(); });

    return () => {
      containerEl?.removeEventListener('paste', onNativePaste, true);
      historyLive=false;history.dispose();historyRef.current=null;
      offs.forEach((f) => f());
      ro.disconnect();
      themeMo.disconnect();
      live = false;
      cancelAnimationFrame(fitFrame.current);
      window.removeEventListener('resize', scheduleFit);
      window.removeEventListener('omnipulse-ssh-zoom', scheduleFit);
      window.removeEventListener('omnipulse-viewport-settled', scheduleFit);
      document.fonts?.removeEventListener('loadingdone', scheduleFit);
      window.removeEventListener('omnipulse-theme-changed', onThemeSync);
      term.dispose();
      termRef.current = null;
      fitRef.current = null;
      scheduleFitRef.current=null;
    };
  }, [session?.id]);

  useEffect(() => {
    scheduleFitRef.current?.();
    if (!mobile) return;
    const t1 = setTimeout(() => scheduleFitRef.current?.(), 160);
    const t2 = setTimeout(() => scheduleFitRef.current?.(), 360);
    return () => { clearTimeout(t1); clearTimeout(t2); };
  }, [fontSize, keyboardOpen, searchOpen, modifiers.ctrl, modifiers.alt, mobile]);

  // 每次切回该终端或有新的目录跳转请求时：重新 attach 并重算尺寸
  const didMountAttach = useRef(false);
  useEffect(() => {
    if (active && session?.id) {
      if (!didMountAttach.current) {
        didMountAttach.current = true;
      } else {
        const cwdToUse = pendingCwd;
        if (cwdToUse && onClearPendingCwd) onClearPendingCwd();
        ws.send({
          type: 'attach',
          sessionId: session.id,
          hostId: session.hostId,
          ...(cwdToUse ? { cwd: cwdToUse } : {})
        });
      }
      setTimeout(() => {
        try {
          if (ref.current && ref.current.clientWidth > 0 && fitRef.current && termRef.current) {
            fitRef.current.fit();
            ws.send({ type: 'term-resize', sessionId: session.id, cols: termRef.current.cols, rows: termRef.current.rows });
            if (!mobile) termRef.current.focus();
          }
        } catch {}
      }, 30);
    }
  }, [active, session?.id, pendingCwd, mobile]);

  // 点击外部关闭右键菜单
  useEffect(() => {
    if (!menu) return;
    const close = (e) => {
      if (e.target && e.target.closest && e.target.closest('.fm-menu')) return;
      setMenu(null);
    };
    document.addEventListener('mousedown', close);
    return () => document.removeEventListener('mousedown', close);
  }, [menu]);

  // 执行终端缓冲搜索
  const runSearch = (kw, jumpIdx = 0) => {
    const term = termRef.current;
    if (!term || !kw) {
      setMatches([]);
      setMatchIdx(0);
      term?.clearSelection();
      return;
    }
    const buf = term.buffer.active;
    const lowerKw = kw.toLowerCase();
    const found = [];
    for (let r = 0; r < buf.length; r++) {
      const lineObj = buf.getLine(r);
      if (!lineObj) continue;
      const lineStr = lineObj.translateToString(true);
      const lowerLine = lineStr.toLowerCase();
      let pos = 0;
      while ((pos = lowerLine.indexOf(lowerKw, pos)) !== -1) {
        found.push({ row: r, col: pos, len: kw.length });
        pos += kw.length;
      }
    }
    setMatches(found);
    if (found.length > 0) {
      const idx = ((jumpIdx % found.length) + found.length) % found.length;
      setMatchIdx(idx);
      const m = found[idx];
      term.select(m.col, m.row, m.len);
      term.scrollToLine(Math.max(0, m.row - Math.floor(term.rows / 2)));
    } else {
      setMatchIdx(0);
      term.clearSelection();
    }
  };

  const stepSearch = (delta) => {
    if (!matches.length) return;
    const nextIdx = ((matchIdx + delta) % matches.length + matches.length) % matches.length;
    setMatchIdx(nextIdx);
    const term = termRef.current;
    const m = matches[nextIdx];
    if (term && m) {
      term.select(m.col, m.row, m.len);
      term.scrollToLine(Math.max(0, m.row - Math.floor(term.rows / 2)));
    }
  };

  const pasteClipboard = async (silent = false) => {
    try {
      const text = await navigator.clipboard?.readText?.();
      if (text) {
        if (termRef.current) termRef.current.paste(text);
        else sendInput(text);
      }
    } catch {
      if (!silent) onToast?.('浏览器未授予剪贴板读取权限，请直接按 Ctrl+V 粘贴');
    }
  };

  const enableTmuxPersist = async () => {
    if (!session?.hostId || installingTmux) return;
    if (!confirm('将在这台服务器自动安装 tmux 以开启断线保护（安装完成后自动重连当前终端），是否继续？')) return;
    setInstallingTmux(true);
    try {
      const res = await api('/hosts/' + encodeURIComponent(session.hostId) + '/install-tmux', 'POST', {}, { timeoutMs: 125000 });
      onToast?.('✓ 已安装 ' + (res?.version || 'tmux') + '，正在切入断线保护会话…');
      ws.send({ type: 'detach', sessionId: session.id, hostId: session.hostId });
      setTimeout(() => {
        ws.send({
          type: 'attach',
          sessionId: session.id,
          hostId: session.hostId,
          cols: termRef.current?.cols || 120,
          rows: termRef.current?.rows || 30,
        });
        termRef.current?.focus();
      }, 280);
    } catch (err) {
      onToast?.('✗ 安装 tmux 失败：' + (err?.message || '请检查权限或网络'));
    } finally {
      setInstallingTmux(false);
    }
  };

  const isWindowsRemote = /windows|microsoft/i.test(remoteOs);

  if (!session) return null;

  return (
    <div
      className="terminal-wrap"
      onContextMenu={(e) => {
        e.preventDefault();
        const sel = termRef.current?.getSelection() || '';
        setMenu({
          x: Math.min(e.clientX, window.innerWidth - 190),
          y: Math.min(e.clientY, window.innerHeight - 220),
          sel
        });
      }}
    >
      {!mobile && (
        <TerminalSnippetsBar
          title={host ? `${host.name} (${host.username}@${host.host}:${host.port || 22})` : (session.title || 'SSH 终端')}
          fontSize={fontSize}
          persistMode={persistMode}
          canInstallTmux={persistMode === 'direct' && !isWindowsRemote}
          installingTmux={installingTmux}
          onEnablePersist={enableTmuxPersist}
          onAdjustFont={adjustFont}
          onRunCommand={(cmd) => { sendInput(cmd); termRef.current?.focus(); }}
          onOpenSearch={() => { setSearchOpen(true); setTimeout(() => searchInputRef.current?.focus(), 20); }}
          onClear={() => { termRef.current?.clear(); termRef.current?.focus(); }}
          onReconnect={() => {
            ws.send({
              type: 'attach',
              sessionId: session.id,
              hostId: session.hostId,
              cols: termRef.current?.cols || 120,
              rows: termRef.current?.rows || 30,
            });
            termRef.current?.focus();
          }}
        />
      )}

      {/* 终端内搜索浮层 (按 Ctrl+F 或右键菜单呼出) */}
      {searchOpen && (
        <div className="term-search-bar">
          <input
            ref={searchInputRef}
            value={searchKw}
            onChange={(e) => {
              setSearchKw(e.target.value);
              runSearch(e.target.value, 0);
            }}
            onKeyDown={(e) => {
              if (e.key === 'Enter') {
                e.preventDefault();
                stepSearch(e.shiftKey ? -1 : 1);
              } else if (e.key === 'Escape') {
                setSearchOpen(false);
                termRef.current?.focus();
              }
            }}
            placeholder="查找终端输出 (Enter 下一个)…"
          />
          <span className="term-search-count">
            {searchKw ? (matches.length ? `${matchIdx + 1} / ${matches.length}` : '无匹配') : ''}
          </span>
          <button className="btn btn-sm" disabled={!matches.length} onClick={() => stepSearch(-1)} title="上一个 (Shift+Enter)">↑</button>
          <button className="btn btn-sm" disabled={!matches.length} onClick={() => stepSearch(1)} title="下一个 (Enter)">↓</button>
          <button className="btn btn-sm" onClick={() => { setSearchOpen(false); termRef.current?.focus(); }}>×</button>
        </div>
      )}

      <div ref={ref} className="terminal-el" />

      {mobile && active && <TerminalKeyboard modifiers={modifiers} keyboardOpen={keyboardOpen} onKey={sendKey}
        onModifier={key => changeModifiers(key === 'clear' ? {ctrl:false,alt:false} : {...modifierRef.current,[key]:!modifierRef.current[key]})}
        onKeyboard={() => keyboardOpen ? termRef.current?.textarea?.blur() : termRef.current?.focus()}
        onFontSize={delta => setFontSize(previous => {
          const next=Math.min(22,Math.max(10,previous+delta));
          try {localStorage.setItem('omnipulse-ssh-android-font',String(next));} catch {}
          return next;
        })}
        onAction={action => {
          if(action === '搜索') {setSearchOpen(true);setTimeout(() => searchInputRef.current?.focus(),20);}
          else if(action === '粘贴') {pasteClipboard();termRef.current?.focus();}
          else if(action === '清屏') termRef.current?.clear();
          else if(action === '重连') ws.send({type:'attach',sessionId:session.id,hostId:session.hostId,cols:termRef.current?.cols||120,rows:termRef.current?.rows||30});
        }} />}

      {/* 终端右键菜单 */}
      {menu && (
        <div
          className="fm-menu"
          style={{ left: menu.x, top: menu.y }}
          onMouseDown={(e) => e.stopPropagation()}
        >
          <button
            className="fm-menu-item"
            disabled={!menu.sel}
            onClick={() => {
              if (menu.sel) navigator.clipboard?.writeText(menu.sel).catch(() => {});
              setMenu(null);
              termRef.current?.focus();
            }}
          >复制</button>
          <button
            className="fm-menu-item"
            onClick={() => {
              setMenu(null);
              pasteClipboard();
              termRef.current?.focus();
            }}
          >粘贴</button>
          <button
            className="fm-menu-item"
            onClick={() => {
              setMenu(null);
              setSearchOpen(true);
              setTimeout(() => searchInputRef.current?.focus(), 20);
            }}
          >搜索 (Ctrl+F)</button>
          <button
            className="fm-menu-item"
            onClick={() => {
              setMenu(null);
              termRef.current?.selectAll();
              termRef.current?.focus();
            }}
          >全选</button>
          <button
            className="fm-menu-item"
            onClick={() => {
              setMenu(null);
              termRef.current?.clear();
              termRef.current?.focus();
            }}
          >清屏</button>
          <button
            className="fm-menu-item"
            onClick={() => {
              setMenu(null);
              ws.send({ type: 'attach', sessionId: session.id, hostId: session.hostId, cols: termRef.current?.cols || 120, rows: termRef.current?.rows || 30 });
              termRef.current?.focus();
            }}
          >重新连接</button>
        </div>
      )}
    </div>
  );
}

export default React.memo(TerminalView);
