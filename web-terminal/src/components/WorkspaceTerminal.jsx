import React, { useEffect, useRef, useState } from 'react';
import { Terminal } from '@xterm/xterm';
import { FitAddon } from '@xterm/addon-fit';
import '@xterm/xterm/css/xterm.css';
import { getAuthToken } from '../api.js';
import { isMobileWorkbench } from '../android.js';
import { terminalKey, modifiedTerminalInput } from '../terminalKeys.js';
import TerminalKeyboard from './TerminalKeyboard.jsx';

function buildXtermTheme() {
  const cs = getComputedStyle(document.documentElement);
  const mode = document.documentElement.getAttribute('data-resolved-mode');
  const bg = cs.getPropertyValue('--ui-bg').trim() || cs.getPropertyValue('--bg').trim() || (mode === 'light' ? '#f8fafc' : '#0a0d13');
  const fg = cs.getPropertyValue('--ui-text').trim() || cs.getPropertyValue('--text').trim() || (mode === 'light' ? '#1e293b' : '#dfe4ee');
  const accent = cs.getPropertyValue('--ui-accent').trim() || cs.getPropertyValue('--accent').trim() || '#e2a85c';
  if (mode === 'light') {
    return {
      background: bg,
      foreground: fg,
      cursor: accent,
      selectionBackground: 'rgba(59,130,246,0.22)',
      black: '#1e293b', red: '#dc2626', green: '#16a34a', yellow: '#ca8a04',
      blue: '#2563eb', magenta: '#9333ea', cyan: '#0891b2', white: '#475569',
    };
  }
  return {
    background: bg,
    foreground: fg,
    cursor: accent,
    selectionBackground: 'rgba(79,140,255,0.35)',
    black: '#1b2030', red: '#ff6b6b', green: '#3dd68c', yellow: '#fbbf24',
    blue: '#4f8cff', magenta: '#c792ea', cyan: '#4dd0e1', white: '#dfe4ee',
  };
}

export default function WorkspaceTerminal({ config, configLoaded = true, session, active, onConfigure, keyboardOpen = false }) {
  const enabled = !!(configLoaded && config?.enabled);
  const [mobile] = useState(isMobileWorkbench);
  const element = useRef(null);
  const fitRef = useRef(null);
  const termRef = useRef(null);
  const socketRef = useRef(null);
  const [attempt, setAttempt] = useState(0);
  const [status, setStatus] = useState('connecting');
  const [modifiers, setModifiers] = useState({ ctrl: false, alt: false });
  const modifierRef = useRef(modifiers);
  const [fontSize, setFontSize] = useState(() => {
    try {
      const saved = Number(localStorage.getItem('omnipulse-ssh-term-font'));
      if (saved >= 10 && saved <= 22) return saved;
    } catch {}
    return mobile ? 14 : 13;
  });
  const fontRef = useRef(fontSize);
  fontRef.current = fontSize;

  const changeModifiers = (next) => {
    modifierRef.current = next;
    setModifiers(next);
  };

  const sendInput = (data, raw = false) => {
    const socket = socketRef.current;
    if (socket?.readyState !== WebSocket.OPEN) return;
    if (mobile && !raw) data = modifiedTerminalInput(data, modifierRef.current);
    socket.send(JSON.stringify({ type: 'input', data }));
    changeModifiers({ ctrl: false, alt: false });
  };

  const sendKey = (key, overrides) =>
    sendInput(
      terminalKey(key, {
        ...modifierRef.current,
        ...overrides,
        applicationCursor: termRef.current?.modes.applicationCursorKeysMode || false,
      }),
      true
    );

  useEffect(() => {
    if (!enabled || !element.current) {
      setStatus('closed');
      return;
    }
    const term = new Terminal({
      allowProposedApi: true,
      fontSize: fontRef.current,
      fontFamily: 'Consolas, "JetBrains Mono", "Courier New", monospace',
      cursorBlink: true,
      scrollback: 5000,
      theme: buildXtermTheme(),
    });
    const fit = new FitAddon();
    term.loadAddon(fit);
    term.open(element.current);
    if (mobile) {
      const input = element.current.querySelector('.xterm-helper-textarea');
      input?.setAttribute('autocapitalize', 'off');
      input?.setAttribute('autocorrect', 'off');
      input?.setAttribute('spellcheck', 'false');
      input?.setAttribute('inputmode', 'text');
    }

    const query = new URLSearchParams({ path: session.path || '', session: session.id });
    const tok = getAuthToken();
    if (tok) query.set('token', tok);
    const socket = new WebSocket((location.protocol === 'https:' ? 'wss' : 'ws') + '://' + location.host + '/api/ssh/workspace/terminal/ws?' + query);
    socket.binaryType = 'arraybuffer';
    socketRef.current = socket;

    let disposed = false;
    let frame;
    const containerEl = element.current;
    let lastNativePasteAt = 0;
    const onNativePaste = () => {
      lastNativePasteAt = performance.now();
    };
    containerEl?.addEventListener('paste', onNativePaste, true);

    term.attachCustomKeyEventHandler((ev) => {
      if (ev.isComposing) return true;
      const key = ev.key?.toLowerCase();
      const mod = ev.ctrlKey || ev.metaKey;
      if (mod && !ev.altKey && key === 'v') {
        if (ev.type === 'keydown' && !ev.repeat) {
          const before = lastNativePasteAt;
          setTimeout(() => {
            if (!disposed && lastNativePasteAt === before) {
              navigator.clipboard?.readText?.().then((text) => {
                if (text && !disposed) term.paste(text);
              }).catch(() => {});
            }
          }, 60);
        }
        return false;
      }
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
      return true;
    });
    const fitNow = () => {
      cancelAnimationFrame(frame);
      frame = requestAnimationFrame(() => {
        try {
          if (!element.current?.clientWidth || !element.current?.clientHeight) return;
          const zoom = parseFloat(document.documentElement.style.getPropertyValue('--sp-ui-zoom')) || 1;
          term.options.fontSize = Math.round(fontRef.current * zoom * 10) / 10;
          fit.fit();
          if (socket.readyState === WebSocket.OPEN) {
            socket.send(JSON.stringify({ type: 'resize', cols: term.cols, rows: term.rows }));
          }
        } catch {}
      });
    };

    const onTheme = () => {
      if (!disposed) term.options.theme = buildXtermTheme();
    };

    fitRef.current = fitNow;
    termRef.current = term;
    setStatus('connecting');
    fitNow();

    socket.onopen = () => {
      setStatus('connected');
      fitNow();
    };
    socket.onmessage = (event) => {
      if (!disposed) term.write(typeof event.data === 'string' ? event.data : new Uint8Array(event.data));
    };
    socket.onclose = () => {
      if (!disposed) {
        setStatus('closed');
        term.writeln('\r\n[工作区终端已关闭]');
      }
    };
    socket.onerror = () => {
      if (!disposed) {
        setStatus('closed');
        term.writeln('\r\n[终端连接失败，请确认已启用工作区]');
      }
    };

    const input = term.onData((data) => sendInput(data));
    const resize = new ResizeObserver(fitNow);
    resize.observe(element.current);
    window.addEventListener('omnipulse-ssh-zoom', fitNow);
    window.addEventListener('omnipulse-theme-changed', onTheme);
    document.fonts?.addEventListener('loadingdone', fitNow);
    document.fonts?.ready.then(() => { if (!disposed) fitNow(); });

    if (!configLoaded) {
    return (
      <div className="workspace-terminal">
        <div className="workspace-file-empty">
          <span className="workspace-terminal-empty-icon">&gt;_</span>
          <p>正在读取工作区配置…</p>
        </div>
      </div>
    );
  }

  if (!enabled) {
    return (
      <div className="workspace-terminal">
        <div className="term-action-bar">
          <div className="term-bar-left">
            <span className="dot" />
            <span className="term-bar-title">Linux 工作区终端 · 未启用</span>
          </div>
          <div className="term-bar-right">
            {onConfigure && (
              <button type="button" className="term-tool-btn" onClick={onConfigure}>⚙ 配置</button>
            )}
          </div>
        </div>
        <div className="workspace-file-empty">
          <span className="workspace-terminal-empty-icon">&gt;_</span>
          <p>工作区未启用，请先配置目录并启用工作区</p>
          {onConfigure && (
            <button type="button" className="btn primary" onClick={onConfigure}>⚙ 前往配置</button>
          )}
        </div>
      </div>
    );
  }

  return () => {
      disposed = true;
      containerEl?.removeEventListener('paste', onNativePaste, true);
      cancelAnimationFrame(frame);
      resize.disconnect();
      window.removeEventListener('omnipulse-ssh-zoom', fitNow);
      window.removeEventListener('omnipulse-theme-changed', onTheme);
      document.fonts?.removeEventListener('loadingdone', fitNow);
      input.dispose();
      socket.close();
      term.dispose();
      fitRef.current = null;
      termRef.current = null;
      socketRef.current = null;
    };
  }, [session.id, attempt, enabled]);

  useEffect(() => {
    if (active && enabled) {
      fitRef.current?.();
      if (!mobile) termRef.current?.focus();
    }
  }, [active, mobile, enabled]);

  useEffect(() => {
    fitRef.current?.();
  }, [fontSize, keyboardOpen, modifiers.ctrl, modifiers.alt]);

  const adjustFont = (delta) => {
    setFontSize((prev) => {
      const next = Math.min(22, Math.max(10, prev + delta));
      try { localStorage.setItem('omnipulse-ssh-term-font', String(next)); } catch {}
      return next;
    });
  };

  const action = async (name) => {
    if (name === '粘贴') {
      try {
        const text = await navigator.clipboard?.readText?.();
        if (text) {
          if (termRef.current) termRef.current.paste(text);
          else sendInput(text);
        }
        termRef.current?.focus();
      } catch {}
    } else if (name === '清屏') {
      termRef.current?.clear();
      termRef.current?.focus();
    } else if (name === '重连') {
      setAttempt((v) => v + 1);
    }
  };

  if (!configLoaded) {
    return (
      <div className="workspace-terminal">
        <div className="workspace-file-empty">
          <span className="workspace-terminal-empty-icon">&gt;_</span>
          <p>正在读取工作区配置…</p>
        </div>
      </div>
    );
  }

  if (!enabled) {
    return (
      <div className="workspace-terminal">
        <div className="term-action-bar">
          <div className="term-bar-left">
            <span className="dot" />
            <span className="term-bar-title">Linux 工作区终端 · 未启用</span>
          </div>
          <div className="term-bar-right">
            {onConfigure && (
              <button type="button" className="term-tool-btn" onClick={onConfigure}>⚙ 配置</button>
            )}
          </div>
        </div>
        <div className="workspace-file-empty">
          <span className="workspace-terminal-empty-icon">&gt;_</span>
          <p>工作区未启用，请先配置目录并启用工作区</p>
          {onConfigure && (
            <button type="button" className="btn primary" onClick={onConfigure}>⚙ 前往配置</button>
          )}
        </div>
      </div>
    );
  }

  return (
    <div className="workspace-terminal">
      <div className="term-action-bar">
        <div className="term-bar-left">
          <span className={'dot ' + (status === 'connected' ? 'green' : status === 'connecting' ? 'amber' : 'red')} />
          <span className="term-bar-title">
            Linux 工作区终端{session.path ? ` · /workspace/${session.path}` : ' · /workspace'}
          </span>
        </div>
        <div className="term-bar-right">
          <button type="button" className="term-tool-btn" title="缩小字号" onClick={() => adjustFont(-1)}>A-</button>
          <span className="term-font-val">{fontSize}</span>
          <button type="button" className="term-tool-btn" title="放大字号" onClick={() => adjustFont(1)}>A+</button>
          <button type="button" className="term-tool-btn" onClick={() => action('粘贴')}>粘贴</button>
          <button type="button" className="term-tool-btn" onClick={() => action('清屏')}>清屏</button>
          <button type="button" className="term-tool-btn" onClick={() => action('重连')}>重连</button>
          {onConfigure && (
            <button type="button" className="term-tool-btn" onClick={onConfigure}>⚙ 配置</button>
          )}
        </div>
      </div>

      <div ref={element} className="workspace-terminal-body" />

      {mobile && active && (
        <TerminalKeyboard
          modifiers={modifiers}
          keyboardOpen={keyboardOpen}
          onKey={sendKey}
          actions={['粘贴', '清屏', '重连']}
          onAction={action}
          onModifier={(key) => changeModifiers(key === 'clear' ? { ctrl: false, alt: false } : { ...modifierRef.current, [key]: !modifierRef.current[key] })}
          onKeyboard={() => (keyboardOpen ? termRef.current?.textarea?.blur() : termRef.current?.focus())}
          onFontSize={adjustFont}
        />
      )}
    </div>
  );
}
