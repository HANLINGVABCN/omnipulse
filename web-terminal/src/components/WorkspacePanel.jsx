import React, { useEffect, useRef, useState } from 'react';
import { api } from '../api.js';
import { ws } from '../ws.js';
import { PinIcon } from '../icons.jsx';
import WorkspaceTerminal from './WorkspaceTerminal.jsx';
import WorkspaceFiles from './WorkspaceFiles.jsx';

export const workspaceSupported = () => true;

const storageKey = 'omnipulse-ssh-workspace-tabs';
const fresh = (type) => ({ id: crypto.randomUUID(), type, path: '', pinned: false });

function restore() {
  try {
    const saved = JSON.parse(localStorage.getItem(storageKey));
    const ids = new Set();
    const tabs = (saved?.tabs || [])
      .filter((tab) => tab?.id && ['files', 'terminal', 'config'].includes(tab.type) && !ids.has(tab.id) && ids.add(tab.id))
      .map((tab) => ({ ...tab, path: typeof tab.path === 'string' ? tab.path : '', pinned: !!tab.pinned }));
    if (tabs.length) {
      return { tabs, active: tabs.some((tab) => tab.id === saved.active) ? saved.active : tabs[0].id };
    }
  } catch {}
  const first = fresh('files');
  return { tabs: [first], active: first.id };
}

function DirectoryBrowserModal({ initialPath, onSelect, onClose }) {
  const [data, setData] = useState(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');
  const [creating, setCreating] = useState(false);
  const [newName, setNewName] = useState('');

  const loadDir = async (target = '') => {
    setBusy(true);
    setErr('');
    try {
      const res = await api('/workspace/browse?path=' + encodeURIComponent(target), 'GET', undefined, { timeoutMs: 10000 });
      setData(res);
    } catch (e) {
      if (target) {
        try {
          const fallback = await api('/workspace/browse', 'GET', undefined, { timeoutMs: 10000 });
          setData(fallback);
          setErr(`目录 ${target} 无法打开，已定位到默认工作区`);
        } catch (e2) {
          setErr(e2.message);
        }
      } else {
        setErr(e.message);
      }
    } finally {
      setBusy(false);
    }
  };

  useEffect(() => {
    loadDir(initialPath || '');
  }, []);

  const createFolder = async () => {
    const name = newName.trim();
    if (!name || !data?.path) return;
    setBusy(true);
    setErr('');
    try {
      const res = await api('/workspace/browse/mkdir', 'POST', { path: data.path, name });
      setCreating(false);
      setNewName('');
      await loadDir(res.path || data.path);
    } catch (e) {
      setErr(e.message);
      setBusy(false);
    }
  };

  return (
    <div className="overlay" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <div className="modal wide ws-dir-modal" role="dialog" aria-modal="true" aria-label="选择服务器工作区目录">
        <div className="ws-dir-head">
          <div className="modal-title" style={{ margin: 0 }}>选择服务器工作区目录</div>
          <button type="button" className="btn btn-sm" onClick={onClose}>×</button>
        </div>

        {data?.shortcuts?.length > 0 && (
          <div className="ws-dir-shortcuts">
            {data.shortcuts.map((sc) => (
              <button
                key={sc.path}
                type="button"
                className={'preset-chip' + (data.path === sc.path ? ' on' : '')}
                disabled={busy}
                onClick={() => loadDir(sc.path)}
              >
                {sc.label}
              </button>
            ))}
          </div>
        )}

        <div className="ws-dir-pathbar">
          <button
            type="button"
            className="btn btn-sm"
            disabled={busy || !data?.parent || data.parent === data.path}
            onClick={() => data?.parent && loadDir(data.parent)}
            title="返回上级目录"
          >
            ↑ 上级
          </button>
          <code className="ws-dir-cur" title={data?.path || ''}>{data?.path || '加载中…'}</code>
          <button
            type="button"
            className="btn btn-sm"
            disabled={busy || !data?.path}
            onClick={() => { setCreating((v) => !v); setNewName(''); }}
          >
            ＋ 新建文件夹
          </button>
        </div>

        {creating && (
          <div className="ws-dir-new">
            <input
              autoFocus
              value={newName}
              placeholder="输入新文件夹名称…"
              onChange={(e) => setNewName(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter') createFolder();
                if (e.key === 'Escape') setCreating(false);
              }}
            />
            <button type="button" className="btn btn-sm primary" disabled={busy || !newName.trim()} onClick={createFolder}>创建</button>
            <button type="button" className="btn btn-sm" onClick={() => setCreating(false)}>取消</button>
          </div>
        )}

        {err && <div className="form-err" role="alert" style={{ margin: '6px 0' }}>{err}</div>}

        <div className="ws-dir-list">
          {busy && !data && <div className="fm-loading">正在读取目录…</div>}
          {data && data.dirs?.length === 0 && <div className="fm-loading">当前目录下没有子文件夹，可直接选择此目录或新建文件夹</div>}
          {(data?.dirs || []).map((d) => (
            <button
              key={d.path}
              type="button"
              className="ws-dir-row"
              disabled={busy}
              onClick={() => loadDir(d.path)}
            >
              <span>📁</span>
              <span className="ws-dir-name">{d.name}</span>
              <span className="ws-dir-enter">进入 ›</span>
            </button>
          ))}
        </div>

        <div className="modal-actions">
          <button type="button" className="btn" onClick={onClose}>取消</button>
          <button
            type="button"
            className="btn primary"
            disabled={!data?.path}
            onClick={() => { onSelect(data.path); onClose(); }}
          >
            选择此目录
          </button>
        </div>
      </div>
    </div>
  );
}

export function WorkspaceSettings({ onTerminal, onFiles, onSaved }) {
  const emptyConfig = {
    directory: '',
    defaultDirectory: '',
    enabled: false,
    network: true,
    engine: 'linux-native',
    native: true,
    supported: true,
  };
  const [savedConfig, setSavedConfig] = useState(emptyConfig);
  const [config, setConfig] = useState(emptyConfig);
  const [busy, setBusy] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState('');
  const [savedMsg, setSavedMsg] = useState('');
  const [loaded, setLoaded] = useState(false);
  const [browseOpen, setBrowseOpen] = useState(false);

  const normalize = (value, prev) => ({
    ...prev,
    ...value,
    directory: value.directory || value.defaultDirectory || prev.directory,
    defaultDirectory: value.defaultDirectory || prev.defaultDirectory || '',
    enabled: !!value.enabled,
    network: value.network !== undefined ? !!value.network : prev.network,
  });

  const load = () =>
    api('/workspace', 'GET', undefined, { timeoutMs: 10000 })
      .then((value) => {
        setSavedConfig((prev) => normalize(value, prev));
        setConfig((prev) => normalize(value, prev));
        setLoaded(true);
        setError('');
      })
      .catch((e) => setError(e.message));

  useEffect(() => {
    load();
    return ws.on('workspace-changed', load);
  }, []);

  const isDirty =
    loaded &&
    ((config.directory || '').trim() !== (savedConfig.directory || '').trim() ||
      !!config.enabled !== !!savedConfig.enabled ||
      !!config.network !== !!savedConfig.network);

  const save = async () => {
    setSaving(true);
    setBusy(true);
    setError('');
    setSavedMsg('');
    try {
      const saved = await api(
        '/workspace',
        'PUT',
        {
          directory: (config.directory || config.defaultDirectory || '').trim(),
          enabled: !!config.enabled,
          network: !!config.network,
          engine: config.native ? 'linux-native' : 'linux',
          autoStart: false,
        },
        { timeoutMs: 30000 }
      );
      setSavedConfig((prev) => normalize(saved, prev));
      setConfig((prev) => normalize(saved, prev));
      setLoaded(true);
      onSaved?.(saved);
      setSavedMsg(saved.enabled ? '工作区配置已保存并立即生效' : '工作区配置已保存（当前未启用）');
      setTimeout(() => setSavedMsg(''), 2500);
    } catch (e) {
      setError(e.message);
    } finally {
      setSaving(false);
      setBusy(false);
    }
  };

  return (
    <div className="workspace-configuration">
      <div className="sec-title">工作区配置</div>
      <div className="card workspace-settings">
        <div className="tip-line" style={{ margin: '0 0 8px' }}>
          服务端工作区用于存放临时脚本、构建产物与 AI 协作处理的文件，并可直接打开原生 Linux 终端或流式上传/下载到任意已授权服务器。
        </div>

        <label className="workspace-field-label">工作区目录（服务器绝对路径，不存在时自动创建）</label>
        <div className="workspace-directory">
          <input
            aria-label="工作区目录"
            disabled={busy || !loaded}
            placeholder={config.defaultDirectory || '/var/lib/omnipulse/ssh/workspace'}
            value={config.directory}
            onChange={(e) => setConfig({ ...config, directory: e.target.value })}
          />
          <button
            type="button"
            className="btn"
            disabled={busy || !loaded}
            onClick={() => setBrowseOpen(true)}
          >
            浏览目录
          </button>
          {config.defaultDirectory && config.directory !== config.defaultDirectory && (
            <button
              type="button"
              className="btn"
              disabled={busy || !loaded}
              onClick={() => setConfig({ ...config, directory: config.defaultDirectory })}
            >
              默认目录
            </button>
          )}
        </div>

        <div className="workspace-options">
          <label className="memory-auto">
            <input
              type="checkbox"
              disabled={busy || !loaded}
              checked={!!config.enabled}
              onChange={(e) => setConfig({ ...config, enabled: e.target.checked })}
            />
            启用工作区（文件管理、原生终端与 AI 工作区工具）
          </label>
          <label className="memory-auto">
            <input
              type="checkbox"
              disabled={busy || !loaded}
              checked={!!config.network}
              onChange={(e) => setConfig({ ...config, network: e.target.checked })}
            />
            允许工作区命令访问网络
          </label>
        </div>

        <div className="card-actions" style={{ marginTop: 6 }}>
          <button
            type="button"
            className="btn primary"
            aria-busy={saving}
            disabled={busy || !loaded || !(config.directory || '').trim()}
            onClick={save}
          >
            {saving ? '保存中…' : '保存工作区'}
          </button>
          {savedConfig.enabled && onFiles && (
            <button type="button" className="btn" onClick={onFiles}>
              📁 打开文件管理
            </button>
          )}
          {savedConfig.enabled && onTerminal && (
            <button type="button" className="btn" onClick={onTerminal}>
              &gt;_ 打开工作区终端
            </button>
          )}
        </div>

        {isDirty && !error && !savedMsg && (
          <div className="inline-msg warn">当前有未保存的更改，请点击「保存工作区」使其生效</div>
        )}
        {savedMsg && <div className="inline-msg ok">✅ {savedMsg}</div>}
        {error && (
          <p className="form-err" role="alert">
            {error}
            {!loaded && (
              <button type="button" className="btn btn-sm" style={{ marginLeft: 8 }} onClick={load}>
                重新读取
              </button>
            )}
          </p>
        )}
      </div>

      <div className="card ws-runtime-card">
        <div className="workspace-heading">
          <strong>运行环境：{savedConfig.sandbox !== false ? 'Linux 独立沙箱（Namespace 隔离）' : 'Linux 原生 Shell'}</strong>
          <span className={'ws-status-pill ' + (savedConfig.enabled ? 'on' : 'off')}>
            {savedConfig.enabled ? (savedConfig.sandbox !== false ? '● 已启用 · 独立隔离' : '● 已启用 · 即开即用') : '○ 未启用'}
          </span>
        </div>
        <div className="ws-runtime-meta">
          <span>宿主机目录：<code>{savedConfig.directory || savedConfig.defaultDirectory || '未设置'}</code>（沙箱内映射为 <code>/workspace</code>）</span>
          <span>
            隔离策略：独立根目录 / 进程 / 主机名命名空间 · 系统目录只读 · 零特权运行 · 网络：
            <code>{savedConfig.network ? '允许访问' : '已断网隔离'}</code>
          </span>
        </div>
      </div>

      {browseOpen && (
        <DirectoryBrowserModal
          initialPath={config.directory || config.defaultDirectory || ''}
          onSelect={(dir) => setConfig((prev) => ({ ...prev, directory: dir }))}
          onClose={() => setBrowseOpen(false)}
        />
      )}
    </div>
  );
}

export default function WorkspacePanel({ onClose, fullPage = false, active = true, mobile = false, keyboardOpen = false }) {
  const [state, setState] = useState(restore);
  const [config, setConfig] = useState({});
  const [configLoaded, setConfigLoaded] = useState(false);
  const [error, setError] = useState('');
  const [newMenu, setNewMenu] = useState(false);
  const [started, setStarted] = useState(new Set());
  const strip = useRef(null);
  const dragged = useRef(null);

  const load = () =>
    api('/workspace')
      .then((res) => {
        setConfig(res || {});
        setConfigLoaded(true);
        setError('');
      })
      .catch((e) => {
        setConfigLoaded(true);
        setError(e.message);
      });

  useEffect(() => {
    load();
    return ws.on('workspace-changed', load);
  }, []);

  useEffect(() => {
    try { localStorage.setItem(storageKey, JSON.stringify(state)); } catch {}
  }, [state]);

  useEffect(() => {
    if (active) strip.current?.querySelector('[aria-selected="true"]')?.scrollIntoView({ block: 'nearest', inline: 'nearest' });
  }, [state.active, active]);

  useEffect(() => {
    const el = strip.current;
    if (!el) return;
    const onWheel = (e) => {
      if (el.scrollWidth <= el.clientWidth) return;
      const delta = Math.abs(e.deltaX) > Math.abs(e.deltaY) ? e.deltaX : e.deltaY;
      if (!delta) return;
      e.preventDefault();
      el.scrollLeft += delta;
    };
    el.addEventListener('wheel', onWheel, { passive: false });
    return () => el.removeEventListener('wheel', onWheel);
  }, []);

  useEffect(() => {
    if (!configLoaded || !config.enabled) {
      setStarted((prev) => (prev.size ? new Set() : prev));
      return;
    }
    const tab = state.tabs.find((t) => t.id === state.active);
    if (active && tab?.type === 'terminal') {
      setStarted((prev) => (prev.has(tab.id) ? prev : new Set(prev).add(tab.id)));
    }
  }, [active, state.active, configLoaded, config.enabled]);

  useEffect(() => {
    const listener = () => setNewMenu(false);
    document.addEventListener('mousedown', listener);
    return () => document.removeEventListener('mousedown', listener);
  }, []);

  const open = (type, path = '') => {
    setNewMenu(false);
    setState((previous) => {
      const existing = type === 'config' && previous.tabs.find((tab) => tab.type === 'config');
      if (existing) return { ...previous, active: existing.id };
      const tab = { ...fresh(type), path };
      return { tabs: [tab, ...previous.tabs], active: tab.id };
    });
    requestAnimationFrame(() => {
      if (strip.current) strip.current.scrollLeft = 0;
    });
  };

  const close = (id) =>
    setState((previous) => {
      const index = previous.tabs.findIndex((tab) => tab.id === id);
      const tabs = previous.tabs.filter((tab) => tab.id !== id);
      if (!tabs.length) {
        const tab = fresh('files');
        return { tabs: [tab], active: tab.id };
      }
      return { tabs, active: previous.active === id ? tabs[Math.min(index, tabs.length - 1)].id : previous.active };
    });

  const update = (id, patch) =>
    setState((previous) => ({ ...previous, tabs: previous.tabs.map((tab) => (tab.id === id ? { ...tab, ...patch } : tab)) }));

  const selected = state.tabs.find((tab) => tab.id === state.active);

  return (
    <section className={'workspace-panel' + (fullPage ? ' workspace-page' : '')}>
      <div className="workspace-tabbar">
        <div className="subtabs workspace-subtabs" ref={strip} role="tablist" aria-label="工作区标签">
          {state.tabs.map((tab, index) => (
            <div
              key={tab.id}
              role="tab"
              tabIndex={tab.id === state.active ? 0 : -1}
              aria-selected={tab.id === state.active}
              data-tab-id={tab.id}
              className={'subtab workspace-subtab' + (tab.id === state.active ? ' on' : '')}
              draggable
              onDragStart={(event) => {
                dragged.current = tab.id;
                event.dataTransfer.setData('text/sp-workspace-tab', tab.id);
                event.dataTransfer.effectAllowed = 'move';
              }}
              onDragOver={(event) => { if (dragged.current) event.preventDefault(); }}
              onDrop={(event) => {
                if (!dragged.current) return;
                event.preventDefault();
                event.stopPropagation();
                const id = dragged.current;
                dragged.current = null;
                if (id === tab.id) return;
                setState((previous) => {
                  const tabs = previous.tabs.filter((item) => item.id !== id);
                  const item = previous.tabs.find((item) => item.id === id);
                  tabs.splice(tabs.findIndex((item) => item.id === tab.id), 0, item);
                  return { ...previous, tabs };
                });
              }}
              onDragEnd={() => { dragged.current = null; }}
              onClick={() => setState((previous) => ({ ...previous, active: tab.id }))}
              onKeyDown={(event) => {
                if (event.target !== event.currentTarget) return;
                if (['Enter', ' '].includes(event.key)) {
                  event.preventDefault();
                  setState((previous) => ({ ...previous, active: tab.id }));
                }
                if (['ArrowLeft', 'ArrowRight'].includes(event.key)) {
                  event.preventDefault();
                  const next = state.tabs[(index + (event.key === 'ArrowRight' ? 1 : state.tabs.length - 1)) % state.tabs.length];
                  setState((previous) => ({ ...previous, active: next.id }));
                }
                if (event.key === 'Delete') close(tab.id);
              }}
            >
              <span className="workspace-subtab-icon" aria-hidden="true">{tab.type === 'files' ? '📁' : tab.type === 'terminal' ? '>_' : '⚙'}</span>
              <span className="subtab-title" title={tab.path ? '/workspace/' + tab.path : ''}>
                {tab.type === 'files' ? '文件管理' : tab.type === 'terminal' ? '终端' : '配置'}
                {tab.path ? ' · ' + tab.path.split('/').pop() : ''}
              </span>
              <button
                className={'st-pin' + (tab.pinned ? ' on' : '')}
                aria-label={tab.pinned ? '取消固定标签' : '固定标签'}
                title={tab.pinned ? '取消固定' : '固定标签'}
                onClick={(event) => { event.stopPropagation(); update(tab.id, { pinned: !tab.pinned }); }}
              >
                <PinIcon size={11} filled={tab.pinned} />
              </button>
              <button
                className="st-close"
                aria-label="关闭标签"
                title="关闭此页"
                onClick={(event) => { event.stopPropagation(); close(tab.id); }}
              >
                ×
              </button>
            </div>
          ))}
        </div>
        <div className="workspace-tab-actions" onMouseDown={(event) => event.stopPropagation()}>
          <div className="fm-new-wrap">
            <button className="st-add" aria-label="新建工作区标签" onClick={() => setNewMenu(!newMenu)}>＋</button>
            {newMenu && (
              <div className="fm-new-menu">
                <button className="fm-menu-item" onClick={() => open('files')}>📁 文件管理</button>
                <button className="fm-menu-item" onClick={() => open('terminal', selected?.path || '')}>&gt;_ 原生终端</button>
                <button className="fm-menu-item" onClick={() => open('config')}>⚙ 工作区配置</button>
              </div>
            )}
          </div>
          {selected?.type !== 'config' && (
            <button className="btn btn-sm" onClick={() => open('config')}>⚙ 配置</button>
          )}
          {!fullPage && <button className="workspace-close" aria-label="关闭工作区" onClick={onClose}>×</button>}
        </div>
      </div>

      {error && <div className="fm-err" role="alert">{error}</div>}

      <div className="workspace-tab-content">
        {state.tabs.map((tab) => (
          <div className={'workspace-tab-pane' + (tab.id === state.active ? ' on' : '')} key={tab.id}>
            {tab.type === 'files' && (
              <WorkspaceFiles
                config={config}
                configLoaded={configLoaded}
                active={active && tab.id === state.active}
                mobile={mobile}
                session={tab}
                onPath={(path) => update(tab.id, { path })}
                onConfigure={() => open('config')}
                onOpenTerminal={(path) => open('terminal', path)}
              />
            )}
            {tab.type === 'terminal' && (!configLoaded || !config.enabled || started.has(tab.id)) && (
              <WorkspaceTerminal
                config={config}
                configLoaded={configLoaded}
                session={tab}
                active={active && tab.id === state.active}
                keyboardOpen={keyboardOpen}
                onClose={() => close(tab.id)}
                onConfigure={() => open('config')}
              />
            )}
            {tab.type === 'config' && (
              <WorkspaceSettings
                onTerminal={() => open('terminal')}
                onFiles={() => open('files')}
                onSaved={(saved) => {
                  setConfig(saved || {});
                  setConfigLoaded(true);
                  setError('');
                }}
              />
            )}
          </div>
        ))}
      </div>
    </section>
  );
}
