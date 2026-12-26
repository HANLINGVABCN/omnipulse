import React, { useEffect, useRef, useState } from 'react';

const STORAGE_KEY = 'omnipulse-ssh-custom-snippets';
const BUILTIN_SNIPPETS = [
  { id: 'sys', name: '系统负载与磁盘', cmd: 'uptime && free -h && df -hT' },
  { id: 'ports', name: '监听端口', cmd: 'ss -tulpn' },
  { id: 'topcpu', name: 'CPU 排行 Top 15', cmd: 'ps aux --sort=-%cpu | head -n 16' },
  { id: 'docker', name: 'Docker 容器', cmd: 'docker ps -a --format "table {{.Names}}\\t{{.Status}}\\t{{.Ports}}"' },
  { id: 'failed', name: '异常 Systemd 服务', cmd: 'systemctl --failed --no-pager' },
  { id: 'logs', name: '最近 50 条系统日志', cmd: 'journalctl -n 50 --no-pager' },
];

function loadCustom() {
  try {
    const arr = JSON.parse(localStorage.getItem(STORAGE_KEY) || '[]');
    return Array.isArray(arr) ? arr.filter((x) => x && x.id && x.name && x.cmd) : [];
  } catch {
    return [];
  }
}

export default function TerminalSnippetsBar({
  title,
  fontSize,
  persistMode = '',
  canInstallTmux = false,
  installingTmux = false,
  onEnablePersist,
  onAdjustFont,
  onRunCommand,
  onOpenSearch,
  onClear,
  onReconnect,
}) {
  const [open, setOpen] = useState(false);
  const [custom, setCustom] = useState(loadCustom);
  const [adding, setAdding] = useState(false);
  const [newName, setNewName] = useState('');
  const [newCmd, setNewCmd] = useState('');
  const popRef = useRef(null);

  useEffect(() => {
    if (!open) return;
    const onDown = (e) => {
      if (popRef.current && !popRef.current.contains(e.target)) setOpen(false);
    };
    document.addEventListener('mousedown', onDown);
    return () => document.removeEventListener('mousedown', onDown);
  }, [open]);

  const saveCustom = (next) => {
    setCustom(next);
    try { localStorage.setItem(STORAGE_KEY, JSON.stringify(next)); } catch {}
  };

  const addSnippet = () => {
    const name = newName.trim();
    const cmd = newCmd.trim();
    if (!name || !cmd) return;
    saveCustom([...custom, { id: 'u_' + Date.now().toString(36), name, cmd }]);
    setNewName('');
    setNewCmd('');
    setAdding(false);
  };

  const delSnippet = (id) => saveCustom(custom.filter((x) => x.id !== id));

  const fire = (cmd, execNow) => {
    onRunCommand(cmd + (execNow ? '\n' : ''));
    setOpen(false);
  };

  return (
    <div className="term-action-bar">
      <div className="term-bar-left">
        <span className="term-bar-title" title={title}>{title}</span>
        {(persistMode === 'tmux' || persistMode === 'screen') && (
          <span
            className="term-persist-badge ok"
            title={`远端已启用 ${persistMode} 会话隔离保护：断网、刷新网页或服务重启后任务仍持续运行；点标签 × 关闭时自动清理远端会话`}
          >
            🛡️ 断线保护 ({persistMode})
          </span>
        )}
        {persistMode === 'direct' && canInstallTmux && onEnablePersist && (
          <button
            type="button"
            className="term-persist-badge warn clickable"
            disabled={installingTmux}
            onClick={onEnablePersist}
            title="当前服务器未安装 tmux/screen，点此自动安装 tmux 以在断网或中枢重启时保持任务不中断"
          >
            {installingTmux ? '正在安装 tmux…' : '直连 · 开启断线保护'}
          </button>
        )}
      </div>
      <div className="term-bar-right" ref={popRef}>
        <div className="term-snip-wrap">
          <button
            type="button"
            className={'term-tool-btn' + (open ? ' on' : '')}
            onClick={() => setOpen((v) => !v)}
            title="常用运维快捷命令"
          >
            ⚡ 快捷命令
          </button>
          {open && (
            <div className="term-snippets-pop" onMouseDown={(e) => e.stopPropagation()}>
              <div className="term-snip-head">
                <strong>快捷命令</strong>
                <button type="button" className="btn btn-sm" onClick={() => setAdding((v) => !v)}>
                  {adding ? '取消' : '＋ 自定义'}
                </button>
              </div>
              {adding && (
                <div className="term-snip-add">
                  <input placeholder="名称，如：查看 Nginx 日志" value={newName} onChange={(e) => setNewName(e.target.value)} />
                  <input placeholder="命令，如：tail -n 100 /var/log/nginx/error.log" value={newCmd} onChange={(e) => setNewCmd(e.target.value)} onKeyDown={(e) => e.key === 'Enter' && addSnippet()} />
                  <button type="button" className="btn btn-sm primary" disabled={!newName.trim() || !newCmd.trim()} onClick={addSnippet}>保存命令</button>
                </div>
              )}
              <div className="term-snip-list">
                {custom.map((item) => (
                  <div className="term-snip-row" key={item.id}>
                    <button type="button" className="term-snip-main" onClick={() => fire(item.cmd, true)} title={`点击执行：${item.cmd}`}>
                      <span className="term-snip-name">{item.name}</span>
                      <code className="term-snip-cmd">{item.cmd}</code>
                    </button>
                    <button type="button" className="term-snip-act" title="仅填入终端不回车" onClick={() => fire(item.cmd, false)}>填入</button>
                    <button type="button" className="term-snip-act danger" title="删除" onClick={() => delSnippet(item.id)}>×</button>
                  </div>
                ))}
                {BUILTIN_SNIPPETS.map((item) => (
                  <div className="term-snip-row" key={item.id}>
                    <button type="button" className="term-snip-main" onClick={() => fire(item.cmd, true)} title={`点击执行：${item.cmd}`}>
                      <span className="term-snip-name">{item.name}</span>
                      <code className="term-snip-cmd">{item.cmd}</code>
                    </button>
                    <button type="button" className="term-snip-act" title="仅填入终端不回车" onClick={() => fire(item.cmd, false)}>填入</button>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>

        <button type="button" className="term-tool-btn" title="缩小字号" onClick={() => onAdjustFont(-1)}>A-</button>
        <span className="term-font-val">{fontSize}</span>
        <button type="button" className="term-tool-btn" title="放大字号" onClick={() => onAdjustFont(1)}>A+</button>
        <button type="button" className="term-tool-btn" title="查找输出 (Ctrl+F)" onClick={onOpenSearch}>🔍 搜索</button>
        <button type="button" className="term-tool-btn" title="清屏" onClick={onClear}>清屏</button>
        <button type="button" className="term-tool-btn" title="重新连接" onClick={onReconnect}>重连</button>
      </div>
    </div>
  );
}
