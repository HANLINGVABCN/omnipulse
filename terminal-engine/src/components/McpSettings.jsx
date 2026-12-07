import React, { useEffect, useState } from 'react';
import { api } from '../api.js';
import { isAndroidDevice } from '../android.js';

const TYPES = [
  ['stdio', 'STDIO'],
  ['http', 'HTTP'],
  ['sse', 'SSE']
];

export default function McpSettings({ settings, onSave }) {
  const android = isAndroidDevice();
  const [transport, setTransport] = useState(android ? 'http' : 'stdio');
  // Target origin key: 'local' OR one of the user's explicitly added `allowedDomains` (never auto-scanned)
  const [targetOrigin, setTargetOrigin] = useState('local');
  const [config, setConfig] = useState(null);
  const [hosts, setHosts] = useState([]);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [copied, setCopied] = useState('');
  const [testing, setTesting] = useState(false);
  const [result, setResult] = useState('');

  // Visibility & preview toggles
  const [showPrefix, setShowPrefix] = useState(false);
  const [showToken, setShowToken] = useState(false);
  const [showPreview, setShowPreview] = useState(false);

  // Manual domain allowlist input & rotation confirmation
  const [domainInput, setDomainInput] = useState('');
  const [domainBusy, setDomainBusy] = useState(false);
  const [rotateConfirm, setRotateConfirm] = useState(null); // 'prefix' | 'token' | 'both'

  const load = () =>
    api('/mcp/config?transport=all')
      .then((value) => {
        const normalized = value.command
          ? { stdio: value, supported: android ? ['http', 'sse'] : ['stdio', 'http', 'sse'], allowedDomains: [], remoteEndpoints: [] }
          : value;
        setConfig(normalized);
        if (normalized.embeddedMode) {
          setTransport((prev) => (prev === 'stdio' ? 'http' : prev));
        }
        setTargetOrigin((prev) => {
          if (prev === 'local') return 'local';
          const stillExists = (normalized.allowedDomains || []).includes(prev);
          return stillExists ? prev : 'local';
        });
        setError('');
      })
      .catch((err) => setError(err.message));

  useEffect(() => {
    load();
    api('/hosts').then(setHosts).catch(() => {});
  }, []);

  useEffect(() => {
    load();
    if (!android || !settings.mcpEnabled) return;
    const timer = setInterval(load, 5000);
    return () => clearInterval(timer);
  }, [settings.mcpEnabled]);

  const flashNotice = (msg) => {
    setNotice(msg);
    setTimeout(() => setNotice((cur) => (cur === msg ? '' : cur)), 3500);
  };

  const allowedDomains = config?.allowedDomains || [];
  const remoteEntry =
    targetOrigin !== 'local'
      ? (config?.remoteEndpoints || []).find((item) => item.origin === targetOrigin) || null
      : null;

  const selected =
    transport === 'stdio'
      ? config?.stdio
      : remoteEntry
        ? remoteEntry[transport]
        : config?.[transport];

  const copy = async (text, name) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(name);
      setTimeout(() => setCopied((cur) => (cur === name ? '' : cur)), 2000);
    } catch {
      setError('复制失败，请手动复制配置');
    }
  };

  const test = async () => {
    setTesting(true);
    setResult('正在测试…');
    try {
      const value = await api('/mcp/test', 'POST', { transport }, { timeoutMs: 20000 });
      setResult(`连接成功 · ${value.tools} 个工具 · ${value.protocolVersion}`);
    } catch (err) {
      setResult(err.message);
    } finally {
      setTesting(false);
    }
  };

  const changeType = (value) => {
    setTransport(value);
    setResult('');
    setCopied('');
  };

  const saveDomains = async (nextDomains, selectOrigin = null, successText = '') => {
    setDomainBusy(true);
    setError('');
    try {
      const res = await api('/mcp/domains', 'PUT', { domains: nextDomains });
      await load();
      if (selectOrigin) {
        const added = (res.allowedDomains || []).find((d) => d === selectOrigin) || (res.allowedDomains || []).at(-1);
        if (added) setTargetOrigin(added);
      }
      if (successText) flashNotice(successText);
      return true;
    } catch (err) {
      setError(err.message);
      return false;
    } finally {
      setDomainBusy(false);
    }
  };

  const handleAddDomain = async (e) => {
    e.preventDefault();
    const raw = domainInput.trim();
    if (!raw) return;
    const ok = await saveDomains([...allowedDomains, raw], raw.replace(/\/+$/, '').toLowerCase(), '已添加到远程域名白名单');
    if (ok) setDomainInput('');
  };

  const handleRemoveDomain = async (domain) => {
    const next = allowedDomains.filter((d) => d !== domain);
    await saveDomains(next, null, `已移除域名 ${domain}`);
  };

  const handleRotate = async (target) => {
    setDomainBusy(true);
    setError('');
    try {
      await api('/mcp/rotate', 'POST', { target });
      setRotateConfirm(null);
      await load();
      flashNotice(
        target === 'prefix'
          ? '已轮换随机长路径，旧地址立即失效'
          : target === 'token'
            ? '已轮换连接密钥，旧密钥立即失效'
            : '已同时轮换随机长路径与连接密钥'
      );
    } catch (err) {
      setError(err.message);
    } finally {
      setDomainBusy(false);
    }
  };

  const jsonConfig = JSON.stringify({ mcpServers: { shellpilot: selected } }, null, 2);
  const tomlConfig =
    transport === 'stdio'
      ? `[mcp_servers.shellpilot]\ncommand = ${JSON.stringify(selected?.command || '')}\nargs = ["--mcp"]\n\n[mcp_servers.shellpilot.env]\nSHELLPILOT_DATA = ${JSON.stringify(selected?.env?.SHELLPILOT_DATA || '')}\n`
      : `[mcp_servers.shellpilot]\nurl = ${JSON.stringify(selected?.url || '')}\nhttp_headers = { Authorization = ${JSON.stringify(selected?.headers?.Authorization || '')} }\n`;

  const allHostsSelected =
    hosts.length > 0 && (!Array.isArray(settings.mcpHostIds) || hosts.every((h) => settings.mcpHostIds.includes(h.id)));

  return (
    <section id="sec-mcp" className="sp-sec-anchor">
      <div className="sec-title">外部 Agent 联动 (MCP)</div>
      <div className="tip-line">
        供 Claude、Codex、Antigravity 等外部 AI 调用服务器工具。HTTP / SSE 均受「随机长路径 + 手动域名白名单 + Bearer 密钥」三重保护。
      </div>

      <div className="mcp-card sp-panel-card">
        {/* 头部：状态 + 总开关 */}
        <div className="mcp-header sp-panel-head">
          <div className="sp-panel-title-wrap">
            <span className="sp-panel-icon" aria-hidden="true">
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
                <path d="M9 3v4M15 3v4M5 7h14v4a7 7 0 0 1-14 0V7zM12 18v3" />
              </svg>
            </span>
            <div className="sp-panel-title-col">
              <div className="mcp-title">
                <span>外部 Agent 接口</span>
                <span className={'mcp-badge' + (settings.mcpEnabled ? '' : ' off')}>
                  {settings.mcpEnabled ? '● 接口已开启' : '○ 已关闭'}
                </span>
              </div>
              <div className="sp-panel-sub">
                {allowedDomains.length > 0
                  ? `允许本机与 ${allowedDomains.length} 个白名单域名接入`
                  : '当前仅允许本机 127.0.0.1 接入 · 未配置远程域名'}
              </div>
            </div>
          </div>
          <button
            type="button"
            className={'mcp-toggle' + (settings.mcpEnabled ? ' on' : '')}
            aria-label="开启 MCP 接口"
            aria-pressed={!!settings.mcpEnabled}
            onClick={() => onSave({ ...settings, mcpEnabled: !settings.mcpEnabled })}
          >
            <div className="mcp-toggle-knob" />
          </button>
        </div>

        {/* 传输协议 Tabs */}
        <div className="mcp-tabs" role="tablist" aria-label="MCP 传输类型">
          {TYPES.map(([id, label]) => (
            <button
              type="button"
              key={id}
              role="tab"
              aria-selected={id === transport}
              disabled={android && id === 'stdio'}
              className={'mcp-tab-btn' + (id === transport ? ' active' : '')}
              onClick={() => changeType(id)}
            >
              {label}
            </button>
          ))}
        </div>

        {android && (
          <div className="sp-info-strip">
            手机使用 HTTP 或 SSE。开启后通知栏常驻后台服务以维持连接。
            {settings.mcpEnabled && config?.backgroundActive === false ? '（后台服务尚未就绪，可重新开关一次）' : ''}
          </div>
        )}

        <div className="mcp-body">
          {/* HTTP / SSE 配置目标切换（仅本机 + 手动白名单域名，绝不自动扫描） */}
          {transport !== 'stdio' && (
            <div className="sp-target-bar">
              <span className="sp-target-label">生成地址目标</span>
              <div className="sp-target-pills" role="radiogroup" aria-label="MCP 配置生成目标">
                <button
                  type="button"
                  role="radio"
                  aria-checked={targetOrigin === 'local'}
                  className={'sp-target-pill' + (targetOrigin === 'local' ? ' active' : '')}
                  onClick={() => setTargetOrigin('local')}
                >
                  本机 ({config?.localBaseUrl?.replace(/^https?:\/\//, '') || '127.0.0.1'})
                </button>
                {allowedDomains.map((origin) => (
                  <button
                    type="button"
                    key={origin}
                    role="radio"
                    aria-checked={targetOrigin === origin}
                    className={'sp-target-pill' + (targetOrigin === origin ? ' active' : '')}
                    onClick={() => setTargetOrigin(origin)}
                    title={origin}
                  >
                    {origin.replace(/^https?:\/\//, '')}
                  </button>
                ))}
              </div>
              {allowedDomains.length === 0 && (
                <span className="sp-target-empty-hint">
                  在下方手动添加域名后，可在此切换生成远程配置
                </span>
              )}
            </div>
          )}

          {transport === 'http' && (
            <div className="sp-protocol-note">
              {config?.embeddedMode
                ? `HTTP：与 OmniPulse 网页控制台共用同一端口，路径前缀为 ${config?.mcpMount || '/shellpilot'}/<随机长字符>/mcp。`
                : 'HTTP：新版 Streamable HTTP 协议（推荐），路径已绑定独立随机长字符前缀。'}
            </div>
          )}
          {transport === 'sse' && (
            <div className="sp-protocol-note">
              {config?.embeddedMode
                ? `SSE：与 OmniPulse 网页控制台共用同一端口，路径前缀为 ${config?.mcpMount || '/shellpilot'}/<随机长字符>/mcp/sse。`
                : 'SSE：兼容旧版 HTTP + SSE 客户端，反向代理请保持不缓冲流式响应。'}
            </div>
          )}

          {/* 凭据与路径字段 */}
          {transport === 'stdio' ? (
            <>
              <div className="mcp-field-row">
                <span className="mcp-field-label">启动命令</span>
                <code className="mcp-field-val">{selected?.command || '正在获取…'}</code>
                <button
                  type="button"
                  className="btn btn-sm"
                  disabled={!selected?.command}
                  onClick={() => copy(selected.command, 'command')}
                >
                  {copied === 'command' ? '✓ 已复制' : '复制'}
                </button>
              </div>
              <div className="mcp-field-row">
                <span className="mcp-field-label">参数</span>
                <code className="mcp-field-val">--mcp</code>
                <button type="button" className="btn btn-sm" onClick={() => copy('--mcp', 'args')}>
                  {copied === 'args' ? '✓ 已复制' : '复制'}
                </button>
              </div>
            </>
          ) : (
            <>
              <div className="mcp-field-row">
                <span className="mcp-field-label">连接地址</span>
                <code className="mcp-field-val" title={selected?.url || ''}>
                  {selected?.url || '正在获取…'}
                </code>
                <button
                  type="button"
                  className="btn btn-sm"
                  disabled={!selected?.url}
                  onClick={() => copy(selected.url, 'url')}
                >
                  {copied === 'url' ? '✓ 已复制' : '复制地址'}
                </button>
              </div>

              <div className="mcp-field-row">
                <span className="mcp-field-label">随机长路径</span>
                <input
                  className="mcp-secret sp-secret-input"
                  type={showPrefix ? 'text' : 'password'}
                  readOnly
                  aria-label="MCP 随机长路径"
                  value={config?.pathPrefix || ''}
                />
                <div className="sp-row-btns">
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => setShowPrefix((v) => !v)}
                  >
                    {showPrefix ? '隐藏' : '显示'}
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm"
                    disabled={domainBusy}
                    onClick={() => setRotateConfirm(rotateConfirm === 'prefix' ? null : 'prefix')}
                  >
                    轮换路径
                  </button>
                </div>
              </div>

              <div className="mcp-field-row">
                <span className="mcp-field-label">连接密钥</span>
                <input
                  className="mcp-secret sp-secret-input"
                  type={showToken ? 'text' : 'password'}
                  readOnly
                  aria-label="MCP 连接密钥"
                  value={selected?.headers?.Authorization?.replace(/^Bearer /, '') || ''}
                />
                <div className="sp-row-btns">
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => setShowToken((v) => !v)}
                  >
                    {showToken ? '隐藏' : '显示'}
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm"
                    disabled={!selected?.headers?.Authorization}
                    onClick={() => copy(selected.headers.Authorization, 'header')}
                  >
                    {copied === 'header' ? '✓ 已复制' : '复制认证头'}
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm"
                    disabled={domainBusy}
                    onClick={() => setRotateConfirm(rotateConfirm === 'token' ? null : 'token')}
                  >
                    轮换密钥
                  </button>
                </div>
              </div>

              {rotateConfirm && (
                <div className="sp-confirm-bar">
                  <div className="sp-confirm-text">
                    {rotateConfirm === 'prefix'
                      ? '轮换随机长路径后，当前所有 HTTP / SSE MCP 会话将断开，旧路径立即返回 404。'
                      : '轮换 Bearer 连接密钥后，所有已配置的 AI 客户端需更新新密钥。'}
                  </div>
                  <div className="sp-action-bar">
                    <button
                      type="button"
                      className="btn btn-sm danger"
                      disabled={domainBusy}
                      onClick={() => handleRotate(rotateConfirm)}
                    >
                      确认轮换
                    </button>
                    <button
                      type="button"
                      className="btn btn-sm"
                      disabled={domainBusy}
                      onClick={() => setRotateConfirm(null)}
                    >
                      取消
                    </button>
                  </div>
                </div>
              )}
            </>
          )}

          {/* 快捷复制与预览 */}
          <div className="mcp-copy-actions">
            <button
              type="button"
              className="btn btn-sm primary"
              disabled={!selected}
              onClick={() => copy(jsonConfig, 'json')}
            >
              {copied === 'json' ? '✓ 已复制完整配置' : '复制完整 JSON 配置'}
            </button>
            {transport !== 'sse' && (
              <button
                type="button"
                className="btn btn-sm"
                disabled={!selected}
                onClick={() => copy(tomlConfig, 'toml')}
              >
                {copied === 'toml' ? '✓ 已复制' : '复制 Codex TOML 配置'}
              </button>
            )}
            <button
              type="button"
              className="btn btn-sm"
              disabled={!selected}
              onClick={() => setShowPreview((v) => !v)}
            >
              {showPreview ? '收起配置预览' : '预览配置代码'}
            </button>
          </div>

          {showPreview && selected && (
            <pre className="mcp-code-block">{jsonConfig}</pre>
          )}

          {notice && (
            <div className="sp-inline-notice" role="status">
              ✓ {notice}
            </div>
          )}
          {error && (
            <p className="form-err" role="alert">
              {error}
            </p>
          )}

          {/* 手动远程域名白名单（绝不自动扫描） */}
          <div className="sp-subblock sp-domain-block">
            <div className="sp-subblock-head">
              <span className="sp-subblock-title">远程调用域名白名单（手动录入）</span>
              <span className="sp-pill muted">{allowedDomains.length} 个域名</span>
            </div>
            <p className="sp-domain-desc">
              仅此处手动填写的域名可以生成远程 MCP 链接并被后端放行；系统不会自动扫描网页地址或请求头。
            </p>
            <form className="sp-domain-form" onSubmit={handleAddDomain}>
              <input
                type="text"
                className="sp-mono-input"
                aria-label="添加允许调用 MCP 的远程域名"
                value={domainInput}
                disabled={domainBusy}
                onChange={(e) => setDomainInput(e.target.value)}
                placeholder="https://sp.example.com（需含协议，不要填路径）"
              />
              <button
                type="submit"
                className="btn btn-sm primary"
                disabled={domainBusy || !domainInput.trim()}
              >
                ＋ 添加域名
              </button>
            </form>
            {allowedDomains.length === 0 ? (
              <div className="sp-domain-empty">
                尚未添加远程域名，当前仅允许本机 <code>127.0.0.1</code> 调用 MCP。
              </div>
            ) : (
              <div className="sp-domain-list" role="list">
                {allowedDomains.map((origin) => {
                  const active = transport !== 'stdio' && targetOrigin === origin;
                  return (
                    <div
                      key={origin}
                      role="listitem"
                      className={'sp-domain-item' + (active ? ' active' : '')}
                    >
                      <div className="sp-domain-main">
                        <code className="sp-domain-origin">{origin}</code>
                        {active && <span className="sp-pill accent">当前选中</span>}
                      </div>
                      <div className="sp-domain-ops">
                        {transport !== 'stdio' && !active && (
                          <button
                            type="button"
                            className="btn btn-sm"
                            onClick={() => setTargetOrigin(origin)}
                          >
                            用于配置
                          </button>
                        )}
                        <button
                          type="button"
                          className="btn btn-sm danger"
                          disabled={domainBusy}
                          onClick={() => handleRemoveDomain(origin)}
                        >
                          移除
                        </button>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>

          {/* 执行模式与测试 */}
          <div className="mcp-opts">
            <label className="mcp-mode-field">
              <span>MCP 执行模式</span>
              <select
                value={settings.mcpReadOnly ? 'readonly' : settings.mcpApprovalMode || 'ask'}
                onChange={(e) =>
                  onSave({
                    ...settings,
                    mcpReadOnly: e.target.value === 'readonly',
                    mcpApprovalMode: e.target.value === 'readonly' ? 'ask' : e.target.value
                  })
                }
              >
                <option value="readonly">只读查询</option>
                <option value="ask">主窗口人工审批</option>
                <option value="ai">AI 审批</option>
                <option value="auto">自动执行（高风险仍拦截）</option>
                <option value="full">完全托管（所有命令直接执行）</option>
              </select>
            </label>
            <button
              type="button"
              className="btn btn-sm"
              disabled={!settings.mcpEnabled || testing || !selected}
              onClick={test}
            >
              测试 MCP 连接
            </button>
            <span className="sp-mcp-test-status" role="status">
              {result}
            </span>
          </div>

          {/* 授权主机范围 */}
          <div className="sp-hosts-block">
            <div className="sp-subblock-head">
              <label className="sp-subblock-title" style={{ margin: 0 }}>
                允许外部 AI 操作的机器
              </label>
              {hosts.length > 0 && (
                <button
                  type="button"
                  className="sp-link-btn"
                  onClick={() =>
                    onSave({
                      ...settings,
                      mcpHostIds: allHostsSelected ? [] : hosts.map((h) => h.id)
                    })
                  }
                >
                  {allHostsSelected ? '清空选择' : '全选机器'}
                </button>
              )}
            </div>
            <div className="mcp-hosts">
              {hosts.map((host) => (
                <label key={host.id}>
                  <input
                    type="checkbox"
                    checked={!Array.isArray(settings.mcpHostIds) || settings.mcpHostIds.includes(host.id)}
                    onChange={(e) => {
                      const ids = Array.isArray(settings.mcpHostIds)
                        ? settings.mcpHostIds
                        : hosts.map((h) => h.id);
                      onSave({
                        ...settings,
                        mcpHostIds: e.target.checked
                          ? [...ids, host.id]
                          : ids.filter((id) => id !== host.id)
                      });
                    }}
                  />
                  <span title={host.name}>{host.name}</span>
                </label>
              ))}
            </div>
          </div>

          <div className="menu-note">
            三种接入使用相同机器范围和执行模式；未配置随机长路径的固定 <code>/mcp</code> 路径已禁用。
          </div>
        </div>
      </div>
    </section>
  );
}
