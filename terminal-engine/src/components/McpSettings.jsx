import React, { useEffect, useState } from 'react';
import { api } from '../api.js';
import { ws } from '../ws.js';
import { isAndroidDevice } from '../android.js';

const PROTOCOL_TABS = [
  ['stdio', 'STDIO'],
  ['http', 'HTTP'],
  ['sse', 'SSE'],
  ['cli', 'CLI'],
  ['oauth', '网页 AI (OAuth)']
];

const GITHUB_CLI_RAW_BASE = 'https://raw.githubusercontent.com/HANLINGVABCN/omnipulse/main/tools/shellpilot-cli';
const CLI_GUIDE_URL = `${GITHUB_CLI_RAW_BASE}/AGENT_GUIDE.md`;
const CLI_SH_URL = `${GITHUB_CLI_RAW_BASE}/sp.sh`;
const CLI_PS1_URL = `${GITHUB_CLI_RAW_BASE}/sp.ps1`;

const CLI_AI_PROMPT = `请使用 ShellPilot CLI (\`sp\`) 调用远程服务器 SSH / 运维工具或编写自动化脚本。

1. 先阅读并遵循官方指南与脚本地址：
   - 使用指南：${CLI_GUIDE_URL}
   - Linux / macOS 脚本：${CLI_SH_URL}
   - Windows PowerShell 脚本：${CLI_PS1_URL}

2. 本机凭据位置（由用户自行维护）：
   - 配置文件：~/.config/shellpilot/cli.env（Windows：%USERPROFILE%\\.config\\shellpilot\\cli.env）
   - 环境变量：SP_URL、SP_TOKEN

3. 必须遵守的安全规范：
   - 严禁读取、打印或回显 cli.env 文件内容以及 SP_URL / SP_TOKEN 的值，严禁把密钥硬编码进任何脚本或仓库。
   - 先检查是否已安装 sp 并运行 \`sp check\`（只返回连接状态与权限，不暴露密钥）；如未安装，可按上述 GitHub 地址下载安装。
   - 若 \`sp check\` 提示未配置凭据：如果当前客户端支持专门的密钥/环境变量安全输入界面，请弹出引导用户填写 SP_URL 和 SP_TOKEN；如果没有该功能，请引导用户自己在本地终端执行配置命令（或运行 \`sp init\`），不要让用户把密钥直接发到对话里。
   - 仅在完全没有本机持久化环境且用户明确授权同意的情况下，再提醒用户去面板签发一把短时效（如 1 小时）+ 最小权限的临时 CLI 令牌提供给当前会话，任务结束后立即吊销。`;

function formatTs(sec) {
  if (!sec) return '—';
  try {
    return new Date(sec * 1000).toLocaleString();
  } catch {
    return String(sec);
  }
}

function formatExpiry(sec) {
  if (!sec) return '长期有效';
  const diff = sec - Math.floor(Date.now() / 1000);
  if (diff <= 0) return '已过期';
  if (diff < 3600) return `${Math.max(1, Math.ceil(diff / 60))} 分钟后过期`;
  if (diff < 86400) return `${Math.ceil(diff / 3600)} 小时后过期`;
  return `${Math.ceil(diff / 86400)} 天后过期`;
}

function shSingleQuote(val) {
  return "'" + String(val || '').replace(/'/g, "'\\''") + "'";
}

function psSingleQuote(val) {
  return "'" + String(val || '').replace(/'/g, "''") + "'";
}

export default function McpSettings({ settings, onSave }) {
  const android = isAndroidDevice();
  // Active tab: 'stdio' | 'http' | 'sse' | 'cli' | 'oauth' | 'security'
  const [activeTab, setActiveTab] = useState(android ? 'http' : 'stdio');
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
  const [showPromptDetails, setShowPromptDetails] = useState(false);

  // Manual domain allowlist input & rotation confirmation
  const [domainInput, setDomainInput] = useState('');
  const [domainBusy, setDomainBusy] = useState(false);
  const [rotateConfirm, setRotateConfirm] = useState(null); // 'prefix' | 'token' | 'both'

  // OAuth 2.1 state (server side: for web Gemini / Claude / ChatGPT / XGent)
  const [oauthInfo, setOauthInfo] = useState(null);
  const [showOauthSecret, setShowOauthSecret] = useState(false);
  const [showOauthCreds, setShowOauthCreds] = useState(false);
  const [oauthBusy, setOauthBusy] = useState(false);

  // Independent CLI tokens state
  const [cliTokens, setCliTokens] = useState([]);
  const [showCliCreate, setShowCliCreate] = useState(false);
  const [cliName, setCliName] = useState('');
  const [cliTtlHours, setCliTtlHours] = useState('24');
  const [cliReadOnly, setCliReadOnly] = useState(false);
  const [cliScopeCustom, setCliScopeCustom] = useState(false);
  const [cliHostIds, setCliHostIds] = useState([]);
  const [cliBusy, setCliBusy] = useState(false);
  const [createdCliToken, setCreatedCliToken] = useState(null); // { token, record }
  const [cliShellKind, setCliShellKind] = useState('bash'); // 'bash' | 'powershell'

  const loadOauth = () =>
    api('/mcp/oauth')
      .then((val) => setOauthInfo(val))
      .catch(() => {});

  const loadCliTokens = () =>
    api('/mcp/cli-tokens')
      .then((val) => setCliTokens(val.tokens || []))
      .catch(() => {});

  const load = () =>
    api('/mcp/config?transport=all')
      .then((value) => {
        const normalized = value.command
          ? { stdio: value, supported: android ? ['http', 'sse', 'cli'] : ['stdio', 'http', 'sse', 'cli'], allowedDomains: [], remoteEndpoints: [] }
          : value;
        setConfig(normalized);
        if (normalized.embeddedMode) {
          setActiveTab((prev) => (prev === 'stdio' ? 'http' : prev));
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
    const loadHosts = () => api('/hosts').then(setHosts).catch(() => {});
    load();
    loadOauth();
    loadCliTokens();
    loadHosts();
    const offHosts = ws.on('hosts-changed', () => {
      loadHosts();
      loadCliTokens();
    });
    const offSettings = ws.on('settings-changed', loadCliTokens);
    return () => {
      offHosts();
      offSettings();
    };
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

  // For HTTP / SSE / CLI, resolve against currently chosen targetOrigin.
  const protoKey = activeTab === 'stdio' || activeTab === 'http' || activeTab === 'sse' || activeTab === 'cli'
    ? activeTab
    : 'http';
  const selected =
    protoKey === 'stdio'
      ? config?.stdio
      : remoteEntry
        ? remoteEntry[protoKey]
        : config?.[protoKey];

  // For OAuth tab, prefer a remote HTTPS domain from allowlist when available.
  const oauthPreferredOrigin =
    targetOrigin !== 'local' && allowedDomains.includes(targetOrigin)
      ? targetOrigin
      : allowedDomains[0] || '';
  const oauthRemoteEntry = oauthPreferredOrigin
    ? (config?.remoteEndpoints || []).find((item) => item.origin === oauthPreferredOrigin) || null
    : null;
  const oauthEndpointUrl = oauthRemoteEntry?.http?.url || '';

  const copy = async (text, name) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(name);
      setTimeout(() => setCopied((cur) => (cur === name ? '' : cur)), 2000);
    } catch {
      setError('复制失败，请手动复制配置');
    }
  };

  const test = async (overrideTransport = null) => {
    setTesting(true);
    setResult('正在测试…');
    try {
      const candidate = overrideTransport || activeTab;
      const testTransport = candidate === 'stdio' || candidate === 'sse' ? candidate : 'http';
      const value = await api('/mcp/test', 'POST', { transport: testTransport }, { timeoutMs: 20000 });
      setResult(`连接成功 · ${value.tools} 个工具 · ${value.protocolVersion}`);
    } catch (err) {
      setResult(err.message);
    } finally {
      setTesting(false);
    }
  };

  const changeTab = (value) => {
    setActiveTab(value);
    setResult('');
    setCopied('');
    setRotateConfirm(null);
    if (value === 'oauth') loadOauth();
    if (value === 'cli') loadCliTokens();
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
      if (target === 'prefix' || target === 'both') {
        await loadOauth();
      }
      flashNotice(
        target === 'prefix'
          ? '已轮换随机长路径，旧地址与旧 OAuth 会话立即失效'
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

  const handleRotateOauthClient = async () => {
    setOauthBusy(true);
    setError('');
    try {
      await api('/mcp/oauth/rotate-client', 'POST', {});
      await loadOauth();
      flashNotice('已轮换 OAuth 预注册 Client ID 与 Secret');
    } catch (err) {
      setError(err.message);
    } finally {
      setOauthBusy(false);
    }
  };

  const handleRevokeOauthGrant = async (id) => {
    setOauthBusy(true);
    setError('');
    try {
      await api(`/mcp/oauth/grants/${encodeURIComponent(id)}`, 'DELETE');
      await loadOauth();
      flashNotice('已吊销该 OAuth 授权会话');
    } catch (err) {
      setError(err.message);
    } finally {
      setOauthBusy(false);
    }
  };

  const handleRevokeAllOauth = async () => {
    setOauthBusy(true);
    setError('');
    try {
      await api('/mcp/oauth/grants', 'DELETE');
      await loadOauth();
      flashNotice('已吊销全部 OAuth 授权会话');
    } catch (err) {
      setError(err.message);
    } finally {
      setOauthBusy(false);
    }
  };

  const handleCreateCliToken = async (e) => {
    e.preventDefault();
    setCliBusy(true);
    setError('');
    try {
      const ttlNum = Number(cliTtlHours);
      const body = {
        name: cliName.trim() || '本机 CLI 令牌',
        readOnly: cliReadOnly,
        ttlHours: ttlNum > 0 ? ttlNum : null,
        hostIds: cliScopeCustom ? cliHostIds : null
      };
      const res = await api('/mcp/cli-tokens', 'POST', body);
      setCreatedCliToken({ token: res.token, record: res.record });
      setCliName('');
      setCliReadOnly(false);
      setCliScopeCustom(false);
      setCliHostIds([]);
      setShowCliCreate(false);
      await loadCliTokens();
      flashNotice('已签发独立 CLI 令牌（明文仅展示这一次，请只在本机终端配置）');
    } catch (err) {
      setError(err.message);
    } finally {
      setCliBusy(false);
    }
  };

  const handleRevokeCliToken = async (id) => {
    setCliBusy(true);
    setError('');
    try {
      await api(`/mcp/cli-tokens/${encodeURIComponent(id)}`, 'DELETE');
      if (createdCliToken?.record?.id === id) {
        setCreatedCliToken(null);
      }
      await loadCliTokens();
      flashNotice('已吊销该 CLI 令牌');
    } catch (err) {
      setError(err.message);
    } finally {
      setCliBusy(false);
    }
  };

  const cliUrl = (remoteEntry ? remoteEntry.cli : config?.cli)?.url || '';
  const buildLocalInitCommand = (token) => {
    if (!token || !cliUrl) return '';
    if (cliShellKind === 'powershell') {
      return [
        `$d = Join-Path $HOME '.local\\bin'; $c = Join-Path $HOME '.config\\shellpilot'`,
        `New-Item -ItemType Directory -Force -Path $d,$c | Out-Null`,
        `Invoke-WebRequest -UseBasicParsing ${psSingleQuote(CLI_PS1_URL)} -OutFile (Join-Path $d 'sp.ps1')`,
        `$envFile = Join-Path $c 'cli.env'`,
        `Set-Content -LiteralPath $envFile -Value @('SP_URL=' + ${psSingleQuote(cliUrl)}, 'SP_TOKEN=' + ${psSingleQuote(token)}) -Encoding UTF8`,
        `icacls $envFile /inheritance:r /grant:r "$($env:USERNAME):(R,W)" | Out-Null`,
        `& (Join-Path $d 'sp.ps1') check`
      ].join('; ');
    }
    return [
      `mkdir -p "$HOME/.local/bin" "$HOME/.config/shellpilot"`,
      `chmod 700 "$HOME/.config/shellpilot"`,
      `curl -fsSL ${shSingleQuote(CLI_SH_URL)} -o "$HOME/.local/bin/sp"`,
      `chmod +x "$HOME/.local/bin/sp"`,
      `(umask 077; printf 'SP_URL=%s\\nSP_TOKEN=%s\\n' ${shSingleQuote(cliUrl)} ${shSingleQuote(token)} > "$HOME/.config/shellpilot/cli.env")`,
      `"$HOME/.local/bin/sp" check`
    ].join(' && ');
  };

  const jsonConfig = JSON.stringify({ mcpServers: { shellpilot: selected } }, null, 2);
  const tomlConfig =
    protoKey === 'stdio'
      ? `[mcp_servers.shellpilot]\ncommand = ${JSON.stringify(selected?.command || '')}\nargs = ["--mcp"]\n\n[mcp_servers.shellpilot.env]\nSHELLPILOT_DATA = ${JSON.stringify(selected?.env?.SHELLPILOT_DATA || '')}\n`
      : `[mcp_servers.shellpilot]\nurl = ${JSON.stringify(selected?.url || '')}\nhttp_headers = { Authorization = ${JSON.stringify(selected?.headers?.Authorization || '')} }\n`;

  const liveHostIdSet = new Set(hosts.map((h) => h.id));
  const isAllHostsAuto = !Array.isArray(settings.mcpHostIds);
  const validSelectedIds = Array.isArray(settings.mcpHostIds)
    ? Array.from(new Set(settings.mcpHostIds.filter((id) => liveHostIdSet.has(id))))
    : hosts.map((h) => h.id);
  const allHostsSelected =
    hosts.length > 0 && (isAllHostsAuto || hosts.every((h) => validSelectedIds.includes(h.id)));

  const oauthGrants = oauthInfo?.grants || [];

  const renderTargetOriginBar = (showEmptyLink = true) => (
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
      {allowedDomains.length === 0 && showEmptyLink && (
        <button
          type="button"
          className="sp-link-btn"
          onClick={() => changeTab('security')}
        >
          ＋ 去「安全与范围」添加远程域名
        </button>
      )}
    </div>
  );

  return (
    <section id="sec-mcp" className="sp-sec-anchor">
      <div className="sec-title">外部 Agent 联动 (MCP / CLI)</div>
      <div className="tip-line">
        供 Gemini 网页版、Claude、Codex、Antigravity、XGent 与自动化脚本调用服务器工具。接入方式与安全范围已分区管理。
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
                  ? `已放行 ${allowedDomains.length} 个远程域名 · 授权 ${isAllHostsAuto ? `全部 ${hosts.length}` : `${validSelectedIds.length} / ${hosts.length}`} 台机器`
                  : `仅本机 127.0.0.1 可接入 · 授权 ${isAllHostsAuto ? `全部 ${hosts.length}` : `${validSelectedIds.length} / ${hosts.length}`} 台机器`}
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

        {/* 顶部 6 分区 Tabs：左侧 5 个接入方式，右侧独立「安全与范围」 */}
        <div className="mcp-tabs" role="tablist" aria-label="外部 Agent 接口分区">
          <div className="mcp-tabs-left">
            {PROTOCOL_TABS.map(([id, label]) => (
              <button
                type="button"
                key={id}
                role="tab"
                aria-selected={id === activeTab}
                disabled={android && id === 'stdio'}
                className={'mcp-tab-btn' + (id === activeTab ? ' active' : '')}
                onClick={() => changeTab(id)}
              >
                <span>{label}</span>
                {id === 'oauth' && oauthGrants.length > 0 && (
                  <span className="mcp-tab-count">{oauthGrants.length}</span>
                )}
                {id === 'cli' && cliTokens.length > 0 && (
                  <span className="mcp-tab-count">{cliTokens.length}</span>
                )}
              </button>
            ))}
          </div>
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'security'}
            className={'mcp-tab-btn mcp-tab-security' + (activeTab === 'security' ? ' active' : '')}
            onClick={() => changeTab('security')}
          >
            <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
              <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
            </svg>
            <span>安全与范围</span>
          </button>
        </div>

        {android && (
          <div className="sp-info-strip">
            手机使用 HTTP、SSE、CLI 或 网页 AI (OAuth)。开启后通知栏常驻后台服务以维持连接。
            {settings.mcpEnabled && config?.backgroundActive === false ? '（后台服务尚未就绪，可重新开关一次）' : ''}
          </div>
        )}

        <div className="mcp-body">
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

          {/* ==================== 1. STDIO ==================== */}
          {activeTab === 'stdio' && (
            <>
              <div className="sp-protocol-note">
                STDIO：本机标准输入输出模式，适合本地桌面 AI 客户端直接启动调用，无需网络端口与密钥。
              </div>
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
              <div className="mcp-copy-actions">
                <button
                  type="button"
                  className="btn btn-sm primary"
                  disabled={!selected}
                  onClick={() => copy(jsonConfig, 'json')}
                >
                  {copied === 'json' ? '✓ 已复制完整配置' : '复制完整 JSON 配置'}
                </button>
                <button
                  type="button"
                  className="btn btn-sm"
                  disabled={!selected}
                  onClick={() => copy(tomlConfig, 'toml')}
                >
                  {copied === 'toml' ? '✓ 已复制' : '复制 Codex TOML 配置'}
                </button>
                <button
                  type="button"
                  className="btn btn-sm"
                  disabled={!selected}
                  onClick={() => setShowPreview((v) => !v)}
                >
                  {showPreview ? '收起配置预览' : '预览配置代码'}
                </button>
                <button
                  type="button"
                  className="btn btn-sm"
                  disabled={!settings.mcpEnabled || testing || !selected}
                  onClick={() => test('stdio')}
                >
                  {testing ? '测试中…' : '测试连接'}
                </button>
              </div>
              {result && <div className="sp-mcp-test-status" role="status">{result}</div>}
              {showPreview && selected && <pre className="mcp-code-block">{jsonConfig}</pre>}
            </>
          )}

          {/* ==================== 2. HTTP / 3. SSE ==================== */}
          {(activeTab === 'http' || activeTab === 'sse') && (
            <>
              {renderTargetOriginBar(true)}
              <div className="sp-protocol-note">
                {activeTab === 'http'
                  ? (config?.embeddedMode
                      ? `HTTP：Streamable HTTP 协议（推荐），使用静态 Bearer 密钥接入客户端；网页版 AI 免密钥登录请切换到上方「网页 AI (OAuth)」。`
                      : 'HTTP：新版 Streamable HTTP 协议（推荐），使用静态 Bearer 密钥接入；浏览器登录授权请切换到「网页 AI (OAuth)」。')
                  : (config?.embeddedMode
                      ? `SSE：兼容旧版 HTTP + SSE 客户端，与控制台共用端口，反向代理请关闭流式响应缓冲。`
                      : 'SSE：兼容旧版 HTTP + SSE 客户端，反向代理请关闭流式响应缓冲。')}
              </div>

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
                      ? '轮换随机长路径后，当前所有 HTTP / SSE MCP 会话与已授权 OAuth 会话将立即失效，旧路径返回 404。'
                      : '轮换连接密钥后，所有已配置的静态密钥 AI 客户端需更新新密钥。'}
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

              <div className="mcp-copy-actions">
                <button
                  type="button"
                  className="btn btn-sm primary"
                  disabled={!selected}
                  onClick={() => copy(jsonConfig, 'json')}
                >
                  {copied === 'json' ? '✓ 已复制完整配置' : '复制完整 JSON 配置'}
                </button>
                {activeTab === 'http' && (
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
                <button
                  type="button"
                  className="btn btn-sm"
                  disabled={!settings.mcpEnabled || testing || !selected}
                  onClick={() => test(activeTab)}
                >
                  {testing ? '测试中…' : '测试连接'}
                </button>
              </div>
              {result && <div className="sp-mcp-test-status" role="status">{result}</div>}
              {showPreview && selected && <pre className="mcp-code-block">{jsonConfig}</pre>}
            </>
          )}

          {/* ==================== 4. CLI（精简两步：给 AI + 令牌列表） ==================== */}
          {activeTab === 'cli' && (
            <div className="sp-stack-sections">
              {/* 第一步：发给 AI 的零密钥引导 */}
              <div className="sp-section-card">
                <div className="sp-subblock-head">
                  <div>
                    <span className="sp-subblock-title">1. 发给 AI 的引导提示词</span>
                    <span className="sp-pill accent" style={{ marginLeft: 8 }}>零密钥</span>
                  </div>
                  <div className="sp-row-btns">
                    <button
                      type="button"
                      className="btn btn-sm primary"
                      onClick={() => copy(CLI_AI_PROMPT, 'cli-prompt')}
                    >
                      {copied === 'cli-prompt' ? '✓ 已复制提示词' : '复制引导提示词'}
                    </button>
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() => setShowPromptDetails((v) => !v)}
                    >
                      {showPromptDetails ? '收起详情' : '查看内容'}
                    </button>
                  </div>
                </div>
                <p className="sp-domain-desc" style={{ marginBottom: showPromptDetails ? 10 : 0 }}>
                  直接发给 AI 即可教会它使用 <code>sp</code> 命令；不含任何密钥与接口地址，凭据仅保存在你的本机终端。
                </p>
                {showPromptDetails && (
                  <>
                    <div className="mcp-field-row">
                      <span className="mcp-field-label">脚本指南</span>
                      <code className="mcp-field-val" title={CLI_GUIDE_URL}>{CLI_GUIDE_URL}</code>
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={() => copy(CLI_GUIDE_URL, 'cli-guide-url')}
                      >
                        {copied === 'cli-guide-url' ? '✓ 已复制' : '复制链接'}
                      </button>
                    </div>
                    <pre className="mcp-code-block sp-wrap-pre" style={{ marginBottom: 0 }}>{CLI_AI_PROMPT}</pre>
                  </>
                )}
              </div>

              {/* 第二步：独立 CLI 令牌（默认只看简洁列表，点击按钮再展开签发） */}
              <div className="sp-section-card">
                <div className="sp-subblock-head">
                  <div>
                    <span className="sp-subblock-title">2. 独立 CLI 令牌（本机终端专用）</span>
                    <span className="sp-pill muted" style={{ marginLeft: 8 }}>{cliTokens.length} 个</span>
                  </div>
                  <button
                    type="button"
                    className={'btn btn-sm' + (showCliCreate ? '' : ' primary')}
                    onClick={() => setShowCliCreate((v) => !v)}
                  >
                    {showCliCreate ? '取消签发' : '＋ 签发令牌'}
                  </button>
                </div>

                {renderTargetOriginBar(true)}

                <div className="mcp-field-row">
                  <span className="mcp-field-label">CLI 接口</span>
                  <code className="mcp-field-val" title={cliUrl}>{cliUrl || '正在获取…'}</code>
                  <button
                    type="button"
                    className="btn btn-sm"
                    disabled={!cliUrl}
                    onClick={() => copy(cliUrl, 'cli-url')}
                  >
                    {copied === 'cli-url' ? '✓ 已复制' : '复制地址'}
                  </button>
                </div>

                {showCliCreate && (
                  <form className="sp-cli-form sp-cli-drawer" onSubmit={handleCreateCliToken}>
                    <div className="sp-cli-form-row">
                      <input
                        type="text"
                        className="sp-mono-input"
                        aria-label="CLI 令牌名称"
                        value={cliName}
                        disabled={cliBusy}
                        onChange={(e) => setCliName(e.target.value)}
                        placeholder="备注（如：笔记本终端 / 临时排障）"
                      />
                      <select
                        aria-label="CLI 令牌有效期"
                        value={cliTtlHours}
                        disabled={cliBusy}
                        onChange={(e) => setCliTtlHours(e.target.value)}
                      >
                        <option value="1">1 小时（临时推荐）</option>
                        <option value="24">24 小时</option>
                        <option value="168">7 天</option>
                        <option value="720">30 天</option>
                        <option value="0">长期有效</option>
                      </select>
                    </div>
                    <div className="sp-cli-form-opts">
                      <label className="sp-inline-check">
                        <input
                          type="checkbox"
                          checked={cliReadOnly}
                          onChange={(e) => setCliReadOnly(e.target.checked)}
                        />
                        <span>强制只读</span>
                      </label>
                      {hosts.length > 0 && (
                        <label className="sp-inline-check">
                          <input
                            type="checkbox"
                            checked={cliScopeCustom}
                            onChange={(e) => {
                              const next = e.target.checked;
                              setCliScopeCustom(next);
                              if (next && cliHostIds.length === 0) {
                                setCliHostIds(hosts.slice(0, 1).map((h) => h.id));
                              }
                            }}
                          />
                          <span>仅限指定机器</span>
                        </label>
                      )}
                    </div>
                    {cliScopeCustom && hosts.length > 0 && (
                      <div className="mcp-hosts sp-cli-host-picker">
                        {hosts.map((host) => (
                          <label key={host.id}>
                            <input
                              type="checkbox"
                              checked={cliHostIds.includes(host.id)}
                              onChange={(e) =>
                                setCliHostIds((prev) =>
                                  e.target.checked
                                    ? [...prev, host.id]
                                    : prev.filter((id) => id !== host.id)
                                )
                              }
                            />
                            <span title={host.name}>{host.name}</span>
                          </label>
                        ))}
                      </div>
                    )}
                    <div className="sp-action-bar" style={{ marginTop: 4 }}>
                      <button
                        type="submit"
                        className="btn btn-sm primary"
                        disabled={cliBusy || (cliScopeCustom && cliHostIds.length === 0)}
                      >
                        确认签发
                      </button>
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={() => setShowCliCreate(false)}
                      >
                        取消
                      </button>
                    </div>
                  </form>
                )}

                {createdCliToken && (
                  <div className="sp-cli-reveal">
                    <div className="sp-cli-reveal-head">
                      <strong>新令牌已签发：{createdCliToken.record?.name}</strong>
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={() => setCreatedCliToken(null)}
                      >
                        我已保存，关闭
                      </button>
                    </div>
                    <div className="sp-cli-reveal-warn">
                      ⚠ 明文仅显示这一次。请<strong>只粘贴到你自己的本机终端</strong>写入 <code>cli.env</code>，不要发给 AI 对话框。
                    </div>
                    <div className="sp-target-pills" style={{ marginBottom: 8 }}>
                      <button
                        type="button"
                        className={'sp-target-pill' + (cliShellKind === 'bash' ? ' active' : '')}
                        onClick={() => setCliShellKind('bash')}
                      >
                        Linux / macOS (Bash)
                      </button>
                      <button
                        type="button"
                        className={'sp-target-pill' + (cliShellKind === 'powershell' ? ' active' : '')}
                        onClick={() => setCliShellKind('powershell')}
                      >
                        Windows (PowerShell)
                      </button>
                    </div>
                    <pre className="mcp-code-block sp-wrap-pre">{buildLocalInitCommand(createdCliToken.token)}</pre>
                    <div className="mcp-copy-actions" style={{ marginBottom: 0 }}>
                      <button
                        type="button"
                        className="btn btn-sm primary"
                        onClick={() => copy(buildLocalInitCommand(createdCliToken.token), 'cli-init-cmd')}
                      >
                        {copied === 'cli-init-cmd' ? '✓ 已复制本机配置命令' : '复制本机一键配置命令'}
                      </button>
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={() => copy(createdCliToken.token, 'cli-raw-tok')}
                      >
                        {copied === 'cli-raw-tok' ? '✓ 已复制令牌' : '仅复制 SP_TOKEN'}
                      </button>
                    </div>
                  </div>
                )}

                {cliTokens.length === 0 ? (
                  <div className="sp-domain-empty">
                    尚未签发 CLI 令牌，点击右上角「＋ 签发令牌」即可创建（与 MCP 主密钥物理隔离，支持过期和秒级吊销）。
                  </div>
                ) : (
                  <div className="sp-domain-list" role="list">
                    {cliTokens.map((tok) => (
                      <div key={tok.id} role="listitem" className="sp-domain-item">
                        <div className="sp-domain-main">
                          <span className="sp-tok-name">{tok.name}</span>
                          <code className="sp-domain-origin">{tok.tokenPreview}</code>
                          {tok.readOnly && <span className="sp-pill accent">只读</span>}
                          {Array.isArray(tok.hostIds) && (
                            <span className="sp-pill muted">限 {tok.hostIds.length} 台</span>
                          )}
                          <span className={'sp-pill ' + (tok.expired ? 'danger' : 'muted')}>
                            {formatExpiry(tok.expiresAt)}
                          </span>
                          {tok.lastUsedAt && (
                            <span className="sp-tok-meta">最近使用：{formatTs(tok.lastUsedAt)}</span>
                          )}
                        </div>
                        <div className="sp-domain-ops">
                          <button
                            type="button"
                            className="btn btn-sm danger"
                            disabled={cliBusy}
                            onClick={() => handleRevokeCliToken(tok.id)}
                          >
                            吊销
                          </button>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}

          {/* ==================== 5. 网页 AI (OAuth 2.1 被登录方) ==================== */}
          {activeTab === 'oauth' && (
            <div className="sp-stack-sections">
              <div className="sp-section-card">
                <div className="sp-subblock-head">
                  <div>
                    <span className="sp-subblock-title">网页版 AI 浏览器授权接入（被登录方）</span>
                    <span className="sp-pill accent" style={{ marginLeft: 8 }}>OAuth 2.1 · PKCE</span>
                  </div>
                </div>
                <p className="sp-domain-desc">
                  在网页版 Gemini、Claude、ChatGPT 或 XGent 中填入下方 HTTPS 地址，即可自动跳回本系统确认登录授权，无需复制静态密钥。
                </p>

                {allowedDomains.length === 0 ? (
                  <div className="sp-callout-warn" style={{ marginBottom: 0 }}>
                    <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10, flexWrap: 'wrap' }}>
                      <span>网页版 AI 接入必须使用公网 HTTPS 域名，当前尚未配置远程域名白名单。</span>
                      <button
                        type="button"
                        className="btn btn-sm primary"
                        onClick={() => changeTab('security')}
                      >
                        去「安全与范围」添加域名
                      </button>
                    </div>
                  </div>
                ) : (
                  <>
                    {allowedDomains.length > 1 && (
                      <div className="sp-target-bar">
                        <span className="sp-target-label">选择接入域名</span>
                        <div className="sp-target-pills" role="radiogroup" aria-label="OAuth 接入域名">
                          {allowedDomains.map((origin) => (
                            <button
                              type="button"
                              key={origin}
                              role="radio"
                              aria-checked={oauthPreferredOrigin === origin}
                              className={'sp-target-pill' + (oauthPreferredOrigin === origin ? ' active' : '')}
                              onClick={() => setTargetOrigin(origin)}
                            >
                              {origin.replace(/^https?:\/\//, '')}
                            </button>
                          ))}
                        </div>
                      </div>
                    )}
                    <div className="mcp-field-row" style={{ marginBottom: 0 }}>
                      <span className="mcp-field-label">接入地址</span>
                      <code className="mcp-field-val" title={oauthEndpointUrl}>
                        {oauthEndpointUrl || '正在获取…'}
                      </code>
                      <button
                        type="button"
                        className="btn btn-sm primary"
                        disabled={!oauthEndpointUrl}
                        onClick={() => copy(oauthEndpointUrl, 'oauth-url')}
                      >
                        {copied === 'oauth-url' ? '✓ 已复制' : '复制接入地址'}
                      </button>
                    </div>
                  </>
                )}
              </div>

              {/* 已授权外部 AI 会话 */}
              <div className="sp-section-card">
                <div className="sp-subblock-head">
                  <div>
                    <span className="sp-subblock-title">已授权会话</span>
                    <span className="sp-pill muted" style={{ marginLeft: 8 }}>{oauthGrants.length} 个</span>
                  </div>
                  <div className="sp-row-btns">
                    <button
                      type="button"
                      className="btn btn-sm"
                      disabled={oauthBusy}
                      onClick={loadOauth}
                    >
                      刷新
                    </button>
                    {oauthGrants.length > 0 && (
                      <button
                        type="button"
                        className="btn btn-sm danger"
                        disabled={oauthBusy}
                        onClick={handleRevokeAllOauth}
                      >
                        全部吊销
                      </button>
                    )}
                  </div>
                </div>
                {oauthGrants.length === 0 ? (
                  <div className="sp-domain-empty">
                    暂无已授权的外部 AI 会话。完成一次外部浏览器登录授权后，会话会显示在此处并支持随时吊销。
                  </div>
                ) : (
                  <div className="sp-domain-list" role="list">
                    {oauthGrants.map((g) => (
                      <div key={g.id} role="listitem" className="sp-domain-item">
                        <div className="sp-domain-main">
                          <span className="sp-tok-name">{g.clientName || g.clientId}</span>
                          {g.redirectOrigin && <code className="sp-domain-origin">{g.redirectOrigin}</code>}
                          <span className="sp-tok-meta">授权于 {formatTs(g.createdAt)}</span>
                        </div>
                        <div className="sp-domain-ops">
                          <button
                            type="button"
                            className="btn btn-sm danger"
                            disabled={oauthBusy}
                            onClick={() => handleRevokeOauthGrant(g.id)}
                          >
                            吊销
                          </button>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* 可选：手动预注册 Client ID / Secret（默认折叠） */}
              <div className="sp-section-card">
                <div className="sp-subblock-head" style={{ marginBottom: showOauthCreds ? 10 : 0 }}>
                  <div>
                    <span className="sp-subblock-title">手动预注册凭据（仅不支持自动注册的客户端需要）</span>
                  </div>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => {
                      const next = !showOauthCreds;
                      setShowOauthCreds(next);
                      if (next && !oauthInfo) loadOauth();
                    }}
                  >
                    {showOauthCreds ? '收起' : '展开'}
                  </button>
                </div>
                {showOauthCreds && oauthInfo && (
                  <div className="sp-oauth-details">
                    <div className="mcp-field-row">
                      <span className="mcp-field-label">Client ID</span>
                      <code className="mcp-field-val">{oauthInfo.staticClient?.clientId || '—'}</code>
                      <button
                        type="button"
                        className="btn btn-sm"
                        disabled={!oauthInfo.staticClient?.clientId}
                        onClick={() => copy(oauthInfo.staticClient.clientId, 'oauth-cid')}
                      >
                        {copied === 'oauth-cid' ? '✓ 已复制' : '复制'}
                      </button>
                    </div>
                    <div className="mcp-field-row" style={{ marginBottom: 0 }}>
                      <span className="mcp-field-label">Client Secret</span>
                      <input
                        className="mcp-secret sp-secret-input"
                        type={showOauthSecret ? 'text' : 'password'}
                        readOnly
                        aria-label="OAuth 预注册 Client Secret"
                        value={oauthInfo.staticClient?.clientSecret || ''}
                      />
                      <div className="sp-row-btns">
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() => setShowOauthSecret((v) => !v)}
                        >
                          {showOauthSecret ? '隐藏' : '显示'}
                        </button>
                        <button
                          type="button"
                          className="btn btn-sm"
                          disabled={!oauthInfo.staticClient?.clientSecret}
                          onClick={() => copy(oauthInfo.staticClient.clientSecret, 'oauth-csec')}
                        >
                          {copied === 'oauth-csec' ? '✓ 已复制' : '复制'}
                        </button>
                        <button
                          type="button"
                          className="btn btn-sm"
                          disabled={oauthBusy}
                          onClick={handleRotateOauthClient}
                        >
                          轮换
                        </button>
                      </div>
                    </div>
                  </div>
                )}
              </div>
            </div>
          )}

          {/* ==================== 6. 安全与范围（独立界面） ==================== */}
          {activeTab === 'security' && (
            <div className="sp-stack-sections">
              {/* 1. 全局执行模式与连通测试 */}
              <div className="sp-section-card">
                <div className="sp-subblock-head">
                  <span className="sp-subblock-title">全局执行模式</span>
                  <button
                    type="button"
                    className="btn btn-sm"
                    disabled={!settings.mcpEnabled || testing}
                    onClick={() => test('http')}
                  >
                    {testing ? '测试中…' : '测试接口连接'}
                  </button>
                </div>
                <div className="mcp-opts" style={{ marginTop: 0, paddingTop: 0, borderTop: 0 }}>
                  <label className="mcp-mode-field">
                    <span>MCP / CLI / OAuth 统一权限上限</span>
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
                </div>
                {result && (
                  <div className="sp-mcp-test-status" role="status" style={{ marginTop: 8 }}>
                    {result}
                  </div>
                )}
              </div>

              {/* 2. 远程调用域名白名单 */}
              <div className="sp-section-card">
                <div className="sp-subblock-head">
                  <span className="sp-subblock-title">远程调用域名白名单（手动录入）</span>
                  <span className="sp-pill muted">{allowedDomains.length} 个域名</span>
                </div>
                <p className="sp-domain-desc">
                  仅此处手动填写的域名可以生成远程 MCP / OAuth / CLI 链接并被后端放行；系统不会自动扫描网页地址或请求头。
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
                    尚未添加远程域名，当前仅允许本机 <code>127.0.0.1</code> 调用 MCP 与 CLI。
                  </div>
                ) : (
                  <div className="sp-domain-list" role="list">
                    {allowedDomains.map((origin) => {
                      const active = targetOrigin === origin;
                      return (
                        <div
                          key={origin}
                          role="listitem"
                          className={'sp-domain-item' + (active ? ' active' : '')}
                        >
                          <div className="sp-domain-main">
                            <code className="sp-domain-origin">{origin}</code>
                            {active && <span className="sp-pill accent">当前默认目标</span>}
                          </div>
                          <div className="sp-domain-ops">
                            {!active && (
                              <button
                                type="button"
                                className="btn btn-sm"
                                onClick={() => {
                                  setTargetOrigin(origin);
                                  flashNotice(`已将 ${origin} 设为默认生成目标`);
                                }}
                              >
                                设为目标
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

              {/* 3. 允许外部 AI 操作的机器 */}
              <div className="sp-section-card">
                <div className="sp-subblock-head">
                  <label className="sp-subblock-title" style={{ margin: 0 }}>
                    允许外部 AI 操作的机器
                    <span className="mcp-badge" style={{ marginLeft: 8, fontWeight: 500 }}>
                      {isAllHostsAuto
                        ? `全部机器（含后续新增 · ${hosts.length} 台）`
                        : `已选 ${validSelectedIds.length} / ${hosts.length} 台`}
                    </span>
                  </label>
                  {hosts.length > 0 && (
                    <div style={{ display: 'flex', gap: 10, alignItems: 'center' }}>
                      {!isAllHostsAuto && (
                        <button
                          type="button"
                          className="sp-link-btn"
                          title="切换为自动授权全部主机（含后续新同步的 OmniPulse 节点）"
                          onClick={() =>
                            onSave({
                              ...settings,
                              mcpHostIds: null
                            })
                          }
                        >
                          全部允许（含新增）
                        </button>
                      )}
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
                        {allHostsSelected ? '清空选择' : '仅全选当前'}
                      </button>
                    </div>
                  )}
                </div>
                <div className="mcp-hosts">
                  {hosts.map((host) => (
                    <label key={host.id}>
                      <input
                        type="checkbox"
                        checked={isAllHostsAuto || validSelectedIds.includes(host.id)}
                        onChange={(e) => {
                          const nextIds = e.target.checked
                            ? Array.from(new Set([...validSelectedIds, host.id]))
                            : validSelectedIds.filter((id) => id !== host.id);
                          onSave({
                            ...settings,
                            mcpHostIds: nextIds
                          });
                        }}
                      />
                      <span title={host.name}>{host.name}</span>
                    </label>
                  ))}
                </div>
              </div>

              <div className="menu-note" style={{ marginTop: 0 }}>
                所有接入方式（STDIO / HTTP / SSE / CLI / 网页 AI）统一受以上域名白名单、执行模式与机器范围保护；未带随机长路径的固定 <code>/mcp</code> 入口已禁用。
              </div>
            </div>
          )}
        </div>
      </div>
    </section>
  );
}
