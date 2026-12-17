import React, { useEffect, useState } from 'react';
import { api } from '../api.js';
import { ws } from '../ws.js';
import { isAndroidDevice } from '../android.js';

const TYPES = [
  ['stdio', 'STDIO'],
  ['http', 'HTTP'],
  ['sse', 'SSE'],
  ['cli', 'CLI']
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
  const [showPromptPreview, setShowPromptPreview] = useState(false);

  // Manual domain allowlist input & rotation confirmation
  const [domainInput, setDomainInput] = useState('');
  const [domainBusy, setDomainBusy] = useState(false);
  const [rotateConfirm, setRotateConfirm] = useState(null); // 'prefix' | 'token' | 'both'

  // OAuth 2.1 state (for web Gemini / Claude / ChatGPT)
  const [oauthInfo, setOauthInfo] = useState(null);
  const [showOauthSecret, setShowOauthSecret] = useState(false);
  const [showOauthDetails, setShowOauthDetails] = useState(false);
  const [oauthBusy, setOauthBusy] = useState(false);

  // Independent CLI tokens state
  const [cliTokens, setCliTokens] = useState([]);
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
      const testTransport = transport === 'cli' ? 'http' : transport;
      const value = await api('/mcp/test', 'POST', { transport: testTransport }, { timeoutMs: 20000 });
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
      await loadCliTokens();
      flashNotice('已签发独立 CLI 令牌（仅展示这一次，请只在本机终端配置）');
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

  const cliUrl = selected?.url || '';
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
    transport === 'stdio'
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

  return (
    <section id="sec-mcp" className="sp-sec-anchor">
      <div className="sec-title">外部 Agent 联动 (MCP / CLI)</div>
      <div className="tip-line">
        供 Gemini 网页版、Claude、Codex、Antigravity 与自动化脚本调用服务器工具。HTTP 同时支持静态 Bearer 与标准 OAuth 2.1，CLI 使用独立可过期令牌。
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
        <div className="mcp-tabs" role="tablist" aria-label="外部接入类型">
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
            手机使用 HTTP、SSE 或 CLI。开启后通知栏常驻后台服务以维持连接。
            {settings.mcpEnabled && config?.backgroundActive === false ? '（后台服务尚未就绪，可重新开关一次）' : ''}
          </div>
        )}

        <div className="mcp-body">
          {/* HTTP / SSE / CLI 配置目标切换（仅本机 + 手动白名单域名，绝不自动扫描） */}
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
                ? `HTTP：Streamable HTTP 协议，与 OmniPulse 网页控制台共用端口（${config?.mcpMount || '/shellpilot'}/<随机长字符>/mcp），同时支持静态 Bearer 密钥与标准 OAuth 2.1（适配网页版 Gemini / Claude / ChatGPT）。`
                : 'HTTP：新版 Streamable HTTP 协议（推荐），同时支持静态 Bearer 密钥与标准 OAuth 2.1 + PKCE 自动发现。'}
            </div>
          )}
          {transport === 'sse' && (
            <div className="sp-protocol-note">
              {config?.embeddedMode
                ? `SSE：与 OmniPulse 网页控制台共用同一端口，路径前缀为 ${config?.mcpMount || '/shellpilot'}/<随机长字符>/mcp/sse。`
                : 'SSE：兼容旧版 HTTP + SSE 客户端，反向代理请保持不缓冲流式响应。'}
            </div>
          )}
          {transport === 'cli' && (
            <div className="sp-protocol-note">
              CLI：无状态命令行自动化模式。复制给 AI 的提示词<strong>不含任何密钥与地址</strong>，仅指向 GitHub 开源脚本与安全指南；凭据使用独立可过期 <code>spcli_</code> 令牌，由用户自己保存在本机 <code>cli.env</code>。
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
          ) : transport === 'cli' ? (
            <>
              {/* 1. 发给 AI 的零密钥提示词 */}
              <div className="sp-subblock sp-cli-prompt-box">
                <div className="sp-subblock-head">
                  <span className="sp-subblock-title">发给 AI 的引导提示词（零密钥）</span>
                  <span className="sp-pill accent">GitHub 托管脚本</span>
                </div>
                <p className="sp-domain-desc">
                  提示词仅包含 GitHub 脚本/指南地址与安全交互规范，不含密钥和随机路径。AI 阅读后会自动检查 <code>sp check</code>，未配置时优先触发安全输入框或引导你在本地终端自填。
                </p>
                <div className="mcp-field-row">
                  <span className="mcp-field-label">AI 指南地址</span>
                  <code className="mcp-field-val" title={CLI_GUIDE_URL}>
                    {CLI_GUIDE_URL}
                  </code>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => copy(CLI_GUIDE_URL, 'cli-guide-url')}
                  >
                    {copied === 'cli-guide-url' ? '✓ 已复制' : '复制链接'}
                  </button>
                </div>
                <div className="mcp-copy-actions">
                  <button
                    type="button"
                    className="btn btn-sm primary"
                    onClick={() => copy(CLI_AI_PROMPT, 'cli-prompt')}
                  >
                    {copied === 'cli-prompt' ? '✓ 已复制零密钥提示词' : '复制给 AI 的提示词（无密钥）'}
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => setShowPromptPreview((v) => !v)}
                  >
                    {showPromptPreview ? '收起提示词预览' : '预览提示词内容'}
                  </button>
                </div>
                {showPromptPreview && (
                  <pre className="mcp-code-block sp-wrap-pre">{CLI_AI_PROMPT}</pre>
                )}
              </div>

              {/* 2. 独立 CLI 令牌签发与本机配置（仅用户自己用） */}
              <div className="sp-subblock sp-cli-tokens-box">
                <div className="sp-subblock-head">
                  <span className="sp-subblock-title">独立 CLI 令牌（仅限用户本机终端配置）</span>
                  <span className="sp-pill muted">{cliTokens.length} 个令牌</span>
                </div>
                <p className="sp-domain-desc">
                  CLI 与 MCP 主密钥物理隔离。每个令牌只保存 SHA-256 哈希，可单独设定有效期、只读降权与机器范围，随时秒级吊销而不影响 MCP。
                </p>

                <div className="mcp-field-row">
                  <span className="mcp-field-label">CLI 接口地址</span>
                  <code className="mcp-field-val" title={cliUrl}>
                    {cliUrl || '正在获取…'}
                  </code>
                  <button
                    type="button"
                    className="btn btn-sm"
                    disabled={!cliUrl}
                    onClick={() => copy(cliUrl, 'cli-url')}
                  >
                    {copied === 'cli-url' ? '✓ 已复制' : '复制地址'}
                  </button>
                </div>

                <form className="sp-cli-form" onSubmit={handleCreateCliToken}>
                  <div className="sp-cli-form-row">
                    <input
                      type="text"
                      className="sp-mono-input"
                      aria-label="CLI 令牌名称"
                      value={cliName}
                      disabled={cliBusy}
                      onChange={(e) => setCliName(e.target.value)}
                      placeholder="令牌备注（如：笔记本终端 / 临时排障）"
                    />
                    <select
                      aria-label="CLI 令牌有效期"
                      value={cliTtlHours}
                      disabled={cliBusy}
                      onChange={(e) => setCliTtlHours(e.target.value)}
                    >
                      <option value="1">1 小时（临时沙箱推荐）</option>
                      <option value="24">24 小时</option>
                      <option value="168">7 天</option>
                      <option value="720">30 天</option>
                      <option value="0">长期有效</option>
                    </select>
                    <button
                      type="submit"
                      className="btn btn-sm primary"
                      disabled={cliBusy || (cliScopeCustom && cliHostIds.length === 0)}
                    >
                      ＋ 签发令牌
                    </button>
                  </div>
                  <div className="sp-cli-form-opts">
                    <label className="sp-inline-check">
                      <input
                        type="checkbox"
                        checked={cliReadOnly}
                        onChange={(e) => setCliReadOnly(e.target.checked)}
                      />
                      <span>强制仅只读（覆盖全局执行模式）</span>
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
                        <span>仅限指定机器子集</span>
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
                </form>

                {createdCliToken && (
                  <div className="sp-cli-reveal">
                    <div className="sp-cli-reveal-head">
                      <strong>新令牌已签发：{createdCliToken.record?.name}</strong>
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={() => setCreatedCliToken(null)}
                      >
                        我已保存，隐藏
                      </button>
                    </div>
                    <div className="sp-cli-reveal-warn">
                      ⚠ 明文密钥仅显示这一次。下方命令请<strong>仅粘贴到你自己的本机终端</strong>运行以写入 <code>cli.env</code>，切勿发给 AI 对话框。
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
                    <div className="mcp-copy-actions">
                      <button
                        type="button"
                        className="btn btn-sm primary"
                        onClick={() => copy(buildLocalInitCommand(createdCliToken.token), 'cli-init-cmd')}
                      >
                        {copied === 'cli-init-cmd' ? '✓ 已复制本机配置命令' : '复制本机一键安装配置命令'}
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
                    尚未签发任何 CLI 令牌。点击上方「签发令牌」后在本机终端执行一次配置即可使用。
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
                      ? '轮换随机长路径后，当前所有 HTTP / SSE MCP 会话与已授权 OAuth 令牌将立即失效，旧路径返回 404。'
                      : '轮换 Bearer 连接密钥后，所有已配置的静态密钥 AI 客户端需更新新密钥。'}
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

          {/* 快捷复制与预览（STDIO / HTTP / SSE） */}
          {transport !== 'cli' && (
            <>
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
            </>
          )}

          {/* HTTP 页附带 OAuth 2.1 状态与预注册凭据面板（适配网页版 Gemini / Claude / ChatGPT） */}
          {transport === 'http' && (
            <div className="sp-subblock sp-oauth-block">
              <div className="sp-subblock-head">
                <span className="sp-subblock-title">网页版 AI 接入（OAuth 2.1 · Gemini / Claude / ChatGPT）</span>
                <div className="sp-row-btns">
                  <span className="sp-pill accent">PKCE S256 · DCR</span>
                  <span className="sp-pill muted">{oauthGrants.length} 个已授权会话</span>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => {
                      setShowOauthDetails((v) => !v);
                      if (!showOauthDetails) loadOauth();
                    }}
                  >
                    {showOauthDetails ? '收起管理' : '展开管理'}
                  </button>
                </div>
              </div>
              <p className="sp-domain-desc">
                在谷歌网页版 Gemini 等平台的「连接到 MCP 服务器」中直接填入上方 <code>https://</code> 连接地址即可自动触发 OAuth 2.1 授权（需先将该域名加入下方白名单）。
              </p>
              {showOauthDetails && oauthInfo && (
                <div className="sp-oauth-details">
                  <div className="mcp-field-row">
                    <span className="mcp-field-label">预注册 ID</span>
                    <code className="mcp-field-val">{oauthInfo.staticClient?.clientId || '—'}</code>
                    <button
                      type="button"
                      className="btn btn-sm"
                      disabled={!oauthInfo.staticClient?.clientId}
                      onClick={() => copy(oauthInfo.staticClient.clientId, 'oauth-cid')}
                    >
                      {copied === 'oauth-cid' ? '✓ 已复制' : '复制 Client ID'}
                    </button>
                  </div>
                  <div className="mcp-field-row">
                    <span className="mcp-field-label">预注册 Secret</span>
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
                        {copied === 'oauth-csec' ? '✓ 已复制' : '复制 Secret'}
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
                  <div className="sp-domain-desc" style={{ marginTop: 6 }}>
                    注：默认自动走动态客户端注册（DCR），无需手填；若客户端在「其他设置」要求手动输入 Client ID / Secret，可直接使用上方预注册凭据。
                  </div>

                  {oauthGrants.length > 0 && (
                    <>
                      <div className="sp-subblock-head" style={{ marginTop: 10 }}>
                        <span className="sp-subblock-title">已授权 OAuth 会话</span>
                        <button
                          type="button"
                          className="btn btn-sm danger"
                          disabled={oauthBusy}
                          onClick={handleRevokeAllOauth}
                        >
                          全部吊销
                        </button>
                      </div>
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
                    </>
                  )}
                </div>
              )}
            </div>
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
              <span>MCP / CLI 全局执行模式</span>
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
              测试接口连接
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

          <div className="menu-note">
            STDIO / HTTP / SSE / CLI 均受上述机器范围与全局执行模式上限保护；未配置随机长路径的固定 <code>/mcp</code> 路径已禁用。
          </div>
        </div>
      </div>
    </section>
  );
}
