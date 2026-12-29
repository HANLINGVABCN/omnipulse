import React, { useEffect, useState } from 'react';
import { api } from '../api.js';
import { ws } from '../ws.js';
import DataBackup from './DataBackup.jsx';
import MemorySettings from './MemorySettings.jsx';
import McpSettings from './McpSettings.jsx';
import SecretRevealField from './SecretRevealControl.jsx';

const rand = (p) => p + '_' + Math.random().toString(36).slice(2, 10);

const PRESETS = [
  { key: 'anthropic', label: 'Anthropic Claude', hosts: ['anthropic.com'], baseURL: 'https://api.anthropic.com/v1', keySite: 'console.anthropic.com', models: ['claude-opus-5-5', 'claude-sonnet-5-5', 'claude-haiku-5-5'] },
  { key: 'openai', label: 'OpenAI', hosts: ['openai.com'], baseURL: 'https://api.openai.com/v1', keySite: 'platform.openai.com', models: ['gpt-4.1', 'gpt-4.1-mini', 'gpt-4o', 'o4-mini'] },
  { key: 'gemini', label: 'Google Gemini', hosts: ['generativelanguage.googleapis.com'], baseURL: 'https://generativelanguage.googleapis.com/v1beta/openai', keySite: 'aistudio.google.com', models: ['gemini-2.5-pro', 'gemini-2.5-flash'] },
  { key: 'deepseek', label: 'DeepSeek', hosts: ['deepseek.com'], baseURL: 'https://api.deepseek.com/v1', keySite: 'platform.deepseek.com', models: ['deepseek-chat', 'deepseek-reasoner'] },
  { key: 'glm', label: '智谱 GLM', hosts: ['bigmodel.cn'], baseURL: 'https://open.bigmodel.cn/api/paas/v4', keySite: 'open.bigmodel.cn', models: ['glm-4.6', 'glm-4.5', 'glm-4.5-air', 'glm-4.5-flash'] },
  { key: 'kimi', label: 'Kimi', hosts: ['moonshot.cn', 'moonshot.ai'], baseURL: 'https://api.moonshot.cn/v1', keySite: 'platform.moonshot.cn', models: ['kimi-k2-0905-preview', 'kimi-k2-turbo-preview'] },
  { key: 'siliconflow', label: '硅基流动', hosts: ['siliconflow'], baseURL: 'https://api.siliconflow.cn/v1', keySite: 'cloud.siliconflow.cn', models: ['deepseek-ai/DeepSeek-V3.1', 'Qwen/Qwen3-235B-A22B-Instruct'] },
  { key: 'ollama', label: 'Ollama 本地', hosts: ['11434'], baseURL: 'http://127.0.0.1:11434/v1', keySite: '本地无需 Key', models: [] },
];

const SETTINGS_TABS = [
  { id: 'ai', label: 'AI 模型与参数' },
  { id: 'memory', label: '长期记忆' },
  { id: 'mcp', label: 'MCP 联动' },
  { id: 'audit', label: '操作审计' },
  { id: 'keys', label: '免密公钥与指纹' },
  { id: 'backup', label: '备份与导入' },
];

function presetFor(baseURL) {
  try {
    const host = new URL(baseURL).host;
    return PRESETS.find((pr) => pr.hosts.some((h) => host.includes(h))) || null;
  } catch {
    return null;
  }
}

function fmtAuditTime(ts) {
  if (!ts) return '—';
  try {
    return new Date(ts).toLocaleString('zh-CN', {
      month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false,
    });
  } catch {
    return String(ts);
  }
}

function AuditLogPanel() {
  const [rows, setRows] = useState([]);
  const [loading, setLoading] = useState(false);
  const [err, setErr] = useState('');
  const [kw, setKw] = useState('');
  const [srcFilter, setSrcFilter] = useState('all');

  const load = async () => {
    setLoading(true);
    setErr('');
    try {
      const list = await api('/audit', 'GET', undefined, { timeoutMs: 10000 });
      setRows(Array.isArray(list) ? list : []);
    } catch (e) {
      setErr(e.message);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  const q = kw.trim().toLowerCase();
  const filtered = rows.filter((r) => {
    const src = String(r.source || '').toLowerCase();
    const action = String(r.action || r.decision || '').toLowerCase();
    if (srcFilter === 'ai' && src !== 'ai') return false;
    if (srcFilter === 'mcp' && !src.includes('mcp')) return false;
    if (srcFilter === 'blocked' && !['blocked', 'denied', 'reject', 'rejected'].includes(action)) return false;
    if (!q) return true;
    const hay = `${r.host || ''} ${r.command || ''} ${r.tool || ''} ${r.reason || ''} ${r.source || ''}`.toLowerCase();
    return hay.includes(q);
  });

  return (
    <div className="audit-panel">
      <div className="sec-title">操作审计日志（最近 {rows.length} 条）</div>
      <div className="tip-line">
        AI 助手与外部 MCP 执行的每一条命令、文件写入和审批决策都会持久化记录，便于随时回溯。
      </div>
      <div className="card">
        <div className="audit-toolbar">
          <input
            className="audit-search"
            value={kw}
            onChange={(e) => setKw(e.target.value)}
            placeholder="搜索主机、命令、工具或原因…"
          />
          <div className="audit-filters">
            {[
              ['all', '全部'],
              ['ai', 'AI 助手'],
              ['mcp', 'MCP 外部'],
              ['blocked', '已拦截'],
            ].map(([id, label]) => (
              <button
                key={id}
                type="button"
                className={'preset-chip' + (srcFilter === id ? ' on' : '')}
                onClick={() => setSrcFilter(id)}
              >
                {label}
              </button>
            ))}
          </div>
          <button type="button" className="btn btn-sm" disabled={loading} onClick={load}>
            {loading ? '刷新中…' : '↻ 刷新'}
          </button>
        </div>

        {err && <div className="form-err">{err}</div>}

        {filtered.length === 0 ? (
          <div className="menu-note" style={{ padding: '20px 0', textAlign: 'center' }}>
            {loading ? '正在读取审计记录…' : '暂无匹配的审计日志'}
          </div>
        ) : (
          <div className="audit-table-wrap">
            <table className="audit-table">
              <thead>
                <tr>
                  <th style={{ width: 132 }}>时间</th>
                  <th style={{ width: 72 }}>来源</th>
                  <th style={{ width: 120 }}>目标主机</th>
                  <th>命令 / 操作</th>
                  <th style={{ width: 92 }}>结果</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((r, idx) => {
                  const act = r.action || r.decision || (r.ok === false ? 'error' : 'allow');
                  const isBad = ['blocked', 'denied', 'rejected', 'error'].includes(String(act).toLowerCase()) || r.ok === false;
                  return (
                    <tr key={(r.ts || idx) + '_' + idx}>
                      <td className="audit-time">{fmtAuditTime(r.ts)}</td>
                      <td><span className={'audit-src ' + (r.source === 'ai' ? 'ai' : 'mcp')}>{r.source || 'sys'}</span></td>
                      <td className="audit-host" title={r.hostId || ''}>{r.host || r.hostId || '—'}</td>
                      <td className="audit-cmd">
                        <code>{r.command || r.tool || JSON.stringify(r.args || '')}</code>
                        {r.reason && <div className="audit-reason">{r.reason}</div>}
                      </td>
                      <td>
                        <span className={'audit-verdict ' + (isBad ? 'bad' : 'ok')}>
                          {act === 'blocked' ? '已拦截' : act === 'denied' ? '已拒绝' : act === 'error' ? '失败' : '已放行'}
                        </span>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}

export default function SettingsView() {
  const [s, setS] = useState(null);
  const [err, setErr] = useState('');
  const [saved, setSaved] = useState(false);
  const [tab, setTab] = useState(() => {
    try {
      const savedTab = sessionStorage.getItem('omnipulse-ssh-settings-tab');
      if (SETTINGS_TABS.some((t) => t.id === savedTab)) return savedTab;
    } catch {}
    return 'ai';
  });
  const [testState, setTestState] = useState({});
  const [chatTest, setChatTest] = useState({});
  const [fetchBox, setFetchBox] = useState(null);
  const [showPresets, setShowPresets] = useState({});
  const [manual, setManual] = useState({ providerId: '', value: '' });
  const [newProv, setNewProv] = useState(null);
  const [zoomPct, setZoomPct] = useState(() => Math.round(parseFloat(localStorage.getItem('omnipulse-ssh-zoom') || '1') * 100));
  const [hostKeys, setHostKeys] = useState([]);
  const [masterPubKey, setMasterPubKey] = useState('');
  const [engineStatus, setEngineStatus] = useState(null);
  const [pubCopied, setPubCopied] = useState(false);

  const switchTab = (next) => {
    setTab(next);
    try { sessionStorage.setItem('omnipulse-ssh-settings-tab', next); } catch {}
  };

  const loadSettings = () =>
    api('/settings', 'GET', undefined, { timeoutMs: 10000 })
      .then((value) => { setS(value); setErr(''); })
      .catch((e) => setErr(e.message));

  useEffect(() => {
    loadSettings();
    api('/pubkey').then((r) => setMasterPubKey(r?.public_key || '')).catch(() => {});
    api('/status').then((r) => setEngineStatus(r || null)).catch(() => {});
    const refreshKeys = () => api('/ssh/host-keys').then(setHostKeys).catch(() => {});
    refreshKeys();
    const timer = setInterval(refreshKeys, 6000);
    const offSettings = ws.on('settings-changed', loadSettings);
    const offHosts = ws.on('hosts-changed', loadSettings);
    const onGlobalRefresh = () => {
      loadSettings();
      refreshKeys();
      api('/status').then((r) => setEngineStatus(r || null)).catch(() => {});
    };
    window.addEventListener('omnipulse-ssh-refresh', onGlobalRefresh);
    return () => {
      clearInterval(timer);
      offSettings();
      offHosts();
      window.removeEventListener('omnipulse-ssh-refresh', onGlobalRefresh);
    };
  }, []);

  const trustKey = async (key) => {
    try {
      await api('/ssh/trust', 'POST', { hostId: key.hostId, fingerprint: key.fingerprint });
      setHostKeys((items) => items.filter((item) => item.key !== key.key));
    } catch (error) {
      setErr(error.message);
    }
  };

  const save = async (next) => {
    setErr('');
    try {
      const upd = await api('/settings', 'PUT', next);
      setS(upd && typeof upd === 'object' ? upd : next);
      setSaved(true);
      setTimeout(() => setSaved(false), 1500);
      return true;
    } catch (e) {
      setErr(e.message);
      return false;
    }
  };

  if (err && !s) {
    return (
      <div className="settings">
        <div className="form-err">{err}</div>
        <button className="btn" onClick={() => { setErr(''); loadSettings(); }}>重新加载配置</button>
      </div>
    );
  }
  if (!s) return <div className="settings"><div className="empty-center">加载中…</div></div>;

  const providerName = (id) => s.providers.find((p) => p.id === id)?.name || '（服务商已删除）';
  const defaultModel = s.models.find((m) => m.id === s.defaultModelId);

  const updProvider = (id, patch) =>
    setS((prev) => ({ ...prev, providers: prev.providers.map((p) => (p.id === id ? { ...p, ...patch } : p)) }));

  const saveProvider = async (p) => {
    if (!p.baseURL.trim()) { setErr('Base URL 不能为空'); return; }
    await save({ ...s, providers: s.providers.map((x) => (x.id === p.id ? p : x)) });
  };

  const delProvider = async (id) => {
    if (!confirm('确定删除这个服务商？它下面的模型也会一起删除。')) return;
    const models = s.models.filter((m) => m.providerId !== id);
    const def = models.some((m) => m.id === s.defaultModelId) ? s.defaultModelId : (models[0]?.id || null);
    await save({ ...s, providers: s.providers.filter((p) => p.id !== id), models, defaultModelId: def });
  };

  const testProvider = async (p) => {
    setTestState((t) => ({ ...t, [p.id]: { loading: true } }));
    try {
      const r = await api('/ai/test', 'POST', { providerId: p.id, baseURL: p.baseURL, apiKey: p.apiKey });
      if (r.models.length) {
        setTestState((t) => ({ ...t, [p.id]: { ok: true, msg: `连接成功，拉到 ${r.count} 个模型` } }));
        setFetchBox({ providerId: p.id, models: r.models, picked: new Set(r.models.slice(0, 20)), filter: '' });
      } else {
        setTestState((t) => ({ ...t, [p.id]: { ok: true, msg: r.note || '连接成功，但未返回模型列表' } }));
        setShowPresets((x) => ({ ...x, [p.id]: true }));
      }
    } catch (e) {
      setTestState((t) => ({ ...t, [p.id]: { ok: false, msg: e.message } }));
    }
  };

  const addModels = async (providerId, names) => {
    const exist = new Set(s.models.filter((m) => m.providerId === providerId).map((m) => m.name));
    const adds = names.filter((n) => n && !exist.has(n)).map((n) => ({ id: rand('m'), providerId, name: n }));
    if (!adds.length) return false;
    const models = [...s.models, ...adds];
    await save({ ...s, models, defaultModelId: s.defaultModelId || adds[0].id });
    return true;
  };

  const addPickedModels = async () => {
    const pid = fetchBox.providerId;
    const picked = [...fetchBox.picked];
    setFetchBox(null);
    await addModels(pid, picked);
  };

  const removeModel = async (id) => {
    const models = s.models.filter((m) => m.id !== id);
    const def = s.defaultModelId === id ? (models[0]?.id || null) : s.defaultModelId;
    await save({ ...s, models, defaultModelId: def });
  };

  const setDefault = async (id) => save({ ...s, defaultModelId: id });

  const addManualModel = async (providerId) => {
    const name = manual.value.trim();
    if (!providerId || !name) { setErr('请填写模型名称'); return; }
    setManual({ providerId: '', value: '' });
    await addModels(providerId, [name]);
  };

  const runChatTest = async (p, m) => {
    setChatTest((t) => ({ ...t, [m.id]: { loading: true } }));
    try {
      const r = await api('/ai/chat-test', 'POST', { providerId: p.id, baseURL: p.baseURL, apiKey: p.apiKey, model: m.name });
      setChatTest((t) => ({ ...t, [m.id]: { ok: true, msg: `通！${r.ms}ms · 回复：「${r.reply}」` } }));
    } catch (e) {
      setChatTest((t) => ({ ...t, [m.id]: { ok: false, msg: e.message } }));
    }
  };

  const addProvider = async () => {
    if (!newProv.name.trim() || !newProv.baseURL.trim()) { setErr('名称和 Base URL 不能为空'); return; }
    const next = { ...s, providers: [...s.providers, { id: rand('p'), ...newProv }] };
    setNewProv(null);
    await save(next);
  };

  const pickTemplate = (pr) => setNewProv({ name: pr.label, baseURL: pr.baseURL, apiKey: '' });

  return (
    <div className="settings">
      <div className="settings-head">
        <h1>终端与 AI 配置</h1>
        <div className="zoom-controls">
          <span className="zoom-label">界面缩放</span>
          <select
            className="zoom-select"
            value={zoomPct}
            onChange={(e) => {
              const p = Number(e.target.value);
              setZoomPct(p);
              localStorage.setItem('omnipulse-ssh-zoom', String(p / 100));
              window.dispatchEvent(new Event('omnipulse-ssh-zoom'));
            }}
          >
            {[70, 80, 90, 100, 110, 125, 150].map((p) => (
              <option key={p} value={p}>{p}%</option>
            ))}
          </select>
        </div>
        {defaultModel && <span className="default-badge">默认模型：{defaultModel.name}</span>}
        {saved && <span className="saved-flash">✅ 已保存</span>}
      </div>

      <nav className="settings-jump-nav" role="tablist" aria-label="配置分区">
        {SETTINGS_TABS.map((t) => (
          <button
            key={t.id}
            type="button"
            role="tab"
            aria-selected={tab === t.id}
            className={'settings-jump-btn' + (tab === t.id ? ' on' : '')}
            onClick={() => switchTab(t.id)}
          >
            {t.label}
            {t.id === 'keys' && hostKeys.length > 0 && <span className="settings-tab-badge">{hostKeys.length}</span>}
          </button>
        ))}
      </nav>

      {err && <div className="form-err">⚠️ {err}</div>}

      {tab === 'ai' && (
        <>
          <div className="tip-line">
            支持任意 OpenAI 兼容接口（含 Claude / OpenAI / Gemini / DeepSeek / 智谱 / Kimi / Ollama）。API Key 仅加密保存在中枢数据目录，AI 无法读取。配完点模型旁的 <code>⚡</code> 可实测连通性。
          </div>

          {s.providers.map((p) => {
            const t = testState[p.id] || {};
            const myModels = s.models.filter((m) => m.providerId === p.id);
            const preset = presetFor(p.baseURL);
            return (
              <div key={p.id} className="card prov-card">
                <div className="row" style={{ gap: 10 }}>
                  <div style={{ flex: 1 }}>
                    <label>名称</label>
                    <input value={p.name} onChange={(e) => updProvider(p.id, { name: e.target.value })} />
                  </div>
                  <div style={{ flex: 3 }}>
                    <label>Base URL <span className="hint">填到版本号为止，一般以 /v1 或 /v4 结尾</span></label>
                    <input value={p.baseURL} onChange={(e) => updProvider(p.id, { baseURL: e.target.value })} />
                  </div>
                </div>
                <label>API Key {preset && <span className="hint">{preset.keySite}</span>}</label>
                <SecretRevealField
                  canReveal={!!p.hasApiKey}
                  fetchValue={async () => {
                    const r = await api('/settings/provider-key/reveal', 'POST', { providerId: p.id });
                    return r?.apiKey || '';
                  }}
                >
                  <input
                    type="text"
                    className="masked-secret"
                    autoComplete="off"
                    autoCorrect="off"
                    spellCheck={false}
                    data-lpignore="true"
                    data-1p-ignore="true"
                    value={p.apiKey || ''}
                    onChange={(e) => updProvider(p.id, { apiKey: e.target.value })}
                    placeholder={p.hasApiKey ? '已配置（留空保持不变）' : 'sk-…'}
                  />
                </SecretRevealField>

                <div className="card-actions">
                  <button className="btn primary" disabled={t.loading} onClick={() => testProvider(p)}>{t.loading ? '测试中…' : '测试并拉取模型'}</button>
                  <button className="btn" onClick={() => saveProvider(p)}>保存修改</button>
                  <button className="btn" onClick={() => setShowPresets((x) => ({ ...x, [p.id]: !x[p.id] }))}>＋ 添加模型</button>
                  <button className="btn danger" onClick={() => delProvider(p.id)}>删除</button>
                </div>
                {t.msg && <div className={'inline-msg ' + (t.ok ? 'ok' : 'bad')}>{t.ok ? '✅' : '❌'} {t.msg}</div>}

                {showPresets[p.id] && (
                  <div className="preset-row">
                    {(preset?.models || []).map((n) => (
                      <button key={n} className="preset-chip" onClick={() => addModels(p.id, [n])}>＋ {n}</button>
                    ))}
                    <input
                      className="manual-input"
                      placeholder="输入自定义模型名回车"
                      value={manual.providerId === p.id ? manual.value : ''}
                      onChange={(e) => setManual({ providerId: p.id, value: e.target.value })}
                      onKeyDown={(e) => { if (e.key === 'Enter') addManualModel(p.id); }}
                    />
                  </div>
                )}

                <div className="prov-models">
                  <span className="sub-label">模型（{myModels.length}）：</span>
                  {myModels.length === 0 && <span className="hint">还没有模型 —— 点上方按钮拉取或添加</span>}
                  {myModels.map((m) => {
                    const ct = chatTest[m.id] || {};
                    const isDefault = s.defaultModelId === m.id;
                    return (
                      <span key={m.id}>
                        <span
                          className={'model-chip' + (isDefault ? ' default' : '')}
                          title={isDefault ? '当前默认模型' : '点击设为默认模型'}
                          onClick={() => !isDefault && setDefault(m.id)}
                        >
                          <span className="star">{isDefault ? '★' : '☆'}</span>
                          <span className="model-name">{m.name}</span>
                          <button className="zap" title="实测对话连通性" disabled={ct.loading} onClick={(e) => { e.stopPropagation(); runChatTest(p, m); }}>{ct.loading ? '…' : '⚡'}</button>
                          <button className="chip-x" title="删除" onClick={(e) => { e.stopPropagation(); removeModel(m.id); }}>×</button>
                        </span>
                        {ct.msg && <span className={'inline-msg chip-msg ' + (ct.ok ? 'ok' : 'bad')}>{ct.ok ? '✅' : '❌'} {ct.msg}</span>}
                      </span>
                    );
                  })}
                </div>
              </div>
            );
          })}

          {newProv ? (
            <div className="card new-card">
              <div className="preset-row" style={{ marginBottom: 4 }}>
                <span className="sub-label">快捷模板：</span>
                {PRESETS.map((pr) => (
                  <button key={pr.key} className={'preset-chip' + (newProv.baseURL === pr.baseURL ? ' on' : '')} onClick={() => pickTemplate(pr)}>
                    {pr.label}
                  </button>
                ))}
              </div>
              <div className="row" style={{ gap: 10 }}>
                <div style={{ flex: 1 }}>
                  <label>名称</label>
                  <input value={newProv.name} onChange={(e) => setNewProv({ ...newProv, name: e.target.value })} placeholder="例如 DeepSeek / Claude" />
                </div>
                <div style={{ flex: 3 }}>
                  <label>Base URL</label>
                  <input value={newProv.baseURL} onChange={(e) => setNewProv({ ...newProv, baseURL: e.target.value })} />
                </div>
              </div>
              <label>API Key</label>
              <input type="text" className="masked-secret" autoComplete="off" autoCorrect="off" spellCheck={false} data-lpignore="true" data-1p-ignore="true" value={newProv.apiKey} onChange={(e) => setNewProv({ ...newProv, apiKey: e.target.value })} placeholder="sk-…" />
              <div className="card-actions">
                <button className="btn primary" onClick={addProvider}>添加</button>
                <button className="btn" onClick={() => setNewProv(null)}>取消</button>
              </div>
            </div>
          ) : (
            <button className="btn dashed" onClick={() => setNewProv({ name: '', baseURL: '', apiKey: '' })}>＋ 添加 AI 服务商</button>
          )}

          <div className="sec-title">辅助模型（AI 审批官 & 自动命名）</div>
          <div className="card">
            <div className="row" style={{ gap: 12 }}>
              <div style={{ flex: 1 }}>
                <label>AI 审批官模型 <span className="hint">「AI 审批」模式下自动审核危险命令</span></label>
                <select
                  value={s.approverModelId || ''}
                  onChange={(e) => save({ ...s, approverModelId: e.target.value || null })}
                >
                  <option value="">（未配置 —— 危险命令弹窗确认）</option>
                  {s.models.map((m) => (
                    <option key={m.id} value={m.id}>{m.name}（{providerName(m.providerId)}）</option>
                  ))}
                </select>
              </div>
              <div style={{ flex: 1 }}>
                <label>对话命名模型 <span className="hint">自动生成简短会话标题</span></label>
                <select
                  value={s.titleModelId || ''}
                  onChange={(e) => save({ ...s, titleModelId: e.target.value || null })}
                >
                  <option value="">（不配置 —— 使用首句命名）</option>
                  {s.models.map((m) => (
                    <option key={m.id} value={m.id}>{m.name}（{providerName(m.providerId)}）</option>
                  ))}
                </select>
              </div>
            </div>
          </div>

          <div className="sec-title">生成参数与系统提示词</div>
          <div className="card">
            <div className="row" style={{ gap: 10 }}>
              <div style={{ flex: 1 }}>
                <label>Temperature</label>
                <input type="number" step="0.1" min="0" max="2" value={s.params.temperature} onChange={(e) => setS((prev) => ({ ...prev, params: { ...prev.params, temperature: +e.target.value } }))} />
              </div>
              <div style={{ flex: 1 }}>
                <label>最大输出 tokens <span className="hint">0=不限</span></label>
                <input type="number" step="256" min="0" value={s.params.maxTokens} onChange={(e) => setS((prev) => ({ ...prev, params: { ...prev.params, maxTokens: +e.target.value } }))} />
              </div>
              <div style={{ flex: 1 }}>
                <label>携带历史轮数 <span className="hint">0=全部</span></label>
                <input type="number" step="1" min="0" value={s.params.historyLimit} onChange={(e) => setS((prev) => ({ ...prev, params: { ...prev.params, historyLimit: +e.target.value } }))} />
              </div>
            </div>
            <div className="row" style={{ gap: 10 }}>
              <div style={{ flex: 1 }}>
                <label>任务最多工具轮数 <span className="hint">0=不限</span></label>
                <input type="number" min="0" value={s.params.maxSteps ?? 0} onChange={(e) => setS((prev) => ({ ...prev, params: { ...prev.params, maxSteps: +e.target.value } }))} />
              </div>
              <div style={{ flex: 1 }}>
                <label>上下文字符预算 <span className="hint">0=不裁剪</span></label>
                <input type="number" min="0" step="10000" value={s.params.contextChars ?? 0} onChange={(e) => setS((prev) => ({ ...prev, params: { ...prev.params, contextChars: +e.target.value } }))} />
              </div>
            </div>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
              <label style={{ margin: 0 }}>系统提示词</label>
              {s.defaultSystemPrompt && s.systemPrompt !== s.defaultSystemPrompt && (
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => setS((prev) => ({ ...prev, systemPrompt: prev.defaultSystemPrompt }))}
                >
                  恢复 OmniPulse 默认提示词
                </button>
              )}
            </div>
            <textarea rows={4} value={s.systemPrompt} onChange={(e) => setS((prev) => ({ ...prev, systemPrompt: e.target.value }))} />
            <div className="card-actions">
              <button className="btn primary" onClick={() => save(s)}>保存参数</button>
            </div>
          </div>
        </>
      )}

      {tab === 'memory' && <MemorySettings settings={s} onSave={save} />}

      {tab === 'mcp' && <McpSettings settings={s} onSave={save} />}

      {tab === 'audit' && <AuditLogPanel />}

      {tab === 'keys' && (
        <>
          <div className="sec-title">中枢统一免密公钥 (ED25519) & 引擎状态</div>
          <div className="card">
            <div className="tip-line" style={{ marginTop: 0 }}>
              OmniPulse 托管节点已通过 Agent 加密专线自动下发并启用此公钥免密直连（无需开放公网 SSH 端口）。若手动添加未安装 Agent 的外部服务器，将下方公钥加入目标机 <code>~/.ssh/authorized_keys</code> 即可免密登录。
            </div>
            {engineStatus && (
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 10, marginBottom: 10, fontSize: 12, color: 'var(--muted)' }}>
                <span>模式：<strong style={{ color: 'var(--green)' }}>Go 原生内置引擎</strong></span>
                <span>托管主机：<strong>{engineStatus.managed_count ?? 0}</strong> / 共 {engineStatus.total_hosts ?? 0} 台</span>
                {engineStatus.data_dir && <span>数据目录：<code>{engineStatus.data_dir}</code></span>}
              </div>
            )}
            <div className="pubkey-code-box">{masterPubKey || '正在加载公钥…'}</div>
            <div className="card-actions" style={{ marginTop: 10 }}>
              <button
                type="button"
                className="btn primary btn-sm"
                disabled={!masterPubKey}
                onClick={async () => {
                  try {
                    await navigator.clipboard.writeText(masterPubKey);
                    setPubCopied(true);
                    setTimeout(() => setPubCopied(false), 2000);
                  } catch {}
                }}
              >
                {pubCopied ? '✓ 已复制 ED25519 公钥' : '📋 复制 ED25519 公钥'}
              </button>
            </div>
          </div>

          <div className="sec-title">SSH 服务器指纹（TOFU 信任管理）</div>
          <div className="card">
            <div className="tip-line" style={{ marginTop: 0 }}>
              首次连接自动记录服务器公钥指纹，后续自动校验。仅在服务器重装或指纹变化时需要人工核对。
            </div>
            {hostKeys.length === 0 ? (
              <div className="menu-note">当前没有待确认的服务器指纹</div>
            ) : (
              hostKeys.map((key) => (
                <div className="host-key" key={key.key}>
                  <b>{key.name || key.host}{key.changed ? ' · 指纹已变化' : ' · 首次连接'}</b>
                  <div>{key.host}:{key.port}</div>
                  <code>{key.fingerprint}</code>
                  {key.previous && <div>原指纹：{key.previous}</div>}
                  <div>
                    <button className="btn btn-sm primary" onClick={() => trustKey(key)}>核对并信任</button>
                  </div>
                </div>
              ))
            )}
          </div>
        </>
      )}

      {tab === 'backup' && <DataBackup onImported={loadSettings} />}

      {fetchBox && (
        <div className="overlay" onMouseDown={(e) => e.target === e.currentTarget && setFetchBox(null)}>
          <div className="modal wide">
            <div className="modal-title">拉取到 {fetchBox.models.length} 个模型，勾选要添加的</div>
            <input className="fetch-filter" placeholder="搜索过滤…" value={fetchBox.filter} onChange={(e) => setFetchBox({ ...fetchBox, filter: e.target.value })} />
            <div className="fetch-actions">
              <button className="btn btn-sm" onClick={() => setFetchBox({ ...fetchBox, picked: new Set(fetchBox.models) })}>全选</button>
              <button className="btn btn-sm" onClick={() => setFetchBox({ ...fetchBox, picked: new Set() })}>清空</button>
              <span className="hint">已选 {fetchBox.picked.size} 个</span>
            </div>
            <div className="fetch-list">
              {fetchBox.models
                .filter((n) => n.toLowerCase().includes((fetchBox.filter || '').toLowerCase()))
                .map((n) => (
                  <label key={n} className="fetch-item">
                    <input
                      type="checkbox"
                      checked={fetchBox.picked.has(n)}
                      onChange={(e) => {
                        const picked = new Set(fetchBox.picked);
                        e.target.checked ? picked.add(n) : picked.delete(n);
                        setFetchBox({ ...fetchBox, picked });
                      }}
                    />
                    <span>{n}</span>
                  </label>
                ))}
            </div>
            <div className="modal-actions">
              <button className="btn" onClick={() => setFetchBox(null)}>取消</button>
              <button className="btn primary" onClick={addPickedModels} disabled={!fetchBox.picked.size}>添加所选（{fetchBox.picked.size}）</button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
