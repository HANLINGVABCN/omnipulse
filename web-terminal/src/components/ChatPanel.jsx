import React, { useEffect, useId, useRef, useState } from 'react';
import { marked } from 'marked';
import DOMPurify from 'dompurify';
import { ws } from '../ws.js';
import { api } from '../api.js';
import { PanelRightIcon } from '../icons.jsx';
import { reconcileScope, sameScope } from '../scope.js';
import ToolCard from './ToolCard.jsx';
import ResizableChatInput from './ResizableChatInput.jsx';
import ReplyStats from './ReplyStats.jsx';
import { workspaceSupported } from './WorkspacePanel.jsx';

const WS_DRAG_MIME = 'application/x-omnipulse-workspace-items';
const IMAGE_EXT_RE = /\.(png|jpe?g|webp|gif)$/i;
const TEXT_EXT_RE = /\.(txt|md|markdown|json|ya?ml|toml|ini|conf|cfg|env|log|csv|tsv|xml|html?|css|scss|less|mjs|cjs|jsx?|tsx?|py|go|sh|bash|zsh|sql|rs|c|h|cc|cpp|hpp|java|kt|rb|php|lua|vue|svelte|service|socket|timer|nginx)$/i;
const TEXT_BASE_RE = /^(dockerfile|makefile|caddyfile|procfile|vagrantfile|gemfile|rakefile|readme|license)$/i;

function guessAttachmentKind(att) {
  if (att?.kind) return att.kind;
  if (att?.directory) return 'dir';
  const name = att?.name || String(att?.path || '').split('/').pop() || '';
  if (IMAGE_EXT_RE.test(name)) return 'image';
  if ((TEXT_EXT_RE.test(name) || TEXT_BASE_RE.test(name)) && (!att?.size || att.size <= 128 * 1024)) return 'text';
  return 'path';
}

function attachmentBadge(att) {
  const kind = guessAttachmentKind(att);
  if (kind === 'image') return { icon: '🖼️', label: '图片' };
  if (kind === 'text') return { icon: '📄', label: '文本' };
  if (kind === 'dir') return { icon: '📁', label: '目录路径' };
  return { icon: '📦', label: '路径' };
}

function UserMessage({ text, attachments }) {
  const [expanded, setExpanded] = useState(false);
  const id = useId();
  const long = text.length > 280 || text.split('\n').length > 6;
  useEffect(() => setExpanded(false), [text]);
  return (
    <div className="msg user">
      <div id={id} className={'user-text' + (long && !expanded ? ' collapsed' : '')}>{text}</div>
      {Array.isArray(attachments) && attachments.length > 0 && (
        <div className="user-msg-attachments">
          {attachments.map((att, idx) => {
            const b = attachmentBadge(att);
            const displayPath = att.path?.startsWith('/workspace') ? att.path : '/workspace/' + (att.path || '');
            return (
              <span key={(att.path || '') + idx} className="chat-att-tag" title={displayPath}>
                <span>{b.icon}</span>
                <span className="att-name">{att.name || displayPath.split('/').pop()}</span>
                <span className="att-kind">{b.label}</span>
              </span>
            );
          })}
        </div>
      )}
      {long && (
        <button className="user-message-toggle" aria-expanded={expanded} aria-controls={id} onClick={() => setExpanded((value) => !value)}>
          {expanded ? '收起' : '展开全文'}
        </button>
      )}
    </div>
  );
}

marked.setOptions({ breaks: true });
const mdCache = new Map();
const render = (text) => {
  const key = text || '';
  const hit = mdCache.get(key);
  if (hit !== undefined) return hit;
  const clean = DOMPurify.sanitize(marked.parse(key), {
    FORBID_TAGS: ['style', 'form', 'input', 'textarea', 'button', 'select', 'iframe', 'object', 'embed'],
    FORBID_ATTR: ['style'],
  });
  // Wrap sanitized <pre> blocks with a lightweight copy trigger handled by event delegation.
  const enhanced = clean.replace(/<pre>/g, '<div class="md-code-wrap"><span class="md-code-copy" role="button" tabindex="0">复制</span><pre>').replace(/<\/pre>/g, '</pre></div>');
  const val = { __html: enhanced };
  if (mdCache.size >= 250) {
    mdCache.delete(mdCache.keys().next().value);
  }
  mdCache.set(key, val);
  return val;
};

const MODES = [
  { id: 'ask', label: '审批执行', desc: '危险命令先弹条问我' },
  { id: 'ai', label: 'AI 审批', desc: '小模型替我审危险命令' },
  { id: 'auto', label: '自动执行', desc: '命令直接跑，高风险仍拦截' },
  { id: 'full', label: '完全托管', desc: '高风险命令也不问，慎用！' },
];

const EFFORTS = [
  { id: 'off', label: '关闭', desc: '不发思考参数' },
  { id: 'minimal', label: '极低', desc: '最省 token 的浅思考' },
  { id: 'low', label: '低', desc: '快而略加思考' },
  { id: 'medium', label: '中', desc: '平衡模式（默认）' },
  { id: 'high', label: '高', desc: '深度思考，更慢更贵' },
];

const EXEC_TOOL_NAMES = new Set(['exec_command', 'vps_exec', 'vps_exec_batch', 'vps_write_file', 'workspace_upload_to_server']);

// 把存储的 OpenAI 格式消息（以及可选的实时流式片段）转成按真实时间顺序的内容片段
function storedToDisplay(messages, isBusy = false, streamingParts = []) {
  const out = [];
  let cur = null;
  const ensureAi = () => {
    const last = out[out.length - 1];
    if (last && last.role === 'assistant' && last === cur) return cur;
    cur = { role: 'assistant', streaming: false, parts: [] };
    out.push(cur);
    return cur;
  };
  for (const m of messages || []) {
    if (m.role === 'user') {
      cur = null;
      if (m.compactSummary) {
        out.push({
          role: 'compact',
          text: typeof m.content === 'string' ? m.content : JSON.stringify(m.content),
          compactedTurns: m.compactedTurns || 0,
          compactedMsgs: m.compactedMsgs || 0,
        });
      } else {
        out.push({
          role: 'user',
          text: typeof m.content === 'string' ? m.content : JSON.stringify(m.content),
          attachments: Array.isArray(m.attachments) ? m.attachments : [],
        });
      }
    } else if (m.role === 'assistant') {
      const ai = ensureAi();
      if (m.stats) ai.stats = m.stats;
      const reasoning = m.reasoning_content || m.reasoning;
      if (reasoning) {
        ai.parts.push({ type: 'reasoning', text: reasoning });
      }
      if (typeof m.content === 'string' && m.content) {
        if (m.content.includes('<think>')) {
          const thinkMatch = m.content.match(/<think>([\s\S]*?)<\/think>/);
          if (thinkMatch) {
            if (!reasoning && thinkMatch[1].trim()) {
              ai.parts.push({ type: 'reasoning', text: thinkMatch[1].trim() });
            }
            const clean = m.content.replace(/<think>[\s\S]*?<\/think>/g, '').trim();
            if (clean) ai.parts.push({ type: 'text', text: clean });
          } else {
            ai.parts.push({ type: 'text', text: m.content });
          }
        } else {
          ai.parts.push({ type: 'text', text: m.content });
        }
      }
      if (Array.isArray(m.tool_calls)) {
        for (const tc of m.tool_calls) {
          let args = {};
          try {
            args = JSON.parse(tc.function.arguments || '{}');
          } catch {}
          ai.parts.push({
            type: 'tool',
            callId: tc.id,
            name: tc.function.name,
            args,
            status: isBusy ? 'running' : 'done',
          });
        }
      }
    } else if (m.role === 'tool') {
      const ai = ensureAi();
      const raw = String(m.content || '');
      const jIdx = raw.indexOf('[[SP-JUDGE]]');
      const judge = jIdx >= 0 ? raw.slice(jIdx + 11) : null;
      const content = jIdx >= 0 ? raw.slice(0, jIdx) : raw;
      const p =
        ai.parts.find((x) => x.type === 'tool' && x.callId === m.tool_call_id) ||
        [...ai.parts].reverse().find((x) => x.type === 'tool' && x.result === undefined);
      if (p) {
        p.status = 'done';
        p.result = content;
        try {
          const result = JSON.parse(content);
          p.isError = !!result.error || (result.exitCode !== undefined && result.exitCode !== 0);
          p.host = result.host;
        } catch {}
        if (judge) p.judge = judge.trim();
      }
    }
  }
  if (isBusy) {
    if (Array.isArray(streamingParts) && streamingParts.length > 0) {
      const ai = ensureAi();
      ai.streaming = true;
      for (const sp of streamingParts) {
        if (!sp || !sp.type) continue;
        const lp = ai.parts[ai.parts.length - 1];
        if ((sp.type === 'text' || sp.type === 'reasoning') && lp && lp.type === sp.type) {
          lp.text += sp.text || '';
        } else {
          ai.parts.push({ ...sp });
        }
      }
    } else if (cur) {
      cur.streaming = true;
    }
  }
  return out;
}

const fmtTime = (ts) => {
  if (!ts) return '';
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return '';
  const now = new Date();
  const hm = `${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`;
  return d.toDateString() === now.toDateString() ? hm : `${d.getMonth() + 1}/${d.getDate()} ${hm}`;
};

function extractPlainAnswer(msg) {
  return (msg?.parts || [])
    .filter((p) => p.type === 'text' && p.text)
    .map((p) => p.text)
    .join('\n\n')
    .trim();
}

// 多对话并发 AI 运维助手：每个对话拥有独立的后端运行队列与状态，支持后台并发、自由切换与无缝恢复
function ChatPanel({ hosts, hostsLoaded, probeMap, width, onOpenSettings, inert, onCollapse, active = true, keyboardOpen = false }) {
  const [msgs, setMsgs] = useState([]);
  const [input, setInput] = useState('');
  const [modelName, setModelName] = useState('');
  const [noModel, setNoModel] = useState(false);
  const [workspaceEnabled, setWorkspaceEnabled] = useState(false);

  useEffect(() => {
    const load = () => {
      if (workspaceSupported()) api('/workspace').then((config) => setWorkspaceEnabled(!!config.enabled)).catch(() => {});
    };
    load();
    return ws.on('workspace-changed', load);
  }, []);

  const [modelMenu, setModelMenu] = useState(false);
  const [models, setModels] = useState([]);
  const [mode, setMode] = useState(() => {
    const saved = localStorage.getItem('omnipulse-ssh-mode');
    return MODES.some((item) => item.id === saved) ? saved : 'full';
  });
  const [modeMenu, setModeMenu] = useState(false);
  const [effort, setEffort] = useState(() => localStorage.getItem('omnipulse-ssh-effort') || 'medium');
  const [effortMenu, setEffortMenu] = useState(false);
  const [chatMenu, setChatMenu] = useState(false);
  const [chats, setChats] = useState([]);
  const [manageChats, setManageChats] = useState(false);
  const [selectedChats, setSelectedChats] = useState([]);
  const [deleteRequest, setDeleteRequest] = useState(null);
  const [deleting, setDeleting] = useState(false);
  const [deleteError, setDeleteError] = useState('');
  const [renamingId, setRenamingId] = useState(null);
  const [renameText, setRenameText] = useState('');

  const [chatId, setChatId] = useState(() => localStorage.getItem('omnipulse-ssh-chat-id') || null);
  const activeChatIdRef = useRef(chatId);
  activeChatIdRef.current = chatId;
  const pendingNewChatRef = useRef(false);
  const syncSeqRef = useRef(0);

  const [chatTitle, setChatTitle] = useState('新对话');
  const [runningChatIds, setRunningChatIds] = useState([]);
  const [toolReqs, setToolReqs] = useState([]);
  // Prioritize approvals for the currently viewed chat, while still surfacing background approvals so they never stall.
  const toolReq = toolReqs.find((item) => !item.chatId || item.chatId === chatId) || toolReqs[0];

  const [progress, setProgress] = useState(null);
  const [contextState, setContextState] = useState(null);
  const [compactDismissed, setCompactDismissed] = useState(false);
  const [compacting, setCompacting] = useState(false);
  const [attachments, setAttachments] = useState([]);
  const [wsDragOver, setWsDragOver] = useState(false);
  const streamActive = useRef(false);
  const [takingQueue, setTakingQueue] = useState(null);
  const [copiedIndex, setCopiedIndex] = useState(-1);
  const editorRef = useRef(null);

  const [scope, setScope] = useState(() => {
    try {
      const saved = JSON.parse(localStorage.getItem('omnipulse-ssh-agent-scope') || 'null');
      return Array.isArray(saved) ? saved : null;
    } catch {
      return null;
    }
  });
  const hostsRef = useRef(hosts);
  hostsRef.current = hosts;
  const validScope = reconcileScope(scope || [], hosts) || [];
  const [scopeMenu, setScopeMenu] = useState(false);

  const [busy, setBusy] = useState(false);
  const [paused, setPaused] = useState(false);
  const [pauseReady, setPauseReady] = useState(false);
  const [queue, setQueue] = useState([]);
  const [memoryNote, setMemoryNote] = useState('');
  const [queueError, setQueueError] = useState('');
  const jobStateRef = useRef({ busy: false, paused: false, queue: [] });

  const applyJobState = (state, authoritative = false) => {
    if (Array.isArray(state.runningChatIds)) {
      setRunningChatIds(state.runningChatIds);
    }
    const targetId = state.chatId || '';
    const curId = activeChatIdRef.current || '';
    if (!authoritative && targetId && targetId !== curId) {
      return false;
    }
    if (authoritative) {
      streamActive.current = !!state.busy || !!state.activeId;
    }
    jobStateRef.current = state;
    setBusy(!!state.busy || !!state.activeId || streamActive.current);
    setPaused(!!state.paused);
    setPauseReady(!!state.pauseReady);
    setQueue(state.queue || []);
    return true;
  };

  const listRef = useRef(null);
  const followBottomRef = useRef(true);
  const lastScrollTopRef = useRef(0);
  const lastListHeightRef = useRef(0);
  const [readingHistory, setReadingHistory] = useState(false);
  const setFollowBottom = (follow) => {
    followBottomRef.current = follow;
    setReadingHistory(!follow);
  };
  const scrollToLatest = () => {
    setFollowBottom(true);
    const list = listRef.current;
    if (list) {
      list.scrollTop = list.scrollHeight;
      lastScrollTopRef.current = list.scrollTop;
    }
  };
  const onListScroll = () => {
    const list = listRef.current;
    if (!list) return;
    const movedUp = list.scrollTop < lastScrollTopRef.current - 1;
    const resized = lastListHeightRef.current !== list.clientHeight;
    lastListHeightRef.current = list.clientHeight;
    lastScrollTopRef.current = list.scrollTop;
    const atBottom = list.scrollHeight - list.clientHeight - list.scrollTop <= 24;
    if (movedUp && resized) return;
    if (movedUp) setFollowBottom(false);
    else if (atBottom) setFollowBottom(true);
  };
  const touchY = useRef(null);

  const loadModels = () =>
    api('/settings')
      .then((s) => {
        const list = s.models.map((m) => ({
          ...m,
          providerName: (s.providers.find((p) => p.id === m.providerId) || {}).name || '?',
        }));
        setModels(list);
        const cur = list.find((x) => x.id === s.defaultModelId) || list[0];
        if (cur) {
          setModelName(cur.name);
          setNoModel(false);
        } else {
          setNoModel(true);
          setModelName('');
        }
      })
      .catch(() => {});

  const loadChats = () =>
    api('/chats/__global__')
      .then((list) => {
        setChats(list || []);
        setSelectedChats((ids) => ids.filter((id) => (list || []).some((chat) => chat.id === id)));
        const running = (list || []).filter((c) => c.busy || c.queueCount > 0).map((c) => c.id);
        setRunningChatIds((prev) => {
          const merged = new Set([...prev, ...running]);
          return [...merged].filter((id) => (list || []).some((c) => c.id === id && (c.busy || c.queueCount > 0)));
        });
      })
      .catch(() => {});

  // 统一无阻塞同步指定对话的实时视图（支持挂载恢复、收起重开、WS 重连、切换历史对话）
  const syncChatView = async (targetId, { selectOnServer = false } = {}) => {
    const seq = ++syncSeqRef.current;
    const cleanId = targetId || '';
    try {
      const qs = cleanId ? '?chatId=' + encodeURIComponent(cleanId) : '';
      const status = await api('/agent/status' + qs);
      if (seq !== syncSeqRef.current) return;

      if (Array.isArray(status.runningChatIds)) {
        setRunningChatIds(status.runningChatIds);
      }
      setToolReqs(status.approvals || []);

      if (!cleanId) {
        // Explicit blank new chat view
        streamActive.current = false;
        jobStateRef.current = { busy: false, paused: false, queue: [] };
        setBusy(false);
        setPaused(false);
        setPauseReady(false);
        setQueue([]);
        setProgress(null);
        setContextState(null);
        setCompactDismissed(false);
        setMsgs([]);
        setChatTitle('新对话');
        return;
      }

      // If requested chat no longer exists (and isn't actively running), return cleanly to a fresh chat.
      if (!status.title && !status.busy && (!status.messages || status.messages.length === 0)) {
        activeChatIdRef.current = null;
        setChatId(null);
        setChatTitle('新对话');
        setMsgs([]);
        setBusy(false);
        setPaused(false);
        setPauseReady(false);
        setQueue([]);
        setProgress(null);
        setContextState(null);
        setCompactDismissed(false);
        return;
      }

      activeChatIdRef.current = cleanId;
      setChatId(cleanId);
      setChatTitle(status.title || '对话');
      const isBusyNow = !!status.busy || !!status.activeId;
      applyJobState({ ...status, chatId: cleanId }, true);
      setProgress(isBusyNow ? status.progress || null : null);
      setContextState(status.contextState || null);
      setCompactDismissed(false);
      setMsgs(storedToDisplay(status.messages || [], isBusyNow, status.streamingParts || []));
      if (selectOnServer) {
        ws.send({ type: 'chat-select', chatId: cleanId });
      }
    } catch {}
  };

  useEffect(() => {
    loadModels();
    loadChats();
  }, []);

  // 挂载 & WS 重连时恢复当前对话状态（绝不因后台任务报错）
  useEffect(() => {
    const restore = () => syncChatView(activeChatIdRef.current || '');
    restore();
    return ws.on('_open', restore);
  }, []);

  // 机器列表到位后，默认全部勾选
  useEffect(() => {
    if (!hostsLoaded) return;
    setScope((previous) => {
      const next = reconcileScope(previous, hosts);
      return sameScope(previous, next) ? previous : next;
    });
  }, [hosts, hostsLoaded]);

  // 范围变化 → 同步到服务端；后端已允许非阻塞随时变更
  useEffect(() => {
    if (scope === null || !hostsLoaded) return;
    const selected = reconcileScope(scope, hosts) || [];
    localStorage.setItem('omnipulse-ssh-agent-scope', JSON.stringify(selected));
    const pushScope = () => ws.send({ type: 'agent-scope', chatId: activeChatIdRef.current || '', hostIds: selected });
    pushScope();
    return ws.on('_open', pushScope);
  }, [scope, hostsLoaded, hosts]);

  useEffect(
    () =>
      ws.on('agent-scope', (message) => {
        if (!Array.isArray(message.hostIds)) return;
        setScope((previous) => (sameScope(previous, message.hostIds) ? previous : message.hostIds));
      }),
    []
  );

  // 点面板其他地方收起下拉
  useEffect(() => {
    const close = (e) => {
      if (!e.target.closest('.model-wrap')) setModelMenu(false);
      if (!e.target.closest('.mode-wrap')) setModeMenu(false);
      if (!e.target.closest('.effort-wrap')) setEffortMenu(false);
      if (!e.target.closest('.chat-menu-wrap')) {
        setChatMenu(false);
        setRenamingId(null);
      }
      if (!e.target.closest('.scope-wrap')) setScopeMenu(false);
    };
    document.addEventListener('click', close);
    return () => document.removeEventListener('click', close);
  }, []);

  // 监听来自工作区右键菜单的「发送到 AI 对话」事件
  const addAttachments = (items) => {
    if (!Array.isArray(items) || !items.length) return;
    setAttachments((prev) => {
      const seen = new Set(prev.map((x) => x.path));
      const merged = [...prev];
      for (const raw of items) {
        if (!raw || !raw.path || seen.has(raw.path)) continue;
        seen.add(raw.path);
        merged.push({
          path: raw.path,
          name: raw.name || String(raw.path).split('/').pop(),
          directory: !!raw.directory,
          size: raw.size || 0,
        });
        if (merged.length >= 12) break;
      }
      return merged;
    });
    requestAnimationFrame(() => editorRef.current?.focus());
  };

  useEffect(() => {
    const drainPending = () => {
      if (Array.isArray(window.__omnipulsePendingChatAttachments) && window.__omnipulsePendingChatAttachments.length) {
        const pending = window.__omnipulsePendingChatAttachments;
        window.__omnipulsePendingChatAttachments = [];
        addAttachments(pending);
      }
    };
    drainPending();
    const onAttach = (event) => {
      window.__omnipulsePendingChatAttachments = [];
      addAttachments(event.detail);
    };
    window.addEventListener('omnipulse-ssh-chat-attach', onAttach);
    return () => window.removeEventListener('omnipulse-ssh-chat-attach', onAttach);
  }, []);

  // 记住当前对话 ID
  useEffect(() => {
    try {
      if (chatId) localStorage.setItem('omnipulse-ssh-chat-id', chatId);
      else localStorage.removeItem('omnipulse-ssh-chat-id');
    } catch {}
  }, [chatId]);

  useEffect(() => {
    const matchesCurrent = (m, allowClaim = false) => {
      const evCid = m?.chatId || '';
      const curCid = activeChatIdRef.current || '';
      if (!evCid) return true;
      if (evCid === curCid) return true;
      if (allowClaim && !curCid && pendingNewChatRef.current) {
        pendingNewChatRef.current = false;
        activeChatIdRef.current = evCid;
        setChatId(evCid);
        return true;
      }
      return false;
    };

    const offs = [
      ws.on('chat-accepted', (m) => {
        if (m.chatId && !activeChatIdRef.current && pendingNewChatRef.current) {
          pendingNewChatRef.current = false;
          activeChatIdRef.current = m.chatId;
          setChatId(m.chatId);
        }
      }),
      ws.on('chat-start', (message) => {
        if (!matchesCurrent(message, true)) return;
        setBusy(true);
        streamActive.current = true;
        jobStateRef.current = { ...jobStateRef.current, busy: true };
        setMsgs((prev) => {
          const next = [...prev];
          const last = next[next.length - 1];
          if (!(last && last.role === 'user' && last.text === message.text)) {
            next.push({ role: 'user', text: message.text, attachments: Array.isArray(message.attachments) ? message.attachments : [] });
          }
          return next;
        });
      }),
      ws.on('chat-reasoning-delta', (m) => {
        if (!matchesCurrent(m, true)) return;
        streamActive.current = true;
        setBusy(true);
        setMsgs((prev) => {
          const next = [...prev];
          let last = next[next.length - 1];
          if (!(last && last.role === 'assistant' && last.streaming)) {
            next.push({ role: 'assistant', streaming: true, parts: [] });
            last = next[next.length - 1];
          }
          const parts = [...last.parts];
          const lp = parts[parts.length - 1];
          if (lp && lp.type === 'reasoning') {
            parts[parts.length - 1] = { ...lp, text: lp.text + m.delta };
          } else {
            parts.push({ type: 'reasoning', text: m.delta });
          }
          next[next.length - 1] = { ...last, parts };
          return next;
        });
      }),
      ws.on('chat-delta', (m) => {
        if (!matchesCurrent(m, true)) return;
        streamActive.current = true;
        setBusy(true);
        setMsgs((prev) => {
          const next = [...prev];
          let last = next[next.length - 1];
          if (!(last && last.role === 'assistant' && last.streaming)) {
            next.push({ role: 'assistant', streaming: true, parts: [] });
            last = next[next.length - 1];
          }
          const parts = [...last.parts];
          const lp = parts[parts.length - 1];
          if (lp && lp.type === 'text') {
            parts[parts.length - 1] = { ...lp, text: lp.text + m.delta };
          } else {
            parts.push({ type: 'text', text: m.delta });
          }
          next[next.length - 1] = { ...last, parts };
          return next;
        });
      }),
      ws.on('chat-tool-start', (m) => {
        if (!matchesCurrent(m, true)) return;
        streamActive.current = true;
        setBusy(true);
        setMsgs((prev) => {
          const next = [...prev];
          let last = next[next.length - 1];
          if (!(last && last.role === 'assistant' && last.streaming)) {
            next.push({ role: 'assistant', streaming: true, parts: [] });
            last = next[next.length - 1];
          }
          next[next.length - 1] = {
            ...last,
            parts: [...last.parts, { type: 'tool', callId: m.callId, name: m.name, args: m.args, host: m.host, status: 'running', judge: null }],
          };
          return next;
        });
      }),
      ws.on('chat-tool-end', (m) => {
        if (!matchesCurrent(m)) return;
        setMsgs((prev) => {
          const next = [...prev];
          for (let i = next.length - 1; i >= 0; i--) {
            const msg = next[i];
            if (msg.role !== 'assistant') continue;
            const ridx = [...msg.parts]
              .reverse()
              .findIndex((p) => p.type === 'tool' && (m.callId ? p.callId === m.callId : p.name === m.name && p.status === 'running'));
            if (ridx >= 0) {
              const idx = msg.parts.length - 1 - ridx;
              const parts = [...msg.parts];
              parts[idx] = { ...parts[idx], status: 'done', result: m.result, host: m.host, isError: m.isError };
              next[i] = { ...msg, parts };
              break;
            }
          }
          return next;
        });
      }),
      ws.on('chat-done', (m) => {
        if (!matchesCurrent(m)) return;
        streamActive.current = false;
        setBusy(false);
        setProgress(null);
        setToolReqs((items) => items.filter((item) => !(item.source === 'ai' && (!m.chatId || item.chatId === m.chatId))));
        setMsgs((prev) => {
          const next = [...prev];
          const last = next[next.length - 1];
          if (last && last.role === 'assistant' && last.streaming) {
            next[next.length - 1] = { ...last, streaming: false, error: m.error || null, stats: m.stats };
          } else if (m.error) {
            next.push({ role: 'assistant', streaming: false, parts: [], error: m.error, stats: m.stats });
          }
          return next;
        });
      }),
      ws.on('tool-request', (m) => {
        setToolReqs((items) => [...items.filter((item) => item.reqId !== m.reqId), m]);
      }),
      ws.on('tool-request-expired', (m) => setToolReqs((items) => items.filter((item) => item.reqId !== m.reqId))),
      ws.on('chat-progress', (m) => {
        if (!matchesCurrent(m, true)) return;
        setProgress(m);
      }),
      ws.on('chat-context-state', (m) => {
        if (!matchesCurrent(m, true)) return;
        setContextState(m);
        if (m.trimmed) setCompactDismissed(false);
      }),
      ws.on('chat-compacted', (m) => {
        if (!matchesCurrent(m)) return;
        setContextState({ trimmed: false, droppedTurns: 0 });
        setCompactDismissed(false);
        setMemoryNote(`已手动压缩早期 ${m.compactedTurns || ''} 轮对话为上下文摘要`);
        setTimeout(() => setMemoryNote(''), 4000);
        syncChatView(m.chatId);
      }),
      ws.on('chat-job-state', (m) => {
        applyJobState(m, false);
      }),
      ws.on('error', (message) => {
        if (message.requestType?.startsWith('chat')) {
          setQueueError(message.message);
          setTakingQueue(null);
        }
      }),
      ws.on('memory-saved', (message) => {
        setMemoryNote('已记住：' + message.memory.content);
        setTimeout(() => setMemoryNote(''), 5000);
      }),
      ws.on('chat-queue-taken', (message) => {
        setInput((previous) => (previous.trim() ? previous + '\n' + message.text : message.text));
        setTakingQueue(null);
        requestAnimationFrame(() => editorRef.current?.focus());
      }),
      ws.on('chat-rejected', (m) => {
        if (!matchesCurrent(m)) return;
        setMsgs((items) => [...items, { role: 'assistant', parts: [], error: m.error }]);
      }),
      ws.on('chat-ai-judging', (m) => {
        if (!matchesCurrent(m)) return;
        setMsgs((prev) => {
          const next = [...prev];
          for (let i = next.length - 1; i >= 0; i--) {
            const msg = next[i];
            if (msg.role !== 'assistant') continue;
            const ridx = [...msg.parts]
              .reverse()
              .findIndex((p) => p.type === 'tool' && EXEC_TOOL_NAMES.has(p.name) && p.status === 'running' && !p.judge);
            if (ridx >= 0) {
              const idx = msg.parts.length - 1 - ridx;
              const parts = [...msg.parts];
              parts[idx] = { ...parts[idx], judging: true };
              next[i] = { ...msg, parts };
              break;
            }
          }
          return next;
        });
      }),
      ws.on('chat-ai-verdict', (m) => {
        if (!matchesCurrent(m)) return;
        const what = m.decision === 'allow' ? '✅ AI 审批官放行' : m.decision === 'deny' ? '🚫 AI 审批官拒绝' : '🙋 转人工确认';
        setMsgs((prev) => {
          const next = [...prev];
          for (let i = next.length - 1; i >= 0; i--) {
            const msg = next[i];
            if (msg.role !== 'assistant') continue;
            const ridx = [...msg.parts]
              .reverse()
              .findIndex((p) => p.type === 'tool' && EXEC_TOOL_NAMES.has(p.name) && p.status === 'running' && !p.judge);
            if (ridx >= 0) {
              const idx = msg.parts.length - 1 - ridx;
              const parts = [...msg.parts];
              parts[idx] = { ...parts[idx], judging: false, judge: `${what}：${m.reason}` };
              next[i] = { ...msg, parts };
              break;
            }
          }
          return next;
        });
      }),
      ws.on('chat-meta', (m) => {
        if (matchesCurrent(m, true) && m.title) {
          setChatTitle(m.title);
        }
        loadChats();
      }),
      ws.on('chat-list-changed', () => loadChats()),
    ];
    return () => offs.forEach((f) => f());
  }, []);

  useEffect(() => {
    if (followBottomRef.current) {
      const list = listRef.current;
      if (list) {
        list.scrollTop = list.scrollHeight;
        lastScrollTopRef.current = list.scrollTop;
        lastListHeightRef.current = list.clientHeight;
      }
    }
  }, [msgs]);

  useEffect(() => {
    const list = listRef.current;
    if (!list) return;
    const observer = new ResizeObserver(() => {
      if (followBottomRef.current) {
        list.scrollTop = list.scrollHeight;
        lastScrollTopRef.current = list.scrollTop;
        lastListHeightRef.current = list.clientHeight;
      }
    });
    observer.observe(list);
    return () => observer.disconnect();
  }, []);

  const chooseModel = async (id) => {
    setModelMenu(false);
    try {
      await api('/settings', 'PUT', { defaultModelId: id });
      loadModels();
    } catch {}
  };

  const pickMode = (m) => {
    setModeMenu(false);
    setMode(m.id);
    localStorage.setItem('omnipulse-ssh-mode', m.id);
  };

  const pickEffort = (ef) => {
    setEffortMenu(false);
    setEffort(ef.id);
    localStorage.setItem('omnipulse-ssh-effort', ef.id);
  };

  const toggleScope = (id) => {
    if (busy || !hostsRef.current.some((host) => host.id === id)) return;
    setScope((prev) => {
      const cur = prev || [];
      return reconcileScope(cur.includes(id) ? cur.filter((x) => x !== id) : [...cur, id], hostsRef.current);
    });
  };

  const toggleAllScope = () => {
    if (busy || !hostsLoaded) return;
    const currentHosts = hostsRef.current;
    const ids = currentHosts.map((host) => host.id);
    setScope((previous) => ((reconcileScope(previous || [], currentHosts) || []).length === ids.length ? [] : ids));
  };

  // 随时新建对话：后台运行中的其他对话不受任何影响
  const newChat = () => {
    pendingNewChatRef.current = false;
    activeChatIdRef.current = null;
    syncSeqRef.current++;
    streamActive.current = false;
    jobStateRef.current = { busy: false, paused: false, queue: [] };
    setFollowBottom(true);
    setChatMenu(false);
    setRenamingId(null);
    setMsgs([]);
    setChatId(null);
    setChatTitle('新对话');
    setBusy(false);
    setPaused(false);
    setPauseReady(false);
    setQueue([]);
    setProgress(null);
    setContextState(null);
    setCompactDismissed(false);
    setQueueError('');
    ws.send({ type: 'chat-clear' });
    requestAnimationFrame(() => editorRef.current?.focus());
  };

  // 随时切换任意历史对话（包括正在后台运行中的对话，无缝接续实时流）
  const openChat = async (c) => {
    const targetId = typeof c === 'string' ? c : c?.id;
    if (!targetId) return;
    pendingNewChatRef.current = false;
    setFollowBottom(true);
    setChatMenu(false);
    setRenamingId(null);
    setQueueError('');
    if (targetId !== activeChatIdRef.current) {
      activeChatIdRef.current = targetId;
      setChatId(targetId);
      if (typeof c === 'object' && c?.title) setChatTitle(c.title);
    }
    await syncChatView(targetId, { selectOnServer: true });
  };

  const startRename = (e, c) => {
    e.stopPropagation();
    setRenamingId(c.id);
    setRenameText(c.title || '');
  };

  const submitRename = async (e, id) => {
    if (e) e.stopPropagation();
    const nextTitle = renameText.trim();
    if (!nextTitle) {
      setRenamingId(null);
      return;
    }
    try {
      await api(`/chats/__global__/${id}`, 'PATCH', { title: nextTitle });
      if (id === activeChatIdRef.current) setChatTitle(nextTitle);
      setRenamingId(null);
      loadChats();
    } catch (err) {
      setDeleteError(err.message);
    }
  };

  const removeChat = (e, c) => {
    e.stopPropagation();
    if (deleting) return;
    if (c.busy || runningChatIds.includes(c.id)) {
      setDeleteError(`「${c.title}」正在后台运行中，请先停止该对话后再删除`);
      return;
    }
    setDeleteRequest({ ids: [c.id], title: c.title, all: false });
    setDeleteError('');
  };

  const deleteChats = async () => {
    if (!deleteRequest || deleting) return;
    setDeleting(true);
    setDeleteError('');
    try {
      const result = await api('/chats/__global__/delete', 'POST', deleteRequest.all ? { all: true } : { ids: deleteRequest.ids });
      if (result.currentCleared || (activeChatIdRef.current && deleteRequest.ids.includes(activeChatIdRef.current) && !busy)) {
        newChat();
      }
      if (result.skippedBusy > 0) {
        setDeleteError(`已删除 ${result.deleted || 0} 条，跳过 ${result.skippedBusy} 条运行中的对话`);
      }
      setDeleteRequest(null);
      setSelectedChats([]);
      await loadChats();
    } catch (error) {
      setDeleteError(error.message);
    } finally {
      setDeleting(false);
    }
  };

  const toggleChatSelection = (id) => setSelectedChats((ids) => (ids.includes(id) ? ids.filter((selected) => selected !== id) : [...ids, id]));

  const sendText = (rawText, attachedList = []) => {
    const text = (rawText || '').trim();
    if ((!text && (!attachedList || !attachedList.length)) || noModel) return;
    setQueueError('');
    const curCid = activeChatIdRef.current || '';
    if (!curCid) {
      pendingNewChatRef.current = true;
    }
    ws.send({
      type: 'chat',
      chatId: curCid,
      newChat: !curCid,
      text,
      attachments: attachedList && attachedList.length ? attachedList : undefined,
      mode,
      approvalMode: mode,
      effort,
      reasoningEffort: effort,
      hostIds: validScope,
    });
  };

  const send = () => {
    const text = input.trim();
    if ((!text && attachments.length === 0) || noModel) return;
    const picked = attachments;
    setInput('');
    setAttachments([]);
    sendText(text, picked);
  };

  const compactContextNow = async () => {
    const cid = activeChatIdRef.current;
    if (!cid || busy || compacting) return;
    setCompacting(true);
    setQueueError('');
    try {
      const res = await api(`/chats/__global__/${cid}/compact`, 'POST');
      if (Array.isArray(res.messages)) {
        setMsgs(storedToDisplay(res.messages, false, []));
      }
      setContextState({ trimmed: false, droppedTurns: 0 });
      setCompactDismissed(false);
      setMemoryNote(`已手动压缩早期 ${res.compactedTurns || ''} 轮对话（${res.beforeMsgs} → ${res.afterMsgs} 条消息）`);
      setTimeout(() => setMemoryNote(''), 4000);
    } catch (err) {
      setQueueError(err.message);
    } finally {
      setCompacting(false);
    }
  };

  const retryFromIndex = (aiIndex) => {
    if (busy || noModel) return;
    for (let k = aiIndex - 1; k >= 0; k--) {
      if (msgs[k]?.role === 'user' && msgs[k].text) {
        sendText(msgs[k].text);
        return;
      }
    }
  };

  const copyAnswer = (index, msg) => {
    const text = extractPlainAnswer(msg);
    if (!text) return;
    navigator.clipboard?.writeText(text).then(() => {
      setCopiedIndex(index);
      setTimeout(() => setCopiedIndex((cur) => (cur === index ? -1 : cur)), 1500);
    }).catch(() => {});
  };

  const stopTask = () => {
    ws.send({ type: 'chat-stop', chatId: activeChatIdRef.current || '' });
  };

  const fillQuickPrompt = (txt) => {
    setInput(txt);
    requestAnimationFrame(() => editorRef.current?.focus());
  };

  const getStreamLabel = (m) => {
    if (paused) return pauseReady ? '已暂停' : '即将暂停…';
    const hasRunningTool = (m?.parts || []).some((p) => p.type === 'tool' && p.status === 'running');
    if (progress?.phase === 'tools' || hasRunningTool) {
      const cnt = progress?.tools && progress.tools > 1 ? `（${progress.tools}）` : '';
      return `执行工具中${cnt}…`;
    }
    const hasVisibleOutput = (m?.parts || []).some((p) => (p.type === 'text' && p.text) || p.type === 'tool');
    if (!hasVisibleOutput) return '思考中…';
    return '输出中…';
  };

  const decide = (approve, remember) => {
    if (!toolReq) return;
    ws.send({ type: approve ? 'tool-approve' : 'tool-deny', reqId: toolReq.reqId, command: toolReq.command, remember });
    setToolReqs((items) => items.filter((item) => item.reqId !== toolReq.reqId));
  };

  const curMode = MODES.find((m) => m.id === mode) || MODES.find((m) => m.id === 'full');
  const curEffort = EFFORTS.find((e) => e.id === effort) || EFFORTS[3];
  const scopeCount = validScope.length;
  const otherRunningIds = runningChatIds.filter((id) => id && id !== chatId);
  const dotOf = (h) => {
    const p = (probeMap || {})[h.id] || {};
    return p.state === 'online' ? 'green' : p.state === 'connecting' ? 'amber' : p.state === 'error' ? 'red' : 'gray';
  };

  const handleMarkdownClick = (event) => {
    const btn = event.target?.closest?.('.md-code-copy');
    if (!btn) return;
    const pre = btn.parentElement?.querySelector('pre');
    const code = pre?.innerText || pre?.textContent || '';
    if (!code) return;
    navigator.clipboard?.writeText(code).then(() => {
      btn.textContent = '✓ 已复制';
      setTimeout(() => { btn.textContent = '复制'; }, 1400);
    }).catch(() => {});
  };

  const isWorkspaceDrag = (event) =>
    (Array.isArray(window.__omnipulseWsDragItems) && window.__omnipulseWsDragItems.length > 0) ||
    Array.from(event.dataTransfer?.types || []).includes(WS_DRAG_MIME);

  const onPanelDragEnter = (event) => {
    if (!isWorkspaceDrag(event)) return;
    event.preventDefault();
    if (!wsDragOver) setWsDragOver(true);
  };

  const onPanelDragOver = (event) => {
    if (!isWorkspaceDrag(event)) return;
    event.preventDefault();
    event.dataTransfer.dropEffect = 'copy';
    if (!wsDragOver) setWsDragOver(true);
  };

  const onPanelDragLeave = (event) => {
    if (!wsDragOver) return;
    if (!event.currentTarget.contains(event.relatedTarget)) {
      setWsDragOver(false);
    }
  };

  const onPanelDrop = (event) => {
    if (!isWorkspaceDrag(event)) return;
    event.preventDefault();
    event.stopPropagation();
    setWsDragOver(false);
    let items = [];
    try {
      const raw = event.dataTransfer?.getData(WS_DRAG_MIME);
      if (raw) items = JSON.parse(raw);
    } catch {}
    if ((!Array.isArray(items) || !items.length) && Array.isArray(window.__omnipulseWsDragItems)) {
      items = window.__omnipulseWsDragItems;
    }
    window.__omnipulseWsDragItems = null;
    if (Array.isArray(items) && items.length) {
      addAttachments(items);
    }
  };

  return (
    <div
      id="ai-panel"
      className={'chat-panel' + (wsDragOver ? ' ws-drop-active' : '')}
      style={{ width, minWidth: width, '--sp-chat-width': `${width}px` }}
      inert={inert}
      onDragEnter={onPanelDragEnter}
      onDragOver={onPanelDragOver}
      onDragLeave={onPanelDragLeave}
      onDrop={onPanelDrop}
    >
      {wsDragOver && (
        <div className="chat-drop-overlay" aria-hidden="true">
          <div className="chat-drop-box">
            <strong>松开将工作区文件加入对话上下文</strong>
            <span>文本与图片自动解析内容，其余文件与目录附带 /workspace 路径</span>
          </div>
        </div>
      )}
      <div className={'chat-head' + (onCollapse ? ' has-collapse' : '')}>
        <div className="chat-menu-wrap">
          <button
            className="chat-model chat-title-btn"
            title="切换、新建或管理对话（后台对话可并发运行）"
            onClick={() => {
              const v = !chatMenu;
              setChatMenu(v);
              setRenamingId(null);
              if (v) loadChats();
            }}
          >
            {busy && <span className="ci-running-dot" aria-hidden="true" />}
            <span># {chatTitle} ▾</span>
          </button>
          {otherRunningIds.length > 0 && (
            <button
              type="button"
              className="chat-bg-badge"
              title="点击查看后台正在运行的对话"
              onClick={(e) => {
                e.stopPropagation();
                setChatMenu(true);
                loadChats();
              }}
            >
              <span className="bg-dot" />
              <span>{otherRunningIds.length} 后台</span>
            </button>
          )}
          {chatMenu && (
            <div className="dropdown-menu chat-menu">
              <button className="menu-item manage" onClick={newChat}>
                ＋ 新对话
              </button>
              <div className="chat-history-actions">
                <button
                  className="btn btn-sm"
                  disabled={deleting || !chats.length}
                  onClick={() => {
                    setManageChats((value) => !value);
                    setSelectedChats([]);
                    setDeleteRequest(null);
                    setDeleteError('');
                  }}
                >
                  {manageChats ? '退出管理' : '管理对话'}
                </button>
                <button
                  className="btn btn-sm danger"
                  disabled={deleting || !chats.length}
                  onClick={() => {
                    setDeleteRequest({ all: true, ids: chats.map((chat) => chat.id) });
                    setDeleteError('');
                  }}
                >
                  清空空闲对话
                </button>
              </div>
              {manageChats && (
                <div className="chat-history-actions">
                  <button
                    className="btn btn-sm"
                    disabled={deleting}
                    onClick={() => setSelectedChats(selectedChats.length === chats.length ? [] : chats.map((chat) => chat.id))}
                  >
                    {selectedChats.length === chats.length ? '取消全选' : '全选'}
                  </button>
                  <button
                    className="btn btn-sm danger"
                    disabled={deleting || !selectedChats.length}
                    onClick={() => {
                      setDeleteRequest({ all: false, ids: [...selectedChats] });
                      setDeleteError('');
                    }}
                  >
                    删除所选（{selectedChats.length}）
                  </button>
                </div>
              )}
              {deleteError && !deleteRequest && <div className="menu-hint" role="alert">{deleteError}</div>}
              {deleteRequest && (
                <div className="chat-delete-confirm" role="group" aria-label="删除对话确认">
                  <p>{deleteRequest.all ? '清空全部空闲对话？' : deleteRequest.title ? `删除「${deleteRequest.title}」？` : `删除选中的 ${deleteRequest.ids.length} 个对话？`}</p>
                  <span>删除后无法恢复（正在后台运行的对话会自动跳过）。</span>
                  {deleteError && <p role="alert">{deleteError}</p>}
                  <div className="chat-history-actions">
                    <button className="btn btn-sm" disabled={deleting} onClick={() => setDeleteRequest(null)}>
                      取消删除
                    </button>
                    <button className="btn btn-sm danger" disabled={deleting} onClick={deleteChats}>
                      {deleting ? '正在删除…' : '确认删除'}
                    </button>
                  </div>
                </div>
              )}
              {chats.length === 0 && <div className="menu-hint">还没有历史对话</div>}
              {chats.map((c) => {
                const isRunning = !!(c.busy || runningChatIds.includes(c.id));
                if (renamingId === c.id) {
                  return (
                    <div key={c.id} className="ci-rename-row" onClick={(e) => e.stopPropagation()}>
                      <input
                        autoFocus
                        value={renameText}
                        onChange={(e) => setRenameText(e.target.value)}
                        onKeyDown={(e) => {
                          if (e.key === 'Enter') submitRename(e, c.id);
                          if (e.key === 'Escape') setRenamingId(null);
                        }}
                      />
                      <button className="btn btn-sm primary" onClick={(e) => submitRename(e, c.id)}>
                        保存
                      </button>
                      <button className="btn btn-sm" onClick={(e) => { e.stopPropagation(); setRenamingId(null); }}>
                        取消
                      </button>
                    </div>
                  );
                }
                return (
                  <div
                    key={c.id}
                    className={'chat-item' + (c.id === chatId ? ' on' : '')}
                    onClick={() => (manageChats ? toggleChatSelection(c.id) : !deleting && openChat(c))}
                  >
                    {manageChats && (
                      <input
                        type="checkbox"
                        aria-label={`选择对话 ${c.title}`}
                        disabled={deleting || isRunning}
                        checked={selectedChats.includes(c.id)}
                        onClick={(event) => event.stopPropagation()}
                        onChange={() => toggleChatSelection(c.id)}
                      />
                    )}
                    {isRunning && <span className="ci-running-dot" title="后台运行中" />}
                    <span className="ci-title" title={c.title}>
                      {c.title}
                    </span>
                    {isRunning ? <span className="ci-running-tag">运行中</span> : <span className="ci-time">{fmtTime(c.updatedAt)}</span>}
                    <button className="ci-rename" title="重命名对话" aria-label={`重命名对话 ${c.title}`} onClick={(e) => startRename(e, c)}>
                      ✎
                    </button>
                    <button
                      className="ci-del"
                      title={isRunning ? '该对话正在后台运行中' : `删除对话 ${c.title}`}
                      aria-label={`删除对话 ${c.title}`}
                      disabled={deleting || isRunning}
                      onClick={(e) => removeChat(e, c)}
                    >
                      删除
                    </button>
                  </div>
                );
              })}
            </div>
          )}
        </div>
        <div className="scope-wrap">
          <button className="btn btn-sm mode-btn" title="选择 AI 可以操作哪些机器" onClick={() => setScopeMenu(!scopeMenu)}>
            机器 {scopeCount}/{hosts.length}
          </button>
          {scopeMenu && (
            <div className="dropdown-menu scope-menu">
              <label className="scope-select-all">
                <input
                  type="checkbox"
                  disabled={busy || !hostsLoaded || hosts.length === 0}
                  checked={hosts.length > 0 && scopeCount === hosts.length}
                  ref={(element) => {
                    if (element) element.indeterminate = scopeCount > 0 && scopeCount < hosts.length;
                  }}
                  onChange={toggleAllScope}
                />
                <span>全选</span>
              </label>
              {hosts.length === 0 && <div className="menu-hint">还没有服务器，先去左侧添加</div>}
              {hosts.map((h) => (
                <label key={h.id} className="scope-item">
                  <input type="checkbox" aria-label={`选择机器 ${h.name}`} disabled={busy} checked={validScope.includes(h.id)} onChange={() => toggleScope(h.id)} />
                  <span className={'dot ' + dotOf(h)} />
                  <span className="si-name" title={h.name}>
                    {h.name}
                  </span>
                  <span className="si-addr" title={`${h.username}@${h.host}`}>
                    {h.username}@{h.host}
                  </span>
                </label>
              ))}
              <div className="menu-note">AI 只会在勾选的机器上执行命令</div>
            </div>
          )}
        </div>
        {onCollapse && (
          <button type="button" className="mob-wb-btn mob-wb-close chat-collapse-btn" aria-label="收起 AI 助手" title="收起右侧 AI 助手" onClick={onCollapse}>
            <span>收起</span>
            <PanelRightIcon size={13} />
          </button>
        )}
      </div>

      {memoryNote && (
        <div className="memory-note" role="status">
          {memoryNote}
        </div>
      )}

      <div className="chat-history">
        <div
          className="chat-list"
          ref={listRef}
          onScroll={onListScroll}
          onWheel={(event) => {
            if (event.deltaY < 0) setFollowBottom(false);
          }}
          onTouchStart={(event) => {
            touchY.current = event.touches[0]?.clientY;
          }}
          onTouchMove={(event) => {
            const y = event.touches[0]?.clientY;
            if (touchY.current !== null && y > touchY.current + 2) setFollowBottom(false);
            touchY.current = y;
          }}
          onKeyDown={(event) => {
            if (['ArrowUp', 'PageUp', 'Home'].includes(event.key)) setFollowBottom(false);
          }}
          onPointerDown={(event) => {
            const right = event.currentTarget.getBoundingClientRect().right;
            if (event.clientX >= right - 14 || event.target.closest('details,.command-card,.user-message-toggle')) setFollowBottom(false);
          }}
        >
          {msgs.length === 0 && (
            <div className="chat-empty">
              <div className="chat-empty-big">AI 运维助手</div>
              <div className="chat-empty-sub">支持多对话后台并发运行，随时切换不打断</div>
              <div className="chat-empty-chips">
                <button type="button" className="chat-empty-chip" onClick={() => fillQuickPrompt('粗略检查所有设备的负载、内存和磁盘状态')}>
                  巡检所有机器状态
                </button>
                <button type="button" className="chat-empty-chip" onClick={() => fillQuickPrompt('看看 CPU 怎么这么高')}>
                  看看 CPU 怎么这么高
                </button>
                <button type="button" className="chat-empty-chip" onClick={() => fillQuickPrompt('检查各机器运行中的容器和异常日志')}>
                  检查容器和异常日志
                </button>
              </div>
              <div className="chat-empty-warn">
                {curMode.label} · {curMode.desc}
              </div>
            </div>
          )}
          {msgs.map((m, i) =>
            m.role === 'compact' ? (
              <details key={i} className="compact-summary-card">
                <summary>
                  <span>🗜 已手动压缩早期对话{m.compactedTurns ? `（合并 ${m.compactedTurns} 轮）` : ''}</span>
                  <span className="compact-toggle-hint">点击展开摘要</span>
                </summary>
                <div className="md" onClick={handleMarkdownClick} dangerouslySetInnerHTML={render(m.text)} />
              </details>
            ) : m.role === 'user' ? (
              <UserMessage key={i} text={m.text} attachments={m.attachments} />
            ) : (
              <div key={i} className={'msg ai' + (m.error ? ' has-err' : '')}>
                {(m.parts || []).map((p, j) => {
                  if (p.type === 'reasoning') {
                    const isStillThinking =
                      m.streaming && !(m.parts || []).some((x, k) => k > j && ((x.type === 'text' && x.text) || x.type === 'tool'));
                    return (
                      <details key={j} className="reasoning-box" open={isStillThinking}>
                        <summary className="reasoning-summary">
                          {isStillThinking ? <span className="spinner-dot"></span> : <span>🧠</span>}
                          <span className="reasoning-title">{isStillThinking ? '思考中…' : '已深度思考（点击展开/折叠）'}</span>
                          <span className="reasoning-arrow">▶</span>
                        </summary>
                        <div className="reasoning-content">{p.text}</div>
                      </details>
                    );
                  }
                  return p.type === 'tool' ? (
                    <ToolCard key={p.callId || j} part={p} />
                  ) : p.text ? (
                    <div key={j} className="md" onClick={handleMarkdownClick} dangerouslySetInnerHTML={render(p.text)} />
                  ) : null;
                })}
                {(m.streaming || (busy && i === msgs.length - 1)) && (
                  <div className="streaming-indicator" role="status" aria-live="polite">
                    <span className="spinner-dot"></span>
                    <span className="si-text">{getStreamLabel(m)}</span>
                    {progress?.step > 0 && (
                      <span className="si-step">
                        {progress.maxSteps ? `· ${progress.step}/${progress.maxSteps} 轮` : `· 第 ${progress.step} 轮`}
                      </span>
                    )}
                  </div>
                )}
                {m.error && <div className="chat-err">⚠️ {m.error}</div>}
                {!m.streaming && !(busy && i === msgs.length - 1) && (
                  <div className="reply-footer">
                    <ReplyStats stats={m.stats} />
                    <div className="reply-actions">
                      {extractPlainAnswer(m) && (
                        <button type="button" className="reply-act-btn" onClick={() => copyAnswer(i, m)}>
                          {copiedIndex === i ? '✓ 已复制' : '复制'}
                        </button>
                      )}
                      {m.error && !busy && (
                        <button type="button" className="reply-act-btn warn" onClick={() => retryFromIndex(i)}>
                          重试
                        </button>
                      )}
                    </div>
                  </div>
                )}
              </div>
            )
          )}
          {busy && (msgs.length === 0 || msgs[msgs.length - 1].role !== 'assistant') && (
            <div className="msg ai streaming-placeholder">
              <div className="streaming-indicator" role="status" aria-live="polite">
                <span className="spinner-dot"></span>
                <span className="si-text">{getStreamLabel(null)}</span>
                {progress?.step > 0 && (
                  <span className="si-step">
                    {progress.maxSteps ? `· ${progress.step}/${progress.maxSteps} 轮` : `· 第 ${progress.step} 轮`}
                  </span>
                )}
              </div>
            </div>
          )}
        </div>

        {readingHistory && (
          <button className="chat-jump-latest" aria-label="滚到最新消息" onClick={scrollToLatest}>
            <svg aria-hidden="true" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
              <path d="M12 4v15M6 13l6 6 6-6" />
            </svg>
          </button>
        )}
      </div>

      {queueError && (
        <div className="queue-panel">
          <div className="form-err" role="alert">
            {queueError}
          </div>
          <button className="btn btn-sm" onClick={() => setQueueError('')}>
            知道了
          </button>
        </div>
      )}

      {queue.length > 0 && (
        <div className="queue-panel">
          <div className="queue-heading">
            <span>排队消息（{queue.length}）</span>
            <div className="queue-actions">
              {paused && (
                <button className="btn btn-sm primary" onClick={() => ws.send({ type: 'chat-resume', chatId: activeChatIdRef.current || '' })}>
                  继续执行
                </button>
              )}
              <button className="btn btn-sm" onClick={() => ws.send({ type: 'chat-queue-clear', chatId: activeChatIdRef.current || '' })}>
                清空队列
              </button>
            </div>
          </div>
          {queue.map((job, index) => (
            <div className="queue-item" key={job.id}>
              <button
                className="queue-message"
                aria-label={'取回排队消息 ' + (index + 1)}
                disabled={!!takingQueue}
                onClick={() => {
                  setTakingQueue(job.id);
                  ws.send({ type: 'chat-queue-take', chatId: activeChatIdRef.current || '', jobId: job.id });
                }}
              >
                {index + 1}. {job.text}
              </button>
              <button
                className="queue-remove"
                title="取消排队"
                aria-label="取消排队"
                onClick={() => ws.send({ type: 'chat-queue-remove', chatId: activeChatIdRef.current || '', jobId: job.id })}
              >
                ×
              </button>
            </div>
          ))}
        </div>
      )}

      {toolReq && (
        <div className="approval-bar">
          <div className="ab-row">
            <span className="ab-title">
              AI 请求执行{toolReq.host ? `（${toolReq.host}）` : ''}
              {toolReq.chatId && toolReq.chatId !== chatId && (
                <>
                  <span className="approval-chat-tag">· 来自后台对话</span>
                  <button type="button" className="reply-act-btn" style={{ marginLeft: 6 }} onClick={() => openChat(toolReq.chatId)}>
                    查看对话
                  </button>
                </>
              )}
            </span>
            <code className="ab-cmd">{toolReq.command}</code>
          </div>
          {toolReq.preview && (
            <details className="approval-preview" open>
              <summary>文件修改预览：{toolReq.preview.path}</summary>
              <div>修改前</div>
              <pre>{toolReq.preview.before || '（新文件）'}</pre>
              <div>修改后</div>
              <pre>{toolReq.preview.after}</pre>
            </details>
          )}
          <div className="ab-actions">
            <label className="ab-remember">
              <input type="checkbox" id="ab-remember" disabled={!!toolReq.preview} />
              记住此机器上的命令
            </label>
            <button className="btn btn-sm danger" onClick={() => decide(false, false)}>
              拒绝
            </button>
            <button className="btn btn-sm primary" onClick={() => decide(true, document.getElementById('ab-remember').checked)}>
              ✔ 允许
            </button>
          </div>
        </div>
      )}

      {contextState?.trimmed && !compactDismissed && chatId && (
        <div className="chat-compact-bar" role="status">
          <span className="chat-compact-msg">
            {contextState.reason === 'overflow'
              ? '上下文已超出模型限制'
              : `上下文已满，已自动丢弃最早 ${contextState.droppedTurns || 1} 轮记录`}
          </span>
          <div className="chat-compact-actions">
            <button
              type="button"
              className="btn btn-sm primary"
              disabled={busy || compacting}
              onClick={compactContextNow}
              title="将较早的对话记录手动压缩为一条高密度摘要，保留最近完整对话"
            >
              {compacting ? '压缩中…' : '🗜 手动压缩'}
            </button>
            <button type="button" className="btn btn-sm" aria-label="暂时收起压缩提示" onClick={() => setCompactDismissed(true)}>
              ×
            </button>
          </div>
        </div>
      )}

      <div className="chat-input">
        {attachments.length > 0 && (
          <div className="chat-attachments-bar" aria-label="已附带工作区文件">
            {attachments.map((att) => {
              const b = attachmentBadge(att);
              return (
                <span key={att.path} className="chat-att-chip" title={'/workspace/' + att.path}>
                  <span>{b.icon}</span>
                  <span className="att-name">{att.name}</span>
                  <span className="att-kind">{b.label}</span>
                  <button
                    type="button"
                    className="att-rm"
                    aria-label={'移除附件 ' + att.name}
                    onClick={() => setAttachments((prev) => prev.filter((x) => x.path !== att.path))}
                  >
                    ×
                  </button>
                </span>
              );
            })}
          </div>
        )}
        <div className={'chat-composer' + (busy ? ' is-busy' : '')}>
          <ResizableChatInput
            inputRef={editorRef}
            value={input}
            placeholder={
              workspaceEnabled
                ? '输入工作区或服务器任务…'
                : hosts.length === 0
                  ? '先在左侧添加一台服务器'
                  : scopeCount === 0
                    ? '先在上方「机器」里勾选 AI 能操作的服务器'
                    : busy
                      ? '当前对话执行中…可输入加入队列、停止，或直接切到其他对话'
                      : '输入任务，回车发送…'
            }
            onChange={(e) => setInput(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter' && !e.shiftKey && !e.nativeEvent.isComposing) {
                e.preventDefault();
                send();
              }
            }}
          />
          <div className="chat-actions">
            <div className="ca-left">
              <div className="mode-wrap">
                <button className="btn btn-sm mode-btn composer-pill" title="切换 AI 执行命令的审批模式" onClick={() => setModeMenu(!modeMenu)}>
                  {curMode.label}
                </button>
                {modeMenu && (
                  <div className="dropdown-menu mode-menu">
                    {MODES.map((m) => (
                      <button key={m.id} className={'menu-item' + (m.id === mode ? ' on' : '')} onClick={() => pickMode(m)}>
                        <span className="mi-main">
                          <span className="mi-label">{m.label}</span>
                          <span className="mi-desc">{m.desc}</span>
                        </span>
                      </button>
                    ))}
                  </div>
                )}
              </div>
              <div className="model-wrap">
                <button
                  className="btn btn-sm chat-model model-select-btn composer-pill"
                  aria-label="选择模型"
                  title={noModel ? '选择模型' : modelName}
                  onClick={() => {
                    const next = !modelMenu;
                    setModelMenu(next);
                    if (next) loadModels();
                  }}
                >
                  <span className="model-select-label">{noModel ? '选择模型' : modelName}</span>
                  <span aria-hidden="true">▾</span>
                </button>
                {modelMenu && (
                  <div className="dropdown-menu model-menu">
                    {models.length === 0 && <div className="menu-hint">还没有模型，点下面去添加</div>}
                    {models.map((m) => (
                      <button key={m.id} className={'menu-item' + (m.name === modelName ? ' on' : '')} onClick={() => chooseModel(m.id)}>
                        <span className="mi-name">{m.name}</span>
                        <span className="mi-prov">{m.providerName}</span>
                      </button>
                    ))}
                    <button
                      className="menu-item manage"
                      onClick={() => {
                        setModelMenu(false);
                        onOpenSettings();
                      }}
                    >
                      管理服务商与模型…
                    </button>
                  </div>
                )}
              </div>
              <div className="effort-wrap">
                <button
                  className="btn btn-sm mode-btn composer-pill"
                  title="思考深度 — 参数会按模型自动翻译，不支持时自动忽略，不会报错"
                  onClick={() => setEffortMenu(!effortMenu)}
                >
                  思考·{curEffort.label}
                </button>
                {effortMenu && (
                  <div className="dropdown-menu mode-menu">
                    {EFFORTS.map((ef) => (
                      <button key={ef.id} className={'menu-item' + (ef.id === effort ? ' on' : '')} onClick={() => pickEffort(ef)}>
                        <span className="mi-main">
                          <span className="mi-label">{ef.label}</span>
                          <span className="mi-desc">{ef.desc}</span>
                        </span>
                      </button>
                    ))}
                    <div className="menu-note">参数按模型自动翻译；不支持时自动忽略，不会报错</div>
                  </div>
                )}
              </div>
            </div>
            <div className="ca-right">
              {busy && !input.trim() ? (
                <button type="button" className="btn btn-sm chat-stop-btn" title="打断并停止当前对话回复" aria-label="停止回复" onClick={stopTask}>
                  <svg aria-hidden="true" width="12" height="12" viewBox="0 0 12 12" fill="currentColor">
                    <rect x="2" y="2" width="8" height="8" rx="1.8" />
                  </svg>
                  <span>停止</span>
                </button>
              ) : (
                <>
                  {busy && (
                    <button type="button" className="btn btn-sm chat-stop-icon-btn" title="打断并停止当前对话回复" aria-label="停止回复" onClick={stopTask}>
                      <svg aria-hidden="true" width="12" height="12" viewBox="0 0 12 12" fill="currentColor">
                        <rect x="2" y="2" width="8" height="8" rx="1.8" />
                      </svg>
                    </button>
                  )}
                  <button type="button" className="btn btn-sm primary chat-send-btn" onClick={send} disabled={noModel || (!input.trim() && attachments.length === 0)}>
                    <svg aria-hidden="true" width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round">
                      <path d="M12 19V5M5 12l7-7 7 7" />
                    </svg>
                    <span>{busy ? '排队' : '发送'}</span>
                  </button>
                </>
              )}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

export default React.memo(ChatPanel);
