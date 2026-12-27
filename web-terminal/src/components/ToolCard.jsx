import React, { useId, useState } from 'react';

const names = {
  get_metrics: '读取性能指标',
  vps_exec: '执行命令',
  exec_command: '执行命令',
  vps_exec_batch: '批量执行命令',
  vps_metrics: '读取性能指标',
  vps_metrics_batch: '批量读取指标',
  vps_diagnose: '系统诊断',
  vps_logs: '查询日志',
  vps_read_file: '读取文件',
  vps_write_file: '修改文件',
  vps_list: '主机列表',
  vps_add_host: '添加主机',
  remember_memory: '保存记忆',
  workspace_list: '列出工作区文件',
  workspace_read: '读取工作区文件',
  workspace_write: '写入工作区文件',
  workspace_mkdir: '创建工作区目录',
  workspace_delete: '删除工作区文件',
  workspace_exec: '工作区沙箱命令',
  workspace_upload_to_server: '工作区上传到主机',
  workspace_download_from_server: '从主机下载到工作区',
};

function formatCommandSummary(part) {
  const args = part.args || {};
  if (args.command) return args.command;
  if (Array.isArray(args.commands) && args.commands.length) {
    const unique = [...new Set(args.commands.map((c) => (c?.command || '').trim()).filter(Boolean))];
    if (unique.length === 1) {
      return `${args.commands.length} 台主机 · ${unique[0]}`;
    }
    return args.commands.map((c) => `${c?.host ? `[${c.host}] ` : ''}${c?.command || ''}`).join('\n');
  }
  if (part.name === 'remember_memory') {
    return `${args.category || args.topic || '记忆'}：${args.content || ''}`;
  }
  if (part.name === 'workspace_upload_to_server') {
    return `${args.localPath || ''} → ${args.host || ''}:${args.remotePath || ''}`;
  }
  if (part.name === 'workspace_download_from_server') {
    return `${args.host || ''}:${args.remotePath || ''} → ${args.localPath || ''}`;
  }
  const bits = [names[part.name] || part.name];
  if (args.path) bits.push(args.path);
  if (args.unit) bits.push(args.unit);
  return bits.join(' ');
}

function formatBatchOutput(part, result) {
  if (!result || !Array.isArray(result.results)) return null;
  const rows = result.results;
  if (part.name === 'vps_exec_batch') {
    const okCount = rows.filter((r) => !r.error && (r.exitCode === undefined || r.exitCode === 0)).length;
    const failCount = rows.length - okCount;
    const summary = failCount > 0 ? `${okCount} 成功 · ${failCount} 失败（共 ${rows.length} 台）` : `${okCount}/${rows.length} 台执行成功`;
    const detail = rows
      .map((r) => {
        const ok = !r.error && (r.exitCode === undefined || r.exitCode === 0);
        const dur = Number.isFinite(r.durationMs) ? `${(r.durationMs / 1000).toFixed(2)}s` : '';
        const hdr = `${ok ? '✓' : '✗'} ${r.host || r.hostId || '?'}${dur ? ` (${dur})` : ''}${r.exitCode !== undefined ? ` [exit ${r.exitCode}]` : ''}`;
        const body = r.error ? `错误: ${r.error}` : `${r.stdout || ''}${r.stderr ? (r.stdout ? '\n' : '') + r.stderr : ''}`.trim() || '（无输出）';
        return `${hdr}\n${body}`;
      })
      .join('\n\n');
    return { summary, detail };
  }
  if (part.name === 'vps_metrics_batch') {
    const okCount = rows.filter((r) => !r.error && r.metrics).length;
    const summary = `已采集 ${okCount}/${rows.length} 台主机指标`;
    const detail = rows
      .map((r) => {
        if (r.error || !r.metrics) return `✗ ${r.host || r.hostId || '?'}: ${r.error || '无数据'}`;
        const m = r.metrics;
        const cpu = Number.isFinite(m.cpu) ? `${m.cpu.toFixed(1)}%` : '—';
        const mem = Number.isFinite(m.memPct) ? `${m.memPct.toFixed(1)}%` : '—';
        const load = Number.isFinite(m.load1) ? m.load1.toFixed(2) : '—';
        const disk = Number.isFinite(m.diskPct) ? `${m.diskPct.toFixed(1)}%` : '—';
        return `✓ ${r.host || r.hostId} | CPU ${cpu} | 内存 ${mem} | 负载 ${load} | 磁盘 ${disk}`;
      })
      .join('\n');
    return { summary, detail };
  }
  return null;
}

export default function ToolCard({ part }) {
  const [expanded, setExpanded] = useState(false);
  const id = useId();
  let result;
  try {
    result = JSON.parse(part.result);
  } catch {}

  const command = formatCommandSummary(part);
  const batchFmt = formatBatchOutput(part, result);
  const rawOutput =
    typeof result?.stdout === 'string'
      ? `${result.stdout}${result.stderr ? '\n' + result.stderr : ''}`
      : result?.content ?? result?.error ?? (part.result || (part.status === 'running' ? '执行中…' : '无输出'));

  const previewOutput = batchFmt ? batchFmt.summary : String(rawOutput).replace(/\s*\n\s*/g, ' · ') || '（无输出）';
  const detailOutput = batchFmt ? batchFmt.detail : String(rawOutput) || '（无输出）';

  const toggle = (event) => {
    if (event.target.closest('button,a,input,textarea,select') || window.getSelection()?.toString()) return;
    setExpanded((value) => !value);
  };
  const copy = (event, text) => {
    event.stopPropagation();
    navigator.clipboard?.writeText(String(text)).catch(() => {});
  };
  const keyboard = (event) => {
    if (event.target === event.currentTarget && ['Enter', ' '].includes(event.key)) {
      event.preventDefault();
      setExpanded((value) => !value);
    }
  };

  return (
    <div
      className={'tool-card command-card' + (part.status === 'running' ? ' running' : '') + (part.isError ? ' failed' : '')}
      onClick={toggle}
      onKeyDown={keyboard}
      tabIndex={0}
      role="button"
      aria-expanded={expanded}
      aria-controls={id}
    >
      <div className="command-card-meta">
        <span>
          {part.status === 'running' ? '⏳' : part.isError ? '❌' : '✓'} {names[part.name] || part.name}
          {part.status !== 'running' && result?.exitCode !== undefined && result.exitCode !== 0 ? ` (exit ${result.exitCode})` : ''}
          {part.judging ? ' · AI 审批中…' : ''}
        </span>
        {part.host && <span className="tool-host">{part.host}</span>}
        <span>{expanded ? '点击收起' : '点击展开'}</span>
      </div>
      {!expanded ? (
        <div className="command-card-preview">
          <div title={command}>
            <b>命令</b>
            <code>{command.replace(/\s*\n\s*/g, ' · ')}</code>
          </div>
          <div title={previewOutput}>
            <b>输出</b>
            <span>{previewOutput}</span>
          </div>
          {part.judge && <div className="run-judge">{part.judge}</div>}
        </div>
      ) : (
        <div id={id} className="command-card-content">
          <div className="command-card-label">
            <b>命令</b>
            <button className="btn btn-sm" onClick={(event) => copy(event, command)}>
              复制命令
            </button>
          </div>
          <pre>{command}</pre>
          <div className="command-card-label">
            <b>
              输出{result?.exitCode !== undefined ? ` · 退出码 ${result.exitCode}` : ''}
            </b>
            <button className="btn btn-sm" onClick={(event) => copy(event, detailOutput)}>
              复制输出
            </button>
          </div>
          <pre>{detailOutput}</pre>
          {result?.truncated && <p>输出已截断，请分页或缩小查询范围</p>}
          {part.judge && <div className="run-judge">{part.judge}</div>}
        </div>
      )}
    </div>
  );
}
