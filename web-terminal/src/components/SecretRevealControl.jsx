import React, { useEffect, useRef, useState } from 'react';

async function copyPlain(text) {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    const ta = document.createElement('textarea');
    ta.value = text;
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand('copy');
    ta.remove();
    return ok;
  }
}

export default function SecretRevealField({
  canReveal = false,
  fetchValue,
  timeoutSec = 30,
  multiline = false,
  children,
}) {
  const [open, setOpen] = useState(false);
  const [loading, setLoading] = useState(false);
  const [value, setValue] = useState('');
  const [leftSec, setLeftSec] = useState(timeoutSec);
  const [copied, setCopied] = useState(false);
  const [err, setErr] = useState('');
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  useEffect(() => {
    if (!open) return undefined;
    const id = setInterval(() => {
      setLeftSec((prev) => {
        if (prev <= 1) {
          setOpen(false);
          setValue('');
          setCopied(false);
          return timeoutSec;
        }
        return prev - 1;
      });
    }, 1000);
    return () => clearInterval(id);
  }, [open, timeoutSec]);

  useEffect(() => {
    if (!canReveal && open) {
      setOpen(false);
      setValue('');
      setCopied(false);
    }
  }, [canReveal, open]);

  const toggle = async () => {
    setErr('');
    if (open) {
      setOpen(false);
      setValue('');
      setCopied(false);
      return;
    }
    if (!fetchValue) return;
    setLoading(true);
    try {
      const v = await fetchValue();
      if (!mountedRef.current) return;
      if (!v) {
        setErr('未找到已保存的密钥');
        return;
      }
      setValue(String(v));
      setLeftSec(timeoutSec);
      setCopied(false);
      setOpen(true);
    } catch (e) {
      if (mountedRef.current) setErr(e?.message || '读取密钥失败');
    } finally {
      if (mountedRef.current) setLoading(false);
    }
  };

  const onCopy = async () => {
    if (!value) return;
    const ok = await copyPlain(value);
    if (ok && mountedRef.current) {
      setCopied(true);
      setTimeout(() => {
        if (mountedRef.current) setCopied(false);
      }, 1800);
    }
  };

  return (
    <div className="secret-field-block">
      <div className={'secret-input-row' + (multiline ? ' is-multiline' : '')}>
        {children}
        {canReveal && (
          <button
            type="button"
            className="btn btn-sm secret-eye-btn"
            disabled={loading}
            onClick={toggle}
            title={open ? '隐藏密钥' : '查看已保存的密钥'}
            aria-pressed={open}
          >
            {loading ? '…' : open ? '🙈' : '👁'}
          </button>
        )}
      </div>
      {err && <div className="inline-msg bad" style={{ marginTop: 4 }}>❌ {err}</div>}
      {open && (
        <div className={'secret-reveal-box' + (multiline ? ' is-multiline' : '')}>
          {multiline ? (
            <pre className="secret-reveal-pre"><code>{value}</code></pre>
          ) : (
            <code className="secret-reveal-value">{value}</code>
          )}
          <div className="secret-reveal-meta">
            <span className="secret-reveal-timer">{leftSec}s 后隐藏</span>
            <button type="button" className="btn btn-sm" onClick={onCopy}>
              {copied ? '✓ 已复制' : '📋 复制'}
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
