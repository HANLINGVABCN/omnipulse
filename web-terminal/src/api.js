export function getAuthToken() {
  try {
    return localStorage.getItem('omnipulse_token') || '';
  } catch {
    return '';
  }
}

export function authHeaders(extra = {}) {
  const h = { 'X-Requested-With': 'OmniPulse-UI', ...extra };
  const tok = getAuthToken();
  if (tok) h.Authorization = 'Bearer ' + tok;
  return h;
}

export function sshApiUrl(path) {
  return '/api/ssh' + (path.startsWith('/') ? path : '/' + path);
}

export async function api(path, method = 'GET', body, options = {}) {
  const timeoutController = options.timeoutMs ? new AbortController() : null;
  const externalSignal = options.signal || null;
  let signal = externalSignal || timeoutController?.signal;
  let combinedController = null;
  let onExternalAbort = null;
  let onTimeoutAbort = null;
  if (timeoutController && externalSignal) {
    combinedController = new AbortController();
    signal = combinedController.signal;
    if (externalSignal.aborted) {
      combinedController.abort(externalSignal.reason);
    } else {
      onExternalAbort = () => combinedController.abort(externalSignal.reason);
      externalSignal.addEventListener('abort', onExternalAbort, { once: true });
    }
    onTimeoutAbort = () => combinedController.abort();
    timeoutController.signal.addEventListener('abort', onTimeoutAbort, { once: true });
  }
  const timer = timeoutController ? setTimeout(() => timeoutController.abort(), options.timeoutMs) : null;
  try {
    const url = sshApiUrl(path);
    const headers = authHeaders(body !== undefined ? { 'Content-Type': 'application/json' } : {});
    const res = await fetch(url, {
      method,
      credentials: 'same-origin',
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
      signal,
    });
    const renewed = (res.headers.get('X-OmniPulse-Session-Token') || '').trim();
    if (renewed) {
      try {
        if (localStorage.getItem('omnipulse_token') !== renewed) {
          localStorage.setItem('omnipulse_token', renewed);
        }
      } catch {}
    }
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      const message = data.error || 'HTTP ' + res.status;
      if (data.storageError) {
        window.dispatchEvent(new CustomEvent('omnipulse-ssh-storage-error', { detail: message }));
      }
      if (res.status === 401 && !options.skipAuthEvent) {
        window.dispatchEvent(new CustomEvent('omnipulse-ssh-auth-required', { detail: data }));
      }
      if (message.includes('服务器身份') || message.includes('服务器指纹')) {
        const hostId = body?.host || new URL(url, location.href).searchParams.get('host');
        window.dispatchEvent(new CustomEvent('omnipulse-ssh-identity', { detail: { hostId } }));
      }
      const err = new Error(message);
      err.status = res.status;
      err.data = data;
      throw err;
    }
    return data;
  } catch (error) {
    if (timeoutController?.signal.aborted && !externalSignal?.aborted) {
      throw new Error('请求超时，请重试；已提交的保存不会自动重复执行');
    }
    throw error;
  } finally {
    if (timer) clearTimeout(timer);
    if (externalSignal && onExternalAbort) {
      externalSignal.removeEventListener('abort', onExternalAbort);
    }
    if (timeoutController && onTimeoutAbort) {
      timeoutController.signal.removeEventListener('abort', onTimeoutAbort);
    }
  }
}
