import { getAuthToken } from './api.js';

// 全局唯一的原生 SSH 工作台 WebSocket（共享 OmniPulse 同端口 /ws/ssh）
class WS {
  constructor() {
    this.listeners = new Map();
    this.queue = [];
    this.connected = false;
    this.active = false;
    this.sock = null;
    this.retryTimer = null;
  }

  start() {
    if (this.active) return;
    this.active = true;
    this.connect();
  }

  stop() {
    this.active = false;
    this.connected = false;
    clearTimeout(this.retryTimer);
    this.retryTimer = null;
    if (this.sock) {
      const s = this.sock;
      this.sock = null;
      s.onopen = s.onclose = s.onerror = s.onmessage = null;
      try { s.close(); } catch {}
    }
  }

  connect() {
    if (!this.active) return;
    clearTimeout(this.retryTimer);
    this.retryTimer = null;
    if (this.sock && (this.sock.readyState === 0 || this.sock.readyState === 1)) return;
    const proto = location.protocol === 'https:' ? 'wss' : 'ws';
    const tok = getAuthToken();
    const qs = tok ? `?token=${encodeURIComponent(tok)}` : '';
    const sock = new WebSocket(`${proto}://${location.host}/ws/ssh${qs}`);
    this.sock = sock;
    sock.onopen = () => {
      if (this.sock !== sock) return;
      this.connected = true;
      const q = this.queue.splice(0);
      for (const m of q) {
        try {
          if (sock.readyState === 1) sock.send(m);
        } catch {}
      }
      this.emit('_open', {});
    };
    sock.onclose = () => {
      if (this.sock !== sock) return;
      this.sock = null;
      this.connected = false;
      this.emit('_close', {});
      if (this.active) {
        this.retryTimer = setTimeout(() => this.connect(), 2000);
      }
    };
    sock.onerror = () => {};
    sock.onmessage = (e) => {
      if (this.sock !== sock) return;
      try {
        const msg = JSON.parse(e.data);
        this.emit(msg.type, msg);
      } catch {}
    };
  }

  on(type, fn) {
    if (!this.listeners.has(type)) this.listeners.set(type, new Set());
    this.listeners.get(type).add(fn);
    return () => this.listeners.get(type)?.delete(fn);
  }

  emit(type, msg) {
    this.listeners.get(type)?.forEach((fn) => {
      try {
        fn(msg);
      } catch (err) {
        console.error('[ws listener error]', type, err);
      }
    });
  }

  send(obj) {
    const s = JSON.stringify(obj);
    if (this.connected && this.sock && this.sock.readyState === 1) {
      try {
        this.sock.send(s);
        return;
      } catch {}
    }
    if (this.queue.length < 500) this.queue.push(s);
  }
}

export const ws = new WS();
