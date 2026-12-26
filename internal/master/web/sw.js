/* OmniPulse Lightweight PWA Service Worker
 * Keeps Edge/Chrome/Safari installability active while staying 100% network-first
 * for dashboard HTML and never intercepting API, WebSocket, embed, or WebDAV traffic.
 */
const CACHE_NAME = 'omnipulse-pwa-v1';
const ICON_ASSETS = [
  '/manifest.webmanifest',
  '/icons/icon-192.png?v=1',
  '/icons/icon-512.png?v=1',
  '/icons/icon-maskable-512.png?v=1',
  '/icons/apple-touch-icon.png?v=1',
];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME)
      .then((cache) => cache.addAll(ICON_ASSETS).catch(() => {}))
      .then(() => self.skipWaiting())
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== CACHE_NAME).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', (event) => {
  const req = event.request;
  if (req.method !== 'GET') return;

  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;

  const p = url.pathname;
  // Never touch API, WebSocket, embed, MCP, download, install, or WebDAV routes
  if (
    p.startsWith('/api/') ||
    p.startsWith('/ws/') ||
    p.startsWith('/embed/') ||
    p.startsWith('/omnipulse-ssh/') ||
    p.startsWith('/dl/') ||
    p.startsWith('/install/') ||
    p.includes('/webdav')
  ) {
    return;
  }

  // Cache-first only for immutable app icons
  if (p.startsWith('/icons/')) {
    event.respondWith(
      caches.match(req).then((hit) => hit || fetch(req).then((res) => {
        if (res && res.ok) {
          const copy = res.clone();
          caches.open(CACHE_NAME).then((c) => c.put(req, copy)).catch(() => {});
        }
        return res;
      }))
    );
    return;
  }

  // Network-first for top-level page navigations so OTA upgrades always load fresh HTML immediately
  if (req.mode === 'navigate') {
    event.respondWith(
      fetch(req).catch(() => new Response(
        '<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>OmniPulse 离线</title><style>body{margin:0;min-height:100vh;display:grid;place-items:center;background:#0b0f17;color:#e5e7eb;font-family:system-ui,-apple-system,sans-serif;text-align:center;padding:24px}.card{max-width:340px;padding:24px;border-radius:14px;background:#141926;border:1px solid rgba(255,255,255,.08)}button{margin-top:16px;padding:9px 18px;border:0;border-radius:8px;background:#f59e0b;color:#0b0f17;font-weight:700;cursor:pointer}</style></head><body><div class="card"><h3 style="margin:0 0 8px">无法连接到 OmniPulse 中枢</h3><p style="margin:0;font-size:13px;color:#9ca3af">当前网络不可达或中枢正在重启，请检查网络后重试。</p><button onclick="location.reload()">重新加载</button></div></body></html>',
        { status: 503, headers: { 'Content-Type': 'text/html; charset=utf-8' } }
      ))
    );
  }
});
