import test from 'node:test';
import assert from 'node:assert/strict';

// Lightweight browser global shim for pure logic imports
const store = new Map();
globalThis.localStorage = {
  getItem: (k) => (store.has(k) ? store.get(k) : null),
  setItem: (k, v) => { store.set(k, String(v)); },
  removeItem: (k) => { store.delete(k); },
  clear: () => { store.clear(); },
};

const apiMod = await import('../../internal/master/web/js/api.js');
const capMod = await import('../../internal/master/web/js/capabilities.js');
const shelfStateMod = await import('../../internal/master/web/js/drive-shelf/state.js');
const natMod = await import('../../internal/master/web/js/views/nat_config.js');

test('api.esc escapes all critical HTML characters', () => {
  assert.equal(
    apiMod.esc(`<script>alert("x" & 'y')</script>`),
    '&lt;script&gt;alert(&quot;x&quot; &amp; &#39;y&#39;)&lt;/script&gt;'
  );
  assert.equal(apiMod.esc(null), '');
  assert.equal(apiMod.esc(undefined), '');
  assert.equal(apiMod.esc(42), '42');
});

test('api.fmtBytes formats bytes consistently', () => {
  assert.equal(apiMod.fmtBytes(0), '0 B');
  assert.equal(apiMod.fmtBytes(1024), '1.00 KB');
  assert.equal(apiMod.fmtBytes(1048576), '1.00 MB');
  assert.equal(apiMod.fmtBytes(15 * 1024 * 1024), '15.0 MB');
  assert.equal(apiMod.fmtBytes(1073741824), '1.00 GB');
});

test('capabilities detects platform environments and partitions module nodes', () => {
  assert.equal(capMod.getNodePlatformEnv({ platform_env: 'termux' }), 'termux');
  assert.equal(capMod.getNodePlatformEnv({ sys_metrics: { kernel: '5.15.146.1-microsoft-standard-WSL2' } }), 'wsl');
  assert.equal(capMod.getNodePlatformEnv({ sys_metrics: { os: 'macOS 15.2' } }), 'darwin');
  assert.equal(capMod.getNodePlatformEnv({ sys_metrics: { os: 'Debian GNU/Linux 12' } }), 'linux');

  const part = capMod.partitionNodesForModule([
    { id: 'n1', capabilities: { firewall: true }, module_support: { firewall: { supported: true } } },
    { id: 'n2', capabilities: { firewall: false }, module_support: { firewall: { supported: true } } },
    { id: 'n3', capabilities: { firewall: false }, module_support: { firewall: { supported: false, reason: 'Termux 非 root' } } },
    { id: 'n4', capabilities: { firewall: true }, module_support: { firewall: { supported: false, reason: '无 nftables' } } },
  ], 'firewall');

  assert.equal(part.active.length, 1);
  assert.equal(part.disabledSupported.length, 1);
  assert.equal(part.disabledUnsupported.length, 1);
  assert.equal(part.enabledUnsupported.length, 1);
});

test('drive-shelf state normalizes items/bookmarks and computes transfer progress', () => {
  const items = shelfStateMod.normalizeShelfItems([
    { mount_id: 'm1', mount_name: 'Tokyo', path: '/a/b.txt', size: 120 },
    { mount_id: 'm1', mount_name: 'Tokyo', path: '/a/b.txt', size: 120 }, // duplicate
    { mount_id: '', path: '/bad' }, // invalid
    { mount_id: 'ssh:h1', mount_name: 'SSH:LAX', kind: 'ssh', path: '/etc/nginx/nginx.conf', size: 2048 },
  ]);
  assert.equal(items.length, 2);
  assert.equal(items[0].name, 'b.txt');
  assert.equal(items[1].kind, 'ssh');
  assert.equal(items[1].name, 'nginx.conf');

  assert.equal(shelfStateMod.fmtDuration(45), '45s');
  assert.equal(shelfStateMod.fmtDuration(125), '2m 5s');
  assert.equal(shelfStateMod.jobProgressPct({ status: 'done' }), 100);
  assert.equal(shelfStateMod.jobProgressPct({ status: 'running', bytes_total: 1000, bytes_done: 500 }), 50);
});

test('nat_config normalizes port ranges and formats badges', () => {
  const cfg = natMod.normalizeNatConfig({
    entry_mode: 'custom',
    entry_host: 'tw.example.com',
    rules: [{ external_start: 3570, external_end: 3580, internal_start: 3570, proto: 'both' }],
  });
  assert.equal(cfg.entry_mode, 'custom');
  assert.equal(cfg.entry_host, 'tw.example.com');
  assert.equal(cfg.rules.length, 1);
  const parsed = natMod.parseNatRulesExpr('3570-3580, 4000->8080/tcp');
  assert.equal(parsed.error, '');
  assert.equal(parsed.rules.length, 2);
  const summary = natMod.formatNatBadgeSummary(cfg);
  assert.ok(summary.short.includes('3570') && summary.full.includes('3570'));
});
