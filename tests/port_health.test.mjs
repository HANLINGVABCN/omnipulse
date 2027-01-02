import test from 'node:test';
import assert from 'node:assert/strict';
import {
  classifyManualPort,
  classifyFirewallPorts,
  detectAnomalousPublicListeners,
  isPortIntervalCovered,
} from '../internal/master/web/js/views/firewall/port_health.js';

test('isPortIntervalCovered handles merged ranges and gaps', () => {
  assert.equal(isPortIntervalCovered(8000, 8010, [[8000, 8005], [8006, 8010]]), true);
  assert.equal(isPortIntervalCovered(8000, 8010, [[8000, 8004], [8006, 8010]]), false);
  assert.equal(isPortIntervalCovered(443, 443, [[443, 443]]), true);
});

test('duplicate manual rule covered by proxy/system auto rules is muted', () => {
  const ports = [
    { proto: 'tcp', port: 27814, action: 'accept', source: 'system', remark: 'SSH' },
    { proto: 'tcp', port: 443, action: 'accept', source: 'proxy', remark: 'vless_reality' },
    { proto: 'udp', port: 443, action: 'accept', source: 'proxy', remark: 'hysteria2' },
    { proto: 'both', port: 443, action: 'accept', source: 'manual', remark: '自动发现: sing-box' },
  ];
  const listening = [
    { proto: 'tcp', port: 443, scope: 'public', ip_family: 'both', process: 'sing-box' },
    { proto: 'udp', port: 443, scope: 'public', ip_family: 'both', process: 'sing-box' },
  ];
  const res = classifyFirewallPorts(ports, listening, { nodeOnline: true });
  assert.deepEqual(res.duplicateIndices, [3]);
  assert.deepEqual(res.mutedIndices, [3]);
  assert.equal(res.statuses[3].isDuplicate, true);
  assert.equal(res.statuses[3].isUnlistened, false);
  assert.match(res.statuses[3].dupLabel, /代理自动/);
});

test('oracle-amd2 46480/both manual + 46480/udp proxy is half-covered hint, NOT muted duplicate', () => {
  const ports = [
    { proto: 'udp', port: 46480, action: 'accept', source: 'proxy', remark: 'tuic' },
    { proto: 'both', port: 46480, action: 'accept', source: 'manual', remark: '自动发现: docker-proxy/sing-box' },
  ];
  const listening = [
    { proto: 'tcp', port: 46480, scope: 'public', ip_family: 'both', process: 'docker-proxy' },
    { proto: 'udp', port: 46480, scope: 'public', ip_family: 'both', process: 'sing-box' },
  ];
  const st = classifyManualPort(ports[1], ports, listening, { nodeOnline: true });
  assert.equal(st.isDuplicate, false);
  assert.equal(st.isUnlistened, false);
  assert.equal(st.isMuted, false);
  assert.match(st.partialHint, /UDP 已重复/);

  // Once narrowed to 46480/tcp, no duplicate, no hint, no mute
  const narrowed = { proto: 'tcp', port: 46480, action: 'accept', source: 'manual', remark: 'mtg-proxy (Telegram)' };
  const st2 = classifyManualPort(narrowed, [ports[0], narrowed], listening, { nodeOnline: true });
  assert.equal(st2.isDuplicate, false);
  assert.equal(st2.isUnlistened, false);
  assert.equal(st2.partialHint, '');
  assert.equal(st2.isMuted, false);
});

test('drop and allow_ips manual rules are NEVER muted', () => {
  const ports = [
    { proto: 'tcp', port: 443, action: 'accept', source: 'proxy', remark: 'vless' },
    { proto: 'tcp', port: 443, action: 'drop', source: 'manual', remark: 'block' },
    { proto: 'tcp', port: 3306, action: 'accept', allow_ips: '1.2.3.4', source: 'manual', remark: 'mysql' },
    { proto: 'tcp', port: 18099, action: 'accept', source: 'manual', remark: 'stale python' },
  ];
  const listening = [
    { proto: 'tcp', port: 443, scope: 'public', ip_family: 'both', process: 'sing-box' },
  ];
  const res = classifyFirewallPorts(ports, listening, { nodeOnline: true });
  assert.equal(res.statuses[1].isMuted, false);
  assert.equal(res.statuses[1].isProtectedStrategy, true);
  assert.equal(res.statuses[2].isMuted, false);
  assert.equal(res.statuses[2].isProtectedStrategy, true);
  assert.equal(res.statuses[3].isUnlistened, true);
  assert.equal(res.statuses[3].isMuted, true);
  assert.deepEqual(res.unlistenedOnlyIndices, [3]);
});

test('unlistened check is skipped when node offline or listening_ports empty', () => {
  const ports = [
    { proto: 'tcp', port: 18099, action: 'accept', source: 'manual', remark: 'old' },
  ];
  assert.equal(classifyManualPort(ports[0], ports, [], { nodeOnline: true }).isUnlistened, false);
  assert.equal(
    classifyManualPort(ports[0], ports, [{ proto: 'tcp', port: 80, scope: 'public', process: 'caddy' }], { nodeOnline: false }).isUnlistened,
    false
  );
});

test('IP family stack coverage requires both ipv4 and ipv6 for dual-stack manual rule', () => {
  const manualDual = { proto: 'tcp', port: 8080, ip_family: '', action: 'accept', source: 'manual' };
  const autoV4Only = { proto: 'tcp', port: 8080, ip_family: 'ipv4', action: 'accept', source: 'site' };
  const autoV6Only = { proto: 'tcp', port: 8080, ip_family: 'ipv6', action: 'accept', source: 'site' };
  assert.equal(classifyManualPort(manualDual, [autoV4Only, manualDual], [], { nodeOnline: false }).isDuplicate, false);
  assert.equal(classifyManualPort(manualDual, [autoV4Only, autoV6Only, manualDual], [], { nodeOnline: false }).isDuplicate, true);
});

test('port range is not marked unlistened if any port in range is listening', () => {
  const rangeRule = { proto: 'udp', port: 34606, port_end: 34613, action: 'accept', source: 'manual' };
  const listening = [{ proto: 'udp', port: 34609, scope: 'public', ip_family: 'both', process: 'tsubasa' }];
  assert.equal(classifyManualPort(rangeRule, [rangeRule], listening, { nodeOnline: true }).isUnlistened, false);
});

test('detectAnomalousPublicListeners flags rpcbind, python3, open 5355, unmanaged sing-box', () => {
  const ports = [
    { proto: 'tcp', port: 443, action: 'accept', source: 'proxy', remark: 'vless' },
    { proto: 'both', port: 5355, action: 'accept', source: 'manual', remark: 'llmnr' },
  ];
  const listening = [
    { proto: 'tcp', port: 443, scope: 'public', process: 'sing-box' },   // managed -> OK
    { proto: 'tcp', port: 14456, scope: 'public', process: 'sing-box' }, // unmanaged -> FLAG
    { proto: 'tcp', port: 111, scope: 'public', process: 'rpcbind' },    // rpcbind -> FLAG
    { proto: 'tcp', port: 18099, scope: 'public', process: 'python3' },  // python3 -> FLAG
    { proto: 'udp', port: 5355, scope: 'public', process: 'systemd-resolve' }, // open 5355 -> FLAG
    { proto: 'tcp', port: 8989, scope: 'local', process: 'python3' },    // loopback -> OK
  ];
  const alerts = detectAnomalousPublicListeners(listening, ports);
  const flaggedPorts = alerts.map((a) => a.port).sort((a, b) => a - b);
  assert.deepEqual(flaggedPorts, [111, 5355, 14456, 18099]);
});
