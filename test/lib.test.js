const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

process.env.DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'marduk-'));
test.after(() => fs.rmSync(process.env.DATA_DIR, { recursive: true, force: true }));
const { contains, overlaps, parse } = require('../lib/net');
const { audit, changes } = require('../lib/audit');
const { lookup } = require('../lib/lookup');
const { traffic } = require('../lib/traffic');
const { collect, parseCredentialReport, sgRules } = require('../lib/collect');
const { search, item, TYPES, GROUPS } = require('../lib/inventory');
const accounts = require('../lib/accounts');
const snapshots = require('../lib/snapshots');
const { demo } = require('../scripts/demo-data');

const copy = (x) => structuredClone(x);
const { snaps } = demo();
const now = snaps.filter((_, i) => i % 2);
const [shop] = now;
const has = (s, check) => audit(s).findings.filter((f) => f.check === check);
const res = (s, type, name) => s.resources.find((r) => r.type === type && (!name || r.name === name));

test('IP ranges, v4 and v6', () => {
  assert.ok(contains('10.0.0.0/8', '10.255.0.1') && !contains('10.0.0.0/8', '11.0.0.1'));
  assert.ok(contains('0.0.0.0/0', '1.2.3.4') && !contains('0.0.0.0/0', '::1'));
  assert.ok(contains('2001:db8::/32', '2001:db8:1::5') && contains('::ffff:0:0/96', '::ffff:10.0.0.1'));
  assert.ok(overlaps('10.0.0.0/16', '10.0.5.0/24') && !overlaps('10.0.0.0/16', '10.1.0.0/16'));
  for (const bad of ['', 'x', '10.0.0.0/33', '10.0.0/8', '10.0.0.0/', '1.2.3.4/8/8']) assert.equal(parse(bad), null, bad);
});

test('audit: open SSH is critical with a public IP, low when unused', () => {
  assert.equal(has(shop, 'sg-admin-open')[0].severity, 'critical');
  const s = copy(shop);
  s.resources = s.resources.filter((r) => r.type !== 'eni');
  assert.equal(has(s, 'sg-admin-open')[0].severity, 'low');
});

test('audit: what could not be read is not checked, not passed', () => {
  const s = copy(shop);
  s.resources = s.resources.filter((r) => !['trail', 'eni'].includes(r.type));
  s.errors = [{ region: 'global', types: ['trail'], error: 'x' }, { region: 'us-east-1', types: ['eni'], error: 'x' }];
  const a = audit(s);
  assert.equal(a.findings.filter((f) => ['trail-missing', 'sg-unused'].includes(f.check)).length, 0);
  assert.ok(['trail-missing', 'sg-unused'].every((c) => a.notChecked.some((n) => n.check === c)));
  assert.equal(a.findings.find((f) => f.check === 'sg-admin-open').severity, 'high');
});

test('changes: a new open rule is critical; a failed call is not a removal', () => {
  const c = changes(snaps[0], snaps[1]);
  assert.equal(c[0].severity, 'critical');
  assert.deepEqual(c[0].details, [{ field: 'in', added: ['tcp 22 0.0.0.0/0'], removed: [] }]);
  const s = copy(snaps[1]);
  s.resources = s.resources.filter((r) => r.type !== 'iamuser');
  s.errors = [{ region: 'global', types: ['iamuser'], error: 'x' }];
  assert.ok(!changes(snaps[0], s).some((x) => x.type === 'iamuser'));
});

const check = (from, to, port, list = now, proto = 'tcp') => traffic(list, { from, to, port, proto }).paths[0];

test('traffic: inside a VPC, by security group reference', () => {
  assert.equal(check('10.20.1.10', '10.20.2.20', 5432).verdict, 'allowed');
  assert.equal(check('10.20.1.10', '10.20.2.20', 3306).verdict, 'blocked');
});

test('traffic: through a transit gateway needs its route tables', () => {
  const p = check('10.20.1.10', '10.24.2.20', 5432); // the data lake allows 10.0.0.0/8
  assert.equal(p.verdict, 'allowed');
  assert.deepEqual(p.steps.filter((s) => s.what === 'Transit gateway route table').map((s) => [s.way, s.ref.name]), [['there', 'production'], ['back', 'production']]);
  // Without the account that owns it, it is never called allowed.
  const q = check('10.20.1.10', '10.24.2.20', 5432, now.filter((s) => s.account.name !== 'shared-network'));
  assert.equal(q.verdict, 'unknown');
  assert.ok(q.steps.every((s) => s.verdict === 'allowed' || s.soft));
  assert.match(q.steps.find((s) => s.soft).detail, /111100000006/);
  assert.equal(check('10.20.1.10', '10.21.2.20', 5432).verdict, 'blocked');
});

test('traffic: from the internet, and to it', () => {
  assert.equal(check('8.8.8.8', '203.0.113.10', 443).verdict, 'allowed');
  assert.equal(check('8.8.8.8', '203.0.113.11', 22).verdict, 'blocked');
  assert.equal(check('8.8.8.8', '10.20.1.10', 443).verdict, 'blocked'); // a private address from outside
  assert.equal(check('10.20.2.20', '8.8.8.8', 443).verdict, 'blocked'); // no default route
  assert.equal(check('10.20.1.10', '8.8.8.8', 443).verdict, 'allowed');
  assert.equal(traffic(now, { from: '8.8.8.8', to: '9.9.9.9', port: 1 }).total, 0);
});

test('traffic: network ACLs apply in order, replies included', () => {
  const s = copy(shop);
  const acl = res(s, 'nacl');
  acl.entries.unshift({ num: 50, egress: false, proto: 'tcp', cidr: '10.20.1.0/24', action: 'deny', from: 5432, to: 5432 });
  assert.equal(check('10.20.1.10', '10.20.2.20', 5432, [s]).verdict, 'blocked');
  acl.entries[0] = { num: 50, egress: true, proto: 'tcp', cidr: '0.0.0.0/0', action: 'deny', from: 1024, to: 65535 };
  assert.equal(check('8.8.8.8', '203.0.113.10', 443, [s]).verdict, 'blocked');
  acl.entries[0] = { num: 50, egress: true, proto: 'tcp', cidr: '0.0.0.0/0', action: 'deny', from: 1024, to: 2000 };
  assert.equal(check('8.8.8.8', '203.0.113.10', 443, [s]).verdict, 'unknown');
});

test('traffic: a missing security group is unknown, not blocked', () => {
  const s = copy(shop);
  s.resources = s.resources.filter((r) => r.type !== 'securitygroup');
  assert.equal(check('10.20.1.10', '10.20.2.20', 5432, [s]).verdict, 'unknown');
});

test('traffic: an interface without security groups is not filtered by them', () => {
  const s = copy(shop);
  s.resources.find((r) => r.type === 'eni' && r.ips[0] === '10.20.2.20').sgs = [];
  assert.equal(check('10.20.1.10', '10.20.2.20', 3306, [s]).verdict, 'allowed');
});

test('traffic: refuses what makes no sense', () => {
  for (const q of [{ from: 'x', to: '1.1.1.1', port: 1 }, { from: '1.1.1.1', to: '1.1.1.1', port: 1 }, { from: '1.1.1.1', to: '::1', port: 1 }, { from: '1.1.1.1', to: '2.2.2.2', port: 0 }, { from: '10.20.0.0/16', to: '10.20.0.0/16', port: 1 }]) assert.throws(() => traffic(now, q));
});

test('traffic: a range in AWS is checked address by address', () => {
  const ips = now.flatMap((s) => s.resources.filter((r) => r.type === 'eni').flatMap((r) => r.ips)).filter((ip) => contains('10.20.0.0/16', ip));
  assert.ok(ips.length > 1);
  const sum = (r) => r.counts.allowed + r.counts.blocked + r.counts.unknown;
  // From the offices, a range too.
  const r = traffic(now, { from: '10.200.5.0/24', to: '10.20.0.0/16', port: 443 });
  assert.equal(sum(r), ips.length);
  assert.equal(r.paths.reduce((n, p) => n + p.same.count, 0), ips.length);
  for (const p of r.paths) for (const ip of p.same.to) assert.equal(p.verdict, check('10.200.5.0/24', ip, 443).verdict, ip);
  // As the source, and without an address to itself.
  const s = traffic(now, { from: '10.20.0.0/16', to: '10.20.2.20', port: 5432 });
  assert.equal(sum(s), ips.length - 1);
  for (const p of s.paths) for (const ip of p.same.from) assert.equal(p.verdict, check(ip, '10.20.2.20', 5432).verdict, ip);
  // The same twice over is shown once.
  const list = copy(now);
  const eni = list[0].resources.find((x) => x.type === 'eni' && x.ips.includes('10.20.2.20'));
  list[0].resources.push({ ...eni, id: 'eni-twin', ips: ['10.20.2.21'], publicIps: [], pairs: {} });
  const t = traffic(list, { from: '10.20.1.10', to: '10.20.2.20/31', port: 5432 });
  assert.deepEqual([t.total, t.paths[0].same.to], [1, ['10.20.2.20', '10.20.2.21']]);
  // Too many are refused, not cut short.
  eni.ips = Array.from({ length: 1001 }, (_, i) => `10.20.${100 + (i >> 8)}.${i & 255}`);
  assert.throws(() => traffic(list, { from: '10.200.5.10', to: '10.20.0.0/16', port: 443 }), /smaller range/);
  assert.equal(traffic(now, { from: '1.1.1.0/24', to: '2.2.2.0/24', port: 1 }).total, 0);
});

const why = (p) => p.steps.filter((s) => s.verdict === 'blocked').map((s) => `${s.way} ${s.what}: ${s.detail}`);

test('traffic: from the offices, through the VPN and the transit gateway', () => {
  const p = check('10.200.5.0/24', '10.20.1.10', 443);
  assert.equal(p.verdict, 'allowed');
  assert.equal(p.src.kind, 'onprem');
  assert.deepEqual(p.hops.map((h) => h.kind), ['On premises', 'VPN', 'Transit gateway', 'VPC']);
  const sg = p.steps.find((s) => s.what === 'Security groups').groups[0];
  assert.deepEqual([sg.name, sg.result, sg.rules[0].text], ['shop-prod-web', 'allowed', 'tcp 443 0.0.0.0/0']);
  // Its security group is the only thing in the way.
  assert.deepEqual(why(check('10.200.5.10', '10.20.2.20', 5432)).length, 1);
  assert.match(why(check('10.200.5.10', '10.20.2.20', 5432))[0], /^there Security groups/);
  // The offices' route table has no route to the development VPCs, though they have one back.
  assert.deepEqual(why(check('10.200.5.10', '10.23.1.10', 443)), ['there Transit gateway route table: offices has no route to 10.23.1.10']);
  // And from AWS to the offices.
  assert.equal(check('10.20.1.10', '10.200.5.10', 443).verdict, 'allowed');
  assert.deepEqual(check('10.20.1.10', '10.200.5.10', 443).hops.map((h) => h.kind), ['VPC', 'Transit gateway', 'VPN', 'On premises']);
});

test('traffic: parallel ways to the offices, by VPN and Direct Connect', () => {
  assert.deepEqual(check('10.200.5.10', '10.20.1.10', 443).ways, []);
  const list = copy(now);
  const hub = list.find((s) => s.account.name === 'shared-network').resources;
  const base = { type: 'tgwattachment', gateway: 'tgw-0dx', state: 'available', region: 'us-east-1', subnets: [], owner: '' };
  const [vpc] = list[0].resources.filter((r) => r.type === 'vpc');
  hub.push({ ...base, id: 'a-dx', name: 'dx', kind: 'direct-connect-gateway', vpc: '', far: 'dxgw' }, { ...base, id: 'a-shop', name: 'shop-dx', kind: 'vpc', vpc: vpc.id, far: '' });
  const table = { type: 'tgwroutetable', id: 'rt-dx', name: 'direct', gateway: 'tgw-0dx', region: 'us-east-1', partial: false, attachments: ['a-dx', 'a-shop'],
    routes: [{ dest: '10.0.0.0/8', target: 'a-dx', state: 'active', how: 'propagated', via: [{ id: 'a-dx', kind: 'direct-connect-gateway', far: 'dxgw' }] }] };
  hub.push(table);
  // The VPC is missing in the other one: what comes in by it does not arrive.
  let p = check('10.200.5.10', '10.20.1.10', 443, list);
  assert.deepEqual(p.ways.map((v) => [v.name, v.used, v.verdict]), [['offices-vpn', true, 'allowed'], ['dx', false, 'blocked']]);
  table.routes.push({ dest: '10.20.0.0/16', target: 'a-shop', state: 'active', how: 'propagated', via: [{ id: 'a-shop', kind: 'vpc', far: vpc.id }] });
  p = check('10.200.5.10', '10.20.1.10', 443, list);
  assert.deepEqual(p.ways.map((v) => v.verdict), ['allowed', 'allowed']);
  assert.equal(check('10.20.1.10', '10.200.5.10', 443, list).ways.length, 2);
});

test('traffic: a part of an office range is not certain', () => {
  const list = copy(now);
  const sg = list[0].resources.find((r) => r.name === 'shop-prod-db');
  sg.in.push({ proto: 'tcp', from: 5432, to: 5432, peer: '10.200.5.10/32', note: '' });
  assert.equal(check('10.200.5.10', '10.20.2.20', 5432, list).verdict, 'allowed');
  assert.equal(check('10.200.5.0/24', '10.20.2.20', 5432, list).verdict, 'unknown');
  assert.equal(check('10.200.6.0/24', '10.20.2.20', 5432, list).verdict, 'blocked');
  const rtb = res(list[0], 'routetable', 'shop-prod-private');
  rtb.routes.push({ dest: '10.200.5.10/32', target: 'tgw-0corp', state: 'blackhole' });
  assert.equal(check('10.200.5.10', '10.20.2.20', 5432, list).verdict, 'blocked');
});

test('traffic: transit gateway associations, blackholes, zones and firewalls', () => {
  const change = (fn) => { const list = copy(now); fn((name) => list.flatMap((s) => s.resources).filter((r) => r.name === name), list); return check('10.200.5.10', '10.20.1.10', 443, list); };
  assert.match(why(change((r) => { r('offices')[0].attachments = []; }))[0], /not associated/);
  assert.match(why(change((r) => { Object.assign(r('offices')[0].routes[0], { state: 'blackhole', via: [], target: '' }); }))[0], /blackhole/);
  assert.match(why(change((r) => { r('shop-prod-tgw')[0].state = 'modifying'; }))[0], /not available/);
  const zone = change((r) => { r('shop-prod-private').find((x) => x.type === 'subnet').az = 'us-east-1b'; });
  assert.match(why(zone)[0], /no subnet in us-east-1a/);
  // The offices are sent to the VPC of a firewall, which sends them on.
  const firewall = change((r, list) => {
    const hub = list.find((s) => s.account.name === 'shared-network');
    r('offices')[0].routes[0].via = [{ id: 'tgw-attach-0fw', kind: 'vpc', far: 'vpc-0fw' }];
    hub.resources.push({ ...r('production')[0], id: 'tgw-rtb-0fw', name: 'inspected', attachments: ['tgw-attach-0fw'] });
  });
  assert.equal(firewall.verdict, 'unknown');
  assert.ok(firewall.steps.every((s) => s.verdict === 'allowed' || s.soft));
  // A gateway whose role cannot read the route tables: unknown, not blocked.
  const blind = change((r, list) => {
    const hub = list.find((s) => s.account.name === 'shared-network');
    hub.resources = hub.resources.filter((x) => x.type !== 'tgwroutetable');
    hub.errors.push({ region: 'us-east-1', types: ['tgwroutetable'], error: 'x' });
  });
  assert.equal(blind.verdict, 'unknown');
  // Snapshots from before the route tables were read name the owner, and what to do.
  const old = change((r, list) => {
    for (const s of list) { s.version = 1; s.resources = s.resources.filter((x) => !['tgw', 'tgwroutetable'].includes(x.type)); }
    const hub = list.find((s) => s.account.name === 'shared-network');
    hub.resources.push({ ...r('shop-prod-tgw')[0] });
    hub.errors.push({ region: 'eu-west-1', types: ['tgwroutetable', 'vpc'], error: 'denied' });
  });
  assert.match(old.steps.find((s) => s.soft).detail, /shared-network \(111100000006\), taken before/);
});

test('traffic: peerings, which carry nothing further', () => {
  const p = check('10.21.1.10', '10.23.1.10', 443);
  assert.equal(p.verdict, 'allowed');
  assert.ok(p.hops.some((h) => h.kind === 'VPC peering'));
  const list = copy(now);
  for (const s of list) for (const r of s.resources) if (r.type === 'peering') r.state = 'pending-acceptance';
  assert.match(why(check('10.21.1.10', '10.23.1.10', 443, list))[0], /pending-acceptance/);
  const far = copy(now);
  res(far[1], 'routetable', 'shop-uat-public').routes.push({ dest: '10.200.0.0/16', target: 'pcx-0uatdev', state: 'active' });
  assert.match(why(check('10.21.1.10', '10.200.5.10', 443, far)).join(), /does not carry traffic any further/);
});

test('traffic: a VPN gateway of the VPC itself', () => {
  const s = copy(shop);
  res(s, 'routetable', 'shop-prod-public').routes.push({ dest: '192.168.0.0/16', target: 'vgw-1', state: 'active' });
  s.resources.push({ type: 'vgw', id: 'vgw-1', name: 'old-vpn', state: 'available', vpc: res(s, 'vpc').id, region: 'us-east-1' });
  const p = check('192.168.1.0/24', '10.20.1.10', 443, [s]);
  assert.equal(p.verdict, 'allowed');
  assert.deepEqual(p.hops.map((h) => h.kind), ['On premises', 'VPN gateway', 'VPC']);
  s.resources.at(-1).vpc = '';
  assert.equal(check('192.168.1.0/24', '10.20.1.10', 443, [s]).verdict, 'blocked');
});

test('IP lookup and inventory search', () => {
  const r = lookup(now, '10.20.1.10');
  assert.equal(r.used.items[0].type, 'eni');
  assert.deepEqual(r.networks.items.map((n) => n.type), ['subnet', 'vpc']);
  assert.ok(r.rules.items.some((x) => x.text === 'tcp 5432 10.0.0.0/8'));
  assert.throws(() => lookup(now, 'nope'));
  assert.equal(search(now, { q: 'shop-prod-web', type: 'instance' }).total, 1);
  assert.ok(search(now, { q: '3389 198.51.100.0/24' }).counts.securitygroup > 0);
});

test('inventory: sections, order and several searches', () => {
  assert.deepEqual(GROUPS.flatMap((g) => g.types).sort(), Object.keys(TYPES).sort());
  // Names of what a resource refers to are found and shown.
  const eni = search(now, { q: 'shop-prod-web-1', type: 'eni' });
  assert.equal(eni.items[0].cells[2].t, 'shop-prod-web-1');
  assert.equal(eni.columns.length, eni.items[0].cells.length + 4);
  assert.equal(search(now, { q: '10.20.1.10, 10.21.1.10', type: 'instance' }).total, 2);
  const ips = (dir) => search(now, { type: 'instance', sort: 'Private IP', dir }).items.map((x) => x.cells[0][0]);
  assert.equal(ips('')[0], '10.20.1.10');
  assert.deepEqual(ips('desc'), ips('').reverse());
  // Empty cells stay last both ways.
  for (const dir of ['', 'desc']) assert.notEqual(search(now, { type: 'eni', sort: 'Public IP', dir }).items[0].cells[1].length, 0);
  assert.ok(!eni.present.includes('nat') && eni.present.includes('bucket'));
  const all = search(now, { hide: 'bucket,iamuser' });
  assert.ok(all.counts.bucket > 0);
  assert.ok(search(now, { hide: 'bucket' }).total > all.total);
  assert.equal(search(now, { type: 'instance', region: 'eu-west-1' }).total, 0);
  assert.equal(search(now, { type: 'instance', page: 99 }).page, 0);
  for (const type of Object.keys(TYPES)) search(now, { type, sort: 'Name' });
});

test('inventory: one resource with its rules and what uses it', () => {
  const web = res(shop, 'securitygroup', 'shop-prod-web');
  const r = item(shop, { type: 'securitygroup', id: web.id, region: web.region });
  assert.equal(r.contents[0].rows.length, web.in.length);
  assert.deepEqual(r.usedBy.map((u) => u.type), ['instance', 'eni', 'loadbalancer', 'securitygroup']);
  assert.equal(r.usedBy.at(-1).items[0].how, 'in its rules');
  assert.equal(item(shop, { type: 'securitygroup', id: 'sg-nope' }), null);
  assert.equal(item(shop, { type: 'passwordpolicy', id: 'account' }), null);
  // A transit gateway table says which VPC and account each route goes to.
  const hub = now.find((s) => s.account.name === 'shared-network');
  const [routes, users] = item(hub, { type: 'tgwroutetable', id: 'tgw-rtb-0production' }, now).contents;
  const to = (dest) => routes.rows.find((y) => y[0] === dest)[1];
  assert.deepEqual([to('10.20.0.0/16')[0].t, to('10.20.0.0/16')[0].account, to('10.99.0.0/16')], ['shop-prod · shop-prod', shop.account.id, 'dropped']);
  assert.ok(users.rows.some((y) => y[0].t === 'shop-prod · shop-prod'));
  assert.deepEqual([search([shop], { type: 'tgwroutetable' }).present.includes('tgwroutetable'), search([{ ...shop, version: 1 }], {}).outdated], [true, 1]);
  // Interfaces that could not be read are not "0 interfaces".
  const s = copy(shop);
  s.errors.push({ region: web.region, types: ['eni'], error: 'AccessDenied' });
  assert.equal(search([s], { type: 'securitygroup' }).items[0].cells[3], '');
  for (const y of shop.resources) if (TYPES[y.type]) assert.ok(item(shop, y));
});

test('roles: only read-only names are chosen without asking', () => {
  assert.equal(accounts.readRole(['AdministratorAccess', 'AWSReadOnlyAccess']), 'AWSReadOnlyAccess');
  assert.equal(accounts.readRole(['AdministratorAccess', 'PowerUserAccess', 'NetworkAdmin']), null);
  accounts.sync([{ id: '111111111111', name: 'a', email: '', roles: ['Admin', 'ReadOnlyAccess'] }, { id: '222222222222', name: 'b', email: '', roles: ['Admin'] }]);
  assert.equal(accounts.update(['111111111111', '222222222222'], { role: 'ReadOnlyAccess' }), 1);
  accounts.sync([{ id: '111111111111', name: 'a', email: '', roles: null }]);
  assert.equal(accounts.get('111111111111').role, 'ReadOnlyAccess');
  assert.equal(accounts.get('222222222222').gone, true);
});

test('snapshots: saved, listed and compared', () => {
  for (const s of snaps.slice(0, 2)) snapshots.save(s);
  const id = shop.account.id;
  assert.equal(snapshots.list(id).length, 2);
  assert.equal(snapshots.latest(id).snap.takenAt, shop.takenAt);
  assert.equal(snapshots.history(id, 0)[0].changes[0].severity, 'critical');
  assert.equal(snapshots.filePath(id, '../../users.json'), null);
});

test('collect: maps AWS answers and records the calls that fail', async () => {
  const denied = Object.assign(new Error('no'), { name: 'AccessDenied' });
  const answers = {
    DescribeRegionsCommand: { Regions: [{ RegionName: 'us-east-1' }] },
    DescribeSecurityGroupsCommand: { SecurityGroups: [{ GroupId: 'sg-1', GroupName: 'web', VpcId: 'vpc-1', IpPermissions: [{ IpProtocol: 'tcp', FromPort: 22, ToPort: 22, IpRanges: [{ CidrIp: '0.0.0.0/0' }] }], IpPermissionsEgress: [{ IpProtocol: '-1', IpRanges: [{ CidrIp: '0.0.0.0/0' }] }] }] },
    DescribeNetworkAclsCommand: { NetworkAcls: [{ NetworkAclId: 'acl-1', VpcId: 'vpc-1', Associations: [], Entries: [{ RuleNumber: 100, Protocol: '6', RuleAction: 'allow', Egress: false, CidrBlock: '0.0.0.0/0', PortRange: { From: 443, To: 443 } }] }] },
    DescribeTransitGatewayRouteTablesCommand: { TransitGatewayRouteTables: [{ TransitGatewayRouteTableId: 'tgw-rtb-1', TransitGatewayId: 'tgw-1', State: 'available' }] },
    GetTransitGatewayRouteTableAssociationsCommand: { Associations: [{ TransitGatewayAttachmentId: 'a-1', State: 'associated' }, { TransitGatewayAttachmentId: 'a-2', State: 'disassociating' }] },
    SearchTransitGatewayRoutesCommand: { Routes: [{ DestinationCidrBlock: '10.200.0.0/16', State: 'active', Type: 'static', TransitGatewayAttachments: [{ TransitGatewayAttachmentId: 'a-1', ResourceType: 'vpn', ResourceId: 'vpn-1' }] }] },
    DescribeTransitGatewayAttachmentsCommand: { TransitGatewayAttachments: [{ TransitGatewayAttachmentId: 'a-1', TransitGatewayId: 'tgw-1', ResourceType: 'vpn', ResourceId: 'vpn-1', State: 'available' }] },
    GetEbsEncryptionByDefaultCommand: { EbsEncryptionByDefault: true },
  };
  const calls = [];
  const client = { send: async (c) => {
    const n = c.constructor.name;
    calls.push(n);
    if (n === 'DescribeInstancesCommand') throw denied;
    return n === 'GetCredentialReportCommand' ? { Content: Buffer.from('user,arn\n') } : n === 'GenerateCredentialReportCommand' ? { State: 'COMPLETE' } : answers[n] || {};
  } };
  const clients = () => Object.fromEntries([...['ec2', 'elb', 'rds', 'guardduty', 'iam', 's3', 's3control', 'trail'].map((k) => [k, client]), ['close', () => {}]]);
  const s = await collect({ account: { id: '111111111111', name: 'a' }, role: 'ReadOnlyAccess', credentials: async () => ({}), clients });
  assert.deepEqual(res(s, 'securitygroup').in, [{ proto: 'tcp', from: 22, to: 22, peer: '0.0.0.0/0', note: '' }]);
  assert.equal(res(s, 'nacl').entries[0].proto, 'tcp');
  assert.deepEqual([res(s, 'tgwroutetable').attachments, res(s, 'tgwroutetable').routes[0].via], [['a-1'], [{ id: 'a-1', kind: 'vpn', far: 'vpn-1' }]]);
  assert.deepEqual([res(s, 'tgwattachment').kind, res(s, 'tgwattachment').vpc], ['vpn', '']);
  assert.deepEqual(s.errors.map((e) => e.types), [['instance']]);
  assert.ok(audit(s).findings.some((f) => f.check === 'sg-admin-open'));
  for (const n of calls) assert.match(n, /^(Describe|List|Get|Search|GenerateCredentialReport)/, 'only reads');
});

test('credential report and rules', () => {
  const [root, bob] = parseCredentialReport('user,arn,password_enabled,password_last_used,mfa_active,access_key_1_active,access_key_1_last_rotated,access_key_1_last_used_date,access_key_2_active\n'
    + '<root_account>,arn:root,not_supported,no_information,true,false,N/A,N/A,false\nbob,arn:bob,true,2026-01-02T00:00:00+00:00,false,true,2025-01-01T00:00:00+00:00,N/A,false\n');
  assert.ok(root.root && root.mfa && !root.keys.length);
  assert.deepEqual([bob.password, bob.mfa, bob.keys], [true, false, [{ rotated: '2025-01-01T00:00:00+00:00', lastUsed: null }]]);
  assert.equal(sgRules([{ IpProtocol: 'tcp', FromPort: 1, ToPort: 2, UserIdGroupPairs: [{ GroupId: 'sg-2' }], Ipv6Ranges: [{ CidrIpv6: '::/0' }] }]).length, 2);
});

test('the master key is read from its old variable name too', () => {
  const { execFileSync } = require('node:child_process');
  const key = Buffer.alloc(32, 7).toString('base64');
  const other = Buffer.alloc(32, 9).toString('base64');
  const read = (env) => execFileSync(process.execPath, ['-e', "process.stdout.write(require('./lib/secrets').getMasterKey().toString('base64'))"],
    { cwd: path.join(__dirname, '..'), env: { PATH: process.env.PATH, DATA_DIR: process.env.DATA_DIR, ...env } }).toString();
  assert.equal(read({ RAVELIN_MASTER_KEY: key }), key);
  assert.equal(read({ MARDUK_MASTER_KEY: other, RAVELIN_MASTER_KEY: key }), other);
});
