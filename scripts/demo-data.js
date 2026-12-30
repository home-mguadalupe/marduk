// Made-up accounts: each has a VPC with a web tier and a database, joined by a transit gateway of
// shared-network. A VPN brings the offices, 10.200.0.0/16. Production and the offices do not see
// the development VPCs; shop-uat and payments-dev have a peering.
const REGION = 'us-east-1';
const NAMES = ['shop-prod', 'shop-uat', 'payments-prod', 'payments-dev', 'data-lake', 'shared-network', 'sandbox', 'legacy-hr'];
const rule = (proto, from, to, peer, note = '') => ({ proto, from, to, peer, note });
const HUB = 5; // the account that owns the transit gateway
const DEV = [1, 3, 6];
const attachment = (i) => `tgw-attach-0${String(i + 1).padStart(2, '0')}0`;
const account = (i) => String(111100000000 + i + 1);
const ANY = rule('all', null, null, '0.0.0.0/0');

// What only the owner of the transit gateway sees: the VPN and the route tables.
function hub() {
  const vpn = { type: 'tgwattachment', id: 'tgw-attach-0vpn', name: 'offices-vpn', kind: 'vpn', vpc: '', far: 'vpn-0offices', owner: account(HUB), gateway: 'tgw-0corp', state: 'available', subnets: [] };
  const to = (i) => ({ dest: `10.${20 + i}.0.0/16`, target: attachment(i), state: 'active', how: 'propagated', via: [{ id: attachment(i), kind: 'vpc', far: `vpc-0${String(i + 1).padStart(2, '0')}0` }] });
  const offices = { dest: '10.200.0.0/16', target: vpn.id, state: 'active', how: 'static', via: [{ id: vpn.id, kind: 'vpn', far: vpn.far }] };
  const all = NAMES.map((_, i) => i);
  const prod = all.filter((i) => !DEV.includes(i));
  const rt = (name, attachments, routes) => ({ type: 'tgwroutetable', id: `tgw-rtb-0${name}`, name, gateway: 'tgw-0corp', partial: false, attachments, routes });
  return [vpn, rt('production', prod.map(attachment), [...prod.map(to), offices, { dest: '10.99.0.0/16', target: '', state: 'blackhole', how: 'static', via: [] }]),
    rt('development', DEV.map(attachment), [...DEV.map(to), offices]), rt('offices', [vpn.id], prod.map(to))];
}

function snapshot(i, daysAgo) {
  const name = NAMES[i];
  const n = String(i + 1).padStart(2, '0');
  const id = (k, x = 0) => `${k}-0${n}${x}`;
  const net = `10.${20 + i}`;
  const now = daysAgo === 0;
  const vpc = id('vpc');
  const [pub, priv] = [id('subnet', 1), id('subnet', 2)];
  const prod = name.endsWith('prod');
  const at = new Date(Date.now() - daysAgo * 86400000 - i * 60000).toISOString();
  const old = new Date(Date.now() - 400 * 86400000).toISOString();
  const eni = (x, subnet, ip, sg, inst, publicIp) => ({ type: 'eni', id: id('eni', x), name: inst || 'RDSNetworkInterface', vpc, subnet, kind: 'interface', attachedTo: inst || '', sgs: [sg], ips: [ip], publicIps: publicIp ? [publicIp] : [], pairs: publicIp ? { [ip]: publicIp } : {} });
  const inst = (x, label, subnet, ip, sg, publicIp, imdsV2) => ({ type: 'instance', id: id('i', x), name: label, vpc, subnet, state: 'running', size: 't3.medium', platform: 'Linux/UNIX', ips: [ip], publicIps: publicIp ? [publicIp] : [], sgs: [sg], imdsV2, profile: 'app-role' });
  const web = [rule('tcp', 443, 443, '0.0.0.0/0', 'customers'), rule('tcp', 80, 80, '0.0.0.0/0')];
  if (now && i === 0) web.push(rule('tcp', 22, 22, '0.0.0.0/0', 'temporary, remove'));
  if (i === 6) web.push(rule('all', null, null, '0.0.0.0/0', 'test'));
  const publicIp = `203.0.113.${10 + i}`;
  const entries = (egress) => [{ num: 100, egress, proto: 'all', cidr: '0.0.0.0/0', action: 'allow', from: null, to: null }, { num: 32767, egress, proto: 'all', cidr: '0.0.0.0/0', action: 'deny', from: null, to: null }];
  const peered = i === 1 ? [{ dest: '10.23.0.0/16', target: 'pcx-0uatdev', state: 'active' }] : i === 3 ? [{ dest: '10.21.0.0/16', target: 'pcx-0uatdev', state: 'active' }] : [];
  const resources = [
    { type: 'vpc', id: vpc, name, isDefault: false, cidrs: [`${net}.0.0/16`] },
    { type: 'subnet', id: pub, name: `${name}-public`, vpc, az: `${REGION}a`, publicIpOnLaunch: true, cidrs: [`${net}.1.0/24`] },
    { type: 'subnet', id: priv, name: `${name}-private`, vpc, az: `${REGION}a`, publicIpOnLaunch: false, cidrs: [`${net}.2.0/24`] },
    { type: 'igw', id: id('igw'), name: `${name}-igw`, vpc },
    { type: 'tgwattachment', id: attachment(i), name: `${name}-tgw`, kind: 'vpc', vpc, far: '', owner: account(i), gateway: 'tgw-0corp', state: 'available', subnets: [priv] },
    { type: 'tgw', id: 'tgw-0corp', name: i === HUB ? 'corp' : 'tgw-0corp', owner: account(HUB), state: 'available', description: 'Joins every VPC and the offices', sgReferences: false },
    ...(i === HUB ? hub() : []),
    ...(i === 1 || i === 3 ? [{ type: 'peering', id: 'pcx-0uatdev', name: 'uat-dev', state: 'active', from: `${account(1)}/vpc-0020`, to: `${account(3)}/vpc-0040` }] : []),
    { type: 'routetable', id: id('rtb', 1), name: `${name}-public`, vpc, main: false, subnets: [pub], routes: [{ dest: `${net}.0.0/16`, target: 'local', state: 'active' }, { dest: '10.0.0.0/8', target: 'tgw-0corp', state: 'active' }, { dest: '0.0.0.0/0', target: id('igw'), state: 'active' }, ...peered] },
    { type: 'routetable', id: id('rtb', 2), name: `${name}-private`, vpc, main: true, subnets: [], routes: [{ dest: `${net}.0.0/16`, target: 'local', state: 'active' }, { dest: '10.0.0.0/8', target: 'tgw-0corp', state: 'active' }, ...peered] },
    { type: 'nacl', id: id('acl'), name: `${name}-acl`, vpc, isDefault: true, subnets: [pub, priv], entries: [...entries(false), ...entries(true)] },
    { type: 'securitygroup', id: id('sg', 1), name: `${name}-web`, vpc, description: 'Web servers', in: web, out: [ANY] },
    { type: 'securitygroup', id: id('sg', 2), name: `${name}-db`, vpc, description: 'Database', in: [rule('tcp', 5432, 5432, id('sg', 1), 'from web'), ...(i === 4 ? [rule('tcp', 5432, 5432, '10.0.0.0/8', 'reports')] : [])], out: [ANY] },
    { type: 'securitygroup', id: id('sg', 3), name: `${name}-old`, vpc, description: 'Left from the migration', in: [rule('tcp', 3389, 3389, '198.51.100.0/24')], out: [ANY] },
    eni(1, pub, `${net}.1.10`, id('sg', 1), id('i', 1), publicIp), eni(2, priv, `${net}.2.20`, id('sg', 2), ''),
    inst(1, `${name}-web-1`, pub, `${net}.1.10`, id('sg', 1), publicIp, i % 3 !== 0),
    { type: 'database', id: `${name}-db`, name: `${name}-db`, vpc, engine: 'postgres 16.4', dns: `${name}-db.example.internal`, port: 5432, public: i === 7, encrypted: i !== 7, backupDays: 7, sgs: [id('sg', 2)] },
    { type: 'loadbalancer', id: `app/${name}/1`, name: `${name}-alb`, vpc, kind: 'application', public: true, dns: `${name}.example.com`, sgs: [id('sg', 1)], listeners: [{ proto: 'HTTPS', port: 443, policy: '', redirect: false }, { proto: 'HTTP', port: 80, policy: '', redirect: i !== 3 }] },
    { type: 'volume', id: id('vol', 1), name: `${name}-web-1`, sizeGb: 50, encrypted: prod, attachedTo: id('i', 1) },
    { type: 'ebsdefault', id: REGION, name: 'EBS encryption by default', encrypted: prod },
    { type: 'detector', id: id('gd'), name: 'GuardDuty', enabled: i !== 6 },
    ...(prod ? [{ type: 'flowlog', id: id('fl'), name: 'vpc', resource: vpc, status: 'ACTIVE', traffic: 'ALL' }] : []),
    ...(i === 2 ? [{ type: 'eip', id: id('eipalloc'), name: 'old-vpn', publicIps: ['203.0.113.99'], attachedTo: '', used: false }] : []),
  ].map((r) => ({ ...r, region: REGION }));
  const user = (label, o) => ({ type: 'iamuser', id: `arn:aws:iam::${id(1)}:user/${label}`, name: label, root: false, password: false, passwordLastUsed: null, mfa: false, keys: [], ...o });
  const global = [
    user('root', { root: true, password: true, mfa: i !== 7 }), user('deploy', { keys: [{ rotated: i % 2 ? old : at, lastUsed: at }] }),
    ...(now && i === 2 ? [user('vendor-support', { password: true })] : []),
    { type: 'passwordpolicy', id: 'account', name: 'IAM password policy', set: prod, minLength: prod ? 14 : 0, reuse: 0 },
    { type: 'accountblock', id: 'account', name: 'S3 Block Public Access (account)', blocked: i !== 4 && i !== 7 },
    { type: 'bucket', id: `${name}-assets`, name: `${name}-assets`, blocked: i !== 4, publicPolicy: i === 4, region: REGION },
    { type: 'trail', id: 'arn:aws:cloudtrail:org', name: 'org-trail', region: REGION, multiRegion: true, organization: true, logging: true, validation: true },
  ].map((r) => ({ region: 'global', ...r }));
  const errors = i === 5 ? [{ region: 'global', types: ['iamuser'], error: 'AccessDenied: not authorized to perform iam:GenerateCredentialReport' }] : [];
  return { version: 2, account: { id: account(i), name }, role: 'ReadOnlyAccess', takenAt: at, regions: [REGION], errors, resources: [...global.filter((r) => !errors.some((e) => e.types.includes(r.type))), ...resources] };
}

function demo() {
  const snaps = NAMES.flatMap((_, i) => [snapshot(i, 1), snapshot(i, 0)]);
  const accounts = NAMES.map((name, i) => ({ id: account(i), name, email: `aws-${name}@example.com`, roles: ['AdministratorAccess', 'ReadOnlyAccess'], role: 'ReadOnlyAccess', enabled: true, gone: false }));
  accounts.push({ id: '111100000099', name: 'new-account', email: 'aws-new@example.com', roles: ['AdministratorAccess'], role: null, enabled: true, gone: false });
  return { accounts, snaps };
}

module.exports = { demo };
