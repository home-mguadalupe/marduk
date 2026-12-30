// The inventory: every resource of the newest snapshots, by section, each with its own columns.
//
// A cell is text, { t, tone } for a state, { t, ref, type } for another resource of the same
// account, or a list of those. The page draws them; what is searched and sorted is their text.
const { ruleText, portText } = require('./audit');
const { isAnywhere } = require('./net');

// The menu of the inventory. The page hides the groups with `extra` until they are chosen.
const GROUPS = [
  { label: 'Compute', types: ['instance', 'eni', 'loadbalancer', 'database'] },
  { label: 'Security', types: ['securitygroup', 'nacl', 'prefixlist'] },
  { label: 'Network', types: ['vpc', 'subnet', 'routetable'] },
  { label: 'Connectivity', types: ['tgw', 'tgwroutetable', 'tgwattachment', 'peering', 'vgw', 'endpoint', 'nat', 'igw', 'eip'] },
  { label: 'Storage, users and logs', extra: true, types: ['bucket', 'volume', 'iamuser', 'trail', 'flowlog', 'detector'] },
];
const TYPES = {
  instance: 'EC2 instances', eni: 'Network interfaces', loadbalancer: 'Load balancers', database: 'RDS databases',
  securitygroup: 'Security groups', nacl: 'Network ACLs', prefixlist: 'Prefix lists', vpc: 'VPCs', subnet: 'Subnets', routetable: 'Route tables',
  tgw: 'Transit gateways', tgwroutetable: 'Transit gateway route tables', tgwattachment: 'Transit gateway attachments', vgw: 'VPN gateways', peering: 'VPC peerings', endpoint: 'VPC endpoints', nat: 'NAT gateways', igw: 'Internet gateways', eip: 'Elastic IPs',
  bucket: 'S3 buckets', volume: 'EBS volumes', iamuser: 'IAM users', trail: 'CloudTrail trails', flowlog: 'Flow logs', detector: 'GuardDuty detectors',
};
// Shown in the menu even when empty, with the reason: only snapshots from version 2 have them.
const ALWAYS = ['tgw', 'tgwroutetable'];
const PAGE = 100;
const REFS = 200; // resources listed for each kind of use

const good = (t) => ({ t, tone: 'good' });
const bad = (t) => ({ t, tone: 'bad' });
const warn = (t) => ({ t, tone: 'warn' });
const yes = (v, a, b) => (v === null || v === undefined ? '' : v ? a : b);
const state = (s) => (['running', 'available', 'active', 'ACTIVE'].includes(s) ? good(s) : ['stopped', 'failed', 'blackhole', 'rejected', 'expired'].includes(s) ? bad(s) : s ? warn(s) : '');

const portsOf = (r) => (r.proto === 'all' ? 'all' : r.from === null || r.from === -1 || (r.from === 0 && r.to === 65535) ? 'all' : r.from === r.to ? String(r.from) : `${r.from}-${r.to}`);

// What each section shows: [column, (resource, index of its account) => cell].
const vpc = ['VPC', (r, x) => x.ref(r.vpc)];
const subnet = ['Subnet', (r, x) => x.ref(r.subnet)];
const subnets = ['Subnets', (r, x) => (r.subnets || []).map(x.ref)];
const sgs = ['Security groups', (r, x) => (r.sgs || []).map(x.ref)];
const ips = ['Private IP', (r) => r.ips];
const publicIps = ['Public IP', (r) => r.publicIps];
const status = ['State', (r) => state(r.state)];
const attached = ['Attached to', (r, x) => x.ref(r.attachedTo)];
const cidrs = ['Range', (r) => r.cidrs];
const COLUMNS = {
  instance: [ips, publicIps, status, vpc, subnet, sgs, ['Size', (r) => r.size]],
  eni: [ips, publicIps, attached, vpc, subnet, sgs, ['Kind', (r) => r.kind]],
  loadbalancer: [['Access', (r) => yes(r.public, warn('internet-facing'), 'internal')], ['Listeners', (r) => r.listeners.map((l) => `${l.proto} ${l.port}`)], ['Kind', (r) => r.kind], vpc, sgs, ['DNS name', (r) => r.dns]],
  database: [['Engine', (r) => r.engine], ['Port', (r) => r.port], ['Access', (r) => yes(r.public, bad('public'), 'private')], ['Encrypted', (r) => yes(r.encrypted, good('yes'), bad('no'))], vpc, sgs, ['Endpoint', (r) => r.dns]],
  securitygroup: [['Open to the internet', (r) => [...new Set(r.in.filter((x) => isAnywhere(x.peer)).map(portText))].map(warn)], ['Rules in', (r) => r.in.length], ['Rules out', (r) => r.out.length],
    ['Interfaces', (r, x) => x.interfaces(r)], vpc, ['Description', (r) => r.description]],
  nacl: [vpc, subnets, ['Rules', (r) => r.entries.length], ['Default', (r) => (r.isDefault ? 'yes' : '')]],
  prefixlist: [['Entries', (r) => r.cidrs.length], ['Owner', (r) => r.owner]],
  vpc: [cidrs, ['Default', (r) => (r.isDefault ? 'yes' : '')]],
  subnet: [cidrs, vpc, ['Zone', (r) => r.az], ['Gives public IPs', (r) => (r.publicIpOnLaunch ? warn('yes') : '')]],
  routetable: [vpc, ['Default route', (r, x) => r.routes.filter((y) => isAnywhere(y.dest)).map((y) => x.ref(y.target))], ['Routes', (r) => r.routes.length], subnets, ['Main', (r) => (r.main ? 'yes' : '')]],
  tgw: [status, ['Owner', (r) => r.owner], ['Description', (r) => r.description]],
  tgwroutetable: [['Transit gateway', (r, x) => x.ref(r.gateway)], ['Routes', (r) => r.routes.length], ['Used by', (r, x) => r.attachments.map(x.ref)]],
  tgwattachment: [status, ['Kind', (r) => r.kind || 'vpc'], ['Attached to', (r, x) => x.ref(r.vpc || r.far)], ['Transit gateway', (r, x) => x.ref(r.gateway)], subnets],
  vgw: [status, vpc],
  peering: [status, ['From', (r, x) => x.far(r.from)], ['To', (r, x) => x.far(r.to)]],
  endpoint: [['Service', (r) => r.service], status, ['Kind', (r) => r.kind], vpc],
  nat: [ips, publicIps, status, vpc, subnet, ['Kind', (r) => r.kind]],
  igw: [vpc],
  eip: [publicIps, ['In use', (r) => yes(r.used, good('yes'), warn('no'))], attached],
  bucket: [['Public access', (r) => yes(r.blocked, good('blocked'), warn('not blocked'))], ['Public policy', (r) => yes(r.publicPolicy, bad('yes'), 'no')]],
  volume: [['Size', (r) => `${r.sizeGb} GB`], ['Encrypted', (r) => yes(r.encrypted, good('yes'), bad('no'))], attached],
  iamuser: [['Password', (r) => yes(r.password, 'yes', '')], ['MFA', (r) => yes(r.mfa, good('yes'), r.password ? bad('no') : 'no')], ['Access keys', (r) => r.keys.length]],
  trail: [['Logging', (r) => yes(r.logging, good('yes'), bad('stopped'))], ['All regions', (r) => yes(r.multiRegion, 'yes', 'no')], ['Organization', (r) => yes(r.organization, 'yes', 'no')]],
  flowlog: [['Resource', (r, x) => x.ref(r.resource)], ['State', (r) => state(r.status)], ['Traffic', (r) => r.traffic]],
  detector: [['On', (r) => yes(r.enabled, good('yes'), bad('no'))]],
};
const NUMBERS = new Set(['Port', 'Rules in', 'Rules out', 'Interfaces', 'Rules', 'Entries', 'Routes', 'Access keys']);
// Only in the details, for what has no column.
const MORE = {
  instance: [['Platform', (r) => r.platform], ['Instance profile', (r) => r.profile], ['IMDSv2 only', (r) => yes(r.imdsV2, good('yes'), warn('no'))]],
  database: [['Backups', (r) => `${r.backupDays} days`]],
};

const list = (cell) => (Array.isArray(cell) ? cell : [cell]).filter((c) => c !== '' && c !== null && c !== undefined);
const textOf = (cell) => list(cell).map((c) => (typeof c === 'object' ? c.t : String(c))).join(', ');
const cellsOf = (r, x) => COLUMNS[r.type].map(([, fn]) => fn(r, x));

// Names and uses inside one snapshot. Built once: a snapshot never changes.
const INDEXES = new WeakMap();
function indexOf(snap) {
  let x = INDEXES.get(snap);
  if (x) return x;
  const byId = new Map(snap.resources.filter((r) => TYPES[r.type]).map((r) => [r.id, r]));
  const used = new Map();
  for (const r of snap.resources) if (r.type === 'eni') for (const g of r.sgs) used.set(g, (used.get(g) || 0) + 1);
  const unread = (type, region) => snap.errors.some((e) => e.types.includes(type) && e.region === region);
  x = {
    ref: (id) => {
      const r = byId.get(id);
      return r ? { t: r.name, ref: id, type: r.type } : id || '';
    },
    // "<account>/<vpc>" of a peering: a link when it is this account's.
    far: (end) => {
      const [account, id] = end.split('/');
      return account === snap.account.id && byId.has(id) ? x.ref(id) : end;
    },
    // How many interfaces have the group; nothing when they could not be read, never 0.
    interfaces: (g) => (unread('eni', g.region) ? '' : used.get(g.id) || 0),
    shown: new Map(), // resource -> { cells, text }
  };
  INDEXES.set(snap, x);
  return x;
}

function shown(snap, r) {
  const x = indexOf(snap);
  let s = x.shown.get(r);
  if (!s) {
    const cells = cellsOf(r, x);
    const refs = cells.flatMap(list).map((c) => c.ref).filter(Boolean);
    const rules = [...(r.in || []), ...(r.out || [])].map((y) => `${ruleText(y)} ${textOf(x.ref(y.peer))} ${y.note}`);
    const rest = [...(r.routes || []).map((y) => `${y.dest} ${y.target}`), ...(r.entries || []).map((y) => `${portText(y)} ${y.cidr}`), ...(r.type === 'prefixlist' ? r.cidrs : [])];
    // The names of the states ("public", "encrypted") are searched together with their column.
    const named = cells.map((c, i) => `${COLUMNS[r.type][i][0]} ${textOf(c)}`);
    s = { cells, text: [r.id, r.name, r.vpc, r.subnet, ...named, ...refs, ...rules, ...rest].filter(Boolean).join(' ').toLowerCase() };
    x.shown.set(r, s);
  }
  return s;
}

const collator = new Intl.Collator('en', { numeric: true, sensitivity: 'base' });
// The columns around those of the section.
const heads = (type) => ['Name', 'Account', ...(type ? COLUMNS[type].map(([h]) => h) : ['Section', 'Details']), 'ID', 'Region'];
function valueOf(type, head, [s, r]) {
  if (head === 'Name') return r.name;
  if (head === 'Account') return s.account.name;
  if (head === 'ID') return r.id;
  if (head === 'Region') return r.region;
  if (type) return textOf(shown(s, r).cells[COLUMNS[type].findIndex(([h]) => h === head)]);
  return head === 'Section' ? TYPES[r.type] : details(s, r);
}
// One line for the list of every section: the first columns that say something.
const details = (s, r) => shown(s, r).cells.map((c, i) => [COLUMNS[r.type][i][0], textOf(c)]).filter(([, t]) => t).slice(0, 3).map(([h, t]) => `${h}: ${t}`).join(' · ');

// Every word of `q` has to be somewhere in the resource, its rules and routes included. Commas
// separate searches: "10.1.2.3, 10.1.2.4" finds what has either. `type` is a section, or empty
// for all but those in `hide`.
function search(snaps, { q = '', type = '', region = '', hide = '', sort = '', dir = '', page = 0 }) {
  const terms = q.toLowerCase().split(',').map((t) => t.split(/\s+/).filter(Boolean)).filter((t) => t.length);
  const section = Object.hasOwn(TYPES, type) ? type : '';
  const hidden = new Set(hide.split(','));
  const counts = {};
  const regions = new Set();
  const present = new Set(); // the sections with something, whatever the search
  let hits = [];
  for (const s of snaps) {
    const where = `${s.account.name} ${s.account.id}`.toLowerCase();
    for (const r of s.resources) {
      if (!TYPES[r.type]) continue;
      regions.add(r.region);
      present.add(r.type);
      if (region && r.region !== region) continue;
      if (terms.length) {
        const { text } = shown(s, r);
        if (!terms.some((words) => words.every((w) => text.includes(w) || where.includes(w) || r.region === w))) continue;
      }
      counts[r.type] = (counts[r.type] || 0) + 1;
      if (section ? r.type === section : !hidden.has(r.type)) hits.push([s, r]);
    }
  }
  const columns = heads(section);
  if (columns.includes(sort)) {
    const way = dir === 'desc' ? -1 : 1;
    // Empty cells go last, whichever the direction.
    hits = hits.map((h) => [valueOf(section, sort, h), h]).sort(([a], [b]) => (a === '') - (b === '') || way * collator.compare(a, b)).map(([, h]) => h);
  } else if (terms.length) {
    // What is named exactly like the search, or has exactly that address, comes first.
    const wanted = new Set(q.toLowerCase().split(',').map((t) => t.trim()));
    const exact = ([, r]) => [r.name, r.id, ...(r.ips || []), ...(r.publicIps || []), ...(r.cidrs || [])].some((v) => wanted.has(String(v).toLowerCase()));
    const first = new Set(hits.filter(exact));
    hits = [...first, ...hits.filter((h) => !first.has(h))];
  }
  const last = Math.max(0, Math.ceil(hits.length / PAGE) - 1);
  const at = Math.min(last, Math.max(0, Math.floor(Number(page)) || 0));
  return {
    groups: GROUPS, types: TYPES, present: [...new Set([...present, ...ALWAYS])], outdated: snaps.filter((s) => s.version < 2).length, counts, regions: [...regions].sort(), total: hits.length, page: at, pageSize: PAGE,
    columns: columns.map((label) => ({ label, n: NUMBERS.has(label) })),
    items: hits.slice(at * PAGE, (at + 1) * PAGE).map(([s, r]) => ({
      id: r.id, type: r.type, name: r.name, region: r.region, account: s.account, cells: section ? shown(s, r).cells : [TYPES[r.type], details(s, r)],
    })),
  };
}

// ---------- one resource ----------
const RULE_HEADS = ['Protocol', 'Port', 'Source', 'Note'];
const collate = (a, b) => collator.compare(a, b);
const KINDS = { vpn: 'VPN', 'direct-connect-gateway': 'Direct Connect', peering: 'Transit gateway peering', connect: 'Connect' };
// What is behind an attachment, with its account: a transit gateway joins the VPCs of many.
function behind(snaps) {
  const vpcs = new Map();
  const attachments = new Map();
  for (const s of snaps) for (const r of s.resources) {
    if (r.type === 'vpc') vpcs.set(r.id, { t: `${r.name} · ${s.account.name}`, ref: r.id, type: 'vpc', account: s.account.id, region: r.region });
    if (r.type === 'tgwattachment' && (!attachments.has(r.id) || r.name !== r.id)) attachments.set(r.id, r);
  }
  return (id, kind, far) => {
    const a = attachments.get(id);
    const k = kind || a?.kind || 'vpc';
    const to = far || a?.vpc || a?.far || '';
    return { attachment: a?.name || id, kind: KINDS[k] || (k === 'vpc' ? 'VPC' : k), to: vpcs.get(to) || (to && a?.owner ? `${to} · account ${a.owner}` : to) };
  };
}

function contents(r, x, snaps) {
  const peer = (y) => (isAnywhere(y.peer) ? warn(y.peer) : x.ref(y.peer));
  const rules = (rows, inbound) => rows.map((y) => [y.proto, portsOf(y), inbound ? peer(y) : x.ref(y.peer), y.note]);
  const entries = (egress) => r.entries.filter((y) => y.egress === egress).map((y) => [y.num > 32766 ? '*' : y.num, y.action === 'allow' ? good('allow') : bad('deny'), y.proto, portsOf(y), y.cidr]);
  const ACL = ['#', 'Action', 'Protocol', 'Port', 'Range'];
  const to = ['Protocol', 'Port', 'Destination', 'Note'];
  switch (r.type) {
    case 'securitygroup': return [{ title: 'Inbound rules', heads: RULE_HEADS, rows: rules(r.in, true) }, { title: 'Outbound rules', heads: to, rows: rules(r.out, false) }];
    case 'nacl': return [{ title: 'Inbound rules', heads: ACL, rows: entries(false) }, { title: 'Outbound rules', heads: ACL, rows: entries(true) }];
    case 'routetable': return [{ title: 'Routes', heads: ['Destination', 'Target', 'State'], rows: r.routes.map((y) => [x.ref(y.dest), x.ref(y.target), state(y.state)]) }];
    case 'tgwroutetable': {
      const find = behind(snaps);
      const routes = [...r.routes].sort((a, b) => collate(a.dest || '', b.dest || ''));
      return [
        { title: 'Routes', heads: ['Destination', 'Goes to', 'Through', 'Type', 'State'], rows: routes.map((y) => {
          const via = y.via.map((v) => find(v.id, v.kind, v.far));
          return [x.ref(y.dest), via.length ? via.map((v) => v.to || v.attachment) : 'dropped', [...new Set(via.map((v) => `${v.kind}: ${v.attachment}`))], y.how, state(y.state)];
        }) },
        { title: 'Who uses this table', heads: ['Attached', 'Through'], rows: r.attachments.map((id) => find(id)).map((v) => [v.to || v.attachment, `${v.kind}: ${v.attachment}`]) },
      ];
    }
    case 'prefixlist': return [{ title: 'Entries', heads: ['Range'], rows: r.cidrs.map((c) => [c]) }];
    default: return [];
  }
}

// How `other` uses the resource `id`, or null.
function use(other, id) {
  if (other.vpc === id || other.subnet === id || other.resource === id || other.attachedTo === id || other.gateway === id) return '';
  if (other.attachments?.includes(id)) return '';
  if (other.sgs?.includes(id) || other.subnets?.includes(id)) return '';
  if ([...(other.in || []), ...(other.out || [])].some((y) => y.peer === id)) return 'in its rules';
  if (other.routes?.some((y) => y.target === id || y.dest === id || y.via?.some((v) => v.id === id))) return 'in its routes';
  if ([other.from, other.to].some((e) => typeof e === 'string' && e.endsWith(`/${id}`))) return '';
  return null;
}

// Everything about one resource: its settings, what is inside it and what uses it.
function item(snap, { type, id, region }, snaps = [snap]) {
  const same = snap.resources.filter((r) => TYPES[r.type] && r.type === type && r.id === id);
  const r = same.find((y) => y.region === region) || same[0];
  if (!r) return null;
  const x = indexOf(snap);
  const users = {};
  for (const other of snap.resources) {
    if (other === r || !TYPES[other.type]) continue;
    const how = use(other, id);
    if (how !== null) (users[other.type] ||= []).push({ t: other.name, ref: other.id, type: other.type, how });
  }
  return {
    id: r.id, type: r.type, kind: TYPES[r.type], name: r.name, region: r.region, account: snap.account, takenAt: snap.takenAt,
    settings: [...COLUMNS[r.type], ...(MORE[r.type] || [])].map(([label, fn]) => [label, fn(r, x)]).filter(([, c]) => list(c).length),
    contents: contents(r, x, snaps),
    usedBy: Object.keys(TYPES).filter((t) => users[t]).map((t) => ({ type: t, label: TYPES[t], total: users[t].length, items: users[t].slice(0, REFS) })),
  };
}

module.exports = { search, item, TYPES, GROUPS };
