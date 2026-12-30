// Security audit of a snapshot, and what changed between two of them.
// A check whose data could not be read is reported as not checked, never as passed.
const { isAnywhere } = require('./net');

const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];
const KEY_DAYS = 90;

// `needs`: the resource types the check reads.
const CHECKS = {
  'sg-admin-open': { severity: 'high', category: 'Network exposure', title: 'SSH or RDP open to the internet', needs: ['securitygroup', 'eni'],
    why: 'Remote administration open to everyone is found and attacked within minutes. Critical when something with a public IP uses the group.',
    fix: 'Remove the rule and use Session Manager or a VPN, or limit the source to the addresses of your administrators.' },
  'sg-all-open': { severity: 'high', category: 'Network exposure', title: 'All ports open to the internet', needs: ['securitygroup', 'eni'],
    why: 'Every service on the machine is reachable, including those nobody meant to publish. Critical when something with a public IP uses the group.',
    fix: 'Replace the rule with one for each port that has to be public.' },
  'sg-data-open': { severity: 'high', category: 'Network exposure', title: 'Database or internal service port open to the internet', needs: ['securitygroup', 'eni'],
    why: 'Databases, caches, file shares and cluster APIs are not built to face the internet. Critical when something with a public IP uses the group.',
    fix: 'Allow only the security group of the application that connects.' },
  'sg-other-open': { severity: 'medium', category: 'Network exposure', title: 'Other ports open to the internet', needs: ['securitygroup', 'eni'],
    why: 'Only 80 and 443 are usually meant for everyone.', fix: 'Confirm that the service has to be public. If not, limit the source.' },
  'rds-public': { severity: 'high', category: 'Network exposure', title: 'Database publicly accessible', needs: ['database'],
    why: 'Its name resolves to a public address: only the security group keeps the internet out.', fix: 'Modify the DB instance and set Public access to No.' },
  'bucket-public': { severity: 'critical', category: 'Storage', title: 'S3 bucket with a public policy', needs: ['bucket', 'accountblock'],
    why: 'The bucket policy gives access to everyone, and public access is not blocked.', fix: 'Turn on Block Public Access, or serve the content through CloudFront.' },
  'bucket-no-block': { severity: 'medium', category: 'Storage', title: 'S3 bucket without Block Public Access', needs: ['bucket', 'accountblock'],
    why: 'One wrong policy or ACL makes the bucket public. It is not blocked for the account either.', fix: 'Turn on all four settings of Block Public Access, best for the whole account.' },
  'volume-plain': { severity: 'medium', category: 'Encryption', title: 'EBS volume not encrypted', needs: ['volume'],
    why: 'Its data and snapshots are stored in clear text.', fix: 'Snapshot the volume, copy the snapshot with encryption and create a new volume from it.' },
  'ebs-default-off': { severity: 'low', category: 'Encryption', title: 'EBS encryption by default is off', needs: ['ebsdefault'],
    why: 'New volumes are only encrypted if whoever creates them remembers to.', fix: 'EC2 › Settings › Data protection and security › EBS encryption: Always encrypt, in each region.' },
  'rds-plain': { severity: 'medium', category: 'Encryption', title: 'Database not encrypted', needs: ['database'],
    why: 'Storage, backups and replicas are in clear text.', fix: 'Copy a snapshot with encryption, restore it and move the application over.' },
  'lb-http': { severity: 'medium', category: 'Encryption', title: 'Public load balancer serves plain HTTP', needs: ['loadbalancer'],
    why: 'What is sent can be read and changed on the way.', fix: 'Change the action of the HTTP listener to a redirect to HTTPS.' },
  'root-key': { severity: 'critical', category: 'Identity', title: 'Root user has access keys', needs: ['iamuser'],
    why: 'Root can do everything and no policy limits it.', fix: 'Log in as root and delete the keys. Use roles instead.' },
  'root-mfa': { severity: 'high', category: 'Identity', title: 'Root user has a password but no MFA', needs: ['iamuser'],
    why: 'One leaked password gives the whole account.', fix: 'Add an MFA device to root, or remove its credentials centrally from the organization.' },
  'user-mfa': { severity: 'high', category: 'Identity', title: 'IAM user with console password and no MFA', needs: ['iamuser'],
    why: 'One stolen password is enough to log in.', fix: 'Move people to IAM Identity Center and delete the password, or require MFA.' },
  'key-old': { severity: 'medium', category: 'Identity', title: `Access key older than ${KEY_DAYS} days`, needs: ['iamuser'],
    why: 'The longer a key lives, the more places it was copied to.', fix: 'Replace the key with a role where possible, else rotate it.' },
  'password-policy': { severity: 'low', category: 'Identity', title: 'Weak IAM password policy', needs: ['passwordpolicy', 'iamuser'],
    why: 'IAM users with a console password can use one shorter than 14 characters.', fix: 'IAM › Account settings › Password policy: 14 characters or more, and prevent reuse.' },
  'imds-v1': { severity: 'medium', category: 'Compute', title: 'EC2 instance allows IMDSv1', needs: ['instance'],
    why: 'A request forged through an application on it can steal the credentials of its role.', fix: 'Set the instance metadata options to IMDSv2 required.' },
  'trail-missing': { severity: 'high', category: 'Logging', title: 'No CloudTrail trail for all regions', needs: ['trail'],
    why: 'After an incident there is no complete record of who did what.', fix: 'Create an organization trail for all regions with log file validation.' },
  'guardduty-off': { severity: 'medium', category: 'Logging', title: 'GuardDuty is off', needs: ['detector'],
    why: 'Stolen credentials and compromised machines go unnoticed.', fix: 'Enable GuardDuty for the organization in all regions in use.' },
  'flowlogs-off': { severity: 'medium', category: 'Logging', title: 'VPC in use without flow logs', needs: ['vpc', 'flowlog', 'eni'],
    why: 'There is no record of which connections were made or refused.', fix: 'Create a flow log for the VPC.' },
  'sg-default': { severity: 'medium', category: 'Hygiene', title: 'Default security group in use', needs: ['securitygroup', 'eni'],
    why: 'Whatever is created without choosing a group lands in it, and its members can usually reach each other.', fix: 'Move the resources to their own groups and remove the rules of the default one.' },
  'sg-unused': { severity: 'info', category: 'Hygiene', title: 'Security group not used', needs: ['securitygroup', 'eni'],
    why: 'No network interface or other group uses it. It can still be named in a launch template or in another account.', fix: 'Check those, then delete it.' },
  'eip-unused': { severity: 'info', category: 'Hygiene', title: 'Elastic IP not used', needs: ['eip'],
    why: 'It is paid for and does nothing.', fix: 'Release it, once no DNS record or allow list has it.' },
};

const ADMIN = [22, 3389];
const DATA = [23, 135, 139, 445, 1433, 1521, 2049, 2375, 2379, 3306, 5432, 5439, 5601, 6379, 6443, 9042, 9092, 9200, 10250, 11211, 27017];

const portText = (r) => (r.proto === 'all' ? 'all traffic'
  : r.from === null || r.from === -1 || (r.from === 0 && r.to === 65535) ? `all ${r.proto}`
    : `${r.proto} ${r.from === r.to ? r.from : `${r.from}-${r.to}`}`);
const ruleText = (r) => `${portText(r)} ${r.peer}`;
const hasPort = (r, p) => r.from <= p && r.to >= p;

// The check an inbound rule open to everyone fails, or null.
function openCheck(r) {
  if (!isAnywhere(r.peer) || r.proto.startsWith('icmp')) return null;
  if (r.proto === 'all' || (r.from <= 0 && r.to === 65535)) return 'sg-all-open';
  if (r.proto !== 'tcp' && r.proto !== 'udp') return 'sg-other-open';
  if (ADMIN.some((p) => hasPort(r, p))) return 'sg-admin-open';
  if (DATA.some((p) => hasPort(r, p))) return 'sg-data-open';
  if (r.from === r.to && [80, 443].includes(r.from)) return null;
  return 'sg-other-open';
}

const byType = (snap) => {
  const out = {};
  for (const r of snap.resources) (out[r.type] ||= []).push(r);
  return (type) => out[type] || [];
};

// "<region>" of every failed call by resource type.
function gaps(snap) {
  const out = new Map();
  for (const e of snap.errors) for (const t of e.types) out.set(t, (out.get(t) || new Set()).add(e.region));
  return out;
}

const days = (from, to) => Math.floor((Date.parse(to) - Date.parse(from)) / 86400000);

function audit(snap) {
  const of = byType(snap);
  const missing = gaps(snap);
  const failed = (region, ...types) => types.some((t) => missing.get(t)?.has(region));
  const findings = [];
  const add = (check, r, detail, severity) => findings.push({ check, severity: severity || CHECKS[check].severity, type: r.type, id: r.id, name: r.name, region: r.region, detail });

  const users = new Map(); // security group -> interfaces
  for (const e of of('eni')) for (const g of e.sgs) (users.get(g) || users.set(g, []).get(g)).push(e);
  const mentioned = new Set(of('securitygroup').flatMap((g) => [...g.in, ...g.out].filter((r) => r.peer !== g.id).map((r) => r.peer)));
  for (const g of of('securitygroup')) {
    const enis = users.get(g.id) || [];
    const exposed = enis.filter((e) => e.publicIps.length);
    const unknown = failed(g.region, 'eni');
    const open = {};
    for (const r of g.in) {
      const c = openCheck(r);
      if (c) (open[c] ||= []).push(ruleText(r));
    }
    const use = unknown ? 'what uses it could not be read' : exposed.length ? `used by ${exposed.length} with a public IP (${exposed[0].publicIps[0]})` : enis.length ? `used by ${enis.length}, none with a public IPv4` : 'not used';
    for (const [c, rules] of Object.entries(open)) {
      let sev = CHECKS[c].severity;
      if (!unknown && exposed.length && sev === 'high') sev = 'critical';
      else if (!unknown && !enis.length) sev = 'low';
      add(c, g, `${rules.join(', ')} · ${use}`, sev);
    }
    if (unknown) continue;
    if (g.name === 'default') {
      if (enis.length && (g.in.length || g.out.length)) add('sg-default', g, `${enis.length} interface(s) use it`);
    } else if (!enis.length && !mentioned.has(g.id)) add('sg-unused', g, g.description);
  }

  for (const d of of('database')) {
    if (d.public) add('rds-public', d, `${d.engine}, port ${d.port}`);
    if (!d.encrypted) add('rds-plain', d, d.engine);
  }
  const accountBlocked = of('accountblock')[0]?.blocked;
  if (accountBlocked === false) for (const b of of('bucket')) {
    if (b.publicPolicy && !b.blocked) add('bucket-public', b, b.blocked === null ? 'Its Block Public Access setting could not be read' : 'Anyone can use what the policy allows');
    else if (b.blocked === false) add('bucket-no-block', b, '');
  }
  for (const v of of('volume')) if (!v.encrypted) add('volume-plain', v, `${v.sizeGb} GB${v.attachedTo ? `, attached to ${v.attachedTo}` : ', not attached'}`);
  for (const l of of('loadbalancer')) {
    if (l.public && l.kind === 'application') for (const x of l.listeners) if (x.proto === 'HTTP' && !x.redirect) add('lb-http', l, `Port ${x.port}, no redirect to HTTPS in its default action`);
  }
  for (const i of of('instance')) if (!i.imdsV2) add('imds-v1', i, i.profile ? `Has the role ${i.profile}` : 'Has no role');
  for (const e of of('eip')) if (!e.used) add('eip-unused', e, e.publicIps[0]);

  for (const u of of('iamuser')) {
    if (u.root) {
      if (u.keys.length) add('root-key', u, `${u.keys.length} active`);
      if (u.password && !u.mfa) add('root-mfa', u, '');
      continue;
    }
    if (u.password && !u.mfa) add('user-mfa', u, u.passwordLastUsed ? `Last login ${u.passwordLastUsed.slice(0, 10)}` : 'Never logged in');
    for (const k of u.keys) {
      const age = k.rotated ? days(k.rotated, snap.takenAt) : 0;
      if (age > KEY_DAYS) add('key-old', u, `${age} days old, ${k.lastUsed ? `last used ${k.lastUsed.slice(0, 10)}` : 'never used'}`);
    }
  }
  const pw = of('passwordpolicy')[0];
  if (pw && pw.minLength < 14 && of('iamuser').some((u) => !u.root && u.password)) add('password-policy', pw, pw.set ? `Minimum ${pw.minLength} characters` : 'The AWS default: 8 characters');

  // One finding for the account, with the regions, instead of one for each.
  const account = (name) => ({ type: 'account', id: snap.account.id, name, region: 'global' });
  if (!missing.has('trail') && !of('trail').some((t) => t.multiRegion && t.logging)) add('trail-missing', account('CloudTrail'), of('trail').length ? 'There are trails, but none that logs all regions' : 'There are no trails');
  const used = snap.regions.filter((r) => of('eni').some((e) => e.region === r));
  const noGuard = used.filter((r) => !failed(r, 'detector') && !of('detector').some((d) => d.region === r && d.enabled));
  if (noGuard.length) add('guardduty-off', account('GuardDuty'), `In use, without it: ${noGuard.join(', ')}`);
  const noDefault = of('ebsdefault').filter((e) => !e.encrypted && used.includes(e.region)).map((e) => e.region);
  if (noDefault.length) add('ebs-default-off', account('EBS'), noDefault.join(', '));

  const logged = new Set(of('flowlog').filter((f) => f.status === 'ACTIVE').map((f) => f.resource));
  const busy = new Set(of('eni').map((e) => e.vpc));
  for (const v of of('vpc')) if (busy.has(v.id) && !logged.has(v.id) && !failed(v.region, 'flowlog')) add('flowlogs-off', v, v.cidrs.join(', '));

  findings.sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity) || a.check.localeCompare(b.check) || a.name.localeCompare(b.name));
  const notChecked = Object.entries(CHECKS).flatMap(([check, c]) => {
    const regions = [...new Set(c.needs.flatMap((t) => [...(missing.get(t) || [])]))].sort();
    return regions.length ? [{ check, regions }] : [];
  });
  return { findings, notChecked };
}

// ---------- changes ----------
// The types and fields that matter for security. Lists are compared item by item.
const routeText = (r) => `${r.dest} → ${r.target}`;
const entryText = (e) => `${e.egress ? 'out' : 'in'} #${e.num} ${e.action} ${portText(e)} ${e.cidr}`;
const WATCHED = {
  securitygroup: { in: ruleText, out: ruleText }, nacl: { entries: entryText }, routetable: { routes: routeText, subnets: String },
  vpc: { cidrs: String }, igw: { vpc: null }, peering: { state: null }, tgwattachment: { state: null }, tgw: { state: null }, vgw: { vpc: null }, tgwroutetable: { routes: routeText, attachments: String }, endpoint: {}, prefixlist: { cidrs: String },
  instance: { publicIps: String, sgs: String, profile: null, imdsV2: null }, loadbalancer: { public: null, sgs: String, listeners: (l) => `${l.proto} ${l.port}` },
  database: { public: null, encrypted: null, sgs: String, backupDays: null }, bucket: { blocked: null, publicPolicy: null }, accountblock: { blocked: null },
  iamuser: { password: null, mfa: null, keys: (k) => `access key of ${String(k.rotated).slice(0, 10)}` }, passwordpolicy: { minLength: null, reuse: null },
  trail: { logging: null, multiRegion: null, validation: null }, detector: { enabled: null }, ebsdefault: { encrypted: null },
};
const HIGH = new Set(['iamuser', 'trail', 'detector', 'accountblock', 'peering', 'igw']);

function severityOf(type, change, before, after, details) {
  if (type === 'securitygroup') {
    const had = new Set((before?.in || []).map(ruleText));
    const opened = (after?.in || []).filter((r) => !had.has(ruleText(r))).map(openCheck).filter(Boolean);
    if (opened.some((c) => c !== 'sg-other-open')) return 'critical';
    if (opened.length) return 'high';
    return details.length ? 'medium' : 'low';
  }
  if (type === 'bucket' && after?.publicPolicy && !before?.publicPolicy) return 'critical';
  if (type === 'database' && after?.public && !before?.public) return 'critical';
  if (type === 'instance' && change !== 'changed') return 'info';
  return HIGH.has(type) ? 'high' : 'medium';
}

function changes(before, after) {
  const [lost, blind] = [gaps(before), gaps(after)];
  // Only what both snapshots could see.
  const seen = (snap, missing, r) => (r.region === 'global' || snap.regions.includes(r.region) || ['trail', 'bucket'].includes(r.type))
    && !missing.get(r.type)?.has(['trail', 'bucket'].includes(r.type) ? 'global' : r.region);
  const index = (snap) => new Map(snap.resources.filter((r) => WATCHED[r.type]).map((r) => [`${r.type}|${r.region}|${r.id}`, r]));
  const [a, b] = [index(before), index(after)];
  // Not read before version 2: their first appearance is not a change.
  const news = (r) => before.version < 2 && after.version >= 2 && (['tgw', 'tgwroutetable', 'vgw'].includes(r.type) || (r.type === 'tgwattachment' && (r.kind || 'vpc') !== 'vpc'));
  const out = [];
  for (const key of new Set([...a.keys(), ...b.keys()])) {
    const [x, y] = [a.get(key), b.get(key)];
    const r = y || x;
    if (!seen(before, lost, r) || !seen(after, blind, r) || news(r)) continue;
    const details = [];
    for (const [field, text] of Object.entries(WATCHED[r.type])) {
      if (text) {
        const [old, now] = [x, y].map((s) => new Set((s?.[field] || []).map(text)));
        const added = [...now].filter((t) => !old.has(t));
        const removed = [...old].filter((t) => !now.has(t));
        if (added.length || removed.length) details.push({ field, added, removed });
      } else if (x && y && x[field] !== y[field] && x[field] !== null && y[field] !== null) details.push({ field, added: [String(y[field] ?? '')], removed: [String(x[field] ?? '')] });
    }
    const change = !x ? 'added' : !y ? 'removed' : 'changed';
    if (change === 'changed' && !details.length) continue;
    out.push({ change, severity: severityOf(r.type, change, x, y, details), type: r.type, id: r.id, name: r.name, region: r.region, details });
  }
  return out.sort((p, q) => SEVERITIES.indexOf(p.severity) - SEVERITIES.indexOf(q.severity) || p.name.localeCompare(q.name));
}

module.exports = { SEVERITIES, CHECKS, audit, changes, portText, ruleText, openCheck, gaps };
