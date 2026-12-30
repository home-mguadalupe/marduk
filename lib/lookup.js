// Where an IP address or range is in every account.
const { parsed, contains, overlaps, isPrivate, isAnywhere } = require('./net');
const { ruleText, portText, gaps } = require('./audit');

const MAX = 500;
const place = (s, r) => ({ account: s.account, region: r.region, type: r.type, id: r.id, name: r.name });

// ---------- IP lookup ----------
function lookup(snaps, text) {
  const wanted = parsed(String(text || '').trim());
  if (!wanted) throw new Error('Enter an IP address or a range, e.g. 10.20.1.15 or 10.20.0.0/16');
  const q = String(text).trim();
  const holds = (ip) => contains(q, ip);
  const used = [];
  const networks = [];
  const rules = [];
  for (const s of snaps) {
    for (const r of s.resources) {
      const ips = [...(r.ips || []), ...(r.publicIps || [])].filter(holds);
      // An instance's addresses are those of its interfaces, which say more; an EIP in use, too.
      if (ips.length && r.type !== 'instance' && !(r.type === 'eip' && r.used)) used.push({ ...place(s, r), ips, attachedTo: r.attachedTo || '', vpc: r.vpc || '' });
      if (r.type === 'vpc' || r.type === 'subnet') for (const c of r.cidrs) if (overlaps(c, q)) networks.push({ ...place(s, r), cidr: c, vpc: r.vpc || r.id });
      if (r.type === 'prefixlist') for (const c of r.cidrs) if (contains(c, q) && !isAnywhere(c)) rules.push({ ...place(s, r), what: 'entry', text: c });
      if (r.type === 'routetable') for (const x of r.routes) if (x.dest && !isAnywhere(x.dest) && contains(x.dest, q)) rules.push({ ...place(s, r), what: 'route', text: `${x.dest} → ${x.target}` });
      // Rules for everyone match any address and would hide the rest.
      if (r.type === 'securitygroup') for (const dir of ['in', 'out']) for (const x of r[dir]) if (!isAnywhere(x.peer) && contains(x.peer, q)) rules.push({ ...place(s, r), what: dir === 'in' ? 'inbound' : 'outbound', text: ruleText(x), note: x.note });
      if (r.type === 'nacl') for (const x of r.entries) if (!isAnywhere(x.cidr) && contains(x.cidr, q)) rules.push({ ...place(s, r), what: x.egress ? 'outbound' : 'inbound', text: `#${x.num} ${x.action} ${portText(x)} ${x.cidr}` });
    }
  }
  networks.sort((a, b) => parsed(b.cidr).bits - parsed(a.cidr).bits);
  const cut = (l) => ({ total: l.length, items: l.slice(0, MAX) });
  return { query: q, private: isPrivate(q), used: cut(used), networks: cut(networks), rules: cut(rules) };
}

module.exports = { lookup };
