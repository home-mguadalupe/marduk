// Whether one address reaches another, worked out from the snapshots: security groups, network
// ACLs, route tables, peerings and transit gateways, there and back. One end may be outside AWS:
// an address or a whole range on premises, or on the internet. A range in AWS is checked address by
// address, for those that a network interface has.
const { parsed, contains, overlaps, isPrivate, isAnywhere } = require('./net');
const { ruleText, portText, gaps } = require('./audit');

const YES = 'allowed';
const NO = 'blocked';
const MAYBE = 'unknown';
const SHOWN = 100; // routes or rules sent with a step
const MOST = 1000; // combinations of addresses worked out for a range
const KIND = { vpn: 'VPN', 'direct-connect-gateway': 'Direct Connect', connect: 'Connect (SD-WAN)', 'client-vpn': 'Client VPN', 'vpn-concentrator': 'VPN' };
const isPeering = (kind) => kind === 'peering' || kind === 'tgw-peering';

const refTo = (s, r) => ({ type: r.type, id: r.id, name: r.name, region: r.region, account: s.account });
const named = (r) => (r.name && r.name !== r.id ? `${r.name} (${r.id})` : r.id);

function world(snaps) {
  const by = new Map();
  const tgws = new Map(); // id -> { s, r }, as its owner sees it when it can
  const attachments = new Map(); // "<gateway>|<id>" -> { s, r }: a peering is in two gateways
  const tables = new Map(); // gateway -> [{ s, r }]
  for (const s of snaps) for (const r of s.resources) {
    by.set(r.id, { s, r });
    if (r.type === 'tgw' && (!tgws.has(r.id) || r.owner === s.account.id)) tgws.set(r.id, { s, r });
    if (r.type === 'tgwattachment') {
      const key = `${r.gateway}|${r.id}`;
      const known = attachments.get(key);
      // The account of the VPC and that of the gateway both see it, each with its own name for it.
      if (!known || (!known.r.subnets?.length && r.subnets?.length) || (known.r.name === r.id && r.name !== r.id)) attachments.set(key, { s, r });
    }
    if (r.type === 'tgwroutetable') (tables.get(r.gateway) || tables.set(r.gateway, []).get(r.gateway)).push({ s, r });
  }
  return { snaps, tgws, attachments, tables, get: (id) => by.get(id)?.r, at: (id) => by.get(id) };
}

function find(w, ip) {
  const out = [];
  for (const s of w.snaps) for (const r of s.resources) {
    if (r.type !== 'eni') continue;
    const pub = r.publicIps.includes(ip);
    if (!pub && !r.ips.includes(ip)) continue;
    const own = pub ? Object.keys(r.pairs).find((k) => r.pairs[k] === ip) || r.ips[0] : ip;
    out.push({ s, eni: r, ip: own, viaPublic: pub, publicIp: pub ? ip : r.pairs[own] || null });
  }
  return out;
}

// Every private address of the range that an interface has.
function findIn(w, range) {
  const out = [];
  for (const s of w.snaps) for (const r of s.resources) {
    if (r.type !== 'eni') continue;
    for (const ip of r.ips) if (contains(range, ip)) out.push({ s, eni: r, ip, viaPublic: false, publicIp: r.pairs[ip] || null });
  }
  return out;
}

// ---------- security groups ----------
const samePort = (r, proto, port) => {
  if (r.proto === 'all') return true;
  if (r.proto !== proto) return false;
  if (r.from === null || r.from === -1) return true;
  return proto === 'icmp' ? r.from === 8 : r.from <= port && r.to >= port;
};

// One rule for this port: { hit }, { maybe: why } or {} when it is for someone else.
// peer: { ip (null: not known), eni, viaPublic, via: the first target on the way }
function ruleFits(w, g, r, dir, peer) {
  const text = `${g.name}: ${ruleText(r)}`;
  if (r.peer.startsWith('sg-')) {
    if (!peer.eni) return isPrivate(peer.ip || '') && !peer.outside ? { maybe: `${g.name} allows ${r.peer}, and what has this address is not in the snapshots` } : {};
    if (!peer.eni.sgs.includes(r.peer)) return {};
    if (peer.viaPublic) return { maybe: `${text} only counts for private addresses` };
    if (peer.via?.startsWith('tgw-')) {
      // Through a transit gateway a group can be named only inbound, and only if it is turned on.
      const on = dir === 'in' ? w.tgws.get(peer.via)?.r.sgReferences : false;
      if (on === undefined) return { maybe: `${text} only counts through a transit gateway if it supports references to security groups` };
      if (!on) return { why: 'does not count through this transit gateway' };
    }
    return { hit: true };
  }
  const ranges = r.peer.startsWith('pl-') ? w.get(r.peer)?.cidrs : [r.peer];
  if (!ranges) return { maybe: `${g.name} allows prefix list ${r.peer}, which is not in the snapshots` };
  if (!peer.ip) return ranges.some(isAnywhere) ? { hit: true } : { maybe: `${text}, and the address it comes from is not known` };
  if (ranges.some((c) => contains(c, peer.ip))) return { hit: true };
  return ranges.some((c) => overlaps(c, peer.ip)) ? { maybe: `${text} is only for a part of ${peer.ip}` } : {};
}

// Every group of the interface with its rules for this port, so that it shows which one lets it in.
function groupsAllow(w, end, dir, peer, proto, port) {
  if (!end.eni.sgs.length) return { verdict: YES, detail: 'This interface has no security groups, so none filters it' };
  let maybe = gaps(end.s).get('securitygroup')?.has(end.eni.region) ? 'The security groups could not be read' : null;
  const groups = [];
  let first = null;
  for (const id of end.eni.sgs) {
    const at = w.at(id);
    if (!at) {
      maybe ||= `${id} is not in the snapshots`; // e.g. of a shared VPC
      groups.push({ id, name: id, result: MAYBE, rules: [] });
      continue;
    }
    const rules = at.r[dir].filter((r) => samePort(r, proto, port)).map((r) => ({ r, fit: ruleFits(w, at.r, r, dir, peer) }));
    const hit = rules.find((x) => x.fit.hit);
    const doubt = rules.find((x) => x.fit.maybe);
    if (hit) first ||= `${at.r.name} (${id}): ${ruleText(hit.r)}`;
    maybe ||= doubt?.fit.maybe;
    const rank = (x) => (x.fit.hit ? 0 : x.fit.maybe ? 1 : 2);
    groups.push({ ...refTo(at.s, at.r), result: hit ? YES : doubt ? MAYBE : NO, total: at.r[dir].length,
      rules: rules.sort((a, b) => rank(a) - rank(b)).slice(0, SHOWN).map(({ r, fit }) => ({ text: ruleText(r), note: r.note || '', result: fit.hit ? YES : fit.maybe ? MAYBE : NO, why: fit.why || '' })) });
  }
  if (first) return { verdict: YES, detail: first, groups };
  if (maybe) return { verdict: MAYBE, detail: maybe, groups };
  return { verdict: NO, detail: `No ${dir === 'in' ? 'inbound' : 'outbound'} rule of ${groups.map((g) => g.name).join(', ') || 'its security groups'} allows it`, groups };
}

// ---------- network ACLs ----------
const naclCache = new WeakMap();
function naclOf(s, subnet) {
  if (!naclCache.has(s)) naclCache.set(s, new Map(s.resources.filter((r) => r.type === 'nacl').flatMap((n) => n.subnets.map((x) => [x, n]))));
  return naclCache.get(s).get(subnet);
}

// `range`: [first, last] port. The first entry that matches decides, as in AWS.
function naclAllows(end, egress, peerIp, proto, range, icmpType) {
  const acl = naclOf(end.s, end.eni.subnet);
  if (!acl) return { verdict: MAYBE, detail: 'The network ACL is not in the snapshots' };
  const answer = (verdict, detail) => ({ verdict, detail, ref: refTo(end.s, acl) });
  let left = [range]; // ports not decided yet
  const label = (e) => `${acl.name}: #${e.num > 32766 ? '*' : e.num} ${e.action} ${portText(e)} ${e.cidr}`;
  let allowedBy = null;
  let some = null; // allows only a part of the addresses
  for (const e of acl.entries) {
    if (e.egress !== egress || (e.proto !== 'all' && e.proto !== proto)) continue;
    const whole = peerIp ? contains(e.cidr, peerIp) : isAnywhere(e.cidr);
    if (!whole && peerIp && !overlaps(e.cidr, peerIp)) continue;
    let [from, to] = [0, 65535];
    if (e.proto !== 'all') {
      if (proto === 'icmp') {
        if (e.from !== null && e.from !== -1 && e.from !== icmpType) continue;
      } else if (e.from !== null) [from, to] = [e.from, e.to];
    }
    if (!left.some(([a, b]) => a <= to && b >= from)) continue;
    if (!whole) {
      if (!peerIp) return answer(MAYBE, `${label(e)}, and the address of the other end is not known`);
      if (e.action === 'deny') return answer(MAYBE, `${label(e)}: refuses a part of ${peerIp}`);
      some ||= e;
      continue;
    }
    if (e.action === 'deny') {
      const all = left.every(([a, b]) => from <= a && to >= b);
      if (all && !allowedBy) return some ? answer(MAYBE, `${label(some)}: allows only a part of ${peerIp}`) : answer(NO, label(e));
      // Part of the return ports are refused: it depends on the port the client picks.
      return answer(MAYBE, `Only some of the ports ${range.join('-')} are allowed. ${label(e)}`);
    }
    allowedBy ||= e;
    left = left.flatMap(([a, b]) => (to < a || from > b ? [[a, b]] : [[a, from - 1], [to + 1, b]].filter(([x, y]) => x <= y)));
    if (!left.length) return answer(YES, label(allowedBy));
  }
  if (some) return answer(MAYBE, `${label(some)}: allows only a part of ${peerIp}`);
  return answer(allowedBy ? MAYBE : NO, allowedBy ? `Only some of the ports ${range.join('-')} are allowed` : `${acl.name}: no entry allows it`);
}

// ---------- routes ----------
// The most specific route for an address or range. `inner`: one for only a part of the range that
// goes elsewhere. `list`: the routes to show, those that match first.
function pick(w, routes, ip) {
  const rangesOf = (r) => (r.dest?.startsWith('pl-') ? w.get(r.dest)?.cidrs || [] : [r.dest]);
  let best = null;
  let bits = -1;
  for (const r of routes) for (const c of rangesOf(r)) if (contains(c, ip) && parsed(c).bits > bits) [best, bits] = [r, parsed(c).bits];
  const inner = routes.find((r) => r !== best && (r.target !== best?.target || r.state !== best?.state) && rangesOf(r).some((c) => overlaps(c, ip) && !contains(c, ip)));
  const missing = routes.find((r) => r.dest?.startsWith('pl-') && !w.get(r.dest))?.dest;
  const match = (r) => rangesOf(r).some((c) => overlaps(c, ip));
  const list = routes.map((r) => ({ dest: r.dest, target: r.target, state: r.state, how: r.how || '', used: r === best, match: match(r) }))
    .sort((a, b) => b.used - a.used || b.match - a.match);
  return { best, inner, missing, routes: list.slice(0, SHOWN), total: list.length };
}

const BEYOND = [
  [/^vpce-/, 'an endpoint, often a firewall: its policy is not checked'],
  [/^(eni|i)-/, 'an appliance: its policy is not checked'],
];

function route(w, end, toIp) {
  const tables = end.s.resources.filter((r) => r.type === 'routetable' && r.vpc === end.eni.vpc);
  const t = tables.find((x) => x.subnets.includes(end.eni.subnet)) || tables.find((x) => x.main);
  if (!t) return { verdict: MAYBE, detail: 'The route table is not in the snapshots' };
  const { best, inner, missing, routes, total } = pick(w, t.routes, toIp);
  const answer = (verdict, detail, more) => ({ verdict, detail, ref: refTo(end.s, t), routes, total, target: best?.target, ...more });
  if (missing && !best) return answer(MAYBE, `${t.name}: ${missing} is not in the snapshots`);
  if (!best) return inner ? answer(MAYBE, `${t.name} has a route for only a part of ${toIp}: ${inner.dest} → ${inner.target}`) : answer(NO, `${t.name} has no route to ${toIp}`);
  const text = `${t.name}: ${best.dest} → ${best.target}`;
  if (best.state === 'blackhole') return answer(NO, `${text} (blackhole: the target is gone)`);
  if (best.target.startsWith('igw-') && !end.publicIp && parsed(toIp).family === 4) return answer(NO, `${text}, but this address has no public IP`);
  if (best.target.startsWith('igw-') && isPrivate(toIp)) return answer(NO, `${text}: a private address is not reachable over the internet`);
  if (inner) return answer(MAYBE, `${text}, but a part of ${toIp} goes elsewhere: ${inner.dest} → ${inner.target}${inner.state === 'blackhole' ? ' (blackhole)' : ''}`);
  const beyond = BEYOND.find(([re]) => re.test(best.target));
  return beyond ? answer(MAYBE, `${text}, ${beyond[1]}`, { soft: true }) : answer(YES, text);
}

// The account that owns a transit gateway. Snapshots before version 2 do not say it, but only the
// owner sees the attachments of the VPCs of others.
function ownerOf(w, id) {
  const owner = w.tgws.get(id)?.r.owner;
  if (owner) return { id: owner, s: w.snaps.find((x) => x.account.id === owner) };
  for (const s of w.snaps) {
    const own = new Set(s.resources.filter((r) => r.type === 'vpc').map((r) => r.id));
    if (own.size && s.resources.some((r) => r.type === 'tgwattachment' && r.gateway === id && r.vpc && !own.has(r.vpc) && !gaps(s).get('vpc')?.has(r.region))) return { id: s.account.id, s };
  }
  return { id: '', s: null };
}

// Why the route tables of a transit gateway are not here.
function noTables(w, id) {
  const t = w.tgws.get(id);
  const { id: owner, s } = ownerOf(w, id);
  const what = `The route tables of ${t ? named(t.r) : id}`;
  if (s && s.version < 2) return `${what} are not in the last snapshot of ${s.account.name} (${owner}), taken before this app read them: take a new snapshot of that account`;
  const region = t?.r.region || s?.resources.find((r) => r.gateway === id)?.region;
  if (s && gaps(s).get('tgwroutetable')?.has(region)) return `${what} could not be read: the role ${s.role} in ${s.account.name} may not see them`;
  if (s) return `${what} are not in the snapshot of ${s.account.name}`;
  return `${what} are only in a snapshot of the account that owns it${owner ? `, ${owner}, which has none` : ', which could not be told from these snapshots: take new ones'}`;
}

const vpcOf = (w, id) => w.at(id);
const vpcName = (w, id) => (vpcOf(w, id) ? `${vpcOf(w, id).r.name} (${id})` : id);
const attachmentHop = (w, gateway, id, kind) => {
  const a = w.attachments.get(`${gateway}|${id}`);
  return { kind: KIND[kind] || kind, name: a?.r.name || id, ref: a && refTo(a.s, a.r) };
};

// From an attachment through the transit gateways to the VPC `goal`, or, with no goal, to where
// it leaves AWS (`exit`).
function walk(w, gateway, attachment, ip, goal) {
  const steps = [];
  const hops = [];
  const seen = new Set();
  let tgw = gateway;
  let from = attachment;
  let assumed = false; // passed a VPC that is taken for a firewall
  const add = (r) => { steps.push({ what: 'Transit gateway route table', ...r }); return r; };
  for (;;) {
    const g = w.tgws.get(tgw);
    if (hops.at(-1)?.id !== tgw) hops.push({ kind: 'Transit gateway', id: tgw, name: g?.r.name || tgw, ref: g && refTo(g.s, g.r) });
    if (seen.has(`${tgw}|${from}`)) {
      if (assumed && !goal) {
        add({ verdict: MAYBE, soft: true, detail: `After the firewall there is no other route to ${ip} than back to it: it leaves by the firewall itself, for example by a VPN of its own, which cannot be followed here` });
        break;
      }
      add({ verdict: assumed ? MAYBE : NO, detail: `It comes back to ${from}: the route tables send it round in circles` });
      break;
    }
    seen.add(`${tgw}|${from}`);
    const tables = w.tables.get(tgw) || [];
    if (!tables.length) {
      add({ verdict: MAYBE, soft: true, detail: noTables(w, tgw) });
      break;
    }
    const at = tables.find((t) => t.r.attachments.includes(from));
    if (!at) {
      add({ verdict: NO, detail: `${w.attachments.get(`${tgw}|${from}`)?.r.name || from} is not associated with a route table of ${g ? named(g.r) : tgw}, so what comes from it is dropped` });
      break;
    }
    const t = at.r;
    const { best, inner, missing, routes, total } = pick(w, t.routes, ip);
    const answer = (verdict, detail, more) => add({ verdict, detail, ref: refTo(at.s, t), routes, total, ...more });
    if (!best) {
      if (missing) answer(MAYBE, `${t.name}: ${missing} is not in the snapshots`);
      else if (t.partial) answer(MAYBE, `${t.name} has more routes than could be read, and none of those read is for ${ip}`);
      else if (inner) answer(MAYBE, `${t.name} has a route for only a part of ${ip}: ${inner.dest} → ${inner.target || 'blackhole'}`);
      else answer(NO, `${t.name} has no route to ${ip}`);
      break;
    }
    const via = best.via?.[0];
    if (best.state === 'blackhole' || !via) {
      answer(NO, `${t.name}: ${best.dest} is a blackhole: it is dropped`);
      break;
    }
    const text = `${t.name}: ${best.dest} → ${KIND[via.kind] || via.kind} ${w.attachments.get(`${tgw}|${via.id}`)?.r.name || via.id}${best.how ? ` (${best.how})` : ''}`;
    const part = inner && `${text}, but a part of ${ip} goes elsewhere: ${inner.dest} → ${inner.target || 'blackhole'}`;
    if (via.kind === 'vpc') {
      if (via.far === goal) {
        answer(part ? MAYBE : YES, part || text);
        break;
      }
      const v = vpcOf(w, via.far);
      hops.push({ kind: 'VPC', id: via.far, name: v?.r.name || via.far, ref: v && refTo(v.s, v.r) });
      if (v?.r.cidrs?.some((c) => contains(c, ip))) {
        answer(goal ? NO : MAYBE, goal ? `${text}: it goes to ${vpcName(w, via.far)}, which has the same range, and not to ${vpcName(w, goal)}` : `${text}: ${ip} is in the range of ${vpcName(w, via.far)}, but no interface in the snapshots has it`);
        break;
      }
      answer(MAYBE, `${text}: it passes through ${vpcName(w, via.far)}, taken for a firewall that sends it on. Its policy is not checked`, { soft: true });
      if (!isPrivate(ip) && !goal) break; // the way out to the internet
      assumed = true;
      from = via.id;
      continue;
    }
    if (isPeering(via.kind)) {
      answer(part ? MAYBE : YES, part || text);
      tgw = via.far;
      from = via.id;
      continue;
    }
    hops.push({ id: via.id, ...attachmentHop(w, tgw, via.id, via.kind) });
    if (goal) {
      answer(NO, `${text}: it leaves AWS instead of going to ${vpcName(w, goal)}`);
      break;
    }
    answer(part ? MAYBE : YES, part || text);
    return { steps, hops, exit: { tgw, attachment: via.id, kind: via.kind } };
  }
  return { steps, hops, exit: null };
}

function peeringTo(w, id, end, toIp, other) {
  const p = w.at(id);
  if (!p) return { verdict: MAYBE, detail: `${id} is not in the snapshots` };
  const ref = refTo(p.s, p.r);
  if (p.r.state !== 'active') return { verdict: NO, ref, detail: `${named(p.r)} is ${p.r.state}, not active` };
  const far = [p.r.from, p.r.to].map((x) => x.split('/')[1]).find((v) => v !== end.eni.vpc);
  const text = `${named(p.r)} leads to ${vpcName(w, far)}`;
  if (other) return far === other.eni.vpc ? { verdict: YES, ref, detail: `${text}, active` } : { verdict: NO, ref, detail: `${text}, not to ${vpcName(w, other.eni.vpc)}. A peering does not carry traffic any further` };
  const v = vpcOf(w, far);
  if (!v) return { verdict: MAYBE, ref, detail: `${text}, which is not in the snapshots` };
  if (v.r.cidrs.some((c) => overlaps(c, toIp))) return { verdict: MAYBE, ref, detail: `${text}, but no interface in the snapshots has ${toIp}` };
  return { verdict: NO, ref, detail: `${text}, and ${toIp} is not in it. A peering does not carry traffic any further, so nothing on premises is reached through it` };
}

// The attachment of the VPC of `end` to a transit gateway, or the step that says what is wrong.
function attached(w, end, gateway) {
  const what = 'Transit gateway attachment';
  const unread = gaps(end.s).get('tgwattachment')?.has(end.eni.region);
  const at = [...w.attachments.values()].find(({ r }) => r.gateway === gateway && r.vpc === end.eni.vpc);
  if (!at) return { step: { what, verdict: unread ? MAYBE : NO, detail: unread ? 'The attachments could not be read' : `${vpcName(w, end.eni.vpc)} has no attachment to ${gateway}` } };
  const { r } = at;
  const ref = refTo(at.s, r);
  if (r.state !== 'available') return { step: { what, ref, verdict: NO, detail: `${named(r)} is ${r.state}, not available` } };
  const zone = w.get(end.eni.subnet)?.az;
  const zones = (r.subnets || []).map((x) => w.get(x)?.az);
  if (zone && zones.length && zones.every(Boolean) && !zones.includes(zone)) return { step: { what, ref, verdict: NO, detail: `${named(r)} has no subnet in ${zone}, where this interface is, only in ${[...new Set(zones)].join(', ')}: it cannot reach the transit gateway` } };
  return { id: r.id, step: { what, ref, verdict: YES, detail: `${named(r)}, ${r.state}` } };
}

// From an interface to an address: its route table, then what it points to. `other` is the
// interface at that address, or null when it is outside AWS or not known.
function leg(w, end, toIp, other) {
  const r = route(w, end, toIp);
  const out = { target: r.target || '', steps: [{ what: 'Route table', ...r }], hops: [], exit: null };
  if (r.verdict === NO || !r.target) return out;
  const { target } = r;
  const push = (...s) => out.steps.push(...s);
  if (target === 'local') {
    if (other && other.eni.vpc !== end.eni.vpc) push({ what: 'Route table', verdict: NO, detail: `${toIp} is in ${vpcName(w, other.eni.vpc)}, but ${vpcName(w, end.eni.vpc)} uses the same range and keeps the traffic` });
    else if (!other) push({ what: 'Route table', verdict: MAYBE, detail: `${toIp} is in the range of ${vpcName(w, end.eni.vpc)}, so the traffic stays in it, and no interface there has it in the snapshots` });
  } else if (target.startsWith('pcx-')) {
    push({ what: 'VPC peering', ...peeringTo(w, target, end, toIp, other) });
    out.hops.push({ kind: 'VPC peering', id: target, name: w.get(target)?.name || target, ref: w.at(target) && refTo(w.at(target).s, w.get(target)) });
  } else if (target.startsWith('tgw-')) {
    const a = attached(w, end, target);
    push(a.step);
    if (a.id) {
      const x = walk(w, target, a.id, toIp, other?.eni.vpc || null);
      push(...x.steps);
      out.hops.push(...x.hops);
      out.exit = x.exit;
    }
  } else if (target.startsWith('vgw-')) {
    const g = w.at(target);
    out.hops.push({ kind: 'VPN gateway', id: target, name: g?.r.name || target, ref: g && refTo(g.s, g.r) });
    if (other) push({ what: 'VPN gateway', verdict: MAYBE, soft: true, detail: `It leaves AWS by ${target}: what is behind it is not checked` });
    else if (g && g.r.vpc !== end.eni.vpc) push({ what: 'VPN gateway', ref: refTo(g.s, g.r), verdict: NO, detail: `${named(g.r)} is not attached to ${vpcName(w, end.eni.vpc)}` });
    else out.exit = { vgw: target, kind: 'vpn' };
  }
  return out;
}

const worst = (steps) => (steps.some((s) => s.verdict === NO) ? NO : steps.some((s) => s.verdict === MAYBE) ? MAYBE : YES);

// From outside AWS to an interface. It comes in where the traffic to that address goes out
// (`exit` of the other way); if that is not known, by the attachment that gets it furthest.
function entry(w, end, ip, exit) {
  if (exit?.vgw) return { steps: [{ what: 'VPN gateway', verdict: YES, detail: `${exit.vgw} hands it to ${vpcName(w, end.eni.vpc)}` }], hops: [], target: exit.vgw };
  const run = (tgw, id, kind) => {
    const x = walk(w, tgw, id, end.ip, end.eni.vpc);
    const hop = { id, ...attachmentHop(w, tgw, id, kind) };
    return { ...x, hops: [hop, ...x.hops], target: tgw };
  };
  if (exit) return run(exit.tgw, exit.attachment, exit.kind);
  if (!isPrivate(ip)) return { steps: [], hops: [], target: '' };
  const mine = new Set([...w.attachments.values()].filter(({ r }) => r.vpc === end.eni.vpc).map(({ r }) => r.gateway));
  const doors = [...w.attachments.values()].filter(({ r }) => mine.has(r.gateway) && r.kind && r.kind !== 'vpc' && !isPeering(r.kind) && r.state === 'available');
  const order = [YES, MAYBE, NO];
  return doors.map(({ r }) => run(r.gateway, r.id, r.kind)).sort((a, b) => order.indexOf(worst(a.steps)) - order.indexOf(worst(b.steps)))[0] || { steps: [], hops: [], target: '' };
}

// Every VPN or Direct Connect by which `ip`, on premises, is reached from the transit gateways of
// the VPC of `end`, and whether what comes in by each gets to it. On premises decides which one is
// used. `exit`: where the traffic from the VPC leaves; by another one, the two ways differ.
function waysIn(w, end, ip, exit) {
  const mine = new Set([...w.attachments.values()].filter(({ r }) => r.vpc === end.eni.vpc && r.state === 'available').map(({ r }) => r.gateway));
  const out = [];
  for (const { s, r } of w.attachments.values()) {
    if (!mine.has(r.gateway) || !r.kind || r.kind === 'vpc' || isPeering(r.kind) || r.state !== 'available') continue;
    const used = exit?.tgw === r.gateway && exit.attachment === r.id;
    const known = (w.tables.get(r.gateway) || []).some((t) => pick(w, t.r.routes, ip).best?.via?.some((v) => v.id === r.id));
    if (!used && !known) continue;
    const { steps } = walk(w, r.gateway, r.id, end.ip, end.eni.vpc);
    const verdict = worst(steps);
    const g = w.tgws.get(r.gateway);
    out.push({ kind: KIND[r.kind] || r.kind, name: r.name, ref: refTo(s, r), gateway: g?.r.name || r.gateway, gatewayRef: g && refTo(g.s, g.r), used, verdict, detail: (steps.find((x) => x.verdict === verdict) || steps.at(-1)).detail });
  }
  return out.sort((a, b) => b.used - a.used);
}

const endView = (e, ip) => (e ? { ip, account: e.s.account, region: e.eni.region, vpc: e.eni.vpc, subnet: e.eni.subnet, eni: e.eni.id, name: e.eni.attachedTo || e.eni.name, publicIp: e.publicIp, takenAt: e.s.takenAt } : { ip });
const endHop = (w, e) => ({ kind: 'VPC', id: e.eni.vpc, name: w.get(e.eni.vpc)?.name || e.eni.vpc, account: e.s.account.name, ref: w.at(e.eni.vpc) && refTo(e.s, w.get(e.eni.vpc)) });

function path(w, src, dst, q) {
  const there = [];
  const back = [];
  const add = (list, where, ...steps) => list.push(...steps.map((s) => ({ soft: false, ...s, where })));
  const range = q.proto === 'icmp' ? [0, 65535] : [q.port, q.port];
  const replies = q.proto === 'icmp' ? range : [1024, 65535];
  const toIp = q.to; // as the source writes it
  const same = !!src && !!dst && src.eni.subnet === dst.eni.subnet && !dst.viaPublic;
  const direct = dst?.viaPublic ? null : dst; // reached at its public address, it is on the internet
  const go = src && !same ? leg(w, src, toIp, direct) : null;
  // What the destination sees: the public address, or that of the NAT gateway, over the internet.
  let from = q.from;
  if (src && dst?.viaPublic) from = go.target.startsWith('igw-') ? src.publicIp : w.get(go.target)?.publicIps?.[0] || null;
  const ret = dst && !same && from ? leg(w, dst, from, dst.viaPublic ? null : src) : null;
  // Over the internet only a public address can be reached, whatever the rules say.
  if (ret?.target.startsWith('igw-') && !dst.viaPublic) Object.assign(ret.steps[0], { verdict: NO, detail: `${from} is on the internet, and ${toIp} is a private address: it can only be reached at its public one${dst.publicIp ? `, ${dst.publicIp}` : ', which it does not have'}` });
  const come = !src && dst && !dst.viaPublic && !ret.target.startsWith('igw-') ? entry(w, dst, from, ret.exit) : null;
  const home = !dst && src && go.exit ? entry(w, src, toIp, go.exit) : null;

  if (src) {
    add(there, 'Source', { what: 'Security groups', ...groupsAllow(w, src, 'out', { ip: toIp, eni: dst?.eni, viaPublic: dst?.viaPublic, via: go?.target, outside: !!go?.exit }, q.proto, q.port) });
    if (!same) {
      add(there, 'Source', { what: 'Network ACL, out', ...naclAllows(src, true, toIp, q.proto, range, 8) });
      go.steps.forEach((s, i) => add(there, i ? 'In between' : 'Source', s));
    }
  }
  if (come) add(there, 'In between', ...come.steps);
  if (dst) {
    if (!same) add(there, 'Destination', { what: 'Network ACL, in', ...naclAllows(dst, false, from, q.proto, range, 8) });
    add(there, 'Destination', { what: 'Security groups', ...groupsAllow(w, dst, 'in', { ip: from, eni: src?.eni, viaPublic: dst.viaPublic, via: go?.target, outside: !!ret?.exit }, q.proto, q.port) });
    if (!same) {
      add(back, 'Destination', { what: 'Network ACL, replies', ...naclAllows(dst, true, from, q.proto, replies, 0) });
      ret?.steps.forEach((s, i) => add(back, i ? 'In between' : 'Destination', s));
    }
  }
  if (home) add(back, 'In between', ...home.steps);
  if (src && !same) add(back, 'Source', { what: 'Network ACL, replies', ...naclAllows(src, false, toIp, q.proto, replies, 0) });

  // The way there, as a chain.
  const out = go || ret || { target: '', exit: null };
  const door = !src || !dst ? out.exit : null;
  const net = /^(igw|nat|eigw)-/.test(out.target);
  const outside = (ip) => ({ kind: door ? 'On premises' : net ? 'Internet' : 'Outside', name: ip });
  const middle = go ? go.hops : come ? come.hops : [];
  if (come && ret.exit?.vgw) middle.push(...ret.hops);
  const hops = [src ? endHop(w, src) : outside(q.from), ...middle, ...(net ? [{ kind: out.target.startsWith('nat-') ? 'NAT gateway' : 'Internet gateway', id: out.target, name: w.get(out.target)?.name || out.target }] : []), dst ? endHop(w, dst) : outside(q.to)]
    .filter((h, i, all) => !i || !h.id || h.id !== all[i - 1].id);
  const kind = door ? 'onprem' : net ? 'internet' : '';
  const ways = door?.tgw ? waysIn(w, src || dst, src ? toIp : from, door) : [];
  // Between two VPCs, each can choose another transit gateway or peering.
  const differ = !!(go && ret) && go.target !== ret.target && [go.target, ret.target].every((t) => /^(tgw|pcx)-/.test(t)) ? [go.target, ret.target].map((t) => w.tgws.get(t)?.r.name || w.get(t)?.name || t) : null;
  const steps = [...there.map((s) => ({ ...s, way: 'there' })), ...back.map((s) => ({ ...s, way: 'back' }))];
  return { src: { ...endView(src, q.from), ...(!src && { kind }) }, dst: { ...endView(dst, q.to), ...(!dst && { kind }) }, verdict: worst(steps), hops, ways: ways.length > 1 ? ways : [], differ, steps };
}

function traffic(snaps, input) {
  // "10.1.2.3/32" is one address.
  const clean = (v) => String(v || '').trim().replace(/^([\d.]+)\/32$|^([\da-fA-F:.]+)\/128$/, '$1$2');
  const [from, to] = [clean(input.from), clean(input.to)];
  const proto = String(input.proto || 'tcp').toLowerCase();
  for (const [ip, what] of [[from, 'source'], [to, 'destination']]) if (!parsed(ip)) throw new Error(`Enter an IP address or a range as the ${what}`);
  if (parsed(from).family !== parsed(to).family) throw new Error('Source and destination must both be IPv4 or both IPv6');
  if (from === to) throw new Error(`Source and destination are the same ${from.includes('/') ? 'range' : 'address'}`);
  if (!['tcp', 'udp', 'icmp'].includes(proto)) throw new Error('The protocol must be tcp, udp or icmp');
  if (proto === 'icmp' && parsed(from).family === 6) throw new Error('ICMP is only checked for IPv4');
  const port = proto === 'icmp' ? null : Number(input.port);
  if (proto !== 'icmp' && (!Number.isInteger(port) || port < 1 || port > 65535)) throw new Error('Enter a port from 1 to 65535');
  const w = world(snaps);
  const ends = (x) => (x.includes('/') ? findIn(w, x) : find(w, x));
  const [a, b] = [ends(from), ends(to)];
  const q = { from, to, proto, port };
  if (!a.length && !b.length) return { ...q, paths: [], total: 0 };
  const count = (a.length || 1) * (b.length || 1);
  if (count > MOST) throw new Error(`That is ${count} combinations of addresses in AWS, and at most ${MOST} are checked at once: enter a smaller range`);
  // The same private address can exist in several accounts: every combination is shown.
  const pairs = (a.length ? a : [null]).flatMap((s) => (b.length ? b : [null]).map((d) => [s, d]));
  const inAws = [a.length && from.includes('/'), b.length && to.includes('/')];
  const order = [YES, MAYBE, NO];
  if (!inAws.some(Boolean)) {
    const paths = pairs.map(([s, d]) => path(w, s, d, q)).sort((x, y) => order.indexOf(x.verdict) - order.indexOf(y.verdict));
    return { ...q, paths: paths.slice(0, 20), total: paths.length };
  }

  // A range in AWS: each address on its own, and those with the same way and result together.
  const counts = { [YES]: 0, [MAYBE]: 0, [NO]: 0 };
  const alike = new Map();
  for (const [s, d] of pairs) {
    if (s && d && s.eni === d.eni && s.ip === d.ip) continue; // two ranges that overlap
    const p = path(w, s, d, { ...q, from: inAws[0] ? s.ip : from, to: inAws[1] ? d.ip : to });
    counts[p.verdict]++;
    const ips = [s, d].flatMap((e) => (e ? [e.ip, e.publicIp] : [])).filter(Boolean);
    const place = (e) => e && [e.s.account.id, e.eni.subnet, [...e.eni.sgs].sort()];
    const key = ips.reduce((text, ip) => text.replaceAll(ip, '*'), JSON.stringify([p.verdict, p.steps, p.ways, p.differ])) + JSON.stringify([place(s), place(d)]);
    const group = alike.get(key) || alike.set(key, { ...p, same: { count: 0, from: new Set(), to: new Set() } }).get(key);
    group.same.count++;
    if (inAws[0]) group.same.from.add(s.ip);
    if (inAws[1]) group.same.to.add(d.ip);
  }
  // What is blocked comes first: it is what there is to look at.
  const paths = [...alike.values()].sort((x, y) => order.indexOf(y.verdict) - order.indexOf(x.verdict) || y.same.count - x.same.count)
    .map((p) => ({ ...p, same: { count: p.same.count, from: [...p.same.from], to: [...p.same.to] } }));
  return { ...q, paths: paths.slice(0, 20), total: paths.length, counts };
}

module.exports = { traffic };
