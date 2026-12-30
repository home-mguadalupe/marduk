// The page: each view reads the API and draws itself. The view and its filters are in the address
// (#security?account=…), so that a link shows the same thing.
const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
const main = $('#main');
const SEVS = ['critical', 'high', 'medium', 'low', 'info'];
let me = { role: 'viewer' };
let drawing = 0; // a slower answer for a view already left is dropped

async function api(path, method = 'GET', body) {
  const res = await fetch(path, { method, ...(body && { headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }) })
    .catch(() => { throw new Error('Cannot reach the server'); });
  if (res.status === 401) {
    location.href = '/login';
    return new Promise(() => {});
  }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || res.statusText);
  return data;
}

const ago = (t) => {
  const m = Math.round((Date.now() - Date.parse(t)) / 60000);
  return m < 1 ? 'just now' : m < 60 ? `${m} min ago` : m < 2880 ? `${Math.round(m / 60)} h ago` : `${Math.round(m / 1440)} days ago`;
};
const when = (t) => `<time datetime="${esc(t)}" title="${esc(new Date(t).toLocaleString())}">${ago(t)}</time>`;
const num = (n) => Number(n).toLocaleString('en-US');
const plural = (n, one, many = `${one}s`) => `${num(n)} ${n === 1 ? one : many}`;
const sev = (s) => `<span class="sev sev-${s}">${s}</span>`;
const VERDICT = { allowed: 'good', blocked: 'bad', unknown: 'warn' };
const accountCell = (a) => `${esc(a.name)}<small>${esc(a.id)}</small>`;
const resourceCell = (r) => `${esc(r.name)}${r.id !== r.name ? `<small>${esc(r.id)}</small>` : ''}`;

// rows: arrays of HTML, or of { html, cls }. The first cell is the row's header.
function table(label, heads, rows, { tall = rows.length > 25, empty = 'Nothing found' } = {}) {
  if (!rows.length) return `<p class="empty">${esc(empty)}</p>`;
  const h = heads.map((x) => (typeof x === 'string' ? { t: x } : x));
  return `<div class="wrap${tall ? ' tall' : ''}" role="region" tabindex="0" aria-label="${esc(label)}"><table>
    <thead><tr>${h.map((x) => `<th scope="col"${x.n ? ' class="n"' : ''}>${x.html || esc(x.t)}</th>`).join('')}</tr></thead>
    <tbody>${rows.map((r) => `<tr>${r.map((c, i) => {
    const { html, cls = '' } = c && typeof c === 'object' ? c : { html: c };
    return i === 0 ? `<th scope="row">${html}</th>` : `<td data-label="${esc(h[i].t)}" class="${h[i].n ? 'n ' : ''}${cls}">${html ?? ''}</td>`;
  }).join('')}</tr>`).join('')}</tbody></table></div>`;
}
const pageHead = (title, sub = '', btns = '') => `<div class="page-head"><div><h2>${esc(title)}</h2><p class="sub">${sub}</p></div><div class="btns">${btns}</div></div>`;
const options = (list, value) => list.map(([v, t]) => `<option value="${esc(v)}"${v === value ? ' selected' : ''}>${esc(t)}</option>`).join('');
const say = (text) => { $('#live').textContent = text; };

const params = () => Object.fromEntries(new URLSearchParams(location.hash.split('?')[1] || ''));
const link = (view, p) => {
  const q = new URLSearchParams(Object.entries(p).filter(([, v]) => v !== '' && v !== undefined && v !== null)).toString();
  return `#${view}${q ? `?${q}` : ''}`;
};
const go = (view, p) => {
  const to = link(view, p);
  if (location.hash === to) show();
  else location.hash = to;
};
// A filter form: its values go to the address, which draws the view again.
function filters(view) {
  const form = $('#filters');
  const apply = () => go(view, Object.fromEntries(new FormData(form)));
  form.onsubmit = (e) => { e.preventDefault(); apply(); };
  for (const s of $$('select', form)) s.onchange = apply;
}
const accountOptions = (accounts, value) => options([['', 'All accounts'], ...accounts.filter((a) => a.snapshot).map((a) => [a.id, a.name])], value || '');

const noData = () => `<div class="notice">There are no snapshots yet. ${me.role === 'admin' ? 'Sign in to AWS and take the first ones under <a href="#accounts">AWS accounts</a>.' : 'An admin has to take the first ones.'}</div>`;

// ---------- dialog ----------
// Asks for the fields and runs `action` with them; the dialog stays open with the error if it fails.
function ask({ title, text = '', fields = '', ok = 'OK', danger = false, action }) {
  const d = $('#dialog');
  d.innerHTML = `<h2 id="dlgTitle">${esc(title)}</h2>${text ? `<p>${esc(text)}</p>` : ''}
    <form class="stack">${fields}<div class="msg err" role="alert"></div>
    <div class="formbtns"><button type="button" data-close>Cancel</button><button type="submit" class="${danger ? 'danger-solid' : 'primary'}">${esc(ok)}</button></div></form>`;
  const form = $('form', d);
  $('[data-close]', d).onclick = () => d.close();
  form.onsubmit = async (e) => {
    e.preventDefault();
    const btn = $('[type=submit]', d);
    btn.disabled = true;
    try {
      await action(Object.fromEntries(new FormData(form)));
      d.close();
    } catch (err) {
      $('.msg', d).textContent = err.message;
    }
    btn.disabled = false;
  };
  d.showModal();
}

// ---------- traffic check ----------
// A resource of the snapshots, linked to its panel in the inventory.
const refLink = (r, text = r?.name) => (r ? `<a href="${esc(link('inventory', { type: r.type, account: r.account.id, open: refKey(r, r.account.id, r.region) }))}" title="${esc(`${r.id} · ${r.account.name}`)}">${esc(text)}</a>` : `<span>${esc(text)}</span>`);
const mark = { allowed: 'match', blocked: 'no match', unknown: 'not certain' };

// The parallel ways between AWS and on premises. Which one is used is decided on premises.
function parallel(x) {
  if (x.differ) return `<div class="notice"><span class="pill warn">Two different ways:</span> it goes by ${esc(x.differ[0])} and the replies come back by ${esc(x.differ[1])}. A firewall that sees only one of them drops the connection.</div>`;
  if (!x.ways.length) return '';
  const out = x.ways.find((v) => v.used);
  const result = (v) => (v.verdict === 'blocked' ? ['bad', 'does not arrive', v.detail] : v.verdict === 'unknown' ? ['warn', 'not certain', v.detail]
    : v.used ? ['good', 'arrives, same way both ways', v.detail] : ['warn', 'arrives, but uneven', `${v.detail}. What AWS sends leaves by ${out ? out.name : 'another one'}: a firewall on premises that sees only one direction drops it`]);
  return `<h3>Parallel ways</h3><p class="sub muted">This VPC has ${x.ways.length} ways to on premises, and the network on premises chooses the one it uses to come in. What AWS sends leaves by the first.</p>
    ${table('Parallel ways', ['Comes in by', 'Transit gateway', 'Result', 'Why'], x.ways.map((v) => { const [tone, word, why] = result(v); return [`${refLink(v.ref, v.name)}<small>${esc(v.kind)}${v.used ? ' · AWS sends by this one' : ''}</small>`, refLink(v.gatewayRef, v.gateway), `<span class="pill ${tone}">${word}</span>`, `<span class="mono">${esc(why)}</span>`]; }), { tall: false })}`;
}

// One step: what decided and, under it, every security group or the routes of the table.
function trafficStep(s) {
  const groups = (s.groups || []).map((g) => `<li><span class="pill ${VERDICT[g.result]}">${mark[g.result]}</span> ${g.type ? refLink(g) : esc(g.name)}
      ${g.rules.length ? `<ul class="lines">${g.rules.map((r) => `<li class="${r.result === 'blocked' ? 'muted' : ''}">${r.result === 'allowed' ? '✓' : r.result === 'unknown' ? '?' : '✗'} ${esc(r.text)}${r.note ? ` <span class="muted">${esc(r.note)}</span>` : ''}${r.why ? ` (${esc(r.why)})` : ''}</li>`).join('')}</ul>`
    : g.type ? `<span class="muted">${g.total ? `none of its ${plural(g.total, 'rule')} is for this port` : 'it has no rules'}</span>` : '<span class="muted">not in the snapshots</span>'}</li>`).join('');
  const routes = s.routes?.length ? `<details class="routes"><summary>Route table ${esc(s.ref.name)}: ${plural(s.total, 'route')}</summary>
      <table><thead><tr><th scope="col">Destination</th><th scope="col">Target</th><th scope="col">State</th></tr></thead><tbody>${s.routes.map((r) => `<tr class="${r.used ? 'used' : r.match ? '' : 'other'}"><td>${esc(r.dest)}${r.used ? ' <strong>used</strong>' : r.match ? ' <span>also matches</span>' : ''}</td><td>${esc(r.target || '—')}</td><td>${esc(r.state)}${r.how ? `, ${esc(r.how)}` : ''}</td></tr>`).join('')}</tbody></table>
      ${s.total > s.routes.length ? `<p class="muted">The first ${s.routes.length}. ${refLink(s.ref, 'See them all')}</p>` : ''}</details>` : '';
  return [`${esc(s.what)}${s.ref ? `<small>${refLink(s.ref)} · ${esc(s.ref.account.name)}</small>` : ''}`, esc(s.where),
    `<span class="pill ${VERDICT[s.verdict]}">${s.soft ? 'not checked further' : s.verdict}</span>`, `<span class="mono">${esc(s.detail)}</span>${groups ? `<ul class="groups">${groups}</ul>` : ''}${routes}`];
}

// ---------- views ----------
const views = {
  overview: { title: 'Overview', async draw() {
    const [accounts, state, changes] = await Promise.all([api('/api/accounts'), api('/api/state'), api('/api/changes?days=7')]);
    const read = accounts.filter((a) => a.snapshot);
    const cell = (n, cls) => ({ html: num(n || 0), cls: n ? cls : 'zero' });
    const total = (s) => read.reduce((n, a) => n + (a.snapshot.severities[s] || 0), 0);
    const weight = (a) => (a.snapshot.severities.critical || 0) * 1000 + (a.snapshot.severities.high || 0);
    const old = read.filter((a) => a.enabled && !a.gone && Date.now() - Date.parse(a.snapshot.takenAt) > 7 * 86400000);
    const partial = read.filter((a) => a.snapshot.errors.length);
    return `<section>${pageHead('Overview', `${plural(accounts.length, 'account')} · ${read.length} with a snapshot`)}
      ${read.length ? `<ul class="stats">${['critical', 'high', 'medium', 'low'].map((s) => `<li><a href="${esc(link('security', { severity: s }))}">${sev(s)}<strong${total(s) ? '' : ' class="zero"'}>${num(total(s))}</strong><span class="muted">${total(s) === 1 ? 'finding' : 'findings'}</span></a></li>`).join('')}</ul>` : ''}
      ${!state.sso.connected && read.length ? `<div class="notice">Not signed in to AWS: these are the last snapshots, and no new ones are taken. ${me.role === 'admin' ? '<a href="#accounts">Sign in</a>' : ''}</div>` : ''}
      ${old.length ? `<div class="notice"><span class="pill warn">${plural(old.length, 'account')} not read for a week:</span> ${esc(old.slice(0, 5).map((a) => a.name).join(', '))}${old.length > 5 ? '…' : ''}</div>` : ''}
      ${partial.length ? `<div class="notice"><span class="pill warn">${plural(partial.length, 'account')} only read in part</span> because the role may not see everything. <a href="#security">Security</a> lists the checks left out.</div>` : ''}
      ${read.length ? table('Accounts', ['Account', 'Snapshot', { t: 'Critical', n: 1 }, { t: 'High', n: 1 }, { t: 'Medium', n: 1 }, { t: 'VPCs', n: 1 }, { t: 'Instances', n: 1 }, { t: 'Changes (7 d)', n: 1 }], read.sort((a, b) => weight(b) - weight(a)).map((a) => [
    `<a href="${esc(link('security', { account: a.id }))}">${esc(a.name)}</a><small>${esc(a.id)}</small>`, when(a.snapshot.takenAt), cell(a.snapshot.severities.critical, 'bad'), cell(a.snapshot.severities.high, 'bad'), cell(a.snapshot.severities.medium, 'warn'),
    cell(a.snapshot.vpcs), cell(a.snapshot.instances), cell(changes.filter((c) => c.account.id === a.id).reduce((n, c) => n + c.changes.length, 0)),
  ])) : noData()}</section>
      ${changes.length ? `<section><h2>Recent changes</h2>${changes.slice(0, 5).map((c) => changeFold(c)).join('')}<p><a href="#changes">All changes</a></p></section>` : ''}`;
  } },

  inventory: { title: 'Inventory', wide: true, async draw(p) {
    const accounts = await api('/api/accounts');
    inventory.accounts = accounts;
    if (!accounts.some((a) => a.snapshot)) return `<section>${pageHead('Inventory')}${noData()}</section>`;
    return { html: `<div class="inv"><nav class="secnav" id="invNav" aria-label="Inventory sections"></nav>
      <section aria-labelledby="invTitle"><div class="page-head"><h2 id="invTitle"></h2><p class="sub" id="invAge"></p></div>
      <form id="invFilters" class="toolbar" role="search">
        <div class="searchbox grow"><svg viewBox="0 0 24 24" aria-hidden="true"><path fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" d="M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14M16 16l4 4"/></svg>
          <input type="search" name="q" id="invQ" aria-label="Search the inventory" placeholder="Name, ID, IP, port, VPC… (several with commas)" autocomplete="off" spellcheck="false"><kbd aria-hidden="true" title="Press / to search">/</kbd></div>
        <select name="account" aria-label="Account">${accountOptions(accounts, p.account)}</select>
        <select name="region" aria-label="Region"></select>
        <button type="button" class="ghost" id="invClear" hidden>Clear filters</button></form>
      <div id="invTable"></div><div class="pager" id="invPager"></div><p class="invnote" id="invNote"></p></section></div>
      <aside class="drawer" id="invDetail" aria-labelledby="detTitle" hidden></aside>`,
    after: () => { inventory.bind(); return inventory.update(params()); } };
  }, patch: (p) => !!$('#invTable') && inventory.update(p) },

  iplookup: { title: 'IP lookup', async draw(p) {
    const r = p.ip ? await api(`/api/iplookup?ip=${encodeURIComponent(p.ip)}`).catch((err) => ({ error: err.message })) : null;
    const block = (title, x, heads, row, empty) => `<section><h2>${title} <span class="muted">${num(x.total)}</span></h2>${table(title, heads, x.items.map(row), { empty })}${x.total > x.items.length ? `<p class="muted">The first ${num(x.items.length)} are shown. Search a smaller range for the rest.</p>` : ''}</section>`;
    const TYPE = { eni: 'Network interface', eip: 'Elastic IP', nat: 'NAT gateway', vpc: 'VPC', subnet: 'Subnet', securitygroup: 'Security group', nacl: 'Network ACL', routetable: 'Route table', prefixlist: 'Prefix list' };
    return { html: `<section>${pageHead('IP lookup', 'Where an address or range is in all accounts: what has it, the networks it is in and the rules and routes that name it.')}
      <form id="filters" class="toolbar"><label class="grow">IP address or range<input name="ip" value="${esc(p.ip)}" placeholder="10.20.1.10 or 10.20.0.0/16" required autocomplete="off" spellcheck="false"></label><button class="primary">Look up</button></form>
      ${r?.error ? `<div class="msg err" role="alert">${esc(r.error)}</div>` : ''}</section>
      ${r && !r.error ? `${block('In use', r.used, ['Resource', 'Type', 'Addresses', 'Attached to', 'Account', 'Region'], (x) => [resourceCell(x), TYPE[x.type] || esc(x.type), `<span class="mono">${esc(x.ips.slice(0, 5).join(', '))}${x.ips.length > 5 ? '…' : ''}</span>`, esc(x.attachedTo), accountCell(x.account), esc(x.region)], 'No network interface, NAT gateway or Elastic IP has it.')}
      ${block('Networks', r.networks, ['Network', 'Type', 'Range', 'VPC', 'Account', 'Region'], (x) => [resourceCell(x), TYPE[x.type], `<span class="mono">${esc(x.cidr)}</span>`, esc(x.vpc), accountCell(x.account), esc(x.region)], 'No VPC or subnet includes it.')}
      ${block('Rules and routes', r.rules, ['Where', 'Type', 'Kind', 'Rule', 'Account', 'Region'], (x) => [resourceCell(x), TYPE[x.type], esc(x.what), `<span class="mono">${esc(x.text)}</span>${x.note ? `<small>${esc(x.note)}</small>` : ''}`, accountCell(x.account), esc(x.region)], 'Nothing names it. Rules for everyone (0.0.0.0/0) are left out here.')}` : ''}`,
    after: () => filters('iplookup') };
  } },

  traffic: { title: 'Traffic check', async draw(p) {
    const r = p.from ? await api(`/api/traffic?${new URLSearchParams(p)}`).catch((err) => ({ error: err.message })) : null;
    const OUT = { onprem: 'on premises: that side is not checked', internet: 'on the internet' };
    const end = (e, what) => `<strong>${what}</strong> <span class="mono">${esc(e.ip)}</span> · ${e.account ? `${esc(e.name)} · ${esc(e.account.name)} · ${esc(e.region)} · ${esc(e.vpc)} · snapshot ${ago(e.takenAt)}` : OUT[e.kind] || 'not in the snapshots, so that side is not checked'}`;
    const headline = (x) => {
      if (x.verdict === 'allowed' && x.ways.length) return 'Allowed by this way, but there is more than one';
      if (x.verdict === 'allowed') return x.src.account && x.dst.account ? 'Allowed, there and back' : 'Allowed in AWS, there and back';
      if (x.verdict === 'blocked') return 'Blocked';
      return x.steps.every((s) => s.verdict === 'allowed' || s.soft) ? 'Allowed where it could be checked, with a part not checked' : 'Not certain';
    };
    return { html: `<section>${pageHead('Traffic check', 'Follows the traffic there and back through security groups, network ACLs, route tables, peerings and transit gateways. Either end can be an address or a range. Of a range in AWS, every address that a network interface has is checked. Worked out from the last snapshots, not tested on the live network; firewalls and the operating system are not checked.')}
      <form id="filters" class="toolbar"><label>Source<input name="from" value="${esc(p.from)}" placeholder="10.200.5.0/24" required autocomplete="off" spellcheck="false"></label><button type="button" id="swap" title="Swap source and destination" aria-label="Swap source and destination">⇄</button><label>Destination<input name="to" value="${esc(p.to)}" placeholder="10.20.1.10" required autocomplete="off" spellcheck="false"></label>
        <label class="narrow">Protocol<select name="proto" id="proto">${options([['tcp', 'TCP'], ['udp', 'UDP'], ['icmp', 'Ping']], p.proto || 'tcp')}</select></label><label class="narrow">Port<input name="port" id="port" type="number" min="1" max="65535" value="${esc(p.port || (p.from ? '' : 443))}"></label><button class="primary">Check</button></form>
      ${r?.error ? `<div class="msg err" role="alert">${esc(r.error)}</div>` : ''}
      ${r && !r.error && !r.total ? '<div class="notice">Neither address is on a network interface in the snapshots, so there is nothing to check. One end has to be an address in AWS.</div>' : ''}
      ${r?.counts ? `<div class="notice">${plural(r.counts.allowed + r.counts.blocked + r.counts.unknown, 'combination')} of addresses in use checked: ${num(r.counts.allowed)} allowed, ${num(r.counts.blocked)} blocked, ${num(r.counts.unknown)} not certain. Those with the same result for the same reasons are shown together, blocked first${r.total > r.paths.length ? `: the first ${r.paths.length} of ${num(r.total)} groups` : ''}. Addresses that no network interface has are not checked.</div>` : r?.total > 1 ? `<div class="notice">These addresses exist in more than one place: ${plural(r.total, 'combination')}${r.total > r.paths.length ? `, the first ${r.paths.length} shown` : ''}.</div>` : ''}</section>
      ${(r?.paths || []).map((x) => {
    const stops = x.steps.filter((s) => s.verdict === 'blocked');
    return `<section><p class="verdict"><span class="pill ${VERDICT[x.verdict]}"></span> ${headline(x)}</p>
        ${stops.length ? `<ul class="stops">${stops.map((s) => `<li>${s.way === 'back' ? 'On the way back: ' : ''}${esc(s.detail)}</li>`).join('')}</ul>` : ''}
        <p>${end(x.src, 'From')}<br>${end(x.dst, 'To')}</p>
        ${x.same?.count > 1 ? `<details><summary>The same for ${plural(x.same.count, 'combination')} of addresses</summary>${[['From', x.same.from], ['To', x.same.to]].filter(([, l]) => l.length).map(([what, l]) => `<p>${what} <span class="mono">${esc(l.join(', '))}</span></p>`).join('')}</details>` : ''}
        <ol class="hops" aria-label="The way there">${x.hops.map((h) => `<li><span class="muted">${esc(h.kind)}</span>${refLink(h.ref, h.name)}${h.account ? `<span class="muted">${esc(h.account)}</span>` : ''}</li>`).join('')}</ol>
        ${parallel(x)}
        ${[['there', 'The way there'], ['back', 'The way back']].map(([way, title]) => [title, x.steps.filter((s) => s.way === way)]).filter(([, l]) => l.length)
    .map(([title, l]) => `<h3>${title}</h3>${table(title, ['Step', 'Where', 'Result', 'Why'], l.map(trafficStep), { tall: false })}`).join('')}</section>`;
  }).join('')}`,
    after() {
      filters('traffic');
      const ping = () => { $('#port').disabled = $('#proto').value === 'icmp'; $('#port').required = !$('#port').disabled; };
      $('#proto').onchange = ping; // no check until asked
      ping();
      $('#swap').onclick = () => { const f = $('#filters'); [f.from.value, f.to.value] = [f.to.value, f.from.value]; };
    } };
  } },

  security: { title: 'Security', async draw(p) {
    const [r, accounts] = await Promise.all([api(`/api/findings?${new URLSearchParams({ account: p.account || '' })}`), api('/api/accounts')]);
    const text = (p.q || '').toLowerCase();
    const found = r.findings.filter((f) => (!p.severity || f.severity === p.severity) && (!text || `${f.name} ${f.id} ${f.detail} ${f.account.name} ${r.checks[f.check].title}`.toLowerCase().includes(text)));
    const groups = Object.entries(Object.groupBy ? Object.groupBy(found, (f) => f.check) : found.reduce((o, f) => { (o[f.check] ||= []).push(f); return o; }, {}))
      .map(([check, list]) => ({ check, list, worst: Math.min(...list.map((f) => SEVS.indexOf(f.severity))) })).sort((a, b) => a.worst - b.worst || b.list.length - a.list.length);
    const failing = new Set(r.findings.map((f) => f.check));
    const unread = Map.groupBy ? Map.groupBy(r.notChecked, (n) => n.check) : r.notChecked.reduce((o, n) => o.set(n.check, [...(o.get(n.check) || []), n]), new Map());
    const passed = Object.keys(r.checks).filter((c) => !failing.has(c) && !unread.has(c));
    if (!accounts.some((a) => a.snapshot)) return `<section>${pageHead('Security')}${noData()}</section>`;
    return { html: `<section>${pageHead('Security', `${plural(found.length, 'finding')} in ${plural(new Set(found.map((f) => f.account.id)).size, 'account')} · ${Object.keys(r.checks).length} checks on the newest snapshot of each account`)}
      <form id="filters" class="toolbar"><label class="grow">Search<input type="search" name="q" value="${esc(p.q)}" autocomplete="off"></label><label>Account<select name="account">${accountOptions(accounts, p.account)}</select></label>
        <label>Severity<select name="severity">${options([['', 'All'], ...SEVS.map((s) => [s, s[0].toUpperCase() + s.slice(1)])], p.severity || '')}</select></label><button>Search</button></form>
      ${groups.map(({ check, list, worst }) => {
    const c = r.checks[check];
    return `<details class="fold"><summary>${sev(SEVS[worst])}<strong>${esc(c.title)}</strong><span class="end">${esc(c.category)} · ${num(list.length)}</span></summary><div class="in"><p>${esc(c.why)}</p><p><strong>Fix:</strong> ${esc(c.fix)}</p>
        ${table(c.title, ['Resource', 'Severity', 'Account', 'Region', 'Details'], list.slice(0, 300).map((f) => [resourceCell(f), sev(f.severity), accountCell(f.account), esc(f.region), esc(f.detail)]))}
        ${list.length > 300 ? `<p class="muted">The first 300 of ${num(list.length)}. Choose an account to see the rest.</p>` : ''}</div></details>`;
  }).join('') || '<p class="empty">No findings match.</p>'}</section>
      ${unread.size ? `<section><h2>Not checked everywhere</h2><p class="sub muted">The role could not read what these checks need, so they are neither passed nor failed there.</p>${table('Not checked', ['Check', 'Accounts and regions'], [...unread].map(([c, list]) => [esc(r.checks[c].title), esc(list.slice(0, 8).map((n) => `${n.account.name} (${n.regions.join(', ')})`).join('; ')) + (list.length > 8 ? ` and ${list.length - 8} more` : '')]))}</section>` : ''}
      ${passed.length ? `<section><h2>Passed</h2><ul>${passed.map((c) => `<li>${esc(r.checks[c].title)}</li>`).join('')}</ul></section>` : ''}`,
    after: () => filters('security') };
  } },

  changes: { title: 'Changes', async draw(p) {
    const [list, accounts] = await Promise.all([api(`/api/changes?${new URLSearchParams({ account: p.account || '', days: p.days || 30 })}`), api('/api/accounts')]);
    return { html: `<section>${pageHead('Changes', 'Each snapshot compared with the one before it: groups, routes, public access, users and logging.')}
      <form id="filters" class="toolbar"><label>Account<select name="account">${accountOptions(accounts, p.account)}</select></label><label>Period<select name="days">${options([['7', '7 days'], ['30', '30 days'], ['90', '90 days']], p.days || '30')}</select></label></form>
      ${list.slice(0, 200).map((c, i) => changeFold(c, i < 3)).join('') || '<p class="empty">No changes between snapshots in this period. Each account needs at least two.</p>'}${list.length > 200 ? '<p class="muted">The newest 200 are shown.</p>' : ''}</section>`, after: () => filters('changes') };
  } },

  accounts: { title: 'AWS accounts', async draw(p) {
    const [list, state] = await Promise.all([api('/api/accounts'), api('/api/state')]);
    lastState = signature(state);
    const admin = me.role === 'admin';
    const s = state.sso;
    const text = (p.q || '').toLowerCase();
    const shown = list.filter((a) => `${a.name} ${a.id} ${a.email}`.toLowerCase().includes(text));
    const roles = [...new Set(list.flatMap((a) => a.roles))].map((r) => [r, list.filter((a) => a.roles.includes(r)).length]).sort((a, b) => b[1] - a[1]);
    const noRole = list.filter((a) => !a.role && !a.gone && a.enabled).length;
    const ready = list.filter((a) => a.enabled && a.role && !a.gone).length;
    const busy = state.jobs.running + state.jobs.queued;
    const signIn = !admin ? '' : s.pending ? `<div class="notice"><strong>Approve the sign-in in AWS</strong><p>Check that the page shows this code, then approve it. This page continues by itself.</p><div class="code">${esc(s.pending.userCode)}</div>
        <div class="formbtns"><a class="btnlink" href="${esc(s.pending.url)}" target="_blank" rel="noopener noreferrer">Open the AWS page</a><button type="button" id="ssoCancel">Cancel</button></div></div>`
      : s.connected ? `<p><span class="pill good">Signed in</span> to <span class="mono">${esc(s.startUrl)}</span> by ${esc(s.by)}, ${when(s.since)}. <button type="button" class="small" id="ssoOut">Sign out</button></p>`
        : `<p class="sub muted">Uses your AWS access portal (IAM Identity Center). You approve a code in the browser, and no access keys are needed. Everyone who logs in to this app then sees the snapshots of these accounts.</p>
        <form id="ssoForm" class="toolbar"><label class="grow">Access portal URL<input name="startUrl" type="url" required placeholder="https://d-1234567890.awsapps.com/start" value="${esc(s.startUrl)}"></label><label>Identity Center region<input name="region" required placeholder="us-east-1" value="${esc(s.region || 'us-east-1')}"></label><button class="primary">Sign in to AWS</button></form>`;
    const jobCell = (a) => {
      if (a.gone) return '<span class="pill warn">No longer in the portal</span>';
      if (a.job?.state === 'running') return '<span class="pill warn">Reading…</span>';
      if (a.job?.state === 'queued') return '<span class="pill">Waiting</span>';
      if (a.job?.state === 'failed') return `<span class="pill bad">Failed</span><small>${esc(a.job.error)}</small>`;
      if (!a.enabled) return '<span class="pill">Off</span>';
      if (!a.role) return '<span class="pill warn">Choose a role</span>';
      return a.snapshot ? `<span class="pill ${a.snapshot.errors.length ? 'warn' : 'good'}">${a.snapshot.errors.length ? `${plural(a.snapshot.errors.length, 'call')} failed` : 'Complete'}</span>` : '<span class="pill">No snapshot yet</span>';
    };
    return { html: `<section>${pageHead('AWS accounts', `${plural(list.length, 'account')} · ${ready} ready${state.syncedAt ? ` · list read ${ago(state.syncedAt)}` : ''} · ${state.jobs.everyHours ? `new snapshots every ${state.jobs.everyHours} h while signed in` : 'automatic snapshots off'}`)}
      ${signIn}${s.error ? `<div class="msg err" role="alert">${esc(s.error)}</div>` : ''}<div class="msg err" id="acMsg" role="alert">${esc(state.jobs.syncError)}</div>
      ${state.jobs.syncing ? `<div class="notice">Reading accounts and roles: ${state.jobs.syncing.done} of ${state.jobs.syncing.total || '…'}</div>` : ''}${busy ? `<div class="notice">Taking snapshots: ${state.jobs.running} running, ${state.jobs.queued} waiting</div>` : ''}</section>
      <section>${noRole ? `<div class="notice"><span class="pill warn">${plural(noRole, 'account')} without a role.</span> Only roles with a read-only or audit name are chosen automatically. For the others, choose one: this app only reads, whatever the role allows.</div>` : ''}
      <form id="filters" class="toolbar"><label class="grow">Filter<input type="search" name="q" value="${esc(p.q)}" placeholder="Name, ID or email" autocomplete="off"></label><button>Filter</button></form>
      ${admin && list.length ? `<div class="toolbar"><label>Role for the selected<select id="bulkRole"><option value="">Choose…</option>${roles.map(([r, n]) => `<option value="${esc(r)}">${esc(r)} (in ${n})</option>`).join('')}</select></label>
        <button type="button" id="setRole">Set role</button><button type="button" id="setOn">Turn on</button><button type="button" id="setOff">Turn off</button><span class="grow"></span>
        <button type="button" id="regionsBtn">Regions: ${state.regions.length ? esc(state.regions.join(', ')) : 'all enabled'}</button><button type="button" id="syncBtn"${s.connected && !state.jobs.syncing ? '' : ' disabled'}>Refresh list</button>
        <button type="button" class="primary" id="snapBtn"${s.connected ? '' : ' disabled'}>Take snapshots</button></div>` : ''}
      ${table('AWS accounts', [admin ? { t: 'Account', html: '<label class="check"><input type="checkbox" id="pickAll"> Account</label>' } : 'Account', 'Email', 'Role', 'Snapshot', 'State', ''], shown.map((a) => [
    admin ? `<label class="check"><input type="checkbox" data-pick="${esc(a.id)}"${picked.has(a.id) ? ' checked' : ''}><span>${accountCell(a)}</span></label>` : accountCell(a), esc(a.email),
    admin && a.roles.length ? `<select data-role="${esc(a.id)}" aria-label="Role for ${esc(a.name)}">${a.role ? '' : '<option value="">Choose…</option>'}${options(a.roles.map((r) => [r, r]), a.role)}</select>` : esc(a.role || a.snapshot?.role || ''),
    a.snapshot ? `${when(a.snapshot.takenAt)}<small>${plural(a.snapshot.resources, 'resource')}</small>` : '', jobCell(a),
    `${a.snapshot?.errors.length ? `<button type="button" class="small" data-errors="${esc(a.id)}">Errors</button> ` : ''}${a.snapshot ? `<button type="button" class="small" data-files="${esc(a.id)}">Files</button>` : ''}`,
  ]), { empty: list.length ? 'No account matches' : 'Sign in to AWS to read the list of accounts.' })}</section>`,
    after() {
      filters('accounts');
      const run = (fn) => async (e) => {
        const btn = e?.submitter || e?.currentTarget;
        if (btn?.tagName === 'BUTTON') btn.disabled = true;
        try {
          await fn();
          await show();
          if (flash && $('#acMsg')) $('#acMsg').textContent = flash;
          flash = '';
        } catch (err) {
          $('#acMsg').textContent = err.message;
          if (btn?.isConnected) btn.disabled = false;
        }
      };
      const on = (id, fn) => { const el = $(`#${id}`); if (el) el.onclick = run(fn); };
      const selected = () => {
        if (!picked.size) throw new Error('Tick the accounts first');
        return [...picked];
      };
      if ($('#ssoForm')) $('#ssoForm').onsubmit = (e) => { e.preventDefault(); const b = Object.fromEntries(new FormData(e.target)); run(() => api('/api/sso', 'POST', b))(e); };
      on('ssoCancel', () => api('/api/sso/pending', 'DELETE'));
      on('ssoOut', () => api('/api/sso', 'DELETE'));
      on('syncBtn', () => api('/api/accounts/sync', 'POST'));
      on('setRole', async () => {
        const role = $('#bulkRole').value;
        if (!role) throw new Error('Choose a role');
        const ids = selected();
        const { changed } = await api('/api/accounts', 'PATCH', { ids, role });
        say(`${changed} of ${ids.length} accounts changed`);
        if (changed < ids.length) flash = `${ids.length - changed} of the selected accounts don't have the role ${role} and were left as they are.`;
      });
      on('setOn', () => api('/api/accounts', 'PATCH', { ids: selected(), enabled: true }));
      on('setOff', () => api('/api/accounts', 'PATCH', { ids: selected(), enabled: false }));
      on('snapBtn', async () => {
        const { queued } = await api('/api/snapshots', 'POST', picked.size ? { ids: [...picked] } : {});
        if (!queued) throw new Error('None of these accounts is ready: they need a role, and not to be in progress already');
      });
      if ($('#regionsBtn')) $('#regionsBtn').onclick = () => ask({ title: 'Regions to read', text: 'Separated by commas. Leave it empty to read every region that each account has enabled, which is slower but misses nothing.', ok: 'Save',
        fields: `<label>Regions<input name="regions" value="${esc(state.regions.join(', '))}" placeholder="us-east-1, us-east-2"></label>`,
        action: async (f) => { await api('/api/regions', 'PUT', { regions: f.regions.split(',') }); await show(); } });
      for (const c of $$('[data-pick]')) c.onchange = () => { if (c.checked) picked.add(c.dataset.pick); else picked.delete(c.dataset.pick); };
      if ($('#pickAll')) $('#pickAll').onchange = (e) => { for (const c of $$('[data-pick]')) { c.checked = e.target.checked; c.onchange(); } };
      for (const el of $$('[data-role]')) el.onchange = run(() => api('/api/accounts', 'PATCH', { ids: [el.dataset.role], role: el.value }));
      for (const b of $$('[data-errors]')) b.onclick = () => info('What could not be read', `<ul class="lines">${list.find((a) => a.id === b.dataset.errors).snapshot.errors.map((x) => `<li>${esc(x.region)} · ${esc(x.types.join(', '))}: ${esc(x.error)}</li>`).join('')}</ul>`);
      for (const b of $$('[data-files]')) b.onclick = async () => {
        const files = await api(`/api/snapshots/${b.dataset.files}`);
        info('Snapshot files', `<ul>${files.map((f) => `<li><a href="/api/snapshots/${b.dataset.files}/${esc(f.file)}" download>${esc(new Date(f.takenAt).toLocaleString())}</a> <span class="muted">${Math.ceil(f.size / 1024)} KB</span></li>`).join('')}</ul>`);
      };
    } };
  } },

  users: { title: 'Users', async draw() {
    const list = await api('/api/users');
    const roles = [['viewer', 'Viewer: can look'], ['admin', 'Admin: can do everything']];
    return { html: `<section>${pageHead('Users', 'Who can log in to this app. These are not AWS users.', '<button type="button" class="primary" id="addUser">Add user</button>')}
      ${table('Users', ['User', 'Role', 'State', 'Last login', ''], list.map((u) => [esc(u.name), esc(u.role), u.disabled ? '<span class="pill">Disabled</span>' : '<span class="pill good">Active</span>', u.lastLoginAt ? when(u.lastLoginAt) : 'Never',
    `<button type="button" class="small" data-edit="${esc(u.name)}">Edit</button> <button type="button" class="small danger" data-del="${esc(u.name)}"${u.name === me.name ? ' disabled' : ''}>Delete</button>`]))}</section>`,
    after() {
      const pw = (label, req) => `<label>${label}<input name="password" type="password" minlength="${me.minPassword}" autocomplete="new-password"${req ? ' required' : ''}></label>`;
      $('#addUser').onclick = () => ask({ title: 'Add user', ok: 'Add', fields: `<label>User<input name="user" required maxlength="64" autocomplete="off"></label><label>Role<select name="role">${options(roles, 'viewer')}</select></label>${pw(`Password (${me.minPassword} characters or more)`, true)}`, action: async (f) => { await api('/api/users', 'POST', f); await show(); } });
      for (const b of $$('[data-edit]')) b.onclick = () => {
        const u = list.find((x) => x.name === b.dataset.edit);
        ask({ title: `Edit ${u.name}`, ok: 'Save', fields: `<label>Role<select name="role">${options(roles, u.role)}</select></label>${pw('New password (empty keeps it)', false)}<label class="check"><input type="checkbox" name="disabled"${u.disabled ? ' checked' : ''}> Disabled</label>`,
          action: async (f) => { await api(`/api/users/${encodeURIComponent(u.name)}`, 'PATCH', { role: f.role, password: f.password, disabled: !!f.disabled }); await show(); } });
      };
      for (const b of $$('[data-del]')) b.onclick = () => ask({ title: `Delete ${b.dataset.del}?`, ok: 'Delete', danger: true, action: async () => { await api(`/api/users/${encodeURIComponent(b.dataset.del)}`, 'DELETE'); await show(); } });
    } };
  } },
};

const picked = new Set(); // the accounts ticked, kept while the page draws itself again
let lastState = '';
let flash = ''; // said once the page has been drawn again

function info(title, html) {
  const d = $('#dialog');
  d.innerHTML = `<h2 id="dlgTitle">${esc(title)}</h2>${html}<form method="dialog"><button class="primary">Close</button></form>`;
  d.showModal();
}

// ---------- inventory ----------
// Sections on the left, a table with the columns of the section, and a panel with one resource.
// Everything shown is in the address: section, search, order and the open resource.
const inventory = {
  data: null, // the last answer
  accounts: [],
  drawn: '', // the parameters it was drawn for, without the open resource
  asked: 0,
  timer: 0,

  // The sections left out of the menu, kept in this browser. Until chosen: those not about the network.
  hidden(groups) {
    try {
      const saved = JSON.parse(localStorage.getItem('inventoryHidden'));
      if (Array.isArray(saved)) return saved;
    } catch {}
    return groups ? groups.filter((g) => g.extra).flatMap((g) => g.types) : ['bucket', 'volume', 'iamuser', 'trail', 'flowlog', 'detector'];
  },

  bind() {
    this.drawn = '';
    const form = $('#invFilters');
    const values = () => ({ ...params(), ...Object.fromEntries(new FormData(form)), page: '', open: '' });
    // While typing, the address is replaced, so that Back does not go letter by letter.
    const typed = () => { history.replaceState(null, '', link('inventory', values())); this.update(params()); };
    $('#invQ').value = params().q || '';
    $('#invQ').oninput = () => { clearTimeout(this.timer); this.timer = setTimeout(typed, 200); };
    form.onsubmit = (e) => { e.preventDefault(); clearTimeout(this.timer); typed(); };
    for (const el of $$('select', form)) el.onchange = () => { clearTimeout(this.timer); go('inventory', values()); };
    $('#invClear').onclick = () => { go('inventory', { type: params().type }); $('#invQ').focus(); };
    $('#invTable').onclick = (e) => {
      const sort = e.target.closest('[data-sort]');
      if (sort) {
        const p = params();
        return go('inventory', { ...p, sort: sort.dataset.sort, dir: p.sort === sort.dataset.sort && !p.dir ? 'desc' : '', page: '' });
      }
      const row = e.target.closest('tr[data-open]');
      // Selecting text to copy it is not a click on the row.
      if (row && !String(getSelection())) this.open(row.dataset.open);
    };
    $('#invTable').onkeydown = (e) => {
      if (e.key !== 'ArrowDown' && e.key !== 'ArrowUp') return;
      const row = e.target.closest('tr[data-open]');
      const next = e.key === 'ArrowDown' ? row?.nextElementSibling : row?.previousElementSibling;
      if (!next) return;
      e.preventDefault();
      $('.rowname', next).focus();
    };
    $('#invDetail').onclick = (e) => {
      const ref = e.target.closest('[data-ref]');
      if (ref) this.open(ref.dataset.ref);
      if (e.target.closest('#detClose')) this.close();
    };
  },

  open(key) { go('inventory', { ...params(), open: key }); },
  close() {
    const key = params().open;
    go('inventory', { ...params(), open: '' });
    $$('#invTable tr[data-open]').find((x) => x.dataset.open === key)?.querySelector('.rowname').focus();
  },

  // How old the data is: it is read from snapshots, not from AWS at this moment.
  age(account) {
    const times = this.accounts.filter((a) => a.snapshot && (!account || a.id === account)).map((a) => a.snapshot.takenAt).sort();
    if (!times.length) return '';
    const [old, last] = [ago(times[0]), ago(times.at(-1))];
    return `Not live. ${times.length > 1 ? 'Snapshots' : 'Snapshot'} taken ${old === last ? when(times[0]) : `between ${when(times.at(-1))} and ${when(times[0])}`}`;
  },

  async update(p) {
    const { open, ...rest } = p;
    const key = JSON.stringify(rest);
    if (key === this.drawn) return this.detail(open);
    const mine = ++this.asked;
    const hidden = this.hidden();
    const first = Object.keys(this.data?.types || { instance: 1 }).find((t) => !hidden.includes(t)) || 'instance';
    const type = p.type || (hidden.includes('instance') ? first : 'instance');
    $('#invTable').classList.add('loading');
    let r;
    try {
      r = await api(`/api/inventory?${new URLSearchParams({ ...rest, type: type === 'all' ? '' : type, hide: hidden.join(',') })}`);
    } catch (err) {
      if (mine === this.asked && $('#invTable')) {
        $('#invTable').classList.remove('loading');
        $('#invTable').innerHTML = `<div class="msg err" role="alert">${esc(err.message)}</div>`;
      }
      return;
    }
    if (mine !== this.asked || !$('#invTable')) return; // a newer search, or another view
    this.data = r;
    this.drawn = key;
    this.menu(r, p, type, hidden);
    this.table(r, p, type, hidden);
    await this.detail(open);
  },

  menu(r, p, type, hidden) {
    const count = (types) => types.reduce((n, t) => n + (r.counts[t] || 0), 0);
    const to = (t) => esc(link('inventory', { q: p.q, account: p.account, region: p.region, type: t }));
    const entry = (t, label, n) => `<li><a href="${to(t)}" id="sec-${t}"${t === type ? ' aria-current="page"' : ''}${n ? '' : ' class="none"'}><span>${esc(label)}</span><span class="count">${num(n)}</span></a></li>`;
    const seen = Object.keys(r.types).filter((t) => !hidden.includes(t));
    const focus = $('#invNav').contains(document.activeElement) ? document.activeElement.id : '';
    $('#invNav').innerHTML = `<ul>${entry('all', 'All sections', count(seen))}</ul>${r.groups.map((g) => {
      const types = g.types.filter((t) => (!hidden.includes(t) && r.present.includes(t)) || t === type);
      return types.length ? `<div><h3>${esc(g.label)}</h3><ul>${types.map((t) => entry(t, r.types[t], r.counts[t] || 0)).join('')}</ul></div>` : '';
    }).join('')}<button type="button" class="small" id="invChoose">Choose sections</button>`;
    if (focus) $(`#${focus}`)?.focus({ preventScroll: true });
    $('#invChoose').onclick = () => this.choose(r, hidden);
    // What the search finds where it is not being looked at.
    const list = (types) => types.filter((t) => r.counts[t]).map((t) => `<a href="${to(t)}">${esc(r.types[t])}</a> ${num(r.counts[t])}`).join(', ');
    const elsewhere = r.total ? '' : list(seen.filter((t) => t !== type));
    const inHidden = p.q ? list(hidden.filter((t) => t !== type)) : '';
    $('#invNote').innerHTML = [elsewhere && `Found in: ${elsewhere}`, inHidden && `In hidden sections: ${inHidden}`].filter(Boolean).join('<br>');
  },

  choose(r, hidden) {
    ask({ title: 'Sections to show', text: 'Kept in this browser. A search still tells you when a hidden section has something.', ok: 'Save',
      fields: `<div class="choose">${r.groups.map((g) => `<fieldset><legend>${esc(g.label)}</legend>${g.types.map((t) => `<label class="check"><input type="checkbox" name="${t}"${hidden.includes(t) ? '' : ' checked'}>${esc(r.types[t])}</label>`).join('')}</fieldset>`).join('')}</div>`,
      action: async (f) => {
        const off = Object.keys(r.types).filter((t) => !f[t]);
        if (off.length === Object.keys(r.types).length) throw new Error('Choose at least one section');
        try { localStorage.setItem('inventoryHidden', JSON.stringify(off)); } catch { throw new Error('This browser does not let the page save it'); }
        this.drawn = '';
        const p = params();
        if (off.includes(p.type)) go('inventory', { ...p, type: '', sort: '', dir: '', page: '', open: '' });
        else await this.update(p);
      } });
  },

  table(r, p, type) {
    const label = type === 'all' ? 'All sections' : r.types[type] || 'All sections';
    $('#invTitle').innerHTML = `${esc(label)} <span class="count">${num(r.total)}</span>`;
    $('#invAge').innerHTML = this.age(p.account);
    const form = $('#invFilters');
    form.region.innerHTML = options([['', 'All regions'], ...[...new Set([...r.regions, p.region].filter(Boolean))].map((x) => [x, x])], p.region || '');
    form.account.value = p.account || '';
    if (document.activeElement !== form.q) form.q.value = p.q || '';
    $('#invClear').hidden = !(p.q || p.account || p.region);
    say(`${label}: ${plural(r.total, 'resource')}`);

    const words = [...new Set((p.q || '').toLowerCase().split(/[\s,]+/).filter((w) => w.length > 1))].sort((a, b) => b.length - a.length);
    const find = words.length && new RegExp(`(${words.map((w) => w.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|')})`, 'gi');
    const mark = (t) => (find ? String(t).split(find).map((x, i) => (i % 2 ? `<mark>${esc(x)}</mark>` : esc(x))).join('') : esc(t));
    const rows = r.items.map((x) => ({ x, cells: [null, null, ...x.cells, x.id === x.name ? '' : x.id, x.region] }));
    // A column with nothing in it only takes room.
    const cols = r.columns.map((c, i) => ({ ...c, i })).filter(({ i, label: l }) => i < 2 || l === p.sort || rows.some(({ cells }) => cellList(cells[i]).length));
    const cell = (c) => {
      const all = cellList(c);
      const some = all.slice(0, all.length > 4 ? 3 : 4).map((v) => `<span class="ell" title="${esc(v.t ?? v)}">${v.tone ? `<span class="pill ${v.tone}">${mark(v.t)}</span>` : mark(v.t ?? v)}</span>`).join('');
      return some + (all.length > 4 ? `<span class="muted">+${all.length - 3} more</span>` : '');
    };
    const head = ({ label: l, n }) => {
      const on = l === p.sort;
      return `<th scope="col"${n ? ' class="n"' : ''}${on ? ` aria-sort="${p.dir ? 'descending' : 'ascending'}"` : ''}><button type="button" id="sort-${l.replace(/\W/g, '')}" data-sort="${esc(l)}" aria-description="Sortable">${esc(l)}<svg viewBox="0 0 10 10" aria-hidden="true"><path fill="currentColor" d="M5 2l4 6H1z"/></svg></button></th>`;
    };
    const focus = document.activeElement?.id?.startsWith('sort-') ? document.activeElement.id : '';
    const at = $('#invTable .wrap')?.scrollLeft || 0;
    $('#invTable').classList.remove('loading');
    $('#invTable').innerHTML = !rows.length ? `<p class="empty">${['tgw', 'tgwroutetable', 'vgw'].includes(type) && r.outdated ? `Not read yet: ${plural(r.outdated, 'snapshot')} ${r.outdated === 1 ? 'is' : 'are'} from before the app read this. ${me.role === 'admin' ? '<a href="#accounts">Sign in to AWS</a>' : 'Ask an admin to sign in to AWS'}, and new ones are taken without asking, the account that owns the transit gateway first.` : p.q || p.account || p.region ? 'Nothing here matches the search or the filters.' : 'None in the newest snapshots.'}</p>`
      : `<div class="wrap tall" role="region" tabindex="0" aria-label="${esc(label)}"><table><thead><tr>${cols.map(head).join('')}</tr></thead><tbody>${rows.map(({ x, cells }) => `<tr data-open="${esc(refKey(x, x.account.id, x.region))}">${cols.map(({ i, label: l, n }) => {
        if (i === 0) return `<th scope="row"><button type="button" class="rowname">${mark(x.name)}</button></th>`;
        const html = i === 1 ? `<span class="ell" title="${esc(x.account.id)}">${mark(x.account.name)}</span>` : cell(cells[i]);
        return `<td data-label="${esc(l)}" class="${n ? 'n' : ''}${l === 'ID' ? ' dim' : ''}${/IP$|^ID$|^Range$|DNS|Endpoint/.test(l) ? ' mono' : ''}">${html}</td>`;
      }).join('')}</tr>`).join('')}</tbody></table></div>`;
    if ($('#invTable .wrap')) $('#invTable .wrap').scrollLeft = p.sort ? at : 0;
    if (focus) $(`#${focus}`)?.focus({ preventScroll: true });

    const last = Math.max(0, Math.ceil(r.total / r.pageSize) - 1);
    $('#invPager').innerHTML = last ? `<button type="button" class="small" data-page="${r.page - 1}"${r.page ? '' : ' disabled'}>Previous</button>Page ${r.page + 1} of ${last + 1}<button type="button" class="small" data-page="${r.page + 1}"${r.page < last ? '' : ' disabled'}>Next</button>` : '';
    for (const b of $$('[data-page]')) b.onclick = () => go('inventory', { ...params(), page: b.dataset.page, open: '' });
  },

  // The panel of one resource: `key` is "<type>|<account>|<region>|<id>".
  async detail(key) {
    const box = $('#invDetail');
    for (const tr of $$('#invTable tr[data-open]')) tr.classList.toggle('open', tr.dataset.open === key);
    if (!key) {
      box.dataset.key = '';
      box.hidden = true;
      return;
    }
    if (box.dataset.key === key) return;
    box.dataset.key = key;
    const [type, account, region, id] = key.split('|');
    const r = await api(`/api/inventory/item?${new URLSearchParams({ type, account, region, id })}`).catch((err) => ({ error: err.message }));
    if (box.dataset.key !== key || !box.isConnected) return;
    const one = (v, label) => {
      if (v.ref) return `<button type="button" class="ref" data-ref="${esc(refKey({ type: v.type, id: v.ref }, v.account || account, v.region || region))}" title="${esc(v.ref)}">${esc(v.t)}</button>`;
      if (v.tone) return `<span class="pill ${v.tone}">${esc(v.t)}</span>`;
      return / IP$/.test(label) ? `<a href="${esc(link('iplookup', { ip: v }))}" title="IP lookup">${esc(v)}</a>` : esc(v);
    };
    const cell = (c, label) => cellList(c).map((v) => one(v, label)).join('<br>');
    const close = '<button type="button" class="icon-btn" id="detClose" aria-label="Close details" title="Close (Esc)"><svg viewBox="0 0 24 24" aria-hidden="true"><path stroke="currentColor" stroke-width="2" stroke-linecap="round" d="M6 6l12 12M18 6 6 18"/></svg></button>';
    box.innerHTML = r.error ? `<div class="drawer-head"><h3 id="detTitle" tabindex="-1">Not found</h3>${close}</div><div class="drawer-body"><p>${esc(r.error)}</p></div>`
      : `<div class="drawer-head"><div><p class="muted">${esc(r.kind)}</p><h3 id="detTitle" tabindex="-1">${esc(r.name)}</h3>${r.id !== r.name ? `<p class="mono">${esc(r.id)}</p>` : ''}<p class="muted">${esc(r.account.name)} · ${esc(r.account.id)} · ${esc(r.region)} · snapshot ${when(r.takenAt)}</p></div>${close}</div>
        <div class="drawer-body">${r.settings.length ? `<section><h4>Settings</h4><dl class="kv">${r.settings.map(([l, c]) => `<dt>${esc(l)}</dt><dd>${cell(c, l)}</dd>`).join('')}</dl></section>` : ''}
        ${r.contents.map((c) => `<section><h4>${esc(c.title)} <span class="muted">${num(c.rows.length)}</span></h4>${table(c.title, c.heads, c.rows.map((row) => row.map((v) => cell(v))), { tall: false, empty: 'None' })}</section>`).join('')}
        ${r.usedBy.map((u) => `<section><h4>${esc(u.label)} <span class="muted">${num(u.total)}</span></h4><ul class="uses">${u.items.map((v) => `<li>${one(v)}${v.how ? ` <span class="muted">${esc(v.how)}</span>` : ''}</li>`).join('')}</ul>${u.total > u.items.length ? `<p class="muted">The first ${num(u.items.length)} are shown.</p>` : ''}</section>`).join('')}</div>`;
    box.hidden = false;
    $('.drawer-body', box).scrollTop = 0;
    $('#detTitle').focus({ preventScroll: true });
  },
};
const cellList = (c) => (Array.isArray(c) ? c : [c]).filter((v) => v !== '' && v !== null && v !== undefined);
const refKey = (r, account, region) => [r.type, account, region, r.id].join('|');
addEventListener('keydown', (e) => {
  if (current !== 'inventory' || $('#dialog').open || $('#sidemenu').open || e.ctrlKey || e.metaKey || e.altKey) return;
  if (e.key === 'Escape' && params().open) inventory.close();
  if (e.key === '/' && $('#invQ') && !e.target.closest('input, select, textarea')) {
    e.preventDefault();
    $('#invQ').select();
  }
});

function changeFold(c, open = false) {
  const row = (x) => [resourceCell(x), sev(x.severity), esc(x.type), `<span class="${x.change === 'removed' ? 'removed' : x.change === 'added' ? 'added' : ''}">${x.change}</span>`,
    `<ul class="lines">${x.details.flatMap((d) => [...d.added.map((t) => `<li class="added">+ ${esc(d.field)}: ${esc(t)}</li>`), ...d.removed.map((t) => `<li class="removed">− ${esc(d.field)}: ${esc(t)}</li>`)]).slice(0, 40).join('')}</ul>`];
  return `<details class="fold"${open ? ' open' : ''}><summary>${sev(c.changes[0].severity)}<strong>${esc(c.account.name)}</strong><span>${esc(c.changes[0].name)} ${c.changes[0].change}${c.changes.length > 1 ? `, +${c.changes.length - 1} more` : ''}</span><span class="end">${when(c.to)}</span></summary>
    <div class="in"><p class="muted">Between ${esc(new Date(c.from).toLocaleString())} and ${esc(new Date(c.to).toLocaleString())}</p>${table(`Changes in ${c.account.name}`, ['Resource', 'Severity', 'Type', 'Change', 'Details'], c.changes.slice(0, 200).map(row))}</div></details>`;
}

// ---------- drawing ----------
let current = '';
async function show() {
  const wanted = location.hash.slice(1).split('?')[0];
  const name = Object.hasOwn(views, wanted) && (wanted !== 'users' || me.role === 'admin') ? wanted : 'overview';
  const mine = ++drawing;
  const moved = name !== current;
  current = name;
  document.title = `${views[name].title} · Marduk`;
  $('#viewTitle').textContent = views[name].title;
  for (const a of $$('#nav a')) if (a.dataset.view === name) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current');
  if ($('#sidemenu').open) $('#sidemenu').close();
  main.classList.toggle('wide', !!views[name].wide);
  // A view that can change in place does, without losing what is being typed or the scroll.
  if (!moved && views[name].patch?.(params())) return;
  main.classList.add('loading');
  let r;
  try {
    r = await views[name].draw(params());
  } catch (err) {
    r = `<section>${pageHead(views[name].title)}<div class="msg err" role="alert">${esc(err.message)}</div></section>`;
  }
  if (mine !== drawing) return;
  main.classList.remove('loading');
  const focus = !moved && main.contains(document.activeElement) ? document.activeElement.name || document.activeElement.id : null;
  const scroll = $('.wrap.tall')?.scrollTop;
  main.innerHTML = `<div class="view">${r.html ?? r}</div>`;
  r.after?.();
  if (moved) {
    scrollTo(0, 0);
    main.focus({ preventScroll: true });
  } else {
    if (scroll && $('.wrap.tall')) $('.wrap.tall').scrollTop = scroll;
    if (focus) $(`#${CSS.escape(focus)}, [name="${CSS.escape(focus)}"]`, main)?.focus({ preventScroll: true });
  }
}

// AWS accounts follows a sign-in and the snapshots in progress. It is drawn again only when
// something changed, and never under someone who is typing or has a dialog or a list open.
const signature = (s) => JSON.stringify([s.sso, s.jobs, s.regions, s.syncedAt]);
setInterval(async () => {
  if (document.hidden || current !== 'accounts' || $('#dialog').open) return;
  if (main.contains(document.activeElement) && document.activeElement.matches('input:not([type=checkbox]), select')) return;
  try {
    const s = await api('/api/state');
    if (signature(s) !== lastState && current === 'accounts') await show();
  } catch {}
}, 3000);

// ---------- menu, theme, session ----------
const wide = matchMedia('(min-width:1100px)');
const root = document.documentElement;
const placeMenu = () => {
  const [from, to] = wide.matches ? [$('#sidemenu'), $('#rail')] : [$('#rail'), $('#sidemenu')];
  if ($('#sidemenu').open) $('#sidemenu').close();
  to.append(...from.childNodes);
  $('#topbar').classList.toggle('topbar', !wide.matches);
};
$('#menuBtn').onclick = () => {
  if (!wide.matches) return $('#sidemenu').showModal();
  root.dataset.menu = root.dataset.menu === 'folded' ? '' : 'folded';
  try { localStorage.setItem('menu', root.dataset.menu); } catch {}
};
$('#menuClose').onclick = () => $('#sidemenu').close();
$('#themeBtn').onclick = () => {
  root.dataset.theme = root.dataset.theme === 'dark' ? 'light' : 'dark';
  try { localStorage.setItem('theme', root.dataset.theme); } catch {}
};
$('#logoutBtn').onclick = async () => { await api('/api/logout', 'POST').catch(() => {}); location.href = '/login'; };
$('#accountBtn').onclick = () => ask({ title: 'Change password', ok: 'Change',
  fields: `<label>Current password<input name="current" type="password" required autocomplete="current-password"></label><label>New password (${me.minPassword} characters or more)<input name="password" type="password" minlength="${me.minPassword}" required autocomplete="new-password"></label>`,
  action: (f) => api('/api/me/password', 'POST', f) });

(async () => {
  placeMenu();
  wide.onchange = placeMenu;
  me = await api('/api/me');
  document.body.dataset.role = me.role;
  $('#meName').textContent = me.name;
  $('#meRole').textContent = me.role === 'admin' ? 'Admin' : 'Viewer';
  addEventListener('hashchange', show);
  await show();
})();
