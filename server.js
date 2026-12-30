// Marduk: snapshots, inventory and security of many AWS accounts. Read-only. `node server.js`.
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const zlib = require('node:zlib');
const { pipeline } = require('node:stream');
const auth = require('./lib/auth');
const sso = require('./lib/sso');
const accounts = require('./lib/accounts');
const snapshots = require('./lib/snapshots');
const jobs = require('./lib/jobs');
const { CHECKS } = require('./lib/audit');
const { lookup } = require('./lib/lookup');
const { traffic } = require('./lib/traffic');
const { search, item } = require('./lib/inventory');

const PORT = Number(process.env.PORT) || 5556;
// All interfaces, over plain HTTP. BIND=127.0.0.1 keeps it to this computer.
const BIND = process.env.BIND || '0.0.0.0';
const CHANGE_DAYS = 30;

const HEADERS = {
  'Content-Security-Policy': "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
    + "img-src 'self' data:; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
  'X-Frame-Options': 'DENY',
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'same-origin',
  'Cache-Control': 'no-store',
};

function send(res, status, data, req) {
  const body = JSON.stringify(data);
  const headers = { 'Content-Type': 'application/json' };
  if (req && body.length > 16384 && /\bgzip\b/.test(req.headers['accept-encoding'] || '')) {
    zlib.gzip(body, (err, gz) => {
      if (err) return res.destroy();
      res.writeHead(status, { ...headers, 'Content-Encoding': 'gzip' });
      res.end(gz);
    });
    return;
  }
  res.writeHead(status, headers);
  res.end(body);
}

const MAX_BODY = 1e6;
function readJson(req) {
  return new Promise((resolve, reject) => {
    const parts = [];
    let size = 0;
    req.on('data', (c) => {
      size += c.length;
      if (size <= MAX_BODY) return parts.push(c);
      parts.length = 0;
      reject(Object.assign(new Error('The request is too large'), { status: 413 }));
    });
    req.on('error', reject);
    req.on('end', () => {
      try {
        const raw = Buffer.concat(parts).toString('utf8');
        const body = raw ? JSON.parse(raw) : {};
        if (!body || typeof body !== 'object') throw new Error();
        resolve(body);
      } catch {
        reject(Object.assign(new Error('Invalid JSON body'), { status: 400 }));
      }
    });
  });
}

async function sendFile(res, full, headers) {
  const st = await fs.promises.stat(full).catch(() => null);
  if (!st?.isFile()) return send(res, 404, { error: 'Not found' });
  res.writeHead(200, { ...headers, 'Content-Length': st.size });
  pipeline(fs.createReadStream(full), res, () => {});
}
const page = (res, file) => sendFile(res, path.join(__dirname, 'public', file), { 'Content-Type': 'text/html; charset=utf-8' });

// Served without a login, because the login page uses them.
const ASSETS = {
  '/assets/archivo.woff2': ['font/woff2', 'public, max-age=31536000, immutable'],
  '/assets/ziggurat.svg': ['image/svg+xml', 'public, max-age=3600'],
  '/assets/auth.css': ['text/css; charset=utf-8', 'no-cache'],
  '/assets/app.css': ['text/css; charset=utf-8', 'no-cache'],
  '/assets/app.js': ['text/javascript; charset=utf-8', 'no-cache'],
};

const redirect = (res, to) => {
  res.writeHead(302, { Location: to });
  res.end();
};
const count = (list, key) => list.reduce((o, x) => ({ ...o, [x[key]]: (o[x[key]] || 0) + 1 }), {});
const since = (days) => Date.now() - days * 86400000;

// Every account: what the portal says, its snapshot and what is happening with it.
function accountList() {
  const working = jobs.status().accounts;
  const known = new Map(accounts.list().map((a) => [a.id, a]));
  for (const { snap } of snapshots.all()) if (!known.has(snap.account.id)) known.set(snap.account.id, { ...snap.account, email: '', roles: [], role: null, enabled: false, gone: true });
  return [...known.values()].map((a) => {
    const l = snapshots.latest(a.id);
    return {
      ...a, job: working[a.id] || null,
      snapshot: l && {
        takenAt: l.snap.takenAt, role: l.snap.role, regions: l.snap.regions, resources: l.snap.resources.length, errors: l.snap.errors,
        severities: count(l.audit.findings, 'severity'), instances: l.snap.resources.filter((r) => r.type === 'instance').length,
        vpcs: l.snap.resources.filter((r) => r.type === 'vpc' && !r.isDefault).length,
      },
    };
  }).sort((a, b) => a.name.localeCompare(b.name));
}

async function handle(req, res) {
  const url = new URL(req.url, 'http://localhost');
  const p = url.pathname;
  const m = req.method;
  const q = Object.fromEntries(url.searchParams);
  const is = (method, path_) => m === method && p === path_;

  if (m === 'GET' && Object.hasOwn(ASSETS, p)) {
    const [type, cache] = ASSETS[p];
    return sendFile(res, path.join(__dirname, 'public', p), { 'Content-Type': type, 'Cache-Control': cache });
  }
  if (m !== 'GET' && m !== 'HEAD' && !auth.sameOrigin(req)) return send(res, 403, { error: 'Cross-site request refused' });

  // ---------- login ----------
  const authResult = (r, ok = { ok: true }) => {
    if (r.cookie) res.setHeader('Set-Cookie', r.cookie);
    if (r.retryAfter) res.setHeader('Retry-After', r.retryAfter);
    return r.error ? send(res, r.status, { error: r.error }) : send(res, 200, ok);
  };
  if (is('POST', '/api/login')) {
    const b = await readJson(req);
    return authResult(await auth.login(req, b.user, b.password));
  }
  if (is('POST', '/api/logout')) {
    res.setHeader('Set-Cookie', auth.logout(req));
    return send(res, 200, { ok: true });
  }
  if (is('GET', '/api/login/info')) return send(res, 200, { firstStart: auth.setupPending() });

  const user = auth.user(req);
  if (user?.role === 'setup') {
    if (is('GET', '/setup')) return page(res, 'setup.html');
    if (is('POST', '/api/setup')) {
      const b = await readJson(req);
      return authResult(await auth.setup(req, user, b.user, b.password));
    }
    return p.startsWith('/api/') ? send(res, 403, { error: 'Create your own admin account first: open /setup' }) : redirect(res, '/setup');
  }
  if (m === 'GET' && (p === '/login' || p === '/setup')) {
    if (user) return redirect(res, '/');
    return p === '/setup' ? redirect(res, '/login') : page(res, 'login.html');
  }
  if (!user) return p.startsWith('/api/') ? send(res, 401, { error: 'Not logged in' }) : redirect(res, '/login');
  if (!auth.allowed(user, m, p)) return send(res, 403, { error: 'Read-only account: ask an admin' });

  // ---------- accounts of this app ----------
  if (is('GET', '/')) return page(res, 'index.html');
  if (is('GET', '/api/me')) return send(res, 200, { ...user, minPassword: auth.MIN_PASSWORD });
  if (is('POST', '/api/me/password')) {
    const b = await readJson(req);
    return authResult(await auth.changeOwnPassword(req, user, b.current, b.password));
  }
  if (is('GET', '/api/users')) return send(res, 200, await auth.listUsers());
  if (is('POST', '/api/users')) {
    const b = await readJson(req);
    return send(res, 201, await auth.addUser(b.user, b.role, b.password));
  }
  let match = p.match(/^\/api\/users\/([^/]+)$/);
  if (match && (m === 'PATCH' || m === 'DELETE')) {
    const name = decodeURIComponent(match[1]);
    const r = m === 'PATCH' ? await auth.updateUser(user, name, await readJson(req)) : await auth.removeUser(user, name);
    return authResult(r, r.user || { ok: true });
  }

  // ---------- AWS sign-in and accounts ----------
  if (is('GET', '/api/state')) {
    const s = sso.status();
    // Only an admin can approve the code.
    return send(res, 200, { sso: user.role === 'admin' ? s : { connected: s.connected, error: s.error }, jobs: jobs.status(), regions: accounts.regions(), syncedAt: accounts.syncedAt() }, req);
  }
  if (is('POST', '/api/sso')) return send(res, 200, await sso.start(await readJson(req), user.name));
  if (is('DELETE', '/api/sso/pending')) {
    sso.cancel();
    return send(res, 200, sso.status());
  }
  if (is('DELETE', '/api/sso')) {
    await sso.signOut();
    return send(res, 200, sso.status());
  }
  if (is('POST', '/api/accounts/sync')) {
    if (!sso.usable()) return send(res, 409, { error: 'Sign in to AWS first' });
    jobs.sync();
    return send(res, 202, { ok: true });
  }
  if (is('GET', '/api/accounts')) return send(res, 200, accountList(), req);
  // Body: { ids, role?, enabled? }
  if (is('PATCH', '/api/accounts')) {
    const b = await readJson(req);
    return send(res, 200, { changed: accounts.update(b.ids, b) });
  }
  // Body: { regions: [] } for all that each account has enabled.
  if (is('PUT', '/api/regions')) {
    accounts.setRegions((await readJson(req)).regions);
    return send(res, 200, { regions: accounts.regions() });
  }
  // Body: { ids }, or nothing for every account that is ready.
  if (is('POST', '/api/snapshots')) {
    const b = await readJson(req);
    const ids = Array.isArray(b.ids) ? b.ids.map(String) : accounts.list().filter(jobs.ready).map((a) => a.id);
    return send(res, 202, { queued: jobs.enqueue(ids) });
  }
  match = p.match(/^\/api\/snapshots\/(\d{12})$/);
  if (m === 'GET' && match) return send(res, 200, snapshots.list(match[1]));
  match = p.match(/^\/api\/snapshots\/(\d{12})\/([\w.-]+)$/);
  if (m === 'GET' && match) {
    const full = snapshots.filePath(match[1], match[2]);
    if (!full) return send(res, 404, { error: 'Not found' });
    return sendFile(res, full, { 'Content-Type': 'application/gzip', 'Content-Disposition': `attachment; filename="${match[1]}_${match[2]}"` });
  }

  // ---------- reading the snapshots ----------
  const chosen = () => snapshots.all().filter((x) => !q.account || x.snap.account.id === q.account);
  if (is('GET', '/api/findings')) {
    const list = chosen();
    return send(res, 200, {
      checks: CHECKS,
      findings: list.flatMap((x) => x.audit.findings.map((f) => ({ ...f, account: x.snap.account }))),
      notChecked: list.flatMap((x) => x.audit.notChecked.map((n) => ({ ...n, account: x.snap.account }))),
    }, req);
  }
  if (is('GET', '/api/changes')) {
    const days = Math.min(365, Math.max(1, Number(q.days) || CHANGE_DAYS));
    const list = chosen().flatMap((x) => snapshots.history(x.snap.account.id, since(days)).map((h) => ({ ...h, account: x.snap.account })));
    return send(res, 200, list.sort((a, b) => b.to.localeCompare(a.to)), req);
  }
  if (is('GET', '/api/inventory')) return send(res, 200, search(chosen().map((x) => x.snap), q), req);
  if (is('GET', '/api/inventory/item')) {
    const every = snapshots.all().map((x) => x.snap);
    const snap = every.find((s) => s.account.id === q.account);
    const found = snap && item(snap, q, every);
    return found ? send(res, 200, found, req) : send(res, 404, { error: 'It is not in the newest snapshot of this account' });
  }
  if (is('GET', '/api/iplookup')) return send(res, 200, lookup(chosen().map((x) => x.snap), q.ip), req);
  if (is('GET', '/api/traffic')) return send(res, 200, traffic(snapshots.all().map((x) => x.snap), q), req);

  send(res, 404, { error: 'Not found' });
}

const server = http.createServer((req, res) => {
  for (const [k, v] of Object.entries(HEADERS)) res.setHeader(k, v);
  handle(req, res).catch((err) => {
    if (res.headersSent) return res.destroy();
    if (!err.status && !auth.user(req)) {
      console.error(`${req.method} ${req.url.split('?')[0]} failed: ${err.message}`);
      return send(res, 500, { error: 'Something went wrong: an admin can find the reason in the server log' });
    }
    send(res, err.status || 400, { error: err.message });
  });
});

for (const signal of ['SIGTERM', 'SIGINT']) {
  process.on(signal, () => {
    jobs.stop();
    server.close();
    setTimeout(() => process.exit(0), 200);
  });
}

(async () => {
  sso.init();
  await auth.init();
  server.listen(PORT, BIND, () => {
    console.log(`Marduk on http://${BIND}:${server.address().port}`);
    jobs.start();
  });
})().catch((err) => {
  console.error(`Startup failed: ${err.message}`);
  process.exit(1);
});
