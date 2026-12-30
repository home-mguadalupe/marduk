const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'marduk-'));
const port = 20000 + (process.pid % 20000);
const base = `http://127.0.0.1:${port}`;
let child;

async function call(method, url, { cookie, body, headers } = {}) {
  const res = await fetch(base + url, { method, redirect: 'manual', headers: { ...(cookie && { cookie }), ...headers }, ...(body && { body: JSON.stringify(body) }) });
  return { status: res.status, location: res.headers.get('location'), cookie: res.headers.get('set-cookie')?.split(';')[0], data: await res.json().catch(() => null) };
}

test.before(async () => {
  child = spawn(process.execPath, [path.join(__dirname, '..', 'scripts', '..', 'server.js')], { env: { ...process.env, DATA_DIR: dir, PORT: port, BIND: '127.0.0.1' }, stdio: ['ignore', 'pipe', 'inherit'] });
  await new Promise((resolve, reject) => {
    child.stdout.on('data', (d) => String(d).includes('Marduk on') && resolve());
    child.on('exit', () => reject(new Error('The server did not start')));
  });
});
test.after(() => {
  child.kill();
  fs.rmSync(dir, { recursive: true, force: true });
});

test('login, first admin, roles and AWS routes', async () => {
  assert.equal((await call('GET', '/api/accounts')).status, 401);
  assert.equal((await call('GET', '/')).location, '/login');
  const temp = await call('POST', '/api/login', { body: { user: 'admin', password: 'admin' } });
  assert.equal(temp.status, 200);
  assert.equal((await call('GET', '/api/accounts', { cookie: temp.cookie })).status, 403);
  const { cookie } = await call('POST', '/api/setup', { cookie: temp.cookie, body: { user: 'ana', password: 'a long password' } });
  assert.equal((await call('POST', '/api/login', { body: { user: 'admin', password: 'admin' } })).status, 401);

  assert.deepEqual((await call('GET', '/api/accounts', { cookie })).data, []);
  assert.equal((await call('GET', '/api/state', { cookie })).data.sso.connected, false);
  assert.equal((await call('POST', '/api/snapshots', { cookie, body: {} })).status, 409);
  assert.equal((await call('POST', '/api/sso', { cookie, body: { startUrl: 'http://x', region: 'us-east-1' } })).status, 400);
  assert.equal((await call('POST', '/api/sso', { cookie, body: { startUrl: 'https://x.awsapps.com/start', region: 'evil.com/' } })).status, 400);
  assert.equal((await call('PUT', '/api/regions', { cookie, body: { regions: ['us-east-1', 'x'] } })).status, 400);
  assert.equal((await call('POST', '/api/sso', { cookie, headers: { origin: 'https://evil.example' }, body: {} })).status, 403);

  await call('POST', '/api/users', { cookie, body: { user: 'vera', role: 'viewer', password: 'another password' } });
  const viewer = (await call('POST', '/api/login', { body: { user: 'vera', password: 'another password' } })).cookie;
  assert.equal((await call('GET', '/api/findings', { cookie: viewer })).status, 200);
  for (const [m, u] of [['GET', '/api/users'], ['POST', '/api/sso'], ['DELETE', '/api/sso'], ['POST', '/api/snapshots'], ['PATCH', '/api/accounts']]) assert.equal((await call(m, u, { cookie: viewer, ...(m !== 'GET' && { body: {} }) })).status, 403, `${m} ${u}`);
});
