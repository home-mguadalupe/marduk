// Reading the account list and taking snapshots, asked for in the UI or on a schedule.
const sso = require('./sso');
const accounts = require('./accounts');
const snapshots = require('./snapshots');
const { collect, pool, VERSION } = require('./collect');

const hours = (v, def) => (v === undefined || v === '' ? def : Math.max(0, Number(v) || 0));
const EVERY_HOURS = hours(process.env.AUTO_SNAPSHOT_HOURS, 24); // 0 turns it off
const ACCOUNTS_AT_ONCE = Math.max(1, Number(process.env.ACCOUNTS_AT_ONCE) || 3);
const TICK_MS = 10 * 60 * 1000;
const RETRY_MS = 60 * 60 * 1000;

const state = new Map(); // account -> { state: queued | running | failed, error, at }
const queue = [];
let running = 0;
let stopping = false;
let syncing = null; // { done, total }
let syncError = null;

async function sync() {
  if (syncing) return;
  syncing = { done: 0, total: 0 };
  syncError = null;
  try {
    const found = await sso.listAccounts();
    syncing.total = found.length;
    let failed = 0;
    await pool(found, 4, async (a) => {
      try {
        a.roles = await sso.listRoles(a.id);
      } catch (err) {
        if (err.signedOut) throw err;
        a.roles = null;
        failed += 1;
      }
      syncing.done += 1;
    });
    accounts.sync(found);
    if (failed) syncError = `The roles of ${failed} account(s) could not be read. Refresh the list to try again.`;
  } catch (err) {
    syncError = err.message;
  } finally {
    syncing = null;
  }
}

const ready = (a) => a.enabled && a.role && !a.gone;

function enqueue(ids) {
  if (!sso.usable()) throw Object.assign(new Error('Sign in to AWS first'), { status: 409 });
  let added = 0;
  for (const id of new Set(ids)) {
    const a = accounts.get(id);
    if (!a || !a.role || a.gone || ['queued', 'running'].includes(state.get(id)?.state)) continue;
    state.set(id, { state: 'queued' });
    queue.push(id);
    added += 1;
  }
  next();
  return added;
}

function next() {
  while (!stopping && running < ACCOUNTS_AT_ONCE && queue.length) {
    running += 1;
    const id = queue.shift();
    take(id).finally(() => {
      running -= 1;
      next();
    });
  }
}

async function take(id) {
  const account = accounts.get(id);
  state.set(id, { state: 'running', at: Date.now() });
  try {
    const snap = await collect({ account, role: account.role, credentials: sso.credentialsFor(id, account.role), wanted: accounts.regions() });
    snapshots.save(snap);
    state.delete(id);
  } catch (err) {
    state.set(id, { state: 'failed', error: err.message, at: Date.now() });
    console.error(`Snapshot of ${id} failed: ${err.message}`);
    if (err.signedOut) for (const q of queue.splice(0)) state.delete(q); // the others would fail the same way
  }
}

// Snapshots from before the app read all that it reads now: due at once, also after a restart.
// First the accounts with most attachments: they own the transit gateways the others depend on.
const outdated = (id) => (snapshots.latest(id)?.snap.version || 0) < VERSION;
const attachments = (id) => snapshots.latest(id)?.snap.resources.filter((r) => r.type === 'tgwattachment').length || 0;

function tick() {
  if (!EVERY_HOURS || !sso.usable()) return;
  const due = accounts.list().filter(ready).filter((a) => {
    const s = state.get(a.id);
    if (s?.state === 'failed' && Date.now() - s.at < RETRY_MS) return false;
    const last = snapshots.list(a.id)[0];
    return last && (outdated(a.id) || Date.now() - Date.parse(last.takenAt) >= EVERY_HOURS * 3600 * 1000); // the first one is asked for by a person
  });
  const order = due.map((a) => [a.id, outdated(a.id) ? attachments(a.id) : -1]).sort((x, y) => y[1] - x[1]);
  if (order.length) enqueue(order.map(([id]) => id));
}

function start() {
  sso.onConnect(async () => {
    for (const [id, s] of state) if (s.state === 'failed') state.delete(id); // worth trying again now
    await sync();
    tick();
  });
  setInterval(tick, TICK_MS).unref();
  setTimeout(tick, 5000).unref();
}

const status = () => ({
  syncing, syncError, everyHours: EVERY_HOURS, running, queued: queue.length,
  accounts: Object.fromEntries(state),
});

module.exports = { start, sync, enqueue, ready, status, stop: () => { stopping = true; queue.length = 0; } };
