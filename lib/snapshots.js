// Snapshots on disk: data/snapshots/<account>/<time>.json.gz. The newest of each account is kept
// in memory with its audit, because every page needs it.
const fs = require('node:fs');
const path = require('node:path');
const zlib = require('node:zlib');
const { DATA_DIR } = require('./store');
const { audit, changes } = require('./audit');

const DIR = path.join(DATA_DIR, 'snapshots');
const KEEP = Math.max(2, Number(process.env.KEEP_SNAPSHOTS) || 60); // of each account
const FILE = /^\d{4}-\d{2}-\d{2}T\d{2}-\d{2}-\d{2}-\d{3}Z\.json\.gz$/;
const newest = new Map(); // account -> { file, snap, audit }
const diffs = new Map(); // "<account>/<older>/<newer>" -> changes

const accountDirs = () => (fs.existsSync(DIR) ? fs.readdirSync(DIR).filter((d) => /^\d{12}$/.test(d)) : []);
function files(account) {
  if (!/^\d{12}$/.test(account)) return [];
  try {
    return fs.readdirSync(path.join(DIR, account)).filter((f) => FILE.test(f)).sort().reverse();
  } catch {
    return [];
  }
}
const read = (account, file) => JSON.parse(zlib.gunzipSync(fs.readFileSync(path.join(DIR, account, file))));
const timeOf = (file) => file.slice(0, 24).replace(/T(\d\d)-(\d\d)-(\d\d)-(\d{3})Z/, 'T$1:$2:$3.$4Z');

function save(snap) {
  const dir = path.join(DIR, snap.account.id);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const file = `${snap.takenAt.replace(/[:.]/g, '-')}.json.gz`;
  const full = path.join(dir, file);
  fs.writeFileSync(`${full}.tmp`, zlib.gzipSync(JSON.stringify(snap)), { mode: 0o600 });
  fs.renameSync(`${full}.tmp`, full);
  for (const old of files(snap.account.id).slice(KEEP)) fs.rmSync(path.join(dir, old), { force: true });
  return file;
}

// The newest snapshot of an account with its audit, or null.
function latest(account) {
  for (const file of files(account)) {
    const known = newest.get(account);
    if (known?.file === file) return known;
    try {
      const snap = read(account, file);
      const entry = { file, snap, audit: audit(snap) };
      newest.set(account, entry);
      return entry;
    } catch (err) {
      console.error(`Snapshot ${account}/${file} cannot be read: ${err.message}`); // the one before it, then
    }
  }
  return null;
}

const all = () => accountDirs().map(latest).filter(Boolean).sort((a, b) => a.snap.account.name.localeCompare(b.snap.account.name));

// What changed in an account since `since` (ms), newest first, one entry for each pair of snapshots.
function history(account, since) {
  const list = files(account);
  const out = [];
  for (let i = 0; i + 1 < list.length && Date.parse(timeOf(list[i])) >= since; i += 1) {
    const key = `${account}/${list[i + 1]}/${list[i]}`;
    if (!diffs.has(key)) {
      if (diffs.size > 5000) diffs.clear();
      try {
        diffs.set(key, changes(read(account, list[i + 1]), read(account, list[i])));
      } catch (err) {
        console.error(`Snapshots ${key} cannot be compared: ${err.message}`);
        continue;
      }
    }
    const c = diffs.get(key);
    if (c.length) out.push({ account, from: timeOf(list[i + 1]), to: timeOf(list[i]), changes: c });
  }
  return out;
}

const list = (account) => files(account).map((file) => ({ file, takenAt: timeOf(file), size: fs.statSync(path.join(DIR, account, file)).size }));
const filePath = (account, file) => (files(account).includes(file) ? path.join(DIR, account, file) : null);

module.exports = { save, latest, all, history, list, filePath };
