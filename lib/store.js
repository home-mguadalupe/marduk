// Where everything is kept: JSON files in data/ (or DATA_DIR), readable by the owner only.
const fs = require('node:fs');
const path = require('node:path');

const DATA_DIR = path.resolve(process.env.DATA_DIR || path.join(__dirname, '..', 'data'));
fs.mkdirSync(DATA_DIR, { recursive: true, mode: 0o700 });
fs.chmodSync(DATA_DIR, 0o700);

function read(name, fallback) {
  try {
    return JSON.parse(fs.readFileSync(path.join(DATA_DIR, name), 'utf8'));
  } catch (err) {
    if (err.code === 'ENOENT') return fallback;
    throw new Error(`Cannot read ${name}: ${err.message}`);
  }
}

// Renamed when whole: a full disk or a crash never leaves half a file.
function write(name, data) {
  const full = path.join(DATA_DIR, name);
  fs.writeFileSync(`${full}.tmp`, JSON.stringify(data), { mode: 0o600 });
  fs.renameSync(`${full}.tmp`, full);
}

const remove = (name) => fs.rmSync(path.join(DATA_DIR, name), { force: true });

module.exports = { DATA_DIR, read, write, remove };
