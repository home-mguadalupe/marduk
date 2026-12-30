// Login accounts of this app (not of AWS), in data/users.json.
// Passwords are kept only as scrypt hashes; records returned by list() / get() never carry them.
//
// Roles: "admin" can do everything, "viewer" can only look (see auth.allowed()).
const fs = require('node:fs');
const path = require('node:path');
const { DATA_DIR } = require('./store');

const JSON_FILE = path.join(DATA_DIR, 'users.json');
const ROLES = ['admin', 'viewer'];

// Names are compared without case, so they are stored in lower case.
function normName(name) {
  const n = String(name ?? '').trim().toLowerCase();
  if (!/^[a-z0-9][a-z0-9._@-]{0,63}$/.test(n)) {
    throw new Error('User name: 1-64 letters, digits, ".", "_", "-" or "@", starting with a letter or digit');
  }
  return n;
}

function checkRole(role) {
  if (!ROLES.includes(role)) throw new Error(`Role must be ${ROLES.join(' or ')}`);
  return role;
}

const publicView = ({ salt, hash, ...u }) => u;

const jsonStore = {
  async init() {},
  read() {
    try {
      return JSON.parse(fs.readFileSync(JSON_FILE, 'utf8'));
    } catch (err) {
      if (err.code === 'ENOENT') return [];
      throw new Error(`Cannot read ${JSON_FILE}: ${err.message}`);
    }
  },
  save(list) {
    // Written to another file first: a full disk or a crash never leaves half a file, which
    // would lock everyone out.
    fs.writeFileSync(`${JSON_FILE}.tmp`, JSON.stringify(list, null, 2) + '\n', { mode: 0o600 });
    fs.renameSync(`${JSON_FILE}.tmp`, JSON_FILE);
  },
  async count() {
    return this.read().length;
  },
  async list() {
    return this.read();
  },
  async get(name) {
    return this.read().find((u) => u.name === name);
  },
  async add(u) {
    const list = this.read();
    if (list.some((x) => x.name === u.name)) throw new Error(`User "${u.name}" already exists`);
    this.save([...list, u]);
  },
  async update(name, fields) {
    this.save(this.read().map((u) => (u.name === name ? { ...u, ...fields } : u)));
  },
  async remove(name) {
    this.save(this.read().filter((u) => u.name !== name));
  },
};

const store = jsonStore;

module.exports = {
  ROLES,
  normName,
  checkRole,
  publicView,
  init: () => store.init(),
  count: () => store.count(),
  list: async () => (await store.list()).map(publicView),
  // With the password hash: only for auth.js.
  getWithHash: (name) => store.get(name),
  add: (u) => store.add(u),
  update: (name, fields) => store.update(name, fields),
  remove: (name) => store.remove(name),
};
