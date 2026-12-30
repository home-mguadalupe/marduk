// The AWS accounts of the portal, and the role used to read each one.
const store = require('./store');

const FILE = 'accounts.json';
const REGION = /^[a-z]{2}(-[a-z]+)+-\d$/;
let data; // { accounts: { id: {...} }, regions: [], syncedAt }

const load = () => (data ||= { accounts: {}, regions: [], syncedAt: null, ...store.read(FILE, {}) });
const save = () => store.write(FILE, data);

// Only roles that can read by their name are chosen without asking. The name is all the portal
// shows: anything else, like AdministratorAccess, has to be a person's choice.
const READ_ROLES = [/^(aws)?read-?only(access)?$/i, /^security-?audit$/i, /read-?_?only/i, /security-?_?audit|auditor/i, /^view-?only(access)?$/i, /view-?_?only/i];
function readRole(roles) {
  for (const re of READ_ROLES) {
    const r = roles.find((x) => re.test(x));
    if (r) return r;
  }
  return null;
}

const list = () => Object.values(load().accounts).sort((a, b) => a.name.localeCompare(b.name));
const get = (id) => (Object.hasOwn(load().accounts, id) ? data.accounts[id] : undefined);

// `found`: [{ id, name, email, roles }], roles null when they could not be read. Accounts no
// longer in the portal are kept, marked, because their snapshots are.
function sync(found) {
  load();
  const now = new Set(found.map((a) => a.id));
  for (const a of found) {
    const old = data.accounts[a.id];
    const roles = a.roles || old?.roles || [];
    const role = old?.role && roles.includes(old.role) ? old.role : readRole(roles);
    data.accounts[a.id] = { enabled: true, ...old, ...a, roles, role, gone: false };
  }
  for (const a of Object.values(data.accounts)) if (!now.has(a.id)) a.gone = true;
  data.syncedAt = new Date().toISOString();
  save();
}

// Sets the role, or whether snapshots are taken, for several accounts. Those that don't have the
// role are left as they are. Answers how many were changed.
function update(ids, { role, enabled }) {
  if (!Array.isArray(ids) || !ids.length) throw new Error('Select at least one account');
  if (role === undefined && enabled === undefined) throw new Error('Nothing to change');
  if (enabled !== undefined && typeof enabled !== 'boolean') throw new Error('enabled must be true or false');
  let changed = 0;
  for (const id of new Set(ids.map(String))) {
    const a = get(id);
    if (!a) throw new Error(`Unknown account ${id}`);
    if (role !== undefined && !a.roles.includes(role)) continue;
    if (role !== undefined) a.role = role;
    if (enabled !== undefined) a.enabled = enabled;
    changed += 1;
  }
  save();
  return changed;
}

function setRegions(regions) {
  if (!Array.isArray(regions)) throw new Error('regions must be a list');
  const clean = [...new Set(regions.map((r) => String(r).trim().toLowerCase()).filter(Boolean))];
  for (const r of clean) if (!REGION.test(r)) throw new Error(`Invalid region "${r}"`);
  load().regions = clean;
  save();
}

module.exports = { list, get, sync, update, setRegions, readRole, regions: () => load().regions, syncedAt: () => load().syncedAt };
