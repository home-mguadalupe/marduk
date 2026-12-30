// Starts the app with made-up accounts in demo-data/, away from the real data. `npm run demo`.
const path = require('node:path');
const fs = require('node:fs');

const DIR = path.join(__dirname, '..', 'demo-data');
process.env.DATA_DIR = DIR;
process.env.PORT ||= '5557';
process.env.AUTO_SNAPSHOT_HOURS = '0';
fs.rmSync(path.join(DIR, 'snapshots'), { recursive: true, force: true });

const store = require('../lib/store');
const snapshots = require('../lib/snapshots');
const { demo } = require('./demo-data');

const { accounts, snaps } = demo();
store.write('accounts.json', { accounts: Object.fromEntries(accounts.map((a) => [a.id, a])), regions: [], syncedAt: new Date().toISOString() });
for (const s of snaps) snapshots.save(s);
console.log(`Demo: ${accounts.length} made-up accounts in ${DIR}`);
require('../server');
