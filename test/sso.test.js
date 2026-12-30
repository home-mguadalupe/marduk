// The whole way through a made-up AWS: sign-in, accounts, roles, credentials, snapshot, sign-out.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'marduk-'));
process.env.DATA_DIR = dir;
const seen = [];
let approved = false;
let refreshes = 0;
let ended = false;

const aws = http.createServer((req, res) => {
  let body = '';
  req.on('data', (d) => { body += d; });
  req.on('end', () => {
    const p = req.url.split('?')[0];
    seen.push(`${req.method} ${p} ${/Action=(\w+)/.exec(body)?.[1] || ''}`.trim());
    const json = (status, data, type) => { res.writeHead(status, { 'content-type': 'application/json', ...(type && { 'x-amzn-errortype': type }) }); res.end(JSON.stringify(data)); };
    if (p === '/client/register') return json(200, { clientId: 'c', clientSecret: 's' });
    if (p === '/device_authorization') return json(200, { deviceCode: 'd', userCode: 'ABCD-EFGH', verificationUri: 'https://device.example', verificationUriComplete: 'https://device.example?c=1', expiresIn: 600, interval: 0.05 });
    if (p === '/token') {
      if (JSON.parse(body).grantType === 'refresh_token') {
        refreshes += 1;
        if (ended) { // as AWS refuses it: without the name of the error
          res.writeHead(403);
          return res.end('<AccessDeniedException/>');
        }
        return json(200, { accessToken: 'secret-token-2', refreshToken: 'r2', expiresIn: 1 });
      }
      return approved ? json(200, { accessToken: 'secret-token', refreshToken: 'r', expiresIn: 1 }) : json(400, { error: 'authorization_pending' }, 'AuthorizationPendingException');
    }
    if (p === '/assignment/accounts') return json(200, { accountList: [{ accountId: '111111111111', accountName: 'one', emailAddress: 'one@example.com' }, { accountId: '222222222222', accountName: 'two', emailAddress: 'two@example.com' }] });
    if (p === '/assignment/roles') return json(200, { roleList: (req.url.includes('111111111111') ? ['Admin', 'ReadOnlyAccess'] : ['Admin']).map((roleName) => ({ roleName })) });
    if (p === '/federation/credentials') return json(200, { roleCredentials: { accessKeyId: 'AK', secretAccessKey: 'SK', sessionToken: 'ST', expiration: Date.now() + 3600e3 } });
    if (p === '/logout') return json(200, {});
    if (/Action=DescribeVpcs&/.test(body)) {
      res.writeHead(200, { 'content-type': 'text/xml' });
      return res.end('<DescribeVpcsResponse><vpcSet><item><vpcId>vpc-1</vpcId><cidrBlock>10.9.0.0/16</cidrBlock><isDefault>false</isDefault><cidrBlockAssociationSet><item><cidrBlock>10.9.0.0/16</cidrBlock></item></cidrBlockAssociationSet></item></vpcSet></DescribeVpcsResponse>');
    }
    res.writeHead(403, { 'content-type': 'text/xml' });
    res.end('<Response><Errors><Error><Code>UnauthorizedOperation</Code><Message>no</Message></Error></Errors></Response>');
  });
});

const until = async (fn, what) => {
  for (let i = 0; i < 300; i += 1) {
    if (fn()) return;
    await new Promise((r) => { setTimeout(r, 50); });
  }
  throw new Error(`Timed out: ${what}`);
};

test('sign in, read accounts, take a snapshot, sign out', async () => {
  await new Promise((r) => { aws.listen(0, '127.0.0.1', r); });
  process.env.AWS_ENDPOINT_URL = `http://127.0.0.1:${aws.address().port}`;
  const sso = require('../lib/sso');
  const jobs = require('../lib/jobs');
  const accounts = require('../lib/accounts');
  const snapshots = require('../lib/snapshots');
  try {
    sso.onConnect(() => jobs.sync());
    const s = await sso.start({ startUrl: 'https://d-1.awsapps.com/start/#/', region: 'us-east-1' }, 'ana');
    assert.equal(s.pending.userCode, 'ABCD-EFGH');
    assert.equal(s.connected, false);
    assert.throws(() => jobs.enqueue(['111111111111']), /Sign in/);
    approved = true;
    await until(() => accounts.list().length === 2, 'accounts');
    assert.deepEqual(accounts.list().map((a) => a.role), ['ReadOnlyAccess', null]);
    assert.ok(refreshes > 0, 'the short token was renewed');
    const onDisk = fs.readFileSync(path.join(dir, 'sso.json'), 'utf8');
    assert.ok(!onDisk.includes('secret-token') && !JSON.stringify(sso.status()).includes('secret-token'));

    accounts.setRegions(['us-east-1']);
    assert.equal(jobs.enqueue(['111111111111', '222222222222']), 1, 'an account without a role is left out');
    await until(() => snapshots.latest('111111111111'), 'snapshot');
    const { snap } = snapshots.latest('111111111111');
    assert.deepEqual(snap.resources.map((r) => [r.type, r.cidrs]), [['vpc', ['10.9.0.0/16']]]);
    assert.ok(snap.errors.length > 10);

    // A session that ended is said, not shown as signed in while every snapshot fails.
    ended = true;
    await assert.rejects(sso.listAccounts(), (err) => err.signedOut === true);
    assert.equal(sso.status().connected, false);
    assert.match(sso.status().error, /has ended/);
    ended = false;
    await sso.start({ startUrl: 'https://d-1.awsapps.com/start', region: 'us-east-1' }, 'ana');
    await until(() => sso.status().connected && !jobs.status().syncing, 'second sign-in');

    await sso.signOut();
    assert.ok(seen.includes('POST /logout'));
    assert.equal(sso.status().connected, false);
    assert.ok(!fs.existsSync(path.join(dir, 'sso.json')));
  } finally {
    aws.closeAllConnections();
    aws.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
