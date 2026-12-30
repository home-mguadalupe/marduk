// Sign-in to AWS through IAM Identity Center (the access portal), like `aws sso login`: the person
// approves a code in the browser, and this app gets a token that lists accounts and gives
// short-lived credentials for a role. No access keys are made or stored.
const { SSOOIDCClient, RegisterClientCommand, StartDeviceAuthorizationCommand, CreateTokenCommand } = require('@aws-sdk/client-sso-oidc');
const { SSOClient, ListAccountsCommand, ListAccountRolesCommand, GetRoleCredentialsCommand, LogoutCommand } = require('@aws-sdk/client-sso');
const store = require('./store');
const secrets = require('./secrets');

const FILE = 'sso.json';
const SCOPE = 'sso:account:access';
const DEVICE_GRANT = 'urn:ietf:params:oauth:grant-type:device_code';
const EARLY_MS = 5 * 60 * 1000; // a token is renewed this long before it ends
const REGION = /^[a-z]{2}(-[a-z]+)+-\d$/;

let session = null; // { startUrl, region, clientId, clientSecret, accessToken, refreshToken, expiresAt, since, by }
let pending = null; // the sign-in waiting for approval
let lastError = null;
let refreshing = null;
let creds = new Map(); // "<account>/<role>" -> credentials

const oidc = (region) => new SSOOIDCClient({ region, maxAttempts: 4 });
let portalClient;
const portal = () => (portalClient ||= new SSOClient({ region: session.region, maxAttempts: 10, retryMode: 'adaptive' }));

function save(next) {
  session = next;
  portalClient = null;
  if (next) store.write(FILE, { sealed: secrets.encrypt(JSON.stringify(next), 'aws-sso') });
  else store.remove(FILE);
}

function init() {
  const saved = store.read(FILE, null);
  if (!saved) return;
  try {
    session = JSON.parse(secrets.decrypt(saved.sealed, 'aws-sso'));
  } catch (err) {
    lastError = err.message;
  }
}

function checkInput({ startUrl, region }) {
  let url;
  try {
    url = new URL(String(startUrl || '').trim());
  } catch {}
  if (url?.protocol !== 'https:') throw new Error('The access portal URL must start with https://, e.g. https://d-1234567890.awsapps.com/start');
  region = String(region || '').trim().toLowerCase();
  if (!REGION.test(region)) throw new Error('Invalid region: use the one of IAM Identity Center, e.g. us-east-1');
  return { startUrl: (url.origin + url.pathname).replace(/\/$/, ''), region };
}

const keep = (r) => ({ accessToken: r.accessToken, refreshToken: r.refreshToken, expiresAt: Date.now() + r.expiresIn * 1000 });

// Starts a sign-in and answers with the code to approve; poll() waits for it in the background.
async function start(input, by) {
  const { startUrl, region } = checkInput(input);
  const client = oidc(region);
  const app = await client.send(new RegisterClientCommand({
    clientName: 'inventory-ui', clientType: 'public', scopes: [SCOPE], grantTypes: [DEVICE_GRANT, 'refresh_token'],
  }));
  const d = await client.send(new StartDeviceAuthorizationCommand({ clientId: app.clientId, clientSecret: app.clientSecret, startUrl }));
  if (!/^https:\/\//.test(d.verificationUriComplete)) throw new Error('AWS sent an unexpected sign-in address');
  lastError = null;
  pending = { startUrl, region, by, userCode: d.userCode, url: d.verificationUriComplete, expiresAt: Date.now() + d.expiresIn * 1000 };
  poll(client, app, d, pending);
  return status();
}

async function poll(client, app, d, mine) {
  let wait = (d.interval || 5) * 1000;
  while (pending === mine) {
    await new Promise((r) => { setTimeout(r, wait).unref(); });
    if (pending !== mine) return; // cancelled, or replaced by a newer one
    try {
      const r = await client.send(new CreateTokenCommand({
        clientId: app.clientId, clientSecret: app.clientSecret, grantType: DEVICE_GRANT, deviceCode: d.deviceCode,
      }));
      if (pending !== mine) return;
      pending = null;
      creds = new Map();
      save({ startUrl: mine.startUrl, region: mine.region, clientId: app.clientId, clientSecret: app.clientSecret,
        ...keep(r), since: new Date().toISOString(), by: mine.by });
      onConnected();
      return;
    } catch (err) {
      if (err.name === 'AuthorizationPendingException') continue;
      if (err.name === 'SlowDownException') {
        wait += 5000;
        continue;
      }
      if (pending !== mine) return;
      pending = null;
      lastError = err.name === 'ExpiredTokenException' ? 'The code expired before it was approved. Start again.' : `Sign-in failed: ${err.message || err.name}`;
      return;
    }
  }
}

let onConnected = () => {};

class SignedOut extends Error {
  constructor() {
    super('Not signed in to AWS, or the sign-in has ended: sign in again under AWS accounts');
    this.status = 409;
    this.signedOut = true;
  }
}

const usable = () => !!session && (session.expiresAt > Date.now() || !!session.refreshToken);

async function token() {
  if (!usable()) throw new SignedOut();
  if (session.expiresAt - EARLY_MS > Date.now()) return session.accessToken;
  if (!session.refreshToken) return session.accessToken; // until it ends
  refreshing ||= refresh(session).finally(() => { refreshing = null; });
  return refreshing;
}

async function refresh(s) {
  try {
    const r = await oidc(s.region).send(new CreateTokenCommand({
      clientId: s.clientId, clientSecret: s.clientSecret, grantType: 'refresh_token', refreshToken: s.refreshToken,
    }));
    if (session !== s) throw new SignedOut();
    save({ ...s, ...keep(r), refreshToken: r.refreshToken || s.refreshToken });
    return session.accessToken;
  } catch (err) {
    // The portal session ended. AWS may refuse without naming the error, so the status counts too.
    // A network error, or AWS being busy, keeps the token, to try again later.
    const status = err.$metadata?.httpStatusCode || err.$response?.statusCode;
    console.error(`The AWS sign-in could not be renewed: ${err.name}, HTTP ${status || 'no answer'}`);
    if ((/InvalidGrant|ExpiredToken|InvalidClient|UnauthorizedClient|AccessDenied/.test(err.name) || ([400, 401, 403].includes(status) && !/Throttl|SlowDown|TooMany/.test(err.name))) && session === s) end();
    if (!usable()) throw new SignedOut();
    throw err;
  }
}

function end() {
  creds = new Map();
  save(null);
  lastError = 'The AWS sign-in has ended. Sign in again to take new snapshots.';
}

async function call(Command, input) {
  const accessToken = await token();
  const used = session;
  try {
    return await portal().send(new Command({ ...input, accessToken }));
  } catch (err) {
    if (err.name === 'UnauthorizedException') {
      if (session === used) end();
      throw new SignedOut();
    }
    throw err;
  }
}

async function all(Command, input, field) {
  const out = [];
  let nextToken;
  do {
    const r = await call(Command, { ...input, nextToken, maxResults: 100 });
    out.push(...(r[field] || []));
    nextToken = r.nextToken;
  } while (nextToken);
  return out;
}

const listAccounts = async () => (await all(ListAccountsCommand, {}, 'accountList'))
  .map((a) => ({ id: a.accountId, name: a.accountName || a.accountId, email: a.emailAddress || '' }));
const listRoles = async (accountId) => (await all(ListAccountRolesCommand, { accountId }, 'roleList')).map((r) => r.roleName).sort();

// A credentials provider for the SDK clients of one account.
const credentialsFor = (accountId, roleName) => async () => {
  const key = `${accountId}/${roleName}`;
  const c = creds.get(key);
  if (c && c.expiration - EARLY_MS > Date.now()) return c;
  const { roleCredentials: r } = await call(GetRoleCredentialsCommand, { accountId, roleName });
  const fresh = { accessKeyId: r.accessKeyId, secretAccessKey: r.secretAccessKey, sessionToken: r.sessionToken, expiration: new Date(r.expiration) };
  creds.set(key, fresh);
  return fresh;
};

function cancel() {
  pending = null;
}

// Ends the session at AWS too, so that the token is worth nothing afterwards.
async function signOut() {
  const s = session;
  pending = null;
  creds = new Map();
  const client = s && portal();
  save(null);
  lastError = null;
  if (s) await client.send(new LogoutCommand({ accessToken: s.accessToken })).catch(() => {});
}

// Never the tokens.
function status() {
  return {
    connected: usable(),
    startUrl: session?.startUrl || pending?.startUrl || '', region: session?.region || pending?.region || '',
    since: session?.since || null, by: session?.by || null,
    pending: pending && { userCode: pending.userCode, url: pending.url, expiresAt: pending.expiresAt },
    error: lastError,
  };
}

module.exports = { init, start, cancel, signOut, status, usable, listAccounts, listRoles, credentialsFor, checkInput, onConnect: (fn) => { onConnected = fn; } };
