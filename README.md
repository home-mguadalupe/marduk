# Marduk

**Order for every AWS account.** A small self-hosted web UI for many AWS accounts, from the family of
[Ravelin](https://github.com/home-mguadalupe/ravelin) (FortiGate) and Ishtar (Azure).
It signs in through your AWS access portal (IAM Identity Center), takes a snapshot of each account and answers
questions from those snapshots. **For now it only reads.** It is not affiliated with Amazon.

| Question | Where |
|---|---|
| Which account has this IP, and which rules name it? | **IP lookup** |
| Can the office range `10.200.5.0/24`, or `10.20.1.10`, reach `10.24.2.20` on TCP 5432, and what stops it? | **Traffic check** |
| Where is this resource, port or security group? | **Inventory** |
| What is open to the internet, unencrypted or without MFA? | **Security** (23 checks) |
| What changed since the last snapshot? | **Changes** |

## Start

Needs Node.js 20 or newer.

```bash
npm install
npm start        # http://<IP of this computer>:5556
npm run demo     # made-up accounts, http://127.0.0.1:5557
```

Or with Docker, over HTTPS: put `WEB_IP=<IP of the server>` in `.env`, run `docker compose up -d --build` and open
`https://<IP of the server>:5556` (see [HTTPS](#https)).

Log in with `admin` / `admin` and create your own admin; the temporary login is then removed.

1. **AWS accounts**: enter the access portal URL (`https://….awsapps.com/start`) and the region of IAM Identity Center.
2. Approve the code in the browser. The accounts and your roles in them are read.
3. Check the role of each account. One is chosen only if its name says read-only or audit; set the others yourself,
   many at a time. `ReadOnlyAccess` sees everything the app uses. With `SecurityAudit` or `ViewOnlyAccess`, some calls may fail.
4. **Take snapshots**. Tick a few accounts to try it first.

## Inventory

Sections on the left, each with its own columns; click a heading to sort. The search looks in names, IDs, addresses, rules and
routes as you type; commas separate searches (`10.1.2.3, 10.1.2.4`) and `/` jumps to it. Click a row for its settings, its rules or
routes and what uses it, with links between them. **Choose sections** hides what you don't need, in that browser only.
S3, EBS, IAM users, CloudTrail, flow logs and GuardDuty start hidden; **Security** checks them all the same.

## Good to know

- **The sign-in ends** when your portal session does (often 8 hours; your AWS administrator sets it). Automatic snapshots
  run only while signed in. After that, the last snapshots stay available.
- **What is not read is said.** If the role lacks a permission, the check shows as *not checked*, never as passed.
- **Traffic check is worked out, not tested.** It follows the traffic there and back through security groups, network ACLs,
  route tables, VPC peerings and transit gateways, also from on premises (VPN or Direct Connect). It does not cover firewalls,
  the on-premises side, whether VPN tunnels are up, the network ACLs of the transit gateway's subnets, load balancer targets
  or the operating system. Traffic from on premises is taken to come in where the replies go out; when a VPC has more than
  one VPN or Direct Connect to there, **Parallel ways** shows what happens by each.
- **Transit gateway route tables are only visible in the account that owns the gateway.** Without a snapshot of that account,
  the check says so instead of guessing.
- **S3** checks look at bucket policies and Block Public Access, not at ACLs.
- Made for the standard AWS partition; GovCloud and China are not tested.

## Security

- No access keys. The AWS sign-in is stored encrypted (AES-256-GCM) in `data/`, next to its key `master.key`.
  Set `MARDUK_MASTER_KEY` to keep the key elsewhere.
- Every AWS call is a Describe, List, Get or Search, except `iam:GenerateCredentialReport`, which only prepares a report.
  User data, environment variables and tags other than `Name` are not collected.
- Snapshots are a map of your network, and **everyone with a login here sees all of them**, whatever their access in AWS.
- Create your admin right after the first start: until then anyone who reaches the port can log in with `admin` / `admin`.
- With Docker, only Caddy is published, over HTTPS. With `npm start` the app listens on all interfaces over plain HTTP, so
  passwords and snapshots can be read on the way: put a reverse proxy in front and set `BIND=127.0.0.1` and `TRUST_PROXY=1`.

## HTTPS

[Caddy](https://caddyserver.com) (`Caddyfile`) serves HTTPS on port 5556, and sends `http://` on that port to `https://`.
The certificate is for `WEB_IP` and `WEB_NAME`, signed by a CA of its own. Browsers warn until they trust that CA:

```bash
docker compose cp caddy:/data/caddy/pki/authorities/local/root.crt marduk-ca.crt
```

Install that file as a trusted root on each computer. It is not secret; the CA's key stays in the `caddydata` volume.

## Where the data is

There is no database. Accounts, users, the encrypted AWS sign-in, its key and the snapshots are files in `data/`; with Docker,
in the volume `ravelinaws_data` (from the old name of the app; `name:` in `docker-compose.yml` keeps it), which no other app uses. `docker compose down` keeps the volumes;
`docker compose down -v` **deletes them**.

## Settings (environment)

| Variable | Default | |
|---|---|---|
| `PORT`, `BIND` | `5556`, `0.0.0.0` | Where it listens (with Docker: Caddy) |
| `WEB_IP`, `WEB_NAME` | `127.0.0.1`, `localhost` | With Docker: the IP and the DNS name in the HTTPS certificate |
| `DATA_DIR` | `data` | Where everything is kept |
| `AUTO_SNAPSHOT_HOURS` | `24` | Refreshes accounts that have a snapshot; `0` turns it off |
| `KEEP_SNAPSHOTS` | `60` | Kept for each account; older ones are deleted |
| `ACCOUNTS_AT_ONCE` | `3` | Accounts read at the same time |
| `MARDUK_MASTER_KEY` | | 32 bytes in base64, instead of `data/master.key`. The old name `RAVELIN_MASTER_KEY` still works |

## The name

Marduk, the chief god of Babylon, defeated chaos and put the world in order. The mark is his symbol, the *marru*: a
triangular spade on a pedestal.

## Layout

`lib/sso.js` sign-in · `lib/accounts.js` accounts and roles · `lib/collect.js` the AWS calls · `lib/jobs.js` queue and schedule ·
`lib/snapshots.js` files · `lib/audit.js` checks and changes · `lib/lookup.js` IP lookup · `lib/traffic.js` traffic check ·
`lib/inventory.js` sections, search and details · `public/` the page. Tests: `npm test`.
