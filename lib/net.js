// IP addresses and ranges, v4 and v6.
const { isIP } = require('node:net');

function toBig(ip) {
  if (isIP(ip) === 4) return ip.split('.').reduce((n, x) => (n << 8n) + BigInt(x), 0n);
  if (isIP(ip) !== 6 || ip.includes('%')) return null;
  const v4 = /^(.*:)(\d+\.\d+\.\d+\.\d+)$/.exec(ip);
  if (v4) {
    const n = toBig(v4[2]);
    ip = `${v4[1]}${(n >> 16n).toString(16)}:${(n & 0xffffn).toString(16)}`;
  }
  const [a, b] = ip.split('::').map((s) => (s ? s.split(':') : []));
  const groups = b ? [...a, ...Array(8 - a.length - b.length).fill('0'), ...b] : a;
  return groups.reduce((n, g) => (n << 16n) + BigInt(`0x${g}`), 0n);
}

// "10.0.0.0/8" or an address -> { family, first, last, bits }, or null.
function parse(text) {
  const [ip, len, more] = String(text ?? '').trim().split('/');
  const family = isIP(ip);
  const size = family === 4 ? 32 : 128;
  if (!family || more !== undefined || (len !== undefined && (!/^\d{1,3}$/.test(len) || Number(len) > size))) return null;
  const value = toBig(ip);
  if (value === null) return null;
  const bits = len === undefined ? size : Number(len);
  const host = (1n << BigInt(size - bits)) - 1n;
  const first = value & ~host;
  return { family, first, last: first | host, bits };
}

const cache = new Map(); // the same few ranges come back in thousands of rules
function parsed(text) {
  if (!cache.has(text)) {
    if (cache.size > 50000) cache.clear();
    cache.set(text, parse(text));
  }
  return cache.get(text);
}

const covers = (a, b) => a.family === b.family && a.first <= b.first && a.last >= b.last;
const contains = (range, item) => {
  const [a, b] = [parsed(range), parsed(item)];
  return !!a && !!b && covers(a, b);
};
const overlaps = (x, y) => {
  const [a, b] = [parsed(x), parsed(y)];
  return !!a && !!b && a.family === b.family && a.first <= b.last && b.first <= a.last;
};
const isAnywhere = (c) => c === '0.0.0.0/0' || c === '::/0';
const PRIVATE = ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10', 'fc00::/7'];
const isPrivate = (ip) => PRIVATE.some((r) => contains(r, ip));

module.exports = { parse, parsed, contains, overlaps, isAnywhere, isPrivate };
