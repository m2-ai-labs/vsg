// Where an active request may connect, and the transport that makes sure it does (docs/live-contract.md, section 3, rail 2).
// The address rule is applied to the very lookup that opens the connection, so a name that answers with a public address first and a
// private one a moment later does not get through.
import dns from 'node:dns';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import { pipeline, Readable } from 'node:stream';
import zlib from 'node:zlib';

const DECODERS = { gzip: zlib.createGunzip, 'x-gzip': zlib.createGunzip, br: zlib.createBrotliDecompress, deflate: zlib.createInflate };

const list = (type, subnets) => {
  const b = new net.BlockList();
  for (const [address, prefix] of subnets) b.addSubnet(address, prefix, type);
  return b;
};
const NOT_PUBLIC_4 = list('ipv4', [['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16], ['172.16.0.0', 12],
  ['192.0.0.0', 24], ['192.0.2.0', 24], ['192.88.99.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15], ['198.51.100.0', 24], ['203.0.113.0', 24], ['224.0.0.0', 3]]);
// IPv6 is the other way around: only global unicast counts as public, less the ranges that can stand for an address above.
const GLOBAL_6 = list('ipv6', [['2000::', 3]]);
const SPECIAL_6 = list('ipv6', [['2001::', 32], ['2001:db8::', 32], ['2002::', 16]]);
const LOOPBACK_4 = list('ipv4', [['127.0.0.0', 8]]);

export const bare = (hostname) => String(hostname).replace(/^\[|\]$/g, '');

/** rule: 'public' (no private or loopback address), 'loopback' (only this machine) or 'any'. */
export function addressAllowed(address, rule) {
  const family = net.isIP(address);
  if (!family) return false;
  if (rule === 'any') return true;
  if (rule === 'loopback') return family === 4 ? LOOPBACK_4.check(address) : address === '::1';
  return family === 4 ? !NOT_PUBLIC_4.check(address) : GLOBAL_6.check(address, 'ipv6') && !SPECIAL_6.check(address, 'ipv6');
}

/** Throws unless every address of the name satisfies the rule. `lookup(name)` resolves to [{ address }]. */
export async function assertAddresses(hostname, rule, lookup = (name) => dns.promises.lookup(name, { all: true })) {
  if (rule === 'any') return;
  const name = bare(hostname);
  let addresses;
  try { addresses = net.isIP(name) ? [name] : (await lookup(name)).map((a) => a.address); } catch { throw new Error(`the name ${name} could not be resolved`); }
  if (!addresses.length || !addresses.every((a) => addressAllowed(a, rule))) {
    throw new Error(rule === 'loopback' ? `${name} is meant to be this machine but resolves somewhere else` : `${name} resolves to a private or loopback address`);
  }
}

/**
 * A small fetch whose connection obeys the address rule: one request, no redirect following, no cookie jar, no connection reuse.
 * A body is decompressed only with `decompress` (passive requests); active requests compare the bytes as they were sent.
 * Returns { status, headers: Headers, body: ReadableStream | null }.
 */
export function guardedFetch(url, { method, headers, signal, rule, decompress = false }) {
  return new Promise((resolve, reject) => {
    const u = new URL(url);
    const lookup = (hostname, options, callback) => dns.lookup(hostname, { ...options, all: true }, (err, addresses) => {
      if (err) return callback(err);
      if (!addresses.length || !addresses.every((a) => addressAllowed(a.address, rule))) return callback(Object.assign(new Error('address not allowed'), { code: 'EADDRNOTALLOWED' }));
      return options.all ? callback(null, addresses) : callback(null, addresses[0].address, addresses[0].family);
    });
    const req = (u.protocol === 'https:' ? https : http).request(u, { method, headers, signal, lookup, agent: false }, (res) => {
      try {
        const out = new Headers();
        for (let i = 0; i < res.rawHeaders.length; i += 2) {
          try { out.append(res.rawHeaders[i], res.rawHeaders[i + 1]); } catch { /* a header that is not valid is left out */ }
        }
        const empty = res.statusCode === 204 || res.statusCode === 304;
        if (empty) res.resume();
        let body = empty ? null : res;
        const decoder = decompress && !empty ? DECODERS[String(res.headers['content-encoding'] ?? '').toLowerCase()] : null;
        if (decoder) body = pipeline(res, decoder(), () => {}); // errors and cancellation reach both ends
        resolve({ status: res.statusCode, headers: out, body: body && Readable.toWeb(body) });
      } catch (e) { res.destroy(); reject(e); }
    });
    req.on('error', reject);
    req.end();
  });
}
