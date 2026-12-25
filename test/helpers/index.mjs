// Shared test helpers: archive builders, a local fixture server, temp dirs, stub checks and secrets generated at test time.
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';

export const sha256 = (b) => crypto.createHash('sha256').update(b).digest('hex');
export const tmp = (prefix = 'vsg-test-') => fs.mkdtempSync(path.join(os.tmpdir(), prefix));
export const rm = (dir) => fs.rmSync(dir, { recursive: true, force: true });
/** False on a machine without git, where tests that need a git repository are skipped. VSG itself runs without git. */
export const hasGit = (() => { try { execFileSync('git', ['--version'], { stdio: 'ignore' }); return true; } catch { return false; } })();
export const needsGit = { skip: hasGit ? false : 'git is not installed' };

const CRC = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; t[n] = c >>> 0; }
  return t;
})();
const crc32 = (buf) => { let c = 0xffffffff; for (const b of buf) c = CRC[(c ^ b) & 0xff] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; };

/** entries: [{ name, data (string|Buffer), deflate? }] */
export function makeZip(entries) {
  const locals = [];
  const central = [];
  let offset = 0;
  for (const e of entries) {
    const name = Buffer.from(e.name);
    const raw = Buffer.from(e.data ?? '');
    const data = e.deflate ? zlib.deflateRawSync(raw) : raw;
    const method = e.deflate ? 8 : 0;
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0); local.writeUInt16LE(20, 4); local.writeUInt16LE(method, 8);
    local.writeUInt32LE(crc32(raw), 14); local.writeUInt32LE(data.length, 18); local.writeUInt32LE(raw.length, 22); local.writeUInt16LE(name.length, 26);
    locals.push(local, name, data);
    const c = Buffer.alloc(46);
    c.writeUInt32LE(0x02014b50, 0); c.writeUInt16LE(20, 4); c.writeUInt16LE(20, 6); c.writeUInt16LE(method, 10);
    c.writeUInt32LE(crc32(raw), 16); c.writeUInt32LE(data.length, 20); c.writeUInt32LE(raw.length, 24); c.writeUInt16LE(name.length, 28); c.writeUInt32LE(offset, 42);
    central.push(c, name);
    offset += 30 + name.length + data.length;
  }
  const cd = Buffer.concat(central);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0); eocd.writeUInt16LE(entries.length, 8); eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(cd.length, 12); eocd.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, cd, eocd]);
}

/** entries: [{ name, data, type? }] */
export function makeTarGz(entries) {
  const blocks = [];
  for (const e of entries) {
    const body = Buffer.from(e.data ?? '');
    const h = Buffer.alloc(512);
    h.write(e.name, 0); h.write('0000755\0', 100); h.write('0000000\0', 108); h.write('0000000\0', 116);
    h.write(`${body.length.toString(8).padStart(11, '0')}\0`, 124); h.write('00000000000\0', 136);
    h.write('        ', 148); h.write(e.type ?? '0', 156); h.write('ustar\0', 257); h.write('00', 263);
    h.write(`${[...h].reduce((a, b) => a + b, 0).toString(8).padStart(6, '0')}\0 `, 148);
    blocks.push(h, body, Buffer.alloc((512 - (body.length % 512)) % 512));
  }
  blocks.push(Buffer.alloc(1024));
  return zlib.gzipSync(Buffer.concat(blocks));
}

/** Local HTTP server. routes: { '/path': Buffer|string|(req,res)=>void }. Returns { url, host, port, hits, close }. */
export async function serve(routes) {
  const hits = [];
  const server = http.createServer((req, res) => {
    hits.push(req.url);
    const r = routes[req.url];
    if (typeof r === 'function') return r(req, res);
    if (r === undefined) { res.statusCode = 404; return res.end('not found'); }
    res.end(r);
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  return { url: `http://127.0.0.1:${port}`, host: '127.0.0.1', port, hits, close: () => new Promise((r) => { server.closeAllConnections?.(); server.close(r); }) };
}

/** Secrets generated at test time so no live-looking secret is ever committed. */
const rand = (n, alphabet) => Array.from(crypto.randomBytes(n), (b) => alphabet[b % alphabet.length]).join('');
const ALNUM = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
export const makeSecrets = () => ({
  github: `ghp${'_'}${rand(36, ALNUM)}`,
  aws: `AKIA${rand(16, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567')}`,
  stripe: `sk${'_'}live${'_'}${rand(24, ALNUM)}`,
  jwt: [Buffer.from('{"alg":"HS256"}').toString('base64url'), Buffer.from(`{"sub":"${rand(8, ALNUM)}"}`).toString('base64url'), rand(32, ALNUM)].join('.'),
  generic: rand(32, ALNUM),
});

/** Writes stub check modules into dir. spec: { id: { status, reason, findings, evidence, modes, requiredIn } } */
export function writeStubChecks(dir, spec) {
  for (const [id, s] of Object.entries(spec)) {
    fs.mkdirSync(path.join(dir, id), { recursive: true });
    fs.writeFileSync(path.join(dir, id, 'index.mjs'), `
const spec = ${JSON.stringify(s)};
export const id = ${JSON.stringify(id)};
export const title = 'Stub ${id}';
export const modes = spec.modes ?? ['scan', 'deep'];
export const requiredIn = spec.requiredIn ?? [];
export const applies = () => spec.applies ?? true;
export async function run() {
  if (spec.throws) throw new Error(spec.throws);
  return { status: spec.status ?? 'ran', reason: spec.reason ?? '', findings: spec.findings ?? [], evidence: spec.evidence ?? {} };
}
`);
  }
}

// The checks required in an extended scan of a project with no Supabase, Stripe or Next.js.
export const SCAN_IDS = ['deps-vuln', 'secrets-tree', 'code', 'agent-surface', 'env-exposure'];
// Real scan-mode checks that are not in the required set are stubbed too, so CLI tests never reach the network or a scanner.
const OTHER_SCAN_CHECKS = ['dep-change', 'install-posture'];
export const cleanStubs = () => Object.fromEntries([...SCAN_IDS, ...OTHER_SCAN_CHECKS].map((id) => [id, {}]));

/** Fixture repo whose package.json scripts would write a marker file if anything ran them. */
export function writeMarkerRepo(dir) {
  const marker = 'MARKER-SCRIPT-RAN.txt';
  const write = `node -e "require('fs').writeFileSync('${marker}','ran')"`;
  fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'fixture', version: '1.0.0', scripts: { preinstall: write, postinstall: write, prepare: write, test: write, build: write } }, null, 2));
  fs.writeFileSync(path.join(dir, 'index.js'), 'console.log("hello");\n');
  return path.join(dir, marker);
}

export const blockingFinding = (secret) => ({
  title: 'Secret in the working tree', category: 'secret', severity: 'critical', confidence: 'high', key: 'stub-secret',
  location: { file: 'src/config.js', line: 3 }, evidence: `token = ${secret}`, description: 'A stub secret.', fix: 'Rotate and remove it.',
});
