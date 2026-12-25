// The ownership proof (docs/live-contract.md, section 2). Nothing leaves this machine: the site is an injected fetch.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { main } from '../src/cli/index.mjs';
import { ensureProof, PROOF_DAYS, proofFileProblem, proofLine, readProof, withdrawProof } from '../src/live/proof.mjs';
import { createSession } from '../src/live/session.mjs';
import { rm, tmp } from './helpers/index.mjs';

let work;
before(() => { work = tmp('vsg-proof-'); });
after(() => rm(work));

const SITE = 'https://app.example.test';
const SECRET = 'ab'.repeat(32);
const LINE = proofLine(SECRET, SITE);
const resolver = (txt = null) => ({ lookup: async () => [{ address: '93.184.216.34' }], resolveTxt: async () => { if (!txt) throw new Error('none'); return txt; }, resolveCaa: async () => [] });
const siteWith = (body, { type = 'text/plain', status = 200, txt = null, calls = [] } = {}) => createSession({
  origin: SITE, url: `${SITE}/`, resolver: resolver(txt), active: {},
  fetchImpl: async (u) => { calls.push(String(u)); return new Response(body, { status, headers: { 'content-type': type } }); },
});

test('the published line is a hash of the secret and the origin, never the secret itself', () => {
  assert.match(LINE, /^vsg-verify=[0-9a-f]{64}$/);
  assert.ok(!LINE.includes(SECRET));
  assert.notEqual(proofLine(SECRET, 'https://other.example.test'), LINE);
});

test('the file must be plain text and exactly the line: a line break and a byte order mark are allowed', async () => {
  const utf16 = Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(`${LINE}\r\n`, 'utf16le')]);
  for (const body of [LINE, `${LINE}\n`, `${LINE}\r\n`, `\uFEFF${LINE}\r\n`, utf16]) {
    assert.deepEqual(await siteWith(body).active.unlock(SECRET), { ok: true, method: 'file' });
  }
  const bad = [
    [`<html><body>\n${LINE}\n</body></html>`, {}], [`<html>\n${LINE}\n</html>`, { type: 'text/html' }], [`{"a":\n"${LINE}"\n}`, { type: 'application/json' }], [LINE, { type: 'text/html' }],
    [`# proof\n${LINE}`, {}], [`${LINE}\n\n`, {}], [` ${LINE}`, {}], [LINE.toUpperCase(), {}], [`${LINE}\n${'x'.repeat(2000)}`, {}], [LINE, { status: 206 }], ['', { status: 302 }],
    // the secret itself, which is what an older version published
    [`vsg-verify=${SECRET}`, {}],
  ];
  for (const [body, options] of bad) {
    const s = siteWith(body, options);
    assert.equal((await s.active.unlock(SECRET)).ok, false, `${body.slice(0, 30)} ${JSON.stringify(options)}`);
    await assert.rejects(s.active.request({ who: 'anon', path: '/x' }), /ownership proof/);
  }
  assert.match(proofFileProblem(Buffer.from(LINE, 'utf16le'), 'text/plain', SECRET, SITE), /UTF-16.*PowerShell/);
});

test('someone who copies the published line cannot prove the site: it is not their secret', async () => {
  const theirs = ensureProof(path.join(work, 'thief'), SITE);
  assert.equal((await siteWith(LINE).active.unlock(theirs)).ok, false);
  assert.equal((await siteWith('', { status: 404, txt: [[LINE]] }).active.unlock(theirs)).ok, false);
  // even when the copied line is written into their store as the secret
  assert.equal((await siteWith(LINE).active.unlock(LINE.split('=')[1])).ok, false);
});

test('a DNS value counts only when it is the line', async () => {
  assert.deepEqual(await siteWith('', { status: 404, txt: [['vsg-verify=', LINE.split('=')[1]]] }).active.unlock(SECRET), { ok: true, method: 'DNS record' });
  assert.equal((await siteWith('', { status: 404, txt: [[`x ${LINE}`]] }).active.unlock(SECRET)).ok, false);
});

test('the proof is asked for again at the start of every run', async () => {
  const calls = [];
  for (let i = 0; i < 2; i++) await siteWith(LINE, { calls }).active.unlock(SECRET);
  assert.deepEqual(calls, [`${SITE}/.well-known/vsg-verify.txt`, `${SITE}/.well-known/vsg-verify.txt`]);
});

test('the secret expires after 90 days, a new one replaces it, and withdraw removes it', () => {
  const home = path.join(work, 'store');
  const day = 24 * 60 * 60 * 1000;
  assert.deepEqual(readProof(home, SITE), {});
  assert.equal(fs.existsSync(home), false, 'reading creates nothing');
  const t0 = Date.parse('2026-01-01T00:00:00Z');
  const secret = ensureProof(home, SITE, t0);
  assert.equal(PROOF_DAYS, 90);
  assert.deepEqual(readProof(home, SITE, t0 + 89 * day), { secret });
  assert.deepEqual(readProof(home, SITE, t0 + 91 * day), { expired: true });
  assert.deepEqual(readProof(home, SITE, t0 - 30 * day), { expired: true }, 'a date in the future is not trusted');
  assert.notEqual(ensureProof(home, SITE, t0 + 91 * day), secret);
  assert.deepEqual(readProof(home, 'http://app.example.test', t0), {}, 'the scheme is part of the origin');
  assert.deepEqual(readProof(home, '__proto__', t0), {});
  assert.equal(withdrawProof(home, SITE), true);
  assert.equal(withdrawProof(home, SITE), false);
  assert.deepEqual(readProof(home, SITE), {});
  fs.writeFileSync(path.join(home, 'ownership.json'), '{ broken');
  assert.throws(() => ensureProof(home, SITE), /damaged/);
});

test('vsg verify --withdraw <address> removes the secret and says to delete the published line', async () => {
  const home = path.join(work, 'cli');
  const run = async (argv) => {
    const out = [];
    const code = await main(argv, { stdout: (l) => out.push(l), stderr: (l) => out.push(l), cwd: work, env: { VSG_HOME: home }, fetchImpl: () => assert.fail('nothing is sent') });
    return { code, text: out.join('\n') };
  };
  const made = await run(['verify', SITE]);
  assert.ok(!made.text.includes(readProof(home, SITE).secret), 'the secret is never printed');
  const gone = await run(['verify', '--withdraw', SITE]);
  assert.equal(gone.code, 0, gone.text);
  assert.match(gone.text, /Withdrawn[\s\S]*delete the published line[\s\S]*_vsg-verify\.app\.example\.test/);
  assert.deepEqual(readProof(home, SITE), {});
});
