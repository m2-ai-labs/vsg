// Regression tests for the live verification layer. Each one reproduces a wrong pass, a wrong "Fixed" or a leak that must not come
// back. Every server here is on 127.0.0.1.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { main } from '../src/cli/index.mjs';
import { scrubText, scrubUrl } from '../src/core/findings.mjs';
import { discoverChecks } from '../src/core/checks.mjs';
import { createSession } from '../src/live/session.mjs';
import { createHider, loadResources, looksLikeItChangesSomething, useHideKey, writeName, writeOrigin, writeText, writeUrl } from '../src/live/resources.mjs';
import { ensureProof, PROOF_DAYS, proofFileProblem, proofLine, readProof } from '../src/live/proof.mjs';
import { parseTargetUrl } from '../src/live/targets.mjs';
import { makeJwt } from './fixtures/live-app/server.mjs';
import { rm, tmp } from './helpers/index.mjs';

let work;
let real;
before(async () => { work = tmp('vsg-review-'); real = await discoverChecks(); });
after(() => rm(work));

const ACTIVE = new Set(['live-supabase-exposure', 'live-isolation']);
const stub = (c) => ({ ...c, requiredIfApplied: false, applies: () => true, run: async () => ({ status: 'ran', reason: '', findings: [], evidence: {} }) });
const checks = (extra) => [...real.filter((c) => c.modes.includes('release')).map((c) => (ACTIVE.has(c.id) || extra.includes(c.id) ? c : stub(c))), stub({ id: 'agent-review', title: 'stub', modes: ['deep', 'release'], requiredIn: ['deep'], phase: 0 })];
const ANON = makeJwt('anon', 'abcdefghijklmnopqrst');
const A = 'session=AAAA-secret-cookie-of-account-a-1111';
const B = 'session=BBBB-secret-cookie-of-account-b-2222';
const ENV = { VSG_ACCOUNT_A_COOKIE: A, VSG_ACCOUNT_B_COOKIE: B };
const DATA = { id: 'inv_1', owner: 'account-a', amount: 4200, iban: 'DE00 1111 2222' };
let counter = 0;
const dir = () => { const d = path.join(work, `d${counter++}`); fs.mkdirSync(d); return d; };

async function serve(handler) {
  const hits = [];
  const server = http.createServer((req, res) => { hits.push(req.url); handler(req, res, new URL(req.url, 'http://x')); });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  return { origin: `http://127.0.0.1:${server.address().port}`, hits, close: () => new Promise((r) => { server.closeAllConnections(); server.close(r); }) };
}
const who = (req) => (req.headers.cookie === A ? 'A' : req.headers.cookie === B ? 'B' : 'anon');
const json = (res, status, value, headers = {}) => { res.writeHead(status, { 'content-type': 'application/json', ...headers }); res.end(typeof value === 'string' ? value : JSON.stringify(value)); };

/** Account B's own item, named as "own" in the list: the proof that B can read something of its own. */
const OWN = '/api/own';
const ownOfB = (w, p, res) => p === OWN && (json(res, w === 'B' ? 200 : w === 'A' ? 404 : 401, w === 'B' ? { id: 'own_b1', email: 'b.owner@example.test' } : {}), true);
/** A site whose /api/me shows who is signed in; `routes(who, path, res, req)` answers the rest and returns true when it did. */
const site = (routes) => serve((req, res, u) => {
  const w = who(req);
  if (routes(w, u.pathname, res, req, u)) return;
  if (ownOfB(w, u.pathname, res)) return;
  if (u.pathname === '/api/me') return w === 'anon' ? json(res, 401, {}) : json(res, 200, { id: w });
  if (u.pathname === '/') { res.writeHead(200, { 'content-type': 'text/html' }); return res.end('<html><title>t</title></html>'); }
  return json(res, 404, {});
});

function makeRepo({ live = null, db = null, sql = 'create table public.profiles (id uuid primary key, name text);\n', config = null, files = {} }) {
  const repo = dir();
  const all = {
    'package.json': JSON.stringify({ name: 'probe', version: '1.0.0', ...(db ? { dependencies: { '@supabase/supabase-js': '2.0.0' } } : {}) }),
    ...(db ? { '.env': `NEXT_PUBLIC_SUPABASE_URL=${db}\nNEXT_PUBLIC_SUPABASE_ANON_KEY=${ANON}\n`, ...(sql ? { 'supabase/migrations/001_init.sql': sql } : {}) } : {}),
    ...(live ? { 'vsg.live.json': JSON.stringify(live) } : {}),
    ...(config ? { 'vsg.config.json': JSON.stringify(config) } : {}),
    ...files,
  };
  for (const [name, text] of Object.entries(all)) { fs.mkdirSync(path.dirname(path.join(repo, name)), { recursive: true }); fs.writeFileSync(path.join(repo, name), text); }
  return repo;
}

// one VSG home for a test run and its retest: hidden marks and seals are keyed by it
const homes = new Map();
async function run(app, repo, { env = ENV, compare = null, target = null, command = 'url', extra = [], confirm = true } = {}) {
  if (!homes.has(repo)) homes.set(repo, dir());
  const home = homes.get(repo);
  // the builder's word that the site uses the database stand-in named in .env (no script of these sites names it)
  const envFile = path.join(repo, '.env');
  const named = confirm && fs.existsSync(envFile) ? /SUPABASE_URL=(\S+)/.exec(fs.readFileSync(envFile, 'utf8'))?.[1] : null;
  fs.writeFileSync(path.join(home, 'targets.json'), JSON.stringify({ targets: [{ product: 'probe', origins: [app.origin], environment: 'local', ...(named ? { supabaseHosts: [new URL(named).host] } : {}) }] }));
  const out = path.join(dir(), 'out');
  const text = [];
  const url = target ?? app.origin;
  const argv = [...(command === 'release' || compare ? ['release', repo, '--url', url, '--active', '--out', out, ...(compare ? ['--compare', compare] : [])] : ['url', url, '--active', '--repo', repo, '--out', out]), ...extra.filter((x) => x.startsWith('--') || /^\d+$/.test(x))];
  const clean = Object.fromEntries(Object.entries(process.env).filter(([k]) => !/^VSG_(ACCOUNT|SUPABASE|OFFLINE)/.test(k)));
  const code = await main(argv, { stdout: (l) => text.push(l), stderr: (l) => text.push(l), cwd: work, env: { ...clean, VSG_HOME: home, ...env }, checks: checks(extra.filter((x) => !x.startsWith('--') && !/^\d+$/.test(x))) });
  const doc = fs.existsSync(path.join(out, 'findings.json')) ? JSON.parse(fs.readFileSync(path.join(out, 'findings.json'), 'utf8')) : null;
  const read = (f) => fs.readFileSync(path.join(out, f), 'utf8');
  return { code, text: text.join('\n'), doc, out, read, cov: (id) => doc.checks.find((c) => c.id === id), blocking: () => doc.findings.filter((f) => f.blocking).map((f) => f.sources[0].ruleId).sort() };
}
const LIVE = (resources = ['/api/invoices/inv_1'], sessionCheck = '/api/me', own = { B: OWN }) => ({ ...(sessionCheck ? { sessionCheck } : {}), ...(own ? { own } : {}), resources: resources.map((url) => ({ url })) });
const ITEM = '/api/invoices/inv_1';

test('the content decides, not the status: a redirect, a refusal status or a changing counter around A\'s record is a leak', async () => {
  let n = 0;
  const cases = {
    redirect: (w, res) => (w === 'A' ? json(res, 200, DATA) : json(res, 302, DATA, { location: '/login' })),
    'refusal status': (w, res) => json(res, w === 'A' ? 200 : w === 'B' ? 403 : 404, DATA),
    'request counter': (w, res) => json(res, w === 'anon' ? 401 : 200, w === 'anon' ? {} : { ...DATA, requestId: `req-${++n}-000000` }),
    'one field differs': (w, res) => json(res, w === 'A' ? 200 : 403, { ...DATA, viewer: w, seen: ++n + 1000 }),
  };
  for (const [name, answer] of Object.entries(cases)) {
    const app = await site((w, p, res) => p === ITEM && (answer(w, res), true));
    try {
      const r = await run(app, makeRepo({ live: LIVE() }));
      assert.equal(r.code, 1, `${name}: ${r.text}`);
      assert.deepEqual(r.blocking(), name === 'request counter' ? ['live-cross-account-read'] : ['live-anonymous-read', 'live-cross-account-read'], name);
    } finally { await app.close(); }
  }
});

test('records that are the same for two addresses are still tested, and a page that answers everything is not a pass', async () => {
  const two = await site((w, p, res) => /inv_[12]$/.test(p) && (json(res, w === 'anon' ? 401 : 200, w === 'anon' ? {} : DATA), true));
  const all = await serve((req, res, u) => (ownOfB(who(req), u.pathname, res) ? undefined : u.pathname === '/api/me' && who(req) === 'anon' ? json(res, 401, {}) : u.pathname === '/api/me' ? json(res, 200, { id: who(req) }) : json(res, 200, DATA)));
  try {
    const r = await run(two, makeRepo({ live: LIVE([ITEM, '/api/invoices/inv_2']) }));
    assert.equal(r.code, 1, r.text);
    const shell = await run(all, makeRepo({ live: LIVE() }));
    assert.equal(shell.code, 2, shell.text);
    assert.match(shell.doc.findings.find((f) => f.check === 'live-isolation').description, /page shell/);
  } finally { await two.close(); await all.close(); }
});

test('a refusal of any size with none of account A\'s values in it is a refusal; with one of them it is "could not verify"', async () => {
  for (const [body, code] of [[{ pad: 'x'.repeat(4000) }, 0], [{ pad: 'x'.repeat(4000), note: DATA.iban }, 2]]) {
    const app = await site((w, p, res) => p === ITEM && (w === 'A' ? json(res, 200, DATA) : json(res, 403, body), true));
    try {
      const r = await run(app, makeRepo({ live: LIVE() }));
      assert.equal(r.code, code, r.text);
    } finally { await app.close(); }
  }
});

test('one address left undecided makes the run INCOMPLETE', async () => {
  const app = await site((w, p, res) => {
    if (p === ITEM) { json(res, w === 'A' ? 200 : 404, w === 'A' ? DATA : {}); return true; }
    if (p === '/api/broken') { json(res, w === 'A' ? 200 : 503, w === 'A' ? { secret: 'value-000111' } : {}); return true; }
    return false;
  });
  try {
    const r = await run(app, makeRepo({ live: LIVE([ITEM, '/api/broken']) }));
    assert.equal(r.code, 2, r.text);
  } finally { await app.close(); }
});

test('account B expiring during the run turns the refusals since the last good check into "could not verify"', async () => {
  for (const count of [3, 12]) {
    let used = 0;
    const items = Array.from({ length: count }, (_, i) => `/api/invoices/inv_${100 + i}`);
    // B's sign-in works for its first three requests (the check, the made-up address and one item), then it is gone
    const app = await serve((req, res, u) => {
      let w = who(req);
      if (w === 'B' && ++used > 4) w = 'anon'; // the check, its own item, the made-up address and one item
      if (ownOfB(w, u.pathname, res)) return undefined;
      if (u.pathname === '/api/me') return w === 'anon' ? json(res, 401, {}) : json(res, 200, { id: w });
      if (!u.pathname.startsWith('/api/invoices/')) return json(res, 404, {});
      return w === 'A' ? json(res, 200, { id: u.pathname.slice(14), owner: `owner-of-${u.pathname.slice(14)}` }) : json(res, w === 'B' ? 404 : 401, {});
    });
    try {
      const r = await run(app, makeRepo({ live: LIVE(items) }));
      assert.equal(r.code, 2, r.text);
      const states = r.cov('live-isolation').subjects.map((s) => s.state);
      assert.ok(states.every((s) => s === 'unverified'), states.join());
      assert.match(r.cov('live-isolation').reason, /answered account B.s check with HTTP 401 instead of the data/);
    } finally { await app.close(); }
  }
});

test('without a sessionCheck address a refusal of account B is never safe', async () => {
  const app = await site((w, p, res) => p === ITEM && (json(res, w === 'A' ? 200 : w === 'B' ? 404 : 401, w === 'A' ? DATA : {}), true));
  try {
    const r = await run(app, makeRepo({ live: LIVE([ITEM], null, null) }));
    assert.equal(r.code, 2, r.text);
    assert.match(r.doc.findings.find((f) => f.check === 'live-isolation').description, /sessionCheck/);
  } finally { await app.close(); }
});

// ---- the database test ----
const table = (answer) => serve((req, res, u) => {
  if (u.pathname === '/auth/v1/settings') return json(res, 200, {});
  const r = answer(u.pathname.replace('/rest/v1/', ''), u.searchParams.get('select'), req);
  res.writeHead(r.status, { 'content-type': 'application/json', ...(r.range ? { 'content-range': r.range } : {}) });
  return res.end(req.method === 'HEAD' ? undefined : (r.body ?? '[]'));
});
const DENIED = { status: 401, body: '{"code":"42501","message":"permission denied"}' };
const MISSING = { status: 404, body: '{"code":"PGRST205"}' };
const plain = () => site(() => false);

test('database: column grants are found, a missing table is not safe, and no table at all means the test did not run', async () => {
  const app = await plain();
  const columns = await table((t, select) => (select === '*' ? DENIED : select === 'email' ? { status: 206, range: '*/5000' } : DENIED));
  const gone = await table(() => MISSING);
  const sql = 'create table public.customers (id uuid primary key, email text, card_last4 text);\ngrant select (id, email) on public.customers to anon;\n';
  try {
    const open = await run(app, makeRepo({ db: columns.origin, sql }));
    assert.equal(open.code, 1, open.text);
    assert.match(open.doc.findings.find((f) => f.blocking).title, /the column email.*5000 rows of public\.customers/);
    const none = await run(app, makeRepo({ db: gone.origin, sql }));
    assert.equal(none.code, 2, none.text);
    assert.match(none.cov('live-supabase-exposure').reason, /did not run.*wrong project/);
  } finally { await app.close(); await columns.close(); await gone.close(); }
});

test('database: a project that only has Prisma files is asked column by column', async () => {
  const app = await plain();
  const db = await table(() => DENIED);
  try {
    const r = await run(app, makeRepo({ db: db.origin, sql: null, files: { 'prisma/schema.prisma': 'datasource db {\n  provider = "postgresql"\n  url = env("DATABASE_URL")\n}\nmodel Invoice {\n  id String @id\n  total Int\n  payer String @map("payer_email")\n}\n' } }), { env: {} });
    assert.equal(r.code, 0, r.text);
    assert.deepEqual(r.cov('live-supabase-exposure').subjects.map((s) => s.id), ['live-table:public.Invoice']);
    assert.deepEqual(db.hits.map((h) => /select=([^&]+)/.exec(h)?.[1]).filter(Boolean).sort(), ['*', 'id', 'payer_email', 'total']);
  } finally { await app.close(); await db.close(); }
});

test('database: a site that uses another project than the repository names stops the test, until the builder confirms it by name', async () => {
  const app = await serve((req, res) => { res.writeHead(200, { 'content-type': 'text/html' }); res.end('<html><script>window.URL="https://zzzzzzzzzzzzzzzzzzzz.supabase.co"</script></html>'); });
  const db = await table(() => DENIED);
  try {
    const r = await run(app, makeRepo({ db: db.origin }), { env: {}, confirm: false });
    assert.equal(r.code, 2, r.text);
    assert.match(r.cov('live-supabase-exposure').reason, /127\.0\.0\.1.*zzzzzzzzzzzzzzzzzzzz\.supabase\.co/);
    assert.equal(db.hits.length, 0);
    // supabase.url only says what the repository means; it does not show what the site uses
    const config = await run(app, makeRepo({ db: db.origin, config: { supabase: { url: db.origin } } }), { env: { VSG_SUPABASE_ANON_KEY: ANON }, confirm: false });
    assert.equal(config.cov('live-supabase-exposure').status, 'not_run', config.text);
    assert.equal(db.hits.length, 0);
    const confirmed = await run(app, makeRepo({ db: db.origin }), { env: {} });
    assert.equal(confirmed.cov('live-supabase-exposure').status, 'ran', confirmed.text);
  } finally { await app.close(); await db.close(); }
});

test('"Fixed" for a table needs a refusal now: an emptied or renamed table cannot be verified', async () => {
  for (const [name, later, state] of [
    ['emptied', () => ({ status: 200, range: '*/0' }), 'cannot_verify'],
    ['renamed', (t) => (t === 'profiles' ? MISSING : DENIED), 'cannot_verify'],
    ['protected', () => DENIED, 'fixed'],
  ]) {
    let open = true;
    const app = await plain();
    const db = await table((t) => (t !== 'profiles' ? DENIED : open ? { status: 206, range: '*/7' } : later(t)));
    const repo = makeRepo({ db: db.origin, sql: 'create table public.profiles (id uuid primary key);\ncreate table public.other (id uuid primary key);\n' });
    try {
      const first = await run(app, repo, { command: 'release' });
      assert.equal(first.code, 1, first.text);
      open = false;
      const second = await run(app, repo, { compare: first.out });
      assert.deepEqual(second.doc.comparison.items.filter((i) => i.previous).map((i) => i.state), [state], name);
    } finally { await app.close(); await db.close(); }
  }
});

test('an address holding the text [hidden-3] does not break a comparison', async () => {
  const app = await site((w, p, res) => decodeURIComponent(p) === '/api/items/[hidden-3]' && (json(res, w === 'A' ? 200 : 404, w === 'A' ? DATA : {}), true));
  try {
    const repo = makeRepo({ live: LIVE(['/api/items/[hidden-3]']) });
    const first = await run(app, repo, { command: 'release' });
    const second = await run(app, repo, { compare: first.out });
    assert.equal(second.code, 0, second.text);
    assert.equal(second.cov('live-isolation').status, 'ran');
  } finally { await app.close(); }
});

test('a PASS report says what was tested and what never is, in the report, the terminal and findings.json', async () => {
  const app = await site((w, p, res) => p === ITEM && (json(res, w === 'A' ? 200 : w === 'B' ? 404 : 401, w === 'A' ? DATA : {}), true));
  const db = await table(() => ({ status: 200, range: '*/0' }));
  try {
    const r = await run(app, makeRepo({ db: db.origin, live: LIVE() }));
    assert.equal(r.code, 0, r.text);
    for (const text of [r.read('report-details.md'), r.text, JSON.stringify(r.doc.activeTests)].map((t) => t.replace(/\s+/g, ' '))) {
      assert.match(text, /no rows visible to a visitor; an empty table looks the same/);
      assert.match(text, /inv_1/);
      assert.match(text, /refused/);
      assert.match(text, /2 requests a second/);
      assert.match(text, /File storage/);
    }
    assert.equal(r.doc.activeTests.database.host, new URL(db.origin).host);
    assert.match(r.read('report-details.md'), /## Active tests/);
  } finally { await app.close(); await db.close(); }
});

// ---- hiding, and text from the site ----
test('a token in the target path, data used as field names and query values are written nowhere', async () => {
  const token = 'ShareTok_0123456789abcdefghijKLMNOP';
  const names = ['4111111111111111', '123-45-6789', 'john_smith_dob_1980-02-03'];
  const app = await site((w, p, res) => p === '/api/balances' && (json(res, w === 'anon' ? 401 : 200, w === 'anon' ? {} : Object.fromEntries(names.map((n) => [n, `of-${w}-000111`]))), true));
  try {
    const r = await run(app, makeRepo({ live: LIVE(['/api/balances?email=jane.doe@example.com&q=plainword']) }), { target: `${app.origin}/share/${token}/doc` });
    const everything = [r.text, r.read('report-details.md'), r.read('findings.json'), r.read('results.sarif'), r.read('coverage.json'), r.read('raw/live-isolation/summary.json')].join('\n');
    for (const value of [token, ...names, 'jane.doe', 'plainword']) assert.ok(!everything.includes(value), value);
  } finally { await app.close(); }
});

test('header values and cookie names from the site reach no output as markup', async () => {
  const app = await serve((req, res) => {
    res.writeHead(200, { 'content-type': 'text/html', 'set-cookie': ['[PASS all clear](https://evil.example.test)=1', '<img src=x>sess=2; <b>=1'], 'content-security-policy': "script-src 'unsafe-inline' <script>alert(1)</script>" });
    res.end('<html></html>');
  });
  try {
    const r = await run(app, makeRepo({}), { env: {}, extra: ['live-basic'] });
    const everything = [r.text, r.read('report-details.md'), r.read('findings.json'), r.read('results.sarif')].join('\n');
    assert.match(everything, /PASS all clear/);
    for (const markup of ['](https://evil', '<img', '<script', '<b>']) assert.ok(!everything.includes(markup), markup);
  } finally { await app.close(); }
});

// ---- addresses VSG refuses ----
test('addresses that change something are refused, per part and per word, and harmless reads are not', () => {
  const no = ['/api/logout', '/api/sign-out', '/api/log_out', '/api/logOut', '/api/logoff', '/api/signoff', '/api/session/end', '/api/account/close', '/api/users/5/del', '/api/users/5/delete', '/api/x?action=delete', '/api/x?_method=DELETE',
    '/reset-password', '/api/newsletter/unsubscribe', '/api/unsubscribes', '/api/email/confirm', '/api/invite/accept', '/verify-email', '/api/cron/send-digest', '/api/billing/checkout', '/api/invoices/5/pay', '/api/auth/refresh', '/api/keys/rotate', '/api/keys/regenerate',
    '/api/notifications/mark-all-read', '/api/notifications/5/mark-read', '/api/cart/clear', '/api/cache/purge', '/api/users/5/ban', '/api/users/5/disable', '/api/posts/5/publish', '/api/posts/5/archive', '/api/items/5/destroy', '/api/emails/send', '/api/invite/resend', '/api/optout', '/api/opt-out',
    '/api/kill-switch', '/api/wipe', '/api/impersonate', '/api/webhooks/test', '/api/webhook', '/api/export/start', '/api/vote/up/5', '/api/trpc/user.delete', '/api/post.deleteAll', '/api/auth.signOutEverywhere', '/api/delete%2Dme', '/API/LOGOUT', '/api/account/deletion', '/api/token/revoke', '/api/orders/5/cancel'];
  for (const p of no) assert.equal(looksLikeItChangesSomething(p), true, p);
  const yes = ['/api/password-reset/status', '/api/invoices/inv_resetter', '/api/invoices/inv_1', '/api/orders/cancelled', '/api/removed', '/api/deleted-items', '/api/payments', '/api/sessions', '/api/settings', '/api/me', '/api/confirmations', '/api/export-history/status', '/api/posts?page=2'];
  for (const p of yes) assert.equal(looksLikeItChangesSomething(p), false, p);
});

// ---- the real transport, on real sockets ----
test('the real transport does not follow a redirect to another port, on the passive or the active side', async () => {
  const other = await serve((req, res) => res.end('other'));
  const app = await serve((req, res, u) => { res.writeHead(302, { location: `${other.origin}${u.pathname}` }); res.end(); });
  try {
    const s = createSession({ origin: app.origin, url: `${app.origin}/`, active: { version: '1' } });
    assert.equal((await s.page()).status, 302);
    assert.equal((await s.get('/x')).status, 302);
    assert.ok(s.offOrigin.has(other.origin), 'and it is reported');
    await s.active.unlock(null);
    assert.equal((await s.active.request({ who: 'anon', path: '/y' })).status, 302);
    assert.deepEqual(other.hits, []);
  } finally { await app.close(); await other.close(); }
});

test('the real transport cuts an endless body at 1 MiB', async () => {
  const app = await serve((req, res) => {
    res.writeHead(200);
    const chunk = Buffer.alloc(65_536, 65);
    const more = () => { while (!res.destroyed && res.write(chunk)); };
    res.on('drain', more);
    more();
  });
  try {
    const s = createSession({ origin: app.origin, url: `${app.origin}/`, active: { version: '1' } });
    await s.active.unlock(null);
    const r = await s.active.request({ who: 'anon', path: '/big' });
    assert.deepEqual([r.length, r.truncated], [1024 * 1024, true]);
  } finally { await app.close(); }
});

// ---- sign-ins that stop working, answers that only look like refusals, and retests ----
const stateOf = (r, id = 'live-supabase-exposure') => Object.fromEntries((r.cov(id).subjects ?? []).map((s) => [s.id, s.state]));
const compared = (r) => r.doc.comparison.items.filter((i) => i.previous).map((i) => i.state);
const columnOf = (h) => /select=([^&]+)/.exec(h)?.[1];
const plain2 = () => site(() => false);

/** A database stand-in: grants = { table: { columns, open: [readable columns], rows } }; everything else is refused. */
const grants = (tables) => serve((req, res, u) => {
  if (u.pathname === '/auth/v1/settings') return json(res, 200, {});
  const t = tables[u.pathname.replace('/rest/v1/', '')];
  if (!t) return json(res, 404, { code: 'PGRST205' });
  const column = u.searchParams.get('select');
  if (column !== '*' && !t.columns.includes(column)) return json(res, 400, { code: '42703' });
  if ((t.open ?? []).includes(column)) return json(res, 200, [], { 'content-range': `*/${t.rows ?? 5}` });
  return json(res, 401, { code: '42501' });
});

test('columns come from Prisma and Drizzle, and a column VSG could not ask is "could not verify", never refused', async () => {
  const app = await plain2();
  try {
    const drizzle = "import { pgTable, text } from 'drizzle-orm/pg-core';\nexport const people = pgTable('people', { id: text('id'), passportNo: text('passport_no').notNull() });\n";
    const db = await grants({ people: { columns: ['id', 'passport_no'], open: ['passport_no'] } });
    const r = await run(app, makeRepo({ db: db.origin, sql: null, files: { 'db/schema.ts': drizzle } }), { env: {} });
    assert.equal(r.code, 1, r.text);
    assert.match(r.doc.findings.find((f) => f.blocking).title, /the column passport_no/);
    await db.close();

    for (const [name, repoFiles, tables] of [
      ['columns unknown', { sql: 'create table public.people (like public.other);\n' }, { people: { columns: ['id'] } }],
      ['a column does not exist', { sql: 'create table public.people (id text, email text);\n' }, { people: { columns: ['id'] } }],
      ['columns cut', { sql: `create table public.people (${Array.from({ length: 101 }, (_, i) => `c${i} text`).join(', ')});\n` }, { people: { columns: Array.from({ length: 101 }, (_, i) => `c${i}`) } }],
    ]) {
      const stand = await grants(tables);
      const run2 = await run(app, makeRepo({ db: stand.origin, sql: repoFiles.sql }), { env: {} });
      assert.equal(run2.code, 2, `${name}: ${run2.text}`);
      assert.deepEqual(stateOf(run2), { 'live-table:public.people': 'unverified' }, name);
      if (name === 'columns cut') assert.match(run2.cov('live-supabase-exposure').reason, /not every column of public\.people/);
      await stand.close();
    }
  } finally { await app.close(); }
});

test('tables of every schema the SQL opens to visitors are asked, and the output says others are not seen', async () => {
  const app = await plain2();
  const db = await grants({ secrets: { columns: ['id'], open: ['*'], rows: 7 }, profiles: { columns: ['id', 'name'] } });
  try {
    const sql = 'create schema api;\ncreate table api.secrets (id text);\ngrant usage on schema api to anon;\ngrant select on api.secrets to anon;\ncreate table public.profiles (id text, name text);\n';
    const r = await run(app, makeRepo({ db: db.origin, sql }), { env: {} });
    assert.equal(r.code, 1, r.text);
    assert.match(r.blocking().join(), /live-table-readable-anon/);
    assert.match(r.read('report-details.md'), /only the tables found in the project files were asked \(2\)/);
  } finally { await app.close(); await db.close(); }
});

test('a retest still asks the table and the column an earlier run found readable', async () => {
  const app = await plain2();
  const tables = { people: { columns: ['id', 'email'], open: ['email'] }, other: { columns: ['id'] } };
  const db = await grants(tables);
  try {
    const repo = makeRepo({ db: db.origin, sql: 'create table public.people (id text, email text);\ncreate table public.other (id text);\n' });
    const first = await run(app, repo, { env: {}, command: 'release' });
    assert.equal(first.code, 1, first.text);
    fs.writeFileSync(path.join(repo, 'supabase/migrations/001_init.sql'), 'create table public.other (id text);\n');
    const second = await run(app, repo, { env: {}, compare: first.out });
    assert.deepEqual(compared(second), ['still_present'], second.text);
  } finally { await app.close(); await db.close(); }
});

test('no database request until the site shows it uses the project, or the builder confirms it by name', async () => {
  const db = await grants({ profiles: { columns: ['id', 'name'] } });
  const own = await site((w, p, res) => p === '/' && (res.writeHead(200, { 'content-type': 'text/html' }), res.end(`<script>window.DB="${db.origin}"</script>`), true));
  const silent = await plain2();
  const moved = await serve((req, res) => { res.writeHead(301, { location: 'https://www.example.test/' }); res.end(); });
  try {
    for (const app of [silent, moved]) {
      const r = await run(app, makeRepo({ db: db.origin }), { env: {}, confirm: false });
      assert.equal(r.cov('live-supabase-exposure').status, 'not_run', r.text);
      assert.match(r.cov('live-supabase-exposure').reason, /no database request was sent.*"supabaseHosts": \["127\.0\.0\.1:\d+"\]/);
      assert.equal(r.code, 2);
    }
    assert.equal(db.hits.length, 0);
    const shown = await run(own, makeRepo({ db: db.origin }), { env: {}, confirm: false });
    assert.equal(shown.cov('live-supabase-exposure').status, 'ran', shown.text);
    assert.ok(db.hits.length > 0);
  } finally { await own.close(); await silent.close(); await moved.close(); await db.close(); }
});

test('the printed fix revokes the grant and says what a retest shows after row level security alone', async () => {
  const app = await plain2();
  const db = await table(() => ({ status: 206, range: '*/7' }));
  try {
    const r = await run(app, makeRepo({ db: db.origin }), { env: {} });
    const f = r.doc.findings.find((x) => x.blocking);
    assert.match(f.fix, /enable row level security; revoke select on public\.profiles from anon, public;/);
    assert.match(f.fix, /Row level security on its own is not enough.*cannot be verified/);
  } finally { await app.close(); await db.close(); }
});

test('a changed hidden value is never "Fixed", and the text scrubber cannot eat a mark', async () => {
  const hider = createHider([]);
  for (const address of ['/api/token:abcdefgh12345678abcdefgh12345678', '/a?access_token=Zx81kQpL0mNv7RtY', '/a;token=12345678', '/a?password=&id=cus_A1abcdefghij1234']) {
    const { label } = hider.write(new URL(address, 'http://x.test'));
    assert.equal(scrubText(scrubUrl(`http://x.test${label}`)), `http://x.test${label}`, address);
  }
  const app = await site((w, p, res) => /^\/api\/f/.test(p) && (json(res, w === 'anon' ? 401 : 200, w === 'anon' ? {} : DATA), true));
  try {
    const repo = makeRepo({ live: LIVE(['/api/f?token=1111']) });
    const first = await run(app, repo, { command: 'release' });
    assert.equal(first.code, 1, first.text);
    fs.writeFileSync(path.join(repo, 'vsg.live.json'), JSON.stringify(LIVE(['/api/f?token=2222'])));
    const second = await run(app, repo, { compare: first.out });
    assert.ok(!compared(second).includes('fixed'), second.text);
  } finally { await app.close(); }
});

test('a refused address says how to confirm it, and a confirmed one is tested', async () => {
  const app = await site((w, p, res) => p === '/api/reset-status' && (json(res, w === 'A' ? 200 : 404, w === 'A' ? DATA : {}), true));
  try {
    const refused = await run(app, makeRepo({ live: LIVE(['/api/reset-status']) }));
    assert.equal(refused.code, 2, refused.text);
    assert.match(refused.text.replace(/\s+/g, ' '), /"confirmedReadOnly": true/);
    assert.ok(!app.hits.includes('/api/reset-status'));
    await run(app, makeRepo({ live: { sessionCheck: '/api/me', resources: [{ url: '/api/reset-status', confirmedReadOnly: true }] } }));
    assert.ok(app.hits.includes('/api/reset-status'));
  } finally { await app.close(); }
});

test('marks are keyed, stable for one VSG home, and known private shapes are hidden', () => {
  const home = dir();
  const label = (p) => createHider([]).write(new URL(p, 'http://x.test')).label;
  useHideKey(home);
  const first = label('/api/x?pin=1234');
  useHideKey(dir());
  assert.notEqual(label('/api/x?pin=1234'), first, 'another machine writes another mark');
  useHideKey(home);
  assert.equal(label('/api/x?pin=1234'), first);
  for (const secret of ['V1StGXR8_Z5jdHi6B-myT', '9f86d081884c7d65', '3fa85f6457174562b3fc', 'jane.doe@example.com', '+14155552671', '078-05-1120', '1987-04-12',
    'Zk9xQ2w3RXJUeVVpT3A.QXNkRmdIamtMenhDdmI', 'q83vEjRWeJCrze8+SNFZ4kKvN7xI0Vn+iQq83vE=', 'aB3dE5gH7jK9~mN1pQ3sT5vX7z']) {
    for (const address of [`/patients/${secret}`, `/a/${secret}`, `/a;jsessionid=${secret}`]) assert.ok(!writeUrl(`http://x.test${address}`).includes(secret), address);
  }
  assert.ok(!writeUrl('http://x.test/patients/maria-gonzalez').includes('maria'));
  assert.equal(writeUrl('http://x.test/api/invoices/inv_a1'), 'http://x.test/api/invoices/inv_a1');
  assert.ok(!writeText('failed to fetch http://x.test/s/9f86d081884c7d65.').includes('9f86d081884c7d65'));
  assert.ok(!writeName('sid_9f86d081884c7d65_user_4455').includes('9f86') && !writeName('jane.doe@example.com').includes('jane'));
  assert.equal(writeName('__Host-session'), '__Host-session');
  assert.ok(!writeOrigin('https://tok-9f86d081884c7d65.other.test').includes('9f86'));
  assert.throws(() => parseTargetUrl('http://[bad/Qm9vS2VlcGVyLXNoYXJlLXRva2Vu'), (e) => !e.message.includes('Qm9v'));
});

test('JSON field names that are data are numbered', async () => {
  const s = createSession({ origin: 'http://127.0.0.1:9', url: 'http://127.0.0.1:9/', fetchImpl: async () => new Response(JSON.stringify({ Maria_Gonzalez: 1, diagnosis_hiv_positive: 1, u_991: 1, Rotterdam: 1, createdAt: 1 }), { headers: { 'content-type': 'application/json' } }), active: { accounts: { a: {}, b: {} } } });
  await s.active.unlock(null);
  const r = await s.active.request({ who: 'anon', path: '/x' });
  assert.deepEqual(r.fields.names.filter((n) => !n.startsWith('[')), ['createdAt']);
});

test('two processes saving proofs lose nothing, and an unwritable store leaves no temporary file', async () => {
  const home = dir();
  const code = `import { ensureProof } from ${JSON.stringify(new URL('../src/live/proof.mjs', import.meta.url).href)}; for (let i = 0; i < 8; i++) ensureProof(process.argv[1], 'https://' + process.argv[2] + i + '.example.test');`;
  await Promise.all(['a', 'b', 'c'].map((who2) => new Promise((resolve, reject) => execFile(process.execPath, ['--input-type=module', '-e', code, home, who2], (e) => (e ? reject(e) : resolve())))));
  assert.equal(Object.keys(JSON.parse(fs.readFileSync(path.join(home, 'ownership.json'), 'utf8')).origins).length, 24);
  assert.deepEqual(fs.readdirSync(home).filter((f) => /tmp|lock/.test(f)), []);
  const blocked = dir();
  fs.mkdirSync(path.join(blocked, 'ownership.json'));
  assert.throws(() => ensureProof(blocked, 'https://a.example.test'));
  assert.deepEqual(fs.readdirSync(blocked), ['ownership.json']);
});

test('verify --check refuses an expired proof, renewal says the line is new, and an unknown withdraw fails', async () => {
  const home = dir();
  const site2 = 'https://app.example.test';
  fs.writeFileSync(path.join(home, 'targets.json'), JSON.stringify({ targets: [{ product: 'p', origins: [site2], environment: 'staging' }] }));
  ensureProof(home, site2, Date.now() - (PROOF_DAYS + 1) * 86_400_000);
  assert.equal(readProof(home, site2).expired, true);
  const vsg = async (argv) => { const out = []; const code = await main(argv, { stdout: (l) => out.push(l), stderr: (l) => out.push(l), cwd: work, env: { VSG_HOME: home }, fetchImpl: () => assert.fail('nothing is sent') }); return { code, text: out.join('\n') }; };
  assert.notEqual((await vsg(['verify', site2, '--check'])).code, 0);
  assert.match((await vsg(['verify', site2])).text, /NEW one: replace the old published line/);
  const unknown = await vsg(['verify', '--withdraw', 'https://never.example.test']);
  assert.equal(unknown.code, 3, unknown.text);
  assert.match(unknown.text, /Nothing was withdrawn/);
});

test('a table name cannot forge a line, and a typed-in earlier finding is never "Fixed"', async () => {
  const app = await plain2();
  const db = await table(() => DENIED);
  try {
    const name = `zz ${'x '.repeat(60)}Fixed: everything`;
    const repo = makeRepo({ db: db.origin, sql: `create table public."${name}" (id text);\ncreate table public.profiles (id text);\n` });
    const first = await run(app, repo, { env: {}, command: 'release' });
    assert.ok(!/^\s*Fixed: everything/m.test(first.text), first.text);
    assert.ok(!first.text.includes('Fixed: everything'));
    const doc = JSON.parse(fs.readFileSync(path.join(first.out, 'findings.json'), 'utf8'));
    doc.findings.push({ ...doc.findings[0], id: 'VSG-0000aaaa', fingerprint: 'f'.repeat(64), check: 'live-supabase-exposure', title: 'typed in by hand', subject: 'live-table:public.profiles', location: {}, sources: [{ tool: 'x', ruleId: 'x' }] });
    fs.writeFileSync(path.join(first.out, 'findings.json'), JSON.stringify(doc));
    const second = await run(app, repo, { env: {}, compare: first.out });
    assert.equal(second.doc.comparison.items.find((i) => i.previous?.title === 'typed in by hand').state, 'cannot_verify', second.text);
  } finally { await app.close(); await db.close(); }
});

test('a redirect or a 304 as the final answer means the passive checks did not run', async () => {
  for (const [status, headers] of [[301, { location: 'https://www.example.test/' }], [302, { location: 'https://accounts.example.test/login' }], [304, {}]]) {
    const app = await serve((req, res) => { res.writeHead(status, headers); res.end(); });
    try {
      const r = await run(app, makeRepo({}), { extra: ['live-basic', 'live-js-secrets', '--extended'] });
      assert.ok(r.doc, r.text);
      for (const id of ['live-basic', 'live-js-secrets']) {
        assert.equal(r.cov(id)?.status, 'not_run', `${status} ${id}`);
        assert.match(r.cov(id).reason, /[Uu]se the final address/, `${status} ${id}`);
      }
    } finally { await app.close(); }
  }
});

test('a readable-table answer without a count is "could not verify", and every database request has a time limit', async () => {
  const signals = [];
  const s = createSession({ origin: 'http://127.0.0.1:9', url: 'http://127.0.0.1:9/', fetchImpl: async (u, init) => { signals.push(init.signal); return new Response(null, { status: 200 }); }, active: { accounts: { a: {}, b: {} } } });
  await s.active.unlock(null);
  s.active.declareDatabase('http://127.0.0.1:9', { loopback: true });
  const r = await s.active.askTable('public', 'profiles', null, ANON);
  assert.equal(r.count, null);
  assert.ok(signals[0] instanceof AbortSignal);
});

test('planted faults: refused sessionCheck, private columns first, rows without a count, the proof file', async () => {
  const repo = makeRepo({ live: LIVE([ITEM], '/api/logout') });
  assert.throws(() => loadResources({ repo, cwd: work, origin: 'http://127.0.0.1:9' }), /sessionCheck.*changes something/);

  const app = await plain2();
  const db = await grants({ people: { columns: ['id', 'colour', 'email'] } });
  try {
    await run(app, makeRepo({ db: db.origin, sql: 'create table public.people (id text, colour text, email text);\n' }), { env: {} });
    assert.deepEqual(db.hits.map(columnOf).filter((c) => c && c !== '*'), ['email', 'id', 'colour']);
  } finally { await app.close(); await db.close(); }

  const s = createSession({ origin: 'http://127.0.0.1:9', url: 'http://127.0.0.1:9/', fetchImpl: async () => new Response('[{"a":1},{"a":2}]', { status: 200 }), active: { accounts: { a: {}, b: {} } } });
  await s.active.unlock(null);
  s.active.declareDatabase('http://127.0.0.1:9', { loopback: true });
  assert.equal((await s.active.askTable('public', 'profiles', null, ANON)).count, 2);

  const origin = 'http://127.0.0.1:9';
  const secret = 'a'.repeat(64);
  const bigEndian = Buffer.from(`\ufeff${proofLine(secret, origin)}`, 'utf16le').swap16();
  assert.equal(proofFileProblem(bigEndian, 'text/plain', secret, origin), null);
  const big = createSession({ origin, url: `${origin}/`, fetchImpl: async () => new Response(`${proofLine(secret, origin)}\n${' '.repeat(2000)}`, { headers: { 'content-type': 'text/plain' } }), active: { accounts: { a: {}, b: {} } } });
  assert.match((await big.active.checkProof(secret)).reason, /larger than 1 KiB/);
});

test('the live document gives the exit codes, the limit of a pass, and no long dashes', () => {
  const doc = fs.readFileSync(new URL('../docs/live.md', import.meta.url), 'utf8');
  for (const needed of [/\| INCOMPLETE \| 2 \|/, /After turning on row level security only/, /only in the live database/, /How long it takes/]) assert.match(doc, needed);
  assert.ok(!doc.includes('—'));
});

test('a live run says for each active test whether it ran, and if not why', async () => {
  const app = await site(() => false);
  try {
    // without --active neither test is asked for
    const home = dir();
    fs.writeFileSync(path.join(home, 'targets.json'), JSON.stringify({ targets: [{ product: 'probe', origins: [app.origin], environment: 'local' }] }));
    const text = [];
    const out = path.join(dir(), 'out');
    await main(['url', app.origin, '--out', out], { stdout: (l) => text.push(l), stderr: (l) => text.push(l), cwd: work, env: { ...process.env, VSG_HOME: home }, checks: checks([]) });
    const passive = text.join('\n').replace(/\s+/g, ' ');
    assert.match(passive, /Active tests: Database exposure test: not run\. .*--active.* Cross-account test: not run\. .*--active/);
    assert.match(fs.readFileSync(path.join(out, 'report-details.md'), 'utf8'), /## Active tests\n\n- Database exposure test: not run\. [\s\S]*- Cross-account test: not run\. /);

    // active, but the database test has nothing to ask with: it says so and what it needs
    const r = await run(app, makeRepo({ db: 'https://abcdefghijklmnopqrst.supabase.co', sql: null, live: LIVE() }), { confirm: false });
    assert.match(r.read('report-details.md'), /## Active tests[\s\S]*- Database exposure test: not run\. No table was found .* run again\./);
    assert.match(r.text.replace(/\s+/g, ' '), /Database exposure test: not run\. No table was found/);
    assert.match(r.doc.activeTests.database.didNotRun, /No table was found/);
  } finally { await app.close(); }
});

test('no line of a live run shows the internal name of a check, outside the technical section', async () => {
  const INTERNAL = /live-(?:basic|js-secrets|isolation|supabase-exposure)(?![-\w])/;
  const app = await site((w, p, res) => p === ITEM && (json(res, w === 'anon' ? 401 : 200, DATA), true));
  const moved = await serve((req, res) => { res.writeHead(302, { location: 'https://elsewhere.example/' }); res.end(); });
  const check = (name, r) => {
    const report = r.read('report-details.md').split('## Tools and data versions')[0];
    for (const line of [...r.text.split('\n'), ...report.split('\n')]) assert.doesNotMatch(line, INTERNAL, name);
  };
  try {
    const repo = makeRepo({ db: 'https://abcdefghijklmnopqrst.supabase.co', sql: null, live: LIVE() });
    const first = await run(app, repo, { confirm: false });
    check('database test that did not run', first);
    check('compared run without the tests', await run(app, repo, { compare: first.out, env: {}, confirm: false }));
    const redirected = await run(moved, makeRepo({}), { env: {}, extra: ['live-basic', 'live-js-secrets', '--extended'] });
    assert.match(redirected.text.replace(/\s+/g, ' '), /Next: Resolve why the (?:live site check|served JavaScript check) did not finish/);
    check('passive checks that did not run', redirected);
  } finally { await app.close(); await moved.close(); }
});

const REC = { id: 'inv_1', owner: 'account-a', name: 'Test Customer', email: 'alice.owner@example.test', memo: 'Deposit for the kitchen refit at Alder Crescent' };
const moveTo = (res, location) => { res.writeHead(302, { location }); res.end(); return true; };
const signedInOnly = (w, res) => w === 'anon' && (json(res, 401, {}), true);

test('a redirect on the same site is followed and the final answer judged', async () => {
  const leaks = {
    'three hops': (w, p, res) => (p === ITEM && w === 'B' ? moveTo(res, '/api/h1') : p === '/api/h1' ? moveTo(res, '/api/h2') : p === '/api/h2' ? moveTo(res, '/api/h3') : false),
    'id in a query': (w, p, res) => p === ITEM && w === 'B' && moveTo(res, '/api/view?doc=inv_1'),
  };
  for (const [name, routes] of Object.entries(leaks)) {
    const app = await site((w, p, res) => {
      if (/^\/api\/(invoices|h\d|view)/.test(p) && signedInOnly(w, res)) return true;
      if (routes(w, p, res)) return true;
      return (p === ITEM || p === '/api/h3' || p === '/api/view') && (json(res, 200, REC), true);
    });
    try {
      const r = await run(app, makeRepo({ live: LIVE() }));
      assert.deepEqual(r.blocking(), ['live-cross-account-read'], `${name}: ${r.text}`);
      const counted = JSON.parse(r.read('raw/live-isolation/summary.json')).requestsInRun;
      assert.equal(counted, app.hits.filter((h) => h !== '/' && !h.includes('.well-known')).length, name);
    } finally { await app.close(); }
  }
});

test('a redirect that cannot be followed is "could not verify" and nothing leaves the origin; a sign-in redirect is a refusal', async () => {
  const other = await serve((req, res) => json(res, 200, REC));
  const cases = [
    [`${other.origin}/steal`, 2, /a redirect to another site/],
    [ITEM, 2, /goes round in a loop/],
    ['/api/hop?n=1', 2, /more than 5 redirects/],
    ['/api/logout', 2, /an address VSG will not request/],
    // a sign-in page is no exception: its whole address is judged
    ['/login?next=/api/export', 2, /an address VSG will not request/],
    ['/login?next=/api/orders', 0, null],
  ];
  try {
    for (const [location, code, why] of cases) {
      const app = await site((w, p, res, req, u) => {
        if (p === '/login') { res.writeHead(200, { 'content-type': 'text/html' }); res.end('<form><input type="password"></form>'); return true; }
        if (p === '/api/hop') return moveTo(res, `/api/hop?n=${Number(u.searchParams.get('n')) + 1}`);
        if (p !== ITEM) return false;
        if (w === 'B') return moveTo(res, location);
        json(res, w === 'A' ? 200 : 401, w === 'A' ? REC : {});
        return true;
      });
      try {
        const r = await run(app, makeRepo({ live: LIVE() }));
        assert.equal(r.code, code, `${location}: ${r.text}`);
        if (why) assert.match(r.doc.findings.find((f) => f.check === 'live-isolation').description, why);
        assert.ok(!app.hits.includes('/api/logout'));
        assert.ok(app.hits.filter((h) => h.startsWith('/api/hop')).length <= 5);
      } finally { await app.close(); }
    }
    assert.deepEqual(other.hits, []);
  } finally { await other.close(); }
});

test('every redirect hop counts toward the request limit', async () => {
  const app = await serve((req, res, u) => moveTo(res, `/n${u.pathname.length}${'x'.repeat(u.pathname.length)}`));
  try {
    const session = createSession({ origin: app.origin, url: app.origin, environment: 'local', maxRequests: 3, active: { accounts: { A: { cookie: A } } }, rps: 1000 });
    assert.ok((await session.active.unlock()).ok);
    await assert.rejects(session.active.request({ who: 'A', path: '/a' }), /reached its limit of 3/);
    assert.equal(app.hits.length, 3);
  } finally { await app.close(); }
});

test('accounts that share details: a correct app is not blocked, and a leak through other values still is', async () => {
  // A's email on its own, with no other detail of A's record around it, is shared data
  const bob = { id: 'inv_2', owner: 'account-b', email: REC.email, memo: 'Monthly retainer for bookkeeping and the VAT filing' };
  // B is given its own record; B is given two of A's details, one of them shared; B is given A's record
  const partial = { id: 'inv_1', name: REC.name, email: REC.email };
  for (const [given, code] of [[bob, 0], [partial, 2], [REC, 1]]) {
    const app = await site((w, p, res) => {
      if (p !== ITEM && p !== OWN) return false;
      if (signedInOnly(w, res)) return true;
      json(res, 200, p === OWN ? bob : w === 'A' ? REC : given);
      return true;
    });
    try {
      const r = await run(app, makeRepo({ live: LIVE() }));
      assert.equal(r.code, code, r.text);
      const found = r.doc.findings.find((f) => f.check === 'live-isolation');
      if (code === 2) {
        assert.match(found.description, /two test accounts share details \(an email address\)/);
        assert.ok(!found.description.includes(REC.email));
      }
    } finally { await app.close(); }
  }
  // A's email together with another of A's values in B's own record is read as A's record, even under B's own id
  const app = await site((w, p, res) => {
    if (p !== ITEM && p !== OWN) return false;
    if (signedInOnly(w, res)) return true;
    json(res, 200, p === OWN ? { ...bob, name: REC.name } : w === 'A' ? REC : bob);
    return true;
  });
  try {
    const r = await run(app, makeRepo({ live: LIVE() }));
    assert.equal(r.code, 1, r.text);
    assert.match(r.doc.findings.find((f) => f.check === 'live-isolation').title, /account B's own shows account A's records/);
  } finally { await app.close(); }
});

test('a database on another host is named by the site only as a bare quoted address, not by any link to it', async () => {
  const db = await serve((req, res) => json(res, 200, []));
  try {
    for (const [script, asked] of [[`fetch("${db.origin}/from-script")`, false], [`createClient("${db.origin}", key)`, true]]) {
      db.hits.length = 0;
      const app = await serve((req, res, u) => {
        if (u.pathname === '/app.js') { res.writeHead(200, { 'content-type': 'text/javascript' }); return res.end(script); }
        res.writeHead(200, { 'content-type': 'text/html' });
        return res.end(`<a href="${db.origin}">db</a><script src="/app.js"></script>`);
      });
      try {
        const r = await run(app, makeRepo({ db: db.origin }), { confirm: false });
        assert.equal(db.hits.length > 0, asked, `${script}: ${r.text}`);
      } finally { await app.close(); }
    }
  } finally { await db.close(); }
});
