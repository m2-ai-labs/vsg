// The rails of docs/live-contract.md sections 2 and 3. Each test tries to break one. Nothing here leaves this machine:
// requests go to loopback servers or to an injected fetch, and every name is resolved by an injected resolver.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { addressAllowed, guardedFetch } from '../src/live/net.mjs';
import { proofLine } from '../src/live/proof.mjs';
import { createHider, loadResources, looksLikeItChangesSomething, readAccounts } from '../src/live/resources.mjs';
import { createSession } from '../src/live/session.mjs';
import { scrubText } from '../src/core/findings.mjs';
import { makeJwt } from './fixtures/live-app/server.mjs';
import { startSampleApp, startSampleSupabase, stopSample } from './fixtures/live-sample/server.mjs';
import { rm, tmp } from './helpers/index.mjs';

let work;
before(() => { work = tmp('vsg-active-'); });
after(() => rm(work));

const PUBLIC_IP = '93.184.216.34';
const resolverFor = ({ addresses = [PUBLIC_IP], txt = null } = {}) => ({
  lookup: async () => addresses.map((address) => ({ address })),
  resolveTxt: async () => { if (!txt) throw Object.assign(new Error('none'), { code: 'ENOTFOUND' }); return txt; },
  resolveCaa: async () => [],
});
/** A stand-in for fetch that records every call and answers from `route(url, init)`. */
const fakeFetch = (route = () => new Response('ok')) => {
  const calls = [];
  const fn = async (url, init) => { calls.push({ url: String(url), method: init.method, headers: init.headers, redirect: init.redirect }); return route(String(url), init); };
  fn.calls = calls;
  return fn;
};
const fakeClock = () => { let t = 0; return { now: () => t, sleep: async (ms) => { t += ms; }, advance: (ms) => { t += ms; } }; };
const accounts = { A: { cookie: 'session=cookieAAAAAAAA' }, B: { cookie: 'session=cookieBBBBBBBB' } };
const SITE = 'https://app.example.test';
const site = (fetchImpl, extra = {}) => createSession({ origin: SITE, url: `${SITE}/`, fetchImpl, resolver: resolverFor(), active: { version: '9.9.9', accounts }, ...extra });
const local = (origin, extra = {}) => createSession({ origin, url: `${origin}/`, active: { version: '9.9.9', accounts }, ...extra });
const TOKEN = 'ab'.repeat(32); // the secret that stays in the VSG home
const LINE = proofLine(TOKEN, SITE); // what the site publishes
const proofFile = (body = LINE, init = {}) => new Response(body, { headers: { 'content-type': 'text/plain' }, ...init });

test('before the proof succeeds no active request of any kind is sent', async () => {
  const f = fakeFetch();
  const s = site(f);
  await assert.rejects(s.active.request({ who: 'anon', path: '/x' }), /ownership proof has not succeeded/);
  await assert.rejects(s.active.request({ who: 'A', path: '/x' }), /ownership proof has not succeeded/);
  assert.throws(() => s.active.declareDatabase('https://abcdefghijklmnopqrst.supabase.co'), /ownership proof/);
  await assert.rejects(s.active.askTable('public', 't', null, makeJwt('anon', 'x')), /ownership proof/);
  assert.equal(f.calls.length, 0);
  assert.equal((await s.active.unlock(null)).ok, false, 'no token, no request');
  assert.equal(f.calls.length, 0);
  assert.equal(createSession({ origin: SITE, url: `${SITE}/` }).active, undefined, 'a passive session has no active side at all');
});

test('a name that resolves to a private or loopback address gets no request, and plain http gets none', async () => {
  for (const addresses of [['10.0.0.5'], ['127.0.0.1'], [PUBLIC_IP, '192.168.1.1'], ['::1'], ['::ffff:10.0.0.1'], ['169.254.169.254']]) {
    const f = fakeFetch(() => proofFile());
    const r = await site(f, { resolver: resolverFor({ addresses }) }).active.unlock(TOKEN);
    assert.equal(r.ok, false, addresses.join());
    assert.match(r.reason, /private or loopback/);
    assert.equal(f.calls.length, 0, addresses.join());
  }
  const f = fakeFetch(() => proofFile());
  const plain = createSession({ origin: 'http://app.example.test', url: 'http://app.example.test/', fetchImpl: f, resolver: resolverFor(), active: { accounts } });
  assert.match((await plain.active.unlock(TOKEN)).reason, /need https/);
  // a name under .localhost is exempt from the proof only while it really is this machine
  const lan = createSession({ origin: 'http://dev.localhost:1', url: 'http://dev.localhost:1/', fetchImpl: f, resolver: resolverFor(), active: { accounts } });
  assert.equal((await lan.active.unlock(null)).ok, false);
  assert.equal(f.calls.length, 0);
});

test('a name that changes its answer after the proof is refused on the next request', async () => {
  let addresses = [PUBLIC_IP];
  const f = fakeFetch(() => proofFile());
  const s = site(f, { resolver: { ...resolverFor(), lookup: async () => addresses.map((address) => ({ address })) } });
  assert.equal((await s.active.unlock(TOKEN)).ok, true);
  addresses = ['127.0.0.1'];
  await assert.rejects(s.active.request({ who: 'A', path: '/x' }), /private or loopback/);
  assert.equal(f.calls.length, 1);
});

test('the built-in transport refuses, at connection time, a name that resolves outside its rule', async () => {
  const app = await startSampleApp();
  try {
    const url = `http://localhost:${app.port}/`;
    await assert.rejects(guardedFetch(url, { method: 'GET', headers: {}, rule: 'public' }), (e) => e.code === 'EADDRNOTALLOWED');
    assert.equal(app.hits.length, 0);
    const ok = await guardedFetch(`${app.origin}/public`, { method: 'GET', headers: {}, rule: 'loopback' });
    assert.equal(ok.status, 200);
    await ok.body.cancel();
  } finally { await stopSample(app); }
});

test('address rules', () => {
  for (const a of ['8.8.8.8', PUBLIC_IP, '2606:4700::1111']) assert.equal(addressAllowed(a, 'public'), true, a);
  for (const a of ['0.0.0.0', '10.1.1.1', '100.64.0.1', '127.0.0.1', '172.31.255.255', '192.168.0.1', '224.0.0.1', '255.255.255.255', '::', '::1', 'fe80::1', 'fd00::1', '::ffff:127.0.0.1', '64:ff9b::a00:1', '2002:a00:1::', 'not-an-address']) {
    assert.equal(addressAllowed(a, 'public'), false, a);
  }
  assert.equal(addressAllowed('127.0.0.2', 'loopback'), true);
  assert.equal(addressAllowed('8.8.8.8', 'loopback'), false);
});

test('at most 500 requests in one run, passive and active together, retries included, and no option raises it', async () => {
  const f = fakeFetch((url) => (url.endsWith('/flaky') ? new Response('', { status: 500 }) : new Response('ok')));
  const clock = fakeClock();
  const s = createSession({ origin: 'http://127.0.0.1:9', url: 'http://127.0.0.1:9/', fetchImpl: f, clock, maxRequests: 100_000, active: { accounts, maxDurationMs: 1e12 } });
  await s.active.unlock(null);
  await s.get('/flaky'); // passive: three attempts, each counted
  assert.equal(f.calls.length, 3);
  for (let i = 0; i < 300; i++) await s.active.request({ who: 'anon', path: `/r${i}` });
  for (let i = 0; i < 197; i++) await s.get(`/p${i}`);
  assert.equal(f.calls.length, 500);
  assert.equal(s.capHit, false);
  await assert.rejects(s.active.request({ who: 'anon', path: '/more' }), (e) => e.kind === 'cap');
  await assert.rejects(s.get('/more'), /limit of 500/);
  await assert.rejects(s.active.unlock(null).then(() => s.active.askTable('public', 't', null, makeJwt('anon', 'x'))), /no Supabase project/);
  assert.equal(f.calls.length, 500);
  assert.equal(s.capHit, true);
  assert.ok(clock.now() >= 499 * 500, 'and never faster than 2 a second');
});

test('active requests stay at 2 a second on the server\'s own clock, even when a faster rate is asked for', async () => {
  const app = await startSampleApp();
  try {
    const s = local(app.origin, { rps: 100 });
    await s.active.unlock(null);
    await Promise.all([s.active.request({ who: 'anon', path: '/public' }), s.active.request({ who: 'A', path: '/public' }), s.get('/public'), s.active.request({ who: 'B', path: '/public' })]);
    assert.equal(app.hits.length, 4);
    for (let i = 1; i < app.hits.length; i++) assert.ok(app.hits[i].t - app.hits[i - 1].t >= 450, `gap ${app.hits[i].t - app.hits[i - 1].t} ms`);
  } finally { await stopSample(app); }
});

test('an active run stops at 10 minutes, and the limit cannot be raised', async () => {
  const f = fakeFetch();
  const clock = fakeClock();
  const s = createSession({ origin: 'http://127.0.0.1:9', url: 'http://127.0.0.1:9/', fetchImpl: f, clock, active: { accounts, maxDurationMs: 1e12 } });
  await s.active.unlock(null);
  await s.active.request({ who: 'anon', path: '/a' });
  clock.advance(10 * 60 * 1000 - 1000);
  await s.active.request({ who: 'anon', path: '/b' });
  clock.advance(1000);
  await assert.rejects(s.active.request({ who: 'anon', path: '/c' }), (e) => e.kind === 'time');
  assert.equal(f.calls.length, 2);
});

test('only GET leaves, only to the verified origin, credentials only there, with the active user agent', async () => {
  const f = fakeFetch((url) => (url.includes('vsg-verify') ? proofFile() : new Response('[]', { headers: { 'content-range': '*/4' } })));
  const s = site(f);
  await s.active.unlock(TOKEN);
  await assert.rejects(s.get('/', { method: 'POST' }), /only send GET, not POST/);
  await s.active.request({ who: 'A', path: '/x', method: 'DELETE' }); // there is no method to choose
  await assert.rejects(s.active.request({ who: 'A', path: 'https://evil.example.test/x' }), /outside the verified origin/);
  await assert.rejects(s.active.request({ who: 'C', path: '/x' }), /not provided/);
  await assert.rejects(s.active.request({ who: '__proto__', path: '/x' }), /not provided/);
  await s.active.request({ who: 'A', path: '//evil.example.test/x' });
  await s.active.request({ who: 'anon', path: '/\\evil.example.test' });
  const db = s.active.declareDatabase('https://abcdefghijklmnopqrst.supabase.co');
  const anonKey = makeJwt('anon', 'abcdefghijklmnopqrst');
  assert.deepEqual(await s.active.askTable('public', 'notes', null, anonKey), { status: 200, count: 4, code: null });
  await assert.rejects(s.active.askTable('public', 'notes', null, makeJwt('service_role', 'x')), /not a public/);
  await assert.rejects(s.active.askTable('public', 'notes', null, 'sb_secret_abcdefghij'), /not a public/);
  await assert.rejects(s.active.checkKey('sb_secret_abcdefghij'), /not a public/);
  await assert.rejects(s.active.askTable('public', '../../auth/v1/admin', null, anonKey), /not one VSG can ask for safely/);
  await assert.rejects(s.active.askTable('public', '..', null, anonKey), /not one VSG can ask for safely/);
  await assert.rejects(s.active.askTable('public', 'notes', 'a,b', anonKey), /not one VSG can ask for safely/);

  assert.ok(f.calls.every((c) => c.method === 'GET'));
  assert.ok(f.calls.every((c) => c.headers['user-agent'] === 'vsg/9.9.9 (+active check)'));
  for (const c of f.calls) {
    const u = new URL(c.url);
    assert.ok(u.origin === SITE || u.origin === db, c.url);
    if (u.origin === db) { assert.equal(c.headers.cookie, undefined); assert.equal(c.headers.authorization, `Bearer ${anonKey}`); assert.equal(c.method, 'GET'); }
  }
  assert.equal(f.calls.filter((c) => c.headers.cookie).length, 2, 'the cookie went only with the two requests made as A');
  assert.ok(!JSON.stringify(s).includes('cookieAAAA') && !JSON.stringify(s.active).includes('cookieAAAA'), 'credentials are not readable from the session object');
});

test('the database address: only the declared kind of host, and only one', async () => {
  const s = site(fakeFetch(() => proofFile()));
  await s.active.unlock(TOKEN);
  for (const bad of ['https://evil.example.test', 'http://abcdefghijklmnopqrst.supabase.co', 'https://abcdefghijklmnopqrst.supabase.co.evil.test', 'https://abcdefghijklmnopqrst.supabase.co:8443', 'http://127.0.0.1:5', 'https://u:p@abcdefghijklmnopqrst.supabase.co', 'https://abcdefghijklmnopqrst.supabase.co/rest', 'nonsense']) {
    assert.throws(() => s.active.declareDatabase(bad), Error, bad);
  }
  // nothing a project says can add a host: only the builder's targets.json list, passed in as supabaseHosts
  assert.throws(() => s.active.declareDatabase('https://db.example.test', { fromConfig: true }), /supabaseHosts/);
  const listed = site(fakeFetch(() => proofFile()), { active: { accounts, supabaseHosts: ['db.example.test'] } });
  await listed.active.unlock(TOKEN);
  assert.throws(() => listed.active.declareDatabase('http://db.example.test'), /https/);
  assert.equal(listed.active.declareDatabase('https://db.example.test'), 'https://db.example.test');
  s.active.declareDatabase('https://zzzzzzzzzzzzzzzzzzzz.supabase.co');
  assert.throws(() => s.active.declareDatabase('https://abcdefghijklmnopqrst.supabase.co'), /only one/);
});

test('a redirect to another host is not followed, and only a redirect to a sign-in page reads as a refusal', async () => {
  const other = await startSampleApp();
  const go = (to) => (_req, res) => { res.writeHead(302, { location: to }); res.end(); };
  const app = await startSampleApp({ routes: { '/away': go(`${other.origin}/api/x`), '/signin': go('/auth/sign-in?next=1'), '/authors': go('/authors/list') } });
  try {
    const s = local(app.origin);
    await s.active.unlock(null);
    const away = await s.active.request({ who: 'A', path: '/away' });
    assert.deepEqual([away.status, away.signIn, away.unfollowed], [302, false, 'a redirect to another site']);
    assert.equal((await s.active.request({ who: 'B', path: '/signin' })).signIn, true);
    assert.equal((await s.active.request({ who: 'B', path: '/authors' })).signIn, false);
    assert.equal(other.hits.length, 0);
    assert.equal(app.hits.length, 5, 'the two redirects on this site were followed');
  } finally { await stopSample(app, other); }
});

test('a response is read up to 1 MiB, and what comes back holds no body and no value a server echoed', async () => {
  const echo = accounts.A.cookie.split('=')[1];
  const f = fakeFetch((url) => (url.endsWith('/big') ? new Response(Buffer.alloc(3 * 1024 * 1024, 65))
    : new Response(JSON.stringify({ [echo]: 1, total: 'private-value', 'a@b.example': 2, [`k_${echo}`]: 3 }), { headers: { 'content-type': `application/${echo}+json` } })));
  const s = createSession({ origin: 'http://127.0.0.1:9', url: 'http://127.0.0.1:9/', fetchImpl: f, active: { accounts, secrets: [accounts.A.cookie, echo] } });
  await s.active.unlock(null);
  const big = await s.active.request({ who: 'anon', path: '/big' });
  assert.deepEqual([big.length, big.truncated], [1024 * 1024, true]);
  const r = await s.active.request({ who: 'anon', path: '/echo' });
  assert.deepEqual(r.fields.names, ['[hidden-field-1]', 'total', '[hidden-field-2]', '[hidden-field-3]']);
  assert.equal(r.fields.withheld, 0);
  assert.equal(r.type, 'other content type');
  assert.ok(!('body' in r) && !JSON.stringify(r).includes(echo) && !JSON.stringify(r).includes('private-value'));
});

test('a failed request reports a plain code, never the message that could quote a header', async () => {
  const s = createSession({ origin: 'http://127.0.0.1:9', url: 'http://127.0.0.1:9/', fetchImpl: async () => { throw new Error(`invalid header ${accounts.A.cookie}`); }, active: { accounts } });
  await s.active.unlock(null);
  await assert.rejects(s.active.request({ who: 'A', path: '/x' }), (e) => e.kind === 'failed' && !e.message.includes('cookieAAAA'));
});

test('credentials: environment only, and a value that cannot be sent is refused without being quoted', () => {
  const { accounts: got, secrets } = readAccounts({ VSG_ACCOUNT_A_COOKIE: 'Cookie: sid=abcdefgh123; theme=dark', VSG_ACCOUNT_B_AUTHORIZATION: 'Bearer zzzzzzzz9999' });
  assert.equal(got.A.cookie, 'sid=abcdefgh123; theme=dark');
  assert.equal(got.B.authorization, 'Bearer zzzzzzzz9999');
  assert.ok(secrets.includes('abcdefgh123') && secrets.includes('zzzzzzzz9999'));
  assert.throws(() => readAccounts({ VSG_ACCOUNT_A_COOKIE: 'sid=secretvalue\r\nX-Evil: 1' }), (e) => /VSG_ACCOUNT_A_COOKIE/.test(e.message) && !e.message.includes('secretvalue'));
});

test('the resource list: same origin only, no address that changes something, a capture is not replayed, at most 100', () => {
  const repo = path.join(work, 'res');
  fs.mkdirSync(repo);
  const write = (value) => fs.writeFileSync(path.join(repo, 'vsg.live.json'), typeof value === 'string' ? value : JSON.stringify(value));
  const load = (secrets) => loadResources({ repo, cwd: work, origin: SITE, secrets });
  for (const url of ['https://evil.example.test/x', '//evil.example.test/x', '/\\evil.example.test', 'api/x', 'ftp://app.example.test/x', 'https://u:p@app.example.test/x', 7]) {
    write({ resources: [{ url }] });
    assert.throws(() => load(), /Entry 1/, String(url));
  }
  write({ resources: [{ url: '/api/a' }, { url: `${SITE}/api/a` }, { url: '/api/logout' }, { url: '/api/x?action=delete' }, { url: '/auth/sign-out' }, { url: '/api/removed-items' }, { url: '/api/f?access_token=abc123secret' }] });
  const list = load();
  assert.deepEqual(list.items.map((i) => i.path), ['/api/a', '/api/removed-items', '/api/f?access_token=abc123secret']);
  assert.equal(list.skipped.length, 3);
  assert.match(list.items[2].label, /^\/api\/f\?access_token~\[hidden-k[0-9a-f]{8}\]$/);
  assert.equal(list.items[2].subject, '/api/f', 'no query string in a subject');
  assert.equal(scrubText(list.items[2].label), list.items[2].label, 'the label is stable under a second scrub');
  assert.equal(looksLikeItChangesSomething('/api/invoices/inv_resetter'), false);

  write({ log: { entries: [{ request: { method: 'GET', url: `${SITE}/api/mine`, headers: [{ name: 'Cookie', value: 'sid=har-cookie' }] } }] } });
  assert.throws(() => load(), (e) => /never replays a capture.*--from-capture/.test(e.message) && !e.message.includes('har-cookie'));

  write({ resources: Array.from({ length: 130 }, (_, i) => ({ url: `/api/n/${i}` })) });
  assert.equal(load().items.length, 100);
  assert.equal(load().skipped.length, 30);
  write('sid=har-cookie not json');
  assert.throws(() => load(), (e) => /not valid JSON/.test(e.message) && !e.message.includes('har-cookie'));
});

test('opaque path segments and query values become keyed marks, and subjects carry no query', () => {
  const opaque = 'Zk3'.repeat(9);
  const other = 'q'.repeat(30);
  const h = createHider([]);
  const write = (p) => h.write(new URL(p, SITE));
  const M = /\[hidden-k[0-9a-f]{8}\]/g;
  const first = write(`/api/share/${opaque}/items?page=2`);
  assert.equal(first.subject.replace(M, '*'), '/api/share/*/items');
  assert.equal(first.label.replace(M, '*'), '/api/share/*/items?page~*');
  assert.equal(write(`/api/share/${opaque}/items?page=2`).label, first.label, 'the same value keeps its mark');
  assert.notEqual(write(`/api/x?k=${other}`).label, write(`/api/x?k=${'r'.repeat(30)}`).label);
  assert.equal(write('/api/whsec_abcdefgh12345678abcdefgh12345678').label.replace(M, '*'), '/api/*');
  assert.equal(write('/api/invoices/inv_123').label, '/api/invoices/inv_123');
  // brackets the address itself holds are never mistaken for VSG's own marks
  assert.equal(write('/api/items/[hidden-9]').label, '/api/items/%5Bhidden-9%5D');
  assert.ok(h.hidden().every((x) => /^k[0-9a-f]{8}$/.test(x)));
});

test('the field summary numbers every name that could itself be data, and shows at most 30', async () => {
  const data = ['4111111111111111', '123-45-6789', 'a'.repeat(40), 'john_smith_dob_1980-02-03', '9b2f0c1e-1111-2222-3333-444455556666', 'a@b.example', 'has space', '1st', 'n'.repeat(41)];
  const body = Object.fromEntries([...data.map((k) => [k, 1]), ...Array.from({ length: 35 }, (_, i) => [`f${i}`, 1])]);
  const s = createSession({ origin: 'http://127.0.0.1:9', url: 'http://127.0.0.1:9/', fetchImpl: fakeFetch(() => new Response(JSON.stringify(body), { headers: { 'content-type': 'application/json' } })), active: { accounts } });
  await s.active.unlock(null);
  const r = await s.active.request({ who: 'anon', path: '/x' });
  assert.equal(r.fields.names.length, 30);
  for (const k of data) assert.ok(!r.fields.names.includes(k), k);
  assert.ok(r.fields.names.includes('f0') && r.fields.names.includes('[hidden-field-1]'));
});

test('a passive request to a registered site that resolves to this machine or a private network is not sent', async () => {
  for (const address of ['127.0.0.1', '10.0.0.8', '::1']) {
    const f = fakeFetch();
    const s = createSession({ origin: SITE, url: `${SITE}/`, fetchImpl: f, resolver: resolverFor({ addresses: [address] }) });
    await assert.rejects(s.page(), /resolves to a private or loopback address/);
    assert.equal(f.calls.length, 0);
  }
  const f = fakeFetch();
  await createSession({ origin: SITE, url: `${SITE}/`, fetchImpl: f, resolver: resolverFor() }).page();
  assert.equal(f.calls.length, 1);
});

test('the key check is one counted GET, and a publishable key goes only as apikey', async () => {
  const db = await startSampleSupabase();
  try {
    const s = local('http://127.0.0.1:9');
    await s.active.unlock(null);
    s.active.declareDatabase(db.url);
    assert.deepEqual(await s.active.checkKey('sb_publishable_abcdefgh1234'), { status: 200 });
    assert.equal(s.used, 1);
    await s.active.askTable('public', 'notes', null, 'sb_publishable_abcdefgh1234');
    for (const hit of db.hits) { assert.equal(hit.headers.apikey, 'sb_publishable_abcdefgh1234'); assert.equal(hit.headers.authorization, undefined); }
    assert.deepEqual(db.hits.map((h) => `${h.method} ${h.url.split('?')[0]}`), ['GET /auth/v1/settings', 'GET /rest/v1/notes']);
  } finally { await stopSample(db); }
});

test('the Supabase stand-in records what it was asked', async () => {
  const db = await startSampleSupabase();
  try {
    const s = local('http://127.0.0.1:9');
    await s.active.unlock(null);
    s.active.declareDatabase(db.url);
    assert.deepEqual(await s.active.askTable('api', 'profiles', null, makeJwt('anon', 'x')), { status: 200, count: 3, code: null });
    assert.deepEqual([db.hits[0].method, db.hits[0].url, db.hits[0].headers.prefer, db.hits[0].headers.range, db.hits[0].headers['accept-profile']], ['GET', '/rest/v1/profiles?select=*&limit=0', 'count=estimated', undefined, 'api']);
  } finally { await stopSample(db); }
});
