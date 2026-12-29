// The rules of the cross-account test (docs/live-contract.md, section 5), one test each: what counts as account A's data, when a
// refusal counts, and what the builder is told. Every server here is on 127.0.0.1.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { main } from '../src/cli/index.mjs';
import { nextAction } from '../src/cli/run-common.mjs';
import { discoverChecks } from '../src/core/checks.mjs';
import { anotherOwnersRecord, identifies, recordOf } from '../src/live/record.mjs';
import { createSession } from '../src/live/session.mjs';
import { siblingOf } from '../src/checks/live-isolation/sibling.mjs';
import { rm, tmp } from './helpers/index.mjs';

let work;
let real;
before(async () => { work = tmp('vsg-judge-'); real = await discoverChecks(); });
after(() => rm(work));

const stub = (c) => ({ ...c, requiredIfApplied: false, applies: () => true, run: async () => ({ status: 'ran', reason: '', findings: [], evidence: {} }) });
const checks = () => [...real.filter((c) => c.modes.includes('release')).map((c) => (c.id === 'live-isolation' ? c : stub(c))), stub({ id: 'agent-review', title: 'stub', modes: ['deep', 'release'], requiredIn: ['deep'], phase: 0 })];
const A = 'session=AAAA-secret-cookie-of-account-a-1111';
const B = 'session=BBBB-secret-cookie-of-account-b-2222';
const ENV = { VSG_ACCOUNT_A_COOKIE: A, VSG_ACCOUNT_B_COOKIE: B };
const REC = { id: 'inv_a1', customer: 'Maria Gonzalez', email: 'maria.gonzalez@example.test', iban: 'NL91ABNA0417164300', amount: 184250 };
const OWN_B = { id: 'inv_b1', customer: 'Bram de Vries', email: 'bram.devries@example.test' };
const ITEM = '/api/invoices/inv_a1';
const OWN = '/api/own';
let counter = 0;
const dir = () => { const d = path.join(work, `d${counter++}`); fs.mkdirSync(d); return d; };

const J = (s, v) => ({ s, type: 'application/json', body: JSON.stringify(v) });
const H = (s, body, headers = {}) => ({ s, type: 'text/html', body, headers });
const NF = J(404, { error: 'not found' });
const NO = J(401, { error: 'sign in' });
const LOGIN = H(200, '<!doctype html><html><body><form>Email <input> Password <input type=password></form></body></html>');
const page = (inner) => `<!doctype html><html><head><title>Invoice</title></head><body><nav>Signed in</nav>${inner}</body></html>`;
/** A route: what A, B and a visitor get. */
const by = (a, b = NF, anon = NO) => (who) => ({ A: a, B: b, anon })[who];

/**
 * routes: { path: (who, n) => answer }, n counting the requests of that account. /api/me says who is signed in and /api/own is
 * account B's own item, unless the routes say otherwise. `dead(who, n)` says an account's sign-in no longer works.
 */
async function serve(routes, { dead = () => false } = {}) {
  const hits = [];
  const seen = { A: 0, B: 0, anon: 0 };
  const server = http.createServer((req, res) => {
    let who = req.headers.cookie === A ? 'A' : req.headers.cookie === B ? 'B' : 'anon';
    hits.push(`${who} ${req.url}`);
    if (who !== 'anon' && dead(who, ++seen[who])) who = 'anon';
    const p = req.url.split('?')[0];
    const route = routes[p] ?? (p === '/api/me' ? (w) => (w === 'anon' ? NO : J(200, { user: w })) : p === OWN ? by(NF, J(200, OWN_B)) : routes.other);
    const a = route ? route(who, seen[who]) : NF;
    res.writeHead(a.s, { 'content-type': a.type, ...a.headers });
    res.end(a.body);
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  return { origin: `http://127.0.0.1:${server.address().port}`, hits, close: () => new Promise((r) => { server.closeAllConnections(); server.close(r); }) };
}

function makeRepo(live) {
  const repo = dir();
  fs.writeFileSync(path.join(repo, 'package.json'), JSON.stringify({ name: 'probe', version: '1.0.0' }));
  fs.writeFileSync(path.join(repo, 'vsg.live.json'), JSON.stringify(live));
  return repo;
}
const LIVE = (resources = [ITEM], extra = {}) => ({ sessionCheck: '/api/me', own: { B: OWN }, resources: resources.map((url) => ({ url })), ...extra });

/** Time that passes only when the session waits for its next request, so that the tests do not sit out the 2 a second pace. */
const fastClock = () => { let t = Date.now(); return { now: () => t, sleep: async (ms) => { t += ms; } }; };

async function run(app, repo, { env = ENV, compare = null, command = 'url', home = dir(), clock = fastClock() } = {}) {
  fs.writeFileSync(path.join(home, 'targets.json'), JSON.stringify({ targets: [{ product: 'probe', origins: [app.origin], environment: 'local' }] }));
  const out = path.join(dir(), 'out');
  const text = [];
  const argv = command === 'release' || compare ? ['release', repo, '--url', app.origin, '--active', '--out', out, ...(compare ? ['--compare', compare] : [])] : ['url', app.origin, '--active', '--repo', repo, '--out', out];
  const clean = Object.fromEntries(Object.entries(process.env).filter(([k]) => !/^VSG_(ACCOUNT|SUPABASE|OFFLINE)/.test(k)));
  const code = await main(argv, { stdout: (l) => text.push(l), stderr: (l) => text.push(l), cwd: work, env: { ...clean, VSG_HOME: home, ...env }, checks: checks(), clock });
  const doc = fs.existsSync(path.join(out, 'findings.json')) ? JSON.parse(fs.readFileSync(path.join(out, 'findings.json'), 'utf8')) : null;
  const flat = text.join('\n').replace(/\s+/g, ' ');
  return { code, text: text.join('\n'), flat, doc, out, report: () => fs.readFileSync(path.join(out, 'report-details.md'), 'utf8'), cov: () => doc.checks.find((c) => c.id === 'live-isolation'),
    rules: () => [...new Set(doc.findings.filter((f) => f.blocking).map((f) => f.sources[0].ruleId))].sort(),
    said: () => doc.findings.filter((f) => f.check === 'live-isolation').map((f) => f.description).join(' | '),
    rows: () => doc.activeTests.addresses.resources };
}

/** Starts the app, runs the test once and stops the app. */
async function once(routes, { live = LIVE(), ...options } = {}) {
  const app = await serve(routes, options);
  try { return { ...await run(app, makeRepo(live), options), hits: app.hits }; } finally { await app.close(); }
}
const PASS = 0;
const BLOCKED = 1;
const INCOMPLETE = 2;

test('an address that does not hold something of A\'s own is never a leak and never a pass', async () => {
  const cases = {
    'an empty list for both': [by(J(200, []), J(200, []), NO), /answer is empty/],
    'default settings for both': [by(J(200, { theme: 'system', lang: 'en', timezone: 'Europe/Amsterdam' }), J(200, { theme: 'system', lang: 'en', timezone: 'Europe/Amsterdam' })), /holding 1 of account A's 1|1 of account A/],
    'a page shell': [() => H(200, page('<div id="root">Loading your account 1.0</div>')), /made-up address|visitor who is not signed in got the same/],
    'a sign-in page for A and for visitors': [by(LOGIN, NF, LOGIN), /shown a sign-in page/],
  };
  for (const [name, [route, why]] of Object.entries(cases)) {
    const r = await once({ [ITEM]: route, ...(name === 'a page shell' ? { other: route } : {}) });
    assert.equal(r.code, INCOMPLETE, `${name}: ${r.text}`);
    assert.deepEqual(r.rules(), [], name);
    assert.match(r.said(), why, name);
  }
});

test('an own profile that shares default settings with account B\'s own profile is not a leak', async () => {
  const profile = (who, id, email) => J(200, { id, email, plan: 'starter-2026', locale: 'en-US-default', theme: 'system-default' });
  const r = await once({ [ITEM]: by(profile('A', 'usr_81f3a2', 'a.tester@example.test'), profile('B', 'usr_7c04de', 'b.tester@example.test')) });
  assert.equal(r.code, INCOMPLETE, r.text);
  assert.match(r.said(), /its own record of the same kind|not enough to say whether/);
  // the same two shared values with A's id still there is A's record
  const leak = await once({ [ITEM]: by(J(200, { id: 'usr_81f3a2', plan: 'starter-2026' }), J(200, { id: 'usr_81f3a2', plan: 'starter-2026', viewerId: 'usr_7c04de' })) });
  assert.equal(leak.code, BLOCKED, leak.text);
});

test('two of A\'s values anywhere in an answer are a leak, whatever the status, format or field names', async () => {
  const forms = {
    'other field names, 404': J(404, { hint: { who: REC.customer, mail: REC.email } }),
    'nested under debug, 403': J(403, { error: 'no', debug: { record: REC } }),
    'a web page, 500': H(500, page(`<p>${REC.email}</p><p>IBAN ${REC.iban}</p>`)),
    'CSV': { s: 200, type: 'text/csv', body: `name,mail\n"${REC.customer}",${REC.email}\n` },
    'plain text in a redirect': { s: 302, type: 'text/plain', body: `${REC.customer} <${REC.email}>`, headers: { location: '/login' } },
    'JSON escapes': { s: 200, type: 'application/json', body: `{"a":"maria.gonzalez\\u0040example.test","b":"${REC.iban}"}` },
  };
  for (const [name, answer] of Object.entries(forms)) {
    const r = await once({ [ITEM]: by(J(200, REC), answer) });
    assert.equal(r.code, BLOCKED, `${name}: ${r.text}`);
    assert.deepEqual(r.rules(), ['live-cross-account-read'], name);
  }
  // A's answer as a web page or CSV: its values are taken from the text
  const html = by(H(200, page(`<h1>Invoice inv_a1</h1><p>${REC.customer}</p><p>${REC.email}</p>`)), H(200, page(`<h1>Invoice inv_a1</h1><p>${REC.customer}</p><p>${REC.email}</p><p>extra</p>`)));
  assert.equal((await once({ [ITEM]: html })).code, BLOCKED);
});

test('exactly one of A\'s values is "could not verify"', async () => {
  const r = await once({ [ITEM]: by(J(200, REC), J(200, { note: `paid by ${REC.customer}` })) });
  assert.equal(r.code, INCOMPLETE, r.text);
  assert.match(r.said(), /holding 1 of account A's 4 distinctive value/);
  assert.deepEqual(r.rows().map((x) => x.accountBOutcome), ['could not verify']);
});

test('none of A\'s values is a refusal for any non-2xx answer, a redirect, an empty body, or other content', async () => {
  const refusals = {
    'large 404 with a nonce': H(404, page(`<script nonce="abc">x</script>${'<p>not found</p>'.repeat(300)}`)),
    400: J(400, { error: 'not yours' }), 422: J(422, {}), 500: J(500, { error: 'boom' }), 204: { s: 204, type: '', body: '' },
    'redirect home': { s: 302, type: 'text/plain', body: '', headers: { location: '/' } },
    'data null': J(200, { data: null, error: null }), 'null': { s: 200, type: 'application/json', body: 'null' }, 'own list': J(200, { items: [] }),
    'a heading naming the asked id': H(200, page('<h1>Invoice inv_a1</h1><p>was not found</p>')),
  };
  for (const [name, answer] of Object.entries(refusals)) {
    const r = await once({ [ITEM]: by(J(200, REC), answer) });
    assert.equal(r.code, PASS, `${name}: ${r.text}`);
  }
  // too little that is distinctive: a successful answer can then not be judged
  const thin = await once({ [ITEM]: by(J(200, { note: 'private-4711' }), J(200, { note: 'something else' })) });
  assert.equal(thin.code, INCOMPLETE, thin.text);
  assert.match(thin.said(), /too little that is distinctive/);
});

test('the same bytes are a leak under any status, when something in A\'s answer names A', async () => {
  const record = { who: 'Maria Gonzalez', town: 'Rotterdam' };
  for (const status of [200, 302, 403, 404, 500]) {
    const r = await once({ [ITEM]: by(J(200, record), J(status, record)) });
    assert.equal(r.code, BLOCKED, `${status}: ${r.text}`);
  }
  // nothing in it names anyone: the very same bytes are still not a pass
  const plain = { town: 'Rotterdam', state: 'awaiting-payment', due: '2027-01-15' };
  const r = await once({ [ITEM]: by(J(200, plain), J(200, plain)) });
  assert.equal(r.code, INCOMPLETE, r.text);
  assert.deepEqual(r.rules(), []);
});

test('429 and 503 answer nothing, so they are not a refusal', async () => {
  for (const status of [429, 503]) {
    const r = await once({ [ITEM]: by(J(200, REC), J(status, { error: 'later' })) });
    assert.equal(r.code, INCOMPLETE, r.text);
    assert.match(r.said(), new RegExp(`HTTP ${status}`));
  }
});

test('refusals count only when account B has read something of its own', async () => {
  const route = { [ITEM]: by(J(200, REC)) };
  assert.equal((await once(route)).code, PASS);
  const cases = {
    'no own address': [route, LIVE([ITEM], { own: {} }), /there is no "own" address/],
    'B is refused its own item too': [{ ...route, [OWN]: by(NF, J(403, {})) }, LIVE(), /answered HTTP 403/],
    'the own address holds nothing': [{ ...route, [OWN]: by(NF, J(200, [])) }, LIVE(), /holds nothing that identifies account B/],
    'the own address is the sessionCheck': [route, LIVE([ITEM], { own: { B: '/api/me' } }), /is the sessionCheck address/],
  };
  for (const [name, [routes, live, why]] of Object.entries(cases)) {
    const r = await once(routes, { live });
    assert.equal(r.code, INCOMPLETE, `${name}: ${r.text}`);
    assert.match(r.flat, /account B was refused everywhere; VSG cannot tell an owner check from a blocked account/, name);
    assert.match(r.cov().reason, why, name);
    assert.deepEqual(r.cov().subjects.map((s) => s.state), ['unverified'], `${name}: never "safe", so never reported as fixed`);
  }
  // an "own" address that a visitor reads B's record at is a leak of its own
  const open = await once({ ...route, [OWN]: () => J(200, OWN_B) });
  assert.equal(open.code, BLOCKED, open.text);
  assert.match(open.said(), /shows account B's records to a visitor/);
  // without a sessionCheck, the own address is the proof that B's sign-in works
  assert.equal((await once(route, { live: LIVE([ITEM], { sessionCheck: undefined }) })).code, PASS);
});

test('suspending account B between two runs does not turn a leak into "Fixed"', async () => {
  let suspended = false;
  const app = await serve({ [ITEM]: (w) => (w === 'A' ? J(200, REC) : w === 'anon' ? NO : suspended ? J(403, {}) : J(200, REC)), [OWN]: (w) => (w !== 'B' ? NF : suspended ? J(403, {}) : J(200, OWN_B)) });
  try {
    const repo = makeRepo(LIVE());
    const first = await run(app, repo, { command: 'release' });
    assert.equal(first.code, BLOCKED, first.text);
    suspended = true;
    const second = await run(app, repo, { compare: first.out });
    assert.equal(second.code, INCOMPLETE, second.text);
    assert.deepEqual(second.doc.comparison.items.filter((i) => i.previous).map((i) => i.state), ['cannot_verify']);
  } finally { await app.close(); }
});

test('a sign-in that fails a recheck takes the leaks since the last good check with it', async () => {
  // account B is given A's record, then its sign-in is gone when the run checks again at the end
  const r = await once({ [ITEM]: by(J(200, REC), J(200, REC)) }, { dead: (w, n) => w === 'B' && n > 4 });
  assert.equal(r.code, INCOMPLETE, r.text);
  assert.deepEqual(r.rules(), []);
  assert.match(r.said(), /held account A's data, but later the site answered account B's check with HTTP 401 instead of the data/);
});

test('account A\'s sign-in is checked again too, and so is B\'s own address', async () => {
  const items = [ITEM, '/api/invoices/inv_a2'];
  const routes = { [ITEM]: by(J(200, REC)), '/api/invoices/inv_a2': by(J(200, REC)) };
  // A: the check and the two items, then gone
  const a = await once(routes, { live: LIVE(items), dead: (w, n) => w === 'A' && n > 3 });
  assert.match(a.cov().reason, /instead of the data/, a.text);
  // B stays signed in for the sessionCheck address but loses its own item: the session check alone would not notice
  let asked = 0;
  const b = await once({ ...routes, [OWN]: (w) => (w === 'B' ? (++asked > 1 ? J(403, {}) : J(200, OWN_B)) : NF) }, { live: LIVE(items) });
  assert.equal(b.code, INCOMPLETE, b.text);
  assert.match(b.cov().reason, /instead of the data/);
});

test('the sign-ins are checked again after five refusals in a row, so later addresses are not lost with them', async () => {
  const items = Array.from({ length: 8 }, (_, i) => `/api/invoices/inv_${100 + i}`);
  const item = (w, p) => (w === 'A' ? J(200, { id: p, owner: `owner-of-${p}`, ref: `ref-${p}` }) : NF);
  // B: check, own, control, five items, the recheck (2), three items; then gone at the last recheck
  const r = await once(Object.fromEntries(items.map((p, i) => [p, (w) => item(w, 100 + i)])), { live: LIVE(items), dead: (w, n) => w === 'B' && n > 13 });
  assert.equal(r.code, INCOMPLETE, r.text);
  assert.deepEqual(r.rows().map((x) => x.accountBOutcome), [...Array(5).fill('refused'), ...Array(3).fill('could not verify')]);
});

test('a sign-in redirect is recognized by where it goes and by the page it leads to', async () => {
  const to = (location) => ({ s: 302, type: 'text/plain', body: '', headers: { location } });
  const app = await serve({ '/a': () => to('/inloggen?next=1'), '/b': () => to('/'), '/c': () => to('https://login.example.test/x'), '/d': () => to('https://tenant.eu.auth0.com/authorize'), '/e': () => to('/signup'), '/f': () => to('/authors/list'), '/g': () => to('https://www.example.test/') });
  try {
    const s = createSession({ origin: app.origin, url: `${app.origin}/`, rps: 2, active: { accounts: {} } });
    await s.active.unlock(null);
    const flags = [];
    for (const p of ['/a', '/b', '/c', '/d', '/e', '/f', '/g']) flags.push((await s.active.request({ who: 'anon', path: p })).signIn);
    // "login." as the first name of an unknown domain is not a sign-in service
    assert.deepEqual(flags, [true, true, false, true, true, false, false]);
  } finally { await app.close(); }
  // a path that gives nothing away, leading to a page with a password box
  const r = await once({ [ITEM]: by(to('/toegang'), NF), '/toegang': () => LOGIN });
  assert.match(r.said(), /sent to a sign-in page/, r.text);
});

test('a "could not verify" checked by hand is recorded in vsg.accept.json, shown, and expires', async () => {
  const app = await serve({ [ITEM]: by(J(200, REC), J(200, { note: REC.customer })) });
  try {
    const repo = makeRepo(LIVE());
    const first = await run(app, repo);
    assert.equal(first.code, INCOMPLETE, first.text);
    const item = first.doc.findings.find((f) => f.check === 'live-isolation');
    assert.ok(item.fix.includes(`"fingerprint": "${item.fingerprint}"`), item.fix);
    const day = (offset) => new Date(Date.now() + offset * 86_400_000).toISOString().slice(0, 10);
    const accept = (approvedAt, expires) => fs.writeFileSync(path.join(repo, 'vsg.accept.json'), JSON.stringify([{ fingerprint: item.fingerprint, reason: 'only the name, which is on the invoice B also receives', approvedBy: 'sam', approvedAt, expires }]));
    accept(day(0), day(30));
    const after = await run(app, repo);
    assert.equal(after.code, PASS, after.text);
    for (const text of [after.flat, after.report().replace(/\\/g, '')]) assert.match(text, /checked by hand by sam on \d{4}-\d\d-\d\d, until/);
    assert.equal(after.rows()[0].acceptedByHand.by, 'sam');
    assert.deepEqual(after.cov().subjects.map((s) => s.state), ['unverified'], 'accepted is not "safe"');
    accept(day(-60), day(-1));
    assert.equal((await run(app, repo)).code, INCOMPLETE, 'expired');
  } finally { await app.close(); }
});

test('the hand check of an address never covers a leak there', async () => {
  let leaking = false;
  const app = await serve({ [ITEM]: (w) => (w === 'A' ? J(200, REC) : w === 'anon' ? NO : J(200, leaking ? REC : { note: REC.customer })) });
  try {
    const repo = makeRepo(LIVE());
    const first = await run(app, repo);
    const { fingerprint } = first.doc.findings.find((f) => f.check === 'live-isolation');
    const today = new Date().toISOString().slice(0, 10);
    fs.writeFileSync(path.join(repo, 'vsg.accept.json'), JSON.stringify([{ fingerprint, reason: 'checked', approvedBy: 'sam', approvedAt: today, expires: today }]));
    leaking = true;
    const second = await run(app, repo);
    assert.equal(second.code, BLOCKED, second.text);
    assert.deepEqual(second.rules(), ['live-cross-account-read']);
  } finally { await app.close(); }
});

test('"stopped being signed in" is said only when that happened', async () => {
  const items = Array.from({ length: 4 }, (_, i) => `/api/invoices/inv_${100 + i}`);
  const routes = Object.fromEntries(items.map((p, i) => [p, by(J(200, { id: p, owner: `owner-of-${100 + i}`, ref: `ref-${100 + i}` }))]));
  let n = 0;
  const busy = J(429, {});
  const limited = Object.fromEntries(['/api/me', OWN, ...items].map((p) => [p, (w) => (++n > 10 ? busy : p === '/api/me' ? (w === 'anon' ? NO : J(200, { user: w })) : p === OWN ? by(NF, J(200, OWN_B))(w) : routes[p](w))]));
  const r = await once(limited, { live: LIVE(items) });
  assert.equal(r.code, INCOMPLETE, r.text);
  assert.doesNotMatch(r.flat + r.report(), /instead of the data/);
  assert.match(r.flat, /slow down \(HTTP 429\)/);
  // the same words must not appear when the 500 request cap stops the run
  const check = real.find((c) => c.id === 'live-isolation');
  let asked = 0;
  const answers = { A: by(J(200, REC)) };
  const active = { hasAccount: () => true, sameAccounts: false, scrub: (t) => t,
    resources: { items: [ITEM, '/api/x'].map((p) => ({ path: p, subject: p, label: p })), skipped: [], notes: [], hidden: [], sessionCheck: { path: '/api/me', label: '/api/me' }, own: {} },
    request: async ({ who, path: p }) => {
      if (++asked > 7) throw Object.assign(new Error('Too many requests: this run reached its limit of 500, so this one was not sent.'), { kind: 'cap' });
      const a = p === '/api/me' ? (who === 'anon' ? NO : J(200, {})) : p === ITEM ? answers.A(who) : NF;
      return { status: a.s, type: a.type, length: a.body.length, truncated: false, hash: `${who}${p}`, record: recordOf(Buffer.from(a.body), p), signIn: false, signInForm: false, to: null };
    } };
  const res = await check.run({ live: { active, origin: 'http://127.0.0.1:9', used: 500 }, flags: {}, repo: work, makeFinding: () => ({ fingerprint: '0' }) });
  assert.doesNotMatch(res.reason, /stopped being signed in|\.\./);
  assert.match(res.reason, /did not run \(Too many requests/);
});

test('next steps name a command that takes --compare, and "could not verify" never promises "fixed"', async () => {
  const result = { findings: [{ blocking: true, check: 'live-isolation', title: 't' }], outputs: { dir: 'D' }, coverage: [] };
  assert.match(nextAction(result, 'url', (out) => `vsg url https://a.test --active --compare ${out}`), /run this command:\n {2}vsg url https:\/\/a\.test --active --compare D$/);
  assert.match(nextAction(result, 'release'), /same command again with --compare D/);
  const r = await once({ [ITEM]: by(J(200, REC), J(200, { note: REC.customer })), '/api/invoices/inv_a2': by(J(200, REC), J(200, REC)) }, { live: LIVE([ITEM, '/api/invoices/inv_a2']) });
  const unsure = r.doc.findings.find((f) => f.unverified);
  assert.doesNotMatch(unsure.verify, /should be listed as fixed|--compare/);
  assert.match(r.doc.findings.find((f) => f.blocking).verify, /: vsg url http:\/\/127\.0\.0\.1:\d+ --repo \S.* --active --compare /);
  assert.doesNotMatch(r.report(), /same command again with --compare/);
});

test('no internal words or doubled full stops in the lines a builder reads', async () => {
  const r = await once({ [ITEM]: by(J(200, REC), J(200, { note: REC.customer })) });
  const report = r.report().replace(/\\/g, '');
  // the progress lines ("Running <check>") are the same for every check and come from the pipeline
  const lines = [r.text.split('\n').filter((l) => !l.startsWith('Running ')).join(' ').replace(/\s+/g, ' '), report.slice(report.indexOf('## Active tests'), report.indexOf('## Other findings'))];
  for (const text of lines) assert.doesNotMatch(text, /degraded|live-isolation|[a-z)"]\.\.(\s|$)/);
  assert.match(r.flat, /Reduced coverage: the cross-account test \(required\)/);
  assert.match(r.flat, /Next: The cross-account test is not complete/);
});

test('a cut "Active tests" block says so, and the block is there when the test did not run', async () => {
  const items = Array.from({ length: 45 }, (_, i) => `/api/n/${i}`);
  const app = await serve({ other: by(J(200, REC)) });
  try {
    const r = await run(app, makeRepo(LIVE(items, { own: {} })));
    assert.match(r.flat, /Cut here: \d+ more line\(s\) are in the "Active tests" part of .*report\.md/);
  } finally { await app.close(); }
  const dead = await once({ [ITEM]: by(J(200, REC)) }, { dead: (w) => w === 'B' });
  assert.equal(dead.code, INCOMPLETE);
  assert.match(dead.flat, /Active tests: Cross-account test: not run\. The cross-account test did not run: the sign-in for account B is not working/);
  assert.match(dead.report(), /## Active tests[\s\S]*Cross-account test: not run/);
});

test('a listed address that was left out, or was not reached, keeps the run from passing', async () => {
  const r = await once({ [ITEM]: by(J(200, REC)) }, { live: LIVE([ITEM, '/api/logout']) });
  assert.equal(r.code, INCOMPLETE, r.text);
  assert.match(r.cov().reason, /1 address\(es\) did not run/);
});

test('what the made-up address also says is nobody\'s own, and a shell that differs by a counter is still a shell', async () => {
  let n = 0;
  const shell = () => J(200, { app: 'Lattice-Project-9000', support: 'help@example.test', hits: 1000 + ++n });
  const r = await once({ [ITEM]: (w) => (w === 'anon' ? NO : shell()), other: shell });
  assert.equal(r.code, INCOMPLETE, r.text);
  assert.match(r.said(), /made-up address|too little that is distinctive/);
});

test('an answer to account A that is a redirect or empty is never compared', async () => {
  for (const a of [{ s: 302, type: 'application/json', body: JSON.stringify(REC), headers: { location: '/login' } }, { s: 200, type: 'application/json', body: '' }]) {
    const r = await once({ [ITEM]: by(a, a) });
    assert.equal(r.code, INCOMPLETE, r.text);
    assert.deepEqual(r.rules(), []);
  }
});

test('a hidden query value that changed between two runs is not reported as fixed', async () => {
  let leaking = true;
  const app = await serve({ '/api/file': (w) => (w === 'A' ? J(200, REC) : w === 'anon' ? NO : leaking ? J(200, REC) : NF) });
  const doc = (n) => LIVE([`/api/file?doc=${String(n).repeat(30)}`]);
  try {
    const repo = makeRepo(doc(1));
    const home = dir();
    const first = await run(app, repo, { command: 'release', home });
    assert.equal(first.code, BLOCKED, first.text);
    leaking = false;
    fs.writeFileSync(path.join(repo, 'vsg.live.json'), JSON.stringify(doc(2)));
    const second = await run(app, repo, { compare: first.out, home });
    assert.deepEqual(second.doc.comparison.items.filter((i) => i.previous?.check === 'live-isolation').map((i) => i.state), ['cannot_verify'], second.text);
  } finally { await app.close(); }
});

test('what a visitor gets at a listed address is a leak, even byte for byte; the finding says how to take a public one off', async () => {
  const profile = J(200, { handle: 'maria', displayName: 'Maria Gonzalez', bio: 'Accountant in Rotterdam since 2011' });
  for (const route of [() => J(200, REC), () => profile, (w, n) => J(200, { ...REC, views: 9000 + n }), by(J(200, REC), NF, J(200, { ...REC, public: true }))]) {
    const r = await once({ [ITEM]: route });
    assert.equal(r.code, BLOCKED, r.text);
    assert.ok(r.rules().includes('live-anonymous-read'));
    assert.match(r.said(), /If this address is meant to be public, take it off the list\./);
  }
});

test('values that are also in account B\'s own data or at another address are not A\'s alone', async () => {
  const shared = { support: 'help@example-trading.test', issuer: 'Example Trading BV 2011' };
  const a = J(200, { ...REC, ...shared });
  const own = by(NF, J(200, { ...OWN_B, ...shared }));
  const r = await once({ [ITEM]: by(a, J(200, { error: 'not found', ...shared })), [OWN]: own });
  assert.equal(r.code, PASS, r.text);
  // an own address that shows A's record itself takes nothing away
  const leak = await once({ [ITEM]: by(a, a), [OWN]: by(NF, J(200, [OWN_B, { ...REC, ...shared }])) });
  assert.equal(leak.code, BLOCKED, leak.text);
  // two listed addresses, both open to visitors, do not excuse each other
  const two = await once({ [ITEM]: () => J(200, REC), '/api/invoices': () => J(200, [REC]) }, { live: LIVE([ITEM, '/api/invoices']) });
  assert.equal(two.code, BLOCKED, two.text);
  assert.equal(two.doc.findings.filter((f) => f.sources[0].ruleId === 'live-anonymous-read').length, 2);
});

test('the search ignores letter case and reads headers, base64 and data attributes', async () => {
  const attrs = H(200, page(`<main><div data-name="${REC.customer}" data-email="${REC.email}"></div></main>`));
  const forms = {
    'upper case': by(J(200, REC), J(200, { who: REC.customer.toUpperCase(), mail: REC.email.toUpperCase() })),
    'a Location header': by(J(200, REC), { s: 302, type: 'text/plain', body: '', headers: { location: `/x?n=${encodeURIComponent(REC.customer)}&m=${encodeURIComponent(REC.email)}` } }),
    'another header': by(J(200, REC), { ...NF, headers: { 'x-debug': `${REC.customer} ${REC.email}` } }),
    'URL encoding in the body': by(J(200, REC), J(200, { next: `/p?n=${encodeURIComponent(REC.customer)}&e=${encodeURIComponent(REC.email)}` })),
    base64: by(J(200, REC), J(200, { blob: Buffer.from(JSON.stringify(REC)).toString('base64') })),
    'attributes of A, another page for B': by(attrs, H(403, page(`<p>${REC.customer} ${REC.email}</p>`))),
  };
  for (const [name, route] of Object.entries(forms)) {
    const r = await once({ [ITEM]: route });
    assert.equal(r.code, BLOCKED, `${name}: ${r.text}`);
  }
});

test('a challenge page is neither data nor a refusal, and no cause is claimed', async () => {
  const wall = () => H(200, '<html><head><title>Just a moment...</title></head><body>Checking your browser 88f2a1c9</body></html>');
  for (const route of [wall, by(J(200, REC), wall())]) {
    const r = await once({ [ITEM]: route });
    assert.equal(r.code, INCOMPLETE, r.text);
    assert.match(r.said(), /challenge page/);
    assert.doesNotMatch(r.flat, /signed in during/);
  }
});

test('an edited or typed-in cross-account finding is never reported as fixed', async () => {
  let leaking = true;
  const app = await serve({ [ITEM]: (w) => (w === 'A' ? J(200, REC) : w === 'anon' ? NO : leaking ? J(200, REC) : NF) });
  try {
    const repo = makeRepo(LIVE());
    const home = dir(); // the seal is made with this machine's key, so both runs use one VSG home
    const first = await run(app, repo, { command: 'release', home });
    assert.equal(first.code, BLOCKED, first.text);
    leaking = false;
    const file = path.join(first.out, 'findings.json');
    const states = async () => (await run(app, repo, { compare: first.out, home })).doc.comparison.items.filter((i) => i.previous?.check === 'live-isolation').map((i) => i.state);
    assert.deepEqual(await states(), ['fixed']);
    const doc = JSON.parse(fs.readFileSync(file, 'utf8'));
    for (const f of doc.findings) f.title = `${f.title} (edited)`;
    fs.writeFileSync(file, JSON.stringify(doc));
    assert.deepEqual(await states(), ['cannot_verify']);
  } finally { await app.close(); }
});

test('what names A and what does not', () => {
  for (const v of ['2026-12-01', '2026-12-01T10:00:00Z', '01/12/2026', '12 March 2026', 'March 3rd, 2026', '1766487600000', '184250', '€1,234.50', '12.5%', 'USD 1500.00', 'EUR', 'true', 'awaiting-payment', 'overdue-30d', 'EUR-2026', 'plan_starter_2026',
    'en-US', 'Europe/Amsterdam', 'v1.2.0-beta', '2.14.3', '#1f6feb', '/avatars/default.png', 'https://cdn.example.com/v2/logo.png', 'Pending', 'In progress', 'Invoice Date', 'Amount Due', 'Rotterdam']) assert.equal(identifies(v), false, v);
  for (const v of ['maria@example.test', '+31 6 1234 5678', '(713) 555-0142', '550e8400-e29b-41d4-a716-446655440000', 'usr_81f3a2', 'NL91ABNA0417164300', 'DE00 1111 2222', 'NL91 ABNA 0417 1643 00', 'Maria Gonzalez', 'Bram de Vries', 'Example Trading BV',
    '12 Harbor Street', 'Keizersgracht 123', 'call about the water damage on friday', '/files/550e8400-e29b-41d4-a716-446655440000']) assert.equal(identifies(v), true, v);
});

test('ordinary shared values never make a leak; one value that names A plus one ordinary one does', async () => {
  const ordinary = { currency: 'EUR-2026', issued: '2026-12-01', total: 184250, status: 'awaiting-payment', tag: 'overdue-30d' };
  const a = J(200, { ...REC, ...ordinary });
  const shared = await once({ [ITEM]: by(a, J(200, [{ ...OWN_B, ...ordinary }])) });
  assert.equal(shared.code, INCOMPLETE, shared.text);
  assert.deepEqual(shared.rules(), []);
  const leak = await once({ [ITEM]: by(a, J(403, { who: REC.customer, issued: ordinary.issued })) });
  assert.equal(leak.code, BLOCKED, leak.text);
});

test('a long number counts as naming A when the builder\'s own addresses give it as A\'s id', async () => {
  const rec = J(200, { ownerRef: 40012345, issued: '2026-12-01' });
  const routes = { [ITEM]: by(rec, J(403, { ownerRef: 40012345, issued: '2026-12-01' })), '/api/users/40012345': by(J(200, REC)) };
  assert.equal((await once(routes)).code, INCOMPLETE);
  const known = await once(routes, { live: LIVE([ITEM, '/api/users/40012345']) });
  assert.equal(known.code, BLOCKED, known.text);
});

test('B\'s own list is recognized element by element, and a value anywhere in B\'s own data is not A\'s alone', async () => {
  const shared = { support: 'help@example-trading.test', issuer: 'Example Trading BV' };
  const list = J(200, [{ ...OWN_B, id: 'inv_b7', ...shared }, { ...OWN_B, ...shared }]);
  // the listed address answers B with B's own list
  const own = await once({ [ITEM]: by(J(200, { ...REC, ...shared }), list) });
  assert.equal(own.code, INCOMPLETE, own.text);
  assert.match(own.said(), /its own record of the same kind/);
  // and the same values in B's "own" address, deep in a list, are taken out before judging
  const r = await once({ [ITEM]: by(J(200, { ...REC, ...shared }), list), [OWN]: by(NF, list) });
  assert.equal(r.code, PASS, r.text);
});

test('what the site shows at an address that cannot exist is furniture, not A\'s data', async () => {
  const footer = '<div>Example Trading BV, help@example-trading.test</div>';
  const missing = H(404, page(`<main>Nothing here.</main>${footer}`));
  const r = await once({ [ITEM]: by(H(200, page(`<main><p>${REC.customer}</p><p>${REC.email}</p></main>${footer}`)), missing), other: () => missing });
  assert.equal(r.code, PASS, r.text);
  assert.equal(r.hits.filter((h) => h.includes('/vsg-control-')).length, 1, 'one made-up address a run');
});

test('values: request ids, timestamps and parts of the address are not A\'s values; whole words only', () => {
  const values = (body, address) => [...recordOf(Buffer.from(body), address).values().keys()].sort();
  assert.deepEqual(values(JSON.stringify({ requestId: 'req-123456', traceId: 't-99887766', timestamp: 1700000000, expiresAt: '2027-01-01', nonce: 'abcdefgh', id: 'inv_a1', ref: 'REF-2026', n: 12 }), ITEM), ['REF-2026']);
  const record = recordOf(Buffer.from('{"note":"Maria Gonzalez Holding, total 1842500"}'));
  assert.equal(record.has('Maria Gonzalez'), true);
  assert.equal(record.has('184250'), false);
  assert.equal(record.has('Maria Gonz'), false);
  // a masked identity is not another owner
  const mine = recordOf(Buffer.from('{"email":"a@example.test","name":"Maria Gonzalez"}'));
  assert.equal(anotherOwnersRecord(mine, recordOf(Buffer.from('{"email":"***@example.test","name":"Maria Gonzalez"}'))), false);
  assert.equal(anotherOwnersRecord(mine, recordOf(Buffer.from('{"email":"b@example.test","name":"Maria Gonzalez"}'))), true);
});

test('an "own" address on another origin, or one that changes something, stops the run with nothing sent', async () => {
  for (const own of [{ B: 'https://evil.example.test/x' }, { B: '/api/logout' }, 'x']) {
    const r = await once({}, { live: LIVE([ITEM], { own }) });
    assert.equal(r.code, 3, r.text);
    assert.equal(r.hits.length, 0);
  }
});

// ---- the sibling address: the same route with a made-up id, to tell its standard text from account A's data ----

/** Every invoice address goes to `handler(who, id)`; hits records them all. */
const invoices = (handler) => new Proxy({ other: null }, { has: () => true, get: (_, p) => (p === 'then' ? undefined : p === '/api/me' || p === OWN ? undefined : p.startsWith?.('/api/invoices/') ? (who) => handler(who, p.slice('/api/invoices/'.length)) : p === 'other' ? () => NF : undefined) });
const SUPPORT = { support: 'billing-help@example-trading.test', seller: 'Example Trading BV' };
const siblingsIn = (hits) => hits.filter((h) => /\/api\/invoices\/(?!inv_a1$)/.test(h));

test('sibling: the made-up id has the shape of the real one, and comes from the path first', () => {
  assert.match(siblingOf('/api/invoices/inv_81f3a2'), /^\/api\/invoices\/inv_\d\d[a-f]\d[a-f]\d$/);
  assert.match(siblingOf('/a/550e8400-e29b-41d4-a716-446655440000/pdf'), /^\/a\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\/pdf$/);
  assert.match(siblingOf('/api/doc?id=4200&v=1'), /^\/api\/doc\?id=4200&v=\d$/);
  assert.match(siblingOf('/api/doc?id=4200'), /^\/api\/doc\?id=\d{4}$/);
  assert.match(siblingOf('/u/1234567/notes/42'), /^\/u\/1234567\/notes\/\d\d$/);
  assert.match(siblingOf('/u/1234567/notes/42', '1234567'), /^\/u\/\d{7}\/notes\/42$/); // the id the list names
  assert.notEqual(siblingOf('/n/5'), '/n/5');
  for (const none of ['/api/me', '/api/v2/profile', '/api/list?sort=date']) assert.equal(siblingOf(none), null, none);
});

test('sibling: a route\'s own standard text is not reported as a leak, nor as safe, and what was sent is counted', async () => {
  const refusal = H(403, page(`<main>No access.</main><div>${SUPPORT.seller}, ${SUPPORT.support}</div>`));
  const r = await once(invoices((w, id) => (w === 'anon' ? NO : w === 'A' && id === 'inv_a1' ? J(200, { ...REC, ...SUPPORT }) : refusal)));
  assert.equal(r.code, INCOMPLETE, r.text);
  assert.deepEqual(r.rules(), []);
  assert.match(r.said(), /same details of account A whatever record is asked for \((?=[^)]*an email address)(?=[^)]*a name)[^)]*\)\. If they are your site's own standard text .*record that you checked by hand; if they belong to account A, it is a leak\./);
  for (const value of Object.values(SUPPORT)) assert.ok(!r.said().includes(value) && !r.flat.includes(value), 'the values are not printed');
  assert.match(r.flat, /record it \(docs\/live\.md, "What to do about INCOMPLETE"\)/);
  assert.match(r.doc.findings.find((f) => f.check === 'live-isolation').fix, /vsg\.accept\.json/);
  assert.equal(siblingsIn(r.hits).length, 1);
  assert.match(siblingsIn(r.hits)[0], /^B /, 'no visitor sibling when the visitor makes no finding');
  assert.match(r.flat, /Also sent: 1 sibling request\(s\)/);
});

test('sibling: the visitor is asked for one only when the visitor\'s answer would make a finding', async () => {
  const refusal = H(200, page(`<main>No access.</main><div>${SUPPORT.seller}, ${SUPPORT.support}</div>`));
  const r = await once(invoices((w, id) => (w === 'A' && id === 'inv_a1' ? J(200, { ...REC, ...SUPPORT }) : refusal)));
  assert.equal(r.code, INCOMPLETE, r.text);
  assert.deepEqual(siblingsIn(r.hits).map((h) => h.split(' ')[0]).sort(), ['B', 'anon']);
});

test('sibling: a made-up id that returns A\'s record is a finding of its own, and excuses nothing', async () => {
  for (const [name, other] of [['the whole record', REC], ['id and email masked', { ...REC, id: '***', email: '***' }]]) {
    const r = await once(invoices((w, id) => (w === 'anon' ? NO : J(200, id === 'inv_a1' ? REC : other))));
    assert.equal(r.code, BLOCKED, `${name}: ${r.text}`);
    assert.match(r.said(), /returns account A's record whatever id is asked/, name);
  }
  // the real address refuses, only the made-up id hands the record out
  const only = await once(invoices((w, id) => (w === 'anon' ? NO : w === 'A' || id !== 'inv_a1' ? J(200, REC) : NF)));
  assert.equal(only.code, BLOCKED, only.text);
  // and a plain refusal of the made-up id leaves a real leak as it is
  const real = await once(invoices((w, id) => (w === 'anon' ? NO : id === 'inv_a1' ? J(200, REC) : NF)));
  assert.equal(real.code, BLOCKED, real.text);
  assert.doesNotMatch(real.said(), /whatever id is asked/);
});

test('sibling: none for an address that looks like it changes something unless confirmed, none off the origin, none without room', async () => {
  const off = await serve({});
  try {
    const away = { s: 302, type: 'text/plain', body: '', headers: { location: `${off.origin}/x` } };
    await once(invoices((w, id) => (w === 'anon' ? NO : id === 'inv_a1' ? J(200, REC) : away)));
    assert.equal(off.hits.length, 0, 'a redirect off the origin is not followed');
  } finally { await off.close(); }
  const check = real.find((c) => c.id === 'live-isolation');
  for (const [name, used, confirmed, path, expected] of [['room', 10, false, '/api/invoices/inv_a1', 1], ['no room', 499, false, '/api/invoices/inv_a1', 0]]) {
    const asked = [];
    const active = { hasAccount: () => true, sameAccounts: false, scrub: (t) => t,
      resources: { items: [{ path, subject: path, label: path, confirmed }], skipped: [], notes: [], hidden: [], sessionCheck: { path: '/api/me', label: '/api/me' }, own: {} },
      request: async ({ who, path: p }) => {
        asked.push(p);
        const a = p === '/api/me' ? (who === 'anon' ? NO : J(200, {})) : p === path && who === 'A' ? J(200, REC) : NF;
        return { status: a.s, type: a.type, length: a.body.length, truncated: false, hash: `${who}${p}`, record: recordOf(Buffer.from(a.body), p), signIn: false, signInForm: false, challenge: false, to: null, fields: null };
      } };
    await check.run({ live: { active, origin: 'http://127.0.0.1:9', used }, flags: {}, repo: work, makeFinding: () => ({ fingerprint: '0' }) });
    assert.equal(asked.filter((p) => /^\/api\/invoices\/(?!inv_a1$)/.test(p)).length, expected, name);
  }
});

test('a finding that rests on names alone says what a shared company looks like', async () => {
  const rec = { company: 'Example Trading BV', issued: '2026-12-01', zone: 'Europe/Amsterdam' };
  const r = await once({ [ITEM]: by(J(200, rec), J(200, { company: rec.company, issued: rec.issued })) });
  assert.equal(r.code, BLOCKED, r.text);
  assert.match(r.said(), /belong to the same company or team, shared details will look like a leak/);
  const other = await once({ [ITEM]: by(J(200, REC), J(200, REC)) });
  assert.doesNotMatch(other.said(), /same company or team/);
});

test('sibling: it can lower a finding, never clear it', async () => {
  // the id is ignored and only A's name and account number come back, for any id
  const part = page(`<p>${REC.customer}</p><p>${REC.iban}</p>`);
  const hole = await once(invoices((w, id) => (w === 'anon' ? NO : w === 'A' && id === 'inv_a1' ? H(200, page(`<p>${REC.customer}</p><p>${REC.email}</p><p>${REC.iban}</p>`)) : H(200, part))));
  assert.equal(hole.code, INCOMPLETE, hole.text);
  assert.match(hole.said(), /whatever record is asked for/);
  assert.ok(!hole.said().includes(REC.iban) && !hole.said().includes(REC.customer));
  // the same text at the site's made-up address is standard text for another reason, and clears
  const refusal = H(403, page(`<main>No access.</main><div>${SUPPORT.seller}, ${SUPPORT.support}</div>`));
  const routes = invoices((w, id) => (w === 'anon' ? NO : w === 'A' && id === 'inv_a1' ? J(200, { ...REC, ...SUPPORT }) : refusal));
  const everywhere = new Proxy(routes, { get: (t, p) => (p === 'then' || p === '/api/me' || p === OWN ? undefined : p.startsWith?.('/vsg-control-') ? () => refusal : t[p]) });
  const cleared = await once(everywhere);
  assert.equal(cleared.code, PASS, cleared.text);
});

test('pace: without a clock of its own a run sends no more than 2 requests a second', async () => {
  const started = Date.now();
  const r = await once({ [ITEM]: by(J(200, REC)) }, { clock: null });
  assert.ok(r.hits.length >= 6, r.hits.join(', '));
  assert.ok(Date.now() - started >= (r.hits.length - 1) * 500 - 50, `${r.hits.length} requests in ${Date.now() - started} ms`);
});

test('a retest with one address fixed and one checked by hand passes and says both', async () => {
  const OTHER = '/api/invoices/inv_a2';
  const REC2 = { id: 'inv_a2', customer: 'Noor Haddad', email: 'noor.haddad@example.test', iban: 'DE89370400440532013000', amount: 99100 };
  let repaired = false;
  const app = await serve({
    [ITEM]: (w) => (w === 'A' ? J(200, REC) : w === 'anon' ? NO : repaired ? NF : J(200, REC)),
    [OTHER]: (w) => (w === 'A' ? J(200, REC2) : w === 'anon' ? NO : J(200, repaired ? { note: REC2.customer } : REC2)),
  });
  try {
    const repo = makeRepo(LIVE([ITEM, OTHER]));
    const home = dir();
    const first = await run(app, repo, { home, command: 'release' });
    assert.equal(first.code, BLOCKED, first.text);
    repaired = true;
    const second = await run(app, repo, { home, compare: first.out });
    assert.equal(second.code, INCOMPLETE, second.text);
    const item = second.doc.findings.find((f) => f.check === 'live-isolation' && f.unverified);
    const today = new Date().toISOString().slice(0, 10);
    fs.writeFileSync(path.join(repo, 'vsg.accept.json'), JSON.stringify([{ fingerprint: item.fingerprint, reason: 'only the name, which B also sees on the invoice', approvedBy: 'Sam Rivera', approvedAt: today, expires: today }]));
    const third = await run(app, repo, { home, compare: first.out });
    assert.equal(third.code, PASS, third.text);
    assert.match(third.text.replace(/\s+/g, ' '), /PASS: passed the \d+ Launch checks that ran Since the earlier run: 1 fixed, 1 checked by hand by Sam Rivera\./);
    assert.deepEqual(third.doc.comparison.items.filter((i) => i.previous?.wasBlocking).map((i) => i.state).sort(), ['accepted', 'fixed']);
  } finally { await app.close(); }
});
