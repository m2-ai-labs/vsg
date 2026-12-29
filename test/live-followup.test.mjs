// The follow-up review of the live layer (N1, N4, N5, N8, N11). Every server is on 127.0.0.1; a site elsewhere is an injected fetch and
// resolver that answer from such a server.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { showsRecordOf } from '../src/checks/live-isolation/shows.mjs';
import { main } from '../src/cli/index.mjs';
import { discoverChecks } from '../src/core/checks.mjs';
import { recordOf } from '../src/live/record.mjs';
import { looksLikeItChangesSomething } from '../src/live/refused.mjs';
import { isSignInService } from '../src/live/session.mjs';
import { makeJwt } from './fixtures/live-app/server.mjs';
import { rm, tmp } from './helpers/index.mjs';

const PASS = 0;
const BLOCKED = 1;
const INCOMPLETE = 2;
let work;
let real;
let counter = 0;
before(async () => { work = tmp('vsg-followup-'); real = await discoverChecks(); });
after(() => rm(work));
const dir = () => { const d = path.join(work, `d${counter++}`); fs.mkdirSync(d); return d; };

const ACTIVE = ['live-basic', 'live-isolation', 'live-supabase-exposure'];
const stub = (c) => ({ ...c, requiredIfApplied: false, applies: () => true, run: async () => ({ status: 'ran', reason: '', findings: [], evidence: {} }) });
const checks = () => [...real.filter((c) => c.modes.includes('release')).map((c) => (ACTIVE.includes(c.id) ? c : stub(c))), stub({ id: 'agent-review', title: 'stub', modes: ['deep', 'release'], requiredIn: ['deep'], phase: 0 })];

const COOKIE = { A: 'session=AAAA-followup-cookie-of-account-a', B: 'session=BBBB-followup-cookie-of-account-b' };
const REC_A = { id: 'inv_a81f3c92', customer: 'Maria Gonzalez', email: 'maria.gonzalez@example.test', amount: 184250, note: 'Deliver the oak cabinets to the rear entrance before noon' };
const REC_B = { id: 'inv_b5520e17', customer: 'Bram de Vries', email: 'bram.devries@example.test', amount: 31290, note: 'Replace the cracked skylight pane on the north side' };
const ITEM = `/api/invoices/${REC_A.id}`;
const fastClock = () => { let t = Date.now(); return { now: () => t, sleep: async (ms) => { t += ms; } }; };

/** handler(who, path, send) answers; /api/me and the home page are built in. */
async function app(handler) {
  const hits = [];
  const server = http.createServer((req, res) => {
    const who = req.headers.cookie === COOKIE.A ? 'A' : req.headers.cookie === COOKIE.B ? 'B' : 'anon';
    hits.push({ method: req.method, url: req.url, who });
    const send = (status, body, headers = {}) => {
      const text = typeof body === 'string' ? body : JSON.stringify(body);
      res.writeHead(status, { 'content-type': typeof body === 'string' ? 'text/html' : 'application/json', ...headers });
      res.end(text);
    };
    const p = req.url.split('?')[0];
    if (handler(who, p, send, req) !== undefined) return;
    if (p === '/') return send(200, '<!doctype html><html><body>Shop</body></html>');
    if (p === '/api/me') return who === 'anon' ? send(401, {}) : send(200, { id: `usr-${who}-000111`, email: who === 'A' ? REC_A.email : REC_B.email });
    return send(404, { error: 'not found' });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  return { origin: `http://127.0.0.1:${server.address().port}`, hits, close: () => new Promise((r) => { server.closeAllConnections(); server.close(r); }) };
}

async function vsg(origin, { own, resources = [ITEM], files = {}, targets = {}, home = dir(), compare = null, active = true, net = {} } = {}) {
  const repo = dir();
  const all = { 'package.json': '{"name":"x","version":"1.0.0"}', 'vsg.live.json': JSON.stringify({ sessionCheck: '/api/me', ...(own ? { own: { B: own } } : {}), resources: resources.map((url) => ({ url })) }), ...files };
  for (const [name, text] of Object.entries(all)) { fs.mkdirSync(path.dirname(path.join(repo, name)), { recursive: true }); fs.writeFileSync(path.join(repo, name), text); }
  if (targets !== null) fs.writeFileSync(path.join(home, 'targets.json'), JSON.stringify({ targets: [{ product: 'p', origins: [origin], environment: 'local', ...targets }] }));
  const out = path.join(dir(), 'out');
  const text = [];
  const argv = compare ? ['release', repo, '--url', origin, ...(active ? ['--active'] : []), '--out', out, '--compare', compare] : ['url', origin, ...(active ? ['--active'] : []), '--repo', repo, '--out', out];
  const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => !/^VSG_/.test(k)));
  const code = await main(argv, { stdout: (l) => text.push(l), stderr: (l) => text.push(l), cwd: work, env: { ...env, VSG_HOME: home, VSG_ACCOUNT_A_COOKIE: COOKIE.A, VSG_ACCOUNT_B_COOKIE: COOKIE.B }, checks: checks(), clock: fastClock(), ...net });
  const doc = fs.existsSync(path.join(out, 'findings.json')) ? JSON.parse(fs.readFileSync(path.join(out, 'findings.json'), 'utf8')) : null;
  return { code, out, doc, home, text: text.join('\n'), lines: text.join('\n').split('\n').filter((l) => !l.startsWith('Running ')) };
}

const guarded = (who, p, send) => (p === ITEM ? (who === 'A' ? send(200, REC_A) : send(who === 'B' ? 403 : 401, {})) ?? true : undefined);
/** An app whose listed record is protected and whose `own` address answers as `own(who)` says. */
async function withOwn(own, options = {}) {
  const site = await app((who, p, send) => {
    if (p !== '/mine') return guarded(who, p, send);
    const [status, body] = own(who);
    send(status, body);
    return true;
  });
  try { return { ...await vsg(site.origin, { own: '/mine', ...options }), hits: site.hits }; } finally { await site.close(); }
}
const signedIn = (body) => (who) => (who === 'anon' ? [401, {}] : [200, body(who)]);
const page = (inner) => `<!doctype html><html><body><nav>Menu</nav><main>${inner}</main><footer>support@shop.test</footer></body></html>`;
const rows = (list) => page(`<table><tr><th>Id</th><th>Who</th></tr>${list.map((r) => `<tr><td>${r.id}</td><td>${r.customer}</td><td>${r.email}</td></tr>`).join('')}</table>`);
const cards = (list) => page(list.map((r) => `<div class="card"><p>${r.email}</p><p>${r.note}</p></div>`).join(''));
const both = [REC_A, REC_B];

test('B\'s own address that lists everyone\'s records is a leak, in every shape', async () => {
  const shapes = {
    list: () => both,
    nested: () => ({ data: { workspace: { sections: [{ kind: 'billing', invoices: both }] } } }),
    paginated: () => ({ page: 1, next: null, items: both.map(({ id, note }) => ({ id, note })) }),
    'one record of A with a part': () => ({ items: [{ email: REC_A.email, lines: [{ text: REC_A.note }] }, REC_B] }),
    table: () => rows(both),
    cards: () => cards(both),
    csv: () => both.map((r) => `${r.id},${r.customer},${r.amount}`).join('\n'),
    'every value of A, no id of A in one record': () => Object.values(REC_A).map((v) => ({ v })),
  };
  for (const [name, body] of Object.entries(shapes)) {
    const r = await withOwn(signedIn(body));
    assert.equal(r.code, BLOCKED, `${name}: ${r.text}`);
    assert.match(r.text, /own shows account A's records/, name);
    assert.match(r.doc.findings.find((f) => f.blocking).fix, /Use two accounts that have nothing to do with each other\./, name);
  }
});

test('a correct app: B\'s own address lists only B\'s records, or names A only by email', async () => {
  const shapes = {
    paginated: () => ({ page: 1, seller: { name: 'Brindle Joinery', email: 'billing@brindle.test' }, items: [REC_B] }),
    table: () => rows([REC_B]),
    cards: () => cards([REC_B, { ...REC_B, id: 'inv_b0009999' }]),
    'invited by A': () => ({ ...REC_B, invitedBy: REC_A.email }),
    csv: () => `${REC_B.id},${REC_B.customer},${REC_B.email}`,
  };
  for (const [name, body] of Object.entries(shapes)) {
    const r = await withOwn(signedIn(body));
    assert.equal(r.code, PASS, `${name}: ${r.text}`);
  }
});

test('records that say of nobody whose they are and hold A\'s details are "could not verify"', async () => {
  const r = await withOwn(signedIn(() => both.map(({ customer, note }) => ({ customer, note }))));
  assert.equal(r.code, INCOMPLETE, r.text);
  assert.match(r.text, /Could not verify \(\d+\):\n(?: {2}.*\n)*? {2}Who can read GET \/mine/);
});

test('an "own" address a visitor reads records at is a leak, whoever they belong to', async () => {
  for (const [whose, record] of [['A', REC_A], ['B', REC_B]]) {
    const r = await withOwn((who) => [200, who === 'anon' || whose === 'A' ? [record] : REC_B]);
    assert.equal(r.code, BLOCKED, r.text);
    assert.match(r.text, new RegExp(`account ${whose}'s records`));
    assert.ok(r.doc.findings.some((f) => f.sources[0].ruleId === 'live-anonymous-read'), r.text);
  }
});

test('showsRecordOf: an id or email alone is not a record', () => {
  const owner = { values: new Map([[REC_A.email, { identifying: true }], [REC_A.note, { identifying: true }]]), ids: new Set([REC_A.email]) };
  assert.equal(showsRecordOf(recordOf(Buffer.from(JSON.stringify({ invitedBy: REC_A.email }))), owner), null);
  assert.equal(showsRecordOf(recordOf(Buffer.from(JSON.stringify([{ invitedBy: REC_A.email }, { memo: REC_A.note }]))), owner), 'leak', 'every value of the record');
});

test('a redirect to a refused word is not requested, wherever the word stands', async () => {
  for (const to of ['/?logout=1', '/login?action=delete-account', '/auth/session?revoke=all', '/register?purge=1', '/login?do=%6C%6F%67%6F%75%74', '/login?do=%64elete&x=%E0', '/?a=sign+out']) {
    const site = await app((who, p, send) => {
      if (p === ITEM && who === 'B') { send(302, '', { location: to }); return true; }
      return guarded(who, p, send);
    });
    try {
      const r = await vsg(site.origin);
      assert.equal(r.code, INCOMPLETE, `${to}: ${r.text}`);
      assert.match(r.doc.findings.find((f) => f.check === 'live-isolation').description, /redirected to an address VSG will not request/);
      assert.ok(!site.hits.some((h) => h.url === to), to);
    } finally { await site.close(); }
  }
  assert.equal(looksLikeItChangesSomething('/login?next=%2Fdashboard&e=%E0'), false);
});

test('a sign-in service is known by its registered domain, or listed by the builder', () => {
  const yes = ['https://accounts.google.com/o/oauth2', 'https://login.microsoftonline.com/x', 'https://github.com/login/oauth', 'https://t.eu.auth0.com/authorize', 'https://a.okta.com/', 'https://x.clerk.accounts.dev/sign-in',
    'https://abcdefghij.supabase.co/auth/v1/authorize', 'https://p.auth.eu-west-1.amazoncognito.com/login', 'https://x.authkit.app/', 'https://api.workos.com/sso/authorize', 'https://api.stytch.com/v1/public/oauth'];
  const no = ['https://login.files.test/x', 'https://auth.files.test/x', 'https://id.files.test/', 'https://accounts.google.com.files.test/x', 'https://auth0.com.files.test/', 'https://notauth0.com/', 'http://accounts.google.com/x',
    'https://accounts.google.com:8443/x', 'https://github.com/someone/repo', 'https://abcdefghij.supabase.co/storage/v1/object/sign/x'];
  for (const u of yes) assert.equal(isSignInService(new URL(u)), true, u);
  for (const u of no) assert.equal(isSignInService(new URL(u)), false, u);
  assert.equal(isSignInService(new URL('https://login.files.test/x'), ['login.files.test']), true);
});

/** Leaks first, then answers as `later` says; returns the retest. */
async function retest(later, { targets = {} } = {}) {
  let fixed = false;
  const site = await app((who, p, send) => {
    if (p !== ITEM) return undefined;
    if (who === 'anon') send(401, {});
    else if (!fixed) send(200, REC_A);
    else later(who, send);
    return true;
  });
  try {
    const own = `/api/invoices/${REC_B.id}`;
    const serveOwn = { own, targets };
    const home = dir();
    const first = await vsg(site.origin, { ...serveOwn, home });
    assert.equal(first.code, BLOCKED, first.text);
    fixed = true;
    return await vsg(site.origin, { ...serveOwn, home, compare: first.out });
  } finally { await site.close(); }
}
const states = (r) => r.doc.comparison.items.filter((i) => i.previous?.check === 'live-isolation').map((i) => i.state);

test('"Fixed" needs account A\'s own record to be read in the same run', async () => {
  // no "own" proof here would hide the point, so B reads its own record through /api/me's identity
  const maintenance = (who, send) => (who === 'A' ? send(200, page('<p>We are upgrading the billing system today. Please come back shortly.</p><p>Ask support@shop.test</p>')) : send(403, {}));
  const app404 = (who, send) => (who === 'A' ? send(404, {}) : send(403, {}));
  for (const later of [maintenance, app404]) {
    const r = await retest(later);
    assert.ok(!states(r).includes('fixed'), r.text);
    assert.notEqual(r.code, PASS, r.text);
  }
});

test('a retest that is sent to a look-alike sign-in host is not "Fixed"', async () => {
  const to = (location) => (who, send) => (who === 'A' ? send(200, REC_A) : send(302, '', { location }));
  const r = await retest(to('https://login.files.test/dl/1'));
  assert.deepEqual(states(r), ['cannot_verify'], r.text);
});

test('a database table declared public is named right under the result, and a retest does not call it fixed', async () => {
  const db = await app((who, p, send, req) => {
    if (p === '/auth/v1/settings') { send(200, {}); return true; }
    if (p === '/rest/v1/profiles') { send(200, [], { 'content-range': '*/12' }); return true; }
    return undefined;
  });
  let envFile = false;
  const site = await app((who, p, send) => (envFile && p === '/.env' ? send(200, 'SECRET_KEY=abc\nDB_URL=x\n', { 'content-type': 'text/plain' }) ?? true : undefined));
  try {
    const files = (config) => ({
      'package.json': '{"name":"x","version":"1.0.0","dependencies":{"@supabase/supabase-js":"2.0.0"}}',
      'supabase/migrations/001.sql': 'create table public.profiles (id uuid primary key, email text, phone text);\n',
      '.env': `NEXT_PUBLIC_SUPABASE_URL=${db.origin}\nNEXT_PUBLIC_SUPABASE_ANON_KEY=${makeJwt('anon', 'abcdefghijklmnopqrst')}\n`,
      'vsg.live.json': '{"resources":[]}',
      ...(config ? { 'vsg.config.json': JSON.stringify(config) } : {}),
    });
    const targets = { supabaseHosts: [new URL(db.origin).host] };
    const home = dir();
    // one repository for both runs, as a builder has
    const repo = dir();
    const run = async (config, compare, flags = []) => {
      for (const [name, text] of Object.entries(files(config))) { fs.mkdirSync(path.dirname(path.join(repo, name)), { recursive: true }); fs.writeFileSync(path.join(repo, name), text); }
      fs.writeFileSync(path.join(home, 'targets.json'), JSON.stringify({ targets: [{ product: 'p', origins: [site.origin], environment: 'local', ...targets }] }));
      const out = path.join(dir(), 'out');
      const text = [];
      const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => !/^VSG_/.test(k)));
      const code = await main(['release', repo, '--url', site.origin, '--active', '--out', out, ...(compare ? ['--compare', compare] : []), ...flags], { stdout: (l) => text.push(l), stderr: (l) => text.push(l), cwd: work, env: { ...env, VSG_HOME: home }, checks: checks(), clock: fastClock() });
      return { code, out, text: text.join('\n'), lines: text.filter((l) => !l.startsWith('Running ')), doc: JSON.parse(fs.readFileSync(path.join(out, 'findings.json'), 'utf8')) };
    };
    const first = await run(null);
    assert.equal(first.code, BLOCKED, first.text);
    const later = await run({ publicTables: ['profiles'] }, first.out);
    assert.equal(later.code, PASS, later.text);
    assert.match(later.lines.slice(0, 8).join(' ').replace(/\s+/g, ' '), /Not verified: Anyone can read the table public\.profiles \(12 rows, 3 readable columns\); declared public in your settings\. To verify: This is your declaration in publicTables/);
    assert.equal(later.doc.comparison.counts.fixed, 0, later.text);
    assert.match(fs.readFileSync(path.join(later.out, 'report.md'), 'utf8'), /declared public in your settings/);
    const item = later.doc.comparison.items.find((i) => i.previous?.check === 'live-supabase-exposure');
    assert.deepEqual([item.state, item.reason], ['still_present', 'Declared public in your settings. Anyone can still read it.']);
    assert.match(later.text.replace(/\s+/g, ' '), /Still present: Anyone can read the table .*Declared public in your settings\. Anyone can still read it\./);

    // named at the top of a blocked result too: terminal, report and JSON
    envFile = true;
    const blocked = await run({ publicTables: ['profiles'] });
    assert.equal(blocked.code, BLOCKED, blocked.text);
    assert.match(blocked.lines.slice(0, 8).join(' ').replace(/\s+/g, ' '), /BLOCKED: .*Not verified: Anyone can read the table public\.profiles/);
    assert.match(fs.readFileSync(path.join(blocked.out, 'report.md'), 'utf8').split('\n').slice(0, 10).join('\n'), /Anyone can read the table public\.profiles/);
    const json = await run({ publicTables: ['profiles'] }, null, ['--json']);
    assert.match(JSON.parse(json.lines.find((l) => l.startsWith('{'))).declaredPublicTables[0].title, /public\.profiles/);
  } finally { await site.close(); await db.close(); }
});

const SITE = 'https://app.example.test';
function far(site) {
  const calls = [];
  return {
    calls,
    fetchImpl: async (url, init) => {
      const u = new URL(url);
      assert.equal(u.origin, SITE);
      calls.push(u.pathname);
      return fetch(`${site.origin}${u.pathname}${u.search}`, { ...init, rule: undefined });
    },
    resolver: { lookup: async () => [{ address: '93.184.216.34' }], resolveTxt: async () => { throw new Error('none'); }, resolveCaa: async () => [] },
  };
}

test('a project file alone never makes VSG guess private files on a site elsewhere; a proof does', async () => {
  const site = await app((who, p, send) => {
    if (p === '/') { send(200, '<!doctype html><html><head><script src="/app.js"></script></head><body>x</body></html>'); return true; }
    if (p === '/app.js') { send(200, 'x()\n//# sourceMappingURL=app.js.map\n', { 'content-type': 'text/javascript' }); return true; }
    if (p === '/.env') { send(200, 'SECRET_KEY=abc\nDB_URL=x\n', { 'content-type': 'text/plain' }); return true; }
    if (p === '/.well-known/vsg-verify.txt') { send(site.proof ? 200 : 404, site.proof ?? '', { 'content-type': 'text/plain' }); return true; }
    return undefined;
  });
  try {
    const home = dir();
    const config = { 'vsg.config.json': JSON.stringify({ urls: [SITE] }) };
    const net = far(site);
    const unproven = await vsg(SITE, { home, files: config, targets: null, active: false, net });
    assert.equal(unproven.code, PASS, unproven.text);
    assert.deepEqual([...new Set(net.calls)].sort(), ['/', '/app.js']);
    assert.match(unproven.lines.join(' ').replace(/\s+/g, ' '), /not asked for, because ownership of this site is not proven/);
    assert.match(unproven.text, /vsg verify/);

    const said = [];
    await main(['verify', SITE], { stdout: (l) => said.push(l), stderr: () => {}, cwd: work, env: { ...process.env, VSG_HOME: home } });
    site.proof = /vsg-verify=[0-9a-f]{64}/.exec(said.join('\n'))[0];
    const proven = await vsg(SITE, { home, files: config, targets: null, active: false, net: far(site) });
    assert.equal(proven.code, BLOCKED, proven.text);

    // the proof is taken away: the file found earlier is not asked for, and is not "fixed"
    site.proof = null;
    const retried = await vsg(SITE, { home, files: config, targets: null, active: false, net: far(site), compare: proven.out });
    assert.equal(retried.code, INCOMPLETE, retried.text);
    assert.equal(retried.doc.comparison.counts.fixed, 0, retried.text);
  } finally { await site.close(); }
});

test('a registered site elsewhere, with no proof, is not asked for guessed files either', async () => {
  const site = await app(() => undefined);
  try {
    const net = far(site);
    const r = await vsg(SITE, { active: false, net, targets: { origins: [SITE], environment: 'staging' } });
    assert.equal(r.code, PASS, r.text);
    assert.deepEqual(net.calls.filter((p) => p !== '/'), []);
  } finally { await site.close(); }
});
