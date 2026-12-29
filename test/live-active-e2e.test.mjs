// End to end: vsg verify, and vsg release / vsg url with --active, against the local sample deployment. Nothing here leaves
// this machine: the sample servers are on 127.0.0.1, and every other host name goes to an injected fetch and resolver.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { main } from '../src/cli/index.mjs';
import { discoverChecks } from '../src/core/checks.mjs';
import { makeJwt } from './fixtures/live-app/server.mjs';
import { startSampleApp, startSampleSupabase, stopSample } from './fixtures/live-sample/server.mjs';
import { rm, tmp } from './helpers/index.mjs';

let work;
let real;
before(async () => { work = tmp('vsg-e2e-'); real = await discoverChecks(); });
after(() => rm(work));

const ACTIVE = ['live-supabase-exposure', 'live-isolation'];
const ANON = makeJwt('anon', 'abcdefghijklmnopqrst');
const RESOURCES = ['/api/invoices/inv_a1', '/api/invoices/inv_a2', '/api/reports/summary', '/account/statement'];
let counter = 0;
const dir = (name) => { const d = path.join(work, `${name}${counter++}`); fs.mkdirSync(d, { recursive: true }); return d; };

/** The two active checks (plus any named) are real; every other release check is a clean stub, so no scanner or network is needed. */
function checks(extra = []) {
  const keep = new Set([...ACTIVE, ...extra]);
  const stub = (c) => ({ ...c, requiredIfApplied: false, applies: () => true, run: async () => ({ status: 'ran', reason: '', findings: [], evidence: {} }) });
  return [...real.filter((c) => c.modes.includes('release')).map((c) => (keep.has(c.id) ? c : stub(c))), stub({ id: 'agent-review', title: 'stub', modes: ['deep', 'release'], requiredIn: ['deep'], phase: 0 })];
}

function makeHome(origins, environment = 'local', extra = {}) {
  const home = dir('home');
  if (origins.length) fs.writeFileSync(path.join(home, 'targets.json'), JSON.stringify({ targets: [{ product: 'sample', origins, environment, ...extra }] }));
  return home;
}

/** The builder's word, in targets.json, that the site uses these database stand-ins: their address is in no script of the sample site. */
const confirm = (...dbs) => ({ supabaseHosts: dbs.map((d) => new URL(d.url).host) });

/** `supabase: false` makes a project with no database, so only the cross-account test applies. */
function makeRepo({ db, resources = RESOURCES, env = null, config = null, supabase = true, sessionCheck, own = { B: '/api/invoices/inv_b1' } }) {
  const repo = dir('repo');
  const files = {
    'package.json': JSON.stringify({ name: 'sample', version: '1.0.0', dependencies: { '@supabase/supabase-js': '2.0.0' } }),
    'supabase/migrations/001_init.sql': 'create table public.profiles (id uuid primary key, name text);\ncreate table public.notes (id uuid primary key, body text);\n',
    '.env': env ?? `NEXT_PUBLIC_SUPABASE_URL=${db?.url ?? 'http://127.0.0.1:1'}\nNEXT_PUBLIC_SUPABASE_ANON_KEY=${ANON}\n`,
    ...(resources ? { 'vsg.live.json': JSON.stringify({ resources: resources.map((url) => ({ url, note: 'private-note-text' })), sessionCheck, own }) } : {}),
    ...(config ? { 'vsg.config.json': JSON.stringify(config) } : {}),
  };
  if (!supabase) {
    files['package.json'] = JSON.stringify({ name: 'sample', version: '1.0.0' });
    delete files['supabase/migrations/001_init.sql'];
    delete files['.env'];
  }
  for (const [name, text] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(repo, name)), { recursive: true });
    fs.writeFileSync(path.join(repo, name), text);
  }
  return repo;
}

const accountEnv = (app) => ({ VSG_ACCOUNT_A_COOKIE: `session=${app.secrets.sessionA}`, VSG_ACCOUNT_B_COOKIE: `session=${app.secrets.sessionB}` });

async function vsg(argv, { home, env = {}, checks: list, fetchImpl, resolver, cwd = work } = {}) {
  const out = [];
  const err = [];
  const clean = Object.fromEntries(Object.entries(process.env).filter(([k]) => !/^VSG_(ACCOUNT|SUPABASE|OFFLINE)/.test(k)));
  const code = await main(argv, { stdout: (l) => out.push(l), stderr: (l) => err.push(l), cwd, env: { ...clean, VSG_HOME: home, ...env }, checks: list, fetchImpl, resolver });
  return { code, out, err, text: [...out, ...err].join('\n') };
}

const readDoc = (out) => JSON.parse(fs.readFileSync(path.join(out, 'findings.json'), 'utf8'));
const ruleSubjects = (doc) => doc.findings.map((f) => `${f.sources[0].ruleId} ${f.subject}`).sort();
const coverageOf = (doc, id) => doc.checks.find((c) => c.id === id);
const walk = (d) => fs.readdirSync(d, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(path.join(d, e.name)) : [path.join(d, e.name)]));
const allText = (d) => walk(d).map((f) => `${f}\n${fs.readFileSync(f, 'utf8')}`).join('\n');
const resourceStates = (cov) => cov.subjects.filter((s) => s.id.startsWith('live-resource:')).map((s) => s.state);
const sha = (s) => crypto.createHash('sha256').update(s).digest('hex');

test('an unregistered origin is refused before any request, with or without --active', async () => {
  const app = await startSampleApp();
  const db = await startSampleSupabase();
  try {
    const repo = makeRepo({ db });
    for (const argv of [['release', repo, '--url', app.url, '--active'], ['url', app.url, '--active', '--repo', repo], ['verify', app.url, '--check']]) {
      const r = await vsg(argv, { home: makeHome([]), env: accountEnv(app), checks: checks() });
      // a loopback origin needs no proof, so verify --check answers without looking
      assert.equal(r.code, argv[0] === 'verify' ? 0 : 3, r.text);
    }
    assert.equal(app.hits.length + db.hits.length, 0);
    const r = await vsg(['verify', 'https://app.example.test', '--check'], { home: makeHome([]), fetchImpl: () => assert.fail('no request'), resolver: {} });
    assert.equal(r.code, 3);
    assert.match(r.text, /not a registered target, so no request was made/);
  } finally { await stopSample(app, db); }
});

const PUBLIC_IP = '93.184.216.34';
const SITE = 'https://app.example.test';
/** A registered, non-loopback origin that does not exist: fetch is answered by the sample app on loopback. */
function remote(app, { txt = null } = {}) {
  const calls = [];
  const fetchImpl = async (url, init) => {
    const u = new URL(url);
    assert.ok(u.origin === SITE || u.hostname === '127.0.0.1', url);
    calls.push({ url: u.href, method: init.method, headers: init.headers });
    return fetch(u.origin === SITE ? `${app.origin}${u.pathname}${u.search}` : u.href, { ...init, rule: undefined });
  };
  const resolver = {
    lookup: async () => [{ address: PUBLIC_IP }],
    resolveTxt: async () => { if (!txt) throw new Error('none'); return txt(); },
    resolveCaa: async () => [],
  };
  return { calls, fetchImpl, resolver };
}

test('--active on a registered origin without proof is refused before any active request, with the steps to prove it', async () => {
  const app = await startSampleApp();
  try {
    const home = makeHome([SITE], 'staging');
    const repo = makeRepo({ db: null });
    const net = remote(app);
    const r = await vsg(['release', repo, '--url', SITE, '--active'], { home, env: accountEnv(app), checks: checks(), ...net });
    assert.equal(r.code, 3, r.text);
    assert.match(r.text, /ownership is not proven.*no active request was sent.*vsg verify https:\/\/app\.example\.test/);
    assert.equal(net.calls.length, 0, 'with no token stored there is nothing to look for');

    // a token exists but the site does not show it: the proof file is the only thing asked for
    assert.equal((await vsg(['verify', SITE], { home, fetchImpl: () => assert.fail('verify sends nothing'), resolver: {} })).code, 0);
    app.setProof(`vsg-verify=${'0'.repeat(64)}`);
    for (const argv of [['release', repo, '--url', SITE, '--active'], ['url', SITE, '--active', '--repo', repo]]) {
      const r2 = await vsg(argv, { home, env: accountEnv(app), checks: checks(), ...net });
      assert.equal(r2.code, 3, r2.text);
    }
    assert.deepEqual([...new Set(net.calls.map((c) => c.url))], [`${SITE}/.well-known/vsg-verify.txt`]);
    assert.ok(app.hits.every((h) => h.url === '/.well-known/vsg-verify.txt' && !h.headers.cookie && !h.headers.authorization));
  } finally { await stopSample(app); }
});

test('vsg verify prints the same line every time, and a proven origin (by file, or by DNS) is tested, with the production warning', async () => {
  const app = await startSampleApp();
  const db = await startSampleSupabase();
  try {
    const home = makeHome([SITE], 'production');
    const first = await vsg(['verify', SITE], { home });
    const again = await vsg(['verify', SITE], { home });
    const line = /vsg-verify=[0-9a-f]{64}/.exec(first.text)[0];
    assert.equal(/vsg-verify=[0-9a-f]{64}/.exec(again.text)[0], line);
    const other = await vsg(['verify', 'https://other.example.test'], { home });
    assert.ok(!other.text.includes(line), 'another origin gets another token');
    assert.match(first.text, /_vsg-verify\.app\.example\.test/);

    const net = remote(app);
    const no = await vsg(['verify', SITE, '--check'], { home, ...net });
    assert.equal(no.code, 3);
    app.setProof(`${line}\n`);
    const yes = await vsg(['verify', SITE, '--check'], { home, ...net });
    assert.equal(yes.code, 0, yes.text);
    assert.match(yes.text, /Proven: https:\/\/app\.example\.test \(by file\)/);

    // the database stand-in is on this machine, which a public site may not point at
    const out = dir('out');
    const repo = makeRepo({ db, resources: ['/api/invoices/inv_a1'] });
    const run = await vsg(['release', repo, '--url', SITE, '--active', '--out', out], { home, env: accountEnv(app), checks: checks(), ...net });
    assert.equal(run.code, 1, run.text);
    assert.match(run.err.join('\n'), /WARNING: active tests are running against a production site/);
    assert.match(fs.readFileSync(path.join(out, 'report-details.md'), 'utf8'), /ownership proven by file.*WARNING: active tests are running against a production site/);
    assert.match(coverageOf(readDoc(out), 'live-supabase-exposure').reason, /points at this machine, but the site under test does not/);
    assert.equal(db.hits.length, 0);
    assert.ok(net.calls.every((c) => c.method === 'GET' && /\(\+active check\)/.test(c.headers['user-agent'])));

    app.setProof(null);
    const dnsNet = remote(app, { txt: () => [[line]] });
    const byDns = await vsg(['verify', SITE, '--check'], { home, ...dnsNet });
    assert.match(byDns.text, /by DNS record/);
    const run2 = await vsg(['release', repo, '--url', SITE, '--active', '--out', dir('out')], { home, env: accountEnv(app), checks: checks(), ...dnsNet });
    assert.equal(run2.code, 1, run2.text);
  } finally { await stopSample(app, db); }
});

test('the three leaks are found on the vulnerable deployment, confirmed fixed on the fixed one, and nothing private is written', async () => {
  const app = await startSampleApp({ mode: 'vulnerable' });
  const db = await startSampleSupabase({ mode: 'vulnerable' });
  try {
    const repo = makeRepo({ db, sessionCheck: '/api/me' });
    const home = makeHome([app.origin], 'local', confirm(db));
    const env = accountEnv(app);
    const [first, second, third] = [dir('out'), dir('out'), dir('out')];
    const list = checks(['live-basic', 'dns-mail']);

    const bad = await vsg(['release', repo, '--url', app.url, '--active', '--out', first], { home, env, checks: list });
    assert.equal(bad.code, 1, bad.text);
    const badDoc = readDoc(first);
    const found = badDoc.findings.filter((f) => f.blocking);
    assert.deepEqual(found.map((f) => `${f.sources[0].ruleId} ${f.subject} ${f.severity}`).sort(), [
      'live-anonymous-read live-resource:GET /api/reports/summary critical',
      'live-cross-account-read live-resource:GET /api/invoices/inv_a1 high',
      'live-cross-account-read live-resource:GET /api/invoices/inv_a2 high',
      'live-cross-account-read live-resource:GET /api/reports/summary high',
      'live-table-readable-anon live-table:public.profiles high',
    ]);
    assert.match(found.find((f) => f.subject === 'live-table:public.profiles').title, /read 3 rows of public\.profiles/);
    assert.equal(coverageOf(badDoc, 'live-isolation').required, true);
    assert.equal(coverageOf(badDoc, 'live-supabase-exposure').required, true);

    app.setMode('fixed');
    db.setMode('fixed');
    const good = await vsg(['release', repo, '--url', app.url, '--active', '--out', second, '--compare', first], { home, env, checks: list });
    assert.equal(good.code, 0, good.text);
    const goodDoc = readDoc(second);
    assert.deepEqual(ruleSubjects(goodDoc).filter((x) => x.includes('live-resource') || x.includes('live-table')), [], 'nothing is found on the fixed deployment');
    for (const f of found) assert.equal(goodDoc.comparison.items.find((i) => i.previous?.fingerprint === f.fingerprint)?.state, 'fixed', `${f.title} ${JSON.stringify(goodDoc.comparison)}`);
    assert.deepEqual(resourceStates(coverageOf(goodDoc, 'live-isolation')), ['safe', 'safe', 'safe', 'safe']);

    // a resource taken off the list cannot be confirmed, only the ones tested again
    fs.writeFileSync(path.join(repo, 'vsg.live.json'), JSON.stringify({ sessionCheck: '/api/me', own: { B: '/api/invoices/inv_b1' }, resources: RESOURCES.filter((r) => r !== '/api/reports/summary').map((url) => ({ url })) }));
    await vsg(['release', repo, '--url', app.url, '--active', '--out', third, '--compare', first], { home, env, checks: list });
    const states = Object.fromEntries(readDoc(third).comparison.items.filter((i) => i.previous).map((i) => [`${i.previous.title}`, i.state]));
    for (const [title, state] of Object.entries(states)) {
      if (title.includes('/api/reports/summary')) assert.equal(state, 'cannot_verify', title);
      else if (/inv_a|profiles/.test(title)) assert.equal(state, 'fixed', title);
    }

    // only GET, the database got no account cookie, and nothing private is anywhere in any output
    assert.ok([...app.hits, ...db.hits].every((h) => h.method === 'GET'));
    assert.ok(db.hits.every((h) => (h.url === '/auth/v1/settings' || h.url.endsWith('&limit=0')) && !h.headers.cookie && h.headers.authorization === `Bearer ${ANON}`));
    const private_ = [...Object.values(app.secrets), ANON, ANON.split('.')[2], 'private-note-text'];
    const bodies = [
      ...[['inv_a1', app.secrets.invoice1], ['inv_a2', app.secrets.invoice2]].map(([id, customer]) => JSON.stringify({ id, customer, email: `${customer}@example.test`, total: 12 })),
      JSON.stringify({ revenue: app.secrets.summary, contact: `${app.secrets.summary}@example.test` }), `<html>statement ${app.secrets.statement}</html>`,
    ];
    const everything = [allText(first), allText(second), allText(third), bad.text, good.text].join('\n');
    for (const value of private_) assert.ok(!everything.includes(value), `a private value reached an output: ${value.slice(0, 6)}`);
    for (const body of bodies) assert.ok(!everything.includes(sha(body)), 'no body hash in any output');
    assert.ok(everything.includes('top-level') || everything.includes('JSON fields: id, customer, email, total'), 'the summaries are there');
    assert.ok(fs.existsSync(path.join(first, 'results.sarif')) && fs.existsSync(path.join(first, 'report.md')));
    assert.ok(!allText(home).includes(app.secrets.sessionA), 'nothing was saved in the VSG home either');
  } finally { await stopSample(app, db); }
});

test('the page-shell control and a different answer are "could not verify", never a leak and never a pass', async () => {
  const app = await startSampleApp({ mode: 'fixed' });
  try {
    const home = makeHome([app.origin]);
    for (const resources of [['/invoices/inv_a1'], ['/invoices/inv_a1', '/invoices/inv_a2'], ['/api/me']]) {
      const out = dir('out');
      const repo = makeRepo({ resources, supabase: false });
      const r = await vsg(['url', app.url, '--active', '--repo', repo, '--out', out], { home, env: accountEnv(app), checks: checks() });
      const doc = readDoc(out);
      const mine = doc.findings.filter((f) => f.check === 'live-isolation');
      assert.equal(mine.length, resources.length, r.text);
      assert.ok(mine.every((f) => f.unverified && !f.blocking), resources.join());
      assert.match(mine[0].description, resources[0] === '/api/me' ? /too little that is distinctive/ : /page shell/);
      assert.equal(r.code, 2, 'nothing could be judged, so this is not a pass');
    }
  } finally { await stopSample(app); }
});

test('an account B that is signed out, an expired account A, one account, the same account twice, and no accounts', async () => {
  const app = await startSampleApp({ mode: 'fixed' });
  try {
    const home = makeHome([app.origin]);
    const run = async (env, sessionCheck) => {
      const out = dir('out');
      const repo = makeRepo({ resources: ['/api/invoices/inv_a1'], supabase: false, sessionCheck });
      const r = await vsg(['url', app.url, '--active', '--repo', repo, '--out', out], { home, env, checks: checks() });
      const doc = readDoc(out);
      return { r, doc, cov: coverageOf(doc, 'live-isolation') };
    };
    const a = `session=${app.secrets.sessionA}`;
    const dead = await run({ VSG_ACCOUNT_A_COOKIE: a, VSG_ACCOUNT_B_COOKIE: 'session=expired-long-ago' });
    assert.equal(dead.r.code, 2, dead.r.text);
    assert.match(dead.cov.reason, /no sessionCheck address, so a refusal of account B proves nothing.*Add "sessionCheck"/);
    assert.deepEqual(dead.cov.subjects.map((s) => s.state), ['unverified'], 'never "safe", so never reported as fixed');

    const expired = await run({ VSG_ACCOUNT_A_COOKIE: 'session=expired-long-ago', VSG_ACCOUNT_B_COOKIE: a });
    assert.equal(expired.r.code, 2);
    assert.deepEqual(resourceStates(expired.cov), ['unverified']);

    const before = app.hits.length;
    const one = await run({ VSG_ACCOUNT_A_COOKIE: a });
    assert.equal(one.r.code, 2);
    assert.deepEqual([one.cov.status, one.cov.required], ['not_run', true]);
    const same = await run({ VSG_ACCOUNT_A_COOKIE: a, VSG_ACCOUNT_B_COOKIE: a });
    assert.match(same.cov.reason, /same sign-in/);
    const none = await run({});
    assert.equal(none.r.code, 0, none.r.text);
    assert.deepEqual([none.cov.status, none.cov.required], ['not_applicable', false]);
    assert.match(none.cov.reason, /no test accounts were provided/);
    assert.equal(app.hits.length, before, 'none of these three sent anything');

    // bearer tokens work the same way as cookies, and are not written either
    const bearer = await run({ VSG_ACCOUNT_A_AUTHORIZATION: `Bearer ${app.secrets.tokenA}`, VSG_ACCOUNT_B_AUTHORIZATION: `Bearer ${app.secrets.tokenB}` }, '/api/me');
    assert.equal(bearer.r.code, 0, bearer.r.text);
    assert.ok(!allText(bearer.r.out.at(-1).replace(/^Report: /, '').replace(/report\.md$/, '')).includes(app.secrets.tokenA));
  } finally { await stopSample(app); }
});

test('without --active nothing active is sent and the outputs say the two tests were not run', async () => {
  const app = await startSampleApp();
  const db = await startSampleSupabase();
  try {
    const home = makeHome([app.origin]);
    const out = dir('out');
    const r = await vsg(['release', makeRepo({ db }), '--url', app.url, '--out', out], { home, env: accountEnv(app), checks: checks() });
    assert.equal(app.hits.length + db.hits.length, 0);
    for (const id of ACTIVE) {
      assert.equal(coverageOf(readDoc(out), id).status, 'not_applicable');
      assert.match(coverageOf(readDoc(out), id).reason, /was not run\. It needs a proven site: .*--active/);
    }
    assert.match(fs.readFileSync(path.join(out, 'report-details.md'), 'utf8'), /the cross-account test \(The cross-account test was not run/);
    assert.equal(r.code, 0, r.text);
  } finally { await stopSample(app, db); }
});

test('flags that cannot be combined, and a resource on another origin, stop the run with nothing sent', async () => {
  const app = await startSampleApp();
  try {
    const home = makeHome([app.origin]);
    const repo = makeRepo({ resources: ['https://evil.example.test/api/x'] });
    const env = accountEnv(app);
    const good = makeRepo({});
    for (const [argv, message, extra] of [
      [['release', repo, '--url', app.url, '--active'], /not a path on/],
      [['release', good, '--url', app.url, '--active', '--offline'], /cannot be combined with --offline/],
      [['release', good, '--url', app.url, '--active'], /cannot be combined with --offline/, { VSG_OFFLINE: '1' }],
      [['release', good, '--active'], /need --url/],
      [['release', good, '--url', app.url, '--resources', 'x.json'], /only used with --active/],
      [['release', good, '--url', app.url, '--active', '--resources', 'missing.json'], /could not be read/],
    ]) {
      const r = await vsg(argv, { home, env: { ...env, ...extra }, checks: checks() });
      assert.equal(r.code, 3, r.text);
      assert.match(r.text, message);
    }
    const r = await vsg(['release', good, '--url', app.url, '--active'], { home, env: { VSG_ACCOUNT_A_COOKIE: 'sid=private\nvalue' }, checks: checks() });
    assert.equal(r.code, 3);
    assert.ok(!r.text.includes('private'));
    assert.equal(app.hits.length, 0);
  } finally { await stopSample(app); }
});

test('the exposure test stops before any request: wrong host, wrong project, a key that is not anon, two sources that disagree', async () => {
  const app = await startSampleApp({ mode: 'fixed' });
  const db = await startSampleSupabase();
  try {
    const home = makeHome([app.origin]);
    const service = makeJwt('service_role', 'abcdefghijklmnopqrst');
    const url = (u, key = ANON) => `NEXT_PUBLIC_SUPABASE_URL=${u}\nNEXT_PUBLIC_SUPABASE_ANON_KEY=${key}\n`;
    const cases = [
      [{ env: url('https://evil.example.test') }, {}, /not a <project>\.supabase\.co address/],
      [{ env: url(db.url), config: { supabase: { url: 'https://evil.example.test' } } }, { VSG_SUPABASE_ANON_KEY: ANON }, /supabaseHosts/],
      [{ env: url(db.url), config: { supabase: { url: 'https://abcdefghijklmnopqrst.supabase.co' } } }, {}, /sit beside a different project address/],
      [{ env: url('https://zzzzzzzzzzzzzzzzzzzz.supabase.co'), config: { supabase: { projectRef: 'abcdefghijklmnopqrst' } } }, {}, /does not match supabase\.projectRef/],
      [{ env: url('https://zzzzzzzzzzzzzzzzzzzz.supabase.co') }, {}, /belongs to a different Supabase project/],
      [{ env: url(db.url, service) }, {}, /is not an anon key/],
      [{ env: url(db.url) }, { VSG_SUPABASE_ANON_KEY: service }, /VSG_SUPABASE_ANON_KEY is not an anon key/],
      [{ env: url(db.url, 'sb_secret_abcdefgh') }, {}, /is not an anon key/],
      [{ env: url(db.url) }, { VSG_SUPABASE_ANON_KEY: 'sb_secret_abcdefgh' }, /VSG_SUPABASE_ANON_KEY is not an anon key/],
      [{ env: `${url(db.url)}VITE_SUPABASE_URL=https://abcdefghijklmnopqrst.supabase.co\n` }, {}, /Two sources disagree about which Supabase project.*Set supabase\.url in vsg\.config\.json/],
      [{ env: `${url(db.url)}VITE_SUPABASE_ANON_KEY=${service}\n` }, {}, /Two sources disagree about the public anon key/],
      [{ env: 'NEXT_PUBLIC_SUPABASE_URL=\n' }, {}, /No Supabase address was found/],
    ];
    for (const [repoOptions, extra, message] of cases) {
      const out = dir('out');
      const repo = makeRepo({ resources: null, ...repoOptions });
      const r = await vsg(['url', app.url, '--active', '--repo', repo, '--out', out], {
        home, env: extra, checks: checks(), resolver: null,
        fetchImpl: (u) => assert.fail(`no request at all, got ${u}`),
      });
      const cov = coverageOf(readDoc(out), 'live-supabase-exposure');
      assert.equal(cov.status, 'not_run', r.text);
      assert.match(cov.reason, message);
      assert.equal(r.code, 2, 'a required test that did not run is INCOMPLETE');
      assert.ok(!allText(out).includes(service));
    }
    assert.equal(db.hits.length, 0);
  } finally { await stopSample(app, db); }
});

test('database answers: public tables do not block, anything undecided is INCOMPLETE, and only a refusal by the database is safe', async () => {
  const app = await startSampleApp({ mode: 'fixed' });
  let answers = {};
  const db = await startSampleSupabase({ answer: (t) => answers[t] });
  try {
    const home = makeHome([app.origin], 'local', confirm(db));
    const run = async (value, config = null) => {
      answers = value;
      const out = dir('out');
      const r = await vsg(['url', app.url, '--active', '--repo', makeRepo({ db, resources: null, config }), '--out', out], { home, checks: checks() });
      const doc = readDoc(out);
      return { r, doc, cov: coverageOf(doc, 'live-supabase-exposure'), states: (coverageOf(doc, 'live-supabase-exposure').subjects ?? []).map((s) => s.state) };
    };
    const pub = await run({ notes: { status: 206, count: 9 }, profiles: { status: 200, count: 0 } }, { publicTables: ['notes'] });
    assert.equal(pub.r.code, 0, pub.r.text);
    assert.deepEqual(pub.doc.findings.map((f) => [f.severity, f.blocking, /declared public in your settings/.test(f.title)]), [['info', false, true]]);

    const half = await run({ notes: { status: 500, count: null }, profiles: { status: 403, count: null } });
    assert.deepEqual(half.states, ['unverified', 'safe']);
    assert.equal(half.r.code, 2, 'a table that could not be verified makes the required test INCOMPLETE');
    const noCount = await run({ notes: { status: 200, count: null }, profiles: { status: 200, count: null } });
    assert.deepEqual(noCount.states, ['unverified', 'unverified']);
    assert.equal(noCount.r.code, 2);
    const all = await run({ notes: { status: 401, count: null }, profiles: { status: 401, count: null } });
    assert.deepEqual(all.states, ['safe', 'safe']);
    assert.equal(all.r.code, 0, all.r.text);
    const none = await run({ notes: { status: 404, count: null }, profiles: { status: 404, count: null } });
    assert.equal(none.cov.status, 'not_run');
    assert.match(none.cov.reason, /not one of the 2 table\(s\) was shown to exist.*wrong project.*does not expose/);
    assert.equal(none.r.code, 2, none.r.text);
    // a refusal that does not come from the database itself shows nothing about the table
    const gateway = await run({ notes: { status: 401, count: null, code: 'PGRST301' }, profiles: { status: 401, count: null, code: 'PGRST301' } });
    assert.equal(gateway.r.code, 2, gateway.r.text);
    const one404 = await run({ notes: { status: 404, count: null }, profiles: { status: 401, count: null } });
    assert.match(one404.doc.findings[0].description, /no such table/);
    assert.equal(one404.r.code, 2);
  } finally { await stopSample(app, db); }
});

test('a later run against another address confirms nothing as fixed', async () => {
  const app = await startSampleApp({ mode: 'vulnerable' });
  const elsewhere = await startSampleApp({ mode: 'fixed' });
  const db = await startSampleSupabase({ mode: 'vulnerable' });
  const otherDb = await startSampleSupabase({ mode: 'fixed' });
  try {
    const home = makeHome([app.origin, elsewhere.origin], 'local', confirm(db, otherDb));
    const repo = makeRepo({ db, resources: ['/api/invoices/inv_a1'] });
    const [first, second] = [dir('out'), dir('out')];
    assert.equal((await vsg(['release', repo, '--url', app.url, '--active', '--out', first], { home, env: accountEnv(app), checks: checks() })).code, 1);
    fs.writeFileSync(path.join(repo, '.env'), `NEXT_PUBLIC_SUPABASE_URL=${otherDb.url}\nNEXT_PUBLIC_SUPABASE_ANON_KEY=${ANON}\n`);
    await vsg(['release', repo, '--url', elsewhere.url, '--active', '--out', second, '--compare', first], { home, env: accountEnv(elsewhere), checks: checks() });
    const items = readDoc(second).comparison.items.filter((i) => i.previous);
    assert.equal(items.length, 2);
    assert.deepEqual(items.map((i) => i.state), ['cannot_verify', 'cannot_verify']);
  } finally { await stopSample(app, elsewhere, db, otherDb); }
});

test('a capture file is never replayed: it only becomes a list for the builder to read and edit', async () => {
  const app = await startSampleApp({ mode: 'vulnerable' });
  try {
    const home = makeHome([app.origin]);
    const repo = makeRepo({ resources: null, supabase: false });
    const folder = dir('har');
    const capture = path.join(folder, 'a.har');
    const entry = (p, mimeType, method = 'GET') => ({ request: { method, url: `${app.origin}${p}`, headers: [{ name: 'Cookie', value: 'session=HARCOOKIE' }] }, response: { content: { mimeType } } });
    fs.writeFileSync(capture, JSON.stringify({ log: { entries: [
      entry('/api/invoices/inv_a1', 'application/json; charset=utf-8'), entry('/account/statement', 'text/html'), entry('/logo.png', 'image/png'), entry('/_next/static/a.js', 'application/javascript'),
      entry('/fonts/a.woff2', 'font/woff2'), entry('/api/analytics/collect', 'application/json'), entry('/api/logout', 'application/json'), entry('/api/invoices/inv_a2', 'application/json', 'DELETE'),
    ] } }));
    const refused = await vsg(['url', app.url, '--active', '--repo', repo, '--resources', capture, '--out', dir('out')], { home, env: accountEnv(app), checks: checks() });
    assert.equal(refused.code, 3, refused.text);
    assert.match(refused.text, /never replays a capture.*--from-capture/);
    const made = await vsg(['verify', app.url, '--from-capture', capture], { home, cwd: folder });
    assert.equal(made.code, 0, made.text);
    assert.deepEqual(fs.readdirSync(folder), ['a.har'], 'nothing is written into the project folder');
    const [name] = fs.readdirSync(path.join(home, 'captures'));
    const file = path.join(home, 'captures', name);
    const list = JSON.parse(fs.readFileSync(file, 'utf8'));
    assert.deepEqual(list.resources.map((r) => [r.url, r.enabled]), [['/api/invoices/inv_a1', false], ['/account/statement', false], ['/api/logout', false]]);
    assert.equal(list.sessionCheck, undefined, 'VSG does not choose a sessionCheck');
    assert.ok(!JSON.stringify(list).includes('HARCOOKIE') && !made.text.includes('HARCOOKIE'));
    assert.equal(app.hits.length, 0, 'making the list sends nothing');
    const unedited = await vsg(['url', app.url, '--active', '--repo', repo, '--resources', file, '--out', dir('out')], { home, env: accountEnv(app), checks: checks() });
    assert.equal(unedited.code, 2, unedited.text);
    assert.match(unedited.text, /switched off/);
    assert.equal(app.hits.length, 0, 'an unedited capture list sends nothing');
  } finally { await stopSample(app); }
});

test('without --active, "What this run did not check" names the two active tests and how to run them', async () => {
  const app = await startSampleApp();
  try {
    const home = makeHome([app.origin]);
    const out = dir('out');
    const r = await vsg(['release', makeRepo({ db: null }), '--url', app.url, '--out', out], { home, checks: checks() });
    const section = fs.readFileSync(path.join(out, 'report-details.md'), 'utf8').split(/^## /m).find((s) => s.startsWith('Not tested'));
    for (const text of [section, readDoc(out).notChecked.join(' '), r.text].map((t) => t.replace(/\s+/g, ' '))) {
      assert.match(text, /The database exposure test was not run.*--active/);
      assert.match(text, /The cross-account test was not run.*--active/);
    }
  } finally { await stopSample(app); }
});

test('with --active and no test accounts, the Launch headline says the cross-account test was not run', async () => {
  const app = await startSampleApp({ mode: 'fixed' });
  try {
    const home = makeHome([app.origin]);
    const out = dir('out');
    const r = await vsg(['release', makeRepo({ supabase: false, resources: null }), '--url', app.url, '--active', '--out', out], { home, checks: checks() });
    assert.equal(r.code, 0, r.text);
    // a short first line, and what was not run on a line of its own right under it
    assert.match(r.out[0], /^PASS: passed the \d+ Launch checks that ran$/);
    assert.match(r.out.slice(1, 4).join('\n'), /^\s*The cross-account test was not run\.$/m);
    assert.match(fs.readFileSync(path.join(out, 'report-details.md'), 'utf8'), /^# PASS: [^\n]*\n\n[\s\S]{0,200}The cross-account test was not run\./);
  } finally { await stopSample(app); }
});

test('a "could not verify" answer for an earlier live finding is "cannot be verified", not "still present"', async () => {
  let leaking = true;
  const app = await startSampleApp({ mode: 'fixed', routes: { '/api/doc': (_req, res, who) => {
    res.writeHead(who ? 200 : 401, { 'content-type': 'application/json' });
    res.end(!who ? '{}' : who === 'B' && !leaking ? '{"doc":"owned-0001"}' : '{"doc":"owned-0001","by":"owner@example.test"}');
  } } });
  try {
    const home = makeHome([app.origin]);
    const repo = makeRepo({ supabase: false, resources: ['/api/doc', '/api/invoices/inv_a1'], sessionCheck: '/api/me' });
    const [first, second] = [dir('out'), dir('out')];
    assert.equal((await vsg(['url', app.url, '--active', '--repo', repo, '--out', first], { home, env: accountEnv(app), checks: checks() })).code, 1);
    // B now gets a successful but different answer, which is neither a leak nor a refusal
    leaking = false;
    await vsg(['release', repo, '--url', app.url, '--active', '--out', second, '--compare', first], { home, env: accountEnv(app), checks: checks() });
    const items = readDoc(second).comparison.items.filter((i) => i.previous);
    assert.deepEqual(items.map((i) => i.state), ['cannot_verify']);
    assert.match(items[0].reason, /could not decide/);
  } finally { await stopSample(app); }
});

test('a passive check that hit the 500 request cap is reported as did not run', async () => {
  for (const id of ['live-basic', 'live-js-secrets']) {
    const check = real.find((c) => c.id === id);
    // every request after the last one allowed: the session says so through capHit, whatever the check managed to read
    const reply = async () => ({ status: 200, headers: new Headers(), body: Buffer.from(''), text: '', url: 'http://127.0.0.1:9/', truncated: false });
    const live = { url: 'http://127.0.0.1:9/', displayUrl: 'http://127.0.0.1:9/', origin: 'http://127.0.0.1:9', requests: [], capHit: true, page: reply, get: reply, scripts: async () => ({ items: [], failed: [], bytes: 0, capped: false, notScanned: 0 }) };
    const r = await check.run({ mode: 'url', flags: {}, live, repo: work, registry: new Map() });
    assert.equal(r.status, 'not_run', id);
    assert.match(r.reason, /request limit/);
  }
});

test('sessionCheck proves both sign-ins, so a correct app can pass; a dead one names the account', async () => {
  const app = await startSampleApp({ mode: 'fixed' });
  try {
    const home = makeHome([app.origin]);
    const run = async (env, sessionCheck, own) => {
      const out = dir('out');
      const repo = makeRepo({ resources: ['/api/invoices/inv_a1'], supabase: false, sessionCheck, own });
      const r = await vsg(['url', app.url, '--active', '--repo', repo, '--out', out], { home, env, checks: checks() });
      return { r, cov: coverageOf(readDoc(out), 'live-isolation') };
    };
    const without = await run(accountEnv(app), undefined, {});
    assert.equal(without.r.code, 2, 'B is refused everywhere and nothing shows B is signed in');
    const good = await run(accountEnv(app), '/api/me');
    assert.equal(good.r.code, 0, good.r.text);
    assert.deepEqual(good.cov.subjects.map((s) => s.state), ['safe']);
    for (const [who, env] of [['B', { ...accountEnv(app), VSG_ACCOUNT_B_COOKIE: 'session=expired-long-ago' }], ['A', { ...accountEnv(app), VSG_ACCOUNT_A_COOKIE: 'session=expired-long-ago' }]]) {
      const dead = await run(env, '/api/me');
      assert.equal(dead.r.code, 2, dead.r.text);
      assert.equal(dead.cov.status, 'not_run');
      assert.match(dead.cov.reason, new RegExp(`the sign-in for account ${who} is not working`));
    }
    const open = await run(accountEnv(app), '/public');
    assert.match(open.cov.reason, /can be read without signing in/);
  } finally { await stopSample(app); }
});

test('a dead key stops the database test; with a publishable key, revoking access shows as fixed', async () => {
  const app = await startSampleApp({ mode: 'fixed' });
  let answers = {};
  const db = await startSampleSupabase({ answer: (t) => answers[t] });
  const dead = await startSampleSupabase({ settings: 401 });
  try {
    const home = makeHome([app.origin], 'local', confirm(db, dead));
    const env = { VSG_SUPABASE_ANON_KEY: 'sb_publishable_abcdefgh1234' };
    const stopped = dir('out');
    const r = await vsg(['url', app.url, '--active', '--repo', makeRepo({ db: dead, resources: null }), '--out', stopped], { home, env, checks: checks() });
    assert.equal(r.code, 2, r.text);
    assert.match(coverageOf(readDoc(stopped), 'live-supabase-exposure').reason, /key or project address looks wrong/);
    assert.deepEqual(dead.hits.map((h) => h.url), ['/auth/v1/settings'], 'no table is asked for');

    const repo = makeRepo({ db, resources: null, env: `NEXT_PUBLIC_SUPABASE_URL=${db.url}\nNEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY=${env.VSG_SUPABASE_ANON_KEY}\n` });
    const [first, second] = [dir('out'), dir('out')];
    answers = { profiles: { status: 200, count: 3 } };
    assert.equal((await vsg(['url', app.url, '--active', '--repo', repo, '--out', first], { home, checks: checks() })).code, 1);
    assert.match((await vsg(['url', app.url, '--active', '--repo', repo, '--out', dir('out')], { home, checks: checks() })).err.join('\n'), new RegExp(`Database host that will be queried: ${new URL(db.url).host}`));
    answers = { profiles: { status: 401, count: null }, notes: { status: 401, count: null } };
    await vsg(['release', repo, '--url', app.url, '--active', '--out', second, '--compare', first], { home, checks: checks() });
    assert.deepEqual(readDoc(second).comparison.items.filter((i) => i.previous).map((i) => i.state), ['fixed']);
  } finally { await stopSample(app, db, dead); }
});

test('supabase.url wins over env files, and another host must be listed in targets.json', async () => {
  const app = await startSampleApp({ mode: 'fixed' });
  const db = await startSampleSupabase({ mode: 'fixed' });
  try {
    // the env file still points at a local stack with its own key
    const env = `NEXT_PUBLIC_SUPABASE_URL=http://127.0.0.1:1\nNEXT_PUBLIC_SUPABASE_ANON_KEY=${ANON}\n`;
    const repo = makeRepo({ resources: null, env, config: { supabase: { url: db.url } } });
    const r = await vsg(['url', app.url, '--active', '--repo', repo, '--out', dir('out')], { home: makeHome([app.origin], 'local', confirm(db)), env: { VSG_SUPABASE_ANON_KEY: ANON }, checks: checks() });
    assert.equal(r.code, 0, r.text);
    assert.ok(db.hits.length > 0);

    const own = `NEXT_PUBLIC_SUPABASE_URL=https://db.example.test\nNEXT_PUBLIC_SUPABASE_ANON_KEY=${ANON}\n`;
    const net = remote(app);
    const asked = [];
    const fetchImpl = async (u, init) => (new URL(u).host === 'db.example.test'
      ? (asked.push(u), new Response(null, { status: 200, headers: { 'content-range': '*/0' } }))
      : net.fetchImpl(u, init));
    for (const [extra, status] of [[{}, 'not_run'], [{ supabaseHosts: ['db.example.test'] }, 'ran']]) {
      const home = makeHome([SITE], 'staging', extra);
      await vsg(['verify', SITE], { home });
      const line = /vsg-verify=[0-9a-f]{64}/.exec((await vsg(['verify', SITE], { home })).text)[0];
      app.setProof(line);
      const out = dir('out');
      const run = await vsg(['url', SITE, '--active', '--repo', makeRepo({ resources: null, env: own }), '--out', out], { home, checks: checks(), fetchImpl, resolver: net.resolver });
      assert.equal(coverageOf(readDoc(out), 'live-supabase-exposure').status, status, run.text);
      assert.equal(asked.length > 0, status === 'ran');
    }
  } finally { await stopSample(app, db); }
});

test('--offline or VSG_OFFLINE=1 with a URL is a usage error and nothing is sent, active or not', async () => {
  const app = await startSampleApp();
  try {
    const home = makeHome([app.origin]);
    const repo = makeRepo({});
    for (const [argv, env] of [
      [['release', repo, '--url', app.url, '--offline']],
      [['release', repo, '--url', app.url], { VSG_OFFLINE: '1' }],
      [['url', app.url], { VSG_OFFLINE: '1' }],
      [['url', app.url, '--active', '--repo', repo], { VSG_OFFLINE: '1' }],
      [['verify', 'https://app.example.test', '--check'], { VSG_OFFLINE: '1' }],
    ]) {
      const r = await vsg(argv, { home, env, checks: checks() });
      assert.equal(r.code, 3, `${argv.join(' ')}: ${r.text}`);
      assert.match(r.text, /cannot be combined with --offline/);
    }
    assert.equal(app.hits.length, 0);
  } finally { await stopSample(app); }
});

test('a token in a path or query reaches no output, and a changed list is not reported as fixed', async () => {
  const token = 'Tk9'.repeat(10);
  const other = 'Ab1'.repeat(10);
  const share = (broken, doc) => (_req, res, who) => { const ok = who === 'A' || (broken && who === 'B'); res.writeHead(ok ? 200 : 404, { 'content-type': 'application/json' }); res.end(ok ? `{"doc":"${doc}-document-1","by":"${doc}@example.test"}` : '{}'); };
  const app = await startSampleApp({ mode: 'fixed', routes: { [`/api/share/${token}`]: share(true, 'one'), [`/api/share/${other}`]: share(false, 'two'), '/api/file': share(false, 'three') } });
  try {
    const home = makeHome([app.origin]);
    const list = (resources) => makeRepo({ supabase: false, resources, sessionCheck: '/api/me' });
    const repo = list([`/api/share/${token}`, '/api/file?sig=s3cr3t&v=2']);
    const [first, second, third] = [dir('out'), dir('out'), dir('out')];
    const run = async (target, out, extra = []) => { const r = await vsg(['release', target, '--url', app.url, '--active', '--out', out, ...extra], { home, env: accountEnv(app), checks: checks() }); return r; };
    const one = await run(repo, first);
    assert.equal(one.code, 1, one.text);
    assert.deepEqual(coverageOf(readDoc(first), 'live-isolation').subjects.filter((s) => s.id.startsWith('live-resource')).map((s) => s.id.replace(/\[hidden-k[0-9a-f]{8}\]/, '[hidden]')), ['live-resource:GET /api/file', 'live-resource:GET /api/share/[hidden]']);
    const same = await run(repo, second, ['--compare', first]);
    assert.equal(readDoc(second).comparison.items.find((i) => i.previous).state, 'still_present', same.text);
    // the leaking address was swapped for another one, which gets another mark
    const swapped = await run(list([`/api/share/${other}`]), third, ['--compare', first]);
    assert.equal(swapped.code, 2, swapped.text);
    assert.match(swapped.text, /1 earlier must-fix finding could not be verified/);
    assert.equal(readDoc(third).comparison.items.find((i) => i.previous).state, 'cannot_verify');
    const everything = [allText(first), allText(second), allText(third), one.text, same.text].join('\n');
    for (const value of [token, other, 's3cr3t']) assert.ok(!everything.includes(value), value);
  } finally { await stopSample(app); }
});
