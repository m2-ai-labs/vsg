// Served JavaScript, live checks on the fixture site, target registration and release --url.
// Every request in this file goes to a local fixture server on 127.0.0.1.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { exec, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { main } from '../src/cli/index.mjs';
import { discoverChecks } from '../src/core/checks.mjs';
import { scrubText } from '../src/core/findings.mjs';
import { analyzeCookies, analyzeCors, analyzeHeaders } from '../src/live/analyze.mjs';
import { createSession } from '../src/live/session.mjs';
import { inspectJwts } from '../src/live/secrets.mjs';
import dnsMail, { registrableDomain } from '../src/checks/dns-mail/index.mjs';
import { startLiveApp, makeJwt } from './fixtures/live-app/server.mjs';
import { blockingFinding, makeSecrets, rm, tmp } from './helpers/index.mjs';
import { resolveTool } from '../src/core/installer.mjs';
import { loadRegistry } from '../src/core/registry.mjs';

// These tests cover the tool-backed checks, which are part of the extended profile (--extended).
process.env.VSG_EXTENDED = '1';

// These end-to-end tests run the real live-js-secrets check, which needs Betterleaks (vsg setup).
const needsBetterleaks = { skip: resolveTool(loadRegistry().get('betterleaks')) ? false : 'betterleaks is not installed: run vsg setup' };

const bin = fileURLToPath(new URL('../bin/vsg.mjs', import.meta.url));
let work;
before(() => { work = tmp('vsg-live-'); });
after(() => rm(work));

let counter = 0;
const newHome = (targets) => {
  const home = path.join(work, `home${counter++}`);
  fs.mkdirSync(home);
  if (targets) fs.writeFileSync(path.join(home, 'targets.json'), JSON.stringify(targets));
  return home;
};
const registered = (app, extra = {}) => newHome({ targets: [{ product: 'fixture-app', origins: [app.origin], environment: 'local', ...extra }] });
const outDir = (home, app) => path.join(home, 'url', `127.0.0.1_${app.port}`);

async function vsg(argv, { home, cwd = work, checks } = {}) {
  const out = [];
  const err = [];
  const code = await main(argv, { stdout: (l) => out.push(l), stderr: (l) => err.push(l), cwd, env: { ...process.env, VSG_HOME: home }, checks });
  return { code, out, err, text: out.join('\n') };
}
const readFindings = (dir) => JSON.parse(fs.readFileSync(path.join(dir, 'findings.json'), 'utf8'));
const runDiagnostic = (home, app) => {
  const dir = outDir(home, app);
  if (!fs.existsSync(dir)) return 'diagnostic: no output directory was produced';
  const coveragePath = path.join(dir, 'coverage.json');
  const reportPath = path.join(dir, 'report.md');
  if (![path.join(dir, 'findings.json'), coveragePath, reportPath].every((file) => fs.existsSync(file))) {
    return 'diagnostic: findings, coverage, and report outputs were incomplete';
  }
  const findings = readFindings(dir);
  const coverage = JSON.parse(fs.readFileSync(coveragePath, 'utf8'));
  const reportHeadline = fs.readFileSync(reportPath, 'utf8').split(/\r?\n/, 1)[0].slice(0, 200);
  const allChecks = coverage.checks ?? [];
  const checks = allChecks.slice(0, 32).map(({ id, status, required, reason }) => ({
    id: String(id ?? '').slice(0, 80),
    status: String(status ?? '').slice(0, 40),
    required: Boolean(required),
    reason: scrubText(String(reason ?? '')).replace(/[\r\n\t]+/g, ' ').slice(0, 180),
  }));
  return `diagnostic: verdict=${String(findings.verdict ?? 'unknown').slice(0, 40)}; report=${scrubText(reportHeadline)}; checks=${checks.length}/${allChecks.length} ${JSON.stringify(checks)}`;
};
const rules = (doc) => doc.findings.map((f) => f.sources[0].ruleId);
const walk = (dir) => fs.readdirSync(dir, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(path.join(dir, e.name)) : [path.join(dir, e.name)]));
const allText = (dir) => walk(dir).map((f) => fs.readFileSync(f, 'utf8')).join('\n');

// ---- registration ----

test('an unregistered origin exits 3 before any request, including a registered host on another port', async () => {
  const app = await startLiveApp();
  try {
    const empty = spawnSync(process.execPath, [bin, 'url', app.url], { encoding: 'utf8', env: { ...process.env, VSG_HOME: newHome() } });
    assert.equal(empty.status, 3);
    assert.match(empty.stderr, /not a registered target, so no request was made/);
    const otherPort = newHome({ targets: [{ product: 'p', origins: [`http://127.0.0.1:${app.port + 1}`], environment: 'local' }] });
    assert.equal(spawnSync(process.execPath, [bin, 'url', app.url], { encoding: 'utf8', env: { ...process.env, VSG_HOME: otherPort } }).status, 3);
    assert.equal((await vsg(['release', work, '--url', app.url], { home: newHome() })).code, 3);
    assert.equal(app.hits.length, 0, 'the fixture server saw no request at all');
    assert.equal((await vsg(['url'], { home: newHome() })).code, 3, 'a missing URL is a usage error');
    assert.equal(fs.existsSync(path.join(newHome(), 'url')), false);
  } finally { await app.close(); }
});

test('a registered origin runs and the report names the authorizing entry; the "active" field is ignored with a note', needsBetterleaks, async () => {
  const app = await startLiveApp({ mode: 'hardened' });
  try {
    const home = registered(app, { active: true });
    const r = await vsg(['url', app.url, '--rate', '50'], { home });
    assert.equal(r.code, 0, `${r.err.join('\n')}\n${runDiagnostic(home, app)}`);
    assert.ok(r.err.some((l) => /"active" field is ignored/.test(l)));
    const report = fs.readFileSync(path.join(outDir(home, app), 'report.md'), 'utf8');
    assert.match(report, /Authorized by: .*targets\.json: product "fixture-app", origin http:\/\/127\.0\.0\.1:\d+, environment local/);
    assert.equal(readFindings(outDir(home, app)).authorization.includes('fixture-app'), true);
  } finally { await app.close(); }
});

test('a repository vsg.config.json urls entry authorizes a run, and says so', needsBetterleaks, async () => {
  const app = await startLiveApp({ mode: 'hardened' });
  try {
    const repo = path.join(work, 'cfg-repo');
    fs.mkdirSync(repo);
    fs.writeFileSync(path.join(repo, 'vsg.config.json'), JSON.stringify({ urls: [app.origin] }));
    const home = newHome();
    const out = path.join(work, 'cfg-out');
    const r = await vsg(['url', app.url, '--repo', repo, '--out', out], { home });
    assert.equal(r.code, 0, r.err.join('\n'));
    assert.match(fs.readFileSync(path.join(out, 'report.md'), 'utf8'), /Authorized by: .*vsg\.config\.json: urls entry for http:\/\/127\.0\.0\.1:\d+/);
    // a config entry is not a local registration: it may not raise the request rate
    assert.equal((await vsg(['url', app.url, '--repo', repo, '--rate', '10'], { home })).code, 3);
  } finally { await app.close(); }
});

// ---- weak and hardened fixture ----

test('weak mode: every expected finding is reported, blocking ones block, and no secret value reaches any output', needsBetterleaks, async () => {
  const app = await startLiveApp({ mode: 'weak' });
  try {
    const home = registered(app);
    const r = await vsg(['url', app.url, '--rate', '50'], { home });
    assert.equal(r.code, 1, r.err.join('\n'));
    assert.match(r.out[0], /^BLOCKED: \d+ must-fix findings?$/);
    const doc = readFindings(outDir(home, app));
    const found = rules(doc);
    for (const rule of ['header-content-security-policy', 'header-x-content-type-options', 'header-frame-protection', 'header-referrer-policy', 'header-permissions-policy',
      'cookie-flags', 'cors-reflected-credentials', 'exposed-env', 'exposed-vcs', 'source-map', 'github-pat', 'supabase-service-role-jwt']) {
      assert.ok(found.includes(rule), `weak mode reports ${rule}; got ${found.join(', ')}`);
    }
    const byRule = (rule) => doc.findings.find((f) => f.sources[0].ruleId === rule);
    for (const rule of ['cors-reflected-credentials', 'exposed-env', 'exposed-vcs', 'github-pat', 'supabase-service-role-jwt']) assert.equal(byRule(rule).blocking, true, `${rule} blocks`);
    for (const rule of ['header-content-security-policy', 'cookie-flags', 'source-map']) assert.equal(byRule(rule).blocking, false, `${rule} only warns`);
    assert.equal(byRule('exposed-env').severity, 'high');
    assert.equal(byRule('github-pat').severity, 'critical');
    assert.equal(byRule('supabase-service-role-jwt').severity, 'critical');
    assert.ok(!found.includes('header-strict-transport-security'), 'HSTS only applies to https');
    // the anon key and project URL are recorded in evidence only
    const supa = JSON.parse(fs.readFileSync(path.join(outDir(home, app), 'raw', 'live-js-secrets', 'supabase.json'), 'utf8'));
    assert.deepEqual(supa.projects, [app.secrets.ref]);
    assert.equal(supa.anonKeys.length, 1);
    assert.ok(!found.some((x) => /anon/.test(x)));
    // only ordinary reads, and no secret, cookie or env value is stored anywhere
    assert.ok(app.hits.every((h) => h.method === 'GET'), 'only GET requests were sent');
    const text = allText(outDir(home, app)) + r.text;
    const s = app.secrets;
    for (const v of [s.chunkKey, s.serviceRole, s.anon, s.sessionId, ...Object.values(s.envValues)]) assert.ok(!text.includes(v), 'no secret, token, cookie or env value in outputs');
  } finally { await app.close(); }
});

test('hardened mode: none of the weak-mode findings, exit 0, and the public anon key is not reported', needsBetterleaks, async () => {
  const app = await startLiveApp({ mode: 'hardened' });
  try {
    const home = registered(app);
    const r = await vsg(['url', app.url, '--rate', '50', '--json'], { home });
    assert.equal(r.code, 0, r.err.join('\n'));
    const summary = JSON.parse(r.out[0]);
    assert.equal(summary.verdict, 'PASS');
    assert.equal(summary.exitCode, 0);
    const doc = readFindings(outDir(home, app));
    assert.deepEqual(doc.findings, []);
    const supa = JSON.parse(fs.readFileSync(path.join(outDir(home, app), 'raw', 'live-js-secrets', 'supabase.json'), 'utf8'));
    assert.equal(supa.anonKeys.length, 1, 'the anon key is recorded for review');
    assert.ok(!allText(outDir(home, app)).includes(app.secrets.anon));
  } finally { await app.close(); }
});

test('an entry page that cannot be read makes both required live checks not_run, so the verdict is INCOMPLETE', async () => {
  const app = await startLiveApp();
  try {
    const home = registered(app);
    const r = await vsg(['url', `${app.origin}/missing-page`, '--rate', '50'], { home });
    assert.equal(r.code, 2);
    assert.match(r.text, /Did not run: the live site check \(required\): .*HTTP 404/);
    assert.match(r.text, /Did not run: the served JavaScript check \(required\)/);
  } finally { await app.close(); }
});

// ---- soft 404 baseline, rate limit, request rules ----

test('soft-404 baseline: a site that answers every path with 200 is not flagged, even when the page looks like a SQL dump', needsBetterleaks, async () => {
  const app = await startLiveApp({ mode: 'hardened', soft404: { body: 'CREATE TABLE notes (id int); -- generic placeholder', type: 'text/plain' } });
  try {
    const home = registered(app);
    const r = await vsg(['url', app.url, '--rate', '50'], { home });
    const doc = readFindings(outDir(home, app));
    assert.deepEqual(rules(doc).filter((x) => x.startsWith('exposed-')), []);
    assert.equal(r.code, 0, r.text);
    const probes = JSON.parse(fs.readFileSync(path.join(outDir(home, app), 'raw', 'live-basic', 'summary.json'), 'utf8'));
    assert.equal(probes.soft404BaselineStatus, 200);
    assert.ok(probes.sensitiveFilesProbed.length <= 15 && probes.sensitiveFilesProbed.length >= 14);
  } finally { await app.close(); }
});

test('the rate limit holds: at most 2 requests per second by default, shared by every caller; only GET; only the registered origin', async () => {
  const app = await startLiveApp();
  try {
    const s = createSession({ origin: app.origin, url: app.url });
    assert.equal(s.rps, 2);
    await Promise.all(Array.from({ length: 5 }, () => s.get('/static/app.js')));
    const t = app.hits.map((h) => h.t);
    assert.equal(t.length, 5);
    for (let i = 1; i < t.length; i++) assert.ok(t[i] - t[i - 1] >= 450, `gap ${t[i] - t[i - 1]} ms is at least ~500 ms`);
    await assert.rejects(s.get('http://127.0.0.1:1/x'), /outside the registered origin/);
    await assert.rejects(s.get('/', { method: 'POST' }), /only send GET, not POST/);
    await assert.rejects(s.get('/', { method: 'HEAD' }), /only send GET, not HEAD/);
    assert.equal(app.hits.length, 5);
  } finally { await app.close(); }
});

test('a faster rate is refused unless the origin is a loopback target registered as local', async () => {
  const app = await startLiveApp();
  try {
    const staging = newHome({ targets: [{ product: 'p', origins: [app.origin], environment: 'staging' }] });
    assert.equal((await vsg(['url', app.url, '--rate', '10'], { home: staging })).code, 3);
    assert.equal((await vsg(['url', app.url, '--rate', '0'], { home: registered(app) })).code, 3);
    assert.equal(app.hits.length, 0);
  } finally { await app.close(); }
});

// ---- pure analyzers ----

test('analyzers: https headers, CSP unsafe-inline, wildcard and reflected CORS, cookie flags', () => {
  const h = (o) => new Headers(o);
  const bare = analyzeHeaders(h({}), 'https://app.example.com/').map((f) => `${f.ruleId}:${f.severity}`);
  assert.ok(bare.includes('header-strict-transport-security:medium') && bare.includes('header-content-security-policy:medium'));
  const inline = analyzeHeaders(h({ 'strict-transport-security': 'max-age=31536000', 'content-security-policy': "default-src 'self'; script-src 'self' 'unsafe-inline'; frame-ancestors 'none'", 'x-content-type-options': 'nosniff', 'referrer-policy': 'no-referrer', 'permissions-policy': 'camera=()' }), 'https://app.example.com/');
  assert.deepEqual(inline.map((f) => `${f.ruleId}:${f.severity}`), ['header-csp-unsafe-inline:low']);
  const nonce = analyzeHeaders(h({ 'strict-transport-security': 'max-age=31536000', 'content-security-policy': "script-src 'self' 'unsafe-inline' 'nonce-abc'; frame-ancestors 'none'", 'x-content-type-options': 'nosniff', 'referrer-policy': 'no-referrer', 'permissions-policy': 'camera=()' }), 'https://app.example.com/');
  assert.deepEqual(nonce, []);
  assert.equal(analyzeCors(h({ 'access-control-allow-origin': '*' }), 'https://a/')[0].severity, 'medium');
  assert.equal(analyzeCors(h({ 'access-control-allow-origin': 'https://untrusted.example', 'access-control-allow-credentials': 'true' }), 'https://a/')[0].severity, 'high');
  assert.deepEqual(analyzeCors(h({ 'access-control-allow-origin': 'https://app.example.com' }), 'https://a/'), []);
  const c = analyzeCookies(['sid=abc123; Path=/', 'theme=dark; Path=/; Secure; SameSite=Lax', 'sb-token=x; Secure; HttpOnly; SameSite=Strict'], 'https://a/');
  assert.deepEqual(c.map((f) => [f.key, f.severity]), [['cookie:sid', 'medium']]);
  assert.ok(!JSON.stringify(c).includes('abc123'), 'cookie values are never recorded');
});

// ---- JWT service_role detection ----

test('JWTs are decoded: service_role and anon roles are told apart, and opaque JWT-looking text is ignored', () => {
  const ref = 'abcdefghijklmnopqrst';
  const service = makeJwt('service_role', ref);
  const anon = makeJwt('anon', ref);
  const found = inspectJwts(`var a="${anon}"; var b = '${service}'; var c="eyJhbGciOiJIUzI1NiJ9.notjson.signaturesignature"`);
  assert.deepEqual(found.map((j) => j.role).sort(), ['anon', 'service_role']);
  assert.ok(found.every((j) => j.ref === ref && j.redacted.includes('[redacted')));
  assert.deepEqual(inspectJwts('no tokens here'), []);
  const secrets = makeSecrets();
  assert.deepEqual(inspectJwts(secrets.jwt).map((j) => j.role), [null], 'a token with no role claim decodes with role null');
});

// ---- dns-mail ----

const enodata = () => Object.assign(new Error('no data'), { code: 'ENODATA' });
const resolver = ({ txt = {}, caa = [], fail } = {}) => {
  const queried = [];
  return {
    queried,
    resolveTxt: async (n) => { queried.push(n); if (fail) throw Object.assign(new Error('timeout'), { code: fail }); if (n in txt) return txt[n]; throw enodata(); },
    resolveCaa: async (n) => { queried.push(`CAA ${n}`); if (!caa.length) throw enodata(); return caa; },
  };
};
const dnsRun = (hostname, r) => dnsMail.run({ live: { hostname, resolver: r } });

test('dns-mail: missing SPF and DMARC are Medium, p=none is Low, missing CAA is Info, complete records are clean', async () => {
  const none = await dnsRun('app.example.com', resolver());
  assert.deepEqual(none.findings.map((f) => `${f.ruleId}:${f.severity}`).sort(), ['caa-missing:info', 'dmarc-missing:medium', 'spf-missing:medium']);
  const monitoring = await dnsRun('app.example.com', resolver({ txt: { 'example.com': [['v=spf1 -all']], '_dmarc.example.com': [['v=DMARC1; p=none; rua=mailto:a@example.com']] }, caa: [{ critical: 0, issue: 'letsencrypt.org' }] }));
  assert.deepEqual(monitoring.findings.map((f) => `${f.ruleId}:${f.severity}`), ['dmarc-none:low']);
  const good = await dnsRun('example.com', resolver({ txt: { 'example.com': [['v=spf1 include:_spf.mail.example ', '-all']], '_dmarc.example.com': [['v=DMARC1; p=reject']] }, caa: [{ critical: 0, issue: 'letsencrypt.org' }] }));
  assert.deepEqual(good.findings, []);
  assert.equal(good.status, 'ran');
});

test('dns-mail: registrable domain, resolver failure is not_run, and IPs or localhost are not applicable', async () => {
  assert.equal(registrableDomain('a.b.example.com'), 'example.com');
  assert.equal(registrableDomain('shop.example.co.uk'), 'example.co.uk');
  const r = resolver();
  await dnsRun('www.shop.example.co.uk', r);
  assert.ok(r.queried.includes('_dmarc.example.co.uk'));
  const failed = await dnsRun('app.example.com', resolver({ fail: 'ETIMEOUT' }));
  assert.equal(failed.status, 'not_run');
  assert.match(failed.reason, /ETIMEOUT/);
  for (const host of ['127.0.0.1', 'localhost', 'app.localhost', '[::1]']) assert.equal(dnsMail.applies({ live: { hostname: host } }).applies, false, host);
  assert.equal(dnsMail.applies({ live: { hostname: 'app.example.com' } }), true);
  assert.deepEqual(dnsMail.requiredIn, [], 'optional');
});

// ---- release --url ----

/** Real live checks, with every other release check replaced by a clean stub so the test needs no scanner or network. */
async function releaseChecks(overrides = {}) {
  const real = await discoverChecks();
  const stub = (c) => ({ ...c, applies: () => true, run: async () => ({ status: 'ran', reason: '', findings: overrides[c.id] ?? [], evidence: {} }) });
  const live = new Set(['live-basic', 'live-js-secrets', 'dns-mail']);
  const checks = real.filter((c) => c.modes.includes('release')).map((c) => (live.has(c.id) ? c : stub(c)));
  checks.push(stub({ id: 'agent-review', title: 'stub', modes: ['deep', 'release'], requiredIn: ['deep'] }));
  return checks;
}
const releaseRepo = () => {
  const repo = path.join(work, `release-repo${counter++}`);
  fs.mkdirSync(repo);
  fs.writeFileSync(path.join(repo, 'index.js'), 'console.log("hi");\n');
  return repo;
};

test('release --url: deep and the passive URL checks run together; a hardened target passes and a weak one blocks, in one set of outputs', needsBetterleaks, async () => {
  const checks = await releaseChecks();
  const hardened = await startLiveApp({ mode: 'hardened' });
  const weak = await startLiveApp({ mode: 'weak' });
  try {
    const repo = releaseRepo();
    const ok = await vsg(['release', repo, '--url', hardened.url, '--rate', '50', '--no-validate'], { home: registered(hardened), checks });
    assert.equal(ok.code, 0, `${ok.text}\n${ok.err.join('\n')}`);
    assert.match(ok.out[0], /^PASS:/);
    const coverage = readFindings(path.join(repo, '.vsg')).checks;
    for (const id of ['live-basic', 'live-js-secrets', 'sbom', 'project-scripts', 'secrets-history']) assert.equal(coverage.find((c) => c.id === id)?.status, 'ran', id);

    const bad = await vsg(['release', repo, '--url', weak.url, '--rate', '50', '--no-validate'], { home: registered(weak), checks: await releaseChecks({ 'secrets-tree': [blockingFinding(makeSecrets().github)] }) });
    assert.equal(bad.code, 1);
    const doc = readFindings(path.join(repo, '.vsg'));
    assert.equal(doc.mode, 'release');
    assert.ok(doc.findings.some((f) => f.check === 'secrets-tree') && doc.findings.some((f) => f.check === 'live-basic') && doc.findings.some((f) => f.check === 'live-js-secrets'), 'repository and live findings share one output');
    assert.match(fs.readFileSync(path.join(repo, '.vsg', 'report.md'), 'utf8'), /Authorized by:/);
  } finally { await hardened.close(); await weak.close(); }
});

test('release without --url cannot pass: the required live checks are did-not-run (INCOMPLETE); an unregistered --url exits 3', async () => {
  const checks = await releaseChecks();
  const r = await vsg(['release', releaseRepo(), '--no-validate'], { home: newHome(), checks });
  assert.equal(r.code, 2);
  assert.match(r.text, /Did not run: the live site check \(required\): No target URL was given/);
  assert.ok(r.err.some((l) => /No --url was given/.test(l)));
  const none = await vsg(['release', path.join(work, 'nope')], { home: newHome(), checks });
  assert.equal(none.code, 3);
});

test('vsg url takes --extended, which selects the check of keys in served JavaScript', async () => {
  const app = await startLiveApp();
  const saved = process.env.VSG_EXTENDED;
  delete process.env.VSG_EXTENDED;
  try {
    for (const [argv, ran] of [[['url', app.url, '--json'], false], [['url', app.url, '--extended', '--json'], true]]) {
      const home = registered(app);
      const run = await vsg(argv, { home });
      assert.notEqual(run.code, 3, run.err.join('\n'));
      assert.equal(readFindings(outDir(home, app)).checks.some((c) => c.id === 'live-js-secrets'), ran, argv.join(' '));
    }
  } finally { if (saved !== undefined) process.env.VSG_EXTENDED = saved; await app.close(); }
});

test('a live finding gives the command that checks it again, and that command works when copied', async () => {
  let fixed = false;
  const server = http.createServer((req, res) => {
    if (req.url !== '/') { res.writeHead(404); return res.end(); }
    res.writeHead(200, { 'content-type': 'text/html', ...(fixed ? { 'x-content-type-options': 'nosniff' } : {}) });
    res.end('<html><title>t</title></html>');
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const origin = `http://127.0.0.1:${server.address().port}`;
  const home = newHome({ targets: [{ product: 'p', origins: [origin], environment: 'local' }] });
  const env = { ...process.env, VSG_HOME: home, VSG_EXTENDED: '' };
  // the output folder has a space, so the command only works if it is quoted
  const out = path.join(work, `first run ${counter++}`);
  const checks = (await discoverChecks()).filter((c) => c.id === 'live-basic');
  const run = (command) => new Promise((resolve) => exec(`"${process.execPath}" "${bin}" ${command.slice('vsg '.length)}`, { env, cwd: work }, (e, stdout) => resolve({ code: e?.code ?? 0, stdout })));
  try {
    const text = [];
    await main(['url', origin, '--out', out], { stdout: (l) => text.push(l), stderr: () => {}, cwd: work, env, checks });
    const header = readFindings(out).findings.find((f) => f.sources[0].ruleId === 'header-x-content-type-options');
    const command = / (vsg url .*)$/.exec(header.verify)?.[1];
    assert.ok(command, header.verify);
    assert.ok(command.startsWith(`vsg url ${origin} --compare `), command);

    fixed = true;
    const again = await run(command);
    assert.match(again.stdout, /Since the earlier run: 1 fixed, \d+ still present, 0 new, 0 cannot be verified\./, again.stdout);
  } finally { server.closeAllConnections(); server.close(); }
});

test('vsg url --compare never calls a finding fixed because another site does not have it', async () => {
  const site = async (headers) => {
    const server = http.createServer((req, res) => { if (req.url !== '/') { res.writeHead(404); return res.end(); } res.writeHead(200, { 'content-type': 'text/html', ...headers }); res.end('<html></html>'); });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    return { server, origin: `http://127.0.0.1:${server.address().port}` };
  };
  const [bad, other] = [await site({}), await site({ 'x-content-type-options': 'nosniff' })];
  const home = newHome({ targets: [{ product: 'p', origins: [bad.origin, other.origin], environment: 'local' }] });
  const checks = (await discoverChecks()).filter((c) => c.id === 'live-basic');
  const [first, second] = [path.join(work, `o${counter++}`), path.join(work, `o${counter++}`)];
  try {
    await vsg(['url', bad.origin, '--out', first], { home, checks });
    await vsg(['url', other.origin, '--out', second, '--compare', first], { home, checks });
    const doc = readFindings(second);
    assert.equal(doc.comparison.counts.fixed, 0, JSON.stringify(doc.comparison));
    assert.match(doc.comparison.items.find((i) => i.state === 'cannot_verify').reason, /another site/);
  } finally { for (const s of [bad.server, other.server]) { s.closeAllConnections(); s.close(); } }
});
