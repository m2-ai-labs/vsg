// False-alarm tuning (secrets): low-signal generic hits, placeholder and local-URI suppression, the Supabase demo key, history grouping and
// "history only", long base64 runs, large bundles, public-by-design env names, and the provider-rule guardrail.
// Betterleaks output is recorded-shape JSON with generated placeholder values; the real tool is not run here.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import history, { groupHistoryHits } from '../src/checks/secrets-history/index.mjs';
import tree, { largeBundles } from '../src/checks/secrets-tree/index.mjs';
import { envExposure, publicByDesign } from '../src/checks/env-exposure/env.mjs';
import { insideBase64Run, isLocalHost, isPlaceholderValue, isSupabaseDemoJwt, jwtClaims, supabasePublicKeyKind } from '../src/checks/_lib/secrets.mjs';
import { makeFinding } from '../src/core/findings.mjs';
import { applyPolicy } from '../src/core/gate.mjs';
import { runProcess } from '../src/core/runner.mjs';
import { makeSecretRepo } from './helpers/secrets-repo.mjs';
import { rm, tmp } from './helpers/index.mjs';

let work;
let n = 0;
before(() => { work = tmp('vsg-tuning-secrets-'); });
after(() => rm(work));
const dirFor = () => path.join(work, `r${n++}`);
const put = (root, rel, data) => { fs.mkdirSync(path.dirname(path.join(root, rel)), { recursive: true }); fs.writeFileSync(path.join(root, rel), data); };

function fakeCtx(repo, { reports = {}, mode = 'scan', calls = [] } = {}) {
  return {
    repo, mode, flags: {}, registry: new Map([['betterleaks', { version: '1.9.0' }]]),
    runProcess: (o) => runProcess(o),
    runTool: async (_name, args, o = {}) => {
      calls.push({ args, cwd: o.cwd, config: fs.readFileSync(args[args.indexOf('-c') + 1], 'utf8') });
      return { status: 'ran', exitCode: reports[args[0]] ? 1 : 0, stdout: reports[args[0]] ?? '[]', stderr: '' };
    },
  };
}
const gated = (res, check) => applyPolicy(res.findings.map((f) => makeFinding(f, check)));
const hit = (RuleID, File, Secret, extra = {}) => ({
  RuleID, Description: `${RuleID} test`, File, StartLine: 2, Secret, Entropy: 4.5, Attributes: { confidence: 'medium' }, ...extra,
});
const report = (...hits) => JSON.stringify(hits);
const b64 = (n2) => 'Qk9yaW5nTm90UmVhbERhdGE'.repeat(Math.ceil(n2 / 23)).slice(0, n2);
const jwt = (claims) => ['{"alg":"HS256","typ":"JWT"}', JSON.stringify(claims), 'signature-part-0001'].map((p) => Buffer.from(p).toString('base64url')).join('.');
const jwtParts = (header, claims) => [header, claims, 'signature-part-0001'].map((p) => Buffer.from(p).toString('base64url')).join('.');
const HIGH_ENTROPY = 'Zq8vK2mX9pL4tR7wNb3Hc6Yd';

// ---- 1. low-signal generic hits ----
test('generic hits with low confidence or entropy under 3.5 are Medium and non-blocking; strong generic and every provider rule keep current behavior', async () => {
  const repo = dirFor();
  put(repo, 'a.txt', 'x');
  const res = await tree.run(fakeCtx(repo, {
    reports: {
      dir: report(
        hit('generic-api-key', 'src/a.js', HIGH_ENTROPY, { Attributes: { confidence: 'low' } }),
        hit('generic-password', 'src/b.js', 'Mx7Kp2Lq9Rt4Vw8Z', { Entropy: 3.2 }),
        hit('generic-api-key', 'src/c.js', 'Pq3Wn8Xr5Ty2Ub7Ke6', { Entropy: 4.4 }),
        hit('generic-api-key', 'src/d.js', 'Gh5Jk9Lm2Np4Qr8St', { Entropy: 3.0, Attributes: { confidence: 'high' }, ValidationStatus: 'valid' }),
        hit('stripe-access-token', 'src/e.js', 'Vb4Nm7Cx1Zl9Kj3Hg5', { Entropy: 2.0, Attributes: { confidence: 'low' } }),
      ),
    },
  }));
  const f = gated(res, 'secrets-tree');
  const by = (file) => f.find((x) => x.location.file === file);
  assert.deepEqual([by('src/a.js').severity, by('src/a.js').blocking], ['medium', false], 'low confidence');
  assert.deepEqual([by('src/b.js').severity, by('src/b.js').blocking], ['medium', false], 'entropy 3.2 is under 3.5');
  assert.match(by('src/a.js').description, /does not block/);
  assert.deepEqual([by('src/c.js').severity, by('src/c.js').blocking], ['critical', true], 'medium confidence and high entropy: unchanged');
  assert.deepEqual([by('src/d.js').severity, by('src/d.js').blocking], ['critical', true], 'a validated live credential always blocks');
  assert.deepEqual([by('src/e.js').severity, by('src/e.js').blocking], ['critical', true], 'provider rules are never downgraded, even at low confidence and entropy');
});

// ---- 1b. placeholders and local URIs ----
test('generic hits whose value is a common placeholder or whose credential URI points at a local host are suppressed and counted', async () => {
  const repo = dirFor();
  put(repo, 'a.txt', 'x');
  const uri = (host, extra = {}) => hit('generic-credential-uri', 'src/db.js', HIGH_ENTROPY + host, { Match: `postgres://app:${HIGH_ENTROPY}@${host}:5432/db`, CaptureGroups: { host }, ...extra });
  const res = await tree.run(fakeCtx(repo, {
    reports: {
      dir: report(
        ...['postgres', 'Password', 'SECRET', 'pass', 'changeme', 'Example', 'test', 'admin', 'root'].map((v, i) => hit('generic-password', `src/p${i}.js`, v)),
        uri('localhost'), uri('127.0.0.1'), uri('[::1]'), uri('db.local'), uri('host.docker.internal'),
        hit('generic-credential-uri', 'src/parsed.js', 'Fk6Hn2Bv8Cx4Zs9Q', { Match: 'mysql://root:Fk6Hn2Bv8Cx4Zs9Q@localhost:3306/x' }),
        uri('db.production.example.com'), // a real host: kept
        hit('generic-password', 'src/real.js', 'Rt7Yu3Io9Pl5Kj1Hg'), // not a placeholder: kept
        hit('stripe-access-token', 'src/prov.js', 'test'), // provider rule with a placeholder-like value: never suppressed
        hit('aws-access-token', 'src/prov2.js', HIGH_ENTROPY, { Match: `https://u:${HIGH_ENTROPY}@localhost/x`, CaptureGroups: { host: 'localhost' } }),
      ),
    },
  }));
  assert.deepEqual(res.findings.filter((x) => x.category === 'secret').map((x) => x.location.file).sort(), ['src/db.js', 'src/prov.js', 'src/prov2.js', 'src/real.js']);
  assert.equal(res.evidence.suppressed.placeholder, 9);
  assert.equal(res.evidence.suppressed.localUri, 6);
  assert.deepEqual(['postgres', 'password', 'secret', 'pass', 'changeme', 'example', 'test', 'admin', 'root'].map(isPlaceholderValue), Array(9).fill(true));
  assert.equal(isPlaceholderValue('postgres123'), false);
  for (const h of ['localhost', '127.0.0.1', '::1', '[::1]', 'x.local', 'host.docker.internal']) assert.equal(isLocalHost(h), true, h);
  for (const h of ['db.example.com', 'locally.com', '10.0.0.5', '']) assert.equal(isLocalHost(h), false, h);
});

// ---- 1c. Supabase demo JWT ----
test('the Supabase local demo key is not a secret: reported once as info, while a real service-role token still blocks', async () => {
  const repo = dirFor();
  put(repo, 'a.txt', 'x');
  const demo = jwt({ iss: 'supabase-demo', role: 'service_role', exp: 1983812996 });
  const real = jwt({ iss: 'supabase', ref: 'abcdefghijklmnop', role: 'service_role' });
  assert.equal(isSupabaseDemoJwt(demo), true);
  assert.equal(isSupabaseDemoJwt(real), false);
  assert.equal(jwtClaims('not.a.jwt'), null);
  const res = await tree.run(fakeCtx(repo, { reports: { dir: report(hit('jwt', 'scripts/a.mjs', demo), hit('jwt', 'scripts/b.ts', demo), hit('jwt', 'src/real.js', real)) } }));
  const f = gated(res, 'secrets-tree');
  assert.equal(f.filter((x) => x.sources[0].ruleId === 'jwt').length, 1);
  assert.deepEqual([f.find((x) => x.sources[0].ruleId === 'jwt').location.file, f.find((x) => x.sources[0].ruleId === 'jwt').blocking], ['src/real.js', true]);
  const info = f.filter((x) => x.sources[0].ruleId === 'supabase-demo-jwt');
  assert.equal(info.length, 1, 'reported once');
  assert.deepEqual([info[0].severity, info[0].blocking], ['info', false]);
  assert.match(info[0].evidence, /2 occurrence\(s\)/);
  assert.equal(res.evidence.suppressed.demoJwt, 2);
  assert.ok(!JSON.stringify(res).includes(demo.slice(0, 40)), 'the token itself never reaches the output');
});

// ---- 2. history: grouping and history only ----
test('history: the same value in many files and commits is one finding listing them all', async () => {
  const g = dirFor();
  makeSecretRepo(g, 'clean');
  const v = HIGH_ENTROPY;
  const hist = report(
    hit('github-pat', 'a/one.js', v, { Commit: 'a'.repeat(40) }), hit('github-pat', 'a/one.js', v, { Commit: 'b'.repeat(40) }),
    hit('github-pat', 'b/two.js', v, { Commit: 'c'.repeat(40) }), hit('github-pat', 'c/three.js', v, { Commit: 'd'.repeat(40) }),
    hit('github-pat', 'other.js', 'Lw8Er4Ty6Ui2Op1As3Df', { Commit: 'e'.repeat(40) }),
  );
  const res = await history.run(fakeCtx(g, { mode: 'deep', reports: { git: hist } }));
  const f = gated(res, 'secrets-history');
  assert.equal(f.length, 2, 'two distinct values');
  const grouped = f.find((x) => x.evidence.includes('3 locations'));
  assert.ok(grouped);
  for (const file of ['a/one.js', 'b/two.js', 'c/three.js']) assert.ok(grouped.evidence.includes(file), file);
  assert.match(grouped.evidence, /a\/one\.js:2 \(github-pat; 2 commits: aaaaaaaaaaaa, bbbbbbbbbbbb\)/);
  assert.match(grouped.description, /First seen in commit aaaaaaaaaaaa and 3 more/);
  assert.equal(res.evidence.groupedByValue, 2);
  assert.ok(!JSON.stringify(res).includes(v));
});

test('history: a generic hit in a file that is gone is "history only" Medium and non-blocking; present files and provider rules keep blocking', async () => {
  const g = dirFor();
  makeSecretRepo(g, 'clean');
  put(g, 'src/still-here.js', 'x');
  const mk = (rule, file, secret, extra = {}) => hit(rule, file, secret, { Commit: 'f'.repeat(40), ...extra });
  const hist = report(
    mk('generic-api-key', 'gone/old.js', 'Aa1Bb2Cc3Dd4Ee5Ff6Gg', { Attributes: { confidence: 'medium' } }),
    mk('generic-api-key', 'src/still-here.js', 'Hh7Ii8Jj9Kk1Ll2Mm3Nn'),
    mk('github-pat', 'gone/old2.js', 'Oo4Pp5Qq6Rr7Ss8Tt9Uu'),
  );
  const res = await history.run(fakeCtx(g, { mode: 'deep', reports: { git: hist } }));
  const f = gated(res, 'secrets-history');
  const by = (file) => f.find((x) => x.location.file === file);
  assert.deepEqual([by('gone/old.js').severity, by('gone/old.js').blocking], ['medium', false]);
  assert.match(by('gone/old.js').title, /history only/);
  assert.deepEqual([by('src/still-here.js').severity, by('src/still-here.js').blocking], ['high', true], 'file still in the tree');
  assert.deepEqual([by('gone/old2.js').severity, by('gone/old2.js').blocking], ['high', true], 'provider rules are never history-only');
  assert.equal(res.evidence.historyOnly, 1);
  // a group with one live member is not history only
  const groups = groupHistoryHits([
    { ruleId: 'generic-api-key', file: 'x', hash: 'h', commits: [], validation: { state: 'unvalidated' }, confidence: 'medium', entropy: 4 },
    { ruleId: 'generic-api-key', file: 'y', hash: 'h', commits: [], validation: { state: 'unvalidated' }, confidence: 'medium', entropy: 4 },
  ], (file) => file === 'y');
  assert.equal(groups[0].historyOnly, false);
  assert.equal(groups[0].severity, 'high');
});

test('history: local placeholders in deleted files are suppressed like the tree check', async () => {
  const g = dirFor();
  makeSecretRepo(g, 'clean');
  const uri = (file, commit) => hit('generic-credential-uri', file, 'postgres', { Commit: commit, Match: 'postgresql://postgres:postgres@127.0.0.1:54322/postgres', CaptureGroups: { host: '127.0.0.1' } });
  const res = await history.run(fakeCtx(g, { mode: 'deep', reports: { git: report(uri('a.sh', '1'.repeat(40)), uri('b.sh', '2'.repeat(40))) } }));
  assert.equal(res.findings.length, 0);
  assert.equal(res.evidence.suppressed.placeholder, 2, 'counted per distinct rule, file and value');
});

// ---- 3. long base64 runs and the provider guardrail ----
test('insideBase64Run needs 200 base64 characters on both sides of a plain base64 value', () => {
  const v = 'AbCdEfGhIjKlMnOpQrSt';
  assert.equal(insideBase64Run(`${b64(200)}${v}${b64(200)}`, v), true);
  assert.equal(insideBase64Run(`${b64(199)}${v}${b64(300)}`, v), false, 'one side short');
  assert.equal(insideBase64Run(`"${v}"`, v), false, 'quotes around it');
  assert.equal(insideBase64Run(`${b64(300)} ${v} ${b64(300)}`, v), false, 'spaces break the run');
  const underscored = ['sk', 'live', 'abcdefghijklmnop'].join('_'); // assembled at runtime so no live-looking key is committed
  assert.equal(insideBase64Run(`${b64(300)}${underscored}${b64(300)}`, underscored), false, 'a value with an underscore is not base64');
  assert.equal(insideBase64Run(`${b64(300)}${v}${b64(300)} then ${v}`, v), false, 'every occurrence must be inside a run');
});

test('a hit inside a 200+ character base64 run is dropped (embedded WASM); the same value in ordinary code, and any non-base64 provider key, is kept', async () => {
  const repo = dirFor();
  const brave = `BSA${HIGH_ENTROPY}`;
  const stripe = `sk${'_'}live${'_'}${HIGH_ENTROPY}`;
  put(repo, 'vendor/engine.wasm.js', `var x="x";\nvar wasm="${b64(300)}${brave}${b64(300)}";\n`);
  put(repo, 'vendor/blob2.js', `var wasm="${b64(300)}${stripe}${b64(300)}";\n`);
  put(repo, 'src/real.js', `const key = "${brave}";\n`);
  put(repo, 'src/near.js', `const k = "${b64(150)}${brave}${b64(150)}";\n`);
  const res = await tree.run(fakeCtx(repo, {
    reports: {
      dir: report(
        hit('brave-search-api-key', 'vendor/engine.wasm.js', brave),
        hit('stripe-access-token', 'vendor/blob2.js', stripe),
        hit('brave-search-api-key', 'src/real.js', brave, { StartLine: 1 }),
        hit('brave-search-api-key', 'src/near.js', brave, { StartLine: 1 }),
      ),
    },
  }));
  assert.deepEqual(res.findings.filter((f) => f.category === 'secret').map((f) => f.location.file).sort(), ['src/near.js', 'src/real.js', 'vendor/blob2.js']);
  assert.equal(res.evidence.suppressed.base64Run, 1);
});

test('the base64 rule leaves the provider guardrail intact: known provider values in plain source are never suppressed by any rule', async () => {
  const repo = dirFor();
  put(repo, 'a.txt', 'x');
  const vals = {
    'aws-access-token': `AKIA${'ABCDEFGHIJKLMNOP'}`, 'stripe-access-token': `sk${'_'}live${'_'}${HIGH_ENTROPY}`, 'github-pat': `ghp${'_'}${HIGH_ENTROPY}${HIGH_ENTROPY}`,
    'openai-api-key': `sk-${HIGH_ENTROPY}${HIGH_ENTROPY}`, 'anthropic-api-key': `sk-ant-api03-${HIGH_ENTROPY}`, 'slack-bot-token': `xoxb-1234567890-${HIGH_ENTROPY}`,
    'supabase-service-role': jwt({ iss: 'supabase', role: 'service_role', ref: 'abcdefghijklmnop' }),
  };
  const reports = Object.entries(vals).map(([rule, v], i) => hit(rule, `src/p${i}.js`, v, {
    Entropy: 1.0, Attributes: { confidence: 'low' }, Match: `https://u:${v}@localhost:1/x`, CaptureGroups: { host: 'localhost' },
  }));
  reports.push(hit('stripe-access-token', 'src/placeholderish.js', 'password', { Entropy: 1.0 }));
  for (const [i, v] of Object.values(vals).entries()) put(repo, `src/p${i}.js`, `const k = "${v}";\n`);
  const res = await tree.run(fakeCtx(repo, { reports: { dir: report(...reports) } }));
  const f = gated(res, 'secrets-tree').filter((x) => x.sources[0].ruleId !== 'supabase-demo-jwt');
  assert.equal(f.length, reports.length, 'every provider hit survives');
  assert.ok(f.every((x) => x.severity === 'critical' && x.blocking), 'and stays Critical and blocking');
  assert.deepEqual(res.evidence.suppressed, { placeholder: 0, localUri: 0, base64Run: 0, demoJwt: 0, publicKey: 0 });
});

test('Supabase public anon and publishable fixtures are info-only while secret, session, generic and ambiguous tokens block', async () => {
  const repo = dirFor();
  put(repo, 'a.txt', 'x');
  const suffix = () => crypto.randomBytes(24).toString('base64url');
  const publishable = `sb_publishable_${suffix()}`;
  const iat = 1700000000;
  const exp = 1900000000;
  const anon = jwt({ iss: 'supabase', role: 'anon', iat, exp });
  const fullAnon = jwt({ iss: 'supabase', ref: `ref-${suffix().slice(0, 12)}`, role: 'anon', iat, exp });
  const secret = `sb_secret_${suffix()}`;
  const service = jwt({ iss: 'supabase', role: 'service_role', ref: `ref-${suffix().slice(0, 12)}` });
  const session = jwt({ iss: 'supabase', role: 'anon', iat, exp, sub: `${suffix().slice(0, 12)}` });
  const generic = jwt({ iss: 'other-issuer', role: 'anon', iat, exp });
  const ambiguous = `sb_publishable_${suffix().slice(0, 4)}`;
  const missingExp = jwt({ iss: 'supabase', role: 'anon', iat });
  const badExp = jwt({ iss: 'supabase', role: 'anon', iat, exp: iat });
  const headerNone = jwtParts('{"alg":"none","typ":"JWT"}', JSON.stringify({ iss: 'supabase', role: 'anon', iat, exp }));
  const headerExtra = jwtParts('{"alg":"HS256","typ":"JWT","kid":"unexpected"}', JSON.stringify({ iss: 'supabase', role: 'anon', iat, exp }));
  const noncanonical = jwtParts('{"alg":"HS256","typ":"JWT"}', `{"iss":"supabase", "role":"anon","iat":${iat},"exp":${exp}}`);
  const duplicate = jwtParts('{"alg":"HS256","typ":"JWT"}', `{"iss":"supabase","role":"anon","iat":${iat},"exp":${exp},"exp":${exp}}`);
  assert.equal(supabasePublicKeyKind(publishable), 'publishable key');
  assert.equal(supabasePublicKeyKind(anon), 'anon key');
  assert.equal(supabasePublicKeyKind(fullAnon), 'anon key');
  assert.equal(supabasePublicKeyKind(secret), '');
  assert.equal(supabasePublicKeyKind(service), '');
  assert.equal(supabasePublicKeyKind(session), '');
  assert.equal(supabasePublicKeyKind(generic), '');
  assert.equal(supabasePublicKeyKind(ambiguous), '');
  for (const value of [missingExp, badExp, headerNone, headerExtra, noncanonical, duplicate]) assert.equal(supabasePublicKeyKind(value), '', 'ambiguous legacy JWT remains private');
  assert.equal(supabasePublicKeyKind(`sb_publishable_${suffix()}`), 'publishable key', 'modern publishable key remains public');
  const values = [publishable, anon, fullAnon, secret, service, session, generic, ambiguous, missingExp, badExp, headerNone, headerExtra, noncanonical, duplicate];
  const res = await tree.run(fakeCtx(repo, {
    reports: { dir: report(...values.map((value, i) => hit('generic-api-key', `src/p${i}.js`, value))) },
  }));
  const findings = gated(res, 'secrets-tree');
  const info = findings.filter((f) => f.sources[0].ruleId === 'supabase-public-key');
  assert.equal(info.length, 1);
  assert.deepEqual([info[0].severity, info[0].blocking], ['info', false]);
  assert.match(info[0].evidence, /3 occurrence\(s\)/);
  assert.deepEqual(res.evidence.suppressed.publicKey, 3);
  assert.deepEqual(findings.filter((f) => f.sources[0].ruleId === 'generic-api-key').map((f) => f.location.file).sort(), ['src/p10.js', 'src/p11.js', 'src/p12.js', 'src/p13.js', 'src/p3.js', 'src/p4.js', 'src/p5.js', 'src/p6.js', 'src/p7.js', 'src/p8.js', 'src/p9.js']);
  assert.ok(values.every((value) => !JSON.stringify([findings, res]).includes(value)), 'raw generated values never reach output');
});

// ---- large bundles ----
test('*.wasm.js and *.min.js over 1 MB are not scanned for secrets and are recorded; smaller ones and other large files are', async () => {
  const repo = dirFor();
  put(repo, 'static/vendor/core.wasm.js', Buffer.alloc(1024 * 1024 + 10, 65));
  put(repo, 'static/app.min.js', Buffer.alloc(1024 * 1024 + 10, 66));
  put(repo, 'static/small.min.js', 'var a=1;');
  put(repo, 'static/big-data.js', Buffer.alloc(1024 * 1024 + 10, 67));
  assert.deepEqual(largeBundles(repo, ['static/vendor/core.wasm.js', 'static/app.min.js', 'static/small.min.js', 'static/big-data.js']).map((b) => b.file), ['static/vendor/core.wasm.js', 'static/app.min.js']);
  const calls = [];
  const res = await tree.run(fakeCtx(repo, { calls }));
  assert.ok(calls[0].config.includes('static/vendor/core\\.wasm\\.js'));
  assert.ok(calls[0].config.includes('static/app\\.min\\.js'));
  assert.ok(!calls[0].config.includes('small'));
  assert.ok(!calls[0].config.includes('big-data'));
  assert.equal(res.evidence.skippedLargeBundles.length, 2);
  assert.match(res.evidence.skippedLargeBundles.join(' '), /core\.wasm\.js \(\d+ bytes\)/);
});

// ---- public-by-design env names ----
test('public-by-design keys are info, recognized by value or JWT claim where one is present and by name otherwise; real secrets are still flagged', () => {
  const anon = jwt({ iss: 'supabase', ref: 'abcdefghijklmnop', role: 'anon', iat: 1700000000, exp: 1900000000 });
  const service = jwt({ iss: 'supabase', role: 'service_role', ref: 'abcdefghijklmnop' });
  assert.equal(publicByDesign('NEXT_PUBLIC_POSTHOG_PROJECT_TOKEN', `phc_${HIGH_ENTROPY}`), 'PostHog project key');
  assert.equal(publicByDesign('NEXT_PUBLIC_POSTHOG_TOKEN'), 'PostHog project key', 'name only');
  assert.equal(publicByDesign('NEXT_PUBLIC_POSTHOG_TOKEN', `phx_${HIGH_ENTROPY}`), '', 'a PostHog personal API key is private');
  assert.equal(publicByDesign('NEXT_PUBLIC_SENTRY_DSN', 'https://0123456789abcdef0123456789abcdef@o1.ingest.sentry.io/42'), 'Sentry DSN');
  assert.equal(publicByDesign('NEXT_PUBLIC_SENTRY_DSN'), 'Sentry DSN');
  assert.equal(publicByDesign('NEXT_PUBLIC_STRIPE_TOKEN', `pk${'_'}live${'_'}${HIGH_ENTROPY}`), 'Stripe publishable key');
  assert.equal(publicByDesign('NEXT_PUBLIC_STRIPE_TOKEN', `sk${'_'}live${'_'}${HIGH_ENTROPY}`), '');
  assert.equal(publicByDesign('NEXT_PUBLIC_SUPABASE_TOKEN', anon), 'Supabase anon key', 'JWT claim role=anon');
  assert.equal(publicByDesign('NEXT_PUBLIC_SUPABASE_TOKEN', service), '', 'a service-role token is never excused by its name');
  assert.equal(publicByDesign('NEXT_PUBLIC_SUPABASE_ANON_TOKEN', service), '');
  assert.equal(publicByDesign('NEXT_PUBLIC_GOOGLE_MAPS_API_KEY', `AIza${'Sy'}${HIGH_ENTROPY}${HIGH_ENTROPY}`.slice(0, 39)), 'Google Maps browser key');
  assert.equal(publicByDesign('NEXT_PUBLIC_GOOGLE_MAPS_TOKEN'), 'Google Maps browser key');
  assert.equal(publicByDesign('NEXT_PUBLIC_MAPBOX_TOKEN', `pk.${HIGH_ENTROPY}${HIGH_ENTROPY}`), 'Mapbox public token');
  assert.equal(publicByDesign('NEXT_PUBLIC_MAPBOX_TOKEN', `sk.${HIGH_ENTROPY}${HIGH_ENTROPY}`), '', 'a Mapbox secret token');
  assert.equal(publicByDesign('NEXT_PUBLIC_ADMIN_SECRET'), '');
  assert.equal(publicByDesign('NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY', service), '');
});

test('public environment names never excuse session, privileged or ambiguous literal credentials', () => {
  const repo = dirFor();
  const anon = jwt({ iss: 'supabase', role: 'anon', iat: 1700000000, exp: 1900000000 });
  const session = jwt({ iss: 'supabase', role: 'anon', iat: 1700000000, exp: 1900000000, sub: crypto.randomUUID() });
  const privileged = jwt({ iss: 'supabase', role: 'service_role' });
  const secret = `sb_secret_${crypto.randomBytes(24).toString('base64url')}`;
  assert.equal(publicByDesign('NEXT_PUBLIC_SUPABASE_ANON_TOKEN', anon), 'Supabase anon key');
  assert.equal(publicByDesign('NEXT_PUBLIC_SUPABASE_ANON_TOKEN'), 'Supabase anon key');
  for (const value of [session, privileged, secret, jwt({ role: 'anon' })]) {
    assert.equal(publicByDesign('NEXT_PUBLIC_SUPABASE_ANON_TOKEN', value), '');
  }
  put(repo, 'src/config.js', [
    `NEXT_PUBLIC_SUPABASE_ANON_KEY="${session}";`,
    `NEXT_PUBLIC_SUPABASE_PUBLIC_KEY="${privileged}";`,
    `NEXT_PUBLIC_SUPABASE_ANON_SERVICE_ROLE_KEY="${secret}";`,
  ].join('\n'));
  const findings = envExposure({ repo }, ['src/config.js'], new Set());
  // docs/checks/env-exposure.md: a session JWT is not a listed private value, so it is "could not verify"; the other two block.
  assert.deepEqual(findings.map((f) => [f.key, f.severity]).sort(), [
    ['public-env-secret:env:NEXT_PUBLIC_SUPABASE_ANON_SERVICE_ROLE_KEY', 'critical'],
    ['public-env-secret:env:NEXT_PUBLIC_SUPABASE_PUBLIC_KEY', 'high'],
    ['public-env-unverified:env:NEXT_PUBLIC_SUPABASE_ANON_KEY', 'medium'],
  ]);
  const serialized = JSON.stringify(findings);
  assert.ok([session, privileged, secret].every((value) => !serialized.includes(value)));
});

test('envExposure reports public-by-design variables once each as info and still flags secret-named ones', () => {
  const repo = dirFor();
  const anon = jwt({ iss: 'supabase', role: 'anon', iat: 1700000000, exp: 1900000000 });
  put(repo, '.env.local', [
    `NEXT_PUBLIC_POSTHOG_PROJECT_TOKEN=phc_${HIGH_ENTROPY}`,
    `NEXT_PUBLIC_SUPABASE_URL=https://x.supabase.co`,
    `NEXT_PUBLIC_SUPABASE_TOKEN=${anon}`,
    `NEXT_PUBLIC_SERVICE_ROLE_KEY=${HIGH_ENTROPY}`,
    '',
  ].join('\n'));
  put(repo, 'src/analytics.ts', 'posthog.init(process.env.NEXT_PUBLIC_POSTHOG_PROJECT_TOKEN);\nconst t = process.env.NEXT_PUBLIC_POSTHOG_TOKEN;\n');
  const out = envExposure({ repo }, ['.env.local', 'src/analytics.ts'], new Set());
  const secrets = out.filter((f) => f.ruleId === 'public-env-secret');
  assert.deepEqual(secrets.map((f) => f.title), ['Secret-named variable NEXT_PUBLIC_SERVICE_ROLE_KEY is exposed to the browser']);
  const info = out.filter((f) => f.ruleId === 'public-env-public-by-design');
  assert.deepEqual(info.map((f) => f.key).sort(), ['public-env-public-by-design:env:NEXT_PUBLIC_POSTHOG_PROJECT_TOKEN', 'public-env-public-by-design:env:NEXT_PUBLIC_POSTHOG_TOKEN', 'public-env-public-by-design:env:NEXT_PUBLIC_SUPABASE_TOKEN']);
  assert.ok(info.every((f) => f.severity === 'info'));
  assert.match(info.find((f) => f.key.endsWith('PROJECT_TOKEN')).evidence, /\.env\.local:1, src\/analytics\.ts:1/, 'locations merged across files');
  const gatedInfo = applyPolicy(info.map((f) => makeFinding(f, 'env-exposure')));
  assert.ok(gatedInfo.every((f) => !f.blocking));
  assert.ok(!JSON.stringify(out).includes(HIGH_ENTROPY), 'no value reaches a finding');
});
