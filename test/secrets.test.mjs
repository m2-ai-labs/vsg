// Secrets in the working tree, history, build output and public-prefixed environment variables (secrets-tree, secrets-history,
// secrets-build). Unit tests use recorded Betterleaks output with placeholder values; the real tool runs only with VSG_LIVE=1.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';
import build, { findBuildDirs } from '../src/checks/secrets-build/index.mjs';
import history from '../src/checks/secrets-history/index.mjs';
import tree from '../src/checks/secrets-tree/index.mjs';
import envCheck from '../src/checks/env-exposure/index.mjs';
import { isSecretPublicName } from '../src/checks/env-exposure/env.mjs';
import { gitState, ignoredPaths, isLocalizationNoise, looksLikeWords, repoFiles, scanSecretsInBuffer, scanSecretsInDirectory } from '../src/checks/_lib/secrets.mjs';
import { discoverChecks } from '../src/core/checks.mjs';
import { makeFinding } from '../src/core/findings.mjs';
import { applyPolicy } from '../src/core/gate.mjs';
import { defaultChecksDir } from '../src/core/paths.mjs';
import { runPipeline } from '../src/core/pipeline.mjs';
import { loadRegistry } from '../src/core/registry.mjs';
import { runProcess } from '../src/core/runner.mjs';
import { resolveTool } from '../src/core/installer.mjs';
import { allValues, gitIn, makeSecretRepo } from './helpers/secrets-repo.mjs';
import { rm, tmp } from './helpers/index.mjs';

const FX = fileURLToPath(new URL('./fixtures/secrets/recorded/', import.meta.url));
const recorded = (name) => fs.readFileSync(path.join(FX, name), 'utf8');
const PLACEHOLDERS = [1, 2, 3, 4].map((n) => `PLACEHOLDER-SECRET-VALUE-000${n}-NOT-REAL`);

let work;
let n = 0;
before(() => { work = tmp('vsg-secrets-'); });
after(() => rm(work));
const dirFor = () => path.join(work, `r${n++}`);

/**
 * Context with real git and a recorded Betterleaks. reports: { dir, git, stdin } stdout by subcommand; calls collects
 * { args, config (the scan config the check wrote) } for each tool run.
 */
function fakeCtx(repo, { reports = {}, mode = 'scan', flags = {}, calls = [], result } = {}) {
  return {
    repo, mode, flags, registry: new Map([['betterleaks', { version: '1.9.0' }]]),
    runProcess: (o) => runProcess(o),
    runTool: async (name, args, o = {}) => {
      assert.equal(name, 'betterleaks');
      const cfgPath = args[args.indexOf('-c') + 1];
      calls.push({
        args,
        input: o.input,
        cwd: o.cwd,
        work: path.dirname(cfgPath),
        config: fs.readFileSync(cfgPath, 'utf8'),
        extraEnv: o.extraEnv,
        cacheWasPresent: Boolean(o.extraEnv?.LOCALAPPDATA && fs.existsSync(o.extraEnv.LOCALAPPDATA)),
      });
      return result ?? { status: 'ran', exitCode: reports[args[0]] ? 1 : 0, stdout: reports[args[0]] ?? '[]', stderr: '' };
    },
  };
}

/** What the pipeline does with a check's raw findings. */
const gated = (res, checkId) => applyPolicy(res.findings.map((f) => makeFinding(f, checkId)));

test('check contracts: ids, modes and required modes match the gate table', () => {
  assert.deepEqual([tree.id, history.id, build.id], ['secrets-tree', 'secrets-history', 'secrets-build']);
  assert.deepEqual(tree.modes, ['scan', 'deep', 'release']);
  assert.ok(tree.requiredIn.includes('scan'));
  assert.deepEqual(history.modes, ['deep', 'release']);
  assert.ok(history.requiredIn.includes('deep'));
  assert.deepEqual(build.requiredIn, [], 'build-output scanning is never required');
  assert.ok(build.modes.includes('deep') && build.modes.includes('release') && !build.modes.includes('scan'));
});

test('the real check directory is discovered and the gate requirements are met by it', async () => {
  const ids = (await discoverChecks([defaultChecksDir])).map((c) => c.id);
  for (const id of ['secrets-tree', 'secrets-history', 'secrets-build']) assert.ok(ids.includes(id), id);
});

test('the tree check maps Betterleaks hits to blocking Critical findings with no raw secret', async () => {
  const repo = dirFor();
  fs.mkdirSync(repo);
  fs.writeFileSync(path.join(repo, 'a.txt'), 'nothing here\n');
  const calls = [];
  const res = await tree.run(fakeCtx(repo, { reports: { dir: recorded('tree-report.json') }, calls }));
  assert.equal(res.status, 'ran');
  assert.equal(res.toolVersion, '1.9.0');
  const findings = gated(res, 'secrets-tree');
  assert.equal(findings.length, 2);
  for (const f of findings) {
    assert.equal(f.category, 'secret');
    assert.match(f.evidence, /^PLAC\[redacted len=\d+ sha256=[0-9a-f]{8}\]/);
  }
  const provider = findings.find((f) => f.sources[0].ruleId === 'stripe-access-token');
  assert.deepEqual([provider.severity, provider.blocking], ['critical', true]);
  const generic = findings.find((f) => f.sources[0].ruleId === 'generic-api-key');
  assert.deepEqual([generic.severity, generic.blocking], ['medium', false], 'a low-confidence generic hit is Medium and does not block');
  assert.deepEqual(findings.map((f) => f.confidence).sort(), ['high', 'low']);
  assert.deepEqual(findings.find((f) => f.sources[0].ruleId === 'stripe-access-token').location, { file: 'src/payments.js', line: 1 });
  const everything = JSON.stringify([findings, res]);
  for (const p of PLACEHOLDERS) assert.ok(!everything.includes(p), 'a raw secret reached the findings');
  // stable fingerprints across runs
  const again = gated(await tree.run(fakeCtx(repo, { reports: { dir: recorded('tree-report.json') } })), 'secrets-tree');
  assert.deepEqual(again.map((f) => f.fingerprint).sort(), findings.map((f) => f.fingerprint).sort());
});

test('Betterleaks runs with vsg\'s own configuration: no repo config, ignore file or inline allow comments', async () => {
  const repo = dirFor();
  fs.mkdirSync(repo);
  const calls = [];
  await tree.run(fakeCtx(repo, { calls }));
  const { args, config, cwd } = calls[0];
  assert.equal(args[0], 'dir');
  for (const flag of ['-c', '-i', '--ignore-gitleaks-allow', '--no-banner']) assert.ok(args.includes(flag), flag);
  assert.equal(args[args.indexOf('--max-target-megabytes') + 1], '10');
  assert.ok(!args.includes('--validation'), 'scan does not validate');
  assert.equal(path.resolve(cwd), path.resolve(repo));
  assert.match(config, /useDefault = true/);
  assert.ok(config.includes('node_modules'));
  assert.ok(!fs.existsSync(args[args.indexOf('-c') + 1]), 'the temporary configuration is removed');
});

test('validation runs in deep and release unless --no-validate; never in scan', async () => {
  const repo = dirFor();
  fs.mkdirSync(repo);
  const used = async (check, mode, flags) => {
    const calls = [];
    fs.writeFileSync(path.join(repo, 'x.js'), '1');
    await check.run(fakeCtx(repo, { mode, flags, calls }));
    return calls[0]?.args.includes('--validation');
  };
  assert.equal(await used(tree, 'scan', {}), false);
  assert.equal(await used(tree, 'deep', {}), true);
  assert.equal(await used(tree, 'release', {}), true);
  assert.equal(await used(tree, 'deep', { noValidate: true }), false);
  // history needs a git repository with commits
  const g = dirFor();
  makeSecretRepo(g, 'clean');
  const h = async (flags) => { const calls = []; await history.run(fakeCtx(g, { mode: 'deep', flags, calls })); return calls[0].args.includes('--validation'); };
  assert.equal(await h({}), true);
  assert.equal(await h({ noValidate: true }), false);
});

test('history findings follow the policy: valid blocks, inactive stays below High, unvalidated blocks at High', async () => {
  const g = dirFor();
  makeSecretRepo(g, 'clean');
  const calls = [];
  const res = await history.run(fakeCtx(g, { mode: 'deep', reports: { git: recorded('history-report.json') }, calls }));
  assert.equal(res.status, 'ran');
  assert.equal(calls[0].args[0], 'git');
  const findings = gated(res, 'secrets-history');
  assert.equal(findings.length, 4, 'the same secret in two commits is one finding');
  const by = (rule) => findings.find((f) => f.sources[0].ruleId === rule);
  assert.deepEqual([by('aws-access-token').severity, by('aws-access-token').confidence, by('aws-access-token').blocking], ['critical', 'confirmed', true]);
  assert.deepEqual([by('stripe-access-token').severity, by('stripe-access-token').blocking], ['medium', false]);
  assert.match(by('stripe-access-token').description, /inactive/);
  assert.deepEqual([by('slack-bot-token').severity, by('slack-bot-token').blocking], ['high', true]);
  assert.deepEqual([by('github-pat').severity, by('github-pat').blocking], ['high', true]);
  assert.match(by('github-pat').description, /and 1 more/);
  assert.ok(findings.every((f) => f.category === 'secret-history'));
  const everything = JSON.stringify([findings, res]);
  for (const p of PLACEHOLDERS) assert.ok(!everything.includes(p));
});

test('history is not applicable without a repository or commits, and not_run for a shallow clone', async () => {
  const plain = dirFor();
  fs.mkdirSync(plain);
  assert.equal((await history.applies(fakeCtx(plain))).applies, false);
  const empty = dirFor();
  fs.mkdirSync(empty);
  gitIn(empty, 'init', '-q');
  assert.equal((await history.applies(fakeCtx(empty))).applies, false);
  const src = dirFor();
  makeSecretRepo(src, 'vulnerable');
  assert.equal(await history.applies(fakeCtx(src)), true);
  const shallow = dirFor();
  execFileSync('git', ['clone', '-q', '--depth', '1', pathToFileURL(src).href, shallow], { stdio: 'pipe' });
  const res = await history.run(fakeCtx(shallow, { mode: 'deep' }));
  assert.equal(res.status, 'not_run');
  assert.match(res.reason, /shallow/);
});

test('a Betterleaks failure or unreadable report is not_run, never a clean result', async () => {
  const repo = dirFor();
  fs.mkdirSync(repo);
  const syntheticCredentials = ['sk-test_abcdefghijklmnopqrstuvwxyz012345', `ghp_${'a'.repeat(36)}`];
  const stderr = [
    `fatal: scanner initialization failed secret=${syntheticCredentials[0]}`,
    `authorization: Bearer ${syntheticCredentials[1]}`,
    'diagnostic context '.repeat(80),
    `main.main() ${syntheticCredentials[0]} /home/runner/work/betterleaks/betterleaks/main.go:18`,
  ].join('\n');
  const failed = await tree.run(fakeCtx(repo, { result: { status: 'ran', exitCode: 3, stdout: '', stderr } }));
  assert.equal(failed.status, 'not_run');
  assert.match(failed.reason, /exit code 3/);
  assert.match(failed.reason, /fatal: scanner initialization failed/);
  assert.ok(syntheticCredentials.every((value) => !failed.reason.includes(value)), 'diagnostics redact synthetic credential values');
  assert.ok(failed.reason.length <= 512, 'diagnostics are bounded');
  assert.equal((await tree.run(fakeCtx(repo, { result: { status: 'ran', exitCode: 1, stdout: 'not json', stderr: '' } }))).status, 'not_run');
  assert.equal((await tree.run(fakeCtx(repo, { result: { status: 'ran', exitCode: 1, stdout: '[]', stderr: '', truncated: true } }))).status, 'not_run');
  const missing = await tree.run(fakeCtx(repo, { result: { status: 'not_run', reason: 'betterleaks is not installed. Run vsg setup.' } }));
  assert.deepEqual([missing.status, missing.reason], ['not_run', 'betterleaks is not installed. Run vsg setup.']);
});

test('public-prefix secret names and committed env files are flagged; publishable keys and examples are not', async () => {
  for (const name of ['NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY', 'EXPO_PUBLIC_API_SECRET', 'VITE_ADMIN_PASSWORD', 'NEXT_PUBLIC_PRIVATE_KEY']) assert.equal(isSecretPublicName(name), true, name);
  for (const name of ['NEXT_PUBLIC_SUPABASE_ANON_KEY', 'NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY', 'VITE_RECAPTCHA_SITE_KEY', 'NEXT_PUBLIC_VAPID_PUBLIC_KEY', 'NEXT_PUBLIC_SUPABASE_URL', 'VITE_GITHUB_TOKEN']) assert.equal(isSecretPublicName(name), false, name);

  const bad = dirFor();
  const { secrets } = makeSecretRepo(bad, 'vulnerable');
  const res = await envCheck.run(fakeCtx(bad));
  const findings = gated(res, 'env-exposure');
  const exposed = findings.filter((f) => f.sources[0].ruleId === 'public-env-secret');
  assert.equal(exposed.length, 1);
  assert.equal(exposed[0].title, 'Secret-named variable NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY is exposed to the browser');
  assert.deepEqual([exposed[0].severity, exposed[0].blocking, exposed[0].location], ['critical', true, { file: '.env.production', line: 2 }]);
  const envFile = findings.find((f) => f.sources[0].ruleId === 'committed-env-file');
  assert.equal(envFile.location.file, '.env.production');
  // a committed file with a real value under a name that only holds secrets blocks
  assert.equal(envFile.blocking, envFile.category === 'secret');
  assert.match(envFile.title, /committed/);
  for (const v of allValues(secrets)) assert.ok(!JSON.stringify(findings).includes(v));

  const clean = dirFor();
  makeSecretRepo(clean, 'clean');
  assert.deepEqual((await envCheck.run(fakeCtx(clean))).findings, [], '.env.example, anon and publishable names are clean');
});

test('source references to a public-prefixed secret name are flagged, and an untracked unignored env file is reported as such', async () => {
  const repo = dirFor();
  makeSecretRepo(repo, 'clean');
  fs.writeFileSync(path.join(repo, 'src/bad.ts'), 'const k = import.meta.env.VITE_STRIPE_SECRET_KEY;\n');
  fs.writeFileSync(path.join(repo, '.env.local'), 'A=1\n');
  const findings = (await envCheck.run(fakeCtx(repo))).findings;
  assert.deepEqual(findings.map((f) => `${f.ruleId}:${f.location.file}`).sort(), ['committed-env-file:.env.local', 'public-env-secret:src/bad.ts']);
  assert.equal(findings.find((f) => f.ruleId === 'committed-env-file').severity, 'medium');
});

test('.gitignore is respected for the working tree, and build output stays scannable by its own check', async () => {
  const repo = dirFor();
  makeSecretRepo(repo, 'vulnerable');
  assert.ok((await ignoredPaths(fakeCtx(repo))).includes('build/'));
  const calls = [];
  await tree.run(fakeCtx(repo, { calls }));
  assert.ok(calls[0].config.includes('^build/'), 'ignored build/ is excluded from the tree scan');
  assert.ok(!calls[0].config.includes('.env.production'));

  const bcalls = [];
  const res = await build.run(fakeCtx(repo, { mode: 'deep', calls: bcalls, reports: { dir: recorded('tree-report.json') } }));
  assert.equal(bcalls[0].args.at(-1), 'build');
  assert.ok(!bcalls[0].config.includes('^build/'), 'the build check ignores .gitignore');
  const f = gated(res, 'secrets-build');
  assert.ok(f.every((x) => x.category === 'secret' && x.title.includes('build output')));
  assert.deepEqual(f.map((x) => [x.sources[0].ruleId, x.blocking]).sort(), [['generic-api-key', false], ['stripe-access-token', true]]);
});

test('a fixture inside a gitignored parent path is still scanned (the .claude/worktrees case)', async () => {
  const parent = dirFor();
  fs.mkdirSync(parent);
  gitIn(parent, 'init', '-q');
  fs.writeFileSync(path.join(parent, '.gitignore'), 'wt/\n');
  const bare = path.join(parent, 'wt', 'bare');
  fs.mkdirSync(path.join(bare, 'src'), { recursive: true });
  fs.writeFileSync(path.join(bare, 'src', 'a.js'), 'x');
  const s = await gitState(fakeCtx(bare));
  assert.equal(s.usable, false, 'the parent repo must not hide it');
  assert.deepEqual((await repoFiles(fakeCtx(bare))).files, ['src/a.js']);
  const calls = [];
  const res = await tree.run(fakeCtx(bare, { calls, reports: { dir: recorded('tree-report.json') } }));
  assert.equal(res.status, 'ran');
  assert.equal(res.findings.length, 2);
  assert.ok(!calls[0].config.includes('^wt/'));

  const own = path.join(parent, 'wt', 'own');
  makeSecretRepo(own, 'clean');
  assert.equal((await gitState(fakeCtx(own))).usable, true);
  assert.ok((await repoFiles(fakeCtx(own))).files.includes('.env.example'));
});

test('build directories are found at depth and framework caches are skipped', async () => {
  const repo = dirFor();
  for (const d of ['apps/web/.next/static', 'dist', 'node_modules/pkg/dist', 'src/lib']) fs.mkdirSync(path.join(repo, d), { recursive: true });
  assert.deepEqual(findBuildDirs(repo), ['apps/web/.next', 'dist']);
  assert.equal(build.applies({ repo }), true);
  const none = dirFor();
  fs.mkdirSync(path.join(none, 'src'), { recursive: true });
  assert.equal(build.applies({ repo: none }).applies, false);
  assert.equal((await build.run(fakeCtx(none))).status, 'not_applicable');
  const calls = [];
  await build.run(fakeCtx(repo, { calls }));
  assert.ok(calls[0].config.includes('.next/cache'));
});

test('the reusable helpers scan a directory and a buffer without exposing the secret', async () => {
  const calls = [];
  const ctx = fakeCtx(work, { calls, reports: { dir: recorded('tree-report.json'), stdin: recorded('tree-report.json') } });
  const dirRes = await scanSecretsInDirectory(ctx, work);
  assert.equal(dirRes.status, 'ran');
  assert.equal(calls[0].args[0], 'dir');
  assert.equal(path.resolve(calls[0].cwd), path.resolve(work));
  const buf = await scanSecretsInBuffer(ctx, Buffer.from('some javascript'), { name: '/_next/static/app.js' });
  assert.equal(calls[1].args[0], 'stdin');
  assert.equal(calls[1].input.toString(), 'some javascript');
  assert.ok(buf.hits.every((h) => h.file === '/_next/static/app.js'));
  assert.ok(buf.hits.every((h) => !('secret' in h)));
  assert.ok(!JSON.stringify([dirRes, buf]).includes(PLACEHOLDERS[0]));
});

test('Betterleaks uses an invocation-local Windows cache and cleans it after success or failure', async () => {
  const repo = dirFor();
  fs.mkdirSync(repo);
  const successCalls = [];
  const successCtx = fakeCtx(repo, { calls: successCalls, result: { status: 'ran', exitCode: 0, stdout: '[]', stderr: '' } });
  assert.equal((await scanSecretsInBuffer(successCtx, 'success')).status, 'ran');
  assert.equal((await scanSecretsInBuffer(successCtx, 'success-again')).status, 'ran');

  const failureCalls = [];
  const failureCtx = fakeCtx(repo, { calls: failureCalls, result: { status: 'ran', exitCode: 2, stdout: '', stderr: 'synthetic failure' } });
  assert.equal((await scanSecretsInBuffer(failureCtx, 'failure')).status, 'not_run');

  for (const call of [...successCalls, ...failureCalls]) {
    if (process.platform === 'win32') {
      assert.deepEqual(Object.keys(call.extraEnv), ['LOCALAPPDATA']);
      assert.ok(path.isAbsolute(call.extraEnv.LOCALAPPDATA));
      assert.equal(path.relative(call.work, call.extraEnv.LOCALAPPDATA), 'cache');
      assert.ok(call.cacheWasPresent, 'the private cache exists while Betterleaks runs');
      assert.ok(!fs.existsSync(call.extraEnv.LOCALAPPDATA), 'the private cache is cleaned after the invocation');
    } else {
      assert.equal(call.extraEnv, undefined);
      assert.equal(call.cacheWasPresent, false);
    }
  }
  if (process.platform === 'win32') {
    assert.notEqual(successCalls[0].extraEnv.LOCALAPPDATA, successCalls[1].extraEnv.LOCALAPPDATA);
  }
});

// ---- live: the real Betterleaks (run `vsg setup` first) ----
const live = process.env.VSG_LIVE === '1';
const registry = loadRegistry();
const installed = live && !!resolveTool(registry.get('betterleaks'));
const opts = { skip: live ? (installed ? false : 'betterleaks is not installed: run vsg setup') : 'set VSG_LIVE=1 to run against the real Betterleaks' };

async function runReal(repo, mode, flags = {}) {
  const checks = await discoverChecks([defaultChecksDir]);
  return runPipeline({ mode, repo, checks: checks.filter((c) => c.id.startsWith('secrets-') || c.id === 'env-exposure'), registry, flags });
}
const walk = (dir) => fs.readdirSync(dir, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(path.join(dir, e.name)) : [path.join(dir, e.name)]));
const leaked = (dir, values) => walk(dir).filter((f) => values.some((v) => fs.readFileSync(f, 'utf8').includes(v)));

test('LIVE: real Betterleaks keeps public Supabase API keys informational and private JWTs blocking', opts, async () => {
  const repo = dirFor();
  fs.mkdirSync(repo, { recursive: true });
  const jwt = (claims) => [
    Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url'),
    Buffer.from(JSON.stringify(claims)).toString('base64url'),
    crypto.randomBytes(32).toString('base64url'),
  ].join('.');
  const claims = { iss: 'supabase', role: 'anon', iat: 1700000000, exp: 1900000000 };
  const values = {
    public: jwt(claims),
    service: jwt({ ...claims, role: 'service_role' }),
    session: jwt({ ...claims, sub: crypto.randomUUID() }),
  };
  for (const [name, value] of Object.entries(values)) fs.writeFileSync(path.join(repo, `${name}.js`), `const api_key = "${value}";\n`);
  const r = await runReal(repo, 'scan');
  assert.ok(r.findings.some((f) => f.sources.some((s) => s.ruleId === 'supabase-public-key') && f.severity === 'info' && !f.blocking));
  for (const name of ['service', 'session']) assert.ok(r.findings.some((f) => f.location.file === `${name}.js` && f.blocking), `${name} remains blocking`);
  assert.ok(!r.findings.some((f) => f.location.file === 'public.js' && f.blocking));
  assert.deepEqual(leaked(path.join(repo, '.vsg'), Object.values(values)), []);
});

test('LIVE: scan finds the working-tree secret and the exposed service-role name; no output holds a raw value', opts, async () => {
  const repo = dirFor();
  const { secrets } = makeSecretRepo(repo, 'vulnerable');
  const r = await runReal(repo, 'scan');
  assert.equal(r.verdict, 'BLOCKED');
  const secretFindings = r.findings.filter((f) => f.check === 'secrets-tree' && f.blocking);
  assert.ok(secretFindings.some((f) => f.location.file === 'src/payments.js' && f.severity === 'critical'));
  assert.ok(r.findings.some((f) => f.check === 'env-exposure' && f.blocking && f.sources[0].ruleId === 'public-env-secret' && f.title.includes('NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY')));
  assert.ok(!r.findings.some((f) => f.location.file?.startsWith('build/')), 'gitignored build output is not part of the tree scan');
  assert.deepEqual(leaked(path.join(repo, '.vsg'), allValues(secrets)), []);
});

test('LIVE: deep also finds the history-only secret and the build-output secret', opts, async () => {
  const repo = dirFor();
  const { secrets } = makeSecretRepo(repo, 'vulnerable');
  const r = await runReal(repo, 'deep', { noValidate: true });
  const hist = r.findings.find((f) => f.check === 'secrets-history' && f.location.file === 'old-config.js');
  assert.ok(hist, 'the deleted file is found in history');
  assert.deepEqual([hist.category, hist.severity, hist.blocking], ['secret-history', 'high', true]);
  const built = r.findings.find((f) => f.check === 'secrets-build');
  assert.deepEqual([built?.location.file, built?.severity, built?.blocking], ['build/static/main.js', 'critical', true]);
  assert.deepEqual(r.coverage.filter((c) => c.id.startsWith('secrets-')).map((c) => c.status), ['ran', 'ran', 'ran']);
  assert.deepEqual(leaked(path.join(repo, '.vsg'), allValues(secrets)), []);
});

test('LIVE: the clean variant (.env.example, anon and publishable names) has no secret findings', opts, async () => {
  const repo = dirFor();
  makeSecretRepo(repo, 'clean');
  const r = await runReal(repo, 'deep', { noValidate: true });
  assert.deepEqual(r.findings, []);
  assert.deepEqual(r.coverage.filter((c) => c.id.startsWith('secrets-')).map((c) => c.status), ['ran', 'ran', 'ran']);
});

test('LIVE: a fixture under a gitignored parent path is scanned by the real tool', opts, async () => {
  const parent = dirFor();
  fs.mkdirSync(parent);
  gitIn(parent, 'init', '-q');
  fs.writeFileSync(path.join(parent, '.gitignore'), 'wt/\n');
  const { secrets } = makeSecretRepo(path.join(parent, 'wt', 'repo'), 'vulnerable', { init: false });
  const r = await runReal(path.join(parent, 'wt', 'repo'), 'scan');
  assert.ok(r.findings.some((f) => f.location.file === 'src/payments.js' && f.blocking));
  assert.deepEqual(leaked(path.join(parent, 'wt', 'repo', '.vsg'), allValues(secrets)), []);
});

test('LIVE: the reusable stdin and directory scans work with the real tool', opts, async () => {
  const ctx = {
    repo: work, mode: 'url', flags: {}, registry, runProcess: (o) => runProcess(o),
    runTool: async (name, args, o = {}) => {
      const r = resolveTool(registry.get(name));
      return runProcess({ command: r.path, args, cwd: o.cwd ?? work, input: o.input, timeoutMs: 60_000 });
    },
  };
  const { secrets } = makeSecretRepo(dirFor(), 'vulnerable', { init: false });
  const buf = await scanSecretsInBuffer(ctx, Buffer.from(`var s = "${secrets.tree}";\n`), { name: '/app.js' });
  assert.equal(buf.status, 'ran');
  assert.equal(buf.hits.length, 1);
  assert.equal(buf.hits[0].file, '/app.js');
  assert.ok(!JSON.stringify(buf).includes(secrets.tree));
  const dir = dirFor();
  fs.mkdirSync(dir);
  fs.writeFileSync(path.join(dir, 'bundle.js'), `var s = "${secrets.build}";\n`);
  const d = await scanSecretsInDirectory(ctx, dir);
  assert.deepEqual(d.hits.map((h) => h.file), ['bundle.js']);
});

// ---- detection tuning: localization noise and history duplicates of working-tree findings ----
const report = (...hits) => JSON.stringify(hits.map(([RuleID, File, Secret, extra = {}]) => ({ RuleID, Description: `${RuleID} test`, File, StartLine: 3, Secret, Entropy: 3.5, ...extra })));
const REAL_LOOKING = PLACEHOLDERS[0];
const NOISE_REPORT = report(
  ['generic-password', 'frontend/src/assets/i18n/en.json', 'Password'],
  ['generic-password', 'frontend/src/assets/i18n/de.json', 'Please enter your password'],
  ['generic-api-key', 'locales/fr/common.json', 'ordinaryWordsOnly'],
  ['generic-api-key', 'locales/fr/common.json', REAL_LOOKING], // looks like a credential: kept
  ['stripe-access-token', 'locales/en.json', PLACEHOLDERS[1]], // provider-specific rule: never filtered
  ['generic-password', 'src/config.js', 'Zq8vK2mX9pL4tR7w'], // not a localization file: kept
);

test('localization noise filter: generic rules on ordinary words in translation files only', () => {
  assert.equal(isLocalizationNoise('generic-password', 'src/assets/i18n/en.json', 'Password'), true);
  assert.equal(isLocalizationNoise('generic-password', 'src/assets/i18n/en.json', 'Enter your password here'), true);
  assert.equal(isLocalizationNoise('generic-api-key', 'locales/de/app.yaml', 'aaaaaaaaaaaa1111'), true, 'low entropy');
  assert.equal(isLocalizationNoise('generic-api-key', 'locales/de/app.json', REAL_LOOKING), false, 'high entropy mixed value stays');
  assert.equal(isLocalizationNoise('stripe-access-token', 'locales/en.json', 'Password'), false, 'provider rules are never filtered');
  assert.equal(isLocalizationNoise('aws-access-token', 'i18n/en.json', 'a b'), false);
  assert.equal(isLocalizationNoise('generic-password', 'src/config.js', 'Password'), false, 'not a localization file');
  assert.equal(isLocalizationNoise('generic-password', 'src/i18nhelper/config.json', 'Password'), false, 'directory name must match exactly');
  assert.equal(isLocalizationNoise('generic-password', 'src/assets/i18n/th_TH.json', 'ลืมรหัสผ่านของคุณ'), true, 'non-Latin text with combining marks');
  assert.equal(isLocalizationNoise('generic-password', 'app/i18n/ja_JP.json', '新しいパスワード（確認）'), true, 'non-ASCII text with punctuation');
  assert.equal(looksLikeWords('Zq8vK2mX9pL4tR7w'), false);
});

test('tree check drops localization noise, keeps provider rules and real-looking values, and records the count', async () => {
  const repo = dirFor();
  fs.mkdirSync(repo);
  fs.writeFileSync(path.join(repo, 'a.txt'), 'x\n');
  const res = await tree.run(fakeCtx(repo, { reports: { dir: NOISE_REPORT } }));
  assert.equal(res.status, 'ran');
  assert.equal(res.evidence.filteredLocalizationNoise, 3);
  assert.deepEqual(res.findings.filter((f) => f.category === 'secret').map((f) => `${f.ruleId}:${f.location.file}`).sort(),
    ['generic-api-key:locales/fr/common.json', 'generic-password:src/config.js', 'stripe-access-token:locales/en.json']);
});

test('build check applies the same filter through the shared helper', async () => {
  const repo = dirFor();
  fs.mkdirSync(path.join(repo, 'dist'), { recursive: true });
  const dist = report(['generic-password', 'dist/i18n/en.json', 'Password'], ['stripe-access-token', 'dist/main.js', PLACEHOLDERS[1]]);
  const res = await build.run(fakeCtx(repo, { mode: 'deep', reports: { dir: dist } }));
  assert.equal(res.evidence.filteredLocalizationNoise, 1);
  assert.deepEqual(res.findings.map((f) => f.ruleId), ['stripe-access-token']);
});

test('history check applies the same filter and does not repeat a secret that is still in the working tree', async () => {
  const g = dirFor();
  makeSecretRepo(g, 'clean');
  const still = ['stripe-access-token', 'src/payments.js', PLACEHOLDERS[1], { Commit: 'a'.repeat(40) }];
  const gone = ['github-pat', 'old-config.js', PLACEHOLDERS[2], { Commit: 'b'.repeat(40) }];
  const hist = report(still, [...still.slice(0, 3), { Commit: 'c'.repeat(40) }], gone, ['generic-password', 'i18n/en.json', 'Password', { Commit: 'd'.repeat(40) }]);
  const calls = [];
  const res = await history.run(fakeCtx(g, { mode: 'deep', reports: { git: hist, dir: report(['stripe-access-token', 'src/payments.js', PLACEHOLDERS[1]]) }, calls }));
  assert.equal(res.status, 'ran');
  assert.deepEqual(res.findings.map((f) => f.location.file), ['old-config.js'], 'only the history-only secret is reported');
  assert.equal(res.evidence.filteredLocalizationNoise, 1);
  assert.equal(res.evidence.duplicatesOfWorkingTree, 1);
  assert.deepEqual(res.evidence.duplicatesOfWorkingTreeSample[0], { ruleId: 'stripe-access-token', file: 'src/payments.js', commits: ['aaaaaaaaaaaa', 'cccccccccccc'], commitCount: 2 });
  assert.deepEqual(calls.map((c) => c.args[0]), ['git', 'dir']);
  const everything = JSON.stringify([res]);
  for (const p of PLACEHOLDERS) assert.ok(!everything.includes(p));
  // a clean history needs no second scan
  const none = [];
  await history.run(fakeCtx(g, { mode: 'deep', reports: {}, calls: none }));
  assert.deepEqual(none.map((c) => c.args[0]), ['git']);
});
