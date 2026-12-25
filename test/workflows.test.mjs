// Workflows check (zizmor). Recorded zizmor SARIF for the fixtures; a live run with the real pinned zizmor when VSG_LIVE=1.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import workflows, { applies, mapZizmor, run } from '../src/checks/workflows/index.mjs';
import { discoverChecks } from '../src/core/checks.mjs';
import { detect } from '../src/core/detect.mjs';
import { makeFinding } from '../src/core/findings.mjs';
import { applyPolicy } from '../src/core/gate.mjs';
import { runPipeline } from '../src/core/pipeline.mjs';
import { defaultRegistryDir } from '../src/core/paths.mjs';
import { loadRegistry } from '../src/core/registry.mjs';
import { materialize } from './helpers/agent-fixtures.mjs';
import { rm, tmp } from './helpers/index.mjs';

const FX = fileURLToPath(new URL('./fixtures/workflows/', import.meta.url));
const recorded = (name) => fs.readFileSync(path.join(FX, 'recorded', `${name}.sarif.json`), 'utf8');

let work;
let n = 0;
before(() => { work = tmp('vsg-workflows-'); });
after(() => rm(work));
const repoFrom = (fixture) => materialize(path.join(FX, fixture), path.join(work, `repo${n++}`));

const gated = (raw) => applyPolicy(raw.map((f) => makeFinding(f, 'workflows')));
const ctxFor = (repo, runTool) => ({ repo, detection: detect(repo), registry: new Map([['zizmor', { version: '1.30.1' }]]), runTool });
const ok = (stdout, exitCode = 0) => ({ status: 'ran', exitCode, stdout, stderr: '' });

test('check contract and applicability', () => {
  assert.equal(workflows.id, 'workflows');
  assert.deepEqual(workflows.requiredIn, [], 'required in scan through the gate table, only when workflows exist');
  assert.equal(applies({ detection: detect(repoFrom('risky')) }), true);
  const empty = path.join(work, 'empty');
  fs.mkdirSync(empty);
  assert.equal(applies({ detection: detect(empty) }).applies, false);
});

test('zizmor is pinned: version, license, both platforms with SHA-256, and only the GitHub token variables in its environment', () => {
  const z = loadRegistry(defaultRegistryDir).get('zizmor');
  assert.equal(z.version, '1.30.1');
  assert.equal(z.license, 'MIT');
  assert.deepEqual(Object.keys(z.platforms).sort(), ['linux-x64', 'win32-x64']);
  assert.equal(z.platforms['win32-x64'].archive, 'zip');
  assert.equal(z.platforms['linux-x64'].archive, 'tar.gz');
  assert.match(z.platforms['win32-x64'].url, /^https:\/\/github\.com\/zizmorcore\/zizmor\/releases\/download\/v1\.30\.1\/zizmor-x86_64-pc-windows-msvc\.zip$/);
  assert.deepEqual(z.env, ['GH_TOKEN', 'GITHUB_TOKEN']);
  assert.equal(z.checksumsUrl, undefined, 'no upstream checksums are published for this release');
  assert.match(z.checksumNote, /No upstream checksums/);
  for (const [name, t] of loadRegistry(defaultRegistryDir)) if (name !== 'zizmor') assert.ok(!(t.env ?? []).some((e) => /^(GH|GITHUB)_TOKEN$/.test(e)), `${name} must not receive the GitHub token`);
});

test('the risky workflow yields the expected zizmor findings, and the blocking ones block', () => {
  const findings = gated(mapZizmor(JSON.parse(recorded('risky')), '/unused'));
  const rules = findings.map((f) => f.sources[0].ruleId).sort();
  assert.deepEqual(rules, ['zizmor/artipacked', 'zizmor/dangerous-triggers', 'zizmor/excessive-permissions', 'zizmor/template-injection', 'zizmor/unpinned-uses', 'zizmor/unpinned-uses']);
  const rule = (r) => findings.filter((f) => f.sources[0].ruleId === r);
  for (const r of ['zizmor/template-injection', 'zizmor/excessive-permissions', 'zizmor/unpinned-uses']) {
    for (const f of rule(r)) {
      assert.equal(f.category, 'workflow');
      assert.equal(f.severity, 'high', r);
      assert.equal(f.confidence, 'high', r);
      assert.equal(f.blocking, true, `${r}: High severity with High confidence blocks`);
      assert.equal(f.location.file, '.github/workflows/ci.yml');
      assert.ok(f.fix.length > 10);
    }
  }
  const [injection] = rule('zizmor/template-injection');
  assert.equal(injection.location.line, 15);
  assert.match(injection.evidence, /github\.event\.pull_request\.title/);
  assert.deepEqual(rule('zizmor/unpinned-uses').map((f) => f.location.line).sort(), [10, 13]);
  const [trigger] = rule('zizmor/dangerous-triggers');
  assert.equal(trigger.severity, 'high');
  assert.equal(trigger.confidence, 'medium');
  assert.equal(trigger.blocking, false, 'High severity with only Medium confidence is reported, not blocking');
  const [artipacked] = rule('zizmor/artipacked');
  assert.equal(artipacked.severity, 'medium');
  assert.equal(artipacked.blocking, false);
});

test('the hardened workflow yields no findings', () => {
  assert.deepEqual(mapZizmor(JSON.parse(recorded('hardened')), '/unused'), []);
});

test('paths: zizmor reports paths relative to the git root, which are mapped back to the scanned repository', () => {
  const repo = repoFrom('risky');
  const sarif = JSON.parse(recorded('risky'));
  for (const r of sarif.runs[0].results) r.locations[0].physicalLocation.artifactLocation.uri = `apps/web/${r.locations[0].physicalLocation.artifactLocation.uri}`;
  const files = new Set(mapZizmor(sarif, repo).map((f) => f.location.file));
  assert.deepEqual([...files], ['.github/workflows/ci.yml']);
});

test('run: findings come from zizmor SARIF; exit codes 10 to 14 are results, not failures', async () => {
  const repo = repoFrom('risky');
  let args;
  const res = await run(ctxFor(repo, async (name, a) => { assert.equal(name, 'zizmor'); args = a; return ok(recorded('risky'), 14); }));
  assert.equal(res.status, 'ran');
  assert.equal(res.toolVersion, '1.30.1');
  assert.equal(res.findings.length, 6);
  assert.equal(res.dataVersions.mode, 'offline');
  for (const flag of ['--format', 'sarif', '--offline', '--no-config', '--no-ignores', '--strict-collection', '--collect=workflows', '--collect=actions']) assert.ok(args.includes(flag), flag);
  assert.equal(args.at(-1), './.github', 'inputs are the .github folders, never the whole tree');
  const clean = await run(ctxFor(repoFrom('hardened'), async () => ok(recorded('hardened'), 0)));
  assert.equal(clean.status, 'ran');
  assert.deepEqual(clean.findings, []);
});

test('run: a real zizmor failure or unreadable output is not_run, never an empty pass', async () => {
  const repo = repoFrom('risky');
  const failed = await run(ctxFor(repo, async () => ({ status: 'ran', exitCode: 1, stdout: '', stderr: 'error: failed to parse workflow\n' })));
  assert.equal(failed.status, 'not_run');
  assert.match(failed.reason, /exit code 1: error: failed to parse workflow/);
  assert.equal((await run(ctxFor(repo, async () => ok('not json')))).status, 'not_run');
  assert.equal((await run(ctxFor(repo, async () => ({ status: 'not_run', reason: 'zizmor is not installed. Run vsg setup.' })))).reason, 'zizmor is not installed. Run vsg setup.');
  assert.equal((await run(ctxFor(repo, async () => ({ ...ok(recorded('risky')), truncated: true })))).status, 'not_run');
});

test('online audits run only when a GitHub token variable exists, and fall back to offline when they fail', async () => {
  const saved = { GH_TOKEN: process.env.GH_TOKEN, GITHUB_TOKEN: process.env.GITHUB_TOKEN };
  try {
    delete process.env.GH_TOKEN;
    delete process.env.GITHUB_TOKEN;
    const repo = repoFrom('risky');
    const calls = [];
    const tool = async (_n, a) => { calls.push(a); return ok(recorded('risky'), 14); };
    assert.equal((await run(ctxFor(repo, tool))).dataVersions.mode, 'offline');
    assert.ok(calls[0].includes('--offline'));
    process.env.GITHUB_TOKEN = 'token-value-for-test-only';
    calls.length = 0;
    const online = await run(ctxFor(repo, tool));
    assert.ok(!calls[0].includes('--offline'), 'online with a token');
    assert.equal(online.dataVersions.mode, 'online');
    assert.ok(!JSON.stringify(calls).includes('token-value'), 'the token is never placed on the command line');
    calls.length = 0;
    const flaky = await run(ctxFor(repo, async (_n, a) => { calls.push(a); return a.includes('--offline') ? ok(recorded('risky'), 14) : { status: 'ran', exitCode: 1, stdout: '', stderr: 'HTTP 401' }; }));
    assert.equal(calls.length, 2);
    assert.equal(flaky.status, 'ran');
    assert.match(flaky.reason, /^degraded: online audits failed/);
    assert.equal(flaky.dataVersions.mode, 'offline');
  } finally {
    for (const [k, v] of Object.entries(saved)) { if (v === undefined) delete process.env[k]; else process.env[k] = v; }
  }
});

// Live run: the real pinned zizmor through the pipeline (needs `vsg setup`). Skipped unless VSG_LIVE=1.
test('live: real zizmor blocks the risky workflow and passes the hardened one', { skip: process.env.VSG_LIVE !== '1' && 'set VSG_LIVE=1 to run' }, async () => {
  const checks = (await discoverChecks()).filter((c) => c.id === 'workflows');
  const registry = loadRegistry(defaultRegistryDir);
  const scan = (fixture) => runPipeline({ mode: 'scan', repo: repoFrom(fixture), out: path.join(work, `live-${fixture}`), checks, registry });
  const risky = await scan('risky');
  assert.equal(risky.coverage.find((c) => c.id === 'workflows').status, 'ran', risky.coverage.find((c) => c.id === 'workflows').reason);
  const rules = new Set(risky.findings.map((f) => f.sources[0].ruleId));
  for (const r of ['zizmor/unpinned-uses', 'zizmor/template-injection', 'zizmor/excessive-permissions', 'zizmor/dangerous-triggers']) assert.ok(rules.has(r), r);
  assert.ok(risky.findings.some((f) => f.blocking && f.category === 'workflow'));
  assert.equal(risky.verdict, 'BLOCKED');
  const hardened = await scan('hardened');
  assert.equal(hardened.coverage.find((c) => c.id === 'workflows').status, 'ran');
  assert.deepEqual(hardened.findings, []);
});
