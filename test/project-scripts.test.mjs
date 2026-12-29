// project-scripts check. A fixture project whose scripts are tiny node programs (failing test, failing lint, passing build).
// Release blocks on the test failure and only warns on lint; deep only warns; scan never runs any script.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import projectScripts, { packageManagerCommand, tailOf, findOnPath, TAIL_LINES } from '../src/checks/project-scripts/index.mjs';
import { discoverChecks } from '../src/core/checks.mjs';
import { runPipeline } from '../src/core/pipeline.mjs';
import { materialize } from './helpers/agent-fixtures.mjs';
import { rm, tmp } from './helpers/index.mjs';

// These tests cover the tool-backed checks, which are part of the extended profile (--extended).
process.env.VSG_EXTENDED = '1';

const FX = fileURLToPath(new URL('./fixtures/project-scripts/', import.meta.url));
let work;
let n = 0;
before(() => { work = tmp('vsg-scripts-'); });
after(() => rm(work));

/** Copy of the fixture. installed: add a fake node_modules so dependencies count as installed. */
function project({ installed = true, scripts } = {}) {
  const dir = materialize(FX, path.join(work, `p${n++}`));
  if (installed) fs.mkdirSync(path.join(dir, 'node_modules', '.fake'), { recursive: true });
  if (scripts) {
    const pkg = JSON.parse(fs.readFileSync(path.join(dir, 'package.json'), 'utf8'));
    pkg.scripts = scripts;
    fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify(pkg));
  }
  return dir;
}
const marker = (dir, name) => fs.existsSync(path.join(dir, `MARKER-${name}.txt`));
const checks = async () => (await discoverChecks()).filter((c) => c.id === 'project-scripts');
const go = async (mode, repo) => runPipeline({ mode, repo, out: path.join(work, `out${n++}`), checks: await checks() });
const finding = (r, name) => r.findings.find((f) => f.sources[0].ruleId === `script-${name}`);
const entry = (r) => r.coverage.find((c) => c.id === 'project-scripts');
const summary = (r) => JSON.parse(fs.readFileSync(path.join(r.outputs.raw, 'project-scripts', 'summary.json'), 'utf8'));

test('contract: deep and release only, required in release', () => {
  assert.equal(projectScripts.id, 'project-scripts');
  assert.deepEqual(projectScripts.modes, ['deep', 'release']);
  assert.deepEqual(projectScripts.requiredIn, ['release']);
});

test('release: a failing test blocks, a failing lint only warns, a passing build is clean, missing scripts are not_applicable', async () => {
  const repo = project();
  const r = await go('release', repo);
  assert.equal(entry(r).status, 'ran');
  assert.equal(entry(r).required, true);
  const t = finding(r, 'test');
  assert.equal(t.blocking, true);
  assert.equal(t.severity, 'high');
  assert.match(t.blockReason, /build, typecheck or test failure/);
  assert.match(t.evidence, /FAIL test: 1 assertion failed, CI=1/, 'output tail recorded, and the script saw CI=1');
  const l = finding(r, 'lint');
  assert.equal(l.blocking, false);
  assert.equal(l.severity, 'medium');
  assert.equal(finding(r, 'build'), undefined);
  assert.equal(r.verdict, 'BLOCKED');
  assert.ok(marker(repo, 'test') && marker(repo, 'lint') && marker(repo, 'build'), 'scripts really ran in the repository');
  const s = summary(r).scripts;
  assert.equal(s.typecheck.status, 'not_applicable');
  assert.equal(s.test.status, 'failed');
  assert.equal(s.test.exitCode, 1);
  assert.equal(s.build.status, 'passed');
  assert.equal(typeof s.build.durationMs, 'number');
  assert.match(summary(r).notice, /project code ran/);
  assert.match(JSON.stringify(entry(r).dataVersions), /project code ran/, 'the report evidence states that project code ran');
  assert.match(fs.readFileSync(path.join(r.outputs.details), 'utf8'), /project code ran/);
});

test('release: a failing lint alone never blocks, and a clean project has no findings', async () => {
  const lintOnly = await go('release', project({ scripts: { lint: 'node scripts/fail.js lint', build: 'node scripts/pass.js build' } }));
  assert.equal(lintOnly.findings.filter((f) => f.blocking).length, 0);
  assert.equal(finding(lintOnly, 'lint').severity, 'medium');
  const clean = await go('release', project({ scripts: { test: 'node scripts/pass.js test', build: 'node scripts/pass.js build' } }));
  assert.equal(clean.findings.length, 0);
  assert.equal(entry(clean).status, 'ran');
});

test('release: a failing build and a failing typecheck block too', async () => {
  const r = await go('release', project({ scripts: { 'type-check': 'node scripts/fail.js typecheck', build: 'node scripts/fail.js build' } }));
  assert.equal(finding(r, 'typecheck').blocking, true);
  assert.equal(finding(r, 'build').blocking, true);
  assert.equal(summary(r).scripts.typecheck.script, 'type-check');
});

test('deep: every failure is only a warning', async () => {
  const repo = project();
  const r = await go('deep', repo);
  assert.equal(entry(r).status, 'ran');
  assert.equal(entry(r).required, false);
  assert.ok(finding(r, 'test') && finding(r, 'lint'));
  assert.equal(r.findings.filter((f) => f.blocking).length, 0);
  assert.equal(finding(r, 'test').severity, 'medium');
  assert.ok(marker(repo, 'test'));
});

test('scan never runs any project script (marker file test)', async () => {
  const repo = project();
  const r = await go('scan', repo);
  assert.equal(r.coverage.some((c) => c.id === 'project-scripts'), false, 'not selected in scan mode');
  for (const name of ['test', 'lint', 'build']) assert.equal(marker(repo, name), false, `${name} did not run`);
});

test('without node_modules nothing runs: not_run "dependencies not installed", and release is INCOMPLETE', async () => {
  const repo = project({ installed: false });
  const r = await go('release', repo);
  assert.equal(entry(r).status, 'not_run');
  assert.match(entry(r).reason, /dependencies not installed/);
  assert.match(entry(r).reason, /No project code was executed/);
  assert.equal(r.verdict, 'INCOMPLETE');
  assert.equal(r.findings.length, 0);
  for (const name of ['test', 'lint', 'build']) assert.equal(marker(repo, name), false);
  assert.equal(summary(r).scripts.test.status, 'not_run');
});

test('a project with no scripts records every script as not_applicable; the npm init placeholder test is not a test', async () => {
  const r = await go('release', project({ scripts: { test: 'echo "Error: no test specified" && exit 1', start: 'node index.js' } }));
  assert.equal(entry(r).status, 'ran');
  assert.equal(r.findings.length, 0);
  assert.deepEqual(Object.values(summary(r).scripts).map((s) => s.status), ['not_applicable', 'not_applicable', 'not_applicable', 'not_applicable']);
});

test('does not apply without package.json or pytest files', () => {
  const empty = path.join(work, 'empty');
  fs.mkdirSync(empty);
  assert.equal(projectScripts.applies({ repo: empty }).applies, false);
  assert.equal(projectScripts.applies({ repo: project() }), true);
  const py = path.join(work, 'py');
  fs.mkdirSync(path.join(py, 'tests'), { recursive: true });
  assert.equal(projectScripts.applies({ repo: py }), true);
});

test('package manager invocation: fixed argument array, no shell string', () => {
  const direct = packageManagerCommand('npm', 'test', '/usr/bin/npm');
  if (process.platform === 'win32') {
    assert.deepEqual(direct, { command: '/usr/bin/npm', args: ['run', 'test'] }, 'only .cmd shims go through cmd.exe');
    const cmd = packageManagerCommand('pnpm', 'build', 'C:\\x\\pnpm.CMD');
    assert.deepEqual(cmd.args, ['/d', '/s', '/c', 'pnpm', 'run', 'build']);
    assert.match(cmd.command, /cmd\.exe$/i);
  } else {
    assert.deepEqual(direct, { command: '/usr/bin/npm', args: ['run', 'test'] });
  }
  assert.ok(findOnPath('node'), 'node is found on PATH');
  assert.equal(findOnPath('definitely-not-a-real-tool-xyz'), null);
});

test('output tail: last 40 lines, ANSI removed, secrets scrubbed', () => {
  const esc = String.fromCharCode(27);
  const secret = `ghp${'_'}${'a1B2c3D4e5'.repeat(4)}`;
  const lines = Array.from({ length: 100 }, (_v, i) => `line ${i}`);
  lines.push(`${esc}[31mred${esc}[0m token ${secret}`);
  const tail = tailOf(lines.join('\n'), '');
  const out = tail.split('\n');
  assert.equal(out.length, TAIL_LINES);
  assert.ok(!tail.includes(secret));
  assert.ok(!tail.includes(esc));
  assert.ok(tail.includes('line 99'));
});
