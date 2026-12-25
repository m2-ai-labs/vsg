// The CI template is hardened (static) and passes the real zizmor with zero findings (live, VSG_LIVE=1, needs vsg setup).
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { discoverChecks } from '../src/core/checks.mjs';
import { defaultRegistryDir } from '../src/core/paths.mjs';
import { runPipeline } from '../src/core/pipeline.mjs';
import { loadRegistry } from '../src/core/registry.mjs';
import { rm, tmp } from './helpers/index.mjs';

const TEMPLATE = fileURLToPath(new URL('../ci/vsg-security.yml', import.meta.url));
const text = fs.readFileSync(TEMPLATE, 'utf8');
const lines = text.split('\n');
let work;
before(() => { work = tmp('vsg-ci-'); });
after(() => rm(work));

test('triggers: pull_request, push to the default branch, a weekly schedule and manual dispatch', () => {
  const on = text.slice(text.indexOf('\non:'), text.indexOf('\npermissions:'));
  for (const t of ['pull_request:', 'push:', 'branches: [main]', 'schedule:', 'workflow_dispatch:']) assert.ok(on.includes(t), t);
  assert.match(on, /cron: '\d+ \d+ \* \* \d'/, 'weekly');
});

test('permissions are contents: read at the top level and no job asks for more', () => {
  assert.match(text, /^permissions:\n {2}contents: read\n/m);
  assert.deepEqual(lines.filter((l) => /^\s*permissions:/.test(l)).length, 1);
  assert.ok(!/:\s*write\b|write-all/.test(text.replace(/#.*$/gm, '')), 'no write permission');
});

test('every action is pinned by a full commit SHA with the version in a trailing comment', () => {
  const uses = lines.filter((l) => /^\s*(- )?uses:/.test(l));
  assert.ok(uses.length >= 8);
  for (const l of uses) assert.match(l, /uses: actions\/[a-z-]+@[0-9a-f]{40} # v\d+\.\d+\.\d+$/, l);
  assert.deepEqual([...new Set(uses.map((l) => l.match(/actions\/([a-z-]+)@/)[1]))].sort(), ['cache', 'checkout', 'setup-node', 'upload-artifact']);
});

test('no secret or environment is needed; every checkout sets persist-credentials: false; no job changes the read-only permissions', () => {
  const noComments = text.replace(/#.*$/gm, '');
  assert.ok(!/\bsecrets\b|GITHUB_TOKEN|github\.token/.test(noComments), 'the template references no secret or token');
  assert.ok(!/^\s*(token|environment):/m.test(noComments), 'no token is handed to a step and no environment has to be created');
  assert.ok(!text.includes('VSG_CHECKOUT_TOKEN'));
  const checkouts = lines.filter((l) => /uses: actions\/checkout@/.test(l)).length;
  assert.equal(checkouts, 4);
  assert.equal(lines.filter((l) => /^\s*persist-credentials: false$/.test(l)).length, checkouts);
  assert.match(text, /^permissions:\n {2}contents: read\n\n/m);
  assert.deepEqual(lines.filter((l) => /^\s*permissions:/.test(l)), ['permissions:']);
});

test('vsg comes from a configurable repository at a pinned commit; the tools directory is cached; scan on PR/push, deep and url on schedule', () => {
  assert.match(text, /^ {2}VSG_REPOSITORY: m2-ai-labs\/vsg$/m);
  assert.match(text, /^ {2}VSG_REF: '[0-9a-f]{40}' # .*update it deliberately/m);
  assert.doesNotMatch(text, /VSG_REF: '0{40}'/, 'the ref is a real commit');
  assert.match(text, /repository: \$\{\{ env\.VSG_REPOSITORY \}\}/);
  assert.match(text, /ref: \$\{\{ env\.VSG_REF \}\}/);
  assert.ok(text.includes('actions/cache@') && text.includes('path: .vsg-tools') && text.includes('VSG_TOOLS_DIR'));
  const scanJob = text.slice(text.indexOf('\n  scan:'), text.indexOf('\n  deep:'));
  const deepJob = text.slice(text.indexOf('\n  deep:'));
  assert.match(scanJob, /github\.event_name == 'pull_request' \|\| github\.event_name == 'push'/);
  assert.match(scanJob, /vsg\.mjs scan product/);
  assert.ok(!/clamav|freshclam/.test(scanJob), 'ClamAV only in the scheduled job');
  assert.match(deepJob, /github\.event_name == 'schedule'/);
  assert.match(deepJob, /apt-get install[^\n]*clamav/);
  assert.match(deepJob, /freshclam/);
  assert.match(deepJob, /vsg deep product/);
  assert.match(deepJob, /vsg url "\$u" --repo product/);
  assert.match(deepJob, /vsg\.config\.json/);
  for (const job of [scanJob, deepJob]) {
    assert.match(job, /run: npm ci --omit=dev --ignore-scripts\n {8}working-directory: vsg-tool\n[^]*vsg\.mjs setup/, 'vsg has one dependency, installed before it runs');
    assert.match(job, /GITHUB_STEP_SUMMARY/);
    assert.match(job, /upload-artifact@[^\n]*\n[^]*path: product\/\.vsg\//);
  }
  assert.match(text, /agent-review/, 'the INCOMPLETE-without-requiredChecks.remove note is documented in the template');
});

test('a pull request is compared with its base branch: github.base_ref goes through env, never into the script, and the full history is fetched', () => {
  const scanJob = text.slice(text.indexOf('\n  scan:'), text.indexOf('\n  deep:'));
  const deepJob = text.slice(text.indexOf('\n  deep:'));
  assert.match(scanJob, /env:\n {10}BASE_REF: \$\{\{ github\.base_ref \}\}/);
  assert.match(scanJob, /args=\(--base "origin\/\$BASE_REF"\)/);
  assert.match(scanJob, /vsg\.mjs scan product "\$\{args\[@\]\}"/);
  assert.ok(!/github\.base_ref/.test(text.replace(/^\s*BASE_REF: .*$/m, '')), 'base_ref appears only as the env value');
  for (const job of [scanJob, deepJob]) assert.match(job, /path: product\n {10}fetch-depth: 0\n/, 'every product checkout has the full history, so origin/<branch> and the merge-base exist');
});

test('posture is not run in CI: no token is passed to a step, and the template says why and where posture runs', () => {
  const noComments = text.replace(/#.*$/gm, '');
  assert.ok(!/GH_TOKEN|GITHUB_TOKEN|github\.token/.test(noComments));
  assert.match(text, /Repository posture[^\n]*is NOT checked in CI/);
  assert.match(text, /Administration: read/);
});

test('no expression is expanded inside a run script (template injection)', () => {
  const runBlocks = text.split(/^\s*run: /m).slice(1).map((b) => b.split(/\n {6}- |\n {4}\w/)[0]);
  assert.ok(runBlocks.length >= 6);
  for (const b of runBlocks) assert.ok(!b.includes('${{'), b);
});

// The template must pass vsg's own workflows check (zizmor) with zero findings. Needs `vsg setup`.
test('live: the real pinned zizmor reports no findings on the template', { skip: process.env.VSG_LIVE !== '1' && 'set VSG_LIVE=1 to run' }, async () => {
  const repo = path.join(work, 'repo');
  fs.mkdirSync(path.join(repo, '.github', 'workflows'), { recursive: true });
  fs.copyFileSync(TEMPLATE, path.join(repo, '.github', 'workflows', 'vsg-security.yml'));
  const checks = (await discoverChecks()).filter((c) => c.id === 'workflows');
  const result = await runPipeline({ mode: 'scan', repo, out: path.join(work, 'out'), checks, registry: loadRegistry(defaultRegistryDir) });
  const row = result.coverage.find((c) => c.id === 'workflows');
  assert.equal(row.status, 'ran', row.reason);
  assert.deepEqual(result.findings.map((f) => `${f.sources[0].ruleId} ${f.location.file}:${f.location.line}`), []);
});
