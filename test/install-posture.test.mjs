// Install-time protection posture. Warning only: the findings are in the "posture" category and never block.
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import posture, { applies, run } from '../src/checks/install-posture/index.mjs';
import { makeFinding } from '../src/core/findings.mjs';
import { applyPolicy, EXIT_CODES } from '../src/core/gate.mjs';
import { runPipeline } from '../src/core/pipeline.mjs';
import { detect } from '../src/core/detect.mjs';
import { makeRepo, npmLock, packageJson, pnpmLock } from './helpers/dep-change.mjs';
import { rm, tmp } from './helpers/index.mjs';
import { ALWAYS_SCAN } from './helpers/required.mjs';

// These tests cover the tool-backed checks, which are part of the extended profile (--extended).
process.env.VSG_EXTENDED = '1';

const made = [];
after(() => { for (const d of made) rm(d); });
const repoOf = (files) => { const d = makeRepo(files, { prefix: 'vsg-ip-' }); made.push(path.dirname(d)); return d; };
const go = async (files) => {
  const repo = repoOf(files);
  const res = await run({ repo, detection: detect(repo) });
  const findings = applyPolicy(res.findings.map((f) => makeFinding(f, 'install-posture')));
  return { res, findings, keys: findings.map((f) => `${f.sources[0].ruleId.replace('install-posture/', '')}:${f.severity}`).sort() };
};
const wf = (steps) => `name: ci\non: [push]\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n${steps}\n`;

test('contract: not required in any mode, runs in scan, deep and release, not applicable on an empty repo', () => {
  assert.equal(posture.id, 'install-posture');
  assert.deepEqual(posture.requiredIn, []);
  assert.deepEqual(posture.modes, ['scan', 'deep', 'release']);
  assert.equal(applies({ detection: detect(repoOf({ 'index.js': '1' })) }).applies, false);
});

test('CI: an install step with no dependency firewall is a medium warning; Safe Chain, Aikido and sfw are each recognised', async () => {
  const bare = await go({ '.github/workflows/ci.yml': wf('      - run: npm ci\n      - run: npm test') });
  assert.deepEqual(bare.keys, ['firewall-absent:medium']);
  assert.equal(bare.findings[0].blocking, false);
  assert.equal(bare.findings[0].category, 'posture');

  for (const [label, steps] of [
    ['safe-chain package', '      - run: npm install -g @aikidosec/safe-chain && safe-chain setup\n      - run: npm ci'],
    ['aikido action', '      - uses: AikidoSec/safe-chain-action@v1\n      - run: pnpm install'],
    ['sfw prefix', '      - run: sfw npm ci'],
    ['socket firewall', '      - run: npx socket-firewall npm ci'],
  ]) {
    const r = await go({ '.github/workflows/ci.yml': wf(steps) });
    assert.deepEqual(r.keys, ['firewall-present:info'], label);
  }
  // a comment that mentions the firewall does not count, and a workflow without installs reports nothing
  assert.deepEqual((await go({ '.github/workflows/ci.yml': wf('      # TODO add safe-chain\n      - run: yarn install') })).keys, ['firewall-absent:medium']);
  assert.deepEqual((await go({ '.github/workflows/ci.yml': wf('      - run: echo hello') })).keys, []);
  // a local composite action that carries the firewall protects the workflows that call it
  const viaAction = await go({
    '.github/workflows/ci.yml': wf('      - uses: ./.github/actions/setup\n      - run: npm ci'),
    '.github/actions/setup/action.yml': "name: setup\nruns:\n  using: composite\n  steps:\n    - run: npm i -g @aikidosec/safe-chain\n      shell: bash\n",
  });
  assert.deepEqual(viaAction.keys, ['firewall-present:info']);
});

test('pnpm: dangerouslyAllowAllBuilds is a high warning that does not block; absent or false is clean', async () => {
  const lock = pnpmLock({ axios: '1.14.0' });
  for (const files of [
    { 'package.json': packageJson({ axios: '1.14.0' }), 'pnpm-lock.yaml': lock, 'pnpm-workspace.yaml': 'packages:\n  - .\ndangerouslyAllowAllBuilds: true\n' },
    { 'package.json': JSON.stringify({ name: 'x', pnpm: { dangerouslyAllowAllBuilds: true } }), 'pnpm-lock.yaml': lock },
    { 'package.json': packageJson({ axios: '1.14.0' }), 'pnpm-lock.yaml': lock, '.npmrc': 'dangerously-allow-all-builds=true\n' },
  ]) {
    const r = await go(files);
    assert.deepEqual(r.keys, ['pnpm-allow-all-builds:high']);
    assert.equal(r.findings[0].blocking, false, 'a posture finding never blocks, even at High');
  }
  const off = await go({ 'package.json': packageJson({ axios: '1.14.0' }), 'pnpm-lock.yaml': lock, 'pnpm-workspace.yaml': '# dangerouslyAllowAllBuilds: true\ndangerouslyAllowAllBuilds: false\n' });
  assert.deepEqual(off.keys, []);
});

test('pnpm: missing onlyBuiltDependencies is info only when dependencies have build scripts', async () => {
  const withBuild = `${pnpmLock({ esbuild: '0.21.0' }).replace('resolution: {integrity: sha512-AAAA}', 'resolution: {integrity: sha512-AAAA}\n    requiresBuild: true')}`;
  assert.deepEqual((await go({ 'package.json': packageJson({ esbuild: '0.21.0' }), 'pnpm-lock.yaml': withBuild })).keys, ['pnpm-no-only-built:info']);
  assert.deepEqual((await go({ 'package.json': packageJson({ esbuild: '0.21.0' }), 'pnpm-lock.yaml': withBuild, 'pnpm-workspace.yaml': 'onlyBuiltDependencies:\n  - esbuild\n' })).keys, []);
  assert.deepEqual((await go({ 'package.json': packageJson({ axios: '1.14.0' }), 'pnpm-lock.yaml': pnpmLock({ axios: '1.14.0' }) })).keys, []);
});

test('npm: .npmrc ignore-scripts=true is reported as present, its absence as a low warning', async () => {
  const files = { 'package.json': packageJson({ a: '1.0.0' }), 'package-lock.json': npmLock({ a: '1.0.0' }) };
  assert.deepEqual((await go(files)).keys, ['npm-ignore-scripts-unset:low']);
  assert.deepEqual((await go({ ...files, '.npmrc': 'registry=https://registry.npmjs.org/\nignore-scripts=true\n' })).keys, ['npm-ignore-scripts-set:info']);
  assert.deepEqual((await go({ ...files, '.npmrc': '; ignore-scripts=true\nignore-scripts=false\n' })).keys, ['npm-ignore-scripts-unset:low']);
});

test('pipeline: even the High pnpm warning leaves the verdict at PASS (exit 0)', async () => {
  const repo = repoOf({ 'package.json': packageJson({ axios: '1.14.0' }), 'pnpm-lock.yaml': pnpmLock({ axios: '1.14.0' }), 'pnpm-workspace.yaml': 'dangerouslyAllowAllBuilds: true\n' });
  const out = tmp('vsg-ip-out-');
  try {
    const stub = (id) => ({ id, title: id, modes: ['scan'], requiredIn: ['scan'], applies: () => true, run: async () => ({ status: 'ran', reason: '', findings: [], evidence: {} }) });
    const checks = [posture, ...['deps-vuln', 'secrets-tree', 'code', ...ALWAYS_SCAN, 'dep-change'].map(stub)];
    const r = await runPipeline({ mode: 'scan', repo, out, checks, registry: new Map() });
    assert.equal(r.verdict, 'PASS');
    assert.equal(EXIT_CODES[r.verdict], 0);
    assert.equal(r.findings.find((f) => f.check === 'install-posture').severity, 'high');
    assert.equal(r.coverage.find((c) => c.id === 'install-posture').required, false);
  } finally { rm(out); }
});

test('a folder installed from a path is covered by the lockfile of the project that installs it', async () => {
  const root = JSON.stringify({ name: 'shop', dependencies: { '@acme/kit': 'file:vendor/kit' } });
  const kit = JSON.stringify({ name: '@acme/kit', dependencies: { 'tiny-thing': '^1.0.0' } });
  const lock = JSON.stringify({ name: 'shop', lockfileVersion: 3, packages: {} });
  const covered = await go({ 'package.json': root, 'vendor/kit/package.json': kit, 'package-lock.json': lock });
  assert.ok(!covered.findings.some((f) => /no-lockfile/.test(f.key)), JSON.stringify(covered.findings.map((f) => f.key)));
  // nothing installs it: it is asked for on its own
  const alone = await go({ 'package.json': JSON.stringify({ name: 'shop', dependencies: {} }), 'vendor/kit/package.json': kit, 'package-lock.json': lock });
  assert.ok(alone.findings.some((f) => /no-lockfile/.test(f.key) || /No lockfile/.test(f.title)));
});
