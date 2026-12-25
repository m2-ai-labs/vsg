// iac check (Trivy). Recorded Trivy SARIF for the Dockerfile fixture; a live run with the real pinned Trivy when VSG_LIVE=1.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import iac, { hasKubernetesManifest, mapTrivy, run } from '../src/checks/iac/index.mjs';
import { discoverChecks } from '../src/core/checks.mjs';
import { detect } from '../src/core/detect.mjs';
import { makeFinding } from '../src/core/findings.mjs';
import { applyPolicy } from '../src/core/gate.mjs';
import { resolveTool } from '../src/core/installer.mjs';
import { runPipeline } from '../src/core/pipeline.mjs';
import { defaultRegistryDir } from '../src/core/paths.mjs';
import { loadRegistry, validateTool } from '../src/core/registry.mjs';
import { rm, tmp } from './helpers/index.mjs';

// These tests cover the tool-backed checks, which are part of the extended profile (--extended).
process.env.VSG_EXTENDED = '1';

const FX = fileURLToPath(new URL('./fixtures/iac/', import.meta.url));
const recorded = fs.readFileSync(path.join(FX, 'trivy-vulnerable.sarif.json'), 'utf8');
let work;
let n = 0;
before(() => { work = tmp('vsg-iac-'); });
after(() => rm(work));
const copy = (name) => { const d = path.join(work, `r${n++}`); fs.cpSync(path.join(FX, name), d, { recursive: true }); return d; };
const write = (dir, rel, text) => { fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true }); fs.writeFileSync(path.join(dir, rel), text); };
const cov = (r) => r.coverage.find((c) => c.id === 'iac');
const emptyRepo = () => { const d = path.join(work, `e${n++}`); fs.mkdirSync(d); return d; };

test('contract: optional, all repository modes', () => {
  assert.equal(iac.id, 'iac');
  assert.deepEqual(iac.requiredIn, []);
  assert.deepEqual(iac.modes, ['scan', 'deep', 'release']);
});

test('trivy is pinned to a post-incident release, never the compromised v0.69.4 or images 0.69.5 to 0.69.6, with SHA-256 for both platforms', () => {
  const t = JSON.parse(fs.readFileSync(path.join(defaultRegistryDir, 'trivy.json'), 'utf8'));
  assert.deepEqual(validateTool(t), []);
  assert.equal(t.name, 'trivy');
  assert.ok(!['0.69.4', '0.69.5', '0.69.6'].includes(t.version));
  const [maj, min] = t.version.split('.').map(Number);
  assert.ok(maj === 0 && min >= 70, 'newer than the March 2026 incident releases');
  assert.deepEqual(Object.keys(t.platforms).sort(), ['linux-x64', 'win32-x64']);
  for (const p of Object.values(t.platforms)) {
    assert.match(p.sha256, /^[0-9a-f]{64}$/);
    assert.ok(p.url.includes(`/v${t.version}/`));
    assert.ok(!p.url.includes('0.69.4'));
  }
  assert.ok(t.checksumsUrl.includes(`v${t.version}`), 'cross-checked against the release checksums file');
  assert.ok(loadRegistry().has('trivy'));
});

test('applies for Dockerfiles, compose files, Kubernetes manifests and Terraform; not for other repositories', () => {
  const ctx = (repo) => ({ repo, detection: detect(repo) });
  assert.equal(iac.applies(ctx(copy('vulnerable'))), true);
  const compose = emptyRepo(); write(compose, 'docker-compose.yml', 'services: {}\n');
  assert.equal(iac.applies(ctx(compose)), true);
  const tf = emptyRepo(); write(tf, 'infra/main.tf', 'terraform {}\n');
  assert.equal(iac.applies(ctx(tf)), true);
  const k8s = emptyRepo(); write(k8s, 'deploy/web.yaml', 'apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n');
  assert.equal(hasKubernetesManifest(k8s), true);
  assert.equal(iac.applies(ctx(k8s)), true);
  const plain = emptyRepo(); write(plain, 'config.yaml', 'name: app\nkind-of: yaml\n'); write(plain, 'package.json', '{}');
  assert.equal(iac.applies(ctx(plain)).applies, false);
  assert.equal(iac.applies(ctx(emptyRepo())).applies, false);
  const wf = emptyRepo(); write(wf, '.github/workflows/ci.yml', 'apiVersion: x\nkind: y\n');
  assert.equal(hasKubernetesManifest(wf), false, 'workflow files are not manifests');
});

test('recorded Trivy SARIF imports as config findings: root user (High), latest tag (Medium), no healthcheck (Low); none block', async () => {
  const repo = copy('vulnerable');
  let call;
  const ctx = { repo, out: path.join(work, 'out'), registry: new Map([['trivy', { version: '0.75.0' }]]), runTool: async (name, args, o) => { call = { name, args, o }; return { status: 'ran', exitCode: 0, stdout: recorded, stderr: '' }; } };
  const res = await run(ctx);
  assert.equal(res.status, 'ran');
  assert.equal(res.toolVersion, '0.75.0');
  assert.equal(call.name, 'trivy');
  assert.deepEqual(call.args.slice(0, 2), ['config', '--format']);
  assert.ok(call.args.includes('sarif') && call.args.includes('--skip-check-update'));
  assert.equal(call.args[call.args.indexOf('--config') + 1], '', 'repository trivy.yaml is not loaded');
  assert.equal(call.args[call.args.indexOf('--ignorefile') + 1], '', 'repository .trivyignore is not loaded');
  assert.equal(call.o.cwd, ctx.out, 'runs outside the repository');
  assert.equal(call.args.at(-1), repo);
  const gated = applyPolicy(res.findings.map((f) => makeFinding(f, 'iac')));
  assert.deepEqual(gated.map((f) => [f.sources[0].ruleId, f.severity]).sort(), [['DS-0001', 'medium'], ['DS-0002', 'high'], ['DS-0026', 'low']]);
  assert.ok(gated.every((f) => f.category === 'iac' && f.location.file === 'Dockerfile' && f.location.line === 1));
  assert.deepEqual(gated.filter((f) => f.blocking).map((f) => f.sources[0].ruleId), ['DS-0002'], 'only the High finding blocks');
  const root = gated.find((f) => f.sources[0].ruleId === 'DS-0002');
  assert.match(root.fix, /USER command/);
  assert.ok(!root.description.includes('Vulnerability DS-0002'), 'Trivy boilerplate is not copied');
});

test('mapTrivy on an empty result and failures to run', async () => {
  assert.deepEqual(mapTrivy({ runs: [{ tool: { driver: { rules: [] } }, results: [] }] }, '/x'), []);
  const base = { repo: '/x', out: '/y', registry: new Map() };
  assert.equal((await run({ ...base, runTool: async () => ({ status: 'not_run', reason: 'trivy is not installed. Run vsg setup.' }) })).reason, 'trivy is not installed. Run vsg setup.');
  assert.match((await run({ ...base, runTool: async () => ({ status: 'ran', exitCode: 2, stdout: '', stderr: 'FATAL boom' }) })).reason, /exit code 2: FATAL boom/);
  assert.match((await run({ ...base, runTool: async () => ({ status: 'ran', exitCode: 0, stdout: 'not json', stderr: '' }) })).reason, /valid SARIF/);
});

test('a repository without IaC files skips the check through the pipeline', async () => {
  const checks = (await discoverChecks()).filter((c) => c.id === 'iac');
  const r = await runPipeline({ mode: 'scan', repo: emptyRepo(), out: path.join(work, `o${n++}`), checks });
  assert.equal(cov(r).status, 'not_applicable');
});

// Live run: the real pinned Trivy through the pipeline (needs `vsg setup`). Skipped unless VSG_LIVE=1.
test('live: real Trivy reports the Dockerfile fixture and is quiet on the clean one', { skip: process.env.VSG_LIVE !== '1' && 'set VSG_LIVE=1 to run' }, async () => {
  const registry = loadRegistry();
  assert.ok(resolveTool(registry.get('trivy')), 'trivy is installed: run vsg setup');
  const checks = (await discoverChecks()).filter((c) => c.id === 'iac');
  const bad = await runPipeline({ mode: 'scan', repo: copy('vulnerable'), out: path.join(work, `o${n++}`), checks, registry });
  assert.equal(cov(bad).status, 'ran', cov(bad).reason);
  const ids = bad.findings.map((f) => f.sources[0].ruleId);
  assert.ok(ids.includes('DS-0001') && ids.includes('DS-0002'), `latest tag and root user found: ${ids}`);
  // policy since 2026-10-05: High IaC findings block (root user is High); the Medium and Low ones do not
  assert.deepEqual(bad.findings.filter((f) => f.blocking).map((f) => f.sources[0].ruleId), ['DS-0002']);
  assert.equal(bad.findings.find((f) => f.sources[0].ruleId === 'DS-0002').severity, 'high');
  for (const f of bad.findings.filter((x) => x.sources[0].ruleId !== 'DS-0002')) assert.ok(!f.blocking && ['medium', 'low', 'info'].includes(f.severity), `${f.sources[0].ruleId} does not block`);
  const good = await runPipeline({ mode: 'scan', repo: copy('clean'), out: path.join(work, `o${n++}`), checks, registry });
  assert.equal(cov(good).status, 'ran', cov(good).reason);
  assert.equal(good.findings.length, 0);
});
