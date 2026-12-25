// Dependency-change signals (recorded registry fixtures on a local server, temp git repos, a scripted Docker for GuardDog),
// plus lockfile parsing. Live registry and GuardDog smoke runs need VSG_LIVE=1.
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import dep, { applies, findingsFor, reconcileGuardDogResults, resolveBase, run } from '../src/checks/dep-change/index.mjs';
import { interpretGuardDog } from '../src/checks/dep-change/guarddog.mjs';
import { keyOf, parseNpmLock, parsePnpmLock, parseRequirementsPinned, parseTomlLock } from '../src/checks/_lib/lockfiles.mjs';
import { makeFinding } from '../src/core/findings.mjs';
import { applyPolicy, EXIT_CODES } from '../src/core/gate.mjs';
import { runPipeline } from '../src/core/pipeline.mjs';
import { detect } from '../src/core/detect.mjs';
import { loadRegistry } from '../src/core/registry.mjs';
import { runProcess } from '../src/core/runner.mjs';
import { addBulk, fakeDocker, fixtureText, git, gitBase, makeCtx, makeRepo, npmLock, packageJson, pnpmLock, redirectFetch, registryServer, rewriterFor, writeFiles } from './helpers/dep-change.mjs';
import { rm, tmp } from './helpers/index.mjs';
import { ALWAYS_SCAN } from './helpers/required.mjs';

// These tests cover the tool-backed checks, which are part of the extended profile (--extended).
process.env.VSG_EXTENDED = '1';

const made = [];
const repoOf = (files) => { const d = makeRepo(files); made.push(path.dirname(d)); return d; };
const server = await registryServer();
after(async () => { await server.close(); for (const d of made) rm(d); });

const gated = (res) => applyPolicy(res.findings.map((f) => makeFinding(f, 'dep-change')));
const keys = (findings) => findings.map((f) => `${f.sources[0].ruleId.replace('dep-change/', '')}:${f.severity}:${f.blocking ? 'BLOCK' : 'warn'}`).sort();
const GUARDDOG = new Map([['guarddog', { name: 'guarddog', version: '3.2.0', image: 'ghcr.io/datadog/guarddog:v3.2.0@sha256:5b0804d480e83405120fc90c62b60ad844310418c836e567055b1ba8843e033d' }]]);

/** The March 2026 axios pattern as a repository: base lockfile on origin/main, the compromised update in the working tree. */
function axiosRepo() {
  const others = { 'follow-redirects': '1.15.9', 'form-data': '4.0.4', 'proxy-from-env': '1.1.0' };
  const repo = repoOf({ 'package.json': packageJson({ axios: '1.14.0' }), 'package-lock.json': npmLock({ axios: '1.14.0', ...others }, ['axios']) });
  gitBase(repo);
  writeFiles(repo, { 'package.json': packageJson({ axios: '1.14.1' }), 'package-lock.json': npmLock({ axios: '1.14.1', 'plain-crypto-js': '4.2.1', ...others }, ['axios']) });
  return repo;
}

test('check contract and applicability', () => {
  assert.equal(dep.id, 'dep-change');
  assert.deepEqual(dep.modes, ['scan', 'deep', 'release']);
  assert.ok(dep.requiredIn.includes('scan'));
  assert.equal(applies({ detection: detect(repoOf({ 'package-lock.json': npmLock({ a: '1.0.0' }) })) }), true);
  assert.equal(applies({ detection: detect(repoOf({ 'index.js': '1' })) }).applies, false);
});

test('fixture (i): the axios March 2026 pattern blocks (provenance dropped, fresh release, publisher change, new young dependency)', async () => {
  const repo = axiosRepo();
  const res = await run(makeCtx(repo, { server }));
  assert.equal(res.status, 'ran');
  const findings = gated(res);
  const axios = findings.filter((f) => f.location.package === 'axios');
  assert.deepEqual(keys(axios), ['fresh-risky-change:high:BLOCK', 'provenance-dropped:high:BLOCK', 'publisher-changed:medium:warn']);
  const drop = axios.find((f) => f.sources[0].ruleId.endsWith('provenance-dropped'));
  assert.equal(drop.blockReason, 'Suspicious dependency change');
  assert.match(drop.description, /1\.14\.0 \(base lockfile\) has npm provenance attestations/);
  assert.deepEqual(drop.location, { file: 'package-lock.json', package: 'axios', version: '1.14.1', ecosystem: 'npm' });
  const fresh = axios.find((f) => f.sources[0].ruleId.endsWith('fresh-risky-change'));
  assert.match(fresh.description, /plain-crypto-js/);
  assert.match(fresh.description, /under 72 hours/);
  // the new package itself: fresh, with an install script, and brand new
  const pcj = findings.filter((f) => f.location.package === 'plain-crypto-js');
  assert.ok(pcj.some((f) => f.sources[0].ruleId.endsWith('fresh-risky-change') && f.blocking));
  assert.ok(pcj.some((f) => f.sources[0].ruleId.endsWith('low-reputation') && !f.blocking));
  assert.ok(res.dataVersions.base);
  const summary = JSON.parse(res.evidence['summary.json']);
  assert.match(summary.notes.join('\n'), /base: origin\/main/);
  assert.match(summary.notes.join('\n'), /GuardDog skipped: it is not in the tool registry/);
});

test('fixture (ii): a routine minor update that keeps provenance and publisher does not block or warn', async () => {
  const repo = repoOf({ 'package.json': packageJson({ tinyutil: '2.3.0' }), 'package-lock.json': npmLock({ tinyutil: '2.3.0' }) });
  gitBase(repo);
  writeFiles(repo, { 'package-lock.json': npmLock({ tinyutil: '2.4.0' }) });
  const res = await run(makeCtx(repo, { server }));
  assert.equal(res.status, 'ran');
  assert.deepEqual(res.findings, []);
  const summary = JSON.parse(res.evidence['summary.json']);
  assert.equal(summary.analyzed, 1);
  assert.equal(summary.packages[0].comparison.source, 'base lockfile');
});

test('fixture (iii): a version removed from the registry blocks, and so does a package that is gone entirely', async () => {
  const repo = repoOf({ 'package-lock.json': npmLock({ 'ghost-pkg': '1.0.0' }) });
  gitBase(repo);
  writeFiles(repo, { 'package-lock.json': npmLock({ 'ghost-pkg': '1.0.1', 'vanished-pkg': '3.0.0' }) });
  const res = await run(makeCtx(repo, { server }));
  const findings = gated(res);
  assert.deepEqual(keys(findings), ['version-removed:high:BLOCK', 'version-removed:high:BLOCK']);
  assert.match(findings.find((f) => f.location.package === 'ghost-pkg').description, /published .* and has since been removed/);
  assert.match(findings.find((f) => f.location.package === 'vanished-pkg').description, /HTTP 404/);
});

test('fixture (iv): a low-reputation new package warns without blocking', async () => {
  const repo = repoOf({ 'package-lock.json': npmLock({ tinyutil: '2.4.0' }) });
  gitBase(repo);
  writeFiles(repo, { 'package-lock.json': npmLock({ tinyutil: '2.4.0', 'tiny-new-lib': '1.0.0' }) });
  const res = await run(makeCtx(repo, { server }));
  const findings = gated(res);
  assert.deepEqual(keys(findings), ['low-reputation:medium:warn']);
  assert.match(findings[0].description, /created 5 days ago and it had 12 downloads/);
  assert.equal(findings[0].blocking, false);
});

test('a single non-blocking signal never blocks: fresh release alone, new install script alone, publisher change alone', () => {
  const p = { name: 'x', version: '1.0.0', ecosystem: 'npm', file: 'package-lock.json' };
  const one = (id) => gated({ findings: findingsFor(p, { signals: [{ id, detail: id }], comparison: { version: '0.9.0', source: 'previous registry release' } }) });
  for (const id of ['fresh', 'new-install-script', 'publisher-changed', 'new-dependencies', 'low-reputation']) {
    const f = one(id);
    assert.equal(f.length, 1, id);
    assert.equal(f[0].severity, 'medium');
    assert.equal(f[0].blocking, false);
  }
  // fresh plus a new dependency that is NOT young stays a warning pair
  const pair = gated({ findings: findingsFor(p, { signals: [{ id: 'fresh', detail: 'f' }, { id: 'new-dependencies', detail: 'd', names: ['a'], recent: [] }] }) });
  assert.ok(pair.every((f) => !f.blocking));
  // fresh plus a new install script blocks
  assert.ok(gated({ findings: findingsFor(p, { signals: [{ id: 'fresh', detail: 'f' }, { id: 'new-install-script', detail: 's' }] }) }).some((f) => f.blocking));
});

test('fixture (v): a pnpm lockfile diff reports only the changed package, scoped names are encoded, and unchanged packages are not looked up', async () => {
  server.hits.length = 0;
  const repo = repoOf({
    'package.json': packageJson({ '@acme/ui': '1.0.0', tinyutil: '2.4.0' }),
    'pnpm-lock.yaml': pnpmLock({ '@acme/ui': '1.0.0', tinyutil: '2.4.0' }),
  });
  gitBase(repo);
  writeFiles(repo, { 'pnpm-lock.yaml': pnpmLock({ '@acme/ui': '1.1.0', tinyutil: '2.4.0' }) });
  const res = await run(makeCtx(repo, { server }));
  assert.equal(res.status, 'ran');
  assert.deepEqual(res.findings, []);
  const summary = JSON.parse(res.evidence['summary.json']);
  assert.deepEqual(summary.packages.map((x) => x.package), ['@acme/ui@1.1.0']);
  assert.equal(summary.packages[0].file, 'pnpm-lock.yaml');
  assert.ok(server.hits.some((h) => /^\/npm\/@acme%2Fui$/i.test(h)), `scoped packument request was ${server.hits.join(',')}`);
  assert.ok(!server.hits.some((h) => h.includes('tinyutil')));
});

test('fixture (vi): with no git history only direct dependencies are analyzed', async () => {
  server.hits.length = 0;
  const repo = repoOf({
    'package.json': packageJson({ tinyutil: '2.4.0' }),
    'package-lock.json': npmLock({ tinyutil: '2.4.0', kleur: '4.1.5', 'ghost-pkg': '1.0.1' }, ['tinyutil']),
  });
  const res = await run(makeCtx(repo, { server }));
  assert.equal(res.status, 'ran');
  const summary = JSON.parse(res.evidence['summary.json']);
  assert.deepEqual(summary.packages.map((x) => x.package), ['tinyutil@2.4.0']);
  assert.match(summary.notes[0], /no base available: the directory is not a git repository; only direct dependencies/);
  assert.ok(!server.hits.some((h) => h.includes('ghost-pkg') || h.includes('kleur')), 'transitive packages are not looked up');
  assert.equal(summary.packages[0].comparison.source, 'previous registry release');
});

test('a repository inside another repository is not treated as having a base', async () => {
  const outer = repoOf({ 'README.md': 'x' });
  gitBase(outer);
  writeFiles(outer, { 'inner/package.json': packageJson({ tinyutil: '2.4.0' }), 'inner/package-lock.json': npmLock({ tinyutil: '2.4.0' }) });
  const res = await run(makeCtx(path.join(outer, 'inner'), { server }));
  assert.match(JSON.parse(res.evidence['summary.json']).notes[0], /not the root of its git repository/);
});

test('base resolution: origin/main, --base override, a missing ref, and no remote branch', async () => {
  const repo = axiosRepo();
  const baseSha = git(repo, 'rev-parse', 'origin/main');
  assert.equal((await resolveBase(makeCtx(repo, { server }))).sha, baseSha);
  git(repo, 'add', '.'); git(repo, 'commit', '-q', '-m', 'bump');
  const head = git(repo, 'rev-parse', 'HEAD');
  const viaFlag = await resolveBase(makeCtx(repo, { server, flags: { base: 'HEAD' } }));
  assert.equal(viaFlag.sha, head);
  assert.equal(viaFlag.how, '--base');
  assert.match((await resolveBase(makeCtx(repo, { server, flags: { base: 'no-such-ref' } }))).why, /does not exist/);
  git(repo, 'update-ref', '-d', 'refs/remotes/origin/main');
  assert.match((await resolveBase(makeCtx(repo, { server }))).why, /no remote default branch/);
  // origin/master is the fallback when origin/main is absent
  git(repo, 'update-ref', 'refs/remotes/origin/master', baseSha);
  assert.equal((await resolveBase(makeCtx(repo, { server }))).ref, 'origin/master');
  // a committed update is still compared with the merge-base, not with HEAD
  const res = await run(makeCtx(repo, { server }));
  assert.ok(gated(res).some((f) => f.blocking));
});

test('a lockfile that is new relative to the base falls back to direct dependencies for that file', async () => {
  const repo = repoOf({ 'README.md': 'x' });
  gitBase(repo);
  writeFiles(repo, { 'package.json': packageJson({ tinyutil: '2.4.0' }), 'package-lock.json': npmLock({ tinyutil: '2.4.0', kleur: '4.1.5' }, ['tinyutil']) });
  const res = await run(makeCtx(repo, { server }));
  const summary = JSON.parse(res.evidence['summary.json']);
  assert.deepEqual(summary.packages.map((x) => x.package), ['tinyutil@2.4.0']);
  assert.match(summary.notes.join('\n'), /package-lock\.json does not exist .* at the base/);
});

/** Repository whose lockfile gains the given packages relative to origin/main. */
function growRepo(added) {
  const repo = repoOf({ 'package-lock.json': npmLock({ tinyutil: '2.4.0' }) });
  gitBase(repo);
  writeFiles(repo, { 'package-lock.json': npmLock({ tinyutil: '2.4.0', ...added }) });
  return repo;
}

test('registry failures: one in eleven unchecked is ran with a note; two in eleven is not_run', async () => {
  const bulk = addBulk(server, 11);
  server.failing.add('/npm/bulk0');
  let res = await run(makeCtx(growRepo(bulk), { server }));
  assert.equal(res.status, 'ran');
  assert.match(res.reason, /1 package\(s\) could not be checked/);
  assert.match(JSON.parse(res.evidence['summary.json']).notes.join('\n'), /1 of 11 packages could not be checked: bulk0@1\.0\.0/);
  server.failing.add('/npm/bulk1');
  res = await run(makeCtx(growRepo(bulk), { server }));
  assert.equal(res.status, 'not_run');
  assert.match(res.reason, /2 of 11 changed packages could not be checked \(limit 10%\)/);
  server.failing.clear();
});

test('more than 300 changed packages: the first 300 are analyzed and the rest are noted', async () => {
  const bulk = addBulk(server, 305);
  const res = await run(makeCtx(growRepo(bulk), { server }));
  assert.equal(res.status, 'ran');
  const summary = JSON.parse(res.evidence['summary.json']);
  assert.equal(summary.analyzed, 300);
  assert.match(summary.notes.join('\n'), /305 packages changed; only the first 300 \(new packages first\) were analyzed and 5 were not/);
});

test('a lockfile type that cannot be analyzed makes the check not_run, never a silent pass', async () => {
  const repo = repoOf({ 'yarn.lock': '# yarn lockfile v1\n', 'package.json': packageJson({ a: '1.0.0' }) });
  const ctx = makeCtx(repo, { server });
  assert.equal(applies(ctx), true);
  const res = await run(ctx);
  assert.equal(res.status, 'not_run');
  assert.match(res.reason, /does not support yarn\.lock/);
});

test('PyPI: requirements pins are compared with the base, fresh plus a young dependency blocks, a missing release blocks', async () => {
  const repo = repoOf({ 'requirements.txt': 'steadylib==3.1.0\nfastlib==1.0.0\ngonelib==1.0.0\n' });
  gitBase(repo);
  writeFiles(repo, { 'requirements.txt': 'steadylib==3.2.0\nfastlib==1.1.0  # bumped\ngonelib==2.0.0\nunpinned>=1\n' });
  const res = await run(makeCtx(repo, { server }));
  assert.equal(res.status, 'ran');
  const findings = gated(res);
  assert.deepEqual(keys(findings), ['fresh-risky-change:high:BLOCK', 'version-removed:high:BLOCK']);
  assert.equal(findings.find((f) => f.location.package === 'fastlib').location.ecosystem, 'PyPI');
  assert.match(findings.find((f) => f.location.package === 'fastlib').description, /freshdep \(2 days old\)/);
  assert.match(res.evidence['summary.json'], /PyPI provenance and publisher are not exposed/);
});

// ---- GuardDog ----
const gdJson = (name) => fixtureText(`guarddog/${name}.json`);

test('GuardDog: a high_risk verdict is a critical blocking malicious-package finding; the container is run hardened, by digest, with --rm', async () => {
  const calls = [];
  const repo = axiosRepo();
  const rp = fakeDocker({ calls, scans: { 'axios@1.14.1': gdJson('high-risk'), 'plain-crypto-js@4.2.1': gdJson('clean') } });
  const res = await run(makeCtx(repo, { server, registry: GUARDDOG, runProcess: rp }));
  assert.equal(res.status, 'ran');
  assert.equal(res.toolVersion, 'guarddog 3.2.0');
  const mal = gated(res).filter((f) => f.category === 'malicious-package');
  assert.equal(mal.length, 1);
  assert.equal(mal[0].severity, 'critical');
  assert.equal(mal[0].blocking, true);
  assert.equal(mal[0].blockReason, 'Known malicious package');
  assert.match(mal[0].evidence, /threat-process-download-exec/);
  const runs = calls.filter((a) => a[0] === 'run');
  assert.equal(runs.length, 2);
  for (const a of runs) {
    assert.ok(a.includes('--rm') && a.includes('--cap-drop') && a.includes('ALL') && a.includes('no-new-privileges'));
    assert.ok(a.includes(GUARDDOG.get('guarddog').image), 'image is referenced by digest');
    assert.deepEqual(a.slice(a.indexOf('scan') - 1, a.indexOf('scan') + 1), ['npm', 'scan']);
    assert.ok(a.includes('--output-format') && a.includes('json'));
    assert.match(a[a.indexOf('--name') + 1], /^vsg-guarddog-[0-9a-f]{12}$/);
  }
  assert.ok(res.evidence['guarddog.json']);
});

test('GuardDog: non-malicious issues are medium warnings, and capability-only output is silent', async () => {
  const repo = repoOf({ 'package-lock.json': npmLock({ tinyutil: '2.3.0' }) });
  gitBase(repo);
  writeFiles(repo, { 'package-lock.json': npmLock({ tinyutil: '2.4.0' }) });
  let res = await run(makeCtx(repo, { server, registry: GUARDDOG, runProcess: fakeDocker({ scans: { 'tinyutil@2.4.0': gdJson('suspicious') } }) }));
  let findings = gated(res);
  assert.deepEqual(keys(findings), ['guarddog/issues:medium:warn']);
  assert.match(findings[0].description, /suspicious.*threat-npm-preinstall-script/);
  res = await run(makeCtx(repo, { server, registry: GUARDDOG, runProcess: fakeDocker({ scans: { 'tinyutil@2.4.0': gdJson('clean') } }) }));
  assert.deepEqual(res.findings, []);
});

test('GuardDog: without Docker it is skipped with the reason, and the check still ran and still blocks on registry signals', async () => {
  const res = await run(makeCtx(axiosRepo(), { server, registry: GUARDDOG, runProcess: fakeDocker({ available: false }) }));
  assert.equal(res.status, 'ran');
  assert.match(res.reason, /^degraded: .*GuardDog skipped: Docker is installed but its engine is not running/);
  assert.equal(res.toolVersion, null);
  assert.ok(gated(res).some((f) => f.blocking));
  assert.equal(res.evidence['guarddog.json'], undefined);
});

test('GuardDog: a failed or timed-out scan is noted, the container is removed, and one retry is made without its sandbox when it cannot start', async () => {
  const calls = [];
  const repo = repoOf({ 'package-lock.json': npmLock({ tinyutil: '2.3.0' }) });
  gitBase(repo);
  writeFiles(repo, { 'package-lock.json': npmLock({ tinyutil: '2.4.0' }) });
  let res = await run(makeCtx(repo, { server, registry: GUARDDOG, runProcess: fakeDocker({ calls, scans: { 'tinyutil@2.4.0': () => ({ status: 'not_run', reason: 'timed out after 120s and was stopped' }) } }) }));
  assert.equal(res.status, 'ran');
  assert.match(res.evidence['summary.json'], /GuardDog could not scan tinyutil@2\.4\.0: timed out after 120s/);
  const name = calls.find((a) => a[0] === 'run')[calls.find((a) => a[0] === 'run').indexOf('--name') + 1];
  assert.ok(calls.some((a) => a[0] === 'rm' && a[1] === '-f' && a[2] === name), 'the named container is force-removed after a timeout');

  let attempts = 0;
  const flaky = (o) => {
    attempts++;
    return o.args.includes('--no-sandbox')
      ? { status: 'ran', exitCode: 0, stdout: gdJson('clean'), stderr: '', durationMs: 1 }
      : { status: 'ran', exitCode: 1, stdout: '', stderr: 'Error: sandbox is required but unavailable', durationMs: 1 };
  };
  res = await run(makeCtx(repo, { server, registry: GUARDDOG, runProcess: fakeDocker({ scans: { 'tinyutil@2.4.0': flaky } }) }));
  assert.equal(attempts, 2);
  assert.deepEqual(res.findings, []);
});

test('GuardDog: at most 25 packages are scanned, and a hostile package name from a lockfile never reaches a command line', async () => {
  const calls = [];
  const bulk = addBulk(server, 30);
  const repo = growRepo({ ...bulk });
  let res = await run(makeCtx(repo, { server, registry: GUARDDOG, runProcess: fakeDocker({ calls, scans: {} }) }));
  assert.equal(calls.filter((a) => a[0] === 'run').length, 25);
  assert.match(res.evidence['summary.json'], /GuardDog scanned the first 25 of 30 changed packages; 5 were not scanned/);

  calls.length = 0;
  const evil = makeRepo({ 'package-lock.json': npmLock({ tinyutil: '2.4.0' }) });
  made.push(path.dirname(evil));
  gitBase(evil);
  const lock = JSON.parse(npmLock({ tinyutil: '2.4.0', ...addBulk(server, 25) }));
  lock.packages['node_modules/--evil'] = { version: '1.0.0', resolved: 'https://registry.npmjs.org/x/-/x-1.0.0.tgz' };
  lock.packages['node_modules/ok-name'] = { version: '--privileged', resolved: 'https://registry.npmjs.org/x/-/x-1.0.0.tgz' };
  writeFiles(evil, { 'package-lock.json': JSON.stringify(lock) });
  res = await run(makeCtx(evil, { server, registry: GUARDDOG, runProcess: fakeDocker({ calls }) }));
  assert.match(res.evidence['summary.json'], /2 package name\(s\) or version\(s\) were not valid registry identifiers/);
  assert.ok(!calls.flat().some((a) => a.includes('--evil') || a.includes('--privileged')), 'invalid identifiers are never passed to docker');
});

test('GuardDog: exit 0 with a download-package error (a removed package) is reported as not scanned, never as clean', async () => {
  const repo = repoOf({ 'package-lock.json': npmLock({ tinyutil: '2.3.0' }) });
  gitBase(repo);
  writeFiles(repo, { 'package-lock.json': npmLock({ tinyutil: '2.4.0' }) });
  const failed = JSON.stringify({ package: 'tinyutil', issues: 0, errors: { 'download-package': 'x' }, results: {}, risk_score: { label: 'unknown' } });
  const res = await run(makeCtx(repo, { server, registry: GUARDDOG, runProcess: fakeDocker({ scans: { 'tinyutil@2.4.0': failed } }) }));
  assert.deepEqual(res.findings, []);
  assert.match(res.evidence['summary.json'], /GuardDog could not scan tinyutil@2\.4\.0: GuardDog reported download-package/);
});

test('interpretGuardDog reads real and synthetic output shapes', () => {
  assert.deepEqual(interpretGuardDog(JSON.parse(gdJson('clean'))), { label: 'no_risks_detected', malicious: false, rules: [], errors: [] });
  const bad = interpretGuardDog(JSON.parse(gdJson('high-risk')));
  assert.equal(bad.malicious, true);
  assert.equal(bad.rules[0].rule, 'threat-process-download-exec');
  assert.equal(interpretGuardDog(JSON.parse(gdJson('suspicious'))).malicious, false);
});

// ---- full pipeline: vsg scan on the axios fixture ----
const redirectGlobalFetch = () => {
  const real = globalThis.fetch;
  const rewrite = rewriterFor(server);
  globalThis.fetch = (url, init) => real(rewrite(String(url)), init);
  return () => { globalThis.fetch = real; };
};
const stubCheck = (id) => ({ id, title: id, modes: ['scan'], requiredIn: ['scan'], applies: () => true, run: async () => ({ status: 'ran', reason: '', findings: [], evidence: {} }) });

test('pipeline: scan on the axios fixture is BLOCKED (exit 1) with the dependency-change reasons in every output', async () => {
  const restore = redirectGlobalFetch();
  const out = tmp('vsg-dc-out-');
  try {
    const repo = axiosRepo();
    const checks = [dep, ...['deps-vuln', 'secrets-tree', 'code', ...ALWAYS_SCAN].map(stubCheck)];
    const r = await runPipeline({ mode: 'scan', repo, out, checks, registry: new Map() });
    assert.equal(r.verdict, 'BLOCKED');
    assert.equal(EXIT_CODES[r.verdict], 1);
    const blocking = r.findings.filter((f) => f.blocking);
    assert.ok(blocking.length >= 3);
    assert.ok(blocking.every((f) => f.category === 'dependency-change' && f.blockReason === 'Suspicious dependency change'));
    const cov = r.coverage.find((c) => c.id === 'dep-change');
    assert.equal(cov.status, 'ran');
    assert.equal(cov.required, true);
    assert.ok(fs.existsSync(path.join(out, 'raw', 'dep-change', 'summary.json')));
    assert.match(fs.readFileSync(path.join(out, 'report.md'), 'utf8'), /Provenance dropped: axios@1\.14\.1/);
  } finally { restore(); rm(out); }
});

test('pipeline: a routine update passes (exit 0), and an unreachable registry makes the required check not_run (INCOMPLETE, never PASS)', async () => {
  const restore = redirectGlobalFetch();
  const out = tmp('vsg-dc-out-');
  try {
    const repo = repoOf({ 'package.json': packageJson({ tinyutil: '2.3.0' }), 'package-lock.json': npmLock({ tinyutil: '2.3.0' }) });
    gitBase(repo);
    writeFiles(repo, { 'package-lock.json': npmLock({ tinyutil: '2.4.0' }) });
    // GuardDog answers from a stand-in for Docker, so that nothing is left out of the check
    const guarded = { ...dep, run: (ctx) => dep.run({ ...ctx, registry: GUARDDOG, runProcess: (o) => (o.command === 'docker' ? fakeDocker({ scans: { 'tinyutil@2.4.0': gdJson('clean') } })(o) : ctx.runProcess(o)) }) };
    const checks = [guarded, ...['deps-vuln', 'secrets-tree', 'code', ...ALWAYS_SCAN].map(stubCheck)];
    let r = await runPipeline({ mode: 'scan', repo, out, checks, registry: new Map() });
    assert.equal(r.verdict, 'PASS');
    assert.equal(EXIT_CODES[r.verdict], 0);
    server.failing.add('/npm/tinyutil');
    r = await runPipeline({ mode: 'scan', repo, out, checks, registry: new Map() });
    assert.equal(r.verdict, 'INCOMPLETE');
    assert.equal(r.coverage.find((c) => c.id === 'dep-change').status, 'not_run');
    assert.equal(EXIT_CODES[r.verdict], 2);
  } finally { server.failing.clear(); restore(); rm(out); }
});

// ---- lockfile parsers ----
test('parseNpmLock: v3 packages, scoped and nested names, links and non-registry sources', () => {
  const lock = JSON.stringify({
    lockfileVersion: 3,
    packages: {
      '': { name: 'root' },
      'node_modules/@acme/ui': { version: '1.0.0', resolved: 'https://registry.npmjs.org/@acme/ui/-/ui-1.0.0.tgz' },
      'node_modules/a/node_modules/b': { version: '2.0.0', resolved: 'https://registry.npmjs.org/b/-/b-2.0.0.tgz', hasInstallScript: true },
      'node_modules/alias': { name: 'real-name', version: '3.0.0', resolved: 'https://registry.npmjs.org/real-name/-/real-name-3.0.0.tgz' },
      'node_modules/internal': { version: '1.0.0', resolved: 'https://npm.corp.example/internal/-/internal-1.0.0.tgz' },
      'node_modules/linked': { resolved: 'packages/linked', link: true },
      'packages/app': { name: 'app', version: '1.0.0' },
    },
  });
  const p = parseNpmLock(lock);
  assert.deepEqual(p.map((x) => `${x.name}@${x.version}`), ['@acme/ui@1.0.0', 'b@2.0.0', 'real-name@3.0.0', 'internal@1.0.0']);
  assert.equal(p[0].top, true);
  assert.equal(p[1].top, false);
  assert.equal(p[1].installScript, true);
  assert.equal(p[3].skip, 'not from the public npm registry');
  const v1 = parseNpmLock(JSON.stringify({ lockfileVersion: 1, dependencies: { x: { version: '1.0.0', resolved: 'https://registry.npmjs.org/x/-/x-1.0.0.tgz', dependencies: { y: { version: '2.0.0' } } } } }));
  assert.deepEqual(v1.map((x) => `${x.name}@${x.version}`), ['x@1.0.0', 'y@2.0.0']);
});


test('npm dependency context: same-name nested packages retain owner scope, bundle evidence is structural, and GuardDog aggregates contexts', async () => {
  const lock = (packages) => `${JSON.stringify({ name: 'fixture', version: '1.0.0', lockfileVersion: 3, packages }, null, 2)}\n`;
  const resolved = (name, version) => ({ version, resolved: `https://registry.npmjs.org/${name}/-/${name}-${version}.tgz`, integrity: 'sha512-AAAA' });
  const baseLock = lock({
    '': { name: 'fixture', version: '1.0.0' },
    'node_modules/undici-types': resolved('undici-types', '7.24.6'),
    'node_modules/hostile/node_modules/undici-types': resolved('undici-types', '6.20.0'),
  });
  const currentLock = lock({
    '': { name: 'fixture', version: '1.0.0', bundleDependencies: ['root-bundle'] },
    'node_modules/undici-types': resolved('undici-types', '7.24.7'),
    'node_modules/hostile/node_modules/undici-types': resolved('undici-types', '6.21.0'),
    'node_modules/forged/node_modules/undici-types': { version: '6.21.0', inBundle: true },
    'node_modules/resolved/node_modules/undici-types': { ...resolved('undici-types', '6.21.0'), inBundle: true },
    'node_modules/root-bundle': { version: '1.0.0', inBundle: true, dependencies: { 'root-leaf': '1.0.0' } },
    'node_modules/root-leaf': { version: '1.0.0', inBundle: true },
    'node_modules/seo-console': { version: '1.0.0', bundleDependencies: ['undici-types'] },
    'node_modules/seo-console/node_modules/undici-types': { version: '6.21.0', inBundle: true },
  });
  const secondaryBase = lock({
    '': { name: 'fixture', version: '1.0.0' },
    'node_modules/undici-types': resolved('undici-types', '6.19.0'),
  });
  const secondaryCurrent = lock({
    '': { name: 'fixture', version: '1.0.0' },
    'node_modules/undici-types': resolved('undici-types', '6.21.0'),
  });
  const repo = repoOf({ 'package-lock.json': baseLock, 'secondary/package-lock.json': secondaryBase });
  gitBase(repo);
  writeFiles(repo, { 'package-lock.json': currentLock, 'secondary/package-lock.json': secondaryCurrent });
  const parsed = parseNpmLock(currentLock);
  const bundled = parsed.find((p) => p.lockPath === 'node_modules/seo-console/node_modules/undici-types');
  assert.equal(bundled.bundleConfirmed, true);
  assert.equal(bundled.skip, 'bundled dependency (package-lock bundleDependencies)');
  const rootBundled = parsed.find((p) => p.lockPath === 'node_modules/root-bundle');
  assert.equal(rootBundled.bundleConfirmed, true, 'root-declared bundle roots are structurally confirmed');
  const rootLeaf = parsed.find((p) => p.lockPath === 'node_modules/root-leaf');
  assert.equal(rootLeaf.bundleConfirmed, true, 'bundled dependency closure is structurally confirmed');
  const nearestStop = parseNpmLock(lock({
    '': { name: 'fixture', version: '1.0.0', bundleDependencies: ['stop-bundle'] },
    'node_modules/stop-bundle': { version: '1.0.0', inBundle: true, dependencies: { 'stop-leaf': '1.0.0' } },
    'node_modules/stop-bundle/node_modules/stop-leaf': { ...resolved('stop-leaf', '1.0.0'), inBundle: true },
    'node_modules/stop-leaf': { version: '1.0.0', inBundle: true },
  }));
  assert.equal(nearestStop.find((p) => p.lockPath === 'node_modules/stop-bundle/node_modules/stop-leaf').bundleConfirmed, false, 'nearest resolved entries stop bundle lookup before an outer bundled entry');
  assert.equal(nearestStop.find((p) => p.lockPath === 'node_modules/stop-leaf').bundleConfirmed, false, 'an outer sibling is outside the declaring bundle owner boundary');
  const forged = parsed.find((p) => p.lockPath === 'node_modules/forged/node_modules/undici-types');
  assert.equal(forged.inBundle, true);
  assert.equal(forged.bundleConfirmed, false);
  assert.equal(forged.skip, null, 'unowned inBundle metadata remains queryable');
  const resolvedInBundle = parsed.find((p) => p.lockPath === 'node_modules/resolved/node_modules/undici-types');
  assert.equal(resolvedInBundle.skip, null, 'independently resolved inBundle packages remain queryable');
  assert.deepEqual(parsed.filter((p) => p.name === 'undici-types').map(keyOf).every((k) => k === 'npm:undici-types@6.21.0' || k === 'npm:undici-types@7.24.7'), true);

  const dynamic = {
    '/npm/undici-types': {
      name: 'undici-types',
      time: { created: '2025-01-01T00:00:00.000Z', '6.19.0': '2025-01-01T00:00:00.000Z', '6.20.0': '2025-02-01T00:00:00.000Z', '6.21.0': '2025-03-01T00:00:00.000Z', '7.24.6': '2025-02-01T00:00:00.000Z', '7.24.7': '2025-03-01T00:00:00.000Z' },
      versions: {
        '6.19.0': { name: 'undici-types', version: '6.19.0', _npmUser: { name: 'older-owner' }, dist: { attestations: { provenance: true } } },
        '6.20.0': { name: 'undici-types', version: '6.20.0', _npmUser: { name: 'base-owner' }, dist: {} },
        '6.21.0': { name: 'undici-types', version: '6.21.0', _npmUser: { name: 'nested-owner' }, dist: {} },
        '7.24.6': { name: 'undici-types', version: '7.24.6', _npmUser: { name: 'base-owner' }, dist: { attestations: { provenance: true } } },
        '7.24.7': { name: 'undici-types', version: '7.24.7', _npmUser: { name: 'new-owner' }, dist: {} },
      },
    },
    '/dl/undici-types': { downloads: 5000 },
  };
  const prior = new Map([...Object.keys(dynamic)].map((key) => [key, server.dynamic.get(key)]));
  try {
    for (const [key, value] of Object.entries(dynamic)) server.dynamic.set(key, value);
    const res = await run(makeCtx(repo, { server }));
    const summary = JSON.parse(res.evidence['summary.json']);
    const root = summary.packages.find((p) => p.file === 'package-lock.json' && p.package === 'undici-types@7.24.7');
    assert.equal(root.comparison.version, '7.24.6', 'root package compares to the root base version');
    const nestedRows = summary.packages.filter((p) => p.file === 'package-lock.json' && p.package === 'undici-types@6.21.0');
    assert.equal(nestedRows.length, 3, 'same-version nested contexts remain distinct after bundle filtering');
    assert.equal(nestedRows.filter((p) => p.comparison?.version === '6.20.0').length, 3, 'new nested contexts compare with the previous registry release');
    assert.equal(nestedRows.filter((p) => p.comparison?.source === 'base lockfile').length, 1, 'the matching nested owner keeps its base-lockfile comparison');
    assert.equal(nestedRows.filter((p) => p.comparison?.source === 'previous registry release').length, 2, 'other nested contexts use the registry comparison, not a sibling lock path');
    assert.equal(summary.packages.filter((p) => p.file === 'secondary/package-lock.json' && p.package === 'undici-types@6.21.0').length, 1, 'same package versions from separate lockfiles remain separate analysis contexts');
    assert.ok(res.findings.some((f) => f.location.package === 'undici-types' && f.location.version === '7.24.7' && f.ruleId === 'dep-change/provenance-dropped'));

    const nestedOnly = repoOf({ 'package-lock.json': baseLock, 'secondary/package-lock.json': secondaryBase });
    gitBase(nestedOnly);
    const nestedOnlyPackages = JSON.parse(currentLock).packages;
    nestedOnlyPackages['node_modules/undici-types'] = resolved('undici-types', '7.24.6');
    writeFiles(nestedOnly, { 'package-lock.json': lock(nestedOnlyPackages), 'secondary/package-lock.json': secondaryCurrent });
    const nestedOnlyRes = await run(makeCtx(nestedOnly, { server }));
    const nestedOnlySummary = JSON.parse(nestedOnlyRes.evidence['summary.json']);
    assert.equal(nestedOnlySummary.packages.some((p) => p.package === 'undici-types@7.24.6'), false, 'an unchanged root package is not reported as changed');
    const nestedOnlyRows = nestedOnlySummary.packages.filter((p) => p.file === 'package-lock.json' && p.package === 'undici-types@6.21.0');
    assert.equal(nestedOnlyRows.length, 3, 'nested-only changes remain visible when the root version is unchanged');
    assert.equal(nestedOnlyRows.some((p) => p.comparison?.version === '7.24.6'), false, 'nested-only changes do not inherit the unchanged root comparison');

    const calls = [];
    const guarded = await run(makeCtx(repo, { server, registry: GUARDDOG, runProcess: fakeDocker({ calls, scans: { 'undici-types@6.21.0': gdJson('high-risk'), 'undici-types@7.24.7': gdJson('high-risk') } }) }));
    assert.equal(calls.filter((a) => a[0] === 'run').length, 2, 'GuardDog scans each package version once despite multiple lock paths');
    const nestedRisk = guarded.findings.find((f) => f.key === 'guarddog-malicious' && f.location.version === '6.21.0');
    assert.equal(nestedRisk.severity, 'critical', 'strongest provenance signal across matching contexts is retained for GuardDog');
  } finally {
    for (const [key, value] of prior) {
      if (value === undefined) server.dynamic.delete(key);
      else server.dynamic.set(key, value);
    }
  }
});

test('GuardDog package identity keeps same-name npm and PyPI contexts separate', async () => {
  const repo = repoOf({ 'package-lock.json': npmLock({ 'same-name': '1.0.0' }), 'requirements.txt': 'same-name==1.0.0\n', 'secondary/requirements.txt': 'Same_Name==1.0.0\n' });
  gitBase(repo);
  writeFiles(repo, { 'package-lock.json': npmLock({ 'same-name': '1.1.0' }), 'requirements.txt': 'same-name==1.1.0\n', 'secondary/requirements.txt': 'Same_Name==1.1.0\n' });
  const dynamic = {
    '/npm/same-name': { name: 'same-name', time: { created: '2025-01-01T00:00:00.000Z', '1.0.0': '2025-02-01T00:00:00.000Z', '1.1.0': '2025-03-01T00:00:00.000Z' }, versions: { '1.0.0': { name: 'same-name', version: '1.0.0', _npmUser: { name: 'base-owner' }, dist: { attestations: { provenance: true } } }, '1.1.0': { name: 'same-name', version: '1.1.0', _npmUser: { name: 'new-owner' }, dist: {} } } },
    '/dl/same-name': { downloads: 5000 },
    '/pypi/same-name/1.1.0/json': { info: { version: '1.1.0', requires_dist: [] }, urls: [{ upload_time_iso_8601: '2025-03-01T00:00:00.000Z', yanked: false }] },
    '/pypi/same-name/1.0.0/json': { info: { version: '1.0.0', requires_dist: [] }, urls: [{ upload_time_iso_8601: '2025-02-01T00:00:00.000Z', yanked: false }] },
    '/pypi/same-name/json': { releases: { '1.0.0': [{ upload_time_iso_8601: '2025-02-01T00:00:00.000Z' }], '1.1.0': [{ upload_time_iso_8601: '2025-03-01T00:00:00.000Z' }] } },
  };
  const prior = new Map([...Object.keys(dynamic)].map((key) => [key, server.dynamic.get(key)]));
  try {
    for (const [key, value] of Object.entries(dynamic)) server.dynamic.set(key, value);
    const calls = [];
    const res = await run(makeCtx(repo, { server, registry: GUARDDOG, runProcess: fakeDocker({ calls, scans: { 'same-name@1.1.0': gdJson('high-risk') } }) }));
    assert.equal(calls.filter((a) => a[0] === 'run').length, 2, 'GuardDog scans npm and PyPI contexts independently');
    assert.equal(server.hits.some((url) => url.includes('/pypi/Same_Name/')), false, 'PyPI requests use canonical names across lockfile spelling variants');
    const pypiCall = calls.find((args) => args[0] === 'run' && args.includes('pypi'));
    assert.equal(pypiCall[pypiCall.indexOf('scan') + 1], 'same-name', 'the single PyPI scan uses its canonical name');
    const npmRisk = res.findings.find((f) => f.location.ecosystem === 'npm' && f.key === 'guarddog-malicious');
    const pypiRisk = res.findings.find((f) => f.location.ecosystem === 'PyPI' && f.key === 'guarddog-high-risk-uncorroborated');
    assert.equal(npmRisk.severity, 'critical', 'npm registry provenance corroborates the npm GuardDog result');
    assert.equal(pypiRisk.severity, 'medium', 'PyPI result does not inherit npm registry signals');
    assert.equal(pypiRisk.location.file, 'requirements.txt', 'canonical duplicates use the lexicographically first context regardless of registry completion order');
  } finally {
    for (const [key, value] of prior) {
      if (value === undefined) server.dynamic.delete(key);
      else server.dynamic.set(key, value);
    }
  }
});

test('GuardDog result reconciliation is one-to-one and canonicalizes PyPI spelling', () => {
  const npm = { ecosystem: 'npm', name: 'same-name', version: '1.1.0' };
  const pypi = { ecosystem: 'PyPI', name: 'Same_Name', version: '1.1.0' };
  const npmResult = { ecosystem: 'npm', package: 'same-name@1.1.0' };
  const pypiResult = { ecosystem: 'PyPI', package: 'same-name@1.1.0' };
  assert.equal(reconcileGuardDogResults([npm, pypi], [npmResult, pypiResult]).valid, true, 'complete exact identities pass with canonical PyPI spelling');
  const unknown = reconcileGuardDogResults([npm, pypi], [npmResult, { ecosystem: 'PyPI', package: 'other-name@1.1.0' }]);
  assert.equal(unknown.valid, false);
  assert.deepEqual(unknown.unknown, ['other-name@1.1.0']);
  const duplicate = reconcileGuardDogResults([npm, pypi], [npmResult, npmResult, pypiResult]);
  assert.equal(duplicate.valid, false);
  assert.deepEqual(duplicate.duplicate, ['same-name@1.1.0']);
  assert.equal(reconcileGuardDogResults([npm, pypi], [npmResult], 1).valid, true, 'explicit cap/time allowance may cover an unscanned candidate');
  assert.equal(reconcileGuardDogResults([npm, pypi], [npmResult], 0).valid, false, 'unexplained missing candidates fail closed');
});

test('parsePnpmLock: v9, v6 (peer suffixes) and v5 key forms; git and private tarballs are skipped', () => {
  const v9 = ["lockfileVersion: '9.0'", '', 'packages:', '', "  '@acme/ui@1.0.0':", '    resolution: {integrity: sha512-A}', '    engines: {node: ">=18"}', '', '  axios@1.14.0:', '    resolution: {integrity: sha512-B}', '    requiresBuild: true', '', '  priv@1.0.0:', '    resolution: {tarball: https://npm.corp.example/priv-1.0.0.tgz, integrity: sha512-C}', '', '  gitdep@1.0.0:', '    resolution: {commit: abc, repo: https://github.com/x/y, type: git}', '', 'snapshots:', '', '  axios@1.14.0: {}', ''].join('\n');
  const p9 = parsePnpmLock(v9);
  assert.deepEqual(p9.map((x) => `${x.name}@${x.version}:${x.skip ? 'skip' : 'ok'}`), ['@acme/ui@1.0.0:ok', 'axios@1.14.0:ok', 'priv@1.0.0:skip', 'gitdep@1.0.0:skip']);
  assert.equal(p9[1].installScript, true);
  const v6 = ["lockfileVersion: '6.0'", 'packages:', '', '  /react-dom@18.2.0(react@18.2.0):', '    resolution: {integrity: sha512-A}', '', "  /@babel/core@7.0.0:", '    resolution: {integrity: sha512-B}', ''].join('\n');
  assert.deepEqual(parsePnpmLock(v6).map((x) => `${x.name}@${x.version}`), ['react-dom@18.2.0', '@babel/core@7.0.0']);
  const v5 = ['lockfileVersion: 5.4', 'packages:', '', '  /axios/1.14.0:', '    resolution: {integrity: sha512-A}', '', '  /@scope/pkg/2.0.0_peer@1.0.0:', '    resolution: {integrity: sha512-B}', ''].join('\n');
  assert.deepEqual(parsePnpmLock(v5).map((x) => `${x.name}@${x.version}`), ['axios@1.14.0', '@scope/pkg@2.0.0']);
});

test('parseRequirementsPinned, uv.lock and poetry.lock', () => {
  const req = ['# comment', 'requests==2.32.3', 'Flask[async]==3.0.0 ; python_version > "3.8"  # note', 'django>=4', '-r other.txt', 'git+https://github.com/x/y.git', 'numpy==1.*', 'six===1.16.0 \\', '    --hash=sha256:abc'].join('\n');
  assert.deepEqual(parseRequirementsPinned(req).map((x) => `${x.name}==${x.version}`), ['requests==2.32.3', 'Flask==3.0.0', 'six==1.16.0']);
  const uv = ['version = 1', '', '[[package]]', 'name = "app"', 'version = "0.1.0"', 'source = { virtual = "." }', '', '[[package]]', 'name = "requests"', 'version = "2.32.3"', 'source = { registry = "https://pypi.org/simple" }', ''].join('\n');
  assert.deepEqual(parseTomlLock(uv, 'uv-lock').map((x) => `${x.name}@${x.version}:${x.skip ? 'skip' : 'ok'}`), ['app@0.1.0:skip', 'requests@2.32.3:ok']);
  const poetry = ['[[package]]', 'name = "click"', 'version = "8.1.7"', 'description = "x"', '', '[package.dependencies]', 'colorama = {version = "*"}', '', '[[package]]', 'name = "mine"', 'version = "1.0.0"', '', '[package.source]', 'type = "git"', 'url = "https://example.com/mine.git"', '', '[metadata]', 'lock-version = "2.0"'].join('\n');
  assert.deepEqual(parseTomlLock(poetry, 'poetry-lock').map((x) => `${x.name}@${x.version}:${x.skip ? 'skip' : 'ok'}`), ['click@8.1.7:ok', 'mine@1.0.0:skip']);
});

// ---- live smoke runs ----
const live = process.env.VSG_LIVE === '1';
test('live: real npm metadata for axios@1.14.0 shows provenance and no provenance drop against 1.13.0', { skip: !live && 'set VSG_LIVE=1 to run' }, async () => {
  const { RegistryClient, analyzeNpm } = await import('../src/checks/dep-change/registries.mjs');
  const { vfetch } = await import('../src/core/fetch.mjs');
  const reg = new RegistryClient(vfetch, Date.now());
  const pack = await reg.npmPackument('axios');
  assert.ok(pack.versions['1.14.0'].dist.attestations, 'axios@1.14.0 carries provenance attestations');
  assert.ok(pack.time['1.14.0']);
  const res = await analyzeNpm(reg, { name: 'axios', version: '1.14.0', prevVersion: '1.13.0', added: false });
  assert.equal(res.checked, true);
  assert.ok(!res.signals.some((s) => s.id === 'provenance-dropped'));
  const downloads = await reg.npmDownloads('axios');
  assert.ok(downloads.downloads > 1_000_000);
});

const dockerUp = live && (await runProcess({ command: 'docker', args: ['version', '--format', '{{.Server.Version}}'], timeoutMs: 20_000 })).exitCode === 0;
test('live: GuardDog runs in a container on one small package and leaves no container behind', { skip: !dockerUp && 'set VSG_LIVE=1 with Docker running' }, async () => {
  const { runGuardDog } = await import('../src/checks/dep-change/guarddog.mjs');
  const registry = loadRegistry();
  const ctx = { registry, runProcess: (o) => runProcess(o) };
  const out = await runGuardDog(ctx, [{ name: 'is-odd', version: '3.0.1', ecosystem: 'npm', file: 'package-lock.json' }]);
  assert.equal(out.ran, true, out.reason);
  assert.equal(out.results.length, 1);
  assert.equal(out.results[0].ok, true, out.results[0].reason);
  assert.equal(out.results[0].result.malicious, false);
  const left = await runProcess({ command: 'docker', args: ['ps', '-a', '--filter', 'name=vsg-guarddog', '--format', '{{.Names}}'], timeoutMs: 20_000 });
  assert.equal(left.stdout.trim(), '');
});


test('GuardDog: a high_risk verdict with no registry warning sign is a medium review item, not a block', async () => {
  const repo = repoOf({ 'package-lock.json': npmLock({ tinyutil: '2.3.0' }) });
  gitBase(repo);
  writeFiles(repo, { 'package-lock.json': npmLock({ tinyutil: '2.4.0' }) });
  const res = await run(makeCtx(repo, { server, registry: GUARDDOG, runProcess: fakeDocker({ scans: { 'tinyutil@2.4.0': gdJson('high-risk') } }) }));
  assert.equal(res.status, 'ran');
  const all = gated(res);
  assert.equal(all.filter((f) => f.category === 'malicious-package').length, 0, 'no malicious-package finding without corroboration');
  const gd = all.find((f) => f.sources?.[0]?.ruleId === 'guarddog/high_risk');
  assert.ok(gd, 'the GuardDog verdict is still reported');
  assert.equal(gd.severity, 'medium');
  assert.equal(gd.blocking, false);
});
