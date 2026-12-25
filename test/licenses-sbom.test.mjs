// Licenses (deny list, warnings only) and the CycloneDX 1.5 SBOM. Unit tests use recorded OSV-Scanner output;
// the real pinned OSV-Scanner runs only with VSG_LIVE=1.
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import licenses, { deniedIn, distributionKind, run as runLicenses } from '../src/checks/licenses/index.mjs';
import sbom, { run as runSbom, validateCycloneDx } from '../src/checks/sbom/index.mjs';
import { detect } from '../src/core/detect.mjs';
import { makeFinding } from '../src/core/findings.mjs';
import { applyPolicy, EXIT_CODES, requiredFor } from '../src/core/gate.mjs';
import { defaultRegistryDir } from '../src/core/paths.mjs';
import { resolveTool } from '../src/core/installer.mjs';
import { runPipeline } from '../src/core/pipeline.mjs';
import { loadRegistry } from '../src/core/registry.mjs';
import { makeRepo, npmLock, packageJson } from './helpers/dep-change.mjs';
import { rm, tmp } from './helpers/index.mjs';

// These tests cover the tool-backed checks, which are part of the extended profile (--extended).
process.env.VSG_EXTENDED = '1';

const FX = fileURLToPath(new URL('./fixtures/', import.meta.url));
const made = [];
after(() => { for (const d of made) rm(d); });
const repoOf = (files) => { const d = makeRepo(files, { prefix: 'vsg-lic-' }); made.push(path.dirname(d)); return d; };
const recorded = (rel, repo) => fs.readFileSync(path.join(FX, rel), 'utf8').replaceAll('{{REPO}}', repo.replaceAll('\\', '/'));
const toolOk = (stdout, calls) => async (_name, args) => { calls?.push(args); return { status: 'ran', exitCode: 0, stdout, stderr: '' }; };
const gated = (res) => applyPolicy(res.findings.map((f) => makeFinding(f, 'licenses')));

/** An OSV-Scanner JSON (as --licenses --all-packages prints it) for the given [name, version, licenses[]] rows. */
const osvLicenses = (repo, rows, file = 'package-lock.json') => JSON.stringify({
  results: [{ source: { path: `${repo.replaceAll('\\', '/')}/${file}`, type: 'lockfile' }, packages: rows.map(([name, version, lic]) => ({ package: { name, version, ecosystem: 'npm' }, licenses: lic })) }],
});

const fixtureRepo = () => repoOf({ 'package.json': fs.readFileSync(path.join(FX, 'licenses/package.json'), 'utf8'), 'package-lock.json': fs.readFileSync(path.join(FX, 'licenses/package-lock.json'), 'utf8') });

test('licenses contract: deep and release, required in both', () => {
  assert.equal(licenses.id, 'licenses');
  assert.deepEqual(licenses.modes, ['deep', 'release']);
  assert.deepEqual(licenses.requiredIn, ['deep', 'release']);
});

test('an AGPL dependency produces a medium warning that does not block (recorded OSV-Scanner output)', async () => {
  const repo = fixtureRepo();
  const calls = [];
  const res = await runLicenses({ repo, detection: detect(repo), config: {}, registry: new Map([['osv-scanner', { version: '2.6.0' }]]), runTool: toolOk(recorded('licenses/agpl.osv.json', repo), calls) });
  assert.equal(res.status, 'ran');
  assert.equal(res.toolVersion, '2.6.0');
  assert.ok(calls[0].includes('--licenses') && calls[0].includes('--all-packages'));
  const findings = gated(res);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].category, 'license');
  assert.equal(findings[0].severity, 'medium');
  assert.equal(findings[0].blocking, false);
  assert.match(findings[0].title, /AGPL-3\.0 license: lemmy-js-client@1\.0\.0-beta\.2/);
  assert.equal(findings[0].location.file, 'package-lock.json');
  assert.match(findings[0].fix, /licenseAllow/);
  assert.match(res.evidence['licenses.json'], /"WTFPL"/);
});

test('vsg.config.json licenseAllow suppresses an accepted license', async () => {
  const repo = fixtureRepo();
  const res = await runLicenses({ repo, detection: detect(repo), config: { licenseAllow: ['agpl-3.0'] }, runTool: toolOk(recorded('licenses/agpl.osv.json', repo)) });
  assert.deepEqual(res.findings, []);
});

test('GPL is flagged for distributed mobile (Expo) and desktop (Python plus a Windows packager) apps, not for web apps', async () => {
  const rows = [['gpl-lib', '1.0.0', ['GPL-3.0-only']], ['lgpl-lib', '1.0.0', ['LGPL-3.0']], ['mit-lib', '1.0.0', ['MIT']]];
  const web = repoOf({ 'package.json': packageJson({ next: '15.0.0' }), 'package-lock.json': npmLock({ 'gpl-lib': '1.0.0' }) });
  const mobile = repoOf({ 'package.json': packageJson({ expo: '52.0.0' }), 'package-lock.json': npmLock({ 'gpl-lib': '1.0.0' }) });
  const desktop = repoOf({ 'requirements.txt': 'pyinstaller==6.0.0\nrequests==2.32.3\n', 'main.py': 'print(1)' });
  const specOnly = repoOf({ 'requirements.txt': 'requests==2.32.3\n', 'app.py': 'print(1)', 'app.spec': '# pyinstaller spec' });
  const plainPython = repoOf({ 'requirements.txt': 'requests==2.32.3\n', 'app.py': 'print(1)' });
  const count = async (repo, file = 'package-lock.json') => (await runLicenses({ repo, detection: detect(repo), config: {}, runTool: toolOk(osvLicenses(repo, rows, file)) })).findings.length;
  assert.equal(await count(web), 0);
  assert.equal(await count(mobile), 1);
  assert.equal(await count(desktop, 'requirements.txt'), 1);
  assert.equal(await count(specOnly, 'requirements.txt'), 1);
  assert.equal(await count(plainPython, 'requirements.txt'), 0);
  assert.equal(distributionKind({ repo: mobile, detection: detect(mobile) }), 'mobile');
  assert.equal(distributionKind({ repo: desktop, detection: detect(desktop) }), 'desktop');
  assert.equal(distributionKind({ repo: web, detection: detect(web) }), null);
  // AGPL and SSPL are flagged everywhere
  const w2 = await runLicenses({ repo: web, detection: detect(web), config: {}, runTool: toolOk(osvLicenses(web, [['a', '1.0.0', ['AGPL-3.0-or-later']], ['b', '1.0.0', ['SSPL-1.0']]])) });
  assert.equal(w2.findings.length, 2);
});

test('SPDX expressions: OR lets the user choose, AND applies every part, unknown licenses are info', async () => {
  const d = { denyGpl: false };
  assert.deepEqual(deniedIn('MIT OR AGPL-3.0', d), []);
  assert.deepEqual(deniedIn('(MIT OR GPL-3.0) AND Apache-2.0', { denyGpl: true }), []);
  assert.deepEqual(deniedIn('MIT AND AGPL-3.0-only', d), ['AGPL-3.0-only']);
  assert.deepEqual(deniedIn('AGPL-3.0 OR SSPL-1.0', d), ['AGPL-3.0', 'SSPL-1.0']);
  assert.deepEqual(deniedIn('GPL-2.0-only WITH Classpath-exception-2.0', { denyGpl: true }), ['GPL-2.0-only']);
  assert.deepEqual(deniedIn('GPL-3.0+', { denyGpl: true }), ['GPL-3.0+']);
  assert.deepEqual(deniedIn('GPL-3.0', d), []);
  assert.deepEqual(deniedIn('', d), []);
  const repo = repoOf({ 'package-lock.json': npmLock({ x: '1.0.0' }) });
  const res = await runLicenses({ repo, detection: detect(repo), config: {}, runTool: toolOk(osvLicenses(repo, [['x', '1.0.0', []], ['y', '1.0.0', ['UNKNOWN']]])) });
  assert.equal(res.findings.length, 1);
  assert.equal(res.findings[0].severity, 'info');
  assert.match(res.findings[0].title, /2 dependencies have no license data/);
});

test('licenses: OSV-Scanner failures are not_run', async () => {
  const repo = repoOf({ 'package-lock.json': npmLock({ x: '1.0.0' }) });
  const ctx = (tool) => ({ repo, detection: detect(repo), config: {}, runTool: tool });
  assert.equal((await runLicenses(ctx(async () => ({ status: 'not_run', reason: 'osv-scanner is not installed. Run vsg setup.' })))).status, 'not_run');
  assert.match((await runLicenses(ctx(async () => ({ status: 'ran', exitCode: 127, stdout: '', stderr: 'boom' })))).reason, /exit code 127/);
  assert.match((await runLicenses(ctx(async () => ({ status: 'ran', exitCode: 0, stdout: 'not json', stderr: '' })))).reason, /valid JSON/);
});

// ---- SBOM ----
test('validateCycloneDx accepts a minimal 1.5 BOM and names each structural problem', () => {
  const good = JSON.parse(fs.readFileSync(path.join(FX, 'sbom/two-packages.cdx.json'), 'utf8'));
  assert.deepEqual(validateCycloneDx(good), []);
  assert.deepEqual(validateCycloneDx({ bomFormat: 'CycloneDX', specVersion: '1.5', components: [] }), []);
  assert.match(validateCycloneDx({ ...good, bomFormat: 'SPDX' }).join(), /bomFormat/);
  assert.match(validateCycloneDx({ ...good, specVersion: '1.4' }).join(), /specVersion/);
  assert.match(validateCycloneDx({ ...good, components: 'x' }).join(), /components must be an array/);
  assert.match(validateCycloneDx({ ...good, components: [{ type: 'library' }] }).join(), /no name/);
  assert.match(validateCycloneDx({ ...good, components: [{ name: 'a', type: 'weird' }] }).join(), /invalid type/);
});

test('sbom: a valid CycloneDX 1.5 SBOM listing every lockfile package is kept as evidence', async () => {
  const repo = fixtureRepo();
  const calls = [];
  const res = await runSbom({ repo, detection: detect(repo), registry: new Map([['osv-scanner', { version: '2.6.0' }]]), runTool: toolOk(recorded('sbom/two-packages.cdx.json', repo), calls) });
  assert.equal(res.status, 'ran');
  assert.ok(calls[0].includes('cyclonedx-1-5') && calls[0].includes('--all-packages'));
  const bom = JSON.parse(res.evidence['sbom.cdx.json']);
  assert.equal(bom.specVersion, '1.5');
  assert.deepEqual(bom.components.map((c) => c.name).sort(), ['left-pad', 'lemmy-js-client']);
  assert.match(res.dataVersions.sbom, /2 lockfile packages verified/);
  assert.equal(sbom.id, 'sbom');
  assert.deepEqual(sbom.requiredIn, ['release']);
});

test('sbom: a package missing from the SBOM, an invalid document or a missing tool makes the check not_run', async () => {
  const repo = repoOf({ 'package-lock.json': npmLock({ 'left-pad': '1.3.0', 'lemmy-js-client': '1.0.0-beta.2', '@acme/ui': '1.0.0' }) });
  const bomText = fs.readFileSync(path.join(FX, 'sbom/two-packages.cdx.json'), 'utf8');
  const ctx = (stdout) => ({ repo, detection: detect(repo), runTool: toolOk(stdout) });
  const missing = await runSbom(ctx(bomText));
  assert.equal(missing.status, 'not_run');
  assert.match(missing.reason, /missing 1 of 3 lockfile packages \(for example @acme\/ui@1\.0\.0 \(package-lock\.json\)\)/);
  // a scoped package written as an encoded purl satisfies the check
  const bom = JSON.parse(bomText);
  bom.components.push({ type: 'library', name: '@acme/ui', version: '1.0.0', purl: 'pkg:npm/%40acme/ui@1.0.0' });
  assert.equal((await runSbom(ctx(JSON.stringify(bom)))).status, 'ran');
  assert.match((await runSbom(ctx(JSON.stringify({ ...bom, specVersion: '1.4' })))).reason, /not valid CycloneDX 1\.5/);
  assert.match((await runSbom(ctx('<xml/>'))).reason, /JSON SBOM/);
  assert.equal((await runSbom({ repo, detection: detect(repo), runTool: async () => ({ status: 'not_run', reason: 'osv-scanner is not installed. Run vsg setup.' }) })).status, 'not_run');
});

/** Stubs for every check the mode requires except the ones under test, so the verdict reflects only them. */
const stubsFor = (mode, repo, except) => requiredFor(mode, detect(repo), { extended: true }).required.filter((id) => !except.includes(id))
  .map((id) => ({ id, title: id, modes: [mode], requiredIn: [], applies: () => true, run: async () => ({ status: 'ran', reason: '', findings: [], evidence: {} }) }));

test('pipeline (recorded OSV output): deep with an AGPL dependency warns and does not block; release writes raw/sbom/sbom.cdx.json', async () => {
  const repo = fixtureRepo();
  const withTool = (check, stdout) => ({ ...check, run: (ctx) => check.run({ ...ctx, runTool: toolOk(stdout) }) });
  const out = tmp('vsg-lic-out-');
  try {
    let r = await runPipeline({ mode: 'deep', repo, out, checks: [withTool(licenses, recorded('licenses/agpl.osv.json', repo)), ...stubsFor('deep', repo, ['licenses'])], registry: new Map() });
    assert.equal(r.verdict, 'PASS');
    assert.equal(EXIT_CODES[r.verdict], 0);
    const warn = r.findings.filter((f) => f.category === 'license');
    assert.equal(warn.length, 1);
    assert.equal(warn[0].blocking, false);
    assert.match(fs.readFileSync(path.join(out, 'report.md'), 'utf8'), /AGPL-3\.0 license: lemmy-js-client/);

    r = await runPipeline({ mode: 'release', repo, out, checks: [withTool(sbom, recorded('sbom/two-packages.cdx.json', repo)), ...stubsFor('release', repo, ['sbom'])], registry: new Map() });
    assert.equal(r.verdict, 'PASS');
    const file = path.join(out, 'raw', 'sbom', 'sbom.cdx.json');
    assert.deepEqual(validateCycloneDx(JSON.parse(fs.readFileSync(file, 'utf8'))), []);
    assert.equal(r.coverage.find((c) => c.id === 'sbom').required, true);

    // an SBOM that cannot be produced leaves release INCOMPLETE
    r = await runPipeline({ mode: 'release', repo, out, checks: [withTool(sbom, '{"bomFormat":"CycloneDX","specVersion":"1.5","components":[]}'), ...stubsFor('release', repo, ['sbom'])], registry: new Map() });
    assert.equal(r.verdict, 'INCOMPLETE');
    assert.deepEqual(r.coverage.filter((c) => c.required && c.status === 'not_run').map((c) => c.id), ['sbom'], 'the SBOM is the only gap');
  } finally { rm(out); }
});

// ---- live: the real pinned OSV-Scanner ----
const live = process.env.VSG_LIVE === '1';
const osvInstalled = !!resolveTool(loadRegistry(defaultRegistryDir).get('osv-scanner'));
test('live: real OSV-Scanner finds the AGPL dependency and produces a valid SBOM', { skip: live ? (osvInstalled ? false : 'osv-scanner is not installed: run vsg setup') : 'set VSG_LIVE=1 to run' }, async () => {
  const repo = fixtureRepo();
  const registry = loadRegistry(defaultRegistryDir);
  const out = tmp('vsg-lic-live-');
  try {
    const dr = await runPipeline({ mode: 'deep', repo, out, checks: [licenses, ...stubsFor('deep', repo, ['licenses'])], registry });
    assert.equal(dr.coverage.find((c) => c.id === 'licenses').status, 'ran');
    assert.ok(dr.findings.some((f) => f.category === 'license' && /lemmy-js-client/.test(f.title) && !f.blocking));
    const rr = await runPipeline({ mode: 'release', repo, out, checks: [sbom, ...stubsFor('release', repo, ['sbom'])], registry });
    assert.equal(rr.coverage.find((c) => c.id === 'sbom').status, 'ran');
    assert.deepEqual(validateCycloneDx(JSON.parse(fs.readFileSync(path.join(out, 'raw', 'sbom', 'sbom.cdx.json'), 'utf8'))), []);
  } finally { rm(out); }
});
