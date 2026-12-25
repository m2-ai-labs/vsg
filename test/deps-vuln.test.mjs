// deps-vuln check: recorded OSV/KEV/EPSS fixtures, one live smoke run, and a known-malicious package.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import deps, { applies, fixedVersions, parseRequirements, run } from '../src/checks/deps-vuln/index.mjs';
import { detect } from '../src/core/detect.mjs';
import { cachedGet, vfetch } from '../src/core/fetch.mjs';
import { makeFinding } from '../src/core/findings.mjs';
import { applyPolicy, EXIT_CODES } from '../src/core/gate.mjs';
import { runPipeline } from '../src/core/pipeline.mjs';
import { loadRegistry } from '../src/core/registry.mjs';
import { defaultRegistryDir } from '../src/core/paths.mjs';
import { discoverChecks } from '../src/core/checks.mjs';
import { rm, serve, tmp } from './helpers/index.mjs';

// These tests cover the tool-backed checks, which are part of the extended profile (--extended).
process.env.VSG_EXTENDED = '1';

const FX = fileURLToPath(new URL('./fixtures/deps-vuln/', import.meta.url));
const recorded = (name) => fs.readFileSync(path.join(FX, 'recorded', name), 'utf8');
const DAY = 24 * 60 * 60 * 1000;

let work;
let home;
let n = 0;
let server;
let kevMode;
let epssMode;
const epssRequests = [];
before(async () => {
  work = tmp('vsg-deps-');
  home = path.join(work, 'home');
  fs.mkdirSync(home);
  process.env.VSG_HOME = home; // the fetch cache lives here
  server = await serve({
    '/kev': (_req, res) => { if (kevMode === 'fail') { res.statusCode = 500; res.end('down'); } else res.end(recorded('kev.json')); },
    '/epss': (_req, res) => { if (epssMode === 'fail') { res.statusCode = 500; res.end('down'); } else res.end(recorded('epss.json')); },
  });
});
after(async () => { await server.close(); delete process.env.VSG_HOME; rm(work); });

/** A repository copy of one fixture directory. */
function repoFrom(...fixtures) {
  const dir = path.join(work, `repo${n++}`);
  fs.mkdirSync(dir);
  for (const f of fixtures) fs.cpSync(path.join(FX, f), dir, { recursive: true });
  return dir;
}

/** Context whose tool run returns recorded OSV output and whose feeds are served locally. */
function makeCtx(repo, { osvFile, osvResult, now } = {}) {
  const redirect = (url) => {
    const u = new URL(url);
    if (u.hostname === 'api.first.org') epssRequests.push(u.searchParams.get('cve'));
    return `${server.url}${u.hostname === 'api.first.org' ? '/epss' : '/kev'}`;
  };
  const stdout = osvFile ? recorded(osvFile).replaceAll('{{REPO}}', repo.replaceAll('\\', '/')) : '';
  return {
    repo, detection: detect(repo), registry: new Map([['osv-scanner', { version: '2.6.0' }]]),
    runTool: async () => osvResult ?? { status: 'ran', exitCode: 1, stdout, stderr: '' },
    fetch: (url, o) => vfetch(redirect(url), { ...o, retries: 0, allowHosts: ['127.0.0.1'] }),
    cachedGet: (url, o) => cachedGet(redirect(url), { ...o, retries: 0, allowHosts: ['127.0.0.1'], ...(now ? { now } : {}) }),
  };
}

/** What the pipeline does with the raw findings: schema-shaped findings, then the blocking policy. */
const gated = (res) => applyPolicy(res.findings.map((f) => makeFinding(f, 'deps-vuln')));
const clearCache = () => fs.rmSync(path.join(home, 'cache'), { recursive: true, force: true });

test('check contract and applicability', async () => {
  assert.equal(deps.id, 'deps-vuln');
  assert.deepEqual(deps.requiredIn, ['scan', 'deep', 'release']);
  assert.equal(applies({ detection: detect(repoFrom('vulnerable')) }), true);
  assert.equal(applies({ detection: detect(repoFrom('python')) }), true);
  const empty = path.join(work, 'empty');
  fs.mkdirSync(empty);
  const verdict = applies({ detection: detect(empty) });
  assert.equal(verdict.applies, false);
});

test('vulnerable lockfile gives a blocking KEV finding with fix and EPSS', async () => {
  kevMode = 'ok'; epssMode = 'ok'; clearCache(); epssRequests.length = 0;
  const repo = repoFrom('vulnerable');
  const res = await run(makeCtx(repo, { osvFile: 'vulnerable.osv.json' }));
  assert.equal(res.status, 'ran');
  assert.equal(res.reason, '');
  assert.equal(res.toolVersion, '2.6.0');
  const findings = gated(res);
  assert.equal(findings.length, 1, 'seven advisories on one package version are one finding');
  const [react2shell] = findings;
  assert.equal(react2shell.category, 'dependency-vuln');
  assert.equal(react2shell.severity, 'critical', 'the worst advisory sets the severity');
  assert.deepEqual(react2shell.location, { file: 'package-lock.json', package: 'react-server-dom-webpack', version: '19.0.0', ecosystem: 'npm' });
  for (const id of ['CVE-2025-55182', 'CVE-2025-55183', 'GHSA-fv66-9v8q-g76r', 'GHSA-wx67-qw84-cm4g']) assert.ok(react2shell.refs.includes(id), `${id} stays searchable in refs`);
  assert.match(react2shell.title, /7 known vulnerabilities/);
  assert.equal(react2shell.evidence.split('\n').filter((l) => l.startsWith('- ')).length, 7);
  assert.equal(react2shell.exploited.kev, true);
  assert.equal(react2shell.exploited.epss, 0.99802);
  assert.match(react2shell.fix, /Upgrade react-server-dom-webpack to 19\.0\.8 or later/, 'the lowest version that fixes every advisory');
  assert.doesNotMatch(react2shell.fix, /major-version jump/);
  assert.equal(react2shell.blocking, true);
  assert.equal(react2shell.blockReason, 'Vulnerability listed in CISA KEV');
  assert.equal(epssRequests.length, 1, 'one EPSS call for fewer than 100 CVEs');
  assert.deepEqual(res.dataVersions.kev.startsWith('2026.10.04'), true);
  assert.ok(res.evidence.osv.results.length === 1, 'raw OSV output is kept as evidence');
});

test('EPSS lookups are batched at 100 CVEs per call', async () => {
  kevMode = 'ok'; epssMode = 'ok'; clearCache(); epssRequests.length = 0;
  const repo = repoFrom('vulnerable');
  const osv = JSON.parse(recorded('vulnerable.osv.json').replaceAll('{{REPO}}', repo.replaceAll('\\', '/')));
  const pkg = osv.results[0].packages[0];
  const extra = [];
  for (let i = 0; i < 150; i++) extra.push({ id: `GHSA-test-${i}`, aliases: [`CVE-2030-${1000 + i}`], summary: 'x', database_specific: { severity: 'LOW' } });
  pkg.vulnerabilities.push(...extra);
  pkg.groups.push(...extra.map((v) => ({ ids: [v.id], aliases: v.aliases, max_severity: '3.0' })));
  const ctx = makeCtx(repo, { osvResult: { status: 'ran', exitCode: 1, stdout: JSON.stringify(osv), stderr: '' } });
  const res = await run(ctx);
  assert.equal(res.status, 'ran');
  assert.equal(epssRequests.length, 2);
  assert.ok(epssRequests.every((q) => q.split(',').length <= 100));
});

test('malicious package gives a Critical blocking MAL- finding', async () => {
  kevMode = 'ok'; epssMode = 'ok'; clearCache();
  const res = await run(makeCtx(repoFrom('malicious'), { osvFile: 'malicious.osv.json' }));
  const findings = gated(res);
  assert.equal(findings.length, 1);
  const [f] = findings;
  assert.equal(f.category, 'malicious-package');
  assert.equal(f.severity, 'critical');
  assert.equal(f.blocking, true);
  assert.deepEqual(f.location, { file: 'package-lock.json', package: 'plain-crypto-js', version: '4.2.1', ecosystem: 'npm' });
  assert.equal(f.sources[0].ruleId, 'MAL-2026-2306');
  assert.ok(f.refs.includes('MAL-2026-2306') && f.refs.includes('GHSA-2x9r-6wxq-hrr7'));
  assert.match(f.title, /plain-crypto-js@4\.2\.1/);
});

test('clean lockfile: ran, no findings, nothing blocks', async () => {
  const res = await run(makeCtx(repoFrom('clean'), { osvFile: 'clean.osv.json', osvResult: { status: 'ran', exitCode: 0, stdout: recorded('clean.osv.json'), stderr: '' } }));
  assert.equal(res.status, 'ran');
  assert.deepEqual(res.findings, []);
});

test('unpinned Python requirements are one medium non-blocking finding, and their guessed versions are not matched', async () => {
  kevMode = 'ok'; epssMode = 'ok'; clearCache();
  const res = await run(makeCtx(repoFrom('python'), { osvFile: 'python.osv.json' }));
  const findings = gated(res);
  const unpinned = findings.filter((f) => f.sources[0].ruleId === 'unpinned-requirements');
  assert.equal(unpinned.length, 1);
  assert.equal(unpinned[0].severity, 'medium');
  assert.equal(unpinned[0].blocking, false);
  assert.equal(unpinned[0].location.file, 'requirements.txt');
  assert.match(unpinned[0].evidence, /line 2: flask>=2\.0/);
  assert.doesNotMatch(unpinned[0].evidence, /requests/);
  assert.ok(!findings.some((f) => f.location.package === 'flask' && f.sources[0].ruleId !== 'unpinned-requirements'), 'flask matches are guesses and are suppressed');
  const requests = findings.filter((f) => f.location.package === 'requests');
  assert.ok(requests.length >= 1, 'the pinned requests==2.31.0 is matched');
  assert.ok(findings.every((f) => !f.blocking));
});

test('feeds down with no cache: findings still reported and blocking, enrichment degraded', async () => {
  kevMode = 'fail'; epssMode = 'fail'; clearCache();
  const res = await run(makeCtx(repoFrom('vulnerable'), { osvFile: 'vulnerable.osv.json' }));
  assert.equal(res.status, 'ran');
  assert.match(res.reason, /degraded/);
  const findings = gated(res);
  const react2shell = findings.find((f) => f.refs.includes('CVE-2025-55182'));
  assert.equal(react2shell.exploited.kev, false);
  assert.equal(react2shell.exploited.epss, null);
  assert.equal(react2shell.blocking, true, 'Critical severity still blocks without KEV');
  const note = findings.find((f) => f.sources[0].ruleId === 'enrichment-degraded');
  assert.equal(note.severity, 'info');
  assert.equal(note.blocking, false);
  assert.match(note.description, /KEV enrichment skipped/);
});

test('feeds down with a stale cache of 7 days or less: cached KEV is used and marked degraded', async () => {
  kevMode = 'ok'; epssMode = 'ok'; clearCache();
  const repo = repoFrom('vulnerable');
  await run(makeCtx(repo, { osvFile: 'vulnerable.osv.json' })); // populates the KEV cache
  kevMode = 'fail'; epssMode = 'fail';
  const stale = await run(makeCtx(repo, { osvFile: 'vulnerable.osv.json', now: () => Date.now() + 3 * DAY }));
  assert.match(stale.reason, /cached copy 3 day\(s\) old \(degraded\)/);
  assert.equal(gated(stale).find((f) => f.refs.includes('CVE-2025-55182')).exploited.kev, true);
  const tooOld = await run(makeCtx(repo, { osvFile: 'vulnerable.osv.json', now: () => Date.now() + 10 * DAY }));
  assert.match(tooOld.reason, /KEV enrichment skipped/);
  assert.equal(gated(tooOld).find((f) => f.refs.includes('CVE-2025-55182')).exploited.kev, false);
});

test('a tool failure or unreadable output is not_run, never a pass', async () => {
  const repo = repoFrom('vulnerable');
  const failed = await run(makeCtx(repo, { osvResult: { status: 'ran', exitCode: 127, stdout: '', stderr: 'boom\nfailed to reach api.osv.dev' } }));
  assert.equal(failed.status, 'not_run');
  assert.match(failed.reason, /exit code 127.*api\.osv\.dev/);
  const bad = await run(makeCtx(repo, { osvResult: { status: 'ran', exitCode: 1, stdout: 'not json', stderr: '' } }));
  assert.equal(bad.status, 'not_run');
  const missing = await run(makeCtx(repo, { osvResult: { status: 'not_run', reason: 'osv-scanner is not installed. Run vsg setup.' } }));
  assert.equal(missing.status, 'not_run');
  assert.match(missing.reason, /Run vsg setup/);
});

test('missing tool through the real pipeline: not_run with the setup hint, and the verdict is INCOMPLETE', async () => {
  const toolsDir = path.join(work, 'no-tools');
  fs.mkdirSync(toolsDir);
  const prev = process.env.VSG_TOOLS_DIR;
  process.env.VSG_TOOLS_DIR = toolsDir;
  try {
    const checks = (await discoverChecks()).filter((c) => c.id === 'deps-vuln');
    const out = path.join(work, 'out-missing');
    const r = await runPipeline({ mode: 'scan', repo: repoFrom('vulnerable'), out, checks, registry: loadRegistry(defaultRegistryDir) });
    const entry = r.coverage.find((c) => c.id === 'deps-vuln');
    assert.equal(entry.status, 'not_run');
    assert.match(entry.reason, /osv-scanner is not installed\. Run vsg setup\./);
    assert.equal(r.verdict, 'INCOMPLETE');
    assert.equal(EXIT_CODES[r.verdict], 2);
  } finally {
    if (prev === undefined) delete process.env.VSG_TOOLS_DIR; else process.env.VSG_TOOLS_DIR = prev;
  }
});

test('fixed versions come from the range that contains the installed version', () => {
  const vuln = { affected: [{ package: { name: 'x', ecosystem: 'npm' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '1.0.0' }, { fixed: '1.2.5' }, { introduced: '2.0.0' }, { fixed: '2.1.0' }] }] }] };
  assert.deepEqual(fixedVersions(vuln, { name: 'x', ecosystem: 'npm', version: '1.2.0' }), ['1.2.5']);
  assert.deepEqual(fixedVersions(vuln, { name: 'x', ecosystem: 'npm', version: '2.0.5' }), ['2.1.0']);
  assert.deepEqual(fixedVersions(vuln, { name: 'x', ecosystem: 'npm', version: '3.0.0' }), []);
  assert.deepEqual(fixedVersions(vuln, { name: 'y', ecosystem: 'npm', version: '1.2.0' }), []);
});

test('requirements parsing: only == (and ===) without wildcards counts as pinned', () => {
  const { pinned, unpinned } = parseRequirements('# c\nrequests==2.31.0  # pinned\nFlask_Login>=0.6\ndjango==4.*\nnumpy\n-r other.txt\nuvicorn[standard]==0.30.0 ; python_version>"3.9"\n');
  assert.deepEqual([...pinned].sort(), ['requests', 'uvicorn']);
  assert.deepEqual(unpinned.map((u) => [u.name, u.line]), [['Flask_Login', 3], ['django', 4], ['numpy', 5]]);
});

// Live smoke run: the real pinned OSV-Scanner on fixtures (needs `vsg setup` and network). Skipped unless VSG_LIVE=1.
test('live: real OSV-Scanner blocks the vulnerable and malicious fixtures', { skip: process.env.VSG_LIVE !== '1' && 'set VSG_LIVE=1 to run' }, async () => {
  const checks = (await discoverChecks()).filter((c) => c.id === 'deps-vuln');
  const registry = loadRegistry(defaultRegistryDir);
  const scan = async (fixture) => {
    const repo = repoFrom(fixture); // outside the project's git ignore rules, so OSV-Scanner walks it
    return runPipeline({ mode: 'scan', repo, out: path.join(work, `live-${fixture}`), checks, registry });
  };
  const vuln = await scan('vulnerable');
  assert.equal(vuln.coverage.find((c) => c.id === 'deps-vuln').status, 'ran');
  const kev = vuln.findings.find((f) => f.exploited.kev);
  assert.ok(kev, 'a KEV-listed finding');
  assert.equal(kev.blocking, true);
  assert.equal(kev.severity, 'critical');
  assert.ok(kev.fix.includes('19.0.8'));
  assert.equal(typeof kev.exploited.epss, 'number');
  assert.equal(vuln.verdict, 'BLOCKED');
  const mal = await scan('malicious');
  const f = mal.findings.find((x) => x.category === 'malicious-package');
  assert.ok(f && f.blocking && f.severity === 'critical' && f.location.package === 'plain-crypto-js');
  assert.equal(mal.verdict, 'BLOCKED');
});
