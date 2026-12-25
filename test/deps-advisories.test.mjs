// deps-advisories against a local stub of the advisory services. Package names and advisory ids are invented.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { after, before, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { cleanText, compareVersions, cvss3Score, fixFor, severityOfRecord, slimRecord } from '../src/checks/deps-advisories/advisories.mjs';
import { mergeAdvisories, packageFinding } from '../src/checks/deps-advisories/report.mjs';
import { rm, tmp } from './helpers/index.mjs';
import { advisory, osvStub, runDeps, writeTree } from './helpers/osv-stub.mjs';

const fixtures = path.join(path.dirname(fileURLToPath(import.meta.url)), 'fixtures', 'deps-advisories');
const DB = {
  packages: {
    'npm:quill-router@2.0.0': ['GHSA-test-aaaa-0001'],
    'npm:quill-paint@3.0.0': ['GHSA-test-aaaa-0002'],
    'npm:ember-forms@1.2.0': ['GHSA-test-aaaa-0003'],
    'PyPI:amber-http@1.0.0': ['PYSEC-test-0004'],
    'npm:maple-date@4.0.0': ['GHSA-test-aaaa-0005'],
  },
  vulns: {
    'GHSA-test-aaaa-0001': advisory('GHSA-test-aaaa-0001', 'quill-router', { fixed: '2.0.5', database_specific: { severity: 'CRITICAL' } }),
    'GHSA-test-aaaa-0002': advisory('GHSA-test-aaaa-0002', 'quill-paint', { fixed: '3.1.0' }),
    'GHSA-test-aaaa-0003': advisory('GHSA-test-aaaa-0003', 'ember-forms', { database_specific: { severity: 'LOW' }, aliases: ['CVE-2099-0003'] }),
    'PYSEC-test-0004': advisory('PYSEC-test-0004', 'amber-http', { ecosystem: 'PyPI', fixed: '1.0.2' }),
    'GHSA-test-aaaa-0005': advisory('GHSA-test-aaaa-0005', 'maple-date', { fixed: '4.0.1', withdrawn: '2099-01-01T00:00:00Z' }),
  },
  kev: ['CVE-2099-0003'],
};

let stub;
let work;
let home;
const oldHome = process.env.VSG_HOME;
before(async () => { stub = await osvStub(DB); work = tmp(); home = tmp(); process.env.VSG_HOME = home; });
after(async () => { await stub.close(); rm(work); rm(home); if (oldHome === undefined) delete process.env.VSG_HOME; else process.env.VSG_HOME = oldHome; });

async function fixture(name) {
  const repo = path.join(work, name);
  fs.cpSync(path.join(fixtures, name), repo, { recursive: true });
  return runDeps(repo, path.join(work, `${name}-out`), { stub });
}
const summary = (r) => r.mine.map((f) => [f.location.package ?? f.location.file ?? null, f.severity, f.blocking, f.unverified]).sort();

test('vulnerable npm project: a direct and a transitive package, each with its own fix text', async () => {
  const r = await fixture('vulnerable-npm');
  assert.equal(r.check.status, 'ran', r.check.reason);
  assert.equal(r.verdict, 'BLOCKED');
  assert.deepEqual(summary(r), [['quill-paint', 'high', true, false], ['quill-router', 'critical', true, false]]);
  const direct = r.mine.find((f) => f.location.package === 'quill-router');
  assert.match(direct.fix, /^Upgrade quill-router to 2\.0\.5 or later: run npm install quill-router@2\.0\.5\./);
  const transitive = r.mine.find((f) => f.location.package === 'quill-paint');
  assert.match(transitive.fix, /quill-theme brings it in \(quill-theme > quill-paint\)/);
  assert.match(transitive.fix, /npm update quill-paint/);
  assert.match(transitive.fix, /"overrides"/);
  assert.equal(direct.subject, 'package:npm/quill-router');
  assert.equal(direct.fixedWhenGone, undefined, 'a package that left the lockfile may have moved to a mirror or a fork');
  assert.deepEqual(r.check.subjects.map((s) => `${s.id} ${s.state}`), [
    'lockfile:package-lock.json vulnerable', 'package:npm/quill-paint vulnerable', 'package:npm/quill-router vulnerable', 'package:npm/quill-theme safe',
  ]);
});

test('vulnerable pnpm workspace: a low advisory on the exploited list blocks, even with no fix', async () => {
  const r = await fixture('vulnerable-pnpm');
  assert.equal(r.verdict, 'BLOCKED', r.check.reason);
  const [f] = r.mine;
  assert.equal(f.severity, 'low');
  assert.equal(f.exploited.kev, true, 'matched through an alias');
  assert.equal(f.blocking, true);
  assert.match(f.title, /attackers are using/);
  assert.match(f.fix, /No fixed version is published for GHSA-test-aaaa-0003/);
});

test('vulnerable Python project with uv', async () => {
  const r = await fixture('vulnerable-python');
  assert.deepEqual(summary(r), [['amber-http', 'high', true, false]], r.check.reason);
  assert.match(r.mine[0].fix, /uv add "amber-http>=1\.0\.2"/);
});

test('safe projects: nothing known, and only a withdrawn advisory', async () => {
  for (const name of ['safe-npm', 'safe-yarn']) {
    const r = await fixture(name);
    assert.equal(r.check.status, 'ran', r.check.reason);
    assert.deepEqual(r.mine, [], name);
    assert.equal(r.verdict, 'PASS', name);
    assert.ok(r.check.subjects.every((s) => s.state === 'safe'));
  }
});

test('ambiguous projects: could not verify, never blocking', async () => {
  const none = await fixture('ambiguous-no-lockfile');
  assert.deepEqual(summary(none), [['package.json', 'medium', false, true]]);
  assert.equal(none.check.degraded, true);
  assert.equal(none.verdict, 'INCOMPLETE');

  const priv = await fixture('ambiguous-npm');
  assert.deepEqual(summary(priv), [[null, 'medium', false, true]]);
  assert.doesNotMatch(priv.mine[0].title, /acme-internal/, 'private names never reach the terminal text');
  assert.match(priv.mine[0].description, /@acme-internal\/auth@1\.0\.0/);

  const py = await fixture('ambiguous-python');
  assert.deepEqual(summary(py), [['requirements.txt', 'medium', false, true], [null, 'medium', false, true]].sort());
  assert.ok(py.mine.every((f) => f.sources[0].ruleId === 'dep-unverified'));
});

test('a lockfile that cannot be parsed is one item, and the run is not a pass', async () => {
  const repo = path.join(work, 'broken');
  writeTree(repo, { 'package.json': { name: 'b', dependencies: { x: '1' } }, 'package-lock.json': '<<<<<<< HEAD\n{' });
  const r = await runDeps(repo, path.join(work, 'broken-out'), { stub });
  assert.equal(r.check.status, 'ran');
  assert.deepEqual(summary(r), [['package-lock.json', 'medium', false, true]]);
  assert.equal(r.verdict, 'INCOMPLETE');
});

test('several lockfiles in one repository give one finding per package version', async () => {
  const lock = { lockfileVersion: 3, packages: { '': { dependencies: { 'quill-router': '2.0.0' } }, 'node_modules/quill-router': { version: '2.0.0', resolved: 'https://registry.npmjs.org/quill-router/-/quill-router-2.0.0.tgz' } } };
  const repo = path.join(work, 'two');
  writeTree(repo, { 'web/package.json': { dependencies: { 'quill-router': '2.0.0' } }, 'web/package-lock.json': lock, 'api/package.json': { dependencies: { 'quill-router': '2.0.0' } }, 'api/package-lock.json': lock });
  const r = await runDeps(repo, path.join(work, 'two-out'), { stub });
  assert.equal(r.mine.length, 1);
  assert.match(r.mine[0].evidence, /api\/package-lock\.json, web\/package-lock\.json/);
  assert.match(r.mine[0].fix, /in the api folder/);
  assert.deepEqual(r.check.subjects.filter((s) => s.id.startsWith('lockfile:')).map((s) => s.state), ['vulnerable', 'vulnerable']);
});

// ---- unit cases ----
const pkg = { name: 'quill-router', version: '2.0.0', ecosystem: 'npm' };
const seen = (o = {}) => [{ file: 'package-lock.json', kind: 'npm-lock', direct: true, devOnly: false, path: ['quill-router'], ...o }];
const rec = (id, o) => slimRecord(advisory(id, 'quill-router', o));

test('severity: CVSS first, then the label, then medium', () => {
  assert.equal(cvss3Score('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'), 9.8);
  assert.equal(cvss3Score('CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N'), 6.1);
  const vector = (s) => ({ severity: [{ type: 'CVSS_V3', score: s }], database_specific: { severity: 'LOW' } });
  assert.equal(severityOfRecord(vector('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H')), 'critical');
  assert.equal(severityOfRecord(vector('CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H')), 'high');
  assert.equal(severityOfRecord(vector('CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N')), 'low');
  assert.equal(severityOfRecord({ severity: [{ score: '7.5' }] }), 'high');
  assert.equal(severityOfRecord({ severity: [{ type: 'CVSS_V4', score: 'CVSS:4.0/AV:N' }], database_specific: { severity: 'MODERATE' } }), 'medium');
  assert.equal(severityOfRecord({}), 'medium');
});

test('versions and the lowest version that fixes everything', () => {
  assert.ok(compareVersions('1.0.0-rc.1', '1.0.0') < 0);
  assert.ok(compareVersions('1.10.0', '1.9.0') > 0);
  assert.ok(compareVersions('1.0.post1', '1.0', 'PyPI') > 0);
  assert.ok(compareVersions('1.0rc1', '1.0', 'PyPI') < 0);
  const two = [rec('GHSA-a', { fixed: '2.0.3' }), rec('GHSA-b', { fixed: '2.1.0' })];
  assert.equal(fixFor(two, pkg).version, '2.1.0');
  // a branch that is fixed early but broken again later is not a fix
  const branchy = [rec('GHSA-c', { fixed: '2.0.1' }), { ...rec('GHSA-d', { fixed: '2.0.0' }), affected: [{ name: 'quill-router', ecosystem: 'npm', events: [['introduced', '0'], ['fixed', '2.0.1'], ['introduced', '2.0.1'], ['fixed', '2.0.4']] }] }];
  assert.equal(fixFor(branchy, pkg).version, '2.0.4');
  assert.equal(fixFor([rec('GHSA-e')], pkg).version, '');
});

test('MAL- ids are critical, confirmed and in the blocking malicious category, also in dev dependencies', () => {
  const advisories = mergeAdvisories([rec('MAL-2099-1', { database_specific: {} })]);
  const { finding, blocking } = packageFinding(pkg, seen({ devOnly: true }), advisories, null);
  assert.equal(finding.category, 'malicious-package');
  assert.equal(finding.severity, 'critical');
  assert.equal(finding.confidence, 'confirmed');
  assert.equal(blocking, true);
  assert.match(finding.fix, /^Remove quill-router now/);
});

test('KEV matches through aliases, withdrawn advisories disappear, aliases merge', () => {
  const merged = mergeAdvisories([rec('GHSA-a', { aliases: ['CVE-2099-1'] }), rec('PYSEC-z', { aliases: ['CVE-2099-1'] }), rec('GHSA-w', { withdrawn: 'x' })]);
  assert.equal(merged.length, 1);
  assert.equal(packageFinding(pkg, seen(), merged, new Set(['CVE-2099-1'])).finding.exploited.kev, true);
  assert.equal(packageFinding(pkg, seen(), merged, new Set(['CVE-2099-2'])).finding.exploited.kev, false);
  assert.deepEqual(mergeAdvisories([rec('GHSA-w', { withdrawn: 'x' })]), []);
});

test('dev-only and transitive fix text and gate fields', () => {
  const advisories = mergeAdvisories([rec('GHSA-a', { fixed: '2.0.5' })]);
  const { finding, blocking } = packageFinding(pkg, seen({ direct: false, devOnly: true, path: ['maple-test', 'quill-router'], kind: 'pnpm-lock', file: 'pnpm-lock.yaml' }), advisories, null);
  assert.equal(finding.devOnly, true);
  assert.equal(finding.direct, false);
  assert.equal(finding.fixAvailable, true);
  assert.equal(finding.fixedVersion, '2.0.5');
  assert.equal(blocking, false);
  assert.match(finding.description, /Only your development tools use it/);
  assert.match(finding.fix, /maple-test brings it in \(maple-test > quill-router\)\. Run pnpm update quill-router/);
  assert.match(finding.fix, /pnpm\.overrides/);
});

test('High without a fixed version carries no fix text, so the gate does not block it', () => {
  const { finding, blocking } = packageFinding(pkg, seen(), mergeAdvisories([rec('GHSA-a')]), null);
  assert.equal(finding.fix, '');
  assert.equal(finding.fixAvailable, false);
  assert.match(finding.description, /No fixed version is published/);
  assert.equal(blocking, false);
});

test('advisory text is one bounded line with no markup, links or control characters', () => {
  const out = cleanText('a\u001b[31mred\u0007 `rm -rf /` [x](http://evil.example) <script> \u202e # **b**\n' + 'z'.repeat(10_000));
  assert.ok(out.length <= 160);
  assert.doesNotMatch(out, /[\u0000-\u001f\u007f-\u009f\u202e`<>[\]*#$]|http/);
});
