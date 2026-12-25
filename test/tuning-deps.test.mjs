// False-alarm tuning: dependency findings are grouped one per package version (ecosystem, name, version) with every advisory,
// every lockfile and one recommended fix. Uses synthetic OSV output; the recorded-fixture path is covered in deps-vuln.test.mjs.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { mapOsv, recommendFix } from '../src/checks/deps-vuln/index.mjs';
import { makeFinding } from '../src/core/findings.mjs';
import { applyPolicy } from '../src/core/gate.mjs';

const REPO = path.resolve('virtual-repo-for-tests');
const advisory = (id, severity, fixed, { name = 'pkg', aliases = [], events } = {}) => ({
  id, aliases, summary: `summary of ${id}`, database_specific: { severity },
  affected: [{ package: { name, ecosystem: 'npm' }, ranges: [{ type: 'SEMVER', events: events ?? [{ introduced: '0' }, ...(fixed ? [{ fixed }] : [])] }] }],
});
const osvFor = (lockfiles, packages) => ({
  results: lockfiles.map((f) => ({
    source: { path: path.join(REPO, f), type: 'lockfile' },
    packages: packages.map(({ name = 'pkg', version, vulns }) => ({
      package: { name, version, ecosystem: 'npm' }, vulnerabilities: vulns,
      groups: vulns.map((v) => ({ ids: [v.id], aliases: v.aliases, max_severity: '' })),
    })),
  })),
});
const mapGated = (osv) => applyPolicy(mapOsv(osv, REPO).map((f) => makeFinding(f, 'deps-vuln')));

test('a package version in two lockfiles with several advisories is one finding that lists them all', () => {
  const vulns = [advisory('GHSA-aaaa-1111', 'HIGH', '1.2.5', { aliases: ['CVE-2030-0001'] }), advisory('GHSA-bbbb-2222', 'MODERATE', '1.3.0')];
  const osv = osvFor(['pnpm-lock.yaml', 'docs/copy/pnpm-lock.yaml'], [{ version: '1.2.0', vulns }, { name: 'other', version: '4.0.0', vulns: [advisory('GHSA-cccc-3333', 'LOW', '4.0.1', { name: 'other' })] }]);
  const findings = mapGated(osv);
  assert.equal(findings.length, 2, 'one per package@version, not one per advisory per lockfile');
  const f = findings.find((x) => x.location.package === 'pkg');
  assert.equal(f.severity, 'high', 'worst advisory');
  assert.deepEqual(f.location, { file: 'docs/copy/pnpm-lock.yaml', package: 'pkg', version: '1.2.0', ecosystem: 'npm' });
  assert.match(f.evidence, /docs\/copy\/pnpm-lock\.yaml, pnpm-lock\.yaml/, 'every lockfile that holds it');
  for (const id of ['GHSA-aaaa-1111', 'GHSA-bbbb-2222', 'CVE-2030-0001']) assert.ok(f.refs.includes(id), `${id} stays searchable in refs`);
  assert.match(f.fix, /Upgrade pkg to 1\.3\.0 or later/, 'lowest version that fixes both');
  assert.match(f.fix, /each of its lockfiles/);
  assert.doesNotMatch(f.fix, /major-version/);
  assert.deepEqual([f.blocking, f.blockReason], [true, 'High dependency vulnerability with a fixed version']);
  assert.equal(findings.find((x) => x.location.package === 'other').blocking, false, 'a Low advisory does not block');
});

test('the fix prefers the installed major version and says so when a major jump is the only way', () => {
  const both = { ...advisory('GHSA-x-2', 'HIGH', null, { events: [{ introduced: '0' }, { fixed: '1.4.5' }, { fixed: '2.0.0' }] }) };
  const same = mapGated(osvFor(['package-lock.json'], [{ version: '1.4.0', vulns: [advisory('GHSA-x-1', 'HIGH', '1.4.9'), both] }]))[0];
  assert.match(same.fix, /Upgrade pkg to 1\.4\.9 or later/);
  assert.doesNotMatch(same.fix, /major-version jump/);
  const jump = mapGated(osvFor(['package-lock.json'], [{ version: '1.4.0', vulns: [advisory('GHSA-y-1', 'HIGH', '1.4.9'), advisory('GHSA-y-2', 'CRITICAL', '3.0.0')] }]))[0];
  assert.match(jump.fix, /Upgrade pkg to 3\.0\.0 or later/);
  assert.match(jump.fix, /major-version jump \(1\.x to 3\.x\)/);
  assert.equal(jump.blocking, true);
  assert.deepEqual(recommendFix([{ fixed: [] }], '1.0.0'), { version: '', majorJump: false, unfixed: [{ fixed: [] }] });
});

test('a group blocks when any advisory in it would block; a High with no fix does not', () => {
  const noFix = mapGated(osvFor(['package-lock.json'], [{ version: '1.0.0', vulns: [advisory('GHSA-n-1', 'HIGH', null), advisory('GHSA-n-2', 'MODERATE', '1.0.1')] }]))[0];
  assert.equal(noFix.severity, 'high');
  assert.equal(noFix.fix, '', 'no High advisory is fixable, so the policy input stays empty');
  assert.equal(noFix.blocking, false);
  assert.match(noFix.description, /Upgrade pkg to 1\.0\.1/, 'the available fix is still described');
  assert.match(noFix.description, /No fixed version is published yet for GHSA-n-1/);
  const crit = mapGated(osvFor(['package-lock.json'], [{ version: '1.0.0', vulns: [advisory('GHSA-n-3', 'CRITICAL', null), advisory('GHSA-n-4', 'LOW', '1.0.1')] }]))[0];
  assert.deepEqual([crit.severity, crit.blocking, crit.blockReason], ['critical', true, 'Critical dependency vulnerability']);
  const mixed = mapGated(osvFor(['package-lock.json'], [{ version: '1.0.0', vulns: [advisory('GHSA-n-5', 'MODERATE', '1.0.1'), advisory('GHSA-n-6', 'HIGH', '1.0.2')] }]))[0];
  assert.equal(mixed.blocking, true);
});

test('different versions of one package are separate findings, and MAL- findings stay separate per lockfile', () => {
  const osv = osvFor(['a/package-lock.json'], [{ version: '1.0.0', vulns: [advisory('GHSA-v-1', 'HIGH', '1.0.1')] }]);
  osv.results.push(...osvFor(['b/package-lock.json'], [{ version: '2.0.0', vulns: [advisory('GHSA-v-1', 'HIGH', '2.0.1')] }]).results);
  const mal = { id: 'MAL-2026-1', aliases: ['GHSA-mal'], summary: 'malicious', affected: [] };
  osv.results.push(...osvFor(['a/package-lock.json', 'b/package-lock.json'], [{ name: 'evil', version: '9.9.9', vulns: [mal] }]).results);
  const findings = mapGated(osv);
  assert.equal(findings.filter((f) => f.category === 'dependency-vuln').length, 2);
  const m = findings.filter((f) => f.category === 'malicious-package');
  assert.deepEqual(m.map((f) => f.location.file).sort(), ['a/package-lock.json', 'b/package-lock.json']);
  assert.ok(m.every((f) => f.blocking && f.severity === 'critical' && f.refs.includes('MAL-2026-1')));
});
