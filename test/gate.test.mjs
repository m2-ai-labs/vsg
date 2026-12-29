// Table-driven gate tests (policy rows, required checks, acceptances, review listing, compare).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { applyAcceptances, acceptanceProblem, loadAcceptances, loadConfig, reviewItems } from '../src/core/accept.mjs';
import { makeFinding } from '../src/core/findings.mjs';
import { applyPolicy, BLOCKING_POLICY, countsOf, headline, headlineDetails, requiredFor, verdictFor } from '../src/core/gate.mjs';
import { detect } from '../src/core/detect.mjs';
import { rm, tmp, needsGit } from './helpers/index.mjs';

const f = (category, severity, extra = {}) => makeFinding({ category, severity, title: `${category} ${severity}`, key: JSON.stringify(extra), confidence: 'medium', ...extra }, 'stub');
const policyOf = (finding) => applyPolicy([finding])[0];

// [label, blocking finding, neighbouring finding that must not block]
const ROWS = [
  ['secret in tree/build/served JS', f('secret', 'critical'), f('posture', 'critical')],
  ['secret only in history, High', f('secret-history', 'high'), f('secret-history', 'low', { key: 'inactive' })],
  ['malicious package', f('malicious-package', 'critical'), f('dependency-vuln', 'medium')],
  ['dependency vuln in KEV', f('dependency-vuln', 'low', { exploited: { kev: true } }), f('dependency-vuln', 'low')],
  ['dependency vuln Critical', f('dependency-vuln', 'critical'), f('dependency-vuln', 'medium', { key: 'm' })],
  ['dependency vuln High confirmed reachable', f('dependency-vuln', 'high', { reachConfirmed: true }), f('dependency-vuln', 'high', { key: 'unconfirmed', fix: 'Upgrade to 1.2.4' })],
  ['dependency change: combined signals', f('dependency-change', 'high'), f('dependency-change', 'medium')],
  ['vsg rule marked blocking', f('code', 'high', { confidence: 'confirmed' }), f('code', 'high', { confidence: 'low', key: 'lowconf' })],
  ['registry rule ERROR with HIGH confidence', f('code', 'high', { confidence: 'high', key: 'x2' }), f('code', 'medium', { confidence: 'high', key: 'x3' })],
  ['supabase RLS off / exposure', f('supabase', 'high'), f('supabase', 'medium')],
  ['zizmor High with High confidence', f('workflow', 'high', { confidence: 'high' }), f('workflow', 'high', { confidence: 'low', key: 'w2' })],
  ['agent surface Critical', f('agent-surface', 'critical'), f('agent-surface', 'medium')],
  ['agent surface High', f('agent-surface', 'high', { key: 'a2' }), f('agent-surface', 'low')],
  ['malware detection', f('malware', 'critical'), f('posture', 'high')],
  ['cross-account replay success', f('replay', 'critical'), f('live', 'medium')],
  ['live: High or above', f('live', 'high'), f('live', 'medium', { key: 'hdr' })],
  ['release: build/test failure', f('release', 'high'), f('release', 'medium', { key: 'lint' })],
  ['iac: High container or infrastructure misconfiguration', f('iac', 'high'), f('iac', 'medium')],
  ['agent finding: reproduced High', f('agent-finding', 'high', { confidence: 'medium', review: { reproduction: 'reproduced' } }), f('agent-finding', 'high', { confidence: 'medium', key: 'unrep' })],
  ['agent finding: unreproduced Critical needs confirmation', f('agent-finding', 'critical', { confidence: 'medium' }), f('agent-finding', 'medium', { confidence: 'confirmed' })],
];

test('policy: everything else (posture, license, config, other) never blocks, whatever the severity', () => {
  for (const category of ['posture', 'license', 'config', 'other']) assert.equal(policyOf(f(category, 'critical')).blocking, false, category);
});

for (const [label, blocks, neighbour] of ROWS) {
  test(`policy: ${label}`, () => {
    const b = policyOf(blocks);
    assert.equal(b.blocking, true, 'blocking case blocks');
    assert.ok(b.blockReason.length > 0);
    assert.equal(policyOf(neighbour).blocking, false, 'neighbouring case does not block');
  });
}

test('every policy row category is covered by a table row above', () => {
  const covered = new Set(ROWS.map((r) => r[1].category));
  for (const p of BLOCKING_POLICY) assert.ok(covered.has(p.category), p.category);
});

const cov = (id, status, required = true) => ({ id, status, required });
test('verdict: forced required-check failure is INCOMPLETE, never PASS', () => {
  assert.equal(verdictFor([], [cov('a', 'ran'), cov('b', 'ran')]), 'PASS');
  assert.equal(verdictFor([], [cov('a', 'ran'), cov('b', 'not_run')]), 'INCOMPLETE');
  assert.equal(verdictFor([], [cov('a', 'ran'), cov('b', 'not_run', false)]), 'PASS', 'optional check may fail');
  assert.equal(verdictFor([], [cov('a', 'ran'), cov('b', 'not_applicable')]), 'PASS');
  assert.equal(verdictFor(applyPolicy([f('secret', 'critical')]), [cov('a', 'not_run')]), 'BLOCKED', 'a blocking finding is reported even if a check did not run');
  const counts = countsOf(applyPolicy([f('secret', 'critical')]));
  assert.match(headline('BLOCKED', counts, [cov('a', 'not_run')]), /^BLOCKED: 1 must-fix finding$/);
  assert.deepEqual(headlineDetails('BLOCKED', counts, [cov('a', 'not_run')]), ['1 required check did not run.']);
  assert.match(headline('INCOMPLETE', counts, [cov('a', 'not_run'), cov('b', 'not_run')]), /^INCOMPLETE: 2 required checks did not run$/);
  assert.match(headline('PASS', counts, []), /^PASS:/);
  assert.equal(headline('PASS', counts, [], 'scan'), 'PASS: passed the Quick checks that ran');
  const mixed = [{ id: 'a', status: 'ran' }, { id: 'b', status: 'ran' }, { id: 'c', status: 'not_applicable' }, { id: 'review:x', status: 'ran' }];
  assert.equal(headline('PASS', counts, mixed, 'scan'), 'PASS: passed the 2 Quick checks that ran');
  assert.deepEqual(headlineDetails('PASS', counts, mixed, 'scan'), ['1 check did not apply to this project.']);
  assert.deepEqual(headlineDetails('PASS', { ...counts, accepted: 3 }, mixed, 'scan'), ['1 check did not apply to this project.', '3 accepted findings not counted.']);
});

test('verdict: a required check with reduced coverage is INCOMPLETE, never PASS; an optional one still passes', () => {
  const degraded = (id, required = true) => ({ ...cov(id, 'ran', required), reason: 'degraded: 1 file(s) could not be read', degraded: true });
  assert.equal(verdictFor([], [cov('a', 'ran'), degraded('b')]), 'INCOMPLETE');
  assert.equal(verdictFor([], [cov('a', 'ran'), { ...cov('b', 'ran'), degraded: true }]), 'INCOMPLETE');
  assert.equal(verdictFor([], [cov('a', 'ran'), degraded('b', false)]), 'PASS');
  assert.equal(verdictFor([], [cov('a', 'ran'), { ...cov('b', 'ran'), reason: 'checked 2 files' }]), 'PASS', 'an ordinary note is not reduced coverage');
  const counts = countsOf(applyPolicy([f('secret', 'critical')]));
  assert.equal(headline('INCOMPLETE', counts, [degraded('a')]), 'INCOMPLETE: 1 required check ran with reduced coverage');
  assert.equal(headline('BLOCKED', counts, [degraded('a')]), 'BLOCKED: 1 must-fix finding');
  assert.deepEqual(headlineDetails('BLOCKED', counts, [degraded('a')]), ['1 required check ran with reduced coverage.']);
});

test('required checks per mode follow the spec table and detection', () => {
  const empty = { workflows: [], lockfiles: [], supabase: false, stripe: false, nextjs: false };
  const full = { workflows: ['.github/workflows/ci.yml'], lockfiles: [{ file: 'package-lock.json' }], supabase: true, stripe: true, nextjs: true };
  const stack = ['server-action-auth', 'route-auth', 'stripe-webhook', 'stripe-client-price', 'supabase-static', 'service-role-browser', 'public-cache-private'];
  const scanEmpty = ['agent-surface', 'env-exposure', 'secret-keys', 'wrangler-secrets', 'deps-advisories', 'ai-key-browser', 'cors-credentials', 'turnstile-server', 'unsafe-html', 'ai-output-html', 'nosql-where', 'xml-entities'];
  const scanFull = [...scanEmpty, ...stack];
  const scanEmptyExt = [...scanEmpty, 'code', 'deps-vuln', 'secrets-tree'];
  const scanFullExt = [...scanFull, 'code', 'deps-vuln', 'secrets-tree', 'dep-change', 'workflows'];
  const deepExt = ['licenses', 'malware', 'secrets-history'];
  const releaseExt = ['live-js-secrets', 'project-scripts', 'sbom'];
  // [mode, detection, default set, extended set]
  const table = [
    ['scan', empty, scanEmpty, scanEmptyExt],
    ['scan', full, scanFull, scanFullExt],
    ['deep', empty, [...scanEmpty, 'agent-review'], [...scanEmptyExt, 'agent-review', ...deepExt]],
    ['deep', full, [...scanFull, 'agent-review'], [...scanFullExt, 'agent-review', ...deepExt]],
    ['url', empty, ['live-basic'], ['live-basic', 'live-js-secrets']],
    ['url', full, ['live-basic'], ['live-basic', 'live-js-secrets']],
    ['release', empty, [...scanEmpty, 'agent-review', 'live-basic'], [...scanEmptyExt, 'agent-review', ...deepExt, 'live-basic', ...releaseExt]],
    ['release', full, [...scanFull, 'agent-review', 'live-basic'], [...scanFullExt, 'agent-review', ...deepExt, 'live-basic', ...releaseExt]],
  ];
  for (const [mode, detection, base, extended] of table) {
    const label = `${mode} ${detection === full ? 'full' : 'empty'}`;
    assert.deepEqual(requiredFor(mode, detection).required.sort(), [...base].sort(), `${label} default`);
    assert.deepEqual(requiredFor(mode, detection, { extended: true }).required.sort(), [...extended].sort(), `${label} extended`);
  }
  const release = requiredFor('release', full, { extended: true }).required;
  for (const id of ['nuclei', 'zap', 'supabase-exposure', 'replay']) assert.ok(!release.includes(id), `${id} is not required`);
});

test('config can remove a required check only with a reason, and the removal is reported', () => {
  const dir = tmp('vsg-cfg-');
  try {
    fs.writeFileSync(path.join(dir, 'vsg.config.json'), JSON.stringify({ requiredChecks: { remove: [{ check: 'code', reason: 'no source files' }] } }));
    const r = requiredFor('scan', { workflows: [], lockfiles: [], supabase: false }, { config: loadConfig(dir), extended: true });
    assert.ok(!r.required.includes('code'));
    assert.deepEqual(r.removed, [{ id: 'code', reason: 'no source files' }]);
    fs.writeFileSync(path.join(dir, 'vsg.config.json'), JSON.stringify({ requiredChecks: { remove: [{ check: 'code' }] } }));
    assert.throws(() => loadConfig(dir), /need \{ "check", "reason" \}/);
    fs.writeFileSync(path.join(dir, 'vsg.config.json'), '{ not json');
    assert.throws(() => loadConfig(dir), /not valid JSON/);
  } finally { rm(dir); }
});

test('config authHelpers: a list of plain function names, defaulting to none; anything that could change the rule regex is refused', () => {
  const dir = tmp('vsg-authhelpers-');
  try {
    assert.deepEqual(loadConfig(dir).authHelpers, []);
    fs.writeFileSync(path.join(dir, 'vsg.config.json'), JSON.stringify({ authHelpers: ['requireStaff', 'checkTenant$'] }));
    assert.deepEqual(loadConfig(dir).authHelpers, ['requireStaff', 'checkTenant$']);
    for (const bad of [['a|b'], ['.*'], ['x y'], [''], 'requireStaff', [1]]) {
      fs.writeFileSync(path.join(dir, 'vsg.config.json'), JSON.stringify({ authHelpers: bad }));
      assert.throws(() => loadConfig(dir), /authHelpers/);
    }
  } finally { rm(dir); }
});

const NOW = Date.parse('2026-10-05T12:00:00Z');
const accept = (fingerprint, over = {}) => ({ fingerprint, reason: 'a false positive in a test', approvedBy: 'Sam Rivera', approvedAt: '2026-10-01', expires: '2026-11-15', ...over });

test('acceptance validation: approver, reason, expiry within 90 days', () => {
  const fp = 'a'.repeat(64);
  assert.equal(acceptanceProblem(accept(fp)), null);
  assert.match(acceptanceProblem(accept(fp, { approvedBy: '' })), /approvedBy/);
  assert.match(acceptanceProblem(accept(fp, { reason: ' ' })), /reason/);
  assert.match(acceptanceProblem(accept(fp, { expires: undefined })), /expires/);
  assert.match(acceptanceProblem(accept(fp, { expires: '2027-06-01' })), /within 90 days/);
  assert.match(acceptanceProblem(accept(fp, { expires: '2026-09-01' })), /after approvedAt/);
  assert.match(acceptanceProblem(accept('short')), /fingerprint/);
  assert.equal(acceptanceProblem(accept(fp, { expires: '2026-12-30' })), null, 'exactly 90 days is allowed');
});

test('valid acceptance suppresses a blocker; invalid and expired entries suppress nothing', () => {
  const dir = tmp('vsg-acc-');
  try {
    const good = f('secret', 'critical', { key: 'g' });
    const expired = f('secret', 'critical', { key: 'e' });
    const invalid = f('secret', 'critical', { key: 'i' });
    const none = f('secret', 'critical', { key: 'n' });
    fs.writeFileSync(path.join(dir, 'vsg.accept.json'), JSON.stringify([
      accept(good.fingerprint),
      accept(expired.fingerprint, { approvedAt: '2026-06-01', expires: '2026-07-01' }),
      accept(invalid.fingerprint, { approvedBy: '' }),
    ]));
    const loaded = loadAcceptances(dir, { now: NOW });
    assert.equal(loaded.valid.length, 2);
    assert.equal(loaded.invalid.length, 1);
    const findings = applyPolicy(applyAcceptances([good, expired, invalid, none], loaded));
    assert.deepEqual(findings.map((x) => [x.status, x.blocking]), [['accepted', false], ['expired-acceptance', true], ['open', true], ['open', true]]);
    assert.equal(countsOf(findings).accepted, 1);
  } finally { rm(dir); }
});

const git = (cwd, ...args) => execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@example.com', ...args], { cwd, stdio: 'pipe', encoding: 'utf8' });

test('acceptance and policy changes against the base ref are listed for human review', needsGit, () => {
  const dir = tmp('vsg-review-');
  try {
    git(dir, 'init', '-q', '-b', 'main');
    fs.writeFileSync(path.join(dir, 'vsg.accept.json'), JSON.stringify([accept('1'.repeat(64)), accept('2'.repeat(64))]));
    fs.writeFileSync(path.join(dir, 'vsg.config.json'), JSON.stringify({ publicTables: ['posts'] }));
    git(dir, 'add', '.');
    git(dir, 'commit', '-q', '-m', 'base');
    fs.writeFileSync(path.join(dir, 'vsg.accept.json'), JSON.stringify([accept('2'.repeat(64), { expires: '2026-12-01' }), accept('3'.repeat(64), { reason: 'sneaky' })]));
    fs.writeFileSync(path.join(dir, 'vsg.config.json'), JSON.stringify({ publicTables: ['posts', 'users'], authHelpers: ['requireStaff'], requiredChecks: { remove: [{ check: 'malware', reason: 'later' }] } }));
    const items = reviewItems(dir, 'HEAD').join('\n');
    assert.match(items, /Acceptance added for 333333333333: sneaky/);
    assert.match(items, /Acceptance removed for 111111111111/);
    assert.match(items, /Acceptance changed for 222222222222/);
    assert.match(items, /publicTables entry added: "users"/);
    assert.match(items, /authHelpers entry added: "requireStaff"/);
    assert.match(items, /requiredChecks\.remove entry added/);
    assert.match(reviewItems(dir, null).join(), /could not be compared/);
  } finally { rm(dir); }
});
