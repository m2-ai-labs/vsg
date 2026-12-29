// The retest comparison. A finding is reported as fixed only when the same check ran again, on the same VSG build,
// on a file that is still in scope. Moving, renaming, deleting or excluding code, changing VSG or dropping a check never yields "fixed".
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { after, before, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { discoverChecks } from '../src/core/checks.mjs';
import { compareRuns } from '../src/core/compare.mjs';
import { runPipeline } from '../src/core/pipeline.mjs';
import { rm, tmp } from './helpers/index.mjs';

// These tests are about other things than dependency lookups, which are the one part of a default run that uses the network.
process.env.VSG_OFFLINE = '1';

const sample = fileURLToPath(new URL('../examples/sample-saas/', import.meta.url));
const bin = fileURLToPath(new URL('../bin/vsg.mjs', import.meta.url));
const WEBHOOK = 'app/api/webhooks/stripe/route.ts';
const ACTIONS = 'app/(dashboard)/settings/actions.ts';
const MIGRATION = 'supabase/migrations/20260101000000_initial_schema.sql';

let work;
let checks;
let n = 0;
before(async () => { work = tmp('vsg-compare-'); checks = await discoverChecks(); });
after(() => rm(work));

const scan = (repo, out, extra = {}) => runPipeline({ mode: 'scan', repo, out, checks: extra.checks ?? checks, flags: { offline: true, noReview: true, ...(extra.flags ?? {}) } });
/** A copy of the vulnerable sample app and a first run of it. Returns { repo, first (output folder), result }. */
async function baseline() {
  const dir = path.join(work, `case${n++}`);
  const repo = path.join(dir, 'app');
  fs.cpSync(path.join(sample, 'vulnerable'), repo, { recursive: true });
  const first = path.join(dir, 'first');
  return { dir, repo, first, result: await scan(repo, first) };
}
const again = ({ dir, repo, first }, extra) => scan(repo, path.join(dir, `second${n++}`), { ...extra, flags: { ...(extra?.flags ?? {}), compare: first } });
const move = (repo, from, to) => { fs.mkdirSync(path.dirname(path.join(repo, to)), { recursive: true }); fs.renameSync(path.join(repo, from), path.join(repo, to)); };
const stateOf = (result, file) => result.comparison.items.filter((i) => i.previous?.location?.file === file).map((i) => i.state);
const fromFixed = (repo, rel) => fs.copyFileSync(path.join(sample, 'fixed', rel), path.join(repo, rel));

test('the first run of the vulnerable sample finds its four must-fix problems', async () => {
  const { result } = await baseline();
  assert.equal(result.verdict, 'BLOCKED');
  assert.deepEqual(result.findings.filter((f) => f.blocking).map((f) => f.sources[0].ruleId).sort(), ['nextjs-action-write-no-auth', 'public-env-secret', 'stripe-webhook-no-signature', 'supabase-rls-disabled']);
  assert.equal(result.comparison, null, 'no comparison without --compare');
});

test('corrected: each repaired finding is fixed, nothing is new, and the verdict is PASS', async () => {
  const base = await baseline();
  for (const rel of ['.env.example', 'lib/supabase/admin.ts', MIGRATION, WEBHOOK, ACTIONS]) fromFixed(base.repo, rel);
  fs.rmSync(path.join(base.repo, 'public/.env'));
  const r = await again(base);
  // The sample app ships without a lockfile: that Low note is true before and after, so it is still present.
  assert.deepEqual(r.comparison.counts, { fixed: 4, still_present: 1, new: 0, cannot_verify: 1 });
  assert.equal(r.comparison.comparable, true);
  assert.equal(r.verdict, 'PASS');
  assert.deepEqual(stateOf(r, 'public/.env'), ['cannot_verify'], 'the keys were served: deleting the file does not revoke them');
});

test('partly corrected: the repaired one is fixed and the rest are still present', async () => {
  const base = await baseline();
  fromFixed(base.repo, WEBHOOK);
  const r = await again(base);
  assert.deepEqual(stateOf(r, WEBHOOK), ['fixed']);
  assert.equal(r.comparison.counts.fixed, 1);
  assert.equal(r.comparison.counts.still_present, 5);
  assert.equal(r.verdict, 'BLOCKED');
  assert.ok(r.findings.every((f) => f.isNew === false));
});

test('moved: the same problem in another folder is still present, never fixed', async () => {
  const base = await baseline();
  move(base.repo, WEBHOOK, 'app/api/billing/hook/route.ts');
  const r = await again(base);
  const item = r.comparison.items.find((i) => i.previous?.location?.file === WEBHOOK);
  assert.equal(item.state, 'still_present');
  assert.equal(item.movedFrom, WEBHOOK);
  assert.equal(item.current.location.file, 'app/api/billing/hook/route.ts');
  assert.equal(r.comparison.counts.fixed, 0);
  assert.equal(r.comparison.counts.new, 0, 'a moved finding is not also counted as new');
});

test('renamed: the same problem in a renamed file is still present, never fixed', async () => {
  const base = await baseline();
  move(base.repo, ACTIONS, 'app/(dashboard)/settings/profile-actions.ts');
  const r = await again(base);
  assert.deepEqual(stateOf(r, ACTIONS), ['still_present']);
  assert.equal(r.comparison.counts.fixed, 0);
});

test('deleted: a finding whose file is gone cannot be verified, and is not called fixed', async () => {
  const base = await baseline();
  fs.rmSync(path.join(base.repo, WEBHOOK));
  const r = await again(base);
  assert.deepEqual(stateOf(r, WEBHOOK), ['cannot_verify']);
  assert.match(r.comparison.items.find((i) => i.previous?.location?.file === WEBHOOK).reason, /no longer (?:exists|sees)/);
  assert.equal(r.comparison.counts.fixed, 0);
});

test('excluded: code moved to where the check does not look, or into a skipped folder, cannot be verified', async () => {
  const inTests = await baseline();
  move(inTests.repo, WEBHOOK, 'tests/app/api/webhooks/stripe/route.ts');
  const a = await again(inTests);
  assert.deepEqual(stateOf(a, WEBHOOK), ['cannot_verify']);
  assert.equal(a.comparison.counts.fixed, 0);

  const skipped = await baseline();
  // output the project's own config names is left out, so the moved file is not seen
  fs.writeFileSync(path.join(skipped.repo, 'tsconfig.json'), '{ "compilerOptions": { "outDir": "dist" } }');
  move(skipped.repo, MIGRATION, `dist/${MIGRATION}`);
  const b = await again(skipped);
  assert.deepEqual(stateOf(b, MIGRATION), ['cannot_verify']);
  assert.equal(b.comparison.counts.fixed, 0);
});

test('removed scope: deleting the migrations does not fix the database finding', async () => {
  const base = await baseline();
  fs.rmSync(path.join(base.repo, 'supabase'), { recursive: true });
  const r = await again(base);
  assert.deepEqual(stateOf(r, MIGRATION), ['cannot_verify']);
  assert.equal(r.comparison.counts.fixed, 0);
  assert.notEqual(r.verdict, 'PASS', 'three must-fix findings remain');
});

test('version changed: with a different VSG build nothing is called fixed', async () => {
  for (const edit of [(d) => { d.vsgVersion = '1.9.0'; }, (d) => { d.runtimeSnapshot.end.checksDigest = '0'.repeat(64); }]) {
    const base = await baseline();
    const file = path.join(base.first, 'findings.json');
    const doc = JSON.parse(fs.readFileSync(file, 'utf8'));
    edit(doc);
    fs.writeFileSync(file, JSON.stringify(doc));
    for (const rel of ['.env.example', 'lib/supabase/admin.ts', MIGRATION, WEBHOOK, ACTIONS]) fromFixed(base.repo, rel);
    fs.rmSync(path.join(base.repo, 'public/.env'));
    const r = await again(base);
    assert.equal(r.comparison.comparable, false);
    assert.equal(r.comparison.counts.fixed, 0);
    assert.equal(r.comparison.counts.cannot_verify, 5);
    assert.match(r.comparison.notes.join(' '), /VSG changed between the two runs/);
    assert.equal(r.verdict, 'INCOMPLETE', 'earlier must-fix findings that cannot be verified keep the gate closed');
  }
});

test('check not run: a finding whose check is missing from the second run cannot be verified', async () => {
  const base = await baseline();
  fromFixed(base.repo, WEBHOOK);
  const r = await again(base, { checks: checks.filter((c) => c.id !== 'stripe-webhook') });
  assert.deepEqual(stateOf(r, WEBHOOK), ['cannot_verify']);
  assert.equal(r.verdict, 'BLOCKED');
  assert.ok(r.coverage.some((c) => c.id === 'stripe-webhook' && c.status === 'not_run' && c.required), 'the missing required check is recorded as not run');
});

test('new: a problem introduced after the first run is marked new', async () => {
  const base = await baseline();
  fs.appendFileSync(path.join(base.repo, '.env.example'), '\nNEXT_PUBLIC_STRIPE_SECRET_KEY=\n');
  const r = await again(base);
  assert.equal(r.comparison.counts.new, 1);
  const fresh = r.findings.filter((f) => f.isNew);
  assert.equal(fresh.length, 1);
  assert.match(fresh[0].title, /NEXT_PUBLIC_STRIPE_SECRET_KEY/);
});

// ---- compareRuns directly: states that are hard to force through real checks ----
const finding = (over = {}) => ({ id: 'VSG-1', fingerprint: 'fp1', identity: 'id1', check: 'c1', title: 'T', severity: 'high', blocking: true, status: 'open', sources: [{ tool: 'vsg', ruleId: 'r1' }], location: { file: 'a.ts' }, ...over });
const runtime = (digest = 'd') => ({ end: { checksDigest: digest } });
const doc = (findings, over = {}) => ({ vsgVersion: '2.0.0', mode: 'scan', runtimeSnapshot: runtime(), findings, ...over });
function synthetic(currentCoverage, { currentFindings = [], previous = [finding()], files = ['a.ts'], previousOver = {} } = {}) {
  const repo = path.join(work, `syn${n++}`);
  fs.mkdirSync(repo);
  for (const f of files) fs.writeFileSync(path.join(repo, f), 'x');
  return compareRuns(doc(previous, previousOver), { ...doc(currentFindings), coverage: currentCoverage }, { repo, scopedFiles: new Set(files) });
}

test('compareRuns: fixed needs a clean run of the same check; reduced coverage, not applicable and not run all mean cannot verify', () => {
  assert.equal(synthetic([{ id: 'c1', status: 'ran', reason: '' }]).items[0].state, 'fixed');
  assert.equal(synthetic([{ id: 'c1', status: 'ran', reason: 'degraded: 2 files could not be read', degraded: true }]).items[0].state, 'cannot_verify');
  assert.equal(synthetic([{ id: 'c1', status: 'ran', reason: '', degraded: true }]).items[0].state, 'cannot_verify');
  assert.equal(synthetic([{ id: 'c1', status: 'not_applicable', reason: '' }]).items[0].state, 'cannot_verify');
  assert.equal(synthetic([{ id: 'c1', status: 'not_run', reason: 'timed out' }]).items[0].state, 'cannot_verify');
  assert.equal(synthetic([]).items[0].state, 'cannot_verify');
});

test('compareRuns: an accepted finding is still present, a different mode is noted, and a file outside the scanned set cannot be verified', () => {
  const accepted = synthetic([{ id: 'c1', status: 'ran', reason: '' }], { currentFindings: [finding({ status: 'accepted', blocking: false })] });
  assert.equal(accepted.items[0].state, 'still_present');
  assert.match(accepted.items[0].reason, /accepted/);
  assert.match(synthetic([{ id: 'c1', status: 'ran', reason: '' }], { previousOver: { mode: 'deep' } }).notes.join(' '), /earlier run was a "deep" run/);
  const repo = path.join(work, `syn${n++}`);
  fs.mkdirSync(repo);
  fs.writeFileSync(path.join(repo, 'a.ts'), 'x');
  const outOfScope = compareRuns(doc([finding()]), { ...doc([]), coverage: [{ id: 'c1', status: 'ran', reason: '' }] }, { repo, scopedFiles: new Set() });
  assert.equal(outOfScope.items[0].state, 'cannot_verify');
  assert.match(outOfScope.items[0].reason, /outside what this run checked/);
});

test('compareRuns: a finding from an older VSG without an identity is never matched as moved', () => {
  const r = synthetic([{ id: 'c1', status: 'ran', reason: '' }], { previous: [finding({ identity: undefined })], currentFindings: [finding({ fingerprint: 'fp2', identity: undefined, location: { file: 'b.ts' } })], files: ['b.ts'] });
  assert.deepEqual(r.items.map((i) => i.state).sort(), ['cannot_verify', 'new']);
});

// ---- command line ----
const vsg = (args) => spawnSync(process.execPath, [bin, ...args], { encoding: 'utf8', env: { ...process.env, VSG_HOME: path.join(work, 'home'), VSG_EXTENDED: '' } });

test('command line: --compare takes the earlier output folder or its findings.json, prints the four counts and writes them to every output', () => {
  const dir = path.join(work, `cli${n++}`);
  const app = path.join(dir, 'app');
  fs.cpSync(path.join(sample, 'vulnerable'), app, { recursive: true });
  const first = vsg(['scan', app, '--out', path.join(dir, 'v')]);
  assert.equal(first.status, 1, first.stderr);
  assert.equal(first.stdout.split('\n')[0], 'BLOCKED: 4 must-fix findings');
  // The fix happens in the same folder: a comparison across two folders proves nothing (see the next test).
  fs.rmSync(app, { recursive: true, force: true });
  fs.cpSync(path.join(sample, 'fixed'), app, { recursive: true });
  for (const earlier of [path.join(dir, 'v'), path.join(dir, 'v', 'findings.json')]) {
    const out = path.join(dir, `f${n++}`);
    const second = vsg(['scan', app, '--out', out, '--compare', earlier]);
    assert.equal(second.status, 0, second.stderr);
    assert.match(second.stdout.split('\n')[0], /^PASS: passed the \d+ Quick checks that ran/);
    assert.match(second.stdout, /Since the earlier run: 4 fixed, 1 still present, 0 new, 1 cannot be verified\./);
    assert.match(fs.readFileSync(path.join(out, 'report.md'), 'utf8'), /## Since the earlier run\n\nFixed: 4\. Still present: 1\. New: 0\. Cannot verify: 1\./);
    assert.deepEqual(JSON.parse(fs.readFileSync(path.join(out, 'findings.json'), 'utf8')).comparison.counts, { fixed: 4, still_present: 1, new: 0, cannot_verify: 1 });
    const json = JSON.parse(vsg(['scan', app, '--out', out, '--compare', earlier, '--json']).stdout);
    assert.deepEqual(json.comparison.counts, { fixed: 4, still_present: 1, new: 0, cannot_verify: 1 });
  }
});

test('command line: a comparison with a run of another folder never says fixed', () => {
  const dir = path.join(work, `cli${n++}`);
  assert.equal(vsg(['scan', path.join(sample, 'vulnerable'), '--out', path.join(dir, 'v')]).status, 1);
  const second = vsg(['scan', path.join(sample, 'fixed'), '--out', path.join(dir, 'f'), '--compare', path.join(dir, 'v'), '--json']);
  const json = JSON.parse(second.stdout);
  assert.equal(json.comparison.counts.fixed, 0);
  assert.equal(json.comparison.counts.cannot_verify, 5);
  assert.match(json.comparison.notes.join(' '), /different folder/);
});

test('a finding that is gone after vsg.config.json changed is not called fixed', async () => {
  const b = await baseline();
  fs.writeFileSync(path.join(b.repo, 'vsg.config.json'), JSON.stringify({ authHelpers: ['createClient'] }));
  const r = await again(b);
  assert.equal(r.comparison.counts.fixed, 0);
  assert.match(r.comparison.notes.join(' '), /vsg\.config\.json changed/);
});

test('command line: an unreadable --compare target is a usage error (exit 3) and nothing is scanned', () => {
  const dir = path.join(work, `cli${n++}`);
  const r = vsg(['scan', path.join(sample, 'fixed'), '--out', path.join(dir, 'o'), '--compare', path.join(dir, 'nope')]);
  assert.equal(r.status, 3);
  assert.match(r.stderr, /--compare: Cannot read the earlier run/);
  fs.mkdirSync(path.join(dir, 'bad'), { recursive: true });
  fs.writeFileSync(path.join(dir, 'bad', 'findings.json'), '{"hello":1}');
  const bad = vsg(['scan', path.join(sample, 'fixed'), '--out', path.join(dir, 'o2'), '--compare', path.join(dir, 'bad')]);
  assert.equal(bad.status, 3);
  assert.match(bad.stderr, /is not a VSG findings\.json/);
});
