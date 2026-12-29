// What the default (Quick) profile must always guarantee.
// A first check needs only Node. It downloads nothing, runs nothing from the project, writes only to its output folder and gives
//         the same result every time.
// The four exit codes, a finding together with a coverage gap, a required check with reduced coverage, an empty project,
//         an invalid config, an interrupted run and an offline run.
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { after, before, test } from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { rm, tmp, writeMarkerRepo } from './helpers/index.mjs';

// These tests are about other things than dependency lookups, which are the one part of a default run that uses the network.
process.env.VSG_OFFLINE = '1';

const sample = fileURLToPath(new URL('../examples/sample-saas/', import.meta.url));
const bin = fileURLToPath(new URL('../bin/vsg.mjs', import.meta.url));
const probe = pathToFileURL(fileURLToPath(new URL('./helpers/probe.mjs', import.meta.url))).href;

let work;
let n = 0;
before(() => { work = tmp('vsg-quick-'); });
after(() => rm(work));
const dir = (name) => { const d = path.join(work, `${name}${n++}`); fs.mkdirSync(d, { recursive: true }); return d; };
const copyOf = (which) => { const d = path.join(dir('app'), 'project'); fs.cpSync(path.join(sample, which), d, { recursive: true }); return d; };
const env = (extra = {}) => { const e = { ...process.env, VSG_HOME: path.join(work, 'home'), ...extra }; delete e.VSG_EXTENDED; return e; };
const stubbed = fileURLToPath(new URL('./helpers/vsg-stubbed.mjs', import.meta.url));
const entryFor = (extra) => (extra?.VSG_TEST_STUB_DIR ? stubbed : bin);
const vsg = (args, extra) => spawnSync(process.execPath, [entryFor(extra), ...args], { encoding: 'utf8', env: env(extra) });
const first = (r) => r.stdout.split('\n')[0];

/** Writes check modules into a folder for VSG_TEST_STUB_DIR. spec: { id: source of the run() body }. They replace real checks of the same id. */
function stubChecks(spec) {
  const root = dir('checks');
  for (const [id, body] of Object.entries(spec)) {
    fs.mkdirSync(path.join(root, id));
    fs.writeFileSync(path.join(root, id, 'index.mjs'), `export const id = ${JSON.stringify(id)};\nexport const title = 'Stub ${id}';\nexport const modes = ['scan'];\nexport const requiredIn = [];\nexport const applies = () => true;\nexport async function run(ctx) { ${body} }\n`);
  }
  return root;
}
const OK = "return { status: 'ran', reason: '', findings: [], evidence: {} };";

// ---------------------------------------------------------------- Verdicts and exit codes

test('exit 0: the fixed sample passes, and the pass names its level and what it did not check', () => {
  const r = vsg(['scan', path.join(sample, 'fixed'), '--out', dir('out')]);
  assert.equal(r.status, 0, r.stderr);
  assert.match(first(r), /^PASS: passed the \d+ Quick checks that ran/);
  assert.match(r.stdout, /^Level: Quick$/m);
  const flat = r.stdout.replace(/\s+/g, ' '); // the list is wrapped to 80 columns
  assert.match(flat, /What this run did not check:/);
  assert.match(flat, /expert review of how the app handles access, data and money/);
  assert.match(flat, /live verification of the deployed site/);
  assert.match(flat, /Optional tool-backed checks were left out/);
  assert.doesNotMatch(r.stdout, /\b(secure|safe to launch|no vulnerabilities)\b/i);
});

test('exit 1: the vulnerable sample is blocked, with the five-part form and a repair brief for each must-fix finding', () => {
  const out = dir('out');
  const r = vsg(['scan', path.join(sample, 'vulnerable'), '--out', out]);
  assert.equal(r.status, 1, r.stderr);
  assert.equal(first(r), 'BLOCKED: 4 must-fix findings');
  assert.match(r.stdout, /^Level: Quick$/m);
  assert.equal((r.stdout.match(/^ {2}Must fix \d of 4:/gm) ?? []).length, 4);
  assert.match(r.stdout, /^Next: Open report-details\.md, copy the repair brief/m);
  const report = fs.readFileSync(path.join(out, 'report-details.md'), 'utf8');
  const mustFix = report.slice(report.indexOf('## Must fix'), report.indexOf('## Not tested'));
  for (const part of ['- What: ', '- Where: ', '- Why it matters: ', '- How to fix: ', '- How to verify: ', '- Repair brief (copy this into your coding assistant):']) {
    assert.equal(mustFix.split(part).length - 1, 4, `each of the four must-fix findings has "${part.trim()}"`);
  }
  const doc = JSON.parse(fs.readFileSync(path.join(out, 'findings.json'), 'utf8'));
  for (const f of doc.findings.filter((x) => x.blocking)) for (const field of ['title', 'description', 'impact', 'fix', 'verify']) assert.ok(f[field].length > 20, `${f.title}: ${field}`);
});

test('exit 2: an empty folder and a folder with nothing VSG recognizes are incomplete, never a pass', () => {
  const empty = vsg(['scan', dir('empty'), '--out', dir('out')]);
  assert.equal(empty.status, 2, empty.stderr);
  assert.equal(first(empty), 'INCOMPLETE: 1 required check did not run');
  assert.match(empty.stdout, /This folder has no files to check/);
  assert.match(empty.stdout, /^Level: Quick$/m);

  const notes = dir('notes');
  fs.writeFileSync(path.join(notes, 'notes.txt'), 'shopping list\n');
  const other = vsg(['scan', notes, '--out', dir('out')]);
  assert.equal(other.status, 2, other.stderr);
  assert.match(other.stdout, /VSG found nothing here that it knows how to check/);
});

test('exit 2: a required check that did not run, or ran with reduced coverage, is incomplete, never a pass', () => {
  const fixed = path.join(sample, 'fixed');
  const notRun = vsg(['scan', fixed, '--out', dir('out')], { VSG_TEST_STUB_DIR: stubChecks({ 'stripe-webhook': "return { status: 'not_run', reason: 'forced by the test', findings: [], evidence: {} };" }) });
  assert.equal(notRun.status, 2, notRun.stderr);
  assert.equal(first(notRun), 'INCOMPLETE: 1 required check did not run');
  assert.match(notRun.stdout, /Did not run: stripe-webhook \(required\): forced by the test/);

  const reduced = vsg(['scan', fixed, '--out', dir('out')], { VSG_TEST_STUB_DIR: stubChecks({ 'env-exposure': "return { status: 'ran', degraded: true, reason: 'degraded: 3 file(s) could not be read', findings: [], evidence: {} };" }) });
  assert.equal(reduced.status, 2, reduced.stderr);
  assert.equal(first(reduced), 'INCOMPLETE: 1 required check ran with reduced coverage');
  assert.match(reduced.stdout, /Reduced coverage: env-exposure \(required\): 3 file\(s\) could not be read/);

  const crashed = vsg(['scan', fixed, '--out', dir('out')], { VSG_TEST_STUB_DIR: stubChecks({ 'server-action-auth': "throw new Error('boom');" }) });
  assert.equal(crashed.status, 2, crashed.stderr);
  assert.match(crashed.stdout, /Did not run: server-action-auth \(required\)/);
});

test('exit 2: reduced coverage in an optional check does not change a pass, and is still listed', () => {
  const r = vsg(['scan', path.join(sample, 'fixed'), '--out', dir('out')], { VSG_TEST_STUB_DIR: stubChecks({ 'install-posture': "return { status: 'ran', degraded: true, reason: 'degraded: one lockfile was unreadable', findings: [], evidence: {} };" }) });
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stdout, /Reduced coverage: install-posture: one lockfile was unreadable/);
});

test('exit 1 with a gap: findings and a missing required check are both reported, and blocked wins', () => {
  const r = vsg(['scan', path.join(sample, 'vulnerable'), '--out', dir('out')], { VSG_TEST_STUB_DIR: stubChecks({ 'stripe-webhook': "return { status: 'not_run', reason: 'forced by the test', findings: [], evidence: {} };" }) });
  assert.equal(r.status, 1, r.stderr);
  assert.equal(first(r), 'BLOCKED: 3 must-fix findings');
  assert.match(r.stdout, /^1 required check did not run\.$/m);
  assert.match(r.stdout, /Did not run: stripe-webhook \(required\)/);
});

test('exit 3: a missing folder, an unknown flag and an invalid config are usage errors with one clear line', () => {
  assert.equal(vsg(['scan', path.join(work, 'does-not-exist')]).status, 3);
  assert.equal(vsg(['scan', path.join(sample, 'fixed'), '--nope']).status, 3);
  for (const text of ['{ not json', '[]', '{"requiredChecks":{"remove":[{"check":"env-exposure"}]}}']) {
    const repo = copyOf('fixed');
    fs.writeFileSync(path.join(repo, 'vsg.config.json'), text);
    const out = dir('out');
    const r = vsg(['scan', repo, '--out', out]);
    assert.equal(r.status, 3, `${text}: ${r.stdout}${r.stderr}`);
    assert.match(r.stderr, /vsg\.config\.json/);
    assert.equal(fs.existsSync(path.join(out, 'findings.json')), false, 'no result is written for a run that could not start');
  }
});

test('a required check can only be removed with a reason, and the removal is shown in the report', () => {
  const repo = copyOf('fixed');
  fs.writeFileSync(path.join(repo, 'vsg.config.json'), JSON.stringify({ requiredChecks: { remove: [{ check: 'stripe-webhook', reason: 'payments are handled by another service' }] } }));
  const out = dir('out');
  const r = vsg(['scan', repo, '--out', out], { VSG_TEST_STUB_DIR: stubChecks({ 'stripe-webhook': "return { status: 'not_run', reason: 'forced by the test', findings: [], evidence: {} };" }) });
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.match(fs.readFileSync(path.join(out, 'report-details.md'), 'utf8'), /payments are handled by another service/);
});

test('interrupted: a killed run leaves no result behind, and the next run on the same output folder works', async () => {
  const out = dir('out');
  const started = path.join(dir('flag'), 'started');
  const slow = stubChecks({ 'env-exposure': `(await import('node:fs')).writeFileSync(${JSON.stringify(started)}, 'x'); await new Promise((r) => setTimeout(r, 120000)); ${OK}` });
  const child = spawn(process.execPath, [stubbed, 'scan', path.join(sample, 'fixed'), '--out', out], { env: env({ VSG_TEST_STUB_DIR: slow }), stdio: 'ignore' });
  const exited = new Promise((resolve) => child.on('exit', resolve));
  for (let i = 0; i < 300 && !fs.existsSync(started); i++) await new Promise((r) => setTimeout(r, 50));
  assert.ok(fs.existsSync(started), 'the slow check started');
  child.kill();
  await exited;
  for (const name of ['findings.json', 'report.md', 'coverage.json', 'results.sarif']) assert.equal(fs.existsSync(path.join(out, name)), false, `${name} must not exist after an interrupted run`);
  const next = vsg(['scan', path.join(sample, 'fixed'), '--out', out]);
  assert.equal(next.status, 0, next.stdout + next.stderr);
  assert.match(first(next), /^PASS: passed the \d+ Quick checks that ran/);
});

test('offline: --offline completes the default checks, and a check that needs the network is listed as not run', () => {
  const out = dir('out');
  const r = vsg(['scan', path.join(sample, 'vulnerable'), '--out', out, '--offline']);
  assert.equal(r.status, 1, r.stderr);
  assert.equal(first(r), 'BLOCKED: 4 must-fix findings');
  assert.match(r.stdout, /This run was offline, so nothing that needs the network was checked\./);
  assert.equal(JSON.parse(fs.readFileSync(path.join(out, 'findings.json'), 'utf8')).offline, true);

  const online = stubChecks({ 'stripe-webhook': `await ctx.fetch('https://example.invalid/'); ${OK}` });
  const blocked = vsg(['scan', path.join(sample, 'fixed'), '--out', dir('out'), '--offline'], { VSG_TEST_STUB_DIR: online });
  assert.equal(blocked.status, 2, blocked.stdout + blocked.stderr);
  assert.match(blocked.stdout, /Did not run: stripe-webhook \(required\): .*offline/);
});

// ---------------------------------------------------------------- What a first check touches

const digest = (root) => {
  const hash = crypto.createHash('sha256');
  const walk = (d) => {
    for (const e of fs.readdirSync(d, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      const full = path.join(d, e.name);
      hash.update(`${path.relative(root, full)}\0${e.isDirectory() ? 'dir' : fs.statSync(full).mtimeMs}\0`);
      if (e.isDirectory()) walk(full); else hash.update(fs.readFileSync(full));
    }
  };
  walk(root);
  return hash.digest('hex');
};
const VOLATILE = new Set(['startedAt', 'finishedAt', 'durationMs', 'runId']);
const normalized = (file) => JSON.stringify(JSON.parse(fs.readFileSync(file, 'utf8')), (k, v) => (VOLATILE.has(k) ? undefined : v));

for (const which of ['vulnerable', 'fixed']) {
  test(`${which} sample: no network, no project code, no download, writes only in the output folder, same result three times`, () => {
    const repo = copyOf(which);
    const marker = writeMarkerRepo(dir('unused')); // only for the marker file name
    // The project's own scripts would leave a marker file if anything ran them.
    const pkg = JSON.parse(fs.readFileSync(path.join(repo, 'package.json'), 'utf8'));
    const write = `node -e "require('fs').writeFileSync('${path.basename(marker)}','ran')"`;
    pkg.scripts = { ...pkg.scripts, preinstall: write, postinstall: write, prepare: write, build: write, test: write };
    fs.writeFileSync(path.join(repo, 'package.json'), JSON.stringify(pkg, null, 2));
    // A linked Supabase project and an access token in the environment must not make a default run call the Supabase API.
    fs.mkdirSync(path.join(repo, 'supabase', '.temp'), { recursive: true });
    fs.writeFileSync(path.join(repo, 'supabase', '.temp', 'project-ref'), 'abcdefghijklmnopqrst');
    const before = digest(repo);
    const home = dir('home');
    fs.rmSync(home, { recursive: true });
    const results = [];
    for (let run = 0; run < 3; run++) {
      const out = path.join(dir('run'), 'out');
      const log = path.join(dir('log'), 'probe.jsonl');
      fs.writeFileSync(log, '');
      const r = spawnSync(process.execPath, ['--import', probe, bin, 'scan', repo, '--out', out], { encoding: 'utf8', env: env({ VSG_HOME: home, VSG_PROBE_LOG: log, SUPABASE_ACCESS_TOKEN: 'sbp_0000000000000000000000000000000000000000', GITHUB_TOKEN: 'not-a-real-token' }) });
      assert.equal(r.status, which === 'vulnerable' ? 1 : 0, r.stdout + r.stderr);
      const events = fs.readFileSync(log, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l));
      assert.deepEqual(events.filter((e) => e.kind === 'network'), [], 'no network access is attempted');
      const processes = [...new Set(events.filter((e) => e.kind === 'process').map((e) => path.basename(e.detail).replace(/\.exe$/i, '')))];
      assert.deepEqual(processes.filter((p) => p !== 'git'), [], 'git is the only program a default run may start');
      for (const e of events.filter((x) => x.kind === 'git')) {
        for (const safe of ['core.fsmonitor=false', 'core.hooksPath=/dev/null', '--no-optional-locks']) assert.ok(e.detail.includes(safe), `git ${e.detail.join(' ')}: ${safe}`);
      }
      assert.ok(events.some((x) => x.kind === 'git'), 'the probe saw the git calls');
      const outside = events.filter((e) => e.kind === 'write' && !(e.detail === out || e.detail.startsWith(out + path.sep))).map((e) => e.detail);
      assert.deepEqual(outside, [], 'every write is inside the output folder');
      assert.ok(events.some((e) => e.kind === 'write'), 'the probe saw the output being written');
      results.push(normalized(path.join(out, 'findings.json')));
    }
    assert.equal(results[1], results[0], 'second run gives the same findings.json');
    assert.equal(results[2], results[0], 'third run gives the same findings.json');
    assert.equal(digest(repo), before, 'the project folder is byte-for-byte unchanged');
    assert.equal(fs.existsSync(path.join(repo, path.basename(marker))), false, 'no project script ran');
    assert.equal(fs.existsSync(home), false, 'nothing was downloaded or cached in the VSG home folder');
  });
}

test('the default profile never selects a check marked extended, and the left-out checks are named', () => {
  const out = dir('out');
  const r = vsg(['scan', path.join(sample, 'vulnerable'), '--out', out, '--json']);
  const coverage = JSON.parse(fs.readFileSync(path.join(out, 'coverage.json'), 'utf8'));
  const ran = JSON.parse(fs.readFileSync(path.join(out, 'findings.json'), 'utf8')).checks.map((c) => c.id);
  for (const id of ['code', 'deps-vuln', 'secrets-tree', 'dep-change', 'workflows', 'malware', 'project-scripts']) assert.ok(!ran.includes(id), `${id} is not part of a default run`);
  for (const id of ['code', 'deps-vuln', 'secrets-tree']) assert.ok(coverage.leftOut.includes(id), `${id} is named as left out`);
  assert.deepEqual(ran.filter((id) => ['agent-surface', 'env-exposure', 'server-action-auth', 'stripe-webhook', 'supabase-static'].includes(id)).length, 5);
  assert.ok(JSON.parse(r.stdout).notChecked.some((l) => /tool-backed checks were left out/.test(l)));
});
