// What a result puts in front of the builder: one finding per problem, package holes blocking only when the app loads them, the
// strongest evidence first, and a short terminal summary. All package names and projects are invented.
import assert from 'node:assert/strict';
import path from 'node:path';
import { after, before, test } from 'node:test';
import { comesIn, satisfies } from '../src/checks/_lib/reach.mjs';
import { printResult } from '../src/cli/run-common.mjs';
import { bareTitle, notCheckedLines, shortReason, updateWhenYouCan } from '../src/core/report.mjs';
import { runSetup } from '../src/cli/setup.mjs';
import { applyAcceptances } from '../src/core/accept.mjs';
import { dedupe, makeFinding } from '../src/core/findings.mjs';
import { applyPolicy, countsOf, evidenceStrength, fixFirstOrder, headline, headlineDetails, settingsLines } from '../src/core/gate.mjs';
import { rm, tmp } from './helpers/index.mjs';
import { advisory, osvStub, runDeps, writeTree } from './helpers/osv-stub.mjs';

const critical = (name, fixed) => advisory(`GHSA-test-${name}`, name, { fixed, database_specific: { severity: 'CRITICAL' } });
const HOLES = ['lantern-core', 'pebble-mock', 'spare-parser', 'harbor-glob', 'thistle-yaml', 'copper-cli'];
const DB = {
  packages: Object.fromEntries(HOLES.map((n) => [`npm:${n}@1.0.0`, [`GHSA-test-${n}`]])),
  vulns: Object.fromEntries(HOLES.map((n) => [`GHSA-test-${n}`, critical(n, n === 'thistle-yaml' ? '2.0.0' : '1.4.0')])),
};

let stub;
let work;
let n = 0;
const oldHome = process.env.VSG_HOME;
before(async () => { stub = await osvStub(DB); work = tmp('vsg-signal-'); process.env.VSG_HOME = path.join(work, 'home'); });
after(async () => { await stub.close(); rm(work); if (oldHome === undefined) delete process.env.VSG_HOME; else process.env.VSG_HOME = oldHome; });

const entry = (version, extra = {}) => ({ version, resolved: `https://registry.npmjs.org/x/-/x-${version}.tgz`, ...extra });
/** A package-lock v3: `root` is the project's package.json, `packages` maps a name to its lock entry. */
const lockOf = (root, packages) => ({ name: root.name, lockfileVersion: 3, packages: { '': root, ...Object.fromEntries(Object.entries(packages).map(([k, v]) => [`node_modules/${k}`, v])) } });

async function project(files) {
  const repo = path.join(work, `p${n++}`);
  writeTree(repo, files);
  const r = await runDeps(repo, `${repo}-out`, { stub });
  return { ...r, repo, of: (name) => r.mine.find((f) => f.location.package === name) };
}

const app = () => {
  const root = {
    name: 'shop', version: '1.0.0',
    dependencies: { 'lantern-web': '^1.0.0', 'harbor-tool': '^1.0.0', 'spare-kit': '^1.0.0' },
    devDependencies: { 'pebble-mock': '1.0.0' },
  };
  return {
    'package.json': root,
    'package-lock.json': lockOf(root, {
      'lantern-web': entry('1.0.0', { dependencies: { 'lantern-core': '^1.0.0' } }),
      'lantern-core': entry('1.0.0'),
      'harbor-tool': entry('1.0.0', { dependencies: { 'harbor-glob': '^1.0.0' } }),
      'harbor-glob': entry('1.0.0'),
      'spare-kit': entry('1.0.0', { dependencies: { 'spare-parser': '^1.0.0' } }),
      'spare-parser': entry('1.0.0'),
      'pebble-mock': entry('1.0.0', { dev: true }),
    }),
    'src/server.js': "import { serve } from 'lantern-web';\nserve();\n",
    'test/glob.test.js': "import { match } from 'harbor-tool';\n",
  };
};

test('a hole blocks only when the app loads the package; the rest say how they get in', async () => {
  const r = await project(app());
  assert.equal(r.verdict, 'BLOCKED');
  const seen = Object.fromEntries(r.mine.map((f) => [f.location.package, [f.reach, f.blocking]]));
  assert.deepEqual(seen, {
    'lantern-core': ['loaded', true], 'harbor-glob': ['not-imported', false], 'spare-parser': ['not-imported', false], 'pebble-mock': ['dev-only', false],
  });
  assert.equal(comesIn(r.of('harbor-glob')), 'Comes in through harbor-tool, which your app uses only in tests.');
  assert.equal(comesIn(r.of('spare-parser')), 'Comes in through spare-kit, which your app does not import.');
  assert.equal(comesIn(r.of('pebble-mock')), 'It can affect your own computer and build, not your visitors. You installed it yourself, only for development.');
  assert.ok(r.mine.every((f) => f.fix), 'every hole keeps its fix, blocking or not');
});

test('a start command, a setting that names a package, and a peer dependency all count as loaded', async () => {
  const files = app();
  files['package.json'] = { ...files['package.json'], scripts: { start: 'harbor-tool serve' } };
  files['src/plugins.js'] = "export const plugins = ['spare-kit/preset'];\n";
  const r = await project(files);
  assert.equal(r.of('harbor-glob').reach, 'loaded');
  assert.equal(r.of('spare-parser').reach, 'loaded');
});

test('a development package that app code imports is not written off', async () => {
  const files = app();
  files['src/client.js'] = "import fake from 'pebble-mock';\n";
  const r = await project(files);
  assert.equal(r.of('pebble-mock').reach, 'unknown');
  assert.equal(r.of('pebble-mock').blocking, true);
});

test('a High hole blocks only once it is confirmed reachable', () => {
  const high = (extra) => applyPolicy([{ ...makeFinding({ category: 'dependency-vuln', severity: 'high', title: 't', fix: 'Upgrade.', location: { package: 'a', version: '1.0.0', ecosystem: 'npm' }, ...extra }, 'deps-advisories'), ...(extra.reach ? { reach: extra.reach } : {}) }])[0];
  assert.equal(high({}).blocking, false);
  assert.equal(high({ reachConfirmed: true }).blocking, true);
  assert.equal(high({ exploited: { kev: true } }).blocking, true);
  // a hole attackers use does not block where only test or build tooling brings the package in
  assert.equal(high({ exploited: { kev: true }, devOnly: true }).blocking, false);
  for (const reach of ['loaded', 'unknown', 'not-imported']) assert.equal(high({ severity: 'low', exploited: { kev: true }, reach }).blocking, true, reach);
  assert.equal(high({ severity: 'critical', exploited: { kev: true }, reach: 'dev-only' }).blocking, false);
  const onFinding = (extra) => applyPolicy([{ ...high(extra), ...extra, blocking: false }])[0].blocking;
  assert.equal(onFinding({ exploited: { kev: true }, reach: 'dev-only', reachHow: 'unmarked' }), true, 'a requirements file cannot tell');
  const bad = applyPolicy([{ ...makeFinding({ category: 'malicious-package', severity: 'critical', title: 't', fix: 'Remove.', devOnly: true, location: { package: 'a', version: '1.0.0', ecosystem: 'npm' } }, 'deps-advisories'), reach: 'dev-only' }])[0];
  assert.equal(bad.blocking, true, 'malicious packages block wherever they sit');
});

test('advice fits an existing override, a parent that forbids the fixed version, and a major jump', async () => {
  const root = { name: 'shop', version: '1.0.0', dependencies: { 'lantern-web': '^1.0.0', 'harbor-tool': '^1.0.0', 'copper-kit': '1.0.0' }, overrides: { 'lantern-core': '1.0.0' } };
  const r = await project({
    'package.json': root,
    'package-lock.json': lockOf(root, {
      'lantern-web': entry('1.0.0', { dependencies: { 'lantern-core': '^1.0.0' } }),
      'lantern-core': entry('1.0.0'),
      'harbor-tool': entry('1.0.0', { dependencies: { 'harbor-glob': '~1.0.0' } }),
      'harbor-glob': entry('1.0.0'),
      'copper-kit': entry('1.0.0', { dependencies: { 'thistle-yaml': '^1.0.0' } }),
      'thistle-yaml': entry('1.0.0'),
    }),
  });
  assert.match(r.of('lantern-core').fix, /^package\.json already has an entry under "overrides" that sets lantern-core to "1\.0\.0"\. Change that entry to 1\.4\.0 or later/);
  assert.match(r.of('harbor-glob').fix, /^harbor-tool asks for harbor-glob "~1\.0\.0", which does not allow 1\.4\.0, so updating harbor-glob alone will not work\./);
  assert.match(r.of('thistle-yaml').fix, /This is a major-version jump \(1\.x to 2\.x\)/);
});

test('version ranges: only what VSG can read gets an answer', () => {
  for (const [v, range, expected] of [
    ['1.4.0', '^1.0.0', true], ['2.0.0', '^1.0.0', false], ['1.4.0', '~1.0.0', false], ['0.3.0', '^0.2.1', false], ['1.4.0', '>=1 <1.4.0', false],
    ['1.4.0', '1.x || 3.x', true], ['1.4.0', '1.0.0 - 1.5.0', true], ['1.4.0', '1.3.0', false], ['1.4.0', '*', true], ['1.4.0', 'workspace:*', null],
  ]) assert.equal(satisfies(v, range), expected, `${v} in ${range}`);
});

const twin = (check, extra = {}) => makeFinding({
  category: 'dependency-vuln', severity: 'critical', title: `${check} title`, key: `${check}-key`, fix: `${check} fix`,
  location: { file: 'package-lock.json', package: 'lantern-core', version: '1.0.0', ecosystem: 'npm' }, ...extra,
}, check);

test('the two dependency checks give one finding with one fix, and either id can accept it', () => {
  const [a, b] = [twin('deps-advisories', { fixedVersion: '1.4.0' }), twin('deps-vuln', { fixedVersion: '1.5.0', exploited: { kev: true } })];
  for (const order of [[a, b], [b, a]]) {
    const out = dedupe(structuredClone(order));
    assert.equal(out.length, 1);
    assert.equal(out[0].fingerprint, a.fingerprint);
    assert.equal(out[0].fix, 'deps-advisories fix');
    assert.equal(out[0].fixedVersion, '1.5.0');
    assert.equal(out[0].exploited.kev, true);
    assert.deepEqual(out[0].alsoFingerprints, [b.fingerprint]);
    applyAcceptances(out, { valid: [{ fingerprint: b.fingerprint, approvedBy: 'Sam Okafor' }] });
    assert.equal(out[0].status, 'accepted');
  }
});

const found = (extra) => ({ check: 'secret-keys', category: 'secret', severity: 'high', confidence: 'high', evidenceType: 'fast-check', exploited: { kev: false }, ...extra });

test('fix first: the worst rating, and within it proven by a test, then found directly, then cited, then patterns', () => {
  const list = [
    found({ check: 'code', category: 'code', severity: 'critical' }),
    found({ check: 'agent-review', category: 'agent-finding', evidenceType: 'assistant-review', severity: 'critical' }),
    found({}),
    found({ check: 'agent-review', category: 'agent-finding', evidenceType: 'assistant-review', review: { reproduction: 'reproduced' } }),
  ];
  assert.deepEqual(list.sort(fixFirstOrder).map((f) => [f.severity, evidenceStrength(f)]), [['critical', 2], ['critical', 3], ['high', 0], ['high', 1]]);
});

const waiting = { id: 'agent-review', status: 'not_run', required: true, code: 'awaiting-review', reason: 'Waiting for the expert review: have your coding assistant follow out/agent/brief.md and write out/agent/findings.json, then run vsg report' };

function printed(result) {
  const lines = [];
  printResult(result.mode ?? 'scan', { coverage: [], outputs: { report: 'out/report.md', findings: 'none', dir: 'out' }, counts: countsOf(result.findings ?? []), findings: [], ...result }, {}, { stdout: (l) => lines.push(l), env: {} });
  return lines;
}

test('a Deep run that waits for the review shows no final verdict and ends with one thing to ask', () => {
  const lines = printed({ mode: 'deep', verdict: 'INCOMPLETE', coverage: [waiting] });
  assert.equal(lines[0], 'NOT FINISHED: the expert review is still waiting for your assistant');
  const next = lines.join('\n').split('\n').filter((l) => l.startsWith('Next:'));
  assert.equal(next.length, 1);
  // the one command leads, and the review by hand stays as the way round it
  assert.match(next[0], /^Next: Run vsg review/);
  assert.match(lines.join(' ').replace(/\s+/g, ' '), /By hand instead: ask your assistant to follow/);
  assert.equal(lines.filter((l) => /coding assistant follow/.test(l)).length, 0);
  assert.match(headline('BLOCKED', { blocking: 2 }, [waiting], 'deep'), /^NOT FINISHED: the expert review is still waiting for your assistant$/);
  assert.deepEqual(headlineDetails('BLOCKED', { blocking: 2 }, [waiting], 'deep'), ['So far: 2 must-fix findings.']);
});

test('terminal summary: what to fix first, what can wait, and no more than one screen', () => {
  const make = (check, extra) => makeFinding({ title: 'x', location: {}, ...extra }, check);
  const findings = applyPolicy([
    ...Array.from({ length: 7 }, (_, i) => make('secrets-tree', { category: 'secret', severity: 'critical', confidence: 'high', key: `k${i}`, title: `Secret number ${i}`, impact: 'Anyone who finds this key can use it as if they were you, and you may pay for what they do with it.', location: { file: `src/k${i}.js`, line: 1 }, fix: 'Revoke the key and remove it from the file. '.repeat(8) })),
    ...Array.from({ length: 30 }, (_, i) => make('deps-advisories', { category: 'dependency-vuln', severity: 'high', confidence: 'high', key: `d${i}`, title: `pkg-${i} has a hole`, location: { package: `pkg-${i}`, version: '1.0.0', ecosystem: 'npm' }, devOnly: true })),
    ...Array.from({ length: 12 }, (_, i) => make('route-auth', { category: 'code', severity: 'medium', confidence: 'low', unverified: true, key: `u${i}`, title: `Could not verify: route ${i}`, location: { file: `app/r${i}.ts` } })),
  ]);
  const coverage = [{ id: 'route-auth', status: 'ran', required: true, reason: 'degraded: could not read or parse build/a.mjs, build/b.mjs', degraded: true, unread: ['build/a.mjs', 'build/b.mjs'] }, { id: 'nosql-where', status: 'ran', required: true, reason: 'degraded: could not read or parse build/a.mjs, build/b.mjs', degraded: true, unread: ['build/a.mjs', 'build/b.mjs'] }];
  const lines = printed({ verdict: 'BLOCKED', findings, coverage, detection: { unreadFiles: ['build/a.mjs', 'build/b.mjs'], notLookedAt: [] }, leftOut: ['code'] });
  const text = lines.join('\n');
  assert.ok(text.split('\n').length <= 46, `${text.split('\n').length} lines\n${text}`);
  assert.deepEqual(lines.slice(0, 2), ['BLOCKED: 7 must-fix findings', '2 required checks ran with reduced coverage.']);
  assert.ok(text.indexOf('What to do first:') < text.indexOf('Update when you can (30 packages'));
  assert.equal(lines.filter((l) => /^ {2}Must fix \d of 7:/.test(l)).length, 7, 'no Critical is left out');
  assert.match(text, /^Could not verify \(12\):$[\s\S]*?^ {2}And 10 more in the report\./m);
  // each group has its own heading at the left edge
  for (const heading of ['What to do first:', 'Update when you can (', 'Could not verify (', 'Files VSG could not read (', 'Checks that did not fully run']) assert.ok(lines.some((l) => l.startsWith(heading)), heading);
  assert.doesNotMatch(text, /Could not verify: Could not verify/);
  assert.equal(text.match(/build\/a\.mjs/g).length, 1, 'an unread file is named once');
  assert.match(text, /^Checks that did not fully run \(2 checks, 2 required\), because of those files:\n {2}route-auth, nosql-where\./m);
  assert.match(lines.at(-2), /^Next: |repair brief|--compare/);
  assert.equal(lines.at(-1), 'Report: out/report.md');
});

test('a reason keeps what it says besides the unread files', () => {
  assert.equal(shortReason('degraded: could not parse src/x.ts, big/a.mjs', ['big/a.mjs']), 'could not parse src/x.ts, the files named under "Files VSG could not read"');
});

test('generated files the builder declares are named in every result as the builder\'s own statement', () => {
  const [line] = settingsLines({ generatedFiles: ['build/runtime/'] }, []);
  assert.match(line, /says these files are generated by a tool: build\/runtime\/\. That is your own statement\. VSG did not check it/);
});

test('after setup, the left-out note asks only for --extended', () => {
  const note = (toolsReady) => notCheckedLines({ mode: 'scan', leftOut: ['code'], toolsReady }).find((l) => l.startsWith('Optional'));
  assert.match(note(true), /The tools are installed: add --extended to run them\./);
  assert.doesNotMatch(note(true), /vsg setup/);
  assert.match(note(false), /run vsg setup, then add --extended/);
});

test('a tool\'s saved copy of package.json is not a project without a lockfile', async () => {
  const files = app();
  files['.keeper/history/2030-01-01/package.json'] = { name: 'shop', version: '0.9.0', dependencies: { 'lantern-web': '^0.9.0' } };
  files['extra/package.json'] = { name: 'extra', version: '1.0.0', dependencies: { 'lantern-web': '^1.0.0' } };
  const r = await project(files);
  const unlocked = r.mine.filter((f) => f.unverified).map((f) => f.location.file);
  assert.deepEqual(unlocked, ['extra/package.json']);
});

test('setup says how much it will fetch before it fetches', async () => {
  const registryDir = path.join(work, 'registry');
  writeTree(registryDir, { 'boxed.json': { name: 'boxed', version: '1', license: 'MIT', homepage: 'https://example.test', releaseUrl: 'https://example.test', image: `boxed@sha256:${'a'.repeat(64)}`, imageMB: 2400 } });
  const order = [];
  await runSetup({ flags: {}, positionals: [] }, { registryDir, stdout: () => {}, stderr: (l) => order.push(l) }, { processRunner: async () => { order.push('pull'); return { status: 'ran', exitCode: 0 }; } });
  assert.match(order[0], /about 2\.4 GB of disk/);
  assert.equal(order.at(-1), 'pull');
});

test('a development package stays dev-only when app code only names it or some files cannot be read; a real import counts', async () => {
  const files = app();
  files['src/plan.js'] = "export const tools = ['pebble-mock'];\nexport const template = `import { mock } from 'pebble-mock';`;\n";
  files['build/bundle.mjs'] = `export const a = 1;\n${'// x\n'.repeat(300_000)}`;
  assert.equal((await project(files)).of('pebble-mock').reach, 'dev-only');
  files['src/plan.js'] = "import { mock } from 'pebble-mock';\nmock();\n";
  assert.equal((await project(files)).of('pebble-mock').reach, 'unknown');
});

test('a Critical hole for development does not block, is listed first and says whom it can affect', () => {
  const dep = (name, severity, reach) => ({ category: 'dependency-vuln', severity, reach, blocking: false, status: 'open', unverified: false, exploited: { kev: false }, location: { package: name, version: '1.0.0' } });
  const listed = updateWhenYouCan([dep('aaa', 'high', 'loaded'), dep('zzz', 'critical', 'dev-only'), dep('bbb', 'critical', 'not-imported')]);
  assert.deepEqual(listed.map((f) => f.location.package), ['zzz', 'bbb', 'aaa']);
  assert.match(comesIn(listed[0]), /^It can affect your own computer and build, not your visitors\. /);
  assert.doesNotMatch(comesIn(listed[1]), /your own computer/);
  assert.equal(bareTitle({ unverified: true, title: 'Could not verify: who can read it' }), 'Who can read it');
  assert.equal(bareTitle({ unverified: true, title: 'Could not verify: app/page.tsx puts a value in' }), 'app/page.tsx puts a value in', 'a path keeps its spelling');
});

test('a hole attackers use in a test runner\'s package does not block, and says why in its first line', async () => {
  const root = { name: 'shop', version: '1.0.0', dependencies: { 'lantern-web': '^1.0.0' }, devDependencies: { 'vitest-pebble': '1.0.0' } };
  const r = await project({
    'package.json': root,
    'package-lock.json': lockOf(root, { 'lantern-web': entry('1.0.0'), 'vitest-pebble': entry('1.0.0', { dev: true, dependencies: { 'pebble-mock': '^1.0.0' } }), 'pebble-mock': entry('1.0.0', { dev: true }) }),
    'src/server.js': "import { serve } from 'lantern-web';\nserve();\n",
  });
  const f = r.of('pebble-mock');
  const attacked = applyPolicy([{ ...f, exploited: { kev: true, epss: null } }])[0];
  assert.equal(attacked.blocking, false);
  assert.equal(f.blocking, false);
  assert.match(f.fix, /^Only your test runner uses it, not the running app\. /);
});
