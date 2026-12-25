// What a retest may say about a package finding, what counts as looked up, and what a failed lookup says. Real runs through the
// pipeline against a local stand-in. All names and advisories are invented.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { after, before, test } from 'node:test';
import { cvss4Estimate, severityOfRecord } from '../src/checks/deps-advisories/advisories.mjs';
import { rm, tmp } from './helpers/index.mjs';
import { advisory, osvStub, runDeps, writeTree } from './helpers/osv-stub.mjs';

const VULNERABLE = ['1.0.0', '1.0.2'];
const critical = (name, ecosystem) => advisory(`GHSA-test-${name}`, name, { ecosystem, fixed: '1.0.5', database_specific: { severity: 'CRITICAL' } });
const DB = { packages: {}, vulns: {} };
for (const [name, ecosystem] of [['quill-router', 'npm'], ['amber-http', 'PyPI']]) {
  DB.vulns[`GHSA-test-${name}`] = critical(name, ecosystem);
  for (const v of VULNERABLE) DB.packages[`${ecosystem}:${name}@${v}`] = [`GHSA-test-${name}`];
}

const oldHome = process.env.VSG_HOME;
let stub;
let work;
let home;
let n = 0;
before(async () => { stub = await osvStub(DB); work = tmp(); home = tmp(); process.env.VSG_HOME = home; });
after(async () => { await stub.close(); rm(work); rm(home); if (oldHome === undefined) delete process.env.VSG_HOME; else process.env.VSG_HOME = oldHome; });

function write(repo, files) {
  fs.rmSync(repo, { recursive: true, force: true });
  for (const [rel, content] of Object.entries(files)) {
    if (Buffer.isBuffer(content)) { writeTree(repo, { [rel]: '' }); fs.writeFileSync(path.join(repo, rel), content); } else writeTree(repo, { [rel]: content });
  }
}
const scan = async (files, flags = {}, name = `s${++n}`) => {
  const repo = path.join(work, name);
  write(repo, files);
  return runDeps(repo, path.join(work, `${name}-out${++n}`), { stub, flags });
};
/** Runs before, changes the same folder, runs again with --compare. Returns the states said about the earlier package finding. */
async function retest(beforeFiles, afterFiles) {
  const name = `r${++n}`;
  const repo = path.join(work, name);
  write(repo, beforeFiles);
  const out = path.join(work, `${name}-a`);
  const first = await runDeps(repo, out, { stub });
  assert.equal(first.mine.filter((f) => f.blocking).length, 1, first.check.reason);
  write(repo, afterFiles);
  const second = await runDeps(repo, path.join(work, `${name}-b`), { stub, flags: { compare: path.join(out, 'findings.json') } });
  const about = second.comparison.items.filter((i) => i.previous?.title.includes('@1.0.0'));
  return { states: about.map((i) => i.state), reason: about[0]?.reason ?? '', verdict: second.verdict };
}

const reg = (name, v) => ({ version: v, resolved: `https://registry.npmjs.org/${name}/-/x-${v}.tgz` });
const npm = (dep, entry, extra = {}) => ({
  'package.json': { dependencies: { 'quill-router': dep } },
  'package-lock.json': { lockfileVersion: 3, packages: { '': { dependencies: { 'quill-router': dep } }, 'node_modules/quill-router': entry } },
  ...extra,
});
const NPM_BEFORE = npm('^1.0.0', reg('quill-router', '1.0.0'));
const req = (text, more = {}) => ({ 'requirements.txt': text, ...more });
const PY_BEFORE = req('amber-http==1.0.0\nstone-orm==2.0.0\n');

test('a real upgrade is fixed (npm and requirements)', async () => {
  assert.deepEqual((await retest(NPM_BEFORE, npm('^1.0.5', reg('quill-router', '1.0.5')))).states, ['fixed']);
  assert.deepEqual((await retest(PY_BEFORE, req('amber-http==1.0.5\nstone-orm==2.0.0\n'))).states, ['fixed']);
});

test('an upgrade to another vulnerable version is still present', async () => {
  assert.deepEqual((await retest(NPM_BEFORE, npm('^1.0.0', reg('quill-router', '1.0.2')))).states, ['still_present']);
});

const HIDDEN = {
  'a mirror registry': npm('^1.0.0', { version: '1.0.0', resolved: 'https://registry.npmmirror.com/quill-router/-/x.tgz' }, { '.npmrc': 'registry=https://registry.npmmirror.com/\n' }),
  'a git fork': npm('github:o/quill-router#v1.0.0', { version: '1.0.0', resolved: 'git+ssh://git@github.com/o/quill-router.git#abc' }),
  'a vendored copy': { 'package.json': { dependencies: { 'quill-router': 'file:vendor/quill-router' } }, 'vendor/quill-router/package.json': { name: 'quill-router', version: '1.0.0' },
    'package-lock.json': { lockfileVersion: 3, packages: { '': { dependencies: { 'quill-router': 'file:vendor/quill-router' } }, 'node_modules/quill-router': { resolved: 'vendor/quill-router', link: true }, 'vendor/quill-router': { version: '1.0.0' } } } },
  'removed from the lockfile only': { 'package.json': { dependencies: { 'quill-router': '^1.0.0' } }, 'package-lock.json': { lockfileVersion: 3, packages: { '': {} } } },
};
for (const [title, files] of Object.entries(HIDDEN)) {
  test(`moved out of sight is not fixed: ${title}`, async () => {
    const r = await retest(NPM_BEFORE, files);
    assert.deepEqual(r.states, ['cannot_verify'], r.reason);
  });
}

test('a package that is gone entirely is not called fixed', async () => {
  const r = await retest(NPM_BEFORE, { 'package.json': { dependencies: {} }, 'package-lock.json': { lockfileVersion: 3, packages: { '': {} } } });
  assert.deepEqual(r.states, ['cannot_verify'], r.reason);
});

const PY_MOVES = {
  'the pin moved into an included file': [req('-r base.txt\nstone-orm==2.0.0\n', { 'base.txt': 'amber-http==1.0.0\n' }), 'still_present'],
  'the file moved into a requirements folder': [{ 'requirements/prod.txt': 'amber-http==1.0.0\nstone-orm==2.0.0\n' }, 'still_present'],
  'the file saved again as UTF-16': [req(Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from('amber-http==1.0.0\r\nstone-orm==2.0.0\r\n', 'utf16le')])), 'still_present'],
  'an extra index added': [req('--extra-index-url https://wheels.mirror.example/simple\namber-http==1.0.0\nstone-orm==2.0.0\n'), 'cannot_verify'],
  'the pin replaced by a git address': [req('amber-http @ git+https://git.example/amber.git@v1.0.0\nstone-orm==2.0.0\n'), 'cannot_verify'],
  'the pin loosened': [req('amber-http>=1.0.0\nstone-orm==2.0.0\n'), 'cannot_verify'],
  'another lockfile VSG does not read appeared and the pin was upgraded': [req('amber-http==1.0.5\n', { 'worker/Pipfile.lock': '{}' }), 'cannot_verify'],
};
for (const [title, [files, state]] of Object.entries(PY_MOVES)) {
  test(`retest after ${title}: ${state}`, async () => {
    const r = await retest(PY_BEFORE, files);
    assert.deepEqual(r.states, [state], r.reason);
  });
}

// ---- what counts as looked up ----
const mirrored = { version: '1.0.0', resolved: 'https://registry.npmmirror.com/x.tgz' };
const lockOf = (packages) => ({ 'package.json': { name: 'probe' }, 'package-lock.json': { lockfileVersion: 3, packages: { '': {}, ...packages } } });

test('every package from a mirror is not a pass: unverified subjects, degraded, INCOMPLETE', async () => {
  const r = await scan(lockOf({ 'node_modules/quill-a': mirrored, 'node_modules/quill-b': mirrored }));
  assert.equal(r.verdict, 'INCOMPLETE');
  assert.match(r.check.reason, /^degraded: most packages in package-lock\.json were not looked up/);
  assert.deepEqual(r.check.subjects.map((s) => `${s.id} ${s.state}`), ['lockfile:package-lock.json unverified', 'package:npm/quill-a unverified', 'package:npm/quill-b unverified']);
  assert.match(r.mine[0].title, /2 packages were not looked up/);
});

test('a few private packages among many public ones do not make the run incomplete, and the lockfile is not called safe', async () => {
  const r = await scan(lockOf({ 'node_modules/quill-a': mirrored, 'node_modules/quill-b': reg('quill-b', '1.0.0'), 'node_modules/quill-c': reg('quill-c', '1.0.0') }));
  assert.equal(r.verdict, 'PASS', r.check.reason);
  assert.equal(r.check.subjects.find((s) => s.id === 'lockfile:package-lock.json').state, 'unverified');
});

test('a requirements file in UTF-16, with or without a mark, is read', async () => {
  for (const mark of [[0xff, 0xfe], []]) {
    const r = await scan(req(Buffer.concat([Buffer.from(mark), Buffer.from('amber-http==1.0.0\r\n', 'utf16le')])));
    assert.equal(r.verdict, 'BLOCKED', r.check.reason);
  }
});

test('a lockfile that is not text is degraded and INCOMPLETE', async () => {
  const r = await scan(req(Buffer.from([0, 1, 2, 0, 0, 5, 0, 9])));
  assert.equal(r.verdict, 'INCOMPLETE', r.check.reason);
  assert.match(r.mine[0].description, /not text VSG can read/);
});

test('pins reached through -r and -c are looked up', async () => {
  const r = await scan(req('-r deps/base.txt\n', { 'deps/base.txt': 'amber-http==1.0.0\n' }));
  assert.equal(r.verdict, 'BLOCKED', r.check.reason);
  const c = await scan(req('-c constraints.txt\namber-http\n', { 'constraints.txt': 'amber-http==1.0.0\n' }));
  assert.ok(c.mine.some((f) => f.blocking), c.check.reason);
});

test('lockfiles of other ecosystems are named as found, not read', async () => {
  for (const name of ['Pipfile.lock', 'composer.lock', 'Gemfile.lock', 'go.sum', 'Cargo.lock', 'deno.lock']) {
    const r = await scan({ [name]: '{}' });
    assert.equal(r.check.status, 'ran', `${name}: ${r.check.reason}`);
    assert.equal(r.check.reason, `found, not read: ${name}`);
    assert.deepEqual(r.mine.map((f) => [f.title, f.unverified]), [[`Could not verify: ${name} was found, not read`, true]]);
  }
});

test('a dependency the lockfile does not record is not a pass', async () => {
  const r = await scan({ ...lockOf({ 'node_modules/quill-b': reg('quill-b', '1.0.0') }), 'package.json': { dependencies: { 'quill-new': '^1.0.0', 'quill-b': '1.0.0' } } });
  assert.equal(r.verdict, 'INCOMPLETE', r.check.reason);
  assert.match(r.mine[0].description, /quill-new/);
});

// ---- severity ----
test('a CVSS 4.0 vector rates the advisory when nothing else does', () => {
  const v4 = (tail) => ({ severity: [{ type: 'CVSS_V4', score: `CVSS:4.0/${tail}` }] });
  const worst = 'AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N';
  assert.equal(severityOfRecord(v4(worst)), 'critical');
  assert.equal(severityOfRecord(v4('AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N')), 'high');
  assert.equal(severityOfRecord(v4('AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N')), 'medium');
  assert.equal(severityOfRecord(v4('AV:L/AC:H/AT:P/PR:H/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N')), 'low');
  assert.equal(severityOfRecord({ ...v4(worst), database_specific: { severity: 'MODERATE' } }), 'medium', 'the database label is exact, so it wins');
  assert.equal(cvss4Estimate('CVSS:4.0/AV:N'), null);
});

// ---- a failed lookup ----
test('a failed lookup says what happened, that the run is incomplete and how to rerun, not "check your internet"', async () => {
  const cases = [
    [(_q, res) => { res.statusCode = 503; res.end('no'); return true; }, /answered with an error \(status 503\)\. This run is incomplete\..*Run the same command again later/],
    [(_q, res) => { res.end('<html>'); return true; }, /could not be read.*This run is incomplete/],
    [() => true, /timed out.*This run is incomplete\. Run the same command again/, { requestTimeoutMs: 200 }],
    [(q) => { q.socket.destroy(); return true; }, /could not connect.*Check that this computer can reach/],
  ];
  for (const [handle, reason, limits] of cases) {
    const broken = await osvStub(DB, handle);
    const repo = path.join(work, `f${++n}`);
    write(repo, NPM_BEFORE);
    process.env.VSG_HOME = path.join(home, `f${n}`);
    try {
      const r = await runDeps(repo, path.join(work, `f${n}-out`), { stub: broken, flags: { depsAdvisories: { ...broken.flags.depsAdvisories, ...limits } } });
      assert.equal(r.verdict, 'INCOMPLETE');
      assert.match(r.check.reason, reason);
      assert.doesNotMatch(r.check.reason, /internet/i);
    } finally { await broken.close(); process.env.VSG_HOME = home; }
  }
});

// ---- the large-lockfile fault ----
test('nothing is written to the cache until the last request has been answered', async () => {
  process.env.VSG_HOME = path.join(home, 'big');
  const cache = path.join(process.env.VSG_HOME, 'cache', 'deps-advisories');
  const written = [];
  const watched = await osvStub(DB, () => { written.push(fs.existsSync(cache) ? fs.readdirSync(cache).length : 0); return false; });
  try {
    const repo = path.join(work, 'big');
    write(repo, NPM_BEFORE);
    await runDeps(repo, path.join(work, 'big-out'), { stub: watched });
    assert.deepEqual(written, [0, 0, 0], 'writing between requests blocks long enough for the server to close the connection');
    assert.equal(fs.readdirSync(cache).length, 3);
  } finally { await watched.close(); process.env.VSG_HOME = home; }
});

test('a connection that drops after the service has answered is tried once more', async () => {
  process.env.VSG_HOME = path.join(home, 'drop');
  let count = 0;
  const flaky = await osvStub(DB, (q) => (++count === 2 ? (q.socket.destroy(), true) : false));
  try {
    const repo = path.join(work, 'drop');
    write(repo, NPM_BEFORE);
    const r = await runDeps(repo, path.join(work, 'drop-out'), { stub: flaky });
    assert.equal(r.verdict, 'BLOCKED', r.check.reason);
  } finally { await flaky.close(); process.env.VSG_HOME = home; }
});

test('the PyTorch package index counts as a public index', async () => {
  const { isPublicUrl } = await import('../src/checks/_lib/lockfiles.mjs');
  assert.equal(isPublicUrl('https://download.pytorch.org/whl/cpu', 'PyPI'), true);
  assert.equal(isPublicUrl('https://wheels.mirror.example/simple', 'PyPI'), false);
});

test('a check\'s own sentence for a subject that is gone reaches the retest, and dependency findings carry one', async () => {
  const { makeFinding } = await import('../src/core/findings.mjs');
  const made = makeFinding({ category: 'dependency-vuln', severity: 'high', confidence: 'high', tool: 'vsg', title: 't', ruleId: 'r', location: { file: 'package-lock.json' },
    goneNote: 'The package is no longer in the lockfile.' }, 'deps-advisories');
  assert.equal(made.goneNote, 'The package is no longer in the lockfile.');
  const text = fs.readFileSync(new URL('../src/checks/deps-advisories/report.mjs', import.meta.url), 'utf8');
  assert.match(text, /goneNote: 'The package is no longer in the lockfile\. If it moved to a mirror or a fork, the hole may still be there\.'/);
});
