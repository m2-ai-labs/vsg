// Nested repositories and worktrees inside a scanned repository: agent worktrees, clones and submodules are other checkouts, not this
// repository. They are skipped everywhere and reported once, but tracked content is never hidden. Temp repositories are generated at test time.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { avTargets } from '../src/checks/malware/targets.mjs';
import { scanArgs, screenYaml } from '../src/checks/code/index.mjs';
import { osvExcludeArgs } from '../src/checks/_lib/osv.mjs';
import { runBetterleaks } from '../src/checks/_lib/secrets.mjs';
import { findBuildDirs } from '../src/checks/secrets-build/index.mjs';
import iac from '../src/checks/iac/index.mjs';
import workflows from '../src/checks/workflows/index.mjs';
import { discoverChecks } from '../src/core/checks.mjs';
import { detect, listFiles } from '../src/core/detect.mjs';
import { resolveTool, resolveVerifiedArchive } from '../src/core/installer.mjs';
import { excludeNested, findNestedRepos, ignoredUntracked, nestedSummary } from '../src/core/nested.mjs';
import { scanTargets, scanTargetsWithIgnored } from '../src/checks/_lib/targets.mjs';
import { defaultRegistryDir } from '../src/core/paths.mjs';
import { runPipeline } from '../src/core/pipeline.mjs';
import { loadRegistry } from '../src/core/registry.mjs';
import { makeRepoSecrets } from './helpers/secrets-repo.mjs';
import { rm, tmp } from './helpers/index.mjs';

const git = (cwd, ...args) => execFileSync('git', ['-c', 'user.email=t@example.test', '-c', 'user.name=t', '-c', 'commit.gpgsign=false', ...args], { cwd, stdio: 'pipe', encoding: 'utf8' });
const put = (root, rel, text) => { fs.mkdirSync(path.dirname(path.join(root, rel)), { recursive: true }); fs.writeFileSync(path.join(root, rel), text); };
const LOCK = JSON.stringify({ lockfileVersion: 3, packages: { '': { name: 'x', dependencies: { lodash: '4.17.15' } }, 'node_modules/lodash': { version: '4.17.15', resolved: 'https://registry.npmjs.org/lodash/-/lodash-4.17.15.tgz' } } });
const PICKLE = 'import pickle\n\ndef load(blob):\n    return pickle.loads(blob)\n';
const WORKTREE_ID = '.claude/worktrees/wt1';
const COPY_ID = 'agent-copy';

let work;
let n = 0;
before(() => { work = tmp('vsg-nested-'); });
after(() => rm(work));

/** What makes a folder a checkout of its own: a repository git could open. A `.git` entry that points nowhere is not one. */
const checkout = (root, rel) => put(root, `${rel}/.git/HEAD`, 'ref: refs/heads/main\n');

/** An outer repository with clean tracked files and, untracked, two nested checkouts that each hold a secret, a vulnerable lockfile and a code-rule hit. */
function outerWithWorktrees() {
  const root = path.join(work, `outer${n++}`);
  const secret = makeRepoSecrets().tree;
  put(root, '.gitignore', '.claude/worktrees/\n');
  put(root, 'package.json', '{"name":"outer","version":"1.0.0"}\n');
  put(root, 'package-lock.json', '{"name":"outer","lockfileVersion":3,"packages":{"":{"name":"outer"}}}\n');
  put(root, 'src/app.js', 'export const ok = 1;\n');
  put(root, 'Dockerfile', 'FROM node:22\nUSER node\nHEALTHCHECK CMD true\n');
  put(root, '.github/workflows/ci.yml', 'name: ci\non: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n');
  git(root, 'init', '-q', '-b', 'main');
  git(root, 'add', '.');
  git(root, 'commit', '-qm', 'outer');
  for (const id of [WORKTREE_ID, COPY_ID]) {
    checkout(root, id);
    put(root, `${id}/package.json`, '{"name":"copy","version":"1.0.0","dependencies":{"lodash":"4.17.15"}}\n');
    put(root, `${id}/package-lock.json`, LOCK);
    put(root, `${id}/src/payments.js`, `const stripe = "${secret}";\nexport default stripe;\n`);
    put(root, `${id}/src/load.py`, PICKLE);
    put(root, `${id}/.github/workflows/ci.yml`, 'name: copy\non: pull_request_target\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ${{ github.event.pull_request.title }}\n');
    put(root, `${id}/Dockerfile`, 'FROM node\nRUN curl http://x | sh\n');
  }
  return { root, secret };
}

test('discovery: an untracked nested checkout is found, a worktree .git file counts, and nothing below it is entered', () => {
  const { root } = outerWithWorktrees();
  put(root, `${WORKTREE_ID}/inner/.git`, 'gitdir: x\n'); // below a nested repository: never reached
  assert.deepEqual(findNestedRepos(root), [{ path: WORKTREE_ID, kind: 'repo' }, { path: COPY_ID, kind: 'repo' }]);
  const d = detect(root);
  assert.deepEqual(d.nestedRepos.map((r) => r.path), [WORKTREE_ID, COPY_ID]);
  assert.deepEqual(d.lockfiles.map((l) => l.file), ['package-lock.json'], 'lockfiles inside nested checkouts are not detected');
  assert.deepEqual(d.workflows, ['.github/workflows/ci.yml']);
  assert.deepEqual(d.docker, ['Dockerfile']);
  assert.deepEqual(listFiles(root).filter((f) => f.startsWith(COPY_ID) || f.startsWith('.claude')), []);
});

test('discovery: without an outer repository every directory with a .git entry is nested; node_modules is not entered', () => {
  const root = path.join(work, `plain${n++}`);
  put(root, 'a/.git/HEAD', 'ref: refs/heads/main\n');
  checkout(root, 'b');
  put(root, 'pointer/.git', 'gitdir: x\n'); // points nowhere: ordinary code
  put(root, 'node_modules/pkg/.git', 'gitdir: x\n');
  put(root, 'keep/file.js', '1\n');
  assert.deepEqual(findNestedRepos(root).map((r) => r.path), ['a', 'b']);
});

test('discovery: a a folder is not left out for its name: a half-cleaned agent worktree (no .git entry) is scanned', () => {
  const root = path.join(work, `container${n++}`);
  put(root, 'src/app.js', '1\n');
  put(root, '.claude/worktrees/tracked-one/a.js', '1\n');
  git(root, 'init', '-q', '-b', 'main');
  git(root, 'add', '-f', '.');
  git(root, 'commit', '-qm', 'x');
  put(root, '.claude/worktrees/orphan/src/app.js', '1\n');
  put(root, '.codex-worktrees/orphan2/package.json', '{}\n');
  put(root, 'src/worktrees/new-feature/b.js', '1\n'); // an ordinary visible folder with that name is just code
  assert.deepEqual(findNestedRepos(root), []);
  assert.ok(listFiles(root).includes('.claude/worktrees/orphan/src/app.js'));
});

test('tracked content is never hidden: a .git file planted inside a tracked folder does not skip it', () => {
  const root = path.join(work, `planted${n++}`);
  const secret = makeRepoSecrets().tree;
  put(root, 'src/payments.js', `const stripe = "${secret}";\n`);
  put(root, 'src/deep/more.js', 'export const x = 1;\n');
  git(root, 'init', '-q', '-b', 'main');
  git(root, 'add', '.');
  git(root, 'commit', '-qm', 'tracked');
  put(root, 'src/.git', 'gitdir: /somewhere/else\n'); // git cannot track a .git entry, so it can only be planted in the working copy
  put(root, 'src/deep/.git', 'gitdir: /somewhere/else\n');
  assert.deepEqual(findNestedRepos(root), []);
  assert.deepEqual(listFiles(root).filter((f) => !f.endsWith('/.git')), ['src/deep/more.js', 'src/payments.js']);
  // an untracked checkout beside it is still skipped
  checkout(root, 'other');
  put(root, 'other/a.js', '1\n');
  assert.deepEqual(findNestedRepos(root).map((r) => r.path), ['other']);
});

test('a submodule is skipped and recorded as a submodule to scan separately', () => {
  const root = path.join(work, `sub${n++}`);
  put(root, 'app.js', '1\n');
  git(root, 'init', '-q', '-b', 'main');
  git(root, 'add', '.');
  git(root, 'update-index', '--add', '--cacheinfo', '160000,1111111111111111111111111111111111111111,vendor/lib');
  git(root, 'commit', '-qm', 'with gitlink');
  put(root, 'vendor/lib/.git', 'gitdir: ../../.git/modules/lib\n');
  put(root, 'vendor/lib/lib.js', 'export const x = 1;\n');
  const nested = findNestedRepos(root);
  assert.deepEqual(nested, [{ path: 'vendor/lib', kind: 'submodule' }]);
  assert.match(nestedSummary(nested), /Skipped 1 nested git repository or worktree \(not part of this repository\): vendor\/lib \(submodule, scan it separately\)\./);
  assert.deepEqual(listFiles(root), ['app.js']);
});

test('performance: discovery over 50 nested repositories (and 2,000 other files) takes under 2 seconds', () => {
  const root = path.join(work, `perf${n++}`);
  put(root, 'src/app.js', '1\n');
  git(root, 'init', '-q', '-b', 'main');
  git(root, 'add', '.');
  git(root, 'commit', '-qm', 'x');
  for (let i = 0; i < 50; i++) {
    checkout(root, `.codex-worktrees/wt${i}`);
    for (let j = 0; j < 20; j++) put(root, `.codex-worktrees/wt${i}/src/f${j}.js`, '1\n');
    put(root, `.codex-worktrees/wt${i}/node_modules/p/index.js`, '1\n');
  }
  const t0 = performance.now();
  const found = findNestedRepos(root);
  const ms = performance.now() - t0;
  assert.equal(found.length, 50);
  assert.ok(ms < 2000, `discovery took ${Math.round(ms)} ms`);
});

test('summary: first 10 paths, and a count of the rest', () => {
  const list = Array.from({ length: 12 }, (_, i) => ({ path: `w/${String(i).padStart(2, '0')}`, kind: 'repo' }));
  const s = nestedSummary(list);
  assert.match(s, /^Skipped 12 nested git repositories or worktrees \(not part of this repository\): w\/00, /);
  assert.ok(s.includes('w/09') && !s.includes('w/10'));
  assert.match(s, /and 2 more\.$/);
  assert.equal(nestedSummary([]), '');
});

test('every tool invocation excludes the nested paths', async () => {
  const { root } = outerWithWorktrees();
  const d = detect(root);
  const ctx = { repo: root, nestedRepos: d.nestedRepos, detection: d };
  const nested = d.nestedRepos;

  // Opengrep: exact anchored paths, no globs
  const og = scanArgs(root, [], undefined, nested);
  for (const p of [WORKTREE_ID, COPY_ID]) assert.ok(og.some((a, i) => og[i - 1] === '--exclude' && a === `/${p}`), p);
  assert.ok(!og.some((a) => /[*?]/.test(a)));

  // OSV-Scanner (deps-vuln, licenses, sbom share the helper)
  const osv = osvExcludeArgs(ctx);
  for (const p of [WORKTREE_ID, COPY_ID, 'node_modules']) assert.ok(osv.some((a, i) => osv[i - 1] === '--experimental-exclude' && a === p), p);

  // Trivy
  let trivy;
  await iac.run({ ...ctx, out: root, registry: new Map(), runTool: async (_n, a) => { trivy = a; return { status: 'ran', exitCode: 0, stdout: '{"runs":[]}', stderr: '' }; } });
  for (const p of [WORKTREE_ID, COPY_ID]) assert.ok(trivy.some((a, i) => trivy[i - 1] === '--skip-dirs' && a === p), p);

  // zizmor: only the root's .github folder, never "."
  let zizmor;
  await workflows.run({ ...ctx, registry: new Map(), runTool: async (_n, a) => { zizmor = a; return { status: 'ran', exitCode: 0, stdout: '{"runs":[]}', stderr: '' }; } });
  assert.equal(zizmor.at(-1), './.github');
  assert.ok(!zizmor.includes('.'));

  // Betterleaks: path allowlist regexes for the directory scan
  let toml;
  await runBetterleaks({ ...ctx, runTool: async (_n, a) => { toml = fs.readFileSync(a[a.indexOf('-c') + 1], 'utf8'); return { status: 'ran', exitCode: 0, stdout: '[]', stderr: '' }; } }, { kind: 'dir' });
  for (const p of [WORKTREE_ID, COPY_ID]) assert.ok(toml.includes(`'''^${p.replace(/\./g, '\\.')}/'''`), p);

  // JS walkers
  assert.deepEqual(screenYaml(root, nested), []);
  put(root, `${COPY_ID}/dist/x`, '1');
  put(root, `${COPY_ID}/out/y.js`, '1');
  put(root, 'out/y.js', '1');
  assert.deepEqual(findBuildDirs(root, nested), ['out']);

  // antivirus targets: the directories holding a nested path are expanded, the nested paths are left out
  const targets = avTargets(root, { nested: nested.map((x) => x.path) }).map((t) => path.relative(root, t).split(path.sep).join('/'));
  assert.ok(targets.includes('src') && targets.includes('package.json'));
  assert.ok(!targets.some((t) => t === COPY_ID || t === '.claude' || t.startsWith(`${COPY_ID}/`) || t.startsWith('.claude/worktrees')), targets.join(', '));
  assert.ok(!targets.includes('.git'));
});

test('explicit targets: nested paths and dependency folders are left out, everything else is handed over whole; no nested means "."', () => {
  const { root } = outerWithWorktrees();
  put(root, 'node_modules/x/index.js', '1\n');
  const nested = detect(root).nestedRepos.map((r) => r.path);
  assert.deepEqual(scanTargets(root, [], ['node_modules']), ['.']);
  const targets = scanTargets(root, nested, ['node_modules', '.git']);
  assert.ok(targets.includes('src') && targets.includes('package.json') && targets.includes('.github'));
  assert.ok(!targets.some((t) => t.includes('agent-copy') || t.includes('worktrees') || t.includes('node_modules') || t === '.git' || t === '.claude'), targets.join(' '));
});

test('ignored untracked directories are skipped only when git tracks nothing in them; force-added files keep their folder', () => {
  const root = path.join(work, `ignored${n++}`);
  put(root, '.gitignore', 'build/\ncache/\n');
  put(root, 'src/a.js', '1\n');
  put(root, 'build/keep.js', 'export const k = 1;\n');
  git(root, 'init', '-q', '-b', 'main');
  git(root, 'add', '.');
  git(root, 'add', '-f', 'build/keep.js');
  git(root, 'commit', '-qm', 'x');
  put(root, 'cache/junk.js', '1\n');
  put(root, 'build/more.js', '1\n');
  assert.deepEqual(ignoredUntracked(root, ['build', 'cache', 'src']), ['cache']);
  assert.deepEqual(excludeNested([{ path: 'a/b' }]), ['--', '.', ':(exclude,literal)a/b']);
  assert.deepEqual(excludeNested([]), []);
  checkout(root, 'wt'); // nested present: targets drop the ignored, untracked directory but keep the tracked one
  const { targets, ignoredDirs } = scanTargetsWithIgnored(root, ['wt'], ['node_modules'], true);
  assert.deepEqual(ignoredDirs, ['cache']);
  assert.ok(targets.includes('build') && targets.includes('src') && !targets.includes('cache') && !targets.includes('wt'));
  assert.deepEqual(scanTargetsWithIgnored(root, ['wt'], [], false).ignoredDirs, []);
});

test('report: the skip is listed in report.md and coverage.json, and no check becomes not_run because of it', async () => {
  const { root } = outerWithWorktrees();
  let seen;
  const checks = [{ id: 'stub', title: 'stub', modes: ['scan'], requiredIn: ['scan'], applies: () => true, run: async (ctx) => { seen = ctx.nestedRepos; return { status: 'ran', findings: [] }; } }];
  const out = path.join(work, `out${n++}`);
  const r = await runPipeline({ mode: 'scan', repo: root, out, checks });
  assert.deepEqual(seen.map((x) => x.path), [WORKTREE_ID, COPY_ID]);
  assert.equal(r.coverage.find((c) => c.id === 'stub').status, 'ran');
  const text = nestedSummary(seen);
  assert.match(fs.readFileSync(r.outputs.details, 'utf8'), new RegExp(text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')));
  const cov = JSON.parse(fs.readFileSync(r.outputs.coverage, 'utf8'));
  assert.equal(cov.skippedNestedRepos.count, 2);
  assert.equal(cov.skippedNestedRepos.summary, text);
  assert.match(fs.readFileSync(r.outputs.log, 'utf8'), /Skipped 2 nested git repositories or worktrees/);
});

// ---- live: the real pinned tools over the same fixture ----
const live = process.env.VSG_LIVE === '1';
const registry = loadRegistry(defaultRegistryDir);
const codeToolsReady = process.platform === 'win32'
  ? resolveTool(registry.get('opengrep'), 'linux-x64') && resolveVerifiedArchive(registry.get('semgrep-rules'))
  : resolveTool(registry.get('opengrep')) && resolveTool(registry.get('semgrep-rules'));
const toolsReady = live && codeToolsReady && ['betterleaks', 'osv-scanner', 'trivy', 'zizmor'].every((t) => registry.get(t) && resolveTool(registry.get(t)));
const liveSkip = toolsReady ? false : (live ? 'run vsg setup first' : 'set VSG_LIVE=1 to run');

test('live: nested worktrees add no secret, vulnerable dependency, code, IaC or workflow finding, and the checks still run', { skip: liveSkip, timeout: 600_000 }, async () => {
  const { root, secret } = outerWithWorktrees();
  const ids = ['secrets-tree', 'code', 'deps-vuln', 'iac', 'workflows'];
  const checks = (await discoverChecks()).filter((c) => ids.includes(c.id));
  const r = await runPipeline({ mode: 'scan', repo: root, out: path.join(work, `liveout${n++}`), checks, registry });
  for (const id of ids) {
    const c = r.coverage.find((x) => x.id === id);
    assert.equal(c.status, 'ran', `${id}: ${c.reason}`);
  }
  const inNested = r.findings.filter((f) => [WORKTREE_ID, COPY_ID, '.claude'].some((p) => (f.location.file ?? '').startsWith(p)));
  assert.deepEqual(inNested.map((f) => `${f.check}: ${f.location.file} ${f.title}`), []);
  assert.ok(!JSON.stringify(r.findings).includes(secret));
  assert.equal(r.findings.filter((f) => ['secrets-tree', 'code', 'deps-vuln'].includes(f.check)).length, 0);
  assert.match(fs.readFileSync(r.outputs.details, 'utf8'), /Skipped 2 nested git repositories or worktrees/);

  // control: the same checkout without a .git entry is part of the repository, and is reported
  for (const id of [WORKTREE_ID, COPY_ID]) fs.rmSync(path.join(root, id, '.git'));
  const control = await runPipeline({ mode: 'scan', repo: root, out: path.join(work, `liveout${n++}`), checks, registry });
  const checksHit = new Set(control.findings.map((f) => f.check));
  for (const id of ['secrets-tree', 'code', 'deps-vuln']) assert.ok(checksHit.has(id), `control: ${id} reports the copy`);
});

// ignored, untracked files are not scanned by secrets-tree (the working-tree scan respects .gitignore); un-ignored, the same files are reported
for (const withNested of [false, true]) {
  test(`live: secrets-tree skips an ignored untracked .env and reports it once un-ignored (nested checkout present: ${withNested})`, { skip: liveSkip, timeout: 300_000 }, async () => {
    const root = path.join(work, `liveenv${n++}`);
    const secret = makeRepoSecrets().tree;
    put(root, '.gitignore', '.env*\n.claude/worktrees/\n');
    put(root, 'package.json', '{"name":"p","version":"1.0.0"}\n');
    put(root, 'src/app.js', 'export const ok = 1;\n');
    put(root, 'src/local/notes.js', 'export const ok = 2;\n');
    git(root, 'init', '-q', '-b', 'main');
    git(root, 'add', '.');
    git(root, 'commit', '-qm', 'clean');
    put(root, '.env', `STRIPE_SECRET_KEY=${secret}\n`);
    put(root, 'src/local/.env.local', `STRIPE_SECRET_KEY=${secret}\n`);
    if (withNested) {
      checkout(root, WORKTREE_ID);
      put(root, `${WORKTREE_ID}/src/a.js`, 'export const ok = 3;\n');
    }
    const checks = (await discoverChecks()).filter((c) => c.id === 'secrets-tree');
    const scan = () => runPipeline({ mode: 'scan', repo: root, out: path.join(work, `liveout${n++}`), checks, registry });
    const ignored = await scan();
    assert.equal(ignored.coverage.find((c) => c.id === 'secrets-tree').status, 'ran');
    assert.deepEqual(ignored.findings.map((f) => `${f.location.file}`), [], 'ignored, untracked files produce no finding');
    assert.ok(!JSON.stringify(ignored.findings).includes(secret));
    fs.writeFileSync(path.join(root, '.gitignore'), '.claude/worktrees/\n');
    const visible = await scan();
    assert.deepEqual([...new Set(visible.findings.filter((f) => f.location.file).map((f) => f.location.file))].sort(), ['.env', 'src/local/.env.local']);
  });
}

test('live: a tracked secret and code hit are still reported when a .git file is planted in their folder', { skip: liveSkip, timeout: 300_000 }, async () => {
  const root = path.join(work, `liveplanted${n++}`);
  const secret = makeRepoSecrets().tree;
  put(root, 'package.json', '{"name":"p","version":"1.0.0"}\n');
  put(root, 'src/payments.js', `const stripe = "${secret}";\nexport default stripe;\n`);
  put(root, 'src/load.py', PICKLE);
  git(root, 'init', '-q', '-b', 'main');
  git(root, 'add', '.');
  git(root, 'commit', '-qm', 'tracked');
  put(root, 'src/.git', 'gitdir: /somewhere/else\n');
  const checks = (await discoverChecks()).filter((c) => ['secrets-tree', 'code'].includes(c.id));
  const r = await runPipeline({ mode: 'scan', repo: root, out: path.join(work, `liveout${n++}`), checks, registry });
  assert.deepEqual(r.findings.map((f) => `${f.check}:${f.location.file}`).sort(), ['code:src/load.py', 'secrets-tree:src/payments.js']);
});
