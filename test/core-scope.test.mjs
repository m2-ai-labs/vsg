// What a run looks at (stage 1 review, findings 1, 2, 3, 11): a broken manifest, nested repositories, deep and build-named folders,
// UTF-16 files, large data files, the shared read budget and an output folder inside the project. Anything left unread must show.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { after, before, test } from 'node:test';
import { reviewIdentity } from '../src/agent/ingest.mjs';
import { projectFiles, readProjectText, readText } from '../src/checks/_lib/source.mjs';
import { discoverChecks } from '../src/core/checks.mjs';
import { detect, listFiles } from '../src/core/detect.mjs';
import { coverageGaps } from '../src/core/gate.mjs';
import { runPipeline } from '../src/core/pipeline.mjs';
import { decodeText } from '../src/core/scope.mjs';
import { main } from '../src/cli/index.mjs';
import { needsGit, rm, tmp } from './helpers/index.mjs';

// These tests are about other things than dependency lookups, which are the one part of a default run that uses the network.
process.env.VSG_OFFLINE = '1';

let work;
let n = 0;
before(() => { work = tmp('vsg-scope-'); });
after(() => rm(work));

const put = (root, rel, data) => { fs.mkdirSync(path.dirname(path.join(root, rel)), { recursive: true }); fs.writeFileSync(path.join(root, rel), data); };
const project = (files) => {
  const root = path.join(work, `p${n++}`);
  fs.mkdirSync(root);
  for (const [rel, data] of Object.entries(files)) put(root, rel, data);
  return root;
};
const utf16 = (text) => Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(text, 'utf16le')]);
const PKG = JSON.stringify({ name: 'app', dependencies: { next: '16.0.0', react: '19.0.0', stripe: '18.0.0', '@supabase/supabase-js': '2.0.0' } });
const ACTION = "'use server';\nimport { db } from '../lib/db';\nexport async function deleteInvoice(id) {\n  await db.from('invoices').delete().eq('id', id);\n}\n";
const SQL = 'create table public.invoices (id uuid primary key);\n';
const checks = await discoverChecks();
const scan = async (repo, { out = path.join(work, `out${n++}`), only } = {}) => runPipeline({ mode: 'scan', repo, out, checks: only ?? checks });
const entry = (r, id) => r.coverage.find((c) => c.id === id);

test('a package.json with a byte order mark is read, so the stack checks run', async () => {
  const repo = project({ 'package.json': `\uFEFF${PKG}`, 'app/actions.js': ACTION });
  const d = detect(repo);
  assert.equal(d.nextjs && d.stripe && d.supabase, true);
  assert.deepEqual(d.badManifests, []);
  const r = await scan(repo);
  assert.equal(r.verdict, 'BLOCKED');
  assert.equal(entry(r, 'project-manifest'), undefined);
});

test('a package.json that cannot be parsed makes the run INCOMPLETE and names the file', async () => {
  const repo = project({ 'web/package.json': '{"name":"x",}', 'web/index.html': '<p>hi</p>' });
  const r = await scan(repo);
  assert.equal(r.verdict, 'INCOMPLETE');
  const c = entry(r, 'project-manifest');
  assert.equal(c.status, 'not_run');
  assert.equal(c.required, true);
  assert.match(c.reason, /web\/package\.json/);
});

test('the stack is recognized from the files when the manifest says nothing', () => {
  const byFiles = detect(project({
    'app/api/hook/route.ts': "import Stripe from 'stripe';\nexport async function POST() {}\n",
    'lib/db.js': "const { createClient } = require('@supabase/supabase-js');\n",
  }));
  assert.equal(byFiles.nextjs && byFiles.stripe && byFiles.supabase, true);
  for (const address of ['https://esm.sh/@supabase/supabase-js@2', 'https://cdn.jsdelivr.net/npm/@supabase/supabase-js/+esm', 'https://cdn.jsdelivr.net/npm/@supabase/supabase-js@2/+esm', 'https://unpkg.com/@supabase/supabase-js@2']) {
    assert.equal(detect(project({ 'js/db.js': `import { createClient } from '${address}';\n` })).supabase, true, address);
  }
  const byDirective = detect(project({ 'src/save.ts': "  'use server'\nexport async function save() {}\n" }));
  assert.equal(byDirective.nextjs, true);
  const none = detect(project({ 'server.js': "const express = require('express');\n// stripe is not used\n" }));
  assert.equal(none.nextjs || none.stripe || none.supabase, false);
});

test('a nested repository that holds an app makes the run INCOMPLETE and says where to run VSG', async () => {
  const repo = project({ 'package.json': '{"name":"outer"}', 'web/.git/HEAD': 'ref: refs/heads/main\n', 'web/package.json': PKG, 'docs-only/.git/HEAD': 'ref: refs/heads/main\n', 'docs-only/README.md': '# notes\n' });
  const r = await scan(repo);
  assert.equal(r.verdict, 'INCOMPLETE');
  const c = entry(r, 'nested-project');
  assert.equal(c.required, true);
  assert.match(c.reason, /: web\. Run vsg inside/);
  assert.doesNotMatch(c.reason, /docs-only/);
});

test('a coding agent\'s own working copy of the project is not counted as an unchecked project', async () => {
  const repo = project({ 'package.json': '{"name":"outer"}', 'index.html': '<p>x</p>', '.claude/worktrees/a/.git': 'gitdir: x\n', '.claude/worktrees/a/package.json': PKG });
  const r = await scan(repo);
  assert.equal(entry(r, 'nested-project'), undefined);
});

test('files many folders deep are listed; past the limit the run is INCOMPLETE', async () => {
  const deep = (levels) => `${Array.from({ length: levels }, (_, i) => `d${i}`).join('/')}/actions.js`;
  const ok = project({ 'package.json': PKG, [deep(20)]: ACTION });
  assert.ok(listFiles(ok).includes(deep(20)));
  const cut = project({ 'package.json': PKG, [deep(30)]: ACTION });
  const r = await scan(cut);
  const c = entry(r, 'project-scope');
  assert.equal(c.degraded, true);
  assert.match(c.reason, /d0\/d1\//);
  assert.ok(coverageGaps(r.coverage).includes(c));
  assert.notEqual(r.verdict, 'PASS');
});

test('folders named like build output are skipped only where build output goes', () => {
  const repo = project({
    'package.json': PKG,
    'app/api/build/route.js': '1\n', 'app/(dashboard)/coverage/actions.js': '1\n', 'src/pages/dist/index.js': '1\n', 'lib/out/helper.js': '1\n',
    'build/bundle.js': '1\n', 'dist/bundle.js': '1\n', 'coverage/lcov.js': '1\n',
    'apps/web/package.json': '{}', 'apps/web/out/index.js': '1\n', 'apps/web/venv/a.py': '1\n', 'apps/web/venv/pyvenv.cfg': 'home = /usr\n',
  });
  const files = listFiles(repo);
  for (const f of ['app/api/build/route.js', 'app/(dashboard)/coverage/actions.js', 'src/pages/dist/index.js', 'lib/out/helper.js']) assert.ok(files.includes(f), f);
  for (const f of ['build/bundle.js', 'dist/bundle.js', 'coverage/lcov.js', 'apps/web/out/index.js', 'apps/web/venv/a.py']) assert.ok(!files.includes(f), f);
  assert.ok('app/api/build/route.js' in reviewIdentity(repo, 'r', path.join(work, 'o')).files, 'the review covers the same files');
});

test('the git listing and the directory walk agree on build output', { ...needsGit }, async () => {
  const repo = project({ 'package.json': PKG, 'app/api/build/route.js': '1\n', 'dist/bundle.js': '1\n', 'build/kept.js': '1\n', 'apps/web/package.json': '{}' });
  const git = (...a) => execFileSync('git', ['-c', 'user.email=t@example.test', '-c', 'user.name=t', '-c', 'commit.gpgsign=false', ...a], { cwd: repo, stdio: 'pipe' });
  git('init', '-q');
  git('add', 'package.json', 'app', 'build', 'apps');
  git('commit', '-qm', 'x');
  put(repo, 'apps/web/dist/x.js', '1\n');
  const { repoFiles } = await import('../src/checks/_lib/secrets.mjs');
  const { runProcess } = await import('../src/core/runner.mjs');
  const listed = await repoFiles({ repo, runProcess });
  assert.equal(listed.git, true);
  assert.deepEqual(listed.files, listFiles(repo));
  assert.ok(listed.files.includes('build/kept.js'), 'a committed build folder is part of the project');
});

test('UTF-16 and byte order marks are decoded; NUL bytes without them are recorded as lost', async () => {
  assert.equal(decodeText(utf16('héllo')), 'héllo');
  assert.equal(decodeText(Buffer.concat([Buffer.from([0xfe, 0xff]), Buffer.from('ab', 'utf16le').swap16()])), 'ab');
  assert.equal(decodeText(Buffer.from('\uFEFFx')), 'x');
  assert.equal(decodeText(Buffer.from([1, 0, 2])), null);

  const repo = project({ 'package.json': PKG, 'app/actions.js': utf16(ACTION), '.env.example': utf16('NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=\r\n') });
  const r = await scan(repo);
  assert.ok(r.findings.some((f) => f.location.file === 'app/actions.js' && f.blocking), 'the UTF-16 action is judged');
  assert.ok(r.findings.some((f) => f.location.file === '.env.example'));

  const noise = project({ 'package.json': PKG, 'app/actions.js': Buffer.from("'use server'\u0000\u0000") });
  const lost = await scan(noise);
  assert.match(entry(lost, 'project-scope').reason, /app\/actions\.js/);
});

test('a UTF-16 migration that a check cannot read is never a silent pass', async () => {
  const repo = project({ 'package.json': PKG, 'supabase/migrations/001.sql': utf16(SQL) });
  const r = await scan(repo);
  const seen = r.findings.some((f) => f.location.file === 'supabase/migrations/001.sql');
  assert.ok(seen || entry(r, 'project-scope')?.reason.includes('001.sql'), 'either judged or reported as not looked at');
  assert.notEqual(r.verdict, 'PASS');
});

test('large data files cost no coverage; large source files still do', () => {
  const big = 'x'.repeat(1024 * 1024 + 10);
  const repo = project({ 'public/data/world.json': big, 'a.csv': big, 'a.svg': big, 'a.js.map': big, 'public/vendor.min.js': big, 'public/bundle.js': `${big}\n${big}`, 'lib/huge.ts': big, 'app/api/x/route.js': big, '.env': big, 'package-lock.json': big });
  const ctx = { repo };
  for (const f of ['public/data/world.json', 'a.csv', 'a.svg', 'a.js.map', 'public/vendor.min.js', 'public/bundle.js', 'package-lock.json']) assert.equal(readText(ctx, f), '', f);
  for (const f of ['lib/huge.ts', 'app/api/x/route.js', '.env']) assert.equal(readText(ctx, f), null, f);
});

test('one run reads each file once: the 64 MiB budget is not counted once per check', async () => {
  const filler = `// ${'x'.repeat(900 * 1024)}\n`;
  const repo = project({ 'package.json': PKG, ...Object.fromEntries(Array.from({ length: 45 }, (_, i) => [`vendor/lib${i}.js`, filler])) });
  const reader = (id) => ({ id, title: id, modes: ['scan'], requiredIn: ['scan'], applies: () => true, run: async (ctx) => {
    const unread = projectFiles(ctx).filter((f) => readText(ctx, f) === null);
    return { status: 'ran', reason: unread.length ? `degraded: ${unread.length}` : '', findings: [] };
  } });
  const r = await scan(repo, { only: [reader('one'), reader('two'), reader('three')] });
  for (const id of ['one', 'two', 'three']) assert.equal(entry(r, id).degraded, false, `${id}: ${entry(r, id).reason}`);
  assert.equal(typeof readProjectText(repo, 'package.json'), 'string');
});

test('an output folder inside the project is never scanned, at any path, now or from an earlier run', async () => {
  const repo = project({ 'package.json': PKG, '.env.example': 'NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=\n' });
  let seen;
  const spy = { id: 'spy', title: 'spy', modes: ['scan'], requiredIn: [], applies: () => true, run: async (ctx) => { seen = projectFiles(ctx); return { status: 'ran', findings: [] }; } };
  for (const out of ['reports/vsg-before', 'vsg-after']) {
    await scan(repo, { out: path.join(repo, out), only: [...checks, spy] });
    const second = await scan(repo, { out: path.join(repo, out), only: [...checks, spy] });
    assert.deepEqual(seen.filter((f) => f.startsWith(out)), [], out);
    assert.equal(entry(second, 'project-scope'), undefined);
    // A finding about the project as a whole (no database files found) has no file. package.json: the project has no lockfile.
    assert.ok(second.findings.every((f) => ['.env.example', 'package.json', undefined].includes(f.location.file)), second.findings.map((f) => f.location.file).join());
  }
});

test('an --out folder that holds the project\'s own files is refused, and nothing in it changes', async () => {
  const repo = project({ 'package.json': PKG, 'app/actions.js': ACTION });
  await assert.rejects(scan(repo, { out: path.join(repo, 'app') }), /already holds files that VSG did not write/);
  assert.deepEqual(fs.readdirSync(path.join(repo, 'app')), ['actions.js']);
});

test('a file of yours added to VSG\'s own output folder inside the project is reported', async () => {
  const repo = project({ 'package.json': PKG, 'app/actions.js': ACTION });
  const out = path.join(repo, 'reports');
  await scan(repo, { out });
  put(out, 'mine.js', '1\n');
  const r = await scan(repo, { out });
  assert.match(entry(r, 'project-scope').reason, /reports \(the --out folder/);
  assert.notEqual(r.verdict, 'PASS');
});

test('an internal failure says VSG failed, exits 2 and claims no result', async () => {
  const repo = project({ 'index.html': 'x' });
  const lines = [];
  const code = await main(['scan', repo, '--out', path.join(work, `out${n++}`)], { stdout: (l) => lines.push(l), stderr: (l) => lines.push(l), cwd: work, env: {}, checks: [null] });
  assert.equal(code, 2);
  assert.match(lines.join('\n'), /VSG itself failed .*no result was produced\. This is not a pass/s);
});

/** Takes read access away. Returns a function that restores it, or null when this account can still read the file. */
function deny(file) {
  const win = process.platform === 'win32';
  if (win) execFileSync('icacls', [file, '/deny', '*S-1-1-0:(RD)'], { stdio: 'ignore' });
  else fs.chmodSync(file, 0o000);
  const restore = () => { if (win) execFileSync('icacls', [file, '/remove:d', '*S-1-1-0'], { stdio: 'ignore' }); else fs.chmodSync(file, 0o644); };
  try { fs.closeSync(fs.openSync(file, 'r')); } catch { return restore; }
  restore();
  return null;
}

test('an unreadable file and large files do not end the run', async (t) => {
  const repo = project({ 'package.json': PKG, 'app/actions.js': ACTION, 'secret.bin': 'x', 'media/clip.mp4': Buffer.alloc(5 * 1024 * 1024), 'media/film.mp4': Buffer.alloc(17 * 1024 * 1024) });
  const restore = deny(path.join(repo, 'secret.bin'));
  if (!restore) { t.skip('this account can read files whatever their permissions say'); return; }
  try {
    const identity = reviewIdentity(repo, 'r', path.join(work, 'o'));
    assert.deepEqual(Object.keys(identity).sort(), ['fileCount', 'files', 'policy', 'repo', 'runId', 'schemaVersion', 'sourceHash']);
    assert.equal(Object.keys(identity.files).length, 5);
    assert.equal(reviewIdentity(repo, 'r', path.join(work, 'o')).sourceHash, identity.sourceHash);
    const r = await scan(repo);
    assert.equal(r.verdict, 'BLOCKED');
  } finally { restore(); }
});
