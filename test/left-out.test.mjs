// What a run leaves out and whether it says so (second review, findings 12 and 18): build-like folders, links, worktrees and the
// files no check needs. Nothing is left out in silence, and an ordinary healthy project is not INCOMPLETE because of a data file.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { after, before, test } from 'node:test';
import { main } from '../src/cli/index.mjs';
import { needsGit, rm, tmp } from './helpers/index.mjs';

process.env.VSG_OFFLINE = '1';

let work;
let n = 0;
before(() => { work = tmp('vsg-left-'); });
after(() => rm(work));

const put = (root, rel, data) => { fs.mkdirSync(path.dirname(path.join(root, rel)), { recursive: true }); fs.writeFileSync(path.join(root, rel), data); };
const folder = (files) => {
  const root = path.join(work, `p${n++}`);
  fs.mkdirSync(root);
  for (const [rel, data] of Object.entries(files)) put(root, rel, data);
  return root;
};
const git = (root, ...args) => execFileSync('git', ['-c', 'user.email=t@example.com', '-c', 'user.name=t', ...args], { cwd: root, stdio: 'ignore' });

const PKG = JSON.stringify({ name: 'app', dependencies: { next: '16.0.0', react: '19.0.0', '@supabase/supabase-js': '2.0.0' } });
const ACTION = "'use server';\nimport { db } from '@/lib/db';\nexport async function deleteProject(id: string) {\n  await db.project.delete({ where: { id } });\n}\n";
const MIG = 'create table public.projects (id uuid primary key, owner uuid);\n';
const SAFE_MIG = `${MIG}alter table public.projects enable row level security;\ncreate policy own on public.projects for all to authenticated using ((select auth.uid()) = owner) with check ((select auth.uid()) = owner);\n`;
const SAFE = { 'package.json': PKG, 'app/page.tsx': 'export default function P() { return null; }\n', 'supabase/migrations/001_init.sql': SAFE_MIG };

async function scan(root, env = {}) {
  const out = path.join(work, `out${n++}`);
  const lines = [];
  const code = await main(['scan', root, '--out', out], { stdout: (l) => lines.push(l), stderr: () => {}, cwd: work, env });
  const doc = JSON.parse(fs.readFileSync(path.join(out, 'findings.json'), 'utf8'));
  return { code, doc, out, text: lines.join('\n'), report: fs.readFileSync(path.join(out, 'report-details.md'), 'utf8'), left: doc.notLookedAt.map((u) => u.path) };
}
const blockedIn = (r, prefix) => r.doc.findings.some((f) => f.blocking && f.location.file?.startsWith(prefix));
const gaps = (r) => r.doc.checks.filter((c) => (c.required && c.status === 'not_run') || c.degraded).map((c) => `${c.id}: ${c.reason}`);

test('a build-named folder that holds hand-written source is read', async () => {
  for (const name of ['build', 'dist', 'out', 'coverage', 'venv']) {
    const r = await scan(folder({ ...SAFE, [`${name}/app/projects/actions.ts`]: ACTION }));
    assert.equal(r.code, 1, `${name}: ${r.text}`);
    assert.ok(blockedIn(r, `${name}/`), name);
  }
  const migration = await scan(folder({ ...SAFE, 'build/supabase/migrations/002.sql': 'create table public.secrets (id int);\n' }));
  assert.equal(migration.code, 1, migration.text);
  const plain = await scan(folder({ ...SAFE, 'dist/app/projects/actions.js': ACTION.replace('(id: string)', '(id)') }));
  assert.ok(blockedIn(plain, 'dist/'), plain.text);
});

test('real build output is left out, and the result says so', async () => {
  const r = await scan(folder({
    ...SAFE,
    'dist/index.js': 'export const a = 1;\n//# sourceMappingURL=index.js.map\n', 'dist/index.js.map': '{}', 'dist/index.d.ts': 'export declare const a: number;\n',
    'coverage/lcov.info': 'TN:\n', 'coverage/lcov-report/prettify.js': 'var a = 1;\n',
    'out/_next/static/chunk.js': `var a="${'x'.repeat(5000)}";`,
  }));
  assert.equal(r.code, 0, `${r.text}\n${gaps(r)}`);
  for (const name of ['dist/', 'coverage/', 'out/']) assert.ok(r.left.includes(name), `${name} is listed: ${r.left}`);
  assert.match(r.text, /Not looked at: .*dist\//s);
  assert.match(r.report, /## Not looked at[\s\S]*- dist\/: build output/);
});

test('a folder the project\'s own config names as output, or git ignores, is left out and listed', async () => {
  const named = await scan(folder({ ...SAFE, 'tsconfig.json': '{ "compilerOptions": { "outDir": "./dist" } }', 'dist/old.ts': 'export const x = 1;\n' }));
  assert.ok(named.doc.notLookedAt.some((u) => u.path === 'dist/' && /tsconfig\.json/.test(u.why)), JSON.stringify(named.doc.notLookedAt));
});

test('a folder git ignores is left out and listed', needsGit, async () => {
  const root = folder({ ...SAFE, '.gitignore': 'build/\n', 'build/app/x/actions.ts': ACTION });
  git(root, 'init', '-q');
  const r = await scan(root);
  assert.equal(r.code, 0, r.text);
  assert.ok(r.doc.notLookedAt.some((u) => u.path === 'build/' && /git ignores/.test(u.why)));
});

test('a junction to a folder inside the project is followed; one to code outside makes the run INCOMPLETE', async () => {
  const inside = folder({ 'package.json': PKG, 'web/projects/actions.ts': ACTION });
  fs.symlinkSync(path.join(inside, 'web'), path.join(inside, 'app'), 'junction');
  const a = await scan(inside);
  assert.ok(blockedIn(a, 'app/'), a.text);

  const elsewhere = folder({ 'projects/actions.ts': ACTION });
  const root = folder({ 'package.json': PKG, 'supabase/migrations/001.sql': SAFE_MIG });
  fs.symlinkSync(elsewhere, path.join(root, 'app'), 'junction');
  const b = await scan(root);
  assert.equal(b.code, 2, b.text);
  assert.ok(gaps(b).some((g) => /project-scope: .*app \(a link to code outside the project/.test(g)), String(gaps(b)));

  const pictures = folder({ 'logo.png': 'x' });
  const c = folder(SAFE);
  fs.symlinkSync(pictures, path.join(c, 'art'), 'junction');
  const r = await scan(c);
  assert.equal(r.code, 0, r.text);
  assert.ok(r.left.includes('art'), 'a link with no code in it is only listed');
});

test('a folder name or a .git file that points nowhere does not hide a project', async () => {
  for (const at of ['.worktrees/main', '.claude/worktrees/feature', '.my-worktrees/app']) {
    const r = await scan(folder({ ...SAFE, [`${at}/package.json`]: PKG, [`${at}/app/projects/actions.ts`]: ACTION }));
    assert.equal(r.code, 1, `${at}: ${r.text}`);
  }
  const fake = await scan(folder({ ...SAFE, 'apps/web/.git': 'gitdir: ../../.git/worktrees/x\n', '.git/worktrees/x/keep': '', 'apps/web/app/projects/actions.ts': ACTION }));
  assert.ok(blockedIn(fake, 'apps/web/'), fake.text);
});

test('a worktree the repository itself lists is left out and listed, with or without its .git file', needsGit, async () => {
  const root = folder(SAFE);
  git(root, 'init', '-q');
  git(root, 'add', '-A');
  git(root, 'commit', '-qm', 'one');
  git(root, 'worktree', 'add', '-q', '.claude/worktrees/feature', '-b', 'feature');
  put(root, '.claude/worktrees/feature/app/projects/actions.ts', ACTION);
  for (const step of ['with .git', 'without .git']) {
    const r = await scan(root);
    assert.equal(r.code, 0, `${step}: ${r.text}`);
    assert.ok(r.doc.notLookedAt.some((u) => u.path === '.claude/worktrees/feature/' && /worktree/.test(u.why)), step);
    fs.rmSync(path.join(root, '.claude/worktrees/feature/.git'), { force: true });
  }
});

const MB = 1024 * 1024;
const many = (count, line) => Array.from({ length: count }, (_, i) => line(i)).join('\n') + '\n';
const bytes = (size) => Buffer.from(Array.from({ length: size }, (_, i) => (i * 7919) % 251));

test('generated, binary and data files do not cost the verdict and are listed', async () => {
  const files = {
    'lib/database.types.ts': many(36000, (i) => `      col_${i}: string | null`),
    'src/gql/graphql.ts': many(30000, (i) => `export type Query${i} = { __typename?: 'Query'; field${i}?: string };`),
    'src/generated/prisma/index.d.ts': many(40000, (i) => `export type Model${i} = { id: string; value: number | null };`),
    'test/fixtures/big.ts': many(30000, (i) => `export const row${i} = { id: ${i}, name: 'n${i}' };`),
    'src/client.gen.ts': `// This file is auto-generated. Do not edit.\n${many(30000, (i) => `export const call${i} = () => fetch('/x/${i}');`)}`,
    'supabase/seed.sql': many(30000, (i) => `insert into public.projects (id) values ('${i}');`),
    'data/cities.sql': many(30000, (i) => `INSERT INTO cities VALUES (${i}, 'City ${i}', 'Country', 12.345, 67.89);`),
    'tsconfig.tsbuildinfo': JSON.stringify({ names: many(60000, (i) => `./node_modules/pkg${i}/index.d.ts`) }),
    '.eslintcache': 'x'.repeat(2 * MB),
    'app/globals.css': many(60000, (i) => `.c${i}{color:#${i}}`),
    'data/events.jsonl': many(40000, (i) => JSON.stringify({ i, payload: 'xxxxxxxxxxxxxxxx' })),
    'logs/app.log.1': 'l\n'.repeat(800000),
    '.DS_Store': bytes(6148), 'bin/tool': bytes(300 * 1024), 'android/app/debug.keystore': bytes(2500), 'models/small.onnx': bytes(2 * MB),
    'ios/Pods/Sentry/Sentry.m': many(30000, (i) => `// line ${i} of a vendored objective-c file with some text`),
    'ios/App.xcodeproj/project.pbxproj': many(30000, (i) => `\t\t${i} /* file */ = {isa = PBXBuildFile; };`),
    'env/pyvenv.cfg': 'home = /usr\n', 'env/bin/python': bytes(5000),
    'test/fixtures/broken/package.json': '{"name": }', 'templates/new-app/package.json': '{ "name": "{{name}}", "version": {{version}} }',
  };
  const r = await scan(folder({ ...SAFE, ...files }));
  assert.deepEqual(gaps(r), []);
  assert.equal(r.code, 0, r.text);
  for (const rel of Object.keys(files).filter((f) => !f.startsWith('env/'))) assert.ok(r.left.includes(rel), `${rel} is listed`);
  assert.ok(r.left.includes('env/bin/python') || r.left.includes('env/'));
});

test('hand-written source or configuration that cannot be read still makes the run INCOMPLETE', async () => {
  const big = `export function pick(list) {\n  return list[0];\n}\n${many(30000, (i) => `export const f${i} = (x) => x + ${i} + pick([x]);`)}`;
  const cases = {
    'lib/huge.ts': big,
    'lib/database.types.ts': big,
    'supabase/migrations/002.sql': `alter table public.projects disable row level security;\n${many(30000, (i) => `insert into public.projects (id) values ('${i}');`)}`,
    'lib/nul.ts': Buffer.concat([Buffer.from('export const a = 1;\n'), Buffer.from([0])]),
    'lib/keys.data.ts': `export const k = 'sk_${'live_'}51Hn3kQ8vZr2LpXw9TbYc4MdJs7GfAe';\n${many(30000, (i) => `export const row${i} = { id: ${i}, name: 'name number ${i}' };`)}`,
  };
  for (const [rel, data] of Object.entries(cases)) {
    const r = await scan(folder({ ...SAFE, [rel]: data }));
    assert.notEqual(r.code, 0, `${rel}: ${r.text}`);
  }
});

test('a file the operating system writes in public/ and a large seed file do not cost the verdict', async () => {
  const seed = `SET session_replication_role = replica;\nALTER TABLE public.projects DISABLE TRIGGER ALL;\n${"INSERT INTO public.projects VALUES ('00000000-0000-0000-0000-000000000000', null);\n".repeat(36_000)}ALTER TABLE public.projects ENABLE TRIGGER ALL;\n`;
  const r = await scan(folder({ ...SAFE, 'public/.DS_Store': Buffer.from([0, 0, 0, 1, 66, 117, 100, 49]), 'dist/.DS_Store': Buffer.from([0, 0, 0, 1]), 'dist/index.js': 'export const a = 1;\n//# sourceMappingURL=index.js.map\n', 'supabase/seed.sql': seed }));
  assert.equal(r.code, 0, `${r.text}\n${gaps(r).join('\n')}`);
  assert.ok(r.left.includes('public/.DS_Store') && r.left.includes('supabase/seed.sql'), r.left.join(', '));
  assert.equal(r.left.filter((p) => p === 'public/.DS_Store').length, 1);
});

test('a large data file that holds a key is searched and the key is found', async () => {
  const key = ['sk', 'live', '4eC39HqLyjWZpLhKc7mT9wQx'].join('_');
  const rows = 'INSERT INTO public.projects VALUES (1);\n'.repeat(60_000);
  const r = await scan(folder({ ...SAFE, 'supabase/seed.sql': `${rows}INSERT INTO public.settings VALUES ('${key}');\n` }));
  assert.equal(r.code, 1, `${r.text}\n${gaps(r).join('\n')}`);
  assert.ok(blockedIn(r, 'supabase/seed.sql'));
  assert.deepEqual(gaps(r), []);
  assert.ok(!r.report.includes(key));
});

test('the source hash covers what the scan read: build-named source folders and linked folders', async () => {
  const output = 'export const a = 1;\n//# sourceMappingURL=index.js.map\n';
  const root = folder({ ...SAFE, 'build/lib/a.ts': 'export const a = 1;\n', 'dist/index.js': output, 'dist/index.js.map': '{}' });
  fs.symlinkSync(path.join(root, 'dist'), path.join(root, 'app', 'shared'), 'junction');
  const digest = async () => (await scan(root)).doc.sourceSnapshot.start.sourceHash;
  const first = await digest();
  put(root, 'build/lib/a.ts', 'export const a = 2;\n');
  const second = await digest();
  assert.notEqual(second, first, 'a source folder with a build name');
  put(root, 'dist/index.js', `// changed\n${output}`);
  assert.notEqual(await digest(), second, 'read through a link in app/');
});

test('a half-removed assistant worktree is still checked, and the result says why problems repeat', async () => {
  const copy = Object.fromEntries(Object.entries({ ...SAFE, 'app/projects/actions.ts': ACTION }).map(([k, v]) => [`.claude/worktrees/agent-1/${k}`, v]));
  const r = await scan(folder({ ...SAFE, 'app/projects/actions.ts': ACTION, ...copy }));
  assert.ok(blockedIn(r, '.claude/worktrees/agent-1/') && blockedIn(r, 'app/'), r.text);
  const note = /\.claude\/worktrees\/agent-1\/ looks like a second copy of this project/;
  assert.match(r.report, note);
  assert.equal(r.text.replace(/\s+/g, ' ').match(new RegExp(note, 'g')).length, 1);
  // another app kept in such a folder is not called a copy
  const other = await scan(folder({ ...SAFE, '.worktrees/x/package.json': PKG, '.worktrees/x/app/a.ts': 'export const a = 1;\n', '.worktrees/x/app/b.ts': 'export const b = 1;\n' }));
  assert.doesNotMatch(other.report, /second copy/);
});

test('a large dump whose rows write to a quoted storage table is not passed over as plain data', async () => {
  const os = await import('node:os');
  const fsp = await import('node:fs');
  const p = await import('node:path');
  const { passOver } = await import('../src/core/generated.mjs');
  const dir = fsp.mkdtempSync(p.join(os.tmpdir(), 'vsg-dump-'));
  try {
    const rows = "INSERT INTO \"public\".\"notes\" (\"id\", \"body\") VALUES (1, 'x');\n".repeat(30000);
    const plain = p.join(dir, 'plain.sql');
    const buckets = p.join(dir, 'buckets.sql');
    fsp.writeFileSync(plain, rows);
    fsp.writeFileSync(buckets, `${rows}INSERT INTO "storage"."buckets" ("id", "name", "public") VALUES ('avatars', 'avatars', true);\n`);
    assert.match(passOver(plain, 'supabase/seed.sql', fsp.statSync(plain).size)?.why ?? '', /rows only/);
    assert.equal(passOver(buckets, 'supabase/seed.sql', fsp.statSync(buckets).size), null);
  } finally { fsp.rmSync(dir, { recursive: true, force: true }); }
});
