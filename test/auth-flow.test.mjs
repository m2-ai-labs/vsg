// The shared sign-in analyzer and resolver (src/checks/_lib/auth-flow.mjs and resolve.mjs), exercised through throwaway projects.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { createAnalyzer, verdictOf } from '../src/checks/_lib/auth-flow.mjs';
import { projectFor } from '../src/checks/_lib/resolve.mjs';

async function withProject(files, use) {
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), 'vsg-flow-'));
  try {
    for (const [rel, text] of Object.entries(files)) {
      fs.mkdirSync(path.dirname(path.join(repo, rel)), { recursive: true });
      fs.writeFileSync(path.join(repo, rel), text);
    }
    return await use({ repo, detection: { nextjs: true, packageJsons: [] }, config: {} });
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
}

/** Verdict of the exported function `act` of app/a.ts. */
const judge = (body, { head = '', files = {}, config = {}, params = 'id, formData' } = {}) => withProject(
  { 'app/a.ts': `${head}\nexport async function act(${params}) {\n${body}\n}\n`, ...files },
  (ctx) => {
    ctx.config = config;
    const analyzer = createAnalyzer(ctx);
    const found = analyzer.entry('app/a.ts', 'act');
    const { writes } = analyzer.analyze(found.fn, found.module);
    return verdictOf(writes, { publicTables: config.publicTables });
  },
);
const is = async (expected, body, options) => assert.equal((await judge(body, options)).verdict, expected, body);

const WRITE = 'await prisma.post.delete({ where: { id } });';
const SUPA = "import { createClient } from '@/lib/s';";
const lib = { 'lib/s.ts': "import { createServerClient } from '@supabase/ssr';\nexport async function createClient() { return createServerClient('u', 'k', {}); }\n" };
const session = (test) => `const s = await createClient();\nconst { data: { user } } = await s.auth.getUser();\n${test}\n${WRITE}`;

test('the result of a sign-in lookup has to be tested', async () => {
  const run = (expected, check) => is(expected, session(check), { head: SUPA, files: lib });
  await run('safe', 'if (!user) return;');
  await run('safe', 'if (!user) { throw new Error("no"); }');
  await run('safe', 'if (user === null) redirect("/login");');
  await run('safe', 'if (!user || user.role !== "admin") return { error: "no" };');
  await run('safe', 'if (user?.role !== "admin") return;');
  await run('vulnerable', '');
  await run('ambiguous', 'if (!user) console.log("anonymous");');
  await run('ambiguous', 'if (user && user.banned) return;');
});

test('a write inside the branch that has a user is safe; in the other branch it blocks', async () => {
  const run = (expected, body) => is(expected, `const session = await auth();\n${body}`, { head: "import { auth } from '@clerk/nextjs/server';" });
  await run('safe', `if (session) { ${WRITE} }`);
  await run('safe', `if (!session) { return; } else { ${WRITE} }`);
  await run('vulnerable', `if (!session) { ${WRITE} }`);
  await run('safe', `session && (await prisma.post.delete({ where: { id } }));`);
});

test('a helper that throws or redirects needs no test at the call; one that only returns the user does', async () => {
  const files = {
    ...lib,
    'lib/u.ts': "import { createClient } from './s';\nimport { redirect } from 'next/navigation';\n"
      + 'export async function current() { const s = await createClient(); const { data } = await s.auth.getUser(); return data.user; }\n'
      + 'export async function must() { const u = await current(); if (!u) redirect("/login"); return u; }\n'
      + 'export async function assertUser(u) { if (!u) throw new Error("no"); }\n'
      + 'export async function signedIn() { return (await current()) !== null; }\n',
  };
  const head = "import { current, must, assertUser, signedIn } from '@/lib/u';";
  await is('safe', `await must();\n${WRITE}`, { head, files });
  await is('vulnerable', `await current();\n${WRITE}`, { head, files });
  await is('safe', `const u = await current();\nawait assertUser(u);\n${WRITE}`, { head, files });
  await is('safe', `if (!(await signedIn())) return;\n${WRITE}`, { head, files });
});

test('calls are followed three files deep and then reported as could not verify, never silent', async () => {
  const chain = (length) => {
    const files = {};
    for (let i = 1; i < length; i++) files[`lib/f${i}.ts`] = `import { save${i + 1} } from './f${i + 1}';\nexport async function save${i}(id) { await save${i + 1}(id); }\n`;
    files[`lib/f${length}.ts`] = `export async function save${length}(id) { ${WRITE} }\n`;
    return { head: "import { save1 } from '@/lib/f1';", files };
  };
  await is('vulnerable', 'await save1(id);', chain(3));
  await is('ambiguous', 'await save1(id);', chain(5));
});

test('recursion and import cycles end', async () => {
  const files = {
    'lib/a.ts': "export * from './b';\nimport { pong } from './b';\nexport async function ping(n) { await pong(n); }\n",
    'lib/b.ts': "export * from './a';\nimport { ping } from './a';\nexport async function pong(n) { if (n) await ping(n - 1); await prisma.post.delete({ where: { id: n } }); }\n",
  };
  await is('vulnerable', 'await ping(id);', { head: "import { ping } from '@/lib/a';", files });
  await is('safe', 'await missing(id);', { head: "import { missing } from '@/lib/a';", files });
});

test('the resolver follows tsconfig paths, extends, barrels and workspace packages', async () => {
  await withProject({
    'tsconfig.base.json': '{ "compilerOptions": { "baseUrl": ".", "paths": { "@db/*": ["./server/db/*"], } } } // trailing comment',
    'tsconfig.json': '{ "extends": "./tsconfig.base.json" }',
    'server/db/index.ts': "export * from './users';\nexport { drop as remove } from './drop';\n",
    'server/db/users.ts': 'export async function addUser() {}\n',
    'server/db/drop.ts': 'export async function drop() {}\n',
    'packages/core/package.json': '{ "name": "@acme/core", "main": "src/main.ts" }',
    'packages/core/src/main.ts': 'export const core = 1;\n',
    'src/lib/x.js': 'export const x = 1;\n',
    'app/page.ts': '',
  }, (ctx) => {
    const project = projectFor(ctx);
    assert.deepEqual(project.resolve('app/page.ts', '@db/users'), { file: 'server/db/users.ts' });
    assert.deepEqual(project.resolve('app/page.ts', '@db/index'), { file: 'server/db/index.ts' });
    assert.deepEqual(project.resolve('app/page.ts', '@/lib/x'), { file: 'src/lib/x.js' });
    assert.deepEqual(project.resolve('app/page.ts', '@acme/core'), { file: 'packages/core/src/main.ts' });
    assert.deepEqual(project.resolve('app/page.ts', 'react'), { external: true });
    assert.deepEqual(project.resolve('app/page.ts', './nope'), { missing: true });
    assert.equal(project.exported('server/db/index.ts', 'addUser').module.file, 'server/db/users.ts');
    assert.equal(project.exported('server/db/index.ts', 'remove').module.file, 'server/db/drop.ts');
    assert.equal(project.load('app/page.ts'), project.load('app/page.ts'));
    assert.equal(projectFor(ctx), project);
  });
});

test('re-exports stop at the depth limit', async () => {
  const files = { 'lib/e.ts': 'export async function f() {}\n' };
  for (const [from, to] of [['a', 'b'], ['b', 'c'], ['c', 'd'], ['d', 'e']]) files[`lib/${from}.ts`] = `export * from './${to}';\n`;
  await withProject(files, (ctx) => {
    const project = projectFor(ctx);
    assert.equal(project.exported('lib/b.ts', 'f').type, 'binding');
    assert.equal(project.exported('lib/a.ts', 'f').type, 'deep');
  });
});

test('write shapes', async () => {
  for (const write of [
    "await supabase.from('t').upsert({ id });",
    "await supabase.schema('x').from('t').delete().eq('id', id);",
    "await supabase.auth.admin.deleteUser(id);",
    "await supabase.storage.from('b').createSignedUploadUrl(id);",
    'await prisma.$transaction([prisma.post.delete({ where: { id } })]);',
    'await prisma.$executeRawUnsafe(`UPDATE t SET a = 1 WHERE id = ${id}`);',
    'await db.transaction(async (trx) => { await trx.insert(t).values({ id }); });',
    "await kysely.deleteFrom('t').where('id', '=', id).execute();",
    "await pool.query('insert into t values ($1)', [id]);",
    "await collection.updateOne({ id }, { $set: { a: 1 } });",
    "await resend.emails.send({ to: id, html: 'x' });",
    'await stripe.refunds.create({ charge: id });',
    "await fetch('https://api.example.com/things', { method: 'DELETE' });",
    'await Promise.all([id].map(async (x) => prisma.post.delete({ where: { id: x } })));',
    'const inner = async () => { await prisma.post.deleteMany(); };\nawait inner();',
    'startTransition(async () => { await prisma.post.deleteMany(); });',
    "await clerkClient.users.updateUser(id, { publicMetadata: { role: 'admin' } });",
  ]) await is('vulnerable', write);
  for (const read of [
    "revalidatePath('/x');",
    "await fetch('https://api.example.com/things');",
    "await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', { method: 'POST' });",
    "await supabase.from('t').select('*');",
    "const m = new Map(); m.delete(id);",
    "const db = new Set(); db.delete(id);",
    "(await cookies()).delete('x');",
    "formData.delete('x');",
    'await supabase.auth.signOut();',
    "await prisma.$queryRaw`select * from t`;",
    'const s = z.object({}).parse(formData);',
  ]) await is('safe', read);
});

test('an rpc that the database itself checks is not a block', async () => {
  const files = { 'supabase/migrations/1.sql': 'create function public.add_item(a int) returns void language sql as $$ insert into t values (auth.uid()) $$;' };
  await is('ambiguous', "await supabase.rpc('add_item', { a: 1 });", { files });
  await is('vulnerable', "await supabase.rpc('wipe_all');", { files });
});

test('public by purpose is narrow', async () => {
  await is('safe', 'await prisma.newsletterSubscriber.create({ data: { id } });');
  await is('safe', "await db.insert(waitlist).values({ id });");
  // "messages" is as often private as public, so that name alone is a question; the project's own list settles it
  await is('ambiguous', "await db.insert(messages).values({ id });");
  await is('safe', "await db.insert(messages).values({ id });", { config: { publicTables: ['messages'] } });
  await is('safe', "await db.insert(waitlist).values({ id });", { config: { publicTables: ['waitlist'] } });
  await is('vulnerable', 'await prisma.leaderboard.create({ data: { id } });');
  await is('vulnerable', 'await prisma.contact.delete({ where: { id } });');
  await is('vulnerable', 'await prisma.feedback.create({ data: {} });\nawait prisma.user.create({ data: {} });');
  await is('ambiguous', "await prisma.contact.create({ data: {} });\nawait resend.emails.send({ to: 'team@example.com' });");
  await is('vulnerable', 'await prisma.contact.create({ data: {} });\nawait resend.emails.send({ to: formData.email });');
});

test('configured helpers: a readable one that checks nothing is not believed, an unreadable one is', async () => {
  const files = { 'lib/g.ts': 'export async function gate() { return 1; }\n' };
  await is('vulnerable', `await gate();\n${WRITE}`, { head: "import { gate } from '@/lib/g';", files, config: { authHelpers: ['gate'] } });
  await is('safe', `await gate();\n${WRITE}`, { head: "import { gate } from 'pkg';", config: { authHelpers: ['gate'] } });
});

test('project objects and classes are followed', async () => {
  const files = {
    'lib/svc.ts': 'class Posts { async remove(id) { await prisma.post.delete({ where: { id } }); } }\nexport const posts = new Posts();\n'
      + 'export const repo = { wipe: async () => { await prisma.post.deleteMany(); } };\n',
  };
  await is('vulnerable', 'await posts.remove(id);', { head: "import { posts } from '@/lib/svc';", files });
  await is('vulnerable', 'await repo.wipe();', { head: "import { repo } from '@/lib/svc';", files });
  await is('vulnerable', 'await svc.repo.wipe();', { head: "import * as svc from '@/lib/svc';", files });
});

test('dynamic imports are followed', async () => {
  const files = { 'lib/u.ts': 'export async function deletePost(id) { await prisma.post.delete({ where: { id } }); }\n' };
  await is('vulnerable', "const { deletePost } = await import('@/lib/u');\nawait deletePost(id);", { files });
  await is('vulnerable', "const posts = await import('@/lib/u');\nawait posts.deletePost(id);", { files });
});

test('what VSG cannot follow is could not verify, not silence', async () => {
  await is('ambiguous', 'await repo.posts.remove(id);', { head: "import { repo } from '@/lib/r';", files: { 'lib/r.ts': 'export const repo = makeRepo();\n' } });
  await is('ambiguous', 'await deletePost(id);', { head: "import { deletePost } from '@/lib/gone';" });
  await is('ambiguous', 'const run = { a: async () => { await prisma.post.deleteMany(); } };\nawait run[id]();');
});
