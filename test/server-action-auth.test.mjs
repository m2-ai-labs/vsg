// Unit cases for server-action-auth that the fixture set does not cover.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import * as check from '../src/checks/server-action-auth/index.mjs';

/** Runs the check over a throwaway project made of the given files. */
async function scan(files, authHelpers = []) {
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), 'vsg-saa-'));
  try {
    for (const [rel, text] of Object.entries(files)) {
      fs.mkdirSync(path.dirname(path.join(repo, rel)), { recursive: true });
      fs.writeFileSync(path.join(repo, rel), text);
    }
    return await check.run({ repo, detection: { nextjs: true }, config: { authHelpers } });
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
}

const SERVER = "'use server';\n";
// findings by key, then the actions the check names in its note because it could not tell who may call them
const keys = async (files, helpers) => {
  const result = await scan(files, helpers);
  const noted = /guarded, not traced: [^:]*: (.*)$/.exec(result.reason ?? '')?.[1]?.split(', ') ?? [];
  return [...result.findings.map((f) => f.key), ...noted.map((name) => `could-not-tell:action:${name}`)];
};
const action = (body, head = '') => keys({ 'app/actions.ts': `${SERVER}${head}\nexport async function act(id, flag) {\n${body}\n}\n` });
const BAD = ['nextjs-action-write-no-auth:action:app/actions.ts#act'];
const UNSURE = ['nextjs-action-auth-unverified:action:app/actions.ts#act'];
const NOTED = ['could-not-tell:action:app/actions.ts#act'];
const WRITE = "await db.delete(posts);";

test('applies only to Next.js projects', () => {
  assert.equal(check.applies({ detection: { nextjs: true } }), true);
  assert.equal(check.applies({ detection: { nextjs: false } }).applies, false);
});

test('a non-exported function in a use server module is not an action', async () => {
  assert.deepEqual(await keys({ 'app/actions.ts': `${SERVER}async function helper() { ${WRITE} }\n` }), []);
});

test('an action with only reads is silent', async () => {
  assert.deepEqual(await action("return supabase.from('posts').select('*').eq('id', id);"), []);
  assert.deepEqual(await action('return prisma.post.findMany();'), []);
});

test('a write after an early-return guard is safe', async () => {
  assert.deepEqual(await action(`const session = await getServerSession();\nif (!session) return;\n${WRITE}`), []);
  assert.deepEqual(await action(`await requireAdmin();\ntry { await Promise.all([1].map(async () => { ${WRITE} })); } catch {}`), []);
});

test('a name from authHelpers never blocks, and the handler it excused is named', async () => {
  const files = { 'app/actions.ts': `${SERVER}import { gate } from 'some-package';\nexport async function act() { await gate(); ${WRITE} }\n` };
  assert.deepEqual(await keys(files), BAD);
  const result = await scan(files, ['gate']);
  assert.deepEqual(result.findings.map((f) => f.key), UNSURE);
  assert.match(result.findings[0].description, /lists gate under authHelpers/);
  assert.deepEqual(result.subjects.map((s) => s.state), ['unverified']);
});

test('chained calls after the write do not hide it', async () => {
  assert.deepEqual(await action("await supabase.from('posts').update({ title: 'x' }).eq('id', id).select();"), BAD);
  assert.deepEqual(await action('await ctx.db.update(posts).set({ a: 1 }).where(eq(posts.id, id));'), BAD);
  assert.deepEqual(await action("await prisma.post.deleteMany();"), BAD);
});

test('a user id used as a filter without a null test is could not verify', async () => {
  assert.deepEqual(await action('await db.delete(posts).where(eq(posts.ownerId, (await getCurrentUser()).id));'), UNSURE);
});

test('a library file without the directive is ignored', async () => {
  assert.deepEqual(await keys({ 'lib/data.ts': `export async function wipe() { ${WRITE} }\n` }), []);
});

test('test files are ignored', async () => {
  assert.deepEqual(await keys({ 'app/actions.test.ts': `${SERVER}export async function act() { ${WRITE} }\n` }), []);
});

test('every export form is an action', async () => {
  const source = `${SERVER}
export const arrow = async () => { ${WRITE} };
export const expression = async function () { ${WRITE} };
async function local() { ${WRITE} }
export { local as renamed };
const chosen = async () => { ${WRITE} };
export default chosen;
`;
  assert.deepEqual(await keys({ 'app/actions.js': source }), ['arrow', 'expression', 'renamed', 'chosen'].map((n) => `nextjs-action-write-no-auth:action:app/actions.js#${n}`));
});

test('anonymous inline actions are named after their component and keys stay unique', async () => {
  const inline = `async () => { 'use server'; ${WRITE} }`;
  const source = `export default function Page() {\n  return <div><form action={${inline}} /><form action={${inline}} /></div>;\n}\n`;
  assert.deepEqual(await keys({ 'app/page.jsx': source }), ['nextjs-action-write-no-auth:action:app/page.jsx#Page:inline', 'nextjs-action-write-no-auth:action:app/page.jsx#Page:inline:2']);
});

test('a check that may be skipped is ambiguous, not safe', async () => {
  assert.deepEqual(await action(`if (flag) await requireUser();\n${WRITE}`), UNSURE);
  assert.deepEqual(await action(`flag && (await requireUser());\n${WRITE}`), UNSURE);
  assert.deepEqual(await action(`try { await requireUser(); } catch {}\n${WRITE}`), UNSURE);
});

test('a check after the write does not count', async () => {
  assert.deepEqual(await action(`${WRITE}\nawait requireUser();`), BAD);
});

test('local helpers: same file, relative import, namespace import and monorepo alias', async () => {
  const who = 'async function who() { const { data } = await supabase.auth.getUser(); return data.user; }';
  assert.deepEqual(await action(`if (!(await who())) return;\n${WRITE}`, who), []);
  assert.deepEqual(await action(`await who();\n${WRITE}`, who), BAD);
  assert.deepEqual(await action(`await who();\n${WRITE}`, 'async function who() { return 1; }'), BAD);
  const helper = 'export const who = cache(async () => auth());\n';
  const call = (head, name) => `${SERVER}${head}\nexport async function act() { if (!(await ${name}())) return; ${WRITE} }\n`;
  assert.deepEqual(await keys({ 'app/actions.ts': call("import { who } from './who';", 'who'), 'app/who.ts': helper }), []);
  assert.deepEqual(await keys({ 'app/actions.ts': call("import * as session from './who';", 'session.who'), 'app/who.ts': helper }), []);
  assert.deepEqual(await keys({
    'apps/web/package.json': '{}',
    'apps/web/app/actions.ts': call("import {\n  who,\n} from '@/lib/who';", 'who'),
    'apps/web/lib/who.ts': helper,
  }), []);
});

test('guard-like names: unreadable is ambiguous, readable with no sign-in check is vulnerable', async () => {
  assert.deepEqual(await action(`await checkCaller();\n${WRITE}`, "import { checkCaller } from 'some-package';"), NOTED);
  assert.deepEqual(await action(`await log();\n${WRITE}`, "import { log } from 'some-package';"), BAD);
  const files = {
    'app/actions.ts': `${SERVER}import { validateInput } from './v';\nexport async function act(x) { validateInput(x); ${WRITE} }\n`,
    'app/v.ts': 'export function validateInput(x) { return Boolean(x); }\n',
  };
  assert.deepEqual(await keys(files), BAD);
});

test('an unparseable file that mentions use server is reported, and repeated runs match', async () => {
  const files = { 'app/broken.ts': `${SERVER}export async function ( {{{ \n`, 'app/actions.ts': `${SERVER}export async function act() { ${WRITE} }\n` };
  const first = await scan(files);
  assert.match(first.reason, /^degraded: could not parse app\/broken\.ts/);
  assert.deepEqual(first.findings.map((f) => [f.ruleId, f.location.file, f.unverified === true]), [
    ['nextjs-action-write-no-auth', 'app/actions.ts', false],
    ['nextjs-action-auth-unverified', 'app/broken.ts', true],
  ]);
  assert.equal(JSON.stringify(await scan(files)), JSON.stringify(first));
});

test('every finding has the five parts and no em-dash', async () => {
  const result = await scan({ 'app/actions.ts': `${SERVER}export async function a() { ${WRITE} }\nexport async function b(f) { if (f) await auth(); ${WRITE} }\n` });
  assert.equal(result.findings.length, 2);
  for (const f of result.findings) {
    for (const part of ['title', 'description', 'impact', 'fix', 'verify']) assert.ok(f[part], part);
    assert.doesNotMatch(JSON.stringify(f), /\u2014/);
  }
});

test('subjects list every examined action with its state, and keys are built from them', async () => {
  const result = await scan({ 'app/actions.ts': `${SERVER}export async function read() { return 1; }\nexport async function open() { ${WRITE} }\nexport async function maybe(f) { if (f) await requireUser(); ${WRITE} }\nimport { wrap } from 'some-package';\nexport const built = wrap(async () => { ${WRITE} });\n` });
  assert.deepEqual(result.subjects, [
    { id: 'action:app/actions.ts#read', file: 'app/actions.ts', state: 'safe' },
    { id: 'action:app/actions.ts#open', file: 'app/actions.ts', state: 'vulnerable' },
    { id: 'action:app/actions.ts#maybe', file: 'app/actions.ts', state: 'unverified' },
    { id: 'action:app/actions.ts#built', file: 'app/actions.ts', state: 'unverified' },
  ]);
  for (const f of result.findings) assert.equal(f.key, `${f.ruleId}:${f.subject}`);
  assert.match(result.reason, /guarded, not traced: this server action: app\/actions\.ts#built$/);
});

test('a write moved into a helper file stays on the same subject; a renamed action is a new one', async () => {
  const helper = { 'lib/invoices.ts': 'export async function removeInvoice(id) { await db.delete(invoices); }\n' };
  const moved = await scan({ 'app/actions.ts': `${SERVER}import { removeInvoice } from '@/lib/invoices';\nexport async function deleteInvoice(id) { await removeInvoice(id); }\n`, ...helper });
  assert.deepEqual(moved.subjects.map((s) => [s.id, s.state]), [['action:app/actions.ts#deleteInvoice', 'vulnerable']]);
});

test('actions exported again from another file or through export * are judged', async () => {
  const lib = { 'lib/impl.ts': `export async function wipe() { ${WRITE} }\nexport async function ok() { await requireUser(); ${WRITE} }\n` };
  assert.deepEqual(await keys({ 'app/actions.ts': `${SERVER}export { wipe, ok } from '@/lib/impl';\n`, ...lib }), ['nextjs-action-write-no-auth:action:app/actions.ts#wipe']);
  assert.deepEqual(await keys({ 'app/actions.ts': `${SERVER}export * from '@/lib/impl';\n`, ...lib }), ['nextjs-action-write-no-auth:action:app/actions.ts#wipe']);
  // the other file is itself an actions file: judged there, once
  assert.deepEqual(await keys({ 'app/actions.ts': `${SERVER}export * from './impl';\n`, 'app/impl.ts': `${SERVER}export async function wipe() { ${WRITE} }\n` }),
    ['nextjs-action-write-no-auth:action:app/impl.ts#wipe']);
});

test('a refusal handed back by a guard helper counts as a test', async () => {
  const head = "async function guard() { const session = await getServerSession(); if (!session) return new Response('no', { status: 401 }); return session; }";
  assert.deepEqual(await action(`const s = await guard();\nif (s instanceof Response) return s;\n${WRITE}`, head), []);
  assert.deepEqual(await action(`await guard();\n${WRITE}`, head), BAD);
});

test('a configured helper that is not a sign-in check is reported once', async () => {
  const files = {
    'lib/c.ts': 'export async function createClient() { return {}; }\n',
    'app/actions.ts': `${SERVER}import { createClient } from '@/lib/c';\nexport async function a() { await createClient(); ${WRITE} }\nexport async function b() { await createClient(); ${WRITE} }\n`,
  };
  const result = await scan(files, ['createClient']);
  assert.deepEqual(result.findings.map((f) => f.key), [
    'nextjs-action-write-no-auth:action:app/actions.ts#a', 'nextjs-action-write-no-auth:action:app/actions.ts#b', 'nextjs-action-auth-unverified:authhelper:createClient',
  ]);
  assert.match(result.findings.at(-1).title, /does not look like a sign-in check/);
});

// ---- await, denial helpers and finally ----

const PRISMA = { 'lib/prisma.ts': "import { PrismaClient } from '@prisma/client';\nexport const prisma = new PrismaClient();\n" };
const DAL = {
  'auth.ts': "import NextAuth from 'next-auth';\nexport const { auth, signIn } = NextAuth({ providers: [] });\n",
  'lib/dal.ts': `import { auth } from '@/auth';
import { redirect } from 'next/navigation';
export async function requireAdmin() { const s = await auth(); if (!s?.user) redirect('/login'); return s.user; }
export const unauthorized = () => ({ error: 'no' });
export function guard() { return requireAdmin(); }`,
};
const HEAD = "import { auth } from '@/auth';\nimport { requireAdmin, unauthorized, guard } from '@/lib/dal';\nimport { prisma } from '@/lib/prisma';";
const DELETE = 'await prisma.post.delete({ where: { id } });';
const dal = (body, head = HEAD) => keys({ 'app/actions.ts': `${SERVER}${head}\nexport async function act(id, flag) {\n${body}\n}\n`, ...PRISMA, ...DAL });

test('a sign-in lookup or helper that is not awaited is not a check', async () => {
  assert.deepEqual(await dal(`const s = auth(); if (!s) throw new Error('no'); ${DELETE}`), BAD);
  assert.deepEqual(await dal(`requireAdmin(); ${DELETE}`), BAD);
  assert.deepEqual(await dal(`guard(); ${DELETE}`), BAD);
  assert.deepEqual(await dal(`requireAdmin().catch(() => {}); ${DELETE}`), BAD);
  assert.deepEqual(await dal(`await requireAdmin().catch(() => null); ${DELETE}`), BAD);
  assert.deepEqual(await dal(`const s = getServerSession(); if (!s) return; ${DELETE}`, `${HEAD}\nimport { getServerSession } from 'next-auth';`), BAD);
});

test('an awaited, returned or chained check still counts', async () => {
  assert.deepEqual(await dal(`await guard(); ${DELETE}`), []);
  assert.deepEqual(await dal(`const p = auth(); const s = await p; if (!s?.user) return; ${DELETE}`), []);
  assert.deepEqual(await dal(`const [s] = await Promise.all([auth(), 1]); if (!s?.user) return; ${DELETE}`), []);
  assert.deepEqual(await dal(`await Promise.all([requireAdmin(), 1]); ${DELETE}`), []);
  assert.deepEqual(await dal(`return requireAdmin().then(() => prisma.post.delete({ where: { id } }));`), []);
  assert.deepEqual(await dal(`await requireAdmin().catch(() => redirect('/login')); ${DELETE}`, `${HEAD}\nimport { redirect } from 'next/navigation';`), []);
  assert.deepEqual(await dal(`const u = (await requireAdmin()).id; ${DELETE}`), []);
  // older Clerk: auth() answers at once, and reading userId off it still works
  assert.deepEqual(await dal(`const { userId } = auth(); if (!userId) return; ${DELETE}`, "import { auth } from '@clerk/nextjs/server';\nimport { prisma } from '@/lib/prisma';"), []);
  assert.deepEqual(await dal(`auth().protect(); ${DELETE}`, "import { auth } from '@clerk/nextjs/server';\nimport { prisma } from '@/lib/prisma';"), []);
});

test('an unread helper without await is could not verify', async () => {
  assert.deepEqual(await dal(`requireStaff(); ${DELETE}`, `${HEAD}\nimport { requireStaff } from 'some-package';`), NOTED);
});

test('a denial counts by what it does, not by its name', async () => {
  // a project function named unauthorized() that only returns an object stops nothing
  assert.deepEqual(await dal(`const s = await auth(); if (!s?.user) unauthorized(); ${DELETE}`), UNSURE);
  assert.deepEqual(await dal(`const s = await auth(); if (!s?.user) unauthorized(); ${DELETE}`, "import { auth } from '@/auth';\nimport { unauthorized } from 'next/navigation';\nimport { prisma } from '@/lib/prisma';"), []);
});

test('a write in finally runs even when the check inside try threw', async () => {
  assert.deepEqual(await dal(`try { await requireAdmin(); } finally { ${DELETE} }`), BAD);
});

test('writes to key-value, blob, document and SQL stores are seen, and .mts files are read', async () => {
  const stores = [
    ["import { kv } from '@vercel/kv';", "await kv.set('plan:' + id, flag);"],
    ["import { del } from '@vercel/blob';", 'await del(id);'],
    ["import { createClient } from '@libsql/client';\nconst turso = createClient({});", "await turso.execute({ sql: 'DELETE FROM n WHERE id = ?', args: [id] });"],
    ["import { createClient } from '@libsql/client';\nconst turso = createClient({});", "await turso.execute('DELETE FROM n WHERE id = ' + id);"],
    ["import Database from 'better-sqlite3';\nconst sqlite = new Database('a.db');", "sqlite.prepare('DELETE FROM n WHERE id = ?').run(id);"],
    ["import { getFirestore } from 'firebase-admin/firestore';", "await getFirestore().collection('u').doc(id).set({ role: flag });"],
    ["import knex from 'knex';\nconst k = knex({});", "await k('accounts').where({ id }).del();"],
  ];
  for (const [head, body] of stores) assert.deepEqual(await action(body, head), BAD, body);
  assert.deepEqual(await keys({ 'app/actions.mts': `${SERVER}export async function act() { ${WRITE} }\n` }), ['nextjs-action-write-no-auth:action:app/actions.mts#act']);
});

// ---- public by design ----

test('actions that are public by design are could not verify, not a block', async () => {
  const head = "import bcrypt from 'bcryptjs';\nimport Stripe from 'stripe';\nimport { Resend } from 'resend';\nimport { prisma } from '@/lib/prisma';\nconst stripe = new Stripe(k);\nconst resend = new Resend(k);";
  const bodies = [
    "const hash = await bcrypt.hash(flag, 10); await prisma.user.create({ data: { email: id, password: hash } });",
    "await prisma.passwordResetToken.create({ data: { token: t } }); await resend.emails.send({ to: id });",
    "await stripe.checkout.sessions.create({ mode: 'payment' });",
    "await prisma.subscriber.update({ where: { unsubscribeToken: id }, data: { off: true } });",
    "await prisma.demoRequest.create({ data: { email: id } });",
    "await prisma.inquiry.create({ data: { body: id } });",
  ];
  // a write found by a token from the request is a guard VSG cannot judge: named in the note, not listed as a finding
  for (const body of bodies) assert.deepEqual(await action(body, head), /unsubscribeToken/.test(body) ? NOTED : UNSURE, body);
});

test('the public shapes do not cover a write that reaches further', async () => {
  const head = "import bcrypt from 'bcryptjs';\nimport Stripe from 'stripe';\nimport { prisma } from '@/lib/prisma';\nconst stripe = new Stripe(k);";
  const bodies = [
    // a password is hashed, but the caller names whose account changes
    "const hash = await bcrypt.hash(flag, 10); await prisma.user.update({ where: { id }, data: { password: hash } });",
    // the caller could make an administrator
    "const hash = await bcrypt.hash(flag, 10); await prisma.user.create({ data: { password: hash, role: id } });",
    "await stripe.checkout.sessions.create({ customer: id });",
    "await stripe.refunds.create({ payment_intent: id });",
    "await prisma.post.update({ where: { id }, data: {} });",
  ];
  for (const body of bodies) assert.deepEqual(await action(body, head), BAD, body);
});

test('authHelpers never accepts a built-in or a response helper', async () => {
  const files = { 'app/actions.ts': `${SERVER}import { NextResponse } from 'next/server';\nexport async function act(req) { await req.json(); String(req); NextResponse.json({}); Response.json({}); ${WRITE} }\n` };
  assert.deepEqual(await keys(files, ['json', 'String']), BAD);
  const result = await scan({ 'app/actions.ts': `${SERVER}import { gate } from 'pkg';\nexport async function act() { ${WRITE} }\n` }, ['gate', 'json']);
  assert.deepEqual(result.findings.map((f) => f.key), BAD);
  assert.doesNotMatch(result.findings[0].fix, /authHelpers/);
});
