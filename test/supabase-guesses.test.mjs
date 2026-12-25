// The two guesses supabase-static makes (docs/checks/supabase-static.md, "The two guesses"): which tables look private, and whether
// Drizzle or Prisma migrations run against the Supabase database. The expected answers were written before the cases were run.
// 'block': a finding that blocks. 'cnv': "could not verify" (does not block). 'pass': no finding about the table that asks for work.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { run } from '../src/checks/supabase-static/index.mjs';
import { compareRuns } from '../src/core/compare.mjs';
import { makeFinding } from '../src/core/findings.mjs';
import { applyPolicy } from '../src/core/gate.mjs';
import { rm, tmp } from './helpers/index.mjs';

let work;
let n = 0;
before(() => { work = tmp('vsg-supabase-guess-'); });
after(() => rm(work));

const PKG = JSON.stringify({ dependencies: { '@supabase/supabase-js': '^2.0.0' } });

/** The answer VSG gives about public.<table>. */
async function answer(files, table) {
  const dir = path.join(work, `g${n++}`);
  for (const [rel, text] of Object.entries({ 'package.json': PKG, ...files })) {
    fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    fs.writeFileSync(path.join(dir, rel), text);
  }
  const res = await run({ repo: dir, config: {}, flags: {} });
  const findings = applyPolicy(res.findings.map((f) => makeFinding(f, 'supabase-static')));
  const mine = res.findings.map((f, i) => ({ f, blocking: findings[i].blocking })).filter(({ f }) => f.subject === `table:public.${table}`);
  if (mine.some((m) => m.blocking)) return 'block';
  return mine.some((m) => m.f.unverified) ? 'cnv' : 'pass';
}

// ---- guess 1: does an open read of this table matter? Row level security is on and one policy lets everyone read. ----
const openRead = (name, columns, quote = false) => {
  const t = quote ? `public."${name}"` : `public.${name}`;
  return { 'supabase/migrations/0001_m.sql': `create table ${t} (${columns});\nalter table ${t} enable row level security;\ncreate policy p on ${t} for select using (true);\n` };
};
const ID = 'id uuid primary key default gen_random_uuid()';

const PRIVATE_CASES = [
  // about particular people, or secret
  ['customers with only a name and a city', 'customers', openRead('customers', `${ID}, name text, city text`), 'block'],
  ['contacts with an email column', 'contacts', openRead('contacts', `${ID}, full_name text, email text`), 'block'],
  ['messages between a sender and a recipient', 'messages', openRead('messages', `${ID}, sender_id uuid, recipient_id uuid, body text`), 'block'],
  ['a Prisma-style table with camelCase owner column', 'Order', openRead('Order', `id text primary key, "userId" text not null, total int`, true), 'block'],
  ['per-user settings', 'settings', openRead('settings', `${ID}, user_id uuid not null, theme text`), 'block'],
  ['profiles with an email column', 'profiles', openRead('profiles', 'id uuid primary key references auth.users, username text, email text'), 'block'],
  // shared or meant to be public
  ['profiles with only public columns', 'profiles', openRead('profiles', 'id uuid primary key references auth.users, username text, avatar_url text, bio text'), 'pass'],
  ['app settings as key and value', 'settings', openRead('settings', `${ID}, key text, value text`), 'pass'],
  ['a logs table with no owner column', 'logs', openRead('logs', `${ID}, level text, message text, created_at timestamptz`), 'cnv'],
  ['a lookup table named payments_methods_catalog', 'payments_methods_catalog', openRead('payments_methods_catalog', `${ID}, label text, icon_url text`), 'pass'],
  ['a product list', 'products', openRead('products', `${ID}, name text, price_cents int`), 'pass'],
  ['a countries lookup', 'countries', openRead('countries', 'code text primary key, name text'), 'pass'],
];

// ---- guess 2: is the database of the Drizzle or Prisma migrations the Supabase one? The table has no row level security. ----
const TABLE = 'CREATE TABLE "invoices" ("id" serial PRIMARY KEY, "total" integer);\n';
const drizzle = (more = {}) => ({ 'drizzle.config.ts': "export default { out: './drizzle', dialect: 'postgresql', dbCredentials: { url: process.env.DATABASE_URL } };", 'drizzle/0000_a.sql': TABLE, ...more });
const prisma = (more = {}) => ({ 'prisma/migrations/1_a/migration.sql': TABLE, 'prisma/migrations/migration_lock.toml': 'provider = "postgresql"', ...more });
const env = (...lines) => ({ '.env.example': `${lines.join('\n')}\n` });
const DIRECT = 'DATABASE_URL="postgresql://postgres:password@db.abcdefgh.supabase.co:5432/postgres"';
const POOLER = 'DATABASE_URL=postgres://postgres.abcdefgh:[YOUR-PASSWORD]@aws-0-us-east-1.pooler.supabase.com:6543/postgres';
const NEON = 'DATABASE_URL=postgresql://app:password@ep-cool-name-123.us-east-2.aws.neon.tech/neondb?sslmode=require';
const AUTH_ONLY = 'NEXT_PUBLIC_SUPABASE_URL=https://abcdefgh.supabase.co';
const CONFIG = { 'supabase/config.toml': '[auth]\nenabled = true\n' };
const OWN_SQL = { 'supabase/migrations/0001_p.sql': 'create table public.profiles (id uuid primary key);\nalter table public.profiles enable row level security;\n' };

const ORM_CASES = [
  // the Supabase database
  ['Prisma, the example DATABASE_URL points at a Supabase host', prisma(env(DIRECT)), 'block'],
  ['Drizzle, the example DATABASE_URL points at the Supabase pooler', drizzle(env(POOLER)), 'block'],
  ['Drizzle next to Supabase migrations that add a policy to its table', drizzle({ 'supabase/migrations/0001_p.sql': 'create policy p on public.invoices for select to authenticated using (true);\n' }), 'block'],
  ['Drizzle, the code reads the table through supabase-js', drizzle({ 'app/page.ts': "const r = await supabase.from('invoices').select();" }), 'block'],
  ['Prisma with a supabase/config.toml and no other database named', prisma(CONFIG), 'block'],
  ['Prisma, the local Supabase port', prisma(env('DATABASE_URL=postgresql://postgres:postgres@127.0.0.1:54322/postgres')), 'block'],
  // another database, Supabase only for sign-in (or nobody can tell)
  ['Drizzle on Neon, supabase-js only for sign-in', drizzle(env(NEON, AUTH_ONLY)), 'cnv'],
  ['Drizzle on plain Postgres, supabase-js only for sign-in', drizzle(env('DATABASE_URL=postgresql://app:password@localhost:5432/app', AUTH_ONLY)), 'cnv'],
  ['Drizzle on Neon, with a supabase/config.toml for sign-in settings', drizzle({ ...env(NEON, AUTH_ONLY), ...CONFIG }), 'cnv'],
  ['a Supabase client with its own migrations and a second database on Neon', drizzle({ ...env(NEON, AUTH_ONLY), ...OWN_SQL }), 'cnv'],
  ['Prisma on Neon, a Supabase address only in a commented line', prisma(env(NEON, `# ${DIRECT}`)), 'cnv'],
  ['Prisma with no database address at all, supabase-js only for sign-in', prisma(), 'cnv'],
];

for (const [name, table, files, want] of PRIVATE_CASES) {
  test(`private-looking: ${name} -> ${want}`, async () => assert.equal(await answer(files, table), want));
}
for (const [name, files, want] of ORM_CASES) {
  test(`which database: ${name} -> ${want}`, async () => assert.equal(await answer(files, 'invoices'), want));
}

// ---- the one item for tables the code uses and no SQL creates ----
const RUNTIME = { end: { checksDigest: 'same' } };
async function record(files) {
  const dir = path.join(work, `u${n++}`);
  for (const [rel, text] of Object.entries({ 'package.json': PKG, ...files })) {
    fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    fs.writeFileSync(path.join(dir, rel), text);
  }
  const res = await run({ repo: dir, config: {}, flags: {} });
  const findings = applyPolicy(res.findings.map((f) => makeFinding(f, 'supabase-static')));
  return { dir, res, doc: { vsgVersion: '1', mode: 'scan', runtimeSnapshot: RUNTIME, findings, coverage: [{ id: 'supabase-static', status: 'ran', reason: '', subjects: res.subjects }] } };
}
const ITEM = 'project:supabase-tables-without-sql';
const uses = (...names) => ({ 'app/data.ts': names.map((t) => `await supabase.from('${t}').select();`).join('\n') });
const protectedTable = (t) => `create table public.${t} (id int primary key);\nalter table public.${t} enable row level security;\n`;
const sql = (body) => ({ 'supabase/migrations/0001_m.sql': protectedTable('base') + body });
const compared = (a, b) => compareRuns(a.doc, b.doc, { repo: b.dir, scopedFiles: new Set(['app/data.ts', 'supabase/migrations/0001_m.sql']) }).items;
const about = (items, title) => items.find((i) => (i.previous ?? i.current).title.includes(title));

test('the tables listed by the item are in name order, whatever order the code uses them in', async () => {
  const one = await record({ ...uses('zebra', 'apple', 'mango'), ...sql('') });
  const two = await record({ ...uses('mango', 'zebra', 'apple'), ...sql('') });
  for (const r of [one, two]) {
    const item = r.res.findings.find((f) => f.subject === ITEM);
    assert.match(item.description, /apple, mango, zebra/);
    assert.match(item.fix, /public\.apple .*public\.mango .*public\.zebra /);
  }
});

test('a table that gets a migration is judged on its own, and the old item is never called fixed', async () => {
  const before = await record({ ...uses('posts', 'orders'), ...sql('') });
  const open = await record({ ...uses('posts', 'orders'), ...sql('create table public.orders (id int primary key);\n') });
  const half = compared(before, open);
  assert.equal(about(half, 'no SQL for some').state, 'still_present');
  assert.equal(about(half, 'public.orders').state, 'new');
  for (const after of [
    // every listed table now has SQL, one of them still open
    await record({ ...uses('posts', 'orders'), ...sql(`create table public.orders (id int primary key);\n${protectedTable('posts')}`) }),
    // every listed table now has SQL that protects it
    await record({ ...uses('posts', 'orders'), ...sql(protectedTable('orders') + protectedTable('posts')) }),
    // the code stopped naming them: nothing shows the tables are protected
    await record({ ...uses('base'), ...sql('') }),
  ]) assert.notEqual(about(compared(before, after), 'no SQL for some').state, 'fixed');
});

test('the "no migrations" item is not called fixed while a table the code uses still has no SQL', async () => {
  const before = await record(uses('posts', 'orders'));
  const after = await record({ ...uses('posts', 'orders'), ...sql(protectedTable('orders')) });
  assert.notEqual(about(compared(before, after), 'found no migrations').state, 'fixed');
});
