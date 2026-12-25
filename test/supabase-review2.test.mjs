// Cases from the second independent review (items 11, 13, 18 and 19): each one was missed or
// wrongly blocked before. Synthetic projects only.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { run } from '../src/checks/supabase-static/index.mjs';
import { makeFinding } from '../src/core/findings.mjs';
import { applyPolicy } from '../src/core/gate.mjs';
import { rm, tmp } from './helpers/index.mjs';

let work;
let n = 0;
before(() => { work = tmp('vsg-supabase-r2-'); });
after(() => rm(work));

const PKG = JSON.stringify({ dependencies: { '@supabase/supabase-js': '^2.0.0' } });
async function scan(files) {
  const dir = path.join(work, `r${n++}`);
  for (const [rel, text] of Object.entries({ 'package.json': PKG, ...files })) {
    fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    fs.writeFileSync(path.join(dir, rel), text);
  }
  const res = await run({ repo: dir, config: {}, flags: {} });
  const findings = applyPolicy(res.findings.map((f) => makeFinding(f, 'supabase-static')));
  const of = (test) => res.findings.filter(test).map((f) => f.subject.replace(/^\w+:(?:public\.)?/, '')).sort();
  return {
    res,
    findings,
    blocked: of((f, i) => findings[i]?.blocking ?? false),
    rules: res.findings.map((f) => f.ruleId).sort(),
    unverified: of((f) => f.unverified),
  };
}
const M = (sql, more = {}) => ({ 'supabase/migrations/0001_m.sql': sql, ...more });
const owned = (name) => `create table public.${name} (id uuid primary key, user_id uuid not null, body text);\n`;
const rlsOn = (name) => `alter table public.${name} enable row level security;\n`;
const loop = (where, stmt = "execute format('alter table public.%I enable row level security', t);") => `do $$ declare t text; begin
  for t in select tablename from pg_tables where ${where} loop ${stmt} end loop; end $$;\n`;
const THREE = owned('profiles') + owned('orders') + owned('payment_methods');

// ---- 11: dynamic SQL ----
test('a list kept in a variable protects exactly the listed tables', async () => {
  const r = await scan(M(`${THREE}do $$ declare tables text[] := array['profiles', 'orders']; t text; begin
    foreach t in array tables loop execute format('alter table public.%I enable row level security', t); end loop; end $$;`));
  assert.deepEqual(r.blocked, ['payment_methods']);
  assert.deepEqual(r.unverified, []);
});

test('other ways of naming the tables are read: unnest, IN, VALUES, joined text, a called helper', async () => {
  for (const body of [
    "do $$ declare t text; begin for t in select unnest(array['orders', 'profiles']) loop execute format('alter table %I enable row level security', t); end loop; end $$;",
    "do $$ declare t text; begin for t in values ('orders'), ('profiles') loop execute format('alter table %I enable row level security', t); end loop; end $$;",
    "do $$ declare t text; begin foreach t in array array['orders','profiles'] loop execute 'alter table public.' || quote_ident(t) || ' enable row level security'; end loop; end $$;",
    loop("schemaname = 'public' and tablename in ('orders', 'profiles')"),
  ]) assert.deepEqual((await scan(M(`${THREE}${body}`))).blocked, ['payment_methods'], body);
  const concat = await scan(M(`${owned('d01')}${owned('d02')}do $$ begin execute 'alter table public.' || quote_ident('d01') || ' enable row level security'; end $$;`));
  assert.deepEqual(concat.blocked, ['d02']);
  assert.deepEqual(concat.unverified, []);
  const helper = await scan(M(`${owned('orders')}${owned('notes')}create function public.lock_it(tbl text) returns void language plpgsql as $$
    begin execute format('alter table public.%I enable row level security', tbl); end $$;
    select public.lock_it('orders');`));
  assert.deepEqual(helper.blocked, ['notes']);
  assert.deepEqual(helper.unverified, ['orders']);
});

test('a query over all tables of a schema covers the tables that exist at that point, also in parentheses', async () => {
  const r = await scan(M(`${owned('a')}do $$ declare r record; begin for r in (select tablename from pg_tables where schemaname = 'public') loop
    execute format('alter table public.%I enable row level security', r.tablename); end loop; end $$;\n${owned('later')}`));
  assert.deepEqual(r.blocked, ['later']);
  assert.deepEqual(r.unverified, []);
});

test('name filters are worked out; a filter VSG cannot work out leaves tables blocking with a note', async () => {
  const like = await scan(M(`${owned('orders')}${owned('tenant_a')}${loop("schemaname = 'public' and tablename like 'tenant_%'")}`));
  assert.deepEqual(like.blocked, ['orders']);
  const except = await scan(M(`${owned('orders')}${owned('spatial_ref')}${loop("schemaname = 'public' and tablename <> all(array['spatial_ref'])")}`));
  assert.deepEqual(except.blocked, ['spatial_ref']);
  const unknown = await scan(M(`${owned('orders')}${loop("schemaname = 'public' and obj_description(tablename::regclass) is null")}`));
  assert.deepEqual(unknown.blocked, ['orders']);
  assert.match(unknown.res.findings[0].description, /could not read which tables it changes/);
});

test('a loop that also creates an open policy is read for each table', async () => {
  const r = await scan(M(`${owned('a')}do $$ declare t text; begin foreach t in array array['a'] loop
    execute format('alter table public.%I enable row level security', t);
    execute format('create policy "all" on public.%I for all using (true)', t); end loop; end $$;`));
  assert.deepEqual(r.rules, ['supabase-policy-allows-everyone']);
});

// ---- 13: things the check never saw ----
test('a custom schema the API serves is judged, from config.toml or from .schema() in the code', async () => {
  const sql = 'create schema api; grant usage on schema api to anon, authenticated; create table api.customers (id uuid, user_id uuid); grant all on api.customers to anon, authenticated;';
  const config = await scan(M(sql, { 'supabase/config.toml': '[api]\nschemas = ["public", "api"]\n' }));
  assert.deepEqual(config.blocked, ['api.customers']);
  const code = await scan(M(sql, { 'src/a.ts': "export const q = (db) => db.schema('api').from('customers').select();" }));
  assert.deepEqual(code.blocked, ['api.customers']);
  assert.deepEqual((await scan(M(sql))).blocked, [], 'not exposed');
  const noGrant = await scan(M('create schema api; create table api.t (id int);', { 'supabase/config.toml': '[api]\nschemas = ["api"]\n' }));
  assert.deepEqual([noGrant.blocked, noGrant.unverified], [[], ['api.t']]);
});

test('Drizzle, Prisma and nested migration folders are read', async () => {
  const drizzle = await scan({ 'supabase/config.toml': 'project_id = "x"', 'drizzle/0000_init.sql': 'CREATE TABLE "orders" ("id" uuid PRIMARY KEY, "user_id" uuid);\n--> statement-breakpoint\n' });
  assert.deepEqual(drizzle.blocked, ['orders']);
  const enabledLater = await scan(M(rlsOn('orders'), { 'drizzle/0000_init.sql': 'CREATE TABLE "orders" ("id" uuid PRIMARY KEY);' }));
  assert.deepEqual(enabledLater.res.findings, [], 'the Supabase SQL comes after the Drizzle SQL');
  const prisma = await scan({
    '.env.example': 'DATABASE_URL="postgresql://postgres:pw@db.abcdefgh.supabase.co:5432/postgres"',
    'prisma/migrations/20260101_init/migration.sql': 'CREATE TABLE "User" ("id" TEXT NOT NULL);',
  });
  assert.deepEqual(prisma.blocked, ['User']);
  const elsewhere = await scan({ 'prisma/migrations/20260101_init/migration.sql': 'CREATE TABLE "User" ("id" TEXT NOT NULL);' });
  assert.deepEqual([elsewhere.blocked, elsewhere.unverified], [[], ['User']], 'nothing says this database is Supabase');
  const sqlite = await scan({ 'drizzle.config.ts': "export default { dialect: 'sqlite', out: './drizzle' };", 'drizzle/0000.sql': 'CREATE TABLE `t` (`id` integer);' });
  assert.equal(sqlite.blocked.length, 0);
  const nested = await scan({ 'supabase/migrations/20260101_init/migration.sql': 'create table public.n01 (id int, user_id uuid);' });
  assert.deepEqual(nested.blocked, ['n01']);
});

test('tables the code uses, or other SQL creates, without any migration give one non-blocking item', async () => {
  const r = await scan(M(`create table public.profiles (id uuid primary key); ${rlsOn('profiles')}`, {
    'app/page.tsx': "const a = s.from('invoices').select(); const b = s.from('profiles'); const c = s.storage.from('avatars');",
    'database/schema.sql': 'create table public.n03 (id uuid);',
  }));
  assert.equal(r.findings.length, 1);
  const [f] = r.findings;
  assert.deepEqual([f.blocking, f.unverified], [false, true]);
  assert.match(f.description, /invoices/);
  assert.match(f.description, /n03 \(database\/schema\.sql\)/);
  assert.doesNotMatch(f.description, /avatars|profiles/);
});

test('"select into" makes a table', async () => {
  assert.deepEqual((await scan(M('select id, email into public.backup_users from auth.users;'))).blocked, ['backup_users']);
});

// ---- 13: open policies ----
const policyOn = (clause) => M(`${owned('t')}${rlsOn('t')}create policy p on public.t ${clause};`);

test('conditions that are always true, or only ask for a signed-in user, are findings', async () => {
  for (const clause of [
    'for select using (true = true)', 'for select using (user_id is not null)', 'for select using (user_id = user_id)',
    'for all using (auth.uid() = user_id or true)', 'for select using (auth.uid() = auth.uid())', 'for select using ((select true))',
    "for select using (auth.role() in ('authenticated', 'anon'))", 'for select using (true::boolean)', 'for select using (not false)',
    'for select using (auth.jwt() is not null)', "for all using ((auth.jwt() -> 'user_metadata' ->> 'role') = 'admin')",
    'for delete to anon using (body is not null)',
  ]) assert.deepEqual((await scan(policyOn(clause))).blocked, ['t'], clause);
  const insert = await scan(M(`${owned('t')}${rlsOn('t')}create policy i on public.t for insert to authenticated with check (true);
    create policy r on public.t for select to authenticated using (auth.uid() = user_id);`));
  assert.deepEqual(insert.blocked, ['t']);
});

test('conditions that check the caller or the server role stay quiet', async () => {
  for (const clause of [
    'for all using (auth.uid() = user_id)', "for all using (auth.role() = 'service_role')", 'for select using (false)',
    "for delete using (auth.uid() = user_id and body is not null)", "for all using ((auth.jwt() -> 'app_metadata' ->> 'role') = 'admin')",
  ]) assert.deepEqual((await scan(policyOn(clause))).blocked, [], clause);
});

test('writes open to every signed-in user block on any table; reads block when the table looks private', async () => {
  const plain = `create table public.lookup (code text, label text); ${rlsOn('lookup')}`;
  assert.deepEqual((await scan(M(`${plain}create policy w on public.lookup for delete to authenticated using (true);`))).blocked, ['lookup']);
  assert.deepEqual((await scan(M(`${plain}create policy r on public.lookup for select to authenticated using (true);`))).blocked, []);
  const people = `create table public.subscribers (id int, email text); ${rlsOn('subscribers')}create policy r on public.subscribers for select using (true);`;
  assert.deepEqual((await scan(M(people))).blocked, ['subscribers']);
  assert.deepEqual((await scan(M(people, { 'vsg.config.json': '{}' }))).blocked, ['subscribers']);
});

// ---- 13: views, functions, storage ----
test('security definer functions that never ask who is calling', async () => {
  const sql = `create table public.accounts (id uuid, user_id uuid, balance numeric); ${rlsOn('accounts')}
create function public.all_users() returns setof auth.users language sql security definer set search_path = '' as $$ select * from auth.users $$;
create function public.delete_user(uid uuid) returns void language sql security definer set search_path = '' as $$ delete from auth.users where id = uid $$;
create function public.set_balance(acct uuid, amount numeric) returns void language plpgsql security definer set search_path = public as $$ begin update public.accounts set balance = amount where id = acct; end $$;
create function public.log_visit() returns void language sql security definer set search_path = '' as $$ insert into public.visits default values $$;
create function public.mine() returns setof public.accounts language sql security definer set search_path = '' as $$ select * from public.accounts where user_id = auth.uid() $$;`;
  const r = await scan(M(sql));
  assert.deepEqual(r.blocked, ['all_users', 'delete_user', 'set_balance']);
  assert.deepEqual(r.unverified, ['log_visit']);
});

test('a storage policy that only names a private bucket opens every file in it', async () => {
  const bucket = (id) => `insert into storage.buckets (id, name) values ('${id}', '${id}');\n`;
  for (const clause of ["for select using (bucket_id = 'invoices')", "for insert with check (bucket_id = 'invoices')", "for all using (bucket_id = 'invoices') with check (bucket_id = 'invoices')", "for select to authenticated using (bucket_id = 'invoices')"]) {
    assert.deepEqual((await scan(M(`${bucket('invoices')}create policy p on storage.objects ${clause};`))).blocked, ['storage.objects/p'], clause);
  }
  const starter = await scan(M(`${bucket('avatars')}create policy a on storage.objects for select using (bucket_id = 'avatars');
create policy b on storage.objects for insert with check (bucket_id = 'avatars');
create policy c on storage.objects for update using ((select auth.uid()) = owner) with check (bucket_id = 'avatars');`));
  assert.deepEqual(starter.res.findings, []);
});

// ---- 18: data ----
test('data-only statements and a large seed.sql do not make the check degraded', async () => {
  const r = await scan(M(`create table public.s (id int); ${rlsOn('s')}merge into public.s using (select 1) x on true when matched then delete;
table public.s;`, { 'supabase/seed.sql': `insert into public.s values (1);\n${'-- row\n'.repeat(200_000)}` }));
  assert.ok(!r.res.degraded, r.res.reason);
  assert.equal((await scan(M('frobnicate policy x;'))).res.degraded, true);
});

// ---- 19: Supabase starter templates ----
const STARTER = `create table profiles (id uuid references auth.users not null primary key, username text, avatar_url text);
alter table profiles enable row level security;
create policy "Public profiles are viewable by everyone." on profiles for select using (true);
create policy "Users can insert their own profile." on profiles for insert with check ((select auth.uid()) = id);
create policy "Users can update own profile." on profiles for update using ((select auth.uid()) = id);`;

test('the starter profiles policy is information that lists the public columns, not a block', async () => {
  const r = await scan(M(STARTER));
  assert.deepEqual(r.findings.map((f) => [f.severity, f.blocking]), [['info', false]]);
  assert.match(r.findings[0].description, /id, username, avatar_url/);
  const withEmail = await scan(M(STARTER.replace('username text', 'email text')));
  assert.deepEqual(withEmail.blocked, ['profiles']);
});

test('the starter new-user trigger without search_path is reported and does not block', async () => {
  const fn = (body) => `create function public.handle_new_user() returns trigger as $$ begin ${body} return new; end; $$ language plpgsql security definer;`;
  const own = await scan(M(fn('insert into public.profiles (id) values (new.id);')));
  assert.deepEqual(own.findings.map((f) => [f.severity, f.blocking]), [['medium', false]]);
  const fixed = await scan(M(fn('insert into public.profiles (id) values (new.id);').replace('security definer', "security definer set search_path = ''")));
  assert.deepEqual(fixed.res.findings, []);
  const other = await scan(M(fn('delete from public.accounts where id = new.id;')));
  assert.deepEqual(other.blocked, ['handle_new_user']);
});
