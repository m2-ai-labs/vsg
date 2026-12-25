// Unit cases for supabase-rls-disabled and supabase-rls-unverified that the fixture set does not cover.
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
before(() => { work = tmp('vsg-supabase-rls-'); });
after(() => rm(work));

const PKG = JSON.stringify({ dependencies: { '@supabase/supabase-js': '^2.0.0' } });
function repoWith(files) {
  const dir = path.join(work, `r${n++}`);
  fs.mkdirSync(dir, { recursive: true });
  for (const [rel, text] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    fs.writeFileSync(path.join(dir, rel), text);
  }
  return dir;
}
const scan = (repo) => run({ repo, config: {}, flags: {} });
const rls = async (files) => (await scan(repoWith(files))).findings.filter((f) => f.ruleId.startsWith('supabase-rls-'));
const sql = async (...migrations) => rls(Object.fromEntries(migrations.map((s, i) => [`supabase/migrations/000${i + 1}.sql`, s])));
const ids = (findings) => findings.map((f) => f.ruleId);
const TABLE = 'create table public.t (id int);';

test('revoking only from public, only some privileges or only one role leaves the table exposed', async () => {
  for (const revoke of [
    'revoke all on public.t from public;',
    'revoke all on public.t from anon;',
    'revoke select on public.t from anon, authenticated;',
    'revoke all (id) on public.t from anon, authenticated;',
    'revoke grant option for all on public.t from anon, authenticated;',
  ]) assert.deepEqual(ids(await sql(TABLE, revoke)), ['supabase-rls-disabled'], revoke);
  assert.deepEqual(await sql(TABLE, 'revoke all privileges on all tables in schema public from public, anon, authenticated;'), []);
});

test('a plainly enabled then disabled table stays a finding even when dynamic SQL exists', async () => {
  const found = await sql(
    `${TABLE} alter table public.t enable row level security;`,
    "alter table public.t disable row level security; do $$ begin execute 'alter table x enable row level security'; end $$;",
  );
  assert.deepEqual(ids(found), ['supabase-rls-disabled']);
});

test('a function that enables RLS counts as dynamic SQL only when the migrations call it', async () => {
  const fn = "create function public.lock_all() returns void language plpgsql as $$ begin execute 'alter table public.t enable row level security'; end $$;";
  assert.deepEqual(ids(await sql(TABLE, fn)), ['supabase-rls-disabled'], 'never called');
  for (const call of ['select public.lock_all();', 'select lock_all();', 'do $$ begin perform public.lock_all(); end $$;']) {
    assert.deepEqual(ids(await sql(TABLE, fn, call)), ['supabase-rls-unverified'], call);
  }
});

test('without migrations: one non-blocking project item with all five parts, and the check ran', async () => {
  const repo = repoWith({
    'supabase/config.toml': 'project_id = "x"',
    'supabase/migrations/.gitkeep': '',
    'src/a.tsx': "const a = db.from('zebra');\nconst b = db\n  .from(\"apple\");",
    'src/b.mjs': "db.from('zebra')",
  });
  const res = await scan(repo);
  assert.equal(res.status, 'ran');
  assert.equal(res.findings.length, 1);
  const [f] = applyPolicy(res.findings.map((x) => makeFinding(x, 'supabase-static')));
  assert.deepEqual([f.severity, f.confidence, f.unverified, f.blocking, f.location.file], ['medium', 'low', true, false, undefined]);
  for (const part of ['title', 'description', 'impact', 'fix', 'verify']) assert.ok(f[part], part);
  assert.match(f.title, /^Could not verify:/);
  assert.match(f.description, /apple, zebra/);
});

test('no project item for non-table from() calls, test files, or a project without Supabase', async () => {
  const quiet = {
    'package.json': PKG,
    'src/a.ts': "Buffer.from('abc'); Array.from('abc'); Uint8Array.from('1'); supabase.storage.from('avatars'); supabase.storage\n  .from('docs');",
    'src/a.test.ts': "db.from('t')",
    'tests/b.ts': "db.from('t')",
    'notes.md': "db.from('t')",
  };
  // A project that uses Supabase but has no SQL to read gets one "could not verify" item, not a check that never finishes.
  const quietRun = await scan(repoWith(quiet));
  assert.equal(quietRun.status, 'ran');
  assert.ok(quietRun.findings.length === 1 && quietRun.findings[0].unverified === true, JSON.stringify(quietRun.findings.map((f) => f.title)));
  assert.equal((await scan(repoWith({ 'package.json': '{}', 'src/a.ts': "db.from('t')" }))).status, 'not_run');
});

test('findings carry the five parts, no em-dashes, and repeat runs are byte-identical', async () => {
  const repo = repoWith({
    'supabase/migrations/0001.sql': `${TABLE} create view public.v as select 1 as a;
create function public.f() returns int language sql security definer as $$ select 1 $$;
create policy p on public.t for all using (true); insert into storage.buckets (id, public) values ('b', true);
create policy s on storage.objects for select using (true);`,
  });
  const first = await scan(repo);
  assert.equal(first.findings.length, 4);
  for (const f of first.findings) for (const part of ['title', 'description', 'impact', 'fix', 'verify']) assert.ok(f[part], `${f.ruleId} ${part}`);
  assert.ok(!JSON.stringify(first.findings).includes('\u2014'));
  assert.equal(JSON.stringify((await scan(repo)).findings), JSON.stringify(first.findings));
});
