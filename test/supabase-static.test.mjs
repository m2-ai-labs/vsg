// SQL fixtures (five expected findings, hardened variant, multi-migration fix, tricky SQL) and a recorded advisor response.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import check, { applies, mapAdvisorLints, run } from '../src/checks/supabase-static/index.mjs';
import { analyzeBody, applyMigration, doBlockRlsCover, finishState, newState, queryRefs, splitStatements, tokenize } from '../src/checks/supabase-static/sql.mjs';
import { migrationStates, rlsStatus } from '../src/checks/supabase-static/index.mjs';
import { loadConfig } from '../src/core/accept.mjs';
import { discoverChecks } from '../src/core/checks.mjs';
import { detect } from '../src/core/detect.mjs';
import { vfetch } from '../src/core/fetch.mjs';
import { makeFinding } from '../src/core/findings.mjs';
import { applyPolicy } from '../src/core/gate.mjs';
import { runPipeline } from '../src/core/pipeline.mjs';
import { rm, serve, tmp } from './helpers/index.mjs';

const FX = fileURLToPath(new URL('./fixtures/supabase/', import.meta.url));
const REF = 'abcdefghijklmnopqrst';
const ADVISOR_PATH = `/v1/projects/${REF}/advisors/security`;

let work;
let n = 0;
let server;
let advisorMode = 'ok';
const seen = [];
const savedToken = process.env.SUPABASE_ACCESS_TOKEN;
before(async () => {
  delete process.env.SUPABASE_ACCESS_TOKEN;
  work = tmp('vsg-supabase-');
  server = await serve({
    [ADVISOR_PATH]: (req, res) => {
      seen.push(req.headers.authorization);
      if (advisorMode === 'ok') { res.setHeader('content-type', 'application/json'); return res.end(fs.readFileSync(path.join(FX, 'recorded', 'advisors-security.json'))); }
      if (advisorMode === '401') { res.statusCode = 401; return res.end(`invalid token: ${req.headers.authorization}`); }
      if (advisorMode === 'html') return res.end('<html>maintenance</html>');
      if (advisorMode === 'shape') return res.end(JSON.stringify({ result: 'moved' }));
      if (advisorMode === 'bare-array') return res.end(JSON.stringify([{ name: 'x', level: 'WARN', detail: 'bare' }]));
      res.statusCode = 404;
      return res.end('no such project');
    },
  });
});
after(async () => {
  await server.close();
  if (savedToken === undefined) delete process.env.SUPABASE_ACCESS_TOKEN; else process.env.SUPABASE_ACCESS_TOKEN = savedToken;
  rm(work);
});

/** A repository directory with the given files ({ 'supabase/migrations/0001.sql': 'sql', ... }). */
function repoWith(files) {
  const dir = path.join(work, `repo${n++}`);
  for (const [rel, text] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    fs.writeFileSync(path.join(dir, rel), text);
  }
  return dir;
}
const sqlRepo = (...migrations) => repoWith(Object.fromEntries(migrations.map((s, i) => [`supabase/migrations/${String(i + 1).padStart(4, '0')}_m.sql`, s])));

function ctxFor(repo, extra = {}) {
  // The advisor import belongs to the extended profile, which most of these tests exercise.
  return { repo, detection: detect(repo), config: loadConfig(repo), fetch: null, extended: true, ...extra };
}
/** Runs the check and shapes the findings the way the pipeline does (schema, then the blocking policy). */
async function analyze(repo, extra) {
  const res = await run(ctxFor(repo, extra));
  const findings = res.findings ? applyPolicy(res.findings.map((f) => makeFinding(f, 'supabase-static'))) : [];
  return { res, findings };
}
const fixture = (name) => path.join(FX, name);
/** Evidence is { filename: text } (the raw output contract), so the summary is JSON text. */
const summary = (res) => JSON.parse(res.evidence['summary.json']);
const keys = (findings) => findings.map((f) => f.sources[0].ruleId).sort();

test('check contract and applicability', () => {
  assert.equal(check.id, 'supabase-static');
  assert.deepEqual(check.requiredIn, [], 'the gate table decides what is required');
  assert.ok(check.modes.includes('scan'));
  assert.equal(applies({ detection: detect(fixture('vulnerable')) }), true);
  const empty = repoWith({ 'README.md': 'hi' });
  assert.equal(applies({ detection: detect(empty) }).applies, false);
  const schemaOnly = repoWith({ 'supabase/schemas/t.sql': 'create table t (id int);' });
  assert.equal(applies({ repo: schemaOnly, detection: detect(schemaOnly) }), true);
  const viaClient = repoWith({ 'package.json': JSON.stringify({ dependencies: { '@supabase/supabase-js': '^2.0.0' } }) });
  assert.equal(detect(viaClient).supabase, true, 'supabase-js alone marks Supabase');
  assert.equal(detect(repoWith({ 'supabase/config.toml': 'x = 1' })).supabase, true);
  assert.equal(detect(repoWith({ 'supabase/migrations/0001.sql': 'select 1;' })).supabase, true);
});

test('vulnerable migrations give exactly the four expected findings with file, line and a SQL fix', async () => {
  const { res, findings } = await analyze(fixture('vulnerable'));
  assert.equal(res.status, 'ran');
  assert.equal(res.reason, '');
  assert.deepEqual(keys(findings), ['supabase-definer-search-path', 'supabase-policy-allows-everyone', 'supabase-rls-disabled', 'supabase-view-bypasses-rls'], 'the public bucket "avatars" is safe');
  const by = (rule) => findings.find((f) => f.sources[0].ruleId === rule);
  const file = 'supabase/migrations/20260101000000_init.sql';

  const rls = by('supabase-rls-disabled');
  assert.equal(rls.severity, 'high');
  assert.equal(rls.blocking, true);
  assert.equal(rls.blockReason, 'Supabase exposure');
  assert.deepEqual(rls.location, { file, line: 4 });
  assert.match(rls.title, /public\.profiles/);
  assert.match(rls.fix, /alter table public\.profiles enable row level security;/);

  const policy = by('supabase-policy-allows-everyone');
  assert.equal(policy.severity, 'high');
  assert.equal(policy.blocking, true);
  assert.equal(policy.location.line, 17);
  assert.match(policy.title, /notes are open.*public\.notes/);
  assert.match(policy.fix, /drop policy "notes are open" on public\.notes;/);

  const definer = by('supabase-definer-search-path');
  assert.equal(definer.severity, 'high');
  assert.equal(definer.blocking, true);
  assert.equal(definer.location.line, 27);
  assert.match(definer.fix, /alter function public\.touch_updated_at\(\) set search_path = '';/);

  const view = by('supabase-view-bypasses-rls');
  assert.equal(view.severity, 'high');
  assert.equal(view.location.line, 39);
  assert.match(view.fix, /alter view public\.note_counts set \(security_invoker = true\);/);

  assert.equal(findings.filter((f) => f.blocking).length, 4);
  assert.equal(summary(res).skippedStatements, 0);
  assert.equal(summary(res).advisor.status, 'skipped');
  assert.match(summary(res).advisor.reason, /SUPABASE_ACCESS_TOKEN is not set/);
});

test('the hardened variant, a later migration that fixes an earlier one, and tricky SQL give no findings', async () => {
  for (const name of ['hardened', 'multi', 'tricky']) {
    const { res, findings } = await analyze(fixture(name));
    assert.equal(res.status, 'ran', name);
    assert.deepEqual(findings.map((f) => f.title), [], `${name} must have no findings`);
    assert.equal(summary(res).skippedStatements, 0, `${name}: nothing unparseable`);
  }
  const multi = await run(ctxFor(fixture('multi')));
  assert.equal(summary(multi).migrationDirs[0].files, 2, 'both migrations were read, in filename order');
});

test('tricky SQL is read through the tokenizer, not by text matching', () => {
  const toks = tokenize("create table \"a;b\" (x text default 'it''s; fine'); -- c\n/* /* n */ create table ghost (id int); */ select $q$ ; $q$;");
  assert.equal(toks.filter((t) => t.k === 'p' && t.v === ';').length, 2, 'semicolons inside strings, quoted names and dollar bodies are not separators');
  assert.ok(!toks.some((t) => t.k === 'w' && t.v === 'ghost'), 'nested block comments are skipped');
  assert.equal(tokenize('select 1;\n\n  create table x (a int);').find((t) => t.v === 'create').line, 3);
  assert.doesNotThrow(() => tokenize("select 'unterminated; /* open comment $$ never closed"));
});

test('a policy that regresses later is found at its final state, and fixes in any order are honored', async () => {
  const repo = sqlRepo(
    'create table public.a (id int); alter table public.a enable row level security;',
    'alter table public.a disable row level security;',
  );
  assert.deepEqual((await analyze(repo)).findings.map((f) => f.sources[0].ruleId), ['supabase-rls-disabled']);

  const renamed = sqlRepo(
    'create table public.old_name (id int); create policy p on public.old_name for select to anon using (true);',
    'alter table public.old_name rename to new_name; alter table public.new_name enable row level security; alter policy p on public.new_name using (id > 0);',
  );
  assert.deepEqual((await analyze(renamed)).findings, [], 'rename keeps state; ALTER POLICY replaces the expression');

  const dropped = sqlRepo(
    'create table public.gone (id int); create policy p on public.gone for all using (true);',
    'drop table public.gone;',
  );
  assert.deepEqual((await analyze(dropped)).findings, []);

  const moved = sqlRepo('create table public.m (id int);', 'alter table public.m set schema internal;');
  assert.deepEqual((await analyze(moved)).findings, [], 'a table moved out of public is not exposed');
});

test('policy rules: roles, restrictive policies, publicTables and unconditional writes', async () => {
  const sql = [
    'create table public.t1 (id int); alter table public.t1 enable row level security;',
    'create policy a on public.t1 for select using (true);', // no TO means public
    'create policy b on public.t1 for select to service_role using (true);', // not exposed
    'create policy c on public.t1 as restrictive for select to anon using (true);', // restrictive never widens access
    'create policy d on public.t1 for select to authenticated using ((true));', // parenthesized
    'create policy e on public.t1 for insert to anon with check (true);', // WITH CHECK only
    'create policy f on public.t1 for select to anon using (auth.uid() is not null or true);', // not literal
    'create table public.pub (id int); alter table public.pub enable row level security;',
    'create policy g on public.pub for select to anon using (true);', // listed: fine
    'create policy h on public.pub for delete to anon using (true);', // listed, but deleting is never covered
  ].join('\n');
  const repo = repoWith({ 'supabase/migrations/0001.sql': sql, 'vsg.config.json': JSON.stringify({ publicTables: ['PUB'] }) });
  const { findings } = await analyze(repo);
  // a and d only read a table with no owner or tenant column; h deletes, which publicTables never covers
  assert.deepEqual(findings.map((f) => f.title.match(/Policy "(\w)"/)[1]).sort(), ['e', 'h']);
  assert.match(findings.find((f) => f.title.includes('"e"')).fix, /for insert to authenticated with check/);
});

test('RLS rules: revoked tables, schema-qualified names and event-trigger auto RLS', async () => {
  const revoked = sqlRepo(
    'create table public.locked (id int);',
    'revoke all on public.locked from anon, authenticated;',
  );
  assert.deepEqual((await analyze(revoked)).findings, [], 'no API access for anon or authenticated means no exposure');
  const regranted = sqlRepo('create table public.locked (id int);', 'revoke all on public.locked from anon, authenticated; grant select on table public.locked to anon;');
  assert.equal((await analyze(regranted)).findings.length, 1);

  const other = sqlRepo('create table private.t (id int); create table x.t2 (id int);');
  assert.deepEqual((await analyze(other)).findings, [], 'only the public schema is exposed');

  const auto = sqlRepo(`create function public.rls_auto() returns event_trigger language plpgsql as $$ begin execute 'alter table x enable row level security'; end $$;
create event trigger ensure_rls on ddl_command_end execute function public.rls_auto();
create table public.fresh (id int);`);
  assert.deepEqual((await analyze(auto)).findings, [], 'tables created after an RLS-enabling event trigger are covered');

  const dyn = sqlRepo(`create table public.loop_target (id int); do $$ begin execute 'alter table public.loop_target enable row level security'; end $$;`);
  assert.deepEqual((await analyze(dyn)).findings, [], 'a literal statement passed to execute is read');
  const built = sqlRepo(`create table public.loop_target (id int); do $$ declare t text := 'loop_target'; begin execute 'alter table ' || t || ' enable row level security'; end $$;`);
  const { findings } = await analyze(built);
  assert.equal(findings.length, 1);
  assert.match(findings[0].description, /DO block at supabase\/migrations\/0001_m\.sql:1/);
});

test('function and view rules: definer without search_path, invoker options, replacements', async () => {
  const repo = sqlRepo(
    `create function public.a() returns int language sql security definer as $$ select 1 $$;
create function public.b() returns int language sql security invoker as $$ select 1 $$;
create function public.c(x int default 3) returns int language sql security definer set "search_path" = public, pg_temp as $$ select 1 $$;
create function public.d(x int default 3, y text) returns int language sql as $$ select 1 $$ security definer;
create table public.p (a int); alter table public.p enable row level security;
create view public.v1 as select a from public.p;
create view public.v2 with (security_invoker = off) as select a from public.p;
create view public.v3 with (security_invoker) as select a from public.p;
create view public.v4 with (security_invoker=on) as select a from public.p;
create view public.v5 with (security_invoker=true) as select a from public.p;
create view public.v6 with (security_invoker=true) as select a from public.p;
create or replace view public.v6 as select a from public.p;
create view public.constant as select 1 as a;`,
  );
  const { findings } = await analyze(repo);
  const titles = findings.map((f) => f.title).sort();
  assert.deepEqual(titles, [
    'View public.v1 bypasses row level security',
    'View public.v2 bypasses row level security',
    'View public.v6 bypasses row level security',
    'security definer function public.a has no fixed search_path',
    'security definer function public.d has no fixed search_path',
  ]);
  assert.match(findings.find((f) => f.title.includes('public.d')).fix, /alter function public\.d\(x int, y text\) set search_path = '';/, 'defaults are removed from the signature');
});

test('storage rules: public buckets and broad storage.objects policies', async () => {
  const repo = sqlRepo(
    `insert into storage.buckets (id, name, public, file_size_limit) values ('a', 'a', true, 100), ('b', 'b', false, 100), ('c', 'c', true, 100) on conflict (id) do nothing;
update storage.buckets set public = false where id = 'c';
update storage.buckets set public = true where id in ('d', 'e');
insert into storage.buckets (id, name) values ('f', 'f');
create policy "anyone reads files" on storage.objects for select to anon using (true);
create policy "scoped" on storage.objects for select to anon using (bucket_id = 'a');
create policy "signed in only" on storage.objects for insert to authenticated with check (bucket_id = 'b');`,
    `update storage.buckets set public = false where id = 'e';
delete from storage.buckets where id = 'd';`,
  );
  const { findings } = await analyze(repo);
  assert.deepEqual(findings.map((f) => f.title).sort(), [
    "Could not verify: whether storage bucket 'a' should be public",
    'Storage policy "anyone reads files" gives anon access to every object in every bucket',
  ]);
  assert.ok(findings.every((f) => f.severity === 'medium' && !f.blocking), 'an unclear bucket name and a storage policy do not block');
});

test('an unparseable statement is skipped and counted, never a crash', async () => {
  const repo = sqlRepo(`create table ;
create policy "x";
create policy p on public.t using (;
alter table public.t enable row level security;
create table public.real (id int);
drop policy nothing;
insert into storage.buckets (id, public) select 'x', true;`);
  const { res, findings } = await analyze(repo);
  assert.equal(res.status, 'ran');
  assert.equal(summary(res).skippedStatements, 5);
  assert.equal(summary(res).skipped[0].line, 1);
  assert.match(res.reason, /5 SQL statement\(s\) could not be parsed/);
  assert.deepEqual(findings.map((f) => f.title), ['Table public.real has row level security disabled'], 'statements after the bad ones are still analyzed');
  const binary = repoWith({ 'supabase/migrations/0001.sql': Buffer.from([0, 255, 254, 39, 36, 36, 0]).toString('latin1') });
  assert.equal((await analyze(binary)).res.status, 'ran');
});

test('no SQL to read gives one non-blocking "could not verify" item, not a silent pass and not a gap', async () => {
  const repo = repoWith({ 'supabase/config.toml': 'project_id = "x"' });
  const { res, findings } = await analyze(repo, { extended: false });
  assert.equal(res.status, 'ran');
  assert.ok(!res.degraded);
  assert.match(res.reason, /No SQL was found under supabase/);
  assert.deepEqual(findings.map((f) => [f.unverified, f.blocking]), [[true, false]]);
  assert.match(findings[0].title, /^Could not verify: VSG found no migrations/);
  assert.doesNotMatch(findings[0].fix + findings[0].verify + res.reason, /--extended/);
});

test('migrations in a nested supabase folder are analyzed separately', async () => {
  const repo = repoWith({
    'apps/web/supabase/migrations/0001.sql': 'create table public.a (id int);',
    'apps/admin/supabase/migrations/0001.sql': 'create table public.a (id int); alter table public.a enable row level security;',
  });
  const { res, findings } = await analyze(repo);
  assert.equal(summary(res).migrationDirs.length, 2);
  assert.deepEqual(findings.map((f) => f.location.file), ['apps/web/supabase/migrations/0001.sql']);
});

// ---- advisor import ----
const token = () => `sbp_${crypto.randomBytes(20).toString('hex')}`;
function advisorCtx(repo, calls = []) {
  return ctxFor(repo, {
    fetch: (url, o) => {
      calls.push({ url, headers: o.headers });
      return vfetch(`${server.url}${new URL(url).pathname}`, { ...o, retries: 0, allowHosts: ['127.0.0.1'] });
    },
  });
}
const linked = () => repoWith({ 'supabase/migrations/0001.sql': 'select 1;', 'vsg.config.json': JSON.stringify({ supabase: { projectRef: REF } }) });
const withToken = async (t, fn) => { process.env.SUPABASE_ACCESS_TOKEN = t; try { return await fn(); } finally { delete process.env.SUPABASE_ACCESS_TOKEN; } };

test('a recorded advisor response imports with ERROR=high, WARN=medium, INFO=info', async () => {
  advisorMode = 'ok';
  const t = token();
  const calls = [];
  seen.length = 0;
  const res = await withToken(t, () => run(advisorCtx(linked(), calls)));
  assert.equal(res.status, 'ran');
  assert.equal(calls[0].url, `https://api.supabase.com${ADVISOR_PATH}`, 'the documented endpoint is called');
  assert.equal(seen[0], `Bearer ${t}`, 'the token is sent as a Bearer header');
  assert.equal(summary(res).advisor.status, 'imported');
  assert.equal(summary(res).advisor.count, 6);
  assert.equal(summary(res).advisor.unreadable, 2);
  const findings = applyPolicy(res.findings.map((f) => makeFinding(f, 'supabase-static')));
  assert.equal(findings.length, 4, 'three lints plus the unknown-level lint; unreadable entries are counted, not fatal');
  const sev = (rule) => findings.find((f) => f.sources[0].ruleId === rule);
  assert.equal(sev('rls_disabled_in_public').severity, 'high');
  assert.equal(sev('rls_disabled_in_public').blocking, true);
  assert.match(sev('rls_disabled_in_public').fix, /alter table public\.profiles enable row level security;/);
  assert.equal(sev('function_search_path_mutable').severity, 'medium');
  assert.deepEqual(sev('function_search_path_mutable').refs, ['https://supabase.com/docs/guides/database/database-linter?lint=0011_function_search_path_mutable']);
  assert.equal(sev('rls_enabled_no_policy').severity, 'info');
  assert.equal(sev('brand_new_lint').severity, 'info', 'an unknown level never crashes or blocks');
  assert.ok(findings.every((f) => f.category === 'supabase' && f.sources[0].tool === 'supabase-advisor'));
  assert.ok(!JSON.stringify(res).includes(t), 'the token is not in the result');
});

test('the project ref can come from supabase/.temp/project-ref', async () => {
  advisorMode = 'ok';
  const repo = repoWith({ 'supabase/migrations/0001.sql': 'select 1;', 'supabase/.temp/project-ref': `${REF}\n` });
  const calls = [];
  const res = await withToken(token(), () => run(advisorCtx(repo, calls)));
  assert.equal(summary(res).advisor.status, 'imported');
  assert.equal(summary(res).advisor.ref, REF);
});

test('advisor import is skipped with a reason when the token or the project ref is missing, and static analysis still ran', async () => {
  const repo = repoWith({ 'supabase/migrations/0001.sql': 'create table public.x (id int);' });
  const noRef = await withToken(token(), () => run(advisorCtx(repo)));
  assert.equal(noRef.status, 'ran');
  assert.equal(noRef.findings.length, 1);
  assert.equal(summary(noRef).advisor.status, 'skipped');
  assert.match(summary(noRef).advisor.reason, /No Supabase project ref/);
  seen.length = 0;
  const noToken = await run(advisorCtx(linked()));
  assert.equal(summary(noToken).advisor.status, 'skipped');
  assert.match(summary(noToken).advisor.reason, /SUPABASE_ACCESS_TOKEN is not set/);
  assert.equal(seen.length, 0, 'no request without a token');
});

test('advisor failures degrade the import only, and never reveal the token', async () => {
  const t = token();
  for (const mode of ['401', 'html', 'shape', 'missing']) {
    advisorMode = mode;
    const res = await withToken(t, () => run(advisorCtx(linked())));
    assert.equal(res.status, 'ran', mode);
    assert.equal(summary(res).advisor.status, 'failed', mode);
    assert.match(res.reason, /Security advisor import failed/, mode);
    assert.ok(!JSON.stringify(res).includes(t), `${mode}: the token is not in the result`);
  }
  advisorMode = '401';
  assert.match(summary(await withToken(t, () => run(advisorCtx(linked())))).advisor.reason, /HTTP 401/);

  const leaky = ctxFor(linked(), { fetch: async () => { throw new Error(`connect failed (Authorization: Bearer ${t})`); } });
  const res = await withToken(t, () => run(leaky));
  assert.equal(summary(res).advisor.status, 'failed');
  assert.ok(!JSON.stringify(res).includes(t), 'an error that echoes the header is scrubbed');

  advisorMode = 'bare-array';
  const bare = await withToken(t, () => run(advisorCtx(linked())));
  assert.equal(summary(bare).advisor.status, 'imported', 'a bare array of lints is accepted');
  assert.equal(bare.findings[0].severity, 'medium');
  advisorMode = 'ok';
});

test('lint mapping tolerates missing fields', () => {
  const { findings, unreadable } = mapAdvisorLints([{ name: 'only_a_name' }, null, { name: 'x', level: 'warn', metadata: 'oops', remediation: 5 }]);
  assert.equal(unreadable, 1);
  assert.equal(findings.length, 2);
  assert.equal(findings[1].severity, 'medium', 'levels are case-insensitive');
});

test('full pipeline: deep on the fixtures, token set but no project, never in any output file', async () => {
  const t = token();
  const out = path.join(work, 'out-deep');
  const repo = path.join(work, 'pipeline-repo');
  fs.cpSync(fixture('vulnerable'), repo, { recursive: true });
  const result = await withToken(t, async () => runPipeline({ mode: 'deep', repo, out, checks: await discoverChecks(), registry: new Map() }));
  const cov = result.coverage.find((c) => c.id === 'supabase-static');
  assert.equal(cov.status, 'ran');
  assert.equal(cov.required, true);
  assert.equal(result.findings.filter((f) => f.check === 'supabase-static').length, 4);
  assert.equal(result.verdict, 'BLOCKED');
  assert.equal(result.findings.filter((f) => f.blocking).length, 4);
  for (const f of fs.readdirSync(out, { recursive: true })) {
    const p = path.join(out, f);
    if (fs.statSync(p).isFile()) assert.ok(!fs.readFileSync(p, 'utf8').includes(t), `${f} must not contain the token`);
  }
  const hardened = path.join(work, 'pipeline-hardened');
  fs.cpSync(fixture('hardened'), hardened, { recursive: true });
  const clean = await runPipeline({ mode: 'deep', repo: hardened, out: path.join(work, 'out-hardened'), checks: await discoverChecks(), registry: new Map() });
  assert.equal(clean.findings.filter((f) => f.check === 'supabase-static').length, 0);
  assert.equal(clean.coverage.find((c) => c.id === 'supabase-static').status, 'ran');
});

test('default profile: the advisor import is skipped without reading the token or touching the network', async () => {
  const before = process.env.SUPABASE_ACCESS_TOKEN;
  process.env.SUPABASE_ACCESS_TOKEN = 'sbp_' + '0'.repeat(40);
  try {
    let calls = 0;
    const fetch = async () => { calls++; throw new Error('must not be called'); };
    for (const extra of [{ extended: false, fetch }, { extended: true, offline: true, fetch }]) {
      const res = await check.run(ctxFor(linked(), extra));
      assert.equal(res.status, 'ran');
      assert.equal(JSON.parse(res.evidence['summary.json']).advisor.status, 'skipped');
    }
    assert.equal(calls, 0);
  } finally {
    if (before === undefined) delete process.env.SUPABASE_ACCESS_TOKEN; else process.env.SUPABASE_ACCESS_TOKEN = before;
  }
});

// ---- tokenizer ----
test('tokenizer: unclosed text is reported, dump commands and COPY data are skipped, control characters leave names', () => {
  for (const [sql, what] of [["select 'x", 'string'], ['select "x', 'quoted name'], ['/* x', 'comment'], ['select $a$ x', 'dollar-quoted body']]) assert.equal(tokenize(sql).unterminated, what, sql);
  assert.equal(tokenize("select 'a'; -- b").unterminated, undefined);
  const dump = tokenize("\\restrict abc\ncopy public.t (a) from stdin;\nit's (not sql\n\\.\ncreate table public.u (a int);");
  assert.equal(dump.unterminated, undefined);
  assert.deepEqual(splitStatements(dump).map((s) => s.toks[0].v), ['copy', 'create']);
  assert.equal(splitStatements(dump)[1].line, 5);
  assert.equal(tokenize('create table "a\u001b[31m\nb" (x int)')[2].v, 'a?[31m?b');
});

// ---- statement kinds ----
/** The state after the given SQL files, read the way the check reads them. */
function replay(...files) {
  const state = newState();
  files.forEach((sql, i) => applyMigration(state, `${i + 1}.sql`, sql));
  finishState(state);
  return state;
}
const table = (state, name = 't') => state.tables.get(`public.${name}`);

test('create and alter table: columns, types, primary keys, renames and quoted dump names', () => {
  const state = replay(`create table "public"."profiles" ("id" "uuid" not null default "gen_random_uuid"(), name text default 'a,b', constraint c check (char_length(name) > 1));
alter table only "public"."profiles" add constraint pk primary key ("id");
alter table profiles add column if not exists team_id uuid, add column tags text[] default array['a','b'], drop column name;
alter table profiles rename column team_id to org_id;
create table public.copy (like public.profiles);`);
  assert.deepEqual([...table(state, 'profiles').columns], [['id', 'uuid'], ['org_id', 'uuid'], ['tags', 'text[]']]);
  assert.deepEqual(table(state, 'profiles').pk, ['id']);
  assert.equal(table(state, 'copy').columnsKnown, false);
  assert.equal(state.skipped.length, 0);
});

test('policies, functions, alter function, grants and default privileges', () => {
  const state = replay(`create table t (id int);
create policy p on t as restrictive for update to authenticated, anon using (id > 0) with check (id < 9);
create function f(a integer default 1) returns int language sql security definer as $$ select 1 $$;
create function f(a text) returns int language sql security definer set search_path = '' as $$ select 1 $$;
revoke all on function f(integer) from public, anon;
alter function f(a integer) set search_path to '';
alter default privileges in schema public revoke all on tables from anon, authenticated;
create table later (id int);
revoke insert, update, delete on table t from anon;`);
  const [p] = state.policies;
  assert.deepEqual([p.cmd, p.roles, p.restrictive, p.using, p.check], ['update', ['authenticated', 'anon'], true, 'id > 0', 'id < 9']);
  const [int, text] = [...state.functions.values()];
  assert.deepEqual([int.sig, int.searchPath, [...int.exec]], ['integer', true, ['authenticated']]);
  assert.deepEqual([text.sig, [...text.exec].length], ['text', 3]);
  assert.deepEqual([table(state, 'later').anonOpen, table(state, 'later').authOpen], [false, false]);
  assert.deepEqual([...table(state).privs.anon], ['select']);
});

test('views: the tables a query reads, and the options that keep row level security', () => {
  const refs = (sql) => queryRefs(tokenize(sql));
  const names = (r) => r.refs.map((x) => `${x.schema}.${x.name}`);
  assert.deepEqual(names(refs('select * from a x, private.b as y join c using (id) left join lateral (select * from d) z on true where id in (select id from e)')),
    ['public.a', 'private.b', 'public.c', 'public.d', 'public.e']);
  assert.deepEqual(names(refs('with r as (select * from a), s as materialized (select * from r) select extract(epoch from at), x is distinct from y from s union table f')), ['public.a']);
  assert.equal(refs('select * from load()').unreadable, true);
  assert.equal(refs('select * from generate_series(1, 3)').unreadable, false);
  const state = replay(`create table t (id int); alter table t enable row level security;
create view v as select * from t; alter view v rename to w; alter table w set (security_invoker = on);
create materialized view m as select * from t with no data; drop table t cascade;`);
  assert.equal(state.views.size, 0, 'dropping a table with cascade drops its views');
});

test('storage buckets: column order, several rows, casts, on conflict and updates', () => {
  const state = replay(`insert into storage.buckets (public, id) values (true::boolean, 'a'), (false, 'b');
insert into storage.buckets (id, public) values ('a', false) on conflict do nothing;
insert into storage.buckets (id, public) values ('b', false) on conflict (id) do update set public = true;
insert into storage.buckets (id) values ('c');
insert into storage.buckets (id, public) values ('d', current_setting('x')::boolean);`);
  assert.deepEqual([...state.buckets.values()].map((b) => [b.id, b.public]), [['a', true], ['b', true], ['c', false], ['d', null]]);
});

test('statement kinds that cannot change access are skipped knowingly; unknown ones are recorded', () => {
  const state = replay(`comment on table t is 'x'; insert into public.t values (1); create index i on t (id); create extension pgcrypto; grant usage on schema public to anon;
create type mood as enum ('a'); create sequence s; create trigger g before insert on t execute function f(); set statement_timeout = 0; select 1; notify pgrst, 'reload';`);
  assert.deepEqual(state.skipped, []);
  const bad = replay('frobnicate the policy; create foreign table ft (a int) server s; alter schema public rename to old;');
  assert.equal(bad.skipped.length, 3);
});

// ---- DO blocks and functions ----
test('a DO block covers only what VSG can read from its body', () => {
  const enabled = (body) => {
    const state = replay(`create table t (id int); create table u (id int); do $$ begin ${body} end $$;`);
    return ['t', 'u'].map((n) => rlsStatus(table(state, n)));
  };
  assert.deepEqual(enabled('alter table public.t enable row level security;'), ['enabled', 'disabled']);
  assert.deepEqual(enabled("execute 'alter table ' || 'public.t enable row level security';"), ['enabled', 'disabled']);
  assert.deepEqual(enabled("execute format('alter table %I enable row level security', 'u');"), ['disabled', 'enabled']);
  assert.deepEqual(enabled('-- enable row level security\n perform 1; /* row level security */'), ['disabled', 'disabled']);
  assert.deepEqual(enabled("raise notice 'row level security';"), ['disabled', 'disabled']);
  assert.deepEqual(enabled('if true then alter table t enable row level security; end if;'), ['unknown', 'disabled']);
  // VSG cannot tell which table this names, so neither table counts as protected
  assert.deepEqual(enabled("execute format('alter table public.%I enable row level security', name);"), ['disabled', 'disabled']);
});

test('dynamic disable is applied for a literal table and is "could not verify" for a parameter', () => {
  const on = 'create table t (id int); alter table t enable row level security;';
  const status = (sql) => rlsStatus(table(replay(on, sql)));
  assert.equal(status("do $$ begin execute 'alter table public.t disable row level security'; end $$;"), 'disabled');
  assert.equal(status("create function f() returns void language plpgsql as $$ begin execute 'alter table t disable row level security'; end $$; select f();"), 'disabled');
  assert.equal(status("create function f() returns void language plpgsql as $$ begin execute 'alter table t disable row level security'; end $$;"), 'unknown', 'it can be run later');
  assert.equal(status("create function f(x text) returns void language plpgsql as $$ begin execute format('alter table %I disable row level security', x); end $$;"), 'unknown');
  assert.equal(status("do $$ declare s text; begin s := 'alter table t disable row level security'; execute s; end $$;"), 'unknown');
  assert.equal(status("do $$ begin execute format('create trigger g before insert on public.%I execute function f()', 't'); end $$;"), 'enabled');
});

test('the plain loop matcher and the body walker', () => {
  const loop = "for r in select tablename from pg_tables where schemaname in ('public') loop execute format('alter table public.%I enable row level security', r.tablename); end loop;";
  assert.deepEqual(doBlockRlsCover(`begin ${loop} end`), { schemas: ['public'] });
  assert.equal(doBlockRlsCover(`begin if false then ${loop} end if; end`), null, 'a loop inside a condition may never run');
  assert.equal(doBlockRlsCover(`begin ${loop.replace('r.tablename', "'x'")} end`), null, 'the loop must use its own variable');
  const kinds = analyzeBody('declare a int; begin if a then return; end if; create policy p on t using (true); end').items.map((i) => [i.kind, i.conditional]);
  assert.deepEqual(kinds, [['sql', true]]);
});

// ---- degraded, read limits, subjects ----
test('unread SQL degrades the check and names the files; a copy kept for reading does not', async () => {
  const skipped = await analyze(fileURLToPath(new URL('./fixtures/checks/supabase-static/vulnerable-skipped-statement/', import.meta.url)), { extended: false });
  assert.equal(skipped.res.degraded, true);
  assert.match(skipped.res.reason, /^degraded: 1 SQL statement\(s\) could not be parsed and were skipped in supabase\/migrations\/20260101000000_init\.sql/);
  assert.ok(!skipped.res.subjects.some((x) => x.state === 'safe'), 'nothing is proven safe while a statement is unread');

  const large = sqlRepo(`-- ${'x'.repeat(1024 * 1024)}\ncreate table t (id int);`);
  const res = await run(ctxFor(large, { extended: false }));
  assert.equal(res.degraded, true);
  assert.match(res.reason, /^degraded: 1 SQL file\(s\) were not read: supabase\/migrations\/0001_m\.sql \(larger than 1 MiB\)/);

  const open = sqlRepo("create table t (id int); alter table t enable row level security; create policy p on t for all using (true;");
  assert.equal((await run(ctxFor(open, { extended: false }))).degraded, true);
  const copy = repoWith({ 'supabase/migrations/1.sql': 'select 1;', 'docs/supabase/migrations/1.sql': 'create table ;' });
  assert.ok(!(await run(ctxFor(copy, { extended: false }))).degraded);
});

test('migrations run first, then schema files; a seed file counts only for its table definitions', async () => {
  const repo = repoWith({
    'supabase/migrations/1.sql': 'create table t (id int); alter table t enable row level security;',
    'supabase/schema.sql': 'create table t (id int);',
    'supabase/schemas/b.sql': 'alter table a enable row level security;',
    'supabase/schemas/a.sql': 'create table a (id int);',
    'supabase/seed.sql': "insert into storage.buckets (id, public) values ('private', true); create table seeded (id int);",
  });
  const { res, findings } = await analyze(repo, { extended: false });
  assert.deepEqual(findings.map((f) => f.title), ['Table public.seeded has row level security disabled']);
  assert.match(summary(res).order[0], /migrations first/);
  assert.deepEqual(migrationStates(repo, ['supabase/schema.sql'])[0].dir, 'supabase/migrations');
});

test('subjects: every object has a stable id and state, keys are rule plus subject, and a comment changes nothing', async () => {
  const sql = `create table t (id uuid primary key, user_id uuid); alter table t enable row level security;
create policy mine on t for select using (auth.uid() = user_id); create policy open on t for delete using (true);
create view v with (security_invoker = true) as select * from t; create function f() returns int language sql as $$ select 1 $$;
insert into storage.buckets (id, public) values ('avatars', true); create table bare (id int);`;
  const before = await run(ctxFor(sqlRepo(sql), { extended: false }));
  assert.deepEqual(before.subjects.map((x) => `${x.id}=${x.state}`), [
    'bucket:avatars=safe', 'function:public.f=safe', 'policy:public.t/mine=safe', 'policy:public.t/open=vulnerable', 'project:supabase-database=safe',
    'table:public.bare=vulnerable', 'table:public.t=vulnerable', 'view:public.v=safe',
  ]);
  for (const f of before.findings) assert.equal(f.key, `${f.ruleId}:${f.subject}`);
  const after = await run(ctxFor(sqlRepo(`${sql}\ndo $$ begin\n -- row level security is handled in the dashboard\n perform 1; end $$;`), { extended: false }));
  assert.deepEqual(after.subjects, before.subjects);
  assert.deepEqual(after.findings.map((f) => f.key), before.findings.map((f) => f.key));

  const two = repoWith({ 'apps/a/supabase/migrations/1.sql': 'create table t (id int);', 'apps/b/supabase/migrations/1.sql': 'create table t (id int); alter table t enable row level security;' });
  const ids = (await run(ctxFor(two, { extended: false }))).subjects.filter((x) => x.id.startsWith('table:')).map((x) => `${x.id}=${x.state}`);
  assert.deepEqual(ids, ['table:public.t@apps/a/supabase=vulnerable', 'table:public.t@apps/b/supabase=safe']);
});

test('policy edge cases: dynamic policies, conditional creation, dumps with quoted names', async () => {
  const owned = 'create table t (id int, user_id uuid); alter table t enable row level security;';
  const rules = async (sql) => (await analyze(sqlRepo(owned, sql), { extended: false })).findings.map((f) => f.sources[0].ruleId);
  assert.deepEqual(await rules("do $$ begin execute format('create policy %I on public.t using (true)', 'p'); end $$;"), ['supabase-policy-allows-everyone'], 'literal arguments make the text readable');
  assert.deepEqual(await rules("do $$ declare n text := 'p'; begin execute format('create policy %I on public.t using (true)', n); end $$;"), ['supabase-policy-unverified']);
  assert.deepEqual(await rules("do $$ begin if not exists (select 1 from pg_policies) then create policy p on t using (true); end if; end $$;"), ['supabase-policy-unverified']);
  assert.deepEqual(await rules('do $$ begin create policy p on t for select using (true); exception when duplicate_object then null; end $$;'), ['supabase-policy-allows-everyone']);
  assert.deepEqual(await rules('create policy "p" on "public"."t" for select to "authenticated" using ((( select "auth"."uid"() as "uid") is not null));'), ['supabase-policy-any-signed-in-user']);
  assert.deepEqual(await rules('create policy "p" on "public"."t" for select to "authenticated" using ((( select "auth"."uid"() as "uid") = "user_id"));'), []);
});

test('a 300 KB migration is read in under 2 seconds, whatever its shape', async () => {
  const fill = (piece) => piece.repeat(Math.ceil(300_000 / piece.length));
  const shapes = {
    'a long DO block with many loop heads': `create table t (id int); do $$ begin ${fill("for r in select tablename from pg_tables where schemaname = 'public' ")} end $$;`,
    'nested loops': `do $$ begin ${fill("foreach r in array array['a'] loop ")} ${fill('end loop; ')} end $$;`,
    'many DO blocks': fill("create table t (id int);   -- row level security\ndo $$ begin execute 'alter table ' || x || ' enable row level security'; end $$;\n"),
    'many unreadable EXECUTE': `do $$ begin ${fill("a := 'x'; execute a; ")} end $$;`,
    'deep parentheses': `create table t (id int); create view v as select ${fill('f(')} 1 from x;`,
  };
  for (const [name, sql] of Object.entries(shapes)) {
    const repo = sqlRepo(sql);
    const start = Date.now();
    await run(ctxFor(repo, { extended: false }));
    assert.ok(Date.now() - start < 2000, `${name}: ${Date.now() - start} ms`);
  }
});

test('the repairs for a view and a public bucket are the owner\'s choice, with what each one costs', async () => {
  const sql = `create table public.shop (id int, name text, status text);
alter table public.shop enable row level security;
create view public.shop_public with (security_invoker = false) as select id, name from public.shop where status = 'live';
grant select on public.shop_public to anon, authenticated;
insert into storage.buckets (id, name, public) values ('shop-pictures', 'shop-pictures', true);
`;
  const findings = (await run(ctxFor(repoWith({ 'supabase/migrations/0001.sql': sql })))).findings;
  const view = findings.find((f) => f.ruleId === 'supabase-view-bypasses-rls');
  assert.match(view.fix, /revoke insert, update, delete, truncate on public\.shop_public from anon, authenticated;/);
  assert.match(view.fix, /YES: keep reading/);
  assert.match(view.fix, /NO, each user[^\n]*will see nothing/);
  assert.match(view.impact, /write to public\.shop_public/);
  const bucket = findings.find((f) => /bucket/.test(f.ruleId));
  assert.match(bucket.fix, /YES[^\n]*keep it public, or those pictures stop loading/);
});
