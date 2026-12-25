// False-alarm tuning (supabase-static): a migration folder outside the project's real migrations (docs/, examples/, reference/, *-reference/)
// is a "reference copy": its findings are Medium and non-blocking. The project's own supabase/migrations still blocks. Also the gate rows
// changed by that tuning (secret and malware block at High or above).
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { isReferenceCopy, run } from '../src/checks/supabase-static/index.mjs';
import { makeFinding } from '../src/core/findings.mjs';
import { applyPolicy } from '../src/core/gate.mjs';
import { rm, tmp } from './helpers/index.mjs';

let work;
let n = 0;
before(() => { work = tmp('vsg-tuning-supabase-'); });
after(() => rm(work));
const NO_RLS = 'create table public.team_invites (id uuid primary key, email text);\ngrant select on public.team_invites to anon;\n';

function repoWith(...dirs) {
  const root = path.join(work, `r${n++}`);
  for (const d of dirs) { fs.mkdirSync(path.join(root, d), { recursive: true }); fs.writeFileSync(path.join(root, d, '0001_init.sql'), NO_RLS); }
  return root;
}
const gated = (res) => applyPolicy(res.findings.map((f) => makeFinding(f, 'supabase-static')));

test('isReferenceCopy: docs, examples, reference and *-reference folders; the project folders are not', () => {
  for (const d of ['docs/old-app-reference/source/supabase/migrations', 'docs/supabase/migrations', 'examples/app/supabase/migrations', 'reference/supabase/migrations', 'vendor/x-reference/supabase/migrations', 'Docs/supabase/migrations']) assert.equal(isReferenceCopy(d), true, d);
  for (const d of ['supabase/migrations', 'apps/web/supabase/migrations', 'packages/db/supabase/migrations', 'documents/supabase/migrations']) assert.equal(isReferenceCopy(d), false, d);
});

test('a missing-RLS table in a reference copy is Medium, labeled, and non-blocking; the real migrations folder still blocks', async () => {
  const repo = repoWith('supabase/migrations', 'docs/old-app-reference/source/supabase/migrations');
  const res = await run({ repo, config: {}, flags: {} });
  assert.equal(res.status, 'ran');
  const f = gated(res).filter((x) => x.sources[0].ruleId === 'supabase-rls-disabled');
  assert.equal(f.length, 2);
  const real = f.find((x) => x.location.file.startsWith('supabase/'));
  const copy = f.find((x) => x.location.file.startsWith('docs/'));
  assert.deepEqual([real.severity, real.blocking], ['high', true]);
  assert.deepEqual([copy.severity, copy.blocking], ['medium', false]);
  assert.match(copy.title, /\(reference copy\)$/);
  assert.match(copy.description, /^Reference copy:/);
  const summary = JSON.parse(res.evidence['summary.json']);
  assert.deepEqual(summary.referenceCopies, [{ dir: 'docs/old-app-reference/source/supabase/migrations', findings: 1 }]);
});

test('a repository whose only migrations are in an examples folder reports them without blocking', async () => {
  const repo = repoWith('examples/demo/supabase/migrations');
  const f = gated(await run({ repo, config: {}, flags: {} }));
  assert.ok(f.length >= 1 && f.every((x) => !x.blocking && x.severity === 'medium'));
});
