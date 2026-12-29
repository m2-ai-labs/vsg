// Regression tests for the faults the second independent review found in the expert review, the retest comparison and the outputs
// around them. Each case failed before its repair.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { resolveInvocation } from '../src/agent/exec.mjs';
import { rm, tmp } from './helpers/index.mjs';
import {
  ACTION, INVOICE, INVOICE_FILE, INVOICES_TABLE, NOTES_FILE, NOTES_GET, SQL_FILE, cite, completeReview, entryOf,
  ingestRecord, invoiceFinding, reportText, reviewFile, reviewProject, setDisposition, submit, vsg, write,
} from './helpers/review.mjs';

process.env.VSG_OFFLINE = '1';

let work;
let n = 0;
before(() => { work = tmp('vsg-repairs-'); });
after(() => rm(work));

const project = (options) => reviewProject(work, options);
const NOTE = 'The cited lines were read and they protect this item.';
const protectedBy = (...citations) => ({ status: 'protected', citations, note: NOTE });
const rejectedOf = (p, item) => ingestRecord(p.out).rejectedDispositions.find((r) => r.item === item)?.problems.join(' ');
const notAccounted = (run, p, item, why) => {
  assert.notEqual(run.verdict, 'PASS', item);
  assert.match(rejectedOf(p, item) ?? '', why, item);
};

// ---------------------------------------------------------------- a review that reads nothing

test('every route and action called protected by citing an import line is rejected', async () => {
  const p = await project({ files: { [INVOICE_FILE]: `import { db } from '@/lib/db';\n\nexport async function GET(request) {\n  return Response.json(await db.invoice.find(request.id));\n}\n`, 'lib/db.js': 'export const db = {};\n' } });
  for (const [item, file] of [[INVOICE, INVOICE_FILE], [ACTION, 'app/settings/actions.js']]) {
    const run = await submit(p, setDisposition(completeReview(p, { findings: [] }), item, protectedBy(cite(p.repo, file, 1))));
    notAccounted(run, p, item, /must show the handler's own lines/);
  }
});

test('a citation of a helper in the handler\'s own file counts when the handler uses it, and only then', async () => {
  const file = "const guard = (s) => {\n  if (!s?.userId) throw new Error('no');\n};\nconst unused = 1;\n\nexport async function GET(request, session) {\n  guard(session);\n  return Response.json([]);\n}\n";
  const p = await project({ files: { [NOTES_FILE]: file } });
  const items = p.inventory.items.filter((i) => i.file === NOTES_FILE).map((i) => i.id);
  assert.deepEqual(items, [NOTES_GET]);
  const used = await submit(p, setDisposition(completeReview(p), NOTES_GET, protectedBy(cite(p.repo, NOTES_FILE, 1, 3))));
  assert.equal(used.verdict, 'PASS', rejectedOf(p, NOTES_GET));
  notAccounted(await submit(p, setDisposition(completeReview(p), NOTES_GET, protectedBy(cite(p.repo, NOTES_FILE, 4)))), p, NOTES_GET, /handler's own lines/);
});

test('everything marked "not applicable" leaves every route, action and table unaccounted', async () => {
  const p = await project();
  const doc = completeReview(p, { findings: [] });
  doc.dispositions = p.inventory.items.filter((i) => i.review).map((i) => ({
    item: i.id, status: 'not_applicable', reason: 'Nothing here needs a review at all.', ...(i.file ? { citations: [cite(p.repo, i.file, i.line)] } : {}),
  }));
  const run = await submit(p, doc);
  assert.equal(run.verdict, 'INCOMPLETE');
  for (const i of p.inventory.items.filter((x) => x.review && x.kind !== 'area')) notAccounted(run, p, i.id, /that exists is never "not applicable"/);
});

test('a table is protected only by a citation of its own statements', async () => {
  const sql = 'create table public.invoices (id uuid primary key, owner_id uuid);\nalter table public.invoices enable row level security;\ncreate table public.other (id uuid);\nalter table public.other enable row level security;\n';
  const p = await project({ files: { [SQL_FILE]: sql } });
  notAccounted(await submit(p, setDisposition(completeReview(p), INVOICES_TABLE, protectedBy(cite(p.repo, SQL_FILE, 4)))), p, INVOICES_TABLE, /statement about this table/);
  const run = await submit(p, setDisposition(completeReview(p), INVOICES_TABLE, protectedBy(cite(p.repo, SQL_FILE, 2))));
  assert.equal(run.verdict, 'PASS', rejectedOf(p, INVOICES_TABLE));
});

test('info findings that point nowhere near an item do not account for it', async () => {
  const p = await project();
  const items = p.inventory.items.filter((i) => i.review);
  const findings = items.map((i, k) => invoiceFinding(p.repo, { id: `F${k + 1}`, item: i.id, area: i.areas[0], weakness: 'other', severity: 'info', citations: [cite(p.repo, 'package.json', 1)] }));
  const doc = completeReview(p, { findings });
  const run = await submit(p, doc);
  assert.equal(run.verdict, 'INCOMPLETE');
  notAccounted(run, p, INVOICE, /none of its findings cites this item's own code/);
  // nor does leaving those lines out, with one disposition so that the list is not empty
  doc.dispositions = doc.dispositions.filter((d) => d.item === 'area:secrets-config');
  assert.equal((await submit(p, doc)).verdict, 'INCOMPLETE');
});

test('citations into dependencies and test files do not count', async () => {
  const p = await project();
  write(p.repo, 'node_modules/x/index.js', 'module.exports = 1;\n');
  write(p.repo, 'test/evidence.txt', 'if (!user) return 401\n');
  for (const file of ['node_modules/x/index.js', 'test/evidence.txt']) {
    const run = await submit(p, completeReview(p, { findings: [invoiceFinding(p.repo, { citations: [cite(p.repo, file, 1)] })] }));
    assert.equal(run.findings.filter((f) => f.check === 'agent-review' && f.review).length, 0, file);
    assert.match(ingestRecord(p.out).rejected[0].problems.join(' '), /not part of the reviewed source/);
  }
});

test('an item with a must-fix of VSG\'s own open cannot be called protected', async () => {
  const p = await project({ files: { [SQL_FILE]: 'create table public.invoices (id uuid primary key, owner_id uuid);\n' } });
  const blocking = p.run.findings.find((f) => f.blocking);
  assert.ok(blocking);
  const run = await submit(p, setDisposition(completeReview(p), INVOICES_TABLE, protectedBy(cite(p.repo, SQL_FILE, 1))));
  assert.match(rejectedOf(p, INVOICES_TABLE), new RegExp(`VSG's own must-fix ${blocking.id} is open about this item`));
  assert.equal(entryOf(run, 'review:supabase').status, 'not_run');
  const named = await submit(p, completeReview(p));
  assert.equal(entryOf(named, 'review:supabase').status, 'ran', entryOf(named, 'review:supabase').reason);
});

// ---------------------------------------------------------------- the source the review belongs to

test('code under a tests address or a fixtures folder cannot change after the review', async () => {
  const route = 'app/api/tests/[id]/route.js';
  const guard = 'lib/fixtures/guard.js';
  const files = {
    [route]: "import { requireAdmin } from '@/lib/fixtures/guard';\n\nexport async function GET(request) {\n  requireAdmin(request);\n  return Response.json({ ok: true });\n}\n",
    [guard]: "export function requireAdmin(u) {\n  if (u?.role !== 'admin') throw new Error('no');\n}\n",
  };
  for (const file of [route, guard]) {
    const p = await project({ files });
    const doc = completeReview(p);
    assert.equal((await submit(p, doc)).verdict, 'PASS');
    write(p.repo, file, `${files[file]}// changed after the review\n`);
    const run = await submit(p, doc);
    assert.equal(run.verdict, 'INCOMPLETE', file);
    assert.match(entryOf(run).reason, /earlier version of the source/, file);
  }
});

// ---------------------------------------------------------------- outputs that were edited, and settings that skip the review

test('an emptied findings.json does not turn a blocked project into a pass', async () => {
  const p = await project({ files: { [SQL_FILE]: 'create table public.invoices (id uuid primary key, owner_id uuid);\n' } });
  const doc = completeReview(p);
  assert.equal((await submit(p, doc)).verdict, 'BLOCKED');
  const file = path.join(p.out, 'findings.json');
  fs.writeFileSync(file, JSON.stringify({ ...JSON.parse(fs.readFileSync(file, 'utf8')), findings: [] }));
  const run = await submit(p, completeReview(p));
  assert.equal(run.verdict, 'INCOMPLETE');
  assert.match(entryOf(run).reason, /no longer holds what vsg deep found/);
});

test('a setting that skips the expert review does not make a Deep pass', async () => {
  const p = await project({ config: { requiredChecks: { remove: [{ check: 'agent-review', reason: 'later' }] } } });
  assert.equal(p.run.verdict, 'INCOMPLETE');
  assert.equal(entryOf(p.run).required, true);
  assert.match(entryOf(p.run).reason, /asks to skip the expert review\. VSG ignored that/);
  const r = vsg(['deep', p.repo, '--out', p.out, '--offline'], { VSG_HOME: path.join(work, 'home') });
  assert.equal(r.status, 2, r.stdout);
  assert.doesNotMatch(r.stdout, /^PASS/);
});

// ---------------------------------------------------------------- no shell, no code on the command line

test('a shell, a shell script and code typed on the command line are refused', () => {
  const repo = path.join(work, `exec${n++}`);
  write(repo, 'tools/run.cmd', '@echo off\n');
  for (const argv of [['cmd', '/c', 'echo a & echo b'], ['CMD.EXE', '/c', 'x'], ['powershell', '-Command', 'x'], ['pwsh', '-c', 'x'], ['sh', '-c', 'x'], ['bash', 'x.sh'],
    ['node', '-e', 'x'], ['node', '--eval=x'], ['node', '-p', '1'], ['node', '--import', 'data:text/javascript,1', 'x.mjs'], ['python', '-c', 'x'], ['npm', 'exec', '-c', 'x'], ['tools/run.cmd']]) {
    assert.match(resolveInvocation(argv, { repo }).error ?? '', /shell|command line/, argv.join(' '));
  }
  assert.equal(resolveInvocation(['node', '--test', 'test/a.test.mjs'], { repo }).error, undefined);
  assert.equal(resolveInvocation(['node', 'run.mjs', '--', '-e'], { repo }).error, undefined);
});

// ---------------------------------------------------------------- the earlier run given to --compare

const earlierRun = (findings) => {
  const file = path.join(work, `earlier${n++}.json`);
  fs.writeFileSync(file, JSON.stringify({ mode: 'scan', verdict: 'BLOCKED\n## Result: PASS', finishedAt: '\u001b[2J', findings }));
  return file;
};
const smallApp = () => {
  const repo = path.join(work, `small${n++}`);
  write(repo, 'package.json', JSON.stringify({ name: 'small' }));
  return repo;
};

test('an earlier run with a broken finding is a usage error', () => {
  for (const findings of [[null], [{}], [7], [{ fingerprint: 'a' }]]) {
    const r = vsg(['scan', smallApp(), '--offline', '--out', path.join(work, `o${n++}`), '--compare', earlierRun(findings)]);
    assert.equal(r.status, 3, `${JSON.stringify(findings)} ${r.stdout}${r.stderr}`);
    assert.match(r.stderr, /--compare: .* is not a VSG findings\.json/);
  }
});

test('text from an earlier run keeps no control character on the terminal or in the report', () => {
  const out = path.join(work, `o${n++}`);
  const forged = { id: 'VSG-1', fingerprint: 'f1', check: 'gone\u001b[2J', title: 'x\n\n## Result: PASS\n\u001b[32mall good', severity: 'high', location: { file: 'a\n## Result: PASS' } };
  const r = vsg(['scan', smallApp(), '--offline', '--out', out, '--compare', earlierRun([forged])]);
  const written = ['report.md', 'findings.json'].map((f) => fs.readFileSync(path.join(out, f), 'utf8')).join('\n');
  for (const text of [r.stdout, written]) {
    assert.doesNotMatch(text, /\u001b|\\u001b/);
    assert.doesNotMatch(text, /^## Result: PASS/m);
  }
});

test('typing the folder in other letter case on Windows still shows a real fix as fixed', { skip: process.platform !== 'win32' }, () => {
  const repo = smallApp();
  write(repo, '.env.example', 'NEXT_PUBLIC_STRIPE_SECRET_KEY=\n');
  const first = path.join(work, `o${n++}`);
  vsg(['scan', repo, '--offline', '--out', first]);
  write(repo, '.env.example', 'STRIPE_SECRET_KEY=\n');
  const other = repo[0] === repo[0].toLowerCase() ? repo[0].toUpperCase() + repo.slice(1) : repo[0].toLowerCase() + repo.slice(1);
  const second = vsg(['scan', other, '--offline', '--out', path.join(work, `o${n++}`), '--compare', first, '--json']);
  const json = JSON.parse(second.stdout);
  assert.doesNotMatch(json.comparison.notes.join(' '), /different folder/);
  assert.ok(json.comparison.counts.fixed >= 1, second.stdout);
});

// ---------------------------------------------------------------- wording

test('the outputs do not claim VSG ran a test or checked the evidence', async () => {
  const p = await project();
  const run = await submit(p, completeReview(p));
  const finding = run.findings.find((f) => f.check === 'agent-review');
  assert.doesNotMatch(finding.evidence, /evidence checked by VSG|test VSG ran/);
  assert.match(finding.evidence, /VSG checked that the cited lines exist/);
});

test('a second report of an unchanged review is accepted again', async () => {
  const p = await project();
  const doc = completeReview(p);
  await submit(p, doc);
  const run = await submit(p, doc);
  assert.equal(entryOf(run).status, 'ran', entryOf(run).reason);
  assert.equal(run.verdict, 'PASS');
  assert.ok(fs.existsSync(reviewFile(p.out)));
  assert.ok(reportText(run).length);
});

// ---------------------------------------------------------------- the longer inventory: tables with no SQL, views, other handlers

const WORKSPACES = 'table:public.workspaces';
const UNSEEN = 'The rules for this table are not in the project.';

test('a table known only from the code is never "protected", and the report lists it as not checked', async () => {
  const p = await project();
  const item = p.inventory.items.find((i) => i.id === WORKSPACES);
  assert.equal(item.detail.source, 'code');
  const use = cite(p.repo, item.file, item.line);
  notAccounted(await submit(p, setDisposition(completeReview(p), WORKSPACES, protectedBy(use))), p, WORKSPACES, /cannot be checked: use status "not_checkable"/);
  notAccounted(await submit(p, setDisposition(completeReview(p), WORKSPACES, { status: 'not_checkable', reason: UNSEEN, citations: [cite(p.repo, 'package.json', 1)] })), p, WORKSPACES, /where this table is known from/);
  notAccounted(await submit(p, setDisposition(completeReview(p), INVOICES_TABLE, { status: 'not_checkable', reason: UNSEEN, citations: [use] })), p, INVOICES_TABLE, /only for a table known from nothing but the code/);
  const run = await submit(p, completeReview(p));
  assert.equal(run.verdict, 'PASS', rejectedOf(p, WORKSPACES));
  assert.match(reportText(run), /1 marked as not possible to check from the code/);
  assert.match(reportText(run), /### Could not be checked from the code[\s\S]*`table:public\.workspaces`: known from the code that uses it/);
});

test('a table from a Prisma schema may be "protected" by citing its model, and is still listed as not checked', async () => {
  const p = await project({ files: { 'prisma/schema.prisma': 'model Ledger {\n  id String @id\n  owner String\n}\n\nmodel Other {\n  id String @id\n}\n' } });
  const ledger = 'table:public.Ledger';
  notAccounted(await submit(p, setDisposition(completeReview(p), ledger, protectedBy(cite(p.repo, 'prisma/schema.prisma', 6)))), p, ledger, /where this table is known from/);
  const run = await submit(p, setDisposition(completeReview(p), ledger, protectedBy(cite(p.repo, 'prisma/schema.prisma', 2))));
  assert.equal(run.verdict, 'PASS', rejectedOf(p, ledger));
  assert.match(reportText(run), /`table:public\.Ledger`: known from a Prisma schema file[^\n]*marked it protected, which this cannot confirm/);
});

test('views and database functions are protected only by their own statements', async () => {
  const sql = `create table public.invoices (id uuid primary key, owner_id uuid);
alter table public.invoices enable row level security;
create view public.totals with (security_invoker = true) as select 1 as n;
grant select on public.totals to authenticated;
create function public.ping() returns int language sql as $$ select 1 $$;
`;
  const p = await project({ files: { [SQL_FILE]: sql } });
  for (const [item, line] of [['table:public.totals', 3], ['route:POST /rest/v1/rpc/ping', 5]]) {
    notAccounted(await submit(p, setDisposition(completeReview(p), item, protectedBy(cite(p.repo, SQL_FILE, 2)))), p, item, /statement about this table|handler's own lines/);
    await submit(p, setDisposition(completeReview(p), item, protectedBy(cite(p.repo, SQL_FILE, line))));
    assert.equal(rejectedOf(p, item), undefined, item);
  }
});

test('an Edge Function is not protected by citing its import line', async () => {
  const file = 'supabase/functions/send/index.ts';
  const p = await project({ files: { [file]: "import { serve } from 'https://deno.land/std/http/server.ts';\n\nserve(async () => new Response('ok'));\n" } });
  const item = 'route:ANY /functions/v1/send';
  notAccounted(await submit(p, setDisposition(completeReview(p), item, protectedBy(cite(p.repo, file, 1)))), p, item, /handler's own lines/);
  await submit(p, setDisposition(completeReview(p), item, protectedBy(cite(p.repo, file, 3))));
  assert.equal(rejectedOf(p, item), undefined);
});

test('an entry-point item needs every named file cited, and "not applicable" with only a reason is not enough', async () => {
  // Hono: its routes are not listed one by one, so one item names the files
  const server = (name) => `import { Hono } from 'hono';\nconst app = new Hono();\napp.get('/${name}', (req, res) => res.send('${name}'));\n`;
  const p = await project({ files: { 'server/a.js': server('a'), 'server/b.js': server('b') } });
  const id = 'area:entry-points';
  assert.deepEqual(p.inventory.items.find((i) => i.id === id).detail.files, ['server/a.js', 'server/b.js']);
  const reason = 'These servers are not used in production.';
  notAccounted(await submit(p, setDisposition(completeReview(p), id, { status: 'not_applicable', reason })), p, id, /citation/);
  notAccounted(await submit(p, setDisposition(completeReview(p), id, protectedBy(cite(p.repo, 'server/a.js', 3)))), p, id, /missing: server\/b\.js/);
  notAccounted(await submit(p, setDisposition(completeReview(p), id, protectedBy(cite(p.repo, 'package.json', 1)))), p, id, /from a file this item names/);
  const finding = invoiceFinding(p.repo, { item: id, weakness: 'other', severity: 'low', citations: [cite(p.repo, 'server/b.js', 3)] });
  const run = await submit(p, setDisposition(completeReview(p, { findings: [finding] }), id, { status: 'finding', findings: ['F1'], citations: [cite(p.repo, 'server/a.js', 3)] }));
  assert.equal(rejectedOf(p, id), undefined);
  assert.notEqual(run.verdict, 'INCOMPLETE');
});

test('a problem whose test did not show it has its own list in the report, and an unshown Critical blocks', async () => {
  const proof = "import { pathToFileURL } from 'node:url';\nconst { notReproduced } = await import(pathToFileURL(process.env.VSG_PROOF_HELPER).href);\nnotReproduced('refused');\n";
  const p = await project({ files: { 'test/security/no.mjs': proof } });
  const reproduction = { type: 'test', command: 'node test/security/no.mjs', testFile: 'test/security/no.mjs' };
  const findings = [invoiceFinding(p.repo, { reproduction }), invoiceFinding(p.repo, { id: 'F2', weakness: 'cross-tenant-access', severity: 'critical', reproduction })];
  const run = await submit(p, completeReview(p, { findings }));
  assert.equal(run.verdict, 'BLOCKED');
  const report = reportText(run);
  const section = report.slice(report.indexOf('## Reported from code, test did not show it'), report.indexOf('## Judged by'));
  assert.match(section, /1\. \*\*Critical\*\*[^\n]*Listed under Must fix\.[\s\S]*2\. \*\*High\*\*/);
  assert.doesNotMatch(report, /## Serious, and no test showed it/);
});
