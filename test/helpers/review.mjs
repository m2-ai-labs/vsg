// Helpers for the expert review tests (docs/review-contract.md): a small Next.js style project, a real `vsg deep` run over it, and a
// complete, valid review file with real citation tokens, so that each test changes one thing.
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { makeCitation } from '../../src/agent/cite.mjs';
import { aboutItem, handlerRanges } from '../../src/agent/relate.mjs';
import { reportWithAgentFindings } from '../../src/agent/report.mjs';
import { discoverChecks } from '../../src/core/checks.mjs';
import { runPipeline } from '../../src/core/pipeline.mjs';

export const bin = fileURLToPath(new URL('../../bin/vsg.mjs', import.meta.url));

export const INVOICE_FILE = 'app/api/invoices/[id]/route.js';
export const NOTES_FILE = 'app/api/notes/route.js';
export const HEALTH_FILE = 'app/api/health/route.js';
export const HOOKS_FILE = 'app/api/webhooks/github/route.js';
export const ACTIONS_FILE = 'app/settings/actions.js';
export const SQL_FILE = 'supabase/migrations/001_init.sql';

export const INVOICE = 'route:GET /api/invoices/[id]';
export const NOTES_GET = 'route:GET /api/notes';
export const NOTES_POST = 'route:POST /api/notes';
export const HEALTH = 'route:GET /api/health';
export const HOOKS = 'route:POST /api/webhooks/github';
export const ACTION = `action:${ACTIONS_FILE}#renameWorkspace`;
export const INVOICES_TABLE = 'table:public.invoices';

// The invoice handler is plain enough to be imported and called by a reproduction test. It has the classic flaw: it checks that
// somebody is signed in and never that the invoice is theirs.
const INVOICE_ROUTE = `const INVOICES = { 'inv-1': { id: 'inv-1', orgId: 'org-a', total: 100 } };

export async function GET(request, session) {
  if (!session?.userId) return { status: 401, body: null };
  const invoice = INVOICES[request.params.id];
  if (!invoice) return { status: 404, body: null };
  return { status: 200, body: invoice };
}
`;

export const BASE_FILES = {
  'package.json': `${JSON.stringify({ name: 'review-app', private: true, type: 'module', scripts: { test: 'node' }, dependencies: { next: '16.0.0', '@supabase/supabase-js': '2.0.0' } }, null, 2)}\n`,
  [INVOICE_FILE]: INVOICE_ROUTE,
  [NOTES_FILE]: `export async function GET() {
  return Response.json([]);
}

export async function POST(request) {
  const body = await request.json();
  return Response.json({ title: String(body.title) });
}
`,
  [HEALTH_FILE]: "export async function GET() {\n  return Response.json({ ok: true });\n}\n",
  [HOOKS_FILE]: `export async function POST(request) {
  const signature = request.headers.get('x-hub-signature-256');
  if (!signature) return new Response('missing', { status: 401 });
  return new Response('ok');
}
`,
  [ACTIONS_FILE]: `'use server';
import { createClient } from '@/lib/supabase';

export async function renameWorkspace(name) {
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) throw new Error('not signed in');
  await supabase.from('workspaces').update({ name }).eq('owner_id', user.id);
}
`,
  'lib/supabase.js': 'export async function createClient() {\n  return null;\n}\n',
  [SQL_FILE]: `create table public.invoices (
  id uuid primary key,
  owner_id uuid not null
);
alter table public.invoices enable row level security;
create policy invoices_owner on public.invoices for select using (auth.uid() = owner_id);
`,
  '.env.example': 'NEXT_PUBLIC_SUPABASE_URL=\nSUPABASE_SERVICE_ROLE_KEY=\n',
};

export const write = (root, name, text) => {
  const file = path.join(root, name);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, text);
};
export const readJson = (file) => JSON.parse(fs.readFileSync(file, 'utf8'));

let checksOnce;
const realChecks = () => (checksOnce ??= discoverChecks());

/** `vsg deep` with the real default checks (Node only), offline. */
export async function deep({ repo, out }, { flags = {}, extraChecks = [] } = {}) {
  const real = await realChecks();
  const replaced = new Set(extraChecks.map((c) => c.id));
  return runPipeline({ mode: 'deep', repo, out, checks: [...real.filter((c) => !replaced.has(c.id)), ...extraChecks], flags: { extended: false, offline: true, ...flags } });
}

let counter = 0;
/**
 * A fresh project with a first deep run. `files` are added to (or replace) the base files.
 * Returns { repo, out, run, inventory, own } where `own` is the findings of VSG's own checks.
 */
export async function reviewProject(work, { files = {}, config, extraChecks, flags } = {}) {
  const n = counter++;
  const repo = path.join(work, `app${n}`);
  const out = path.join(work, `out${n}`);
  for (const [name, text] of Object.entries({ ...BASE_FILES, ...files })) write(repo, name, text);
  if (config) write(repo, 'vsg.config.json', JSON.stringify(config));
  const run = await deep({ repo, out }, { extraChecks, flags });
  return { repo, out, run, inventory: readJson(path.join(out, 'inventory.json')), own: readJson(path.join(out, 'findings.json')).findings };
}

export const cite = (repo, file, start = 1, end = start) => makeCitation(repo, file, start, end).token;

/** The one invoice finding, with a real citation. */
export const invoiceFinding = (repo, over = {}) => ({
  id: 'F1', item: INVOICE, area: 'access-control', weakness: 'missing-ownership-check', severity: 'high', confidence: 'high',
  title: "Invoice read does not check the caller's organization",
  scenario: 'A member of org-b requests an invoice id of org-a and receives it.',
  impact: 'Cross-tenant disclosure of invoices.',
  fix: "Scope the lookup to the caller's organization.",
  verify: 'Request the invoice as another organization and expect 404.',
  citations: over.citations ?? [cite(repo, INVOICE_FILE, 3, 7)],
  reproduction: { type: 'none' },
  ...over,
});

const NOTE = 'The cited lines were read and they protect this item.';
const UNSEEN = 'The rules for this table are not in the project, so they could not be read.';
/** Tokens that show the item's own code: the handler's first lines, the item's own line, or each file a whole-app item names. */
export function ownCitations(repo, i) {
  if (i.detail?.files?.length) return i.detail.files.slice(0, 40).map((file) => cite(repo, file, 1));
  if (i.kind === 'area') return [];
  if (i.kind !== 'route' && i.kind !== 'action') return [cite(repo, i.file, i.line)];
  const ranges = handlerRanges(repo, i);
  const own = ranges.find((r) => r.start <= i.line && r.end >= i.line) ?? ranges[0];
  return [cite(repo, i.file, own.start, Math.min(own.end, own.start + 199, fs.readFileSync(path.join(repo, i.file), 'utf8').replace(/\n$/, '').split('\n').length))];
}

/**
 * A complete review that VSG accepts: every reviewable inventory item has a disposition with real citations, and the invoice route has
 * the one finding (unless `findings` says otherwise; without a finding the route is marked protected).
 */
export function completeReview({ repo, out }, { findings } = {}) {
  const inventory = readJson(path.join(out, 'inventory.json'));
  // medium, so that the unchanged review is a pass: a high finding without a test is not (the gate keeps that as INCOMPLETE)
  const list = findings ?? [invoiceFinding(repo, { severity: 'medium' })];
  // An item with a finding of VSG's own open cannot be called protected: the entry names VSG's finding instead.
  const summary = path.join(out, 'findings.json');
  const open = (fs.existsSync(summary) ? readJson(summary).findings : []).filter((f) => f.check !== 'agent-review' && f.status !== 'accepted');
  const dispositions = inventory.items.filter((i) => i.review).map((i) => {
    const mine = list.filter((f) => f.item === i.id);
    const files = i.detail?.files?.length ? { citations: ownCitations(repo, i) } : {};
    if (mine.length) return { item: i.id, status: 'finding', findings: mine.map((f) => f.id), ...files };
    const own = open.filter((f) => aboutItem(i, f, inventory.items));
    if (own.length) return { item: i.id, status: i.kind === 'area' ? 'has_findings' : 'finding', findings: own.slice(0, 20).map((f) => f.id), ...files };
    // A whole-app question whose own files hold a finding filed on another item says so, instead of "protected".
    const elsewhere = list.filter((f) => f.citations.some((t) => i.detail?.files?.some((file) => t.endsWith(`:${file}`))));
    if (elsewhere.length) return { item: i.id, status: 'has_findings', findings: elsewhere.map((f) => f.id), ...files };
    if (files.citations) return { item: i.id, status: 'protected', ...files, note: NOTE };
    if (i.kind === 'area') return { item: i.id, status: 'not_applicable', reason: 'Nothing in this small test app needs a review for this question.' };
    if (i.kind === 'table' && i.detail?.source === 'code') return { item: i.id, status: 'not_checkable', reason: UNSEEN, citations: ownCitations(repo, i) };
    return { item: i.id, status: 'protected', citations: ownCitations(repo, i), note: NOTE };
  });
  return { schemaVersion: 2, agent: { name: 'stub-agent', version: '9.9.9', model: 'stub-model' }, dispositions, findings: list };
}

export const dispositionOf = (doc, item) => doc.dispositions.find((d) => d.item === item);
export const setDisposition = (doc, item, next) => {
  const at = doc.dispositions.findIndex((d) => d.item === item);
  if (at < 0) throw new Error(`no disposition for ${item}`);
  doc.dispositions[at] = { item, ...next };
  return doc;
};
export const dropDisposition = (doc, item) => {
  doc.dispositions = doc.dispositions.filter((d) => d.item !== item);
  return doc;
};

export const reviewFile = (out) => path.join(out, 'agent', 'findings.json');
export const writeReview = (out, content) => write(out, 'agent/findings.json', typeof content === 'string' ? content : JSON.stringify(content));
export const report = ({ repo, out }) => reportWithAgentFindings({ repo, out });
/** Writes the review file and runs `vsg report`. */
export const submit = (project, content) => {
  writeReview(project.out, content);
  return report(project);
};

export const vsg = (args, env = {}) => spawnSync(process.execPath, [bin, ...args], { encoding: 'utf8', env: { ...process.env, VSG_EXTENDED: '', ...env } });

export const entryOf = (run, id = 'agent-review') => run.coverage.find((c) => c.id === id);
export const reviewFindings = (run) => run.findings.filter((f) => f.check === 'agent-review' && f.category === 'agent-finding');
/** What VSG did not accept: these are not findings, so they are read from the run's record. */
export const rejectedFindings = (run) => ingestRecord(run.outputs.dir).rejected.map((r) => ({ title: `Review finding rejected: ${r.title}`, description: r.problems.join('; ') }));
export const ingestRecord = (out) => readJson(path.join(out, 'raw', 'agent-review', 'ingest.json'));
/** The long report, with everything in it. What an owner reads first is ownerText. */
export const reportText = (run) => fs.readFileSync(run.outputs.details, 'utf8');
export const ownerText = (run) => fs.readFileSync(run.outputs.report, 'utf8');

const PREAMBLE = "import { pathToFileURL } from 'node:url';\nconst { reproduced, notReproduced } = await import(pathToFileURL(process.env.VSG_PROOF_HELPER).href);\n";

/** A reproduction test that calls the real invoice handler and reports through VSG's proof helper. */
export const INVOICE_PROOF = `${PREAMBLE}const { GET } = await import('../../app/api/invoices/[id]/route.js');
const res = await GET({ params: { id: 'inv-1' } }, { userId: 'u-bob', orgId: 'org-b' });
if (res.status === 200 && res.body.orgId === 'org-a') reproduced('org-b read an org-a invoice');
else notReproduced('the request was refused');
`;

/** A reproduction entry that runs `node test/security/<name>`. */
export const nodeTest = (name) => ({ type: 'test', command: `node test/security/${name}`, testFile: `test/security/${name}` });
