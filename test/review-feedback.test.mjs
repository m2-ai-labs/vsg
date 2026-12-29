// What the first benchmark run's assistants ran into (benchmarks/review/results/2026-12-23-run-1.md): area items with problems filed
// elsewhere, observations, dry runs by hand, readable results, the missing lockfile and the scorer's "caught by VSG" line.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { after, before, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { score } from '../scripts/bench-review.mjs';
import { validateReview } from '../src/agent/schema.mjs';
import { cutLine } from '../src/core/report.mjs';
import { run as posture } from '../src/checks/install-posture/index.mjs';
import { detect } from '../src/core/detect.mjs';
import { rm, tmp } from './helpers/index.mjs';
import {
  INVOICE_FILE, INVOICE_PROOF, NOTES_GET, SQL_FILE, cite, completeReview, deep, dispositionOf, entryOf, ingestRecord, invoiceFinding,
  nodeTest, readJson, report, reportText, reviewFindings, reviewProject, setDisposition, submit, vsg, write, writeReview,
} from './helpers/review.mjs';

let work;
before(() => { work = tmp('vsg-feedback-'); });
after(() => rm(work));

const root = fileURLToPath(new URL('..', import.meta.url));
// a framework whose routes are not listed one by one, so there is one item for all of its handlers
const SERVER = { 'server.js': "import { Hono } from 'hono';\nconst app = new Hono();\napp.get('/admin', (req, res) => res.send('all users'));\n" };
const HONO = { 'package.json': `${JSON.stringify({ name: 'x', private: true, type: 'module', dependencies: { hono: '4.0.0', next: '16.0.0' } })}\n`, ...SERVER };
const AREA = 'area:secrets-config';
const ENTRY = 'area:entry-points';
const ignored = (run, item) => ingestRecord(run.outputs.dir).rejectedDispositions.find((r) => r.item === item)?.problems.join('; ') ?? '';

test('an area item can list problems filed on other items, and is never counted as protected', async () => {
  const p = await reviewProject(work);
  const doc = completeReview(p);
  setDisposition(doc, AREA, { status: 'has_findings', findings: ['F1'] });
  const run = await submit(p, doc);
  assert.equal(ignored(run, AREA), '');
  assert.equal(entryOf(run, 'review:secrets-config').status, 'ran');
  const vsgId = reviewFindings(run)[0].id;
  assert.match(reportText(run), new RegExp(`\`area:secrets-config\`, has findings: ${vsgId} \\(your assistant's F1\\)`));
  // area:supply-chain lists VSG's own lockfile finding the same way
  assert.deepEqual(run.judged.items.filter((i) => i.status === 'has_findings').map((i) => i.item), [AREA, 'area:supply-chain']);
  assert.ok(run.judged.items.filter((i) => i.status === 'protected').every((i) => i.item !== AREA));
});

test('has_findings takes accepted findings and VSG\'s own, only on area items', async () => {
  const p = await reviewProject(work);
  for (const [item, findings, why] of [[AREA, ['F9'], /F9 is not an accepted finding/], [AREA, ['VSG-00000000'], /not an open finding of VSG/], [NOTES_GET, ['F1'], /only for area: items/]]) {
    const run = await submit(p, setDisposition(completeReview(p), item, { status: 'has_findings', findings }));
    assert.match(ignored(run, item), why);
  }
  assert.match(validateReview({ ...completeReview(p), dispositions: [{ item: AREA, status: 'has_findings', findings: [] }] }).errors.join(';'), /must list the ids/);
});

test('an area item marked protected while a finding cites one of its own files is rejected with the status to use', async () => {
  const p = await reviewProject(work, { files: HONO });
  const finding = invoiceFinding(p.repo, { citations: [cite(p.repo, INVOICE_FILE, 3, 7), cite(p.repo, 'server.js', 3)] });
  const doc = completeReview(p, { findings: [finding] });
  assert.equal(dispositionOf(doc, ENTRY).status, 'has_findings');
  assert.equal(ignored(await submit(p, doc), ENTRY), '');
  setDisposition(doc, ENTRY, { status: 'protected', citations: [cite(p.repo, 'server.js', 1, 3)], note: 'The handlers were read and they are safe.' });
  const run = await submit(p, doc);
  assert.match(ignored(run, ENTRY), /cites one of this item's own files: use status "has_findings"/);
  assert.equal(run.verdict, 'INCOMPLETE');
  assert.match(entryOf(run, 'review:access-control').reason, /In the access-control part of the review, 1 of its \d+ items is not accounted for/);
});

test('observations are listed apart, counted and capped, and change no status or verdict', async () => {
  const p = await reviewProject(work);
  const clean = completeReview(p, { findings: [] });
  const without = await submit(p, clean);
  const observations = Array.from({ length: 18 }, (_, n) => ({ item: NOTES_GET, title: `No header number ${n}`, note: 'Adding it would help.', ...(n === 0 ? { citation: cite(p.repo, INVOICE_FILE, 1) } : {}) }));
  observations.push({ item: 'route:GET /nowhere', title: 'Nowhere', note: 'x' });
  const run = await submit(p, { ...clean, observations });
  assert.deepEqual([run.verdict, run.counts, dispositionOf(clean, NOTES_GET).status], [without.verdict, without.counts, 'protected']);
  const text = reportText(run);
  assert.match(text, /## Suggestions from your assistant, not findings/);
  assert.match(text, /No header number 0 \(`route:GET \/api\/notes`, `app\/api\/invoices\/\[id\]\/route.js:1`\)/);
  assert.match(text, /10 smaller ones were left out here/);
  assert.doesNotMatch(text, /No header number 8/);
  assert.match(text, /Left out: .*nowhere.*not an item/);
  assert.deepEqual([run.observations.total, run.observations.items.length, run.observations.more], [18, 8, 10]);
  const cli = vsg(['report', p.repo, '--out', p.out]);
  assert.match(cli.stdout, /Suggestions from your assistant, not findings: 8 .*and 10 smaller left out/);
  assert.equal(JSON.parse(vsg(['report', p.repo, '--out', p.out, '--json']).stdout).observations.total, 18);
});

test('a review that turns every finding into an observation does not pass while VSG holds a must-fix', async () => {
  const hooks = { 'app/api/webhooks/stripe/route.js': "import Stripe from 'stripe';\nexport async function POST(request) {\n  const event = await request.json();\n  return Response.json({ paid: event.type });\n}\n", 'package.json': `${JSON.stringify({ name: 'x', private: true, type: 'module', dependencies: { next: '16.0.0', stripe: '17.0.0' } })}\n` };
  const p = await reviewProject(work, { files: hooks });
  assert.ok(p.own.some((f) => f.blocking), 'VSG\'s own webhook check blocks');
  const doc = completeReview(p, { findings: [] });
  doc.dispositions = doc.dispositions.map((d) => (d.status === 'finding' || d.status === 'has_findings'
    ? { item: d.item, status: 'protected', citations: [cite(p.repo, 'app/api/webhooks/stripe/route.js', 2, 5)], note: 'The cited lines protect this item well.' } : d));
  doc.observations = doc.dispositions.map((d) => ({ item: d.item, title: 'Could be sturdier', note: 'A note.' }));
  const run = await submit(p, doc);
  assert.equal(run.verdict, 'BLOCKED');
});

test('the report keeps the assistant\'s id, puts "Where" at the first citation and keeps the finding\'s identity', async () => {
  const p = await reviewProject(work);
  const own = invoiceFinding(p.repo, { id: 'F2' });
  const first = await submit(p, completeReview(p, { findings: [own] }));
  const moved = { ...own, citations: [cite(p.repo, SQL_FILE, 6), ...own.citations] };
  const run = await submit(p, completeReview(p, { findings: [moved] }));
  const [finding] = reviewFindings(run);
  assert.deepEqual([finding.location.file, finding.location.line], [SQL_FILE, 6]);
  assert.equal(finding.id, reviewFindings(first)[0].id);
  assert.match(reportText(run), new RegExp(`${finding.id} \\(your assistant's F2\\)`));
  assert.match(vsg(['report', p.repo, '--out', p.out]).stdout, /your assistant's F2/);
});

test('evidence is cut between words, never inside the proof line, and Node warnings are left out', async () => {
  const proof = 'VSG-PROOF <proof token> reproduced';
  const long = `${'word '.repeat(10)}$ node test/security/remove-member.test.mjs ${proof} trailing words that go on`;
  for (let max = 20; max < long.length; max++) {
    const cut = cutLine(long, max);
    if (cut === long) continue;
    assert.ok(cut.endsWith(' ...'), cut);
    const kept = cut.slice(0, -4);
    assert.ok(long.startsWith(`${kept} `), `${max}: ${cut}`);
    assert.ok(!/VSG-PROOF( <proof| <proof token>)?$/.test(kept), `${max}: ${cut}`);
  }
  const p = await reviewProject(work);
  write(p.repo, 'test/security/warn.test.mjs', `process.emitWarning('types are stripped', 'ExperimentalWarning');\n${INVOICE_PROOF}`);
  const run = await submit(p, completeReview(p, { findings: [invoiceFinding(p.repo, { reproduction: nodeTest('warn.test.mjs') })] }));
  const [finding] = reviewFindings(run);
  assert.equal(finding.review.reproduction, 'reproduced');
  assert.match(finding.evidence, /VSG-PROOF <proof token> reproduced/);
  assert.doesNotMatch(finding.evidence, /ExperimentalWarning|trace-warnings/);
});

test('the terminal says the ratings, what a test confirmed, and that an offline run looked up no package holes', async () => {
  const p = await reviewProject(work);
  write(p.repo, 'test/security/a.test.mjs', INVOICE_PROOF);
  writeReview(p.out, completeReview(p, { findings: [invoiceFinding(p.repo, { severity: 'medium', reproduction: nodeTest('a.test.mjs') })] }));
  const out = vsg(['report', p.repo, '--out', p.out]).stdout;
  const lines = out.split('\n');
  assert.match(lines[0], /^PASS: passed the \d+ Deep checks that ran$/);
  assert.match(out.replace(/\s+/g, ' '), /Known holes in your packages were not looked up \(offline\)\./);
  assert.ok(lines.includes('Offline: known holes in your packages were not looked up.'));
  assert.match(out, /Findings: .*Ratings: .*medium.*Observed in a test VSG ran: 1\./);
  assert.match(fs.readFileSync(path.join(p.out, 'report-details.md'), 'utf8'), /Offline: known holes/);
});

test('hints name the review file from the project folder, and --compare takes the output folder', async () => {
  const p = await reviewProject(work);
  const inside = path.join(p.repo, '.vsg');
  await deep({ repo: p.repo, out: inside });
  write(inside, 'agent/findings.json', '{');
  const run = await report({ repo: p.repo, out: inside });
  assert.match(entryOf(run).reason, /^\.vsg\/agent\/findings\.json is not valid JSON/);
  const blocked = await reviewProject(work);
  write(blocked.repo, 'test/security/a.test.mjs', INVOICE_PROOF);
  writeReview(blocked.out, completeReview(blocked, { findings: [invoiceFinding(blocked.repo, { reproduction: nodeTest('a.test.mjs') })] }));
  const out = vsg(['report', blocked.repo, '--out', blocked.out]).stdout.replace(/\s+/g, ' ');
  assert.match(out, /with --compare /);
  assert.doesNotMatch(out, /--compare \S*findings\.json/);
});

test('no request to check vsg.accept.json and vsg.config.json by hand when neither exists', async () => {
  const p = await reviewProject(work);
  assert.doesNotMatch(fs.readFileSync(path.join(p.out, 'report-details.md'), 'utf8'), /by hand\.\n|vsg\.accept\.json and vsg\.config\.json/);
  const some = await reviewProject(work, { config: { publicTables: ['plans'] } });
  assert.match(fs.readFileSync(path.join(some.out, 'report-details.md'), 'utf8'), /Review vsg.config.json by hand/);
});

test('vsg cite --quiet prints only the tokens, one per line in argument order', async () => {
  const p = await reviewProject(work);
  const r = vsg(['cite', `${INVOICE_FILE}:3-7`, `${SQL_FILE}:1`, '--repo', p.repo, '--quiet']);
  assert.equal(r.stderr, '');
  assert.equal(r.stdout, `${cite(p.repo, INVOICE_FILE, 3, 7)}\n${cite(p.repo, SQL_FILE, 1)}\n`);
});

test('the new weakness classes are accepted', async () => {
  const p = await reviewProject(work);
  for (const weakness of ['business-logic-abuse', 'access-not-revoked', 'data-not-deleted', 'payment-state-not-verified']) {
    assert.deepEqual(validateReview(completeReview(p, { findings: [invoiceFinding(p.repo, { weakness })] })).errors, []);
  }
});

test('the playbooks rate a record read by id the same way, and state one rule for fakes', () => {
  const read = (f) => fs.readFileSync(path.join(root, 'playbook', f), 'utf8');
  for (const f of ['README.md', 'access-control.md']) assert.match(read(f), /long random value that is never shown to anyone but its owner/);
  assert.match(read('README.md'), /replace the outside world .* any package that is not installed/);
  for (const f of ['webhooks-integrations.md', 'payments.md']) assert.match(read(f), /stand-in verifier/);
  const skill = fs.readFileSync(path.join(root, 'skill', 'vibe-security-gate', 'SKILL.md'), 'utf8');
  for (const words of ['results, not failures', '--out', 'Observed in a test VSG ran, does not block', 'Shown on a copy', '"unknown"', 'and nowhere else']) assert.ok(skill.includes(words), words);
});

test('the playbook\'s example test runs by hand exactly as the brief describes, and finds any @/ import', async () => {
  const route = `import { NextResponse } from 'next/server';
import { createClient } from '@/lib/supabase/server';
import { createAdminClient } from '@/lib/supabase/admin';
import { invoiceId } from '@/lib/ids';

export async function GET(request: Request, { params }: { params: Promise<{ id: string }> }) {
  const { data: { user } } = await (await createClient()).auth.getUser();
  if (!user) return NextResponse.json({}, { status: 401 });
  const { data } = await createAdminClient().from('invoices').select('*').eq('id', invoiceId(await params)).maybeSingle();
  return NextResponse.json(data);
}
`;
  const p = await reviewProject(work, { files: { 'app/api/invoices/[id]/route.ts': route, 'src/lib/ids.ts': 'export const invoiceId = (p: { id: string }): string => p.id;\n' } });
  const brief = fs.readFileSync(path.join(p.out, 'agent', 'brief.md'), 'utf8');
  // the command the brief prints for this shell names the helper; the test file itself never does
  const helper = /\nVSG_PROOF_HELPER='(.*?)' NODE_NO_WARNINGS=1 node test\/security\/x\.test\.mjs/.exec(brief)?.[1];
  assert.ok(helper && fs.existsSync(helper), 'the brief prints the command with the helper path');
  assert.match(helper, /[\\/]bin[\\/]proof-helper\.cjs$/, 'the path given for a dry run is outside src');
  assert.ok(brief.includes(`$env:VSG_PROOF_HELPER='${helper}'; $env:NODE_NO_WARNINGS='1'; node test/security/x.test.mjs`));
  assert.ok(!brief.includes('VSG_PROOF_HELPER ??'), 'no path of this machine is offered for the test file');
  const example = /```js\n(\/\/ test\/security\/invoice-owner\.test\.mjs[\s\S]*?)```/.exec(fs.readFileSync(path.join(root, 'playbook', 'README.md'), 'utf8').replace(/\r/g, ''))[1];
  write(p.repo, 'test/security/invoice-owner.test.mjs', example);
  const env = { ...process.env };
  delete env.VSG_PROOF_HELPER;
  delete env.VSG_PROOF_TOKEN;
  const run = (extra) => spawnSync(process.execPath, ['--experimental-strip-types', 'test/security/invoice-owner.test.mjs'], { cwd: p.repo, encoding: 'utf8', env: { ...env, ...extra } });
  const unset = run({});
  assert.notEqual(unset.status, 0);
  assert.match(unset.stderr, /^This is a proof test of VSG\. Run it with: vsg proof$/m);
  const r = run({ VSG_PROOF_HELPER: helper });
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stdout, /Dry run \(no VSG_PROOF_TOKEN\): this test would report "reproduced"/);
  assert.match(brief, /--experimental-transform-types/);
});

test('install-posture reports a missing lockfile once per project root', async () => {
  const go = async (files) => {
    const repo = path.join(work, `lock${Math.random().toString(36).slice(2)}`);
    for (const [name, text] of Object.entries(files)) write(repo, name, typeof text === 'string' ? text : JSON.stringify(text));
    return (await posture({ repo, detection: detect(repo) })).findings.filter((f) => f.ruleId === 'install-posture/no-lockfile');
  };
  const deps = { dependencies: { left: '1.0.0' } };
  const [one, ...rest] = await go({ 'package.json': deps });
  assert.deepEqual([rest.length, one.severity, one.category, one.subject], [0, 'low', 'posture', 'file:package.json']);
  for (const command of ['npm install', 'pnpm install', 'yarn install', 'bun install']) assert.ok(one.fix.includes(command), command);
  assert.match((await go({ 'package.json': { ...deps, packageManager: 'pnpm@10.0.0' } }))[0].fix, /^Run `pnpm install` in the project folder/);
  for (const lock of ['package-lock.json', 'npm-shrinkwrap.json', 'pnpm-lock.yaml', 'yarn.lock', 'bun.lock', 'bun.lockb']) assert.deepEqual(await go({ 'package.json': deps, [lock]: '' }), [], lock);
  assert.deepEqual(await go({ 'package.json': { name: 'x' } }), []);
  assert.deepEqual(await go({ 'package.json': { workspaces: ['apps/*'] }, 'package-lock.json': '{}', 'apps/web/package.json': deps }), []);
  assert.deepEqual(await go({ 'package.json': {}, 'pnpm-workspace.yaml': "packages:\n  - 'apps/**'\n", 'pnpm-lock.yaml': '', 'apps/a/b/package.json': deps }), []);
  const unlocked = await go({ 'package.json': { workspaces: ['apps/*'] }, 'apps/web/package.json': deps, 'apps/api/package.json': deps });
  assert.deepEqual(unlocked.map((f) => f.location.file), ['package.json']);
  const outside = await go({ 'package.json': { workspaces: ['apps/*'] }, 'package-lock.json': '{}', 'tools/x/package.json': deps });
  assert.deepEqual(outside.map((f) => f.location.file), ['tools/x/package.json']);
});

test('install-posture runs in Quick and Deep runs, and a missing lockfile never blocks', async () => {
  const p = await reviewProject(work);
  const found = p.own.find((f) => f.title === 'No lockfile: package.json');
  assert.deepEqual([found?.severity, found?.blocking], ['low', false]);
  const scan = vsg(['scan', p.repo, '--out', path.join(work, 'quick'), '--offline', '--json']);
  assert.ok(readJson(path.join(work, 'quick', 'findings.json')).findings.some((f) => f.title === 'No lockfile: package.json'), scan.stderr);
});

test('the scorer shows a flaw VSG\'s own check reported as caught by it, not as found', async () => {
  const hook = 'app/api/webhooks/stripe/route.js';
  const files = { [hook]: "import Stripe from 'stripe';\nexport async function POST(request) {\n  const event = await request.json();\n  return Response.json({ paid: event.type });\n}\n", 'package.json': `${JSON.stringify({ name: 'x', private: true, type: 'module', dependencies: { next: '16.0.0', stripe: '17.0.0' } })}\n` };
  const p = await reviewProject(work, { files });
  const doc = completeReview(p, { findings: [] });
  doc.observations = [{ item: 'route:POST /api/webhooks/stripe', title: 'Webhook', note: 'Unsigned events are accepted.' }];
  await submit(p, doc);
  const dir = path.join(work, 'bench');
  write(dir, 'answers.json', JSON.stringify({ app: 'small', flaws: [{ id: 'S-1', title: 'Unsigned webhook', files: [hook], item: 'route:POST /api/webhooks/stripe', acceptableWeaknesses: ['missing-signature-verification'], severity: 'high' }] }));
  const at = { repo: p.repo, out: p.out };
  const result = score({ runs: [{ answers: 'answers.json', vulnerable: at, fixed: at }] }, dir);
  assert.deepEqual([result.totals.found, result.totals.caughtByOwnCheck, result.apps[0].flaws[0].caughtByOwnCheck], [0, 1, 'stripe-webhook']);
});
