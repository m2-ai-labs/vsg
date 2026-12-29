// What the second benchmark run's assistants ran into (benchmarks/review/results/2026-12-23-run-2.md): an unreadable rejection, no
// place to add to a VSG finding or to say where else one flaw reaches, two vocabularies, and Node's warnings in the evidence.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { after, before, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { groupProblems } from '../src/agent/problems.mjs';
import { validateReview } from '../src/agent/schema.mjs';
import { rm, tmp } from './helpers/index.mjs';
import {
  INVOICE, INVOICE_FILE, INVOICE_PROOF, NOTES_GET, cite, completeReview, dispositionOf, entryOf, ingestRecord, invoiceFinding, nodeTest,
  readJson, reportText, reviewFindings, reviewProject, setDisposition, submit, vsg, write, writeReview,
} from './helpers/review.mjs';

let work;
before(() => { work = tmp('vsg-round4-'); });
after(() => rm(work));

const root = fileURLToPath(new URL('..', import.meta.url));
const read = (file) => fs.readFileSync(path.join(root, file), 'utf8').replace(/\r/g, '');
const ownOf = (p) => readJson(path.join(p.out, 'findings.json')).findings.filter((f) => f.check !== 'agent-review');
const briefOf = (p) => fs.readFileSync(path.join(p.out, 'agent', 'brief.md'), 'utf8');
const refusedOf = (p, item) => ingestRecord(p.out).rejectedDispositions.find((r) => r.item === item)?.problems.join(' ') ?? '';
// a public environment variable with a secret's name is a must-fix of VSG's own; the missing lockfile is one that does not block
const OWN = { '.env.local': 'NEXT_PUBLIC_STRIPE_SECRET_KEY=placeholder\n' };

test('problems with one cause are said once, with a count and at most three examples', () => {
  const list = [1, 2, 3, 4, 5].map((n) => ({ at: `entry ${n}`, why: `citation cite1:${n}-${n}:abc:app/f${n}.js ${n} was rejected: the citation token is malformed` }));
  list.push({ at: 'entry 6', why: 'this item already has a disposition earlier in the file' });
  assert.deepEqual(groupProblems(list).map((g) => [g.count, g.examples.length]), [[5, 3], [1, 1]]);
});

test('a rejected review says so first, once per cause, and its entries are not findings', async () => {
  const p = await reviewProject(work);
  const doc = completeReview(p);
  const good = cite(p.repo, INVOICE_FILE, 3, 7);
  doc.findings = [invoiceFinding(p.repo, { citations: [`${good}\t${INVOICE_FILE}:3-7`] })];
  for (const d of doc.dispositions) if (d.citations) d.citations = d.citations.map((t) => `${t}\tfile:1-2`);
  writeReview(p.out, doc);
  const out = vsg(['report', p.repo, '--out', p.out]).stdout;
  const lines = out.split('\n');
  assert.match(lines[0], /^The review file was not accepted: \d+ problems in .*findings\.json\.$/);
  const flat = out.replace(/\s+/g, ' ');
  assert.equal(flat.match(/there is other text after it/g).length, 1, out);
  assert.match(flat, /\(\d+ times, for example [^)]+\)/);
  assert.equal(flat.match(/items? (is|are) not accounted for/g), null, 'the list is not printed again under Did not run or Next');
  assert.match(flat, /Not finished: the expert review, in \d+ places? \(see the problems at the top\)/);
  assert.match(flat, /Next: Have your coding assistant fix the problems/);
  assert.doesNotMatch(flat, /\d info/);
  const results = readJson(path.join(p.out, 'findings.json'));
  assert.ok(results.findings.every((f) => !/^Review (finding rejected|entry ignored)/.test(f.title)));
  assert.equal(results.counts.info, 0);
  assert.ok(results.reviewProblems.total > 3);
  assert.match(fs.readFileSync(path.join(p.out, 'report-details.md'), 'utf8'), /## Parts of the review file VSG did not accept[\s\S]*Review finding rejected: /);
});

test('a file with the wrong shape is counted and grouped the same way', async () => {
  const p = await reviewProject(work);
  const doc = completeReview(p);
  doc.dispositions = doc.dispositions.map((d) => ({ ...d, status: 'TODO' }));
  writeReview(p.out, doc);
  const out = vsg(['report', p.repo, '--out', p.out]).stdout.replace(/\s+/g, ' ');
  assert.match(out, new RegExp(`^The review file was not accepted: ${doc.dispositions.length} problems`));
  assert.equal(out.match(/status must be one of/g).length, 1, out);
});

test('a disposition that names a rejected finding is told why that finding was rejected', async () => {
  const p = await reviewProject(work);
  const doc = completeReview(p);
  doc.findings[0].citations = ['nonsense'];
  await submit(p, doc);
  assert.match(refusedOf(p, INVOICE), /finding F1 was rejected: citation nonsense was rejected: the citation token is malformed/);
});

test('relatedTo adds the assistant\'s own finding under VSG\'s one', async () => {
  const p = await reviewProject(work, { files: OWN });
  const parent = ownOf(p).find((f) => f.blocking);
  const finding = invoiceFinding(p.repo, { severity: 'medium', relatedTo: parent.id, title: 'The same code has a second effect' });
  const run = await submit(p, completeReview(p, { findings: [finding] }));
  assert.equal(reviewFindings(run)[0].review.relatedTo, parent.id);
  const text = reportText(run);
  const at = text.indexOf(`(${parent.id})`, text.indexOf('## Must fix'));
  assert.match(text.slice(at), /^\([^)]*\)\n(?: {3}.*\n|\n)*? {3}- Related, from your assistant: \*\*Medium\*\*: The same code has a second effect/);
  assert.equal(text.match(/The same code has a second effect \(/g).length, 1, 'shown once');
});

test('a serious related finding under a lesser VSG finding keeps its place and names it', async () => {
  const p = await reviewProject(work);
  const parent = ownOf(p).find((f) => !f.blocking);
  const run = await submit(p, completeReview(p, { findings: [invoiceFinding(p.repo, { relatedTo: parent.id })] }));
  const text = reportText(run);
  assert.match(text, /## Serious, and no test showed it[\s\S]*Relates to VSG's finding: /);
  assert.match(text, /Your assistant adds to this one: /);
});

test('relatedTo must name an open finding of VSG\'s own', async () => {
  const p = await reviewProject(work);
  const run = await submit(p, completeReview(p, { findings: [invoiceFinding(p.repo, { relatedTo: 'VSG-00000000' })] }));
  assert.equal(reviewFindings(run).length, 0);
  assert.match(ingestRecord(p.out).rejected[0].problems.join(' '), /relatedTo VSG-00000000 is not an open finding/);
  assert.match(validateReview({ ...completeReview(p), findings: [invoiceFinding(p.repo, { relatedTo: 'F2' })] }).errors.join(' '), /relatedTo must be/);
});

test('alsoAffects items are accounted for by the finding and cannot be called protected', async () => {
  const p = await reviewProject(work);
  const finding = invoiceFinding(p.repo, { alsoAffects: [{ item: NOTES_GET, citation: cite(p.repo, 'app/api/notes/route.js', 1, 3) }] });
  const doc = completeReview(p, { findings: [finding] });
  setDisposition(doc, NOTES_GET, { status: 'finding', findings: ['F1'] });
  const run = await submit(p, doc);
  assert.equal(refusedOf(p, NOTES_GET), '');
  assert.equal(ingestRecord(p.out).dispositions[NOTES_GET], 'finding');
  assert.match(reportText(run), /Also affects: `route:GET \/api\/notes` \(`app\/api\/notes\/route\.js:1-3`\)/);

  doc.dispositions = doc.dispositions.filter((d) => d.item !== NOTES_GET);
  await submit(p, doc);
  assert.equal(ingestRecord(p.out).dispositions[NOTES_GET], 'finding', 'accounted for without a line of its own');

  doc.dispositions.push({ item: NOTES_GET, status: 'protected', citations: [cite(p.repo, 'app/api/notes/route.js', 1, 3)], note: 'It returns an empty list and nothing else.' });
  await submit(p, doc);
  assert.match(refusedOf(p, NOTES_GET), /use status "finding"/);
});

test('alsoAffects needs a citation of that item\'s own code', async () => {
  const p = await reviewProject(work);
  const finding = invoiceFinding(p.repo, { alsoAffects: [{ item: NOTES_GET, citation: cite(p.repo, INVOICE_FILE, 3, 7) }] });
  const run = await submit(p, completeReview(p, { findings: [finding] }));
  assert.equal(reviewFindings(run).length, 0);
  assert.match(ingestRecord(p.out).rejected[0].problems.join(' '), /alsoAffects route:GET \/api\/notes: at least one citation must come from the item's own file/);
});

test('an item with an open VSG finding of any rating is never protected', async () => {
  const p = await reviewProject(work);
  const doc = completeReview(p);
  assert.equal(dispositionOf(doc, 'area:supply-chain').status, 'has_findings');
  setDisposition(doc, 'area:supply-chain', { status: 'not_applicable', reason: 'Nothing in this small test app needs a review here.' });
  const run = await submit(p, doc);
  assert.match(refusedOf(p, 'area:supply-chain'), /VSG's own finding VSG-[0-9a-f]{8} is open about this item.*use status "has_findings"/);
  assert.equal(entryOf(run, 'review:supply-chain').status, 'not_run');
});

test('the terminal and report.md use the same words, one verdict line, and a pass names what does not block', async () => {
  const p = await reviewProject(work);
  write(p.repo, 'test/security/a.test.mjs', INVOICE_PROOF);
  writeReview(p.out, completeReview(p, { findings: [invoiceFinding(p.repo, { severity: 'medium', reproduction: nodeTest('a.test.mjs') })] }));
  const out = vsg(['report', p.repo, '--out', p.out]).stdout;
  const lines = out.split('\n');
  assert.match(lines[0], /^PASS: /);
  assert.match(lines.find((l) => /findings do not block/.test(l)), /^\d+ findings do not block: \d+ from the review \(1 observed in a test VSG ran\), \d+ from VSG's own checks\. Read them in the report: .*report\.md$/);
  assert.ok(lines.includes('Level: Deep'));
  assert.doesNotMatch(out, /^Result: /m);
  const report = fs.readFileSync(path.join(p.out, 'report-details.md'), 'utf8');
  assert.match(report, /Found by: your coding assistant\. Observed in a test that does not say what it runs \(a command your assistant wrote printed the proof line\)\./);
  assert.match(report, /^Level: Deep$/m);
});

test('Node\'s module type warning is left out of the evidence, all its lines', async () => {
  const p = await reviewProject(work);
  write(p.repo, 'test/security/a.test.mjs', `${INVOICE_PROOF}process.stderr.write('(node:1) [MODULE_TYPELESS_PACKAGE_JSON] Warning: Module type of file:///x.js is not specified.\\nReparsing as ES module because module syntax was detected. This incurs a performance overhead.\\nTo eliminate this warning, add "type": "module" to /x/package.json.\\n(Use \`node --trace-warnings ...\` to show where the warning was created)\\n');\n`);
  const run = await submit(p, completeReview(p, { findings: [invoiceFinding(p.repo, { reproduction: nodeTest('a.test.mjs') })] }));
  const [f] = reviewFindings(run);
  assert.match(f.evidence, /VSG-PROOF <proof token> reproduced/);
  assert.doesNotMatch(f.evidence, /Reparsing|To eliminate|MODULE_TYPELESS|trace-warnings/);
});

test('the brief names the files of each area item and how to cite a secrets file', async () => {
  const p = await reviewProject(work);
  const brief = briefOf(p);
  assert.match(brief, /- `area:secrets-config`: .* No files named: cite what you read\./);
  assert.match(brief, /To cite a line that holds a secret[^.]*add `--quiet`/);
  assert.doesNotMatch(brief, /do not cite lines that hold a secret/);
  assert.match(brief, /`relatedTo` \(optional\)/);
  assert.match(brief, /`alsoAffects` \(optional\)/);
  assert.match(brief, /open VSG finding of any rating is never `protected`/);
});

test('the playbooks settle finding against suggestion, filing and fakes in one place', () => {
  const readme = read('playbook/README.md');
  for (const words of ['paying twice by opening two checkouts', 'outlives the role', 'A missing limit is a finding when', 'never expires is a suggestion on its own', 'One finding per fix', 'alsoAffects', 'relatedTo', 'removes every schema check', '`owner_money`: makes the owner pay:']) assert.ok(readme.includes(words), words);
  assert.doesNotMatch(readme, /two subscriptions at once|The same flaw in two routes is two findings/);
  assert.match(read('playbook/ai-features.md'), /\*\*High\*\*: a costly model call that any account can repeat without a charge or a limit/);
  assert.doesNotMatch(read('src/agent/brief.mjs'), /paying twice by opening two checkouts/);
});
