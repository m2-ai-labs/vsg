// Repeats of one problem: they are folded into one entry even when they sit on other items, and nothing they said is dropped.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, test } from 'node:test';
import { main } from '../src/cli/index.mjs';
import { assembleChecked, assembleReview } from '../src/agent/assemble.mjs';
import { readGroups } from '../src/agent/pass-answers.mjs';
import { BASE_FILES, INVOICE, INVOICE_FILE, NOTES_GET, readJson, write } from './helpers/review.mjs';
import { standInAssistant } from './helpers/stand-in-assistant.mjs';

const work = fs.mkdtempSync(path.join(os.tmpdir(), 'vsg-repeats-'));
const homeBefore = process.env.VSG_HOME;
process.env.VSG_HOME = path.join(work, 'home');
after(() => {
  if (homeBefore === undefined) delete process.env.VSG_HOME; else process.env.VSG_HOME = homeBefore;
  fs.rmSync(work, { recursive: true, force: true });
});

const f = (id, over = {}) => ({ id, item: `route:GET /${id}`, area: 'access-control', weakness: 'missing-ownership-check', severity: 'high', confidence: 'high', title: `title of ${id}`, scenario: 's', impact: 'i', fix: 'x', verify: 'v', citations: [`cite1:1-2:${'a'.repeat(20)}:${id}.js`], reproduction: { type: 'none' }, ...over });
const test_ = (id) => ({ type: 'test', command: `node ${id}.test.mjs`, testFile: `${id}.test.mjs` });
const input = (findings, extra) => ({ inventory: { items: [] }, parts: [{ findings, items: [] }], agent: {}, ...extra });

test('two findings that each have a confirming test are still folded, and both tests stay', () => {
  const doc = assembleReview(input([f('F1', { reproduction: test_('F1') }), f('F2', { reproduction: test_('F2') })], { duplicates: [{ target: 'F2', of: 'F1' }], proven: () => true }));
  assert.deepEqual(doc.findings.map((x) => x.id), ['F1']);
  assert.deepEqual(doc.findings[0].sameProblem.map((x) => [x.item, x.reproduction.testFile]), [['route:GET /F2', 'F2.test.mjs']]);
});

test('the best proven of the two is the one that is shown', () => {
  const doc = assembleReview(input([f('F1'), f('F2', { reproduction: test_('F2') })], { duplicates: [{ target: 'F2', of: 'F1' }], proven: (id) => id === 'F2' }));
  assert.deepEqual(doc.findings.map((x) => x.id), ['F2']);
  assert.equal(doc.findings[0].sameProblem[0].item, 'route:GET /F1');
});

test('a merge that would lose something is refused, counted and given its reason', async () => {
  const merged = [{ target: 'F2', of: 'F1' }, { target: 'F3', of: 'F1' }];
  // stands for the check of the review file: folding F3 away leaves one thing VSG can no longer accept
  const folded = (doc) => doc.findings.some((x) => [x, ...(x.sameProblem ?? [])].some((y) => y.id === 'F3') && x.sameProblem);
  const check = async (doc) => (folded(doc) ? [{ at: 'route:GET /F3', why: 'the review file has no entry for this item' }] : []);
  const r = await assembleChecked(input([f('F1'), f('F2'), f('F3')], { merged }), check);
  assert.deepEqual(r.doc.findings.map((x) => x.id), ['F1', 'F3']);
  assert.deepEqual(r.merged.map((m) => m.target), ['F2']);
  assert.equal(r.refused.length, 1);
  assert.equal(r.refused[0].title, 'title of F3');
  assert.match(r.refused[0].reason, /could no longer accept part of the review \(route:GET \/F3/);
});

test('a group the sorting is not allowed to make is listed as refused, not dropped in silence', () => {
  const findings = [f('F1'), f('F2', { weakness: 'missing-rate-limit' })];
  const r = readGroups({ findings }, { groups: [{ keep: 'F1', same: ['F2'], why: 'x' }] });
  assert.equal(r.merged.length, 0);
  assert.deepEqual(r.refused.map((x) => [x.target, x.of]), [['F2', 'F1']]);
  assert.match(r.refused[0].reason, /different kinds of flaw/);
});

const PROOF = `import { createRequire } from 'node:module';
const helper = process.env.VSG_PROOF_HELPER;
if (!helper) process.exit(0);
createRequire(import.meta.url)(helper).reproduced('another organisation read an invoice');
`;

test('one root cause reported by two reviewers in two places is one entry with every place under it', async () => {
  const repo = path.join(work, 'app one');
  for (const [file, text] of Object.entries(BASE_FILES)) write(repo, file, text);
  const base = { severity: 'high', confidence: 'high', scenario: 'User B asks for a record of user A.', impact: 'Private data leaks.', fix: 'Check the owner.', verify: 'Ask as user B.', weakness: 'missing-ownership-check' };
  const plan = {
    problems: {
    lead: [{ ...base, item: INVOICE, lines: [`${INVOICE_FILE}:3-8`], title: 'Invoice is returned to anyone signed in' }],
    // the first cited line of each repeat does not show its own item: that is what made VSG drop such a merge before
    second: [{ ...base, item: NOTES_GET, lines: ['lib/supabase.js:1-3', 'app/api/notes/route.js:1-3'], title: 'Notes use the same client without an owner' }],
    },
    test: PROOF,
  };
  const assistant = standInAssistant(path.join(work, 'bin'), ['claude'], plan);
  const out = [];
  const err = [];
  const run = () => main(['review', repo, '--offline', '--thorough'], { env: assistant.env, cwd: work, stdout: (l) => out.push(l), stderr: (l) => err.push(l) });
  await run();
  const sort = assistant.calls().find((c) => c.kind === 'sort');
  assert.ok(sort, err.join('\n'));
  const ids = [...sort.brief.matchAll(/^### (F\d+): /gm)].map((m) => m[1]);
  assert.equal(ids.length, 2, sort.brief);
  assert.match(sort.brief, /Written by: lead[\s\S]*Written by: second/);
  const main_ = ids.find((id) => id.startsWith('F1'));
  assistant.plan({ groups: [{ keep: main_, same: ids.filter((id) => id !== main_), why: 'one owner check in the shared client repairs all of them' }] });
  out.length = 0;
  err.length = 0;
  await run();
  const at = (...p) => path.join(repo, '.vsg', ...p);
  const shown = readJson(at('findings.json')).findings.filter((x) => x.check === 'agent-review');
  assert.equal(shown.length, 1, err.join('\n'));
  assert.deepEqual([...new Set([shown[0].review.item, ...shown[0].review.sameProblem.map((x) => x.item)])].sort(), [INVOICE, NOTES_GET].sort());
  assert.equal(shown[0].absorbedFingerprints.length, 1);
  assert.equal(readJson(at('raw', 'agent-review', 'ingest.json')).rejectedDispositions.length, 0);
  assert.match(err.join('\n'), /1 finding repeats another one\. It is listed under 1 problem\./);
  assert.doesNotMatch(err.join('\n'), /not applied/);
  const report = fs.readFileSync(at('report-details.md'), 'utf8');
  assert.match(report, /1 repeat is listed under 1 problem/);
  assert.match(report, /Also reported as the same problem/);
  assert.match(report, /Notes use the same client without an owner/);
});
