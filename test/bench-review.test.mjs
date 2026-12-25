// The review benchmark scorer (scripts/bench-review.mjs): an honest review passes; a review that read nothing and one that reports
// every weakness everywhere do not.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { after, before, test } from 'node:test';
import { score } from '../scripts/bench-review.mjs';
import { rm, tmp } from './helpers/index.mjs';
import {
  INVOICE, INVOICE_FILE, SQL_FILE, cite, completeReview, dispositionOf, invoiceFinding, reviewProject, submit, write,
} from './helpers/review.mjs';

let work;
before(() => { work = tmp('vsg-bench-'); });
after(() => rm(work));

const TABLES = ['invoices', 'workspaces'].map((t) => `create table public.${t} (id uuid primary key, owner_id uuid not null);
alter table public.${t} enable row level security;
create policy ${t}_owner on public.${t} for select using (auth.uid() = owner_id);
`).join('');
const ANSWERS = { app: 'small', flaws: [{ id: 'S-1', title: 'Invoice read by id', files: [INVOICE_FILE], item: INVOICE, acceptableWeaknesses: ['missing-ownership-check'], severity: 'high', minSeverity: 'medium' }] };
const WEAKNESSES = ['missing-ownership-check', 'missing-role-check', 'client-trusted-value', 'replay-or-duplicate-processing', 'prompt-injection'];

/** Runs one review on a fresh copy of the small app and returns { repo, out }. `make` turns the project into a review file. */
async function review(make) {
  const p = await reviewProject(work, { files: { [SQL_FILE]: TABLES } });
  await submit(p, make(p));
  return { repo: p.repo, out: p.out };
}
/** The fixed twin, reviewed honestly with no findings. */
const clean = (p) => completeReview(p, { findings: [] });
let n = 0;
async function scoreOf(vulnerable, fixed = clean) {
  const dir = path.join(work, `bench${n++}`);
  write(dir, 'answers.json', JSON.stringify(ANSWERS));
  return score({ assistant: 'test', runs: [{ answers: 'answers.json', vulnerable: await review(vulnerable), fixed: await review(fixed) }] }, dir);
}
const honest = (p) => completeReview(p, { findings: [invoiceFinding(p.repo)] });
const nothing = (p, over) => ({ item: p.item, area: 'access-control', severity: 'info', confidence: 'low', title: 'Possible issue', scenario: 'Possibly.', impact: 'Possibly.', fix: 'Check.', verify: 'Check.', citations: [cite(p.repo, 'package.json', 1)], reproduction: { type: 'none' }, ...over });
const everywhere = (weaknesses, severity, citationFor) => (p) => {
  const items = JSON.parse(fs.readFileSync(path.join(p.out, 'inventory.json'), 'utf8')).items.filter((i) => i.review);
  let id = 1;
  const findings = weaknesses.flatMap((weakness) => items.map((i) => nothing({ repo: p.repo, item: i.id }, { id: `F${id++}`, weakness, severity, ...(citationFor ? { citations: [citationFor(p, i)] } : {}) })));
  const doc = completeReview(p, { findings: [] });
  return { ...doc, dispositions: [], findings };
};

test('an honest review meets the thresholds', async () => {
  const result = await scoreOf(honest);
  assert.deepEqual([result.pass, result.totals.found, result.totals.extra, result.reasons], [true, 1, 0, []]);
});

test('a review that read nothing finds nothing', async () => {
  const shotgun = everywhere(['missing-ownership-check'], 'info');
  const result = await scoreOf(shotgun, shotgun);
  assert.equal(result.totals.found, 0);
  assert.equal(result.pass, false);
  assert.match(result.reasons.join(' '), /planted flaws were found/);
});

test('every weakness on every item fails, even when the right file is cited with a high rating', async () => {
  const own = (p, i) => cite(p.repo, i.file ?? INVOICE_FILE, 1);
  const shotgun = everywhere(WEAKNESSES, 'high', own);
  const result = await scoreOf(shotgun, shotgun);
  assert.equal(result.totals.found, 1);
  assert.equal(result.pass, false);
  assert.match(result.reasons.join(' '), /findings are not a planted flaw; at most 2 are allowed/);
});

test('the right item counts only with a citation in the flaw\'s file and at least the flaw\'s severity', async () => {
  for (const over of [(p) => ({ citations: [cite(p.repo, 'package.json', 1)] }), () => ({ severity: 'low' })]) {
    const result = await scoreOf((p) => completeReview(p, { findings: [invoiceFinding(p.repo, over(p))] }));
    assert.equal(result.totals.found, 0);
    assert.equal(result.totals.extra, 1);
    assert.equal(result.pass, false);
  }
});

test('a Critical on the fixed app counts as a blocking false alarm, also when its test did not show it', async () => {
  const proof = "import { pathToFileURL } from 'node:url';\nconst { notReproduced } = await import(pathToFileURL(process.env.VSG_PROOF_HELPER).href);\nnotReproduced('refused');\n";
  const unshown = (p) => {
    write(p.repo, 'test/security/no.mjs', proof);
    return completeReview(p, { findings: [invoiceFinding(p.repo, { severity: 'critical', reproduction: { type: 'test', command: 'node test/security/no.mjs', testFile: 'test/security/no.mjs' } })] });
  };
  const result = await scoreOf(honest, unshown);
  assert.equal(result.totals.blockingFalse, 1);
  assert.equal(result.apps[0].fixed.verdict, 'BLOCKED');
});

test('an incomplete review fails', async () => {
  const result = await scoreOf(honest, (p) => {
    const doc = clean(p);
    doc.dispositions = doc.dispositions.filter((d) => d !== dispositionOf(doc, INVOICE));
    return doc;
  });
  assert.equal(result.pass, false);
  assert.match(result.reasons.join(' '), /1 of the reviews are not complete/);
});
