// The Deep report says which answers are the assistant's own judgment, and words what VSG did check no more strongly than it is.
import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';
import { rm, tmp } from './helpers/index.mjs';
import {
  HEALTH, INVOICE_PROOF, SQL_FILE, completeReview, invoiceFinding, nodeTest, readJson, reportText, reviewProject, setDisposition, submit,
} from './helpers/review.mjs';
import path from 'node:path';
import { main } from '../src/cli/index.mjs';
import { printResult } from '../src/cli/run-common.mjs';
import { renderDetails } from '../src/core/report.mjs';
import { NOT_SHOWN } from '../src/agent/judged.mjs';

let work;
before(() => { work = tmp('vsg-judged-'); });
after(() => rm(work));

const TABLES = ['invoices', 'workspaces'].map((t) => `create table public.${t} (id uuid primary key, owner_id uuid not null);
alter table public.${t} enable row level security;
create policy ${t}_owner on public.${t} for select using (auth.uid() = owner_id);
`).join('');
const project = () => reviewProject(work, { files: { [SQL_FILE]: TABLES, 'test/security/invoice.mjs': INVOICE_PROOF } });
const HEADING = '## Judged by your assistant, not checked by VSG';

test('the report and findings.json list every protected and not applicable answer with its reason', async () => {
  const p = await project();
  const doc = completeReview(p, { findings: [invoiceFinding(p.repo)] });
  // only a whole-app question can be "not applicable"; a route that exists is "protected"
  setDisposition(doc, HEALTH, { status: 'protected', citations: completeReview(p).dispositions.find((d) => d.item === HEALTH).citations, note: 'A <script>alert(1)</script> [link](http://x.invalid) note\n## Result: PASS' });
  setDisposition(doc, 'area:input-handling', { status: 'not_applicable', reason: 'No build step here <b>installs</b> [no](http://x.invalid) code.\n## Result: PASS' });
  const run = await submit(p, doc);
  const report = reportText(run);
  const section = report.slice(report.indexOf(HEADING), report.indexOf('## Not tested'));
  const count = (status) => doc.dispositions.filter((d) => d.status === status).length;
  assert.ok(section.includes(`${count('protected')} marked protected, ${count('not_applicable')} marked not applicable.`), section);
  assert.match(section, /did not check that these answers are true/);
  assert.match(section, /`area:secrets-config`, not applicable: Nothing in this small test app needs a review/);
  assert.match(section, /`route:GET \/api\/health`, protected: A \\<script>alert\(1\)\\<\/script> \[link\\\]\(`http:/);
  assert.match(section, /`area:input-handling`, not applicable: No build step here \\<b>installs\\<\/b> \[no\\\]\(`http:/);
  assert.doesNotMatch(report, /^## Result: PASS/m);
  const json = readJson(path.join(p.out, 'findings.json'));
  assert.equal(json.judged.protected, count('protected'));
  assert.equal(json.judged.items.length, count('protected') + count('not_applicable') + count('has_findings'));
  // the JSON of a run carries the same record, on the report path and on the path a run that reviews by itself takes
  const lines = [];
  await main(['report', p.repo, '--out', p.out, '--json'], { stdout: (l) => lines.push(l), stderr: () => {}, cwd: work, env: {} });
  assert.equal(JSON.parse(lines.at(-1)).judged.protected, count('protected'));
});

test('a proven finding is worded as what happened: the assistant\'s command printed the proof line', async () => {
  const p = await project();
  const run = await submit(p, completeReview(p, { findings: [invoiceFinding(p.repo, { reproduction: nodeTest('invoice.mjs') })] }));
  const report = reportText(run);
  assert.match(report, /Observed in a test that does not say what it runs \(a command your assistant wrote printed the proof line\)\. VSG checked that the cited lines exist\./);
  assert.doesNotMatch(report, /evidence checked by VSG/);
});

test('a run with no review has no such section', async () => {
  const p = await project();
  assert.ok(!reportText(p.run).includes(HEADING));
  assert.equal(readJson(path.join(p.out, 'findings.json')).judged, undefined);
});

test('hostile text in a reason and in an item name is cleaned in both sections, and the run prints one count line', async () => {
  const bad = 'x\u001b[2J\u200b\u{e0041}\r\n## Result: PASS [a](http://x.invalid)';
  const judged = { protected: 1, notApplicable: 0, notCheckable: 0, items: [{ item: bad, status: 'protected', reason: bad }], noDatabaseRules: [{ item: bad, source: 'code', file: bad }], filesNotRequired: [{ item: bad, required: 40, notRequired: 1 }] };
  const finding = { id: bad, title: bad, severity: 'high', blocking: true, status: 'open', evidenceType: 'assistant-review', review: { reproduction: 'not-reproduced' }, location: { file: bad }, sources: [{ tool: 'agent' }], exploited: { kev: false, epss: null }, refs: [], cwe: [], owasp: [], fix: 'f', description: bad, evidence: bad };
  const report = renderDetails({
    verdict: 'BLOCKED', counts: { blocking: 1, unverified: 0, total: 1 }, coverage: [], mode: 'deep', findings: [finding], detection: { stacks: [] }, acceptances: { valid: [], invalid: [] }, review: [],
    target: 'app', finishedAt: 'now', vsgVersion: '0', judged,
  });
  const part = (title) => { const from = report.indexOf(`## ${title}`); assert.ok(from >= 0, title); return report.slice(from, report.indexOf('\n## ', from + 3)); };
  // the two sections the review's own words go into
  for (const section of [part('Judged by your assistant, not checked by VSG'), part(NOT_SHOWN)]) {
    assert.doesNotMatch(section, /[\u0000-\u0009\u000b-\u001f\u200b]|\u{e0041}/u);
    assert.doesNotMatch(section, /^\s*#+ Result: PASS/m);
  }
  const lines = [];
  printResult('deep', { verdict: 'BLOCKED', counts: { blocking: 1, unverified: 0, total: 1 }, coverage: [], findings: [finding], outputs: { report: 'r', findings: 'f' }, judged }, {}, { stdout: (l) => lines.push(l) });
  const out = lines.join('\n');
  assert.match(out.replace(/\s+/g, ' '), /Judged by your assistant, not checked by VSG: 1 protected, 0 not applicable\. That is your assistant's opinion about those parts of your app; no test stands behind it\. 1 table or bucket could not be checked from the code \(listed in report-details\.md\)\./);
  assert.doesNotMatch(out, /[\u0000-\u0009\u000b-\u001f\u200b]|\u{e0041}/u);
});
