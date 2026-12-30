// Repairs after the first measured reviews: ratings from stated facts, flaws filed as suggestions, honest proofs, package holes, and a
// second try that asks only for what was wrong. Every assistant here is the stand-in of test/helpers/stand-in-assistant.mjs.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, test } from 'node:test';
import { settleChallenges } from '../src/agent/challenge.mjs';
import { applyPackageAnswers, reachable } from '../src/agent/package-pass.mjs';
import { mergeAgain, mergeAnswers, mergeReview, readChallenges } from '../src/agent/pass-answers.mjs';
import { challengePasses, gapPasses, packagePass, provable, questionLines } from '../src/agent/passes.mjs';
import { proofRunner } from '../src/agent/proof-examples.mjs';
import { drivesProblem, needsDatabase } from '../src/agent/proof-kind.mjs';
import { boundFacts, BOUNDS, EVENT, factsProblem, GETS, levelFor, MUCH, OFTEN, RATING_EXAMPLE, RATING_GUIDE, WHO } from '../src/agent/rating.mjs';
import { runReview } from '../src/agent/review-run.mjs';
import { makeFinding } from '../src/core/findings.mjs';
import { comesIn } from '../src/checks/_lib/reach.mjs';
import { main } from '../src/cli/index.mjs';
import { applyPolicy } from '../src/core/gate.mjs';
import { reviewDecision } from '../src/core/review-policy.mjs';
import { BASE_FILES, completeReview, INVOICE, invoiceFinding, INVOICE_FILE, INVOICES_TABLE, readJson, reportText, reviewProject, SQL_FILE, submit, write } from './helpers/review.mjs';
import { standInAssistant } from './helpers/stand-in-assistant.mjs';

const work = fs.mkdtempSync(path.join(os.tmpdir(), 'vsg-review-rating-'));
const homeBefore = process.env.VSG_HOME;
process.env.VSG_HOME = path.join(work, 'home');
after(() => {
  if (homeBefore === undefined) delete process.env.VSG_HOME; else process.env.VSG_HOME = homeBefore;
  fs.rmSync(work, { recursive: true, force: true });
});
let n = 0;
const FLAW = { item: INVOICE, weakness: 'missing-ownership-check', lines: [`${INVOICE_FILE}:3-8`], title: 'Invoice is returned to anyone signed in' };
const RULE_FLAW = { item: INVOICES_TABLE, weakness: 'insecure-database-policy', lines: [`${SQL_FILE}:1-6`], title: 'The rule lets too many people in' };
const PROOF = `import { createRequire } from 'node:module';
const helper = process.env.VSG_PROOF_HELPER;
if (!helper) process.exit(0);
const { reproduced, notReproduced } = createRequire(import.meta.url)(helper);
const { GET } = await import('../../app/api/invoices/[id]/route.js');
const res = await GET({ params: { id: 'inv-1' } }, { userId: 'b', orgId: 'org-b' });
if (res.status === 200) reproduced('org-b read an invoice of org-a'); else notReproduced('refused');
`;
const COPY = PROOF.replace(/^const \{ GET \}.*$/m, 'const GET = async () => ({ status: 200 });');

function app(plan = {}, files = {}) {
  const repo = path.join(work, `app ${n++}`);
  for (const [file, text] of Object.entries({ ...BASE_FILES, ...files })) write(repo, file, text);
  const assistant = standInAssistant(path.join(work, `bin${n}`), ['claude'], plan);
  const run = async (args = []) => {
    const stdout = [];
    const stderr = [];
    const code = await main(['review', repo, '--offline', ...args], { env: assistant.env, cwd: work, stdout: (l) => stdout.push(l), stderr: (l) => stderr.push(l) });
    return { code, out: stdout.join('\n'), err: stderr.join('\n') };
  };
  const at = (...p) => path.join(repo, '.vsg', ...p);
  return { repo, assistant, run, at, mine: () => readJson(at('findings.json')).findings.filter((f) => f.check === 'agent-review'), ingest: () => readJson(at('raw', 'agent-review', 'ingest.json')), text: () => fs.readFileSync(at('report-details.md'), 'utf8') };
}

// ---- 1. ratings ----

test('the level follows from the four facts', () => {
  const at = (who, gets, much, often) => levelFor({ who, gets, much, often });
  for (const [level, ...facts] of [
    ['critical', 'any_account', 'others_data', 'everybody', 'unlimited'], ['critical', 'anyone', 'takeover', 'everybody', 'once'], ['critical', 'anyone', 'run_code', 'some', 'once'],
    ['high', 'any_account', 'others_data', 'some', 'unlimited'], ['high', 'certain_account', 'others_data', 'everybody', 'unlimited'],
    ['high', 'any_account', 'owner_money', 'some', 'unlimited'], ['medium', 'any_account', 'owner_money', 'some', 'limited'],
    ['high', 'any_account', 'paid_goods', 'some', 'once'], ['high', 'any_account', 'own_rights', 'some', 'once'], ['medium', 'any_account', 'paid_goods', 'little', 'unlimited'],
    ['medium', 'anyone', 'app_messages', 'everybody', 'unlimited'], ['high', 'any_account', 'own_words', 'some', 'unlimited'],
    ['medium', 'by_itself', 'wrong_result', 'some', 'once'], ['medium', 'by_itself', 'wrong_result', 'everybody', 'once'], ['medium', 'by_itself', 'outage', 'everybody', 'unlimited'], ['high', 'by_itself', 'outage', 'everybody', 'every_time'],
    ['high', 'by_itself', 'money_lost', 'some', 'every_time'], ['medium', 'by_itself', 'money_lost', 'some', 'once'], ['critical', 'anyone', 'paid_goods', 'everybody', 'unlimited'], ['medium', 'any_account', 'own_rights', 'little', 'unlimited'], ['high', 'unusual', 'takeover', 'everybody', 'once'], ['medium', 'unusual', 'takeover', 'some', 'once'], ['high', 'anyone', 'outage', 'everybody', 'unlimited'], ['low', 'anyone', 'small', 'everybody', 'unlimited'],
  ]) assert.equal(at(...facts), level, facts.join(' '));
  // every combination has a level, and an easier way in never lowers it
  const order = ['low', 'medium', 'high', 'critical'];
  for (const gets of Object.keys(GETS)) for (const much of Object.keys(MUCH)) for (const often of Object.keys(OFTEN)) {
    const rank = (who) => { const i = order.indexOf(at(who, gets, much, often)); assert.ok(i >= 0); return i; };
    for (const who of Object.keys(WHO)) assert.ok(rank(who) <= rank('anyone'), `${who} ${gets} ${much} ${often}`);
    assert.equal(rank('anyone'), rank('any_account'));
  }
  assert.equal(factsProblem(RATING_EXAMPLE), null);
  assert.match(factsProblem({ ...RATING_EXAMPLE, who: 'hacker' }), /rating\.who must be one of anyone/);
  assert.match(factsProblem('high'), /must be \{ "who"/);
});

test('VSG rates a finding from its facts, whatever level the assistant wrote', async () => {
  const p = await reviewProject(work);
  const finding = { ...invoiceFinding(p.repo), severity: 'low', reproduction: { type: 'none' }, rating: { who: 'any_account', gets: 'owner_money', much: 'some', often: 'unlimited' } };
  const run = await submit(p, { ...completeReview(p, { findings: [finding] }), schemaVersion: 3 });
  const shown = run.findings.find((f) => f.category === 'agent-finding');
  assert.equal(shown.severity, 'high');
  assert.equal(shown.blocking, false, 'nobody looked at it a second time');
  assert.equal(run.verdict, 'INCOMPLETE');
  assert.match(reportText(run), /How it is rated: Who: any account that anybody can make or buy/);
});

test('the second look corrects a rating in both directions, also of a finding a test showed', async () => {
  const fact = (over) => ({ outcome: 'rerated', reason: 'The stated facts are not what the code does.', rating: { ...RATING_EXAMPLE, ...over }, lines: [`${INVOICE_FILE}:3-8`] });
  const up = app({ findings: [{ ...FLAW, severity: 'medium' }], outcomes: { finding: fact({}) }, holds: { F101: {} } });
  assert.equal((await up.run()).code, 1);
  assert.equal(up.mine()[0].severity, 'critical');
  const down = app({ findings: [FLAW], test: PROOF, outcomes: { finding: fact({ gets: 'app_messages' }) } });
  const r = await down.run();
  assert.equal(r.code, 0, r.out);
  assert.equal(down.mine()[0].severity, 'medium');
  assert.equal(down.mine()[0].review.reproduction, 'reproduced');
  assert.match(down.text(), /rated medium/);
});

test('a High that the second look upheld is a must-fix without a test; one it could not decide only keeps the result open', async () => {
  const yes = app({ findings: [FLAW] });
  const r = await yes.run();
  assert.equal(r.code, 1, r.out);
  assert.match(r.out, /Must fix 1 of 1: high/);
  assert.doesNotMatch(r.out, /reported but not proven/);
  assert.equal(yes.mine()[0].blockReason, 'High problem that a second look at your code upheld');
  const unsure = app({ findings: [FLAW], outcomes: { finding: { outcome: 'unsure' } } });
  assert.equal((await unsure.run()).code, 2);
  const f = { severity: 'high', confidence: 'high', review: { rating: RATING_EXAMPLE, reproduction: 'unreproduced', secondLook: { outcome: 'upheld' } } };
  assert.equal(reviewDecision(f).then, 'block');
  assert.equal(reviewDecision({ ...f, review: { ...f.review, reproduction: 'not-reproduced' } }).then, 'hold');
  assert.equal(reviewDecision({ ...f, review: { ...f.review, rating: undefined } }).then, 'hold');
});

// ---- 3. what a proof runs ----

test('VSG itself sees what a test drives: one that never loads the app shows a copy only, and the problem gets another test', async () => {
  const a = app({ findings: [FLAW], test: COPY });
  const r = await a.run();
  assert.equal(r.code, 1, r.out);
  assert.match(r.out, /A test showed it only on a copy your assistant wrote, not on your app\./);
  assert.match(r.out, /Observed in a test VSG ran: 0/);
  assert.match(a.text(), /A test showed it only on a copy your assistant wrote, not on your app/);
  // the assistant never says what its test runs, so it cannot say it wrongly
  assert.doesNotMatch(a.assistant.calls().map((c) => c.brief).join('\n'), /"drives"/);
});

test('a serious problem that comes without a test gets one from a part of its own; a lesser one is proved only by its reviewer', async () => {
  const a = app({ findings: [FLAW], test: PROOF, late: true });
  await a.run();
  assert.equal(a.assistant.calls().filter((c) => c.kind === 'prove').length, 1);
  assert.equal(a.mine()[0].review.reproduction, 'reproduced');
  const b = app({ findings: [{ ...FLAW, severity: 'medium' }], test: PROOF });
  await b.run();
  assert.equal(b.assistant.calls().filter((c) => c.kind === 'prove').length, 0);
  assert.equal(b.mine()[0].review.reproduction, 'reproduced', 'VSG runs every test, whatever the rating');
});

test('the second look can reject a test that rewrites what it tests, and may then refute the finding', async () => {
  const proof = { proof: 'stand_in', proofReason: 'Lines 5 to 6 of the test write the handler again.' };
  const a = app({ findings: [FLAW], test: PROOF, outcomes: { finding: proof } });
  const r = await a.run();
  assert.equal(a.mine()[0].review.reproduction, 'shown-on-copy');
  assert.match(r.out, /A test showed it only on a copy your assistant wrote/);
  assert.match(a.text(), /Lines 5 to 6 of the test write the handler again/);
  const gone = app({ findings: [FLAW], test: PROOF, outcomes: { finding: { ...proof, outcome: 'refuted', reason: 'The caller is stopped in the line above.', lines: [`${INVOICE_FILE}:4`] } } });
  assert.equal((await gone.run()).code, 0);
  assert.equal(gone.mine().length, 0);
});

test('a database rule is not sent to be proved without a database, and the result says so in one line', async () => {
  const a = app({ findings: [RULE_FLAW], noTest: true });
  const r = await a.run();
  assert.equal(a.assistant.calls().filter((c) => c.kind === 'prove').length, 0);
  assert.equal(r.code, 1, r.out);
  assert.match(r.out, /Only a test on a real database can show it, and none ran here\./);
  assert.doesNotMatch(r.out.split('\n')[0], /not proven/);
  const wrong = app({ findings: [RULE_FLAW], test: PROOF });
  await wrong.run();
  assert.equal(wrong.mine()[0].review.reproduction, 'shown-on-copy', 'app code with a stand-in for the database shows nothing about its rules');
});

test('what a test drives is checked against its text', () => {
  const repo = path.join(work, 'drives');
  const files = { 'app/pay.js': 'export const pay = 1;\n', 'db/migrations/001.sql': 'select 1;\n', 'test/a.mjs': "import { pay } from '../app/pay.js';\n", 'test/b.mjs': '// app/pay.js\nconst pay = 1;\n', 'test/c.mjs': "import { PGlite } from '@electric-sql/pglite';\nread('db/migrations');\n" };
  for (const [f, t] of Object.entries(files)) write(repo, f, t);
  const said = (drives, target, file) => drivesProblem(repo, { drives, target }, [file]);
  assert.equal(said('app_code', 'app/pay.js', 'test/a.mjs'), null);
  assert.match(said('app_code', 'app/pay.js', 'test/b.mjs'), /never loads app\/pay\.js/);
  assert.match(said('app_code', 'test/a.mjs', 'test/a.mjs'), /"target" must be the file of the app/);
  assert.match(said('app_code', '../x.js', 'test/a.mjs'), /"target" must be/);
  assert.equal(said('real_database', 'db/migrations/001.sql', 'test/c.mjs'), null);
  assert.match(said('real_database', 'db/migrations/001.sql', 'test/a.mjs'), /has to start one/);
  assert.equal(said('stand_in', undefined, 'test/b.mjs'), null);
  const sql = { id: 'F1', severity: 'high', citations: [`cite1:1-2:${'a'.repeat(20)}:db/x.sql`], reproduction: { type: 'none' } };
  assert.equal(needsDatabase(sql), true);
  assert.equal(needsDatabase({ ...sql, citations: [...sql.citations, `cite1:1-2:${'a'.repeat(20)}:app/x.ts`] }), false);
  assert.equal(provable([sql]).length, 0);
  assert.equal(provable([sql], '@electric-sql/pglite').length, 1);
});

test('a review by hand that claims to run the app and does not is shown as a copy', async () => {
  const p = await reviewProject(work);
  write(p.repo, 'test/copy.test.mjs', COPY);
  const finding = { ...invoiceFinding(p.repo), reproduction: { type: 'test', command: 'node test/copy.test.mjs', testFile: 'test/copy.test.mjs', drives: 'app_code', target: INVOICE_FILE } };
  const run = await submit(p, { ...completeReview(p, { findings: [finding] }), schemaVersion: 3 });
  assert.equal(run.findings.find((f) => f.category === 'agent-finding').review.reproduction, 'shown-on-copy');
});

// ---- 4. packages ----

// what a package check adds to a finding after it was made: how far the app loads the package
const hole = ({ reach = 'loaded', ...over } = {}) => ({ ...makeFinding({ category: 'dependency-vuln', tool: 'vsg', ruleId: 'dep-known-vulnerability', key: `k${over.location?.package ?? ''}`, subject: 'package:npm/parcel-reader', severity: 'high', confidence: 'high', title: 'parcel-reader@1.0.0 has a known security hole', description: 'x', impact: 'x', fix: 'Upgrade it.', evidence: 'parcel-reader@1.0.0 (npm) in package-lock.json\n- GHSA-aaaa [high] The unpack() function writes outside the folder', location: { file: 'package-lock.json', package: 'parcel-reader', version: '1.0.0', ecosystem: 'npm' }, ...over }, 'deps-advisories'), reach });

/** A finished `vsg deep` whose results hold a package hole, and one run of the review over it. */
async function withHole(plan, { offline = false } = {}) {
  const p = await reviewProject(work);
  const file = path.join(p.out, 'findings.json');
  const doc = readJson(file);
  const { ownDigest } = await import('../src/agent/ingest.mjs');
  const f = { ...hole(), status: 'open', check: 'deps-advisories' };
  doc.findings.push(f);
  doc.offline = offline;
  fs.writeFileSync(file, JSON.stringify(doc));
  const metaFile = path.join(p.out, 'agent', 'review-meta.json');
  const meta = readJson(metaFile);
  fs.writeFileSync(metaFile, JSON.stringify({ ...meta, ownDigest: ownDigest(doc.findings) }));
  const assistant = standInAssistant(path.join(work, `bin-hole-${n++}`), ['claude'], plan);
  const { chooseAssistant } = await import('../src/agent/assistants.mjs');
  const { runProcess } = await import('../src/core/runner.mjs');
  const found = await chooseAssistant('claude', { repo: p.repo, runProcess, env: assistant.env });
  const res = await runReview({ repo: p.repo, out: p.out, found, say: () => {}, runProcess });
  const { reportWithAgentFindings } = await import('../src/agent/report.mjs');
  const run = await reportWithAgentFindings({ repo: p.repo, out: p.out });
  const again = await reportWithAgentFindings({ repo: p.repo, out: p.out });
  return { calls: assistant.calls(), res, f: run.findings.find((x) => x.id === f.id), later: again.findings.find((x) => x.id === f.id) };
}

test('a cited yes makes a High hole a must-fix, a cited no is told and unblocks nothing, and "cannot tell" changes nothing', async () => {
  const yes = await withHole({ package: { answer: 'yes', lines: [`${INVOICE_FILE}:3-8`], reason: 'The route hands the uploaded file to unpack().' } });
  const asked = yes.calls.filter((c) => c.kind === 'packages');
  assert.equal(asked.length, 1);
  assert.match(asked[0].brief, /parcel-reader@1\.0\.0[\s\S]*The unpack\(\) function writes outside the folder/);
  assert.equal(yes.f.reachConfirmed, true);
  assert.equal(yes.f.blocking, true);
  assert.equal(yes.later.blocking, true, 'the same after another report');
  assert.match(comesIn(yes.f), /Your app reaches the hole, says your assistant \(app\/api\/invoices/);
  const no = await withHole({ package: { answer: 'no', lines: [`${INVOICE_FILE}:3-8`], reason: 'Only the version is read, never unpack().' } });
  assert.equal(no.f.blocking, false);
  assert.match(comesIn(no.f), /Not reachable as used, says your assistant/);
  const unsure = await withHole({});
  assert.equal(unsure.f.blocking, false);
  assert.doesNotMatch(comesIn(unsure.f), /says your assistant/);
});

test('a yes without code is not taken, a part that fails changes nothing, and an offline run does not ask', async () => {
  const bare = await withHole({ package: { answer: 'yes', lines: [], reason: 'It certainly does so somewhere.' } });
  assert.equal(bare.f.reachConfirmed, undefined);
  assert.deepEqual(bare.res.unfinished, []);
  const crash = await withHole({ rules: [{ title: 'known holes', do: 'crash' }] });
  assert.deepEqual(crash.res.unfinished, []);
  assert.equal(crash.f.blocking, false);
  assert.equal((await withHole({}, { offline: true })).calls.filter((c) => c.kind === 'packages').length, 0);
});

test('only High and Critical holes in packages the app loads are asked about, and an old answer does not stay', () => {
  const list = [hole(), hole({ severity: 'medium' }), hole({ reach: 'dev-only' }), hole({ unverified: true })];
  assert.equal(reachable(list).length, 1);
  assert.equal(packagePass(list.slice(1)), null);
  const critical = { ...hole({ severity: 'critical' }), status: 'open' };
  applyPackageAnswers([critical], [{ target: critical.id, answer: 'no', reason: 'Not used that way.', where: ['a.js:1'] }]);
  assert.equal(applyPolicy([critical])[0].blocking, true, 'the word of the assistant clears no Critical hole');
  applyPackageAnswers([critical], []);
  assert.equal(critical.reviewReach, undefined);
});

// ---- 5. waste ----

test('a second try gives only the corrected entries, and the rest is kept', async () => {
  const before = { items: [{ item: 'a', answer: 'safe' }, { item: 'b', answer: '?' }], findings: [{ id: 'F1' }, { id: 'F2' }], questions: [{ id: 'M1', findings: ['F1', 'F2'] }] };
  assert.deepEqual(mergeAnswers(before, { items: [{ item: 'b', answer: 'safe' }], remove: ['F2'] }), { items: [{ item: 'a', answer: 'safe' }, { item: 'b', answer: 'safe' }], findings: [{ id: 'F1' }], questions: [{ id: 'M1', findings: ['F1'] }] });
  assert.deepEqual(mergeAnswers(before, before), before);
  assert.deepEqual(mergeAnswers(null, before), before);
  // a reviewer's problems go by number: a correction takes the old one's place, and only looking again may add or take back
  const said = { problems: [{ title: 'a', fix: 'x' }, { title: 'b' }] };
  assert.deepEqual(mergeReview(said, { problems: [{ n: 1, fix: 'y' }, { title: 'new' }] }).problems, [{ title: 'a', fix: 'y' }, { title: 'b' }]);
  const more = mergeAgain(said, { problems: [{ n: 2, title: 'b2' }, { title: 'new' }], withdrawn: [{ n: 1, why: 'The caller is checked before that line.' }, { n: 3, why: 'This one was only just added, so it stays.' }, { n: 2, why: 'short' }] });
  assert.deepEqual(more.problems.map((p) => [p.title, Boolean(p.withdrawn)]), [['a', true], ['b2', false], ['new', false]]);
});

test('an extra answer or a short sentence is no reason to ask again', () => {
  const repo = path.join(work, 'extra');
  write(repo, 'a.js', 'one();\n');
  const own = readChallenges(repo, { targets: [{ id: 'VSG-1a2b3c4d', own: true, severity: 'medium' }, { id: 'F1', severity: 'high' }], findingIds: ['F1'] }, { outcomes: [{ target: 'VSG-1a2b3c4d', outcome: 'rerated', severity: 'low', reason: 'Real, but small.' }, { target: 'F1', outcome: 'upheld', reason: 'Yes.' }] });
  assert.deepEqual(own.problems, []);
  assert.deepEqual(own.challenges.map((c) => c.outcome), ['upheld', 'upheld']);
});

test('the second look answers for serious problems one reviewer found and no test showed, and reads the rest', () => {
  const f = (id, severity, file, foundBy = ['lead']) => ({ id, item: `route:GET /${id}`, title: id, severity, weakness: 'other', scenario: '', impact: '', fix: `Repair ${id}.`, foundBy, citations: [`cite1:1-2:${'a'.repeat(20)}:${file}`], reproduction: { type: 'none' } });
  const findings = [...Array.from({ length: 36 }, (_, i) => f(`F${101 + i}`, i % 3 ? 'medium' : 'high', `file${i % 4}.js`)), f('F140', 'high', 'x.js', ['lead', 'second']), f('F141', 'critical', 'y.js')];
  const looks = challengePasses(findings, { stateOf: (id) => (id === 'F141' ? 'reproduced' : 'unreproduced') });
  assert.equal(looks.length, 1);
  assert.equal(looks[0].targets.length, 12);
  assert.ok(looks[0].others.some((o) => o.id === 'F140') && looks[0].others.some((o) => o.id === 'F141'));
  const files = looks[0].targets.map((t) => (Number(t.id.slice(1)) - 101) % 4);
  assert.deepEqual(files, [...files].sort(), 'one file after another');
  for (const x of findings) assert.ok(looks[0].brief.includes(`Repair ${x.id}.`), 'every repair is there to be judged');
  assert.match(looks[0].brief, /Who rightly uses this today/);
  assert.deepEqual(looks[0].repairs.filter((id) => id === 'F140' || id === 'F141'), ['F140', 'F141'], 'also of what a test or a second reviewer showed');
  assert.equal(challengePasses([], {}).length, 0);
});

test('what needs somebody else\'s mistake, is only hardening or takes sheer volume is Medium at most, whatever else is true', () => {
  for (const much of ['everybody', 'some', 'little']) for (const often of ['unlimited', 'limited', 'once']) {
    for (const gets of Object.keys(GETS)) assert.ok(['medium', 'low'].includes(levelFor({ who: 'others_mistake', gets, much, often })));
    for (const who of Object.keys(WHO)) for (const gets of ['hardening', 'flood']) assert.ok(['medium', 'low'].includes(levelFor({ who, gets, much, often })));
  }
  // a Critical goes down to it at once, not one step
  const res = settleChallenges([{ target: 'F1', outcome: 'rerated', severity: 'medium', rating: { ...RATING_EXAMPLE, who: 'others_mistake' }, holds: { reachable: 'yes', steps: 'no', beyond: 'yes', harm: 'yes' }, reason: 'The right was taken away.', citations: ['t'] }], {
    accepted: [{ f: { id: 'F1', severity: 'critical', title: 'x', item: 'y' } }], own: new Map(), stateOf: () => 'unreproduced', readCode: (t) => ({ cited: t, code: t, problems: [] }), place: String, clean: String,
  });
  assert.equal(res.rated.get('F1'), 'medium');
});

test('a corrected rating in a review file is worked out from its facts', () => {
  const res = settleChallenges([{ target: 'F1', outcome: 'rerated', severity: 'low', rating: RATING_EXAMPLE, reason: 'The ids are counted up.', citations: ['t'] }], {
    accepted: [{ f: { id: 'F1', severity: 'medium', title: 'x', item: 'y' } }], own: new Map(), stateOf: () => 'unreproduced', readCode: (t) => ({ cited: t, code: t, problems: [] }), place: String, clean: String,
  });
  assert.equal(res.rated.get('F1'), 'critical');
  assert.deepEqual(res.facts.get('F1'), RATING_EXAMPLE);
});

// ---- 6. harm that stays small does not hold a release, money is routine, bots are asked about ----

test('harm that a limit, a rightful way or the owner\'s switch keeps small does not hold a release, except where it is wrong in every app', () => {
  const repo = path.join(work, 'bounds');
  write(repo, 'a.js', 'one();\n');
  const holds = (bound) => ({ target: 'F101', who: 'a member', before: 'an account', gets: 'the listings', reachable: 'yes', steps: 'yes', beyond: 'yes', harm: 'yes', bound, worst: 'listing text of one shop', limits: 'The shop publishes this text by link itself.', lines: ['a.js:1'] });
  const read = (bound, over = {}) => readChallenges(repo, { targets: [{ id: 'F101', severity: 'high', weakness: 'access-not-revoked', rating: { who: 'certain_account', gets: 'others_data', much: 'some', often: 'unlimited' }, ...over }], findingIds: ['F101'], rate: ['F101'] }, { outcomes: [{ target: 'F101', outcome: 'upheld', reason: 'The code does this.' }], holds: [holds(bound)] }).challenges[0];
  for (const bound of ['limit', 'anyway', 'switch']) {
    const c = read(bound);
    assert.deepEqual([c.outcome, c.severity, c.holds.harm], ['rerated', 'medium', 'no'], bound);
    assert.equal(c.holds.worst, 'listing text of one shop');
  }
  assert.equal(read('none').holds.harm, 'yes');
  assert.equal(read(undefined).holds.harm, 'yes');
  // wrong in every app, everybody's, or a takeover: no bound lowers it
  for (const over of [{ weakness: 'server-side-request-forgery' }, { weakness: 'missing-signature-verification' }, { weakness: 'insecure-storage-policy', rating: { who: 'anyone', gets: 'others_data', much: 'some', often: 'unlimited' } }, { rating: { who: 'certain_account', gets: 'others_data', much: 'everybody', often: 'once' } }, { rating: { who: 'unusual', gets: 'takeover', much: 'some', often: 'unlimited' } }]) assert.equal(read('anyway', over).holds.harm, 'yes', JSON.stringify(over));
});

test('the second look is asked for the size of the harm and what bounds it', () => {
  const f = { id: 'F101', item: 'route:GET /x', title: 'x', severity: 'high', weakness: 'other', scenario: '', impact: '', fix: 'Repair.', foundBy: ['lead'], citations: [`cite1:1-2:${'a'.repeat(20)}:a.js`], reproduction: { type: 'none' } };
  const { brief } = challengePasses([f], {})[0];
  assert.match(brief, /"worst" say the realistic worst as a size/);
  for (const word of Object.keys(BOUNDS)) assert.ok(brief.includes(`\`${word}\``), word);
  assert.match(brief, /disputes and failed saves in a payment are `routine`/);
});

test('refunds and disputes are routine, and what works for nobody is High', () => {
  assert.match(EVENT.routine, /a payment dispute/);
  assert.doesNotMatch(EVENT.exception, /dispute/);
  assert.equal(levelFor({ who: 'by_itself', gets: 'money_lost', much: 'some', often: 'every_time', event: 'routine' }), 'high');
  for (const often of ['every_time', 'unlimited']) assert.equal(levelFor({ who: 'by_itself', gets: 'core_broken', much: 'everybody', often }), 'high');
  assert.equal(levelFor({ who: 'by_itself', gets: 'core_broken', much: 'everybody', often: 'once' }), 'medium');
  assert.equal(levelFor({ who: 'by_itself', gets: 'core_broken', much: 'some', often: 'unlimited' }), 'medium');
  assert.match(RATING_GUIDE.join('\n'), /refund, dispute or cancellation does not take back what was sold/);
});

test('one fixed question looks for what a script can do without limit, and only what costs money or lets passwords be guessed is High', () => {
  const asked = questionLines({ items: [] }).filter((q) => /bots included/.test(q));
  assert.equal(asked.length, 1);
  for (const words of [/sign-up/, /sign-in/, /password reset/, /contact/, /newsletter/, /invite/, /text messages/, /paid AI/, /without end/, /bot check or limit counts only if the server enforces it/, /not the browser/, /one entry per area/i]) assert.match(asked[0], words);
  const by = (gets) => levelFor({ who: 'anyone', gets, much: 'some', often: 'unlimited' });
  assert.equal(by('owner_money'), 'high');
  assert.equal(by('hardening'), 'medium');
  assert.equal(by('app_messages'), 'medium');
  assert.equal(levelFor(boundFacts({ who: 'anyone', gets: 'takeover', much: 'some', often: 'unlimited' }, { weakness: 'missing-rate-limit', noLimit: true })), 'high');
});

test('a part about code not seen to be read lists what VSG\'s own checks say about its files, with the open ones marked', () => {
  const own = [{ id: 'VSG-00000001', check: 'route-auth', title: 'x', description: 'y', severity: 'medium', location: { file: 'a.js', line: 1 } }];
  const items = [{ id: 'route:GET /a', kind: 'route', name: 'GET /a', file: 'a.js', line: 1, areas: [] }];
  const [part] = gapPasses(items, { inventory: { items }, own, questions: own, rules: [], owner: [], runner: proofRunner(work), folders: () => 'test/vsg-proofs/gap-1' });
  assert.match(part.brief, /VSG-00000001.*\[open\]/);
});
