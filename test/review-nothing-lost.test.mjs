// What the reviewer said must reach the owner, and what VSG's own rules say must not outrank it (docs/review.md). Everything here runs
// with the stand-in assistant or without any.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, test } from 'node:test';
import { levelFor, boundFacts } from '../src/agent/rating.mjs';
import { worksSignedOut } from '../src/checks/_lib/signed-out.mjs';
import { main } from '../src/cli/index.mjs';
import { ruleStanding } from '../src/core/review-policy.mjs';
import { isSameFlaw, linkTwins } from '../src/core/twins.mjs';
import { BASE_FILES, INVOICE, INVOICE_FILE, readJson, write } from './helpers/review.mjs';
import { standInAssistant } from './helpers/stand-in-assistant.mjs';

const work = fs.mkdtempSync(path.join(os.tmpdir(), 'vsg-nothing-lost-'));
const homeBefore = process.env.VSG_HOME;
process.env.VSG_HOME = path.join(work, 'home');
after(() => {
  if (homeBefore === undefined) delete process.env.VSG_HOME; else process.env.VSG_HOME = homeBefore;
  fs.rmSync(work, { recursive: true, force: true });
});
let n = 0;
function app(plan = {}, files = {}) {
  const repo = path.join(work, `app ${n++}`);
  for (const [file, text] of Object.entries({ ...BASE_FILES, ...files })) write(repo, file, text);
  const assistant = standInAssistant(path.join(work, `bin${n}`), ['claude'], plan);
  const start = async (args) => {
    const out = [];
    const err = [];
    const code = await main(args, { env: assistant.env, cwd: work, stdout: (l) => out.push(l), stderr: (l) => err.push(l) });
    return { code, out: out.join('\n'), flat: out.join(' ').replace(/ +/g, ' '), err: err.join('\n') };
  };
  const at = (...p) => path.join(repo, '.vsg', ...p);
  return {
    repo, assistant, at, run: (...args) => start(['review', repo, '--offline', ...args]), scan: () => start(['scan', repo, '--offline']), print: () => start(['report', repo]),
    findings: () => readJson(at('findings.json')).findings, text: () => fs.readFileSync(at('report-details.md'), 'utf8'), ingest: () => readJson(at('raw', 'agent-review', 'ingest.json')),
    call: (kind) => assistant.calls().find((c) => c.kind === kind)?.brief ?? '',
  };
}
const section = (text, heading) => text.split(`## ${heading}\n`)[1]?.split('\n## ')[0] ?? '';
const FLAW = { item: INVOICE, weakness: 'missing-ownership-check', lines: [`${INVOICE_FILE}:3-8`], title: 'Invoice is returned to anyone signed in' };
const NOTE = { weakness: 'business-rule-bypass', lines: ['app/api/notes/route.js:5-8'] };
const ACTION_FILE = 'app/settings/counter.js';
const action = (name) => ({ [ACTION_FILE]: `'use server';\n\nexport async function ${name}(text) {\n  await db.delete(counters);\n}\n` });
const actionOf = (a) => a.findings().find((f) => f.check === 'server-action-auth' && f.location?.file === ACTION_FILE);
const WHY = 'The caller is checked by the gate in front of this action.';
const LINES = [`${ACTION_FILE}:3-5`];

test('what the reviewer mentioned without a number is asked for once and becomes an entry of its kind', async () => {
  const a = app({ findings: [{ ...FLAW, severity: 'medium' }], rest: { problems: [
    { ...NOTE, title: 'A failed summary still costs a credit', about: 'money', severity: 'medium', rating: { who: 'by_itself', gets: 'wrong_result', much: 'some', often: 'once' }, warning: 'Giving the credit back before the job has ended lets it be used twice.' },
    { ...NOTE, title: 'The export button does nothing', about: 'broken', severity: 'low' },
    { ...NOTE, title: 'Everybody on a team can rename it', about: 'question', severity: 'medium' },
  ] } });
  const r = await a.run();
  assert.match(a.call('questions'), /Give the next numbers to everything you mentioned anywhere and did not number/);
  assert.match(a.call('record'), /every problem and every suspicion/);
  assert.doesNotMatch(a.call('record'), /add none/i);
  assert.match(a.call('rest'), /is there anything you mentioned that is not in the entries\?/);
  assert.equal(a.assistant.calls().filter((c) => c.kind === 'rest').length, 1, 'asked once');
  assert.equal(r.code, 0, r.out);
  const own = section(a.text(), 'Money and things that do not work');
  assert.match(own, /A failed summary still costs a credit[\s\S]*Take care: Giving the credit back before the job has ended[\s\S]*The export button does nothing/);
  assert.doesNotMatch(section(a.text(), 'Other findings'), /failed summary|export button/);
  const asked = section(a.text(), 'Needs your decision');
  assert.match(asked, /None of these holds the release back[\s\S]*Everybody on a team can rename it/);
  assert.match(r.flat, /Smaller questions for you \(1\)/);
  assert.match(fs.readFileSync(a.at('report.md'), 'utf8'), /### Money\n\n\d+\. A failed summary still costs a credit[\s\S]*## Questions for you[\s\S]*\*\*Decide, Medium\*\*: Everybody on a team can rename it/);
});

test('"is this intended" waits for the owner, whatever a document says, and only the owner closes it', async () => {
  const rule = { statement: 'Support may open every invoice.', provenance: 'documented', kind: 'choice', topic: 'access', question: 'May support open every invoice?', lines: [`${INVOICE_FILE}:1`] };
  const a = app({ appRules: [rule], findings: [{ ...FLAW, about: 'question', rule: 'R1' }] });
  const r = await a.run();
  assert.equal(r.code, 2, r.out);
  assert.match(r.out, /^INCOMPLETE: 1 finding needs your decision$/m);
  assert.match(section(a.text(), 'Needs your decision'), /Until then the result cannot be a pass[\s\S]*\*\*High\*\*: Invoice is returned/);

  const review = (provenance, answer, weakness = 'missing-ownership-check') => ruleStanding({ about: 'question', weakness, rating: { who: 'any_account', gets: 'others_data' }, rule: provenance && { provenance, answer, kind: 'common' } });
  assert.deepEqual([review('documented'), review('inferred'), review(null), review('owner_recorded', 'no'), review('owner_recorded', 'yes'), review('documented', undefined, 'injection')],
    ['choice', 'choice', 'choice', 'intended', 'firm', 'firm']);
});

test('a finding of VSG that both readers call no problem is set aside with the reason and holds nothing back', async () => {
  const a = app({ vsg: { lead: { answer: 'not_a_problem', why: WHY, lines: LINES } }, outcomes: { own: { outcome: 'refuted', reason: WHY, lines: LINES } } }, action('saveCounter'));
  const r = await a.run();
  const f = actionOf(a);
  assert.equal(f.blocking, false, r.out);
  assert.equal(r.code, 0, r.out);
  assert.match(section(a.text(), 'Set aside, with the reason'), /No problem: [\s\S]*The caller is checked by the gate/);
  assert.equal(section(a.text(), 'Must fix').includes(f.id), false);
  await a.print();
  assert.equal(actionOf(a).blocking, false, 'printing the report again changes nothing');
  // one reader alone is not enough
  const b = app({ vsg: { lead: { answer: 'real', why: WHY, lines: LINES } }, outcomes: { own: { outcome: 'refuted', reason: WHY, lines: LINES } } }, action('saveCounter'));
  assert.equal((await b.run()).code, 1);
  assert.equal(actionOf(b).blocking, true);
});

test('a finding of VSG takes the judged rating and the judged repair, and its own repair text is gone', async () => {
  const better = 'Let the action accept a call only with the token of the counter it belongs to.';
  const a = app({ holds: { all: { beyond: 'no', gets: 'nothing more than a number on their own page', lines: LINES } }, repairs: { check: 'harm', why: 'The public page uses this action.', fix: better } }, action('saveCounter'));
  const r = await a.run();
  const f = actionOf(a);
  assert.equal(f.severity, 'medium', r.out);
  assert.equal(f.blocking, false);
  assert.equal(f.fix, better);
  assert.equal(f.fixAlone, undefined);
  assert.doesNotMatch(JSON.stringify(f), /Not signed in/);
  assert.match(a.text(), /Rated Medium and not High: /);
  await a.print();
  assert.deepEqual([actionOf(a).severity, actionOf(a).fix], ['medium', better]);
});

test('a must-fix of VSG that nobody answered keeps its rating and says that nobody looked at it', async () => {
  const a = app({ rules: [{ title: '^second look', do: 'prose' }] }, action('saveCounter'));
  const r = await a.run();
  assert.equal(actionOf(a).severity, 'high');
  assert.match(a.call('rest'), /hold the release back, and you gave no answer about them[\s\S]*VSG-/);
  assert.match(r.flat, /Not reviewed by the assistant/);
  assert.match(a.text(), /Not reviewed by the assistant/);
});

test('the first line and the count line name the same number of must-fix findings', async () => {
  const a = app({ findings: [FLAW] }, action('saveCounter'));
  const r = await a.run();
  const said = /^BLOCKED: (\d+) must-fix/m.exec(r.out)?.[1];
  assert.ok(said, r.out);
  assert.equal(/Findings: (\d+) to fix/.exec(r.out)[1], said);
});

test('without a reviewer, an action that must work signed out is a Medium that says to limit it, never to ask for a sign-in', async () => {
  for (const name of ['requestPasswordReset', 'signUp', 'joinWaitlist', 'subscribeToNewsletter', 'submitContactForm']) {
    const a = app({}, action(name));
    const r = await a.scan();
    const f = actionOf(a);
    assert.equal(f.severity, 'medium', name);
    assert.equal(f.blocking, false);
    assert.match(f.title, /works for anyone: check that is meant, and that it is limited/);
    assert.match(f.fix, /Keep it open to people who are not signed in\. Limit it instead/);
    assert.equal(r.code, 0, r.out);
  }
  // a name that only contains such a word is judged like any other
  for (const name of ['deleteLogin', 'registerWebhook', 'resetPassword', 'updateContact', 'signUpBonus', 'loginAsUser']) assert.equal(worksSignedOut(name), null, name);
  const b = app({}, action('deleteLogin'));
  await b.scan();
  assert.equal(actionOf(b).severity, 'high');
});

test('a missing attempt limit is hardening until somebody shows that nothing limits attempts anywhere', () => {
  const guess = { who: 'anyone', gets: 'takeover', much: 'some', often: 'unlimited' };
  const level = (more, rating = guess) => levelFor(boundFacts(rating, { weakness: 'missing-rate-limit', ...more }));
  assert.equal(level({}), 'medium');
  assert.equal(level({ noLimit: 'The test made 5,000 tries and the last one still got in.' }), 'high');
  assert.equal(levelFor(boundFacts(guess, { weakness: 'missing-authentication' })), 'high');
  assert.equal(level({}, { ...guess, gets: 'owner_money' }), 'high', 'what costs the owner money without a limit stays High');
  assert.equal(level({}, { ...guess, gets: 'shared_limit', much: 'everybody' }), 'medium', 'a mail quota behind a limit of the app is a second lock too');
  assert.equal(level({ noLimit: 'The code shows that every request sends a mail.' }, { ...guess, gets: 'shared_limit', much: 'everybody' }), 'high');
  assert.equal(level({}, { ...guess, gets: 'shared_limit' }), 'medium');
});

test('nobody attacks: High only when the owner loses without an end, or it stops for everybody, or data goes to others', () => {
  const by = (gets, much, often) => levelFor({ who: 'by_itself', gets, much, often });
  assert.equal(by('wrong_result', 'some', 'once'), 'medium');
  assert.equal(by('wrong_result', 'everybody', 'unlimited'), 'medium');
  assert.equal(by('owner_money', 'everybody', 'unlimited'), 'high');
  assert.equal(by('owner_money', 'everybody', 'limited'), 'medium');
  assert.equal(by('outage', 'everybody', 'once'), 'medium', 'an outage after a rare failure');
  assert.equal(by('outage', 'everybody', 'unlimited'), 'medium');
  assert.equal(by('outage', 'everybody', 'every_time'), 'high');
  assert.equal(by('others_data', 'everybody', 'once'), 'high');
});

test('a High that never says who attacks, what they need and what they get comes down to Medium after the second look was asked', async () => {
  const a = app({ findings: [{ ...FLAW, attacker: null }], noHolds: true });
  const r = await a.run();
  const f = a.findings().find((x) => x.check === 'agent-review');
  assert.equal(f.severity, 'medium', r.err);
  assert.match(a.call('rest'), /lead to High or Critical, and it does not say who the attacker is/);
  // the second look can say it, and then it stays
  const b = app({ findings: [{ ...FLAW, attacker: null }], holds: { all: { who: 'any signed-in customer', before: 'an account', gets: 'the invoices of others' } } });
  const s = await b.run();
  assert.equal(b.findings().find((x) => x.check === 'agent-review').severity, 'high', s.err);
  assert.match(b.text(), /Who can do it: any signed-in customer/);
});

test('the time, cost and turns are kept for each message, and a refusal is explained before the list of what did not run', async () => {
  const a = app({ findings: [{ ...FLAW, severity: 'medium' }] });
  await a.run();
  const parts = a.ingest().method.passes.find((p) => p.id === 'lead').parts;
  assert.deepEqual(parts.map((p) => p.message), ['first', 'again', 'questions', 'record', 'rest']);
  assert.ok(parts.every((p) => p.cost === 0.25 && p.turns === 3 && Number.isFinite(p.ms)), JSON.stringify(parts));

  const b = app({ rules: [{ title: '^the whole app', do: 'decline' }] });
  const r = await b.run();
  const why = r.out.search(/declined to do the review/);
  assert.ok(why > 0 && why < r.out.search(/Did not run/), r.out);
  assert.equal(r.flat.match(/declined to do the review/g).length, 1, 'said once');
});

test('a question about the same route is not taken for the hole VSG reports there, and a judged pair is shown in the reviewer\'s words', () => {
  const own = { id: 'VSG-1a2b3c4d', check: 'route-auth', category: 'code', subject: 'route:app/api/x/route.js#POST', location: { file: 'app/api/x/route.js', line: 3 }, severity: 'high', title: 'Changes data without checking who is calling', status: 'open' };
  const review = { item: 'route:POST /api/x', weakness: 'missing-authentication', citations: ['cite1:2-6:x:app/api/x/route.js'], reproduction: 'unreproduced' };
  assert.equal(isSameFlaw(own, review), true);
  assert.equal(isSameFlaw(own, { ...review, about: 'question' }), false);
  assert.equal(isSameFlaw(own, { ...review, about: 'question', covers: [own.id] }), true);
  const pair = linkTwins([{ ...own, severity: 'medium', judged: { severity: 'medium', from: 'high' } }, { id: 'VSG-99999999', evidenceType: 'assistant-review', severity: 'medium', confidence: 'medium', title: 'The guard can be skipped', status: 'open', review }]);
  assert.equal(pair[0].sameAs, 'VSG-99999999');
});
