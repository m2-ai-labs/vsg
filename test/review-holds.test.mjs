// What may hold a release back: a problem somebody attacks, for which a fresh reader established four facts with code cited. One row of the
// table changes one fact, and level, verdict and place in the report are looked at together. Everything runs with the stand-in assistant.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, test } from 'node:test';
import { main } from '../src/cli/index.mjs';
import { EVENT, levelFor } from '../src/agent/rating.mjs';
import { countsOf, headlineDetails } from '../src/core/gate.mjs';
import { linkTwins, shownOnce } from '../src/core/twins.mjs';
import { limitedCoverage } from '../src/core/pipeline.mjs';
import { fixFirst, labelOf, renderDetails, shownFirst } from '../src/core/report.mjs';
import { groupOf, renderReport, stepsOf } from '../src/core/short-report.mjs';
import { BASE_FILES, INVOICE, INVOICE_FILE, NOTES_FILE, readJson, write } from './helpers/review.mjs';
import { standInAssistant } from './helpers/stand-in-assistant.mjs';

const work = fs.mkdtempSync(path.join(os.tmpdir(), 'vsg-holds-'));
const homeBefore = process.env.VSG_HOME;
process.env.VSG_HOME = path.join(work, 'home');
after(() => {
  if (homeBefore === undefined) delete process.env.VSG_HOME; else process.env.VSG_HOME = homeBefore;
  fs.rmSync(work, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
});
let n = 0;
async function review(plan) {
  const repo = path.join(work, `app ${n++}`);
  for (const [file, text] of Object.entries(BASE_FILES)) write(repo, file, text);
  const assistant = standInAssistant(path.join(work, `bin${n}`), ['claude'], plan);
  const out = [];
  const err = [];
  const code = await main(['review', repo, '--offline'], { env: assistant.env, cwd: work, stdout: (l) => out.push(l), stderr: (l) => err.push(l) });
  const at = (...p) => path.join(repo, '.vsg', ...p);
  return { code, out: out.join('\n'), flat: out.join(' ').replace(/ +/g, ' '), err: err.join('\n'), report: fs.readFileSync(at('report.md'), 'utf8'), details: fs.readFileSync(at('report-details.md'), 'utf8'), result: readJson(at('findings.json')), found: readJson(at('findings.json')).findings.filter((f) => f.check === 'agent-review') };
}
const TITLE = 'One customer opens the invoice of another';
const FLAW = { item: INVOICE, weakness: 'missing-ownership-check', lines: [`${INVOICE_FILE}:3-8`], title: TITLE };
const RATING = { who: 'any_account', gets: 'others_data', much: 'some', often: 'unlimited' };
const ATTACKER = { who: 'any signed-in customer', before: 'an account of their own', gets: 'the records of others' };
const EVERYBODY = { ...RATING, much: 'everybody' };
/** Where the report has it: the label and the level in its first section and among the questions, else the name of the section, or "counted". */
const placeOf = (report, title = TITLE) => {
  const lines = report.split('\n');
  const at = lines.findIndex((l) => l.includes(title));
  if (at < 0) return 'counted';
  const section = lines.slice(0, at).findLast((l) => l.startsWith('## ')).slice(3);
  return /^\d+\. \*\*(\w+, \w+)\*\*/.exec(lines[at])?.[1] ?? section.replace(/ \(.*/, '');
};

const BASE = { rating: RATING };
const ROWS = [
  // [what changes, facts, answers of the second look, level, exit code, place in the report]
  ['nothing: any account reads what belongs to others', BASE, {}, 'high', 1, 'Fix, High'],
  ['it reaches everybody\'s records', { rating: EVERYBODY }, {}, 'critical', 1, 'Fix, Critical'],
  ['it needs a change nobody has made', BASE, { reachable: 'no' }, 'medium', 0, 'Worth fixing'],
  ['the repository contradicts the set-up it would need', BASE, { reachable: 'no', limits: 'The settings in the project close that way.', lines: [`${NOTES_FILE}:1-3`] }, 'medium', 0, 'Worth fixing'],
  ['somebody else has to choose to help', BASE, { steps: 'no' }, 'medium', 0, 'Worth fixing'],
  ['a former member keeps what they could have copied', BASE, { beyond: 'no' }, 'medium', 0, 'Worth fixing'],
  ['a limit ends it', BASE, { harm: 'no' }, 'medium', 0, 'Worth fixing'],
  ['a Critical whose steps are not in the attacker\'s hands', { rating: EVERYBODY }, { steps: 'no' }, 'medium', 0, 'Worth fixing'],
  // the side of false calm: these stay
  ['whether it can be done depends on a set-up the project does not show', BASE, { reachable: 'cannot_tell', assumed: 'The public key is in a stranger\'s hands.', check: 'whether that key was ever given out.' }, 'high', 1, 'Fix, High'],
  ['the word older reviews used for that', BASE, { reachable: 'owner' }, 'high', 1, 'Fix, High'],
  ['it can be done, and how far the harm goes is not known', BASE, { harm: 'cannot_tell' }, 'high', 1, 'Fix, High'],
  ['a weakness that is wrong in any app, called a question', { rating: RATING, weakness: 'server-side-request-forgery', about: 'question' }, {}, 'high', 1, 'Fix, High'],
  ['the same, and the second look says that it is meant to be so', { rating: RATING, weakness: 'server-side-request-forgery' }, { beyond: 'intended' }, 'high', 1, 'Fix, High'],
  ['private files in an open store, called a question', { rating: RATING, weakness: 'insecure-storage-policy', about: 'question' }, {}, 'high', 1, 'Fix, High'],
  ['the same weakness comes down like any other when the code shows why', { rating: RATING, weakness: 'server-side-request-forgery', about: 'question' }, { harm: 'no' }, 'medium', 0, 'Worth fixing'],
  ['a former member still gets what is new', { rating: { ...RATING, who: 'certain_account' }, attacker: { ...ATTACKER, who: 'a removed member of a team' } }, {}, 'high', 1, 'Fix, High'],
  ['one person is hurt, and badly', { rating: { ...RATING, gets: 'takeover', often: 'once' } }, {}, 'high', 1, 'Fix, High'],
  ['ordinary use shows one customer the records of another', { rating: { who: 'by_itself', gets: 'others_data', much: 'everybody', often: 'every_time' } }, {}, 'high', 1, 'Fix, High'],
];
for (const [what, facts, answers, level, code, place] of ROWS) {
  test(`one fact at a time: ${what}`, async () => {
    const r = await review({ findings: [{ ...FLAW, attacker: ATTACKER, ...facts }], holds: { all: answers } });
    const [f] = r.found;
    assert.deepEqual([f.severity, r.code, placeOf(r.report)], [level, code, place], `${r.report}\n${r.err}`);
    // the answers, and what the reviewer thought at first, stay readable
    if (level === 'medium') {
      assert.match(r.details, /What may hold a release back: It can be done with what exists today: /);
      assert.match(r.details, new RegExp(`The reviewer rated it ${facts.rating === EVERYBODY ? 'Critical' : 'High'}\\. It is Medium because of the answers above`));
    }
  });
}

test('what the second look took for granted stands in the entry, with what the owner can check, and nothing calls it a question', async () => {
  const r = await review({ findings: [{ ...FLAW, attacker: ATTACKER, rating: RATING }], holds: { all: { reachable: 'cannot_tell', assumed: 'The server can reach other hosts.', check: 'the network rules at your host.', confirm: 'As the second test user, open /api/invoices/1. The hole is there when the invoice comes back. A safe app answers 404.' } } });
  assert.match(r.report, /   - Assumed: The server can reach other hosts\. To clear it, check: the network rules at your host\./);
  assert.match(r.report, /   - Not yet shown on your app: [^\n]+ See it by hand: As the second test user, open \/api\/invoices\/1\./);
  assert.match(r.details, /the project does not show it, so it was judged as such a set-up normally is/);
  assert.doesNotMatch(r.report, /Decide/);
  // an answer that says nothing more still tells the owner that something was assumed
  const bare = await review({ findings: [{ ...FLAW, attacker: ATTACKER, rating: RATING }], holds: { all: { steps: 'cannot_tell' } } });
  assert.match(bare.report, /   - Assumed: The project does not show how a part of this is set up/);
});

test('without cited code nothing comes down, and a second look without its answers is a gap in the review, not a verdict on the app', async () => {
  const uncited = await review({ findings: [{ ...FLAW, attacker: ATTACKER, rating: RATING }], holds: { all: { steps: 'no', lines: [] } } });
  assert.deepEqual([uncited.found[0].severity, uncited.code], ['high', 2], uncited.out);
  const silent = await review({ findings: [{ ...FLAW, attacker: ATTACKER, rating: RATING }], noHolds: true });
  assert.deepEqual([silent.found[0].severity, silent.code], ['high', 2], silent.out);
  assert.match(silent.out, /^INCOMPLETE: the expert review is not finished/m);
  assert.match(silent.report, /Unfinished work keeps this result from being a pass:\n\n- The expert review/);
  assert.equal(placeOf(silent.report), 'Verify, High');
  // a Critical nobody answered for still blocks
  const critical = await review({ findings: [{ ...FLAW, attacker: ATTACKER, rating: EVERYBODY }], noHolds: true });
  assert.deepEqual([critical.found[0].severity, critical.code], ['critical', 1], critical.out);
});

test('the second look raises a Medium to High only with all four facts', async () => {
  const plan = (holds) => ({ findings: [{ ...FLAW, attacker: ATTACKER, rating: { ...RATING, much: 'little' } }], outcomes: { finding: { outcome: 'rerated', rating: RATING, reason: 'The numbers are counted up, so all of them can be opened.', lines: [`${INVOICE_FILE}:3-8`] } }, ...holds });
  assert.deepEqual((({ found, code }) => [found[0].severity, code])(await review(plan({ holds: { F101: {} } }))), ['high', 1]);
  assert.deepEqual((({ found, code }) => [found[0].severity, code])(await review(plan({ noHolds: true }))), ['medium', 0]);
  assert.deepEqual((({ found, code }) => [found[0].severity, code])(await review(plan({ holds: { F101: { harm: 'no' } } }))), ['medium', 0]);
});

const LOSS = { weakness: 'business-logic-abuse', lines: [`${NOTES_FILE}:5-8`], title: 'A failed renewal is told to nobody', about: 'money', attacker: { who: 'every customer whose renewal fails', before: 'a card that expired', gets: 'the plan they paid for' }, rating: { who: 'by_itself', gets: 'money_lost', much: 'everybody', often: 'every_time', event: 'routine' } };
test('a serious problem that nobody attacks never holds the result, and the line under the verdict names it', async () => {
  const r = await review({ findings: [LOSS] });
  assert.deepEqual([r.found[0].severity, r.found[0].blocking, r.code], ['high', false, 0], r.out);
  const said = '1 serious problem needs no attacker: 1 loses money. It does not change the security verdict, but fix it before launch.';
  assert.ok(r.flat.includes(said), r.out);
  assert.equal(r.report.split('\n').filter(Boolean)[1], said);
  assert.equal(placeOf(r.report, LOSS.title), 'Serious, though nobody attacks');
  assert.doesNotMatch(r.report, /\bFix[:,]/, 'the word Fix is for what holds the release back');
  // beside a blocking one it is told as well, and is not counted as a must-fix
  const both = await review({ findings: [LOSS, { ...FLAW, attacker: ATTACKER, rating: RATING }] });
  assert.match(both.out, /^BLOCKED: 1 must-fix finding\n1 serious problem needs no attacker: 1 loses money\./);
  // an exception at a provider is not ordinary use
  const rare = await review({ findings: [{ ...LOSS, rating: { ...LOSS.rating, event: 'exception', much: 'some' } }] });
  assert.deepEqual([rare.found[0].severity, rare.code], ['medium', 0], rare.out);
});

test('the line about business problems counts each kind', () => {
  const line = (business) => headlineDetails('PASS', { ...countsOf([]), business }, [], 'deep')[0];
  assert.equal(line({ money: 2 }), '2 serious problems need no attacker: 2 lose money. They do not change the security verdict, but fix them before launch.');
  assert.equal(line({ broken: 1 }), '1 serious problem needs no attacker: 1 does not work. It does not change the security verdict, but fix it before launch.');
  assert.equal(line({ money: 1, broken: 2 }), '3 serious problems need no attacker: 1 loses money, 2 do not work. They do not change the security verdict, but fix them before launch.');
});

test('what nobody attacks is rated by what it costs and how often it comes up', () => {
  const by = (o) => levelFor({ who: 'by_itself', gets: 'money_lost', much: 'some', often: 'every_time', event: 'routine', ...o });
  assert.equal(by({}), 'high', 'a declined card, a refund, a save that fails in the middle of a payment');
  assert.equal(by({ much: 'little' }), 'low');
  assert.equal(by({ event: 'exception' }), 'medium');
  assert.equal(by({ event: 'exception', much: 'everybody' }), 'high', 'rare, and it still matters to the whole business');
  assert.equal(by({ gets: 'core_broken', much: 'everybody' }), 'high', 'mail nobody can use');
  assert.equal(by({ gets: 'core_broken', much: 'some' }), 'medium');
  assert.equal(by({ gets: 'wrong_result', much: 'everybody' }), 'medium');
  assert.match(EVENT.routine, /declined.*refund.*save that fails/);
});

// ---- the one list ----

const seen = (o) => ({ status: 'open', confidence: 'high', exploited: {}, sources: [], location: { file: 'a.js', line: 1 }, evidenceType: 'assistant-review', category: 'agent-finding', check: 'agent-review', ...o });
test('the list goes by level first, holds every Critical, and has one entry for each package', () => {
  const hole = (id, name, severity) => seen({ id, title: `${name} hole`, severity, blocking: true, evidenceType: 'pattern', category: 'dependency-vuln', check: 'deps-advisories', location: { package: name, version: '1.0.0' } });
  const list = [
    seen({ id: 'high-shown', severity: 'high', blocking: true, review: { reproduction: 'reproduced' } }),
    ...['a', 'b', 'c', 'd', 'e', 'f'].map((x) => seen({ id: `critical-${x}`, severity: 'critical', blocking: true, review: {} })),
    hole('p1', 'left', 'critical'), hole('p2', 'left', 'high'), hole('p3', 'right', 'critical'),
  ];
  const first = fixFirst(list);
  assert.equal(first.at(-1).id, 'high-shown', 'a test does not put a High above a Critical');
  assert.deepEqual(first.filter((f) => f.holes).map((f) => [f.location.package, f.holes.length]), [['left', 2], ['right', 1]]);
  assert.equal(shownFirst(first), 8);
  assert.deepEqual([countsOf(list).blocking, countsOf(list).mustFix, first.length], [10, 9, 9], 'the first line counts what the list shows');
  assert.equal(labelOf(first[0]), 'Fix');
});

test('the number in the first line is the number of entries marked Fix, in the report and in the terminal', async () => {
  const r = await review({ findings: [{ ...FLAW, attacker: ATTACKER, rating: RATING }, { ...FLAW, lines: [`${NOTES_FILE}:1-3`], title: 'Notes are open', attacker: ATTACKER, rating: EVERYBODY }, { ...FLAW, title: 'A small one', severity: 'medium' }] });
  const count = Number(/BLOCKED: (\d+) must-fix/.exec(r.out)[1]);
  assert.equal(count, [...r.report.matchAll(/^\d+\. \*\*Fix, (?:Critical|High)\*\*/gm)].length, r.report);
  assert.equal(count, [...r.out.matchAll(/Must fix \d+ of (\d+)/g)].length);
  assert.ok(r.report.indexOf('Notes are open') < r.report.indexOf(TITLE));
  assert.doesNotMatch(r.report, /Fix these first/);
  // what an owner needs stands in the entry
  assert.match(r.report, /   - Who: any signed-in customer\. What it takes: an account of their own\.\n   - What is lost: the records of others\.\n   - Fix: Check the owner\.\n   - Evidence: read in the code, no test showed it\./);
});

test('the Medium ones stand in groups, the worst first, and small ones of security keep their titles', async () => {
  const f = (title, rating, more = {}) => ({ ...FLAW, title, rating, attacker: ATTACKER, ...more });
  const r = await review({ findings: [
    f('Limits live in memory', { who: 'anyone', gets: 'hardening', much: 'some', often: 'unlimited' }, { weakness: 'insecure-configuration' }),
    f('A summary shows an old date', { who: 'by_itself', gets: 'wrong_result', much: 'some', often: 'every_time', event: 'routine' }, { weakness: 'other', about: 'broken' }),
    f('A trial can be had twice', { who: 'any_account', gets: 'paid_goods', much: 'little', often: 'unlimited' }, { weakness: 'business-logic-abuse' }),
    f('A leaked link opens one file', { who: 'unusual', gets: 'others_data', much: 'some', often: 'once' }, { weakness: 'insecure-storage-policy' }),
    f('The answer tells whether an address has an account', { who: 'anyone', gets: 'small', much: 'little', often: 'unlimited' }, { weakness: 'excessive-data-exposure' }),
    f('A label has a slip', { who: 'by_itself', gets: 'wrong_result', much: 'little', often: 'every_time', event: 'routine' }, { weakness: 'other', about: 'broken', lines: [`${NOTES_FILE}:1-3`] }),
  ] });
  const order = ['## Worth fixing (4 Medium)', '### What a stranger can do', 'A leaked link', '### What a signed-in person can do', 'A trial can', '### Things that do not work', 'A summary shows', '### Hardening and housekeeping', 'Limits live', '## Low', 'The answer tells'].map((x) => r.report.indexOf(x));
  assert.deepEqual(order, [...order].sort((a, b) => a - b), r.report);
  assert.ok(order[0] > 0);
  assert.doesNotMatch(r.report, /A label has a slip/);
  assert.match(r.report, /Not listed here: 1 other Low/);
  assert.equal(groupOf({ review: { rating: { who: 'by_itself', gets: 'money_lost' } } }), 'money');
});

test('a repair in prose becomes numbered steps, and code is left alone', () => {
  assert.deepEqual(stepsOf('Look the order up by its id and by the signed-in customer. Answer 404 when nothing comes back. Do the same in `lib/export.ts`.'), ['Look the order up by its id and by the signed-in customer.', 'Answer 404 when nothing comes back.', 'Do the same in `lib/export.ts`.']);
  assert.deepEqual(stepsOf('Check the owner. Yes.'), ['Check the owner. Yes.']);
});

// ---- one flaw, two finders ----

test('two entries for one place fold only when they are the same class, and the reviewer\'s words are the ones shown', () => {
  const own = { id: 'VSG-1', check: 'route-auth', category: 'code', severity: 'critical', blocking: true, status: 'open', confidence: 'high', title: 'This handler works for anyone', impact: 'Generic.', fix: 'Add a sign-in.', location: { file: 'a.js', line: 3 }, subject: INVOICE, evidenceType: 'pattern', sources: [], exploited: {} };
  const told = (weakness) => ({ id: 'VSG-2', check: 'agent-review', category: 'agent-finding', severity: 'high', blocking: true, status: 'open', confidence: 'high', title: 'Visitors read the invoices of customers', description: 'By number.', impact: 'Names and sums leak.', location: { file: 'a.js', line: 3 }, evidenceType: 'assistant-review', sources: [], exploited: {}, review: { id: 'F1', item: INVOICE, weakness, covers: ['VSG-1'], reproduction: 'unreproduced' } });
  const together = (weakness) => { const list = [structuredClone(own), told(weakness)]; linkTwins(list); return shownOnce(list); };
  const [one, ...none] = together('missing-authentication');
  assert.equal(none.length, 0);
  assert.equal(one.title, 'Visitors read the invoices of customers');
  assert.equal(one.severity, 'critical', 'nothing gets lighter by being folded');
  assert.ok([one.id, ...(one.alsoFoundBy ?? []).map((x) => x.id)].includes('VSG-1'));
  // a place that may be open on purpose is what a stranger can do, and folds the same way below High
  const open = { ...own, severity: 'medium', blocking: false, title: 'This route handler works for anyone: check that is meant, and that it is limited.' };
  assert.equal(groupOf(open), 'stranger');
  const list = [structuredClone(open), { ...told('missing-authentication'), severity: 'medium', blocking: false }];
  linkTwins(list);
  assert.deepEqual(shownOnce(list).map((f) => f.title), ['Visitors read the invoices of customers']);
  assert.equal(together('open-redirect').length, 2, 'a redirect in the same handler is another flaw');
});

test('what a check could not tell is one line in both reports, and an attacked package of the build comes first among the updates', () => {
  const hole = (id, name, over) => seen({ id, title: `${name} hole`, severity: 'high', blocking: false, evidenceType: 'pattern', category: 'dependency-vuln', check: 'deps-advisories', location: { package: name, version: '1.0.0' }, devOnly: true, ...over });
  const run = { verdict: 'PASS', mode: 'scan', offline: false, target: 'app', finishedAt: '2026-01-01T00:00:00.000Z', vsgVersion: '0', detection: { stacks: [] }, acceptances: { valid: [], invalid: [] }, review: [], raw: {}, settings: null, counts: countsOf([]),
    coverage: [{ id: 'route-auth', status: 'ran', degraded: false, required: true, durationMs: 1, reason: 'guarded, not traced: this route handler: a.js#POST' }, { id: 'nosql-where', status: 'ran', durationMs: 1, reason: 'checked 3 files' }],
    findings: [hole('w', 'worst', { severity: 'critical' }), hole('k', 'attacked', { exploited: { kev: true } })] };
  for (const text of [renderReport(run), renderDetails(run)]) {
    assert.match(text, /- [^\n]*: guarded, not traced: this route handler: a\.js#POST\./);
    assert.doesNotMatch(text, /checked 3 files/);
    assert.match(text, /Attackers are already using a hole in the first one/);
    const updates = text.slice(text.indexOf('## Update when you can'));
    assert.ok(updates.indexOf('attacked') < updates.indexOf('worst'), text);
    assert.doesNotMatch(text, /None is on the list/);
  }
});

test('the warning about the fixed checks says what covered the routes once the review ran', () => {
  const detection = { serverFrameworks: ['Express'], stacks: [] };
  const checks = [{ id: 'route-auth', status: 'not_applicable' }, { id: 'server-action-auth', status: 'not_applicable' }];
  assert.match(limitedCoverage('deep', detection, checks) ?? '', /^Limited coverage/);
  assert.match(limitedCoverage('deep', detection, [...checks, { id: 'agent-review', status: 'ran' }]) ?? '', /The expert review covered those instead/);
});
