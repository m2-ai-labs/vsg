// The method behind `vsg review`: the area questions, the second look and its limits, proof helper and examples, and review files of
// the earlier version (docs/review-contract.md, sections 3, 4 and 9).
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import vm from 'node:vm';
import { after, test } from 'node:test';
import { canBeRefuted, settleChallenges } from '../src/agent/challenge.mjs';
import { assembleReview } from '../src/agent/assemble.mjs';
import { sortPass } from '../src/agent/passes.mjs';
import { readChallenges, readGroups, readJsonAnswer } from '../src/agent/pass-answers.mjs';
import { JEST_CJS_EXAMPLE, JEST_ESM_EXAMPLE, nodeExample, proofRunner, VITEST_EXAMPLE } from '../src/agent/proof-examples.mjs';
import { helperPath } from '../src/agent/proof.mjs';
import { arrangeRecord, fillMissing, listCount } from '../src/agent/pass-answers.mjs';
import { removeLeftovers } from '../src/agent/leftovers.mjs';
import { isSameFlaw } from '../src/core/twins.mjs';
import { validateReview } from '../src/agent/schema.mjs';
import { completeReview, entryOf, INVOICE, invoiceFinding, INVOICE_FILE, cite, reportText, reviewProject, submit } from './helpers/review.mjs';

const work = fs.mkdtempSync(path.join(os.tmpdir(), 'vsg-review-method-'));
after(() => fs.rmSync(work, { recursive: true, force: true }));

test('the reviewers\' pages are one page each, generic, and in plain words', () => {
  for (const name of ['first', 'again', 'questions']) {
    const text = fs.readFileSync(new URL(`../playbook/review/${name}.md`, import.meta.url), 'utf8');
    assert.ok(text.split(/\s+/).length < 1200, name);
    assert.doesNotMatch(text, /\u2014|\u2013/);
  }
  assert.deepEqual(fs.readdirSync(new URL('../playbook/review/', import.meta.url)).sort(), ['again.md', 'first.md', 'questions.md']);
});

test('the length of the reviewer\'s list: the last total it states, else the highest number that starts a line', () => {
  assert.deepEqual(listCount(['1. One\n2. Two\n\nTotal: 2', '3. Three\n**Total: 3**']), 3);
  assert.deepEqual(listCount(['### 1. One\n**2.** Two\n**3. Three**\n4) Four']), 4);
  assert.deepEqual(listCount(['Nothing found.']), 0);
});

test('every number of the list has an entry, was taken back, or is missing', () => {
  const got = arrangeRecord({ count: 5, problems: [{ n: 3, title: 'C' }, { n: 1, title: 'A' }, { title: 'no number' }], withdrawn: [{ n: 2, title: 'B', why: 'The code stops it.' }] }, 4);
  assert.equal(got.count, 5);
  assert.deepEqual(got.missing, [5]);
  assert.deepEqual(got.raw.problems.map((p) => p.title), ['A', 'B', 'C', 'no number', 'Number 5 of its list']);
  assert.equal(got.raw.problems[1].withdrawn, 'The code stops it.');
  const filled = fillMissing(got.raw, { problems: [{ n: 5, title: 'E' }, { n: 6, title: 'mentioned, never numbered' }] }, got.missing);
  assert.deepEqual(filled.missing, []);
  assert.equal(filled.added, 1);
  assert.deepEqual(filled.raw.problems.map((p) => p.title), ['A', 'B', 'C', 'no number', 'E', 'mentioned, never numbered']);
});

test('what an assistant leaves for a session goes, and only for that session', () => {
  const id = '9fccdeab-34db-48f1-bbb9-0fdbaab6acfa';
  const other = '11111111-34db-48f1-bbb9-0fdbaab6acfa';
  const home = path.join(work, 'left', 'home');
  const temp = path.join(work, 'left', 'temp');
  const put = (...p) => { const file = path.join(...p); fs.mkdirSync(path.dirname(file), { recursive: true }); fs.writeFileSync(file, 'x'); return file; };
  const gone = [put(home, '.claude', 'projects', 'app-a', id, 'tool-results', 'big.txt'), put(home, '.claude', 'session-env', id, 'x'), put(temp, 'claude', 'app-a', id, 'tasks', 'y'), put(temp, 'claude', `cache-break-state-${id}.json`)];
  const stays = [put(home, '.claude', 'projects', 'app-b', other, 'x.txt'), put(home, '.claude', 'projects', 'app-b', `${other}.jsonl`), put(home, '.claude', 'settings.json'), put(temp, 'claude', `cache-break-state-${other}.json`)];
  const res = removeLeftovers(id, { env: {}, home, temp });
  assert.deepEqual(res.left, []);
  for (const f of gone) assert.ok(!fs.existsSync(f), f);
  for (const f of stays) assert.ok(fs.existsSync(f), f);
  assert.ok(!fs.existsSync(path.join(home, '.claude', 'projects', 'app-a')), 'a project folder that held nothing else goes too');
  for (const bad of ['', '..', '*', null, 'projects']) assert.deepEqual(removeLeftovers(bad, { env: {}, home, temp }), { removed: [], left: [] });
});

test('one flaw told from two sides is one entry; a second flaw at the same table is not', () => {
  const own = { id: 'VSG-1a2b3c4d', check: 'supabase-static', category: 'supabase', subject: 'view:public.totals', location: { file: 'db/1.sql', line: 4 } };
  const told = (over) => ({ item: 'table:public.totals', weakness: 'mass-assignment', citations: ['cite1:9-9:x:db/2.sql'], ...over });
  assert.equal(isSameFlaw(own, told({})), true, 'the check speaks of reading, the reviewer of writing');
  assert.equal(isSameFlaw(own, told({ item: 'table:public.other' })), false);
  assert.equal(isSameFlaw(own, told({ relatedTo: own.id })), false, 'the reviewer says it is another one');
  const table = { ...own, subject: 'table:public.totals' };
  assert.equal(isSameFlaw(table, told({ weakness: 'cross-tenant-access' })), true);
  assert.equal(isSameFlaw(table, told({})), false, 'what an owner may write into an own row is another hole than a table without rules');
  // the reviewer's own word counts only about the same object or file
  assert.equal(isSameFlaw(table, told({ covers: [own.id] })), true);
  assert.equal(isSameFlaw(table, told({ item: 'route:GET /x', covers: [own.id] })), false);
});

const settle = (challenges, { severity = 'high', state = 'unreproduced', code = ['x'], own = [], byHand = false } = {}) => settleChallenges(challenges, { byHand,
  accepted: [{ f: { id: 'F1', severity, title: 'A flaw', item: 'route:GET /x' } }], own: new Map(own.map((f) => [f.id, f])),
  stateOf: () => state, readCode: (t) => ({ cited: t ?? [], code, problems: [] }), place: (x) => String(x), clean: (s, n) => String(s).slice(0, n),
});
const say = (outcome, over = {}) => ({ target: 'F1', outcome, reason: 'The code shows it plainly here.', citations: ['t'], ...over });

test('what the second look can do to a finding', () => {
  assert.ok(settle([say('refuted')]).withdrawn.has('F1'));
  const critical = settle([say('refuted')], { severity: 'critical' });
  assert.equal(critical.withdrawn.size, 0);
  assert.equal(critical.rated.get('F1'), 'high');
  assert.equal(settle([say('rerated', { severity: 'low' })], { severity: 'critical' }).rated.get('F1'), 'high', 'one step at most');
  assert.equal(settle([say('rerated', { severity: 'low' })]).rated.get('F1'), 'low');
  assert.equal(settle([say('rerated', { severity: 'critical' })]).rated.get('F1'), 'critical');
  const proven = settle([say('refuted')], { state: 'reproduced' });
  assert.equal(proven.withdrawn.size + proven.rated.size, 0);
  assert.ok(proven.overruled.has('F1'));
  // a test shows that it happens, not how bad it is
  assert.equal(settle([say('rerated', { severity: 'medium' })], { state: 'reproduced' }).rated.get('F1'), 'medium');
  assert.equal(settle([say('rerated', { severity: 'low' })], { severity: 'critical', state: 'reproduced' }).rated.get('F1'), 'high');
  assert.match(settle([say('refuted')], { code: [] }).problems[0].why, /must cite lines that hold code/);
  assert.match(settle([say('upheld'), say('refuted')]).problems[0].why, /already has an outcome/);
});

test('of VSG\'s own findings only an open question can be refuted', () => {
  const open = { id: 'VSG-1a2b3c4d', check: 'supabase-static', unverified: true, blocking: false };
  assert.equal(canBeRefuted(open), true);
  assert.equal(canBeRefuted({ ...open, blocking: true }), false);
  assert.equal(canBeRefuted({ ...open, unverified: false }), false);
  assert.ok(settle([say('refuted', { target: open.id })], { own: [open] }).refutedOwn.has(open.id));
  assert.match(settle([say('refuted', { target: open.id })], { own: [{ ...open, unverified: false }] }).problems[0].why, /found the thing itself here/);
  assert.match(settle([say('rerated', { target: open.id, severity: 'low' })], { own: [open] }).problems[0].why, /cannot be re-rated/);
  // a review by hand has one reader, and one reader cannot set aside or lower what VSG decided
  const decided = { ...open, unverified: false, category: 'code', severity: 'high' };
  assert.ok(settle([say('refuted', { target: open.id, notProblem: true })], { own: [decided] }).lifted.has(open.id));
  assert.match(settle([say('refuted', { target: open.id, notProblem: true })], { own: [decided], byHand: true }).problems[0].why, /one reader cannot change that/);
});

test('a review file of version 2 is still accepted; any other version gets one clear message', async () => {
  const p = await reviewProject(work);
  const doc = { ...completeReview(p), schemaVersion: 2 };
  const run = await submit(p, doc);
  assert.notEqual(entryOf(run)?.status, 'not_run', reportText(run).slice(0, 2000));
  assert.deepEqual(validateReview({ ...doc, schemaVersion: 7 }).errors, ['schemaVersion must be 3']);
  assert.match(validateReview({ ...doc, schemaVersion: 1 }).errors[0], /from an older VSG/);
  assert.match(validateReview({ ...doc, challenges: [] }).errors[0], /"challenges" needs schemaVersion 3/);
});

test('an unproven High that is refuted in a review by hand leaves the list; its item is answered by the assistant', async () => {
  const p = await reviewProject(work);
  const doc = { ...completeReview(p, { findings: [invoiceFinding(p.repo)] }), schemaVersion: 3 };
  doc.challenges = [{ target: doc.findings[0].id, outcome: 'refuted', reason: 'The query holds the owner of the invoice.', citations: [cite(p.repo, INVOICE_FILE, 3, 8)] }];
  const run = await submit(p, doc);
  assert.equal(run.findings.filter((f) => f.category === 'agent-finding').length, 0);
  assert.ok(reportText(run).includes('Taken off the list, because the second look says'));
  assert.ok(reportText(run).includes(INVOICE));
});

test('a part that did not finish, or something nobody could judge, is never hidden', async () => {
  const p = await reviewProject(work);
  const doc = { ...completeReview(p), schemaVersion: 3 };
  doc.notChecked = ['The prices are only in a dashboard.'];
  doc.takenBack = ['The list is public: it is meant to be.'];
  const open = await submit(p, doc);
  assert.match(reportText(open), /The prices are only in a dashboard/);
  assert.match(reportText(open), /## Taken back by the reviewer[\s\S]*The list is public/);
  assert.equal(entryOf(open, 'review:passes'), undefined);
  assert.equal(open.verdict, 'PASS', 'an open question is listed and does not gate');
  const run = await submit(p, { ...doc, unfinished: [{ pass: 'lead', title: 'Lead reviewer', reason: 'it ran out of time' }] });
  assert.equal(run.verdict, 'INCOMPLETE');
  assert.equal(entryOf(run, 'review:passes').status, 'not_run');
});

test('the proof helper loads in a CommonJS sandbox such as Jest\'s, and prints this run\'s line', () => {
  const text = fs.readFileSync(helperPath, 'utf8');
  const lines = [];
  const module = { exports: {} };
  const process_ = { env: { VSG_PROOF_TOKEN: 'abc123' }, stdout: { write: (s) => lines.push(s), fd: 1 } };
  // a sandbox that can load nothing: no require of anything, and no import()
  vm.runInNewContext(`(function (exports, module, require, process) {${text}\n})`, { console })(module.exports, module, () => { throw new Error('the helper loads nothing'); }, process_);
  assert.equal(typeof module.exports.reproduced, 'function');
  assert.equal(typeof module.exports.notReproduced, 'function');
  const token = 'ab'.repeat(16);
  const both = ['reproduced', 'notReproduced'].map((name) => spawnSync(process.execPath, ['-e', `require(process.env.VSG_PROOF_HELPER).${name}('why')`], { encoding: 'utf8', env: { ...process.env, VSG_PROOF_HELPER: helperPath, VSG_PROOF_TOKEN: token } }).stdout);
  assert.match(both[0], new RegExp(`^VSG-PROOF ${token} reproduced$`, 'm'));
  assert.match(both[1], new RegExp(`^VSG-PROOF ${token} not-reproduced$`, 'm'));
});

test('the examples load the helper in the way their runner can, and fail loudly without it', () => {
  for (const [text, how] of [[JEST_CJS_EXAMPLE, 'require(helper)'], [JEST_ESM_EXAMPLE, 'createRequire(import.meta.url)(helper)'], [VITEST_EXAMPLE, 'createRequire(import.meta.url)(helper)']]) {
    assert.ok(text.includes(how), how);
    assert.ok(!text.includes('skip'));
    assert.ok(text.includes('Run it with: vsg proof'));
    assert.doesNotMatch(text, /await import\(pathToFileURL/);
  }
  const file = path.join(work, 'example.test.mjs');
  fs.writeFileSync(file, nodeExample());
  const env = { ...process.env };
  delete env.VSG_PROOF_HELPER;
  const r = spawnSync(process.execPath, [file], { encoding: 'utf8', env });
  assert.equal(r.status, 1, r.stderr);
  assert.match(r.stderr, /^This is a proof test of VSG\. Run it with: vsg proof$/m);
});

test('the runner the project has installed decides the command', () => {
  const at = (name, files) => { const dir = path.join(work, name); for (const [f, t] of Object.entries(files)) { fs.mkdirSync(path.dirname(path.join(dir, f)), { recursive: true }); fs.writeFileSync(path.join(dir, f), t); } return proofRunner(dir); };
  const jest = at('jest', { 'package.json': '{}', 'node_modules/jest/bin/jest.js': '', 'tests/x.js': '' });
  assert.deepEqual([jest.runner, jest.folder, jest.file, jest.commands[0]], ['jest', 'tests/vsg-proofs', 'tests/vsg-proofs/f101.test.js', 'node node_modules/jest/bin/jest.js --forceExit --testTimeout=30000']);
  assert.equal(at('jest-esm', { 'package.json': '{"type":"module"}', 'node_modules/jest/bin/jest.js': '' }).file, 'test/vsg-proofs/f101.test.mjs');
  assert.equal(at('vitest', { 'package.json': '{}', 'node_modules/vitest/vitest.mjs': '' }).commands[0], 'node node_modules/vitest/vitest.mjs run --testTimeout=30000');
  assert.equal(at('plain', { 'package.json': '{"devDependencies":{"jest":"1"}}' }).runner, 'node', 'a runner that is not installed cannot be used');
});

test('an answer is read out of the text around it, and refused when there is none', () => {
  assert.deepEqual(readJsonAnswer('{"a":1}').value, { a: 1 });
  assert.deepEqual(readJsonAnswer('Here it is:\n```json\n{"a":1}\n```\nDone.').value, { a: 1 });
  assert.ok(readJsonAnswer('I looked at everything.').error);
  assert.ok(readJsonAnswer('{"a":').error);
});

test('a range that runs past the end of the file is cut to the file, and one that starts there is refused', () => {
  const repo = path.join(work, 'lines');
  fs.mkdirSync(repo);
  fs.writeFileSync(path.join(repo, 'a.js'), 'one();\ntwo();\nthree();\n');
  const read = (lines) => readChallenges(repo, { targets: [{ id: 'F1' }], findingIds: ['F1'] }, { outcomes: [{ target: 'F1', outcome: 'refuted', reason: 'The guard in this file stops the caller.', lines }] });
  assert.match(read(['a.js:1-20']).challenges[0].citations[0], /^cite1:1-3:[0-9a-f]{20}:a\.js$/);
  assert.match(read(['a.js:9-20']).problems[0].why, /cannot be cited/);
  assert.match(read(['../a.js:1']).problems[0].why, /cannot be cited/);
});

test('a repeat is folded into the finding that stays: worst rating, all places, and texts name what the reader sees', () => {
  const f = (id, over) => ({ id, item: 'route:GET /x', area: 'access-control', weakness: 'missing-ownership-check', severity: 'medium', confidence: 'high', title: id, scenario: 's', impact: 'i', fix: 'x', verify: 'v', citations: [`cite1:1-2:${'a'.repeat(20)}:x.js`], reproduction: { type: 'none' }, ...over });
  const parts = [{ findings: [f('F101', { scenario: 'See F301 for the whole story.' })], items: [] },
    { findings: [f('F301', { severity: 'high', weakness: 'cross-tenant-access', citations: [`cite1:2-3:${'b'.repeat(20)}:x.js`] })], items: [] }];
  const doc = assembleReview({ inventory: { items: [] }, parts, merged: [{ target: 'F301', of: 'F101' }], agent: {} });
  assert.deepEqual(doc.findings.map((x) => [x.id, x.severity, x.citations.length]), [['F101', 'high', 2]]);
  assert.equal(doc.findings[0].scenario, 'See F101 for the whole story.');
});

test('findings about different places are never merged, and a finding kept from before stays the one shown', () => {
  const f = (id, item, file, over) => ({ id, item, title: id, citations: [`cite1:1-9:${'a'.repeat(20)}:${file}`], scenario: '', impact: '', fix: '', severity: 'high', weakness: 'other', ...over });
  const findings = [f('F101', 'route:GET /a', 'a.js'), f('F201', 'route:GET /b', 'b.js'), f('F9001', 'route:GET /a', 'a.js', { carried: 'kept' })];
  assert.equal(readGroups({ findings }, { groups: [{ keep: 'F101', same: ['F201'], why: 'x' }] }).merged.length, 0);
  assert.deepEqual(readGroups({ findings }, { groups: [{ keep: 'F101', same: ['F9001'], why: 'x' }] }).merged.map((m) => [m.target, m.of]), [['F101', 'F9001']]);
  assert.match(readGroups({ findings }, { groups: [{ keep: 'F101', same: ['F777'] }] }).problems[0].why, /not one of the findings listed/);
  assert.deepEqual(sortPass(findings).findings.map((x) => x.id), ['F101', 'F9001'], 'only what could be a repeat is asked about');
  assert.equal(sortPass([findings[0], findings[1]]), null);
});
