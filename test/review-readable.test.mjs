// What the owner receives: nothing the reviewer said is dropped, one flaw is one entry, report.md stays short, what is set aside carries no
// repair, and a clean app is not held back by a missing extra limit or by how it is run. Everything runs with the stand-in assistant.
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, test } from 'node:test';
import { endLeftRunning, guardEnv } from '../src/agent/guard.mjs';
import { arrangeRecord, fillMissing, listCount } from '../src/agent/pass-answers.mjs';
import { recordBrief } from '../src/agent/passes.mjs';
import { boundFacts, HOLDS, levelFor, onlySturdier } from '../src/agent/rating.mjs';
import { applySecondLook, restoreOwn } from '../src/agent/challenge.mjs';
import { runProcess } from '../src/core/runner.mjs';
import { main } from '../src/cli/index.mjs';
import { renderReport, stepsOf, whole } from '../src/core/short-report.mjs';
import { ruleLine } from '../src/agent/rules.mjs';
import { BASE_FILES, INVOICE, INVOICE_FILE, readJson, write } from './helpers/review.mjs';
import { standInAssistant } from './helpers/stand-in-assistant.mjs';

const work = fs.mkdtempSync(path.join(os.tmpdir(), 'vsg-readable-'));
const homeBefore = process.env.VSG_HOME;
process.env.VSG_HOME = path.join(work, 'home');
after(() => {
  if (homeBefore === undefined) delete process.env.VSG_HOME; else process.env.VSG_HOME = homeBefore;
  fs.rmSync(work, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
});
let n = 0;
function app(plan = {}, files = {}) {
  const repo = path.join(work, `app ${n++}`);
  for (const [file, text] of Object.entries({ ...BASE_FILES, ...files })) write(repo, file, text);
  const assistant = standInAssistant(path.join(work, `bin${n}`), ['claude'], plan);
  const at = (...p) => path.join(repo, '.vsg', ...p);
  return {
    assistant, at,
    run: async (...args) => {
      const out = []; const err = [];
      const code = await main(['review', repo, '--offline', ...args], { env: assistant.env, cwd: work, stdout: (l) => out.push(l), stderr: (l) => err.push(l) });
      return { code, out: out.join('\n'), err: err.join('\n') };
    },
    mine: () => readJson(at('findings.json')).findings.filter((f) => f.check === 'agent-review'),
    report: () => fs.readFileSync(at('report.md'), 'utf8'), details: () => fs.readFileSync(at('report-details.md'), 'utf8'),
    ingest: () => readJson(at('raw', 'agent-review', 'ingest.json')),
  };
}
const FLAW = { item: INVOICE, weakness: 'missing-ownership-check', lines: [`${INVOICE_FILE}:3-8`], title: 'Invoice is returned to anyone signed in' };
const isAlive = (pid) => { try { process.kill(pid, 0); return true; } catch { return false; } };
const pause = (ms) => new Promise((r) => { setTimeout(r, ms); });
const gone = async (pid) => { for (let k = 0; k < 40 && isAlive(pid); k++) await pause(100); return !isAlive(pid); };

// ---- nothing is dropped ----

test('150 numbered problems in, 150 out', async () => {
  const text = Array.from({ length: 150 }, (_, k) => `${k + 1}. Problem ${k + 1}`).join('\n');
  assert.equal(listCount([text]), 150);
  const arranged = arrangeRecord({ problems: Array.from({ length: 140 }, (_, k) => ({ n: k + 1, title: `Problem ${k + 1}` })) }, 150);
  assert.equal(arranged.missing.length, 10);
  const filled = fillMissing(arranged.raw, { problems: arranged.missing.map((k) => ({ n: k, title: `Problem ${k}` })) }, arranged.missing);
  assert.equal(filled.raw.problems.filter((p) => !p.unwritten).length, 150);

  const LEVELS = ['medium', 'medium', 'low'];
  const a = app({ findings: Array.from({ length: 150 }, (_, k) => ({ ...FLAW, title: `Problem number ${k + 1} of this app`, severity: LEVELS[k % 3] })) });
  const r = await a.run();
  assert.equal(r.code, 0, r.out + r.err);
  assert.deepEqual(new Set(a.mine().map((f) => f.title)).size, 150);
  const report = a.report();
  const details = a.details();
  for (let k = 1; k <= 150; k++) {
    assert.ok(details.includes(`Problem number ${k} of this app`), `number ${k} is in report-details.md`);
    assert.equal(report.includes(`Problem number ${k} of this app`), true, `number ${k}: a Medium or a Low about security keeps its title in report.md`);
  }
  assert.match(report, /## Worth fixing \(100 Medium\)[\s\S]*## Low/);
  assert.ok(report.split('\n').length < 250, `${report.split('\n').length} lines`);
  assert.ok(a.details().split('\n').length > 1000);
});

test('numbers that never arrive are counted as unfinished work, whatever their size', async () => {
  const a = app({ findings: Array.from({ length: 120 }, (_, k) => ({ ...FLAW, title: `Problem number ${k + 1}`, severity: 'medium' })), drops: [110, 111, 112], neverSends: true });
  const r = await a.run();
  assert.equal(r.code, 2, r.out);
  assert.equal(a.mine().length, 117);
  assert.match(a.report(), /Not finished: [^\n]*110 to 112/);
});

// ---- one flaw, one entry ----

test('a number that is the same flaw as another entry is joined, named in the report, and never silently gone', async () => {
  const joined = arrangeRecord({ problems: [{ n: 1, title: 'No limit on these two routes' }], joined: [{ n: 2, title: 'No limit on the second route', into: 1 }, { n: 3, title: 'Into nothing', into: 9 }] }, 3);
  assert.deepEqual(joined.missing, [3], 'joined into an entry that is not there does not count');
  const a = app({ findings: [{ ...FLAW, severity: 'medium' }, { ...FLAW, title: 'The same check is missing in the list', severity: 'medium' }], joined: [{ n: 2, title: 'The same check is missing in the list', into: 1 }] });
  const r = await a.run();
  assert.equal(r.code, 0, r.out + r.err);
  assert.equal(a.mine().length, 1);
  assert.equal(a.ingest().method.merged.length, 1);
  assert.match(a.details(), /The same check is missing in the list \(F102, under F101\)/);
});

test('the message that asks for the list says how entries are grouped and what is left out', () => {
  const brief = recordBrief.toString();
  for (const words of [/one entry/i, /joined/]) assert.match(brief, words);
  const a = fs.readFileSync(new URL('../src/agent/passes.mjs', import.meta.url), 'utf8');
  for (const words of [/one entry with a list of (?:the )?places|one entry[^\n]*places/i, /two parts/i, /known holes/i, /"operations"/]) assert.match(a, words);
});

// ---- the report ----

const base = (findings, over = {}) => ({
  verdict: 'BLOCKED', mode: 'deep', offline: false, target: 'app', finishedAt: '2026-01-01T00:00:00.000Z', vsgVersion: '0', coverage: [], detection: { stacks: [] }, acceptances: { valid: [], invalid: [] }, review: [], raw: {}, settings: null,
  counts: { blocking: findings.filter((f) => f.blocking).length, total: findings.length, unverified: 0 }, findings, ...over,
});
const own = (id, over = {}) => ({ id: `VSG-${id}`, fingerprint: id, check: 'code', category: 'code', severity: 'high', confidence: 'high', status: 'open', title: `Thing ${id}`, location: { file: `src/${id}.js`, line: 1 }, exploited: {}, sources: [{ tool: 'vsg', ruleId: `r-${id}` }], ...over });

test('a package is one must-fix entry of one line, however many holes it has', () => {
  const hole = (id, name) => own(id, { check: 'deps-vuln', category: 'dependency-vuln', severity: 'critical', blocking: true, blockReason: 'x', location: { package: name, version: '1.0.0' }, fix: `Update ${name} to 2.0.0.` });
  const text = renderReport(base([hole('a', 'left'), hole('b', 'left'), hole('c', 'right'), own('d', { severity: 'critical', blocking: true, blockReason: 'x', fix: 'Repair it.' })]));
  const must = text.split('## Must fix before release\n')[1].split('\n## ')[0];
  assert.equal(must.match(/^\d+\. /gm).length, 3);
  assert.match(must, /^\d\. \*\*Fix, Critical\*\*: Update `left@1\.0\.0`: 2 known holes, the worst is Critical\. Update left to 2\.0\.0\. \(VSG-a and 1 more\)$/m);
  assert.match(must, /These 3 entries hold the release back/);
});

test('what could not be decided is under coverage, and serious things that nobody showed have a section of their own', () => {
  const unsure = ['u1', 'u2', 'u3', 'u4'].map((id) => own(id, { title: 'Could not verify: this HTML value could not be traced', severity: 'medium', unverified: true, sources: [{ tool: 'vsg', ruleId: 'html' }] }));
  const open = own('open', { severity: 'high', evidenceType: 'assistant-review', evidence: 'x', description: 'A stranger can do it.', fix: 'Stop it.', review: { reproduction: 'unreproduced', rating: { who: 'anyone', gets: 'others_data', much: 'some', often: 'once' }, secondLook: { outcome: 'unsure' }, area: 'payments' } });
  const text = renderReport(base([...unsure, open, own('m', { severity: 'critical', blocking: true, blockReason: 'x' })]));
  assert.match(text, /## Must fix before release[\s\S]*1\. \*\*Fix, Critical\*\*[\s\S]*## Serious, and nobody has shown it yet[\s\S]*2\. \*\*Verify, High\*\*: Thing open[\s\S]*Repair: Stop it\./);
  const [before, covered] = text.split('## What this result covers');
  assert.doesNotMatch(before, /could not be traced/);
  assert.match(covered, /### Could not be decided[\s\S]*And 3 more of the same kind\. \(VSG-u1, `src\/u1\.js:1`/);
});

test('an entry that is set aside carries no repair text in any file, and gets it back when it is judged again', () => {
  const f = own('s', { check: 'code', severity: 'high', blocking: false, fix: 'require sign-in here', verify: 'Ask without signing in.', decided: true });
  const evidence = { 'ingest.json': JSON.stringify({ method: {}, lifted: [{ id: f.id, title: f.title, kind: 'public', reason: 'Everybody is meant to see this page.', cited: [] }] }) };
  const list = [f];
  applySecondLook(list, evidence);
  assert.equal(list[0].lifted.kind, 'public');
  assert.equal(list[0].fix, undefined);
  assert.equal(list[0].verify, undefined);
  const text = renderReport(base(list, { raw: { 'agent-review': evidence } }));
  assert.match(text, /## Set aside, with the reason[\s\S]*Open to everybody on purpose: Thing s/);
  assert.doesNotMatch(text + JSON.stringify(list), /require sign-in/);
  restoreOwn(list, evidence);
  assert.equal(list[0].fix, 'require sign-in here');
  assert.equal(list[0].verify, 'Ask without signing in.');
});

// ---- ratings ----

const by = (who, gets, much, often) => levelFor({ who, gets, much, often });
test('the amount counts: lost money each time is High, a promotion used twice is Medium, everything for free is Critical', () => {
  assert.equal(by('by_itself', 'money_lost', 'some', 'every_time'), 'high');
  assert.equal(by('any_account', 'owner_money', 'little', 'unlimited'), 'medium');
  assert.equal(by('any_account', 'paid_goods', 'little', 'unlimited'), 'medium');
  assert.equal(by('anyone', 'paid_goods', 'everybody', 'unlimited'), 'critical');
  assert.equal(by('any_account', 'others_data', 'everybody', 'once'), 'critical');
  assert.equal(by('certain_account', 'others_data', 'everybody', 'unlimited'), 'high', 'an account that uses only its own rights is not unusual');
  assert.match(HOLDS.steps, /in ordinary use/);
});

test('an outage that nobody triggers is Medium at most, unless ordinary use causes it each time', () => {
  for (const often of ['once', 'limited', 'unlimited']) assert.equal(by('by_itself', 'outage', 'everybody', often), 'medium');
  const operations = (rating) => levelFor(boundFacts(rating, { about: 'operations' }));
  assert.equal(operations({ who: 'by_itself', gets: 'outage', much: 'everybody', often: 'every_time' }), 'medium');
  assert.equal(operations({ who: 'by_itself', gets: 'others_data', much: 'everybody', often: 'once' }), 'medium');
  assert.equal(levelFor(boundFacts({ who: 'by_itself', gets: 'outage', much: 'everybody', often: 'every_time' }, { about: 'question' })), 'medium', 'a page nobody has built');
  assert.equal(levelFor(boundFacts({ who: 'by_itself', gets: 'money_lost', much: 'everybody', often: 'every_time' }, { about: 'question' })), 'high', 'a promise that is not kept stays');
  assert.equal(operations({ who: 'anyone', gets: 'outage', much: 'everybody', often: 'unlimited' }), 'high', 'an attacker controls the trigger');
});

const LIMIT = { ...FLAW, weakness: 'missing-rate-limit', title: 'Signing up has no limit of its own', rating: { who: 'anyone', gets: 'hardening', much: 'some', often: 'unlimited' }, attacker: null };
const RESTART = { ...FLAW, weakness: 'insecure-configuration', title: 'Nothing restarts the service', about: 'operations', rating: { who: 'by_itself', gets: 'outage', much: 'everybody', often: 'every_time' }, attacker: null };
const raise = (more = {}) => ({ outcome: 'rerated', reason: 'Nothing in this app stops the thousandth try.', rating: { who: 'anyone', gets: 'takeover', much: 'some', often: 'unlimited' }, lines: [`${INVOICE_FILE}:3-8`], ...more });

test('a clean app with a missing extra limit and nothing that restarts it passes, with both on the list and neither High', async () => {
  const a = app({ findings: [LIMIT, RESTART], outcomes: { F101: raise() } });
  const r = await a.run();
  assert.equal(r.code, 0, r.out + r.err);
  assert.deepEqual(a.mine().map((f) => [f.title, f.severity]).sort(), [['Nothing restarts the service', 'medium'], ['Signing up has no limit of its own', 'medium']]);
  assert.match(a.report(), /### Hardening and housekeeping\n\n\d+\. Nothing restarts the service/);
  assert.equal(onlySturdier({ rating: LIMIT.rating }), true);
});

test('a test with a simulated sign-in service does not raise a missing limit, and what the reviewer recalls about packages is left to VSG', async () => {
  const a = app({ findings: [{ ...LIMIT, test: undefined }, { ...FLAW, title: 'next may have known holes (from memory)', lines: ['package.json:1'], noTest: true }], test: "import { createRequire } from 'node:module';\nimport { GET } from '../../app/api/invoices/[id]/route.js';\nconst { reproduced } = createRequire(import.meta.url)(process.env.VSG_PROOF_HELPER);\nif (GET) reproduced();\n", outcomes: { F101: raise() } });
  const r = await a.run();
  assert.equal(r.code, 0, r.out + r.err);
  assert.deepEqual(a.mine().map((f) => [f.title, f.severity, f.review.reproduction]), [['Signing up has no limit of its own', 'medium', 'reproduced']]);
  assert.match(a.report(), /1 entry the reviewer took back itself/);
  assert.match(a.details(), /next may have known holes \(from memory\): left to VSG's own check/);
});

test('the second look raises a missing limit only with cited code that shows what gets through', async () => {
  const a = app({ findings: [LIMIT, { ...FLAW, title: 'Another one', severity: 'high' }], outcomes: { F101: raise({ noLimit: 'The sign-in service is called with its own limits switched off, in these lines.' }) }, holds: { F101: {} } });
  await a.run();
  assert.equal(a.mine().find((f) => f.title.startsWith('Signing up')).severity, 'high');
  const b = app({ findings: [LIMIT, { ...FLAW, title: 'Another one', severity: 'high' }], outcomes: { F101: raise() } });
  await b.run();
  assert.equal(b.mine().find((f) => f.title.startsWith('Signing up')).severity, 'medium');
});

// ---- commands that run tests ----

test('a program that a test left running is gone when its message ends, and a command reaches only this computer', async () => {
  const LEAVE = "require('node:fs').writeFileSync(process.env.LEFT, String(process.pid)); setInterval(() => {}, 1000);";
  const REACH = "fetch('http://203.0.113.7/').then(() => console.log('reached'), (e) => console.log(e.cause?.code))";
  const HERE = "const s = require('node:http').createServer((q, r) => r.end('here')).listen(0, '127.0.0.1', () => fetch('http://127.0.0.1:' + s.address().port).then((r) => r.text()).then((t) => { console.log(t); s.close(); }))";
  const a = app({ findings: [{ ...FLAW, severity: 'medium' }], runs: { first: [{ leave: LEAVE }, { wait: REACH }, { wait: HERE }] } });
  const r = await a.run();
  assert.equal(r.code, 0, r.out + r.err);
  assert.equal(fs.readFileSync(path.join(a.assistant.dir, 'runs.txt'), 'utf8'), 'ERR_VSG_OUTSIDE\nhere\n');
  const pid = Number(fs.readFileSync(path.join(a.assistant.dir, 'left.txt'), 'utf8'));
  assert.ok(pid > 0);
  assert.ok(await gone(pid), 'the program is gone');
  assert.equal(fs.existsSync(a.at('agent', 'running')), false);
});

test('a test that VSG runs itself is refused the network, and what it leaves behind is ended', async () => {
  const left = path.join(work, 'left-by-test.txt');
  const testText = `import { spawn } from 'node:child_process';\nimport { createRequire } from 'node:module';\nconst { reproduced, notReproduced } = createRequire(import.meta.url)(process.env.VSG_PROOF_HELPER);\nspawn(process.execPath, ['-e', ${JSON.stringify(`require('node:fs').writeFileSync(${JSON.stringify(left)}, String(process.pid)); setInterval(() => {}, 1000);`)}], { detached: true, stdio: 'ignore' }).unref();\nconst code = await fetch('https://203.0.113.7/').then(() => 'reached', (e) => e.cause?.code);\nawait new Promise((r) => setTimeout(r, 1000));\nif (code === 'ERR_VSG_OUTSIDE') reproduced(); else notReproduced();\n`;
  const a = app({ findings: [{ ...FLAW, severity: 'medium' }], test: testText });
  const r = await a.run();
  assert.notEqual(a.mine()[0].review.reproduction, 'not-reproduced', r.out + r.err);
  assert.ok(['reproduced', 'shown-on-copy'].includes(a.mine()[0].review.reproduction), a.mine()[0].evidence);
  assert.ok(await gone(Number(fs.readFileSync(left, 'utf8'))));
});

test('the assistant\'s own program is left alone, and only what was started for this part is ended', async () => {
  const running = path.join(work, 'running');
  const script = path.join(work, 'assistant.mjs');
  // nothing is asked for: whether the function was replaced shows in its text
  fs.writeFileSync(script, "import dns from 'node:dns';\nconsole.log(/VSG refused/.test(String(dns.lookup)) || /isHere/.test(String(dns.lookup)) ? 'guarded' : 'free');\n");
  const free = spawnSync(process.execPath, [script], { encoding: 'utf8', env: { ...process.env, ...guardEnv({ running, assistant: { prefix: [script] } }) } });
  assert.equal(free.stdout.trim(), 'free', free.stderr);
  const other = spawnSync(process.execPath, [script], { encoding: 'utf8', env: { ...process.env, ...guardEnv({ running }) } });
  assert.equal(other.stdout.trim(), 'guarded');
  // a number that now belongs to another program is not touched
  const bystander = spawn(process.execPath, ['-e', 'setInterval(() => {}, 1000)'], { stdio: 'ignore' });
  fs.writeFileSync(path.join(running, String(bystander.pid)), String(Date.now() - 3_600_000));
  assert.equal(endLeftRunning(running), 0);
  assert.ok(isAlive(bystander.pid));
  bystander.kill();
});

test('a command that runs past its time ends itself, and a child that let go of the output is ended with its parent', async () => {
  const env = { ...process.env, ...guardEnv({ running: path.join(work, 'running2') }), VSG_PROOF_LIMIT_MS: '300' };
  const r = spawnSync(process.execPath, ['-e', 'setInterval(() => {}, 1000)'], { encoding: 'utf8', env, timeout: 20_000 });
  assert.equal(r.status, 1);
  assert.match(r.stdout, /the time for this command was over/);
  const res = await runProcess({ command: process.execPath, args: ['-e', "const c = require('node:child_process').spawn(process.execPath, ['-e', 'setInterval(() => {}, 1000)'], { stdio: 'ignore' }); c.unref(); console.log(c.pid);"], endAll: true, timeoutMs: 20_000 });
  assert.ok(await gone(Number(res.stdout)));
});

// ---- a long report ----

const told = (id, review = {}, over = {}) => own(id, { evidenceType: 'assistant-review', evidence: 'x', description: 'What happens.', impact: 'A loss.', fix: 'Stop it.', verify: 'Try again.', review: { id: `F${id}`, reproduction: 'shown-on-copy', rating: { who: 'anyone', gets: 'others_data', much: 'some', often: 'once' }, ...review }, ...over });

test('other problems are named by their number in this report, never by an id of the assistant\'s list', () => {
  const a = told('101', { attacker: { who: 'a visitor', before: 'an id, which problem 2 hands out', gets: 'an order' } }, { severity: 'critical', blocking: true, blockReason: 'x', fix: 'Fix F102 first. Then check the other one.' });
  const b = told('102', {}, { severity: 'critical', blocking: true, blockReason: 'x', fix: 'See F103 and F199.' });
  const c = told('103', { rating: { who: 'anyone', gets: 'small', much: 'some', often: 'once' } }, { severity: 'low', title: 'The sign-in page tells whether an address has an account.' });
  const text = renderReport(base([a, b, c]));
  assert.match(text, /which problem 2 hands out/);
  assert.match(text, /Fix problem 2 first\./);
  assert.match(text, /See the problem "The sign-in page tells whether an address has an account" \(in report-details\.md\) and another problem in report-details\.md\./);
  assert.doesNotMatch(text, /\bF1\d\d\b|\u27e6|\u27e7/);
});

test('a long report keeps every entry, shows the first steps, leaves the by-hand steps to the long version and cuts no sentence', () => {
  const fix = 'Refuse the request when nobody is signed in. Check the owner of the record before reading it. Write the refusal to the log as well. Then add a test for both of these cases.';
  const hole = (k) => own(`p${k}`, { category: 'dependency-vuln', severity: 'medium', location: { package: `pkg-${k}`, version: '1.0.0' }, fix: `Update pkg-${k} to 2.0.0.` });
  const findings = [...Array.from({ length: 9 }, (_, k) => told(`${110 + k}`, {}, { blocking: true, blockReason: 'x', fix })), ...Array.from({ length: 9 }, (_, k) => hole(k))];
  const text = renderReport(base(findings));
  assert.equal(text.match(/\*\*Fix, High\*\*/g).length, 9);
  assert.match(text, /3\. Then 2 more steps, in report-details\.md\. Do all of them\./);
  assert.match(text, /How to see it by hand is in report-details\.md\./);
  assert.match(text, /`pkg-0@1\.0\.0` \(Medium\), `pkg-1@1\.0\.0`/);
  assert.doesNotMatch(text, / \.\.\.(?: |$)/m);
  assert.match(whole(`${'One sentence of the repair. '.repeat(30)}`, 100), /repair\. The rest is in report-details\.md\.$/);
  const prose = `The hosted settings (email confirmation, address changes, mail limits, captcha, ${'and the other switches '.repeat(12)}) were not seen.`;
  assert.equal(whole(prose, 100), prose);
  const routes = whole(`guarded, not traced: ${Array.from({ length: 40 }, (_, k) => `app/api/r${k}/route.ts#GET`).join(', ')}.`, 200);
  assert.match(routes, /route\.ts#GET, and more \(all of them are in report-details\.md\)\.$/);
});

test('a numbered repair keeps its numbers in order, and a question without a rule of its own is not said twice', () => {
  assert.deepEqual(stepsOf('1. Refuse an unsigned request. 2. Check the owner of the record. 3. Add a test.'), ['Refuse an unsigned request.', 'Check the owner of the record.', 'Add a test.']);
  const line = ruleLine({ provenance: 'inferred', statement: 'This is not meant to be so: Anybody can read a report' });
  assert.doesNotMatch(line, /VSG assumed|This is not meant/);
  assert.match(line, /could not tell whether this is meant to be so/);
  const asked = ruleLine({ provenance: 'inferred', statement: 'Does your host overwrite the address headers?' });
  assert.match(asked, /^Your assistant asks: "Does your host overwrite the address headers\?" When/);
});

test('a small loss of money is named by its title', () => {
  const low = told('120', { about: 'money', rating: { who: 'by_itself', gets: 'money_lost', much: 'little', often: 'every_time' } }, { severity: 'low', title: 'A part refund takes nothing back' });
  assert.match(renderReport(base([low])), /## Low\n\n- A part refund takes nothing back\./);
});
