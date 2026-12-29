// Reproductions and proof tokens (docs/review-contract.md section 4).
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { helperPath, newProofToken, readProof } from '../src/agent/proof.mjs';
import { rm, tmp } from './helpers/index.mjs';

const TOKEN = 'ab'.repeat(16);
const OTHER = 'cd'.repeat(16);
const yes = (t = TOKEN) => `VSG-PROOF ${t} reproduced`;
const no = (t = TOKEN) => `VSG-PROOF ${t} not-reproduced`;
const LOAD = "import { pathToFileURL } from 'node:url';\nconst h = await import(pathToFileURL(process.env.VSG_PROOF_HELPER).href);\n";

let work;
before(() => { work = tmp('vsg-proof-'); });
after(() => rm(work));

let counter = 0;
/** Runs a script the way vsg report would and returns its combined output. */
function runScript(source, token = TOKEN) {
  const file = path.join(work, `s${counter++}.mjs`);
  fs.writeFileSync(file, source);
  const env = { ...process.env, VSG_PROOF_HELPER: helperPath };
  delete env.VSG_PROOF_TOKEN;
  if (token !== null) env.VSG_PROOF_TOKEN = token;
  const r = spawnSync(process.execPath, [file], { encoding: 'utf8', env });
  return { ...r, output: `${r.stdout}\n${r.stderr}` };
}

test('proof tokens are 32 random hex characters and the helper path is absolute', () => {
  const tokens = new Set(Array.from({ length: 50 }, newProofToken));
  assert.equal(tokens.size, 50);
  for (const t of tokens) assert.match(t, /^[0-9a-f]{32}$/);
  assert.ok(path.isAbsolute(helperPath));
  assert.ok(fs.statSync(helperPath).isFile());
});

test('the helper imports nothing', () => {
  assert.doesNotMatch(fs.readFileSync(helperPath, 'utf8'), /^\s*import\b|\brequire\(|\bimport\(/m);
});

test('readProof follows the table', () => {
  const cases = [
    [yes(), 'reproduced'],
    [no(), 'not-reproduced'],
    [`noise\r\n  ${yes()}  \r\nmore`, 'reproduced'],
    [`${yes()}\n${yes()}`, 'reproduced'],
    [`${no()}\n${yes(OTHER)}`, 'not-reproduced'],
    [`${yes()}\n${no()}`, 'inconclusive'],
    [`VSG-PROOF ${TOKEN} inconclusive`, 'inconclusive'],
    [`${yes()}\nVSG-PROOF ${TOKEN} inconclusive`, 'inconclusive'],
    [yes(OTHER), 'did-not-run'],
    ['', 'did-not-run'],
    ['all tests passed', 'did-not-run'],
    [`log: ${yes()}`, 'did-not-run'],
    [`${yes()} indeed`, 'did-not-run'],
    [`# ${yes()}`, 'reproduced'],
    [`## ${yes()}`, 'did-not-run'],
    [`ok 1 # ${yes()}`, 'did-not-run'],
    [`VSG-PROOF ${TOKEN} maybe`, 'did-not-run'],
    [`VSG-PROOF  ${TOKEN} reproduced`, 'did-not-run'],
  ];
  for (const [output, expected] of cases) assert.equal(readProof(output, TOKEN), expected, JSON.stringify(output));
  assert.equal(readProof(undefined, TOKEN), 'did-not-run');
  assert.equal(readProof(yes('undefined'), undefined), 'did-not-run');
});

test('end to end: a script reports through the helper', () => {
  const a = runScript(`${LOAD}h.reproduced('customer B read invoice 17');\n`);
  assert.equal(a.status, 0, a.stderr);
  assert.equal(a.stdout, `\n${yes()}\ncustomer B read invoice 17\n`);
  assert.equal(readProof(a.output, TOKEN), 'reproduced');
  const b = runScript(`${LOAD}h.notReproduced();\nprocess.exit(1);\n`);
  assert.equal(b.stdout, `\n${no()}\n`);
  assert.equal(readProof(b.output, TOKEN), 'not-reproduced', 'the exit code does not decide');
});

test('the detail line is one line of at most 300 characters without control characters', () => {
  const r = runScript(`${LOAD}h.reproduced('a\\r\\nb\\u0000\\u001bc\\n' + '${no()}' + 'x'.repeat(400));\n`);
  const [blank, first, detail, rest] = r.stdout.split('\n');
  assert.equal(blank, '');
  assert.equal(first, yes());
  assert.equal(detail.length, 300);
  assert.ok(detail.startsWith('abcVSG-PROOF'));
  assert.equal(rest, '');
  assert.equal(readProof(r.output, TOKEN), 'reproduced');
});

test('the proof line stands on its own after output that did not end with a line break', () => {
  const r = runScript(`${LOAD}process.stdout.write('checking... ');\nh.reproduced('x');\n`);
  assert.equal(readProof(r.output, TOKEN), 'reproduced');
});

test('without any token the helper is a dry run: it says what it would report and prints no proof', () => {
  for (const token of [null, '']) {
    for (const [fn, outcome] of [['reproduced', 'reproduced'], ['notReproduced', 'not-reproduced']]) {
      const r = runScript(`${LOAD}h.${fn}('x');\n`, token);
      assert.equal(r.status, 0, r.stderr);
      assert.ok(r.stdout.includes(`this test would report "${outcome}"`), r.stdout);
      assert.doesNotMatch(r.stdout, /VSG-PROOF [0-9a-f]/);
      for (const used of [TOKEN, OTHER]) assert.equal(readProof(r.output, used), 'did-not-run');
    }
  }
});

test('with a broken token the helper throws and prints no proof', () => {
  for (const token of ['abc', 'Z'.repeat(32), `${TOKEN}0`]) {
    for (const fn of ['reproduced', 'notReproduced']) {
      const r = runScript(`${LOAD}h.${fn}('x');\n`, token);
      assert.notEqual(r.status, 0);
      assert.match(r.stderr, /must be run by vsg report/);
      assert.equal(r.stdout, '');
    }
  }
});

test('a second report in one process throws', () => {
  for (const second of ['reproduced', 'notReproduced']) {
    const r = runScript(`${LOAD}h.reproduced();\nh.${second}();\n`);
    assert.notEqual(r.status, 0);
    assert.match(r.stderr, /already reported/);
    assert.equal(r.stdout, `\n${yes()}\n`);
  }
});

test('scripts that do not report properly did not run, and two outcomes at once decide nothing', () => {
  const sources = {
    'syntax error': `console.log('${yes()}');\nconst = ;\n`,
    'longer line': `console.log('expected: ${yes()} (not printed)');\n`,
    'both outcomes': `console.log('${yes()}');\nconsole.error('${no()}');\n`,
    'wrong token': `console.log('${yes(OTHER)}');\n`,
    'missing import': "import 'no-such-package';\n",
  };
  for (const [name, source] of Object.entries(sources)) assert.equal(readProof(runScript(source).output, TOKEN), name === 'both outcomes' ? 'inconclusive' : 'did-not-run', name);
});
