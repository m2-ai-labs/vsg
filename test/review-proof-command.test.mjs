// `vsg proof`, the loud failure of a proof test that is started by hand, and what a review leaves behind in the project: nothing.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, test } from 'node:test';
import { withProofs, takeOver } from '../src/agent/proof-store.mjs';
import { main } from '../src/cli/index.mjs';
import { howStarted } from '../src/core/paths.mjs';
import { proofCommand } from '../src/core/report.mjs';
import { BASE_FILES, bin, INVOICE, INVOICE_FILE, INVOICES_TABLE, SQL_FILE, readJson, write } from './helpers/review.mjs';
import { standInAssistant } from './helpers/stand-in-assistant.mjs';

const work = fs.mkdtempSync(path.join(os.tmpdir(), 'vsg-proof-command-'));
const homeBefore = process.env.VSG_HOME;
process.env.VSG_HOME = path.join(work, 'home');
after(() => {
  if (homeBefore === undefined) delete process.env.VSG_HOME; else process.env.VSG_HOME = homeBefore;
  fs.rmSync(work, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
});

const PROOF = `import { createRequire } from 'node:module';
const helper = process.env.VSG_PROOF_HELPER;
if (!helper) { console.error('This is a proof test of VSG. Run it with: vsg proof'); process.exit(1); }
const { reproduced, notReproduced, inconclusive } = createRequire(import.meta.url)(helper);
const { GET } = await import('../../app/api/invoices/[id]/route.js');
const ask = (session) => GET({ params: { id: 'inv-1' } }, session);
if ((await ask({ userId: 'a', orgId: 'org-a' })).status !== 200) inconclusive('control failed: the owner gets nothing');
else if ((await ask({ userId: 'b', orgId: 'org-b' })).status === 200) reproduced('org-b read an invoice of org-a'); else notReproduced('refused');
`;
const FLAW = { item: INVOICE, weakness: 'missing-ownership-check', lines: [`${INVOICE_FILE}:3-8`], title: 'Invoice is returned to anyone signed in', severity: 'critical' };

/** A folder with the program `vsg` in it, for both shells. */
const shims = path.join(work, 'path with space');
fs.mkdirSync(shims, { recursive: true });
fs.writeFileSync(path.join(shims, 'vsg.cmd'), `@"${process.execPath}" "${bin}" %*\r\n`);
fs.writeFileSync(path.join(shims, 'vsg'), `#!/bin/sh\nexec "${process.execPath.replaceAll('\\', '/')}" "${bin.replaceAll('\\', '/')}" "$@"\n`);
fs.chmodSync(path.join(shims, 'vsg'), 0o755);
const env = { ...process.env, npm_command: 'test', VSG_HOME: path.join(work, 'home') };
const pathName = Object.keys(env).find((k) => k.toLowerCase() === 'path') ?? 'PATH';
const windows = process.platform === 'win32';
// on Windows "bash" alone may start the one of the Linux subsystem, which sees none of these folders
const gitBash = ['C:/Program Files/Git/bin/bash.exe', 'C:/Program Files/Git/usr/bin/bash.exe'].find((f) => fs.existsSync(f));
const SHELLS = [
  ...(windows ? [{ name: 'PowerShell', run: (line, cwd) => spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', line], { cwd, encoding: 'utf8', env: { ...env, [pathName]: `${shims};${env[pathName]}` } }) }] : []),
  ...(!windows || gitBash ? [{ name: 'bash', run: (line, cwd) => spawnSync(windows ? gitBash : 'bash', ['-c', line], { cwd, encoding: 'utf8', env: { ...env, [pathName]: `${shims}${path.delimiter}${env[pathName]}` } }) }] : []),
];

async function reviewed(name, out) {
  const repo = path.join(work, name);
  for (const [file, text] of Object.entries(BASE_FILES)) write(repo, file, text);
  const assistant = standInAssistant(path.join(work, `bin-${name}`), ['claude'], { test: PROOF, findings: [FLAW] });
  const lines = [];
  const err = [];
  const code = await main(['review', repo, '--offline', ...(out ? ['--out', out] : [])], { env: assistant.env, cwd: work, stdout: (l) => lines.push(l), stderr: (l) => err.push(l) });
  return { repo, out: out ?? path.join(repo, '.vsg'), code, printed: lines.join('\n'), err: err.join('\n') };
}
const repair = (repo) => { const file = path.join(repo, INVOICE_FILE); fs.writeFileSync(file, fs.readFileSync(file, 'utf8').replace('if (!invoice)', 'if (!invoice || invoice.orgId !== session.orgId)')); };

test('the command printed in a report shows the flaw, and no longer after the repair, pasted into each shell', async () => {
  for (const [name, out] of [['usual place', null], ['other place', path.join(work, 'my results')]]) {
    const a = await reviewed(name, out);
    assert.equal(a.code, 1, a.printed + a.err);
    const line = /and run `(vsg proof[^`]*)`/.exec(fs.readFileSync(path.join(a.out, 'report.md'), 'utf8'))?.[1];
    assert.ok(line, 'report.md prints a command');
    const one = /See it yourself, in the project folder: `(vsg proof VSG-[^`]+)`/.exec(fs.readFileSync(path.join(a.out, 'report-details.md'), 'utf8'))?.[1];
    assert.ok(one, 'report-details.md prints one for each problem');
    assert.ok(a.printed.split('\n').some((l) => l.endsWith(`: ${line}`)), 'the terminal prints the same line');
    assert.ok(SHELLS.length);
    for (const shell of SHELLS) for (const said of [line, one]) {
      const r = shell.run(said, a.repo);
      assert.equal(r.status, 1, `${shell.name}: ${r.stdout}${r.stderr}`);
      assert.match(r.stdout, /The flaw shows\. The test says: org-b read an invoice of org-a/, shell.name);
    }
    // started from a copy of the repository, nothing called "vsg" is needed
    const again = spawnSync(process.execPath, [bin, 'report', a.repo, '--out', a.out], { encoding: 'utf8', env });
    const direct = /and run `(node [^`]*bin\/vsg\.mjs'? proof[^`]*)`/.exec(fs.readFileSync(path.join(a.out, 'report.md'), 'utf8'))?.[1];
    assert.ok(direct, again.stderr);
    for (const shell of SHELLS) assert.match(shell.run(direct, a.repo).stdout, /The flaw shows/, `${shell.name}: ${direct}`);
    repair(a.repo);
    for (const shell of SHELLS) {
      const r = shell.run(line, a.repo);
      assert.equal(r.status, 0, `${shell.name}: ${r.stdout}${r.stderr}`);
      assert.match(r.stdout, /The flaw did not show in this run/, shell.name);
    }
    assert.ok(!fs.existsSync(path.join(a.repo, 'test')) && !fs.existsSync(path.join(a.repo, 'vsg-proofs')), 'the project holds none of it');
  }
});

test('a proof test started by hand fails with one line, and an id that is not there is named', async () => {
  const a = await reviewed('by hand');
  const kept = [];
  const walk = (dir) => { for (const e of fs.readdirSync(dir, { withFileTypes: true })) if (e.isDirectory()) walk(path.join(dir, e.name)); else kept.push(path.join(dir, e.name)); };
  walk(path.join(a.out, 'proofs'));
  assert.equal(kept.length, 1);
  assert.match(kept[0], /\.test\.mjs\.kept$/, 'the project\'s own test runner does not pick it up');
  const byHand = path.join(a.repo, 'by-hand.test.mjs');
  fs.copyFileSync(kept[0], byHand);
  const without = { ...env };
  delete without.VSG_PROOF_HELPER;
  const r = spawnSync(process.execPath, [byHand], { encoding: 'utf8', env: without });
  assert.equal(r.status, 1);
  assert.equal(r.stderr.trim(), 'This is a proof test of VSG. Run it with: vsg proof');
  const said = [];
  const io = { env, cwd: a.repo, stdout: (l) => said.push(l), stderr: (l) => said.push(l) };
  assert.equal(await main(['proof', 'VSG-00000000'], io), 3);
  assert.match(said.join('\n'), /no problem with the id VSG-00000000/);
  assert.equal(await main(['proof', '--json', 'F101'], io), 1, 'the reviewer\'s own number works too');
  assert.equal(JSON.parse(said.at(-1)).proofs[0].state, 'reproduced');
});

test('a problem that holds the release back and has no test says why, and how to see it by hand', async () => {
  const repo = path.join(work, 'no test');
  for (const [file, text] of Object.entries(BASE_FILES)) write(repo, file, text);
  const RULE = { item: INVOICES_TABLE, weakness: 'insecure-database-policy', lines: [`${SQL_FILE}:1-6`], title: 'Everybody reads every invoice', noTest: true };
  const assistant = standInAssistant(path.join(work, 'bin-no-test'), ['claude'], { findings: [RULE], holds: { all: { confirm: 'As a second signed-in user, run: select * from invoices. The hole is there when rows of somebody else come back. A safe answer is no rows.' } } });
  const lines = [];
  const io = { env: assistant.env, cwd: repo, stdout: (l) => lines.push(l), stderr: () => {} };
  assert.equal(await main(['review', repo, '--offline'], io), 1, lines.join('\n'));
  const said = /Not yet shown on your app: It is a rule inside the database, and this project has no database that a test could start\. See it by hand: As a second signed-in user, run: select \* from invoices\./;
  assert.match(fs.readFileSync(path.join(repo, '.vsg', 'report.md'), 'utf8'), said);
  assert.match(fs.readFileSync(path.join(repo, '.vsg', 'report-details.md'), 'utf8'), said);
  const { id } = readJson(path.join(repo, '.vsg', 'findings.json')).findings.find((f) => f.check === 'agent-review');
  for (const args of [['proof'], ['proof', id]]) {
    lines.length = 0;
    assert.equal(await main(args, io), 2);
    const flat = lines.join(' ').replace(/\s+/g, ' ');
    assert.match(flat, /There is no test\. It is a rule inside the database/);
    assert.match(flat, /See it by hand: As a second signed-in user, run: select \* from invoices\./);
  }
  lines.length = 0;
  await main(['proof', '--json'], io);
  assert.match(JSON.parse(lines.join('\n')).proofs[0].byHand, /A safe answer is no rows/);
});

test('a review takes out of the project what it wrote there, and nothing else', async () => {
  const repo = path.join(work, 'leftovers');
  const out = path.join(repo, '.vsg');
  write(repo, 'tests/vsg-proofs/mine.txt', 'kept by the owner');
  write(repo, 'tests/own.test.js', 'x');
  await withProofs({ repo, out, folder: 'tests/vsg-proofs' }, async () => {
    write(repo, 'tests/vsg-proofs/lead/a.test.mjs', 'one');
    write(repo, 'tests/vsg-proofs/lead/deep/data.json', '{}');
  });
  const left = (dir) => fs.readdirSync(path.join(repo, dir)).sort();
  assert.deepEqual([left('tests'), left('tests/vsg-proofs')], [['own.test.js', 'vsg-proofs'], ['mine.txt']]);
  // the tests come back for a run, and a stopped run is put in order by the next one
  await assert.rejects(withProofs({ repo, out }, async () => { assert.ok(fs.existsSync(path.join(repo, 'tests/vsg-proofs/lead/a.test.mjs'))); throw new Error('stopped'); }), /stopped/);
  assert.deepEqual(left('tests/vsg-proofs'), ['mine.txt']);
  fs.mkdirSync(path.join(out, 'agent'), { recursive: true });
  fs.writeFileSync(path.join(out, 'agent', 'proof-record.json'), JSON.stringify({ folders: { 'tests/vsg-proofs': { before: ['tests/vsg-proofs/mine.txt'], made: [] } } }));
  write(repo, 'tests/vsg-proofs/second/crashed.test.mjs', 'left by a run that was killed');
  await withProofs({ repo, out }, async () => {});
  assert.deepEqual(left('tests/vsg-proofs'), ['mine.txt']);
  // a later run into another folder takes the tests over
  const later = path.join(work, 'later');
  takeOver(out, later);
  assert.ok(fs.existsSync(path.join(later, 'proofs/tests/vsg-proofs/lead/a.test.mjs.kept')));
});

test('an entry about the tests of the review itself is dropped, and one about the app beside it stays', async () => {
  const repo = path.join(work, 'own entries');
  for (const [file, text] of Object.entries(BASE_FILES)) write(repo, file, text);
  const assistant = standInAssistant(path.join(work, 'bin-own'), ['claude'], { test: PROOF, findings: [FLAW, { ...FLAW, severity: 'medium', title: 'Scratch test files are left behind in test/vsg-proofs', noTest: true }] });
  const err = [];
  await main(['review', repo, '--offline'], { env: assistant.env, cwd: work, stdout: () => {}, stderr: (l) => err.push(l) });
  const titles = readJson(path.join(repo, '.vsg', 'findings.json')).findings.filter((f) => f.check === 'agent-review').map((f) => f.title);
  assert.deepEqual(titles, [FLAW.title], err.join('\n'));
});

test('the printed command starts the VSG that made the result', () => {
  assert.equal(howStarted({ env: {}, entry: '/x/test.mjs' }), 'vsg');
  assert.match(howStarted({ env: { npm_command: 'exec' }, root: path.join(work, '_npx', 'ab', 'node_modules', '@m2-ai', 'vsg') }), /^npx -y @m2-ai\/vsg@\d/);
  assert.equal(howStarted({ env: { npm_command: 'exec' }, root: path.join(work, 'node_modules', '@m2-ai', 'vsg') }), 'npx vsg');
  const copy = path.join(work, 'my copy');
  assert.match(howStarted({ env: {}, entry: path.join(copy, 'bin', 'vsg.mjs'), root: copy }), /^node '.*my copy\/bin\/vsg\.mjs'$/);
});

test('the printed command names the output folder only when it is not the usual one', () => {
  assert.equal(proofCommand({}), 'vsg proof');
  assert.equal(proofCommand({ proofOut: 'D:\\my results' }, 'VSG-1a'), "vsg proof VSG-1a --out 'D:\\my results'");
});
