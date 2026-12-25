// Citation tokens (docs/review-contract.md section 2) and the vsg cite command.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { checkCitation, makeCitation, parseCitation } from '../src/agent/cite.mjs';
import { rm, tmp } from './helpers/index.mjs';

const bin = fileURLToPath(new URL('../bin/vsg.mjs', import.meta.url));
const HASH = 'a'.repeat(20);
const CHANGED = 'the cited lines changed since the citation was made';
const BODY = 'one\ntwo\nthree\nfour\nfive\n';

let work;
before(() => { work = tmp('vsg-cite-'); });
after(() => rm(work));

let counter = 0;
function project(files = {}) {
  const dir = path.join(work, `p${counter++}`);
  fs.mkdirSync(dir);
  for (const [rel, body] of Object.entries(files)) write(dir, rel, body);
  return dir;
}
function write(dir, rel, body) {
  fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
  fs.writeFileSync(path.join(dir, rel), body);
}
const vsg = (args, cwd) => spawnSync(process.execPath, [bin, ...args], { encoding: 'utf8', cwd });

test('a citation round-trips and uses the hash from the contract', () => {
  const dir = project({ 'src/a.ts': BODY });
  const c = makeCitation(dir, 'src/a.ts', 2, 3);
  const hash = crypto.createHash('sha256').update('src/a.ts\0two\nthree').digest('hex').slice(0, 20);
  assert.equal(c.token, `cite1:2-3:${hash}:src/a.ts`);
  assert.deepEqual(c.lines, ['two', 'three']);
  assert.deepEqual([c.file, c.start, c.end], ['src/a.ts', 2, 3]);
  assert.deepEqual(parseCitation(c.token), { file: 'src/a.ts', start: 2, end: 3, hash });
  assert.deepEqual(checkCitation(dir, c.token), { ok: true, file: 'src/a.ts', start: 2, end: 3 });
  const one = makeCitation(dir, 'src/a.ts', 5);
  assert.deepEqual([one.start, one.end, one.lines], [5, 5, ['five']]);
});

test('CRLF, CR and LF checkouts give the same token, with or without a final newline', () => {
  const lf = makeCitation(project({ 'a.txt': BODY }), 'a.txt', 2, 5).token;
  for (const body of [BODY.replaceAll('\n', '\r\n'), BODY.replaceAll('\n', '\r'), BODY.slice(0, -1)]) {
    const dir = project({ 'a.txt': body });
    assert.equal(makeCitation(dir, 'a.txt', 2, 5).token, lf);
    assert.equal(checkCitation(dir, lf).ok, true);
  }
});

test('non-ASCII text is hashed as its UTF-8 bytes, and different invalid bytes do not collide', () => {
  const dir = project({ 'a.txt': 'café ☕\n' });
  const c = makeCitation(dir, 'a.txt', 1);
  assert.deepEqual(c.lines, ['café ☕']);
  assert.ok(c.token.includes(crypto.createHash('sha256').update('a.txt\0café ☕').digest('hex').slice(0, 20)));
  write(dir, 'b.bin', Buffer.from([0x80, 0x0a]));
  const b = makeCitation(dir, 'b.bin', 1).token;
  write(dir, 'b.bin', Buffer.from([0x81, 0x0a]));
  assert.equal(checkCitation(dir, b).reason, CHANGED);
});

test('a one-character change or a line inserted above invalidates the token', () => {
  const dir = project({ 'a.txt': BODY });
  const { token } = makeCitation(dir, 'a.txt', 2, 3);
  write(dir, 'a.txt', BODY.replace('three', 'thrEe'));
  assert.deepEqual(checkCitation(dir, token), { ok: false, reason: CHANGED });
  write(dir, 'a.txt', `zero\n${BODY}`);
  assert.deepEqual(checkCitation(dir, token), { ok: false, reason: CHANGED });
  write(dir, 'a.txt', BODY.replace('five', 'FIVE'));
  assert.equal(checkCitation(dir, token).ok, true, 'changes outside the range do not matter');
  write(dir, 'a.txt', 'one\n');
  assert.match(checkCitation(dir, token).reason, /past the end/);
  fs.rmSync(path.join(dir, 'a.txt'));
  assert.match(checkCitation(dir, token).reason, /does not exist/);
});

test('parseCitation refuses anything malformed', () => {
  const bad = [
    undefined, null, 7, '', 'cite1:', `cite2:1-2:${HASH}:a`, `cite1:a-2:${HASH}:a`, `cite1:1-b:${HASH}:a`, `cite1:1:${HASH}:a`,
    `cite1:0-2:${HASH}:a`, `cite1:3-2:${HASH}:a`, `cite1:1-201:${HASH}:a`, `cite1:1-99999999999999999999:${HASH}:a`,
    `cite1:1-2:${'a'.repeat(19)}:a`, `cite1:1-2:${'a'.repeat(21)}:a`, `cite1:1-2:${'A'.repeat(20)}:a`, `cite1:1-2:${HASH}:`,
    `cite1:1-2:${HASH}:/etc/passwd`, `cite1:1-2:${HASH}:C:/x.txt`, `cite1:1-2:${HASH}:../x`, `cite1:1-2:${HASH}:a/../b`,
    `cite1:1-2:${HASH}:..`, `cite1:1-2:${HASH}:a\\b`, `cite1:1-2:${HASH}:a\0b`, `cite1:1-2:${HASH}:a\nb`, `cite1:1-2:${HASH}:${'a'.repeat(501)}`,
  ];
  for (const token of bad) assert.equal(parseCitation(token), null, JSON.stringify(token));
  const dir = project();
  assert.deepEqual(checkCitation(dir, 'nonsense'), { ok: false, reason: 'the citation token is malformed' });
  for (const file of ['a:b:c', 'x/(group)/[id]/my file..v2.ts', 'a'.repeat(500)]) assert.equal(parseCitation(`cite1:1-200:${HASH}:${file}`).file, file);
});

test('files outside the project are refused', () => {
  const dir = project({ 'a.txt': BODY });
  fs.writeFileSync(path.join(work, 'outside.txt'), BODY);
  assert.throws(() => makeCitation(dir, '../outside.txt', 1), /is outside the project/);
  assert.throws(() => makeCitation(dir, 'sub/../../outside.txt', 1), /is outside the project/);
  assert.throws(() => makeCitation(dir, path.join(work, 'outside.txt'), 1), /is outside the project/);
  assert.equal(makeCitation(dir, path.join(dir, 'a.txt'), 1).file, 'a.txt', 'an absolute path inside the project is made relative');
  assert.equal(checkCitation(dir, `cite1:1-1:${HASH}:../outside.txt`).ok, false);
  assert.equal(checkCitation(dir, `cite1:1-1:${HASH}:${path.join(work, 'outside.txt').split(path.sep).join('/')}`).ok, false);
});

test('a link that leads out of the project is refused', (t) => {
  const dir = project();
  const away = project({ 'secret.txt': BODY });
  try {
    fs.symlinkSync(away, path.join(dir, 'link'), process.platform === 'win32' ? 'junction' : 'dir');
  } catch (e) {
    t.skip(`this system refuses to create links (${e.code})`);
    return;
  }
  assert.throws(() => makeCitation(dir, 'link/secret.txt', 1), /resolves through a link to outside the project/);
  const hash = crypto.createHash('sha256').update('link/secret.txt\0one').digest('hex').slice(0, 20);
  const r = checkCitation(dir, `cite1:1-1:${hash}:link/secret.txt`);
  assert.equal(r.ok, false);
  assert.match(r.reason, /outside the project/);
});

test('ranges, file kinds and sizes are limited', () => {
  const dir = project({ 'a.txt': 'x\n'.repeat(300), 'empty.txt': '', 'sub/b.txt': BODY });
  assert.equal(makeCitation(dir, 'a.txt', 1, 200).lines.length, 200);
  assert.throws(() => makeCitation(dir, 'a.txt', 1, 201), /at most 200 lines/);
  for (const [s, e] of [[0, 1], [2, 1], [-1, 1], [1.5, 2], [1, NaN], ['1', 2]]) assert.throws(() => makeCitation(dir, 'a.txt', s, e), /positive whole numbers/);
  assert.throws(() => makeCitation(dir, 'a.txt', 300, 301), /past the end of a\.txt \(300 lines\)/);
  assert.throws(() => makeCitation(dir, 'empty.txt', 1), /past the end/);
  assert.throws(() => makeCitation(dir, 'sub', 1), /not a regular file/);
  assert.throws(() => makeCitation(dir, 'nope.txt', 1), /does not exist/);
  assert.throws(() => makeCitation(dir, '', 1), /empty or not valid/);
  assert.throws(() => makeCitation(path.join(dir, 'gone'), 'a.txt', 1), /project folder does not exist/);
  fs.writeFileSync(path.join(dir, 'big.txt'), Buffer.alloc(8 * 1024 * 1024 + 1, 'x'));
  assert.throws(() => makeCitation(dir, 'big.txt', 1), /larger than 8 MiB/);
});

test('paths with spaces, parentheses and brackets work', () => {
  const rel = 'app/(dash board)/[id]/my page.tsx';
  const dir = project({ [rel]: BODY });
  const c = makeCitation(dir, rel, 1, 2);
  assert.equal(c.file, rel);
  assert.equal(checkCitation(dir, c.token).ok, true);
});

test('a file name is recorded with the spelling on disk', (t) => {
  const dir = project({ 'Src/Page.ts': BODY });
  if (!fs.existsSync(path.join(dir, 'src/page.ts'))) { t.skip('this file system is case-sensitive'); return; }
  assert.equal(makeCitation(dir, 'src/page.ts', 1).file, 'Src/Page.ts');
});

test('a colon in a file name', (t) => {
  const dir = project();
  if (process.platform === 'win32') {
    write(dir, 'a.txt', BODY);
    fs.writeFileSync(path.join(dir, 'a.txt:hidden'), BODY); // an NTFS data stream, not a file of its own
    assert.throws(() => makeCitation(dir, 'a.txt:hidden', 1), /not a regular file/);
    t.diagnostic('Windows file names cannot contain colons; the token and argument parsing are covered separately');
    return;
  }
  write(dir, 'a:b.txt', BODY);
  const c = makeCitation(dir, 'a:b.txt', 2);
  assert.equal(checkCitation(dir, c.token).ok, true);
  assert.equal(vsg(['cite', 'a:b.txt:2'], dir).stdout.trim(), c.token);
});

test('vsg cite prints the token on stdout and the numbered lines on stderr', () => {
  const rel = 'app/[id]/(x) page.ts';
  const dir = project({ [rel]: BODY });
  const r = vsg(['cite', `${rel}:2-3`], dir);
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.stdout, `${makeCitation(dir, rel, 2, 3).token}\n`);
  assert.match(r.stderr, /2 \| two\r?\n\s*3 \| three/);
  assert.doesNotMatch(r.stderr, /four|one/);
});

test('vsg cite takes several arguments and --repo', () => {
  const dir = project({ 'a.txt': BODY, 'b.txt': BODY });
  const r = vsg(['cite', 'b.txt:4', 'a.txt:1-2', '--repo', dir], work);
  assert.equal(r.status, 0, r.stderr);
  assert.deepEqual(r.stdout.trim().split('\n'), [makeCitation(dir, 'b.txt', 4).token, makeCitation(dir, 'a.txt', 1, 2).token]);
  const many = vsg(['cite', ...Array(12).fill('a.txt:1')], dir);
  assert.equal(many.stdout.trim().split('\n').length, 12);
});

test('vsg cite --json prints the contract object, or an array for several', () => {
  const dir = project({ 'a.txt': BODY });
  const one = vsg(['cite', 'a.txt:2-3', '--json'], dir);
  assert.equal(one.status, 0, one.stderr);
  assert.deepEqual(JSON.parse(one.stdout), makeCitation(dir, 'a.txt', 2, 3));
  assert.deepEqual(Object.keys(JSON.parse(one.stdout)), ['token', 'file', 'start', 'end', 'lines']);
  const two = vsg(['cite', 'a.txt:1', 'a.txt:2', '--json'], dir);
  assert.deepEqual(JSON.parse(two.stdout).map((c) => c.start), [1, 2]);
});

test('vsg cite reports bad input as a usage error with one line and no token', () => {
  const dir = project({ 'a.txt': BODY });
  for (const args of [[], ['a.txt'], ['a.txt:'], ['a.txt:x'], [':1'], ['a.txt:0'], ['a.txt:3-2'], ['a.txt:1-999'], ['a.txt:9'],
    ['nope.txt:1'], ['../a.txt:1'], ['a.txt:1', 'nope.txt:1'], ['a.txt:1', '--repo', path.join(dir, 'gone')]]) {
    const r = vsg(['cite', ...args], dir);
    assert.equal(r.status, 3, `${args.join(' ')}: ${r.stderr}`);
    assert.equal(r.stdout, '', args.join(' '));
    assert.equal(r.stderr.trim().split('\n').length, 1, r.stderr);
  }
  const help = vsg(['cite', '--help'], dir);
  assert.equal(help.status, 0);
  assert.match(help.stdout, /--repo <dir>/);
});

test('a token with other text after it is rejected with a message that says so', () => {
  const dir = tmp();
  try {
    fs.mkdirSync(path.join(dir, 'src'), { recursive: true });
    fs.writeFileSync(path.join(dir, 'src', 'b.ts'), 'one\ntwo\n');
    const c = makeCitation(dir, 'src/b.ts', 1, 2);
    const r = checkCitation(dir, `${c.token}\tsrc/b.ts:1-2`);
    assert.equal(r.ok, false);
    assert.match(r.reason, /other text after it/);
  } finally { rm(dir); }
});
