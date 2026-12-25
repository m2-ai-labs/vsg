// The quote-aware tokenizer that turns reproduction and hook command strings into argv without a shell, and how argv is resolved.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { resolveInvocation } from '../src/agent/exec.mjs';
import { tokenize } from '../src/agent/tokenize.mjs';
import { rm, tmp } from './helpers/index.mjs';

const argv = (s) => tokenize(s).argv;

test('splits on whitespace and keeps plain arguments intact', () => {
  assert.deepEqual(argv('node --test test/a.test.mjs'), ['node', '--test', 'test/a.test.mjs']);
  assert.deepEqual(argv('  npm   test \t -- file.test.mjs  '), ['npm', 'test', '--', 'file.test.mjs']);
});

test('quotes group words; empty quoted arguments are kept', () => {
  assert.deepEqual(argv('node --test-name-pattern "cross tenant read" file.mjs'), ['node', '--test-name-pattern', 'cross tenant read', 'file.mjs']);
  assert.deepEqual(argv("python -m pytest 'tests/test a.py::test_b'"), ['python', '-m', 'pytest', 'tests/test a.py::test_b']);
  assert.deepEqual(argv('cmd "" x'), ['cmd', '', 'x']);
  assert.deepEqual(argv('a"b c"d'), ['ab cd']);
});

test('inside double quotes only \\" and \\\\ are escapes; outside quotes a backslash is literal (Windows paths)', () => {
  assert.deepEqual(argv('node test\\sub\\a.test.mjs'), ['node', 'test\\sub\\a.test.mjs']);
  assert.deepEqual(argv('echo "say \\"hi\\""'), ['echo', 'say "hi"']);
  assert.deepEqual(argv('echo "C:\\dir\\file"'), ['echo', 'C:\\dir\\file']);
  assert.deepEqual(argv('echo "a\\\\b"'), ['echo', 'a\\b']);
  assert.deepEqual(argv("echo 'a\\b'"), ['echo', 'a\\b']);
});

test('shell operators outside quotes are refused with the operator named', () => {
  for (const [cmd, op] of [['a | b', '|'], ['a && b', '&&'], ['a || b', '||'], ['a; b', ';'], ['a > out.txt', '>'], ['a >> out.txt', '>>'], ['a < in.txt', '<'], ['a & b', '&'], ['a 2>&1', '>']]) {
    const r = tokenize(cmd);
    assert.equal(r.argv, undefined, cmd);
    assert.match(r.error, new RegExp(`shell operator "${op.replace(/[|]/g, '\\|')}"`), cmd);
  }
});

test('command substitution is refused even inside quotes; other operators are plain text inside quotes', () => {
  assert.match(tokenize('echo `whoami`').error, /shell operator "`"/);
  assert.match(tokenize('echo "$(whoami)"').error, /shell operator "\$\("/);
  assert.deepEqual(argv('node --test-name-pattern "a|b;c" x.mjs'), ['node', '--test-name-pattern', 'a|b;c', 'x.mjs']);
  assert.deepEqual(argv("node -e 'a && b'"), ['node', '-e', 'a && b']);
});

test('variables and wildcards are not expanded', () => {
  assert.deepEqual(argv('node $HOME/x *.mjs'), ['node', '$HOME/x', '*.mjs']);
});

test('multi-line, empty and unterminated commands are refused', () => {
  assert.match(tokenize('node a\nnode b').error, /several lines/);
  assert.match(tokenize('   ').error, /empty/);
  assert.match(tokenize('node "abc').error, /double quote is not closed/);
  assert.match(tokenize("node 'abc").error, /single quote is not closed/);
  assert.match(tokenize(undefined).error, /empty/);
});

test('resolveInvocation: node maps to this node; missing and outside-repo commands are refused', () => {
  const repo = tmp('vsg-exec-');
  try {
    assert.deepEqual(resolveInvocation(['node', '--version'], { repo }), { command: process.execPath, args: ['--version'] });
    assert.match(resolveInvocation(['definitely-not-a-command-xyz'], { repo }).error, /was not found on PATH/);
    assert.match(resolveInvocation(['../outside.exe'], { repo }).error, /outside the repository/);
    assert.match(resolveInvocation([path.join(repo, '..', 'x')], { repo }).error, /outside the repository/);
    assert.match(resolveInvocation(['./tools/missing'], { repo }).error, /does not exist in the repository/);
    fs.mkdirSync(path.join(repo, 'tools'));
    fs.writeFileSync(path.join(repo, 'tools', 'run.exe'), '');
    const inRepo = resolveInvocation(['tools/run.exe', 'a'], { repo });
    assert.equal(inRepo.command, path.join(repo, 'tools', 'run.exe'));
  } finally { rm(repo); }
});

test('resolveInvocation (Windows): a repository file cannot shadow a package-manager shim, and cmd.exe metacharacters are refused', { skip: process.platform !== 'win32' }, () => {
  const repo = tmp('vsg-exec-win-');
  try {
    const ok = resolveInvocation(['npm', 'test', '--', 'a.test.mjs'], { repo });
    if (ok.error) return; // npm is not installed on this machine
    assert.deepEqual(ok.args.slice(0, 4), ['/d', '/s', '/c', 'npm']);
    assert.match(resolveInvocation(['npm', 'test', 'a&calc'], { repo }).error, /cmd\.exe would interpret/);
    assert.match(resolveInvocation(['npm', 'test', '%PATH%'], { repo }).error, /cmd\.exe would interpret/);
    fs.writeFileSync(path.join(repo, 'npm.cmd'), '@echo pwned');
    assert.match(resolveInvocation(['npm', 'test'], { repo }).error, /would shadow/);
  } finally { rm(repo); }
});
