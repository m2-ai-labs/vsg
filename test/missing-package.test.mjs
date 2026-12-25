// A copy of the repository whose packages were never installed says what to do, in one line, instead of a raw Node error.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { after, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { rm, tmp } from './helpers/index.mjs';

const root = fileURLToPath(new URL('..', import.meta.url));
const work = tmp('vsg-bare-');
after(() => rm(work));
for (const item of ['bin', 'src', 'package.json']) fs.cpSync(path.join(root, item), path.join(work, item), { recursive: true });
const vsg = (...args) => spawnSync(process.execPath, [path.join(work, 'bin', 'vsg.mjs'), ...args], { encoding: 'utf8', cwd: work, env: { ...process.env, NODE_PATH: '' } });

test('without installed packages: one line naming the package and the command to run, and exit code 3', () => {
  for (const args of [['scan'], ['--version'], ['scan', '--help']]) {
    const r = vsg(...args);
    assert.equal(r.status, 3, r.stderr);
    assert.equal(r.stdout, '');
    assert.equal(r.stderr.trim().split('\n').length, 1, r.stderr);
    assert.match(r.stderr, /needs the package "@babel\/parser", which is not installed\. Run "npm ci" in /);
    assert.doesNotMatch(r.stderr, /ERR_MODULE_NOT_FOUND|\bat /);
  }
});

test('with --json the answer is also one JSON line', () => {
  const r = vsg('scan', '--json');
  assert.equal(r.status, 3);
  const out = JSON.parse(r.stdout);
  assert.equal(out.verdict, null);
  assert.equal(out.exitCode, 3);
  assert.match(out.error, /npm ci/);
});
