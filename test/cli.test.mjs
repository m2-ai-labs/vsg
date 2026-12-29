import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const bin = fileURLToPath(new URL('../bin/vsg.mjs', import.meta.url));
const run = (...args) => spawnSync(process.execPath, [bin, ...args], { encoding: 'utf8' });

test('--help lists the nine commands and exits 0', () => {
  const result = run('--help');
  assert.equal(result.status, 0);
  for (const name of ['setup', 'doctor', 'scan', 'deep', 'cite', 'url', 'release', 'report', 'portfolio']) {
    assert.match(result.stdout, new RegExp(`^  ${name}\\b`, 'm'));
  }
});

test('help lists exactly thirteen commands and no record command', () => {
  const lines = run('--help').stdout.split(/\r?\n/).filter((l) => /^  [a-z]+  /.test(l));
  assert.equal(lines.length, 13);
  assert.equal(run('record').status, 3);
});

test('--version prints the package version and exits 0', () => {
  const pkg = JSON.parse(readFileSync(fileURLToPath(new URL('../package.json', import.meta.url)), 'utf8'));
  assert.match(pkg.version, /^\d+\.\d+\.\d+(-[0-9A-Za-z.]+)?$/);
  const result = run('--version');
  assert.equal(result.status, 0);
  assert.equal(result.stdout.trim(), `vsg ${pkg.version}`);
  assert.equal(run('-v').stdout.trim(), `vsg ${pkg.version}`);
});

test('unknown command exits 3', () => {
  assert.equal(run('nope').status, 3);
});
