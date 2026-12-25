// The copyable check in docs/examples/check-template/ must keep working, and docs/writing-a-check.md must show the same files.
// The template is copied into a throwaway copy of this repository, exactly as the tutorial tells a contributor to do.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { discoverChecks } from '../src/core/checks.mjs';

const root = fileURLToPath(new URL('..', import.meta.url));
const template = path.join(root, 'docs', 'examples', 'check-template');
const ID = 'cookie-httponly';

test('the check template is not loaded as a real check', async () => {
  assert.ok(!(await discoverChecks()).some((c) => c.id === ID));
});

test('the check template passes its fixtures and tests once copied into place', () => {
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'vsg-template-'));
  try {
    for (const item of ['package.json', 'src', 'node_modules/@babel', 'test/helpers/check-fixtures.mjs', 'test/check-fixtures.test.mjs']) {
      fs.cpSync(path.join(root, item), path.join(work, item), { recursive: true });
    }
    for (const dir of ['docs', 'src', 'test']) fs.cpSync(path.join(template, dir), path.join(work, dir), { recursive: true });
    const env = { ...process.env };
    delete env.NODE_TEST_CONTEXT; // otherwise the inner run reports to this one instead of printing its own result
    const run = spawnSync(process.execPath, ['--test', '--test-reporter=tap', 'test/check-fixtures.test.mjs', `test/${ID}.test.mjs`], { cwd: work, env, encoding: 'utf8' });
    assert.equal(run.status, 0, `${run.stdout}\n${run.stderr}`);
    assert.match(run.stdout, new RegExp(`checks/${ID}`), 'the template fixtures ran');
    assert.match(run.stdout, /^# fail 0$/m);
  } finally {
    fs.rmSync(work, { recursive: true, force: true });
  }
});

test('the tutorial shows the template files as they are', () => {
  const text = (file) => fs.readFileSync(file, 'utf8').replace(/\r\n/g, '\n');
  const tutorial = text(path.join(root, 'docs', 'writing-a-check.md'));
  const shown = [...tutorial.matchAll(/^File `([^`]+)`:\n\n(`{3,4})[a-z]*\n([\s\S]*?)^\2$/gm)];
  assert.ok(shown.length >= 12, `only ${shown.length} files are shown`);
  for (const [, file, , body] of shown) assert.equal(body, text(path.join(template, file)), `${file} differs from the template`);
});
