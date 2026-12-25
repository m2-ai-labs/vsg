// The README shows real output of the sample app. This runs that command and holds the two together.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { rm, tmp } from './helpers/index.mjs';

const root = fileURLToPath(new URL('..', import.meta.url));
const squash = (s) => s.replace(/\s+/g, ' ').trim();

test('the output quoted under "What you see" in the README is what the sample app gives', () => {
  const readme = fs.readFileSync(path.join(root, 'README.md'), 'utf8').replace(/\r\n/g, '\n');
  const part = readme.slice(readme.indexOf('## What you see'), readme.indexOf('## Three levels'));
  const [terminal, finding] = [...part.matchAll(/^```\n([^]*?)^```$/gm)].map((m) => m[1].split('\n'));
  const command = terminal.find((l) => l.startsWith('$ '));
  assert.equal(command, '$ node bin/vsg.mjs scan examples/sample-saas/vulnerable --offline');
  const out = tmp('vsg-readme-');
  try {
    const run = spawnSync(process.execPath, ['bin/vsg.mjs', 'scan', 'examples/sample-saas/vulnerable', '--offline', '--out', path.join(out, 'o')],
      { cwd: root, encoding: 'utf8', env: { ...process.env, VSG_EXTENDED: '0' } });
    assert.equal(run.status, 1, run.stderr);
    const printed = squash(run.stdout);
    for (const line of terminal) {
      if (!line.trim() || line.trim() === '...' || line === command) continue;
      assert.ok(printed.includes(squash(line)), `not printed: ${line}`);
    }
    const title = /^\d+\. \*\*\w+\*\*: (.*) \(VSG-[0-9a-f]{8}\)$/.exec(finding[0])?.[1];
    assert.ok(title, finding[0]);
    assert.ok(fs.readFileSync(path.join(out, 'o', 'report.md'), 'utf8').includes(title), title);
  } finally { rm(out); }
});
