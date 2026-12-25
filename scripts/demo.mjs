#!/usr/bin/env node
// Shows a Quick check and a retest on the sample app. It copies the deliberately insecure sample to a temporary folder, checks it,
// replaces the files with the repaired version (as if you had fixed them) and checks again with --compare.
// Usage: node scripts/demo.mjs
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));
const sample = path.join(root, 'examples', 'sample-saas');
const work = fs.mkdtempSync(path.join(os.tmpdir(), 'vsg-demo-'));
const app = path.join(work, 'app');
const vsg = (args) => spawnSync(process.execPath, [path.join(root, 'bin', 'vsg.mjs'), ...args], { stdio: 'inherit', env: { ...process.env, VSG_EXTENDED: '' } }).status;
try {
  fs.cpSync(path.join(sample, 'vulnerable'), app, { recursive: true });
  console.log('--- First check: the sample app as an AI tool might have written it ---\n');
  // --offline keeps the demo the same every time: without it VSG also looks up the sample's packages in the public OSV database.
  vsg(['scan', app, '--offline', '--out', path.join(work, 'before')]);
  fs.rmSync(app, { recursive: true, force: true });
  fs.cpSync(path.join(sample, 'fixed'), app, { recursive: true });
  console.log('\n--- Second check: the same folder after the fixes, compared with the first run ---\n');
  const status = vsg(['scan', app, '--offline', '--out', path.join(work, 'after'), '--compare', path.join(work, 'before')]);
  process.exitCode = status === 0 ? 0 : 1;
} finally {
  fs.rmSync(work, { recursive: true, force: true });
}
