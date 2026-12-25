// The help of vsg scan names exactly the checks a plain scan runs.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { after, test } from 'node:test';
import { main } from '../src/cli/index.mjs';
import { rm, tmp } from './helpers/index.mjs';

const work = tmp('vsg-help-');
after(() => rm(work));

const run = async (args) => {
  const lines = [];
  const code = await main(args, { stdout: (l) => lines.push(l), stderr: () => {}, cwd: work, env: {} });
  return { code, text: lines.join('\n') };
};

test('vsg scan --help lists every check a default scan runs, and no other', async () => {
  const repo = path.join(work, 'app');
  fs.mkdirSync(repo);
  fs.writeFileSync(path.join(repo, 'package.json'), '{ "name": "app", "version": "1.0.0" }\n');

  const help = await run(['scan', '--help']);
  assert.equal(help.code, 0);
  const listed = help.text.split('Quick checks (')[1].split('\nOptions:')[0].split('\n').map((l) => /^ {2}([a-z0-9-]+): /.exec(l)?.[1]).filter(Boolean);

  await run(['scan', repo, '--offline']);
  const coverage = JSON.parse(fs.readFileSync(path.join(repo, '.vsg', 'coverage.json'), 'utf8'));
  // "project..." rows are about what could be looked at, not checks
  const ran = coverage.checks.map((c) => c.id).filter((id) => !id.startsWith('project'));

  assert.deepEqual([...listed].sort(), ran.sort());
  assert.ok(listed.includes('install-posture'));
});
