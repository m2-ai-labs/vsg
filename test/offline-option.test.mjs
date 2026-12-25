// --offline on a command that never uses the network is accepted and changes nothing.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { after, test } from 'node:test';
import { main } from '../src/cli/index.mjs';
import { rm, tmp } from './helpers/index.mjs';

const work = tmp('vsg-off-');
after(() => rm(work));

const run = async (args) => {
  const out = [];
  const err = [];
  const code = await main(args, { stdout: (l) => out.push(l), stderr: (l) => err.push(l), cwd: work, env: {} });
  return { code, out: out.join('\n'), err: err.join('\n') };
};

test('vsg report, cite and doctor accept --offline', async () => {
  fs.writeFileSync(path.join(work, 'package.json'), '{ "name": "app", "version": "1.0.0" }\n');
  await run(['deep', work, '--offline']);

  const report = await run(['report', work, '--offline']);
  const without = await run(['report', work]);
  assert.equal(report.code, without.code, report.err);
  assert.equal(report.out.split('\n')[0], without.out.split('\n')[0]);
  assert.doesNotMatch(report.err, /Unknown option/);

  const cited = await run(['cite', 'package.json:1', '--offline', '--quiet']);
  assert.equal(cited.code, 0, cited.err);
  assert.equal(cited.out, (await run(['cite', 'package.json:1', '--quiet'])).out);

  for (const name of ['report', 'cite', 'doctor']) assert.match((await run([name, '--help'])).out, /--offline\s+Accepted and changes nothing/, name);
});

test('a command that does use the network does not pretend: it rejects --offline as before', async () => {
  for (const args of [['setup'], ['url', 'http://127.0.0.1:1'], ['verify', 'http://127.0.0.1:1']]) {
    const r = await run([...args, '--offline']);
    assert.equal(r.code, 3, args.join(' '));
    assert.match(r.err, /Unknown option "--offline"/);
  }
});
