// Review regressions: real project-script ordering and artifact checks fail closed when output exists.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { discoverChecks } from '../src/core/checks.mjs';
import { runPipeline } from '../src/core/pipeline.mjs';
import { rm, tmp } from './helpers/index.mjs';
import { ALWAYS_SCAN } from './helpers/required.mjs';

// These tests cover the tool-backed checks, which are part of the extended profile (--extended).
process.env.VSG_EXTENDED = '1';

let work;
let n = 0;
before(() => { work = tmp('vsg-review-pipeline-'); });
after(() => rm(work));

const requiredIds = [...ALWAYS_SCAN, 'code', 'deps-vuln', 'secrets-tree', 'secrets-history', 'malware', 'licenses', 'agent-review'];
const baseChecks = () => requiredIds.map((id) => ({ id, title: id, modes: ['deep'], requiredIn: ['deep'], applies: () => true, run: async () => ({ status: 'ran', findings: [] }) }));
const run = (repo, extra) => {
  const replaced = new Set(extra.map((check) => check.id));
  return runPipeline({ mode: 'deep', repo, out: path.join(work, `out${n++}`), checks: [...baseChecks().filter((check) => !replaced.has(check.id)), ...extra] });
};

async function productionChecks() {
  const checks = await discoverChecks();
  const byId = (id) => checks.find((check) => check.id === id);
  const projectScripts = byId('project-scripts');
  const secretsBuild = byId('secrets-build');
  const malware = byId('malware');
  assert.ok(projectScripts && secretsBuild && malware, 'production checks are discoverable');
  assert.equal(projectScripts.phase, 1, 'project scripts are the build phase');
  assert.equal(secretsBuild.phase, 2, 'build secrets scan follows project scripts');
  assert.equal(malware.phase, 2, 'malware scan follows project scripts');
  assert.equal(secretsBuild.requiredIfApplied, true, 'build secrets scan is required when output exists');
  return { projectScripts, secretsBuild, malware };
}

const harmlessYara = (seen) => async (_ctx, input) => {
  seen.push(...input.files);
  return {
    status: 'ran', mode: 'stub', forge: { total: 0, compiled: 0, excluded: [], dropped: [], cached: false },
    matches: [], scanned: input.files.length, scanErrors: 0, durationMs: 0,
  };
};

test('real delayed build finishes before real secrets and malware checks see newly-created output', async () => {
  const repo = path.join(work, `repo${n++}`);
  fs.mkdirSync(path.join(repo, 'node_modules'), { recursive: true });
  fs.writeFileSync(path.join(repo, 'package.json'), JSON.stringify({ scripts: { build: 'node build.mjs' } }));
  fs.writeFileSync(path.join(repo, 'vsg.config.json'), JSON.stringify({ artifacts: ['dist'] }));
  fs.writeFileSync(path.join(repo, 'build.mjs'), `await new Promise((resolve) => setTimeout(resolve, 20));\n` +
    `import fs from 'node:fs';\nfs.mkdirSync('dist', { recursive: true });\nfs.writeFileSync('dist/delayed.js', 'console.log("harmless");\\n');\n`);

  const { projectScripts, secretsBuild, malware } = await productionChecks();
  const secretsSeen = [];
  const malwareSeen = [];
  const realSecretsRun = secretsBuild.run;
  const realMalwareRun = malware.run;
  let defenderSawOutput = false;
  const checks = [
    projectScripts,
    { ...secretsBuild, run: (ctx) => realSecretsRun({ ...ctx, runTool: async (name, args) => {
      assert.equal(name, 'betterleaks');
      secretsSeen.push(args);
      return { status: 'ran', exitCode: 0, stdout: '[]', stderr: '' };
    } }) },
    { ...malware, run: (ctx) => realMalwareRun({ ...ctx, runProcess: async (options) => {
      if (options.command === 'stub-defender') {
        assert.ok(fs.existsSync(path.join(repo, 'dist', 'delayed.js')));
        defenderSawOutput = true;
        return { status: 'ran', exitCode: 0, stdout: '', stderr: '' };
      }
      return ctx.runProcess(options);
    } }, { platform: 'win32', findDefender: () => 'stub-defender', runYara: harmlessYara(malwareSeen) }) },
  ];
  const result = await run(repo, checks);
  assert.equal(result.verdict, 'PASS');
  assert.deepEqual(result.coverage.filter((c) => ['project-scripts', 'secrets-build', 'malware'].includes(c.id)).map((c) => [c.id, c.status, c.required]), [
    ['malware', 'ran', true], ['project-scripts', 'ran', false], ['secrets-build', 'ran', true],
  ]);
  assert.ok(secretsSeen.some((args) => args.includes('dist')), 'secrets scanner received the newly-created build directory');
  assert.equal(defenderSawOutput, true, 'malware antivirus scanner ran after the build completed');
  assert.ok(malwareSeen.includes('dist/delayed.js'), 'malware scanner received the newly-created artifact');
});

test('real secrets-build applicability stays optional without output and fails closed once output exists', async () => {
  const { secretsBuild } = await productionChecks();
  const realRun = secretsBuild.run;
  const failing = { ...secretsBuild, run: (ctx) => realRun({ ...ctx, runTool: async () => ({ status: 'not_run', reason: 'scanner unavailable' }) }) };
  const repo = path.join(work, `repo${n++}`);
  fs.mkdirSync(repo, { recursive: true });
  fs.writeFileSync(path.join(repo, 'package.json'), JSON.stringify({ name: 'clean-app' })); // a folder with nothing recognizable is INCOMPLETE by itself

  const clean = await run(repo, [failing]);
  const cleanEntry = clean.coverage.find((c) => c.id === 'secrets-build');
  assert.deepEqual([cleanEntry.status, cleanEntry.required], ['not_applicable', false]);
  assert.equal(clean.verdict, 'PASS');

  fs.mkdirSync(path.join(repo, 'dist'));
  const incomplete = await run(repo, [failing]);
  const entry = incomplete.coverage.find((c) => c.id === 'secrets-build');
  assert.deepEqual([entry.status, entry.required, entry.reason], ['not_run', true, 'scanner unavailable']);
  assert.equal(incomplete.verdict, 'INCOMPLETE');
  assert.deepEqual(incomplete.coverage.filter((c) => c.required && c.status === 'not_run').map((c) => c.id), ['secrets-build'], 'the failed scanner is the only gap');
});
