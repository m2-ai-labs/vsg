// Tool-backed checks: a part that did not run is said so (degraded, never a quiet PASS), and --offline keeps the tools off the network.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { after, before, test } from 'node:test';
import agentSurface from '../src/checks/agent-surface/index.mjs';
import depChange from '../src/checks/dep-change/index.mjs';
import depsVuln from '../src/checks/deps-vuln/index.mjs';
import licenses from '../src/checks/licenses/index.mjs';
import liveJs from '../src/checks/live-js-secrets/index.mjs';
import * as malware from '../src/checks/malware/index.mjs';
import mobile from '../src/checks/mobile-config/index.mjs';
import projectScripts from '../src/checks/project-scripts/index.mjs';
import sbom from '../src/checks/sbom/index.mjs';
import { shouldValidate } from '../src/checks/secrets-tree/index.mjs';
import { isDegraded } from '../src/core/gate.mjs';
import { rm, tmp } from './helpers/index.mjs';

let work;
let n = 0;
before(() => { work = tmp('vsg-gaps-'); });
after(() => rm(work));

const folder = (files) => {
  const root = path.join(work, `p${n++}`);
  fs.mkdirSync(root);
  for (const [rel, data] of Object.entries(files)) { fs.mkdirSync(path.dirname(path.join(root, rel)), { recursive: true }); fs.writeFileSync(path.join(root, rel), data); }
  return root;
};
const never = async (what) => { throw new Error(`nothing may be started: ${JSON.stringify(what)}`); };
const degraded = (res) => isDegraded({ status: res.status, reason: res.reason, degraded: res.degraded });
const ctxFor = (repo, extra = {}) => ({ repo, mode: 'deep', flags: {}, config: {}, detection: { notLookedAt: [], lockfiles: [], manifests: [], packageJsons: ['package.json'] }, nestedRepos: [], runProcess: never, runTool: never, fetch: never, ...extra });

test('project scripts: a script that could not start is said so, never a quiet pass', async () => {
  const repo = folder({ 'package.json': '{"scripts":{"lint":"node -e 1","test":"node -e 1"}}', 'node_modules/.package-lock.json': '{}' });
  let calls = 0;
  const res = await projectScripts.run(ctxFor(repo, { mode: 'release', runProcess: async () => (calls++ === 0 ? { status: 'ran', exitCode: 0, stdout: '', stderr: '' } : { status: 'not_run', reason: 'could not start' }) }));
  assert.equal(res.status, 'not_run', res.reason);
  assert.match(res.reason, /test: could not start/);
});

test('malware: a missing engine, or a configured file that is not there, is reduced coverage', async () => {
  const repo = folder({ 'run.sh': 'echo\n' });
  const res = await malware.run(ctxFor(repo, { config: { artifacts: ['release.zip'] } }), {
    platform: 'darwin', runYara: async () => ({ status: 'ran', mode: 'native', scanned: 1, scanErrors: 2, matches: [], forge: { total: 1, compiled: 1, excluded: [], dropped: [] } }),
  });
  assert.equal(res.status, 'ran');
  assert.ok(degraded(res));
  assert.match(res.reason, /antivirus.*could not read 2 file\(s\).*release\.zip/);
});

test('mobile: an app configuration that cannot be read, and an app file that was not analyzed, are gaps', async () => {
  const pkg = '{"dependencies":{"expo":"1"}}';
  const bad = await mobile.run(ctxFor(folder({ 'package.json': pkg, 'app.json': '{"expo":' })));
  assert.ok(degraded(bad), bad.reason);
  assert.match(bad.reason, /app\.json/);
  const fine = await mobile.run(ctxFor(folder({ 'package.json': pkg, 'app.json': '{"expo":{}}' })));
  assert.equal(fine.reason, '');
  const apk = await mobile.run(ctxFor(folder({ 'package.json': pkg, 'app.json': '{"expo":{}}', 'app.apk': 'PK' }), { config: { mobile: { apk: 'app.apk' } }, offline: true }));
  assert.ok(degraded(apk));
  assert.match(apk.reason, /offline/);
});

test('agent surface: a file that steers an assistant and is too large to read is a gap, a large video is not', async () => {
  const big = Buffer.alloc(10 * 1024 * 1024 + 1, 97);
  const res = await agentSurface.run(ctxFor(folder({ 'CLAUDE.md': big, 'public/intro.mp4': big }), { runProcess: async () => ({ status: 'not_run', reason: 'no git here' }) }));
  assert.ok(degraded(res));
  assert.match(res.reason, /^degraded: 1 file\(s\).*CLAUDE\.md/);
});

test('--offline: tools that need the network are not started and say why', async () => {
  const repo = folder({ 'package.json': '{"scripts":{"test":"node -e 1"}}' });
  for (const check of [depsVuln, licenses, projectScripts]) {
    const res = await check.run(ctxFor(repo, { offline: true }));
    assert.equal(res.status, 'not_run', check.id);
    assert.match(res.reason, /offline/, check.id);
  }
  const live = await liveJs.run(ctxFor(repo, { offline: true, live: { url: 'http://x.invalid' } }));
  assert.match(live.reason, /offline/);
  const locked = folder({ 'package.json': '{"dependencies":{"ms":"2.1.3"}}', 'package-lock.json': JSON.stringify({ name: 'a', lockfileVersion: 3, packages: { '': { dependencies: { ms: '2.1.3' } }, 'node_modules/ms': { version: '2.1.3', resolved: 'https://registry.npmjs.org/ms/-/ms-2.1.3.tgz' } } }) });
  const dep = await depChange.run(ctxFor(locked, { offline: true, detection: { lockfiles: [{ file: 'package-lock.json', manager: 'npm' }], manifests: [] } }));
  assert.equal(dep.status, 'not_run');
  assert.match(dep.reason, /offline/);
});

test('--offline: the SBOM tool gets its offline switch and its list is accepted, keys are not checked with providers', async () => {
  let args;
  const bom = { bomFormat: 'CycloneDX', specVersion: '1.5', components: [] };
  const res = await sbom.run(ctxFor(folder({ 'a.txt': '' }), { offline: true, runTool: async (name, a) => { args = a; return { status: 'ran', exitCode: 127, stdout: JSON.stringify(bom), stderr: 'no offline version of the OSV database is available' }; } }));
  assert.ok(args.includes('--offline'));
  assert.equal(res.status, 'ran', res.reason);
  assert.equal(shouldValidate({ mode: 'deep', flags: {}, offline: true }), false);
  assert.equal(shouldValidate({ mode: 'deep', flags: {} }), true);
});
