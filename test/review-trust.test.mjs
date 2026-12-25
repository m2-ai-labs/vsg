// Regression coverage for the v1.0.2 trust-boundary repairs.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { installTool, resolveTool } from '../src/core/installer.mjs';
import { scrubText, scrubUrl } from '../src/core/findings.mjs';
import { runPipeline } from '../src/core/pipeline.mjs';
import { platformKey } from '../src/core/paths.mjs';
import { run as runLiveJs } from '../src/checks/live-js-secrets/index.mjs';
import { prepareLive } from '../src/cli/live-common.mjs';
import { printResult } from '../src/cli/run-common.mjs';
import { makeZip, rm, serve, sha256, tmp } from './helpers/index.mjs';

let work;
before(() => { work = tmp('vsg-review-trust-'); });
after(() => rm(work));

test('target metadata keeps the real request URL separate from displayed output', async () => {
  const token = `token-${'x'.repeat(24)}`;
  const fragment = `fragment-${'y'.repeat(24)}`;
  const requestUrl = `http://127.0.0.1:34567/callback?token=${token}&page=2#access_token=${fragment}`;
  assert.equal(scrubUrl(`https://user:${token}@app.example/callback?token=${token}#access_token=${fragment}`), 'https://app.example/callback?token=REDACTED#access_token=REDACTED');
  assert.ok(!scrubText(`request ${requestUrl}`).includes(token));

  const home = path.join(work, 'home');
  fs.mkdirSync(home);
  fs.writeFileSync(path.join(home, 'targets.json'), JSON.stringify([{ product: 'test', origins: ['http://127.0.0.1:34567'], environment: 'local' }]));
  const prepared = prepareLive(requestUrl, { io: { env: { VSG_HOME: home }, stderr: () => {} }, rateFlag: undefined });
  assert.equal(prepared.session.url, requestUrl);
  // every query value is hidden and the fragment, which is never sent, is left out
  assert.match(prepared.info.target, /^http:\/\/127\.0\.0\.1:34567\/callback\?token~\[hidden-k[0-9a-f]{8}\]&page~\[hidden-k[0-9a-f]{8}\]$/);
  assert.ok(!JSON.stringify(prepared.info).includes(token));

  const repo = path.join(work, 'repo');
  fs.mkdirSync(repo);
  fs.writeFileSync(path.join(repo, 'index.js'), 'export const ok = true;\n');
  const checks = ['live-basic', 'live-js-secrets'].map((id) => ({ id, modes: ['url'], requiredIn: ['url'], applies: () => true, run: async () => ({ status: 'ran', findings: [] }) }));
  const out = path.join(work, 'output');
  await runPipeline({ mode: 'url', repo, out, checks, flags: { target: requestUrl, authorization: 'test authorization' } });
  for (const file of ['findings.json', 'report.md', 'run.log']) {
    const text = fs.readFileSync(path.join(out, file), 'utf8');
    assert.ok(!text.includes(token) && !text.includes(fragment), `${file} redacts target credentials`);
  }

  const result = { verdict: 'PASS', counts: { blocking: 0 }, coverage: [], findings: [], outputs: { report: 'report.md' } };
  const textOutput = [];
  printResult('url', result, {}, { stdout: (value) => textOutput.push(value) }, { info: { target: requestUrl, authorization: `Bearer ${token}` } });
  assert.ok(!textOutput.join('\n').includes(token) && !textOutput.join('\n').includes(fragment));
  textOutput.length = 0;
  printResult('url', result, { json: true }, { stdout: (value) => textOutput.push(value) }, { info: { target: requestUrl, authorization: `Bearer ${token}` } });
  const jsonOutput = JSON.parse(textOutput.join(''));
  assert.ok(!JSON.stringify(jsonOutput).includes(token) && !JSON.stringify(jsonOutput).includes(fragment));
});

test('live JavaScript coverage fails closed for failed, truncated, and capped scripts', async () => {
  const base = {
    url: 'https://app.example.test/?token=redacted-value', displayUrl: 'https://app.example.test/?token=REDACTED',
    page: async () => ({ status: 200, url: 'https://app.example.test/', body: Buffer.from('<script src="/app.js"></script>') }),
  };
  const ctx = { mode: 'url', flags: {}, registry: new Map([['betterleaks', { version: 'test' }]]), repo: work,
    runTool: async () => ({ status: 'ran', exitCode: 0, stdout: '[]', stderr: '' }) };
  const result = async (scripts) => runLiveJs({ ...ctx, live: { ...base, scripts: async () => scripts } });
  assert.equal((await result({ items: [], failed: [{ url: 'https://app.example.test/app.js?token=bad', reason: 'HTTP 503' }], capped: false, bytes: 0, notScanned: 0 })).status, 'not_run');
  assert.equal((await result({ items: [{ url: 'https://app.example.test/app.js', body: Buffer.from('x'), headers: new Headers(), truncated: true }], failed: [], capped: false, bytes: 1, notScanned: 0 })).status, 'not_run');
  assert.equal((await result({ items: [], failed: [], capped: true, bytes: 50, notScanned: 1 })).status, 'not_run');
  assert.equal((await runLiveJs({ ...ctx, live: { ...base, page: async () => ({ ...await base.page(), truncated: true }), scripts: async () => ({ items: [], failed: [], capped: false, bytes: 0, notScanned: 0 }) } })).status, 'not_run');
  const clean = await result({ items: [{ url: 'https://app.example.test/app.js', body: Buffer.from('const ok = true;'), headers: new Headers(), truncated: false }], failed: [], capped: false, bytes: 15, notScanned: 0 });
  assert.equal(clean.status, 'ran');
});

test('installer refuses legacy or tampered content manifests and directs repair', async () => {
  const data = Buffer.from('trusted executable');
  const archive = makeZip([{ name: 'bin/', data: '' }, { name: 'bin/tool.exe', data }, { name: 'rules/rule.yar', data: 'rule trusted { condition: true }' }]);
  const server = await serve({ '/tool.zip': archive });
  const oldTools = process.env.VSG_TOOLS_DIR;
  const tools = path.join(work, 'tools');
  process.env.VSG_TOOLS_DIR = tools;
  const tool = { name: 'manifest-tool', version: '1.0.0', license: 'MIT', homepage: 'https://example.test', releaseUrl: 'https://example.test/r',
    platforms: { [platformKey()]: { url: `${server.url}/tool.zip`, sha256: sha256(archive), archive: 'zip', bin: 'bin/tool.exe' } } };
  try {
    const dir = path.join(tools, tool.name, tool.version);
    const marker = path.join(dir, '.vsg-installed.json');
    const archivePath = path.join(dir, '.vsg-verified-archive');
    const installFresh = async () => {
      const installed = await installTool(tool, { force: true });
      assert.equal(resolveTool(tool)?.path, installed.path);
      return installed;
    };

    await installFresh();
    const baselineMarker = fs.readFileSync(marker, 'utf8');
    const markerRewrite = JSON.parse(baselineMarker);
    markerRewrite.files['bin/tool.exe'] = sha256(Buffer.from('marker rewrite'));
    fs.writeFileSync(marker, JSON.stringify(markerRewrite));
    assert.equal(resolveTool(tool), null, 'rewriting the marker cannot bless different bytes');

    await installFresh();
    const replacement = Buffer.from('replacement binary');
    fs.writeFileSync(path.join(dir, 'bin/tool.exe'), replacement);
    const forged = JSON.parse(baselineMarker);
    forged.files['bin/tool.exe'] = sha256(replacement);
    fs.writeFileSync(marker, JSON.stringify(forged));
    assert.equal(resolveTool(tool), null, 'rewriting marker and matching replaced binary cannot bless different bytes');

    await installFresh();
    fs.writeFileSync(path.join(dir, 'bin/tool.exe'), 'tampered');
    assert.equal(resolveTool(tool), null);
    await assert.rejects(installTool(tool), /setup --repair/);

    await installFresh();
    fs.writeFileSync(path.join(tools, tool.name, tool.version, 'rules', 'rule.yar'), 'tampered rule');
    assert.equal(resolveTool(tool), null, 'changed installed rule content is refused');

    await installFresh();
    fs.writeFileSync(path.join(tools, tool.name, tool.version, 'rules', 'extra.yar'), 'rule injected { condition: true }');
    assert.equal(resolveTool(tool), null, 'added installed rule content is refused');

    await installFresh();
    fs.rmSync(path.join(tools, tool.name, tool.version, 'rules', 'rule.yar'));
    assert.equal(resolveTool(tool), null, 'missing installed rule content is refused');

    await installFresh();
    fs.writeFileSync(marker, JSON.stringify({ name: tool.name, version: tool.version, sha256: tool.platforms[platformKey()].sha256 }));
    assert.equal(resolveTool(tool), null, 'legacy archive-only marker is never trusted');
    await assert.rejects(installTool(tool), /setup --repair/);

    await installFresh();
    fs.appendFileSync(archivePath, Buffer.from('tampered archive'));
    assert.equal(resolveTool(tool), null, 'retained archive corruption is refused');
  } finally {
    if (oldTools === undefined) delete process.env.VSG_TOOLS_DIR; else process.env.VSG_TOOLS_DIR = oldTools;
    await server.close();
  }
});
