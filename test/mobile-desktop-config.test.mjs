// mobile-config (Expo config, MobSF import) and desktop-config (packaging, signing, updater).
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import desktop from '../src/checks/desktop-config/index.mjs';
import mobile from '../src/checks/mobile-config/index.mjs';
import { importMobsf } from '../src/checks/mobile-config/mobsf.mjs';
import { detect } from '../src/core/detect.mjs';
import { makeFinding } from '../src/core/findings.mjs';
import { applyPolicy } from '../src/core/gate.mjs';
import { defaultRegistryDir } from '../src/core/paths.mjs';
import { loadRegistry } from '../src/core/registry.mjs';
import { materialize } from './helpers/agent-fixtures.mjs';
import { rm, tmp } from './helpers/index.mjs';

const FX = fileURLToPath(new URL('./fixtures/', import.meta.url));
let work;
let n = 0;
before(() => { work = tmp('vsg-mobdesk-'); });
after(() => rm(work));
const repoFrom = (rel) => materialize(path.join(FX, rel), path.join(work, `repo${n++}`));
const ctxFor = (repo, extra = {}) => ({ repo, detection: detect(repo), config: {}, registry: loadRegistry(defaultRegistryDir), runProcess: async () => { throw new Error('no process expected'); }, ...extra });
const rules = (res) => res.findings.map((f) => f.ruleId).sort();
const gated = (res, id) => applyPolicy(res.findings.map((f) => makeFinding(f, id)));

// ---------- mobile-config ----------

test('mobile-config contract: optional, scan/deep/release, applies only to Expo or React Native', () => {
  assert.equal(mobile.id, 'mobile-config');
  assert.deepEqual(mobile.modes, ['scan', 'deep', 'release']);
  assert.deepEqual(mobile.requiredIn, []);
  assert.equal(mobile.applies(ctxFor(repoFrom('mobile-config/vulnerable'))), true);
  const empty = path.join(work, 'empty-mobile');
  fs.mkdirSync(empty);
  assert.equal(mobile.applies(ctxFor(empty)).applies, false);
  const rn = path.join(work, 'rn');
  fs.mkdirSync(rn);
  fs.writeFileSync(path.join(rn, 'package.json'), JSON.stringify({ dependencies: { 'react-native': '0.76.0' } }));
  assert.equal(mobile.applies(ctxFor(rn)), true);
});

test('the vulnerable Expo fixture yields every config finding with the right severity, none blocking', async () => {
  const res = await mobile.run(ctxFor(repoFrom('mobile-config/vulnerable')));
  assert.equal(res.status, 'ran');
  assert.deepEqual(rules(res), [
    'vsg/mobile/android-cleartext', 'vsg/mobile/deep-link-schemes', 'vsg/mobile/intent-filters', 'vsg/mobile/ios-ats-disabled', 'vsg/mobile/ios-ats-exceptions',
    ...['ACCESS_BACKGROUND_LOCATION', 'MANAGE_EXTERNAL_STORAGE', 'READ_CALL_LOG', 'READ_SMS', 'RECEIVE_SMS', 'REQUEST_INSTALL_PACKAGES', 'SYSTEM_ALERT_WINDOW'].map((p) => `vsg/mobile/permission-${p}`),
    'vsg/mobile/updates-unsigned',
  ].sort());
  const sev = Object.fromEntries(res.findings.map((f) => [f.ruleId, f.severity]));
  for (const r of ['updates-unsigned', 'android-cleartext', 'ios-ats-disabled', 'ios-ats-exceptions']) assert.equal(sev[`vsg/mobile/${r}`], 'medium', r);
  assert.equal(sev['vsg/mobile/permission-READ_SMS'], 'low');
  assert.equal(sev['vsg/mobile/deep-link-schemes'], 'info');
  assert.equal(sev['vsg/mobile/intent-filters'], 'info');
  assert.ok(!res.findings.some((f) => /CAMERA/.test(f.ruleId)), 'ordinary permissions are not listed');
  for (const f of gated(res, 'mobile-config')) { assert.equal(f.blocking, false); assert.equal(f.category, 'config'); assert.equal(f.location.file, 'app.json'); assert.ok(f.fix.length > 20); }
  assert.equal(res.evidence.mobsf.status, 'skipped');
  assert.match(res.evidence.mobsf.reason, /mobile\.apk/);
});

test('the hardened Expo fixture has no Medium or Low finding (negative case for each rule)', async () => {
  const res = await mobile.run(ctxFor(repoFrom('mobile-config/hardened')));
  assert.equal(res.status, 'ran');
  assert.deepEqual(res.findings, []);
});

test('each finding has its own negative case: removing one setting removes only that finding', async () => {
  const repo = repoFrom('mobile-config/vulnerable');
  const file = path.join(repo, 'app.json');
  const j = JSON.parse(fs.readFileSync(file, 'utf8'));
  const base = rules(await mobile.run(ctxFor(repo)));
  const without = async (mutate, removed) => {
    const copy = structuredClone(j);
    mutate(copy.expo);
    fs.writeFileSync(file, JSON.stringify(copy));
    const got = rules(await mobile.run(ctxFor(repo)));
    assert.deepEqual(base.filter((r) => !got.includes(r)), removed);
  };
  await without((e) => { e.updates.codeSigningCertificate = './cert.pem'; }, ['vsg/mobile/updates-unsigned']);
  await without((e) => { e.plugins = []; }, ['vsg/mobile/android-cleartext']);
  await without((e) => { e.ios.infoPlist.NSAppTransportSecurity.NSAllowsArbitraryLoads = false; }, ['vsg/mobile/ios-ats-disabled']);
  await without((e) => { delete e.ios.infoPlist.NSAppTransportSecurity.NSExceptionDomains; }, ['vsg/mobile/ios-ats-exceptions']);
  await without((e) => { e.android.permissions = ['READ_SMS']; }, base.filter((r) => /permission-/.test(r) && !/READ_SMS/.test(r)));
  await without((e) => { delete e.scheme; }, ['vsg/mobile/deep-link-schemes']);
  await without((e) => { delete e.android.intentFilters; }, ['vsg/mobile/intent-filters']);
  // no expo-updates dependency: unsigned updates cannot apply
  fs.writeFileSync(file, JSON.stringify(j));
  fs.writeFileSync(path.join(repo, 'package.json'), JSON.stringify({ dependencies: { expo: '~52.0.0' } }));
  assert.ok(!rules(await mobile.run(ctxFor(repo))).includes('vsg/mobile/updates-unsigned'));
});

test('app.config.ts is analysed as text and never executed (marker file)', async () => {
  const repo = repoFrom('mobile-config/ts-config');
  const res = await mobile.run(ctxFor(repo));
  assert.equal(fs.existsSync(path.join(repo, 'EXECUTED.marker')), false, 'the config must not be executed');
  assert.equal(fs.existsSync(path.join(process.cwd(), 'EXECUTED.marker')), false);
  assert.deepEqual(res.evidence.configs, [{ file: 'app.config.ts', mode: 'text-heuristic' }]);
  assert.deepEqual(rules(res), ['vsg/mobile/android-cleartext', 'vsg/mobile/deep-link-schemes', 'vsg/mobile/ios-ats-disabled', 'vsg/mobile/permission-READ_SMS', 'vsg/mobile/updates-unsigned']);
  for (const f of res.findings) { assert.equal(f.confidence, 'low'); assert.match(f.description, /does not run JavaScript/); }
  assert.equal(res.findings.find((f) => f.ruleId === 'vsg/mobile/android-cleartext').location.line, 7);
});

test('MobSF import from the recorded report: High findings become Medium, non-blocking mobile-config findings', () => {
  const report = JSON.parse(fs.readFileSync(path.join(FX, 'mobile-config', 'recorded', 'mobsf-report.json'), 'utf8'));
  const raw = importMobsf(report, 'build/app-release.apk');
  assert.equal(raw.length, 4);
  assert.deepEqual(raw.map((f) => f.ruleId).sort(), ['mobsf/code/android_webview_ignore_ssl', 'mobsf/manifest/android_clear_text_traffic', 'mobsf/manifest/app_is_debuggable', 'mobsf/network/' + raw.find((f) => f.ruleId.startsWith('mobsf/network/')).ruleId.split('/')[2]].sort());
  const findings = applyPolicy(raw.map((f) => makeFinding(f, 'mobile-config')));
  for (const f of findings) { assert.equal(f.severity, 'medium'); assert.equal(f.blocking, false); assert.equal(f.location.file, 'build/app-release.apk'); assert.match(f.description, /MobSF rates this High/); }
  assert.ok(!raw.some((f) => /insecure_random|android_logging|allowbackup/i.test(f.ruleId)), 'Warning and Info findings are not imported');
});

/** A tiny stand-in for the MobSF REST API plus a fake docker. Records what the check sent. */
async function fakeMobsf(report, { failUpload = false } = {}) {
  const seen = { calls: [], docker: [], key: null, uploadedBytes: 0 };
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const body = Buffer.concat(chunks);
      seen.calls.push(`${req.method} ${req.url}`);
      const send = (code, obj) => { res.statusCode = code; res.setHeader('content-type', 'application/json'); res.end(JSON.stringify(obj)); };
      if (req.headers.authorization !== seen.key) return send(401, { error: 'You are unauthorized to make this request.' });
      if (req.url === '/api/v1/scans') return send(200, { content: [] });
      if (req.url === '/api/v1/upload') { seen.uploadedBytes = body.length; return failUpload ? send(500, { error: 'Invalid file' }) : send(200, { hash: 'a'.repeat(32), scan_type: 'apk', file_name: 'app.apk' }); }
      if (req.url === '/api/v1/scan') { seen.scanBody = body.toString(); return send(200, report); }
      return send(404, {});
    });
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const port = server.address().port;
  const runProcess = async (o) => {
    seen.docker.push(o);
    const sub = o.args[0];
    if (sub === 'run') seen.key = o.extraEnv.MOBSF_API_KEY;
    return { status: 'ran', exitCode: 0, stdout: sub === 'port' ? `127.0.0.1:${port}\n` : '', stderr: '' };
  };
  return { seen, runProcess, close: () => new Promise((r) => { server.closeAllConnections?.(); server.close(r); }) };
}

test('MobSF flow with a stand-in API: key via environment, loopback port, upload then scan, container stopped', async () => {
  const report = JSON.parse(fs.readFileSync(path.join(FX, 'mobile-config', 'recorded', 'mobsf-report.json'), 'utf8'));
  const fake = await fakeMobsf(report);
  try {
    const repo = repoFrom('mobile-config/hardened');
    fs.writeFileSync(path.join(repo, 'app-release.apk'), Buffer.from('PK\x03\x04 not a real apk'));
    const res = await mobile.run(ctxFor(repo, { config: { mobile: { apk: 'app-release.apk' } } }), { runProcess: fake.runProcess });
    assert.equal(res.status, 'ran');
    assert.equal(res.evidence.mobsf.status, 'ran');
    assert.equal(res.evidence.mobsf.imported, 4);
    assert.equal(res.findings.length, 4);
    assert.deepEqual(fake.seen.calls.filter((c) => !c.includes('/scans')), ['POST /api/v1/upload', 'POST /api/v1/scan']);
    assert.ok(fake.seen.uploadedBytes > 20);
    assert.match(fake.seen.scanBody, /hash=a{32}/);
    const run = fake.seen.docker.find((o) => o.args[0] === 'run');
    assert.ok(run.args.includes('--rm') && run.args.includes('127.0.0.1::8000'), 'loopback only, --rm');
    assert.match(run.args.at(-1), /^opensecurity\/mobile-security-framework-mobsf:v4\.5\.3@sha256:[0-9a-f]{64}$/);
    assert.ok(!JSON.stringify(run.args).includes(fake.seen.key), 'the API key is never in argv');
    assert.match(fake.seen.key, /^[0-9a-f]{48}$/);
    assert.ok(fake.seen.docker.some((o) => o.args[0] === 'stop'), 'container stopped');
  } finally { await fake.close(); }
});

test('MobSF: a failed upload is reported, the check still ran, and the container is stopped', async () => {
  const fake = await fakeMobsf({}, { failUpload: true });
  try {
    const repo = repoFrom('mobile-config/hardened');
    fs.writeFileSync(path.join(repo, 'bad.apk'), 'x');
    const res = await mobile.run(ctxFor(repo, { config: { mobile: { apk: 'bad.apk' } } }), { runProcess: fake.runProcess });
    assert.equal(res.status, 'ran');
    assert.equal(res.evidence.mobsf.status, 'failed');
    assert.match(res.evidence.mobsf.reason, /upload failed/);
    assert.ok(fake.seen.docker.some((o) => o.args[0] === 'stop'));
  } finally { await fake.close(); }
});

test('no-Docker path: the reason is recorded in evidence and the config checks still run', async () => {
  const repo = repoFrom('mobile-config/vulnerable');
  fs.writeFileSync(path.join(repo, 'app.apk'), 'x');
  const calls = [];
  const runProcess = async (o) => { calls.push(o.args[0]); return { status: 'not_run', reason: 'could not start docker: spawn docker ENOENT' }; };
  const res = await mobile.run(ctxFor(repo, { config: { mobile: { apk: 'app.apk' } } }), { runProcess });
  assert.equal(res.status, 'ran');
  assert.equal(res.evidence.mobsf.status, 'skipped');
  assert.match(res.evidence.mobsf.reason, /Docker is not available/);
  assert.deepEqual(calls, ['version'], 'nothing else was attempted');
  assert.ok(res.findings.length > 5, 'config findings are still reported');
  const missing = await mobile.run(ctxFor(repo, { config: { mobile: { apk: 'nope.apk' } } }), { runProcess });
  assert.match(missing.evidence.mobsf.reason, /does not exist/);
});

test('mobsf is pinned by digest in the registry and vsg.config.json mobile.apk is read', async () => {
  const t = loadRegistry(defaultRegistryDir).get('mobsf');
  assert.match(t.image, /^opensecurity\/mobile-security-framework-mobsf:v4\.5\.3@sha256:[0-9a-f]{64}$/);
  const { loadConfig } = await import('../src/core/accept.mjs');
  const repo = path.join(work, 'cfg');
  fs.mkdirSync(repo);
  assert.equal(loadConfig(repo).mobile.apk, null);
  fs.writeFileSync(path.join(repo, 'vsg.config.json'), JSON.stringify({ mobile: { apk: 'out/app.apk' } }));
  assert.equal(loadConfig(repo).mobile.apk, 'out/app.apk');
});

test('live MobSF run needs a real APK and Docker: skipped unless VSG_DOCKER=1 and VSG_TEST_APK is set', { skip: !(process.env.VSG_DOCKER === '1' && process.env.VSG_TEST_APK) && 'set VSG_DOCKER=1 and VSG_TEST_APK=<path to a legitimately obtained APK>' }, async () => {
  const { runProcess } = await import('../src/core/runner.mjs');
  const repo = path.join(work, 'live');
  fs.mkdirSync(repo);
  fs.copyFileSync(process.env.VSG_TEST_APK, path.join(repo, 'app.apk'));
  const res = await mobile.run(ctxFor(repo, { config: { mobile: { apk: 'app.apk' } }, runProcess }));
  assert.equal(res.evidence.mobsf.status, 'ran', res.evidence.mobsf.reason);
});

// ---------- desktop-config ----------

test('desktop-config contract: optional, deep/release, applies only to a Python project with packaging markers', () => {
  assert.equal(desktop.id, 'desktop-config');
  assert.deepEqual(desktop.modes, ['deep', 'release']);
  assert.deepEqual(desktop.requiredIn, []);
  assert.equal(desktop.applies(ctxFor(repoFrom('desktop-config/vulnerable'))), true);
  const plain = path.join(work, 'plain-py');
  fs.mkdirSync(plain);
  fs.writeFileSync(path.join(plain, 'main.py'), 'print(1)\n');
  fs.writeFileSync(path.join(plain, 'requirements.txt'), 'requests==2.32.3\n');
  assert.match(desktop.applies(ctxFor(plain)).reason, /packaging marker/);
  const js = path.join(work, 'js-only');
  fs.mkdirSync(js);
  assert.equal(desktop.applies(ctxFor(js)).applies, false);
  const spec = path.join(work, 'spec-only');
  fs.mkdirSync(spec);
  fs.writeFileSync(path.join(spec, 'main.py'), 'print(1)\n');
  fs.writeFileSync(path.join(spec, 'tool.spec'), '# spec\n');
  assert.equal(desktop.applies(ctxFor(spec)), true);
});

test('the vulnerable desktop fixture reports no code signing (Low) and an unverified updater (Medium); neither blocks', async () => {
  const repo = repoFrom('desktop-config/vulnerable');
  fs.mkdirSync(path.join(repo, 'dist'));
  fs.writeFileSync(path.join(repo, 'dist', 'NetTool.exe'), Buffer.concat([Buffer.from('MZ'), Buffer.alloc(64)]));
  const res = await desktop.run(ctxFor(repo));
  assert.equal(res.status, 'ran');
  assert.deepEqual(rules(res), ['vsg/desktop/binaries-scanned', 'vsg/desktop/no-code-signing', 'vsg/desktop/update-unverified']);
  const by = Object.fromEntries(res.findings.map((f) => [f.ruleId, f]));
  assert.equal(by['vsg/desktop/no-code-signing'].severity, 'low');
  assert.match(by['vsg/desktop/no-code-signing'].description, /SmartScreen/);
  assert.equal(by['vsg/desktop/update-unverified'].severity, 'medium');
  assert.equal(by['vsg/desktop/update-unverified'].location.file, 'updater.py');
  assert.equal(by['vsg/desktop/update-unverified'].location.line, 9);
  assert.match(by['vsg/desktop/update-unverified'].description, /desktop-python\.md/);
  assert.equal(by['vsg/desktop/binaries-scanned'].severity, 'info');
  assert.match(by['vsg/desktop/binaries-scanned'].description, /dist\/NetTool\.exe/);
  assert.match(by['vsg/desktop/binaries-scanned'].description, /malware check/);
  assert.deepEqual(res.evidence.binaries, ['dist/NetTool.exe']);
  for (const f of gated(res, 'desktop-config')) assert.equal(f.blocking, false);
});

test('the hardened desktop fixture (signing step, hash-checked updater) has no finding', async () => {
  const res = await desktop.run(ctxFor(repoFrom('desktop-config/hardened')));
  assert.equal(res.status, 'ran');
  assert.deepEqual(res.findings, []);
  assert.equal(res.evidence.signingStep, 'build.bat');
});

test('configured artifacts (.msi) are reported as covered by the malware scan; unpinned requirements are not duplicated here', async () => {
  const repo = repoFrom('desktop-config/hardened');
  fs.mkdirSync(path.join(repo, 'installer-out'));
  fs.writeFileSync(path.join(repo, 'installer-out', 'Setup.msi'), 'x');
  fs.writeFileSync(path.join(repo, 'requirements.txt'), 'requests>=2\npyinstaller\n');
  const res = await desktop.run(ctxFor(repo, { config: { artifacts: ['installer-out'] } }));
  assert.deepEqual(rules(res), ['vsg/desktop/binaries-scanned']);
  assert.deepEqual(res.evidence.binaries, ['installer-out/Setup.msi']);
});
