// The vsg stack rules (Opengrep rule tests), the code check's SARIF mapping on recorded output, and a live scan of the fixture app.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import code, { applies, cleanRuleId, EXCLUDES, loadVsgRules, mapSarif, normalizeContainerSarifPaths, RULE_DIRS, run, scanArgs, splitScanNotes, VSG_RULES_DIR, yamlExpansionEstimate, YAML_EXPANSION_LIMIT } from '../src/checks/code/index.mjs';
import { discoverChecks } from '../src/core/checks.mjs';
import { detect } from '../src/core/detect.mjs';
import { makeFinding } from '../src/core/findings.mjs';
import { applyPolicy, EXIT_CODES } from '../src/core/gate.mjs';
import { installTool, resolveTool, resolveVerifiedArchive } from '../src/core/installer.mjs';
import { defaultRegistryDir, platformKey } from '../src/core/paths.mjs';
import { runPipeline } from '../src/core/pipeline.mjs';
import { runProcess } from '../src/core/runner.mjs';
import { renderDetails } from '../src/core/report.mjs';
import { loadRegistry } from '../src/core/registry.mjs';
import { runOpengrepContainer } from '../src/checks/code/opengrep-container.mjs';
import { makeTarGz, rm, serve, sha256, tmp } from './helpers/index.mjs';

// These tests cover the tool-backed checks, which are part of the extended profile (--extended).
process.env.VSG_EXTENDED = '1';

const FX = fileURLToPath(new URL('./fixtures/code/', import.meta.url));
const APP = path.join(FX, 'app');
const recorded = JSON.parse(fs.readFileSync(path.join(FX, 'recorded', 'fixture-app.sarif.json'), 'utf8'));
const registry = loadRegistry(defaultRegistryDir);
const nativeOpengrep = resolveTool(registry.get('opengrep'));
const containerOpengrep = process.platform === 'win32' ? resolveTool(registry.get('opengrep'), 'linux-x64') : nativeOpengrep;
const rulesInstalled = process.platform === 'win32' ? resolveVerifiedArchive(registry.get('semgrep-rules')) : resolveTool(registry.get('semgrep-rules'));

const EXPECTED_BLOCKING = [
  'vsg-ai-dangerously-allow-browser', 'vsg-ai-key-public-env', 'vsg-nextjs-action-write-no-auth', 'vsg-nextjs-inline-action-write-no-auth',
  'vsg-nextjs-route-write-no-auth', 'vsg-python-pickle-load', 'vsg-python-subprocess-shell', 'vsg-stripe-client-price',
  'vsg-stripe-webhook-no-signature', 'vsg-stripe-webhook-pages-no-signature', 'vsg-supabase-service-role-in-client', 'vsg-supabase-service-role-public-env',
];
const EXPECTED_NOT_BLOCKING = ['vsg-ai-output-raw-html', 'vsg-expo-token-in-asyncstorage', 'vsg-python-requests-verify-false'];
// Rules added after the fixture app was recorded; covered by their own rule tests and by the Juice Shop benchmark, not by the fixture app.
const TUNING_BLOCKING = ['vsg-nosql-where-injection', 'vsg-xml-external-entities'];
const TUNING_NOT_BLOCKING = ['vsg-angular-sanitizer-bypass', 'vsg-flask-public-bind'];

let work;
let n = 0;
let rulesServer;
let testRules;
let minimalRules;
before(async () => {
  work = tmp('vsg-code-');
  const root = 'semgrep-rules-test-v1';
  testRules = makeTarGz([
    { name: `${root}/README.md`, data: 'test rules fixture\n' },
    ...RULE_DIRS.map((dir) => ({ name: `${root}/${dir}/.keep`, data: '' })),
  ]);
  minimalRules = makeTarGz([{ name: `${root}/README.md`, data: 'test rules fixture\n' }]);
  rulesServer = await serve({ '/rules.tar.gz': testRules, '/minimal.tar.gz': minimalRules });
});
after(async () => { await rulesServer.close(); rm(work); });

const repoWith = (files) => {
  const dir = path.join(work, `repo${n++}`);
  for (const [rel, text] of Object.entries(files)) { fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true }); fs.writeFileSync(path.join(dir, rel), text); }
  return dir;
};
const gated = (raw) => applyPolicy(raw.map((f) => makeFinding(f, 'code')));

test('check contract and applicability', () => {
  assert.equal(code.id, 'code');
  assert.deepEqual(code.requiredIn, ['scan', 'deep', 'release']);
  assert.equal(applies({ repo: APP, detection: detect(APP) }), true);
  assert.equal(applies({ repo: repoWith({ 'main.py': 'print(1)\n' }) }), true);
  assert.equal(applies({ repo: repoWith({ 'Dockerfile': 'FROM node:22\n' }) }), true);
  const none = applies({ repo: repoWith({ 'README.md': '# hi\n', 'notes.txt': 'x\n' }) });
  assert.equal(none.applies, false);
  assert.match(none.reason, /no JavaScript, TypeScript, Python or Docker files/);
});

test('every vsg rule is declared blocking or not as specified, with CWE, OWASP, a fix and a test file beside it', () => {
  const rules = loadVsgRules();
  assert.deepEqual([...rules].filter(([, r]) => r.blocking).map(([k]) => k).sort(), [...EXPECTED_BLOCKING, ...TUNING_BLOCKING].sort());
  assert.deepEqual([...rules].filter(([, r]) => !r.blocking).map(([k]) => k).sort(), [...EXPECTED_NOT_BLOCKING, ...TUNING_NOT_BLOCKING].sort());
  const yamls = fs.readdirSync(VSG_RULES_DIR).filter((f) => f.endsWith('.yaml'));
  for (const yaml of yamls) {
    const base = yaml.replace(/\.yaml$/, '');
    const text = fs.readFileSync(path.join(VSG_RULES_DIR, yaml), 'utf8');
    const test = fs.readdirSync(VSG_RULES_DIR).find((f) => f.startsWith(`${base}.`) && !f.endsWith('.yaml'));
    assert.ok(test, `${yaml} has a test file beside it`);
    const testText = fs.readFileSync(path.join(VSG_RULES_DIR, test), 'utf8');
    const ids = [...text.matchAll(/^\s*- id:\s*(\S+)/gm)].map((m) => m[1]);
    assert.ok(ids.length > 0);
    for (const rid of ids) {
      assert.match(rid, /^vsg-[a-z0-9-]+$/);
      assert.ok(testText.includes(`ruleid: ${rid}`), `${rid} has a positive test`);
      assert.ok(testText.includes(`ok: ${rid}`), `${rid} has a negative test`);
      assert.ok(rules.get(rid).fix.length > 20, `${rid} has fix guidance`);
      assert.ok(rules.get(rid).title.length > 10, `${rid} has a short title`);
    }
    assert.equal((text.match(/^\s*cwe:\s*"CWE-\d+/gm) ?? []).length, ids.length, `${yaml} declares a CWE per rule`);
    assert.equal((text.match(/^\s*owasp:\s*"A\d\d:2025 - /gm) ?? []).length, ids.length, `${yaml} declares an OWASP category per rule`);
  }
});

// opengrep --test over rules/ (annotated ruleid: and ok: cases).
test('opengrep --test rules passes', {
  skip: process.platform === 'win32'
    ? (!containerOpengrep || !rulesInstalled) && 'Verified Linux Opengrep or pinned rules archive is not installed (run vsg setup)'
    : !nativeOpengrep && 'Opengrep is not installed (run vsg setup)',
}, async () => {
  if (process.platform === 'win32') {
    // Match the product's Windows path: verify pinned Linux Opengrep and rules, then execute in the shared read-only container runner.
    const opengrepTool = registry.get('opengrep');
    const rulesTool = registry.get('semgrep-rules');
    assert.equal(sha256(fs.readFileSync(containerOpengrep.path)), opengrepTool.platforms['linux-x64'].sha256, 'container executable matches the pinned Linux digest');
    assert.equal(rulesInstalled.sha256, rulesTool.platforms['win32-x64'].sha256, 'rules archive matches the pinned Windows-host package digest');
    const result = await runOpengrepContainer({ repo: path.dirname(VSG_RULES_DIR), registry, runProcess }, {
      args: ['test', '/vsg/rules'],
      opengrep: { ...containerOpengrep, sha256: opengrepTool.platforms['linux-x64'].sha256 },
      rulesArchive: rulesInstalled,
      rulesRoot: path.posix.dirname(rulesTool.platforms['win32-x64'].bin.replaceAll('\\', '/')),
      vsgRulesDir: VSG_RULES_DIR,
      timeoutMs: (opengrepTool.timeoutSec ?? 900) * 1000,
    });
    assert.equal(result.status, 'ran', result.reason);
    assert.equal(result.exitCode, 0, `${result.stdout}\n${result.stderr}`);
    assert.match(`${result.stdout}${result.stderr}`, /All tests passed/);
    return;
  }
  // Preserve the native runner path on non-Windows hosts.
  const r = spawnSync(nativeOpengrep.path, ['test', 'rules'], { cwd: path.dirname(VSG_RULES_DIR), encoding: 'utf8' });
  assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`);
  assert.match(`${r.stdout}${r.stderr}`, /All tests passed/);
});

test('rule ids are cleaned back from Opengrep config paths', () => {
  assert.equal(cleanRuleId('D.Vibe Security Gate.rules.vsg-stripe-client-price'), 'vsg-stripe-client-price');
  assert.equal(cleanRuleId('vsg-python-pickle-load'), 'vsg-python-pickle-load');
  assert.equal(
    cleanRuleId('C.Users.dev.AppData.Local.vsg.tools.semgrep-rules.a84ff9cc2453ca91d581380de4b8b3f272f6f4be.semgrep-rules-a84ff9cc2453ca91d581380de4b8b3f272f6f4be.python.lang.security.audit.subprocess-shell-true'),
    'python.lang.security.audit.subprocess-shell-true',
  );
});

test('container SARIF paths become repository-relative before findings and parser diagnostics are processed', () => {
  const sarif = structuredClone(recorded);
  sarif.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri = '/scan/src/unsafe.ts';
  sarif.runs[0].invocations = [{
    executionSuccessful: true,
    toolExecutionNotifications: [{ level: 'warning', message: { text: 'Syntax error at line /scan/src/broken.ts:5:' } }],
  }];
  normalizeContainerSarifPaths(sarif);
  assert.equal(mapSarif(sarif)[0].location.file, 'src/unsafe.ts');
  assert.deepEqual(splitScanNotes(sarif.runs[0].invocations[0].toolExecutionNotifications.map((n) => n.message.text)), { files: ['src/broken.ts'], other: [] });
});

test('recorded fixture-app SARIF: every vsg rule is reported, blocking ones block, and registry duplicates are merged away', () => {
  const findings = gated(mapSarif(recorded, { repo: APP }));
  const byRule = new Map(findings.map((f) => [f.sources[0].ruleId, f]));
  assert.deepEqual(findings.filter((f) => f.blocking).map((f) => f.sources[0].ruleId).sort(), EXPECTED_BLOCKING);
  for (const rid of EXPECTED_NOT_BLOCKING) {
    assert.equal(byRule.get(rid)?.blocking, false, `${rid} is reported but does not block`);
    assert.equal(byRule.get(rid).severity, 'medium');
  }
  assert.ok([...byRule.keys()].every((k) => k.startsWith('vsg-')), 'registry copies of the same issue are dropped');
  const route = byRule.get('vsg-nextjs-route-write-no-auth');
  assert.equal(route.category, 'code');
  assert.equal(route.location.file, 'app/api/posts/route.ts');
  assert.equal(route.location.line, 7);
  assert.equal(route.severity, 'high');
  assert.equal(route.confidence, 'confirmed');
  assert.match(route.blockReason, /Blocking code rule/);
  assert.match(route.fix, /getUser\(\)/);
  assert.match(route.evidence, /\.insert\(/);
  assert.ok(route.owasp.includes('A01:2025 Broken Access Control'));
  assert.equal(route.title, 'Route handler writes data without checking the caller');
  // safe variants never appear
  assert.ok(findings.every((f) => !/safe|ai-server|supabase-admin/.test(f.location.file)));
});

/** A minimal registry-style SARIF with three results. */
const registrySarif = (rules) => ({
  version: '2.1.0',
  runs: [{
    tool: { driver: { name: 'Opengrep OSS', rules: rules.map((r) => ({
      id: `C.t.semgrep-rules.a84ff9cc2453ca91d581380de4b8b3f272f6f4be.semgrep-rules-a84ff9cc2453ca91d581380de4b8b3f272f6f4be.${r.id}`,
      defaultConfiguration: { level: r.level },
      fullDescription: { text: `${r.id} message.` },
      properties: { precision: 'very-high', tags: [`CWE-${r.cwe}: x`, `${r.confidence} CONFIDENCE`, 'security'] },
    })) } },
    results: rules.map((r, i) => ({
      ruleId: `C.t.semgrep-rules.a84ff9cc2453ca91d581380de4b8b3f272f6f4be.semgrep-rules-a84ff9cc2453ca91d581380de4b8b3f272f6f4be.${r.id}`,
      message: { text: `${r.id} message.` },
      locations: [{ physicalLocation: { artifactLocation: { uri: `src\\f${i}.js` }, region: { startLine: i + 1, snippet: { text: `code ${i}` } } } }],
    })),
  }],
});

test('registry rules block only at ERROR level with HIGH confidence', () => {
  const sarif = registrySarif([
    { id: 'javascript.a.err-high', level: 'error', confidence: 'HIGH', cwe: 89 },
    { id: 'javascript.a.err-medium', level: 'error', confidence: 'MEDIUM', cwe: 89 },
    { id: 'javascript.a.err-low', level: 'error', confidence: 'LOW', cwe: 89 },
    { id: 'javascript.a.warn-high', level: 'warning', confidence: 'HIGH', cwe: 89 },
    { id: 'javascript.a.note-high', level: 'note', confidence: 'HIGH', cwe: 89 },
  ]);
  const findings = gated(mapSarif(sarif, { repo: '/r' }));
  const blocking = Object.fromEntries(findings.map((f) => [f.sources[0].ruleId, f.blocking]));
  assert.deepEqual(blocking, {
    'javascript.a.err-high': true, 'javascript.a.err-medium': false, 'javascript.a.err-low': false, 'javascript.a.warn-high': false, 'javascript.a.note-high': false,
  });
  const high = findings.find((f) => f.sources[0].ruleId === 'javascript.a.err-high');
  assert.equal(high.location.file, 'src/f0.js');
  assert.equal(high.severity, 'high');
  assert.equal(high.confidence, 'high');
  assert.ok(high.owasp.includes('A05:2025 Injection'));
});

test('a vsg rule that is not marked blocking can never block, even if its level were ERROR', () => {
  const sarif = structuredClone(recorded);
  for (const r of sarif.runs[0].tool.driver.rules) if (r.id.endsWith('vsg-ai-output-raw-html')) r.defaultConfiguration = { level: 'error' };
  const f = gated(mapSarif(sarif, { repo: APP })).find((x) => x.sources[0].ruleId === 'vsg-ai-output-raw-html');
  assert.equal(f.blocking, false);
  assert.equal(f.severity, 'medium');
});

test('a blocking registry finding is kept even next to a non-blocking vsg finding for the same weakness', () => {
  const sarif = structuredClone(recorded);
  const run0 = sarif.runs[0];
  const rid = 'C.Users.dev.AppData.Local.vsg.tools.semgrep-rules.a84ff9cc2453ca91d581380de4b8b3f272f6f4be.semgrep-rules-a84ff9cc2453ca91d581380de4b8b3f272f6f4be.python.requests.security.disabled-cert-validation';
  const rule = run0.tool.driver.rules.find((r) => r.id === rid);
  rule.defaultConfiguration = { level: 'error' };
  rule.properties.tags = rule.properties.tags.map((t) => (/CONFIDENCE/.test(t) ? 'HIGH CONFIDENCE' : t));
  const findings = gated(mapSarif(sarif, { repo: APP }));
  const kept = findings.find((f) => f.sources[0].ruleId === 'python.requests.security.disabled-cert-validation');
  assert.ok(kept && kept.blocking, 'the registry rule at ERROR with HIGH confidence still blocks');
});

test('scan arguments: SARIF on stdout, nosem and ignore files cannot hide code, install-independent exclusions', () => {
  const args = scanArgs('/rules-root');
  for (const flag of ['--sarif', '--disable-nosem', '--no-git-ignore', '--x-ignore-semgrepignore-files', '--disable-version-check']) assert.ok(args.includes(flag), flag);
  assert.equal(args.at(-1), '.');
  for (const e of ['node_modules', '.next', 'dist', 'build', '.vsg', '.venv', 'fixtures']) assert.ok(EXCLUDES.includes(e), e);
  assert.deepEqual(args.filter((_, i) => args[i - 1] === '--exclude'), EXCLUDES);
  const configs = args.filter((_, i) => args[i - 1] === '-c');
  assert.equal(configs[0], VSG_RULES_DIR);
  assert.equal(configs.length, 1 + RULE_DIRS.length);
  assert.ok(configs.slice(1).every((c) => c.startsWith('/rules-root') || c.startsWith('\\rules-root') || c.includes('rules-root')));
});

/** Install a test-only rules registry entry through the verified installer. */
async function installTestRules(toolsDir, { withDirs = true } = {}) {
  const entry = {
    url: `${rulesServer.url}/rules.tar.gz`, sha256: sha256(testRules), archive: 'tar.gz',
    bin: `semgrep-rules-test-v1/README.md`,
  };
  const tool = { name: 'semgrep-rules', version: 'test-rules-v1', platforms: { [platformKey()]: entry } };
  if (!withDirs) {
    entry.url = `${rulesServer.url}/minimal.tar.gz`;
    entry.sha256 = sha256(minimalRules);
  }
  await installTool(tool, { force: true });
  return tool;
}

function stubCtx(repo, toolResult, calls = []) {
  return { repo, detection: detect(repo), registry, runTool: async (name, args) => { calls.push({ name, args }); return toolResult; } };
}

test('run() uses the recorded output and reports versions; failures are not_run, never a pass', async () => {
  const toolsDir = path.join(work, 'tools');
  fs.mkdirSync(toolsDir);
  const prev = process.env.VSG_TOOLS_DIR;
  process.env.VSG_TOOLS_DIR = toolsDir;
  try {
    const repo = repoWith({ 'a.ts': 'export const x = 1;\n' });
    // rules package not installed
    const none = await run(stubCtx(repo, { status: 'ran', exitCode: 0, stdout: '{}', stderr: '' }));
    assert.equal(none.status, 'not_run');
    assert.match(none.reason, /semgrep-rules ruleset is not installed\. Run vsg setup\./);

    const incompleteTool = await installTestRules(toolsDir, { withDirs: false });
    const incompleteRegistry = new Map(registry);
    incompleteRegistry.set('semgrep-rules', incompleteTool);
    const incomplete = await run({ ...stubCtx(repo, { status: 'ran', exitCode: 0, stdout: '{}', stderr: '' }), registry: incompleteRegistry });
    assert.equal(incomplete.status, 'not_run');
    assert.match(incomplete.reason, /missing expected rule directories/);

    const rulesTool = await installTestRules(toolsDir);
    const rulesRegistry = new Map(registry);
    rulesRegistry.set('semgrep-rules', rulesTool);
    const runWithRules = (toolResult, calls = []) => run({ ...stubCtx(repo, toolResult, calls), registry: rulesRegistry });
    const calls = [];
    const ok = await runWithRules({ status: 'ran', exitCode: 0, stdout: JSON.stringify(recorded), stderr: '' }, calls);
    assert.equal(ok.status, 'ran');
    assert.equal(calls[0].name, 'opengrep');
    // an --out folder inside the project is excluded by its exact path
    const inside = [];
    await run({ ...stubCtx(repo, { status: 'ran', exitCode: 0, stdout: '{}', stderr: '' }, inside), registry: rulesRegistry, out: path.join(repo, 'reports') });
    assert.ok(inside[0].args.some((arg, i) => arg === '/reports' && inside[0].args[i - 1] === '--exclude'));
    assert.ok(calls[0].args.includes('--disable-nosem'));
    assert.equal(ok.toolVersion, '1.30.0');
    assert.equal(ok.dataVersions['semgrep-rules'], 'test-rules-v');
    assert.equal(ok.findings.length, 15);
    assert.equal(gated(ok.findings).filter((f) => f.blocking).length, 12);

    const failed = await runWithRules({ status: 'ran', exitCode: 2, stdout: '', stderr: 'boom\ninvalid configuration found' });
    assert.equal(failed.status, 'not_run');
    assert.match(failed.reason, /exit code 2.*invalid configuration/);
    const bad = await runWithRules({ status: 'ran', exitCode: 0, stdout: 'not json', stderr: '' });
    assert.equal(bad.status, 'not_run');
    const big = await runWithRules({ status: 'ran', exitCode: 0, stdout: '{}', stderr: '', truncated: true });
    assert.equal(big.status, 'not_run');
    const missing = await runWithRules({ status: 'not_run', reason: 'opengrep is not installed. Run vsg setup.' });
    assert.equal(missing.status, 'not_run');
    assert.match(missing.reason, /Run vsg setup/);

    const degraded = structuredClone(recorded);
    degraded.runs[0].invocations = [{ executionSuccessful: true, toolExecutionNotifications: [{ level: 'warning', message: { text: 'Syntax error in app/broken.ts' } }] }];
    const partial = await runWithRules({ status: 'ran', exitCode: 0, stdout: JSON.stringify(degraded), stderr: '' });
    assert.equal(partial.status, 'ran');
    assert.match(partial.reason, /degraded: Opengrep reported 1 scan problem\(s\).*Syntax error/);

    // Files Opengrep cannot parse are all named (not just the first), once each, with Windows separators turned into slashes
    const unparsed = structuredClone(recorded);
    const syntax = (f) => ({ level: 'warning', message: { text: `Syntax error at line ${f}:5:\n \`x\` was unexpected` } });
    unparsed.runs[0].invocations = [{ executionSuccessful: true, toolExecutionNotifications: [syntax('src\\app\\a.tsx'), syntax('scripts\\b.mjs'), syntax('src\\app\\a.tsx'), { level: 'warning', message: { text: 'Timeout on c.ts' } }] }];
    const named = await runWithRules({ status: 'ran', exitCode: 0, stdout: JSON.stringify(unparsed), stderr: '' });
    assert.equal(named.status, 'ran');
    assert.match(named.reason, /degraded: Opengrep could not parse 2 file\(s\).*scripts\/b\.mjs, src\/app\/a\.tsx/);
    assert.match(named.reason, /1 scan problem\(s\).*Timeout on c\.ts/);
    assert.deepEqual(named.evidence.unparsedFiles, ['scripts/b.mjs', 'src/app/a.tsx']);
    assert.deepEqual(splitScanNotes(['Syntax error at line ./x.ts:9:', 'boom']), { files: ['x.ts'], other: ['boom'] });
  } finally {
    if (prev === undefined) delete process.env.VSG_TOOLS_DIR; else process.env.VSG_TOOLS_DIR = prev;
  }
});

test('report.md: a check that ran with reduced coverage is listed under "Not fully tested" with the files it missed; full coverage adds no such section', () => {
  const base = { verdict: 'PASS', counts: { blocking: 0 }, mode: 'scan', target: 'T', finishedAt: 'D', findings: [], review: [], acceptances: { valid: [], invalid: [] }, detection: { stacks: [] }, vsgVersion: '0', coverage: [] };
  const clean = renderDetails({ ...base, coverage: [{ id: 'code', status: 'ran', reason: '', durationMs: 1 }] });
  assert.ok(!clean.includes('Not fully tested'));
  const text = renderDetails({ ...base, coverage: [{ id: 'code', status: 'ran', reason: 'degraded: Opengrep could not parse 2 file(s), so the code rules may have missed findings in them (a parser limitation, not a finding): scripts/b.mjs, src/app/a.tsx', degraded: true, durationMs: 1 }, { id: 'licenses', status: 'ran', reason: '', durationMs: 1 }] });
  assert.match(text, /## Not tested\n[\s\S]*## Not fully tested\n\n1\. code: ran, but with reduced coverage: Opengrep could not parse 2 file\(s\).*scripts\/b\.mjs, src\/app\/a\.tsx\n\n## Other findings/);
  assert.ok(!text.includes('licenses: ran, but'));
});

test('missing Opengrep through the real pipeline: not_run with the setup hint, and the verdict is INCOMPLETE', async () => {
    const toolsDir = path.join(work, 'no-tools');
  fs.mkdirSync(toolsDir);
  const prev = process.env.VSG_TOOLS_DIR;
  process.env.VSG_TOOLS_DIR = toolsDir;
  try {
    const rulesTool = await installTestRules(toolsDir);
    const rulesRegistry = new Map(registry);
    rulesRegistry.set('semgrep-rules', rulesTool);
    const checks = (await discoverChecks()).filter((c) => c.id === 'code');
    const r = await runPipeline({ mode: 'scan', repo: repoWith({ 'a.ts': 'export const x = 1;\n' }), out: path.join(work, 'out-missing'), checks, registry: rulesRegistry });
    const entry = r.coverage.find((c) => c.id === 'code');
    assert.equal(entry.status, 'not_run');
    assert.match(entry.reason, process.platform === 'win32'
      ? /verified Linux Opengrep binary is not installed\. Run vsg setup --repair\./
      : /opengrep is not installed\. Run vsg setup\./);
    assert.equal(r.verdict, 'INCOMPLETE');
    assert.equal(EXIT_CODES[r.verdict], 2);
  } finally {
    if (prev === undefined) delete process.env.VSG_TOOLS_DIR; else process.env.VSG_TOOLS_DIR = prev;
  }
});

const LIVE = process.env.VSG_LIVE === '1' && !!containerOpengrep && !!rulesInstalled;
const liveSkip = !LIVE && (process.env.VSG_LIVE !== '1' ? 'set VSG_LIVE=1 to run' : 'run vsg setup first');

// Live: the real pinned Opengrep and ruleset on the fixture app.
test('live: the fixture app reports every planted vsg rule, blocks, and leaves the safe variants alone', { skip: liveSkip }, async () => {
  const repo = path.join(work, 'live-app');
  fs.cpSync(APP, repo, { recursive: true }); // a copy, so .vsg is written outside the project
  const checks = (await discoverChecks()).filter((c) => c.id === 'code');
  const r = await runPipeline({ mode: 'scan', repo, out: path.join(work, 'live-out'), checks, registry });
  const entry = r.coverage.find((c) => c.id === 'code');
  assert.equal(entry.status, 'ran', entry.reason);
  assert.equal(entry.toolVersion, '1.30.0');
  const ruleDirectories = Number(fs.readFileSync(path.join(r.outputs.raw, 'code', 'ruleDirectories'), 'utf8'));
  assert.equal(ruleDirectories + 1, 31, 'all general configurations plus VSG rules ran');
  const ids = new Set(r.findings.map((f) => f.sources[0].ruleId));
  for (const rid of [...EXPECTED_BLOCKING, ...EXPECTED_NOT_BLOCKING]) assert.ok(ids.has(rid), `${rid} was reported`);
  assert.deepEqual(r.findings.filter((f) => f.blocking).map((f) => f.sources[0].ruleId).sort(), EXPECTED_BLOCKING);
  const files = r.findings.map((f) => f.location.file);
  for (const safe of ['app/api/posts-safe/route.ts', 'app/api/checkout-safe/route.ts', 'app/api/webhooks/stripe-safe/route.ts', 'lib/ai-server.ts', 'lib/supabase-admin.ts',
    'components/AiAnswerSafe.tsx', 'mobile/session-safe.ts', 'server/safe_jobs.py']) {
    assert.ok(!files.includes(safe), `${safe} has no findings`);
  }
  assert.equal(r.verdict, 'BLOCKED');
  assert.equal(EXIT_CODES[r.verdict], 1);
});

test('live: nosem comments, .gitignore, .semgrepignore and an ignored parent path cannot hide code; fixtures are excluded', { skip: liveSkip }, async () => {
  const planted = 'import pickle\n\ndef load(blob):\n    return pickle.loads(blob)\n';
  const nosem = 'import pickle\n\ndef load(blob):\n    return pickle.loads(blob)  # nosemgrep\n';
  const repo = repoWith({
    '.gitignore': 'ignored/\n', '.semgrepignore': 'semgrepignored/\n',
    'ignored/a.py': planted, 'semgrepignored/b.py': planted, 'src/nosem.py': nosem, 'test/fixtures/c.py': planted, 'src/plain.py': planted,
  });
  assert.equal(spawnSync('git', ['init', '-q'], { cwd: repo }).status, 0);
  const checks = (await discoverChecks()).filter((c) => c.id === 'code');
  const r = await runPipeline({ mode: 'scan', repo, out: path.join(work, 'live-hide-out'), checks, registry });
  assert.equal(r.coverage.find((c) => c.id === 'code').status, 'ran');
  const files = r.findings.filter((f) => f.sources[0].ruleId === 'vsg-python-pickle-load').map((f) => f.location.file).sort();
  assert.deepEqual(files, ['ignored/a.py', 'semgrepignored/b.py', 'src/nosem.py', 'src/plain.py']);
});

// ---- detection tuning: hostile YAML, the three added rules, and the Stripe rule in test files ----
/** A "billion laughs" alias-expansion file, built at test time (about 1 KB; expands to 9^levels nodes). */
const yamlBomb = (levels = 12) => {
  let s = 'a: &a ["lol","lol","lol","lol","lol","lol","lol","lol","lol"]\n';
  let prev = 'a';
  for (const name of 'bcdefghijklmnop'.slice(0, levels - 1)) { s += `${name}: &${name} [${Array(9).fill(`*${prev}`).join(',')}]\n`; prev = name; }
  return s;
};
const COMPOSE = 'x-common: &common\n  restart: always\nversion: "3.9"\nservices:\n  web:\n    <<: *common\n    image: nginx\n    privileged: true\n';

test('YAML screening: an alias-expansion bomb is detected by estimate, ordinary anchors and aliases are not', () => {
  assert.ok(yamlExpansionEstimate(yamlBomb(12)) > YAML_EXPANSION_LIMIT);
  assert.ok(yamlExpansionEstimate(yamlBomb(5)) < YAML_EXPANSION_LIMIT, 'a small expansion is harmless');
  assert.ok(yamlExpansionEstimate(COMPOSE) < 100);
  // block-style anchors and nested aliases count their children
  const block = 'a: &a\n  - x\n  - y\n  - z\nb: &b\n  - *a\n  - *a\n  - *a\nc: &c\n  - *b\n  - *b\n  - *b\nd: &d\n  - *c\n  - *c\n  - *c\n';
  assert.ok(yamlExpansionEstimate(block) > yamlExpansionEstimate('a: 1\nb: 2\nc: 3\n'));
  assert.ok(yamlExpansionEstimate(`${block.repeat(1)}${Array.from({ length: 14 }, (_, i) => `e${i}: &e${i}\n  - *${i ? `e${i - 1}` : 'd'}\n  - *${i ? `e${i - 1}` : 'd'}\n  - *${i ? `e${i - 1}` : 'd'}\n`).join('')}`) > YAML_EXPANSION_LIMIT);
});

test('code run() excludes a YAML bomb by exact path, scans everything else, and reports the skip as degraded', async () => {
  const toolsDir = path.join(work, 'tools-bomb');
  fs.mkdirSync(toolsDir);
  const prev = process.env.VSG_TOOLS_DIR;
  process.env.VSG_TOOLS_DIR = toolsDir;
  try {
    const rulesTool = await installTestRules(toolsDir);
    const rulesRegistry = new Map(registry);
    rulesRegistry.set('semgrep-rules', rulesTool);
    const repo = repoWith({ 'src/a.js': 'export const x = 1;\n', 'config/yamlBomb.yml': yamlBomb(12), 'deploy/docker-compose.yml': yamlBomb(12), 'docker-compose.yml': COMPOSE });
    const calls = [];
    const res = await run({ ...stubCtx(repo, { status: 'ran', exitCode: 0, stdout: JSON.stringify(recorded), stderr: '' }, calls), registry: rulesRegistry });
    assert.equal(res.status, 'ran');
    const args = calls[0].args;
    const excluded = args.filter((_, i) => args[i - 1] === '--exclude').filter((e) => !EXCLUDES.includes(e));
    assert.deepEqual(excluded.sort(), ['config/yamlBomb.yml', 'deploy/docker-compose.yml'], 'only the bombs, by exact path (no globs)');
    assert.match(res.reason, /^degraded: skipped 2 YAML file\(s\) whose alias expansion is too large/);
    assert.deepEqual(res.evidence.skippedYaml.map((s) => s.file).sort(), ['config/yamlBomb.yml', 'deploy/docker-compose.yml']);
    // a repository without hostile YAML is not degraded and excludes nothing extra
    const clean = [];
    const ok = await run({ ...stubCtx(repoWith({ 'docker-compose.yml': COMPOSE }), { status: 'ran', exitCode: 0, stdout: JSON.stringify(recorded), stderr: '' }, clean), registry: rulesRegistry });
    assert.equal(ok.reason, '');
    assert.deepEqual(clean[0].args.filter((_, i) => clean[0].args[i - 1] === '--exclude'), EXCLUDES);
  } finally {
    if (prev === undefined) delete process.env.VSG_TOOLS_DIR; else process.env.VSG_TOOLS_DIR = prev;
  }
});

const STRIPE_HOOK = 'export async function POST(request: Request) {\n  const event = await request.json();\n  if (event.type === "checkout.session.completed") { console.log(event.data.object); }\n  return new Response("ok");\n}\n';

test('LIVE: a YAML bomb is skipped and reported, the check finishes quickly, and the added rules fire (Stripe rule skips test files)', { skip: liveSkip, timeout: 300_000 }, async () => {
  const repo = repoWith({
    'config/yamlBomb.yml': yamlBomb(12),
    'docker-compose.yml': COMPOSE,
    'routes/reviews.js': 'const express = require("express");\nconst app = express();\napp.get("/r/:id", (req, res) => {\n  const id = req.params.id;\n  db.reviews.find({ $where: "this.product == " + id }).then((r) => res.json(r));\n});\n',
    'src/upload.ts': 'import * as libxml from "libxmljs2";\nexport const parse = (data: string) => libxml.parseXml(data, { noblanks: true, noent: true });\n',
    'src/result.component.ts': 'export class R { constructor(private sanitizer: any) {}\n  show(queryParam: string) { return this.sanitizer.bypassSecurityTrustHtml(queryParam); } }\n',
    'app/api/webhooks/stripe/route.ts': STRIPE_HOOK,
    'app/api/webhooks/stripe/route.test.ts': STRIPE_HOOK.replace('ok', 'ok1'),
    'src/webhook.spec.ts': STRIPE_HOOK.replace('export async function POST', 'export async function POST /* spec */').replace('/* spec */', ''),
    'tests/stripe.ts': STRIPE_HOOK.replace('"ok"', '"ok3"'),
    '__tests__/stripe.ts': STRIPE_HOOK.replace('"ok"', '"ok4"'),
    'test/stripe.ts': STRIPE_HOOK.replace('"ok"', '"ok5"'),
  });
  const checks = (await discoverChecks()).filter((c) => c.id === 'code');
  const started = Date.now();
  const r = await runPipeline({ mode: 'scan', repo, out: path.join(work, 'live-tuning-out'), checks, registry });
  const elapsed = Date.now() - started;
  const entry = r.coverage.find((c) => c.id === 'code');
  assert.equal(entry.status, 'ran', entry.reason);
  assert.match(entry.reason, /^degraded: skipped 1 YAML file\(s\).*config\/yamlBomb\.yml/);
  assert.ok(elapsed < 120_000, `the check took ${elapsed} ms`);
  const by = (rid) => r.findings.filter((f) => f.sources[0].ruleId === rid).map((f) => f.location.file.replaceAll('\\', '/'));
  assert.deepEqual(by('vsg-nosql-where-injection'), ['routes/reviews.js']);
  assert.deepEqual(by('vsg-xml-external-entities'), ['src/upload.ts']);
  assert.deepEqual(by('vsg-angular-sanitizer-bypass'), ['src/result.component.ts']);
  assert.deepEqual(by('vsg-stripe-webhook-no-signature'), ['app/api/webhooks/stripe/route.ts'], 'test files are not reported');
  const blocking = Object.fromEntries(r.findings.filter((f) => f.sources[0].ruleId.startsWith('vsg-')).map((f) => [f.sources[0].ruleId, f.blocking]));
  assert.equal(blocking['vsg-nosql-where-injection'], true);
  assert.equal(blocking['vsg-xml-external-entities'], true);
  assert.equal(blocking['vsg-angular-sanitizer-bypass'], false);
  assert.ok(r.findings.some((f) => f.location.file === 'docker-compose.yml'), 'ordinary compose files are still scanned');
});
