// Runner tests with env-dump, sleeping and marker stubs. Stub tools are Node scripts launched via process.execPath.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { runProcess } from '../src/core/runner.mjs';
import { runPipeline } from '../src/core/pipeline.mjs';
import { cleanStubs, rm, tmp, writeMarkerRepo, writeStubChecks } from './helpers/index.mjs';
import { discoverChecks } from '../src/core/checks.mjs';
import { ALWAYS_SCAN_OFFLINE } from './helpers/required.mjs';

// These tests cover the tool-backed checks, which are part of the extended profile (--extended).
process.env.VSG_EXTENDED = '1';

let work;
before(() => { work = tmp('vsg-runner-'); });
after(() => rm(work));

const script = (name, body) => { const f = path.join(work, name); fs.writeFileSync(f, body); return f; };

test('environment allowlist: parent secrets never reach the tool, named variables do', async () => {
  const dump = script('envdump.mjs', 'process.stdout.write(JSON.stringify(process.env));');
  Object.assign(process.env, { VSG_TEST_SECRET_TOKEN: 'tok-123', AWS_SECRET_ACCESS_KEY: 'aws-456', OPENAI_API_KEY: 'sk-789', VSG_TEST_ALLOWED: 'named-ok' });
  try {
    const r = await runProcess({ command: process.execPath, args: [dump], envNames: ['VSG_TEST_ALLOWED'], extraEnv: { EXPLICIT: '1' } });
    assert.equal(r.status, 'ran');
    assert.equal(r.exitCode, 0);
    const env = JSON.parse(r.stdout);
    assert.equal(env.VSG_TEST_SECRET_TOKEN, undefined);
    assert.equal(env.AWS_SECRET_ACCESS_KEY, undefined);
    assert.equal(env.OPENAI_API_KEY, undefined);
    assert.equal(env.VSG_TEST_ALLOWED, 'named-ok');
    assert.equal(env.EXPLICIT, '1');
    assert.ok(Object.keys(env).some((k) => k.toUpperCase() === 'PATH'), 'PATH is inherited');
    assert.ok(!r.stdout.includes('tok-123') && !r.stdout.includes('aws-456'));
  } finally {
    for (const k of ['VSG_TEST_SECRET_TOKEN', 'AWS_SECRET_ACCESS_KEY', 'OPENAI_API_KEY', 'VSG_TEST_ALLOWED']) delete process.env[k];
  }
});

test('a tool that exceeds its timeout is killed (process tree) and recorded as not_run', async () => {
  const pidFile = path.join(work, 'child.pid');
  const sleeper = script('sleeper.mjs', `
    import { spawn } from 'node:child_process';
    import fs from 'node:fs';
    const child = spawn(process.execPath, ['-e', 'setTimeout(()=>{}, 60000)'], { stdio: 'ignore' });
    fs.writeFileSync(${JSON.stringify(pidFile)}, String(child.pid));
    setTimeout(() => {}, 60000);`);
  const started = Date.now();
  const r = await runProcess({ command: process.execPath, args: [sleeper], timeoutMs: 1500 });
  assert.equal(r.status, 'not_run');
  assert.match(r.reason, /timed out after 1\.5s/);
  assert.ok(Date.now() - started < 15_000);
  await new Promise((resolve) => setTimeout(resolve, 500));
  const childPid = Number(fs.readFileSync(pidFile, 'utf8'));
  let alive = true;
  try { process.kill(childPid, 0); } catch { alive = false; }
  assert.equal(alive, false, 'grandchild process was killed with the tree');
});

test('missing command is not_run, non-zero exit is ran with the exit code, args stay literal', async () => {
  const missing = await runProcess({ command: path.join(work, 'does-not-exist'), args: [] });
  assert.equal(missing.status, 'not_run');
  const echo = script('echo.mjs', 'process.stdout.write(JSON.stringify(process.argv.slice(2))); process.exit(7);');
  const injected = '& echo pwned; $(rm -rf /) "quoted"';
  const r = await runProcess({ command: process.execPath, args: [echo, injected] });
  assert.equal(r.status, 'ran');
  assert.equal(r.exitCode, 7);
  assert.deepEqual(JSON.parse(r.stdout), [injected]);
});

test('vsg scan never runs repository code: package.json scripts leave no marker', async () => {
  const repo = path.join(work, 'marker-repo');
  fs.mkdirSync(repo);
  const marker = writeMarkerRepo(repo);
  const checkDir = path.join(work, 'marker-checks');
  const base = cleanStubs();
  const anyStub = Object.values(base)[0];
  writeStubChecks(checkDir, { ...Object.fromEntries(ALWAYS_SCAN_OFFLINE.map((id) => [id, anyStub])), ...base });
  const checks = await discoverChecks([checkDir]);
  // Offline: this test is about project scripts, not about dependency lookups.
  const result = await runPipeline({ mode: 'scan', repo, checks, flags: { offline: true } });
  assert.equal(result.verdict, 'PASS', JSON.stringify(result.coverage.filter((c) => c.status !== 'ran')));
  assert.equal(fs.existsSync(marker), false);
  assert.equal(fs.existsSync(path.join(repo, 'node_modules')), false, 'nothing was installed');
});

test('a command that cannot be spawned synchronously is not_run, not a crash', async () => {
  const r = await runProcess({ command: '', args: [] });
  assert.equal(r.status, 'not_run');
  assert.match(r.reason, /could not start/);
});

const alive = (pid) => { try { process.kill(pid, 0); return true; } catch { return false; } };
const gone = async (pid) => { for (let i = 0; i < 50 && alive(pid); i++) await new Promise((r) => setTimeout(r, 100)); return !alive(pid); };
const CHILD = "const c = require('node:child_process').spawn(process.execPath, ['-e', 'setInterval(() => {}, 1000)'], { stdio: 'inherit' }); console.log('child ' + c.pid);";

test('a program that ends while something it started holds the output is not waited for, and that is ended too', async () => {
  const started = Date.now();
  const r = await runProcess({ command: process.execPath, args: ['-e', `${CHILD} c.unref(); setTimeout(() => process.exit(0), 200);`], timeoutMs: 60_000 });
  assert.equal(r.status, 'ran');
  assert.equal(r.exitCode, 0);
  assert.ok(Date.now() - started < 30_000, 'it did not wait for the time limit');
  assert.equal(await gone(Number(/child (\d+)/.exec(r.stdout)[1])), true);
});

test('the time limit ends the whole tree of a program that hangs', async () => {
  const r = await runProcess({ command: process.execPath, args: ['-e', `${CHILD} setInterval(() => {}, 1000);`], timeoutMs: 1500 });
  assert.equal(r.status, 'not_run');
  assert.match(r.reason, /timed out/);
  assert.equal(await gone(Number(/child (\d+)/.exec(r.stdout)[1])), true);
});

test('with onStdin the input stays open for one message after another', async () => {
  let stdin;
  const got = [];
  const r = await runProcess({
    command: process.execPath, args: ['-e', "require('node:readline').createInterface({ input: process.stdin }).on('line', (l) => console.log('got ' + l));"], timeoutMs: 20_000,
    onStdin: (s) => { stdin = s; s.write('one\n'); }, onStdout: (d) => { got.push(String(d).trim()); if (got.length === 1) stdin.write('two\n'); else stdin.end(); },
  });
  assert.equal(r.status, 'ran');
  assert.deepEqual(got, ['got one', 'got two']);
});
