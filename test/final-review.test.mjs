// Regression tests for the independent final review (v1.0.0). One test per finding; each failed before its fix.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { acceptanceProblem, loadAcceptances } from '../src/core/accept.mjs';
import { discoverChecks } from '../src/core/checks.mjs';
import { vfetch } from '../src/core/fetch.mjs';
import { makeFinding, sha256 } from '../src/core/findings.mjs';
import { installTool, resolveTool } from '../src/core/installer.mjs';
import { runPipeline } from '../src/core/pipeline.mjs';
import { platformKey } from '../src/core/paths.mjs';
import { runProcess } from '../src/core/runner.mjs';
import { resolveInvocation } from '../src/agent/exec.mjs';
import { createSession } from '../src/live/session.mjs';
import { makeSecrets, rm, serve, tmp } from './helpers/index.mjs';

let work;
before(() => { work = tmp('vsg-final-review-'); });
after(() => rm(work));

const FP = 'a'.repeat(64);
const accept = (over = {}) => ({ fingerprint: FP, reason: 'a false positive in a test', approvedBy: 'Sam Rivera', approvedAt: '2026-10-01', expires: '2026-11-15', ...over });
const redirect = (location) => new Response(null, { status: 302, headers: { location } });

/** Polls until the process is gone (or the wait ends). */
async function gone(pid, waitMs = 5000) {
  const end = Date.now() + waitMs;
  for (;;) {
    try { process.kill(pid, 0); } catch { return true; }
    if (Date.now() > end) return false;
    await new Promise((r) => setTimeout(r, 50));
  }
}
const killQuietly = (pid) => { try { process.kill(pid, 'SIGKILL'); } catch { /* already gone */ } };
async function waitForFile(file, waitMs = 5000) {
  const end = Date.now() + waitMs;
  while (!fs.existsSync(file) || !fs.readFileSync(file, 'utf8')) {
    if (Date.now() > end) throw new Error(`${file} never appeared`);
    await new Promise((r) => setTimeout(r, 25));
  }
  return fs.readFileSync(file, 'utf8');
}

// 1
test('review 1: an acceptance dated in the future is invalid (one day of clock skew allowed)', () => {
  const now = Date.parse('2026-10-06T12:00:00Z');
  assert.match(acceptanceProblem(accept({ approvedAt: '2026-10-20', expires: '2026-11-15' }), now), /approvedAt is in the future/);
  assert.equal(acceptanceProblem(accept({ approvedAt: '2026-10-07', expires: '2026-11-15' }), now), null, 'within a day of skew');
  assert.equal(acceptanceProblem(accept(), now), null);
  const repo = path.join(work, 'accept-repo');
  fs.mkdirSync(repo);
  // a year in the future: expires within 90 days of approvedAt, so only the future check can reject it
  fs.writeFileSync(path.join(repo, 'vsg.accept.json'), JSON.stringify([accept({ approvedAt: '2027-10-01', expires: '2027-11-15' })]));
  const { valid, invalid } = loadAcceptances(repo, { now });
  assert.equal(valid.length, 0);
  assert.match(invalid[0].problem, /in the future/);
});

// 2
test('review 2: strictHosts allows only allowHosts; a redirect off them is returned, not followed', async () => {
  const calls = [];
  const fetchImpl = async (u) => { calls.push(u); return calls.length === 1 ? redirect('https://github.com/somewhere') : new Response('hi'); };
  const base = { allowHosts: ['127.0.0.1:9'], retries: 0, fetchImpl };
  await vfetch('http://127.0.0.1:9/a', { ...base }); // lax: a documented host is a fine redirect target
  assert.equal(calls.length, 2, 'without strictHosts the redirect to a documented host is followed');
  calls.length = 0;
  const strict = await vfetch('http://127.0.0.1:9/a', { ...base, strictHosts: true, fetchImpl: async (u) => { calls.push(u); return redirect('https://github.com/somewhere'); } });
  assert.equal(strict.status, 302);
  assert.equal(calls.length, 1, 'the redirect was not followed');
  await assert.rejects(vfetch('https://api.osv.dev/x', { ...base, strictHosts: true }), /not an allowed endpoint/, 'documented hosts are not allowed in strict mode');
});

test('review 2: a live session never follows a redirect to a documented host; the 3xx is what the check sees', async () => {
  const calls = [];
  const fetchImpl = async (u) => { calls.push(String(u)); return redirect('https://github.com/x'); };
  const s = createSession({ origin: 'http://127.0.0.1:9', url: 'http://127.0.0.1:9/', rps: 1000, fetchImpl });
  const r = await s.get('/start');
  assert.equal(r.status, 302);
  assert.equal(r.headers.get('location'), 'https://github.com/x');
  assert.deepEqual(calls, ['http://127.0.0.1:9/start']);
});

// 3
test('review 3: credentials are dropped when a redirect changes origin, kept on a same-origin redirect', async () => {
  const seen = [];
  const fetchImpl = async (u, init) => {
    seen.push({ u: String(u), headers: init.headers });
    if (String(u).endsWith('/a')) return redirect('http://127.0.0.1:2222/b'); // other origin
    if (String(u).endsWith('/s1')) return redirect('/s2'); // same origin
    return new Response('ok');
  };
  const headers = { Authorization: 'Bearer x', COOKIE: 'a=b', 'Proxy-Authorization': 'p', apikey: 'k', 'X-Api-Key': 'k2', Accept: '*/*' };
  const opts = { allowHosts: ['127.0.0.1:1111', '127.0.0.1:2222'], headers, retries: 0, fetchImpl };
  await vfetch('http://127.0.0.1:1111/a', opts);
  assert.equal(Object.keys(seen[0].headers).length, 6);
  assert.deepEqual(seen[1].headers, { Accept: '*/*' });
  seen.length = 0;
  await vfetch('http://127.0.0.1:1111/s1', opts);
  assert.equal(Object.keys(seen[1].headers).length, 6, 'same origin keeps them');
});

// 4
test('review 4: titles and URLs are scrubbed, and the fingerprint is computed from the scrubbed values', () => {
  const secret = makeSecrets().github;
  const raw = (url, title = 'Exposed value') => ({ title, category: 'live', severity: 'low', key: 'k', location: { url } });
  const a = makeFinding(raw('https://user:hunter2pass@app.example.com/cb?token=abc123def&page=2&Api_Key=zzz999#access_token=frag777'), 'x');
  const text = JSON.stringify(a);
  for (const leak of ['hunter2pass', 'abc123def', 'zzz999', 'frag777', 'user:']) assert.ok(!text.includes(leak), `${leak} must not appear`);
  assert.match(a.location.url, /^https:\/\/app\.example\.com\/cb\?token=REDACTED&page=2&Api_Key=REDACTED#access_token=REDACTED$/);
  const b = makeFinding(raw('https://app.example.com/cb?token=a-different-token&page=2&Api_Key=other#access_token=other'), 'x');
  assert.equal(a.fingerprint, b.fingerprint, 'a rotated token does not change the fingerprint');
  const plain = makeFinding(raw('https://app.example.com/plain?x=1'), 'x');
  assert.equal(plain.location.url, 'https://app.example.com/plain?x=1', 'ordinary URLs are untouched');

  const titled = makeFinding({ title: `Key ${secret} in page`, category: 'live', severity: 'low' }, 'x');
  assert.ok(!titled.title.includes(secret));
  const scrubbedTitle = makeFinding({ title: titled.title, category: 'live', severity: 'low' }, 'x');
  assert.equal(titled.fingerprint, scrubbedTitle.fingerprint, 'fingerprint uses the scrubbed title');
});

// 5
async function sleepyCheck(name, body, timeoutSec) {
  const dir = path.join(work, `checks-${name}`);
  fs.mkdirSync(path.join(dir, name), { recursive: true });
  const pidFile = path.join(work, `${name}.pid`);
  const script = path.join(work, `${name}.mjs`);
  fs.writeFileSync(script, `import fs from 'node:fs'; fs.writeFileSync(${JSON.stringify(pidFile)}, String(process.pid)); setInterval(() => {}, 1000);`);
  fs.writeFileSync(path.join(dir, name, 'index.mjs'), `import fs from 'node:fs';
const waitPid = async () => { while (!(fs.existsSync(${JSON.stringify(pidFile)}) && fs.readFileSync(${JSON.stringify(pidFile)}, 'utf8'))) await new Promise((r) => setTimeout(r, 20)); };
export const id = ${JSON.stringify(name)};
export const title = 'Stub';
export const modes = ['scan'];
export const requiredIn = [];
${timeoutSec ? `export const timeoutSec = ${timeoutSec};` : ''}
export const applies = () => true;
const start = (ctx) => ctx.runProcess({ command: process.execPath, args: [${JSON.stringify(script)}], timeoutMs: 120000 });
export async function run(ctx) { ${body} }
`);
  const repo = path.join(work, `repo-${name}`);
  fs.mkdirSync(repo);
  return { checks: await discoverChecks([dir]), repo, pidFile };
}

test('review 5: a check that times out has its scanner process tree killed', async () => {
  const { checks, repo, pidFile } = await sleepyCheck('sleepy', 'return start(ctx);', 1);
  let pid;
  try {
    const r = await runPipeline({ mode: 'scan', repo, checks });
    pid = Number(fs.readFileSync(pidFile, 'utf8'));
    assert.match(r.coverage.find((c) => c.id === 'sleepy').reason, /timed out after 1s/);
    assert.equal(await gone(pid), true, 'the sleeping process is gone');
  } finally { if (pid) killQuietly(pid); }
});

test('review 5: a process a check leaves running is killed when the pipeline finishes', async () => {
  const { checks, repo, pidFile } = await sleepyCheck('leaky', "start(ctx); await waitPid(); return { status: 'ran', findings: [] };");
  let pid;
  try {
    await runPipeline({ mode: 'scan', repo, checks });
    pid = Number(fs.readFileSync(pidFile, 'utf8'));
    assert.equal(await gone(pid), true, 'the leaked process is gone');
  } finally { if (pid) killQuietly(pid); }
});

test('review 5: runProcess stops its process tree when the signal aborts, and does not start when already aborted', async () => {
  const script = path.join(work, 'sig.mjs');
  const pidFile = path.join(work, 'sig.pid');
  fs.writeFileSync(script, `import fs from 'node:fs'; fs.writeFileSync(${JSON.stringify(pidFile)}, String(process.pid)); setInterval(() => {}, 1000);`);
  const ac = new AbortController();
  const running = runProcess({ command: process.execPath, args: [script], signal: ac.signal });
  const pid = Number(await waitForFile(pidFile));
  try {
    ac.abort();
    const r = await running;
    assert.equal(r.status, 'not_run');
    assert.equal(await gone(pid), true);
    assert.match((await runProcess({ command: process.execPath, args: ['-e', '0'], signal: ac.signal })).reason, /cancelled/);
  } finally { killQuietly(pid); }
});

// 6
test('review 6: a repository file with any PATHEXT extension shadows a package-manager shim', { skip: process.platform !== 'win32' }, () => {
  const bin = path.join(work, 'shimbin');
  fs.mkdirSync(bin);
  fs.writeFileSync(path.join(bin, 'fakepm.cmd'), '@echo real');
  const env = { ...process.env, PATH: bin, PATHEXT: '.COM;.EXE;.BAT;.CMD' };
  const repo = path.join(work, 'shim-repo');
  fs.mkdirSync(repo);
  assert.equal(resolveInvocation(['fakepm', 'x'], { repo, env }).error, undefined, 'no shadow file: the shim is used');
  for (const ext of ['.vbs', '.VBE', '.js', '.jse', '.wsf', '.wsh', '.msc', '']) {
    const file = path.join(repo, `fakepm${ext}`);
    fs.writeFileSync(file, '');
    assert.match(resolveInvocation(['fakepm', 'x'], { repo, env }).error ?? '', /would shadow/, `fakepm${ext}`);
    fs.rmSync(file);
  }
  fs.writeFileSync(path.join(repo, 'fakepm.vbs'), '');
  assert.match(resolveInvocation(['fakepm'], { repo, env: { ...env, PATHEXT: '.EXE;.CMD' } }).error ?? '', /would shadow/, 'a narrowed PATHEXT is no protection');
});

// 7
test('review 7: a response larger than maxBytes is cut off while streaming, not buffered whole', async () => {
  let closed = false;
  let sent = 0;
  const s = await serve({
    '/endless': (_req, res) => {
      const chunk = Buffer.alloc(16 * 1024, 120);
      const t = setInterval(() => { sent += chunk.length; res.write(chunk); }, 2);
      res.on('close', () => { closed = true; clearInterval(t); });
    },
  });
  try {
    await assert.rejects(vfetch(`${s.url}/endless`, { allowHosts: [s.host], maxBytes: 100_000, timeoutMs: 20_000, retries: 0 }), /exceeds 100000 bytes/);
    const end = Date.now() + 3000;
    while (!closed && Date.now() < end) await new Promise((r) => setTimeout(r, 20));
    assert.equal(closed, true, 'the connection was dropped');
    assert.ok(sent < 5_000_000);
  } finally { await s.close(); }
});

// 8
test('review 8: a redirect loop after an earlier 5xx still fails with "Too many redirects"', async () => {
  let n = 0;
  const fetchImpl = async (u) => (n++ === 0 ? new Response('boom', { status: 503 }) : redirect(String(u)));
  await assert.rejects(vfetch('http://127.0.0.1:9/loop', { allowHosts: ['127.0.0.1:9'], retries: 1, retryDelayMs: 1, fetchImpl }), /Too many redirects/);
});

// 9
test('review 9: output past maxOutputBytes is not_run, and the process stops producing', async () => {
  const pidFile = path.join(work, 'noisy.pid');
  const script = path.join(work, 'noisy.mjs');
  fs.writeFileSync(script, `import fs from 'node:fs'; fs.writeFileSync(${JSON.stringify(pidFile)}, String(process.pid)); setInterval(() => process.stdout.write('x'.repeat(100000)), 5);`);
  let pid;
  try {
    const r = await runProcess({ command: process.execPath, args: [script], maxOutputBytes: 1024 * 1024, timeoutMs: 60_000 });
    pid = Number(fs.readFileSync(pidFile, 'utf8'));
    assert.equal(r.status, 'not_run');
    assert.match(r.reason, /output exceeded 1 MB/);
    assert.equal(r.truncated, true);
    assert.equal(await gone(pid), true, 'the process was killed');
  } finally { if (pid) killQuietly(pid); }
  const small = await runProcess({ command: process.execPath, args: ['-e', "process.stdout.write('x'.repeat(1000))"], maxOutputBytes: 1024 * 1024 });
  assert.deepEqual([small.status, small.truncated], ['ran', false]);
});

// 10
const rawTool = (name, data, extra = {}) => ({
  name, version: '1.2.3', license: 'MIT', homepage: 'https://example.com', releaseUrl: 'https://example.com/r',
  platforms: { [platformKey()]: { url: `${extra.base}/raw.bin`, sha256: sha256(data), archive: 'none', bin: `${name}.exe` } },
  ...(extra.verify ? { verify: extra.verify } : {}),
});

test('review 10: a failed replacement install leaves the previous install in place', async () => {
  const data = Buffer.from('plain binary');
  const s = await serve({ '/raw.bin': data });
  const saved = process.env.VSG_TOOLS_DIR;
  process.env.VSG_TOOLS_DIR = path.join(work, 'tools');
  const realRename = fs.renameSync;
  try {
    const tool = rawTool('swap', data, { base: s.url });
    await installTool(tool);
    const before = fs.readFileSync(resolveTool(tool).path, 'utf8');

    // 1: the new build fails its version check
    const failing = rawTool('swap', data, { base: s.url, verify: { args: [], expect: 'NEVER-PRINTED' } });
    await assert.rejects(installTool(failing, { force: true }), /version check failed/);
    assert.equal(fs.readFileSync(resolveTool(tool).path, 'utf8'), before, 'old install restored');

    // 2: moving the new install into place fails
    fs.renameSync = (from, to) => { if (String(from).includes('.partial-')) throw new Error('simulated rename failure'); return realRename(from, to); };
    await assert.rejects(installTool(tool, { force: true }), /simulated rename failure/);
    fs.renameSync = realRename;
    assert.equal(fs.readFileSync(resolveTool(tool).path, 'utf8'), before, 'old install restored');

    // 3: success replaces it and leaves no .old or .partial directory behind
    await installTool(tool, { force: true });
    assert.deepEqual(fs.readdirSync(path.join(process.env.VSG_TOOLS_DIR, 'swap')), ['1.2.3']);
  } finally {
    fs.renameSync = realRename;
    if (saved === undefined) delete process.env.VSG_TOOLS_DIR; else process.env.VSG_TOOLS_DIR = saved;
    await s.close();
  }
});
