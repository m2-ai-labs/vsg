// Posture check against recorded GitHub responses served by a local fixture server, plus the no-token path.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import posture, { API, checkPosture, parseGithubRemote, run } from '../src/checks/posture/index.mjs';
import { discoverChecks } from '../src/core/checks.mjs';
import { vfetch } from '../src/core/fetch.mjs';
import { makeFinding } from '../src/core/findings.mjs';
import { applyPolicy } from '../src/core/gate.mjs';
import { runPipeline } from '../src/core/pipeline.mjs';
import { runProcess } from '../src/core/runner.mjs';
import { rm, serve, tmp } from './helpers/index.mjs';

// These tests cover the tool-backed checks, which are part of the extended profile (--extended).
process.env.VSG_EXTENDED = '1';

const TOKEN = `ghp${'_'}${'Zq8Xv3Lm9T'.repeat(4)}`;
let work;
let n = 0;
before(() => { work = tmp('vsg-posture-'); });
after(() => rm(work));

const json = (status, body) => (req, res) => { res.statusCode = status; res.setHeader('content-type', 'application/json'); res.end(body === undefined ? '' : JSON.stringify(body)); };
const O = '/repos/acme/widgets';

// recorded response sets
const INSECURE = {
  [O]: json(200, { default_branch: 'main', security_and_analysis: { secret_scanning: { status: 'disabled' }, secret_scanning_push_protection: { status: 'disabled' } } }),
  [`${O}/branches/main/protection`]: json(404, { message: 'Branch not protected' }),
  [`${O}/vulnerability-alerts`]: json(404, { message: 'Vulnerability alerts are disabled.' }),
  [`${O}/actions/permissions/workflow`]: json(200, { default_workflow_permissions: 'write', can_approve_pull_request_reviews: true }),
};
const HARDENED = {
  [O]: json(200, { default_branch: 'main', security_and_analysis: { secret_scanning: { status: 'enabled' }, secret_scanning_push_protection: { status: 'enabled' } } }),
  [`${O}/branches/main/protection`]: json(200, { required_pull_request_reviews: {} }),
  [`${O}/vulnerability-alerts`]: json(204),
  [`${O}/actions/permissions/workflow`]: json(200, { default_workflow_permissions: 'read' }),
};
const FORBIDDEN = {
  [O]: json(200, { default_branch: 'main' }), // no security_and_analysis: the token lacks admin
  [`${O}/branches/main/protection`]: json(403, { message: 'Resource not accessible by personal access token' }),
  [`${O}/vulnerability-alerts`]: json(403, { message: 'Resource not accessible by personal access token' }),
  [`${O}/actions/permissions/workflow`]: json(403, { message: 'Resource not accessible by personal access token' }),
};

async function withServer(routes, fn) {
  const seen = [];
  const wrapped = Object.fromEntries(Object.entries(routes).map(([p, h]) => [p, (req, res) => { seen.push(req.headers.authorization); return h(req, res); }]));
  const srv = await serve(wrapped);
  const fetchLocal = (url, o) => vfetch(url.replace(API, srv.url), { ...o, allowHosts: [srv.host], retries: 0 });
  try { return await fn({ srv, seen, fetchLocal }); } finally { await srv.close(); }
}

function repoWithRemote(remote) {
  const dir = path.join(work, `r${n++}`);
  fs.mkdirSync(dir);
  execFileSync('git', ['init', '-q'], { cwd: dir });
  if (remote) execFileSync('git', ['remote', 'add', 'origin', remote], { cwd: dir });
  return dir;
}
const ctxFor = (repo, fetch) => ({ repo, fetch, runProcess: (o) => runProcess(o) });
const withToken = async (value, fn) => {
  const saved = { GH_TOKEN: process.env.GH_TOKEN, GITHUB_TOKEN: process.env.GITHUB_TOKEN };
  delete process.env.GH_TOKEN; delete process.env.GITHUB_TOKEN;
  if (value) process.env.GH_TOKEN = value;
  try { return await fn(); } finally { for (const [k, v] of Object.entries(saved)) { if (v === undefined) delete process.env[k]; else process.env[k] = v; } }
};

test('contract: optional (never required), warning-only category', () => {
  assert.equal(posture.id, 'posture');
  assert.deepEqual(posture.requiredIn, []);
});

test('remote parsing: github.com https, ssh and scp forms; credentials ignored; other hosts rejected', () => {
  for (const u of ['https://github.com/acme/widgets.git', 'https://github.com/acme/widgets', 'git@github.com:acme/widgets.git', 'ssh://git@github.com/acme/widgets.git', `https://user:${TOKEN}@github.com/acme/widgets.git`]) {
    assert.deepEqual(parseGithubRemote(u), { owner: 'acme', repo: 'widgets' }, u);
  }
  for (const u of ['https://gitlab.com/acme/widgets.git', 'https://github.com.evil.test/acme/widgets', '', undefined, 'C:/local/repo']) assert.equal(parseGithubRemote(u), null, String(u));
});

test('applies only with a github.com origin', async () => {
  assert.equal(await posture.applies(ctxFor(repoWithRemote('https://github.com/acme/widgets.git'))), true);
  assert.equal((await posture.applies(ctxFor(repoWithRemote()))).applies, false);
  assert.equal((await posture.applies(ctxFor(repoWithRemote('https://example.test/acme/widgets.git')))).applies, false);
});

test('insecure repository: all four settings are reported, as warnings that never block', async () => {
  await withServer(INSECURE, async ({ seen, fetchLocal }) => {
    const repo = repoWithRemote('https://github.com/acme/widgets.git');
    const res = await withToken(TOKEN, () => run(ctxFor(repo, fetchLocal)));
    assert.equal(res.status, 'ran');
    assert.deepEqual(res.findings.map((f) => f.ruleId).sort(), ['actions-default-write', 'branch-protection', 'dependabot-alerts', 'secret_scanning', 'secret_scanning_push_protection']);
    assert.deepEqual(res.evidence.checked, { branchProtection: 'finding', secret_scanning: 'finding', secret_scanning_push_protection: 'finding', dependabotAlerts: 'finding', actionsTokenPermissions: 'finding' });
    const gated = applyPolicy(res.findings.map((f) => makeFinding(f, 'posture')));
    assert.ok(gated.every((f) => f.category === 'posture' && !f.blocking), 'posture never blocks');
    assert.ok(seen.every((h) => h === `Bearer ${TOKEN}`), 'the token is sent to the API');
    assert.equal(seen.length, 4);
    assert.ok(!JSON.stringify(res).includes(TOKEN), 'the token never appears in the result');
  });
});

test('hardened repository: no findings', async () => {
  await withServer(HARDENED, async ({ fetchLocal }) => {
    const res = await withToken(TOKEN, () => run(ctxFor(repoWithRemote('git@github.com:acme/widgets.git'), fetchLocal)));
    assert.equal(res.status, 'ran');
    assert.deepEqual(res.findings, []);
    assert.ok(Object.values(res.evidence.checked).every((v) => v === 'ok'));
  });
});

test('403 responses give per-item "could not check" notes, not a crash', async () => {
  await withServer(FORBIDDEN, async ({ fetchLocal }) => {
    const res = await withToken(TOKEN, () => run(ctxFor(repoWithRemote('https://github.com/acme/widgets.git'), fetchLocal)));
    assert.equal(res.status, 'ran');
    assert.equal(res.findings.length, 5);
    assert.ok(res.findings.every((f) => f.severity === 'info' && /^Could not check/.test(f.title)));
    assert.match(res.findings.find((f) => /branch protection/.test(f.title)).description, /HTTP 403/);
    assert.ok(Object.values(res.evidence.checked).every((v) => v === 'could not check'));
  });
});

test('a repository the token cannot read makes the check not_run with the status', async () => {
  await withServer({ [O]: json(404, { message: 'Not Found' }) }, async ({ fetchLocal }) => {
    const res = await withToken(TOKEN, () => run(ctxFor(repoWithRemote('https://github.com/acme/widgets.git'), fetchLocal)));
    assert.equal(res.status, 'not_run');
    assert.match(res.reason, /HTTP 404/);
  });
});

test('no token: not_run "no token" without any request', async () => {
  await withServer(HARDENED, async ({ srv, fetchLocal }) => {
    const res = await withToken('', () => run(ctxFor(repoWithRemote('https://github.com/acme/widgets.git'), fetchLocal)));
    assert.equal(res.status, 'not_run');
    assert.match(res.reason, /^no token/);
    assert.equal(srv.hits.length, 0);
  });
});

test('through the pipeline: no token is not_run, optional, and does not change a PASS or leak anything', async () => {
  const repo = repoWithRemote('https://github.com/acme/widgets.git');
  const checks = (await discoverChecks()).filter((c) => c.id === 'posture');
  const r = await withToken('', () => runPipeline({ mode: 'scan', repo, out: path.join(work, `out${n++}`), checks }));
  const c = r.coverage.find((x) => x.id === 'posture');
  assert.equal(c.status, 'not_run');
  assert.equal(c.required, false);
  assert.match(c.reason, /^no token/);
});

test('checkPosture: a 404 that is not "Branch not protected" is not a finding', async () => {
  const get = async (p) => (p === O ? { status: 200, json: { default_branch: 'main' } } : { status: 404, json: { message: 'Not Found' } });
  const { findings, checked } = await checkPosture({ owner: 'acme', repo: 'widgets', get });
  assert.equal(checked.branchProtection, 'could not check');
  assert.equal(checked.dependabotAlerts, 'finding', 'a 404 on vulnerability-alerts means disabled');
  assert.ok(findings.some((f) => f.ruleId === 'dependabot-alerts'));
});
