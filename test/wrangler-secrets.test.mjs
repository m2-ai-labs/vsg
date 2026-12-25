// wrangler-secrets: the fixture set (materialized with synthetic keys), the TOML reader and the git rules.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { after, before, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import check, { isOpaque } from '../src/checks/wrangler-secrets/index.mjs';
import { parseToml } from '../src/checks/wrangler-secrets/toml.mjs';
import { runProcess } from '../src/core/runner.mjs';
import { gitIn } from './helpers/secrets-repo.mjs';
import { needsGit, rm, tmp } from './helpers/index.mjs';
import { checkMaterializedSet, fill, synthetic } from './helpers/synthetic-keys.mjs';

const fixtures = path.join(path.dirname(fileURLToPath(import.meta.url)), 'fixtures', 'checks', 'wrangler-secrets');
let work;
let n = 0;
before(() => { work = tmp('vsg-wrangler-'); });
after(() => rm(work));

const project = (files) => {
  const repo = path.join(work, `r${n++}`);
  for (const [rel, text] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(repo, rel)), { recursive: true });
    fs.writeFileSync(path.join(repo, rel), fill(text));
  }
  return repo;
};
const run = (repo) => check.run({ repo, mode: 'scan', runProcess: (o) => runProcess(o) });
const states = (res) => res.subjects.map((s) => `${s.id} ${s.state}`);

test('fixture set: every case gives its expected result', async () => {
  const { problems } = await checkMaterializedSet(fixtures);
  assert.deepEqual(problems, [], problems.join('\n'));
});

test('contract and applies', () => {
  assert.equal(check.id, 'wrangler-secrets');
  assert.deepEqual(check.modes, ['scan', 'deep', 'release']);
  assert.deepEqual(check.requiredIn, []);
  assert.notEqual(check.extended, true);
  assert.equal(check.applies({ repo: project({ 'package.json': '{}' }) }).applies, false);
  assert.equal(check.applies({ repo: project({ 'docs/wrangler.toml': 'a = 1' }) }).applies, false, 'not beside a package.json');
  assert.equal(check.applies({ repo: project({ 'w/package.json': '{}', 'w/wrangler.jsonc': '{}' }) }), true);
});

test('the TOML reader handles the forms a Workers file uses', () => {
  const { data, lines, errors } = parseToml([
    '# comment', 'name = "api" # trailing', 'vars.A = "1"', '[env."my env".vars]', "B = 'c:\\d'", 'C = """', 'two', 'lines"""', 'D = { E = "f", G = [1, 2,', ' 3] }',
    '[[r2_buckets]]', 'binding = "X"', '[[r2_buckets]]', 'binding = "Y"', 'at = 2026-01-01', 'flag = true', 'esc = "a\\n\\u0041"',
  ].join('\n'));
  assert.equal(errors, 0);
  assert.equal(data.vars.A, '1');
  const env = data.env['my env'].vars;
  assert.deepEqual([env.B, env.C, env.D.E, env.D.G.length], ['c:\\d', 'two\nlines', 'f', 3]);
  assert.deepEqual(data.r2_buckets.map((b) => b.binding), ['X', 'Y']);
  assert.equal(data.r2_buckets[1].esc, 'a\nA');
  assert.equal(lines.get(['env', 'my env', 'vars', 'B'].join('\u0000')), 5);
});

test('a broken line makes the result degraded, without quoting it', async () => {
  const res = await run(project({ 'wrangler.toml': 'name = "api"\n[vars]\nBROKEN = "@@STRIPE_LIVE_1@@\nOK = "@@STRIPE_LIVE_2@@"\n' }));
  assert.match(res.reason, /^degraded: 1 file\(s\).*wrangler\.toml$/);
  assert.equal(res.findings.length, 1);
  assert.ok(!JSON.stringify(res).includes(synthetic('STRIPE_LIVE_1').secret[0].slice(0, 12)));
  const json = await run(project({ 'wrangler.json': '{ "vars": { "K": "@@STRIPE_LIVE_1@@" ' }));
  assert.match(json.reason, /^degraded: /);
  assert.ok(!JSON.stringify(json).includes(synthetic('STRIPE_LIVE_1').secret[0].slice(0, 12)));
});

test('every var is a subject, with the line of the value', async () => {
  const res = await run(project({
    'wrangler.jsonc': '{\n "vars": { "URL": "https://a.example.test" },\n "env": { "prod": { "vars": {\n  "KEY": "@@STRIPE_LIVE_1@@" } } }\n}\n',
  }));
  assert.deepEqual(states(res), ['var:wrangler.jsonc#top/URL safe', 'var:wrangler.jsonc#prod/KEY vulnerable']);
  assert.equal(res.findings[0].location.line, 4);
  assert.equal(res.findings[0].key, 'wrangler-secret-in-vars:var:wrangler.jsonc#prod/KEY');
  assert.match(res.findings[0].fix, /^Create a new key at the provider and revoke this one.*wrangler secret put KEY --env prod/);
});

test('inside git only a tracked .dev.vars is reported, and it is safe only once untracked and ignored', needsGit, async () => {
  const repo = project({ 'wrangler.toml': 'name = "a"\n', '.dev.vars': 'K=@@STRIPE_LIVE_1@@\n' });
  gitIn(repo, 'init', '-q');
  assert.deepEqual((await run(repo)).findings, [], 'not tracked yet');
  gitIn(repo, 'add', '-A');
  const res = await run(repo);
  assert.deepEqual([res.findings[0].ruleId, res.findings[0].subject, res.findings[0].fixedWhenGone], ['wrangler-dev-vars-committed', 'file:.dev.vars', undefined]);
  gitIn(repo, 'rm', '-q', '--cached', '.dev.vars');
  assert.deepEqual(states(await run(repo)), ['file:.dev.vars unverified'], 'a key in a file nothing ignores is not judged safe');
  fs.writeFileSync(path.join(repo, '.gitignore'), '.dev.vars\n');
  assert.deepEqual(states(await run(repo)), ['file:.dev.vars safe']);
});

test('opaque values', () => {
  assert.ok(isOpaque(synthetic('OPAQUE_1').value));
  for (const v of ['', 'short', 'production', 'user-sessions', 'https://a.example.test/x', 'acme.eu.auth0.com', '1234567890123456', 'your-api-token-here']) assert.ok(!isOpaque(v), v);
});
