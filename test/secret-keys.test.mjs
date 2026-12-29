// secret-keys: the fixture set (materialized with synthetic keys), the key shapes and git history. No key-shaped literal is in this file.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { after, before, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { classifyValue, findKeys, isPlaceholderPart } from '../src/checks/_lib/key-shapes.mjs';
import check from '../src/checks/secret-keys/index.mjs';
import { makeFinding } from '../src/core/findings.mjs';
import { applyPolicy } from '../src/core/gate.mjs';
import { runProcess } from '../src/core/runner.mjs';
import { gitIn } from './helpers/secrets-repo.mjs';
import { needsGit, rm, tmp } from './helpers/index.mjs';
import { checkMaterializedSet, fill, KINDS, synthetic } from './helpers/synthetic-keys.mjs';

const fixtures = path.join(path.dirname(fileURLToPath(import.meta.url)), 'fixtures', 'checks', 'secret-keys');
let work;
let n = 0;
before(() => { work = tmp('vsg-secret-keys-'); });
after(() => rm(work));

const write = (repo, files) => {
  for (const [rel, text] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(repo, rel)), { recursive: true });
    fs.writeFileSync(path.join(repo, rel), fill(text));
  }
};
const project = (files) => {
  const repo = path.join(work, `r${n++}`);
  fs.mkdirSync(repo, { recursive: true });
  write(repo, files);
  return repo;
};
const run = (repo, mode = 'scan') => check.run({ repo, mode, runProcess: (o) => runProcess(o) });
const gated = (res) => applyPolicy(res.findings.map((f) => makeFinding(f, check.id)));
const brief = (res) => res.findings.map((f) => `${f.ruleId} ${f.location.file ?? '-'}`).sort();
const value = (name) => synthetic(name).value;

test('fixture set: every case gives its expected result', async () => {
  const { problems } = await checkMaterializedSet(fixtures);
  assert.deepEqual(problems, [], problems.join('\n'));
});

test('contract', () => {
  assert.equal(check.id, 'secret-keys');
  assert.deepEqual(check.modes, ['scan', 'deep', 'release']);
  assert.deepEqual(check.requiredIn, []);
  assert.equal(check.applies({}), true);
  assert.notEqual(check.extended, true);
});

// ---- key shapes ----
const DETECTED = {
  STRIPE_LIVE: ['stripe', 'sk' + '_live_'], STRIPE_RK: ['stripe', 'rk' + '_live_'], WHSEC: ['stripe', 'wh' + 'sec_'],
  OPENAI_PROJ: ['openai', 'sk' + '-proj-'], OPENAI_LEGACY: ['openai', 'sk' + '-'], ANTHROPIC: ['anthropic', 'sk' + '-ant-'],
  AWS_ID: ['aws', 'AK' + 'IA'], AWS_TEMP_ID: ['aws', 'AS' + 'IA'], GITHUB_PAT: ['github', 'gh' + 'p_'], GITHUB_FINE: ['github', 'github' + '_pat_'],
  PRIVATE_KEY: ['private-key', '-----BEGIN ' + 'PRIVATE KEY-----'], PRIVATE_KEY_ESCAPED: ['private-key', '-----BEGIN ' + 'PRIVATE KEY-----'],
  SERVICE_ROLE_JWT: ['supabase-service-role', 'eyJ'],
};

test('findKeys finds every provider and never returns the key', () => {
  for (const [kind, [suffix, prefix]] of Object.entries(DETECTED)) {
    const made = synthetic(`${kind}_7`);
    for (const text of [`x = "${made.value}";`, made.value, `a\nb\n"A=1\\n${made.value}"`]) {
      const hits = findKeys(text);
      assert.deepEqual(hits.map((h) => h.ruleSuffix), [suffix], `${kind} in ${text.slice(0, 6)}`);
      assert.equal(hits[0].prefix, prefix, kind);
      assert.equal(hits[0].index, text.indexOf(prefix), kind);
      assert.equal(hits[0].line, text.slice(0, hits[0].index).split('\n').length, kind);
      for (const part of made.secret) assert.ok(!JSON.stringify(hits).includes(part.slice(0, 12)), `${kind} leaks`);
    }
  }
});

test('findKeys ignores public values, test keys, wrong shapes and placeholders', () => {
  for (const kind of ['STRIPE_TEST', 'STRIPE_PK', 'STRIPE_SHORT', 'STRIPE_PLACEHOLDER', 'OPENAI_PLACEHOLDER', 'AWS_EXAMPLE', 'GITHUB_SHORT', 'PRIVATE_KEY_STUB', 'ANON_JWT', 'DEMO_JWT']) {
    assert.deepEqual(findKeys(`k = "${value(`${kind}_3`)}"`), [], kind);
  }
  const live = value('STRIPE_LIVE_3');
  assert.deepEqual(findKeys(`abc${live}`), [], 'the middle of a longer word is not a key');
  assert.deepEqual(findKeys(value('GITHUB_PAT_3') + 'Q'), [], '37 characters is not a GitHub token');
  assert.deepEqual(findKeys(`${value('AWS_ID_3')}QQ`), [], 'longer than an access key id');
  assert.equal(findKeys(value('STRIPE_PLACEHOLDER_1'), { all: true })[0].placeholder, true);
  for (const p of ['aaaaaaaaaaaa', '000000000000', '123456789012345678901234', 'xxxxABC', 'YourKeyHere', 'REDACTED', 'abcEXAMPLEdef']) assert.ok(isPlaceholderPart(p), p);
  assert.ok(!isPlaceholderPart('9aK2mQz81LbNc04TyR7d'));
});

test('an AWS id is complete only with a secret within 5 lines', () => {
  const id = value('AWS_ID_4');
  const secret = value('AWS_SECRET_4');
  assert.equal(findKeys(`${id}\n\n\n\n\n${secret}`)[0].secretNearby, true);
  assert.equal(findKeys(`${secret}\n${id}`)[0].secretNearby, true);
  assert.equal(findKeys(`${id}\n\n\n\n\n\n${secret}`)[0].secretNearby, false);
  assert.equal(findKeys(`${id} ${'0123456789abcdef'.repeat(2)}01234567`)[0].secretNearby, false, 'a commit id is not a secret');
  assert.equal(findKeys(`${id};${'a.b;'.repeat(600)}"${secret}"`)[0].secretNearby, false, 'far away on a minified line');
});

test('classifyValue names single values', () => {
  const label = (v) => classifyValue(v)?.label ?? null;
  assert.equal(label(value('STRIPE_LIVE_5')), 'a Stripe live secret key');
  assert.equal(label(value('STRIPE_TEST_5')), 'a Stripe test secret key');
  assert.equal(label(value('SERVICE_ROLE_JWT_5')), 'a Supabase service-role token');
  assert.equal(label(value('SB_SECRET_5')), 'a Supabase secret key');
  assert.equal(label(value('URL_PASSWORD_5')), 'a URL with a password in it');
  assert.equal(label(value('PRIVATE_KEY_5')), 'a private key');
  assert.equal(label(value('OPENAI_PROJ_5')), 'an OpenAI key');
  assert.equal(label(value('ANTHROPIC_5')), 'an Anthropic key');
  assert.equal(label(value('AWS_ID_5')), 'an AWS access key ID');
  assert.equal(label(value('GITHUB_PAT_5')), 'a GitHub token');
  for (const safe of ['', 'production', 'https://api.example.test/v1', 'https://publickey@o1.ingest.sentry.io/42', 'postgres://user:password@localhost:5432/db',
    'postgres://app:${DB_PASSWORD}@db.internal-host.net/app', value('STRIPE_PK_5'), value('ANON_JWT_5'), value('DEMO_JWT_5'), value('STRIPE_PLACEHOLDER_1'), value('AWS_EXAMPLE_1'), value('OPAQUE_5')]) {
    assert.equal(classifyValue(safe), null, safe.slice(0, 30));
  }
  assert.ok(Object.keys(KINDS).length > 20);
});

// The point is that no input makes the scan quadratic (that would take minutes). A normal run needs well under half a second;
// the limit is two seconds because the full suite runs many files at once and a busy machine must not fail this.
test('scanning 1 MiB of adversarial text stays linear (under 2 s each)', () => {
  const size = 1024 * 1024;
  const units = ['sk' + '-', 'sk' + '-ant-', 'sk' + '_live_', 'AK' + 'IA', 'gh' + 'p_', 'eyJ', 'eyJ.eyJ.', 'eyJhbGciOi.eyJzZXJ2aWNlX3JvbGU.aaaaaaaaaaaa ',
    'QUJD+/=', '.', '-', '-----BEGIN ' + 'PRIVATE KEY-----', '-----BEGIN ' + 'PRIVATE KEY-----\nAAAAAAAAAAAAAAAAAAAA\n', 'AK' + 'IAQQQQQQQQQQQQQQQQ ', `${'aB3/'.repeat(10)} `, 'sk' + '-\\n'];
  const claim = Buffer.from('{"role":"service_role" not json}').toString('base64url');
  units.push(`eyJhbGciOiJIUzI1NiJ9.${claim}.aaaaaaaaaaaa `, `eyJhbGciOi.${claim}.aaaaaaaaaaaa `);
  const texts = units.map((u) => u.repeat(Math.ceil(size / u.length)).slice(0, size));
  texts.push(`sk${'-'}${'a'.repeat(size)}`, `eyJ${'a'.repeat(size)}`, units.join('').repeat(Math.ceil(size / units.join('').length)).slice(0, size));
  for (const [i, text] of texts.entries()) {
    const started = performance.now();
    findKeys(text, { all: true });
    const ms = performance.now() - started;
    assert.ok(ms < 2000, `case ${i} took ${Math.round(ms)} ms`);
  }
});

// ---- findings and subjects ----
test('one finding per file and provider, severities, subjects and no line numbers in identities', async () => {
  const res = await run(project({
    'lib/a.ts': '// @@STRIPE_PLACEHOLDER_1@@\nconst a = "@@STRIPE_LIVE_1@@";\nconst b = "@@STRIPE_LIVE_2@@";\nconst c = "@@OPENAI_PROJ_1@@";\n',
    'dist/x.js': '"@@OPENAI_PROJ_2@@"',
  }));
  assert.deepEqual(brief(res), ['secret-in-build-openai dist/x.js', 'secret-in-source-openai lib/a.ts', 'secret-in-source-stripe lib/a.ts']);
  const by = Object.fromEntries(gated(res).map((f) => [f.sources[0].ruleId, f]));
  assert.deepEqual([by['secret-in-source-stripe'].severity, by['secret-in-source-openai'].severity, by['secret-in-build-openai'].severity], ['critical', 'high', 'critical']);
  assert.ok(Object.values(by).every((f) => f.blocking && f.category === 'secret'));
  assert.equal(by['secret-in-source-stripe'].location.line, 2);
  assert.equal(by['secret-in-source-stripe'].subject, 'key:lib/a.ts#stripe:2');
  assert.deepEqual(res.subjects.map((s) => `${s.id} ${s.state}`), [
    'key:lib/a.ts#openai:1 vulnerable', 'key:lib/a.ts#stripe:2 vulnerable', 'key:lib/a.ts#stripe:3 vulnerable', 'file:dist/x.js vulnerable',
  ]);
  assert.ok(res.findings.every((f) => f.fix.startsWith(f.ruleId.includes('unverified') ? 'Check' : 'Create a new key at the provider and revoke this one')));
  assert.ok(!res.findings.some((f) => f.fixedWhenGone), 'a leaked key is never fixed by being gone');
  assert.equal(res.reason, '');
});

test('a file over 1 MiB is searched in pieces, so it costs nothing and its keys are found', async () => {
  const filler = `// ${'a'.repeat(100)}\n`.repeat(11_000);
  const clean = await run(project({ 'data/big.json': 'a'.repeat(1024 * 1024 + 1), 'src/big.ts': filler }));
  assert.equal(clean.reason, '');
  assert.deepEqual(clean.findings, []);
  // a key past the first piece, one across the 1 MiB mark, in a source file, a data file and a served bundle
  const across = `${'x'.repeat(1024 * 1024 - 20)} "@@STRIPE_LIVE_1@@"`;
  const found = await run(project({ 'src/big.ts': `${filler}const k = "@@STRIPE_LIVE_1@@";\n`, 'data/big.json': across, 'public/bundle.min.js': across }));
  assert.deepEqual(brief(found), ['secret-in-build-stripe public/bundle.min.js', 'secret-in-source-stripe data/big.json', 'secret-in-source-stripe src/big.ts']);
  assert.equal(found.findings.find((f) => f.location.file === 'src/big.ts').location.line, 11_001);
  assert.equal(found.reason, '');
  const wide = project({ 'a.ts': 'export {};\n' });
  fs.writeFileSync(path.join(wide, 'b.ts'), Buffer.from(`\ufeff${fill(`${filler}const k = "@@STRIPE_LIVE_1@@";`)}`, 'utf16le'));
  assert.deepEqual(brief(await run(wide)), ['secret-in-source-stripe b.ts']);
});

test('a large file that is not text is still reported as not read', async () => {
  const res = await run(project({ 'src/big.ts': `${'a'.repeat(1024 * 1024 + 1)}\0` }));
  assert.match(res.reason, /^degraded: 1 file\(s\).*src\/big\.ts/);
});

test('a file the operating system writes is passed over in a build folder, and listed', async () => {
  const repo = project({ 'public/a.txt': 'ok' });
  fs.writeFileSync(path.join(repo, 'public', '.DS_Store'), Buffer.from([0, 0, 0, 1, 66, 117, 100, 49]));
  const detection = { notLookedAt: [] };
  const res = await check.run({ repo, mode: 'scan', detection, runProcess: (o) => runProcess(o) });
  assert.equal(res.reason, '');
  assert.deepEqual(detection.notLookedAt, [{ path: 'public/.DS_Store', why: 'a file the operating system writes' }]);
});

test('without git, .gitignore decides which files are left out', async () => {
  const res = await run(project({
    '.gitignore': '*.local\n/private/\ngenerated/**/*.js\n!keep.local\n',
    'a.local': '@@STRIPE_LIVE_1@@', 'private/x.ts': '@@STRIPE_LIVE_1@@', 'generated/a/b.js': '@@STRIPE_LIVE_1@@', 'keep.local': '@@STRIPE_LIVE_1@@',
  }));
  assert.deepEqual(brief(res), ['secret-in-source-stripe keep.local']);
  assert.equal(res.evidence.history, 'not part of a scan run');
});

test('deep mode outside a git repository: history is not applicable, said in the evidence', async () => {
  const res = await run(project({ 'a.ts': 'export {};\n' }), 'deep');
  assert.match(res.evidence.history, /not a git repository/);
  assert.deepEqual(res.findings, []);
  assert.equal(res.reason, '');
});

// ---- git history ----
const commit = (repo, message) => { gitIn(repo, 'add', '-A'); gitIn(repo, 'commit', '-qm', message); return gitIn(repo, 'rev-parse', 'HEAD').trim().slice(0, 10); };
function repoWithHistory() {
  const repo = project({
    'old.ts': 'const gh = "@@GITHUB_PAT_1@@";\n',
    'kept.ts': 'const s = "@@STRIPE_LIVE_1@@";\n',
    'tests/pay.js': 'const s = "@@STRIPE_LIVE_2@@";\n',
    'certs/key.pem': '@@PRIVATE_KEY_1@@\n',
    '.env.example': 'KEY=@@ANTHROPIC_1@@\n',
    'lib/id.ts': 'const id = "@@AWS_ID_1@@";\n',
  });
  gitIn(repo, 'init', '-q');
  const added = commit(repo, 'add');
  for (const f of ['old.ts', 'tests/pay.js', 'certs/key.pem', 'lib/id.ts']) fs.rmSync(path.join(repo, f));
  commit(repo, 'remove');
  return { repo, added };
}

test('history: removed keys are reported, keys still in source only once', needsGit, async () => {
  const { repo, added } = repoWithHistory();
  assert.deepEqual(brief(await run(repo)), ['secret-in-source-anthropic .env.example', 'secret-in-source-stripe kept.ts'], 'scan mode leaves history alone');
  const res = await run(repo, 'deep');
  assert.equal(res.reason, '');
  assert.deepEqual(brief(res), [
    'secret-in-history-github old.ts', 'secret-in-history-private-key certs/key.pem', 'secret-in-history-stripe tests/pay.js', 'secret-in-source-anthropic .env.example', 'secret-in-source-stripe kept.ts',
    'secret-keys-unverified lib/id.ts',
  ]);
  const findings = gated(res);
  const gh = findings.find((f) => f.sources[0].ruleId === 'secret-in-history-github');
  assert.deepEqual([gh.category, gh.severity, gh.blocking, gh.subject], ['secret-history', 'high', true, `history:github:${added}:old.ts`]);
  assert.equal(findings.find((f) => f.sources[0].ruleId === 'secret-in-history-private-key').subject, `history:pem:${added}:certs/key.pem`);
  assert.ok(!findings.some((f) => f.fixedWhenGone));
  assert.match(gh.fix, /^Create a new key at the provider and revoke this one/);
});

test('history: a folder inside a repository only answers for itself', needsGit, async () => {
  const root = project({ 'other/a.ts': '"@@STRIPE_LIVE_1@@"', 'app/b.ts': '"@@GITHUB_PAT_2@@"' });
  gitIn(root, 'init', '-q');
  commit(root, 'add');
  fs.rmSync(path.join(root, 'other', 'a.ts'));
  fs.rmSync(path.join(root, 'app', 'b.ts'));
  commit(root, 'remove');
  assert.deepEqual(brief(await run(path.join(root, 'app'), 'release')), ['secret-in-history-github b.ts']);
});

test('history: a shallow clone is reported as not fully read', needsGit, async () => {
  const { repo } = repoWithHistory();
  const clone = path.join(work, `clone${n++}`);
  gitIn(work, 'clone', '-q', '--depth', '1', `file://${repo.replace(/\\/g, '/')}`, clone);
  const res = await run(clone, 'deep');
  assert.match(res.reason, /^degraded: git history: this is a shallow clone/);
  const item = gated(res).find((f) => f.location.file === undefined);
  assert.deepEqual([item.unverified, item.blocking, item.category], [true, false, 'secret-history']);
});

test('history: git that cannot be started is degraded, not silent', async () => {
  const res = await check.run({ repo: project({ 'a.ts': 'x' }), mode: 'deep', runProcess: async () => ({ status: 'not_run', reason: 'no git', stdout: '', stderr: '' }) });
  assert.match(res.reason, /^degraded: git history: git could not be started/);
  assert.deepEqual(brief(res), ['secret-keys-unverified -']);
});

test('history: a history too large for one read is read in parts, and what was left is named', needsGit, async () => {
  const { repo } = repoWithHistory();
  for (let i = 0; i < 6; i++) { fs.writeFileSync(path.join(repo, `note${i}.ts`), `export const n = ${i};\n`); commit(repo, `note ${i}`); }
  const deep = (historyLimits) => check.run({ repo, mode: 'deep', historyLimits, runProcess: (o) => runProcess(o) });
  const whole = await deep({});
  assert.equal(whole.evidence.history, 'read, all 8 commits');
  // two commits to a part, and room for only a little output: parts are halved until they fit
  const parts = await deep({ commits: 2, bytes: 3000 });
  assert.equal(parts.reason, '', JSON.stringify(parts.evidence));
  assert.deepEqual(brief(parts), brief(whole));
  // one commit that does not fit by itself is named, with what to run
  const tight = await deep({ bytes: 400 });
  assert.match(tight.reason, /^degraded: git history: \d+ of 8 commits (?:is|are) too large to search in full .*git show [0-9a-f]{10}.*--extended/);
  const late = await deep({ commits: 2, totalMs: 1 });
  assert.match(late.reason, /only the newest 2 of 8 commits were searched.*--extended/);
});
