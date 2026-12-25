// env-exposure: unit cases the fixtures in test/fixtures/checks/env-exposure/ do not cover. Key-shaped values are generated at run time.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import check from '../src/checks/env-exposure/index.mjs';
import { classifyValue, judge, nameClass } from '../src/checks/env-exposure/values.mjs';
import { codeUses, configPassthrough, parseEnvFile } from '../src/checks/env-exposure/uses.mjs';
import { runPipeline } from '../src/core/pipeline.mjs';
import { makeFinding } from '../src/core/findings.mjs';
import { applyPolicy } from '../src/core/gate.mjs';
import { runProcess } from '../src/core/runner.mjs';
import { gitIn } from './helpers/secrets-repo.mjs';
import { makeSecrets, rm, tmp, needsGit } from './helpers/index.mjs';

let work;
let n = 0;
before(() => { work = tmp('vsg-env-exposure-'); });
after(() => rm(work));

function project(files) {
  const repo = path.join(work, `r${n++}`);
  for (const [rel, data] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(repo, rel)), { recursive: true });
    fs.writeFileSync(path.join(repo, rel), data);
  }
  return repo;
}
const ctxFor = (repo) => ({ repo, runProcess: (o) => runProcess(o) });
const run = async (files) => check.run(ctxFor(project(files)));
const gated = (res) => applyPolicy(res.findings.map((f) => makeFinding(f, check.id)));
const rand = (len) => crypto.randomBytes(len * 2).toString('hex').slice(0, len).toUpperCase();
const jwt = (claims) => [{ alg: 'HS256', typ: 'JWT' }, claims, { sig: rand(8) }].map((p) => Buffer.from(JSON.stringify(p)).toString('base64url')).join('.');

/** One generated value for every private family in the behavior spec. */
function privateValues() {
  const s = makeSecrets();
  const u = '_';
  return [
    jwt({ iss: 'supabase', role: 'service_role' }),
    `sb${u}secret${u}${rand(24)}`,
    s.stripe,
    `sk${u}test${u}${rand(24)}`,
    `rk${u}live${u}${rand(24)}`,
    `rk${u}test${u}${rand(24)}`,
    `sk-proj-${rand(32)}`,
    `sk-ant-api03-${rand(32)}`,
    s.github,
    `gho${u}${rand(36)}`,
    `github${u}pat${u}${rand(40)}`,
    s.aws,
    `xoxb-${rand(12)}-${rand(16)}`,
  ];
}

test('contract: id, modes, not required, always applies', () => {
  assert.equal(check.id, 'env-exposure');
  assert.deepEqual(check.modes, ['scan', 'deep', 'release']);
  assert.deepEqual(check.requiredIn, []);
  assert.equal(check.applies({}), true);
});

test('every private value family behind an innocent public name blocks, and no value reaches any finding', async () => {
  const values = privateValues();
  const res = await run({ '.env.example': values.map((v, i) => `NEXT_PUBLIC_SETTING_${String(i).padStart(2, '0')}=${v}`).join('\n') });
  const all = gated(res);
  const findings = all.filter((f) => f.sources[0].ruleId === 'public-env-secret');
  assert.equal(findings.length, values.length);
  assert.ok(findings.every((f) => f.severity === 'high' && f.blocking));
  // the file they sit in is an example file, which is its own finding
  assert.deepEqual(all.filter((f) => !findings.includes(f)).map((f) => [f.location.file, f.blocking]), [['.env.example', true]]);
  const everything = JSON.stringify([res, findings]);
  for (const v of values) assert.ok(!everything.includes(v), 'a value reached the output');
});

test('values are found in code, JSON, shell defaults and fallbacks', async () => {
  const [a, b, c, d] = [1, 2, 3, 4].map(() => makeSecrets().stripe);
  const res = await run({
    'a.js': `export const x = { VITE_ONE: "${a}" };\n`,
    'b.json': `{ "EXPO_PUBLIC_TWO": "${b}" }\n`,
    'c.sh': `echo \${NEXT_PUBLIC_THREE:-${c}}\n`,
    'd.ts': `const k = process.env.NEXT_PUBLIC_FOUR || '${d}';\n`,
    'e.ts': `if (process.env.NEXT_PUBLIC_FIVE === 'on') {}\n`,
  });
  assert.deepEqual(res.findings.map((f) => f.key).sort(), ['EXPO_PUBLIC_TWO', 'NEXT_PUBLIC_FOUR', 'NEXT_PUBLIC_THREE', 'VITE_ONE'].map((name) => `public-env-secret:env:${name}`));
  for (const v of [a, b, c, d]) assert.ok(!JSON.stringify(res).includes(v));
});

test('a placeholder is not a key: it is safe or "could not verify", never a blocking finding', async () => {
  const res = await run({
    '.env.example': [`VITE_A=sk_${'test'}_your_key_here`, `VITE_API_KEY=sk_${'live'}_xxxxxxxxxxxxxxxx`, 'VITE_B=sk-your-openai-key', ''].join('\n'),
  });
  assert.deepEqual(res.findings.map((f) => f.key), ['public-env-unverified:env:VITE_API_KEY']);
});

test('public-shaped values are safe under any key-like name; unclassifiable values are "could not verify"', async () => {
  const anon = jwt({ iss: 'supabase', role: 'anon', iat: 1700000000, exp: 1900000000 });
  const session = jwt({ iss: 'supabase', role: 'anon', iat: 1700000000, exp: 1900000000, sub: rand(8) });
  const res = await run({
    '.env.example': [
      `NEXT_PUBLIC_A_KEY=${anon}`, `NEXT_PUBLIC_B_KEY=sb_publishable_${rand(24)}`, `NEXT_PUBLIC_C_KEY=pk_live_${rand(24)}`,
      `NEXT_PUBLIC_D_KEY=phc_${rand(32)}`, `NEXT_PUBLIC_E_KEY=AIza${rand(35)}`, `NEXT_PUBLIC_F_KEY=pk.${rand(40)}`,
      `NEXT_PUBLIC_SUPABASE_ANON_KEY=${session}`, `NEXT_PUBLIC_G_KEY=${rand(32)}`, `NEXT_PUBLIC_POSTHOG_KEY=phx_${rand(32)}`,
    ].join('\n'),
  });
  assert.deepEqual(res.findings.map((f) => f.key), ['NEXT_PUBLIC_G_KEY', 'NEXT_PUBLIC_POSTHOG_KEY', 'NEXT_PUBLIC_SUPABASE_ANON_KEY'].map((name) => `public-env-unverified:env:${name}`));
  assert.ok(gated(res).every((f) => f.unverified && !f.blocking && f.severity === 'medium' && f.confidence === 'low' && f.title.startsWith('Could not verify:')));
});

test('severity follows the name; the Google AI key name is not excused as a Maps key', async () => {
  const res = await run({ 'a.ts': 'process.env.NEXT_PUBLIC_SERVICE_ROLE; process.env.VITE_A_SECRET; process.env.VITE_PRIVATE_X; process.env.VITE_DB_PASSWORD; process.env.VITE_GOOGLE_API_KEY;\n' });
  assert.deepEqual(res.findings.map((f) => `${f.key} ${f.severity}`), [
    'public-env-secret:env:NEXT_PUBLIC_SERVICE_ROLE critical', 'public-env-secret:env:VITE_A_SECRET critical', 'public-env-secret:env:VITE_DB_PASSWORD high',
    'public-env-unverified:env:VITE_GOOGLE_API_KEY medium', 'public-env-unverified:env:VITE_PRIVATE_X medium',
  ]);
});

test('one finding per name, at the first path in sorted order, listing at most ten other places', async () => {
  const files = {};
  for (let i = 0; i < 13; i++) files[`src/f${String(i).padStart(2, '0')}.ts`] = 'export const a = process.env.VITE_APP_SECRET;\n';
  const res = await run(files);
  assert.equal(res.findings.length, 1);
  assert.deepEqual(res.findings[0].location, { file: 'src/f00.ts', line: 1 });
  assert.match(res.findings[0].evidence, /Also at src\/f01\.ts:1, .*src\/f10\.ts:1, and 2 more$/);
  assert.ok(!res.findings[0].evidence.includes('src/f11.ts'));
});

test('every finding carries the five-part text without em-dashes, and results are byte-identical across runs', async () => {
  const repo = project({
    '.env': 'VITE_X_SECRET=\nNEXT_PUBLIC_API_TOKEN=\nNEXT_PUBLIC_POSTHOG_TOKEN=\n',
    'src/a.ts': 'process.env.NEXT_PUBLIC_API_TOKEN;\n',
  });
  const first = await check.run(ctxFor(repo));
  assert.deepEqual(first.findings.map((f) => f.ruleId).sort(), ['committed-env-file', 'public-env-public-by-design', 'public-env-secret', 'public-env-unverified']);
  for (const f of first.findings) {
    for (const field of ['title', 'description', 'impact', 'fix', 'verify']) assert.ok(f[field], `${f.ruleId} ${field}`);
    assert.ok(!JSON.stringify(f).includes('\u2014'));
  }
  assert.equal(JSON.stringify(await check.run(ctxFor(repo))), JSON.stringify(first));
});

test('works when git is absent, and says it could not tell whether an env file is committed', async () => {
  const repo = project({ '.env': 'A=1\n', 'a.js': 'process.env.VITE_A_SECRET;\n' });
  const res = await check.run({ repo, runProcess: async () => ({ status: 'not_run', reason: 'git is not installed' }) });
  assert.equal(res.status, 'ran');
  assert.equal(res.evidence.git, false);
  assert.deepEqual(res.findings.map((f) => f.ruleId), ['committed-env-file', 'public-env-secret']);
  assert.match(res.findings[0].title, /may be committed/);
});

test('git ignored files, VSG output, lockfiles and minified bundles are left out', needsGit, async () => {
  const use = 'process.env.VITE_A_SECRET\n';
  const repo = project({ '.gitignore': 'ignored.js\n', 'ignored.js': use, '.vsg/findings.json': use, 'package-lock.json': use, 'app.min.js': use });
  gitIn(repo, 'init', '-q');
  assert.deepEqual((await check.run(ctxFor(repo))).findings, []);
});

test('a source file too large to read marks the run degraded; a large data file does not', async () => {
  const res = await run({ 'big.ts': ' '.repeat(1024 * 1024 + 1) });
  assert.equal(res.status, 'ran');
  assert.match(res.reason, /^degraded: .*big\.ts/);
  const data = await run({ 'big.json': ' '.repeat(1024 * 1024 + 1) });
  assert.equal(data.status, 'ran');
  assert.equal(data.reason, '');
});

// ---- names and values ----
const dots = (prefix) => `${prefix}SYNTHETIC.UNIT.ONLY.000111`;

test('names: secret-only, suspicious and plain', () => {
  const classes = {
    secret: ['NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY', 'VITE_SECRET_KEY', 'VITE_CLIENT_SECRET', 'VITE_SECRET', 'VITE_PRIVATE_KEY', 'VITE_DATABASE_URL',
      'VITE_DB_URL', 'VITE_POSTGRES_URL', 'VITE_MONGODB_URI', 'NEXT_PUBLIC_ADMIN_PASS', 'NEXT_PUBLIC_DB_PASSWORD', 'VITE_WEBHOOK_SECRET', 'REACT_APP_OPENAI_API_KEY',
      'GATSBY_ANTHROPIC_API_KEY', 'NUXT_PUBLIC_RESEND_API_KEY', 'PUBLIC_SENDGRID_KEY', 'VITE_TWILIO_AUTH_TOKEN', 'VITE_AWS_SECRET_ACCESS_KEY'],
    suspicious: ['NEXT_PUBLIC_API_TOKEN', 'VITE_PRIVATE_X', 'NEXT_PUBLIC_SHOW_SECRET_SANTA', 'NEXT_PUBLIC_ENABLE_PASSWORD_LOGIN', 'VITE_AUTH_KEY', 'VITE_GITHUB_TOKEN'],
    plain: ['NEXT_PUBLIC_PASSWORD_MIN_LENGTH', 'NEXT_PUBLIC_PRIVATE_BETA', 'NEXT_PUBLIC_FORGOT_PASSWORD_URL', 'NEXT_PUBLIC_AUTH_URL', 'NEXT_PUBLIC_TOKEN_SYMBOL',
      'VITE_PRIVATE_ROUTES_ENABLED', 'VITE_AUTH0_CLIENT_ID', 'NEXT_PUBLIC_FIREBASE_DATABASE_URL', 'NEXT_PUBLIC_APP_URL'],
  };
  for (const [want, names] of Object.entries(classes)) for (const name of names) assert.equal(nameClass(name), want, name);
});

test('values: private, public, harmless, nothing and unknown', () => {
  const cases = {
    private: [jwt({ role: 'service_role' }), dots('sk_live_'), dots('rk_live_'), `whsec_${'SYNTHETIC'.repeat(3)}`, dots('sk-proj-'), dots('sk-ant-'),
      'sk-SYNTHETICT3BlbkFJUNITONLY', `ghp_${dots('')}`, `github_pat_${dots('')}`, '-----BEGIN RSA PRIVATE KEY-----\nSYNTHETIC', 'postgres://u:Synthetic-Pw-1@db.example.test/a',
      'mysql://u:Synthetic-Pw-1@db.example.test/a', 'mongodb+srv://u:Synthetic-Pw-1@c.example.test/a', 'redis://:Synthetic-Pw-1@cache.example.test:6379'],
    public: [jwt({ iss: 'supabase', role: 'anon' }), dots('pk_live_').replaceAll('.', ''), 'https://0123456789abcdef0123456789abcdef@o1.ingest.sentry.io/42'],
    flag: ['true', 'false'], number: ['8'], url: ['http://localhost:3000', 'https://api.example.test/v1'], path: ['/reset'],
    none: ['', 'replace-me', '<your key>', '${OTHER}', 'xxxx'],
    opaque: ['0123456789abcdef0123456789abcdef', 'https://hooks.slack.com/services/T000/B000/SYNTHETIC', jwt({ role: 'authenticated', sub: 'u' })],
  };
  for (const [want, values] of Object.entries(cases)) for (const value of values) assert.equal(classifyValue(value).type, want, `${want}: case ${values.indexOf(value)}`);
  // local development databases are not leaked credentials
  assert.notEqual(classifyValue('postgresql://postgres:postgres@localhost:5432/app').type, 'private');
});

test('judge: a harmless value clears a suspicious name, an empty one does not clear a secret name', () => {
  const of = (name, value) => judge([name], value === undefined ? [] : [classifyValue(value)]).outcome;
  assert.equal(of('NEXT_PUBLIC_ENABLE_PASSWORD_LOGIN', 'true'), 'safe');
  assert.equal(of('NEXT_PUBLIC_API_TOKEN'), 'unverified');
  assert.equal(of('NEXT_PUBLIC_API_TOKEN', '0123456789abcdef0123456789abcdef'), 'unverified');
  assert.equal(of('NEXT_PUBLIC_ADMIN_PASS', ''), 'vulnerable');
  assert.equal(of('NEXT_PUBLIC_ADMIN_PASS', '12345'), 'vulnerable');
  assert.equal(of('NEXT_PUBLIC_DATABASE_URL', 'https://db.example.test'), 'safe');
  assert.equal(of('NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY', jwt({ iss: 'supabase', role: 'anon' })), 'unverified');
});

test('env files: quotes, several-line values, export, spaces and comments', () => {
  const rows = parseEnvFile(['# A=1', 'export B = two # note', 'C="line one', 'line two"', "D='x#y'", 'E="open', 'F=1'].join('\r\n'));
  assert.deepEqual(rows.map((r) => [r.name, r.line, r.value]), [['B', 2, 'two'], ['C', 3, 'line one\nline two'], ['D', 5, 'x#y'], ['E', 6, 'open'], ['F', 7, '1']]);
});

test('code: a guard that refuses a variable is not a use; comparing or requiring it is', () => {
  const used = (code) => codeUses(code, 'a.ts').map((u) => u.name);
  for (const code of [
    'if (process.env.VITE_A_SECRET) throw new Error("no");',
    'if (process.env.VITE_A_SECRET !== undefined) { throw new Error("no"); }',
    'if (!!import.meta.env.VITE_A_SECRET || Boolean(process.env.VITE_B_SECRET)) process.exit(1);',
    "// process.env.VITE_A_SECRET\nconst names = ['VITE_A_SECRET']; const help = 'VITE_A_SECRET: never set it';",
  ]) assert.deepEqual(used(code), [], code);
  for (const code of [
    'if (input !== import.meta.env.VITE_A_SECRET) throw new Error("wrong");',
    'if (!process.env.VITE_A_SECRET) throw new Error("missing");',
    'if (process.env.VITE_A_SECRET) start();',
    'const { VITE_A_SECRET } = import.meta.env;',
    "import { env } from '$env/dynamic/public'; use(env.VITE_A_SECRET);",
  ]) assert.deepEqual(used(code), ['VITE_A_SECRET'], code);
});

test('next.config env: values passed on are found, tests of a value are not', () => {
  const found = configPassthrough("module.exports = withX({ env: { A: process.env.B, C: `k ${process.env.D}`, E: !!process.env.F, G: process.env.H === '1', I: 'lit' } });", 'next.config.js');
  assert.deepEqual(found.map((e) => [e.exposedAs, e.from]), [['A', 'B'], ['C', 'D'], ['I', null]]);
});

// ---- project behaviour ----
test('gitignored local env files are read, next to every package.json', needsGit, async () => {
  const repo = project({
    '.gitignore': '.env*\n', 'package.json': '{}', 'apps/web/package.json': '{}',
    '.env.local': `NEXT_PUBLIC_A=${dots('sk-proj-')}\n`, 'apps/web/.env.development.local': `NEXT_PUBLIC_B=${jwt({ role: 'service_role' })}\n`,
  });
  gitIn(repo, 'init', '-q');
  const res = await check.run(ctxFor(repo));
  assert.deepEqual(res.findings.map((f) => `${f.key} ${f.location.file}`), [
    'public-env-secret:env:NEXT_PUBLIC_A .env.local', 'public-env-secret:env:NEXT_PUBLIC_B apps/web/.env.development.local',
  ]);
  assert.ok(gated(res).every((f) => f.blocking));
});

test('a committed env file blocks only when it holds a recognizable private value', needsGit, async () => {
  const repo = project({ '.env': `STRIPE_SECRET_KEY=${dots('sk_live_')}\n`, '.env.production': 'STRIPE_SECRET_KEY=replace-me\nVITE_APP_URL=https://a.example.test\n' });
  gitIn(repo, 'init', '-q');
  gitIn(repo, 'add', '-A');
  const res = await check.run(ctxFor(repo));
  assert.deepEqual(gated(res).map((f) => [f.location.file, f.category, f.severity, f.confidence, f.blocking]).sort(), [
    ['.env', 'secret', 'critical', 'high', true], ['.env.production', 'config', 'high', 'high', false],
  ]);
});

test('subjects: every examined variable and env file has a state, keys follow them, and a variable that is gone is not proof of a fix', async () => {
  const res = await run({
    '.env.example': 'NEXT_PUBLIC_ADMIN_PASS=\nNEXT_PUBLIC_API_TOKEN=\nNEXT_PUBLIC_APP_URL=https://a.example.test\nSERVER_ONLY=1\n',
    'next.config.js': 'module.exports = { env: { X: process.env.STRIPE_SECRET_KEY } };\n',
  });
  assert.deepEqual(res.subjects.map((s) => `${s.id} ${s.state}`), [
    'file:.env.example safe', 'env:NEXT_PUBLIC_ADMIN_PASS vulnerable', 'env:NEXT_PUBLIC_API_TOKEN unverified', 'env:NEXT_PUBLIC_APP_URL safe', 'env:STRIPE_SECRET_KEY vulnerable',
  ]);
  for (const f of res.findings) assert.deepEqual([f.key, f.fixedWhenGone], [`${f.ruleId}:${f.subject}`, false]);
});

test('a renamed variable is still found when its value can be read', async () => {
  const res = await run({ '.env.local': `NEXT_PUBLIC_SUPABASE_ADMIN_KEY=${jwt({ role: 'service_role' })}\n` });
  assert.ok(res.findings.some((f) => f.key === 'public-env-secret:env:NEXT_PUBLIC_SUPABASE_ADMIN_KEY'));
});

test('no secret value appears in findings, evidence, subjects or any output file', needsGit, async () => {
  const s = makeSecrets();
  const values = [dots('sk-proj-'), jwt({ iss: 'supabase', role: 'service_role' }), dots('sk_live_'), 'postgres://fixture:Synthetic-Pw-000111@db.example.test/a',
    'Unrecognized0Synthetic0Value0000111', 'Plain0Password0000111', s.github, `-----BEGIN PRIVATE KEY-----\n${rand(48)}\n-----END PRIVATE KEY-----`];
  const [openai, role, stripe, db, opaque, password, github, pem] = values;
  const repo = project({
    '.gitignore': '.env.local\n',
    '.env': `DATABASE_URL=${db}\nSTRIPE_SECRET_KEY=${stripe}\nSIGNING="${pem}"\n`,
    '.env.local': `NEXT_PUBLIC_OPENAI_API_KEY=${openai}\nNEXT_PUBLIC_SB=${role}\nNEXT_PUBLIC_API_TOKEN=${opaque}\nNEXT_PUBLIC_ADMIN_PASS=${password}\n`,
    'next.config.js': `module.exports = { env: { DATABASE_URL: process.env.DATABASE_URL, GH: '${github}' } };\n`,
    'src/a.js': `export const k = process.env.NEXT_PUBLIC_API_TOKEN || '${opaque}';\n`,
  });
  gitIn(repo, 'init', '-q');
  gitIn(repo, 'add', '-A');
  const out = path.join(work, `out${n++}`);
  const raw = await check.run(ctxFor(repo));
  const result = await runPipeline({ mode: 'scan', repo, out, checks: [check], flags: { offline: true, noReview: true } });
  const written = fs.readdirSync(out, { recursive: true, withFileTypes: true }).filter((e) => e.isFile()).map((e) => path.join(e.parentPath, e.name));
  for (const name of ['report.md', 'findings.json', 'run.log']) assert.ok(written.some((f) => f.endsWith(name)), name);
  assert.ok(result.findings.filter((f) => f.blocking).length >= 5);
  const everything = [JSON.stringify([raw, result]), ...written.map((f) => fs.readFileSync(f, 'utf8'))].join('\n');
  for (const [i, value] of values.entries()) {
    for (const part of [value, ...value.split('\n').filter((p) => !p.startsWith('-----'))]) assert.ok(!everything.includes(part), `value ${i} reached an output`);
  }
  assert.ok(!everything.includes('Synthetic-Pw-000111'));
});

// ---- retest: what may be called fixed ----
const subjectState = (res, id) => res.subjects.find((s) => s.id === id)?.state;
const PASSWORD = 'Qz4v-Marble-Hinge-88';

test('a renamed or moved public secret is never proof of a fix; dropping the public prefix is', async () => {
  const before = 'env:NEXT_PUBLIC_ADMIN_PASSWORD';
  for (const [files, want] of [
    [{ '.env.local': `NEXT_PUBLIC_ADMIN_PW=${PASSWORD}\n` }, undefined],
    [{ '.env.local': `NEXT_PUBLIC_ADMIN_GATE=${PASSWORD}\n` }, undefined],
    [{ '.env.local': `ADMIN_PASSWORD=${PASSWORD}\nNEXT_PUBLIC_ADMIN_GATE=${PASSWORD}\n` }, undefined],
    [{ 'a.ts': 'export {};\n' }, undefined],
    [{ '.env.local': `ADMIN_PASSWORD=${PASSWORD}\n`, 'app/page.tsx': 'export default () => <Pay k={process.env.ADMIN_PASSWORD} />;\n' }, undefined],
    [{ '.env.local': `ADMIN_PASSWORD=${PASSWORD}\nNEXT_PUBLIC_APP_URL=https://a.example.test\n` }, 'safe'],
  ]) assert.equal(subjectState(await run(files), before), want, JSON.stringify(Object.values(files)));
});

test('a committed env file that is untracked or emptied is "could not verify" while history holds its secrets', needsGit, async () => {
  const repo = project({ '.env': `ADMIN_PASSWORD=${PASSWORD}\n`, '.env.example': `STRIPE_SECRET_KEY=${dots('sk_live_')}\n`, 'a.ts': 'export {};\n' });
  const commit = (message) => { gitIn(repo, 'add', '-A'); gitIn(repo, 'commit', '-qm', message); };
  gitIn(repo, 'init', '-q');
  commit('add');
  assert.equal(subjectState(await check.run(ctxFor(repo)), 'file:.env'), 'vulnerable');
  gitIn(repo, 'rm', '-q', '--cached', '.env');
  fs.writeFileSync(path.join(repo, '.gitignore'), '.env\n');
  fs.writeFileSync(path.join(repo, '.env.example'), 'STRIPE_SECRET_KEY=your-key-here\n');
  commit('untrack');
  for (const step of ['kept on disk', 'deleted']) {
    const res = await check.run(ctxFor(repo));
    for (const file of ['.env', '.env.example']) {
      assert.equal(subjectState(res, `file:${file}`), 'unverified', `${file} ${step}`);
      const finding = res.findings.find((f) => f.subject === `file:${file}`);
      assert.match(finding.fix, /rotate/);
      assert.ok(finding.unverified);
    }
    assert.ok(!JSON.stringify(res).includes(PASSWORD));
    fs.rmSync(path.join(repo, '.env'), { force: true });
  }
});

test('env files by their other names are judged when committed', needsGit, async () => {
  const names = ['docker/prod.env', 'env.production', '.envrc'];
  const repo = project(Object.fromEntries(names.map((n) => [n, `export SESSION_SECRET=${'Zq7Lm2Xv9Rb4Kd8Hs3Wn6Yc1'}\n`])));
  gitIn(repo, 'init', '-q');
  gitIn(repo, 'add', '-A');
  const res = await check.run(ctxFor(repo));
  assert.deepEqual(gated(res).filter((f) => f.blocking).map((f) => f.location.file).sort(), [...names].sort());
});

test('a public name filled from a workflow secret is judged by both names', async () => {
  const res = await run({ '.github/workflows/d.yml': 'env:\n  NEXT_PUBLIC_AI: ${{ secrets.OPENAI_API_KEY }}\n  NEXT_PUBLIC_SUPABASE_ANON_KEY: ${{ secrets.SUPABASE_ANON_KEY }}\n' });
  assert.deepEqual(res.findings.map((f) => f.key), ['public-env-secret:env:NEXT_PUBLIC_AI']);
});

test('a committed env file blocks for any secret-only name with a real-looking value, and not for public or throwaway values', needsGit, async () => {
  const anon = jwt({ iss: 'supabase', role: 'anon', iat: 1700000000, exp: 1900000000 });
  const strong = 'Zq7Lm2Xv9Rb4Kd8Hs3Wn6Yc1';
  const bad = ['JWT_SECRET', 'ADMIN_PASSWORD', 'AWS_SECRET_ACCESS_KEY', 'SENTRY_AUTH_TOKEN', 'SMTP_PASS', 'GOOGLE_CLIENT_SECRET'];
  const repo = project({
    ...Object.fromEntries(bad.map((name, i) => [`bad${i}/.env`, `${name}=${strong}\n`])),
    'good/.env': [`NEXT_PUBLIC_SUPABASE_ANON_KEY=${anon}`, `SUPABASE_ANON_KEY=${anon}`, 'NEXT_PUBLIC_APP_URL=https://a.example.test', `STRIPE_PUBLISHABLE_KEY=pk_live_${rand(24)}`,
      'DATABASE_URL=postgresql://postgres:postgres@db:5432/app', 'REDIS_URL=redis://:devpassword@redis:6379', 'JWT_SECRET=test-secret', 'ADMIN_PASSWORD=changeme',
      'API_TOKEN=', 'MAX_TOKEN=4000', ''].join('\n'),
  });
  gitIn(repo, 'init', '-q');
  gitIn(repo, 'add', '-A');
  const res = await check.run(ctxFor(repo));
  assert.deepEqual(gated(res).filter((f) => f.blocking).map((f) => f.location.file).sort(), bad.map((_, i) => `bad${i}/.env`).sort());
  assert.ok(!JSON.stringify(res).includes(strong));
});

test('SvelteKit dynamic public variables are read in .svelte files too', async () => {
  const res = await run({ 'src/routes/+page.svelte': "<script>\n  import { env } from '$env/dynamic/public';\n  const x = env.PUBLIC_DATABASE_URL;\n</script>\n" });
  assert.deepEqual(res.findings.map((f) => f.key), ['public-env-secret:env:PUBLIC_DATABASE_URL']);
});
