// Retest of the three secret checks. A change that leaves the value anywhere, or that only makes it disappear, is never "fixed".
// Keys are generated (helpers/synthetic-keys.mjs); no key-shaped literal is in this file.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { after, before, test } from 'node:test';
import { discoverChecks } from '../src/core/checks.mjs';
import { runPipeline } from '../src/core/pipeline.mjs';
import { gitIn } from './helpers/secrets-repo.mjs';
import { needsGit, rm, tmp } from './helpers/index.mjs';
import { fill, synthetic } from './helpers/synthetic-keys.mjs';

process.env.VSG_OFFLINE = '1';

let work;
let checks;
let n = 0;
before(async () => { work = tmp('vsg-retest-secrets-'); checks = await discoverChecks(); });
after(() => rm(work));

const write = (repo, files) => {
  for (const [rel, text] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(repo, rel)), { recursive: true });
    fs.writeFileSync(path.join(repo, rel), fill(text));
  }
};
const commit = (repo, message) => { gitIn(repo, 'add', '-A'); gitIn(repo, 'commit', '-qm', message, '--allow-empty'); };

/** Scans `before`, changes the project, compares, and returns the states of the earlier findings of one check. */
async function retest(check, beforeFiles, change, { git = false } = {}) {
  const dir = path.join(work, `c${n++}`);
  const repo = path.join(dir, 'app');
  const only = checks.filter((c) => c.id === check);
  write(repo, beforeFiles);
  if (git) { gitIn(repo, 'init', '-q'); commit(repo, 'before'); }
  const run = (out, flags = {}) => runPipeline({ mode: 'scan', repo, out: path.join(dir, out), checks: only, flags: { offline: true, noReview: true, ...flags } });
  const first = await run('first');
  assert.ok(first.findings.length, 'the first run must report something');
  if (typeof change === 'function') change(repo);
  else {
    for (const entry of fs.readdirSync(repo)) if (entry !== '.git') fs.rmSync(path.join(repo, entry), { recursive: true, force: true });
    write(repo, change);
  }
  if (git && typeof change !== 'function') commit(repo, 'after');
  const second = await run('second', { compare: path.join(dir, 'first') });
  return second.comparison.items.filter((i) => i.previous);
}
const states = (items) => items.map((i) => i.state);
const notFixed = async (check, beforeFiles, cases, options) => {
  for (const [name, change] of Object.entries(cases)) {
    const items = await retest(check, beforeFiles, change, options);
    assert.ok(items.length && !states(items).includes('fixed'), `${name}: ${JSON.stringify(states(items))}`);
  }
};

// ---- secret-keys ----
const SOURCE = { 'package.json': '{}', 'lib/stripe.js': 'export const k = "@@STRIPE_LIVE_1@@";\n' };
const SERVED = { 'package.json': '{}', 'public/config.js': 'window.k = "@@STRIPE_LIVE_1@@";\n' };
const just = (files) => ({ 'package.json': '{}', ...files });

test('secret-keys: hiding or moving a key in source is never "fixed"', async () => {
  const key = synthetic('STRIPE_LIVE_1').value;
  await notFixed('secret-keys', SOURCE, {
    removed: just({ 'lib/stripe.js': 'export const k = process.env.STRIPE_SECRET_KEY;\n' }),
    placeholder: just({ 'lib/stripe.js': `export const k = "sk_live_${'x'.repeat(32)}";\n` }),
    'placeholder above the split key': just({ 'lib/stripe.js': `// sk_live_${'x'.repeat(32)}\nexport const k = 'sk_live_' + '${key.slice(8)}';\n` }),
    base64: just({ 'lib/stripe.js': `export const k = atob('${Buffer.from(key).toString('base64')}');\n` }),
    'test file': just({ 'lib/stripe.test.js': 'export const k = "@@STRIPE_LIVE_1@@";\n' }),
    'route named test': just({ 'app/api/test/route.js': 'export const k = "@@STRIPE_LIVE_1@@";\n' }),
    'large data file': just({ 'data/app.json': `{"pad":"${'a '.repeat(600_000)}","k":"@@STRIPE_LIVE_1@@"}` }),
  });
});

test('secret-keys: a served file that is deleted or moved is never "fixed", and the reason says to revoke', async () => {
  const items = await retest('secret-keys', SERVED, just({ 'public/other.js': 'ok();\n' }));
  assert.deepEqual(states(items), ['cannot_verify']);
  assert.match(items[0].reason, /must still be revoked at the provider/);
  await notFixed('secret-keys', SERVED, {
    cache: just({ 'public/cache/config.js': 'window.k = "@@STRIPE_LIVE_1@@";\n' }),
    subfolder: just({ 'public/js/config.js': 'window.k = "@@STRIPE_LIVE_1@@";\n' }),
    'other key': just({ 'public/config.js': 'window.k = "sk_live_your_key_here";\n' }),
  });
});

test('secret-keys: a committed key in a deleted file is never "fixed"', needsGit, async () => {
  await notFixed('secret-keys', SOURCE, { deleted: just({ 'README.md': 'x\n' }) }, { git: true });
});

// ---- wrangler-secrets ----
const HEAD = 'name = "w"\n';
const toml = (vars) => ({ 'package.json': '{}', 'wrangler.toml': `${HEAD}[vars]\n${vars}` });
const VAR = toml('API_TOKEN = "@@STRIPE_LIVE_1@@"\n');

test('wrangler-secrets: a value that is still there in another form is never "fixed"', async () => {
  const key = synthetic('STRIPE_LIVE_1').value;
  await notFixed('wrangler-secrets', VAR, {
    removed: toml(''),
    'renamed var': toml('OTHER = "@@STRIPE_LIVE_1@@"\n'),
    bearer: toml('API_TOKEN = "Bearer @@STRIPE_LIVE_1@@"\n'),
    json: toml('API_TOKEN = \'{"token":"@@STRIPE_LIVE_1@@"}\'\n'),
    base64: toml(`API_TOKEN = "${Buffer.from(key).toString('base64')}"\n`),
    'base64 under a plain name': toml(`API_TOKEN = "${Buffer.from(key).toString('base64')}"\nX = "1"\n`),
    split: toml(`API_TOKEN_A = "${key.slice(0, 20)}"\nAPI_TOKEN_B = "${key.slice(20)}"\n`),
    'moved to define': { 'package.json': '{}', 'wrangler.toml': `${HEAD}[define]\nAPI_TOKEN = "'@@STRIPE_LIVE_1@@'"\n` },
    'other config name': { 'package.json': '{}', 'wrangler.toml': HEAD, 'wrangler.prod.toml': `${HEAD}[vars]\nAPI_TOKEN = "@@STRIPE_LIVE_1@@"\n` },
  });
  const url = (p) => toml(`DATABASE_URL = "postgresql://app:${p}@db.internal-host.net/app"\n`);
  const password = synthetic('OPAQUE_1').value;
  await notFixed('wrangler-secrets', url(`!${password}`), {
    'percent encoded': url(`%21${password}`),
    'dollar first': url(`$${password}`),
    'query string': toml(`DATABASE_URL = "postgresql://db.internal-host.net/app?user=app&password=${password}"\n`),
  });
});

test('wrangler-secrets: a committed .dev.vars that was renamed, moved, untracked or cleaned is never "fixed"', needsGit, async () => {
  const base = { 'package.json': '{}', 'wrangler.toml': HEAD };
  const dev = (extra) => ({ ...base, ...extra });
  const token = 'API_TOKEN=@@STRIPE_LIVE_1@@\n';
  await notFixed('wrangler-secrets', dev({ '.dev.vars': token }), {
    'renamed to example': dev({ '.dev.vars.example': token }),
    'renamed to env': dev({ '.env.development': token }),
    moved: dev({ 'config/.dev.vars': token }),
    emptied: dev({ '.dev.vars': 'API_TOKEN=\n' }),
    deleted: dev({ '.gitignore': '.dev.vars*\n' }),
    bearer: dev({ '.dev.vars': 'AUTH="Bearer @@STRIPE_LIVE_1@@"\n' }),
    'ignored and untracked': (repo) => { write(repo, { '.gitignore': '.dev.vars\n' }); gitIn(repo, 'rm', '-q', '--cached', '.dev.vars'); commit(repo, 'untrack'); },
  }, { git: true });
});

test('wrangler-secrets: fixes that can be shown are "fixed"', async () => {
  assert.deepEqual(states(await retest('wrangler-secrets', VAR, toml('API_TOKEN = "<set with wrangler secret put>"\n'))), ['fixed']);
});

test('wrangler-secrets: a .dev.vars that was never committed and is now ignored is "fixed"', needsGit, async () => {
  const dir = { 'package.json': '{}', 'wrangler.toml': HEAD, '.dev.vars': 'API_TOKEN=@@STRIPE_LIVE_1@@\n' };
  const repo = path.join(work, `c${n++}`, 'app');
  write(repo, dir);
  gitIn(repo, 'init', '-q');
  gitIn(repo, 'add', '-A');
  const only = checks.filter((c) => c.id === 'wrangler-secrets');
  const run = (out, flags = {}) => runPipeline({ mode: 'scan', repo, out: path.join(repo, '..', out), checks: only, flags: { offline: true, noReview: true, ...flags } });
  await run('first');
  write(repo, { '.gitignore': '.dev.vars\n' });
  gitIn(repo, 'rm', '-q', '--cached', '.dev.vars');
  const second = await run('second', { compare: path.join(repo, '..', 'first') });
  assert.deepEqual(states(second.comparison.items.filter((i) => i.previous)), ['fixed']);
});

// ---- env-exposure ----
const pub = (name) => ({ 'package.json': '{}', '.env': `${name}=@@STRIPE_LIVE_1@@\n`, '.gitignore': '.env\n', 'app.js': `use(process.env.${name});\n` });
const PUB = pub('NEXT_PUBLIC_CHAT');

test('env-exposure: a public value that was only hidden or removed is never "fixed"', async () => {
  const key = synthetic('STRIPE_LIVE_1').value;
  const env = (value) => ({ ...PUB, '.env': `NEXT_PUBLIC_CHAT=${value}\n` });
  await notFixed('env-exposure', PUB, {
    bearer: env(`"Bearer ${key}"`),
    base64: env(Buffer.from(key).toString('base64')),
    'value removed': { ...PUB, '.env': '' },
    renamed: { ...PUB, '.env': `NEXT_PUBLIC_TALK=${key}\n`, 'app.js': 'use(process.env.NEXT_PUBLIC_TALK);\n' },
  });
});

test('env-exposure: a committed or served environment file that is deleted, renamed or untracked is never "fixed"', needsGit, async () => {
  const file = { 'package.json': '{}', '.env': 'STRIPE_SECRET_KEY=@@STRIPE_LIVE_1@@\n' };
  await notFixed('env-exposure', file, {
    deleted: { 'package.json': '{}' },
    example: { 'package.json': '{}', '.env.example': 'STRIPE_SECRET_KEY=@@STRIPE_LIVE_1@@\n' },
    moved: { 'package.json': '{}', 'config/.env': 'STRIPE_SECRET_KEY=@@STRIPE_LIVE_1@@\n' },
    untracked: (repo) => { write(repo, { '.gitignore': '.env\n' }); gitIn(repo, 'rm', '-q', '--cached', '.env'); commit(repo, 'untrack'); },
  }, { git: true });
  await notFixed('env-exposure', { 'package.json': '{}', 'public/.env': file['.env'] }, { 'served file deleted': { 'package.json': '{}' } });
});

test('env-exposure: dropping the public prefix, the advised fix, is "fixed"', async () => {
  const items = await retest('env-exposure', pub('NEXT_PUBLIC_API_SECRET'), { ...pub('API_SECRET'), '.gitignore': '.env\n' });
  assert.deepEqual(states(items.filter((i) => /NEXT_PUBLIC/.test(i.previous.title))), ['fixed']);
});
