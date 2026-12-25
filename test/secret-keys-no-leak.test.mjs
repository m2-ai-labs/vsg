// The hard rule: no output of VSG holds a detected key, any 12 characters of its secret part, or a hash of it.
// Every case of both fixture sets goes into one git repository (some files then removed, so history has keys too), and the real
// command line scans it. Every output file and everything printed is searched.
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { after, before, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { gitIn } from './helpers/secrets-repo.mjs';
import { needsGit, rm, tmp } from './helpers/index.mjs';
import { materialize } from './helpers/synthetic-keys.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const bin = path.join(here, '..', 'bin', 'vsg.mjs');
const WINDOW = 12;
let work;
let repo;
const seen = new Map();
before(() => {
  work = tmp('vsg-no-leak-');
  repo = path.join(work, 'project');
  fs.mkdirSync(repo);
  for (const set of ['secret-keys', 'wrangler-secrets']) {
    const root = path.join(here, 'fixtures', 'checks', set);
    for (const e of fs.readdirSync(root, { withFileTypes: true })) if (e.isDirectory()) materialize(path.join(root, e.name), path.join(repo, `${set}-${e.name}`), seen);
  }
  fs.writeFileSync(path.join(repo, 'package.json'), '{ "name": "everything", "private": true, "dependencies": { "next": "16.0.0" } }\n');
  // files that cannot be parsed, with a key on the broken line: errors must not quote it
  materialize(writeBroken(path.join(work, 'broken')), path.join(repo, 'broken'), seen);
});
after(() => rm(work));

function writeBroken(dir) {
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'package.json'), '{ "name": "broken" }\n');
  fs.writeFileSync(path.join(dir, 'wrangler.toml'), '[vars]\nK = "@@STRIPE_LIVE_91@@\n');
  fs.writeFileSync(path.join(dir, 'wrangler.json'), '{ "vars": { "K": @@STRIPE_LIVE_92@@ } }\n');
  return dir;
}

/** Everything that must never show up: { needle -> marker name }. */
function needles() {
  const out = new Map();
  for (const [name, { value, secret }] of seen) {
    if (!secret.length) continue;
    for (const part of secret) for (let i = 0; i + WINDOW <= part.length; i++) out.set(part.slice(i, i + WINDOW), name);
    for (const s of [value, ...secret]) {
      const hash = crypto.createHash('sha256').update(s).digest('hex');
      out.set(hash.slice(0, 8), `${name} (hash)`);
    }
  }
  return out;
}

const filesUnder = (dir) => fs.readdirSync(dir, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? filesUnder(path.join(dir, e.name)) : [path.join(dir, e.name)]));

function assertClean(label, text, wanted) {
  for (const [needle, name] of wanted) {
    const at = text.indexOf(needle);
    // the message names the key and the text around the hit, with the hit itself blanked out
    if (at >= 0) assert.fail(`${label} shows part of ${name}, after: ${JSON.stringify(text.slice(Math.max(0, at - 80), at))}`);
  }
}

test('no output holds a key, a 12-character piece of one or its hash, in scan and deep runs', needsGit, () => {
  gitIn(repo, 'init', '-q');
  gitIn(repo, 'add', '-A', '-f');
  gitIn(repo, 'commit', '-qm', 'everything');
  for (const gone of ['secret-keys-vulnerable-1/lib', 'secret-keys-vulnerable-2/certs', 'secret-keys-ambiguous-1/tests']) fs.rmSync(path.join(repo, gone), { recursive: true });
  gitIn(repo, 'add', '-A');
  gitIn(repo, 'commit', '-qm', 'remove some');
  const wanted = needles();
  assert.ok(wanted.size > 1000, 'the fixtures supplied synthetic keys');

  const env = { ...process.env, VSG_HOME: path.join(work, 'home') };
  delete env.VSG_EXTENDED;
  let earlier = null;
  for (const [mode, extra] of [['scan', []], ['deep', []], ['scan', ['--json']]]) {
    const out = path.join(work, `out-${mode}${extra.length}`);
    const args = [bin, mode, repo, '--out', out, '--offline', ...extra, ...(earlier ? ['--compare', earlier] : [])];
    const r = spawnSync(process.execPath, args, { encoding: 'utf8', env, maxBuffer: 64 * 1024 * 1024 });
    assert.ok([1, 2].includes(r.status), `${mode} exited ${r.status}: ${String(r.stderr).slice(-300).length} characters of errors`);
    assertClean(`${mode} terminal output`, `${r.stdout}\n${r.stderr}`, wanted);
    const files = filesUnder(out);
    for (const name of ['report.md', 'findings.json', 'results.sarif', 'coverage.json', 'run.log']) assert.ok(files.some((f) => f.endsWith(name)), name);
    for (const file of files) assertClean(`${mode} ${path.relative(out, file)}`, fs.readFileSync(file, 'utf8'), wanted);

    const doc = JSON.parse(fs.readFileSync(path.join(out, 'findings.json'), 'utf8'));
    const rules = new Set(doc.findings.flatMap((f) => f.sources.map((s) => s.ruleId)));
    for (const rule of ['secret-in-source-stripe', 'secret-in-build-stripe', 'wrangler-secret-in-vars', 'wrangler-dev-vars-committed']) assert.ok(rules.has(rule), `${mode} found ${rule}`);
    if (mode === 'deep') assert.ok([...rules].some((x) => x.startsWith('secret-in-history-')), 'deep read the history');
    earlier ??= out;
  }
});
