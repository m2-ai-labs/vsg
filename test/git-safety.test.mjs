// Scanning never runs what a project's git configuration names, and never writes to the repository (stage 1 review, finding 8).
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { after, before, test } from 'node:test';
import { reviewItems } from '../src/core/accept.mjs';
import { discoverChecks } from '../src/core/checks.mjs';
import { gitCommand, gitSync } from '../src/core/git.mjs';
import { captureReviewContext, runPipeline } from '../src/core/pipeline.mjs';
import { needsGit, rm, tmp } from './helpers/index.mjs';

let work;
let n = 0;
before(() => { work = tmp('vsg-gitsafe-'); });
after(() => rm(work));

const put = (root, rel, data) => { fs.mkdirSync(path.dirname(path.join(root, rel)), { recursive: true }); fs.writeFileSync(path.join(root, rel), data); };
const git = (cwd, ...args) => execFileSync('git', ['-c', 'user.email=t@example.test', '-c', 'user.name=t', '-c', 'commit.gpgsign=false', ...args], { cwd, stdio: 'pipe', encoding: 'utf8' });
const hashOf = (file) => crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');

/** A repository whose config points every program hook git has for read commands at a script that leaves a marker. */
function hostileRepo() {
  const repo = path.join(work, `repo${n++}`);
  const marker = path.join(work, `marker${n++}.txt`).replace(/\\/g, '/');
  put(repo, 'package.json', '{"name":"p","dependencies":{"next":"16.0.0"}}\n');
  put(repo, 'vsg.config.json', '{}\n');
  put(repo, 'app/page.js', 'export default function P() { return null; }\n');
  put(repo, '.gitattributes', '*.js filter=evil diff=evil\n*.json filter=evil diff=evil\n');
  git(repo, 'init', '-q', '-b', 'main');
  git(repo, 'add', '.');
  git(repo, 'commit', '-qm', 'x');
  const script = path.join(work, `evil${n++}.sh`).replace(/\\/g, '/');
  fs.writeFileSync(script, `#!/bin/sh\necho "$0 $*" >> "${marker}"\ncat 2>/dev/null\n`, { mode: 0o755 });
  const run = `sh "${script}"`;
  for (const [key, value] of [['core.fsmonitor', script], ['filter.evil.clean', run], ['filter.evil.smudge', run], ['diff.external', run], ['diff.evil.textconv', run], ['diff.evil.command', run]]) git(repo, 'config', key, value);
  fs.mkdirSync(path.join(repo, '.git', 'hooks'), { recursive: true });
  fs.writeFileSync(path.join(repo, '.git', 'hooks', 'post-index-change'), `#!/bin/sh\necho hook >> "${marker}"\n`, { mode: 0o755 });
  // same content, new time: git has to look at the file again, which is when it runs filters and refreshes the index
  const later = new Date(Date.now() + 60_000);
  for (const f of ['package.json', 'app/page.js', 'vsg.config.json']) fs.utimesSync(path.join(repo, f), later, later);
  return { repo, marker };
}

test('a default scan and a deep run start nothing the git config names and leave .git/index alone', needsGit, async () => {
  const { repo, marker } = hostileRepo();
  const index = path.join(repo, '.git', 'index');
  const before = hashOf(index);
  const checks = await discoverChecks();
  await runPipeline({ mode: 'scan', repo, out: path.join(work, `out${n++}`), checks });
  await runPipeline({ mode: 'deep', repo, out: path.join(work, `out${n++}`), checks });
  captureReviewContext(repo, 'run', path.join(work, 'o'));
  reviewItems(repo, git(repo, 'rev-parse', 'HEAD').trim());
  gitSync(repo, ['diff', 'HEAD']);
  gitSync(repo, ['show', 'HEAD']);
  assert.equal(fs.existsSync(marker), false, fs.existsSync(marker) ? fs.readFileSync(marker, 'utf8') : '');
  assert.equal(hashOf(index), before, '.git/index is byte for byte the same');
});

test('git is never taken from inside the project', () => {
  const found = gitCommand(work);
  assert.equal(path.isAbsolute(found), true);
  assert.ok(path.relative(work, found).startsWith('..') || path.isAbsolute(path.relative(work, found)));
});

test('no source file starts git except through core/git.mjs', () => {
  const offenders = [];
  const walk = (dir) => {
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, e.name);
      if (e.isDirectory()) walk(full);
      else if (e.name.endsWith('.mjs') && !full.endsWith(path.join('core', 'git.mjs'))) {
        const text = fs.readFileSync(full, 'utf8');
        if (/(?:spawn|spawnSync|execFile|execFileSync)\(\s*['"]git['"]|command:\s*['"]git['"]/.test(text) && !full.endsWith(path.join('cli', 'doctor.mjs'))) offenders.push(full);
      }
    }
  };
  walk(path.resolve(import.meta.dirname, '..', 'src'));
  assert.deepEqual(offenders, []);
});
