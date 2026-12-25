// One base-ref resolver for the acceptance review and dependency changes. The CI case: actions/checkout fetches origin/<branch> but never
// creates origin/HEAD, so the acceptance review used to say "no base ref" while dep-change found the main baseline.
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import path from 'node:path';
import { reviewItems, resolveBaseRef } from '../src/core/accept.mjs';
import { DEFAULT_BASES, resolveBase } from '../src/core/base-ref.mjs';
import { resolveBase as depChangeResolveBase } from '../src/checks/dep-change/index.mjs';
import { git, gitBase, makeCtx, makeRepo, writeFiles } from './helpers/dep-change.mjs';
import { rm } from './helpers/index.mjs';

const made = [];
const repoOf = (files) => { const d = makeRepo(files, { prefix: 'vsg-base-' }); made.push(path.dirname(d)); return d; };
after(() => { for (const d of made) rm(d); });

/** A product with an accepted finding at the base, and a branch that adds a second acceptance. */
function ciRepo() {
  const repo = repoOf({ 'README.md': 'x', 'vsg.accept.json': '[]' });
  const baseSha = gitBase(repo); // main, recorded as origin/main only: no origin/HEAD, as in actions/checkout
  git(repo, 'checkout', '-q', '-b', 'feature');
  writeFiles(repo, { 'vsg.accept.json': JSON.stringify([{ fingerprint: 'a'.repeat(64), reason: 'public by design', approvedBy: 'Sam Rivera', approvedAt: '2026-10-01', expires: '2026-12-01' }]) });
  git(repo, 'add', '.');
  git(repo, 'commit', '-q', '-m', 'accept');
  return { repo, baseSha };
}

test('without origin/HEAD (a CI checkout) the base is the merge-base with origin/main, and both consumers agree', async () => {
  const { repo, baseSha } = ciRepo();
  const base = resolveBase(repo);
  assert.equal(base.sha, baseSha);
  assert.equal(base.ref, 'origin/main');
  assert.equal(resolveBaseRef(repo), baseSha);
  const dep = await depChangeResolveBase(makeCtx(repo, {}));
  assert.deepEqual({ sha: dep.sha, ref: dep.ref, how: dep.how }, { sha: base.sha, ref: base.ref, how: base.how });
  const items = reviewItems(repo, base.sha, base.why);
  assert.equal(items.length, 1);
  assert.match(items[0], /^Acceptance added for aaaaaaaaaaaa: public by design/);
});

test('the order is --base, vsg.config.json baseRef, origin/HEAD, origin/main, origin/master; the pull request base is just --base origin/<branch>', () => {
  assert.deepEqual(DEFAULT_BASES, ['origin/HEAD', 'origin/main', 'origin/master']);
  const { repo, baseSha } = ciRepo();
  const head = git(repo, 'rev-parse', 'HEAD');
  assert.equal(resolveBase(repo, { flag: 'origin/main' }).sha, baseSha);
  assert.equal(resolveBase(repo, { flag: 'HEAD' }).how, '--base');
  assert.equal(resolveBase(repo, { config: { baseRef: 'HEAD' } }).how, 'vsg.config.json baseRef');
  assert.equal(resolveBase(repo, { flag: 'origin/main', config: { baseRef: 'HEAD' } }).sha, baseSha, 'the flag beats the config');
  assert.equal(resolveBase(repo, { config: { baseRef: 'HEAD' } }).sha, head);
  git(repo, 'update-ref', 'refs/remotes/origin/HEAD', head); // origin/HEAD wins over origin/main when it exists
  assert.equal(resolveBase(repo).ref, 'origin/HEAD');
  git(repo, 'update-ref', '-d', 'refs/remotes/origin/HEAD');
  git(repo, 'update-ref', '-d', 'refs/remotes/origin/main');
  git(repo, 'update-ref', 'refs/remotes/origin/master', baseSha);
  assert.equal(resolveBase(repo).ref, 'origin/master');
});

test('no base: each cause is named, and the review item says why instead of guessing', () => {
  const { repo } = ciRepo();
  assert.match(resolveBase(repo, { flag: 'origin/nope' }).why, /base ref "origin\/nope" does not exist/);
  assert.equal(resolveBaseRef(repo, { flag: 'origin/nope' }), null);
  git(repo, 'update-ref', '-d', 'refs/remotes/origin/main');
  const none = resolveBase(repo);
  assert.match(none.why, /no remote default branch/);
  assert.match(reviewItems(repo, none.sha, none.why)[0], /^No base ref is available \(no remote default branch .*\), so acceptance and policy changes could not be compared/);
  const bare = repoOf({ 'README.md': 'x' });
  assert.match(resolveBase(bare).why, /not a git repository/);
  const outer = repoOf({ 'README.md': 'x' });
  gitBase(outer);
  writeFiles(outer, { 'inner/a.txt': 'x' });
  assert.match(resolveBase(path.join(outer, 'inner')).why, /not the root of its git repository/);
});

/** The Windows short (8.3) spelling of a folder, or null when the drive does not make short names. */
function shortSpelling(folder) {
  const r = spawnSync('cmd.exe', ['/d', '/s', '/c', `"for %I in ("${folder}") do @echo %~sI"`], { encoding: 'utf8', windowsVerbatimArguments: true });
  const short = r.stdout?.trim();
  return short && short.toLowerCase() !== folder.toLowerCase() ? short : null;
}

test('a repository given by its Windows short name is still the root of its git repository', { skip: process.platform !== 'win32' && 'Windows short names only' }, (t) => {
  const repo = repoOf({ 'long folder name for a short one/README.md': 'x' });
  const project = path.join(repo, 'long folder name for a short one');
  const baseSha = gitBase(project);
  const short = shortSpelling(project);
  if (!short) return t.skip('this drive does not make short names');
  assert.equal(resolveBase(short).sha, baseSha, resolveBase(short).why);
});
