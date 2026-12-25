// Explicit scan targets for tools that walk "." themselves. Opengrep (with --no-git-ignore) and Betterleaks still traverse a directory they
// are told to exclude, so a tree with 100 agent worktrees (millions of node_modules files) takes tens of minutes even though every file in
// them is excluded. Handing the tool the directory's entries instead, and leaving the dropped paths out, avoids that traversal.
import fs from 'node:fs';
import path from 'node:path';
import { ignoredUntracked } from '../../core/nested.mjs';
import { isSamePath, outputInside } from '../../core/scope.mjs';

/**
 * The run's output folder as a root-relative posix path when it lies inside the project, otherwise ''. Spelled as it is on disk, so a
 * tool that compares names exactly still skips it on a system where "--out Reports" also opens "reports".
 */
export function outputRel(ctx) {
  const rel = outputInside(ctx.repo, ctx.out);
  if (!rel) return '';
  const real = [];
  for (const part of rel.split('/')) {
    let names = [];
    try { names = fs.readdirSync(path.join(ctx.repo, ...real)); } catch { /* not there yet: keep the given spelling */ }
    real.push(names.includes(part) ? part : names.find((n) => isSamePath(n, part)) ?? part);
  }
  return real.join('/');
}

const MAX_TARGETS = 600; // keep the command line short; past this the plain "." scan (with its exclusions) is the safer choice

/**
 * Same as scanTargets, and when `skipIgnored` is set also leaves out the directories among the targets that git ignores and the repository
 * does not track (build output, browser profiles). Returns { targets, ignoredDirs, prunedDirs } (prunedDirs: pruned-name directories below
 * the top level that were left out, for the coverage evidence).
 */
export function scanTargetsWithIgnored(repo, dropPaths, pruneNames, skipIgnored) {
  const { targets, prunedDirs } = planTargets(repo, dropPaths, pruneNames);
  if (!skipIgnored || targets[0] === '.') return { targets, ignoredDirs: [], prunedDirs };
  const isDir = (t) => { try { return fs.statSync(path.join(repo, t)).isDirectory(); } catch { return false; } };
  const rel = (t) => (t.startsWith('./') ? t.slice(2) : t);
  const ignoredDirs = ignoredUntracked(repo, targets.filter(isDir).map(rel));
  const out = targets.filter((t) => !ignoredDirs.includes(rel(t)));
  return out.length ? { targets: out, ignoredDirs, prunedDirs } : { targets, ignoredDirs: [], prunedDirs };
}

const MAX_DEPTH = 10;

/**
 * Directories named in `pruneNames` that sit below the top level (for example an untracked project's own node_modules), as root-relative
 * posix paths. Opengrep still walks a directory it is told to exclude (40,000 files of one nested node_modules cost 40 seconds), so these
 * are left out of the targets as well. Does not enter them, nested checkouts (`skip`) or symbolic links.
 */
function innerPruned(repo, skip, prune) {
  const found = [];
  const walk = (rel, depth) => {
    if (depth > MAX_DEPTH) return;
    let entries;
    try { entries = fs.readdirSync(path.join(repo, rel), { withFileTypes: true }); } catch { return; }
    for (const e of entries) {
      if (e.isSymbolicLink() || !e.isDirectory()) continue;
      const r = rel ? `${rel}/${e.name}` : e.name;
      if (skip.has(r)) continue;
      if (prune.has(e.name)) { if (rel) found.push(r); continue; }
      walk(r, depth + 1);
    }
  };
  walk('', 0);
  return found;
}

/**
 * Root-relative targets ("./a/b") that cover everything under `repo` except `dropPaths` (root-relative posix paths), any directory
 * named in `pruneNames` at the top level, and any such directory deeper down (see innerPruned). Only directories that contain a dropped
 * path are expanded; every other entry is handed over whole.
 * Returns ["."] when nothing is dropped, so an ordinary repository is scanned exactly as before.
 */
export const scanTargets = (repo, dropPaths = [], pruneNames = []) => planTargets(repo, dropPaths, pruneNames).targets;

/** scanTargets plus the pruned directories found below the top level: { targets, prunedDirs }. */
export function planTargets(repo, dropPaths = [], pruneNames = []) {
  const prune = new Set(pruneNames);
  const prunedDirs = prune.size ? innerPruned(repo, new Set(dropPaths), prune) : [];
  const drop = new Set([...dropPaths, ...prunedDirs]);
  if (!drop.size) return { targets: ['.'], prunedDirs: [] };
  const ancestors = new Set();
  for (const p of drop) for (let i = p.indexOf('/'); i > 0; i = p.indexOf('/', i + 1)) ancestors.add(p.slice(0, i));
  const targets = [];
  const expand = (rel) => {
    let entries;
    try { entries = fs.readdirSync(path.join(repo, rel), { withFileTypes: true }); } catch { return; }
    for (const e of entries) {
      const r = rel ? `${rel}/${e.name}` : e.name;
      if (e.isSymbolicLink() || drop.has(r) || (e.isDirectory() && prune.has(e.name))) continue;
      if (e.isDirectory() && ancestors.has(r)) expand(r);
      else targets.push(r.startsWith('-') ? `./${r}` : r); // plain relative paths: a path allowlist is anchored on them, so "./" would defeat it
    }
  };
  expand('');
  return targets.length && targets.length <= MAX_TARGETS ? { targets, prunedDirs } : { targets: ['.'], prunedDirs: [] };
}
