// Nested repositories: coding agents leave full checkouts (git worktrees, clones) inside a working copy, usually gitignored.
// Scanners that deliberately ignore .gitignore would read each copy and report every finding once per copy, so those directories are
// skipped everywhere and reported. A directory below the scan root is skipped when the outer repository tracks nothing inside it and it
// is either a worktree the outer repository itself lists (in .git/worktrees) or holds a git repository of its own (a `.git` directory,
// or a `.git` file that points at one). A folder name or a `.git` entry that points nowhere is not enough: it cannot hide code.
// Tracked content is always scanned: a `.git` file planted inside a tracked folder cannot hide that folder.
import fs from 'node:fs';
import path from 'node:path';
import { gitSync, gitText } from './git.mjs';
import { ALWAYS_SKIP_DIRS, buildOutputReason, isOutputDir, hasProjectMarker, isSamePath, MAX_DEPTH, outputInside, primedScope, trackedIndex } from './scope.mjs';
import { cleanLine } from './findings.mjs';

const realOf = (p) => { try { return fs.realpathSync.native(p); } catch { return path.resolve(p); } };
const keyOf = (p) => { const real = realOf(p); return process.platform === 'win32' || process.platform === 'darwin' ? real.toLowerCase() : real; };

/** The folders the repository around `root` lists as its worktrees, each of them whether or not its .git file is still there. */
function registeredWorktrees(root) {
  const found = new Set();
  const common = gitText(root, ['rev-parse', '--git-common-dir']);
  if (!common) return found;
  const registry = path.resolve(root, common, 'worktrees');
  let names = [];
  try { names = fs.readdirSync(registry); } catch { return found; }
  for (const name of names) {
    try {
      const link = fs.readFileSync(path.join(registry, name, 'gitdir'), 'utf8').trim();
      if (link) found.add(keyOf(path.dirname(path.resolve(registry, name, link))));
    } catch { /* an entry without a back link lists nothing */ }
  }
  return found;
}

/** True when the folder's `.git` entry is a repository git could open. */
function holdsRepository(dir) {
  const entry = path.join(dir, '.git');
  try {
    let home = entry;
    if (fs.statSync(entry).isFile()) {
      const target = /^gitdir:\s*(.+)$/m.exec(fs.readFileSync(entry, 'utf8'))?.[1]?.trim();
      if (!target) return false;
      home = path.resolve(dir, target);
    }
    return fs.existsSync(path.join(home, 'HEAD'));
  } catch { return false; }
}

/**
 * Nested repositories below `root`: [{ path (relative, posix), kind: 'worktree' | 'repo' | 'submodule' }], sorted.
 * Does not enter node_modules and similar, and stops descending at a nested repository.
 * If the outer repository exists but git cannot list it, nothing is skipped: scanning too much is safe, hiding code is not.
 */
export function findNestedRepos(root) {
  root = path.resolve(root);
  const found = [];
  const outRel = outputInside(root, primedScope(root)?.out);
  const insideGit = () => gitText(root, ['rev-parse', '--is-inside-work-tree']) === 'true';
  let index; // undefined: not asked yet; null: no outer repository; false: git failed
  const outer = () => {
    if (index !== undefined) return index;
    return (index = insideGit() ? (trackedIndex(root) ?? false) : null);
  };
  let worktrees;
  // asked of every folder: the real path is only worked out when git lists a worktree at all
  const listed = (dir) => (worktrees ??= registeredWorktrees(root)).size > 0 && worktrees.has(keyOf(dir));
  const tracked = (rel) => !!outer() && outer().dirs.has(rel);
  let failed = false;
  const walk = (dir, rel, depth) => {
    if (depth > MAX_DEPTH || failed) return;
    let entries;
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
    if (rel) {
      const marked = entries.some((e) => e.name === '.git');
      const gitlink = marked && !!outer()?.gitlinks?.has(rel);
      const worktree = listed(dir);
      if (worktree || gitlink || (marked && holdsRepository(dir))) {
        const ix = outer();
        if (ix === false) { failed = true; return; }
        if (ix === null || !ix.dirs.has(rel)) {
          found.push({ path: rel, kind: ix?.gitlinks.has(rel) ? 'submodule' : worktree ? 'worktree' : 'repo' });
          return;
        }
        // the outer repository tracks files here: not a nested repository, keep looking inside
      }
    }
    const marker = hasProjectMarker(entries);
    for (const e of entries) {
      if (e.isSymbolicLink() || !e.isDirectory() || ALWAYS_SKIP_DIRS.has(e.name)) continue;
      const child = rel ? `${rel}/${e.name}` : e.name;
      if (outRel && isSamePath(child, outRel)) continue;
      // build output is not searched for checkouts; a worktree listed by git still counts wherever it is
      if (isOutputDir(child, marker) && !listed(path.join(dir, e.name)) && buildOutputReason(root, child, tracked)) continue;
      walk(path.join(dir, e.name), child, depth + 1);
    }
  };
  walk(root, '', 0);
  return failed ? [] : found.sort((a, b) => a.path.localeCompare(b.path));
}

/**
 * Which of `rels` (root-relative directories) git ignores while the repository tracks nothing in them. check-ignore never reports tracked
 * files, but a directory holding a force-added file is still reported as ignored, so tracked directories are removed here.
 * Returns [] when git cannot say (nothing is then skipped).
 */
export function ignoredUntracked(root, rels) {
  if (!rels.length) return [];
  const r = gitSync(root, ['check-ignore', '-z', '--stdin'], { input: rels.join('\0') });
  if (r.error || (r.status !== 0 && r.status !== 1)) return [];
  const ignored = r.stdout.split('\0').filter(Boolean);
  if (!ignored.length) return [];
  const ix = trackedIndex(root);
  return ix ? ignored.filter((p) => !ix.dirs.has(p) && !ix.gitlinks.has(p)) : [];
}

/**
 * Trailing `git ls-files` arguments that keep git out of nested checkouts. Without them `ls-files --others` lists every file of every
 * untracked worktree (2.3 million entries, 105 s, on a working copy with 100 of them); with them it takes under a second.
 */
export const excludeNested = (nested) => (nested?.length ? ['--', '.', ...nested.map((n) => `:(exclude,literal)${n.path}`)] : []);

/** One line for report.md and coverage evidence, or '' when nothing was skipped. */
export function nestedSummary(nested) {
  if (!nested?.length) return '';
  const first = nested.slice(0, 10).map((n) => cleanLine(n.kind === 'submodule' ? `${n.path} (submodule, scan it separately)` : n.path));
  return `Skipped ${nested.length} nested git ${nested.length === 1 ? 'repository or worktree' : 'repositories or worktrees'} (not part of this repository): ${first.join(', ')}${nested.length > 10 ? `, and ${nested.length - 10} more` : ''}.`;
}

// ---- nested folders that hold a project of their own ----
const CHECKABLE = /^(?:package\.json|pyproject\.toml|requirements.*\.txt|\.env.*|\.mcp\.json|CLAUDE\.md|AGENTS\.md)$|\.(?:[cm]?[jt]sx?|py|sql|html?|vue|svelte|astro)$/i;
const MAX_ENTRIES = 20_000;

/** True when the folder holds a manifest or code. Gives up as "yes" on a very large or unreadable folder. */
function holdsProject(dir) {
  const queue = [{ dir, depth: 0 }];
  let seen = 0;
  while (queue.length) {
    const next = queue.shift();
    let entries;
    try { entries = fs.readdirSync(next.dir, { withFileTypes: true }); } catch { return true; }
    for (const e of entries) {
      if (++seen > MAX_ENTRIES) return true;
      if (e.isSymbolicLink()) continue;
      if (e.isFile() && CHECKABLE.test(e.name)) return true;
      if (e.isDirectory() && !ALWAYS_SKIP_DIRS.has(e.name) && next.depth < MAX_DEPTH) queue.push({ dir: path.join(next.dir, e.name), depth: next.depth + 1 });
    }
  }
  return false;
}

/**
 * The skipped nested folders that hold something VSG would check if it were run inside them. A worktree of this repository is a second
 * copy of the project, not a part of the app that would otherwise go unchecked.
 */
export function uncheckedProjects(root, nested) {
  root = path.resolve(root);
  return (nested ?? []).filter((n) => n.kind !== 'worktree' && holdsProject(path.join(root, n.path))).map((n) => n.path);
}

// ---- leftover copies ----
// An agent worktree that was only half removed has no .git entry any more, so it is read like any other folder and every problem in
// it is listed a second time. It is still checked (a folder name cannot hide code); the result only says why there are duplicates.
const TOOL_COPY = /^((?:.*\/)?(?:\.worktrees|\.trees|worktrees|\.claude\/worktrees|\.codex\/worktrees|\.cursor\/worktrees)\/[^/]+)\//;
const COMPARED_FILES = 200;

function sameFile(a, b) {
  try {
    const size = fs.statSync(a).size;
    return size === fs.statSync(b).size && (size > 1024 * 1024 || fs.readFileSync(a).equals(fs.readFileSync(b)));
  } catch { return false; }
}

function mostlySame(root, files, known, copy, home) {
  const mine = files.filter((f) => f.startsWith(copy)).slice(0, COMPARED_FILES);
  const same = mine.filter((f) => { const other = home + f.slice(copy.length); return known.has(other) && sameFile(path.join(root, f), path.join(root, other)); });
  return mine.length > 0 && same.length >= mine.length * 0.8;
}

/** [{ path, of }]: folders under a tool's worktree folder that hold the same project as `of` ('' is the project folder itself). */
export function leftoverCopies(root, files, packageJsons) {
  const nameOf = (file) => { try { return JSON.parse(fs.readFileSync(path.join(root, file), 'utf8').replace(/^\uFEFF/, '')).name ?? null; } catch { return null; } };
  const known = new Set(files);
  const found = [];
  for (const manifest of packageJsons) {
    const copy = TOOL_COPY.exec(manifest)?.[1];
    if (!copy || found.some((c) => c.path === `${copy}/`)) continue;
    const inner = manifest.slice(copy.length + 1);
    const name = nameOf(manifest);
    if (!name) continue;
    const home = packageJsons.find((other) => !TOOL_COPY.test(other) && (other === inner || other.endsWith(`/${inner}`)) && nameOf(other) === name
      && mostlySame(root, files, known, `${copy}/`, other.slice(0, -inner.length)));
    if (home !== undefined) found.push({ path: `${copy}/`, of: home.slice(0, -inner.length) });
  }
  return found;
}

/** The note a result carries about leftover copies, or ''. */
export const copiesSummary = (copies) => (copies?.length
  ? cleanLine(`${copies.slice(0, 3).map((c) => c.path).join(', ')}${copies.length > 3 ? ` and ${copies.length - 3} more` : ''} ${copies.length === 1 ? 'looks' : 'look'} like a second copy of this project (a leftover assistant worktree?). ${copies.length === 1 ? 'It was' : 'They were'} checked too, so a problem may be listed twice. Delete what you no longer need.`)
  : '');

/**
 * The package.json this one is a saved copy of, or null. Tools keep snapshots of files in their own hidden folders (a folder whose
 * name starts with a dot). A package.json there with the same package name as one outside is such a copy, not a second project.
 */
export function savedCopyOf(file, packageJsons, nameOf) {
  const hidden = (f) => f.split('/').slice(0, -1).some((part) => part.startsWith('.'));
  if (!hidden(file)) return null;
  const name = nameOf(file);
  return name ? packageJsons.find((other) => !hidden(other) && nameOf(other) === name) ?? null : null;
}
