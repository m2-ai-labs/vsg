// What is installed: every supported lockfile with its manifests and registry settings, the manifests no lockfile covers, the
// lockfiles VSG does not read, and what the project says is private. Reads project files as text only. Lockfiles are often larger than
// the 1 MiB limit of readText, so they have their own bounded reader with the same rules: regular files inside the project only,
// never through a link.
import fs from 'node:fs';
import path from 'node:path';
import { graphKind, manifestDeps, normPyName, pyprojectDeps, readLockGraph, registryPolicy, requirementsFacts, workspaceMatcher } from '../_lib/lockfiles.mjs';
import { noteNotLookedAt, projectFiles, readText } from '../_lib/source.mjs';
import { decodeText } from '../../core/scope.mjs';
import { declaredPrivate } from './privacy.mjs';
import { savedCopyOf } from '../../core/nested.mjs';

export const MAX_LOCKFILE_BYTES = 32 * 1024 * 1024;
const MAX_LINKING_BYTES = 1024 * 1024;
const base = (f) => f.slice(f.lastIndexOf('/') + 1);
const dirOf = (f) => (f.includes('/') ? f.slice(0, f.lastIndexOf('/')) : '');
const join = (dir, name) => (dir ? `${dir}/${name}` : name);
const parentDirs = (dir) => { const out = [dir]; while (dir) { dir = dirOf(dir); out.push(dir); } return out; };

/** Lockfiles of package managers VSG cannot read. They are named in the result. */
export const UNREAD_LOCKS = {
  'Pipfile.lock': 'PyPI', 'pdm.lock': 'PyPI', 'deno.lock': 'npm', 'composer.lock': 'PHP', 'Gemfile.lock': 'Ruby', 'go.sum': 'Go', 'Cargo.lock': 'Rust',
};
const unreadEcosystem = (name) => (Object.hasOwn(UNREAD_LOCKS, name) ? UNREAD_LOCKS[name] : /^pylock(\.[^.]+)?\.toml$/.test(name) ? 'PyPI' : null);

/** A project file as text: UTF-8, or UTF-16 with or without a byte order mark (Windows PowerShell writes UTF-16). */
function readLockfile(ctx, file, max = MAX_LOCKFILE_BYTES) {
  const full = path.join(ctx.repo, file);
  const stat = fs.lstatSync(full);
  if (!stat.isFile()) throw new Error('it is not a regular file');
  if (stat.size > max) throw new Error(`it is larger than ${Math.round(max / 1024 / 1024)} MiB`);
  const bytes = fs.readFileSync(full);
  let text = decodeText(bytes);
  if (text === null) {
    // UTF-16 without a mark: plain English text has a zero in every second byte
    const zeros = [0, 1].map((odd) => bytes.subarray(0, 4000).filter((b, i) => i % 2 === odd && b === 0).length);
    const half = Math.min(bytes.length, 4000) / 2;
    if (zeros[1] > half * 0.8 && !zeros[0]) text = bytes.toString('utf16le');
    if (text?.includes('\0')) text = null;
  }
  if (text === null) throw new Error('it is not text VSG can read (save it again as UTF-8)');
  return text;
}

const packageJson = (ctx, file) => {
  const text = readText(ctx, file);
  if (text === null) return null;
  try { const j = JSON.parse(text); return j && typeof j === 'object' ? j : null; } catch { return null; }
};

// ---- requirements files ----
const NAMED_REQUIREMENTS = /(^|\/)(?:[^/]*requirements[^/]*\.txt|requirements\/[^/]+\.txt)$/i;
// a name beyond requirements*.txt is only taken for a requirements file when every line reads like one
const looksLikeRequirements = (lines) => lines.length > 0 && lines.every((l) => l.startsWith('-') || l.includes('://') || /^\.{0,2}[\\/]|^\.$/.test(l)
  || /^[A-Za-z0-9][A-Za-z0-9._-]*\s*(\[[^\]]*\])?\s*($|[=<>!~@;])/.test(l));

/**
 * The requirements files of the project, with the files they include or are included by, through any number of levels. Returns
 * { files: Map file -> { privateIndex, constraintOnly }, unreadable: [{ file, why }] }, and adds to `names` every name in files that
 * use a private index. A group of linked files shares one answer: an index line in any of them, or a link VSG cannot follow.
 */
function requirementFiles(ctx, files, names) {
  const byLower = new Map(files.map((f) => [f.toLowerCase(), f]));
  const found = new Map(); // file -> { facts, links: Set, open: boolean }
  const unreadable = [];
  const read = (file) => {
    if (found.has(file)) return found.get(file);
    const named = graphKind(file) === 'requirements' || NAMED_REQUIREMENTS.test(file);
    const node = { facts: { lines: [], includes: [], privateIndex: false }, links: new Set(), open: false, constraint: null };
    found.set(file, node);
    try { node.facts = requirementsFacts(readLockfile(ctx, file, named ? MAX_LOCKFILE_BYTES : MAX_LINKING_BYTES)); } catch (e) {
      node.open = true;
      if (named) unreadable.push({ file, why: e.message });
    }
    return node;
  };
  const link = (a, b) => { found.get(a).links.add(b); found.get(b).links.add(a); };
  const queue = files.filter((f) => /\.(txt|in)$/i.test(f));
  for (let i = 0; i < queue.length; i++) {
    const file = queue[i];
    const node = read(file);
    for (const inc of node.facts.includes) {
      const written = inc.target.replace(/\\/g, '/');
      const rel = path.posix.normalize(join(dirOf(file), written));
      // an address, a variable, an absolute path or a file outside the project: what it says about indexes cannot be known
      const to = /:\/\/|\$|^\/|^~|^[A-Za-z]:/.test(written) || rel.startsWith('..') ? null : byLower.get(rel.toLowerCase());
      if (!to) { node.open = true; continue; }
      const known = found.has(to);
      const target = read(to);
      target.constraint = inc.constraint && target.constraint !== false;
      link(file, to);
      if (!known && !/\.(txt|in)$/i.test(to)) queue.push(to);
    }
  }
  // pip-compile writes x.txt from x.in, and can leave the index lines out of the output
  for (const file of found.keys()) if (file.endsWith('.in') && found.has(file.replace(/\.in$/, '.txt'))) link(file, file.replace(/\.in$/, '.txt'));

  const result = new Map();
  const seen = new Set();
  for (const first of [...found.keys()].sort()) {
    if (seen.has(first)) continue;
    const group = [first];
    seen.add(first);
    for (let i = 0; i < group.length; i++) for (const next of found.get(group[i]).links) if (!seen.has(next)) { seen.add(next); group.push(next); }
    const nodes = group.map((f) => found.get(f));
    const privateIndex = nodes.some((n) => n.open || n.facts.privateIndex);
    const starts = group.filter((f) => graphKind(f) === 'requirements' || (NAMED_REQUIREMENTS.test(f) && looksLikeRequirements(found.get(f).facts.lines)));
    // every name in a group that uses a private index is private, whichever file or lockfile it is pinned in
    if (privateIndex && (starts.length || nodes.some((n) => n.facts.privateIndex))) for (const n of nodes) for (const line of n.facts.lines) {
      const name = /^([A-Za-z0-9][A-Za-z0-9._-]*)/.exec(line)?.[1] ?? /#egg=([A-Za-z0-9._-]+)/.exec(line)?.[1];
      if (name) names.add(normPyName(name));
    }
    if (!starts.length) continue;
    for (const file of group) {
      const node = found.get(file);
      if (file.endsWith('.in') || (node.open && !node.facts.lines.length)) continue;
      result.set(file, { privateIndex, constraintOnly: node.constraint === true && !starts.includes(file) });
    }
  }
  return { files: result, unreadable };
}

/** Dependencies a package.json declares that the lockfile covering it does not record at all. */
function notRecorded(ctx, dir, graph) {
  if (!graph.names) return [];
  const missing = new Set();
  for (const member of graph.installs ?? []) {
    const pj = packageJson(ctx, join(member ? join(dir, member) : dir, 'package.json'));
    if (!pj) continue;
    const optional = new Set(Object.keys(pj.optionalDependencies ?? {}).concat(Object.keys(pj.peerDependencies ?? {})));
    for (const d of manifestDeps(pj)) {
      if (!optional.has(d.name) && !/^(file|link|portal|workspace):/.test(d.spec) && !graph.names.has(d.name)) missing.add(d.name);
    }
  }
  return [...missing].sort();
}

/**
 * Returns { locks: [{ file, kind, packages, unpinned, missing }], unreadable: [{ file, why }], unlocked: [file],
 * unread: [{ file, ecosystem }], privacy: { names: { npm, PyPI }, unproven: { npm, PyPI }, scopes: Set } }.
 * unlocked = manifests with dependencies whose installed versions no lockfile records.
 */
export function inventory(ctx) {
  const files = projectFiles(ctx);
  const present = new Set(files);
  const declared = declaredPrivate(ctx, files, (f) => packageJson(ctx, f));
  const requirements = requirementFiles(ctx, files, declared.names.PyPI);
  const lockFiles = files.filter((f) => (graphKind(f) && graphKind(f) !== 'requirements') || requirements.files.has(f));
  const kindOf = (f) => (requirements.files.has(f) ? 'requirements' : graphKind(f));
  const lockDirs = new Map(); // ecosystem -> folders that hold a lockfile
  const ecosystemOf = (kind) => (['npm-lock', 'pnpm-lock', 'yarn-lock', 'bun-lock'].includes(kind) ? 'npm' : 'PyPI');
  for (const f of lockFiles) {
    const eco = ecosystemOf(kindOf(f));
    if (!lockDirs.has(eco)) lockDirs.set(eco, new Set());
    lockDirs.get(eco).add(dirOf(f));
    if (base(dirOf(f)).toLowerCase() === 'requirements') lockDirs.get(eco).add(dirOf(dirOf(f)));
  }
  const packageJsons = files.filter((f) => base(f) === 'package.json');
  const covered = new Set(); // package.json folders a readable or unreadable lockfile speaks for
  const locks = [];
  const unreadable = requirements.unreadable.filter((u) => !requirements.files.has(u.file));
  const unproven = { npm: false, PyPI: declared.pythonIndexDeclared };

  for (const file of lockFiles) {
    const dir = dirOf(file);
    const kind = kindOf(file);
    try {
      const manifests = new Map();
      if (kind === 'yarn-lock') {
        const root = packageJson(ctx, join(dir, 'package.json'));
        if (root) manifests.set('', root);
        const member = workspaceMatcher(root?.workspaces);
        for (const f of packageJsons) {
          const folder = dirOf(f);
          if (dir && !folder.startsWith(`${dir}/`)) continue;
          const rel = dir ? folder.slice(dir.length + 1) : folder;
          if (rel && member(rel)) { const pj = packageJson(ctx, f); if (pj) manifests.set(rel, pj); }
        }
      }
      const beside = kind === 'requirements' && base(dir).toLowerCase() === 'requirements' ? dirOf(dir) : dir;
      const pyproject = present.has(join(beside, 'pyproject.toml')) ? readText(ctx, join(beside, 'pyproject.toml')) ?? '' : '';
      const link = requirements.files.get(file);
      const graph = readLockGraph(file, readLockfile(ctx, file), { manifests, pyproject, configs: declared.configs, privateIndex: link?.privateIndex, kind });
      if (ecosystemOf(kind) === 'npm') for (const m of graph.members) covered.add(m ? join(dir, m) : dir);
      locks.push({ file, kind, packages: graph.packages, unpinned: link?.constraintOnly ? [] : graph.unpinned ?? [], missing: notRecorded(ctx, dir, graph) });
    } catch (e) {
      // the reason is our own wording or a parser position, never file content
      unreadable.push({ file, why: e instanceof SyntaxError ? 'it is not valid (a merge conflict or a half-written file is the usual cause)' : e.message });
      covered.add(dir);
      unproven[ecosystemOf(kind)] = true; // it may mark packages private, and VSG cannot see which
    }
  }

  const unread = files.flatMap((f) => { const ecosystem = unreadEcosystem(base(f)); return ecosystem ? [{ file: f, ecosystem }] : []; });
  const unlocked = packageJsons.filter((f) => {
    if (covered.has(dirOf(f))) return false;
    const pj = packageJson(ctx, f);
    if (pj === null || !manifestDeps(pj).length) return false;
    const original = savedCopyOf(f, packageJsons, (x) => packageJson(ctx, x)?.name);
    if (original) noteNotLookedAt(ctx, f, `a saved copy of ${original} in a tool's own folder`);
    return !original;
  });
  // a binary bun.lockb cannot be read
  for (const f of files.filter((x) => base(x) === 'bun.lockb' && !present.has(join(dirOf(x), 'bun.lock')))) {
    unreadable.push({ file: f, why: 'bun.lockb is a binary file; run "bun install --save-text-lockfile" to create bun.lock' });
    unproven.npm = true;
  }
  const pyLocked = (dir) => parentDirs(dir).some((d) => lockDirs.get('PyPI')?.has(d));
  for (const f of files.filter((x) => base(x) === 'pyproject.toml')) {
    if (!pyLocked(dirOf(f)) && pyprojectDeps(readText(ctx, f) ?? '').size) unlocked.push(f);
  }
  return {
    locks, unreadable, unread, unlocked: unlocked.sort(),
    privacy: { names: declared.names, unproven, scopes: registryPolicy(declared.configs).privateScopes },
  };
}
