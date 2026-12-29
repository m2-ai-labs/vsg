// What belongs to the project: one set of rules for every file listing, one walk, and one way to turn bytes into text.
// Anything that is left unread because of a limit is reported back to the caller, so a run can say so instead of passing.
import fs from 'node:fs';
import path from 'node:path';
import { gitSync, gitText } from './git.mjs';
import { passOver } from './generated.mjs';

/** Skipped at any depth: dependencies, git's own folder, VSG's output and tool caches. */
export const ALWAYS_SKIP_DIRS = new Set(['node_modules', '.git', '.vsg', '.next', '.expo', '.venv', '__pycache__', '.turbo', '.cache', '.pnpm-store']);
/** Build output and virtual environments, but only where a tool would put them (see isOutputDir). */
export const OUTPUT_DIR_NAMES = new Set(['build', 'dist', 'coverage', 'venv', 'out']);
export const MAX_DEPTH = 25;
export const MAX_FILES = 100_000;
const PROJECT_MARKERS = new Set(['package.json', 'pyproject.toml']);

export const hasProjectMarker = (entries) => entries.some((e) => PROJECT_MARKERS.has(e.name));

/**
 * True when the folder `rel` (posix, relative to the project) is build output: it has one of the usual names, it sits directly in the
 * project root or in a folder with its own manifest, and it is not part of an app/ or pages/ routing tree (where "build" or "coverage"
 * is simply the name of a page or an API route).
 */
export function isOutputDir(rel, parentHasMarker) {
  const parts = rel.split('/');
  const name = parts.pop();
  if (!OUTPUT_DIR_NAMES.has(name)) return false;
  if (parts.length && !parentHasMarker) return false;
  return !parts.some((p) => p === 'app' || p === 'pages');
}

/** { dirs (every folder holding tracked files), gitlinks (submodules) } relative to root, or null when git cannot say. */
export function trackedIndex(root) {
  const r = gitSync(root, ['ls-files', '-s', '-z']);
  if (r.error || r.status !== 0) return null;
  const dirs = new Set();
  const gitlinks = new Set();
  for (const entry of r.stdout.split('\0')) {
    const m = /^(\d+) \S+ \d\t([\s\S]+)$/.exec(entry);
    if (!m) continue;
    const p = m[2];
    if (m[1] === '160000') { gitlinks.add(p); continue; }
    for (let i = p.indexOf('/'); i > 0; i = p.indexOf('/', i + 1)) dirs.add(p.slice(0, i));
  }
  return { dirs, gitlinks };
}

/** Asks git once, and only when needed, whether a folder holds files that are committed or staged. */
export function trackedLookup(root) {
  let index;
  return (rel) => {
    if (index === undefined) index = gitText(root, ['rev-parse', '--is-inside-work-tree']) === 'true' ? trackedIndex(root) : null;
    return !!index?.dirs.has(rel);
  };
}

const fold = (p) => (process.platform === 'win32' || process.platform === 'darwin' ? p.toLowerCase() : p);

/** `out` as a posix path relative to root when it lies strictly inside the project, otherwise ''. */
export function outputInside(root, out) {
  if (!out) return '';
  const rel = path.relative(path.resolve(root), path.resolve(out)).split(path.sep).join('/');
  return rel && rel !== '..' && !rel.startsWith('../') && !path.isAbsolute(rel) ? rel : '';
}
export const isSamePath = (a, b) => fold(a) === fold(b);

export const OUTPUT_ENTRIES = /^(?:\.gitignore|\.lock|\.vsg-output|\.staging-\d+|report\.md|report-details\.md|findings\.json|results\.sarif|coverage\.json|inventory\.json|run\.log|raw|agent|proofs)$/;
/** Names in the output folder that VSG did not write. A folder that holds the project's own files must not disappear from the scan quietly. */
export function foreignOutputEntries(root, out) {
  if (!outputInside(root, out)) return [];
  try { return fs.readdirSync(out).filter((n) => !OUTPUT_ENTRIES.test(n)).sort(); } catch { return []; }
}

/**
 * True when a folder is the output of an earlier VSG run, whatever it was called: the three result files are there, the findings file
 * names VSG, and nothing else is. Reading it back would report the earlier findings as new problems. A folder that also holds anything
 * of the project's own is scanned as usual.
 */
function isEarlierOutput(dir, entries) {
  const names = new Set(entries.map((e) => e.name));
  if (!['findings.json', 'coverage.json', 'report.md'].every((n) => names.has(n)) || ![...names].every((n) => OUTPUT_ENTRIES.test(n))) return false;
  let fd;
  try {
    const head = Buffer.alloc(200);
    fd = fs.openSync(path.join(dir, 'findings.json'), 'r');
    return head.toString('utf8', 0, fs.readSync(fd, head, 0, head.length, 0)).includes('"vsgVersion"');
  } catch { return false; } finally { if (fd !== undefined) fs.closeSync(fd); }
}

// ---- is a folder with a build-like name really build output? ----
// The name alone proves nothing: people keep hand-written code in folders called build, dist, out, coverage and venv. A folder is left
// out only when something shows it is generated, and everything left out is reported.
const HAND_WRITTEN = /(?<!\.d)\.(?:ts|mts|cts)$|\.(?:tsx|jsx|vue|svelte|astro|sql|py)$/i;
const PLAIN_SCRIPT = /\.[cm]?js$/i;
const CHECKED_PLACE = /(^|\/)(?:app|pages|api|routes|server|supabase|actions)\//;
const COVERAGE_REPORT = /^(?:lcov\.info|coverage-final\.json|coverage-summary\.json|clover\.xml|cobertura-coverage\.xml|\.coverage)$/;
const EVIDENCE_FILES = 20_000;

const readStart = (file, bytes = 64 * 1024) => {
  let fd;
  try {
    const buffer = Buffer.alloc(bytes);
    fd = fs.openSync(file, 'r');
    return buffer.toString('utf8', 0, fs.readSync(fd, buffer, 0, bytes, 0));
  } catch { return ''; } finally { if (fd !== undefined) fs.closeSync(fd); }
};
const listing = (dir) => { try { return fs.readdirSync(dir, { withFileTypes: true }); } catch { return []; } };

/** The file in the project that names this folder as where build output goes, or null. */
function configuredOutput(root, rel) {
  const name = rel.split('/').at(-1);
  const parent = rel.split('/').slice(0, -1).join('/');
  const value = `['"](?:\\./)?${name}/?['"]`;
  const rules = [[/^next\.config\.[cm]?[jt]s$/, `\\bdistDir\\s*:\\s*${value}`], [/^tsconfig.*\.json$/, `"outDir"\\s*:\\s*${value}`],
    [/^vite\.config\.[cm]?[jt]s$/, `\\boutDir\\s*:\\s*${value}`], [/^vercel\.json$/, `"(?:outputDirectory|distDir)"\\s*:\\s*${value}`]];
  // a settings file speaks for the folder beside it
  for (const e of listing(path.join(root, parent))) {
    const rule = e.isFile() && rules.find(([file]) => file.test(e.name));
    if (rule && new RegExp(rule[1]).test(readStart(path.join(root, parent, e.name)))) return parent ? `${parent}/${e.name}` : e.name;
  }
  return null;
}

/** True when a plain JavaScript file carries no sign that a build tool wrote it. */
function looksWritten(full, siblings) {
  const name = path.basename(full);
  if (/\.min\./.test(name) || siblings.has(`${name}.map`) || siblings.has(name.replace(PLAIN_SCRIPT, '.d.ts'))) return false;
  const text = readStart(full);
  if (/sourceMappingURL|__webpack_require__|__esModule|__commonJS|__toCommonJS|@generated/.test(text)) return false;
  return text.length / text.split('\n').length <= 200;
}

/** True when source outside the folder imports something inside it. */
function importedFromOutside(root, rel) {
  const name = rel.split('/').at(-1);
  const spec = new RegExp(`(?:\\bfrom|\\brequire\\s*\\(|\\bimport\\s*\\(|\\bimport)\\s*['"]((?:\\.{1,2}|@|~)/[^'"]*\\b${name}(?:/[^'"]*)?)['"]`, 'g');
  const queue = [''];
  let seen = 0;
  while (queue.length) {
    const dir = queue.shift();
    for (const e of listing(path.join(root, dir))) {
      const child = dir ? `${dir}/${e.name}` : e.name;
      if (e.isDirectory()) { if (!ALWAYS_SKIP_DIRS.has(e.name) && !OUTPUT_DIR_NAMES.has(e.name)) queue.push(child); continue; }
      if (!e.isFile() || !/\.(?:[cm]?[jt]s|[jt]sx|vue|svelte|astro)$/i.test(e.name)) continue;
      if (++seen > EVIDENCE_FILES) return false;
      for (const m of readStart(path.join(root, child)).matchAll(spec)) {
        const target = m[1].startsWith('.') ? path.posix.join(dir, m[1]) : m[1].slice(2);
        if (target === rel || target.startsWith(`${rel}/`)) return true;
      }
    }
  }
  return false;
}

/** Looks inside the folder: 'written' when it holds source somebody wrote, otherwise why it looks generated. */
function contentsOf(root, rel) {
  const top = listing(path.join(root, rel)).map((e) => e.name);
  if (top.includes('pyvenv.cfg')) return 'a Python virtual environment';
  if (top.some((n) => COVERAGE_REPORT.test(n))) return 'a test coverage report';
  const queue = [rel];
  const scripts = [];
  let seen = 0;
  while (queue.length) {
    const dir = queue.shift();
    const entries = listing(path.join(root, dir));
    const siblings = new Set(entries.map((e) => e.name));
    for (const e of entries) {
      if (++seen > EVIDENCE_FILES) return 'build output (very large, with no hand-written source in what was examined)';
      const child = `${dir}/${e.name}`;
      if (e.isDirectory()) { if (!ALWAYS_SKIP_DIRS.has(e.name)) queue.push(child); continue; }
      if (HAND_WRITTEN.test(e.name)) return 'written';
      if (PLAIN_SCRIPT.test(e.name) && scripts.length < 2000 && looksWritten(path.join(root, child), siblings)) {
        if (CHECKED_PLACE.test(child.slice(rel.length + 1)) || /^\s*['"]use server['"]/m.test(readStart(path.join(root, child)))) return 'written';
        scripts.push(child);
      }
    }
  }
  return scripts.length && importedFromOutside(root, rel) ? 'written' : 'build output (no hand-written source in it)';
}

/** Whether git can say what the project ignores. Not when the project folder itself is ignored by a repository above it. */
function gitAnswers(root, memo) {
  if (!memo.has('git')) memo.set('git', gitText(root, ['rev-parse', '--is-inside-work-tree']) === 'true' && gitSync(root, ['check-ignore', '-q', '.']).status === 1);
  return memo.get('git');
}

/**
 * Why the build-like folder `rel` is left out, or null when it is part of the project and must be read. `tracked(rel)` says whether git
 * holds files in it (then it is always read).
 */
export function buildOutputReason(root, rel, tracked, memo = primedScope(root)?.memo ?? new Map()) {
  const key = `out:${rel}`;
  if (memo.has(key)) return memo.get(key);
  let why = null;
  if (!tracked(rel)) {
    const config = configuredOutput(root, rel);
    if (gitAnswers(root, memo) && gitSync(root, ['check-ignore', '-q', '--', rel]).status === 0) why = 'build output (git ignores it)';
    else if (config) why = `build output (${config} names it as the output folder)`;
    else {
      const found = contentsOf(root, rel);
      why = found === 'written' ? null : found;
    }
  }
  memo.set(key, why);
  return why;
}

// ---- links and junctions ----
const SOURCE_OR_CONFIG = /^(?:package\.json|pyproject\.toml|requirements.*\.txt|\.env.*|\.mcp\.json|CLAUDE\.md|AGENTS\.md)$|\.(?:[cm]?[jt]sx?|py|sql|html?|vue|svelte|astro)$/i;
// Folder names that change how the checks read the files under them.
const MEANINGFUL = ['app', 'pages', 'api', 'supabase', 'migrations', 'functions'];
const within = (parent, child) => { const r = path.relative(parent, child); return r === '' || (r !== '..' && !r.startsWith(`..${path.sep}`) && !path.isAbsolute(r)); };

/** True when a folder outside the project holds code or settings. Gives up as "yes" on a very large or unreadable folder. */
function holdsSource(dir) {
  const queue = [dir];
  let seen = 0;
  while (queue.length) {
    const next = queue.shift();
    let entries;
    try { entries = fs.readdirSync(next, { withFileTypes: true }); } catch { return true; }
    for (const e of entries) {
      if (++seen > EVIDENCE_FILES) return true;
      if (e.isFile() && SOURCE_OR_CONFIG.test(e.name)) return true;
      if (e.isDirectory() && !ALWAYS_SKIP_DIRS.has(e.name)) queue.push(path.join(next, e.name));
    }
  }
  return false;
}

/**
 * Walks the project. `nested` are the nested repositories to leave out, `out` the run's output folder. A link or junction that points
 * inside the project is followed once when what it points to would not be read the same way at its real place. One that points outside
 * is never followed. Returns { files (posix, sorted), cut (folders not entered because of a limit), unreadable (folders that could not
 * be listed), skippedOutput (build output folders left out), passedOver ([{ path, why }], everything left out on purpose),
 * outside ([{ path, why }], links to code outside the project: the run cannot pass over those) }.
 */
export function walkProject(root, { nested = [], out = null } = {}) {
  root = path.resolve(root);
  const skip = new Set(nested.map((n) => n.path));
  const outRel = outputInside(root, out);
  const memo = primedScope(root)?.memo ?? new Map();
  const tracked = trackedLookup(root);
  let realRoot = root;
  try { realRoot = fs.realpathSync(root); } catch { /* reported as unreadable below */ }
  const files = [];
  const cut = [];
  const unreadable = [];
  const skippedOutput = [];
  const passedOver = [];
  const outside = [];
  const links = []; // folder links that stay inside the project: { at, real }
  let full = false;

  const addFile = (child) => {
    if (files.length >= MAX_FILES) { full = true; cut.push(child); return; }
    const key = `file:${child}`;
    if (!memo.has(key)) {
      let size = 0;
      try { size = fs.statSync(path.join(root, child)).size; } catch { /* the reader reports it */ }
      memo.set(key, passOver(path.join(root, child), child, size));
    }
    const passed = memo.get(key);
    if (passed) passedOver.push({ path: child, why: passed.why, ...(passed.drop ? { dropped: true } : {}) });
    if (!passed?.drop) files.push(child);
  };

  const addLink = (child, name) => {
    if (ALWAYS_SKIP_DIRS.has(name) || (outRel && isSamePath(child, outRel))) return;
    let real;
    let stat;
    try { real = fs.realpathSync(path.join(root, child)); stat = fs.statSync(real); } catch { passedOver.push({ path: child, why: 'a link that points nowhere' }); return; }
    if (!within(realRoot, real)) {
      const code = stat.isDirectory() ? holdsSource(real) : SOURCE_OR_CONFIG.test(name);
      (code ? outside : passedOver).push({ path: child, why: code ? 'a link to code outside the project' : 'a link to something outside the project (no code in it)' });
      return;
    }
    const to = path.relative(realRoot, real).split(path.sep).join('/');
    if (to.split('/').some((p) => ALWAYS_SKIP_DIRS.has(p))) { passedOver.push({ path: child, why: 'a link into installed dependencies or a tool cache' }); return; }
    // a link to the folder that holds it, or above: everything there is read already
    if (stat.isDirectory() && !(to === '' || child === to || child.startsWith(`${to}/`))) links.push({ at: child, to });
  };

  const walk = (rel, depth) => {
    if (full) return;
    let entries;
    try { entries = fs.readdirSync(path.join(root, rel), { withFileTypes: true }); } catch { unreadable.push(rel || '.'); return; }
    if (rel && isEarlierOutput(path.join(root, rel), entries)) { skippedOutput.push(rel); passedOver.push({ path: `${rel}/`, why: 'the results of an earlier VSG run' }); return; }
    if (depth > MAX_DEPTH) { if (entries.length) cut.push(rel); return; }
    const marker = hasProjectMarker(entries);
    for (const e of entries) {
      const child = rel ? `${rel}/${e.name}` : e.name;
      if (e.isSymbolicLink()) { if (!skip.has(child)) addLink(child, e.name); continue; }
      if (e.isDirectory()) {
        if (skip.has(child) || (outRel && isSamePath(child, outRel))) continue;
        if (ALWAYS_SKIP_DIRS.has(e.name)) {
          // git's own data and the installed packages beside a manifest are never the project's code; every other one is named
          if (e.name !== '.git' && !(e.name === 'node_modules' && marker)) passedOver.push({ path: `${child}/`, why: e.name === 'node_modules' ? 'installed packages' : "a tool's own working folder, which VSG never reads" });
          continue;
        }
        if (isOutputDir(child, marker)) {
          const why = buildOutputReason(root, child, tracked, memo);
          if (why) { skippedOutput.push(child); passedOver.push({ path: `${child}/`, why }); continue; }
        }
        walk(child, depth + 1);
      } else if (e.isFile()) {
        addFile(child);
        if (full) return;
      }
    }
  };
  walk('', 0);

  // Links inside the project, now that it is known what was read at its real place.
  const followed = new Set();
  for (let i = 0; i < links.length && !full; i++) {
    const { at, to } = links[i];
    const read = files.some((f) => f.startsWith(`${to}/`));
    const same = MEANINGFUL.every((word) => !at.split('/').includes(word) || to.split('/').includes(word));
    if ((read && same) || followed.has(to)) continue;
    followed.add(to);
    walk(at, at.split('/').length);
  }
  const byPath = (a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0);
  return { files: files.sort(), cut: cut.sort(), unreadable: unreadable.sort(), skippedOutput: skippedOutput.sort(), passedOver: passedOver.sort(byPath), outside: outside.sort(byPath) };
}

/**
 * Bytes to text. Understands the byte order marks that Windows tools write (UTF-8, UTF-16 in either order) and removes them.
 * Returns null for content with NUL bytes and no such mark: that is not text VSG can read.
 */
export function decodeText(buffer) {
  let text;
  if (buffer[0] === 0xff && buffer[1] === 0xfe) text = buffer.toString('utf16le', 2);
  else if (buffer[0] === 0xfe && buffer[1] === 0xff) text = Buffer.from(buffer.subarray(2, 2 + ((buffer.length - 2) & ~1))).swap16().toString('utf16le');
  else if (buffer[0] === 0xef && buffer[1] === 0xbb && buffer[2] === 0xbf) text = buffer.toString('utf8', 3);
  else text = buffer.toString('utf8');
  return text.includes('\0') ? null : text;
}

export const stripBom = (text) => (text.charCodeAt(0) === 0xfeff ? text.slice(1) : text);

// The checks list files and read them knowing only the project path. A run records its settings here so they all see the same scope.
const primed = new Map();
export const primeScope = (root, scope) => { if (scope) primed.set(path.resolve(root), scope); else primed.delete(path.resolve(root)); };
export const primedScope = (root) => primed.get(path.resolve(root));
