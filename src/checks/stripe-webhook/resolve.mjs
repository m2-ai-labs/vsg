// Import resolution for the Stripe checks. Small on purpose, so it can be swapped for a shared resolver:
//   resolveImport(ctx, fromFile, specifier) -> project file (posix, relative) | null
// Handles relative paths, the @/ and ~/ aliases, tsconfig/jsconfig `paths` and `baseUrl`, index files and a .js ending that
// stands for a .ts file. Only reads files; nothing from the project is run. `export ... from` is followed by project.mjs.
import path from 'node:path';
import { projectFiles, readText } from '../_lib/source.mjs';

const SUFFIXES = ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.mts', '.cts'];
const cache = new WeakMap(); // ctx -> { files, configs, packages }

const of = (ctx) => {
  if (!cache.has(ctx)) cache.set(ctx, { files: new Set(projectFiles(ctx)), configs: new Map(), packages: null });
  return cache.get(ctx);
};

const clean = (p) => {
  const n = path.posix.normalize(p).replace(/^\.\//, '');
  return n === '.' ? '' : n;
};

function asFile(files, base) {
  if (base === null || base.startsWith('..')) return null;
  const stems = [base, base.replace(/\.[cm]?jsx?$/, '')];
  for (const stem of new Set(stems)) {
    if (files.has(stem) && /\.[cm]?[jt]sx?$/.test(stem)) return stem;
    for (const suffix of SUFFIXES) if (files.has(`${stem}${suffix}`)) return `${stem}${suffix}`;
  }
  for (const suffix of SUFFIXES) {
    const index = clean(`${base}/index${suffix}`);
    if (files.has(index)) return index;
  }
  return null;
}

/** JSON with comments and trailing commas, as tsconfig files allow. Returns null when it cannot be parsed. */
function parseJsonc(text) {
  const out = text.replace(/^\uFEFF/, '').replace(/("(?:\\.|[^"\\])*")|\/\/[^\n]*|\/\*[\s\S]*?\*\//g, (m, str) => str ?? '')
    .replace(/("(?:\\.|[^"\\])*")|,(?=\s*[}\]])/g, (m, str) => str ?? '');
  try { return JSON.parse(out); } catch { return null; }
}

/** { baseDir, paths: [[pattern, [targets]]], pathsDir } for one config file, following relative `extends`. */
function readConfig(ctx, file, seen = new Set()) {
  if (seen.has(file) || seen.size > 4) return null;
  seen.add(file);
  const { files } = of(ctx);
  if (!files.has(file)) return null;
  const json = parseJsonc(readText(ctx, file) ?? '');
  if (!json) return null;
  const dir = clean(path.posix.dirname(file));
  let out = { baseDir: null, paths: null, pathsDir: dir };
  for (const parent of [json.extends].flat()) {
    if (typeof parent !== 'string' || !parent.startsWith('.')) continue;
    const target = clean(path.posix.join(dir, parent.endsWith('.json') ? parent : `${parent}.json`));
    out = readConfig(ctx, target, seen) ?? out;
  }
  const options = json.compilerOptions ?? {};
  if (typeof options.baseUrl === 'string') out = { ...out, baseDir: clean(path.posix.join(dir, options.baseUrl)) };
  if (options.paths && typeof options.paths === 'object') out = { ...out, paths: Object.entries(options.paths), pathsDir: dir };
  return out;
}

/** Folders from the importing file up to the project root ('' last). */
function foldersUp(file) {
  const out = [];
  for (let dir = path.posix.dirname(file); dir !== '.' && dir !== '/'; dir = path.posix.dirname(dir)) out.push(dir);
  return [...out, ''];
}

function configFor(ctx, fromFile) {
  const { configs, files } = of(ctx);
  for (const dir of foldersUp(fromFile)) {
    for (const name of ['tsconfig.json', 'jsconfig.json']) {
      const file = dir ? `${dir}/${name}` : name;
      if (!files.has(file)) continue;
      if (!configs.has(file)) configs.set(file, readConfig(ctx, file));
      return configs.get(file);
    }
  }
  return null;
}

/** Packages that live in this repository (workspaces): name -> { dir, json }. */
function workspaces(ctx) {
  const store = of(ctx);
  if (!store.packages) {
    store.packages = new Map();
    for (const file of [...store.files].filter((f) => f.endsWith('/package.json')).sort()) {
      const json = parseJsonc(readText(ctx, file) ?? '');
      if (typeof json?.name === 'string' && !store.packages.has(json.name)) store.packages.set(json.name, { dir: clean(path.posix.dirname(file)), json });
    }
  }
  return store.packages;
}

/** The file a package's "exports" entry points at: a string, or the first of its conditions that is one. */
const exportTarget = (entry) => (typeof entry === 'string' ? entry
  : entry && typeof entry === 'object' ? ['import', 'require', 'node', 'default'].map((k) => exportTarget(entry[k])).find(Boolean) ?? null : null);

/** `@acme/billing` or `@acme/billing/webhook` when the package is a folder of this repository. */
function workspaceImport(ctx, specifier) {
  const parts = specifier.split('/');
  const name = specifier.startsWith('@') ? parts.slice(0, 2).join('/') : parts[0];
  const found = workspaces(ctx).get(name);
  if (!found) return null;
  const { files } = of(ctx);
  const sub = specifier.slice(name.length + 1);
  const { dir, json } = found;
  const exports = typeof json.exports === 'string' || (json.exports && !Object.keys(json.exports).some((k) => k.startsWith('.'))) ? { '.': json.exports } : json.exports ?? {};
  let listed = exportTarget(exports[sub ? `./${sub}` : '.']);
  if (!listed && sub) {
    for (const [key, value] of Object.entries(exports)) {
      const [head, tail] = key.replace(/^\.\//, '').split('*');
      if (tail !== undefined && sub.startsWith(head) && sub.endsWith(tail)) { listed = exportTarget(value)?.replace('*', sub.slice(head.length, sub.length - tail.length)) ?? null; break; }
    }
  }
  const main = !sub && typeof json.main === 'string' ? json.main : null;
  // a listed file is often built output that is not there: the source folder is tried next
  for (const base of [listed, main, sub ? sub : null, sub ? `src/${sub}` : 'src/index', sub ? null : 'index']) {
    const hit = base ? asFile(files, clean(path.posix.join(dir, base))) : null;
    if (hit) return hit;
  }
  return null;
}

export function resolveImport(ctx, fromFile, specifier) {
  const { files } = of(ctx);
  if (typeof specifier !== 'string' || !specifier) return null;
  if (specifier.startsWith('./') || specifier.startsWith('../') || specifier === '.' || specifier === '..') {
    return asFile(files, clean(path.posix.join(path.posix.dirname(fromFile), specifier)));
  }
  const config = configFor(ctx, fromFile);
  if (config?.paths) {
    const matches = [];
    for (const [pattern, targets] of config.paths) {
      const [head, tail] = pattern.split('*');
      const star = tail === undefined ? (specifier === pattern ? '' : null)
        : specifier.startsWith(head) && specifier.endsWith(tail) && specifier.length >= head.length + tail.length
          ? specifier.slice(head.length, specifier.length - tail.length) : null;
      if (star !== null) matches.push({ length: head.length, star, targets });
    }
    for (const { star, targets } of matches.sort((a, b) => b.length - a.length)) {
      for (const target of [targets].flat()) {
        if (typeof target !== 'string') continue;
        const hit = asFile(files, clean(path.posix.join(config.baseDir ?? config.pathsDir, target.replace('*', star))));
        if (hit) return hit;
      }
    }
  }
  if (specifier.startsWith('@/') || specifier.startsWith('~/')) {
    const rest = specifier.slice(2);
    const roots = [...foldersUp(fromFile).filter((dir) => dir && files.has(`${dir}/package.json`)).slice(0, 1), ''];
    for (const root of roots) {
      for (const base of [clean(path.posix.join(root, 'src', rest)), clean(path.posix.join(root, rest))]) {
        const hit = asFile(files, base);
        if (hit) return hit;
      }
    }
    return null;
  }
  const based = config?.baseDir !== null && config?.baseDir !== undefined ? asFile(files, clean(path.posix.join(config.baseDir, specifier))) : null;
  return based ?? workspaceImport(ctx, specifier);
}

/** True when the specifier names project code (so failing to resolve it means code VSG could not find, not a package). */
export const isProjectSpecifier = (specifier) => /^(?:\.{1,2}(?:\/|$)|@\/|~\/)/.test(specifier);
