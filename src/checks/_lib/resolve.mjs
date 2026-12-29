// A small project-wide module resolver shared by the sign-in analysis (server-action-auth and route-auth). It reads source text and
// syntax trees only. Each file is read and parsed at most once per run. Nothing from the scanned project is imported or run.
import path from 'node:path';
import { directivesOf, parseSource, unwrap } from './js-ast.mjs';
import { projectFiles, readText } from './source.mjs';

/** A name is followed through at most this many re-exporting files. */
export const MAX_HOPS = 3;

const EXTENSIONS = ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.mts', '.cts'];
const CODE = /\.(?:[cm]?[jt]s|[jt]sx)$/i;
const projects = new WeakMap(); // ctx -> project

export const keyName = (key) => key?.name ?? (typeof key?.value === 'string' ? key.value : null);

/** Every name a binding pattern declares, with the property it was taken from: [{ name, property }]. */
function patternEntries(pattern, property = null, out = []) {
  if (!pattern) return out;
  if (pattern.type === 'Identifier') out.push({ name: pattern.name, property });
  else if (pattern.type === 'ObjectPattern') for (const p of pattern.properties) patternEntries(p.type === 'RestElement' ? p.argument : p.value, keyName(p.key), out);
  else if (pattern.type === 'ArrayPattern') for (const e of pattern.elements) patternEntries(e, property, out);
  else if (pattern.type === 'AssignmentPattern') patternEntries(pattern.left, property, out);
  else if (pattern.type === 'RestElement') patternEntries(pattern.argument, property, out);
  return out;
}

const requireSource = (node) => {
  const n = unwrap(node);
  return n?.type === 'CallExpression' && n.callee.type === 'Identifier' && n.callee.name === 'require' && n.arguments[0]?.type === 'StringLiteral' ? n.arguments[0].value : null;
};

/**
 * The top level of one module. bindings: name -> { name, node, property } where node is the value (or the function or class declaration)
 * and property is set when the name was destructured from it. exports: name -> { local } | { node } | { source, imported }.
 */
function indexModule(file, program) {
  const imports = new Map();
  const bindings = new Map();
  const exports = new Map();
  const stars = [];
  const declare = (decl) => {
    const names = [];
    if (decl.type === 'VariableDeclaration') {
      for (const d of decl.declarations) {
        const source = d.init && requireSource(d.init);
        for (const { name, property } of patternEntries(d.id)) {
          if (source) imports.set(name, { source, imported: property ?? '*' });
          else { bindings.set(name, { name, node: d.init ?? null, property: d.id.type === 'Identifier' ? null : property }); names.push(name); }
        }
      }
    } else if (decl.id?.name && decl.type !== 'TSInterfaceDeclaration' && decl.type !== 'TSTypeAliasDeclaration') {
      bindings.set(decl.id.name, { name: decl.id.name, node: decl, property: null });
      names.push(decl.id.name);
    }
    return names;
  };
  for (const s of program.body) {
    if (s.type === 'ImportDeclaration') {
      if (s.importKind === 'type') continue;
      for (const spec of s.specifiers) {
        const imported = spec.type === 'ImportDefaultSpecifier' ? 'default' : spec.type === 'ImportNamespaceSpecifier' ? '*' : keyName(spec.imported);
        imports.set(spec.local.name, { source: s.source.value, imported });
      }
    } else if (s.type === 'ExportNamedDeclaration') {
      if (s.exportKind === 'type') continue;
      if (s.declaration) for (const name of declare(s.declaration)) exports.set(name, { local: name });
      for (const spec of s.specifiers ?? []) {
        if (spec.exportKind === 'type') continue;
        const exported = keyName(spec.exported);
        if (s.source) exports.set(exported, { source: s.source.value, imported: spec.type === 'ExportNamespaceSpecifier' ? '*' : keyName(spec.local) });
        else exports.set(exported, { local: keyName(spec.local) });
      }
    } else if (s.type === 'ExportDefaultDeclaration') {
      const d = s.declaration;
      if (d.id && (d.type === 'FunctionDeclaration' || d.type === 'ClassDeclaration')) { declare(d); exports.set('default', { local: d.id.name }); }
      else if (d.type === 'Identifier') exports.set('default', { local: d.name });
      else exports.set('default', { node: d });
    } else if (s.type === 'ExportAllDeclaration') {
      if (s.exportKind === 'type') continue;
      if (s.exported) exports.set(keyName(s.exported), { source: s.source.value, imported: '*' });
      else stars.push(s.source.value);
    } else if (s.type === 'ExpressionStatement' && s.expression.type === 'AssignmentExpression') {
      const left = s.expression.left;
      if (left.type === 'MemberExpression' && left.object.name === 'module' && left.property.name === 'exports') exports.set('default', { node: s.expression.right });
      else if (left.type === 'MemberExpression' && left.object.name === 'exports' && left.property.name) exports.set(left.property.name, { node: s.expression.right });
    } else declare(s);
  }
  return { file, program, imports, bindings, exports, stars, useServer: directivesOf(program).includes('use server') };
}

/** JSON with comments and trailing commas, as tsconfig.json allows. Returns null when it still cannot be parsed. */
function parseJsonc(text) {
  let out = '';
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c === '"') {
      let j = i + 1;
      while (j < text.length && text[j] !== '"') j += text[j] === '\\' ? 2 : 1;
      out += text.slice(i, j + 1);
      i = j;
    } else if (c === '/' && text[i + 1] === '/') {
      while (i + 1 < text.length && text[i + 1] !== '\n') i++;
    } else if (c === '/' && text[i + 1] === '*') {
      const end = text.indexOf('*/', i + 2);
      i = end < 0 ? text.length : end + 1;
    } else out += c;
  }
  try { return JSON.parse(out.replace(/^\uFEFF/, '').replace(/,(\s*[}\]])/g, '$1')); } catch { return null; }
}

function createProject(ctx) {
  const files = new Set(projectFiles(ctx));
  const modules = new Map();
  const configs = new Map(); // tsconfig file -> { base, paths } | null
  const nearest = new Map(); // directory -> alias rules of the nearest tsconfig / jsconfig
  const unread = new Set();
  const unparsed = new Set();
  const texts = new Map();
  let packages = null;

  const text = (file) => {
    if (!texts.has(file)) {
      const value = readText(ctx, file);
      if (value === null) unread.add(file);
      texts.set(file, value);
    }
    return texts.get(file);
  };

  /** The indexed module, or null when the file cannot be read or parsed. */
  const load = (file) => {
    if (!modules.has(file)) {
      const source = text(file);
      const parsed = source === null ? null : parseSource(source, file);
      if (source !== null && !parsed) unparsed.add(file);
      modules.set(file, parsed ? indexModule(file, parsed.ast.program) : null);
    }
    return modules.get(file);
  };

  const json = (file) => {
    if (!files.has(file)) return null;
    const value = text(file);
    return value === null ? null : parseJsonc(value);
  };

  /** The project file a path without (or with) an extension stands for, or null. */
  const probe = (base) => {
    const clean = path.posix.normalize(base).replace(/^\.\//, '').replace(/\/$/, '');
    if (clean.startsWith('..')) return null;
    if (CODE.test(clean) && files.has(clean)) return clean;
    const stem = clean.replace(/\.(?:js|jsx|mjs|cjs)$/i, '');
    for (const form of stem === clean ? [clean] : [clean, stem]) {
      for (const ext of EXTENSIONS) if (files.has(form + ext)) return form + ext;
      const index = form === '.' || form === '' ? 'index' : `${form}/index`;
      for (const ext of EXTENSIONS) if (files.has(index + ext)) return index + ext;
    }
    return null;
  };

  /** { base, paths } from one config file, following relative "extends". */
  const config = (file, depth = 0) => {
    if (!configs.has(file)) {
      // a read that is stopped (a check out of time) must not leave the placeholder for the checks after it
      const data = json(file);
      configs.set(file, null); // stops an extends cycle
      const dir = path.posix.dirname(file);
      let inherited = null;
      for (const parent of [data?.extends ?? []].flat()) {
        if (typeof parent !== 'string' || !parent.startsWith('.') || depth >= MAX_HOPS) continue;
        const target = path.posix.join(dir, parent);
        const hit = [target, `${target}.json`].find((f) => files.has(f));
        if (hit) inherited = config(hit, depth + 1) ?? inherited;
      }
      const options = data?.compilerOptions ?? {};
      const base = typeof options.baseUrl === 'string' ? path.posix.join(dir, options.baseUrl) : null;
      const paths = options.paths && typeof options.paths === 'object'
        ? Object.entries(options.paths).map(([pattern, targets]) => ({ pattern, targets: [targets].flat().filter((t) => typeof t === 'string').map((t) => path.posix.join(base ?? dir, t)) }))
        : null;
      configs.set(file, { base: base ?? inherited?.base ?? null, paths: paths ?? inherited?.paths ?? [] });
    }
    return configs.get(file);
  };

  const rulesFor = (dir) => {
    if (!nearest.has(dir)) {
      const here = ['tsconfig.json', 'jsconfig.json'].map((n) => (dir === '.' ? n : `${dir}/${n}`)).find((f) => files.has(f));
      nearest.set(dir, here ? config(here) : dir === '.' ? null : rulesFor(path.posix.dirname(dir)));
    }
    return nearest.get(dir);
  };

  const packageRoot = (file) => {
    for (let dir = path.posix.dirname(file); dir !== '.'; dir = path.posix.dirname(dir)) if (files.has(`${dir}/package.json`)) return dir;
    return '.';
  };

  /** Packages that live in this repository (workspaces): name -> folder. */
  const workspaces = () => {
    if (!packages) {
      const found = new Map();
      for (const file of [...files].filter((f) => f.endsWith('/package.json')).sort()) {
        const name = json(file)?.name;
        if (typeof name === 'string' && !found.has(name)) found.set(name, path.posix.dirname(file));
      }
      packages = found; // only when every manifest was read
    }
    return packages;
  };

  /** { file } for a project file, { missing: true } for a project path that is not there, { external: true } for a package. */
  const resolve = (from, source) => {
    const found = (file) => (file ? { file } : null);
    if (source.startsWith('.')) return found(probe(path.posix.join(path.posix.dirname(from), source))) ?? { missing: true };
    const rules = rulesFor(path.posix.dirname(from));
    let matched = false;
    const patterns = [...(rules?.paths ?? [])].sort((a, b) => b.pattern.length - a.pattern.length);
    for (const { pattern, targets } of patterns) {
      const star = pattern.indexOf('*');
      const head = star < 0 ? pattern : pattern.slice(0, star);
      const tail = star < 0 ? '' : pattern.slice(star + 1);
      if (star < 0 ? source !== pattern : !(source.startsWith(head) && source.endsWith(tail) && source.length >= head.length + tail.length)) continue;
      matched = pattern !== '*';
      const middle = star < 0 ? '' : source.slice(head.length, source.length - tail.length);
      for (const target of targets) {
        const file = probe(target.replace('*', middle));
        if (file) return { file };
      }
    }
    if (source.startsWith('@/') || source.startsWith('~/')) {
      const rest = source.slice(2);
      const root = packageRoot(from);
      for (const dir of new Set([root, path.posix.join(root, 'src'), '.', 'src'])) {
        const file = probe(path.posix.join(dir, rest));
        if (file) return { file };
      }
      return { missing: true };
    }
    // SvelteKit's own alias for src/lib. It is declared in the generated .svelte-kit folder, which is not part of the project.
    if (source === '$lib' || source.startsWith('$lib/')) {
      const root = packageRoot(from);
      const file = probe(path.posix.join(root, 'src/lib', source.slice(5)));
      return file ? { file } : { missing: true };
    }
    if (rules?.base) {
      const file = probe(path.posix.join(rules.base, source));
      if (file) return { file };
    }
    const parts = source.split('/');
    const name = source.startsWith('@') ? parts.slice(0, 2).join('/') : parts[0];
    const dir = workspaces().get(name);
    if (dir) {
      const sub = source.slice(name.length + 1);
      const main = json(`${dir}/package.json`)?.main;
      const tries = sub ? [`${dir}/${sub}`, `${dir}/src/${sub}`] : [...(typeof main === 'string' ? [path.posix.join(dir, main)] : []), `${dir}/src/index`, `${dir}/index`];
      for (const t of tries) {
        const file = probe(t);
        if (file) return { file };
      }
      return { missing: true };
    }
    return matched ? { missing: true } : { external: true };
  };

  /**
   * What `name` means when imported from `source` by `from`: { type: 'binding', module, binding }, { type: 'namespace', module },
   * { type: 'package', source, name }, { type: 'missing', source, name }, { type: 'unreadable', file }, { type: 'deep' } or { type: 'none' }.
   */
  const imported = (from, source, name, hops = 0, seen = new Set()) => {
    const target = resolve(from, source);
    if (target.external) return { type: 'package', source, name };
    if (target.missing) return { type: 'missing', source, name };
    return exported(target.file, name, hops, seen);
  };

  const exported = (file, name, hops = 0, seen = new Set()) => {
    const module = load(file);
    if (!module) return { type: 'unreadable', file };
    if (name === '*') return { type: 'namespace', module };
    const mark = `${file}\u0000${name}`;
    if (seen.has(mark)) return { type: 'none' };
    seen.add(mark);
    const entry = module.exports.get(name);
    const hop = (source, imp) => (hops >= MAX_HOPS ? { type: 'deep' } : imported(file, source, imp, hops + 1, seen));
    if (entry) {
      if (entry.source) return hop(entry.source, entry.imported);
      if (entry.node) return { type: 'binding', module, binding: { name, node: entry.node, property: null } };
      const binding = module.bindings.get(entry.local);
      if (binding) return { type: 'binding', module, binding };
      const imp = module.imports.get(entry.local);
      return imp ? hop(imp.source, imp.imported) : { type: 'none' };
    }
    let problem = null;
    for (const source of name === 'default' ? [] : module.stars) {
      const hit = hop(source, name);
      if (hit.type === 'binding' || hit.type === 'namespace') return hit;
      if (hit.type !== 'none' && hit.type !== 'package') problem ??= hit;
    }
    return problem ?? { type: 'none' };
  };

  return { files, text, load, resolve, imported, exported, unread, unparsed };
}

/** The resolver of this run. Checks that share a ctx share the parsed files. */
export function projectFor(ctx) {
  if (!projects.has(ctx)) projects.set(ctx, createProject(ctx));
  return projects.get(ctx);
}
