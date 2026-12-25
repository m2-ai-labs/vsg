// Whether a file that is read can be taken for part of the project: it must exist in the repository, and nothing in the project may
// write to its path. Paths are worked out from the source text; nothing is opened or run.
import path from 'node:path';
import { dottedName, isFunction, unwrap, walk } from '../_lib/js-ast.mjs';
import { keyName } from '../_lib/resolve.mjs';
import { CONST, FILE, isCall, isMember, lookup, originOf, REQUEST, scopesOf, UNKNOWN, worst } from './trace.mjs';

// Markers inside a path pattern: a part VSG cannot work out, a part the operator chooses, and a path counted from the repository.
const ANY = '\u0001';
const OPERATOR = '\u0002';
const ROOTED = '\u0003';
const WRITES = /writeFile|appendFile|createWriteStream|rename|copyFile|\.\s*mv\s*\(|multer/;

/** The path an expression builds, as a pattern, seen from one file. */
export function pathPattern(node, chain, context, depth = 0) {
  const n = unwrap(node);
  if (!n || depth > 6) return ANY;
  const of = (child, at = chain) => pathPattern(child, at, context, depth + 1);
  if (n.type === 'StringLiteral') return n.value;
  if (n.type === 'TemplateLiteral') return n.quasis.map((q, i) => q.value.cooked + (i < n.expressions.length ? of(n.expressions[i]) : '')).join('');
  if (n.type === 'BinaryExpression' && n.operator === '+') return of(n.left) + of(n.right);
  if (isMember(n)) {
    // process.env.FEED_FILE and process.argv[2]
    let root = n;
    let property = '';
    while (isMember(root) && unwrap(root.object).type !== 'Identifier') root = unwrap(root.object);
    if (isMember(root) && unwrap(root.object).name === 'process') property = root.property.name;
    if (property === 'env' || property === 'argv') return `${OPERATOR}${context.project.text(context.file).slice(n.start, n.end)}`;
  }
  if (n.type === 'Identifier') {
    if (n.name === '__dirname') return `${ROOTED}${path.posix.dirname(context.file)}`;
    if (n.name === '__filename') return `${ROOTED}${context.file}`;
    const found = lookup(context.scopes, chain, n.name);
    if (found) return !found.entry.param && !found.entry.loop && found.entry.values.length === 1 ? of(found.entry.values[0], found.chain) : ANY;
    const imp = context.module.imports.get(n.name);
    const hit = imp ? context.project.imported(context.file, imp.source, imp.imported) : null;
    const value = hit?.type === 'binding' ? unwrap(hit.binding.node) : null;
    return value?.type === 'StringLiteral' ? value.value : ANY;
  }
  if (n.type === 'NewExpression' && n.callee.name === 'URL') {
    return n.arguments[1] && /import\.meta/.test(context.project.text(context.file).slice(n.arguments[1].start, n.arguments[1].end))
      ? `${ROOTED}${path.posix.dirname(context.file)}/${of(n.arguments[0])}` : ANY;
  }
  if (isCall(n)) {
    const callee = dottedName(n.callee) ?? '';
    if (callee === 'process.cwd') return `${ROOTED}.`;
    if (/(^|\.)fileURLToPath$/.test(callee)) return of(n.arguments[0]);
    if (/^(?:path\.(?:posix\.)?)?(?:join|resolve)$/.test(callee)) return n.arguments.map((a) => of(a)).join('/');
  }
  return ANY;
}

/** The repository paths a pattern may stand for, as segment lists. Empty for a path outside, null when nothing of it is known. */
function candidates(pattern, file) {
  if (!pattern.replaceAll(ANY, '').replace(/[./\\]/g, '')) return null;
  let rest = pattern.replace(/\\/g, '/');
  const at = rest.lastIndexOf(ROOTED);
  let bases = [];
  if (at >= 0) { rest = rest.slice(at + 1); bases = ['.']; }
  else if (rest.startsWith('/') || /^[a-z]:/i.test(rest)) return [];
  else {
    for (let dir = path.posix.dirname(file); ; dir = path.posix.dirname(dir)) {
      bases.push(dir);
      if (dir === '.') break;
    }
  }
  return bases.map((b) => path.posix.normalize(path.posix.join(b, rest)).replace(/\/+$/, '')).filter((p) => !p.startsWith('..')).map((p) => p.split('/'));
}

const segment = (a, b) => {
  if (a === b) return true;
  const fits = (pattern, text) => pattern.includes(ANY) && new RegExp(`^${pattern.split(ANY).map((s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('.*')}$`).test(text);
  return fits(a, b) || fits(b, a);
};
/** True when two segment lists may name the same file. folder: the second names a folder, which holds everything below it. */
const overlaps = (a, b, folder) => (folder ? a.length > b.length : a.length === b.length) && b.every((s, i) => segment(a[i], s));

/** Every place the project writes to: [{ paths, folder, origin }]. */
export function writersOf(project, files) {
  const out = [];
  for (const { file, text } of files) {
    if (text === null || !WRITES.test(text)) continue;
    const module = project.load(file);
    if (!module) continue;
    const { scopes } = scopesOf(module.program, module.useServer);
    const context = { file, project, module, scopes, listed: [], imported: () => null, fileTrust: () => UNKNOWN };
    const add = (node, chain, origin, folder = false) => {
      const pattern = pathPattern(node, chain, context);
      const paths = candidates(pattern, file);
      if (paths?.length) out.push({ paths, folder, origin, pattern });
      // An absolute path, or one the operator chooses, is matched by its text.
      else if (candidates(pattern, file)) out.push({ paths: [], folder, origin, pattern });
    };
    walk(module.program, (node, ancestors) => {
      if (!isCall(node)) return true;
      const chain = [module.program, ...ancestors.filter(isFunction)];
      const name = dottedName(node.callee) ?? '';
      const callee = unwrap(node.callee);
      const last = isMember(callee) ? callee.property.name : callee.name;
      const [first, second] = node.arguments;
      if (/^(?:writeFile|writeFileSync|appendFile|appendFileSync)$/.test(last ?? '') && first) add(first, chain, second ? originOf(second, chain, context) : UNKNOWN);
      else if (last === 'createWriteStream' && first) add(first, chain, UNKNOWN);
      else if (/^(?:rename|renameSync|copyFile|copyFileSync)$/.test(last ?? '') && second) add(second, chain, UNKNOWN);
      else if (last === 'mv' && first && !/^(?:shell|sh)\./.test(name)) add(first, chain, REQUEST);
      // multer saves what visitors upload.
      else if ((name === 'multer' || name === 'multer.diskStorage') && first && unwrap(first).type === 'ObjectExpression') {
        for (const p of unwrap(first).properties) {
          const key = p.key ? String(keyName(p.key)) : '';
          if (key === 'dest') add(p.value, chain, REQUEST, true);
          if (key !== 'destination') continue;
          const fn = p.type === 'ObjectMethod' ? p : unwrap(p.value);
          if (!isFunction(fn)) { add(p.value, chain, REQUEST, true); continue; }
          walk(fn, (c) => { if (isCall(c) && c.callee.name === fn.params[2]?.name && c.arguments[1]) add(c.arguments[1], [...chain, fn], REQUEST, true); return true; });
        }
      }
      return true;
    });
  }
  return out;
}

/** The worst thing the project writes to a path, or null when nothing writes to it. */
export function writtenAs(writers, pattern, file) {
  const paths = candidates(pattern, file) ?? [];
  const hits = writers.filter((w) => (candidates(pattern, file) && w.pattern === pattern) || w.paths.some((b) => paths.some((a) => overlaps(a, b, w.folder))));
  if (!hits.length) return null;
  // What visitors sent is theirs; anything else VSG cannot trace is unknown; a constant the app wrote is still not a file of the project.
  return worst([FILE, ...hits.map((w) => w.origin)]);
}

/** CONST when the path names a file of the project that nothing writes to; FILE when VSG cannot vouch for it; else what is written. */
export function trustOf(writers, projectFiles, pattern, file) {
  const written = writtenAs(writers, pattern, file);
  if (written) return written;
  // The operator of the app chooses a path taken from the environment or the command line.
  if (pattern.startsWith(OPERATOR)) return CONST;
  if (pattern.includes(OPERATOR)) return CONST;
  const paths = candidates(pattern, file);
  if (!paths?.length) return FILE;
  return paths.some((a) => projectFiles.some((f) => { const b = f.split('/'); return a.length === b.length && a.every((s, i) => segment(s, b[i])); })) ? CONST : FILE;
}
