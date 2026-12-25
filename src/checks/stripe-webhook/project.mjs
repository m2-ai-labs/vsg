// Loads project modules, follows imports and re-exports, and finds the request handlers of a project. Shared by the two Stripe
// checks. Reads source text and its syntax tree only.
import { calleeName, directivesOf, isFunction, lineOf, parseSource, unwrap, walk } from '../_lib/js-ast.mjs';
import { projectFiles, readText } from '../_lib/source.mjs';
import { isDeclarationFile, isTestPath } from '../_lib/test-files.mjs';
import { resolveImport } from './resolve.mjs';

export const APP_ROUTE = /(?:^|\/)app\/(?:.*\/)?route\.(?:tsx?|jsx?|mjs)$/;
export const PAGES_ROUTE = /(?:^|\/)pages\/api\/.*\.(?:tsx?|jsx?|mjs)$/;
const CODE = /\.(?:[cm]?[jt]s|[jt]sx)$/;
/** Files that are not app code: tests, and type declarations, which hold nothing that runs. */
export const skipped = (file) => isTestPath(file) || isDeclarationFile(file);
export const TOO_DEEP = 'it is too deeply nested for VSG to follow (for example one very long expression)';
const HTTP_METHODS = ['DELETE', 'GET', 'HEAD', 'OPTIONS', 'PATCH', 'POST', 'PUT'];

export const isCall = (n) => n?.type === 'CallExpression' || n?.type === 'OptionalCallExpression';
export const isMember = (n) => n?.type === 'MemberExpression' || n?.type === 'OptionalMemberExpression';
export const propName = (n) => (n.property.type === 'StringLiteral' ? n.property.value : n.computed ? null : n.property.name);
export const keyName = (k) => k?.name ?? k?.value;

export function patternNames(pattern, out = []) {
  if (!pattern) return out;
  if (pattern.type === 'Identifier') out.push(pattern.name);
  else if (pattern.type === 'ObjectPattern') for (const p of pattern.properties) patternNames(p.type === 'RestElement' ? p.argument : p.value, out);
  else if (pattern.type === 'ArrayPattern') for (const e of pattern.elements) patternNames(e, out);
  else if (pattern.type === 'AssignmentPattern') patternNames(pattern.left, out);
  else if (pattern.type === 'RestElement') patternNames(pattern.argument, out);
  else if (pattern.type === 'TSParameterProperty') patternNames(pattern.parameter, out);
  return out;
}

const requireSource = (node) => {
  const n = unwrap(node);
  return isCall(n) && n.callee.type === 'Identifier' && n.callee.name === 'require' && n.arguments[0]?.type === 'StringLiteral' ? n.arguments[0].value : null;
};

const dotted = (n) => (n?.type === 'Identifier' ? n.name : isMember(n) && dotted(n.object) && propName(n) ? `${dotted(n.object)}.${propName(n)}` : null);

/** One module: its imports, top-level names and exports. exports maps a name to { local }, { node, line } or { source, imported, line }. */
function readModule(ast) {
  const imports = new Map();
  const bindings = new Map();
  const exports = new Map();
  const stars = [];
  const declare = (decl) => {
    const names = [];
    if (decl.type === 'VariableDeclaration') {
      for (const d of decl.declarations) {
        const source = d.init && requireSource(d.init);
        if (source && d.id.type === 'Identifier') imports.set(d.id.name, { source, imported: '*' });
        else if (source && d.id.type === 'ObjectPattern') {
          for (const p of d.id.properties) if (p.value?.type === 'Identifier') imports.set(p.value.name, { source, imported: keyName(p.key) });
        } else if (d.id.type === 'ObjectPattern' && d.init) {
          for (const p of d.id.properties) {
            if (p.value?.type !== 'Identifier') continue;
            bindings.set(p.value.name, { type: 'MemberExpression', object: d.init, property: { type: 'Identifier', name: keyName(p.key) }, computed: false, loc: d.loc });
            names.push(p.value.name);
          }
        } else {
          for (const name of patternNames(d.id)) { bindings.set(name, d.init ?? d); names.push(name); }
        }
      }
    } else if (decl.id?.name) { bindings.set(decl.id.name, decl); names.push(decl.id.name); }
    return names;
  };
  for (const s of ast.program.body) {
    const line = lineOf(s);
    if (s.type === 'ImportDeclaration') {
      if (s.importKind === 'type') continue;
      for (const sp of s.specifiers) {
        const imported = sp.type === 'ImportDefaultSpecifier' ? 'default' : sp.type === 'ImportNamespaceSpecifier' ? '*' : keyName(sp.imported);
        imports.set(sp.local.name, { source: s.source.value, imported });
      }
    } else if (s.type === 'ExportNamedDeclaration') {
      if (s.exportKind === 'type') continue;
      if (s.declaration) for (const name of declare(s.declaration)) exports.set(name, { local: name });
      for (const sp of s.specifiers ?? []) {
        const exported = keyName(sp.exported);
        if (s.source) exports.set(exported, { source: s.source.value, imported: sp.type === 'ExportNamespaceSpecifier' ? '*' : keyName(sp.local), line });
        else exports.set(exported, { local: keyName(sp.local), line });
      }
    } else if (s.type === 'ExportDefaultDeclaration') {
      const d = s.declaration;
      if ((d.type === 'FunctionDeclaration' || d.type === 'ClassDeclaration') && d.id) { declare(d); exports.set('default', { local: d.id.name }); }
      else if (d.type === 'Identifier') exports.set('default', { local: d.name, line });
      else exports.set('default', { node: d, line });
    } else if (s.type === 'ExportAllDeclaration') {
      stars.push(s.source.value);
    } else if (s.type === 'ExpressionStatement' && s.expression.type === 'AssignmentExpression') {
      const left = dotted(s.expression.left);
      const exported = left === 'module.exports' ? 'default' : /^(?:module\.)?exports\.(\w+)$/.exec(left ?? '')?.[1];
      if (exported) exports.set(exported, { node: s.expression.right, line });
    } else declare(s);
  }
  return { ast, imports, bindings, exports, stars };
}

const projects = new WeakMap();

/**
 * One loader per run context.
 * A "ref" is { node, file, mod }: an expression or declaration and the module it sits in.
 */
export function loader(ctx) {
  if (projects.has(ctx)) return projects.get(ctx);
  const files = new Set(projectFiles(ctx));
  const cache = new Map();
  const texts = new Map();
  /** The text of a file without parsing it: syntax trees are large, so only files that matter are parsed. */
  const textOf = (file) => {
    if (!texts.has(file)) texts.set(file, readText(ctx, file));
    return texts.get(file);
  };
  const load = (file) => {
    if (!cache.has(file)) {
      const text = textOf(file);
      const parsed = text === null ? null : parseSource(text, file);
      cache.set(file, { text, mod: parsed ? readModule(parsed.ast) : null });
    }
    return cache.get(file);
  };
  const resolve = (from, source) => resolveImport(ctx, from, source);

  /**
   * The definition behind `name` exported by `file`, following re-exports: a ref, { namespace: file }, { unreadable: file }, or null
   * when the export cannot be located.
   */
  const findExport = (file, name, seen = new Set()) => {
    if (seen.has(`${file}\u0000${name}`)) return null;
    seen.add(`${file}\u0000${name}`);
    const { mod } = load(file);
    if (!mod) return { unreadable: file };
    if (name === '*') return { namespace: file };
    const hop = (source, imported) => {
      const next = resolve(file, source);
      return next ? findExport(next, imported, seen) : null;
    };
    const entry = mod.exports.get(name);
    if (!entry) {
      for (const source of mod.stars) {
        const hit = hop(source, name);
        if (hit) return hit;
      }
      // module.exports = { verify } read with a named import or require
      const whole = mod.exports.get('default')?.node;
      const prop = whole?.type === 'ObjectExpression' ? whole.properties.find((p) => keyName(p.key) === name) : null;
      return prop ? { node: prop.type === 'ObjectMethod' ? prop : prop.value, file, mod } : null;
    }
    if (entry.source) return hop(entry.source, entry.imported);
    if (entry.node) return { node: entry.node, file, mod };
    const binding = mod.bindings.get(entry.local);
    if (binding) return { node: binding, file, mod };
    const imported = mod.imports.get(entry.local);
    return imported ? hop(imported.source, imported.imported) : null;
  };

  /** The definition of a top-level name of a module: a ref, { namespace }, { unreadable }, { external: source } or null. */
  const lookup = (file, mod, name) => {
    const binding = mod.bindings.get(name);
    if (binding) return { node: binding, file, mod };
    const imported = mod.imports.get(name);
    if (!imported) return null;
    const target = resolve(file, imported.source);
    if (!target) return { external: imported.source };
    return findExport(target, imported.imported) ?? { external: imported.source, missing: true };
  };

  /** Follows identifiers, members and `new X()` until something that is defined in place (a function, an object, a class, a call). */
  const deref = (ref, depth = 0) => {
    if (!ref?.node || depth > 8) return ref;
    const n = unwrap(ref.node);
    if (n.type === 'Identifier') {
      const next = lookup(ref.file, ref.mod, n.name);
      return next?.node ? deref(next, depth + 1) : next;
    }
    if (isMember(n) && propName(n)) return member({ ...ref, node: n.object }, propName(n), depth + 1) ?? { ...ref, node: n };
    return { ...ref, node: n };
  };

  /** Member `name` of the object behind ref: an object literal property, a class method, or a namespace export. */
  const member = (ref, name, depth = 0) => {
    if (depth > 8) return null;
    const n = unwrap(ref.node);
    if (n.type === 'Identifier') {
      const next = lookup(ref.file, ref.mod, n.name);
      if (next?.namespace) return findExport(next.namespace, name);
      return next?.node ? member(next, name, depth + 1) : next;
    }
    if (n.type === 'ObjectExpression') {
      const prop = n.properties.find((p) => p.key && keyName(p.key) === name);
      if (!prop) return null;
      return deref({ ...ref, node: prop.type === 'ObjectMethod' ? prop : prop.value }, depth + 1);
    }
    if (n.type === 'NewExpression' && n.callee.type === 'Identifier') {
      const cls = lookup(ref.file, ref.mod, n.callee.name);
      return cls?.node ? member(cls, name, depth + 1) : cls;
    }
    if (n.type === 'ClassDeclaration' || n.type === 'ClassExpression') {
      const method = n.body.body.find((m) => m.key && keyName(m.key) === name);
      if (!method) return null;
      return { ...ref, node: method.type === 'ClassMethod' ? method : method.value };
    }
    return null;
  };

  const packageRoot = (file) => {
    const parts = file.split('/').slice(0, -1);
    while (parts.length && !files.has(`${parts.join('/')}/package.json`)) parts.pop();
    return parts.join('/');
  };

  const project = { files, load, textOf, resolve, findExport, lookup, deref, member, packageRoot };
  projects.set(ctx, project);
  return project;
}

// ---------------------------------------------------------------- request handlers

/**
 * The function (or functions) behind an exported or registered value, looking through wrappers such as withAuth(handler).
 * Returns { fn: ref | null, wrappers: [{ call, ref }] }.
 */
export function handlerOf(project, ref, depth = 0, wrappers = []) {
  const target = project.deref(ref);
  if (!target?.node) return { fn: null, wrappers, opaque: target?.external ?? null, unreadable: target?.unreadable ?? null };
  const node = target.node;
  if (isFunction(node)) return { fn: target, wrappers };
  if (isCall(node) && depth < 4) {
    const next = [...wrappers, { call: node, ref: target }];
    for (const arg of [...node.arguments].reverse()) {
      const inner = unwrap(arg);
      if (!isFunction(inner) && inner.type !== 'Identifier' && !isCall(inner)) continue;
      const found = handlerOf(project, { ...target, node: inner }, depth + 1, next);
      if (found.fn) return found;
    }
    return { fn: null, wrappers: next };
  }
  return { fn: null, wrappers };
}

const exportLine = (mod, entry) => entry.line ?? lineOf(entry.node ?? mod.bindings.get(entry.local)) ?? 1;

/** Next.js App Router and Pages API handlers of one file. methods: which App Router exports to take. */
function nextHandlers(project, file, mod, isPages, methods) {
  const out = [];
  for (const method of isPages ? ['default'] : methods) {
    let entry = mod.exports.get(method);
    let ref = null;
    if (!entry) {
      for (const source of isPages ? [] : mod.stars) {
        const target = project.resolve(file, source);
        const hit = target ? project.findExport(target, method) : null;
        if (hit?.node) { ref = hit; entry = { line: 1 }; break; }
      }
      if (!entry) continue;
    }
    if (!ref) {
      if (entry.node) ref = { node: entry.node, file, mod };
      else if (entry.source) {
        const target = project.resolve(file, entry.source);
        ref = target ? project.findExport(target, entry.imported) : { external: entry.source };
      } else ref = project.lookup(file, mod, entry.local);
    }
    const found = ref?.node ? handlerOf(project, ref) : { fn: null, wrappers: [], opaque: ref?.external ?? null, unreadable: ref?.unreadable ?? null };
    const label = isPages ? 'ANY' : method;
    out.push({ file, mod, kind: isPages ? 'pages' : 'app', method: label, subject: `route:${file}#${label}`, line: exportLine(mod, entry), ...found });
  }
  return out;
}

const SERVER_OBJECT = /^(?:app|router|server|api|fastify|hono|routes?|webhooks?)$/i;

// ---- handlers that a framework finds by file name or export, not by a registration call

const SVELTE_ROUTE = /(?:^|\/)src\/routes\/(?:.*\/)?\+server\.[cm]?[jt]s$/;
const ASTRO_PAGE = /(?:^|\/)src\/pages\/.*\.[cm]?[jt]s$/;
const REMIX_ROUTE = /(?:^|\/)app\/routes\/.*\.(?:tsx?|jsx?|mjs)$/;
const NUXT_ROUTE = /(?:^|\/)server\/(?:api|routes)\/.*\.[cm]?[jt]s$/;
// calls that only declare a handler: not a wrapper that could verify anything
const DECLARERS = /^(?:defineEventHandler|eventHandler|onRequest|https\.onRequest)$/;

/** True for a function in the api/ folder of a package without Next.js, which Vercel serves as it is. */
function isVercelFile(project, file) {
  const root = project.packageRoot(file);
  const inside = root ? file.slice(root.length + 1) : file;
  if (!inside.startsWith('api/')) return false;
  return !/"(?:next|nuxt|astro|@sveltejs\/kit)"\s*:/.test(project.textOf(root ? `${root}/package.json` : 'package.json') ?? '');
}

/** The value behind an export: a ref, or null. */
function exportedRef(project, file, mod, name) {
  const entry = mod.exports.get(name);
  if (!entry) return null;
  if (entry.node) return { node: entry.node, file, mod };
  if (entry.source) {
    const target = project.resolve(file, entry.source);
    return target ? project.findExport(target, entry.imported) : null;
  }
  return project.lookup(file, mod, entry.local);
}

function frameworkHandlers(project, file, mod, text, methods) {
  const out = [];
  const post = methods.includes('POST');
  const add = (ref, kind, method) => {
    if (!ref?.node) return;
    const found = handlerOf(project, ref);
    if (!found.fn) return;
    const wrappers = found.wrappers.filter((w) => !DECLARERS.test(calleeName(w.call) ?? ''));
    out.push({ file, mod, kind, method, subject: `route:${file}#${method}`, line: lineOf(found.fn.node) ?? 1, ...found, wrappers });
  };
  if (!post) return out;
  const named = (name) => exportedRef(project, file, mod, name);
  if (SVELTE_ROUTE.test(file)) add(named('POST') ?? named('fallback'), 'context', 'POST');
  else if (ASTRO_PAGE.test(file) && (mod.exports.has('POST') || mod.exports.has('ALL'))) add(named('POST') ?? named('ALL'), 'context', 'POST');
  else if (REMIX_ROUTE.test(file)) add(named('action'), 'context', 'action');
  else if (NUXT_ROUTE.test(file) && !/\.(?:get|head|options|delete)\.[^.]+$/.test(file)) add(named('default'), 'event', 'ANY');
  else if (isVercelFile(project, file)) {
    add(named('POST'), 'app', 'POST');
    const ref = named('default');
    const fn = ref?.node ? handlerOf(project, ref).fn : null;
    // only a function that takes a request: api/ folders also hold plain helpers
    const first = fn?.node.params[0];
    if (fn && (fn.node.params.length === 2 || /^_?(?:req|request)$/.test(first?.name ?? ''))) add(ref, 'pages', 'ANY');
  }
  // Cloudflare Workers: export default { fetch(request, env) { ... } }
  const whole = unwrap(mod.exports.get('default')?.node);
  if (whole?.type === 'ObjectExpression') {
    const fetch = whole.properties.find((p) => p.key && keyName(p.key) === 'fetch');
    if (fetch) add({ node: fetch.type === 'ObjectMethod' ? fetch : fetch.value, file, mod }, 'app', 'fetch');
  }
  // Firebase: onRequest((req, res) => ...)
  if (/firebase-functions/.test(text)) {
    walk(mod.ast, (n) => {
      if (isCall(n) && /(?:^|\.)onRequest$/.test(calleeName(n) ?? '') && n.arguments.length) {
        add({ node: n.arguments.at(-1), file, mod }, 'server', 'onRequest');
      }
    });
  }
  return out;
}
const isJsonParser = (node) => /(?:^|\.)(?:express|bodyParser)\.(?:json|urlencoded)$|^json$/.test(calleeName(unwrap(node)) ?? '');
const isRawParser = (node) => /(?:^|\.)(?:express|bodyParser)\.raw$|^raw$/.test(calleeName(unwrap(node)) ?? '');

/** Express, Hono and Fastify registrations, and Deno.serve / serve() edge handlers, in one file. */
function serverHandlers(project, file, mod, methods, frameworks) {
  const out = [];
  const jsonUse = []; // positions of app.use(express.json())
  const rawUse = []; // app.use('/path', express.raw()) keeps the raw bytes for that path
  const edgeFile = /(?:^|\/)supabase\/functions\//.test(file);
  const servesFromUrl = /^(?:https?:|jsr:|npm:)/.test(mod.imports.get('serve')?.source ?? '');
  const calls = [];
  walk(mod.ast, (n) => { if (isCall(n)) calls.push(n); });
  calls.sort((a, b) => a.start - b.start);
  for (const call of calls) {
    const name = calleeName(call);
    const args = call.arguments;
    // fastify.route({ method: 'POST', url: '/x', handler })
    const options = frameworks && isMember(call.callee) && propName(call.callee) === 'route' && args[0]?.type === 'ObjectExpression' ? args[0] : null;
    if (options) {
      const prop = (key) => options.properties.find((p) => keyName(p.key) === key);
      const verbs = [prop('method')?.value].flatMap((v) => (v?.type === 'ArrayExpression' ? v.elements : [v])).map((v) => v?.value);
      const handler = prop('handler');
      const found = handler && verbs.some((v) => methods.includes(v)) ? handlerOf(project, { node: handler.type === 'ObjectMethod' ? handler : handler.value, file, mod }) : null;
      const routePath = prop('url')?.value?.value ?? prop('path')?.value?.value ?? null;
      if (found?.fn) out.push({ file, mod, kind: 'server', method: `POST ${routePath ?? 'route'}`, path: routePath, line: lineOf(call), ...found });
      continue;
    }
    if (name === 'Deno.serve' || (name === 'serve' && (edgeFile || servesFromUrl))) {
      for (const arg of [...args].reverse()) {
        const value = unwrap(arg);
        const objectFetch = value.type === 'ObjectExpression' ? value.properties.find((p) => ['handler', 'fetch'].includes(keyName(p.key))) : null;
        const found = handlerOf(project, { node: objectFetch ? objectFetch.value ?? objectFetch : value, file, mod });
        if (!found.fn) continue;
        const label = value.type === 'Identifier' ? value.name : 'serve';
        out.push({ file, mod, kind: 'edge', method: label, line: lineOf(call), ...found });
        break;
      }
      continue;
    }
    const callee = unwrap(call.callee);
    if (!isMember(callee)) continue;
    const verb = propName(callee);
    let owner = dotted(callee.object) ?? '';
    let method = String(verb ?? '').toUpperCase();
    let rest = args;
    let routePath = null;
    // router.route('/x').post(handler): the path sits one call further down
    const base = frameworks && isCall(callee.object) && isMember(callee.object.callee) && propName(callee.object.callee) === 'route' ? callee.object : null;
    if (base) { owner = dotted(base.callee.object) ?? ''; rest = [base.arguments[0], ...args].filter(Boolean); }
    if (verb === 'use') {
      if (args.some(isJsonParser)) jsonUse.push(call.start);
      if (args.some(isRawParser) && args[0]?.type === 'StringLiteral') rawUse.push({ at: call.start, path: args[0].value });
      // app.use('/stripe-webhook', (req, res) => ...) answers every method on that path
      const last = frameworks && args.length > 1 && args[0].type === 'StringLiteral' ? unwrap(args.at(-1)) : null;
      if (!last || isJsonParser(last) || isRawParser(last)) continue;
      method = 'POST';
    } else if (verb === 'on' && args[0]?.type === 'StringLiteral') { method = args[0].value.toUpperCase(); rest = args.slice(1); }
    else if (verb === 'all') method = 'POST';
    if (!methods.includes(method) || rest.length < 2) continue;
    const first = unwrap(rest[0]);
    if (first.type === 'StringLiteral') routePath = first.value;
    else if (first.type === 'TemplateLiteral') routePath = first.quasis.map((q) => q.value.cooked).join('*');
    else if (first.type !== 'RegExpLiteral') continue;
    if (routePath !== null && !/^(?:\/|\*)/.test(routePath)) continue;
    const binding = mod.bindings.get(owner.split('.')[0]);
    const made = /^(?:new )?(?:express|Router|express\.Router|Hono|fastify|Fastify)\b/i.test(binding ? madeBy(binding) : '');
    if (!made && !SERVER_OBJECT.test(owner.split('.').pop())) continue;
    const last = unwrap(rest[rest.length - 1]);
    const found = handlerOf(project, { node: last, file, mod });
    if (!found.fn || (verb === 'use' && found.fn.node.params.length < 2)) continue;
    const rawForPath = rawUse.some((r) => r.at < call.start && routePath?.startsWith(r.path));
    const json = !rest.some(isRawParser) && !rawForPath && (rest.slice(1, -1).some(isJsonParser) || jsonUse.some((p) => p < call.start));
    const label = last.type === 'Identifier' ? last.name : `${method} ${routePath ?? 'pattern'}`;
    out.push({ file, mod, kind: 'server', method: label, path: routePath, line: lineOf(call), jsonParsed: json, ...found });
  }
  const used = new Map();
  for (const h of out) {
    const id = `route:${file}#${h.method}`;
    used.set(id, (used.get(id) ?? 0) + 1);
    h.subject = used.get(id) > 1 ? `${id}:${used.get(id)}` : id;
  }
  return out;
}

function madeBy(node) {
  let n = unwrap(node);
  while (n && isCall(n) && isMember(n.callee) && (isCall(n.callee.object) || n.callee.object.type === 'NewExpression')) n = n.callee.object;
  if (!n) return '';
  if (n.type === 'NewExpression') return `new ${dotted(n.callee) ?? ''}`;
  return isCall(n) ? dotted(n.callee) ?? '' : '';
}

/**
 * Every request handler of the project, sorted by file. options.appMethods picks the App Router exports and server verbs.
 * Returns { handlers, unparsed: [{ file, kind, text }] }.
 */
export function findHandlers(project, { appMethods = ['POST'], frameworks = false } = {}) {
  const handlers = [];
  const unparsed = [];
  for (const file of [...project.files].sort()) {
    if (!CODE.test(file) || skipped(file)) continue;
    const isApp = APP_ROUTE.test(file);
    const isPages = !isApp && PAGES_ROUTE.test(file);
    const text = project.textOf(file);
    // A registration is verb('/path', ...) or serve(...). Other files are not parsed unless an import leads to them.
    const registers = !isPages && text !== null && (/\.(?:post|put|patch|get|all)\s*\(\s*['"`\/]|\.on\s*\(\s*['"]|\bserve\s*\(/.test(text)
      || (frameworks && /\.(?:use|route)\s*\(\s*['"`\/{]/.test(text)));
    const named = frameworks && text !== null && (SVELTE_ROUTE.test(file) || NUXT_ROUTE.test(file) || (REMIX_ROUTE.test(file) && /\baction\b/.test(text))
      || (ASTRO_PAGE.test(file) && /\b(?:POST|ALL)\b/.test(text)) || isVercelFile(project, file) || /firebase-functions|export\s+default\s*\{[\s\S]*\bfetch\b/.test(text));
    const serverFile = /(?:^|\/)supabase\/functions\/|(?:^|\/)(?:server|app|index)\.[cm]?[jt]s$/.test(file);
    if (!isApp && !isPages && !registers && !named && !(serverFile && text === null)) continue;
    // one file that cannot be walked must not stop the others from being judged
    try {
      const { mod } = project.load(file);
      if (!mod) {
        const kind = isApp ? 'app' : isPages ? 'pages' : serverFile ? 'server' : null;
        if (kind) unparsed.push({ file, kind, text });
        continue;
      }
      const found = [];
      if (isApp || isPages) found.push(...nextHandlers(project, file, mod, isPages, appMethods));
      if (registers) found.push(...serverHandlers(project, file, mod, appMethods, frameworks));
      if (named && !isApp) {
        const taken = new Set(found.map((h) => h.fn?.node).filter(Boolean));
        found.push(...frameworkHandlers(project, file, mod, text, appMethods).filter((h) => !taken.has(h.fn.node) && !found.some((f) => f.subject === h.subject)));
      }
      handlers.push(...found);
    } catch (error) {
      if (!(error instanceof RangeError)) throw error;
      unparsed.push({ file, kind: isApp ? 'app' : isPages ? 'pages' : 'server', text, deep: true });
    }
  }
  return { handlers, unparsed };
}

/** Server actions: exports of a 'use server' file, and functions that carry the directive. tooDeep collects files that cannot be walked. */
export function findActions(project, tooDeep = []) {
  const out = [];
  for (const file of [...project.files].sort()) {
    if (!CODE.test(file) || skipped(file)) continue;
    if (!project.textOf(file)?.includes('use server')) continue;
    try {
      const { mod } = project.load(file);
      if (!mod) continue;
      const seen = new Set();
      const add = (fn, name) => {
        if (seen.has(fn.node)) return;
        seen.add(fn.node);
        out.push({ file, mod, kind: 'action', method: name, line: lineOf(fn.node), fn, wrappers: [] });
      };
      if (directivesOf(mod.ast).includes('use server')) {
        for (const [name, entry] of mod.exports) {
          const ref = entry.node ? { node: entry.node, file, mod } : entry.source ? null : project.lookup(file, mod, entry.local);
          const found = ref?.node ? handlerOf(project, ref) : null;
          if (found?.fn) add(found.fn, name === 'default' ? entry.local ?? 'default' : name);
        }
      }
      walk(mod.ast, (n, ancestors) => {
        if (!isFunction(n) || !directivesOf(n).includes('use server')) return;
        const parent = ancestors[ancestors.length - 1];
        add({ node: n, file, mod }, n.id?.name ?? parent?.id?.name ?? 'action');
      });
    } catch (error) {
      if (!(error instanceof RangeError)) throw error;
      tooDeep.push(file);
    }
  }
  return out;
}

export { HTTP_METHODS };
