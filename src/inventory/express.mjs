// Express routes, one per registration: app.get('/x', ...), router.route('/x').post(...), with the prefixes of the app.use() mounts
// that lead to the router and the middleware that runs in front. Reads syntax trees only: nothing from the project is run.
import { parseSource, unwrap, walk } from '../checks/_lib/js-ast.mjs';
import { projectFor } from '../checks/_lib/resolve.mjs';
import { readText } from '../checks/_lib/source.mjs';
import { isTestFile, textImportSources } from './common.mjs';

const SOURCE = /\.(?:[cm]?[jt]s|[jt]sx)$/i;
const VERBS = new Set(['get', 'post', 'put', 'patch', 'delete', 'options', 'head', 'all']);
const PARAM = /^(?:app|router|server)$/;
const MAX_PREFIXES = 4;

const isCall = (n) => n?.type === 'CallExpression' || n?.type === 'OptionalCallExpression';
const isMember = (n) => n?.type === 'MemberExpression' || n?.type === 'OptionalMemberExpression';
const isFunction = (n) => /^(?:FunctionDeclaration|FunctionExpression|ArrowFunctionExpression)$/.test(n?.type ?? '');
const propName = (n) => (n.property.type === 'StringLiteral' ? n.property.value : n.computed ? null : n.property.name);
const dotted = (n) => {
  const node = n && unwrap(n);
  if (node?.type === 'Identifier') return node.name;
  if (isMember(node)) { const left = dotted(node.object); return left && propName(node) ? `${left}.${propName(node)}` : null; }
  return isCall(node) ? dotted(node.callee) : null;
};
const requireOf = (n) => {
  const node = n && unwrap(n);
  return isCall(node) && node.callee.name === 'require' && node.arguments[0]?.type === 'StringLiteral' ? node.arguments[0].value : null;
};

/** The paths a first argument names: a string, a template, a regular expression or a list of them. Null when it is not a path. */
function pathsOf(node) {
  if (!node) return null;
  if (node.type === 'StringLiteral') return /^(?:\/|\*|$)/.test(node.value) ? [node.value] : null;
  if (node.type === 'TemplateLiteral') { const p = node.quasis.map((q) => q.value.cooked).join('*'); return /^[/*]/.test(p) ? [p] : null; }
  if (node.type === 'RegExpLiteral') return [`/(${node.pattern})`];
  if (node.type === 'ArrayExpression') { const all = node.elements.map((e) => pathsOf(e)); return all.length && all.every(Boolean) ? all.flat() : null; }
  return null;
}

const join = (prefix, path) => `${prefix}/${path}`.replace(/\/{2,}/g, '/').replace(/(?<=.)\/$/, '') || '/';

/** What one file declares: router variables, what it imports from, what it exports, its registrations and its mounts. */
function readFile(file, ast, resolve) {
  const imports = new Map(); // local name -> { file, name }
  const routers = new Set(); // local names that are an Express app or router
  const params = []; // { key, name, start, end, fn }
  const functions = new Map(); // local name -> function node
  const exported = new Map(); // export name -> expression node
  const express = new Set(); // local names of express itself, and of its Router
  const from = (source) => (source?.startsWith('.') || source?.startsWith('@/') || source?.startsWith('~/') || source?.startsWith('#') ? resolve(file, source) : null);
  const bindImport = (local, source, name) => {
    if (source === 'express') express.add(local);
    const target = from(source);
    if (target) imports.set(local, { file: target, name });
  };

  walk(ast, (n) => {
    if (n.type === 'ImportDeclaration') {
      for (const s of n.specifiers) bindImport(s.local.name, n.source.value, s.type === 'ImportSpecifier' ? s.imported.name ?? s.imported.value : s.type === 'ImportDefaultSpecifier' ? 'default' : '*');
    } else if (n.type === 'VariableDeclarator' && n.init) {
      const source = requireOf(n.init);
      if (source && n.id.type === 'Identifier') bindImport(n.id.name, source, 'default');
      else if (source && n.id.type === 'ObjectPattern') for (const p of n.id.properties) { if (p.value?.type === 'Identifier') bindImport(p.value.name, source, p.key.name ?? p.key.value); }
      else if (isFunction(unwrap(n.init)) && n.id.type === 'Identifier') functions.set(n.id.name, unwrap(n.init));
    } else if (n.type === 'FunctionDeclaration' && n.id) functions.set(n.id.name, n);
    if (isFunction(n)) {
      for (const p of n.params) {
        const id = p.type === 'AssignmentPattern' ? p.left : p;
        if (id.type === 'Identifier' && PARAM.test(id.name)) params.push({ key: `${file}\0${id.name}@${n.start}`, name: id.name, start: n.start, end: n.end, fn: n });
      }
    }
  });

  const makesRouter = (init) => {
    const node = init && unwrap(init);
    if (!isCall(node) && node?.type !== 'NewExpression') return false;
    const name = dotted(node.callee);
    if (!name) return requireOf(node.callee) === 'express';
    const [head, tail] = name.split('.');
    if (requireOf(node) === 'express') return false;
    return express.has(head) && (tail === undefined || tail === 'Router');
  };
  walk(ast, (n) => {
    if (n.type === 'VariableDeclarator' && n.id.type === 'Identifier' && makesRouter(n.init)) routers.add(n.id.name);
    else if (n.type === 'ExportDefaultDeclaration') exported.set('default', n.declaration);
    else if (n.type === 'ExportNamedDeclaration') {
      const d = n.declaration;
      if (d?.type === 'VariableDeclaration') for (const v of d.declarations) { if (v.id.type === 'Identifier') exported.set(v.id.name, v.id); }
      else if (d?.id) exported.set(d.id.name, d.id);
      for (const s of n.specifiers) if (s.local) exported.set(s.exported.name ?? s.exported.value, s.local);
    } else if (n.type === 'AssignmentExpression') {
      const left = dotted(n.left);
      if (left === 'module.exports') {
        exported.set('default', n.right);
        if (n.right.type === 'ObjectExpression') for (const p of n.right.properties) { if (p.key && p.value) exported.set(p.key.name ?? p.key.value, p.value); }
      } else if (/^(?:module\.)?exports\.[\w$]+$/.test(left ?? '')) exported.set(left.split('.').pop(), n.right);
    }
  });
  return { file, ast, imports, routers, params, functions, exported, makesRouter };
}

/** ctx, the file list, the skip rule and the package index -> [{ method, url, folder, file, line, detail }] */
export function expressRoutes(ctx, files, skip, packages) {
  const project = projectFor(ctx);
  const resolve = (file, source) => { try { return project.resolve(file, source)?.file ?? null; } catch { return null; } };
  const read = new Map();
  for (const file of files) {
    if (!SOURCE.test(file) || isTestFile(file) || skip(file) || /\.min\.[cm]?js$/i.test(file) || /(?:^|\/)supabase\/functions\//.test(file)) continue;
    const text = readText(ctx, file);
    if (text === null || !(textImportSources(text).includes('express') || packages.of(file).includes('express'))) continue;
    const parsed = parseSource(text, file);
    if (parsed) read.set(file, readFile(file, parsed.ast, resolve));
  }

  const keyOf = (info, name) => `${info.file}\0${name}`;
  /** The router node an expression stands for, or null. `at` is where it is used, to find the parameter in scope. */
  const nodeOf = (info, expr, at, depth = 0) => {
    if (!expr || depth > 6) return null;
    const node = unwrap(expr);
    const source = requireOf(node);
    if (source) return exportOf(resolve(info.file, source), 'default', depth + 1);
    if (node.type === 'Identifier') {
      const param = info.params.filter((p) => p.name === node.name && p.start <= at && at <= p.end).sort((a, b) => b.start - a.start)[0];
      if (param) return param.key;
      if (info.routers.has(node.name)) return keyOf(info, node.name);
      const from = info.imports.get(node.name);
      if (from) return exportOf(from.file, from.name, depth + 1);
      const fn = info.functions.get(node.name);
      return fn ? returned(info, fn, depth + 1) : null;
    }
    if (isFunction(node)) return returned(info, node, depth + 1);
    // makeRouter(db), require('./routes')(deps), router.routes
    if (isCall(node)) return nodeOf(info, node.callee, at, depth + 1);
    return null;
  };
  /** The router a factory function returns. */
  const returned = (info, fn, depth) => {
    let found = null;
    walk(fn.body, (n) => {
      if (!found && n.type === 'ReturnStatement' && n.argument?.type === 'Identifier' && info.routers.has(n.argument.name)) found = keyOf(info, n.argument.name);
    });
    return found;
  };
  const exportOf = (file, name, depth) => {
    const info = read.get(file);
    if (!info) return null;
    const expr = info.exported.get(name) ?? (name === '*' ? info.exported.get('default') : null);
    return expr ? nodeOf(info, expr, expr.start, depth) : null;
  };
  /** The parameter a called function receives a router in: register(app), require('./routes')(app). */
  const paramOf = (info, callee, index, depth = 0) => {
    const node = unwrap(callee);
    let target = info;
    let fn = null;
    const source = requireOf(node);
    const from = source ? { file: resolve(info.file, source), name: 'default' } : node.type === 'Identifier' ? info.imports.get(node.name) : null;
    if (from) {
      target = read.get(from.file);
      const expr = target?.exported.get(from.name);
      fn = expr && (isFunction(unwrap(expr)) ? unwrap(expr) : target.functions.get(expr.name ?? expr.id?.name));
    } else if (node.type === 'Identifier') fn = info.functions.get(node.name);
    if (!fn || depth > 4) return null;
    const param = fn.params[index];
    const name = param?.type === 'AssignmentPattern' ? param.left.name : param?.name;
    return target.params.find((p) => p.fn === fn && p.name === name)?.key ?? null;
  };

  const registrations = []; // { node, verb, paths, chain, file, line, label, at }
  const uses = []; // { node, path, names, at }
  const edges = new Map(); // child node -> [{ parent, path, at }]
  const mount = (child, parent, path, at) => {
    if (child === parent) return;
    if (!edges.has(child)) edges.set(child, []);
    edges.get(child).push({ parent, path, at });
  };
  for (const info of read.values()) {
    walk(info.ast, (n) => {
      if (!isCall(n)) return;
      // a function that is handed the app or a router registers on it
      for (const [index, arg] of n.arguments.entries()) {
        if (arg.type !== 'Identifier') continue;
        const given = nodeOf(info, arg, n.start);
        const param = given && !(isMember(n.callee) && propName(n.callee) === 'use') ? paramOf(info, n.callee, index) : null;
        if (param) mount(param, given, '', n.start);
      }
      if (!isMember(n.callee)) return;
      const verb = propName(n.callee);
      // router.route('/x').get(a).post(b): walk down to the route() call
      let base = unwrap(n.callee.object);
      while (isCall(base) && isMember(base.callee) && VERBS.has(propName(base.callee))) base = unwrap(base.callee.object);
      const routed = isCall(base) && isMember(base.callee) && propName(base.callee) === 'route' ? base : null;
      const owner = routed ? routed.callee.object : n.callee.object;
      const node = nodeOf(info, owner, n.start);
      if (!node) return;
      if (verb === 'use') {
        const paths = pathsOf(n.arguments[0]);
        const unknown = !paths && n.arguments.length > 1 && ['Identifier', 'MemberExpression'].includes(n.arguments[0].type) && /path|prefix|base|url|route/i.test(dotted(n.arguments[0]) ?? '');
        const prefixes = paths ?? [unknown ? '/*' : ''];
        const names = [];
        for (const arg of n.arguments.slice(paths || unknown ? 1 : 0).flatMap((a) => (a.type === 'ArrayExpression' ? a.elements.filter(Boolean) : [a]))) {
          const child = nodeOf(info, arg, n.start);
          if (child && child !== node) for (const path of prefixes) mount(child, node, path, n.start);
          else names.push(dotted(arg) ?? 'inline function');
        }
        if (names.length) for (const path of prefixes) uses.push({ node, path, names, at: n.start });
        return;
      }
      if (!VERBS.has(verb)) return;
      const paths = pathsOf(routed ? routed.arguments[0] : n.arguments[0]);
      const rest = n.arguments.slice(routed ? 0 : 1);
      if (!paths || !rest.length) return;
      const handlers = rest.flatMap((a) => (a.type === 'ArrayExpression' ? a.elements.filter(Boolean) : [a]));
      const last = handlers.at(-1);
      if (!last || /Literal$|ObjectExpression/.test(last.type)) return;
      const label = unwrap(last).type === 'Identifier' ? unwrap(last).name : `${verb === 'all' ? 'POST' : verb.toUpperCase()} ${paths[0]}`;
      registrations.push({ node, verb, paths, label, at: n.start, file: info.file, line: routed ? n.callee.property.loc.start.line : n.loc.start.line,
        chain: handlers.slice(0, -1).map((a) => dotted(a) ?? 'inline function') });
    });
  }

  /** Every prefix a router is reachable under, with the middleware that runs on the way. A router nobody mounts has none. */
  const reached = (node, seen = new Set()) => {
    const parents = edges.get(node);
    if (!parents || seen.has(node)) return [{ prefix: '', chain: [] }];
    const inner = new Set([...seen, node]);
    return parents.flatMap(({ parent, path, at }) => reached(parent, inner).map((up) => ({
      prefix: join(up.prefix, path),
      chain: [...up.chain, ...uses.filter((u) => u.node === parent && u.at <= at && (u.path === '' || join('', path).startsWith(join('', u.path)))).flatMap((u) => u.names)],
    }))).slice(0, MAX_PREFIXES);
  };

  const out = [];
  for (const r of registrations) {
    const root = rootOf(r.file, files);
    for (const { prefix, chain } of reached(r.node)) {
      for (const path of r.paths) {
        const before = uses.filter((u) => u.node === r.node && u.at < r.at && (u.path === '' || join('', path).startsWith(join('', u.path)))).flatMap((u) => u.names);
        const run = [...new Set([...chain, ...before, ...r.chain])].slice(0, 20);
        out.push({ method: r.verb === 'all' ? 'ANY' : r.verb.toUpperCase(), url: join(prefix === '/' ? '' : prefix, path), folder: root, file: r.file, line: r.line,
          detail: { framework: 'express', label: r.label, ...(run.length ? { chain: run } : {}) } });
      }
    }
  }
  return out;
}

const rootOf = (file, files) => {
  const known = new Set(files);
  const parts = file.split('/').slice(0, -1);
  while (parts.length && !known.has(`${parts.join('/')}/package.json`)) parts.pop();
  return parts.join('/');
};
