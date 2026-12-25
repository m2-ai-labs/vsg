// Small syntax-tree helpers shared by public-cache-private, cors-credentials and turnstile-server: walking a function while keeping the conditions that
// lead to each node, finding where a response header is set, and reading what a header value can be. Reads syntax trees only.
import { cleanLine } from '../../core/findings.mjs';
import { isFunction, lineOf, unwrap } from './js-ast.mjs';
import { keyName } from './resolve.mjs';
import { isDeclarationFile, isTestPath } from './test-files.mjs';

export const isCall = (n) => n?.type === 'CallExpression' || n?.type === 'OptionalCallExpression';
export const isMember = (n) => n?.type === 'MemberExpression' || n?.type === 'OptionalMemberExpression';
export const propName = (m) => (m.property.type === 'StringLiteral' ? m.property.value : m.computed ? null : m.property.name);
/** Text taken from the project, made safe to put into a finding: one line, no control characters, not too long. */
export const shown = (value) => cleanLine(value).slice(0, 160);
/** Files that are not the running app: tests (the shared rule), declaration files, stories and minified copies. */
export const leftOut = (file) => isTestPath(file) || isDeclarationFile(file) || /\.stories\.[^/]+$|\.min\.[cm]?js$/i.test(file);

/** Names along a member or call chain: `res.status(200).set` gives ['res', 'status', 'set']. A computed part becomes '?'. */
export function chainNames(node) {
  const out = [];
  let n = unwrap(node);
  while (n) {
    if (isMember(n)) { out.unshift(propName(n) ?? '?'); n = unwrap(n.object); } else if (isCall(n)) n = unwrap(n.callee);
    else break;
  }
  if (n?.type === 'Identifier') out.unshift(n.name);
  else if (n?.type === 'ThisExpression') out.unshift('this');
  else if (n?.type === 'NewExpression') out.unshift(...chainNames(n.callee));
  return out;
}

const SKIP = new Set(['loc', 'start', 'end', 'range', 'extra', 'leadingComments', 'trailingComments', 'innerComments', 'comments', 'tokens', 'errors', 'typeAnnotation', 'returnType', 'typeParameters', 'typeArguments']);
const EXIT_CALLS = new Set(['redirect', 'permanentRedirect', 'notFound', 'unauthorized', 'forbidden']);

/** True when control never gets past this statement. */
export function exits(s) {
  if (!s) return false;
  if (s.type === 'ReturnStatement' || s.type === 'ThrowStatement' || s.type === 'ContinueStatement') return true;
  if (s.type === 'BlockStatement') return s.body.some(exits);
  if (s.type === 'IfStatement') return exits(s.consequent) && exits(s.alternate);
  if (s.type === 'ExpressionStatement') { const e = unwrap(s.expression); return isCall(e) && e.callee.type === 'Identifier' && EXIT_CALLS.has(e.callee.name); }
  return false;
}

/**
 * Depth-first walk. visit(node, conds, ancestors): conds lists what must hold for the node to run, as [{ test, truth }], taken from
 * enclosing ifs, ternaries, && and ||, and from earlier ifs that leave the function. Return false to skip the children.
 */
export function walkFlow(root, visit, base = []) {
  const ancestors = [];
  const add = (conds, test, truth) => [...conds, { test, truth }];
  const sequence = (statements, conds) => {
    let c = conds;
    for (const s of statements) {
      go(s, c);
      if (s.type !== 'IfStatement') continue;
      if (exits(s.consequent) && !exits(s.alternate)) c = add(c, s.test, false);
      else if (s.alternate && exits(s.alternate) && !exits(s.consequent)) c = add(c, s.test, true);
    }
  };
  const go = (node, conds) => {
    if (!node || typeof node.type !== 'string') return;
    if (visit(node, conds, ancestors) === false) return;
    ancestors.push(node);
    if (node.type === 'IfStatement' || node.type === 'ConditionalExpression') {
      go(node.test, conds);
      go(node.consequent, add(conds, node.test, true));
      go(node.alternate, add(conds, node.test, false));
    } else if (node.type === 'LogicalExpression' && node.operator !== '??') {
      go(node.left, conds);
      go(node.right, add(conds, node.left, node.operator === '&&'));
    } else if (node.type === 'SwitchStatement') {
      go(node.discriminant, conds);
      // a case runs when the value equals its label, or one of the labels that fall through into it
      let labels = [];
      let known = true;
      for (const c of node.cases) {
        if (!c.test) known = false;
        else labels.push({ type: 'BinaryExpression', operator: '===', left: node.discriminant, right: c.test });
        const test = labels.reduce((left, right) => (left ? { type: 'LogicalExpression', operator: '||', left, right } : right), null);
        go(c, known && test ? add(conds, test, true) : conds);
        if (c.consequent.some(exits) || c.consequent.some((s) => s.type === 'BreakStatement' || (s.type === 'BlockStatement' && s.body.some((x) => x.type === 'BreakStatement')))) { labels = []; known = true; }
      }
    } else if (node.type === 'BlockStatement' || node.type === 'Program') sequence(node.body, conds);
    else if (node.type === 'SwitchCase') { go(node.test, conds); sequence(node.consequent, conds); }
    else {
      for (const key of Object.keys(node)) {
        if (SKIP.has(key)) continue;
        const value = node[key];
        if (Array.isArray(value)) for (const item of value) go(item, conds);
        else go(value, conds);
      }
    }
    ancestors.pop();
  };
  go(root, base);
}

/** A function held by a value: itself, or the one handed to a wrapper such as cache(fn) or asyncHandler(fn). */
export function heldFunction(node) {
  const n = unwrap(node);
  if (isFunction(n)) return n;
  if (isCall(n)) return n.arguments.map(unwrap).find(isFunction) ?? null;
  return null;
}

/**
 * Where a name points: { node, module } for a value declared in this module or imported from a project file, { missing: true } when
 * the project cannot read it, { pkg: source } for a package, or null.
 */
export function lookup(project, module, name) {
  const binding = module.bindings.get(name);
  if (binding) return binding.node ? { node: binding.node, module, property: binding.property } : null;
  const imp = module.imports.get(name);
  if (!imp) return null;
  const hit = project.imported(module.file, imp.source, imp.imported);
  if (hit.type === 'binding') return hit.binding.node ? { node: hit.binding.node, module: hit.module, property: hit.binding.property } : null;
  if (hit.type === 'package') return { pkg: imp.source };
  if (hit.type === 'namespace') {
    // const options = require('./cors-options'), where that file is `module.exports = { ... }` and nothing else
    const only = hit.module.exports.size === 1 ? hit.module.exports.get('default')?.node : null;
    return only && (only.type === 'ObjectExpression' || isFunction(only)) ? { node: only, module: hit.module, property: null } : { namespace: hit.module };
  }
  return { missing: true, source: imp.source };
}

const envName = (node) => (isMember(node) && chainNames(node)[0] === 'process' && chainNames(node)[1] === 'env' ? propName(node) : null)
  ?? (isMember(node) && node.object?.type === 'MemberExpression' && node.object.object?.type === 'MetaProperty' ? propName(node) : null);

/**
 * The values an expression can have: [{ kind: 'text' | 'reflected' | 'env' | 'other', text?, node?, conds }].
 * env: { project, module, locals: Map name -> [{ node, conds }], params: Map name -> values, isReflected(node), reflectedName(name) }
 */
export function values(node, env, conds = [], depth = 0, seen = new Set()) {
  const n = unwrap(node);
  if (!n) return [];
  const one = (kind, extra) => [{ kind, conds, ...extra }];
  const again = (x, c = conds, e = env) => values(x, e, c, depth + 1, seen);
  if (depth > 8) return one('other', { node: n });
  if (env.isReflected?.(n)) return one('reflected', { node: n });
  if (n.type === 'StringLiteral') return one('text', { text: n.value });
  if (n.type === 'NumericLiteral' || n.type === 'BooleanLiteral') return one('text', { text: String(n.value) });
  if (n.type === 'NullLiteral') return [];
  if (envName(n)) return one('env', { text: envName(n) });
  if (n.type === 'TemplateLiteral') {
    let texts = [n.quasis[0].value.cooked ?? ''];
    let kind = 'text';
    for (let i = 0; i < n.expressions.length; i++) {
      const parts = again(n.expressions[i]);
      if (parts.some((p) => p.kind === 'reflected')) return one('reflected', { node: n });
      const known = parts.filter((p) => p.kind === 'text').map((p) => p.text);
      if (!known.length) kind = parts.some((p) => p.kind === 'env') ? 'env' : 'other';
      texts = texts.flatMap((t) => (known.length ? known : ['1']).map((k) => `${t}${k}${n.quasis[i + 1].value.cooked ?? ''}`)).slice(0, 8);
    }
    return texts.map((text) => ({ kind, text, conds, node: n }));
  }
  if (n.type === 'BinaryExpression' && n.operator === '+') {
    const left = again(n.left);
    const right = again(n.right);
    if ([...left, ...right].some((p) => p.kind === 'reflected')) return one('reflected', { node: n });
    if (left.length === 1 && right.length === 1 && left[0].text !== undefined && right[0].text !== undefined) return one(left[0].kind === 'text' && right[0].kind === 'text' ? 'text' : 'env', { text: left[0].text + right[0].text });
    return one('other', { node: n });
  }
  if (n.type === 'ConditionalExpression') return [...again(n.consequent, [...conds, { test: n.test, truth: true }]), ...again(n.alternate, [...conds, { test: n.test, truth: false }])];
  if (n.type === 'LogicalExpression') {
    if (n.operator === '&&') return again(n.right, [...conds, { test: n.left, truth: true }]);
    return [...again(n.left, n.operator === '||' ? [...conds, { test: n.left, truth: true }] : conds), ...again(n.right)];
  }
  if (n.type === 'ArrayExpression') return n.elements.length === 1 ? again(n.elements[0]) : one('other', { node: n });
  if (n.type === 'Identifier') {
    if (n.name === 'undefined') return [];
    if (env.params?.has(n.name)) return env.params.get(n.name).map((v) => ({ ...v, conds: [...conds, ...v.conds] }));
    const mark = `${env.module?.file}:${n.name}`;
    const local = env.locals?.get(n.name);
    if (local) {
      if (seen.has(mark)) return [];
      seen.add(mark);
      const out = local.flatMap((l) => (l.node ? again(l.node, [...conds, ...l.conds]) : []));
      seen.delete(mark);
      if (out.length) return out;
    }
    if (env.reflectedName?.(n.name)) return one('reflected', { node: n });
    const found = env.module && !local ? lookup(env.project, env.module, n.name) : null;
    if (found?.node && !found.property && !seen.has(mark)) {
      seen.add(mark);
      const out = values(found.node, { ...env, module: found.module, locals: null, params: null }, conds, depth + 1, seen);
      seen.delete(mark);
      return out;
    }
    return one('other', { node: n });
  }
  if (isCall(n)) {
    const callee = unwrap(n.callee);
    const last = isMember(callee) ? propName(callee) : callee.name;
    if (isMember(callee) && ['toString', 'trim', 'toLowerCase', 'join'].includes(last)) return again(callee.object);
    if (callee.type === 'Identifier' && callee.name === 'String') return again(n.arguments[0]);
    const found = callee.type === 'Identifier' && !env.locals?.has(callee.name) ? lookup(env.project, env.module, callee.name) : null;
    const fn = found?.node ? heldFunction(found.node) : callee.type === 'Identifier' ? heldFunction(env.locals?.get(callee.name)?.[0]?.node) : null;
    const args = n.arguments.map((a) => again(a));
    if (fn && !seen.has(fn)) {
      seen.add(fn);
      const params = new Map();
      fn.params.forEach((p, i) => {
        const id = p.type === 'AssignmentPattern' ? p.left : p;
        if (id.type === 'Identifier') params.set(id.name, args[i] ?? []);
      });
      const inner = { ...env, module: found?.module ?? env.module, locals: localsOf(fn), params };
      const out = returnsOf(fn).flatMap((r) => values(r.node, inner, [...conds, ...r.conds], depth + 1, seen));
      seen.delete(fn);
      return out;
    }
    const fed = args.some((list) => list.some((v) => v.kind === 'reflected')) || n.arguments.some((a) => /^(?:req|request|c|ctx|event)$/.test(unwrap(a)?.name ?? ''));
    return one('other', { node: n, fed, name: chainNames(callee).join('.') });
  }
  return one('other', { node: n });
}

/** Every value a local name is given inside a function: Map name -> [{ node, conds }]. */
export function localsOf(root) {
  const out = new Map();
  const put = (name, node, conds) => { if (!out.has(name)) out.set(name, []); out.get(name).push({ node, conds }); };
  walkFlow(root, (n, conds) => {
    if (n.type === 'VariableDeclarator' && n.id.type === 'Identifier') put(n.id.name, n.init, conds);
    else if (n.type === 'AssignmentExpression' && n.left.type === 'Identifier') put(n.left.name, n.right, conds);
    return true;
  });
  return out;
}

/** The expressions a function returns, with the conditions that lead to each. */
export function returnsOf(fn) {
  if (fn.body.type !== 'BlockStatement') return [{ node: fn.body, conds: [] }];
  const out = [];
  walkFlow(fn.body, (n, conds) => {
    if (n.type === 'ReturnStatement' && n.argument) out.push({ node: n.argument, conds });
    return !isFunction(n);
  });
  return out;
}

/**
 * The string a header name stands for: a constant, or a property of a constant object (HEADERS.cache), here or imported.
 * env: as for values(). Returns null when it is not one string.
 */
export function constantText(node, env, depth = 0) {
  const n = unwrap(node);
  if (!n || depth > 4) return null;
  if (isMember(n) && n.object.type === 'Identifier') {
    const local = env.locals?.get(n.object.name)?.[0]?.node;
    const found = local ? null : lookup(env.project, env.module, n.object.name);
    const object = unwrap(local ?? found?.node);
    let holder = unwrap(isCall(object) ? object.arguments[0] : object); // Object.freeze({ ... })
    if (found?.namespace) return constantText(found.namespace.bindings.get(propName(n))?.node, { ...env, module: found.namespace, locals: null }, depth + 1);
    const value = holder?.type === 'ObjectExpression' ? holder.properties.find((p) => p.key && keyName(p.key) === propName(n))?.value : null;
    return value ? constantText(value, found?.module ? { ...env, module: found.module, locals: null } : env, depth + 1) : null;
  }
  const list = values(n, env);
  return list.length === 1 && list[0].kind === 'text' ? list[0].text : null;
}

/**
 * What a node does to a response header, when the header is one of `names` (lower case): [{ name, value, line }].
 * Understands object literals, set/setHeader/append/header calls, header['x'] = y and ['name', value] pairs.
 */
export function headerWrite(node, ancestors, names, resolve = null) {
  const match = (key) => (typeof key === 'string' && names.has(key.toLowerCase()) ? key.toLowerCase() : null);
  // a header name may be written out, or held in a constant that `resolve` can follow
  const text = (n) => {
    const x = unwrap(n);
    if (x?.type === 'StringLiteral') return x.value;
    return x && resolve && (x.type === 'Identifier' || isMember(x) || x.type === 'TemplateLiteral') ? resolve(x) : null;
  };
  // headers handed to an outgoing request are not part of our response
  const outgoing = () => ancestors.some((a) => (isCall(a) && /^(?:fetch|axios|ofetch|got|ky)$/.test(chainNames(a.callee)[0] ?? '')) || (a.type === 'NewExpression' && a.callee.name === 'Request'));
  let name = null;
  let value = null;
  if (node.type === 'ObjectProperty') {
    name = match(node.computed ? text(node.key) : keyName(node.key));
    value = node.value;
    // { key: 'Cache-Control', value: '...' }, as config files write headers
    if (!name && !node.computed && keyName(node.key) === 'key' && match(text(node.value))) {
      name = match(text(node.value));
      value = ancestors.at(-1)?.properties?.find((p) => p.key && keyName(p.key) === 'value')?.value;
    }
  } else if (isCall(node)) {
    const callee = unwrap(node.callee);
    const method = isMember(callee) ? propName(callee) : callee.type === 'Identifier' ? callee.name : null;
    // h3 and Nuxt put the request event first: setHeader(event, name, value)
    if (/^(?:setHeader|appendHeader|setResponseHeader|appendResponseHeader)$/.test(method ?? '') && node.arguments.length >= 3 && match(text(node.arguments[1]))) {
      name = match(text(node.arguments[1]));
      value = node.arguments[2];
    } else if (/^(?:set|setHeader|append|header)$/.test(method ?? '') && node.arguments.length >= 2) {
      name = match(text(node.arguments[0]));
      value = node.arguments[1];
    }
  } else if (node.type === 'AssignmentExpression' && isMember(node.left) && node.left.computed) {
    name = match(text(node.left.property));
    value = node.right;
  } else if (node.type === 'ArrayExpression' && node.elements.length === 2) {
    name = match(text(node.elements[0]));
    value = node.elements[1];
  }
  if (!name || !value || outgoing()) return null;
  return { name, value, line: lineOf(node) ?? lineOf(value) ?? 1 };
}
