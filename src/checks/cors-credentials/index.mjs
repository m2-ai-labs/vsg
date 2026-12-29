// cors-credentials: any website allowed to call the API with the visitor's cookies.
// Behavior spec: docs/checks/cors-credentials.md. Reads source text and syntax trees only.
import { CODE_FILE, isFunction, lineOf, unwrap } from '../_lib/js-ast.mjs';
import { keyName, projectFor } from '../_lib/resolve.mjs';
import { projectFiles } from '../_lib/source.mjs';
import { chainNames, constantText, headerWrite, heldFunction, isCall, isMember, leftOut, lookup, propName, returnsOf, shown, values, walkFlow } from '../_lib/caller-flow.mjs';
import { headerRules } from '../_lib/header-rules.mjs';
import { isTestPath } from '../_lib/test-files.mjs';
import { ENV, EXACT, NONE, UNKNOWN, classify, envFor, guardLevel, isOrigin, listOf, localValue, regexLevel } from './origin.mjs';

export const id = 'cors-credentials';
export const title = 'Other websites cannot call your API with your visitors\' cookies';
export const modes = ['scan', 'deep', 'release'];
export const requiredIn = [];

const RULE = 'cors-any-origin-with-credentials';
const UNVERIFIED = 'cors-unverified';
// browsers refuse "*" with credentials: a broken setup, reported without blocking
const BROKEN = 'cors-wildcard-with-credentials';

/** Applies to any project that has a cross-origin setting, or a file VSG cannot read and so cannot rule out. */
export function applies(ctx) {
  const project = projectFor(ctx);
  const relevant = (file) => (CODE_FILE.test(file) || CONFIG_FILE.test(file)) && !leftOut(file);
  for (const file of projectFiles(ctx)) {
    if (!relevant(file)) continue;
    const text = project.text(file);
    if (text === null || PREFILTER.test(text)) return true;
  }
  const note = testNote(ctx, project);
  return { applies: false, reason: note ? `no cross-origin (CORS) settings outside test files. ${note}` : 'this project has no cross-origin (CORS) settings' };
}

/** Says which files with CORS settings were left out as tests, so that a quiet result is never the whole story. */
function testNote(ctx, project) {
  const files = projectFiles(ctx).filter((f) => (CODE_FILE.test(f) || CONFIG_FILE.test(f)) && isTestPath(f) && PREFILTER.test(project.text(f) ?? ''));
  if (!files.length) return '';
  return `Not checked because they count as tests: ${files.length} file(s) with CORS settings, for example ${shown(files[0])}. If one of them is your real server, move it out of the test folder.`;
}

const ORIGIN = 'access-control-allow-origin';
const CREDS = 'access-control-allow-credentials';
const HEADERS = new Set([ORIGIN, CREDS]);
const PREFILTER = /access-control-allow|\bcors\b|enableCors|\/cors['"]/i;
const CONFIG_FILE = /(?:^|\/)(?:vercel\.json|netlify\.toml|_headers)$/;
const MIDDLEWARE = /(?:^|\/)(?:middleware|proxy)\.[cm]?[jt]s$/;

const rankOf = ({ verdict, reason }) => (verdict === 'vulnerable' ? (reason === 'wildcard' ? 2 : 3) : verdict === 'ambiguous' ? 1 : 0);
const worse = (a, b) => (rankOf(b) > rankOf(a) ? b : a);
const SAFE = { verdict: 'safe' };
const fromLevel = (level, reason) => (level === EXACT ? SAFE : { verdict: level === ENV || level === UNKNOWN ? 'ambiguous' : 'vulnerable', reason: level === ENV ? 'env' : level === UNKNOWN ? 'unread' : reason });

// ---- headers written by hand ----

/** What one Access-Control-Allow-Origin write can send: { verdict, reason, wildcard, reflected }. */
function judgeOrigin(site, ctx) {
  let result = SAFE;
  let wildcard = false;
  let reflected = false;
  const callerCalls = [];
  for (const v of values(site.value, site.env, site.conds)) {
    let level = guardLevel(v.conds, site.env);
    const index = site.owner ? paramIndex(site.owner.fn, v.node) : -1;
    if (v.kind === 'reflected' || index >= 0) {
      // a helper is judged where it is called: the check may be there
      let why = null;
      let checked = level !== NONE;
      if (level !== EXACT && site.owner) {
        const found = judgeCallers(ctx, site.owner, index, level);
        if (found.calls.length) {
          // handed around as well as called: the other users are not known
          level = found.referenced ? Math.min(found.low, index >= 0 ? UNKNOWN : level) : found.low;
          checked ||= found.high !== NONE;
          callerCalls.push(...found.calls);
          if (v.kind !== 'reflected' && level === EXACT) continue;
        } else if (index >= 0 && v.kind !== 'reflected') continue;
        else if (index >= 0) { level = UNKNOWN; why = 'callers'; }
      }
      if (level !== EXACT) reflected = true;
      const found = fromLevel(level, site.env.notes.has('null') ? 'null' : level !== NONE ? 'pattern' : checked ? 'partly' : 'reflected');
      result = worse(result, why ? { ...found, reason: why } : found);
    } else if (v.kind === 'text' && (v.text === '*' || v.text === 'null')) {
      // as a fallback a wildcard is refused by the browser, so only an unconditional one counts
      if (v.text === '*' && v.conds.length > site.conds.length) continue;
      if (v.text === '*') wildcard = true;
      if (level !== EXACT) result = worse(result, { verdict: 'vulnerable', reason: v.text === '*' ? 'wildcard' : 'null' });
    } else if (v.kind === 'other' && v.fed && level !== EXACT) result = worse(result, { verdict: 'ambiguous', reason: 'unread' });
  }
  return { ...result, wildcard, reflected, callerCalls };
}

/** 'on', 'maybe' or 'off' for one Access-Control-Allow-Credentials write. */
function judgeCreds(site) {
  let state = 'off';
  for (const v of values(site.value, site.env, site.conds)) {
    if (guardLevel(v.conds, site.env) === EXACT && v.conds.length && v.conds.some((c) => classify(c.test, c.truth, { ...site.env, originNames: new Set() }) === EXACT)) continue;
    if (v.kind === 'text') { if (v.text.toLowerCase() === 'true') return 'on'; }
    else state = 'maybe';
  }
  return state;
}

// ---- library settings ----

const LIBRARIES = [
  { kind: 'cors', match: /^(?:npm:)?cors(?:@|$)|esm\.sh\/cors(?:@|$)/ },
  { kind: 'hono', match: /(?:^|[:/])hono(?:@[^/]+)?\/cors|deno\.land\/x\/hono.*cors/ },
  { kind: 'fastify', match: /^(?:npm:)?@fastify\/cors|^fastify-cors/ },
  { kind: 'elysia', match: /^(?:npm:)?@elysiajs\/cors/ },
  { kind: 'koa', match: /^(?:npm:)?@koa\/cors|^koa2-cors/ },
];
// libraries whose origin function is (origin, callback); the others get the request context and answer with a value
const CALLBACK_KINDS = new Set(['cors', 'socket', 'nest', 'fastify']);

/** The module named by require('x') or import('x'). */
const required = (node) => {
  let n = unwrap(node);
  if (n?.type === 'AwaitExpression') n = unwrap(n.argument);
  if (n?.type === 'ImportExpression') return n.source?.type === 'StringLiteral' ? n.source.value : null;
  return isCall(n) && (n.callee.name === 'require' || n.callee.type === 'Import') && n.arguments[0]?.type === 'StringLiteral' ? n.arguments[0].value : null;
};
const corsProperty = (args) => {
  for (const arg of args) {
    const value = arg.type === 'ObjectExpression' ? arg.properties.find((p) => p.key && keyName(p.key) === 'cors')?.value : null;
    if (value) return value;
  }
  return null;
};

/** { kind, options } when this call configures a CORS library. */
function libraryCall(node, module) {
  const sourceOf = (name) => (name ? module.imports.get(name)?.source ?? required(module.bindings.get(name)?.node) : null);
  if (node.type === 'NewExpression') {
    const c = unwrap(node.callee);
    const name = isMember(c) ? c.object.name : c.name;
    if (sourceOf(name) !== 'socket.io') return null;
    const value = corsProperty(node.arguments);
    return value ? { kind: 'socket', options: value } : null;
  }
  if (!isCall(node)) return null;
  const callee = unwrap(node.callee);
  const kindOf = (name) => {
    const source = sourceOf(name);
    return source ? LIBRARIES.find((l) => l.match.test(source))?.kind : null;
  };
  const inline = (x) => { const source = required(x); return source ? LIBRARIES.find((l) => l.match.test(source))?.kind : null; };
  if ((callee.type === 'Identifier' && sourceOf(callee.name) === 'socket.io') || required(callee) === 'socket.io') {
    const value = corsProperty(node.arguments);
    return value ? { kind: 'socket', options: value } : null;
  }
  if (isMember(callee) && propName(callee) === 'create' && callee.object.name === 'NestFactory') {
    const value = corsProperty(node.arguments.slice(1));
    return value ? { kind: 'nest', options: value } : null;
  }
  if (callee.type === 'Identifier') {
    const kind = kindOf(callee.name);
    return kind ? { kind, options: node.arguments[0] ?? null } : null;
  }
  if (inline(callee)) return { kind: inline(callee), options: node.arguments[0] ?? null };
  if (isMember(callee) && propName(callee) === 'register' && (kindOf(node.arguments[0]?.name) ?? inline(node.arguments[0])) === 'fastify') return { kind: 'fastify', options: node.arguments[1] ?? null };
  if (isMember(callee) && propName(callee) === 'enableCors') return { kind: 'nest', options: node.arguments[0] ?? null };
  return null;
}

/** The properties of an options object, following names and spreads. null when part of it cannot be read and nothing is known. */
function optionsOf(node, env, depth = 0) {
  let n = unwrap(node);
  let home = env;
  if (n?.type === 'Identifier') {
    const local = localValue(env, n.name);
    const found = local ? null : lookup(env.project, env.module, n.name);
    n = unwrap(local ?? found?.node);
    if (found?.module) home = envFor(env.project, found.module, found.module.program);
  }
  if (n?.type !== 'ObjectExpression' || depth > 3) return null;
  const out = { props: new Map(), partial: false };
  for (const p of n.properties) {
    if (p.type === 'SpreadElement') {
      const inner = optionsOf(p.argument, home, depth + 1);
      if (inner) { for (const [k, v] of inner.props) out.props.set(k, v); out.partial ||= inner.partial; } else out.partial = true;
    } else out.props.set(keyName(p.key), { node: p.type === 'ObjectMethod' ? p : p.value, env: home });
  }
  return out;
}

/** A function given as `origin`: what it lets through. */
function judgeOriginFunction(fn, env, kind) {
  const inner = envFor(env.project, env.module, fn);
  const first = fn.params[0];
  if (first?.type === 'Identifier' && !/^(?:req|request|c|ctx|context)$/.test(first.name)) inner.originNames.add(first.name);
  // the callback is known by its place, whatever it is called
  const second = CALLBACK_KINDS.has(kind) && fn.params[1]?.type === 'Identifier' ? fn.params[1].name : null;
  let used = false;
  if (second) walkFlow(fn.body, (n) => { if (n.type === 'Identifier' && n.name === second) used = true; return !used; });
  const callbackName = used ? second : null;
  const answers = [];
  if (callbackName) {
    let handedOn = false;
    walkFlow(fn.body, (n, conds) => {
      if (!isCall(n)) return true;
      if (n.callee.type === 'Identifier' && n.callee.name === callbackName) { if (n.arguments.length > 1) answers.push({ node: n.arguments[1], conds }); }
      else if (n.arguments.some((a) => a.type === 'Identifier' && a.name === callbackName)) handedOn = true;
      return true;
    });
    if (handedOn) return { verdict: 'ambiguous', reason: 'unread' };
  } else answers.push(...returnsOf(fn));

  let result = SAFE;
  for (const { node, conds } of answers) {
    const n = unwrap(node);
    if (n.type === 'NullLiteral' || (n.type === 'BooleanLiteral' && !n.value)) continue;
    const base = guardLevel(conds, inner);
    if (n.type === 'BooleanLiteral') { result = worse(result, fromLevel(base, base === NONE ? 'always' : 'pattern')); continue; }
    if (n.type === 'BinaryExpression' || n.type === 'UnaryExpression' || (isCall(n) && !isOrigin(n, inner)) || (n.type === 'Identifier' && !isOrigin(n, inner) && inner.locals.has(n.name))) {
      // a yes/no expression, or a helper that answers with one
      const listed = values(n, inner, conds);
      if (!listed.some((v) => v.kind === 'reflected' || v.kind === 'text')) {
        const level = Math.max(base, classify(n, true, inner));
        result = worse(result, fromLevel(level, level === NONE ? 'always' : 'pattern'));
        continue;
      }
    }
    for (const v of values(n, inner, conds)) {
      const level = guardLevel(v.conds, inner);
      if (v.kind === 'reflected') result = worse(result, fromLevel(level, level === NONE ? 'always' : 'pattern'));
      else if (v.kind === 'text' && (v.text === 'true' || v.text === '*' || v.text === 'null') && !(v.text === '*' && v.conds.length)) result = worse(result, fromLevel(level, v.text === '*' ? 'wildcard' : v.text === 'null' ? 'null' : 'always'));
    }
  }
  if (result.verdict === 'vulnerable' && inner.notes.has('null')) return { ...result, reason: 'null' };
  return result;
}

/** What the `origin` setting of a library lets through: { verdict, reason }. */
function judgeSetting(node, env, kind, depth = 0) {
  const n = unwrap(node);
  if (!n || depth > 5) return { verdict: 'ambiguous', reason: 'unread' };
  if (isFunction(n)) return judgeOriginFunction(n, env, kind);
  if (n.type === 'BooleanLiteral') return n.value ? { verdict: 'vulnerable', reason: 'always' } : SAFE;
  if (n.type === 'StringLiteral') return n.value === '*' || n.value === 'null' ? { verdict: 'vulnerable', reason: n.value === '*' ? 'wildcard' : 'null' } : SAFE;
  if (n.type === 'RegExpLiteral') return fromLevel(regexLevel(n.pattern), 'pattern');
  if (n.type === 'NewExpression' && n.callee.name === 'RegExp') {
    const list = values(n.arguments[0], env);
    return list.length === 1 && list[0].kind === 'text' ? fromLevel(regexLevel(list[0].text), 'pattern') : { verdict: 'ambiguous', reason: 'env' };
  }
  if (n.type === 'ArrayExpression') {
    let result = SAFE;
    for (const e of n.elements) {
      if (!e) continue;
      if (e.type === 'SpreadElement') {
        const list = listOf(e.argument, env);
        if (!list.elements || list.level !== undefined) result = worse(result, { verdict: 'ambiguous', reason: list.level === ENV ? 'env' : 'unread' });
        continue;
      }
      const item = unwrap(e);
      // strings are compared exactly; only "null" and patterns can be too loose
      if (item.type === 'StringLiteral' && item.value === 'null') result = worse(result, { verdict: 'vulnerable', reason: 'null' });
      if (item.type === 'RegExpLiteral' || item.type === 'Identifier' || item.type === 'NewExpression') {
        const inner = judgeSetting(item, env, kind, depth + 1);
        if (inner.reason !== 'wildcard') result = worse(result, inner);
      }
    }
    return result;
  }
  if (n.type === 'ConditionalExpression' || n.type === 'LogicalExpression') {
    if (n.type === 'ConditionalExpression') {
      let result = SAFE;
      for (const [branch, truth] of [[n.consequent, true], [n.alternate, false]]) {
        if (classify(n.test, truth, env) !== EXACT) result = worse(result, judgeSetting(branch, env, kind, depth + 1));
      }
      return result;
    }
    const left = judgeSetting(n.left, env, kind, depth + 1);
    const right = judgeSetting(n.right, env, kind, depth + 1);
    const best = worse(left, right);
    // a risky fallback after an environment variable: what is sent depends on how the server is set up
    return best.verdict === 'vulnerable' ? { verdict: 'ambiguous', reason: 'env' } : best;
  }
  if (isMember(n) && chainNames(n)[1] === 'env') return SAFE;
  if (n.type === 'TemplateLiteral') return SAFE;
  if (n.type === 'Identifier') {
    if (n.name === 'undefined') return SAFE;
    const local = localValue(env, n.name);
    if (local) return judgeSetting(local, env, kind, depth + 1);
    const found = lookup(env.project, env.module, n.name);
    if (!found?.node || found.property) return { verdict: 'ambiguous', reason: 'unread' };
    return judgeSetting(found.node, envFor(env.project, found.module, found.module.program), kind, depth + 1);
  }
  let fromEnv = false;
  walkFlow(n, (x) => { if (isMember(x) && chainNames(x)[1] === 'env') fromEnv = true; return !fromEnv; });
  return { verdict: 'ambiguous', reason: fromEnv ? 'env' : 'unread' };
}

/** A whole library configuration: { verdict, reason, subject-worthy }. */
function judgeLibrary(call, env) {
  const { kind, options } = call;
  const opts = options ? optionsOf(options, env) : { props: new Map(), partial: false };
  if (!opts) return unwrap(options).name === 'undefined' ? SAFE : { verdict: 'ambiguous', reason: 'unread' };
  const creds = opts.props.get('credentials');
  let on = kind === 'elysia' ? 'on' : 'off';
  if (creds) {
    const n = unwrap(creds.node);
    if (n.type === 'BooleanLiteral') on = n.value ? 'on' : 'off';
    else if (classify(n, true, creds.env) === EXACT) on = 'off'; // only in development
    else if (classify(n, false, creds.env) === EXACT) on = 'on';
    else on = 'maybe';
  } else if (opts.partial) on = 'maybe';
  const origin = opts.props.get('origin');
  if (on === 'off') {
    // open to every website, without cookies: worth a note where the API takes login tokens
    const value = unwrap(origin?.node);
    const open = origin ? value?.type === 'StringLiteral' && value.value === '*' : !opts.partial && kind !== 'socket';
    return { ...SAFE, open };
  }
  let result;
  if (origin) result = judgeSetting(origin.node, origin.env, kind);
  else if (opts.partial) result = { verdict: 'ambiguous', reason: 'unread' };
  else result = { verdict: 'vulnerable', reason: kind === 'elysia' ? 'always' : 'wildcard' };
  if (result.verdict === 'safe') return result;
  return on === 'maybe' ? { verdict: 'ambiguous', reason: 'env' } : result;
}

// ---- units: one top-level statement is one configuration site ----

function unitName(statement, file) {
  const d = statement.type === 'ExportNamedDeclaration' || statement.type === 'ExportDefaultDeclaration' ? statement.declaration : statement;
  if (d?.id?.name) return d.id.name;
  if (d?.type === 'VariableDeclaration') return d.declarations.map((v) => v.id.name).find(Boolean) ?? 'setup';
  if (statement.type === 'ExportDefaultDeclaration') return MIDDLEWARE.test(file) ? 'middleware' : 'default';
  const e = d?.type === 'ExpressionStatement' ? unwrap(d.expression) : d;
  if (isCall(e)) {
    const label = e.arguments[0]?.type === 'StringLiteral' ? ` ${e.arguments[0].value}` : '';
    return `${chainNames(e.callee).join('.') || 'call'}${label}`;
  }
  if (e?.type === 'AssignmentExpression') return chainNames(e.left).join('.') || 'setup';
  return 'setup';
}

/** The units of one file: [{ file, name, statement, origins, creds, libs, refs, readsToken, line }]. */
function unitsOf(project, module) {
  const units = [];
  const used = new Map();
  for (const statement of module.program.body) {
    if (statement.type === 'ImportDeclaration' || /^TS/.test(statement.type)) continue;
    const base = shown(unitName(statement, module.file)).slice(0, 80);
    const count = (used.get(base) ?? 0) + 1;
    used.set(base, count);
    const unit = { file: module.file, module, name: count > 1 ? `${base} (${count})` : base, statement, origins: [], creds: [], libs: [], refs: new Set(), requires: new Set(), readsToken: false, line: lineOf(statement) ?? 1, ...mountOf(statement) };
    let env = null;
    const constant = (x) => {
      env ??= envFor(project, module, statement);
      return constantText(x, env);
    };
    walkFlow(statement, (n, conds, ancestors) => {
      const write = headerWrite(n, ancestors, HEADERS, constant);
      if (write) {
        env ??= envFor(project, module, statement);
        (write.name === ORIGIN ? unit.origins : unit.creds).push({ ...write, conds, env, owner: ownerOf(n, ancestors, module) });
      }
      if (isCall(n) && n.callee.name === 'require' && n.arguments[0]?.type === 'StringLiteral') unit.requires.add(n.arguments[0].value);
      const lib = libraryCall(n, module);
      if (lib) { env ??= envFor(project, module, statement); unit.libs.push({ ...lib, env, conds, line: lineOf(n) ?? 1 }); }
      if (n.type === 'Identifier') unit.refs.add(n.name);
      const names = isCall(n) ? chainNames(n.callee) : isMember(n) ? chainNames(n) : [];
      if ((names.at(-1) === 'authorization' && names.at(-2) === 'headers') || (/^(?:get|header)$/.test(names.at(-1) ?? '') && /^authorization$/i.test(n.arguments?.[0]?.value ?? ''))) unit.readsToken = true;
      return true;
    });
    units.push(unit);
  }
  return units;
}

/** For `app.use(...)` and `app.get(...)`: what it is set up on, and whether it runs for every request. */
function mountOf(statement) {
  const call = statement.type === 'ExpressionStatement' ? unwrap(statement.expression) : null;
  if (!isCall(call) || !isMember(call.callee) || !/^(?:use|all|get|post|put|patch|delete|options)$/.test(propName(call.callee) ?? '')) return {};
  const receiver = chainNames(call.callee.object)[0];
  const global = propName(call.callee) === 'use' && call.arguments.length > 0 && !call.arguments.some((a) => a.type === 'StringLiteral' || a.type === 'ArrayExpression' || a.type === 'RegExpLiteral');
  return { receiver, global };
}

/** The nearest function around a node that has a name, so that the places calling it can be found. */
function ownerOf(node, ancestors, module) {
  const chain = [...ancestors, node];
  for (let i = chain.length - 1; i >= 0; i--) {
    const fn = chain[i];
    if (!isFunction(fn)) continue;
    const parent = chain[i - 1];
    const name = fn.id?.name ?? (parent?.type === 'VariableDeclarator' ? parent.id?.name : null);
    if (name) return { fn, name, module };
  }
  return null;
}

/** True when two sets of conditions can both hold: neither asks for the opposite of the other. */
const compatible = (a, b) => !a.some((x) => b.some((y) => x.test === y.test && x.truth !== y.truth));

// ---- where a helper is called from ----

const paramIndex = (fn, node) => (node?.type === 'Identifier' ? fn.params.findIndex((p) => (p.type === 'AssignmentPattern' ? p.left : p).name === node.name) : -1);

/**
 * Every call of a named project function, and whether it is also handed around without being called (then not every caller is known).
 */
function callersOf(project, files, owner) {
  const { fn, name, module: home } = owner;
  const calls = [];
  let referenced = false;
  const base = home.file.slice(home.file.lastIndexOf('/') + 1).replace(/\.[^.]+$/, '');
  for (const file of files) {
    const text = project.text(file);
    if (text === null || !(text.includes(name) || text.includes(base))) continue;
    const module = project.load(file);
    if (!module) continue;
    const points = (local) => {
      const found = lookup(project, module, local);
      return !!found?.node && !found.property && heldFunction(found.node) === fn;
    };
    const locals = new Set([...module.imports.keys()].filter(points));
    if (module.file === home.file) locals.add(name);
    walkFlow(module.program, (n, conds, ancestors) => {
      if (n.type === 'ImportDeclaration' || n.type === 'ExportNamedDeclaration' && !n.declaration) return false;
      if (isCall(n)) {
        const callee = unwrap(n.callee);
        const viaNamespace = isMember(callee) && propName(callee) === name && callee.object.type === 'Identifier' && lookup(project, module, callee.object.name)?.namespace?.file === home.file;
        if ((callee.type === 'Identifier' && locals.has(callee.name)) || viaNamespace) calls.push({ module, statement: ancestors[1] ?? n, conds, args: n.arguments });
        return true;
      }
      if (n.type !== 'Identifier' || !locals.has(n.name)) return true;
      const parent = ancestors.at(-1);
      if (isCall(parent) && parent.callee === n) return true;
      if (parent?.type === 'VariableDeclarator' && parent.id === n || isFunction(parent) && parent.id === n) return true;
      if (parent?.type === 'ExportDefaultDeclaration' || isMember(parent) && parent.property === n && !parent.computed) return true;
      if (parent?.type === 'ObjectProperty' && ancestors.some((a) => a.type === 'AssignmentExpression' && chainNames(a.left)[0] === 'module')) return true;
      if (parent?.type === 'ObjectProperty' && parent.key === n && !parent.computed && parent.value !== n) return true;
      if (parent?.type === 'AssignmentExpression' && chainNames(parent.left)[0] === 'module') return true;
      referenced = true;
      return true;
    });
  }
  return { calls, referenced };
}

/** How well the places that call a helper check the origin before they do: { low, high, calls } over all of them. */
function judgeCallers(ctx, owner, index, internal, depth = 0) {
  const { calls, referenced } = ctx.callers(owner);
  let low = EXACT;
  let high = NONE;
  for (const call of calls) {
    const env = envFor(ctx.project, call.module, call.statement);
    let level = guardLevel(call.conds, env);
    if (index >= 0) {
      const arg = call.args[index];
      if (!arg) continue;
      if (!isOrigin(arg, env)) {
        const list = values(arg, env, call.conds);
        const outer = depth < 2 ? ownerOf(call.args[index], pathTo(call.statement, arg), call.module) : null;
        const passed = outer ? paramIndex(outer.fn, unwrap(arg)) : -1;
        if (list.some((v) => v.kind === 'reflected')) level = Math.min(...list.filter((v) => v.kind === 'reflected').map((v) => guardLevel(v.conds, env)));
        else if (passed >= 0) level = Math.max(level, judgeCallers(ctx, outer, passed, NONE, depth + 1).low);
        else if (list.some((v) => v.kind === 'text' && (v.text === '*' || v.text === 'null'))) level = NONE;
        else if (list.length && list.every((v) => v.kind === 'text' || v.kind === 'env')) level = EXACT;
        else level = Math.max(level, UNKNOWN);
      }
    }
    low = Math.min(low, Math.max(internal, level));
    high = Math.max(high, level);
  }
  return { low, high, calls, referenced };
}

/** The nodes above `target` inside `root`. */
function pathTo(root, target) {
  let found = [];
  walkFlow(root, (n, conds, ancestors) => { if (n === target) found = [...ancestors]; return !found.length; });
  return found;
}

// ---- finding text ----

const WHY = {
  reflected: 'sends back whatever website the request says it came from (the Origin header), without checking it against a list',
  always: 'is set to accept every website',
  null: 'allows the origin "null", which any page can produce, for example from a sandboxed frame',
  pattern: 'checks the website with a test that an attacker\'s own address can pass (a match on part of the name, a pattern that is not anchored at both ends, or a domain where anyone can register a name)',
  partly: 'sends back the website the request names, and at least one way to reach it does not check that name first',
};
const DOUBT = {
  env: 'The allowed websites come from an environment variable VSG cannot read, so it cannot tell which sites get in.',
  unread: 'The allowed websites are decided by code VSG cannot read.',
  split: 'The origin is echoed back in one file and credentials are switched on in another, and VSG cannot tell whether both apply to the same response.',
  token: 'Any website may call this and read the answer, and the project reads an Authorization header. This is not the cookie attack: another website cannot use your visitors\' cookies this way. A login token that was stolen or pasted into that website would work from it. This is for your information.',
  callers: 'This helper sends back the origin it is given, and VSG found no call of it that it could follow, so it cannot tell whether the origin was checked first.',
};
const IMPACT = 'Any website a signed-in person visits can call your API as that person and read the answer, including their private data.';
const VERIFY = 'Send a request with the header Origin set to https://attacker.example and check the response: it must not name that address in Access-Control-Allow-Origin together with Access-Control-Allow-Credentials true. Then run VSG again.';
const fixText = (file) => `In ${shown(file)}, compare the Origin with a fixed list of your own addresses, exactly, for example const allowed = ['https://app.example.com']; and only when allowed.includes(origin) send that origin back with credentials. Otherwise send no Access-Control-Allow-Origin header. If no other website needs to sign in to your API, remove Access-Control-Allow-Credentials.`;

const vulnerable = (file, subject, line, reason) => ({
  category: 'code', severity: 'high', confidence: 'high', cwe: ['CWE-942'], ruleId: RULE, tool: 'vsg', subject, key: `${RULE}:${subject}`, location: { file, line },
  title: `${shown(file)} lets other websites use your visitors' logins to call your API.`,
  description: `The cross-origin setting (CORS, the rules for which other websites may call your API) ${WHY[reason]}, and it also allows credentials (the visitor's cookies).`,
  impact: IMPACT, fix: fixText(file), verify: VERIFY, evidence: `${shown(file)}:${line} allows credentials with an open origin`,
});

const broken = (file, subject, line) => ({
  category: 'code', severity: 'medium', confidence: 'high', cwe: ['CWE-942'], ruleId: BROKEN, tool: 'vsg', subject, key: `${BROKEN}:${subject}`, location: { file, line },
  title: `${shown(file)} has a cross-origin setting that browsers refuse, so signed-in requests from other sites will fail.`,
  description: 'The setting (CORS, the rules for which other websites may call your API) allows "*" (every website) together with credentials (the visitor\'s cookies). Browsers refuse that pair, so such a request fails in every browser.',
  impact: 'Your own front end on another address cannot call this API while signed in. The common "fix", sending back whatever origin the caller names, is the dangerous one: it lets any website read your visitors\' data.',
  fix: `Do not echo the caller's origin. ${fixText(file)}`,
  verify: VERIFY, evidence: `${shown(file)}:${line} allows "*" with credentials`,
});
const problem = (file, subject, line, reason) => (reason === 'wildcard' ? broken(file, subject, line) : vulnerable(file, subject, line, reason));

const unsure = (file, subject, line, reason) => ({
  category: 'code', severity: 'medium', confidence: 'low', unverified: true, cwe: ['CWE-942'], ruleId: UNVERIFIED, tool: 'vsg', subject, key: `${UNVERIFIED}:${subject}`, location: { file, line },
  title: reason === 'token' ? `Could not verify: whether every website should be able to call the API set up in ${shown(file)}.` : `Could not verify: ${shown(file)} may let other websites call your API as your visitors.`,
  description: DOUBT[reason],
  impact: reason === 'token' ? 'Someone who gets hold of a user\'s token can use it from their own website.' : IMPACT,
  fix: reason === 'token' ? `If only your own site should call it, replace "*" in ${shown(file)} with your site's address. If it is meant to be public, nothing needs to change.` : fixText(file),
  verify: VERIFY, evidence: `${shown(file)}:${line} cross-origin setting`,
});

export async function run(ctx) {
  const project = projectFor(ctx);
  const findings = [];
  const subjects = new Map();
  const bad = new Set();
  const ranks = new Map();
  const report = (subject, file, state, finding = null) => {
    const rank = state === 'vulnerable' ? (finding.severity === 'high' ? 3 : 2) : state === 'unverified' ? 1 : 0;
    if (ranks.has(subject) && ranks.get(subject) >= rank) return;
    ranks.set(subject, rank);
    subjects.set(subject, { id: subject, file, state });
    const at = findings.findIndex((f) => f.subject === subject);
    if (at >= 0) findings.splice(at, 1);
    if (finding) findings.push(finding);
  };

  // ---- code ----
  const units = [];
  const byFile = new Map();
  const loadUnits = (file) => {
    if (!byFile.has(file)) {
      const module = project.load(file);
      byFile.set(file, module ? unitsOf(project, module) : []);
    }
    return byFile.get(file);
  };
  for (const file of projectFiles(ctx)) {
    if (!CODE_FILE.test(file) || leftOut(file) || /(?:^|\/)next\.config\./.test(file)) continue;
    const text = project.text(file);
    if (text === null) { bad.add(file); continue; }
    if (!PREFILTER.test(text)) continue;
    if (!project.load(file)) { bad.add(file); continue; }
    units.push(...loadUnits(file));
  }

  const codeFiles = projectFiles(ctx).filter((f) => CODE_FILE.test(f) && !leftOut(f));
  const callerCache = new Map();
  const context = {
    project,
    callers: (owner) => {
      if (!callerCache.has(owner.fn)) callerCache.set(owner.fn, callersOf(project, codeFiles, owner));
      return callerCache.get(owner.fn);
    },
  };
  let token = null;
  const readsTokens = () => (token ??= codeFiles.some((f) => /authorization/i.test(project.text(f) ?? '') && loadUnits(f).some((u) => u.readsToken)));
  /** "*" without cookies on an API that reads login tokens: for information, never blocking. */
  const openToTokens = (subject, file, line) => report(subject, file, 'unverified', unsure(file, subject, line, 'token'));

  /** The unit with everything it refers to: this file's other top-level names and names imported from the project. */
  const closure = (unit, depth = 0, seen = new Set()) => {
    const out = [unit];
    seen.add(unit.statement);
    if (depth >= 2) return out;
    for (const name of unit.refs) {
      const binding = unit.module.bindings.get(name);
      const found = binding ? { node: binding.node, module: unit.module } : unit.module.imports.has(name) ? lookup(project, unit.module, name) : null;
      if (!found?.node) continue;
      const other = loadUnits(found.module.file).find((u) => u.statement.start <= found.node.start && u.statement.end >= found.node.end);
      if (other && !seen.has(other.statement)) out.push(...closure(other, depth + 1, seen));
    }
    // app.use(require('./cors-headers'))
    for (const source of unit.requires) {
      const hit = project.imported(unit.file, source, 'default');
      const node = hit.type === 'binding' ? hit.binding.node : null;
      const other = node ? loadUnits(hit.module.file).find((u) => u.statement.start <= node.start && u.statement.end >= node.end) : null;
      if (other && !seen.has(other.statement)) out.push(...closure(other, depth + 1, seen));
    }
    return out;
  };

  const reported = new Set(); // origin writes already given to a unit
  const reflecting = []; // unguarded echo with no credentials in sight
  const lonelyCreds = []; // credentials on with no origin in sight
  const complete = units.filter((u) => u.origins.length || u.creds.length || u.libs.length || u.refs.size || u.requires.size).map((unit) => {
    const all = closure(unit);
    const own = unit.origins;
    const origins = own.length ? own.map((site) => ({ site, unit })) : all.slice(1).flatMap((u) => u.origins.map((site) => ({ site, unit: u })));
    return { unit, all, origins, creds: all.flatMap((u) => u.creds) };
  });
  // the smallest unit that is complete on its own is the site; bigger ones that only reuse it are not
  complete.sort((a, b) => a.all.length - b.all.length || (a.unit.file < b.unit.file ? -1 : a.unit.file > b.unit.file ? 1 : a.unit.statement.start - b.unit.statement.start));

  for (const { unit, all, origins, creds } of complete) {
    const subject = `cors:${unit.file}#${unit.name}`;
    for (const lib of unit.libs) {
      // set up only on a development branch (if (process.env.NODE_ENV === 'development') app.use(cors(...)))
      const devOnly = lib.conds.some((c) => classify(c.test, c.truth, { ...lib.env, originNames: new Set() }) === EXACT);
      const result = devOnly ? SAFE : judgeLibrary(lib, lib.env);
      if (result.verdict === 'safe' && result.open && readsTokens()) openToTokens(subject, unit.file, lib.line);
      else if (result.verdict === 'safe') report(subject, unit.file, 'safe');
      else if (result.verdict === 'vulnerable') report(subject, unit.file, 'vulnerable', problem(unit.file, subject, lib.line, result.reason));
      else report(subject, unit.file, 'unverified', unsure(unit.file, subject, lib.line, result.reason));
    }
    if (!unit.origins.length && !unit.creds.length) continue;
    // two app.use calls (or a route and an app.use) on the same app write to the same response
    const siblings = !unit.receiver ? [] : complete.filter((other) => other.unit !== unit && other.unit.file === unit.file && other.unit.receiver === unit.receiver
      && (other.unit.global || unit.global) && other.creds.length);
    const stateOf = (list, site) => {
      const states = list.filter((c) => compatible(c.conds, site.conds)).map(judgeCreds);
      return states.includes('on') ? 'on' : states.includes('maybe') ? 'maybe' : 'off';
    };
    let result = SAFE;
    let line = null;
    let wildcard = null;
    let under = unit;
    let settled = false;
    const calledSafe = [];
    for (const { site, unit: home } of origins) {
      // already reported where the helper is: a caller is not called safe for it
      if (reported.has(site.value)) { settled = true; continue; }
      const judged = judgeOrigin(site, context);
      const at = home === unit ? site.line : unit.line;
      if (judged.wildcard) wildcard ??= { site, at };
      let on = stateOf(creds, site);
      let paired = null;
      for (const sibling of siblings) {
        const other = stateOf(sibling.creds, site);
        if (on !== 'on' && other !== 'off') { on = other; paired = sibling.unit; }
      }
      if (on === 'off') {
        if (judged.reflected) reflecting.push({ subject, unit, line: at, site });
        continue;
      }
      if (judged.verdict === 'safe') { calledSafe.push(...judged.callerCalls); continue; }
      reported.add(site.value);
      const found = on === 'maybe' && judged.verdict === 'vulnerable' ? { verdict: 'ambiguous', reason: 'env' } : judged;
      if (worse(result, found) === found) {
        result = found;
        line = at;
        // told apart from an earlier run by the first of the two, so that splitting one handler in two repairs nothing
        under = paired && paired.statement.start < unit.statement.start ? paired : unit;
      }
    }
    const told = `cors:${under.file}#${under.name}`;
    if (result.verdict === 'vulnerable') report(told, unit.file, 'vulnerable', problem(unit.file, told, line, result.reason));
    else if (result.verdict === 'ambiguous') report(told, unit.file, 'unverified', unsure(unit.file, told, line, result.reason));
    else if (!settled && wildcard && !creds.some((c) => judgeCreds(c) !== 'off') && all.some((u) => u.readsToken) && !reported.has(wildcard.site.value)) {
      reported.add(wildcard.site.value);
      openToTokens(subject, unit.file, wildcard.at);
    } else if (!settled) {
      report(subject, unit.file, 'safe');
      for (const call of calledSafe) {
        const caller = loadUnits(call.module.file).find((u) => u.statement === call.statement);
        if (caller) report(`cors:${caller.file}#${caller.name}`, caller.file, 'safe');
      }
    }
    if (creds.some((c) => judgeCreds(c) === 'on') && !origins.length) lonelyCreds.push({ unit, subject });
  }

  // ---- configuration files ----
  const { rules, unread } = headerRules(ctx);
  for (const file of unread) bad.add(file);
  const grouped = new Map();
  for (const rule of rules) {
    // a list of headers built by code VSG cannot work out, in a file that speaks of this header
    if (rule.unread && /access-control-allow-credentials/i.test(project.text(rule.file) ?? '')) {
      const key = `cors:${rule.file}#${rule.source ?? 'headers'}`;
      report(key, rule.file, 'unverified', unsure(rule.file, key, rule.line, 'unread'));
    }
    const headers = rule.headers.filter((h) => HEADERS.has(h.name));
    if (!headers.length || rule.source === null) continue;
    const key = `cors:${rule.file}#${rule.source}`;
    if (!grouped.has(key)) grouped.set(key, { file: rule.file, key, headers: [], has: [] });
    grouped.get(key).headers.push(...headers);
    grouped.get(key).has.push(...rule.has);
  }
  for (const { file, key, headers, has } of grouped.values()) {
    const creds = headers.some((h) => h.name === CREDS && h.values.some((v) => String(v.text).toLowerCase() === 'true'));
    const origins = headers.filter((h) => h.name === ORIGIN);
    if (creds && !origins.length) lonelyCreds.push({ unit: { file }, subject: key });
    let result = SAFE;
    let line = headers[0].line;
    for (const header of creds ? origins : []) {
      for (const v of header.values) {
        let found = SAFE;
        const capture = /:(\w+)/.exec(v.text ?? '');
        const condition = has.find((h) => h.type === 'header' && /^origin$/i.test(h.key ?? ''));
        if (v.text === '*' || v.text === 'null') found = { verdict: 'vulnerable', reason: v.text === '*' ? 'wildcard' : 'null' };
        else if (capture && condition && /^:\w+$|:\/\/:\w+/.test(v.text)) {
          const pattern = String(condition.value ?? '.*').replace(/\(\?<\w+>/g, '(?:');
          found = fromLevel(regexLevel(`^(?:${pattern})$`), pattern === '(?:.*)' || pattern === '.*' ? 'reflected' : 'pattern');
        }
        if (worse(result, found) === found && found !== SAFE) { result = found; line = header.line; }
      }
    }
    if (result.verdict === 'vulnerable') report(key, file, 'vulnerable', problem(file, key, line, result.reason));
    else if (result.verdict === 'ambiguous') report(key, file, 'unverified', unsure(file, key, line, result.reason));
    else if (!creds && origins.some((h) => h.values.some((v) => v.text === '*')) && readsTokens()) openToTokens(key, file, line);
    else report(key, file, 'safe');
  }

  // ---- echo in one file, credentials in another ----
  const applyTogether = (creds, echo) => creds.file !== echo.file && (creds.global || MIDDLEWARE.test(creds.file) || MIDDLEWARE.test(echo.file) || !CODE_FILE.test(creds.file) || /next\.config\./.test(creds.file));
  for (const echo of reflecting) {
    if (lonelyCreds.some((c) => applyTogether(c.unit, echo.unit))) report(echo.subject, echo.unit.file, 'unverified', unsure(echo.unit.file, echo.subject, echo.line, 'split'));
  }

  for (const file of project.unparsed) bad.add(file);
  for (const file of project.unread) bad.add(file);
  const problems = [...bad].sort();
  const tests = testNote(ctx, project);
  return {
    status: 'ran', degraded: problems.length > 0, reason: problems.length ? `degraded: could not read or parse ${problems.map(shown).join(', ')}${tests ? `. ${tests}` : ''}` : tests,
    findings, subjects: [...subjects.values()].sort((a, b) => (a.id < b.id ? -1 : 1)), evidence: {},
  };
}

export default { id, title, modes, requiredIn, applies, run };
