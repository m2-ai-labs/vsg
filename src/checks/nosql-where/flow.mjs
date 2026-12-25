// Follows request values through one function (and into project helpers, two deep) to the database calls that use them.
// Reads syntax trees only. Nothing from the scanned project is imported or run.
import { dottedName, isFunction, lineOf, unwrap, walk } from '../_lib/js-ast.mjs';
import { keyName } from '../_lib/resolve.mjs';
import { functionName } from './common.mjs';
import { setsTrue } from './settings.mjs';

const MAX_DEPTH = 2;

// ---- values ----
// clean: a constant or a number; unknown: cannot be traced, no request value seen; str: request text, always a string;
// vstr: checked by a schema VSG cannot read; san: passed through mongo-sanitize; any: one request field, possibly an object;
// req: a whole request object (the caller picks its keys); maybe: from the request through code VSG cannot read.
const V = (t, extra) => ({ t, ...extra });
const CLEAN = V('clean');
const UNKNOWN = V('unknown');
const STR = V('str');
const VSTR = V('vstr');
const MAYBE = V('maybe');
const RANK = { clean: 0, unknown: 1, fn: 1, db: 1, schema: 1, vstr: 2, san: 2, params: 2, flag: 0, str: 3, url: 3, sp: 3, formdata: 3, maybe: 5, valid: 4, arr: 6, obj: 7, any: 8, req: 9 };
const TAINTED = new Set(['str', 'vstr', 'san', 'params', 'url', 'sp', 'formdata', 'maybe', 'valid', 'any', 'req', 'reqobj', 'ctx']);

export function isTainted(v, seen = new Set()) {
  if (!v || seen.has(v)) return false;
  seen.add(v);
  if (v.t === 'obj') return v.props.some((p) => isTainted(p.value, seen)) || v.spreads.some((s) => isTainted(s.value, seen));
  if (v.t === 'arr') return v.items.some((i) => isTainted(i, seen));
  return TAINTED.has(v.t);
}

const join = (a, b) => (!a ? b : !b ? a : (RANK[b.t] ?? 0) > (RANK[a.t] ?? 0) ? b : a);
const cap = (v, why) => (isTainted(v) ? { ...v, capped: v.capped ?? why } : v);
// outside: built by parsing text, so a middleware that cleans req.body never saw it. parsedQuery: a field of a parsed query string.
const keep = (from, to) => {
  const out = { ...to };
  for (const k of ['capped', 'outside', 'parsedQuery']) if (from?.[k]) out[k] = from[k];
  return out;
};

/** The result of building text out of values. */
function textOf(values) {
  const all = values.map((v) => (v.t === 'obj' || v.t === 'arr' ? (isTainted(v) ? STR : CLEAN) : v));
  const hit = all.find((v) => ['str', 'san', 'any', 'req', 'params', 'url', 'sp', 'formdata', 'reqobj'].includes(v.t));
  if (hit) return keep(all.find((v) => v.capped), STR);
  if (all.some((v) => ['maybe', 'vstr', 'valid'].includes(v.t))) return MAYBE;
  return all.some((v) => ['unknown', 'db', 'fn'].includes(v.t)) ? UNKNOWN : CLEAN;
}

// ---- scopes ----

class Scope {
  constructor(parent = null) { this.parent = parent; this.vars = new Map(); this.narrowed = new Map(); }
  owner(name) { for (let s = this; s; s = s.parent) if (s.vars.has(name)) return s; return null; }
  get(name) { return this.owner(name)?.vars.get(name); }
  declare(name, value) { this.vars.set(name, value); this.forget(name); }
  set(name, value) { (this.owner(name) ?? this).vars.set(name, value); this.forget(name); }
  forget(name) {
    for (let s = this; s; s = s.parent) for (const key of [...s.narrowed.keys()]) if (key === name || key.startsWith(`${name}.`)) s.narrowed.delete(key);
  }
  narrow(path, value) { this.narrowed.set(path, value); }
  narrowedAt(path) { for (let s = this; s; s = s.parent) if (s.narrowed.has(path)) return s.narrowed.get(path); return null; }
}

/** `a.b.c` for a plain member chain, else null. */
function pathOf(node) {
  const n = unwrap(node);
  if (!n) return null;
  if (n.type === 'Identifier') return n.name;
  if (n.type === 'MemberExpression' || n.type === 'OptionalMemberExpression') {
    if (n.computed && n.property.type !== 'StringLiteral') return null;
    const object = pathOf(n.object);
    return object ? `${object}.${n.property.value ?? n.property.name}` : null;
  }
  return null;
}

const isCall = (n) => n?.type === 'CallExpression' || n?.type === 'OptionalCallExpression';
const isMember = (n) => n?.type === 'MemberExpression' || n?.type === 'OptionalMemberExpression';
const propOf = (n) => (n.property.type === 'StringLiteral' ? n.property.value : n.computed ? null : n.property.name ?? null);

/** True when a statement leaves the function somewhere inside it, though maybe not on every path. */
function mayTerminate(node) {
  let found = false;
  walk(node, (n) => { if (n.type === 'ReturnStatement' || n.type === 'ThrowStatement') found = true; return !found && !isFunction(n); });
  return found;
}

/** True when a statement always leaves the function (or the request). */
function terminates(node) {
  if (!node) return false;
  if (node.type === 'ReturnStatement' || node.type === 'ThrowStatement' || node.type === 'ContinueStatement' || node.type === 'BreakStatement') return true;
  if (node.type === 'BlockStatement') return node.body.some(terminates);
  if (node.type === 'IfStatement') return terminates(node.consequent) && terminates(node.alternate);
  if (node.type === 'ExpressionStatement') return ['redirect', 'notFound', 'permanentRedirect', 'process.exit'].includes(dottedName(unwrap(node.expression)?.callee) ?? '');
  return false;
}

// ---- query shapes ----

export const DB_METHODS = new Set(['find', 'findOne', 'findOneAndUpdate', 'findOneAndDelete', 'findOneAndReplace', 'findOneAndRemove', 'updateOne',
  'updateMany', 'deleteOne', 'deleteMany', 'replaceOne', 'countDocuments', 'exists']);
const PRISMA_METHODS = new Set(['findMany', 'findFirst', 'findFirstOrThrow', 'findUnique', 'findUniqueOrThrow', 'update', 'updateMany', 'delete', 'deleteMany', 'count', 'aggregate', 'groupBy', 'upsert']);
const CREDENTIALS = new Set(['password', 'token', 'email', 'username', 'apikey', 'resettoken', 'code', 'otp']);
const isCredential = (key) => CREDENTIALS.has(String(key).split('.').pop().replace(/[_-]/g, '').toLowerCase());
const STRING_METHODS = new Set(['toLowerCase', 'toUpperCase', 'toLocaleLowerCase', 'toLocaleUpperCase', 'trim', 'trimStart', 'trimEnd', 'replace', 'replaceAll',
  'slice', 'substring', 'substr', 'normalize', 'padStart', 'padEnd', 'toString', 'concat', 'join', 'split', 'at', 'charAt']);
const ITERATORS = new Set(['map', 'forEach', 'filter', 'some', 'every', 'flatMap', 'find', 'findIndex', 'reduce', 'then']);
// Methods that put their arguments into the object they are called on.
const STORES = new Set(['set', 'push', 'unshift', 'add', 'append', 'setItem']);
// Prisma's own names: a call by one of these with a request object is worth a note even when VSG cannot follow the client.
const PRISMA_ONLY = /^(?:findMany|findFirst|findUnique|findFirstOrThrow|findUniqueOrThrow|deleteMany|updateMany|groupBy)$/;
const SESSION_CALL = /auth|session|verify|currentuser|getuser|gettoken|getserver|decrypt/i;
const SCHEMA_LIB = /^(?:zod|zod\/.*|yup|joi|@hapi\/joi|valibot|superstruct|@sinclair\/typebox|arktype)$/;
const NOT_A_SCHEMA = new Set(['JSON', 'qs', 'querystring', 'url', 'URL', 'path', 'Date', 'superjson', 'yaml', 'YAML', 'csv', 'papa', 'Papa', 'ms', 'cookie', 'semver', 'mongoose']);
const PARSE_METHODS = new Set(['parse', 'safeParse', 'parseAsync', 'safeParseAsync', 'validate', 'validateSync', 'validateAsync', 'cast']);

// ---- schema fields ----

const PRIMITIVE_CLEAN = new Set(['number', 'boolean', 'bool', 'date', 'enum', 'nativeEnum', 'literal', 'int', 'uuid', 'bigint', 'picklist', 'isodate', 'cuid']);
const PRIMITIVE_TEXT = new Set(['string', 'email', 'url']);
const OPEN_TYPES = new Set(['any', 'unknown', 'object', 'record', 'custom', 'mixed', 'looseObject', 'strictObject', 'map', 'instanceof', 'lazy']);

/** Names along a schema builder chain: z.string().min(3) -> ['string', 'min']. */
function chainNames(node) {
  const names = [];
  let n = unwrap(node);
  while (n) {
    if (isCall(n)) n = unwrap(n.callee);
    else if (isMember(n)) { names.unshift(propOf(n)); n = unwrap(n.object); }
    else { if (n.type === 'Identifier') names.unshift(n.name); break; }
  }
  return names;
}

function fieldKind(node) {
  const names = chainNames(node);
  if (names.includes('coerce')) return names.includes('string') ? STR : CLEAN;
  if (names.some((n) => OPEN_TYPES.has(n))) return V('any');
  if (names.some((n) => PRIMITIVE_CLEAN.has(n))) return CLEAN;
  if (names.some((n) => PRIMITIVE_TEXT.has(n))) return STR;
  return VSTR;
}

/** { fields: Map | null, open } for a schema expression, null fields when it cannot be read. */
function schemaShape(node, lookup, depth = 0) {
  let n = unwrap(node);
  if (!n || depth > 4) return { fields: null, open: false };
  if (n.type === 'Identifier') {
    const found = lookup(n.name);
    return found ? schemaShape(found.node, found.lookup, depth + 1) : { fields: null, open: false };
  }
  const names = chainNames(n);
  // z.record(...) or z.any() as the whole schema lets every key through.
  if (!names.includes('object') && names.some((x) => ['record', 'any', 'unknown', 'custom', 'mixed'].includes(x))) return { fields: null, open: true };
  let open = false;
  let object = null;
  while (n && isCall(n)) {
    const callee = unwrap(n.callee);
    const name = isMember(callee) ? propOf(callee) : callee.name;
    if (name === 'passthrough' || name === 'loose' || name === 'looseObject' || name === 'unknown') open = true;
    if (['object', 'shape', 'keys', 'strictObject', 'looseObject', 'extend'].includes(name) && n.arguments[0]?.type === 'ObjectExpression') { object = n.arguments[0]; break; }
    if (isMember(callee) && callee.object.type === 'Identifier') {
      const found = lookup(callee.object.name);
      if (found) { const inner = schemaShape(found.node, found.lookup, depth + 1); return { fields: inner.fields, open: open || inner.open }; }
    }
    n = isMember(callee) ? unwrap(callee.object) : null;
  }
  if (!object) return { fields: null, open };
  const fields = new Map();
  for (const p of object.properties) if (p.type === 'ObjectProperty') fields.set(String(keyName(p.key)), fieldKind(p.value));
  return { fields, open };
}

// ---- the analyzer ----

/**
 * project: the shared module resolver. env: { mongo, prisma, expressStrings(file), filterState(file), queriesBehind(file) }.
 * Returns { analyzeFile(file), records } where records is Map<node, record> of every database call and $where looked at.
 */
export function createFlow(project, env) {
  const records = new Map();
  const running = new Set();
  // Marks are kept here, never on the syntax tree: the tree is shared with other checks.
  const visited = new WeakSet();
  const consumed = new WeakSet();
  const fileInfo = new Map();
  const castCache = new Map();
  const sanitizedCalls = new WeakSet();
  let wroteRequest = false;

  /** A clean-up step of the project's own, installed with use(). express-mongo-sanitize itself is judged in ./routes.mjs. */
  function usesOwnSanitizer(module) {
    let found = false;
    if (!module) return false;
    walk(module.program, (n) => {
      if (isCall(n) && isMember(unwrap(n.callee)) && propOf(unwrap(n.callee)) === 'use') {
        for (const arg of n.arguments) {
          let root = unwrap(arg);
          const name = (dottedName(isCall(root) ? root.callee : root) ?? '');
          while (isMember(root) || isCall(root)) root = unwrap(isCall(root) ? root.callee : root.object);
          if (/sanitiz/i.test(name) && !/mongo-sanitize/.test(module.imports.get(root?.name)?.source ?? '')) found = true;
        }
      }
      return !found;
    });
    return found;
  }

  function infoOf(file) {
    if (!fileInfo.has(file)) {
      const module = project.load(file);
      const text = project.text(file) ?? '';
      const imports = [...(module?.imports.values() ?? [])].map((i) => i.source);
      fileInfo.set(file, module && {
        file, module,
        customSanitizer: usesOwnSanitizer(module),
        // Query strings arrive as plain text (no nested objects) in Next.js, Express 5, Koa, Hono and Fastify.
        queryStrings: /(^|\/)pages\/api\//.test(file) || /(^|\/)app\/.*route\.\w+$/.test(file) || env.expressStrings(file) || imports.some((s) => /^(?:koa|@koa\/|hono|fastify|next(?:\/|$))/.test(s)),
        useServer: module.useServer,
        contextStyle: imports.some((s) => /^(?:koa|@koa\/|hono)/.test(s)),
      });
    }
    return fileInfo.get(file);
  }

  // ---- recording ----

  function recordFor(node, at, method) {
    let r = records.get(node);
    if (!r) {
      r = { file: at.info.file, fn: at.name, handler: at.handler, method, start: node.start, line: lineOf(node), issues: new Map() };
      records.set(node, r);
    }
    return r;
  }

  function report(record, at, level, rule, why, detail, value) {
    let lvl = level;
    let reason = why;
    if (lvl === 'bad') {
      let capped = value?.capped ?? at.cap;
      // An unreadable clean-up step or wrapper does not excuse code the database runs.
      if (rule === 'where' && (capped === 'sanitizer' || capped === 'middleware')) capped = null;
      if (capped) { lvl = 'maybe'; reason = capped; }
    }
    const outside = Boolean(value?.outside) || value?.t === 'url' || value?.t === 'sp';
    const parsedQuery = Boolean(value?.parsedQuery) && value.t === 'any';
    record.issues.set(`${lvl} ${rule} ${reason} ${detail ?? ''} ${outside} ${parsedQuery}`, { level: lvl, rule, why: reason, detail, outside, parsedQuery });
  }

  // ---- judging a filter ----

  function judgeWhere(value, record, at, rule, label) {
    if (!value) return;
    if (value.t === 'fn') {
      let tainted = false;
      walk(value.node, (n) => {
        if (n.type === 'Identifier' && isTainted(value.scope.get(n.name))) tainted = true;
        return !tainted;
      });
      if (tainted) report(record, at, 'maybe', rule, 'closure', label, value);
      return;
    }
    if (value.t === 'arr') { for (const item of value.items) judgeWhere(item, record, at, rule, label); return; }
    if (value.t === 'clean') return;
    if (['str', 'san', 'any', 'req', 'params', 'url', 'sp', 'formdata'].includes(value.t)) report(record, at, 'bad', rule, 'code', label, value);
    else if (['maybe', 'vstr', 'valid'].includes(value.t)) report(record, at, 'maybe', rule, 'checked', label, value);
    else report(record, at, 'maybe', rule, 'untraced', label, value);
  }

  function judgeField(key, value, record, at, guard) {
    const { casts, sanitizeFilter } = guard;
    if (value.t === 'any' || value.t === 'req' || value.t === 'sp') {
      // Mongoose casts the value to the schema type, but casting does not remove operators such as $ne, so this never excuses a credential.
      if (!isCredential(key)) {
        if (casts?.has(key)) return;
        report(record, at, 'maybe', 'operator', 'field', key, value);
      } else if (!casts || sanitizeFilter === 'no') report(record, at, 'bad', 'operator', 'credential', key, value);
      else if (sanitizeFilter === 'maybe') report(record, at, 'maybe', 'operator', 'filtersetting', key, value);
    } else if (value.t === 'maybe') {
      if (!casts?.has(key) || isCredential(key)) report(record, at, 'maybe', 'operator', 'unreadable', key, value);
    } else if (value.t === 'obj' && !value.props.some((p) => p.key === '$eq')) {
      for (const s of value.spreads) judgeField(key, s.value, record, at, guard);
    }
  }

  /** A filter object. scoped: the server also sets fields beside a spread of request fields. */
  function judgeFilter(value, record, at, guard, strict, depth = 0) {
    if (!value || depth > 4) return;
    const { casts, sanitizeFilter } = guard;
    const whole = (v, why) => {
      if (casts && sanitizeFilter !== 'no') report(record, at, 'maybe', 'operator', 'sanitizefilter', null, v);
      else report(record, at, strict ? 'bad' : 'maybe', 'operator', strict ? why : 'receiver', null, v);
    };
    if (value.t === 'req') whole(value, 'whole');
    else if (value.t === 'any') whole(value, 'wholefield');
    else if (value.t === 'valid') { if (value.open) whole(value, 'whole'); }
    else if (value.t === 'maybe') report(record, at, 'maybe', 'operator', 'built', null, value);
    else if (value.t === 'arr') { for (const item of value.items) judgeFilter(item, record, at, guard, strict, depth + 1); }
    else if (value.t === 'obj') {
      const scoped = value.props.some((p) => p.key !== null && !p.key.startsWith('$') && !isTainted(p.value));
      for (const s of value.spreads) {
        const v = s.value;
        if ((v.t === 'req' || v.t === 'any') && scoped) report(record, at, 'maybe', 'operator', 'scoped', null, v);
        else judgeFilter(v, record, at, guard, strict, depth + 1);
      }
      for (const p of value.props) {
        if (p.node) consumed.add(p.node);
        if (p.key === '$where') judgeWhere(p.value, record, at, 'where', '$where');
        else if (p.key === '$or' || p.key === '$and' || p.key === '$nor') judgeFilter(p.value, record, at, guard, strict, depth + 1);
        else if (p.key === null) { if (isTainted(p.keyValue) && isTainted(p.value)) report(record, at, 'maybe', 'operator', 'computed', null, p.value); else judgeField('(computed)', p.value, record, at, guard); }
        else if (!p.key.startsWith('$')) judgeField(p.key, p.value, record, at, guard);
      }
    }
  }

  /** Fields a readable Mongoose schema declares as String, Number or ObjectId for the model behind `node`, else null. */
  function castsFor(node, at) {
    const root = unwrap(node);
    if (root?.type !== 'Identifier') return null;
    const key = `${at.info.file}\u0000${root.name}`;
    if (!castCache.has(key)) {
      castCache.set(key, null);
      // The value behind a top-level name, followed through import and require() (module.exports = model, { User }).
      const find = (module, name, depth = 0) => {
        if (!module || depth > MAX_DEPTH + 2) return null;
        const binding = module.bindings.get(name);
        let hit = binding ? { module, node: binding.node } : null;
        if (!hit) {
          const imp = module.imports.get(name);
          if (!imp) return null;
          hit = exportedValue(module.file, imp.source, imp.imported);
        }
        const value = unwrap(hit?.node);
        return value?.type === 'Identifier' ? find(hit.module, value.name, depth + 1) : hit;
      };
      const exportedValue = (from, source, name) => {
        const named = project.imported(from, source, name);
        if (named.type === 'binding') return { module: named.module, node: named.binding.node };
        const whole = project.imported(from, source, 'default');
        if (whole.type !== 'binding') return null;
        const holder = { module: whole.module, node: whole.binding.node };
        if (name === '*' || name === 'default') return holder;
        const value = unwrap(holder.node);
        const object = value?.type === 'Identifier' ? find(holder.module, value.name, 1) : holder;
        const p = unwrap(object?.node)?.type === 'ObjectExpression' ? unwrap(object.node).properties.find((q) => q.key && String(keyName(q.key)) === name) : null;
        return p ? { module: object.module, node: p.value } : null;
      };
      const model = find(at.info.module, root.name);
      let schema = null;
      if (model?.node) walk(model.node, (n) => { if (!schema && isCall(n) && /(^|\.)model$/.test(dottedName(n.callee) ?? '') && n.arguments[1]) schema = n.arguments[1]; return true; });
      let target = schema && unwrap(schema);
      let module = model?.module;
      if (target?.type === 'Identifier') { const found = find(module, target.name); target = unwrap(found?.node); module = found?.module; }
      const object = target?.type === 'NewExpression' && /Schema$/.test(dottedName(target.callee) ?? '') ? target.arguments[0] : null;
      if (object?.type === 'ObjectExpression') {
        const fields = new Set(['_id']);
        for (const p of object.properties) {
          if (p.type !== 'ObjectProperty') continue;
          let type = unwrap(p.value);
          if (type?.type === 'ObjectExpression') type = unwrap(type.properties.find((q) => q.key?.name === 'type')?.value);
          if (/(^|\.)(?:String|Number|ObjectId)$/.test((type && dottedName(type)) ?? '')) fields.add(String(keyName(p.key)));
        }
        castCache.set(key, fields);
      }
    }
    return castCache.get(key);
  }

  /** 'yes', 'no' or 'maybe': is this the receiver of a database call? */
  function dbness(node, scope) {
    const n = unwrap(node);
    if (!n) return 'maybe';
    const name = dottedName(n) ?? '';
    if (/(^|\.)(?:collection|model|getCollection)\(\)/.test(name)) return 'yes';
    let root = n;
    while (isMember(root) || isCall(root)) root = unwrap(isCall(root) ? root.callee : root.object);
    const head = root?.name ?? '';
    if (['_', 'lodash', 'R', '$', 'Array', 'Object', 'Math', 'fs', 'cheerio'].includes(head)) return 'no';
    if (scope.get(head)?.t === 'db') return 'yes';
    const last = name.split('.').pop();
    if (/^[A-Z][a-z0-9]\w*$/.test(last) || /(?:collection|model|coll)s?$/i.test(last) || /(^|\.)(?:models|db)\./.test(name)) return 'yes';
    return 'maybe';
  }

  /** True when an expression is a PrismaClient: made with new, or taken from a project file that makes one. */
  function isClient(node, module, depth = 0) {
    const n = unwrap(node);
    if (!n || depth > 6) return false;
    if (n.type === 'NewExpression') return /(^|\.)PrismaClient$/.test(dottedName(n.callee) ?? '');
    if (n.type === 'LogicalExpression') return isClient(n.left, module, depth + 1) || isClient(n.right, module, depth + 1);
    if (n.type === 'ConditionalExpression') return isClient(n.consequent, module, depth + 1) || isClient(n.alternate, module, depth + 1);
    if (n.type === 'AssignmentExpression') return isClient(n.right, module, depth + 1);
    if (isMember(n)) return /prisma/i.test(String(propOf(n)));
    if (isCall(n)) {
      const callee = unwrap(n.callee);
      if (isMember(callee)) return propOf(callee) === '$extends' && isClient(callee.object, module, depth + 1);
      if (callee.type !== 'Identifier') return false;
      const made = module.bindings.get(callee.name)?.node;
      const fn = made && unwrap(made);
      if (!fn || !isFunction(fn)) return false;
      if (fn.body.type !== 'BlockStatement') return isClient(fn.body, module, depth + 1);
      let found = false;
      walk(fn.body, (s) => { if (s.type === 'ReturnStatement' && isClient(s.argument, module, depth + 1)) found = true; return !found; });
      return found;
    }
    if (n.type !== 'Identifier') return false;
    const binding = module.bindings.get(n.name);
    if (binding?.node) return isClient(binding.node, module, depth + 1);
    const imp = module.imports.get(n.name);
    if (!imp) return false;
    const hit = project.imported(module.file, imp.source, imp.imported);
    return hit.type === 'binding' && isClient(hit.binding.node, hit.module, depth + 1);
  }

  /** 'yes', 'maybe' or null: is `node` in node.method(...) a model of a Prisma client? */
  function prismaReceiver(node, at, method) {
    const n = unwrap(node);
    if (!env.prisma || !isMember(n)) return null;
    const root = unwrap(n.object);
    const name = root?.type === 'Identifier' ? root.name : isMember(root) ? propOf(root) : null;
    if (!name) return null;
    if (/prisma/i.test(name)) return 'yes';
    const imp = at.info.module.imports.get(name);
    if ((imp && /prisma/i.test(imp.source)) || (root.type === 'Identifier' && isClient(root, at.info.module))) return 'yes';
    return PRISMA_ONLY.test(method) ? 'maybe' : null;
  }

  function judgePrisma(call, args, at, method, sure) {
    // A client VSG cannot follow: the call is only noted when request data goes into it.
    if (!sure && !args.some((a) => isTainted(a))) return false;
    const record = recordFor(call, at, method);
    if (!sure) at = { ...at, cap: 'client' };
    const whole = (v) => {
      if (v.t === 'req' || v.t === 'any') report(record, at, 'bad', 'operator', 'prisma', null, v);
      else if (v.t === 'maybe') report(record, at, 'maybe', 'operator', 'built', null, v);
    };
    const object = (v) => {
      if (!v) return;
      if (v.t !== 'obj') { whole(v); return; }
      const fixed = v.props.some((p) => p.key !== null && !isTainted(p.value));
      for (const s of v.spreads) {
        if ((s.value.t === 'req' || s.value.t === 'any') && fixed) report(record, at, 'maybe', 'operator', 'scoped', null, s.value);
        else object(s.value);
      }
    };
    const arg = args[0];
    if (!arg) return;
    if (arg.t !== 'obj') { whole(arg); return; }
    for (const s of arg.spreads) whole(s.value);
    object(arg.props.find((p) => p.key === 'where')?.value);
  }

  function judgeQuery(call, callee, method, args, scope, at) {
    const receiver = callee.object;
    const prisma = PRISMA_METHODS.has(method) ? prismaReceiver(receiver, at, method) : null;
    if (prisma === 'yes') { judgePrisma(call, args, at, method, true); return true; }
    if (prisma === 'maybe' && args[0]?.t === 'obj' && args[0].props.some((p) => p.key === 'where')) { judgePrisma(call, args, at, method, false); return true; }
    if (!env.mongo) return false;
    if (method === '$where') { judgeWhere(args[0], recordFor(call, at, method), at, 'where', '$where'); return true; }
    if (method === 'mapReduce') {
      const record = recordFor(call, at, method);
      for (const body of args.slice(0, 2)) judgeWhere(body, record, at, 'where', 'mapReduce');
      const options = args[2]?.t === 'obj' ? args[2] : null;
      for (const p of options?.props ?? []) {
        if (p.key === 'finalize') judgeWhere(p.value, record, at, 'where', 'mapReduce');
        if (p.key === 'query') judgeFilter(p.value, record, at, { casts: null, sanitizeFilter: 'no' }, true);
      }
      return true;
    }
    if (!DB_METHODS.has(method)) return false;
    const first = unwrap(call.arguments[0]);
    if (first && isFunction(first)) return false;
    const db = dbness(receiver, scope);
    if (db === 'no' || (method === 'exists' && db !== 'yes')) return false;
    // userService.findOne(x): a function of the project is read like any other helper, not taken for the driver's method.
    if (db !== 'yes' && target(callee, at)) return false;
    // A service or repository object VSG cannot open may well validate what it is given.
    const wrapper = db !== 'yes' && /(?:service|repo|repository|controller|manager|cache|api|dao)s?$/i.test((dottedName(receiver) ?? '').split('.').pop());
    const filter = args[0];
    // { where: ... } is Prisma or Sequelize, not MongoDB.
    if (filter?.t === 'obj' && filter.props.some((p) => p.key === 'where')) return false;
    const issueBefore = records.get(call)?.issues.size ?? 0;
    const record = records.get(call) ?? { file: at.info.file, fn: at.name, handler: at.handler, method, start: call.start, line: lineOf(call), issues: new Map() };
    const perQuery = sanitizedCalls.has(call) || call.arguments.slice(1).some((a) => setsTrue(a, 'sanitizeFilter'));
    const guard = { casts: castsFor(receiver, at), sanitizeFilter: perQuery ? 'yes' : env.filterState(at.info.file) };
    judgeFilter(filter, record, at, guard, db === 'yes' || (method !== 'find' && !wrapper));
    if (db === 'yes' || method !== 'find' || record.issues.size > issueBefore) records.set(call, record);
    return true;
  }

  // ---- evaluation ----

  function member(object, name, at) {
    if (object.t === 'reqobj') {
      if (name === 'body') return keep(object, V('req'));
      if (name === 'query') return keep(object, at.info.queryStrings ? V('req', { strings: true }) : V('req', { parsedQuery: true }));
      if (name === 'params') return V('params');
      if (name === 'nextUrl') return V('url');
      if (name === 'req' || name === 'request') return object;
      if (name === 'headers') return V('params');
      if (name === 'cookies') return V('params', { outside: true });
      if (name === 'url' || name === 'file' || name === 'files') return STR;
      return UNKNOWN;
    }
    if (object.t === 'ctx') {
      if (name === 'req' || name === 'request') return V('reqobj');
      if (name === 'query') return V('req', { strings: true });
      if (name === 'params') return V('params');
      return UNKNOWN;
    }
    if (name === 'length') return CLEAN;
    if (object.t === 'req') return keep(object, object.strings ? STR : V('any'));
    if (object.t === 'any') return object;
    if (['str', 'san', 'vstr', 'params'].includes(object.t)) return object.t === 'params' ? STR : object;
    if (object.t === 'url') return name === 'searchParams' ? V('sp') : STR;
    if (object.t === 'valid') {
      if (['data', 'value', 'output', 'right'].includes(name) && !object.fields?.has(name)) {
        // Joi returns the input as `value` whether or not it passed: only a function that looks at the error can rely on it.
        return name === 'value' && object.joi && !at.readsError ? MAYBE : object;
      }
      if (['success', 'error'].includes(name) && !object.fields?.has(name)) return V('flag', { ok: name === 'success', path: object.path, value: object });
      if (name === 'issues' && !object.fields?.has(name)) return CLEAN;
      if (object.fields?.has(name)) return object.fields.get(name);
      if (object.open) return V('any');
      return object.fields ? CLEAN : VSTR;
    }
    if (object.t === 'obj') {
      const hit = object.props.filter((p) => p.key === name);
      if (hit.length) return hit.reduce((a, p) => join(a, p.value), null);
      return object.spreads.reduce((a, s) => join(a, member(s.value, name, at)), null) ?? UNKNOWN;
    }
    if (object.t === 'arr') return object.items.reduce(join, null) ?? UNKNOWN;
    if (object.t === 'maybe') return object;
    return object.t === 'clean' ? CLEAN : UNKNOWN;
  }

  /** Binds a pattern to a value. */
  // source: the path being taken apart (`req.body`), so that a check made on one of its fields before still holds.
  function bind(pattern, value, scope, at, declare = true, source = null) {
    if (!pattern) return;
    if (pattern.type === 'Identifier') {
      const next = declare ? value : at.conditional ? join(scope.get(pattern.name), value) : value;
      if (declare) scope.declare(pattern.name, next); else scope.set(pattern.name, next);
    } else if (pattern.type === 'AssignmentPattern') {
      bind(pattern.left, join(value, evaluate(pattern.right, scope, at)), scope, at, declare);
    } else if (pattern.type === 'ObjectPattern') {
      const taken = [];
      for (const p of pattern.properties) {
        if (p.type === 'RestElement') {
          let rest = value;
          if (value.t === 'reqobj') rest = UNKNOWN;
          else if (value.t === 'obj') rest = { ...value, props: value.props.filter((x) => !taken.includes(x.key)) };
          else if (value.t === 'valid') rest = value;
          else if (value.t === 'any') rest = keep(value, V('req'));
          bind(p.argument, rest, scope, at, declare);
        } else {
          const name = p.computed ? null : String(keyName(p.key));
          taken.push(name);
          const path = source && name !== null ? `${source}.${name}` : null;
          const checked = path ? scope.narrowedAt(path) : null;
          bind(p.value, checked ?? (name === null ? value : member(value, name, at)), scope, at, declare, path);
        }
      }
    } else if (pattern.type === 'ArrayPattern') {
      for (const element of pattern.elements) bind(element, value.t === 'arr' ? value.items.reduce(join, UNKNOWN) : value.t === 'req' ? V('any') : value, scope, at, declare);
    } else if (pattern.type === 'TSParameterProperty') bind(pattern.parameter, value, scope, at, declare);
  }

  // ---- guards ----

  /** What a test proves: { yes: [[path, value]], no: [[path, value]] } for when it is true and when it is false. */
  function facts(test, scope, at) {
    const none = { yes: [], no: [] };
    const n = unwrap(test);
    if (!n) return none;
    if (n.type === 'UnaryExpression' && n.operator === '!') { const f = facts(n.argument, scope, at); return { yes: f.no, no: f.yes }; }
    if (n.type === 'LogicalExpression') {
      const a = facts(n.left, scope, at);
      const b = facts(n.right, scope, at);
      const both = (x, y) => x.filter(([p]) => y.some(([q]) => q === p));
      if (n.operator === '||') return { yes: both(a.yes, b.yes), no: [...a.no, ...b.no] };
      if (n.operator === '&&') return { yes: [...a.yes, ...b.yes], no: both(a.no, b.no) };
      return none;
    }
    if (n.type === 'Identifier' || isMember(n)) {
      // if (!result.success) return: the parsed input holds where the parse succeeded.
      const v = evaluate(n, scope, at);
      if (v.t !== 'flag' || !v.path) return none;
      return v.ok ? { yes: [[v.path, v.value]], no: [] } : { yes: [], no: [[v.path, v.value]] };
    }
    if (n.type === 'BinaryExpression' && ['==', '===', '!=', '!=='].includes(n.operator)) {
      if (n.right.type === 'BooleanLiteral') {
        const f = facts(n.left, scope, at);
        return n.right.value === !n.operator.startsWith('!') ? f : { yes: f.no, no: f.yes };
      }
      const [type, other] = n.left.type === 'UnaryExpression' && n.left.operator === 'typeof' ? [n.left, n.right] : [n.right, n.left];
      if (type?.type === 'UnaryExpression' && type.operator === 'typeof' && other.type === 'StringLiteral') {
        const path = pathOf(type.argument);
        const value = other.value === 'string' ? STR : ['number', 'boolean'].includes(other.value) ? CLEAN : null;
        if (!path || !value) return none;
        return n.operator.startsWith('!') ? { yes: [], no: [[path, value]] } : { yes: [[path, value]], no: [] };
      }
      return none;
    }
    if (isCall(n)) {
      const callee = unwrap(n.callee);
      const name = dottedName(callee) ?? '';
      const last = isMember(callee) ? propOf(callee) : callee.name;
      // Presence checks say nothing about the type of a value.
      const from = at.info.module.imports.get(name.split('.')[0])?.source ?? '';
      const lodash = /^(?:_|lodash)\./.test(name) || /^lodash(?:[./-]|$)/.test(from);
      if (name === 'Array.isArray' || /^Object\.hasOwn$|(^|\.)hasOwnProperty(?:\.call)?$/.test(name) || (lodash && /^(?:has|hasIn|isEmpty|isNil|isUndefined|isNull)$/.test(last ?? ''))) return none;
      // Only a test that a value is a string or a number narrows it. validator.isX() throws on anything that is not a string.
      const known = (lodash && /^(?:isString|isNumber|isInteger|isSafeInteger|isFinite|isBoolean)$/.test(last ?? '')) || /^validator\./.test(name) || /^validator(?:\/|$)/.test(from)
        || /(^|\.)ObjectId\.isValid$|(^|\.)isValidObjectId$|^Number\.is\w+$/.test(name) || testsType(callee, at);
      const marks = [];
      for (const arg of n.arguments) {
        const path = pathOf(arg);
        if (path && isTainted(evaluate(arg, scope, at))) marks.push([path, known ? STR : MAYBE]);
      }
      return { yes: marks, no: known ? [] : marks };
    }
    return none;
  }

  /** True for a project function whose whole body is `typeof x === 'string'` (or 'number') on its first parameter. */
  function testsType(callee, at) {
    const fn = target(callee, at)?.node;
    const param = fn?.params[0]?.name;
    let result = fn?.body;
    if (result?.type === 'BlockStatement') result = result.body.length === 1 && result.body[0].type === 'ReturnStatement' ? result.body[0].argument : null;
    const t = unwrap(result);
    if (!param || t?.type !== 'BinaryExpression' || !['==', '==='].includes(t.operator)) return false;
    const [type, other] = t.left.type === 'UnaryExpression' ? [t.left, t.right] : [t.right, t.left];
    return type?.operator === 'typeof' && type.argument?.name === param && ['string', 'number'].includes(other?.value);
  }

  const apply = (scope, list) => { for (const [path, value] of list) scope.narrow(path, value); };

  // ---- expressions ----

  function evaluate(node, scope, at) {
    if (!node) return UNKNOWN;
    const path = isMember(node) || node.type === 'Identifier' ? pathOf(node) : null;
    if (path) { const narrowed = scope.narrowedAt(path); if (narrowed) return narrowed; }
    switch (node.type) {
      case 'StringLiteral': case 'NumericLiteral': case 'BooleanLiteral': case 'NullLiteral': case 'BigIntLiteral': case 'RegExpLiteral': return CLEAN;
      case 'Identifier': return scope.get(node.name) ?? (node.name === 'undefined' ? CLEAN : UNKNOWN);
      case 'ParenthesizedExpression': case 'TSAsExpression': case 'TSSatisfiesExpression': case 'TSNonNullExpression': case 'TSTypeAssertion': case 'ChainExpression':
        return evaluate(node.expression, scope, at);
      case 'AwaitExpression': case 'YieldExpression': return evaluate(node.argument, scope, at);
      case 'TemplateLiteral': return textOf(node.expressions.map((e) => evaluate(e, scope, at)));
      case 'TaggedTemplateExpression': return textOf(node.quasi.expressions.map((e) => evaluate(e, scope, at)));
      case 'BinaryExpression': {
        const sides = [evaluate(node.left, scope, at), evaluate(node.right, scope, at)];
        return node.operator === '+' ? textOf(sides) : CLEAN;
      }
      case 'UnaryExpression': evaluate(node.argument, scope, at); return CLEAN;
      case 'UpdateExpression': return CLEAN;
      case 'LogicalExpression': {
        const left = evaluate(node.left, scope, at);
        const branch = new Scope(scope);
        const f = facts(node.left, scope, at);
        apply(branch, node.operator === '&&' ? f.yes : f.no);
        const right = evaluate(node.right, branch, at);
        return node.operator === '&&' ? right : join(left, right);
      }
      case 'ConditionalExpression': {
        evaluate(node.test, scope, at);
        const f = facts(node.test, scope, at);
        const yes = new Scope(scope);
        const no = new Scope(scope);
        apply(yes, f.yes);
        apply(no, f.no);
        return join(evaluate(node.consequent, yes, at), evaluate(node.alternate, no, at));
      }
      case 'SequenceExpression': return node.expressions.map((e) => evaluate(e, scope, at)).pop();
      case 'AssignmentExpression': return assign(node, scope, at);
      case 'MemberExpression': case 'OptionalMemberExpression': {
        const object = evaluate(node.object, scope, at);
        let name = propOf(node);
        if (name === null) {
          const key = evaluate(node.property, scope, at);
          if (node.property.type === 'NumericLiteral') name = String(node.property.value);
          else return object.t === 'req' ? (object.strings ? STR : V('any')) : object.t === 'params' ? STR : object.t === 'clean' && isTainted(key) ? CLEAN : member(object, '*', at);
        }
        return member(object, name, at);
      }
      case 'ObjectExpression': return objectValue(node, scope, at);
      case 'ArrayExpression': return V('arr', { items: node.elements.filter(Boolean).map((e) => (e.type === 'SpreadElement' ? evaluate(e.argument, scope, at) : evaluate(e, scope, at))) });
      case 'ArrowFunctionExpression': case 'FunctionExpression':
        runFunction(node, scope, at, {});
        return V('fn', { node, scope });
      case 'ClassExpression': statement(node, scope, at); return UNKNOWN;
      case 'CallExpression': case 'OptionalCallExpression': return calls(node, scope, at);
      case 'NewExpression': {
        const name = dottedName(node.callee) ?? '';
        const args = node.arguments.map((a) => (a.type === 'SpreadElement' ? evaluate(a.argument, scope, at) : evaluate(a, scope, at)));
        if (/(^|\.)ObjectId$|^Date$/.test(name)) return CLEAN;
        if (name === 'URL') return isTainted(args[0]) ? V('url') : UNKNOWN;
        if (name === 'URLSearchParams') return isTainted(args[0]) ? V('sp') : UNKNOWN;
        if (name === 'Function') return textOf(args);
        if (/^(?:String)$/.test(name)) return textOf(args);
        return args.some((a) => isTainted(a)) ? MAYBE : UNKNOWN;
      }
      default: return UNKNOWN;
    }
  }

  function objectValue(node, scope, at) {
    const out = V('obj', { props: [], spreads: [] });
    for (const p of node.properties) {
      if (p.type === 'SpreadElement') {
        const value = evaluate(p.argument, scope, at);
        if (value.t === 'obj') { out.props.push(...value.props); out.spreads.push(...value.spreads); } else out.spreads.push({ value });
        continue;
      }
      let key = p.computed && p.key.type !== 'StringLiteral' ? null : String(keyName(p.key));
      const keyValue = key === null ? evaluate(p.key, scope, at) : null;
      let value;
      if (p.type === 'ObjectMethod') { runFunction(p, scope, at, {}); value = V('fn', { node: p, scope }); }
      else value = evaluate(p.value, scope, at);
      out.props.push({ key, keyValue, value, node: p });
      if (env.mongo && (key === '$function' || key === '$accumulator') && value.t === 'obj') {
        const bodies = key === '$function' ? ['body'] : ['init', 'accumulate', 'merge', 'finalize'];
        for (const inner of value.props) if (bodies.includes(inner.key)) judgeWhere(inner.value, recordFor(p, at, key), at, 'where', key);
      }
      if (env.mongo && key === '$where') at.wheres.push({ node: p, value, at: { ...at } });
    }
    return out;
  }

  function assign(node, scope, at) {
    let value = evaluate(node.right, scope, at);
    const left = unwrap(node.left);
    if (node.operator === '+=') value = textOf([evaluate(left, scope, at), value]);
    if (left.type === 'Identifier') {
      const owner = scope.owner(left.name);
      const old = owner?.vars.get(left.name);
      const next = at.conditional ? join(old, value) : value;
      scope.set(left.name, next);
      return value;
    }
    if (isMember(left)) {
      const object = evaluate(left.object, scope, at);
      let key = propOf(left);
      const keyValue = key === null ? evaluate(left.property, scope, at) : null;
      if (object.t === 'obj') {
        // A filter built up field by field: every assignment counts, whichever branch made it.
        object.props.push({ key, keyValue, value, node: left });
        if (env.mongo && key === '$where') at.wheres.push({ node: left, value, at: { ...at } });
      } else {
        const path = pathOf(left);
        if (path && key !== null) scope.narrow(path, value);
      }
    } else bind(left, value, scope, at, false);
    return value;
  }

  // ---- calls ----

  function calls(node, scope, at) {
    const callee = unwrap(node.callee);
    const method = isMember(callee) ? propOf(callee) : null;
    const name = dottedName(callee) ?? '';
    // schema.parseAsync(body).catch(log) lets a failed parse go on with the raw value.
    const receiver = isMember(callee) ? evaluate(callee.object, scope, method === 'catch' ? { ...at, swallowed: true } : at) : null;
    const route = isRouteCall(node, callee, method);
    // export default withValidation(schema, handler): the wrapper may check what the handler receives.
    const validator = /valid|schema|sanitiz|celebrate/i.test(name) && !PARSE_METHODS.has(method ?? '');
    const args = node.arguments.map((a) => {
      const inner = unwrap(a.type === 'SpreadElement' ? a.argument : a);
      if (inner && isFunction(inner)) {
        const given = receiver && ITERATORS.has(method) && isTainted(receiver)
          ? (method === 'then' ? receiver : receiver.t === 'arr' ? receiver.items.reduce(join, UNKNOWN) : receiver.t === 'req' ? V('any') : receiver) : null;
        runFunction(inner, scope, at, { parent: node, given: given ? (method === 'reduce' ? [UNKNOWN, given] : [given]) : null, route, wrapped: validator ? 'middleware' : null });
        return V('fn', { node: inner, scope });
      }
      return evaluate(inner, scope, at);
    });
    const tainted = args.some((a) => isTainted(a));

    // What goes into a map, a list, a file or a cache may come back: VSG does not follow it, so it is never taken for harmless.
    if (tainted && isMember(callee) && (STORES.has(method) || /^(?:writeFile|writeFileSync|appendFile|appendFileSync)$/.test(method ?? ''))) {
      let root = unwrap(callee.object);
      while (isMember(root)) root = unwrap(root.object);
      if (root?.type === 'Identifier') {
        if (STORES.has(method) && scope.get(root.name)?.t !== 'db') scope.set(root.name, MAYBE);
        else if (!STORES.has(method)) wroteRequest = true;
      }
    }
    if (wroteRequest && /(^|\.)(?:readFile|readFileSync)$/.test(name)) return MAYBE;

    if (isMember(callee) && method && judgeQuery(node, callee, method, args, scope, at)) return V('db');

    if (method) {
      if (receiver.t === 'reqobj') {
        if (method === 'json') return V('req');
        if (method === 'formData') return V('formdata');
        if (method === 'query' || method === 'param') return args.length ? STR : V('req', { strings: true });
        if (method === 'text' || method === 'header' || method === 'get') return STR;
        if (method === 'clone') return receiver;
        if (method === 'parseBody' || method === 'valid') return V('any');
      }
      if ((receiver.t === 'sp' || receiver.t === 'formdata' || receiver.t === 'any' || receiver.t === 'params' || (receiver.t === 'req' && receiver.strings)) && ['get', 'getAll'].includes(method)) return STR;
      if ((receiver.t === 'sp' || receiver.t === 'formdata') && ['entries', 'values', 'keys'].includes(method)) return receiver;
    }

    if (/^(?:String|encodeURIComponent|encodeURI|escape)$/.test(name)) return textOf(args);
    if (/^(?:Number|parseInt|parseFloat|Boolean|BigInt|Number\.parseInt|Number\.parseFloat)$|(^|\.)ObjectId(?:\.createFromHexString)?$/.test(name)) return CLEAN;
    if (name === 'JSON.stringify') return textOf(args);
    if (name === 'JSON.parse') {
      const text = args[0] ?? UNKNOWN;
      return isTainted(text) ? (text.t === 'maybe' ? MAYBE : { ...keep(text, V('any')), outside: true, parsedQuery: false }) : UNKNOWN;
    }
    if (name === 'Object.fromEntries') {
      const from = args[0] ?? UNKNOWN;
      return from.t === 'sp' || from.t === 'formdata' ? V('req', { strings: true }) : from.t === 'req' ? from : isTainted(from) ? MAYBE : UNKNOWN;
    }
    if (name === 'Object.assign') {
      const target = args[0]?.t === 'obj' ? args[0] : V('obj', { props: [], spreads: args.length ? [{ value: args[0] }] : [] });
      for (const source of args.slice(1)) {
        if (source.t === 'obj') { target.props.push(...source.props); target.spreads.push(...source.spreads); } else target.spreads.push({ value: source });
      }
      return target;
    }
    if (name === 'Object.keys') return args[0]?.t === 'req' ? STR : UNKNOWN;
    if (name === 'Object.entries' || name === 'Object.values' || name === 'Array.from') return args[0] ?? UNKNOWN;
    if (name === 'structuredClone') return args[0] ?? UNKNOWN;

    const rootName = name.split('.')[0].replace(/\(\)$/, '');
    const imported = at.info.module.imports.get(rootName);
    if (tainted && imported && /(?:^|\/)(?:express-)?mongo-sanitize$/.test(imported.source)) return V('san');

    if (method && receiver && STRING_METHODS.has(method) && isTainted(receiver)) {
      if (receiver.t === 'obj') return MAYBE;
      // A successful string method proves the value was text: an object sent in its place would have thrown here.
      if (receiver.t === 'req' && method !== 'toString') return V('any');
      return keep(receiver, receiver.t === 'maybe' ? MAYBE : STR);
    }

    const parsed = schemaParse(node, callee, method, name, args, scope, at);
    if (parsed) return parsed;

    if (isFunction(callee)) { runFunction(callee, scope, at, {}); return UNKNOWN; }
    if (method && receiver && (receiver.t === 'db' || /^(?:create|insertOne|insertMany|save|aggregate|findById\w*|toArray|lean|exec|sort|limit|skip|select|populate)$/.test(method))) return V('db');
    if (method === 'collection' || /(^|\.)model$/.test(name)) return V('db');

    const followed = follow(node, callee, args, at);
    if (followed) return followed;

    // .update(x).digest('hex') and friends: a digest is text the caller cannot shape into an object.
    if (/(^|\.)(?:createHash\(\)|createHmac\(\))|(^|\.)(?:hash|hashSync|digest|sha256|hashPassword|hashToken)(?:\(\))?$/.test(name)) return tainted ? VSTR : UNKNOWN;
    if (SESSION_CALL.test(name.replace(/\(\)/g, '').split('.').slice(-2).join('.'))) return UNKNOWN;
    if (name === 'fetch' || /(^|\.)(?:fetch|axios)$/.test(name)) return UNKNOWN;
    if (method && ['get', 'set', 'has', 'add', 'push', 'includes', 'indexOf', 'some', 'every'].includes(method)) {
      if (method === 'push' && receiver.t === 'arr') receiver.items.push(...args);
      // What was put into a map or a list comes back out unjudged.
      if (method === 'get' && receiver.t === 'maybe') return MAYBE;
      return ['has', 'includes', 'indexOf', 'some', 'every'].includes(method) ? CLEAN : method === 'get' && receiver.t === 'clean' ? CLEAN : UNKNOWN;
    }
    return tainted || (receiver && isTainted(receiver)) ? MAYBE : UNKNOWN;
  }

  /** Lookup of a module-level name as a schema node, following imports. */
  function schemaLookup(module) {
    return (name) => {
      const binding = module.bindings.get(name);
      if (binding) return { node: binding.node, lookup: schemaLookup(module), module };
      const imp = module.imports.get(name);
      if (!imp || SCHEMA_LIB.test(imp.source)) return null;
      const hit = project.imported(module.file, imp.source, imp.imported);
      return hit.type === 'binding' ? { node: hit.binding.node, lookup: schemaLookup(hit.module), module: hit.module } : null;
    };
  }

  function schemaParse(node, callee, method, name, args, scope, at) {
    const module = at.info.module;
    const fromLib = (n) => { const imp = module.imports.get(n); return Boolean(imp && SCHEMA_LIB.test(imp.source)); };
    let schema = null;
    let input = 0;
    const last = method ?? callee.name;
    if (!PARSE_METHODS.has(last)) return null;
    const root = name.split('.')[0].replace(/\(\)$/, '');
    if (NOT_A_SCHEMA.has(root)) return null;
    // valibot: v.parse(Schema, value) or parse(Schema, value)
    if ((method && module.imports.get(root)?.source === 'valibot') || (!method && module.imports.get(last)?.source === 'valibot')) {
      schema = node.arguments[0];
      input = 1;
    } else if (method) {
      let base = unwrap(callee.object);
      while (base && (isMember(base) || isCall(base))) base = unwrap(isCall(base) ? base.callee : base.object);
      const baseName = base?.name ?? '';
      const binding = module.bindings.get(baseName);
      let builtByLib = false;
      if (binding?.node) builtByLib = fromLib(chainNames(binding.node)[0]);
      const imp = module.imports.get(baseName);
      const projectImport = imp && !SCHEMA_LIB.test(imp.source) && project.imported(at.info.file, imp.source, imp.imported).type !== 'package';
      const local = scope.get(baseName)?.t === 'schema';
      const looksLike = /schema|validator|Input$|Body$/i.test(baseName) || /schema/i.test(name);
      if (!(fromLib(baseName) || builtByLib || local || looksLike || (projectImport && /^[A-Z]|schema/i.test(baseName)))) return null;
      schema = callee.object;
    } else return null;
    const value = args[input] ?? UNKNOWN;
    if (!isTainted(value)) return UNKNOWN;
    const outer = schemaLookup(module);
    const shape = schemaShape(schema, (n) => (scope.get(n)?.t === 'schema' ? { node: scope.get(n).node, lookup: outer } : outer(n)));
    const source = node.arguments[input];
    const path = source ? pathOf(source) : null;
    const defined = schema?.type === 'Identifier' ? outer(schema.name)?.module : null;
    const joi = last === 'validate' && [module, defined].some((m) => m && [...m.imports.values()].some((i) => /^(?:joi|@hapi\/joi)$/.test(i.source)));
    const result = V('valid', { ...shape, path, joi });
    // After a throwing parse the input itself has been checked. safeParse and Joi's validate do not throw: their input is checked
    // only where the code then tests success or error (see facts).
    if (path && !at.swallowed && !/^safeParse/.test(last) && !joi) scope.narrow(path, result);
    return result;
  }

  /** The project function a callee stands for: { module, node } or null. */
  function target(callee, at) {
    const module = at.info.module;
    let hit = null;
    if (callee.type === 'Identifier') {
      const binding = module.bindings.get(callee.name);
      if (binding) hit = { module, node: binding.node };
      else if (module.imports.has(callee.name)) {
        const { source, imported } = module.imports.get(callee.name);
        const found = project.imported(at.info.file, source, imported);
        if (found.type === 'binding') hit = { module: found.module, node: found.binding.node };
        else if (found.type === 'none') {
          // module.exports = { findUser }
          const whole = project.imported(at.info.file, source, 'default');
          const value = whole.type === 'binding' ? unwrap(whole.binding.node) : null;
          const p = value?.type === 'ObjectExpression' ? value.properties.find((q) => q.key && String(keyName(q.key)) === imported) : null;
          const inner = p?.value?.type === 'Identifier' ? whole.module.bindings.get(p.value.name)?.node : p?.type === 'ObjectMethod' ? p : p?.value;
          if (inner) hit = { module: whole.module, node: inner };
        }
      }
    } else if (isMember(callee) && callee.object.type === 'Identifier') {
      const property = propOf(callee);
      const imp = module.imports.get(callee.object.name);
      let holder = module.bindings.get(callee.object.name)?.node;
      let home = module;
      if (imp) {
        const found = project.imported(at.info.file, imp.source, imp.imported);
        if (found.type === 'namespace') {
          const inner = project.exported(found.module.file, property);
          if (inner.type === 'binding') hit = { module: inner.module, node: inner.binding.node };
        } else if (found.type === 'binding') { holder = found.binding.node; home = found.module; }
      }
      const object = unwrap(holder);
      if (!hit && object?.type === 'ObjectExpression') {
        const p = object.properties.find((q) => q.key && String(keyName(q.key)) === property);
        if (p) hit = { module: home, node: p.type === 'ObjectMethod' ? p : p.value };
      }
    }
    const fn = hit && unwrap(hit.node);
    return fn && isFunction(fn) ? { module: hit.module, node: fn } : null;
  }

  /** Follows a call into a function of the project, two deep. Queries inside it can only be "could not verify". */
  function follow(node, callee, args, at) {
    const hit = target(callee, at);
    if (!hit) { unfollowed(node, callee, args, at); return null; }
    const fn = hit.node;
    // Without request values going in there is nothing to learn (and a constant helper stays unknown).
    if (!args.some((a) => isTainted(a))) return UNKNOWN;
    if (at.depth >= MAX_DEPTH || running.has(fn)) { unfollowed(node, callee, args, at); return MAYBE; }
    const info = infoOf(hit.module.file);
    if (!info) return MAYBE;
    running.add(fn);
    const inner = {
      info, depth: at.depth + 1, cap: 'helper', conditional: false, wheres: at.wheres, returns: [],
      name: functionName(fn) ?? (callee.type === 'Identifier' ? callee.name : propOf(callee)) ?? 'helper',
      readsError: readsError(fn),
    };
    const moduleScope = info === at.info ? at.root : new Scope();
    const scope = new Scope(moduleScope);
    fn.params.forEach((p, i) => bind(p, args[i] ?? CLEAN, scope, inner));
    body(fn, scope, inner);
    running.delete(fn);
    const result = inner.returns.reduce(join, null) ?? UNKNOWN;
    if (result.t === 'obj') return isTainted(result) && dangerous(result) ? MAYBE : result;
    return cap(result, 'helper');
  }

  /**
   * A call VSG does not follow, into a project file that (itself or through what it loads) runs database queries, given request data
   * that may be an object: "could not verify".
   */
  function unfollowed(node, callee, args, at) {
    const raw = (v, depth = 0) => Boolean(v) && (v.t === 'any' || v.t === 'req' || (depth < 3 && v.t === 'obj' && (v.props.some((p) => raw(p.value, depth + 1)) || v.spreads.some((s) => raw(s.value, depth + 1)))));
    if (records.has(node) || !args.some((a) => raw(a))) return;
    let root = callee;
    while (isMember(root) || isCall(root)) root = unwrap(isCall(root) ? root.callee : root.object);
    const imp = root?.type === 'Identifier' ? at.info.module.imports.get(root.name) : null;
    const file = imp ? project.resolve(at.info.file, imp.source).file : null;
    if (!file || !env.queriesBehind(file)) return;
    const method = String(isMember(callee) ? propOf(callee) : callee.name);
    records.set(node, { file: at.info.file, fn: at.name, handler: at.handler, method, start: node.start, line: lineOf(node), issues: new Map([['maybe', { level: 'maybe', rule: 'operator', why: 'unfollowed' }]]) });
  }

  const dangerous = (v) => {
    if (v.t === 'any' || v.t === 'req' || v.t === 'maybe') return true;
    if (v.t === 'obj') return v.props.some((p) => dangerous(p.value)) || v.spreads.some((s) => dangerous(s.value));
    return v.t === 'arr' && v.items.some(dangerous);
  };

  // ---- routes and functions ----

  /** True when this call registers a route, so that a function given to it receives the request. What runs before it is read in ./routes.mjs. */
  function isRouteCall(node, callee, method) {
    if (!['get', 'post', 'put', 'patch', 'delete', 'all'].includes(method)) return false;
    const path = node.arguments[0];
    return isCall(unwrap(callee.object)) || (path?.type === 'StringLiteral' && path.value.startsWith('/')) || path?.type === 'RegExpLiteral';
  }

  /** True when some condition in the function looks at an `error`. */
  function readsError(fn) {
    let found = false;
    walk(fn, (n) => {
      if (n.type === 'IfStatement' || n.type === 'ConditionalExpression') walk(n.test, (t) => { if (t.type === 'Identifier' && /error|^err$/i.test(t.name)) found = true; return !found; });
      return !found;
    });
    return found;
  }

  function annotation(param) {
    const t = param.typeAnnotation?.typeAnnotation ?? param.left?.typeAnnotation?.typeAnnotation;
    return t?.type === 'TSTypeReference' ? String(t.typeName.name ?? '') : '';
  }

  /** The values the parameters of a function start with. */
  function parameters(fn, context, at) {
    const { route, given, serverAction, name } = context;
    return fn.params.map((param, i) => {
      if (given && i < given.length) return given[i];
      const target = param.type === 'AssignmentPattern' ? param.left : param;
      const id = target.type === 'Identifier' ? target.name : null;
      const type = annotation(param);
      const keys = target.type === 'ObjectPattern' ? target.properties.map((p) => (p.key ? String(keyName(p.key)) : null)) : [];
      if (serverAction) return id === 'formData' || type === 'FormData' || type === 'URLSearchParams' ? V('formdata') : V('any');
      if (id === 'formData' || type === 'FormData') return V('formdata');
      if (name === 'authorize' && i === 0) return V('any', { capped: 'authorize' });
      if (i === 0 && (route || /^_?(?:req|request)$/.test(id ?? '') || /^(?:Next)?(?:Api)?Request$|^FastifyRequest$/.test(type))) return V('reqobj');
      if (i === 0 && keys.some((k) => ['body', 'query', 'params'].includes(k)) && /^_?(?:res|response|reply)$/.test(fn.params[1]?.name ?? '')) return V('reqobj');
      if (keys.includes('params') || keys.includes('searchParams') || keys.includes('request') || keys.includes('req')) {
        return V('obj', {
          spreads: [],
          props: [['params', V('params')], ['searchParams', V('req', { strings: true })], ['request', V('reqobj')], ['req', V('reqobj')]].filter(([k]) => keys.includes(k)).map(([key, value]) => ({ key, value })),
        });
      }
      if (id === 'params') return V('params');
      if (id === 'searchParams') return V('req', { strings: true });
      if (/^(?:ctx|context|c)$/.test(id ?? '')) return V('ctx');
      return UNKNOWN;
    });
  }

  function runFunction(fn, parentScope, at, { parent = null, given = null, route = null, exported = false, wrapped = null }) {
    if (visited.has(fn) && !given) return;
    visited.add(fn);
    const name = functionName(fn, parent) ?? at.name;
    const own = fn.body?.directives?.some((d) => d.value?.value === 'use server');
    const serverAction = own || (at.info.useServer && exported);
    const inner = {
      ...at, name, returns: [], conditional: false, readsError: readsError(fn),
      cap: wrapped ?? at.cap,
    };
    const scope = new Scope(parentScope);
    const values = parameters(fn, { route: Boolean(route), given, serverAction, name }, inner);
    fn.params.forEach((p, i) => bind(p, values[i], scope, inner));
    // The function that receives the request object is the one a router has to be pointed at.
    if (values[0]?.t === 'reqobj' || (values[0]?.t === 'ctx' && at.info.contextStyle)) inner.handler = fn;
    body(fn, scope, inner);
  }

  function body(fn, scope, at) {
    if (fn.body.type === 'BlockStatement') statements(fn.body.body, scope, at);
    else at.returns.push(evaluate(fn.body, scope, at));
  }

  function statements(list, scope, at) {
    for (const s of list) if (s.type === 'FunctionDeclaration' && s.id) scope.declare(s.id.name, V('fn', { node: s, scope }));
    for (const s of list) statement(s, scope, at);
  }

  function statement(node, scope, at) {
    if (!node) return;
    const branch = (child, extra = []) => {
      const inner = new Scope(scope);
      apply(inner, extra);
      statement(child, inner, { ...at, conditional: true, returns: at.returns });
    };
    switch (node.type) {
      case 'VariableDeclaration':
        for (const d of node.declarations) {
          const value = d.init ? evaluate(d.init, scope, at) : UNKNOWN;
          const init = unwrap(d.init);
          // A schema built here is remembered as such, so that a later parse through it can be read.
          const made = init && SCHEMA_LIB.test(at.info.module.imports.get(chainNames(init)[0])?.source ?? '') ? V('schema', { node: init }) : null;
          bind(d.id, init && isFunction(init) ? V('fn', { node: init, scope }) : made ?? value, scope, at, true, init ? pathOf(init) : null);
        }
        return;
      case 'ExpressionStatement': {
        const e = unwrap(node.expression);
        evaluate(node.expression, scope, at);
        // assertString(email) and the like: a check VSG cannot read.
        if (isCall(e) && /^(?:assert|validate|ensure|check)/i.test((dottedName(e.callee) ?? '').split('.').pop())) {
          for (const a of e.arguments) { const p = pathOf(a); if (p && isTainted(evaluate(a, scope, at))) scope.narrow(p, MAYBE); }
        }
        return;
      }
      case 'ReturnStatement': if (node.argument) at.returns.push(evaluate(node.argument, scope, at)); return;
      case 'ThrowStatement': evaluate(node.argument, scope, at); return;
      case 'IfStatement': {
        evaluate(node.test, scope, at);
        const f = facts(node.test, scope, at);
        branch(node.consequent, f.yes);
        if (node.alternate) branch(node.alternate, f.no);
        if (terminates(node.consequent)) apply(scope, f.no);
        else {
          // if (typeof x !== 'string') x = '';
          const assigned = new Set();
          walk(node.consequent, (n) => { if (n.type === 'AssignmentExpression') assigned.add(pathOf(n.left)); return true; });
          apply(scope, f.no.filter(([p]) => assigned.has(p)));
        }
        if (node.alternate && terminates(node.alternate)) apply(scope, f.yes);
        return;
      }
      case 'BlockStatement': statements(node.body, new Scope(scope), at); return;
      case 'TryStatement': {
        // What the try block proves holds afterwards only if the catch leaves the handler. A catch that only logs proves nothing.
        const stops = !node.handler || terminates(node.handler.body);
        const inner = new Scope(scope);
        statements(node.block.body, inner, stops ? at : { ...at, conditional: true });
        if (stops || mayTerminate(node.handler.body)) for (const [path, value] of inner.narrowed) scope.narrow(path, stops ? value : MAYBE);
        if (node.handler) branch(node.handler.body);
        if (node.finalizer) statement(node.finalizer, scope, at);
        return;
      }
      case 'ForOfStatement': case 'ForInStatement': {
        const over = evaluate(node.right, scope, at);
        const inner = new Scope(scope);
        const each = node.type === 'ForInStatement' ? (isTainted(over) ? STR : CLEAN) : over.t === 'req' ? V('any') : over.t === 'arr' ? over.items.reduce(join, UNKNOWN) : over;
        const target = node.left.type === 'VariableDeclaration' ? node.left.declarations[0].id : node.left;
        bind(target, each, inner, at);
        statement(node.body, inner, { ...at, conditional: true, returns: at.returns });
        return;
      }
      case 'ForStatement': { const inner = new Scope(scope); if (node.init) (node.init.type === 'VariableDeclaration' ? statement : evaluate)(node.init, inner, at); statement(node.body, inner, { ...at, conditional: true, returns: at.returns }); return; }
      case 'WhileStatement': case 'DoWhileStatement': evaluate(node.test, scope, at); branch(node.body); return;
      case 'SwitchStatement':
        evaluate(node.discriminant, scope, at);
        for (const c of node.cases) { const inner = new Scope(scope); statements(c.consequent, inner, { ...at, conditional: true, returns: at.returns }); }
        return;
      case 'LabeledStatement': statement(node.body, scope, at); return;
      case 'FunctionDeclaration': runFunction(node, scope, at, { exported: at.exportedNames?.has(node.id?.name) }); return;
      case 'ExportNamedDeclaration': case 'ExportDefaultDeclaration': {
        const d = node.declaration;
        if (!d) return;
        const fn = unwrap(d);
        if (isFunction(fn)) runFunction(fn, scope, at, { parent: node, exported: true });
        else if (d.type === 'VariableDeclaration') {
          for (const decl of d.declarations) { const init = unwrap(decl.init); if (init && isFunction(init)) runFunction(init, scope, at, { parent: decl, exported: true }); }
          statement(d, scope, at);
        } else if (d.type === 'ClassDeclaration') statement(d, scope, at);
        else evaluate(d, scope, at);
        return;
      }
      case 'ClassDeclaration': case 'ClassExpression':
        for (const member_ of node.body.body) {
          if (isFunction(member_)) runFunction(member_, scope, at, {});
          else if (member_.value) evaluate(member_.value, scope, at);
        }
        return;
      default: return;
    }
  }

  /** Every database call of one file. */
  function analyzeFile(file) {
    const info = infoOf(file);
    if (!info) return false;
    // find(...).setOptions({ sanitizeFilter: true }) switches the setting on for that one query.
    walk(info.module.program, (n) => {
      if (!isCall(n) || !isMember(unwrap(n.callee)) || propOf(unwrap(n.callee)) !== 'setOptions' || !setsTrue(n.arguments[0], 'sanitizeFilter')) return true;
      for (let c = unwrap(unwrap(n.callee).object); isCall(c) && isMember(unwrap(c.callee)); c = unwrap(unwrap(c.callee).object)) sanitizedCalls.add(c);
      return true;
    });
    wroteRequest = false;
    const root = new Scope();
    const exportedNames = new Set([...info.module.exports.values()].map((e) => e.local).filter(Boolean));
    const wheres = [];
    const at = {
      info, root, exportedNames, wheres, depth: 0, name: 'module', returns: [], conditional: false, readsError: false,
      cap: info.customSanitizer ? 'sanitizer' : null,
    };
    for (const [name, { source }] of info.module.imports) if (/(?:^|\/)(?:express-)?mongo-sanitize$/.test(source)) root.declare(name, UNKNOWN);
    statements(info.module.program.body, root, at);
    // A $where object that never reached a call VSG recognises is judged where it is written.
    for (const { node, value, at: where } of wheres) {
      if (consumed.has(node) || records.has(node)) continue;
      const record = { file: where.info.file, fn: where.name, handler: where.handler, method: '$where', start: node.start, line: lineOf(node), issues: new Map() };
      judgeWhere(value, record, where, 'where', '$where');
      records.set(node, record);
    }
    return true;
  }

  return { analyzeFile, records };
}
