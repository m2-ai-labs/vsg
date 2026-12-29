// Follows values from a request into Stripe calls. An approximation over the syntax tree: nothing is run.
//
// The one rule: a value that comes from the request stays "from the request" through anything this file does not model. Maths,
// conversions, bit operations, method calls, loops and callbacks do not clean it. Only a few things do: a comparison with a value
// that lives on the server, a key into a server-side list or map, or a lookup.
//
// A value is { k, ... } where k is how much the caller of the request controls it:
//   'S' decided by the server    'Q' a server price changed by a number from the request
//   'U' VSG cannot tell (code it cannot read, or a function no handler reaches)    'R' taken from the request
import { calleeName, dottedName, isFunction, unwrap, walk } from '../_lib/js-ast.mjs';
import { isCall, isMember, keyName, propName } from '../stripe-webhook/project.mjs';
import { isProjectSpecifier } from '../stripe-webhook/resolve.mjs';
import { verificationKind } from '../stripe-webhook/flow.mjs';

const RANK = { S: 0, Q: 1, U: 2, R: 3 };
const MAX_DEPTH = 10;
const MAX_FILES_DEEP = 3;
const MAX_STEPS = 40000;
const QUANTITY_NAME = /(?:quantity|qty|count|seats|units)$/i;
const DISCOUNT_NAME = /(?:discount|percent|percentage|pct|coupon|rebate|off|factor|multiplier|rate|credit)[a-z]*$/i;
const PRICE_NAME = /(?:amount|price|total|subtotal|cost|cents)$/i;
/** True when the returned node is an object written with this text under this name: { kind: 'unknown' }. */
const saysSo = (node, key, text) => node?.type === 'ObjectExpression' && node.properties.some((p) => p.type === 'ObjectProperty' && keyName(p.key) === key && (p.value.expression ?? p.value).value === text);
/** The first piece of an address: what decides which server is asked. */
const urlStart = (node) => {
  const n = unwrap(node);
  if (n.type === 'TemplateLiteral') return n.quasis[0].value.raw || !n.expressions[0] ? { type: 'StringLiteral', value: n.quasis[0].value.raw } : urlStart(n.expressions[0]);
  return n.type === 'BinaryExpression' && n.operator === '+' ? urlStart(n.left) : n;
};
const SETS = ['checked', 'low', 'high', 'maybe', 'elem'];

/** Stripe calls with charge fields, as "<resource>.<method>". */
export const STRIPE_CALL = /(?:^|\.)(paymentIntents\.(?:create|update)|checkout\.sessions\.create|prices\.create|invoiceItems\.create|charges\.create|subscriptions\.(?:create|update)|transfers\.create|coupons\.create)$/;
const DISTINCT = /^(?:paymentIntents|checkout\.sessions|invoiceItems)\./;
// Reading the price list itself: what comes back is only as trustworthy as the id that picked it.
const CATALOG_READ = /(?:^|\.)(?:prices|products|coupons|promotionCodes|plans)\.(retrieve|list|search)$/;
// Methods that read from a database, a store or another service. Any other method on a server object that is handed a request
// value is code VSG does not understand.
const LOOKUP = /^(?:\$?query\w*|find\w*|get\w*|select\w*|fetch\w*|load\w*|read\w*|lookup\w*|retrieve|list|search|single|maybeSingle|first|one|oneOrNone|many|all|any|where|from|eq|neq|match|filter|in|is|order|orderBy|limit|range|returns|lean|exec|execute|populate|aggregate|count|then|run|prepare|bind|join|innerJoin|leftJoin|doc|collection|ref|child|table|with|groupBy|having|offset)$/;
const WRITE = /^(?:create\w*|insert\w*|upsert\w*|update\w*|values|set|add|save)$/;
const UTILITY_PACKAGE = /^(?:lodash(?:[./-].*)?|underscore|ramda|radash|remeda)$/;
const PASS_THROUGH = /^(?:Number|parseInt|parseFloat|String|BigInt|structuredClone|atob|btoa|decodeURI|decodeURIComponent|encodeURIComponent)$/;
const SHAPE_CALL = /^(?:Number\.is\w+|Array\.isArray|isNaN|isFinite|Boolean)$/;

// ---------------------------------------------------------------- values

export const server = (extra = {}) => ({ k: 'S', ...extra });
const request = (name, extra = {}) => ({ k: 'R', name, ...extra });
const unsure = (extra = {}) => ({ k: 'U', ...extra });

export function union(values) {
  const list = values.filter(Boolean);
  if (!list.length) return server();
  if (list.length === 1) return list[0];
  const top = list.reduce((a, b) => (RANK[b.k] > RANK[a.k] ? b : a));
  const fromCaller = list.filter((v) => v.k !== 'S');
  const every = (flag) => fromCaller.length > 0 && fromCaller.every((v) => v[flag]);
  const out = {
    ...top, constant: list.every((v) => v.constant), spread: list.some((v) => v.spread), maybeChecked: every('maybeChecked'),
    low: every('low'), high: every('high'), discount: list.some((v) => v.discount), lookup: list.some((v) => v.lookup),
  };
  const keys = list.flatMap((v) => v.keys ?? []);
  if (keys.length) out.keys = [...new Set(keys)];
  const withProps = list.filter((v) => v.props);
  if (withProps.length) {
    out.props = new Map();
    for (const key of new Set(withProps.flatMap((v) => [...v.props.keys()]))) out.props.set(key, union(list.map((v) => v.props?.get(key))));
  }
  const items = list.map((v) => v.item).filter(Boolean);
  if (items.length) out.item = union(items);
  out.fn = list.find((v) => v.fn)?.fn;
  out.rest = list.find((v) => v.rest)?.rest;
  return out;
}

/** The strongest taint anywhere inside a value. */
export function deepKind(v, depth = 0) {
  if (!v || depth > 6) return 'S';
  let k = v.k;
  for (const child of [...(v.props?.values() ?? []), v.item, v.rest]) {
    if (!child) continue;
    const other = deepKind(child, depth + 1);
    if (RANK[other] > RANK[k]) k = other;
  }
  return k;
}
const tainted = (v) => !!v && (deepKind(v) !== 'S' || !!v.req);

const dotted = (node) => {
  const n = unwrap(node);
  if (!n) return null;
  if (n.type === 'Identifier') return n.name;
  if (n.type === 'ThisExpression') return 'this';
  if (isMember(n)) {
    const object = dotted(n.object);
    const property = propName(n);
    return object && property !== null ? `${object}.${property}` : null;
  }
  return null;
};

const literal = (n) => !!n && /^(?:String|Numeric|Boolean|BigInt|Null)Literal$/.test(n.type);
/** A literal that says "nothing": comparing with it proves no list. */
const emptyLiteral = (n) => !n || n.type === 'NullLiteral' || n.type === 'BooleanLiteral' || (n.type === 'Identifier' && n.name === 'undefined')
  || (n.type === 'NumericLiteral' && n.value === 0) || (n.type === 'StringLiteral' && n.value === '') || n.type === 'UnaryExpression';
const falsyReturn = (n) => !n || n.type === 'NullLiteral' || (n.type === 'BooleanLiteral' && !n.value) || (n.type === 'Identifier' && n.name === 'undefined');
/** A regular expression that only describes a shape (a prefix, digits), not a list of allowed values. */
const shapeRegex = (n) => n?.type === 'RegExpLiteral' && !n.pattern.includes('|') && !/^\^[\w-]+\$$/.test(n.pattern);

// ---------------------------------------------------------------- recognizing Stripe calls

const fromStripePackage = (source) => /^(?:stripe$|npm:stripe|https:\/\/esm\.sh\/(?:v\d+\/)?stripe|https:\/\/deno\.land\/x\/stripe)/.test(source ?? '');
const makesStripe = (node) => {
  let found = false;
  walk(node, (n) => { if (n.type === 'NewExpression' && n.callee.name === 'Stripe') found = true; return !found; });
  return found;
};

/** "checkout.sessions.create" when the call is one of the Stripe calls above, otherwise null. */
export function stripeApi(project, file, mod, call) {
  const name = dottedName(call.callee); // getStripe().checkout.sessions.create
  const api = name ? STRIPE_CALL.exec(name)?.[1] : null;
  if (!api) return null;
  const owner = name.slice(0, -api.length - 1);
  if (!owner) return null;
  if (/stripe/i.test(owner) || DISTINCT.test(api)) return api;
  const found = project.lookup(file, mod, owner.split('.')[0].replace('()', ''));
  if (found?.node && makesStripe(found.node)) return api;
  return found?.external !== undefined && fromStripePackage(found.external) ? api : null;
}

// ---------------------------------------------------------------- the interpreter

const newState = (env = new Map()) => ({ env, checked: new Set(), low: new Set(), high: new Set(), maybe: new Set(), elem: new Set(), dead: false });
const fork = (s) => ({ env: new Map(s.env), checked: new Set(s.checked), low: new Set(s.low), high: new Set(s.high), maybe: new Set(s.maybe), elem: new Set(s.elem), dead: s.dead });
const noFacts = () => Object.fromEntries(SETS.map((key) => [key, new Set()]));
const both = (x, y) => new Set([...x].filter((n) => y.has(n)));

/** The variable is given a new value: what was proved about the old one no longer holds. */
function forget(state, name) {
  for (const key of SETS) {
    for (const fact of [...state[key]]) if (fact === name || fact.startsWith(`${name}.`) || fact.startsWith(`${name}\u0000`)) state[key].delete(fact);
  }
}

/** Every name a function declares itself: what it assigns to these stays inside it. */
function declaredNames(fn) {
  const names = new Set();
  const add = (pattern) => {
    if (!pattern) return;
    if (pattern.type === 'Identifier') names.add(pattern.name);
    else if (pattern.type === 'ObjectPattern') for (const p of pattern.properties) add(p.type === 'RestElement' ? p.argument : p.value);
    else if (pattern.type === 'ArrayPattern') for (const e of pattern.elements) add(e);
    else if (pattern.type === 'AssignmentPattern') add(pattern.left);
    else if (pattern.type === 'RestElement') add(pattern.argument);
    else if (pattern.type === 'TSParameterProperty') add(pattern.parameter);
  };
  for (const p of fn.params) add(p);
  walk(fn.body, (n) => {
    if (n.type === 'VariableDeclarator') add(n.id);
    else if (n.type === 'FunctionDeclaration' && n.id) names.add(n.id.name);
    return !isFunction(n);
  });
  return names;
}

function createInterpreter(project, report) {
  let steps = 0;
  let quiet = 0; // inside a run that only asks what a helper proves
  const stack = new Set();

  // ---- names

  const moduleValue = (name, frame) => {
    const found = project.lookup(frame.file, frame.mod, name);
    if (!found) return server();
    if (found.external !== undefined) return server({ external: found.external, imported: true });
    if (found.namespace) return server({ namespace: found.namespace });
    if (!found.node) return server({ external: './unreadable', imported: true });
    const node = unwrap(found.node);
    if (isFunction(node)) return server({ fn: { ...found, node } });
    return server({ ref: found, constant: isConstant(found) });
  };
  const read = (name, state, frame) => (state.env.has(name) ? state.env.get(name) : moduleValue(name, frame));

  /** A module-level constant: a literal, an array, an object, a Set of them, or something read from the environment. */
  const isConstant = (ref, depth = 0) => {
    const n = unwrap(ref?.node);
    if (!n || depth > 4) return false;
    if (/Literal$/.test(n.type) && n.type !== 'TemplateLiteral') return true;
    if (n.type === 'ArrayExpression' || n.type === 'ObjectExpression' || n.type === 'TemplateLiteral') return true;
    if (n.type === 'NewExpression') return ['Set', 'Map'].includes(n.callee.name);
    if (/^(?:process\.env|Deno\.env)\./.test(dotted(n) ?? '') || calleeName(n) === 'Deno.env.get') return true;
    if (isCall(n) && /^Object\.(?:freeze|values|keys)$/.test(calleeName(n) ?? '')) return true;
    if (n.type === 'LogicalExpression') return isConstant({ ...ref, node: n.left }, depth + 1);
    return false;
  };

  // ---- reading members and binding

  /** The elements of a list, after something proved a fact about every one of them. */
  const narrow = (v, path, state) => {
    if (!path || !state.elem.size) return v;
    const proved = [...state.elem].map((f) => f.split('\u0000')).filter((f) => f[0] === path);
    return proved.length ? withElementFacts(v, proved.map(([, rel, kind]) => [rel, kind])) : v;
  };
  const withElementFacts = (v, proved) => {
    // only what the caller sent has elements the caller chose: a list from somewhere else stays what it was
    if (v.k !== 'R' && !v.item) return v;
    if (proved.some(([rel, kind]) => rel === '' && kind === 'checked')) return { ...v, k: 'S', item: server({ lookup: true }) };
    const base = v.item ?? request(v.name, { fields: v.elementFields });
    const props = new Map(base.props ?? []);
    for (const [rel, kind] of proved) {
      if (!rel || rel.includes('.')) continue;
      const old = props.get(rel) ?? request(rel);
      props.set(rel, kind === 'checked' ? server({ name: rel }) : { ...old, [kind]: true });
    }
    // open: the element has other fields the caller chose, so passing it on whole is not the same as copying the proven ones
    return { ...v, item: { ...base, props, open: true } };
  };

  const property = (object, key, path, state) => {
    let out;
    if (object.props?.has(key)) out = object.props.get(key);
    else if (object.req) {
      if (['body', 'rawBody', 'query', 'params', 'cookies', 'headers'].includes(key)) out = request(key, { bag: true });
      else if (key === 'nextUrl' || key === 'url') out = request(key, { urlLike: true });
      else if (['req', 'request', 'raw'].includes(key)) out = server({ req: true });
      else out = server();
    } else if (key === 'searchParams' && object.urlLike) out = request('searchParams', { bag: true });
    else if (object.k === 'R') out = request(path ?? key, { zod: object.fields?.get(key), maybeChecked: object.maybeChecked });
    else if (object.k === 'U' || object.k === 'Q') out = { k: object.k, name: path };
    else if (object.rest) out = request(path ?? key);
    else if (object.written?.has(key)) out = object.written.get(key);
    else out = object.item && /^\d+$/.test(key) ? object.item : server({ constant: object.constant, lookup: !object.constant, written: object.written, keys: object.keys });
    if (object.fields?.has(key)) out = applyRule(out, object.fields.get(key));
    if (path && state.checked.has(path)) return server({ name: path });
    if (path && state.low.has(path)) out = { ...out, low: true };
    if (path && state.high.has(path)) out = { ...out, high: true };
    if (path && state.maybe.has(path)) out = { ...out, maybeChecked: true };
    return narrow(out, path, state);
  };

  const applyRule = (v, rule) => {
    if (rule.allowed) return server({ name: v.name });
    return { ...v, low: v.low || rule.low, high: v.high || rule.high, maybeChecked: v.maybeChecked || rule.maybe, fields: rule.fields, elementFields: rule.element };
  };

  const bind = (pattern, v, state, frame, path) => {
    if (!pattern) return;
    if (pattern.type === 'Identifier') { forget(state, pattern.name); state.env.set(pattern.name, v.k === 'R' && !v.name ? { ...v, name: pattern.name } : v); return; }
    if (pattern.type === 'AssignmentPattern') { bind(pattern.left, union([v, v.k === 'S' ? evaluate(pattern.right, state, frame) : null]), state, frame, path); return; }
    if (pattern.type === 'TSParameterProperty') { bind(pattern.parameter, v, state, frame, path); return; }
    if (pattern.type === 'ObjectPattern') {
      for (const p of pattern.properties) {
        if (p.type === 'RestElement') { bind(p.argument, v, state, frame, path); continue; }
        const key = String(keyName(p.key));
        const sub = path ? `${path}.${key}` : key;
        if (p.value.type === 'Identifier') forget(state, p.value.name);
        bind(p.value, property(v, key, sub, state), state, frame, sub);
      }
      return;
    }
    if (pattern.type === 'ArrayPattern') { for (const e of pattern.elements) bind(e, v.item ?? v, state, frame, path); return; }
    if (pattern.type === 'RestElement') bind(pattern.argument, v, state, frame, path);
  };

  // ---- schemas

  /** For Schema.parse(body): what a zod object limits. Map key -> { allowed, maybe, low, high, fields, element }. */
  const schemaFields = (ref, depth = 0) => {
    const node = unwrap(ref?.node);
    if (!node || depth > 4) return null;
    if (node.type === 'Identifier') return schemaFields(project.deref(ref), depth + 1);
    let n = node;
    while (isCall(n) && isMember(n.callee) && !/(?:^|\.)object$/.test(calleeName(n) ?? '')) n = unwrap(n.callee.object);
    if (n.type === 'Identifier') return schemaFields(project.deref({ ...ref, node: n }), depth + 1);
    if (!isCall(n) || !/object$/.test(calleeName(n) ?? '') || n.arguments[0]?.type !== 'ObjectExpression') return null;
    const out = new Map();
    for (const p of n.arguments[0].properties) {
      if (!p.key) continue;
      let inner = unwrap(p.value);
      let at = ref;
      if (inner.type === 'Identifier') {
        const found = project.deref({ ...ref, node: inner });
        if (found?.node) { inner = unwrap(found.node); at = found; }
      }
      out.set(String(keyName(p.key)), schemaRule(at, inner, depth));
    }
    return out;
  };

  const schemaRule = (ref, node, depth) => {
    const methods = [];
    const rule = {};
    // walk the chain itself (z.string().min(1).refine(...)), not the arguments of its links
    let n = node;
    while (isCall(n) && isMember(n.callee)) {
      const method = propName(n.callee);
      methods.push(method);
      if (method === 'refine') {
        const test = unwrap(n.arguments[0]);
        const fn = test && isFunction(test) ? { node: test, file: ref.file, mod: ref.mod } : test?.type === 'Identifier' ? project.deref({ ...ref, node: test }) : null;
        const kind = fn?.node && isFunction(fn.node) ? proofKind(fn, 0, 'predicate') : 'unknown';
        if (kind === 'allow') rule.allowed = true;
        else if (kind === 'unknown') rule.maybe = true;
      }
      if (method === 'array') rule.element = schemaFields({ ...ref, node: n.arguments[0] ?? n.callee.object }, depth + 1) ?? undefined;
      if (method === 'object') { rule.fields = schemaFields({ ...ref, node: n }, depth + 1) ?? undefined; break; }
      n = unwrap(n.callee.object);
    }
    if (methods.some((m) => ['enum', 'literal', 'nativeEnum'].includes(m)) && !methods.includes('string') && !methods.includes('number')) rule.allowed = true;
    rule.low = !methods.includes('array') && methods.some((m) => ['min', 'positive', 'nonnegative', 'gt', 'gte', 'enum', 'literal'].includes(m));
    rule.high = !methods.includes('array') && methods.some((m) => ['max', 'lt', 'lte', 'enum', 'literal'].includes(m));
    return rule;
  };

  // ---- what a helper proves about one of its arguments

  /** Runs a helper on a stand-in request value and returns what every accepting path proved: { checked, low, high, maybe, elem }. */
  const proofRun = (fn, index, mode, keep = null) => {
    if (stack.has(fn.node) || stack.size >= MAX_DEPTH) return noFacts();
    stack.add(fn.node);
    quiet += 1;
    const inner = newState(fn.env ? new Map(fn.env) : new Map());
    const next = { file: fn.file, mod: fn.mod, crossed: 0, returns: [], proof: [] };
    fn.node.params.forEach((p, i) => bind(p, i === index ? request(p.type === 'Identifier' ? p.name : undefined, { bag: true }) : server(), inner, next));
    const paths = [];
    const accept = (state, node) => {
      if (keep && !keep(node)) return;
      const found = fork(state);
      if (mode !== 'assert') {
        if (falsyReturn(node)) return;
        const proved = facts(node, true, found, next);
        for (const key of SETS) for (const x of proved[key]) found[key].add(x);
      }
      paths.push(found);
    };
    if (fn.node.body.type === 'BlockStatement') {
      block(fn.node.body.body, inner, next);
      for (const exit of next.proof) accept(exit.state, exit.node);
      if (!inner.dead && mode === 'assert') paths.push(inner);
    } else {
      if (mode === 'assert') evaluate(fn.node.body, inner, next);
      accept(inner, fn.node.body);
    }
    quiet -= 1;
    stack.delete(fn.node);
    const out = noFacts();
    if (paths.length) for (const key of SETS) out[key] = paths.map((p) => p[key]).reduce(both);
    return out;
  };

  /**
   * How a helper judges its argument: 'allow' (only values the server wrote down get through), 'shape' (only the type, a prefix or a
   * bound, so the caller still chooses) or 'unknown' (it asks something VSG cannot follow).
   */
  const proofKind = (fn, index, mode) => {
    const param = fn.node.params[index];
    const name = param?.type === 'Identifier' ? param.name : null;
    if (name && proofRun(fn, index, mode).checked.has(name)) return 'allow';
    let asks = !name;
    walk(fn.node.body, (n) => {
      if (isCall(n)) {
        const called = calleeName(n) ?? '';
        const method = isMember(n.callee) ? propName(n.callee) : null;
        const onArg = method && dotted(n.callee.object)?.split('.')[0] === name;
        const harmless = SHAPE_CALL.test(called) || PASS_THROUGH.test(called) || /^Math\./.test(called) || onArg
          || (method === 'test' && shapeRegex(n.callee.object));
        if (!harmless) asks = true;
      }
      if (isMember(n) && n.computed && !literal(n.property)) asks = true;
      if (n.type === 'BinaryExpression' && n.operator === 'in') asks = true;
      if (n.type === 'BinaryExpression' && /^[!=]==?$/.test(n.operator)) {
        const typeTest = [n.left, n.right].some((s) => s.type === 'UnaryExpression' && s.operator === 'typeof');
        const fixedSide = [n.left, n.right].some((s) => literal(s) || (s.type === 'Identifier' && s.name === 'undefined'));
        if (!typeTest && !fixedSide) asks = true;
      }
    });
    return asks ? 'unknown' : 'shape';
  };

  /** What a list callback proves about each element: [[relative path, 'checked' | 'low' | 'high']]. mode: predicate, refuses or assert. */
  const elementFacts = (fnValue, mode) => {
    const fn = fnValue?.fn;
    const param = fn?.node.params[0];
    if (!param) return [];
    let proved;
    if (mode === 'refuses') { // items.some((i) => !ALLOWED.has(i.id)) came back false
      if (fn.node.body.type === 'BlockStatement') return [];
      const inner = newState(fn.env ? new Map(fn.env) : new Map());
      const next = { file: fn.file, mod: fn.mod, crossed: 0, returns: [] };
      quiet += 1;
      bind(param, request(param.type === 'Identifier' ? param.name : undefined, { bag: true }), inner, next);
      proved = facts(fn.node.body, false, inner, next);
      quiet -= 1;
    } else proved = proofRun(fn, 0, mode);
    const out = [];
    const whole = param.type === 'Identifier' ? param.name : null;
    const fields = new Map();
    if (param.type === 'ObjectPattern') for (const p of param.properties) if (p.value?.type === 'Identifier') fields.set(p.value.name, String(keyName(p.key)));
    for (const kind of ['checked', 'low', 'high']) {
      for (const name of proved[kind]) {
        if (whole && name === whole) out.push(['', kind]);
        else if (whole && name.startsWith(`${whole}.`)) out.push([name.slice(whole.length + 1), kind]);
        else if (fields.has(name)) out.push([fields.get(name), kind]);
      }
    }
    return out;
  };

  // ---- what a test proves

  /** Names proved by a test when it evaluates to `truth`: { checked, low, high, maybe, elem }. */
  const facts = (node, truth, state, frame, depth = 0) => {
    const n = unwrap(node);
    const out = noFacts();
    if (!n || depth > 6) return out;
    if (n.type === 'UnaryExpression' && n.operator === '!') return facts(n.argument, !truth, state, frame, depth + 1);
    // return PRICES[id] ?? null: what comes back is truthy only when the left side found something
    if (n.type === 'LogicalExpression' && n.operator === '??') return falsyReturn(unwrap(n.right)) ? facts(n.left, truth, state, frame, depth + 1) : out;
    if (n.type === 'LogicalExpression') {
      const a = facts(n.left, truth, state, frame, depth + 1);
      const b = facts(n.right, truth, state, frame, depth + 1);
      const all = (n.operator === '&&') === truth; // both sides are known to have this truth value
      for (const key of SETS) {
        if (all || key === 'maybe') for (const x of [...a[key], ...b[key]]) out[key].add(x);
        else for (const x of both(a[key], b[key])) out[key].add(x);
      }
      return out;
    }
    // if (found.kind === 'unknown') return: a test of something looked up from the request value may be its allow list
    walk(n, (id) => {
      if (id.type !== 'Identifier') return;
      const v = state.env.get(id.name);
      for (const name of v?.about ?? []) out.maybe.add(name);
      if (v?.about) out.maybe.add(id.name);
    });
    const value = (expr) => evaluate(expr, state, frame);
    const fixed = (expr) => value(expr).k === 'S';
    const add = (set, expr) => { const name = dotted(expr); if (name) set.add(name); };
    if (n.type === 'Identifier') {
      const v = state.env.get(n.name);
      // const ok = ALLOWED.includes(priceId); if (!ok) ...
      if (v?.test) { const inner = facts(v.test, truth, state, frame, depth + 1); for (const key of SETS) for (const x of inner[key]) out[key].add(x); }
      // if (!plan) after plans.find((p) => p.id === priceId)
      if (truth) for (const name of v?.allows ?? []) out.checked.add(name);
      // const plan = getPlan(id); if (!plan): a helper that answers only for values on the server's own list
      const param = v?.made?.fn.node.params[v.made.at];
      if (truth && param?.type === 'Identifier' && proofRun(v.made.fn, v.made.at, 'predicate').checked.has(param.name)) out.checked.add(v.made.name);
      return out;
    }
    if (n.type === 'BinaryExpression') {
      const op = n.operator;
      // list.indexOf(id) !== -1
      const index = unwrap(n.left);
      if (isCall(index) && isMember(index.callee) && propName(index.callee) === 'indexOf' && fixed(index.callee.object)) {
        const found = { '!==': truth, '!=': truth, '>': truth, '>=': truth, '===': !truth, '==': !truth, '<': !truth }[op];
        if (found) add(out.checked, index.arguments[0]);
        return out;
      }
      if (['<', '>', '<=', '>='].includes(op)) {
        const below = (op === '<' || op === '<=') === truth; // the left side is now known to be under the right side
        if (fixed(n.right)) add(below ? out.high : out.low, n.left);
        if (fixed(n.left)) add(below ? out.low : out.high, n.right);
        return out;
      }
      // if (resolved.kind === 'unknown') return: past it, the helper took one of its other ways out
      if ((['==', '==='].includes(op) && !truth) || (['!=', '!=='].includes(op) && truth)) {
        for (const [side, other] of [[n.left, n.right], [n.right, n.left]]) {
          const made = isMember(side) && side.object.type === 'Identifier' && other.type === 'StringLiteral' ? state.env.get(side.object.name)?.made : null;
          if (!made) continue;
          const param = made.fn.node.params[made.at];
          if (param?.type === 'Identifier' && proofRun(made.fn, made.at, 'predicate', (node) => !saysSo(node, propName(side), other.value)).checked.has(param.name)) out.checked.add(made.name);
        }
      }
      const equal = ['==', '==='].includes(op) ? truth : ['!=', '!=='].includes(op) ? !truth : false;
      if (equal) {
        if (!emptyLiteral(n.right) && fixed(n.right) && n.left.type !== 'UnaryExpression') add(out.checked, n.left);
        if (!emptyLiteral(n.left) && fixed(n.left) && n.right.type !== 'UnaryExpression') add(out.checked, n.right);
      }
      if (op === 'in' && truth && fixed(n.right)) add(out.checked, n.left);
      return out;
    }
    if (isCall(n)) {
      const name = calleeName(n) ?? '';
      const method = isMember(n.callee) ? propName(n.callee) : n.callee.name;
      if (SHAPE_CALL.test(name)) return out;
      if (method === 'test' && isMember(n.callee) && shapeRegex(n.callee.object)) return out;
      if (isMember(n.callee) && ['includes', 'has', 'hasOwnProperty', 'some', 'every', 'find', 'findLast'].includes(method)) {
        const list = value(n.callee.object);
        const path = dotted(n.callee.object);
        const fn = n.arguments[0] ? value(n.arguments[0]) : null;
        if (path && fn?.fn && ((method === 'every' && truth) || (method === 'some' && !truth))) {
          for (const [rel, kind] of elementFacts(fn, method === 'every' ? 'predicate' : 'refuses')) out.elem.add(`${path}\u0000${rel}\u0000${kind}`);
        }
        if (truth && ['some', 'find', 'findLast'].includes(method)) for (const x of value(n).allows ?? []) out.checked.add(x);
        if (truth && ['includes', 'has', 'hasOwnProperty'].includes(method) && list.k === 'S') add(out.checked, n.arguments[0]);
        return out;
      }
      if (name === 'Object.hasOwn') { if (truth) add(out.checked, n.arguments[1]); return out; }
      if (name === 'Object.prototype.hasOwnProperty.call') { if (truth && fixed(n.arguments[0])) add(out.checked, n.arguments[1]); return out; }
      // A helper decides. Follow a project one; otherwise VSG cannot tell what it allows.
      const target = n.callee.type === 'Identifier' ? read(n.callee.name, state, frame) : null;
      const at = n.arguments.findIndex((a) => value(a).k === 'R');
      if (at < 0) return out;
      const arg = n.arguments[at];
      const kind = target?.fn ? proofKind(target.fn, at, 'predicate') : 'unknown';
      if (kind === 'allow' && truth) add(out.checked, arg);
      else if (kind === 'unknown') add(out.maybe, arg);
      return out;
    }
    // if (PRICES[id]) / if (row)
    if (isMember(n) && n.computed && truth && value(n.object).constant) add(out.checked, n.property);
    return out;
  };

  const assume = (state, proved) => {
    for (const key of SETS) for (const name of proved[key]) state[key].add(name);
    for (const [name, v] of state.env) {
      if (state.checked.has(name)) state.env.set(name, server({ name }));
      else {
        const flags = { ...(state.low.has(name) && { low: true }), ...(state.high.has(name) && { high: true }), ...(state.maybe.has(name) && { maybeChecked: true }) };
        if (Object.keys(flags).length) state.env.set(name, { ...v, ...flags });
      }
    }
  };

  // ---- calls

  const opaque = (args) => (args.some(tainted) ? unsure() : server());

  const call = (fn, args, state, frame) => {
    const crossed = fn.file === frame.file ? frame.crossed : frame.crossed + 1;
    if (stack.has(fn.node) || stack.size >= MAX_DEPTH || crossed > MAX_FILES_DEEP) return opaque(args);
    stack.add(fn.node);
    const inner = newState(fn.env ? new Map(fn.env) : new Map());
    const next = { file: fn.file, mod: fn.mod, crossed, returns: [] };
    fn.node.params.forEach((p, i) => bind(p, p.type === 'RestElement' ? union(args.slice(i)) : args[i] ?? server(), inner, next));
    let out;
    if (fn.node.body.type === 'BlockStatement') {
      block(fn.node.body.body, inner, next);
      out = union(next.returns);
    } else out = evaluate(fn.node.body, inner, next);
    // a callback that adds to a total or pushes to a list outside itself changes it out there too
    if (fn.env && !quiet) {
      const own = declaredNames(fn.node);
      for (const [name, v] of inner.env) if (!own.has(name) && fn.env.has(name) && fn.env.get(name) !== v) fn.env.set(name, union([fn.env.get(name), v]));
    }
    stack.delete(fn.node);
    return out;
  };

  const callback = (v, params, state, frame) => (v?.fn ? call(v.fn, params, state, frame) : null);

  const itemOf = (object) => object.item
    ?? (object.k === 'R' ? request(object.name, { fields: object.elementFields, maybeChecked: object.maybeChecked })
      : object.k === 'S' ? server({ constant: object.constant }) : { k: object.k, name: object.name });

  /** Methods of the request object itself, in Next.js, Express, Hono, Koa and the like. */
  const requestMethod = (node, method) => {
    const first = node.arguments[0]?.type === 'StringLiteral' ? node.arguments[0].value : null;
    if (['json', 'formData', 'text', 'arrayBuffer', 'blob', 'parseBody'].includes(method)) return request('body', { bag: true });
    if (method === 'valid') return request('body', { bag: true, maybeChecked: true }); // a validator ran that VSG does not read
    if (['query', 'queries', 'param', 'header'].includes(method)) return first ? request(first) : request(method, { bag: true });
    if (method === 'get' && first?.includes('-')) return request(first); // req.get('x-amount'); c.get('user') is set by the server
    return null;
  };

  /** A call that reads Stripe's own price list, chosen by a value from the request. */
  const catalogRead = (name, how, args) => {
    const values = args.flatMap((a) => [a, ...(a.props?.values() ?? [])]);
    const worst = values.map((v) => deepKind(v)).reduce((a, b) => (RANK[b] > RANK[a] ? b : a), 'S');
    if (worst === 'U') return unsure();
    if (worst === 'S') return server({ lookup: true });
    const chosen = values.find((v) => v.k === 'R' && v.name) ?? { name };
    // a lookup key or a search is a list you set up in Stripe: which entry is allowed cannot be read from the code
    return request(chosen.name, { about: [chosen.name], maybeChecked: how !== 'retrieve' });
  };

  /** The fields of a database write that came from the request: the row that is written back carries them. */
  const writtenFields = (args) => {
    const out = new Map();
    const visit = (v, depth) => {
      if (depth > 3) return;
      for (const [key, child] of v.props ?? []) {
        if (child.k === 'R' || child.k === 'Q') out.set(key, child);
        else visit(child, depth + 1);
      }
    };
    for (const a of args) visit(a, 0);
    return out.size ? out : undefined;
  };

  const evaluateCall = (node, state, frame) => {
    const callee = unwrap(node.callee);
    const name = dotted(callee) ?? '';
    const args = node.arguments.map((a) => {
      const v = evaluate(a.type === 'SpreadElement' ? a.argument : a, state, frame);
      return a.type === 'SpreadElement' ? v.item ?? v : v;
    });
    const api = stripeApi(project, frame.file, frame.mod, node);
    if (api) {
      if (!quiet) report(node, frame.file, api, args);
      return server({ lookup: true });
    }
    if (verificationKind(node)) return server({ lookup: true });
    const full = dottedName(callee) ?? '';
    const catalog = CATALOG_READ.exec(full);
    if (catalog && /stripe/i.test(full)) return catalogRead(name, catalog[1], args);

    if (callee.type === 'Identifier') {
      const local = state.env.has(callee.name);
      if (!local && PASS_THROUGH.test(callee.name)) return args[0] ?? server();
      if (!local && SHAPE_CALL.test(callee.name)) return server();
      // a read from an address whose start the server chose answers with that service's data, whichever record the caller asked for
      if (!local && callee.name === 'fetch' && node.arguments.length === 1 && evaluate(urlStart(node.arguments[0]), state, frame).k === 'S') return server({ lookup: true });
      const target = read(callee.name, state, frame);
      if (target.imported && target.external === 'next/headers' && /^(?:cookies|headers)$/.test(callee.name)) return request(callee.name, { bag: true });
      // Nuxt: the body, query and headers are read with helpers that take the event
      if (args[0]?.req && !target.fn && /^(?:readBody|readRawBody|readValidatedBody|getQuery|getValidatedQuery|getRouterParam|getRouterParams|getHeader|getRequestHeader|parseCookies|getCookie)$/.test(callee.name)) {
        return request(callee.name, { bag: true });
      }
      if (target.fn) {
        const out = call(target.fn, args, state, frame);
        const at = args.findIndex((a) => a.k === 'R');
        const name = at >= 0 && node.arguments[at] ? dotted(node.arguments[at]) : null;
        if (out.k === 'S' && at >= 0 && proofKind(target.fn, at, 'predicate') === 'shape') return { ...out, shapeOnly: true };
        return name ? { ...out, made: { fn: target.fn, at, name } } : out;
      }
      if (target.imported) return opaque(args);
      if (target.ref?.node) {
        const made = project.deref(target.ref);
        if (made?.node && isFunction(made.node)) return call(made, args, state, frame);
      }
      return opaque(args);
    }
    if (!isMember(callee)) {
      const v = evaluate(callee, state, frame);
      return v.fn ? call(v.fn, args, state, frame) : opaque(args);
    }
    const method = propName(callee);

    // ---- built-ins
    if (/^Math\./.test(name)) {
      const out = union(args);
      const fixedArg = args.length > 1 && args.some((a) => a.k === 'S');
      if (method === 'min') return fixedArg ? { ...out, high: true } : out;
      if (method === 'max') return fixedArg ? { ...out, low: true } : out;
      return method === 'abs' ? { ...out, low: true } : out;
    }
    if (SHAPE_CALL.test(name)) return server();
    if (/^(?:Number|String|BigInt)\./.test(name)) return args[0] ?? server();
    if (/^(?:JSON\.(?:parse|stringify)|Object\.(?:freeze|fromEntries)|Array\.from|Promise\.(?:all|resolve))$/.test(name)) {
      if (name === 'Array.from' && args[1]?.fn) return { k: 'S', item: callback(args[1], [args[0].item ?? args[0], server()], state, frame) };
      return args[0] ?? server();
    }
    if (/^Object\.(?:values|keys|entries)$/.test(name)) {
      const source = args[0] ?? server();
      return { ...source, props: undefined, item: union([...(source.props?.values() ?? []), source.k !== 'S' ? source : source.rest ?? null]) };
    }
    if (name === 'Object.assign') {
      const first = unwrap(node.arguments[0]);
      const out = union([...args]);
      const props = new Map(args.flatMap((a) => [...(a.props ?? [])]));
      const merged = { ...out, props: props.size ? props : out.props, spread: args.slice(1).some((a) => a.bag || a.spread) || out.spread };
      if (first?.type === 'Identifier' && state.env.has(first.name)) state.env.set(first.name, merged);
      return merged;
    }

    // ---- the request object
    const object = evaluate(callee.object, state, frame);
    if (object.req) {
      const out = requestMethod(node, method);
      if (out) return out;
      if (method === 'clone') return object;
      return server();
    }
    if (['parse', 'parseAsync', 'safeParse', 'safeParseAsync'].includes(method) && args[0] && deepKind(args[0]) !== 'S') {
      const fields = schemaFields(object.ref ?? { node: callee.object, file: frame.file, mod: frame.mod });
      const data = { ...args[0], fields: fields ?? undefined };
      return method.startsWith('safe') ? { ...data, props: new Map([['data', data], ['success', server()]]) } : data;
    }
    // plans.find((p) => p.id === priceId) on a list the server wrote down: finding it proves the value is on the list.
    if (['find', 'some', 'findIndex', 'filter'].includes(method) && args[0]?.fn && object.k === 'S' && (object.constant || object.item?.constant)) {
      const allows = [];
      walk(args[0].fn.node.body, (c) => {
        if (c.type !== 'BinaryExpression' || !['==', '==='].includes(c.operator)) return;
        for (const side of [c.left, c.right]) {
          const id = dotted(side);
          if (id && state.env.get(id.split('.')[0])?.k === 'R') allows.push(id);
        }
      });
      if (allows.length) return server({ lookup: true, allows });
    }
    // ---- lists
    if (method === 'map' || method === 'flatMap') {
      const out = callback(args[0], [itemOf(object), server()], state, frame);
      if (out) return { k: 'S', item: method === 'flatMap' ? out.item ?? out : out };
      // items.map(toLineItem) with a function VSG cannot read
      return args[0]?.imported && tainted(object) ? unsure({ item: unsure() }) : object;
    }
    if (method === 'reduce') {
      const out = callback(args[0], [args[1] ?? itemOf(object), itemOf(object)], state, frame);
      return out ? union([out, args[1]]) : args[0]?.imported && tainted(object) ? unsure() : object;
    }
    if (method === 'forEach') {
      const path = dotted(callee.object);
      callback(args[0], [itemOf(object), server()], state, frame);
      // items.forEach((i) => { if (!ALLOWED.has(i.id)) throw ... })
      if (path && args[0]?.fn && !quiet) for (const [rel, kind] of elementFacts(args[0], 'assert')) state.elem.add(`${path}\u0000${rel}\u0000${kind}`);
      return server();
    }
    if ((method === 'push' || method === 'unshift') && callee.object.type === 'Identifier') {
      state.env.set(callee.object.name, { ...object, item: union([object.item, ...args]) });
      return server();
    }
    if (method === 'filter' && args[0]?.fn && (object.k !== 'S' || object.item)) return withElementFacts(object, elementFacts(args[0], 'predicate'));
    if (['filter', 'slice', 'sort', 'reverse', 'toSorted'].includes(method) && (object.k !== 'S' || object.item)) return object;
    if (['find', 'at', 'pop', 'shift', 'join'].includes(method) && object.item && deepKind(object.item) !== 'S') return object.item;
    if (method === 'get' && object.k === 'R') {
      const key = node.arguments[0]?.type === 'StringLiteral' ? node.arguments[0].value : object.name;
      const out = property({ k: 'R', maybeChecked: object.maybeChecked }, key, key, state);
      return object.fields?.has(key) ? applyRule(out, object.fields.get(key)) : out;
    }
    if (method === 'get' && object.constant) return server({ lookup: true, keys: args[0]?.k === 'R' ? [args[0].name] : undefined });
    if (method === 'then') return callback(args[0], [object], state, frame) ?? object;
    if (method === 'catch' || method === 'finally') return object;

    // ---- project code
    let found = null;
    if (object.namespace) found = project.findExport(object.namespace, method);
    else if (object.props?.get(method)?.fn) return call(object.props.get(method).fn, args, state, frame);
    else if (object.ref) found = project.member(object.ref, method);
    if (found?.node) {
      const fn = project.deref(found);
      if (fn?.node && isFunction(fn.node)) return call(fn, args, state, frame);
    }
    // asking a list or a string a yes/no question gives an answer, not a price
    if (/^(?:includes|has|hasOwnProperty|indexOf|some|every|test|startsWith|endsWith)$/.test(method)) return server();
    // ---- a method on a request value (amount.toFixed(), new Decimal(x).times(100)) keeps it from the request
    if (object.k === 'R' || object.k === 'Q') return { ...union([object, ...args]), about: object.about };
    for (const a of args) callback(a, [server({ lookup: true }), server()], state, frame);
    const given = args.some(tainted);
    if (object.k === 'U') return LOOKUP.test(method) && method !== 'get' ? server({ lookup: true }) : unsure();
    if (object.imported && (isProjectSpecifier(object.external) || UTILITY_PACKAGE.test(object.external ?? ''))) return opaque(args);
    // A query on a database or another client: the answer comes from the server's side. Anything else handed a request value,
    // or handed the whole request body, is code VSG does not understand.
    const write = WRITE.test(method);
    if (given && ((!LOOKUP.test(method) && !write) || args.some((a) => a.req || a.bag))) return unsure();
    // Remember which request values the query was about (prisma.plan.findFirst({ where: { stripePriceId: priceId } })), so a later
    // test of the answer counts as "some check ran on that value" and the result is "could not verify" instead of a finding.
    const about = new Set();
    for (const arg of node.arguments) {
      walk(arg, (n) => {
        if (n.type !== 'Identifier' && !isMember(n)) return true;
        const id = dotted(n);
        if (id && evaluate(n, state, frame).k === 'R') about.add(id);
        // asking about body.orderId says nothing about the rest of the body
        return !id;
      });
    }
    // findUniqueOrThrow refuses an unknown value by itself
    if (/OrThrow$/.test(method)) assume(state, { ...noFacts(), maybe: about });
    return server({ lookup: true, about: about.size ? [...about] : undefined, written: (write ? writtenFields(args) : null) ?? object.written });
  };

  // ---- expressions

  /** obj.a[0].b = value: rebuilds the object along the path. A step is a key, or null for "some element". */
  const setPath = (target, path, v) => {
    if (!path.length) return v;
    const [step, ...rest] = path;
    if (step === null || /^\d+$/.test(step)) {
      const base = target.item ?? server();
      return { ...target, item: union([base, setPath(base, rest, v)]) };
    }
    const base = target.props?.get(step) ?? server();
    return { ...target, props: new Map([...(target.props ?? []), [step, setPath(base, rest, v)]]) };
  };

  const assign = (node, v, state, frame) => {
    if (node.left.type === 'Identifier') {
      forget(state, node.left.name);
      state.env.set(node.left.name, node.operator === '=' ? v : union([state.env.get(node.left.name), v]));
      return;
    }
    if (node.left.type === 'ObjectPattern' || node.left.type === 'ArrayPattern') { bind(node.left, v, state, frame); return; }
    if (!isMember(node.left)) return;
    const path = [];
    let n = node.left;
    while (isMember(n)) {
      const key = n.computed && n.property.type !== 'StringLiteral' ? (n.property.type === 'NumericLiteral' ? String(n.property.value) : null) : String(propName(n));
      path.unshift(key);
      n = unwrap(n.object);
    }
    if (n.type !== 'Identifier' || !state.env.has(n.name)) return;
    state.env.set(n.name, setPath(state.env.get(n.name), path, v));
  };

  const arithmetic = (node, a, b) => {
    const [hi, lo] = RANK[a.k] >= RANK[b.k] ? [a, b] : [b, a];
    const keys = [...(a.keys ?? []), ...(b.keys ?? [])];
    if (hi.k === 'S') return server({ constant: a.constant && b.constant, lookup: a.lookup || b.lookup, keys: keys.length ? keys : undefined });
    const op = node.operator;
    const name = hi.name ?? '';
    const isQuantity = QUANTITY_NAME.test(name);
    const lowers = (op === '-' || op === '/') && hi === b && a.k === 'S';
    const base = { ...hi, low: hi.low && (lo.k === 'S' ? op !== '-' || hi === a : lo.low), high: hi.high && lo.k === 'S' && !lowers, keys: keys.length ? keys : undefined };
    if (hi.k === 'U' || !['+', '-', '*', '/', '%', '**'].includes(op)) return base;
    // a price from code VSG cannot read, times how many the customer wants
    if (op === '*' && isQuantity && lo.k === 'U') return { ...lo, name };
    const price = lo.lookup || lo.k === 'Q'; // a price the server looked up, or one already being changed
    if (lowers) {
      if (price) return { k: 'Q', name, discount: true, high: hi.high, maybeChecked: hi.maybeChecked };
      return { ...base, discount: DISCOUNT_NAME.test(name), high: hi.high };
    }
    if (hi.discount || lo.discount) return price ? { ...base, k: 'Q', discount: true } : base;
    if (op === '*' && DISCOUNT_NAME.test(name) && price) return { k: 'Q', name, discount: true, high: hi.high, maybeChecked: hi.maybeChecked };
    if (op === '*' && isQuantity && lo.k === 'S') {
      // the server's unit price times how many the customer wants
      return hi.low ? server({ lookup: true }) : { k: 'Q', name, quantity: true };
    }
    if (price && (op === '+' || op === '*' || hi.k === 'Q') && !(hi.k === 'R' && PRICE_NAME.test(name))) {
      if (hi.low && hi.k === 'R') return server({ lookup: true });
      return { k: 'Q', name, quantity: (op === '*' && isQuantity) || hi.quantity };
    }
    return base;
  };

  const evaluate = (node, state, frame) => {
    if (!node) return server();
    if ((steps += 1) > MAX_STEPS) return unsure(); // too much to follow is not the same as safe
    switch (node.type) {
      case 'Identifier': {
        if (node.name === 'undefined') return server({ constant: true, empty: true });
        return narrow(read(node.name, state, frame), node.name, state);
      }
      case 'StringLiteral': case 'NumericLiteral': case 'BooleanLiteral': case 'BigIntLiteral': return server({ constant: true });
      case 'NullLiteral': return server({ constant: true, empty: true });
      case 'TemplateLiteral': {
        const parts = node.expressions.map((e) => evaluate(e, state, frame));
        return parts.length ? union(parts) : server({ constant: true });
      }
      case 'AwaitExpression': case 'ParenthesizedExpression': case 'TSNonNullExpression': case 'TSAsExpression': case 'TSSatisfiesExpression': case 'TSTypeAssertion':
        return evaluate(node.argument ?? node.expression, state, frame);
      case 'MemberExpression': case 'OptionalMemberExpression': {
        const path = dotted(node);
        if (/^(?:process\.env|Deno\.env)\./.test(path ?? '')) return server({ constant: true });
        const object = evaluate(node.object, state, frame);
        if (node.computed && node.property.type !== 'StringLiteral') {
          const index = evaluate(node.property, state, frame);
          if (object.item && node.property.type === 'NumericLiteral') return object.item;
          // PRICES[plan]: the request chooses among values the server wrote down.
          if (object.k !== 'R') {
            if (object.rest) return request(index.name);
            const asked = index.k === 'R' && index.name ? [index.name] : null;
            // const entry = PRICES[id]; if (!entry) return: past that, id is one of the server's own
            return server({ lookup: true, keys: asked ?? object.keys, ...(asked && object.constant && { allows: asked }) });
          }
          return request(object.name ?? index.name, { maybeChecked: object.maybeChecked, fields: object.elementFields });
        }
        const key = String(propName(node));
        if (path && state.checked.has(path)) return server({ name: path });
        return property(object, key, path, state);
      }
      case 'ObjectExpression': {
        const props = new Map();
        let spread = false;
        let rest;
        let base = 'S';
        for (const p of node.properties) {
          if (p.type === 'SpreadElement') {
            const v = evaluate(p.argument, state, frame);
            if (v.props) for (const [k, child] of v.props) props.set(k, child);
            if ((v.k === 'R' && (v.bag || v.whole)) || v.spread) { spread = true; rest = request(v.name, { bag: true }); }
            if (RANK[v.k] > RANK[base] && !v.bag && !v.whole) base = v.k;
          } else if (p.type === 'ObjectMethod') {
            props.set(String(keyName(p.key)), server({ fn: { node: p, file: frame.file, mod: frame.mod, env: state.env } }));
          } else {
            const key = p.computed && p.key.type !== 'StringLiteral' ? '[computed]' : String(keyName(p.key));
            props.set(key, evaluate(p.value, state, frame));
          }
        }
        return { k: base, props, spread, rest };
      }
      case 'ArrayExpression': return { k: 'S', constant: node.elements.every((e) => /Literal$/.test(e?.type ?? '')), item: union(node.elements.map((e) => {
        if (!e) return null;
        const v = evaluate(e.type === 'SpreadElement' ? e.argument : e, state, frame);
        return e.type === 'SpreadElement' ? v.item ?? v : v;
      })) };
      case 'CallExpression': case 'OptionalCallExpression': {
        const out = evaluateCall(node, state, frame);
        // "const found = lookUp(priceId)": remember what the answer is about, so a later test of it counts as some check.
        if (out.k !== 'S' || out.shapeOnly) return out;
        const plain = SHAPE_CALL.test(calleeName(node) ?? '') || (isMember(node.callee) && propName(node.callee) === 'test' && shapeRegex(node.callee.object));
        const about = plain ? [] : node.arguments.map(dotted).filter((n, i) => n && evaluate(node.arguments[i], state, frame).k === 'R');
        return about.length ? { ...out, about } : out;
      }
      case 'ArrowFunctionExpression': case 'FunctionExpression': return server({ fn: { node, file: frame.file, mod: frame.mod, env: state.env } });
      case 'NewExpression': {
        const args = node.arguments.map((a) => evaluate(a, state, frame));
        const made = node.callee.type === 'Identifier' ? node.callee.name : null;
        if (made === 'URL') return args[0]?.k === 'R' || args[0]?.req ? server({ urlLike: true }) : server();
        if (made === 'URLSearchParams' && args[0] && deepKind(args[0]) !== 'S') return request('searchParams', { bag: true });
        if (made === 'Set' || made === 'Map') {
          const worst = args[0] ? deepKind(args[0]) : 'S';
          return worst === 'S' ? server({ constant: true }) : { k: worst, name: args[0].name };
        }
        // new Decimal(body.amount): a wrapper around a request value is still that value
        if (args.some((a) => a.k !== 'S')) return union(args);
        const target = made ? read(made, state, frame) : null;
        return target?.ref ? server({ ref: { node, file: frame.file, mod: frame.mod } }) : server();
      }
      case 'BinaryExpression': {
        const a = evaluate(node.left, state, frame);
        const b = evaluate(node.right, state, frame);
        if (/^(?:[!=]==?|<|>|<=|>=|in|instanceof)$/.test(node.operator)) return server();
        return arithmetic(node, a, b);
      }
      case 'LogicalExpression': {
        const a = evaluate(node.left, state, frame);
        const b = evaluate(node.right, state, frame);
        return node.operator === '&&' ? b : union([a, b]);
      }
      case 'ConditionalExpression': {
        const yes = fork(state);
        const no = fork(state);
        assume(yes, facts(node.test, true, state, frame));
        assume(no, facts(node.test, false, state, frame));
        return union([evaluate(node.consequent, yes, frame), evaluate(node.alternate, no, frame)]);
      }
      case 'AssignmentExpression': {
        const v = evaluate(node.right, state, frame);
        assign(node, v, state, frame);
        return v;
      }
      case 'UnaryExpression': {
        const v = evaluate(node.argument, state, frame);
        return ['-', '+', '~'].includes(node.operator) ? v : server();
      }
      case 'UpdateExpression': return evaluate(node.argument, state, frame);
      case 'SequenceExpression': return node.expressions.map((e) => evaluate(e, state, frame)).pop();
      default: return server();
    }
  };

  // ---- statements

  const join = (a, b) => {
    if (a.dead) return b;
    if (b.dead) return a;
    const env = new Map(a.env);
    for (const [k, v] of b.env) env.set(k, env.has(k) && env.get(k) !== v ? union([env.get(k), v]) : v);
    return { env, checked: both(a.checked, b.checked), low: both(a.low, b.low), high: both(a.high, b.high), elem: both(a.elem, b.elem), maybe: new Set([...a.maybe, ...b.maybe]), dead: false };
  };
  const replace = (state, next) => Object.assign(state, next);

  const block = (statements, state, frame) => {
    for (const s of statements) if (s.type === 'FunctionDeclaration' && s.id) state.env.set(s.id.name, server({ fn: { node: s, file: frame.file, mod: frame.mod, env: state.env } }));
    for (const s of statements) {
      if (state.dead) break;
      execute(s, state, frame);
    }
    return state;
  };

  const execute = (node, state, frame) => {
    if (!node || (steps += 1) > MAX_STEPS) return;
    switch (node.type) {
      case 'BlockStatement': block(node.body, state, frame); return;
      case 'ExpressionStatement': {
        evaluate(node.expression, state, frame);
        // assertAllowed(priceId): a helper that throws for anything not on its list
        const e = unwrap(node.expression);
        if (isCall(e) && e.callee.type === 'Identifier') {
          const at = e.arguments.findIndex((a) => evaluate(a, state, frame).k === 'R');
          const arg = at >= 0 ? dotted(e.arguments[at]) : null;
          if (!arg) return;
          const target = read(e.callee.name, state, frame);
          const named = /^(?:assert|validate|check|ensure|verify|require)/i.test(e.callee.name);
          const kind = target.fn ? proofKind(target.fn, at, 'assert') : 'unknown';
          if (kind === 'allow') assume(state, { ...noFacts(), checked: new Set([arg]) });
          else if (kind === 'unknown' && named) assume(state, { ...noFacts(), maybe: new Set([arg]) });
        }
        return;
      }
      case 'VariableDeclaration':
        for (const d of node.declarations) {
          let v = d.init ? evaluate(d.init, state, frame) : server({ empty: true });
          const init = d.init ? unwrap(d.init) : null;
          if (v.k === 'S' && d.id.type === 'Identifier' && init && /^(?:Call|OptionalCall|Binary|Logical|Unary)Expression$/.test(init.type)) v = { ...v, test: init };
          bind(d.id, v, state, frame);
        }
        return;
      case 'ReturnStatement':
        if (frame.proof) frame.proof.push({ state: fork(state), node: node.argument });
        if (node.argument) {
          const v = evaluate(node.argument, state, frame);
          // inside a price helper, looked-up price times quantity is the server's price
          frame.returns.push(v.k === 'Q' && v.quantity && !v.discount && stack.size > 1 ? server({ lookup: true }) : v);
        }
        state.dead = true;
        return;
      case 'ThrowStatement': case 'ContinueStatement': state.dead = true; return;
      case 'IfStatement': {
        evaluate(node.test, state, frame);
        const yes = fork(state);
        const no = fork(state);
        const whenTrue = facts(node.test, true, state, frame);
        const whenFalse = facts(node.test, false, state, frame);
        assume(yes, whenTrue);
        assume(no, whenFalse);
        execute(node.consequent, yes, frame);
        execute(node.alternate, no, frame);
        const stops = yes.dead || no.dead;
        const out = yes.dead && no.dead ? { ...yes, dead: true } : join(yes, no);
        // "some check ran" only counts when the test can stop something: a test that only logs proves nothing afterwards
        if (!stops) {
          out.maybe = new Set(state.maybe);
          for (const name of [...whenTrue.maybe, ...whenFalse.maybe]) {
            const v = out.env.get(name);
            if (v && !state.env.get(name)?.maybeChecked) out.env.set(name, { ...v, maybeChecked: false });
          }
        }
        replace(state, out);
        return;
      }
      case 'SwitchStatement': {
        evaluate(node.discriminant, state, frame);
        const name = dotted(node.discriminant);
        let result = null;
        for (const c of node.cases) {
          const arm = fork(state);
          if (c.test && name && evaluate(c.test, state, frame).k === 'S') assume(arm, { ...noFacts(), checked: new Set([name]) });
          block(c.consequent.filter((s) => s.type !== 'BreakStatement'), arm, frame);
          result = result ? join(result, arm) : arm;
        }
        const fallback = node.cases.some((c) => !c.test);
        if (result) replace(state, fallback ? result : join(result, fork(state)));
        return;
      }
      case 'TryStatement': {
        const start = fork(state);
        execute(node.block, state, frame);
        if (node.handler) {
          const caught = join(start, fork({ ...state, dead: false }));
          execute(node.handler.body, caught, frame);
          if (!caught.dead) replace(state, join(state, caught));
        }
        if (node.finalizer) execute(node.finalizer, state, frame);
        return;
      }
      case 'ForOfStatement': case 'ForInStatement': {
        const source = evaluate(node.right, state, frame);
        const item = source.item ?? (source.k === 'R' ? request(source.name, { fields: source.elementFields, maybeChecked: source.maybeChecked }) : source.k === 'S' ? server({ lookup: source.lookup }) : { k: source.k });
        const body = fork(state);
        const target = node.left.declarations?.[0]?.id ?? node.left;
        bind(target, item, body, frame);
        execute(node.body, body, frame);
        // for (const item of items) if (!ALLOWED.has(item.id)) return ...: afterwards every element is on the list
        const path = dotted(node.right);
        const proven = [];
        let breaks = false;
        walk(node.body, (n) => { if (n.type === 'BreakStatement') breaks = true; return !isFunction(n); });
        if (path && target.type === 'Identifier' && !body.dead && !breaks) {
          for (const kind of ['checked', 'low', 'high']) {
            for (const fact of body[kind]) {
              if (fact === target.name) proven.push(`${path}\u0000\u0000${kind}`);
              else if (fact.startsWith(`${target.name}.`)) proven.push(`${path}\u0000${fact.slice(target.name.length + 1)}\u0000${kind}`);
            }
          }
        }
        replace(state, join(state, { ...body, dead: false }));
        for (const fact of proven) state.elem.add(fact);
        return;
      }
      case 'ForStatement': case 'WhileStatement': case 'DoWhileStatement': {
        if (node.init) execute(node.init, state, frame);
        const body = fork(state);
        execute(node.body, body, frame);
        replace(state, join(state, { ...body, dead: false }));
        return;
      }
      case 'LabeledStatement': execute(node.body, state, frame); return;
      default:
    }
  };

  // ---- the entry point

  return (fn, args, env = new Map()) => {
    const state = newState(env);
    const frame = { file: fn.file, mod: fn.mod, crossed: 0, returns: [] };
    stack.add(fn.node);
    fn.node.params.forEach((p, i) => bind(p, args[i] ?? server(), state, frame));
    if (fn.node.body.type === 'BlockStatement') block(fn.node.body.body, state, frame);
    else evaluate(fn.node.body, state, frame);
  };
}

/**
 * Follows one entry point. report(call, file, api, args) is called for every Stripe call reached, with the argument values.
 * May throw a RangeError on a very deeply nested expression: the caller reports that file.
 */
export function followEntry(project, entry, report) {
  const fn = entry.fn;
  if (!fn) return;
  const args = fn.node.params.map((p, i) => {
    if (entry.kind === 'action') return request(p.type === 'Identifier' ? p.name : undefined, { whole: true });
    if (i === 0) return server({ req: true });
    if (i === 1 && entry.kind === 'app') return server({ props: new Map([['params', request('params', { bag: true })]]) });
    return server();
  });
  createInterpreter(project, report)(fn, args);
}

/**
 * Follows a function that no handler VSG understands reaches: whatever is passed to it is unknown. `outer` is the names the
 * functions around it declare, which are unknown too.
 */
export function followUnreached(project, { file, mod, node, outer }, report) {
  const env = new Map([...outer].map((name) => [name, unsure({ name })]));
  const args = node.params.map((p) => unsure({ name: p.type === 'Identifier' ? p.name : undefined }));
  createInterpreter(project, report)({ file, mod, node }, args, env);
}
