// Follows one request handler through its own code and the project functions it calls, in execution order, and records
// (a) where data taken straight from the request body is treated as a Stripe event and (b) whether a signature check that
// actually stops forged requests ran before that point. It is an approximation over the syntax tree: nothing is run.
import { calleeName, isFunction, unwrap, walk } from '../_lib/js-ast.mjs';
import { isCall, isMember, keyName, patternNames, propName } from './project.mjs';
import { isProjectSpecifier } from './resolve.mjs';

const MAX_FILES_DEEP = 3;
const MAX_CALL_DEPTH = 12;
const MAX_STEPS = 40000;

// Resources of Stripe's event names, such as checkout.session.completed or charge.dispute.created.
export const EVENT_NAME = /^(?:account|application_fee|balance|billing|billing_portal|capability|cash_balance|charge|checkout|climate|coupon|credit_note|customer|customer_cash_balance_transaction|dispute|entitlements|file|financial_connections|identity|invoice|invoice_payment|invoiceitem|issuing_[a-z_]+|mandate|payment_intent|payment_link|payment_method|payment_method_configuration|payout|person|plan|price|product|promotion_code|quote|radar|refund|reporting|review|setup_intent|sigma|source|subscription_schedule|tax|tax_rate|terminal|test_helpers|topup|transfer|treasury)(?:\.[a-z_]+){0,2}\.(?:[a-z_]*(?:ed|paid|pending|processing|sent|upcoming|overdue|required|requires_action|will_end|will_be_due)|\*)$/;
const OTHER_PROVIDER_HEADER = /^(?:paddle-signature|svix-signature|webhook-signature|x-hub-signature(?:-256)?|x-signature|x-shopify-hmac-sha256|x-slack-signature)$/i;
// Packages that receive the request or body only to read it, store it or answer it. A signature check does not hide in them.
const NOT_VERIFIERS = /^(?:stripe|micro|raw-body|get-raw-body|next(?:\/.*)?|react|express|hono(?:\/.*)?|fastify|zod|yup|valibot|pino|winston|resend|nodemailer|drizzle-orm(?:\/.*)?|@prisma\/.*|@supabase\/.*|@sentry\/.*|@vercel\/.*|@upstash\/.*|posthog-node|node:.*|crypto|util|buffer|https:\/\/esm\.sh\/(?:v\d+\/)?(?:stripe|@supabase\/.*)|https:\/\/deno\.land\/.*|npm:(?:stripe|@supabase\/.*).*)$/;
const RETRIEVE = /(?:^|\.)(?:events|sessions|invoices|paymentIntents|subscriptions|charges|customers|setupIntents|refunds|disputes|payouts|prices|products|accounts|transfers|paymentMethods)\.(?:retrieve|list|search)$/;
const REQUEST_NAME = /^_?(?:req|request)$/;
const EVENT_SIDE = /(?:^|\.)(?:type|eventType|event_type|event|eventName)$/;

const BAD_GUARDS = ['no', 'swallowed', 'cond-req'];
const ORDER = ['no', 'swallowed', 'cond-req', 'cond-env', 'maybe-catch', 'opaque'];

// ---------------------------------------------------------------- values and state

const value = (tags = [], extra = {}) => ({ tags: new Set(tags), ...extra });
const NOTHING = () => value();
const union = (...values) => {
  const out = value();
  for (const v of values) {
    if (!v) continue;
    for (const t of v.tags) out.tags.add(t);
    out.fn ??= v.fn;
    out.props ??= v.props;
    out.established ??= v.established;
  }
  return out;
};
const has = (v, ...tags) => tags.some((t) => v.tags.has(t));
const cloneState = (s) => ({ ...s, env: new Map(s.env) });

function worst(a, b, kind) {
  if (a === b) return a;
  if (a === 'yes' || b === 'yes') {
    const other = a === 'yes' ? b : a;
    return other === 'no' ? `cond-${kind}` : other;
  }
  return ORDER[Math.min(ORDER.indexOf(a), ORDER.indexOf(b))];
}

/** Joins two states that both continue. */
function merge(a, b, kind) {
  if (a.dead && b.dead) return a;
  if (a.dead) return b;
  if (b.dead) return a;
  const env = new Map(a.env);
  for (const [k, v] of b.env) env.set(k, env.has(k) && env.get(k) !== v ? union(env.get(k), v) : v);
  return { ...a, env, guard: worst(a.guard, b.guard, kind), envArm: a.envArm && b.envArm };
}

const isFalsyLiteral = (n) => !n || n.type === 'NullLiteral' || (n.type === 'BooleanLiteral' && !n.value) || (n.type === 'Identifier' && n.name === 'undefined')
  || (n.type === 'NumericLiteral' && n.value === 0);
const contains = (root, test) => {
  let found = false;
  walk(root, (n) => { if (!found && test(n)) found = true; return !found && !isFunction(n); });
  return found;
};
const eventLiteral = (n) => n?.type === 'StringLiteral' && EVENT_NAME.test(n.value);
const dottedOf = (n) => {
  const u = unwrap(n);
  if (u?.type === 'Identifier') return u.name;
  if (isMember(u)) return `${dottedOf(u.object) ?? '?'}.${propName(u) ?? '?'}`;
  return null;
};

/** "event" for constructEvent(Async), which returns the verified event; "header" for verifyHeader(Async); otherwise null. */
export function verificationKind(node) {
  if (!isCall(node)) return null;
  const callee = unwrap(node.callee);
  // const { constructEvent } = stripe.webhooks
  if (callee?.type === 'Identifier') return /^constructEvent(?:Async)?$/.test(callee.name) ? 'event' : null;
  if (!isMember(callee)) return null;
  const method = propName(callee);
  // Stripe's calls for "thin" events check the signature too.
  if (method === 'parseThinEvent' || method === 'parseEventNotification') return 'event';
  const owner = unwrap(callee.object);
  const nameOf = (n) => (isMember(n) ? propName(n) : n?.type === 'Identifier' ? n.name : null);
  if (method === 'constructEvent' || method === 'constructEventAsync') return nameOf(owner) === 'webhooks' ? 'event' : null;
  if (method !== 'verifyHeader' && method !== 'verifyHeaderAsync') return null;
  if (nameOf(owner) !== 'signature' || !isMember(owner)) return null;
  return nameOf(unwrap(owner.object)) === 'webhooks' ? 'header' : null;
}

// ---------------------------------------------------------------- the interpreter

/**
 * handler: one item of project.findHandlers. Returns the facts collected while following it:
 * { signals, consumed, verified, opaque, unreadable, fetched, parsedBody, bodyRead, otherProvider }.
 */
export function followHandler(project, handler) {
  const facts = {
    sigRead: false, dataObject: false, stripeType: false, eventCompare: false, requestCompare: false, verified: false, opaque: false, unreadable: null,
    fetched: false, mixed: false, ownCheck: false, parsedBody: false, bodyRead: false, otherProvider: false, consumed: [], truncated: false,
    inputUsed: false, // a value from the request reaches something other than a fetch of the object from Stripe
    promised: 0, awaited: 0, // signature checks that answer with a promise, and how many of those somebody waited for
  };
  let steps = 0;
  const stack = new Set();
  let suppress = 0; // inside arguments of a Stripe retrieve, or reading an id

  const consume = (kind, v, state) => {
    if (!has(v, 'body') || state.guard === 'yes' || suppress) return;
    facts.consumed.push({ kind, guard: state.guard, mixed: has(v, 'verified'), envArm: state.envArm });
  };

  /** One name that holds the verified event on one path and the raw body on another. */
  const noteMixed = (values) => { for (const v of values) facts.mixed ||= v.tags.has('verified') && v.tags.has('body'); };

  const fromCaller = (v) => has(v, 'body', 'bodyid', 'input');

  const unknownCall = (args, state) => {
    if (!args.some((a) => has(a, 'req', 'body', 'sig'))) return NOTHING();
    facts.opaque = true;
    if (state.guard !== 'yes') state.guard = 'opaque';
    return value(['opaque']);
  };

  // ---- reading names

  const moduleValue = (name, frame, state) => {
    const found = project.lookup(frame.file, frame.mod, name);
    if (!found?.node) {
      if (found?.external) return value([], { external: found.external, name });
      if (found?.namespace) return value([], { namespace: found.namespace });
      if (found?.unreadable) return value([], { unreadable: found.unreadable });
      return NOTHING();
    }
    const node = unwrap(found.node);
    if (isFunction(node) || node.type === 'FunctionDeclaration') return value([], { fn: { ...found, node } });
    if (node.type === 'StringLiteral' || node.type === 'ArrayExpression') return value([], { literal: node, ref: found });
    return value([], { ref: found, env: contains(node, (n) => dottedOf(n)?.startsWith('process.env') || calleeName(n) === 'Deno.env.get') });
  };

  const read = (name, frame, state) => (state.env.has(name) ? state.env.get(name) : moduleValue(name, frame, state));

  // ---- binding patterns

  const bind = (pattern, v, state, frame) => {
    if (!pattern) return;
    if (pattern.typeAnnotation) noteType(pattern.typeAnnotation);
    if (pattern.type === 'Identifier') { state.env.set(pattern.name, v); return; }
    if (pattern.type === 'AssignmentPattern') { bind(pattern.left, v, state, frame); return; }
    if (pattern.type === 'TSParameterProperty') { bind(pattern.parameter, v, state, frame); return; }
    if (pattern.type === 'ObjectPattern') {
      for (const p of pattern.properties) {
        if (p.type === 'RestElement') { bind(p.argument, v, state, frame); continue; }
        const key = keyName(p.key);
        bind(p.value, property(v, key, state), state, frame);
      }
      return;
    }
    for (const name of patternNames(pattern)) state.env.set(name, v);
  };

  const noteType = (annotation) => {
    walk(annotation, (n) => { if (n.type === 'TSQualifiedName' && n.left.name === 'Stripe' && n.right.name === 'Event') facts.stripeType = true; });
  };

  /** The value of obj.key, noting what the read means. */
  const property = (object, key, state) => {
    const k = String(key);
    if (k.toLowerCase() === 'stripe-signature') { facts.sigRead = true; return value(['sig']); }
    if (OTHER_PROVIDER_HEADER.test(k)) facts.otherProvider = true;
    if (object.props?.has(k)) return object.props.get(k);
    if (has(object, 'ctx') && k === 'req') return value(['req']);
    if (has(object, 'ctx') && ['request'].includes(k)) return value(['req']);
    if (has(object, 'req')) {
      if (k === 'body' || k === 'rawBody') {
        facts.bodyRead = true;
        return value(['body', ...(k === 'body' && handler.jsonParsed ? ['parsed'] : [])]);
      }
      if (k === 'headers') return value(['headers']);
      return value(['input']); // the URL, the query string, cookies: the caller chose these too
    }
    if (has(object, 'input', 'headers')) return value(['input']);
    if (has(object, 'verified', 'body') && k === 'object') facts.dataObject ||= object.viaData === true;
    if (has(object, 'body')) {
      if (k === 'type') { consume('type', object, state); return value([...object.tags].filter((t) => t !== 'parsed'), { eventType: true }); }
      if (k === 'data') { consume('data', object, state); return value(object.tags, { viaData: true }); }
      return value(object.tags, { viaData: object.viaData });
    }
    if (has(object, 'verified', 'stripe', 'opaque')) return value(object.tags, { viaData: k === 'data' });
    return value([...object.tags].filter((t) => t === 'env'), object.ref ? { ref: null } : {});
  };

  // ---- calls

  /** Runs a project function with the given argument values. Updates state.guard with what the function establishes. */
  const call = (fn, args, state, frame, thisValue) => {
    const node = fn.node;
    const crossed = fn.file === frame.file ? frame.crossed : frame.crossed + 1;
    if (stack.has(node) || stack.size >= MAX_CALL_DEPTH) return NOTHING();
    if (crossed > MAX_FILES_DEEP) return unknownCall(args, state);
    stack.add(node);
    const before = state.guard;
    const env = fn.env ? new Map(fn.env) : new Map();
    const inner = { env, guard: state.guard, envArm: state.envArm, dead: false };
    const next = { file: fn.file, mod: fn.mod, crossed, exits: [] };
    node.params.forEach((p, i) => bind(p, p.type === 'RestElement' ? union(...args.slice(i)) : args[i] ?? NOTHING(), inner, next));
    if (node.returnType) noteType(node.returnType);
    if (node.body.type === 'BlockStatement') {
      const end = block(node.body.body, inner, next);
      if (!end.dead) next.exits.push({ value: NOTHING(), guard: end.guard, falsy: true, kind: end.kind ?? 'env' });
    } else {
      const v = settleReturned(evaluate(node.body, inner, next), inner, next);
      next.exits.push({ value: v, guard: inner.guard, falsy: false, kind: 'env' });
    }
    stack.delete(node);
    if (!next.exits.length) return NOTHING();
    const out = union(...next.exits.map((e) => e.value));
    noteMixed([out]);
    const yes = next.exits.filter((e) => e.guard === 'yes');
    const rest = next.exits.filter((e) => e.guard !== 'yes');
    if (yes.length && rest.length && rest.every((e) => e.falsy) && yes.every((e) => !e.falsy)) {
      // "return true when the check passed, false or null when it did not": the caller is protected once it tests the result.
      out.tags.add('gate');
    } else state.guard = next.exits.map((e) => e.guard).reduce((a, b) => worst(a, b, next.exits.some((e) => e.kind === 'req') ? 'req' : 'env'));
    // An async function protects its caller only once the caller awaits it.
    if ((node.async || next.promises) && (state.guard !== before || out.tags.has('gate'))) {
      out.established = state.guard;
      out.tags.add('pending');
      state.guard = before;
      facts.promised += 1;
    }
    return out;
  };

  /** What `await` does: a check that was only promised has now either passed or thrown. */
  const settle = (v, state) => {
    if (!has(v, 'pending')) return v;
    facts.awaited += 1;
    if (state.guard !== 'yes') state.guard = has(v, 'caught') && (v.established ?? 'yes') === 'yes' ? 'maybe-catch' : v.established ?? 'yes';
    return { ...v, tags: new Set([...v.tags].filter((t) => t !== 'pending' && t !== 'caught')) };
  };
  /** `return check()` hands the promise to the caller, who awaits it. */
  const settleReturned = (v, state, frame) => {
    if (has(v, 'pending')) frame.promises = true;
    return settle(v, state);
  };

  /** An inline or named callback passed to a call: run it for what it does, with values from the object it is called on. */
  const callback = (v, params, state, frame) => {
    if (!v.fn) return NOTHING();
    const copy = cloneState(state);
    return call(v.fn, params, copy, frame);
  };

  const evaluateCall = (node, state, frame) => {
    const callee = unwrap(node.callee);
    const kind = verificationKind(node);
    const name = dottedOf(callee) ?? '';
    const stripeRead = RETRIEVE.test(name);
    if (/(?:^|\.)(?:createHmac|computeHMACSignature|subtle\.(?:sign|verify))$/.test(name)) facts.ownCheck = true;
    if (stripeRead) suppress += 1;
    const args = node.arguments.map((a) => (a.type === 'SpreadElement' ? evaluate(a.argument, state, frame) : evaluate(a, state, frame)));
    if (stripeRead) suppress -= 1;

    if (kind) {
      facts.verified = true;
      if (args[0] && has(args[0], 'parsed')) facts.parsedBody = true;
      if (/Async$/.test(callee.type === 'Identifier' ? callee.name : propName(callee) ?? '')) {
        facts.promised += 1;
        return value([...(kind === 'event' ? ['verified'] : []), 'pending'], { established: 'yes' });
      }
      state.guard = 'yes';
      return kind === 'event' ? value(['verified']) : NOTHING();
    }
    if (stripeRead) {
      if (args.some((a) => has(a, 'body'))) facts.fetched = true;
      return value(['stripe']);
    }
    if (!/^(?:console\.|JSON\.|Buffer\.)/.test(name) && args.some(fromCaller)) facts.inputUsed = true;
    if (callee.type === 'Identifier' && /^(?:cookies|headers)$/.test(callee.name)) return value(['input']);
    if (!/^console\./.test(name)) for (const a of args) if (has(a, 'bodyid')) consume('data', a, state);

    if (callee.type === 'Import') return NOTHING();
    // Nuxt: the body and headers are read with helpers that take the event
    if (callee.type === 'Identifier' && handler.kind === 'event' && args[0] && has(args[0], 'req')) {
      if (/^(?:readRawBody|readBody|readValidatedBody)$/.test(callee.name)) {
        facts.bodyRead = true;
        return value(['body', ...(callee.name === 'readRawBody' ? [] : ['parsed'])]);
      }
      if (/^(?:getHeader|getRequestHeader)$/.test(callee.name) && node.arguments[1]?.type === 'StringLiteral') {
        if (node.arguments[1].value.toLowerCase() === 'stripe-signature') { facts.sigRead = true; return value(['sig']); }
        return NOTHING();
      }
      if (/^(?:getHeaders|getRequestHeaders)$/.test(callee.name)) return value(['headers']);
    }
    if (callee.type === 'Identifier') {
      if (callee.name === 'require') return NOTHING();
      const target = read(callee.name, frame, state);
      if (target.fn) return call(target.fn, args, state, frame);
      if (target.unreadable) { facts.unreadable = target.unreadable; return unknownCall(args, state); }
      if (target.external !== undefined) {
        if (/^(?:micro|raw-body|get-raw-body)$/.test(target.external)) { facts.bodyRead = true; return value(['body']); }
        if (NOT_VERIFIERS.test(target.external)) return NOTHING();
        return unknownCall(args, state);
      }
      if (target.ref?.node) {
        const made = project.deref(target.ref);
        if (made?.node && isFunction(made.node)) return call(made, args, state, frame);
        const wrapped = isCall(unwrap(target.ref.node)) ? unwrap(target.ref.node).arguments.map(unwrap).find(isFunction) : null;
        if (wrapped) return call({ ...target.ref, node: wrapped }, args, state, frame); // cache(async () => ...) and the like
      }
      if (callee.name === 'buffer') { facts.bodyRead = true; return value(['body']); }
      if (['String', 'Number', 'structuredClone'].includes(callee.name)) return union(...args);
      return NOTHING();
    }

    if (!isMember(callee)) {
      evaluate(callee, state, frame);
      return NOTHING();
    }
    const method = propName(callee);
    if (name === 'Promise.all') return union(...args);
    if (name === 'JSON.parse' || name === 'JSON.stringify' || name === 'Buffer.from' || name === 'Buffer.concat' || name === 'Object.assign') {
      const out = union(...args);
      return value([...out.tags].filter((t) => t !== 'headers'));
    }
    if ((method === 'get' || method === 'header') && node.arguments[0]?.type === 'StringLiteral') {
      const header = node.arguments[0].value;
      if (header.toLowerCase() === 'stripe-signature') { facts.sigRead = true; return value(['sig']); }
      if (OTHER_PROVIDER_HEADER.test(header)) facts.otherProvider = true;
    }
    const object = evaluate(callee.object, state, frame);
    if (method === 'includes' && unwrap(callee.object).type === 'ArrayExpression' && unwrap(callee.object).elements.some(eventLiteral)) { facts.eventCompare = true; noteRequestCompare(args[0]); }
    if (method === 'includes' && object.literal?.elements?.some(eventLiteral)) { facts.eventCompare = true; noteRequestCompare(args[0]); }
    if (has(object, 'req')) {
      if (['json', 'text', 'arrayBuffer', 'blob', 'formData'].includes(method)) { facts.bodyRead = true; return value(['body']); }
      if (method === 'clone') return object;
      if (method !== 'on') return value(['input']);
    }
    if (has(object, 'input', 'headers')) return value(['input']);
    // Promise chains and array helpers: run the callbacks with what they receive.
    if (['then', 'map', 'forEach', 'filter', 'find', 'some', 'every', 'reduce', 'flatMap', 'on', 'transaction', '$transaction'].includes(method)) {
      const given = has(object, 'req') ? value(['body']) : value([...object.tags].filter((t) => t !== 'pending'));
      // inside then() the promised check has passed
      const inside = method === 'then' && has(object, 'pending') ? { ...state, guard: object.established ?? 'yes' } : state;
      const results = args.map((a) => callback(a, method === 'reduce' ? [NOTHING(), given] : [given, NOTHING()], inside, frame));
      if (args.some((a) => a.fn)) return union(object, ...results);
    }
    if (method === 'catch' || method === 'finally') {
      if (method === 'catch' && contains(callee.object, verificationKind) && state.guard === 'yes') state.guard = 'maybe-catch';
      args.forEach((a) => callback(a, [NOTHING()], state, frame));
      return method === 'catch' && has(object, 'pending') ? { ...object, tags: new Set([...object.tags, 'caught']) } : object;
    }
    if (method === 'push' && callee.object.type === 'Identifier') {
      state.env.set(callee.object.name, union(object, ...args));
      return NOTHING();
    }
    if (has(object, 'body', 'sig', 'verified') && ['toString', 'join', 'trim', 'slice', 'split'].includes(method)) return object;
    if (['parse', 'parseAsync', 'safeParse', 'safeParseAsync'].includes(method) && args.some((a) => has(a, 'body'))) return union(...args);

    // A method of a project object, class instance or namespace import.
    let found = null;
    if (object.namespace) found = project.findExport(object.namespace, method);
    else if (object.props?.get(method)?.fn) return call(object.props.get(method).fn, args, state, frame);
    else if (object.ref) found = project.member(object.ref, method);
    else if (callee.object.type === 'ThisExpression' && frame.thisRef) found = project.member(frame.thisRef, method);
    if (found?.unreadable) { facts.unreadable = found.unreadable; return unknownCall(args, state); }
    if (found?.node) {
      const fn = project.deref(found);
      if (fn?.node && isFunction(fn.node)) return call(fn, args, state, frame);
    }
    if (object.external !== undefined && !NOT_VERIFIERS.test(object.external)) return unknownCall(args, state);
    for (const a of args) if (a.fn) callback(a, [NOTHING(), NOTHING()], state, frame);
    return NOTHING();
  };

  // ---- expressions

  /** An event name compared with a value that came in with the request (route-auth uses this to tell a receiver from a caller). */
  const noteRequestCompare = (v) => { facts.requestCompare ||= !!v && has(v, 'body', 'verified', 'opaque'); };
  const noteCompare = (literalSide, other, v) => {
    if (!eventLiteral(literalSide) || !(v.eventType || EVENT_SIDE.test(dottedOf(other) ?? ''))) return;
    if (EVENT_SIDE.test(dottedOf(other) ?? '')) facts.eventCompare = true;
    noteRequestCompare(v);
  };

  const evaluate = (node, state, frame) => {
    if (!node || (steps += 1) > MAX_STEPS) { facts.truncated ||= steps > MAX_STEPS; return NOTHING(); }
    switch (node.type) {
      case 'Identifier': return read(node.name, frame, state);
      case 'AwaitExpression': return settle(evaluate(node.argument, state, frame), state);
      case 'ParenthesizedExpression': case 'TSNonNullExpression': return evaluate(node.expression, state, frame);
      case 'TSAsExpression': case 'TSSatisfiesExpression': case 'TSTypeAssertion': noteType(node.typeAnnotation); return evaluate(node.expression, state, frame);
      case 'MemberExpression': case 'OptionalMemberExpression': {
        const key = propName(node) ?? (node.computed && node.property.type === 'StringLiteral' ? node.property.value : null);
        if (/^process\.env|^Deno\.env/.test(dottedOf(node) ?? '')) return value(['env']);
        const isId = key === 'id';
        if (isId) suppress += 1;
        const object = evaluate(node.object, state, frame);
        if (isId) suppress -= 1;
        if (node.computed && key === null) {
          evaluate(node.property, state, frame);
          return value(object.tags);
        }
        if (key === 'object' && unwrap(node.object) && (dottedOf(node.object) ?? '').endsWith('.data') && !has(object, 'stripe')) facts.dataObject ||= has(object, 'body', 'verified', 'opaque');
        const out = property(object, key, state);
        if (isId && has(out, 'body')) return value(['bodyid', ...out.tags]);
        return out;
      }
      case 'CallExpression': case 'OptionalCallExpression': {
        if (calleeName(node) === 'Deno.env.get') return value(['env']);
        return evaluateCall(node, state, frame);
      }
      case 'NewExpression': {
        const args = node.arguments.map((a) => evaluate(a, state, frame));
        if (node.callee.type === 'Identifier') {
          const target = read(node.callee.name, frame, state);
          if (target.external !== undefined && !NOT_VERIFIERS.test(target.external)) return unknownCall(args, state);
          if (target.ref) return value([], { ref: { node, file: frame.file, mod: frame.mod } });
        }
        return value(args.flatMap((a) => [...a.tags]).filter((t) => t === 'body' || t === 'input'));
      }
      case 'ArrowFunctionExpression': case 'FunctionExpression': return value([], { fn: { node, file: frame.file, mod: frame.mod, env: state.env } });
      case 'AssignmentExpression': {
        const v = evaluate(node.right, state, frame);
        if (node.left.type === 'Identifier') state.env.set(node.left.name, node.operator === '=' ? v : union(state.env.get(node.left.name), v));
        else if (node.left.type === 'ObjectPattern' || node.left.type === 'ArrayPattern') bind(node.left, v, state, frame);
        else {
          if (fromCaller(v)) facts.inputUsed = true;
          evaluate(node.left.object, state, frame);
        }
        return v;
      }
      case 'BinaryExpression': {
        const left = evaluate(node.left, state, frame);
        const right = evaluate(node.right, state, frame);
        if (['==', '===', '!=', '!=='].includes(node.operator)) {
          noteCompare(node.left, node.right, right);
          noteCompare(node.right, node.left, left);
          if (left.eventType && eventLiteral(node.right)) facts.eventCompare = true;
          return value([...left.tags, ...right.tags].filter((t) => t === 'sig' || t === 'env' || t === 'req'));
        }
        return union(left, right);
      }
      case 'LogicalExpression': {
        const left = evaluate(node.left, state, frame);
        const other = cloneState(state);
        const right = evaluate(node.right, other, frame);
        Object.assign(state, merge(cloneState(state), other, testKind(left)));
        return union(left, right);
      }
      case 'ConditionalExpression': {
        const test = evaluate(node.test, state, frame);
        const a = cloneState(state);
        const b = cloneState(state);
        const left = evaluate(node.consequent, a, frame);
        const right = evaluate(node.alternate, b, frame);
        Object.assign(state, merge(a, b, testKind(test)));
        noteMixed([union(left, right)]);
        return union(left, right);
      }
      case 'ObjectExpression': {
        const props = new Map();
        const all = [];
        for (const p of node.properties) {
          if (p.type === 'SpreadElement') { all.push(evaluate(p.argument, state, frame)); continue; }
          const v = p.type === 'ObjectMethod' ? value([], { fn: { node: p, file: frame.file, mod: frame.mod, env: state.env } }) : evaluate(p.value, state, frame);
          props.set(String(keyName(p.key)), v);
          all.push(v);
        }
        return value(union(...all).tags, { props });
      }
      case 'ArrayExpression': return union(...node.elements.map((e) => evaluate(e?.type === 'SpreadElement' ? e.argument : e, state, frame)));
      case 'TaggedTemplateExpression':
        if (node.quasi.expressions.map((e) => evaluate(e, state, frame)).some(fromCaller)) facts.inputUsed = true;
        return NOTHING();
      case 'TemplateLiteral': return union(...node.expressions.map((e) => evaluate(e, state, frame)));
      case 'UnaryExpression': {
        const v = evaluate(node.argument, state, frame);
        return value([...v.tags].filter((t) => t === 'sig' || t === 'env' || t === 'req' || t === 'gate' || t === 'verified'));
      }
      case 'SequenceExpression': return node.expressions.map((e) => evaluate(e, state, frame)).pop();
      case 'UpdateExpression': case 'SpreadElement': return evaluate(node.argument, state, frame);
      case 'JSXElement': case 'JSXFragment': return NOTHING();
      default: return NOTHING();
    }
  };

  const testKind = (test) => (has(test, 'sig', 'req', 'body', 'headers', 'opaque') ? 'req' : 'env');

  /** Which branch of a test is only reached after a successful check: 'then', 'else' or null. */
  const gateSide = (test, state, frame) => {
    let n = unwrap(test);
    let negated = false;
    while (n?.type === 'UnaryExpression' && n.operator === '!') { negated = !negated; n = unwrap(n.argument); }
    const v = n?.type === 'Identifier' ? state.env.get(n.name) : isCall(n) ? test.gateValue : null;
    if (!v || has(v, 'pending')) return null; // a promise is always truthy
    const passed = has(v, 'gate') || (has(v, 'verified') && !has(v, 'body', 'opaque'));
    return passed ? (negated ? 'else' : 'then') : null;
  };

  // ---- statements

  const block = (statements, state, frame) => {
    let current = state;
    for (const s of statements) if (s.type === 'FunctionDeclaration' && s.id) current.env.set(s.id.name, value([], { fn: { node: s, file: frame.file, mod: frame.mod, env: current.env } }));
    for (const s of statements) {
      if (current.dead) break;
      current = execute(s, current, frame);
    }
    return current;
  };

  const literalTruth = (n) => (n?.type === 'BooleanLiteral' ? n.value : n?.type === 'NumericLiteral' ? n.value !== 0 : null);

  const execute = (node, state, frame) => {
    if (!node || (steps += 1) > MAX_STEPS) { facts.truncated ||= steps > MAX_STEPS; return state; }
    switch (node.type) {
      case 'BlockStatement': return block(node.body, state, frame);
      case 'ExpressionStatement': evaluate(node.expression, state, frame); return state;
      case 'VariableDeclaration':
        for (const d of node.declarations) bind(d.id, d.init ? evaluate(d.init, state, frame) : NOTHING(), state, frame);
        return state;
      case 'ReturnStatement': {
        const v = node.argument ? settleReturned(evaluate(node.argument, state, frame), state, frame) : NOTHING();
        frame.exits.push({ value: v, guard: state.guard, falsy: isFalsyLiteral(node.argument), kind: state.kind ?? 'env' });
        return { ...state, dead: true };
      }
      case 'ThrowStatement': evaluate(node.argument, state, frame); return { ...state, dead: true };
      case 'IfStatement': {
        const truth = literalTruth(node.test);
        if (truth !== null) return truth ? execute(node.consequent, state, frame) : node.alternate ? execute(node.alternate, state, frame) : state;
        const test = evaluate(node.test, state, frame);
        const side = gateSide(node.test, state, frame) ?? (has(test, 'gate') && !has(test, 'pending') ? (unwrap(node.test).operator === '!' ? 'else' : 'then') : null);
        const kind = testKind(test);
        const armFlag = kind === 'env' && has(test, 'env');
        const yes = { ...cloneState(state), kind, envArm: state.envArm || armFlag };
        const no = { ...cloneState(state), kind, envArm: state.envArm || armFlag };
        if (side === 'then') yes.guard = 'yes';
        if (side === 'else') no.guard = 'yes';
        const a = execute(node.consequent, yes, frame);
        const b = node.alternate ? execute(node.alternate, no, frame) : no;
        const out = merge(a, b, kind);
        noteMixed(out.env.values());
        const result = { ...out, envArm: state.envArm, kind: state.kind };
        // if (flag) { verify(); ...; return } and then code that runs without it
        if (!side && state.guard !== 'yes' && result.guard === state.guard && ((a.dead && a.guard === 'yes') || (b.dead && b.guard === 'yes'))) result.guard = `cond-${kind}`;
        if (a.dead !== b.dead) result.kind = kind;
        return result;
      }
      case 'SwitchStatement': {
        const subject = evaluate(node.discriminant, state, frame);
        if (node.cases.some((c) => eventLiteral(c.test)) && (subject.eventType || EVENT_SIDE.test(dottedOf(node.discriminant) ?? ''))) { facts.eventCompare = true; noteRequestCompare(subject); }
        let result = node.cases.some((c) => !c.test) ? null : state;
        for (const c of node.cases) {
          const arm = block(c.consequent.filter((s) => s.type !== 'BreakStatement'), cloneState(state), frame);
          result = result ? merge(result, arm, testKind(subject)) : arm;
        }
        return result ?? state;
      }
      case 'TryStatement': {
        const start = cloneState(state);
        const tried = execute(node.block, cloneState(state), frame);
        let result = tried;
        if (node.handler) {
          const entry = cloneState(start);
          for (const [k, v] of tried.env) if (entry.env.has(k)) entry.env.set(k, v);
          if (node.handler.param) bind(node.handler.param, NOTHING(), entry, frame);
          const caught = execute(node.handler.body, entry, frame);
          if (!caught.dead) {
            const verifiedInTry = tried.guard === 'yes' && start.guard !== 'yes';
            result = tried.dead ? caught : merge(tried, caught, 'env');
            if (verifiedInTry && caught.guard !== 'yes') {
              const mayExit = contains(node.handler.body, (n) => n.type === 'ReturnStatement' || n.type === 'ThrowStatement');
              result.guard = mayExit ? 'maybe-catch' : 'swallowed';
            }
          }
        }
        if (node.finalizer) {
          const after = execute(node.finalizer, { ...cloneState(result), dead: false }, frame);
          result = { ...after, dead: after.dead || result.dead };
        }
        return result;
      }
      case 'ForOfStatement': case 'ForInStatement': {
        const source = evaluate(node.right, state, frame);
        const item = has(source, 'req') ? value(['body']) : value(source.tags);
        bind(node.left.declarations?.[0]?.id ?? node.left, item, state, frame);
        return merge(state, execute(node.body, cloneState(state), frame), 'env');
      }
      case 'ForStatement': case 'WhileStatement': case 'DoWhileStatement': {
        if (node.init) execute(node.init, state, frame);
        if (node.test) evaluate(node.test, state, frame);
        const body = execute(node.body, cloneState(state), frame);
        return merge(state, { ...body, dead: false }, 'env');
      }
      case 'LabeledStatement': return execute(node.body, state, frame);
      default: return state;
    }
  };

  // ---- the entry point

  const run = () => {
    const fn = handler.fn;
    let paramsTags = handler.kind === 'server' || handler.kind === 'edge' || handler.kind === 'app' || handler.kind === 'pages' ? 'req' : null;
    // Wrappers: a project wrapper that verifies hands the handler a checked event; an unknown package wrapper may do so.
    let verifiedByWrapper = false;
    let opaqueWrapper = false;
    for (const { call: wrapper, ref } of handler.wrappers ?? []) {
      const callee = unwrap(wrapper.callee);
      const root = dottedOf(callee)?.split('.')[0];
      const found = root ? project.lookup(ref.file, ref.mod, root) : null;
      if (found?.external !== undefined && !NOT_VERIFIERS.test(found.external)) opaqueWrapper = true;
      else if (found?.node) {
        const target = project.deref(found);
        if (target?.node && contains(target.node, () => false) === false && reachesVerification(project, target, 0)) verifiedByWrapper = true;
      } else if (found?.unreadable) facts.unreadable = found.unreadable;
    }
    if (handler.unreadable) facts.unreadable = handler.unreadable;
    if (handler.opaque && !NOT_VERIFIERS.test(handler.opaque)) facts.opaque = true;
    if (!fn) {
      if (opaqueWrapper) facts.opaque = true;
      if (verifiedByWrapper) facts.verified = true;
      return;
    }
    const state = { env: new Map(), guard: 'no', envArm: false, dead: false };
    const frame = { file: fn.file, mod: fn.mod, crossed: fn.file === handler.file ? 0 : 1, exits: [] };
    let args = fn.node.params.map((p, i) => {
      if (i === 0 && handler.kind === 'context') return value(['ctx']); // SvelteKit, Astro, Remix: ({ request })
      if (i === 0) return value([handler.kind === 'server' && !REQUEST_NAME.test(p.name ?? '') && fn.node.params.length === 1 ? 'ctx' : paramsTags, 'req'].filter(Boolean));
      return p.type === 'Identifier' && REQUEST_NAME.test(p.name) ? value(['req']) : NOTHING();
    });
    if (verifiedByWrapper) { facts.verified = true; state.guard = 'yes'; args = fn.node.params.map(() => value(['verified'])); }
    else if (opaqueWrapper) { facts.opaque = true; state.guard = 'opaque'; args = fn.node.params.map(() => value(['opaque'])); }
    stack.add(fn.node);
    fn.node.params.forEach((p, i) => bind(p, args[i] ?? NOTHING(), state, frame));
    if (fn.node.body.type === 'BlockStatement') block(fn.node.body.body, state, frame);
    else evaluate(fn.node.body, state, frame);
  };

  run();
  return facts;
}

/** True when the function, or a project function it calls (two files deep), contains a signature verification call. */
function reachesVerification(project, ref, depth, seen = new Set()) {
  if (!ref?.node || seen.has(ref.node) || depth > MAX_FILES_DEEP) return false;
  seen.add(ref.node);
  const calls = [];
  walk(ref.node, (n) => { if (isCall(n)) calls.push(n); });
  return calls.some((c) => {
    if (verificationKind(c)) return true;
    const callee = unwrap(c.callee);
    if (callee.type !== 'Identifier') return false;
    const found = project.lookup(ref.file, ref.mod, callee.name);
    return found?.node ? reachesVerification(project, project.deref(found), depth + (found.file === ref.file ? 0 : 1), seen) : false;
  });
}

// ---------------------------------------------------------------- the verdict

const STRIPE_WEBHOOK_PATH = (handler) => {
  const where = `${handler.file} ${handler.path ?? ''}`.toLowerCase();
  return where.includes('stripe') && /webhook/.test(where);
};

/** { state: 'safe' | 'vulnerable' | 'unverified', why }. */
export function judge(handler, facts) {
  const hinted = STRIPE_WEBHOOK_PATH(handler) && facts.bodyRead;
  const named = facts.sigRead || facts.dataObject || facts.stripeType || facts.verified || (facts.eventCompare && !facts.otherProvider);
  if (!named && !hinted) return { state: 'safe' };
  // A signed-in app route that compares body.type with 'invoice.paid' is not a webhook: nothing but that name points to Stripe.
  if (facts.signedIn && !facts.sigRead && !facts.dataObject && !facts.stripeType && !facts.verified && !hinted) return { state: 'safe' };

  const bad = [];
  const maybe = [];
  for (const c of facts.consumed) {
    if (c.guard === 'opaque') maybe.push('hidden');
    // A check that a setting or the request can switch off fails open.
    else if (c.mixed && c.guard !== 'swallowed') bad.push({ kind: c.kind, why: 'bypass' });
    else if (BAD_GUARDS.includes(c.guard)) bad.push({ kind: c.kind, why: c.guard === 'swallowed' ? 'swallowed' : facts.verified ? 'bypass' : 'none' });
    else if (c.guard === 'maybe-catch') maybe.push('skippable');
    else bad.push({ kind: c.kind, why: 'bypass' });
  }
  if (bad.length) {
    if (facts.fetched && bad.every((b) => b.kind === 'type')) return { state: 'unverified', why: 'fetchback' };
    if (facts.unreadable) return { state: 'unverified', why: 'unreadable' };
    if (facts.ownCheck && facts.sigRead) return { state: 'unverified', why: 'owncheck' };
    if (facts.promised > facts.awaited && bad.some((b) => b.why === 'bypass')) return { state: 'vulnerable', why: 'unawaited' };
    const order = ['swallowed', 'bypass', 'none'];
    return { state: 'vulnerable', why: order.find((w) => bad.some((b) => b.why === w)) };
  }
  if (facts.mixed) return { state: 'vulnerable', why: 'bypass' };
  if (maybe.length) return { state: 'unverified', why: ['skippable', 'conditional', 'hidden'].find((w) => maybe.includes(w)) };
  if (facts.parsedBody) return { state: 'unverified', why: 'parsedbody' };
  if (facts.verified) return { state: 'safe' };
  if (facts.ownCheck && facts.sigRead) return { state: 'unverified', why: 'owncheck' };
  if (facts.unreadable) return { state: 'unverified', why: 'unreadable' };
  if (facts.opaque) return { state: 'unverified', why: 'hidden' };
  if (facts.truncated) return { state: 'unverified', why: 'toobig' };
  if (facts.fetched) return { state: 'safe' };
  return facts.sigRead || (facts.stripeType && facts.bodyRead) || hinted ? { state: 'vulnerable', why: 'none' } : { state: 'safe' };
}
