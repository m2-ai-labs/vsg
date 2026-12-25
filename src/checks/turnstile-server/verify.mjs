// Finds the calls that ask a CAPTCHA provider about a token, and follows each answer to see whether anything acts on it.
// Syntax trees only; nothing from the project is run.
import { directivesOf, isFunction, unwrap, walk } from '../_lib/js-ast.mjs';
import { keyName } from '../_lib/resolve.mjs';
import { chainNames, exits, isCall, isMember, lookup, propName, walkFlow } from '../_lib/caller-flow.mjs';

const URLS = [
  ['turnstile', /challenges\.cloudflare\.com\/turnstile\/v0\/siteverify/],
  ['recaptcha', /(?:google\.com|recaptcha\.net)\/recaptcha\/api\/siteverify|recaptchaenterprise\.googleapis\.com/],
  ['hcaptcha', /hcaptcha\.com\/siteverify/],
];
const HELPERS = /^(?:verify|validate)TurnstileToken$/;
const PREFILTER = /siteverify|recaptchaenterprise|recaptcha-enterprise|TurnstileToken/;

/** The provider whose verify address a call is given, following constants. */
function providerOf(project, module, node, depth = 0, seen = new Set()) {
  let hit = null;
  walk(node, (n) => {
    if (hit || isFunction(n)) return false;
    const text = n.type === 'StringLiteral' ? n.value : n.type === 'TemplateElement' ? n.value.raw : null;
    if (text !== null) hit = URLS.find(([, re]) => re.test(text))?.[0] ?? null;
    else if (n.type === 'Identifier' && depth < 3 && !seen.has(n.name)) {
      seen.add(n.name);
      let value = null;
      walk(module.program, (x) => {
        if (!value && x.type === 'VariableDeclarator' && x.id.name === n.name) value = { node: x.init, module };
        return !value;
      });
      value ??= module.imports.has(n.name) ? lookup(project, module, n.name) : null;
      // only plain values: following a function or a call result would find the address inside unrelated code
      const plain = unwrap(value?.node);
      // an env fallback, a choice, or a settings object holds the address as plainly as a string does
      if (plain && ['StringLiteral', 'TemplateLiteral', 'BinaryExpression', 'Identifier', 'NewExpression', 'LogicalExpression', 'ConditionalExpression', 'ObjectExpression', 'MemberExpression'].includes(plain.type)) hit = providerOf(project, value.module, plain, depth + 1, seen);
    }
    return true;
  });
  return hit;
}

function providerOfClient(project, module, root, args) {
  let base = null;
  walk(module.program, (x) => {
    if (!base && x.type === 'VariableDeclarator' && x.id.name === root) walk(x.init, (p) => { if (p.type === 'ObjectProperty' && keyName(p.key) === 'baseURL' && p.value.type === 'StringLiteral') base = p.value.value; return !base; });
    return !base;
  });
  const path = args.find((a) => a.type === 'StringLiteral' && /siteverify/.test(a.value)).value;
  return base ? URLS.find(([, re]) => re.test(`${base.replace(/\/$/, '')}/${path.replace(/^\//, '')}`))?.[0] ?? null : null;
}

/** Every call that verifies a token: [{ module, node, ancestors, provider }]. */
export function verifyCalls(project, files, texts, bad) {
  const out = [];
  const withUrl = files.filter((f) => PREFILTER.test(texts.get(f)));
  // a file that imports the address from a constants file has no "siteverify" of its own
  const importing = files.filter((f) => !withUrl.includes(f) && [...texts.get(f).matchAll(/from\s*['"]([^'"]+)['"]/g)].some((m) => {
    const hit = project.resolve(f, m[1]);
    return hit.file && withUrl.includes(hit.file);
  }));
  for (const file of [...withUrl, ...importing].sort()) {
    const module = project.load(file);
    if (!module) { bad.add(file); continue; }
    walkFlow(module.program, (n, _conds, ancestors) => {
      if (!isCall(n) && !(n.type === 'NewExpression' && n.callee.name === 'Request')) return true;
      const names = chainNames(n.callee);
      const name = names.at(-1);
      let provider = null;
      if (name === 'createAssessment' && /recaptcha-enterprise/.test(texts.get(file))) provider = 'recaptcha';
      else if (HELPERS.test(name ?? '') && n.callee.type === 'Identifier') {
        // a project helper is judged by the call inside it; a package helper is the call
        const imp = module.imports.get(name);
        if (imp && !project.resolve(file, imp.source).file) provider = 'turnstile';
      } else if (!/^(?:then|catch|finally|log|info|warn|error|includes|startsWith|push|set|get)$/.test(name ?? '') && !n.arguments.some((a) => isFunction(a))) {
        for (const arg of n.arguments) provider ??= providerOf(project, module, arg);
        // const api = axios.create({ baseURL: '.../turnstile/v0' }); api.post('/siteverify', ...)
        if (!provider && isMember(n.callee) && n.arguments.some((a) => a.type === 'StringLiteral' && /siteverify/.test(a.value))) provider = providerOfClient(project, module, names[0], n.arguments);
      }
      if (!provider) return true;
      // new URL(...) or JSON building inside the real call is not a second call
      const outer = out.at(-1);
      if (outer?.module === module && ancestors.includes(outer.node)) return true;
      if (/^(?:URL|URLSearchParams)$/.test(name ?? '')) return true;
      out.push({ module, node: n, ancestors: [...ancestors], provider });
      return true;
    });
  }
  return out;
}

const NOT_THE_ANSWER = /^(?:ok|status|statusText|headers)$/;
const RESPONDERS = /^(?:json|send|end|write|stringify|Response|NextResponse)$/;

/** True when the branches of an if only write to the log. */
const onlyLogs = (s) => {
  if (!s) return true;
  if (s.type === 'BlockStatement') return s.body.every(onlyLogs);
  if (s.type !== 'ExpressionStatement') return false;
  const e = unwrap(s.expression);
  return isCall(e) && /^(?:console|logger|log|Sentry)$/.test(chainNames(e.callee)[0] ?? '');
};

/**
 * What happens to the value that `call` produces inside `scope`: a set of 'tested', 'returned', 'echoed', 'passed'.
 * An empty set means nothing ever looks at it.
 */
function fate(scope, call, ancestors) {
  const uses = new Set();
  uses.gates = [];
  // the whole expression the call is part of: await, .json(), .data, .then(...)
  let value = call;
  let i = ancestors.length - 1;
  const callbacks = [];
  for (; i >= 0; i--) {
    const p = ancestors[i];
    if (['AwaitExpression', 'ParenthesizedExpression', 'TSAsExpression', 'TSNonNullExpression', 'TSSatisfiesExpression'].includes(p.type)) value = p;
    else if (isMember(p) && p.object === value) {
      if (NOT_THE_ANSWER.test(propName(p) ?? '')) return uses;
      value = p;
    } else if (isCall(p) && p.callee === value) {
      if (chainNames(p.callee).at(-1) === 'then') callbacks.push(...p.arguments.slice(0, 1).filter(isFunction));
      value = p;
    } else break;
  }
  const tainted = new Set();
  const mark = (pattern) => walk(pattern, (x) => {
    if (x.type === 'ObjectProperty') { if (!NOT_THE_ANSWER.test(keyName(x.key) ?? '')) mark(x.value); return false; }
    if (x.type === 'Identifier') tainted.add(x.name);
    return true;
  });
  // the last step of a .then chain that only converts the response still hands the answer on
  const chained = callbacks.filter((fn) => !(fn.body.type !== 'BlockStatement' && /\.(?:json|text)$/.test(chainNames(fn.body.callee ?? fn.body).join('.'))));
  for (const fn of chained) for (const p of fn.params) mark(p);

  const parent = ancestors[i];
  if (parent?.type === 'VariableDeclarator') mark(parent.id);
  else if (parent?.type === 'AssignmentExpression') mark(parent.left);
  // used where it stands
  else if (!chained.length || parent?.type === 'ReturnStatement') classifyUse(uses, value, ancestors.slice(0, i + 1));

  for (let grew = true; grew;) {
    grew = false;
    walk(scope, (n) => {
      if (n.type !== 'VariableDeclarator' && n.type !== 'AssignmentExpression') return true;
      const from = n.init ?? n.right;
      const to = n.id ?? n.left;
      let touches = false;
      walk(from, (x) => {
        if (isMember(x) && NOT_THE_ANSWER.test(propName(x) ?? '')) return false;
        if (x.type === 'Identifier' && tainted.has(x.name)) touches = true;
        return !touches && !isFunction(x);
      });
      if (touches) { const before = tainted.size; mark(to); if (tainted.size > before) grew = true; }
      return true;
    });
  }
  walkFlow(scope, (n, _conds, above) => {
    const parentNode = above.at(-1);
    if (n.type !== 'Identifier' || !tainted.has(n.name)) return true;
    if ((parentNode?.type === 'VariableDeclarator' && parentNode.id === n) || (isMember(parentNode) && parentNode.property === n && !parentNode.computed)) return true;
    if (parentNode?.type === 'ObjectProperty' && (above.at(-2)?.type === 'ObjectPattern' || (parentNode.key === n && !parentNode.shorthand))) return true;
    if (isFunction(parentNode) && parentNode.params.includes(n)) return true;
    let at = n;
    let k = above.length - 1;
    while (k >= 0 && isMember(above[k]) && above[k].object === at) {
      if (NOT_THE_ANSWER.test(propName(above[k]) ?? '')) return true;
      at = above[k--];
    }
    classifyUse(uses, at, above.slice(0, k + 1));
    return true;
  });
  return uses;
}

/** True when `name` holds the provider's whole answer (an object, so always truthy), not one of its fields. */
function wholeAnswer(scope, name) {
  let whole = false;
  walk(scope, (n) => {
    if (n.type !== 'VariableDeclarator' || n.id.name !== name) return true;
    let v = unwrap(n.init);
    if (v?.type === 'AwaitExpression') v = unwrap(v.argument);
    if (isCall(v) && isMember(v.callee) && propName(v.callee) === 'json') whole = true;
    // fetch(...).then((r) => r.json())
    const last = isCall(v) && chainNames(v.callee).at(-1) === 'then' ? v.arguments[0] : null;
    if (isFunction(last) && isCall(last.body) && chainNames(last.body.callee).at(-1) === 'json') whole = true;
    return true;
  });
  return whole;
}

/** Adds to `uses` what the surroundings of `node` do with it. */
function classifyUse(uses, node, above) {
  let child = node;
  for (let i = above.length - 1; i >= 0; i--) {
    const p = above[i];
    if ((p.type === 'IfStatement' || p.type === 'ConditionalExpression') && p.test === child) {
      if (p.type === 'ConditionalExpression' || !onlyLogs(p.consequent) || !onlyLogs(p.alternate)) uses.add('tested');
      else return;
      if (p.type === 'IfStatement') uses.gates?.push({ node: p, above: above.slice(0, i), value: node });
      return;
    }
    if ((p.type === 'WhileStatement' && p.test === child) || (p.type === 'SwitchStatement' && p.discriminant === child)) { uses.add('tested'); return; }
    if (p.type === 'ReturnStatement' || (p.type === 'ArrowFunctionExpression' && p.body === child)) { uses.add('returned'); return; }
    if (isCall(p) || p.type === 'NewExpression') {
      if (p.callee !== child) {
        const names = chainNames(p.callee);
        if (/^(?:console|logger|log|Sentry)$/.test(names[0] ?? '')) return;
        if (/^(?:assert|invariant|ok)$/.test(names.at(-1) ?? '')) uses.add('tested');
        else uses.add(RESPONDERS.test(names.at(-1) ?? '') ? 'echoed' : 'passed');
        return;
      }
    }
    if (p.type === 'ObjectProperty' || p.type === 'ArrayExpression') {
      // part of a bigger value: see where that goes
      child = p;
      continue;
    }
    if (p.type === 'ExpressionStatement') return;
    if (p.type === 'VariableDeclarator') return; // followed as a new name
    if (isFunction(p) || p.type === 'BlockStatement' || p.type === 'Program') return;
    child = p;
  }
}

const HTTP = /^(?:GET|POST|PUT|PATCH|DELETE|default|handler|onRequest\w*|fetch|action|middleware)$/;
// called by the framework before the handler: stopping is their job, the work happens elsewhere
const BEFORE_HANDLER = /^(?:canActivate|preHandler|preValidation|middleware)$/;

// ---- what stands before and after a place in a function ----

const RESPONSE_ROOT = /^(?:console|logger|log|Sentry|JSON|Math|String|Number|Object|Array|Boolean|Date|URL|URLSearchParams|FormData|Response|res|reply|z|Promise)$/;
const NOT_AN_ACTION = /^(?:json|text|formData|get|getAll|parse|safeParse|parseAsync|append|toString|trim|includes|join|map|filter|split|startsWith|status|send|sendStatus|redirect|fail|end|cookies|headers|entries|fromEntries|setHeader|fetchSiteverify)$/;
const CHANGES = /^(?:insert\w*|create(?!Client|Hash|Hmac|Transport|Assessment|Error)\w*|save\w*|send(?!Status)\w*|signUp|register\w*|update(?!d)\w*|upsert\w*|delete\w*|publish\w*|add(?!EventListener)[A-Z]\w*)$/;

/** True when one of these statements does work beyond answering the request or writing to the log. */
function acts(statements, strict = false) {
  let found = false;
  for (const s of statements) {
    walk(s, (n) => {
      if (found || (isFunction(n) && n.type === 'FunctionDeclaration')) return false;
      if (!isCall(n)) return true;
      const names = chainNames(n.callee);
      const name = names.at(-1) ?? '';
      if (name === 'next') { found = !strict; return !found; }
      if (name === 'send' ? /^(?:res|reply|c|ctx)$/.test(names[0] ?? '') : NOT_AN_ACTION.test(name)) return true;
      if (/^(?:console|logger|log|Sentry)$/.test(names[0] ?? '')) return true;
      if (strict) found = CHANGES.test(name) && !/^(?:axios|URLSearchParams|FormData|res|reply)$/.test(names[0] ?? '');
      else found = !RESPONSE_ROOT.test(names[0] ?? '');
      return !found;
    });
  }
  return found;
}

/** The statements before and after a node inside its function, and the ifs and try blocks around it. */
function surroundings(node, above) {
  const out = { before: [], after: [], guards: [], tries: [] };
  let child = node;
  for (let i = above.length - 1; i >= 0; i--) {
    const p = above[i];
    if (isFunction(p)) {
      const parent = above[i - 1];
      if (!(isCall(parent) && /^(?:then|catch|finally)$/.test(chainNames(parent.callee).at(-1) ?? ''))) break;
    }
    const list = p.type === 'BlockStatement' || p.type === 'Program' ? p.body : p.type === 'SwitchCase' ? p.consequent : null;
    if (list) {
      const at = list.indexOf(child);
      if (at >= 0) { out.before.unshift(...list.slice(0, at)); out.after.push(...list.slice(at + 1)); }
    }
    if ((p.type === 'IfStatement' || p.type === 'ConditionalExpression') && p.test !== child) out.guards.push({ test: p.test, truth: p.consequent === child, other: p.consequent === child ? p.alternate : p.consequent });
    if (p.type === 'LogicalExpression' && p.right === child && p.operator !== '??') out.guards.push({ test: p.left, truth: p.operator === '&&', other: null });
    if (p.type === 'TryStatement' && p.block === child) out.tries.push({ node: p, at: i });
    child = p;
  }
  return out;
}

/** What a condition around the check depends on: 'optional' (the caller can leave it out), 'skips' (a setting can), or null. */
function skippable(test, truth) {
  const names = [];
  let devOnly = false;
  walk(test, (n) => {
    if (n.type === 'Identifier' || n.type === 'StringLiteral') names.push(n.name ?? n.value);
    return true;
  });
  const words = names.join(' ');
  if (/NODE_ENV|VERCEL_ENV|\bisDev|isProd|\bproduction\b|\bdevelopment\b/i.test(words)) devOnly = true;
  if (devOnly) return null;
  if (/process|\benv\b|secret|_KEY|enabled|disabled|skip|configured/i.test(words)) return 'skips';
  // if (request.method === 'POST') and form-intent switches choose what runs, they do not skip the check
  const plain = unwrap(test).type === 'UnaryExpression' ? unwrap(test).argument : unwrap(test);
  if ((plain.type === 'Identifier' || isMember(plain) || isCall(plain)) && /token|captcha|turnstile|response/i.test(words)) return 'optional';
  return null;
}

/** 'late', 'swallowed', 'optional', 'skips' or null: what undoes a check standing at this node. */
function undone(node, above) {
  const around = surroundings(node, above);
  if (acts(around.before, true)) return 'late';
  for (const { node: attempt, at } of around.tries) {
    const handler = attempt.handler?.body;
    if (handler && !exits(handler) && acts(surroundings(attempt, above.slice(0, at)).after)) return 'swallowed';
  }
  for (const g of around.guards) {
    const why = skippable(g.test, g.truth);
    // if (token) { check } save(): with no token the save still happens
    if (why && !(g.other && exits(g.other)) && acts(around.after.filter((s) => s.type !== 'ReturnStatement'))) return why;
  }
  // if (!secret) return true; if (!token) next(); before the check
  for (const s of around.before) {
    if (s.type !== 'IfStatement') continue;
    let passes = false;
    walk(s.consequent, (n) => {
      if (n.type === 'ReturnStatement' && n.argument) {
        const v = unwrap(n.argument);
        if ((v.type === 'BooleanLiteral' && v.value) || (v.type === 'ObjectExpression' && v.properties.some((p) => keyName(p.key) === 'success' && p.value?.value === true))) passes = true;
      }
      if (isCall(n) && n.callee.name === 'next' && !n.arguments.length) passes = true;
      return !isFunction(n);
    });
    const why = passes ? skippable(s.test, true) : null;
    if (why) return why;
  }
  return null;
}

/** Which branch of a test means the check failed: true when it is the first one. */
function failsWhenTrue(test) {
  const t = unwrap(test);
  if (t.type === 'UnaryExpression' && t.operator === '!') return !failsWhenTrue(t.argument);
  if (t.type === 'LogicalExpression') return failsWhenTrue(t.operator === '||' ? t.left : t.left);
  if (t.type === 'BinaryExpression') {
    const literal = [t.left, t.right].find((x) => x.type === 'BooleanLiteral');
    if (literal) return (t.operator.startsWith('!')) === literal.value;
    if (/^[<>]/.test(t.operator)) return (t.operator.startsWith('<')) === (t.left.type !== 'NumericLiteral');
    if (t.operator.startsWith('!')) return true;
  }
  return false;
}

const ANSWER_FIELDS = /^(?:success|score|action|hostname|valid|ok|passed|isValid|verified|data|tokenProperties|riskAnalysis|challenge_ts)$/;

/**
 * Does a tested if stop the request when the check fails? 'enforced', or why not: 'open', 'object', 'field', 'late', 'swallowed',
 * 'optional', 'skips', 'helper', 'value' (a helper that returns the verdict, for its callers to act on).
 */
function judgeGate(scope, gate, entry) {
  const { node: statement, above } = gate;
  const test = unwrap(statement.test);
  const bare = test.type === 'UnaryExpression' && test.operator === '!' ? unwrap(test.argument) : test;
  if (bare.type === 'Identifier' && wholeAnswer(scope, bare.name)) return 'object';
  const fields = [];
  walk(test, (n) => { if (isMember(n) && !n.computed) fields.push(propName(n)); return true; });
  if (fields.length && !fields.some((f) => ANSWER_FIELDS.test(f ?? '') || /success|valid|pass|human|verif/i.test(f ?? ''))) return 'field';

  const failTrue = failsWhenTrue(test);
  const failure = failTrue ? statement.consequent : statement.alternate;
  const success = failTrue ? statement.alternate : statement.consequent;
  const around = surroundings(statement, above);
  const before = undone(statement, above);
  let stops = !!failure && exits(failure);
  let thrown = false;
  let unknown = false;
  let flags = [];
  if (failure) {
    walk(failure, (n) => {
      if (n.type === 'ThrowStatement') thrown = true;
      if (n.type === 'AssignmentExpression') flags.push(chainNames(n.left).at(-1));
      if (isCall(n)) {
        const names = chainNames(n.callee);
        if (/^(?:throw|abort|halt)$/.test(names.at(-1) ?? '')) stops = true;
        else if (!/^(?:console|logger|log|Sentry|res|reply)$/.test(names[0] ?? '') && !NOT_AN_ACTION.test(names.at(-1) ?? '') && names.at(-1) !== 'next') unknown = true;
      }
      return !isFunction(n);
    });
  }
  if (stops) {
    if (before) return before;
    // a throw inside try { } whose catch carries on stops nothing
    if (thrown) {
      for (const { node: attempt, at } of around.tries) {
        const handler = attempt.handler?.body;
        if (handler && !exits(handler) && acts(surroundings(attempt, above.slice(0, at)).after)) return 'swallowed';
      }
    }
    const work = acts([...around.after, ...(success ? [success] : [])]);
    if (entry === 'verifier' && !work) return 'echoed';
    if (entry === 'helper' && !thrown) return 'value';
    return 'enforced';
  }
  // no way out on failure: the work has to sit inside the success branch
  if (success && !acts(around.after)) return before ?? (entry === 'helper' ? 'value' : 'enforced');
  // a flag set here and tested further down
  flags = flags.filter(Boolean);
  if (flags.length && around.after.some((s) => s.type === 'IfStatement' && exits(s.consequent) && flags.some((f) => { let hit = false; walk(s.test, (n) => { if ((n.type === 'Identifier' && n.name === f)) hit = true; return !hit; }); return hit; }))) return before ?? 'enforced';
  return unknown ? 'helper' : 'open';
}

/** The innermost function around a node, with the name it is known by. */
function enclosing(module, ancestors) {
  for (let i = ancestors.length - 1; i >= 0; i--) {
    const fn = ancestors[i];
    if (!isFunction(fn)) continue;
    const parent = ancestors[i - 1];
    // callbacks of then, map and try helpers belong to the function around them
    if (isCall(parent) && /^(?:then|catch|map|forEach|finally)$/.test(chainNames(parent.callee).at(-1) ?? '')) continue;
    // exports.handler = async ..., module.exports = async ...
    const assigned = parent?.type === 'AssignmentExpression' ? chainNames(parent.left).at(-1) : null;
    const name = fn.id?.name ?? (assigned ? (assigned === 'exports' ? 'default' : assigned) : null)
      ?? (parent?.type === 'VariableDeclarator' ? parent.id.name : keyName(fn.key) ?? (parent?.type === 'ObjectProperty' ? keyName(parent.key) : null));
    const exported = parent?.type === 'ExportDefaultDeclaration' || ancestors[i - 1]?.type === 'ExportDefaultDeclaration';
    return { fn, name: name ?? (exported ? 'default' : null), inline: isCall(parent), exported, index: i };
  }
  return null;
}

/** Calls of a project function: [{ module, node, ancestors }]. */
function callersOf(project, module, fn, name, { files, texts }) {
  const names = new Set([name]);
  for (const [exported, entry] of module.exports) if (entry.local === name) names.add(exported);
  const out = [];
  for (const file of files) {
    if (!/\.(?:[cm]?[jt]s|[jt]sx)$/i.test(file) || ![...names, 'default'].some((n) => texts.get(file).includes(n === 'default' ? 'import' : n))) continue;
    const local = new Set();
    if (file === module.file) local.add(name);
    const other = project.load(file);
    if (!other) continue;
    for (const [alias, imp] of other.imports) {
      if (project.resolve(file, imp.source).file !== module.file) continue;
      if (imp.imported === '*') for (const n of names) local.add(`${alias}.${n}`);
      else if (names.has(imp.imported) || (imp.imported === 'default' && module.exports.get('default')?.local === name)) local.add(alias);
    }
    if (!local.size) continue;
    walkFlow(other.program, (n, _c, ancestors) => {
      if (!isCall(n)) return true;
      if (local.has(chainNames(n.callee).join('.')) && !ancestors.includes(fn)) out.push({ module: other, node: n, ancestors: [...ancestors] });
      // app.post('/x', checkHuman, save): handed to the server framework, which calls it
      else if (n.arguments.some((a) => a.type === 'Identifier' && local.has(a.name))) out.push({ module: other, node: n, ancestors: [...ancestors], passed: true });
      return true;
    });
  }
  return out;
}

/** A function that uses hooks or returns markup: it runs in the visitor's browser. */
function isComponent(fn) {
  let yes = false;
  walk(fn.body, (n) => {
    if (n.type === 'JSXElement' || n.type === 'JSXFragment' || (isCall(n) && /^use(?:State|Effect|Ref|Callback|Memo|Reducer|Context)$/.test(n.callee.name ?? ''))) yes = true;
    if (isMember(n) && /^(?:document|window)$/.test(n.object.name ?? '')) yes = true;
    return !yes;
  });
  return yes;
}

/** Where one call runs, judged by the functions around it: 'server', 'browser' or null (go by the file). */
export function callSide(call) {
  const { module, ancestors } = call;
  const directives = directivesOf(module.program);
  if (directives.includes('use client')) return 'browser';
  if (directives.includes('use server')) return 'server';
  for (let i = ancestors.length - 1; i >= 0; i--) {
    const fn = ancestors[i];
    if (!isFunction(fn)) continue;
    if (directivesOf(fn).includes('use server')) return 'server';
    const parent = ancestors[i - 1];
    const name = fn.id?.name ?? (parent?.type === 'VariableDeclarator' ? parent.id.name : keyName(fn.key) ?? (parent?.type === 'ObjectProperty' ? keyName(parent.key) : null));
    const exported = ancestors.slice(0, i).some((a) => a.type === 'ExportNamedDeclaration' || a.type === 'ExportDefaultDeclaration');
    if (exported && /^(?:action|loader|GET|POST|PUT|PATCH|DELETE)$/.test(name ?? '')) return 'server';
    if (name === 'fetch' && ancestors.slice(0, i).some((a) => a.type === 'ExportDefaultDeclaration')) return 'server';
    if (fn.params.length >= 2 && /^(?:req|request)$/.test(fn.params[0].name ?? '') && /^(?:res|reply)$/.test(fn.params[1].name ?? '')) return 'server';
    if (isComponent(fn)) return 'browser';
  }
  return null;
}

/** How the framework treats the function a check stands in: 'handler', 'before' (middleware and guards) or 'helper'. */
function entryKind(module, around, context, server) {
  if (!around) return 'handler';
  const { fn, name, inline, index, ancestors } = around;
  // a route that exists only to check the token: whatever does the real work is somewhere else
  const route = /(?:verify|validate|captcha|turnstile)[^/]*(?:\/(?:route|index))?\.[^./]+$/i.test(module.file) ? 'verifier' : 'handler';
  // middleware is only in force where it is mounted
  if (name === 'middleware' && /(?:^|\/)(?:middleware|proxy)\.[cm]?[jt]s$/.test(module.file)) return 'before';
  if (inline) return fn.params.some((p) => p.name === 'next') || BEFORE_HANDLER.test(name ?? '') ? 'before' : route;
  if (fn.params.some((p) => p.name === 'next') || BEFORE_HANDLER.test(name ?? '')) return 'helper';
  // export const actions = { register: async () => ... }
  if (ancestors.slice(0, index).some((a) => a.type === 'VariableDeclarator' && a.id.name === 'actions')) return route;
  if (HTTP.test(name ?? '') && server) return route;
  if (directivesOf(module.program).includes('use server') || directivesOf(fn).includes('use server')) return route;
  return 'helper';
}

// what each of several answers is worth: the first one found wins
const ORDER = ['enforced', 'late', 'swallowed', 'optional', 'open', 'object', 'echoed', 'skips', 'field', 'helper', 'unconnected', 'ignored'];
const best = (results) => ORDER.find((r) => results.includes(r)) ?? 'unconnected';

/**
 * 'enforced' when the server stops the request on a failed check, else what is wrong ('ignored', 'open', 'object', 'late', 'swallowed',
 * 'optional') or why VSG cannot tell ('unconnected', 'echoed', 'helper', 'skips', 'field').
 */
export function judgeCall(project, call, context, depth = 0) {
  const { module, node, ancestors } = call;
  const found = enclosing(module, ancestors);
  const around = found ? { ...found, ancestors } : null;
  const scope = around ? around.fn : module.program;
  const uses = fate(scope, node, ancestors);
  const kind = entryKind(module, around, context, (callSide(call) ?? context.side(module.file)) === 'server');
  const callers = around?.name && !around.inline && depth < 3 ? callersOf(project, module, around.fn, around.name, context) : [];
  const serverCallers = callers.filter((c) => context.side(c.module.file) === 'server');

  /** The verdict is thrown or returned by this helper: what its callers make of it. */
  const atCallers = (thrown) => {
    const results = serverCallers.map((c) => {
      // app.post('/x', checkHuman, save): the framework runs it first
      if (c.passed) return 'enforced';
      return thrown ? undone(c.node, c.ancestors) ?? (acts(surroundings(c.node, c.ancestors).after) || c.ancestors.some(isFunction) ? 'enforced' : 'unconnected') : judgeCall(project, c, context, depth + 1);
    });
    return results.length ? best(results) : 'unconnected';
  };

  if (uses.has('tested')) {
    if (!uses.gates.length) return kind !== 'helper' || serverCallers.length ? undone(node, ancestors) ?? 'enforced' : 'unconnected';
    const results = uses.gates.map((gate) => {
      const result = judgeGate(scope, gate, kind);
      if (result === 'value') return atCallers(false);
      if (result !== 'enforced' || kind !== 'helper') return result;
      // the helper throws: each place that calls it must let that stop the request
      if (kind === 'helper' && !serverCallers.length) return 'unconnected';
      return atCallers(true);
    });
    return best(results);
  }
  if (uses.has('returned')) {
    const early = undone(node, ancestors);
    if (early && early !== 'late') return early;
    if (kind === 'handler' || kind === 'verifier') return 'echoed';
    if (serverCallers.length) {
      const results = serverCallers.filter((c) => !c.passed).map((c) => judgeCall(project, c, context, depth + 1));
      if (!results.length) return 'unconnected';
      return best(results);
    }
    return callers.length ? 'echoed' : 'unconnected';
  }
  if (uses.has('echoed')) return 'echoed';
  if (uses.has('passed')) return 'helper';
  return kind === 'helper' && !serverCallers.length ? 'unconnected' : 'ignored';
}
