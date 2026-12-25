// How well is a reflected Origin checked before it is allowed? Judges conditions, string tests and regular expressions from their
// syntax trees. Nothing from the project is run: a project's regular expression is only read as text, never executed.
import { isFunction, unwrap } from '../_lib/js-ast.mjs';
import { keyName } from '../_lib/resolve.mjs';
import { chainNames, heldFunction, isCall, isMember, localsOf, lookup, propName, returnsOf, values, walkFlow } from '../_lib/caller-flow.mjs';

// What a check on the origin proves. A higher level is a better proof; all conditions that must hold take the best, either-of takes the worst.
export const NONE = 0; // no check at all
export const WEAK = 1; // a check an attacker's domain can pass
export const UNKNOWN = 2; // VSG cannot read the check
export const ENV = 3; // the list comes from an environment variable
export const EXACT = 4; // exact match, anchored pattern, or development only

// Domains where anyone can register a name, so "ends with this" lets strangers in.
const SHARED = ['vercel.app', 'netlify.app', 'pages.dev', 'workers.dev', 'herokuapp.com', 'github.io', 'gitlab.io', 'onrender.com', 'railway.app', 'fly.dev', 'web.app', 'firebaseapp.com', 'amplifyapp.com', 'ngrok.io', 'ngrok-free.app', 'lovable.app', 'lovableproject.com', 'replit.dev', 'replit.app', 'surge.sh', 'azurewebsites.net', 'cloudfront.net', 'supabase.co', 'glitch.me', 'run.app',
  'deno.dev', 'deno.net', 'csb.app', 'codesandbox.io', 'stackblitz.io', 'webcontainer.io', 'github.dev', 'vercel.dev', 'now.sh', 'netlify.live', 'amazonaws.com', 'trycloudflare.com', 'loca.lt', 'ngrok.app', 'ngrok.dev',
  'koyeb.app', 'ondigitalocean.app', 'azurestaticapps.net', 'cloudfunctions.net', 'r2.dev', 'hf.space', 'webflow.io', 'framer.app', 'framer.website', 'wixsite.com', 'myshopify.com', 'wordpress.com', 'blogspot.com', 'bolt.new', 'base44.app'];

/** True when the host, or the domain it ends with, is one anyone can register under. */
const shared = (host) => SHARED.some((s) => host === s || host.endsWith(`.${s}`));

/** Splits a regular expression source on its top-level "|". */
function alternatives(source) {
  const out = [''];
  let depth = 0;
  let inClass = false;
  for (let i = 0; i < source.length; i++) {
    const c = source[i];
    if (c === '\\') { out[out.length - 1] += c + (source[++i] ?? ''); continue; }
    if (inClass) inClass = c !== ']';
    else if (c === '[') inClass = true;
    else if (c === '(') depth++;
    else if (c === ')') depth--;
    else if (c === '|' && !depth) { out.push(''); continue; }
    out[out.length - 1] += c;
  }
  return out;
}

/** WEAK when an attacker's origin can match the pattern, else EXACT. */
export function regexLevel(source) {
  if (typeof source !== 'string' || source.length > 500) return UNKNOWN;
  let unsure = false;
  for (const alt of alternatives(source)) {
    if (!/(?<!\\)\$$/.test(alt)) return WEAK;
    // without "^", only a pattern that starts at a dot is harmless: just subdomains of that name end that way
    if (!alt.startsWith('^')) {
      const tail = /^\\\.((?:[a-z0-9-]+\\\.)*[a-z0-9-]+)\$$/i.exec(alt)?.[1]?.replace(/\\/g, '');
      if (!tail || !tail.includes('.') || shared(tail)) return WEAK;
      continue;
    }
    for (let i = 0; i < alt.length; i++) {
      let open = false;
      if (alt[i] === '\\') { open = /[wSD]/.test(alt[i + 1] ?? ''); i++; }
      else if (alt[i] === '[') {
        let j = i + 1;
        while (j < alt.length && alt[j] !== ']') j += alt[j] === '\\' ? 2 : 1;
        const inside = alt.slice(i + 1, j);
        open = inside.startsWith('^') || /a-z|A-Z|\\[wSD]/.test(inside);
        i = j;
      } else if (alt[i] === '.') {
        if (!/[*+{]/.test(alt[i + 1] ?? '')) return WEAK; // an unescaped dot stands for any character
        open = true;
      }
      if (!/[*+{]/.test(alt[i + 1] ?? '') || !open) continue;
      // what comes after "any number of characters" must be something a longer domain name cannot fake
      let rest = alt.slice(i + 2).replace(/^(?:\d*,?\d*\})?\??/, '').replace(/^(?:\)\??)+/, '');
      rest = rest.replace(/^\((?:\?:)?/, '');
      if (!/^(?:\\\.|\\?-|\\?:|\\?\/)/.test(rest) && !(rest === '$' && /(?<!\?):[^.]*$/.test(alt.slice(0, i).replace(/^\^(?:https?\??)?:?/, '')))) return WEAK;
    }
    const plain = alt.replace(/\\(.)/g, '$1').replace(/\$$/, '');
    const suffix = SHARED.find((s) => plain.endsWith(`.${s}`));
    if (suffix) {
      // under a domain where anyone can register, any part left open lets a stranger register a matching name
      const host = alt.slice(0, alt.lastIndexOf(suffix.split('.')[0])).replace(/^\^(?:\(\?:)?(?:https?\??)?(?::(?:\\?\/){2})?/, '');
      const open = [...host.matchAll(/(?:\[(?:\\.|[^\]\\])*\]|\\[wdSD]|(?<!\\)\.)(?=[*+{?])|(?<!\\)[*+]/g)].at(-1);
      // "-my-team" after the open part may be a suffix only the owner gets, or may not: VSG cannot tell
      if (open) {
        const after = host.slice(open.index + open[0].length).replace(/^[*+?]|^\{[\d,]*\}/, '').replace(/\\?\.?$/, '');
        if (!/^\)*\??\\?-[a-z0-9]/i.test(after)) return WEAK;
        unsure = true;
      }
      const label = plain.slice(0, -suffix.length - 1).replace(/^\^(?:https?\??)?(?::\/\/)?/, '').replace(/[()?*+.:|^-]|\{[\d,]*\}/g, '');
      if (!label) return WEAK;
    }
  }
  return unsure ? UNKNOWN : EXACT;
}

/** `x.endsWith(text)` and friends on an origin. */
function stringLevel(method, text) {
  if (method === 'endsWith') {
    if (text.includes('://')) return EXACT;
    return text.startsWith('.') && !shared(text.slice(1)) ? EXACT : WEAK;
  }
  // an Origin value never ends in "/", and a ":" ends the host name
  if (method === 'startsWith') return /:\/\/.*[:/]$/.test(text) ? EXACT : WEAK;
  return WEAK;
}

export const ORIGIN_PARAM = /^(?:req(?:uest)?_?|incoming_?|client_?)?origin$/i;

/** `req.headers.origin`, `request.headers.get('origin')`, `c.req.header('origin')`: the caller's own claim. */
export function isRequestOrigin(node) {
  const n = unwrap(node);
  // Koa spells it ctx.request.header.origin
  if (isMember(n)) return /^origin$/i.test(propName(n) ?? '') && (/headers$/i.test(chainNames(n.object).at(-1) ?? '') || /(?:^|\.)(?:ctx|req|request)\.(?:(?:req|request)\.)?header$/.test(chainNames(n.object).join('.')));
  if (!isCall(n)) return false;
  const names = chainNames(n.callee);
  const last = names.at(-1);
  const text = (i) => (n.arguments[i]?.type === 'StringLiteral' ? n.arguments[i].value.toLowerCase() : null);
  if (/^(?:get|header|getHeader)$/.test(last ?? '') && text(0) === 'origin') return /headers|^req|^request$|^c$|^ctx$/i.test(names.at(-2) ?? '');
  return /^(?:getRequestHeader|getHeader)$/.test(last ?? '') && text(1) === 'origin';
}

/** What the analysis of one function or unit knows: env = { project, module, locals, originNames }. */
export function envFor(project, module, root) {
  const originNames = new Set();
  walkFlow(root, (n) => {
    if (isFunction(n)) {
      for (const p of n.params) {
        const id = p.type === 'AssignmentPattern' ? p.left : p;
        if (id.type === 'Identifier' && ORIGIN_PARAM.test(id.name)) originNames.add(id.name);
      }
    } else if (n.type === 'VariableDeclarator' && n.id.type === 'ObjectPattern' && /headers$/i.test(chainNames(n.init).at(-1) ?? '')) {
      for (const p of n.id.properties) if (p.value?.type === 'Identifier' && /^origin$/i.test(keyName(p.key) ?? '')) originNames.add(p.value.name);
    }
    return true;
  });
  // notes: what a list was found to contain, so the report can say it
  const env = { project, module, locals: localsOf(root), originNames, notes: new Set() };
  env.isReflected = isRequestOrigin;
  env.reflectedName = (name) => env.originNames.has(name);
  return env;
}

/** True when the expression is the caller's origin, or a part of it. */
export function isOrigin(node, env, depth = 0) {
  const n = unwrap(node);
  if (!n || depth > 5) return false;
  if (isRequestOrigin(n)) return true;
  if (n.type === 'Identifier') {
    if (env.originNames.has(n.name)) return true;
    return (env.locals.get(n.name) ?? []).some((l) => isOrigin(l.node, env, depth + 1));
  }
  if (n.type === 'LogicalExpression') return isOrigin(n.operator === '&&' ? n.right : n.left, env, depth + 1);
  if (n.type === 'NewExpression') return n.callee.name === 'URL' && isOrigin(n.arguments[0], env, depth + 1);
  if (isMember(n)) return /^(?:hostname|host|origin)$/.test(propName(n) ?? '') && isOrigin(n.object, env, depth + 1);
  if (isCall(n) && isMember(n.callee) && /^(?:toLowerCase|toString|trim)$/.test(propName(n.callee) ?? '')) return isOrigin(n.callee.object, env, depth + 1);
  return false;
}

const isRequire = (node) => isCall(unwrap(node)) && unwrap(node).callee.name === 'require';
/** What a local name was given, unless it is a require() call, which has to be followed to the other file instead. */
export function localValue(env, name) {
  const node = env.locals.get(name)?.[0]?.node;
  return isRequire(node) ? null : node;
}

/** true or false for a flag that is written as that in the code, else null. */
function constantFlag(node, env, depth = 0) {
  const n = unwrap(node);
  if (n?.type === 'BooleanLiteral') return n.value;
  if (n?.type !== 'Identifier' || depth > 3) return null;
  const local = env.locals.get(n.name);
  if (local) return local.length === 1 && local[0].node && !isRequire(local[0].node) ? constantFlag(local[0].node, env, depth + 1) : null;
  const found = env.module ? lookup(env.project, env.module, n.name) : null;
  return found?.node && !found.property ? constantFlag(found.node, { ...env, module: found.module, locals: new Map() }, depth + 1) : null;
}

/** The value a name or call stands for, following one local or imported declaration. */
function declared(node, env, depth = 0) {
  const n = unwrap(node);
  if (n?.type !== 'Identifier' || depth > 4) return { node: n, env };
  const local = localValue(env, n.name);
  if (local) return declared(local, env, depth + 1);
  const found = env.module ? lookup(env.project, env.module, n.name) : null;
  if (found?.node && !found.property) return declared(found.node, { ...env, module: found.module, locals: new Map() }, depth + 1);
  return { node: n, env, unread: !!found?.missing };
}

const regexSource = (node, env) => {
  const { node: n, env: home } = declared(node, env);
  if (n?.type === 'RegExpLiteral') return { source: n.pattern };
  if ((n?.type === 'NewExpression' || isCall(n)) && n.callee.name === 'RegExp') {
    const list = values(n.arguments[0], home);
    if (list.some((v) => v.kind === 'env')) return { level: ENV };
    return list.length === 1 && list[0].kind === 'text' ? { source: list[0].text } : { level: UNKNOWN };
  }
  return null;
};

/** What membership in this list proves: an entry "null" lets any sandboxed page in. */
function membership(receiver, env) {
  const list = listOf(receiver, env);
  if (list.elements?.some((e) => unwrap(e).type === 'StringLiteral' && unwrap(e).value === 'null')) {
    env.notes.add('null');
    return WEAK;
  }
  return list.level ?? EXACT;
}

/** What `MAP[origin]`, `origin in MAP` or Object.hasOwn(MAP, origin) proves. */
function keyedBy(object, env) {
  const { node: n, unread } = declared(object, env);
  if (unread || n?.type !== 'ObjectExpression' || n.properties.some((p) => p.type === 'SpreadElement')) return UNKNOWN;
  if (n.properties.some((p) => !p.computed && keyName(p.key) === 'null')) {
    env.notes.add('null');
    return WEAK;
  }
  return EXACT;
}

/** The elements of an allow-list: { elements, env } or { level } when the whole list cannot be read. */
export function listOf(node, env, depth = 0) {
  const { node: n, env: home, unread } = declared(node, env);
  if (unread || depth > 4) return { level: UNKNOWN };
  if (!n) return { level: UNKNOWN };
  if (n.type === 'ArrayExpression') {
    const elements = [];
    let level = null;
    for (const e of n.elements) {
      if (e?.type !== 'SpreadElement') { if (e) elements.push(e); continue; }
      const inner = listOf(e.argument, home, depth + 1);
      if (inner.elements) elements.push(...inner.elements);
      level = inner.level ?? level;
    }
    return level === null ? { elements, env: home } : { level, elements, env: home };
  }
  if (n.type === 'NewExpression' && n.callee.name === 'Set') return listOf(n.arguments[0], home, depth + 1);
  if (isCall(n) && isMember(n.callee) && /^(?:map|filter|concat|flat)$/.test(propName(n.callee) ?? '')) return listOf(n.callee.object, home, depth + 1);
  let fromEnv = false;
  walkFlow(n, (x) => { if (isMember(x) && chainNames(x)[1] === 'env') fromEnv = true; return !fromEnv; });
  if (fromEnv) return { level: ENV };
  return { level: UNKNOWN };
}

function isDevTest(node, truth, env, depth = 0) {
  const n = unwrap(node);
  if (!n || depth > 4) return false;
  if (n.type === 'UnaryExpression' && n.operator === '!') return isDevTest(n.argument, !truth, env, depth + 1);
  if (n.type === 'BinaryExpression' && /^[!=]==?$/.test(n.operator)) {
    const side = [n.left, n.right].find((x) => /(?:^|\.)(?:NODE_ENV|VERCEL_ENV|APP_ENV|ENVIRONMENT)$/.test(chainNames(x).join('.')));
    const word = [n.left, n.right].find((x) => x.type === 'StringLiteral')?.value;
    if (!side || !word) return false;
    const equal = n.operator.startsWith('=') === truth;
    return /^prod/i.test(word) ? !equal : /^(?:dev|development|test|local)$/i.test(word) && equal;
  }
  const last = chainNames(n).at(-1) ?? '';
  if (/^(?:isDev|isDevelopment|__DEV__|IS_DEV|isLocal|DEV)$/.test(last)) return truth;
  if (/^(?:isProd|isProduction|IS_PROD|PROD)$/.test(last)) return !truth;
  if (n.type === 'Identifier') return isDevTest(env.locals.get(n.name)?.[0]?.node, truth, env, depth + 1);
  return false;
}

const conditions = (conds, env, seen, depth) => conds.reduce((best, c) => Math.max(best, classify(c.test, c.truth, env, seen, depth + 1)), NONE);

/** The level proved when any of these values is truthy: the worst of them. */
function anyOf(entries, env, seen, depth) {
  let worst = EXACT;
  for (const { node, conds } of entries) {
    const n = unwrap(node);
    if (!n || (n.type === 'BooleanLiteral' && !n.value) || n.type === 'NullLiteral') continue;
    const own = n.type === 'BooleanLiteral' ? NONE : classify(n, true, env, seen, depth + 1);
    worst = Math.min(worst, Math.max(own, conditions(conds, env, seen, depth)));
  }
  return worst;
}

/** The env of a project function called with these arguments. */
function inside(env, fn, module, args) {
  const next = envFor(env.project, module, fn);
  fn.params.forEach((p, i) => {
    const id = p.type === 'AssignmentPattern' ? p.left : p;
    if (id.type === 'Identifier' && args[i] && isOrigin(args[i], env)) next.originNames.add(id.name);
  });
  return next;
}

/** What `test` being `truth` proves about the origin. */
export function classify(test, truth, env, seen = new Set(), depth = 0) {
  const n = unwrap(test);
  if (!n || depth > 8) return UNKNOWN;
  const next = (x, t = truth, e = env) => classify(x, t, e, seen, depth + 1);
  if (n.type === 'UnaryExpression' && n.operator === '!') return next(n.argument, !truth);
  // a switch written as a constant in the code decides by its value, whatever its name
  const flag = constantFlag(n, env);
  if (flag !== null) return flag === truth ? NONE : EXACT;
  if (isMember(n) && n.computed && isOrigin(n.property, env)) return truth ? keyedBy(n.object, env) : NONE;
  if (n.type === 'BinaryExpression' && n.operator === 'in' && isOrigin(n.left, env)) return truth ? keyedBy(n.right, env) : NONE;
  if (isDevTest(n, truth, env)) return EXACT;
  if (n.type === 'LogicalExpression') {
    const both = (n.operator === '&&') === truth;
    return both ? Math.max(next(n.left), next(n.right)) : Math.min(next(n.left), next(n.right));
  }
  if (isOrigin(n, env) && !(isCall(n) && !isRequestOrigin(n) && !isMember(n.callee))) return truth ? NONE : EXACT;
  if (n.type === 'Identifier') {
    const local = env.locals.get(n.name);
    if (local && !seen.has(local) && truth) {
      seen.add(local);
      const level = anyOf(local, env, seen, depth);
      seen.delete(local);
      return level;
    }
    return NONE;
  }
  if (n.type === 'BinaryExpression') {
    if (!/^(?:[!=]==?|[<>]=?)$/.test(n.operator)) return NONE;
    const sides = [unwrap(n.left), unwrap(n.right)];
    const at = sides.findIndex((s) => isCall(s) && isMember(s.callee) && /^(?:indexOf|search|match)$/.test(propName(s.callee) ?? ''));
    if (at >= 0) {
      const other = sides[1 - at];
      const found = n.operator.startsWith('!') ? truth : n.operator.startsWith('=') ? !truth : n.operator.startsWith('>') ? truth : !truth;
      return found ? next(sides[at], true) : NONE;
    }
    if (!/^[!=]/.test(n.operator)) return NONE;
    const equal = n.operator.startsWith('=') === truth;
    // ALLOWED[origin] === true
    const keyed = sides.find((s) => isMember(s) && s.computed && isOrigin(s.property, env));
    if (keyed) return equal ? keyedBy(keyed.object, env) : NONE;
    const i = sides.findIndex((s) => isOrigin(s, env));
    if (i < 0) return NONE;
    const other = sides[1 - i];
    const empty = other.type === 'NullLiteral' || (other.type === 'Identifier' && other.name === 'undefined') || (other.type === 'StringLiteral' && other.value === '');
    if (empty) return equal ? EXACT : NONE;
    if (!equal) return NONE;
    return values(other, env).some((v) => v.kind === 'text' && v.text === 'null') ? NONE : EXACT;
  }
  if (!isCall(n)) return NONE;

  const callee = unwrap(n.callee);
  const args = n.arguments;
  const names = chainNames(callee).join('.');
  if (names === 'Object.hasOwn' && args[1] && isOrigin(args[1], env)) return truth ? keyedBy(args[0], env) : NONE;
  if (names === 'Object.prototype.hasOwnProperty.call' && args[1] && isOrigin(args[1], env)) return truth ? keyedBy(args[0], env) : NONE;
  // lodash: _.includes(list, origin)
  if (/^(?:_|lodash)\.includes$|^includes$/.test(names) && args[1] && isOrigin(args[1], env)) return truth ? membership(args[0], env) : NONE;
  if (isMember(callee)) {
    if (propName(callee) === 'hasOwnProperty' && args[0] && isOrigin(args[0], env)) return truth ? keyedBy(callee.object, env) : NONE;
    const method = propName(callee);
    const receiver = callee.object;
    if (/^(?:endsWith|startsWith|includes|indexOf|search)$/.test(method ?? '') && isOrigin(receiver, env)) {
      if (!truth) return NONE;
      const list = values(args[0], env);
      if (list.some((v) => v.kind === 'env')) return ENV;
      if (!list.length || list.some((v) => v.text === undefined)) return UNKNOWN;
      return Math.min(...list.map((v) => stringLevel(method, v.text)));
    }
    if (method === 'match' && isOrigin(receiver, env)) {
      const regex = regexSource(args[0], env);
      return !truth ? NONE : regex ? regex.level ?? regexLevel(regex.source) : UNKNOWN;
    }
    if (method === 'test' && args[0] && isOrigin(args[0], env)) {
      const regex = regexSource(receiver, env);
      return !truth ? NONE : regex ? regex.level ?? regexLevel(regex.source) : UNKNOWN;
    }
    if (/^(?:includes|has|indexOf)$/.test(method ?? '') && args[0] && isOrigin(args[0], env)) {
      if (!truth) return NONE;
      const text = declared(receiver, env).node;
      if (text?.type === 'StringLiteral' || text?.type === 'TemplateLiteral') return WEAK;
      return membership(receiver, env);
    }
    const fn = args.map(unwrap).find(isFunction);
    if (/^(?:some|find|findIndex|any)$/.test(method ?? '') && fn) {
      if (!truth) return NONE;
      const list = listOf(receiver, env);
      if (!list.elements) return list.level;
      const param = fn.params[0]?.type === 'Identifier' ? fn.params[0].name : null;
      let worst = list.level ?? EXACT;
      for (const element of list.elements) {
        const each = { ...env, locals: new Map([...env.locals, ...localsOf(fn), ...(param ? [[param, [{ node: element, conds: [] }]]] : [])]) };
        worst = Math.min(worst, anyOf(returnsOf(fn), each, seen, depth));
      }
      return worst;
    }
  }
  const found = callee.type === 'Identifier' ? lookup(env.project, env.module, callee.name) : null;
  const local = callee.type === 'Identifier' ? env.locals.get(callee.name)?.[0]?.node : null;
  const fn = heldFunction(local ?? found?.node);
  const about = args.some((a) => isOrigin(a, env) || /^(?:req|request|c|ctx)$/.test(unwrap(a)?.name ?? ''));
  if (fn && !seen.has(fn)) {
    if (!truth) return NONE;
    seen.add(fn);
    const level = anyOf(returnsOf(fn), inside(env, fn, found?.module ?? env.module, args), seen, depth);
    seen.delete(fn);
    return level;
  }
  return about ? UNKNOWN : NONE;
}

/** The level of a reflected value from everything that must hold for it to be used. */
export const guardLevel = (conds, env) => conditions(conds, env, new Set(), 0);
