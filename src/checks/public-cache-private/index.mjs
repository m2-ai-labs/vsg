// public-cache-private: a response that belongs to one user, marked so that a shared cache (a CDN) may hand it to the next visitor.
// Behavior spec: docs/checks/public-cache-private.md. Reads source text and syntax trees only.
import path from 'node:path';
import { createAnalyzer } from '../_lib/auth-flow.mjs';
import { middlewareReader } from '../route-auth/index.mjs';
import { CODE_FILE, isFunction, lineOf, unwrap } from '../_lib/js-ast.mjs';
import { keyName } from '../_lib/resolve.mjs';
import { projectFiles } from '../_lib/source.mjs';
import { projectFor } from '../_lib/resolve.mjs';
import { leftOut, chainNames, constantText, headerWrite, heldFunction, isCall, isMember, localsOf, lookup, propName, shown, values, walkFlow } from '../_lib/caller-flow.mjs';
import { configFiles, headerRules, sourcePattern, staticSource } from '../_lib/header-rules.mjs';

export const id = 'public-cache-private';
export const title = 'Private pages and API answers are not stored in shared caches';
export const modes = ['scan', 'deep', 'release'];
export const requiredIn = [];

const RULE = 'public-cache-on-private-response';
const UNVERIFIED = 'public-cache-unverified';

const WRANGLER = /(?:^|\/)wrangler\.(?:toml|jsonc?)$/;

// frameworks whose handlers this check does not read: [name, its package, its server files]
const FRAMEWORKS = [
  ['Remix or React Router', /^@remix-run\/|^@react-router\//, /(?:^|\/)app\/(?:routes\/|root\.|entry\.server\.)/],
  ['SvelteKit', /^@sveltejs\/kit$/, /(?:^|\/)(?:\+(?:page|layout)\.server\.|\+server\.|hooks\.server\.)/],
  ['Astro', /^astro$/, /(?:^|\/)src\/(?:pages\/|middleware)/],
  ['Nuxt', /^nuxt3?$/, /(?:^|\/)(?:server\/|nuxt\.config\.)/],
];
const FRAMEWORK_FILE = /\.(?:[cm]?[jt]s|[jt]sx|svelte|astro|vue)$/i;
const CACHE_WORDS = /s-maxage|cache-control|surrogate-control|defineCachedEventHandler|cachedEventHandler|routeRules|\bswr\s*:|\bisr\s*:/i;

/** The unread frameworks this project uses: [{ name, file }] where file is a server file that sets caching, or null. */
function frameworks(ctx) {
  const project = projectFor(ctx);
  const files = projectFiles(ctx);
  const deps = new Set(files.filter((f) => /(?:^|\/)package\.json$/.test(f)).flatMap((f) => {
    try {
      const data = JSON.parse(project.text(f) ?? '');
      return [...Object.keys(data.dependencies ?? {}), ...Object.keys(data.devDependencies ?? {})];
    } catch { return []; }
  }));
  return FRAMEWORKS.filter(([, pack]) => [...deps].some((d) => pack.test(d))).map(([name, , place]) => ({
    name, file: files.find((f) => FRAMEWORK_FILE.test(f) && !leftOut(f) && place.test(f) && CACHE_WORDS.test(project.text(f) ?? '')) ?? null,
  }));
}

export function applies(ctx) {
  const files = projectFiles(ctx);
  return ctx.detection.nextjs || configFiles(ctx).some((f) => !/next\.config/.test(f)) || files.some((f) => WRANGLER.test(f)) || frameworks(ctx).some((f) => f.file)
    ? true : { applies: false, reason: 'this project has no Next.js, Vercel, Netlify or Cloudflare setup' };
}

// ---- which header values let a shared cache keep a response ----

const CACHE_HEADERS = new Set(['cache-control', 'cdn-cache-control', 'vercel-cdn-cache-control', 'netlify-cdn-cache-control', 'cloudflare-cdn-cache-control', 'surrogate-control']);

/** 'public' (a shared cache may keep it), 'private' (it may not) or 'none' (says neither). */
export function cacheKind(name, text) {
  const parts = String(text).toLowerCase().split(',').map((p) => p.trim());
  if (parts.some((p) => /^(?:private|no-store|no-cache)\b/.test(p))) return 'private';
  const number = (key) => { const hit = parts.find((p) => p.startsWith(`${key}=`)); return hit ? Number(hit.slice(key.length + 1)) : null; };
  const shared = number('s-maxage');
  const age = number('max-age');
  if (shared > 0) return 'public';
  if (name !== 'cache-control' && age > 0) return 'public';
  if (!parts.includes('public')) return 'none';
  const stale = number('stale-while-revalidate') > 0;
  return (age === 0 || shared === 0) && !(age > 0) && !stale ? 'none' : 'public';
}

// ---- private URLs ----

const PRIVATE_SEGMENT = /^(?:account|accounts|admin|billing|dashboard|me|profile|settings|user|users|orders|invoices|inbox|messages)$/i;
const privateUrl = (url) => url.split('/').some((s) => PRIVATE_SEGMENT.test(s));

const APP_FILE = /(?:^|\/)app\/(?:.*\/)?(?:route|page)\.(?:[cm]?[jt]s|[jt]sx)$/;
const PAGES_FILE = /(?:^|\/)pages\/.+\.(?:[cm]?[jt]s|[jt]sx)$/;
const API_DIR = /(?:^|\/)api\/.+\.(?:[cm]?[jt]s|[jt]sx)$/;

/** Every file that answers a URL: [{ file, url, kind: 'app-route' | 'app-page' | 'pages-api' | 'page' | 'function' }]. */
function routesOf(ctx) {
  const out = [];
  for (const file of projectFiles(ctx)) {
    if (!CODE_FILE.test(file) || leftOut(file)) continue;
    const parts = file.split('/');
    let kind;
    let rest;
    if (APP_FILE.test(file)) {
      kind = /\/?route\.[^/]+$/.test(file) ? 'app-route' : 'app-page';
      rest = parts.slice(parts.lastIndexOf('app') + 1, -1);
    } else if (ctx.detection.nextjs && PAGES_FILE.test(file) && !/(?:^|\/)pages\/(?:.*\/)?_(?:app|document|error)\./.test(file)) {
      rest = parts.slice(parts.lastIndexOf('pages') + 1);
      rest[rest.length - 1] = rest.at(-1).replace(/\.[^.]+$/, '');
      if (rest.at(-1) === 'index') rest.pop();
      kind = rest[0] === 'api' ? 'pages-api' : 'page';
    } else if (!ctx.detection.nextjs && API_DIR.test(file) && !/(?:^|\/)(?:src|lib|components|functions)\/.*api\//.test(file)) {
      kind = 'function';
      rest = parts.slice(parts.lastIndexOf('api'));
      rest[rest.length - 1] = rest.at(-1).replace(/\.[^.]+$/, '');
    } else continue;
    const url = `/${rest.filter((p) => !/^\(.*\)$|^@/.test(p)).map((p) => (p.startsWith('[') ? 'x' : p)).join('/')}`;
    out.push({ file, url, kind });
  }
  return out;
}

// ---- reading one handler ----

const MAX_DEPTH = 3;
const SESSION_NAME = /^(?:auth|getAuth|getSession|getClaims|getServerSession|currentUser|validateRequest|jwtVerify|getToken|getIronSession|getKindeServerSession|verifyIdToken|verifySessionCookie|getCurrentUser\w*|(?:require|assert|ensure)(?:User|Auth|Session|Admin|Member)\w*)$/;
const SERVER_CLIENT = /^create(?:ServerClient|RouteHandlerClient|ServerComponentClient|PagesServerClient|MiddlewareClient|ServerSupabaseClient)$/;
const PREFERENCE = /^(?:theme|locale|lang|language|currency|country|region|consent|cookie-?consent|next[_-]locale|color-?scheme|sidebar.*|ab[_-].*|variant.*)$/i;
// cookie names that say "this is who you are"
const SESSION_COOKIE = /session|sess|sid|token|auth|jwt|^(?:sb-|next-auth|__Secure-next-auth|authjs|__session|__clerk)/i;
const SESSION_USE = /session|auth|jwt|token|decrypt|unseal|^verify/i;
const AUTHISH_PACKAGE = /auth|session|viewer/i;
/** A cookie name VSG can read and that names a login. "sidebar" contains "sid" but is a preference. */
const namesSession = (name) => name !== null && !PREFERENCE.test(name) && SESSION_COOKIE.test(name);
const IDENTITY = /user|session|viewer|account|member|token|auth|^uid$|^sub$|email|^me$/i;

/** True when the call itself looks up who is calling. */
function isSessionCall(call, names, module) {
  const name = names.at(-1);
  if (!name) return false;
  if (names.includes('auth') && /^(?:getUser|getSession|getClaims|protect)$/.test(name)) return true;
  // Stack Auth: stackServerApp.getUser()
  if (name === 'getUser' && /^stack\w*app$/i.test(names[0]) && !call.arguments.some((a) => a.type === 'Identifier' || a.type === 'StringLiteral')) return true;
  if (name === 'verify' && (names[0] === 'jwt' || module.imports.get(names[0])?.source === 'jsonwebtoken')) return true;
  if (!SESSION_NAME.test(name)) return false;
  // getToken and getAuth are also how apps fetch their own API keys: they identify the caller only when given the request
  if (name === 'getToken' || name === 'getAuth') {
    const from = module.imports.get(names[0])?.source ?? '';
    return /^(?:next-auth|@auth\/|@clerk\/)/.test(from) || call.arguments.some((a) => {
      let request = false;
      walkFlow(a, (x) => { if (x.type === 'Identifier' && /^(?:req|request)$/.test(x.name)) request = true; return !request; });
      return request;
    });
  }
  // getUser(id) loads somebody by id; it does not say who is calling
  return !(/^getCurrentUser/.test(name) && call.arguments.some((a) => /(?:^id|Id)$/.test(chainNames(a).at(-1) ?? '')));
}

// a header a middleware or proxy sets to say who is calling
const IDENTITY_HEADER = /^x-(?:[a-z]+-)?(?:user|userid|uid)(?:-(?:id|email))?$/i;
const literal = (node) => (unwrap(node)?.type === 'StringLiteral' ? unwrap(node).value : null);
const REQUEST_NAME = /^(?:req|request|ctx|context)$/;
const isCookieJar = (node) => chainNames(node).join('.') === 'cookies';

/**
 * The request's login data a node reads: [{ session: true }] for the Authorization or Cookie header, [{ cookie: name }] for one cookie
 * (name null when VSG cannot read it). jars: names that hold cookies(). textOf(node): the string an expression stands for.
 */
function requestReads(node, jars = new Set(), textOf = literal) {
  if (isCall(node)) {
    const names = chainNames(node.callee);
    const key = node.arguments[0] ? textOf(node.arguments[0]) : null;
    const last = names.at(-1);
    if ((last === 'get' || last === 'header') && key !== null && /headers?|^req$|^c$/i.test(names.at(-2) ?? '') && (/^(?:authorization|cookie)$/i.test(key) || IDENTITY_HEADER.test(key))) return [{ session: true }];
    if ((last === 'get' || last === 'has') && (names.slice(0, -1).includes('cookies') || (names.length === 2 && jars.has(names[0])))) return [{ cookie: key }];
    if (last === 'getCookie' && names.length === 1) return [{ cookie: key }];
    return [];
  }
  if (isMember(node)) {
    const names = chainNames(node);
    if (names.at(-2) === 'headers' && (/^(?:authorization|cookie)$/i.test(names.at(-1) ?? '') || IDENTITY_HEADER.test(names.at(-1) ?? ''))) return [{ session: true }];
    if (names.at(-2) === 'cookies' && REQUEST_NAME.test(names[0]) && !['get', 'getAll', 'has', 'set', 'delete'].includes(names.at(-1))) return [{ cookie: names.at(-1) === '?' ? null : names.at(-1) }];
  }
  if (node?.type === 'VariableDeclarator' && node.id.type === 'ObjectPattern' && node.init) {
    const names = chainNames(node.init);
    if (names.at(-1) === 'cookies' && REQUEST_NAME.test(names[0])) return node.id.properties.map((p) => ({ cookie: p.key ? keyName(p.key) : null }));
  }
  return [];
}

function read(project, fn, module) {
  const out = { session: false, cookie: null, dbCookies: false, opaque: null, sites: [], puts: [], names: new Set(), locals: new Map(), line: lineOf(fn) ?? 1 };
  const seen = new Set();

  const visitFunction = (root, home, base, depth) => {
    const locals = localsOf(root);
    const env = { project, module: home, locals };
    for (const [name, list] of locals) if (!out.locals.has(name)) out.locals.set(name, list);
    const caches = new Set([...locals].filter(([, list]) => list.some((l) => chainNames(unwrap(l.node)).join('.').startsWith('caches.'))).map(([name]) => name));
    let wiring = false;
    let cookieRead = false; // the cookies were used in a way that is not asking for one named cookie
    // names holding cookies(); one that is only asked for single cookies is judged by which cookies it is asked for
    const jars = new Set([...locals].filter(([, list]) => list.some((l) => isCookieJar(unwrap(l.node)))).map(([name]) => name));
    const escaped = new Set();
    walkFlow(root, (n, _conds, above) => {
      if (isCall(n) && SERVER_CLIENT.test(chainNames(n.callee).at(-1) ?? '')) wiring = true;
      if (n.type !== 'Identifier' || !jars.has(n.name)) return true;
      const holder = above.at(-1);
      if (holder?.type === 'VariableDeclarator' && holder.id === n) return true;
      if (!(isMember(holder) && holder.object === n && /^(?:get|has|set|delete)$/.test(propName(holder) ?? ''))) escaped.add(n.name);
      return true;
    });
    const textOf = (node) => values(node, env).find((v) => v.kind === 'text')?.text ?? null;
    const readsOf = (node) => requestReads(node, jars, textOf);
    /** True for cookies() when it is used for more than asking for single cookies: passed on, listed or forwarded. */
    const wholeJar = (node, ancestors) => {
      if (!isCall(node) || !isCookieJar(node)) return false;
      const holder = [...ancestors].reverse().find((a) => !['AwaitExpression', 'ParenthesizedExpression', 'TSNonNullExpression', 'TSAsExpression'].includes(a.type));
      if (isMember(holder)) return !/^(?:get|has|set|delete)$/.test(propName(holder) ?? '');
      if (holder?.type === 'ExpressionStatement') return false;
      return holder?.type !== 'VariableDeclarator' || holder.id.type !== 'Identifier' || escaped.has(holder.id.name);
    };
    /** True when the expression holds the value of a cookie, directly or through a local name. */
    const holdsCookie = (node, seenNames = new Set()) => {
      let found = false;
      walkFlow(node, (x) => {
        if (readsOf(x).some((r) => 'cookie' in r)) found = true;
        else if (x.type === 'Identifier' && locals.has(x.name) && !seenNames.has(x.name)) {
          seenNames.add(x.name);
          found = locals.get(x.name).some((l) => l.node && holdsCookie(l.node, seenNames));
        }
        return !found;
      });
      return found;
    };

    const follow = (target, conds) => {
      const held = heldFunction(target.node);
      if (!held || seen.has(held)) return;
      if (depth >= MAX_DEPTH) { out.opaque ??= 'a helper many files away'; return; }
      seen.add(held);
      visitFunction(held, target.module, conds, depth + 1);
      seen.delete(held);
    };

    walkFlow(root, (n, conds, ancestors) => {
      const parent = ancestors.at(-1);
      for (const request of readsOf(n)) {
        if (request.session || namesSession(request.cookie)) out.session = true;
        // a database client's cookie adapter asks for whatever name the client wants
        else if (wiring && request.cookie === null) cookieRead = true;
        else out.cookie ??= request.cookie ?? '';
      }
      if (wholeJar(n, ancestors)) cookieRead = true;
      // a cookie of any name handed to a sign-in or session call says who is calling
      if (isCall(n)) {
        const called = chainNames(n.callee);
        if (!['get', 'has'].includes(called.at(-1)) && (isSessionCall(n, called, home) || SESSION_USE.test(called.at(-1) ?? '')) && n.arguments.some((a) => holdsCookie(a))) out.session = true;
      }

      const write = headerWrite(n, ancestors, new Set([...CACHE_HEADERS, 'vary']), (x) => constantText(x, env));
      if (write) {
        const list = values(write.value, env, conds);
        if (write.name === 'vary') { if (list.some((v) => /authorization|cookie|\*/i.test(v.text ?? ''))) out.varies = true; }
        else out.sites.push({ ...write, values: list.length ? list : [], file: home.file, status: statusOf(n, ancestors) });
      }

      if (n.type === 'VariableDeclarator' && n.init) {
        let identifies = false;
        walkFlow(n.init, (x) => {
          if ((isCall(x) && isSessionCall(x, chainNames(x.callee), home)) || readsOf(x).some((r) => r.session || namesSession(r.cookie))) identifies = true;
          return !identifies;
        });
        if (identifies) walkFlow(n.id, (x) => { if (x.type === 'Identifier') out.names.add(x.name); return true; });
      }

      if (n.type === 'Identifier' && !locals.has(n.name) && !(parent?.type === 'ObjectProperty' && parent.key === n) && !(isMember(parent) && parent.property === n)) {
        const found = lookup(project, home, n.name);
        const value = found?.node ? unwrap(found.node) : null;
        if (value?.type === 'ObjectExpression' && !seen.has(value)) {
          seen.add(value);
          visitFunction(value, found.module, conds, depth + 1);
          seen.delete(value);
        }
      }

      if (!isCall(n)) return true;
      const names = chainNames(n.callee);
      const callee = unwrap(n.callee);
      if (names.at(-1) === 'put' && (names.join('.').startsWith('caches.') || (names.length === 2 && caches.has(names[0])))) out.puts.push({ node: n, conds, env, file: home.file, line: lineOf(n) ?? 1 });
      if (isSessionCall(n, names, home)) out.session = true;
      if (callee.type === 'Identifier') {
        if (locals.has(callee.name)) return true;
        const found = lookup(project, home, callee.name);
        if (found?.node && !found.property) follow(found, conds);
        else if (found?.missing || (found?.pkg && AUTHISH_PACKAGE.test(found.pkg) && !SESSION_NAME.test(callee.name) && !/^(?:next-auth|@auth\/)/.test(found.pkg))) out.opaque ??= callee.name;
      } else if (isMember(callee) && callee.object.type === 'Identifier' && home.imports.has(callee.object.name) && !locals.has(callee.object.name)) {
        const found = lookup(project, home, callee.object.name);
        if (found?.namespace) {
          const hit = project.exported(found.namespace.file, propName(callee));
          if (hit.type === 'binding') follow({ node: hit.binding.node, module: hit.module }, conds);
        } else if (found?.node) {
          const method = unwrap(found.node)?.properties?.find((p) => p.key && keyName(p.key) === propName(callee));
          if (method) follow({ node: method.type === 'ObjectMethod' ? method : method.value, module: found.module }, conds);
        } else if (found?.missing) out.opaque ??= names.join('.');
      }
      return true;
    }, base);

    // cookies handed to a database client run its queries as that user, but do not say the answer differs per user
    if (cookieRead) { if (wiring) out.dbCookies = true; else out.session = true; }
  };

  visitFunction(fn, module, [], 0);
  return out;
}

/** The HTTP status of the response a header belongs to, when it is written next to it. */
function statusOf(node, ancestors) {
  for (let i = ancestors.length - 1; i >= 0; i--) {
    const a = ancestors[i];
    if (a.type === 'ReturnStatement' || a.type === 'BlockStatement') break;
    const value = a.type === 'ObjectExpression' ? unwrap(a.properties.find((p) => p.key && keyName(p.key) === 'status')?.value) : null;
    if (value?.type === 'NumericLiteral') return value.value;
  }
  let n = isCall(node) ? node.callee : null;
  while (n && (isMember(n) || isCall(n))) {
    if (isCall(n) && chainNames(n.callee).at(-1) === 'status' && n.arguments[0]?.type === 'NumericLiteral') return n.arguments[0].value;
    n = isMember(n) ? n.object : n.callee;
  }
  return null;
}

/** What a condition says about the caller: 'in' (signed in), 'out' (signed out) or null. */
function signedState(test, truth, names, locals = new Map(), depth = 0) {
  const n = unwrap(test);
  if (!n || depth > 6) return null;
  const again = (x, t = truth) => signedState(x, t, names, locals, depth + 1);
  if (n.type === 'UnaryExpression' && n.operator === '!') return again(n.argument, !truth);
  // request.headers.get('Authorization'), cookie.includes('session='), cookies.has('session')
  if (isCall(n)) {
    const last = chainNames(n.callee).at(-1);
    const key = literal(n.arguments[0]);
    if (key !== null && ((/^(?:get|header)$/.test(last) && /^(?:authorization|cookie)$/i.test(key)) || (/^(?:includes|has|startsWith|indexOf)$/.test(last) && /session|token|auth|^sid=?$|^bearer/i.test(key)))) return truth ? 'in' : 'out';
  }
  if (n.type === 'Identifier') {
    // a named flag: what it was set from, else what its name says
    const list = locals.get(n.name);
    const from = list?.length === 1 && list[0].node ? again(list[0].node) : null;
    if (from) return from;
    // a flag written as true or false in the code protects nothing, whatever it is called
    if (list?.some((l) => unwrap(l.node)?.type === 'BooleanLiteral')) return null;
    if (/^(?:is)?(?:signedIn|loggedIn|authenticated|authed)$|^hasSession$/i.test(n.name)) return truth ? 'in' : 'out';
    if (/^(?:is)?(?:guest|anonymous|signedOut|loggedOut)$/i.test(n.name)) return truth ? 'out' : 'in';
  }
  if (n.type === 'LogicalExpression') {
    const a = again(n.left);
    const b = again(n.right);
    return (n.operator === '&&') === truth ? a ?? b : a === b ? a : null;
  }
  if (n.type === 'BinaryExpression' && /^[!=]==?$/.test(n.operator)) {
    const empty = (x) => x.type === 'NullLiteral' || (x.type === 'Identifier' && x.name === 'undefined') || (x.type === 'BooleanLiteral' && !x.value);
    const other = empty(n.right) ? n.left : empty(n.left) ? n.right : null;
    return other ? again(other, n.operator.startsWith('!') === truth) : null;
  }
  const chain = chainNames(n);
  const last = chain.at(-1) ?? '';
  if (!chain.length || /error|err$/i.test(last)) return null;
  const identifies = names.has(chain[0]) ? /user|session|^id$|userid|token|email|sub$/i.test(last) || chain.length === 1 : chain.length <= 2 && /^(?:user|session|userid|viewer|currentuser|token|authheader)$/i.test(chain[0]);
  return identifies ? (truth ? 'in' : 'out') : null;
}

/** True for a condition only a development server meets: process.env.NODE_ENV !== 'production'. */
function developmentOnly({ test, truth }) {
  const n = unwrap(test);
  if (n?.type !== 'BinaryExpression' || !/^[!=]==?$/.test(n.operator)) return false;
  const side = [n.left, n.right].find((x) => /(?:^|\.)(?:NODE_ENV|VERCEL_ENV)$/.test(chainNames(x).join('.')));
  const word = [n.left, n.right].find((x) => x.type === 'StringLiteral')?.value;
  if (!side || !word) return false;
  const equal = n.operator.startsWith('=') === truth;
  return /^prod/i.test(word) ? !equal : /^(?:development|test)$/i.test(word) && equal;
}

/** 'safe' | 'vulnerable' | 'ambiguous' for what a handler does with shared caching, given that it reads who is calling. */
function judgeSites(handler) {
  const publicOnes = [];
  const privateOnes = new Set(); // header names that are also sent private
  let unknown = false;
  let timed = null; // a lifetime with neither public nor private
  for (const site of handler.sites) {
    const failed = site.status >= 400;
    for (const value of site.values) {
      if (value.conds.some(developmentOnly)) continue;
      const kind = value.text === undefined ? null : cacheKind(site.name, value.text);
      if (kind === 'public' && !failed) publicOnes.push({ site, value });
      else if (kind === 'private' && !failed) privateOnes.add(site.name);
      else if (kind === null && !failed) unknown = true;
      else if (kind === 'none' && !failed && site.name === 'cache-control' && /(?:^|,)\s*max-age\s*=\s*[1-9]/i.test(value.text)) timed ??= { site, value };
    }
  }
  const states = (conds) => conds.map((c) => signedState(c.test, c.truth, handler.names, handler.locals)).filter(Boolean);
  const open = publicOnes.filter((p) => !states(p.value.conds).includes('out'));
  if (!open.length) {
    if (timed && !privateOnes.size && !publicOnes.length && !states(timed.value.conds).includes('out')) return { verdict: 'ambiguous', why: 'maxage', site: timed.site };
    return { verdict: unknown && !publicOnes.length ? 'unknown' : 'safe', site: handler.sites[0] };
  }
  const forMembers = open.find((p) => states(p.value.conds).includes('in'));
  const site = (forMembers ?? open[0]).site;
  if (handler.varies) return { verdict: 'ambiguous', why: 'varies', site };
  // a CDN header is what the CDN obeys, whatever Cache-Control tells the browser: only its own name can make it mixed
  if (!forMembers && privateOnes.has(site.name)) return { verdict: 'ambiguous', why: 'mixed', site };
  return { verdict: 'vulnerable', site, value: (forMembers ?? open[0]).value.text };
}

// ---- finding text ----

const IMPACT = 'A shared cache (a CDN, the servers between your app and its visitors) may keep one signed-in person\'s answer and hand it to the next visitor, who then sees that person\'s data.';
const FIX_VALUE = 'Set the header to Cache-Control "private, no-store" for every response that depends on who is signed in, and remove any CDN-Cache-Control or s-maxage setting from it. Keep public caching only for answers that are identical for every visitor.';
const VERIFY = 'Request the URL while signed in and check the response headers: Cache-Control must say private or no-store. Then request it signed out (or as a second user) and confirm you never see the first user\'s data. Then run VSG again.';

const finding = (ruleId, subject, file, line, { confidence = 'high', unverified = false, title: heading, description, impact = IMPACT, fix = FIX_VALUE, evidence }) => ({
  category: 'code', severity: unverified ? 'medium' : 'high', confidence: unverified ? 'low' : confidence, ...(unverified ? { unverified: true } : {}), cwe: ['CWE-524'], ruleId, tool: 'vsg',
  subject, key: `${ruleId}:${subject}`, location: line ? { file, line } : { file }, title: heading, description, impact, fix, verify: VERIFY, evidence,
});

const AMBIGUOUS_TEXT = {
  mixed: 'The handler sets both public and private caching, and VSG cannot tell which answer a signed-in person gets.',
  varies: 'The answer is marked public but also has a Vary header on the login details, so the cache may keep a separate copy per person. Not every CDN honors that.',
  opaque: 'The handler marks its answer public and calls code VSG cannot read, so VSG cannot tell whether the answer depends on who is signed in.',
  database: 'The handler marks its answer public and passes the visitor\'s login cookies to a database client. If the data it reads is limited to the signed-in person, a shared cache would hand it to others.',
  value: 'The handler reads who is calling and sets a Cache-Control value VSG cannot work out.',
  maxage: 'The handler reads who is calling and lets the answer be kept for a while (max-age) without saying private. Browsers keep it for one person, but a shared cache that follows the HTTP standard may keep it for everyone.',
  key: 'The handler reads who is calling and stores the answer in the Workers cache under a key VSG cannot judge.',
};

const cookieText = (name) => `The handler marks its answer public and reads ${name ? `the cookie "${shown(name)}"` : 'a cookie whose name VSG cannot read'}. VSG cannot tell whether it says who the visitor is. If the answer changes with it, one visitor can be served another's version.`;

const unsureFinding = (subject, file, line, why, cookie) => finding(UNVERIFIED, subject, file, line, {
  unverified: true,
  title: `Could not verify: ${shown(file)} may let a shared cache keep a private answer.`,
  description: why === 'cookie' ? cookieText(cookie) : AMBIGUOUS_TEXT[why],
  fix: `Open ${shown(file)} and check what the answer contains. If it differs from one visitor to another, send it with Cache-Control "private, no-store".`,
  evidence: `${shown(file)}:${line} sets shared caching`,
});

const HANDLER_NAMES = ['DELETE', 'GET', 'PATCH', 'POST', 'PUT'];
const INTERESTING = /s-maxage|cache-control|surrogate-control|\brevalidate\b|force-static|caches\./i;
const IMPORT_SOURCE = /(?:\bfrom\s*|\brequire\(\s*|\bimport\(\s*)['"]([^'"\n]+)['"]/g;

export async function run(ctx) {
  const analyzer = createAnalyzer(ctx);
  const { project } = analyzer;
  const findings = [];
  const subjects = new Map();
  const bad = new Set();
  const subject = (key, file, state) => {
    const rank = { safe: 0, unverified: 1, vulnerable: 2 };
    if (!subjects.has(key) || rank[state] > rank[subjects.get(key).state]) subjects.set(key, { id: key, file, state });
  };

  /** Cheap test: can this file, or a project file it imports (two steps), say anything about caching? */
  const interesting = new Map();
  const canMatter = (file, depth = 0) => {
    const at = `${depth}:${file}`;
    if (!interesting.has(at)) {
      interesting.set(at, false);
      const text = project.text(file);
      if (text === null) bad.add(file);
      else {
        interesting.set(at, INTERESTING.test(text) || (depth < 2 && [...text.matchAll(IMPORT_SOURCE)].some((m) => {
          const hit = project.resolve(file, m[1]);
          return hit.file && CODE_FILE.test(hit.file) && canMatter(hit.file, depth + 1);
        })));
      }
    }
    return interesting.get(at);
  };

  const routes = routesOf(ctx);
  const handlers = new Map(); // "file#export" -> handler facts
  const factsOf = (file, exportName) => {
    const key = `${file}#${exportName}`;
    if (!handlers.has(key)) {
      const found = analyzer.entry(file, exportName);
      let facts = null;
      if (found.kind === 'function') {
        facts = read(project, found.fn, found.module);
        if (found.guard === 'checked' || found.authRequest) facts.session = true;
        else if (found.guard === 'unknown') facts.opaque ??= found.wrapper;
        facts.module = found.module;
      } else if (found.kind === 'opaque' || found.kind === 'call') facts = { opaque: found.name, sites: [], session: false, unreadHandler: true, line: 1 };
      handlers.set(key, facts);
    }
    return handlers.get(key);
  };

  // ---- 1 and 3: handlers ----
  for (const route of routes) {
    if (route.kind === 'app-page') continue;
    const { file, kind } = route;
    const source = project.text(file);
    if (source === null) { bad.add(file); continue; }
    const exported = kind === 'app-route'
      ? HANDLER_NAMES.filter((m) => new RegExp(`export\\s+(?:async\\s+)?(?:function\\s+|const\\s+|let\\s+)${m}\\b|export\\s*\\{[^}]*\\b${m}\\b`).test(source))
      : kind === 'page' ? (/getServerSideProps/.test(source) ? ['getServerSideProps'] : [])
        : /export\s+default|module\.exports/.test(source) ? ['default'] : [];
    const method = (name) => (name === 'default' ? 'ANY' : name === 'getServerSideProps' ? 'GET' : name);
    if (!canMatter(file)) {
      for (const name of exported) subject(`route:${file}#${method(name)}`, file, 'safe');
      continue;
    }
    const module = project.load(file);
    if (!module) { bad.add(file); continue; }
    const config = (name) => (module.exports.has(name) ? unwrap(module.bindings.get(name)?.node) : null);
    const revalidate = config('revalidate');
    const dynamic = config('dynamic')?.value;
    const prerendered = dynamic !== 'force-dynamic' && ((revalidate?.type === 'NumericLiteral' && revalidate.value > 0) || dynamic === 'force-static');

    for (const name of exported) {
      const key = `route:${file}#${method(name)}`;
      const facts = factsOf(file, name);
      if (!facts) continue;
      const line = facts.sites[0]?.file === file ? facts.sites[0].line : facts.line;
      const marked = facts.sites.some((s) => s.values.some((v) => v.text !== undefined && cacheKind(s.name, v.text) === 'public' && !(s.status >= 400)));
      const unsure = (why, at = line, cookie = null) => { subject(key, file, 'unverified'); findings.push(unsureFinding(key, file, at, why, cookie)); };

      if (facts.unreadHandler) {
        if (/s-maxage|['"`]public\b/i.test(source)) unsure('opaque', 1);
        else subject(key, file, 'safe');
        continue;
      }
      if (facts.session) {
        const result = judgeSites(facts);
        if (result.verdict === 'vulnerable') {
          subject(key, file, 'vulnerable');
          const at = result.site.file === file ? result.site.line : line;
          const where = result.site.file === file ? `line ${result.site.line}` : `line ${result.site.line} of ${shown(result.site.file)}`;
          findings.push(finding(RULE, key, file, at, {
            title: `${shown(file)} sends one person's data with a header that lets everyone's cache keep it.`,
            description: `The handler reads who is signed in, then marks its answer "${shown(result.value)}" (${shown(result.site.name)}, ${where}). Public, or s-maxage above zero, means a shared cache may store the answer and serve it to someone else.`,
            fix: `In ${shown(file)}, change the caching header. ${FIX_VALUE}`,
            evidence: `${shown(result.site.file)}:${result.site.line} ${shown(result.site.name)}: ${shown(result.value)}`,
          }));
          continue;
        }
        if (result.verdict === 'ambiguous') { unsure(result.why); continue; }
        if (result.verdict === 'unknown') { unsure('value'); continue; }
        if (prerendered && name === 'GET') {
          subject(key, file, 'vulnerable');
          findings.push(finding(RULE, key, file, lineOf(revalidate) ?? line, {
            confidence: 'medium',
            title: `${shown(file)} reads who is signed in but is also set to be cached and reused for everyone.`,
            description: 'The route exports revalidate or force-static, which tells Next.js to build the answer once and serve the same copy to all visitors, while the handler looks up the signed-in user.',
            fix: `In ${shown(file)}, remove the revalidate and force-static exports, or add export const dynamic = 'force-dynamic'. ${FIX_VALUE}`,
            evidence: `${shown(file)} exports revalidate or force-static`,
          }));
          continue;
        }
      } else if (marked && (facts.opaque || facts.dbCookies || facts.cookie !== null)) {
        unsure(facts.opaque ? 'opaque' : facts.dbCookies ? 'database' : 'cookie', line, facts.cookie);
        continue;
      }
      subject(key, file, 'safe');
    }
  }

  // ---- Workers: the cache API ----
  const workers = projectFiles(ctx).filter((f) => CODE_FILE.test(f) && !leftOut(f));
  const hasWrangler = projectFiles(ctx).some((f) => WRANGLER.test(f));
  for (const file of workers) {
    const source = project.text(file);
    if (source === null) { bad.add(file); continue; }
    if (!/caches\.(?:default|open)/.test(source) && !(hasWrangler && /s-maxage|['"`]public\b/.test(source) && /\bfetch\s*\(\s*(?:request|req)\b/.test(source))) continue;
    const module = project.load(file);
    if (!module) { bad.add(file); continue; }
    if (routes.some((r) => r.file === file)) continue;
    for (const fn of workerHandlers(module.program)) {
      const facts = read(project, fn, module);
      const key = `route:${file}#FETCH`;
      if (!facts.puts.length && !facts.sites.length) continue;
      let state = 'safe';
      let site = null;
      if (facts.session) {
        const stored = facts.puts.filter((p) => !p.conds.some((c) => signedState(c.test, c.truth, facts.names, facts.locals) === 'out'));
        const refused = facts.sites.some((s) => s.values.some((v) => v.text !== undefined && cacheKind(s.name, v.text) === 'private'));
        for (const put of stored) {
          const keyKind = cacheKey(put, facts.names);
          if (keyKind === 'identity' || state === 'vulnerable') continue;
          state = keyKind === 'request' && !refused ? 'vulnerable' : 'unverified';
          site = put;
        }
        const marked = judgeSites(facts);
        if (state === 'safe' && marked.verdict === 'vulnerable' && !facts.puts.length) { state = 'vulnerable'; site = marked.site; }
      }
      subject(key, file, state);
      if (state === 'vulnerable') {
        findings.push(finding(RULE, key, file, site.line, {
          confidence: 'medium',
          title: `The Worker in ${shown(file)} can serve one person's answer to another from its cache.`,
          description: 'The Worker looks at the login cookie or Authorization header, then stores or marks the answer for shared caching under a key that does not include who the person is.',
          fix: `In ${shown(file)}, do not call cache.put (and do not send public or s-maxage) when the request carries login details. Check for the Authorization header or session cookie first, or include the user id in the cache key after checking it.`,
          evidence: `${shown(file)}:${site.line} stores a response for a signed-in request`,
        }));
      } else if (state === 'unverified') findings.push(unsureFinding(key, file, site.line, 'key'));
    }
  }

  // ---- 2: header rules in configuration ----
  const { rules, unread } = headerRules(ctx);
  for (const file of unread) bad.add(file);

  const readsSession = new Map();
  const sessionRoute = (route) => {
    if (!readsSession.has(route.file)) {
      const text = project.text(route.file) ?? '';
      let hit = false;
      if (/auth|session|cookies|currentUser|getUser|authorization|supabase|require/i.test(text)) {
        const names = route.kind === 'app-route' ? HANDLER_NAMES : route.kind === 'page' ? ['default', 'getServerSideProps'] : ['default'];
        hit = names.some((name) => factsOf(route.file, name)?.session);
      }
      readsSession.set(route.file, hit);
    }
    return readsSession.get(route.file);
  };
  /**
   * True when the project itself treats this address as signed-in: its middleware asks for a session there, or the page, the
   * layout above it or the GET handler checks one. Only this makes a rule in a configuration file block.
   */
  const middlewareAsks = middlewareReader(analyzer);
  const signedIn = (route) => {
    const isPages = route.kind === 'page' || route.kind === 'pages-api';
    const names = route.kind === 'app-route' ? ['GET'] : route.kind === 'page' ? ['default', 'getServerSideProps'] : ['default'];
    const source = project.text(route.file) ?? '';
    if (route.kind === 'app-route' && !/\bGET\b/.test(source)) return false;
    if (ctx.detection.nextjs && route.kind !== 'function' && middlewareAsks(route.file, isPages, { strict: true })) return true;
    if (names.some((name) => factsOf(route.file, name)?.session)) return true;
    if (route.kind !== 'app-page') return false;
    // a layout below the app folder guards the pages under it; the outermost one often only reads the session to draw a menu
    for (let dir = path.posix.dirname(route.file); /(?:^|\/)app\//.test(dir); dir = path.posix.dirname(dir)) {
      const layout = ['tsx', 'jsx', 'ts', 'js'].map((e) => `${dir}/layout.${e}`).find((file) => project.files.has(file));
      if (layout && factsOf(layout, 'default')?.session) return true;
    }
    return false;
  };
  /** True when the handler sends its own private header, which wins over the configuration. */
  const ownPrivate = (route) => route.kind !== 'app-page' && ['GET', 'POST', 'default'].some((name) => {
    const facts = handlers.get(`${route.file}#${name}`);
    return facts?.sites.some((s) => s.values.some((v) => v.text !== undefined && cacheKind(s.name, v.text) === 'private'));
  });

  const kindsOf = (rule) => rule.headers.filter((h) => CACHE_HEADERS.has(h.name)).flatMap((h) => h.values.map((v) => ({ header: h, text: v.text, kind: v.text === undefined ? null : cacheKind(h.name, v.text) })));
  const patterns = new Map(rules.map((r) => [r, sourcePattern(r.source, r.format)]));

  for (const rule of rules) {
    const key = `header-rule:${rule.file}#${rule.source ?? 'headers'}`;
    const hit = kindsOf(rule).find((k) => k.kind === 'public');
    // a list built by code (map, concat, a package) in a file that speaks of caching cannot be called safe
    if (!hit && rule.unread && /cache-control|s-maxage|surrogate-control/i.test(project.text(rule.file) ?? '') && !staticSource(rule.source ?? '')) {
      if (!subjects.has(key) || subjects.get(key).state === 'safe') {
        subject(key, rule.file, 'unverified');
        findings.push(finding(UNVERIFIED, key, rule.file, rule.line, {
          unverified: true,
          title: `Could not verify: VSG could not read the caching rules built in ${shown(rule.file)}.`,
          description: 'The header rules, or part of one, are built by code this check does not work out, and the file sets caching headers. VSG cannot tell which pages a shared cache may keep.',
          fix: `In ${shown(rule.file)}, check by hand what each rule sends and for which URLs, or write the rules out as plain objects so they can be read.`,
          evidence: `${shown(rule.file)}:${rule.line} builds header rules with code`,
        }));
      }
      for (const r of routes.filter((r) => r.kind !== 'app-page' && r.file.startsWith(rule.scope) && sessionRoute(r))) subject(`route:${r.file}#GET`, r.file, 'unverified');
      continue;
    }
    if (rule.source === null) continue;
    if (!hit || staticSource(rule.source)) { subject(key, rule.file, 'safe'); continue; }
    const scoped = routes.filter((r) => r.file.startsWith(rule.scope));
    const pattern = patterns.get(rule);
    const literalPrivate = privateUrl(rule.source);
    if (!pattern || rule.conditional) {
      if (literalPrivate || scoped.some((r) => privateUrl(r.url) || sessionRoute(r))) {
        if (!subjects.has(key) || subjects.get(key).state === 'safe') {
          subject(key, rule.file, 'unverified');
          findings.push(finding(UNVERIFIED, key, rule.file, hit.header.line, {
            unverified: true,
            title: `Could not verify: a caching rule in ${shown(rule.file)} may let a shared cache keep private pages.`,
            description: `The rule for "${shown(rule.source)}" marks responses "${shown(hit.text)}". ${rule.conditional ? 'It only applies under a condition' : 'Its pattern is one VSG cannot match against your pages'}, and the project has pages for signed-in people.`,
            fix: `In ${shown(rule.file)}, check by hand which URLs the rule for "${shown(rule.source)}" covers. Narrow it to public pages and static files only.`,
            evidence: `${shown(rule.file)}:${hit.header.line} ${shown(hit.header.name)}: ${shown(hit.text)}`,
          }));
        }
      }
      if (!subjects.has(key)) subject(key, rule.file, 'safe');
      continue;
    }
    const catchAll = pattern.test('/zz-any/zz-path') || pattern.test('/api/zz-any') || pattern.test('/zz-any');
    const overridden = (url) => rules.some((other) => other !== rule && other.file === rule.file && !other.conditional && patterns.get(other)?.test(url)
      && (rule.format === 'next' ? other.order > rule.order : other.source.replace(/[*(:].*$/, '').length > rule.source.replace(/[*(:].*$/, '').length)
      && kindsOf(other).some((k) => k.header.name === hit.header.name && k.kind !== 'public'));
    const covered = scoped.find((r) => pattern.test(r.url) && !overridden(r.url) && (sessionRoute(r) || (!catchAll && privateUrl(r.url))) && !ownPrivate(r));
    const signed = scoped.find((r) => pattern.test(r.url) && !overridden(r.url) && signedIn(r) && !ownPrivate(r));
    const bare = rule.source.replace(/\/?(?:\*|:\w+[*+?]?|\(\.\*\))$/, '') || '/';
    if (signed || covered || (literalPrivate && !catchAll && !overridden(bare))) {
      // the handlers under it are not safe either: moving their header into this rule repairs nothing
      for (const r of scoped.filter((r) => r.kind !== 'app-page' && pattern.test(r.url) && !overridden(r.url) && sessionRoute(r) && !ownPrivate(r))) subject(`route:${r.file}#GET`, r.file, 'unverified');
      if (subjects.get(key)?.state === 'vulnerable') continue;
      subject(key, rule.file, 'vulnerable');
      const tied = signed
        ? ` It covers ${shown(signed.url)} (${shown(signed.file)}), which the project treats as signed-in.`
        : `${covered ? ` It covers ${shown(covered.url)} (${shown(covered.file)}).` : ''} VSG could not tie this pattern to a page or route that it can see checking who is signed in, so this does not block: check which addresses it covers.`;
      findings.push(finding(RULE, key, rule.file, hit.header.line, {
        confidence: signed ? 'high' : 'medium',
        title: `A caching rule in ${shown(rule.file)} lets shared caches keep pages that are private.`,
        description: `The rule for "${shown(rule.source)}" sets ${shown(hit.header.name)} to "${shown(hit.text)}".${tied}`,
        fix: `In ${shown(rule.file)}, remove the public or s-maxage setting from the rule for "${shown(rule.source)}", or limit that rule to public pages and static files. ${FIX_VALUE}`,
        evidence: `${shown(rule.file)}:${hit.header.line} ${shown(hit.header.name)}: ${shown(hit.text)}`,
      }));
    } else subject(key, rule.file, 'safe');
  }

  for (const file of project.unparsed) bad.add(file);
  for (const file of project.unread) bad.add(file);
  const problems = [...bad].sort();
  const notes = problems.length ? [`could not read or parse ${problems.map(shown).join(', ')}`] : [];
  const used = frameworks(ctx);
  for (const f of used.filter((f) => f.file)) notes.push(`could not verify ${f.name}: this check does not read its handlers, and ${shown(f.file)} sets caching`);
  const quiet = used.filter((f) => !f.file).map((f) => f.name);
  return {
    status: 'ran', degraded: notes.length > 0, reason: notes.length ? `degraded: ${notes.join('. ')}` : quiet.length ? `this check does not read ${quiet.join(', ')} handlers; none of their server files set caching` : '',
    findings, subjects: [...subjects.values()].sort((a, b) => (a.id < b.id ? -1 : 1)), evidence: {},
  };
}

/** What a cache.put stores under: 'request' (the URL only), 'identity' (includes who asks) or 'other'. */
function cacheKey(put, names) {
  let node = unwrap(put.node.arguments[0]);
  for (let i = 0; i < 4 && node?.type === 'Identifier'; i++) {
    const next = put.env.locals.get(node.name)?.[0]?.node;
    if (!next) break;
    node = unwrap(next);
  }
  let identity = false;
  walkFlow(node, (n) => { if (n.type === 'Identifier' && (names.has(n.name) || IDENTITY.test(n.name))) identity = true; return !identity; });
  if (identity) return 'identity';
  if (node?.type === 'Identifier') return /^(?:request|req)$/.test(node.name) ? 'request' : 'other';
  if (node?.type === 'NewExpression' && node.callee.name === 'Request') return 'request';
  if (chainNames(node).join('.') === 'event.request' || /\.url$/.test(chainNames(node).join('.'))) return 'request';
  return 'other';
}

/** The functions that answer requests in a Worker: the fetch method of the default export, onRequest, or a fetch event listener. */
function workerHandlers(program) {
  const out = [];
  walkFlow(program, (n) => {
    const name = n.key ? keyName(n.key) : n.id?.name;
    if (n.type === 'ObjectMethod' && name === 'fetch') out.push(n);
    else if (n.type === 'ObjectProperty' && name === 'fetch' && isFunction(unwrap(n.value))) out.push(unwrap(n.value));
    else if (n.type === 'ClassMethod' && name === 'fetch') out.push(n);
    else if (n.type === 'FunctionDeclaration' && (/^onRequest/.test(name ?? '') || name === 'handleRequest')) out.push(n);
    else if (isCall(n) && chainNames(n.callee).at(-1) === 'addEventListener' && n.arguments[0]?.value === 'fetch') {
      const fn = unwrap(n.arguments[1]);
      if (isFunction(fn)) out.push(fn);
    }
    return true;
  });
  return out.slice(0, 1);
}

export default { id, title, modes, requiredIn, applies, run };
