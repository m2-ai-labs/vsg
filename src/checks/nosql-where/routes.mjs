// Where a request handler is registered and what runs before it: router.METHOD(path, ...middleware, handler), router.route(path),
// router.use(...) and the apps a router is mounted under. Reads syntax trees only.
import { dottedName, isFunction, unwrap, walk } from '../_lib/js-ast.mjs';
import { keyName } from '../_lib/resolve.mjs';
import { conditional, setsTrue } from './settings.mjs';

const METHODS = new Set(['get', 'post', 'put', 'patch', 'delete', 'all', 'options', 'head']);
const REGISTERS = /express-mongo-sanitize|['"]query parser['"]|\.\s*(?:use|route)\s*\(|[\w$]*(?:router|app|server|api|fastify|routes)[\w$]*\s*\.\s*(?:get|post|put|patch|delete|all)\s*\(|\.\s*(?:get|post|put|patch|delete|all)\s*\(\s*['"`]\/|createServer|\(\s*app\s*[,)]/i;
const ROUTER_NAME = /router|routes|app$|^app|server|api|fastify/i;

// Packages whose middleware does not judge the values of a request.
const HARMLESS_PACKAGE = /^(?:cors|helmet|morgan|compression|cookie-parser|cookie-session|express-session|passport(?:-[\w-]+)?|express-rate-limit|express-slow-down|rate-limiter-flexible|multer|pino-http|express-winston|connect-timeout|response-time|serve-static|serve-favicon|csurf|csrf-csrf|body-parser|express-jwt|express-fileupload|express-async-handler|method-override|swagger-ui-express|hpp|@clerk\/.+|@koa\/cors|koa-bodyparser|koa-body|koa-logger|koa-helmet|hono\/(?:cors|logger|jwt|secure-headers|bearer-auth|basic-auth))$/;
// Packages whose whole purpose is to check or clean request values.
const VALIDATOR_PACKAGE = /^(?:express-validator|celebrate|zod-express-middleware|express-joi-validation|express-zod-api|express-openapi-validator|@hono\/zod-validator|express-mongo-sanitize|mongo-sanitize)$/;
const CHECKS = /^(?:parse|safeParse|parseAsync|safeParseAsync|validate|validateSync|validateAsync|test|sanitize|mongoSanitize)$/;
const JUDGES = /valid|schema|saniti|celebrate|rules|clean|escape|strip|xss|^check(?:Body|Schema|Query|Params)?$|^(?:body|query|param)$/i;
// Whole words of a name that mark a step as about something other than the request's values: requireAuth, rateLimit, isLoggedIn.
// Words, not substrings: loginRules is not a logger.
const HARMLESS_WORDS = new Set(['auth', 'authn', 'authz', 'authenticate', 'authenticated', 'authentication', 'authorize', 'authorized', 'authorization',
  'protect', 'protected', 'guard', 'session', 'token', 'admin', 'role', 'roles', 'permission', 'permissions', 'logged', 'logger', 'logging', 'log', 'limit',
  'limiter', 'ratelimit', 'throttle', 'cors', 'helmet', 'upload', 'uploader', 'multer', 'compress', 'compression', 'cookie', 'cookies', 'csrf', 'timeout',
  'static', 'passport', 'jwt']);
const harmlessName = (name) => /notfound|errorhandler/i.test(name) || name.split(/[._$-]+|(?<=[a-z0-9])(?=[A-Z])/).some((w) => HARMLESS_WORDS.has(w.toLowerCase()));
const HARMLESS_CALL = /auth|session|token|verify|log|user|jwt|decode/i;

const isCall = (n) => n?.type === 'CallExpression' || n?.type === 'OptionalCallExpression';
const isMember = (n) => n?.type === 'MemberExpression' || n?.type === 'OptionalMemberExpression';
const propOf = (n) => (n.property.type === 'StringLiteral' ? n.property.value : n.computed ? null : n.property.name ?? null);
const isRouterMaker = (n) => (isCall(n) || n?.type === 'NewExpression') && /(^|\.)(?:Router|express|Hono|fastify|Fastify|Koa)$/.test(dottedName(n.callee) ?? '');
const requireOf = (n) => (isCall(n) && n.callee.name === 'require' && n.arguments[0]?.type === 'StringLiteral' ? n.arguments[0].value : null);

/** A middleware function that can be read and plainly leaves the request's values alone. */
function leavesValuesAlone(fn) {
  if (fn.params.length === 4) return true; // an error handler
  let alone = true;
  walk(fn, (n) => {
    if (n.type === 'Identifier' && /^(?:body|query|params)$/.test(n.name)) alone = false;
    if (isCall(n) && n.arguments.some((a) => a.type === 'Identifier' && /^(?:req|request|ctx|c)$/.test(a.name)) && !HARMLESS_CALL.test(dottedName(n.callee) ?? '')) alone = false;
    return alone;
  });
  return alone;
}

export function createRoutes(project, files) {
  const locals = new Map(); // file -> Map name -> declared values anywhere in the file
  const handlers = new Map(); // function node -> [registration]
  const uses = []; // { router, file, start, args }
  const mounts = new Map(); // router key -> [{ parent, file, start, middleware }]
  const parsers = []; // app.set('query parser', 'simple'): { router, file, start, unsure }
  const factories = []; // every real call of express-mongo-sanitize: { node, module }
  const first = new Map(); // router key + file -> where the router is first used in it
  const used = (router, file, start) => {
    if (!first.has(router)) first.set(router, new Map());
    const byFile = first.get(router);
    byFile.set(file, Math.min(byFile.get(file) ?? Infinity, start));
  };

  /** True for a call of the express-mongo-sanitize middleware factory that really removes operators. */
  function isFactory(node, module) {
    if (!isCall(node)) return false;
    const callee = unwrap(node.callee);
    const source = callee.type === 'Identifier' ? module.imports.get(callee.name)?.source ?? requireOf(unwrap(declared(module).get(callee.name)))
      : requireOf(callee);
    return source === 'express-mongo-sanitize' && !setsTrue(node.arguments[0], 'dryRun');
  }

  /** The factory call a step stands for (also through a name), or null. */
  function sanitizerIn(node, module, depth = 0) {
    const n = unwrap(node);
    if (!n || depth > 4) return null;
    if (n.type === 'ArrayExpression') return n.elements.map((e) => sanitizerIn(e, module, depth + 1)).find(Boolean) ?? null;
    if (isFactory(n, module)) return n;
    if (n.type !== 'Identifier' && !isMember(n)) return null;
    const value = valueOf(n, module);
    return value?.node ? sanitizerIn(value.node, value.module, depth + 1) : null;
  }

  const declared = (module) => {
    if (!locals.has(module.file)) {
      const map = new Map();
      walk(module.program, (n) => {
        const name = n.type === 'VariableDeclarator' ? n.id.name : n.type === 'FunctionDeclaration' || n.type === 'ClassDeclaration' ? n.id?.name : null;
        const value = n.type === 'VariableDeclarator' ? n.init : n;
        if (name && value && !map.has(name)) map.set(name, value);
        return true;
      });
      locals.set(module.file, map);
    }
    return locals.get(module.file);
  };

  /** What a module exports under a name, following CommonJS `module.exports = { a }`: { module, node } | null. */
  function exportOf(file, name) {
    const found = exportedAs(file, name);
    // module.exports = router names a local: follow it to what it holds.
    return found?.node?.type === 'Identifier' ? valueOf(found.node, found.module, 1) ?? found : found;
  }

  function exportedAs(file, name) {
    let hit = project.exported(file, name);
    if (hit.type === 'namespace') return { module: hit.module, node: null, namespace: true };
    if (hit.type === 'binding') return { module: hit.module, node: hit.binding.node };
    if (name === 'default') return null;
    hit = project.exported(file, 'default');
    if (hit.type !== 'binding') return null;
    return memberOf({ module: hit.module, node: hit.binding.node }, name, 1);
  }

  /** Follows names, imports and require() to the value an expression stands for: { module, node, namespace? } | null. */
  function valueOf(node, module, depth = 0) {
    const n = unwrap(node);
    if (!n || depth > 6) return null;
    const source = requireOf(n);
    if (source) {
      const target = project.resolve(module.file, source);
      if (!target.file) return null;
      const loaded = project.load(target.file);
      return loaded && (exportOf(target.file, 'default') ?? { module: loaded, node: null, namespace: true });
    }
    if (n.type === 'Identifier') {
      const imp = module.imports.get(n.name);
      if (imp) {
        const target = project.resolve(module.file, imp.source);
        if (!target.file) return null;
        const loaded = project.load(target.file);
        if (!loaded) return null;
        const hit = imp.imported === '*' ? null : exportOf(target.file, imp.imported);
        if (imp.imported === '*') return exportOf(target.file, 'default') ?? { module: loaded, node: null, namespace: true };
        if (!hit) return null;
        return hit;
      }
      const local = declared(module).get(n.name);
      if (local && local !== n) return local.type === 'Identifier' || requireOf(unwrap(local)) ? valueOf(local, module, depth + 1) : { module, node: local };
      return null;
    }
    if (isMember(n)) {
      const holder = valueOf(n.object, module, depth + 1);
      const name = propOf(n);
      return holder && name ? memberOf(holder, name, depth + 1) : null;
    }
    return { module, node: n };
  }

  /** The property `name` of an object, module namespace, class or class instance. */
  function memberOf(holder, name, depth) {
    if (depth > 6) return null;
    // const users = require('./users'): exports.login and module.exports = { login } are both read here.
    const named = project.exported(holder.module.file, name);
    if (holder.namespace) return named.type === 'binding' ? { module: named.module, node: named.binding.node } : null;
    let node = unwrap(holder.node);
    let module = holder.module;
    if (node?.type === 'NewExpression') {
      const made = valueOf(node.callee, module, depth + 1);
      node = unwrap(made?.node);
      module = made?.module ?? module;
    }
    if (node?.type === 'ObjectExpression') {
      const p = node.properties.find((q) => q.key && String(keyName(q.key)) === name);
      if (!p) return null;
      return p.type === 'ObjectMethod' ? { module, node: p } : valueOf(p.value, module, depth + 1);
    }
    if (node?.type === 'ClassDeclaration' || node?.type === 'ClassExpression') {
      const p = node.body.body.find((q) => q.key && String(keyName(q.key)) === name);
      return p ? { module, node: isFunction(p) ? p : unwrap(p.value) } : null;
    }
    return null;
  }

  /** The functions an argument of a registration may run. */
  function functionsOf(node, module, depth = 0) {
    const n = unwrap(node);
    if (!n || depth > 4) return [];
    if (isFunction(n)) return [n];
    if (n.type === 'ArrayExpression') return n.elements.flatMap((e) => functionsOf(e, module, depth + 1));
    if (isCall(n) && !requireOf(n)) {
      const callee = unwrap(n.callee);
      if (isMember(callee) && propOf(callee) === 'bind') return functionsOf(callee.object, module, depth + 1);
      return n.arguments.flatMap((a) => functionsOf(a, module, depth + 1));
    }
    const value = valueOf(n, module);
    const target = unwrap(value?.node);
    if (!target) return [];
    return isFunction(target) ? [target] : functionsOf(target, value.module, depth + 1);
  }

  /** A stable key for the router or app an expression names. */
  function routerKey(node, module) {
    const value = valueOf(node, module);
    const target = unwrap(value?.node);
    return target && isRouterMaker(target) ? target : `${module.file}#${dottedName(node) ?? '?'}`;
  }

  /** The router an argument of use() mounts, or null when it is middleware. */
  function routerIn(node, module) {
    const value = valueOf(node, module);
    const target = unwrap(value?.node);
    return target && isRouterMaker(target) && !/(^|\.)(?:json|urlencoded)$/.test(dottedName(target.callee) ?? '') ? target : null;
  }

  /** null for a step that cannot change what reaches the handler, else its name. */
  function suspect(node, module) {
    const n = unwrap(node);
    if (!n) return null;
    if (isFunction(n)) return leavesValuesAlone(n) ? null : 'an inline step';
    if (n.type === 'ObjectExpression') {
      // Fastify: { schema, preHandler, preValidation }
      const hit = n.properties.find((p) => p.key && /^(?:schema|preHandler|preValidation)$/.test(String(keyName(p.key))));
      return hit ? String(keyName(hit.key)) : null;
    }
    const callee = isCall(n) ? unwrap(n.callee) : n;
    const full = (dottedName(callee) ?? '').replace(/\(\)/g, '');
    const name = full.split('.').pop() || 'a middleware';
    let root = callee;
    while (isMember(root) || isCall(root)) root = unwrap(isCall(root) ? root.callee : root.object);
    const source = requireOf(isCall(n) ? unwrap(n.callee) : n) ?? requireOf(root) ?? module.imports.get(root?.name)?.source
      ?? requireOf(unwrap(unwrap(declared(module).get(root?.name))?.callee)) ?? null;
    if (/^express\.(?:json|urlencoded|static|raw|text)$/.test(full) || (source && HARMLESS_PACKAGE.test(source))) return null;
    if (JUDGES.test(name) || (source && /validator|mongo-sanitize|celebrate/.test(source))) return name;
    const value = valueOf(callee, module);
    const target = unwrap(value?.node);
    if (target && isFunction(target)) return leavesValuesAlone(target) ? null : name;
    // const upload = multer(...), const limiter = rateLimit(...)
    if (target && isCall(target)) return suspect(target, value.module);
    return harmlessName(full) ? null : name;
  }

  /** True when a step visibly checks or cleans request values: a validator package, a Fastify schema, or readable code that does it. */
  function constrains(node, module) {
    const n = unwrap(node);
    if (!n) return false;
    if (n.type === 'ArrayExpression') return n.elements.some((e) => constrains(e, module));
    if (n.type === 'ObjectExpression') return n.properties.some((p) => p.key && String(keyName(p.key)) === 'schema');
    let root = n;
    while (isMember(root) || isCall(root)) root = unwrap(isCall(root) ? root.callee : root.object);
    const source = requireOf(root) ?? requireOf(isCall(n) ? unwrap(n.callee) : n) ?? module.imports.get(root?.name)?.source
      ?? requireOf(unwrap(declared(module).get(root?.name))) ?? null;
    if (source && VALIDATOR_PACKAGE.test(source)) return true;
    const value = isFunction(n) ? { module, node: n } : valueOf(isCall(n) ? n.callee : n, module);
    const target = unwrap(value?.node);
    if (!target || !isFunction(target)) return false;
    const ofRequest = (expression) => {
      let hit = false;
      walk(expression, (x) => { if (x.type === 'Identifier' && /^(?:body|query|params|req|request)$/.test(x.name)) hit = true; return !hit; });
      return hit;
    };
    let found = false;
    walk(target, (x) => {
      if (x.type === 'UnaryExpression' && x.operator === 'typeof' && ofRequest(x.argument)) found = true;
      if (isCall(x) && CHECKS.test((dottedName(x.callee) ?? '').split('.').pop()) && x.arguments.some(ofRequest)) found = true;
      return !found;
    });
    return found;
  }

  function add(fn, registration) {
    if (!handlers.has(fn)) handlers.set(fn, []);
    handlers.get(fn).push(registration);
  }

  function read(module) {
    walk(module.program, (node, ancestors) => {
      if (!isCall(node)) return true;
      if (isFactory(node, module)) factories.push(node);
      const callee = unwrap(node.callee);
      if (callee.type === 'Identifier' || requireOf(callee)) {
        // require('./routes')(app) and registerRoutes(app)
        const app = node.arguments[0];
        if (app?.type === 'Identifier' && /^(?:app|router|server)$/.test(app.name)) {
          for (const fn of functionsOf(callee, module)) {
            if (fn.params[0]?.type !== 'Identifier') continue;
            const inner = project.load(fileOf.get(fn) ?? '') ?? null;
            if (inner) mount(`${inner.file}#${fn.params[0].name}`, routerKey(app, module), module, node.start, []);
          }
        }
        if (/createServer$/.test(dottedName(callee) ?? '')) for (const a of node.arguments) for (const fn of functionsOf(a, module)) add(fn, { router: null, file: module.file, start: node.start, args: [] });
        return true;
      }
      if (!isMember(callee)) return true;
      const method = propOf(callee);
      if (/(^|\.)createServer$/.test(dottedName(callee) ?? '')) {
        for (const a of node.arguments) for (const fn of functionsOf(a, module)) add(fn, { router: null, file: module.file, start: node.start, args: [] });
      } else if (method === 'use') {
        const router = routerKey(callee.object, module);
        const rest = node.arguments[0]?.type === 'StringLiteral' ? node.arguments.slice(1) : node.arguments;
        const middleware = [];
        const mounted = [];
        for (const a of rest) {
          // Koa: app.use(router.routes())
          const made = isCall(unwrap(a)) ? unwrap(unwrap(a).callee) : null;
          const found = routerIn(isMember(made) && propOf(made) === 'routes' ? made.object : a, module);
          if (found) mounted.push(found); else middleware.push({ node: a, module });
        }
        for (const child of mounted) mount(child, router, module, node.start, [...middleware]);
        const scope = node.arguments[0]?.type === 'StringLiteral' ? node.arguments[0].value : '/';
        used(router, module.file, node.start);
        if (!mounted.length) uses.push({ router, file: module.file, start: node.start, args: middleware.map((m) => ({ ...m, weak: conditional(ancestors) || scope !== '/' })) });
      } else if (method === 'set' && node.arguments[0]?.value === 'query parser' && node.arguments[1]?.value === 'simple') {
        parsers.push({ router: routerKey(callee.object, module), file: module.file, start: node.start, unsure: conditional(ancestors) });
      } else if (METHODS.has(method)) {
        let object = unwrap(callee.object);
        let chained = false;
        const before = [];
        // router.route('/x').get(a).post(mw, b)
        while (isCall(object) && isMember(unwrap(object.callee))) {
          const inner = unwrap(object.callee);
          if (propOf(inner) === 'route') { chained = true; object = unwrap(inner.object); break; }
          if (propOf(inner) === 'all') before.push(...object.arguments.map((a) => ({ node: a, module })));
          object = unwrap(inner.object);
        }
        const first = node.arguments[0];
        const pathLike = first && ((first.type === 'StringLiteral' && /^[/*]/.test(first.value)) || ['TemplateLiteral', 'RegExpLiteral'].includes(first.type)
          || (ROUTER_NAME.test(dottedName(object) ?? '') && node.arguments.length > 1));
        if (!chained && !pathLike) return true;
        const args = node.arguments.slice(chained ? 0 : 1);
        if (!args.length) return true;
        const last = args.at(-1);
        const wrappers = [];
        let handler = unwrap(last);
        // router.post('/x', checkIt(handler)): the wrapper is a step too.
        while (isCall(handler) && !requireOf(handler)) {
          const name = (dottedName(handler.callee) ?? '').split('.').pop();
          if (name !== 'bind' && !/^(?:asyncHandler|catchAsync|wrapAsync|asyncWrapper|wrap|tryCatch|use)$/i.test(name ?? '')) wrappers.push({ node: handler.callee, module });
          handler = unwrap(handler.arguments.find((a) => functionsOf(a, module).length));
        }
        const registration = { router: routerKey(object, module), file: module.file, start: node.start, args: [...before, ...args.slice(0, -1).map((a) => ({ node: a, module })), ...wrappers] };
        used(registration.router, module.file, node.start);
        for (const fn of functionsOf(last, module)) add(fn, registration);
      }
      return true;
    });
  }

  function mount(child, parent, module, start, middleware) {
    if (child === parent) return;
    if (!mounts.has(child)) mounts.set(child, []);
    mounts.get(child).push({ parent, file: module.file, start, middleware });
  }

  const fileOf = new Map(); // function node -> file, for functions that take the app
  const modules = [];
  for (const { file, text } of files) {
    if (text === null || !REGISTERS.test(text)) continue;
    const module = project.load(file);
    if (!module) continue;
    modules.push(module);
    walk(module.program, (n) => { if (isFunction(n) && /^(?:app|router|server)$/.test(n.params[0]?.name ?? '')) fileOf.set(n, file); return true; });
  }
  for (const module of modules) read(module);

  /** Every step that runs before a point of a router, through the apps it is mounted under. */
  function steps(router, file, start, depth = 0, seen = new Set()) {
    if (!router || depth > 4 || seen.has(router)) return [];
    seen.add(router);
    // A use() in another file may run before or after: the order cannot be seen.
    const own = uses.filter((u) => u.router === router && (u.file !== file || u.start < start)).flatMap((u) => u.args.map((a) => (u.file === file ? a : { ...a, weak: true })));
    const above = (mounts.get(router) ?? []).flatMap((m) => [...m.middleware, ...steps(m.parent, m.file, m.start, depth + 1, seen)]);
    return [...own, ...above];
  }

  // Sanitizer calls that sit on a router VSG can identify. The others could be anywhere in front of a handler.
  const placed = new Set();
  for (const u of [...uses, ...[...mounts.values()].flat().map((m) => ({ router: m.parent, args: m.middleware }))]) {
    if (typeof u.router !== 'string') for (const a of u.args) { const hit = sanitizerIn(a.node, a.module); if (hit) placed.add(hit); }
  }
  for (const found of handlers.values()) for (const r of found) for (const a of r.args) { const hit = sanitizerIn(a.node, a.module); if (hit) placed.add(hit); }
  const unplaced = factories.some((f) => !placed.has(f));

  /** The apps at the top of the mounts of a router. */
  function roots(router, seen = new Set()) {
    if (seen.has(router)) return [];
    seen.add(router);
    const above = mounts.get(router) ?? [];
    return above.length ? above.flatMap((m) => roots(m.parent, seen)) : [router];
  }

  /** 'yes', 'maybe' or 'no': does the app that serves every one of these registrations read query strings as plain text? */
  function plainQuery(found) {
    if (!parsers.length) return 'no';
    if (!found) return 'maybe';
    let all = true;
    let some = false;
    for (const r of found) {
      const apps = roots(r.router);
      const sure = apps.length > 0 && apps.every((app) => parsers.some((p) => p.router === app && !p.unsure && p.start < (first.get(app)?.get(p.file) ?? Infinity)));
      all &&= sure;
      some ||= sure || apps.some((app) => typeof app === 'string' || parsers.some((p) => p.router === app));
    }
    return all ? 'yes' : some || parsers.some((p) => typeof p.router === 'string') ? 'maybe' : 'no';
  }

  return {
    /**
     * step: null when the handler is reachable with nothing that could validate before it, else { why, detail, constrained }.
     * sanitizer: whether express-mongo-sanitize runs before it ('yes', 'maybe', 'no'). plainQuery: the same for the simple query parser.
     */
    verdict(fn) {
      const found = fn ? handlers.get(fn) : null;
      if (!found) return { step: fn ? { why: 'noroute' } : null, sanitizer: factories.length ? 'maybe' : 'no', plainQuery: plainQuery(null) };
      const names = new Set();
      let constrained = true;
      let open = false;
      let always = true;
      let sometimes = false;
      for (const r of found) {
        const chain = [...r.args, ...steps(r.router, r.file, r.start)];
        const sanitizers = chain.filter((a) => sanitizerIn(a.node, a.module));
        always &&= sanitizers.some((a) => !a.weak);
        sometimes ||= sanitizers.length > 0;
        const suspects = chain.filter((a) => !sanitizerIn(a.node, a.module)).map((a) => suspect(a.node, a.module)).filter(Boolean);
        constrained &&= chain.some((a) => constrains(a.node, a.module));
        if (!suspects.length) open = true;
        for (const s of suspects) names.add(s);
      }
      return {
        step: open ? null : { why: 'registered', detail: [...names].sort().slice(0, 4).join(', '), constrained },
        sanitizer: always ? 'yes' : sometimes || unplaced ? 'maybe' : 'no',
        plainQuery: plainQuery(found),
      };
    },
  };
}
