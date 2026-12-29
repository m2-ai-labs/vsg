// The judgment shared by server-action-auth and route-auth. For one function it answers: (a) does it write, and where, and (b) is there
// a sign-in check whose result is tested before the first write on every path. It reads syntax trees only; nothing from the scanned
// project is imported or run.
//
// The walk follows the function statement by statement and carries a "state" for the current path: 0 no sign-in check, 1 VSG cannot
// tell, 2 a tested sign-in check. Calls into project functions are followed, so a function counts as a sign-in check because of what
// it does, not because of its name. Anything the walk cannot follow becomes level 1 or a "maybe" write, never silence and never a block.
import path from 'node:path';
import { sqlAuthFunctions } from '../code/auth-helpers.mjs';
import { isFunction, lineOf, unwrap, walk } from './js-ast.mjs';
import { keyName, projectFor } from './resolve.mjs';

/** Calls into project code are followed this many files away from the function being judged. */
export const MAX_FILE_DEPTH = 5;
const MAX_CALL_DEPTH = 8;

/** Function names accepted as a sign-in check when the function comes from a package VSG cannot read. */
const AUTH_NAME = /^(?:auth|getAuth|getUser|getSession|getClaims|getServerSession|currentUser|validateRequest|jwtVerify|getCurrentUser\w*|(?:require|assert|ensure)\w*(?:User|Auth|Session|Context|Admin|Member|Role|Permission|Owner|Access)\w*)$/;
const ENFORCING_NAME = /^(?:require|assert|ensure|jwtVerify$|protect$)/;
// "is this an admin", "has this role", "is the API key good": a guard by what it asks about. getAdminClient and the like are not.
const GUARDISH = /guard|check|verify|validate|protect|secure|authori[sz]e|auth|require|ensure|session|^(?:is|has)(?:Super)?(?:Admin|Staff|Internal|Cron)|^(?:is|has)\w*(?:Role|Permission|ApiKey|Signature|Secret|Token)/i;
const MUTATING_NAME = /^(?:create|update|delete|remove|save|insert|add|set|send|upsert|grant|revoke|ban|unban|approve|reject|cancel|mark|publish|archive|reset|transfer|charge|refund|invite|promote|demote|destroy|purge|wipe|disable|enable|make)(?![a-z])/;
const READLIKE = /^(?:get|find|list|read|fetch|load|format|parse|to|is|has|build|log)(?![a-z])/;
const LOGGING = /^(?:console|logger|log|Sentry|analytics|posthog|track|capture\w*|identify|setUser|trackEvent|info|warn|error|debug)$/;
const EXITS = new Set(['redirect', 'permanentRedirect', 'notFound', 'unauthorized', 'forbidden']);
const SESSION_COOKIE = /session|token|auth|sid|jwt|user/i;
/** Request headers that carry who is calling: a session, a token, a key shared with a job or another system, a signature. */
export const CREDENTIAL_HEADER = /^(?:authorization|cookie|(?:x-)?api-?key|x-[\w-]*(?:key|secret|token|signature|auth)|[\w-]+-signature(?:-256)?)$/i;
// An environment variable is a secret because of where it lives (on the server, not shipped to the browser), not because of its name.
// Names that are public by what they hold (an address, an id, a mode, the Supabase anon key) are not secrets wherever they live.
const BROWSER_ENV = /^(?:NEXT_PUBLIC_|PUBLIC_|VITE_|REACT_APP_|NUXT_PUBLIC_|EXPO_PUBLIC_|GATSBY_)/;
const PUBLIC_VALUE_ENV = /ANON|PUBLISHABLE|PUBLIC|(?:^|_)(?:URL|URI|HOST|HOSTNAME|ORIGIN|DOMAIN|PORT|ADDRESS|ENDPOINT|ID|ENV|MODE|REGION|NAME|VERSION|EMAIL|BUCKET|PLAN|TIER|LEVEL)S?$|^(?:CI|VERCEL|ENVIRONMENT)$/i;
const serverSecretName = (name) => !!name && !BROWSER_ENV.test(name) && !PUBLIC_VALUE_ENV.test(name);
const SECRET_CONSTANT = /secret|password|passwd|api_?key|token$/i;
/** Request headers that say where a request says it comes from. Any script can send any value, and the site address is public. */
const ADDRESS_HEADER = /^(?:origin|referr?er|host|x-forwarded-host)$/i;
const JSON_BODY = /^(?:json)$/;
const TOKEN_FIELD = /token|code|secret|otp|invite|key/i;
const PUBLIC_WORDS = new Set(['waitlist', 'subscriber', 'subscribers', 'newsletter', 'contact', 'contacts', 'lead', 'leads', 'feedback', 'message', 'messages']);
// Names in the list above that are too often private to pass on the name alone.
const UNSURE_PUBLIC_WORDS = new Set(['message', 'messages']);
const BUILTINS = new Set(['Map', 'Set', 'WeakMap', 'WeakSet', 'URLSearchParams', 'FormData', 'Headers', 'LRUCache', 'LRU', 'Array', 'Object', 'Date', 'Cache']);
const TRANSPARENT = new Set(['cache', 'unstable_cache', 'memo', 'withServerActionInstrumentation', 'wrapServerActionWithSentry', 'wrapRouteHandlerWithSentry', 'wrapApiHandlerWithSentry', 'withSentry']);
const VERIFYING_WRAPPERS = new Set(['verifySignatureAppRouter', 'verifySignature', 'verifySignatureEdge']);
const ACTION_FACTORIES = new Set(['createSafeActionClient', 'createServerActionProcedure', 'createServerAction', 'createSafeClient']);

const DB_NAMES = new Set(['prisma', 'db', 'tx', 'trx']);
const PRISMA_OPS = new Set(['create', 'createMany', 'createManyAndReturn', 'update', 'updateMany', 'upsert', 'delete', 'deleteMany']);
const TABLE_OPS = new Set(['insert', 'update', 'upsert', 'delete']);
const STORAGE_OPS = new Set(['upload', 'uploadToSignedUrl', 'update', 'remove', 'move', 'copy', 'createSignedUploadUrl']);
const BUCKET_OPS = new Set(['createBucket', 'updateBucket', 'deleteBucket', 'emptyBucket']);
const MONGO_OPS = new Set(['insertOne', 'insertMany', 'updateOne', 'updateMany', 'deleteOne', 'deleteMany', 'replaceOne', 'findOneAndUpdate', 'findOneAndDelete', 'findOneAndReplace', 'findByIdAndUpdate', 'findByIdAndDelete', 'findByIdAndRemove', 'bulkWrite']);
const KYSELY_OPS = new Set(['insertInto', 'updateTable', 'deleteFrom', 'replaceInto']);
const RAW_METHODS = new Set(['$executeRaw', '$executeRawUnsafe', '$queryRaw', '$queryRawUnsafe']);
const SQL_WRITE = /^\s*(?:with\b[\s\S]*?\)\s*)?(insert|update|delete|truncate|drop|alter)\b/i;
const SESSION_CALLS = /(?:^|\.)auth\.(getUser|getSession|getClaims)$/;
const LOGIN_CALLS = /(?:^|\.)auth\.(signInWithPassword|verifyOtp|exchangeCodeForSession|signInWithIdToken)$/;
const ENFORCING_CALLS = new Set(['constructEvent', 'constructEventAsync', 'verifyHeader', 'verifyHeaderAsync', 'validateAuthorizationCode', 'verifyWebhook']);
/** Enforcing calls that answer with a promise: without await (or return) their rejection stops nothing. */
const ASYNC_ENFORCING = new Set(['constructEventAsync', 'verifyHeaderAsync', 'validateAuthorizationCode', 'verifyWebhook']);
/** Sign-in lookups from packages that are known to answer with a promise, so testing the value itself checks nothing. */
const ASYNC_AUTH = /^(?:auth|getUser|getSession|getClaims|getServerSession|currentUser|validateRequest|jwtVerify)$/;
/** redirect(), notFound() and the rest only stop the request when they are the framework's, not a project function of that name. */
const FRAMEWORK_EXITS = /^(?:next|next-intl|react-router|react-router-dom|@remix-run\/[^/]+|@sveltejs\/kit)(?:\/|$)/;
/** Never accepted from authHelpers: built-ins, response builders and framework plumbing. They check nobody. */
const NOT_HELPERS = new Set([
  'String', 'Number', 'Boolean', 'Object', 'Array', 'Symbol', 'BigInt', 'Date', 'Error', 'Promise', 'Map', 'Set', 'JSON', 'Math', 'RegExp', 'URL',
  'parse', 'stringify', 'parseInt', 'parseFloat', 'encodeURIComponent', 'decodeURIComponent', 'fetch', 'require', 'setTimeout',
  'json', 'text', 'html', 'send', 'sendStatus', 'status', 'end', 'write', 'redirect', 'permanentRedirect', 'rewrite', 'next', 'notFound',
  'revalidatePath', 'revalidateTag', 'cookies', 'headers', 'Response', 'NextResponse', 'log', 'warn', 'error', 'info', 'debug',
]);
const NOT_HELPER_SOURCES = /^(?:next|react|react-dom)(?:\/|$)|^node:/;
const KV_PACKAGES = /^(?:@vercel\/kv|@upstash\/redis|ioredis|redis)$/;
const KV_WRITES = /^(?:set|setex|setnx|mset|getset|getdel|del|unlink|hset|hmset|hdel|lpush|rpush|lpop|rpop|lrem|sadd|srem|zadd|zrem)$/;
const PASSWORD_PACKAGES = /^(?:bcrypt|bcryptjs|argon2|@node-rs\/(?:argon2|bcrypt)|oslo\/password|@oslojs\/[^/]+)$/;
const TOKEN_COLUMN = /token|otp|secret|invite/i;
const ACCOUNT_TABLE = /^(?:users?|accounts?|profiles?|sessions?)$|(?:^| )(?:tokens?|sessions?|otps?)$/;
const TOKEN_TABLE = /(?:^| )(?:(?:reset|verification|login|magic) tokens?|otps?|password resets?|verifications?|magic links?)$/;
const PUBLIC_PHRASE = /^(?:inquir(?:y|ies)|enquir(?:y|ies)|(?:demo|quote|callback) requests?|early access(?: (?:signups?|requests?|list))?|analytics(?: events?)?|page views?)$/;
const words = (table) => String(table ?? '').replace(/([a-z0-9])([A-Z])/g, '$1 $2').toLowerCase().split(/[^a-z]+/).filter(Boolean);

const isCall = (n) => n?.type === 'CallExpression' || n?.type === 'OptionalCallExpression';
const isMember = (n) => n?.type === 'MemberExpression' || n?.type === 'OptionalMemberExpression';
const isString = (n) => n?.type === 'StringLiteral';
const propertyName = (m) => (isString(m.property) ? m.property.value : m.computed ? '[]' : m.property.name ?? m.property.id?.name);

/** Names along a member/call chain: `supabase.from('x').insert` gives ['supabase', 'from', 'insert']. */
function segments(node) {
  const out = [];
  let n = unwrap(node);
  while (n) {
    if (isMember(n)) { out.unshift(propertyName(n)); n = unwrap(n.object); } else if (isCall(n)) n = unwrap(n.callee);
    else break;
  }
  if (n?.type === 'Identifier') out.unshift(n.name);
  else if (n?.type === 'ThisExpression') out.unshift('this');
  else if (n?.type === 'NewExpression') out.unshift(...segments(n.callee));
  return out;
}

/** The first expression of a chain (usually an identifier). */
function baseOf(node) {
  let n = unwrap(node);
  while (isMember(n) || isCall(n)) n = unwrap(isMember(n) ? n.object : n.callee);
  return n;
}

const stringOf = (node) => {
  const n = unwrap(node);
  if (isString(n)) return n.value;
  if (n?.type === 'TemplateLiteral') return n.quasis.map((q) => q.value.cooked ?? q.value.raw).join(' ? ');
  return null;
};

const objectProperty = (node, name) => {
  const n = unwrap(node);
  return n?.type === 'ObjectExpression' ? n.properties.find((p) => p.key && keyName(p.key) === name)?.value ?? null : null;
};

const bodyThrows = (fn) => {
  let found = false;
  walk(fn.body, (n) => {
    if (n.type === 'ThrowStatement' || (isCall(n) && n.callee.type === 'Identifier' && EXITS.has(n.callee.name))) found = true;
    return !found && !isFunction(n);
  });
  return found;
};

/** The text of a statement: a string, or the leading string of 'DELETE ... ' + id. */
function sqlText(node) {
  let n = unwrap(node);
  while (n?.type === 'BinaryExpression' && n.operator === '+') n = unwrap(n.left);
  return stringOf(n);
}

/** The statement given to prepare() further down a chain, or null. */
function preparedText(node) {
  for (let n = unwrap(node); isCall(n) || isMember(n); n = unwrap(isCall(n) ? n.callee : n.object)) {
    if (isCall(n) && isMember(n.callee) && propertyName(n.callee) === 'prepare') return sqlText(n.arguments[0]);
  }
  return null;
}

// ---------------------------------------------------------------- path state

const NONE = Object.freeze({ level: 0, why: null });
const CHECKED = Object.freeze({ level: 2, why: null });
const doubt = (st, why) => (st.level === 2 ? st : { level: 1, why: st.why ?? why });
function merge(a, b) {
  if (!a) return b;
  if (!b) return a;
  if (a.level === 2 && b.level === 2) return a;
  if (!a.level && !b.level) return NONE;
  return { level: 1, why: (a.level === 1 && a.why) || (b.level === 1 && b.why) || { type: 'partial' } };
}

// A "tag" says what a value is: session (truthy means someone is signed in), error (truthy means nobody is), signup, secret, hmac,
// cookie, unknown (from a check VSG cannot read), lookup (a record found by a token) or derived (worked out from a session value).
const tag = (kind, extra) => ({ kind, ...extra });
// input is a value the caller chose (body: true when a field of it may simply be left out); address is the Origin, Referer or Host
// header; written is a secret-looking value typed into the code.
const PRICE_KEY = /^(?:amount|unit_amount(?:_decimal)?|price|price_data|line_items|quantity|adjustable_quantity|minimum|maximum|customer|discounts|coupon|currency|application_fee_amount|transfer_data)$/;
const TAG_ORDER = ['session', 'error', 'signup', 'unknown', 'lookup', 'derived', 'hmac', 'secret', 'written', 'cookie', 'address', 'input', 'promise'];
const FROM_CALLER = new Set(['cookie', 'address', 'input']);
/** Built-ins whose answer is still the caller's value when they are given one. */
const PASSES_INPUT = /^(?:String|Number|from|parse|safeParse|parseAsync|decodeURIComponent|atob|fromEntries|URL|URLSearchParams|encode|decode)$/;
const isOptional = (node) => {
  for (let n = node; n; n = unwrap(isMember(n) ? n.object : n.callee)) {
    if (n.optional) return true;
    if (!isMember(n) && !isCall(n)) return false;
  }
  return false;
};
const strongest = (tags) => tags.filter(Boolean).sort((a, b) => TAG_ORDER.indexOf(a.kind) - TAG_ORDER.indexOf(b.kind))[0] ?? null;
// A "promise" tag is a call that has not been awaited: "of" is what await gives, "st" the state once it has been awaited. Testing the
// promise itself checks nothing. Reading a property of it is always undefined, so a test of `session?.user` fails closed (and a sync
// lookup such as older Clerk auth() still counts), while a test of its `error` never fires.
const memberTag = (t, property) => {
  if (t?.kind === 'promise') return t.of?.kind === 'session' && property !== 'error' ? t.of : null;
  return t?.kind === 'session' && property === 'error' ? tag('error') : t;
};
const later = (of, st, extra) => tag('promise', { of, st, ...extra });
const best = (a, b) => (b && b.level > a.level ? b : a);
/** What `await` does with an evaluated expression. */
const settle = (r) => (r.tag?.kind === 'promise'
  ? { ...r, st: best(r.st, r.tag.st), tag: r.tag.of ?? null, tags: r.tag.items, exits: r.exits || r.tag.exits }
  : r);
const hasAwait = (node) => {
  for (let n = node; n; n = n.argument ?? n.expression) {
    if (n.type === 'AwaitExpression') return true;
    if (!['ParenthesizedExpression', 'TSAsExpression', 'TSSatisfiesExpression', 'TSNonNullExpression', 'TSTypeAssertion', 'ChainExpression'].includes(n.type)) return false;
  }
  return false;
};

class Scope {
  constructor(parent = null) { this.parent = parent; this.names = new Map(); }

  find(name) {
    for (let s = this; s; s = s.parent) if (s.names.has(name)) return s.names.get(name);
    return null;
  }

  declare(name, local) { this.names.set(name, local); return local; }
}

/** The module of `await import('x')`, or null. */
const dynamicImport = (node) => {
  const n = unwrap(node);
  return n?.type === 'CallExpression' && n.callee.type === 'Import' ? stringOf(n.arguments[0]) : n?.type === 'ImportExpression' ? stringOf(n.source) : null;
};

/** A function held by a binding's value: itself, or the one handed to a wrapper that does not change it, such as cache(fn). */
const writtenFalse = (node) => !node || node.type === 'NullLiteral' || (node.type === 'Identifier' && node.name === 'undefined') || ((node.type === 'BooleanLiteral' || node.type === 'NumericLiteral') && !node.value);

const HEADER_KEY = /^(?:authorization|x-api-key)$/i;
/** True when all a function gives back is what .get('authorization') returned, trimmed or not. */
function onlyReadsHeader(fn) {
  const reads = (node) => {
    let hit = false;
    walk(node, (n) => { hit ||= isCall(n) && propertyName(unwrap(n.callee) ?? n) === 'get' && HEADER_KEY.test(stringOf(n.arguments[0]) ?? ''); return !hit; });
    return hit;
  };
  if (fn.body.type !== 'BlockStatement') return reads(fn.body);
  const given = [];
  walk(fn.body, (n) => { if (n.type === 'ReturnStatement') given.push(n.argument); return !isFunction(n); });
  return given.length > 0 && given.every((value) => value && reads(value));
}

/** Parameters of `fn` that are certainly false inside it for this call: left out or given false, and never assigned. */
function switchedOff(fn, call) {
  if (!call || call.arguments.some((a) => a.type === 'SpreadElement')) return [];
  return fn.params.flatMap((p, i) => {
    const id = p.type === 'AssignmentPattern' ? p.left : p;
    if (id.type !== 'Identifier') return [];
    const given = call.arguments[i];
    if (!writtenFalse(given ?? (p.type === 'AssignmentPattern' ? p.right : null))) return [];
    let assigned = false;
    walk(fn.body, (n) => { if ((n.type === 'AssignmentExpression' && n.left.name === id.name) || (n.type === 'UpdateExpression' && n.argument.name === id.name)) assigned = true; return true; });
    return assigned ? [] : [id.name];
  });
}

/** True when an `if` test cannot pass, because it needs a parameter that is switched off. */
function neverTrue(node, scope) {
  if (node.type === 'Identifier') return scope.find(node.name)?.off === true;
  if (node.type !== 'LogicalExpression') return false;
  if (node.operator === '&&') return neverTrue(node.left, scope) || neverTrue(node.right, scope);
  return node.operator === '||' && neverTrue(node.left, scope) && neverTrue(node.right, scope);
}

function heldFunction(node) {
  const value = unwrap(node);
  if (isFunction(value)) return value;
  if (isCall(value) && TRANSPARENT.has(segments(value.callee).at(-1))) return value.arguments.map(unwrap).find(isFunction) ?? null;
  return null;
}

// ---------------------------------------------------------------- the analyzer

export function createAnalyzer(ctx) {
  const project = projectFor(ctx);
  const configured = new Set(ctx.config?.authHelpers ?? []);
  let rpcNames = null;

  /** SQL functions in the migrations that read the signed-in user themselves (auth.uid()). */
  const callerRpcs = () => {
    if (!rpcNames) {
      const texts = [...project.files].filter((f) => /\.sql$/i.test(f) && /(?:^|\/)migrations\//i.test(f)).sort()
        .map((f) => project.text(f)).filter((t) => t !== null);
      rpcNames = new Set(sqlAuthFunctions(texts));
    }
    return rpcNames;
  };

  const mongoose = () => (ctx.detection.packageJsons ?? []).some((p) => /"(?:mongoose|mongodb|typeorm)"\s*:/.test(project.text(p) ?? ''));

  // ---- what a name stands for ----

  /**
   * { type: 'fn', fn, module, scope } | { type: 'object', node, module } | { type: 'namespace', module } | { type: 'package', source, name, call }
   * | { type: 'wrapped', call, module } | { type: 'missing' | 'unreadable' | 'deep' | 'builtin' | 'value' | 'global' | 'local' | 'none' }
   */
  function resolveName(name, scope, module, seen = new Set()) {
    const local = scope?.find(name);
    if (local) {
      if (local.fn) return { type: 'fn', fn: local.fn, module: local.module ?? module, scope: local.scope, home: local.home };
      if (local.node) return fromBinding({ name, node: local.node, property: local.property }, module, local.scope, seen);
      return { type: 'local', local };
    }
    const binding = module.bindings.get(name);
    if (binding) return fromBinding(binding, module, null, seen);
    const imp = module.imports.get(name);
    if (!imp) return { type: 'global', name };
    const result = project.imported(module.file, imp.source, imp.imported);
    // const knex = require('./knex') of a CommonJS file is what that file put in module.exports
    if (result.type === 'namespace' && imp.imported === '*' && result.module.exports.get('default')?.node) {
      return fromImport(project.exported(result.module.file, 'default'), imp.source, seen);
    }
    return fromImport(result, imp.source, seen);
  }

  function fromImport(result, source, seen) {
    if (result.type === 'binding') return fromBinding(result.binding, result.module, null, seen);
    if (result.type === 'none') return { type: 'missing', source };
    return result;
  }

  function fromBinding(binding, module, scope, seen) {
    if (seen.has(binding.node)) return { type: 'value', module };
    seen.add(binding.node);
    const node = unwrap(binding.node);
    if (!node) return { type: 'value', module };
    const source = dynamicImport(node);
    if (source !== null) return fromImport(project.imported(module.file, source, binding.property ?? '*'), source, seen);
    // require('knex')({ client: 'pg' })
    const required = isCall(node) && isCall(node.callee) && node.callee.callee.type === 'Identifier' && node.callee.callee.name === 'require'
      ? stringOf(node.callee.arguments[0]) : null;
    if (required !== null && !required.startsWith('.')) return { type: 'package', source: required, name: binding.name, call: node, module };
    if (binding.property) {
      // const { auth, handlers } = NextAuth(...): the name is whatever the package call returns under that property.
      const inner = isCall(node) ? resolveName(segments(node)[0] ?? '', scope, module, seen) : null;
      return inner?.type === 'package' || inner?.type === 'global' ? { type: 'package', source: inner.source ?? '', name: binding.name, call: node, module } : { type: 'value', module };
    }
    const held = heldFunction(node);
    if (held) return { type: 'fn', fn: held, module, scope };
    if (node.type === 'ObjectExpression' || node.type === 'ClassDeclaration' || node.type === 'ClassExpression') return { type: 'object', node, module };
    if (node.type === 'Identifier') return resolveName(node.name, scope, module, seen);
    if (node.type === 'NewExpression') {
      const name = segments(node.callee).at(-1);
      if (BUILTINS.has(name)) return { type: 'builtin' };
      const made = resolveName(segments(node.callee)[0] ?? '', scope, module, seen);
      if (made.type === 'object') return made;
      return made.type === 'package' ? { type: 'package', source: made.source, name: binding.name, instanceOf: name, call: node, module } : { type: 'value', module, instanceOf: name };
    }
    if (isCall(node)) {
      const root = segments(node)[0];
      const factory = root ? resolveName(root, scope, module, seen) : null;
      // only a call of an import is "from a package"; actionClient.use(...) on a project client is read as a chain
      if (factory?.type === 'package' && module.imports.has(root)) return { type: 'package', source: factory.source, name: binding.name, call: node, module };
      return { type: 'wrapped', call: node, module };
    }
    return { type: 'value', module };
  }

  /** The member `name` of something resolved, when it is a project function; otherwise null. */
  function memberOf(owner, name) {
    if (owner.type === 'namespace') {
      const found = fromImport(project.exported(owner.module.file, name), '', new Set());
      return found.type === 'fn' || found.type === 'unreadable' || found.type === 'deep' ? found : null;
    }
    if (owner.type !== 'object') return null;
    const members = owner.node.type === 'ObjectExpression' ? owner.node.properties : owner.node.body.body;
    const member = members.find((m) => m.key && keyName(m.key) === name);
    if (!member) return null;
    if (isFunction(member)) return { type: 'fn', fn: member, module: owner.module };
    const value = unwrap(member.value);
    if (value?.type === 'Identifier') { const r = resolveName(value.name, null, owner.module); return r.type === 'fn' ? r : null; }
    return isFunction(value) ? { type: 'fn', fn: value, module: owner.module } : null;
  }

  /** What the object of a method call stands for: a name, or a property of a namespace or an object literal. */
  function resolveOwner(node, scope, module) {
    if (node?.type === 'Identifier') return resolveName(node.name, scope, module);
    if (!isMember(node)) return null;
    const owner = resolveOwner(unwrap(node.object), scope, module);
    const name = propertyName(node);
    if (owner?.type === 'namespace') return fromImport(project.exported(owner.module.file, name), '', new Set());
    if (owner?.type !== 'object' || owner.node.type !== 'ObjectExpression') return owner?.type === 'package' ? owner : null;
    const value = unwrap(objectProperty(owner.node, name));
    if (value?.type === 'ObjectExpression') return { type: 'object', node: value, module: owner.module };
    return value?.type === 'Identifier' ? resolveName(value.name, null, owner.module) : null;
  }

  /** What a callee points to. */
  function resolveCallee(callee, scope, module) {
    const node = unwrap(callee);
    if (node?.type === 'Identifier') return resolveName(node.name, scope, module);
    if (isMember(node)) {
      const object = unwrap(node.object);
      const owner = resolveOwner(object, scope, module);
      if (!owner) return { type: 'member', owner: null };
      return memberOf(owner, propertyName(node)) ?? { type: 'member', owner };
    }
    return { type: 'value', module };
  }

  // ---------------------------------------------------------------- one analysis

  class Analysis {
    constructor(skip = new Set(), { trust = true, watch = null } = {}) {
      this.skip = skip; // other inline actions: judged on their own
      this.trust = trust; // false: read the code as if authHelpers were empty
      this.watch = watch; // nodes whose path state the caller wants, in this.watched
      this.watched = [];
      this.excused = new Set(); // authHelpers names that were taken on trust
      this.signals = new Set(); // 'password' and 'sign-in': what a register or sign-in action does
      this.blind = null; // the first call that was not followed, so "no write seen" is not the same as "no write"
      this.writes = [];
      this.helperNotes = new Set(); // configured authHelpers that do not look like a sign-in check
      this.innerCalls = []; // state at each call of the wrapped function, while reading a wrapper
      this.tags = new WeakMap();
      this.stack = new Set();
      this.tested = false; // some path was passed only after a test of who is calling
      this.looked = false; // the signed-in user, a token or a signature was asked for somewhere
      this.memo = new Map();
      this.ran = new Set();
    }

    record(write, st, fr, call, top) {
      let uses = false;
      let signup = false;
      for (const link of top) {
        for (const arg of link.arguments ?? []) {
          walk(arg, (n) => {
            const t = this.tags.get(n) ?? (n.type === 'Identifier' ? fr.scope?.find(n.name)?.tag : null);
            if (t?.kind === 'session') uses = true;
            if (t?.kind === 'signup') signup = true;
            return !isFunction(n);
          });
        }
      }
      let byToken = false;
      let chosenCustomer = false;
      let grantsRole = false;
      for (const link of top) {
        if (isMember(unwrap(link.callee)) && propertyName(unwrap(link.callee)) === 'eq' && TOKEN_COLUMN.test(stringOf(link.arguments[0]) ?? '')) byToken = true;
        for (const arg of link.arguments ?? []) {
          const where = unwrap(objectProperty(arg, 'where'));
          if (where?.type === 'ObjectExpression' && where.properties.length && where.properties.every((p) => p.key && TOKEN_COLUMN.test(keyName(p.key) ?? ''))) byToken = true;
          walk(arg, (n) => {
            const key = n.type === 'ObjectProperty' ? keyName(n.key) : null;
            if (key === 'customer') chosenCustomer = true;
            if (/^(?:role|roles|isAdmin|is_admin|admin|permissions|plan|credits)$/.test(key ?? '')) grantsRole = true;
            return !isFunction(n);
          });
        }
      }
      const guestCheckout = !chosenCustomer && /(?:^|\.)checkout\.sessions\.create$/.test(write.label);
      // A payment whose amount, price, quantity and customer are all the server's own: a stranger can only pay it.
      let fixedPayment = false;
      const options = unwrap(call.arguments?.[0]);
      if (/(?:^|\.)(?:checkout\.sessions|paymentIntents)\.create$/.test(write.label) && options?.type === 'ObjectExpression') {
        const theirs = (node) => {
          let found = false;
          walk(node, (n) => {
            if (n.type === 'SpreadElement') found = true;
            const t = this.tags.get(n) ?? (n.type === 'Identifier' ? fr.scope?.find(n.name)?.tag : null);
            if (t) found = true;
            return !found && !isFunction(n);
          });
          return found;
        };
        fixedPayment = true;
        walk(options, (n) => {
          if (n.type === 'SpreadElement') fixedPayment = false;
          if (n.type === 'ObjectProperty' && (n.computed || (PRICE_KEY.test(keyName(n.key) ?? '') && theirs(n.value)))) fixedPayment = false;
          return !isFunction(n);
        });
      }
      this.writes.push({
        ...write, st, uses, signup, byToken, guestCheckout, fixedPayment, grantsRole, ...this.reachOf(write, fr, call, top), certainty: fr.detached ? 'maybe' : write.certainty ?? 'sure', doubt: fr.detached ? { type: 'unfollowed' } : write.doubt ?? null,
        line: fr.site ?? lineOf(call) ?? 1,
      });
    }

    /** What the caller has a say in: which record, the whole message, a charge on a saved card. Read by _lib/exposure.mjs. */
    reachOf(write, fr, call, top) {
      const given = (node) => {
        let found = false;
        walk(node, (n) => {
          const t = this.tags.get(n) ?? (n.type === 'Identifier' ? fr.scope?.find(n.name)?.tag : null);
          if (t && (t.kind === 'input' || (t.kind === 'promise' && t.of?.kind === 'input'))) found = true;
          return !found && !isFunction(n);
        });
        return found;
      };
      let byId = false;
      for (const link of top) {
        const callee = unwrap(link.callee);
        const method = isMember(callee) ? propertyName(callee) : null;
        const args = link.arguments ?? [];
        if (/^(?:eq|in|match|filter|doc|where|findByIdAndUpdate|findByIdAndDelete|updateOne|deleteOne)$/.test(method ?? '')) {
          if (args.some((a, i) => !(method === 'eq' && i === 0) && given(a))) byId = true;
        }
        for (const arg of args) if (given(objectProperty(arg, 'where'))) byId = true;
        // db.query('update t set x = 1 where id = $1', [id])
        if (write.op === 'raw') for (const arg of args.slice(1)) if (given(arg)) byId = true;
      }
      const options = call.arguments?.[0];
      const relay = write.op === 'mail' && !write.fixed && ['subject', 'html', 'text', 'body', 'message'].some((key) => given(objectProperty(options, key)));
      const charges = /(?:^|\.)paymentIntents\.create$/.test(write.label) && ['customer', 'off_session', 'confirm', 'payment_method'].some((key) => objectProperty(options, key));
      // "opened at" and view counters: the server decides what is written
      const data = objectProperty(options, 'data') ?? options;
      const values = unwrap(data)?.type === 'ObjectExpression' ? unwrap(data).properties : [];
      const stamp = (value) => {
        const v = unwrap(value);
        const names = segments(v);
        return (v?.type === 'NewExpression' && names[0] === 'Date') || names[0] === 'Date' || (v?.type === 'BinaryExpression' && v.operator === '+' && v.right.type === 'NumericLiteral')
          || !!objectProperty(v, 'increment');
      };
      const stampOnly = /^(?:update|upsert)/.test(write.op) && values.length > 0 && values.every((p) => p.type === 'ObjectProperty' && stamp(p.value));
      // what a change writes: the names of the fields, or the caller's own object as it came
      let wholesale = false;
      const fields = [];
      if (/^(?:update|upsert)/.test(write.op)) {
        const payloads = [data, objectProperty(options, 'update')];
        for (const link of top) {
          const callee = unwrap(link.callee);
          if (isMember(callee) && /^(?:set|update|upsert)$/.test(propertyName(callee) ?? '')) payloads.push(link.arguments?.[0]);
        }
        for (const node of payloads) {
          const value = unwrap(node);
          if (value?.type === 'ObjectExpression') fields.push(...value.properties.map((p) => p.key?.name ?? p.key?.value).filter(Boolean));
          else if ((value?.type === 'Identifier' || isMember(value)) && given(value)) wholesale = true;
        }
      }
      // a client that skips row level security, by its name, the name of what made it, or the key it was given
      const client = baseOf(unwrap(call.callee));
      const made = client?.type === 'Identifier' ? unwrap(fr.scope.find(client.name)?.node) : null;
      const maker = made?.type === 'AwaitExpression' ? unwrap(made.argument) : made;
      const skipsRules = /admin|service/i.test(client?.name ?? '')
        || (isCall(maker) && (/admin|service/i.test(segments(maker.callee).at(-1) ?? '') || maker.arguments.some((a) => /SERVICE_ROLE|SERVICE_KEY|SECRET_KEY/.test(segments(a).at(-1) ?? ''))));
      return { byId, relay, charges, stampOnly, wholesale, fields, skipsRules };
    }

    // ---- statements ----

    hoist(statements, fr) {
      for (const s of statements) {
        const d = s.type === 'ExportNamedDeclaration' ? s.declaration : s;
        if (d?.type === 'FunctionDeclaration' && d.id) fr.scope.declare(d.id.name, { fn: d, scope: fr.scope, module: fr.module });
        if (d?.type !== 'VariableDeclaration') continue;
        for (const v of d.declarations) {
          const fn = v.id.type === 'Identifier' ? heldFunction(v.init) : null;
          if (fn) fr.scope.declare(v.id.name, { fn, scope: fr.scope, module: fr.module });
        }
      }
    }

    execList(statements, st, fr) {
      this.hoist(statements, fr);
      let state = st;
      for (const s of statements) {
        if (!state) return null;
        if (s.type === 'BreakStatement') return state;
        state = this.exec(s, state, fr);
      }
      return state;
    }

    block(node, st, fr) {
      if (!node) return st;
      const inner = { ...fr, scope: new Scope(fr.scope) };
      const result = this.execList(node.type === 'BlockStatement' ? node.body : [node], st, inner);
      this.carry(inner, fr);
      return result;
    }

    carry(from, to) {
      if (from.sawSource) to.sawSource = true;
      if (from.cookie) to.cookie = true;
    }

    exec(s, st, fr) {
      switch (s.type) {
        case 'BlockStatement': return this.block(s, st, fr);
        case 'ExpressionStatement': { const r = this.eval(s.expression, st, fr); return r.exits ? null : r.st; }
        case 'VariableDeclaration': return this.declare(s, st, fr);
        case 'ReturnStatement': {
          const r = this.eval(s.argument, st, fr);
          if (r.exits) return null;
          this.returned(s.argument, r, fr);
          return null;
        }
        case 'ThrowStatement': this.eval(s.argument, st, fr); return null;
        case 'ContinueStatement': return null;
        case 'IfStatement': {
          const r = this.eval(s.test, st, fr);
          if (neverTrue(s.test, fr.scope)) return s.alternate ? this.block(s.alternate, r.st, fr) : r.st;
          const c = this.classify(s.test, fr);
          const a = this.block(s.consequent, this.branch(r.st, c, true), fr);
          const elseState = this.branch(r.st, c, false);
          return merge(a, s.alternate ? this.block(s.alternate, elseState, fr) : elseState);
        }
        case 'ForStatement': case 'WhileStatement': case 'DoWhileStatement': case 'ForInStatement': case 'ForOfStatement': {
          let state = st;
          if (s.init) state = s.init.type === 'VariableDeclaration' ? this.declare(s.init, state, fr) : this.eval(s.init, state, fr).st;
          if (s.right) {
            const r = this.eval(s.right, state, fr);
            state = r.st;
            const left = s.left.declarations?.[0]?.id ?? s.left;
            this.bind(left, r.tag, null, fr, true);
          }
          if (s.test) state = this.eval(s.test, state, fr).st;
          return merge(state, this.block(s.body, state, fr));
        }
        case 'SwitchStatement': {
          const start = this.eval(s.discriminant, st, fr).st;
          if (this.watch && s.cases.some((c) => c.test && this.watch(c.test))) this.watched.push(start);
          let fall = null;
          let out = null;
          for (const c of s.cases) {
            const inner = { ...fr, scope: new Scope(fr.scope) };
            const end = this.execList(c.consequent, merge(start, fall) ?? start, inner);
            this.carry(inner, fr);
            const broke = c.consequent.some((x) => x.type === 'BreakStatement' || (x.type === 'BlockStatement' && x.body.some((y) => y.type === 'BreakStatement')));
            if (broke) { out = merge(out, end); fall = null; } else fall = end;
          }
          out = merge(out, fall);
          return s.cases.some((c) => c.test === null) ? out : merge(out, start);
        }
        case 'TryStatement': {
          const a = this.block(s.block, st, fr);
          const out = s.handler ? merge(a, this.block(s.handler.body, st, fr)) : a;
          if (!s.finalizer) return out;
          // finally also runs when a check inside try threw: with no catch that carries on, it starts from before the try
          const exitsOnly = !s.handler || bodyThrows({ body: s.handler.body });
          const last = this.block(s.finalizer, exitsOnly ? st : out ?? st, fr);
          return out && last ? best(out, last) : null;
        }
        case 'LabeledStatement': return this.exec(s.body, st, fr);
        default: return st;
      }
    }

    returned(argument, evaluated, fr) {
      // `return check()` hands the promise to the caller, who awaits it
      const result = settle(evaluated);
      if (evaluated.tag?.kind === 'promise') fr.returnsPromise = true;
      const node = unwrap(argument);
      const empty = !node || node.type === 'NullLiteral' || (node.type === 'BooleanLiteral' && !node.value) || (node.type === 'Identifier' && node.name === 'undefined');
      fr.returns.push({ st: result.st, tag: result.tag, empty });
      // Inside a wrapper, the function it returns is what runs when the action is called.
      if (!fr.wrapper || !node) return;
      const held = isFunction(node) ? { type: 'fn', fn: node, module: fr.module, scope: fr.scope }
        : node.type === 'Identifier' ? resolveName(node.name, fr.scope, fr.module) : null;
      if (held?.type === 'fn' && !this.stack.has(held.fn)) this.follow(held, [], result.st, fr, null);
    }

    declare(s, st, fr) {
      let state = st;
      for (const d of s.declarations) {
        const fn = d.id.type === 'Identifier' ? heldFunction(d.init) : null;
        if (fn) continue; // hoisted; judged when it is called or passed on
        const r = this.eval(d.init, state, fr);
        if (r.exits) return null;
        state = r.st;
        this.bind(d.id, r.tag, r.tags, fr, true);
        if (d.id.type === 'ObjectPattern' && dynamicImport(d.init) !== null) {
          for (const p of d.id.properties) {
            if (p.value?.type === 'Identifier') Object.assign(fr.scope.find(p.value.name), { node: d.init, property: keyName(p.key), scope: fr.scope });
          }
        }
        if (d.id.type === 'Identifier') {
          const local = fr.scope.find(d.id.name);
          local.node = d.init ?? null;
          local.scope = fr.scope;
          local.builder = this.builderOf(d.init, fr);
          const value = unwrap(d.init);
          if (isFunction(value)) local.fn = value;
        }
      }
      return state;
    }

    bind(pattern, t, tags, fr, declaring) {
      if (!pattern) return;
      if (pattern.type === 'Identifier') {
        const known = declaring ? null : fr.scope.find(pattern.name);
        if (known) known.tag = strongest([t, known.tag]);
        else fr.scope.declare(pattern.name, { tag: t, module: fr.module });
      } else if (pattern.type === 'ObjectPattern') {
        for (const p of pattern.properties) {
          if (p.type === 'RestElement') this.bind(p.argument, t, null, fr, declaring);
          else this.bind(p.value, memberTag(t, keyName(p.key)), null, fr, declaring);
        }
      } else if (pattern.type === 'ArrayPattern') pattern.elements.forEach((e, i) => this.bind(e, tags ? tags[i] ?? null : t, null, fr, declaring));
      else if (pattern.type === 'AssignmentPattern') this.bind(pattern.left, t, tags, fr, declaring);
      else if (pattern.type === 'RestElement') this.bind(pattern.argument, t, tags, fr, declaring);
      else if (pattern.type === 'TSParameterProperty') this.bind(pattern.parameter, t, tags, fr, declaring);
    }

    // ---- conditions ----

    /** { t, f, why }: the condition being true (t) or false (f) shows that someone is signed in; why is set when it only might. */
    classify(node, fr) {
      const n = unwrap(node);
      if (!n) return { t: false, f: false, why: null };
      if (n.type === 'UnaryExpression' && n.operator === '!') {
        const c = this.classify(n.argument, fr);
        return { t: c.f, f: c.t, why: c.why };
      }
      if (n.type === 'LogicalExpression') {
        const a = this.classify(n.left, fr);
        const b = this.classify(n.right, fr);
        const why = a.why ?? b.why ?? (a.t || a.f || b.t || b.f ? { type: 'partial' } : null);
        if (n.operator === '&&') return { t: a.t || b.t, f: a.f && b.f, why };
        return { t: a.t && b.t, f: a.f || b.f, why };
      }
      const tagOf = (x) => this.tags.get(x) ?? this.tags.get(unwrap(x)) ?? (unwrap(x)?.type === 'Identifier' ? fr.scope.find(unwrap(x).name)?.tag : null) ?? null;
      // if (result instanceof NextResponse) return result: a guard helper that hands back the refusal
      if (n.type === 'BinaryExpression' && n.operator === 'instanceof' && tagOf(n.left)?.kind === 'session' && /Response$/.test(segments(n.right).at(-1) ?? '')) return { t: false, f: true, why: null };
      if (n.type === 'BinaryExpression' && n.operator === 'in' && tagOf(n.right)?.kind === 'session' && stringOf(n.left) === 'error') return { t: false, f: true, why: null };
      if (n.type === 'BinaryExpression' && ['==', '===', '!=', '!=='].includes(n.operator)) {
        const equal = n.operator.startsWith('=');
        const sides = [n.left, n.right].map((x) => ({ node: unwrap(x), tag: tagOf(x) }));
        const isEmpty = (x) => x.node.type === 'NullLiteral' || (x.node.type === 'Identifier' && x.node.name === 'undefined') || (x.node.type === 'BooleanLiteral' && !x.node.value);
        const isLiteral = (x) => isEmpty(x) || /Literal$/.test(x.node.type) && x.node.type !== 'TemplateLiteral';
        // A request value compared with a server secret (a cron or internal route).
        const s = sides.findIndex((x, i) => ['secret', 'hmac', 'written'].includes(x.tag?.kind) && !isLiteral(sides[1 - i]));
        if (s >= 0) {
          const other = sides[1 - s].tag?.kind;
          // the Origin or Referer header proves nothing, whatever it is compared with
          if (other === 'address') return { t: false, f: false, why: null };
          // two values of unknown origin, or a secret written in the code: not shown to be a check
          if (sides[s].tag.kind === 'written' || !['cookie', 'input', 'hmac', 'secret'].includes(other)) return { t: false, f: false, why: { type: 'compare' } };
          return { t: equal, f: !equal, why: null };
        }
        const i = sides.findIndex((x) => x.tag?.kind === 'session' || x.tag?.kind === 'error');
        if (i >= 0) {
          const other = sides[1 - i];
          if (isEmpty(other)) {
            const wantsError = sides[i].tag.kind === 'error';
            return equal ? { t: wantsError, f: !wantsError, why: null } : { t: !wantsError, f: wantsError, why: null };
          }
          // the signed-in user compared with a value the caller sent says which record, not who is calling
          if (sides[i].tag.kind === 'session' && FROM_CALLER.has(other.tag?.kind)) {
            // user?.id !== body.userId: nobody signed in and nothing sent gives undefined on both sides
            if (other.tag.body && (sides[i].tag.optional || isOptional(sides[i].node))) return { t: false, f: false, why: null };
            return { t: false, f: false, why: { type: 'partial' } };
          }
          return { t: equal, f: !equal, why: null };
        }
      }
      const t = tagOf(node);
      if (t?.kind === 'session') return { t: true, f: false, why: null };
      if (t?.kind === 'error') return { t: false, f: true, why: null };
      let why = null;
      walk(n, (x) => {
        const inner = this.tags.get(x) ?? (x.type === 'Identifier' ? fr.scope.find(x.name)?.tag : null);
        if (inner?.kind === 'unknown') why = { type: 'unknown', name: inner.name };
        else if (inner?.kind === 'lookup') why ??= { type: 'token' };
        else if (['session', 'error', 'derived'].includes(inner?.kind)) why ??= { type: 'partial' };
        return !isFunction(x);
      });
      return { t: false, f: false, why };
    }

    branch(st, c, truth) {
      if (truth ? c.t : c.f) { this.tested = true; return CHECKED; }
      return c.why ? doubt(st, c.why) : st;
    }

    // ---- expressions ----

    eval(node, st, fr) {
      if (!node) return { st, tag: null };
      if (this.watch?.(node)) this.watched.push(st);
      const result = this.evalNode(node, st, fr);
      if (result.tag) this.tags.set(node, result.tag);
      return result;
    }

    /** Evaluates several expressions in order. */
    each(nodes, st, fr) {
      let state = st;
      const tags = [];
      for (const node of nodes) {
        if (!node) { tags.push(null); continue; }
        const value = node.type === 'SpreadElement' ? node.argument : node;
        if (isFunction(unwrap(value))) { this.detached(unwrap(value), state, fr); tags.push(null); continue; }
        const r = this.eval(value, state, fr);
        if (r.exits) return { st: state, tags, exits: true };
        state = r.st;
        tags.push(r.tag);
      }
      return { st: state, tags };
    }

    /** A function stored as a value VSG does not see being called: what it writes can only be "maybe". */
    detached(fn, st, fr) {
      if (this.stack.has(fn) || this.skip.has(fn)) return;
      this.follow({ type: 'fn', fn, module: fr.module, scope: fr.scope }, [], st, { ...fr, detached: true }, null);
    }

    evalNode(node, st, fr) {
      switch (node.type) {
        case 'Identifier': {
          const local = fr.scope.find(node.name);
          return { st, tag: local ? local.tag ?? null : this.constantTag(node.name, fr.module) };
        }
        case 'AwaitExpression': return settle(this.eval(node.argument, st, fr));
        case 'ParenthesizedExpression': case 'TSAsExpression': case 'TSSatisfiesExpression': case 'TSNonNullExpression':
        case 'TSTypeAssertion': case 'ChainExpression': case 'UnaryExpression': case 'SpreadElement': case 'YieldExpression': {
          const r = this.eval(node.argument ?? node.expression, st, fr);
          return node.type === 'UnaryExpression' && node.operator !== '!' ? { ...r, tag: null } : r;
        }
        case 'CallExpression': case 'OptionalCallExpression': return this.chain(node, st, fr);
        case 'MemberExpression': case 'OptionalMemberExpression': return this.member(node, st, fr);
        case 'NewExpression': {
          const r = this.each(node.arguments, st, fr);
          return { st: r.st, tag: strongest(r.tags.filter((t) => t?.kind === 'secret')), exits: r.exits };
        }
        case 'TemplateLiteral': {
          const r = this.each(node.expressions, st, fr);
          return { st: r.st, tag: strongest(r.tags), exits: r.exits };
        }
        case 'TaggedTemplateExpression': {
          const r = this.each(node.quasi.expressions, st, fr);
          const name = segments(node.tag).at(-1);
          const text = node.quasi.quasis.map((q) => q.value.raw).join(' ? ');
          if ((name === 'sql' || RAW_METHODS.has(name)) && SQL_WRITE.test(text)) {
            this.record({ label: `the SQL ${SQL_WRITE.exec(text)[1].toUpperCase()} statement`, op: 'raw' }, r.st, fr, node, [{ arguments: node.quasi.expressions }]);
          }
          return { st: r.st, tag: null };
        }
        case 'LogicalExpression': {
          const left = this.eval(node.left, st, fr);
          if (left.exits) return left;
          const c = this.classify(node.left, fr);
          const enter = node.operator === '&&' ? this.branch(left.st, c, true) : this.branch(left.st, c, false);
          const skip = node.operator === '&&' ? this.branch(left.st, c, false) : this.branch(left.st, c, true);
          const right = this.eval(node.right, enter, fr);
          const tags = strongest([left.tag, right.tag]);
          return { st: right.exits ? skip : merge(skip, right.st), tag: tags };
        }
        case 'ConditionalExpression': {
          const test = this.eval(node.test, st, fr);
          const c = this.classify(node.test, fr);
          const a = this.eval(node.consequent, this.branch(test.st, c, true), fr);
          const b = this.eval(node.alternate, this.branch(test.st, c, false), fr);
          return { st: merge(a.exits ? null : a.st, b.exits ? null : b.st) ?? test.st, tag: strongest([a.tag, b.tag]), exits: a.exits && b.exits };
        }
        case 'BinaryExpression': {
          const r = this.each([node.left, node.right], st, fr);
          const c = this.classify(node, fr);
          const t = c.t ? tag('session') : c.f ? tag('error') : strongest(r.tags);
          return { st: r.st, tag: t, exits: r.exits };
        }
        case 'AssignmentExpression': {
          if (isFunction(unwrap(node.right))) {
            if (node.left.type === 'Identifier') fr.scope.declare(node.left.name, { fn: unwrap(node.right), scope: fr.scope, module: fr.module });
            else this.detached(unwrap(node.right), st, fr);
            return { st, tag: null };
          }
          const r = this.eval(node.right, st, fr);
          if (node.left.type !== 'MemberExpression') this.bind(node.left, r.tag, r.tags, fr, false);
          return r;
        }
        case 'SequenceExpression': {
          const r = this.each(node.expressions, st, fr);
          return { st: r.st, tag: r.tags.at(-1) ?? null, exits: r.exits };
        }
        case 'ArrayExpression': {
          const r = this.each(node.elements, st, fr);
          return { st: r.st, tag: strongest(r.tags), tags: r.tags, exits: r.exits };
        }
        case 'ObjectExpression': {
          const values = node.properties.map((p) => (p.type === 'SpreadElement' ? p.argument : p.type === 'ObjectMethod' ? p : p.value));
          const r = this.each(values, st, fr);
          return { st: r.st, tag: strongest(r.tags), exits: r.exits };
        }
        default: return { st, tag: null };
      }
    }

    /** What a module-level (or imported) constant holds: a server secret read from the environment, or one typed into the code. */
    constantTag(name, module, property = null, depth = 0) {
      if (depth > MAX_FILE_DEPTH) return null;
      let binding = module.bindings.get(name);
      let home = module;
      if (!binding) {
        const imp = module.imports.get(name);
        const found = imp ? project.imported(module.file, imp.source, imp.imported) : null;
        if (found?.type !== 'binding') return null;
        ({ binding, module: home } = found);
      }
      if (binding.property) {
        // const { CRON_SECRET } = process.env
        const from = segments(binding.node).join('.');
        return from === 'process.env' && serverSecretName(binding.property) ? tag('secret') : null;
      }
      return this.valueTag(binding.node, binding.name, home, property, depth);
    }

    /** The same for one expression: process.env.X, a fallback or template of it, or a property of an env object. */
    valueTag(node, name, module, property, depth) {
      const value = unwrap(node);
      if (!value || depth > MAX_FILE_DEPTH) return null;
      if (property !== null) {
        if (value.type === 'ObjectExpression') return this.valueTag(objectProperty(value, property), property, module, null, depth + 1);
        // env = createEnv({ ... }) or schema.parse(process.env): the property is the variable's name
        let fromEnv = false;
        if (isCall(value)) {
          fromEnv = segments(value.callee).at(-1) === 'createEnv';
          for (const a of value.arguments) if (segments(a).join('.') === 'process.env') fromEnv = true;
        }
        return fromEnv && serverSecretName(property) ? tag('secret') : null;
      }
      if (isString(value)) return SECRET_CONSTANT.test(name ?? '') && value.value.length >= 8 ? tag('written') : null;
      if (isMember(value)) {
        const chain = segments(value);
        if (chain[0] === 'process' && chain[1] === 'env') return serverSecretName(chain[2]) ? tag('secret') : null;
        return chain.length === 2 ? this.constantTag(chain[0], module, chain[1], depth + 1) : null;
      }
      if (value.type === 'Identifier') return this.constantTag(value.name, module, null, depth + 1);
      if (value.type === 'LogicalExpression') return this.valueTag(value.left, name, module, null, depth + 1) ?? this.valueTag(value.right, name, module, null, depth + 1);
      if (value.type === 'TemplateLiteral') return strongest(value.expressions.map((e) => this.valueTag(e, name, module, null, depth + 1)));
      return null;
    }

    member(node, st, fr) {
      const names = segments(node);
      const property = propertyName(node);
      if (names[0] === 'process' && names[1] === 'env') return { st, tag: serverSecretName(property) ? tag('secret') : null };
      const object = unwrap(node.object);
      if (object?.type === 'Identifier' && !fr.scope.find(object.name) && !node.computed) {
        const constant = this.constantTag(object.name, fr.module, property);
        if (constant) return { st, tag: constant };
      }
      if (names.at(-2) === 'headers' && ADDRESS_HEADER.test(property)) return { st, tag: tag('address') };
      const r = this.eval(node.object, st, fr);
      if (node.computed && !isString(node.property)) this.eval(node.property, r.st, fr);
      if (r.exits) return r;
      if ((names.at(-2) === 'headers' || names.at(-2) === 'cookies') && (CREDENTIAL_HEADER.test(property) || (names.at(-2) === 'cookies' && SESSION_COOKIE.test(property)))) {
        fr.cookie = true;
        return { st: r.st, tag: tag('cookie') };
      }
      if (property === 'auth' && unwrap(node.object).type === 'Identifier' && fr.scope.find(unwrap(node.object).name)?.authRequest) return { st: r.st, tag: tag('session') };
      let out = memberTag(r.tag, property);
      if (out?.kind === 'session' && isOptional(node)) out = { ...out, optional: true };
      if (out?.kind === 'input' && property === 'body') out = { ...out, body: true };
      return { st: r.st, tag: out };
    }

    /** A call and everything it is chained to: db.delete(t).where(x). Arguments are worked out before the calls take effect. */
    chain(node, st, fr) {
      const calls = [];
      const awaited = new Set(); // (await x()).y inside the chain
      let pending = false;
      let n = node;
      while (n && (isCall(n) || isMember(n))) {
        if (isCall(n)) {
          calls.unshift(n);
          if (pending) awaited.add(n);
          pending = false;
        }
        const next = isCall(n) ? n.callee : n.object;
        pending ||= hasAwait(next);
        n = unwrap(next);
      }
      let state = st;
      let previous = null;
      if (n && n.type !== 'Identifier' && n.type !== 'ThisExpression') {
        const r = this.eval(n, state, fr);
        state = r.st;
        previous = r.tag;
      } else if (n?.type === 'Identifier') previous = fr.scope.find(n.name)?.tag ?? null;
      if (pending) ({ st: state, tag: previous } = settle({ st: state, tag: previous }));
      for (const call of calls) {
        const r = this.each(call.arguments.filter((a) => !isFunction(unwrap(a))), state, fr);
        if (r.exits) return { st: state, tag: null, exits: true };
        state = r.st;
      }
      for (let i = 0; i < calls.length; i++) {
        let r = this.apply(calls[i], state, fr, calls, i, previous);
        if (awaited.has(calls[i])) r = settle(r);
        if (r.exits) return { st: state, tag: null, exits: true };
        const callbacks = calls[i].arguments.map(unwrap).filter((a) => isFunction(a));
        if (!r.followed) for (const fn of callbacks) this.callback(fn, calls[i], r.st, r.guardedBy ?? null, r.tag ?? previous, fr);
        state = r.st;
        previous = r.tag ?? (r.followed ? null : previous);
        if (previous) this.tags.set(calls[i], previous);
      }
      // trailing property access, as in cookies().get('session')?.value
      let t = previous;
      for (let m = node; isMember(m); m = unwrap(m.object)) t = memberTag(t, propertyName(m));
      return { st: state, tag: t };
    }

    /** A function handed to a call, run as part of it: .map, Promise.all, $transaction, startTransition. */
    callback(fn, call, st, guardedBy, inherited, fr) {
      if (this.skip.has(fn) || this.stack.has(fn)) return;
      const name = segments(call.callee).at(-1);
      const scope = new Scope(fr.scope);
      const inner = { ...fr, scope, returns: [], wrapper: fr.wrapper };
      fn.params.forEach((p, i) => {
        this.bind(p, inherited?.kind === 'session' ? inherited : null, null, inner, true);
        if (i === 0 && (name === '$transaction' || name === 'transaction') && p.type === 'Identifier') scope.find(p.name).db = true;
      });
      this.ran.add(fn);
      this.stack.add(fn);
      const state = guardedBy ? doubt(st, guardedBy) : st;
      if (fn.body.type === 'BlockStatement') this.execList(fn.body.body, state, inner);
      else this.eval(fn.body, state, inner);
      this.stack.delete(fn);
      this.carry(inner, fr);
    }

    // ---- following a project function ----

    follow(target, args, st, fr, call) {
      const { fn, module } = target;
      if (this.stack.has(fn) || this.skip.has(fn) || !fn.body) return { st, tag: null, followed: true };
      // a function handed to a helper is followed from where it was written: going back to its own file is not one file further
      const from = target.home ?? { files: fr.files, file: fr.module.file };
      const files = from.files + (module.file !== from.file ? 1 : 0);
      // parameters this call leaves out, or gives a written false: a branch that needs one of them does not run for it
      const off = switchedOff(fn, call);
      const name = call ? segments(call.callee).at(-1) : null;
      if (fr.depth >= MAX_CALL_DEPTH || files > MAX_FILE_DEPTH) {
        // a helper named like a guard is read as one that may guard, not as a change VSG could not see
        const guard = !!name && (GUARDISH.test(name) || AUTH_NAME.test(name));
        if (name && !guard && !READLIKE.test(name) && !LOGGING.test(name)) this.blind ??= name;
        if (st.level < 2 && name && !guard && !READLIKE.test(name)) this.record({ label: name, op: 'call', certainty: 'maybe', doubt: { type: 'deep', name } }, st, fr, call, [call]);
        const far = guard ? doubt(st, { type: 'untraced', name }) : st;
        return { st: far, tag: null, followed: true };
      }
      const key = `${module.file}:${fn.start}:${st.level}:${fr.detached ? 1 : 0}:${files}:${off.join('.')}:${args.map((a) => a.fn ? `f${a.fn.start}${a.inner ? 'i' : ''}` : a.tag?.kind ?? (a.inner ? 'i' : '')).join(',')}`;
      const site = fr.site ?? (call ? lineOf(call) : null);
      let memo = fr.wrapper ? null : this.memo.get(key);
      if (!memo) {
        const scope = new Scope(target.scope ?? null);
        const sub = { module, scope, depth: fr.depth + 1, files, site, returns: [], wrapper: fr.wrapper, detached: fr.detached };
        fn.params.forEach((p, i) => {
          const a = args[i] ?? {};
          this.bind(p, a.tag ?? null, null, sub, true);
          if (p.type !== 'Identifier') return;
          const local = scope.find(p.name);
          if (a.fn) Object.assign(local, { fn: a.fn, scope: a.scope, module: a.module, home: a.home });
          if (a.inner) local.inner = true;
        });
        for (const name of off) Object.assign(scope.find(name) ?? {}, { off: true });
        const first = this.writes.length;
        this.ran.add(fn);
        this.stack.add(fn);
        if (fn.body.type === 'BlockStatement') {
          const end = this.execList(fn.body.body, st, sub);
          if (end) sub.returns.push({ st: end, tag: null, empty: true });
        } else {
          const r = this.eval(fn.body, st, sub);
          if (!r.exits) this.returned(fn.body, r, sub);
        }
        this.stack.delete(fn);
        // A function handed in but never called there may still run later.
        for (const a of args) if (a.fn && !this.ran.has(a.fn)) this.detached(a.fn, st, { ...fr, scope: a.scope ?? fr.scope });
        memo = { sub, writes: this.writes.slice(first) };
        if (!fr.wrapper) this.memo.set(key, memo);
      } else for (const w of memo.writes) this.writes.push({ ...w, line: site ?? w.line });

      const { sub, writes } = memo;
      this.carry(sub, fr);
      const returns = sub.returns;
      const promise = !!call && (fn.async || !!sub.returnsPromise);
      if (!returns.length) {
        return promise ? { st, tag: later(null, st, { exits: bodyThrows(fn) }), followed: true } : { st, tag: null, exits: bodyThrows(fn), followed: true };
      }
      const every = returns.every((r) => r.st.level === 2);
      let out = strongest(returns.map((r) => r.tag));
      // returns true/the session on the checked path and false/null otherwise: its result is the check
      if (!every && returns.some((r) => r.st.level === 2) && returns.filter((r) => r.st.level !== 2).every((r) => r.empty)) out = tag('session');
      let state = st;
      if (every) state = CHECKED;
      else if (out?.kind !== 'session' && st.level === 0) {
        const partial = returns.find((r) => r.st.level >= 1);
        if (partial) state = { level: 1, why: partial.st.why ?? { type: 'partial' } };
      }
      const checks = sub.sawSource || every || out?.kind === 'session';
      // (a helper that only hands back the Authorization header is a reader: what is done with the value decides)
      if (!checks && sub.cookie && !writes.length && !onlyReadsHeader(fn) && (bodyThrows(fn) || returns.some((r) => !r.empty))) {
        out = tag('unknown', { name: name ?? 'a helper' });
        if (bodyThrows(fn)) state = doubt(state, { type: 'unknown', name: name ?? 'a helper' });
      }
      // an async function only stops its caller once the caller awaits it
      if (promise) return { st, tag: later(out, state), followed: true, checks: checks || sub.cookie };
      return { st: state, tag: out, followed: true, checks: checks || sub.cookie };
    }

    // ---- one call ----

    apply(call, st, fr, calls, index, previous) {
      const callee = unwrap(call.callee);
      const names = segments(callee);
      const name = names.at(-1);
      const root = names[0];
      const none = { st, tag: null };
      if (!name) return none;
      // The event Stripe itself hands back for an id: the call throws on an unknown id, and the data is Stripe's, not the caller's.
      if (this.fetchedEvent && name === 'retrieve' && names.at(-2) === 'events' && names.some((n) => /stripe/i.test(n))) {
        return { st, tag: later(tag('session'), CHECKED) };
      }
      const local = callee.type === 'Identifier' ? fr.scope.find(callee.name) : null;
      if (local?.inner) { this.innerCalls.push(st); return none; }
      if (callee.type === 'Identifier' && EXITS.has(name)) {
        const denial = resolveName(name, fr.scope, fr.module);
        // a project function of that name is judged by what it does, below
        if (denial.type === 'global' || denial.type === 'missing' || (denial.type === 'package' && FRAMEWORK_EXITS.test(denial.source))) return { st, exits: true };
        if (denial.type !== 'fn') return { st: doubt(st, { type: 'unknown', name }), tag: null };
      }
      if (name === '[]') return this.dynamic(call, callee, st, fr);
      if (previous?.kind === 'promise' && index > 0 && ['then', 'catch', 'finally'].includes(name)) return this.chained(name, call, st, previous, fr);
      if (name === 'all' && names[0] === 'Promise') {
        const items = (unwrap(call.arguments[0])?.elements ?? []).map((e) => (e ? this.tags.get(e) ?? null : null));
        if (items.some((t) => t?.kind === 'promise')) {
          const settled = items.map((t) => (t?.kind === 'promise' ? t.of : t));
          const after = items.reduce((a, t) => (t?.kind === 'promise' ? best(a, t.st) : a), st);
          return { st, tag: later(strongest(settled), after, { items: settled }) };
        }
      }
      if (previous?.kind === 'promise') previous = previous.of; // a method on it: a sync object such as older Clerk auth()

      const base = baseOf(callee);
      const found = index === 0 || base?.type === 'Identifier' ? resolveCallee(callee, fr.scope, fr.module) : { type: 'member', owner: null };
      if (found.type === 'fn') return this.followCall(found, call, st, fr, name);
      if (found.type === 'wrapped' && callee.type === 'Identifier') {
        const inner = found.call.arguments.map(unwrap).find(isFunction);
        if (inner) return this.followCall({ type: 'fn', fn: inner, module: found.module }, call, st, fr, name);
      }

      // jwt.verify(token, key, (err, payload) => ...) never throws: only what the callback does after testing err is guarded
      const last = unwrap(call.arguments.at(-1));
      if (name === 'verify' && isFunction(last) && (root === 'jwt' || (found.type === 'package' && found.source === 'jsonwebtoken') || found.owner?.source === 'jsonwebtoken')) {
        this.verifyCallback(last, st, fr);
        return { st, tag: null, followed: true };
      }
      this.signal(names, fr, found);
      // Boolean(secret && header === secret) is still the test it holds
      if (name === 'Boolean' && callee.type === 'Identifier' && found.type === 'global') {
        const inner = call.arguments[0];
        return { st, tag: inner ? this.tags.get(inner) ?? this.tags.get(unwrap(inner)) ?? null : null };
      }
      // env.API_KEYS.split(',').includes(key): the key is compared with the server's own list
      if (/^(?:includes|has)$/.test(name) && this.serverList(callee.object, fr) && (this.tags.get(call.arguments[0]) ?? this.tags.get(unwrap(call.arguments[0])))?.kind === 'cookie') {
        return { st, tag: tag('session') };
      }
      const source = this.source(call, names, fr, found);
      if (source) {
        fr.sawSource = true;
        this.looked = true;
        if (source.enforce) this.tested = true;
      const after = source.enforce ? CHECKED : st;
        return source.async ? { st, tag: later(source.tag, after) } : { st: after, tag: source.tag };
      }
      this.cookieRead(call, names, fr);
      const read = this.readTag(call, names, fr, previous) ?? this.inputTag(call, names, fr, found, previous);
      const write = this.writeShape(call, names, fr, calls, index, found);
      if (write) {
        this.record(write, st, fr, call, calls);
        return { st, tag: read };
      }
      if (read) return { st, tag: names.length > 1 && ASYNC_AUTH.test(name) ? later(read, st) : read };
      return this.byName(call, names, st, fr, found);
    }

    /** process.env.NAME, or a list made from it: env.API_KEYS.split(','). */
    serverList(node, fr) {
      let at = unwrap(node);
      while (at?.type === 'CallExpression' && isMember(at.callee) && /^(?:split|map|filter)$/.test(propertyName(at.callee) ?? '')) at = unwrap(at.callee.object);
      const path = segments(at);
      if (path[0] === 'process' && path[1] === 'env') return serverSecretName(path[2]);
      const local = at?.type === 'Identifier' ? fr.scope.find(at.name) : null;
      if (local) return local.tag?.kind === 'secret' || (!!local.node && local.node !== node && this.serverList(local.node, fr));
      return at?.type === 'Identifier' && this.constantTag(at.name, fr.module)?.kind === 'secret';
    }

    /** then, catch and finally on a call that has not been awaited. The result is still a promise. */
    chained(name, call, st, promise, fr) {
      const callbacks = call.arguments.map(unwrap);
      const passed = best(st, promise.st);
      let after = passed;
      if (name === 'then') {
        if (isFunction(callbacks[0])) this.callback(callbacks[0], call, passed, null, promise.of, fr);
        if (isFunction(callbacks[1])) this.callback(callbacks[1], call, st, null, null, fr);
      } else {
        for (const fn of callbacks) if (isFunction(fn)) this.callback(fn, call, name === 'catch' ? st : passed, null, null, fr);
        // a catch that carries on swallows the refusal
        const stops = callbacks[0] && (isFunction(callbacks[0]) ? bodyThrows(callbacks[0]) || EXITS.has(segments(callbacks[0].body).at(-1)) : EXITS.has(callbacks[0].name));
        if (name === 'catch' && !stops) after = st;
      }
      return { st, tag: later(promise.of, after), followed: true };
    }

    /** The callback of jwt.verify: err is set when the token is bad. */
    verifyCallback(fn, st, fr) {
      if (this.skip.has(fn) || this.stack.has(fn)) return;
      const inner = { ...fr, scope: new Scope(fr.scope), returns: [] };
      fn.params.forEach((p, i) => this.bind(p, tag(i === 0 ? 'error' : 'session'), null, inner, true));
      this.ran.add(fn);
      this.stack.add(fn);
      if (fn.body.type === 'BlockStatement') this.execList(fn.body.body, st, inner);
      else this.eval(fn.body, st, inner);
      this.stack.delete(fn);
      this.carry(inner, fr);
    }

    /** Values the caller chose: the request's own headers, cookies and body, and what a few built-ins make of them. */
    inputTag(call, names, fr, found, previous) {
      const name = names.at(-1);
      if ((name === 'headers' || name === 'cookies') && found.type === 'package' && found.source === 'next/headers') return tag('input');
      if (name === 'get' && names.includes('headers') && ADDRESS_HEADER.test(stringOf(call.arguments[0]) ?? '')) return tag('address');
      if (previous?.kind === 'address') return previous;
      if (previous?.kind === 'input') return JSON_BODY.test(name) ? tag('input', { body: true }) : name === 'get' || name === 'formData' ? tag('input') : previous;
      if (PASSES_INPUT.test(name)) {
        const given = call.arguments.map((a) => this.tags.get(a) ?? this.tags.get(unwrap(a))).find((t) => t && FROM_CALLER.has(t.kind));
        if (given) return given;
      }
      return null;
    }

    /** Password handling and sign-in calls: what tells a register or sign-in action from any other. */
    signal(names, fr, found) {
      const name = names.at(-1);
      const from = found.type === 'package' ? found.source : found.type === 'member' && found.owner?.type === 'package' ? found.owner.source : '';
      if (PASSWORD_PACKAGES.test(from) && /^(?:hash|hashSync|compare|compareSync|verify)$/.test(name)) this.signals.add('password');
      if (name === 'signIn' && (found.type === 'package' || found.type === 'missing')) this.signals.add('sign-in');
    }

    /** True when authHelpers may vouch for this call: a function from the project or a package, never a built-in or a response helper. */
    trusted(names, fr, found) {
      const name = names.at(-1);
      if (!this.trust || !configured.has(name) || NOT_HELPERS.has(name)) return false;
      if (found.type === 'unreadable' || found.type === 'deep' || found.type === 'missing') return true;
      const imp = fr.scope.find(names[0]) ? null : fr.module.imports.get(names[0]);
      if (imp) return !NOT_HELPER_SOURCES.test(imp.source);
      // an object the project builds, such as const clerk = createClerkClient(); clerk.requireStaff()
      return names.length > 1 && !NOT_HELPERS.has(names[0]) && fr.module.bindings.has(names[0]);
    }

    followCall(found, call, st, fr, name) {
      const args = call.arguments.map((a) => {
        const value = unwrap(a);
        const home = { files: fr.files, file: fr.module.file };
        if (isFunction(value)) return { fn: value, scope: fr.scope, module: fr.module, home };
        if (value.type === 'Identifier') {
          const local = fr.scope.find(value.name);
          const held = resolveName(value.name, fr.scope, fr.module);
          if (local?.inner) return { inner: true, tag: local.tag };
          if (held.type === 'fn') return { fn: held.fn, scope: held.scope, module: held.module, home: held.home ?? home };
        }
        return { tag: this.tags.get(a) ?? this.tags.get(value) ?? null };
      });
      const result = this.follow(found, args, st, fr, call);
      const local = found.module.file !== fr.module.file;
      if (this.trust && configured.has(name) && !result.checks) this.helperNotes.add(`${name}\u0000${local ? found.module.file : fr.module.file}`);
      return result;
    }

    dynamic(call, callee, st, fr) {
      const object = unwrap(callee.object);
      const owner = object?.type === 'Identifier' ? resolveName(object.name, fr.scope, fr.module) : null;
      if (owner?.type === 'object' && owner.node.type === 'ObjectExpression') {
        for (const property of owner.node.properties) {
          const value = property.type === 'ObjectMethod' ? property : unwrap(property.value);
          const held = value?.type === 'Identifier' ? resolveName(value.name, null, owner.module) : null;
          const fn = isFunction(value) ? value : held?.type === 'fn' ? held.fn : null;
          if (fn) this.follow({ type: 'fn', fn, module: held?.module ?? owner.module }, [], st, { ...fr, detached: true }, null);
        }
      } else if (st.level < 2) {
        this.record({ label: 'a function chosen while the code runs', op: 'call', certainty: 'maybe', doubt: { type: 'dynamic' } }, st, fr, call, [call]);
      }
      return { st, tag: null };
    }

    /** A call that is itself a sign-in check, a signature check or a login: { tag, enforce }. */
    source(call, names, fr, found) {
      const name = names.at(-1);
      const joined = names.join('.');
      let match = SESSION_CALLS.exec(joined);
      if (match) return { async: true, tag: tag('session', { from: match[1] }) };
      match = LOGIN_CALLS.exec(joined);
      if (match) return { async: true, tag: tag('session', { from: match[1] }) };
      if (/(?:^|\.)auth\.signUp$/.test(joined)) return { tag: tag('signup') };
      // auth.protect() answers with a promise; the older auth().protect() throws on the spot
      if (name === 'protect' && /(?:^|\.)auth\.protect$/.test(joined)) {
        return { enforce: true, async: !isCall(unwrap(unwrap(call.callee).object)), tag: tag('session') };
      }
      if (/\.api\.getSession$/.test(joined)) return { async: true, tag: tag('session') };
      if (/^validateSession(?:Cookie)?$/.test(name) && /lucia/i.test(names[0])) return { async: true, tag: tag('session') };
      const from = found.type === 'package' ? found.source : '';
      // next-auth's getToken reads and verifies the signed session cookie; other getToken functions do something else
      if (name === 'getToken' && /^(?:next-auth\/jwt|@auth\/core\/jwt)$/.test(from)) return { async: true, tag: tag('session') };
      if (name === 'jwtVerify' || name === 'jwtDecrypt') return { enforce: true, async: true, tag: tag('session') };
      if (name === 'verify' && (from === 'jsonwebtoken' || names[0] === 'jwt')) return { enforce: true, tag: tag('session') };
      if (name === 'unsealData' || name === 'getIronSession') return { async: true, tag: tag('session') };
      if (name === 'getKindeServerSession') return { tag: tag('session') };
      if (from && /^verify(?:Key|Signature|WebhookSignature|RequestSignature)$/.test(name)) return { async: name === 'verifyKey', tag: tag('session') };
      if (ENFORCING_CALLS.has(name)) return { enforce: true, async: ASYNC_ENFORCING.has(name), tag: tag('session') };
      if (name === 'timingSafeEqual') {
        // it only proves something when one side is a secret or a signature: two values from the caller always can be made equal
        const sides = call.arguments.map((a) => (this.tags.get(a) ?? this.tags.get(unwrap(a)))?.kind);
        if (sides.some((k) => k === 'secret' || k === 'hmac')) return { tag: tag('session') };
        if (sides.length && sides.every((k) => FROM_CALLER.has(k))) return null;
        return { tag: tag('unknown', { name: 'timingSafeEqual' }) };
      }
      if (name === 'verify' && names.length > 1) {
        const made = fr.scope.find(names[0])?.node ?? fr.module.bindings.get(names[0])?.node;
        const kind = unwrap(made)?.type === 'NewExpression' ? segments(unwrap(made).callee).at(-1) : null;
        if (/^(?:wh|webhook|receiver|svix)/i.test(names[0]) || kind === 'Webhook' || kind === 'Receiver') return { enforce: true, async: kind === 'Receiver' || /^receiver/i.test(names[0]), tag: tag('session') };
      }
      return null;
    }

    cookieRead(call, names, fr) {
      if (names.at(-1) !== 'get') return;
      const key = stringOf(call.arguments[0]) ?? (unwrap(call.arguments[0])?.type === 'Identifier' ? unwrap(call.arguments[0]).name : '');
      const cookies = names.includes('cookies') || /^cookie(?:s|Store|Jar)$/i.test(names[0]);
      const headers = names.includes('headers') || /^headers?(?:List)?$/i.test(names[0]);
      // .get('authorization') reads a header whatever the object is called (a helper is often handed req.headers as h)
      if ((cookies && SESSION_COOKIE.test(key)) || (headers && CREDENTIAL_HEADER.test(key)) || /^(?:authorization|x-api-key)$/i.test(key)) {
        fr.cookie = true;
        this.tags.set(call, tag('cookie'));
      }
    }

    /** Tags that come from reading: an HMAC, a header or cookie value, a record looked up by a token. */
    readTag(call, names, fr, previous) {
      const name = names.at(-1);
      if (name === 'createHmac') return tag('hmac');
      if (this.tags.get(call)?.kind === 'cookie') return tag('cookie');
      const tokenKey = (node) => {
        let hit = false;
        walk(node, (n) => { if (n.type === 'ObjectProperty' && TOKEN_FIELD.test(keyName(n.key) ?? '')) hit = true; return !hit; });
        return hit;
      };
      // a key or token from a header or cookie, looked up in what the server stored: finding it says who is calling
      const credential = (node) => {
        let hit = false;
        walk(node, (n) => {
          const t = this.tags.get(n) ?? (n.type === 'Identifier' ? fr.scope.find(n.name)?.tag : null);
          if (t?.kind === 'cookie') hit = true;
          return !hit && !isFunction(n);
        });
        return hit;
      };
      const looksUp = /^find(?:Unique|First|One|Many)?(?:OrThrow)?$/.test(name) || (/^(?:eq|where)$/.test(name) && names.includes('select'));
      if (looksUp && call.arguments.some(credential)) return tag('session');
      if (/^find(?:Unique|First|One)(?:OrThrow)?$/.test(name) && call.arguments[0] && tokenKey(call.arguments[0])) return tag('lookup');
      if (name === 'eq' && TOKEN_FIELD.test(stringOf(call.arguments[0]) ?? '') && names.includes('select')) return tag('lookup');
      // a method on a session value: kinde.getUser(), session.get('userId')
      if (previous?.kind === 'session' && AUTH_NAME.test(name) && names.length > 1) return previous;
      return null;
    }

    /** The .from('table') a chain or a saved query builder starts from: { table, storage } or null. */
    builderOf(node, fr) {
      let n = unwrap(node);
      while (isCall(n) || isMember(n)) {
        if (isCall(n)) {
          const callee = unwrap(n.callee);
          if (isMember(callee) && propertyName(callee) === 'from') {
            const owner = segments(callee.object);
            if (['Array', 'Buffer', 'Object'].includes(owner.at(-1))) return null;
            return { table: stringOf(n.arguments[0]), storage: owner.at(-1) === 'storage' };
          }
          n = callee;
        } else n = unwrap(n.object);
      }
      return n?.type === 'Identifier' ? fr.scope.find(n.name)?.builder ?? this.moduleBuilder(n.name, fr) : null;
    }

    moduleBuilder(name, fr) {
      const binding = fr.module.bindings.get(name);
      const value = unwrap(binding?.node);
      if (!isCall(value) || unwrap(value.callee)?.property?.name !== 'from') return null;
      return { table: stringOf(value.arguments[0]), storage: segments(value.callee).at(-2) === 'storage' };
    }

    /** True when the receiver is a database client, false when it is known to be something else (a Map), null when unknown. */
    database(name, fr) {
      const local = fr.scope.find(name);
      if (local?.db) return true;
      const found = resolveName(name, fr.scope, fr.module);
      if (found.type === 'builtin') return false;
      if (found.type === 'package' && /prisma|drizzle|kysely|@neondatabase|@vercel\/postgres/.test(found.source)) return true;
      if (found.type === 'value' && /PrismaClient/.test(found.instanceOf ?? '')) return true;
      return DB_NAMES.has(name) ? true : null;
    }

    writeShape(call, names, fr, calls, index, found) {
      const name = names.at(-1);
      const root = names[0];
      const callee = unwrap(call.callee);
      const first = call.arguments[0];
      const arg = stringOf(first);
      const label = (text) => ({ label: text });
      const dotted = names.join('.');

      if (callee.type === 'Identifier') {
        if (name === 'fetch' && (found.type === 'global' || found.type === 'package')) return this.httpWrite(first, call.arguments[1], 'fetch');
        const imp = fr.scope.find(name) ? null : fr.module.imports.get(name);
        if (imp?.source === '@vercel/blob' && /^(?:put|del|copy)$/.test(imp.imported)) return { label: `blob ${imp.imported}`, op: 'storage' };
        if (/^(?:firebase\/firestore|firebase-admin\/firestore)/.test(imp?.source ?? '') && /^(?:setDoc|addDoc|updateDoc|deleteDoc)$/.test(imp.imported)) return { label: imp.imported, op: 'firestore' };
        return null;
      }
      if (root === 'axios' && /^(?:post|put|patch|delete)$/.test(name)) return this.httpWrite(first, null, `axios.${name}`);

      const builder = this.builderOf(callee.object, fr);
      if (builder?.storage && STORAGE_OPS.has(name)) return { label: `storage.${name}`, op: 'storage' };
      if (builder && !builder.storage && TABLE_OPS.has(name)) return { label: `.from(${builder.table ? `'${builder.table}'` : ''}).${name}`, op: name, table: builder.table };
      if (names.includes('storage') && BUCKET_OPS.has(name)) return { label: `storage.${name}`, op: 'storage' };
      if (name === 'rpc') {
        if (arg === null) return { label: 'rpc', op: 'rpc', certainty: 'maybe', doubt: { type: 'rpc', name: 'a function chosen while the code runs' } };
        if (/^(?:get|list|search|count)_/i.test(arg)) return { label: `rpc('${arg}')`, op: 'rpc', certainty: 'maybe', doubt: { type: 'rpc', name: arg } };
        if (!/service|admin/i.test(root) && callerRpcs().has(arg.toLowerCase())) return { label: `rpc('${arg}')`, op: 'rpc', certainty: 'maybe', doubt: { type: 'rpc-auth', name: arg } };
        return { label: `rpc('${arg}')`, op: 'rpc' };
      }
      if (/(?:^|\.)auth\.admin\./.test(dotted) && !/^(?:get|list)/.test(name)) return label(`auth.admin.${name}`);
      if (/^clerk(?:Client)?$/i.test(root) && /\.(?:users|organizations|invitations)\./.test(dotted) && /^(?:create|update|delete|ban|lock|revoke)/.test(name)) {
        return { label: dotted, op: 'clerk', ...(name === 'createUser' ? { certainty: 'maybe', doubt: { type: 'signup' } } : {}) };
      }
      if (RAW_METHODS.has(name)) {
        const text = arg ?? '';
        if (SQL_WRITE.test(text)) return { label: name, op: 'raw' };
        return arg === null && first ? { label: name, op: 'raw', certainty: 'maybe', doubt: { type: 'sql' } } : null;
      }
      if (/^(?:query|execute|run|exec|unsafe)$/.test(name)) {
        const text = sqlText(first) ?? sqlText(objectProperty(first, 'text')) ?? sqlText(objectProperty(first, 'sql'))
          // better-sqlite3 and D1: db.prepare('DELETE ...').run(), with or without .bind()
          ?? preparedText(callee.object);
        if (text !== null && SQL_WRITE.test(text)) return { label: `the SQL ${SQL_WRITE.exec(text)[1].toUpperCase()} statement`, op: 'raw' };
      }
      const owner = this.ownerPackage(root, fr);
      if (KV_PACKAGES.test(owner) && KV_WRITES.test(name) && names.length === 2) {
        const cached = name === 'set' && ['ex', 'px', 'exat', 'ttl'].some((k) => objectProperty(call.arguments[2], k));
        return { label: dotted, op: 'kv', ...(cached || name === 'setex' ? { certainty: 'maybe', doubt: { type: 'cache' } } : {}) };
      }
      if (owner === 'knex' && /^(?:del|delete|insert|update|truncate)$/.test(name)) return { label: `knex ${name}`, op: name === 'insert' ? 'insert' : 'delete' };
      if (/^(?:set|update|delete|add|create)$/.test(name) && segments(callee.object).some((part) => part === 'collection' || part === 'doc')
        && unwrap(callee.object) && isCall(unwrap(callee.object))) return { label: `firestore ${name}`, op: 'firestore' };
      if (KYSELY_OPS.has(name)) return { label: name, op: name.startsWith('insert') ? 'insert' : 'update', table: arg };

      if (PRISMA_OPS.has(name) && names.length >= 3) {
        const owner = names.at(-3);
        const known = owner === root ? this.database(root, fr) : DB_NAMES.has(owner) || null;
        if (known) return { label: dotted, op: name.startsWith('create') ? 'insert' : name, table: names.at(-2) === '[]' ? null : names.at(-2), ...(names.at(-2) === '[]' ? { certainty: 'maybe', doubt: { type: 'dynamic' } } : {}) };
      }
      if (TABLE_OPS.has(name) && name !== 'upsert' && !(isString(first))) {
        const owner = names.at(-2);
        const known = names.length === 2 ? this.database(root, fr) : owner === 'db';
        const next = calls[index + 1] ? segments(calls[index + 1].callee).at(-1) : null;
        const shaped = first && unwrap(first).type === 'Identifier' && ((name === 'insert' && next === 'values') || (name === 'update' && next === 'set') || (name === 'delete' && (next === 'where' || next === 'returning')));
        if (known || (known === null && shaped)) return { label: dotted, op: name, table: unwrap(first)?.type === 'Identifier' ? unwrap(first).name : null };
      }

      if (MONGO_OPS.has(name) && this.database(root, fr) !== false) return { label: dotted, op: name.startsWith('insert') ? 'insert' : name, table: names.at(-2) };
      if (name === 'create' && names.length === 2 && /^[A-Z]/.test(root)) {
        const imp = fr.module.imports.get(root);
        const bound = unwrap(fr.module.bindings.get(root)?.node);
        if ((imp && /models?(?:\/|$)/i.test(imp.source)) || (isCall(bound) && segments(bound.callee).at(-1) === 'model')) return { label: dotted, op: 'insert', table: root };
      }
      if (name === 'save' && names.length === 2) {
        const made = unwrap(fr.scope.find(root)?.node);
        const fromModel = made && (made.type === 'NewExpression' ? !BUILTINS.has(segments(made.callee).at(-1)) : /^find/.test(segments(made).at(-1) ?? ''));
        if (fromModel || mongoose()) return { label: dotted, op: 'save' };
      }

      const recipientFixed = () => this.fixedRecipient(first, fr);
      const mail = () => ({ label: dotted, op: 'mail', fixed: recipientFixed() });
      if (name === 'sendMail' || name === 'sendEmail' || /(?:^|\.)(?:emails|batch)\.send$/.test(dotted)) return mail();
      const from = found.type === 'member' && found.owner?.type === 'package' ? found.owner.source : '';
      if ((name === 'send' || name === 'sendMultiple') && (/^(?:sgMail|sendgrid)$/i.test(root) || from.startsWith('@sendgrid/'))) return mail();
      if (/(?:^|\.)messages\.create$/.test(dotted) && (/twilio/i.test(root) || from === 'twilio')) return { label: dotted, op: 'mail', fixed: recipientFixed() };
      if (name === 'send' && unwrap(first)?.type === 'NewExpression') {
        const command = segments(unwrap(first).callee).at(-1) ?? '';
        if (/^(?:SendEmail|SendRawEmail|SendTemplatedEmail|Publish)Command$/.test(command)) return { label: command, op: 'mail', fixed: false };
        if (/^(?:PutObject|DeleteObjects?|CopyObject)Command$/.test(command)) return { label: command, op: 'storage' };
      }
      if ((/^stripe$/i.test(root) || from === 'stripe') && names.length >= 3 && /^(?:create|update|del|cancel)$/.test(name)) return label(dotted);
      return null;
    }

    /** The package behind the object a method is called on: const k = knex(...), new Redis(), import { kv } from '@vercel/kv'. */
    ownerPackage(root, fr) {
      const found = resolveName(root, fr.scope, fr.module);
      return found.type === 'package' ? found.source ?? '' : '';
    }

    httpWrite(url, options, label) {
      let method = label.startsWith('axios.') ? label.slice(6).toUpperCase() : null;
      if (options) {
        const value = stringOf(objectProperty(options, 'method'));
        method = value?.toUpperCase() ?? null;
      }
      if (!method || /^(?:GET|HEAD|OPTIONS)$/.test(method)) return null;
      const node = unwrap(url);
      const text = stringOf(node);
      if (text !== null && /oauth|\/token\b|siteverify|captcha|turnstile|\/log-?in\b|\/sign-?in\b/i.test(text)) return null;
      const fromEnv = node?.type === 'TemplateLiteral' && node.quasis[0].value.raw === '' && segments(node.expressions[0]).slice(0, 2).join('.') === 'process.env';
      if (fromEnv || (text !== null && /^https?:\/\//i.test(text))) return { label: `${label} with ${method}`, op: 'http' };
      if (text !== null && !text.startsWith(' ? ')) return null; // a relative path
      return { label: `${label} with ${method}`, op: 'http', certainty: 'maybe', doubt: { type: 'http' } };
    }

    /** True when the recipient of a message is written in the code, not chosen by the caller. */
    fixedRecipient(options, fr) {
      const to = objectProperty(options, 'to');
      const fixed = (node) => {
        const n = unwrap(node);
        if (!n) return false;
        if (isString(n)) return true;
        if (n.type === 'ArrayExpression') return n.elements.every(fixed);
        if (isMember(n)) return segments(n).slice(0, 2).join('.') === 'process.env';
        if (n.type === 'LogicalExpression') return fixed(n.left) && fixed(n.right);
        if (n.type === 'Identifier') return !fr.scope.find(n.name) && isString(unwrap(fr.module.bindings.get(n.name)?.node));
        return false;
      };
      return fixed(to);
    }

    /** A call VSG cannot read: decide from where it comes and what it is called. */
    byName(call, names, st, fr, found) {
      const name = names.at(-1);
      const root = names[0];
      const owner = found.type === 'member' ? found.owner : found;
      const imported = fr.module.imports.has(root) && !fr.scope.find(root);
      const unread = owner?.type === 'unreadable' || owner?.type === 'deep' || owner?.type === 'missing';
      const argTags = call.arguments.map((a) => this.tags.get(a) ?? this.tags.get(unwrap(a)) ?? null);
      const why = { type: 'unknown', name };

      // cannot tell whether the call returns a promise: if nobody awaits it, that is something to look at by hand
      const unsure = { type: 'noawait', name };
      if (unread && !this.trusted(names, fr, found) && !READLIKE.test(name) && !LOGGING.test(name)) this.blind ??= names.join('.');
      if ((found.type === 'unreadable' || found.type === 'deep') && !this.trusted(names, fr, found)) return { st: doubt(st, why), tag: tag('unknown', { name }) };
      if (this.trusted(names, fr, found)) {
        fr.sawSource = true;
        this.looked = true;
        this.excused.add(name);
        return { st: doubt(st, unsure), tag: later(tag('session'), CHECKED) };
      }
      if (AUTH_NAME.test(name)) {
        // getUser(id) on someone else's client loads an account by id; it does not check the caller.
        const loadsById = /^(?:getUser|getCurrentUser\w*)$/.test(name) && call.arguments.some((a) => /(?:^id|Id|[Ee]mail)$/.test(segments(a).at(-1) ?? ''));
        if (!loadsById) {
          fr.sawSource = true;
          this.looked = true;
          const enforces = ENFORCING_NAME.test(name);
          if (enforces) this.tested = true;
          const after = enforces ? CHECKED : st;
          if (ASYNC_AUTH.test(name)) return { st, tag: later(tag('session'), after) };
          if (enforces || /^getCurrentUser/.test(name)) return { st: doubt(st, unsure), tag: later(tag('session'), after) };
          return { st, tag: tag('session') };
        }
      }
      // a promise handed on: whatever this returns, awaiting it may or may not run the check
      if (argTags.some((t) => t?.kind === 'promise')) return { st, tag: later(tag('unknown', { name }), doubt(st, why)) };
      // a method on an object the project builds in a way VSG cannot follow
      const opaque = imported && found.type === 'member' && ['value', 'wrapped', 'object', 'none', undefined].includes(owner?.type)
        && project.resolve(fr.module.file, fr.module.imports.get(root).source).external !== true;
      if ((unread || opaque) && st.level < 2 && MUTATING_NAME.test(name)) {
        this.record({ label: names.join('.'), op: 'call', certainty: 'maybe', doubt: { type: 'unread', name } }, st, fr, call, [call]);
        return { st, tag: null };
      }
      if (imported && GUARDISH.test(name) && !/^(?:revalidate|safeParse|parse)/.test(name)) return { st: doubt(st, why), tag: tag('unknown', { name }) };
      const session = argTags.some((t) => t?.kind === 'session');
      if (session) {
        if (imported && !names.some((n) => LOGGING.test(n))) return { st: doubt(st, why), tag: tag('derived') };
        return { st, tag: tag('derived') };
      }
      if (/^with[A-Z]/.test(name) && imported) return { st, tag: null, guardedBy: why };
      // a secret or a signature stays one through encoding (Buffer.from, TextEncoder, createHash)
      return { st, tag: strongest(argTags.filter((t) => ['cookie', 'hmac', 'secret', 'written'].includes(t?.kind))) };
    }
  }

  // ---------------------------------------------------------------- entry points

  /** Scope of the code around an inline action: the names the enclosing functions and blocks declare. */
  function outerScope(outer, module) {
    let scope = new Scope();
    for (const node of outer) {
      if (isFunction(node)) {
        scope = new Scope(scope);
        for (const p of node.params) if (p.type === 'Identifier') scope.declare(p.name, { module });
      } else if (node.type === 'BlockStatement') {
        scope = new Scope(scope);
        for (const s of node.body) {
          if (s.type === 'FunctionDeclaration' && s.id) scope.declare(s.id.name, { fn: s, scope, module });
          if (s.type !== 'VariableDeclaration') continue;
          for (const d of s.declarations) if (d.id.type === 'Identifier') scope.declare(d.id.name, { fn: heldFunction(d.init), node: d.init, scope, module });
        }
      }
    }
    return scope;
  }

  /** Walks one function: { writes, helperNotes }. level 2 means a wrapper already checked the caller. */
  function analyze(fn, module, options = {}) {
    // input: the tag of the parameters. A server action's arguments can be left out by the caller; a route's request cannot.
    // fetchedEvent: the caller has seen that the request only names the Stripe event to fetch, so fetching it counts as the check
    const { outer = [], skip = new Set(), authRequest = false, trust = true, watch = null, fetchedEvent = false, input = 'request' } = options;
    const analysis = new Analysis(skip, { trust, watch });
    analysis.fetchedEvent = fetchedEvent;
    const scope = new Scope(outerScope(outer, module));
    const fr = { module, scope, depth: 0, files: 0, site: null, returns: [] };
    for (const p of fn.params) analysis.bind(p, tag('input', { body: input === 'arguments' }), null, fr, true);
    if (authRequest && fn.params[0]?.type === 'Identifier') scope.find(fn.params[0].name).authRequest = true;
    analysis.stack.add(fn);
    if (fn.body.type === 'BlockStatement') analysis.execList(fn.body.body, NONE, fr);
    else analysis.eval(fn.body, NONE, fr);
    const excused = [...analysis.excused].sort();
    // What the same code says without authHelpers, so that a handler the setting excused can be named.
    const strict = excused.length && trust ? analyze(fn, module, { ...options, trust: false }).writes : null;
    return { writes: analysis.writes, helperNotes: analysis.helperNotes, tested: analysis.tested, looked: analysis.looked, excused, strict, signals: analysis.signals, watched: analysis.watched, blind: analysis.blind };
  }

  /** Reads a wrapper function and reports the state at the point where it calls the function it was given. */
  function readWrapper(fn, module, scope, innerParam, helperNotes) {
    const analysis = new Analysis();
    const frameScope = new Scope(scope ?? null);
    const fr = { module, scope: frameScope, depth: 0, files: 0, site: null, returns: [], wrapper: true };
    fn.params.forEach((p, i) => {
      analysis.bind(p, null, null, fr, true);
      if (typeof innerParam === 'number') {
        if (i === innerParam && p.type === 'Identifier') frameScope.find(p.name).inner = true;
      } else if (p.type === 'ObjectPattern') {
        for (const property of p.properties) if (keyName(property.key) === innerParam && property.value.type === 'Identifier') frameScope.find(property.value.name).inner = true;
      }
    });
    analysis.stack.add(fn);
    if (fn.body.type === 'BlockStatement') analysis.execList(fn.body.body, NONE, fr);
    else { const r = analysis.eval(fn.body, NONE, fr); analysis.returned(fn.body, r, fr); }
    for (const note of analysis.helperNotes) helperNotes.add(note);
    const calls = analysis.innerCalls;
    if (!calls.length) return 'unknown';
    if (calls.every((c) => c.level === 2)) return 'checked';
    return calls.some((c) => c.level >= 1) ? 'unknown' : 'none';
  }

  const combine = (results) => (results.includes('checked') ? 'checked' : results.includes('unknown') ? 'unknown' : 'none');

  /** The middleware an action client adds with .use(), and what its base factory is. */
  function clientGuard(node, module, helperNotes, seen) {
    const results = [];
    let n = unwrap(node);
    while (isCall(n) || isMember(n)) {
      if (isCall(n)) {
        const callee = unwrap(n.callee);
        const method = isMember(callee) ? propertyName(callee) : null;
        if (method === 'use' || method === 'middleware') {
          for (const a of n.arguments) {
            let value = unwrap(a);
            let home = module;
            if (value.type === 'Identifier') { const r = resolveName(value.name, null, module); if (r.type === 'fn') { value = r.fn; home = r.module; } }
            results.push(isFunction(value) ? readWrapper(value, home, null, 'next', helperNotes) : 'unknown');
          }
        }
        n = callee;
      } else n = unwrap(n.object);
    }
    if (n?.type !== 'Identifier' || seen.has(n)) return combine([...results, 'unknown']);
    seen.add(n);
    const found = resolveName(n.name, null, module);
    if (found.type === 'wrapped') return combine([...results, clientGuard(found.call, found.module, helperNotes, seen)]);
    if (found.type === 'package') {
      const factory = found.call ? segments(found.call).find((s) => ACTION_FACTORIES.has(s)) : ACTION_FACTORIES.has(n.name) ? n.name : null;
      if (!factory) return combine([...results, 'unknown']);
      // a factory configured with its own middleware function
      walk(found.call, (x) => {
        if (x.type === 'ObjectProperty' && keyName(x.key) === 'middleware' && isFunction(unwrap(x.value))) results.push(readWrapper(unwrap(x.value), found.module, null, 'next', helperNotes));
        return true;
      });
      return combine(results);
    }
    return combine([...results, 'unknown']);
  }

  /**
   * A function built by a wrapper: { fn, module, guard: 'checked' | 'none' | 'unknown', wrapper, authRequest } or null when no project
   * function can be found inside it.
   */
  function unwrapCall(call, module, helperNotes, depth = 0) {
    let inner = null;
    let innerModule = module;
    let position = -1;
    let nested = null;
    for (let i = call.arguments.length - 1; i >= 0 && !inner; i--) {
      const value = unwrap(call.arguments[i]);
      if (isFunction(value)) inner = value;
      else if (value.type === 'Identifier') { const r = resolveName(value.name, null, module); if (r.type === 'fn') { inner = r.fn; innerModule = r.module; } }
      else if (isCall(value) && depth < MAX_FILE_DEPTH) { nested = unwrapCall(value, module, helperNotes, depth + 1); if (nested) { inner = nested.fn; innerModule = nested.module; } }
      if (inner) position = i;
    }
    if (!inner) return null;
    const names = segments(call.callee);
    const wrapper = names.join('.') || 'a wrapper';
    const callee = unwrap(call.callee);
    const found = resolveCallee(callee, null, module);
    let guard;
    let authRequest = false;
    let excused = null;
    if (found.type === 'fn') guard = readWrapper(found.fn, found.module, found.scope, position, helperNotes);
    else if (TRANSPARENT.has(names.at(-1))) guard = 'none';
    else if (VERIFYING_WRAPPERS.has(names.at(-1)) && found.type === 'package') guard = 'checked';
    else if (callee.type === 'Identifier' && callee.name === 'auth' && (found.type === 'package' || found.type === 'missing')) { guard = 'none'; authRequest = true; }
    else if (new Analysis().trusted(names, { module, scope: new Scope() }, found)) { guard = 'checked'; excused = names.at(-1); }
    else if (isMember(callee)) guard = clientGuard(callee.object, module, helperNotes, new Set());
    else if (found.type === 'wrapped') guard = clientGuard(found.call, found.module, helperNotes, new Set());
    else guard = 'unknown';
    return { fn: inner, module: innerModule, guard: combine([guard, nested?.guard ?? 'none']), wrapper, authRequest: authRequest || nested?.authRequest, excused: excused ?? nested?.excused };
  }

  /**
   * What an export of a module is: { kind: 'function', fn, module, guard, wrapper, authRequest, outer? } |
   * { kind: 'call', name, source } | { kind: 'opaque', name, reason } | { kind: 'none' } when it is plainly not a function
   * (a constant). Anything VSG cannot trace to a function is opaque, never 'none'.
   */
  function entry(file, exportName) {
    const found = project.exported(file, exportName);
    const helperNotes = new Set();
    const done = (result) => ({ ...result, helperNotes });
    if (found.type === 'package') return done({ kind: 'opaque', name: found.source, source: found.source, reason: 'it comes from a package' });
    if (found.type === 'missing') return done({ kind: 'opaque', name: found.source, reason: 'VSG cannot find that file in the project' });
    if (found.type === 'unreadable') return done({ kind: 'opaque', name: found.file, reason: 'VSG cannot read that file' });
    if (found.type === 'deep') return done({ kind: 'opaque', name: exportName, reason: 'it is passed on through too many files' });
    if (found.type !== 'binding') return done({ kind: 'none' });
    const { binding, module } = found;
    const node = unwrap(binding.node);
    if (!node) return done({ kind: 'none' });
    return done(binding.property ? picked(node, binding.property, module, helperNotes) : held(node, binding.name, module, helperNotes, new Set()));
  }

  const fromPackage = (source, name) => ({ kind: 'call', name, source });
  const unknownHandler = (name) => ({ kind: 'opaque', name, reason: 'VSG cannot tell which function it is' });

  /** The function a value stands for. */
  function held(node, name, module, helperNotes, seen) {
    if (seen.has(node) || seen.size > 8) return unknownHandler(name);
    seen.add(node);
    const direct = heldFunction(node);
    if (direct) return { kind: 'function', fn: direct, module, guard: 'none' };
    if (isCall(node)) {
      const built = unwrapCall(node, module, helperNotes);
      if (built) return { kind: 'function', ...built };
      const root = segments(node)[0];
      const factory = root ? resolveName(root, null, module) : null;
      return { kind: 'call', name: segments(node.callee).join('.'), source: factory?.source ?? null, module };
    }
    if (node.type === 'Identifier') {
      if (node.name === 'undefined') return { kind: 'none' };
      const binding = module.bindings.get(node.name);
      if (binding) return binding.property ? picked(unwrap(binding.node), binding.property, module, helperNotes) : held(unwrap(binding.node), node.name, module, helperNotes, seen);
      const imp = module.imports.get(node.name);
      if (!imp) return unknownHandler(node.name);
      const next = project.resolve(module.file, imp.source);
      if (next.file) return entry(next.file, imp.imported);
      return { kind: 'opaque', name: imp.source, source: imp.source, reason: next.missing ? 'VSG cannot find that file in the project' : 'it comes from a package' };
    }
    if (isMember(node)) return picked(unwrap(node.object), propertyName(node), module, helperNotes);
    // export const revalidate = 60
    if (/Literal$|^ArrayExpression$|^ObjectExpression$|^ClassDeclaration$/.test(node.type)) return { kind: 'none' };
    return unknownHandler(name);
  }

  /** One member of a value: controller.create, or const { POST } = createCrud('posts'). */
  function picked(owner, property, module, helperNotes) {
    const label = `${segments(owner).join('.') || 'a value'}.${property}`;
    if (owner?.type === 'Identifier') {
      const found = resolveName(owner.name, null, module);
      if (found.type === 'package') return fromPackage(found.source, label);
      const member = found.type === 'object' || found.type === 'namespace' ? memberOf(found, property) : null;
      return member?.type === 'fn' ? { kind: 'function', fn: member.fn, module: member.module, guard: 'none' } : unknownHandler(label);
    }
    if (isCall(owner)) {
      const callee = unwrap(owner.callee);
      const found = resolveCallee(callee, null, module);
      // the object a project factory returns, written out in its return statement
      if (found.type === 'fn') {
        const body = found.fn.body;
        const returned = body.type === 'BlockStatement' ? body.body.find((s) => s.type === 'ReturnStatement')?.argument : body;
        const value = unwrap(returned);
        const member = value?.type === 'ObjectExpression' ? memberOf({ type: 'object', node: value, module: found.module }, property) : null;
        if (member?.type === 'fn') return { kind: 'function', fn: member.fn, module: member.module, guard: 'none', outer: [found.fn] };
        return unknownHandler(label);
      }
      const root = segments(owner)[0];
      const factory = root ? resolveName(root, null, module) : null;
      return { kind: 'call', name: segments(callee).join('.'), source: factory?.source ?? null, module };
    }
    return unknownHandler(label);
  }

  return { project, analyze, entry, unwrapCall };
}

// ---------------------------------------------------------------- the verdict

const publicName = (table, publicTables) => {
  if (!table) return false;
  if (publicTables.has(table.toLowerCase())) return true;
  return table.replace(/([a-z0-9])([A-Z])/g, '$1 $2').toLowerCase().split(/[^a-z]+/).some((word) => PUBLIC_WORDS.has(word));
};

/**
 * Register, sign-in, forgot-password, unsubscribe, guest checkout and form actions are public by design. Recognized by what the writes
 * are, never by the name of the action, and only ever as "could not verify".
 */
function publicByDesign(writes, signals) {
  if (writes.some((w) => w.certainty !== 'sure')) return null;
  const table = (w) => words(w.table).join(' ');
  const mail = (w) => w.op === 'mail';
  const insert = (w, pattern) => w.op === 'insert' && !w.grantsRole && pattern.test(table(w));
  if ((signals?.has('password') || signals?.has('sign-in')) && writes.every((w) => insert(w, ACCOUNT_TABLE) || mail(w))) return { type: 'public-account' };
  if (writes.some(mail) && writes.some((w) => !mail(w)) && writes.every((w) => mail(w) || insert(w, TOKEN_TABLE))) return { type: 'public-reset' };
  if (writes.every((w) => w.byToken)) return { type: 'token' };
  if (writes.every((w) => w.guestCheckout)) return { type: 'public-checkout' };
  if (writes.filter((w) => !mail(w)).length === 1 && writes.every((w) => insert(w, PUBLIC_PHRASE) || (mail(w) && w.fixed))) return { type: 'public-form' };
  return null;
}

/**
 * Judges the writes of one action or handler: { verdict: 'safe' } or { verdict: 'vulnerable' | 'ambiguous', write, why }.
 * options: publicTables (names from the config), guard ('checked', 'none' or 'unknown' from a wrapper), wrapper (its name), signals,
 * and, from analyze() and entry(), excused and strict: what authHelpers vouched for and what the code says without it.
 */
export function verdictOf(writes, options = {}) {
  const { excused = [], strict = null, wrapperExcused = null } = options;
  const result = judgeWrites(writes, options);
  const names = [...excused, ...(wrapperExcused ? [wrapperExcused] : [])];
  if (result.verdict !== 'safe' || !names.length) return result;
  const without = judgeWrites(strict ?? writes, { ...options, guard: wrapperExcused ? 'unknown' : options.guard });
  return without.verdict === 'safe' ? result : { verdict: 'ambiguous', write: without.write, why: { type: 'setting', name: [...new Set(names)].join(', ') } };
}

function judgeWrites(writes, { publicTables = [], guard = 'none', wrapper = null, signals = null, blind = null } = {}) {
  if (guard === 'checked') return { verdict: 'safe' };
  const failing = writes.filter((w) => w.st.level < 2 && !w.signup);
  // no write seen is only "safe" when every call was followed
  if (!writes.length && blind) return { verdict: 'ambiguous', write: null, why: { type: 'unread-call', name: blind } };
  if (!failing.length) return { verdict: 'safe' };
  const unique = [...new Map(writes.map((w) => [`${w.label}\u0000${w.line}\u0000${w.table ?? ''}`, w])).values()];
  const listed = new Set(publicTables.map((t) => String(t).toLowerCase().replace(/^public\./, '')));
  const insert = (w) => w.op === 'insert' && w.certainty === 'sure' && publicName(w.table, listed);
  // Public by purpose: one insert into a form table and nothing else.
  if (unique.length === 1 && insert(unique[0])) {
    // A form anyone may send (waitlist, contact, newsletter, lead, feedback) is public by purpose, and so is a table the project's own
    // setting lists. "messages" is not: it is as often what signed-in people write to each other, so the name is a reason to ask.
    const name = String(unique[0].table);
    // contact_messages is a contact form; messages alone is not
    const parts = name.replace(/([a-z0-9])([A-Z])/g, '$1 $2').toLowerCase().split(/[^a-z]+/).filter((word) => PUBLIC_WORDS.has(word));
    const unsure = !listed.has(name.toLowerCase()) && parts.every((word) => UNSURE_PUBLIC_WORDS.has(word));
    return unsure ? { verdict: 'ambiguous', write: failing[0], why: { type: 'public-name', name } } : { verdict: 'safe' };
  }
  if (unique.filter(insert).length <= 1 && unique.every((w) => insert(w) || (w.op === 'mail' && w.fixed))) return { verdict: 'ambiguous', write: failing[0], why: { type: 'public-mail' } };
  const open = publicByDesign(unique, signals);
  if (open) return { verdict: 'ambiguous', write: failing[0], why: open };
  const sure = failing.find((w) => w.certainty === 'sure' && w.st.level === 0 && !w.uses);
  if (sure && guard !== 'unknown') return { verdict: 'vulnerable', write: sure };
  const write = sure ?? failing[0];
  const why = guard === 'unknown' ? { type: 'wrapper', name: wrapper } : write.st.why ?? write.doubt ?? (write.uses ? { type: 'untested' } : { type: 'unfollowed' });
  return { verdict: 'ambiguous', write, why };
}

/** One plain sentence on why VSG could not decide, and what to look at. */
export function explain(why) {
  switch (why.type) {
    case 'partial': return 'A sign-in check or a test of the signed-in user appears earlier, but VSG cannot show that every path stops before the change when nobody is signed in.';
    case 'unknown': return `Before the change the code calls ${why.name}, which VSG could not read or could not recognize as a sign-in check. Open it and confirm it stops the request when nobody is signed in.`;
    case 'untested': return 'The code looks up the signed-in user but never stops when there is none; it only uses the result in the change. Check what happens when nobody is signed in.';
    case 'token': return 'Before the change the code looks up a record by a token or code and stops when it finds none. That can be a valid check (an invite link), but VSG cannot tell. Confirm the token is long, random and expires.';
    case 'wrapper': return `The function is built by ${why.name}, which VSG could not read well enough to know whether it checks who is signed in. Open ${why.name} and confirm it does.`;
    case 'rpc': return `It calls the database function ${why.name}. The name suggests it only reads, or VSG cannot tell which function runs. Open the function and confirm it changes nothing a stranger should not change.`;
    case 'rpc-auth': return `The database function ${why.name} reads the signed-in user itself. Open it and confirm it refuses a caller who is not signed in.`;
    case 'http': return 'It sends a request that may change something, to an address VSG cannot read. Check where the request goes.';
    case 'sql': return 'It runs a database statement that is put together while the code runs, so VSG cannot tell whether it changes data.';
    case 'dynamic': return 'What gets called or changed is chosen while the code runs, so VSG cannot follow it.';
    case 'deep': return `The change may happen inside ${why.name}, which is more steps away than VSG follows. Open it and check.`;
    case 'unread': return `It calls ${why.name}, whose file VSG cannot find or read, and the name suggests it changes data.`;
    case 'signup': return 'It creates a user account. That is normal for sign up, but not for an invite or admin screen.';
    case 'noawait': return `The code calls ${why.name} without await (the word that makes it wait for the answer), and VSG cannot tell whether ${why.name} answers at once. If it does its work later, a refusal never stops the request. Add await, or open it and confirm.`;
    case 'setting': return `vsg.config.json lists ${why.name} under authHelpers, so VSG was told to trust it as a sign-in check. Without that setting VSG sees no sign-in check before the change. Open ${why.name} and confirm it stops the request when nobody is signed in.`;
    case 'public-account': return 'It handles a password or signs the visitor in, and only creates account records. That is normal for sign up and sign in, which anyone may use. Confirm a visitor cannot choose a role or take over an existing account, and that attempts are rate limited.';
    case 'public-reset': return 'It creates a one-time token and sends a message, which is normal for "forgot password", open to anyone. Confirm the message only goes to the account owner, the token expires and requests are rate limited.';
    case 'public-checkout': return 'It only opens a Stripe checkout page, which is normal for a guest purchase. Confirm the price is set on the server and that nothing is granted until Stripe confirms the payment.';
    case 'public-form': return 'It only saves what a visitor sends (a request form or a usage count), which may be meant for anonymous visitors. Confirm that is intended and that it is rate limited.';
    case 'cache': return 'It writes to a key-value store with an expiry time, which looks like a cache. Confirm a stranger cannot change anything that matters this way.';
    case 'public-name': return `It only adds a row to "${why.name}", a name that can belong to a form anyone may send, and just as often to what signed-in people write to each other. VSG cannot tell which from a name. If visitors are meant to write to this table, list it under publicTables in vsg.config.json and rate limit it; if not, check who is signed in first.`;
    case 'compare': return 'A value is compared with something before the change, but VSG cannot show that this proves who is calling: the two values may both come from the request, or the secret is written in the code. Compare a header or token from the request with a server-only environment variable.';
    case 'unread-call': return `It calls ${why.name}, which VSG could not follow (the file is missing or unreadable, or the call is too many steps away), so VSG does not know whether it changes data.`;
    case 'public-mail': return 'It only saves a form entry or sends a message to an address written in the code, which may be meant for anonymous visitors. Confirm that is intended and that it is rate limited.';
    default: return 'The change happens inside a function VSG cannot follow. Check by hand whether it can run when nobody is signed in.';
  }
}

/** The "configured helper does not look like a sign-in check" items. notes: Set of "name\0file". */
export function helperFindings(notes, ruleId) {
  const byName = new Map();
  for (const note of [...notes].sort()) {
    const [name, file] = note.split('\u0000');
    if (!byName.has(name)) byName.set(name, file);
  }
  return [...byName].map(([name, file]) => ({
    category: 'code', severity: 'medium', confidence: 'low', unverified: true, cwe: ['CWE-862'], ruleId, tool: 'vsg',
    subject: `authhelper:${name}`, key: `${ruleId}:authhelper:${name}`,
    location: { file: path.posix.normalize(file) },
    title: `Could not verify: "${name}" is listed in authHelpers but does not look like a sign-in check.`,
    description: `vsg.config.json lists ${name} under authHelpers, but VSG read it and found no point where it looks up who is signed in. It is not counted as a sign-in check.`,
    impact: 'A helper listed by mistake would hide actions and routes that anyone can call.',
    fix: `Open ${name} in ${file}. If it does not check who is calling, remove it from authHelpers in vsg.config.json, then run VSG again and decide about each place it no longer vouches for.`,
    verify: 'Run VSG again and confirm this item is gone.',
    evidence: `vsg.config.json authHelpers includes ${name}; ${file} has no sign-in call in it`,
  }));
}

const SIGN_IN = [
  { id: 'clerk', from: /^@clerk\//, how: (stop) => `With Clerk: const { userId } = await auth(); if (!userId) ${stop}.` },
  { id: 'nextauth', from: /^(?:next-auth|@auth\/(?!.*adapter))/, how: (stop) => `With Auth.js (NextAuth): const session = await auth(); if (!session?.user) ${stop}. In version 4, call await getServerSession(authOptions) instead of auth().` },
  { id: 'better-auth', from: /^better-auth/, how: (stop) => `With Better Auth: const session = await auth.api.getSession({ headers: await headers() }); if (!session) ${stop}.` },
  { id: 'lucia', from: /^lucia/, how: (stop) => `With Lucia: validate the session cookie on the server (await lucia.validateSession(sessionId)); if there is no user, ${stop}.` },
  { id: 'supabase', from: /^@supabase\//, how: (stop) => `With Supabase: const { data: { user } } = await supabase.auth.getUser(); if (!user) ${stop}.` },
  { id: 'own', from: /^(?:jose|jsonwebtoken|iron-session)$/, how: (stop) => `With your own sessions: verify the session cookie or token on the server (await jwtVerify(token, secret) from jose, with a server-only secret) and ${stop} when verification fails.` },
];

/** One or two sentences on how to check the caller, using the sign-in library this project has. stop: the words for refusing. */
export function signInAdvice(analyzer, module, stop) {
  const { project } = analyzer;
  const sources = new Set([...(module?.imports.values() ?? [])].map((i) => i.source));
  for (const file of project.files) {
    if (!/(?:^|\/)package\.json$/.test(file)) continue;
    let data = null;
    try { data = JSON.parse(project.text(file) ?? 'null'); } catch { /* not a manifest VSG can read */ }
    for (const name of Object.keys({ ...data?.dependencies, ...data?.devDependencies })) sources.add(name);
  }
  const used = SIGN_IN.find((s) => [...sources].some((source) => s.from.test(source)));
  return used ? used.how(stop) : `Use the server-side function of your sign-in system to look up who is calling, wait for it (await), and ${stop} when there is no user.`;
}
