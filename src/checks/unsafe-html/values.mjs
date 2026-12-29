// Where a value comes from. Shared by unsafe-html and ai-output-html. Reads syntax trees only; nothing from the project is run.
//
// A value is a set of marks. No mark means "made by the project itself" (safe). The marks:
//   url     chosen by whoever built the link or sent the message. ctrl: they control its first characters.
//   stored  a field people type into, loaded from a database or API
//   model   written by an AI model
//   unknown VSG cannot tell. via remembers which of the marks above went in.
//   record  a row or response ("db" or "api"), or "text" for a whole fetched body
//   db      which database fields a stored value was read from
//   clean   what a sanitizer or escaper was given: safe as long as nothing changes the result afterwards
//   path    a percent-encoded address path: harmless until something decodes it
import path from 'node:path';
import { KEY_LIBRARIES, OUTPUT_ONLY_LIBRARIES, packagePattern } from '../_lib/ai-libraries.mjs';
import { tick } from '../_lib/budget.mjs';
import { dottedName, isFunction, parseSource, unwrap, walk } from '../_lib/js-ast.mjs';
import { keyName, projectFor } from '../_lib/resolve.mjs';
import { isDeclarationFile, isTestPath } from '../_lib/test-files.mjs';

export const SAFE = Object.freeze({});

const TAINT = ['url', 'stored', 'model'];

export function union(...values) {
  let out = null;
  for (const v of values) {
    if (!v || v === SAFE) continue;
    if (!out) { out = { ...v }; continue; }
    // properties of object literals stay apart while every side that matters has them
    if (out.keys && v.keys) {
      const keys = {};
      for (const k of new Set([...Object.keys(out.keys), ...Object.keys(v.keys)])) keys[k] = union(out.keys[k] ?? out.rest, v.keys[k] ?? v.rest);
      out.keys = keys;
      out.rest = union(out.rest, v.rest);
    } else { delete out.keys; delete out.rest; }
    for (const k of Object.keys(v)) {
      if (k === 'keys' || k === 'rest' || k === 'repl') continue;
      if (k === 'url' && out.url) out.url = { from: out.url.from, ctrl: out.url.ctrl || v.url.ctrl, segment: out.url.segment && v.url.segment, names: [...new Set([...(out.url.names ?? []), ...(v.url.names ?? [])])] };
      else if (k === 'unknown' && out.unknown) out.unknown = { why: out.unknown.advice || !v.unknown.advice ? out.unknown.why : v.unknown.why, via: { ...v.unknown.via, ...out.unknown.via }, advice: out.unknown.advice ?? v.unknown.advice };
      else if (k === 'clean' && out.clean) out.clean = union(out.clean, v.clean);
      else if (k === 'db' && out.db) out.db = [...new Set([...out.db, ...v.db])].sort();
      else out[k] ??= v[k];
    }
  }
  if (!out) return SAFE;
  // characters count as replaced only when every part that holds something replaced them
  const parts = values.filter((v) => v && v !== SAFE && Object.keys(v).some((k) => k !== 'clean'));
  if (parts.length > 1) {
    const repl = {};
    for (const c of REPLACED) if (parts.every((v) => v.repl?.[c])) repl[c] = true;
    if (Object.keys(repl).length) out.repl = repl; else delete out.repl;
  }
  return out;
}

const REPLACED = ['lt', 'gt', 'amp', 'dq', 'sq', 'json'];
const ENTITY = [['lt', '<', /^(?:&lt;|&#60;|&#x3c;|\\u003c)$/i], ['gt', '>', /^(?:&gt;|&#62;|&#x3e;|\\u003e)$/i], ['amp', '&', /^(?:&amp;|&#38;|&#x26;|\\u0026)$/i],
  ['dq', '"', /^(?:&quot;|&#34;|&#x22;|\\u0022)$/i], ['sq', "'", /^(?:&#39;|&apos;|&#x27;|\\u0027)$/i]];

/** Which of < > & " ' one .replace() call turns into something harmless: .replace(/</g, '&lt;') or a lookup over a character class. */
function replacedBy(pattern, replacement) {
  const source = pattern?.type === 'RegExpLiteral' ? pattern.pattern : pattern?.type === 'StringLiteral' ? pattern.value : '';
  if (!source || !replacement) return [];
  if (replacement.type === 'StringLiteral') return ENTITY.filter(([, c, entity]) => source.includes(c) && entity.test(replacement.value)).map(([k]) => k);
  const listed = /\[[^\]]*\]/.test(source) || /^\(?[<>&"'](?:\|[<>&"'])+\)?$/.test(source);
  return listed ? ENTITY.filter(([, c]) => source.includes(c)).map(([k]) => k) : [];
}

/** The value as it was before any cleaning: what is left once something changes a sanitizer's or escaper's result. */
export function uncleaned(v) {
  if (!v?.clean) return v;
  const { clean, ...rest } = v;
  return union(rest, uncleaned(clean));
}
const cleaned = (v) => (!v || v === SAFE ? SAFE : { clean: uncleaned(v) });

const PARTIAL = 'Escape all of & < > " and \' (or use the escape-html package), because VSG cannot tell where in the page this text ends up.';

/**
 * What an escaped value is worth where it lands. position: 'text' (between tags), 'script', '"' or "'" (inside that quoted attribute),
 * 'bare' (in a tag without quotes) or 'unknown'.
 */
export function landed(v, position) {
  // a sanitizer makes HTML, not the inside of an attribute or a script
  if (v.clean && /^(?:["']|bare|script)$/.test(position)) v = uncleaned(v);
  // URL-encoding leaves "'" alone, so it does not protect a script string or a single-quoted attribute
  if (v.repl?.uri) {
    const { repl, ...marks } = v;
    if (position === 'text' || position === '"' || position === 'bare') return SAFE;
    if (position !== 'unknown') return marks;
    return marks.url || marks.stored || marks.model || marks.unknown ? { unknown: { why: 'URL-encoded text, which keeps the single quote', via: marksOf(marks), advice: PARTIAL } } : marks;
  }
  if (!v.repl?.lt) return v;
  const { repl, ...marks } = v;
  if (repl.json) return position === 'text' || position === 'script' || position === 'unknown' ? SAFE : marks;
  if (position === 'text') return SAFE;
  if (position === '"') return repl.dq ? SAFE : marks;
  if (position === "'") return repl.sq ? SAFE : marks;
  if (position === 'bare' || position === 'script') return marks;
  if (repl.gt && repl.amp && repl.dq && repl.sq) return SAFE;
  return marks.url || marks.stored || marks.model || marks.unknown ? { unknown: { why: 'text with only some characters escaped', via: marksOf(marks), advice: PARTIAL } } : marks;
}

/** Where the next piece of an HTML string lands, judged from the fixed text before it. Null when nothing before it says. */
function positionAfter(before, unread) {
  let state = 'text';
  let tag = '';
  let tagged = false;
  let handler = false;
  for (let i = 0; i < before.length; i += 1) {
    const c = before[i];
    if (state === 'text') {
      if (c === '<' && /[A-Za-z\/!]/.test(before[i + 1] ?? '')) { state = 'tag'; tagged = true; tag = /^[A-Za-z\/!]*/.exec(before.slice(i + 1, i + 12))[0].toLowerCase(); }
    } else if (state === 'tag') {
      if (c === '"' || c === "'") { state = c; handler = /\son[a-z]+\s*=\s*$/i.test(before.slice(Math.max(0, i - 40), i)); }
      else if (c === '>') state = 'text';
    } else if (c === state) state = 'tag';
  }
  // inside onclick="..." the text is script, whatever quotes surround it
  if (tagged) return state === 'tag' ? 'bare' : state === 'text' && tag === 'script' ? 'script' : handler && state !== 'text' ? 'script' : state;
  const attribute = /=\s*(["'])(?:(?!\1).)*$/s.exec(before);
  if (attribute) return /\son[a-z]+\s*=\s*(["'])(?:(?!\1).)*$/is.test(before) ? 'script' : attribute[1];
  if (before.includes('>')) return 'text';
  return unread ? 'unknown' : null;
}

/** The marks that went into a value, for a result VSG cannot trace. */
function marksOf(v) {
  const via = { ...v.unknown?.via };
  for (const k of TAINT) if (v[k]) via[k] = true;
  if (v.hook) via.model = true;
  if (v.bag || v.msgEvent || v.request) via.url = true;
  if (v.clean) Object.assign(via, marksOf(v.clean));
  return via;
}
export const unknownValue = (why, ...from) => ({ unknown: { why, via: Object.assign({}, ...from.map(marksOf)) } });

const MODEL_HOOKS = /^(?:useChat|useCompletion|useObject|experimental_useObject|useAssistant|experimental_useAssistant)$/;
const HOOK_KEYS = new Set(['messages', 'completion', 'object', 'data', 'text']);
const GENERATORS = new Set(['generateText', 'streamText', 'generateObject', 'streamObject']);
// The AI libraries these two checks recognise (docs/checks/ai-output-html.md lists them).
export const AI_PACKAGE = packagePattern([...KEY_LIBRARIES, ...OUTPUT_ONLY_LIBRARIES]);
export const PROVIDER_HOST = /\b(?:api\.openai\.com|api\.anthropic\.com|generativelanguage\.googleapis\.com|api\.mistral\.ai|api\.groq\.com|api\.cohere\.com|api\.replicate\.com|openrouter\.ai|api\.together\.xyz|api\.x\.ai|api\.deepseek\.com|api\.perplexity\.ai|[\w-]+\.openai\.azure\.com|api-inference\.huggingface\.co|router\.huggingface\.co|bedrock-runtime[\w.-]*\.amazonaws\.com|ai\.gateway\.lovable\.dev|openai\/deployments|(?:localhost|127\.0\.0\.1):11434)\b/;

// Field names people type into (docs/checks/unsafe-html.md).
const TYPED_FIELD = /^(?:bio|about|description|comment|body|content|message|html|text|title|name|note|notes|review|signature)$/i;
const PLAIN_FIELD = /^(?:length|id|_id|uuid|createdat|updatedat|created_at|updated_at|role|status|size|count|total)$/i;

const CMS = /^(?:@sanity\/client|next-sanity|contentful|@prismicio\/client|@prismicio\/next|@storyblok\/(?:js|react|vue|svelte|astro)|payload|@payloadcms\/)/;
const HIGHLIGHTERS = /^(?:shiki|@shikijs\/|highlight\.js|highlightjs|prismjs|refractor|sugar-high|lowlight|katex|react-syntax-highlighter)/;
const ESCAPERS = /^(?:escape-html|lodash\.escape|he|html-escaper|entities)$/;
const HTML_SANITIZERS = /^(?:dompurify|isomorphic-dompurify|sanitize-html|xss|js-xss|insane|@jitbit\/htmlsanitizer)$/;
const URL_SANITIZER = '@braintree/sanitize-url';
const DB_PACKAGE = /^(?:@prisma\/client|pg|mysql2?|mongodb|mongoose|drizzle-orm|@supabase\/|firebase|firebase-admin|@planetscale\/|@neondatabase\/|@vercel\/(?:postgres|kv)|knex|better-sqlite3|sqlite3|redis|ioredis|@upstash\/|kysely|sequelize|typeorm|convex|@libsql\/)/;
const DB_ROOT = /^(?:prisma|db|database|pool|sql|knex|supabase|firestore|mongo|redis|kv|collection|conn|connection)$/i;
const DB_METHOD = /^(?:find\w*|select|query|execute|get|getAll|first|all|one|many|from|rpc|aggregate|getDoc|getDocs|list)$/i;
const HTTP_ROOT = /^(?:axios|api|http|ky|apiClient|client)$/i;
const MARKDOWN = /^(?:marked|markdown-it|showdown|micromark|remark|remark-html|snarkdown|unified|@ts-stack\/markdown)$/;

// Array and string methods: the result is made of what the object (and sometimes the arguments) held.
const PASSTHROUGH = new Set(['trim', 'trimStart', 'trimEnd', 'toString', 'toUpperCase', 'toLowerCase', 'toLocaleUpperCase', 'toLocaleLowerCase', 'valueOf', 'normalize',
  'padStart', 'padEnd', 'repeat', 'at', 'charAt', 'reverse', 'sort', 'toSorted', 'toReversed', 'flat', 'filter', 'find', 'findLast', 'slice', 'substring', 'substr', 'split', 'match', 'values', 'pop', 'shift', 'read', 'getReader']);
const CUTS = new Set(['slice', 'substring', 'substr', 'split', 'replace', 'replaceAll', 'match', 'at']);
const NEVER_TEXT = new Set(['indexOf', 'lastIndexOf', 'includes', 'startsWith', 'endsWith', 'test', 'some', 'every', 'findIndex', 'getTime', 'toFixed', 'toPrecision', 'toLocaleDateString', 'toLocaleTimeString', 'toDateString', 'toISOString', 'toLocaleString', 'getFullYear', 'getMonth', 'getDate', 'localeCompare', 'charCodeAt', 'has']);
const SAFE_GLOBALS = /^(?:Number|parseInt|parseFloat|Boolean|Date|BigInt|Symbol|isNaN|isFinite)$/;
const PASS_GLOBALS = /^(?:String|atob|btoa|structuredClone|Array\.from|Object\.values|Object\.entries|Object\.assign|Object\.fromEntries|JSON\.parse|Promise\.all|Promise\.resolve)$/;
const WRAPPER_HOOKS = /^(?:useMemo|computed|\$derived|\$derived\.by|useCallback|cache|React\.useMemo|React\.cache)$/;
const FUNCTION_WRAPPERS = /^(?:(?:React\.)?(?:memo|cache|useCallback|forwardRef)|observer|debounce|throttle|once|memoize|unstable_cache)$/;
const CHANGES_TEXT = new Set(['replace', 'replaceAll', 'slice', 'substring', 'substr', 'split', 'normalize', 'toUpperCase', 'toLocaleUpperCase', 'padStart', 'padEnd', 'repeat', 'at', 'charAt', 'match']);
const UNESCAPE = /^(?:unescape|decode|decodeHTML|decodeHTMLStrict|decodeXML|unescapeHTML|unescapeHtml)$/;
const REF_CALLS = /^(?:ref|shallowRef|useRef|React\.useRef|reactive|\$state|signal|writable)$/;

export const isModelPath = (p) => /chat|completion|generate|assistant|summar/i.test(p) || /(?:^|[/\-_])ai(?:$|[/\-_?])/i.test(p);

const MESSAGE_PROPERTY = /^(?:(?:window|self|globalThis)\.)?onmessage$/;
const isMember = (n) => n?.type === 'MemberExpression' || n?.type === 'OptionalMemberExpression';
const isCallNode = (n) => n?.type === 'CallExpression' || n?.type === 'OptionalCallExpression' || n?.type === 'NewExpression';
const propOf = (n) => (n.computed ? (n.property.type === 'StringLiteral' ? n.property.value : null) : n.property.name ?? n.property.id?.name ?? null);
const rootOf = (node) => {
  let n = unwrap(node);
  while (n && (isMember(n) || isCallNode(n))) n = unwrap(n.object ?? n.callee);
  return n;
};

/** Where a binding pattern declares `name`: the list of keys leading to it, or null. */
function patternPath(pattern, name) {
  if (!pattern) return null;
  if (pattern.type === 'Identifier') return pattern.name === name ? [] : null;
  if (pattern.type === 'AssignmentPattern') return patternPath(pattern.left, name);
  if (pattern.type === 'RestElement') return patternPath(pattern.argument, name);
  if (pattern.type === 'TSParameterProperty') return patternPath(pattern.parameter, name);
  if (pattern.type === 'ObjectPattern') {
    for (const p of pattern.properties) {
      const rest = p.type === 'RestElement' ? patternPath(p.argument, name) : patternPath(p.value, name);
      if (rest) return p.type === 'RestElement' ? rest : [keyName(p.key) ?? '*', ...rest];
    }
  }
  if (pattern.type === 'ArrayPattern') {
    for (let i = 0; i < pattern.elements.length; i += 1) {
      const rest = patternPath(pattern.elements[i], name);
      if (rest) return [String(i), ...rest];
    }
  }
  return null;
}

/** The nearest declaration of `name` seen from a node with these ancestors. */
function lookup(name, chain) {
  for (let i = chain.length - 1; i >= 0; i -= 1) {
    const node = chain[i];
    if (isFunction(node)) {
      for (let index = 0; index < node.params.length; index += 1) {
        const keys = patternPath(node.params[index], name);
        if (keys) return { kind: 'param', fn: node, index, keys, chain: chain.slice(0, i), pattern: node.params[index] };
      }
      if (node.id?.name === name) return { kind: 'fn', node, chain: chain.slice(0, i) };
    } else if (node.type === 'BlockStatement' || node.type === 'Program' || node.type === 'StaticBlock' || node.type === 'SwitchCase' || node.type === 'TSModuleBlock') {
      for (const statement of node.body ?? node.consequent) {
        const exported = statement.type === 'ExportNamedDeclaration' || statement.type === 'ExportDefaultDeclaration';
        const s = exported ? statement.declaration : statement;
        if (!s) continue;
        if (s.type === 'VariableDeclaration') {
          for (const d of s.declarations) {
            const keys = patternPath(d.id, name);
            if (keys) return { kind: 'var', decl: d, keys, scope: node, exported: exported, chain: chain.slice(0, i + 1) };
          }
        } else if ((s.type === 'FunctionDeclaration' || s.type === 'ClassDeclaration') && s.id?.name === name) {
          return { kind: 'fn', node: s, chain: chain.slice(0, i + 1) };
        }
      }
    } else if (node.type === 'ForOfStatement' || node.type === 'ForInStatement') {
      for (const d of node.left.declarations ?? []) {
        const keys = patternPath(d.id, name);
        if (keys) return { kind: 'forof', right: node.right, keys, chain: chain.slice(0, i) };
      }
    } else if (node.type === 'ForStatement') {
      for (const d of node.init?.declarations ?? []) if (patternPath(d.id, name)) return { kind: 'plain' };
    } else if (node.type === 'CatchClause' && patternPath(node.param, name)) return { kind: 'caught' };
  }
  return null;
}

// How far tracing goes before it gives up and says so. Counted in steps and not in time, so that two runs stop at the same place.
export const TRACE_STEPS = 200_000; // one value
export const TOTAL_TRACE_STEPS = 5_000_000; // one project
const MAX_DEPTH = 40;
// The expressions that lead somewhere else. Their value is kept and reused; everything else is cheap to work out again.
const KEPT = new Set(['Identifier', 'MemberExpression', 'OptionalMemberExpression', 'CallExpression', 'OptionalCallExpression', 'NewExpression']);

class TooManySteps extends Error {}

const identities = new WeakMap();
let identityCount = 0;
const identity = (object) => {
  if (!identities.has(object)) identities.set(object, ++identityCount);
  return identities.get(object);
};
const signatures = new WeakMap();
/** The values bound to a function's parameters, written out so that two bindings can be compared. */
function signature(values) {
  if (!values) return '';
  if (!signatures.has(values)) signatures.set(values, JSON.stringify(values, (key, v) => ((key === 'chain' || key === 'mod') && v ? identity(v) : v)));
  return signatures.get(values);
}

/** What one piece of tracing looked at, which decides where its result may be used again. */
const newFrame = (depth) => ({ marks: new Set(), env: new Map(), deepest: depth, tooDeep: false, partial: false });
function addFrame(into, from) {
  for (const mark of from.marks) into.marks.add(mark);
  for (const [fn, seen] of from.env) {
    if (!into.env.has(fn)) into.env.set(fn, new Set());
    for (const s of seen) into.env.get(fn).add(s);
  }
  into.deepest = Math.max(into.deepest, from.deepest);
  into.tooDeep ||= from.tooDeep;
  into.partial ||= from.partial;
}

/** Every write to a name, a `.value` / `.current` of it or a `this.x`, and every call by name, in one module. */
function indexWrites(program) {
  const writes = new Map();
  const calls = new Map();
  const add = (map, key, item) => { if (!map.has(key)) map.set(key, []); map.get(key).push(item); };
  walk(program, (node, ancestors) => {
    if (node.type === 'AssignmentExpression') {
      const left = node.left;
      let key = null;
      if (left.type === 'Identifier') key = left.name;
      else if (isMember(left) && left.object.type === 'Identifier' && /^(?:value|current)$/.test(propOf(left) ?? '')) key = left.object.name;
      else if (isMember(left) && left.object.type === 'ThisExpression') key = `this.${propOf(left)}`;
      else if (isMember(left) && left.object.type === 'Identifier' && left.computed) key = left.object.name;
      else if (left.type === 'ObjectPattern' || left.type === 'ArrayPattern') walk(left, (n) => { if (n.type === 'Identifier') add(writes, n.name, { expr: node.right, op: '+=', at: node.start, chain: [...ancestors, node] }); return true; });
      if (key) add(writes, key, { expr: node.right, op: node.operator, at: node.start, chain: [...ancestors, node], block: ancestors[ancestors.length - 2] });
    } else if (node.type === 'CallExpression' || node.type === 'OptionalCallExpression') {
      const callee = node.callee;
      if (callee.type === 'Identifier') add(calls, callee.name, { node, chain: [...ancestors, node] });
      else if (isMember(callee) && callee.object.type === 'Identifier' && /^(?:push|unshift|splice|set)$/.test(propOf(callee) ?? '')) {
        for (const arg of node.arguments) add(writes, callee.object.name, { expr: arg, op: '+=', at: node.start, chain: [...ancestors, node] });
      }
    } else if (node.type === 'ClassProperty' && node.value) add(writes, `this.${keyName(node.key)}`, { expr: node.value, op: '=', at: node.start, chain: [...ancestors, node] });
    return true;
  });
  return { writes, calls };
}

export function createTracer(ctx, { aiProject, steps: stepLimit = TRACE_STEPS, totalSteps = TOTAL_TRACE_STEPS }) {
  const project = projectFor(ctx);
  const files = project.files;
  const indexes = new Map();
  const failed = new Set();
  const renderCache = new Map();
  const renderSites = new Map(); // same keys: how many values the callers hand over
  const rendering = new Set();

  const load = (file) => {
    const module = project.load(file);
    if (!module && (project.unread.has(file) || project.unparsed.has(file))) failed.add(file);
    return module;
  };
  const writesOf = (mod) => {
    if (!indexes.has(mod.program)) indexes.set(mod.program, indexWrites(mod.program));
    return indexes.get(mod.program);
  };

  const state = (extra = {}) => ({ depth: 0, hops: 0, env: new Map(), seen: new Set(), locals: new Map(), url: false, parents: true, ...extra });

  // ------------------------------------------------------------ expressions

  // Tracing follows every way a value can arrive, and in a few files those ways multiply into millions. So a result is kept and used
  // again wherever it would come out the same, and there is a limit on the steps for the rest.
  const results = new WeakMap(); // expression -> Map(context -> what it came to, and what that depended on)
  let frame = null;
  let steps = 0;
  let total = 0;
  let running = false;
  const gaveUp = { count: 0, files: new Set() };

  const tracing = (st, mark) => {
    frame?.marks.add(mark);
    return st.seen.has(mark);
  };
  const boundTo = (st, fn) => {
    const bound = st.env.get(fn);
    if (frame) {
      if (!frame.env.has(fn)) frame.env.set(fn, new Set());
      frame.env.get(fn).add(signature(bound));
    }
    return bound;
  };

  /** The value of an expression. Past the step limit it is "unknown", and the file is named in `gaveUp`. */
  function evaluate(node, chain, mod, st) {
    if (running) return trace(node, chain, mod, st);
    running = true;
    steps = 0;
    try {
      return trace(node, chain, mod, st);
    } catch (e) {
      if (!(e instanceof TooManySteps)) throw e;
      gaveUp.count += 1;
      gaveUp.files.add(mod.file);
      return unknownValue('more steps than VSG follows');
    } finally {
      running = false;
      frame = null;
    }
  }

  function trace(node, chain, mod, st) {
    if (!node) return SAFE;
    if (frame) frame.deepest = Math.max(frame.deepest, st.depth);
    if (st.depth > MAX_DEPTH) {
      if (frame) frame.tooDeep = true;
      return unknownValue('a long chain of steps');
    }
    steps += 1;
    total += 1;
    if ((total & 127) === 0) tick(mod.file);
    if (steps > stepLimit || total > totalSteps) throw new TooManySteps();
    if (!KEPT.has(node.type)) return compute(node, chain, mod, st);

    const key = `${st.url} ${st.parents} ${st.hops} ${chain.length} ${chain.length ? identity(chain[chain.length - 1]) : 0} ${st.locals.size ? identity(st.locals) : 0}`;
    if (!results.has(node)) results.set(node, new Map());
    const known = results.get(node);
    const outer = frame;
    const hit = known.get(key)?.find((k) => (k.frame.tooDeep ? st.depth === k.depth : st.depth + k.frame.deepest - k.depth <= MAX_DEPTH)
      && ![...k.frame.marks].some((mark) => st.seen.has(mark))
      && [...k.frame.env].every(([fn, seen]) => seen.size === 1 && seen.has(signature(st.env.get(fn)))));
    if (hit) {
      if (outer) addFrame(outer, hit.frame);
      return hit.value;
    }
    const own = newFrame(st.depth);
    frame = own;
    const value = compute(node, chain, mod, st);
    frame = outer;
    // only what was read from outside decides reuse: a function bound inside this piece of tracing is not the caller's business
    for (const [fn, seen] of own.env) {
      const now = signature(st.env.get(fn));
      if (seen.has(now)) own.env.set(fn, new Set([now])); else own.env.delete(fn);
    }
    // a result cut short by something the caller is in the middle of holds only for that caller
    if (!own.partial && ![...own.marks].some((mark) => st.seen.has(mark))) {
      if (!known.has(key)) known.set(key, []);
      const list = known.get(key);
      if (list.length < 8) list.push({ value, depth: st.depth, frame: own });
    }
    if (outer) addFrame(outer, own);
    return value;
  }

  function compute(node, chain, mod, st) {
    const next = { ...st, depth: st.depth + 1 };
    const go = (n, c = chain, s = next) => evaluate(n, c, mod, s);
    switch (node.type) {
      case 'StringLiteral': case 'NumericLiteral': case 'BooleanLiteral': case 'NullLiteral': case 'BigIntLiteral': case 'RegExpLiteral':
      case 'JSXElement': case 'JSXFragment': case 'ArrowFunctionExpression': case 'FunctionExpression': case 'UnaryExpression':
      case 'UpdateExpression': case 'ClassExpression': case 'ThisExpression': case 'JSXEmptyExpression':
        return SAFE;
      case 'TemplateLiteral': {
        const head = node.quasis[0]?.value.raw ?? '';
        if (!st.url) return assemble(node.quasis.flatMap((q, i) => (i < node.expressions.length ? [q.value.cooked ?? q.value.raw, node.expressions[i]] : [q.value.cooked ?? q.value.raw])), chain, mod, next);
        // A link: only what decides where it starts matters. "/x/${v}" and "https://a.example/${v}" stay on a fixed address.
        if (!head) return node.expressions.length ? go(node.expressions[0]) : SAFE;
        return head === '/' ? startsElsewhere(go(node.expressions[0])) : SAFE;
      }
      case 'TaggedTemplateExpression': {
        const tag = dottedName(node.tag) ?? '';
        if (SQL_TAG.test(tag)) return { record: 'db' };
        const filled = union(...node.quasi.expressions.map((e) => go(e)));
        return /^(?:String\.raw|dedent|html|css)$/.test(tag) ? filled : unknownValue('what a template tag returns', filled);
      }
      case 'BinaryExpression':
        if (node.operator !== '+') return SAFE;
        if (st.url) {
          if (node.left.type === 'StringLiteral') return node.left.value === '' ? go(node.right) : node.left.value === '/' ? startsElsewhere(go(node.right)) : SAFE;
          return go(node.left);
        }
        return assemble(addends(node), chain, mod, next);
      // in a link, each branch remembers the test it is under
      case 'LogicalExpression': {
        const right = () => go(node.right, st.url ? [...chain, node, node.right] : chain);
        return node.operator === '&&' ? right() : union(go(node.left), right());
      }
      case 'ConditionalExpression': {
        const branch = (n) => go(n, st.url ? [...chain, node, n] : chain);
        return union(branch(node.consequent), branch(node.alternate));
      }
      case 'SequenceExpression': return go(node.expressions[node.expressions.length - 1]);
      case 'AssignmentExpression': return go(node.right);
      case 'AwaitExpression': case 'YieldExpression': return go(node.argument);
      case 'ParenthesizedExpression': case 'TSAsExpression': case 'TSSatisfiesExpression': case 'TSNonNullExpression': case 'TSTypeAssertion': case 'ChainExpression':
        return go(node.expression);
      case 'ArrayExpression': return union(...node.elements.map((e) => (e?.type === 'SpreadElement' ? go(e.argument) : go(e))));
      case 'ObjectExpression': {
        // keys: what each written property holds. rest: what a spread can add to any property, known or not.
        const keys = {};
        let rest = SAFE;
        let dynamic = false;
        const values = node.properties.map((p) => {
          if (p.type === 'SpreadElement') {
            const spread = go(p.argument);
            rest = union(rest, spread);
            for (const k of Object.keys(keys)) keys[k] = union(keys[k], spread);
            return spread;
          }
          if (p.type !== 'ObjectProperty') return SAFE;
          const value = go(p.value);
          if (p.computed || keyName(p.key) === null) dynamic = true;
          else keys[keyName(p.key)] = value;
          return value;
        });
        const all = union(...values);
        if (all === SAFE || dynamic) return all;
        return { ...all, keys, rest };
      }
      case 'Identifier': return identifier(node.name, chain, mod, next, node);
      case 'MemberExpression': case 'OptionalMemberExpression': return member(node, chain, mod, next);
      case 'CallExpression': case 'OptionalCallExpression': case 'NewExpression': return call(node, chain, mod, next);
      default: return unknownValue('an expression VSG does not follow');
    }
  }

  /** The terms of a + b + c, left to right; fixed strings as strings. */
  function addends(node, out = []) {
    if (node.type === 'BinaryExpression' && node.operator === '+') { addends(node.left, out); addends(node.right, out); } else out.push(node.type === 'StringLiteral' ? node.value : node);
    return out;
  }

  /** A string built from fixed text and expressions. An escaped value is judged by the fixed text in front of it. */
  function assemble(pieces, chain, mod, st) {
    let before = '';
    let unread = false;
    const values = pieces.map((piece) => {
      if (typeof piece === 'string') { before += piece; return SAFE; }
      let value = evaluate(piece, chain, mod, st);
      if (value.repl?.lt || value.json) {
        const position = positionAfter(before, unread);
        if (position === 'script' && value.json) value = { ...value, script: true };
        if (position && value.repl?.lt) value = landed(value, position);
      }
      const literal = piece?.type === 'Identifier' ? unwrap(lookup(piece.name, chain)?.decl?.init) : piece;
      if (literal?.type === 'StringLiteral') before += literal.value;
      else { before += '\u0001'; unread = true; }
      return value;
    });
    return union(...values);
  }

  // "/" followed by an address-bar value can become "//other-site", unless the value is one path segment.
  const startsElsewhere = (v) => (v.url && !v.url.segment ? v : SAFE);

  function identifier(name, chain, mod, st, node) {
    if (st.locals.has(name)) return st.locals.get(name);
    if (name === 'undefined' || name === 'NaN') return SAFE;
    if (guarded(name, chain, mod, !st.url)) return SAFE;
    const found = lookup(name, chain);
    if (found) return binding(found, name, mod, st, node);
    const imported = mod.imports.get(name);
    if (imported) return importedValue(imported, mod, st);
    if (mod.template) return mod.template(name, st);
    if (/^(?:searchParams)$/.test(name)) return { bag: 'the address bar' };
    if (name === 'params') return { url: { from: 'the address of the page', ctrl: true, segment: true } };
    return unknownValue(`"${name}"`);
  }

  function importedValue({ source, imported }, mod, st) {
    if (/\.(?:json|md|mdx|txt|css|scss|svg|html|ya?ml)(?:\?\w+)?$|\?raw$/i.test(source)) return SAFE;
    const hit = project.imported(mod.file, source, imported);
    if (hit.type === 'unreadable') { failed.add(hit.file); return unknownValue(`a value from ${hit.file}`); }
    if (hit.type !== 'binding') return unknownValue(`a value imported from "${source}"`);
    const { module, binding: b } = hit;
    if (st.hops >= 4 || tracing(st, b.node)) return unknownValue(`a value from ${module.file}`);
    if (!b.node || isFunction(b.node) || b.node.type === 'ClassDeclaration') return SAFE;
    st.seen.add(b.node);
    let value = evaluate(b.node, [module.program], module, { ...st, hops: st.hops + 1, locals: new Map(), url: false });
    if (b.property) value = access(value, b.property);
    st.seen.delete(b.node);
    return value;
  }

  const follow = (value, keys) => keys.reduce((v, k) => access(v, k), value);

  function binding(found, name, mod, st, node) {
    if (found.kind === 'fn') return SAFE;
    if (found.kind === 'caught') return unknownValue('the text of a caught error');
    // for (let i = 0; ...) counts; anything else a for loop declares is not followed
    if (found.kind === 'plain') return /^[ijkn]$/.test(name) ? SAFE : unknownValue(`"${name}"`);
    if (found.kind === 'forof') return follow(evaluate(found.right, found.chain, mod, st), found.keys);
    if (found.kind === 'param') return parameter(found, name, mod, st);
    const { decl, keys, scope, chain } = found;
    const key = `${mod.file}:${decl.start}:${name}:${st.url}`;
    if (tracing(st, key)) return SAFE;
    st.seen.add(key);
    try {
      return variable(found, name, mod, st, node, { decl, keys, scope, chain });
    } finally {
      st.seen.delete(key);
    }
  }

  function variable(found, name, mod, st, use, { decl, keys, scope, chain }) {
    const init = unwrap(decl.init);
    const initName = isCallNode(init) ? dottedName(init.callee) : null;
    if (initName === '$props' || initName === 'defineProps' || initName === 'withDefaults') return propValue(keys[0] ?? name, chain, mod, st);
    if (mod.svelte && found.exported && scope === mod.program) return propValue(name, chain, mod, st);

    // const [html, setHtml] = useState('')
    if (decl.id.type === 'ArrayPattern' && /^(?:React\.)?use(?:State|Reducer|LocalStorage)$/.test(initName ?? '')) {
      if (keys[0] !== '0') return SAFE;
      const setter = decl.id.elements[1]?.name;
      const first = init.arguments[0];
      // useState(() => readIt()) keeps what the function returns
      const start = !first ? SAFE : isFunction(first) ? returned(first, chain, mod, st) : evaluate(first, chain, mod, st);
      const sets = (writesOf(mod).calls.get(setter) ?? []).filter((c) => c.chain.includes(scope)).map((c) => {
        const arg = c.node.arguments[0];
        if (!arg) return SAFE;
        if (!isFunction(arg)) return evaluate(arg, c.chain, mod, st);
        return returned(arg, c.chain, mod, { ...st, env: new Map(st.env).set(arg, [SAFE]) });
      });
      // a reducer computes the state itself, and a setter handed to other code is given values VSG does not see
      if (/useReducer$/.test(initName) && setter) sets.push(unknownValue('what a reducer returns'));
      else if (setter) sets.push(...handedOn(setter, scope, chain, mod, st));
      return follow(union(start, ...sets), keys.slice(1));
    }

    // the declaration is part of the path, so a test before it counts for what it assigns
    let value = decl.init ? follow(evaluate(decl.init, st.url ? [...chain, decl] : chain, mod, st), keys) : SAFE;
    let writes = (writesOf(mod).writes.get(name) ?? []).filter((w) => w.chain.includes(scope) && lookup(name, w.chain)?.decl === decl);
    if (use?.start !== undefined && writes.length) {
      // Writes after the use in the same function do not reach it; writes from other functions (handlers, effects) may.
      const owner = (c) => [...c].reverse().find(isFunction);
      const here = owner(chain);
      writes = writes.filter((w) => owner(w.chain) !== here || w.at < use.start || w.chain.some((n) => /^(?:For|While|DoWhile)/.test(n.type)));
    }
    for (const w of writes.sort((a, b) => a.at - b.at)) {
      const written = follow(evaluate(w.expr, w.chain, mod, st), keys);
      // "html = sanitize(html)" right beside the declaration replaces what was there before
      value = w.op === '=' && w.block === scope ? written : union(value, written);
    }
    return value;
  }

  /** What arrives through a state setter that is passed by reference: .then(setRows) is read, anything else is not. */
  function handedOn(setter, scope, chain, mod, st) {
    const out = [];
    for (const { node, ancestors } of identifiersIn(scope).get(setter) ?? []) {
      const parent = ancestors[ancestors.length - 1];
      if (!parent || (isCallNode(parent) && parent.callee === node) || parent.type === 'ArrayPattern') continue;
      if (isMember(parent) && parent.property === node) continue;
      if (parent.type === 'ObjectProperty' && parent.key === node && !parent.shorthand) continue;
      // a hook's list of dependencies
      if (parent.type === 'ArrayExpression' && /^(?:React\.)?use[A-Z]\w*$/.test(dottedName(ancestors[ancestors.length - 2]?.callee) ?? '')) continue;
      if (isCallNode(parent) && parent.arguments[0] === node && isMember(parent.callee) && propOf(parent.callee) === 'then') {
        out.push(evaluate(parent.callee.object, [...chain.slice(0, chain.indexOf(scope)), scope, ...ancestors.slice(1)], mod, st));
      } else out.push(unknownValue('a value set by code the state setter is handed to'));
    }
    return out;
  }

  /** Every identifier inside one block or module, by name, with its ancestors. */
  const identifiers = new WeakMap();
  function identifiersIn(scope) {
    if (!identifiers.has(scope)) {
      const byName = new Map();
      walk(scope, (node, ancestors) => {
        if (node.type !== 'Identifier') return true;
        if (!byName.has(node.name)) byName.set(node.name, []);
        byName.get(node.name).push({ node, ancestors: [...ancestors] });
        return true;
      });
      identifiers.set(scope, byName);
    }
    return identifiers.get(scope);
  }

  /** The value a function returns, with its parameters bound through st.env. */
  function returned(fn, chain, mod, st) {
    const inner = [...chain, fn];
    if (fn.body.type !== 'BlockStatement') return evaluate(fn.body, inner, mod, st);
    const values = [];
    walk(fn.body, (node, ancestors) => {
      if (isFunction(node)) return false;
      if (node.type === 'ReturnStatement' && node.argument) values.push(evaluate(node.argument, [...inner, ...ancestors, node], mod, st));
      return true;
    });
    return union(...values);
  }

  function parameter(found, name, mod, st) {
    const { fn, index, keys, chain } = found;
    const given = boundTo(st, fn);
    if (given) return follow(given[index] ?? SAFE, keys);
    const parent = chain[chain.length - 1];
    if (parent && isCallNode(parent) && parent.arguments.includes(fn)) {
      const callee = unwrap(parent.callee);
      const method = isMember(callee) ? propOf(callee) : null;
      if (/^(?:map|forEach|filter|flatMap|find|some|every|reduce|findIndex|sort)$/.test(method ?? '')) {
        const list = evaluate(callee.object, chain.slice(0, -1), mod, st);
        if (method === 'reduce') return index === 1 ? follow(access(list, '*'), keys) : union(...parent.arguments.slice(1).map((a) => evaluate(a, chain.slice(0, -1), mod, st)), list);
        return index === 0 ? follow(access(list, '*'), keys) : SAFE;
      }
      if (method === 'then' || method === 'subscribe') return follow(evaluate(callee.object, chain.slice(0, -1), mod, st), keys);
      if (parent.arguments[1] === fn && listensForMessages(parent)) return message(fn, keys);
    }
    if (parent?.type === 'AssignmentExpression' && MESSAGE_PROPERTY.test(dottedName(parent.left) ?? '')) return message(fn, keys);

    // request input
    const first = keys[0] ?? name;
    if (first === 'searchParams') return follow({ bag: 'the address bar' }, keys.slice(1));
    if (first === 'params' && keys.length) return follow({ url: { from: 'the address of the page', ctrl: true, segment: true } }, keys.slice(1));
    if (index === 0 && /^(?:req|request)$/.test(name)) return { request: true };

    const fnName = fn.id?.name ?? (parent?.type === 'VariableDeclarator' ? parent.id.name : null) ?? (parent?.type === 'CallExpression' ? chain[chain.length - 2]?.id?.name : null);
    // function onMessage(event) {} ... window.addEventListener('message', onMessage)
    if (index === 0 && fnName && handlesMessages(mod, fn, fnName)) return message(fn, keys);
    const exportedDefault = parent?.type === 'ExportDefaultDeclaration';
    if (index === 0 && (exportedDefault || (fnName && /^[A-Z]/.test(fnName)))) {
      const bag = { props: { component: exportedDefault ? 'default' : fnName, exportedDefault, chain, mod } };
      return keys.length ? follow(bag, keys) : bag;
    }

    // a plain function of this file: what this file passes to it
    const sites = fnName ? writesOf(mod).calls.get(fnName) ?? [] : [];
    const mark = `${mod.file}:${fn.start}:${name}`;
    if (sites.length && !tracing(st, mark)) {
      st.seen.add(mark);
      const passed = union(...sites.map((s) => follow(evaluate(s.node.arguments[index], s.chain, mod, st), keys)));
      st.seen.delete(mark);
      // a message handed on by the handler to a function that checks the sender itself
      if (passed.msgEvent && senderCheck(fn) !== null) return message(fn, keys);
      const exported = chain.some((n) => n.type === 'ExportNamedDeclaration') || parent?.type === 'ExportNamedDeclaration';
      return exported ? union(passed, unknownValue(`the value passed in as "${name}"`)) : passed;
    }
    return unknownValue(`the value passed in as "${name}"`);
  }

  // ------------------------------------------------------------ messages from other windows

  const listensForMessages = (node) => {
    const callee = unwrap(node.callee);
    if (node.arguments[0]?.value !== 'message') return false;
    if (callee.type === 'Identifier') return callee.name === 'addEventListener';
    return isMember(callee) && propOf(callee) === 'addEventListener' && /^(?:window|self|globalThis|document)?$/.test(dottedName(callee.object) ?? '?');
  };

  /** True when this named function is registered as a listener for window messages somewhere in its file. */
  function handlesMessages(mod, fn, name) {
    return (listenersOf(mod).get(name) ?? []).some(({ made }) => {
      const init = made?.kind === 'var' ? unwrap(made.decl.init) : null;
      return made?.node === fn || init === fn || !!init?.arguments?.includes(fn);
    });
  }

  /** Name handed to a message listener in one module -> the declarations those names refer to. */
  const listeners = new WeakMap();
  function listenersOf(mod) {
    if (!listeners.has(mod.program)) {
      const byName = new Map();
      walk(mod.program, (node, ancestors) => {
        let given = null;
        if (isCallNode(node) && listensForMessages(node)) given = node.arguments[1];
        else if (node.type === 'AssignmentExpression' && MESSAGE_PROPERTY.test(dottedName(node.left) ?? '')) given = node.right;
        if (given?.type === 'Identifier') {
          if (!byName.has(given.name)) byName.set(given.name, []);
          byName.get(given.name).push({ made: lookup(given.name, [...ancestors, node]) });
        }
        return true;
      });
      listeners.set(mod.program, byName);
    }
    return listeners.get(mod.program);
  }

  /** The value of a message handler's parameter, judged by how the handler checks who sent the message. */
  function message(fn, keys) {
    const check = senderCheck(fn);
    if (check === 'origin') return SAFE;
    if (check === 'other') return follow(unknownValue('a message from another window, after a check of the sender that VSG cannot confirm', { msgEvent: true }), keys);
    return follow({ msgEvent: true }, keys);
  }

  /**
   * How a handler checks the sender before it does anything with the message: 'origin' (event.origin compared with a fixed value),
   * 'other' (event.source, or a looser test of either) or null. A check of event.data says nothing about the sender.
   */
  function senderCheck(fn) {
    const param = fn.params[0];
    const sender = new Map(); // local name -> 'origin' | 'source'
    let event = null;
    const destructured = (pattern) => {
      for (const p of pattern.properties) {
        const key = p.type === 'ObjectProperty' ? keyName(p.key) : null;
        if ((key === 'origin' || key === 'source') && p.value.type === 'Identifier') sender.set(p.value.name, key);
      }
    };
    if (param?.type === 'Identifier') event = param.name;
    else if (param?.type === 'ObjectPattern') destructured(param);
    if (fn.body.type !== 'BlockStatement') return null;

    const which = (node) => {
      const n = unwrap(node);
      if (n?.type === 'Identifier') return sender.get(n.name) ?? null;
      if (!isMember(n) || unwrap(n.object)?.name !== event || !event) return null;
      return /^(?:origin|source)$/.test(propOf(n) ?? '') ? propOf(n) : null;
    };
    // a value the message itself cannot choose
    const fixed = (node) => {
      const n = unwrap(node);
      if (!n || (n.type === 'StringLiteral' && /^(?:\*|null)?$/.test(n.value)) || n.type === 'NullLiteral') return false;
      let own = false;
      walk(n, (x) => { if (x.type === 'Identifier' && (x.name === event || x.name === 'undefined' || sender.has(x.name))) own = true; return !own; });
      return !own;
    };
    const strongest = (a, b) => (a === 'origin' || b === 'origin' ? 'origin' : a ?? b);
    const weakest = (a, b) => (!a || !b ? null : a === 'other' || b === 'other' ? 'other' : 'origin');
    /** What is known about the sender once `test` came out as `truth`. */
    const proves = (test, truth, depth = 0) => {
      const n = unwrap(test);
      if (!n || depth > 6) return null;
      if (n.type === 'UnaryExpression' && n.operator === '!') return proves(n.argument, !truth, depth + 1);
      if (n.type === 'LogicalExpression' && n.operator !== '??') {
        const a = proves(n.left, truth, depth + 1);
        const b = proves(n.right, truth, depth + 1);
        return (n.operator === '&&') === truth ? strongest(a, b) : weakest(a, b);
      }
      if (n.type === 'BinaryExpression' && /^[!=]==?$/.test(n.operator)) {
        if (n.operator.startsWith('!') === truth) return null;
        for (const [side, against] of [[n.left, n.right], [n.right, n.left]]) {
          const kind = which(side);
          if (kind && fixed(against)) return kind === 'origin' ? 'origin' : 'other';
        }
        return null;
      }
      if (isCallNode(n) && truth) {
        const callee = unwrap(n.callee);
        const method = isMember(callee) ? propOf(callee) : null;
        // ALLOWED.includes(event.origin); any other test that is handed the sender is one VSG cannot read
        if (/^(?:includes|has)$/.test(method ?? '') && which(n.arguments[0]) === 'origin' && fixed(callee.object)) return 'origin';
        if (n.arguments.some(which) || (isMember(callee) && which(callee.object))) return 'other';
      }
      return null;
    };
    const bail = (s) => !!s && (s.type === 'ReturnStatement' || s.type === 'ThrowStatement' || (s.type === 'BlockStatement' && s.body.length > 0 && bail(s.body[s.body.length - 1])));
    /** Walks the statements that run first; null as soon as one could use the message before the sender is known. */
    const read = (statements, at) => {
      const s = statements[at];
      if (!s) return 'covered';
      if (s.type === 'VariableDeclaration') {
        for (const d of s.declarations) if (d.id.type === 'ObjectPattern' && unwrap(d.init)?.name === event) destructured(d.id);
        return read(statements, at + 1);
      }
      // writing the message to the log does not use it
      if (s.type === 'ExpressionStatement' && /^console\.\w+$/.test(dottedName(s.expression.callee) ?? '')) return read(statements, at + 1);
      // try { check; use } catch: the same rules inside, when nothing follows the block
      if (s.type === 'TryStatement') return at === statements.length - 1 ? read(s.block.body, 0) : null;
      if (s.type !== 'IfStatement') return null;
      if (bail(s.consequent)) {
        const known = proves(s.test, false);
        if (known) return known;
        return s.alternate ? null : read(statements, at + 1);
      }
      const known = proves(s.test, true);
      if (!known || s.alternate) return null;
      const rest = read(statements, at + 1);
      return rest === 'covered' ? known : weakest(known, rest);
    };
    const got = read(fn.body.body, 0);
    return got === 'covered' ? null : got;
  }

  // ------------------------------------------------------------ properties passed into a component (one level)

  function propValue(prop, chain, mod, st, component = null) {
    const unsure = unknownValue(`the property "${prop}" handed to this component`);
    if (!st.parents) return unsure;
    // a shared component (structured data for search engines, say) is as safe as what its callers hand it, when all of them are seen
    if (allCallersClean(mod, component, prop)) return SAFE;
    if (!aiProject) return unsure;
    const passed = passedProps(mod, component, prop);
    return passed.model ? union(unsure, { model: passed.model }) : unsure;
  }

  /** True when every place that renders the component is in view and hands this property nothing from outside. */
  function allCallersClean(mod, component, prop) {
    const passed = passedProps(mod, component, prop);
    if (!renderSites.get(`${mod.file}\u0000${component?.component ?? ''}\u0000${prop}`) || Object.keys(passed).length) return false;
    // passed on under another name, or passed on twice, there may be callers that were not counted
    return handsOn(mod.file).every(({ file, plain }) => plain && !handsOn(file).length);
  }

  const hintFor = (file) => {
    const base = path.posix.basename(file).replace(/\.[^.]+$/, '');
    return base === 'index' ? path.posix.basename(path.posix.dirname(file)) : base;
  };

  /** The files that export something of `target` again (an index of components): [{ file, plain: every name stays what it was }]. */
  function handsOn(target) {
    const out = [];
    for (const file of importers().get(hintFor(target)) ?? []) {
      const other = moduleFor(file);
      const passed = (other?.program.body ?? []).filter((n) => /^Export(?:All|Named)Declaration$/.test(n.type) && n.source && sameFile(file, n.source.value, target));
      // export { Card } from './Card' and export * from './Card' keep the names; a renamed or default export does not
      if (passed.length) out.push({ file, plain: passed.every((n) => (n.specifiers ?? []).every((x) => x.type === 'ExportSpecifier' && x.local.name === x.exported.name && x.local.name !== 'default')) });
    }
    return out;
  }

  /** What the files that render this component put into one of its properties. */
  function passedProps(mod, component, prop) {
    const cacheKey = `${mod.file}\u0000${component?.component ?? ''}\u0000${prop}`;
    if (renderCache.has(cacheKey)) {
      if (rendering.has(cacheKey) && frame) frame.partial = true;
      return renderCache.get(cacheKey);
    }
    renderCache.set(cacheKey, SAFE);
    rendering.add(cacheKey);
    const names = component && !component.exportedDefault ? component.component : null;
    const values = [];
    // the component's own file and every index that passes it on
    const targets = [mod.file, ...handsOn(mod.file).map((h) => h.file)];
    for (const file of new Set([mod.file, ...targets.flatMap((t) => [...(importers().get(hintFor(t)) ?? [])])])) {
      const parent = moduleFor(file);
      if (!parent) continue;
      const locals = new Set();
      if (file === mod.file && names) locals.add(names);
      for (const [local, { source, imported }] of parent.imports) {
        if (!targets.some((t) => sameFile(file, source, t))) continue;
        if (imported === 'default' || imported === names || !names) locals.add(local);
      }
      if (!locals.size) continue;
      if (parent.markup !== undefined) values.push(...templateProps(parent, locals, prop));
      walk(parent.program, (node, ancestors) => {
        if (node.type !== 'JSXOpeningElement' || !locals.has(node.name.name)) return true;
        const inner = state({ parents: false });
        for (const attribute of node.attributes) {
          if (attribute.type === 'JSXSpreadAttribute') values.push(access(evaluate(attribute.argument, [...ancestors], parent, inner), prop));
          else if (attribute.name.name === prop && attribute.value?.type === 'JSXExpressionContainer') values.push(evaluate(attribute.value.expression, [...ancestors], parent, inner));
        }
        if (prop === 'children') {
          const element = ancestors[ancestors.length - 1];
          for (const child of element?.children ?? []) if (child.type === 'JSXExpressionContainer') values.push(evaluate(child.expression, [...ancestors], parent, inner));
        }
        return true;
      });
    }
    const out = union(...values);
    renderSites.set(cacheKey, values.length);
    renderCache.set(cacheKey, out);
    rendering.delete(cacheKey);
    return out;
  }

  /** Last part of an imported path -> the files that import something by that name. Built once, from text alone. */
  let importIndex = null;
  function importers() {
    if (importIndex) return importIndex;
    importIndex = new Map();
    for (const file of [...files].sort()) {
      if (!judged(file)) continue;
      for (const [, source] of (project.text(file) ?? '').matchAll(/(?:\bfrom|\bimport)\s*\(?\s*['"]([^'"\n]+)['"]/g)) {
        const parts = source.split('/').filter((p) => p !== '.' && p !== 'index');
        const last = (parts[parts.length - 1] ?? '').replace(/\.(?:[cm]?[jt]sx?|vue|svelte|astro)$/i, '');
        if (!importIndex.has(last)) importIndex.set(last, new Set());
        importIndex.get(last).add(file);
      }
    }
    return importIndex;
  }

  function sameFile(from, source, target) {
    if (/\.(?:vue|svelte|astro)$/i.test(target)) {
      if (source.startsWith('.')) return path.posix.join(path.posix.dirname(from), source) === target;
      const rest = source.replace(/^(?:@|~|\$lib)\//, source.startsWith('$lib') ? 'lib/' : '');
      return rest !== source && (target === rest || target.endsWith(`/${rest}`));
    }
    return project.resolve(from, source).file === target;
  }

  function templateProps(parent, locals, prop) {
    const out = [];
    for (const local of locals) {
      const kebab = local.replace(/([a-z0-9])([A-Z])/g, '$1-$2').toLowerCase();
      const tags = new RegExp(`<(?:${local}|${kebab})(?![\\w-])[^>]*>`, 'g');
      for (const [tag] of parent.markup.matchAll(tags)) {
        const hit = new RegExp(`(?:\\s:|\\sv-bind:)${prop}\\s*=\\s*"([^"]*)"`).exec(tag) ?? new RegExp(`\\s${prop}\\s*=\\s*\\{([^}]*)\\}`).exec(tag) ?? (tag.includes(`{${prop}}`) ? [null, prop] : null);
        const expr = hit && parseExpression(hit[1]);
        if (expr) out.push(evaluate(expr, [parent.program], parent, state({ parents: false, locals: parent.loops(state()) })));
      }
    }
    return out;
  }

  // ------------------------------------------------------------ member access

  function access(v, key) {
    if (!v || v === SAFE) return SAFE;
    if (v.keys && key !== '*') return v.keys[key] ?? v.rest;
    if (v.props) return propValue(key, v.props.chain, v.props.mod, state(), v.props);
    if (v.hook) return HOOK_KEYS.has(key) ? { model: 'an AI chat or completion hook' } : unknownValue('a value from an AI hook');
    if (v.msgEvent) return key === 'data' ? { url: { from: 'a message sent by another window', ctrl: true } } : unknownValue('a browser message');
    if (v.router) return key === 'query' ? { url: { from: 'the address bar', ctrl: true } } : SAFE;
    // React Router's useLocation(): state is set by the app's own code and is not read
    if (v.place) {
      if (key === 'search' || key === 'hash') return { url: { from: 'the address bar', ctrl: false } };
      if (key === 'pathname') return { path: true };
      return key === 'key' ? SAFE : unknownValue(`the router's location.${key}`);
    }
    if (v.request) return /^(?:query|body|params|nextUrl|url|searchParams)$/.test(key) ? { url: { from: 'the incoming request', ctrl: true, segment: key === 'params' } } : unknownValue('the incoming request');
    if (v.bag) return { url: { from: v.bag, ctrl: true } };
    if (v.cms) return SAFE;
    // remember which route parameter this is: params.slug
    if (v.url?.segment && !v.url.names?.length && key !== '*') return { ...v, url: { ...v.url, names: [key] } };
    const out = {};
    if (PLAIN_FIELD.test(key)) return SAFE;
    if (v.repl && (key === '*' || key === 'value')) out.repl = v.repl;
    for (const mark of TAINT) if (v[mark]) out[mark] = v[mark];
    if (v.db && out.stored) out.db = v.db;
    if (v.clean && (key === '*' || /^\d+$/.test(key))) out.clean = v.clean;
    if (v.unknown) out.unknown = v.unknown;
    if (v.record) {
      if (TYPED_FIELD.test(key)) {
        out.stored = `the "${key}" field of ${v.record === 'db' ? 'a database record' : 'data fetched from an API'}`;
        if (v.record === 'db') out.db = [key];
      }
      else out.record = v.record === 'text' ? 'api' : v.record;
    }
    return out;
  }

  function member(node, chain, mod, st) {
    const dotted = dottedName(node);
    const location = /^(?:(?:window|document|globalThis|self)\.)?location\.(search|hash|href)$|^document\.(URL|documentURI|referrer)$|^(?:window|globalThis|self)\.(name)$/.exec(dotted ?? '');
    if (location) {
      const raw = location[2] ?? location[3];
      return { url: { from: raw === 'referrer' ? 'the referring page' : raw === 'name' ? 'the window name' : 'the address bar', ctrl: raw === 'referrer' || raw === 'name' } };
    }
    if (/^(?:(?:window|document|globalThis|self)\.)?location\.pathname$|^Astro\.url\.pathname$/.test(dotted ?? '')) return { path: true };
    // Vue router: this.$route.query.x and $route.params.x
    if (/^(?:this\.)?\$route\.(?:query|params)$/.test(dotted ?? '')) return { url: { from: 'the address bar', ctrl: true, segment: dotted.endsWith('params') } };
    if (/^(?:(?:window|document)\.)?location\.\w+$|^process\.env\.|^import\.meta\./.test(dotted ?? '')) return SAFE;
    // a path arrives percent-encoded, so it cannot hold "<" or a quote
    if (/^Astro\.(?:site\b|url\.(?:pathname|origin|href|host)$)/.test(dotted ?? '')) return SAFE;
    if (node.object.type === 'MetaProperty' || dotted?.startsWith('import.meta')) return SAFE;
    if (dotted && guarded(dotted, chain, mod, !st.url)) return SAFE;
    const key = node.computed && node.property.type !== 'StringLiteral' ? '*' : propOf(node);
    if (key === null) return evaluate(node.object, chain, mod, st);
    const object = unwrap(node.object);
    if (/^Astro\.(?:url\.searchParams|request)$/.test(dotted ?? '')) return { bag: 'the address bar' };
    if (dotted === 'Astro.params' || dotted === '$page.params') return { url: { from: 'the address of the page', ctrl: true, segment: true } };
    if (dotted === 'Astro.props') return { props: { component: 'default', exportedDefault: true, chain, mod } };
    if (key === 'searchParams') {
      const owner = unwrap(object);
      if (owner?.type === 'NewExpression' && owner.arguments[0]?.type === 'StringLiteral') return SAFE;
      return { bag: 'the address bar' };
    }
    // Angular and SvelteKit route objects
    if (/^(?:queryParams|queryParamMap|paramMap)$/.test(key)) return { bag: 'the address bar' };
    if (key === 'fragment' && /(?:snapshot|route)\.fragment$/.test(dotted ?? '')) return { url: { from: 'the address bar', ctrl: true } };
    if (key === 'params' && /(?:^|\.)(?:\w*[Rr]oute|snapshot)\.params$/.test(dotted ?? '')) return { bag: 'the address of the page' };
    if (object.type === 'ThisExpression') {
      const found = (writesOf(mod).writes.get(`this.${key}`) ?? []);
      const mark = `${mod.file}:this.${key}`;
      if (!found.length || tracing(st, mark)) return mod.thisValue?.(key, st) ?? unknownValue(`"this.${key}"`);
      st.seen.add(mark);
      const value = union(...found.map((w) => evaluate(w.expr, w.chain, mod, st)));
      st.seen.delete(mark);
      return value;
    }
    if (object.type === 'Identifier') {
      const found = lookup(object.name, chain);
      if (found?.kind === 'var') {
        const init = unwrap(found.decl.init);
        // const box = ref(''); box.value = text
        if (/^(?:value|current)$/.test(key) && isCallNode(init) && REF_CALLS.test(dottedName(init.callee) ?? '')) return evaluate(node.object, chain, mod, st);
        // const copy = document.createElement('div'); copy.textContent = x; copy.innerHTML is the escaped form of x
        if (key === 'innerHTML' && isCallNode(init) && /createElement$/.test(dottedName(init.callee) ?? '')) {
          const plain = (memberWritesOf(mod).get(object.name) ?? []).filter((w) => /^(?:textContent|innerText)$/.test(propOf(w.node.left) ?? ''));
          if (plain.length) {
            const text = union(...plain.map((w) => trace(w.node.right, w.chain, mod, st)));
            return text === SAFE ? SAFE : { ...text, repl: { lt: true, gt: true, amp: true } };
          }
        }
        if (init?.type === 'ObjectExpression' && !node.computed) {
          const property = init.properties.find((p) => p.type === 'ObjectProperty' && keyName(p.key) === key);
          if (property) return evaluate(property.value, found.chain, mod, st);
        }
      }
    }
    // markup that is already on the page (saved and put back, or copied from a <template>) adds nothing new
    if (/^(?:innerHTML|outerHTML)$/.test(key)) return SAFE;
    const base = evaluate(node.object, chain, mod, st);
    const value = access(base, key);
    // the shapes a model provider answers with
    if (aiProject && base !== SAFE && !base.record && !base.stored && !value.model && /(?:\.output_text|\.choices\.[^.]+\.(?:message|delta)\.content|\.content\.[^.]+\.text|^response\.text|\.delta\.(?:text|content))$/.test(shape(node))) {
      return union(value, { model: 'the reply of an AI model' });
    }
    return value;
  }

  /** "name.property = value" writes of one module, by name. */
  const memberWrites = new WeakMap();
  function memberWritesOf(mod) {
    if (!memberWrites.has(mod.program)) {
      const byName = new Map();
      walk(mod.program, (node, ancestors) => {
        if (node.type !== 'AssignmentExpression' || !isMember(node.left) || node.left.object.type !== 'Identifier') return true;
        if (!byName.has(node.left.object.name)) byName.set(node.left.object.name, []);
        byName.get(node.left.object.name).push({ node, chain: [...ancestors, node] });
        return true;
      });
      memberWrites.set(mod.program, byName);
    }
    return memberWrites.get(mod.program);
  }

  const shape = (node) => {
    const n = unwrap(node);
    if (n?.type === 'Identifier') return n.name;
    if (isMember(n)) return `${shape(n.object)}.${n.computed && n.property.type !== 'StringLiteral' ? '*' : n.computed ? n.property.value : n.property.name}`;
    return '*';
  };

  // ------------------------------------------------------------ calls

  /** The package a callee ultimately comes from: an import, or the thing that built the object it is called on. */
  function origin(node, chain, mod, seen = new Set()) {
    const root = rootOf(node);
    if (root?.type !== 'Identifier' || seen.has(root.name)) return null;
    seen.add(root.name);
    const found = lookup(root.name, chain);
    if (found?.kind === 'var' && found.decl.init) return origin(found.decl.init, found.chain, mod, seen);
    if (found) return null;
    const imported = mod.imports.get(root.name);
    if (!imported) return null;
    const hit = project.imported(mod.file, imported.source, imported.imported);
    if (hit.type === 'package') return { pkg: hit.source, name: imported.imported };
    if (hit.type === 'binding' && hit.binding.node && !isFunction(hit.binding.node)) return origin(hit.binding.node, [hit.module.program], hit.module, seen);
    return null;
  }

  /** The project function a call refers to, or null. */
  function projectFunction(callee, chain, mod) {
    const wrapped = (node) => {
      let n = unwrap(node);
      // memo, cache and similar wrappers around a function
      // a store or a factory that is handed a function is not that function
      if (isCallNode(n) && isFunction(n.arguments?.[0]) && FUNCTION_WRAPPERS.test(dottedName(n.callee) ?? '')) n = n.arguments[0];
      return isFunction(n) ? n : null;
    };
    if (callee.type === 'Identifier') {
      const found = lookup(callee.name, chain);
      if (found?.kind === 'fn' && isFunction(found.node)) return { fn: found.node, chain: found.chain, mod, name: callee.name };
      if (found?.kind === 'var') {
        const fn = wrapped(found.decl.init);
        return fn ? { fn, chain: found.chain, mod, name: callee.name } : null;
      }
      if (found) return null;
    }
    const root = callee.type === 'Identifier' ? callee : unwrap(callee.object);
    if (root?.type !== 'Identifier' || lookup(root.name, chain)) return null;
    const imported = mod.imports.get(root.name);
    if (!imported) return null;
    let hit = project.imported(mod.file, imported.source, imported.imported);
    if (callee !== root) {
      if (hit.type !== 'namespace') return null;
      hit = project.exported(hit.module.file, propOf(callee));
    }
    if (hit.type === 'unreadable') { failed.add(hit.file); return null; }
    const fn = hit.type === 'binding' ? wrapped(hit.binding.node) : null;
    return fn ? { fn, chain: [hit.module.program], mod: hit.module, name: root.name } : null;
  }

  function call(node, chain, mod, st) {
    const callee = unwrap(node.callee);
    const args = node.arguments.map((a) => (a.type === 'SpreadElement' ? a.argument : a));
    const value = (n) => evaluate(n, chain, mod, st);
    const all = () => args.map(value);
    if (callee.type === 'Import') return SAFE;
    const method = isMember(callee) ? propOf(callee) : null;
    const name = method ?? (callee.type === 'Identifier' ? callee.name : null);
    const dotted = dottedName(callee) ?? '';
    const local = projectFunction(callee, chain, mod);
    const from = local ? null : origin(callee, chain, mod);
    const pkg = from?.pkg ?? '';
    const rootName = rootOf(callee)?.name ?? '';
    const declared = !!(rootName && (lookup(rootName, chain) || mod.imports.has(rootName)));

    if (node.type === 'NewExpression' && (dotted === 'URLSearchParams' || dotted === 'URL')) {
      const given = union(...all());
      const address = given.url ?? (given.bag ? { from: given.bag, ctrl: true } : null);
      if (dotted === 'URLSearchParams' && address) return { bag: address.from };
      return given;
    }
    if (node.type === 'NewExpression' && /^(?:Map|Set)$/.test(dotted)) return union(...all());
    if (!local && /^(?:gray-matter|front-matter)$/.test(pkg)) return union(...all());
    // JSON.stringify leaves "<" alone, so the text can still end a script block or start a tag
    if (dotted === 'JSON.stringify') {
      const data = args.length ? value(args[0]) : SAFE;
      if (data === SAFE) return SAFE;
      const { keys, rest, repl, ...marks } = data;
      return { ...marks, json: true };
    }
    if (!local && /^(?:serialize-javascript|devalue|superjson)$/.test(pkg)) return args.length ? { ...value(args[0]), json: true } : SAFE;

    // cleaning. A sanitizer or escaper is accepted only by its exact name; anything done to its result afterwards undoes it.
    const urlSanitizer = pkg === URL_SANITIZER || (!declared && name === 'sanitizeUrl');
    if (urlSanitizer) return st.url ? SAFE : union(...all());
    if (!local) {
      const wanted = method ?? from?.name ?? '';
      // none of these check where a link goes
      const clean = () => (st.url ? union(...all()) : args.length ? cleaned(value(args[0])) : SAFE);
      if (isSanitizer(callee, chain, mod, pkg, from?.name)) return clean();
      const direct = !method || unwrap(callee.object).type === 'Identifier';
      const lodash = /^(?:lodash|lodash-es|validator)(?:\/|$)|^lodash\.escape$/.test(pkg);
      if (direct && ESCAPERS.test(pkg) && /^(?:escape|encode|escapeUTF8|escapeText|escapeHTML|encodeHTML|escapeAttribute|default)$/.test(wanted)) return clean();
      if (direct && lodash && (wanted === 'escape' || /^lodash(?:-es)?\/escape$|^lodash\.escape$|^validator\/(?:lib|es\/lib)\/escape$/.test(pkg))) return clean();
      // the opposite of escaping: the text comes back as markup
      if ((ESCAPERS.test(pkg) || lodash) && UNESCAPE.test(wanted)) return uncleaned(union(...all()));
      // a sanitizer loaded by a script tag, which VSG cannot see the source of
      if (!pkg && /^(?:window\.)?DOMPurify\.sanitize$/.test(dotted)) return clean();
      // translated strings the project wrote
      if (/^(?:t|\$t|i18n\.t|i18next\.t|intl\.formatMessage|formatMessage|\$_)$/.test(dotted) || (/^(?:raw|markup)$/.test(name ?? '') && rootName === 't')) {
        const given = union(...all());
        return given === SAFE ? SAFE : unknownValue('a translation with a value put into it', given);
      }
      if ((HIGHLIGHTERS.test(pkg) && /^(?:codeToHtml|codeToHast|highlight|highlightAuto|renderToString|default)$/.test(method ?? from?.name ?? '')) || /^(?:codeToHtml|hljs\.highlight|hljs\.highlightAuto|Prism\.highlight)$/.test(dotted) || name === 'codeToHtml') return SAFE;
      if (/^(?:renderToString|renderToStaticMarkup)$/.test(name ?? '') && /^react-dom/.test(pkg)) return SAFE;
      if (/^(?:readFileSync|readFile|readdirSync|readdir)$/.test(name ?? '')) return SAFE;
      if (/^(?:date-fns|dayjs|moment|luxon)/.test(pkg)) return SAFE;
      if (CMS.test(pkg) && !CHANGES_TEXT.has(method) && !/^(?:join|concat|map|then)$/.test(method ?? '')) return SAFE;
    }
    if (SAFE_GLOBALS.test(dotted) || /^(?:Math|Intl|crypto|performance)\./.test(dotted) || /^Date\b/.test(dotted)) return SAFE;
    if (dotted === 'encodeURIComponent' || dotted === 'encodeURI') {
      if (st.url) return dotted === 'encodeURI' ? union(...all()) : SAFE;
      const held = uncleaned(union(...all()));
      return held === SAFE || held.path && Object.keys(held).length === 1 ? SAFE : { ...held, repl: { lt: true, uri: true } };
    }
    if (dotted === 'decodeURIComponent' || dotted === 'decodeURI') {
      const { repl, ...held } = uncleaned(union(...all()));
      if (!held.path) return held;
      const { path: encoded, ...rest } = held;
      return union(rest, { url: { from: 'the address bar', ctrl: false } });
    }
    if (PASS_GLOBALS.test(dotted)) return union(...all());

    // AI
    if (!local && MODEL_HOOKS.test(name ?? '') && !method) return { hook: true };
    if (node.type === 'NewExpression' && name === 'Chat' && /^@ai-sdk\//.test(pkg)) return { hook: true };
    if (aiProject && !local) {
      const reply = { model: 'the reply of an AI model' };
      if (GENERATORS.has(name) && (!pkg || AI_PACKAGE.test(pkg))) return reply;
      if (/^(?:invoke|stream|batch|call|run|predict)$/.test(name ?? '') && /^(?:@langchain\/|langchain)/.test(pkg)) return reply;
      if (/^(?:chat|generate)$/.test(name ?? '') && /^(?:ollama|@tanstack\/ai)$/.test(pkg)) return reply;
      if (/^(?:chatCompletion|chatCompletionStream|textGeneration|textGenerationStream|getChatCompletions|streamChatCompletions)$/.test(name ?? '') && /^(?:@huggingface\/|@azure\/openai)/.test(pkg)) return reply;
      if (name === 'send' && args[0]?.type === 'NewExpression' && /^(?:Converse|ConverseStream|InvokeModel|InvokeModelWithResponseStream|InvokeAgent|RetrieveAndGenerate)Command$/.test(dottedName(args[0].callee) ?? '')) return reply;
      if (/(?:completions|responses)\.(?:create|parse|stream)$|\.generateContent(?:Stream)?$|\.chat\.(?:complete|stream)$/.test(dotted)
        || (/messages\.(?:create|stream)$/.test(dotted) && (/^@anthropic-ai\//.test(pkg) || /anthropic|claude/i.test(dotted)))) return { model: 'the reply of an AI model' };
    }

    // supabase.functions.invoke('chat'): the app's own server function, called by name
    if (aiProject && !local && /\.functions\.invoke$/.test(dotted) && args[0]?.type === 'StringLiteral' && isModelPath(args[0].value)) return { model: "your app's own AI function" };

    // fetching
    if (!local && (/^(?:fetch|window\.fetch|\$fetch|ofetch|useFetch|useSWR|useSWRImmutable)$/.test(dotted) || (method && /^(?:get|post|put|patch|request)$/.test(method) && HTTP_ROOT.test(rootName) && args.length))) {
      return fetched(args[0], chain, mod, st);
    }
    if (!local && /^(?:useQuery|useSuspenseQuery)$/.test(dotted)) {
      const options = args[0]?.type === 'ObjectExpression' ? args[0].properties.find((p) => keyName(p.key) === 'queryFn')?.value : args[1];
      const got = isFunction(options) ? returned(options, chain, mod, st) : options ? value(options) : SAFE;
      return got === SAFE || /convex/.test(pkg) ? { record: 'api' } : got;
    }

    // framework helpers
    if (dotted === 'usePathname') return { path: true };
    if (dotted === 'useLocation' && !local && !aliasOfProject(mod, 'useLocation')) return { place: true };
    if (dotted === 'useLoaderData' && !local) return loaderData(mod, st);
    if (/^(?:useSearchParams)$/.test(dotted)) return { bag: 'the address bar' };
    if (dotted === 'useParams') return { url: { from: 'the address of the page', ctrl: true, segment: true } };
    if (/^(?:useRouter|useRoute)$/.test(dotted) && !local) return { router: true };
    if (WRAPPER_HOOKS.test(dotted)) return isFunction(args[0]) ? returned(args[0], chain, mod, st) : args[0] ? value(args[0]) : SAFE;
    if (REF_CALLS.test(dotted) && !local) return args[0] ? value(args[0]) : SAFE;

    // methods on a value
    if (method && !local) {
      const object = () => value(callee.object);
      if (method === 'get' || method === 'getAll') {
        const o = object();
        if (o.bag || o.url) return { url: { from: o.bag ?? o.url.from, ctrl: true } };
        if (o === SAFE) return SAFE;
      }
      if (method === 'json' || method === 'text') {
        const o = object();
        if (o.model) return o;
        if (o.response) return o.response.model ? { model: o.response.model } : o.response.file ? SAFE : { record: method === 'text' ? 'text' : 'api' };
        if (o.request) return { url: { from: 'the incoming request', ctrl: true } };
      }
      if (method === 'decode' && args[0]) return value(args[0]);
    }

    // a database call
    if (!local && method && (DB_PACKAGE.test(pkg) || DB_ROOT.test(rootName) || (/^[A-Z]/.test(rootName) && /^find/.test(method)))
      && (DB_METHOD.test(method) || /\.from\(\)\.|\.select\(\)\./.test(dotted)) && !isFunction(args[0])) return { record: 'db' };
    if (!local && !method && /^(?:getDoc|getDocs)$/.test(name ?? '') && /^firebase/.test(pkg)) return { record: 'db' };

    const converted = local ? null : markdown(node, chain, mod, st, { callee, method, pkg, dotted, args, value });
    if (converted) return converted;

    if (method && !local) {
      const object = () => value(callee.object);
      if (NEVER_TEXT.has(method)) return SAFE;
      if (CHANGES_TEXT.has(method) && value(callee.object).clean) {
        const held = object();
        // turning line breaks into <br> is the one change that leaves cleaned text clean
        const breaks = /^replace/.test(method) && /^(?:\\r\?)?\\n$/.test(args[0]?.pattern ?? '') && /^<br ?\/?>$/.test(args[1]?.value ?? '');
        if (breaks) return held;
        const { clean, ...rest } = held;
        const added = /^replace/.test(method) && args[1] && !isFunction(args[1]) ? value(args[1]) : SAFE;
        return union(rest, added, unknownValue('cleaned HTML that is changed again afterwards', clean));
      }
      if (method === 'replace' || method === 'replaceAll') {
        const chars = replacedBy(args[0], args[1]);
        const held = object();
        const out = union(held, args[1] && !isFunction(args[1]) ? value(args[1]) : SAFE);
        if (out === SAFE || !chars.length) return cut(out);
        const repl = { ...out.repl };
        for (const c of chars) repl[c] = true;
        if (out.json && chars.includes('lt')) repl.json = true;
        return { ...cut(out), repl };
      }
      if (method === 'map' || method === 'flatMap') {
        const fn = args[0];
        if (isFunction(fn)) return returned(fn, [...chain, node], mod, st);
        const named = fn && (fn.type === 'Identifier' || isMember(fn)) ? projectFunction(fn, chain, mod) : null;
        if (!named || tracing(st, named.fn) || st.hops >= 4) return object();
        const env = new Map(st.env).set(named.fn, [access(object(), '*')]);
        return returned(named.fn, named.chain, named.mod, { ...st, env, hops: st.hops + 1, seen: new Set(st.seen).add(named.fn) });
      }
      if (method === 'join' && unwrap(callee.object)?.type === 'ArrayExpression' && args[0]?.value === '') {
        return assemble(unwrap(callee.object).elements.map((e) => (e?.type === 'StringLiteral' ? e.value : e)), chain, mod, st);
      }
      if (method === 'join' || method === 'concat') return union(object(), ...all());
      if (method === 'reduce') return isFunction(args[0]) ? returned(args[0], [...chain, node], mod, st) : object();
      if (method === 'then') {
        if (isFunction(args[0])) return returned(args[0], [...chain, node], mod, st);
        const held = object();
        const named = args[0] ? projectFunction(args[0], chain, mod) : null;
        if (!args[0] || held === SAFE || !named || tracing(st, named.fn) || st.hops >= 4) {
          return !args[0] || held === SAFE ? held : unknownValue('what a function does with the value in .then()', held);
        }
        return returned(named.fn, named.chain, named.mod, { ...st, env: new Map(st.env).set(named.fn, [held]), hops: st.hops + 1, seen: new Set(st.seen).add(named.fn) });
      }
      if (method === 'catch' || method === 'finally') return object();
      if (PASSTHROUGH.has(method)) return CUTS.has(method) ? cut(object()) : object();
    }

    if (local) {
      if (st.hops >= 4 || tracing(st, local.fn)) return unknownValue(`the function "${local.name}"`, ...all());
      const passed = all();
      st.seen.add(local.fn);
      const env = new Map(st.env).set(local.fn, passed);
      const out = returned(local.fn, local.chain, local.mod, { ...st, env, hops: st.hops + 1, locals: local.mod === mod ? st.locals : new Map() });
      st.seen.delete(local.fn);
      return out;
    }

    const inputs = all();
    if (method) inputs.push(value(callee.object));
    return unknownValue(`what ${name ? `"${name}"` : 'a function'} returns`, ...inputs);
  }

  /** True when this call is exactly the cleaning function of a known HTML sanitizer. */
  function isSanitizer(callee, chain, mod, pkg, imported) {
    if (!HTML_SANITIZERS.test(pkg)) return false;
    if (isMember(callee)) {
      const holder = unwrap(callee.object);
      const made = holder.type === 'Identifier' || dottedName(holder) === 'window.DOMPurify' || holder.type === 'NewExpression'
        || (isCallNode(holder) && unwrap(holder.callee).type === 'Identifier');
      return made && /^(?:sanitize|filterXSS|SanitizeHtml|process)$/.test(propOf(callee) ?? '');
    }
    if (callee.type !== 'Identifier') return false;
    const local = lookup(callee.name, chain);
    if (local?.kind === 'var') return /sanitize|filterXSS/.test(local.keys.at(-1) ?? dottedName(local.decl.init) ?? '');
    if (imported === 'sanitize' || imported === 'filterXSS') return true;
    // these packages' default export is the sanitizer itself; DOMPurify's is not
    return imported === 'default' && /^(?:sanitize-html|xss|js-xss|insane)$/.test(pkg);
  }

  const aliasOfProject = (mod, name) => /^[./]|^[@~$]\//.test(mod.imports.get(name)?.source ?? '');

  /** useLoaderData(): what the loader exported by this route file returns. */
  function loaderData(mod, st) {
    for (const s of mod.program.body) {
      if (s.type !== 'ExportNamedDeclaration' || !s.declaration) continue;
      const fn = s.declaration.id?.name === 'loader' ? s.declaration : unwrap(s.declaration.declarations?.find((d) => d.id.name === 'loader')?.init);
      if (!fn || !isFunction(fn) || tracing(st, fn)) continue;
      const out = returned(fn, [mod.program], mod, { ...st, seen: new Set(st.seen).add(fn), locals: new Map() });
      return out === SAFE ? SAFE : out;
    }
    return unknownValue('what a route loader returns');
  }

  const cut = (v) => (v.url ? { ...v, url: { ...v.url, ctrl: true } } : v);

  // ------------------------------------------------------------ markdown, judged by how it is configured (the specs list the defaults)

  /** The value of a call that turns markdown into HTML, or null when the call is not one. */
  function markdown(node, chain, mod, st, { callee, method, pkg, dotted, args, value }) {
    // a converter makes new HTML, so cleaning done before it does not count
    const input = () => (args.length ? uncleaned(value(args[0])) : SAFE);
    const raw = () => uncleaned(union(...args.map(value)));
    // nothing untrusted goes in, so nothing untrusted comes out whatever the settings
    const judged = (verdict, why, advice) => {
      const held = input();
      if (held === SAFE || verdict === 'safe') return SAFE;
      return verdict === 'raw' ? held : { unknown: { why, via: marksOf(held), advice } };
    };
    const byFlags = (options, context, flags, library) => {
      const found = flags.map((flag) => option(options, context.chain, context.mod, flag));
      if (found.includes(true)) return judged('raw');
      return found.includes('unreadable') ? judged('unsure', `the result of ${library} with settings VSG cannot read`, `Set ${flags[0]} to false where ${library} is configured.`) : judged('safe');
    };

    if (!method) {
      if (pkg === 'micromark') return byFlags(args[1], { chain, mod }, ['allowDangerousHtml', 'allowDangerousProtocol'], 'micromark');
      if (pkg === 'mdast-util-to-hast') return byFlags(args[1], { chain, mod }, ['allowDangerousHtml'], 'mdast-util-to-hast');
      if (/^(?:marked|snarkdown|@ts-stack\/markdown)$/.test(pkg)) return raw();
      if (pkg === 'hast-util-to-html') return union(...args.map(value));
      return null;
    }

    if (method === 'render' || method === 'renderInline') {
      const made = construction(callee.object, chain, mod);
      const isMarkdownIt = made?.pkg === 'markdown-it' || /^(?:window\.)?(?:markdownit|MarkdownIt)$/.test(made?.name ?? '');
      if (isMarkdownIt) return markdownIt(made, callee.object, mod, judged);
      if (!made && (pkg === 'markdown-it' || /^(?:md|markdownIt)\.render(?:Inline)?$/.test(dotted))) {
        return judged('unsure', 'the result of a markdown renderer whose settings VSG cannot read', 'Create it with new MarkdownIt({ html: false }) where VSG can see it.');
      }
    }

    if (/^(?:process|processSync|stringify|parse|run|runSync)$/.test(method)) {
      const line = pipeline(callee.object, chain, mod);
      if (line) return /^(?:process|processSync|stringify)$/.test(method) ? converted(line, judged) : raw();
    }

    if (/^(?:marked|showdown|snarkdown|@ts-stack\/markdown)$/.test(pkg) || /^(?:marked\.(?:parse|parseInline)|converter\.makeHtml)$/.test(dotted)) {
      if (/^(?:parse|parseInline|render|renderInline|makeHtml|makeHTML)$/.test(method)) return raw();
    }
    return null;
  }

  /** What a written option is: 'unset', true, false, 'object' or 'unreadable'. */
  function option(node, chain, mod, key, depth = 0) {
    let n = unwrap(node);
    if (!n || (n.type === 'Identifier' && n.name === 'undefined')) return 'unset';
    if (depth > 3) return 'unreadable';
    if (n.type === 'Identifier') {
      const found = lookup(n.name, chain);
      if (found?.kind === 'var' && found.decl.init) return option(found.decl.init, found.chain, mod, key, depth + 1);
      const imported = !found && mod.imports.get(n.name);
      const hit = imported ? project.imported(mod.file, imported.source, imported.imported) : null;
      return hit?.type === 'binding' && hit.binding.node ? option(hit.binding.node, [hit.module.program], hit.module, key, depth + 1) : 'unreadable';
    }
    if (n.type !== 'ObjectExpression') return 'unreadable';
    let result = 'unset';
    for (const p of n.properties) {
      if (p.type === 'SpreadElement') {
        const spread = option(p.argument, chain, mod, key, depth + 1);
        if (spread !== 'unset') result = spread;
      } else if (keyName(p.key) === key) {
        let v = unwrap(p.value);
        if (v?.type === 'Identifier' && v.name !== 'undefined') v = unwrap(lookup(v.name, chain)?.decl?.init) ?? v;
        result = v?.type === 'BooleanLiteral' ? v.value : v?.type === 'ObjectExpression' ? 'object' : v?.name === 'undefined' ? 'unset' : 'unreadable';
      }
    }
    return result;
  }

  /** The call that built the object a method is used on: { node, name, pkg, chain, mod }, or null. */
  function construction(node, chain, mod, depth = 0) {
    const n = unwrap(node);
    if (!n || depth > 5) return null;
    if (isCallNode(n)) {
      const callee = unwrap(n.callee);
      if (isMember(callee) && /^(?:use|enable|disable|set|configure)$/.test(propOf(callee) ?? '')) return construction(callee.object, chain, mod, depth + 1);
      return { node: n, name: dottedName(callee), pkg: origin(callee, chain, mod)?.pkg ?? null, chain, mod };
    }
    if (n.type !== 'Identifier') return null;
    const found = lookup(n.name, chain);
    if (found) return found.kind === 'var' && found.decl.init ? construction(found.decl.init, found.chain, mod, depth + 1) : null;
    const imported = mod.imports.get(n.name);
    const hit = imported ? project.imported(mod.file, imported.source, imported.imported) : null;
    return hit?.type === 'binding' && hit.binding.node ? construction(hit.binding.node, [hit.module.program], hit.module, depth + 1) : null;
  }

  /** Every "name.method(...)" written in a module, for one object name. */
  const methodCalls = new WeakMap();
  function callsOn(mod, name) {
    if (!methodCalls.has(mod.program)) {
      const byName = new Map();
      walk(mod.program, (n, ancestors) => {
        if (n.type !== 'CallExpression' || !isMember(n.callee) || n.callee.object.type !== 'Identifier') return true;
        if (!byName.has(n.callee.object.name)) byName.set(n.callee.object.name, []);
        byName.get(n.callee.object.name).push({ method: propOf(n.callee), node: n, chain: [...ancestors, n] });
        return true;
      });
      methodCalls.set(mod.program, byName);
    }
    return methodCalls.get(mod.program).get(name) ?? [];
  }

  /** markdown-it writes raw HTML through only with html: true (the "commonmark" preset turns it on). */
  function markdownIt(made, object, mod, judged) {
    const [first, second] = made.node.arguments;
    let html = 'unset';
    if (first?.type === 'StringLiteral') {
      if (first.value === 'commonmark') html = true;
    } else if (first) html = option(first, made.chain, made.mod, 'html');
    if (second) { const over = option(second, made.chain, made.mod, 'html'); if (over !== 'unset') html = over; }
    const holder = unwrap(object);
    if (holder?.type === 'Identifier') {
      for (const c of callsOn(made.mod, holder.name)) {
        if (c.method !== 'set') continue;
        const over = option(c.node.arguments[0], c.chain, made.mod, 'html');
        if (over !== 'unset') html = over;
      }
      walk(made.mod.program, (n) => {
        if (n.type === 'AssignmentExpression' && dottedName(n.left) === `${holder.name}.options.html`) html = n.right.type === 'BooleanLiteral' ? n.right.value : 'unreadable';
        return true;
      });
    }
    if (html === true) return judged('raw');
    return html === 'unset' || html === false ? judged('safe') : judged('unsure', 'the result of markdown-it with a html setting VSG cannot read', 'Set html: false where markdown-it is created.');
  }

  /** The steps of a unified, remark or rehype pipeline: { root, steps: [{ pkg, options, chain, mod }] }, or null. */
  function pipeline(node, chain, mod, depth = 0) {
    const n = unwrap(node);
    if (!n || depth > 8) return null;
    if (isCallNode(n)) {
      const callee = unwrap(n.callee);
      if (isMember(callee)) {
        const line = pipeline(callee.object, chain, mod, depth + 1);
        if (line && propOf(callee) === 'use') line.steps.push(step(n, chain, mod));
        return line;
      }
      const root = origin(callee, chain, mod)?.pkg;
      return /^(?:unified|remark|rehype)$/.test(root ?? '') ? { root, steps: [] } : null;
    }
    if (n.type !== 'Identifier') return null;
    const found = lookup(n.name, chain);
    let line = null;
    let home = mod;
    if (found) line = found.kind === 'var' && found.decl.init ? pipeline(found.decl.init, found.chain, mod, depth + 1) : null;
    else {
      const imported = mod.imports.get(n.name);
      const hit = imported ? project.imported(mod.file, imported.source, imported.imported) : null;
      if (hit?.type === 'binding' && hit.binding.node) { home = hit.module; line = pipeline(hit.binding.node, [home.program], home, depth + 1); }
    }
    // const p = remark(); p.use(html);
    if (line) for (const c of callsOn(home, n.name)) if (c.method === 'use') line.steps.push(step(c.node, c.chain, home));
    return line;
  }

  function step(use, chain, mod) {
    const [plugin, options] = use.arguments;
    const pkg = plugin?.type === 'Identifier' ? origin(plugin, chain, mod)?.pkg ?? mod.imports.get(plugin.name)?.source ?? null : null;
    return { pkg, options, chain, mod };
  }

  function converted({ root, steps }, judged) {
    const at = (pkg) => steps.findIndex((x) => x.pkg === pkg);
    const html = steps[at('remark-html')];
    if (html) {
      const sanitize = option(html.options, html.chain, html.mod, 'sanitize');
      if (sanitize === false) return judged('raw');
      if (sanitize === true || sanitize === 'object') return judged('safe');
      return judged('unsure', 'the result of remark-html without a sanitize setting VSG can read (what it does by default differs between major versions)',
        'Set it explicitly: .use(remarkHtml, { sanitize: true }).');
    }
    const flags = steps.map((x) => (/^(?:remark-rehype|rehype-stringify|rehype-raw)$/.test(x.pkg ?? '') ? option(x.options, x.chain, x.mod, 'allowDangerousHtml') : 'unset'));
    const toHtml = at('remark-rehype');
    const anchor = toHtml >= 0 ? toHtml : flags.indexOf(true);
    if (at('rehype-sanitize') > anchor) return judged('safe');
    if (flags.includes(true)) return judged('raw');
    if (flags.includes('unreadable')) return judged('unsure', 'the result of a markdown pipeline with settings VSG cannot read', 'Set allowDangerousHtml to false, or add rehype-sanitize.');
    if (toHtml >= 0) return judged('safe');
    // remark alone writes markdown again and rehype alone writes the HTML it read: raw HTML stays in
    if (root !== 'unified') return judged('raw');
    return judged('unsure', 'the result of a unified pipeline VSG does not recognize', 'Add rehype-sanitize to the pipeline.');
  }

  function fetched(target, chain, mod, st) {
    const text = urlText(target, chain, mod, 0);
    const response = {};
    if (text !== null) {
      if (PROVIDER_HOST.test(text)) response.model = 'the reply of an AI model';
      else if (/^(?:\*)?\/(?!\/)|^\*?api\//.test(text) && aiProject && isModelPath(text.split('?')[0])) response.model = "your app's own AI address";
      else if (/\.(?:html|svg|md|txt)$/i.test(text) && !text.includes('*') && !/^https?:/i.test(text)) response.file = true;
    }
    // useSWR and friends hand back the data itself; .data, .json() and .text() are read from a response the same way
    return response.model ? { response, model: response.model } : response.file ? { response } : { response, record: 'api' };
  }

  /** The address a request goes to, with "*" for the parts VSG cannot know. */
  function urlText(node, chain, mod, depth) {
    const n = unwrap(node);
    if (!n || depth > 3) return null;
    if (n.type === 'StringLiteral') return n.value;
    if (n.type === 'TemplateLiteral') return n.quasis.map((q) => q.value.raw).join('*');
    if (n.type === 'BinaryExpression' && n.operator === '+') return `${urlText(n.left, chain, mod, depth + 1) ?? '*'}${urlText(n.right, chain, mod, depth + 1) ?? '*'}`;
    if (n.type === 'ArrayExpression') return urlText(n.elements[0], chain, mod, depth + 1);
    if (n.type === 'Identifier') {
      const found = lookup(n.name, chain);
      if (found) return found.kind === 'var' && found.decl.init ? urlText(found.decl.init, found.chain, mod, depth + 1) : null;
      const imported = mod.imports.get(n.name);
      const hit = imported ? project.imported(mod.file, imported.source, imported.imported) : null;
      return hit?.type === 'binding' && hit.binding.node ? urlText(hit.binding.node, [hit.module.program], hit.module, depth + 1) : null;
    }
    return null;
  }

  // ------------------------------------------------------------ guards for links

  /**
   * True when every way to reach this point has passed a test of `name`: it is inside the tested branch, or an earlier statement
   * returns or throws when the test fails. A test anywhere else does not count.
   */
  const guards = new WeakMap(); // the node asked about -> Map(question -> true, false, or null while it is being worked out)
  function guarded(name, chain, mod, markup = false) {
    const at = chain[chain.length - 1];
    if (!at) return false;
    if (!guards.has(at)) guards.set(at, new Map());
    const known = guards.get(at);
    const question = `${name} ${markup} ${chain.length}`;
    if (known.has(question)) {
      const answer = known.get(question);
      if (answer !== null) return answer;
      // a test that leads back to itself proves nothing
      if (frame) frame.partial = true;
      return false;
    }
    known.set(question, null);
    let answer;
    try {
      answer = tested(name, chain, mod, markup);
    } finally {
      known.delete(question);
    }
    known.set(question, answer);
    return answer;
  }

  function tested(name, chain, mod, markup) {
    const facts = { slash: false, single: false, other: false };
    const learn = (test, truth, upTo) => {
      const got = established(test, truth, name, chain.slice(0, upTo), mod, 0, markup);
      for (const k of Object.keys(facts)) facts[k] ||= got[k];
    };
    for (let i = 0; i < chain.length; i += 1) {
      const node = chain[i];
      const child = chain[i + 1];
      if (!child) break;
      if (node.type === 'IfStatement' || node.type === 'ConditionalExpression') {
        if (child === node.consequent) learn(node.test, true, i);
        else if (child === node.alternate) learn(node.test, false, i);
      } else if (node.type === 'LogicalExpression' && child === node.right && node.operator !== '??') learn(node.left, node.operator === '&&', i);
      const body = node.type === 'BlockStatement' || node.type === 'Program' ? node.body : node.type === 'SwitchCase' ? node.consequent : null;
      for (const earlier of body?.slice(0, Math.max(0, body.indexOf(child))) ?? []) {
        if (earlier.type !== 'IfStatement') continue;
        if (leaves(earlier.consequent)) learn(earlier.test, false, i + 1);
        else if (earlier.alternate && leaves(earlier.alternate)) learn(earlier.test, true, i + 1);
      }
    }
    return passes(facts);
  }

  const passes = (facts) => facts.other || (facts.slash && facts.single);

  /** True when a statement never lets execution continue after it. */
  function leaves(node) {
    if (!node) return false;
    if (node.type === 'ReturnStatement' || node.type === 'ThrowStatement' || node.type === 'ContinueStatement' || node.type === 'BreakStatement') return true;
    if (node.type === 'BlockStatement') return node.body.some(leaves);
    if (node.type === 'IfStatement') return leaves(node.consequent) && leaves(node.alternate);
    // Next.js redirect() and notFound() throw
    return node.type === 'ExpressionStatement' && /^(?:redirect|permanentRedirect|notFound)$/.test(dottedName(node.expression.callee) ?? '');
  }

  /** What is known about `name` once `test` came out as `truth`. */
  // markup: the value goes into HTML, so only a test that leaves it no way to hold markup counts
  function established(test, truth, name, chain, mod, depth = 0, markup = false) {
    const none = { slash: false, single: false, other: false };
    const n = unwrap(test);
    if (!n || depth > 6) return none;
    const go = (t, want) => established(t, want, name, chain, mod, depth + 1, markup);
    const written = (list) => !markup || evaluate(list, chain, mod, state()) === SAFE;
    if (n.type === 'UnaryExpression' && n.operator === '!') return go(n.argument, !truth);
    if (n.type === 'LogicalExpression' && n.operator !== '??') {
      const a = go(n.left, truth);
      const b = go(n.right, truth);
      // both sides are known to hold this way, or only one of them is
      const both = (n.operator === '&&') === truth;
      if (!both && passes(a) && passes(b)) return { ...none, other: true };
      return Object.fromEntries(Object.keys(none).map((k) => [k, both ? a[k] || b[k] : a[k] && b[k]]));
    }
    if (n.type === 'Identifier' && n.name !== name) {
      const found = lookup(n.name, chain);
      return found?.kind === 'var' && found.decl.init ? established(found.decl.init, truth, name, found.chain, mod, depth + 1, markup) : none;
    }
    if (isCallNode(n)) {
      const callee = unwrap(n.callee);
      if (!isMember(callee)) return none;
      const method = propOf(callee);
      const object = dottedName(callee.object);
      const first = n.arguments[0];
      if (!markup && object === name && method === 'startsWith' && first?.type === 'StringLiteral') {
        if (first.value === '/') return { ...none, slash: truth };
        if (first.value === '//') return { ...none, single: !truth };
        return { ...none, other: truth && /^(?:https?:|\/.)/.test(first.value) };
      }
      const asked = (method === 'includes' || method === 'has') && object !== name && first && dottedName(first) === name && written(callee.object);
      let matched = (method === 'test' && first && dottedName(first) === name) || (method === 'match' && object === name);
      if (matched && markup) {
        let pattern = unwrap(method === 'test' ? callee.object : first);
        if (pattern?.type === 'Identifier') pattern = unwrap(lookup(pattern.name, chain)?.decl?.init);
        matched = strictPattern(pattern);
      }
      return { ...none, other: truth && !!(asked || matched) };
    }
    if (n.type === 'BinaryExpression') {
      if (n.operator === 'in') return { ...none, other: truth && dottedName(n.left) === name && written(n.right) };
      const equal = n.operator === '===' || n.operator === '==';
      const unequal = n.operator === '!==' || n.operator === '!=';
      // list.indexOf(name) !== -1, list.indexOf(name) >= 0
      for (const side of [unwrap(n.left), unwrap(n.right)]) {
        if (isCallNode(side) && isMember(side.callee) && propOf(side.callee) === 'indexOf' && dottedName(side.arguments[0]) === name && written(side.callee.object)) return { ...none, other: equal ? !truth : truth };
      }
      if (!equal && !unequal) return none;
      const holds = equal === truth;
      for (const [side, against] of [[unwrap(n.left), unwrap(n.right)], [unwrap(n.right), unwrap(n.left)]]) {
        if (!markup && side?.type === 'MemberExpression' && side.computed && dottedName(side.object) === name && against?.value === '/') {
          if (side.property.value === 0) return { ...none, slash: holds };
          if (side.property.value === 1) return { ...none, single: !holds };
        }
        if (!markup && isMember(side) && /^(?:origin|protocol|host|hostname)$/.test(propOf(side) ?? '')) {
          const owner = unwrap(side.object);
          const made = owner?.type === 'NewExpression' ? owner : owner?.type === 'Identifier' ? unwrap(lookup(owner.name, chain)?.decl?.init) : null;
          // the test clears the address that was parsed, and the parsed URL itself
          if (made?.type === 'NewExpression' && made.callee.name === 'URL' && (dottedName(made.arguments[0]) === name || owner.name === name)) return { ...none, other: holds };
        }
        if (dottedName(side) === name && against?.type === 'StringLiteral' && against.value) return { ...none, other: holds };
      }
    }
    return none;
  }

  /** An anchored pattern whose every character is a letter, digit or harmless punctuation, such as /^[a-z0-9-]+$/. */
  function strictPattern(node) {
    if (node?.type !== 'RegExpLiteral' || node.flags.includes('m') || !/^\^.*\$$/.test(node.pattern)) return false;
    let classes = true;
    const rest = node.pattern.slice(1, -1).replace(/\[((?:\\.|[^\]\\])*)\]/g, (all, inside) => {
      const loose = inside.replace(/a-z|A-Z|0-9|a-f|A-F|\\[dws.\/-]/g, '').replace(/^-|-$/g, '');
      classes &&= /^[A-Za-z0-9_ .,:\/#]*$/.test(loose);
      return '';
    });
    return classes && /^(?:\\[dws.\/-]|\(\?:|[A-Za-z0-9_ ,:\/#()?+*{}-])*$/.test(rest);
  }

  // ------------------------------------------------------------ modules, including .vue, .svelte and .astro

  const templates = new Map();
  function moduleFor(file) {
    if (!MARKUP_FILE.test(file)) return load(file);
    if (!templates.has(file)) templates.set(file, templateModule(file));
    return templates.get(file);
  }

  /** A component file: its script parsed with every other character blanked (so line numbers hold), and its markup. */
  function templateModule(file) {
    const text = project.text(file);
    if (text === null) { failed.add(file); return null; }
    const ranges = [];
    const front = /\.astro$/i.test(file) ? /^\uFEFF?---\r?\n([\s\S]*?)\r?\n---/.exec(text) : null;
    if (front) ranges.push([front[0].indexOf(front[1]), front[0].indexOf(front[1]) + front[1].length]);
    // Found with indexOf, not one pattern over the whole file: unclosed tags would make that take quadratic time.
    const lower = text.toLowerCase();
    for (let at = lower.indexOf('<script'); at >= 0; at = lower.indexOf('<script', at + 7)) {
      const open = lower.indexOf('>', at);
      const close = open < 0 ? -1 : lower.indexOf('</script>', open);
      if (close < 0) break;
      if (!/application\/ld\+json|type=["'](?!module|text\/javascript)/.test(lower.slice(at, open))) ranges.push([open + 1, close]);
      at = close;
    }
    ranges.sort((a, b) => a[0] - b[0]);
    const blank = (part) => part.replace(/[^\r\n]/g, ' ');
    let script = '';
    let markup = '';
    let done = 0;
    for (const [from, to] of ranges) {
      if (from < done) continue;
      script += blank(text.slice(done, from)) + text.slice(from, to);
      markup += text.slice(done, from) + blank(text.slice(from, to));
      done = to;
    }
    script += blank(text.slice(done));
    markup = withoutBlocks(withoutBlocks(markup + text.slice(done), '<!--', '-->'), '<style', '</style>');
    const parsed = parseSource(script, 'component.ts');
    if (!parsed) { failed.add(file); return null; }
    const program = parsed.ast.program;
    const imports = new Map();
    for (const s of program.body) {
      if (s.type !== 'ImportDeclaration') continue;
      for (const spec of s.specifiers) {
        const imported = spec.type === 'ImportDefaultSpecifier' ? 'default' : spec.type === 'ImportNamespaceSpecifier' ? '*' : keyName(spec.imported);
        imports.set(spec.local.name, { source: s.source.value, imported });
      }
    }
    const mod = { file, program, imports, markup, svelte: /\.svelte$/i.test(file) };
    mod.template = (name, st) => {
      const option = optionValue(mod, name, st);
      if (option) return option;
      // Svelte "$: name = value" declares without const or let
      const writes = writesOf(mod).writes.get(name);
      if (writes && !tracing(st, `${mod.file}:$:${name}`)) {
        const seen = new Set(st.seen).add(`${mod.file}:$:${name}`);
        return union(...writes.map((w) => evaluate(w.expr, w.chain, mod, { ...st, seen })));
      }
      if (/^\$/.test(name)) return unknownValue(`the store "${name}"`);
      return propValue(name, [program], mod, st);
    };
    mod.thisValue = (key, st) => optionValue(mod, key, st);
    mod.loops = (st) => {
      const locals = new Map();
      const bind = (pattern, list, element) => {
        const expr = parseExpression(list);
        if (!expr) return;
        const value = evaluate(expr, [program], mod, { ...st, locals });
        for (const name of pattern.match(/[A-Za-z_$][\w$]*/g) ?? []) {
          const lhs = parseExpression(`(${pattern}) => 0`)?.params?.[0];
          const keys = lhs ? patternPath(lhs, name) : null;
          locals.set(name, keys ? follow(element ? access(value, '*') : value, keys) : SAFE);
        }
      };
      for (const m of markup.matchAll(/v-for\s*=\s*"\s*(?:\(\s*([^,)]+)[^)]*\)|([^"]+?))\s+(?:in|of)\s+([^"]+)"/g)) bind((m[1] ?? m[2]).trim(), m[3], true);
      for (const m of markup.matchAll(/\{#each\s+(.+?)\s+as\s+(\{[^}]*\}|\[[^\]]*\]|[A-Za-z_$][\w$]*)/g)) bind(m[2], m[1], true);
      return locals;
    };
    return mod;
  }

  /** data(), computed, methods and props of a Vue component written with options. */
  function optionValue(mod, name, st) {
    const found = mod.program.body.find((s) => s.type === 'ExportDefaultDeclaration');
    let options = found ? unwrap(found.declaration) : null;
    if (isCallNode(options)) options = options.arguments[0];
    if (options?.type !== 'ObjectExpression') return null;
    const inner = [mod.program];
    const property = (object, key) => object?.properties.find((p) => keyName(p.key) === key);
    const bodyOf = (p) => (p?.type === 'ObjectMethod' ? p : isFunction(p?.value) ? p.value : null);
    const computed = bodyOf(property(property(options, 'computed')?.value, name));
    const mark = `${mod.file}:option:${name}`;
    if (tracing(st, mark)) return SAFE;
    st.seen.add(mark);
    try {
      if (computed) return returned(computed, inner, mod, st);
      const data = bodyOf(property(options, 'data'));
      if (data) {
        let initial = null;
        walk(data, (n, ancestors) => {
          if (n.type !== 'ObjectProperty' || keyName(n.key) !== name) return true;
          initial = evaluate(n.value, [mod.program, ...ancestors], mod, st);
          return false;
        });
        if (initial) return union(initial, ...(writesOf(mod).writes.get(`this.${name}`) ?? []).map((w) => evaluate(w.expr, w.chain, mod, st)));
      }
      return null;
    } finally { st.seen.delete(mark); }
  }

  return { evaluate, load: moduleFor, lookup, origin, state, failed, gaveUp, project };
}

/** The text with every closed "open ... close" block blanked, line breaks kept. */
function withoutBlocks(text, open, close) {
  const lower = text.toLowerCase();
  let out = '';
  let done = 0;
  for (let at = lower.indexOf(open); at >= 0; at = lower.indexOf(open, done)) {
    const end = lower.indexOf(close, at + open.length);
    if (end < 0) break;
    out += text.slice(done, at) + text.slice(at, end + close.length).replace(/[^\r\n]/g, ' ');
    done = end + close.length;
  }
  return out + text.slice(done);
}

/** A template expression as a syntax node, or null. */
export function parseExpression(source) {
  const parsed = parseSource(`(${source}\n)`, 'expression.ts');
  const statement = parsed?.ast.program.body[0];
  return statement?.type === 'ExpressionStatement' ? statement.expression : null;
}

const SQL_TAG = /^(?:sql|prisma\.\$queryRaw|db\.sql)$/;
export const SOURCE = /\.(?:[cm]?[jt]s|[jt]sx|vue|svelte|astro)$/i;
export const MARKUP_FILE = /\.(?:vue|svelte|astro)$/i;
/** Not the app's own code: minified files, copies of other people's code and Storybook examples. The result says how many. */
export const isThirdParty = (file) => /\.min\.|\.stories\.[^/]+$|(?:^|\/)storybook-static\/|^(?:(?:apps|packages)\/[^/]+\/)?(?:vendor|public\/vendor)\//i.test(file);
/** A file these checks judge. Tests are decided by the one shared rule. */
export const judged = (file) => SOURCE.test(file) && !isTestPath(file) && !isDeclarationFile(file) && !isThirdParty(file);
export { rootOf, isMember, isCallNode, propOf, lookup };
