// Syntax-tree helpers for the in-house code checks. Parses JavaScript, TypeScript and JSX with @babel/parser.
// Reads text only: nothing here imports, evaluates or runs the code it is given.
import { createHash } from 'node:crypto';
import { parse } from '@babel/parser';
import { tick } from './budget.mjs';

const TS = /\.(?:ts|mts|cts)$/i;
const TSX = /\.tsx$/i;
export const CODE_FILE = /\.(?:[cm]?[jt]s|[jt]sx)$/i;

// Several checks parse the same files, so trees are kept and handed out again while the file name and text are the same. A tree costs
// about 65 times its source in memory, so the cache is bounded and picky: while it is small every tree is kept, which covers all of
// an ordinary project; past that, a tree is kept only once the same file has been parsed a second time, so one check reading a large
// project does not fill memory with trees nobody asks for again. The least recently used tree is dropped first. Every caller may get
// the same tree as another: treat it as read-only.
export const PARSE_CACHE_EAGER_CHARS = 256 * 1024;
export const PARSE_CACHE_CHARS = 1024 * 1024;
const PARSE_SEEN_FILES = 20_000;
const cache = new Map(); // file -> { text, parsed }, least recently used first
const seen = new Map(); // file -> digest of a text that was parsed and not kept
let cachedChars = 0;

export function clearParseCache() {
  cache.clear();
  seen.clear();
  cachedChars = 0;
}

function drop(file) {
  cachedChars -= cache.get(file).text.length;
  cache.delete(file);
}

function keep(file, text, parsed) {
  if (text.length > PARSE_CACHE_CHARS) return;
  if (cachedChars + text.length > PARSE_CACHE_EAGER_CHARS) {
    const digest = createHash('sha1').update(text).digest('base64');
    if (seen.get(file) !== digest) {
      if (seen.size >= PARSE_SEEN_FILES) seen.clear();
      seen.set(file, digest);
      return;
    }
  }
  cache.set(file, { text, parsed });
  cachedChars += text.length;
  while (cachedChars > PARSE_CACHE_CHARS) drop(cache.keys().next().value);
}

// Names that callers give to code cut out of another file (a script block, one expression). They are not files of the project.
const NOT_A_FILE = new Set(['file.tsx', 'script.ts', 'component.ts', 'expression.ts']);
const sourceName = (file) => (NOT_A_FILE.has(file) || file.startsWith('passover:') ? undefined : file);

function parseFresh(text, file) {
  const plugins = TSX.test(file) ? ['typescript', 'jsx'] : TS.test(file) ? ['typescript'] : ['jsx'];
  try {
    const ast = parse(text, {
      sourceType: 'unambiguous', errorRecovery: true, allowReturnOutsideFunction: true, allowAwaitOutsideFunction: true,
      allowImportExportEverywhere: true, plugins: [...plugins, 'decorators-legacy'],
      sourceFilename: sourceName(file), // every node then knows its file (loc.filename)
    });
    return { ast, errors: (ast.errors ?? []).map((e) => String(e.message)) };
  } catch {
    return { ast: null, errors: [] };
  }
}

/**
 * Parses one source file. Returns { ast, errors } where errors lists recoverable syntax problems (strings), or null when the file
 * cannot be parsed at all. A check that gets null must report "could not verify" for that file or leave it out of its claims.
 * The ast may be the same object another caller got for this file name and text: never change it.
 */
export function parseSource(text, file = 'file.tsx') {
  tick(sourceName(file));
  let entry = cache.get(file);
  let parsed;
  if (entry && entry.text === text) {
    cache.delete(file); // moved to the end: used last
    cache.set(file, entry);
    parsed = entry.parsed;
  } else {
    if (entry) drop(file);
    parsed = parseFresh(text, file);
    if (typeof text === 'string') keep(file, text, parsed);
  }
  return parsed.ast ? { ast: parsed.ast, errors: [...parsed.errors] } : null;
}

const SKIP_KEYS = new Set(['loc', 'start', 'end', 'range', 'extra', 'leadingComments', 'trailingComments', 'innerComments', 'comments', 'tokens', 'errors']);
const isNode = (v) => v && typeof v === 'object' && typeof v.type === 'string';

/**
 * Depth-first walk. visit(node, ancestors) runs before the children; ancestors is the chain from the root to the parent (do not keep or
 * mutate it). Return false from visit to skip that node's children.
 */
export function walk(root, visit) {
  const ancestors = [];
  // A stack of its own, not the call stack: a generated chain of thousands of "+" terms would overflow recursion.
  const LEAVE = Symbol('leave');
  const stack = [root?.type === 'File' ? root.program : root];
  let steps = 0;
  while (stack.length) {
    // the first turn too, so that many small walks count
    if ((steps++ & 511) === 0) tick();
    const node = stack.pop();
    if (node === LEAVE) { ancestors.pop(); continue; }
    if (!isNode(node)) continue;
    try {
      if (visit(node, ancestors) === false) continue;
    } catch (e) {
      // a check that stops here was working on this file: the error carries it, so the message can name it
      const file = node.loc?.filename ?? root?.loc?.filename;
      if (file && e && typeof e === 'object') e.file ??= file;
      throw e;
    }
    ancestors.push(node);
    stack.push(LEAVE);
    const keys = Object.keys(node);
    for (let k = keys.length - 1; k >= 0; k--) {
      if (SKIP_KEYS.has(keys[k])) continue;
      const value = node[keys[k]];
      if (Array.isArray(value)) for (let i = value.length - 1; i >= 0; i--) stack.push(value[i]);
      else if (isNode(value)) stack.push(value);
    }
  }
}

/** Strips wrappers that do not change what is called: await, parentheses, TypeScript casts and non-null assertions, optional chains. */
export function unwrap(node) {
  let n = node;
  while (n && ['AwaitExpression', 'ParenthesizedExpression', 'TSAsExpression', 'TSSatisfiesExpression', 'TSNonNullExpression', 'TSTypeAssertion', 'ChainExpression'].includes(n.type)) {
    n = n.argument ?? n.expression;
  }
  return n;
}

/**
 * Dotted name of an expression: `stripe.webhooks.constructEvent`, `supabase.auth.getUser`, `prisma.user.create`. A call in the chain is
 * written with "()": `supabase.from().insert` for supabase.from("x").insert. Returns null when part of the chain is computed or dynamic.
 */
export function dottedName(node) {
  const n = unwrap(node);
  if (!n) return null;
  if (n.type === 'Identifier') return n.name;
  if (n.type === 'ThisExpression') return 'this';
  if (n.type === 'MemberExpression' || n.type === 'OptionalMemberExpression') {
    if (n.computed && n.property.type !== 'StringLiteral') return null;
    const object = dottedName(n.object);
    const property = n.property.type === 'StringLiteral' ? n.property.value : n.property.name;
    return object && property ? `${object}.${property}` : null;
  }
  if (n.type === 'CallExpression' || n.type === 'OptionalCallExpression') {
    const callee = dottedName(n.callee);
    return callee ? `${callee}()` : null;
  }
  return null;
}

/** Name a call node resolves to, without the trailing "()": dottedName of its callee. Null for any node that is not itself a call. */
export function calleeName(node) {
  return node && (node.type === 'CallExpression' || node.type === 'OptionalCallExpression') ? dottedName(node.callee) : null;
}

/** Directive strings ("use server", "use client") at the top of a program or of a function body. */
export function directivesOf(node) {
  const holder = node?.type === 'File' ? node.program : node?.body?.type === 'BlockStatement' ? node.body : node;
  return (holder?.directives ?? []).map((d) => d.value?.value).filter((v) => typeof v === 'string');
}

export const isFunction = (node) => ['FunctionDeclaration', 'FunctionExpression', 'ArrowFunctionExpression', 'ObjectMethod', 'ClassMethod'].includes(node?.type);
export const lineOf = (node) => node?.loc?.start?.line;
