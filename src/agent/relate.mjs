// How a piece of evidence relates to an inventory item (docs/review-contract.md section 3): whether a finding of VSG's own checks is
// about the item, and whether cited lines are the item's own code. Reads source text only: nothing from the project is run.
import fs from 'node:fs';
import path from 'node:path';
import { parseSource, walk } from '../checks/_lib/js-ast.mjs';
import { splitStatements, tokenize } from '../checks/supabase-static/tokenizer.mjs';

/** Which of VSG's own checks speak about a whole-app question. A finding of another check does not answer it. */
const AREA_CHECKS = {
  'secrets-config': ['env-exposure', 'secret-keys', 'secrets-tree', 'secrets-history', 'secrets-build', 'wrangler-secrets', 'service-role-browser', 'ai-key-browser', 'cors-credentials', 'mobile-config', 'desktop-config'],
  'supply-chain': ['deps-advisories', 'deps-vuln', 'dep-change', 'malware', 'licenses', 'workflows', 'install-posture', 'agent-surface'],
  payments: ['stripe-webhook', 'stripe-client-price'],
  'input-handling': ['unsafe-html', 'ai-output-html', 'nosql-where', 'xml-entities', 'code'],
  'ai-features': ['ai-key-browser', 'ai-output-html'],
  'privacy-account-recovery': ['public-cache-private', 'turnstile-server'],
  'mobile-expo': ['mobile-config'],
  'desktop-python': ['desktop-config'],
};
const HTTP = /^(?:GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS)$/;

/** "table:public.x @apps/web" -> { name: "public.x", folder: "apps/web" } */
const placed = (name) => {
  const m = /^(.*) @(\S.*)$/.exec(name);
  return m ? { name: m[1], folder: m[2] } : { name, folder: '' };
};

// Subjects that name one thing in the database: a finding with one of these is about that thing and nothing else.
const DATABASE_SUBJECT = /^(?:table|view|policy|bucket|function):/;

/** "POST /rest/v1/rpc/name @folder" -> { name: "public.name", folder }, or null when the route is not a database function. */
export function rpcFunction(item) {
  if (!item.detail?.rpc) return null;
  const { name, folder } = placed(item.name);
  const fn = name.slice(name.lastIndexOf('/') + 1);
  return { name: fn.includes('.') ? fn : `public.${fn}`, folder };
}

/**
 * True when a finding of VSG's own checks is about the item: the same subject, or a finding in the item's own file that does not
 * name a different route, action, table or bucket. A whole-app question also takes the findings of the checks that cover it.
 * A table or bucket that no Supabase SQL creates has no file of rules, so only a finding that names it is about it.
 */
export function aboutItem(item, finding, items = []) {
  const file = finding.location?.file;
  const subject = finding.subject ?? '';
  if (item.kind === 'area') {
    return (AREA_CHECKS[item.name] ?? []).includes(finding.check)
      || (Boolean(file) && Boolean(item.detail?.files?.includes(file)))
      || items.some((i) => i.kind !== 'area' && i.review && i.file && i.file === file && (i.areas ?? []).includes(item.name));
  }
  const inFile = Boolean(file) && file === item.file;
  const rpc = item.kind === 'route' ? rpcFunction(item) : null;
  if (rpc) return subject === `function:${rpc.name}` ? !rpc.folder || Boolean(file?.startsWith(`${rpc.folder}/`)) : !DATABASE_SUBJECT.test(subject) && inFile;
  if (item.kind === 'route') {
    const m = /^route:(.*)#([^#]+)$/.exec(subject);
    if (!m) return inFile;
    const method = item.name.split(' ')[0];
    // an Express file registers many routes, so a finding about one handler is not about its neighbours
    if (item.detail?.framework === 'express') return m[1] === item.file && (m[2] === method || m[2] === item.detail.label);
    return m[1] === item.file && (method === 'ANY' || !HTTP.test(m[2]) || m[2] === method);
  }
  if (item.kind === 'action') return subject.startsWith('action:') ? subject === item.id : inFile;
  const { name, folder } = placed(item.name);
  const inFolder = !folder || Boolean(file?.startsWith(`${folder}/`));
  const named = item.kind === 'table'
    ? subject === `table:${name}` || subject === `view:${name}` || subject.startsWith(`policy:${name}/`)
    : subject === `bucket:${name}` || subject.startsWith('policy:storage.objects/');
  if (named) return inFolder;
  return !item.detail?.source && !DATABASE_SUBJECT.test(subject) && inFile;
}

const readLines = (repo, file) => {
  try { return fs.readFileSync(path.join(repo, file), 'utf8').replace(/^\uFEFF/, ''); } catch { return null; }
};

const declaredNames = (statement) => {
  const d = statement.type === 'ExportNamedDeclaration' || statement.type === 'ExportDefaultDeclaration' ? statement.declaration : statement;
  if (!d) return [];
  if (d.type === 'VariableDeclaration') {
    const names = [];
    for (const decl of d.declarations) walk(decl.id, (n) => { if (n.type === 'Identifier') names.push(n.name); });
    return names;
  }
  return d.id?.name ? [d.id.name] : [];
};

/** What handlerRanges gives when the lines of a handler cannot be told apart from the rest of its file. */
export const WHOLE_FILE = [{ start: 1, end: Infinity }];

/** Top-level statements that handle requests in a file whose item points at line 1: its exports and the calls it makes. */
const entryStatements = (body) => {
  const entries = body.filter((s) => {
    if (s.exportKind === 'type') return false;
    if (s.type === 'ExportDefaultDeclaration') return true;
    if (s.type === 'ExportNamedDeclaration') return !(declaredNames(s).length === 1 && declaredNames(s)[0] === 'config');
    return s.type === 'ExpressionStatement' && ['CallExpression', 'AssignmentExpression', 'AwaitExpression'].includes(s.expression?.type);
  });
  return entries.length ? entries : body.filter((s) => !/^(?:TS(?:Type|Interface)|ImportDeclaration)/.test(s.type));
};

/**
 * The line ranges that are a route's or action's own code: the statement or function that starts on the item's line, and the
 * declarations of the same file that it uses. A database function is the SQL statements that name it. A file that is a handler as
 * a whole (an Edge Function, middleware, a Nuxt server file) points at line 1: its exports and top-level calls are its code. The
 * whole file when the handler cannot be found.
 */
export function handlerRanges(repo, item) {
  const rpc = rpcFunction(item);
  if (rpc) return sqlRanges(repo, item.file, { kind: 'function', name: rpc.name });
  const text = readLines(repo, item.file);
  if (text === null || item.detail?.unparsed || item.detail?.unresolved) return WHOLE_FILE;
  const parsed = parseSource(text, item.file);
  if (!parsed) return WHOLE_FILE;
  let own = null;
  walk(parsed.ast, (node) => {
    if (node.type !== 'File' && node.type !== 'Program' && node.loc?.start.line === item.line && (!own || node.loc.end.line > own.loc.end.line)) own = node;
  });
  const body = parsed.ast.program.body.filter((s) => s.type !== 'ImportDeclaration');
  const wholeFile = item.kind === 'route' && item.line === 1 && (item.detail?.middleware || /\/functions\/v1\//.test(item.name) || !/^Export/.test(own?.type ?? ''));
  if (!wholeFile && (!own || own.type === 'ImportDeclaration')) return WHOLE_FILE;
  const start = wholeFile ? entryStatements(body) : [own];
  if (!start.length) return WHOLE_FILE;
  const used = new Set();
  const taken = new Set(start);
  const queue = [...start];
  while (queue.length) {
    walk(queue.pop(), (n) => { if (n.type === 'Identifier' || n.type === 'JSXIdentifier') used.add(n.name); });
    for (const statement of body) {
      if (!taken.has(statement) && declaredNames(statement).some((name) => used.has(name))) { taken.add(statement); queue.push(statement); }
    }
  }
  return [...taken].map((n) => ({ start: n.loc.start.line, end: n.loc.end.line }));
}

const escape = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/** The line ranges of the statements in one SQL file that name the table, view, function or bucket. */
export function sqlRanges(repo, file, item) {
  const text = readLines(repo, file);
  if (text === null) return [];
  const { name } = placed(item.name);
  const dot = name.indexOf('.');
  const bucket = item.kind === 'bucket';
  const schema = bucket ? null : name.slice(0, dot);
  const word = bucket ? name : name.slice(dot + 1);
  const inText = new RegExp(`(?<![\\w$])${escape(word)}(?![\\w$])`, 'i');
  const toks = tokenize(text);
  const lineAt = (pos) => text.slice(0, pos).split('\n').length;
  const names = (statement) => statement.toks.some((t, k, all) => {
    // text inside quotes and $$ bodies: SQL built at run time, and bucket ids. Not for a function, whose name in another
    // function's body is a call of it, and not for a schema of Supabase's own such as storage
    if (t.k === 's' || t.k === 'd') return item.kind !== 'function' && (bucket || schema === 'public') && inText.test(t.v);
    if (bucket || (t.k !== 'w' && t.k !== 'q') || t.v !== word) return false;
    const qualified = all[k - 1]?.v === '.' ? all[k - 2]?.v : null;
    return qualified ? qualified === schema : schema === 'public';
  });
  return splitStatements(toks).filter(names).map((s) => ({ start: s.line, end: lineAt(s.end) }));
}

/**
 * The lines where a table or bucket that no Supabase SQL creates is known from: the Prisma model, the Drizzle declaration, the
 * config.toml section, the SQL that creates it elsewhere, or the statement that names it in code.
 */
export function knownRanges(repo, item) {
  if (/\.sql$/i.test(item.file)) return sqlRanges(repo, item.file, item);
  const text = readLines(repo, item.file);
  if (text === null) return [];
  const lines = text.split('\n');
  const until = (re) => {
    let end = item.line;
    while (end < lines.length && !re.test(lines[end])) end++;
    return end;
  };
  if (item.file.endsWith('.prisma')) return [{ start: item.line, end: until(/^\s*\}/) + 1 }];
  if (item.file.endsWith('.toml')) return [{ start: item.line, end: until(/^\s*\[/) }];
  const statement = parseSource(text, item.file)?.ast.program.body.find((s) => s.loc.start.line <= item.line && s.loc.end.line >= item.line);
  return [statement ? { start: statement.loc.start.line, end: statement.loc.end.line } : { start: item.line, end: item.line }];
}

/** True when the cited lines name the table or bucket: `.from('name')` only, when `call` is set. */
export function citesName(repo, citation, item, call = false) {
  const { name } = placed(item.name);
  const word = escape(item.kind === 'table' ? name.slice(name.indexOf('.') + 1) : name);
  const re = call ? new RegExp(`\\.from\\(\\s*['"\`]${word}['"\`]`) : new RegExp(`(?<![\\w$])${word}(?![\\w$])`, 'i');
  const lines = readLines(repo, citation.file)?.split('\n') ?? [];
  return re.test(lines.slice(citation.start - 1, citation.end).join('\n'));
}

export const overlaps = (citation, ranges) => ranges.some((r) => citation.start <= r.end && citation.end >= r.start);
