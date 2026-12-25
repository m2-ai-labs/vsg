// Response header rules declared in configuration: next.config headers(), vercel.json, netlify.toml and _headers files. Also the
// matching of a rule's source pattern against URL paths. Read by public-cache-private and cors-credentials. Text and syntax trees only.
import path from 'node:path';
import { lineOf, unwrap, walk } from './js-ast.mjs';
import { keyName, projectFor } from './resolve.mjs';
import { projectFiles } from './source.mjs';
import { parseToml } from '../wrangler-secrets/toml.mjs';
import { constantText, heldFunction, isCall, localsOf, lookup, returnsOf, values } from './caller-flow.mjs';

const NEXT_CONFIG = /(?:^|\/)next\.config\.[cm]?[jt]s$/;
const CONFIG = /(?:^|\/)(?:next\.config\.[cm]?[jt]s|vercel\.json|netlify\.toml|_headers)$/;

export const configFiles = (ctx) => projectFiles(ctx).filter((f) => CONFIG.test(f) && !/(?:^|\/)(?:test|tests|examples?|fixtures)\//i.test(f));

/** The folder whose routes a configuration file governs. */
const scopeOf = (file) => {
  let dir = path.posix.dirname(file);
  if (file.endsWith('_headers') && /(?:^|\/)(?:public|static)$/.test(dir)) dir = path.posix.dirname(dir);
  return dir === '.' ? '' : `${dir}/`;
};

const lineIn = (text, needle) => {
  const at = text.indexOf(needle);
  return at < 0 ? 1 : text.slice(0, at).split('\n').length;
};

function nextRules(project, file, rules) {
  const module = project.load(file);
  if (!module) return false;
  const env = { project, module, locals: localsOf(module.program) };
  // stands for part of a list that is built by code this reader does not work out (map, concat, a helper from a package)
  const UNREAD = { type: 'Unread' };
  const resolveNode = (node, depth = 0) => {
    const n = unwrap(node);
    if (!n || depth > 4) return null;
    if (n.type === 'Identifier') {
      const local = env.locals.get(n.name)?.[0]?.node;
      return resolveNode(local ?? lookup(project, module, n.name)?.node, depth + 1);
    }
    return n;
  };
  const items = (node, depth = 0) => {
    if (!node) return [];
    let n = resolveNode(node);
    if (n?.type === 'AwaitExpression') n = resolveNode(n.argument);
    if (!n || depth > 4) return [UNREAD];
    if (n.type === 'ArrayExpression') return n.elements.flatMap((e) => (e?.type === 'SpreadElement' ? items(e.argument, depth + 1) : e ? [resolveNode(e) ?? UNREAD] : []));
    if (n.type === 'ConditionalExpression') return [...items(n.consequent, depth + 1), ...items(n.alternate, depth + 1)];
    if (isCall(n) && n.callee.type === 'Identifier') {
      const fn = heldFunction(env.locals.get(n.callee.name)?.[0]?.node ?? lookup(project, module, n.callee.name)?.node);
      return fn ? returnsOf(fn).flatMap((r) => items(r.node, depth + 1)) : [UNREAD];
    }
    return n.type === 'ObjectExpression' ? [n] : [UNREAD];
  };
  const prop = (object, name) => object?.properties?.find((p) => p.key && keyName(p.key) === name)?.value ?? null;
  let order = 0;
  walk(module.program, (n) => {
    if (n.type !== 'ObjectExpression') return true;
    const source = prop(n, 'source');
    const list = prop(n, 'headers') ?? (n.properties.some((p) => p.key && keyName(p.key) === 'headers' && p.shorthand) ? { type: 'Identifier', name: 'headers' } : null);
    if (!source || !list) return true;
    const texts = values(source, env).filter((v) => v.text !== undefined);
    const listed = items(list);
    const headers = listed.flatMap((item) => {
      if (item?.type !== 'ObjectExpression') return [];
      const key = constantText(prop(item, 'key'), env) ?? values(prop(item, 'key'), env).find((v) => v.text !== undefined)?.text;
      return key ? [{ name: key.toLowerCase(), values: values(prop(item, 'value'), env), line: lineOf(item) ?? 1 }] : [];
    });
    const has = items(prop(n, 'has')).map((h) => Object.fromEntries((h?.properties ?? []).flatMap((p) => (p.key && p.value?.type === 'StringLiteral' ? [[keyName(p.key), p.value.value]] : []))));
    rules.push({ file, format: 'next', source: texts[0]?.text ?? null, line: lineOf(n) ?? 1, order: order++, has, conditional: !!(prop(n, 'has') || prop(n, 'missing')), headers, unread: listed.includes(UNREAD) || headers.length < listed.filter((i) => i !== UNREAD).length });
    return false;
  });
  // headers() itself may return a list VSG cannot work out: rules.map(...), or rules made by a package
  walk(module.program, (n) => {
    const name = n.key ? keyName(n.key) : n.id?.name;
    if (name !== 'headers') return true;
    const held = n.type === 'ObjectMethod' || n.type === 'FunctionDeclaration' ? n : n.type === 'ObjectProperty' ? heldFunction(resolveNode(n.value)) : null;
    if (!held) return true;
    for (const r of returnsOf(held)) if (items(r.node).includes(UNREAD)) rules.push({ file, format: 'next', source: null, line: lineOf(r.node) ?? 1, order: order++, has: [], conditional: false, headers: [], unread: true });
    return false;
  });
  return true;
}

function vercelRules(text, file, rules) {
  let data;
  try { data = JSON.parse(text); } catch { return false; }
  const add = (source, pairs, entry) => {
    if (typeof source !== 'string') return;
    rules.push({
      file, format: 'vercel', source, line: lineIn(text, JSON.stringify(source)), order: rules.length, has: Array.isArray(entry.has) ? entry.has : [], conditional: !!(entry.has || entry.missing),
      headers: pairs.filter(([k, v]) => typeof k === 'string' && typeof v === 'string').map(([k, v]) => ({ name: k.toLowerCase(), values: [{ kind: 'text', text: v, conds: [] }], line: lineIn(text, JSON.stringify(source)) })),
    });
  };
  for (const e of Array.isArray(data?.headers) ? data.headers : []) add(e?.source, (Array.isArray(e?.headers) ? e.headers : []).map((h) => [h?.key, h?.value]), e ?? {});
  for (const e of Array.isArray(data?.routes) ? data.routes : []) if (e?.headers) add(e.src, Object.entries(e.headers), e);
  return true;
}

function netlifyRules(text, file, rules) {
  const { data, errors } = parseToml(text);
  for (const e of Array.isArray(data.headers) ? data.headers : []) {
    if (typeof e.for !== 'string') continue;
    const line = lineIn(text, e.for);
    rules.push({
      file, format: 'netlify', source: e.for, line, order: rules.length, has: [], conditional: false,
      headers: Object.entries(e.values ?? {}).filter(([, v]) => typeof v === 'string').map(([k, v]) => ({ name: k.toLowerCase(), values: [{ kind: 'text', text: v.trim(), conds: [] }], line })),
    });
  }
  return errors === 0;
}

function headersFileRules(text, file, rules) {
  let rule = null;
  text.split(/\r?\n/).forEach((raw, i) => {
    if (!raw.trim() || raw.trim().startsWith('#')) return;
    if (!/^\s/.test(raw)) {
      const source = raw.trim();
      const host = /^https?:\/\/[^/]*/i.exec(source);
      rule = { file, format: 'headers', source, line: i + 1, order: rules.length, has: [], conditional: !!host, headers: [] };
      if (source.startsWith('/') || host) rules.push(rule);
      return;
    }
    const at = raw.indexOf(':');
    if (rule && at > 0) rule.headers.push({ name: raw.slice(0, at).trim().toLowerCase(), values: [{ kind: 'text', text: raw.slice(at + 1).trim(), conds: [] }], line: i + 1 });
  });
  return true;
}

const cache = new WeakMap();

/** { rules, unread: [files that could not be read or parsed] } */
export function headerRules(ctx) {
  if (!cache.has(ctx)) {
    const project = projectFor(ctx);
    const rules = [];
    const unread = [];
    for (const file of configFiles(ctx)) {
      const text = project.text(file);
      if (text === null) { unread.push(file); continue; }
      const found = [];
      let ok = true;
      if (NEXT_CONFIG.test(file)) ok = !/headers/.test(text) || nextRules(project, file, found);
      else if (file.endsWith('vercel.json')) ok = vercelRules(text, file, found);
      else if (file.endsWith('netlify.toml')) ok = netlifyRules(text, file, found);
      else ok = headersFileRules(text, file, found);
      if (!ok) unread.push(file);
      for (const r of found) rules.push({ ...r, scope: scopeOf(file) });
    }
    cache.set(ctx, { rules, unread });
  }
  return cache.get(ctx);
}

const STATIC_DIR = /(?:^|\/)(?:_next\/static|_next\/image|_astro|static|assets|fonts|images|img|icons|media)(?:\/|$)/i;
const STATIC_EXT = /(?:\.|\(|\|)(?:ico|png|jpe?g|gif|svg|webp|avif|css|js|mjs|woff2?|ttf|otf|eot|mp4|webm|txt|xml|webmanifest)\b/i;

/** True for a rule that is only about static files: asset folders, or image, font and script extensions. */
export const staticSource = (source) => !/\(\?!/.test(source) && (STATIC_DIR.test(source) || STATIC_EXT.test(source));

/** A source pattern as a regular expression over URL paths, or null when VSG cannot safely match it. */
export function sourcePattern(source, format) {
  if (typeof source !== 'string' || source.length > 300 || /\(\?(?!:)/.test(source)) return null;
  const splat = format === 'netlify' || format === 'headers';
  const text = source.replace(/^https?:\/\/[^/]*/i, '').replace(/^\^/, '').replace(/\$$/, '');
  let out = '';
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    // Netlify and _headers: "/dashboard/*" covers /dashboard itself too
    if (splat && c === '/' && text[i + 1] === '*' && i + 2 === text.length && i > 0) { out += '(?:/.*)?'; break; }
    if (c === '(') {
      let depth = 1;
      let j = i + 1;
      for (; j < text.length && depth; j++) {
        if (text[j] === '\\') j++;
        else if (text[j] === '(') depth++;
        else if (text[j] === ')') depth--;
      }
      out += text.slice(i, j);
      i = j - 1;
    } else if (c === '/' && text[i + 1] === ':' && /^\/:\w+/.test(text.slice(i))) {
      const m = /^\/:(\w+)(\([^)]*\))?([*+?])?/.exec(text.slice(i));
      const one = m[2] ?? '[^/]+';
      out += m[3] === '*' ? '(?:/.*)?' : m[3] === '+' ? '/.+' : m[3] === '?' ? `(?:/${one})?` : m[1] === 'splat' ? '/.*' : `/${one}`;
      i += m[0].length - 1;
    } else if (c === ':' && /^:\w+/.test(text.slice(i))) {
      const m = /^:\w+([*+?])?/.exec(text.slice(i));
      out += m[1] ? '.*' : '[^/]*';
      i += m[0].length - 1;
    } else if (c === '*') out += splat || (text[i - 1] !== ')' && text[i - 1] !== ']' && text[i - 1] !== '.') ? '.*' : '*';
    else if (c === '.') out += text[i + 1] === '*' ? '.' : '\\.';
    else out += c;
  }
  // nested repetition in a project's own pattern could take forever to run
  if (/\)[*+{]/.test(out)) return null;
  try { return new RegExp(`^${out}/?$`); } catch { return null; }
}
