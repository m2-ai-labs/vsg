// route items: one per exported HTTP method of an App Router route file, one (ANY) per Pages API file, and the handlers of other
// frameworks, Supabase Edge Functions, database functions and middleware (web.mjs, database.mjs).
import { parseSource, unwrap, walk } from '../checks/_lib/js-ast.mjs';
import { readText } from '../checks/_lib/source.mjs';
import { routeFiles, routeReader } from '../checks/stripe-webhook/index.mjs';
import { byCodePoint, importAreas, importSources, isTestFile, item, textImportSources } from './common.mjs';
import { rpcRoutes } from './database.mjs';
import { expressRoutes } from './express.mjs';
import { isAstro, isRemix, webRoutes } from './web.mjs';

const SIGNATURE_HEADER = /signature|hmac/i;
const isSignatureName = (n) => n?.type === 'StringLiteral' && SIGNATURE_HEADER.test(n.value);

/** True when the code reads a header such as stripe-signature, svix-signature or x-hub-signature-256. */
function readsSignatureHeader(ast) {
  let found = false;
  walk(ast, (node) => {
    if (node.type === 'CallExpression' || node.type === 'OptionalCallExpression') {
      const callee = unwrap(node.callee);
      if (/MemberExpression$/.test(callee?.type) && callee.property.name === 'get' && isSignatureName(node.arguments[0])) found = true;
    } else if (/MemberExpression$/.test(node.type) && node.computed && isSignatureName(node.property)) found = true;
    else if (node.type === 'ObjectPattern' && node.properties.some((p) => isSignatureName(p.key))) found = true;
    return !found;
  });
  return found;
}

/**
 * Splits a route file into its URL path and the folder that holds the app or pages folder.
 * "apps/web/src/app/(shop)/api/x/route.ts" -> { url: "/api/x", folder: "apps/web" }
 */
export function urlOf(file, isPages, files) {
  const parts = file.split('/');
  const marks = parts.flatMap((part, i) => (part === (isPages ? 'pages' : 'app') && i < parts.length - 1 && (!isPages || parts[i + 1] === 'api') ? [i] : []));
  const rootOf = (i) => parts.slice(0, parts[i - 1] === 'src' ? i - 1 : i);
  // Prefer the mark that sits in a package folder, so a package that is itself called "app" is not mistaken for the app folder.
  const mark = marks.find((i) => files.has([...rootOf(i), 'package.json'].join('/'))) ?? marks[0];
  const rest = parts.slice(mark + 1);
  if (isPages) {
    rest[rest.length - 1] = rest.at(-1).replace(/\.[^.]+$/, '');
    if (rest.at(-1) === 'index') rest.pop();
  } else rest.pop();
  // route groups "(x)" and parallel slots "@x" are folders only: neither is part of the URL
  return { url: `/${rest.filter((part) => !/^\(.*\)$/.test(part) && !(!isPages && part.startsWith('@'))).join('/')}`, folder: rootOf(mark).join('/') };
}

export function routeItems(ctx, files, skip, packages) {
  const read = routeReader(ctx);
  const known = new Set(files);
  const out = [];
  const used = new Map();
  const add = (method, url, folder, file, line, areas, detail) => {
    let name = `${method} ${url}${folder ? ` @${folder}` : ''}`;
    // Two files can claim one URL (two route groups, or app/ and pages/). Each keeps its own item.
    const count = (used.get(name) ?? 0) + 1;
    used.set(name, count);
    if (count > 1) name = `${name} #${count}`;
    out.push(item('route', name, { file, line, areas, detail }));
  };
  /** The review areas of a route file, from what it and the files its handlers come from import and read. */
  const areasOf = (sources, signed) => ['access-control', ...(signed ? ['webhooks-integrations'] : []), ...importAreas(sources)];

  for (const { file, isPages } of routeFiles(ctx)) {
    if (isTestFile(file) || skip(file)) continue;
    // Astro and Remix use the same folder and file names for their own handlers, which web.mjs lists.
    const deps = packages.of(file);
    if (!deps.includes('next') && (isPages ? isAstro(deps) : isRemix(deps))) continue;
    const { url, folder } = urlOf(file, isPages, known);
    let route;
    let sources = [];
    let signed = false;
    try {
      route = read(file, isPages);
      for (const { ast } of route.modules) {
        sources.push(...importSources(ast));
        signed ||= readsSignatureHeader(ast);
      }
    } catch { route = { unparsed: true, unresolved: false, handlers: [] }; }
    if (route.unparsed) sources = textImportSources(readText(ctx, file) ?? '');

    const areas = areasOf(sources, signed || /webhook|hooks/i.test(url));
    const handlers = [...route.handlers];
    // A route file VSG cannot list the methods of is still an entry point, so it is listed once as ANY.
    let detail = {};
    if (route.unparsed) detail = { unparsed: true };
    else if (!isPages && (route.unresolved || !handlers.length)) detail = { unresolved: true };
    if (detail.unparsed || detail.unresolved || !handlers.length) handlers.push({ method: 'ANY', line: 1 });

    for (const { method, line } of handlers) add(method, url, folder, file, line, areas, method === 'ANY' ? detail : {});
  }

  for (const r of [...webRoutes(ctx, files, skip, packages), ...expressRoutes(ctx, files, skip, packages)]) {
    const text = readText(ctx, r.file) ?? '';
    const parsed = parseSource(text, r.file);
    const sources = parsed ? importSources(parsed.ast) : textImportSources(text);
    const signed = (parsed && readsSignatureHeader(parsed.ast)) || /webhook/i.test(r.url);
    add(r.method, r.url, r.folder, r.file, r.line, areasOf(sources, signed), r.detail ?? {});
  }
  for (const r of rpcRoutes(ctx, files, skip)) add(r.method, r.url, r.folder, r.file, r.line, r.areas, r.detail);
  return out.sort((a, b) => byCodePoint(a.id, b.id));
}
