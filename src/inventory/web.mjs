// route items outside Next.js route files: SvelteKit, Nuxt, Astro, Remix, pages with getServerSideProps, middleware and Supabase
// Edge Functions. Each is a file whose place or exports make it a public entry point. Returns [{ method, url, folder, file, line }].
import { parseSource } from '../checks/_lib/js-ast.mjs';
import { readText } from '../checks/_lib/source.mjs';
import { isReferenceCopy } from '../checks/supabase-static/index.mjs';
import { byCodePoint, isTestFile } from './common.mjs';

const METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'];
const CODE = /\.(?:[cm]?[jt]s|[jt]sx)$/i;

export const isRemix = (deps) => deps.some((d) => /^(?:@remix-run\/|@react-router\/)/.test(d));
export const isAstro = (deps) => deps.includes('astro');

/** { names: Map(export name -> line), star: true when `export * from` hides more, parsed: false when the file cannot be parsed } */
function exportsOf(text, file) {
  const names = new Map();
  const parsed = parseSource(text, file);
  if (!parsed) return { names, star: false, parsed: false };
  let star = false;
  const add = (name, node) => { if (name && !names.has(name)) names.set(name, node.loc?.start?.line ?? 1); };
  const bound = (id, node) => {
    if (!id) return;
    if (id.type === 'Identifier') add(id.name, node);
    else if (id.type === 'ObjectPattern') for (const p of id.properties) bound(p.type === 'RestElement' ? p.argument : p.value, node);
  };
  for (const s of parsed.ast.program.body) {
    if (s.exportKind === 'type') continue;
    if (s.type === 'ExportDefaultDeclaration') add('default', s);
    else if (s.type === 'ExportAllDeclaration') star = true;
    else if (s.type === 'ExportNamedDeclaration') {
      if (s.declaration?.type === 'VariableDeclaration') for (const d of s.declaration.declarations) bound(d.id, d);
      else bound(s.declaration?.id, s);
      for (const spec of s.specifiers) if (spec.exportKind !== 'type') add(spec.exported.name ?? spec.exported.value, s);
    }
  }
  return { names, star, parsed: true };
}

/** The folder above the last-but-nearest `marker` path, and the segments below it. */
function split(file, marker) {
  const at = `/${file}`.indexOf(`/${marker}/`);
  if (at === -1) return null;
  return { folder: file.slice(0, Math.max(0, at - 1)), rest: file.slice(at + marker.length + 1).split('/') };
}
const url = (parts) => `/${parts.filter((p) => p && !/^\(.*\)$/.test(p) && !p.startsWith('@')).join('/')}`;
const noExt = (name) => name.replace(/\.[^.]+$/, '');

export function webRoutes(ctx, files, skip, packages) {
  const out = [];
  const known = new Set(files);
  const push = (file, folder, method, path, line, detail) => out.push({ method, url: path, folder, file, line, ...(detail ? { detail } : {}) });
  const has = (deps, re) => deps.some((d) => re.test(d));
  /** One item per exported handler; ANY when the file cannot be read that far. */
  const handlers = (file, folder, path, pick, { always = false } = {}) => {
    const text = readText(ctx, file);
    if (text === null) return;
    const found = exportsOf(text, file);
    const listed = [];
    for (const [name, line] of found.names) {
      const method = pick(name);
      if (method) listed.push([method, line]);
    }
    for (const [method, line] of listed) push(file, folder, method, path, line);
    if (!found.parsed) push(file, folder, 'ANY', path, 1, { unparsed: true });
    else if (!listed.length && (found.star || always)) push(file, folder, 'ANY', path, 1, { unresolved: true });
  };
  const verb = (name) => (METHODS.includes(name) ? name : null);

  for (const file of [...files].sort(byCodePoint)) {
    if (!CODE.test(file) || isTestFile(file) || skip(file)) continue;
    const name = file.slice(file.lastIndexOf('/') + 1);
    const deps = packages.of(file);

    const edge = /^(.*?)(?:^|\/)supabase\/functions\/([^/_][^/]*)\/index\.[cm]?[jt]sx?$/.exec(file);
    if (edge) {
      const folder = edge[1];
      if (!isReferenceCopy(`${folder ? `${folder}/` : ''}supabase/migrations`)) push(file, folder, 'ANY', `/functions/v1/${edge[2]}`, 1);
      continue;
    }

    const svelte = /^\+(server|page\.server|layout\.server)\.[cm]?[jt]s$/.exec(name);
    const kit = svelte && split(file, 'routes');
    if (kit) {
      const folder = kit.folder.replace(/(?:^|\/)src$/, '');
      const path = url(kit.rest.slice(0, -1));
      // In +page.server, load answers a GET and the form actions answer a POST.
      if (svelte[1] === 'server') handlers(file, folder, path, (n) => verb(n) ?? (n === 'fallback' ? 'ANY' : null), { always: true });
      else handlers(file, folder, path, (n) => (n === 'load' ? 'GET' : n === 'actions' ? 'POST' : null));
      continue;
    }

    const nitro = split(file, 'server');
    if (nitro && ['api', 'routes', 'middleware'].includes(nitro.rest[0]) && nitro.rest.length > 1
      && (has(deps, /^(?:nuxt|nitropack|h3)$/) || /defineEventHandler|eventHandler\(/.test(readText(ctx, file) ?? ''))) {
      const rest = [...nitro.rest];
      const m = /^(.*?)(?:\.(get|post|put|patch|delete|head|options))?\.[cm]?[jt]s$/i.exec(rest.pop());
      if (!m) continue;
      if (m[1] !== 'index') rest.push(m[1]);
      const middleware = rest[0] === 'middleware';
      push(file, nitro.folder, m[2]?.toUpperCase() ?? 'ANY', url(rest[0] === 'routes' || middleware ? rest.slice(1) : rest), 1, middleware ? { middleware: true } : undefined);
      continue;
    }

    const astro = isAstro(deps) && split(file, 'src/pages');
    if (astro) {
      const rest = [...astro.rest];
      const last = noExt(rest.pop());
      if (last !== 'index') rest.push(last);
      handlers(file, astro.folder, url(rest), (n) => verb(n.toUpperCase() === 'DEL' ? 'DELETE' : n.toUpperCase()) ?? (n === 'ALL' || n === 'all' ? 'ANY' : null));
      continue;
    }

    const remix = isRemix(deps) && (split(file, 'app/routes') ?? (/(?:^|\/)app\/root\.[jt]sx?$/.test(file) ? { folder: file.replace(/\/?app\/root\.[jt]sx?$/, ''), rest: [] } : null));
    if (remix) {
      const rest = [...remix.rest];
      if (rest.length) rest[rest.length - 1] = noExt(rest.at(-1));
      if (rest.length > 1 && (rest.at(-1) === 'route' || rest.at(-1) === 'index')) rest.pop();
      const parts = rest.flatMap((p) => p.split('.')).filter((p) => p !== 'index' && !p.startsWith('_')).map((p) => p.replace(/_$/, ''));
      handlers(file, remix.folder, url(parts), (n) => (n === 'loader' ? 'GET' : n === 'action' ? 'POST' : null));
      continue;
    }

    const page = split(file, 'pages');
    const text = page && page.rest[0] !== 'api' ? readText(ctx, file) : null;
    if (text?.includes('getServerSideProps')) {
      const line = exportsOf(text, file).names.get('getServerSideProps');
      if (line !== undefined) {
        const rest = [...page.rest];
        const last = noExt(rest.pop());
        if (last !== 'index') rest.push(last);
        push(file, page.folder.replace(/(?:^|\/)src$/, ''), 'GET', url(rest), line, { page: true });
        continue;
      }
    }

    // Code that runs in front of every request. Only at the root of a package, where the framework looks for it.
    const front = /^(.*?)(?:^|\/)(?:src\/)?(middleware|proxy|hooks\.server)\.[cm]?[jt]s$/.exec(file);
    if (front && (!front[1] || known.has(`${front[1]}/package.json`))) {
      const runs = front[2] === 'hooks.server' ? has(deps, /^@sveltejs\/kit$/) : front[2] === 'proxy' ? has(deps, /^next$/) : has(deps, /^(?:next|astro)$/) || ctx.detection?.nextjs;
      if (runs) push(file, front[1], 'ANY', `(${front[2]})`, 1, { middleware: true });
    }
  }
  return out;
}
