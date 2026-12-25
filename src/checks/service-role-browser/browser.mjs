// Which code ships to the browser. Shared by service-role-browser and ai-key-browser (both specs use the same meaning).
// Reads source text and syntax trees only. Only files that import (directly or up to three levels up) a file that matters are parsed.
import path from 'node:path';
import { directivesOf, dottedName, isFunction, parseSource, unwrap, walk } from '../_lib/js-ast.mjs';
import { projectFor } from '../_lib/resolve.mjs';
import { isDeclarationFile, isTestPath } from '../_lib/test-files.mjs';
import { isCall } from './trace.mjs';

const SOURCE = /\.(?:[cm]?[jt]s|[jt]sx|vue|svelte)$/i;
const SFC = /\.(?:vue|svelte)$/i;
const SERVER_DIR = /(?:^|\/)(?:api|server|servers|backend|functions|scripts|worker|workers|lambda|netlify|\.server)\//;
const SERVER_NAMED = /(?:^|\/)(?:app\/api|pages\/api|lib\/server|supabase\/functions)\/|(?:^|\/)server\/|(?:^|\/)scripts\/|(?:^|\/)route\.[^/]+$|\.server\.[^/]+$|(?:^|\/)\.server\/|\+(?:api|server)\.[^/]+$|(?:^|\/)\+(?:page|layout)\.server\.[^/]+$|(?:^|\/)(?:middleware|instrumentation)\.[cm]?[jt]s$/;
const CONFIG_FILE = /(?:^|\/)(?:[\w.-]+\.config|gatsby-(?:node|config|ssr))\.[cm]?[jt]s$/;
const CLIENT_HOOKS = /\buse(?:State|Effect|Ref|Context|Reducer)\b/;
const HOOK_NAMES = /^(?:React\.)?use(?:State|Effect|Ref|Context|Reducer)$/;
const NODE_ONLY = /^(?:node:|(?:fs|fs\/promises|path|http|https|child_process|os|readline|net|cluster|worker_threads)$|express$|fastify$|hono(?:\/|$)|koa$|@hono\/|@nestjs\/|dotenv(?:\/|$))/;
const META_FRAMEWORK = /^(?:astro|nuxt|@sveltejs\/kit|@remix-run\/(?:node|react|serve|dev|cloudflare)|@react-router\/(?:node|dev|serve|cloudflare)|@tanstack\/(?:react-)?start)$/;
// also the address of a web worker: new Worker(new URL('./x', import.meta.url))
const SPECIFIER = /(?:\bfrom\s*|\bimport\s*\(\s*|\brequire\s*\(\s*|\bimport\s+|Worker\s*\(\s*new\s+URL\s*\(\s*)(['"`])([^'"`\n\r]+)\1/g;
const EVENT_HANDLER = /\son[A-Z]\w*=\{/;
const WEB_WORKER = /\bself\s*\.\s*(?:onmessage\b|postMessage\s*\(|addEventListener\s*\(\s*['"]message['"])|\bimportScripts\s*\(/;
const UI_DEPS = ['react', 'vue', 'expo', 'react-native', 'preact', 'solid-js', 'vite', '@angular/core', 'react-scripts', 'parcel'];
const SERVER_FRAMEWORKS = ['express', 'fastify', 'hono', 'koa', '@nestjs/core'];
// build tools that do honour a "use server" line
const SERVER_ACTION_DEPS = ['next', 'waku', '@vitejs/plugin-rsc', 'react-server-dom-webpack', 'react-server-dom-vite'];
const TYPE_ONLY_NODE = (type) => type.startsWith('TS') && !/^TS(?:AsExpression|SatisfiesExpression|NonNullExpression|TypeAssertion|InstantiationExpression|EnumDeclaration|EnumMember|ModuleDeclaration|ModuleBlock|ExportAssignment|ParameterProperty)$/.test(type);

const has = (deps, ...names) => names.some((n) => deps.has(n));
const byName = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
export const sorted = (items) => [...items].sort(byName);

const views = new WeakMap();

export function browserView(ctx) {
  if (!views.has(ctx)) views.set(ctx, create(ctx));
  return views.get(ctx);
}

function create(ctx) {
  const project = projectFor(ctx);
  // Build output and tool caches are already left out (and listed) by the project walk; only real test files are left out here.
  const files = sorted(project.files).filter((f) => SOURCE.test(f) && !isTestPath(f) && !isDeclarationFile(f));
  const unreadable = [];
  for (const f of files) if (project.text(f) === null) unreadable.push(f);
  const text = (f) => project.text(f) ?? '';

  const modules = new Map();
  const failed = new Set();
  /** The Program node of a file, or null when it cannot be parsed. Vue and Svelte files give their script blocks. */
  const program = (file) => {
    if (!modules.has(file)) {
      let found = null;
      if (SFC.test(file)) {
        const source = text(file);
        let script = '';
        let at = 0;
        for (const m of source.matchAll(/(<script\b[^>]*>)([\s\S]*?)<\/script>/gi)) {
          const start = m.index + m[1].length;
          // keep line numbers: everything outside the script blocks becomes line breaks
          script += source.slice(at, start).replace(/[^\n]/g, '') + m[2];
          at = start + m[2].length;
        }
        found = parseSource(script, 'script.ts')?.ast.program ?? null;
      } else {
        found = project.load(file)?.program ?? null;
      }
      if (!found) failed.add(file);
      modules.set(file, found);
    }
    return modules.get(file);
  };

  // ---- packages ----
  const manifests = new Map();
  const dependencies = (dir) => {
    const file = dir === '.' ? 'package.json' : `${dir}/package.json`;
    if (!manifests.has(file)) {
      let deps = null;
      if (project.files.has(file)) {
        try {
          const data = JSON.parse(project.text(file).replace(/^\uFEFF/, ''));
          deps = new Set([...Object.keys(data.dependencies ?? {}), ...Object.keys(data.devDependencies ?? {})]);
        } catch { deps = null; }
      }
      manifests.set(file, deps);
    }
    return manifests.get(file);
  };
  const manifestDirs = [...project.files].filter((f) => f === 'package.json' || f.endsWith('/package.json')).map((f) => path.posix.dirname(f));
  const anyNext = () => manifestDirs.some((dir) => dependencies(dir)?.has('next'));
  const packages = new Map();
  /** What the package a file belongs to is made of: { dir, next, meta, nuxt, kit, start, browser, spa, useServer, deps }. */
  const packageOf = (file) => {
    const start = path.posix.dirname(file);
    if (!packages.has(start)) {
      let deps = new Set();
      let dir = start;
      for (; ; dir = path.posix.dirname(dir)) {
        const found = dependencies(dir);
        if (found?.size) { deps = found; break; }
        if (dir === '.') break;
      }
      // a workspace app whose framework is declared once, in the root package.json
      const own = [...deps].some((d) => UI_DEPS.includes(d) || SERVER_FRAMEWORKS.includes(d) || d === 'next' || META_FRAMEWORK.test(d));
      const inside = dir === '.' ? '' : `${dir}/`;
      if (!own && dir !== '.' && [...project.files].some((f) => f.startsWith(inside) && (/\.(?:[jt]sx|vue|svelte)$/i.test(f) || f === `${inside}index.html`))) {
        deps = new Set([...deps, ...(dependencies('.') ?? [])]);
      }
      const next = deps.has('next');
      const meta = [...deps].some((d) => META_FRAMEWORK.test(d));
      const ui = has(deps, ...UI_DEPS) || (deps.has('svelte') && deps.has('vite'));
      const serverOnlyApp = has(deps, ...SERVER_FRAMEWORKS) && !has(deps, 'react-dom', 'vite', 'expo', 'react-native', 'react-scripts', 'vue', 'svelte', 'parcel', 'webpack', '@angular/core');
      // a single-page app whose bundle starts in src/: a file outside src/ and public/ ships only when something in them imports it
      const index = project.files.has(`${inside}index.html`) ? project.text(`${inside}index.html`) ?? '' : '';
      const spa = /<script\b[^>]*\bsrc\s*=\s*["'](?:\.?\/)?src\//i.test(index) || has(deps, 'react-scripts', '@angular/core');
      packages.set(start, {
        dir: inside, next, meta, nuxt: deps.has('nuxt'), kit: deps.has('@sveltejs/kit'),
        start: has(deps, '@tanstack/start', '@tanstack/react-start'),
        browser: !next && !meta && ui && !serverOnlyApp, spa,
        useServer: has(deps, ...SERVER_ACTION_DEPS) || (!ui && !meta && anyNext()),
        serverFramework: has(deps, ...SERVER_FRAMEWORKS), deps,
      });
    }
    return packages.get(start);
  };

  let pageScripts = null;
  /** Scripts that an HTML file of the project loads: they are browser code whatever the packages say. */
  const loadedByPage = (file) => {
    if (!pageScripts) {
      pageScripts = new Set();
      for (const page of sorted(project.files).filter((f) => /\.html?$/i.test(f) && !isTestPath(f))) {
        const dir = path.posix.dirname(page);
        for (const m of (project.text(page) ?? '').matchAll(/<script\b[^>]*\bsrc\s*=\s*["']([^"'?#]+)/gi)) {
          if (/^(?:[a-z]+:)?\/\//i.test(m[1])) continue;
          const bare = m[1].replace(/^\//, '');
          for (const hit of [path.posix.join(dir, bare), path.posix.join(dir, 'public', bare)]) if (project.files.has(hit)) pageScripts.add(hit);
        }
      }
    }
    return pageScripts.has(file);
  };

  // ---- what one file is ----
  const facts = new Map();
  const about = (file) => {
    if (!facts.has(file)) {
      const source = text(file);
      const ast = program(file);
      const directives = ast ? directivesOf(ast) : [];
      const imports = [...source.matchAll(SPECIFIER)].map((m) => m[2]);
      const pkg = packageOf(file);
      const serverOnly = ast ? ast.body.some((s) => s.type === 'ImportDeclaration' && s.source.value === 'server-only') : /^\s*import\s+['"]server-only['"]/m.test(source);
      let hooks = false;
      if (ast && CLIENT_HOOKS.test(source)) walk(ast, (n) => { if (!hooks && isCall(n) && HOOK_NAMES.test(dottedName(n.callee) ?? '')) hooks = true; return !hooks; });
      let worker = false;
      for (const s of ast?.body ?? []) {
        if (s.type === 'ExportDefaultDeclaration' && s.declaration.type === 'ObjectExpression') worker ||= s.declaration.properties.some((p) => (p.key?.name === 'fetch' || p.key?.name === 'scheduled') && (p.params ?? p.value?.params)?.length);
      }
      const webWorker = !worker && !imports.some((x) => NODE_ONLY.test(x)) && (/\.worker\.[cm]?[jt]s$/i.test(file) || WEB_WORKER.test(source));
      const defaultExport = Boolean(ast?.body.some((s) => s.type === 'ExportDefaultDeclaration' || (s.type === 'ExportNamedDeclaration' && s.specifiers.some((x) => x.exported?.name === 'default'))));
      const handlers = /\.[jt]sx$/i.test(file) && EVENT_HANDLER.test(source);
      const clientRoute = pkg.start && /\bcreate(?:Lazy)?(?:FileRoute|RootRoute\w*|LazyFileRoute)\b/.test(source);
      facts.set(file, {
        webWorker, defaultExport, handlers, clientRoute,
        useClient: directives.includes('use client'),
        useServer: directives.includes('use server') && pkg.useServer,
        serverOnly,
        hooks,
        nodeOnly: imports.some((s) => NODE_ONLY.test(s)) || /^#!|\bDeno\.serve\b|\bprocess\.argv\b|\.listen\s*\(/.test(source) || worker,
        pkg,
      });
    }
    return facts.get(file);
  };

  /** True when the framework itself sends this file to the browser, whatever it contains. */
  const shippedByFramework = (file, f) => {
    const { pkg } = f;
    const inside = file.slice(pkg.dir.length);
    if (pkg.next && /(?:^|\/)pages\/(?!api\/|_document\.)/.test(file) && f.defaultExport) return true;
    if (pkg.meta && /(?:^|\/)app\/(?:routes\/|root\.)/.test(file) && f.defaultExport) return true;
    if (pkg.nuxt && /^(?:app\/|src\/)?(?:(?:composables|plugins|utils|stores|middleware|layouts|pages|components)\/|app\.vue$)/.test(inside)) return true;
    if (pkg.kit && /(?:^|\/)\+(?:page|layout)\.[cm]?[jt]s$/.test(file)) return true;
    if (f.clientRoute) return true;
    // an island or a component of a framework with its own server: it has something only a browser can run
    return pkg.meta && !pkg.next && /(?:^|\/)components\//.test(file) && f.handlers;
  };

  /** 'strong' or 'weak' when the file is browser code on its own, else null. Weak: only the "not a Next.js project" rule says so. */
  const rootKind = (file) => {
    const f = about(file);
    if (f.serverOnly || f.useServer) return null;
    if (f.useClient || SFC.test(file) || f.webWorker) return 'strong';
    if (SERVER_NAMED.test(file)) return null;
    // files served as they are
    if (/(?:^|\/)public\/.*\.[cm]?js$/i.test(file) || loadedByPage(file)) return 'strong';
    if (shippedByFramework(file, f)) return 'strong';
    if (f.hooks && /(?:^|\/)(?:components|hooks)\/|(?:^|\/)app\/(?:.*\/)?page\.[^/]+$|(?:^|\/)pages\/|(?:^|\/)app\/(?:routes\/|root\.)/.test(file)) return 'strong';
    if (!f.pkg.browser || SERVER_DIR.test(file) || CONFIG_FILE.test(file) || f.nodeOnly) return null;
    if (outsideBundle(file)) return null;
    return /\.[jt]sx$/i.test(file) || f.hooks ? 'strong' : 'weak';
  };

  const outsideBundle = (file) => {
    const { pkg } = about(file);
    return pkg.spa && !/^(?:src|public)\//.test(file.slice(pkg.dir.length));
  };

  /** True for a module that never ships to a browser today and that no browser file is meant to import. */
  const isServerPlace = (file) => {
    const f = about(file);
    if (f.serverOnly || f.useServer || f.nodeOnly || SERVER_NAMED.test(file) || SERVER_DIR.test(file) || CONFIG_FILE.test(file)) return true;
    if (f.pkg.browser && outsideBundle(file)) return true;
    return !f.pkg.next && !f.pkg.meta && !f.pkg.browser && !f.useClient;
  };

  // ---- code that the framework removes from the browser bundle ----
  const serverData = new Map();
  /** { functions: Set of nodes, used: names used in browser code, serverUsed: names used only on the server side of the file } */
  const split = (file) => {
    if (!serverData.has(file)) {
      const ast = program(file);
      const pkg = packageOf(file);
      const names = pkg.next && /(?:^|\/)pages\/(?!api\/)/.test(file) ? /^(?:getServerSideProps|getStaticProps|getStaticPaths)$/
        : pkg.meta && /(?:^|\/)app\/(?:routes\/|root\.)/.test(file) ? /^(?:loader|action)$/ : null;
      const functions = new Set();
      for (const s of (names && ast?.body) || []) {
        if (s.type !== 'ExportNamedDeclaration' || !s.declaration) continue;
        if (s.declaration.id && names.test(s.declaration.id.name)) functions.add(s.declaration);
        for (const d of s.declaration.declarations ?? []) if (names.test(d.id.name ?? '')) functions.add(d);
      }
      // TanStack Start: the body of a server function and the server handlers of a route are removed from the browser bundle
      if (pkg.start && ast) {
        walk(ast, (n) => {
          if (isCall(n) && n.callee.property?.name === 'handler' && /\bcreateServer(?:Fn|OnlyFn)\b/.test(text(file).slice(n.start, n.arguments[0]?.start ?? n.end))) n.arguments.forEach((a) => functions.add(a));
          if (isCall(n) && n.callee.type === 'CallExpression' && /^create(?:File|Root\w*)Route$/.test(n.callee.callee.name ?? '')) {
            for (const p of n.arguments[0]?.properties ?? []) if (p.key?.name === 'server') functions.add(p);
          }
          return true;
        });
      }
      const refs = []; // every value use of a name: { name, ancestors }
      if (ast) {
        walk(ast, (n, ancestors) => {
          if (n.type === 'ImportDeclaration' || TYPE_ONLY_NODE(n.type)) return false;
          if (n.type !== 'Identifier' && n.type !== 'JSXIdentifier') return true;
          const parent = ancestors[ancestors.length - 1];
          if ((parent?.type === 'MemberExpression' || parent?.type === 'OptionalMemberExpression') && parent.property === n && !parent.computed) return true;
          if (parent?.type === 'ObjectProperty' && parent.key === n && !parent.computed && !parent.shorthand) return true;
          if ((parent?.type === 'VariableDeclarator' || parent?.type === 'FunctionDeclaration') && parent.id === n) return true;
          refs.push({ name: n.name, node: n, ancestors: ancestors.slice() });
          return true;
        });
      }
      const inServer = (ref) => ref.ancestors.some((a) => functions.has(a)) || functions.has(ref.node);
      // a helper of the same file that only server code calls is removed with it
      for (let grew = functions.size > 0; grew;) {
        grew = false;
        for (const s of ast.body) {
          const declared = s.type === 'FunctionDeclaration' ? [[s.id?.name, s]] : s.type === 'VariableDeclaration' ? s.declarations.map((d) => [d.id.name, d]) : [];
          for (const [name, node] of declared) {
            if (!name || functions.has(node)) continue;
            const uses = refs.filter((r) => r.name === name && !r.ancestors.includes(node));
            if (uses.length && uses.every(inServer)) { functions.add(node); grew = true; }
          }
        }
      }
      const used = new Set();
      const serverUsed = new Set();
      for (const ref of refs) (inServer(ref) ? serverUsed : used).add(ref.name);
      serverData.set(file, { functions, used, serverUsed });
    }
    return serverData.get(file);
  };

  /**
   * Where a node inside a file runs: 'server' (removed from the browser bundle, or an inline server action), 'guarded' (behind a
   * "typeof window" test) or 'file' (wherever the file runs).
   */
  const placeOf = (file, node, ancestors) => {
    const { functions, used, serverUsed } = split(file);
    const chain = [...ancestors, node];
    const actions = packageOf(file).useServer;
    if (chain.some((a) => functions.has(a) || (actions && isFunction(a) && directivesOf(a).includes('use server')))) return 'server';
    const holder = ancestors.find((a) => a.type === 'VariableDeclarator');
    if (functions.size && holder?.id.name && !ancestors.some(isFunction) && serverUsed.has(holder.id.name) && !used.has(holder.id.name)) return 'server';
    for (let i = 0; i < chain.length - 1; i++) {
      const a = chain[i];
      if (a.type !== 'IfStatement' && a.type !== 'ConditionalExpression') continue;
      let windowTest = false;
      walk(a.test, (x) => { if (x.type === 'UnaryExpression' && x.operator === 'typeof' && x.argument.name === 'window') windowTest = true; });
      if (windowTest) return 'guarded';
    }
    return 'file';
  };

  // ---- the import graph ----
  const resolved = new Map();
  const resolve = (from, specifier) => {
    const source = specifier.replace(/\?.*$/, ''); // import Worker from './x?worker'
    const key = `${path.posix.dirname(from)}\u0000${source}`;
    if (!resolved.has(key)) {
      let hit = project.resolve(from, source).file ?? null;
      if (!hit && source.startsWith('.') && SFC.test(source)) {
        const target = path.posix.join(path.posix.dirname(from), source);
        hit = project.files.has(target) ? target : null;
      }
      resolved.set(key, hit);
    }
    return resolved.get(key);
  };

  let importers = null;
  /** target file -> files whose text names it in an import. A cheap first pass; edges() confirms from the syntax tree. */
  const importersOf = (file) => {
    if (!importers) {
      importers = new Map();
      for (const from of files) {
        for (const m of text(from).matchAll(SPECIFIER)) {
          const to = resolve(from, m[2]);
          if (!to || to === from) continue;
          if (!importers.has(to)) importers.set(to, new Set());
          importers.get(to).add(from);
        }
      }
    }
    return sorted(importers.get(file) ?? []);
  };

  const edgeCache = new Map();
  /** What a file really pulls into a bundle: [{ to, names: Set | '*', reexport: exported name | '*' | null }]. */
  const edges = (file) => {
    if (!edgeCache.has(file)) {
      const out = [];
      const ast = program(file);
      const typed = /\.(?:tsx?|mts|cts)$/i.test(file);
      const add = (source, names, reexport = null) => {
        const to = typeof source === 'string' ? resolve(file, source) : null;
        if (to) out.push({ to, names, reexport });
      };
      if (ast) {
        const { used, serverUsed } = split(file);
        for (const s of ast.body) {
          if (s.type === 'ImportDeclaration') {
            if (s.importKind === 'type') continue;
            const specs = s.specifiers.filter((x) => x.importKind !== 'type');
            if (s.specifiers.length && !specs.length) continue;
            // an import that only types use, or only server data functions use, is removed from the browser bundle
            if (specs.length && specs.every((x) => !used.has(x.local.name) && (typed || serverUsed.has(x.local.name)))) continue;
            const names = !specs.length || specs.some((x) => x.type === 'ImportNamespaceSpecifier') ? '*'
              : new Set(specs.map((x) => (x.type === 'ImportDefaultSpecifier' ? 'default' : x.imported.name ?? x.imported.value)));
            add(s.source.value, names);
          } else if (s.type === 'ExportNamedDeclaration' && s.source && s.exportKind !== 'type') {
            for (const x of s.specifiers) {
              if (x.exportKind === 'type') continue;
              const local = x.local?.name ?? x.local?.value;
              add(s.source.value, local ? new Set([local]) : '*', x.exported.name ?? x.exported.value);
            }
          } else if (s.type === 'ExportAllDeclaration' && s.exportKind !== 'type') {
            add(s.source.value, '*', s.exported?.name ?? '*');
          }
        }
        if (/\b(?:import|require)\s*\(|Worker\s*\(/.test(text(file))) {
          walk(ast, (n) => {
            if (n.type === 'NewExpression' && /Worker$/.test(n.callee.name ?? '') && n.arguments[0]?.type === 'NewExpression' && n.arguments[0].callee.name === 'URL') add(n.arguments[0].arguments[0]?.value, '*');
            else if (n.type === 'ImportExpression') add(n.source.value, '*');
            else if (n.type === 'CallExpression' && (n.callee.type === 'Import' || n.callee.name === 'require')) add(unwrap(n.arguments[0])?.value, '*');
            return !TYPE_ONLY_NODE(n.type);
          });
        }
      }
      edgeCache.set(file, out);
    }
    return edgeCache.get(file);
  };

  /** Every file that imports a target, directly or through others, nearest first. Read from the text alone: nothing is parsed here. */
  const above = (target) => {
    const seen = new Set([target]);
    const out = [];
    let frontier = [target];
    while (frontier.length) {
      const found = [];
      for (const file of frontier) for (const from of importersOf(file)) if (!seen.has(from)) { seen.add(from); found.push(from); }
      out.push(...found);
      frontier = found;
    }
    return out;
  };

  // a plain module that only server files import is not browser code just because its folder is not called "server"
  const serverSide = new Map();
  const onlyServerImports = (file) => {
    if (!serverSide.has(file)) {
      serverSide.set(file, false); // stops an import cycle
      const from = about(file).pkg.serverFramework ? importersOf(file) : [];
      serverSide.set(file, from.length > 0 && from.every((f) => isServerPlace(f) || (rootKind(f) === 'weak' && onlyServerImports(f))));
    }
    return serverSide.get(file);
  };
  const startsBrowser = (file, kind) => rootKind(file) === kind && !(kind === 'weak' && onlyServerImports(file));

  /**
   * For each target file: { browser, via, unparsedImporter }. browser: the file ships to the browser. via: the browser file that brings it
   * in (null when the file is browser code on its own). unparsedImporter: a file that imports it and could not be parsed.
   */
  const judge = (targets) => {
    const level = new Set(targets);
    for (const target of targets) for (const file of above(target)) level.add(file);
    const scope = sorted(level);
    const reached = new Map(); // file -> { via }, for the targets found
    const visited = new Map(); // file -> names already followed, or '*'
    const missing = new Set();
    for (const target of sorted(targets)) {
      if (startsBrowser(target, 'strong') || startsBrowser(target, 'weak')) reached.set(target, { via: null });
      else missing.add(target);
    }
    const spread = (root) => {
      const queue = [{ file: root, wanted: '*' }];
      for (let i = 0; i < queue.length && missing.size; i++) {
        const { file, wanted } = queue[i];
        const before = visited.get(file);
        const covered = before && (before === '*' || (wanted !== '*' && [...wanted].every((n) => before.has(n))));
        if (covered) continue;
        visited.set(file, !before ? wanted : wanted === '*' ? '*' : new Set([...before, ...wanted]));
        if (missing.delete(file)) reached.set(file, { via: file === root ? null : root });
        for (const edge of edges(file)) {
          if (!level.has(edge.to) || about(edge.to).useServer) continue;
          // through a barrel file, follow only what the importer asked for
          if (edge.reexport && wanted !== '*') {
            if (edge.reexport !== '*' && !wanted.has(edge.reexport)) continue;
            if (edge.reexport === '*' && ![...wanted].some((n) => project.exported(edge.to, n).type !== 'none')) continue;
          }
          queue.push({ file: edge.to, wanted: edge.reexport === '*' ? wanted : edge.names });
        }
      }
    };
    // browser files first and plain modules second, so that a finding names a component; stop as soon as every target is reached
    for (const kind of ['strong', 'weak']) {
      for (const file of scope) {
        if (!missing.size) break;
        if (startsBrowser(file, kind)) spread(file);
      }
    }
    return new Map(sorted(targets).map((t) => {
      const hit = reached.get(t);
      return [t, { browser: Boolean(hit), via: hit?.via ?? null, unparsedImporter: hit ? null : above(t).find((f) => !program(f)) ?? null }];
    }));
  };

  // ---- a file that no longer handles a key at all ----
  /**
   * True when this browser file hands its work to the app's own server: it calls a relative address or uses useChat, or (only
   * when `serverHasIt`: the server code of the project does the sensitive work) imports a server action or calls a backend whose
   * address is a setting. And neither it nor anything it pulls into the bundle matches `handles`. This is what lets a retest
   * confirm a repair that moved the work to the server.
   */
  const handsOver = (file, handles, serverHasIt) => {
    // the cheap look first, so that nothing is parsed for a file that asks no server for anything
    const source = text(file);
    const own = /\b(?:fetch|\$fetch|axios(?:\.\w+)?)\s*\(\s*['"`]\/(?!\/)|\buse(?:Chat|Completion)\b/.test(source);
    const backend = serverHasIt && /\b(?:fetch|axios(?:\.\w+)?)\s*\(\s*(?:`\$\{\s*)?(?:process\.env|import\.meta\.env)\./.test(source);
    const mayUseAction = serverHasIt && [...source.matchAll(SPECIFIER)].some((m) => {
      const to = resolve(file, m[2]);
      return to && /['"]use server['"]/.test(text(to));
    });
    if (!own && !backend && !mayUseAction) return false;
    if (!rootKind(file)) return false;
    const seen = new Set([file]);
    const queue = [file];
    let action = false;
    for (let i = 0; i < queue.length; i++) {
      if (!program(queue[i]) || handles(text(queue[i]))) return false;
      for (const edge of edges(queue[i])) {
        if (about(edge.to).useServer) { if (queue[i] === file) action = true; continue; }
        if (!seen.has(edge.to)) { seen.add(edge.to); queue.push(edge.to); }
      }
    }
    return own || backend || (serverHasIt && action);
  };

  const view = { project, files, text, program, about, judge, placeOf, resolve, isServerPlace, handsOver, unreadable, failed };
  return view;
}

/** A read of a setting whose name says it is a secret (an anon or publishable key is meant to be public). */
export const SECRET_SETTING = /(?:process\.env|import\.meta\.env)\s*(?:\.|\[\s*['"])(?![A-Za-z0-9_]*(?:ANON|PUBLISHABLE))[A-Za-z0-9_]*(?:KEY|TOKEN|SECRET)|['"](?:\$env\/[^'"]*|@env)['"]/i;

/** Walks a file's syntax tree, giving each node its ancestors from the Program down (what trace.mjs expects as scope). */
export function visit(program, fn) {
  walk(program, (node, ancestors) => fn(node, ancestors.slice()));
}

export const CDN = /^(?:npm:|https:\/\/(?:esm\.sh\/(?:v\d+\/)?|esm\.run\/|cdn\.jsdelivr\.net\/npm\/|unpkg\.com\/|cdn\.skypack\.dev\/))/;

/** The package name a specifier stands for, also for "npm:" and the common script-hosting addresses. */
export function packageName(source) {
  const clean = String(source).replace(CDN, '');
  const parts = clean.split('/');
  const name = clean.startsWith('@') ? `${parts[0]}/${(parts[1] ?? '').split(/[@?]/)[0]}` : parts[0].split(/[@?]/)[0];
  return name;
}

/** Names a file imports from packages: local name -> { pkg, imported } ('*' for a namespace). */
export function packageImports(program) {
  const out = new Map();
  for (const s of program.body) {
    if (s.type === 'ImportDeclaration' && s.importKind !== 'type') {
      for (const spec of s.specifiers) {
        if (spec.importKind === 'type') continue;
        const imported = spec.type === 'ImportDefaultSpecifier' ? 'default' : spec.type === 'ImportNamespaceSpecifier' ? '*' : spec.imported.name ?? spec.imported.value;
        out.set(spec.local.name, { pkg: packageName(s.source.value), imported });
      }
    }
  }
  walk(program, (n) => {
    if (n.type !== 'VariableDeclarator') return;
    const init = unwrap(n.init);
    const call = init?.type === 'ImportExpression' || (init?.type === 'CallExpression' && (init.callee.type === 'Import' || init.callee.name === 'require'));
    const source = call ? (init.source ?? init.arguments[0])?.value : null;
    if (!source) return;
    if (n.id.type === 'Identifier') out.set(n.id.name, { pkg: packageName(source), imported: '*' });
    else for (const p of n.id.properties ?? []) if (p.value?.type === 'Identifier') out.set(p.value.name, { pkg: packageName(source), imported: p.key.name ?? p.key.value });
  });
  return out;
}
