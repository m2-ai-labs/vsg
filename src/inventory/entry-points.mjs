// Entry points VSG cannot list one by one: handlers registered in code, tRPC, GraphQL, Workers, Convex, Firebase rules and jobs.
// Each kind that is found becomes one required area item naming the files, so the review has to open them and account for them.
import { readText } from '../checks/_lib/source.mjs';
import { byCodePoint, importAreas, importSources, isTestFile, item, textImportSources } from './common.mjs';

const SOURCE = /\.(?:[cm]?[jt]s|[jt]sx)$/i;
const MAX_LISTED = 200;
const HTTP_PACKAGE = /^(?:express|fastify|koa|@koa\/router|koa-router|hono|@hono\/.+|restify|@hapi\/hapi|polka|elysia|itty-router|h3|micro|connect|@nestjs\/(?:core|common|platform-.+))$/;
/** A project that declares one of these has a server, so finding no entry point at all means VSG missed it. */
export const SERVER_PACKAGE = /^(?:next|nuxt|nitropack|@sveltejs\/kit|astro|@remix-run\/(?:node|serve|server-runtime|express|cloudflare|react)|@react-router\/(?:node|serve|dev)|@trpc\/server|@apollo\/server|apollo-server.*|graphql-yoga|convex|firebase-functions)$/;
export const isServerPackage = (name) => HTTP_PACKAGE.test(name) || SERVER_PACKAGE.test(name);

const specifier = (sources, re) => sources.some((s) => re.test(s));
const SIGNATURE = /stripe-signature|svix-signature|x-hub-signature|x-signature|constructEvent/i;

/** Which kinds one file registers. `deps` are the packages that apply to it. */
function kindsOf(file, text, sources, deps) {
  const uses = (re) => specifier(sources, re);
  const declares = (re) => deps.some((d) => re.test(d));
  const kinds = [];

  const calls = /\.(?:get|post|put|patch|delete|all|use|route|register|on)\s*(?:<[^>()]*>)?\(/.test(text) || /new\s+(?:Hono|Elysia)\b|\b(?:express|fastify)\s*\(\s*[){]|@(?:Controller|Get|Post|Put|Patch|Delete|WebSocketGateway)\s*\(/.test(text);
  const registered = /\b\w*(?:app|router|server|routes?|fastify|api)\.(?:get|post|put|patch|delete|all|route)\s*(?:<[^>()]*>)?\(\s*['"`]\//i.test(text);
  if ((uses(HTTP_PACKAGE) && calls) || (declares(HTTP_PACKAGE) && registered)
    || (uses(/^(?:node:)?(?:http|https|http2)$/) && /\bcreate(?:Secure)?Server\s*\(/.test(text))
    || /\b(?:Bun|Deno)\.serve\s*\(|new\s+WebSocketServer\s*\(|\bio\.on\(\s*['"]connection['"]/.test(text)
    || (uses(/^firebase-functions/) && /\bon(?:Request|Call)\s*\(/.test(text))) kinds.push('entry-points');

  if (uses(/^@trpc\/server/) || /\b(?:public|protected|admin)Procedure\b|\bt\.procedure\b/.test(text)) kinds.push('entry-points-trpc');

  if (uses(/^(?:@apollo\/server|apollo-server|graphql-yoga|mercurius|type-graphql|nexus$|@pothos\/|@nestjs\/graphql|@graphql-tools\/)/)
    || (declares(/^graphql$/) && /\bresolvers\b|\btypeDefs\b|\bGraphQLObjectType\b/.test(text))) kinds.push('entry-points-graphql');

  if (/\bexport\s+default\b[\s\S]*\b(?:fetch|scheduled|queue)\s*\(\s*\w+(?:\s*:\s*[\w.<>]+)?\s*,\s*env\b/.test(text)
    || (/(?:^|\/)functions\//.test(file) && /\bexport\s+(?:const|(?:async\s+)?function)\s+onRequest/.test(text))) kinds.push('entry-points-workers');

  if (/(?:^|\/)convex\/(?!_generated\/)/.test(file) && declares(/^convex$/) && /\b(?:query|mutation|action|httpAction|internalQuery|internalMutation|internalAction|httpRouter|cronJobs)\s*\(/.test(text)) kinds.push('entry-points-convex');

  if ((uses(/^inngest/) && /createFunction\s*\(/.test(text)) || (uses(/^(?:bullmq|bull|bee-queue|agenda|pg-boss)$/) && /new\s+Worker\s*\(|\.(?:process|work|define)\s*\(/.test(text))
    || uses(/^@trigger\.dev\//) || (uses(/^(?:node-cron|cron|node-schedule|@netlify\/functions)$/) && /\bschedule(?:Job)?\s*\(|new\s+CronJob\s*\(/.test(text))
    || /\binngest\.createFunction\s*\(/.test(text)) kinds.push('entry-points-jobs');
  return kinds;
}

const PYTHON_HANDLER = /^[ \t]*@[\w.]+\.(?:route|get|post|put|patch|delete|websocket)\s*\(\s*f?['"]|\burlpatterns\s*=|\badd_url_rule\s*\(|^[ \t]*@api_view\b/m;
const WRANGLER = /(?:^|\/)wrangler\.(?:toml|jsonc?)$/;

// Things a file can register that are not an Express route: a file with listed routes and none of these needs no entry of its own.
const OTHER_HANDLERS = /\bcreate(?:Secure)?Server\s*\([\s\S]*?=>|\b(?:Bun|Deno)\.serve\s*\(|new\s+WebSocketServer\s*\(|\bio\.on\(|\.use\([^;]*=>|\.on\(\s*['"](?:connection|upgrade)['"]|@Controller\b/;

/** `listed` are the files whose routes are each an item already (express.mjs). */
export function entryPointItems(ctx, files, skip, packages, listed = new Set()) {
  const found = new Map(); // kind -> { files: Set, areas: Set }
  const add = (kind, file, areas = []) => {
    if (!found.has(kind)) found.set(kind, { files: new Set(), areas: new Set() });
    found.get(kind).files.add(file);
    for (const a of areas) found.get(kind).areas.add(a);
  };
  const known = new Set(files);
  for (const file of files) {
    if (isTestFile(file) || skip(file)) continue;
    const name = file.slice(file.lastIndexOf('/') + 1);
    if (WRANGLER.test(file)) {
      const main = /^\s*["']?main["']?\s*[:=]\s*["'](?:\.\/)?([^"']+)["']/m.exec(readText(ctx, file) ?? '')?.[1];
      const at = main ? `${file.slice(0, -name.length)}${main}` : null;
      if (at && known.has(at)) add('entry-points-workers', at);
    } else if (/^(?:firestore|storage)\.rules$|^database\.rules\.json$/.test(name) || (name.endsWith('.rules') && /service\s+(?:cloud\.firestore|firebase\.storage)/.test(readText(ctx, file) ?? ''))) {
      add('entry-points-firestore-rules', file);
    } else if (name === 'vercel.json') {
      if (/"crons"\s*:\s*\[\s*\{/.test(readText(ctx, file) ?? '')) add('entry-points-jobs', file);
    } else if (/\.sql$/i.test(file)) {
      if (/\bcron\.schedule\s*\(/i.test(readText(ctx, file) ?? '')) add('entry-points-jobs', file);
    } else if (file.endsWith('.py')) {
      const text = readText(ctx, file);
      if (text !== null && PYTHON_HANDLER.test(text)) add('entry-points', file);
    } else if (SOURCE.test(file) && !/\.min\.[cm]?js$/i.test(file) && !/(?:^|\/)supabase\/functions\//.test(file)) {
      const text = readText(ctx, file);
      if (text === null) continue;
      const sources = textImportSources(text);
      for (const kind of kindsOf(file, text, sources, packages.of(file)).filter((k) => k !== 'entry-points' || !listed.has(file) || OTHER_HANDLERS.test(text))) add(kind, file, [...importAreas(sources), ...(SIGNATURE.test(text) ? ['webhooks-integrations'] : [])]);
    }
  }
  return [...found].map(([kind, { files: list, areas }]) => {
    const sorted = [...list].sort(byCodePoint);
    return item('area', kind, { areas: ['access-control', ...[...areas].sort(byCodePoint)], detail: { files: sorted.slice(0, MAX_LISTED), fileCount: sorted.length } });
  });
}

/** For an app with a server framework where nothing at all was found: the review still has to say where requests are handled. */
export function missingEntryPoints(packages) {
  const manifests = packages.manifests(isServerPackage);
  return manifests.length
    ? [item('area', 'entry-points', { areas: ['access-control'], detail: { files: manifests.slice(0, MAX_LISTED), fileCount: manifests.length, nothingFound: true } })]
    : [];
}
