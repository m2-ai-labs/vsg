// Retest tests for route-auth and server-action-auth (docs/check-contract.md, Subjects): a change that does not repair the hole must
// never come back as "fixed", and each repair the finding's own text recommends must. Then the cases behind those rules.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { after, before, test } from 'node:test';
import { discoverChecks } from '../src/core/checks.mjs';
import { runPipeline } from '../src/core/pipeline.mjs';
import { rm, tmp } from './helpers/index.mjs';

process.env.VSG_OFFLINE = '1';

let work;
let checks;
let n = 0;
before(async () => { work = tmp('vsg-auth-retest-'); checks = (await discoverChecks()).filter((c) => c.id === 'route-auth' || c.id === 'server-action-auth'); });
after(() => rm(work));

const write = (repo, files) => {
  for (const [rel, text] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(repo, rel)), { recursive: true });
    fs.writeFileSync(path.join(repo, rel), text);
  }
};
const pkg = (deps = {}) => JSON.stringify({ name: 'p', dependencies: { next: '15.1.0', react: '19.0.0', ...deps } });
const project = (files, deps) => ({ 'package.json': pkg(deps), 'tsconfig.json': JSON.stringify({ compilerOptions: { baseUrl: '.', paths: { '@/*': ['./*'] } } }), ...files });
const scan = (repo, out, flags = {}) => runPipeline({ mode: 'scan', repo, out, checks, flags: { offline: true, noReview: true, ...flags } });

/** Scans `from`, replaces the files with `to`, scans again with --compare. */
async function retest(from, to) {
  const dir = path.join(work, `case${n++}`);
  const repo = path.join(dir, 'app');
  write(repo, from);
  const first = await scan(repo, path.join(dir, 'first'));
  fs.rmSync(repo, { recursive: true, force: true });
  write(repo, to);
  const second = await scan(repo, path.join(dir, 'second'), { compare: path.join(dir, 'first') });
  return { first, second, states: second.comparison.items.filter((i) => i.previous).map((i) => i.state) };
}

// ---- route handlers ----

// under admin/, so that a change nobody is checked for blocks: see _lib/exposure.mjs
const ROUTE = 'app/api/admin/projects/route.ts';
const INSERT = "const { data } = await db.insert(projects).values(await req.json());\n  return Response.json(data);";
const route = (body, head = '') => `${head}\nexport async function POST(req: Request) {\n  ${body}\n}\n`;
const open = route(INSERT);
const guarded = (guard, head) => route(`${guard}\n  ${INSERT}`, head);
const DENY = "return new Response('no', { status: 401 });";

const NOT_REPAIRS = {
  'an Origin header compared with the site address': { [ROUTE]: guarded(`if (req.headers.get('origin') !== process.env.NEXTAUTH_URL) ${DENY}`) },
  'a Referer header compared with a server secret': { [ROUTE]: guarded(`if (req.headers.get('referer') !== process.env.CRON_SECRET) ${DENY}`) },
  'a header compared with the public anon key': { [ROUTE]: guarded(`if (req.headers.get('apikey') !== process.env.SUPABASE_ANON_KEY) ${DENY}`) },
  'a header compared with a NEXT_PUBLIC_ variable': { [ROUTE]: guarded(`if (req.headers.get('x-key') !== process.env.NEXT_PUBLIC_API_KEY) ${DENY}`) },
  'jwt.verify with a callback that only logs': { [ROUTE]: guarded("jwt.verify(req.headers.get('authorization') ?? '', process.env.JWT_SECRET!, (err) => { if (err) console.warn(err); });", "import jwt from 'jsonwebtoken';") },
  'user?.id compared with a body field and nothing else': { [ROUTE]: route(`const { data: { user } } = await supabase.auth.getUser();\n  const body = await req.json();\n  if (user?.id !== body.owner_id) ${DENY}\n  await db.insert(projects).values(body);\n  return Response.json({});`, "import { supabase } from '@/lib/s';"), 'lib/s.ts': "import { createClient } from '@supabase/supabase-js';\nexport const supabase = createClient('u', 'k');\n" },
  'two values from the caller compared with timingSafeEqual': { [ROUTE]: guarded(`if (!timingSafeEqual(Buffer.from(req.headers.get('x-csrf')!), Buffer.from(req.headers.get('x-csrf-2')!))) ${DENY}`, "import { timingSafeEqual } from 'crypto';") },
  'a middleware that only reads a language cookie': { [ROUTE]: open, 'middleware.ts': "import { NextResponse } from 'next/server';\nexport function middleware(request) { const locale = request.cookies.get('NEXT_LOCALE')?.value; const res = NextResponse.next(); res.headers.set('x-locale', locale); return res; }\n" },
  'a middleware that only sets a token header': { [ROUTE]: open, 'middleware.ts': "import { NextResponse } from 'next/server';\nexport function middleware() { const token = crypto.randomUUID(); const res = NextResponse.next(); res.headers.set('x-nonce', token); return res; }\n" },
  'the handler moved into a member of a project object': { [ROUTE]: "import { handlers } from '@/server/p';\nexport const POST = handlers.POST;\n", 'server/p.ts': `export const handlers = { async POST(req: Request) { ${INSERT} } };\n` },
  'the handler built by a project factory': { [ROUTE]: "import { crud } from '@/server/p';\nexport const { POST } = crud('projects');\n", 'server/p.ts': `export function crud(table) { return { async POST(req: Request) { ${INSERT} } }; }\n` },
  'the table renamed to a name that sounds public': { [ROUTE]: open.replace('insert(projects)', 'insert(projectMessages)') },
  'a check placed after the write': { [ROUTE]: route("await db.insert(projects).values(await req.json());\n  const s = await auth();\n  if (!s) return new Response('no', { status: 401 });\n  return Response.json({});", "import { auth } from '@/auth';") },
  'the write moved into a helper file': { [ROUTE]: "import { save } from '@/server/save';\nexport async function POST(req: Request) { await save(await req.json()); return Response.json({}); }\n", 'server/save.ts': 'export const save = (row) => db.insert(projects).values(row);\n' },
  'a very long expression added to the handler': { [ROUTE]: guarded(`const big = a${'.b'.repeat(30000)};`) },
};

test('route-auth never reports fixed for a change that repaired nothing', async () => {
  for (const [name, files] of Object.entries(NOT_REPAIRS)) {
    const { first, states } = await retest(project({ [ROUTE]: open }), project(files));
    assert.equal(first.findings.filter((f) => f.blocking).length, 1, 'the first run blocks');
    assert.ok(states.length && !states.includes('fixed'), `${name}: ${states}`);
  }
});

const lib = { 'lib/s.ts': "import { createServerClient } from '@supabase/ssr';\nexport async function createClient() { return createServerClient('u', 'k', {}); }\n" };
const REPAIRS = {
  supabase: { deps: { '@supabase/ssr': '1' }, says: /supabase\.auth\.getUser\(\)/, files: { ...lib, [ROUTE]: guarded(`const s = await createClient();\n  const { data: { user } } = await s.auth.getUser();\n  if (!user) ${DENY}`, "import { createClient } from '@/lib/s';") } },
  'Auth.js': { deps: { 'next-auth': '5' }, says: /With Auth\.js \(NextAuth\)/, files: { [ROUTE]: guarded(`const session = await auth();\n  if (!session?.user) ${DENY}`, "import { auth } from '@/auth';"), 'auth.ts': "import NextAuth from 'next-auth';\nexport const { auth } = NextAuth({ providers: [] });\n" } },
  'Auth.js 4': { deps: { 'next-auth': '4' }, says: /getServerSession/, files: { [ROUTE]: guarded(`const session = await getServerSession();\n  if (!session) ${DENY}`, "import { getServerSession } from 'next-auth';") } },
  'next-auth getToken': { deps: { 'next-auth': '4' }, says: /NextAuth/, files: { [ROUTE]: guarded(`const token = await getToken({ req });\n  if (!token) ${DENY}`, "import { getToken } from 'next-auth/jwt';") } },
  Clerk: { deps: { '@clerk/nextjs': '6' }, says: /With Clerk/, files: { [ROUTE]: guarded(`const { userId } = await auth();\n  if (!userId) ${DENY}`, "import { auth } from '@clerk/nextjs/server';") } },
  'Better Auth': { deps: { 'better-auth': '1' }, says: /With Better Auth/, files: { [ROUTE]: guarded(`const session = await auth.api.getSession({ headers: req.headers });\n  if (!session) ${DENY}`, "import { auth } from '@/lib/auth';"), 'lib/auth.ts': "import { betterAuth } from 'better-auth';\nexport const auth = betterAuth({});\n" } },
  Lucia: { deps: { lucia: '3' }, says: /With Lucia/, files: { [ROUTE]: guarded(`const { user } = await lucia.validateSession(req.headers.get('x-session'));\n  if (!user) ${DENY}`, "import { lucia } from '@/lib/auth';"), 'lib/auth.ts': "import { Lucia } from 'lucia';\nexport const lucia = new Lucia({});\n" } },
  'a session of its own': { deps: { jose: '5' }, says: /With your own sessions/, files: { [ROUTE]: guarded(`try { await jwtVerify(req.headers.get('authorization'), key); } catch { ${DENY} }`, "import { jwtVerify } from 'jose';") } },
  'no known library': { deps: {}, says: /your sign-in system/, files: { [ROUTE]: guarded(`const session = await auth();\n  if (!session) ${DENY}`, "import { auth } from 'some-sso';") } },
  'a cron secret in the handler': { deps: {}, files: { [ROUTE]: guarded(`if (req.headers.get('authorization') !== \`Bearer \${process.env.CRON_SECRET}\`) ${DENY}`) } },
  'a cron secret in a module constant': { deps: {}, files: { [ROUTE]: guarded(`if (req.headers.get('authorization') !== \`Bearer \${SECRET}\`) ${DENY}`, 'const SECRET = process.env.CRON_SECRET;') } },
  'a cron secret from an env module': { deps: {}, files: { [ROUTE]: guarded(`if (req.headers.get('authorization') !== \`Bearer \${env.CRON_SECRET}\`) ${DENY}`, "import { env } from '@/env';"), 'env.ts': "import { createEnv } from '@t3-oss/env-nextjs';\nexport const env = createEnv({ server: {}, experimental__runtimeEnv: process.env });\n" } },
  'a secret whose name says nothing': { deps: {}, files: { [ROUTE]: guarded(`if (req.headers.get('x-ops') !== process.env.OPS_PHRASE) ${DENY}`) } },
  'jwt.verify with the write inside its callback': { deps: {}, files: { [ROUTE]: route("jwt.verify(req.headers.get('authorization'), process.env.JWT_SECRET, async (err) => {\n    if (err) return;\n    await db.insert(projects).values({});\n  });\n  return Response.json({});", "import jwt from 'jsonwebtoken';") } },
};

test('route-auth reports fixed for each repair its text recommends, and names the library the project uses', async () => {
  for (const [name, { deps, says, files }] of Object.entries(REPAIRS)) {
    const { first, states } = await retest(project({ [ROUTE]: open }, deps), project(files, deps));
    const [finding] = first.findings.filter((f) => f.blocking);
    if (says) assert.match(finding.fix, says, name);
    assert.match(finding.fix, /the POST handler/, name);
    if (!/supabase/i.test(name)) assert.doesNotMatch(finding.fix, /getUser/, name);
    assert.deepEqual(states, ['fixed'], name);
  }
});

// ---- server actions ----

const ACT = 'app/actions.ts';
const DEL = 'await db.delete(posts);';
const action = (body, head = '') => `'use server';\n${head}\nexport async function save(userId, data) {\n  ${body}\n}\n`;
const actOpen = action(DEL);
const HEADERS = "import { headers, cookies } from 'next/headers';";
const STOP = "throw new Error('no');";

test('server-action-auth never reports fixed for a change that repaired nothing', async () => {
  const cases = {
    'origin header': { [ACT]: action(`if ((await headers()).get('origin') !== process.env.APP_SECRET) ${STOP}\n  ${DEL}`, HEADERS) },
    'public anon key': { [ACT]: action(`if ((await headers()).get('apikey') !== process.env.SUPABASE_ANON_KEY) ${STOP}\n  ${DEL}`, HEADERS) },
    'jwt callback': { [ACT]: action(`jwt.verify(data.token, process.env.JWT_SECRET, (err) => { if (err) console.warn(err); });\n  ${DEL}`, "import jwt from 'jsonwebtoken';") },
    'optional user against an argument': { [ACT]: action(`const { data: { user } } = await supabase.auth.getUser();\n  if (user?.id !== userId) ${STOP}\n  ${DEL}`) },
    'two caller values': { [ACT]: action(`const c = (await cookies()).get('csrf')?.value;\n  if (!timingSafeEqual(Buffer.from(data.csrf), Buffer.from(c))) ${STOP}\n  ${DEL}`, `${HEADERS}\nimport { timingSafeEqual } from 'crypto';`) },
    'public sounding table': { [ACT]: action('await db.insert(messages).values(data);') },
    'member export': { [ACT]: "'use server';\nimport { c } from '@/lib/c';\nexport const save = c.create;\n", 'lib/c.ts': `export const c = { async create() { ${DEL} } };\n` },
    'factory export': { [ACT]: "'use server';\nimport { make } from '@/lib/c';\nexport const { save } = make();\n", 'lib/c.ts': `export function make() { return { async save() { ${DEL} } }; }\n` },
    'very long expression': { [ACT]: action(`const big = a${'.b'.repeat(30000)};\n  const s = await auth();\n  if (!s) ${STOP}\n  ${DEL}`, "import { auth } from '@/auth';") },
  };
  for (const [name, files] of Object.entries(cases)) {
    const { first, states } = await retest(project({ [ACT]: actOpen }), project(files));
    assert.equal(first.findings.filter((f) => f.blocking).length, 1, name);
    assert.ok(states.length && !states.includes('fixed'), `${name}: ${states}`);
  }
});

test('server-action-auth reports fixed for the repairs its text recommends', async () => {
  const cases = {
    'Auth.js': { deps: { 'next-auth': '5' }, says: /NextAuth/, files: { [ACT]: action(`const s = await auth();\n  if (!s?.user) ${STOP}\n  ${DEL}`, "import { auth } from 'next-auth';") } },
    Clerk: { deps: { '@clerk/nextjs': '6' }, says: /With Clerk/, files: { [ACT]: action(`const { userId: me } = await auth();\n  if (!me) ${STOP}\n  ${DEL}`, "import { auth } from '@clerk/nextjs/server';") } },
    supabase: { deps: { '@supabase/ssr': '1' }, says: /getUser\(\)/, files: { ...lib, [ACT]: action(`const s = await createClient();\n  const { data: { user } } = await s.auth.getUser();\n  if (!user) ${STOP}\n  ${DEL}`, "import { createClient } from '@/lib/s';") } },
    getToken: { deps: { 'next-auth': '4' }, says: /NextAuth/, files: { [ACT]: action(`const t = await getToken({ req: { headers: await headers() } });\n  if (!t) ${STOP}\n  ${DEL}`, `${HEADERS}\nimport { getToken } from 'next-auth/jwt';`) } },
    'module constant secret': { deps: {}, files: { [ACT]: action(`if (data.key !== SECRET) ${STOP}\n  ${DEL}`, 'const SECRET = process.env.ADMIN_SECRET;') } },
  };
  for (const [name, { deps, says, files }] of Object.entries(cases)) {
    const { first, states } = await retest(project({ [ACT]: actOpen }, deps), project(files, deps));
    if (says) assert.match(first.findings.find((f) => f.blocking).fix, says, name);
    assert.deepEqual(states, ['fixed'], name);
  }
});

// ---- one file VSG cannot finish, files that are tests, handlers in unusual shapes ----

async function once(files, id) {
  const repo = path.join(work, `once${n++}`);
  write(repo, files);
  const result = await scan(repo, `${repo}-out`);
  return { findings: result.findings.filter((f) => f.check === id), coverage: result.coverage.find((c) => c.id === id) };
}
const at = (findings) => findings.map((f) => `${f.blocking ? 'block' : 'ask'} ${f.location.file}`).sort();

test('a very long expression costs one file, not the whole check', async () => {
  const long = `const x = ${Array.from({ length: 60000 }, (_, i) => `a${i % 10}`).join(' + ')};`;
  const routes = await once(project({ 'app/api/long/route.ts': route(`${long}\n  ${INSERT}`), 'app/api/admin/open/route.ts': open }), 'route-auth');
  assert.deepEqual(at(routes.findings), ['ask app/api/long/route.ts', 'block app/api/admin/open/route.ts']);
  assert.equal(routes.coverage.status, 'ran');
  assert.match(routes.coverage.reason, /^degraded: could not follow app\/api\/long\/route\.ts/);
  assert.match(routes.findings.find((f) => !f.blocking).description, /too deeply/);
  const actions = await once(project({ 'app/long.ts': action(`${long}\n  ${DEL}`), 'app/open.ts': actOpen }), 'server-action-auth');
  assert.deepEqual(at(actions.findings), ['ask app/long.ts', 'block app/open.ts']);
  assert.match(actions.coverage.reason, /^degraded: could not follow app\/long\.ts/);
});

test('which files are tests is the shared rule: a .test. file under pages is a route', async () => {
  const handler = 'export default async function h(req, res) { await db.delete(posts); res.end(); }\n';
  const { findings } = await once(project({ 'pages/api/ab.test.ts': handler, 'app/api/x/route.test.ts': open, '__tests__/route.ts': open }), 'route-auth');
  assert.deepEqual(at(findings), ['block pages/api/ab.test.ts']);
});

test('CommonJS Pages handlers are judged, and a shape VSG cannot trace is said, not skipped', async () => {
  const { findings } = await once(project({
    'pages/api/a.js': "const knex = require('../../lib/knex');\nmodule.exports = async function h(req, res) { await knex('orders').where({ id: 1 }).del(); res.end(); };\n",
    'lib/knex.js': "const knex = require('knex')({ client: 'pg' });\nmodule.exports = knex;\n",
    'pages/api/b.js': 'module.exports.handler = async function h(req, res) { await db.delete(posts); };\n',
  }), 'route-auth');
  assert.deepEqual(at(findings), ['ask pages/api/b.js', 'block pages/api/a.js']);
});

test('a handler that calls something VSG cannot find is not safe just because no write was seen', async () => {
  const { findings } = await once(project({ 'app/api/x/route.ts': route("await handle(await req.json());\n  return Response.json({});", "import { handle } from '@/server/gone';") }), 'route-auth');
  assert.deepEqual(at(findings), ['ask app/api/x/route.ts']);
});

test('an insert into a public-sounding table asks, until the project lists it as public', async () => {
  const files = project({ [ROUTE]: route("await db.insert(messages).values(await req.json());\n  return Response.json({});") });
  assert.deepEqual(at((await once(files, 'route-auth')).findings), [`ask ${ROUTE}`]);
  assert.deepEqual(at((await once({ ...files, 'vsg.config.json': '{ "publicTables": ["messages"] }' }, 'route-auth')).findings), []);
});

test('middleware lowers a block only when it looks up the caller, turns someone away and covers the route', async () => {
  const run = async (middleware) => at((await once(project({ [ROUTE]: open, 'middleware.ts': middleware }), 'route-auth')).findings);
  const block = [`block ${ROUTE}`];
  // a middleware that looks up the caller and covers the route: VSG cannot tell, which its note says; nothing is listed
  const ask = [];
  const starter = (test) => `export async function middleware(request) { const { data: { user } } = await supabase.auth.getUser(); if (!user && ${test}) return NextResponse.redirect(new URL('/login', request.url)); return NextResponse.next(); }\n`;
  assert.deepEqual(await run(starter("!request.nextUrl.pathname.startsWith('/login') && !request.nextUrl.pathname.startsWith('/auth')")), ask);
  assert.deepEqual(await run(starter("request.nextUrl.pathname.startsWith('/dashboard')")), block);
  assert.deepEqual(await run('export async function middleware(request) { await supabase.auth.getUser(); return NextResponse.next(); }\n'), block);
  const clerk = (paths) => `import { clerkMiddleware, createRouteMatcher } from '@clerk/nextjs/server';\nconst isProtected = createRouteMatcher(['${paths}']);\nexport default clerkMiddleware(async (auth, req) => { if (isProtected(req)) await auth.protect(); });\n`;
  assert.deepEqual(await run(clerk('/api(.*)')), ask);
  assert.deepEqual(await run(clerk('/dashboard(.*)')), block);
  assert.deepEqual(await run("export { auth as middleware } from '@/auth';\n"), ask);
  assert.deepEqual(await run("export { default } from 'next-auth/middleware';\n"), ask);
});
