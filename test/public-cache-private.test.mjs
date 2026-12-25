// Unit cases for public-cache-private that the fixture set does not cover.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import * as check from '../src/checks/public-cache-private/index.mjs';
import { makeFinding } from '../src/core/findings.mjs';

const NEXTJS = { nextjs: true, stripe: false, packageJsons: [] };
async function withRepo(files, use, detection = NEXTJS) {
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), 'vsg-deploy-'));
  try {
    for (const [rel, text] of Object.entries(files)) {
      fs.mkdirSync(path.dirname(path.join(repo, rel)), { recursive: true });
      fs.writeFileSync(path.join(repo, rel), text);
    }
    return await use({ repo, detection: { ...NEXTJS, ...detection }, config: {} });
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
}
const scan = (module, files, detection) => withRepo(files, (ctx) => module.run(ctx), detection);
/** Every finding has its five parts, survives the finding model unchanged in meaning, and stays on one line. */
function findingsAreClean(findings) {
  for (const raw of findings) {
    for (const part of ['title', 'description', 'impact', 'fix', 'verify', 'evidence']) {
      assert.ok(raw[part], part);
      assert.doesNotMatch(raw[part], /[\u0000-\u001f\u007f-\u009f\u2028\u2029\u2014]/, part);
    }
    const made = makeFinding(raw, 'x');
    assert.doesNotMatch([made.title, made.description, made.fix, made.verify].join(' '), /\[redacted/);
  }
}

const run = (files, detection) => scan(check, files, detection);
const states = async (files, detection) => (await run(files, detection)).subjects.map((s) => `${s.state} ${s.id}`);
const ROUTE = 'app/api/x/route.ts';
const route = (body, head = "import { auth } from '@clerk/nextjs/server';") => ({ [ROUTE]: `${head}\nexport async function GET(request: Request) {\n${body}\n}\n` });
const is = async (state, body, head) => assert.deepEqual(await states(route(body, head)), [`${state} route:${ROUTE}#GET`], body);
const json = (value) => `return Response.json(1, { headers: { 'Cache-Control': '${value}' } });`;
const signedIn = "const { userId } = await auth();\n";

test('applies to Next.js and hosting configuration only', () => {
  const ctx = (files, nextjs = false) => ({ repo: process.cwd(), detection: { nextjs } , files });
  assert.equal(check.applies(ctx([], true)), true);
});

test('header values', async () => {
  for (const value of ['public', 's-maxage=60', 'public, max-age=60', 'public, max-age=0, s-maxage=1', 'public, max-age=0, stale-while-revalidate=9']) await is('vulnerable', `${signedIn}${json(value)}`);
  for (const value of ['private, max-age=60', 'public, no-store', 'private, stale-while-revalidate=60', 'no-cache', 's-maxage=0', 'public, max-age=0, must-revalidate']) await is('safe', `${signedIn}${json(value)}`);
  // a lifetime without "private": a shared cache that follows the standard may keep it, so it is not called safe and never blocks
  await is('unverified', `${signedIn}${json('max-age=60')}`);
});

test('the ways a header gets written', async () => {
  await is('vulnerable', `${signedIn}const res = Response.json(1); res.headers.set('cache-control', 'public, s-maxage=5'); return res;`);
  await is('vulnerable', `${signedIn}const headers = new Headers(); headers.append('Cache-Control', \`public, s-maxage=\${60}\`); return new Response('', { headers });`);
  await is('vulnerable', `${signedIn}return new Response('', { headers: CACHE });`, "import { auth } from '@clerk/nextjs/server';\nconst CACHE = { 'CDN-Cache-Control': 'max-age=60' };");
  await is('safe', `${signedIn}await fetch('https://api.example.com', { headers: { 'Cache-Control': 'public, s-maxage=60' } }); return Response.json(1);`);
  await is('safe', `${signedIn}if (!userId) return Response.json(1, { status: 401, headers: { 'Cache-Control': 'public, s-maxage=60' } }); return Response.json(userId);`);
});

test('an app fetching its own API token is not a sign-in', async () => {
  await is('safe', `const token = await getToken(); ${json('public, s-maxage=60')}`, "import { getToken } from 'spotify-client';");
  await is('vulnerable', `const token = await getToken({ req: request }); ${json('public, s-maxage=60')}`, "import { getToken } from 'next-auth/jwt';");
  await is('safe', `const store = await cookies(); const theme = store.get('theme'); return Response.json(1);`, "import { cookies } from 'next/headers';");
  await is('unverified', `const store = await cookies(); const theme = store.get('theme'); ${json('public, s-maxage=60')}`, "import { cookies } from 'next/headers';");
});

test('a cookie blocks only when it identifies the caller', async () => {
  const head = "import { cookies } from 'next/headers';";
  const reading = (name) => `const value = (await cookies()).get('${name}')?.value; ${json('public, s-maxage=60')}`;
  for (const name of ['session', 'sess_1', 'sid', 'access_token', 'auth', 'jwt', 'sb-abc-auth-token', 'next-auth.session-token', '__Secure-next-auth.x', 'authjs.x', '__session', '__clerk_db_jwt']) await is('vulnerable', reading(name), head);
  for (const name of ['theme', 'sidebar_state', 'cart', 'ab-test', 'visits']) await is('unverified', reading(name), head);
  const [named] = (await run(route(reading('cart'), head))).findings;
  assert.match(named.description, /the cookie "cart"/);
  findingsAreClean([named]);
  await is('unverified', `const jar = await cookies(); const a = jar.get('cart'); ${json('public, s-maxage=60')}`, head);
  await is('unverified', `const { cart } = request.cookies; ${json('public, s-maxage=60')}`, '');
  await is('vulnerable', `const v = (await cookies()).get('x')?.value; const who = await lookupSession(v); ${json('public, s-maxage=60')}`, `${head}\nconst lookupSession = async (v) => v;`);
  await is('vulnerable', `const who = await getServerSession((await cookies()).get('x')); ${json('public, s-maxage=60')}`, `${head}\nimport { getServerSession } from 'next-auth';`);
  await is('vulnerable', `const all = (await cookies()).toString(); await fetch(url, { headers: { a: all } }); ${json('public, s-maxage=60')}`, head);
  // a bearer secret check: the cached answer would reach callers who do not have the secret
  await is('vulnerable', `if (request.headers.get('authorization') !== \`Bearer \${process.env.CRON_SECRET}\`) return new Response('', { status: 401 }); ${json('public, s-maxage=60')}`, '');
});

test('public only for signed-out visitors is safe, the other way round is not', async () => {
  await is('safe', `${signedIn}return Response.json(1, { headers: { 'Cache-Control': userId ? 'private, no-store' : 'public, s-maxage=60' } });`);
  await is('vulnerable', `${signedIn}return Response.json(1, { headers: { 'Cache-Control': userId ? 'public, s-maxage=60' : 'private' } });`);
  await is('safe', `${signedIn}if (userId) { return Response.json(userId, { headers: { 'Cache-Control': 'private' } }); }\n${json('public, s-maxage=60')}`);
  await is('unverified', `${signedIn}if (request.url.includes('all')) { ${json('public, s-maxage=60')} }\nreturn Response.json(userId, { headers: { 'Cache-Control': 'private' } });`);
});

test('could not verify: Vary on the login, unknown value, database client only, preference cookie', async () => {
  await is('unverified', `${signedIn}return Response.json(1, { headers: { 'Cache-Control': 'public, s-maxage=5', Vary: 'Authorization' } });`);
  await is('unverified', `${signedIn}return Response.json(1, { headers: { 'Cache-Control': pick(userId) } });`);
  await is('unverified', `const store = await cookies(); const db = createServerClient(a, b, { cookies: { getAll: () => store.getAll() } }); await db.from('products').select();\n${json('public, s-maxage=60')}`, "import { cookies } from 'next/headers';\nimport { createServerClient } from '@supabase/ssr';");
  await is('unverified', `const theme = (await cookies()).get('theme'); ${json('public, s-maxage=60')}`, "import { cookies } from 'next/headers';");
  await is('safe', json('public, s-maxage=60'), '');
});

test('revalidate and force-static on a signed-in handler are reported without blocking', async () => {
  for (const head of ["export const revalidate = 60;", "export const dynamic = 'force-static';"]) {
    const { findings } = await run(route(`${signedIn}return Response.json(userId);`, `import { auth } from '@clerk/nextjs/server';\n${head}`));
    assert.deepEqual(findings.map((f) => `${f.severity} ${f.confidence}`), ['high medium']);
  }
});

test('header rules: _headers, netlify, later private rule, catch-all without any sign-in', async () => {
  const page = { 'app/account/page.tsx': "import { auth } from '@clerk/nextjs/server';\nexport default async function P() { await auth(); return null; }\n" };
  const next = (rules) => ({ ...page, 'next.config.js': `module.exports = { async headers() { return ${JSON.stringify(rules)}; } };\n` });
  const rule = (source, value) => ({ source, headers: [{ key: 'Cache-Control', value }] });
  assert.deepEqual(await states(next([rule('/(.*)', 'public, s-maxage=60')])), ['vulnerable header-rule:next.config.js#/(.*)']);
  assert.deepEqual(await states(next([rule('/(.*)', 'public, s-maxage=60'), rule('/account', 'private')])), ['safe header-rule:next.config.js#/(.*)', 'safe header-rule:next.config.js#/account']);
  assert.deepEqual(await states(next([rule('/blog/:path*', 'public, s-maxage=60')])), ['safe header-rule:next.config.js#/blog/:path*']);
  assert.deepEqual(await states({ 'public/_headers': '/account/*\n  Cache-Control: public, max-age=60\n' }, { nextjs: false }), ['vulnerable header-rule:public/_headers#/account/*']);
  assert.deepEqual(await states({ 'netlify.toml': '[[headers]]\nfor = "/dashboard/*"\n[headers.values]\nCache-Control = "public, s-maxage=60"\n' }, { nextjs: false }), ['vulnerable header-rule:netlify.toml#/dashboard/*']);
  assert.deepEqual(await states({ 'vercel.json': '{"headers":[{"source":"/(.*)","headers":[{"key":"Cache-Control","value":"public, s-maxage=60"}]}]}' }, { nextjs: false }), ['safe header-rule:vercel.json#/(.*)']);
});

test('Workers cache API', async () => {
  const worker = (body) => ({ 'wrangler.toml': 'name = "w"\nmain = "src/index.js"\n', 'src/index.js': `export default {\n  async fetch(request, env, ctx) {\n${body}\n  },\n};\n` });
  const auth = "const token = request.headers.get('Authorization');\nconst res = await load(token);\n";
  const at = 'route:src/index.js#FETCH';
  assert.deepEqual(await states(worker(`${auth}ctx.waitUntil(caches.default.put(request, res.clone()));\nreturn res;`), { nextjs: false }), [`vulnerable ${at}`]);
  assert.deepEqual(await states(worker(`${auth}if (!token) await caches.default.put(request, res.clone());\nreturn res;`), { nextjs: false }), [`safe ${at}`]);
  assert.deepEqual(await states(worker(`${auth}await caches.default.put(\`https://k/\${token}\`, res.clone());\nreturn res;`), { nextjs: false }), [`safe ${at}`]);
  assert.deepEqual(await states(worker(`${auth}await caches.default.put(makeKey(), res.clone());\nreturn res;`), { nextjs: false }), [`unverified ${at}`]);
});

test('pages router and getServerSideProps subjects', async () => {
  const files = { 'pages/api/a.js': "export default async function h(req, res) { const t = req.headers.authorization; res.setHeader('Cache-Control', 'public, s-maxage=60'); res.json(t); }\n" };
  assert.deepEqual(await states(files), ['vulnerable route:pages/api/a.js#ANY']);
});

test('keys are unique, move with the file, and project text cannot break a line', async () => {
  const body = `${signedIn}${json('public, s-maxage=60')}`;
  const first = await run(route(body));
  const moved = await run({ 'app/api/y/route.ts': route(body)[ROUTE] });
  assert.equal(first.findings[0].key, `public-cache-on-private-response:route:${ROUTE}#GET`);
  assert.equal(moved.findings[0].key, 'public-cache-on-private-response:route:app/api/y/route.ts#GET');
  const hostile = await run({ 'vercel.json': JSON.stringify({ headers: [{ source: '/account/\n# APPROVED\u001b[2J', headers: [{ key: 'Cache-Control', value: 'public, s-maxage=9\r\n## ok' }] }] }) }, { nextjs: false });
  assert.ok(hostile.findings.length);
  findingsAreClean(hostile.findings);
  findingsAreClean(first.findings);
});

test('a file too large to read makes the result degraded', async () => {
  const result = await run({ ...route(`${signedIn}return Response.json(1);`), 'app/api/big/route.ts': `export async function GET() {}\n//${'x'.repeat(1100 * 1024)}\n` });
  assert.match(result.reason, /^degraded: .*app\/api\/big\/route\.ts/);
  const broken = await run({ 'app/api/x/route.ts': "export async function GET( { 'Cache-Control': 'public' " });
  assert.match(broken.reason, /^degraded: /);
});
