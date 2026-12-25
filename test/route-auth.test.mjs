// Unit cases for route-auth that the fixture set does not cover.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import * as check from '../src/checks/route-auth/index.mjs';

async function scan(files, { config = {}, stripe = false } = {}) {
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), 'vsg-route-'));
  try {
    for (const [rel, text] of Object.entries(files)) {
      fs.mkdirSync(path.dirname(path.join(repo, rel)), { recursive: true });
      fs.writeFileSync(path.join(repo, rel), text);
    }
    return await check.run({ repo, detection: { nextjs: true, stripe, packageJsons: [] }, config });
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
}

const WRITE = 'await prisma.post.deleteMany();';
const post = (body, head = '') => `${head}\nexport async function POST(request) {\n${body}\nreturn new Response('ok');\n}\n`;
const states = async (files, options) => (await scan(files, options)).subjects.map((s) => `${s.state} ${s.id}`);
const one = async (expected, body, head, options) => assert.deepEqual(await states({ 'app/api/x/route.ts': post(body, head) }, options), [`${expected} route:app/api/x/route.ts#POST`], body);

test('applies only to Next.js projects', () => {
  assert.equal(check.applies({ detection: { nextjs: true } }), true);
  assert.equal(check.applies({ detection: { nextjs: false } }).applies, false);
});

test('subjects, keys and the five parts', async () => {
  const result = await scan({ 'src/app/api/x/route.ts': `export async function GET() { return new Response('ok'); }\n${post(WRITE)}` });
  assert.deepEqual(result.subjects.map((s) => `${s.state} ${s.id}`), ['safe route:src/app/api/x/route.ts#GET', 'vulnerable route:src/app/api/x/route.ts#POST']);
  const [finding] = result.findings;
  assert.equal(finding.key, 'nextjs-route-write-no-auth:route:src/app/api/x/route.ts#POST');
  for (const part of ['title', 'description', 'impact', 'fix', 'verify']) assert.ok(finding[part], part);
  assert.doesNotMatch(JSON.stringify(result), /\u2014/);
});

test('secret comparisons', async () => {
  await one('safe', `if (request.headers.get('x-api-key') !== process.env.INTERNAL_API_KEY) return new Response('no');\n${WRITE}`);
  await one('safe', `const secret = process.env.CRON_SECRET;\nif (!secret || request.headers.get('authorization') !== \`Bearer \${secret}\`) return new Response('no');\n${WRITE}`);
  await one('unverified', `if (process.env.CRON_SECRET && request.headers.get('authorization') !== \`Bearer \${process.env.CRON_SECRET}\`) return new Response('no');\n${WRITE}`);
  await one('vulnerable', `if (!request.headers.get('authorization')) return new Response('no');\n${WRITE}`);
  await one('vulnerable', `if (process.env.NODE_ENV !== 'production') console.log('dev');\n${WRITE}`);
});

test('a signature check in try/catch guards the writes after it', async () => {
  await one('safe', `let event;\ntry { event = new Webhook(process.env.WEBHOOK_SECRET).verify(await request.text(), {}); } catch { return new Response('bad'); }\n${WRITE}`, "import { Webhook } from 'svix';");
});

test('a Stripe webhook is skipped only when the stripe check covers it', async () => {
  const files = { 'app/api/hook/route.ts': post(`const event = await request.json();\nif (event.type === 'invoice.paid') { ${WRITE} }`) };
  assert.deepEqual(await states(files, { stripe: true }), []);
  assert.deepEqual(await states(files), ['vulnerable route:app/api/hook/route.ts#POST']);
});

test('pages router: one ANY subject per file, guarded by an early method test and a session', async () => {
  const handler = (body) => ({ 'pages/api/a.js': `export default async function handler(req, res) {\nif (req.method !== 'POST') return res.status(405).end();\n${body}\n${WRITE}\nres.end();\n}\n` });
  assert.deepEqual(await states(handler("const session = await getServerSession(req, res, {});\nif (!session) { res.status(401).json({}); return; }")), ['safe route:pages/api/a.js#ANY']);
  assert.deepEqual(await states(handler('')), ['vulnerable route:pages/api/a.js#ANY']);
});

test('middleware: only a matcher or path test that covers the route turns a finding into could not verify', async () => {
  const run = async (middleware) => states({ 'app/api/x/route.ts': post(WRITE), 'middleware.ts': middleware });
  const auth = "import { getToken } from 'next-auth/jwt';\nexport async function middleware(req) { const token = await getToken({ req }); if (!token) return Response.redirect('/login'); }\n";
  const vulnerable = ['vulnerable route:app/api/x/route.ts#POST'];
  const unverified = ['unverified route:app/api/x/route.ts#POST'];
  assert.deepEqual(await run(auth), unverified);
  assert.deepEqual(await run(`${auth}export const config = { matcher: ['/dashboard/:path*'] };`), vulnerable);
  assert.deepEqual(await run(`${auth}export const config = { matcher: ['/((?!_next/static|favicon.ico).*)'] };`), unverified);
  assert.deepEqual(await run(`${auth}export const config = { matcher: ['/((?!api|_next).*)'] };`), vulnerable);
  // a middleware with no sign-in code at all cannot reject a signed-out request
  assert.deepEqual(await run("import createMiddleware from 'next-intl/middleware';\nexport default createMiddleware({ locales: ['en'] });\n"), vulnerable);
});

test('handlers re-exported from another file are judged there', async () => {
  assert.deepEqual(await states({ 'app/api/x/route.ts': "export { POST } from '@/lib/h';\n", 'lib/h.ts': post(WRITE) }), ['vulnerable route:app/api/x/route.ts#POST']);
  assert.deepEqual(await states({ 'app/api/x/route.ts': "export * from '../../../lib/h';\n", 'lib/h.ts': post(WRITE) }), ['vulnerable route:app/api/x/route.ts#POST']);
});

test('a configured helper that is not a sign-in check does not count', async () => {
  const result = await scan({ 'app/api/x/route.ts': post(`await createClient();\n${WRITE}`, "import { createClient } from '@/lib/c';"), 'lib/c.ts': 'export async function createClient() { return {}; }\n' }, { config: { authHelpers: ['createClient'] } });
  assert.deepEqual(result.findings.map((f) => f.key), ['nextjs-route-write-no-auth:route:app/api/x/route.ts#POST', 'nextjs-route-unverified:authhelper:createClient']);
});

test('an unparseable route is reported and runs repeat exactly', async () => {
  const files = { 'app/api/x/route.ts': 'export async function ( {{{' };
  const first = await scan(files);
  assert.match(first.reason, /^degraded: /);
  assert.equal(first.findings[0].unverified, true);
  assert.equal(JSON.stringify(await scan(files)), JSON.stringify(first));
});

test('a helper that is not awaited does not protect a route', async () => {
  const head = "import { auth } from '@/auth';";
  await one('vulnerable', `const s = auth(); if (!s) return new Response('no', { status: 401 }); ${WRITE}`, "import { auth } from 'next-auth';");
  await one('safe', `const s = await auth(); if (!s) return new Response('no', { status: 401 }); ${WRITE}`, head);
});

test('a signed-in app route comparing body.type with an event name is judged here, not left to the webhook check', async () => {
  const head = "import { getServerSession } from 'next-auth';";
  await one('safe', `const s = await getServerSession(); if (!s) return new Response('no', { status: 401 });
const body = await request.json(); if (body.type === 'invoice.paid') { ${WRITE} }`, head, { stripe: true });
});

test('an authHelpers name that excuses a route is said out loud', async () => {
  const files = { 'app/api/x/route.ts': post(`await gate();\n${WRITE}`, "import { gate } from 'pkg';") };
  const result = await scan(files, { config: { authHelpers: ['gate'] } });
  assert.deepEqual(result.findings.map((f) => f.key), ['nextjs-route-unverified:route:app/api/x/route.ts#POST']);
  assert.match(result.findings[0].description, /authHelpers/);
  await one('vulnerable', `const b = await request.json(); ${WRITE}`, '', { config: { authHelpers: ['json', 'String'] } });
});

// ---- an event fetched back from Stripe ----

const fetchBack = (body, head = "import { stripe } from '@/lib/stripe';\nimport { grantPro } from '@/lib/db';") => ({ 'app/api/x/route.ts': post(body, head) });
const GRANT = "const event = await stripe.events.retrieve(id);\nif (event.type === 'checkout.session.completed') await prisma.user.update({ where: { customer: event.data.object.customer }, data: { pro: true } });";

test('a route that only acts on the event it fetched back from Stripe is not a stranger\'s write', async () => {
  assert.deepEqual(await states(fetchBack(`const { id } = await request.json();\n${GRANT}`), { stripe: true }), ['safe route:app/api/x/route.ts#POST']);
});

test('fetching an event does not excuse a write the caller still controls', async () => {
  const bad = ['vulnerable route:app/api/x/route.ts#POST'];
  const cases = [
    "const { id, userId } = await request.json();\nawait stripe.events.retrieve(id);\nawait prisma.user.delete({ where: { id: userId } });",
    "const { id } = await request.json();\nawait stripe.events.retrieve(id);\nawait prisma.user.delete({ where: { id: request.nextUrl.searchParams.get('u') } });",
    "const { id } = await request.json();\nawait prisma.user.deleteMany();\nawait stripe.events.retrieve(id);",
    "const { id } = await request.json();\nstripe.events.retrieve(id);\nawait prisma.user.deleteMany();",
    "const { id } = await request.json();\ntry { await stripe.events.retrieve(id); } catch {}\nawait prisma.user.deleteMany();",
  ];
  for (const body of cases) {
    const got = await states(fetchBack(body), { stripe: true });
    assert.notDeepEqual(got, ['safe route:app/api/x/route.ts#POST'], body);
  }
  assert.deepEqual(await states(fetchBack(cases[0]), { stripe: true }), bad);
});
