// Unit cases for the stripe-webhook check that the fixture projects do not cover.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import * as check from '../src/checks/stripe-webhook/index.mjs';
import { makeFinding } from '../src/core/findings.mjs';

const NONE = 'stripe-webhook-no-signature';
const MAYBE = 'stripe-webhook-unverified';
const APP = 'app/api/stripe/route.ts';
const PAGES = 'pages/api/stripe.ts';

async function scan(files) {
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), 'vsg-stripe-'));
  try {
    for (const [file, text] of Object.entries(files)) {
      fs.mkdirSync(path.dirname(path.join(repo, file)), { recursive: true });
      fs.writeFileSync(path.join(repo, file), text);
    }
    return await check.run({ repo, detection: { stripe: true } });
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
}
/** A throwaway project that stays on disk until the process ends. */
function tmpWith(files) {
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), 'vsg-stripe-'));
  for (const [file, text] of Object.entries(files)) fs.writeFileSync(path.join(repo, file), text);
  process.once('exit', () => fs.rmSync(repo, { recursive: true, force: true }));
  return repo;
}
const rules = async (files) => (await scan(files)).findings.map((f) => f.ruleId);

const trusting = `export async function POST(request) {
  const event = await request.json();
  if (event.type === 'invoice.paid') console.log(event.data.object);
  return new Response('ok');
}`;

test('applies only when the project uses Stripe', () => {
  assert.equal(check.applies({ detection: { stripe: true } }), true);
  assert.equal(check.applies({ detection: { stripe: false } }).applies, false);
});

test('a .js App route is checked, and the key names the handler', async () => {
  const { findings } = await scan({ 'app/api/stripe/route.js': trusting });
  assert.equal(findings.length, 1);
  assert.equal(findings[0].key, `${NONE}:route:app/api/stripe/route.js#POST`);
  assert.equal(findings[0].subject, 'route:app/api/stripe/route.js#POST');
  assert.equal(findings[0].location.line, 1);
});

test('a default-exported arrow handler in Pages is checked', async () => {
  const { findings } = await scan({ [PAGES]: `const handler = async (req, res) => { const sig = req.headers['stripe-signature']; res.end(); };\nexport default handler;` });
  assert.deepEqual(findings.map((f) => f.key), [`${NONE}:route:${PAGES}#ANY`]);
  assert.deepEqual(await rules({ [PAGES]: `export default async (req, res) => { if (req.body.type === 'invoice.paid') res.end(); };` }), [NONE]);
  assert.deepEqual(await rules({ 'pages/api/stripe.js': `module.exports = async (req, res) => { const o = req.body.data.object; res.end(); };` }), [NONE]);
});

test('constructEventAsync counts as verification', async () => {
  assert.deepEqual(await rules({ [APP]: `export async function POST(r) {
    const event = await stripe.webhooks.constructEventAsync(await r.text(), r.headers.get('stripe-signature'), k);
    if (event.type === 'invoice.paid') return new Response('ok');
  }` }), []);
});

test('verifyHeader followed by JSON.parse is the normal safe pattern, also inside a helper', async () => {
  const body = `stripe.webhooks.signature.verifyHeader(body, sig, k); return JSON.parse(body);`;
  assert.deepEqual(await rules({
    [APP]: `import { verify } from './verify';
export async function POST(r) { const event = verify(await r.text(), r.headers.get('stripe-signature')); if (event.type === 'invoice.paid') {} }`,
    'app/api/stripe/verify.ts': `export function verify(body, sig) { ${body} }`,
  }), []);
});

test('test files are ignored', async () => {
  assert.deepEqual(await rules({ 'app/api/stripe/route.test.ts': trusting, 'tests/app/api/stripe/route.ts': trusting, '__tests__/pages/api/stripe.ts': trusting }), []);
});

test('a route that only creates a checkout session is not a webhook', async () => {
  assert.deepEqual(await rules({ [APP]: `export async function POST() { const s = await stripe.checkout.sessions.create({ mode: 'payment' }); return Response.json({ url: s.url }); }` }), []);
});

test('a ternary or a skipped branch that parses the body fails open', async () => {
  assert.deepEqual(await rules({ [APP]: `export async function POST(r) {
    const body = await r.text();
    const event = secret ? stripe.webhooks.constructEvent(body, r.headers.get('stripe-signature'), secret) : JSON.parse(body);
  }` }), [NONE]);
  assert.deepEqual(await rules({
    [APP]: `import { read } from './read';
export async function POST(r) { const event = read(await r.text(), r.headers.get('stripe-signature')); if (event.type === 'invoice.paid') {} }`,
    'app/api/stripe/read.ts': `export function read(body, sig) { if (!sig) return JSON.parse(body); return stripe.webhooks.constructEvent(body, sig, k); }`,
  }), [NONE]);
});

test('parsing something else after verification stays safe', async () => {
  assert.deepEqual(await rules({ [APP]: `export async function POST(r) {
    const event = stripe.webhooks.constructEvent(await r.text(), r.headers.get('stripe-signature'), k);
    const items = JSON.parse(event.data.object.metadata.items);
    return Response.json({ items });
  }` }), []);
});

test('a re-exported handler, a barrel and a namespace import are followed', async () => {
  const lib = `export async function handle(r) { const e = stripe.webhooks.constructEvent(await r.text(), r.headers.get('stripe-signature'), k); return new Response(e.type); }`;
  assert.deepEqual(await rules({ [APP]: `export { handle as POST } from '@/lib/hook';`, 'lib/hook.ts': lib }), []);
  assert.deepEqual(await rules({ [APP]: `export { POST } from '@/lib/hook';`, 'lib/hook.ts': trusting }), [NONE]);
  const caller = (imports, call) => `${imports}\nexport async function POST(r) { r.headers.get('stripe-signature'); return ${call}(r); }`;
  const barrel = { 'lib/index.ts': `export * from './hook';`, 'lib/hook.ts': lib };
  assert.deepEqual(await rules({ [APP]: caller(`import { handle } from '@/lib';`, 'handle'), ...barrel }), []);
  assert.deepEqual(await rules({ [APP]: caller(`import * as hooks from '@/lib/hook';`, 'hooks.handle'), 'lib/hook.ts': lib }), []);
});

test('an unrelated verifying export in an imported file does not make the handler safe', async () => {
  assert.deepEqual(await rules({
    [APP]: `import { log } from '@/lib/s';\nexport async function POST(r) { const b = await r.text(); r.headers.get('stripe-signature'); log(b); }`,
    'lib/s.ts': `export const log = (b) => console.log(b);\nexport const unused = (b, s) => stripe.webhooks.constructEvent(b, s, k);`,
  }), [NONE]);
});

test('the @/ alias resolves from the nearest package in a monorepo', async () => {
  assert.deepEqual(await rules({
    'apps/web/package.json': '{}',
    'apps/web/app/api/stripe/route.ts': `import { verify } from '@/lib/v';\nexport async function POST(r) { r.headers.get('stripe-signature'); await verify(r); }`,
    'apps/web/lib/v.ts': `export const verify = async (r) => stripe.webhooks.constructEvent(await r.text(), r.headers.get('stripe-signature'), k);`,
  }), []);
});

test('unresolved imports: ambiguous only when they receive the request, body or signature', async () => {
  const route = (imports, inner) => ({ [APP]: `${imports}\nexport async function POST(r) { const sig = r.headers.get('stripe-signature'); const body = await r.text(); ${inner} }` });
  assert.deepEqual(await rules(route(`import { check } from './missing';`, 'check(body, sig);')), [MAYBE]);
  assert.deepEqual(await rules(route(`import { track } from 'some-analytics';`, `track('hit');`)), [NONE]);
  assert.deepEqual(await rules(route(`import { NextResponse } from 'next/server';`, 'return NextResponse.json({ body });')), [NONE]);
  assert.deepEqual(await rules({ [APP]: `import { withStripe } from 'hooks-kit';\nexport const POST = withStripe(async (event) => { console.log(event.data.object); });` }), [MAYBE]);
});

test('an unparsable route file that mentions Stripe is reported, not passed', async () => {
  const result = await scan({ [APP]: 'export async function POST( { constructEvent ===== stripe' });
  assert.deepEqual(result.findings.map((f) => [f.ruleId, f.unverified]), [[MAYBE, true]]);
  assert.match(result.reason, /^degraded: /);
});

test('findings are stable across runs and their text survives redaction', async () => {
  const files = { [APP]: trusting, [PAGES]: `import { x } from 'pkg';\nexport default function h(req) { x(req); return req.body.data.object; }` };
  const first = (await scan(files)).findings;
  assert.equal(JSON.stringify((await scan(files)).findings), JSON.stringify(first));
  for (const raw of first) {
    const made = makeFinding(raw, check.id);
    for (const field of ['title', 'description', 'impact', 'fix', 'verify', 'evidence']) {
      assert.ok(made[field], field);
      assert.doesNotMatch(made[field], /\[redacted|\u2014/, field);
    }
  }
});

// ---------------------------------------------------------------- verification that does or does not protect

const ROUTE = 'app/api/stripe/webhook/route.ts';
const post = (body, head = '') => ({ [ROUTE]: `${head}\nexport async function POST(req) {\n${body}\n}` });
const USE = `if (event.type === 'invoice.paid') await grant(event.data.object.customer);`;
const CHECK = `stripe.webhooks.constructEvent(body, req.headers.get('stripe-signature'), secret)`;
const RAW = 'const body = await req.text();';
const BOOL = `function isValid(body, req) { try { ${CHECK}; return true; } catch { return false; } }`;
const state = async (files) => (await scan(files)).subjects.map((s) => s.state);

test('a failed check that is logged and then stops the request is safe', async () => {
  assert.deepEqual(await rules(post(`${RAW} let event; try { event = ${CHECK}; } catch (e) { console.log(e); } if (!event) return; ${USE}`)), []);
  assert.deepEqual(await rules(post(`${RAW} if (!isValid(body, req)) return; const event = JSON.parse(body); ${USE}`, BOOL)), []);
});

test('an ignored result, dead code, a late check and a check the caller can skip are all blocked', async () => {
  for (const body of [
    `${RAW} isValid(body, req); const event = JSON.parse(body); ${USE}`,
    `${RAW} const event = JSON.parse(body); ${USE} return; ${CHECK};`,
    `${RAW} if (false) { ${CHECK}; } const event = JSON.parse(body); ${USE}`,
    `${RAW} const event = JSON.parse(body); ${USE} ${CHECK};`,
    `${RAW} if (req.headers.get('stripe-signature')) { ${CHECK}; } const event = JSON.parse(body); ${USE}`,
  ]) assert.deepEqual(await rules(post(body, BOOL)), [NONE], body);
});

test('a check behind an environment setting, or a catch that sometimes returns, fails open', async () => {
  assert.deepEqual(await rules(post(`${RAW} if (process.env.NODE_ENV === 'production') { ${CHECK}; } const event = JSON.parse(body); ${USE}`)), [NONE]);
  assert.deepEqual(await rules(post(`${RAW} let event; try { event = ${CHECK}; } catch (e) { if (process.env.NODE_ENV === 'production') return; event = JSON.parse(body); } ${USE}`)), [NONE]);
});

test('a project wrapper that verifies is safe and an import cycle ends', async () => {
  assert.deepEqual(await rules({
    [ROUTE]: `import { withStripe } from '@/lib/w';\nexport const POST = withStripe(async (event) => { if (event.type === 'invoice.paid') grant(event.data.object); });`,
    'lib/w.ts': `export const withStripe = (h) => async (req) => { const e = stripe.webhooks.constructEvent(await req.text(), req.headers.get('stripe-signature'), s); return h(e); };`,
  }), []);
  assert.deepEqual(await rules({
    ...post(`await a(await req.json());`, `import { a } from '@/lib/a';`),
    'lib/a.ts': `import { b } from './b';\nexport const a = (e) => b(e);`,
    'lib/b.ts': `import { a } from './a';\nexport const b = (e) => { if (e.type === 'invoice.paid') a(e); };`,
  }), [NONE]);
});

test('other providers, ordinary JSON routes and server-side event lists are not Stripe webhooks', async () => {
  assert.deepEqual(await rules({ 'app/api/paddle/route.ts': `export async function POST(req) { req.headers.get('paddle-signature'); const e = await req.json(); if (e.type === 'customer.created') {} }` }), []);
  assert.deepEqual(await rules({ 'app/api/cart/route.ts': `export async function POST(req) { const { type, data } = await req.json(); if (type === 'product.add') add(data); }` }), []);
  assert.deepEqual(await rules({ 'app/api/cron/route.ts': `export async function POST() { const l = await stripe.events.list(); l.data.forEach((e) => { if (e.type === 'invoice.paid') grant(e.data.object); }); }` }), []);
});

test('every examined handler is a subject with its state, and keys never collide', async () => {
  const result = await scan({ 'app/api/a/route.ts': trusting, 'app/api/b/route.ts': trusting, 'app/api/c/route.ts': 'export async function POST() {}' });
  assert.deepEqual(result.subjects, [
    { id: 'route:app/api/a/route.ts#POST', file: 'app/api/a/route.ts', state: 'vulnerable' },
    { id: 'route:app/api/b/route.ts#POST', file: 'app/api/b/route.ts', state: 'vulnerable' },
    { id: 'route:app/api/c/route.ts#POST', file: 'app/api/c/route.ts', state: 'safe' },
  ]);
  assert.equal(new Set(result.findings.map((f) => f.key)).size, 2);
  assert.deepEqual(await state(post(`${RAW} const event = ${CHECK}; ${USE}`)), ['safe']);
});

test('tsconfig paths with comments, extends and re-exports resolve', async () => {
  assert.deepEqual(await rules({
    ...post(`const event = await read(req); ${USE}`, `import { read } from '#hooks';`),
    'tsconfig.json': '{ "extends": "./tsconfig.base.json" }',
    'tsconfig.base.json': '// shared\n{ "compilerOptions": { "paths": { "#hooks": ["./lib/hooks"], }, }, }',
    'lib/hooks/index.ts': `export { read } from './read';`,
    'lib/hooks/read.ts': `export const read = async (req) => stripe.webhooks.constructEvent(await req.text(), req.headers.get('stripe-signature'), s);`,
  }), []);
});

// ---- await ----

const later = (before) => `export async function POST(request) {
  const body = await request.text();
  const sig = request.headers.get('stripe-signature');
  ${before}
  const event = JSON.parse(body);
  if (event.type === 'invoice.paid') await grant(event.data.object.customer);
  return new Response('ok');
}`;
const VERIFY_CALL = 'stripe.webhooks.constructEventAsync(body, sig, secret)';
const HELPER = { 'app/api/stripe/check.ts': `export async function assertSignature(body, sig) { await ${VERIFY_CALL}; }` };
const withHelper = (line) => ({ [APP]: `import { assertSignature } from './check';\n${later(line)}`, ...HELPER });

test('an async signature check that nobody awaits does not protect', async () => {
  assert.deepEqual(await rules({ [APP]: later(`try { ${VERIFY_CALL}; } catch { return new Response('no', { status: 400 }); }`) }), [NONE]);
  assert.deepEqual(await rules(withHelper('assertSignature(body, sig);')), [NONE]);
  assert.match((await scan(withHelper('assertSignature(body, sig);'))).findings[0].title, /does not wait/);
});

test('an awaited, returned or chained async check still protects', async () => {
  assert.deepEqual(await rules({ [APP]: later(`await ${VERIFY_CALL};`) }), []);
  assert.deepEqual(await rules(withHelper('await assertSignature(body, sig);')), []);
  assert.deepEqual(await rules({ [APP]: later(`const pending = ${VERIFY_CALL}; await pending;`) }), []);
  assert.deepEqual(await rules({ [APP]: `export async function POST(r) {
    return stripe.webhooks.constructEventAsync(await r.text(), r.headers.get('stripe-signature'), k).then((event) => {
      if (event.type === 'invoice.paid') grant(event.data.object);
      return new Response('ok');
    });
  }` }), []);
});

// ---- other frameworks ----

const BODY = "if (event.type === 'checkout.session.completed') await grant(event.data.object.customer);";
const SERVER_FN = `async (req, res) => { const event = req.body; ${BODY} res.end(); }`;
const CONTEXT = `async ({ request }) => { const event = await request.json(); ${BODY} return new Response('ok'); }`;

test('handlers of other frameworks are found and judged', async () => {
  const cases = {
    'express app.use': { 'server.js': `const app = require('express')();\napp.use('/stripe-webhook', ${SERVER_FN});` },
    'express router.route': { 'server.js': `const router = require('express').Router();\nrouter.route('/hooks/payments').post(${SERVER_FN});` },
    'fastify.route': { 'src/server.ts': `const fastify = Fastify();\nfastify.route({ method: 'POST', url: '/hooks', handler: ${SERVER_FN} });` },
    sveltekit: { 'src/routes/api/stripe/+server.ts': `export const POST = ${CONTEXT};` },
    astro: { 'src/pages/api/stripe.ts': `export const POST = ${CONTEXT};` },
    remix: { 'app/routes/api.stripe.tsx': `export async function action({ request }) { const event = await request.json(); ${BODY} return null; }` },
    nuxt: { 'server/api/stripe.post.ts': `export default defineEventHandler(async (e) => { const event = await readBody(e); ${BODY} });` },
    vercel: { 'api/stripe.js': `module.exports = ${SERVER_FN};` },
    firebase: { 'index.js': `const { onRequest } = require('firebase-functions/v2/https');\nexports.hook = onRequest(${SERVER_FN});` },
    worker: { 'src/index.ts': `export default { async fetch(request, env) { const event = await request.json(); ${BODY} return new Response('ok'); } };` },
  };
  for (const [name, files] of Object.entries(cases)) assert.deepEqual(await rules(files), [NONE], name);
});

test('the same frameworks stay quiet when the handler verifies', async () => {
  const verified = "const event = stripe.webhooks.constructEvent(await request.text(), request.headers.get('stripe-signature'), k);";
  assert.deepEqual(await rules({ 'src/routes/api/stripe/+server.ts': `export const POST = async ({ request }) => { ${verified} ${BODY} return new Response('ok'); };` }), []);
  assert.deepEqual(await rules({ 'server/api/stripe.post.ts': `export default defineEventHandler(async (e) => {
    const event = stripe.webhooks.constructEvent(await readRawBody(e), getHeader(e, 'stripe-signature'), k); ${BODY} });` }), []);
});

test('Stripe in the browser only asks for no webhook', async () => {
  const result = await check.run({ repo: tmpWith({ 'package.json': '{"dependencies":{"@stripe/stripe-js":"5.0.0"}}' }), detection: { stripe: true, packageJsons: ['package.json'] } });
  assert.deepEqual(result.findings, []);
});

test('a signed-in app route that compares body.type with an event name is not a webhook', async () => {
  const route = (check) => ({ [APP]: `import { getServerSession } from 'next-auth';
export async function POST(request) {
  ${check}
  const body = await request.json();
  if (body.type === 'invoice.sent' || body.type === 'invoice.paid') await prisma.activity.create({ data: { type: body.type } });
  return Response.json({ ok: true });
}` });
  assert.deepEqual(await rules(route("const s = await getServerSession(); if (!s) return new Response('no', { status: 401 });")), []);
  assert.deepEqual(await rules(route('const s = await getServerSession();')), [NONE]);
});

// ---- no webhook, unread server code, unreadable webhook ----

const CHECKOUT = `export async function POST() { const s = await stripe.checkout.sessions.create({ mode: 'payment' }); return Response.json({ url: s.url }); }`;
const GOOD = `export async function POST(r) {
  const event = stripe.webhooks.constructEvent(await r.text(), r.headers.get('stripe-signature'), process.env.STRIPE_WEBHOOK_SECRET);
  if (event.type === 'invoice.paid') await grant(event.data.object);
  return new Response('ok');
}`;
const degraded = (r) => /^degraded:/.test(r.reason);

test('Stripe Checkout with no webhook is a clean run that says so', async () => {
  for (const files of [{ 'app/api/checkout/route.ts': CHECKOUT }, { 'lib/pay.ts': 'export const price = 1;' },
    { 'app/api/checkout/route.ts': CHECKOUT, 'env.ts': 'export const s = process.env.STRIPE_WEBHOOK_SECRET;', 'public/sw.js': "self.addEventListener('fetch', (e) => e.respondWith(fetch(e.request)));" }]) {
    const result = await scan(files);
    assert.deepEqual(result.findings, []);
    assert.equal(result.status, 'ran');
    assert.equal(degraded(result), false);
    assert.match(result.reason, /Stripe is used; no webhook handler found/);
    assert.match(result.evidence.summary, /no webhook handler found/);
  }
});

test('server code VSG does not read is one question, not reduced coverage', async () => {
  const cases = {
    nest: { 'src/pay.controller.ts': "@Controller('pay')\nexport class P { @Post('hook') hook(@Body() e) { return e; } }\n" },
    lambda: { 'netlify/functions/hook.ts': "export const handler = async (event) => ({ statusCode: 200 });\n" },
    trpc: { 'server/trpc.ts': "import { initTRPC } from '@trpc/server';\nexport const t = initTRPC.create();\n" },
    worker: { 'worker.js': "addEventListener('fetch', (event) => event.respondWith(handle(event.request)));\n" },
    use: { 'server.js': "app.use(async (req, res, next) => { if (req.path === '/hook') await take(req); next(); });\n" },
    python: { 'main.py': 'from fastapi import FastAPI\nimport stripe\napp = FastAPI()\n' },
  };
  for (const [name, files] of Object.entries(cases)) {
    const result = await scan({ 'app/api/checkout/route.ts': CHECKOUT, ...files });
    assert.deepEqual(result.findings.map((f) => [f.ruleId, f.unverified]), [[MAYBE, true]], name);
    assert.match(result.findings[0].title, /could not read where a webhook would be handled/, name);
    assert.match(result.findings[0].description, /NestJS/, name);
    assert.equal(result.status, 'ran');
    assert.equal(degraded(result), false, name);
    makeFinding(result.findings[0], check.id);
  }
});

test('a second webhook that is visibly there is named beside the one VSG read', async () => {
  const seconds = [
    { 'jobs/connect.ts': 'export const run = (b, s) => stripe.webhooks.constructEvent(b, s, k);' },
    { 'jobs/connect.ts': 'export const secret = process.env.STRIPE_CONNECT_WEBHOOK_SECRET;' },
    { 'src/x.controller.ts': "@Controller('x')\nexport class X { @Post() hook(@Body() e) { if (e.type === 'checkout.session.completed') {} } }" },
  ];
  for (const extra of seconds) {
    const result = await scan({ [APP]: GOOD, ...extra });
    assert.deepEqual(result.findings.map((f) => f.ruleId), [MAYBE], Object.keys(extra)[0]);
    assert.match(result.findings[0].title, /second Stripe webhook handler/);
    assert.equal(degraded(result), false);
  }
  // nothing that shows a second one: imported settings, the same secret elsewhere, unrelated unread code
  const quiet = await scan({ [APP]: `import { secret } from '../../../env';\n${GOOD}`,
    'env.ts': 'export const secret = process.env.STRIPE_WEBHOOK_SECRET; export const c = process.env.STRIPE_CONNECT_WEBHOOK_SECRET;',
    'server/trpc.ts': 'export const t = initTRPC.create();' });
  assert.deepEqual(quiet.findings, []);
});

test('only a webhook handler that cannot be parsed is reduced coverage', async () => {
  const broken = await scan({ 'app/api/stripe/webhook/route.ts': 'export async function POST( { stripe ===== ' });
  assert.equal(degraded(broken), true);
  const other = await scan({ 'app/api/stripe/portal/route.ts': 'export async function POST( { stripe ===== ' });
  assert.deepEqual(other.findings.map((f) => [f.ruleId, f.unverified]), [[MAYBE, true]]);
  assert.equal(degraded(other), false);
});

test('a webhook handler in a workspace package is followed', async () => {
  const files = (body) => ({
    'package.json': '{"workspaces":["apps/*","packages/*"]}',
    'packages/billing/package.json': '{"name":"@acme/billing","main":"dist/index.js"}',
    'packages/billing/src/index.ts': body,
    'apps/web/app/api/stripe/route.ts': `export { POST } from '@acme/billing';`,
  });
  const nested = async (map) => {
    const repo = fs.mkdtempSync(path.join(os.tmpdir(), 'vsg-stripe-'));
    for (const [file, text] of Object.entries(map)) {
      fs.mkdirSync(path.dirname(path.join(repo, file)), { recursive: true });
      fs.writeFileSync(path.join(repo, file), text);
    }
    try { return (await check.run({ repo, detection: { stripe: true } })).findings.map((f) => f.ruleId); }
    finally { fs.rmSync(repo, { recursive: true, force: true }); }
  };
  assert.deepEqual(await nested(files(trusting)), [NONE]);
});

test('one very long expression costs that file only', async () => {
  const long = `export const s = ${Array(30000).fill('"a"').join(' + ')};\n`;
  const repo = tmpWith({ 'server.js': `${long}app.post('/x', (req, res) => res.end());`, 'app.js': `app.post('/stripe', (req, res) => { if (req.body.type === 'invoice.paid') res.end(); });` });
  const result = await check.run({ repo, detection: { stripe: true } });
  // the shared tree walk no longer runs out of stack on such a file; if a deeper one ever does, only that file is given up
  assert.match(result.reason, /^(?:checked \d+ request handler\(s\)|degraded: .*could not follow server\.js: it is too deeply nested)/);
  assert.ok(result.findings.some((f) => f.ruleId === NONE && f.location.file === 'app.js'));
});

test('a route under app/api/test/ is a route; test files are not', async () => {
  const repo = tmpWith({});
  for (const file of ['app/api/test/route.ts', 'app/api/stripe/route.test.ts']) {
    fs.mkdirSync(path.dirname(path.join(repo, file)), { recursive: true });
    fs.writeFileSync(path.join(repo, file), trusting);
  }
  const { findings } = await check.run({ repo, detection: { stripe: true } });
  assert.deepEqual(findings.map((f) => f.location.file), ['app/api/test/route.ts']);
});
