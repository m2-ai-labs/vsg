// Unit cases for the stripe-client-price check that the fixture projects do not cover.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import * as check from '../src/checks/stripe-client-price/index.mjs';
import { makeFinding } from '../src/core/findings.mjs';

const BAD = 'stripe-client-price';
const MAYBE = 'stripe-client-price-unverified';
const ROUTE = 'app/api/checkout/route.ts';

async function scan(files) {
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), 'vsg-price-'));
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
const rules = async (files) => (await scan(files)).findings.map((f) => f.ruleId);
const post = (body, head = '') => ({ [ROUTE]: `import { stripe } from '@/lib/stripe';\n${head}\nexport async function POST(req) {\n${body}\n}` });
const pay = (amount) => `await stripe.paymentIntents.create({ amount: ${amount}, currency: 'usd' });`;
const buy = (items) => `await stripe.checkout.sessions.create({ line_items: ${items} });`;
const JSON_BODY = 'const body = await req.json();';

test('applies only when the project uses Stripe', () => {
  assert.equal(check.applies({ detection: { stripe: true } }), true);
  assert.equal(check.applies({ detection: { stripe: false } }).applies, false);
});

test('request values are followed through destructuring, maths, carts and helpers', async () => {
  for (const body of [
    `const { amount } = await req.json(); ${pay('amount')}`,
    `${JSON_BODY} ${pay('Math.round(Number(body.total) * 100)')}`,
    `const { items } = await req.json(); const total = items.reduce((s, i) => s + i.price * i.quantity, 0); ${pay('total')}`,
    `const { items } = await req.json(); ${buy('items')}`,
    `${JSON_BODY} const q = new URL(req.url).searchParams.get('cents'); ${pay('parseInt(q)')}`,
    `const { plan, amount } = await req.json(); ${pay('PRICES[plan] ?? amount')}`,
  ]) assert.deepEqual(await rules(post(body, 'const PRICES = { a: 1 };')), [BAD], body);
  assert.deepEqual(await rules({
    ...post(`${JSON_BODY} await charge(body.amount);`, `import { charge } from '@/lib/charge';`),
    'lib/charge.ts': `import { stripe } from './stripe';\nexport const charge = (n) => stripe.paymentIntents.create({ amount: n });`,
  }), [BAD]);
});

test('server-side prices and checked price ids are safe', async () => {
  const head = `const ALLOWED = new Set(['price_fake_a']);\nconst PLANS = { a: { amount: 100 } };`;
  for (const body of [
    `const { plan } = await req.json(); ${pay('PLANS[plan].amount')}`,
    `const { id } = await req.json(); const row = await db.product.findUnique({ where: { id } }); ${pay('row.price')}`,
    `${JSON_BODY} if (!ALLOWED.has(body.priceId)) return; ${buy('[{ price: body.priceId, quantity: 1 }]')}`,
    `const { priceId } = await req.json(); if (priceId !== process.env.A && priceId !== process.env.B) return; ${buy('[{ price: priceId }]')}`,
    `const { id, quantity } = await req.json(); if (quantity < 1 || quantity > 10) return; const p = await db.find(id); ${pay('p.price * quantity')}`,
    `const { plan } = await req.json(); const price = await stripe.prices.retrieve(process.env.PRICE_A); ${pay('price.unit_amount')}`,
    `const { amount } = await req.json(); await db.prices.create({ data: { amount } });`,
  ]) assert.deepEqual(await rules(post(body, head)), [], body);
});

test('a lookup helper VSG cannot judge is "could not verify", not a block', async () => {
  assert.deepEqual(await rules({
    ...post(`const { priceId } = await req.json(); const found = resolve(priceId); if (found.kind === 'unknown') return; ${buy('[{ price: priceId, quantity: 1 }]')}`, `import { resolve } from '@/lib/products';`),
    'lib/products.ts': `const map = () => ({ [process.env.A]: { kind: 'a' } });\nexport const resolve = (id) => map()[id] ?? { kind: 'unknown' };`,
  }), [MAYBE]);
});

test('subjects name the file, the function and the Stripe call, with a suffix for repeats', async () => {
  const result = await scan(post(`const { amount } = await req.json(); ${pay('100')} ${pay('amount')}`));
  assert.deepEqual(result.subjects, [
    { id: `stripe-call:${ROUTE}#POST:paymentIntents.create`, file: ROUTE, state: 'safe' },
    { id: `stripe-call:${ROUTE}#POST:paymentIntents.create:2`, file: ROUTE, state: 'vulnerable' },
  ]);
  assert.equal(result.findings[0].key, `${BAD}:stripe-call:${ROUTE}#POST:paymentIntents.create:2`);
});

test('a client created by a helper call is still recognized', async () => {
  const { subjects } = await scan(post(`const { amount } = await req.json(); await getStripe().paymentIntents.create({ amount });`, `import { getStripe } from '@/lib/s';`));
  assert.deepEqual(subjects.map((s) => s.state), ['vulnerable']);
});

test('findings are stable across runs and their text survives redaction', async () => {
  const files = post(`${JSON_BODY} ${pay('body.amount')} await stripe.checkout.sessions.create({ ...body });`);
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

// ---- a request value stays from the request through anything the check does not model

const ROW = `const { id, discount, currency } = await req.json(); const p = await db.plan.findUnique({ where: { id } });`;

test('converting, rounding, bit operations, loops and callbacks do not make a request value safe', async () => {
  for (const body of [
    `const { amount } = await req.json(); ${pay('Number.parseInt(amount, 10)')}`,
    `const { amount } = await req.json(); ${pay('parseFloat(amount).toFixed(0)')}`,
    `const { amount } = await req.json(); ${pay('amount | 0')}`,
    `const { amount } = await req.json(); ${pay('~~amount')}`,
    `const { amount } = await req.json(); ${pay('new Decimal(amount).times(100).toNumber()')}`,
    `const { amount } = await req.json(); ${pay('Math.max(amount, 50)')}`,
    `const { items } = await req.json(); let total = 0; items.forEach((i) => { total += i.price * i.qty; }); ${pay('total')}`,
    `const { amount } = await req.json(); const params = { line_items: [{ price_data: { unit_amount: 0 } }] }; params.line_items[0].price_data.unit_amount = amount; await stripe.checkout.sessions.create(params);`,
    `const { amount } = await req.json(); if (amount > 100000) return; ${pay('amount')}`,
    `const amount = Number(req.headers.get('x-amount')); ${pay('amount')}`,
    `const { searchParams } = new URL(req.url); ${buy("[{ price: searchParams.get('priceId') }]")}`,
  ]) assert.deepEqual(await rules(post(body)), [BAD], body);
});

test('a helper that only tests the type, the prefix or a lower bound is not validation', async () => {
  for (const helper of [
    `const ok = (v) => typeof v === 'number' && v > 0;`,
    `function ok(v) { return typeof v === 'string' && v.startsWith('price_'); }`,
    `const ok = (v) => Number.isInteger(v) && v >= 50;`,
    `const ok = (v) => /^price_/.test(v);`,
  ]) assert.deepEqual(await rules(post(`const { priceId } = await req.json(); if (!ok(priceId)) return; ${buy('[{ price: priceId }]')}`, helper)), [BAD], helper);
  const head = `const ALLOWED = ['price_a'];\nconst ok = (v) => typeof v === 'string' && ALLOWED.includes(v);`;
  assert.deepEqual(await rules(post(`const { priceId } = await req.json(); if (!ok(priceId)) return; ${buy('[{ price: priceId }]')}`, head)), []);
  assert.deepEqual(await rules(post(`const { priceId } = await req.json(); if (!ALLOWED.includes(priceId)) console.warn(priceId); ${buy('[{ price: priceId }]')}`, head)), [BAD]);
});

test('retrieving a price by an id from the request does not decide the price on the server', async () => {
  assert.deepEqual(await rules(post(`const { id } = await req.json(); const price = await stripe.prices.retrieve(id); ${pay('price.unit_amount')}`)), [BAD]);
  assert.deepEqual(await rules(post(`const { id } = await req.json(); const price = await stripe.prices.retrieve(id); ${buy('[{ price: price.id, quantity: 1 }]')}`)), [BAD]);
  assert.deepEqual(await rules(post(`const { id } = await req.json(); const price = await stripe.prices.retrieve(id); if (price.product !== process.env.PRODUCT) return; ${buy('[{ price: id, quantity: 1 }]')}`)), [MAYBE]);
});

test('a value written to the database and read back is still the caller\'s', async () => {
  assert.deepEqual(await rules(post(`const { total } = await req.json(); const order = await db.order.create({ data: { total } }); ${pay('order.total')}`)), [BAD]);
});

test('a browser discount or currency is named for what it is', async () => {
  const titleOf = async (body) => (await scan(post(body))).findings.map((f) => `${f.ruleId}: ${f.title}`);
  for (const amount of ['p.amount - discount', 'p.amount * (1 - discount / 100)']) {
    const [found] = await titleOf(`${ROW} ${pay(amount)}`);
    assert.match(found, /^stripe-client-price: .*discount/, amount);
  }
  const [limited] = await titleOf(`${ROW} if (discount > 10) return; ${pay('p.amount - discount')}`);
  assert.match(limited, /^stripe-client-price-unverified: .*discount/);
  const [money] = await titleOf(`${ROW} await stripe.paymentIntents.create({ amount: p.amount, currency });`);
  assert.match(money, /^stripe-client-price-unverified: .*currency/);
  assert.deepEqual(await rules(post(`const { currency } = await req.json(); ${pay('PRICES[currency]').replace("'usd'", 'currency')}`, 'const PRICES = { usd: 500 };')), []);
});

test('the advice uses the names the flagged code itself uses, or none', async () => {
  const fix = async (head, price = 'priceId') => (await scan(post(`const { priceId, tier } = await req.json(); ${buy(`[{ price: ${price} }]`)}`, head))).findings[0].fix;
  const LIST = 'const TIER_PRICES = { solo: process.env.STRIPE_PRICE_SOLO };';
  assert.match(await fix(LIST, 'TIER_PRICES[tier] ?? priceId'), /`TIER_PRICES`/);
  assert.match(await fix('const x = process.env.STRIPE_PRICE_TEAM;', 'priceId || x'), /`STRIPE_PRICE_TEAM`/);
  assert.doesNotMatch(await fix(LIST), /TIER_PRICES|STRIPE_PRICE/, 'a list the flagged code never touches is not named');
  assert.match(await fix('const $TIER$PRICES = { solo: 500 };', '$TIER$PRICES[tier] ?? priceId'), /`\$TIER\$PRICES`/, 'a $ in a name is matched as text, not as a pattern');
  assert.doesNotMatch(await fix(''), /basic|`pro`/);
  assert.match(await fix(''), /fine for the browser to say which product or plan/);
});

// ---- frameworks, packages, and calls no handler reaches

test('Hono, Koa, SvelteKit and Nuxt handlers are read', async () => {
  const call = 'await stripe.paymentIntents.create({ amount });';
  for (const [file, text] of [
    ['server.ts', `app.post('/pay', async (c) => { const { amount } = await c.req.json(); ${call} });`],
    ['server.ts', `app.post('/pay', async (c) => { const amount = c.req.query('amount'); ${call} });`],
    ['server.ts', `router.post('/pay', async (ctx) => { const { amount } = ctx.request.body; ${call} });`],
    ['src/routes/pay/+server.ts', `export async function POST({ request }) { const { amount } = await request.json(); ${call} }`],
    ['server/api/pay.post.ts', `export default defineEventHandler(async (event) => { const { amount } = await readBody(event); ${call} });`],
  ]) assert.deepEqual(await rules({ [file]: `import { stripe } from './stripe';\n${text}` }), [BAD], text);
});

test('a Stripe call that no understood handler reaches is not called safe', async () => {
  const trpc = `export const pay = publicProcedure.input(schema).mutation(async ({ input }) => stripe.paymentIntents.create({ amount: input.amount }));`;
  const found = await scan({ 'server/trpc.ts': trpc });
  assert.deepEqual(found.findings.map((f) => f.ruleId), [MAYBE]);
  assert.deepEqual(found.subjects.map((s) => s.state), ['unverified']);
  assert.deepEqual(await rules({ 'scripts/seed.ts': `await stripe.prices.create({ unit_amount: 900, currency: 'usd', product: 'prod_x' });` }), []);
});

test('a Stripe call in a workspace package is followed', async () => {
  assert.deepEqual(await rules({
    'package.json': '{"workspaces":["apps/*","packages/*"]}',
    'packages/billing/package.json': '{"name":"@acme/billing","exports":{".":"./src/index.ts"}}',
    'packages/billing/src/index.ts': `export const charge = (amount) => stripe.paymentIntents.create({ amount });`,
    [`apps/web/${ROUTE}`]: `import { charge } from '@acme/billing';\nexport async function POST(req) { const { amount } = await req.json(); await charge(amount); }`,
  }), [BAD]);
});

// ---- carts checked against server values

test('a cart whose every entry is checked against server values is safe', async () => {
  const head = `const ALLOWED = new Set(['price_a']);\nconst Item = z.object({ price: z.string().refine((v) => ALLOWED.has(v)), quantity: z.number().int().min(1) });`;
  const items = 'items.map((i) => ({ price: i.price, quantity: i.quantity }))';
  const whole = 'Number.isInteger(i.quantity) && i.quantity > 0';
  for (const body of [
    `const { items } = await req.json(); if (!items.every((i) => ALLOWED.has(i.price) && ${whole})) return; ${buy(items)}`,
    `const { items } = await req.json(); for (const i of items) { if (!ALLOWED.has(i.price) || !(${whole})) return; } ${buy(items)}`,
    `const { items } = z.object({ items: z.array(Item) }).parse(await req.json()); ${buy(items)}`,
  ]) assert.deepEqual(await rules(post(body, head)), [], body);
  // without the check, the same cart blocks
  assert.deepEqual(await rules(post(`const { items } = await req.json(); ${buy(items)}`, head)), [BAD]);
});

// ---- files VSG cannot read

test('a file that mentions Stripe and cannot be parsed makes the check degraded and is named', async () => {
  const result = await scan({ ...post(pay('100')), 'lib/broken.ts': `import Stripe from 'stripe';\nexport const x = (` });
  assert.match(result.reason, /^degraded: could not read or parse lib\/broken\.ts/);
});

test('one very long expression costs that file only, and the other files are still judged', async () => {
  const long = `export const s = ${Array(30000).fill('"a"').join(' + ')};\n`;
  const result = await scan({ ...post(`const { amount } = await req.json(); ${pay('amount')}`), 'lib/deep.ts': `import './stripe';\n${long}app.get('/x', (c) => c);` });
  // the shared tree walk no longer runs out of stack on such a file; if a deeper one ever does, only that file is given up
  assert.match(result.reason, /^(?:checked \d+ Stripe call\(s\)|degraded: .*could not follow lib\/deep\.ts: it is too deeply nested)/);
  assert.deepEqual(result.findings.map((f) => f.ruleId), [BAD]);
});

test('a route under app/api/test/ is a route; test files are not', async () => {
  const text = `export async function POST(req) { const { amount } = await req.json(); ${pay('amount')} }`;
  assert.deepEqual(await rules({ 'app/api/test/route.ts': text }), [BAD]);
  assert.deepEqual(await rules({ 'app/api/checkout/route.test.ts': text }), []);
});

test('looking something up by one field of the body does not vouch for the other fields', async () => {
  assert.deepEqual(await rules(post(`const body = await req.json(); const o = await db.order.findUniqueOrThrow({ where: { id: body.orderId } }); ${pay("process.env.T === 'true' ? body.total : o.cents")}`)), [BAD]);
});

test('a yes/no answer kept in a variable is followed, and an unreadable price times a quantity is not a block', async () => {
  const head = `const ALLOWED = ['price_a'];`;
  assert.deepEqual(await rules(post(`const { priceId } = await req.json(); const ok = ALLOWED.includes(priceId); if (!ok) return; ${buy('[{ price: priceId }]')}`, head)), []);
  assert.deepEqual(await rules(post(`const { plan, quantity } = await req.json(); if (quantity < 1) return; const p = await getPlan(plan); ${pay('p.price * quantity')}`, `import { getPlan } from 'some-pricing';`)), [MAYBE]);
});
