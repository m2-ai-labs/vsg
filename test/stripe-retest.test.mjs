// Retests of the two Stripe checks: a change that repairs nothing is never "fixed", and each repair the findings advise is.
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
before(async () => { work = tmp('vsg-stripe-retest-'); checks = (await discoverChecks()).filter((c) => /^stripe-/.test(c.id)); });
after(() => rm(work));

const ROUTE = 'app/api/checkout/route.ts';
const route = (body, head = '') => ({ [ROUTE]: `import { stripe } from '@/lib/stripe';\n${head}\nexport async function POST(req) {\n${body}\n}` });
const pay = (amount, currency = "'usd'") => `await stripe.paymentIntents.create({ amount: ${amount}, currency: ${currency} });`;
const buy = (items) => `await stripe.checkout.sessions.create({ mode: 'payment', line_items: ${items} });`;

/** Scans `first`, replaces the files with `then`, scans again against the first run. Returns the states of the earlier findings. */
async function retest(first, then) {
  const dir = path.join(work, `case${n++}`);
  const repo = path.join(dir, 'app');
  const write = (files) => {
    for (const [file, text] of Object.entries({ 'package.json': '{"dependencies":{"next":"16.0.0","stripe":"18.0.0"}}', ...files })) {
      fs.mkdirSync(path.dirname(path.join(repo, file)), { recursive: true });
      fs.writeFileSync(path.join(repo, file), text);
    }
  };
  const scan = (out, flags = {}) => runPipeline({ mode: 'scan', repo, out: path.join(dir, out), checks, flags: { offline: true, noReview: true, ...flags } });
  write(first);
  const earlier = await scan('first');
  const price = earlier.findings.filter((f) => f.sources[0].ruleId.startsWith('stripe-client-price'));
  assert.ok(price.length, 'the first run has a finding');
  fs.rmSync(repo, { recursive: true, force: true });
  write(then);
  const later = await scan('second', { compare: path.join(dir, 'first') });
  return later.comparison.items.filter((i) => i.previous?.check === 'stripe-client-price').map((i) => i.state);
}

const AMOUNT = route(`const { amount } = await req.json(); ${pay('amount')}`);
const PRICE_ID = route(`const { priceId } = await req.json(); ${buy('[{ price: priceId, quantity: 1 }]')}`);

const NOT_REPAIRS = {
  'Number.parseInt': [AMOUNT, route(`const { amount } = await req.json(); ${pay('Number.parseInt(amount, 10)')}`)],
  'a type-only helper': [AMOUNT, route(`const { amount } = await req.json(); if (!ok(amount)) return; ${pay('amount')}`, `const ok = (v) => typeof v === 'number' && v > 0;`)],
  'a total summed with forEach': [AMOUNT, route(`const { items } = await req.json(); let total = 0; items.forEach((i) => { total += i.price * i.qty; }); ${pay('total')}`)],
  'a prefix-only helper': [PRICE_ID, route(`const { priceId } = await req.json(); if (!ok(priceId)) return; ${buy('[{ price: priceId, quantity: 1 }]')}`, `function ok(id) { return typeof id === 'string' && id.startsWith('price_'); }`)],
  'the query string': [PRICE_ID, route(`const { searchParams } = new URL(req.url); const priceId = searchParams.get('priceId'); ${buy('[{ price: priceId, quantity: 1 }]')}`)],
  'bit operations': [AMOUNT, route(`const { amount } = await req.json(); ${pay('amount | 0')}`)],
  'a move into a helper': [AMOUNT, { ...route(`const { amount } = await req.json(); await createIntent(amount);`, `import { createIntent } from '@/lib/payments';`), 'lib/payments.ts': `import { stripe } from './stripe';\nexport const createIntent = (amount) => ${pay('amount').slice(6)}` }],
  'a floor only': [AMOUNT, route(`const { amount } = await req.json(); ${pay('Math.max(amount, 50)')}`)],
  'an allow list that only logs': [PRICE_ID, route(`const { priceId } = await req.json(); if (!ALLOWED.includes(priceId)) console.warn(priceId); ${buy('[{ price: priceId, quantity: 1 }]')}`, `const ALLOWED = ['price_a'];`)],
  'a handler the check does not follow': [AMOUNT, { [ROUTE]: `import { stripe } from '@/lib/stripe';\nconst handlers = { async POST(req) { const { amount } = await req.json(); ${pay('amount')} } };\nexport const POST = handlers.POST;` }],
  'a header': [AMOUNT, route(`const amount = Number(req.headers.get('x-amount')); ${pay('amount')}`)],
  'a discount with a lower bound': [AMOUNT, route(`const { id, pct } = await req.json(); const p = await db.plan.findUnique({ where: { id } }); if (pct < 0) return; ${pay('Math.round(p.cents * (1 - pct / 100))')}`)],
  'a rename': [AMOUNT, route(`const { amount: total } = await req.json(); ${pay('total')}`)],
  'retrieving the price the caller names': [PRICE_ID, route(`const { priceId } = await req.json(); const price = await stripe.prices.retrieve(priceId); ${buy('[{ price: price.id, quantity: 1 }]')}`)],
};

test('a change that repairs nothing is never reported as fixed', async () => {
  for (const [name, [first, then]] of Object.entries(NOT_REPAIRS)) {
    const states = await retest(first, then);
    assert.ok(states.length && !states.includes('fixed'), `${name}: ${states.join(', ')}`);
  }
});

const CART = route(`const { items } = await req.json(); ${buy('items')}`);
const DISCOUNT = route(`const { id, discount } = await req.json(); const p = await db.plan.findUnique({ where: { id } }); ${pay('p.cents - discount')}`);
const QUANTITY = route(`const { quantity } = await req.json(); ${buy('[{ price: process.env.STRIPE_PRICE_A, quantity }]')}`);
const CURRENCY = route(`const { id, currency } = await req.json(); const p = await db.plan.findUnique({ where: { id } }); ${pay('p.cents', 'currency')}`);
const SPREAD = route(`const body = await req.json(); await stripe.checkout.sessions.create({ ...body });`);
const PRICES = `const PRICES = { solo: process.env.STRIPE_PRICE_SOLO, team: process.env.STRIPE_PRICE_TEAM };`;

const REPAIRS = {
  'amount from a server map': [AMOUNT, route(`const { plan } = await req.json(); const amount = AMOUNTS[plan]; if (!amount) return; ${pay('amount')}`, 'const AMOUNTS = { solo: 900 };')],
  'price id from a server map': [PRICE_ID, route(`const { plan } = await req.json(); const price = PRICES[plan]; if (!price) return; ${buy('[{ price, quantity: 1 }]')}`, PRICES)],
  'price id checked against a list': [PRICE_ID, route(`const { priceId } = await req.json(); if (!Object.values(PRICES).includes(priceId)) return new Response('no', { status: 400 }); ${buy('[{ price: priceId, quantity: 1 }]')}`, PRICES)],
  'list built on the server': [CART, route(`const { items } = await req.json(); ${buy(`items.map((i) => { const price = PRICES[i.id]; if (!price || !Number.isInteger(i.quantity) || i.quantity < 1) throw new Error('bad'); return { price, quantity: i.quantity }; })`)}`, PRICES)],
  'every entry checked first': [CART, route(`const { items } = await req.json(); if (!items.every((i) => Object.values(PRICES).includes(i.price) && Number.isInteger(i.quantity) && i.quantity >= 1)) return; ${buy('items.map((i) => ({ price: i.price, quantity: i.quantity }))')}`, PRICES)],
  'discount looked up by code': [DISCOUNT, route(`const { id, code } = await req.json(); const p = await db.plan.findUnique({ where: { id } }); const coupon = await db.coupon.findUnique({ where: { code } }); ${pay('p.cents - coupon.cents')}`)],
  'quantity with a lowest value': [QUANTITY, route(`const { quantity } = await req.json(); if (!Number.isInteger(quantity) || quantity < 1 || quantity > 20) return; ${buy('[{ price: process.env.STRIPE_PRICE_A, quantity }]')}`)],
  'currency set on the server': [CURRENCY, route(`const { id } = await req.json(); const p = await db.plan.findUnique({ where: { id } }); ${pay('p.cents')}`)],
  'fields copied by name': [SPREAD, route(`const { plan } = await req.json(); const price = PRICES[plan]; if (!price) return; ${buy('[{ price, quantity: 1 }]')}`, PRICES)],
};

test('each repair the findings advise is reported as fixed', async () => {
  for (const [name, [first, then]] of Object.entries(REPAIRS)) {
    const states = await retest(first, then);
    assert.deepEqual([...new Set(states)], ['fixed'], name);
  }
});
