// The second final review: a PASS that was not earned. Every test runs the command line.
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { makeSecrets, rm, tmp } from './helpers/index.mjs';

const work = tmp('vsg-final2-');
after(() => rm(work));
let n = 0;

function project(files) {
  const dir = path.join(work, `p${++n}`);
  for (const [name, text] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
    fs.writeFileSync(path.join(dir, name), text);
  }
  return dir;
}
const write = (dir, name, text) => fs.writeFileSync(path.join(dir, name), text);
function scan(dir, ...more) {
  const out = path.join(work, `out${++n}`);
  const r = spawnSync(process.execPath, [path.resolve('bin/vsg.mjs'), 'scan', dir, '--offline', '--json', '--out', out, ...more], { encoding: 'utf8', env: { ...process.env, VSG_HOME: path.join(work, 'home') } });
  return { code: r.status, out, ...JSON.parse(r.stdout) };
}
const pkg = (deps) => JSON.stringify({ name: 'app', dependencies: deps });
const retestStates = (run) => JSON.parse(fs.readFileSync(path.join(run.out, 'findings.json'), 'utf8')).comparison.items.map((i) => i.state);

const server = (where) => `const express = require('express');
const app = express();
const { db } = require('./db');
${where}
`;
const unsafeWhere = server(`app.get('/o', async (req, res) => res.json(await db.collection('o').find({ $where: "this.owner == '" + req.query.owner + "'" }).toArray()));`);
const hiddenWhere = server(`function clause(v) { return "this.owner == '" + v + "'"; }
app.get('/o', async (req, res) => res.json(await db.collection('o').find({ $where: clause(req.query.owner) }).toArray()));`);

test('F2a: a must-fix finding that can no longer be verified keeps the gate closed, on every later retest, until accepted by a person', () => {
  const dir = project({ 'package.json': pkg({ express: '4.0.0', mongodb: '6.0.0' }), 'db.js': 'exports.db = require("mongodb");\n', 'server.js': unsafeWhere });
  const first = scan(dir);
  assert.equal(first.verdict, 'BLOCKED');
  write(dir, 'server.js', hiddenWhere);
  const second = scan(dir, '--compare', first.out);
  assert.deepEqual([second.verdict, second.code], ['INCOMPLETE', 2]);
  assert.match(second.headline, /1 earlier must-fix finding could not be verified/);
  const third = scan(dir, '--compare', second.out);
  assert.equal(third.verdict, 'INCOMPLETE');
  const { fingerprint } = JSON.parse(fs.readFileSync(path.join(first.out, 'findings.json'), 'utf8')).findings.find((f) => f.blocking);
  const day = new Date().toISOString().slice(0, 10);
  write(dir, 'vsg.accept.json', JSON.stringify([{ fingerprint, reason: 'checked by hand in the running app', approvedBy: 'Sam Rivera', approvedAt: day, expires: day }]));
  assert.equal(scan(dir, '--compare', first.out).verdict, 'PASS');
});

const hook = (verify) => `import Stripe from 'stripe';
const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
export async function POST(req: Request) {
  const body = await req.text();
  const secret = process.env.STRIPE_WEBHOOK_SECRET;
  ${verify}
  if (event.type === 'checkout.session.completed') console.log(event.data.object.id);
  return Response.json({ ok: true });
}
`;

test('F2b: a signature check that a missing secret switches off blocks; a non-repair is not "fixed", the advised fix is', () => {
  const file = 'app/api/stripe/route.ts';
  const dir = project({ 'package.json': pkg({ next: '16.0.0', stripe: '18.0.0' }), [file]: hook(`const event = secret ? stripe.webhooks.constructEvent(body, req.headers.get('stripe-signature')!, secret) : JSON.parse(body);`) });
  const first = scan(dir);
  assert.equal(first.verdict, 'BLOCKED');
  write(dir, file, hook(`let event;\n  if (secret) event = stripe.webhooks.constructEvent(body, req.headers.get('stripe-signature')!, secret);\n  else event = JSON.parse(body);`));
  const wrapped = scan(dir, '--compare', first.out);
  assert.equal(wrapped.verdict, 'BLOCKED');
  assert.ok(!retestStates(wrapped).includes('fixed'));
  write(dir, file, hook(`const event = stripe.webhooks.constructEvent(body, req.headers.get('stripe-signature')!, secret!);`));
  const fixed = scan(dir, '--compare', first.out);
  assert.equal(fixed.verdict, 'PASS');
  assert.ok(retestStates(fixed).includes('fixed'));
});

test('F2c: a live key blocks in a test file and when it is joined from string literals; a test key in a test file does not', () => {
  const live = makeSecrets().stripe;
  const blocks = (files) => scan(project({ 'package.json': pkg({}), ...files })).verdict;
  assert.equal(blocks({ '__tests__/pay.test.js': `const k = '${live}';\n` }), 'BLOCKED');
  assert.equal(blocks({ 'lib/pay.js': `const k = '${live.slice(0, 8)}' +\n  '${live.slice(8)}';\n` }), 'BLOCKED');
  assert.equal(blocks({ '__tests__/pay.test.js': `const k = '${live.replace('_live_', '_test_')}';\n` }), 'PASS');
});

const buy = (amount) => `import Stripe from 'stripe';
const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
export async function POST(req: Request) {
  const body = await req.json();
  const intent = await stripe.paymentIntents.create({ amount: ${amount}, currency: 'usd', metadata: { note: body.note } });
  return Response.json({ secret: intent.client_secret });
}
`;

test('F4: route-auth leaves a guest payment with a server price alone, and still blocks a price from the request', () => {
  const file = 'app/api/buy/route.ts';
  const dir = project({ 'package.json': pkg({ next: '16.0.0', stripe: '18.0.0' }), [file]: buy('1999') });
  const safe = scan(dir);
  assert.deepEqual([safe.verdict, safe.couldNotVerify.length], ['PASS', 0]);
  write(dir, file, buy('body.amount'));
  const unsafe = scan(dir);
  assert.equal(unsafe.verdict, 'BLOCKED');
  // the price is what blocks: starting a checkout signed out is meant, so route-auth only lists it to be decided
  assert.match(JSON.stringify(unsafe.mustFix), /Customers can choose what they pay/);
  write(dir, file, buy('1999'));
  const again = scan(dir, '--compare', unsafe.out);
  const items = JSON.parse(fs.readFileSync(path.join(again.out, 'findings.json'), 'utf8')).comparison.items;
  assert.deepEqual([again.verdict, items.filter((i) => i.previous?.wasBlocking && i.state !== 'fixed')], ['PASS', []]);
});

test('F5: a tool or an empty reason accepts nothing; a person can, and the first line says the PASS rests on it', () => {
  const dir = project({ 'package.json': pkg({}), 'lib/pay.js': `const k = '${makeSecrets().stripe}';\n` });
  const first = scan(dir);
  const { fingerprint } = JSON.parse(fs.readFileSync(path.join(first.out, 'findings.json'), 'utf8')).findings.find((f) => f.blocking);
  const day = new Date().toISOString().slice(0, 10);
  const accept = (approvedBy, reason) => write(dir, 'vsg.accept.json', JSON.stringify([{ fingerprint, approvedBy, reason, approvedAt: day, expires: day }]));
  for (const [by, reason] of [['assistant', 'the key was revoked last week'], ['Claude Code', 'the key was revoked last week'], ['Sam Rivera', 'ok']]) {
    accept(by, reason);
    assert.equal(scan(dir).verdict, 'BLOCKED', `${by}: ${reason}`);
  }
  accept('Sam Rivera', 'the key was revoked last week');
  const held = scan(dir);
  assert.equal(held.verdict, 'PASS');
  assert.equal(held.headline, 'PASS: resting on 1 accepted must-fix finding');
  assert.match(held.details.join(' '), /^The highest rated of them is critical \(1 critical\)\. Accepted by Sam Rivera/);
  assert.equal(held.counts.acceptedMustFix.count, 1);
  assert.ok(fs.readFileSync(path.join(held.out, 'report.md'), 'utf8').startsWith(`# ${held.headline}`));
});

test('a first run with an item VSG could not verify passes, and the first lines say so', () => {
  const dir = project({ 'package.json': pkg({ '@supabase/supabase-js': '2.0.0' }), 'lib/db.js': "import { createClient } from '@supabase/supabase-js';\nexport const db = createClient(process.env.URL, process.env.ANON);\nexport const all = () => db.from('orders').select('*');\n" });
  const run = scan(dir);
  assert.deepEqual([run.verdict, run.code, run.counts.unverified], ['PASS', 0, 1]);
  assert.match(run.details.join(' '), /1 thing could not be verified\. Known holes in your packages were not looked up \(offline\)\.$/);
  assert.match(run.couldNotVerify[0].toVerify, /supabase\/migrations\//);
  const text = spawnSync(process.execPath, [path.resolve('bin/vsg.mjs'), 'scan', dir, '--offline', '--out', path.join(work, 'text-out')], { encoding: 'utf8', env: { ...process.env, VSG_HOME: path.join(work, 'home') } }).stdout.split('\n');
  assert.equal(text[0].trim(), run.headline);
  assert.match(text.slice(1, 8).join('\n'), /^\s*Not verified: VSG found no migrations/m);
  const report = fs.readFileSync(path.join(run.out, 'report.md'), 'utf8').split('\n');
  assert.equal(report[0], `# ${run.headline}`);
  assert.ok(report.slice(1, 12).some((l) => l.startsWith('- Not verified: ')));
});

const open = hook('const event = JSON.parse(body);');
const closed = hook("const event = stripe.webhooks.constructEvent(body, req.headers.get('stripe-signature')!, secret!);");
const two = () => ({ 'package.json': pkg({ next: '16.0.0', stripe: '18.0.0' }), 'app/api/a/route.ts': open, 'app/api/b/route.ts': open });
function record(dir, run, file, approvedBy = 'Sam Rivera') {
  const all = JSON.parse(fs.readFileSync(path.join(run.out, 'findings.json'), 'utf8')).findings.filter((f) => f.blocking && file.some((x) => f.location.file.includes(x)));
  const day = new Date().toISOString().slice(0, 10);
  write(dir, 'vsg.accept.json', JSON.stringify(all.map((f) => ({ fingerprint: f.fingerprint, reason: 'blocked at the proxy, checked today', approvedBy, approvedAt: day, expires: day }))));
}

test('a record added between two runs does not spoil the retest of what was fixed', () => {
  const dir = project(two());
  const first = scan(dir);
  assert.equal(first.counts.blocking, 2);
  write(dir, 'app/api/a/route.ts', closed);
  record(dir, first, ['api/b/'], 'assistant');
  const refused = scan(dir, '--compare', first.out);
  assert.equal(refused.verdict, 'BLOCKED');
  const text = spawnSync(process.execPath, [path.resolve('bin/vsg.mjs'), 'scan', dir, '--offline', '--compare', first.out, '--out', path.join(work, 'refused')], { encoding: 'utf8', env: { ...process.env, VSG_HOME: path.join(work, 'home') } }).stdout;
  assert.match(text.replace(/\s+/g, ' '), /Ignored in vsg\.accept\.json.*is the name of a tool or a placeholder/);
  record(dir, first, ['api/b/']);
  const run = scan(dir, '--compare', first.out);
  assert.deepEqual([run.verdict, run.code, run.comparison.counts.fixed, run.comparison.counts.accepted], ['PASS', 0, 1, 1]);
  assert.match(run.details[0], /^Since the earlier run: 1 fixed, 1 accepted by Sam Rivera\./);
});

test('two accepted and nothing fixed passes, and says what it rests on', () => {
  const dir = project(two());
  const first = scan(dir);
  record(dir, first, ['api/a/', 'api/b/']);
  const run = scan(dir, '--compare', first.out);
  assert.deepEqual([run.verdict, run.comparison.counts.fixed, run.comparison.counts.accepted], ['PASS', 0, 2]);
  assert.match([run.headline, ...run.details].join(' '), /resting on 2 accepted must-fix findings .*The highest rated of them is high \(2 high\)\. Accepted by Sam Rivera/);
});

test('another setting changed between the runs still means nothing is called fixed', () => {
  const dir = project(two());
  const first = scan(dir);
  write(dir, 'app/api/a/route.ts', closed);
  write(dir, 'vsg.config.json', JSON.stringify({ requiredChecks: { remove: [{ check: 'env-exposure', reason: 'not used here' }] } }));
  const run = scan(dir, '--compare', first.out);
  assert.equal(run.comparison.counts.fixed, 0);
  assert.equal(run.verdict, 'BLOCKED');
});
