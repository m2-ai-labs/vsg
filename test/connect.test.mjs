// Where the expert review and the result meet: one flaw is shown once, results point at `vsg review`, the pending state is still
// recognised, and the second look is said in one line. Any assistant here is the stand-in; no real one is ever started.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, test } from 'node:test';
import { main } from '../src/cli/index.mjs';
import { makeFinding } from '../src/core/findings.mjs';
import { applyPolicy, countsOf, evidenceStrength, verdictFor } from '../src/core/gate.mjs';
import { fixFirst } from '../src/core/report.mjs';
import { linkTwins, shownOnce } from '../src/core/twins.mjs';
import { BASE_FILES, INVOICE, INVOICE_FILE, readJson, write } from './helpers/review.mjs';
import { standInAssistant } from './helpers/stand-in-assistant.mjs';

const work = fs.mkdtempSync(path.join(os.tmpdir(), 'vsg-connect-'));
const homeBefore = process.env.VSG_HOME;
process.env.VSG_HOME = path.join(work, 'home');
after(() => {
  if (homeBefore === undefined) delete process.env.VSG_HOME; else process.env.VSG_HOME = homeBefore;
  fs.rmSync(work, { recursive: true, force: true });
});
let n = 0;

// ---- one flaw, one entry ----

const CHECKOUT = 'app/api/checkout/route.js';
const price = (over = {}) => makeFinding({
  category: 'code', ruleId: 'client-price', severity: 'high', confidence: 'confirmed', title: 'The price comes from the browser',
  location: { file: CHECKOUT, line: 7 }, subject: `stripe-call:${CHECKOUT}#POST:checkout.sessions.create`, ...over,
}, over.check ?? 'stripe-client-price');
const told = ({ reproduction = 'unreproduced', review = {}, ...over } = {}) => makeFinding({
  category: 'agent-finding', ruleId: 'payments/client-trusted-value', key: `payments|route:POST /api/checkout|${review.weakness ?? 'client-trusted-value'}`,
  severity: 'high', confidence: reproduction === 'reproduced' ? 'confirmed' : 'high', title: 'A buyer picks the price', location: { file: CHECKOUT, line: 3 },
  evidenceType: 'assistant-review',
  review: { id: 'F1', item: 'route:POST /api/checkout', area: 'payments', weakness: 'client-trusted-value', citations: [`cite1:3-9:0123456789abcdef0123:${CHECKOUT}`], reproduction, ...review },
  ...over,
}, 'agent-review');
const joined = (...list) => linkTwins(applyPolicy(list));
const only = (list) => { const shown = shownOnce(list); assert.equal(shown.length, 1); return shown[0]; };

test('the same flaw from a VSG check and from the review is one entry, and the proven one is kept', () => {
  const list = joined(price(), told({ reproduction: 'reproduced' }));
  const kept = only(list);
  assert.equal(kept.evidenceType, 'assistant-review');
  assert.equal(kept.alsoFoundBy[0].check, 'stripe-client-price');
  assert.equal(kept.alsoFoundBy[0].where, `${CHECKOUT}:7`);
  assert.equal(countsOf(list).blocking, 1);
  assert.equal(countsOf(list).total, 1);
  assert.equal(list.length, 2, 'both stay in the results, for a retest and an acceptance');
  assert.equal(fixFirst(shownOnce(list)).length, 1);
  assert.equal(verdictFor(list, []), 'BLOCKED');
});

test('joining two entries never turns a must-fix or an unproven serious problem into less', () => {
  // VSG's blocks, the review's was not proven: VSG's is the one shown
  const unproven = joined(price(), told());
  assert.equal(only(unproven).check, 'stripe-client-price');
  assert.equal(countsOf(unproven).blocking, 1);
  assert.equal(countsOf(unproven).unproven, undefined);
  assert.equal(only(joined(price(), told({ reproduction: 'not-reproduced' }))).alsoFoundBy[0].notShown, true);
  // a higher rating by VSG keeps VSG's entry, and the test that showed the flaw still counts for it
  const critical = joined(price({ severity: 'critical' }), told({ reproduction: 'reproduced' }));
  assert.equal(only(critical).severity, 'critical');
  assert.equal(only(critical).provenTwin, true);
  assert.equal(evidenceStrength(only(critical)), 0);
  // VSG's does not block: the unproven High stays in front, so the result stays short of a pass
  const low = joined(price({ severity: 'medium' }), told());
  assert.equal(only(low).evidenceType, 'assistant-review');
  assert.equal(verdictFor(low, []), 'INCOMPLETE');
});

test('a different problem on the same line, a related one and an accepted one stay apart', () => {
  assert.equal(shownOnce(joined(price(), told({ review: { weakness: 'missing-rate-limit' } }))).length, 2);
  const vsg = price();
  assert.equal(shownOnce(joined(vsg, told({ review: { relatedTo: vsg.id } }))).length, 2, 'the assistant said it is another problem');
  assert.equal(shownOnce(joined(price({ location: { file: CHECKOUT, line: 40 } }), told())).length, 2, 'another place');
  assert.equal(shownOnce(joined({ ...price(), status: 'accepted' }, told())).length, 2);
});

test('the same inventory item joins a finding that has no line of its own', () => {
  const table = makeFinding({ category: 'supabase', ruleId: 'rls-off', severity: 'high', title: 'Row level security is off', location: { file: 'supabase/migrations/001.sql' }, subject: 'table:public.orders' }, 'supabase-static');
  const review = told({ reproduction: 'reproduced', review: { item: 'table:public.orders', weakness: 'insecure-database-policy' } });
  assert.equal(only(joined(table, review)).evidenceType, 'assistant-review');
});

// ---- the whole command ----

const SHOP = {
  'package.json': `${JSON.stringify({ name: 'shop', private: true, type: 'module', dependencies: { next: '16.0.0', stripe: '18.0.0' } }, null, 2)}\n`,
  [CHECKOUT]: `import Stripe from 'stripe';
const stripe = new Stripe(process.env.STRIPE_SECRET_KEY);

export async function POST(request) {
  const { priceId } = await request.json();
  const session = await stripe.checkout.sessions.create({
    line_items: [{ price: priceId, quantity: 1 }],
    mode: 'payment',
  });
  return Response.json({ url: session.url });
}
`,
};
const ITEM = 'route:POST /api/checkout';
const PRICE_FLAW = { item: ITEM, weakness: 'client-trusted-value', lines: [`${CHECKOUT}:4-9`], title: 'A buyer can pick any price id' };
const PROOF = `import { createRequire } from 'node:module';
const helper = process.env.VSG_PROOF_HELPER;
if (!helper) process.exit(0);
const { reproduced } = createRequire(import.meta.url)(helper);
const target = '../../app/api/checkout/route.js'; // a real test would call it here
reproduced('any price id is taken', target);
`;
const INVOICE_FLAW = { item: INVOICE, weakness: 'missing-ownership-check', lines: [`${INVOICE_FILE}:3-8`], title: 'Invoice is returned to anyone signed in' };

function app(plan = {}, files = {}) {
  const repo = path.join(work, `app ${n++}`);
  for (const [file, text] of Object.entries({ ...BASE_FILES, ...files })) write(repo, file, text);
  const assistant = standInAssistant(path.join(work, `bin${n}`), ['claude'], plan);
  const vsg = async (command, args = [], env = assistant.env) => {
    const stdout = [];
    const stderr = [];
    const code = await main([command, repo, '--offline', ...args], { env, cwd: work, stdout: (l) => stdout.push(l), stderr: (l) => stderr.push(l) });
    return { code, out: stdout.join('\n'), err: stderr.join('\n'), flat: stdout.join(' ').replace(/\s+/g, ' ') };
  };
  return { repo, assistant, vsg, at: (...p) => path.join(repo, '.vsg', ...p) };
}

test('vsg review shows the price flaw once, as proven, and says both found it', async () => {
  const a = app({ findings: [PRICE_FLAW], test: PROOF }, SHOP);
  const r = await a.vsg('review');
  assert.equal(r.code, 1, r.out + r.err);
  const doc = readJson(a.at('findings.json'));
  const vsg = doc.findings.find((f) => f.check === 'stripe-client-price');
  const review = doc.findings.find((f) => f.check === 'agent-review');
  assert.ok(vsg && review, r.out);
  assert.equal(vsg.sameAs, review.id);
  assert.equal(doc.counts.blocking, doc.findings.filter((f) => f.blocking && !f.sameAs).length);
  assert.match(r.out, /Must fix 1 of 1: high: A buyer can pick any price id/);
  assert.match(r.flat, /Observed in an isolated test of your code \(some services simulated\)\. .*VSG's own stripe-client-price check found it too \(app\/api\/checkout\/route\.js:\d+\)\. Shown once/);
  assert.ok(!r.out.includes(vsg.title), r.out);
  assert.ok(r.out.split('\n').length <= 30, r.out);
  assert.doesNotMatch(r.out, /Did not apply|What this run did not check/);
  assert.match(r.flat, /Not reviewed: your live site; .*The report says how to check them\./);
    const report = fs.readFileSync(a.at('report-details.md'), 'utf8');
  assert.match(report, /Found twice, shown once: VSG's own stripe-client-price check/);
  assert.match(report, /^## Not tested$/m);
  assert.equal(report.split('## Must fix')[1].split('\n## ')[0].match(/^\d+\. \*\*/gm).length, 1);
  // a retest keeps both records, and calls neither fixed while the code is as it was
  const again = await a.vsg('review', ['--compare', a.at()]);
  assert.equal(again.code, 1, again.out + again.err);
  assert.match(again.out, /0 fixed/);
  assert.match(again.out, /Must fix 1 of 1/);
});

test('results point at vsg review, with the path by hand as the fallback', async () => {
  const a = app();
  const scan = await a.vsg('scan');
  assert.match(scan.flat, /expert review of how the app handles access, data and money \(run vsg review\)/);
  const deep = await a.vsg('deep');
  assert.match(deep.out, /^NOT FINISHED: the expert review is still waiting for your assistant/);
  assert.match(deep.flat, /Next: Run vsg review ".*" --offline, and your own coding assistant does the review for you\. By hand instead: ask your assistant to follow .*brief\.md and write .*findings\.json, then run vsg report\./);
  // vsg report before the review is written: still not finished
  const early = await a.vsg('report');
  assert.match(early.out, /^NOT FINISHED/);
  assert.match(early.flat, /Next: Run vsg review/);
});

test('vsg review without an assistant is not finished, and says how to do it by hand', async () => {
  const a = app();
  const r = await a.vsg('review', ['--assistant', 'manual']);
  assert.equal(r.code, 2);
  assert.match(r.out, /^NOT FINISHED: the expert review is still waiting for your assistant/);
  assert.match(r.flat, /Next: Open your coding assistant in the project folder and tell it: "Follow .*brief\.md"\..*run vsg report/);
  assert.doesNotMatch(r.flat, /Next: Run vsg review/);
});

test('a project that names a review command does not hide that the review is waiting', async () => {
  const a = app({}, { 'vsg.config.json': JSON.stringify({ agentReview: { command: 'node review.mjs' } }) });
  const r = await a.vsg('deep');
  assert.match(r.out, /^NOT FINISHED/);
});

test('the result says how many items the second look set aside, and where to read why', async () => {
  const a = app({ findings: [INVOICE_FLAW], outcomes: { finding: { outcome: 'refuted', reason: 'The caller is stopped in the line above.', lines: [`${INVOICE_FILE}:4`] } } });
  const r = await a.vsg('review');
  assert.match(r.flat, /Second look: your assistant set 1 item aside as not a problem\. The report says why, under "The second look"\./);
  assert.match(fs.readFileSync(a.at('report-details.md'), 'utf8'), /^## The second look$/m);
});

test('vsg review keeps tests that showed nothing to the report', async () => {
  const none = `import { createRequire } from 'node:module';
const helper = process.env.VSG_PROOF_HELPER;
if (!helper) process.exit(0);
const target = '../../app/api/invoices/[id]/route.js'; // a real test would call it here
createRequire(import.meta.url)(helper).notReproduced('refused', target);
`;
  const a = app({ findings: [INVOICE_FLAW], test: none });
  const r = await a.vsg('review');
  assert.doesNotMatch(r.out, /A test that does not show a flaw/);
  assert.match(r.out, /Verify: high: [^\n]*\n {4}Reported from code, test did not show it\./);
  assert.match(r.out.trim().split('\n').at(-1), /^Report: /);
  const by = await a.vsg('report');
  assert.match(by.out, /A test that does not show a flaw/);
});
