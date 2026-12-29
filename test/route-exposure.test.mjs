// When an open handler or action blocks, when it is only something to decide, and which guards count. All projects here are made up.
import { after, test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { discoverChecks } from '../src/core/checks.mjs';
import { runPipeline } from '../src/core/pipeline.mjs';

const work = fs.mkdtempSync(path.join(os.tmpdir(), 'vsg-exposure-'));
after(() => fs.rmSync(work, { recursive: true, force: true }));
const checks = await discoverChecks();
let n = 0;

async function run(files, id = 'route-auth') {
  const repo = path.join(work, `p${n++}`);
  const all = { 'package.json': '{"name":"t","dependencies":{"next":"15.1.0"}}', ...files };
  for (const [rel, text] of Object.entries(all)) {
    fs.mkdirSync(path.dirname(path.join(repo, rel)), { recursive: true });
    fs.writeFileSync(path.join(repo, rel), text);
  }
  const result = await runPipeline({ mode: 'scan', repo, out: `${repo}-out`, checks: checks.filter((c) => c.id === id), flags: { offline: true, noReview: true } });
  return { findings: result.findings.filter((f) => f.check === id), reason: result.coverage.find((c) => c.id === id).reason };
}
/** "block", "note" (medium, to decide) or "ask" (could not verify) for each file that has a finding. */
const levels = ({ findings }) => findings.map((f) => `${f.blocking ? 'block' : f.unverified ? 'ask' : 'decide'} ${f.location.file}`).sort();

const post = (body, head = '') => `${head}\nexport async function POST(req: Request) {\n  ${body}\n  return Response.json({});\n}\n`;
const DENY = "return new Response('no', { status: 401 });";
const DEL = 'await db.delete(things);';
const AT = 'app/api/things/route.ts';
const guardedBy = (guard, head) => ({ [AT]: post(`${guard}\n  ${DEL}`, head) });

// ---- guards that are recognised ----

const SAFE_SHAPES = {
  'a job secret tested by a helper that answers with Boolean()': {
    ...guardedBy(`if (!isJobCall(req.headers.get('authorization'), process.env.JOB_SECRET)) ${DENY}`, "import { isJobCall } from '@/lib/jobs';"),
    'lib/jobs.ts': 'export function isJobCall(header: string | null, secret?: string) { return Boolean(secret && header === `Bearer ${secret}`); }\n',
  },
  'a shared secret header for internal calls': guardedBy(`if (req.headers.get('x-internal-secret') !== process.env.INTERNAL_SECRET) ${DENY}`),
  'an API key looked up in what the server stored': guardedBy(`const key = req.headers.get('x-api-key');\n  const row = await prisma.apiKey.findUnique({ where: { hash: key } });\n  if (!row) ${DENY}`),
  'an API key in the server\'s own list': guardedBy(`if (!process.env.API_KEYS.split(',').includes(req.headers.get('x-api-key'))) ${DENY}`),
  'a signature checked by a package': guardedBy(`const body = await req.text();\n  if (!verifySignature(body, req.headers.get('x-hub-signature-256'))) ${DENY}`, "import { verifySignature } from 'some-hooks';"),
  'an admin helper of the project called at the top': {
    ...guardedBy(`await requireAdmin();`, "import { requireAdmin } from '@/lib/roles';"),
    'lib/roles.ts': "import { auth } from '@/auth';\nexport async function requireAdmin() { const session = await auth(); if (session?.user?.role !== 'admin') throw new Error('no'); }\n",
  },
  'a wrapper of the project that turns strangers away': {
    [AT]: "import { guarded } from '@/lib/guard';\nexport const POST = guarded(async () => { await db.delete(things); return Response.json({}); });\n",
    'lib/guard.ts': "import { auth } from '@/auth';\nexport function guarded(handler) { return async (req) => { const session = await auth(); if (!session) return new Response('no', { status: 401 }); return handler(req); }; }\n",
  },
};
for (const [name, files] of Object.entries(SAFE_SHAPES)) {
  test(`guard: ${name}`, async () => {
    const result = await run(files);
    assert.deepEqual(levels(result), []);
    assert.equal(result.reason, '');
  });
}

// ---- guards that may be there, where VSG cannot tell ----

const UNCLEAR = {
  'an admin helper VSG cannot read': guardedBy(`if (!(await isAdmin(req))) ${DENY}`, "import { isAdmin } from 'some-sso';"),
  'a wrapper VSG cannot read': { [AT]: "import { protect } from 'some-sso';\nexport const POST = protect(async () => { await db.delete(things); return Response.json({}); });\n" },
  'a middleware that covers the path': {
    [AT]: post(DEL),
    'middleware.ts': "export { auth as middleware } from '@/auth';\n",
  },
};
for (const [name, files] of Object.entries(UNCLEAR)) {
  test(`could not tell: ${name}`, async () => {
    const result = await run(files);
    assert.deepEqual(levels(result), [], 'a gap in what VSG saw is not a finding');
    assert.equal(result.reason, `guarded, not traced: this route handler: ${AT}#POST`);
  });
}

test('could not tell: server actions are noted too', async () => {
  const result = await run({ 'app/actions.ts': "'use server';\nimport { protect } from 'some-sso';\nexport const wipe = protect(async () => { await db.delete(things); });\n" }, 'server-action-auth');
  assert.equal(result.reason, 'guarded, not traced: this server action: app/actions.ts#wipe');
});

// ---- open on purpose, or not ----

const FORM = post('await db.insert(entries).values(await req.json());');

test('a plain public form is something to decide and to limit, never a block or a call for sign-in', async () => {
  const result = await run({ 'app/api/quote/route.ts': FORM });
  assert.deepEqual(levels(result), ['decide app/api/quote/route.ts']);
  const [f] = result.findings;
  assert.equal(f.severity, 'medium');
  assert.match(f.title, /works for anyone: check that is meant, and that it is limited\.$/);
  assert.match(f.fix, /First decide whether this has to work for somebody who is not signed in\..*limit it.*cannot be guessed, or belongs to the caller/s);
  assert.doesNotMatch(f.fix, /sign-in check|getUser|answer 401/i);
});

test('counting an opening is not a block, even for a record other handlers protect', async () => {
  const result = await run({
    'app/api/track/[id]/route.ts': "export async function GET(req: Request, { params }) {\n  await prisma.campaign.update({ where: { id: params.id }, data: { openedAt: new Date(), opens: { increment: 1 } } });\n  return new Response('');\n}\n",
    'app/api/campaigns/[id]/route.ts': `import { auth } from '@/auth';\nexport async function DELETE(req: Request, { params }) {\n  const session = await auth();\n  if (!session) ${DENY}\n  await prisma.campaign.delete({ where: { id: params.id } });\n  return Response.json({});\n}\n`,
  });
  assert.deepEqual(levels(result), ['decide app/api/track/[id]/route.ts']);
});

// ---- the second signs that make it block ----

const blocks = async (files, say, id, at = Object.keys(files)[0]) => {
  const result = await run(files, id);
  assert.deepEqual(levels(result), [`block ${at}`]);
  assert.match(result.findings[0].description, say);
};
const UPDATE = 'await prisma.order.update({ where: { id: (await req.json()).id }, data: { state: \'paid\' } });';

test('signal: a privileged path', () => blocks({ 'app/api/admin/banner/route.ts': FORM }, /marks it as something only your own people/));

test('signal: a privileged action name', () => blocks({ 'app/actions.ts': "'use server';\nexport async function adminAddNotice(text) { await db.insert(notices).values({ text }); }\n" }, /marks it as something only your own people/, 'server-action-auth'));

test('signal: managing accounts', () => blocks({ [AT]: post('await supabase.auth.admin.deleteUser((await req.json()).id);') }, /manages user accounts/));

test('signal: moving money', () => blocks({ [AT]: post('await stripe.refunds.create({ payment_intent: (await req.json()).id });', "import Stripe from 'stripe';\nconst stripe = new Stripe(process.env.STRIPE_SECRET_KEY);") }, /moves money/));

test('signal: a message whose address and words the caller chooses', () => blocks({ [AT]: post('const { to, subject, html } = await req.json();\n  await resend.emails.send({ from: \'a@b.co\', to, subject, html });', "import { Resend } from 'resend';\nconst resend = new Resend(process.env.RESEND_API_KEY);") }, /anyone can send mail in your name/));

test('signal: deleting with no key, token or sign-in', () => blocks({ [AT]: post(DEL) }, /deletes records/));

test('signal: an id from the request, on data the project protects elsewhere', () => blocks({
  'app/api/pay/route.ts': post(UPDATE),
  'app/api/orders/route.ts': `import { auth } from '@/auth';\nexport async function DELETE(req: Request) {\n  const session = await auth();\n  if (!session) ${DENY}\n  await prisma.order.deleteMany({ where: { userId: session.user.id } });\n  return Response.json({});\n}\n`,
}, /in a table that other parts of your app only change after checking/));

test('signal: the handlers beside it check who is calling', () => blocks({
  'app/api/projects/archive/route.ts': post('await db.update(flags).set({ featured: true });'),
  'app/api/projects/route.ts': `import { auth } from '@/auth';\nexport async function POST() {\n  const session = await auth();\n  if (!session) ${DENY}\n  await db.insert(projects).values({ owner: session.user.id });\n  return Response.json({});\n}\n`,
}, /handlers beside it check who is calling/));

test('the same change with none of those signs is something to decide', async () => {
  assert.deepEqual(levels(await run({ 'app/api/pay/route.ts': post(UPDATE) })), ['decide app/api/pay/route.ts']);
});

test('signal: the user is looked up and the change happens whatever the answer is', () => blocks({
  [AT]: post("const supabase = await createClient();\n  await supabase.auth.getUser();\n  await supabase.from('things').update({ name: 'x' }).eq('slot', 1);", "import { createClient } from '@/lib/supabase/server';"),
}, /the check that was meant is not there/));

test('signal: setting what somebody has paid for', () => blocks({ [AT]: post('await db.update(accounts).set({ credits: 500 });') }, /sets what (somebody has paid for|a user is allowed to do)/));

test('signal: cancelling or archiving records', () => blocks({ [AT]: post('await db.update(things).set({ archived: true });') }, /cancels, archives or switches off/));

test('signal: the caller\'s own object written over a record', () => blocks({ [AT]: post('const body = await req.json();\n  await prisma.setting.update({ where: { key: \'site\' }, data: body });') }, /whatever fields the caller sends/));

test('signal: an invitation to an address the caller chooses', () => blocks({
  'app/actions.ts': "'use server';\nimport { Resend } from 'resend';\nconst resend = new Resend(process.env.RESEND_API_KEY);\nexport async function sendInvite(email) { await resend.emails.send({ from: 'a@b.co', to: email, subject: 'Join', html: '<p>Join</p>' }); }\n",
}, /sends invitations/, 'server-action-auth'));

test('signal: an id from the request, changed with the key that skips the access rules', () => blocks({
  [AT]: post("const supabase = createAdminClient();\n  const { id, name } = await req.json();\n  await supabase.from('things').update({ name }).eq('id', id);", "import { createAdminClient } from '@/lib/supabase/admin';"),
}, /skips your database's access rules/));

test('only a High finding says that data is changed without a check; below that the title says what is true', async () => {
  const files = {
    'app/api/signup/route.ts': "import bcrypt from 'bcryptjs';\nimport { db } from '../../../lib/db';\nexport async function PUT(req) { const { email, password } = await req.json(); await db.insert(users).values({ email, password: await bcrypt.hash(password, 10) }); return Response.json({}); }\n",
    'app/api/track/route.ts': "export async function POST(req) { await db.insert(events).values(await req.json()); return Response.json({}); }\n",
    'app/api/admin/wipe/route.ts': "export async function DELETE() { await db.delete(things); return Response.json({}); }\n",
    'app/actions.ts': "'use server';\nexport async function maybe(flag) { if (flag) await auth(); await db.insert(notes).values({ flag }); }\n",
  };
  for (const check of ['route-auth', 'server-action-auth']) {
    const { findings } = await run(files, check);
    assert.ok(findings.length, check);
    for (const f of findings) {
      if (f.severity === 'high') assert.match(f.title, /changes data without checking who is calling it/);
      else {
        assert.doesNotMatch(f.title, /without checking/, f.title);
        assert.match(f.title, /works for anyone|may work for anyone/);
      }
    }
  }
});
