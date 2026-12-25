// The attack-surface inventory (docs/review-contract.md, section 1), over small throwaway projects and the sample app.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { detect } from '../src/core/detect.mjs';
import { REVIEW_AREAS, buildInventory, inventoryPath } from '../src/inventory/index.mjs';

/** Writes the files to a temporary project, hands its folder to fn and removes it. */
function withProject(files, fn) {
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), 'vsg-inv-'));
  try {
    for (const [rel, text] of Object.entries(files)) {
      fs.mkdirSync(path.dirname(path.join(repo, rel)), { recursive: true });
      fs.writeFileSync(path.join(repo, rel), text);
    }
    return fn(repo);
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
}

const build = (files, extra = {}) => withProject(files, (repo) => buildInventory({ repo, detection: detect(repo), ...extra }));
const ids = (inventory, kind) => inventory.items.filter((i) => !kind || i.kind === kind).map((i) => i.id);
const byId = (inventory, id) => inventory.items.find((i) => i.id === id);
const pkg = (...deps) => JSON.stringify({ dependencies: Object.fromEntries(deps.map((d) => [d, '1.0.0'])) });
const GET = 'export async function GET() { return new Response("ok"); }\n';

test('an App Router route gives one item per exported method, with the exact shape', () => {
  const inv = build({ 'app/api/invoices/[id]/route.ts': "// invoices\nexport async function GET() {}\nexport const DELETE = async () => {};\nexport const runtime = 'nodejs';\n" });
  assert.equal(inv.schemaVersion, 1);
  assert.equal(inv.truncated, false);
  assert.equal('sourceHash' in inv, false);
  assert.deepEqual(inv.items.filter((i) => i.kind === 'route'), [
    { id: 'route:DELETE /api/invoices/[id]', kind: 'route', name: 'DELETE /api/invoices/[id]', file: 'app/api/invoices/[id]/route.ts', line: 3, areas: ['access-control'], review: true, detail: {} },
    { id: 'route:GET /api/invoices/[id]', kind: 'route', name: 'GET /api/invoices/[id]', file: 'app/api/invoices/[id]/route.ts', line: 2, areas: ['access-control'], review: true, detail: {} },
  ]);
});

test('url paths drop src/, app/ and route groups and keep dynamic segments', () => {
  const inv = build({
    'src/app/(dashboard)/(x)/teams/[team]/[...rest]/route.ts': GET,
    'app/route.js': GET,
    'app/test/route.ts': GET,
    'app/api/auth/[...nextauth]/route.ts': "import { handlers } from '@/auth';\nexport const { GET, POST } = handlers;\n",
  });
  assert.deepEqual(ids(inv, 'route'), [
    'route:GET /', 'route:GET /api/auth/[...nextauth]', 'route:GET /teams/[team]/[...rest]', 'route:GET /test',
    'route:POST /api/auth/[...nextauth]',
  ]);
});

test('Pages API files give one ANY item', () => {
  const inv = build({
    'pages/api/users/index.ts': 'export default function handler(req, res) { res.end(); }\n',
    'src/pages/api/users/[id].js': 'export default (req, res) => res.end();\n',
    'pages/about.tsx': 'export default function About() { return null; }\n',
  });
  assert.deepEqual(ids(inv, 'route'), ['route:ANY /api/users', 'route:ANY /api/users/[id]']);
  assert.deepEqual(byId(inv, 'route:ANY /api/users/[id]').detail, {});
});

test('an app folder below the root gets the folder suffix, and two files on one URL stay apart', () => {
  const inv = build({
    'apps/web/package.json': pkg('next'),
    'apps/web/src/app/api/x/route.ts': GET,
    'packages/app/package.json': pkg('next'),
    'packages/app/app/api/y/route.ts': GET,
    'app/(a)/z/route.ts': GET,
    'app/(b)/z/route.ts': GET,
  });
  assert.deepEqual(ids(inv, 'route'), ['route:GET /api/x @apps/web', 'route:GET /api/y @packages/app', 'route:GET /z', 'route:GET /z #2']);
});

test('re-exported handlers are followed, and methods VSG cannot list give an ANY item', () => {
  const inv = build({
    'app/api/a/route.ts': "export * from '../../../lib/a';\n",
    'lib/a.ts': "import Stripe from 'stripe';\nexport async function PUT() {}\n",
    'app/api/b/route.ts': "export * from 'some-package';\n",
  });
  assert.deepEqual(ids(inv, 'route'), ['route:ANY /api/b', 'route:PUT /api/a']);
  assert.deepEqual(byId(inv, 'route:ANY /api/b').detail, { unresolved: true });
  assert.deepEqual(byId(inv, 'route:PUT /api/a').areas, ['access-control', 'payments']);
});

test('webhooks are tagged by path and by reading a signature header', () => {
  const inv = build({
    'app/api/webhooks/github/route.ts': 'export async function POST() {}\n',
    'app/api/hooks/x/route.ts': 'export async function POST() {}\n',
    'app/api/events/route.ts': "export async function POST(req) { const s = req.headers.get('svix-signature'); }\n",
    'pages/api/notify.js': "export default function h(req, res) { const s = req.headers['x-hub-signature-256']; res.end(); }\n",
    'app/api/plain/route.ts': "export async function POST(req) { const s = req.headers.get('authorization'); }\n",
  });
  const tagged = inv.items.filter((i) => i.areas.includes('webhooks-integrations') && i.kind === 'route').map((i) => i.id);
  assert.deepEqual(tagged, ['route:ANY /api/notify', 'route:POST /api/events', 'route:POST /api/hooks/x', 'route:POST /api/webhooks/github']);
});

test('payments and ai-features come from what the file imports', () => {
  const route = (line) => `${line}\nexport async function POST() {}\n`;
  const inv = build({
    'app/api/pay/route.ts': route("import Stripe from 'stripe';"),
    'app/api/openai/route.ts': route("import OpenAI from 'openai';"),
    'app/api/claude/route.ts': route("import Anthropic from '@anthropic-ai/sdk';"),
    'app/api/ai/route.ts': route("import { streamText } from 'ai';"),
    'app/api/sdk/route.ts': route("const { openai } = require('@ai-sdk/openai');"),
    'app/api/none/route.ts': route("import x from 'striped';"),
    'app/actions.ts': "'use server';\nimport OpenAI from 'openai';\nimport Stripe from 'stripe';\nexport async function go() {}\n",
  });
  assert.deepEqual(byId(inv, 'route:POST /api/pay').areas, ['access-control', 'payments']);
  for (const name of ['openai', 'claude', 'ai', 'sdk']) assert.deepEqual(byId(inv, `route:POST /api/${name}`).areas, ['access-control', 'ai-features'], name);
  assert.deepEqual(byId(inv, 'route:POST /api/none').areas, ['access-control']);
  assert.deepEqual(byId(inv, 'action:app/actions.ts#go').areas, ['access-control', 'payments', 'ai-features']);
});

test('server actions: named, inline, repeated inline names and wrapped exports', () => {
  const inv = build({
    'app/actions.ts': "'use server';\nimport { a } from './other';\nexport async function save() {}\nexport const remove = withAuth(async () => {});\nexport { a };\nexport const maxDuration = 60;\n",
    'app/page.tsx': "export default function Page() {\n  async function first() { 'use server'; }\n  return <><form action={async () => { 'use server'; }} /><form action={async () => { 'use server'; }} /></>;\n}\n",
  });
  assert.deepEqual(ids(inv, 'action'), [
    'action:app/actions.ts#a', 'action:app/actions.ts#remove', 'action:app/actions.ts#save',
    'action:app/page.tsx#Page:inline', 'action:app/page.tsx#Page:inline:2', 'action:app/page.tsx#first',
  ]);
  assert.deepEqual(byId(inv, 'action:app/actions.ts#save'), {
    id: 'action:app/actions.ts#save', kind: 'action', name: 'app/actions.ts#save', file: 'app/actions.ts', line: 3, areas: ['access-control'], review: true, detail: {},
  });
});

const migration = (sql) => ({ 'supabase/migrations/001.sql': sql });

test('tables carry their final row level security state and policy names', () => {
  const inv = build({
    ...migration(`create table a (id int);
      alter table a enable row level security;
      create policy "b read" on a for select using (true);
      create policy "a write" on a for insert with check (true);
      create table b (id int);
      create table gone (id int);
      create table private.hidden (id int);
      create table api.shown (id int);`),
    'supabase/migrations/002.sql': 'drop table gone;',
    'supabase/config.toml': '[api]\nschemas = ["public", "api"]\n[db]\nport = 1\n',
  });
  assert.deepEqual(ids(inv, 'table'), ['table:api.shown', 'table:public.a', 'table:public.b']);
  assert.deepEqual(byId(inv, 'table:public.a'), {
    id: 'table:public.a', kind: 'table', name: 'public.a', file: 'supabase/migrations/001.sql', line: 1, areas: ['supabase'], review: true,
    detail: { rls: 'enabled', policies: ['a write', 'b read'] },
  });
  assert.deepEqual(byId(inv, 'table:public.b').detail, { rls: 'disabled', policies: [] });
});

test('row level security set by dynamic SQL is unknown', () => {
  const inv = build(migration(`create table c (id int);
    do $$ begin if true then execute 'alter table c enable row level security'; end if; end $$;`));
  assert.deepEqual(byId(inv, 'table:public.c').detail, { rls: 'unknown', policies: [] });
});

test('buckets say whether they are public', () => {
  const inv = build(migration("insert into storage.buckets (id, name, public) values ('avatars', 'avatars', true), ('docs', 'docs', false);"));
  assert.deepEqual(inv.items.filter((i) => i.kind === 'bucket').map((i) => [i.id, i.detail]), [
    ['bucket:avatars', { public: true }], ['bucket:docs', { public: false }],
  ]);
});

test('a supabase folder below the root gets the suffix, and reference copies are left out', () => {
  const inv = build({
    'apps/api/supabase/migrations/001.sql': 'create table t (id int);',
    'docs/supabase/migrations/001.sql': 'create table copy (id int);',
  });
  assert.deepEqual(ids(inv, 'table'), ['table:public.t @apps/api']);
});

test('area rules', () => {
  const areas = (files) => ids(build(files), 'area');
  assert.deepEqual(areas({}), ['area:secrets-config', 'area:supply-chain']);
  assert.deepEqual(areas({ 'app/api/x/route.ts': GET }), ['area:input-handling', 'area:privacy-account-recovery', 'area:secrets-config', 'area:supply-chain']);
  assert.deepEqual(areas({ 'app/a.ts': "'use server';\nexport async function f() {}\n" }), ['area:input-handling', 'area:privacy-account-recovery', 'area:secrets-config', 'area:supply-chain']);
  assert.deepEqual(areas({ 'package.json': pkg('stripe') }), ['area:payments', 'area:secrets-config', 'area:supply-chain']);
  assert.deepEqual(areas({ 'package.json': pkg('openai') }), ['area:ai-features', 'area:secrets-config', 'area:supply-chain']);
  const inv = build({});
  assert.deepEqual(inv.items, [
    { id: 'area:secrets-config', kind: 'area', name: 'secrets-config', file: null, line: null, areas: ['secrets-config'], review: true, detail: {} },
    { id: 'area:supply-chain', kind: 'area', name: 'supply-chain', file: null, line: null, areas: ['supply-chain'], review: true, detail: {} },
  ]);
});

test('env items come from source and example files, never from real .env files', () => {
  const inv = build({
    'lib/a.ts': "const a = process.env.SECRET_KEY;\nconst b = process.env['NEXT_PUBLIC_URL'];\nconst { ONE, TWO: two } = process.env;\nimport.meta.env.VITE_X;\n",
    'worker.py': "import os\nos.getenv('PY_TOKEN')\n",
    '.env.example': 'FROM_EXAMPLE=placeholder\n',
    '.env.local': 'ONLY_IN_REAL_ENV=placeholder\n',
  });
  assert.deepEqual(inv.items.filter((i) => i.kind === 'env').map((i) => [i.id, i.detail.public, i.review]), [
    ['env:FROM_EXAMPLE', false, false], ['env:NEXT_PUBLIC_URL', true, false], ['env:ONE', false, false], ['env:PY_TOKEN', false, false],
    ['env:SECRET_KEY', false, false], ['env:TWO', false, false], ['env:VITE_X', true, false],
  ]);
  assert.deepEqual(byId(inv, 'env:SECRET_KEY'), {
    id: 'env:SECRET_KEY', kind: 'env', name: 'SECRET_KEY', file: 'lib/a.ts', line: 1, areas: ['secrets-config'], review: false, detail: { public: false },
  });
});

test('test files, node_modules, build output and VSG output are never inventoried', () => {
  const action = "'use server';\nexport async function f() { process.env.HIDDEN; }\n";
  const files = {
    'package.json': '{}',
    'node_modules/p/app/api/x/route.ts': GET,
    '.vsg/app/api/x/route.ts': GET,
    'reports/app/api/x/route.ts': GET,
    '.next/server/app/api/x/route.js': GET,
    '.vercel/output/app/api/x/route.js': GET,
    'out/app/api/x/route.js': GET,
    'test/app/api/x/route.ts': GET,
    'app/api/__tests__/x/route.ts': GET,
    'lib/a.test.ts': action,
    'tests/actions.ts': action,
  };
  withProject(files, (repo) => {
    const inv = buildInventory({ repo, detection: detect(repo), out: path.join(repo, 'reports') });
    assert.deepEqual(inv.items.map((i) => i.id), ['area:secrets-config', 'area:supply-chain']);
  });
});

test('the same source gives the same result', () => {
  withProject({
    'app/api/b/route.ts': GET, 'app/api/a/route.ts': GET, 'app/x.ts': "'use server';\nexport async function f() {}\n",
    ...migration('create table t (id int);'),
  }, (repo) => {
    const ctx = () => ({ repo, detection: detect(repo) });
    const first = buildInventory(ctx());
    const second = buildInventory(ctx());
    assert.deepEqual(first, second);
    assert.equal(JSON.stringify(first), JSON.stringify(second));
  });
});

test('more than 2,000 reviewable items truncates the list', () => {
  const tables = Array.from({ length: 2100 }, (_, i) => `create table t${String(i).padStart(4, '0')} (id int);`).join('\n');
  const inv = build({ ...migration(tables), 'lib/a.ts': 'process.env.AFTER;\n' });
  assert.equal(inv.truncated, true);
  assert.equal(inv.items.filter((i) => i.review).length, 2000);
  assert.ok(byId(inv, 'area:secrets-config'));
  assert.ok(byId(inv, 'env:AFTER'));
  assert.ok(byId(inv, 'table:public.t1997'));
  assert.equal(byId(inv, 'table:public.t1998'), undefined);
  assert.equal(build(migration(tables.split('\n').slice(0, 1998).join('\n'))).truncated, false);
});

test('a file that cannot be parsed does not stop the build', () => {
  const inv = build({
    'app/api/webhooks/bad/route.ts': "import Stripe from 'stripe';\nexport function POST( {{{ \"",
    'app/bad.ts': "'use server';\nconst a = \"",
    'app/api/ok/route.ts': GET,
  });
  assert.deepEqual(byId(inv, 'route:ANY /api/webhooks/bad'), {
    id: 'route:ANY /api/webhooks/bad', kind: 'route', name: 'ANY /api/webhooks/bad', file: 'app/api/webhooks/bad/route.ts', line: 1,
    areas: ['access-control', 'webhooks-integrations', 'payments'], review: true, detail: { unparsed: true },
  });
  assert.deepEqual(byId(inv, 'action:app/bad.ts#unparsed').detail, { unparsed: true });
  assert.ok(byId(inv, 'route:GET /api/ok'));
});

test('inventoryPath and the area names', () => {
  assert.equal(inventoryPath('o'), path.join('o', 'inventory.json'));
  assert.ok(REVIEW_AREAS.includes('access-control'));
});

test('the vulnerable sample app lists these items', () => {
  const repo = fileURLToPath(new URL('../examples/sample-saas/vulnerable', import.meta.url));
  const inv = buildInventory({ repo, detection: detect(repo) });
  assert.equal(inv.truncated, false);
  assert.deepEqual(inv.items.map((i) => i.id), [
    'action:app/(dashboard)/settings/actions.ts#updateCompanyProfile',
    'action:app/login/actions.ts#signIn',
    'action:app/login/actions.ts#signOut',
    'area:input-handling',
    'area:payments',
    'area:privacy-account-recovery',
    'area:secrets-config',
    'area:supply-chain',
    'env:NEXT_PUBLIC_APP_URL',
    'env:NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY',
    'env:NEXT_PUBLIC_SUPABASE_ANON_KEY',
    'env:NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY',
    'env:NEXT_PUBLIC_SUPABASE_URL',
    'env:STRIPE_PRICE_ID',
    'env:STRIPE_SECRET_KEY',
    'env:STRIPE_WEBHOOK_SECRET',
    'route:ANY (proxy)',
    'route:GET /api/invoices/[id]',
    'route:POST /api/checkout',
    'route:POST /api/webhooks/stripe',
    'table:public.invoices',
    'table:public.profiles',
    'table:public.subscriptions',
  ]);
});
