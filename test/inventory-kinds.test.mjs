// The parts of an app beyond Next.js routes, actions and Supabase tables: each is either listed one by one or gets an area item that
// names the files to open (docs/review-contract.md, section 1).
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { detect } from '../src/core/detect.mjs';
import { buildInventory } from '../src/inventory/index.mjs';

function build(files) {
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), 'vsg-kind-'));
  try {
    for (const [rel, text] of Object.entries(files)) {
      fs.mkdirSync(path.dirname(path.join(repo, rel)), { recursive: true });
      fs.writeFileSync(path.join(repo, rel), text);
    }
    return buildInventory({ repo, detection: detect(repo) });
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
}
const pkg = (...deps) => JSON.stringify({ dependencies: Object.fromEntries(deps.map((d) => [d, '1.0.0'])) });
const ids = (inv, kind) => inv.items.filter((i) => i.kind === kind && i.review).map((i) => i.id);
const byId = (inv, id) => inv.items.find((i) => i.id === id);
const areas = (inv) => ids(inv, 'area');
const SERVER_AREAS = ['area:input-handling', 'area:privacy-account-recovery'];
const SQL = 'supabase/migrations/001.sql';

test('Supabase Edge Functions are routes, shared helper folders are not', () => {
  const inv = build({
    'supabase/functions/delete-user/index.ts': "Deno.serve(async (req) => new Response(req.headers.get('stripe-signature')));\n",
    'supabase/functions/_shared/index.ts': 'export const x = 1;\n',
  });
  assert.deepEqual(ids(inv, 'route'), ['route:ANY /functions/v1/delete-user']);
  assert.deepEqual(byId(inv, 'route:ANY /functions/v1/delete-user').areas, ['access-control', 'webhooks-integrations']);
  for (const a of SERVER_AREAS) assert.ok(areas(inv).includes(a), a);
});

test('database functions the API can call, views, materialized views and storage.objects policies are listed', () => {
  const inv = build({
    [SQL]: `create table public.profiles (id uuid);
create function public.delete_user(p uuid) returns void language sql security definer as $$ delete from profiles where id = p $$;
create function public.on_new() returns trigger language plpgsql as $$ begin return new; end $$;
create function public.internal() returns int language sql as $$ select 1 $$;
revoke execute on function public.internal() from public, anon, authenticated;
create function private.hidden() returns int language sql as $$ select 1 $$;
create view public.all_profiles as select * from public.profiles;
create materialized view public.mv as select * from public.profiles;
create policy "anyone reads files" on storage.objects for select using (true);
`,
  });
  assert.deepEqual(ids(inv, 'route'), ['route:POST /rest/v1/rpc/delete_user']);
  const rpc = byId(inv, 'route:POST /rest/v1/rpc/delete_user');
  assert.equal(rpc.file, SQL);
  assert.equal(rpc.line, 2);
  assert.deepEqual(rpc.areas, ['access-control', 'supabase']);
  assert.deepEqual(ids(inv, 'table'), ['table:public.all_profiles', 'table:public.mv', 'table:public.profiles', 'table:storage.objects']);
  assert.equal(byId(inv, 'table:public.all_profiles').detail.view, true);
  assert.equal(byId(inv, 'table:public.mv').detail.materialized, true);
  assert.deepEqual(byId(inv, 'table:storage.objects').detail.policies, ['anyone reads files']);
});

test('buckets from config.toml and createBucket calls are listed once each', () => {
  const inv = build({
    'package.json': pkg('@supabase/supabase-js'),
    'supabase/config.toml': '[storage.buckets.avatars]\npublic = true\n\n[storage.buckets.docs]\npublic = false\n',
    'scripts/setup.ts': "await supabase.storage.createBucket('exports', { public: true });\nawait supabase.storage.createBucket('avatars');\n",
  });
  assert.deepEqual(ids(inv, 'bucket'), ['bucket:avatars', 'bucket:docs', 'bucket:exports']);
  assert.equal(byId(inv, 'bucket:avatars').detail.public, true);
  assert.equal(byId(inv, 'bucket:docs').detail.public, false);
  assert.equal(byId(inv, 'bucket:exports').file, 'scripts/setup.ts');
});

test('tables known only from Prisma, Drizzle or the code are listed, and point at SQL that creates them', () => {
  const inv = build({
    'package.json': pkg('@supabase/supabase-js', 'drizzle-orm', '@prisma/client'),
    [SQL]: 'create table public.notes (id int);\nalter table public.notes enable row level security;\n',
    'prisma/schema.prisma': 'model Account {\n  id Int @id\n  @@map("accounts")\n}\nmodel Note {\n  id Int @id\n  @@map("notes")\n}\n',
    'prisma/migrations/1/migration.sql': '-- init\nCREATE TABLE "accounts" ("id" int);\n',
    'db/schema.ts': "import { pgTable, pgSchema } from 'drizzle-orm/pg-core';\nexport const orders = pgTable('orders', {});\nconst audit = pgSchema('audit');\nexport const log = audit.table('log', {});\n",
    'lib/data.ts': "import { supabase } from './supabase';\nsupabase.from('dashboard_only').select();\nsupabase.schema('api').from('keys').select();\nsupabase.from('notes').select();\nsupabase.storage.from('avatars');\nArray.from('abc');\n",
  });
  assert.deepEqual(ids(inv, 'table'), ['table:api.keys', 'table:audit.log', 'table:public.accounts', 'table:public.dashboard_only', 'table:public.notes', 'table:public.orders']);
  const accounts = byId(inv, 'table:public.accounts');
  // a Prisma migration is SQL the Supabase check reads, so this table has its own statement and needs no "source" note
  assert.deepEqual([accounts.file, accounts.line, accounts.detail.source], ['prisma/migrations/1/migration.sql', 2, undefined]);
  assert.equal(byId(inv, 'table:public.orders').detail.source, 'drizzle');
  assert.deepEqual([byId(inv, 'table:public.dashboard_only').file, byId(inv, 'table:public.dashboard_only').detail.source], ['lib/data.ts', 'code']);
});

test('SvelteKit endpoints and form actions are routes', () => {
  const inv = build({
    'package.json': pkg('@sveltejs/kit'),
    'src/routes/api/projects/[id]/+server.ts': 'export const DELETE = async () => new Response();\nexport async function GET() {}\n',
    'src/routes/(app)/settings/+page.server.ts': 'export const load = async () => ({});\nexport const actions = { default: async () => {} };\n',
    'src/hooks.server.ts': 'export const handle = async ({ event, resolve }) => resolve(event);\n',
  });
  assert.deepEqual(ids(inv, 'route'), ['route:ANY (hooks.server)', 'route:DELETE /api/projects/[id]', 'route:GET /api/projects/[id]', 'route:GET /settings', 'route:POST /settings']);
});

test('Nuxt server handlers, Astro endpoints and Remix loaders and actions are routes', () => {
  const nuxt = build({ 'package.json': pkg('nuxt'), 'server/api/users/[id].delete.ts': 'export default defineEventHandler(() => 1);\n', 'server/routes/feed.ts': 'export default defineEventHandler(() => 1);\n' });
  assert.deepEqual(ids(nuxt, 'route'), ['route:ANY /feed', 'route:DELETE /api/users/[id]']);
  const astro = build({ 'package.json': pkg('astro'), 'src/pages/api/pay.ts': 'export const POST = () => new Response();\nexport const ALL = () => new Response();\n' });
  assert.deepEqual(ids(astro, 'route'), ['route:ANY /api/pay', 'route:POST /api/pay']);
  const remix = build({
    'package.json': pkg('@remix-run/node', '@remix-run/react'),
    'app/routes/users.$id.tsx': 'export async function loader() {}\nexport const action = async () => {};\nexport default function U() { return null; }\n',
    'app/routes/admin/route.ts': 'export async function action() {}\n',
  });
  assert.deepEqual(ids(remix, 'route'), ['route:GET /users/$id', 'route:POST /admin', 'route:POST /users/$id']);
});

test('pages with getServerSideProps and middleware or proxy are routes', () => {
  const inv = build({
    'package.json': pkg('next'),
    'pages/admin/[id].tsx': 'export async function getServerSideProps() { return { props: {} }; }\nexport default function A() { return null; }\n',
    'pages/about.tsx': 'export default function About() { return null; }\n',
    'src/middleware.ts': 'export function middleware() {}\nexport const config = { matcher: ["/a"] };\n',
    'app/@modal/api/slot/route.ts': 'export async function GET() {}\n',
  });
  assert.deepEqual(ids(inv, 'route'), ['route:ANY (middleware)', 'route:GET /admin/[id]', 'route:GET /api/slot']);
});

test('handlers that cannot be listed one by one get one required item per kind, with the files', () => {
  const inv = build({
    'package.json': pkg('express', 'hono', '@trpc/server', '@apollo/server', 'graphql', 'convex', 'bullmq', 'firebase'),
    'src/server.ts': "import express from 'express';\nconst app = express();\napp.delete('/projects/:id', handler);\n",
    'src/edge.ts': "import { Hono } from 'hono';\nconst h = new Hono();\nh.get('/x', (c) => c.text('x'));\n",
    'src/trpc.ts': "import { initTRPC } from '@trpc/server';\nexport const t = initTRPC.create();\n",
    'src/graph.ts': "import { ApolloServer } from '@apollo/server';\n",
    'convex/notes.ts': "import { mutation } from './_generated/server';\nexport const remove = mutation({ handler: async () => {} });\n",
    'worker/index.ts': 'export default {\n  async fetch(request, env) { return new Response(); },\n};\n',
    'wrangler.toml': 'main = "worker/index.ts"\n',
    'firestore.rules': 'service cloud.firestore {}\n',
    'src/queue.ts': "import { Worker } from 'bullmq';\nnew Worker('mail', async () => {});\n",
  });
  const files = Object.fromEntries(inv.items.filter((i) => i.name.startsWith('entry-points')).map((i) => [i.id, i.detail.files]));
  assert.deepEqual(files, {
    'area:entry-points': ['src/edge.ts'],
    'area:entry-points-convex': ['convex/notes.ts'],
    'area:entry-points-firestore-rules': ['firestore.rules'],
    'area:entry-points-graphql': ['src/graph.ts'],
    'area:entry-points-jobs': ['src/queue.ts'],
    'area:entry-points-trpc': ['src/trpc.ts'],
    'area:entry-points-workers': ['worker/index.ts'],
  });
  // Express routes are listed one by one, so their file is not in the item for the rest
  assert.deepEqual(ids(inv, 'route'), ['route:DELETE /projects/:id']);
  for (const a of SERVER_AREAS) assert.ok(areas(inv).includes(a), a);
  assert.ok(byId(inv, 'area:entry-points').areas.includes('access-control'));
});

test('Python web handlers get the entry points item', () => {
  const inv = build({ 'requirements.txt': 'fastapi\n', 'main.py': "@app.delete('/users/{id}')\ndef remove(id): pass\n" });
  assert.deepEqual(byId(inv, 'area:entry-points').detail.files, ['main.py']);
});

test('a server framework with nothing found still has to be accounted for; a plain library does not', () => {
  const found = build({ 'package.json': pkg('express'), 'index.js': 'export const x = 1;\n' });
  assert.deepEqual(byId(found, 'area:entry-points').detail, { files: ['package.json'], fileCount: 1, nothingFound: true });
  const middlewareOnly = build({ 'package.json': pkg('next'), 'middleware.ts': 'export function middleware() {}\n' });
  assert.ok(byId(middlewareOnly, 'area:entry-points'));
  const library = build({ 'package.json': pkg('lodash'), 'index.js': 'const m = new Map();\nm.get("/a");\n' });
  assert.equal(byId(library, 'area:entry-points'), undefined);
  for (const a of SERVER_AREAS) assert.ok(!areas(library).includes(a), a);
});

test('the 2,000 item limit keeps every area item', () => {
  const sql = Array.from({ length: 2100 }, (_, i) => `create table public.t${String(i).padStart(4, '0')} (id int);`).join('\n');
  const inv = build({ [SQL]: sql, 'package.json': pkg('express'), 'a.js': "const app = require('express')();\napp.get('/x', f);\n" });
  assert.equal(inv.truncated, true);
  assert.equal(inv.items.filter((i) => i.review).length, 2000);
  assert.ok(byId(inv, 'area:entry-points'));
});
