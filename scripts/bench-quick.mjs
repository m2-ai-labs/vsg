#!/usr/bin/env node
// Measures a Quick check against the stage budgets: under 20 seconds (95th percentile) and under 512 MiB on a 1,000-file project.
// Usage: node scripts/bench-quick.mjs [--files 1000] [--runs 10]
// It builds a synthetic Next.js + Supabase + Stripe project in a temporary folder, runs `vsg scan` on it in a child process for each
// run, and prints one JSON line with the timings and the peak memory of that process.
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const arg = (name, fallback) => { const i = process.argv.indexOf(`--${name}`); return i > 0 ? Number(process.argv[i + 1]) : fallback; };
if (process.argv.includes('--help') || process.argv.includes('-h')) {
  console.log('Usage: node scripts/bench-quick.mjs [--files 1000] [--runs 10]\nTimes a Quick check on a made-up project and reports its peak memory. Budgets: 20 seconds (95th percentile) and 512 MiB.\nExit code: 0 within budget, 1 over budget.');
  process.exit(0);
}
const FILES = arg('files', 1000);
const RUNS = arg('runs', 10);
const bin = fileURLToPath(new URL('../bin/vsg.mjs', import.meta.url));
const root = fs.mkdtempSync(path.join(os.tmpdir(), 'vsg-bench-'));
const repo = path.join(root, 'project');
const write = (rel, text) => { const f = path.join(repo, rel); fs.mkdirSync(path.dirname(f), { recursive: true }); fs.writeFileSync(f, text); };

write('package.json', JSON.stringify({ name: 'bench-app', private: true, dependencies: { next: '16.0.0', react: '19.0.0', stripe: '18.0.0', '@supabase/supabase-js': '2.50.0', '@supabase/ssr': '0.6.0' } }, null, 2));
write('next.config.mjs', 'export default {};\n');
write('.env.example', 'NEXT_PUBLIC_SUPABASE_URL=\nNEXT_PUBLIC_SUPABASE_ANON_KEY=\nSUPABASE_SERVICE_ROLE_KEY=\nSTRIPE_SECRET_KEY=\nSTRIPE_WEBHOOK_SECRET=\n');
write('lib/auth.ts', "import { createClient } from './supabase';\nexport async function requireUser() {\n  const supabase = await createClient();\n  const { data: { user } } = await supabase.auth.getUser();\n  if (!user) throw new Error('Not signed in');\n  return user;\n}\n");
write('lib/supabase.ts', "import { createServerClient } from '@supabase/ssr';\nexport async function createClient() { return createServerClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY!, { cookies: { getAll: () => [], setAll: () => {} } }); }\n");
let count = 6;
const filler = (i) => Array.from({ length: 60 }, (_, k) => `export function helper${i}_${k}(input: { id: string; total: number }) {\n  const label = \`item-\${input.id}-${k}\`;\n  return { label, total: input.total * ${k + 1} };\n}`).join('\n\n');
for (let i = 0; count < FILES; i++) {
  const kind = i % 10;
  if (kind === 0) write(`supabase/migrations/2026010100${String(i).padStart(4, '0')}_t${i}.sql`, `create table public.t${i} (id uuid primary key, owner_id uuid not null, body text);\nalter table public.t${i} enable row level security;\ncreate policy "own rows" on public.t${i} for select to authenticated using ((select auth.uid()) = owner_id);\n`);
  else if (kind === 1) write(`app/section${i}/actions.ts`, `'use server';\nimport { requireUser } from '@/lib/auth';\nimport { createClient } from '@/lib/supabase';\n\nexport async function save${i}(form: FormData) {\n  const user = await requireUser();\n  const supabase = await createClient();\n  await supabase.from('t${i - 1}').update({ body: String(form.get('body')) }).eq('owner_id', user.id);\n}\n\n${filler(i)}\n`);
  else if (kind === 2) write(`app/api/hooks${i}/stripe/route.ts`, `import Stripe from 'stripe';\nconst stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);\nexport async function POST(request: Request) {\n  const body = await request.text();\n  const signature = request.headers.get('stripe-signature')!;\n  let event: Stripe.Event;\n  try { event = stripe.webhooks.constructEvent(body, signature, process.env.STRIPE_WEBHOOK_SECRET!); } catch { return new Response('bad signature', { status: 400 }); }\n  if (event.type === 'checkout.session.completed') { /* fulfil */ }\n  return Response.json({ received: true });\n}\n`);
  else if (kind === 3) write(`app/section${i}/page.tsx`, `import { helper${i}_0 } from '@/lib/util${i}';\nexport default function Page() {\n  const row = helper${i}_0({ id: 'a', total: 2 });\n  return <main><h1>{row.label}</h1><p>{process.env.NEXT_PUBLIC_SUPABASE_URL}</p></main>;\n}\n\n${filler(i)}\n`);
  else write(`lib/util${i}.ts`, `${filler(i)}\n`);
  count++;
}

const env = { ...process.env, VSG_HOME: path.join(root, 'home') };
delete env.VSG_EXTENDED;
const times = [];
const memory = [];
let verdict = '';
let gaps = [];
try {
  for (let run = 0; run < RUNS; run++) {
    // The scan runs in its own process, which reports its peak memory as it exits.
    const started = process.hrtime.bigint();
    const r = spawnSync(process.execPath, ['--input-type=module', '-e', `
      process.on('exit', () => process.stderr.write('\\nRSS_KB=' + process.resourceUsage().maxRSS));
      process.argv = [process.argv[0], ${JSON.stringify(bin)}, 'scan', ${JSON.stringify(repo)}, '--out', ${JSON.stringify(path.join(root, `out${run}`))}, '--offline', '--json'];
      await import(${JSON.stringify(new URL('../bin/vsg.mjs', import.meta.url).href)});`], { encoding: 'utf8', env });
    times.push(Math.round(Number(process.hrtime.bigint() - started) / 1e6));
    if (![0, 1, 2].includes(r.status)) throw new Error(`scan failed: ${r.stderr.slice(-400)}`);
    const summary = JSON.parse(r.stdout);
    verdict = summary.verdict;
    gaps = (summary.coverage ?? summary.checks ?? []).filter((c) => c.required && (c.status === 'not_run' || c.degraded)).map((c) => `${c.id}: ${c.reason}`);
    const rss = /RSS_KB=(\d+)/.exec(r.stderr);
    if (rss) memory.push(Math.round(Number(rss[1]) / 1024));
  }
} finally {
  fs.rmSync(root, { recursive: true, force: true });
}
const sorted = [...times].sort((a, b) => a - b);
const p95 = sorted[Math.min(sorted.length - 1, Math.ceil(sorted.length * 0.95) - 1)];
const result = { files: count, runs: RUNS, verdict, gaps, msMedian: sorted[Math.floor(sorted.length / 2)], msP95: p95, msMax: sorted.at(-1), peakRssMiB: memory.length ? Math.max(...memory) : null, node: process.version, platform: `${process.platform}-${process.arch}`, budget: { msP95: 20000, rssMiB: 512 } };
result.withinBudget = p95 < 20000 && (result.peakRssMiB === null || result.peakRssMiB < 512);
console.log(JSON.stringify(result));
process.exit(result.withinBudget ? 0 : 1);
