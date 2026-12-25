// GuardDog (Datadog) malicious-package scan of changed packages, run in a throwaway container pinned by digest.
// Only called with names and versions that already passed validation, so nothing here can be read as a container flag.
import { randomBytes } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { sha256 } from '../../core/findings.mjs';
import { vsgHome } from '../../core/paths.mjs';

const GUARDDOG_TIMEOUT_MS = 120_000;
export const CONCURRENCY = 6;
export const MAX_GUARDDOG = 25;
/**
 * Wall-clock budget for all GuardDog scans of one run. A working copy once spent 256 s here (25 scans of 5 to 45 s each, three of them
 * running into the 120 s timeout). No new scan starts after the budget; the ones still running get a short grace period. Packages that were
 * not scanned are counted and reported, never silently dropped.
 */
export const BUDGET_MS = 60_000;
const GRACE_MS = 15_000;
export const CACHE_TTL_MS = 14 * 24 * 3600_000;
const HARDEN = ['--cap-drop', 'ALL', '--security-opt', 'no-new-privileges', '--memory', '2g', '--pids-limit', '512'];

/** { available, reason } : Docker engine reachable. */
export async function dockerAvailable(ctx) {
  const r = await ctx.runProcess({ command: 'docker', args: ['version', '--format', '{{.Server.Version}}'], timeoutMs: 20_000 });
  if (r.status !== 'ran') return { available: false, reason: `Docker is not available: ${r.reason}` };
  if (r.exitCode !== 0 || !r.stdout.trim()) return { available: false, reason: 'Docker is installed but its engine is not running' };
  return { available: true, reason: '' };
}

/** Makes sure the pinned image exists locally (pulling it by digest if needed). Returns null or a reason string. */
async function ensureImage(ctx, image) {
  const have = await ctx.runProcess({ command: 'docker', args: ['image', 'inspect', '--format', '{{.Id}}', image], timeoutMs: 30_000 });
  if (have.status === 'ran' && have.exitCode === 0) return null;
  const pull = await ctx.runProcess({ command: 'docker', args: ['pull', '--quiet', image], timeoutMs: 600_000 });
  return pull.status === 'ran' && pull.exitCode === 0 ? null : `could not pull ${image}: ${pull.reason ?? pull.stderr.trim().split(/\r?\n/).pop()}`;
}

/** Interprets GuardDog JSON. malicious means GuardDog's own risk engine rated the package high_risk. Capability rules are informational and ignored. */
export function interpretGuardDog(json) {
  const label = json?.risk_score?.label ?? 'unknown';
  const hit = (v) => v !== null && v !== undefined && !(Array.isArray(v) && v.length === 0) && !(typeof v === 'object' && !Array.isArray(v) && Object.keys(v).length === 0) && v !== '';
  const rules = Object.entries(json?.results ?? {})
    .filter(([rule, v]) => !rule.startsWith('capability-') && hit(v))
    .map(([rule, v]) => {
      const first = Array.isArray(v) ? v[0] : v;
      const where = typeof first === 'object' && first ? first.location ?? '' : '';
      const message = typeof first === 'object' && first ? first.message ?? '' : String(first);
      return { rule, where, message };
    });
  return { label, malicious: label === 'high_risk', rules, errors: Object.keys(json?.errors ?? {}) };
}

/**
 * Disk cache of finished scans. A published package version never changes and the image is pinned by digest, so a clean or flagged
 * result stays valid until the image changes; the TTL only bounds how long a result is trusted. Only successful scans are cached.
 * ctx.guarddogCacheDir: a directory, or null/false to switch the cache off (tests); unset means <vsg home>/cache/guarddog.
 */
const cacheDir = (ctx) => (ctx.guarddogCacheDir === undefined ? path.join(vsgHome(), 'cache', 'guarddog') : ctx.guarddogCacheDir || null);
const cacheFile = (dir, image, p) => path.join(dir, `${sha256(`${image}\0${p.ecosystem}\0${p.name}\0${p.version}`).slice(0, 32)}.json`);

export function readCache(ctx, image, p, now = Date.now()) {
  const dir = cacheDir(ctx);
  if (!dir) return null;
  try {
    const e = JSON.parse(fs.readFileSync(cacheFile(dir, image, p), 'utf8'));
    if (e.image === image && e.name === p.name && e.version === p.version && e.ecosystem === p.ecosystem && now - e.at < CACHE_TTL_MS && e.result?.label) return { ok: true, sandbox: e.sandbox, result: e.result, cached: true };
  } catch { /* no usable entry */ }
  return null;
}

function writeCache(ctx, image, p, scan, now = Date.now()) {
  const dir = cacheDir(ctx);
  if (!dir || !scan.ok) return;
  try {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const file = cacheFile(dir, image, p);
    const tmp = `${file}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify({ image, ecosystem: p.ecosystem, name: p.name, version: p.version, at: now, sandbox: scan.sandbox, result: scan.result }), { mode: 0o600 });
    fs.renameSync(tmp, file);
  } catch { /* a cache that cannot be written only costs time */ }
}

async function scanOne(ctx, image, p, name, timeoutMs = GUARDDOG_TIMEOUT_MS) {
  const args = ['run', '--rm', '--name', name, ...HARDEN, image, p.ecosystem === 'PyPI' ? 'pypi' : 'npm', 'scan', p.name, '--version', p.version, '--output-format', 'json'];
  let r = await ctx.runProcess({ command: 'docker', args, timeoutMs });
  let sandbox = 'on';
  // GuardDog refuses to run when it cannot start its own sandbox; the container is already isolated, so retry once without it.
  if (r.status === 'ran' && r.exitCode !== 0 && /sandbox/i.test(`${r.stdout}${r.stderr}`)) {
    sandbox = 'off (container only)';
    r = await ctx.runProcess({ command: 'docker', args: [...args, '--no-sandbox'], timeoutMs });
  }
  if (r.status !== 'ran') {
    await ctx.runProcess({ command: 'docker', args: ['rm', '-f', name], timeoutMs: 30_000 }); // timeout killed the client, not the container
    return { ok: false, reason: r.reason };
  }
  if (r.exitCode !== 0) return { ok: false, reason: `GuardDog exited with code ${r.exitCode}: ${r.stderr.trim().split(/\r?\n/).pop() ?? ''}` };
  const start = r.stdout.indexOf('{');
  let result;
  try { result = interpretGuardDog(JSON.parse(r.stdout.slice(start))); } catch { return { ok: false, reason: 'GuardDog did not return valid JSON' }; }
  // GuardDog exits 0 with an "errors" entry when it could not fetch or analyze the package; that is not a clean result.
  if (result.label === 'unknown' && result.errors.length) return { ok: false, reason: `GuardDog reported ${result.errors.join(', ')} (for example the package was removed from the registry)` };
  return { ok: true, sandbox, result };
}

/**
 * Runs GuardDog on up to MAX_GUARDDOG packages, within BUDGET_MS (ctx.guarddogBudgetMs overrides it). Cached results are used first and cost nothing.
 * Returns { ran, reason, results: [{ package, ok, result|reason, cached? }], skipped (over the package cap), budgetSkipped (not started in time), cached, budgetMs }.
 * `ran` is false when GuardDog was skipped entirely (the check itself still ran).
 */
export async function runGuardDog(ctx, packages) {
  const tool = ctx.registry?.get('guarddog');
  if (!tool?.image) return { ran: false, reason: 'GuardDog skipped: it is not in the tool registry', results: [] };
  const docker = await dockerAvailable(ctx);
  if (!docker.available) return { ran: false, reason: `GuardDog skipped: ${docker.reason}`, results: [] };
  const pullProblem = await ensureImage(ctx, tool.image);
  if (pullProblem) return { ran: false, reason: `GuardDog skipped: ${pullProblem}`, results: [] };
  const budgetMs = ctx.guarddogBudgetMs ?? BUDGET_MS;
  const started = Date.now();
  const deadline = started + budgetMs;
  // a result from the cache costs nothing, so the cap is on new scans: run after run gets through a large set
  const results = [];
  const fresh = [];
  for (const p of packages) {
    const hit = readCache(ctx, tool.image, p);
    if (hit) results.push({ package: `${p.name}@${p.version}`, ecosystem: p.ecosystem, ...hit });
    else fresh.push(p);
  }
  const queue = fresh.slice(0, MAX_GUARDDOG);
  const cached = results.length;
  await Promise.all(Array.from({ length: Math.min(CONCURRENCY, queue.length) }, async () => {
    while (queue.length && Date.now() < deadline) {
      const p = queue.shift();
      const name = `vsg-guarddog-${randomBytes(6).toString('hex')}`;
      const timeoutMs = Math.min(GUARDDOG_TIMEOUT_MS, Math.max(10_000, deadline - Date.now() + GRACE_MS));
      const scan = await scanOne(ctx, tool.image, p, name, timeoutMs);
      writeCache(ctx, tool.image, p, scan);
      results.push({ package: `${p.name}@${p.version}`, ecosystem: p.ecosystem, ...scan });
    }
  }));
  results.sort((a, b) => a.package.localeCompare(b.package));
  const skipped = Math.max(0, fresh.length - MAX_GUARDDOG);
  return { ran: true, reason: '', image: tool.image, version: tool.version, results, skipped, budgetSkipped: queue.length, cached, budgetMs, durationMs: Date.now() - started };
}
