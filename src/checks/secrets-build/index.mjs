// secrets-build: Betterleaks over build output (.next, dist, build, out) in deep and release runs.
// Not a required check: a repository without build output has nothing to scan, and release mode builds first.
import fs from 'node:fs';
import path from 'node:path';
import { outputRel } from '../_lib/targets.mjs';
import { demoJwtFinding, hitToFinding, ROTATE, runBetterleaks, supabasePublicKeyFinding } from '../_lib/secrets.mjs';

export const id = 'secrets-build';
export const title = 'Secrets in build output';
export const modes = ['deep', 'release'];
export const requiredIn = [];
// Not part of the default profile: selected only with --extended (see docs/check-contract.md).
export const extended = true;
// The check is optional when no build output exists, but becomes required once output is present.
export const requiredIfApplied = true;
export const phase = 2;
export const timeoutSec = 1800;

const BUILD_DIRS = new Set(['.next', 'dist', 'build', 'out']);
const SKIP_DIRS = new Set(['node_modules', '.git', '.vsg', '.venv', 'venv', '__pycache__', '.pnpm-store']);
const MAX_DEPTH = 4;
// framework caches duplicate the real output and are very large
const SKIP = [String.raw`(?:^|/)node_modules/`, String.raw`(?:^|/)\.next/cache/`, String.raw`^\.vsg/`];

/** Build output directories (relative posix paths), found without following symlinks. */
export function findBuildDirs(repo, nested = []) {
  const found = [];
  const skipNested = new Set(nested.map((n) => n.path));
  const walk = (dir, depth) => {
    let entries;
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
    for (const e of entries) {
      if (!e.isDirectory() || e.isSymbolicLink() || SKIP_DIRS.has(e.name)) continue;
      const full = path.join(dir, e.name);
      if (skipNested.has(path.relative(repo, full).split(path.sep).join('/'))) continue;
      if (BUILD_DIRS.has(e.name)) found.push(path.relative(repo, full).split(path.sep).join('/'));
      else if (depth < MAX_DEPTH) walk(full, depth + 1);
    }
  };
  walk(repo, 0);
  return found.sort();
}

/** Build output of this project: not another checkout, and not the --out folder even when it is called "dist" or "out". */
const buildDirs = (ctx) => {
  const out = outputRel(ctx);
  return findBuildDirs(ctx.repo, [...(ctx.nestedRepos ?? []), ...(out ? [{ path: out }] : [])]);
};

export function applies(ctx) {
  return buildDirs(ctx).length > 0 ? true : { applies: false, reason: 'no build output (.next, dist, build or out) found' };
}

export async function run(ctx) {
  const dirs = buildDirs(ctx);
  if (!dirs.length) return { status: 'not_applicable', reason: 'no build output (.next, dist, build or out) found' };
  const validate = !ctx.flags?.noValidate && !ctx.offline;
  const scan = await runBetterleaks(ctx, { kind: 'dir', paths: dirs, validate, skip: SKIP });
  if (scan.status !== 'ran') return { status: 'not_run', reason: scan.reason };
  const demo = demoJwtFinding(scan.demoJwts, { where: 'in build output' });
  const publicKey = supabasePublicKeyFinding(scan.publicKeys, { where: 'in build output' });
  const findings = [...scan.hits.map((h) => hitToFinding(h, {
    category: 'secret', severity: 'critical', where: 'in build output',
    fix: `${ROTATE} Then find which source value or environment variable reached the bundle (public-prefixed variables are compiled into client code) and rebuild.`,
  })), ...(demo ? [demo] : []), ...(publicKey ? [publicKey] : [])];
  return {
    status: 'ran', reason: ctx.offline ? 'found keys were not checked with their providers because this run is offline' : '', findings, toolVersion: ctx.registry?.get('betterleaks')?.version ?? null,
    evidence: { directories: dirs, hits: scan.hits.length, filteredLocalizationNoise: scan.filtered, suppressed: scan.suppressed, validated: validate },
  };
}

export default { id, title, modes, requiredIn, requiredIfApplied, phase, timeoutSec, applies, run, extended };
