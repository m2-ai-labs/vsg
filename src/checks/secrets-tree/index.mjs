// secrets-tree: Betterleaks over the working tree (respecting .gitignore). Public-prefixed variables and committed .env files are
// reported by env-exposure, not here.
// In deep and release runs found credentials are validated against their issuers unless --no-validate is passed.
// Bundled single-file blobs (*.wasm.js and *.min.js over 1 MB) are not scanned for secrets: they are base64 or minified data that
// produces false matches. They still get malware scanning.
import fs from 'node:fs';
import path from 'node:path';
import { scanTargetsWithIgnored } from '../_lib/targets.mjs';
import { demoJwtFinding, gitState, hitToFinding, ignoredPaths, repoFiles, ROTATE, runBetterleaks, skipPatterns, supabasePublicKeyFinding } from '../_lib/secrets.mjs';

export const id = 'secrets-tree';
export const title = 'Secrets in the working tree';
export const modes = ['scan', 'deep', 'release'];
export const requiredIn = ['scan', 'deep', 'release'];
// Not part of the default profile: selected only with --extended (see docs/check-contract.md).
export const extended = true;
export const timeoutSec = 900;

export const applies = () => true;

export const shouldValidate = (ctx) => ['deep', 'release'].includes(ctx.mode) && !ctx.flags?.noValidate && !ctx.offline;

export const LARGE_BUNDLE = /\.(?:wasm|min)\.js$/i;
export const LARGE_BUNDLE_BYTES = 1024 * 1024;

/** Generated single-file bundles over 1 MB: [{ file, bytes }]. */
export function largeBundles(repo, files) {
  const out = [];
  for (const file of files) {
    if (!LARGE_BUNDLE.test(file)) continue;
    try {
      const bytes = fs.statSync(path.join(repo, file)).size;
      if (bytes > LARGE_BUNDLE_BYTES) out.push({ file, bytes });
    } catch { /* unreadable: leave it to the scanner */ }
  }
  return out;
}

export async function run(ctx) {
  const state = await gitState(ctx);
  const ignored = state.usable ? await ignoredPaths(ctx) : [];
  const validate = shouldValidate(ctx);
  const { files, tracked, git } = await repoFiles(ctx, state);
  const bundles = largeBundles(ctx.repo, files);
  // With nested checkouts present, hand Betterleaks explicit paths: it still walks a directory it is told to skip (see _lib/targets.mjs).
  const nested = (ctx.nestedRepos ?? []).map((n) => n.path);
  const { targets: paths } = scanTargetsWithIgnored(ctx.repo, nested, ['node_modules', '.git', '.venv', 'venv', '__pycache__', '.pnpm-store', '.vsg'], nested.length > 0);
  const scan = await runBetterleaks(ctx, { kind: 'dir', paths, validate, skip: skipPatterns(ignored, bundles.map((b) => b.file)) });
  if (scan.status !== 'ran') return { status: 'not_run', reason: scan.reason };

  const demo = demoJwtFinding(scan.demoJwts, { where: 'in the working tree' });
  const publicKey = supabasePublicKeyFinding(scan.publicKeys, { where: 'in the working tree' });
  const findings = [
    ...scan.hits.map((h) => hitToFinding(h, {
      category: 'secret', severity: 'critical', where: 'in the working tree',
      fix: `${ROTATE} If the file is committed, the value also stays in git history, so rotation is required, not optional.`,
    })),
    ...(demo ? [demo] : []),
    ...(publicKey ? [publicKey] : []),
  ];
  return {
    status: 'ran',
    reason: validate || !['deep', 'release'].includes(ctx.mode) ? '' : ctx.offline ? 'found keys were not checked with their providers because this run is offline' : 'credential validation was disabled by --no-validate',
    findings,
    toolVersion: ctx.registry?.get('betterleaks')?.version ?? null,
    evidence: {
      hits: scan.hits.length, filteredLocalizationNoise: scan.filtered, suppressed: scan.suppressed,
      skippedLargeBundles: bundles.map((b) => `${b.file} (${b.bytes} bytes)`),
      validated: validate, gitignoreRespected: state.usable, ignoredPaths: ignored.length, filesChecked: files.length, git,
    },
  };
}

export default { id, title, modes, requiredIn, timeoutSec, applies, run, extended };
