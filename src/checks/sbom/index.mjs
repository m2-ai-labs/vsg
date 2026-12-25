// sbom: a CycloneDX 1.5 SBOM from OSV-Scanner, validated before it is kept. Written to raw/sbom/sbom.cdx.json by the report writer.
// A SBOM that is malformed, or that is missing a package from a supported lockfile, makes the check not_run so release cannot pass on a partial SBOM.
import fs from 'node:fs';
import path from 'node:path';
import { osvExcludeArgs } from '../_lib/osv.mjs';
import { keyOf, lockfileKind, normPyName, parseLockfile } from '../_lib/lockfiles.mjs';

export const id = 'sbom';
export const title = 'CycloneDX 1.5 software bill of materials';
export const modes = ['release'];
export const requiredIn = ['release'];
// Not part of the default profile: selected only with --extended (see docs/check-contract.md).
export const extended = true;
export const timeoutSec = 600;

const base = (f) => f.slice(f.lastIndexOf('/') + 1);

export function applies(ctx) {
  const d = ctx.detection;
  return d.lockfiles.length > 0 || (d.manifests ?? []).some((m) => /^requirements.*\.txt$/.test(base(m)))
    ? true
    : { applies: false, reason: 'no lockfile or requirements file was found' };
}

/** Component key in the same form as keyOf: ecosystem:name@version. */
function componentKey(c) {
  const purl = typeof c.purl === 'string' ? /^pkg:(npm|pypi)\/([^@?#]+)@([^?#]+)/i.exec(c.purl) : null;
  if (purl) {
    const eco = purl[1].toLowerCase() === 'pypi' ? 'PyPI' : 'npm';
    const name = decodeURIComponent(purl[2]);
    return `${eco}:${eco === 'PyPI' ? normPyName(name) : name}@${decodeURIComponent(purl[3])}`;
  }
  return null;
}

/** Returns a list of problems (empty when the document is a minimal valid CycloneDX 1.5 BOM). */
export function validateCycloneDx(bom) {
  const problems = [];
  if (!bom || typeof bom !== 'object') return ['not a JSON object'];
  if (bom.bomFormat !== 'CycloneDX') problems.push('bomFormat must be "CycloneDX"');
  if (bom.specVersion !== '1.5') problems.push(`specVersion must be "1.5" (got ${JSON.stringify(bom.specVersion)})`);
  if (!Array.isArray(bom.components)) problems.push('components must be an array');
  else {
    bom.components.forEach((c, i) => {
      if (typeof c?.name !== 'string' || !c.name) problems.push(`components[${i}] has no name`);
      if (!['library', 'application', 'framework', 'container', 'device', 'file', 'firmware', 'operating-system', 'platform', 'machine-learning-model', 'data', 'device-driver', 'cryptographic-asset'].includes(c?.type)) problems.push(`components[${i}] has an invalid type`);
    });
  }
  return problems.slice(0, 10);
}

/** Every pinned package of every supported lockfile in the repository, as keyOf keys. */
export function lockfilePackages(ctx) {
  const files = [...ctx.detection.lockfiles.map((l) => l.file), ...(ctx.detection.manifests ?? [])].filter((f) => lockfileKind(f));
  const keys = new Map();
  const unreadable = [];
  for (const file of files) {
    try {
      for (const p of parseLockfile(file, fs.readFileSync(path.join(ctx.repo, file), 'utf8')) ?? []) keys.set(keyOf(p), `${p.name}@${p.version} (${file})`);
    } catch { unreadable.push(file); }
  }
  const unsupported = ctx.detection.lockfiles.map((l) => l.file).filter((f) => !lockfileKind(f));
  return { keys, unreadable, unsupported };
}

export async function run(ctx) {
  const res = await ctx.runTool('osv-scanner', [
    'scan', 'source', '-r', '--format', 'cyclonedx-1-5', '--all-packages', '--no-resolve', '--allow-no-lockfiles', '--no-ignore',
    ...(ctx.offline ? ['--offline'] : []),
    ...osvExcludeArgs(ctx),
    '.',
  ]);
  if (res.status !== 'ran') return { status: 'not_run', reason: res.reason };
  if (res.truncated) return { status: 'not_run', reason: 'OSV-Scanner output was too large to read completely.' };
  // offline, the tool lists the packages and then reports that it has no database to match them against: the list is what is wanted
  const listedOnly = ctx.offline && /no offline version of the OSV database/i.test(res.stderr ?? '');
  if (res.exitCode !== 0 && res.exitCode !== 1 && !listedOnly) {
    const tail = res.stderr.trim().split(/\r?\n/).slice(-3).join(' | ');
    return { status: 'not_run', reason: `OSV-Scanner failed with exit code ${res.exitCode}${tail ? `: ${tail}` : ''}.` };
  }
  let bom;
  try { bom = JSON.parse(res.stdout.replace(/^﻿/, '')); } catch { return { status: 'not_run', reason: 'OSV-Scanner did not return a JSON SBOM.' }; }
  const problems = validateCycloneDx(bom);
  if (problems.length) return { status: 'not_run', reason: `The SBOM is not valid CycloneDX 1.5: ${problems.join('; ')}.` };

  const { keys, unreadable, unsupported } = lockfilePackages(ctx);
  const have = new Set(bom.components.map(componentKey).filter(Boolean));
  const missing = [...keys].filter(([k]) => !have.has(k)).map(([, label]) => label);
  if (missing.length) {
    return { status: 'not_run', reason: `The SBOM is missing ${missing.length} of ${keys.size} lockfile packages (for example ${missing.slice(0, 3).join(', ')}).` };
  }
  const notes = [
    ...(unsupported.length ? [`${unsupported.join(', ')} is not a lockfile type vsg can compare against, so its completeness was not verified`] : []),
    ...(unreadable.length ? [`could not read ${unreadable.join(', ')} for the completeness check`] : []),
  ];
  return {
    status: 'ran', reason: notes.join('; '), findings: [], toolVersion: ctx.registry?.get('osv-scanner')?.version ?? null,
    dataVersions: { sbom: `CycloneDX 1.5, ${bom.components.length} components, ${keys.size} lockfile packages verified` },
    evidence: { 'sbom.cdx.json': `${JSON.stringify(bom, null, 2)}\n` },
  };
}

export default { id, title, modes, requiredIn, timeoutSec, applies, run, extended };
