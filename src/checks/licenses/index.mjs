// licenses: per-package licenses from OSV-Scanner (--licenses, JSON) checked against a deny list.
// Default deny: AGPL-*, SSPL-*, and GPL-* when the product is distributed as a desktop or mobile app. vsg.config.json "licenseAllow"
// lists SPDX ids the owner has accepted. Warning only: category "license" never blocks.
import fs from 'node:fs';
import path from 'node:path';
import { listFiles } from '../../core/detect.mjs';
import { osvExcludeArgs } from '../_lib/osv.mjs';

export const id = 'licenses';
export const title = 'Dependency licenses (AGPL, SSPL and distributed-app GPL)';
export const modes = ['deep', 'release'];
export const requiredIn = ['deep', 'release'];
// Not part of the default profile: selected only with --extended (see docs/check-contract.md).
export const extended = true;
export const timeoutSec = 600;

const base = (f) => f.slice(f.lastIndexOf('/') + 1);
const PY_PACKAGERS = /(^|[^a-z0-9_.-])(pyinstaller|cx[-_.]?freeze|nuitka|py2exe|briefcase)($|[^a-z0-9_.-])/i;

export function applies(ctx) {
  const d = ctx.detection;
  return d.lockfiles.length > 0 || (d.manifests ?? []).some((m) => /^requirements.*\.txt$/.test(base(m)))
    ? true
    : { applies: false, reason: 'no lockfile or requirements file was found' };
}

/** 'mobile' (Expo), 'desktop' (Python with a Windows packaging marker), or null. */
export function distributionKind(ctx) {
  if (ctx.detection.expo) return 'mobile';
  if (!ctx.detection.python) return null;
  const files = listFiles(ctx.repo);
  if (files.some((f) => f.toLowerCase().endsWith('.spec'))) return 'desktop';
  for (const f of files.filter((x) => /^requirements.*\.txt$/.test(base(x)) || ['pyproject.toml', 'Pipfile', 'setup.py'].includes(base(x)))) {
    try { if (PY_PACKAGERS.test(fs.readFileSync(path.join(ctx.repo, f), 'utf8'))) return 'desktop'; } catch { /* unreadable file: no marker */ }
  }
  return null;
}

// ---- SPDX expression handling: OR means the user may pick, AND means every part applies ----
function tokens(expr) { return expr.match(/\(|\)|[^\s()]+/g) ?? []; }
function parseExpr(tk) {
  let pos = 0;
  const peek = () => tk[pos];
  const orExpr = () => {
    const parts = [andExpr()];
    while (peek()?.toUpperCase() === 'OR') { pos++; parts.push(andExpr()); }
    return parts.length === 1 ? parts[0] : { or: parts };
  };
  const andExpr = () => {
    const parts = [atom()];
    while (peek()?.toUpperCase() === 'AND') { pos++; parts.push(atom()); }
    return parts.length === 1 ? parts[0] : { and: parts };
  };
  const atom = () => {
    const t = tk[pos++];
    if (t === '(') { const e = orExpr(); if (peek() === ')') pos++; return e; }
    if (peek()?.toUpperCase() === 'WITH') pos += 2; // exceptions are ignored: the base license decides
    return { id: String(t ?? '') };
  };
  return orExpr();
}

/** Returns the denied license ids in an expression, or [] when the expression is acceptable. */
export function deniedIn(expression, { denyGpl, allow = new Set() }) {
  const denied = (id) => {
    const u = id.toUpperCase().replace(/\+$/, '');
    if (allow.has(u)) return false;
    return /^AGPL-/.test(u) || /^SSPL-/.test(u) || (denyGpl && /^GPL-/.test(u));
  };
  const walk = (n) => {
    if (n.id !== undefined) return denied(n.id) ? [n.id] : [];
    if (n.and) return n.and.flatMap(walk);
    const per = n.or.map(walk);
    return per.every((p) => p.length) ? per.flat() : [];
  };
  let tree;
  try { tree = parseExpr(tokens(String(expression))); } catch { return []; }
  return walk(tree);
}

const relFile = (repo, p) => path.relative(path.resolve(repo), path.resolve(p)).split(path.sep).join('/');
const UNKNOWN = (l) => !l || /^(unknown|unlicensed|none|noassertion)$/i.test(l);

export async function run(ctx) {
  if (ctx.offline) return { status: 'not_run', reason: 'Not run: this run is offline, and license names come from a service on the network (deps.dev). Run again without --offline.' };
  const res = await ctx.runTool('osv-scanner', [
    'scan', 'source', '-r', '--format', 'json', '--all-packages', '--licenses', '--no-resolve', '--allow-no-lockfiles', '--no-ignore',
    ...osvExcludeArgs(ctx),
    '.',
  ]);
  if (res.status !== 'ran') return { status: 'not_run', reason: res.reason };
  if (res.truncated) return { status: 'not_run', reason: 'OSV-Scanner output was too large to read completely.' };
  if (res.exitCode !== 0 && res.exitCode !== 1) {
    const tail = res.stderr.trim().split(/\r?\n/).slice(-3).join(' | ');
    return { status: 'not_run', reason: `OSV-Scanner failed with exit code ${res.exitCode}${tail ? `: ${tail}` : ''}. Check network access (license data comes from deps.dev).` };
  }
  let osv;
  try { osv = JSON.parse(res.stdout.replace(/^﻿/, '')); } catch { return { status: 'not_run', reason: 'OSV-Scanner did not return valid JSON.' }; }

  const kind = distributionKind(ctx);
  const denyGpl = kind !== null;
  const allow = new Set((ctx.config?.licenseAllow ?? []).map((l) => String(l).toUpperCase()));
  const findings = [];
  const counts = new Map();
  const unknown = [];
  let packages = 0;
  for (const r of osv.results ?? []) {
    const file = relFile(ctx.repo, r.source?.path ?? '');
    for (const p of r.packages ?? []) {
      packages++;
      const lic = (p.licenses ?? []).map(String);
      for (const l of lic) counts.set(l, (counts.get(l) ?? 0) + 1);
      if (!lic.length || lic.every(UNKNOWN)) { unknown.push(`${p.package.name}@${p.package.version}`); continue; }
      const expression = lic.join(' AND ');
      const hits = [...new Set(deniedIn(expression, { denyGpl, allow }))];
      if (!hits.length) continue;
      const why = hits.some((h) => /^GPL-/i.test(h)) && !hits.some((h) => /^(AGPL|SSPL)-/i.test(h))
        ? `GPL licenses are denied by default for ${kind === 'mobile' ? 'mobile (Expo)' : 'distributed desktop (Python plus Windows packaging)'} apps because shipping the app distributes the dependency`
        : `${hits.join(', ')} is a network-copyleft license (AGPL and SSPL are denied by default)`;
      findings.push({
        category: 'license', severity: 'medium', confidence: 'high', key: `license:${hits.sort().join('+')}`, tool: 'osv-scanner', ruleId: `license/${hits[0]}`,
        location: { file, package: p.package.name, version: p.package.version, ecosystem: p.package.ecosystem },
        title: `${hits.join(', ')} license: ${p.package.name}@${p.package.version}`,
        description: `${p.package.name}@${p.package.version} is licensed ${lic.join(', ')}. ${why}. This is a warning and does not block the release.`,
        evidence: `${p.package.name}@${p.package.version} (${p.package.ecosystem}) in ${file}: ${lic.join(', ')}`,
        refs: [], fix: `Replace the dependency, get a commercial license, or have the project owner confirm the use is acceptable and add ${hits.join(', ')} to "licenseAllow" in vsg.config.json.`,
      });
    }
  }
  if (unknown.length) {
    findings.push({
      category: 'license', severity: 'info', confidence: 'medium', key: 'license-unknown', tool: 'osv-scanner', ruleId: 'license/unknown', location: {},
      title: `${unknown.length} dependencies have no license data`,
      description: 'OSV-Scanner could not determine a license for these packages, so they could not be checked against the deny list.',
      evidence: unknown.slice(0, 20).join(', ') + (unknown.length > 20 ? `, and ${unknown.length - 20} more` : ''), refs: [], fix: 'Check these packages by hand if the product is distributed.',
    });
  }
  const summary = [...counts].sort((a, b) => b[1] - a[1]).map(([name, count]) => ({ name, count }));
  return {
    status: 'ran', reason: '', findings, toolVersion: ctx.registry?.get('osv-scanner')?.version ?? null,
    dataVersions: { licenses: 'deps.dev via OSV-Scanner' },
    evidence: { 'licenses.json': JSON.stringify({ distribution: kind, denyGpl, allow: [...allow], packages, summary, unknown }, null, 2) },
  };
}

export default { id, title, modes, requiredIn, timeoutSec, applies, run, extended };
