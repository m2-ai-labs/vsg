// deps-vuln: OSV-Scanner over every supported lockfile and manifest, then CISA KEV and FIRST EPSS enrichment.
// Reads lockfiles only. Never runs package managers (--no-resolve) and never installs anything.
import fs from 'node:fs';
import path from 'node:path';
import { osvExcludeArgs } from '../_lib/osv.mjs';

export const id = 'deps-vuln';
export const title = 'Dependency vulnerabilities and known-malicious packages';
export const modes = ['scan', 'deep', 'release'];
export const requiredIn = ['scan', 'deep', 'release'];
// Not part of the default profile: selected only with --extended (see docs/check-contract.md).
export const extended = true;
export const timeoutSec = 600;

export const KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
export const EPSS_URL = 'https://api.first.org/data/v1/epss';
const DAY = 24 * 60 * 60 * 1000;
const EPSS_BATCH = 100;
const REQUIREMENTS = /^requirements.*\.txt$/;
const base = (f) => f.slice(f.lastIndexOf('/') + 1);

export function applies(ctx) {
  const d = ctx.detection;
  const manifests = (d.manifests ?? []).filter((m) => REQUIREMENTS.test(base(m)) || ['go.mod', 'pom.xml'].includes(base(m)));
  return d.lockfiles.length > 0 || manifests.length > 0
    ? true
    : { applies: false, reason: 'no lockfile or dependency manifest that OSV-Scanner supports was found' };
}

// ---- version helpers (loose: enough to place a version inside an OSV range) ----
function cmpVersion(a, b) {
  const tok = (v) => String(v).toLowerCase().replace(/^v/, '').split(/[.\-+_]/).filter(Boolean);
  const ta = tok(a);
  const tb = tok(b);
  for (let i = 0; i < Math.max(ta.length, tb.length); i++) {
    const x = ta[i] ?? '0';
    const y = tb[i] ?? '0';
    const nx = /^\d+$/.test(x);
    const ny = /^\d+$/.test(y);
    if (nx && ny) { if (Number(x) !== Number(y)) return Number(x) - Number(y); } else if (nx !== ny) return nx ? 1 : -1; else if (x !== y) return x < y ? -1 : 1;
  }
  return 0;
}

/** Fixed versions from the ranges that contain the installed version. */
export function fixedVersions(vuln, pkg) {
  const fixed = new Set();
  for (const a of vuln?.affected ?? []) {
    if (a.package?.name?.toLowerCase() !== pkg.name.toLowerCase() || (a.package?.ecosystem && a.package.ecosystem !== pkg.ecosystem)) continue;
    for (const r of a.ranges ?? []) {
      if (r.type === 'GIT') continue;
      let introduced = '0';
      for (const e of r.events ?? []) {
        if (e.introduced !== undefined) introduced = e.introduced;
        if (e.fixed !== undefined && cmpVersion(pkg.version, e.fixed) < 0 && cmpVersion(pkg.version, introduced) >= 0) fixed.add(e.fixed);
      }
    }
  }
  return [...fixed].sort(cmpVersion);
}

const LABELS = { CRITICAL: 'critical', HIGH: 'high', MODERATE: 'medium', MEDIUM: 'medium', LOW: 'low' };
const RANK = ['info', 'low', 'medium', 'high', 'critical'];
function severityOf(group, vulns) {
  const candidates = [];
  const score = parseFloat(group.max_severity);
  if (Number.isFinite(score)) candidates.push(score >= 9 ? 'critical' : score >= 7 ? 'high' : score >= 4 ? 'medium' : 'low');
  for (const v of vulns) {
    const l = LABELS[String(v.database_specific?.severity ?? '').toUpperCase()];
    if (l) candidates.push(l);
  }
  return candidates.sort((a, b) => RANK.indexOf(b) - RANK.indexOf(a))[0] ?? 'medium';
}

// ---- requirements.txt ----
const normName = (n) => n.toLowerCase().replace(/[-_.]+/g, '-');

/** Returns { pinned: Set<normalized name>, unpinned: [{ name, line, text }] } for one requirements file. */
export function parseRequirements(text) {
  const pinned = new Set();
  const unpinned = [];
  text.split(/\r?\n/).forEach((raw, i) => {
    const line = raw.replace(/\s+#.*$/, '').replace(/^#.*$/, '').trim();
    if (!line || line.startsWith('-') || /^(https?|git\+|file:)/i.test(line) || line.includes('://')) return;
    const m = /^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*(.*)$/.exec(line);
    if (!m) return;
    const spec = m[3].split(';')[0];
    if (/(^|,)\s*===?\s*[^,*\s]+\s*($|,)/.test(spec) && !/\*/.test(spec)) pinned.add(normName(m[1]));
    else unpinned.push({ name: m[1], line: i + 1, text: line });
  });
  return { pinned, unpinned };
}

// ---- enrichment ----
async function loadKev(ctx, notes) {
  try {
    const r = await ctx.cachedGet(KEV_URL, { ttlMs: DAY, retries: 2, timeoutMs: 30_000 });
    const j = JSON.parse(r.body.toString('utf8'));
    if (!Array.isArray(j.vulnerabilities)) throw new Error('unexpected feed shape');
    if (r.degraded) notes.push(`CISA KEV feed was unreachable; used a cached copy ${Math.floor(r.ageMs / DAY)} day(s) old (degraded).`);
    return { set: new Set(j.vulnerabilities.map((v) => v.cveID)), version: `${j.catalogVersion ?? 'unknown'} (${r.source})` };
  } catch (e) {
    notes.push(`CISA KEV enrichment skipped: ${e.message} KEV status is unknown for this run (degraded).`);
    return null;
  }
}

async function loadEpss(ctx, cves, notes) {
  const scores = new Map();
  if (!cves.length) return scores;
  let failed = 0;
  for (let i = 0; i < cves.length; i += EPSS_BATCH) {
    const batch = cves.slice(i, i + EPSS_BATCH);
    try {
      const res = await ctx.fetch(`${EPSS_URL}?cve=${batch.join(',')}`, { retries: 2, timeoutMs: 30_000 });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const j = JSON.parse(res.body.toString('utf8'));
      for (const row of j.data ?? []) if (Number.isFinite(Number(row.epss))) scores.set(row.cve, Number(row.epss));
    } catch (e) { failed++; notes.push(`FIRST EPSS lookup failed for ${batch.length} CVE(s): ${e.message}`); }
  }
  if (failed) notes.push('EPSS scores are missing for some findings (degraded).');
  return scores;
}

// ---- mapping ----
const relFile = (repo, p) => path.relative(path.resolve(repo), path.resolve(p)).split(path.sep).join('/');
const isCve = (s) => /^CVE-\d{4}-\d{4,}$/.test(s);

const majorOf = (v) => /^\d+/.exec(String(v).replace(/^v/i, ''))?.[0] ?? '';

/**
 * The version to upgrade to: the lowest version that fixes every listed advisory, preferring each advisory's fix inside the installed
 * major version. Returns { version, majorJump, unfixed (advisories with no fixed version) }.
 */
export function recommendFix(advisories, installed) {
  const picks = [];
  const unfixed = [];
  for (const a of advisories) {
    if (!a.fixed.length) { unfixed.push(a); continue; }
    picks.push(a.fixed.find((v) => majorOf(v) === majorOf(installed)) ?? a.fixed[0]);
  }
  const version = picks.sort(cmpVersion).at(-1) ?? '';
  return { version, majorJump: !!version && majorOf(version) !== majorOf(installed), unfixed };
}

const SEV_ORDER = ['critical', 'high', 'medium', 'low', 'info'];
const worstOf = (sevs) => SEV_ORDER.find((s) => sevs.includes(s)) ?? 'medium';

/**
 * Maps parsed OSV-Scanner JSON to raw findings. `skip(file, pkg)` suppresses matches against guessed (unpinned) versions.
 * One finding per ecosystem, package and version: every advisory, every lockfile that holds it and one recommended fix.
 * MAL- known-malicious packages stay separate findings, one per lockfile.
 */
export function mapOsv(osv, repo, { skip = () => false } = {}) {
  const findings = [];
  const packages = new Map();
  for (const result of osv?.results ?? []) {
    const file = relFile(repo, result.source?.path ?? '');
    for (const p of result.packages ?? []) {
      const pkg = p.package;
      if (skip(file, pkg)) continue;
      const byId = new Map((p.vulnerabilities ?? []).map((v) => [v.id, v]));
      const groups = p.groups?.length ? p.groups : (p.vulnerabilities ?? []).map((v) => ({ ids: [v.id], aliases: v.aliases ?? [], max_severity: '' }));
      for (const g of groups) {
        const ids = [...new Set(g.ids)].sort();
        const vulns = ids.map((i) => byId.get(i)).filter(Boolean);
        const all = [...new Set([...ids, ...(g.aliases ?? []), ...vulns.flatMap((v) => v.aliases ?? [])])].sort();
        const malId = all.find((i) => i.startsWith('MAL-'));
        const primary = malId ?? ids.find((i) => i.startsWith('GHSA-')) ?? ids.find(isCve) ?? ids[0];
        const summary = vulns.map((v) => v.summary).find(Boolean) ?? '';
        const urls = vulns.flatMap((v) => (v.references ?? []).filter((r) => r.type === 'ADVISORY' || r.type === 'ARTICLE' || r.type === 'REPORT').map((r) => r.url));
        const where = { file, package: pkg.name, version: pkg.version, ecosystem: pkg.ecosystem };
        if (malId) {
          const evidence = `${pkg.name}@${pkg.version} (${pkg.ecosystem}) in ${file} matches ${ids.join(', ')}${all.length > ids.length ? ` (also ${all.filter((a) => !ids.includes(a)).join(', ')})` : ''}`;
          findings.push({
            category: 'malicious-package', severity: 'critical', confidence: 'high', key: malId, tool: 'osv-scanner', ruleId: malId, location: where,
            title: `Known malicious package: ${pkg.name}@${pkg.version}`,
            description: `${summary || 'OSV lists this package version as malicious.'} This package version is in ${file}. Treat any machine, CI runner or build that installed it as compromised.`,
            evidence, refs: [...new Set([...all, ...urls])].slice(0, 12),
            fix: `Remove ${pkg.name}@${pkg.version} from ${file} and its manifest, reinstall from a clean state, and rotate any secrets available to machines that installed it.`,
          });
          continue;
        }
        const k = `${pkg.ecosystem}\0${pkg.name}\0${pkg.version}`;
        if (!packages.has(k)) packages.set(k, { pkg, files: new Set(), advisories: new Map() });
        const entry = packages.get(k);
        entry.files.add(file);
        if (!entry.advisories.has(primary)) {
          entry.advisories.set(primary, {
            primary, ids, all, summary, urls, severity: severityOf(g, vulns), fixed: [...new Set(vulns.flatMap((v) => fixedVersions(v, pkg)))].sort(cmpVersion),
            cwe: vulns.flatMap((v) => v.database_specific?.cwe_ids ?? []), cves: all.filter(isCve),
          });
        }
      }
    }
  }
  for (const { pkg, files, advisories } of packages.values()) findings.push(packageFinding(pkg, [...files].sort(), [...advisories.values()]));
  return findings;
}

/** One finding for a package version: all its advisories, lockfiles and the single recommended upgrade. */
function packageFinding(pkg, files, advisories) {
  advisories.sort((a, b) => SEV_ORDER.indexOf(a.severity) - SEV_ORDER.indexOf(b.severity) || a.primary.localeCompare(b.primary));
  const worst = worstOf(advisories.map((a) => a.severity));
  const lead = advisories[0];
  const { version: fixTo, majorJump, unfixed } = recommendFix(advisories, pkg.version);
  const name = `${pkg.name}@${pkg.version}`;
  const upgrade = fixTo
    ? `Upgrade ${pkg.name} to ${fixTo} or later in ${files.length > 1 ? 'each of its lockfiles' : files[0]}, the lowest version that fixes ${unfixed.length ? 'every advisory that has a fix' : advisories.length === 1 ? 'the advisory' : `all ${advisories.length} advisories`}.${majorJump ? ` This is a major-version jump (${majorOf(pkg.version)}.x to ${majorOf(fixTo)}.x): read the changelog and test before merging.` : ''}${unfixed.length ? ` No fixed version is published yet for ${unfixed.map((a) => a.primary).join(', ')}.` : ''}`
    : '';
  // The gate blocks High only when a fix exists, so the fix field stays empty unless a High or Critical advisory is fixable.
  const blockingFixable = advisories.some((a) => ['critical', 'high'].includes(a.severity) && a.fixed.length);
  const policyFix = worst === 'high' && !blockingFixable ? '' : upgrade;
  const lines = advisories.slice(0, 40).map((a) => `- ${a.primary}${a.cves.length && !a.primary.startsWith('CVE-') ? ` (${a.cves.join(', ')})` : ''} [${a.severity}]${a.summary ? ` ${a.summary}` : ''}; ${a.fixed.length ? `fixed in ${a.fixed[0]}` : 'no fixed version'}`);
  if (advisories.length > 40) lines.push(`- and ${advisories.length - 40} more`);
  const ids = [...new Set(advisories.flatMap((a) => [...a.ids, ...a.all]))];
  const urls = [...new Set(advisories.flatMap((a) => a.urls))].slice(0, 12);
  const single = advisories.length === 1;
  return {
    category: 'dependency-vuln', severity: worst, confidence: 'high', key: `${pkg.ecosystem}:${pkg.name}@${pkg.version}`, tool: 'osv-scanner', ruleId: lead.primary,
    location: { file: files[0], package: pkg.name, version: pkg.version, ecosystem: pkg.ecosystem },
    cwe: [...new Set(advisories.flatMap((a) => a.cwe))],
    title: single ? `${name} has a known vulnerability: ${lead.primary}${lead.summary ? ` (${lead.summary})` : ''}`
      : `${name} has ${advisories.length} known vulnerabilities (worst ${worst}): ${lead.primary} and ${advisories.length - 1} more`,
    description: `${single ? '' : `${advisories.length} advisories, worst severity ${worst}. `}${upgrade || 'No fixed version is published yet. Replace or remove the package, or pin a patched fork.'}`,
    evidence: `${name} (${pkg.ecosystem}) in ${files.join(', ')}\n${lines.join('\n')}`,
    refs: [...ids, ...urls], fix: policyFix,
    _cves: [...new Set(advisories.flatMap((a) => a.cves))],
  };
}

function unpinnedFindings(repo, files) {
  const out = [];
  const pinnedByFile = new Map();
  for (const file of files) {
    let text;
    try { text = fs.readFileSync(path.join(repo, file), 'utf8'); } catch { continue; }
    const { pinned, unpinned } = parseRequirements(text);
    pinnedByFile.set(file, { pinned, unpinned: new Set(unpinned.map((u) => normName(u.name))) });
    if (!unpinned.length) continue;
    out.push({
      category: 'dependency-vuln', severity: 'medium', confidence: 'medium', key: 'unpinned-requirements', tool: 'vsg', ruleId: 'unpinned-requirements',
      location: { file, ecosystem: 'PyPI' },
      title: `Unpinned Python requirements in ${file} (${unpinned.length})`,
      description: 'These requirements do not pin an exact version with ==, so vulnerabilities cannot be matched precisely and the installed version can change between builds. Vulnerability results for these packages are not reported.',
      evidence: unpinned.map((u) => `line ${u.line}: ${u.text}`).join('\n'),
      refs: [], fix: `Pin each requirement to an exact version with == (or use a lock file such as pip-compile or uv.lock): ${unpinned.map((u) => u.name).join(', ')}.`,
    });
  }
  return { findings: out, pinnedByFile };
}

export async function run(ctx) {
  // the tool can only match offline against a database downloaded beforehand, which VSG does not manage
  if (ctx.offline) return { status: 'not_run', reason: 'Not run: this run is offline, and looking up known problems needs the OSV database on the network. Run again without --offline.' };
  const res = await ctx.runTool('osv-scanner', [
    // --no-ignore: detection found these lockfiles regardless of .gitignore, so OSV must read them too (otherwise a clean result could be silent).
    'scan', 'source', '-r', '--format', 'json', '--no-resolve', '--all-vulns', '--allow-no-lockfiles', '--no-ignore',
    ...osvExcludeArgs(ctx),
    '.',
  ]);
  if (res.status !== 'ran') return { status: 'not_run', reason: res.reason };
  if (res.truncated) return { status: 'not_run', reason: 'OSV-Scanner output was too large to read completely.' };
  // exit 0 = nothing found, exit 1 = vulnerabilities found. Anything else is a tool failure.
  if (res.exitCode !== 0 && res.exitCode !== 1) {
    const tail = res.stderr.trim().split(/\r?\n/).slice(-3).join(' | ');
    return { status: 'not_run', reason: `OSV-Scanner failed with exit code ${res.exitCode}${tail ? `: ${tail}` : ''}. Check network access to api.osv.dev.` };
  }
  let osv;
  try { osv = JSON.parse(res.stdout); } catch { return { status: 'not_run', reason: 'OSV-Scanner did not return valid JSON.' }; }

  const reqFiles = (ctx.detection.manifests ?? []).filter((m) => REQUIREMENTS.test(base(m)));
  const { findings: unpinned, pinnedByFile } = unpinnedFindings(ctx.repo, reqFiles);
  // OSV reads an unpinned requirement such as "flask>=2.0" as version 2.0; that match is a guess, so it is not reported.
  const skip = (file, pkg) => pkg.ecosystem === 'PyPI' && pinnedByFile.has(file) && !pinnedByFile.get(file).pinned.has(normName(pkg.name));
  const findings = [...mapOsv(osv, ctx.repo, { skip }), ...unpinned];

  const notes = [];
  const cves = [...new Set(findings.flatMap((f) => f._cves ?? []))];
  const dataVersions = {};
  if (cves.length) {
    const kev = await loadKev(ctx, notes);
    const epss = await loadEpss(ctx, cves, notes);
    if (kev) dataVersions.kev = kev.version;
    dataVersions.epss = epss.size ? `${epss.size}/${cves.length} CVEs scored` : 'none';
    for (const f of findings) {
      if (!f._cves) continue;
      const scores = f._cves.map((c) => epss.get(c)).filter((s) => s !== undefined);
      f.exploited = { kev: !!kev && f._cves.some((c) => kev.set.has(c)), epss: scores.length ? Math.max(...scores) : null };
      if (f.exploited.kev) f.description = `Listed in the CISA Known Exploited Vulnerabilities catalog. ${f.description}`;
    }
  }
  for (const f of findings) delete f._cves;
  if (notes.length) {
    findings.push({
      category: 'other', severity: 'info', confidence: 'high', key: 'enrichment-degraded', tool: 'vsg', ruleId: 'enrichment-degraded', location: {},
      title: 'Exploit-data enrichment was degraded', description: notes.join(' '), evidence: notes.join('\n'), refs: [], fix: 'Re-run when the network is available.',
    });
  }
  const packages = (osv.results ?? []).reduce((n, r) => n + (r.packages?.length ?? 0), 0);
  return {
    status: 'ran',
    reason: notes.length ? `degraded: ${notes[0]}` : '',
    findings, dataVersions, toolVersion: ctx.registry?.get('osv-scanner')?.version ?? null,
    evidence: { osvExitCode: res.exitCode, vulnerablePackages: packages, enrichment: { cves: cves.length, notes }, osv },
  };
}

export default { id, title, modes, requiredIn, timeoutSec, applies, run, extended };
