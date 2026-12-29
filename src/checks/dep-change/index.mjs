// dep-change: signals on packages added or changed against the base ref, from registry metadata, plus GuardDog on the changed set.
// Reads lockfiles and registry metadata only. Never installs anything and never runs repository code.
import fs from 'node:fs';
import path from 'node:path';
import { resolveBase as resolveBaseOf } from '../../core/base-ref.mjs';
import { decodeText } from '../../core/scope.mjs';
import { git } from '../_lib/secrets.mjs';
import { keyOf, lockfileKind, NPM_NAME, normPyName, parseLockfile, PYPI_NAME, VERSION_SAFE } from '../_lib/lockfiles.mjs';
import { runGuardDog } from './guarddog.mjs';
import { analyzeNpm, analyzePyPI, RegistryClient } from './registries.mjs';

export const id = 'dep-change';
export const title = 'Dependency-change signals (age, provenance, publisher, install scripts, removals, GuardDog)';
export const modes = ['scan', 'deep', 'release'];
export const requiredIn = ['scan', 'deep', 'release'];
// Not part of the default profile: selected only with --extended (see docs/check-contract.md).
export const extended = true;
export const timeoutSec = 1800;

const CONCURRENCY = 8;
/**
 * Wall-clock budgets. Registry lookups get REGISTRY_BUDGET_MS (packages not looked up in time count as unchecked; over 10% of them makes
 * the check not_run). GuardDog gets what is left of TOTAL_BUDGET_MS, but at least MIN_GUARDDOG_BUDGET_MS. Without caps, one working copy
 * with 31 changed packages ran for 256 s.
 */
export const REGISTRY_BUDGET_MS = 30_000;
export const TOTAL_BUDGET_MS = 60_000;
const MIN_GUARDDOG_BUDGET_MS = 15_000;
const MAX_PACKAGES = 300;
const MAX_UNCHECKED = 0.1;
const base = (f) => f.slice(f.lastIndexOf('/') + 1);
const dirOf = (f) => (f.includes('/') ? f.slice(0, f.lastIndexOf('/')) : '');
const supportedFiles = (d) => [...d.lockfiles.map((l) => l.file), ...(d.manifests ?? [])].filter((f) => lockfileKind(f));
const npmScope = (p) => {
  if (p.ecosystem !== 'npm' || !p.lockPath) return null;
  const marker = '/node_modules/';
  const index = p.lockPath.lastIndexOf(marker);
  return index < 0 ? '<root>' : p.lockPath.slice(0, index);
};
const sameComparisonScope = (a, b) => a.ecosystem !== 'npm' || npmScope(a) === npmScope(b);
const comparisonKey = (p) => p.ecosystem === 'npm' && p.lockPath
  ? `${keyOf(p)}|scope:${npmScope(p)}`
  : keyOf(p);
// This key is local to dep-change. SBOM and other consumers continue to use keyOf(p).
const changeKey = (p) => `${p.file ?? '<unknown>'}|${comparisonKey(p)}`;

export function applies(ctx) {
  const d = ctx.detection;
  return supportedFiles(d).length > 0 || d.lockfiles.length > 0
    ? true
    : { applies: false, reason: 'no lockfile or pinned requirements file was found' };
}

/** Runs fn over items with `limit` workers and stops starting new items once stop() is true. Returns the items that were never started. */
async function pool(items, limit, fn, stop = () => false) {
  const queue = [...items];
  await Promise.all(Array.from({ length: Math.min(limit, queue.length) }, async () => {
    while (queue.length && !stop()) await fn(queue.shift());
  }));
  return queue;
}


/** { sha, ref, how } of the comparison base, or { sha: null, why }: the resolver shared with the acceptance review (core/base-ref.mjs). */
export async function resolveBase(ctx) {
  return resolveBaseOf(ctx.repo, { flag: ctx.flags?.base, config: ctx.config });
}

const readText = (repo, rel) => { try { return decodeText(fs.readFileSync(path.join(repo, rel))); } catch { return null; } };

function directNames(repo, file) {
  const pj = readText(repo, path.posix.join(dirOf(file), 'package.json'));
  if (pj === null) return null;
  try {
    const j = JSON.parse(pj);
    return new Set(['dependencies', 'devDependencies', 'optionalDependencies'].flatMap((k) => Object.keys(j[k] ?? {})));
  } catch { return null; }
}

/** Packages in one lockfile that are new or changed. Returns { added: [...], changed: [...], mode, note }. */
function changesFor(ctx, file, current, baseParsed) {
  const kind = lockfileKind(file);
  const usable = current.filter((p) => !p.skip);
  const skipped = current.filter((p) => p.skip);
  if (baseParsed) {
    const baseKeys = new Set(baseParsed.map(comparisonKey));
    const out = [];
    for (const p of usable) {
      if (baseKeys.has(comparisonKey(p))) continue;
      const prev = baseParsed.filter((b) => sameComparisonScope(p, b)
        && b.ecosystem === p.ecosystem
        && (p.ecosystem === 'PyPI' ? normPyName(b.name) === normPyName(p.name) : b.name === p.name))
        .map((b) => b.version).at(-1) ?? null;
      out.push({ ...p, file, prevVersion: prev, added: !prev });
    }
    return { packages: out, skipped, mode: 'diff against base' };
  }
  // No base: direct dependencies only.
  let direct;
  let note = '';
  if (kind === 'requirements') direct = usable;
  else if (kind === 'npm-lock' || kind === 'pnpm-lock') {
    const names = directNames(ctx.repo, file);
    if (names) direct = usable.filter((p) => names.has(p.name) && (kind === 'pnpm-lock' || p.top));
    else { direct = []; note = `no readable package.json beside ${file}, so its direct dependencies could not be identified`; }
  } else { direct = usable; note = `${file}: direct dependencies are not derived for ${kind}; every locked package is considered (capped at ${MAX_PACKAGES})`; }
  return { packages: direct.map((p) => ({ ...p, file, prevVersion: null, added: true })), skipped, mode: 'direct dependencies only (no base)', note };
}

const label = (p) => `${p.name}${p.ecosystem === 'PyPI' ? '==' : '@'}${p.version}`;
const rawFinding = (p, o) => ({
  category: 'dependency-change', tool: 'vsg', ruleId: `dep-change/${o.key}`, confidence: 'medium',
  location: { file: p.file, package: p.name, version: p.version, ecosystem: p.ecosystem }, refs: [], ...o,
});

const guardDogResultKey = (r) => {
  if (!r || typeof r.ecosystem !== 'string' || typeof r.package !== 'string') return null;
  const at = r.package.lastIndexOf('@');
  if (at <= 0 || at === r.package.length - 1) return null;
  return keyOf({ ecosystem: r.ecosystem, name: r.package.slice(0, at), version: r.package.slice(at + 1) });
};

/** Reconciles scanner identities without allowing unknown or duplicate results to pass as complete. */
export function reconcileGuardDogResults(candidates, results, allowedMissing = 0) {
  const expected = new Set(candidates.map(keyOf));
  const seen = new Set();
  const unknown = [];
  const duplicate = [];
  for (const result of results) {
    const key = guardDogResultKey(result);
    if (!key || !expected.has(key)) unknown.push(result?.package ?? '<invalid>');
    else if (seen.has(key)) duplicate.push(result.package);
    else seen.add(key);
  }
  const missing = [...expected].filter((key) => !seen.has(key));
  const allowance = Number.isInteger(allowedMissing) && allowedMissing >= 0 ? allowedMissing : 0;
  return { valid: unknown.length === 0 && duplicate.length === 0 && missing.length <= allowance, unknown, duplicate, missing };
}

/** Turns one package's signals into findings. Blocking rows follow the policy table; single other signals are medium warnings. */
export function findingsFor(p, res) {
  const out = [];
  const byId = Object.fromEntries(res.signals.map((s) => [s.id, s]));
  const where = `${label(p)} in ${p.file}`;
  const cmp = res.comparison ? ` Compared with ${res.comparison.version} (${res.comparison.source}).` : '';
  const consumed = new Set();
  const detail = (ids) => ids.filter((i) => byId[i]).map((i) => byId[i].detail).join(' ');

  if (byId.removed) {
    out.push(rawFinding(p, {
      key: 'version-removed', severity: 'high', confidence: 'high',
      title: `Version removed from the registry: ${label(p)}`,
      description: `${byId.removed.detail} ${where} still depends on it.`,
      evidence: byId.removed.detail,
      fix: `Treat ${label(p)} as untrusted. Check the package's security advisories, pin a version that still exists, and rotate secrets on any machine or CI run that installed it.`,
    }));
    return out;
  }
  if (byId['provenance-dropped']) {
    consumed.add('provenance-dropped');
    out.push(rawFinding(p, {
      key: 'provenance-dropped', severity: 'high', confidence: 'high',
      title: `Provenance dropped: ${label(p)}`,
      description: `${byId['provenance-dropped'].detail} A release that stops carrying build provenance may have been published from a stolen token rather than the project's CI.${cmp}`,
      evidence: [detail(['provenance-dropped', 'publisher-changed', 'new-install-script', 'new-dependencies', 'fresh'])].join('\n'),
      fix: `Do not ship ${where}. Pin the version that had provenance (${res.comparison?.version ?? 'the previous release'}) until the maintainers explain the change.`,
    }));
  }
  const risky = byId['new-install-script'] || res.signals.some((s) => s.id === 'new-dependencies' && s.recent?.length);
  if (byId.fresh && risky) {
    for (const i of ['fresh', 'new-install-script']) consumed.add(i);
    if (byId['new-dependencies']?.recent?.length) consumed.add('new-dependencies');
    out.push(rawFinding(p, {
      key: 'fresh-risky-change', severity: 'high', confidence: 'high',
      title: `Brand-new release with an install script or very new dependency: ${label(p)}`,
      description: `${detail(['fresh', 'new-install-script', 'new-dependencies'])}${cmp} A version under 72 hours old that also adds an install-time script or a dependency created within 30 days matches the pattern of recent npm supply-chain attacks.`,
      evidence: detail(['fresh', 'publisher-changed', 'new-install-script', 'new-dependencies']),
      fix: `Wait for the release to age and be reviewed, or pin the previous version (${res.comparison?.version ?? 'the last one you reviewed'}). Install scripts should run only for packages you trust.`,
    }));
  }
  const warnings = {
    fresh: ['published-recently', 'Published less than 72 hours ago', 'Let new releases age a few days before adopting them, or review the diff against the previous version first.'],
    'publisher-changed': ['publisher-changed', 'Publisher changed', 'Confirm the new publisher is a legitimate maintainer. A publisher change is a common sign of an account takeover.'],
    'new-install-script': ['new-install-script', 'New install script', 'Review the script before installing, and consider ignore-scripts for this package.'],
    'new-dependencies': ['new-dependencies', 'New dependencies', 'Review each new dependency, especially recently created or unknown ones.'],
    'low-reputation': ['low-reputation', 'Low-reputation new package', 'Confirm you need this package and that it is the one you meant to install (typosquats are often new and rarely downloaded).'],
    yanked: ['yanked-release', 'Yanked release', 'Upgrade to a release that has not been yanked.'],
  };
  for (const s of res.signals) {
    if (consumed.has(s.id) || !warnings[s.id]) continue;
    const [key, head, fix] = warnings[s.id];
    out.push(rawFinding(p, { key, severity: 'medium', title: `${head}: ${label(p)}`, description: `${s.detail}${cmp}`, evidence: s.detail, fix }));
  }
  return out;
}

// Registry signals that corroborate a GuardDog high_risk verdict. GuardDog's heuristics also fire on large legitimate packages
// (for example bundled webpack code in next), so a GuardDog-only verdict is a review item, not a Critical block.
const CORROBORATING = new Set(['provenance-dropped', 'publisher-changed', 'new-install-script', 'fresh', 'removed', 'low-reputation']);

function guardDogFindings(p, gd, signals = []) {
  const r = gd.result;
  if (!r || (!r.malicious && !r.rules.length)) return [];
  const rules = r.rules.map((x) => `${x.rule}${x.where ? ` at ${x.where}` : ''}${x.message ? `: ${x.message}` : ''}`);
  const evidence = `GuardDog risk rating: ${r.label}. ${rules.slice(0, 8).join('\n')}`;
  if (r.malicious && !signals.some((s) => CORROBORATING.has(s.id))) {
    return [{
      category: 'dependency-change', severity: 'medium', confidence: 'medium', key: 'guarddog-high-risk-uncorroborated', tool: 'guarddog', ruleId: 'guarddog/high_risk',
      location: { file: p.file, package: p.name, version: p.version, ecosystem: p.ecosystem }, refs: [],
      title: `GuardDog rates ${label(p)} as high risk, with no registry warning sign`,
      description: `GuardDog's heuristics matched (${r.rules.map((x) => x.rule).join(', ')}), but the registry shows no sign of compromise: provenance, publisher, install scripts, release age and reputation are all normal. These rules also fire on large legitimate packages, so review the flagged code before shipping.`,
      evidence,
      fix: `Review the flagged code in ${label(p)}. It blocks automatically only when a registry warning sign agrees.`,
    }];
  }
  if (r.malicious) {
    return [{
      category: 'malicious-package', severity: 'critical', confidence: 'high', key: 'guarddog-malicious', tool: 'guarddog', ruleId: 'guarddog/high_risk',
      location: { file: p.file, package: p.name, version: p.version, ecosystem: p.ecosystem }, refs: [],
      title: `GuardDog rates ${label(p)} as high risk (likely malicious)`,
      description: `GuardDog's malicious-behavior rules matched this package version: ${r.rules.map((x) => x.rule).join(', ')}. Treat any machine or CI run that installed it as compromised.`,
      evidence,
      fix: `Remove ${label(p)} from ${p.file}, reinstall from a clean state, and rotate secrets available to machines that installed it.`,
    }];
  }
  return [{
    category: 'dependency-change', severity: 'medium', confidence: 'medium', key: 'guarddog-issues', tool: 'guarddog', ruleId: 'guarddog/issues',
    location: { file: p.file, package: p.name, version: p.version, ecosystem: p.ecosystem }, refs: [],
    title: `GuardDog flagged ${r.rules.length} issue${r.rules.length === 1 ? '' : 's'} in ${label(p)}`,
    description: `GuardDog rated this version "${r.label}": ${r.rules.map((x) => x.rule).join(', ')}. These rules also fire on legitimate packages, so review the code.`,
    evidence, fix: `Review the flagged code in ${label(p)} before shipping this change.`,
  }];
}

export async function run(ctx) {
  const d = ctx.detection;
  const files = supportedFiles(d);
  const unsupported = d.lockfiles.map((l) => l.file).filter((f) => !lockfileKind(f));
  if (!files.length) {
    return { status: 'not_run', reason: `dependency-change analysis does not support ${unsupported.join(', ')} yet (supported: package-lock.json, pnpm-lock.yaml, requirements.txt, uv.lock, poetry.lock)` };
  }
  const nowMs = ctx.nowMs ?? Date.now();
  const startedAt = Date.now();
  const notes = [];
  const baseInfo = await resolveBase(ctx);
  notes.push(baseInfo.sha ? `base: ${baseInfo.ref} (${baseInfo.sha.slice(0, 12)}, ${baseInfo.how})` : `no base available: ${baseInfo.why}; only direct dependencies were considered`);
  if (unsupported.length) notes.push(`not analyzed (unsupported lockfile type): ${unsupported.join(', ')}`);

  const changes = new Map();
  const baseKeysAll = new Set(); // global package keys of every package in the base version of any lockfile
  const skipped = [];
  const unreadable = [];
  const namesUnknown = [];
  let considered = 0;
  for (const file of files) {
    const text = readText(ctx.repo, file);
    let current;
    try { current = text === null ? null : parseLockfile(file, text); } catch { current = null; }
    if (!current) { unreadable.push(file); continue; }
    let baseParsed = null;
    if (baseInfo.sha) {
      const r = await git(ctx, ['show', `${baseInfo.sha}:./${file}`]);
      if (r.status === 'ran' && r.exitCode === 0) { try { baseParsed = parseLockfile(file, r.stdout); } catch { baseParsed = null; } }
      if (!baseParsed) notes.push(`${file} does not exist (or is unreadable) at the base, so only its direct dependencies were considered`);
    }
    const c = changesFor(ctx, file, current, baseParsed);
    if (c.note) notes.push(c.note);
    if (c.note?.startsWith('no readable package.json')) namesUnknown.push(file);
    skipped.push(...c.skipped.map((p) => ({ file, name: p.name, version: p.version, why: p.skip })));
    if (baseParsed) for (const b of baseParsed) baseKeysAll.add(keyOf(b));
    for (const p of c.packages) {
      const k = changeKey(p);
      const entry = baseParsed ? p : { ...p, noBase: true };
      if (!changes.has(k) || (changes.get(k).noBase && !entry.noBase)) changes.set(k, entry);
    }
    considered += current.length;
  }
  // A lockfile with no counterpart at the base (an untracked or new project folder) lists direct dependencies as "changed", but a
  // name@version that the base lockfiles already hold is not new to the repository: it was released before and is not looked up again.
  let alreadyInBase = 0;
  for (const [k, p] of changes) if (p.noBase && baseKeysAll.has(keyOf(p))) { changes.delete(k); alreadyInBase++; }
  if (alreadyInBase) notes.push(`${alreadyInBase} direct dependenc${alreadyInBase === 1 ? 'y' : 'ies'} of a lockfile that is new since the base are already in the base lockfiles at the same version and were not looked up again`);
  if (unreadable.length) notes.push(`could not read or parse: ${unreadable.join(', ')}`);
  if (unreadable.length === files.length) return { status: 'not_run', reason: `no lockfile could be read: ${unreadable.join(', ')}` };

  let todo = [...changes.values()].filter((p) => (p.ecosystem === 'npm' ? NPM_NAME.test(p.name) : PYPI_NAME.test(p.name)) && VERSION_SAFE.test(p.version));
  const invalid = changes.size - todo.length;
  if (invalid) notes.push(`${invalid} package name(s) or version(s) were not valid registry identifiers and were not looked up`);
  todo.sort((a, b) => Number(b.added) - Number(a.added) || a.name.localeCompare(b.name) || a.version.localeCompare(b.version));
  if (todo.length > MAX_PACKAGES) {
    notes.push(`${todo.length} packages changed; only the first ${MAX_PACKAGES} (new packages first) were analyzed and ${todo.length - MAX_PACKAGES} were not`);
    todo = todo.slice(0, MAX_PACKAGES);
  }

  // both the registry lookups and GuardDog (which downloads each package) need the network
  if (ctx.offline && (todo.length || invalid)) return { status: 'not_run', reason: `Not run: this run is offline, and looking up ${todo.length + invalid} changed package(s) needs the package registries. Run again without --offline.` };

  const reg = new RegistryClient(ctx.fetch, nowMs);
  const results = [];
  const registryBudgetMs = ctx.registryBudgetMs ?? REGISTRY_BUDGET_MS;
  const registryDeadline = Date.now() + registryBudgetMs;
  const notStarted = await pool(todo, CONCURRENCY, async (p) => {
    const res = await (p.ecosystem === 'PyPI'
      ? analyzePyPI(reg, { ...p, name: normPyName(p.name) })
      : analyzeNpm(reg, p));
    results.push({ p, res });
  }, () => Date.now() >= registryDeadline);
  for (const p of notStarted) results.push({ p, res: { checked: false, reason: `not looked up: the ${Math.round(registryBudgetMs / 1000)}-second registry time budget ran out` } });
  results.sort((a, b) => keyOf(a.p).localeCompare(keyOf(b.p))
    || a.p.file.localeCompare(b.p.file)
    || (a.p.lockPath ?? '').localeCompare(b.p.lockPath ?? '')
    || a.p.name.localeCompare(b.p.name));
  const unchecked = results.filter((r) => !r.res.checked);
  const total = todo.length + invalid;
  if (total > 0 && (unchecked.length + invalid) / total > MAX_UNCHECKED) {
    return {
      status: 'not_run',
      reason: `${unchecked.length + invalid} of ${total} changed packages could not be checked (limit 10%): ${unchecked.slice(0, 3).map((r) => `${label(r.p)} (${r.res.reason})`).join('; ')}`,
    };
  }
  if (unchecked.length) notes.push(`${unchecked.length} of ${total} packages could not be checked: ${unchecked.map((r) => `${label(r.p)} (${r.res.reason})`).join('; ')}`);
  for (const r of results) for (const n of r.res.notes ?? []) if (!notes.includes(`${r.p.name}: ${n}`) && !/^PyPI provenance/.test(n)) notes.push(`${label(r.p)}: ${n}`);
  if (results.some((r) => r.p.ecosystem === 'PyPI')) notes.push('PyPI provenance and publisher are not exposed in the PyPI JSON API, so provenance-drop and publisher-change were not evaluated for PyPI packages');

  const findings = [];
  for (const { p, res } of results) if (res.checked) findings.push(...findingsFor(p, res));

  // GuardDog on the changed packages, most suspicious first.
  const packageKey = (p) => keyOf(p);
  const signalsByPackage = new Map();
  for (const { p, res } of results) {
    const signals = signalsByPackage.get(packageKey(p)) ?? new Map();
    for (const signal of res.signals ?? []) if (!signals.has(signal.id)) signals.set(signal.id, signal);
    signalsByPackage.set(packageKey(p), signals);
  }
  const candidatesByPackage = new Map();
  for (const { p, res } of results) {
    if (!res.checked || res.signals.some((signal) => signal.id === 'removed') || candidatesByPackage.has(packageKey(p))) continue;
    candidatesByPackage.set(packageKey(p), p.ecosystem === 'PyPI' ? { ...p, name: normPyName(p.name) } : p);
  }
  const gdCandidates = [...candidatesByPackage.values()]
    .sort((a, b) => (signalsByPackage.get(packageKey(b))?.size ?? 0) - (signalsByPackage.get(packageKey(a))?.size ?? 0));
  const gd = gdCandidates.length ? await runGuardDog({ ...ctx, guarddogBudgetMs: ctx.guarddogBudgetMs ?? Math.max(MIN_GUARDDOG_BUDGET_MS, TOTAL_BUDGET_MS - (Date.now() - startedAt)) }, gdCandidates) : { ran: false, reason: 'GuardDog skipped: no changed package to scan', results: [] };
  if (!gd.ran) notes.push(gd.reason);
  else {
    const reconciliation = reconcileGuardDogResults(gdCandidates, gd.results, (gd.skipped ?? 0) + (gd.budgetSkipped ?? 0));
    if (!reconciliation.valid) {
      const detail = [
        reconciliation.unknown.length ? `unknown: ${reconciliation.unknown.slice(0, 3).join(', ')}` : '',
        reconciliation.duplicate.length ? `duplicate: ${reconciliation.duplicate.slice(0, 3).join(', ')}` : '',
        reconciliation.missing.length > (gd.skipped ?? 0) + (gd.budgetSkipped ?? 0) ? `missing: ${reconciliation.missing.length}` : '',
      ].filter(Boolean).join('; ');
      return { status: 'not_run', reason: `GuardDog result identity mismatch: ${detail || 'incomplete result set'}` };
    }
    if (gd.skipped) notes.push(`GuardDog scanned the first 25 of ${gdCandidates.length} changed packages; ${gd.skipped} were not scanned`);
    if (gd.budgetSkipped) notes.push(`GuardDog's ${Math.round(gd.budgetMs / 1000)}-second time budget ran out: ${gd.budgetSkipped} of ${gdCandidates.length} changed packages were not scanned (the most suspicious were scanned first)`);
    if (gd.cached) notes.push(`${gd.cached} GuardDog result(s) came from the local cache (same image digest, package version scanned within 14 days)`);
    const candidatesByKey = new Map(gdCandidates.map((p) => [packageKey(p), p]));
    for (const r of gd.results) {
      const p = candidatesByKey.get(guardDogResultKey(r));
      if (!p) continue;
      if (!r.ok) notes.push(`GuardDog could not scan ${r.package}: ${r.reason}`);
      else findings.push(...guardDogFindings(p, r, [...(signalsByPackage.get(packageKey(p))?.values() ?? [])]));
    }
  }

  const summary = results.map(({ p, res }) => ({
    package: label(p), file: p.file, ecosystem: p.ecosystem, added: p.added, comparison: res.comparison ?? null,
    checked: res.checked, reason: res.reason, signals: (res.signals ?? []).map((s) => ({ id: s.id, detail: s.detail })), notes: res.notes ?? [], facts: res.facts ?? null,
  }));
  // Everything this check left out, in plain words. Local and workspace packages are not on a registry, so there is nothing to look up.
  const unscanned = gd.ran ? gd.results.filter((r) => !r.ok).length : 0;
  const remote = skipped.filter((p) => p.why !== 'a local or workspace package');
  const overCap = changes.size - invalid - todo.length;
  const gaps = [
    ...(unsupported.length ? [`${unsupported.join(', ')} was not analyzed (VSG cannot read this kind of lockfile)`] : []),
    ...(unreadable.length ? [`could not read ${unreadable.join(', ')}`] : []),
    ...(namesUnknown.length ? [`could not tell the direct dependencies of ${namesUnknown.join(', ')}`] : []),
    ...(remote.length ? [`${remote.length} package(s) from git, a file or a private source were not checked (for example ${remote.slice(0, 3).map((p) => p.name).join(', ')})`] : []),
    ...(overCap > 0 ? [`${overCap} changed package(s) over the limit of ${MAX_PACKAGES} were not checked`] : []),
    ...(unchecked.length + invalid ? [`${unchecked.length + invalid} package(s) could not be checked`] : []),
    ...(!gd.ran && gdCandidates.length ? [gd.reason] : []),
    ...(gd.ran && gd.skipped ? [`GuardDog did not scan ${gd.skipped} package(s): at most 25 new ones per run`] : []),
    ...(gd.ran && gd.budgetSkipped ? [`GuardDog did not scan ${gd.budgetSkipped} package(s): time budget`] : []),
    ...(unscanned ? [`GuardDog could not scan ${unscanned} package(s)`] : []),
  ];
  return {
    status: 'ran',
    degraded: gaps.length > 0, reason: gaps.length ? `degraded: ${gaps.join('; ')}` : '',
    findings,
    toolVersion: gd.ran ? `guarddog ${gd.version}` : null,
    dataVersions: { registries: 'registry.npmjs.org and pypi.org (live)', ...(baseInfo.sha ? { base: baseInfo.sha.slice(0, 12) } : {}), ...(gd.ran ? { guarddogImage: gd.image } : {}) },
    evidence: {
      'summary.json': JSON.stringify({ base: baseInfo.sha ? { ref: baseInfo.ref, sha: baseInfo.sha } : null, packagesInLockfiles: considered, analyzed: results.length, notes, skippedNonRegistry: skipped, guarddog: gd.ran ? { image: gd.image, scanned: gd.results.length, cached: gd.cached, notScannedOverCap: gd.skipped, notScannedTimeBudget: gd.budgetSkipped, budgetMs: gd.budgetMs, durationMs: gd.durationMs } : { skipped: gd.reason }, packages: summary }, null, 2),
      ...(gd.ran ? { 'guarddog.json': JSON.stringify(gd.results, null, 2) } : {}),
    },
  };
}

export default { id, title, modes, requiredIn, timeoutSec, applies, run, extended };
