// Registry metadata and the per-package signals for dep-change. All requests go through ctx.fetch (the core fetch wrapper).
// Each analyze function returns { checked: true, signals, notes, comparison } or { checked: false, reason }.
const HOUR = 3_600_000;
const DAY = 24 * HOUR;
export const FRESH_MS = 72 * HOUR;
export const NEW_PACKAGE_MS = 30 * DAY;
export const LOW_WEEKLY_DOWNLOADS = 100;
const INSTALL_SCRIPTS = ['preinstall', 'install', 'postinstall'];
const MAX_NEW_DEPS_LOOKED_UP = 10;
const isPrerelease = (v) => /[-+a-z]/i.test(v.replace(/^v/, '')) && !/^\d+(\.\d+)*$/.test(v);
const pyReleaseLike = (v) => /^\d+(\.\d+)*$/.test(v);
const ms = (s) => { const t = Date.parse(s); return Number.isFinite(t) ? t : null; };
const days = (n) => `${Math.round((n / DAY) * 10) / 10} days`;
const hours = (n) => `${Math.round((n / HOUR) * 10) / 10} hours`;

export class RegistryClient {
  constructor(fetchFn, nowMs) {
    this.fetchFn = fetchFn;
    this.nowMs = nowMs;
    this.cache = new Map();
  }

  /** null when the registry answers 404; throws on any other failure. */
  getJson(url) {
    if (!this.cache.has(url)) {
      this.cache.set(url, (async () => {
        const res = await this.fetchFn(url, { timeoutMs: 20_000, retries: 2, headers: { accept: 'application/json' }, maxBytes: 128 * 1024 * 1024 });
        if (res.status === 404) return null;
        if (!res.ok) throw new Error(`HTTP ${res.status} from ${new URL(url).hostname}`);
        try { return JSON.parse(res.body.toString('utf8')); } catch { throw new Error(`invalid JSON from ${new URL(url).hostname}`); }
      })());
    }
    return this.cache.get(url);
  }

  npmPackument(name) { return this.getJson(`https://registry.npmjs.org/${name.startsWith('@') ? `@${encodeURIComponent(name.slice(1))}` : name}`); }
  npmDownloads(name) { return this.getJson(`https://api.npmjs.org/downloads/point/last-week/${name}`); }
  pypiProject(name) { return this.getJson(`https://pypi.org/pypi/${name}/json`); }
  pypiVersion(name, version) { return this.getJson(`https://pypi.org/pypi/${name}/${version}/json`); }

  /** Creation time (ms) of an npm package, or null when it cannot be determined. */
  async npmCreated(name) { try { const p = await this.npmPackument(name); return ms(p?.time?.created); } catch { return null; } }
  async pypiCreated(name) {
    try { const p = await this.pypiProject(name); return earliestUpload(Object.values(p?.releases ?? {}).flat()); } catch { return null; }
  }
}

function earliestUpload(files) {
  const times = (files ?? []).map((f) => ms(f.upload_time_iso_8601 ?? f.upload_time)).filter((t) => t !== null);
  return times.length ? Math.min(...times) : null;
}

/** The latest release published before `version`, by publish time (prereleases only when `version` is one). */
function previousByTime(versions, timeOf, version, isPre) {
  const mine = timeOf(version);
  if (mine === null) return null;
  const want = isPre(version);
  let best = null;
  for (const v of versions) {
    if (v === version) continue;
    const t = timeOf(v);
    if (t === null || t >= mine || (!want && isPre(v))) continue;
    if (!best || t > best.t) best = { v, t };
  }
  return best?.v ?? null;
}

const SIGNAL_FIX_PIN = 'Do not release this change. Pin the comparison version (or the last version you reviewed) and have the dependency change reviewed by a person before it ships.';

async function newDependencySignal(reg, names, now, notes, lookup) {
  const looked = names.slice(0, MAX_NEW_DEPS_LOOKED_UP);
  const recent = [];
  for (const d of looked) {
    const created = await lookup(d);
    if (created === null) { notes.push(`could not determine when new dependency ${d} was created`); continue; }
    if (now - created < NEW_PACKAGE_MS) recent.push({ name: d, ageDays: Math.round(((now - created) / DAY) * 10) / 10 });
  }
  if (names.length > looked.length) notes.push(`only the first ${looked.length} of ${names.length} new dependencies were looked up for age`);
  return recent;
}

export async function analyzeNpm(reg, { name, version, prevVersion, added }) {
  const now = reg.nowMs;
  let pack;
  try { pack = await reg.npmPackument(name); } catch (e) { return { checked: false, reason: `npm registry lookup failed: ${e.message}` }; }
  const signals = [];
  const notes = [];
  if (pack === null) {
    return { checked: true, signals: [{ id: 'removed', detail: `${name} is no longer on the npm registry (HTTP 404). The whole package was unpublished or taken down.` }], notes, comparison: null };
  }
  const times = pack.time ?? {};
  const v = pack.versions?.[version];
  if (!v) {
    const when = times[version] ? ` It was published ${times[version]} and has since been removed.` : '';
    return { checked: true, signals: [{ id: 'removed', detail: `${name}@${version} is not on the npm registry.${when} Registries remove versions mainly after malware or a security takedown.` }], notes, comparison: null };
  }

  const published = ms(times[version]);
  const age = published === null ? null : now - published;
  const prevLock = prevVersion && pack.versions[prevVersion] ? prevVersion : null;
  const prev = prevLock ?? previousByTime(Object.keys(pack.versions), (x) => ms(times[x]), version, isPrerelease);
  const comparison = prev ? { version: prev, source: prevLock ? 'base lockfile' : 'previous registry release' } : null;
  const pv = prev ? pack.versions[prev] : null;

  const fresh = age !== null && age >= 0 && age < FRESH_MS;
  if (fresh) signals.push({ id: 'fresh', detail: `${name}@${version} was published ${hours(age)} ago (under 72 hours).` });

  let newScripts = [];
  let recentNewDeps = [];
  if (pv) {
    if (pv.dist?.attestations && !v.dist?.attestations) {
      signals.push({ id: 'provenance-dropped', detail: `${name}@${prev} (${comparison.source}) has npm provenance attestations, but ${name}@${version} does not.` });
    }
    const was = pv._npmUser?.name;
    const now_ = v._npmUser?.name;
    if (was && now_ && was !== now_) signals.push({ id: 'publisher-changed', detail: `Published by "${now_}" instead of "${was}" (the publisher of ${name}@${prev}).` });
    newScripts = INSTALL_SCRIPTS.filter((s) => v.scripts?.[s] && !pv.scripts?.[s]);
    if (newScripts.length) signals.push({ id: 'new-install-script', detail: `New install-time script(s): ${newScripts.map((s) => `${s}: ${String(v.scripts[s]).slice(0, 120)}`).join('; ')}.`, scripts: newScripts });
    const newDeps = Object.keys(v.dependencies ?? {}).filter((d) => !(d in (pv.dependencies ?? {})));
    if (newDeps.length) {
      recentNewDeps = await newDependencySignal(reg, newDeps, now, notes, (d) => reg.npmCreated(d));
      signals.push({ id: 'new-dependencies', detail: `New dependencies compared with ${name}@${prev}: ${newDeps.join(', ')}.${recentNewDeps.length ? ` Created under 30 days ago: ${recentNewDeps.map((d) => `${d.name} (${d.ageDays} days old)`).join(', ')}.` : ''}`, names: newDeps, recent: recentNewDeps });
    }
  } else {
    // A first release has nothing to compare with, but an install-time script in it is still new to everyone who installs it.
    newScripts = INSTALL_SCRIPTS.filter((s) => v.scripts?.[s]);
    if (newScripts.length) signals.push({ id: 'new-install-script', detail: `First release of ${name}, and it has install-time script(s): ${newScripts.map((s) => `${s}: ${String(v.scripts[s]).slice(0, 120)}`).join('; ')}.`, scripts: newScripts });
    notes.push('no earlier release to compare with, so provenance, publisher and dependency changes were not evaluated');
  }

  if (added) {
    const created = ms(times.created);
    const reasons = [];
    if (created !== null && now - created < NEW_PACKAGE_MS) reasons.push(`the package was created ${days(now - created)} ago`);
    try {
      const dl = await reg.npmDownloads(name);
      if (dl && Number.isFinite(dl.downloads) && dl.downloads < LOW_WEEKLY_DOWNLOADS) reasons.push(`it had ${dl.downloads} downloads in the last week`);
      if (dl === null) notes.push('npm download counts are not available for this package');
    } catch (e) { notes.push(`weekly downloads could not be read: ${e.message}`); }
    if (reasons.length) signals.push({ id: 'low-reputation', detail: `New to this project, and ${reasons.join(' and ')}.` });
  }
  return { checked: true, signals, notes, comparison, facts: { published: times[version] ?? null, newScripts, recentNewDeps: recentNewDeps.map((d) => d.name) } };
}

const requiresNames = (info) => [...new Set((info?.requires_dist ?? [])
  .filter((r) => !/;\s*.*\bextra\s*==/.test(r))
  .map((r) => /^([A-Za-z0-9][A-Za-z0-9._-]*)/.exec(r)?.[1])
  .filter(Boolean)
  .map((n) => n.toLowerCase().replace(/[-_.]+/g, '-')))];

export async function analyzePyPI(reg, { name, version, prevVersion, added }) {
  const now = reg.nowMs;
  let vj; let project;
  try {
    vj = await reg.pypiVersion(name, version);
    project = await reg.pypiProject(name);
  } catch (e) { return { checked: false, reason: `PyPI lookup failed: ${e.message}` }; }
  const notes = ['PyPI provenance and publisher are not exposed in the PyPI JSON API, so provenance-drop and publisher-change were not evaluated'];
  if (vj === null || project === null) {
    return { checked: true, signals: [{ id: 'removed', detail: `${name}==${version} is not on PyPI (HTTP 404). Removed releases are often malware takedowns.` }], notes, comparison: null };
  }
  const signals = [];
  const files = vj.urls ?? [];
  if (files.length && files.every((f) => f.yanked)) {
    signals.push({ id: 'yanked', detail: `${name}==${version} was yanked by its maintainers${files[0].yanked_reason ? `: ${files[0].yanked_reason}` : ''}.` });
  }
  const published = earliestUpload(files);
  const age = published === null ? null : now - published;
  const fresh = age !== null && age >= 0 && age < FRESH_MS;
  if (fresh) signals.push({ id: 'fresh', detail: `${name}==${version} was uploaded ${hours(age)} ago (under 72 hours).` });

  const releases = project.releases ?? {};
  const timeOf = (x) => earliestUpload(releases[x]);
  const prevLock = prevVersion && releases[prevVersion] ? prevVersion : null;
  const prev = prevLock ?? previousByTime(Object.keys(releases), timeOf, version, (x) => !pyReleaseLike(x));
  const comparison = prev ? { version: prev, source: prevLock ? 'base lockfile' : 'previous registry release' } : null;
  let recentNewDeps = [];
  if (prev) {
    let pj = null;
    try { pj = await reg.pypiVersion(name, prev); } catch (e) { notes.push(`comparison release metadata could not be read: ${e.message}`); }
    if (pj) {
      const had = new Set(requiresNames(pj.info));
      const newDeps = requiresNames(vj.info).filter((d) => !had.has(d));
      if (newDeps.length) {
        recentNewDeps = await newDependencySignal(reg, newDeps, now, notes, (d) => reg.pypiCreated(d));
        signals.push({ id: 'new-dependencies', detail: `New dependencies compared with ${name}==${prev}: ${newDeps.join(', ')}.${recentNewDeps.length ? ` Created under 30 days ago: ${recentNewDeps.map((d) => `${d.name} (${d.ageDays} days old)`).join(', ')}.` : ''}`, names: newDeps, recent: recentNewDeps });
      }
    }
  } else {
    notes.push('no earlier release to compare with, so dependency changes were not evaluated');
  }
  if (added) {
    const created = earliestUpload(Object.values(releases).flat());
    if (created !== null && now - created < NEW_PACKAGE_MS) signals.push({ id: 'low-reputation', detail: `New to this project, and the package was created ${days(now - created)} ago. PyPI offers no download counts, so popularity was not checked.` });
  }
  return { checked: true, signals, notes, comparison, facts: { published: published === null ? null : new Date(published).toISOString(), newScripts: [], recentNewDeps: recentNewDeps.map((d) => d.name) } };
}

export { SIGNAL_FIX_PIN };
