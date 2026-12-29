// deps-advisories: installed packages with known security holes. Behavior spec: docs/checks/deps-advisories.md.
// The only check of the default profile that uses the network; lookup.mjs holds every request it makes.
import { keyOf, NPM_NAME, normPyName, PYPI_NAME } from '../_lib/lockfiles.mjs';
import { safeVersion } from './advisories.mjs';
import { inventory } from './inventory.mjs';
import { lookup, LookupError } from './lookup.mjs';
import { mergeAdvisories, notLookedUpFinding, notRecordedFinding, packageFinding, sortPackages, unlockedFinding, unreadableFinding, unreadEcosystemFinding } from './report.mjs';

export const id = 'deps-advisories';
export const title = 'Installed packages with known security holes';
export const modes = ['scan', 'deep', 'release'];
export const requiredIn = [];
export const timeoutSec = 120;

const listed = new WeakMap(); // one reading of the lockfiles per run
const installed = (ctx) => listed.get(ctx) ?? listed.set(ctx, inventory(ctx)).get(ctx);

export function applies(ctx) {
  const found = installed(ctx);
  return found.locks.length || found.unreadable.length || found.unlocked.length || found.unread.length
    ? true
    : { applies: false, reason: 'no lockfile and no file that lists dependencies was found' };
}

// old npm packages may have capitals in their names
const NPM_LEGACY = /^(?:@[A-Za-z0-9~][A-Za-z0-9._~-]*\/)?[A-Za-z0-9~][A-Za-z0-9._~-]*$/;
const sendable = (p) => p.name.length <= 214 && safeVersion(p.version)
  && (p.ecosystem === 'PyPI' ? PYPI_NAME.test(p.name) : NPM_NAME.test(p.name) || NPM_LEGACY.test(p.name));

const offlineRun = (ctx) => ctx.offline === true || process.env.VSG_OFFLINE === '1';

// what to do next, by what went wrong
const ADVICE = {
  connect: 'Check that this computer can reach that address (connection, proxy, firewall), then run the same command again.',
  status: 'Your project is not the cause. Run the same command again later.',
  unreadable: 'Run the same command again later. If it keeps happening, something between this computer and the service may be changing the answer.',
  timeout: 'Run the same command again.',
  other: 'Run the same command again.',
};

/**
 * Why a package name stays on this computer, or null when there is positive reason to think it is public. `publicNames` are Python
 * names a lockfile records as coming from PyPI.
 */
function privateReason(p, name, privacy, publicNames) {
  if (p.skip) return p.skip;
  const eco = p.ecosystem;
  if (privacy.names[eco].has(name.toLowerCase())) return 'another file in the project says it is private, local or not from a public registry';
  if (eco === 'npm' && name.startsWith('@') && privacy.scopes.has(name.slice(0, name.indexOf('/')).toLowerCase())) return 'its scope is set to a private registry';
  if (p.assumed && privacy.unproven[eco] && !publicNames.has(name)) return 'the project has a private package index or a lockfile VSG cannot read, and nothing shows this package is public';
  return null;
}

export async function run(ctx) {
  if (offlineRun(ctx)) return { status: 'not_run', reason: 'dependency lookups are switched off (--offline)' };
  const { locks, unreadable, unlocked, unread, privacy } = installed(ctx);
  const nameOf = (p) => (p.ecosystem === 'PyPI' ? normPyName(p.name) : p.name);
  // one private mark anywhere keeps that name home everywhere
  const publicNames = new Set();
  for (const lock of locks) {
    for (const p of lock.packages) {
      if (p.skip && !p.patched && !p.unnamed && !/^bundled/.test(p.skip)) privacy.names[p.ecosystem].add(nameOf(p).toLowerCase());
      if (!p.skip && !p.assumed && p.ecosystem === 'PyPI') publicNames.add(nameOf(p));
    }
  }

  const wanted = new Map(); // key -> { pkg, seen: [] }
  const skipped = new Map();
  const mostlySkipped = [];
  const partial = new Set(); // lockfiles with a package that was not looked up
  for (const lock of locks) {
    let looked = 0;
    let held = 0;
    for (const p of lock.packages) {
      const name = nameOf(p);
      const why = privateReason(p, name, privacy, publicNames) ?? (sendable(p) ? null : 'its name or version has an unexpected form');
      if (why) {
        skipped.set(`${p.ecosystem}:${name}@${p.version}`, { name: p.name, version: p.version, ecosystem: p.ecosystem, unnamed: p.unnamed === true, why, file: lock.file });
        if (!p.own && !p.patched) { held++; partial.add(lock.file); }
        continue;
      }
      looked++;
      const key = keyOf(p);
      if (!wanted.has(key)) wanted.set(key, { pkg: { name, version: p.version, ecosystem: p.ecosystem }, seen: [], files: new Set() });
      wanted.get(key).seen.push({ file: lock.file, kind: lock.kind, direct: p.direct, devOnly: p.devOnly, path: p.path });
      wanted.get(key).files.add(lock.file);
    }
    if (held > looked) mostlySkipped.push(lock.file);
  }
  const entries = [...wanted.values()].sort((a, b) => sortPackages(a.pkg, b.pkg));

  let result;
  try {
    result = await lookup(ctx, entries.map((e) => e.pkg));
  } catch (e) {
    if (!(e instanceof LookupError)) throw e;
    return { status: 'not_run', reason: `installed packages were not checked because ${e.message}. This run is incomplete. ${ADVICE[e.kind]}` };
  }

  const findings = [];
  const subjects = [];
  const vulnerableFiles = new Set();
  const unmarked = new Set(); // lockfiles that hold a hole attackers use and cannot say whether it is only for development
  // one subject per package name: vulnerable beats could-not-verify beats safe
  const packages = new Map();
  const RANK = { safe: 0, unverified: 1, vulnerable: 2 };
  const note = (ecosystem, name, state, file) => {
    const id = `package:${ecosystem}/${name}`;
    if (!packages.has(id) || RANK[state] > RANK[packages.get(id).state]) packages.set(id, { id, file, state });
  };
  // a lockfile VSG does not read may hold another copy of any package of its ecosystem
  const hidden = new Set(unread.map((u) => u.ecosystem));
  entries.forEach((entry, i) => {
    const records = result.byPackage[i];
    const advisories = records.length ? mergeAdvisories(records) : [];
    const { ecosystem, name } = entry.pkg;
    if (!advisories.length) { note(ecosystem, name, hidden.has(ecosystem) ? 'unverified' : 'safe', entry.seen[0].file); return; } // nothing known, or withdrawn
    const { finding, unmarked: unsure } = packageFinding(entry.pkg, entry.seen, advisories, result.kev?.cves);
    if (unsure) for (const s of entry.seen) if (s.kind === 'requirements') unmarked.add(s.file);
    findings.push(finding);
    note(ecosystem, name, 'vulnerable', finding.location.file);
    for (const f of entry.files) vulnerableFiles.add(f);
  });

  for (const lock of locks) {
    const open = lock.unpinned.length > 0;
    if (open) findings.push(unlockedFinding(lock.file, `These lines have no exact version, so they were not checked: ${lock.unpinned.slice(0, 40).join(', ')}.`));
    for (const name of lock.unpinned) note('PyPI', normPyName(name), 'unverified', lock.file);
    if (lock.missing.length) {
      findings.push(notRecordedFinding(lock.file, lock.missing));
      for (const name of lock.missing) note('npm', name, 'unverified', lock.file);
    }
    const unsure = open || lock.missing.length || partial.has(lock.file);
    subjects.push({ id: `lockfile:${lock.file}`, file: lock.file, state: vulnerableFiles.has(lock.file) ? 'vulnerable' : unsure ? 'unverified' : 'safe' });
  }
  for (const u of unread) { findings.push(unreadEcosystemFinding(u)); subjects.push({ id: `lockfile:${u.file}`, file: u.file, state: 'unverified' }); }
  for (const u of unreadable) { findings.push(unreadableFinding(u)); subjects.push({ id: `lockfile:${u.file}`, file: u.file, state: 'unverified' }); }
  for (const file of unlocked) { findings.push(unlockedFinding(file)); subjects.push({ id: `lockfile:${file}`, file, state: 'unverified' }); }
  // a second copy of something that was looked up (a bundled or patched copy) is not an open question
  const notLookedUp = [...skipped].filter(([key]) => !wanted.has(key)).map(([, s]) => s)
    .sort((a, b) => a.name.localeCompare(b.name) || a.version.localeCompare(b.version));
  if (notLookedUp.length) findings.push(notLookedUpFinding(notLookedUp));
  for (const s of notLookedUp) if (!s.unnamed) note(s.ecosystem, s.ecosystem === 'PyPI' ? normPyName(s.name) : s.name, 'unverified', s.file);
  subjects.push(...[...packages.values()].sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0)));

  const unpinned = locks.filter((l) => l.unpinned.length).length;
  const gaps = [
    unpinned ? `${unpinned} requirements file(s) have lines without an exact version` : '',
    unreadable.length ? `${unreadable.length} lockfile(s) could not be read` : '',
    unlocked.length ? `${unlocked.length} file(s) with dependencies have no lockfile` : '',
    mostlySkipped.length ? `most packages in ${mostlySkipped.join(', ')} were not looked up (private, local or from another registry)` : '',
    locks.some((l) => l.missing.length) ? 'a lockfile does not record every package the project asks for' : '',
  ].filter(Boolean);
  const found = unread.length ? `found, not read: ${unread.map((u) => u.file).join(', ')}` : '';
  // not a gap in what was looked up: it says why a package there is counted as part of the app
  const marks = unmarked.size ? `${[...unmarked].sort().join(', ')} does not say which packages are only for development, so a hole attackers use there counts as in your app` : '';
  return {
    status: 'ran',
    degraded: gaps.length > 0, reason: gaps.length ? `degraded: ${[...gaps, found, marks].filter(Boolean).join(' and ')}` : [found, marks].filter(Boolean).join(' and '),
    findings,
    subjects,
    ...(result.kev ? { dataVersions: { kev: result.kev.version } } : {}),
    evidence: {
      'lookup.json': {
        lockfiles: locks.map((l) => l.file), packagesLookedUp: entries.length, notLookedUp,
        unreadable, withoutLockfile: unlocked, foundNotRead: unread.map((u) => u.file),
      },
    },
  };
}

export default { id, title, modes, requiredIn, timeoutSec, applies, run };
