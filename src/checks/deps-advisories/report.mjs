// Turns lookup results into findings in plain words. Advisory text goes only into the description and evidence, never into the
// title, fix or verify text, so it cannot reach the terminal headline or the brief a builder pastes into a coding assistant.
import { compareVersions, fixFor, safeVersion } from './advisories.mjs';

const SEV = ['critical', 'high', 'medium', 'low'];
const dirOf = (f) => (f.includes('/') ? f.slice(0, f.lastIndexOf('/')) : '');
const unique = (list) => [...new Set(list)];
const COMMAND_NAME = /^(?:@[A-Za-z0-9~][A-Za-z0-9._~-]*\/)?[A-Za-z0-9~][A-Za-z0-9._~-]*$/;

/** Advisories that describe the same hole (shared ids or aliases) become one. MAL- ids win as the shown name. */
export function mergeAdvisories(records) {
  const groups = [];
  for (const r of [...records].filter((x) => !x.withdrawn).sort((a, b) => a.id.localeCompare(b.id))) {
    const names = new Set([r.id, ...r.aliases]);
    const hits = groups.filter((g) => [...names].some((n) => g.names.has(n)));
    const group = hits[0] ?? { names: new Set(), records: [] };
    if (!hits.length) groups.push(group);
    for (const other of hits.slice(1)) { for (const n of other.names) group.names.add(n); group.records.push(...other.records); groups.splice(groups.indexOf(other), 1); }
    for (const n of names) group.names.add(n);
    group.records.push(r);
  }
  return groups.map((g) => {
    const names = [...g.names].sort();
    const malicious = names.some((n) => n.startsWith('MAL-'));
    const id = names.find((n) => n.startsWith('MAL-')) ?? g.records.map((r) => r.id).find((n) => n.startsWith('GHSA-')) ?? g.records[0].id;
    return {
      id, names, malicious, records: g.records,
      severity: malicious ? 'critical' : SEV.find((s) => g.records.some((r) => r.severity === s)) ?? 'medium',
      summary: g.records.map((r) => r.summary).find(Boolean) ?? '',
      cwe: unique(g.records.flatMap((r) => r.cwe)).sort(),
    };
  }).sort((a, b) => SEV.indexOf(a.severity) - SEV.indexOf(b.severity) || a.id.localeCompare(b.id));
}

/** The command and words that move one package to the fixed version, for the package manager of this lockfile. */
function upgradeText(pkg, version, seen) {
  const { name } = pkg;
  const { kind, file, direct, path } = seen;
  const where = dirOf(file) ? ` in the ${dirOf(file)} folder` : '';
  if (kind === 'requirements') return `In ${file}, change the line for ${name} to ${name}==${version} and reinstall with pip install -r ${/^[A-Za-z0-9._/-]+$/.test(file) ? file : 'your requirements file'}.`;
  const command = {
    'npm-lock': [`npm install ${name}@${version}`, `npm update ${name}`, 'an "overrides" entry in package.json'],
    'pnpm-lock': [`pnpm add ${name}@${version}`, `pnpm update ${name}`, 'a "pnpm.overrides" entry in package.json'],
    'yarn-lock': [`yarn add ${name}@${version}`, `yarn up -R ${name} (Yarn 1: yarn upgrade ${name})`, 'a "resolutions" entry in package.json'],
    'bun-lock': [`bun add ${name}@${version}`, `bun update ${name}`, 'an "overrides" entry in package.json'],
    'uv-lock': [`uv add "${name}>=${version}"`, `uv lock --upgrade-package ${name}`, 'a constraint under tool.uv in pyproject.toml'],
    'poetry-lock': [`poetry add "${name}@>=${version}"`, `poetry update ${name}`, 'a direct requirement in pyproject.toml'],
  }[kind];
  if (direct) return `Upgrade ${name} to ${version} or later: run ${command[0]}${where}.`;
  const through = path.length > 1 && path.every((n) => COMMAND_NAME.test(n))
    ? `${name} is not one you installed yourself. ${path[0]} brings it in (${path.join(' > ')}).` : `${name} is brought in by another package.`;
  return `${through} Run ${command[1]}${where}. If it is still older than ${version} afterwards, upgrade ${path.length > 1 && COMMAND_NAME.test(path[0]) ? path[0] : 'the package that brings it in'} or add ${command[2]} that sets ${name} to ${version}.`;
}

/**
 * One finding for a package version. `seen` lists where it is installed: [{ file, kind, direct, devOnly, path }].
 * Returns { finding, blocking } where blocking mirrors the gate policy (used for the subject state).
 */
export function packageFinding(pkg, seen, advisories, kevCves) {
  seen = [...seen].sort((a, b) => Number(a.devOnly) - Number(b.devOnly) || Number(b.direct) - Number(a.direct) || a.file.localeCompare(b.file));
  const lead = seen[0];
  const files = unique(seen.map((s) => s.file)).sort();
  const direct = seen.some((s) => s.direct);
  const devOnly = seen.every((s) => s.devOnly);
  const malicious = advisories.some((a) => a.malicious);
  const kev = !!kevCves && advisories.some((a) => a.names.some((n) => kevCves.has(n)));
  const severity = SEV.find((s) => advisories.some((a) => a.severity === s)) ?? 'medium';
  const { version, unfixed } = fixFor(advisories.flatMap((a) => a.records), pkg);
  const usable = version && safeVersion(version) && COMMAND_NAME.test(pkg.name) ? version : '';
  const fixableSevere = usable && advisories.some((a) => ['critical', 'high'].includes(a.severity) && fixFor(a.records, pkg).version);
  const label = `${pkg.name}@${pkg.version}`;
  const count = advisories.length;

  const unfixedIds = unique(unfixed.map((r) => r.id)).sort();
  const upgrade = usable ? upgradeText(pkg, usable, lead) : '';
  const noFix = `No fixed version is published for ${unfixedIds.join(', ') || 'this problem'}. Remove or replace ${pkg.name}, or ask your coding assistant for an alternative.`;
  let fix;
  if (malicious) fix = `Remove ${pkg.name} now: delete it from ${lead.direct ? 'your dependencies' : `the package that brings it in (${lead.path.filter((n) => COMMAND_NAME.test(n)).join(' > ') || 'see the lockfile'})`}, delete the installed packages folder and reinstall. Treat every computer and build server that installed it as compromised: change the passwords and keys stored on them.`;
  else if (usable) fix = severity === 'high' && !fixableSevere && !kev ? '' : `${upgrade}${unfixedIds.length ? ` Some problems have no fixed version yet: ${unfixedIds.join(', ')}.` : ''}`;
  // the gate reads a non-empty fix on a High finding as "a fixed version exists", so High without one carries no fix text
  else fix = severity === 'high' && !kev ? '' : noFix;

  const notes = [
    kev ? 'Attackers are known to be using this right now (it is on the CISA exploited list).' : '',
    devOnly ? 'Only your development tools use it; it is not part of the running app.' : '',
    !direct && lead.path.length > 1 ? `Brought in by ${lead.path[0]} (${lead.path.join(' > ')}).` : '',
    !fix && !usable ? noFix : '',
    !fix && usable ? upgrade : '',
  ].filter(Boolean);
  const lines = advisories.slice(0, 20).map((a) => `- ${a.id} [${a.severity}]${a.names.length > 1 ? ` (also ${a.names.filter((n) => n !== a.id).slice(0, 4).join(', ')})` : ''}${a.summary ? ` ${a.summary}` : ''}`);
  if (count > 20) lines.push(`- and ${count - 20} more`);

  // The subject is the package without its version, so that a retest can see the same package again at another version. The key keeps
  // the version. No fixedWhenGone: a package that left the lockfile may have moved to a mirror or a fork.
  const subject = `package:${pkg.ecosystem}/${pkg.name}`;
  const blocking = malicious || kev || (!devOnly && (severity === 'critical' || (severity === 'high' && !!fix)));
  return {
    blocking,
    finding: {
      category: malicious ? 'malicious-package' : 'dependency-vuln', severity, confidence: malicious ? 'confirmed' : 'high', tool: 'vsg',
      goneNote: 'The package is no longer in the lockfile. If it moved to a mirror or a fork, the hole may still be there.',
      ruleId: 'dep-known-vulnerability', key: `dep-known-vulnerability:${subject}@${pkg.version}`, subject,
      location: { file: lead.file, package: pkg.name, version: pkg.version, ecosystem: pkg.ecosystem },
      title: malicious ? `${label} is a known malicious package`
        : `${label} has ${count === 1 ? 'a known security hole' : `${count} known security holes`}${kev ? ' that attackers are using' : ''}`,
      description: `${label} is installed (${files.join(', ')}). ${notes.join(' ')}`.trim(),
      impact: malicious ? 'This package was published to attack whoever installs it. It may already have stolen keys or passwords.'
        : 'Anyone can look up how this hole works, so it may be used against your app or your computer.',
      fix,
      verify: 'Reinstall so the lockfile updates, then run VSG again with --compare pointing at this run.',
      evidence: `${label} (${pkg.ecosystem}) in ${files.join(', ')}\n${lines.join('\n')}`,
      cwe: unique(advisories.flatMap((a) => a.cwe)),
      refs: advisories.slice(0, 12).flatMap((a) => [a.id, `https://osv.dev/vulnerability/${a.id}`]),
      // read by the gate policy
      exploited: { kev, epss: null }, kev, fixAvailable: !!usable, fixedVersion: usable, direct, devOnly,
    },
  };
}

export const sortPackages = (a, b) => a.ecosystem.localeCompare(b.ecosystem) || a.name.localeCompare(b.name) || compareVersions(a.version, b.version, a.ecosystem) || a.version.localeCompare(b.version);

const unverified = (subject, location, rest) => ({
  category: 'dependency-vuln', severity: 'medium', confidence: 'low', unverified: true, tool: 'vsg', ruleId: 'dep-unverified',
  key: `dep-unverified:${subject}`, subject, location, ...rest,
});
const IMPACT = 'If one of these packages has a known security hole, this run cannot tell you.';

export const unreadableFinding = ({ file, why }) => unverified(`lockfile:${file}`, { file }, {
  title: `Could not verify: VSG could not read ${file}`,
  description: `The versions in this file were not checked because ${why}.`,
  impact: IMPACT,
  fix: `Recreate ${file} with your package manager (delete the merge conflict markers first if there are any), then run VSG again.`,
});

export const unlockedFinding = (file, why) => unverified(`lockfile:${file}`, { file }, {
  title: `Could not verify: ${file} has no record of the installed versions`,
  description: why ?? 'This file lists dependencies but there is no lockfile for it, so VSG cannot tell which versions are installed.',
  impact: IMPACT,
  fix: why ? `Pin every line to an exact version with ==, or use a lockfile (uv or Poetry).` : `Run your package manager's install command for ${file} and commit the lockfile it creates, then run VSG again.`,
});

export const unreadEcosystemFinding = ({ file, ecosystem }) => unverified(`lockfile:${file}`, { file }, {
  title: `Could not verify: ${file} was found, not read`,
  description: `VSG does not read this kind of lockfile (${ecosystem}), so the versions in it were not checked for known security holes.`,
  impact: IMPACT,
  fix: 'Check these packages with the audit tool of their package manager.',
});

export const notRecordedFinding = (file, names) => unverified(`lockfile:${file}#not-recorded`, { file }, {
  title: `Could not verify: ${file} does not record every package the project asks for`,
  description: `package.json asks for these, and the lockfile has no entry for them, so their installed versions are unknown: ${names.slice(0, 40).join(', ')}${names.length > 40 ? `, and ${names.length - 40} more` : ''}.`,
  impact: IMPACT,
  fix: 'Run your package manager\'s install command so the lockfile is brought up to date, commit it, then run VSG again.',
});

export const notLookedUpFinding = (skipped) => unverified('deps:not-looked-up', {}, {
  title: `Could not verify: ${skipped.length} package${skipped.length === 1 ? ' was' : 's were'} not looked up (private, local or not from a public registry)`,
  description: `Names of private packages are never sent anywhere, so these were not checked: ${skipped.slice(0, 100).map((s) => `${s.name}${s.version ? `@${s.version}` : ''} (${s.why})`).join(', ')}${skipped.length > 100 ? `, and ${skipped.length - 100} more` : ''}.`,
  impact: IMPACT,
  fix: 'Check these packages by hand, or with the tools of the place they come from.',
});
