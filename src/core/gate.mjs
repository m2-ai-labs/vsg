// Gate: blocking policy and required checks as data tables, verdict semantics.
import { builderName } from '../live/active-summary.mjs';
import { SEVERITIES } from './findings.mjs';

const atLeast = (f, min) => SEVERITIES.indexOf(f.severity) <= SEVERITIES.indexOf(min);
const strong = (f) => f.confidence === 'high' || f.confidence === 'confirmed';

/**
 * Default blocking policy. One row per finding category; blocks(f) returns a reason or null.
 * Checks express policy inputs through severity and confidence: e.g. a vsg rule marked blocking emits confidence "confirmed";
 * a secret only in history that is validated inactive is emitted below High; a reproduced agent finding is "confirmed".
 */
export const BLOCKING_POLICY = [
  // Medium and below (low-signal generic matches, public-by-design info) are reported, never blocking.
  { category: 'secret', blocks: (f) => (atLeast(f, 'high') ? 'Secret in the working tree, build output or served JavaScript' : null) },
  { category: 'secret-history', blocks: (f) => (atLeast(f, 'high') ? 'Secret in git history (High)' : null) },
  { category: 'malicious-package', blocks: () => 'Known malicious package' },
  {
    category: 'dependency-vuln',
    // A package used only while developing never reaches your users, so it blocks only when attackers are known to use the hole.
    blocks: (f) => (f.exploited.kev ? 'Vulnerability listed in CISA KEV'
      : f.devOnly === true ? null
      : f.severity === 'critical' ? 'Critical dependency vulnerability'
        : f.severity === 'high' && f.fix ? 'High dependency vulnerability with a fixed version' : null),
  },
  { category: 'dependency-change', blocks: (f) => (atLeast(f, 'high') ? 'Suspicious dependency change' : null) },
  { category: 'code', blocks: (f) => (atLeast(f, 'high') && strong(f) ? 'Blocking code rule (error level, high confidence)' : null) },
  { category: 'supabase', blocks: (f) => (atLeast(f, 'high') ? 'Supabase exposure' : null) },
  { category: 'workflow', blocks: (f) => (atLeast(f, 'high') && strong(f) ? 'CI workflow risk (High severity, high confidence)' : null) },
  { category: 'agent-surface', blocks: (f) => (atLeast(f, 'high') ? 'Critical or High agent-surface finding' : null) },
  // Critical: any AV engine, a YARA rule scored 70 or more, or two YARA rules on one file. Medium: a lone low-score YARA heuristic.
  { category: 'malware', blocks: (f) => (atLeast(f, 'high') ? 'Malware detection' : null) },
  { category: 'replay', blocks: () => 'Cross-account replay succeeded' },
  { category: 'live', blocks: (f) => (atLeast(f, 'high') ? 'High-impact live-site exposure' : null) },
  { category: 'iac', blocks: (f) => (atLeast(f, 'high') ? 'High container or infrastructure misconfiguration' : null) },
  { category: 'release', blocks: (f) => (atLeast(f, 'high') ? 'Release build, typecheck or test failure' : null) },
  {
    category: 'agent-finding',
    blocks: (f) => (f.severity === 'critical' && f.confidence !== 'confirmed' ? (f.review?.reproduction === 'not-reproduced' ? 'Critical agent finding whose test did not show it: needs confirmation' : 'Unreproduced Critical agent finding: needs confirmation')
      : atLeast(f, 'high') && f.confidence === 'confirmed' ? 'Reproduced High or Critical agent finding' : null),
  },
  // posture, license, config and other categories never block by default
];

/**
 * Required checks per mode. `when` is a detection or config condition ('always' if omitted); '@mode' includes another mode's set.
 * Check ids are the contract between this table and src/checks/<id>/.
 *
 * Rows without `extended` are the default profile: every one of them runs with Node alone and never executes project code.
 * Rows marked `extended: true` need a tool that `vsg setup` downloads. They are selected and required only with --extended.
 */
export const REQUIRED_CHECKS = {
  scan: [
    { id: 'agent-surface' }, { id: 'env-exposure' }, { id: 'secret-keys' }, { id: 'wrangler-secrets' },
    { id: 'supabase-static', when: 'supabase' }, { id: 'stripe-webhook', when: 'stripe' }, { id: 'stripe-client-price', when: 'stripe' },
    { id: 'server-action-auth', when: 'nextjs' }, { id: 'route-auth', when: 'nextjs' },
    { id: 'service-role-browser', when: 'supabase' }, { id: 'public-cache-private', when: 'nextjs' },
    // These decide for themselves whether the project has anything for them to judge.
    { id: 'ai-key-browser' }, { id: 'cors-credentials' }, { id: 'turnstile-server' },
    { id: 'unsafe-html' }, { id: 'ai-output-html' }, { id: 'nosql-where' }, { id: 'xml-entities' },
    // The only default check that uses the network. With --offline it is skipped and said so, and the run can still pass.
    { id: 'deps-advisories', onlineOnly: true },
    { id: 'deps-vuln', extended: true }, { id: 'secrets-tree', extended: true }, { id: 'code', extended: true },
    { id: 'workflows', when: 'workflows', extended: true }, { id: 'dep-change', when: 'lockfiles', extended: true },
  ],
  deep: [
    '@scan', { id: 'agent-review' },
    { id: 'secrets-history', extended: true }, { id: 'malware', extended: true }, { id: 'licenses', extended: true },
  ],
  url: [{ id: 'live-basic' }, { id: 'live-js-secrets', extended: true }],
  release: ['@deep', '@url', { id: 'project-scripts', extended: true }, { id: 'sbom', extended: true }],
};

/** What a builder calls each mode, and what that level leaves unchecked. */
export const LEVELS = {
  scan: { name: 'Quick', notChecked: ['expert review of how the app handles access, data and money (run vsg deep)', 'live verification of the deployed site (run vsg release --url <your preview URL>)'] },
  deep: { name: 'Deep', notChecked: ['live verification of the deployed site (run vsg release --url <your preview URL>)'] },
  release: { name: 'Launch', notChecked: [] },
  url: { name: 'Live site', notChecked: ['the source code (run vsg scan in the project folder)'] },
};
export const levelOf = (mode) => LEVELS[mode] ?? { name: String(mode), notChecked: [] };

const CONDITIONS = {
  always: () => true,
  workflows: (d) => (d.workflows?.length ?? 0) > 0,
  lockfiles: (d) => (d.lockfiles?.length ?? 0) > 0,
  supabase: (d) => !!d.supabase,
  stripe: (d) => !!d.stripe,
  nextjs: (d) => !!d.nextjs,
  accounts: (_d, x) => !!x.hasAccounts,
};

function expand(mode, detection, extra, seen = new Set()) {
  if (seen.has(mode)) return [];
  seen.add(mode);
  const ids = [];
  for (const row of REQUIRED_CHECKS[mode] ?? []) {
    if (typeof row === 'string') ids.push(...expand(row.slice(1), detection, extra, seen));
    else if ((extra.extended || !row.extended) && !(row.onlineOnly && extra.offline) && CONDITIONS[row.when ?? 'always'](detection, extra)) ids.push(row.id);
  }
  return ids;
}

/**
 * Returns { required: [id], removed: [{ id, reason }] } after applying vsg.config.json requiredChecks.remove.
 * `extended` adds the tool-backed rows (--extended).
 */
export function requiredFor(mode, detection, { config, hasAccounts = false, extended = false, offline = false } = {}) {
  const ids = [...new Set(expand(mode, detection, { hasAccounts, extended, offline }))];
  // A Deep or Launch run without the expert review is not one, so that row cannot be switched off.
  const removeList = (config?.requiredChecks?.remove ?? []).filter((r) => !(r.check === 'agent-review' && (mode === 'deep' || mode === 'release')));
  const removed = removeList.filter((r) => ids.includes(r.check)).map((r) => ({ id: r.check, reason: r.reason }));
  const gone = new Set(removed.map((r) => r.id));
  return { required: ids.filter((id) => !gone.has(id)), removed };
}

/**
 * A high or critical problem the review reported that no test VSG ran has confirmed. When it does not block, it is still not
 * ignored: the verdict is INCOMPLETE until it is proven, fixed or accepted by the owner.
 */
export const unprovenSerious = (f) => f.evidenceType === 'assistant-review' && (f.severity === 'high' || f.severity === 'critical') && f.confidence !== 'confirmed' && f.unverified !== true;

/** Sets blocking and blockReason from the policy. Accepted findings never block. */
export function applyPolicy(findings, policy = BLOCKING_POLICY) {
  for (const f of findings) {
    const row = policy.find((p) => p.category === f.category);
    // A "could not verify" item is a prompt to look by hand. It never blocks, whatever its category or severity.
    const reason = f.status === 'accepted' || f.unverified === true ? null : row?.blocks(f) ?? null;
    if (f.status === 'accepted') f.acceptedMustFix = f.unverified !== true && (!!row?.blocks(f) || unprovenSerious(f));
    f.blocking = !!reason;
    f.blockReason = reason ?? '';
  }
  return findings;
}

export function countsOf(findings) {
  const counts = Object.fromEntries(SEVERITIES.map((s) => [s, 0]));
  let blocking = 0;
  let accepted = 0;
  let unverified = 0;
  for (const f of findings) {
    counts[f.severity]++;
    if (f.blocking) blocking++;
    if (f.status === 'accepted') accepted++;
    else if (f.unverified === true) unverified++;
  }
  const unproven = findings.filter((f) => !f.blocking && f.status !== 'accepted' && unprovenSerious(f)).length;
  const held = findings.filter((f) => f.status === 'accepted' && f.acceptedMustFix);
  const acceptedMustFix = held.length ? { acceptedMustFix: { count: held.length, severities: Object.fromEntries(SEVERITIES.map((s) => [s, held.filter((f) => f.severity === s).length]).filter(([, n]) => n)), by: [...new Set(held.map((f) => f.acceptedBy))].sort() } } : {};
  return { ...counts, total: findings.length, blocking, accepted, unverified, ...(unproven ? { unproven } : {}), ...acceptedMustFix };
}

/** A check that ran but says it could not cover everything (unreadable or unparsable input, stale data, skipped folders). */
export const isDegraded = (c) => c.status === 'ran' && (c.degraded === true || /^degraded:/.test(c.reason ?? ''));
/** Required checks that keep the verdict from being PASS: they did not run, or ran with reduced coverage. */
export const coverageGaps = (coverage) => coverage.filter((c) => c.required && (c.status === 'not_run' || isDegraded(c)));

/**
 * BLOCKED if any finding blocks; otherwise INCOMPLETE if a required check did not run or ran with reduced coverage; otherwise PASS.
 * A required check that is not_applicable is satisfied. PASS is never returned with a gap in a required check.
 */
export function verdictFor(findings, coverage) {
  if (findings.some((f) => f.blocking)) return 'BLOCKED';
  if (coverageGaps(coverage).length || findings.some((f) => f.status !== 'accepted' && unprovenSerious(f))) return 'INCOMPLETE';
  return 'PASS';
}

export const EXIT_CODES = { PASS: 0, BLOCKED: 1, INCOMPLETE: 2 };

const plural = (n, w) => `${n} ${w}${n === 1 ? '' : 's'}`;

/** First output line: the machine verdict, then the result in words. With a mode, a PASS names its level. */
export function headline(verdict, counts, coverage, mode, { advisoriesSkipped = false } = {}) {
  // how much of this result is the assistant's word: said in the same line as the verdict, so it cannot be missed
  const rests = counts.judged === undefined ? '' : `; ${restsOn(counts.judged)}`;
  // not every app has accounts, so this does not change the verdict, but a Launch result must not be read as covering it
  const noAccounts = mode === 'release' && coverage.some((c) => c.id === 'live-isolation' && c.status === 'not_applicable' && /no test accounts were provided/.test(c.reason ?? ''));
  // a PASS from an offline run must not read as covering published holes in packages
  const noLookup = verdict === 'PASS' && advisoriesSkipped;
  return `${headlineOf(verdict, counts, coverage, mode)}${rests}${noAccounts ? '; the cross-account test was not run' : ''}${noLookup ? '; known holes in your packages were not looked up (offline)' : ''}`;
}

export const restsOn = (n) => `${n} ${n === 1 ? 'answer rests' : 'answers rest'} on your assistant's judgment, which VSG did not check`;

/** Said wherever a result leans on an approval: VSG has only the name that was written down. */
export const NAME_NOTE = 'VSG records the name given and cannot confirm that a person wrote it';

function headlineOf(verdict, counts, coverage, mode) {
  const missing = coverage.filter((c) => c.required && c.status === 'not_run').length;
  const reduced = coverage.filter((c) => c.required && isDegraded(c)).length;
  const gaps = [missing ? `${plural(missing, 'required check')} did not run` : '', reduced ? `${plural(reduced, 'required check')} ran with reduced coverage` : ''].filter(Boolean).join(' and ');
  const open = counts.unverifiedRetest ? `${plural(counts.unverifiedRetest, 'earlier must-fix finding')} could not be verified` : '';
  const n = counts.unproven ?? 0;
  const unproven = n ? `${n} serious ${n === 1 ? 'finding was' : 'findings were'} reported but not proven; prove ${n === 1 ? 'it' : 'each'} with a test, fix it, or have the owner accept it` : '';
  if (verdict === 'BLOCKED') return `BLOCKED: ${plural(counts.blocking, 'must-fix finding')}${gaps ? ` and ${gaps}` : ''}${open ? `; ${open}` : ''}${unproven ? `; ${unproven}` : ''}`;
  if (verdict === 'INCOMPLETE') return `INCOMPLETE: ${[[open, gaps].filter(Boolean).join(' and '), unproven].filter(Boolean).join('; ')}`;
  const held = counts.acceptedMustFix;
  const r = counts.retest;
  const since = r ? `since the earlier run ${[`${r.fixed} fixed`, r.accepted.count ? `${r.accepted.count} accepted by ${r.accepted.by.join(', ')}` : '', r.checkedByHand.count ? `${r.checkedByHand.count} checked by hand by ${r.checkedByHand.by.join(', ')}` : ''].filter(Boolean).join(', ')}; ` : '';
  const worst = held ? SEVERITIES.find((s) => held.severities[s]) : '';
  const resting = held ? `resting on ${plural(held.count, 'accepted must-fix finding')}, the highest rated ${worst} (${Object.entries(held.severities).map(([s, count]) => `${count} ${s}`).join(', ')}), accepted by ${held.by.join(', ')} (${NAME_NOTE}); ` : '';
  const named = !held && r && (r.accepted.count || r.checkedByHand.count) ? `${NAME_NOTE}; ` : '';
  if (!mode) return `PASS: ${since}${named}${resting}no must-fix findings are open and every required check ran`;
  // Say how much was actually looked at: a pass of two checks is not the same as a pass of nine.
  const own = coverage.filter((c) => !c.id.startsWith('review:') && !c.id.startsWith('project'));
  const ran = own.filter((c) => c.status === 'ran').length;
  const skipped = own.filter((c) => c.status === 'not_applicable').length;
  const extras = [counts.accepted ? `${plural(counts.accepted, 'accepted finding')} not counted` : ''].filter(Boolean);
  const what = ran ? plural(ran, `${levelOf(mode).name} check`) : `${levelOf(mode).name} checks`;
  return `PASS: ${since}${named}${resting}passed the ${what} that ran${skipped ? ` (${skipped} did not apply to this project)` : ''}${extras.length ? `, with ${extras.join(' and ')}` : ''}${counts.unverified ? `; ${plural(counts.unverified, 'thing')} could not be verified` : ''}`;
}

/** What would let VSG verify a "could not verify" item. */
export const unlockOf = (f) => (/found no migrations|no SQL for some of your tables/.test(f.title ?? '')
  ? 'put the SQL that creates your tables in supabase/migrations/ (or supabase/schema.sql) inside this project, or save the live schema there with "supabase db pull", then run VSG again. VSG reads it only from the project folder.'
  : f.fix || f.verify || 'check it by hand.');

/** One plain line for each "could not verify" item, shown right under a PASS headline. */
export const unverifiedLines = (findings) => findings.filter((f) => f.unverified === true && f.status !== 'accepted')
  .map((f) => `Not verified: ${String(f.title).replace(/^Could not verify:\s*/i, '')}${f.location?.file ? ` (${f.location.file})` : ''}. To verify: ${unlockOf(f)}`.replace(/\.\. /g, '. ').replace(/\.( \([^)]*\))?\. /, '.$1 '));

/** Project settings that change what VSG reports. Shown with every result so that a quiet setting never hides a problem. */
export function settingsInUse(config, removed = [], extraChecks = null) {
  const list = (v) => (Array.isArray(v) ? v.filter((x) => typeof x === 'string') : []);
  return {
    removedChecks: removed.map((r) => ({ id: r.id, reason: r.reason ?? '' })),
    authHelpers: list(config?.authHelpers),
    publicTables: list(config?.publicTables),
    ...(extraChecks ? { extraChecks } : {}),
  };
}

/** Plain lines about settings and acceptances in effect. Empty when nothing changes the result. */
export function settingsLines(settings, findings) {
  const out = [];
  const accepted = findings.filter((f) => f.status === 'accepted');
  if (accepted.length) out.push(`${plural(accepted.length, 'finding')} ${accepted.length === 1 ? 'is' : 'are'} switched off by vsg.accept.json and not counted: ${accepted.slice(0, 5).map((f) => `${f.severity}: ${f.title}`).join('; ')}${accepted.length > 5 ? `; and ${accepted.length - 5} more` : ''}.`);
  if (settings?.removedChecks?.length) out.push(`vsg.config.json says ${plural(settings.removedChecks.length, 'required check')} may be skipped: ${settings.removedChecks.map((r) => builderName(r.id)).join(', ')}. This result does not depend on ${settings.removedChecks.length === 1 ? 'it' : 'them'}.`);
  if (settings?.authHelpers?.length) out.push(`vsg.config.json tells VSG to trust these functions as sign-in checks: ${settings.authHelpers.join(', ')}.`);
  if (settings?.publicTables?.length) out.push(`vsg.config.json marks these tables as public on purpose: ${settings.publicTables.join(', ')}.`);
  if (settings?.extraChecks) out.push(`VSG_EXTRA_CHECKS_DIR is set, so checks were also loaded from ${settings.extraChecks.folder}: ${settings.extraChecks.checks.join(', ') || 'none found there'}. VSG does not vouch for them. Unset the variable if you did not set it.`);
  return out;
}

/** What the verdict means for the builder, always naming the level, so a Quick pass is not read as a full review. */
export function builderLabel(verdict, mode, counts) {
  const level = levelOf(mode).name;
  if (verdict === 'INCOMPLETE' && counts?.unverifiedRetest) return `Review required (${level} level). An earlier must-fix finding could not be verified, so this is not a pass`;
  if (verdict === 'BLOCKED') return `Needs attention (${level} level)`;
  if (verdict === 'INCOMPLETE' && counts?.unproven) return `Review required (${level} level). A serious finding was reported but not proven, so this is not a pass`;
  if (verdict === 'INCOMPLETE') return `Review required (${level} level). A required check did not finish, so this is not a pass`;
  return `Passed the ${level} checks that ran`;
}
