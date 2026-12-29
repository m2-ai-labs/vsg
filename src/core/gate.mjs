// Gate: blocking policy and required checks as data tables, verdict semantics.
import { builderName } from '../live/active-summary.mjs';
import { SEVERITIES } from './findings.mjs';
import { isBusiness } from '../agent/rating.mjs';
import { reviewDecision, reviewFacts, wrongInAnyApp } from './review-policy.mjs';

const atLeast = (f, min) => SEVERITIES.indexOf(f.severity) <= SEVERITIES.indexOf(min);
const strong = (f) => f.confidence === 'high' || f.confidence === 'confirmed';

/** Reach values that mean the running app does not use the package. See checks/_lib/reach.mjs. */
export const NOT_IN_THE_APP = new Set(['dev-only', 'not-imported']);
/** True when the running app loads a dependency finding's package, or VSG cannot tell. */
export const appLoads = (f) => (f.reach ? !NOT_IN_THE_APP.has(f.reach) : f.devOnly !== true);
/** True when only test or build tooling brings it in, and the lockfile can tell ('unmarked' is one that cannot). */
export const onlyTooling = (f) => (f.reach ? f.reach === 'dev-only' : f.devOnly === true) && f.reachHow !== 'unmarked';

/** A known hole in a package that does not block: listed, with how the package gets into the project. */
export const updateLater = (f) => f.category === 'dependency-vuln' && !f.blocking && f.unverified !== true && f.status !== 'accepted' && !!f.location?.package;

/**
 * How strong the evidence is, strongest first: 0 a test VSG ran showed it; 1 a VSG check found the thing itself (a real key, an
 * open table); 1.5 a test showed it on a copy the assistant wrote; 2 the assistant cited code and no test showed it; 3 a pattern or a
 * package version only. It orders the list. What is a must-fix is decided by the policy below.
 */
export function evidenceStrength(f) {
  if (f.category === 'replay' || f.evidenceType === 'live-test' || f.review?.reproduction === 'reproduced' || f.provenTwin === true) return 0;
  if (f.evidenceType === 'assistant-review') return f.review?.reproduction === 'shown-on-copy' ? 1.5 : 2;
  if (f.category === 'dependency-vuln' || f.category === 'dependency-change' || f.check === 'code' || !strong(f)) return 3;
  return 1;
}
/** The order of every list of things to do: the rating, then the strength of the evidence, then known use by attackers. */
export const fixFirstOrder = (a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity) || evidenceStrength(a) - evidenceStrength(b)
  || Number(!!b.exploited?.kev) - Number(!!a.exploited?.kev);

/** A known hole in a package that VSG is sure about. */
export const isPackageHole = (f) => f.category === 'dependency-vuln' && !!f.location?.package && f.unverified !== true;
/** One entry for each package, however many holes it has: the worst one stands for the others, which are in `holes`. Everything else stays.
 * `keepOrder` leaves the list as it comes, for one that is sorted already. */
export function onePerPackage(list, { keepOrder = false } = {}) {
  const first = new Map();
  const out = [];
  for (const f of keepOrder ? list : [...list].sort(fixFirstOrder)) {
    if (!isPackageHole(f)) { out.push(f); continue; }
    const key = f.location.package;
    if (first.has(key)) first.get(key).holes.push(f); else { const one = { ...f, holes: [f] }; first.set(key, one); out.push(one); }
  }
  return out;
}

/**
 * Default blocking policy. One row per finding category; blocks(f) returns a reason or null.
 * Checks express policy inputs through severity and confidence: e.g. a vsg rule marked blocking emits confidence "confirmed";
 * a secret only in history that is validated inactive is emitted below High. What the assistant's review reports has a table of its own
 * (review-policy.mjs), because its rating, its confidence, its test, its second look and its rule are separate facts.
 */
export const BLOCKING_POLICY = [
  // Medium and below (low-signal generic matches, public-by-design info) are reported, never blocking.
  { category: 'secret', blocks: (f) => (atLeast(f, 'high') ? 'Secret in the working tree, build output or served JavaScript' : null) },
  { category: 'secret-history', blocks: (f) => (atLeast(f, 'high') ? 'Secret in git history (High)' : null) },
  { category: 'malicious-package', blocks: () => 'Known malicious package' },
  {
    category: 'dependency-vuln',
    // A known hole in a package blocks only when it is a real risk to the running app: the app loads the package (or VSG cannot
    // tell), and the hole is rated Critical or attackers are known to use it. A hole attackers use also blocks in a package the
    // app does not import, but not in one that only test or build tooling brings in. Everything else is listed under "Update when you
    // can". `reachConfirmed` is the hook for a review step that shows the app reaches a High hole: it then blocks.
    blocks: (f) => (f.reachConfirmed === true && atLeast(f, 'high') ? 'High dependency vulnerability that the app was confirmed to reach'
      : f.exploited.kev && !onlyTooling(f) ? 'Vulnerability listed in CISA KEV'
      : !appLoads(f) ? null
      : f.severity === 'critical' ? 'Critical dependency vulnerability' : null),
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
    blocks: (f) => { const row = reviewDecision(f); return row.then === 'block' ? row.because : null; },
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
  scan: { name: 'Quick', notChecked: ['expert review of how the app handles access, data and money (run vsg review)', 'live verification of the deployed site (run vsg release --url <your preview URL>)'] },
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

const fromReview = (f) => f.evidenceType === 'assistant-review' && f.unverified !== true;
/** A serious problem of the review that rests on a guess about the owner's business: only the owner can say whether it is one. */
export const needsDecision = (f) => fromReview(f) && f.status !== 'accepted' && reviewDecision(f).then === 'ask';
/** A smaller question for the owner: listed with the ones above, and it holds nothing back. */
export const smallQuestion = (f) => fromReview(f) && f.status !== 'accepted' && f.review.about === 'question' && !wrongInAnyApp(f.review) && !f.blocking && !needsDecision(f) && f.review.rule?.provenance !== 'owner_recorded';
/** A problem about money, or about something that does not work, with or without an attacker. */
export const aboutMoneyOrBroken = (f) => fromReview(f) && f.status !== 'accepted' && (f.review.about === 'money' || f.review.about === 'broken');
/**
 * A high or critical problem the review reported that no test VSG ran has shown, or that waits for the owner's decision. When it does
 * not block, it is still not ignored: the verdict is INCOMPLETE until it is proven, fixed, decided or accepted by the owner.
 */
export const unprovenSerious = (f) => {
  if (!fromReview(f) || (f.severity !== 'high' && f.severity !== 'critical')) return false;
  const { then } = reviewDecision(f);
  return then === 'ask' || ((then === 'hold' || then === 'block') && reviewFacts(f).test !== 'shown');
};
/** A serious problem nobody attacks: money lost by itself, something that does not work, how the app is run. Told beside the result, never held against it. */
export const seriousBusiness = (f) => fromReview(f) && f.status !== 'accepted' && (f.severity === 'high' || f.severity === 'critical') && isBusiness(f.review.rating) && !f.blocking;

/** It costs real money, as opposed to something that does not work. */
export const losesMoney = (f) => ['money_lost', 'owner_money'].includes(f.review.rating?.gets) || f.review.about === 'money';

/** Who is named for a finding that the owner's own answers close. */
export const BY_OWNER_RULE = 'you, in vsg.rules.json';
/** The findings an owner's recorded answer closed: the app is meant to work that way. */
export const closedByRule = (findings) => findings.filter((f) => f.status === 'accepted' && f.closedByRule);

/** Sets blocking and blockReason from the policy. Accepted findings never block. */
export function applyPolicy(findings, policy = BLOCKING_POLICY) {
  for (const f of findings) {
    // the owner said that the app is meant to do this: closed, and listed with that note wherever a result is shown
    if (f.closedByRule) { delete f.closedByRule; delete f.acceptedBy; f.status = 'open'; }
    if (fromReview(f) && f.status !== 'accepted' && reviewDecision(f).then === 'close') Object.assign(f, { status: 'accepted', acceptedBy: BY_OWNER_RULE, closedByRule: f.review.rule.id });
    const row = policy.find((p) => p.category === f.category);
    // A "could not verify" item is a prompt to look by hand. It never blocks, whatever its category or severity.
    // one that is open to everybody on purpose, as the reviewer and the second look both found, is listed with that note
    const reason = f.status === 'accepted' || f.unverified === true || f.lifted ? null : row?.blocks(f) ?? null;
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
  // a flaw found twice (twins.mjs) is counted once
  const once = findings.filter((f) => !f.sameAs);
  for (const f of once) {
    counts[f.severity]++;
    if (f.blocking) blocking++;
    if (f.status === 'accepted') accepted++;
    else if (f.unverified === true) unverified++;
  }
  const decide = once.filter((f) => !f.blocking && needsDecision(f)).length;
  const unproven = once.filter((f) => !f.blocking && f.status !== 'accepted' && unprovenSerious(f)).length - decide;
  const held = once.filter((f) => f.status === 'accepted' && f.acceptedMustFix && !f.closedByRule);
  const byRule = closedByRule(once).length;
  const acceptedMustFix = held.length ? { acceptedMustFix: { count: held.length, severities: Object.fromEntries(SEVERITIES.map((s) => [s, held.filter((f) => f.severity === s).length]).filter(([, n]) => n)), by: [...new Set(held.map((f) => f.acceptedBy))].sort() } } : {};
  // several holes of one package are one thing to do, and the first line of the result counts things to do
  const mustFix = onePerPackage(once.filter((f) => f.blocking)).length;
  const business = {};
  for (const f of once.filter(seriousBusiness)) { const kind = losesMoney(f) ? 'money' : 'broken'; business[kind] = (business[kind] ?? 0) + 1; }
  return { ...counts, total: once.length, blocking, ...(mustFix === blocking ? {} : { mustFix }), ...(Object.keys(business).length ? { business } : {}), accepted, unverified, ...(unproven ? { unproven } : {}), ...(decide ? { needsDecision: decide } : {}), ...(byRule ? { closedByRule: byRule } : {}), ...acceptedMustFix };
}

/** Checks that ran in full and still have something the owner should know, such as whose callers could not be told. It changes no verdict. */
const WITH_REMARKS = new Set(['route-auth', 'server-action-auth', 'deps-advisories', 'unsafe-html']);
export const remarks = (coverage) => coverage.filter((c) => c.status === 'ran' && !isDegraded(c) && WITH_REMARKS.has(c.id) && c.reason);
/** A check that ran but says it could not cover everything (unreadable or unparsable input, stale data, skipped folders). */
export const isDegraded = (c) => c.status === 'ran' && c.degraded === true;
/** Entries of the review that VSG could not use (agent/ingest.mjs): then the review has not said everything it wanted to say. */
export const hasRejected = (c) => c.status === 'ran' && c.rejected > 0;
/** The parts of the expert review: they count as one check, however many of them have a gap. */
export const isReviewEntry = (c) => c.id === 'agent-review' || c.id.startsWith('review:');
/** Required checks that keep the verdict from being PASS: they did not run, or ran with reduced coverage. */
export const coverageGaps = (coverage) => coverage.filter((c) => c.required && (c.status === 'not_run' || isDegraded(c) || hasRejected(c)));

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

/**
 * The result in words: `line` is the first output line, one short sentence with the verdict and the count that matters. `details` are
 * the short lines that go under it. With a mode, a PASS names its level.
 */
function resultWords(verdict, counts, coverage, mode, { advisoriesSkipped = false } = {}) {
  // until the assistant's review is in, this is not yet a verdict, and it must not read like one
  if (reviewPending(coverage)) {
    const others = coverageGaps(coverage).filter((c) => !isReviewEntry(c)).length;
    const so = [counts.blocking ? plural(counts.blocking, 'must-fix finding') : '', others ? `${plural(others, 'other required check')} not fully run` : ''].filter(Boolean).join(' and ');
    return { line: 'NOT FINISHED: the expert review is still waiting for your assistant', details: so ? [`So far: ${so}.`] : [] };
  }
  const { line, details } = wordsFor(verdict, counts, coverage, mode);
  // not every app has accounts, so this does not change the verdict, but a Launch result must not be read as covering it
  if (mode === 'release' && coverage.some((c) => c.id === 'live-isolation' && c.status === 'not_applicable' && c.code === 'no-test-accounts')) details.push('The cross-account test was not run.');
  // a PASS from an offline run must not read as covering published holes in packages
  if (verdict === 'PASS' && advisoriesSkipped) details.push('Known holes in your packages were not looked up (offline).');
  return { line, details };
}

export const headline = (...args) => resultWords(...args).line;
export const headlineDetails = (...args) => resultWords(...args).details;

/** The code of a review entry that waits for the assistant (agent/ingest.mjs and the agent-review check set it). */
export const AWAITING_REVIEW = 'awaiting-review';
/** True while a Deep or Launch run waits for the assistant's review. */
export const reviewPending = (coverage) => coverage.some((c) => c.id === 'agent-review' && c.status === 'not_run' && c.code === AWAITING_REVIEW);

export const restsOn = (n) => `${n} ${n === 1 ? 'answer is' : 'answers are'} your assistant's own opinion, which VSG did not check`;

/** Said wherever a result leans on an approval: VSG has only the name that was written down. */
export const NAME_NOTE = 'VSG records the name given and cannot confirm that a person wrote it';

const sentence = (text) => `${text[0].toUpperCase()}${text.slice(1)}.`;

/** Said right under the verdict: this is a security gate, and serious problems nobody attacks do not change its answer. Never left out. */
function businessLine(business) {
  const [money, broken] = [business?.money ?? 0, business?.broken ?? 0];
  const n = money + broken;
  if (!n) return [];
  const kinds = [money ? `${money} ${money === 1 ? 'loses' : 'lose'} money` : '', broken ? `${broken} ${broken === 1 ? 'does' : 'do'} not work` : ''].filter(Boolean).join(', ');
  return [`${plural(n, 'serious problem')} ${n === 1 ? 'needs' : 'need'} no attacker: ${kinds}. ${n === 1 ? 'It does' : 'They do'} not change the security verdict, but fix ${n === 1 ? 'it' : 'them'} before launch.`];
}

function wordsFor(verdict, counts, coverage, mode) {
  const gapped = coverageGaps(coverage);
  const others = gapped.filter((c) => !isReviewEntry(c));
  const missing = others.filter((c) => c.status === 'not_run').length;
  const reduced = others.length - missing;
  // one review with gaps in four of its areas is one unfinished check, not four
  const gaps = [others.length < gapped.length ? 'the expert review is not finished' : '', missing ? `${plural(missing, 'required check')} did not run` : '', reduced ? `${plural(reduced, 'required check')} ran with reduced coverage` : ''].filter(Boolean).join(' and ');
  const open = counts.unverifiedRetest ? `${plural(counts.unverifiedRetest, 'earlier must-fix finding')} could not be verified` : '';
  const n = counts.unproven ?? 0;
  const unproven = n ? `${n} serious ${n === 1 ? 'finding was' : 'findings were'} reported but not proven` : '';
  const prove = n ? `For ${n === 1 ? 'the unproven one' : 'each unproven one'}: prove it with a test, fix it, or have the owner accept it.` : '';
  if (verdict === 'BLOCKED' || verdict === 'INCOMPLETE') {
    const d = counts.needsDecision ?? 0;
    const decide = d ? `${plural(d, 'finding')} ${d === 1 ? 'needs' : 'need'} your decision` : '';
    const list = [verdict === 'BLOCKED' ? plural(counts.mustFix ?? counts.blocking, 'must-fix finding') : '', open, unproven, decide, gaps].filter(Boolean);
    const [main = 'a required check did not finish', ...rest] = list;
    return { line: `${verdict}: ${main}`, details: [...businessLine(counts.business), ...rest.map(sentence), ...(prove ? [prove] : [])] };
  }
  const details = businessLine(counts.business);
  const held = counts.acceptedMustFix;
  const r = counts.retest;
  if (r) details.push(`Since the earlier run: ${[`${r.fixed} fixed`, r.accepted.count ? `${r.accepted.count} accepted by ${r.accepted.by.join(', ')}` : '', r.checkedByHand.count ? `${r.checkedByHand.count} checked by hand by ${r.checkedByHand.by.join(', ')}` : ''].filter(Boolean).join(', ')}.`);
  if (held) {
    const worst = SEVERITIES.find((s) => held.severities[s]);
    details.push(`The highest rated of them is ${worst} (${Object.entries(held.severities).map(([s, count]) => `${count} ${s}`).join(', ')}). Accepted by ${held.by.join(', ')} (${NAME_NOTE}).`);
  } else if (r && (r.accepted.count || r.checkedByHand.count)) details.push(`${NAME_NOTE}.`);
  const resting = held ? `resting on ${plural(held.count, 'accepted must-fix finding')}` : '';
  if (!mode) return { line: `PASS: ${resting || 'no must-fix findings are open and every required check ran'}`, details };
  // Say how much was actually looked at: a pass of two checks is not the same as a pass of nine.
  const own = coverage.filter((c) => !c.id.startsWith('review:') && !c.id.startsWith('project'));
  const ran = own.filter((c) => c.status === 'ran').length;
  const skipped = own.filter((c) => c.status === 'not_applicable').length;
  const what = `passed the ${ran ? plural(ran, `${levelOf(mode).name} check`) : `${levelOf(mode).name} checks`} that ran`;
  if (resting) details.push(sentence(what));
  if (skipped) details.push(`${plural(skipped, 'check')} did not apply to this project.`);
  const taken = counts.accepted - (counts.closedByRule ?? 0);
  if (counts.closedByRule) details.push(`${plural(counts.closedByRule, 'finding')} closed because you said the app is meant to work that way.`);
  if (taken && !held) details.push(`${plural(taken, 'accepted finding')} not counted.`);
  if (counts.unverified) details.push(`${plural(counts.unverified, 'thing')} could not be verified.`);
  return { line: `PASS: ${resting || what}`, details };
}

/** What would let VSG verify a "could not verify" item. */
export const unlockOf = (f) => f.unlock || f.fix || f.verify || 'check it by hand.';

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
    ...(list(config?.generatedFiles).length ? { generatedFiles: list(config.generatedFiles) } : {}),
    ...(extraChecks ? { extraChecks } : {}),
  };
}

/** Plain lines about settings and acceptances in effect. Empty when nothing changes the result. */
export function settingsLines(settings, findings) {
  const out = [];
  const byRule = closedByRule(findings);
  if (byRule.length) out.push(`${plural(byRule.length, 'finding')} ${byRule.length === 1 ? 'is' : 'are'} closed because you said the app is meant to work that way (vsg.rules.json): ${byRule.slice(0, 5).map((f) => `${f.severity}: ${f.title}`).join('; ')}${byRule.length > 5 ? `; and ${byRule.length - 5} more` : ''}.`);
  const accepted = findings.filter((f) => f.status === 'accepted' && !f.closedByRule);
  if (accepted.length) out.push(`${plural(accepted.length, 'finding')} ${accepted.length === 1 ? 'is' : 'are'} switched off by vsg.accept.json and not counted: ${accepted.slice(0, 5).map((f) => `${f.severity}: ${f.title}`).join('; ')}${accepted.length > 5 ? `; and ${accepted.length - 5} more` : ''}.`);
  if (settings?.removedChecks?.length) out.push(`vsg.config.json says ${plural(settings.removedChecks.length, 'required check')} may be skipped: ${settings.removedChecks.map((r) => builderName(r.id)).join(', ')}. This result does not depend on ${settings.removedChecks.length === 1 ? 'it' : 'them'}.`);
  if (settings?.authHelpers?.length) out.push(`vsg.config.json tells VSG to trust these functions as sign-in checks: ${settings.authHelpers.join(', ')}.`);
  if (settings?.publicTables?.length) out.push(`vsg.config.json marks these tables as public on purpose: ${settings.publicTables.join(', ')}.`);
  const made = settings?.generatedFiles ?? [];
  if (made.length) out.push(`vsg.config.json says these files are generated by a tool: ${made.slice(0, 5).join(', ')}${made.length > 5 ? `, and ${made.length - 5} more` : ''}. That is your own statement. VSG did not check it, and did not read the code in those that are too large to read (it still searched them for keys).`);
  if (settings?.extraChecks) out.push(`VSG_EXTRA_CHECKS_DIR is set, so checks were also loaded from ${settings.extraChecks.folder}: ${settings.extraChecks.checks.join(', ') || 'none found there'}. VSG does not vouch for them. Unset the variable if you did not set it.`);
  return out;
}

/** What the verdict means for the builder, always naming the level, so a Quick pass is not read as a full review. */
export function builderLabel(verdict, mode, counts) {
  const level = levelOf(mode).name;
  if (verdict === 'INCOMPLETE' && counts?.unverifiedRetest) return `Review required (${level} level). An earlier must-fix finding could not be verified, so this is not a pass`;
  if (verdict === 'BLOCKED') return `Needs attention (${level} level)`;
  if (verdict === 'INCOMPLETE' && counts?.unproven) return `Review required (${level} level). A serious finding was reported but not proven, so this is not a pass`;
  if (verdict === 'INCOMPLETE' && counts?.needsDecision) return `Review required (${level} level). A serious finding needs your decision, so this is not a pass`;
  if (verdict === 'INCOMPLETE') return `Review required (${level} level). A required check did not finish, so this is not a pass`;
  return `Passed the ${level} checks that ran`;
}
