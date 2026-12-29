// Shared run path for scan and deep (and later url and release): load checks and registry, run the pipeline, print the result.
import fs from 'node:fs';
import path from 'node:path';
import { discoverChecks } from '../core/checks.mjs';
import { briefPath, findingsPath } from '../agent/ingest.mjs';
import { agreedLine, ASIDE_HEADING, CONFIRMED, JUDGED_HEADING, NOT_REVIEWED, readingLine, refusalWords, spentLine, testState } from '../agent/judged.mjs';
import { ruleLine } from '../agent/rules.mjs';
import { REFUTED_HEADING } from '../agent/review-sections.mjs';
import { activeLines, builderName } from '../live/active-summary.mjs';
import { limitLines, limitsOf } from '../core/limits.mjs';
import { aboutMoneyOrBroken, builderLabel, closedByRule, coverageGaps, EXIT_CODES, headline, headlineDetails, isDegraded, isReviewEntry, levelOf, needsDecision, onePerPackage, restsOn, reviewPending, seriousBusiness, settingsLines, smallQuestion, unlockOf, unverifiedLines } from '../core/gate.mjs';
import { comesIn, criticalForDevelopment } from '../checks/_lib/reach.mjs';
import { DECLARED_REASON, declaredPublic } from '../core/compare.mjs';
import { bareTitle, decisionLine, fixFirst, idLabel, labelOf, notCheckedLines, OFFLINE_LINE, proofCommand, relatedFindings, shortReason, shownFirst, skippedAdvisories, unconfirmedReview, UNREAD_ACTION, UNREAD_WHY, unreadFiles, updateWhenYouCan } from '../core/report.mjs';
import { copiesSummary } from '../core/nested.mjs';
import { provenByTest, shownOnce } from '../core/twins.mjs';
import { cleanLine, scrubText, scrubUrl } from '../core/findings.mjs';
import { defaultChecksDir } from '../core/paths.mjs';
import { runPipeline } from '../core/pipeline.mjs';
import { loadRegistry } from '../core/registry.mjs';

export const RUN_OPTIONS = [
  { flag: '--out', type: 'string', arg: 'dir', help: 'Output directory: a new or empty folder, or one VSG made before (default: <path>/.vsg)' },
  { flag: '--base', type: 'string', arg: 'ref', help: 'Git base ref for acceptance and policy change review (default: vsg.config.json baseRef, then the merge-base with the remote default branch)' },
  { flag: '--compare', type: 'string', arg: 'earlier-run', help: 'Output folder or findings.json of an earlier run; each finding is marked fixed, still present, new or cannot verify' },
  { flag: '--extended', type: 'bool', help: 'Also run the tool-backed checks (run vsg setup first). VSG_EXTENDED=1 does the same' },
  { flag: '--offline', type: 'bool', help: 'Make no network request; anything that needs the network is listed as not checked' },
];

/**
 * extra (used by url and release): { repo, out (default), flags (merged into pipeline flags), info: { target, authorization } }.
 */
export async function runMode(mode, { flags, positionals }, io, extra = {}) {
  const repo = extra.repo ?? path.resolve(io.cwd, positionals[0] ?? '.');
  const dirs = [defaultChecksDir, ...(io.env.VSG_EXTRA_CHECKS_DIR ? [io.env.VSG_EXTRA_CHECKS_DIR] : [])];
  const checks = io.checks ?? await discoverChecks(dirs);
  const registry = loadRegistry(io.registryDir);
  const result = await runPipeline({
    mode, repo, out: flags.out ? path.resolve(io.cwd, flags.out) : extra.out, checks, registry,
    flags: { base: flags.base, ...(io.env.VSG_EXTRA_CHECKS_DIR ? { extraChecksDir: path.resolve(io.cwd, io.env.VSG_EXTRA_CHECKS_DIR) } : {}), ...(flags.extended ? { extended: true } : {}), offline: !!flags.offline, noValidate: !!flags['no-validate'], compare: flags.compare ? path.resolve(io.cwd, flags.compare) : undefined,
      ...(extra.flags ?? {}), ...(extra.info ? { target: extra.info.target, authorization: extra.info.authorization } : {}) },
    now: io.now, progress: (line) => io.stderr(line),
  });
  const review = reviewCommand(positionals, flags, ...(flags.compare ? ['--compare', quoted(flags.compare)] : []), ...(flags.offline ? ['--offline'] : []), ...(flags.extended ? ['--extended'] : []));
  return printResult(mode, result, flags, io, { review, ...extra });
}

const quoted = (p) => (/[\s"]/.test(p) ? `"${p}"` : p);
/** `vsg review` with the same folder and output folder as the command the builder gave. */
export const reviewCommand = (positionals, flags, ...options) => ['vsg review', ...(positionals[0] ? [quoted(positionals[0])] : []), ...(flags.out ? ['--out', quoted(flags.out)] : []), ...options].join(' ');

const whereOf = (f) => (f.location.file ? `${f.location.file}${f.location.line ? `:${f.location.line}` : ''}` : f.location.url ?? '');
const tag = (f) => (f.review?.id ? ` [${idLabel(f)}]` : '');
const listed = (f) => ({ ...(f.alsoFoundBy ? { alsoFoundBy: f.alsoFoundBy.map((x) => x.id) } : {}), id: f.id, ...(f.review?.id ? { assistantId: f.review.id } : {}), severity: f.severity, title: cleanLine(f.title), where: cleanLine(whereOf(f)) });
const wrap = (text, indent, width = 80) => {
  const lines = [];
  let line = '';
  for (const word of String(text).replace(/\s+/g, ' ').trim().split(' ')) {
    if (line && indent.length + line.length + 1 + word.length > width) { lines.push(indent + line); line = word; } else line = line ? `${line} ${word}` : word;
  }
  if (line) lines.push(indent + line);
  return lines;
};

/** A wrapped paragraph of at most `most` lines, cut between words; the report has the rest. */
const brief = (text, indent, most) => {
  const more = ' ... (more in the report)';
  const lines = wrap(text, indent, 110);
  if (lines.length <= most) return lines;
  const last = lines[most - 1].slice(0, 110 - more.length);
  return [...lines.slice(0, most - 1), `${last.slice(0, last.lastIndexOf(' ') > indent.length ? last.lastIndexOf(' ') : last.length)}${more}`];
};
const clip = (text, max = 220) => (text.length > max ? `${text.slice(0, text.lastIndexOf(' ', max) > 0 ? text.lastIndexOf(' ', max) : max)} ... (more in the report)` : text);

/**
 * The single next action for the builder: a result should always say what to do now. `how`: { review, the `vsg review` command to
 * lead with; byReview, set when `vsg review` itself prints the result; pending, the words for a review that is done by hand }.
 */
export function nextAction(result, mode, retest = null, how = {}) {
  const findings = shownOnce(result.findings);
  // nothing comes before the review: the result is not finished without it
  if (reviewPending(result.coverage)) {
    if (how.pending) return how.pending;
    const { detail } = result.coverage.find((c) => c.id === 'agent-review');
    const byHand = `ask your assistant to follow ${briefPath(result.outputs.dir)} and write ${findingsPath(result.outputs.dir)}, then run vsg report.${detail ? ` ${cleanLine(detail).replace(/\.?$/, '.')}` : ''}`;
    // vsg review is a Deep check: a release check still takes the review by hand
    return mode === 'deep' ? `Run ${how.review ?? 'vsg review'}, and your own coding assistant does the review for you. By hand instead: ${byHand}` : `${byHand[0].toUpperCase()}${byHand.slice(1)}`;
  }
  const first = fixFirst(findings).find((f) => f.blocking);
  // vsg report takes no --compare: after a review the way to retest is a new Deep check.
  const earlier = result.outputs?.dir;
  const again = !result.afterReview ? `the same command again with --compare ${earlier}`
    : `vsg review again with --compare ${quoted(earlier ?? '.vsg')} (by hand: vsg deep with the same --compare, then your assistant, then vsg report)`;
  if (first) {
    const brief = `Open report-details.md, copy the repair brief for "${cleanLine(first.title)}" into your coding assistant`;
    // vsg review: the command that checks again goes on a line of its own, so that a path with spaces pastes as it is
    if (how.byReview) return `${brief}, then check again with this command:\n  ${how.review ?? 'vsg review'} --compare "${earlier}"`;
    // a fix on the live site is retested with the command of this run, printed on a line of its own so that it can be copied
    if (retest && !result.afterReview && (mode === 'url' || String(first.check).startsWith('live'))) return `${brief}, then run this command:\n  ${retest(result.outputs.dir)}`;
    return `${brief}, then run ${again}`;
  }
  const gap = coverageGaps(result.coverage)[0];
  const isReview = gap && isReviewEntry(gap);
  if (isReview && result.reviewProblems) return `Have your coding assistant fix the problems VSG found in ${result.reviewProblems.file}, then run vsg report.`;
  if (isReview) return `The expert review is not complete. Have your coding assistant fix this, then run vsg report: ${gap.reason}`;
  if (gap?.id === 'live-isolation') return 'The cross-account test is not complete. Deal with the reason shown above, or check an address by hand and record it (docs/live.md, "What to do about INCOMPLETE"), then run again.';
  if (gap?.unread?.length) return 'Deal with the files VSG could not read, as "Files VSG could not read" says, then run again.';
  if (gap) return `Resolve why ${gap.id.startsWith('live') ? builderName(gap.id) : `"${gap.id}"`} did not finish (${String(gap.reason || 'see the report').replace(/^degraded:\s*/, '').replace(/\.$/, '')}), then run again.`;
  const undecided = findings.filter((f) => !f.blocking && needsDecision(f));
  if (undecided.length) return `Decide about "${cleanLine(undecided[0].title)}": ${undecided[0].review.rule?.outdated ? 'you changed the rule it rests on, so run vsg review again' : 'run vsg rules and say whether the rule is right'}.`;
  const unproven = unconfirmedReview(findings);
  if (unproven.length) return `Read "${cleanLine(unproven[0].title)}" in the report. Your assistant reported it but did not prove it: fix it, ask your assistant to prove it with a test, or have the owner accept it in vsg.accept.json.`;
  if (result.counts.unverified) return 'Look at the "could not verify" items in the report by hand.';
  return mode === 'scan' ? 'Run vsg review for the expert review of access, data and payment logic.' : mode === 'deep' ? 'Run vsg release --url <your preview URL> for live verification.' : 'Nothing further at this level.';
}

const DECISIONS_SHOWN = 3;
/** A finding that rests on a rule nobody confirmed says so. */
const assumed = (f) => f.review?.uncertain?.includes('rule-assumed');

/** Prints a run's result (text or --json) and returns the exit code. Shared by scan, deep, release, url and report. */
/** The active-test summary of the run just written, for the terminal and --json. */
function activeOf(outputs) {
  try { return JSON.parse(fs.readFileSync(outputs.findings, 'utf8')).activeTests ?? null; } catch { return null; }
}

const limitsFor = (result, mode) => result.limits ?? limitsOf({ ...result, mode });

export function printResult(mode, result, flags, io, extra = {}) {
  const said = [result.verdict, result.counts, result.coverage, mode, { advisoriesSkipped: skippedAdvisories(mode, result.offline, result.coverage) }];
  const line = headline(...said);
  const details = headlineDetails(...said);
  const label = builderLabel(result.verdict, mode, result.counts);
  const notChecked = notCheckedLines({ mode, leftOut: result.leftOut, offline: result.offline, coverage: result.coverage });
  const exitCode = EXIT_CODES[result.verdict];
  const cmp = result.comparison ?? null;
  const active = activeOf(result.outputs);
  // a flaw that both the review and a VSG check found is shown once, everywhere
  const findings = shownOnce(result.findings);
  const how = { review: extra.review, byReview: extra.byReview, pending: extra.pending };
  if (flags.json) {
    io.stdout(JSON.stringify({
      verdict: result.verdict, headline: line, details, result: label, mode, exitCode, counts: result.counts,
      declaredPublicTables: findings.filter(declaredPublic).map((f) => ({ id: f.id, title: cleanLine(f.title) })),
      ...(result.judged?.reading ? { reading: { ...result.judged.reading, note: readingLine(result.judged.reading) } } : {}),
      ...(result.counts.judged === undefined || (result.judged?.reading && !result.counts.judged) ? {} : { restsOnAssistant: { answers: result.counts.judged, note: restsOn(result.counts.judged) } }),
      notRun: result.coverage.filter((c) => c.status === 'not_run').map((c) => ({ id: c.id, required: c.required, reason: c.reason })),
      reducedCoverage: result.coverage.filter(isDegraded).map((c) => ({ id: c.id, required: c.required, reason: c.reason })),
      notChecked,
      needsDecision: findings.filter((f) => !f.blocking && needsDecision(f)).map((f) => ({ ...listed(f), rule: f.review.rule })),
      smallerQuestions: findings.filter(smallQuestion).map((f) => ({ ...listed(f), question: cleanLine(decisionLine(f)) })),
      moneyAndBroken: findings.filter(aboutMoneyOrBroken).map((f) => ({ ...listed(f), about: f.review.about })),
      closedByRule: closedByRule(findings).map((f) => ({ ...listed(f), rule: f.review.rule })),
      limits: limitsFor(result, mode),
      unconfirmed: unconfirmedReview(findings).map((f) => ({ id: f.id, severity: f.severity, title: f.title })),
      accepted: findings.filter((f) => f.status === 'accepted').map((f) => ({ id: f.id, severity: f.severity, title: f.title })),
      mustFix: findings.filter((f) => f.blocking).map(listed),
      couldNotVerify: findings.filter((f) => f.unverified && f.status !== 'accepted').map((f) => ({ ...listed(f), toVerify: cleanLine(unlockOf(f)) })),
      notLookedAt: result.detection?.notLookedAt ?? [],
      leftoverCopies: result.detection?.leftoverCopies ?? [],
      fixFirst: fixFirst(findings).slice(0, shownFirst(fixFirst(findings))).map((f) => ({ ...listed(f), label: labelOf(f), blocking: f.blocking })),
      updateWhenYouCan: updateWhenYouCan(findings).map((f) => ({ ...listed(f), package: f.location.package, comesIn: cleanLine(comesIn(f)) })),
      unreadFiles: unreadFiles(result.detection, result.coverage),
      judged: result.judged ?? null,
      observations: result.observations ?? null,
      limitedCoverage: result.detection?.limitedCoverage ?? null,
      settings: result.settings ?? null,
      notApplicable: result.coverage.filter((c) => c.status === 'not_applicable').map((c) => ({ id: c.id, reason: c.reason })),
      ...(cmp ? { comparison: { comparable: cmp.comparable, counts: cmp.counts, notes: cmp.notes } } : {}),
      ...(active ? { activeTests: active } : {}),
      reviewProblems: result.reviewProblems ?? null,
      next: nextAction(result, mode, extra.retest, how),
      outputs: result.outputs,
      ...(extra.info ? { target: scrubUrl(extra.info.target), authorizedBy: scrubText(extra.info.authorization) } : {}),
    }));
    return exitCode;
  }
  const refused = result.reviewProblems;
  if (refused) {
    // what VSG could use still counts, and the rest keeps the result from being a pass
    io.stdout(`The review file was not accepted: ${refused.total} ${refused.total === 1 ? 'problem' : 'problems'} in ${refused.file}.`);
    refused.causes.slice(0, 10).forEach((cause, n) => { for (const l of wrap(`${n + 1}. ${cleanLine(cause)}`, '  ')) io.stdout(l); });
    if (refused.causes.length > 10) io.stdout(`  And ${refused.causes.length - 10} more kinds of problem.`);
    io.stdout('');
  }
  io.stdout(line);
  for (const l of details) for (const w of wrap(l, '')) io.stdout(w);
  // right under the result: everything not verified on a pass, and on any verdict the tables declared public
  for (const l of unverifiedLines(result.verdict === 'PASS' ? findings : findings.filter(declaredPublic))) for (const w of wrap(cleanLine(l), '  ')) io.stdout(w);
  if (result.verdict === 'PASS') {
    const open = findings.filter((f) => !f.blocking && f.status !== 'accepted');
    const proven = open.filter((f) => f.review?.reproduction === 'reproduced').length;
    // once a review is in, the assistant's findings and VSG's own are counted apart
    const mine = open.filter((f) => f.evidenceType === 'assistant-review').length;
    const reviewed = mine > 0 || result.coverage.some((c) => c.id === 'agent-review' && c.status === 'ran');
    const confirmed = `${proven} ${CONFIRMED.replace(/^O/, 'o')}`;
    const tally = reviewed ? `: ${mine} from the review (${confirmed}), ${open.length - mine} from VSG's own checks` : ` (${confirmed})`;
    if (open.length) io.stdout(`${open.length} ${open.length === 1 ? 'finding does' : 'findings do'} not block${tally}. Read ${open.length === 1 ? 'it' : 'them'} in the report: ${result.outputs.report}`);
  }
  if (skippedAdvisories(mode, result.offline, result.coverage)) io.stdout(OFFLINE_LINE);
  io.stdout(`Level: ${levelOf(mode).name}`);
  if (extra.info) io.stdout(`Target: ${scrubUrl(extra.info.target)} (authorized by ${scrubText(extra.info.authorization)})`);
  // problems in the builder's own code and known holes in packages are counted apart
  const tally = (list) => ({
    blocking: list.filter((f) => f.blocking).length, unverified: list.filter((f) => f.unverified === true && f.status !== 'accepted').length, total: list.length,
    ratings: ['critical', 'high', 'medium', 'low', 'info'].map((s) => [s, list.filter((f) => f.severity === s).length]).filter(([, n]) => n).map(([s, n]) => `${n} ${s}`).join(', '),
  });
  const holes = findings.filter((f) => f.category === 'dependency-vuln');
  const code = tally(findings.filter((f) => f.category !== 'dependency-vuln'));
  const tested = findings.filter(provenByTest).length;
  const total = result.counts.mustFix ?? result.counts.blocking; // the number in the first line of the result, a package counted once
  let apart = '';
  if (holes.length) {
    const p = tally(holes);
    const dev = holes.filter((f) => f.devOnly === true || f.reach === 'dev-only').length;
    apart = ` Packages with known holes, counted apart: ${p.total}${p.ratings ? ` (${p.ratings})` : ''}, ${onePerPackage(holes.filter((f) => f.blocking)).length} of the ${total} to fix${dev ? `, ${dev} only used for development` : ''}.`;
  }
  io.stdout(`Findings: ${total} to fix, ${code.unverified} could not be verified, ${code.total - code.blocking - code.unverified} other.${code.ratings ? ` Ratings: ${code.ratings}.` : ''}${result.judged ? ` ${CONFIRMED}: ${tested}.` : ''}${apart}`);
  if (result.judged) {
    const unchecked = result.judged.noDatabaseRules?.length ?? 0;
    const opinion = `${result.judged.protected} protected, ${result.judged.notApplicable} not applicable${result.judged.disputed ? `, ${result.judged.disputed} disputed (reported, and refuted by the second look)` : ''}${result.judged.hasFindings ? `, ${result.judged.hasFindings} whole-app ${result.judged.hasFindings === 1 ? 'question' : 'questions'} with findings elsewhere` : ''}`;
    const left = unchecked ? ` ${unchecked} ${unchecked === 1 ? 'table or bucket' : 'tables or buckets'} could not be checked from the code (listed in report-details.md).` : '';
    const read = readingLine(result.judged.reading);
    const lines = [...(read ? [read] : []), ...(!read || result.judged.items.length ? [`${JUDGED_HEADING}: ${opinion}. That is your assistant's opinion about those parts of your app; no test stands behind it.`] : [])];
    for (const l of wrap(`${lines.join(' ')}${left}`, '', 110)) io.stdout(l);
  }
  const spent = spentLine(result.judged?.method);
  if (spent) for (const l of wrap(spent, '', 110)) io.stdout(l);
  if (result.observations?.total) io.stdout(`Suggestions from your assistant, not findings: ${result.observations.items.length} (listed in report-details.md)${result.observations.more ? `, and ${result.observations.more} smaller left out` : ''}.`);
  if (cmp) {
    io.stdout(`Since the earlier run: ${cmp.counts.fixed} fixed, ${cmp.counts.still_present} still present, ${cmp.counts.new} new, ${cmp.counts.cannot_verify} cannot be verified${cmp.counts.accepted ? `, ${cmp.counts.accepted} accepted or checked by hand` : ''}.`);
    for (const n of cmp.notes) for (const l of wrap(`Note: ${cleanLine(n)}`, '  ')) io.stdout(l);
    const order = ['fixed', 'accepted', 'still_present', 'new', 'cannot_verify'];
    for (const item of cmp.items.filter((x) => x.state !== 'still_present' || x.reason === DECLARED_REASON).sort((x, y) => order.indexOf(x.state) - order.indexOf(y.state)).slice(0, 20)) {
      const f = item.current ?? item.previous;
      io.stdout(`  ${{ fixed: 'Fixed', accepted: 'Accepted', still_present: 'Still present', new: 'New', cannot_verify: 'Cannot verify' }[item.state]}: ${cleanLine(f.title)}${f.location && whereOf(f) ? ` (${cleanLine(whereOf(f))})` : ''}`);
      if (item.state !== 'fixed' && item.state !== 'new') for (const l of wrap(cleanLine(item.reason), '    ')) io.stdout(l);
    }
  }
  // one list, worst first, as in the report: what blocks, what nobody has shown yet, what waits for the owner, and what costs money or does
  // not work. The number in the first line of the result is the number of entries here marked "Must fix".
  const { parentOf } = relatedFindings(findings);
  const first = fixFirst(findings);
  const mustFix = first.filter((f) => f.blocking).length;
  const shown = shownFirst(first);
  const place = (f) => (whereOf(f) ? ` (${cleanLine(whereOf(f))})` : '');
  if (first.length) io.stdout('What to do first:');
  let nth = 0;
  first.slice(0, shown).forEach((f, n) => {
    const label = f.blocking ? `Must fix ${++nth} of ${mustFix}` : seriousBusiness(f) ? 'Nobody attacks, does not hold the release' : labelOf(f);
    io.stdout(`  ${label}: ${f.severity}: ${f.holes?.length > 1 ? `Update ${cleanLine(f.location.package)}: ${f.holes.length} known holes` : `${cleanLine(f.title)}${place(f)}${tag(f)}`}`);
    if (labelOf(f) === 'Decide') for (const l of wrap(cleanLine(decisionLine(f)), '    ', 110)) io.stdout(l);
    if (f.evidenceType === 'assistant-review') io.stdout(`    ${testState(f.review)}.${agreedLine(f.review) ? ` ${agreedLine(f.review)}.` : ''}`);
    if (f.blocking && assumed(f)) for (const l of wrap(cleanLine(ruleLine(f.review.rule)), '    ', 110)) io.stdout(l);
    for (const x of f.alsoFoundBy ?? []) for (const l of wrap(`${x.assistantId ? 'Your assistant' : `VSG's own ${x.check} check`} found it too${x.where ? ` (${cleanLine(x.where)})` : ''}. Shown once.${f.provenTwin ? ` ${CONFIRMED}.` : ''}${x.notShown ? ' Its test did not show the problem, so check it by hand.' : ''}`, '    ', 110)) io.stdout(l);
    const parent = parentOf.get(f.id);
    if (parent) for (const l of wrap(`Relates to VSG's finding: ${cleanLine(parent.title)} (${parent.id})`, '    ')) io.stdout(l);
    // said once, for the top item: the report has it for each
    if (n === 0 && f.impact) for (const l of brief(`Why it matters: ${f.impact}`, '    ', 1)) io.stdout(l);
    if (f.fix) for (const l of brief(`${f.blocking ? 'How to fix' : 'What to change'}: ${f.fix}`, '    ', n === 0 ? 2 : 1)) io.stdout(l);
    if (f.notReviewed) io.stdout(`    ${NOT_REVIEWED}.`);
  });
  if (first.length > shown) io.stdout(`  And ${first.length - shown} more in the report${mustFix > nth ? `, ${mustFix - nth} of them must-fix` : ''}.`);
  if (first.some((f) => f.review?.reproduction === 'reproduced' && f.review.test)) io.stdout(`See a flaw for yourself, in the project folder: ${proofCommand(result.outputs)}`);
  const smaller = findings.filter(smallQuestion);
  if (smaller.length) {
    io.stdout(`Smaller questions for you (${smaller.length}). They hold nothing back, and the report has them all:`);
    for (const f of smaller.slice(0, DECISIONS_SHOWN)) io.stdout(`  ${f.severity}: ${cleanLine(f.title)}${place(f)}`);
  }
  const serious = findings.filter((x) => !x.blocking && !x.unverified && x.status === 'open' && x.category !== 'dependency-vuln' && (x.severity === 'high' || x.severity === 'critical') && !first.some((f) => f.id === x.id));
  if (serious.length) io.stdout('Does not block, but worth reading:');
  for (const f of serious.slice(0, 3)) io.stdout(`  ${f.severity}: ${cleanLine(f.title)}${place(f)}${tag(f)}`);
  if (serious.length > 3) io.stdout(`  And ${serious.length - 3} more in the report.`);
  const aside = (result.judged?.refuted?.length ?? 0) + (result.judged?.withdrawn?.length ?? 0);
  if (aside) {
    const headings = [result.judged.withdrawn?.length ? '"The second look"' : '', result.judged.refuted?.length ? `"${REFUTED_HEADING}"` : ''].filter(Boolean).join(' and ');
    for (const l of wrap(`Second look: your assistant set ${aside} ${aside === 1 ? 'item' : 'items'} aside as not a problem. The report says why, under ${headings}.`, '', 110)) io.stdout(l);
  }
  const lifted = result.judged?.lifted ?? [];
  if (lifted.length) for (const l of wrap(`${ASIDE_HEADING} (${lifted.length}): ${lifted.slice(0, 3).map((x) => cleanLine(x.where ?? x.title)).join(', ')}${lifted.length > 3 ? ' and more' : ''}. VSG's own checks reported ${lifted.length === 1 ? 'it' : 'them'}, and two readers say that ${lifted.length === 1 ? 'it is' : 'they are'} no problem or meant to be open. The report says why.`, '', 110)) io.stdout(l);
  const later = updateWhenYouCan(findings);
  if (later.length) {
    const high = later.filter((f) => f.severity === 'high' || f.severity === 'critical').length;
    io.stdout(`Update when you can (${later.length} package${later.length === 1 ? '' : 's'} with a known hole that does not block${high ? `, ${high} rated High or Critical` : ''}):`);
    for (const f of later.slice(0, 2)) for (const l of brief(`${f.severity}: ${cleanLine(f.location.package)}@${cleanLine(String(f.location.version ?? ''))}. ${cleanLine(comesIn(f))}`, '  ', criticalForDevelopment(f) ? 3 : 2)) io.stdout(l);
    if (later.length > 2) io.stdout(`  And ${later.length - 2} more in the report.`);
  }
  // on a pass these are already listed under the first line
  const open = result.verdict === 'PASS' ? [] : findings.filter((x) => x.unverified && x.status !== 'accepted' && !declaredPublic(x));
  const notRead = unreadFiles(result.detection, result.coverage);
  // a file VSG could not read is named once, below: its "could not verify" items are only counted
  const elsewhere = open.filter((f) => !notRead.includes(f.location?.file));
  if (open.length) io.stdout(`Could not verify (${open.length}):`);
  for (const f of elsewhere.slice(0, 2)) io.stdout(`  ${cleanLine(bareTitle(f))}${whereOf(f) ? ` (${cleanLine(whereOf(f))})` : ''}`);
  const hidden = open.length - Math.min(elsewhere.length, 2);
  if (hidden) {
    const unreadOnes = open.length - elsewhere.length;
    io.stdout(`  And ${hidden} ${hidden === open.length ? '' : 'more '}in the report${unreadOnes ? `, ${unreadOnes} of them only because of the files named below` : ''}.`);
  }
  if (notRead.length) {
    io.stdout(`Files VSG could not read (${notRead.length}): ${cleanLine(notRead[0])}${notRead.length === 2 ? ` and ${cleanLine(notRead[1])}` : notRead.length > 2 ? ` and ${notRead.length - 1} more named in the report` : ''}`);
    for (const l of wrap(`${UNREAD_WHY} ${UNREAD_ACTION}`, '  ')) io.stdout(l);
  }
  // checks that say the same thing share one line
  const together = (list, reasonOf) => {
    const groups = new Map();
    for (const x of list) {
      const key = `${x.required ? ' (required)' : ''}: ${reasonOf(x)}`;
      groups.set(key, [...(groups.get(key) ?? []), builderName(x.id)]);
    }
    return [...groups].map(([rest, names]) => `${names.join(', ')}${rest}`);
  };
  const notRun = result.coverage.filter((y) => y.status === 'not_run');
  // the review's problems are listed once, at the top: here its entries are only counted
  const fromReview = (x) => refused && isReviewEntry(x);
  const waiting = (x) => (x.id === 'agent-review' && reviewPending(result.coverage) ? 'waiting for your assistant (see Next)' : clip(x.reason));
  // checks held back by the files named above share one line: the report gives each one's full reason
  const degraded = result.coverage.filter(isDegraded);
  const byFiles = degraded.filter((x) => x.unread?.length);
  const heading = 'Checks that did not fully run';
  // when the files are the only reason, the heading says so itself
  const onlyFiles = byFiles.length > 0 && !notRun.length && byFiles.length === degraded.length;
  // why the review stopped comes before the list of what is missing because of it
  const refusal = refusalWords(result.judged?.method);
  if (refusal) for (const l of wrap(cleanLine(refusal.said), '', 110)) io.stdout(l);
  if (!onlyFiles && (notRun.length || degraded.length)) io.stdout(`${heading}:`);
  for (const x of notRun.filter((y) => !fromReview(y))) io.stdout(`  Did not run: ${builderName(x.id)}${x.required ? ' (required)' : ''}: ${waiting(x)}`);
  const parts = notRun.filter(fromReview);
  if (parts.length) io.stdout(`  Not finished: the expert review, in ${parts.length} ${parts.length === 1 ? 'place' : 'places'} (see the problems at the top).`);
  if (byFiles.length) {
    const count = `${byFiles.length} checks, ${byFiles.filter((x) => x.required).length} required`;
    if (onlyFiles) io.stdout(`${heading} (${count}), because of those files:`);
    const names = `${byFiles.map((x) => builderName(x.id)).join(', ')}.`;
    for (const l of wrap(onlyFiles ? names : `Reduced coverage (${count}) because of those files: ${names}`, '  ')) io.stdout(l);
  }
  for (const l of together(degraded.filter((x) => !byFiles.includes(x)), (x) => clip(shortReason(x.reason, notRead)))) io.stdout(`  Reduced coverage: ${l}`);
  if (active) {
    io.stdout('Active tests:');
    const lines = activeLines(active);
    for (const l of lines.slice(0, 40)) for (const w of wrap(l, '  ')) io.stdout(w);
    if (lines.length > 40) for (const w of wrap(`Cut here: ${lines.length - 40} more line(s) are in the "Active tests" part of ${result.outputs.details}`, '  ')) io.stdout(w);
    if (active.notTested.length) for (const w of wrap(`Not tested: ${active.notTested.join(' ')}`, '  ')) io.stdout(w);
  }
  if (result.ignoredAcceptances?.length) for (const w of wrap(`Ignored in vsg.accept.json, so the finding still counts: ${result.ignoredAcceptances.join('; ')}.`, '  ')) io.stdout(w);
  for (const l of settingsLines(result.settings, findings)) for (const w of wrap(`Setting: ${l}`, '')) io.stdout(w);
  // vsg review's result stays about one screen: what did not apply and what was not checked are listed in full in the report
  const skipped = how.byReview ? [] : result.coverage.filter((y) => y.status === 'not_applicable');
  if (skipped.length) for (const w of wrap(`Did not apply to this project: ${skipped.map((y) => `${builderName(y.id)}${y.id === 'unsafe-html' ? ' (only for React, Vue, Svelte, Angular or Astro)' : ''}`).join(', ')}.`, '')) io.stdout(w);
  const unread = result.detection?.notLookedAt ?? [];
  if (unread.length) {
    const some = unread.slice(0, 3).map((u) => `${cleanLine(u.path)} (${cleanLine(u.why)})`).join('; ');
    for (const w of wrap(`Not looked at: ${some}${unread.length > 3 ? `; and ${unread.length - 3} more, all listed in the report` : ''}.`, '')) io.stdout(w);
  }
  const copies = copiesSummary(result.detection?.leftoverCopies);
  if (copies) for (const w of wrap(copies, '')) io.stdout(w);
  if (result.detection?.limitedCoverage) for (const w of wrap(cleanLine(result.detection.limitedCoverage), '')) io.stdout(w);
  // a sentence about the routes was already printed
  const limits = limitsFor(result, mode).filter((l) => !(l.code === 'unlisted-routes' && result.detection?.limitedCoverage));
  const reviewed = how.byReview || Boolean(result.judged);
  if (reviewed) for (const [n, l] of limitLines(limits).entries()) for (const w of wrap(cleanLine(n ? l : `${l} The report says how to check them.`), '', 110)) io.stdout(w);
  if (!reviewed) {
    if (notChecked.length) io.stdout('What this run did not check:');
    for (const l of notChecked) for (const w of wrap(`- ${l}`, '  ')) io.stdout(w);
  }
  const [next, command] = nextAction(result, mode, extra.retest, how).split('\n');
  for (const l of wrap(`Next: ${next}`, '')) io.stdout(l);
  if (command) io.stdout(command);
  io.stdout(`Report: ${result.outputs.report}`);
  return exitCode;
}
