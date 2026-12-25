// Shared run path for scan and deep (and later url and release): load checks and registry, run the pipeline, print the result.
import fs from 'node:fs';
import path from 'node:path';
import { discoverChecks } from '../core/checks.mjs';
import { CONFIRMED, JUDGED_HEADING, testState } from '../agent/judged.mjs';
import { activeLines, builderName } from '../live/active-summary.mjs';
import { builderLabel, EXIT_CODES, headline, isDegraded, levelOf, restsOn, settingsLines, unlockOf, unverifiedLines } from '../core/gate.mjs';
import { DECLARED_REASON, declaredPublic } from '../core/compare.mjs';
import { idLabel, notCheckedLines, OFFLINE_LINE, relatedFindings, skippedAdvisories, unconfirmedReview } from '../core/report.mjs';
import { copiesSummary } from '../core/nested.mjs';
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
  return printResult(mode, result, flags, io, extra);
}

const whereOf = (f) => (f.location.file ? `${f.location.file}${f.location.line ? `:${f.location.line}` : ''}` : f.location.url ?? '');
const tag = (f) => (f.review?.id ? ` [${idLabel(f)}]` : '');
const listed = (f) => ({ id: f.id, ...(f.review?.id ? { assistantId: f.review.id } : {}), severity: f.severity, title: cleanLine(f.title), where: cleanLine(whereOf(f)) });
const wrap = (text, indent, width = 80) => {
  const lines = [];
  let line = '';
  for (const word of String(text).replace(/\s+/g, ' ').trim().split(' ')) {
    if (line && indent.length + line.length + 1 + word.length > width) { lines.push(indent + line); line = word; } else line = line ? `${line} ${word}` : word;
  }
  if (line) lines.push(indent + line);
  return lines;
};

/** The single next action for the builder: a result should always say what to do now. */
export function nextAction(result, mode, retest = null) {
  const first = result.findings.find((f) => f.blocking);
  // vsg report takes no --compare: after a review the way to retest is a new Deep check.
  const again = result.afterReview ? 'vsg deep again with' : 'the same command again with';
  if (first) {
    const brief = `Open the report, copy the repair brief for "${cleanLine(first.title)}" into your coding assistant`;
    // a fix on the live site is retested with the command of this run, printed on a line of its own so that it can be copied
    if (retest && !result.afterReview && (mode === 'url' || String(first.check).startsWith('live'))) return `${brief}, then run this command:\n  ${retest(result.outputs.dir)}`;
    return `${brief}, then run ${again} --compare ${result.outputs.dir}`;
  }
  const gap = result.coverage.find((c) => c.required && (c.status === 'not_run' || isDegraded(c)));
  const isReview = gap && (gap.id === 'agent-review' || gap.id.startsWith('review:'));
  if (isReview && result.reviewProblems) return `Have your coding assistant fix the problems VSG found in ${result.reviewProblems.file}, then run vsg report.`;
  if (isReview) {
    return gap.reason.startsWith('Waiting for the expert review') ? `${gap.reason}.` : `The expert review is not complete. Have your coding assistant fix this, then run vsg report: ${gap.reason}`;
  }
  if (gap?.id === 'live-isolation') return 'The cross-account test is not complete. Deal with the reason shown above, or check an address by hand and record it (docs/live.md, "What to do about INCOMPLETE"), then run again.';
  if (gap) return `Resolve why ${gap.id.startsWith('live') ? builderName(gap.id) : `"${gap.id}"`} did not finish (${String(gap.reason || 'see the report').replace(/^degraded:\s*/, '').replace(/\.$/, '')}), then run again.`;
  const unproven = unconfirmedReview(result.findings);
  if (unproven.length) return `Read "${cleanLine(unproven[0].title)}" in the report. Your assistant reported it but did not prove it: fix it, ask your assistant to prove it with a test, or have the owner accept it in vsg.accept.json.`;
  if (result.counts.unverified) return 'Look at the "could not verify" items in the report by hand.';
  return mode === 'scan' ? 'Run vsg deep for the expert review of access, data and payment logic.' : mode === 'deep' ? 'Run vsg release --url <your preview URL> for live verification.' : 'Nothing further at this level.';
}

/** Prints a run's result (text or --json) and returns the exit code. Shared by scan, deep, release, url and report. */
/** The active-test summary of the run just written, for the terminal and --json. */
function activeOf(outputs) {
  try { return JSON.parse(fs.readFileSync(outputs.findings, 'utf8')).activeTests ?? null; } catch { return null; }
}

export function printResult(mode, result, flags, io, extra = {}) {
  const line = headline(result.verdict, result.counts, result.coverage, mode, { advisoriesSkipped: skippedAdvisories(mode, result.offline, result.coverage) });
  const label = builderLabel(result.verdict, mode, result.counts);
  const notChecked = notCheckedLines({ mode, leftOut: result.leftOut, offline: result.offline, coverage: result.coverage });
  const exitCode = EXIT_CODES[result.verdict];
  const cmp = result.comparison ?? null;
  const active = activeOf(result.outputs);
  if (flags.json) {
    io.stdout(JSON.stringify({
      verdict: result.verdict, headline: line, result: label, mode, exitCode, counts: result.counts,
      declaredPublicTables: result.findings.filter(declaredPublic).map((f) => ({ id: f.id, title: cleanLine(f.title) })),
      ...(result.counts.judged === undefined ? {} : { restsOnAssistant: { answers: result.counts.judged, note: restsOn(result.counts.judged) } }),
      notRun: result.coverage.filter((c) => c.status === 'not_run').map((c) => ({ id: c.id, required: c.required, reason: c.reason })),
      reducedCoverage: result.coverage.filter(isDegraded).map((c) => ({ id: c.id, required: c.required, reason: c.reason })),
      notChecked,
      unconfirmed: unconfirmedReview(result.findings).map((f) => ({ id: f.id, severity: f.severity, title: f.title })),
      accepted: result.findings.filter((f) => f.status === 'accepted').map((f) => ({ id: f.id, severity: f.severity, title: f.title })),
      mustFix: result.findings.filter((f) => f.blocking).map(listed),
      couldNotVerify: result.findings.filter((f) => f.unverified && f.status !== 'accepted').map((f) => ({ ...listed(f), toVerify: cleanLine(unlockOf(f)) })),
      notLookedAt: result.detection?.notLookedAt ?? [],
      leftoverCopies: result.detection?.leftoverCopies ?? [],
      judged: result.judged ?? null,
      observations: result.observations ?? null,
      limitedCoverage: result.detection?.limitedCoverage ?? null,
      settings: result.settings ?? null,
      notApplicable: result.coverage.filter((c) => c.status === 'not_applicable').map((c) => ({ id: c.id, reason: c.reason })),
      ...(cmp ? { comparison: { comparable: cmp.comparable, counts: cmp.counts, notes: cmp.notes } } : {}),
      ...(active ? { activeTests: active } : {}),
      reviewProblems: result.reviewProblems ?? null,
      next: nextAction(result, mode, extra.retest),
      outputs: result.outputs,
      ...(extra.info ? { target: scrubUrl(extra.info.target), authorizedBy: scrubText(extra.info.authorization) } : {}),
    }));
    return exitCode;
  }
  const refused = result.reviewProblems;
  if (refused) {
    io.stdout(`The review file was not accepted: ${refused.total} ${refused.total === 1 ? 'problem' : 'problems'} in ${refused.file}.`);
    refused.causes.slice(0, 10).forEach((cause, n) => { for (const l of wrap(`${n + 1}. ${cleanLine(cause)}`, '  ')) io.stdout(l); });
    if (refused.causes.length > 10) io.stdout(`  And ${refused.causes.length - 10} more kinds of problem.`);
    io.stdout('');
  }
  io.stdout(line);
  // right under the result: everything not verified on a pass, and on any verdict the tables declared public
  for (const l of unverifiedLines(result.verdict === 'PASS' ? result.findings : result.findings.filter(declaredPublic))) for (const w of wrap(cleanLine(l), '  ')) io.stdout(w);
  if (result.verdict === 'PASS') {
    const open = result.findings.filter((f) => !f.blocking && f.status !== 'accepted');
    const proven = open.filter((f) => f.review?.reproduction === 'reproduced').length;
    // once a review is in, the assistant's findings and VSG's own are counted apart
    const mine = open.filter((f) => f.evidenceType === 'assistant-review').length;
    const reviewed = mine > 0 || result.coverage.some((c) => c.id === 'agent-review' && c.status === 'ran');
    const confirmed = `${proven} ${CONFIRMED.replace(/^C/, 'c')}`;
    const tally = reviewed ? `: ${mine} from the review (${confirmed}), ${open.length - mine} from VSG's own checks` : ` (${confirmed})`;
    if (open.length) io.stdout(`${open.length} ${open.length === 1 ? 'finding does' : 'findings do'} not block${tally}. Read ${open.length === 1 ? 'it' : 'them'} in the report: ${result.outputs.report}`);
  }
  if (skippedAdvisories(mode, result.offline, result.coverage)) io.stdout(OFFLINE_LINE);
  io.stdout(`Level: ${levelOf(mode).name}`);
  if (extra.info) io.stdout(`Target: ${scrubUrl(extra.info.target)} (authorized by ${scrubText(extra.info.authorization)})`);
  const c = result.counts;
  const ratings = ['critical', 'high', 'medium', 'low', 'info'].filter((s) => c[s]).map((s) => `${c[s]} ${s}`).join(', ');
  const tested = result.findings.filter((x) => x.review?.reproduction === 'reproduced').length;
  io.stdout(`Findings: ${c.blocking} to fix, ${c.unverified} could not be verified, ${c.total - c.blocking - c.unverified} other.${ratings ? ` Ratings: ${ratings}.` : ''}${result.judged ? ` ${CONFIRMED}: ${tested}.` : ''}`);
  if (result.judged) {
    const unchecked = result.judged.noDatabaseRules?.length ?? 0;
    io.stdout(`${JUDGED_HEADING}: ${result.judged.protected} protected, ${result.judged.notApplicable} not applicable${result.judged.hasFindings ? `, ${result.judged.hasFindings} whole-app questions with findings elsewhere` : ''}.${unchecked ? ` ${unchecked} ${unchecked === 1 ? 'table or bucket' : 'tables or buckets'} could not be checked from the code (listed in report.md).` : ''}`);
  }
  if (result.observations?.total) io.stdout(`Suggestions from your assistant, not findings: ${result.observations.total} (listed in report.md).`);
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
  const { parentOf } = relatedFindings(result.findings);
  const blocking = result.findings.filter((x) => x.blocking);
  // one the assistant added to a VSG finding that is also listed here follows it directly
  const follows = (f) => blocking.includes(parentOf.get(f.id));
  const must = blocking.filter((f) => !follows(f)).flatMap((f) => [f, ...blocking.filter((x) => parentOf.get(x.id) === f)]);
  const unproven = unconfirmedReview(result.findings);
  must.slice(0, 10).forEach((f, n) => {
    io.stdout('');
    io.stdout(`  Must fix ${n + 1} of ${must.length}: ${f.severity}: ${cleanLine(f.title)}${whereOf(f) ? ` (${cleanLine(whereOf(f))})` : ''}${tag(f)}`);
    if (f.evidenceType === 'assistant-review') io.stdout(`    ${testState(f.review)}.`);
    const parent = parentOf.get(f.id);
    if (parent) for (const l of wrap(`Relates to VSG's finding: ${cleanLine(parent.title)} (${parent.id})`, '    ')) io.stdout(l);
    if (f.impact) for (const l of wrap(`Why it matters: ${f.impact}`, '    ')) io.stdout(l);
    if (f.fix) for (const l of wrap(`How to fix: ${f.fix}`, '    ')) io.stdout(l);
  });
  if (must.length > 10) io.stdout(`  And ${must.length - 10} more in the report.`);
  if (must.length) io.stdout('');
  if (unproven.length) io.stdout(`  Your assistant reported ${unproven.length} serious problem${unproven.length === 1 ? '' : 's'} that no test proved. ${unproven.length === 1 ? 'It keeps' : 'They keep'} this from being a pass until ${unproven.length === 1 ? 'it is' : 'each is'} proven, fixed or accepted by the owner:`);
  for (const f of unproven.slice(0, 10)) io.stdout(`    ${testState(f.review)}: ${f.severity}: ${cleanLine(f.title)}${whereOf(f) ? ` (${cleanLine(whereOf(f))})` : ''}${tag(f)}`);
  for (const f of result.findings.filter((x) => result.verdict !== 'PASS' && x.unverified && x.status !== 'accepted' && !declaredPublic(x)).slice(0, 10)) io.stdout(`  ${cleanLine(f.title)}${whereOf(f) ? ` (${cleanLine(whereOf(f))})` : ''}`);
  const notRun = result.coverage.filter((y) => y.status === 'not_run');
  // the review's problems are listed once, at the top: here its entries are only counted
  const fromReview = (x) => refused && (x.id === 'agent-review' || x.id.startsWith('review:'));
  for (const x of notRun.filter((y) => !fromReview(y))) io.stdout(`  Did not run: ${builderName(x.id)}${x.required ? ' (required)' : ''}: ${x.reason}`);
  const parts = notRun.filter(fromReview);
  if (parts.length) io.stdout(`  Did not run: ${parts.map((x) => builderName(x.id)).join(', ')} (see the problems at the top).`);
  for (const x of result.coverage.filter(isDegraded)) io.stdout(`  Reduced coverage: ${builderName(x.id)}${x.required ? ' (required)' : ''}: ${String(x.reason).replace(/^degraded:\s*/, '')}`);
  const serious = result.findings.filter((x) => !x.blocking && !x.unverified && x.status === 'open' && (x.severity === 'high' || x.severity === 'critical') && !unproven.includes(x));
  if (serious.length) io.stdout('  Does not block, but worth reading:');
  for (const f of serious.slice(0, 5)) io.stdout(`    ${f.severity}: ${cleanLine(f.title)}${whereOf(f) ? ` (${cleanLine(whereOf(f))})` : ''}${tag(f)}`);
  if (serious.length > 5) io.stdout(`    And ${serious.length - 5} more in the report.`);
  if (active) {
    io.stdout('Active tests:');
    const lines = activeLines(active);
    for (const l of lines.slice(0, 40)) for (const w of wrap(l, '  ')) io.stdout(w);
    if (lines.length > 40) for (const w of wrap(`Cut here: ${lines.length - 40} more line(s) are in the "Active tests" part of ${result.outputs.report}`, '  ')) io.stdout(w);
    if (active.notTested.length) for (const w of wrap(`Not tested: ${active.notTested.join(' ')}`, '  ')) io.stdout(w);
  }
  if (result.ignoredAcceptances?.length) for (const w of wrap(`Ignored in vsg.accept.json, so the finding still counts: ${result.ignoredAcceptances.join('; ')}.`, '  ')) io.stdout(w);
  for (const l of settingsLines(result.settings, result.findings)) for (const w of wrap(`Setting: ${l}`, '  ')) io.stdout(w);
  const skipped = result.coverage.filter((y) => y.status === 'not_applicable');
  if (skipped.length) for (const w of wrap(`Did not apply to this project: ${skipped.map((y) => `${builderName(y.id)}${y.id === 'unsafe-html' ? ' (only for React, Vue, Svelte, Angular or Astro)' : ''}`).join(', ')}.`, '  ')) io.stdout(w);
  const unread = result.detection?.notLookedAt ?? [];
  if (unread.length) {
    const some = unread.slice(0, 8).map((u) => `${cleanLine(u.path)} (${cleanLine(u.why)})`).join('; ');
    for (const w of wrap(`Not looked at: ${some}${unread.length > 8 ? `; and ${unread.length - 8} more, all listed in the report` : ''}.`, '  ')) io.stdout(w);
  }
  const copies = copiesSummary(result.detection?.leftoverCopies);
  if (copies) for (const w of wrap(copies, '  ')) io.stdout(w);
  if (result.detection?.limitedCoverage) for (const w of wrap(cleanLine(result.detection.limitedCoverage), '  ')) io.stdout(w);
  if (notChecked.length) io.stdout('What this run did not check:');
  for (const l of notChecked) for (const w of wrap(`- ${l}`, '  ')) io.stdout(w);
  const [next, command] = nextAction(result, mode, extra.retest).split('\n');
  for (const l of wrap(`Next: ${next}`, '')) io.stdout(l);
  if (command) io.stdout(command);
  io.stdout(`Report: ${result.outputs.report}`);
  return exitCode;
}
