// `vsg report`: take the previous run's outputs, check <out>/agent/findings.json against a freshly built inventory, and recompute findings,
// coverage, the comparison and the verdict. VSG's own checks are not run again (the source is verified unchanged since `vsg deep`).
// Outputs are rewritten with the pipeline's writer, under the output-directory lock.
import fs from 'node:fs';
import path from 'node:path';
import { applyAcceptances, loadAcceptances, loadConfig } from '../core/accept.mjs';
import { UsageError } from '../core/errors.mjs';
import { dedupe } from '../core/findings.mjs';
import { applyPolicy, countsOf, requiredFor, verdictFor } from '../core/gate.mjs';
import { acquireLock } from '../core/lock.mjs';
import { limitedCoverage, vsgVersion } from '../core/pipeline.mjs';
import { writeOutputs } from '../core/report.mjs';
import { linkTwins } from '../core/twins.mjs';
import { makeFinding } from '../core/findings.mjs';
import { runProcess } from '../core/runner.mjs';
import { ingestReview, MAX_REPRODUCTIONS, readReviewMeta, reproduce, reviewIdentityError, findingsPath, shownPath } from './ingest.mjs';
import { describeGroup, groupProblems } from './problems.mjs';
import { cleanDeep, compareRuns, retestCounts, samePath } from '../core/compare.mjs';
import { changeSince } from './change.mjs';
import { retestReview } from './retest.mjs';
import { withProofs } from './proof-store.mjs';
import { applySecondLook, restoreOwn, setAsideEarlier, setAsideRefuted } from './challenge.mjs';
import { addReviewSections } from './review-sections.mjs';
import { applyPackageAnswers } from './package-pass.mjs';
import { detect, listFiles } from '../core/detect.mjs';
import { buildInventory } from '../inventory/index.mjs';

const readJson = (file, what) => {
  try { return JSON.parse(fs.readFileSync(file, 'utf8')); } catch (e) {
    if (e.code === 'ENOENT') throw new UsageError(`${what} was not found at ${file}. Run vsg deep first, with the same --out.`);
    throw new UsageError(`${what} at ${file} is not valid JSON (${e.message}). Run vsg deep again.`);
  }
};

/** The previous run's raw evidence, as { checkId: { file: text } }, so rewriting the outputs keeps it. */
function loadRaw(out) {
  const raw = {};
  const root = path.join(out, 'raw');
  let dirs = [];
  try { dirs = fs.readdirSync(root, { withFileTypes: true }).filter((e) => e.isDirectory()); } catch { return raw; }
  for (const d of dirs) {
    raw[d.name] = {};
    for (const f of fs.readdirSync(path.join(root, d.name), { withFileTypes: true })) {
      if (f.isFile()) raw[d.name][f.name] = fs.readFileSync(path.join(root, d.name, f.name), 'utf8');
    }
  }
  return raw;
}

/**
 * Runs the confirming tests of an earlier run's review findings against the code as it is now and applies what they show to
 * `findings` (retest.mjs). Nothing is run for an earlier run of another folder. Used by vsg report and by vsg deep --agent-command.
 */
export async function retestEarlier({ previous, findings, repo, out, runProcess, note, progress = () => {} }) {
  if (previous.project?.root && !samePath(previous.project.root, fs.realpathSync(repo))) return new Map();
  const budget = { left: MAX_REPRODUCTIONS };
  const run = (command) => {
    progress('Running a test of the earlier run again');
    return reproduce({ reproduction: { type: 'test', command } }, { runProcess, repo, budget });
  };
  return withProofs({ repo, out }, () => retestReview({ previous, findings, repo, run, note }));
}

/** What the review file got wrong, once per cause, so that the terminal can say it first and only once. Null when nothing was refused. */
export const reviewProblemsOf = (repo, out, problems) => (problems?.length ? { file: shownPath(repo, findingsPath(out)), total: problems.length, causes: groupProblems(problems).map(describeGroup) } : null);

/** Returns { verdict, counts, coverage, findings, outputs, review }, like runPipeline. */
export async function reportWithAgentFindings({ repo, out, now = () => new Date(), progress = () => {} }) {
  repo = path.resolve(repo);
  out = path.resolve(out ?? path.join(repo, '.vsg'));
  if (!fs.existsSync(repo) || !fs.statSync(repo).isDirectory()) throw new UsageError(`"${repo}" is not a directory. Pass the repository path.`);
  if (!fs.existsSync(out)) throw new UsageError(`No vsg output directory at ${out}. Run vsg deep first, with the same --out.`);
  const lock = acquireLock(out);
  try {
    const prevDoc = readJson(path.join(out, 'findings.json'), 'The previous findings.json');
    const prevCov = readJson(path.join(out, 'coverage.json'), 'The previous coverage.json');
    if (!Array.isArray(prevDoc.findings) || !Array.isArray(prevDoc.checks) || !prevCov.detection) throw new UsageError(`The outputs in ${out} are not a complete vsg run. Run vsg deep again.`);
    if (!['deep', 'release'].includes(prevDoc.mode)) throw new UsageError(`The previous run in ${out} was a ${prevDoc.mode} run, which has no agent review. Run vsg deep first.`);

    // what an earlier vsg report set aside is VSG's own finding all the same: every report starts from everything VSG found
    const known = new Set(prevDoc.findings.map((f) => f?.fingerprint));
    prevDoc.findings.push(...setAsideEarlier(loadRaw(out)).filter((f) => f.check !== 'agent-review' && !known.has(f.fingerprint)));
    // judged again from what VSG itself said, not from what an earlier review made of it
    restoreOwn(prevDoc.findings, loadRaw(out)['agent-review']);

    const log = fs.existsSync(path.join(out, 'run.log')) ? fs.readFileSync(path.join(out, 'run.log'), 'utf8').split('\n').filter(Boolean) : [];
    const note = (line) => log.push(`${new Date().toISOString()} ${line}`);
    note(`vsg ${vsgVersion()} report ${repo}`);
    progress('Reading agent findings');
    const identityProblem = reviewIdentityError({ repo, out });
    // The inventory is built again from the source rather than read from the output folder, so an edited inventory file changes nothing.
    // Settings and acceptances are read before any of the review's tests run, so a test cannot change what counts.
    const config = loadConfig(repo);
    const acceptances = loadAcceptances(repo, { now: now().getTime() });
    const startedAt = now().toISOString();
    let res;
    if (identityProblem) res = { status: 'not_run', code: 'project-changed', reason: identityProblem };
    else {
      const detection = detect(repo);
      const built = buildInventory({ repo, detection, out });
      res = await ingestReview({ repo, out, inventory: { ...built, sourceHash: readReviewMeta(out)?.sourceHash }, ownFindings: prevDoc.findings.filter((f) => f.check !== 'agent-review'), runProcess: (o) => runProcess({ log: note, ...o }), note });
    }

    // Compare again now that the review findings are in, using the earlier run kept by vsg deep. Its confirming tests run first,
    // and count among the commands whose changes to the source are checked for just below.
    const prior = loadRaw(out).compare?.['earlier-run.json'];
    const kept = prevDoc.findings.filter((f) => f.check !== 'agent-review').map((f) => ({ ...f, status: 'open' }));
    const added = res.status === 'ran' ? res.findings.map((f) => makeFinding(f, 'agent-review')) : [];
    applyPackageAnswers(kept, res.status === 'ran' ? res.evidence['ingest.json'].packages : []);
    const findings = dedupe([...kept, ...added]);
    let retests = new Map();
    if (prior && res.status === 'ran') {
      try { retests = await retestEarlier({ previous: cleanDeep(JSON.parse(prior)), findings, repo, out, runProcess: (o) => runProcess({ log: note, ...o }), note, progress }); } catch (e) { note(`earlier tests could not be run again: ${e.message}`); }
    }
    // The review's tests ran project commands. If they changed the source or VSG's settings, the review no longer matches the project.
    if (res.status === 'ran') {
      const after = reviewIdentityError({ repo, out });
      if (after) res = { status: 'not_run', code: 'project-changed', reason: `Something changed while the review's tests were running. ${after}` };
    }
    const { required, removed } = requiredFor(prevDoc.mode, prevCov.detection, { config, extended: prevDoc.extended === true, offline: prevDoc.offline === true });
    const raw = loadRaw(out);
    delete raw['agent-review'];
    if (res.evidence) raw['agent-review'] = res.evidence;
    const prevEntry = prevDoc.checks.find((c) => c.id === 'agent-review');
    const entry = {
      id: 'agent-review', status: res.status, reason: res.reason ?? '', required: prevEntry?.required ?? required.includes('agent-review'),
      degraded: res.status === 'ran' && res.degraded === true, ...(res.code ? { code: res.code } : {}), ...(res.problems?.length ? { rejected: res.problems.length } : {}),
      toolVersion: res.toolVersion ?? null, dataVersions: res.dataVersions ?? {}, durationMs: prevEntry?.durationMs ?? 0,
    };
    const coverage = [...prevDoc.checks.filter((c) => c.id !== 'agent-review' && !c.id.startsWith('review:')), entry, ...(res.status === 'ran' ? res.areas ?? [] : [])].sort((a, b) => a.id.localeCompare(b.id));

    // the warning about what VSG's own checks cannot see was written before the review: now it has to say what covered that
    const covered = limitedCoverage(prevDoc.mode, prevCov.detection, coverage);
    if (covered) prevCov.detection.limitedCoverage = covered; else delete prevCov.detection.limitedCoverage;
    // a source that changed under the tests cancels the review, and what the tests put back with it
    if (res.status !== 'ran') { applyPackageAnswers(kept, []); findings.length = 0; findings.push(...kept); retests = new Map(); }
    applySecondLook(findings, raw['agent-review']);
    applyAcceptances(findings, acceptances);
    applyPolicy(findings);
    linkTwins(findings);
    const previousByFp = new Map(prevDoc.findings.map((f) => [f.fingerprint, f.isNew]));
    for (const f of findings) f.isNew = previousByFp.get(f.fingerprint) ?? null;
    const counts = countsOf(findings);
    let verdict = verdictFor(findings, coverage);
    let comparison = null;
    const earlier = raw.compare?.['earlier-run.json'];
    if (earlier) {
      try {
        comparison = compareRuns(JSON.parse(earlier), { vsgVersion: vsgVersion(), runtimeSnapshot: prevDoc.runtimeSnapshot, settings: prevDoc.settings, mode: prevDoc.mode, coverage, findings, project: prevDoc.project }, { repo, scopedFiles: new Set(listFiles(repo, prevCov.detection.nestedRepos ?? [])), acceptances, retests, changed: changeSince({ repo, detection: prevCov.detection, nestedRepos: prevCov.detection.nestedRepos }), files: readReviewMeta(out)?.files ?? prevDoc.sourceSnapshot?.end?.files ?? null });
        const fresh = new Set(comparison.items.filter((x) => x.state === 'new').map((x) => x.current.fingerprint));
        for (const f of findings) f.isNew = fresh.has(f.fingerprint);
      } catch { comparison = null; }
    }
    if (!comparison && prevDoc.comparison) comparison = { ...prevDoc.comparison, notes: [...new Set([...(prevDoc.comparison.notes ?? []), 'This comparison was made before the expert review findings were merged, so it does not include them.'])] };
    const open = comparison?.unresolved?.length ?? 0;
    const retest = retestCounts(comparison);
    if (retest) counts.retest = retest;
    if (open) {
      counts.unverifiedRetest = open;
      if (verdict === 'PASS') verdict = 'INCOMPLETE';
    }
    if (setAsideRefuted({ findings, comparison, evidence: raw['agent-review'] }).length) Object.assign(counts, countsOf(linkTwins(findings)));
    note(`agent-review: ${entry.status}${entry.reason ? ` (${entry.reason})` : ''}`);
    note(`verdict ${verdict}`);

    const reviewProblems = reviewProblemsOf(repo, out, res.problems);

    const run = {
      ...(reviewProblems ? { reviewProblems } : {}),
      vsgVersion: vsgVersion(), target: prevDoc.target ?? repo, authorization: prevDoc.authorization ?? null, startedAt: prevDoc.startedAt ?? startedAt, finishedAt: now().toISOString(),
      mode: prevDoc.mode, extended: prevDoc.extended === true, offline: prevDoc.offline === true, leftOut: prevCov.leftOut ?? [], comparison, project: prevDoc.project, settings: prevDoc.settings,
      verdict, counts, coverage, findings, detection: prevCov.detection, acceptances, review: prevDoc.review ?? [], removedChecks: removed, raw, log,
    };
    const outputs = writeOutputs(out, run);
    addReviewSections(outputs.details, run);
    return { verdict, counts, coverage, findings, outputs, review: run.review, mode: run.mode, extended: run.extended, offline: run.offline, leftOut: run.leftOut, comparison: run.comparison, settings: run.settings, detection: prevCov.detection, limits: run.limits, judged: run.judged, observations: run.observations, reviewProblems, afterReview: true };
  } finally {
    lock.release();
  }
}
