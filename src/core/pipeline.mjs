// The shared run path: detect, select checks, run them, normalize, dedupe, accept, gate, write outputs atomically.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { AsyncLocalStorage } from 'node:async_hooks';
import { applyAcceptances, loadAcceptances, loadConfig, reviewItems } from './accept.mjs';
import { resolveBase } from './base-ref.mjs';
import { selectChecks } from './checks.mjs';
import { compareRuns, projectIdentity, retestCounts, readEarlierRun } from './compare.mjs';
import { settingsInUse } from './gate.mjs';
import { UsageError } from './errors.mjs';
import { builderName } from '../live/active-summary.mjs';
import { cachedGet, vfetch } from './fetch.mjs';
import { cleanLine, dedupe, makeFinding, scrubText } from './findings.mjs';
import { linkTwins } from './twins.mjs';
import { applyPolicy, countsOf, requiredFor, verdictFor } from './gate.mjs';
import { resolveTool } from './installer.mjs';
import { applyReach } from '../checks/_lib/reach.mjs';
import { CHECK_TIME_BUDGET_SEC, createBudget, withBudget } from '../checks/_lib/budget.mjs';
import { acquireLock } from './lock.mjs';
import { packageRoot } from './paths.mjs';
import { detect, listFiles } from './detect.mjs';
import { gitText } from './git.mjs';
import { nestedSummary, uncheckedProjects } from './nested.mjs';
import { foreignOutputEntries, isSamePath, outputInside, primedScope, primeScope } from './scope.mjs';
import { newReadStore } from '../checks/_lib/source.mjs';
import { writeOutputs } from './report.mjs';
import { runProcess } from './runner.mjs';
import { reviewIdentity } from '../agent/ingest.mjs';
import { retestEarlier, reviewProblemsOf } from '../agent/report.mjs';
import { changeSince } from '../agent/change.mjs';
import { NOT_LISTED } from './limits.mjs';
import { applySecondLook, setAsideRefuted } from '../agent/challenge.mjs';
import { addReviewSections } from '../agent/review-sections.mjs';
import { takeOver } from '../agent/proof-store.mjs';
import { captureRuntimeProvenance } from './provenance.mjs';

// The running check's AbortController. Processes a check starts through ctx.runProcess / ctx.runTool are killed (whole tree) when it
// aborts: on timeout, when the check ends, and when the pipeline finishes.
const currentCheck = new AsyncLocalStorage();
const MAX_CONCURRENT = 3;
const DEFAULT_CHECK_TIMEOUT_SEC = 1800;
const withTimeout = (promise, ms, label) => new Promise((resolve, reject) => {
  const t = setTimeout(() => reject(new Error(`${label} timed out after ${Math.round(ms / 1000)}s`)), ms);
  promise.then((v) => { clearTimeout(t); resolve(v); }, (e) => { clearTimeout(t); reject(e); });
});

async function pool(items, limit, fn) {
  const queue = [...items];
  await Promise.all(Array.from({ length: Math.min(limit, queue.length) }, async () => {
    while (queue.length) await fn(queue.shift());
  }));
}

export function vsgVersion() {
  try { return JSON.parse(fs.readFileSync(path.join(packageRoot, 'package.json'), 'utf8')).version; } catch { return '0.0.0'; }
}

/** Captures the same content identity used by agent review, plus bounded Git state for publication evidence. */
export function captureReviewContext(repo, runId, out) {
  const identity = reviewIdentity(repo, runId, out);
  let commitSha = null;
  let dirty = true;
  const git = (args) => gitText(repo, args, { timeout: 10_000, maxBuffer: 16 * 1024 * 1024 });
  // Non-git inputs keep a null commit and dirty=true.
  if (git(['rev-parse', '--is-inside-work-tree']) === 'true') {
    const commit = git(['rev-parse', 'HEAD']);
    if (commit !== null) {
      commitSha = /^[0-9a-f]{40}$/.test(commit) ? commit : null;
      // Submodules are not entered: git would run their own configuration. With submodules the tree is never reported as clean.
      const staged = git(['ls-files', '-s']);
      const status = git(['status', '--porcelain=v1', '--untracked-files=all', '--ignore-submodules=dirty']);
      dirty = status === null || staged === null || status.length > 0 || /^160000 /m.test(staged);
    }
  }
  return { ...identity, commitSha, dirty };
}

/** The same folder written as the disk spells it (c:\app for C:\App on Windows), so that two runs of one folder compare as one. */
function spelledAsOnDisk(folder) {
  try {
    const real = fs.realpathSync.native(folder);
    return real.toLowerCase() === folder.toLowerCase() ? real : folder;
  } catch { return folder; }
}

const MAX_NAMED = 10;
const named = (items) => `${items.slice(0, MAX_NAMED).map(cleanLine).join(', ')}${items.length > MAX_NAMED ? `, and ${items.length - MAX_NAMED} more` : ''}`;
/** Coverage entries for what was lost before or around the checks. Each one keeps the verdict from being PASS. */
function scopeEntries({ repo, detection, badManifests, reads, outForeign, outRel }) {
  const entry = (id, status, reason) => ({ id, status, reason, required: true, degraded: status === 'ran', toolVersion: null, dataVersions: {}, durationMs: 0 });
  const out = [];
  if (badManifests.length) {
    out.push(entry('project-manifest', 'not_run', `Could not read ${named(badManifests)} as JSON, so VSG cannot tell what this project uses. Fix the file (a stray comma is the usual cause), then run again.`));
  }
  const skipped = uncheckedProjects(repo, detection.nestedRepos);
  if (skipped.length) {
    out.push(entry('nested-project', 'not_run', `${skipped.length === 1 ? 'A folder inside this project is a separate git repository' : `${skipped.length} folders inside this project are separate git repositories`}, so VSG did not check ${skipped.length === 1 ? 'it' : 'them'}: ${named(skipped)}. Run vsg inside ${skipped.length === 1 ? 'that folder' : 'each one'}.`));
  }
  const lost = new Map([
    ...detection.notListed.map((f) => [f, 'too deeply nested, too many files, or a folder that cannot be opened']),
    ...reads.lost,
    ...(detection.linkedOutside ?? []).map((l) => [l.path, `${l.why}; VSG does not follow it, so copy that code into the project or run VSG on it too`]),
    ...(outForeign.length ? [[outRel, 'the --out folder also holds files VSG did not write; point --out at an empty folder']] : []),
  ]);
  if (lost.size) {
    out.push(entry('project-scope', 'ran', `VSG could not look at ${lost.size} file${lost.size === 1 ? '' : 's'} or folder${lost.size === 1 ? '' : 's'}: ${named([...lost].map(([f, why]) => `${f} (${why})`))}.`));
  }
  return out;
}

// A package.json that is a sample or a template is not this project's configuration.
const SAMPLE_PLACE = /(^|\/)(?:tests?|__tests__|__fixtures__|fixtures?|templates?|examples?)\//i;
function sampleManifest(repo, rel) {
  if (SAMPLE_PLACE.test(rel)) return true;
  try { return /\{\{[^}]*\}\}|<%[=-]/.test(fs.readFileSync(path.join(repo, rel), 'utf8').slice(0, 64 * 1024)); } catch { return false; }
}

/**
 * What a builder reads when a check stops. A fault inside VSG (a stack that ran out, a value that was not there) means nothing to
 * them, so it becomes a plain sentence; the error carries the file
 * in `file` when the check was walking a syntax tree (see walk in checks/_lib/js-ast.mjs) or set it itself. The technical text goes to run.log.
 */
function stoppedReason(e) {
  const internal = e instanceof RangeError || e instanceof TypeError || e instanceof ReferenceError || e instanceof SyntaxError;
  if (!internal) return scrubText(e.message);
  const file = typeof e.file === 'string' && e.file ? ` (${cleanLine(e.file)})` : '';
  // only a stack or a size that ran out points at the project's own file; anything else is a fault in VSG and is said to be one
  if (e instanceof RangeError) return `This check stopped on a file it could not process${file}, so it did not run and nothing it covers was judged. A very large file, or one very long expression, is a usual cause: split it, then run again. The technical details are in run.log.`;
  return `This check stopped because of a fault inside VSG${file && `, while it was reading a file of yours${file}`}, so it did not run and nothing it covers was judged. The technical details are in run.log: please report them.`;
}

// The static checks read files and run no tool: each has a time budget (checks/_lib/budget.mjs). Not the live checks, the checks that
// need a downloaded tool, or the ones that run after all the others, which have limits of their own.
const budgetFor = (check) => (check.extended || check.last || !check.modes.some((m) => m !== 'url') ? null : createBudget(check.timeBudgetSec ?? CHECK_TIME_BUDGET_SEC));

/** What a check that used up its time says: the run goes on, and this check counts as reduced coverage. */
function outOfTimeReason(budget, said) {
  const rest = said.replace(/^degraded: /, '');
  const files = [...budget.unfinished].sort();
  const what = rest || (files.length ? `it did not finish ${files.length} file${files.length === 1 ? '' : 's'}: ${named(files)}` : 'it did not finish everything it covers');
  return `degraded: stopped at its time budget of ${budget.seconds} s; ${what}`;
}

const SIGN_IN_CHECKS = new Set(['server-action-auth', 'route-auth']);
/** Checks that run on any project. When every other check is "not applicable", VSG says so plainly. */
const GENERAL_CHECKS = new Set(['agent-surface', 'env-exposure', 'install-posture', 'secret-keys', 'deps-advisories', 'agent-review', 'cors-credentials', 'turnstile-server']);

/** A sentence for a result that says little about the app's own code, or null. */
export function limitedCoverage(mode, detection, coverage) {
  if (mode === 'url') return null;
  const next = mode === 'scan' ? ' A Deep check (vsg review) reviews it with your coding assistant.' : ' Check by hand, or with your coding assistant, that each request your server answers asks who is signed in.';
  const handlers = coverage.some((c) => SIGN_IN_CHECKS.has(c.id) && (c.subjects ?? []).some((s) => /^(?:route|action):/.test(s.id)));
  if (detection.serverFrameworks?.length && !handlers) {
    // frameworks whose routes the inventory does not list one by one
    const unlisted = detection.serverFrameworks.filter((n) => NOT_LISTED.has(n));
    const apart = unlisted.length ? ` Routes for ${unlisted.join(', ')} are not listed one by one.` : '';
    // when the expert review answered for the routes, saying that nothing was looked at would contradict it
    const reviewed = coverage.some((c) => c.id === 'review:access-control' && c.status === 'ran' && (c.accounted ?? []).some((id) => /^(?:route|action):|^area:entry-points/.test(id))) || coverage.some((c) => c.id === 'agent-review' && c.status === 'ran');
    if (reviewed) return `VSG's own checks that judge sign-in only read Next.js, so they say nothing about the addresses of this ${detection.serverFrameworks.join(', ')} server. The expert review covered those instead: your assistant read the code behind them.${unlisted.length ? ` Routes for ${unlisted.join(', ')} are not listed one by one: it reviewed the files that register them as a whole.` : ''}`;
    return `Limited coverage: this project uses ${detection.serverFrameworks.join(', ')}, and VSG's own checks that judge sign-in (the part that asks who is making a request) looked at 0 request handlers in it, because they only read Next.js. This result does not say whether your server's addresses are protected.${apart}${next}`;
  }
  // A pass on a project VSG has no specific checks for must not read like a pass on one it knows well.
  const stack = coverage.filter((y) => !y.id.startsWith('review:') && !y.id.startsWith('project') && !GENERAL_CHECKS.has(y.id));
  if (stack.length && stack.every((y) => y.status === 'not_applicable')) {
    if (coverage.some((c) => c.id === 'agent-review' && c.status === 'ran')) return 'VSG has no fixed checks for the framework this project uses, so what this result says about the app\'s own code comes from the expert review.';
    return `Limited coverage: VSG has no checks yet for the framework this project uses, so only the general checks ran (secrets in public settings, assistant configuration, install settings). This result says little about the app's own code.${next}`;
  }
  return null;
}

// The real fetch, kept so the test-run guard below can tell it from a stand-in a test installed.
const nativeFetch = globalThis.fetch;

/**
 * Runs one mode over a repository and writes the outputs. Returns { verdict, counts, outputs, ... }.
 * opts: { mode, repo, out, checks, registry, flags: { base, compare, extended, offline }, now, progress }
 * flags.extended (or VSG_EXTENDED=1) adds the tool-backed checks. flags.offline refuses every network request.
 */
export async function runPipeline({ mode, repo, out, checks, registry = new Map(), flags = {}, now = () => new Date(), progress = () => {} }) {
  repo = spelledAsOnDisk(path.resolve(repo));
  if (!fs.existsSync(repo) || !fs.statSync(repo).isDirectory()) throw new UsageError(`"${repo}" is not a directory. Pass the repository path.`);
  out = spelledAsOnDisk(path.resolve(out ?? path.join(repo, '.vsg')));
  if (outputInside(out, repo) || isSamePath(out, repo)) {
    throw new UsageError(`--out "${out}" is ${isSamePath(out, repo) ? 'the project folder itself' : 'a folder that holds the project'}. VSG keeps its results in a folder of their own: pass --out with a new or empty folder, or leave --out off to use the .vsg folder inside the project.`);
  }
  const outRel = outputInside(repo, out);
  const outForeign = foreignOutputEntries(repo, out); // looked at before the run writes anything there
  let previous = null;
  if (flags.compare) {
    try { previous = readEarlierRun(flags.compare); } catch (e) { throw new UsageError(`--compare: ${e.message}`); }
    if (previous.findings.some((f) => !f || typeof f.fingerprint !== 'string' || typeof f.title !== 'string')) {
      throw new UsageError(`--compare: "${flags.compare}" holds an entry that is not a VSG finding, so the file is damaged or was edited. Point --compare at the output folder of an earlier run.`);
    }
  }
  const lock = acquireLock(out);
  const extraChecks = [...new Set([...(flags.extraChecksDir ? [path.resolve(flags.extraChecksDir)] : []), ...checks.filter((c) => c.extraDir).map((c) => c.extraDir)])];
  const controllers = new Set(); // one per running check
  const reads = newReadStore();
  const outerScope = primedScope(repo);
  try {
    if (previous) takeOver(fs.statSync(flags.compare).isDirectory() ? flags.compare : path.dirname(flags.compare), out);
    primeScope(repo, { out, reads, memo: new Map() }); // every file listing of this run leaves the output folder out
    const startedAt = now().toISOString();
    const runId = crypto.randomUUID();
    const sourceStart = captureReviewContext(repo, runId, out);
    const runtimeStart = captureRuntimeProvenance({ runtimeRoot: packageRoot, extraChecks });
    const log = [];
    const note = (line) => log.push(`${new Date().toISOString()} ${cleanLine(line)}`);
    note(`vsg ${vsgVersion()} ${mode} ${repo}`);

    const config = loadConfig(repo);
    // files the builder says a tool generated: only those too large to read are affected (checks/_lib/source.mjs)
    primeScope(repo, { ...primedScope(repo), generated: config.generatedFiles });
    const acceptances = loadAcceptances(repo, { now: now().getTime() });
    const detection = detect(repo);
    // files left out because no check needs them read as empty for a check that asks for one by name (git lists them too)
    for (const passed of detection.notLookedAt) if (passed.dropped) reads.results.set(passed.path, { text: '' });
    const listedByWalk = detection.notLookedAt.length;
    note(`detected: ${detection.stacks.join(', ') || 'nothing specific'}; lockfiles: ${detection.lockfiles.length}`);
    if (detection.nestedRepos.length) note(nestedSummary(detection.nestedRepos));
    const base = resolveBase(repo, { flag: flags.base, config });
    const baseRef = base.sha;
    const review = flags.noReview ? [] : reviewItems(repo, baseRef, base.why).map(cleanLine); // a live run with no repository has nothing to compare

    const extended = flags.extended ?? process.env.VSG_EXTENDED === '1';
    const offline = flags.offline === true || process.env.VSG_OFFLINE === '1';
    note(`profile: ${extended ? 'extended (tool-backed checks included)' : 'default (Node only)'}${offline ? ', offline' : ''}`);
    const { required, removed: removedRaw } = requiredFor(mode, detection, { config, extended, offline });
    const removed = removedRaw.map((r) => ({ id: cleanLine(r.id), reason: cleanLine(r.reason) }));
    // The default profile never selects a check that needs a downloaded tool, a token or project execution.
    const selected = selectChecks(checks, mode, extended);
    const leftOut = checks.filter((c) => c.modes.includes(mode) && !extended && c.extended === true).map((c) => c.id).sort();
    const refuseNetwork = async () => { throw new Error('offline: no network request is made with --offline'); };
    // Safety net for VSG's own tests: under Node's test runner a request may only go to this machine, so a test can never
    // send anything to a real service by accident. A test that needs a server starts a local one.
    const localOnly = (fn) => async (url, ...rest) => {
      let host = '';
      try { host = new URL(typeof url === 'string' ? url : url?.url ?? String(url)).hostname; } catch { /* refused below */ }
      // A test that replaced fetch with its own stand-in controls where requests go, so only the real fetch is restricted.
      if (globalThis.fetch === nativeFetch && !['127.0.0.1', 'localhost', '[::1]', '::1'].includes(host)) throw new Error(`test run: no request leaves this machine (${host || 'unreadable address'})`);
      return fn(url, ...rest);
    };
    const underTest = Boolean(process.env.NODE_TEST_CONTEXT);
    const netFetch = underTest ? localOnly(vfetch) : vfetch;
    const netCachedGet = underTest ? localOnly(cachedGet) : cachedGet;
    const requiredSet = new Set([...required, ...selected.filter((c) => c.requiredIn.includes(mode) && !removed.some((r) => r.id === c.id)).map((c) => c.id)]);
    const raw = {};
    const coverage = [];
    const rawFindings = [];

    const ctx = {
      repo, out, reads, mode, detection, nestedRepos: detection.nestedRepos, config, registry, baseRef, flags, live: flags.live ?? null, runId, log: note, extended, offline, fetch: offline ? refuseNetwork : netFetch, cachedGet: offline ? refuseNetwork : netCachedGet, makeFinding, vsgVersion: vsgVersion(),
      /** This run's findings so far (normalized, deduped, policy applied). Only meaningful to checks that set `last`, which run after the others. */
      priorFindings() {
        const snapshot = structuredClone(dedupe(rawFindings));
        applyAcceptances(snapshot, acceptances);
        return applyPolicy(snapshot);
      },
      runProcess: (o) => runProcess({ log: note, signal: currentCheck.getStore()?.signal, ...o }),
      /** Runs a pinned, installed registry tool. Returns the runner result, or not_run with a setup hint. */
      async runTool(name, args, o = {}) {
        const tool = registry.get(name);
        if (!tool) return { status: 'not_run', reason: `Tool "${name}" is not in the registry.` };
        const resolved = resolveTool(tool);
        if (!resolved) return { status: 'not_run', reason: `${tool.name} is not installed. Run vsg setup.` };
        return runProcess({ command: resolved.path, args, cwd: o.cwd ?? repo, timeoutMs: (o.timeoutSec ?? tool.timeoutSec ?? 600) * 1000, envNames: [...(tool.env ?? []), ...(o.envNames ?? [])], extraEnv: o.extraEnv, input: o.input, log: note, signal: currentCheck.getStore()?.signal });
      },
    };

    // which check asked for which file that is too large to read
    const refusedBy = new Map();
    reads.onRefused = (file, why) => {
      const asking = currentCheck.getStore();
      if (!asking || why !== 'larger than 1 MiB') return;
      if (!refusedBy.has(asking)) refusedBy.set(asking, new Set());
      refusedBy.get(asking).add(cleanLine(file));
    };
    let reviewProblems = null;

    // the live session sends nothing more for a check that has ended or run out of time
    if (ctx.live) ctx.live.signal = () => currentCheck.getStore()?.signal;

    const runCheck = async (check) => {
      const started = Date.now();
      const controller = new AbortController();
      controllers.add(controller);
      const entry = { id: check.id, status: 'not_run', reason: '', required: requiredSet.has(check.id), degraded: false, toolVersion: null, dataVersions: {}, durationMs: 0 };
      const subEntries = [];
      const budget = budgetFor(check);
      try {
        const verdict = await currentCheck.run(controller, () => withBudget(budget, () => check.applies(ctx)));
        const applies = typeof verdict === 'object' && verdict !== null ? verdict.applies : verdict;
        if (!applies) {
          entry.status = 'not_applicable';
          entry.reason = (typeof verdict === 'object' && verdict?.reason) || 'nothing to check in this repository';
          if (typeof verdict?.code === 'string') entry.code = verdict.code;
        } else {
          // Optional checks become required when their input exists. This keeps a clean repository not_applicable while failing closed
          // if an artifact was produced but its scanner cannot complete.
          entry.required = entry.required || check.requiredIfApplied === true;
          progress(`Running ${builderName(check.id)}`);
          const res = await withTimeout(Promise.resolve(currentCheck.run(controller, () => withBudget(budget, () => check.run(ctx)))), (check.timeoutSec ?? DEFAULT_CHECK_TIMEOUT_SEC) * 1000, builderName(check.id));
          if (!['ran', 'not_run', 'not_applicable'].includes(res?.status)) throw new Error('returned an invalid status');
          entry.status = res.status;
          entry.reason = res.reason ?? '';
          // States come from fields, never from the words of a reason. A check from somebody else's folder may only know the older way
          // of saying it (a reason that starts with "degraded:"): that is turned into the field here, once, so that it still counts.
          entry.degraded = res.status === 'ran' && (res.degraded === true || (Boolean(check.extraDir) && /^degraded:/.test(entry.reason)));
          const unread = [...(refusedBy.get(controller) ?? [])].sort();
          if (entry.degraded && unread.length) entry.unread = unread;
          if (typeof res.code === 'string') entry.code = res.code;
          if (res.scope) entry.scope = res.scope;
          if (typeof res.detail === 'string') entry.detail = cleanLine(res.detail);
          if (res.problems?.length) { entry.rejected = res.problems.length; reviewProblems = reviewProblemsOf(repo, out, res.problems); }
          entry.toolVersion = res.toolVersion ?? null;
          entry.dataVersions = res.dataVersions ?? {};
          if (res.status === 'ran') for (const f of res.findings ?? []) rawFindings.push(makeFinding(f, check.id));
          if (res.evidence && typeof res.evidence === 'object') raw[check.id] = res.evidence;
          // What the check examined and how it judged each thing: the retest comparison needs this to call something fixed.
          if (res.status === 'ran' && Array.isArray(res.subjects)) entry.subjects = res.subjects.filter((x) => x && typeof x.id === 'string').map((x) => ({ id: cleanLine(scrubText(x.id)).slice(0, 600), file: typeof x.file === 'string' ? cleanLine(x.file) : null, state: ['vulnerable', 'safe', 'unverified'].includes(x.state) ? x.state : 'unverified' })).sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
          // A check may report finer-grained coverage of its own (the review reports one entry per review area).
          if (res.status === 'ran' && Array.isArray(res.areas)) subEntries.push(...res.areas);
        }
      } catch (e) {
        entry.status = 'not_run';
        entry.reason = stoppedReason(e);
        if (entry.reason !== scrubText(e.message)) note(`check ${check.id} internal error: ${scrubText(String(e.stack ?? e.message)).slice(0, 2000)}`);
        subEntries.length = 0;
        // a check that failed halfway contributes no findings
        for (let i = rawFindings.length - 1; i >= 0; i--) if (rawFindings[i].check === check.id) rawFindings.splice(i, 1);
      }
      // whatever the check made of being stopped (an error, a shorter answer or "nothing here"), it did not finish
      if (budget?.expired) {
        entry.reason = outOfTimeReason(budget, entry.status === 'ran' ? entry.reason : '');
        entry.status = 'ran';
        entry.degraded = true;
      }
      controller.abort(); // a timed-out check's scanner processes must not outlive it
      controllers.delete(controller);
      entry.durationMs = Date.now() - started;
      note(`check ${check.id}: ${entry.status}${entry.reason ? ` (${entry.reason})` : ''} in ${entry.durationMs}ms`);
      coverage.push(entry, ...subEntries);
    };
    // Explicit numeric phases provide the one ordering barrier needed by post-build artifact checks. There is no general dependency graph:
    // checks in a phase remain concurrent, and checks without a phase keep the original phase-0 behavior.
    const phaseOf = (c) => c.last ? Number.MAX_SAFE_INTEGER : (c.phase ?? 0);
    const phases = [...new Set(selected.map(phaseOf))].sort((a, b) => a - b);
    for (const phase of phases) await pool(selected.filter((c) => phaseOf(c) === phase), MAX_CONCURRENT, runCheck);

    // a required check with no implementation is not_run: the gate fails closed
    for (const id of requiredSet) {
      if (!coverage.some((c) => c.id === id)) {
        coverage.push({ id, status: 'not_run', reason: `Check "${builderName(id)}" is not implemented in this build.`, required: true, degraded: false, toolVersion: null, dataVersions: {}, durationMs: 0 });
      }
    }
    // Nothing to look at is not a pass: an empty folder, or a project no selected check applies to.
    const recognizable = detection.packageJsons.length > 0 || detection.manifests.length > 0 || detection.stacks.length > 0 || detection.htmlFiles > 0;
    if (!flags.live && (detection.fileCount === 0 || !recognizable || !coverage.some((c) => c.status === 'ran'))) {
      coverage.push({
        id: 'project', status: 'not_run', required: true, degraded: false, toolVersion: null, dataVersions: {}, durationMs: 0,
        reason: detection.fileCount === 0
          ? 'This folder has no files to check. Run vsg in the folder that holds your app (the one with package.json).'
          : 'VSG found nothing here that it knows how to check. It looks for a web app: package.json, Next.js routes and server actions, Supabase migrations, Stripe handlers, environment files and coding-assistant configuration.',
      });
    }
    // what checks added while running comes in finishing order: sorted, so two runs say the same
    detection.notLookedAt.push(...detection.notLookedAt.splice(listedByWalk).sort((a, b) => (a.path < b.path ? -1 : 1)));
    const badManifests = detection.badManifests.filter((f) => !sampleManifest(repo, f));
    for (const f of detection.badManifests) if (!badManifests.includes(f)) detection.notLookedAt.push({ path: f, why: 'a sample or template package.json that is not valid JSON' });
    coverage.push(...scopeEntries({ repo, detection, badManifests, reads, outForeign, outRel }));
    // kept with the detection, so that vsg report says the same after a review
    detection.notLookedAt = detection.notLookedAt.map(({ path: file, why }) => ({ path: cleanLine(file), why: cleanLine(why) }));
    const tooLarge = [...new Set(reads.skipped.filter((s) => s.why === 'larger than 1 MiB').map((s) => cleanLine(s.file)))].sort();
    if (tooLarge.length) detection.unreadFiles = tooLarge;
    const limited = limitedCoverage(mode, detection, coverage);
    if (limited) detection.limitedCoverage = limited;
    // reasons can quote file names and messages from the project, and they are printed to the terminal and the report
    for (const c of coverage) c.reason = cleanLine(c.reason);
    coverage.sort((a, b) => a.id.localeCompare(b.id));

    const findings = dedupe(rawFindings);
    applyReach(findings, ctx);
    // a review taken in this run: the earlier run's confirming tests are run again, and its ratings stand
    const retests = previous && coverage.some((c) => c.id === 'agent-review' && c.status === 'ran')
      ? await retestEarlier({ previous, findings, repo, out, runProcess: ctx.runProcess, note, progress }) : new Map();
    applySecondLook(findings, raw['agent-review']);
    applyAcceptances(findings, acceptances);
    applyPolicy(findings);
    linkTwins(findings);
    const counts = countsOf(findings);
    let verdict = verdictFor(findings, coverage);
    const sourceEnd = captureReviewContext(repo, runId, out);
    const runtimeEnd = captureRuntimeProvenance({ runtimeRoot: packageRoot, extraChecks });
    let comparison = null;
    const project = flags.noProject ? { ...projectIdentity(repo), root: null } : projectIdentity(repo);
    const loaded = extraChecks.length ? { folder: cleanLine(extraChecks.join(', ')), checks: checks.filter((c) => c.extraDir).map((c) => cleanLine(c.id)).sort() } : null;
    const settings = settingsInUse(config, removed, loaded);
    if (previous) {
      // Kept with the outputs so vsg report can compare again once the review findings are in.
      raw.compare = { 'earlier-run.json': JSON.stringify(previous) };
      comparison = compareRuns(previous, { vsgVersion: vsgVersion(), runtimeSnapshot: { start: runtimeStart, end: runtimeEnd }, settings, mode, coverage, findings, project, target: flags.target }, { repo, scopedFiles: new Set(listFiles(repo, detection.nestedRepos)), acceptances, retests, changed: changeSince(ctx), files: sourceEnd.files });
      const retest = retestCounts(comparison);
      if (retest) counts.retest = retest;
      if (comparison.unresolved.length) {
        counts.unverifiedRetest = comparison.unresolved.length;
        if (verdict === 'PASS') verdict = 'INCOMPLETE';
      }
      const fresh = new Set(comparison.items.filter((i) => i.state === 'new').map((i) => i.current.fingerprint));
      for (const f of findings) f.isNew = fresh.has(f.fingerprint);
    }
    // VSG's own open questions that the assistant refuted with cited code stop being listed as open (docs/review-contract.md, section 9)
    if (setAsideRefuted({ findings, comparison, evidence: raw['agent-review'] }).length) Object.assign(counts, countsOf(linkTwins(findings)));
    const finishedAt = now().toISOString();
    note(`verdict ${verdict}`);

    const run = { ...(reviewProblems ? { reviewProblems } : {}), mode, extended, offline, leftOut, comparison, project, settings, target: flags.target ?? repo, authorization: flags.authorization ?? null, vsgVersion: vsgVersion(), startedAt, finishedAt, verdict, counts, coverage, findings, detection, acceptances, review, removedChecks: removed, raw, log, sourceSnapshot: { schemaVersion: 1, start: sourceStart, end: sourceEnd }, runtimeSnapshot: { schemaVersion: 1, start: runtimeStart, end: runtimeEnd } };
    const outputs = writeOutputs(out, run);
    addReviewSections(outputs.details, run);
    const ignoredAcceptances = [...new Set(acceptances.invalid.map((a) => cleanLine(a.problem)))];
    return { ignoredAcceptances, reviewProblems, verdict, counts, coverage, findings, outputs, review, mode, extended, offline, leftOut, comparison, settings, detection, limits: run.limits, judged: run.judged ?? null, observations: run.observations ?? null };
  } finally {
    primeScope(repo, outerScope);
    for (const c of controllers) c.abort();
    lock.release();
  }
}
