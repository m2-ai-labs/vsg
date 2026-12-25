// Review ingestion (docs/review-contract.md): check <out>/agent/findings.json against the inventory, the cited source and the policy lock,
// run each reproduction with a one-time proof token, and turn what survives into findings and per-area coverage for the gate.
// The same function serves `vsg deep` and `vsg report`. Nothing in the review file can set a verdict or confirm a finding by itself.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { owaspForCwes } from '../core/sarif.mjs';
import { cleanLine, scrubText, severityRank } from '../core/findings.mjs';
import { loadConfig } from '../core/accept.mjs';
import { samePath } from '../core/compare.mjs';
import { findNestedRepos } from '../core/nested.mjs';
import { vsgHome } from '../core/paths.mjs';
import { isTestFile } from '../inventory/common.mjs';
import { primedScope, walkProject } from '../core/scope.mjs';
import { tailOf } from '../checks/project-scripts/index.mjs';
import { runCommandString } from './exec.mjs';
import { checkCitation } from './cite.mjs';
import { codeLineReader } from './code-lines.mjs';
import { pinTest } from './retest.mjs';
import { helperPath, newProofToken, readProof } from './proof.mjs';
import { MAX_REQUIRED_FILES, NOT_SHOWN, testState } from './judged.mjs';
import { aboutItem, citesName, handlerRanges, knownRanges, overlaps, sqlRanges } from './relate.mjs';
import { validateReview } from './schema.mjs';
import { describeGroup, groupProblems } from './problems.mjs';

export const MAX_REPRODUCTIONS = 20;
export const REPRODUCTION_TIMEOUT_MS = 120_000;
const MAX_ERRORS_SHOWN = 10;

export const agentDir = (out) => path.join(out, 'agent');
export const briefPath = (out) => path.join(agentDir(out), 'brief.md');
export const findingsPath = (out) => path.join(agentDir(out), 'findings.json');
export const reviewMetaPath = (out) => path.join(agentDir(out), 'review-meta.json');
export const awaitingReason = (out) => `Waiting for the expert review: have your coding assistant follow ${briefPath(out)} and write ${findingsPath(out)}, then run vsg report`;

// Review evidence is tied to the product source tree, while test files and generated build/output folders remain usable during the
// manual review loop (core/scope.mjs says which folders are build output). What counts as a test file is the inventory's own rule, so
// nothing that can hold an inventory item is left out; database SQL is always kept, because the inventory reads it wherever it sits.
// The identity includes the real repository root so an output directory cannot be replayed against another clone.
const DATABASE_SQL = /(^|\/)supabase\/.*\.sql$/i;
const isReviewedFile = (rel) => !isTestFile(rel) || DATABASE_SQL.test(rel);

/**
 * What the scan read, from the same walk: the same build folders left out for the same reasons, the same links followed. Files passed
 * over for their content or type are hashed too, so no change under the project goes unnoticed.
 */
function sourceFiles(repo, out) {
  // during a run the other checkouts were found once already
  const nested = primedScope(repo)?.nested ?? findNestedRepos(repo);
  const { files, passedOver } = walkProject(repo, { nested, out: out ? path.resolve(out) : null });
  const dropped = passedOver.filter((entry) => entry.dropped).map((entry) => entry.path);
  return [...files, ...dropped].filter(isReviewedFile).sort().map((rel) => [rel, path.join(repo, rel)]);
}

// Files are hashed in pieces, so size never matters for memory. Above this size only the first 1 MiB, the size and the time of the last
// change go into the hash: reading gigabytes of media twice per run would add time and prove nothing about the source code.
const FULL_HASH_BYTES = 16 * 1024 * 1024;
const LARGE_HEAD_BYTES = 1024 * 1024;

/**
 * Feeds one file into the given hashes. A file that cannot be opened or read (permissions, a lock, deleted meanwhile) is recorded as
 * "unreadable" instead of ending the run. Only regular files are opened.
 */
function hashFile(file, hashes) {
  const add = (data) => { for (const h of hashes) h.update(data); };
  let fd;
  try {
    const stat = fs.statSync(file);
    if (!stat.isFile()) { add('not a regular file'); return; }
    fd = fs.openSync(file, 'r');
    const large = stat.size > FULL_HASH_BYTES;
    const buffer = Buffer.alloc(64 * 1024);
    let left = large ? LARGE_HEAD_BYTES : Infinity;
    while (left > 0) {
      const read = fs.readSync(fd, buffer, 0, Math.min(buffer.length, left), null);
      if (!read) break;
      add(buffer.subarray(0, read));
      left -= read;
    }
    if (large) add(`large file: ${stat.size} bytes, changed ${stat.mtimeMs}`);
  } catch {
    add('unreadable');
  } finally {
    if (fd !== undefined) fs.closeSync(fd);
  }
}

export const POLICY_FILES = ['vsg.accept.json', 'vsg.config.json'];

/** Hash of each policy file as it is now (null when the file does not exist). */
export function policyHashes(repo) {
  const out = {};
  for (const name of POLICY_FILES) {
    try { out[name] = crypto.createHash('sha256').update(fs.readFileSync(path.join(repo, name))).digest('hex'); } catch { out[name] = null; }
  }
  return out;
}

/** Returns the source, policy and run identity captured when a deep or release run writes the brief. */
export function reviewIdentity(repo, runId, out) {
  const root = fs.realpathSync(repo);
  const hash = crypto.createHash('sha256');
  const files = sourceFiles(root, out);
  const fileHashes = {};
  for (const [rel, file] of files) {
    const own = crypto.createHash('sha256');
    hash.update(rel);
    hash.update('\0');
    hashFile(file, [hash, own]);
    hash.update('\0');
    fileHashes[rel] = own.digest('hex').slice(0, 16);
  }
  return { schemaVersion: 2, runId: String(runId ?? ''), repo: root, sourceHash: hash.digest('hex'), fileCount: files.length, policy: policyHashes(root), files: fileHashes };
}

const shortHash = (file) => {
  const h = crypto.createHash('sha256');
  hashFile(file, [h]);
  return h.digest('hex').slice(0, 16);
};

/** Hashes of the files that hold an inventory item, checked again on top of the source hash. */
export function itemFileHashes(repo, items) {
  const names = [...new Set(items.map((i) => i.file).filter(Boolean))].sort();
  return Object.fromEntries(names.map((name) => [name, shortHash(path.join(repo, name))]));
}

/**
 * A digest of what VSG's own checks found, recorded when the brief is written. It makes an edited or emptied findings.json visible to
 * vsg report. Only fields that a later report does not change go in.
 */
export function ownDigest(findings) {
  const rows = findings.filter((f) => f.check !== 'agent-review')
    .map((f) => JSON.stringify([f.fingerprint, f.check, f.category, f.severity, f.confidence, f.unverified === true, f.subject ?? '', f.location?.file ?? '']))
    .sort();
  return crypto.createHash('sha256').update(rows.join('\n')).digest('hex');
}

/** The user's own settings file, outside every project. */
export const userSettingsPath = () => path.join(vsgHome(), 'settings.json');

/** What the project's own vsg.config.json asks for and VSG does not do. Each is said wherever the review is missing. */
export function reviewNotices(repo) {
  let config;
  try { config = loadConfig(repo); } catch { return []; }
  const notices = [];
  if (config.agentReview.command) notices.push(`vsg.config.json in this project names a review command. VSG did not run it, because a file in the project must not decide what runs on your computer. If you trust it, give it yourself with vsg deep --agent-command "<command>", or put it in ${userSettingsPath()}`);
  if (config.requiredChecks.remove.some((r) => r.check === 'agent-review')) notices.push('vsg.config.json asks to skip the expert review. VSG ignored that, because a Deep check without the review is not a Deep check. For the Quick level, run vsg scan');
  return notices;
}

/** Source files that differ between two review identities, for the "changed since your last review" note in the brief. */
export function changedFiles(previous, current) {
  if (!previous?.files || !current?.files) return null;
  const names = new Set([...Object.keys(previous.files), ...Object.keys(current.files)]);
  return [...names].filter((n) => previous.files[n] !== current.files[n]).sort();
}

export function readReviewMeta(out) {
  try { return JSON.parse(fs.readFileSync(reviewMetaPath(out), 'utf8')); } catch { return null; }
}

/** Keeps prior user findings recoverable when a fresh deep/release run starts. */
export function rotateFindings(out) {
  const file = findingsPath(out);
  if (!fs.existsSync(file)) return null;
  const dir = agentDir(out);
  let target = path.join(dir, 'findings.previous.json');
  let n = 1;
  while (fs.existsSync(target)) target = path.join(dir, `findings.previous.${n++}.json`);
  fs.renameSync(file, target);
  return target;
}

/** Returns a short reason when review evidence belongs to another repo or source snapshot. */
export function reviewIdentityError({ repo, out }) {
  const metaFile = reviewMetaPath(out);
  let meta;
  try { meta = JSON.parse(fs.readFileSync(metaFile, 'utf8')); } catch (e) {
    return e.code === 'ENOENT' ? `No review identity was recorded at ${metaFile}. Run vsg deep again.` : `${metaFile} is not valid review identity JSON. Run vsg deep again.`;
  }
  if (!meta || ![1, 2].includes(meta.schemaVersion) || typeof meta.runId !== 'string' || !meta.runId || typeof meta.repo !== 'string' || !meta.repo || typeof meta.sourceHash !== 'string' || !meta.sourceHash) {
    return 'The review identity is incomplete. Run vsg deep again.';
  }
  if (meta.schemaVersion !== 2 || !meta.policy) return 'This review was started by an older VSG. Run vsg deep again.';
  let current;
  try { current = reviewIdentity(repo, meta.runId, out); } catch (e) { return `Could not identify the current repository source: ${scrubText(e.message)}.`; }
  if (!samePath(meta.repo, current.repo)) return `The review belongs to a different project folder (${meta.repo}); current repository is ${current.repo}. Run vsg deep again.`;
  // Policy lock: the acceptance file and the configuration decide what blocks. They may not change between the brief and the report.
  const changed = POLICY_FILES.filter((name) => (meta.policy[name] ?? null) !== current.policy[name]);
  if (changed.length) {
    return `${changed.join(' and ')} changed after vsg deep wrote the brief. ${changed.length > 1 ? 'These files decide' : 'This file decides'} what VSG blocks, and only the project owner changes ${changed.length > 1 ? 'them' : 'it'}. If you are the owner and made the change, run vsg deep again. If you did not make it, undo it.`;
  }
  if (meta.sourceHash !== current.sourceHash) return 'The review belongs to an earlier version of the source: files changed after vsg deep. Run vsg deep again, then update the review.';
  const moved = Object.entries(meta.itemFiles ?? {}).find(([name, hash]) => shortHash(path.join(current.repo, name)) !== hash);
  if (moved) return 'The review belongs to an earlier version of the source: files changed after vsg deep. Run vsg deep again, then update the review.';
  return null;
}

// CWE numbers stand in for the OWASP Top 10:2025 category of each review area (mapped by the core's CWE table).
const AREA_CWE = {
  'access-control': 639, supabase: 284, payments: 602, 'webhooks-integrations': 345, 'input-handling': 74, 'secrets-config': 16,
  'ai-features': 1021, 'privacy-account-recovery': 640, 'mobile-expo': 489, 'desktop-python': 494, 'supply-chain': 829,
};
/** Said after the finding's test state in its evidence. */
export const CITED_NOTE = 'VSG checked that the cited lines exist';
export { NOT_SHOWN };
const SHOWN_ITEMS = 8;

const place = (c) => `${c.file}:${c.start}${c.end > c.start ? `-${c.end}` : ''}`;
const clean = (s, n) => scrubText(String(s ?? '')).replace(/\s+/g, ' ').trim().slice(0, n);
const flat = (s) => String(s).trim().replace(/\s+/g, ' ');
const posix = (p) => p.split(path.sep).join('/');
const inside = (root, p) => { const r = path.relative(root, p); return r !== '' && !r.startsWith('..') && !path.isAbsolute(r); };

/** Checks that a reproduction's test file is a real file inside the project. Returns null or a reason. */
function testFileProblem(repo, realRepo, file) {
  const abs = path.resolve(repo, file);
  if (!inside(repo, abs)) return `${file} is outside the project`;
  let stat;
  try { stat = fs.statSync(abs); } catch { return `${file} does not exist in the project`; }
  if (!stat.isFile()) return `${file} is not a file`;
  try { if (!inside(realRepo, fs.realpathSync(abs))) return `${file} resolves outside the project`; } catch { return `${file} cannot be read`; }
  return null;
}

/** A file named in a hint: relative to the project folder when it is inside it (.vsg/agent/findings.json), the full path otherwise. */
export const shownPath = (repo, file) => (inside(path.resolve(repo), path.resolve(file)) ? posix(path.relative(path.resolve(repo), path.resolve(file))) : file);

/**
 * Notes that are not findings. They never change a status or the verdict, so a bad one is left out and counted, not rejected.
 */
function readObservations(repo, list, items, reviewed) {
  const accepted = [];
  const leftOut = [];
  for (const o of list ?? []) {
    if (!items.has(o.item)) { leftOut.push(`"${clean(o.item, 120)}" is not an item in the inventory`); continue; }
    const entry = { item: cleanLine(o.item), title: clean(o.title, 200), note: clean(o.note, 600) };
    if (o.citation !== undefined) {
      const { cited, problems } = checkTokens(repo, [o.citation], reviewed);
      if (problems.length) leftOut.push(`a citation was left off "${clean(o.title, 80)}": ${problems[0]}`);
      else entry.where = `${cited[0].file}:${cited[0].start}${cited[0].end > cited[0].start ? `-${cited[0].end}` : ''}`;
    }
    accepted.push(entry);
  }
  return { items: accepted, leftOut };
}

/** The entry a message about the file's shape is about, with its item so that it can be found: "dispositions[3] (route:GET /x)". */
function entryAt(doc, why) {
  const m = /^(findings|dispositions|observations)\[(\d+)\]/.exec(why);
  if (!m) return '';
  const item = doc?.[m[1]]?.[Number(m[2])]?.item;
  return typeof item === 'string' ? `${m[0]} (${clean(item, 120)})` : m[0];
}

/** Checks every token. Returns { cited: [{ file, start, end }], problems: [string] }. */
function checkTokens(repo, tokens, reviewed) {
  const cited = [];
  const problems = [];
  for (const token of tokens ?? []) {
    const r = checkCitation(repo, token);
    if (!r.ok) { problems.push(`citation ${clean(token, 90)} was rejected: ${clean(r.reason, 200)}`); continue; }
    const file = path.posix.normalize(r.file);
    if (!reviewed.has(file) || isTestFile(file)) problems.push(`citation ${clean(token, 90)} was rejected: ${clean(file, 200)} is not part of the reviewed source (dependencies, test files, build output and VSG's own output do not count)`);
    else cited.push({ file, start: r.start, end: r.end });
  }
  return { cited, problems };
}

/** Node's own warnings say nothing about the flaw and would crowd out the lines that do. */
const NODE_WARNING = /^\(node:\d+\) |^\(Use `node[^`]*--trace-|MODULE_TYPELESS|ExperimentalWarning|^Reparsing as ES module because |^To eliminate this warning, add /;
const withoutNodeWarnings = (text) => String(text ?? '').split('\n').filter((l) => !NODE_WARNING.test(l)).join('\n');

export async function reproduce(f, run) {
  const r = f.reproduction;
  if (r.type !== 'test') return { state: 'unreproduced', reason: 'The assistant gave no reproduction test.' };
  if (run.budget.left <= 0) return { state: 'did-not-run', reason: `Not run: only ${MAX_REPRODUCTIONS} reproduction commands run per review, most severe first.` };
  run.budget.left--;
  // One fresh token per command. The outcome is read from the proof line only, never from the exit code.
  const token = newProofToken();
  const res = await runCommandString(run.runProcess, r.command, {
    repo: run.repo, timeoutMs: REPRODUCTION_TIMEOUT_MS, extraEnv: { CI: '1', VSG_PROOF_TOKEN: token, VSG_PROOF_HELPER: helperPath }, env: run.env,
  });
  const base = { command: r.command, durationMs: res.durationMs ?? 0 };
  if (res.status !== 'ran') {
    return { ...base, state: 'did-not-run', reason: res.notRunnable ? `Reproduction did not run: the command was ${res.reason}.` : `Reproduction did not run: the command did not finish (${res.reason}).` };
  }
  const tail = tailOf(withoutNodeWarnings(res.stdout), withoutNodeWarnings(res.stderr), 25).split(token).join('<proof token>');
  const outcome = readProof(`${res.stdout ?? ''}\n${res.stderr ?? ''}`, token);
  if (outcome === 'reproduced') return { ...base, state: 'reproduced', exitCode: res.exitCode, tail, reason: 'A command your assistant wrote printed the proof line with this run\'s proof token.' };
  if (outcome === 'not-reproduced') return { ...base, state: 'not-reproduced', exitCode: res.exitCode, tail, reason: `${NOT_SHOWN}: the flaw may be fixed, or the test may be wrong.` };
  return {
    ...base, state: 'did-not-run', exitCode: res.exitCode, tail,
    reason: `Reproduction did not run: the command exited with code ${res.exitCode} without reporting an outcome through the proof helper, so it cannot confirm the finding. A crash, a syntax error or a missing import ends up here.`,
  };
}

/**
 * Reads and checks the review for one run against `inventory` (from buildInventory).
 * Returns { status: 'not_run', reason, awaiting? } or
 * { status: 'ran', reason, findings, evidence, areas, toolVersion, dataVersions } where `areas` is one coverage entry per review area.
 * `ownFindings` are the open findings of VSG's own checks in this run; a disposition may point at one instead of repeating it.
 * `runProcess` is the safe runner; `env` lets tests control PATH lookup.
 */
export async function ingestReview(options) {
  const res = await ingest(options);
  if (res.status === 'not_run') {
    const notices = reviewNotices(options.repo);
    if (notices.length) res.reason = [res.reason, ...notices].join('. ');
  }
  return res;
}

async function ingest({ repo, out, inventory, ownFindings = [], runProcess, env, note = () => {} }) {
  const file = findingsPath(out);
  if (!fs.existsSync(file)) return { status: 'not_run', reason: awaitingReason(out), awaiting: true };
  const reviewName = shownPath(repo, file);
  let doc;
  try { doc = JSON.parse(fs.readFileSync(file, 'utf8')); } catch (e) {
    const why = `${reviewName} is not valid JSON (${clean(e.message, 120)}).`;
    return { status: 'not_run', reason: `${why} Fix it, then run vsg report.`, problems: [{ at: '', why }] };
  }
  const { errors } = validateReview(doc);
  if (errors.length) {
    const problems = errors.map((why) => ({ at: entryAt(doc, why), why }));
    const groups = groupProblems(problems);
    const more = groups.length > MAX_ERRORS_SHOWN ? ` (and ${groups.length - MAX_ERRORS_SHOWN} more kinds of problem)` : '';
    return { status: 'not_run', reason: `${reviewName} was rejected: ${groups.slice(0, MAX_ERRORS_SHOWN).map(describeGroup).join('; ')}${more}. Fix the file, then run vsg report`, problems };
  }
  if (!inventory || !Array.isArray(inventory.items)) return { status: 'not_run', reason: 'The inventory could not be built, so the review cannot be checked. Run vsg deep again.' };

  if (readReviewMeta(out)?.ownDigest !== ownDigest(ownFindings)) {
    return { status: 'not_run', reason: `${path.join(out, 'findings.json')} no longer holds what vsg deep found: it was changed, or it was written by an older VSG. Run vsg deep again, then update the review` };
  }

  const realRepo = fs.realpathSync(repo);
  const reviewed = new Set(sourceFiles(realRepo, out).map(([rel]) => rel));
  const items = new Map(inventory.items.map((i) => [i.id, i]));

  const ranges = new Map(); // item id -> the item's own line ranges
  const ownLines = (item) => {
    if (!ranges.has(item.id)) ranges.set(item.id, handlerRanges(realRepo, item));
    return ranges.get(item.id);
  };
  const known = (item, c) => c.file === item.file && overlaps(c, knownRanges(realRepo, item));
  // Where a table known only from the code is used: the statement the inventory points at, or any other .from('name') call.
  const usesIt = (item, c) => known(item, c) || citesName(realRepo, c, item, true);
  /** Null when the citations show the item's own code, else what is missing. */
  const citationProblem = (item, cited) => {
    if (item.kind === 'route' || item.kind === 'action') {
      const mine = cited.filter((c) => c.file === item.file);
      if (!mine.length) return `at least one citation must come from the item's own file (${item.file})`;
      return mine.some((c) => overlaps(c, ownLines(item))) ? null : `at least one citation must show the handler's own lines (${item.file}, from line ${item.line}), not only imports or other code`;
    }
    if ((item.kind === 'table' || item.kind === 'bucket') && item.detail?.source) {
      const shown = item.detail.source === 'code' && item.kind === 'table' ? cited.some((c) => usesIt(item, c))
        : cited.some((c) => known(item, c) || (c.file === item.detail.schemaFile && citesName(realRepo, c, item)));
      return shown ? null : `at least one citation must show where this ${item.kind} is known from (${item.file}, line ${item.line})`;
    }
    if (item.kind === 'table' || item.kind === 'bucket') {
      return cited.some((c) => DATABASE_SQL.test(c.file) && overlaps(c, sqlRanges(realRepo, c.file, item))) ? null
        : `at least one citation must show a statement about this ${item.kind} in a SQL migration under supabase/`;
    }
    const files = item.detail?.files;
    if (files?.length && !cited.some((c) => files.includes(c.file))) return `at least one citation must come from a file this item names (for example ${files[0]})`;
    return null;
  };
  const codeLines = codeLineReader(realRepo);
  // 1. Findings: accepted or rejected one by one.
  const accepted = [];
  const rejected = [];
  const identities = new Set();
  const own = new Map(ownFindings.filter((f) => f.check !== 'agent-review' && f.status !== 'accepted').map((f) => [f.id, f]));
  doc.findings.forEach((f, index) => {
    const problems = [];
    const item = items.get(f.item);
    if (!item) problems.push(`"${clean(f.item, 120)}" is not an item in the inventory`);
    else if (item.kind === 'env') problems.push('a finding must name a route, action, table, bucket or area item, not an environment variable name');
    const { cited, problems: citeProblems } = checkTokens(repo, f.citations, reviewed);
    problems.push(...citeProblems);
    if (f.relatedTo !== undefined && !own.has(f.relatedTo)) problems.push(`relatedTo ${clean(f.relatedTo, 20)} is not an open finding of VSG's own checks in this run`);
    // Other items the same flaw passes through: each one is shown by its own code, or the finding does not stand.
    const also = [];
    for (const extra of f.alsoAffects ?? []) {
      const other = items.get(extra.item);
      const name = clean(extra.item, 120);
      if (!other?.review || other.id === f.item) { problems.push(`alsoAffects names "${name}", which is ${other?.id === f.item ? "the finding's own item" : 'not an item to review in the inventory'}`); continue; }
      const checked = checkTokens(repo, [extra.citation], reviewed);
      problems.push(...checked.problems);
      const missing = checked.problems.length ? null : citationProblem(other, checked.cited);
      if (missing) problems.push(`alsoAffects ${name}: ${missing}`);
      else if (checked.cited.length) also.push({ item: other.id, cited: checked.cited[0] });
    }
    if (f.reproduction.type === 'test') { const p = testFileProblem(repo, realRepo, f.reproduction.testFile); if (p) problems.push(`test file: ${p}`); }
    const identity = `${f.area}|${f.item}|${f.weakness}`;
    if (!problems.length && identities.has(identity)) problems.push('another finding in this file already reports the same weakness class for the same item and area: merge them');
    if (problems.length) rejected.push({ id: f.id, index, title: clean(f.title, 160), problems });
    else { identities.add(identity); accepted.push({ index, f, item, cited, also }); }
  });
  const acceptedById = new Map(accepted.map((a) => [a.f.id, a]));
  const findingItems = new Set(accepted.flatMap((a) => [a.f.item, ...a.also.map((x) => x.item)]));
  const passesThrough = (a, id) => a.also.some((x) => x.item === id);
  const whyRefused = (id) => {
    const r = rejected.find((x) => x.id === id);
    return r ? `finding ${clean(id, 20)} was rejected: ${r.problems.join('; ')}` : `finding ${clean(id, 20)} is not an accepted finding in this file (no finding has that id)`;
  };

  // 2. Dispositions: accepted or rejected one by one. Every reviewable item must end up accounted for.
  // A finding answers for an item only when it points at that item's own code. A finding about a table or bucket no SQL creates
  // may also point at any code that names it.
  const shows = (a) => !citationProblem(a.item, a.cited) || (Boolean(a.item.detail?.source) && a.cited.some((c) => citesName(realRepo, c, a.item)));
  const findingFiles = new Set(accepted.flatMap((a) => [...a.cited, ...a.also.map((x) => x.cited)].map((c) => c.file)));
  // One entry-point item stands for every handler in its files, so each file has to be cited or covered by a finding.
  const uncovered = (item, files) => {
    if (item.kind !== 'area' || !item.name.startsWith('entry-points')) return null;
    const missing = (item.detail?.files ?? []).slice(0, MAX_REQUIRED_FILES).filter((f) => !files.has(f) && !findingFiles.has(f));
    return missing.length ? `every file this item names must be cited in this entry or by a finding; missing: ${missing.slice(0, 5).join(', ')}${missing.length > 5 ? ` and ${missing.length - 5} more` : ''}` : null;
  };

  const accounted = new Map(); // item id -> how
  const areaFindings = {}; // area item id -> the finding ids its has_findings entry lists
  const rejectedDispositions = [];
  const seen = new Set();
  doc.dispositions.forEach((d, index) => {
    const problems = [];
    const item = items.get(d.item);
    if (!item) problems.push('this is not an item in the inventory');
    else if (!item.review) problems.push('this item needs no disposition');
    else if (seen.has(d.item)) problems.push('this item already has a disposition earlier in the file');
    if (item?.review) seen.add(d.item);
    const covered = new Set(); // files this entry itself shows
    if (!problems.length) {
      if (d.status === 'has_findings') {
        // A whole-app question with problems that are filed on other items: it says where, and is never counted as protected.
        if (item.kind !== 'area') problems.push(`"has_findings" is only for area: items. For a ${item.kind} with a problem use status "finding" and file the finding on it`);
        else {
          if (d.citations?.length || item.detail?.files?.length) {
            const { cited, problems: citeProblems } = checkTokens(repo, d.citations, reviewed);
            problems.push(...citeProblems);
            for (const c of cited) covered.add(c.file);
            const missing = citeProblems.length ? null : citationProblem(item, cited);
            if (missing) problems.push(missing);
          }
          for (const id of d.findings) {
            const o = /^VSG-/.test(id) ? own.get(id) : null;
            if (o) covered.add(o.location?.file);
            else if (/^VSG-/.test(id)) problems.push(`${clean(id, 20)} is not an open finding of VSG's own checks in this run`);
            else if (!acceptedById.has(id)) problems.push(whyRefused(id));
          }
        }
      } else if (d.status === 'finding') {
        if (d.citations) {
          const { cited, problems: citeProblems } = checkTokens(repo, d.citations, reviewed);
          problems.push(...citeProblems);
          for (const c of cited) covered.add(c.file);
        }
        let shown = false;
        for (const id of d.findings) {
          // A problem VSG's own checks already reported for this item is named by its VSG id instead of being written up again.
          if (/^VSG-/.test(id)) {
            const o = own.get(id);
            if (!o) problems.push(`${clean(id, 20)} is not an open finding of VSG's own checks in this run`);
            else if (!aboutItem(item, o, inventory.items)) problems.push(`${id} is about ${clean(o.location?.file ?? 'something else', 200)}, not this item${item.file ? `'s file (${item.file})` : ''}: it is a finding about something else`);
            else { shown = true; covered.add(o.location?.file); }
            continue;
          }
          const a = acceptedById.get(id);
          if (!a) problems.push(whyRefused(id));
          else if (passesThrough(a, d.item)) shown = true;
          else if (a.f.item !== d.item) problems.push(`finding ${id} names a different item (${clean(a.f.item, 120)})${item.kind === 'area' ? '. For a whole-app question whose problems are filed on other items, use status "has_findings"' : ''}`);
          else shown ||= shows(a);
        }
        if (!problems.length && !shown) problems.push(`none of its findings cites this item's own code: ${citationProblem(item, []) ?? 'cite it'}`);
      } else {
        const marked = { protected: 'protected', not_applicable: 'not applicable', not_checkable: 'not checkable' }[d.status];
        const codeOnly = item.kind === 'table' && item.detail?.source === 'code';
        if (d.status === 'protected' && codeOnly) problems.push('this table is known only from the code that reads it, so the rules that protect it are not in the project and cannot be checked: use status "not_checkable" with a reason, or report a finding');
        if (d.status === 'not_checkable' && !codeOnly) problems.push('"not_checkable" is only for a table known from nothing but the code that reads it');
        const wanted = item.kind === 'area' ? 'has_findings' : 'finding';
        const inOwnFiles = item.detail?.files?.length ? accepted.find((a) => a.f.item !== d.item && !passesThrough(a, d.item) && a.cited.some((c) => item.detail.files.includes(c.file))) : null;
        if (findingItems.has(d.item)) problems.push(`the item is marked ${marked} but an accepted finding names it: use status "finding"`);
        else if (inOwnFiles) problems.push(`the item is marked ${marked} but finding ${inOwnFiles.f.id} cites one of this item's own files: use status "has_findings" and list the finding ids`);
        // A must-fix of VSG's own rules out every "nothing wrong here" answer; a finding of any rating rules out "protected" and "not applicable".
        const about = [...own.values()].filter((o) => aboutItem(item, o, inventory.items));
        const blocker = about.find((o) => o.blocking) ?? (d.status === 'not_checkable' ? undefined : about[0]);
        if (blocker) problems.push(`VSG's own ${blocker.blocking ? 'must-fix' : 'finding'} ${blocker.id} is open about this item, so it cannot be marked ${marked}: use status "${wanted}" with that id`);
        if (d.status === 'not_applicable' && item.kind !== 'area') {
          problems.push(`${item.kind === 'action' ? 'an' : 'a'} ${item.kind} that exists is never "not applicable": ${codeOnly ? 'use status "not_checkable"' : 'use "protected" with a note that says why it is safe (for example, public on purpose and returning nothing private)'}`);
        } else if (d.citations?.length || item.detail?.files?.length) {
          const { cited, problems: citeProblems } = checkTokens(repo, d.citations, reviewed);
          problems.push(...citeProblems);
          for (const c of cited) covered.add(c.file);
          // a code-only table marked "protected" is already refused above
          const missing = citeProblems.length || (codeOnly && d.status === 'protected') ? null : citationProblem(item, cited);
          if (missing) problems.push(missing);
          else if (d.status === 'protected' && !citeProblems.length && !codeOnly) {
            // "protected" has to point at code: a blank line, or a comment that says it is safe, shows nothing
            const code = cited.flatMap(codeLines);
            if (!code.length) problems.push('the cited lines are only blank lines or comments, which protect nothing: cite the line of code that does');
            else if (citationProblem(item, code)) problems.push(`the cited lines that hold code are not enough (blank lines and comments do not count): ${citationProblem(item, code)}`);
          }
        }
      }
      const left = problems.length ? null : uncovered(item, covered);
      if (left) problems.push(left);
    }
    if (problems.length) rejectedDispositions.push({ item: clean(d.item, 200), index, status: d.status, problems });
    else {
      accounted.set(d.item, d.status);
      if (d.status === 'has_findings') areaFindings[d.item] = d.findings.map((x) => clean(x, 20));
    }
  });
  // An accepted finding that shows the item's code accounts for it even when the disposition line is missing. A review with no
  // dispositions at all never does: it says nothing about what was reviewed.
  if (doc.dispositions.length) {
    for (const a of accepted) {
      if (a.item.review && !accounted.has(a.item.id) && !seen.has(a.item.id) && shows(a) && !uncovered(a.item, new Set())) accounted.set(a.item.id, 'finding');
      for (const x of a.also) if (!accounted.has(x.item) && !seen.has(x.item) && !uncovered(items.get(x.item), new Set())) accounted.set(x.item, 'finding');
    }
  }

  // 3. Coverage: one entry per review area that has at least one item to review.
  const reviewable = inventory.items.filter((i) => i.review);
  const whyNot = new Map(rejectedDispositions.map((r) => [r.item, r.problems[0]]));
  const areaNames = [...new Set(reviewable.flatMap((i) => i.areas ?? []))].sort();
  const areas = areaNames.map((area) => {
    const inArea = reviewable.filter((i) => (i.areas ?? []).includes(area));
    const open = inArea.filter((i) => !accounted.has(i.id));
    const entry = { id: `review:${area}`, status: 'ran', reason: '', required: true, degraded: false, toolVersion: null, dataVersions: { items: `${inArea.length - open.length} of ${inArea.length} accounted for` }, durationMs: 0 };
    // Which items this review answered for: the retest comparison needs it before it calls a review finding fixed.
    entry.accounted = inArea.filter((i) => accounted.has(i.id)).map((i) => cleanLine(i.id));
    if (inventory.truncated) {
      entry.status = 'not_run';
      entry.reason = 'The app has more than 2,000 items to review, so the inventory was cut short and the review cannot be complete.';
    } else if (open.length) {
      entry.status = 'not_run';
      const shown = open.slice(0, SHOWN_ITEMS).map((i) => (whyNot.has(i.id) ? `${i.id} (${whyNot.get(i.id)})` : i.id));
      // The numbers count the items of one group of the review, so the group is named. One item can belong to several groups.
      entry.reason = `In the ${area} part of the review, ${open.length} of its ${inArea.length} items ${open.length === 1 ? 'is' : 'are'} not accounted for: ${shown.join('; ')}${open.length > SHOWN_ITEMS ? `; and ${open.length - SHOWN_ITEMS} more` : ''}. Each needs one accepted disposition in ${reviewName}`;
    }
    return entry;
  });

  // 4. Reproductions, most severe first, so the limit never skips a Critical or High.
  const budget = { left: MAX_REPRODUCTIONS };
  const run = { runProcess, repo, env, budget };
  const results = new Map();
  for (const a of [...accepted].sort((x, y) => severityRank(y.f.severity) - severityRank(x.f.severity) || x.index - y.index)) {
    // taken before the run, so that a test cannot vouch for a version of itself that it wrote while running
    const pinned = a.f.reproduction.type === 'test' ? pinTest(repo, a.f.reproduction) : null;
    const result = await reproduce(a.f, run);
    results.set(a.index, pinned && result.state === 'reproduced' ? { ...result, pinned } : result);
    note(`review finding ${a.f.id} (${clean(a.f.title, 60)}): ${results.get(a.index).state}`);
  }

  const findings = [];
  for (const a of accepted) {
    const { f, item, cited } = a;
    const rep = results.get(a.index);
    const notShown = rep.state === 'not-reproduced';
    // A test that did not show the flaw never makes the finding count for less: a broken or unfair test looks the same as a fix.
    const header = notShown ? `${NOT_SHOWN}. ` : '';
    const state = testState({ reproduction: rep.state });
    // "Where" is what the assistant cited first. The identity follows the inventory item instead (fingerprintFile below), so a
    // reworded or re-cited finding keeps it.
    const first = cited[0];
    findings.push({
      category: 'agent-finding', tool: 'agent-review', ruleId: `${f.area}/${f.weakness}`, key: `${f.area}|${f.item}|${f.weakness}`,
      severity: f.severity,
      // The inventory item is what the finding is about. "#2" in a route id would read as a file separator, so it is respelled.
      subject: item.kind === 'action' ? f.item : f.item.replace(/ #(\d+)$/, ' ~$1'),
      // Only this run's proof token makes a finding confirmed.
      confidence: rep.state === 'reproduced' ? 'confirmed' : notShown ? 'low' : f.confidence,
      title: clean(f.title, 200),
      description: `${header}${flat(f.scenario)}`,
      impact: flat(f.impact),
      verify: flat(f.verify),
      location: { file: first.file, line: first.start },
      // An item without a file of its own (an area question) keeps one identity whatever file the finding cites.
      fingerprintFile: item.file ?? '',
      evidence: `${state}. ${CITED_NOTE}.\nCited: ${cited.map(place).join(', ')}\nReproduction: ${rep.reason}${rep.command ? `\n$ ${rep.command}\n${rep.tail ?? ''}` : ''}`.trim(),
      fix: f.fix.trim(),
      owasp: AREA_CWE[f.area] ? owaspForCwes([AREA_CWE[f.area]]) : [],
      evidenceType: 'assistant-review',
      review: {
        id: f.id, item: f.item, area: f.area, weakness: f.weakness, citations: [...f.citations], reproduction: rep.state, ...(rep.command !== undefined ? { testRan: true } : {}),
        // the test that confirmed it, kept by content: a later run may call the finding fixed only by running this same test again
        ...(rep.pinned ? { test: rep.pinned } : {}),
        ...(f.relatedTo ? { relatedTo: f.relatedTo } : {}),
        ...(a.also.length ? { alsoAffects: a.also.map((x) => ({ item: cleanLine(x.item), where: place(x.cited) })) } : {}),
      },
    });
  }
  // What was not accepted is not a finding: it is listed on its own, and the terminal says it once per cause.
  const answered = new Set(rejectedDispositions.map((r) => r.item));
  const problems = [
    ...rejected.flatMap((r) => r.problems.map((why) => ({ at: `finding ${clean(r.id, 20)}`, why }))),
    ...rejectedDispositions.flatMap((r) => r.problems.map((why) => ({ at: r.item, why }))),
    ...(inventory.truncated ? [] : reviewable.filter((i) => !accounted.has(i.id) && !answered.has(clean(i.id, 200)))
      .map((i) => ({ at: cleanLine(i.id), why: 'the review file has no entry for this item' }))),
  ];

  const count = (state) => [...results.values()].filter((r) => r.state === state).length;
  const evidence = {
    'ingest.json': {
      agent: doc.agent, accepted: accepted.length, rejected, rejectedDispositions,
      items: { toReview: reviewable.length, accountedFor: reviewable.filter((i) => accounted.has(i.id)).length },
      // Listed in the report whatever the review says, so that such a table or bucket never drops out of sight.
      noDatabaseRules: reviewable.filter((i) => (i.kind === 'table' || i.kind === 'bucket') && i.detail?.source)
        .map((i) => ({ item: cleanLine(i.id), source: i.detail.source, file: cleanLine(i.file), answer: accounted.get(i.id) ?? null })),
      filesNotRequired: reviewable.filter((i) => i.kind === 'area' && i.name.startsWith('entry-points') && (i.detail?.fileCount ?? 0) > MAX_REQUIRED_FILES)
        .map((i) => ({ item: i.id, required: MAX_REQUIRED_FILES, notRequired: i.detail.fileCount - MAX_REQUIRED_FILES })),
      dispositions: Object.fromEntries([...accounted.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))),
      areaFindings,
      observations: readObservations(repo, doc.observations, items, reviewed),
      reproductions: [...results.entries()].map(([i, r]) => ({ id: doc.findings[i].id, title: clean(doc.findings[i].title, 120), state: r.state, command: r.command, exitCode: r.exitCode, durationMs: r.durationMs, reason: r.reason })),
    },
  };
  return {
    status: 'ran', reason: '', findings, evidence, areas, problems,
    toolVersion: clean(`${doc.agent.name} ${doc.agent.version} (${doc.agent.model})`, 200),
    dataVersions: {
      review: `${accepted.length} ${accepted.length === 1 ? 'finding' : 'findings'} accepted (${count('reproduced')} reproduced, ${count('not-reproduced')} not reproduced, ${count('did-not-run')} reproductions did not run), ${rejected.length} rejected; ${evidence['ingest.json'].items.accountedFor} of ${reviewable.length} inventory items accounted for`,
    },
  };
}
