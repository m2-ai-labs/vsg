// Drives the builder's own assistant through a review (docs/review.md): a first look, the owner's rules, the reviewer in one conversation of
// four messages (with --thorough a second one beside it), what was not seen to be read, repeats and missing tests, the second look. The
// reviewer's first two messages are a plain request and "look again", so that VSG starts from no less than such a request finds. Every other part is a fresh run with its own brief. What a part answered is kept
// under <out>/agent/passes/, so an interrupted run goes on where it stopped. VSG checks every answer before it keeps it.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { detect } from '../core/detect.mjs';
import { LockError, UsageError } from '../core/errors.mjs';
import { cleanLine, scrubText } from '../core/findings.mjs';
import { runProcess as realRunner } from '../core/runner.mjs';
import { buildInventory } from '../inventory/index.mjs';
import { carriedPath } from '../checks/agent-review/index.mjs';
import { readProjectText } from '../checks/_lib/source.mjs';
import { assembleChecked, assembleReview, numberApart } from './assemble.mjs';
import { openSession, runAssistant } from './assistants.mjs';
import { carriedCounts, reachOf } from './carry.mjs';
import { AS_CHECKED, canBeRefuted, restoreOwn } from './challenge.mjs';
import { filer } from './filing.mjs';
import { agentDir, findingsPath, ingestReview, readReviewMeta, relockRules, reproduce, reviewedFiles, reviewIdentityError, rotateFindings } from './ingest.mjs';
import { digestOf } from './method.mjs';
import { isWhole, joinSeen, keptReading, openedItems, packSeen, unpackSeen, writeReading } from './opened.mjs';
import { againBrief, challengePasses, coldBrief, gapPasses, goOnBrief, mapPass, MAX_PROOFS, numberRanges, packagePass, provable, provePasses, questionsBrief, reachFor, recordBrief, repairBrief, restBrief, retryBrief, REVIEWERS, reviewPasses, sortPass, timeUpBrief } from './passes.mjs';
import { arrangeRecord, fillMissing, listCount, mergeAgain, mergeAnswers, mergeReview, ownAnswered, readChallenges, readGroups, readJsonAnswer, readMap, readPackages, readProofs, readReview, unstatedNumbers, wrongEntries } from './pass-answers.mjs';
import { databaseEngine, needsDatabase } from './proof-kind.mjs';
import { askOwner, ownerWords, questionsFor, readOwnerRules } from './rules.mjs';
import { isBusiness } from './rating.mjs';
import { proofRunner } from './proof-examples.mjs';
import { helperPath } from './proof.mjs';
import { prune, withProofs } from './proof-store.mjs';
import { identityOf } from './schema.mjs';
import { prose } from './text.mjs';
import { isSameFlaw } from '../core/twins.mjs';

const MINUTE = 60_000;
/** How long each part may take. The reviewer's messages are `first`, `again`, `questions` and `record`; `closing` is for giving what it has when one of them ran out of time. */
export const TIME_LIMITS = { map: 4 * MINUTE, first: 20 * MINUTE, again: 10 * MINUTE, questions: 10 * MINUTE, record: 6 * MINUTE, closing: 3 * MINUTE, repair: 5 * MINUTE, gap: 10 * MINUTE, sort: 5 * MINUTE, prove: 10 * MINUTE, challenge: 10 * MINUTE, packages: 8 * MINUTE };
/** Which way of reviewing the kept parts belong to. A review started with another one cannot be continued. */
export const METHOD = 10;
export const settingsPath = (out) => path.join(agentDir(out), 'review-settings.json');
export const AT_ONCE = 4;
const MAX_TRIES = 3; // the first answer and two more
const STOPS = new Set(['signin', 'limit', 'model', 'cancelled']);
/** An answer the assistant or its provider will not give. VSG never asks for it again, in the same words or in others: it says so and goes on. */
const REFUSED = new Set(['declined', 'safeguard']);
/** Without these there is no review to go on with: the assistant declines at the first look, or the first reading of the app is refused. */
const endsReview = (pass, label, r) => (pass.kind === 'map' && r.kind === 'declined') || (pass.kind === 'review' && label === 'first' && REFUSED.has(r.kind));

const passesDir = (out) => path.join(agentDir(out), 'passes');
const logsDir = (out) => path.join(agentDir(out), 'logs');
const lockDir = (out) => path.join(agentDir(out), '.review-lock');
const readJson = (file) => { try { return JSON.parse(fs.readFileSync(file, 'utf8')); } catch { return null; } };
const writeJson = (file, value) => { const temp = `${file}.${process.pid}.tmp`; fs.writeFileSync(temp, `${JSON.stringify(value, null, 1)}\n`); fs.renameSync(temp, file); };
const alive = (pid) => { try { process.kill(pid, 0); return true; } catch (e) { return e.code === 'EPERM'; } };
const minutes = (ms) => (ms < 90_000 ? ((n) => `${n} ${n === 1 ? 'second' : 'seconds'}`)(Math.max(1, Math.round(ms / 1000))) : `${Math.round(ms / MINUTE)} minutes`);

/** One review at a time in an output folder. The folder lock of a single check is held only while that check runs, so this is a lock of its own. */
export function lockReview(out) {
  const lock = lockDir(out);
  fs.mkdirSync(path.dirname(lock), { recursive: true });
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      fs.mkdirSync(lock);
      fs.writeFileSync(path.join(lock, 'pid'), String(process.pid));
      return () => fs.rmSync(lock, { recursive: true, force: true });
    } catch (e) {
      if (e.code !== 'EEXIST') throw e;
      let pid = NaN;
      let age = Infinity;
      try { age = Date.now() - fs.statSync(lock).mtimeMs; pid = Number(fs.readFileSync(path.join(lock, 'pid'), 'utf8')); } catch { /* no number yet, or damaged */ }
      if (Number.isInteger(pid) && pid > 0 ? alive(pid) : age < 10_000) throw new LockError(`Another vsg review is running for this project${pid > 0 ? ` (process ${pid})` : ''}. Wait until it has finished. If you are sure that none is running, delete ${lock}.`);
      fs.rmSync(lock, { recursive: true, force: true });
    }
  }
  throw new LockError(`Could not start: ${lock} could not be replaced. Delete it and try again.`);
}

/** Forgets the parts of an earlier review. */
export function clearPasses(out) {
  for (const dir of [passesDir(out), logsDir(out)]) fs.rmSync(dir, { recursive: true, force: true });
}

/** Says why there is nothing to go on with, or null. */
export function resumeProblem({ repo, out }) {
  if (!readReviewMeta(out) || !fs.existsSync(path.join(out, 'findings.json'))) return 'There is no review to go on with. Run vsg review without --resume.';
  if (readJson(settingsPath(out))?.method !== METHOD) return 'The earlier review was started by another version of VSG, which reviews in another way, so it cannot be continued. Run vsg review without --resume.';
  const why = reviewIdentityError({ repo, out });
  return why ? `The earlier review cannot be continued. ${why.replaceAll('vsg deep', 'vsg review')}` : null;
}

const pool = async (list, size, worker) => {
  let next = 0;
  await Promise.all(Array.from({ length: Math.min(size, list.length) }, async () => { while (next < list.length) await worker(list[next++]); }));
};
const count = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
const NOBODY = { name: 'x', version: 'x', model: 'x' };
const isSerious = (f) => f.severity === 'critical' || f.severity === 'high';
/** With at most this share of the code to look at again, one reviewer does the retest. */
const SMALL_CHANGE = 0.4;

const testsIn = (dir) => { try { return fs.readdirSync(dir).filter((f) => /\.test\.[cm]?[jt]sx?$/.test(f)).sort(); } catch { return []; } };
const PROOF_ENV = { VSG_PROOF_HELPER: helperPath, NODE_NO_WARNINGS: '1', CI: '1',
  // a package manager that starts the test runner may neither fetch another version of itself nor install anything on the way
  npm_config_manage_package_manager_versions: 'false', npm_config_verify_deps_before_run: 'false', COREPACK_ENABLE_DOWNLOAD_PROMPT: '0', COREPACK_ENABLE_NETWORK: '0' };
const DOING = { read: (t) => `reading ${t}`, search: (t) => `searching for ${t}`, test: () => 'running a test', write: (t) => `writing ${t}`, command: () => 'reading', helper: () => 'a helper is reading', other: () => 'thinking' };

/**
 * Runs every part that has no kept answer yet and writes <out>/agent/findings.json.
 * `found` is the assistant (chooseAssistant), `say` prints a line, `board` shows what each part is doing (cli/board.mjs), `ask` asks the
 * owner one question (cli/ask.mjs) and is null when nobody can answer. `thorough` has two reviewers side by side, `fast` leaves the questions out. `limits` lets tests shorten
 * the time limits. Returns { stopped: null | { kind, reason }, written, unfinished, proofs: [test files] }.
 */
export async function runReview(options) {
  const repo = path.resolve(options.repo);
  const res = await withProofs({ repo, out: options.out, folder: proofRunner(repo).folder }, () => review({ ...options, repo }));
  // a review that goes on later still needs what is there
  if (res.written && !res.stopped && !res.unfinished.length) prune(options.out, [findingsPath(options.out), path.join(options.out, 'findings.json'), path.join(options.out, 'raw', 'compare', 'earlier-run.json')].map((f) => { try { return fs.readFileSync(f, 'utf8'); } catch { return ''; } }));
  return res;
}

async function review({ repo, out, found, model = null, say, board = null, signal, offline = false, thorough = false, fast = false, ask = null, runProcess = realRunner, limits: given = {} }) {
  const started = Date.now();
  for (const dir of [passesDir(out), logsDir(out)]) fs.mkdirSync(dir, { recursive: true });
  const core = readJson(path.join(out, 'findings.json'));
  if (!core) throw new UsageError(`The results in ${out} cannot be read. Run vsg review again without --resume.`);
  const detection = detect(repo);
  const inventory = { ...buildInventory({ repo, detection, out }), sourceHash: readReviewMeta(out)?.sourceHash };
  const reviewable = inventory.items.filter((i) => i.review);
  const limits = { ...TIME_LIMITS, ...given };
  const setAside = readJson(path.join(out, 'raw', 'agent-review', 'set-aside.json'));
  const known = new Set(core.findings.map((f) => f.fingerprint));
  restoreOwn(core.findings, { [AS_CHECKED]: readJson(path.join(out, 'raw', 'agent-review', AS_CHECKED)) });
  const own = [...core.findings, ...(Array.isArray(setAside) ? setAside.filter((f) => !known.has(f.fingerprint)) : [])].filter((f) => f.check !== 'agent-review');
  const openOwn = own.filter((f) => f.status !== 'accepted');
  const questions = openOwn.filter(canBeRefuted);
  /** The must-fix findings VSG decided from the code itself. */
  const decided = openOwn.filter((o) => o.blocking && !canBeRefuted(o));
  const reach = reachFor({ repo, out });
  const runner = proofRunner(repo);
  const engine = databaseEngine(repo, runner.home);
  const runId = readReviewMeta(out).runId;
  const codex = found.assistant.id === 'codex';
  const wasOpened = openedItems(repo);
  const carried = readJson(carriedPath(out));
  const keep = carried ? renumber(carried) : null;
  const reading = { runId, basis: 'log', files: 0, sentBack: 0, items: { ...keptReading(keep).items } };
  const check = async (doc) => (await ingestReview({ repo, out, inventory, ownFindings: own, runProcess, check: { doc, reading } })).problems ?? [];
  const undecided = new Map(); // finding id -> a test that ran and could not decide
  const states = new Map(); // finding id -> what its test showed when VSG ran it
  let family = new Map(); // finding id -> the ids of the findings folded into it, its own first
  const RANK = ['reproduced', 'shown-on-copy', 'not-reproduced', 'inconclusive'];
  const stateOf = (id) => { const all = (family.get(id) ?? [id]).map((x) => states.get(x)); return RANK.find((s) => all.includes(s)) ?? 'unreproduced'; };
  const proven = (id) => stateOf(id) === 'reproduced';
  const record = [];
  const unfinished = [];
  const cuts = [];
  let stopped = null;
  // every part says which assistant and model answered it: a review can be finished with another one than it was started with
  const by = (m) => ({ assistant: found.assistant.name, version: found.version, model: m ?? model ?? 'not stated by the assistant' });

  // ---- one run of the assistant ----
  /** Where the tests of one part leave their numbers while they run: each part has a folder of its own, because parts run side by side. */
  const runningIn = (pass) => path.join(out, 'agent', 'running', pass.id);
  const progress = new Map(); // part id -> what it opened and tested so far, over all its turns
  const start = async (pass, entry, { brief = pass.brief, write = null, timeoutMs = limits[pass.kind], label = '', session = null } = {}) => {
    const n = ++entry.attempts;
    const suffix = `${pass.id}${label ? `-${label}` : ''}`;
    fs.writeFileSync(path.join(passesDir(out), `${suffix}.brief.md`), brief);
    if (!progress.has(pass.id)) progress.set(pass.id, { seen: new Set(), tests: 0 });
    const done = progress.get(pass.id);
    board?.update(pass.id, { title: pass.title, doing: 'starting' });
    const logFile = path.join(logsDir(out), `${pass.id}-${n}.log`);
    const onEvent = (e) => {
      if (e.kind === 'read' && e.text !== 'a file') done.seen.add(e.text);
      if (e.kind === 'test') done.tests++;
      board?.update(pass.id, { doing: DOING[e.kind](cleanLine(e.text).slice(0, 80)), files: done.seen.size, tests: done.tests, ...(done.problems ? { problems: done.problems } : {}) });
    };
    const r = session ? await session.ask(brief, { timeoutMs, logFile, onEvent })
      : await runAssistant(found, { repo, brief, model, write, signal, runProcess, timeoutMs, answerFile: path.join(passesDir(out), `${pass.id}.answer.txt`), logFile, extraEnv: write ? PROOF_ENV : {}, running: runningIn(pass), onEvent });
    board?.close(pass.id);
    entry.ms += r.ms;
    if (label) (entry.parts ??= []).push({ label, ms: r.ms, ...(r.used?.cost === undefined ? {} : { cost: r.used.cost }), ...(r.used?.turns ? { turns: r.used.turns } : {}) });
    if (r.used?.cost !== undefined) entry.cost = (entry.cost ?? 0) + r.used.cost; else entry.unpriced = true;
    if (r.used?.turns) entry.turns = (entry.turns ?? 0) + r.used.turns;
    if (r.used?.session && !entry.sessions?.includes(r.used.session)) entry.sessions = [...(entry.sessions ?? []), r.used.session];
    if (r.ok || r.model) Object.assign(entry, by(r.model));
    if (r.ok) {
      const moved = reviewIdentityError({ repo, out });
      if (moved) { stopped ??= { kind: 'changed', reason: moved.replaceAll('vsg deep', 'vsg review') }; return { ...r, ok: false, kind: 'changed', reason: 'the project changed while it ran' }; }
    } else if (STOPS.has(r.kind) || endsReview(pass, label, r)) halt(r);
    else if (REFUSED.has(r.kind)) {
      entry.declined = true;
      say(`${pass.title}: the assistant declined this part. VSG does not ask again and goes on.`);
      if (!cuts.some((c) => c.part === pass.title)) cuts.push({ code: 'declined', shown: 0, total: 1, part: pass.title });
      return { ...r, reason: `the assistant declined this part. ${r.reason}` };
    }
    return r;
  };
  /** Nothing more is started after this. */
  const halt = (r) => { stopped ??= { kind: r.kind, reason: r.reason, ...(r.quote ? { quote: r.quote } : {}) }; };
  const enter = (pass) => { const entry = { id: pass.id, title: pass.title, status: 'failed', attempts: 0, ms: 0, briefDigest: digestOf(pass.brief) }; record.push(entry); return entry; };
  const keptAnswer = (pass, entry) => {
    const kept = readJson(path.join(passesDir(out), `${pass.id}.json`));
    return kept?.runId === runId && kept.briefDigest === entry.briefDigest && (kept.answer || kept.texts) ? kept : null;
  };
  const spent = ({ attempts, ms, cost, unpriced, turns, sessions, parts }) => ({ attempts, ms, ...(parts ? { parts } : {}), ...(cost === undefined ? {} : { cost }), ...(unpriced ? { unpriced } : {}), ...(turns ? { turns } : {}), ...(sessions ? { sessions } : {}) });
  const store = (pass, entry, answer, more = {}) => writeJson(path.join(passesDir(out), `${pass.id}.json`), { runId, briefDigest: entry.briefDigest, ...spent(entry), by: { assistant: entry.assistant, version: entry.version, model: entry.model }, answer, ...more });
  const reuse = (entry, kept) => Object.assign(entry, spent(kept), kept.by);
  const notAccepted = (problems) => `VSG did not accept ${count(problems.length, 'thing')} in its answer, for example: ${problems[0].at ? `${problems[0].at}: ` : ''}${problems[0].why}`;
  const logProblems = (pass, entry, problems) => fs.appendFileSync(path.join(logsDir(out), `${pass.id}-${entry.attempts}.log`), scrubText(`\n--- what VSG did not accept ---\n${problems.map((p) => `${p.at}: ${p.why}`).join('\n')}\n`));

  // ---- a part with a list to answer: the first look, the sorting, the tests, the second look, the packages ----
  /** `accept(raw)` returns { value, problems }. Returns the value, or null when the part could not be finished. */
  const runPass = async (pass, accept, { write = null, quiet = false, onRefusal = null } = {}) => {
    const entry = enter(pass);
    const kept = keptAnswer(pass, entry);
    if (kept) {
      const again = await accept(kept.answer);
      if (!again.problems.length) { reuse(entry, kept); entry.status = 'done'; say(`${pass.title}: already done, kept.`); return again.value; }
    }
    if (stopped) { entry.status = 'not started'; return null; }
    say(`${pass.title}: started.`);
    let brief = pass.brief;
    let best = null;
    let earlier = null; // the answer that was sent back, whose good entries stay
    let reason = '';
    for (let attempt = 1; attempt <= MAX_TRIES; attempt++) {
      const r = await start(pass, entry, { brief, write });
      if (!r.ok) {
        reason = r.reason;
        if (REFUSED.has(r.kind)) onRefusal?.();
        if (stopped || r.kind === 'timeout' || REFUSED.has(r.kind)) break; // the same brief would end the same way again
        if (attempt < MAX_TRIES) say(`${pass.title}: ${reason}. Trying again.`);
        continue;
      }
      const parsed = readJsonAnswer(r.text);
      const partial = pass.kind !== 'sort'; // groups have no ids of their own, so that short answer is given whole
      const answer = parsed.error ? null : partial && earlier ? mergeAnswers(earlier, parsed.value) : parsed.value;
      if (answer) earlier = answer;
      const got = parsed.error ? { value: null, problems: [{ at: '', why: parsed.error }] } : await accept(answer);
      if (answer && (!best || got.problems.length <= best.problems.length)) best = { answer, ...got };
      if (!got.problems.length) break;
      if (attempt > 1 && got.problems.every((p) => p.soft)) break; // asked once more, and good enough without it
      reason = `${notAccepted(got.problems)}${r.refused.length ? ` (it was refused: ${[...new Set(r.refused)].join(', ')})` : ''}`;
      logProblems(pass, entry, got.problems);
      if (attempt < MAX_TRIES) { say(`${pass.title}: ${count(got.problems.length, 'thing')} to correct, asking again.`); brief = retryBrief(pass, earlier ? JSON.stringify(earlier) : r.text, got.problems, !(partial && earlier)); }
    }
    if (best && best.problems.every((p) => p.soft)) {
      store(pass, entry, best.answer);
      entry.status = 'done';
      say(`${pass.title}: done in ${minutes(entry.ms)}.`);
      return best.value;
    }
    entry.reason = reason;
    if (!stopped && !quiet) say(`${pass.title}: not finished. ${cleanLine(reason).slice(0, 400)}`);
    // what was right in the answer still counts; the rest stays open
    return best?.value ?? null;
  };

  // ---- a reviewer ----
  const writeFor = (pass, folders) => ({ folder: pass.folder, commands: runner.commands, closed: folders.filter((f) => f !== pass.folder), helpers: true });
  /** What a reviewer reports, checked the way the finished file is. A finding VSG could not take back into the file is a thing to correct. */
  const readReviewer = async (pass, raw) => {
    const got = readReview(repo, pass, raw, { file: filing, runner, usable });
    const problems = got.problems;
    const doc = () => assembleReview({ inventory, own: openOwn, parts: [{ findings: got.findings, rules: got.rules, items: [] }], challenges: got.settled, agent: NOBODY });
    let said = await check(doc());
    // "also affects" is VSG's own reading of the places: where it does not hold, it is left off
    const loose = said.map((p) => [/^finding (F\d+)$/.exec(p.at)?.[1], /^alsoAffects (.+?): at least one citation/.exec(p.why)?.[1]]).filter(([id, item]) => id && item);
    if (loose.length) {
      for (const [id, item] of loose) { const f = got.findings.find((x) => x.id === id); if (!f?.alsoAffects) continue; f.alsoAffects = f.alsoAffects.filter((x) => x.item !== item); if (!f.alsoAffects.length) delete f.alsoAffects; }
      said = await check(doc());
    }
    const wrong = new Set();
    for (const p of said) {
      const f = got.findings.find((x) => p.at === `finding ${x.id}`) ?? got.findings[Number(/^findings\[(\d+)\]/.exec(p.at)?.[1] ?? -1)];
      const target = /^second look at (VSG-\w+)/.exec(p.at)?.[1] ?? got.settled[Number(/^challenges\[(\d+)\]/.exec(p.at)?.[1] ?? -1)]?.target;
      if (f) { wrong.add(f.id); problems.push({ at: `problem ${Number(f.id.slice(1)) - pass.firstId + 1}`, why: p.why }); } else if (target) wrong.add(target);
    }
    return { value: { ...got, findings: got.findings.filter((f) => !wrong.has(f.id)), settled: got.settled.filter((c) => !wrong.has(c.target)) }, problems };
  };
  /**
   * What a reviewer and a part that reads what is left have in common: one conversation, or a fresh run for each message where the
   * assistant cannot go on with one, the answer VSG reads (`raw`, checked as `best`) and the corrections it asks for.
   */
  const talkWith = (pass, folders) => {
    const entry = enter(pass);
    const write = writeFor(pass, folders);
    const kept = keptAnswer(pass, entry);
    const logs = kept ? [unpackSeen(kept.seen)] : [];
    let session = null;
    const t = {
      entry, kept, raw: kept?.answer ?? null, best: null, hard: null, text: null, reason: '', read: kept?.read ?? [], problems: 0,
      /** One message. `cold` is what a run that remembers nothing gets instead of `warm`. */
      async say(warm, cold, options) {
        const alive = session?.alive === true;
        if (!alive && found.assistant.talks) { await session?.end(); session = openSession(found, { repo, model, write, runProcess, extraEnv: PROOF_ENV, running: runningIn(pass), signal }); }
        const r = await start(pass, entry, { brief: alive ? warm : cold, ...options, ...(session ? { session } : { write }) });
        if (r.log) logs.push(r.log);
        return r;
      },
      get alive() { return session?.alive === true; },
      end: async () => { await session?.end(); session = null; },
      /** What was opened: from the log, or, when the log shows nothing at all, what the reviewer says it read. */
      seen() {
        const all = joinSeen(logs);
        if (all.opened.size || all.unclear.size || all.blind || !t.read.length) return { ...all, basis: 'log' };
        const opened = new Map();
        for (const name of t.read) {
          const m = /^(.*?)(?::(\d+)(?:-(\d+))?)?$/.exec(String(name).trim().replaceAll('\\', '/').replace(/^\.\//, ''));
          const text = m && usable(m[1]) ? readProjectText(repo, m[1]) : null;
          if (text !== null) opened.set(m[1], [[Number(m[2] ?? 1), Number(m[3] ?? m[2] ?? text.split('\n').length)]]);
        }
        return { ...all, opened, basis: 'said' };
      },
      /** The things of a list the record does not show as read: { unopened, searched, unclear }. */
      left(items) {
        const seen = t.seen();
        const by = Map.groupBy(items ?? [], (i) => wasOpened.state(i, seen));
        return { unopened: by.get('unopened') ?? [], searched: by.get('searched') ?? [], unclear: by.get('unclear') ?? [] };
      },
      async take() { const got = await readReviewer(pass, t.raw); t.best = { ...got.value, problems: got.problems }; t.hard = got.problems.filter((p) => !p.soft); },
      learn(answer) { t.read = [...t.read, ...(Array.isArray(answer?.read) ? answer.read.filter((x) => typeof x === 'string') : [])].slice(0, 5000); },
      /** Asks for the entries VSG could not use, or for the whole answer when it could not be read. `adopt` turns a whole answer into `raw`. */
      async correct(adopt) {
        for (let n = 0; n < MAX_TRIES - 1 && t.hard?.length && !stopped; n++) {
          logProblems(pass, entry, t.hard);
          say(`${pass.title}: ${count(t.hard.length, 'thing')} to correct, asking again.`);
          const about = { answer: t.text ?? JSON.stringify(t.raw), entries: wrongEntries(t.raw, t.hard), problems: t.hard };
          const r = await t.say(repairBrief(pass, { ...about, warm: true }), repairBrief(pass, about), { timeoutMs: limits.repair, label: 'repair' });
          if (!r.ok) { t.reason = r.reason; return; }
          const parsed = readJsonAnswer(r.text);
          if (parsed.error) { if (!t.raw) t.text = r.text; continue; }
          t.raw = t.raw ? mergeReview(t.raw, parsed.value) : adopt(parsed.value);
          t.learn(parsed.value);
          await t.take();
        }
      },
      save: (more = {}) => store(pass, entry, t.raw, { seen: packSeen(joinSeen(logs)), read: t.read, ...more }),
    };
    return t;
  };

  /**
   * The reviewer: one conversation of four messages (docs/review.md). The first two ask in plain words and take plain words back. The third
   * asks fixed questions and names what the log does not show as read. The fourth has everything written down, and VSG counts. Returns the
   * findings with what was opened, or null.
   */
  const runReviewer = async (pass, folders) => {
    const t = talkWith(pass, folders);
    const { entry, kept } = t;
    const texts = { ...kept?.texts }; // the answers so far; "<message>-part" is what there was of one that broke off
    const steps = ['first', 'again', ...(fast ? [] : ['questions'])];
    let short = kept?.short === true;
    let sentBack = kept?.sentBack;
    let missing = [];
    const before = (kind) => steps.slice(0, steps.indexOf(kind) < 0 ? steps.length : steps.indexOf(kind) + 1).map((k) => texts[k] ?? texts[`${k}-part`]).filter(Boolean);
    const save = () => { if (t.raw || Object.keys(texts).length) t.save({ texts, short, ...(sentBack === undefined ? {} : { sentBack }) }); };
    const briefs = {
      first: () => (texts['first-part'] ? goOnBrief() : pass.brief), again: () => againBrief(pass),
      questions: () => { const left = t.left(toRead); sentBack ??= left.unopened.length + left.searched.length; return questionsBrief(pass, { inventory, questions, reach, ...left }); },
    };
    /** Sends one message and keeps its answer, or what there is of it. Returns whether there is something to go on with. */
    const send = async (kind) => {
      const brief = briefs[kind]();
      for (let attempt = 1; ; attempt++) {
        const r = await t.say(brief, coldBrief(pass, before(kind), brief), { timeoutMs: limits[kind], label: kind });
        if (r.ok && r.text.trim()) { texts[kind] = r.text; delete texts[`${kind}-part`]; return true; }
        t.reason = r.ok ? 'it gave no answer' : r.reason;
        const said = r.said?.trim();
        if (said && !r.ok) texts[`${kind}-part`] = [texts[`${kind}-part`], said].filter(Boolean).join('\n\n');
        if (stopped) return false; // a resumed review asks for this message again
        if (r.kind === 'timeout') {
          short = true;
          say(`${pass.title}: ${t.reason}. It is asked for what it has.`);
          const now = t.alive ? await t.say(timeUpBrief(), '', { timeoutMs: limits.closing, label: 'time' }) : { ok: false };
          const text = now.ok && now.text.trim() ? now.text : texts[`${kind}-part`];
          if (!text) return false;
          const tests = testsIn(path.join(repo, pass.folder)).filter((f) => !text.includes(f));
          texts[kind] = `${text}${tests.length ? `\n\nTests written so far: ${tests.map((f) => `${pass.folder}/${f}`).join(', ')}` : ''}`;
          delete texts[`${kind}-part`];
          return true;
        }
        if (REFUSED.has(r.kind)) { t.refused = true; await t.end(); return false; } // what comes next starts from what was said so far
        if (attempt > 1) return false;
        say(`${pass.title}: ${cleanLine(t.reason).slice(0, 300)}. Trying again.`);
        await t.end();
      }
    };
    const adopt = (value) => { const got = arrangeRecord(value, listCount(before())); missing = got.missing; t.total = got.count; return got.raw; };
    /** Everything it reported so far, as entries VSG can check. */
    const writeDown = async () => {
      const brief = recordBrief(pass, { questions, withOwn: fast });
      const whole = before();
      // after the assistant or a safeguard declined a part, the conversation is not taken up again: a fresh run only puts the words that are there into the form
      const cold = stopped || t.refused ? repairBrief(pass, { answer: whole.join('\n\n'), entries: null, problems: [{ why: 'The review was stopped part-way. Put every problem it had reported by then into the form.' }] }) : coldBrief(pass, whole, brief);
      if (stopped) await t.end();
      const going = stopped;
      for (let attempt = 1; attempt <= (going ? 1 : 2) && t.text === null; attempt++) {
        const r = await t.say(brief, cold, { timeoutMs: limits.record, label: 'record' });
        if (r.ok && r.text.trim()) t.text = r.text; else t.reason = r.ok ? 'it gave no answer' : r.reason;
        if (REFUSED.has(r.kind) || (stopped && !going)) break;
      }
      if (t.text === null) return;
      const parsed = readJsonAnswer(t.text);
      if (parsed.error) t.hard = [{ at: '', why: parsed.error }];
      else { t.raw = adopt(parsed.value); t.learn(parsed.value); }
      if (!t.raw && !going) await t.correct(adopt);
      if (!t.raw) return;
      if (!going) {
        // asked once, always: what was said in passing is what gets lost when a list is written down
        const answered = ownAnswered(t.raw);
        const own = decided.filter((o) => !answered.has(o.id) && !t.raw.problems.some((p) => Array.isArray(p?.covers) && p.covers.includes(o.id)));
        say(`${pass.title}: its list has ${count(t.total, 'problem')}. ${missing.length ? `${count(missing.length, 'entry', 'entries')} did not arrive. ` : ''}VSG asks whether anything is missing.`);
        const ask = restBrief({ numbers: missing, count: t.total, unstated: unstatedNumbers(t.raw), own });
        const r = await t.say(ask, coldBrief(pass, [...whole, JSON.stringify(t.raw)], ask), { timeoutMs: limits.repair, label: 'rest' });
        const rest = r.ok ? readJsonAnswer(r.text) : { error: r.reason };
        if (!rest.error) { const got = fillMissing(t.raw, rest.value, missing); t.raw = got.raw; missing = got.missing; if (got.added) { t.total = t.raw.problems.length; say(`${pass.title}: ${count(got.added, 'more entry', 'more entries')} came in.`); } }
      }
      await t.take();
      if (!going) await t.correct(adopt);
    };
    try {
      if (t.raw) { missing = t.raw.problems?.flatMap((p, n) => (p?.unwritten ? [n + 1] : [])) ?? []; await t.take(); }
      const open = steps.filter((k) => !texts[k]);
      if (open.length && stopped && !kept) { entry.status = 'not started'; return null; }
      if (open.length || !t.raw) {
        fs.mkdirSync(path.join(repo, pass.folder), { recursive: true });
        say(kept ? `${pass.title}: goes on where it stopped.` : `${pass.title}: started.`);
      }
      for (const kind of open) {
        if (stopped) break;
        const done = await send(kind);
        if (done) t.raw = null; // what was written down before does not hold this answer
        save();
        if (!done && kind === 'first') break;
        if (!done && !stopped) say(`${pass.title}: ${cleanLine(t.reason).slice(0, 300)}. It goes on without that answer.`);
        const known = listCount(before());
        if (progress.has(pass.id)) progress.get(pass.id).problems = known;
        if (done && kind !== steps.at(-1)) say(`${pass.title}: ${known ? `${count(known, 'problem')} on its list so far. ` : ''}${kind === 'first' ? 'Now it looks again for what it missed.' : 'Now it answers fixed questions about this app.'}`);
      }
      // what a safeguard cut off is still written down; an interrupted review does that when it goes on
      if (!t.raw && before().length && (!stopped || stopped.kind === 'safeguard')) await writeDown();
      else if (t.raw && t.hard?.length && !stopped) await t.correct(adopt);
    } finally { await t.end(); }
    save();
    if (missing.length || !t.raw) { const file = path.join(passesDir(out), `${pass.id}.json`); const doc = readJson(file); if (doc) writeJson(file, { ...doc, answer: null }); } // a resumed review asks for the list again
    entry.messages = steps.filter((k) => texts[k]).length + (t.raw ? 1 : 0);
    const unsaid = steps.filter((k) => !texts[k]);
    if (t.best && !t.hard?.length && !missing.length && !unsaid.length && !stopped) {
      entry.status = 'done';
      say(`${pass.title}: ${kept && kept.attempts === entry.attempts ? 'already done, kept' : `done in ${minutes(entry.ms)}`}, ${count(t.best.findings.length, 'problem')} reported.`);
    } else {
      entry.reason = stopped ? stopped.reason : t.hard?.length ? notAccepted(t.hard) : missing.length ? `its list has ${count(t.total ?? t.raw.problems.length, 'problem')}, and ${missing.length === 1 ? `number ${missing[0]}` : `numbers ${numberRanges(missing)}`} did not reach VSG` : t.reason;
      if (!stopped) say(`${pass.title}: not finished. ${cleanLine(entry.reason).slice(0, 400)}`);
    }
    // a problem VSG could not check against the code is still told to the owner, by its name and the reason
    if (t.best && t.hard?.length) {
      const lost = Map.groupBy(t.hard.filter((p) => /^problem \d+/.test(p.at)), (p) => p.at.match(/^problem (\d+)/)[1]);
      t.best.notChecked = [...t.best.notChecked, ...[...lost].filter(([n]) => !t.best.findings.some((f) => f.id === `F${pass.firstId + Number(n) - 1}`)).map(([n, all]) => `Reported, but VSG could not use the entry: ${cleanLine(t.raw.problems[n - 1]?.title ?? `number ${n}`).slice(0, 200)}. ${all[0].why}`)];
    }
    // what could not be written down is shown in its own words
    if (!t.raw && before().length) {
      entry.words = before();
      const n = listCount(entry.words);
      entry.reason = `${entry.reason.replace(/\.$/, '')}. ${n ? `It had ${count(n, 'problem')} on its list by then. ` : ''}The report has what it said, in its own words`;
    }
    const value = t.best ?? (before().length ? { findings: [], rules: [], settled: [], answers: [], notChecked: [], takenBack: [], gone: [], read: [], problems: [] } : null);
    return value ? { ...value, ...t.seen(), short, messages: entry.messages, ...(sentBack === undefined ? {} : { sentBack }), done: entry.status === 'done' } : null;
  };

  /** A fresh reviewer for what the log does not show as read. It answers in one go, and once more for what it did not open either. */
  const runGap = async (pass, folders) => {
    const t = talkWith(pass, folders);
    const { entry, kept } = t;
    let short = kept?.short === true;
    const missed = () => { const left = t.left(pass.items); return [...left.unopened, ...left.searched, ...left.unclear]; };
    try {
      if (t.raw) await t.take();
      else {
        if (stopped) { entry.status = 'not started'; return null; }
        fs.mkdirSync(path.join(repo, pass.folder), { recursive: true });
        say(`${pass.title}: started.`);
        for (let attempt = 1; attempt <= 2 && t.text === null; attempt++) {
          let r = await t.say(pass.brief, pass.brief, {});
          if (r.kind === 'timeout' && t.alive) { short = true; r = await t.say(`${timeUpBrief()}\nGive it in the form of the first message: one JSON object and nothing else.\n`, '', { timeoutMs: limits.closing, label: 'time' }); }
          if (r.ok && r.text.trim()) { t.text = r.text; break; }
          t.reason = r.ok ? 'it gave no answer' : r.reason;
          if (stopped || r.kind === 'timeout' || REFUSED.has(r.kind) || attempt > 1) break;
          say(`${pass.title}: ${cleanLine(t.reason).slice(0, 300)}. Trying again.`);
          await t.end();
        }
        if (t.text !== null) {
          const parsed = readJsonAnswer(t.text);
          if (parsed.error) t.hard = [{ at: '', why: parsed.error }];
          else { t.raw = parsed.value; t.learn(t.raw); await t.take(); }
        }
      }
      await t.correct((value) => value);
      const left = t.best && !t.hard?.length && !stopped ? missed() : [];
      if (left.length) {
        say(`${pass.title}: ${count(left.length, 'thing')} still not read, asking again.`);
        const again = `## Still not read\n\nYour earlier answer is kept. VSG's record does not show that these were read, or only in part. Lines that a search printed do not count. Read them whole now, and report only what you find in them, in the same form:\n\n${left.map((i) => `- \`${prose(i.id)}\`${i.file ? ` in \`${prose(i.file)}\` from line ${i.line}` : ''}`).join('\n')}\n`;
        const r = await t.say(`# VSG review: what was not seen to be read\n\n${again}`, `${pass.brief}\n${again}`, {});
        const parsed = r.ok ? readJsonAnswer(r.text) : { error: r.reason };
        if (!parsed.error) { t.raw = mergeAgain(t.raw, { ...parsed.value, problems: (Array.isArray(parsed.value.problems) ? parsed.value.problems : []).map((p) => ({ ...p, n: undefined })) }); t.learn(parsed.value); await t.take(); }
      }
    } finally { await t.end(); }
    const left = missed();
    if (t.raw) t.save({ short });
    if (t.raw && left.length) fs.rmSync(path.join(passesDir(out), `${pass.id}.json`), { force: true }); // so that a resumed review asks again
    if (t.best && !t.hard?.length && !left.length) {
      entry.status = 'done';
      say(`${pass.title}: ${kept && kept.attempts === entry.attempts ? 'already done, kept' : `done in ${minutes(entry.ms)}`}, ${count(t.best.findings.length, 'problem')} reported.`);
    } else {
      entry.reason = t.hard?.length ? notAccepted(t.hard) : left.length && t.best ? `VSG's record does not show that ${count(left.length, 'thing')} on its list ${left.length === 1 ? 'was' : 'were'} read, for example ${left[0].id}` : t.reason;
      if (!stopped) say(`${pass.title}: not finished. ${cleanLine(entry.reason).slice(0, 400)}`);
    }
    return t.best ? { ...t.best, ...t.seen(), short, done: entry.status === 'done' } : null;
  };
  const failed = (pass) => record.find((r) => r.id === pass.id)?.status !== 'done';
  const leftOpen = (pass) => { if (failed(pass)) unfinished.push({ pass: pass.id, title: pass.title, reason: cleanLine(record.find((r) => r.id === pass.id)?.reason || stopped?.reason || 'it was not started').slice(0, 1500), ...(record.find((r) => r.id === pass.id)?.declined ? { declined: true } : {}) }); };

  const reviewed = reviewedFiles(repo, out);
  const usable = (file) => typeof file === 'string' && reviewed.has(path.posix.normalize(file));
  const filing = filer({ repo, inventory, reach: reachOf({ repo, out, detection }) });

  // ---- what an earlier review still answers ----
  let again = null; // the ids of the items that need a new look, on a retest
  if (keep) {
    const doc = assembleReview({ inventory, own: openOwn, parts: [keep.part], challenges: keep.challenges, pending: [], agent: keep.agent });
    const refusedItems = new Set((await check(doc)).map((p) => p.at));
    const answered = new Set(doc.dispositions.map((d) => d.item).filter((id) => !refusedItems.has(id)));
    keep.part.items = keep.part.items.filter((x) => answered.has(x.item));
    for (const id of Object.keys(reading.items)) if (!answered.has(id)) delete reading.items[id];
    again = new Set(reviewable.filter((i) => !answered.has(i.id)).map((i) => i.id));
  }
  const listed = reviewable.filter((i) => !isWhole(i));
  const toRead = again ? listed.filter((i) => again.has(i.id)) : listed;
  const pendingAll = keep?.pending ?? [];
  const which = again && !again.size && !pendingAll.length ? [] : again && toRead.length <= listed.length * SMALL_CHANGE ? REVIEWERS.slice(0, 1) : thorough ? REVIEWERS : REVIEWERS.slice(0, 1);

  // ---- 1. a first look, and the owner's rules ----
  let map = null;
  // The owner's answers are given to every part. They are kept as they were, so that a review that goes on has the same briefs.
  const rulesFile = path.join(passesDir(out), 'rules.json');
  const keptRules = readJson(rulesFile);
  const frozen = keptRules?.runId === runId ? keptRules : { runId, before: readOwnerRules(repo).rules };
  writeJson(rulesFile, frozen);
  // When the first look failed, a review that goes on does without it as well: the reviewer's briefs would change with it.
  if (which.length && !frozen.noMap) {
    map = await runPass(mapPass({ detection, inventory, reach, owner: frozen.before }), async (raw) => { const r = readMap(repo, raw); return { value: r.map, problems: r.problems }; }, { quiet: true });
    if (!map && !stopped) { say('The first look at the app did not finish. The review starts without it.'); frozen.noMap = true; writeJson(rulesFile, frozen); }
  }
  if (!frozen.after && !stopped) {
    const open = map ? questionsFor(map.rules, frozen.before) : [];
    // the answers are locked in afterwards, so nothing else may have been written to that file before
    if (ask && open.length && !signal?.aborted && !reviewIdentityError({ repo, out })) {
      say(`VSG had to guess ${count(open.length, 'rule')} of your business. Your answers make the review sharper, and are kept in vsg.rules.json.`);
      const told = await askOwner({ repo, questions: open, ask, say });
      if (told.answered) relockRules(out, repo);
    } else if (open.length) say(`VSG had to guess ${count(open.length, 'rule')} of your business. To confirm or correct ${open.length === 1 ? 'it' : 'them'} afterwards, run vsg rules.`);
    frozen.after = readOwnerRules(repo).rules;
    if (!signal?.aborted) writeJson(rulesFile, frozen);
  }
  const owner = frozen.after ?? frozen.before;
  const rules = map?.rules ?? [];

  // ---- 2. the reviewers, side by side, none of them knowing what the others find ----
  // A test of an earlier review is never written over: only that same test can later show that a problem is gone.
  const namesFile = path.join(passesDir(out), 'proof-files.json');
  const names = readJson(namesFile) ?? {};
  const nameOnce = (key, wanted) => {
    if (!names[key]) { let n = 1; while (fs.existsSync(path.join(repo, wanted(n)))) n++; names[key] = wanted(n); writeJson(namesFile, names); }
    return names[key];
  };
  const folderOf = (id) => nameOnce(`folder:${id}`, (n) => `${runner.folder}/${id}${n > 1 ? `-${n}` : ''}`);
  const shared = { inventory, own: openOwn, questions, reach, map, rules, owner, runner, engine, codex };
  const folders = new Map(which.map((r) => [r.id, folderOf(r.id)]));
  const passes = reviewPasses({ ...shared, which, folders, earlier: pendingAll.map((f, n) => ({ n: n + 1, f })), kept: keep?.part.findings ?? [], only: again, changed: carried?.changed ?? [] });
  if (runner.missing) {
    const where = path.relative(repo, runner.missing.dir) ? ` in ${runner.missing.dir}` : ' in your project folder';
    say(`The packages of your app are not installed, so tests that need them cannot run. The review goes on and reads the code. To let it prove more, stop with Ctrl+C, run ${runner.missing.install}${where}, and start again.`);
    cuts.push({ code: 'packages-missing', shown: 0, total: 1, manager: runner.manager });
  }
  // Whether the app reaches a known hole in a package is asked beside them. It changes nothing when it fails, so it is never left open.
  const holes = offline || core.offline === true ? null : packagePass(openOwn);
  let packages = [];
  const results = new Map();
  const longest = Math.round((limits.first + limits.again + (fast ? 0 : limits.questions) + limits.record) / MINUTE) || 1;
  if (passes.length && !stopped) say(`${passes.length === 1 ? 'The reviewer reads' : 'Two reviewers, neither knowing what the other finds, read'} the whole app, ${passes.length === 1 ? 'looks' : 'look'} again for what was missed${fast ? '' : `, and ${passes.length === 1 ? 'answers' : 'answer'} fixed questions about it`}. This takes up to ${longest} ${longest === 1 ? 'minute' : 'minutes'}, often much less.`);
  await pool([...passes, ...(holes ? [holes] : [])], AT_ONCE, async (pass) => {
    if (pass !== holes) { const value = await runReviewer(pass, [...folders.values()]); if (value) results.set(pass.id, value); return; }
    packages = await runPass(holes, async (raw) => {
      const r = readPackages(repo, holes, raw);
      const said = (await check(assembleReview({ inventory, own: openOwn, parts: [], packages: r.packages, agent: NOBODY }))).filter((p) => /^package /.test(p.at));
      return { value: r.packages.filter((x) => !said.some((p) => p.at === `package ${x.target}`)), problems: [...r.problems, ...said.map((p) => ({ at: p.at.replace('package ', ''), why: p.why }))] };
    }, { quiet: true }) ?? [];
  });
  for (const pass of passes) leftOpen(pass);

  // ---- what was read, from the assistant's own log ----
  const lead = results.get('lead');
  const everything = [];
  const doubt = new Set();
  const searched = new Set();
  const note = (value, id, items) => {
    everything.push(value);
    for (const i of items) { const s = wasOpened.state(i, value); if (s === 'unclear') doubt.add(i.id); else if (s === 'searched') searched.add(i.id); }
    if (value.basis === 'said') reading.basis = 'said';
    for (const i of items) if (!reading.items[i.id] && wasOpened.state(i, value) === 'opened') reading.items[i.id] = { by: id };
  };
  for (const pass of passes) if (results.has(pass.id)) note(results.get(pass.id), pass.id, toRead);
  // a question about the whole app has no lines of its own: the lead reviewer's finished answer stands for it
  if (lead?.done) for (const i of reviewable.filter(isWhole)) reading.items[i.id] ??= { by: 'lead' };
  // what no reviewer is seen to have read goes to a fresh one
  const finished = passes.length > 0 && passes.every((p) => !failed(p));
  const unseen = finished && !stopped ? toRead.filter((i) => !reading.items[i.id]) : [];
  // a reviewer was told in its third message what it had left out; with two of them it is what neither opened. What the log cannot tell is not counted
  reading.sentBack = passes.length === 1 && lead?.sentBack !== undefined ? lead.sentBack : unseen.filter((i) => !doubt.has(i.id)).length;

  // ---- 3. the reviewers' tests, run by VSG, and problems two reviewers wrote down in the same place ----
  const lists = () => [keep?.part.findings ?? [], pendingAll, ...passes.map((p) => results.get(p.id)?.findings ?? []), ...gaps.map((p) => results.get(p.id)?.findings ?? [])];
  let gaps = [];
  const runTests = async (findings) => {
    const one = async (f) => {
      if (f.reproduction.type !== 'test' || f.carried || states.has(f.id) || signal?.aborted) return;
      const seen = await reproduce({ reproduction: f.reproduction }, { runProcess, repo, budget: { left: 1 } });
      // a test that gave no answer is no evidence either way: it is left out, and a serious problem gets another one
      if (seen.state === 'inconclusive') undecided.set(f.id, f.reproduction);
      if (seen.state === 'did-not-run' || seen.state === 'inconclusive' || seen.state === 'unreproduced') f.reproduction = { type: 'none' };
      else states.set(f.id, seen.state);
    };
    await pool(findings.filter((f) => f.reproduction.drives !== 'running_copy'), 3, one);
    for (const f of findings.filter((x) => x.reproduction.drives === 'running_copy')) await one(f);
  };
  numberApart(lists());
  const written = passes.flatMap((p) => results.get(p.id)?.findings ?? []);
  const withTests = written.filter((f) => f.reproduction.type === 'test').length;
  if (withTests && (!stopped || REFUSED.has(stopped.kind))) { say(`VSG runs the ${count(withTests, 'test')} the reviewers wrote.`); await runTests(written); }

  const base = { inventory, own: openOwn, parts: [], pending: pendingAll, rules };
  const rebuild = () => {
    // an earlier problem stays open until a reviewer accounted for it
    const gone = new Set(passes.flatMap((p) => results.get(p.id)?.gone ?? []).map((g) => g.id));
    const reported = new Set(passes.flatMap((p) => results.get(p.id)?.findings ?? []).map((f) => f.earlier).filter(Boolean));
    base.pending = pendingAll.filter((f) => !gone.has(f.id) && !reported.has(f.id));
    base.parts = [...(keep ? [keep.part] : []), ...[...passes, ...gaps].map((p) => results.get(p.id)).filter(Boolean).map((v) => ({ findings: v.findings, rules: v.rules, items: [] })),
      { findings: [], items: Object.keys(reading.items).filter((id) => reading.items[id].by !== 'earlier').map((item) => ({ item, answer: 'read', findings: [] })) }];
  };
  /** The rule each finding names, in words, for the parts that judge findings. */
  const withRules = (findings) => {
    const words = new Map([...owner.map((o) => [o.id, ownerWords(o)]), ...[...rules, ...base.parts.flatMap((p) => p.rules ?? [])].map((r) => [r.id, `${r.statement}${r.provenance === 'documented' ? '' : ' (assumed, the owner has not said so)'}`])]);
    return findings.map((f) => (words.has(f.rule) ? { ...f, ruleText: words.get(f.rule) } : f));
  };
  const proofs = new Map();
  /** The findings as they stand, each with the best test of itself and its repeats. */
  const current = () => {
    const list = withRules(assembleReview({ ...base, proofs, agent: NOBODY, proven }).findings);
    family = new Map(list.map((f) => [f.id, [f.id, ...(f.sameProblem ?? []).map((x) => x.id)]]));
    return list.map((f) => { const better = f.reproduction.type === 'none' && (f.sameProblem ?? []).find((x) => states.get(x.id) === 'reproduced'); return better ? { ...f, reproduction: better.reproduction } : f; });
  };

  // ---- 4. side by side: what nobody is seen to have opened, repeats, and tests for serious problems without one ----
  const fileFor = (f) => {
    const [, stem, end] = /^(.*\/)f101(\..*)$/.exec(runner.file);
    const key = identityOf(f);
    const tag = crypto.createHash('sha256').update(key).digest('hex').slice(0, 8);
    return nameOnce(key, (n) => `${stem}proof-${tag}${n > 1 ? `-${n}` : ''}${end}`);
  };
  let tried = 0; // proof parts so far
  let noTests = false; // the assistant will not write any
  const asked = new Set();
  /** Why a problem has no test, in words for the owner. It is told where the problem holds the release back (core/report.mjs). */
  const without = (f, why) => { if (f.reproduction.type === 'none' && (proofs.get(f.id)?.type ?? 'none') === 'none') proofs.set(f.id, { type: 'none', why, ...(needsDatabase(f) ? { needs: 'database' } : {}) }); };
  const prove = async (findings) => {
    const todo = findings.filter((f) => !asked.has(f.id));
    if (!engine) for (const f of todo) if (isSerious(f) && needsDatabase(f)) without(f, 'It is a rule inside the database, and this project has no database that a test could start.');
    for (const f of provable(todo, engine).slice(MAX_PROOFS)) without(f, `VSG asks for at most ${MAX_PROOFS} tests in one review, and other problems came first.`);
    cut(cuts, 'proofs', MAX_PROOFS, provable(todo, engine).length);
    const provers = provePasses(todo, { runner, fileFor, engine, first: tried + 1 });
    tried += provers.length;
    for (const p of provers) for (const f of p.findings) asked.add(f.id);
    if (provers.length) fs.mkdirSync(path.join(repo, runner.folder), { recursive: true });
    // each part has test files of its own and knows nothing of the others, so they run side by side
    await pool(provers, 2, async (pass) => {
      const refusedTests = () => { for (const f of pass.findings) without(f, 'The assistant declined to write tests.'); };
      if (noTests) return refusedTests();
      const accept = async (raw) => {
        const r = readProofs(repo, pass, raw, runner);
        for (const [id, proof] of r.proofs) {
          if (proof.type !== 'test') continue;
          const seen = await reproduce({ reproduction: proof }, { runProcess, repo, budget: { left: 1 } });
          states.set(id, seen.state);
          if (seen.state === 'did-not-run' || seen.state === 'inconclusive') r.problems.push({ at: `proof of ${id}`, why: `VSG ran the test and it ${seen.state === 'inconclusive' ? 'could not decide' : 'reported no outcome'}. ${seen.reason} The end of its output: ${cleanLine(seen.tail ?? '').slice(-1500)}` });
        }
        return { value: r.proofs, problems: r.problems };
      };
      const value = await runPass(pass, accept, { write: { folder: runner.folder, commands: runner.commands }, onRefusal: () => { noTests = true; } });
      // a test that never ran is left out: the finding then simply has no test. One that ran and could not decide is kept, and said
      for (const [id, proof] of value ?? []) if (proof.type !== 'test' || states.get(id) !== 'did-not-run') proofs.set(id, proof); else { states.delete(id); without(pass.findings.find((f) => f.id === id), 'The test your assistant wrote did not run here.'); }
      if (!value && noTests) refusedTests();
    });
  };
  const refused = []; // proposed merges that were not applied, each with the reason
  rebuild();
  let merged = current();
  if (!stopped) {
    const sorting = sortPass(merged);
    gaps = gapPasses(unseen, { ...shared, folders: (n) => folderOf(`gap-${n}`), found: merged });
    if (gaps.length) say(`VSG's record does not show that ${count(unseen.length, 'thing')} on its list ${unseen.length === 1 ? 'was' : 'were'} read. ${unseen.length === 1 ? 'It goes' : 'They go'} to a fresh reader.`);
    let groups = null;
    await Promise.all([
      sorting && runPass(sorting, async (raw) => { const r = readGroups(sorting, raw); return { value: r, problems: r.problems }; }, { quiet: true }).then((v) => { groups = v; }),
      pool(gaps, 2, async (pass) => { const value = await runGap(pass, gaps.map((p) => p.folder)); if (value) { results.set(pass.id, value); note(value, 'gap', pass.items); } }),
      prove(merged),
    ]);
    for (const pass of gaps) leftOpen(pass);
    // problems found where nobody had looked come last, so that nothing above changes its number
    numberApart(lists());
    const late = gaps.flatMap((p) => results.get(p.id)?.findings ?? []);
    if (!stopped) await runTests(late);
    rebuild();
    if (groups) {
      const applied = await assembleChecked({ ...base, proofs, proven, merged: groups.merged, agent: NOBODY }, check);
      base.merged = applied.merged;
      refused.push(...groups.refused, ...applied.refused);
    }
    merged = current();
    if (!stopped && late.length) { await prove(merged.filter((f) => f.foundBy?.includes('gap'))); merged = current(); }
  }
  // one that hung or could not decide is still said to have been tried
  for (const [id, proof] of undecided) if (!states.has(id) && merged.some((f) => f.id === id && f.reproduction.type === 'none') && (proofs.get(id)?.type ?? 'none') === 'none') { proofs.set(id, proof); states.set(id, 'inconclusive'); }
  if (undecided.size) merged = current();
  reading.files = joinSeen(everything).opened.size;
  reading.unclear = [...doubt].filter((id) => !reading.items[id]);
  reading.searched = [...searched].filter((id) => !reading.items[id]);

  // ---- 5. the second look ----
  const values = [...passes, ...gaps].map((p) => results.get(p.id)).filter(Boolean);
  const challenges = [...(keep?.challenges ?? [])];
  const duplicates = [];
  const answeredOwn = new Set(challenges.map((c) => c.target));
  // what the reviewers said about VSG's own open questions counts when they agree; when they do not, the second look decides
  const said = Map.groupBy(values.flatMap((v) => v.settled), (c) => c.target);
  for (const [target, all] of said) if (!answeredOwn.has(target) && all.every((c) => c.outcome === all[0].outcome)) { challenges.push(all[0]); answeredOwn.add(target); }
  if (!stopped) {
    // what an earlier review already looked at twice, or what still waits for a first look
    const settled = new Set(challenges.map((c) => c.target));
    // a serious one still needs somebody to say whether it may hold the release back
    for (const f of merged) if (f.carried && (!isSerious(f) || isBusiness(f.rating) || challenges.some((c) => c.target === f.id && c.holds))) settled.add(f.id); else settled.delete(f.id);
    // where a reviewer reported the same flaw, there is one entry, with the reviewer's repair, and the second look judges that one
    const covers = new Map(merged.filter((f) => !f.carried).map((f) => [f.id, openOwn.filter((o) => isSameFlaw(o, f))]).filter(([, list]) => list.length));
    const joined = new Set([...covers.values()].flat().map((o) => o.id));
    // with two reviewers the first answer that is against the finding is told: the second look weighs it
    const answers = new Map();
    for (const a of values.flatMap((v) => v.answers ?? [])) if (!joined.has(a.target) && (!answers.has(a.target) || (answers.get(a.target).answer === 'real' && a.answer !== 'real'))) answers.set(a.target, a);
    const looks = challengePasses(merged, { own: questions, stateOf, proofs, skip: settled, covers, answers, decided: decided.filter((o) => !joined.has(o.id) && !settled.has(o.id)) });
    await pool(looks, AT_ONCE, async (pass) => {
      const value = await runPass(pass, async (raw) => {
        const r = readChallenges(repo, pass, raw);
        const wrong = (await check(assembleReview({ ...base, proofs, challenges: r.challenges, agent: NOBODY, proven }))).filter((p) => /^second look at/.test(p.at)).map((p) => ({ at: p.at.replace('second look at ', ''), why: p.why }));
        return { value: r, problems: [...r.problems, ...wrong] };
      });
      if (!value) return;
      const now = new Set(value.challenges.map((c) => c.target));
      challenges.splice(0, challenges.length, ...challenges.filter((c) => !now.has(c.target)), ...value.challenges);
      duplicates.push(...value.duplicates);
      // asked twice and still without an answer: the review goes on later with this part, and does not count as finished
      if (value.open.length && !failed(pass)) {
        fs.rmSync(path.join(passesDir(out), `${pass.id}.json`), { force: true });
        unfinished.push({ pass: pass.id, title: pass.title, reason: `it did not say for ${count(value.open.length, 'serious problem')} whether it can hold a release back` });
      }
    });
    for (const pass of looks) if (pass.targets.length) leftOpen(pass);
    // what only the reviewer answered is still an answer: it changes nothing by itself, and is told
    const settledNow = new Set([...challenges, ...duplicates].map((c) => c.target));
    for (const [target, a] of answers) if (!settledNow.has(target)) challenges.push({ target, outcome: a.answer === 'real' ? 'upheld' : 'unsure', reason: `The reviewer: ${a.reason}`.slice(0, 1000), ...(a.citations.length ? { citations: a.citations.slice(0, 10) } : {}) });
  } else unfinished.push({ pass: 'challenge', title: 'Second look', reason: stopped.reason });

  // ---- the review file ----
  const refusal = REFUSED.has(stopped?.kind) ? { kind: stopped.kind, quote: stopped.quote ?? '' } : null;
  const nothing = !refusal && !values.length && !keep?.part.items.length && !base.pending.length;
  if (nothing || stopped?.kind === 'changed') return { stopped: stopped ?? { kind: 'failed', reason: unfinished[0]?.reason ?? 'no part of the review could be finished' }, written: false, unfinished, proofs: [] };
  const short = passes.filter((p) => results.get(p.id)?.short).length;
  if (short) cuts.push({ code: 'review-time', shown: passes.length - short, total: passes.length });
  const made = record.filter((r) => r.assistant);
  const each = (key, fallback) => [...new Set(made.map((r) => r[key]))].join(', ').slice(0, 200) || fallback;
  const total = { cost: record.reduce((n, r) => n + (r.cost ?? 0), 0), costKnown: made.every((r) => !r.unpriced) };
  const agent = { name: each('assistant', found.assistant.name), version: each('version', found.version), model: each('model', model ?? 'not stated by the assistant') };
  const method = { assistantMs: record.reduce((n, r) => n + r.ms, 0), wallMs: Date.now() - started, reviewers: passes.length, ...(lead?.messages ? { messages: lead.messages } : {}), ...(record.some((r) => r.cost !== undefined) ? total : {}), ...(refusal ? { stopped: refusal } : {}), ...(record.some((r) => r.words) ? { said: record.flatMap((r) => r.words ?? []) } : {}), passes: record.map(({ reason, words, unpriced, declined, ...r }) => r), ...(cuts.length ? { cuts } : {}) };
  const order = (list) => list.sort((a, b) => (a.target < b.target ? -1 : 1));
  writeReading(out, reading);
  const notChecked = values.flatMap((v) => v.notChecked);
  const takenBack = values.flatMap((v) => v.takenBack);
  const { doc, refused: unapplied } = await assembleChecked({ ...base, notChecked, takenBack, proofs, challenges: order(challenges), duplicates: order(duplicates), packages: order(packages), unfinished, agent, method, carried: carried ? { ...carriedCounts(carried), kept: keep.part.items.length, again: again.size } : undefined, proven }, check);
  refused.push(...unapplied);
  // what the reviewer itself joined into another entry is named too, also when that entry did not make it
  const folded = values.flatMap((v) => v.joined ?? []).map((j) => ({ target: j.id, title: j.title, of: j.of }));
  const repeats = doc.findings.flatMap((f) => (f.sameProblem ?? []).map((x) => ({ target: x.id, title: x.title, of: f.id })));
  if (repeats.length || folded.length) method.merged = [...repeats, ...folded];
  if (refused.length) method.refused = refused;
  if (repeats.length) {
    const problems = doc.findings.filter((f) => f.sameProblem?.length).length;
    say(`${count(repeats.length, 'finding repeats', 'findings repeat')} another one. ${repeats.length === 1 ? 'It is' : 'They are'} listed under ${count(problems, 'problem')}.`);
  }
  if (refused.length) say(`${refused.length} proposed ${refused.length === 1 ? 'merge of repeats was' : 'merges of repeats were'} not applied, so ${refused.length === 1 ? 'that finding is' : 'those findings are'} shown separately. The report says why.`);
  rotateFindings(out);
  writeJson(findingsPath(out), doc);
  // what a reviewer wrote beside the tests that count goes, once nothing is left to finish
  const tests = doc.findings.flatMap((f) => [f, ...(f.sameProblem ?? [])]).map((f) => f.reproduction).filter((p) => p?.type === 'test').map((p) => p.testFile);
  for (const pass of [...passes, ...gaps]) if (!failed(pass) && !tests.some((t) => t.startsWith(`${pass.folder}/`))) fs.rmSync(path.join(repo, pass.folder), { recursive: true, force: true });
  fs.rmSync(path.join(out, 'agent', 'running'), { recursive: true, force: true });
  return { stopped, ...(refusal ? { refusal: { stopped: refusal, assistant: agent.name, model: agent.model } } : {}), written: true, unfinished, proofs: [...new Set(tests.filter((t) => t.startsWith(`${runner.folder}/`)))] };
}
const cut = (cuts, code, shown, total) => { if (total > shown) cuts.push({ code, shown, total }); };

/** Every reviewer numbers from a base of its own (passes.mjs); what an earlier review found comes after all of them. */
const CARRIED_FROM = 900_001;
/** Gives the findings of an earlier review numbers of their own, so that they never meet the ones of this review. */
function renumber(carried) {
  const ids = new Map();
  const next = (id) => { if (!ids.has(id)) ids.set(id, `F${CARRIED_FROM + ids.size}`); return ids.get(id); };
  const rename = (id) => (ids.has(id) ? ids.get(id) : id);
  const findings = carried.part.findings.map((f) => ({ ...f, id: next(f.id) }));
  const pending = carried.pending.map((f) => ({ ...f, id: next(f.id) }));
  // its rules get numbers of their own too; the owner's (O1) stay
  const ruleIds = new Map((carried.rules ?? []).map((r, n) => [r.id, `R${CARRIED_FROM + n}`]));
  for (const f of [...findings, ...pending]) if (ruleIds.has(f.rule)) f.rule = ruleIds.get(f.rule);
  const rules = (carried.rules ?? []).map((r) => ({ ...r, id: ruleIds.get(r.id) }));
  const fix = (x) => ({ ...x, findings: (x.findings ?? []).map(rename) });
  return { ...carried, pending, part: { ...carried.part, rules, findings, items: carried.part.items.map(fix) }, challenges: carried.challenges.map((c) => ({ ...c, target: rename(c.target) })) };
}
