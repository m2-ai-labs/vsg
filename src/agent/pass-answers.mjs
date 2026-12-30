// What the assistant answers in each part of `vsg review`, checked entry by entry. They name places as "file:12-19"; VSG turns
// each into a citation token itself, so nobody has to generate tokens. A bad entry is left out and named, and the rest still counts.
import fs from 'node:fs';
import path from 'node:path';
import { readProjectText } from '../checks/_lib/source.mjs';
import { checkCitation, makeCitation } from './cite.mjs';
import { drivenBy } from './filing.mjs';
import { mayBeSame, WARNING_WORDS } from './passes.mjs';
import { isOwnPlace } from './proof-store.mjs';
import { tokenize } from './tokenize.mjs';
import { wrongInAnyApp } from '../core/review-policy.mjs';
import { canBeRefuted } from './challenge.mjs';
import { BOUND_WORDS, boundFacts, factsOf, factsProblem, failing, GETS, HOLDS, HOLDS_TEXTS, isBusiness, isOpenAnswer, levelFor, onlySturdier } from './rating.mjs';
import { FILE_PROVENANCE, GENERAL, OPEN_QUESTION, RULE_KINDS, RULE_TOPICS } from './rules.mjs';
import { ABOUTS, AGENT_CONFIDENCES, AGENT_SEVERITIES, ATTACKER, MAX_CITATIONS, MAX_LINKS, PACKAGE_ANSWERS, REVIEW_SCHEMA_VERSION, validateReview, WEAKNESSES } from './schema.mjs';

const isObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
const list = (v) => (Array.isArray(v) ? v : []);
const say = (v) => (typeof v === 'string' ? v.trim() : '');
const cut = (v, n) => say(v).slice(0, n);
const name = (v) => cut(typeof v === 'string' ? v : JSON.stringify(v) ?? '', 160).replace(/\s+/g, ' ') || '(no name)';

/** The one JSON object in a text: the whole of it, or the part inside a code fence. Returns { value } or { error }. */
export function readJsonAnswer(text) {
  const raw = String(text ?? '').replace(/^\uFEFF/, '').trim();
  if (!raw) return { error: 'the answer is empty' };
  const tries = [raw, /```(?:json)?\s*\n([\s\S]*?)\n```/.exec(raw)?.[1], raw.includes('{') ? raw.slice(raw.indexOf('{'), raw.lastIndexOf('}') + 1) : null];
  let error = null;
  for (const t of tries) {
    if (!t) continue;
    try {
      const value = JSON.parse(t);
      if (isObject(value)) return { value };
      error ??= 'the answer must be one JSON object';
    } catch (e) { error ??= `the answer is not valid JSON (${e.message.slice(0, 160)})`; }
  }
  return { error: error ?? 'the answer holds no JSON object' };
}

/** Turns "file:12-19" references into tokens. A token somebody copied from vsg cite is kept as it is. */
function tokensFor(repo, refs, at, problems) {
  const out = [];
  for (const ref of list(refs)) {
    if (typeof ref !== 'string') { problems.push({ at, why: 'every entry of "lines" must be a text such as "src/app.ts:12-19"' }); continue; }
    if (ref.startsWith('cite1:')) { out.push(ref); continue; }
    const m = /^(.+):(\d+)(?:-(\d+))?$/.exec(ref.trim());
    if (!m) { problems.push({ at, why: `"${name(ref)}" is not a place: write it as file:line or file:first-last, for example "src/app.ts:12-19"` }); continue; }
    try {
      const file = m[1].replace(/^\.\//, '');
      const start = Number(m[2]);
      let end = Number(m[3] ?? m[2]);
      // "1-20" of a file with 10 lines means the whole file; a range that starts past the end means nothing
      const total = (readProjectText(repo, file) ?? '').replace(/\r?\n$/, '').split(/\r?\n/).length;
      if (start <= total && end > total) end = total;
      const { token } = makeCitation(repo, file, start, end);
      if (!out.includes(token)) out.push(token);
    } catch (e) { problems.push({ at, why: `"${name(ref)}" cannot be cited: ${e.message}` }); }
  }
  return out;
}

const shapeOf = (part) => validateReview({ schemaVersion: REVIEW_SCHEMA_VERSION, agent: { name: 'x', version: 'x', model: 'x' }, findings: [], dispositions: [], ...part }).errors
  .map((e) => e.replace(/^(?:findings|observations|dispositions|challenges|packages)\[0\](?:\.|\s+)?/, ''));

const MAP_RULES = 20;
/** One rule of an answer as the review file wants it, or null. "documented" needs a place that states it; without one it is a guess. */
function readRule(repo, r, id) {
  const statement = cut(r.statement, 400).replace(/\s+/g, ' ');
  if (statement.length < 8) return null;
  const citations = tokensFor(repo, r.lines, '', []).slice(0, 10);
  const said = FILE_PROVENANCE.includes(r.provenance) ? r.provenance : 'inferred';
  return {
    id, statement, topic: RULE_TOPICS.includes(r.topic) ? r.topic : 'other', kind: RULE_KINDS.includes(r.kind) ? r.kind : 'choice',
    provenance: said === 'documented' && !citations.length ? 'inferred' : said, ...(citations.length ? { citations } : {}), ...(say(r.question) ? { question: cut(r.question, 400).replace(/\s+/g, ' ') } : {}),
  };
}

/** The rule a problem names: an id the brief listed, "general", or a sentence, which is then added to `rules` for the owner to answer. */
function ruleOf(repo, said, id, known, rules) {
  const words = say(said);
  if (words === GENERAL || known.has(words)) return words;
  const rule = isObject(said) ? readRule(repo, said, `R${id}`) : words.length >= 8 && !/^[RO]\d+$/.test(words) ? readRule(repo, { statement: words, question: `Is this how it is meant to be? ${words}` }, `R${id}`) : null;
  if (!rule) return undefined;
  rules.push(rule);
  return rule.id;
}

/** Reads the first look. It only prepares the review, so whatever can be used of it is used. Returns { map, problems }. */
export function readMap(repo, raw) {
  const problems = [];
  if (say(raw.summary).length < 20) problems.push({ at: 'summary', why: 'say in a few sentences what the app does and for whom' });
  const assets = list(raw.assets).filter((a) => isObject(a) && say(a.name)).slice(0, 20).map((a) => ({ name: cut(a.name, 200), note: cut(a.note, 600), lines: tokensFor(repo, a.lines, '', []).slice(0, 5) }));
  const actors = list(raw.actors).filter(isObject).slice(0, 15).map((a) => ({ name: cut(a.name, 120), can: cut(a.can, 400) })).filter((a) => a.name);
  const rules = [];
  for (const r of list(raw.rules).filter(isObject).slice(0, MAP_RULES)) {
    const rule = readRule(repo, r, `R${rules.length + 1}`);
    if (rule) rules.push(rule);
  }
  return { map: { summary: cut(raw.summary, 2000), assets, actors, rules }, problems };
}

/**
 * Puts the corrected entries of a second answer into the first one. In every list an entry with the same id takes the old one's place, a
 * new one is added, and the ids in "remove" are taken out. A second answer that is whole works the same way.
 */
export function mergeAnswers(before, now) {
  if (!isObject(before)) return now;
  const keyOf = (x) => (isObject(x) ? x.target ?? x.finding ?? x.id ?? x.item ?? x.name : undefined);
  const remove = new Set(list(now.remove));
  const out = { ...before };
  for (const [key, value] of Object.entries(now)) {
    if (key === 'remove') continue;
    if (isObject(value) && isObject(before[key])) { out[key] = { ...before[key], ...value }; continue; }
    if (!Array.isArray(value) || !Array.isArray(before[key]) || !value.every((x) => keyOf(x) !== undefined)) { out[key] = value; continue; }
    const byKey = new Map();
    for (const x of [...before[key], ...value]) byKey.set(keyOf(x) ?? x, x);
    out[key] = [...byKey.values()];
  }
  if (remove.size) for (const [key, value] of Object.entries(out)) {
    if (Array.isArray(value)) out[key] = value.filter((x) => !remove.has(keyOf(x))).map((x) => (isObject(x) && Array.isArray(x.findings) ? { ...x, findings: x.findings.filter((id) => !remove.has(id)) } : x));
  }
  return out;
}

const TEXT_KEYS = { attack: 'scenario', harm: 'impact', fix: 'fix' };
const SURE = { sure: 'high', certain: 'high', yes: 'high', likely: 'medium', unsure: 'low', no: 'low' };
const inside = (root, p) => { const r = path.relative(root, p); return r !== '' && !r.startsWith('..') && !path.isAbsolute(r); };
const isFile = (p) => { try { return fs.statSync(p).isFile(); } catch { return false; } };
const allowedCommand = (argv, runner) => runner.commands.some((c) => c.split(' ').every((part, i) => argv[i] === part) && !argv[c.split(' ').length]?.startsWith('-'));

/**
 * The test a problem names, as the review file wants it: { proof } or { why }. The file is the one in the command that lies in `folder`.
 * A command VSG does not start is put right when it is clear which one is meant.
 */
function readTest(repo, said, folder, runner, citations) {
  let argv = (tokenize(say(said).replace(/^(?:cd\s+\S+\s*&&\s*)?(?:\w+=\S*\s+)*/, '')).argv ?? []).map((a) => (/[\\/]/.test(a) ? a.replaceAll('\\', '/') : a));
  const files = argv.map((a) => path.resolve(repo, a)).filter((p) => inside(path.join(repo, folder), p) && isFile(p));
  if (files.length !== 1) return { why: files.length ? '"test" must name one test file only' : `"test" must be the command that runs your test, with the path of a file under ${folder}/ that exists` };
  const testFile = path.relative(repo, files[0]).split(path.sep).join('/');
  const same = runner.main && [...runner.same].sort((a, b) => b.length - a.length).find((c) => c.split(' ').every((part, i) => argv[i] === part));
  // however the project's runner was started, VSG starts it in the way that ends by itself
  if (same && path.resolve(repo, argv.at(-1)) === files[0]) argv = `${runner.main} ${testFile}`.split(' ');
  else if (!allowedCommand(argv, runner) || path.resolve(repo, argv.at(-1)) !== files[0]) {
    let text = '';
    try { text = fs.readFileSync(files[0], 'utf8'); } catch { /* said when it runs */ }
    const typed = runner.commands.includes('node --import tsx') ? 'node --import tsx' : 'node --experimental-strip-types';
    argv = `${runner.main && /\b(?:jest|vitest|describe|test|it)\b\s*[.(?]/.test(text) && !/node:test/.test(text) ? runner.main : /node:test/.test(text) ? 'node --test' : /\.[cm]?tsx?$/.test(testFile) ? typed : 'node'} ${testFile}`.split(' ');
  }
  const proof = { type: 'test', command: argv.join(' '), testFile };
  return { proof: { ...proof, ...drivenBy(repo, proof, citations) } };
}

const serious = (severity) => severity === 'critical' || severity === 'high';
/** Who attacks, what they need first and what they get, or null when one of the three is not said. */
export function readAttacker(a) {
  if (!isObject(a)) return null;
  const said = Object.fromEntries(ATTACKER.map((k) => [k, cut(a[k], 600).replace(/\s+/g, ' ')]));
  return ATTACKER.every((k) => said[k].length >= 3 && !/^(?:unknown|unclear|n\/?a|not (?:known|stated|clear)|tbd|\?+)\W*$/i.test(said[k])) ? said : null;
}

/** One problem of a reviewer's answer as the review file wants it, or null with the reasons in `problems`. */
function readProblem(repo, pass, p, n, { file, runner, usable, taken, rules }, problems) {
  const at = `problem ${n}${say(p.title) ? ` "${name(p.title)}"` : ''}`;
  const before = problems.length;
  const id = pass.firstId + n - 1;
  // a place that does not fit is left off as long as another one stands
  const wrong = [];
  const tokens = tokensFor(repo, p.lines, at, wrong).filter((t) => {
    const f = checkCitation(repo, t).file;
    if (f && usable(f)) return true;
    wrong.push({ at, why: `${name(f ?? t)} is not part of the reviewed source: tests, dependencies and build output do not count` });
    return false;
  }).slice(0, MAX_CITATIONS);
  if (!tokens.length) problems.push(wrong[0] ?? { at, why: '"lines" must list at least one place such as "src/app.ts:12-19"' });
  const facts = factsProblem(p.rating);
  const small = !facts && !serious(levelFor(p.rating));
  if (facts) problems.push({ at, why: facts });
  const finding = { id: `F${id}`, title: cut(p.title, 200), verify: cut(p.verify, 4000) || `Do what is described under "What happens" again after the repair. It must no longer work.` };
  for (const [from, to] of Object.entries(TEXT_KEYS)) { finding[to] = cut(p[from] ?? p[to], 4000); if (!finding[to] && small && from === 'harm') finding[to] = `${GETS[p.rating.gets][0].toUpperCase()}${GETS[p.rating.gets].slice(1).split(/[:;]/)[0]}.`; if (!finding[to]) problems.push({ at, why: `"${from}" is missing` }); }
  if (!finding.title) problems.push({ at, why: '"title" is missing' });
  if (problems.length !== before) return null;
  const said = say(p.sure ?? p.confidence).toLowerCase();
  finding.confidence = AGENT_CONFIDENCES.includes(said) ? said : SURE[said] ?? (small && !said ? 'high' : 'medium');
  const weakness = WEAKNESSES.includes(p.kind) ? p.kind : 'other';
  const noLimit = cut(p.noLimit, 600).replace(/\s+/g, ' ');
  if (noLimit.length >= 20) finding.noLimit = noLimit;
  const about = say(p.about).toLowerCase();
  const rating = boundFacts(p.rating, { weakness, noLimit: finding.noLimit, about });
  Object.assign(finding, { rating, severity: levelFor(rating), weakness, citations: tokens, foundBy: [pass.foundBy], reproduction: { type: 'none' } });
  // running the app is a matter of its own only as long as nobody attacks
  if (ABOUTS.includes(about) && about !== 'security' && !(about === 'question' && wrongInAnyApp({ weakness, rating })) && !(about === 'operations' && serious(finding.severity))) finding.about = about;
  const warning = cut(p.warning, 1000);
  if (warning.length >= 10 && warning !== WARNING_WORDS && !/^(?:none|nothing|no )\b.{0,30}$/i.test(warning)) finding.warning = warning;
  const attacker = readAttacker(p.attacker);
  if (attacker) finding.attacker = attacker; else if (serious(finding.severity)) finding.unstated = true; // the second look has to say it, or it is Medium
  const old = pass.earlier.find((e) => e.n === Number(p.earlier));
  if (old) Object.assign(finding, { item: old.f.item, area: old.f.area, weakness: old.f.weakness, ...(old.f.nth ? { nth: old.f.nth } : {}), earlier: old.f.id });
  else {
    const { alsoAffects, ...place } = file(tokens.map((token) => ({ ...checkCitation(repo, token), token })), finding.weakness);
    Object.assign(finding, place, alsoAffects.length ? { alsoAffects } : {});
    if (!finding.item) { problems.push({ at, why: 'VSG has nothing on its list this could belong to' }); return null; }
    const same = taken.filter((f) => f.area === finding.area && f.item === finding.item && f.weakness === finding.weakness).length;
    if (same) finding.nth = same + 1;
  }
  const covers = [...new Set(list(p.covers))].filter((x) => pass.own.some((o) => o.id === x)).slice(0, MAX_LINKS);
  if (covers.length) finding.covers = covers;
  // a question needs a sentence the owner can say yes or no to. A rule of the documents is no answer of the owner, so it does not stand for one
  const owners = finding.about === 'question' && !/^O\d+$/.test(say(p.rule)) && (say(p.rule).length < 8 || pass.ruleIds.has(say(p.rule)) || p.rule === GENERAL);
  const asked = { statement: `${OPEN_QUESTION}${finding.title}`.slice(0, 400), question: `Is this wrong for your app? ${finding.title}`.slice(0, 400) };
  const rule = ruleOf(repo, owners && !isObject(p.rule) ? asked : small && p.rule === undefined ? GENERAL : p.rule, id, pass.ruleIds, rules);
  if (rule !== undefined) finding.rule = rule;
  if (say(p.test)) {
    const { proof, why } = readTest(repo, p.test, pass.folder, runner, tokens);
    if (proof) finding.reproduction = proof;
    else problems.push({ at, why, soft: true });
  }
  return finding;
}

const MANIFEST = /(?:^|\/)(?:package(?:-lock)?\.json|npm-shrinkwrap\.json|pnpm-lock\.yaml|yarn\.lock|bun\.lockb?|requirements[\w.-]*\.txt|poetry\.lock|uv\.lock)(?::[\d-]+)?$/i;
const ADVISORY = /\bknown (?:security )?(?:holes?|vulnerabilit|flaws?)|\badvisor(?:y|ies)\b|\bCVE-\d|\bGHSA-|\b(?:outdated|vulnerable) (?:versions?|packages?|dependenc)/i;
/** Known holes in packages, which a reviewer can only recall and VSG looks up: the entry cites nothing but the list of packages and has no test. */
const aboutPackages = (p) => ADVISORY.test(say(p.title)) && !say(p.test) && list(p.lines).length > 0 && list(p.lines).every((l) => MANIFEST.test(say(l)));

const mentionsOwn = (v) => /\bvsg-proofs\b/i.test(say(v));
/** An entry about the tests the review itself wrote: VSG takes them out of the project again, so they are no problem of the app. */
const aboutOwnFiles = (p) => mentionsOwn(p.title) || (list(p.lines).length > 0 && list(p.lines).every((l) => isOwnPlace(say(l).replace(/:[\d-]+$/, ''))))
  || (mentionsOwn(`${say(p.attack)} ${say(p.harm)} ${say(p.fix)}`) && /\b(?:scratch|left ?over|left behind|leftovers?|(?:proof|review|temporary) (?:tests?|files?)|test files?)\b/i.test(say(p.title)));

/** What a reviewer can say about one of VSG's own findings. */
const OWN_ANSWERS = ['real', 'lower', 'not_a_problem', 'open_on_purpose'];
/** The ids of VSG's own findings an answer has a word about, whatever it is worth. */
export const ownAnswered = (raw) => new Set(list(raw?.vsg ?? raw?.checks).filter((v) => isObject(v) && OWN_ANSWERS.includes(v.answer) && say(v.why).length >= 20).map((v) => v.id));
/** The numbers of the entries whose facts lead to High or Critical and that do not say who attacks. */
export const unstatedNumbers = (raw) => list(raw?.problems).flatMap((p, k) => (isWritten(p) && !factsProblem(p.rating) && serious(levelFor(boundFacts(p.rating, { weakness: p.kind, noLimit: say(p.noLimit).length >= 20, about: p.about }))) && !readAttacker(p.attacker) ? [k + 1] : []));

/**
 * Reads what a reviewer reports. `ctx` is { file: filer(...), runner, usable(file) }. Every entry gets a number, so that a later answer
 * can correct it. `settled` answers VSG's open questions, `answers` what the reviewer says about the findings VSG decided itself.
 * Returns { findings, rules, settled, answers, notChecked, takenBack, gone, read, problems }; a problem marked `soft` costs nothing but the
 * test it is about.
 */
export function readReview(repo, pass, raw, ctx) {
  const problems = [];
  const res = { findings: [], rules: [], settled: [], answers: [], notChecked: [], takenBack: [], joined: [], gone: [], read: list(raw.read).filter((x) => typeof x === 'string').slice(0, 2000), problems };
  if (!Array.isArray(raw.problems)) problems.push({ at: 'problems', why: 'there must be a list "problems" (empty when you found none)' });
  for (const [k, p] of list(raw.problems).entries()) {
    if (!isObject(p)) { problems.push({ at: `problem ${k + 1}`, why: 'every problem must be an object' }); continue; }
    if (p.unwritten) continue;
    if (p.joined) { res.joined.push({ id: `F${pass.firstId + k}`, of: `F${pass.firstId + p.joined - 1}`, title: cut(p.title, 200) }); continue; }
    if (say(p.withdrawn)) { res.takenBack.push(`${cut(p.title, 200).replace(/\.$/, '') || 'A problem without a title'}: ${cut(p.withdrawn, 600)}`); continue; }
    if (aboutPackages(p)) { res.takenBack.push(`${cut(p.title, 200).replace(/\.$/, '')}: left to VSG's own check, which looks up the known holes of every package.`); continue; }
    if (aboutOwnFiles(p)) { res.takenBack.push(`${cut(p.title, 200).replace(/\.$/, '')}: this is about the tests of the review itself, and VSG takes those out of the project again.`); continue; }
    const finding = readProblem(repo, pass, p, k + 1, { ...ctx, taken: res.findings, rules: res.rules }, problems);
    if (finding) res.findings.push(finding);
  }
  const open = new Map(pass.own.map((o) => [o.id, o]));
  for (const v of list(raw.vsg ?? raw.checks).filter(isObject)) {
    if (!open.has(v.id) || !OWN_ANSWERS.includes(v.answer)) continue;
    const reason = cut(v.why, 1000);
    const tokens = tokensFor(repo, v.lines, '', []).filter((t) => ctx.usable(checkCitation(repo, t).file)).slice(0, MAX_CITATIONS);
    // an answer without a reason or without the code that shows it is no answer: the second look decides
    if (reason.length < 20 || (v.answer !== 'real' && !tokens.length)) continue;
    const o = open.get(v.id);
    open.delete(v.id);
    if (!canBeRefuted(o)) {
      const rating = v.answer === 'lower' && !factsProblem(v.rating) ? factsOf(v.rating) : null;
      res.answers.push({ target: v.id, answer: v.answer, reason, citations: tokens, ...(rating ? { rating, severity: levelFor(rating) } : {}) });
      continue;
    }
    // an open question has no rating to lower: whoever rates it says that it is real
    res.settled.push({ target: v.id, outcome: v.answer === 'real' || v.answer === 'lower' ? 'upheld' : 'refuted', reason, ...(tokens.length ? { citations: tokens } : {}) });
  }
  res.notChecked = list(raw.notChecked).map((x) => (isObject(x) ? [x.what, x.why].map(say).filter(Boolean).join(': ') : say(x))).filter((x) => x.length >= 10).map((x) => cut(x, 400).replace(/\s+/g, ' '));
  const left = new Map(pass.earlier.map((e) => [e.n, e]));
  for (const f of res.findings) if (f.earlier) for (const [n, e] of left) if (e.f.id === f.earlier) left.delete(n);
  for (const g of list(raw.gone).filter(isObject)) {
    const e = left.get(Number(g.earlier));
    if (!e || say(g.why).length < 20) continue;
    left.delete(e.n);
    res.gone.push({ id: e.f.id, why: cut(g.why, 1000) });
  }
  for (const [n, e] of left) problems.push({ at: `earlier problem ${n}`, why: `"${name(e.f.title)}" was reported earlier and the code changed since: report it with "earlier": ${n}, or put it in "gone" with what the code does now` });
  return res;
}

/** A stated total above this is a slip of the pen and not a list. Entries that arrive are never counted against it. */
const PLAUSIBLE = 5000;
// "1. ", "**12.** ", "### 3) ", "- **4.** ", "| 5 | ", "(6) ", "#7 ", "Problem 8: "
const NUMBERED = /^[ \t]{0,3}(?:#{1,6}[ \t]+|[-*+][ \t]+|\|[ \t]*)?[*_]{0,3}(?:(?:problem|finding|no\.?|nr\.?|number)[ \t]*#?(\d+)\b|\((\d+)\)|#(\d+)\b|(\d+)(?:[*_]{0,3}[ \t]*\||[.):][*_]{0,3}(?=\s)))/gim;
/**
 * How many problems are on the reviewer's list after its answers so far, in the order they came. "Total: N" says it. Numbers that go on
 * after the last known one count as well. In the third answer the fixed questions have numbers of their own, which start at 1 again: those
 * are not taken for problems, because only a row that starts right after the known number is.
 */
export function listCount(texts) {
  let known = 0;
  texts.forEach((text, k) => {
    const total = [...text.matchAll(/^[\s*_#>|-]*total(?: problems)?[\s*_]*:[\s*_]*(\d+)\b/gim)].map((m) => Number(m[1])).filter((n) => n <= PLAUSIBLE).at(-1) ?? 0;
    const numbers = [...text.matchAll(NUMBERED)].map((m) => Number(m[1] ?? m[2] ?? m[3] ?? m[4]));
    known = Math.max(known, total);
    if (!total && k < 2) { const all = new Set(numbers); while (all.has(known + 1)) known++; return; }
    let before = null;
    let counting = false;
    for (const n of numbers) {
      counting = n === known + 1 && (counting || before !== n - 1);
      if (counting) known = n;
      before = n;
    }
  });
  return known;
}

const isWritten = (p) => isObject(p) && !p.unwritten && !p.withdrawn && !p.joined;
const joinedTo = (j, at) => ({ title: say(j.title) || `Number ${at} of its list`, joined: Number(j.into) });
/**
 * The written-down list with every entry in the place of its number, so that a number means the same in every later answer. A problem
 * that was taken back keeps its place. `count` is how many the assistant says there are, the most it said anywhere. An entry with a number
 * that no such list can have (a line number, a year) is kept like one without a number: nothing that arrives is ever left out.
 * Returns { raw, count, missing: [numbers without an entry] }.
 */
export function arrangeRecord(raw, stated = 0) {
  if (!Array.isArray(raw?.problems)) return { raw, count: stated, missing: [] };
  const said = Number.isInteger(raw.count) && raw.count > 0 && raw.count <= PLAUSIBLE ? raw.count : 0;
  const most = Math.max(said, stated, raw.problems.length + list(raw.withdrawn).length) * 2 + 100;
  const n = (x) => (Number.isInteger(Number(x?.n)) && Number(x.n) >= 1 && Number(x.n) <= most ? Number(x.n) : null);
  const slots = new Map();
  const loose = [];
  for (const x of raw.problems) { const p = isObject(x) ? x : { title: name(x) }; const { n: _n, ...rest } = p; const at = n(p); if (at && !slots.has(at)) slots.set(at, rest); else loose.push(rest); }
  for (const w of list(raw.withdrawn).filter(isObject)) {
    const at = n(w);
    if (at) slots.set(at, { ...slots.get(at), title: say(w.title) || say(slots.get(at)?.title) || `Number ${at} of its list`, withdrawn: say(w.why) || 'It gave no reason.' });
  }
  // a number that is the same flaw as another entry counts only when that entry is there
  for (const j of list(raw.joined).filter(isObject)) { const at = n(j); if (at && !slots.has(at) && isWritten(slots.get(n({ n: j.into })))) slots.set(at, joinedTo(j, at)); }
  const count = Math.max(said, stated, ...slots.keys());
  // entries without a number fill what is empty, in order
  const missing = [];
  for (let k = 1; k <= count; k++) if (!slots.has(k)) { const next = loose.shift(); if (next) slots.set(k, next); else missing.push(k); }
  const { count: _count, withdrawn: _withdrawn, joined: _joined, ...rest } = raw;
  return { raw: { ...rest, problems: [...Array.from({ length: count }, (_, k) => slots.get(k + 1) ?? { title: `Number ${k + 1} of its list`, unwritten: true }), ...loose] }, count, missing };
}

const sameTitle = (a, b) => say(a).toLowerCase().replace(/\W+/g, ' ').trim() === say(b).toLowerCase().replace(/\W+/g, ' ').trim();
/**
 * Puts the answer to the last question ("is anything missing?") into the list. An entry with the number of an empty place fills it. One with
 * the number of a written entry adds only what was asked for about it: who attacks, or corrected facts. Everything else is new and goes at
 * the end, under a number of its own, so that nothing the reviewer said is lost. Returns { raw, missing, added }.
 */
export function fillMissing(raw, now, missing) {
  const problems = [...raw.problems];
  let added = 0;
  for (const p of list(now?.problems).filter(isObject)) {
    const { n: said, unwritten, ...rest } = p;
    const n = Number(said);
    const old = Number.isInteger(n) && n >= 1 ? problems[n - 1] : undefined;
    if (old?.unwritten) { if (say(rest.title)) problems[n - 1] = rest; continue; }
    if (old && (!say(rest.title) || sameTitle(rest.title, old.title))) {
      problems[n - 1] = { ...old, ...(isObject(rest.attacker) ? { attacker: rest.attacker } : {}), ...(!factsProblem(rest.rating) ? { rating: rest.rating } : {}), ...(say(rest.noLimit) ? { noLimit: rest.noLimit } : {}), ...(say(rest.warning) ? { warning: rest.warning } : {}) };
      continue;
    }
    if (say(rest.title) ? problems.some((x) => sameTitle(x?.title, rest.title)) : !say(rest.attack)) continue;
    problems.push(rest);
    added++;
  }
  for (const j of list(now?.joined).filter(isObject)) if (problems[Number(j.n) - 1]?.unwritten && isWritten(problems[Number(j.into) - 1])) problems[Number(j.n) - 1] = joinedTo(j, Number(j.n));
  for (const w of list(now?.withdrawn).filter(isObject)) {
    const n = Number(w.n);
    if (problems[n - 1]?.unwritten) problems[n - 1] = { title: say(w.title) || `Number ${n} of its list`, withdrawn: say(w.why) || 'It gave no reason.' };
  }
  const vsg = list(now?.vsg).filter(isObject);
  return { raw: { ...raw, problems, ...(vsg.length ? { vsg: [...vsg, ...list(raw.vsg)] } : {}) }, missing: missing.filter((n) => problems[n - 1]?.unwritten), added };
}

/** The entries of an answer that a list of problems is about, for the repair part, or null when the answer has to be read anew as a whole. */
export function wrongEntries(raw, problems) {
  if (!Array.isArray(raw?.problems)) return null;
  const numbers = new Set(problems.map((p) => Number(/^problem (\d+)/.exec(p.at)?.[1])).filter(Boolean));
  return { problems: [...numbers].map((n) => ({ n, ...(isObject(raw.problems[n - 1]) ? raw.problems[n - 1] : {}) })) };
}

/** Puts corrected entries back into the answer, by their number. What the correction leaves out stays as it was. */
export function mergeReview(before, now) {
  if (!Array.isArray(before?.problems)) return now;
  const out = { ...before, problems: [...before.problems] };
  for (const { n, ...p } of list(now.problems).filter(isObject)) if (Number.isInteger(n) && n >= 1 && n <= out.problems.length) out.problems[n - 1] = { ...(isObject(out.problems[n - 1]) ? out.problems[n - 1] : {}), ...p }; else if (p.earlier) out.problems.push(p);
  for (const key of ['gone', 'vsg', 'notChecked', 'read']) if (list(now[key]).length) out[key] = [...list(before[key]), ...now[key]];
  return out;
}

/**
 * Puts what a reviewer says on looking again into its answer: a number in "n" corrects that problem, anything else is a new one, and
 * "withdrawn" takes one back. The numbers stay as they are, so a problem that is taken back keeps its place.
 */
export function mergeAgain(before, now) {
  const problems = [...list(before?.problems)];
  const has = (n) => Number.isInteger(n) && n >= 1 && n <= problems.length && isObject(problems[n - 1]);
  const old = problems.length;
  for (const p of list(now.problems).filter(isObject)) {
    const { n, ...rest } = p;
    if (has(n) && n <= old) problems[n - 1] = { ...problems[n - 1], ...rest, withdrawn: undefined }; else problems.push(rest);
  }
  for (const w of list(now.withdrawn).filter(isObject)) if (has(w.n) && w.n <= old && say(w.why).length >= 20) problems[w.n - 1] = { ...problems[w.n - 1], withdrawn: cut(w.why, 1000) };
  const out = { ...before, problems };
  for (const key of ['gone', 'vsg', 'notChecked', 'read']) if (list(now[key]).length) out[key] = [...now[key], ...list(before?.[key])];
  return out;
}

/** Checks the proof part. `runner` says where tests go and which commands VSG runs. Returns { proofs: Map id -> reproduction, problems }. */
export function readProofs(repo, pass, raw, runner) {
  const problems = [];
  const proofs = new Map();
  const wanted = new Map(pass.findings.map((f) => [f.id, f]));
  for (const p of list(raw.proofs).filter(isObject)) {
    const at = `proof of ${name(p.finding)}`;
    const f = wanted.get(p.finding);
    if (!f) continue;
    wanted.delete(p.finding);
    if (p.result === 'none') {
      if (say(p.reason).length < 20) problems.push({ at, why: '"reason" must say why no test can show it' });
      else proofs.set(p.finding, { type: 'none', why: cut(p.reason, 600), ...(p.needs === 'database' ? { needs: 'database' } : {}) });
      continue;
    }
    if (p.result !== 'test') { problems.push({ at, why: '"result" must be "test" or "none"' }); continue; }
    const { proof, why } = readTest(repo, p.command, runner.folder, runner, f.citations);
    if (proof) proofs.set(p.finding, proof); else problems.push({ at, why: why.replace('"test"', '"command"') });
  }
  for (const id of wanted.keys()) problems.push({ at: `proof of ${id}`, why: 'there is no entry for this finding' });
  return { proofs, problems };
}

/** Checks the part that sorts out repeats. Returns { merged: [{ target, of, reason }], refused: [{ target, of, title, reason }], problems }. */
export function readGroups(pass, raw) {
  const problems = [];
  const merged = [];
  const refused = [];
  if (!Array.isArray(raw.groups)) return { merged, refused, problems: [{ at: 'groups', why: 'there must be a list "groups" (empty when no two findings are the same)' }] };
  const byId = new Map(pass.findings.map((f) => [f.id, f]));
  const used = new Set();
  for (const g of raw.groups.filter(isObject)) {
    const ids = [g.keep, ...list(g.same)];
    const wrong = ids.find((id) => !byId.has(id) || used.has(id)) ?? ids.find((id, n) => ids.indexOf(id) !== n);
    if (wrong !== undefined || ids.length < 2) {
      problems.push({ at: `group of ${name(g.keep)}`, why: wrong === undefined ? 'a group needs at least one id in "same"' : `${name(wrong)} is not one of the findings listed, or it is named twice` });
      for (const id of wrong === undefined ? [] : list(g.same)) refused.push({ target: name(id), of: name(g.keep), title: cut(byId.get(id)?.title ?? name(id), 200), reason: 'the group named a finding that is not listed, or named one twice' });
      continue;
    }
    for (const id of ids) used.add(id);
    // a finding kept from an earlier review stays the one that is shown, so that a retest still recognises it
    const keep = byId.get(ids.find((id) => byId.get(id).carried) ?? g.keep);
    for (const id of ids) {
      const f = byId.get(id);
      if (f === keep) continue;
      const no = (reason) => refused.push({ target: id, of: keep.id, title: cut(f.title, 200), reason });
      if (f.carried && keep.carried) { no('both are from your earlier review, and each has to be checked again by itself'); continue; }
      if (!mayBeSame(f, keep) && !ids.some((x) => x !== id && x !== keep.id && mayBeSame(f, byId.get(x)))) { problems.push({ at: `group of ${keep.id}`, why: `${id} is about another place in the code than the rest of the group: keep it apart` }); no('they are about different code and are different kinds of flaw, so one change would not show that both are repaired'); continue; }
      merged.push({ target: id, of: keep.id, title: cut(f.title, 200), reason: cut(g.why, 500) });
    }
  }
  return { merged, refused, problems };
}

/** A repair the second look puts in the place of one that would do harm, or ''. A few words, or the form's own words, are none. */
const betterFix = (c) => { const t = cut(c.fix, 4000); return t.length >= 20 && !/^only when the repair/.test(t) ? t : ''; };

/** Why one of the four things a problem needs to hold a release back is missing, in words for the owner. */
const MISSING = {
  reachable: 'Nobody can cause it with the rights, the settings and the code that exist today.', steps: 'It takes a step that is not in the attacker\'s hands.',
  beyond: 'It gives nobody more than they were entitled to.', harm: 'What it costs stays limited.',
};
const ON_PURPOSE = 'The app does this on purpose and says so to the people it affects.';
/** Whether what the second look named as the bound of the harm counts. Never for what is wrong in any app, or reaches everybody, or is Critical. */
const keptSmall = (bound, weakness, rating, level) => Object.hasOwn(BOUND_WORDS, bound ?? '') && !wrongInAnyApp({ weakness, rating })
  && level !== 'critical' && rating?.much !== 'everybody' && rating?.gets !== 'takeover' && rating?.gets !== 'run_code';
/** Said when the second look could not tell something from the repository and did not say how it judged it. */
const ASSUMED = 'The project does not show how a part of this is set up, so it was judged as such a set-up normally is.';
/** Checks the challenge pass. Returns { challenges, duplicates: [{ target, of, reason }], open: ids of serious problems without a whole answer about what may hold a release back, problems }. */
export function readChallenges(repo, pass, raw) {
  const problems = [];
  const res = { challenges: [], duplicates: [], open: [], problems };
  const all = new Map([...pass.targets, ...(pass.others ?? [])].map((t) => [t.id, t]));
  const wanted = new Map(pass.targets.map((t) => [t.id, t]));
  // the others stand as they are unless something is said about them
  const others = new Map((pass.others ?? []).map((t) => [t.id, t]));
  for (const c of list(raw.outcomes).filter(isObject)) {
    const at = name(c.target);
    const target = wanted.get(c.target) ?? others.get(c.target);
    if (!target) continue;
    if (!target.decided && c.outcome === 'open_on_purpose') c.outcome = target.own ? 'refuted' : 'unsure';
    if (others.delete(c.target) && c.outcome === 'upheld' && c.proof === undefined && !betterFix(c)) continue;
    wanted.delete(c.target);
    const before = problems.length;
    if (c.outcome === 'duplicate') {
      if (target.own || !pass.findingIds.includes(c.of) || c.of === c.target) problems.push({ at, why: '"duplicate" needs "of": the id of another finding of the review' });
      else res.duplicates.push({ target: c.target, of: c.of, reason: cut(c.reason, 1000) });
      continue;
    }
    // an open question of VSG has no rating to change: whoever rates it says that it is real
    if (target.own && c.outcome === 'rerated') c.outcome = 'upheld';
    // what VSG decided from the code is set aside only where the reviewer said so too. One reader's doubt is written down
    const lift = target.decided === true && target.mayLift === true && (c.outcome === 'open_on_purpose' || c.outcome === 'refuted');
    const onPurpose = lift && c.outcome === 'open_on_purpose' && target.signIn === true;
    if (lift) c.outcome = 'refuted'; else if (target.decided && (c.outcome === 'refuted' || c.outcome === 'open_on_purpose' || (c.outcome === 'rerated' && !target.mayLower))) c.outcome = 'unsure';
    const wrong = c.outcome === 'rerated' ? factsProblem(c.rating) : null;
    if (wrong) { problems.push({ at, why: wrong }); continue; }
    const tokens = tokensFor(repo, c.lines, at, problems);
    let kept = '';
    if (c.outcome === 'rerated' && !target.own) {
      // what only makes the app sturdier is raised by a test, or by cited code. For a missing limit the answer has to say what gets through with
      // every other limit in place: a test that simulates the sign-in service shows only that the app has no limit of its own
      const shown = (target.shown === true && target.weakness !== 'missing-rate-limit') || (say(c.noLimit).length >= 20 && tokens.length > 0);
      const rating = boundFacts(c.rating, { weakness: target.weakness, noLimit: target.noLimit || shown, about: target.about });
      if (onlySturdier(target) && !shown && serious(levelFor(rating))) { c.outcome = 'upheld'; kept = `The second look wanted it rated ${levelFor(rating)}, and showed neither with a test nor with code what gets through with the other limits in place. `; } else c.rating = rating;
    }
    // VSG's own rating is never raised here: a finding of the reviewer's own does that
    if (target.decided && c.outcome === 'rerated' && AGENT_SEVERITIES.indexOf(levelFor(c.rating)) <= AGENT_SEVERITIES.indexOf(target.severity)) c.outcome = 'upheld';
    const severity = c.outcome === 'rerated' ? levelFor(c.rating) : null;
    const lower = c.outcome === 'rerated' && AGENT_SEVERITIES.indexOf(severity) > AGENT_SEVERITIES.indexOf(target.severity);
    if ((c.outcome === 'refuted' || lower) && !tokens.length && problems.length === before) problems.push({ at, why: 'this outcome needs "lines": the code that shows it' });
    const reason = cut(`${kept}${say(c.reason)}`, 1000);
    const copy = !target.own && c.proof === 'stand_in' ? { proof: 'stand_in', proofReason: say(c.proofReason).length >= 20 ? cut(c.proofReason, 1000) : reason } : {};
    // a finding that simply stands is not asked about again for want of a longer sentence
    const entry = { target: c.target, outcome: c.outcome, reason: reason.length < 20 && c.outcome !== 'refuted' && c.outcome !== 'rerated' ? `${reason} (no further reason was given)`.trim() : reason, ...(c.outcome === 'rerated' ? { severity, rating: factsOf(c.rating) } : {}), ...copy, ...(lift ? (onPurpose ? { onPurpose: true } : { notProblem: true }) : {}), ...((!target.own || target.decided) && c.outcome !== 'refuted' && betterFix(c) ? { fix: betterFix(c) } : {}), ...(tokens.length ? { citations: tokens.slice(0, 10) } : {}) };
    if (problems.length === before) for (const why of shapeOf({ challenges: [entry] })) if (!/citations must list/.test(why)) problems.push({ at, why });
    if (problems.length === before) res.challenges.push(entry);
  }
  for (const id of wanted.keys()) problems.push({ at: id, why: 'there is no outcome for this id' });
  // What may hold a release back: four answers for every Critical and High that somebody attacks. One that is missing makes it Medium at most
  // and takes it out of the way of the release; without all four nothing is raised that far either.
  const rate = new Set(pass.rate ?? []);
  const gone = (id) => res.duplicates.some((d) => d.target === id) || res.challenges.some((c) => c.target === id && c.outcome === 'refuted' && all.get(id).severity !== 'critical' && !all.get(id).kept);
  const levelNow = (id) => res.challenges.find((c) => c.target === id && c.outcome === 'rerated')?.severity ?? all.get(id).severity;
  const ratingNow = (id) => res.challenges.find((c) => c.target === id)?.rating ?? all.get(id).rating;
  const raised = (id) => !all.get(id).own && !serious(all.get(id).severity) && serious(levelNow(id));
  /** Nobody has to answer for what came down by its own facts, or for what nobody attacks. */
  const free = (id) => gone(id) || !serious(levelNow(id)) || isBusiness(ratingNow(id));
  for (const t of list(raw.holds).filter(isObject)) {
    const target = all.get(t.target);
    if (!target || (target.own && !rate.has(t.target)) || gone(t.target) || (!rate.has(t.target) && !raised(t.target))) continue;
    rate.delete(t.target);
    const at = name(t.target);
    let said = res.challenges.find((c) => c.target === t.target);
    const stand = (reason) => { if (!said) { said = { target: t.target, outcome: 'upheld', reason }; res.challenges.push(said); } return said; };
    if (target.unstated) {
      const attacker = readAttacker(t);
      stand('The problem stands. The second look was asked who attacks and what they need first.');
      if (attacker) said.attacker = attacker; else said.unstated = true;
    }
    // no app does on purpose what is wrong in any app: then nobody can say what was meant, and it stays as it is
    const answers = Object.fromEntries(Object.keys(HOLDS).map((k) => [k, isOpenAnswer(t[k]) || (t[k] === 'intended' && (k !== 'beyond' || wrongInAnyApp({ weakness: target.weakness, rating: ratingNow(t.target) }))) ? 'cannot_tell' : t[k]]));
    // harm that a limit, the person's own rights or the owner's switch keeps small does not hold a release back, whatever was said beside it
    const bounded = keptSmall(t.bound, target.weakness, ratingNow(t.target), levelNow(t.target));
    if (bounded) answers.harm = 'no';
    const fails = failing(answers);
    if (!fails) { if (!free(t.target)) problems.push({ at, why: `its entry in "holds" needs ${Object.keys(HOLDS).join(', ')}, each "yes", "no" or "cannot_tell"`, soft: true }); continue; }
    const own = tokensFor(repo, t.lines, at, []);
    if (!own.length) { if (!free(t.target)) problems.push({ at, why: 'its entry in "holds" needs "lines": the code that shows it', soft: true }); continue; }
    const tokens = [...new Set([...own, ...(said?.citations ?? [])])].slice(0, 10);
    const texts = Object.fromEntries(HOLDS_TEXTS.map((k) => [k, cut(t[k], 1500)]).filter(([, v]) => v.length >= 10));
    // what nobody can tell lowers nothing: the owner reads what was assumed, and what to check
    if (Object.values(answers).includes('cannot_tell')) texts.assumed ??= ASSUMED; else { delete texts.assumed; delete texts.check; }
    const holds = { ...answers, ...texts };
    if (!fails.length) { stand(say(t.limits).length >= 20 ? cut(t.limits, 1000) : 'The problem stands: somebody can do it today, every step is in their hands, and the harm is real.'); if (!target.own) Object.assign(said, { holds, citations: tokens }); continue; }
    if (said?.outcome === 'refuted') { said.holds = holds; continue; }
    const now = levelNow(t.target);
    const level = answers.beyond === 'intended' ? 'low' : serious(now) ? 'medium' : now;
    const reason = cut(`${fails.map((k) => (answers[k] === 'intended' ? ON_PURPOSE : k === 'harm' && bounded ? BOUND_WORDS[t.bound] : MISSING[k])).join(' ')} ${say(t.limits)}${said && !say(t.limits) ? ` ${said.reason}` : ''}`, 1000);
    const entry = { ...said, target: t.target, outcome: 'rerated', reason, severity: level, ...(target.own ? {} : { holds }), citations: tokens };
    if (said) Object.assign(said, entry); else res.challenges.push(entry);
  }
  for (const id of rate) {
    if (all.get(id).unstated && !gone(id)) {
      const said = res.challenges.find((c) => c.target === id);
      if (said) said.unstated = true; else res.challenges.push({ target: id, outcome: 'upheld', unstated: true, reason: 'The problem stands, and the second look did not say who attacks and what they need first.' });
    }
    if (!free(id)) problems.push({ at: id, why: 'there is no entry in "holds" that says whether it can hold the release back', soft: true });
  }
  for (const c of res.challenges) {
    if (c.outcome !== 'rerated' || !raised(c.target) || isBusiness(c.rating) || failing(c.holds)?.length === 0) continue;
    problems.push({ at: c.target, why: `it is raised to ${c.severity}, so it needs an entry in "holds" with all four answers and the lines`, soft: true });
    c.reason = cut(`The second look wanted it rated ${c.severity}, and did not show all that such a rating needs. ${c.reason}`, 1000);
    c.outcome = 'upheld';
    delete c.severity; delete c.rating;
  }
  res.open = [...all.values()].filter((t) => !t.own && !free(t.id) && !failing(res.challenges.find((c) => c.target === t.id)?.holds)).map((t) => t.id);
  // every serious problem needs a word on its repair; a repair that does harm is replaced
  const open = new Set(pass.repairs ?? []);
  const over = new Set([...res.challenges.filter((c) => c.outcome === 'refuted'), ...res.duplicates].map((c) => c.target));
  for (const r of list(raw.repairs).filter(isObject)) {
    if (!(pass.findingIds.includes(r.target) || pass.ownIds?.includes(r.target)) || over.has(r.target)) continue;
    open.delete(r.target);
    if (r.check !== 'harm') { if (r.check !== 'ok') problems.push({ at: r.target, why: 'its entry in "repairs" needs "check": "ok" or "harm"', soft: true }); continue; }
    const fix = betterFix(r);
    if (!fix) { problems.push({ at: r.target, why: 'its repair does harm, so "repairs" needs the better one in "fix"', soft: true }); continue; }
    const said = res.challenges.find((c) => c.target === r.target);
    if (said) { said.fix = fix; said.reason = cut(`${said.reason} The first repair: ${cut(r.why, 600)}`, 1000); }
    else res.challenges.push({ target: r.target, outcome: 'upheld', reason: say(r.why).length >= 20 ? cut(r.why, 1000) : 'The problem stands, and its first repair would have done harm.', fix });
  }
  for (const id of open) if (!over.has(id)) problems.push({ at: id, why: 'there is no word on its repair in "repairs"', soft: true });
  return res;
}

/** Checks the pass about packages with known holes. Returns { packages, problems }. */
export function readPackages(repo, pass, raw) {
  const problems = [];
  const packages = [];
  const wanted = new Set(pass.targets);
  for (const p of list(raw.packages).filter(isObject)) {
    if (!wanted.delete(p.target)) continue;
    const at = name(p.target);
    const before = problems.length;
    if (!PACKAGE_ANSWERS.includes(p.answer)) { problems.push({ at, why: `"answer" must be one of ${PACKAGE_ANSWERS.join(', ')}` }); continue; }
    const tokens = tokensFor(repo, p.lines, at, problems);
    if (p.answer !== 'cannot_tell' && !tokens.length && problems.length === before) problems.push({ at, why: `"${p.answer}" needs "lines": the app's own code that shows it` });
    const entry = { target: p.target, answer: p.answer, reason: cut(p.reason, 1000), ...(tokens.length ? { citations: tokens.slice(0, 10) } : {}) };
    if (problems.length === before) for (const why of shapeOf({ packages: [entry] })) problems.push({ at, why });
    if (problems.length === before) packages.push(entry);
  }
  for (const id of wanted) problems.push({ at: id, why: 'there is no answer about this package' });
  return { packages, problems };
}
