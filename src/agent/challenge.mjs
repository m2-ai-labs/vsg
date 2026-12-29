// The second look (docs/review-contract.md, section 9). A fresh assistant run tries to refute each finding, and each "could not
// verify" item of VSG's own checks, by reading the code. What it says is still the assistant's judgment, so its reach is limited here:
//   - it can never refute a finding that a test of the app showed. It can correct the rating of a proven finding, because a test shows
//     that something happens and not how bad it is;
//   - it cannot take a finding off the list that two reviewers found without knowing of each other: one opinion does not outweigh two;
//   - a Critical comes down to High on corrected facts alone, and further only when cited code shows that one of the four things a problem
//     needs to hold a release back is missing (rating.mjs, HOLDS). Then it is Medium at most, like every other one. What nobody can tell from
//     the repository lowers nothing;
//   - every refutation and every lower rating has to cite lines that hold code;
//   - what VSG's own checks decided from the app's code is a rule's opinion, and a reader who knows the app may correct it. Setting one aside
//     takes both the reviewer and the second look; a lower rating takes the second look and the lines that show it. It is never raised, and
//     it may get a better repair. A key that was found, a package and what a live site answered are facts, and stay as they are;
//   - so is one for which nobody can say who attacks, what they need and what they get;
//   - whatever it sets aside stays listed in the report with the reason.
import { severityRank } from '../core/findings.mjs';
import { isSameFlaw } from '../core/twins.mjs';
import { wrongInAnyApp } from '../core/review-policy.mjs';
import { failing, factsOf, HOLDS_TEXTS, levelFor, LOWERED_BY_NEED } from './rating.mjs';
import { agreedBy } from './schema.mjs';

/** VSG's own open questions: the only findings of VSG's own that a second look may set aside. */
export const canBeRefuted = (f) => f.unverified === true && f.blocking !== true && f.check !== 'agent-review';

const SIGN_IN_CHECKS = new Set(['route-auth', 'server-action-auth']);
/** A must-fix that may turn out to be public on purpose. */
export const canBeLifted = (f) => SIGN_IN_CHECKS.has(f.check) && f.unverified !== true;
const READ_FROM_CODE = new Set(['code', 'supabase', 'config', 'workflow', 'iac']);
/** One of VSG's own findings that rests on reading code, so that a reader may lower it or set it aside. */
export const canBeJudged = (f) => READ_FROM_CODE.has(f.category) && f.unverified !== true && f.check !== 'agent-review';

/**
 * Applies `doc.challenges`. `accepted` are the accepted findings ({ f, ... }), `own` maps the id of VSG's own open findings to them,
 * `byHand` is a review without `vsg review`: one reader wrote it all, and setting VSG's own result aside or lowering it takes two.
 * `stateOf(id)` gives the test state of an accepted finding and `readCode(tokens)` returns { cited, code, problems }.
 * Returns { withdrawn: Map id -> entry, rated: Map id -> severity, facts: Map id -> rating facts, said: Map id -> entry, refutedOwn: Map id -> entry, lifted: Map id -> entry,
 * holds: Map id -> { fails, where, was, and the texts of HOLDS_TEXTS }, the four answers about what may hold a release back,
 * ownRated: Map id -> entry, attackers: Map id -> { who, before, gets }, asked: Set of ids that are a question for the owner, overruled: Set, problems }.
 */
export function settleChallenges(challenges, { accepted, own, stateOf, readCode, place, clean, byHand = false }) {
  const byId = new Map(accepted.map((a) => [a.f.id, a]));
  const res = { withdrawn: new Map(), rated: new Map(), facts: new Map(), holds: new Map(), said: new Map(), refutedOwn: new Map(), lifted: new Map(), ownRated: new Map(), attackers: new Map(), asked: new Set(), overruled: new Set(), problems: [] };
  const seen = new Set();
  /** A test shows what the code does, and not how much that matters: without all four answers it is Medium at most. */
  const cap = (entry) => { if (severityRank(entry.from) <= severityRank('medium')) return; entry.to = 'medium'; entry.effect += ', and rated Medium for the reason above'; res.rated.set(entry.target, 'medium'); };
  for (const c of challenges ?? []) {
    const bad = (why) => res.problems.push({ at: `second look at ${clean(c.target, 30)}`, why });
    if (seen.has(c.target)) { bad('this id already has an outcome earlier in the file'); continue; }
    seen.add(c.target);
    const { cited, code, problems } = readCode(c.citations);
    if (problems.length) { for (const p of problems) bad(p); continue; }
    const isOwn = c.target.startsWith('VSG-');
    const a = byId.get(c.target);
    const o = own.get(c.target);
    if (isOwn ? !o : !a) { bad(isOwn ? "it is not an open finding of VSG's own checks in this run" : 'it is not an accepted finding in this file'); continue; }
    const decided = isOwn && !canBeRefuted(o);
    if (byHand && decided && (c.outcome === 'refuted' || c.outcome === 'rerated')) { bad('VSG found the thing itself here, and in a review by hand one reader cannot change that: fix it, or have the owner accept it. vsg review has two readers judge it'); continue; }
    const lifts = decided && c.outcome === 'refuted' && ((c.onPurpose === true && canBeLifted(o)) || (c.notProblem === true && canBeJudged(o)));
    if (decided && !lifts && (c.outcome === 'refuted' || (c.outcome === 'rerated' && !canBeJudged(o)))) { bad('VSG found the thing itself here, or the answer does not say that it is no problem or meant to be so, so a second look cannot change it: fix it, or have the owner accept it'); continue; }
    if (isOwn && !decided && c.outcome === 'rerated') { bad('one of VSG\'s own open questions cannot be re-rated: use "refuted", "upheld" or "unsure"'); continue; }
    // the level follows from the corrected facts when they are given
    const from = isOwn ? o.severity : a.f.severity;
    const fails = failing(c.holds);
    const missing = fails?.length > 0;
    const stated = c.outcome === 'rerated' ? (c.rating ? levelFor(c.rating) : c.severity) : null;
    // one of the four is missing: Medium at most, whatever the facts of the rating lead to
    const level = stated !== null && missing && severityRank(stated) > severityRank('medium') ? (severityRank(c.severity) <= severityRank('medium') ? c.severity : 'medium') : stated;
    const lowers = level !== null && severityRank(level) < severityRank(from);
    const capped = missing || LOWERED_BY_NEED.has(c.needs);
    const step = lowers && from === 'critical' && !capped ? 'high' : level;
    if ((c.outcome === 'refuted' || lowers) && !code.length) { bad(`a ${lowers ? 'lower rating' : 'refutation'} must cite lines that hold code, not blank lines or comments`); continue; }
    const entry = { target: c.target, outcome: c.outcome, reason: clean(c.reason, 1000), where: cited.map(place) };
    if (isOwn) {
      if (lifts) res.lifted.set(c.target, { ...entry, kind: c.onPurpose ? 'public' : 'no_problem' });
      else if (c.outcome === 'refuted') res.refutedOwn.set(c.target, entry);
      else {
        // a rule may be too hard on the app; it is never made harder here, because the reviewer has an entry of its own for that
        const change = decided && lowers ? { from, to: step, effect: `rated ${step}` } : {};
        const said = { ...entry, ...(decided ? { decided: true, title: clean(o.title, 200) } : {}), ...change, ...(c.fix ? { fix: clean(c.fix, 4000) } : {}) };
        res.said.set(c.target, said);
        if (change.to) res.ownRated.set(c.target, said);
      }
      continue;
    }
    // what is wrong in any app is never put to the owner as a question
    const everywhere = wrongInAnyApp({ weakness: a.f.weakness, rating: a.f.rating });
    entry.title = clean(a.f.title, 200);
    entry.item = clean(a.f.item, 200);
    entry.from = a.f.severity;
    if (fails && code.length) {
      entry.holds = { fails, ...Object.fromEntries(['reachable', 'steps', 'beyond', 'harm'].map((k) => [k, c.holds[k]])), ...Object.fromEntries(HOLDS_TEXTS.filter((k) => c.holds[k]).map((k) => [k, clean(c.holds[k], 1500)])), where: cited.map(place), was: a.f.severity };
      res.holds.set(c.target, entry.holds);
      if (c.outcome !== 'refuted' && c.holds.beyond === 'intended' && !everywhere) res.asked.add(c.target);
    }
    const proven = stateOf(c.target) === 'reproduced';
    if (c.outcome === 'refuted' && proven) {
      entry.effect = 'kept: a test showed this problem, and a test counts for more than an opinion';
      res.overruled.add(c.target);
      if (missing) cap(entry);
    } else if (c.outcome === 'refuted') {
      if (agreedBy(a.f) > 1) {
        entry.effect = 'kept: two reviewers found it without knowing of each other';
        res.overruled.add(c.target);
        if (missing) cap(entry);
      } else if (a.f.severity === 'critical') {
        entry.to = missing ? 'medium' : 'high';
        entry.effect = `kept, and rated ${missing ? 'Medium' : 'High'}: only a test or the owner can clear a Critical problem`;
        res.rated.set(c.target, entry.to);
        res.overruled.add(c.target);
      } else {
        entry.effect = 'taken off the list of problems';
        res.withdrawn.set(c.target, entry);
      }
    } else if (c.outcome === 'rerated') {
      const to = step;
      entry.to = to;
      entry.effect = to === level ? `rated ${to}${to === a.f.severity ? ', as before' : ''}` : `rated ${to}: a Critical problem can only lose one step`;
      if (c.rating && (missing || to === level)) res.facts.set(c.target, factsOf(c.rating));
      res.rated.set(c.target, to);
      if (c.intended && !everywhere) res.asked.add(c.target);
    } else entry.effect = c.outcome === 'upheld' ? 'stands' : 'stands: the second look could not decide';
    if (c.attacker) res.attackers.set(c.target, Object.fromEntries(Object.entries(c.attacker).map(([k, v]) => [k, clean(v, 600)])));
    const now = res.rated.get(c.target) ?? a.f.severity;
    if (c.unstated && !c.attacker && !res.withdrawn.has(c.target) && severityRank(now) > severityRank('medium')) {
      entry.to = 'medium';
      entry.effect = 'rated medium: neither the reviewer nor the second look could say who attacks, what they need first and what they get';
      res.rated.set(c.target, 'medium');
    }
    if (c.fix && c.outcome !== 'refuted') { entry.fix = clean(c.fix, 4000); entry.effect += '. It gave a better repair, because the first one would have done harm'; }
    res.said.set(c.target, entry);
  }
  return res;
}

/** The file under raw/agent-review that keeps the rating and the repair VSG's own checks gave, for each finding where a reader changed them. */
export const AS_CHECKED = 'own-as-checked.json';

/**
 * Takes off VSG's own findings what an earlier report put on them, in place, so that each is again what the check said. `raw` is the
 * review's folder of evidence, as { file: text }. Whatever reads findings.json to judge it again calls this first.
 */
export function restoreOwn(findings, raw) {
  const before = text(raw?.[AS_CHECKED]) ?? {};
  for (const f of findings) {
    if (f.check === 'agent-review') continue;
    // an older VSG kept the originals in the finding itself
    for (const key of ['fixAlone', 'ownFix']) if (f[key] !== undefined) { f.fix = f[key]; delete f[key]; }
    if (f.ratedAlone !== undefined) { f.severity = f.ratedAlone; delete f.ratedAlone; }
    const was = Object.hasOwn(before, f.id) ? before[f.id] : null;
    if (was) { f.severity = was.severity; if (was.fix === undefined) delete f.fix; else f.fix = was.fix; if (was.verify !== undefined) f.verify = was.verify; }
    for (const key of ['lifted', 'judged', 'notReviewed', 'warning']) delete f[key];
  }
  return findings;
}

const JUDGED = new Set(['upheld', 'rerated']);
/**
 * Puts what the readers said about VSG's own findings on them, in place and before the policy decides: the ones set aside (`lifted`), a
 * lower rating (`judged`) and a better repair. Where the reviewer has an entry of its own about the same flaw, that entry was judged by
 * somebody who read the app, so its repair is used, and its rating too once the second look upheld or corrected it. A must-fix nobody
 * answered for is marked (`notReviewed`). One that is set aside keeps no repair text: nobody is to repair what is meant to be so. What the check itself said goes into `evidence`, never into the finding: its repair may be the very
 * thing the reader warned about.
 */
export function applySecondLook(findings, evidence) {
  const record = text(evidence?.['ingest.json']);
  if (!record) return findings;
  const byId = (list) => new Map((list ?? []).map((x) => [x.id, x]));
  const lifted = byId(record.lifted);
  const rated = byId(record.ownRatings);
  const fixes = byId(record.ownFixes);
  const answered = new Set((record.secondLook ?? []).map((s) => s.target));
  const told = findings.filter((f) => f.check === 'agent-review' && f.review && f.status !== 'accepted');
  const before = {};
  for (const f of findings) {
    if (f.check === 'agent-review') continue;
    const was = { severity: f.severity, ...(f.fix === undefined ? {} : { fix: f.fix }), ...(f.verify === undefined ? {} : { verify: f.verify }) };
    const up = lifted.get(f.id);
    if (up && (canBeLifted(f) || canBeJudged(f))) { f.lifted = { kind: up.kind ?? 'public', reason: up.reason, where: up.cited }; f.severity = 'info'; for (const key of ['fix', 'verify', 'warning']) delete f[key]; before[f.id] = was; continue; }
    const twin = told.filter((t) => isSameFlaw(f, t.review)).sort((a, b) => severityRank(b.severity) - severityRank(a.severity))[0];
    const seen = twin && JUDGED.has(twin.review.secondLook?.outcome) ? { severity: twin.severity, reason: twin.review.secondLook.reason, where: [] } : null;
    const level = rated.get(f.id) ?? seen;
    if (level && canBeJudged(f) && severityRank(level.severity) < severityRank(f.severity)) { f.judged = { severity: level.severity, from: f.severity, reason: level.reason, where: level.cited ?? [] }; f.severity = level.severity; before[f.id] = was; }
    const fix = fixes.get(f.id)?.fix ?? twin?.fix;
    if (fix && fix !== f.fix) { f.fix = fix; before[f.id] = was; }
    if (twin?.review.warning) f.warning = twin.review.warning;
    if (record.method && !twin && !answered.has(f.id) && canBeJudged(f) && severityRank(f.severity) >= severityRank('high')) f.notReviewed = true;
  }
  if (Object.keys(before).length) evidence[AS_CHECKED] = JSON.stringify(before);
  return findings;
}

const text = (value) => { try { return typeof value === 'string' ? JSON.parse(value) : value ?? null; } catch { return null; } };

/** The file under raw/agent-review that keeps what was set aside, whole, so that a later vsg report starts from everything VSG found. */
export const SET_ASIDE = 'set-aside.json';

/**
 * Takes VSG's own open questions that the second look refuted out of `findings` (in place), after the verdict and the comparison were
 * worked out with them still in. They were never blocking, so nothing about the verdict changes; they stop being listed as open.
 * One that stands in the place of an earlier must-fix is left alone: the comparison holds that against this run.
 */
export function setAsideRefuted({ findings, comparison, evidence }) {
  const record = text(evidence?.['ingest.json']);
  const refuted = new Set((record?.refutedOwn ?? []).map((r) => r.id));
  if (!refuted.size) return [];
  const held = new Set((comparison?.unresolved ?? []).map((f) => f.subject).filter(Boolean));
  const aside = findings.filter((f) => refuted.has(f.id) && canBeRefuted(f) && f.status !== 'accepted' && !(f.subject && held.has(f.subject)));
  if (!aside.length) return [];
  const gone = new Set(aside.map((f) => f.fingerprint));
  findings.splice(0, findings.length, ...findings.filter((f) => !gone.has(f.fingerprint)));
  if (comparison) {
    comparison.items = comparison.items.filter((i) => !(gone.has(i.current?.fingerprint) && (i.state === 'new' || i.state === 'still_present')));
    for (const state of ['still_present', 'new']) comparison.counts[state] = comparison.items.filter((i) => i.state === state).length;
  }
  evidence[SET_ASIDE] = JSON.stringify(aside);
  record.refutedOwn = record.refutedOwn.filter((r) => aside.some((f) => f.id === r.id));
  evidence['ingest.json'] = record;
  return aside;
}

/** What an earlier vsg report set aside, so that it is judged afresh. */
export const setAsideEarlier = (raw) => {
  const list = text(raw?.['agent-review']?.[SET_ASIDE]);
  return Array.isArray(list) ? list.filter((f) => f && typeof f.fingerprint === 'string') : [];
};
