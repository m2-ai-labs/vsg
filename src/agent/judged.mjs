// What the review file only claims. VSG cannot check that an item really is protected or really needs no review, so the report
// lists every such answer with the assistant's own reason.
import fs from 'node:fs';
import path from 'node:path';
import { scrubText } from '../core/findings.mjs';
import { MAX_OBSERVATIONS_SHOWN } from './schema.mjs';

export const JUDGED_HEADING = 'Judged by your assistant, not checked by VSG';
export const JUDGED_NOTE = 'VSG only checked that any lines your assistant cited exist and that the review belongs to this version of the code. It did not check that these answers are true.';
const CLAIMS = ['protected', 'has_findings', 'not_applicable', 'not_checkable', 'disputed'];
/** How many of the files an entry-point item names the review has to account for. */
export const MAX_REQUIRED_FILES = 40;
// The four kinds of evidence, by what was really driven. A test never says more than that.
export const REPORTED = 'Reported from code';
export const OBSERVED = {
  isolated_test: 'Observed in an isolated test of your code (some services simulated)',
  local_database: 'Observed with a local database and your rules',
  running_copy: 'Observed in a running local copy',
  // a review file of an older version does not say what its test runs
  unstated: 'Observed in a test that does not say what it runs',
};
/** The word for a count of them. */
export const CONFIRMED = 'Observed in a test VSG ran';
export const NOT_SHOWN = `${REPORTED}, test did not show it`;
export const INCONCLUSIVE = `${REPORTED}, test could not decide`;
export const NO_TEST = `${REPORTED}, no test`;
export const SHOWN_ON_COPY = `${REPORTED}. A test showed it only on a copy your assistant wrote, not on your app`;
export const SHOWN_ON_RULES_COPY = `${REPORTED}. A test showed it only on a copy of your rules, not on your database`;
export const NEEDS_DATABASE = `${REPORTED}. Only a test on a real database can show it, and none ran here`;

/** One wording for how far a review finding was proved, used by the terminal, report.md and the evidence. */
export function testState(review) {
  if (review?.reproduction === 'reproduced') return OBSERVED[review.evidence] ?? OBSERVED.unstated;
  if (review?.reproduction === 'inconclusive') return INCONCLUSIVE;
  if (review?.reproduction === 'not-reproduced') return NOT_SHOWN;
  if (review?.reproduction === 'shown-on-copy') return review.database ? SHOWN_ON_RULES_COPY : SHOWN_ON_COPY;
  if (review?.database) return NEEDS_DATABASE;
  const ran = review?.reproduction === 'did-not-run' || review?.testRan === true;
  return ran ? `${NO_TEST} (its test did not run)` : NO_TEST;
}

const read = (value) => {
  try { return typeof value === 'string' ? JSON.parse(value) : value; } catch { return null; }
};

export const READING_HEADING = 'What your assistant read';
/** How much of the listed code was read, in one or two sentences. It is never put as "checked" or "safe". */
export function readingLine(r) {
  if (!r?.listed) return '';
  const things = (n) => `${n} ${n === 1 ? 'entry point or table' : 'entry points and tables'}`;
  if (r.unclear === r.listed && !r.opened) return `VSG could not tell from your assistant's log whether it read the ${things(r.listed)} VSG lists.`;
  const who = r.basis === 'said' ? 'Your assistant says it read' : 'Your assistant read';
  const were = (n, one, many) => (n === 1 ? one : many);
  const first = r.sentBack ? ` At first ${r.sentBack} ${were(r.sentBack, 'was', 'were')} left out, and VSG sent ${were(r.sentBack, 'it', 'them')} back.` : '';
  const doubt = r.unclear ? ` For ${r.unclear === r.listed ? 'all' : r.unclear} of them VSG could not tell from its log.` : '';
  const only = r.searched ? ` ${r.searched} more ${were(r.searched, 'was', 'were')} only searched, not read.` : '';
  const kept = r.kept ? ` ${r.kept} of them ${were(r.kept, 'was', 'were')} read in your earlier review and did not change.` : '';
  const all = r.opened === r.listed ? (r.listed === 1 ? 'the one entry point or table' : `all ${things(r.listed)}`) : `${r.unclear ? 'at least ' : ''}${r.opened} of the ${things(r.listed)}`;
  return `${who} ${all} VSG lists${r.basis === 'said' ? ' (its log does not show which)' : ''}.${doubt}${only}${first}${kept}`;
}
/** Said beside a problem that more than one reviewer found without knowing of the other. */
export const agreedLine = (review) => (review?.agreed > 1 ? 'Two reviewers found this independently' : '');

export const BROKEN_HEADING = 'Money and things that do not work';
export const ASIDE_HEADING = 'Set aside, with the reason';
export const NOT_REVIEWED = 'Not reviewed by the assistant: only VSG\'s fixed rule says so';

export const OBSERVATIONS_HEADING = 'Suggestions from your assistant, not findings';

// What stays uncertain about a finding, as codes. The words are made here, after everything is decided.
const UNCERTAIN = {
  'test-disagrees': 'a test did not show it, so either the finding or the test is wrong',
  'test-undecided': 'the test could not decide',
  'services-simulated': 'the test replaced some services with stand-ins',
  'copy-only': 'the test ran a copy and not the app',
  'second-look-unsure': 'the second look could not decide',
  'second-look-disputes': 'the second look says the code prevents it',
  'attacker-not-stated': 'nobody could say who attacks, what they need first and what they get, so it is not rated above Medium',
  'reviewer-unsure': 'your assistant is not sure of it itself',
  'rule-assumed': 'the rule it rests on is VSG\'s guess',
  'code-changed': 'the code changed since somebody looked at it',
};
export const uncertainWords = (codes) => (codes ?? []).filter((c) => Object.hasOwn(UNCERTAIN, c)).map((c) => UNCERTAIN[c]);

/** The observations of this run: { total, items (the first few), more, leftOut }, or null when there are none to show. */
export function observationsOf(ingest) {
  const all = read(ingest)?.observations;
  if (!all?.items?.length && !all?.leftOut?.length) return null;
  const items = all.items.slice(0, MAX_OBSERVATIONS_SHOWN);
  return { total: all.items.length, items, more: all.items.length - items.length, leftOut: all.leftOut ?? [] };
}

/** The parts of the review file VSG did not accept, one line each, for report.md. */
export function notAcceptedOf(ingest) {
  const record = read(ingest);
  return [
    ...(record?.rejected ?? []).map((r) => `Review finding rejected: ${r.title}. VSG did not accept this finding from your assistant: ${r.problems.join('; ')}.`),
    ...(record?.rejectedDispositions ?? []).map((r) => `Review entry ignored: ${r.item}. VSG did not accept the review file's entry for ${r.item} (${r.status}): ${r.problems.join('; ')}.`),
  ];
}

export const minutes = (ms) => { const n = ms < 90_000 ? Math.round(ms / 1000) : Math.round(ms / 60_000); return `${n} ${ms < 90_000 ? 'second' : 'minute'}${n === 1 ? '' : 's'}`; };
/** How long the assistant worked and what it says that cost, or '' when nothing was started by VSG. */
export function spentLine(m) {
  if (!m?.driver) return '';
  const cost = Number.isFinite(m.cost) ? ` It puts the cost at ${m.costKnown === false ? 'more than ' : ''}${m.cost.toFixed(2)} US dollars at list prices; on a monthly plan that comes out of the plan.` : ' It did not say what that cost.';
  return `Your assistant worked for ${minutes(m.assistantMs)} in all, and ${minutes(m.wallMs)} went by.${cost}`;
}

/**
 * What to say when the assistant, or the safeguard of the model behind it, would not do the review: { said, then, commands }, or null.
 * VSG does not ask again in other words. It is not a result about the app.
 */
export function refusalWords(m) {
  const s = m?.stopped;
  if (!s) return null;
  const quote = s.quote ? ` It said: "${s.quote.replace(/"/g, "'")}"` : '';
  const other = /codex/i.test(m.assistant ?? '') ? { name: 'Claude Code', id: 'claude' } : { name: 'Codex', id: 'codex' };
  return {
    said: s.kind === 'declined' ? `${m.assistant} (${m.model}) declined to do the review, so the review is not done. That says nothing about your app.${quote}`
      : `The safeguard of the model that ${m.assistant} uses (${m.model}) stopped the review part-way, so the review is not complete. What the assistant had reported by then is in this result.${quote}`,
    then: `Do the review with another assistant (${other.name}, if you have it) or with another model of ${m.assistant}`,
    commands: [`--assistant ${other.id}`, '--model <name of another model>'],
  };
}

/**
 * `ingest` is the ingest.json evidence of this run (an object or its text). Returns { note, protected, notApplicable, items:
 * [{ item, status, reason }] } for the answers VSG accepted, or null when this run checked no review.
 */
export function judgedByAssistant(out, ingest) {
  const record = read(ingest);
  if (!record?.dispositions) return null;
  let doc = null;
  try { doc = read(fs.readFileSync(path.join(out, 'agent', 'findings.json'), 'utf8')); } catch { /* the reasons are then left empty */ }
  const ignored = new Set((record.rejectedDispositions ?? []).map((r) => r.index));
  const given = new Map();
  (Array.isArray(doc?.dispositions) ? doc.dispositions : []).forEach((d, index) => {
    if (!ignored.has(index) && CLAIMS.includes(d?.status)) given.set(`${d.status}\u0000${d.item}`, d.status === 'protected' ? d.note : d.reason);
  });
  const items = Object.entries(record.dispositions).filter(([, status]) => CLAIMS.includes(status)).map(([item, status]) => ({
    item, status, reason: scrubText(String(given.get(`${status}\u0000${item}`) ?? '')).replace(/\s+/g, ' ').trim().slice(0, 1000),
    // a whole-app question whose problems are filed on other items is never counted as protected
    ...(status === 'has_findings' ? { findings: record.areaFindings?.[item] ?? [] } : {}),
  }));
  const count = (status) => items.filter((i) => i.status === status).length;
  return {
    note: JUDGED_NOTE, protected: count('protected'), hasFindings: count('has_findings'), notApplicable: count('not_applicable'), notCheckable: count('not_checkable'), disputed: count('disputed'), items,
    // what vsg review can show from the assistant's own log, and what the reviewers say they could not judge
    reading: record.reading ?? null, notChecked: record.notChecked ?? [],
    // each item once, however many areas of the review it belongs to
    accountedFor: record.items?.accountedFor ?? null, toReview: record.items?.toReview ?? null,
    rules: record.rules ?? [], limits: record.limits ?? null,
    // Tables and buckets no Supabase SQL creates, whatever the review says about them, and files VSG did not ask the review to cover.
    // What a second look set aside. It is listed on its own and never counted as protected or as checked by VSG.
    refuted: record.refutedOwn ?? [], withdrawn: record.withdrawn ?? [], lifted: record.lifted ?? [], method: record.method ?? null,
    noDatabaseRules: record.noDatabaseRules ?? [], filesNotRequired: record.filesNotRequired ?? [],
  };
}
