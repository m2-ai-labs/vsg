// What the gate does with a problem your assistant reported (docs/review.md, "What blocks, what waits and what asks you"). The facts are
// kept apart: how bad it is, how sure the reviewer is, what a test showed, what the second look said, whose rule it breaks, and whether it
// may hold a release back at all. The table below is the whole policy. Nothing else decides, and none of it is read from words shown to a person.

import { isBusiness } from '../agent/rating.mjs';

/** What a test showed, from the recorded outcome of the run. */
const TEST = { reproduced: 'shown', 'shown-on-copy': 'copy', 'not-reproduced': 'not_shown', inconclusive: 'inconclusive', 'did-not-run': 'none', unreproduced: 'none' };
const SECOND = { upheld: 'upheld', rerated: 'upheld', unsure: 'unsure', refuted: 'disputed' };

// These are wrong in every app, whatever its owner decided, so no answer about the business can turn them into a choice.
export const WRONG_EVERYWHERE = new Set(['missing-signature-verification', 'injection', 'unsafe-output', 'secret-exposure', 'server-side-request-forgery',
  'cross-tenant-access', 'weak-account-recovery', 'unsafe-model-output-use', 'mass-assignment', 'client-trusted-value', 'payment-state-not-verified', 'replay-or-duplicate-processing']);
const STRANGERS = new Set(['anyone', 'any_account']);
const NOT_THEIRS = new Set(['others_data', 'takeover', 'run_code']);
/** Private files in a store that is open to everybody, or rules that hand rows of others to a stranger. */
const STORE_RULES = new Set(['insecure-storage-policy', 'insecure-database-policy']);
const strangerGetsOthers = (review) => STRANGERS.has(review?.rating?.who) && NOT_THEIRS.has(review?.rating?.gets);
/** A weakness that is wrong in any app: it is never put to the owner as "is this meant to be so?", whatever the reviewer calls it. */
export const wrongInAnyApp = (review) => WRONG_EVERYWHERE.has(review?.weakness) || (STORE_RULES.has(review?.weakness) && strangerGetsOthers(review));
/** True for a problem that rests on no decision of the owner: its kind, or a stranger who gets what belongs to somebody else. */
export const holdsEverywhere = (review) => WRONG_EVERYWHERE.has(review?.weakness) || strangerGetsOthers(review);

/**
 * Where the rule behind a finding stands. "intended": the owner says the app is meant to do this. "choice": the rule is a guess about this
 * one business, or the reviewer itself asks whether this is meant to be so. "firm": everything else, a guess that almost every business shares included.
 */
export function ruleStanding(review) {
  const rule = review?.rule;
  // the reviewer could not tell whether this is meant to be so: only the owner's own answer settles it, and no document or guess does
  if (review?.about === 'question' && !wrongInAnyApp(review)) return rule?.provenance !== 'owner_recorded' ? 'choice' : rule.answer === 'no' ? 'intended' : 'firm';
  if (!rule || holdsEverywhere(review)) return 'firm';
  if (rule.provenance === 'owner_recorded') return rule.answer === 'no' ? 'intended' : 'firm';
  if (rule.provenance === 'documented') return 'firm';
  return rule.kind === 'choice' || rule.outdated === true ? 'choice' : 'firm';
}

/**
 * Whether it may hold a release back. "business": nobody attacks and nobody gets what is not theirs, so a security gate never waits for it.
 * "no": the second look showed in the code that one of the four things a release waits for is missing (agent/rating.mjs, HOLDS). "yes": none is. "open": it was not asked or gave no whole answer. "by_hand": a review
 * without vsg review, which has no second look.
 */
const mayHold = (review) => (isBusiness(review?.rating) ? 'business' : review?.holds ? (review.holds.fails.length ? 'no' : 'yes') : review?.unanswered ? 'open' : 'by_hand');

/** The separate facts of one finding that the table reads. */
export const reviewFacts = (f) => ({
  severity: f.severity, confidence: f.confidence, test: TEST[f.review?.reproduction] ?? 'none', evidence: f.review?.evidence ?? 'code',
  secondLook: SECOND[f.review?.secondLook?.outcome] ?? 'none', agreed: (f.review?.agreed ?? 0) > 1, rated: Boolean(f.review?.rating), rule: ruleStanding(f.review), holds: mayHold(f.review),
});

/**
 * The first row whose conditions all hold decides. `then`: "block" stops the release; "hold" keeps the result from being a pass until it is
 * proven, fixed or accepted; "ask" waits for the owner's decision and is not a pass either; "close" takes it off the open list, with a
 * visible note; "list" only shows it.
 */
export const REVIEW_POLICY = [
  { id: 'intended', when: { rule: ['intended'] }, then: 'close', because: 'You recorded that the app is meant to work this way' },
  { id: 'no-attacker', when: { holds: ['business'] }, then: 'list', because: 'Nobody attacks here, so it is told beside the result and does not hold it' },
  { id: 'cannot-hold', when: { holds: ['no'] }, then: 'list', because: 'The second look showed in the code that it does not have all that a release waits for' },
  // the gap is in the review, and there it is counted (agent/ingest.mjs)
  { id: 'not-looked-at', when: { severity: ['high'], holds: ['open'] }, then: 'list', because: 'The second look has not said yet whether it can hold a release back' },
  { id: 'owner-decides', when: { severity: ['critical', 'high'], rule: ['choice'] }, then: 'ask', because: 'Whether this is wrong depends on a rule only you can confirm' },
  { id: 'observed', when: { severity: ['critical', 'high'], test: ['shown'] }, then: 'block', because: 'High or Critical problem that a test VSG ran showed' },
  { id: 'critical-test-disagrees', when: { severity: ['critical'], test: ['not_shown'] }, then: 'block', because: 'Critical problem whose test did not show it: needs confirmation' },
  { id: 'critical-reported', when: { severity: ['critical'] }, then: 'block', because: 'Critical problem that no test showed: needs confirmation' },
  { id: 'high-upheld', when: { severity: ['high'], confidence: ['high', 'medium', 'confirmed'], test: ['none', 'copy', 'inconclusive'], secondLook: ['upheld'], rated: [true] }, then: 'block', because: 'High problem that a second look at your code upheld' },
  { id: 'high-agreed', when: { severity: ['high'], confidence: ['high', 'medium', 'confirmed'], test: ['none', 'copy', 'inconclusive'], agreed: [true], secondLook: ['none', 'upheld', 'unsure'], rated: [true] }, then: 'block', because: 'High problem that two reviewers found without knowing of each other' },
  { id: 'high-reported', when: { severity: ['high'] }, then: 'hold', because: 'High problem that nothing has confirmed yet' },
  { id: 'listed', when: {}, then: 'list', because: '' },
];

/** The row of the table that decides a review finding. */
export function reviewDecision(f, policy = REVIEW_POLICY) {
  const facts = reviewFacts(f);
  return policy.find((row) => Object.entries(row.when).every(([key, values]) => values.includes(facts[key])));
}
